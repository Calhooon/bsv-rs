//! BRC-105 action, payment reuse and bounded retries (AuthFetch.ts:711-969).

use super::{
    auth_fetch::{Answer, AuthFetch, AuthFetchOptions},
    payment_wait::{named_wait, payment_txid, NamedWait},
    response::words,
    retry::RetryBudget,
    state::wait,
    Response,
};
use crate::auth::{utils::create_nonce, Transport};
use crate::primitives::SeededHashSet;
use crate::transaction::Txid;
use crate::wallet::{
    Counterparty, CreateActionArgs, CreateActionOptions, CreateActionOutput, GetPublicKeyArgs,
    Protocol, SecurityLevel, WalletInterface,
};
use crate::{
    primitives::{to_base64, PublicKey},
    Error, Result, UnresolvedPayment,
};
use serde::Serialize;
use std::sync::{Arc, Mutex};

/// Returned when a later answer carries payment requirements that no longer
/// match the payment already prepared for the request. The request stops and
/// the caller reconciles the existing payment, rather than authorizing another
/// (`ts-stack@57c5f130` `AuthFetch.ts:874-894`).
const REQUIREMENTS_CHANGED: &str = "The server changed payment requirements after a payment was \
     prepared. Reconcile the existing payment before authorizing another.";

/// Parses the optional `x-bsv-payment-known-txids` SDK extension.
/// Malformed IDs are dropped; valid IDs (either case names the same id) are
/// deduplicated in first appearance order and capped at 256. An empty result
/// is absent, as in TS. Each id is a [`Txid`] since #843 (its lower-case text
/// until then).
pub fn parse_known_txids_header(value: Option<&str>) -> Option<Vec<Txid>> {
    let mut seen = SeededHashSet::default();
    let ids: Vec<_> = value?
        .split(',')
        .map(crate::util::js_trim)
        .filter_map(|id| Txid::from_hex(id).ok())
        .filter(|id| seen.insert(*id))
        .take(256)
        .collect();
    if ids.is_empty() {
        None
    } else {
        Some(ids)
    }
}

/// The transports a 402's `x-bsv-payment-transports` header names, as
/// `(header, multipart)`, read as the reference's head reads it
/// (`paymentTransports`, `ts-stack@57c5f13`
/// `packages/sdk/src/auth/utils/paymentTransport.ts:68-81`, exported from its
/// `auth/utils`): `None` (the header absent) is the header transport alone;
/// each comma-separated part is trimmed as ECMAScript trims and kept only when
/// it is exactly `header` or `multipart`. Where no part is kept the
/// reference's `paymentTransports` answers an empty set and its caller
/// refuses it (`AuthFetch.ts:1640-1645`); this door answers that refusal
/// itself. The answer names the two transports the reference knows; a third
/// would be a new door, not a wider tuple.
///
/// # Errors
///
/// `Error::AuthError`, in the reference's words, for a value past 256 UTF-16
/// units (`Payment transport advertisement is too large.`) and for one naming
/// neither transport (`The server advertised no supported payment
/// transport.`, `AuthFetch.ts:1640-1645`).
pub fn payment_transports_header(advertisement: Option<&str>) -> Result<(bool, bool)> {
    PaymentTransports::read(advertisement).map(|t| (t.header, t.multipart))
}

#[derive(Clone)]
pub(super) struct PaymentContext(Arc<Mutex<PaymentData>>);

#[derive(Clone)]
struct PaymentData {
    satoshis: u64,
    server: String,
    prefix: String,
    suffix: String,
    transaction: String,
    txid: Option<Txid>,
    attempts: u32,
    maximum: u32,
}

impl PaymentData {
    /// The `x-bsv-payment` header's text: the same bytes at every
    /// presentation of this payment, and the text handed back on giving up.
    fn header(&self) -> Result<String> {
        serde_json::to_string(&PaymentHeader {
            derivation_prefix: &self.prefix,
            derivation_suffix: &self.suffix,
            transaction: &self.transaction,
        })
        .map_err(|error| words(&error.to_string()))
    }
}

impl PaymentContext {
    fn snapshot(&self) -> PaymentData {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
    fn increment(&self) {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .attempts += 1;
    }
}

/// Whether a later answer's payment requirements still match the payment
/// already prepared for the request: the amount, the paying server's identity
/// and the derivation prefix. When any one differs the request stops rather
/// than authorizing another payment, as `ts-stack@57c5f130`
/// `AuthFetch.ts:1062-1073` (`isPaymentContextCompatible`) does.
fn requirements_match(held: &PaymentData, satoshis: u64, server: &str, prefix: &str) -> bool {
    held.satoshis == satoshis && held.server == server && held.prefix == prefix
}

impl<W: WalletInterface + 'static, T: Transport + 'static> AuthFetch<W, T> {
    pub(super) async fn pay_and_retry(
        &self,
        url: &str,
        mut options: AuthFetchOptions,
        response: Response,
        context: Option<PaymentContext>,
        retry: RetryBudget,
    ) -> Result<Answer> {
        let (satoshis, server, prefix) = requirements(&response, options.method.as_deref())?;
        // A request authorizes one payment and reuses it while the answer's
        // requirements are unchanged. When a later answer carries different
        // requirements, the request stops and returns the reconcile message
        // rather than authorizing another payment for the same request, as
        // `ts-stack@57c5f130` `AuthFetch.ts:874-894` does.
        let context = match context {
            None => {
                self.create_payment(url, &options, &response, satoshis, server, prefix)
                    .await?
            }
            Some(context) => {
                let held = context.snapshot();
                if !requirements_match(&held, satoshis, server, prefix) {
                    return Err(unresolved(&held, REQUIREMENTS_CHANGED.into()));
                }
                context
            }
        };
        loop {
            let payment = context.snapshot();
            if payment.attempts >= payment.maximum {
                return Err(failed(url, &payment));
            }
            options
                .headers
                .insert("x-bsv-payment".into(), payment.header()?);
            retry.initialize();
            context.increment();
            match Box::pin(self.fetch_inner(
                url,
                options.clone(),
                Some(context.clone()),
                retry.clone(),
            ))
            .await
            {
                Ok(answer) => {
                    // A signed 503 naming a wait the caller accepts: the same
                    // payment is presented again after it, inside the attempt
                    // limit (#1060). Any other answer is the caller's.
                    let ceiling = options.payment_wait_ceiling_ms;
                    match named_wait(&answer.response, answer.signed, ceiling) {
                        NamedWait::None => return Ok(answer),
                        NamedWait::Within(milliseconds) => {
                            let current = context.snapshot();
                            if current.attempts >= current.maximum {
                                return Err(failed(url, &current));
                            }
                            wait(milliseconds).await;
                        }
                        NamedWait::Above(seconds) => {
                            let current = context.snapshot();
                            return Err(unresolved(
                                &current,
                                waits_too_long(url, &current, seconds, ceiling),
                            ));
                        }
                    }
                }
                // A request that already gave up hands its payment out once:
                // changed requirements, a wait above the ceiling or spent
                // attempts in a nested retry are not retried here.
                Err(error @ Error::PaymentUnresolved(_)) => return Err(error),
                Err(_) => {
                    let current = context.snapshot();
                    if current.attempts >= current.maximum {
                        return Err(failed(url, &current));
                    }
                    wait(250 * u64::from(current.attempts.min(5))).await;
                }
            }
        }
    }

    async fn create_payment(
        &self,
        url: &str,
        options: &AuthFetchOptions,
        response: &Response,
        satoshis: u64,
        server: &str,
        prefix: &str,
    ) -> Result<PaymentContext> {
        let suffix = create_nonce(self.wallet.as_ref(), None, self.originator.as_deref()).await?;
        let output = self
            .payment_output(satoshis, server, prefix, &suffix)
            .await?;
        let args = payment_action_args(url, options, response, prefix, &suffix, output)?;
        let action = self
            .wallet
            .create_action(args, self.originator.as_deref())
            .await?;
        let transaction = action
            .tx
            .filter(|tx| !tx.is_empty() && tx.len() <= 16 * 1024 * 1024)
            .ok_or_else(|| {
                words(
            "BRC-105 payment transaction must be a dense byte array of at most 16777216 bytes.")
            })?;
        // The reference also obtains the client identity after creating the action.
        self.wallet
            .get_public_key(
                GetPublicKeyArgs {
                    identity_key: true,
                    ..Default::default()
                },
                self.originator.as_deref(),
            )
            .await?;
        Ok(PaymentContext(Arc::new(Mutex::new(PaymentData {
            satoshis,
            server: server.into(),
            prefix: prefix.into(),
            suffix,
            txid: payment_txid(action.txid, &transaction),
            transaction: to_base64(&transaction),
            attempts: 0,
            maximum: options
                .payment_retry_attempts
                .filter(|n| *n > 0)
                .unwrap_or(3),
        }))))
    }
    async fn payment_output(
        &self,
        satoshis: u64,
        server: &str,
        prefix: &str,
        suffix: &str,
    ) -> Result<CreateActionOutput> {
        let key = self
            .wallet
            .get_public_key(
                GetPublicKeyArgs {
                    protocol_id: Some(Protocol::new(SecurityLevel::Counterparty, "3241645161d8")),
                    key_id: Some(format!("{prefix} {suffix}")),
                    // As the reference's wallet validates a counterparty
                    // (`validationHelpers.ts:185-196`; #498, #582).
                    counterparty: Some(Counterparty::Other(crate::wallet::validate_public_key(
                        server,
                        "counterparty",
                    )?)),
                    ..Default::default()
                },
                self.originator.as_deref(),
            )
            .await?;
        let public_key = PublicKey::from_hex(&key.public_key)?;
        let locking_script =
            crate::script::templates::P2PKH::lock_from_address(&public_key.to_address())?;
        let instructions = serde_json::to_string(&PaymentInstructions {
            derivation_prefix: prefix,
            derivation_suffix: suffix,
            payee: server,
        })
        .map_err(|error| words(&error.to_string()))?;
        Ok(CreateActionOutput {
            satoshis,
            locking_script: locking_script.to_binary(),
            custom_instructions: Some(instructions),
            output_description: "HTTP request payment".into(),
            basket: None,
            tags: None,
        })
    }
}

fn payment_action_args(
    url: &str,
    options: &AuthFetchOptions,
    response: &Response,
    prefix: &str,
    suffix: &str,
    output: CreateActionOutput,
) -> Result<CreateActionArgs> {
    let labels = options.payment_labels(prefix, suffix)?;
    let known_txids = parse_known_txids_header(response.header("x-bsv-payment-known-txids"));
    Ok(CreateActionArgs {
        description: format!("Payment for request to {}", origin(url)),
        labels: Some(labels),
        outputs: Some(vec![output]),
        options: Some(CreateActionOptions {
            randomize_outputs: Some(false),
            known_txids,
            ..Default::default()
        }),
        input_beef: None,
        inputs: None,
        lock_time: None,
        version: None,
    })
}

fn requirements<'a>(
    response: &'a Response,
    method: Option<&str>,
) -> Result<(u64, &'a str, &'a str)> {
    let version = response.header("x-bsv-payment-version");
    if version != Some("1.0") {
        return Err(words(&format!("Unsupported x-bsv-payment-version response header. Client version: 1.0, Server version: {}", version.unwrap_or("null"))));
    }
    let amount = response
        .header("x-bsv-payment-satoshis-required")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| words("Missing x-bsv-payment-satoshis-required response header."))?;
    let satoshis = amount
        .parse::<u64>()
        .ok()
        .filter(|n| *n > 0 && *n < (1 << 53))
        .filter(|_| !amount.starts_with('0') && amount.bytes().all(|b| b.is_ascii_digit()))
        .ok_or_else(|| words("Invalid x-bsv-payment-satoshis-required response header value."))?;
    let server = response
        .header("x-bsv-auth-identity-key")
        .ok_or_else(|| words("Missing x-bsv-auth-identity-key response header."))?;
    let prefix = response
        .header("x-bsv-payment-derivation-prefix")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| words("Missing x-bsv-payment-derivation-prefix response header."))?;
    // At a 402 answering the paid retry this refusal, as every error of that
    // retry, is retried by `pay_and_retry`'s loop with the same payment: a
    // stated difference (#1084).
    let transports = PaymentTransports::read(response.header("x-bsv-payment-transports"))?;
    transports.require_header(method)?;
    Ok((satoshis, server, prefix))
}

/// The transports a 402 advertises in `x-bsv-payment-transports`, as the
/// reference reads them (`paymentTransports`, `paymentTransport.ts:68-81`, and
/// the refusal of an empty set, `AuthFetch.ts:1640-1645`, at `ts-stack@57c5f13`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PaymentTransports {
    header: bool,
    multipart: bool,
}

impl PaymentTransports {
    /// An absent header is the header transport alone; a value past 256
    /// UTF-16 units is refused; each comma-separated part is trimmed as
    /// ECMAScript trims and kept only when it is exactly `header` or
    /// `multipart`; a value naming neither is refused.
    fn read(advertisement: Option<&str>) -> Result<Self> {
        let Some(advertisement) = advertisement else {
            return Ok(Self {
                header: true,
                multipart: false,
            });
        };
        if advertisement.encode_utf16().count() > 256 {
            return Err(words("Payment transport advertisement is too large."));
        }
        let mut transports = Self {
            header: false,
            multipart: false,
        };
        for part in advertisement.split(',') {
            match crate::util::js_trim(part) {
                "header" => transports.header = true,
                "multipart" => transports.multipart = true,
                _ => {}
            }
        }
        if !transports.header && !transports.multipart {
            return Err(words(
                "The server advertised no supported payment transport.",
            ));
        }
        Ok(transports)
    }

    /// This client sends a payment in the `x-bsv-payment` header alone, so a
    /// 402 that does not offer the header transport is refused before any
    /// wallet call: for GET and HEAD in the reference's words
    /// (`AuthFetch.ts:1107-1115`), for another method in this crate's, where the
    /// reference would send a multipart body.
    fn require_header(self, method: Option<&str>) -> Result<()> {
        if self.header {
            return Ok(());
        }
        let method = method.unwrap_or("GET").to_uppercase();
        if method == "GET" || method == "HEAD" {
            return Err(words("GET and HEAD require header payment support."));
        }
        Err(words(
            "The server offers only the multipart payment transport, which this client does not send.",
        ))
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PaymentHeader<'a> {
    derivation_prefix: &'a str,
    derivation_suffix: &'a str,
    transaction: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PaymentInstructions<'a> {
    derivation_prefix: &'a str,
    derivation_suffix: &'a str,
    payee: &'a str,
}

fn origin(url: &str) -> String {
    url::Url::parse(url).map_or_else(
        |_| "[invalid URL]".into(),
        |url| url.origin().ascii_serialization(),
    )
}

/// Giving up with the payment made: the caller is handed its id and the
/// header's text as sent, to present again (#1060).
fn unresolved(payment: &PaymentData, message: String) -> Error {
    // The header was written from these same fields at each presentation.
    let header = payment.header().unwrap_or_default();
    Error::PaymentUnresolved(Box::new(UnresolvedPayment::new(
        payment.txid,
        header,
        message,
    )))
}

fn failed(url: &str, payment: &PaymentData) -> Error {
    let message = format!(
        "Paid request to {} failed after {}/{} attempts. Sent {} satoshis to {}.",
        origin(url),
        payment.attempts,
        payment.maximum,
        payment.satoshis,
        payment.server
    );
    unresolved(payment, message)
}

fn waits_too_long(url: &str, payment: &PaymentData, seconds: u64, ceiling: Option<u64>) -> String {
    format!(
        "Paid request to {} was asked to wait {} seconds, above the {} milliseconds accepted, \
         after {}/{} attempts. Sent {} satoshis to {}.",
        origin(url),
        seconds,
        ceiling.unwrap_or_default(),
        payment.attempts,
        payment.maximum,
        payment.satoshis,
        payment.server
    )
}

#[cfg(test)]
#[path = "payment_transports_1084_tests.rs"]
mod transports_1084_tests;

#[cfg(test)]
#[path = "payment_key_strictness_498_tests.rs"]
mod key_strictness_498_tests;

#[cfg(test)]
#[path = "payment_requirements_match_1244_tests.rs"]
mod requirements_match_1244_tests;
