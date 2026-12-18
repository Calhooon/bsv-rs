//! BRC-105 action, payment reuse and bounded retries (AuthFetch.ts:711-969);
//! with the opt-in `AuthFetchOptions::payment_transport` (#1488), the payment
//! prepared unsent, carried, then submitted (`ts-stack@57c5f130`
//! `AuthFetch.ts:1075-1275`). Without it the payment is made and carried as
//! the published client makes it (`payment_published.rs`).

use super::{
    auth_fetch::{Answer, AuthFetch, AuthFetchOptions},
    payment_wait::{named_wait, payment_txid, NamedWait, LONGEST_TIMER_MS},
    response::words,
    retry::RetryBudget,
    state::wait,
    PresentedPayment, Response,
};
use crate::auth::utils::{
    create_nonce, fresh_boundary, prepare_payment_transport, PaymentTransportLimits,
    PreparedRequest,
};
use crate::auth::Transport;
use crate::primitives::{SeededHashSet, SeededIndexMap};
use crate::transaction::Txid;
use crate::wallet::{
    Counterparty, CreateActionArgs, CreateActionOptions, CreateActionOutput, CreateActionResult,
    GetPublicKeyArgs, Protocol, SecurityLevel, WalletInterface,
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

/// Returned when a request already carries an `x-bsv-payment` header and its
/// answer requires payment: a payment was presented and the answer did not
/// accept it, so the caller reconciles that payment rather than authorizing a
/// new one for the same request. This is the other half of the reference's
/// guard, beside [`REQUIREMENTS_CHANGED`]: `createPaymentContext` refuses before
/// any wallet call when the request's headers already name `x-bsv-payment`
/// (`ts-stack@57c5f130` `AuthFetch.ts:1093-1098`).
const EXISTING_PAYMENT_REJECTED: &str =
    "An existing payment was rejected. Reconcile it before authorizing another payment.";

/// Parses the optional `x-bsv-payment-known-txids` SDK extension.
///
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
/// `(header, multipart)`.
///
/// The header is read as the reference's head reads it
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

/// One payment of a request: its data, and how it is carried where the
/// opt-in transport is on (`None` without it, the header alone).
#[derive(Clone)]
pub(super) struct PaymentContext(Arc<Mutex<(PaymentData, Option<Carriage>)>>);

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

/// The request as the caller gave it and as it is sent with its payment, kept
/// so every presentation sends the same bytes and a later 402 that offers
/// other transports re-prepares from the original (`ts-stack@57c5f130`
/// `AuthFetch.ts:1015-1059`, `prepareExistingPaymentRequest`).
#[derive(Clone)]
struct Carriage {
    method: String,
    headers: SeededIndexMap<String, String>,
    body: Option<Vec<u8>>,
    limits: PaymentTransportLimits,
    boundary: String,
    sent: PreparedRequest,
}

impl Carriage {
    fn prepare(
        &self,
        payment_json: &str,
        transports: (bool, bool),
    ) -> std::result::Result<PreparedRequest, crate::auth::PaymentTransportError> {
        prepare_payment_transport(
            payment_json,
            &self.method,
            &self.headers,
            self.body.as_deref(),
            transports,
            &self.limits,
            &self.boundary,
        )
    }
}

/// Returned when a later 402 no longer offers a transport the prepared
/// payment can be carried by (`AuthFetch.ts:1053-1057`).
const NO_DELIVERABLE_TRANSPORT: &str = "The authenticated server no longer supports a deliverable \
     transport for this existing payment.";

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
    fn new(data: PaymentData, carriage: Option<Carriage>) -> Self {
        Self(Arc::new(Mutex::new((data, carriage))))
    }
    fn lock(&self) -> std::sync::MutexGuard<'_, (PaymentData, Option<Carriage>)> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
    fn snapshot(&self) -> PaymentData {
        self.lock().0.clone()
    }
    /// The request as sent with the payment, where the opt-in transport
    /// carries it.
    fn sent(&self) -> Option<PreparedRequest> {
        self.lock().1.as_ref().map(|carriage| carriage.sent.clone())
    }
    /// A later 402 answering the paid request: the request as sent is kept
    /// while the 402 still offers its transport, and is prepared again from
    /// the original request otherwise (`AuthFetch.ts:1015-1059`); a payment
    /// that no offered transport can carry gives up with the payment handed
    /// back.
    fn carry_again(&self, transports: PaymentTransports) -> Result<()> {
        let (held, carriage) = self.lock().clone();
        let Some(carriage) = carriage else {
            return Ok(());
        };
        let offered = if carriage.sent.multipart {
            transports.multipart
        } else {
            transports.header
        };
        if offered {
            return Ok(());
        }
        let header = held.header()?;
        let sent = carriage
            .prepare(&header, transports.pair())
            .map_err(|_| unresolved(&held, NO_DELIVERABLE_TRANSPORT.into()))?;
        if let Some(carriage) = self.lock().1.as_mut() {
            carriage.sent = sent;
        }
        Ok(())
    }
    fn increment(&self) {
        self.lock().0.attempts += 1;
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
        let transported = options.payment_transport.is_some();
        let (satoshis, server, prefix, transports) =
            requirements(&response, options.method.as_deref(), transported)?;
        // A request authorizes one payment and reuses it while the answer's
        // requirements are unchanged. When a later answer carries different
        // requirements, the request stops and returns the reconcile message
        // rather than authorizing another payment for the same request, as
        // `ts-stack@57c5f130` `AuthFetch.ts:874-894` does.
        let context = match context {
            None => {
                let wanted = (satoshis, server, prefix);
                self.new_payment(url, &options, &response, wanted, transports)
                    .await?
            }
            Some(context) => {
                let held = context.snapshot();
                if !requirements_match(&held, satoshis, server, prefix) {
                    return Err(unresolved(&held, REQUIREMENTS_CHANGED.into()));
                }
                context.carry_again(transports)?;
                context
            }
        };
        loop {
            let payment = context.snapshot();
            if payment.attempts >= payment.maximum {
                return Err(failed(url, &payment));
            }
            match context.sent() {
                Some(sent) => {
                    options.headers = sent.headers;
                    options.body = sent.body;
                }
                None => {
                    options
                        .headers
                        .insert("x-bsv-payment".into(), payment.header()?);
                }
            }
            retry.initialize();
            context.increment();
            let outcome = Box::pin(self.fetch_inner(
                url,
                options.clone(),
                Some(context.clone()),
                retry.clone(),
            ))
            .await;
            let ceiling = options.payment_wait_ceiling_ms;
            if let Some(answer) = settle(url, &context, &retry, outcome, ceiling).await? {
                return Ok(answer);
            }
        }
    }

    /// A request's one payment: made as the published client makes it by
    /// default, or prepared, carried and submitted with the opt-in transport.
    async fn new_payment(
        &self,
        url: &str,
        options: &AuthFetchOptions,
        response: &Response,
        wanted: (u64, &str, &str),
        transports: PaymentTransports,
    ) -> Result<PaymentContext> {
        match options.payment_transport {
            Some(limits) => {
                self.create_payment(url, options, response, wanted, limits, transports)
                    .await
            }
            None => {
                self.create_published_payment(url, options, response, wanted)
                    .await
            }
        }
    }

    /// The payment prepared, carried and submitted as the reference's head
    /// does it (`ts-stack@57c5f130` `AuthFetch.ts:1075-1275`): the limits,
    /// the presented payment and GET or HEAD without the header transport
    /// refused before any wallet call; the client's identity, the suffix and
    /// the derived key asked; the action created with `noSend`, so nothing is
    /// broadcast; the request prepared with the payment; a preparation that
    /// cannot carry the request, or whose frame passes the payload bound,
    /// aborts the action and is refused in the reference's one sentence
    /// ([`submit::PREPARATION_REFUSED`]), the action named in the refusal
    /// where the wallet did not confirm the abort; else the prepared
    /// transaction is submitted by `sendWith` before its first presentation.
    async fn create_payment(
        &self,
        url: &str,
        options: &AuthFetchOptions,
        response: &Response,
        (satoshis, server, prefix): (u64, &str, &str),
        limits: PaymentTransportLimits,
        transports: PaymentTransports,
    ) -> Result<PaymentContext> {
        limits.check()?;
        refuse_presented_payment(options)?;
        let carriage = carriage(options, limits, transports)?;
        // The client's identity is asked before the action, as the head asks
        // it (`AuthFetch.ts:1116-1120`): its failure makes no payment.
        self.wallet
            .get_public_key(
                GetPublicKeyArgs {
                    identity_key: true,
                    ..Default::default()
                },
                self.originator.as_deref(),
            )
            .await?;
        let wanted = (satoshis, server, prefix);
        let (suffix, action) = self
            .payment_action(url, options, response, wanted, true)
            .await?;
        let names = submit::action_names(&action);
        let maximum = options
            .payment_retry_attempts
            .filter(|n| *n > 0)
            .unwrap_or(3);
        let held = prepared(action, satoshis, server, prefix, suffix, maximum);
        let (data, carriage) = self
            .deliverable(url, options, held, carriage, transports, names)
            .await?;
        self.submit_prepared(&data).await?;
        Ok(PaymentContext::new(data, Some(carriage)))
    }

    /// The derivation suffix, the derived key and the payment action, made
    /// with the published options or, `prepared`, the opt-in's
    /// ([`payment_action_args`]).
    async fn payment_action(
        &self,
        url: &str,
        options: &AuthFetchOptions,
        response: &Response,
        (satoshis, server, prefix): (u64, &str, &str),
        prepared: bool,
    ) -> Result<(String, CreateActionResult)> {
        let suffix = create_nonce(self.wallet.as_ref(), None, self.originator.as_deref()).await?;
        let output = self
            .payment_output(satoshis, server, prefix, &suffix)
            .await?;
        let args = payment_action_args(url, options, response, prefix, &suffix, output, prepared)?;
        let action = self
            .wallet
            .create_action(args, self.originator.as_deref())
            .await?;
        Ok((suffix, action))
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

/// Before any wallet call, refuse to authorize a payment for a request whose
/// headers already name `x-bsv-payment`: a payment was presented and not
/// accepted, and the caller reconciles it rather than authorizing a new one,
/// as the reference does (`ts-stack@57c5f130` `AuthFetch.ts:1093-1098`,
/// `createPaymentContext`; its other half, the changed-requirements stop, is
/// in `pay_and_retry`).
fn refuse_presented_payment(options: &AuthFetchOptions) -> Result<()> {
    if options
        .headers
        .keys()
        .any(|name| name.eq_ignore_ascii_case("x-bsv-payment"))
    {
        return Err(words(EXISTING_PAYMENT_REJECTED));
    }
    Ok(())
}

/// The payment action's arguments. `prepared` is the opt-in transport's
/// order: the action made unsent (`noSend`, `acceptDelayedBroadcast: false`,
/// the head's options, `AuthFetch.ts:1158-1165`) to be submitted once the
/// request can carry it; without it the options are the published client's.
fn payment_action_args(
    url: &str,
    options: &AuthFetchOptions,
    response: &Response,
    prefix: &str,
    suffix: &str,
    output: CreateActionOutput,
    prepared: bool,
) -> Result<CreateActionArgs> {
    let labels = options.payment_labels(prefix, suffix)?;
    let known_txids = parse_known_txids_header(response.header("x-bsv-payment-known-txids"));
    Ok(CreateActionArgs {
        description: format!("Payment for request to {}", origin(url)),
        labels: Some(labels),
        outputs: Some(vec![output]),
        options: Some(CreateActionOptions {
            randomize_outputs: Some(false),
            no_send: prepared.then_some(true),
            accept_delayed_broadcast: prepared.then_some(false),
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
    transported: bool,
) -> Result<(u64, &'a str, &'a str, PaymentTransports)> {
    let version = response.header("x-bsv-payment-version");
    if version != Some("1.0") {
        // The answer's version is written as its kind and length (#1671).
        let server = version.map_or_else(
            || "null".to_owned(),
            |text| format!("a version text of {} characters", text.chars().count()),
        );
        return Err(words(&format!("Unsupported x-bsv-payment-version response header. Client version: 1.0, Server version: {server}")));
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
    if !transported {
        transports.require_header(method)?;
    }
    Ok((satoshis, server, prefix, transports))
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

    /// Without the opt-in transport this client sends a payment in the
    /// `x-bsv-payment` header alone, so a 402 that does not offer the header
    /// transport is refused before any wallet call: for GET and HEAD in the
    /// reference's words (`AuthFetch.ts:1107-1115`), for another method in
    /// this crate's, where the reference would send a multipart body.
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

    /// With the opt-in transport, a 402 that does not offer the header
    /// transport is refused for GET and HEAD before any wallet call, in the
    /// reference's words
    /// (`AuthFetch.ts:1107-1115`); any other method is paid with a multipart
    /// body (#1488).
    fn require_header_for(self, method: &str) -> Result<()> {
        let method = method.to_uppercase();
        if !self.header && (method == "GET" || method == "HEAD") {
            return Err(words("GET and HEAD require header payment support."));
        }
        Ok(())
    }

    fn pair(self) -> (bool, bool) {
        (self.header, self.multipart)
    }
}

/// The request as the caller gave it, kept to be prepared with the payment:
/// GET and HEAD where the header transport is not offered are refused here,
/// before any wallet call, as the reference refuses them
/// (`AuthFetch.ts:1107-1115`); every other refusal of the carriage is the
/// preparation's, after the action is created and before it is sent.
fn carriage(
    options: &AuthFetchOptions,
    limits: PaymentTransportLimits,
    transports: PaymentTransports,
) -> Result<Carriage> {
    let method = options.method.clone().unwrap_or_else(|| "GET".into());
    transports.require_header_for(&method)?;
    Ok(Carriage {
        method,
        headers: options.headers.clone(),
        body: options.body.clone(),
        limits,
        boundary: fresh_boundary()?,
        sent: PreparedRequest {
            headers: SeededIndexMap::default(),
            body: None,
            multipart: false,
        },
    })
}

/// The created action read as a prepared payment: its transaction present
/// and at most 16 MiB ([`submit::MAX_PAYMENT_TRANSACTION_BYTES`]) and its id known, the
/// wallet's reported one or else the Atomic BEEF prefix's subject (no
/// `sendWith` can name a payment without one). `None` is a preparation
/// refused.
fn prepared(
    action: CreateActionResult,
    satoshis: u64,
    server: &str,
    prefix: &str,
    suffix: String,
    maximum: u32,
) -> Option<PaymentData> {
    let transaction = action
        .tx
        .filter(|tx| !tx.is_empty() && tx.len() <= submit::MAX_PAYMENT_TRANSACTION_BYTES)?;
    let txid = payment_txid(action.txid, &transaction)?;
    Some(PaymentData {
        satoshis,
        server: server.into(),
        prefix: prefix.into(),
        suffix,
        txid: Some(txid),
        transaction: to_base64(&transaction),
        attempts: 0,
        maximum,
    })
}

/// The request prepared with the payment (`preparePaymentTransport`,
/// `AuthFetch.ts:1188-1193`). `None` is a request no offered transport can
/// carry with this payment: the caller's action is aborted unsent.
fn carry(
    data: &PaymentData,
    mut carriage: Carriage,
    transports: PaymentTransports,
) -> Option<Carriage> {
    let header = data.header().ok()?;
    carriage.sent = carriage.prepare(&header, transports.pair()).ok()?;
    Some(carriage)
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

/// What the paid loop does with one presentation's outcome: `Ok(Some(_))`
/// is the caller's answer, `Ok(None)` presents the payment again (after a
/// wait a signed 503 named, or the short backoff after a fault), `Err` gives
/// up with the payment handed back.
async fn settle(
    url: &str,
    context: &PaymentContext,
    retry: &RetryBudget,
    outcome: Result<Answer>,
    ceiling: Option<u64>,
) -> Result<Option<Answer>> {
    let current = context.snapshot();
    match outcome {
        // A signed 503 naming a wait the caller accepts: the same payment is
        // presented again after it, inside the attempt limit and the
        // request's retry counter (#1060): a wait is never started for a
        // presentation that could not be sent. Any other answer is the
        // caller's, carrying the payment presented (#1496); the header was
        // written from these same fields at each presentation.
        Ok(mut answer) => match named_wait(&answer.response, answer.signed, ceiling) {
            NamedWait::None => {
                let header = current.header().unwrap_or_default();
                answer.response.payment = Some(PresentedPayment::new(current.txid, header));
                Ok(Some(answer))
            }
            NamedWait::Within(milliseconds) => {
                if current.attempts >= current.maximum || retry.spent() {
                    return Err(failed(url, &current));
                }
                wait(milliseconds).await;
                Ok(None)
            }
            NamedWait::Above(seconds) => Err(unresolved(
                &current,
                waits_too_long(url, &current, seconds, ceiling),
            )),
        },
        // A request that already gave up hands its payment out once: changed
        // requirements, a wait above the ceiling or spent attempts in a nested
        // retry are not retried here.
        Err(error @ Error::PaymentUnresolved(_)) => Err(error),
        Err(_) => {
            if current.attempts >= current.maximum {
                return Err(failed(url, &current));
            }
            wait(250 * u64::from(current.attempts.min(5))).await;
            Ok(None)
        }
    }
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
        ceiling.unwrap_or_default().min(LONGEST_TIMER_MS),
        payment.attempts,
        payment.maximum,
        payment.satoshis,
        payment.server
    )
}

#[path = "payment_submit.rs"]
mod submit;

#[path = "payment_published.rs"]
mod published;

#[cfg(test)]
#[path = "payment_transports_1084_tests.rs"]
mod transports_1084_tests;

#[cfg(test)]
#[path = "payment_key_strictness_498_tests.rs"]
mod key_strictness_498_tests;

#[cfg(test)]
#[path = "payment_requirements_match_1244_tests.rs"]
mod requirements_match_1244_tests;

#[cfg(test)]
#[path = "payment_give_up_1060_tests.rs"]
mod give_up_1060_tests;
