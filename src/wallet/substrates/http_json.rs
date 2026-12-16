//! HTTP transport using JSON payloads.
//!
//! This module provides an HTTP-based wallet substrate that communicates
//! using JSON-encoded payloads instead of the binary wire protocol.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use crate::util::debug_redact::AnswerText;
use crate::util::json;
use crate::wallet::types::{Counterparty, Protocol};
use crate::wallet::validation::validate_originator;
use std::fmt;

use crate::transaction::broadcasters::fault_class::delta_seconds_ms;
use crate::transaction::broadcasters::transport_fault as fault;
use crate::transaction::BeefParseBudget;
use crate::{Error, WalletRefusalClass};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use std::time::Duration;

mod answer;
mod interface;
mod wallet_calls;
use super::origin::CallClient;
mod key_requests;
use super::result_values;
mod review_actions;
use review_actions::ReviewRequest;

/// HTTP substrate using JSON payloads.
///
/// `HttpWalletJson` provides a simpler, more debuggable alternative to the
/// binary wire protocol. Each wallet method is called via HTTP POST with
/// JSON request/response bodies.
///
/// # Endpoints
///
/// Each wallet method maps to a URL path:
/// - `getPublicKey` -> `POST /getPublicKey`
/// - `encrypt` -> `POST /encrypt`
/// - `decrypt` -> `POST /decrypt`
/// - etc.
///
/// # The originator (#323)
///
/// The reference's rule (`ts-stack@edf6e03` `HTTPWalletJSON.ts:280-314`): the
/// constructor's originator, validated there (`validate_originator`: a
/// hostname, its port dropped), is the one sent, as both `Origin` and
/// `Originator` in the origin form (`http://example.com`); a method's
/// `originator` argument is not sent. A call with none configured is refused
/// before a request is made, in the reference's words. The reference skips
/// the rule in a browser, whose `fetch` sets `Origin` itself; this crate has
/// no browser target (`http` is native-only, `build.rs`), so it is
/// unconditional. The base URL is an exact origin, cleartext only to a
/// loopback host; a body over 256 MiB is refused unsent; the client `new`
/// builds follows no redirect (`redirect: 'error'`), a client given to
/// `with_client` is used as given.
///
/// # The errors every call shares
///
/// - Before a request is made, [`Error::WalletError`] for a substrate with
///   no originator and for a request body over 256 MiB.
/// - [`Error::WalletTransport`] when the way to the wallet fails with no
///   word of the wallet: a connection refused or reset, a name that does
///   not resolve, a timeout (`status` `None`), or a 502, 503 or 504 whose
///   body carries no wallet code (`status` set); a failure of the request
///   that is not the way's is [`Error::WalletError`]. A 503 whose
///   `Retry-After` names a wait is answered so too, and that wait is not
///   carried: the variant holds no wait.
/// - [`Error::WalletBusy`] for an error answer whose body says the wallet
///   is busy, at any status; [`Error::TransportFault`] for any other 429,
///   with its wait; [`Error::WalletRefusal`] for an error body that names a
///   refusal class by name or code; [`Error::WalletError`] with the
///   answer's text for every other error status.
/// - [`Error::WalletError`] for a redirect, and for a success answer that
///   is not the call's result: one the reference's result checks refuse,
///   in their words, or one this substrate cannot read.
/// - [`Error::WalletDeadlineExceeded`] when a deadline set with
///   [`HttpWalletJson::with_deadline`] passes before the answer.
///
/// # Example
///
/// ```rust,ignore
/// use bsv_rs::wallet::substrates::HttpWalletJson;
/// use bsv_rs::wallet::GetPublicKeyArgs;
///
/// let client = HttpWalletJson::new(Some("myapp.example.com".into()), None)?;
/// let result = client
///     .get_public_key(GetPublicKeyArgs { identity_key: true, ..Default::default() }, "")
///     .await?;
/// ```
#[derive(Clone)]
pub struct HttpWalletJson {
    client: CallClient,
    base_url: String,
    originator: Option<String>,
    deadline: Option<Duration>,
    /// The in-memory parse budget applied when a review answer's BEEF is read
    /// (bsv-rs#1244): [`BeefParseBudget::unbounded`] by default, so a read is
    /// unchanged unless a caller sets a budget.
    beef_parse_budget: BeefParseBudget,
}

// The endpoint with its user info, query and fragment redacted, the
// originator and the deadline; the client is not printed (#1336).
impl fmt::Debug for HttpWalletJson {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpWalletJson")
            .field("base_url", &crate::util::debug_redact::Url(&self.base_url))
            .field("originator", &self.originator)
            .field("deadline", &self.deadline)
            .finish_non_exhaustive()
    }
}

/// The reference's `MAX_WALLET_JSON_REQUEST_BYTES` (`HTTPWalletJSON.ts:60`),
/// the JSON request's own bound: not the frame bound `byte_fields::MAX_BYTES`,
/// though it shares the value (#532).
const MAX_WALLET_JSON_REQUEST_BYTES: usize = 256 * 1024 * 1024;

impl HttpWalletJson {
    /// Creates a client of the wallet at `base_url` (default
    /// `http://localhost:3321`) on a client that follows no redirect.
    ///
    /// A substrate built by `new` keeps no client of its own: the client is
    /// built lazily per tokio runtime, when a call runs, not here (#1388).
    ///
    /// # Errors
    ///
    /// The base URL and the originator refused as the type's doc says.
    pub fn new(originator: Option<String>, base_url: Option<String>) -> Result<Self, Error> {
        Self::on(CallClient::OfTheRuntime, originator, base_url)
    }

    /// Creates a client on `client`, used as given (its redirect policy too).
    ///
    /// # Errors
    ///
    /// As [`HttpWalletJson::new`].
    pub fn with_client(
        client: Client,
        originator: Option<String>,
        base_url: Option<String>,
    ) -> Result<Self, Error> {
        Self::on(CallClient::Given(client), originator, base_url)
    }

    /// The substrate on `client`, the base URL normalized and then the
    /// originator validated, with no deadline (a wallet call waits on its
    /// user by default).
    #[allow(
        clippy::needless_pass_by_value,
        reason = "`HttpWalletJson::new` and `HttpWalletJson::with_client` take these by value, so a borrow in `on` moves the warning onto them (#1368)"
    )]
    fn on(
        client: CallClient,
        originator: Option<String>,
        base_url: Option<String>,
    ) -> Result<Self, Error> {
        let base_url = base_url.as_deref().unwrap_or(super::DEFAULT_JSON_URL);
        Ok(Self {
            client,
            base_url: super::origin::normalize_wallet_http_base_url(base_url)?,
            originator: validate_originator(originator.as_deref())?,
            deadline: None,
            beef_parse_budget: BeefParseBudget::unbounded(),
        })
    }

    /// Sets the in-memory parse budget for a review answer's BEEF.
    #[must_use]
    pub fn with_beef_parse_budget(mut self, value: BeefParseBudget) -> Self {
        self.beef_parse_budget = value;
        self
    }

    /// Returns the base URL, the origin the constructor normalized.
    #[must_use]
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Returns the originator, as `validate_originator` normalized it.
    #[must_use]
    pub fn originator(&self) -> Option<&str> {
        self.originator.as_deref()
    }

    /// Makes a JSON API request to the wallet; the call's originator is not
    /// sent, the constructor's is (`HTTPWalletJSON.ts:296-314`).
    async fn request<T: Serialize + Sync, R: for<'de> Deserialize<'de>>(
        &self,
        method: &str,
        args: &T,
        originator: Option<&str>,
    ) -> Result<R, Error> {
        self.request_bound(method, args, originator, None).await
    }

    /// [`request`](Self::request), a code-5 body read against `review` (#339).
    async fn request_bound<T: Serialize + Sync, R: for<'de> Deserialize<'de>>(
        &self,
        method: &str,
        args: &T,
        _originator: Option<&str>,
        review: Option<&ReviewRequest<'_>>,
    ) -> Result<R, Error> {
        let Some(originator) = self.originator.as_deref() else {
            return Err(Error::WalletError(ORIGINATOR_REQUIRED.to_string()));
        };
        let origin = super::origin::to_origin_header(originator)?;
        let body = serde_json::to_vec(args)
            .map_err(|e| Error::WalletError(format!("failed to serialize request: {e}")))?;
        let binding = result_values::request(method, &body)?;
        if body.len() > MAX_WALLET_JSON_REQUEST_BYTES {
            return Err(Error::WalletError(REQUEST_TOO_LARGE.to_string()));
        }
        let url = format!("{}/{}", self.base_url, method);
        let request = (self.client.for_call()?.post(&url))
            .header("Accept", "application/json")
            .header("Content-Type", "application/json")
            .header("Origin", &origin)
            .header("Originator", &origin)
            .body(body);

        // The caller's deadline, when set, bounds the whole call (send and
        // answer); off by default (a wallet call waits on its user).
        super::origin::within_deadline(self.deadline, method, async {
            let response = request
                .send()
                .await
                .map_err(|e| request_error(&e, "HTTP request failed"))?;
            if response.status().is_redirection() {
                return Err(super::origin::redirect_refused(response.status(), method));
            }
            if !response.status().is_success() {
                return Err(answer::refusal(
                    response,
                    &url,
                    method,
                    review,
                    &binding,
                    &self.beef_parse_budget,
                )
                .await);
            }
            answer::success(response, method, &binding).await
        })
        .await
    }
}

// =============================================================================
// JSON Request/Response Types
// =============================================================================

/// A wallet's error body, every field optional: the reference's envelope
/// (`isError`, `name`, `message`, a numeric `code` for 5 to 8:
/// `ts-stack@edf6e03` `packages/sdk/src/wallet/WalletError.ts:29-67`, the
/// toolbox's `toJson`, `packages/wallet/wallet-toolbox/src/sdk/WalletError.ts:143-151`
/// and `WERR_errors.ts:110,136,225,278`), the toolbox's status form (`code`
/// the `WERR_*` name, `description`; `asStatus`, `WalletError.ts:126-132`
/// there), and this substrate's older form (a numeric `code`, `description`).
#[derive(Deserialize)]
struct JsonErrorBody {
    #[serde(default)]
    code: Option<serde_json::Value>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    message: Option<String>,
    #[serde(default)]
    description: Option<String>,
}

/// The body codes that answer busy: bsv-wallet-cli's `STORE_BUSY` (a
/// contended store), and the TS wallet toolbox edge's capacity answer
/// `ERR_SERVER_BUSY` (ts-stack@edf6e03
/// `packages/wallet/wallet-toolbox/src/storage/remoting/edgePolicy.ts:668-672`,
/// a 503 with `Retry-After: 1`).
const BUSY_CODES: [&str; 2] = ["STORE_BUSY", "ERR_SERVER_BUSY"];

/// A busy answer's body: a string `code`, and the detail as `message`
/// (bsv-wallet-cli) or `description` (the TS toolbox).
#[derive(Deserialize)]
struct JsonBusyResponse {
    code: String,
    #[serde(default)]
    message: Option<String>,
    #[serde(default)]
    description: Option<String>,
}

// =============================================================================
// Helper Functions
// =============================================================================

/// The reference's words for a call with no originator configured.
const ORIGINATOR_REQUIRED: &str = "HTTPWalletJSON: originator is required when using the HTTP \
    substrate in Node.js. Pass an originator (e.g. \"example.com\") to the constructor.";

/// The reference's words for a body over the bound.
const REQUEST_TOO_LARGE: &str = "HTTPWalletJSON request exceeds the maximum permitted size";

/// Converts a Protocol to JSON tuple format.
fn protocol_to_json(protocol: &Protocol) -> (u8, String) {
    (
        protocol.security_level.as_u8(),
        protocol.protocol_name.clone(),
    )
}

/// Converts a Counterparty to string format for JSON.
fn counterparty_to_string(counterparty: &Counterparty) -> String {
    match counterparty {
        Counterparty::Self_ => "self".to_string(),
        Counterparty::Anyone => "anyone".to_string(),
        Counterparty::Other(pubkey) => crate::primitives::to_hex(&pubkey.to_compressed()),
    }
}

/// Creates the error for a failed send or body read: a transport fault of
/// the one classifier (a connection error, a timeout, a body cut: a decode
/// error whose source is not `serde_json`'s) is
/// [`Error::WalletTransport`] with no status; a request that could not be
/// built, a redirect refused and a success body that is not the expected
/// JSON stay [`Error::WalletError`].
pub(super) fn request_error(e: &reqwest::Error, context: &str) -> Error {
    fault::wallet_error(
        e,
        format!(
            "{context}: {}",
            crate::transaction::broadcasters::transport_fault::HttpError(e)
        ),
    )
}

/// Creates a wallet error from an error code.
fn wallet_error_from_code(code: u8, description: &str) -> Error {
    // `description` is the answer's member as `shown` writes it.
    Error::WalletError(format!("wallet error (code {code}): {description}"))
}

/// Creates the error a wallet's error body names (#137): an
/// [`Error::WalletRefusal`] when its `name`, else its `code` (a
/// `WalletRefusalClass` name, or an SDK code 2 to 8), names a class, the
/// words its `message`, else its `description`, else the name; a numeric
/// `code` naming no class with a `description` the coded wallet error, as
/// before; any other body `None`. The name decides before the number, so
/// the toolbox's `WERR_INVALID_MERKLE_ROOT` with its JSON code 8 is that
/// class and a bare 8 the SDK's `abortRefused`.
/// Its words (the `message` or `description` member, or a coded error's
/// description) are written as `shown` decides (#1671); a class's own name
/// is this crate's.
fn wallet_error_from_body(body: &str, shown: AnswerText) -> Option<Error> {
    let body = json::from_str::<JsonErrorBody>(body).ok()?;
    let code_name = body.code.as_ref().and_then(serde_json::Value::as_str);
    let code_number = body
        .code
        .as_ref()
        .and_then(serde_json::Value::as_u64)
        .and_then(|code| u8::try_from(code).ok());
    let class = body
        .name
        .as_deref()
        .and_then(WalletRefusalClass::from_name)
        .or_else(|| code_number.and_then(WalletRefusalClass::from_code))
        .or_else(|| code_name.and_then(WalletRefusalClass::from_name));
    let Some(class) = class else {
        return Some(wallet_error_from_code(
            code_number?,
            &shown.of(body.description.as_deref()?),
        ));
    };
    let message = body
        .message
        .filter(|m| !m.is_empty())
        .or_else(|| body.description.filter(|d| !d.is_empty()))
        .map_or_else(|| class.name().to_string(), |m| shown.of(&m).into_owned());
    Some(Error::WalletRefusal { class, message })
}

/// Creates [`Error::WalletBusy`] from an error answer whose body's `code` is
/// one of [`BUSY_CODES`], at any status; any other body is `None`. The detail
/// is the body's `message`, else its `description`, each written as `shown`
/// decides (#1671), else the code (one of [`BUSY_CODES`]).
fn wallet_busy_from_response(
    body: &str,
    retry_after: Option<&str>,
    shown: AnswerText,
) -> Option<Error> {
    let busy = json::from_str::<JsonBusyResponse>(body).ok()?;
    if !BUSY_CODES.contains(&busy.code.as_str()) {
        return None;
    }
    let detail = busy
        .message
        .filter(|m| !m.is_empty())
        .or_else(|| busy.description.filter(|d| !d.is_empty()))
        .map_or(busy.code, |d| shown.of(&d).into_owned());
    Some(Error::WalletBusy {
        detail,
        retry_after_ms: retry_after.and_then(parse_retry_after_ms),
    })
}

/// Reads a `Retry-After` value as milliseconds when it is delta-seconds
/// (RFC 9110 section 10.2.3: `1*DIGIT`); an HTTP-date, or anything else,
/// reads as `None` (0.8.2's busy wait; a 429's wait reads a date too).
fn parse_retry_after_ms(value: &str) -> Option<u64> {
    delta_seconds_ms(value)
}

/// The caller deadline (#1388), its own `impl` block so the knob sits apart
/// from the shared accessors.
impl HttpWalletJson {
    /// Sets a deadline on every call this substrate makes: a call that is not
    /// answered within `deadline` is cut and answers
    /// [`Error::WalletDeadlineExceeded`], whose outcome is unknown (the wallet
    /// may still carry out the call). Off by default; the crate does not
    /// repeat a cut call. A caller that repeats it may act twice. The deadline
    /// bounds the whole call (send and answer); the connect bound and the
    /// no-total-bound default are unchanged. The deadline uses the running
    /// runtime's timer, so set it on a runtime built with time enabled
    /// (`enable_time` or `enable_all`), as the default multi-thread,
    /// `#[tokio::main]` and `#[tokio::test]` runtimes are.
    #[must_use]
    pub fn with_deadline(mut self, deadline: Duration) -> Self {
        self.deadline = Some(deadline);
        self
    }

    /// Returns the deadline set with [`Self::with_deadline`], or `None` when
    /// none is set (the default).
    #[must_use]
    pub fn deadline(&self) -> Option<Duration> {
        self.deadline
    }
}

#[cfg(test)]
#[path = "http_json/tests.rs"]
mod tests;
