//! ARC (Avalanche Relay Client) Broadcaster
//!
//! Implements the [`Broadcaster`] trait for the ARC network.
//!
//! ARC is a transaction processing API that several operators run, providing
//! transaction broadcasting with callback notifications. The type's `Default`
//! names `https://arc.gorillapool.io`, the host the reference's default
//! broadcaster uses (`ts-stack@57c5f130` `DefaultBroadcaster.ts:9`, #1506).
//!
//! # Deprecated
//!
//! [`ArcBroadcaster`] and [`ArcConfig`] are deprecated since 0.9.0 (bsv-rs#350,
//! decided on 2026-10-27: ARC is deprecated, ARCade is the standard, a service
//! published today under the repository name `bsv-blockchain/broadcaster`)
//! and are the default of no other door. The reference keeps ARC undeprecated
//! and as its default broadcaster (`ts-stack@edf6e03`
//! `DefaultBroadcaster.ts:1-12`); this crate diverges by that decision. The
//! type stays for a caller who names it, with its verdict below unchanged.
//!
//! # The verdict
//!
//! ARC answers `POST /v1/tx` with an HTTP 2xx whenever it processed the
//! request, and puts the transaction's fate in the body's `txStatus`
//! (`arc@e7efc5b internal/api/handler/default.go:489-500`). The HTTP code is a
//! word about transport, not about the transaction, so the broadcaster reads
//! `txStatus` and applies the reference's rule
//! (`ts-stack@edf6e03 packages/sdk/src/transaction/broadcasters/ARC.ts:110-180`):
//!
//! - `DOUBLE_SPEND_ATTEMPTED`, `REJECTED`, `INVALID`, `MALFORMED`,
//!   `MINED_IN_STALE_BLOCK`, and any status or `extraInfo` containing `ORPHAN`,
//!   are a [`BroadcastFailure`](crate::transaction::BroadcastFailure) whose `code` is the status word, whose
//!   `description` is the status word and the `extraInfo`, and whose `more`
//!   carries `extraInfo` and `competingTxs` when ARC sent them;
//! - a 2xx with no `txStatus` is a failure (`ERR_INVALID_RESPONSE`), never a
//!   success; so is a status word the reference does not accept, and a
//!   `competingTxs` list that is not a list of distinct transaction ids;
//! - a failure that names another transaction's id is `ERR_TXID_MISMATCH`,
//!   and so is a success whose `txid` is not the submitted transaction's id
//!   (a success with no `txid` answers the submitted id);
//! - `SUCCESS`, `RECEIVED`, `SENT_TO_NETWORK`, `ANNOUNCED_TO_NETWORK`,
//!   `ACCEPTED_BY_NETWORK`, `SEEN_ON_NETWORK`, `STORED`, `MINED` and
//!   `IMMUTABLE` are a [`BroadcastResponse`](crate::transaction::BroadcastResponse) whose `message` is the status word
//!   and whose `competing_txs` are ARC's, normalized to lower case;
//! - any non-2xx answer that is not a transport fault is a [`BroadcastFailure`](crate::transaction::BroadcastFailure)
//!   whose `code` is the HTTP status as a string, whatever a body within the
//!   response bound holds (a body past the bound is `PARSE_ERROR`, before it is
//!   read) (`failedArcResponse`, `ts-stack@57c5f130` `ARC.ts:271`, `:130-139`),
//!   whose `description` is the body's `detail`, else its `title`, else
//!   `Unknown error` (a body that does not decode whole answers `Unknown
//!   error`).
//!
//! Before 0.3.34 every 2xx was a success with the status word as its message,
//! so a wallet recorded as accepted a transaction the node refused.
//!
//! Before the body is read, the status is asked for a transport fault
//! (Calhooon/bsv-rs#87): a 429, or a 503 with `Retry-After`, is `RATE_LIMITED`
//! with its wait in `more`; a 502, 503 or 504 is `MAY_HAVE_BEEN_RECEIVED`; a
//! failure to send is `NEVER_SENT` or `MAY_HAVE_BEEN_RECEIVED`
//! ([`BroadcastFailure::transport_fault`](crate::transaction::BroadcastFailure::transport_fault)). None is a verdict on the
//! transaction.
//!
//! # Example
//!
//! ```rust,ignore
//! use bsv_rs::transaction::{ArcBroadcaster, Broadcaster, Transaction};
//!
//! #[tokio::main]
//! async fn main() {
//!     let broadcaster = ArcBroadcaster::new("https://arc.gorillapool.io", None).unwrap();
//!     let tx = Transaction::from_hex("...").unwrap();
//!
//!     match broadcaster.broadcast(&tx).await {
//!         Ok(response) => println!("Broadcast success: {}", response.txid),
//!         Err(failure) => println!("Broadcast failed: {}", failure.description),
//!     }
//! }
//! ```
//!
//! # Reference
//!
//! - [ARC Documentation](https://github.com/bitcoin-sv/arc)
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]
#![allow(
    deprecated,
    reason = "the module defines the deprecated items; its own uses of them are not callers"
)]

#[cfg(feature = "http")]
use crate::util::json;
use async_trait::async_trait;
use std::fmt;

#[cfg(feature = "http")]
use crate::transaction::broadcasters::request;
#[cfg(feature = "http")]
use crate::transaction::broadcasters::transport_fault as fault;
use crate::transaction::endpoint_text::{bounded_endpoint_text, bounded_key_text};
use crate::transaction::{BroadcastResult, Broadcaster, Transaction};

/// The refusal of an ARC URL that is empty, longer than 2048 UTF-8 bytes or
/// holds a control character, the reference constructor's words
/// (`ts-stack@57c5f13` `ARC.ts:206`, `normalizeArcUrl` at
/// `ArcConfigValidation.ts:130-140`; #1066).
const BAD_ARC_URL: &str = "ARC URL must be nonempty bounded text without control characters.";
/// The reference's words for an API key it refuses (`ArcConfigValidation.ts:54-68,106,119`).
const BAD_ARC_API_KEY: &str = "ARC API key must be bounded text without control characters.";

/// The verdict on a 2xx answer and its pieces. Only the `http` broadcast path
/// and the tests use them, so a build without `http` is allowed the dead code.
#[cfg_attr(
    not(feature = "http"),
    allow(dead_code, reason = "used with `http` alone")
)]
mod verdict {
    use serde::Deserialize;
    use serde_json::Value;

    use crate::transaction::broadcasters::acknowledged::{acknowledged_txid, is_txid};
    use crate::transaction::broadcasters::status_word::{
        bounded_text, safe_integer, snapshot_competing_txs, MAX_ARC_STATUS_BYTES,
    };
    use crate::transaction::{
        BroadcastFailure, BroadcastResponse, BroadcastResult, BroadcastStatus, Txid,
    };
    use crate::util::debug_redact::AnswerText;

    /// The `txStatus` words the reference maps to a failure even on an HTTP 2xx
    /// (`ts-stack@edf6e03 packages/sdk/src/transaction/broadcasters/ARC.ts:16-22`).
    const ARC_FAILURE_STATUSES: [&str; 5] = [
        "DOUBLE_SPEND_ATTEMPTED",
        "REJECTED",
        "INVALID",
        "MALFORMED",
        "MINED_IN_STALE_BLOCK",
    ];

    /// The `txStatus` words accepted on a 2xx: the reference's set (`ARC.ts:28-38`)
    /// plus the three non-error states the reference's own spec and go-sdk accept
    /// and the reference's code does not (`specs/broadcast/arc.yaml:407-415` lists
    /// `REQUESTED_BY_NETWORK` as a success status; `go-sdk transaction/broadcaster/arc.go:18-31`
    /// accepts QUEUED, `REQUESTED_BY_NETWORK` and CONFIRMED). Every accepted word is a
    /// hint about the transaction, never evidence (bsv-stack-lean, the tracker);
    /// any other word on a 2xx is an invalid response (`ARC.ts:157-159`).
    const ARC_ACCEPTED_STATUSES: [&str; 12] = [
        "SUCCESS",
        "RECEIVED",
        "QUEUED",
        "STORED",
        "ANNOUNCED_TO_NETWORK",
        "REQUESTED_BY_NETWORK",
        "SENT_TO_NETWORK",
        "ACCEPTED_BY_NETWORK",
        "SEEN_ON_NETWORK",
        "MINED",
        "CONFIRMED",
        "IMMUTABLE",
    ];

    /// Whether `word` is, byte for byte, one of the status words of this
    /// crate's two ARC tables ([`ARC_FAILURE_STATUSES`],
    /// [`ARC_ACCEPTED_STATUSES`]): the words a failure's `code` and `more`'s
    /// `txStatus` may be written as where an answer's text is withheld
    /// (`answer_redacted`, #1671).
    fn arc_status_known(word: &str) -> bool {
        ARC_FAILURE_STATUSES.contains(&word) || ARC_ACCEPTED_STATUSES.contains(&word)
    }

    /// The reference's bounds on the body's words (`ARC.ts:24-26`; the status
    /// word's, with `bounded_text`, shared with Teranode's reading, #1065).
    const MAX_ARC_INFO_BYTES: usize = 8192;

    /// The body of an ARC `POST /v1/tx` answer: the fields of the success envelope
    /// (`arc@e7efc5b internal/api/handler/default.go:489-500`) and of the error
    /// envelope (`status`, `title`, `detail`). Unknown fields are ignored.
    #[derive(Debug, Default, Deserialize)]
    pub(crate) struct ArcTxResponse {
        pub(crate) txid: Option<String>,
        #[serde(rename = "txStatus")]
        pub(crate) tx_status: Option<String>,
        #[serde(rename = "extraInfo")]
        pub(crate) extra_info: Option<String>,
        /// ARC sends `null` here on an ordinary answer (`pkg/api/arc.go:429` has no
        /// `omitempty`); `Option` reads a `null` as absent. Anything else is judged
        /// by `snapshot_competing_txs` (`status_word.rs`).
        #[serde(rename = "competingTxs")]
        pub(crate) competing_txs: Option<Value>,
        /// Any JSON value: the success keeps it as the numeric `arcStatus` when
        /// it is a safe integer (`ARC.ts:124-125`). A non-2xx answer's code is
        /// the HTTP status, not this member.
        pub(crate) status: Option<Value>,
        pub(crate) title: Option<String>,
        pub(crate) detail: Option<String>,
    }

    fn failure(code: &str, txid: Txid, description: &str) -> BroadcastFailure {
        BroadcastFailure {
            status: BroadcastStatus::Error,
            code: code.to_string(),
            txid: Some(txid),
            description: description.to_string(),
            more: None,
        }
    }

    /// The failure on a non-2xx answer: the HTTP status as the `code` whatever
    /// the body holds, so a body that is no ARC envelope leaves it (`ARC.ts:130-145`,
    /// `failedArcResponse`). The body's `detail`, else its `title`, else
    /// `Unknown error` is the description, and its `extraInfo` is `more`.
    pub(crate) fn arc_failure_response(
        status: u16,
        parsed: Result<ArcTxResponse, serde_json::Error>,
        txid: Txid,
    ) -> BroadcastFailure {
        let body = parsed.unwrap_or_default();
        BroadcastFailure {
            status: BroadcastStatus::Error,
            code: status.to_string(),
            txid: Some(txid),
            description: body
                .detail
                .or(body.title)
                .unwrap_or_else(|| "Unknown error".to_string()),
            more: body.extra_info.map(Value::String),
        }
    }

    /// The verdict on an HTTP 2xx answer from ARC: the body's `txStatus` decides,
    /// never the HTTP code (`ts-stack@edf6e03 ARC.ts:110-180`; the module docs).
    /// A failure-set answer's words are written as `shown` decides
    /// (`answer_redacted`); no verdict reads `shown`.
    pub(crate) fn arc_success_verdict(
        body: ArcTxResponse,
        expected_txid: Txid,
        shown: AnswerText,
    ) -> BroadcastResult {
        let invalid =
            |description: &str| failure("ERR_INVALID_RESPONSE", expected_txid, description);

        // ARC.ts:123-128: a missing, empty, oversized or unprintable status word,
        // or an oversized or unprintable extraInfo, is an invalid response.
        let tx_status = match body.tx_status {
            Some(status) if bounded_text(&status, MAX_ARC_STATUS_BYTES, false) => status,
            _ => return Err(invalid("ARC returned invalid transaction status metadata.")),
        };
        let extra_info = match body.extra_info {
            Some(info) if !bounded_text(&info, MAX_ARC_INFO_BYTES, true) => {
                return Err(invalid("ARC returned invalid transaction status metadata."))
            }
            other => other,
        };

        // ARC.ts:129-132: competingTxs, when sent, is a list of distinct txids.
        let competing_txs = match body.competing_txs {
            None => None,
            Some(value) => match snapshot_competing_txs(&value) {
                Some(list) => Some(list),
                None => {
                    return Err(invalid(
                        "ARC returned invalid competing transaction identifiers.",
                    ))
                }
            },
        };

        arc_status_verdict(
            tx_status,
            extra_info,
            competing_txs,
            body.txid.as_deref(),
            body.status.as_ref(),
            expected_txid,
            shown,
        )
    }

    /// The verdict on a 2xx answer once its status metadata is read: the
    /// failure set and the ORPHAN rule, then an unknown word, then the success.
    /// A failure-set answer's words are written as `shown` decides
    /// (`arc_failure`).
    fn arc_status_verdict(
        tx_status: String,
        extra_info: Option<String>,
        competing_txs: Option<Vec<String>>,
        txid: Option<&str>,
        status: Option<&Value>,
        expected_txid: Txid,
        shown: AnswerText,
    ) -> BroadcastResult {
        // ARC.ts:133-155: the failure set and the ORPHAN rule, even on a 2xx.
        let (upper_status, is_orphan) = arc_status_word(&tx_status, extra_info.as_deref());
        if ARC_FAILURE_STATUSES.contains(&upper_status.as_str()) || is_orphan {
            if txid.is_some_and(|echoed| is_txid(echoed) && expected_txid != echoed) {
                return Err(failure(
                    "ERR_TXID_MISMATCH",
                    expected_txid,
                    "ARC returned a failure for another transaction.",
                ));
            }
            return Err(arc_failure(
                tx_status,
                extra_info,
                competing_txs,
                expected_txid,
                shown,
            ));
        }

        // ARC.ts:157-159: a word the reference does not accept is not a success.
        if !ARC_ACCEPTED_STATUSES.contains(&upper_status.as_str()) {
            return Err(failure(
                "ERR_INVALID_RESPONSE",
                expected_txid,
                "ARC returned an unknown transaction status.",
            ));
        }

        // A success answers the submitted transaction's id (`acknowledged`).
        let txid = acknowledged_txid(
            txid,
            expected_txid,
            "ARC acknowledged a transaction other than the submitted transaction.",
        )?;
        // ARC.ts:118-125 at ts-stack@57c5f13: the success carries the status
        // word as ARC wrote it and the body's numeric `status` (#1065); its
        // `message` is `${txStatus} ${extraInfo ?? ''}` trimmed by ECMAScript's
        // `trim` (ARC.ts:121), as the failure's description is (#1161).
        let message = crate::util::js_trim(&format!(
            "{} {}",
            tx_status,
            extra_info.as_deref().unwrap_or("")
        ))
        .to_string();
        Ok(BroadcastResponse {
            status: BroadcastStatus::Success,
            txid,
            message,
            competing_txs,
            tx_status: Some(tx_status),
            arc_status: status.and_then(safe_integer),
        })
    }

    /// The status word in upper case, and whether the word or `extraInfo`
    /// names an orphan.
    fn arc_status_word(tx_status: &str, extra_info: Option<&str>) -> (String, bool) {
        let upper_status = tx_status.to_uppercase();
        let is_orphan = upper_status.contains("ORPHAN")
            || extra_info.is_some_and(|info| info.to_uppercase().contains("ORPHAN"));
        (upper_status, is_orphan)
    }

    /// A failure-set answer's failure: its status word the `code`, what is
    /// written of its words decided by `shown` (`answer_redacted`), the
    /// status word written there only where it is one of
    /// [`arc_status_known`]'s.
    fn arc_failure(
        tx_status: String,
        extra_info: Option<String>,
        competing_txs: Option<Vec<String>>,
        expected_txid: Txid,
        shown: AnswerText,
    ) -> BroadcastFailure {
        let (description, more) = arc_failure_text(&tx_status, extra_info, competing_txs);
        let failure = BroadcastFailure {
            status: BroadcastStatus::Error,
            code: tx_status,
            txid: Some(expected_txid),
            description,
            more: (!more.is_empty()).then_some(Value::Object(more)),
        };
        crate::transaction::broadcasters::answer_redacted(failure, shown, Some(arc_status_known))
    }

    /// A failure-set answer's description and its `more` members.
    fn arc_failure_text(
        tx_status: &str,
        extra_info: Option<String>,
        competing_txs: Option<Vec<String>>,
    ) -> (String, serde_json::Map<String, Value>) {
        // ARC.ts:95 (ts-stack@57c5f130): `${txStatus} ${extraInfo ?? ''}`
        // .trim(), so the word is trimmed by ECMAScript's `trim` with
        // `extraInfo` absent too.
        let description = crate::util::js_trim(&format!(
            "{} {}",
            tx_status,
            extra_info.as_deref().unwrap_or("")
        ))
        .to_string();
        let mut more = serde_json::Map::new();
        if let Some(info) = extra_info.filter(|info| !info.is_empty()) {
            more.insert("extraInfo".to_string(), Value::String(info));
        }
        if let Some(list) = competing_txs {
            more.insert(
                "competingTxs".to_string(),
                Value::Array(list.into_iter().map(Value::String).collect()),
            );
        }
        (description, more)
    }
}

/// ARC broadcaster configuration.
#[deprecated(
    since = "0.9.0",
    note = "ARC is deprecated; ARCade is the standard, published as BSV Broadcaster (github.com/bsv-blockchain/broadcaster)"
)]
#[derive(Clone)] // Debug redacts the key (credential_debug.rs)
pub struct ArcConfig {
    /// ARC API URL (default `https://arc.gorillapool.io`, the reference's
    /// default host; any ARC service's URL is passed here)
    pub url: String,
    /// API key for authentication (optional)
    pub api_key: Option<String>,
    /// Request timeout in milliseconds
    pub timeout_ms: u64,
}

/// The default ARC host: the reference's default broadcaster's mainnet host
/// (`ts-stack@57c5f130` `DefaultBroadcaster.ts:9`). The host named here until
/// #1506 answered `410 Gone` on its `/v1/policy` and `/v1/health` paths when
/// read on 2026-12-09, its service shut down.
const DEFAULT_ARC_URL: &str = "https://arc.gorillapool.io";

impl Default for ArcConfig {
    fn default() -> Self {
        Self {
            url: DEFAULT_ARC_URL.to_string(),
            api_key: None,
            timeout_ms: 30_000,
        }
    }
}

/// ARC broadcaster implementation.
///
/// Broadcasts transactions to the BSV network through an ARC service.
/// Deprecated since 0.9.0: ARC is deprecated, ARCade is the standard
/// (bsv-rs#350); its `Default` (`https://arc.gorillapool.io`, the reference's
/// default host, #1506) is deprecated with the type, a trait impl carrying no
/// `#[deprecated]` of its own.
///
/// # Example
///
/// ```rust,ignore
/// use bsv_rs::transaction::{ArcBroadcaster, Broadcaster};
///
/// // Create with default URL
/// let broadcaster = ArcBroadcaster::default();
///
/// // Or with custom configuration
/// let broadcaster = ArcBroadcaster::new(
///     "https://arc.gorillapool.io",
///     Some("your-api-key".to_string())
/// ).unwrap();
/// ```
#[deprecated(
    since = "0.9.0",
    note = "ARC is deprecated; ARCade is the standard, published as BSV Broadcaster (github.com/bsv-blockchain/broadcaster)"
)]
pub struct ArcBroadcaster {
    config: ArcConfig,
    /// The client and the cap on the service's response body before it is
    /// buffered (default 8 MiB); the cap changed with
    /// [`Self::with_max_response_bytes`].
    #[cfg(feature = "http")]
    http: request::Outward,
}

// The configuration through its redacting `Debug` (`credential_debug.rs`); the HTTP
// client is not printed.
impl fmt::Debug for ArcBroadcaster {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ArcBroadcaster")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl Default for ArcBroadcaster {
    fn default() -> Self {
        Self::holding(ArcConfig::default())
    }
}

impl ArcBroadcaster {
    /// Create a new ARC broadcaster.
    ///
    /// # Arguments
    ///
    /// * `url` - The ARC API URL
    /// * `api_key` - Optional API key for authentication
    ///
    /// # Errors
    ///
    /// A URL that is empty, longer than 2048 UTF-8 bytes or holds a control
    /// character (U+0000 to U+001F, U+007F to U+009F) is refused as
    /// `Error::TransactionError`, in the reference constructor's words (#1066);
    /// then an API key longer than 16 KiB of UTF-8 or holding a control
    /// character, `ARC API key must be bounded text without control
    /// characters.` (the empty key passes). Every other URL text is held as
    /// given, a text that is no URL among them, as the reference holds it.
    #[deprecated(
        since = "0.9.0",
        note = "ARC is deprecated; ARCade is the standard, published as BSV Broadcaster (github.com/bsv-blockchain/broadcaster)"
    )]
    pub fn new(url: &str, api_key: Option<String>) -> crate::Result<Self> {
        Self::with_config(ArcConfig {
            url: url.to_string(),
            api_key,
            ..Default::default()
        })
    }

    /// Create with full configuration.
    ///
    /// # Errors
    ///
    /// The configuration's `url` is judged as [`ArcBroadcaster::new`] judges
    /// it, and then its `api_key` as `new` judges its key (#1066).
    #[deprecated(
        since = "0.9.0",
        note = "ARC is deprecated; ARCade is the standard, published as BSV Broadcaster (github.com/bsv-blockchain/broadcaster)"
    )]
    pub fn with_config(config: ArcConfig) -> crate::Result<Self> {
        bounded_endpoint_text(&config.url, BAD_ARC_URL)?;
        if let Some(key) = &config.api_key {
            bounded_key_text(key, BAD_ARC_API_KEY)?;
        }
        Ok(Self::holding(config))
    }

    /// The configuration held as given: the `Default`'s, whose URL passes.
    fn holding(config: ArcConfig) -> Self {
        Self {
            config,
            #[cfg(feature = "http")]
            http: request::Outward::new(),
        }
    }

    /// Set the cap on the configured service's response body before it is
    /// buffered (default 8 MiB, the reference's `maxResponseBytes`).
    ///
    /// The body is read with a `Content-Length` pre-check then chunk by chunk,
    /// and a response past the bound is refused with a broadcast failure before
    /// it is buffered. Zero, and a value above JavaScript's maximum safe
    /// integer (2^53 - 1), are refused as [`crate::Error::TransactionError`], as
    /// the reference's http client throws `RangeError`.
    ///
    /// # Errors
    ///
    /// `Error::TransactionError` for zero or a value above 2^53 - 1.
    #[cfg(feature = "http")]
    pub fn with_max_response_bytes(mut self, max_response_bytes: usize) -> crate::Result<Self> {
        self.http.set_cap(max_response_bytes)?;
        Ok(self)
    }

    /// Get the configured URL.
    #[must_use]
    pub fn url(&self) -> &str {
        &self.config.url
    }

    /// Get the configured API key.
    #[must_use]
    pub fn api_key(&self) -> Option<&str> {
        self.config.api_key.as_deref()
    }
}

#[async_trait]
impl Broadcaster for ArcBroadcaster {
    #[cfg(feature = "http")]
    async fn broadcast(&self, tx: &Transaction) -> BroadcastResult {
        let url = format!("{}/v1/tx", self.config.url);
        self.submit_to(&url, tx).await
    }

    #[cfg(not(feature = "http"))]
    async fn broadcast(&self, tx: &Transaction) -> BroadcastResult {
        Err(super::http_not_enabled(tx))
    }
}

#[cfg(feature = "http")]
impl ArcBroadcaster {
    /// The broadcast of `tx` to `url`, its failure as the service worded it,
    /// those words written as the answer's decision says
    /// (`answer_redacted`).
    async fn submit_to(&self, url: &str, tx: &Transaction) -> BroadcastResult {
        use serde::Serialize;

        #[derive(Serialize)]
        struct ArcRequest {
            #[serde(rename = "rawTx")]
            raw_tx: String,
        }

        let raw_tx = tx.to_hex();
        let txid = tx.txid();

        let request = self
            .http
            .post(url)
            .header("Content-Type", "application/json")
            .json(&ArcRequest { raw_tx });
        let request = request::with_bearer(request, self.config.api_key.as_deref());

        let (status_code, bytes, shown) = self
            .http
            .submit(
                request,
                self.config.timeout_ms,
                txid,
                "Failed to parse response",
                url,
            )
            .await?;
        let parsed = json::from_slice::<verdict::ArcTxResponse>(&bytes);
        if status_code.is_success() {
            let body = parsed.map_err(|e| {
                fault::broadcast_parse_error(txid, "Failed to parse response", &e.to_string())
            })?;
            verdict::arc_success_verdict(body, txid, shown)
        } else {
            // The HTTP status is the code whatever the body holds (the module docs).
            Err(super::answer_redacted(
                verdict::arc_failure_response(status_code.as_u16(), parsed, txid),
                shown,
                None,
            ))
        }
    }
}

#[cfg(test)]
#[path = "arc_tests.rs"]
mod unit_tests;
