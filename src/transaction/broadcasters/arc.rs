//! ARC (Avalanche Relay Client) Broadcaster
//!
//! Implements the [`Broadcaster`] trait for the ARC network.
//!
//! ARC is TAAL's transaction processing service that provides reliable
//! transaction broadcasting with callback notifications.
//!
//! # Deprecated
//!
//! [`ArcBroadcaster`] and [`ArcConfig`] are deprecated since 0.9.0 (bsv-rs#350,
//! the owner's word of 2026-10-27: "arc is just deprecated, arcade is the
//! standard") and are nowhere a default. The reference keeps ARC undeprecated
//! and as its default broadcaster (`ts-stack@edf6e03`
//! `DefaultBroadcaster.ts:1-12`); this crate diverges under that word. The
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
//!   are a [`BroadcastFailure`] whose `code` is the status word, whose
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
//!   and whose `competing_txs` are ARC's, normalized to lower case.
//!
//! Before 0.3.34 every 2xx was a success with the status word as its message,
//! so a wallet recorded as accepted a transaction the node refused.
//!
//! Before the body is read, the status is asked for a transport fault
//! (Calhooon/bsv-rs#87): a 429, or a 503 with `Retry-After`, is `RATE_LIMITED`
//! with its wait in `more`; a 502, 503 or 504 is `MAY_HAVE_BEEN_RECEIVED`; a
//! failure to send is `NEVER_SENT` or `MAY_HAVE_BEEN_RECEIVED`
//! ([`BroadcastFailure::transport_fault`]). None is a verdict on the
//! transaction.
//!
//! # Example
//!
//! ```rust,ignore
//! use bsv_rs::transaction::{ArcBroadcaster, Broadcaster, Transaction};
//!
//! #[tokio::main]
//! async fn main() {
//!     let broadcaster = ArcBroadcaster::new("https://arc.taal.com", None).unwrap();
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

// The module defines the deprecated items; its own uses of them are not callers.
#![allow(deprecated)]

use async_trait::async_trait;

#[cfg(feature = "http")]
use crate::transaction::broadcasters::transport_fault as fault;
use crate::transaction::endpoint_text::{bounded_endpoint_text, bounded_key_text};
use crate::transaction::{
    BroadcastFailure, BroadcastResult, BroadcastStatus, Broadcaster, Transaction,
};

/// The refusal of an ARC URL that is empty, longer than 2048 UTF-8 bytes or
/// holds a control character, the reference constructor's words
/// (`ts-stack@57c5f13` `ARC.ts:206`, `normalizeArcUrl` at
/// `ArcConfigValidation.ts:130-140`; #1066).
const BAD_ARC_URL: &str = "ARC URL must be nonempty bounded text without control characters.";
/// The reference's words for an API key it refuses (`ArcConfigValidation.ts:54-68,106,119`).
const BAD_ARC_API_KEY: &str = "ARC API key must be bounded text without control characters.";

/// The verdict on a 2xx answer and its pieces. Only the `http` broadcast path
/// and the tests use them, so a build without `http` is allowed the dead code.
#[cfg_attr(not(feature = "http"), allow(dead_code))]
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
    /// REQUESTED_BY_NETWORK as a success status; `go-sdk transaction/broadcaster/arc.go:18-31`
    /// accepts QUEUED, REQUESTED_BY_NETWORK and CONFIRMED). Every accepted word is a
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
        /// Any JSON value: the success keeps it when it is a safe integer
        /// (`ARC.ts:124-125`), a failure names it as its code
        /// (`failedArcResponse`, `ARC.ts:135-139`).
        pub(crate) status: Option<Value>,
        pub(crate) title: Option<String>,
        pub(crate) detail: Option<String>,
    }

    /// A non-2xx answer's code: its `status` when that is a bounded word or a
    /// safe integer, as `failedArcResponse` reads it (`ARC.ts:135-139`, whose
    /// `ERR_UNKNOWN` is `UNKNOWN` here, as before).
    pub(crate) fn failure_code(status: Option<&Value>) -> String {
        match status {
            Some(Value::String(word)) if bounded_text(word, MAX_ARC_STATUS_BYTES, false) => {
                word.clone()
            }
            Some(value) => {
                safe_integer(value).map_or_else(|| "UNKNOWN".to_string(), |n| n.to_string())
            }
            None => "UNKNOWN".to_string(),
        }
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

    /// The verdict on an HTTP 2xx answer from ARC: the body's `txStatus` decides,
    /// never the HTTP code (`ts-stack@edf6e03 ARC.ts:110-180`; the module docs).
    pub(crate) fn arc_success_verdict(body: ArcTxResponse, expected_txid: Txid) -> BroadcastResult {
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

        // ARC.ts:133-155: the failure set and the ORPHAN rule, even on a 2xx.
        let upper_status = tx_status.to_uppercase();
        let is_orphan = upper_status.contains("ORPHAN")
            || extra_info
                .as_deref()
                .is_some_and(|info| info.to_uppercase().contains("ORPHAN"));
        if ARC_FAILURE_STATUSES.contains(&upper_status.as_str()) || is_orphan {
            if body
                .txid
                .as_deref()
                .is_some_and(|echoed| is_txid(echoed) && expected_txid != echoed)
            {
                return Err(failure(
                    "ERR_TXID_MISMATCH",
                    expected_txid,
                    "ARC returned a failure for another transaction.",
                ));
            }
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
            return Err(BroadcastFailure {
                status: BroadcastStatus::Error,
                code: tx_status,
                txid: Some(expected_txid),
                description,
                more: if more.is_empty() {
                    None
                } else {
                    Some(Value::Object(more))
                },
            });
        }

        // ARC.ts:157-159: a word the reference does not accept is not a success.
        if !ARC_ACCEPTED_STATUSES.contains(&upper_status.as_str()) {
            return Err(invalid("ARC returned an unknown transaction status."));
        }

        // A success answers the submitted transaction's id (`acknowledged`).
        let txid = acknowledged_txid(
            body.txid.as_deref(),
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
            arc_status: body.status.as_ref().and_then(safe_integer),
        })
    }
}

/// ARC broadcaster configuration.
#[deprecated(
    since = "0.9.0",
    note = "ARC is deprecated; ARCade is the standard (the owner's word of 2026-10-27)"
)]
#[derive(Clone)] // Debug redacts the key (credential_debug.rs)
pub struct ArcConfig {
    /// ARC API URL (e.g., `https://arc.taal.com`)
    pub url: String,
    /// API key for authentication (optional)
    pub api_key: Option<String>,
    /// Request timeout in milliseconds
    pub timeout_ms: u64,
}

impl Default for ArcConfig {
    fn default() -> Self {
        Self {
            url: "https://arc.taal.com".to_string(),
            api_key: None,
            timeout_ms: 30_000,
        }
    }
}

/// ARC broadcaster implementation.
///
/// Broadcasts transactions to the BSV network via TAAL's ARC service.
/// Deprecated since 0.9.0: ARC is deprecated, ARCade is the standard
/// (bsv-rs#350); its `Default` (`https://arc.taal.com`) is deprecated with the
/// type, a trait impl carrying no `#[deprecated]` of its own.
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
///     "https://arc.taal.com",
///     Some("your-api-key".to_string())
/// ).unwrap();
/// ```
#[deprecated(
    since = "0.9.0",
    note = "ARC is deprecated; ARCade is the standard (the owner's word of 2026-10-27)"
)]
pub struct ArcBroadcaster {
    config: ArcConfig,
    #[cfg(feature = "http")]
    client: reqwest::Client,
    /// The cap on the configured service's response body before it is buffered
    /// (default 8 MiB); changed with [`Self::with_max_response_bytes`].
    #[cfg(feature = "http")]
    max_response_bytes: usize,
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
        note = "ARC is deprecated; ARCade is the standard (the owner's word of 2026-10-27)"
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
        note = "ARC is deprecated; ARCade is the standard (the owner's word of 2026-10-27)"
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
            client: crate::outward_client::outward_client(),
            #[cfg(feature = "http")]
            max_response_bytes:
                crate::transaction::broadcasters::http_response::DEFAULT_MAX_RESPONSE_BYTES,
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
    #[cfg(feature = "http")]
    pub fn with_max_response_bytes(mut self, max_response_bytes: usize) -> crate::Result<Self> {
        self.max_response_bytes =
            crate::transaction::broadcasters::http_response::validate_max(max_response_bytes)
                .map_err(|m| crate::Error::TransactionError(m.to_string()))?;
        Ok(self)
    }

    /// Get the configured URL.
    pub fn url(&self) -> &str {
        &self.config.url
    }

    /// Get the configured API key.
    pub fn api_key(&self) -> Option<&str> {
        self.config.api_key.as_deref()
    }
}

#[async_trait]
impl Broadcaster for ArcBroadcaster {
    #[cfg(feature = "http")]
    async fn broadcast(&self, tx: &Transaction) -> BroadcastResult {
        use serde::Serialize;

        #[derive(Serialize)]
        struct ArcRequest {
            #[serde(rename = "rawTx")]
            raw_tx: String,
        }

        let url = format!("{}/v1/tx", self.config.url);
        let raw_tx = tx.to_hex();
        let txid = tx.txid();

        let mut request = self
            .client
            .post(&url)
            .header("Content-Type", "application/json")
            .json(&ArcRequest { raw_tx });

        if let Some(ref api_key) = self.config.api_key {
            request = request.header("Authorization", format!("Bearer {api_key}"));
        }

        let response = request
            .timeout(std::time::Duration::from_millis(self.config.timeout_ms))
            .send()
            .await
            .map_err(|e| fault::send_failure(&e, txid))?;

        // The status before the body: a fault is not the service's word
        let response = fault::answered(response, txid, self.max_response_bytes).await?;
        let status_code = response.status();
        // Bound the body before buffering it: an over-bound answer is refused.
        let bytes = crate::transaction::broadcasters::http_response::bounded_body(
            response,
            self.max_response_bytes,
            || fault::broadcast_body_too_large(txid, self.max_response_bytes),
            |e| fault::body_failure(&e, txid, "Failed to parse response"),
        )
        .await?;
        let body: verdict::ArcTxResponse = serde_json::from_slice(&bytes).map_err(|e| {
            fault::broadcast_parse_error(txid, "Failed to parse response", &e.to_string())
        })?;

        if status_code.is_success() {
            verdict::arc_success_verdict(body, txid)
        } else {
            Err(BroadcastFailure {
                status: BroadcastStatus::Error,
                code: verdict::failure_code(body.status.as_ref()),
                txid: Some(txid),
                description: body
                    .detail
                    .or(body.title)
                    .unwrap_or_else(|| "Unknown error".to_string()),
                more: body.extra_info.map(serde_json::Value::String),
            })
        }
    }

    #[cfg(not(feature = "http"))]
    async fn broadcast(&self, tx: &Transaction) -> BroadcastResult {
        Err(BroadcastFailure {
            status: BroadcastStatus::Error,
            code: "NO_HTTP".to_string(),
            txid: Some(tx.txid()),
            description: "HTTP feature not enabled. Add 'http' feature to Cargo.toml".to_string(),
            more: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::verdict::ArcTxResponse;
    use super::*;
    use crate::transaction::Txid;

    /// The verdict for the transaction whose id is `expected`'s text.
    fn arc_success_verdict(body: ArcTxResponse, expected: &str) -> BroadcastResult {
        super::verdict::arc_success_verdict(body, Txid::from_hex(expected).unwrap())
    }
    use serde_json::Value;

    const TXID: &str = "4d76b00f29e480e0a933cef9d9ffe303d6ab919e2cdb265dd2cea41089baa85a";

    fn body(json: Value) -> ArcTxResponse {
        serde_json::from_value(json).expect("an ARC body")
    }

    #[test]
    fn test_arc_config_default() {
        let config = ArcConfig::default();
        assert_eq!(config.url, "https://arc.taal.com");
        assert!(config.api_key.is_none());
        assert_eq!(config.timeout_ms, 30_000);
    }

    #[test]
    fn test_arc_broadcaster_new() {
        let broadcaster =
            ArcBroadcaster::new("https://custom.arc.com", Some("api_key".to_string())).unwrap();
        assert_eq!(broadcaster.url(), "https://custom.arc.com");
        assert_eq!(broadcaster.api_key(), Some("api_key"));
    }

    #[test]
    fn test_arc_broadcaster_default() {
        let broadcaster = ArcBroadcaster::default();
        assert_eq!(broadcaster.url(), "https://arc.taal.com");
        assert!(broadcaster.api_key().is_none());
    }

    /// `new` and `Default` carry `ArcConfig::default`'s figures, so each lives
    /// in one place (#1044; both doors build from the config since #1066).
    #[test]
    fn new_and_default_carry_the_configs_default_figures_1044() {
        let expected = ArcConfig::default();
        let default = ArcBroadcaster::default();
        assert_eq!(default.config.url, expected.url);
        assert_eq!(default.config.api_key, expected.api_key);
        assert_eq!(default.config.timeout_ms, expected.timeout_ms);
        let new = ArcBroadcaster::new("https://custom.arc.invalid", Some("k".to_string())).unwrap();
        assert_eq!(new.config.url, "https://custom.arc.invalid");
        assert_eq!(new.config.api_key.as_deref(), Some("k"));
        assert_eq!(new.config.timeout_ms, expected.timeout_ms);
    }

    #[test]
    fn test_arc_broadcaster_with_config() {
        let config = ArcConfig {
            url: "https://test.arc.com".to_string(),
            api_key: Some("test-key".to_string()),
            timeout_ms: 60_000,
        };
        let broadcaster = ArcBroadcaster::with_config(config).unwrap();
        assert_eq!(broadcaster.url(), "https://test.arc.com");
        assert_eq!(broadcaster.api_key(), Some("test-key"));
    }

    // The verdict on a 2xx (bsv-stack-lean #35, P0-2).

    #[test]
    fn a_rejected_tx_status_on_an_http_2xx_is_a_failure_with_the_status_as_code() {
        let verdict = arc_success_verdict(
            body(serde_json::json!({
                "txid": TXID, "txStatus": "REJECTED", "extraInfo": "insufficient fee",
                "competingTxs": null, "status": 200, "title": "OK"
            })),
            TXID,
        );
        let failure = verdict.expect_err("REJECTED on HTTP 200 is a failure");
        assert_eq!(failure.status, BroadcastStatus::Error);
        assert_eq!(failure.code, "REJECTED");
        assert_eq!(failure.description, "REJECTED insufficient fee");
        assert_eq!(failure.txid, Some(Txid::from_hex(TXID).unwrap()));
        assert_eq!(
            failure.more,
            Some(serde_json::json!({"extraInfo": "insufficient fee"}))
        );
    }

    #[test]
    fn a_failure_description_is_trimmed_of_a_byte_order_mark_1161() {
        // `ARC.ts:95`: `${txStatus} ${extraInfo}`.trim(), ECMAScript's trim,
        // which removes U+FEFF where `str::trim` keeps it.
        let verdict = arc_success_verdict(
            body(
                serde_json::json!({"txid": TXID, "txStatus": "REJECTED", "extraInfo": "\u{feff}"}),
            ),
            TXID,
        );
        let failure = verdict.expect_err("REJECTED on HTTP 200 is a failure");
        assert_eq!(failure.description, "REJECTED");
    }

    #[test]
    fn a_failure_description_without_extra_info_is_trimmed_1161() {
        // `ARC.ts:95`: `${txStatus} ${extraInfo ?? ''}`.trim() trims the word
        // itself when `extraInfo` is absent; the `code` is the word as written.
        for word in [
            "\u{feff}SEEN_IN_ORPHAN_MEMPOOL",
            " SEEN_IN_ORPHAN_MEMPOOL\u{feff}",
        ] {
            let verdict = arc_success_verdict(
                body(serde_json::json!({"txid": TXID, "txStatus": word})),
                TXID,
            );
            let failure = verdict.expect_err("an orphan word on HTTP 200 is a failure");
            assert_eq!(failure.code, word);
            assert_eq!(failure.description, "SEEN_IN_ORPHAN_MEMPOOL");
        }
    }

    #[test]
    fn a_2xx_with_no_tx_status_is_a_failure_not_a_success() {
        let verdict = arc_success_verdict(
            body(serde_json::json!({"txid": TXID, "status": 200, "title": "OK"})),
            TXID,
        );
        let failure = verdict.expect_err("no txStatus is no verdict");
        assert_eq!(failure.code, "ERR_INVALID_RESPONSE");
        assert_eq!(
            failure.description,
            "ARC returned invalid transaction status metadata."
        );
    }

    #[test]
    fn double_spend_attempted_carries_the_competing_txs_into_the_failure() {
        let competitor = "F67CFB4C12B221AB1B5FEF6FDB5A72F82EBC6AAD8F28C6D0E5427043A2C5B0A9";
        let verdict = arc_success_verdict(
            body(serde_json::json!({
                "txid": TXID, "txStatus": "DOUBLE_SPEND_ATTEMPTED", "extraInfo": "",
                "competingTxs": [competitor], "status": 200, "title": "OK"
            })),
            TXID,
        );
        let failure = verdict.expect_err("DOUBLE_SPEND_ATTEMPTED on HTTP 200 is a failure");
        assert_eq!(failure.code, "DOUBLE_SPEND_ATTEMPTED");
        assert_eq!(failure.description, "DOUBLE_SPEND_ATTEMPTED");
        assert_eq!(
            failure.more,
            Some(serde_json::json!({"competingTxs": [competitor.to_ascii_lowercase()]}))
        );
    }

    #[test]
    fn an_accepted_tx_status_is_a_success_whose_message_is_the_status_word_and_extra_info() {
        let verdict = arc_success_verdict(
            body(serde_json::json!({
                "txid": TXID, "txStatus": "SEEN_ON_NETWORK", "extraInfo": "extra info",
                "competingTxs": null, "status": 200, "title": "OK"
            })),
            TXID,
        );
        let response = verdict.expect("SEEN_ON_NETWORK is a success");
        assert_eq!(response.status, BroadcastStatus::Success);
        assert_eq!(response.txid, TXID);
        assert_eq!(response.message, "SEEN_ON_NETWORK extra info");
        assert!(response.competing_txs.is_none());
    }

    /// `ARC.ts:121` at ts-stack@57c5f13: the success's `message` is
    /// `${txStatus} ${extraInfo ?? ''}` trimmed by ECMAScript's `trim`, so a
    /// U+FEFF or other white space ending the `extraInfo` is trimmed (a U+0085,
    /// the one character the two trims part on, is a control character the
    /// bound refuses first), and with no `extraInfo` the word alone (the word itself is matched
    /// untrimmed, `ARC.ts:78`, so only an exact word reaches it; #1161).
    #[test]
    fn an_accepted_success_message_is_trimmed_as_ecmascript_trims_it_1161() {
        for (status, extra, message) in [
            ("MINED", None, "MINED"),
            ("MINED", Some("\u{feff}"), "MINED"),
            ("MINED", Some(" \u{3000}"), "MINED"),
            ("SEEN_ON_NETWORK", Some(""), "SEEN_ON_NETWORK"),
            ("STORED", Some("queued \u{feff}"), "STORED queued"),
            ("STORED", Some("queued\u{2028}"), "STORED queued"),
        ] {
            let mut json = serde_json::json!({"txid": TXID, "txStatus": status});
            if let Some(extra) = extra {
                json["extraInfo"] = Value::String(extra.to_string());
            }
            let response = arc_success_verdict(body(json), TXID).expect("an accepted word");
            assert_eq!(response.message, message, "{status:?} {extra:?}");
            assert_eq!(response.tx_status.as_deref(), Some(status));
        }
    }

    /// Every recorded body of `tests/vectors/arc_tx_status_verdicts.json`, the
    /// same vector the HTTP test serves through wiremock, replayed through the
    /// verdict alone.
    #[test]
    fn the_recorded_arc_bodies_replay_through_the_verdict() {
        let vectors: Value = serde_json::from_str(include_str!(
            "../../../tests/vectors/arc_tx_status_verdicts.json"
        ))
        .expect("the vector parses");
        let txid = vectors["txid"].as_str().expect("txid");
        let cases = vectors["cases"].as_array().expect("cases");
        assert!(!cases.is_empty());

        let mut mismatches = Vec::new();
        for case in cases {
            let name = case["name"].as_str().expect("name");
            let http_status = case["http_status"].as_u64().expect("http_status");
            assert!(
                (200..300).contains(&http_status),
                "{name}: the verdict judges 2xx answers only"
            );
            let expect = &case["expect"];
            let verdict = arc_success_verdict(body(case["body"].clone()), txid);
            let why = match (expect["result"].as_str(), &verdict) {
                (Some("success"), Ok(response)) => {
                    let competing: Option<Vec<String>> =
                        expect["competing_txs"].as_array().map(|list| {
                            list.iter()
                                .map(|v| v.as_str().unwrap().to_string())
                                .collect()
                        });
                    if response.txid != txid
                        || Some(response.message.as_str()) != expect["message"].as_str()
                        || response.competing_txs != competing
                    {
                        Some(format!("success differs: {:?}", response))
                    } else {
                        None
                    }
                }
                (Some("failure"), Err(failure)) => {
                    let more = if expect["more"].is_null() {
                        None
                    } else {
                        Some(expect["more"].clone())
                    };
                    if Some(failure.code.as_str()) != expect["code"].as_str()
                        || Some(failure.description.as_str()) != expect["description"].as_str()
                        || failure.txid.map(|id| id.to_string()).as_deref() != Some(txid)
                        || failure.more != more
                    {
                        Some(format!("failure differs: {:?}", failure))
                    } else {
                        None
                    }
                }
                (expected, got) => Some(format!("expected {:?}, got {:?}", expected, got)),
            };
            if let Some(why) = why {
                mismatches.push(format!("  {name}: {why}"));
            }
        }
        assert!(
            mismatches.is_empty(),
            "{} of {} recorded bodies get the wrong verdict:\n{}",
            mismatches.len(),
            cases.len(),
            mismatches.join("\n")
        );
    }
}
