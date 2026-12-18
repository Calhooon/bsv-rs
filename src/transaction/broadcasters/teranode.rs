//! Teranode Broadcaster
//!
//! Implements the [`Broadcaster`] trait for Teranode's transaction processing service.
//!
//! Teranode accepts transactions in Extended Format (EF/BRC-30) as raw binary data,
//! which is more efficient than the JSON format used by ARC.
//!
//! # Example
//!
//! ```rust,ignore
//! use bsv_rs::transaction::{TeranodeBroadcaster, Broadcaster, Transaction};
//!
//! #[tokio::main]
//! async fn main() {
//!     let broadcaster = TeranodeBroadcaster::new("https://teranode.example.com", None).unwrap();
//!     let tx = Transaction::from_hex("...").unwrap();
//!
//!     match broadcaster.broadcast(&tx).await {
//!         Ok(response) => println!("Broadcast success: {}", response.txid),
//!         Err(failure) => println!("Broadcast failed: {}", failure.description),
//!     }
//! }
//! ```
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use async_trait::async_trait;
use serde_json::Value;
use std::fmt;

#[cfg(feature = "http")]
use crate::transaction::broadcasters::request;
#[cfg(feature = "http")]
use crate::transaction::broadcasters::status_word;
use crate::transaction::endpoint_text::bounded_endpoint_text;
#[cfg(feature = "http")]
use crate::transaction::BroadcastResponse;
use crate::transaction::{
    BroadcastFailure, BroadcastResult, BroadcastStatus, Broadcaster, Transaction, Txid,
};

/// The refusal of a Teranode URL that is empty, longer than 2048 UTF-8 bytes
/// or holds a control character, the reference constructor's words
/// (`ts-stack@57c5f13` `Teranode.ts:34-35`, `normalizeBroadcasterUrl` at
/// `BroadcasterValidation.ts:104-114`; #1066).
const BAD_TERANODE_URL: &str =
    "Teranode URL must be nonempty bounded text without control characters.";

/// The `txStatus` words the reference maps to a failure even on an HTTP 2xx
/// (`ts-stack@57c5f13` `packages/sdk/src/transaction/broadcasters/BroadcasterValidation.ts:7-13`,
/// the `ARC_ERROR_STATUSES` that `Teranode.ts` imports).
#[cfg_attr(
    not(feature = "http"),
    allow(dead_code, reason = "used with `http` alone")
)]
const ARC_FAILURE_STATUSES: [&str; 5] = [
    "DOUBLE_SPEND_ATTEMPTED",
    "REJECTED",
    "INVALID",
    "MALFORMED",
    "MINED_IN_STALE_BLOCK",
];

/// The reference's bound on an `extraInfo` text
/// (`BroadcasterValidation.ts:15`, `MAX_ARC_INFO_BYTES`).
#[cfg_attr(
    not(feature = "http"),
    allow(dead_code, reason = "used with `http` alone")
)]
const MAX_ARC_INFO_BYTES: usize = 8192;

/// The failure a Teranode 2xx body names, or `None` when it names none, as the
/// reference's head reads a rejection in a 2xx body (`Teranode.ts:100-135` at
/// `ts-stack@57c5f13`). `members` are a 2xx body's members, read once by
/// `status_word::teranode_status_members`, whose bounded `txStatus` is
/// `status_word` (read with `arc_status` and `competing_txs` by
/// `status_word::teranode_fields_of`); this reads the same members' `txid` and
/// `extraInfo` to decide:
///
/// - a well-formed echoed `txid` naming another transaction is
///   `ERR_TXID_MISMATCH` (read before the failure set, as the reference does);
/// - a `txStatus` in the ARC failure set, or one naming an orphan (read on the
///   status word alone, never `extraInfo`, unlike ARC; the word trimmed by
///   ECMAScript's `trim`, U+FEFF included, and upper-cased), is a failure whose
///   `code` is the word, whose `description` is the word and its `extraInfo`,
///   and whose `more` carries the word, the number and the competing list as
///   they were read, what is written of them decided by `shown`
///   (`answer_redacted`, the word written there only where it is one of
///   [`ARC_FAILURE_STATUSES`]);
/// - any other body (an unknown or accepted word, a missing or unreadable
///   member) names no failure: the caller keeps its success.
#[cfg_attr(
    not(feature = "http"),
    allow(dead_code, reason = "used with `http` alone")
)]
fn teranode_rejection(
    members: &serde_json::Map<String, Value>,
    status_word: &str,
    arc_status: Option<i64>,
    competing_txs: Option<&[String]>,
    expected_txid: Txid,
    shown: crate::util::debug_redact::AnswerText,
) -> Option<BroadcastFailure> {
    use crate::transaction::broadcasters::acknowledged::is_txid;
    use crate::transaction::broadcasters::status_word::bounded_text;
    use crate::util::js_trim;

    // Teranode.ts:107-115: a well-formed echoed txid naming another
    // transaction is a mismatch, read before the failure set.
    if let Some(echoed) = members.get("txid").and_then(Value::as_str) {
        if is_txid(echoed) && expected_txid != echoed {
            return Some(BroadcastFailure {
                status: BroadcastStatus::Error,
                code: "ERR_TXID_MISMATCH".to_string(),
                txid: None,
                description:
                    "Teranode acknowledged a transaction other than the submitted transaction."
                        .to_string(),
                more: None,
            });
        }
    }

    // Teranode.ts:123-131: the ARC failure set and the ORPHAN rule, read on the
    // status word alone (free text in `extraInfo` must not turn an accepted
    // transaction into a failure, where ARC reads `extraInfo` too).
    let upper = js_trim(status_word).to_uppercase();
    if !ARC_FAILURE_STATUSES.contains(&upper.as_str()) && !upper.contains("ORPHAN") {
        return None;
    }

    // Teranode.ts:116-118: `${txStatus} ${extraInfo}` trimmed by ECMAScript's
    // `trim`, the `extraInfo` kept only when it is bounded text.
    let info = members
        .get("extraInfo")
        .and_then(Value::as_str)
        .filter(|info| bounded_text(info, MAX_ARC_INFO_BYTES, true))
        .unwrap_or("");
    let description = js_trim(&format!("{status_word} {info}")).to_string();

    // Teranode.ts:119-129: `more` carries the word, the body's number and the
    // competing list as they were read.
    let more = teranode_more(status_word, arc_status, competing_txs);
    Some(super::answer_redacted(
        BroadcastFailure {
            status: BroadcastStatus::Error,
            code: status_word.to_string(),
            txid: Some(expected_txid),
            description,
            more: Some(Value::Object(more)),
        },
        shown,
        Some(|word| ARC_FAILURE_STATUSES.contains(&word)),
    ))
}

/// A rejection's `more` members (`Teranode.ts:119-129`).
fn teranode_more(
    status_word: &str,
    arc_status: Option<i64>,
    competing_txs: Option<&[String]>,
) -> serde_json::Map<String, Value> {
    let mut more = serde_json::Map::new();
    more.insert(
        "txStatus".to_string(),
        Value::String(status_word.to_string()),
    );
    if let Some(number) = arc_status {
        more.insert("arcStatus".to_string(), Value::Number(number.into()));
    }
    if let Some(list) = competing_txs {
        more.insert(
            "competingTxs".to_string(),
            Value::Array(list.iter().cloned().map(Value::String).collect()),
        );
    }
    more
}

/// Teranode broadcaster configuration.
///
/// `#[non_exhaustive]` (#843d8c): no struct expression builds one outside the
/// crate, a functional update that names no field included:
///
/// ```compile_fail,E0639
/// fn rebuilt(value: bsv_rs::transaction::TeranodeConfig) -> bsv_rs::transaction::TeranodeConfig {
///     bsv_rs::transaction::TeranodeConfig { ..value }
/// }
/// ```
///
/// ```
/// fn kept(value: bsv_rs::transaction::TeranodeConfig) -> bsv_rs::transaction::TeranodeConfig {
///     value
/// }
/// ```
// Debug redacts the key (credential_debug.rs)
#[derive(Clone)]
#[non_exhaustive]
pub struct TeranodeConfig {
    /// Teranode API URL (no default - must be provided)
    pub url: String,
    /// API key for authentication (optional)
    pub api_key: Option<String>,
    /// Request timeout in milliseconds
    pub timeout_ms: u64,
}

crate::util::non_exhaustive::assert_no_drop!(TeranodeConfig, bsv_rs::transaction::TeranodeConfig);

impl TeranodeConfig {
    /// A configuration for the Teranode API at `url`: no API key and a
    /// timeout of 30,000 ms. The figure lives here alone:
    /// [`TeranodeBroadcaster::new`] builds through this constructor (#1044).
    #[must_use]
    pub fn new(url: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            api_key: None,
            timeout_ms: 30_000,
        }
    }

    /// Sets `api_key`.
    #[must_use]
    pub fn with_api_key(mut self, api_key: Option<String>) -> Self {
        self.api_key = api_key;
        self
    }

    /// Sets `timeout_ms`.
    #[must_use]
    pub fn with_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.timeout_ms = timeout_ms;
        self
    }
}

/// Teranode broadcaster implementation.
///
/// Broadcasts transactions to the BSV network via Teranode's service.
/// Unlike ARC, Teranode accepts Extended Format (EF) binary data.
///
/// A 2xx answers `Ok` unless its body is ARC-style JSON naming a rejection: a
/// `txStatus` in ARC's failure set or naming an orphan, or a `txid` of another
/// transaction, each a [`BroadcastFailure`] (#1161).
///
/// # Example
///
/// ```rust,ignore
/// use bsv_rs::transaction::{TeranodeBroadcaster, Broadcaster};
///
/// let broadcaster = TeranodeBroadcaster::new(
///     "https://teranode.example.com",
///     None
/// )?;
/// ```
pub struct TeranodeBroadcaster {
    config: TeranodeConfig,
    /// The client and the cap on the service's response body before it is
    /// buffered (default 8 MiB); the cap changed with
    /// [`Self::with_max_response_bytes`].
    #[cfg(feature = "http")]
    http: request::Outward,
}

// The configuration through its redacting `Debug` (`credential_debug.rs`); the HTTP
// client is not printed.
impl fmt::Debug for TeranodeBroadcaster {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TeranodeBroadcaster")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl TeranodeBroadcaster {
    /// Create a new Teranode broadcaster.
    ///
    /// # Arguments
    ///
    /// * `url` - The Teranode API URL (required, no default)
    /// * `api_key` - Optional API key for authentication
    ///
    /// # Errors
    ///
    /// A URL that is empty, longer than 2048 UTF-8 bytes or holds a control
    /// character (U+0000 to U+001F, U+007F to U+009F) is refused as
    /// `Error::TransactionError`, in the reference constructor's words (#1066).
    /// Every other text is held as given, a text that is no URL among them,
    /// as the reference holds it; the API key is held as given (the
    /// reference's constructor takes none).
    pub fn new(url: &str, api_key: Option<String>) -> crate::Result<Self> {
        Self::with_config(TeranodeConfig::new(url).with_api_key(api_key))
    }

    /// Create with full configuration.
    ///
    /// # Errors
    ///
    /// The configuration's `url` is judged as [`TeranodeBroadcaster::new`]
    /// judges it (#1066).
    pub fn with_config(config: TeranodeConfig) -> crate::Result<Self> {
        bounded_endpoint_text(&config.url, BAD_TERANODE_URL)?;
        Ok(Self {
            config,
            #[cfg(feature = "http")]
            http: request::Outward::new(),
        })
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
impl Broadcaster for TeranodeBroadcaster {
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
impl TeranodeBroadcaster {
    /// The broadcast of `tx` to `url`, its failure as the service worded it,
    /// those words written as the answer's decision says (`teranode_verdict`).
    async fn submit_to(&self, url: &str, tx: &Transaction) -> BroadcastResult {
        let txid = tx.txid();

        // Serialize to Extended Format (EF) binary
        let ef_bytes = tx.to_ef().map_err(|e| BroadcastFailure {
            status: BroadcastStatus::Error,
            code: "EF_SERIALIZATION_ERROR".to_string(),
            txid: Some(txid),
            description: format!("Failed to serialize transaction to EF format: {e}"),
            more: None,
        })?;

        let request = self
            .http
            .post(url)
            .header("Content-Type", "application/octet-stream")
            .body(ef_bytes);
        let request = request::with_bearer(request, self.config.api_key.as_deref());

        let (status_code, bytes, shown) = self
            .http
            .submit(
                request,
                self.config.timeout_ms,
                txid,
                "Failed to read response",
                url,
            )
            .await?;
        let body = String::from_utf8_lossy(&bytes).into_owned();

        teranode_verdict(body, status_code, txid, shown)
    }
}

/// The verdict on a Teranode answer once its body is read: a 2xx is a success
/// unless its body names a rejection; any other status is a failure. An
/// answer's words in a failure are written as `shown` decides
/// (`debug_redact::AnswerText`).
#[cfg(feature = "http")]
fn teranode_verdict(
    body: String,
    status_code: reqwest::StatusCode,
    txid: Txid,
    shown: crate::util::debug_redact::AnswerText,
) -> BroadcastResult {
    if status_code.is_success() {
        // Teranode.ts:100-121 at ts-stack@57c5f13: an ARC-style body's
        // status word, number and competing list (#1065); a bare 2xx
        // carries none of them.
        let members = status_word::teranode_status_members(&body);
        let (tx_status, arc_status, competing_txs) = members
            .as_ref()
            .map_or((None, None, None), status_word::teranode_fields_of);
        // The reference's head returns a failure when a 2xx body names a
        // rejection (Teranode.ts:100-135 at ts-stack@57c5f13, #1161); an
        // unknown or unreadable body stays a success.
        if let (Some(members), Some(word)) = (members.as_ref(), tx_status.as_deref()) {
            if let Some(failure) = teranode_rejection(
                members,
                word,
                arc_status,
                competing_txs.as_deref(),
                txid,
                shown,
            ) {
                return Err(failure);
            }
        }
        Ok(BroadcastResponse {
            status: BroadcastStatus::Success,
            txid,
            message: if body.is_empty() {
                "Success".to_string()
            } else {
                body
            },
            competing_txs,
            tx_status,
            arc_status,
        })
    } else {
        Err(BroadcastFailure {
            status: BroadcastStatus::Error,
            code: status_code.as_u16().to_string(),
            txid: Some(txid),
            description: if body.is_empty() {
                format!("HTTP {status_code}")
            } else {
                shown.of(&body).into_owned()
            },
            more: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(not(feature = "http"))]
    use crate::transaction::broadcasters::status_word;

    #[test]
    fn test_teranode_broadcaster_new() {
        let broadcaster =
            TeranodeBroadcaster::new("https://teranode.example.com", Some("api_key".to_string()))
                .unwrap();
        assert_eq!(broadcaster.url(), "https://teranode.example.com");
        assert_eq!(broadcaster.api_key(), Some("api_key"));
    }

    #[test]
    fn test_teranode_broadcaster_with_config() {
        let config = TeranodeConfig {
            url: "https://test.teranode.com".to_string(),
            api_key: Some("test-key".to_string()),
            timeout_ms: 60_000,
        };
        let broadcaster = TeranodeBroadcaster::with_config(config).unwrap();
        assert_eq!(broadcaster.url(), "https://test.teranode.com");
        assert_eq!(broadcaster.api_key(), Some("test-key"));
    }

    /// `new` builds through `TeranodeConfig::new`, so its timeout lives in one
    /// place (#1044): `new` wrote its own 30,000 ms beside the config's.
    #[test]
    fn new_carries_the_configs_figures_1044() {
        let expected = TeranodeConfig::new("https://teranode.example.invalid")
            .with_api_key(Some("k".to_string()));
        let broadcaster =
            TeranodeBroadcaster::new("https://teranode.example.invalid", Some("k".to_string()))
                .unwrap();
        assert_eq!(broadcaster.config.url, expected.url);
        assert_eq!(broadcaster.config.api_key, expected.api_key);
        assert_eq!(broadcaster.config.timeout_ms, expected.timeout_ms);
        let keyless = TeranodeBroadcaster::new("https://teranode.example.invalid", None).unwrap();
        assert_eq!(keyless.config.api_key, None);
        assert_eq!(keyless.config.timeout_ms, expected.timeout_ms);
    }

    #[test]
    fn test_teranode_no_default() {
        // Teranode has no default URL - this test just verifies construction
        let broadcaster = TeranodeBroadcaster::new("https://custom.teranode.io", None).unwrap();
        assert_eq!(broadcaster.url(), "https://custom.teranode.io");
        assert!(broadcaster.api_key().is_none());
    }

    // The 2xx-body rejection reading (#1161), on the members the success path
    // reads once (`status_word::teranode_status_members`), its word read by
    // `status_word::teranode_fields_of`.

    const TXID: &str = "4d76b00f29e480e0a933cef9d9ffe303d6ab919e2cdb265dd2cea41089baa85a";
    const ANOTHER: &str = "f67cfb4c12b221ab1b5f6fe6db5a72f82ebc6aad8f28c6d0e5427043a2c5b0a9";

    /// `teranode_rejection` on a body's members as the success path reads
    /// them (`status_word::teranode_status_members`, once).
    fn reject(
        body: &str,
        word: &str,
        arc_status: Option<i64>,
        competing_txs: Option<&[String]>,
        expected_txid: &str,
    ) -> Option<BroadcastFailure> {
        let members = status_word::teranode_status_members(body)?;
        teranode_rejection(
            &members,
            word,
            arc_status,
            competing_txs,
            Txid::from_hex(expected_txid).unwrap(),
            crate::util::debug_redact::AnswerText::for_answer(
                "https://teranode.invalid/v1/tx",
                "https://teranode.invalid/v1/tx",
            ),
        )
    }

    #[test]
    fn a_rejected_status_word_is_a_failure_with_the_status_as_code_1161() {
        let body = r#"{"txStatus":"REJECTED","extraInfo":"insufficient fee","status":200}"#;
        let failure = reject(body, "REJECTED", Some(200), None, TXID)
            .expect("REJECTED on a 2xx is a failure");
        assert_eq!(failure.status, BroadcastStatus::Error);
        assert_eq!(failure.code, "REJECTED");
        assert_eq!(failure.description, "REJECTED insufficient fee");
        assert_eq!(failure.txid, Some(Txid::from_hex(TXID).unwrap()));
        assert_eq!(
            failure.more,
            Some(serde_json::json!({"txStatus": "REJECTED", "arcStatus": 200}))
        );
    }

    #[test]
    fn each_failure_set_word_names_no_success_1161() {
        for word in [
            "DOUBLE_SPEND_ATTEMPTED",
            "REJECTED",
            "INVALID",
            "MALFORMED",
            "MINED_IN_STALE_BLOCK",
        ] {
            let body = format!(r#"{{"txStatus":"{word}"}}"#);
            let failure = reject(&body, word, None, None, TXID)
                .unwrap_or_else(|| panic!("{word} is a failure"));
            assert_eq!(failure.code, word);
            assert_eq!(failure.description, word);
            assert_eq!(failure.more, Some(serde_json::json!({"txStatus": word})));
        }
    }

    #[test]
    fn a_double_spend_carries_its_competing_list_into_more_1161() {
        let competitor = "ab".repeat(32);
        let body =
            format!(r#"{{"txStatus":"DOUBLE_SPEND_ATTEMPTED","competingTxs":["{competitor}"]}}"#);
        let competing = vec![competitor.clone()];
        let failure = reject(
            &body,
            "DOUBLE_SPEND_ATTEMPTED",
            None,
            Some(&competing),
            TXID,
        )
        .expect("the failure-set word is a failure");
        assert_eq!(failure.code, "DOUBLE_SPEND_ATTEMPTED");
        assert_eq!(
            failure.more,
            Some(serde_json::json!({
                "txStatus": "DOUBLE_SPEND_ATTEMPTED",
                "competingTxs": [competitor],
            }))
        );
    }

    #[test]
    fn an_orphan_status_word_is_a_failure_1161() {
        let body = r#"{"txStatus":"SEEN_IN_ORPHAN_MEMPOOL"}"#;
        let failure = reject(body, "SEEN_IN_ORPHAN_MEMPOOL", None, None, TXID)
            .expect("an orphan word is a failure");
        assert_eq!(failure.code, "SEEN_IN_ORPHAN_MEMPOOL");
    }

    #[test]
    fn an_orphan_only_in_extra_info_is_not_a_failure_1161() {
        // The reference reads the orphan rule on the status word alone; an
        // accepted transaction whose extraInfo mentions an orphan stays a
        // success (where ARC would read extraInfo too).
        let body = r#"{"txStatus":"SEEN_ON_NETWORK","extraInfo":"parent no longer ORPHANED"}"#;
        assert!(reject(body, "SEEN_ON_NETWORK", None, None, TXID).is_none());
    }

    #[test]
    fn an_accepted_or_unknown_word_names_no_failure_1161() {
        for word in [
            "SEEN_ON_NETWORK",
            "RECEIVED",
            "MINED",
            "A_WORD_NO_SET_KNOWS",
        ] {
            let body = format!(r#"{{"txStatus":"{word}"}}"#);
            assert!(reject(&body, word, None, None, TXID).is_none(), "{word}");
        }
    }

    #[test]
    fn an_echoed_txid_naming_another_transaction_is_a_mismatch_1161() {
        // The mismatch is read before the failure set, so a rejection naming
        // another transaction is a mismatch too.
        for word in ["SEEN_ON_NETWORK", "REJECTED"] {
            let body = format!(r#"{{"txStatus":"{word}","txid":"{ANOTHER}"}}"#);
            let failure = reject(&body, word, None, None, TXID)
                .unwrap_or_else(|| panic!("an echoed other txid is a mismatch for {word}"));
            assert_eq!(failure.code, "ERR_TXID_MISMATCH");
            assert_eq!(failure.txid, None);
            assert_eq!(failure.more, None);
            assert_eq!(
                failure.description,
                "Teranode acknowledged a transaction other than the submitted transaction."
            );
        }
    }

    #[test]
    fn a_matching_or_malformed_echoed_txid_is_not_a_mismatch_1161() {
        // The submitted id echoed back, upper case, is no mismatch; text that
        // is no txid is ignored.
        let echoed_self = format!(
            r#"{{"txStatus":"SEEN_ON_NETWORK","txid":"{}"}}"#,
            TXID.to_uppercase()
        );
        assert!(reject(&echoed_self, "SEEN_ON_NETWORK", None, None, TXID).is_none());
        let garbage = r#"{"txStatus":"SEEN_ON_NETWORK","txid":"not a txid"}"#;
        assert!(reject(garbage, "SEEN_ON_NETWORK", None, None, TXID).is_none());
    }

    #[test]
    fn the_extra_info_byte_bound_keeps_up_to_8192_and_drops_past_it_1161() {
        // `Teranode.ts:116-118`: the `extraInfo` is kept in the description only
        // when it is bounded text, so it is carried at the reference's 8192
        // bytes (`BroadcasterValidation.ts:15`, written here as a literal so the
        // constant's value is pinned) and dropped one byte past it, the
        // description then the word alone.
        assert_eq!(MAX_ARC_INFO_BYTES, 8192);
        for kept in [1, 8191, 8192] {
            let info = "a".repeat(kept);
            let body = format!(r#"{{"txStatus":"REJECTED","extraInfo":"{info}"}}"#);
            let failure = reject(&body, "REJECTED", None, None, TXID)
                .expect("a failure-set word is a failure");
            assert_eq!(failure.description, format!("REJECTED {info}"), "{kept}");
        }
        let over = "a".repeat(8193);
        let body = format!(r#"{{"txStatus":"REJECTED","extraInfo":"{over}"}}"#);
        let failure =
            reject(&body, "REJECTED", None, None, TXID).expect("a failure-set word is a failure");
        assert_eq!(failure.description, "REJECTED");
    }

    #[test]
    fn a_failure_word_padded_with_spaces_is_a_failure_1161() {
        // The status word is read as written (`teranode_fields_of` does not
        // trim it), and the failure set is matched on the trimmed, upper-cased
        // word, so a rejection word carrying surrounding spaces is a failure;
        // its `code` is the word as read.
        let padded = "  REJECTED  ";
        let body = format!(r#"{{"txStatus":"{padded}"}}"#);
        let failure = reject(&body, padded, None, None, TXID)
            .expect("a padded failure-set word is a failure");
        assert_eq!(failure.code, padded);
        assert_eq!(failure.description, "REJECTED");
    }

    #[test]
    fn an_extra_info_with_a_control_character_is_dropped_1161() {
        // `boundedText` refuses a control character (BroadcasterValidation.ts:19-30), so
        // the description is the word alone.
        let body = r#"{"txStatus":"REJECTED","extraInfo":"fee\u0007low"}"#;
        let failure =
            reject(body, "REJECTED", None, None, TXID).expect("a failure-set word is a failure");
        assert_eq!(failure.description, "REJECTED");
    }

    #[test]
    fn a_lower_case_failure_word_is_a_failure_1161() {
        // `Teranode.ts:123,127`: the set is matched on the upper-cased word; the
        // `code` is the word as written.
        let body = r#"{"txStatus":"rejected"}"#;
        let failure = reject(body, "rejected", None, None, TXID)
            .expect("upper-cased, the word is in the set");
        assert_eq!(failure.code, "rejected");
        assert_eq!(failure.description, "rejected");
    }

    #[test]
    fn a_failure_word_beside_a_byte_order_mark_is_a_failure_1161() {
        // ECMAScript's `trim` removes U+FEFF (no control character, so
        // `boundedText` keeps the word), where `str::trim` does not: the word is
        // in the set and the description is trimmed of it.
        let word = "REJECTED\u{feff}";
        let body = r#"{"txStatus":"REJECTED\ufeff"}"#;
        let failure = reject(body, word, None, None, TXID)
            .expect("trimmed by ECMAScript's rule, the word is in the set");
        assert_eq!(failure.code, word);
        assert_eq!(failure.description, "REJECTED");
    }
}
