//! Core types for `KVStore` module.
//!
//! This module provides the foundational types used throughout the kvstore module,
//! including configuration, entries, tokens, queries, and operation options.
//! These types are designed to be API-compatible with the TypeScript and Go BSV SDKs.

use crate::transaction::{BeefParseBudget, Txid};
use crate::util::debug_redact::Bytes;
use crate::util::json;
use serde::{Deserialize, Serialize};
use std::fmt;

// =============================================================================
// Configuration
// =============================================================================

/// Configuration for `KVStore`.
///
/// Controls protocol ID, service names, token amounts, topics, and encryption settings.
///
/// `#[non_exhaustive]` (#843d8c): no struct expression builds one outside the
/// crate, a functional update that names no field included:
///
/// ```compile_fail,E0639
/// fn rebuilt(value: bsv_rs::kvstore::KVStoreConfig) -> bsv_rs::kvstore::KVStoreConfig {
///     bsv_rs::kvstore::KVStoreConfig { ..value }
/// }
/// ```
///
/// ```
/// fn kept(value: bsv_rs::kvstore::KVStoreConfig) -> bsv_rs::kvstore::KVStoreConfig {
///     value
/// }
/// ```
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct KVStoreConfig {
    /// Protocol ID for key derivation (default: "kvstore").
    pub protocol_id: String,
    /// Service name for overlay lookup (default: `"ls_kvstore"`).
    pub service_name: String,
    /// Token amount in satoshis (default: 1).
    pub token_amount: u64,
    /// Topics for broadcasting (default: `["tm_kvstore"]`).
    pub topics: Vec<String>,
    /// Originator for wallet operations.
    pub originator: Option<String>,
    /// Whether to encrypt values (`LocalKVStore` only).
    pub encrypt: bool,
    /// The in-memory parse budget applied when a store output's BEEF is
    /// read (bsv-rs#1244): [`BeefParseBudget::unbounded`] by default, so a
    /// read is unchanged unless a caller sets a budget.
    pub beef_parse_budget: BeefParseBudget,
}

crate::util::non_exhaustive::assert_no_drop!(KVStoreConfig, bsv_rs::kvstore::KVStoreConfig);

impl Default for KVStoreConfig {
    fn default() -> Self {
        Self {
            protocol_id: "kvstore".to_string(),
            service_name: "ls_kvstore".to_string(),
            token_amount: 1,
            topics: vec!["tm_kvstore".to_string()],
            originator: None,
            encrypt: true,
            beef_parse_budget: BeefParseBudget::unbounded(),
        }
    }
}

impl KVStoreConfig {
    /// Creates a new configuration with defaults.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the protocol ID.
    #[must_use]
    pub fn with_protocol_id(mut self, protocol_id: impl Into<String>) -> Self {
        self.protocol_id = protocol_id.into();
        self
    }

    /// Sets the service name.
    #[must_use]
    pub fn with_service_name(mut self, service_name: impl Into<String>) -> Self {
        self.service_name = service_name.into();
        self
    }

    /// Sets the token amount.
    #[must_use]
    pub fn with_token_amount(mut self, amount: u64) -> Self {
        self.token_amount = amount;
        self
    }

    /// Sets the topics.
    #[must_use]
    pub fn with_topics(mut self, topics: Vec<String>) -> Self {
        self.topics = topics;
        self
    }

    /// Sets the originator.
    #[must_use]
    pub fn with_originator(mut self, originator: impl Into<String>) -> Self {
        self.originator = Some(originator.into());
        self
    }

    /// Sets whether to encrypt values.
    #[must_use]
    pub fn with_encrypt(mut self, encrypt: bool) -> Self {
        self.encrypt = encrypt;
        self
    }

    /// Sets the in-memory parse budget for a store output's BEEF.
    #[must_use]
    pub fn with_beef_parse_budget(mut self, value: BeefParseBudget) -> Self {
        self.beef_parse_budget = value;
        self
    }
}

// =============================================================================
// KVStoreToken
// =============================================================================

/// A token representing a KV entry on-chain.
///
/// Contains transaction reference data for the UTXO backing a key-value entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KVStoreToken {
    /// The transaction's id: a [`Txid`] since #843 (text until then), written
    /// and read in JSON as the same 64 hex digits (lower case; either case
    /// read, any other text refused).
    #[serde(with = "crate::wallet::types::hex_txid")]
    pub txid: Txid,
    /// Output index within the transaction.
    pub output_index: u32,
    /// Satoshi value of the output.
    pub satoshis: u64,
    /// BEEF data for SPV verification.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub beef: Option<Vec<u8>>,
}

impl KVStoreToken {
    /// Creates a new token.
    #[must_use]
    pub fn new(txid: Txid, output_index: u32, satoshis: u64) -> Self {
        Self {
            txid,
            output_index,
            satoshis,
            beef: None,
        }
    }

    /// Creates a token with BEEF data.
    #[must_use]
    pub fn with_beef(mut self, beef: Vec<u8>) -> Self {
        self.beef = Some(beef);
        self
    }

    /// Returns the outpoint string in "txid.outputIndex" format.
    #[must_use]
    pub fn outpoint_string(&self) -> String {
        format!("{}.{}", self.txid, self.output_index)
    }
}

// =============================================================================
// KVStoreEntry
// =============================================================================

/// A key-value entry with metadata.
///
/// Represents a stored key-value pair along with controller info, protocol,
/// tags, and optional token data.
///
/// A `value` read from the overlay is authenticated as its controller's own
/// content (the controller's signature over the token's fields), not validated
/// as safe input. Parse, bound and escape it before use, as you would any other
/// external input.
///
/// Its `Debug` prints the value's length, and each historical value's, as
/// `<N bytes>`, never the value: a local store's value is the decrypted text.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KVStoreEntry {
    /// The key.
    pub key: String,
    /// The value (decrypted if applicable).
    pub value: String,
    /// Controller public key (hex).
    pub controller: String,
    /// Protocol ID used.
    pub protocol_id: String,
    /// Tags for filtering: unique, each 1 to 256 UTF-8 bytes; no count cap (#1076).
    #[serde(default)]
    pub tags: Vec<String>,
    /// Associated token (if available).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token: Option<KVStoreToken>,
    /// Historical values (oldest first, if requested).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub history: Option<Vec<String>>,
}

impl fmt::Debug for KVStoreEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let history = self.history.as_ref().map(|values| {
            values
                .iter()
                .map(|v| crate::util::debug_redact::Bytes(v.as_bytes()))
                .collect::<Vec<_>>()
        });
        f.debug_struct("KVStoreEntry")
            .field("key", &self.key)
            .field("value", &Bytes(self.value.as_bytes()))
            .field("controller", &self.controller)
            .field("protocol_id", &self.protocol_id)
            .field("tags", &self.tags)
            .field("token", &self.token)
            .field("history", &history)
            .finish()
    }
}

impl KVStoreEntry {
    /// Creates a new entry.
    pub fn new(
        key: impl Into<String>,
        value: impl Into<String>,
        controller: impl Into<String>,
        protocol_id: impl Into<String>,
    ) -> Self {
        Self {
            key: key.into(),
            value: value.into(),
            controller: controller.into(),
            protocol_id: protocol_id.into(),
            tags: Vec::new(),
            token: None,
            history: None,
        }
    }

    /// Sets tags.
    #[must_use]
    pub fn with_tags(mut self, tags: Vec<String>) -> Self {
        self.tags = tags;
        self
    }

    /// Sets the token.
    #[must_use]
    pub fn with_token(mut self, token: KVStoreToken) -> Self {
        self.token = Some(token);
        self
    }

    /// Sets the history.
    #[must_use]
    pub fn with_history(mut self, history: Vec<String>) -> Self {
        self.history = Some(history);
        self
    }
}

// =============================================================================
// KVStoreLookupResult
// =============================================================================

/// Result of a lookup operation from the overlay network.
///
/// Contains raw output data from an overlay query.
#[derive(Debug, Clone)]
pub struct KVStoreLookupResult {
    /// The transaction's id (a [`Txid`] since #843, text until then).
    pub txid: Txid,
    /// Output index within the transaction.
    pub output_index: u32,
    /// Output script (hex).
    pub output_script: String,
    /// Satoshi value of the output.
    pub satoshis: u64,
    /// BEEF data for SPV verification.
    pub beef: Option<Vec<u8>>,
}

impl KVStoreLookupResult {
    /// Creates a new lookup result.
    pub fn new(
        txid: Txid,
        output_index: u32,
        output_script: impl Into<String>,
        satoshis: u64,
    ) -> Self {
        Self {
            txid,
            output_index,
            output_script: output_script.into(),
            satoshis,
            beef: None,
        }
    }

    /// Sets the BEEF data.
    #[must_use]
    pub fn with_beef(mut self, beef: Vec<u8>) -> Self {
        self.beef = Some(beef);
        self
    }
}

// =============================================================================
// KVStoreQuery
// =============================================================================

/// Query parameters for finding entries.
///
/// Supports filtering by key, controller, protocol ID, and tags with
/// pagination and sorting options.
///
/// `limit`, `skip` and `sort_order` are hints sent to the overlay lookup
/// service, which orders, limits and pages the matching entries on its side.
/// Treat the returned entries as unordered, and apply your own ordering or cap
/// when you depend on one.
///
/// Its JSON is the type's serde (`serde_json::to_value(&query)`); `to_json`
/// is the store's own door since #843dforeign:
///
/// ```compile_fail,E0624
/// let _ = bsv_rs::kvstore::KVStoreQuery::default().to_json();
/// ```
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KVStoreQuery {
    /// Filter by key (exact match).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    /// Filter by controller (hex pubkey).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub controller: Option<String>,
    /// Filter by protocol ID.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol_id: Option<String>,
    /// Filter by tags.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tags: Option<Vec<String>>,
    /// Tag query mode: "all" (default) or "any".
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tag_query_mode: Option<String>,
    /// Maximum results to return.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
    /// Number of results to skip (pagination offset).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skip: Option<u32>,
    /// Sort order: "asc" or "desc".
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sort_order: Option<String>,
}

impl KVStoreQuery {
    /// Creates a new empty query.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Filter by key.
    #[must_use]
    pub fn with_key(mut self, key: impl Into<String>) -> Self {
        self.key = Some(key.into());
        self
    }

    /// Filter by controller.
    #[must_use]
    pub fn with_controller(mut self, controller: impl Into<String>) -> Self {
        self.controller = Some(controller.into());
        self
    }

    /// Filter by protocol ID.
    #[must_use]
    pub fn with_protocol_id(mut self, protocol_id: impl Into<String>) -> Self {
        self.protocol_id = Some(protocol_id.into());
        self
    }

    /// Filter by tags.
    #[must_use]
    pub fn with_tags(mut self, tags: Vec<String>) -> Self {
        self.tags = Some(tags);
        self
    }

    /// Set tag query mode ("all" or "any").
    #[must_use]
    pub fn with_tag_query_mode(mut self, mode: impl Into<String>) -> Self {
        self.tag_query_mode = Some(mode.into());
        self
    }

    /// Set result limit.
    #[must_use]
    pub fn with_limit(mut self, limit: u32) -> Self {
        self.limit = Some(limit);
        self
    }

    /// Set pagination offset.
    #[must_use]
    pub fn with_skip(mut self, skip: u32) -> Self {
        self.skip = Some(skip);
        self
    }

    /// Set sort order ("asc" or "desc").
    #[must_use]
    pub fn with_sort_order(mut self, order: impl Into<String>) -> Self {
        self.sort_order = Some(order.into());
        self
    }

    /// Converts the query to a JSON Value for overlay lookup; the store's own
    /// door since #843dforeign (a caller writes `serde_json::to_value(&query)`).
    pub(crate) fn to_json(&self) -> serde_json::Value {
        serde_json::to_value(self)
            .unwrap_or_else(|_| serde_json::Value::Object(serde_json::Map::default()))
    }
}

pub use super::options::{KVStoreGetOptions, KVStoreRemoveOptions, KVStoreSetOptions};

// =============================================================================
// TTL Value Encoding
// =============================================================================

/// JSON envelope for values with TTL expiration.
// Debug prints its content as a length or `<redacted>` (#1671).
#[derive(Clone, Serialize, Deserialize)]
struct TtlEnvelope {
    /// The actual value.
    v: String,
    /// Expiration timestamp (seconds since UNIX epoch).
    e: u64,
}

impl std::fmt::Debug for TtlEnvelope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TtlEnvelope")
            .field("v", &crate::util::debug_redact::Bytes(self.v.as_bytes()))
            .field("e", &self.e)
            .finish()
    }
}

/// Encode a value with a TTL expiration timestamp.
///
/// The value is wrapped in a JSON envelope: `{"v":"<value>","e":<unix_ts>}`
pub(crate) fn encode_value_with_ttl(value: &str, ttl: std::time::Duration) -> String {
    let expiration = crate::util::time::current_time_secs() + ttl.as_secs();

    let envelope = TtlEnvelope {
        v: value.to_string(),
        e: expiration,
    };

    serde_json::to_string(&envelope).unwrap_or_else(|_| value.to_string())
}

/// Decode a value that may or may not have a TTL envelope.
///
/// Returns `(actual_value, is_expired)`:
/// - If the stored string is a valid TTL envelope, extracts the value and checks expiration.
/// - If it's not a TTL envelope, returns the raw string as-is (not expired).
pub(crate) fn decode_value_with_ttl(stored: &str) -> (String, bool) {
    // Try to parse as TTL envelope
    if let Ok(envelope) = json::from_str::<TtlEnvelope>(stored) {
        let now = crate::util::time::current_time_secs();

        let is_expired = now >= envelope.e;
        (envelope.v, is_expired)
    } else {
        // Not a TTL envelope — plain value, never expires
        (stored.to_string(), false)
    }
}

// =============================================================================
// Internal Types
// =============================================================================

#[cfg(test)]
use super::local::lookup::LookupValueResult;

// =============================================================================
// PushDrop Token Fields
// =============================================================================

/// Field indices in the `KVStore` PushDrop token.
///
/// `KVStore` entries use PushDrop tokens with the following field layout:
/// - Field 0: Protocol ID
/// - Field 1: Key
/// - Field 2: Value (encrypted if `LocalKVStore`)
/// - Field 3: Controller (public key, 33 bytes compressed)
/// - Field 4: Tags (JSON array, optional)
/// - Field 5: Signature (controller signs fields 0-4)
#[derive(Debug)]
pub struct KvProtocolFields;

impl KvProtocolFields {
    /// Protocol ID field index.
    pub const PROTOCOL_ID: usize = 0;
    /// Key field index.
    pub const KEY: usize = 1;
    /// Value field index.
    pub const VALUE: usize = 2;
    /// Controller field index.
    pub const CONTROLLER: usize = 3;
    /// Tags field index.
    pub const TAGS: usize = 4;
    /// Signature field index.
    pub const SIGNATURE: usize = 5;

    /// Minimum number of fields in old format (no tags).
    pub const MIN_FIELDS_OLD: usize = 5;
    /// Number of fields in new format (with tags).
    pub const MIN_FIELDS_NEW: usize = 6;
}

// =============================================================================
// Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_ttl_envelope_prints_its_value_as_a_length_1671() {
        let envelope = TtlEnvelope {
            v: "MARKER".into(),
            e: 9,
        };
        let out = format!("{envelope:?}");
        assert_eq!(out, "TtlEnvelope { v: <6 bytes>, e: 9 }");
    }

    #[test]
    fn test_kvstore_config_default() {
        let config = KVStoreConfig::default();
        assert_eq!(config.protocol_id, "kvstore");
        assert_eq!(config.service_name, "ls_kvstore");
        assert_eq!(config.token_amount, 1);
        assert_eq!(config.topics, vec!["tm_kvstore"]);
        assert!(config.originator.is_none());
        assert!(config.encrypt);
    }

    #[test]
    fn test_kvstore_config_builder() {
        let config = KVStoreConfig::new()
            .with_protocol_id("my_protocol")
            .with_service_name("ls_custom")
            .with_token_amount(100)
            .with_topics(vec!["tm_custom".to_string()])
            .with_originator("myapp")
            .with_encrypt(false);

        assert_eq!(config.protocol_id, "my_protocol");
        assert_eq!(config.service_name, "ls_custom");
        assert_eq!(config.token_amount, 100);
        assert_eq!(config.topics, vec!["tm_custom"]);
        assert_eq!(config.originator, Some("myapp".to_string()));
        assert!(!config.encrypt);
    }

    #[test]
    fn test_kvstore_token_serialization() {
        let id = "abc123def456".repeat(6)[..64].to_string();
        let token = KVStoreToken::new(id.parse().unwrap(), 0, 1);

        let json = serde_json::to_string(&token).unwrap();
        assert!(json.contains(&format!("\"txid\":\"{id}\"")));
        assert!(json.contains("outputIndex"));

        let decoded: KVStoreToken = crate::util::json::from_str(&json).unwrap();
        assert_eq!(decoded.txid, id);
        assert_eq!(decoded.output_index, 0);
        assert_eq!(decoded.satoshis, 1);
    }

    #[test]
    fn test_kvstore_token_with_beef() {
        let token =
            KVStoreToken::new("ab".repeat(32).parse().unwrap(), 0, 1).with_beef(vec![1, 2, 3, 4]);
        assert_eq!(token.beef, Some(vec![1, 2, 3, 4]));
    }

    #[test]
    fn test_kvstore_token_outpoint_string() {
        let token = KVStoreToken::new("ab".repeat(32).parse().unwrap(), 5, 1);
        assert_eq!(token.outpoint_string(), format!("{}.5", "ab".repeat(32)));
    }

    #[test]
    fn test_kvstore_entry_serialization() {
        let entry = KVStoreEntry::new("test_key", "test_value", "02abc...", "kvstore")
            .with_tags(vec!["tag1".to_string()]);

        let json = serde_json::to_string(&entry).unwrap();
        let decoded: KVStoreEntry = crate::util::json::from_str(&json).unwrap();

        assert_eq!(decoded.key, "test_key");
        assert_eq!(decoded.value, "test_value");
        assert_eq!(decoded.controller, "02abc...");
        assert_eq!(decoded.protocol_id, "kvstore");
        assert_eq!(decoded.tags, vec!["tag1"]);
    }

    #[test]
    fn test_kvstore_entry_with_history() {
        let history = vec![
            "old_value".to_string(),
            "middle_value".to_string(),
            "current_value".to_string(),
        ];
        let entry = KVStoreEntry::new("test_key", "current_value", "02abc...", "kvstore")
            .with_history(history.clone());

        assert_eq!(entry.history, Some(history.clone()));

        // Verify serialization includes history
        let json = serde_json::to_string(&entry).unwrap();
        assert!(json.contains("history"));
        assert!(json.contains("old_value"));

        let decoded: KVStoreEntry = crate::util::json::from_str(&json).unwrap();
        assert_eq!(decoded.history, Some(history));
    }

    #[test]
    fn test_kvstore_entry_without_history_omits_field() {
        let entry = KVStoreEntry::new("test_key", "test_value", "02abc...", "kvstore");
        assert!(entry.history.is_none());

        // Verify serialization omits history when None
        let json = serde_json::to_string(&entry).unwrap();
        assert!(!json.contains("history"));
    }

    #[test]
    fn test_kvstore_query_default() {
        let query = KVStoreQuery::default();
        assert!(query.key.is_none());
        assert!(query.controller.is_none());
        assert!(query.protocol_id.is_none());
        assert!(query.tags.is_none());
        assert!(query.limit.is_none());
    }

    #[test]
    fn test_kvstore_query_builder() {
        let query = KVStoreQuery::new()
            .with_key("my_key")
            .with_controller("02abc...")
            .with_tags(vec!["important".to_string()])
            .with_tag_query_mode("all")
            .with_limit(10)
            .with_skip(5)
            .with_sort_order("desc");

        assert_eq!(query.key, Some("my_key".to_string()));
        assert_eq!(query.controller, Some("02abc...".to_string()));
        assert_eq!(query.tags, Some(vec!["important".to_string()]));
        assert_eq!(query.tag_query_mode, Some("all".to_string()));
        assert_eq!(query.limit, Some(10));
        assert_eq!(query.skip, Some(5));
        assert_eq!(query.sort_order, Some("desc".to_string()));
    }

    #[test]
    fn test_kvstore_query_serialization() {
        let query = KVStoreQuery::new()
            .with_key("my_key")
            .with_tags(vec!["important".to_string()])
            .with_tag_query_mode("all")
            .with_limit(10);

        let json = serde_json::to_string(&query).unwrap();
        assert!(json.contains("my_key"));
        assert!(json.contains("important"));
        assert!(json.contains("tagQueryMode"));

        // Verify skip_serializing_if works
        let minimal = KVStoreQuery::new();
        let json = serde_json::to_string(&minimal).unwrap();
        assert_eq!(json, "{}");
    }

    #[test]
    fn test_kvstore_query_to_json() {
        let query = KVStoreQuery::new().with_key("test").with_limit(5);

        let json = query.to_json();
        assert_eq!(json["key"], "test");
        assert_eq!(json["limit"], 5);
    }

    #[test]
    fn test_kvstore_get_options() {
        let opts = KVStoreGetOptions::new()
            .with_history(true)
            .with_include_token(true)
            .with_service_name("ls_custom");

        assert!(opts.history);
        assert!(opts.include_token);
        assert_eq!(opts.service_name, Some("ls_custom".to_string()));
    }

    #[test]
    fn test_kvstore_set_options() {
        let opts = KVStoreSetOptions::new()
            .with_protocol_id("custom")
            .with_description("Test operation")
            .with_token_amount(100)
            .with_tags(vec!["tag1".to_string()]);

        assert_eq!(opts.protocol_id, Some("custom".to_string()));
        assert_eq!(opts.description, Some("Test operation".to_string()));
        assert_eq!(opts.token_amount, Some(100));
        assert_eq!(opts.tags, Some(vec!["tag1".to_string()]));
    }

    #[test]
    fn test_kvstore_remove_options() {
        let opts = KVStoreRemoveOptions::new()
            .with_protocol_id("custom")
            .with_description("Remove operation");

        assert_eq!(opts.protocol_id, Some("custom".to_string()));
        assert_eq!(opts.description, Some("Remove operation".to_string()));
    }

    #[test]
    fn test_lookup_value_result_not_found() {
        let result = LookupValueResult::not_found("default".to_string());
        assert_eq!(result.value, "default");
        assert!(!result.value_exists);
        assert_eq!(result.outpoints, <[String; 0]>::default());
    }

    #[test]
    fn test_lookup_value_result_found() {
        let result = LookupValueResult::found(
            "my_value".to_string(),
            vec!["txid.0".to_string()],
            Some(vec![1, 2, 3]),
            vec![],
        );
        assert_eq!(result.value, "my_value");
        assert!(result.value_exists);
        assert_eq!(result.outpoints, vec!["txid.0"]);
        assert!(result.input_beef.is_some());
    }

    #[test]
    fn test_kv_protocol_fields() {
        assert_eq!(KvProtocolFields::PROTOCOL_ID, 0);
        assert_eq!(KvProtocolFields::KEY, 1);
        assert_eq!(KvProtocolFields::VALUE, 2);
        assert_eq!(KvProtocolFields::CONTROLLER, 3);
        assert_eq!(KvProtocolFields::TAGS, 4);
        assert_eq!(KvProtocolFields::SIGNATURE, 5);
        assert_eq!(KvProtocolFields::MIN_FIELDS_OLD, 5);
        assert_eq!(KvProtocolFields::MIN_FIELDS_NEW, 6);
    }
}
