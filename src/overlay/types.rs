//! Core types for overlay network operations.
//!
//! This module defines the fundamental types used throughout the overlay system
//! for SHIP (Submit Hierarchical Information Protocol) and SLAP (Service Lookup
//! Availability Protocol) operations.

use serde::{Deserialize, Serialize};
use std::fmt;

/// Overlay protocol type.
///
/// SHIP is used for broadcasting transactions to overlay topics.
/// SLAP is used for discovering and querying lookup services.
///
/// Declared beside `wallet::Protocol` on purpose (#843): this is the
/// reference's `OverlayDiscoveryProtocol`, `'SHIP' | 'SLAP'`
/// (`OverlayAdminTokenTemplate.ts:21`), that one its `WalletProtocol`, a
/// `[level, name]` pair; go-sdk keeps the same two apart by package
/// (`overlay/overlay.go:15`, `wallet/wallet.go:26` at `2ca481c`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Protocol {
    /// Submit Hierarchical Information Protocol - for broadcasting transactions.
    #[serde(rename = "SHIP")]
    Ship,
    /// Service Lookup Availability Protocol - for service discovery.
    #[serde(rename = "SLAP")]
    Slap,
}

impl Protocol {
    /// Get the protocol as a static string.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Ship => "SHIP",
            Self::Slap => "SLAP",
        }
    }

    /// Parse a protocol from a string.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s.to_uppercase().as_str() {
            "SHIP" => Some(Self::Ship),
            "SLAP" => Some(Self::Slap),
            _ => None,
        }
    }
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

crate::util::non_exhaustive::non_exhaustive_enum! {
    path = bsv_rs::overlay::NetworkPreset;
/// Network preset for overlay services.
///
/// Determines which default endpoints and settings to use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[non_exhaustive]
pub enum NetworkPreset {
    /// BSV mainnet - production network.
    #[default]
    Mainnet,
    /// BSV testnet - testing network.
    Testnet,
    /// Local development network.
    Local,
}
}

impl NetworkPreset {
    /// Get default SLAP tracker URLs for this network.
    #[must_use]
    pub fn slap_trackers(&self) -> Vec<&'static str> {
        match self {
            Self::Mainnet => vec![
                "https://overlay-us-1.bsvb.tech",
                "https://overlay-eu-1.bsvb.tech",
                "https://overlay-ap-1.bsvb.tech",
                "https://users.bapp.dev",
            ],
            Self::Testnet => vec!["https://testnet-users.bapp.dev"],
            Self::Local => vec!["http://localhost:8080"],
        }
    }

    /// Whether HTTP (not HTTPS) is allowed for this network.
    #[must_use]
    pub fn allow_http(&self) -> bool {
        matches!(self, Self::Local)
    }
}

/// Question sent to a lookup service.
///
/// Contains the service identifier and a query payload that is
/// service-specific.
// Debug prints its content as a length or `<redacted>` (#1671).
#[derive(Clone, Serialize, Deserialize)]
pub struct LookupQuestion {
    /// Service identifier (e.g., `"ls_slap"`, `"ls_ship"`, `"ls_myservice"`).
    pub service: String,
    /// Service-specific query payload.
    pub query: serde_json::Value,
}

impl std::fmt::Debug for LookupQuestion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LookupQuestion")
            .field("service", &self.service)
            .field("query", &crate::util::debug_redact::JsonBytes(&self.query))
            .finish()
    }
}

impl LookupQuestion {
    /// Create a new lookup question.
    pub fn new(service: impl Into<String>, query: serde_json::Value) -> Self {
        Self {
            service: service.into(),
            query,
        }
    }
}

crate::util::non_exhaustive::non_exhaustive_enum! {
    path = bsv_rs::overlay::LookupAnswerType;
/// Answer type from lookup service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum LookupAnswerType {
    /// List of transaction outputs.
    OutputList,
    /// Freeform JSON response.
    Freeform,
    /// Formula-based response.
    Formula,
}
}

/// Single output in a lookup answer.
///
/// A record that grows (it gained `txid` with #735), so it is
/// `#[non_exhaustive]` (#843): build it with [`OutputListItem::new`] and the
/// `with_` setters (a custom lookup facilitator returns it); the fields stay
/// readable, and a pattern over it ends in `..`.
///
/// ```compile_fail,E0639
/// fn rebuilt(value: bsv_rs::overlay::OutputListItem) -> bsv_rs::overlay::OutputListItem {
///     bsv_rs::overlay::OutputListItem { ..value }
/// }
/// ```
///
/// ```
/// fn kept(value: bsv_rs::overlay::OutputListItem) -> bsv_rs::overlay::OutputListItem {
///     value
/// }
/// ```
// Debug prints its content as a length or `<redacted>` (#1671).
#[derive(Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct OutputListItem {
    /// BEEF-encoded transaction.
    pub beef: Vec<u8>,
    /// Output index within transaction.
    #[serde(rename = "outputIndex")]
    pub output_index: u32,
    /// Optional context data.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context: Option<Vec<u8>>,
    /// The host's txid hint (#735): a JSON answer's `txid` member as
    /// given, a binary aggregated answer's outpoint txid, as the
    /// reference's resolver keeps them (`LookupResolver.ts:356`,
    /// `:905-936`); a binary answer's `beef` is the Atomic BEEF of that
    /// txid, so there the hint is the BEEF's own subject. Untrusted: the identity evidence check compares it
    /// with the BEEF's subject and counts a disagreement
    /// (`IdentityClient::txid_hint_contradictions`), reading the subject.
    ///
    /// A JSON `null` on this optional member reads as absent (`None`): the
    /// output is kept and no contradiction is counted, where the reference
    /// treats a present non-string hint as an error and drops the output
    /// (`ts-stack@edf6e03` `TransactionEvidence.ts:123`, `txid?: string`), and where
    /// this crate's own HTTPS-JSON facilitator already refuses a null or
    /// non-64-hex hint as `Malformed lookup response`
    /// (`normalizeLookupOutput`, `LookupResolver.ts:347-350`). An absent hint
    /// is valid on both sides; a null is not a valid hint. See
    /// `docs/DIVERGENCES.md` (the #735/#796 hint row).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub txid: Option<String>,
}

crate::util::non_exhaustive::assert_no_drop!(OutputListItem, bsv_rs::overlay::OutputListItem);

impl std::fmt::Debug for OutputListItem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OutputListItem")
            .field("beef", &self.beef)
            .field("output_index", &self.output_index)
            .field(
                "context",
                &crate::util::debug_redact::OptBytes(&self.context),
            )
            .field("txid", &self.txid)
            .finish()
    }
}

impl OutputListItem {
    /// The output at `output_index` of the transaction `beef` carries; no
    /// context and no txid hint.
    #[must_use]
    pub fn new(beef: Vec<u8>, output_index: u32) -> Self {
        Self {
            beef,
            output_index,
            context: None,
            txid: None,
        }
    }

    /// Sets the context data.
    #[must_use]
    pub fn with_context(mut self, context: Vec<u8>) -> Self {
        self.context = Some(context);
        self
    }

    /// Sets the host's txid hint (#735).
    #[must_use]
    pub fn with_txid(mut self, txid: impl Into<String>) -> Self {
        self.txid = Some(txid.into());
        self
    }
}

/// Formula for computed lookups.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LookupFormula {
    /// Transaction outpoint.
    pub outpoint: String,
    /// History function to apply.
    #[serde(rename = "historyFn")]
    pub history_fn: String,
}

crate::util::non_exhaustive::non_exhaustive_enum! {
    path = bsv_rs::overlay::LookupAnswer;
/// Answer from a lookup service.
///
/// Written with its variant's name as `type` beside the variant's members.
/// Read through a plain struct that names every member (`AnswerWire`): the
/// variant its `type` names, whose members are written. This crate's own
/// JSON reader reads that struct from an object alone; a reader a caller
/// brings reads it by that reader's own rule for a plain struct.
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", try_from = "AnswerWire")]
#[non_exhaustive]
pub enum LookupAnswer {
    /// List of transaction outputs.
    #[serde(rename = "output-list")]
    OutputList {
        /// The list of outputs.
        outputs: Vec<OutputListItem>,
    },
    /// Freeform JSON response.
    #[serde(rename = "freeform")]
    Freeform {
        /// The freeform result.
        result: serde_json::Value,
    },
    /// Formula-based response.
    #[serde(rename = "formula")]
    Formula {
        /// The list of formulas.
        formulas: Vec<LookupFormula>,
    },
}
}

// Hand-written so a free-form answer, a host's own content, prints as the
// length of its JSON text and nothing of itself.
impl std::fmt::Debug for LookupAnswer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::OutputList { outputs } => f
                .debug_struct("OutputList")
                .field("outputs", outputs)
                .finish(),
            Self::Freeform { result } => f
                .debug_struct("Freeform")
                .field("result", &crate::util::debug_redact::JsonBytes(result))
                .finish(),
            Self::Formula { formulas } => f
                .debug_struct("Formula")
                .field("formulas", formulas)
                .finish(),
        }
    }
}

/// Every member a lookup answer of any variant is written with (#1673): a
/// plain struct, which the crate's one JSON reader holds as it holds every
/// other: read from an object alone, by its members' names, at every depth,
/// a member written twice refused. The rule: every member that belongs to
/// one of the answer's variants is read as its type, whichever variant
/// `type` names, so a known member in a shape this crate does not read
/// refuses the answer (a freeform answer whose `outputs` is a number). `null`
/// stands for `outputs` or `formulas` not written. A member of no variant is
/// passed over in any shape.
#[derive(Deserialize)]
struct AnswerWire {
    #[serde(rename = "type")]
    kind: String,
    outputs: Option<Vec<OutputListItem>>,
    #[serde(default, deserialize_with = "written")]
    result: Option<serde_json::Value>,
    formulas: Option<Vec<LookupFormula>>,
}

/// A freeform answer's `result` as written, `null` too: only a `result` not
/// written is none.
fn written<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<serde_json::Value>, D::Error> {
    serde_json::Value::deserialize(deserializer).map(Some)
}

impl TryFrom<AnswerWire> for LookupAnswer {
    type Error = serde_json::Error;

    /// The variant `type` names, with that variant's member; one not
    /// written is refused as a missing member.
    fn try_from(wire: AnswerWire) -> Result<Self, Self::Error> {
        use serde::de::Error as _;
        let missing = serde_json::Error::missing_field;
        match wire.kind.as_str() {
            "output-list" => wire
                .outputs
                .map(|outputs| Self::OutputList { outputs })
                .ok_or_else(|| missing("outputs")),
            "freeform" => wire
                .result
                .map(|result| Self::Freeform { result })
                .ok_or_else(|| missing("result")),
            "formula" => wire
                .formulas
                .map(|formulas| Self::Formula { formulas })
                .ok_or_else(|| missing("formulas")),
            other => Err(crate::util::json::unknown_variant(
                other,
                &["output-list", "freeform", "formula"],
            )),
        }
    }
}

impl LookupAnswer {
    /// Get the answer type.
    #[must_use]
    pub fn answer_type(&self) -> LookupAnswerType {
        match self {
            Self::OutputList { .. } => LookupAnswerType::OutputList,
            Self::Freeform { .. } => LookupAnswerType::Freeform,
            Self::Formula { .. } => LookupAnswerType::Formula,
        }
    }

    /// Create an empty output list answer.
    #[must_use]
    pub fn empty_output_list() -> Self {
        Self::OutputList {
            outputs: Vec::new(),
        }
    }
}

/// BEEF transaction tagged with topics.
///
/// Used when broadcasting transactions to overlay services.
// Debug prints its content as a length or `<redacted>` (#1671).
#[derive(Clone, Serialize, Deserialize)]
pub struct TaggedBEEF {
    /// BEEF-encoded transaction.
    pub beef: Vec<u8>,
    /// Topics this transaction is published to.
    pub topics: Vec<String>,
    /// Optional off-chain values.
    #[serde(rename = "offChainValues", skip_serializing_if = "Option::is_none")]
    pub off_chain_values: Option<Vec<u8>>,
}

impl std::fmt::Debug for TaggedBEEF {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TaggedBEEF")
            .field("beef", &self.beef)
            .field("topics", &self.topics)
            .field(
                "off_chain_values",
                &crate::util::debug_redact::OptBytes(&self.off_chain_values),
            )
            .finish()
    }
}

impl TaggedBEEF {
    /// Create a new tagged BEEF.
    #[must_use]
    pub fn new(beef: Vec<u8>, topics: Vec<String>) -> Self {
        Self {
            beef,
            topics,
            off_chain_values: None,
        }
    }

    /// Create a tagged BEEF with off-chain values.
    #[must_use]
    pub fn with_off_chain_values(beef: Vec<u8>, topics: Vec<String>, off_chain: Vec<u8>) -> Self {
        Self {
            beef,
            topics,
            off_chain_values: Some(off_chain),
        }
    }
}

/// Admittance instructions from overlay service.
///
/// Indicates which outputs were admitted and which coins were retained
/// or removed by the topic manager.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AdmittanceInstructions {
    /// Output indices admitted to the overlay.
    #[serde(rename = "outputsToAdmit")]
    pub outputs_to_admit: Vec<u32>,
    /// Coin (output) indices to retain for historical record.
    #[serde(rename = "coinsToRetain")]
    pub coins_to_retain: Vec<u32>,
    /// Coin indices that were removed (spent).
    #[serde(rename = "coinsRemoved", skip_serializing_if = "Option::is_none")]
    pub coins_removed: Option<Vec<u32>>,
}

impl AdmittanceInstructions {
    /// Check if any activity was recorded (admits, retains, or removals).
    #[must_use]
    pub fn has_activity(&self) -> bool {
        !self.outputs_to_admit.is_empty()
            || !self.coins_to_retain.is_empty()
            || self.coins_removed.as_ref().is_some_and(|v| !v.is_empty())
    }
}

/// STEAK = Submitted Transaction Execution AcKnowledgment.
///
/// Maps topic name to admittance instructions, indicating how each topic
/// processed the submitted transaction.
pub type Steak = crate::primitives::SeededHashMap<String, AdmittanceInstructions>;

/// Response from a single host during broadcast.
///
/// A record this crate produces, so it is `#[non_exhaustive]` (#843): read
/// the fields, end a pattern over it in `..`, and build one with
/// [`HostResponse::success`] or [`HostResponse::failure`], the two answers a
/// host gives.
///
/// ```compile_fail,E0639
/// fn rebuilt(value: bsv_rs::overlay::HostResponse) -> bsv_rs::overlay::HostResponse {
///     bsv_rs::overlay::HostResponse { ..value }
/// }
/// ```
///
/// ```
/// fn kept(value: bsv_rs::overlay::HostResponse) -> bsv_rs::overlay::HostResponse {
///     value
/// }
/// ```
#[derive(Clone)]
#[non_exhaustive]
pub struct HostResponse {
    /// Host URL.
    pub host: String,
    /// Whether broadcast succeeded.
    pub success: bool,
    /// STEAK response (if successful).
    pub steak: Option<Steak>,
    /// Error message (if failed).
    pub error: Option<String>,
}

crate::util::non_exhaustive::assert_no_drop!(HostResponse, bsv_rs::overlay::HostResponse);

// Hand-written so the host URL prints with its user info, query and fragment
// redacted.
impl std::fmt::Debug for HostResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostResponse")
            .field("host", &crate::util::debug_redact::Url(&self.host))
            .field("success", &self.success)
            .field("steak", &self.steak)
            .field("error", &self.error)
            .finish()
    }
}

impl HostResponse {
    /// Create a successful response.
    pub fn success(host: String, steak: Steak) -> Self {
        Self {
            host,
            success: true,
            steak: Some(steak),
            error: None,
        }
    }

    /// Create a failed response.
    #[must_use]
    pub fn failure(host: String, error: String) -> Self {
        Self {
            host,
            success: false,
            steak: None,
            error: Some(error),
        }
    }
}

/// A setter per field (#843), each as an assignment to the public field:
/// nothing keeps `success`, `steak` and `error` in agreement but
/// [`success`](Self::success) and [`failure`](Self::failure).
impl HostResponse {
    /// This response with its host named `host`.
    #[must_use]
    pub fn with_host(mut self, host: impl Into<String>) -> Self {
        self.host = host.into();
        self
    }

    /// This response with `success` as given.
    #[must_use]
    pub fn with_success(mut self, success: bool) -> Self {
        self.success = success;
        self
    }

    /// This response with the host's STEAK, or none.
    #[must_use]
    pub fn with_steak(mut self, steak: Option<Steak>) -> Self {
        self.steak = steak;
        self
    }

    /// This response with the host's error text, or none.
    #[must_use]
    pub fn with_error(mut self, error: Option<String>) -> Self {
        self.error = error;
        self
    }
}

/// Metadata about an overlay service.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServiceMetadata {
    /// Service name.
    pub name: String,
    /// Service description.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Icon URL.
    #[serde(rename = "iconUrl", skip_serializing_if = "Option::is_none")]
    pub icon_url: Option<String>,
    /// Service version.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Additional info URL.
    #[serde(rename = "infoUrl", skip_serializing_if = "Option::is_none")]
    pub info_url: Option<String>,
}

// ============================================================================
// Constants
// ============================================================================

/// Maximum time to wait for SLAP tracker response (milliseconds).
pub const MAX_TRACKER_WAIT_TIME_MS: u64 = 5000;

/// Maximum time for SHIP query (milliseconds).
pub const MAX_SHIP_QUERY_TIMEOUT_MS: u64 = 5000;

/// Default TTL for hosts cache (milliseconds) - 5 minutes.
pub const DEFAULT_HOSTS_CACHE_TTL_MS: u64 = 5 * 60 * 1000;

/// Default maximum entries in hosts cache.
pub const DEFAULT_HOSTS_CACHE_MAX_ENTRIES: usize = 128;

/// Default TTL for TX memoization cache (milliseconds) - 10 minutes.
pub const DEFAULT_TX_MEMO_TTL_MS: u64 = 10 * 60 * 1000;

/// Default maximum entries in TX memoization cache.
pub const DEFAULT_TX_MEMO_MAX_ENTRIES: usize = 4096;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_protocol_str_roundtrip() {
        assert_eq!(Protocol::parse("SHIP"), Some(Protocol::Ship));
        assert_eq!(Protocol::parse("SLAP"), Some(Protocol::Slap));
        assert_eq!(Protocol::parse("ship"), Some(Protocol::Ship));
        assert_eq!(Protocol::parse("other"), None);

        assert_eq!(Protocol::Ship.as_str(), "SHIP");
        assert_eq!(Protocol::Slap.as_str(), "SLAP");
    }

    #[test]
    fn test_network_preset_slap_trackers() {
        let mainnet = NetworkPreset::Mainnet.slap_trackers();
        assert_ne!(mainnet, <[&str; 0]>::default());
        assert!(mainnet[0].starts_with("https://"));

        let local = NetworkPreset::Local.slap_trackers();
        assert!(local[0].starts_with("http://"));
    }

    #[test]
    fn test_network_preset_allow_http() {
        assert!(!NetworkPreset::Mainnet.allow_http());
        assert!(!NetworkPreset::Testnet.allow_http());
        assert!(NetworkPreset::Local.allow_http());
    }

    #[test]
    fn test_lookup_question_new() {
        let q = LookupQuestion::new("ls_test", serde_json::json!({"key": "value"}));
        assert_eq!(q.service, "ls_test");
        assert_eq!(q.query["key"], "value");
    }

    #[test]
    fn test_lookup_answer_type() {
        let output_list = LookupAnswer::OutputList { outputs: vec![] };
        assert_eq!(output_list.answer_type(), LookupAnswerType::OutputList);

        let freeform = LookupAnswer::Freeform {
            result: serde_json::Value::Null,
        };
        assert_eq!(freeform.answer_type(), LookupAnswerType::Freeform);
    }

    #[test]
    fn test_tagged_beef() {
        let beef = TaggedBEEF::new(vec![1, 2, 3], vec!["tm_test".to_string()]);
        assert_eq!(beef.beef, vec![1, 2, 3]);
        assert_eq!(beef.topics, vec!["tm_test"]);
        assert!(beef.off_chain_values.is_none());

        let beef_with_off_chain = TaggedBEEF::with_off_chain_values(
            vec![1, 2, 3],
            vec!["tm_test".to_string()],
            vec![4, 5],
        );
        assert!(beef_with_off_chain.off_chain_values.is_some());
    }

    #[test]
    fn test_admittance_instructions_has_activity() {
        let empty = AdmittanceInstructions::default();
        assert!(!empty.has_activity());

        let with_admits = AdmittanceInstructions {
            outputs_to_admit: vec![0],
            ..Default::default()
        };
        assert!(with_admits.has_activity());

        let with_retains = AdmittanceInstructions {
            coins_to_retain: vec![0],
            ..Default::default()
        };
        assert!(with_retains.has_activity());
    }

    #[test]
    fn test_host_response() {
        let success = HostResponse::success("https://example.com".to_string(), Steak::default());
        assert!(success.success);
        assert!(success.steak.is_some());
        assert!(success.error.is_none());

        let failure = HostResponse::failure(
            "https://example.com".to_string(),
            "Connection refused".to_string(),
        );
        assert!(!failure.success);
        assert!(failure.steak.is_none());
        assert!(failure.error.is_some());
    }
}

#[cfg(test)]
#[path = "answer_wire_tests.rs"]
mod answer_wire_tests;

#[cfg(test)]
#[path = "answer_differential_tests.rs"]
mod answer_differential_tests;
