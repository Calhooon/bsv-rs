//! Core wallet type definitions.
//!
//! This module provides the foundational types used throughout the wallet module,
//! including security levels, protocols, counterparty identifiers, transaction-related
//! types, and certificate structures. These types are designed to be API-compatible
//! with the TypeScript and Go BSV SDKs.
//!
//! # Type Categories
//!
//! - **Action Types**: CreateAction, SignAction, AbortAction, ListActions, InternalizeAction
//! - **Output Types**: ListOutputs, RelinquishOutput, WalletOutput
//! - **Certificate Types**: WalletCertificate, AcquireCertificate, ListCertificates, ProveCertificate
//! - **Discovery Types**: DiscoverByIdentityKey, DiscoverByAttributes
//! - **Auth/Chain Types**: Authentication, GetHeader, GetHeight, GetNetwork, GetVersion

use crate::primitives::PublicKey;
use crate::transaction::Txid;
use serde::{Deserialize, Serialize};

// =============================================================================
// Hex Serialization Helpers (crate-private since #843: no public contract)
// =============================================================================

/// Serde helper module for serializing `Vec<u8>` as hex strings.
/// Use with `#[serde(with = "hex_bytes")]` on `Vec<u8>` fields.
pub(crate) mod hex_bytes {
    use serde::{Deserialize, Deserializer, Serializer};

    /// Serializes the bytes as one hex string.
    pub fn serialize<S>(bytes: &Vec<u8>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&hex::encode(bytes))
    }

    /// Deserializes one hex string into the bytes.
    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        hex::decode(&s).map_err(serde::de::Error::custom)
    }
}

/// Serde helper module for serializing `Option<Vec<u8>>` as optional hex strings.
/// Use with `#[serde(with = "hex_bytes_option", skip_serializing_if = "Option::is_none")]`
/// on `Option<Vec<u8>>` fields.
pub(crate) mod hex_bytes_option {
    use serde::{Deserialize, Deserializer, Serializer};

    /// Serializes the bytes as one hex string, or none.
    pub fn serialize<S>(bytes: &Option<Vec<u8>>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match bytes {
            Some(b) => serializer.serialize_str(&hex::encode(b)),
            None => serializer.serialize_none(),
        }
    }

    /// Deserializes one hex string, or none, into the bytes.
    pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<Vec<u8>>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let opt: Option<String> = Option::deserialize(deserializer)?;
        match opt {
            Some(s) => hex::decode(&s).map(Some).map_err(serde::de::Error::custom),
            None => Ok(None),
        }
    }
}

/// Serde helper module for a [`Txid`] as its hex text.
/// Use with `#[serde(with = "hex_txid")]` on `Txid` fields.
pub(crate) mod hex_txid {
    use crate::transaction::Txid;
    use serde::{Deserialize, Deserializer, Serializer};

    /// The id of a text the helpers' checks have passed: the same decode and
    /// the same length check, in the same words, as before the type (#843).
    pub(super) fn checked<E: serde::de::Error>(text: &str) -> Result<Txid, E> {
        let bytes = hex::decode(text).map_err(E::custom)?;
        if bytes.len() != 32 {
            return Err(E::custom(format!(
                "expected 32 bytes for txid, got {}",
                bytes.len()
            )));
        }
        Txid::from_hex(text).map_err(E::custom)
    }

    /// Serializes the id as one hex string.
    pub fn serialize<S>(txid: &Txid, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&txid.to_string())
    }

    /// Deserializes one hex string of 32 bytes into the id.
    pub fn deserialize<'de, D>(deserializer: D) -> Result<Txid, D::Error>
    where
        D: Deserializer<'de>,
    {
        checked(&String::deserialize(deserializer)?)
    }
}

/// Serde helper module for serializing `Option<Vec<Txid>>` as optional array of hex strings.
/// Use with `#[serde(with = "hex_txid_vec_option", skip_serializing_if = "Option::is_none", default)]`
pub(crate) mod hex_txid_vec_option {
    use crate::transaction::Txid;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    /// Serializes each id as a hex string, or none.
    pub fn serialize<S>(txids: &Option<Vec<Txid>>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match txids {
            Some(vec) => {
                let hex_strings: Vec<String> = vec.iter().map(Txid::to_string).collect();
                hex_strings.serialize(serializer)
            }
            None => serializer.serialize_none(),
        }
    }

    /// Deserializes an array of hex strings of 32 bytes each, or none, into the ids.
    pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<Vec<Txid>>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let opt: Option<Vec<String>> = Option::deserialize(deserializer)?;
        opt.map(|texts| texts.iter().map(|s| super::hex_txid::checked(s)).collect())
            .transpose()
    }
}

// =============================================================================
// Primitive Type Aliases
// =============================================================================

/// A satoshi value (0 to 21 trillion).
/// Maximum: 21,000,000 BTC * 100,000,000 satoshis = 2.1 * 10^15 satoshis.
pub type SatoshiValue = u64;

/// Maximum satoshi value (total supply).
pub const MAX_SATOSHIS: u64 = 2_100_000_000_000_000;

// =============================================================================
// Network
// =============================================================================

/// The Bitcoin network a wallet answers `getNetwork` with: the reference's
/// `WalletNetwork`, `'mainnet' | 'testnet'` (`Wallet.interfaces.ts:219`).
///
/// Declared beside `compat::bip32::Network` on purpose (#843): that one
/// selects an extended key's version bytes and lives under `compat`, a
/// feature that does not depend on `wallet`; go-sdk keeps the same two
/// apart (`wallet/interfaces.go:641`, `primitives/ec/privatekey.go:28` at
/// `2ca481c`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Network {
    /// Main network.
    #[default]
    Mainnet,
    /// Test network.
    Testnet,
}

impl Network {
    /// Returns the network as a string.
    pub fn as_str(&self) -> &'static str {
        match self {
            Network::Mainnet => "mainnet",
            Network::Testnet => "testnet",
        }
    }
}
// =============================================================================
// Security Level
// =============================================================================

/// Security level for protocol operations.
///
/// Determines the level of user interaction required for key derivation:
/// - Level 0 (Silent): No user interaction required
/// - Level 1 (App): Requires user approval per application
/// - Level 2 (Counterparty): Requires user approval per counterparty per application
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[repr(u8)]
pub enum SecurityLevel {
    /// Level 0: Silently grants the request with no user interaction.
    #[default]
    #[serde(rename = "0")]
    Silent = 0,
    /// Level 1: Requires user approval for every application.
    #[serde(rename = "1")]
    App = 1,
    /// Level 2: Requires user approval per counterparty per application.
    #[serde(rename = "2")]
    Counterparty = 2,
}

impl SecurityLevel {
    /// Creates a security level from a u8 value.
    pub fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(SecurityLevel::Silent),
            1 => Some(SecurityLevel::App),
            2 => Some(SecurityLevel::Counterparty),
            _ => None,
        }
    }

    /// Returns the security level as a u8.
    pub fn as_u8(&self) -> u8 {
        *self as u8
    }
}

impl From<SecurityLevel> for u8 {
    fn from(level: SecurityLevel) -> Self {
        level as u8
    }
}

impl TryFrom<u8> for SecurityLevel {
    type Error = ();

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        SecurityLevel::from_u8(value).ok_or(())
    }
}

// =============================================================================
// Protocol
// =============================================================================

/// A wallet protocol identifier combining security level and protocol name.
///
/// The protocol name must be:
/// - 5 to 400 characters (or 430 for "specific linkage revelation" protocols)
/// - Lowercase letters, numbers, and single spaces only
/// - Cannot contain consecutive spaces
/// - Cannot end with " protocol"
///
/// Declared beside `overlay::Protocol` on purpose (#843): this is the
/// reference's `WalletProtocol`, a `[level, name]` pair
/// (`Wallet.interfaces.ts:244`), that one its `OverlayDiscoveryProtocol`,
/// `'SHIP' | 'SLAP'` (`OverlayAdminTokenTemplate.ts:21`); go-sdk keeps the
/// same two apart by package (`wallet/wallet.go:26`, `overlay/overlay.go:15`
/// at `2ca481c`). A value built by literal on purpose: its two fields are
/// the pair.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Protocol {
    /// The security level for this protocol.
    pub security_level: SecurityLevel,
    /// The protocol name (5-400 characters).
    pub protocol_name: String,
}

impl Protocol {
    /// Creates a new protocol.
    ///
    /// Note: This does not validate the protocol name. Use `validate()` for validation.
    pub fn new(security_level: SecurityLevel, protocol_name: impl Into<String>) -> Self {
        Self {
            security_level,
            protocol_name: protocol_name.into(),
        }
    }

    /// Creates a protocol from a tuple (security_level, protocol_name).
    /// This matches the TypeScript SDK's WalletProtocol type.
    pub fn from_tuple(tuple: (u8, &str)) -> Option<Self> {
        let security_level = SecurityLevel::from_u8(tuple.0)?;
        Some(Self {
            security_level,
            protocol_name: tuple.1.to_string(),
        })
    }

    /// Converts the protocol to a tuple representation.
    pub fn to_tuple(&self) -> (u8, &str) {
        (self.security_level.as_u8(), &self.protocol_name)
    }
}

// =============================================================================
// Counterparty
// =============================================================================

/// Identifies the counterparty for key derivation operations.
///
/// Can be:
/// - `Self_`: Derive keys for the wallet owner themselves
/// - `Anyone`: Derive keys that anyone can compute (publicly derivable)
/// - `Other(PublicKey)`: Derive keys for a specific counterparty identified by their public key
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Counterparty {
    /// Special: derive for self.
    Self_,
    /// Special: anyone can derive (publicly derivable keys).
    Anyone,
    /// Specific counterparty identified by their public key.
    Other(PublicKey),
}

impl Counterparty {
    /// Parses compressed key hex, checking the encoding before the point (#420).
    pub fn from_hex(hex: &str) -> crate::Result<Self> {
        let pubkey = super::validation::validate_public_key(hex, "counterparty")?;
        Ok(Counterparty::Other(pubkey))
    }

    /// Checks if this is the special "self" counterparty.
    pub fn is_self(&self) -> bool {
        matches!(self, Counterparty::Self_)
    }

    /// Checks if this is the special "anyone" counterparty.
    pub fn is_anyone(&self) -> bool {
        matches!(self, Counterparty::Anyone)
    }

    /// Returns the public key if this is a specific counterparty.
    pub fn public_key(&self) -> Option<&PublicKey> {
        match self {
            Counterparty::Other(pk) => Some(pk),
            _ => None,
        }
    }
}

// =============================================================================
// Outpoint
// =============================================================================

/// A transaction outpoint (txid + output index).
///
/// Serializes to/from string format "txid.vout" (e.g., "abc123...def.0") for cross-SDK compatibility.
/// Deserialization also accepts object format { "txid": "hex...", "vout": N } for flexibility.
#[doc = include_str!("types/one_txid_843w1.md")]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Outpoint {
    /// The transaction ID.
    pub txid: Txid,
    /// The output index within the transaction.
    pub vout: u32,
}

impl serde::Serialize for Outpoint {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        // Serialize as string format "txid.vout" for cross-SDK compatibility
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> serde::Deserialize<'de> for Outpoint {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        use serde::de::{self, MapAccess, Visitor};

        struct OutpointVisitor;

        impl<'de> Visitor<'de> for OutpointVisitor {
            type Value = Outpoint;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter
                    .write_str("a string like 'txid.vout' or an object with txid and vout fields")
            }

            fn visit_str<E>(self, s: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Outpoint::from_string(s).map_err(de::Error::custom)
            }

            fn visit_map<M>(self, mut map: M) -> Result<Self::Value, M::Error>
            where
                M: MapAccess<'de>,
            {
                let mut txid: Option<Txid> = None;
                let mut vout: Option<u32> = None;

                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "txid" => {
                            let hex: String = map.next_value()?;
                            let bytes =
                                crate::primitives::from_hex(&hex).map_err(de::Error::custom)?;
                            if bytes.len() != 32 {
                                return Err(de::Error::custom("txid must be 32 bytes"));
                            }
                            txid = Some(Txid::from_hex(&hex).map_err(de::Error::custom)?);
                        }
                        "vout" => {
                            vout = Some(map.next_value()?);
                        }
                        _ => {
                            let _: serde::de::IgnoredAny = map.next_value()?;
                        }
                    }
                }

                let txid = txid.ok_or_else(|| de::Error::missing_field("txid"))?;
                let vout = vout.ok_or_else(|| de::Error::missing_field("vout"))?;
                Ok(Outpoint { txid, vout })
            }
        }

        deserializer.deserialize_any(OutpointVisitor)
    }
}

impl Outpoint {
    /// Creates a new outpoint.
    pub fn new(txid: Txid, vout: u32) -> Self {
        Self { txid, vout }
    }

    /// Parses an outpoint from the string format "txid.vout".
    pub fn from_string(s: &str) -> crate::Result<Self> {
        let parts: Vec<&str> = s.split('.').collect();
        if parts.len() != 2 {
            return Err(crate::Error::WalletError(format!(
                "Invalid outpoint format: expected 'txid.vout', got '{}'",
                s
            )));
        }

        let txid_hex = parts[0];
        if txid_hex.len() != 64 {
            return Err(crate::Error::WalletError(format!(
                "Invalid txid length: expected 64 hex chars, got {}",
                txid_hex.len()
            )));
        }

        crate::primitives::from_hex(txid_hex)?;
        let txid = Txid::from_hex(txid_hex)?;

        let vout: u32 = parts[1]
            .parse()
            .map_err(|_| crate::Error::WalletError(format!("Invalid vout: '{}'", parts[1])))?;

        Ok(Self { txid, vout })
    }
}

impl std::fmt::Display for Outpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}", self.txid, self.vout)
    }
}

// =============================================================================
// Action Status
// =============================================================================

crate::util::non_exhaustive::non_exhaustive_enum! {
    path = bsv_rs::wallet::ActionStatus;
/// Status of a wallet action (transaction).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum ActionStatus {
    /// Transaction has been completed and confirmed.
    Completed,
    /// Transaction is waiting to be processed.
    Unprocessed,
    /// Transaction is being sent to the network.
    Sending,
    /// Transaction is sent but not yet proven in a block.
    Unproven,
    /// Transaction requires signatures.
    Unsigned,
    /// Transaction was created with noSend option.
    #[serde(rename = "nosend")]
    NoSend,
    /// Transaction is non-final (has future locktime).
    #[serde(rename = "nonfinal")]
    NonFinal,
    /// Transaction failed.
    Failed,
}
}

impl ActionStatus {
    /// Returns the status as a string.
    pub fn as_str(&self) -> &'static str {
        match self {
            ActionStatus::Completed => "completed",
            ActionStatus::Unprocessed => "unprocessed",
            ActionStatus::Sending => "sending",
            ActionStatus::Unproven => "unproven",
            ActionStatus::Unsigned => "unsigned",
            ActionStatus::NoSend => "nosend",
            ActionStatus::NonFinal => "nonfinal",
            ActionStatus::Failed => "failed",
        }
    }
}

// =============================================================================
// Create Action Types
// =============================================================================

/// Input specification for creating a transaction action.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateActionInput {
    /// The outpoint being consumed.
    pub outpoint: Outpoint,
    /// A description of this input (5-50 characters).
    pub input_description: String,
    /// Optional unlocking script (hex encoded).
    #[serde(
        with = "hex_bytes_option",
        skip_serializing_if = "Option::is_none",
        default
    )]
    pub unlocking_script: Option<Vec<u8>>,
    /// Optional length of the unlocking script (for deferred signing).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unlocking_script_length: Option<u32>,
    /// Optional sequence number for the input.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sequence_number: Option<u32>,
}

/// Output specification for creating a transaction action.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateActionOutput {
    /// The locking script (serialized, hex encoded).
    #[serde(with = "hex_bytes")]
    pub locking_script: Vec<u8>,
    /// The satoshi value.
    pub satoshis: SatoshiValue,
    /// A description of this output (5-50 characters).
    pub output_description: String,
    /// Optional basket name for UTXO tracking.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub basket: Option<String>,
    /// Optional custom instructions for the output.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub custom_instructions: Option<String>,
    /// Optional tags for the output.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tags: Option<Vec<String>>,
}

/// Options for creating a transaction action.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateActionOptions {
    /// If true and all inputs have unlocking scripts, sign and process immediately.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sign_and_process: Option<bool>,
    /// If true, accept delayed broadcast.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub accept_delayed_broadcast: Option<bool>,
    /// If "known", input transactions may omit validity proof data for known TXIDs.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trust_self: Option<TrustSelf>,
    /// TXIDs that may be assumed valid (hex strings in JSON, #105).
    #[serde(
        with = "hex_txid_vec_option",
        skip_serializing_if = "Option::is_none",
        default
    )]
    pub known_txids: Option<Vec<Txid>>,
    /// If true, only return TXID instead of full transaction; `returnTXIDOnly` in JSON (#105).
    #[serde(rename = "returnTXIDOnly", skip_serializing_if = "Option::is_none")]
    pub return_txid_only: Option<bool>,
    /// If true, construct but don't send the transaction.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub no_send: Option<bool>,
    /// Change outpoints from prior noSend actions.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub no_send_change: Option<Vec<Outpoint>>,
    /// Batch send with these TXIDs (hex strings in JSON, #105).
    #[serde(
        with = "hex_txid_vec_option",
        skip_serializing_if = "Option::is_none",
        default
    )]
    pub send_with: Option<Vec<Txid>>,
    /// If false, don't randomize output order.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub randomize_outputs: Option<bool>,
}

crate::util::non_exhaustive::non_exhaustive_enum! {
    path = bsv_rs::wallet::TrustSelf;
/// Trust self option for BEEF validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum TrustSelf {
    /// Trust known TXIDs.
    Known,
}
}

// =============================================================================
// Action Results
// =============================================================================

crate::util::non_exhaustive::non_exhaustive_enum! {
    path = bsv_rs::wallet::SendWithResultStatus;
/// Status of a send-with result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum SendWithResultStatus {
    /// Transaction is unproven.
    Unproven,
    /// Transaction is being sent.
    Sending,
    /// Transaction failed.
    Failed,
}
}

/// Result for a transaction sent with another action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SendWithResult {
    /// The transaction ID (hex encoded in JSON).
    #[serde(with = "hex_txid")]
    pub txid: Txid,
    /// The status of the send operation.
    pub status: SendWithResultStatus,
}

crate::util::non_exhaustive::non_exhaustive_enum! {
    path = bsv_rs::wallet::ReviewActionResultStatus;
/// Status of a review action result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum ReviewActionResultStatus {
    /// Transaction was successful.
    Success,
    /// Transaction was a double spend.
    DoubleSpend,
    /// Service error occurred.
    ServiceError,
    /// Transaction was invalid.
    InvalidTx,
}
}

/// Result of reviewing an action.
///
/// `txid` is an `Option<Txid>` since #843, the reference's shape at its head
/// (`ts-stack@11faa7d1`, `@bsv/sdk` 4.1.1, `Wallet.interfaces.ts:344-349`):
/// `None` only for the answer a wallet gives when it finds an explicit input
/// already spent before it constructs a transaction, so that there is no
/// transaction to name; that answer's JSON carries the empty text
/// (`txid: ''`, the reference wallet's
/// `storage/methods/createAction.ts:588`), which this type reads as `None`
/// and writes for it, whatever the status beside it (the type does not bind
/// the answer to its status; a reader of a wallet's answer binds it). The
/// member is required: a result without it is not read.
///
/// ```
/// use bsv_rs::wallet::{ReviewActionResult, ReviewActionResultStatus, Txid};
///
/// let reviewed: ReviewActionResult = serde_json::from_str(
///     r#"{"txid":"00000000000000000000000000000000000000000000000000000000000000aa","status":"success"}"#,
/// ).unwrap();
/// assert!(reviewed.txid.is_some());
///
/// // The answer made before any transaction: the empty text, both ways.
/// let before: ReviewActionResult =
///     serde_json::from_str(r#"{"txid":"","status":"doubleSpend"}"#).unwrap();
/// assert_eq!(before.txid, None);
/// assert_eq!(
///     serde_json::to_string(&before).unwrap(),
///     r#"{"txid":"","status":"doubleSpend"}"#
/// );
/// assert!(serde_json::from_str::<ReviewActionResult>(r#"{"status":"doubleSpend"}"#).is_err());
///
/// // Migration: a result that names its transaction holds `Some(txid)`.
/// let txid: Txid = "00000000000000000000000000000000000000000000000000000000000000aa".parse().unwrap();
/// let built = ReviewActionResult {
///     txid: Some(txid),
///     status: ReviewActionResultStatus::Success,
///     competing_txs: None,
///     competing_beef: None,
/// };
/// assert_eq!(built, reviewed);
/// ```
///
/// A bare `Txid` no longer builds one:
///
/// ```compile_fail,E0308
/// use bsv_rs::wallet::{ReviewActionResult, ReviewActionResultStatus, Txid};
///
/// fn built(txid: Txid) -> ReviewActionResult {
///     ReviewActionResult {
///         txid,
///         status: ReviewActionResultStatus::Success,
///         competing_txs: None,
///         competing_beef: None,
///     }
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReviewActionResult {
    /// The transaction reviewed (hex in JSON); `None`, the empty text in
    /// JSON, only where the wallet reviewed before it built one (#843).
    #[serde(with = "review_txid")]
    pub txid: Option<Txid>,
    /// The status of the review.
    pub status: ReviewActionResultStatus,
    /// Competing transaction IDs (hex encoded in JSON).
    #[serde(
        with = "hex_txid_vec_option",
        skip_serializing_if = "Option::is_none",
        default
    )]
    pub competing_txs: Option<Vec<Txid>>,
    /// Merged BEEF of competing transactions (hex encoded).
    #[serde(
        with = "hex_bytes_option",
        skip_serializing_if = "Option::is_none",
        default
    )]
    pub competing_beef: Option<Vec<u8>>,
}

/// A transaction that needs signing.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignableTransaction {
    /// The transaction in atomic BEEF format (an array of byte numbers in JSON, #105).
    pub tx: Vec<u8>,
    /// Reference for signing (base64 in JSON, BRC-100's `Base64String`, #105).
    #[serde(with = "base64_bytes")]
    pub reference: Vec<u8>,
}

/// Result of creating an action.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct CreateActionResult {
    /// The transaction ID (if available; a hex string in JSON, #105).
    #[serde(
        with = "hex_txid_option",
        skip_serializing_if = "Option::is_none",
        default
    )]
    pub txid: Option<Txid>,
    /// The transaction in atomic BEEF format (if available; an array of byte numbers in JSON, #105).
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub tx: Option<Vec<u8>>,
    /// Change outpoints for noSend transactions.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub no_send_change: Option<Vec<Outpoint>>,
    /// Results of transactions sent with this action.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub send_with_results: Option<Vec<SendWithResult>>,
    /// Transaction needing signatures (if sign_and_process is false).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signable_transaction: Option<SignableTransaction>,
    /// The input type (e.g., "P2PKH").
    #[serde(skip_serializing_if = "Option::is_none")]
    pub input_type: Option<String>,
    /// Spendable inputs for the action (server-managed UTXOs).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inputs: Option<Vec<CreateActionInput>>,
    /// Reference number for the action.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reference_number: Option<String>,
    /// Full BEEF (transaction + ancestor proofs) when available.
    #[serde(
        with = "hex_bytes_option",
        skip_serializing_if = "Option::is_none",
        default
    )]
    pub beef: Option<Vec<u8>>,
}

// =============================================================================
// Certificate Types
// =============================================================================

crate::util::non_exhaustive::non_exhaustive_enum! {
    path = bsv_rs::wallet::AcquisitionProtocol;
/// Acquisition protocol for certificates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum AcquisitionProtocol {
    /// Acquire directly.
    Direct,
    /// Acquire via issuance.
    Issuance,
}
}

/// Keyring revealer for certificates: `'certifier'` or the key's hex in JSON
/// (`types/json_forms.rs`, #105).
#[derive(Debug, Clone)]
pub enum KeyringRevealer {
    /// The certifier reveals the keyring.
    Certifier,
    /// A specific public key reveals the keyring.
    PublicKey(PublicKey),
}

// =============================================================================
// Wallet Action Types
// =============================================================================

/// A wallet action input.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WalletActionInput {
    /// The source outpoint.
    pub source_outpoint: Outpoint,
    /// The source satoshi value.
    pub source_satoshis: SatoshiValue,
    /// The source locking script (optional, hex encoded).
    #[serde(
        with = "hex_bytes_option",
        skip_serializing_if = "Option::is_none",
        default
    )]
    pub source_locking_script: Option<Vec<u8>>,
    /// The unlocking script (optional, hex encoded).
    #[serde(
        with = "hex_bytes_option",
        skip_serializing_if = "Option::is_none",
        default
    )]
    pub unlocking_script: Option<Vec<u8>>,
    /// Description of this input.
    pub input_description: String,
    /// The sequence number.
    pub sequence_number: u32,
}

/// A wallet action output.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WalletActionOutput {
    /// The satoshi value.
    pub satoshis: SatoshiValue,
    /// The locking script (optional, hex encoded).
    #[serde(
        with = "hex_bytes_option",
        skip_serializing_if = "Option::is_none",
        default
    )]
    pub locking_script: Option<Vec<u8>>,
    /// Whether this output is spendable by the wallet.
    pub spendable: bool,
    /// Custom instructions (optional).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub custom_instructions: Option<String>,
    /// Tags for the output.
    #[serde(default)]
    pub tags: Vec<String>,
    /// The output index.
    pub output_index: u32,
    /// Description of this output.
    pub output_description: String,
    /// The basket this output belongs to.
    pub basket: String,
}

/// A wallet action (transaction).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WalletAction {
    /// The transaction ID (hex encoded in JSON).
    #[serde(with = "hex_txid")]
    pub txid: Txid,
    /// The net satoshi value (negative for outgoing transactions).
    pub satoshis: i64,
    /// The action status.
    pub status: ActionStatus,
    /// Whether this is an outgoing action.
    pub is_outgoing: bool,
    /// Description of this action.
    pub description: String,
    /// Labels for this action (optional).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub labels: Option<Vec<String>>,
    /// Transaction version.
    pub version: u32,
    /// Transaction locktime.
    pub lock_time: u32,
    /// Inputs (optional).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inputs: Option<Vec<WalletActionInput>>,
    /// Outputs (optional).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outputs: Option<Vec<WalletActionOutput>>,
}

// =============================================================================
// Wallet Output Types
// =============================================================================

/// A spendable wallet output.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WalletOutput {
    /// The satoshi value.
    pub satoshis: SatoshiValue,
    /// The locking script (optional, hex encoded).
    #[serde(
        with = "hex_bytes_option",
        skip_serializing_if = "Option::is_none",
        default
    )]
    pub locking_script: Option<Vec<u8>>,
    /// Whether this output is spendable.
    pub spendable: bool,
    /// Custom instructions (optional).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub custom_instructions: Option<String>,
    /// Tags (optional).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tags: Option<Vec<String>>,
    /// The outpoint.
    pub outpoint: Outpoint,
    /// Labels (optional).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub labels: Option<Vec<String>>,
}

// =============================================================================
// Key Linkage Types
// =============================================================================

mod json_forms;
use json_forms::{base64_bytes, hex_txid_option, review_txid};
mod linkage;
pub use linkage::{
    KeyLinkageResult, RevealCounterpartyKeyLinkageResult, RevealSpecificKeyLinkageResult,
};

// =============================================================================
// Query Mode
// =============================================================================

/// Query mode for filtering operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum QueryMode {
    /// Match any of the specified items.
    #[default]
    Any,
    /// Match all of the specified items.
    All,
}

impl QueryMode {
    /// Returns the query mode as a string.
    pub fn as_str(&self) -> &'static str {
        match self {
            QueryMode::Any => "any",
            QueryMode::All => "all",
        }
    }
}

/// Reads `"any"` and `"all"` case for case, as the reference's validators
/// compare the text (`validationHelpers.ts:1623-1625,1686-1688` at
/// `ts-stack@edf6e03`) and as serde's reading of this type does; any other
/// text, another case included, is refused (#819).
impl std::str::FromStr for QueryMode {
    type Err = crate::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "any" => Ok(QueryMode::Any),
            "all" => Ok(QueryMode::All),
            _ => Err(crate::Error::WalletError(format!(
                "Invalid query mode: expected 'any' or 'all', got '{}'",
                s
            ))),
        }
    }
}

// =============================================================================
// Output Include Mode
// =============================================================================

crate::util::non_exhaustive::non_exhaustive_enum! {
    path = bsv_rs::wallet::OutputInclude;
/// Specifies what to include when listing outputs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum OutputInclude {
    /// Include locking scripts with each output.
    #[serde(rename = "locking scripts")]
    LockingScripts,
    /// Include entire transactions as aggregated BEEF.
    #[serde(rename = "entire transactions")]
    EntireTransactions,
}
}

impl OutputInclude {
    /// Returns the include mode as a string.
    pub fn as_str(&self) -> &'static str {
        match self {
            OutputInclude::LockingScripts => "locking scripts",
            OutputInclude::EntireTransactions => "entire transactions",
        }
    }
}

/// Reads `"locking scripts"` and `"entire transactions"` case for case, as
/// the reference's validator compares the text (`validationHelpers.ts:1626-1631`
/// at `ts-stack@edf6e03`) and as serde's reading of this type does; any other
/// text, another case included, is refused (#819).
impl std::str::FromStr for OutputInclude {
    type Err = crate::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "locking scripts" => Ok(OutputInclude::LockingScripts),
            "entire transactions" => Ok(OutputInclude::EntireTransactions),
            _ => Err(crate::Error::WalletError(format!(
                "Invalid output include mode: expected 'locking scripts' or 'entire transactions', got '{}'",
                s
            ))),
        }
    }
}

// =============================================================================
// Create Action Args
// =============================================================================

/// Arguments for creating a new transaction action.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateActionArgs {
    /// A human-readable description of the action (5-50 characters).
    pub description: String,
    /// Optional BEEF data for input transactions; `inputBEEF`, an array of byte numbers, in JSON (#105).
    #[serde(rename = "inputBEEF", skip_serializing_if = "Option::is_none", default)]
    pub input_beef: Option<Vec<u8>>,
    /// Optional array of inputs for the transaction.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inputs: Option<Vec<CreateActionInput>>,
    /// Optional array of outputs for the transaction.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outputs: Option<Vec<CreateActionOutput>>,
    /// Optional lock time for the transaction.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lock_time: Option<u32>,
    /// Optional transaction version.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<u32>,
    /// Optional labels for categorization.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub labels: Option<Vec<String>>,
    /// Optional settings modifying transaction behavior.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub options: Option<CreateActionOptions>,
}

// =============================================================================
// Sign Action Types
// =============================================================================

/// Unlocking script and sequence number for signing an input.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignActionSpend {
    /// The unlocking script for the input (hex encoded).
    #[serde(with = "hex_bytes")]
    pub unlocking_script: Vec<u8>,
    /// Optional sequence number for the input.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sequence_number: Option<u32>,
}

/// Options for signing a transaction.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignActionOptions {
    /// If true, accept delayed broadcast.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub accept_delayed_broadcast: Option<bool>,
    /// If true, only return TXID instead of full transaction; `returnTXIDOnly` in JSON (#105).
    #[serde(rename = "returnTXIDOnly", skip_serializing_if = "Option::is_none")]
    pub return_txid_only: Option<bool>,
    /// If true, construct but don't send the transaction.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub no_send: Option<bool>,
    /// Batch send with these TXIDs (hex strings in JSON, #105).
    #[serde(
        with = "hex_txid_vec_option",
        skip_serializing_if = "Option::is_none",
        default
    )]
    pub send_with: Option<Vec<Txid>>,
}

/// The released shape of [`SignActionArgs::spends`], named once so the serde
/// derive's expansion names it too (#1166).
#[allow(
    clippy::disallowed_types,
    reason = "a public shape released on the standard hasher"
)]
pub(crate) type SpendsByInput = std::collections::HashMap<u32, SignActionSpend>;

/// Arguments for signing a previously created transaction.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignActionArgs {
    /// Map of input indexes to their unlocking scripts.
    pub spends: SpendsByInput,
    /// Reference number from createAction.
    pub reference: String,
    /// Optional settings for signing behavior.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub options: Option<SignActionOptions>,
}

/// Result of signing a transaction.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignActionResult {
    /// The transaction ID (if available; a hex string in JSON, #105).
    #[serde(
        with = "hex_txid_option",
        skip_serializing_if = "Option::is_none",
        default
    )]
    pub txid: Option<Txid>,
    /// The transaction in atomic BEEF format (if available; an array of byte numbers in JSON, #105).
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub tx: Option<Vec<u8>>,
    /// Results of transactions sent with this action.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub send_with_results: Option<Vec<SendWithResult>>,
}

// =============================================================================
// Abort Action Types
// =============================================================================

/// Arguments for aborting a transaction in progress.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AbortActionArgs {
    /// Reference number from createAction.
    pub reference: String,
}

/// Result of aborting a transaction.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AbortActionResult {
    /// True if the action was successfully aborted.
    pub aborted: bool,
}

// =============================================================================
// List Actions Types
// =============================================================================

/// Arguments for listing wallet actions (transactions).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListActionsArgs {
    /// Labels to filter actions by.
    pub labels: Vec<String>,
    /// How to match labels (any/all).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label_query_mode: Option<QueryMode>,
    /// Whether to include labels in results.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub include_labels: Option<bool>,
    /// Whether to include input details.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub include_inputs: Option<bool>,
    /// Whether to include input source locking scripts.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub include_input_source_locking_scripts: Option<bool>,
    /// Whether to include input unlocking scripts.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub include_input_unlocking_scripts: Option<bool>,
    /// Whether to include output details.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub include_outputs: Option<bool>,
    /// Whether to include output locking scripts.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub include_output_locking_scripts: Option<bool>,
    /// Maximum number of actions to return (default 10, max 10000).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
    /// Number of actions to skip.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offset: Option<u32>,
    /// Whether to seek user permission if required.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seek_permission: Option<bool>,
}

/// Result of listing wallet actions.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListActionsResult {
    /// Total number of matching actions.
    pub total_actions: u32,
    /// The matching actions.
    pub actions: Vec<WalletAction>,
}

// =============================================================================
// Internalize Action Types
// =============================================================================

/// Payment remittance information for wallet payments.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WalletPayment {
    /// Payment-level derivation prefix used by the sender.
    pub derivation_prefix: String,
    /// Output-level derivation suffix used by the sender.
    pub derivation_suffix: String,
    /// Public identity key of the sender.
    pub sender_identity_key: String,
}

/// Basket insertion remittance information.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BasketInsertion {
    /// Basket to place the output in.
    pub basket: String,
    /// Optional custom instructions for the output.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub custom_instructions: Option<String>,
    /// Optional tags for the output.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tags: Option<Vec<String>>,
}

mod internalize_output;
pub use internalize_output::InternalizeOutput;

/// Arguments for internalizing a transaction.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InternalizeActionArgs {
    /// Transaction in atomic BEEF format (an array of byte numbers in JSON, #105).
    pub tx: Vec<u8>,
    /// Metadata about outputs to internalize.
    pub outputs: Vec<InternalizeOutput>,
    /// Human-readable description of the transaction.
    pub description: String,
    /// Optional labels for the transaction.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub labels: Option<Vec<String>>,
    /// Whether to seek user permission if required.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seek_permission: Option<bool>,
}

/// Result of internalizing a transaction.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InternalizeActionResult {
    /// True if the transaction was accepted.
    pub accepted: bool,
}

// =============================================================================
// List Outputs Types
// =============================================================================

/// Arguments for listing wallet outputs.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListOutputsArgs {
    /// Basket to list outputs from.
    pub basket: String,
    /// Optional tags to filter by.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tags: Option<Vec<String>>,
    /// How to match tags (any/all).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tag_query_mode: Option<QueryMode>,
    /// What to include in results.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub include: Option<OutputInclude>,
    /// Whether to include custom instructions.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub include_custom_instructions: Option<bool>,
    /// Whether to include tags.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub include_tags: Option<bool>,
    /// Whether to include labels.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub include_labels: Option<bool>,
    /// Maximum number of outputs to return (default 10, max 10000).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
    /// Number of outputs to skip (negative for newest-first).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offset: Option<i32>,
    /// Whether to seek user permission if required.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seek_permission: Option<bool>,
}

/// Result of listing wallet outputs.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListOutputsResult {
    /// The number of matching outputs across every page: at most `2^32 - 1`
    /// on the binary wire and a safe integer (`2^53 - 1`) on the HTTP JSON
    /// substrate; a wallet handed in as an instance is not checked. For a BRC-112 balance query (a basket of
    /// `balance <basket>` or `p <module> balance <basket>`) it is the
    /// balance instead, any 64-bit value, with no outputs and no BEEF: the
    /// reference's `PositiveInteger64OrZero` (`ts-stack@11faa7d16`
    /// `Wallet.interfaces.ts:36-44,662-673`; #843). A `u32` until 0.9.0.
    pub total_outputs: u64,
    /// Optional aggregated BEEF data; `BEEF`, an array of byte numbers, in
    /// JSON (#105).
    #[serde(rename = "BEEF", skip_serializing_if = "Option::is_none", default)]
    pub beef: Option<Vec<u8>>,
    /// The matching outputs.
    pub outputs: Vec<WalletOutput>,
}

// =============================================================================
// Relinquish Output Types
// =============================================================================

/// Arguments for relinquishing an output from a basket.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RelinquishOutputArgs {
    /// The basket containing the output.
    pub basket: String,
    /// The outpoint to relinquish.
    pub output: Outpoint,
}

/// Result of relinquishing an output.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RelinquishOutputResult {
    /// True if the output was successfully relinquished.
    pub relinquished: bool,
}

// =============================================================================
// Wallet Certificate Types
// =============================================================================

/// A wallet certificate with all fields.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WalletCertificate {
    /// Certificate type (base64 encoded); `type` in JSON, as BRC-100 names it (#105).
    #[serde(rename = "type")]
    pub certificate_type: String,
    /// Subject's public key (hex).
    pub subject: String,
    /// Serial number (base64 encoded).
    pub serial_number: String,
    /// Certifier's public key (hex).
    pub certifier: String,
    /// Revocation outpoint.
    pub revocation_outpoint: String,
    /// Signature (hex encoded).
    pub signature: String,
    /// Certificate fields.
    pub fields: crate::primitives::SeededIndexMap<String, String>,
}

/// Arguments for acquiring a certificate.
#[derive(Clone, Serialize, Deserialize)] // Debug: `certifier_url` via debug_redact (url_debug.rs)
#[serde(rename_all = "camelCase")]
pub struct AcquireCertificateArgs {
    /// Certificate type (base64 encoded); `type` in JSON, as BRC-100 names it (#105).
    #[serde(rename = "type")]
    pub certificate_type: String,
    /// Certifier's public key (hex).
    pub certifier: String,
    /// Acquisition protocol ("direct" or "issuance").
    pub acquisition_protocol: AcquisitionProtocol,
    /// Certificate fields.
    pub fields: crate::primitives::SeededIndexMap<String, String>,
    /// Serial number (required for direct acquisition).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub serial_number: Option<String>,
    /// Revocation outpoint (required for direct acquisition).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revocation_outpoint: Option<String>,
    /// Signature (required for direct acquisition).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    /// Certifier URL (required for issuance acquisition).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certifier_url: Option<String>,
    /// Keyring revealer (required for direct acquisition).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub keyring_revealer: Option<KeyringRevealer>,
    /// Keyring for subject (required for direct acquisition).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub keyring_for_subject: Option<crate::primitives::SeededIndexMap<String, String>>,
    /// Whether this is a privileged request.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub privileged: Option<bool>,
    /// Reason for privileged access.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub privileged_reason: Option<String>,
}

/// Arguments for listing certificates.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListCertificatesArgs {
    /// Certifier public keys to filter by.
    pub certifiers: Vec<String>,
    /// Certificate types to filter by.
    pub types: Vec<String>,
    /// Maximum number of certificates to return.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
    /// Number of certificates to skip.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offset: Option<u32>,
    /// Whether this is a privileged request.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub privileged: Option<bool>,
    /// Reason for privileged access.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub privileged_reason: Option<String>,
}

/// Certificate with optional keyring (returned from listCertificates).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CertificateResult {
    /// The certificate; its fields flat on the entry in JSON (#105).
    #[serde(flatten)]
    pub certificate: WalletCertificate,
    /// Optional keyring for field decryption.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub keyring: Option<crate::primitives::SeededIndexMap<String, String>>,
    /// Optional verifier (for prove operations).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verifier: Option<String>,
}

/// Result of listing certificates.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListCertificatesResult {
    /// Total number of matching certificates.
    pub total_certificates: u32,
    /// The matching certificates.
    pub certificates: Vec<CertificateResult>,
}

/// Arguments for proving a certificate.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProveCertificateArgs {
    /// The certificate to prove.
    pub certificate: WalletCertificate,
    /// Field names to reveal to the verifier.
    pub fields_to_reveal: Vec<String>,
    /// Verifier's public key (hex).
    pub verifier: String,
    /// Whether this is a privileged request.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub privileged: Option<bool>,
    /// Reason for privileged access.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub privileged_reason: Option<String>,
}

/// Result of proving a certificate.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProveCertificateResult {
    /// Keyring for the verifier to decrypt revealed fields.
    pub keyring_for_verifier: crate::primitives::SeededIndexMap<String, String>,
    /// The certificate (if requested).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certificate: Option<WalletCertificate>,
    /// The verifier's public key.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verifier: Option<String>,
}

/// Arguments for relinquishing a certificate.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RelinquishCertificateArgs {
    /// Certificate type (base64 encoded); `type` in JSON, as BRC-100 names it (#105).
    #[serde(rename = "type")]
    pub certificate_type: String,
    /// Serial number (base64 encoded).
    pub serial_number: String,
    /// Certifier's public key (hex).
    pub certifier: String,
}

/// Result of relinquishing a certificate.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RelinquishCertificateResult {
    /// True if the certificate was successfully relinquished.
    pub relinquished: bool,
}

// =============================================================================
// Discovery Types
// =============================================================================

/// Information about a certificate certifier.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IdentityCertifier {
    /// Name of the certifier.
    pub name: String,
    /// URL to the certifier's icon; required, as BRC-100 has it (#105).
    pub icon_url: String,
    /// Description of the certifier; required, as BRC-100 has it (#105).
    pub description: String,
    /// Trust level (1-10).
    pub trust: u8,
}

/// An identity certificate with certifier information.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IdentityCertificate {
    /// The base certificate; its fields flat on the entry in JSON (#105).
    #[serde(flatten)]
    pub certificate: WalletCertificate,
    /// Information about the certifier.
    pub certifier_info: IdentityCertifier,
    /// Publicly revealed keyring for field decryption (base64 values); an
    /// empty map when nothing is revealed.
    pub publicly_revealed_keyring: crate::primitives::SeededIndexMap<String, String>,
    /// Decrypted field values; an empty map when none.
    pub decrypted_fields: crate::primitives::SeededIndexMap<String, String>,
}

/// Arguments for discovering certificates by identity key.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscoverByIdentityKeyArgs {
    /// Identity key to search for.
    pub identity_key: String,
    /// Maximum number of certificates to return.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
    /// Number of certificates to skip.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offset: Option<u32>,
    /// Whether to seek user permission if required.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seek_permission: Option<bool>,
}

/// Arguments for discovering certificates by attributes.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscoverByAttributesArgs {
    /// Attributes to search for.
    pub attributes: crate::primitives::SeededIndexMap<String, String>,
    /// Maximum number of certificates to return.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
    /// Number of certificates to skip.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offset: Option<u32>,
    /// Whether to seek user permission if required.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seek_permission: Option<bool>,
}

/// Result of discovering certificates.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscoverCertificatesResult {
    /// Total number of matching certificates.
    pub total_certificates: u32,
    /// The matching certificates.
    pub certificates: Vec<IdentityCertificate>,
}

// =============================================================================
// Authentication Types
// =============================================================================

/// Result of checking authentication status.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthenticatedResult {
    /// True if the user is authenticated.
    pub authenticated: bool,
}

// =============================================================================
// Chain/Header Types
// =============================================================================

/// Result of getting the current blockchain height.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetHeightResult {
    /// The current block height.
    pub height: u32,
}

/// Arguments for getting a block header.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetHeaderArgs {
    /// The block height.
    pub height: u32,
}

/// Result of getting a block header.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetHeaderResult {
    /// The 80-byte block header (hex encoded).
    pub header: String,
}

/// Result of getting the wallet network.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetNetworkResult {
    /// The network ("mainnet" or "testnet").
    pub network: Network,
}

/// Result of getting the wallet version.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetVersionResult {
    /// The wallet version string.
    pub version: String,
}

// =============================================================================
// Validation Helpers
// =============================================================================

/// Validates a satoshi value: [`super::validation::validate_satoshis`] with
/// no minimum, the same verdicts and words.
pub fn validate_satoshis(value: u64, name: &str) -> crate::Result<u64> {
    super::validation::validate_satoshis(value, name, None)
}

/// Validates a description string (5-50 characters).
pub fn validate_description(desc: &str, name: &str) -> crate::Result<()> {
    if desc.len() < 5 {
        return Err(crate::Error::WalletError(format!(
            "Invalid {}: must be at least 5 characters, got {}",
            name,
            desc.len()
        )));
    }
    if desc.len() > 50 {
        return Err(crate::Error::WalletError(format!(
            "Invalid {}: must be at most 50 characters, got {}",
            name,
            desc.len()
        )));
    }
    Ok(())
}

/// Validates a key ID (1-800 characters).
pub fn validate_key_id(key_id: &str) -> crate::Result<()> {
    if key_id.is_empty() {
        return Err(crate::Error::ProtocolValidationError(
            "key ID must be at least 1 character".to_string(),
        ));
    }
    if key_id.len() > 800 {
        return Err(crate::Error::ProtocolValidationError(
            "key ID must be 800 characters or less".to_string(),
        ));
    }
    Ok(())
}

/// Validates a protocol name (5-400 characters, special handling for specific linkage revelation).
pub fn validate_protocol_name(name: &str) -> crate::Result<String> {
    let protocol_name = name.trim().to_lowercase();

    // Determine max length based on protocol type
    let max_len = if protocol_name.starts_with("specific linkage revelation ") {
        430
    } else {
        400
    };

    if protocol_name.len() > max_len {
        return Err(crate::Error::ProtocolValidationError(format!(
            "protocol name must be {} characters or less",
            max_len
        )));
    }
    if protocol_name.len() < 5 {
        return Err(crate::Error::ProtocolValidationError(
            "protocol name must be at least 5 characters".to_string(),
        ));
    }
    if protocol_name.contains("  ") {
        return Err(crate::Error::ProtocolValidationError(
            "protocol name cannot contain consecutive spaces".to_string(),
        ));
    }
    if !protocol_name
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == ' ')
    {
        return Err(crate::Error::ProtocolValidationError(
            "protocol name can only contain lowercase letters, numbers, and spaces".to_string(),
        ));
    }
    if protocol_name.ends_with(" protocol") {
        return Err(crate::Error::ProtocolValidationError(
            "protocol name should not end with ' protocol'".to_string(),
        ));
    }

    Ok(protocol_name)
}

#[cfg(test)]
#[path = "types_tests.rs"]
mod tests;
