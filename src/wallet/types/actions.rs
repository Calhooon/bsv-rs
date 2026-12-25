//! The action status, the createAction records and results and the listed action records.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::{
    base64_bytes, byte_array, byte_array_option, hex_bytes, hex_bytes_option, hex_txid,
    hex_txid_option, hex_txid_vec_option, review_txid, Outpoint, SatoshiValue,
};

use crate::transaction::Txid;
use serde::{Deserialize, Serialize};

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
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Completed => "completed",
            Self::Unprocessed => "unprocessed",
            Self::Sending => "sending",
            Self::Unproven => "unproven",
            Self::Unsigned => "unsigned",
            Self::NoSend => "nosend",
            Self::NonFinal => "nonfinal",
            Self::Failed => "failed",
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
#[derive(Clone, Serialize, Deserialize)]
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
    /// Merged BEEF of competing transactions (an array of byte numbers in JSON).
    #[serde(
        with = "byte_array_option",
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
    #[serde(deserialize_with = "byte_array::byte_member")]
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
    #[serde(
        deserialize_with = "byte_array::optional_byte_member",
        skip_serializing_if = "Option::is_none",
        default
    )]
    pub tx: Option<Vec<u8>>,
    /// Change outpoints for noSend transactions.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub no_send_change: Option<Vec<Outpoint>>,
    /// Results of transactions sent with this action.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub send_with_results: Option<Vec<SendWithResult>>,
    /// Transaction needing signatures (if `sign_and_process` is false).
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
    /// Full BEEF when available (an array of byte numbers in JSON).
    #[serde(
        with = "byte_array_option",
        skip_serializing_if = "Option::is_none",
        default
    )]
    pub beef: Option<Vec<u8>>,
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
#[derive(Clone, Serialize, Deserialize)]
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
