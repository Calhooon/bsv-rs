//! # BSV Transaction
//!
//! Transaction construction, signing, serialization, and SPV verification.
//!
//! This module provides:
//! - Transaction building with inputs and outputs
//! - Input/Output management
//! - Fee calculation and change distribution
//! - Signing with script templates
//! - Serialization (hex, binary, Extended Format)
//! - `MerklePath` (BRC-74 BUMP) for merkle proofs
//! - BEEF format (BRC-62/95/96) for SPV proofs
//! - Fee models for computing transaction fees
//! - Broadcaster trait for transaction broadcasting
//! - `ChainTracker` trait for SPV verification
//!
//! # Example
//!
//! ```rust,ignore
//! use bsv_rs::transaction::{Transaction, TransactionInput, TransactionOutput, ChangeDistribution, Txid};
//! use bsv_rs::script::LockingScript;
//!
//! // Create a new transaction
//! let mut tx = Transaction::new();
//!
//! // Add an input
//! tx.add_input(TransactionInput::new(Txid::from_hex("abc123...")?, 0))?;
//!
//! // Add an output
//! tx.add_output(TransactionOutput::new(
//!     100_000,
//!     LockingScript::from_hex("76a914...88ac")?,
//! ))?;
//!
//! // Compute fees and sign
//! tx.fee(None, ChangeDistribution::Equal).await?;
//! tx.sign().await?;
//!
//! // Serialize
//! let hex = tx.to_hex();
//! let txid = tx.id();
//! ```
//!
//! # Fee Models
//!
//! ```rust,ignore
//! use bsv_rs::transaction::{FeeModel, SatoshisPerKilobyte};
//!
//! // 100 satoshis per kilobyte
//! let fee_model = SatoshisPerKilobyte::new(100);
//! let fee = fee_model.compute_fee(&tx)?;
//! ```
//!
//! # BEEF Format
//!
//! ```rust,ignore
//! use bsv_rs::transaction::{Beef, MerklePath};
//!
//! // Parse BEEF from hex
//! let beef = Beef::from_hex("0100beef...")?;
//!
//! // Validate structure
//! assert!(beef.is_valid(false));
//!
//! // Find a transaction
//! if let Some(tx) = beef.find_txid("abc123...") {
//!     println!("Found transaction");
//! }
//! ```
//!
//! # Chain Tracking
//!
//! ```rust,ignore
//! use bsv_rs::transaction::{ChainTracker, MockChainTracker};
//!
//! // Create a mock tracker for testing
//! let mut tracker = MockChainTracker::new(1000);
//! tracker.add_root(999, "merkle_root_hex".to_string());
//!
//! // Verify a merkle root
//! let is_valid = tracker.is_valid_root_for_height("merkle_root_hex", 999)?;
//! ```
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

mod amount;
pub mod beef;
mod beef_raw_frame;
pub mod beef_stream;
pub mod beef_tx;
pub mod broadcaster;
pub mod broadcasters;
pub mod chain_tracker;
pub mod chain_trackers;
mod checks;
mod credential_debug;
mod endpoint_text;
pub mod fee_model;
pub mod fee_models;
pub mod input;
mod judge;
mod merkle_node;
pub mod merkle_path;
#[cfg(test)]
mod merkle_path_603_tests;
mod merkle_path_batch;
#[cfg(test)]
mod merkle_path_batch_tests;
mod merkle_path_legal;
mod merkle_path_position;
#[cfg(test)]
mod merkle_path_position_tests;
#[cfg(test)]
mod merkle_path_shared_tests;
mod merkle_path_tsc;
mod merkle_path_verify;
mod merkle_path_walk;
/// The block word of a coin made before Genesis against the default mode's
/// second evaluation of the same spend (#1850).
#[cfg(test)]
mod pre_genesis_word_tests;
#[cfg(test)]
pub(crate) use merkle_path_walk::pairs_hashed;
pub mod output;
pub(crate) mod proof_ambiguity;
mod size;
mod source_link;
mod spending;
mod spending_ref;
#[allow(
    clippy::module_inception,
    reason = "`transaction::transaction::Transaction` is a public path"
)]
pub mod transaction;
pub mod tx_json;
mod tx_reader;
mod txid;
mod verification_flags;
mod verify;
mod verify_refusal;
mod work_budget;

// Re-exports for convenience
pub use crate::error::TransportFault;
pub use beef::{
    Beef, BeefLinkBudget, BeefLinkLimits, BeefParseBudget, BeefValidationResult, LinkedTransaction,
    SortResult,
};
pub use beef_stream::{
    referenced_outpoints, resume, verify_stream, verify_stream_async, verify_stream_structure,
    verify_stream_two_pass, verify_stream_two_pass_with_chain_params, AsyncByteSource,
    AsyncStreamVerifier, BeefDecoder, BeefIndex, BeefStream, Cursor, CursorTip, Element, Headers,
    Kind, LastEntrySpend, LastEntryUndetermined, Progress, ReaderDecline, Reason, Refusal,
    StreamMemoryBound, StreamMemoryBudget, StreamVerifier, Timed, TipProof, Verdict,
};
pub use beef_tx::{BeefTx, TxDataFormat, ATOMIC_BEEF, BEEF_V1, BEEF_V2};
pub use broadcaster::{
    is_broadcast_failure, is_broadcast_success, BroadcastFailure, BroadcastResponse,
    BroadcastResult, BroadcastStatus, Broadcaster,
};
#[allow(deprecated, reason = "re-exported for their callers (#350)")]
pub use broadcasters::{
    ArcBroadcaster, ArcConfig, TeranodeBroadcaster, TeranodeConfig, WhatsOnChainBroadcaster,
    WocBroadcastConfig, WocBroadcastNetwork,
};
pub use chain_tracker::{
    AlwaysValidChainTracker, ChainTracker, ChainTrackerError, MockChainTracker,
};
pub use chain_trackers::{
    BlockHeadersServiceConfig, BlockHeadersServiceTracker, HeaderRefusal, HeaderWindow,
    WhatsOnChainTracker, WindowedChainTracker, WocNetwork, DEFAULT_HEADERS_URL,
    DEFAULT_WOC_TIMEOUT_MS,
};
pub use checks::{
    check_coinbase_transaction, check_inputs, check_regular_transaction, is_final, CoinFacts,
    CoinOrigin, CoinsRefusal, TransactionRefusal,
};
pub(crate) use checks::{sig_ops, unlocking, value_out};
pub use fee_model::{FeeModel, FixedFee};
#[allow(deprecated, reason = "re-exported for their callers (#350)")]
pub use fee_models::{
    LivePolicy, LivePolicyConfig, SatoshisPerKilobyte, DEFAULT_CACHE_TTL_SECS,
    DEFAULT_FALLBACK_RATE, DEFAULT_POLICY_URL,
};
pub use input::{TransactionInput, Utxo};
pub use judge::{JudgeRefusal, SpendContext, TransactionJudged, TxFormat};
pub use merkle_path::{MerkleHash, MerkleNode, MerklePath, MerklePathLeaf};
pub use output::TransactionOutput;
pub use size::{transaction_input_size, transaction_output_size, transaction_size, var_uint_size};
pub use spending::{
    verify_input, DefaultMode, InputRefusal, InputRules, InputVerified, NodeFigures,
    SpendingTransaction,
};
/// The digest of a transaction read in place (#1851), for this crate's tests and fuzz crate
/// alone; no part of the API.
#[cfg(feature = "internal-test-doors")]
#[doc(hidden)]
pub use spending_ref::digest_in_place_for_test;
pub use spending_ref::SpendingTransactionRef;
pub use transaction::{
    ChangeDistribution, ScriptOffset, ScriptOffsets, Transaction, TransactionParts,
    TransactionPartsMut,
};
pub use tx_reader::{TxEvent, TxReadReason, TxReadRefusal, TxReader, TxStep};
pub use txid::Txid;
pub use work_budget::WorkBudget;

// Sighash constants re-exported for convenience
pub use crate::primitives::bsv::sighash::{
    SIGHASH_ALL, SIGHASH_ANYONECANPAY, SIGHASH_FORKID, SIGHASH_NONE, SIGHASH_SINGLE,
};

/// `Transaction`, `MerklePath` and `Beef` are shared across threads: a
/// `RefCell` added under one fails every build, wasm32 included (#843d1;
/// their files stand at the ratchet's line limits, so the proof sits here).
const _: () = {
    const fn shareable<T: Send + Sync>() {}
    shareable::<Transaction>();
    shareable::<MerklePath>();
    shareable::<Beef>();
    // gained `Sync` with #843d1 and held since its fold, so a later
    // `RefCell` cannot take it away silently
    shareable::<TransactionParts>();
    shareable::<TransactionPartsMut<'static>>();
    shareable::<Utxo>();
};
