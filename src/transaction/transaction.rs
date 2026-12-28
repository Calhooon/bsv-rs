//! Transaction.
//!
//! Represents a complete Bitcoin transaction with inputs, outputs, and metadata.
//! Provides parsing, serialization, signing, and fee computation functionality.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use serde_json::Value;

use super::amount;
use super::input::{self, TransactionInput};
use super::merkle_path::MerklePath;
use super::output::TransactionOutput;
use super::{source_link, transaction_size};
use crate::primitives::{sha256d, to_hex, Reader, SeededHashMap};
use crate::Result;

mod beef_doors;
mod builder;
mod ef_reader;
mod fields;
mod parts_debug;
mod reader;
mod sign_fee;
mod writer;
pub(in crate::transaction) use fields::{
    outpoint_txid, outpoint_txid_bytes, outpoint_txid_name, OutpointTxid,
};
pub use fields::{TransactionParts, TransactionPartsMut};
pub(in crate::transaction) use writer::write_plain;

/// Represents a complete Bitcoin transaction.
///
/// This struct encapsulates all the details required for creating, signing,
/// and processing a Bitcoin transaction, including inputs, outputs, version,
/// and lock time.
///
/// # Example
///
/// ```rust,ignore
/// use bsv_rs::transaction::{Transaction, TransactionInput, TransactionOutput, Txid};
///
/// let mut tx = Transaction::new();
/// tx.add_input(TransactionInput::new(Txid::from_hex("abc123...")?, 0))?;
/// tx.add_output(TransactionOutput::new(100_000, locking_script))?;
/// tx.fee(None, ChangeDistribution::Equal).await?;
/// tx.sign().await?;
/// ```
///
/// The four serialized fields are private (#843): read them through
/// [`version`](Self::version), [`inputs`](Self::inputs),
/// [`outputs`](Self::outputs) and [`lock_time`](Self::lock_time), write them
/// through [`set_version`](Self::set_version), [`set_lock_time`](Self::set_lock_time),
/// [`inputs_mut`](Self::inputs_mut), [`outputs_mut`](Self::outputs_mut) or
/// [`parts_mut`](Self::parts_mut), each of which clears the caches first, so
/// [`id`](Self::id), [`to_binary`](Self::to_binary) and [`to_hex`](Self::to_hex)
/// are always those of the current fields.
///
/// `Clone` and `Drop` walk the linked `source_transaction` ancestry with an
/// explicit stack, not by recursion (0.3.35, bsv-stack-lean #57): a chain of
/// unproven links a stranger's BEEF can carry is as deep as the BEEF is long,
/// and the derived glue spent several stack frames per link. `Debug` prints
/// each input's linked source as its txid, not its ancestry (0.3.35, P0-5c).
pub struct Transaction {
    // The four serialized fields and their three caches, in a struct whose
    // fields only the `sealed` module of `fields.rs` sees (#843, #869's
    // sixth fold): read through `version()`, `inputs()`, `outputs()`,
    // `lock_time()`, written through the doors there, every one of them
    // through `Fields::write`, which empties the caches before it lends.
    fields: fields::Fields,

    /// Metadata for attaching additional data to the transaction.
    ///
    /// This is not included in the serialized transaction.
    pub metadata: SeededHashMap<String, Value>,

    /// Merkle path (BRC-74 BUMP) proving this transaction is in a block.
    ///
    /// When set, indicates this transaction has been mined and has SPV proof.
    /// Used by `to_beef()` to determine when to stop walking the ancestry chain,
    /// save for a transaction of the 64-byte length that collides with a
    /// merkle inner node (CVE-2017-12842), whose path is set aside and whose
    /// sources are still walked.
    pub merkle_path: Option<MerklePath>,
}

crate::util::non_exhaustive::non_exhaustive_enum! {
    path = bsv_rs::transaction::ChangeDistribution;
/// Specifies how change should be distributed among change outputs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ChangeDistribution {
    /// Distribute change equally among all change outputs.
    Equal,
    /// Distribute change randomly using Benford's law distribution.
    Random,
}
}

/// Script offsets for efficient script retrieval from binary transaction data.
#[derive(Debug, Clone)]
pub struct ScriptOffsets {
    /// Offsets for input scripts.
    pub inputs: Vec<ScriptOffset>,
    /// Offsets for output scripts.
    pub outputs: Vec<ScriptOffset>,
}

/// Offset and length of a script within binary transaction data.
#[derive(Debug, Clone)]
pub struct ScriptOffset {
    /// Input/output index.
    pub index: usize,
    /// Byte offset within the transaction.
    pub offset: usize,
    /// Length of the script in bytes.
    pub length: usize,
}

/// The reference's words for bytes after a transaction
/// (`ts-stack@edf6e03` `Transaction.ts:462`, `:535`; #840).
pub(in crate::transaction) const TRAILING_DATA: &str =
    "Serialized transaction contains trailing data";

/// The reference's words for bytes after an EF transaction (`Transaction.ts:419`).
const EF_TRAILING_DATA: &str = "Serialized EF transaction contains trailing data";

/// Refuses a reader that has not reached its end, in `words`.
pub(in crate::transaction) fn refuse_trailing(reader: &Reader<'_>, words: &str) -> Result<()> {
    if reader.is_empty() {
        Ok(())
    } else {
        Err(crate::Error::TransactionError(words.to_string()))
    }
}

impl Transaction {
    /// Creates a new empty transaction with default version 1.
    #[must_use]
    pub fn new() -> Self {
        Self::with_params(1, Vec::new(), Vec::new(), 0)
    }

    /// Creates a new transaction with the specified parameters.
    #[must_use]
    pub fn with_params(
        version: u32,
        inputs: Vec<TransactionInput>,
        outputs: Vec<TransactionOutput>,
        lock_time: u32,
    ) -> Self {
        Self::from_parts(TransactionParts {
            version,
            inputs,
            outputs,
            lock_time,
            metadata: SeededHashMap::default(),
            merkle_path: None,
        })
    }
}

impl Transaction {
    /// Every transaction reachable from `self` through `source_transaction`
    /// links, keyed by txid.
    ///
    /// A txid reached more than once keeps ONE copy: any copy carrying a
    /// merkle path wins outright (a proven transaction needs no ancestry at
    /// all), otherwise the copy with the most linked sources wins, and only
    /// the winner is descended. That makes the gather independent of which
    /// object copy a particular input happens to hold (`Beef::add_input_proof`
    /// links each distinct parent once and hands later inputs a bare stub),
    /// and keeps the work linear even on a graph linked by an older,
    /// duplicating walk.
    pub(super) fn reachable_by_txid(&self) -> SeededHashMap<String, &Self> {
        /// Whether a copy's path proves it: it carries a merkle path the
        /// ambiguous-length rule does not set aside. A 64-byte transaction's
        /// path proves nothing (CVE-2017-12842, `is_ambiguous_merkle_leaf`), so
        /// it is judged as an unproven transaction here too, descended and its
        /// sources gathered, the way the readers judge it.
        fn proven(tx: &Transaction) -> bool {
            tx.merkle_path.is_some()
                && !crate::transaction::proof_ambiguity::is_ambiguous_merkle_leaf(tx.wire_len())
        }
        /// How much ancestry a copy carries: a proof beats every link count.
        fn linkage(tx: &Transaction) -> usize {
            if proven(tx) {
                usize::MAX
            } else {
                tx.inputs()
                    .iter()
                    .filter(|input| input.source_transaction.is_some())
                    .count()
            }
        }

        let mut by_txid: SeededHashMap<String, &Self> = SeededHashMap::default();
        let mut stack: Vec<&Self> = vec![self];
        while let Some(tx) = stack.pop() {
            match by_txid.entry(tx.id()) {
                std::collections::hash_map::Entry::Occupied(mut slot) => {
                    if linkage(tx) <= linkage(slot.get()) {
                        continue; // a copy at least as complete is already in
                    }
                    slot.insert(tx);
                }
                std::collections::hash_map::Entry::Vacant(slot) => {
                    slot.insert(tx);
                }
            }
            if proven(tx) {
                continue; // proven: its ancestry is not needed
            }
            for input in tx.inputs() {
                if let Some(source) = input.source_transaction.as_deref() {
                    stack.push(source);
                }
            }
        }
        by_txid
    }

    /// Verifies this transaction using SPV (Simplified Payment Verification).
    ///
    /// The walk is BY TXID, not by object graph: every transaction reachable
    /// through `source_transaction` links is gathered into a map keyed by txid
    /// (see the private `reachable_by_txid` walk) and each txid is then processed
    /// exactly once:
    ///
    /// 1. a transaction carrying a merkle path is checked against the chain
    ///    tracker and is not descended;
    /// 2. an unproven one has every output's amount read, its fee checked when
    ///    a fee model is given, every input's script executed with the source
    ///    looked up BY TXID in the map, and the reference's value rule applied
    ///    (its outputs may not spend more than its inputs);
    /// 3. the sources of an unproven transaction are queued by txid.
    ///
    /// Each input must link a source, and its `source_txid`, when 64 hex
    /// digits, must be that source's id (#848); the copy looked up is then
    /// one of the same id and bytes, so nothing depends on which copy of a
    /// parent an input holds: a BEEF that links each distinct parent once (the
    /// linear structure `Beef::add_input_proof` builds, where later inputs
    /// sourcing the same txid get a stub of the same id) verifies exactly like
    /// one that links every input in full. The earlier object-graph walk
    /// forced that second structure, which is exponential on a diamond chain
    /// (0.3.21).
    ///
    /// Refused in the reference's words (`ts-stack@edf6e03`
    /// `Transaction.ts:1336-1432`, `:1464-1474`), for every unproven
    /// transaction the walk reaches: an output amount absent or past 21e14,
    /// the output total past 21e14 (both before any input); an input that
    /// links no source (`... is missing an associated source transaction.
    /// ...`), whatever another input links; a source output that does not
    /// exist (in this crate's words, `Input N source output index out of
    /// bounds`); a source amount absent or past 21e14, the input total past
    /// 21e14; a linked source that is not the transaction the input names
    /// (`Verification failed because input N of transaction <txid> does not
    /// reference its supplied source transaction.`). An input that holds its
    /// spent output aside and links no source transaction (`from_ef`,
    /// `add_input_from`, `add_inputs_from_utxos`) links no ancestry, so it is
    /// refused at the first check (`missing an associated source transaction`);
    /// the reference, which builds a stand-in source, refuses it at the last
    /// (`does not reference its supplied source transaction`): the verdict is
    /// the same refusal, the words differ.
    ///
    /// Matches the Go SDK's `spv.Verify()` and TS SDK's `Transaction.verify()`,
    /// whose inputs share one source object per txid by reference.
    ///
    /// A transaction the walk reaches with no input, or with an input and no
    /// output, is refused, proven or not: the error names it and the
    /// streaming reader's kind (`NoInputs`, `NoOutputs`), the node's two
    /// checks in their order (bsv-script-lean@87f0461
    /// `lean/BsvScript/TxRules.lean:85-86`). Until 0.4.3 a transaction with no
    /// inputs was a synthetic root, exempt from the value rule; the node
    /// mines no such transaction, so a root carries an input and, to be
    /// judged without its ancestry, a merkle path (bsv-stack-lean #59). The
    /// TS SDK refuses the same two for an unmined transaction, in the same
    /// order (`ts-stack@edf6e03` `Transaction.ts:1336-1342`); this walk asks
    /// it of a proven one too, as the streaming reader does.
    ///
    /// Scripts run in the default mode under `memory_limit`, one budget in bytes for what an
    /// input's run holds, its stacks and a step's working memory together
    /// ([`crate::script::Spend::memory_limit`]), judged before each is allocated
    /// (bsv-rs#1244): `None` is 32,000,000 bytes (GHSA-752g-c73c-cpq3),
    /// `Some(usize::MAX)` no budget, and `Some(n)` the figure a caller on a memory-tight host
    /// that verifies an untrusted peer's transaction sets.
    /// `fee_model`, when given, is checked. An invalid script is `Err(TransactionError("Script
    /// validation failed for input N: …"))`; one stopped at the budget or by the allocator is
    /// `Err(ScriptEvaluationDeclined)`, a decline, never to be read as invalid (bsv-rs#38).
    /// Work is unbounded by default, as in the reference's `verify`, which has no
    /// work bound. [`Self::verify_with_work_budget`] and
    /// [`Self::verify_with_chain_params_and_work_budget`] add an optional local
    /// budget beside the memory budget, using [`crate::script::SpendParams::work_limit`]
    /// and [`super::StreamVerifier::set_work_limit`]'s one counter per input.
    /// Exceeding it is [`crate::script::NotJudgedCause::WorkBudgetExceeded`] on
    /// [`crate::Error::TransactionNotJudged`], never a script failure. A service door
    /// sets its own policy value; `None` keeps the reference's behavior.
    /// This counter cannot interrupt one arithmetic opcode; an elapsed-time
    /// bound must be external (#378).
    ///
    /// The node's mining checks — coinbase maturity, the confiscation maturity
    /// of a proven in-bundle confiscation maker's coin, finality, the
    /// pay-to-script-hash output rule and the confiscation form — are the
    /// streaming reader's, which applies them against a chain tip
    /// ([`super::verify_stream`]). This default-mode door is the SDK's
    /// reference verdicts and does not apply them, so it keeps the answers it
    /// gives today. Nor does it refuse a bundle whose two unproven transactions
    /// spend one in-bundle output — the streaming reader does
    /// ([`SpendRefusal::OutputNotAvailable`](super::beef_stream::SpendRefusal));
    /// a caller acting on this door's answer before a node's word keeps that
    /// cross-transaction check itself.
    ///
    /// # Errors
    ///
    /// `Error::TransactionError` for each refusal listed above, for a merkle
    /// path the tracker does not accept (`Invalid merkle path for transaction
    /// <txid>`), for a fee below the fee model's (`Fee is too low`) and for an
    /// invalid script; a fee model's error as it returns it; a tracker's error
    /// as `From<ChainTrackerError>` carries it; `Error::MerklePathError` for a
    /// merkle path [`MerklePath::compute_root`](super::MerklePath::compute_root)
    /// refuses for its transaction's txid (one that does not hold it, does not
    /// climb to a root, or has a step that reads as a transaction);
    /// `Error::ScriptEvaluationDeclined` for a script stopped at the memory
    /// budget or by the allocator.
    pub async fn verify(
        &self,
        chain_tracker: &dyn super::ChainTracker,
        fee_model: Option<&dyn super::FeeModel>,
        memory_limit: Option<usize>,
    ) -> Result<bool> {
        self.verify_with_work_budget(chain_tracker, fee_model, memory_limit, None)
            .await
    }
}

/// A transaction with no input, or with an input and no output, is no
/// transaction: the streaming reader's refusal (`beef_stream::no_transaction`)
/// for the whole-transaction path, naming the txid and the kind.
pub(super) fn refuse_no_transaction(tx: &Transaction, txid: &str) -> Result<()> {
    match super::beef_stream::no_transaction(tx.inputs().len(), tx.outputs().len()) {
        Some(reason) => Err(crate::Error::TransactionError(format!(
            "invalid transaction {}: {:?}",
            txid,
            reason.kind()
        ))),
        None => Ok(()),
    }
}

impl Drop for Transaction {
    /// Drops the linked ancestry one transaction at a time: every
    /// `source_transaction` is taken out before its owner is dropped, so no
    /// drop reaches below the one in hand.
    fn drop(&mut self) {
        let mut ancestry: Vec<Box<Self>> = self
            .inputs_mut()
            .iter_mut()
            .filter_map(|input| input.source_transaction.take())
            .collect();
        while let Some(mut tx) = ancestry.pop() {
            ancestry.extend(
                tx.inputs_mut()
                    .iter_mut()
                    .filter_map(|input| input.source_transaction.take()),
            );
        }
    }
}

impl Default for Transaction {
    fn default() -> Self {
        Self::new()
    }
}

impl PartialEq for Transaction {
    fn eq(&self, other: &Self) -> bool {
        self.to_binary() == other.to_binary()
    }
}

impl Eq for Transaction {}

#[cfg(test)]
mod tests_core;
#[cfg(test)]
mod tests_inputs;
