//! BEEF format (BRC-62/95/96) for SPV transaction proofs.
//!
//! BEEF (Background Evaluation Extended Format) is the standard format for
//! exchanging SPV (Simplified Payment Verification) transaction proofs.
//!
//! # Supported Standards
//!
//! - **BRC-62**: BEEF V1 format
//! - **BRC-74**: BUMP (BSV Unified Merkle Path) format for merkle proofs
//! - **BRC-95**: Atomic BEEF for single-transaction proofs
//! - **BRC-96**: BEEF V2 with TXID-only extension
//!
//! # Example
//!
//! ```rust,ignore
//! use bsv_rs::transaction::Beef;
//!
//! // Parse from hex
//! let beef = Beef::from_hex("...")?;
//!
//! // Validate structure
//! assert!(beef.is_valid(false));
//!
//! // Find a transaction
//! if let Some(tx) = beef.find_txid("abc123...".parse()?) {
//!     println!("Found transaction");
//! }
//!
//! // Serialize back
//! let hex = beef.to_hex()?;
//! ```
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::beef_tx::{BeefTx, BEEF_V2};
use super::txid::Txid;

// The Atomic BEEF writer (#798's closure; the transaction door's subject-last form, 0.8.8's fold).
#[path = "beef_atomic.rs"]
mod atomic;
mod collect;
// The writers' check and `merge_beef`'s verdict (#817), in the same selection.
mod in_memory;
mod index;
mod inherent;
mod link;
mod link_budget;
mod link_limits;
mod link_weight;
mod merge_entry;
// The opt-in parse-side heap bound, the read sibling of the link bound (#1244).
mod merge_graph;
mod parse_budget;
// The one-pass fold of a block's proofs and its exactness test (#1165).
mod proof_fold;
// Which BUMP proves an entry, and the doors that attach it (#101).
mod proof_link;
// The rows and the doors to them, held by the compiler (#843b).
mod rows;
mod signing;
#[path = "beef_writable.rs"]
mod writable;
use super::merkle_path::MerklePath;
use crate::primitives::{SeededHashMap, SeededHashSet};
pub use link::{BeefLinkBudget, LinkedTransaction};
pub use link_limits::BeefLinkLimits;
pub use parse_budget::BeefParseBudget;

/// Result of sorting transactions in a BEEF; each list holds [`Txid`]s
/// since #843b (their display text until then).
///
/// An answer this crate produces, so it is `#[non_exhaustive]` (#843): read
/// the fields, end a pattern over it in `..`, and build one (a test double's)
/// with [`SortResult::new`] and the `with_` setters.
///
/// ```compile_fail,E0639
/// fn rebuilt(value: bsv_rs::transaction::SortResult) -> bsv_rs::transaction::SortResult {
///     bsv_rs::transaction::SortResult { ..value }
/// }
/// ```
///
/// ```
/// fn kept(value: bsv_rs::transaction::SortResult) -> bsv_rs::transaction::SortResult {
///     value
/// }
/// ```
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct SortResult {
    /// TXIDs of inputs that are missing from the BEEF.
    pub missing_inputs: Vec<Txid>,
    /// TXIDs of transactions that are not valid (no proof and don't chain to proofs).
    pub not_valid: Vec<Txid>,
    /// TXIDs of valid transactions.
    pub valid: Vec<Txid>,
    /// TXIDs of transactions that have missing inputs.
    pub with_missing_inputs: Vec<Txid>,
    /// TXIDs of txid-only transactions.
    pub txid_only: Vec<Txid>,
}

crate::util::non_exhaustive::assert_no_drop!(SortResult, bsv_rs::transaction::SortResult);

impl SortResult {
    /// An empty result: no list holds a txid.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the txids of the inputs missing from the BEEF.
    #[must_use]
    pub fn with_missing_inputs(mut self, txids: Vec<Txid>) -> Self {
        self.missing_inputs = txids;
        self
    }

    /// Sets the txids of the transactions that are not valid.
    #[must_use]
    pub fn with_not_valid(mut self, txids: Vec<Txid>) -> Self {
        self.not_valid = txids;
        self
    }

    /// Sets the txids of the valid transactions.
    #[must_use]
    pub fn with_valid(mut self, txids: Vec<Txid>) -> Self {
        self.valid = txids;
        self
    }

    /// Sets the txids of the transactions that have missing inputs.
    #[must_use]
    pub fn with_with_missing_inputs(mut self, txids: Vec<Txid>) -> Self {
        self.with_missing_inputs = txids;
        self
    }

    /// Sets the txids of the txid-only entries.
    #[must_use]
    pub fn with_txid_only(mut self, txids: Vec<Txid>) -> Self {
        self.txid_only = txids;
        self
    }
}

/// Result of BEEF validation.
///
/// An answer this crate produces, so it is `#[non_exhaustive]` (#843): read
/// the fields, end a pattern over it in `..`, and build one (a test double's)
/// with [`BeefValidationResult::new`].
///
/// ```compile_fail,E0639
/// fn rebuilt(value: bsv_rs::transaction::BeefValidationResult) -> bsv_rs::transaction::BeefValidationResult {
///     bsv_rs::transaction::BeefValidationResult { ..value }
/// }
/// ```
///
/// ```
/// fn kept(value: bsv_rs::transaction::BeefValidationResult) -> bsv_rs::transaction::BeefValidationResult {
///     value
/// }
/// ```
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct BeefValidationResult {
    /// Whether the BEEF is structurally valid.
    pub valid: bool,
    /// Merkle roots keyed by block height (to be verified by chain tracker).
    pub roots: RootsByHeight,
}

crate::util::non_exhaustive::assert_no_drop!(
    BeefValidationResult,
    bsv_rs::transaction::BeefValidationResult
);

/// The released shape of [`BeefValidationResult::roots`], named once so the
/// field carries no attribute of its own (#1166).
#[allow(
    clippy::disallowed_types,
    reason = "a public shape released on the standard hasher"
)]
pub(crate) type RootsByHeight = std::collections::HashMap<u32, String>;

impl BeefValidationResult {
    /// The verdict and the merkle roots it rests on, keyed by block height.
    #[must_use]
    pub fn new(valid: bool, roots: RootsByHeight) -> Self {
        Self { valid, roots }
    }
}

/// BEEF (Background Evaluation Extended Format) for SPV proofs.
///
/// A BEEF contains:
/// - A list of BUMPs (merkle paths) proving transactions are in blocks
/// - A list of transactions (full or txid-only)
///
/// Transactions must be sorted in dependency order (oldest first).
///
/// The entries and the BUMPs are read through [`txs`](Self::txs) and
/// [`bumps`](Self::bumps) and changed through the doors alone (#843b): the
/// txid index, the sort and wire marks and every entry's BUMP position are
/// always those of the rows held (`beef/rows.rs`). `Clone` and `Debug` are
/// written there.
pub struct Beef {
    /// BEEF format version (V1 or V2).
    pub version: u32,
    /// For Atomic BEEF, the target transaction ID: a [`Txid`] since #843b,
    /// so a text that is no txid cannot be held.
    pub atomic_txid: Option<Txid>,
    /// The entries, the BUMPs and what is derived from them, every field
    /// private to `rows.rs`' `sealed` module.
    rows: rows::Rows,
}

impl Default for Beef {
    fn default() -> Self {
        Self::new()
    }
}

/// [`Beef::sort_txs`]'s order of `txs` (every position once) and result,
/// from the entries alone: `merge_beef` walks an unsorted source by it
/// (#621's second fold, `Beef.ts:360-373`); `inputs[i]` the txids entry `i`
/// waits on (its `input_txids`, or its mutated transaction's).
#[allow(
    clippy::indexing_slicing,
    reason = "every position is below `n`, the length of `txids` and of each list built here"
)]
fn dependency_order(txs: &[BeefTx], inputs: &[&[Txid]]) -> (Vec<usize>, SortResult) {
    use std::cmp::Reverse;
    use std::collections::BinaryHeap;

    let mut result = SortResult::default();
    let mut valid_txids: SeededHashMap<Txid, bool> = SeededHashMap::default();
    let txids: Vec<Txid> = txs.iter().map(BeefTx::txid).collect();
    let kinds = entries_by_kind(txs, inputs, &txids, &mut valid_txids, &mut result);

    // Each pending transaction waits on its inputs that are not valid
    // yet; `dependents` lists the waiters of each such txid.
    let n = txs.len();
    let mut waiting_on = vec![0usize; n];
    let mut dependents: SeededHashMap<Txid, Vec<usize>> = SeededHashMap::default();
    for &i in &kinds.pending {
        wait_on_inputs(i, inputs, &valid_txids, &mut waiting_on, &mut dependents);
    }

    // Accept in (scan, position) order. A transaction's scan is the first
    // in which every input it waits on was valid before its position: an
    // input made valid at (scan s, position p) counts from scan s for a
    // waiter after p, and from scan s + 1 for a waiter before p. A txid is
    // valid from its first accepted entry.
    let mut scan = vec![0usize; n];
    let mut accepted = vec![false; n];
    let mut ready: BinaryHeap<Reverse<(usize, usize)>> = kinds
        .pending
        .iter()
        .filter(|&&i| waiting_on[i] == 0)
        .map(|&i| Reverse((0, i)))
        .collect();
    let mut sorted_pending: Vec<usize> = Vec::new();
    while let Some(Reverse((s, i))) = ready.pop() {
        accepted[i] = true;
        sorted_pending.push(i);
        if valid_txids.insert(txids[i], true).is_some() {
            continue; // a repeated txid: its waiters were released already
        }
        for j in dependents.remove(&txids[i]).unwrap_or_default() {
            let from = if i < j { s } else { s + 1 };
            scan[j] = scan[j].max(from);
            waiting_on[j] -= 1;
            if waiting_on[j] == 0 {
                ready.push(Reverse((scan[j], j)));
            }
        }
    }

    let not_valid = left_not_valid(kinds.pending, &accepted, &txids, &valid_txids, &mut result);

    // Reorder transactions - build new order indices
    let mut new_order: Vec<usize> = Vec::with_capacity(n);
    new_order.extend(&kinds.with_missing);
    new_order.extend(&not_valid);
    new_order.extend(&kinds.txid_only);
    new_order.extend(&kinds.with_proof);
    new_order.extend(&sorted_pending);

    (new_order, result)
}

/// [`dependency_order`]'s entries by kind, each list in entry order, named so
/// that no two lists of positions can trade places unseen.
struct EntryKinds {
    /// The entries whose proof vouches.
    with_proof: Vec<usize>,
    /// The txid-only entries.
    txid_only: Vec<usize>,
    /// The unproven entries with an input this BEEF does not hold.
    with_missing: Vec<usize>,
    /// The unproven entries whose inputs are all held (the pending).
    pending: Vec<usize>,
}

/// [`dependency_order`]'s reading of the entries by kind ([`EntryKinds`]).
/// The txids of the entries whose proof vouches and of the txid-only ones are
/// marked valid in `valid_txids`; `result` takes the txid-only txids, the
/// missing inputs and the txids of the entries that have one.
fn entries_by_kind(
    txs: &[BeefTx],
    inputs: &[&[Txid]],
    txids: &[Txid],
    valid_txids: &mut SeededHashMap<Txid, bool>,
    result: &mut SortResult,
) -> EntryKinds {
    let known: SeededHashSet<Txid> = txids.iter().copied().collect();

    // Separate transactions by type
    let mut with_proof: Vec<usize> = Vec::new();
    let mut txid_only: Vec<usize> = Vec::new();
    let mut queue: Vec<usize> = Vec::new();

    let rows = txs.iter().zip(txids).zip(inputs).enumerate();
    for (i, ((tx, &txid), &ins)) in rows {
        // CVE-2017-12842 (the fourth way): a 64-byte proven entry's proof does
        // not vouch (`proof_vouches`); it is judged as an unproven transaction,
        // so it joins the `queue` and its inputs (its populated `input_txids`)
        // are required below like any unproven entry's.
        if tx.proof_vouches() {
            valid_txids.insert(txid, true);
            with_proof.push(i);
        } else if tx.is_txid_only() && ins.is_empty() {
            valid_txids.insert(txid, true);
            txid_only.push(i);
            result.txid_only.push(txid);
        } else {
            queue.push(i);
        }
    }

    // Check for missing inputs
    let mut with_missing: Vec<usize> = Vec::new();
    let mut pending: Vec<usize> = Vec::new();

    for i in queue {
        let (Some(&txid), Some(&ins)) = (txids.get(i), inputs.get(i)) else {
            continue;
        };
        let mut has_missing = false;
        for input_txid in ins {
            if !known.contains(input_txid) {
                result.missing_inputs.push(*input_txid);
                has_missing = true;
            }
        }
        if has_missing {
            with_missing.push(i);
            result.with_missing_inputs.push(txid);
        } else {
            pending.push(i);
        }
    }
    EntryKinds {
        with_proof,
        txid_only,
        with_missing,
        pending,
    }
}

/// Entry `i` of [`dependency_order`]'s pending entries waits on each of its
/// inputs that is not valid yet: one more in `waiting_on[i]` and `i` among
/// that txid's `dependents`, for each.
#[allow(
    clippy::indexing_slicing,
    reason = "`i` is a pending entry's position, below the length of `inputs` and `waiting_on`"
)]
fn wait_on_inputs(
    i: usize,
    inputs: &[&[Txid]],
    valid_txids: &SeededHashMap<Txid, bool>,
    waiting_on: &mut [usize],
    dependents: &mut SeededHashMap<Txid, Vec<usize>>,
) {
    for input_txid in inputs[i] {
        if !valid_txids.contains_key(input_txid) {
            waiting_on[i] += 1;
            dependents.entry(*input_txid).or_default().push(i);
        }
    }
}

/// The pending entries [`dependency_order`]'s scans did not accept, in entry
/// order, their txids named not valid in `result`; `result` also takes the
/// valid txids, which are complete once the scans end.
#[allow(
    clippy::indexing_slicing,
    reason = "each pending position is below the length of `accepted` and `txids`"
)]
fn left_not_valid(
    pending: Vec<usize>,
    accepted: &[bool],
    txids: &[Txid],
    valid_txids: &SeededHashMap<Txid, bool>,
    result: &mut SortResult,
) -> Vec<usize> {
    // Remaining are not valid
    let not_valid: Vec<usize> = pending.into_iter().filter(|&i| !accepted[i]).collect();
    for &i in &not_valid {
        result.not_valid.push(txids[i]);
    }

    // Collect valid txids
    result.valid = valid_txids.keys().copied().collect();
    not_valid
}

#[cfg(test)]
mod bump_index_width_1650_tests;
#[cfg(test)]
mod equivalence_tests;
#[cfg(test)]
use equivalence_tests::iterative_equivalence_tests;
#[cfg(test)]
mod index_817_tests;
#[cfg(test)]
mod merge_entry_621_tests;
#[cfg(test)]
mod prepass_621_tests;
#[cfg(test)]
mod proof_fold_tests;
#[cfg(test)]
mod proof_fold_trim_tests;
#[cfg(test)]
pub(crate) mod proof_merge_tests;
#[cfg(test)]
mod reattach_tests;
#[cfg(test)]
mod reference_603_tests;
#[cfg(test)]
mod unit_ef_tests;
#[cfg(test)]
mod unit_tests;
