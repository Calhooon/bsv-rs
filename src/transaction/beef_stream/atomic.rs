//! [`atomic_unreached`] and [`AtomicNode`], BRC-95's atomic walk, moved unchanged from `beef_stream.rs` (#1187).

use std::collections::BTreeSet;

use crate::primitives::SeededHashMap;

use super::{Hash32, Kind, TxEntry};

/// BRC-95's atomic rule on the subject's dependency graph: the one walk of
/// both readers ([`BeefIndex::finish`](super::BeefIndex::finish) and `Beef::verify_structure`, 0.8.1;
/// the Lean's `finish`). `table` holds the BEEF's entries by txid (internal
/// byte order), raw or not, with the txids their inputs name ([`AtomicNode`]).
/// The subject is a raw entry, else [`Kind::SubjectMissing`]; the answer is
/// the entry the walk from it over the inputs of raw entries does not reach
/// that comes earliest in the Lean's trie order (the txid's bytes, each
/// byte's bits reversed, least first), or none when it reaches every entry.
///
/// Position is not judged: BRC-95 (`BRCs transactions/0095.md`) defines the
/// rule on the graph, the TypeScript writer puts the proven transactions
/// first (a raw unproven ancestor can follow its proven descendant), the Go
/// writer the subject last; until 0.8.0 both readers counted a spend only
/// after its parent and refused the former (the bsv-dd x402 refund, P0-65).
/// The graph follows the inputs of every raw entry, proven or not (the
/// owner's ruling, 2026-10-22); `@bsv/sdk` 3 cuts it at each proven
/// transaction (`Beef.ts:420-434`) and refuses a raw ancestor behind a proof,
/// a stated divergence; `Beef::to_binary_atomic` emits the cut closure.
pub(crate) fn atomic_unreached<T: AtomicNode>(
    subject: &Hash32,
    table: &mut SeededHashMap<Hash32, T>,
) -> Result<Option<Hash32>, Kind> {
    if !table.get(subject).is_some_and(AtomicNode::raw) {
        return Err(Kind::SubjectMissing);
    }
    // The Lean's `walk`: a txid the table carries and the walk has not
    // reached is reached, and the txids its inputs name are to be taken. The
    // mark is the entry's own: the walk allocates no table beside it.
    let mut todo: Vec<Hash32> = vec![*subject];
    while let Some(txid) = todo.pop() {
        if let Some(entry) = table.get_mut(&txid) {
            if !*entry.reached() {
                *entry.reached() = true;
                todo.extend_from_slice(entry.prevs());
            }
        }
    }
    // The Lean's `failing`, the marks cleared, the unreached by their bytes.
    let left: BTreeSet<Hash32> = table
        .iter_mut()
        .filter_map(|(txid, entry)| (!std::mem::take(entry.reached())).then_some(*txid))
        .collect();
    let trie_order = |txid: &Hash32| txid.map(u8::reverse_bits);
    let mut unreached: Option<Hash32> = None;
    for txid in left {
        if unreached.is_none_or(|u| trie_order(&txid) < trie_order(&u)) {
            unreached = Some(txid);
        }
    }
    Ok(unreached)
}

/// An entry as the atomic walk reads it ([`atomic_unreached`]).
pub(crate) trait AtomicNode {
    /// Its raw bytes are in the BEEF (a txid-only entry's are not).
    fn raw(&self) -> bool;
    /// The txids its inputs name, when it is raw.
    fn prevs(&self) -> &[Hash32];
    /// The walk's mark, false between walks.
    fn reached(&mut self) -> &mut bool;
}

impl AtomicNode for TxEntry {
    fn raw(&self) -> bool {
        self.raw
    }
    fn prevs(&self) -> &[Hash32] {
        &self.prevs
    }
    fn reached(&mut self) -> &mut bool {
        &mut self.reached
    }
}
