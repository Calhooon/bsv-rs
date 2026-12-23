//! [`atomic_unreached`] and [`AtomicNode`], BRC-95's atomic walk, moved unchanged from `beef_stream.rs` (#1187).
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use crate::primitives::SeededHashMap;

use super::door::Table;
use super::{BeefIndex, Hash32, Kind, Reason, Refusal, TxEntry};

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
/// writer the subject last.
/// The graph follows the inputs of every raw entry, proven or not (the
/// decision of 2026-10-22); `@bsv/sdk` 3 cuts it at each proven
/// transaction (`Beef.ts:420-434`) and refuses a raw ancestor behind a proof,
/// a stated divergence; `Beef::to_binary_atomic` emits the cut closure.
pub(crate) fn atomic_unreached<T: AtomicNode>(
    subject: &Hash32,
    table: &mut impl Graph<T>,
    stack: &mut Vec<(Hash32, usize)>,
) -> Result<Option<Hash32>, Kind> {
    if !table.node(subject).is_some_and(|n| AtomicNode::raw(n)) {
        return Err(Kind::SubjectMissing);
    }
    // The Lean's `walk`: a txid the table carries and the walk has not
    // reached is reached, and the txids its inputs name are to be taken. The
    // mark is the entry's own, set as the entry is put on the stack, so the
    // stack holds each entry once at the most: the caller makes it with room
    // for every entry, and it never grows past that room. Each stack entry
    // is a txid and the next of its inputs to take.
    if let Some(entry) = table.node_mut(subject) {
        *entry.reached() = true;
    }
    stack.push((*subject, 0));
    while let Some((txid, next)) = stack.last_mut() {
        let prev = table.node(txid).and_then(|e| e.prevs().get(*next).copied());
        let Some(prev) = prev else {
            stack.pop();
            continue;
        };
        *next += 1;
        if let Some(entry) = table.node_mut(&prev) {
            if !*entry.reached() {
                *entry.reached() = true;
                stack.push((prev, 0));
            }
        }
    }
    // The Lean's `failing`, the marks cleared: the least unreached by the
    // trie order, read in the same pass.
    let trie_order = |txid: &Hash32| txid.map(u8::reverse_bits);
    let mut unreached: Option<Hash32> = None;
    table.each_mut(&mut |txid, entry| {
        if !std::mem::take(entry.reached())
            && unreached.is_none_or(|u| trie_order(txid) < trie_order(&u))
        {
            unreached = Some(*txid);
        }
    });
    Ok(unreached)
}

/// The table the atomic walk reads: its entries by txid, and each changed in
/// place.
pub(crate) trait Graph<T> {
    fn node(&self, txid: &Hash32) -> Option<&T>;
    fn node_mut(&mut self, txid: &Hash32) -> Option<&mut T>;
    fn each_mut(&mut self, f: &mut dyn FnMut(&Hash32, &mut T));
}

impl<T> Graph<T> for SeededHashMap<Hash32, T> {
    fn node(&self, txid: &Hash32) -> Option<&T> {
        self.get(txid)
    }
    fn node_mut(&mut self, txid: &Hash32) -> Option<&mut T> {
        self.get_mut(txid)
    }
    fn each_mut(&mut self, f: &mut dyn FnMut(&Hash32, &mut T)) {
        for (txid, entry) in self.iter_mut() {
            f(txid, entry);
        }
    }
}

impl Graph<TxEntry> for Table<Hash32, TxEntry> {
    fn node(&self, txid: &Hash32) -> Option<&TxEntry> {
        self.get(txid)
    }
    fn node_mut(&mut self, txid: &Hash32) -> Option<&mut TxEntry> {
        self.get_mut(txid)
    }
    fn each_mut(&mut self, f: &mut dyn FnMut(&Hash32, &mut TxEntry)) {
        for (txid, entry) in self.iter_mut() {
            f(txid, entry);
        }
    }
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

/// The end of a streaming reading (moved from `index.rs`, #91).
impl BeefIndex {
    /// The atomic check at the end (the Lean's `finish`), on the subject's
    /// graph (BRC-95, 0.8.1): the subject is a raw transaction of the BEEF,
    /// else `SubjectMissing` at `subject_at`; then one walk from the subject
    /// over the inputs of raw entries (the `prevs` kept under the subject),
    /// and every entry, raw or txid-only, must be reached. Position is not
    /// judged. The entry a refusal names is the earliest the walk does not
    /// reach in the Lean's trie order (the txid's bytes, each byte's bits
    /// reversed, least leading), at its offset.
    ///
    /// Ahead of it, a transaction still held for a parent that never came
    /// (bsv-rs#240) is refused: the earliest held on the wire, at its
    /// earliest input that names no transaction of the index,
    /// [`Kind::InputNamesNoElement`].
    ///
    /// # Errors
    ///
    /// A [`Refusal`]: `Reason::InputNamesNoElement` at the earliest held
    /// transaction's input that names nothing the index holds; under a
    /// subject, `Reason::SubjectMissing` at `subject_at` when the subject is
    /// no raw transaction of the index, then `Reason::UnrelatedTransaction`
    /// at the offset of the earliest entry, by the trie order, the walk from
    /// the subject does not reach.
    pub fn finish(&mut self, subject: Option<&Hash32>, subject_at: u64) -> Result<(), Refusal> {
        // A call of its own with no bound: the work list is judged as every
        // ask is, and with no limit it is never refused.
        self.ledger.begin(None);
        let mut stack = self
            .ledger
            .lease(self.walk_room(subject))
            .unwrap_or_default();
        let finished = self.finish_with(subject, subject_at, &mut stack);
        self.ledger.end_lease(stack);
        finished
    }

    /// The room of the atomic walk's work list: every entry once, under a
    /// subject; none without one.
    pub(super) fn walk_room(&self, subject: Option<&Hash32>) -> usize {
        subject.map_or(0, |_| self.txs.len())
    }

    /// [`finish`](Self::finish) with the walk's work list the caller leased
    /// of the door ([`walk_room`](Self::walk_room)).
    pub(super) fn finish_with(
        &mut self,
        subject: Option<&Hash32>,
        subject_at: u64,
        stack: &mut Vec<(Hash32, usize)>,
    ) -> Result<(), Refusal> {
        if let Some((at, txid)) = self.deferred.unresolved(|t| self.txs.contains_key(t)) {
            return Err(Refusal::new(at, Reason::InputNamesNoElement { txid }));
        }
        let Some(subject) = subject else {
            return Ok(());
        };
        let unreached = atomic_unreached(subject, &mut self.txs, stack)
            .map_err(|_| Refusal::new(subject_at, Reason::SubjectMissing { subject: *subject }))?;
        if let Some(txid) = unreached {
            // `atomic_unreached` answers a txid it took from this table's
            // keys, and nothing removes an entry before this read, so the
            // subject's offset stands for an entry the table no longer holds.
            let at = self.txs.get(&txid).map_or(subject_at, |entry| entry.at);
            return Err(Refusal::new(at, Reason::UnrelatedTransaction { txid }));
        }
        // The pass over the table and the walk's fuel three times (one per
        // entry, one per edge, two for the subject).
        let entries = self.txs.len() as u64;
        self.count_end(entries);
        Ok(())
    }
}
