//! What the index holds, counted where it changes (#91): the retained outputs,
//! their script bytes, the slots of their tables and the edges, kept at the
//! fold, the spend and the cursor's read, so the sizes answer without a walk.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::door::{List, Over};
use super::{BeefIndex, Hash32, Retained, TxEntry};

/// The counts of the index's transaction entries that a size answers from.
/// Derived from the entries at every change, never written to a cursor: a
/// resume counts again as it reads the entries back.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) struct Held {
    /// The outputs kept for a later input.
    outputs: u64,
    /// Their script bytes.
    script_bytes: u64,
    /// The slots of the output tables still held, a spent output's included.
    slots: u64,
    /// The txids the entries' inputs name (their `prevs`).
    edges: u64,
}

impl Held {
    /// The counts of one entry: a walk of its own table only.
    fn of(entry: &TxEntry) -> Self {
        let table = entry.outputs.as_deref().unwrap_or_default();
        let kept = table.iter().flatten();
        Self {
            outputs: kept.clone().count() as u64,
            script_bytes: kept.map(|out| out.script.len() as u64).sum(),
            slots: table.len() as u64,
            edges: entry.prevs.len() as u64,
        }
    }

    /// The counts of every entry of a table, walked: what the counters must
    /// equal after any change.
    #[cfg(test)]
    pub(super) fn walk<'a>(entries: impl IntoIterator<Item = &'a TxEntry>) -> Self {
        let mut held = Self::default();
        entries.into_iter().for_each(|entry| held.add(entry));
        held
    }

    /// The four counts, in the order of the fields, for the tests.
    #[cfg(test)]
    pub(super) fn counts(&self) -> [u64; 4] {
        [self.outputs, self.script_bytes, self.slots, self.edges]
    }

    /// An entry comes into the index, or its tables change to what it holds now.
    pub(super) fn add(&mut self, entry: &TxEntry) {
        let e = Self::of(entry);
        self.outputs += e.outputs;
        self.script_bytes += e.script_bytes;
        self.slots += e.slots;
        self.edges += e.edges;
    }

    /// An entry leaves the index, or its tables are about to change.
    pub(super) fn remove(&mut self, entry: &TxEntry) {
        let e = Self::of(entry);
        self.outputs -= e.outputs;
        self.script_bytes -= e.script_bytes;
        self.slots -= e.slots;
        self.edges -= e.edges;
    }

    /// One output spent: taken from its slot, the slot kept.
    pub(super) fn spent(&mut self, out: &Retained) {
        self.outputs -= 1;
        self.script_bytes -= out.script.len() as u64;
    }

    /// A table of `slots` dropped with its last output.
    pub(super) fn table_dropped(&mut self, slots: usize) {
        self.slots -= slots as u64;
    }

    /// The outputs kept and their script bytes, for
    /// [`BeefIndex::retained_outputs`].
    pub(super) fn retained(&self) -> (u64, u64) {
        (self.outputs, self.script_bytes)
    }

    /// The edges, for [`BeefIndex::entries`].
    pub(super) fn edges(&self) -> u64 {
        self.edges
    }
}

/// The offset of a transaction waiting on a txid, one slot of its list.
pub(super) type Waiter = u64;

/// The transactions waiting on one txid, by offset: what a bucket of the
/// table of waits keeps beside its txid.
pub(super) type Waiters = List<Waiter>;

impl BeefIndex {
    /// An entry put under a `txid` its caller found no entry of (a repeat
    /// in a cursor's bytes replaces the one held, counted out and given
    /// back), so the table is not searched twice; the table's room asked for
    /// first (#91), so a decline puts nothing and gives back what the entry
    /// holds.
    pub(super) fn put_new(&mut self, txid: Hash32, entry: TxEntry) -> Result<(), Over> {
        if let Err(over) = self.txs.reserve(&mut self.ledger, 1) {
            self.ledger.release(entry);
            return Err(over);
        }
        self.held.add(&entry);
        if let Ok(Some(old)) = self.txs.put(&mut self.ledger, txid, entry) {
            self.held.remove(&old);
            self.ledger.release(old);
        }
        Ok(())
    }
}
