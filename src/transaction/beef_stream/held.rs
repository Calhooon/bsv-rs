//! What the index holds, counted where it changes (#91): the retained outputs,
//! their script bytes, the slots of their tables and the edges, kept at the
//! fold, the spend and the cursor's read, so the sizes answer without a walk.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::deferred::{HeldInput, HeldOutput, HeldSpends, HeldTx};
use super::door::{Cost, Ledger, List, Over, Owns};
use super::{BeefIndex, Hash32, Retained, TxEntry};

/// The unspent outputs of a table.
pub(super) fn live_of(outputs: Option<&[Option<Retained>]>) -> usize {
    outputs.map_or(0, |o| o.iter().filter(|slot| slot.is_some()).count())
}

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

/// The held transactions waiting on one parent txid, what a bucket of the
/// table of waits keeps beside it: the offsets of the transactions whose
/// inputs name it, and the least of those offsets kept beside them. The list
/// is put to as each waiting transaction arrives and drained whole when the
/// parent is read (never one entry at a time), so the least offset is the
/// minimum since the parent entered the wait and is maintained in step with
/// the list rather than scanned for (bsv-rs#1793).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Waiters {
    /// The least offset in `offsets`; `u64::MAX` for none.
    earliest: u64,
    /// The offsets of the held transactions waiting on this parent, in the
    /// order they were held.
    offsets: List<u64>,
}

impl Waiters {
    pub(super) const fn new() -> Self {
        Self {
            earliest: u64::MAX,
            offsets: List::new(),
        }
    }

    /// `at` put on the list, its room judged beforehand (#91): past the limit
    /// nothing changes.
    pub(super) fn put(&mut self, ledger: &mut Ledger, at: u64) -> Result<(), Over> {
        self.offsets.put(ledger, at)?;
        self.earliest = self.earliest.min(at);
        Ok(())
    }

    /// What [`put`](Self::put) of one offset more costs.
    pub(super) fn cost(&self) -> Cost {
        self.offsets.cost(1)
    }

    /// The offsets waiting, in the order they were held.
    pub(super) fn offsets(&self) -> &[u64] {
        &self.offsets
    }

    /// The least offset waiting; an entry of the table of waits has one.
    pub(super) fn earliest(&self) -> u64 {
        self.earliest
    }
}

impl Owns for Waiters {
    fn owned(&self) -> u64 {
        self.offsets.owned()
    }
}

impl BeefIndex {
    /// An entry put under a `txid` its caller found no entry of (a repeat
    /// in a cursor's bytes replaces the one held, counted out and given
    /// back), so the table is not searched twice; the table's room asked for
    /// beforehand (#91), so a decline puts nothing and gives back what the entry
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

// What a held entry's values own, each counted where it was built (#91).
impl Owns for HeldInput {}

impl Owns for HeldOutput {
    fn owned(&self) -> u64 {
        self.script.owned()
    }
}

impl Owns for HeldSpends {
    fn owned(&self) -> u64 {
        self.unlocking.owned().saturating_add(self.outputs.owned())
    }
}

impl Owns for HeldTx {
    fn owned(&self) -> u64 {
        self.inputs.owned().saturating_add(self.spends.owned())
    }
}
