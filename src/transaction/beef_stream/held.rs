//! What the index holds, counted where it changes (#91): the retained outputs,
//! their script bytes, the slots of their tables and the edges, kept at the
//! fold, the spend and the cursor's read, so the sizes answer without a walk.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::{BeefIndex, Hash32, Retained, TxEntry, INDEX_TX_ENTRY_HEAP};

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

/// The heap a table's slot of `n` entries of `T` occupies.
fn slots_of<T>(n: usize) -> u64 {
    (n as u64).saturating_mul(core::mem::size_of::<T>() as u64)
}

impl BeefIndex {
    /// An entry put under `txid`, the one it replaces (if any) counted out.
    pub(super) fn put(&mut self, txid: Hash32, entry: TxEntry) {
        self.held.add(&entry);
        if let Some(old) = self.txs.insert(txid, entry) {
            self.held.remove(&old);
        }
    }

    /// The bytes of the heap the index holds, by a model, as
    /// [`spec_size`](Self::spec_size) is a count: one table slot per BUMP,
    /// per proven txid, per txid a later BUMP carries again, per transaction
    /// and per outpoint a first pass named; 32 bytes per edge; per retained
    /// output table one slot an output, and each unspent output's script
    /// bytes; and the bytes of the transactions held for a parent
    /// ([`deferred`](Self::deferred)). Each slot is its key and value as this
    /// build lays them out; a table's spare capacity and the allocator's
    /// rounding are not counted, so the heap is this or more. Counted at each
    /// change, never walked; the sum saturates at `u64::MAX`.
    pub fn held_bytes(&self) -> u64 {
        let wanted = self
            .wanted
            .as_ref()
            .map_or(0, crate::primitives::SeededHashSet::len);
        [
            slots_of::<(u64, Hash32)>(self.bumps.len()),
            slots_of::<(Hash32, u64)>(self.proven.len()),
            slots_of::<(Hash32, u64)>(self.proven_again.len()),
            (self.txs.len() as u64).saturating_mul(INDEX_TX_ENTRY_HEAP as u64),
            self.held.edges.saturating_mul(32),
            self.held
                .slots
                .saturating_mul(core::mem::size_of::<Option<Retained>>() as u64),
            self.held.script_bytes,
            slots_of::<(Hash32, u32)>(wanted),
            self.deferred.bytes,
        ]
        .into_iter()
        .fold(0u64, u64::saturating_add)
    }
}
