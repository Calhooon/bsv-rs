//! What the index holds, counted where it changes (#91): the retained outputs,
//! their script bytes, the slots of their tables and the edges, kept at the
//! fold, the spend and the cursor's read, so the sizes answer without a walk.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::memory_budget::exact_sum;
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

/// The rates the index's figure counts at (#91): bytes a unit, written once
/// and the same on every target, so one stream's figure is one number on
/// every build, under every hasher seed, in a reader and in one resumed from
/// its cursor. Each is the size, on a 64-bit target, of what one unit holds
/// (for a held input, at its worst among the waits: [`rate::HELD_INPUT`]); a
/// compile-time assertion below holds each at or above that size, by the
/// types the tables store, on the build's own target, so a field added later
/// fails the build, not the promise. `docs/design/91-beef-streaming-memory.md` holds the same table.
pub(super) mod rate {
    /// A BUMP: its height and root, `(u64, Hash32)`.
    pub(in super::super) const BUMP: u64 = 40;
    /// A proven txid, or one a later BUMP carries again: a bucket of
    /// `(Hash32, u64)` and its control byte.
    pub(in super::super) const PROVEN: u64 = 41;
    /// A transaction entered: a bucket of `(Hash32, TxEntry)` and its
    /// control byte.
    pub(in super::super) const TX: u64 = 105;
    /// An edge kept for the atomic rule: a txid.
    pub(in super::super) const EDGE: u64 = 32;
    /// A slot of a retained output table, `Option<Retained>`.
    pub(in super::super) const SLOT: u64 = 24;
    /// An outpoint a first pass named, at the count handed in: a bucket of
    /// `(Hash32, u32)` and its control byte.
    pub(in super::super) const WANTED: u64 = 37;
    /// A transaction held for a parent: its place in the held table, a
    /// `u64` key and a `HeldTx`, and its place in the ready set.
    pub(in super::super) const HELD_TX: u64 = 96;
    /// An input of a held transaction: its `HeldInput` (48), and what the
    /// table of waits may hold for it at its worst, when the txid it names is
    /// waited on by it alone: a bucket of `(Hash32, Waiters)` and its control
    /// byte (57), and its list of offsets at its first room, four `Waiter`s
    /// (32); a list of more offsets holds under 16 bytes a slot, its room
    /// under twice its length. A txid many wait on costs less; the table's
    /// spare buckets are left to the heap's factor, as every table's are.
    pub(in super::super) const HELD_INPUT: u64 = 137;
    /// The box of spends of a held transaction, `HeldSpends`.
    pub(in super::super) const SPENDS: u64 = 40;
    /// An unlocking script's place in a held transaction, `Box<[u8]>`.
    pub(in super::super) const UNLOCKING: u64 = 16;
    /// An output of a held transaction, `HeldOutput`.
    pub(in super::super) const HELD_OUTPUT: u64 = 32;
}

/// The offset of a transaction waiting on a txid, one slot of its list.
pub(super) type Waiter = u64;

/// The transactions waiting on one txid, by offset: what a bucket of the
/// table of waits keeps beside its txid.
pub(super) type Waiters = Vec<Waiter>;

/// The room a `Vec` of `Waiter`s takes at its first push: the standard
/// library's smallest room for an element of 2 to 1,024 bytes, held by
/// `a_list_of_waiters_takes_four_slots_at_its_first_push_91`.
#[allow(
    dead_code,
    reason = "read by the compile-time assertion below, which the oldest supported compiler does not count as a use"
)]
pub(super) const FIRST_ROOM: usize = 4;

// Each rate at or above the size of what it covers on this build's target.
const _: () = {
    use super::deferred::{HeldInput, HeldOutput, HeldSpends, HeldTx};
    /// `rate` covers `size` bytes.
    const fn covers(rate: u64, size: usize) -> bool {
        rate >= size as u64
    }
    assert!(covers(rate::BUMP, size_of::<(u64, Hash32)>()));
    assert!(covers(rate::PROVEN, size_of::<(Hash32, u64)>() + 1));
    assert!(covers(rate::TX, size_of::<(Hash32, TxEntry)>() + 1));
    assert!(covers(rate::EDGE, size_of::<Hash32>()));
    assert!(covers(rate::SLOT, size_of::<Option<Retained>>()));
    assert!(covers(rate::WANTED, size_of::<(Hash32, u32)>() + 1));
    assert!(covers(
        rate::HELD_TX,
        size_of::<(u64, HeldTx)>() + size_of::<u64>()
    ));
    assert!(covers(
        rate::HELD_INPUT,
        size_of::<HeldInput>()
            + size_of::<(Hash32, Waiters)>()
            + 1
            + FIRST_ROOM * size_of::<Waiter>()
    ));
    assert!(covers(rate::SPENDS, size_of::<HeldSpends>()));
    assert!(covers(rate::UNLOCKING, size_of::<Box<[u8]>>()));
    assert!(covers(rate::HELD_OUTPUT, size_of::<HeldOutput>()));
};

/// `n` units at `rate`, `u64::MAX` when the product overflows.
pub(super) fn at(rate: u64, n: u64) -> u64 {
    n.saturating_mul(rate)
}

impl BeefIndex {
    /// Whether the index keeps output `vout` of `txid`: every output, unless
    /// a first pass named the outputs worth keeping.
    pub(super) fn keeps(&self, txid: &Hash32, vout: usize) -> bool {
        match &self.wanted {
            Some(wanted) => u32::try_from(vout).is_ok_and(|v| wanted.contains(&(*txid, v))),
            None => true,
        }
    }

    /// An entry put under `txid`, the one it replaces (if any) counted out.
    pub(super) fn put(&mut self, txid: Hash32, entry: TxEntry) {
        self.held.add(&entry);
        if let Some(old) = self.txs.insert(txid, entry) {
            self.held.remove(&old);
        }
    }

    /// The index's figure (#91), which
    /// [`StreamMemoryBudget::index_bytes`](super::StreamMemoryBudget::index_bytes)
    /// is judged against: a count of what the index holds at fixed rates, a
    /// model as [`spec_size`](Self::spec_size) is, never a read of a table's
    /// room. Each BUMP 40 bytes; each proven txid, and each one a later BUMP
    /// carries again, 41; each transaction entered 105; each edge kept for the
    /// atomic rule 32; each slot of a retained output table 24, and each byte
    /// of a retained script 1; each outpoint a first pass named 37, at the
    /// count handed in to [`retaining`](Self::retaining) for the whole reading
    /// (a reader resumed from a cursor counts the outpoints its cursor carries,
    /// those not yet spent, so it reads lower than the reader the cursor was
    /// taken from); and the transactions held for a parent, by
    /// [`deferred`](Self::deferred)'s second figure. The same number on every
    /// target and in a reader and one resumed from its cursor (but for the
    /// outpoints named above). Its promise: with `index_bytes` at `L` the
    /// heap the index holds, live and at its peak, is at most 3.5 times `L`
    /// and 24 KiB, the stream's chunk and the reader's few boxes (measured by
    /// `dhat` after and inside every step of the shapes
    /// `tests/beef_stream_index_heap_91.rs` names, 3.395 the most, a table of
    /// transactions just past its doubling, its old and new buckets alive
    /// together). Under an index bound the table of the txids held
    /// transactions wait on gives its room back as it drains; with none it is
    /// left as it is. Read from counts kept at each change, never walked; an
    /// overflowing sum answers `u64::MAX`.
    pub fn held_bytes(&self) -> u64 {
        exact_sum(&[
            at(rate::BUMP, self.bumps.len() as u64),
            at(rate::PROVEN, self.proven.len() as u64),
            at(rate::PROVEN, self.proven_again.len() as u64),
            at(rate::TX, self.txs.len() as u64),
            at(rate::EDGE, self.held.edges),
            at(rate::SLOT, self.held.slots),
            self.held.script_bytes,
            at(rate::WANTED, self.wanted_charged),
            self.deferred.bytes,
        ])
    }
}
