//! What the index holds, counted where it changes (#91): the retained outputs,
//! their script bytes, the slots of their tables and the edges, kept at the
//! fold, the spend and the cursor's read, so the sizes answer without a walk.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::memory_budget::{exact_sum, slots};
use super::{BeefIndex, Hash32, Retained, TxEntry};
use crate::primitives::{SeededHashMap, SeededHashSet};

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

/// Keeps a hash table at the buckets its entries need after removals that
/// left `before` entries' worth of buckets (#91): let go when emptied, and
/// shrunk when its entries fit in half its buckets. A table grown from empty
/// by inserts holds the fewest buckets its entries need, and removals keep its
/// buckets, so a table settled after each removal holds the fewest buckets for
/// its entries at every moment: its room is a function of its length alone
/// ([`settled_heap`]), the same for the reader that grew it and one resumed
/// from a cursor, which inserts the entries afresh. The buckets are known from
/// `before`, never read from the table's capacity, which the marks removals
/// leave read lower than its buckets hold. A shrink happens once each time the
/// entries halve, so its cost is spread over them.
pub(super) fn settle<K: Eq + std::hash::Hash, V>(table: &mut SeededHashMap<K, V>, before: usize) {
    if let Some(room) = settled(table.len(), before) {
        table.shrink_to(room);
    }
}

/// [`settle`] for a set.
pub(super) fn settle_set<T: Eq + std::hash::Hash>(table: &mut SeededHashSet<T>, before: usize) {
    if let Some(room) = settled(table.len(), before) {
        table.shrink_to(room);
    }
}

/// The room [`settle`] shrinks a table of `len` entries to, which held the
/// fewest buckets for `before` entries, or `None` to keep it: an emptied
/// table lets its buckets go (a shrink to no room frees them).
fn settled(len: usize, before: usize) -> Option<usize> {
    let buckets = fewest_buckets(before);
    if buckets == 0 {
        return None;
    }
    (len == 0 || (buckets > 4 && len <= capacity_of(buckets / 2))).then_some(len)
}

/// The fewest buckets the standard library gives a table of `len` entries: no
/// allocation for none, 4 at the least, else the entries at its load of seven
/// in eight rounded up to a power of two.
fn fewest_buckets(len: usize) -> usize {
    match len {
        0 => 0,
        _ => buckets_of(len).max(4),
    }
}

/// The buckets of a table whose capacity reads `capacity`, for a table no
/// removal has marked: the capacity at the standard library's load of seven in
/// eight, rounded up to a power of two.
fn buckets_of(capacity: usize) -> usize {
    if capacity == 0 {
        return 0;
    }
    capacity
        .saturating_mul(8)
        .div_ceil(7)
        .checked_next_power_of_two()
        .unwrap_or(usize::MAX)
}

/// The entries `buckets` hold at the standard library's load.
fn capacity_of(buckets: usize) -> usize {
    if buckets < 8 {
        buckets.saturating_sub(1)
    } else {
        buckets / 8 * 7
    }
}

/// The heap of a hash table of `T` whose capacity is `capacity`: its buckets
/// (the capacity at the standard library's load of seven in eight, a power of
/// two), each a `T` and one control byte, and one group of 16 control bytes
/// more. Nothing when the table never allocated.
pub(super) fn table_heap<T>(capacity: usize) -> u64 {
    heap_of_buckets::<T>(buckets_of(capacity))
}

/// The heap of a table of `T` kept by [`settle`] with `len` entries: the
/// fewest buckets for them.
pub(super) fn settled_heap<T>(len: usize) -> u64 {
    heap_of_buckets::<T>(fewest_buckets(len))
}

/// The heap of a hash table of `T` with `buckets` buckets.
fn heap_of_buckets<T>(buckets: usize) -> u64 {
    if buckets == 0 {
        return 0;
    }
    let data = (buckets as u64)
        .checked_mul(size_of::<T>() as u64)
        .map_or(u64::MAX, |bytes| bytes.next_multiple_of(16));
    exact_sum(&[data, buckets as u64, 16])
}

/// The most heap an ordered map of `len` entries of `K` to `V` holds: every
/// node at the size of an internal node of the standard library's tree (11
/// keys and values, 12 edges, its parent link and two counts), and at most one
/// node per five entries beyond the root, as the tree keeps every node but
/// the root at least five deep.
pub(super) fn tree_heap<K, V>(len: usize) -> u64 {
    if len == 0 {
        return 0;
    }
    let word = size_of::<usize>();
    let leaf = (word + 11 * size_of::<K>() + 11 * size_of::<V>() + 4)
        .next_multiple_of(align_of::<K>().max(align_of::<V>()).max(word));
    let node = (leaf + 12 * word) as u64;
    let nodes = 1 + (len as u64 - 1) / 5;
    nodes.saturating_mul(node)
}

/// The capacity of a vector of `len` grown from empty one push at a time: the
/// standard library's first room of 4 for an element of 2 to 1024 bytes,
/// doubled. A copy of the vector holds `len` alone, so the figure is the same
/// for the reader that grew the vector and for one resumed from a copy of it,
/// and never less than what either holds.
pub(super) fn grown(len: usize) -> usize {
    match len {
        0 => 0,
        _ => len.checked_next_power_of_two().unwrap_or(usize::MAX).max(4),
    }
}

/// The heap a table's slot of `n` entries of `T` occupies.
fn slots_of<T>(n: usize) -> u64 {
    slots::<T>(n)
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

    /// The bytes of the heap the index holds (#91): each hash table at its
    /// buckets (read from its capacity where it only grows; the tables that
    /// lose entries are shrunk as they drain and counted at the fewest buckets
    /// their entries need, which is what they hold), the vector of BUMP roots
    /// at the room its pushes grew, or more if it holds more; each boxed slice
    /// at its length (an entry's edges, 32 bytes each, its table of retained
    /// outputs and each unspent output's script); the transactions held for a
    /// parent ([`deferred`](Self::deferred)), each part they own at its size,
    /// their ordered tables at the most their nodes may take. Left out: the
    /// allocator's rounding and, for an emptied ordered table, the one empty
    /// node the standard library keeps. Read from the tables and the counts
    /// kept at each change, never walked; an overflowing sum answers
    /// `u64::MAX`.
    pub fn held_bytes(&self) -> u64 {
        let wanted = self
            .wanted
            .as_ref()
            .map_or(0, |wanted| settled_heap::<(Hash32, u32)>(wanted.len()));
        exact_sum(&[
            slots_of::<(u64, Hash32)>(grown(self.bumps.len()).max(self.bumps.capacity())),
            table_heap::<(Hash32, u64)>(self.proven.capacity()),
            table_heap::<(Hash32, u64)>(self.proven_again.capacity()),
            table_heap::<(Hash32, TxEntry)>(self.txs.capacity()),
            self.held.edges.saturating_mul(32),
            self.held
                .slots
                .saturating_mul(size_of::<Option<Retained>>() as u64),
            self.held.script_bytes,
            wanted,
            self.deferred.heap(),
        ])
    }
}
