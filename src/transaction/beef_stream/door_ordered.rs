//! The door's collections counted from their length alone (#91), moved from
//! `door.rs`: an ordered map and set and the hashed table of waits, each
//! counted at the most its length can take, their storage seen by the door
//! alone.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use std::collections::hash_map::Entry as Slot;
use std::collections::{BTreeMap, BTreeSet};
use std::hash::Hash;

use crate::primitives::SeededHashMap;

use super::{least_buckets, table_bytes, tree_bytes, tree_less, tree_step};
use super::{Cost, Ledger, Over, Room};

/// An entry taken out of an [`Ordered`] map to be worked on, its place still
/// counted: put back as it was ([`Ordered::put_back`]) or let go
/// ([`Ordered::settle`]), so a step that ends short changes nothing.
#[derive(Debug)]
pub(in super::super) struct Taken<K, V> {
    place: K,
    pub(in super::super) value: V,
}

impl<K, V> Taken<K, V> {
    fn of((place, value): (K, V)) -> Self {
        Self { place, value }
    }
}

/// What `more` entries more cost an ordered map of `n`.
fn tree_cost<K, V>(n: usize, more: usize) -> Cost {
    Cost::bytes(tree_bytes::<K, V>(n.saturating_add(more)) - tree_bytes::<K, V>(n))
}

/// An ordered map of the index, counted at the most its length can take.
#[derive(Debug, Clone)]
pub(in super::super) struct Ordered<K, V> {
    pub(super) map: BTreeMap<K, V>,
}

impl<K: Ord, V> Ordered<K, V> {
    /// `value` put under `key`, its place judged beforehand, the value it
    /// replaces answered (the caller releases it): past the limit `value` is
    /// handed back.
    pub(in super::super) fn insert_or_back(
        &mut self,
        ledger: &mut Ledger,
        key: K,
        value: V,
    ) -> Result<Option<V>, (Over, V)> {
        let step = tree_step::<K, V>(self.map.len());
        if let Err(over) = ledger.ask(step) {
            return Err((over, value));
        }
        let replaced = self.map.insert(key, value);
        if replaced.is_some() {
            ledger.give(step);
        }
        Ok(replaced)
    }

    /// What `more` new entries cost.
    pub(in super::super) fn cost(&self, more: usize) -> Cost {
        tree_cost::<K, V>(self.map.len(), more)
    }

    /// The entry of `key` taken out to be worked on, its place still counted.
    pub(in super::super) fn take(&mut self, key: &K) -> Option<Taken<K, V>> {
        self.map.remove_entry(key).map(Taken::of)
    }

    /// A taken entry put back where it was: its place was counted all along.
    pub(in super::super) fn put_back(&mut self, taken: Taken<K, V>) {
        self.map.insert(taken.place, taken.value);
    }

    /// A taken entry let go: its place given back (the caller releases the
    /// value).
    pub(in super::super) fn settle(&mut self, ledger: &mut Ledger, taken: Taken<K, V>) -> V {
        self.let_go(ledger);
        taken.value
    }

    /// The place of one entry gone given back, and the root with the last.
    fn let_go(&mut self, ledger: &mut Ledger) {
        ledger.give(tree_less::<K, V>(self.map.len() + 1));
        if self.map.is_empty() {
            self.map = BTreeMap::new();
        }
    }

    pub(in super::super) fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        self.map.get_mut(key)
    }
}

/// An ordered set of the index, counted as [`Ordered`].
#[derive(Debug, Clone)]
pub(in super::super) struct OrderedSet<K> {
    pub(super) set: BTreeSet<K>,
}

impl<K: Ord> OrderedSet<K> {
    /// `value` put in, judged beforehand.
    pub(in super::super) fn put(&mut self, ledger: &mut Ledger, value: K) -> Result<bool, Over> {
        let step = tree_step::<K, ()>(self.set.len());
        ledger.ask(step)?;
        let new = self.set.insert(value);
        if !new {
            ledger.give(step);
        }
        Ok(new)
    }

    /// What `more` new values cost.
    pub(in super::super) fn cost(&self, more: usize) -> Cost {
        tree_cost::<K, ()>(self.set.len(), more)
    }

    /// `value` taken out; a set left empty lets its root go.
    pub(in super::super) fn remove(&mut self, ledger: &mut Ledger, value: &K) -> bool {
        if !self.set.remove(value) {
            return false;
        }
        ledger.give(tree_less::<K, ()>(self.set.len() + 1));
        if self.set.is_empty() {
            self.set = BTreeSet::new();
        }
        true
    }
}

/// The bytes a hashed table of `n` entries of `T` is counted at: the least
/// room that holds them and twice it, together. A table grown to `n` one at
/// a time, read back at `n`, or left at `n` by removals keeps one of the two
/// rooms, and a rebuild holds both at the most, so the figure covers every
/// room the table takes at that length and is the same for each of them.
pub(super) fn hashed_bytes<T>(n: usize) -> u64 {
    let least = least_buckets(n);
    table_bytes::<T>(least).saturating_add(table_bytes::<T>(least.saturating_mul(2)))
}

/// What the place of one entry more adds to a hashed table counted by
/// [`hashed_bytes`] at `n`: nothing but where its least room doubles.
fn hashed_step<T>(n: usize) -> u64 {
    if least_buckets(n + 1) == least_buckets(n) {
        return 0;
    }
    hashed_bytes::<T>(n + 1) - hashed_bytes::<T>(n)
}

/// A hashed map of the index counted from its length alone
/// ([`hashed_bytes`]): the table of waits. Its room is the least that holds
/// its entries or twice it: it grows by doubling from the least, and gives
/// room back only at four times the least, so entries put in and taken out
/// in turn never rebuild it each time. Counted from its length, a table read
/// back from a cursor's bytes counts what the one it was written from
/// counted, whatever was put in and taken out before and whatever the
/// process's hash seed.
#[derive(Debug, Clone)]
pub(in super::super) struct Hashed<K, V> {
    pub(super) map: SeededHashMap<K, V>,
    pub(super) room: Room,
}

impl<K: Eq + Hash, V> Hashed<K, V> {
    /// The value under `key`, `make`'s put there beforehand when the table holds
    /// none, its place judged before it is made: one search of the table
    /// but where the table has no room left.
    pub(in super::super) fn get_or_put(
        &mut self,
        ledger: &mut Ledger,
        key: K,
        make: impl FnOnce() -> V,
    ) -> Result<&mut V, Over> {
        let n = self.map.len();
        let step = hashed_step::<(K, V)>(n);
        if n == self.map.capacity() && !self.map.contains_key(&key) {
            ledger.ask(step)?;
            self.map.reserve(1);
            self.room = Room::of(self.map.capacity());
            return Ok(self.map.entry(key).or_insert_with(make));
        }
        match self.map.entry(key) {
            Slot::Occupied(slot) => Ok(slot.into_mut()),
            Slot::Vacant(slot) => {
                ledger.ask(step)?;
                Ok(slot.insert(make()))
            }
        }
    }

    /// What `more` new entries cost, once `before` others are put in.
    pub(in super::super) fn cost_after(&self, before: usize, more: usize) -> Cost {
        let n = self.map.len().saturating_add(before);
        let after = hashed_bytes::<(K, V)>(n.saturating_add(more));
        Cost::bytes(after - hashed_bytes::<(K, V)>(n))
    }

    /// The entry of `key` taken out (the caller releases its value).
    pub(in super::super) fn remove(&mut self, ledger: &mut Ledger, key: &K) -> Option<V> {
        let value = self.take(key)?;
        self.let_go(ledger);
        Some(value)
    }

    /// The value of `key` taken out to be worked on, its place still counted
    /// until [`let_go`](Self::let_go).
    pub(in super::super) fn take(&mut self, key: &K) -> Option<V> {
        self.map.remove(key)
    }

    /// The place of a taken value given back (the caller releases the
    /// value): a table left empty lets its room go, and one left at four
    /// times its least room is rebuilt at the least while the place is still
    /// counted.
    pub(in super::super) fn let_go(&mut self, ledger: &mut Ledger) {
        let n = self.map.len();
        if n == 0 {
            self.map = SeededHashMap::default();
            self.room = Room(0);
        } else if least_buckets(n).saturating_mul(4) <= self.room.0 {
            self.map.shrink_to(0);
            self.room = Room::of(self.map.capacity());
        }
        ledger.give(hashed_step::<(K, V)>(n));
    }
}
