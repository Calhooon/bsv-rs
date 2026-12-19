//! The index's door (#91): every collection the streaming index holds is one
//! of the types of this file, its storage private here, so it is grown,
//! shrunk, rebuilt and cloned only here. Each asks a [`Ledger`] for the bytes
//! it will hold, old and new together, before it asks the allocator, and gives
//! them back when it lets them go: the ledger counts the bytes the index has
//! asked for and still holds, and refuses an ask past the limit before
//! anything is allocated ([`Over`]). A collection's bytes are read from its
//! room by its element's `size_of`: a vector's capacity, a boxed slice's
//! length, a hashed table's buckets (read from its capacity by its crate's
//! layout, with a whole group of control bytes), and for an ordered map, which
//! shows no room, the most the tree can take for its length (every node but
//! the root holds five entries at least). What a value owns beyond its own
//! bytes is counted where it was built and given back by [`Ledger::release`]
//! when the value goes. Every reader reads a collection through `Deref`.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use std::borrow::Borrow;
use std::collections::{BTreeMap, BTreeSet};
use std::hash::Hash;
use std::ops::Deref;

use crate::primitives::{SeededHashMap, SeededHashSet, SeededState};

/// An ask the limit refused: the bytes the index would have held with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Over {
    pub(super) needed: u64,
    pub(super) limit: u64,
}

/// The bytes the index's collections have asked for and hold, the most they
/// held at once since the call began, and the caller's limit, recorded by
/// the reader at each call. Derived, never written to a cursor; a cursor's
/// clone keeps the count of what it clones and no limit.
#[derive(Debug, Clone, Default)]
pub(super) struct Ledger {
    asked: u64,
    peak: u64,
    limit: Option<u64>,
}

/// Derived from the collections: two indexes of the same entries are equal
/// whatever room their tables keep.
impl PartialEq for Ledger {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for Ledger {}

impl Ledger {
    /// The bytes asked for and held.
    pub(super) fn held(&self) -> u64 {
        self.asked
    }

    /// The most held at once since the call began.
    pub(super) fn peak(&self) -> u64 {
        self.peak.max(self.asked)
    }

    /// A call begins under `limit`: the peak starts again from what is held.
    pub(super) fn begin(&mut self, limit: Option<u64>) {
        self.limit = limit;
        self.peak = self.asked;
    }

    /// Whether a limit is set: a figure only a judgment reads is read under
    /// one alone.
    pub(super) fn limited(&self) -> bool {
        self.limit.is_some()
    }

    /// Whether `more` bytes beside what is held pass the limit.
    pub(super) fn judge(&self, more: u64) -> Result<(), Over> {
        let needed = self.asked.saturating_add(more);
        match self.limit {
            Some(limit) if needed > limit => Err(Over { needed, limit }),
            _ => Ok(()),
        }
    }

    /// `bytes` asked for, judged first.
    fn ask(&mut self, bytes: u64) -> Result<(), Over> {
        self.judge(bytes)?;
        self.took(bytes);
        Ok(())
    }

    /// `bytes` held, not judged: what a value restored to where it was, or a
    /// table's settling to its real room, takes.
    fn took(&mut self, bytes: u64) {
        self.asked = self.asked.saturating_add(bytes);
        self.peak = self.peak.max(self.asked);
    }

    /// `bytes` given back.
    fn give(&mut self, bytes: u64) {
        self.asked = self.asked.saturating_sub(bytes);
    }

    /// `value` let go: what it owns given back.
    pub(super) fn release<T: Owns>(&mut self, value: T) {
        self.give(value.owned());
    }

    /// A copy of `items` handed to the caller with a verdict: judged beside
    /// what the index holds before it is made, held in the call's peak, and
    /// given back as it leaves, the caller's value. The reader keeps no copy:
    /// a verdict answered again is copied again, from the index's own list.
    pub(super) fn answer<T: Copy>(&mut self, items: &[T]) -> Result<Vec<T>, Over> {
        let bytes = slots::<T>(items.len());
        self.ask(bytes)?;
        let copy = items.to_vec();
        self.give(bytes);
        Ok(copy)
    }

    /// `bytes` of a value the step makes outside the collections (a copy it
    /// works from and lets go before the step ends), judged first and held
    /// until [`Charge::give_back`].
    pub(super) fn charge(&mut self, bytes: u64) -> Result<Charge, Over> {
        self.ask(bytes)?;
        Ok(Charge(bytes))
    }

    /// Whether the whole of a step's `cost` fits beside what is held: read
    /// before the step changes any collection, so a step that does not fit
    /// declines with the index as it stood (#91).
    pub(super) fn judge_cost(&self, cost: Cost) -> Result<(), Over> {
        self.judge(cost.peak)
    }

    /// The ledger of a clone of the index, the caller's value: what the
    /// clone holds, without the reader's limit.
    pub(super) fn for_clone(&mut self) {
        self.limit = None;
        self.peak = self.asked;
    }

    /// A work list of room `n`, judged before it is made: given back by
    /// [`end_lease`](Self::end_lease).
    pub(super) fn lease<T>(&mut self, n: usize) -> Result<Vec<T>, Over> {
        self.ask(slots::<T>(n))?;
        Ok(Vec::with_capacity(n))
    }

    /// A work list of [`lease`](Self::lease) given back.
    pub(super) fn end_lease<T>(&mut self, list: Vec<T>) {
        let room = list.capacity();
        drop(list);
        self.give(slots::<T>(room));
    }
}

/// `n` values of `T`, in bytes.
pub(super) fn slots<T>(n: usize) -> u64 {
    (n as u64).saturating_mul(size_of::<T>() as u64)
}

/// The bytes a [`Ledger::charge`] holds, given back by
/// [`give_back`](Self::give_back).
#[must_use]
#[derive(Debug)]
pub(super) struct Charge(u64);

impl Charge {
    /// The value it charged for let go.
    pub(super) fn give_back(self, ledger: &mut Ledger) {
        ledger.give(self.0);
    }
}

/// What a step's growths add to the bytes held: `settled` once they are
/// made, `peak` at the most while they are made (a table's old room held
/// beside its new). Each collection answers the cost of its own growth,
/// read from its room and its length alone, so two indexes of the same
/// entries answer the same cost.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct Cost {
    settled: u64,
    peak: u64,
}

impl Cost {
    /// `n` bytes made and kept.
    pub(super) const fn bytes(n: u64) -> Self {
        Self {
            settled: n,
            peak: n,
        }
    }

    /// `n` bytes made and let go within the step.
    pub(super) const fn transient(n: u64) -> Self {
        Self {
            settled: 0,
            peak: n,
        }
    }

    /// This cost and `other`, of one step, in either order or interleaved:
    /// what each keeps, and at the most the larger of the two passings above
    /// it.
    #[must_use]
    pub(super) fn beside(self, other: Self) -> Self {
        let settled = self.settled.saturating_add(other.settled);
        let over = (self.peak - self.settled).max(other.peak - other.settled);
        Self {
            settled,
            peak: settled.saturating_add(over),
        }
    }

    /// This cost, then `later` once it is made: what both keep, and at the
    /// most this one's passing or the later one's above what this one keeps.
    #[must_use]
    pub(super) fn then(self, later: Self) -> Self {
        let settled = self.settled.saturating_add(later.settled);
        Self {
            settled,
            peak: self.peak.max(self.settled.saturating_add(later.peak)),
        }
    }
}

/// The heap a value owns through this door's types, its own bytes aside.
pub(super) trait Owns {
    fn owned(&self) -> u64 {
        0
    }
}

impl Owns for u64 {}
impl Owns for u32 {}
impl Owns for () {}
impl Owns for [u8; 32] {}
impl<A: Owns, B: Owns> Owns for (A, B) {
    fn owned(&self) -> u64 {
        self.0.owned().saturating_add(self.1.owned())
    }
}
impl<T: Owns> Owns for Option<T> {
    fn owned(&self) -> u64 {
        self.as_ref().map_or(0, Owns::owned)
    }
}
impl<T: Owns + ?Sized> Owns for &T {}

/// A vector of the index, grown here alone.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct List<T>(Vec<T>);

impl<T> List<T> {
    pub(super) const fn new() -> Self {
        Self(Vec::new())
    }

    fn bytes(&self) -> u64 {
        slots::<T>(self.0.capacity())
    }

    /// `value` pushed; at a full room, the room doubled (four at the least),
    /// judged with the old room before it is asked for.
    pub(super) fn put(&mut self, ledger: &mut Ledger, value: T) -> Result<(), Over> {
        if self.0.len() == self.0.capacity() {
            let old = self.bytes();
            let room = self.0.capacity().saturating_mul(2).max(4);
            ledger.ask(slots::<T>(room))?;
            self.0.reserve_exact(room - self.0.len());
            let new = self.bytes();
            ledger.give(slots::<T>(room).saturating_add(old));
            ledger.took(new);
        }
        self.0.push(value);
        Ok(())
    }

    /// What [`put`](Self::put) of `more` values one at a time costs.
    pub(super) fn cost(&self, more: usize) -> Cost {
        let start = self.bytes();
        let want = self.0.len().saturating_add(more);
        let (mut cap, mut peak) = (self.0.capacity(), 0);
        while cap < want {
            let room = cap.saturating_mul(2).max(4);
            peak = peak.max(slots::<T>(cap) - start + slots::<T>(room));
            cap = room;
        }
        let settled = slots::<T>(cap) - start;
        Cost {
            settled,
            peak: peak.max(settled),
        }
    }
}

impl<T: Clone> Clone for List<T> {
    /// The same room, so a clone holds what its ledger counts.
    fn clone(&self) -> Self {
        let mut list = Vec::with_capacity(self.0.capacity());
        list.extend_from_slice(&self.0);
        Self(list)
    }
}

impl<T> Deref for List<T> {
    type Target = [T];
    fn deref(&self) -> &[T] {
        &self.0
    }
}

impl<T: Owns> Owns for List<T> {
    fn owned(&self) -> u64 {
        let own = self.0.iter().map(Owns::owned);
        own.fold(self.bytes(), u64::saturating_add)
    }
}

/// A slice of the index, built here at its length.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Boxed<T>(Box<[T]>);

impl<T> Boxed<T> {
    /// No values, no allocation.
    pub(super) fn empty() -> Self {
        Self(Box::default())
    }

    /// The `n` values `values` yields, judged at `n` before they are built;
    /// an iterator that yields fewer is a slice of fewer, its room given back.
    pub(super) fn build(
        ledger: &mut Ledger,
        n: usize,
        values: impl IntoIterator<Item = T>,
    ) -> Result<Self, Over> {
        ledger.ask(slots::<T>(n))?;
        let mut list = Vec::with_capacity(n);
        list.extend(values.into_iter().take(n));
        let built = Self(list.into_boxed_slice());
        ledger.give(slots::<T>(n));
        ledger.took(slots::<T>(built.0.len()));
        Ok(built)
    }

    /// The `n` values `make` builds, each handed the ledger to build what it
    /// owns, judged at `n` before the first is built: past the limit, what
    /// was built is given back.
    pub(super) fn try_build(
        ledger: &mut Ledger,
        n: usize,
        mut make: impl FnMut(&mut Ledger, usize) -> Result<T, Over>,
    ) -> Result<Self, Over>
    where
        T: Owns,
    {
        ledger.ask(slots::<T>(n))?;
        let mut list = Vec::with_capacity(n);
        for i in 0..n {
            match make(ledger, i) {
                Ok(value) => list.push(value),
                Err(over) => {
                    for value in list {
                        ledger.release(value);
                    }
                    ledger.give(slots::<T>(n));
                    return Err(over);
                }
            }
        }
        Ok(Self(list.into_boxed_slice()))
    }

    /// The value at `i`, to change in place.
    pub(super) fn get_mut(&mut self, i: usize) -> Option<&mut T> {
        self.0.get_mut(i)
    }
}

impl Boxed<u8> {
    /// A copy of `bytes`.
    pub(super) fn of(ledger: &mut Ledger, bytes: &[u8]) -> Result<Self, Over> {
        Self::build(ledger, bytes.len(), bytes.iter().copied())
    }
}

impl<T> Deref for Boxed<T> {
    type Target = [T];
    fn deref(&self) -> &[T] {
        &self.0
    }
}

impl<T: Owns> Owns for Boxed<T> {
    fn owned(&self) -> u64 {
        let own = self.0.iter().map(Owns::owned);
        own.fold(slots::<T>(self.0.len()), u64::saturating_add)
    }
}

impl Owns for Boxed<u8> {
    fn owned(&self) -> u64 {
        self.0.len() as u64
    }
}

/// One value of the index on the heap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct One<T>(Box<T>);

impl<T: Owns> One<T> {
    /// `value` boxed, its box judged first: past the limit `value` is let go
    /// with what it owns given back.
    pub(super) fn build(ledger: &mut Ledger, value: T) -> Result<Self, Over> {
        if let Err(over) = ledger.ask(size_of::<T>() as u64) {
            ledger.release(value);
            return Err(over);
        }
        Ok(Self(Box::new(value)))
    }
}

impl<T> Deref for One<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.0
    }
}

impl<T: Owns> Owns for One<T> {
    fn owned(&self) -> u64 {
        (size_of::<T>() as u64).saturating_add(self.0.owned())
    }
}

/// The bytes a hashed table of `buckets` buckets of `T` takes: the buckets at
/// the alignment of the control bytes, a control byte a bucket and a group
/// more (16, the widest group).
fn table_bytes<T>(buckets: usize) -> u64 {
    if buckets == 0 {
        return 0;
    }
    let align = align_of::<T>().max(16) as u64;
    let data = slots::<T>(buckets);
    let data = data.saturating_add(align - 1) / align * align;
    data.saturating_add(buckets as u64).saturating_add(16)
}

/// The buckets of a table whose capacity reads `capacity` with no slot
/// deleted: seven in eight of the buckets past eight, one less below.
fn buckets_of(capacity: usize) -> usize {
    match capacity {
        0 => 0,
        1..=7 => capacity + 1,
        _ => capacity / 7 * 8,
    }
}

/// The most buckets a table asked for room for `n` takes: sixteen below 15
/// (the crate's least rooms are 4, 8 and 16), else the power of two at or
/// above eight sevenths of `n`.
fn buckets_for(n: usize) -> usize {
    if n < 15 {
        16
    } else {
        n.saturating_mul(8).div_ceil(7).next_power_of_two()
    }
}

/// The values a table of `buckets` buckets holds before it grows.
fn capacity_of(buckets: usize) -> usize {
    match buckets {
        0..=7 => buckets.saturating_sub(1),
        _ => buckets / 8 * 7,
    }
}

/// The buckets a table of `n` values takes when it was grown to them one at
/// a time, and when it is rebuilt at them: the least room that holds `n`.
/// A table of the index keeps this room at every step's end under a bound,
/// so a table read back from a cursor's bytes takes the room of the one it
/// was written from.
fn least_buckets(n: usize) -> usize {
    match n {
        0 => 0,
        1..=3 => 4,
        4..=7 => 8,
        _ => n.saturating_mul(8).div_euclid(7).next_power_of_two(),
    }
}

/// What a hashed table of `T` at `room` buckets holding `len` costs to take
/// `more` values one at a time: each growth asks for twice the room (sixteen
/// buckets at the least) with the old room held, then holds the room it took.
fn hashed_cost<T>(room: usize, len: usize, more: usize) -> Cost {
    let start = table_bytes::<T>(room);
    let want = len.saturating_add(more);
    let (mut buckets, mut peak) = (room, 0);
    while capacity_of(buckets) < want {
        let at = capacity_of(buckets);
        let ask = table_bytes::<T>(buckets_for(at + 1).max(buckets.saturating_mul(2)));
        peak = peak.max(table_bytes::<T>(buckets) - start + ask);
        buckets = buckets.saturating_mul(2).max(4);
    }
    let settled = table_bytes::<T>(buckets) - start;
    Cost {
        settled,
        peak: peak.max(settled),
    }
}

/// A hashed table's room, tracked: read from its capacity after a change
/// that leaves no slot deleted (a growth, a shrink, a build), kept as it is
/// through a removal, which never moves the buckets.
#[derive(Debug, Clone, Copy, Default)]
struct Room(usize);

impl Room {
    /// The room a table rebuilt at `capacity` takes.
    fn of(capacity: usize) -> Self {
        Self(buckets_of(capacity))
    }

    /// What a table of `T` grown to hold `want` asks for: the buckets `want`
    /// takes, at least twice the room.
    fn grown<T>(self, want: usize) -> u64 {
        table_bytes::<T>(buckets_for(want).max(self.0.saturating_mul(2)))
    }
}

impl Ledger {
    /// A table rebuilt under the ask `ask` it was judged at: the ask and its
    /// old room `old` given back, its new room `new` held.
    fn rebuilt(&mut self, ask: u64, old: u64, new: u64) {
        self.give(ask.saturating_add(old));
        self.took(new);
    }
}

/// A hashed map of the index.
#[derive(Debug, Clone)]
pub(super) struct Table<K, V> {
    map: SeededHashMap<K, V>,
    room: Room,
}

impl<K: Eq + Hash, V> Table<K, V> {
    fn bytes(&self) -> u64 {
        table_bytes::<(K, V)>(self.room.0)
    }

    /// Room for `more` entries past the length, judged before it is asked
    /// for with the old room counted beside the new.
    pub(super) fn reserve(&mut self, ledger: &mut Ledger, more: usize) -> Result<(), Over> {
        let want = self.map.len().saturating_add(more);
        if want <= self.map.capacity() {
            return Ok(());
        }
        let old = self.bytes();
        let ask = self.room.grown::<(K, V)>(want);
        ledger.ask(ask)?;
        self.map.reserve(more);
        self.room = Room::of(self.map.capacity());
        ledger.rebuilt(ask, old, self.bytes());
        Ok(())
    }

    /// `value` put under `key`, the value it replaces answered (the caller
    /// releases it); a table with no room left grows first, and past the
    /// limit `value` is let go with what it owns given back.
    pub(super) fn put(&mut self, ledger: &mut Ledger, key: K, value: V) -> Result<Option<V>, Over>
    where
        V: Owns,
    {
        if self.map.len() == self.map.capacity() && !self.map.contains_key(&key) {
            if let Err(over) = self.reserve(ledger, 1) {
                ledger.release(value);
                return Err(over);
            }
        }
        Ok(self.map.insert(key, value))
    }

    pub(super) fn get_mut<Q>(&mut self, key: &Q) -> Option<&mut V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.map.get_mut(key)
    }

    pub(super) fn iter_mut(&mut self) -> impl Iterator<Item = (&K, &mut V)> {
        self.map.iter_mut()
    }

    /// What `more` new entries put one at a time cost.
    pub(super) fn cost(&self, more: usize) -> Cost {
        hashed_cost::<(K, V)>(self.room.0, self.map.len(), more)
    }
}

/// A hashed set of the index.
#[derive(Debug, Clone)]
pub(super) struct Set<K> {
    set: SeededHashSet<K>,
    room: Room,
}

impl<'a, K> IntoIterator for &'a Set<K> {
    type Item = &'a K;
    type IntoIter = std::collections::hash_set::Iter<'a, K>;
    fn into_iter(self) -> Self::IntoIter {
        self.set.iter()
    }
}

impl<K: Eq + Hash> Set<K> {
    fn bytes(&self) -> u64 {
        table_bytes::<K>(self.room.0)
    }

    /// A set the caller built, taken whole as a reader is made, before any
    /// limit is set: rebuilt at the least room that holds it (where it holds
    /// more), as a set read back from a cursor's bytes takes, and counted.
    pub(super) fn adopt(ledger: &mut Ledger, mut set: SeededHashSet<K>) -> Self {
        set.shrink_to(0);
        let room = Room::of(set.capacity());
        ledger.took(table_bytes::<K>(room.0));
        Self { set, room }
    }

    /// A set with room for `n`, judged before it is made: a work set the
    /// caller releases.
    pub(super) fn with_room(ledger: &mut Ledger, n: usize) -> Result<Self, Over> {
        let ask = table_bytes::<K>(buckets_for(n));
        ledger.ask(ask)?;
        let set = SeededHashSet::with_capacity_and_hasher(n, SeededState::default());
        let made = Self {
            room: Room::of(set.capacity()),
            set,
        };
        ledger.rebuilt(ask, 0, made.bytes());
        Ok(made)
    }

    /// `value` put in; a set with no room left grows first.
    pub(super) fn put(&mut self, ledger: &mut Ledger, value: K) -> Result<bool, Over> {
        if self.set.len() == self.set.capacity() && !self.set.contains(&value) {
            self.reserve(ledger, 1)?;
        }
        Ok(self.set.insert(value))
    }

    /// Room for `more` values past the length, as [`Table::reserve`].
    pub(super) fn reserve(&mut self, ledger: &mut Ledger, more: usize) -> Result<(), Over> {
        let want = self.set.len().saturating_add(more);
        if want <= self.set.capacity() {
            return Ok(());
        }
        let old = self.bytes();
        let ask = self.room.grown::<K>(want);
        ledger.ask(ask)?;
        self.set.reserve(more);
        self.room = Room::of(self.set.capacity());
        ledger.rebuilt(ask, old, self.bytes());
        Ok(())
    }

    /// `value` taken out; the room kept until [`settle`](Self::settle).
    pub(super) fn remove<Q>(&mut self, value: &Q) -> bool
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.set.remove(value)
    }

    /// What `more` new values put one at a time cost.
    pub(super) fn cost(&self, more: usize) -> Cost {
        hashed_cost::<K>(self.room.0, self.set.len(), more)
    }

    /// What [`settle`](Self::settle) costs once `removed` values more are
    /// taken out: the least room for what is left, made while the old room
    /// is held.
    pub(super) fn settle_cost(&self, removed: usize) -> Cost {
        let buckets = least_buckets(self.set.len().saturating_sub(removed));
        if buckets == 0 || buckets >= self.room.0 {
            return Cost::default();
        }
        Cost::transient(table_bytes::<K>(buckets))
    }

    /// The room given back down to the least that holds the set, judged with
    /// the old room beside the new ([`settle_cost`](Self::settle_cost)): a
    /// set whose values were taken out ends the step at the room a set read
    /// back from a cursor's bytes takes.
    pub(super) fn settle(&mut self, ledger: &mut Ledger) -> Result<(), Over> {
        let buckets = least_buckets(self.set.len());
        if buckets >= self.room.0 {
            return Ok(());
        }
        if buckets == 0 {
            ledger.give(self.bytes());
            self.set = SeededHashSet::default();
            self.room = Room(0);
            return Ok(());
        }
        let old = self.bytes();
        let ask = table_bytes::<K>(buckets);
        ledger.ask(ask)?;
        self.set.shrink_to(0);
        self.room = Room::of(self.set.capacity());
        ledger.rebuilt(ask, old, self.bytes());
        Ok(())
    }
}

impl<K: Eq + Hash> Owns for Set<K> {
    fn owned(&self) -> u64 {
        self.bytes()
    }
}

/// The most bytes an ordered map of `n` entries of `K` and `V` takes: a node
/// for each five entries and one more, each at the size of an inner node
/// (eleven keys and values, twelve edges and its header); none for none, as
/// a map emptied lets its root go.
fn tree_bytes<K, V>(n: usize) -> u64 {
    if n == 0 {
        return 0;
    }
    let node = 11 * (size_of::<K>() + size_of::<V>()) + 12 * size_of::<usize>() + 32;
    ((n / 5 + 1) as u64).saturating_mul(node as u64)
}

/// What one entry more adds to an ordered map of `n`, at the most.
fn tree_step<K, V>(n: usize) -> u64 {
    tree_bytes::<K, V>(n + 1) - tree_bytes::<K, V>(n)
}

/// What one entry less gives back from an ordered map of `n` (at least 1).
fn tree_less<K, V>(n: usize) -> u64 {
    tree_bytes::<K, V>(n) - tree_bytes::<K, V>(n - 1)
}

/// An entry taken out of an [`Ordered`] map to be worked on, its place still
/// counted: put back as it was ([`Ordered::put_back`]) or let go
/// ([`Ordered::settle`]), so a step that ends short changes nothing.
#[derive(Debug)]
pub(super) struct Taken<K, V> {
    place: K,
    pub(super) value: V,
}

/// An ordered map of the index, counted at the most its length can take.
#[derive(Debug, Clone)]
pub(super) struct Ordered<K, V> {
    map: BTreeMap<K, V>,
}

impl<K: Ord, V> Ordered<K, V> {
    /// `value` put under a `key` new to the map, judged first: past the
    /// limit `value` is handed back.
    pub(super) fn insert_or_back(
        &mut self,
        ledger: &mut Ledger,
        key: K,
        value: V,
    ) -> Result<(), (Over, V)> {
        let step = tree_step::<K, V>(self.map.len());
        if let Err(over) = ledger.ask(step) {
            return Err((over, value));
        }
        if self.map.insert(key, value).is_some() {
            ledger.give(step);
        }
        Ok(())
    }

    /// What `more` new entries cost, once `before` others are put in.
    pub(super) fn cost_after(&self, before: usize, more: usize) -> Cost {
        let n = self.map.len().saturating_add(before);
        Cost::bytes(tree_bytes::<K, V>(n.saturating_add(more)) - tree_bytes::<K, V>(n))
    }

    /// What `more` new entries cost.
    pub(super) fn cost(&self, more: usize) -> Cost {
        self.cost_after(0, more)
    }

    /// The entry of `key` taken out (the caller releases its value); a map
    /// left empty lets its root go.
    pub(super) fn remove(&mut self, ledger: &mut Ledger, key: &K) -> Option<V> {
        let value = self.map.remove(key)?;
        self.let_go(ledger);
        Some(value)
    }

    /// The entry of `key` taken out to be worked on, its place still counted.
    pub(super) fn take(&mut self, key: &K) -> Option<Taken<K, V>> {
        let (place, value) = self.map.remove_entry(key)?;
        Some(Taken { place, value })
    }

    /// A taken entry put back where it was: its place was counted all along.
    pub(super) fn put_back(&mut self, taken: Taken<K, V>) {
        self.map.insert(taken.place, taken.value);
    }

    /// A taken entry let go: its place given back (the caller releases the
    /// value).
    pub(super) fn settle(&mut self, ledger: &mut Ledger, taken: Taken<K, V>) -> V {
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

    pub(super) fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        self.map.get_mut(key)
    }
}

/// An ordered set of the index, counted as [`Ordered`].
#[derive(Debug, Clone)]
pub(super) struct OrderedSet<K> {
    set: BTreeSet<K>,
}

impl<K: Ord> OrderedSet<K> {
    /// `value` put in, judged first.
    pub(super) fn put(&mut self, ledger: &mut Ledger, value: K) -> Result<bool, Over> {
        let step = tree_step::<K, ()>(self.set.len());
        ledger.ask(step)?;
        let new = self.set.insert(value);
        if !new {
            ledger.give(step);
        }
        Ok(new)
    }

    /// What `more` new values cost.
    pub(super) fn cost(&self, more: usize) -> Cost {
        let n = self.set.len();
        Cost::bytes(tree_bytes::<K, ()>(n.saturating_add(more)) - tree_bytes::<K, ()>(n))
    }

    /// `value` taken out; a set left empty lets its root go.
    pub(super) fn remove(&mut self, ledger: &mut Ledger, value: &K) -> bool {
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

/// The four collections' shared shell: empty by default, equal by their
/// contents alone (never their room), and read through to the collection.
macro_rules! shell {
    ($name:ident<$($p:ident),+>, $field:ident: $inner:ty $(, $mark:ident: $empty:expr)?) => {
        impl<$($p),+> Default for $name<$($p),+> {
            fn default() -> Self {
                Self { $field: <$inner>::default() $(, $mark: $empty)? }
            }
        }
        impl<$($p),+> PartialEq for $name<$($p),+> where $inner: PartialEq {
            fn eq(&self, other: &Self) -> bool {
                self.$field == other.$field
            }
        }
        impl<$($p),+> Eq for $name<$($p),+> where $inner: Eq {}
        impl<$($p),+> Deref for $name<$($p),+> {
            type Target = $inner;
            fn deref(&self) -> &Self::Target {
                &self.$field
            }
        }
    };
}

shell!(Table<K, V>, map: SeededHashMap<K, V>, room: Room(0));
shell!(Set<K>, set: SeededHashSet<K>, room: Room(0));
shell!(Ordered<K, V>, map: BTreeMap<K, V>);
shell!(OrderedSet<K>, set: BTreeSet<K>);

#[cfg(test)]
#[path = "door_tests.rs"]
pub(super) mod door_tests;
