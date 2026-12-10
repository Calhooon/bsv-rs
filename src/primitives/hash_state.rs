//! A per-process hasher for the crate's hashed collections.
//!
//! [`SeededState`] is a [`BuildHasher`] whose hashers are keyed from a value
//! drawn once per process through the crate's randomness. It runs SipHash-1-3,
//! the algorithm the standard library's default hasher runs, keyed from a value
//! this crate draws once for the process on every target it builds.
//!
//! # The contract
//!
//! - **When the key is drawn.** A state takes its key the first time it
//!   hashes: at its collection's first insertion or `entry` call, a removal
//!   from a standard `HashMap` or `HashSet` even while it is empty, or its
//!   first lookup once the collection holds an entry. Building a collection
//!   draws nothing, so
//!   `Default::default()` and `with_capacity_and_hasher` never ask the
//!   randomness source. The process key is drawn the first time any state
//!   needs it and the source answers, and every later state of the process
//!   takes that same key.
//! - **How long a fallback key lives.** A state that needs its key while the
//!   source refuses takes a fallback key: one derived from the key the
//!   standard library's default hasher takes on that target. That state, and
//!   every clone made of it afterwards, keeps the fallback key for its own
//!   life: a hashed collection cannot change its key once it holds an entry.
//!   The fallback is never kept for the process: the next state that needs a
//!   key asks the source again.
//! - **What a caller on a hosted target does.** On a target whose host
//!   supplies randomness only inside a request (`wasm32-unknown-unknown`
//!   under a runtime whose module start has none), build and fill these
//!   collections inside a request. A collection built at module start and
//!   left empty, with no `entry` or removal asked of it, takes the drawn key
//!   at its first insertion inside a request.
//!   A collection filled at module start keeps a fallback key until it is
//!   dropped: build that one again inside a request.
//!
//! The collection aliases [`SeededHashMap`], [`SeededHashSet`] and
//! [`SeededIndexMap`] name the three kinds the crate uses with this hasher.
//! Each keeps the iteration and serialized order of the kind it names: a
//! [`std::collections::HashMap`] stays unordered, an [`indexmap::IndexMap`]
//! stays in insertion order, so the hasher is an implementation detail of the
//! lookup table and moves no observable order.
//!
//! [`SeededState`] is opaque: it has no public constructor that takes or shows
//! a key, and its `Debug` writes none, so its internals may change without a
//! change to its public shape.

use std::hash::{BuildHasher, Hasher};
use std::sync::OnceLock;

/// A [`std::collections::HashMap`] keyed through [`SeededState`]. Its iteration
/// order is a `HashMap`'s, the same kind the standard library gives.
#[allow(
    clippy::disallowed_types,
    reason = "the alias names the standard type with this crate's hasher"
)]
pub type SeededHashMap<K, V> = std::collections::HashMap<K, V, SeededState>;

/// A [`std::collections::HashSet`] keyed through [`SeededState`]. Its iteration
/// order is a `HashSet`'s.
#[allow(
    clippy::disallowed_types,
    reason = "the alias names the standard type with this crate's hasher"
)]
pub type SeededHashSet<T> = std::collections::HashSet<T, SeededState>;

/// An [`indexmap::IndexMap`] keyed through [`SeededState`]. Its iteration order
/// is insertion order, so the seed moves no observable order.
#[cfg(feature = "wallet")]
#[allow(
    clippy::disallowed_types,
    reason = "the alias names the standard type with this crate's hasher"
)]
pub type SeededIndexMap<K, V> = indexmap::IndexMap<K, V, SeededState>;

/// A [`BuildHasher`] whose hashers are keyed from a value drawn once per
/// process through the crate's randomness.
///
/// `Default` builds a state that holds no key yet, so a collection built with
/// `Default::default()` or a `#[derive(Default)]` asks the randomness source
/// nothing when it is built. The state takes its key the first time it hashes
/// (its collection's first insertion or `entry` call, a removal from a
/// standard `HashMap` or `HashSet` even while it is empty, or its first
/// lookup once the collection holds an entry): the per-process key when the source has answered or answers then,
/// a fallback key for this state alone when it refuses. A state keeps the key
/// it took for its life, and a clone of a keyed state carries the same key; a
/// clone of a state that holds no key yet takes its own at its first hash.
/// The module's documentation states the whole contract, with what a caller
/// on a hosted target does.
///
/// This type shows no key; it is opaque, and the only way to obtain one is
/// `Default` (or `Clone`).
#[derive(Clone, Default)]
pub struct SeededState {
    /// The key, taken at the first hash and kept.
    key: OnceLock<(u64, u64)>,
}

// The state holds a `OnceLock`: it stays `Send`, `Sync`, `Unpin` and unwind
// safe, as the collections that carry it need.
const _: fn() = || {
    fn holds<T: Send + Sync + Unpin + std::panic::UnwindSafe + std::panic::RefUnwindSafe>() {}
    holds::<SeededState>();
};

impl core::fmt::Debug for SeededState {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SeededState").finish_non_exhaustive()
    }
}

impl SeededState {
    /// A state keyed by the given value, for this crate's own tests alone.
    #[cfg(test)]
    pub(crate) fn with_keys(k0: u64, k1: u64) -> Self {
        Self {
            key: OnceLock::from((k0, k1)),
        }
    }
}

impl BuildHasher for SeededState {
    type Hasher = SeededHasher;
    #[inline]
    fn build_hasher(&self) -> SeededHasher {
        // In the unit tests, a hasher that is not SipHash-1-3 fails every
        // table at its first hash, before a table it degrades can stall.
        #[cfg(test)]
        short_write_tests::sound_or_every_table_fails();
        let (k0, k1) = *self.key.get_or_init(process_seed);
        SeededHasher::new_with_keys(k0, k1)
    }
}

/// The key a state takes at its first hash: the per-process key pair, drawn
/// once through the crate's random source (`primitives::random`) and cached for the life of the process, so every
/// [`SeededState`] keyed after the draw shares it.
///
/// A host whose randomness source refuses the draw is never a panic and never
/// stops a parse that fills one of these collections: the state takes a key
/// derived from the one the standard library's default hasher takes on that
/// target ([`std::collections::hash_map::RandomState`]) for that state alone,
/// not cached, so a later state asks the source again.
fn process_seed() -> (u64, u64) {
    #[cfg(test)]
    if let Some(host) = tests::model::host() {
        return seed_in(&host.seed, host.draw);
    }
    static SEED: OnceLock<(u64, u64)> = OnceLock::new();
    seed_in(&SEED, draw_os)
}

/// The draw through the crate's randomness source.
fn draw_os(bytes: &mut [u8; 16]) -> bool {
    crate::primitives::random::try_fill(bytes).is_ok()
}

/// [`process_seed`] over a given cache and draw, so a test holds a cache of
/// its own and hands in a draw that refuses. A refused draw caches nothing.
fn seed_in(cache: &OnceLock<(u64, u64)>, draw: fn(&mut [u8; 16]) -> bool) -> (u64, u64) {
    if let Some(seed) = cache.get() {
        return *seed;
    }
    let mut bytes = [0u8; 16];
    if !draw(&mut bytes) {
        return standard_key();
    }
    *cache.get_or_init(|| key_of(&bytes))
}

/// Two words derived from the standard library's per-state key on this
/// target: the state the standard `HashMap` would have used here, read
/// through its hasher.
fn standard_key() -> (u64, u64) {
    let state = std::collections::hash_map::RandomState::new();
    (state.hash_one(0u8), state.hash_one(1u8))
}

/// The key pair of sixteen drawn bytes, little-endian.
fn key_of(bytes: &[u8; 16]) -> (u64, u64) {
    let mut lo = [0u8; 8];
    let mut hi = [0u8; 8];
    lo.copy_from_slice(&bytes[..8]);
    hi.copy_from_slice(&bytes[8..]);
    (u64::from_le_bytes(lo), u64::from_le_bytes(hi))
}

/// The [`Hasher`] [`SeededState`] builds: SipHash-1-3, the algorithm the
/// standard library's default hasher runs, keyed from this crate's per-process
/// draw. It is opaque, built only by [`SeededState`], and shows no key.
///
/// Keyed by `(0, 0)` it matches [`std::hash::DefaultHasher`] byte for byte (the
/// unit tests pin it), so this is the standard keyed hash with a key this crate
/// controls, nothing more.
#[derive(Clone, Copy)]
pub struct SeededHasher {
    v0: u64,
    v1: u64,
    v2: u64,
    v3: u64,
    length: usize,
    tail: u64,
    ntail: usize,
}

impl core::fmt::Debug for SeededHasher {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SeededHasher").finish_non_exhaustive()
    }
}

impl SeededHasher {
    #[inline]
    fn new_with_keys(k0: u64, k1: u64) -> Self {
        Self {
            v0: k0 ^ 0x736f_6d65_7073_6575,
            v1: k1 ^ 0x646f_7261_6e64_6f6d,
            v2: k0 ^ 0x6c79_6765_6e65_7261,
            v3: k1 ^ 0x7465_6462_7974_6573,
            length: 0,
            tail: 0,
            ntail: 0,
        }
    }
}

#[inline]
fn sipround(v0: &mut u64, v1: &mut u64, v2: &mut u64, v3: &mut u64) {
    *v0 = v0.wrapping_add(*v1);
    *v1 = v1.rotate_left(13);
    *v1 ^= *v0;
    *v0 = v0.rotate_left(32);
    *v2 = v2.wrapping_add(*v3);
    *v3 = v3.rotate_left(16);
    *v3 ^= *v2;
    *v0 = v0.wrapping_add(*v3);
    *v3 = v3.rotate_left(21);
    *v3 ^= *v0;
    *v2 = v2.wrapping_add(*v1);
    *v1 = v1.rotate_left(17);
    *v1 ^= *v2;
    *v2 = v2.rotate_left(32);
}

/// The little-endian `u64` of `buf[start..start + len]`, `len` in `0..=8`,
/// zero-filled above `len`.
#[inline]
fn read_u64_le_partial(buf: &[u8], start: usize, len: usize) -> u64 {
    let mut out = 0u64;
    let mut i = 0;
    while i < len {
        out |= u64::from(buf[start + i]) << (8 * i);
        i += 1;
    }
    out
}

impl SeededHasher {
    /// One word of the message through SipHash-1-3's one compression round.
    #[inline]
    fn compress(&mut self, m: u64) {
        self.v3 ^= m;
        sipround(&mut self.v0, &mut self.v1, &mut self.v2, &mut self.v3);
        self.v0 ^= m;
    }

    /// One integer of `size` bytes (`1..=8`), given as `x`: the little-endian
    /// value of the bytes [`Hasher::write`] would be handed for it (the
    /// integer's native-endian bytes), zero above `size` bytes. The state
    /// after it is the state `write` leaves for those bytes, bit for bit: the
    /// integer's bytes join the tail at its position, a full tail is one
    /// compression, and what is left over is the new tail. It skips the
    /// general path's byte loops for a write that fits in one word.
    #[inline]
    fn short_write(&mut self, x: u64, size: usize) {
        debug_assert!((1..=8).contains(&size));
        debug_assert!(size == 8 || x >> (8 * size) == 0);
        self.length = self.length.wrapping_add(size);

        // The bytes the tail lacks to be a word: 1 to 8, as `ntail` is 0 to 7.
        let needed = 8 - self.ntail;
        self.tail |= x << (8 * self.ntail);
        if size < needed {
            self.ntail += size;
            return;
        }

        self.compress(self.tail);

        self.ntail = size - needed;
        // `needed` is 8 only when the tail was empty and the integer is a
        // whole word, which leaves nothing over (and `x >> 64` would overflow).
        self.tail = if needed < 8 { x >> (8 * needed) } else { 0 };
    }
}

impl Hasher for SeededHasher {
    // The integer writes below give the hash the default methods give (each
    // writes the integer's native-endian bytes through `write`): the value
    // handed to `short_write` is those bytes read little-endian, on every
    // byte order and for `usize` at every pointer width.

    #[inline]
    fn write_u8(&mut self, i: u8) {
        self.short_write(u64::from(i), 1);
    }

    #[inline]
    fn write_u32(&mut self, i: u32) {
        self.short_write(u64::from(u32::from_le_bytes(i.to_ne_bytes())), 4);
    }

    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.short_write(u64::from_le_bytes(i.to_ne_bytes()), 8);
    }

    #[inline]
    fn write_usize(&mut self, i: usize) {
        const SIZE: usize = core::mem::size_of::<usize>();
        // A `usize` of more than a word would not fit the short path.
        const _: () = assert!(SIZE >= 1 && SIZE <= 8);
        let mut word = [0u8; 8];
        word[..SIZE].copy_from_slice(&i.to_ne_bytes());
        self.short_write(u64::from_le_bytes(word), SIZE);
    }

    fn write(&mut self, msg: &[u8]) {
        #[cfg(test)]
        short_write_tests::count_general_write();
        let length = msg.len();
        self.length = self.length.wrapping_add(length);

        let mut needed = 0;
        if self.ntail != 0 {
            needed = 8 - self.ntail;
            let take = needed.min(length);
            self.tail |= read_u64_le_partial(msg, 0, take) << (8 * self.ntail);
            if length < needed {
                self.ntail += length;
                return;
            }
            self.compress(self.tail);
            self.ntail = 0;
            self.tail = 0;
        }

        let len = length - needed;
        let left = len & 0x7;
        let mut i = needed;
        while i < length - left {
            let mi = u64::from_le_bytes([
                msg[i],
                msg[i + 1],
                msg[i + 2],
                msg[i + 3],
                msg[i + 4],
                msg[i + 5],
                msg[i + 6],
                msg[i + 7],
            ]);
            self.compress(mi);
            i += 8;
        }

        self.tail = read_u64_le_partial(msg, i, left);
        self.ntail = left;
    }

    fn finish(&self) -> u64 {
        let (mut v0, mut v1, mut v2, mut v3) = (self.v0, self.v1, self.v2, self.v3);
        let b = ((self.length as u64 & 0xff) << 56) | self.tail;
        v3 ^= b;
        sipround(&mut v0, &mut v1, &mut v2, &mut v3);
        v0 ^= b;
        v2 ^= 0xff;
        sipround(&mut v0, &mut v1, &mut v2, &mut v3);
        sipround(&mut v0, &mut v1, &mut v2, &mut v3);
        sipround(&mut v0, &mut v1, &mut v2, &mut v3);
        v0 ^ v1 ^ v2 ^ v3
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::hash_map::DefaultHasher;

    // Feed the same writes to this crate's SeededHasher keyed (0, 0) and to the
    // standard library's DefaultHasher, and compare: the algorithm is the
    // standard one, only the key differs when it is drawn.
    fn oracle(writes: &[&[u8]]) {
        let mut mine = SeededHasher::new_with_keys(0, 0);
        let mut std_hasher = DefaultHasher::new();
        for w in writes {
            mine.write(w);
            std_hasher.write(w);
        }
        assert_eq!(mine.finish(), std_hasher.finish());
    }

    #[test]
    fn keyed_zero_matches_the_standard_default_hasher() {
        oracle(&[b""]);
        oracle(&[b"a"]);
        oracle(&[b"email"]);
        oracle(&[&[0u8; 8]]);
        oracle(&[&[0u8; 15]]);
        oracle(&[&[0xabu8; 64]]);
        // many partial writes, to exercise the tail buffer
        oracle(&[b"ab", b"cde", b"f", b"ghijklmno", b"\xff"]);
        let big: Vec<u8> = (0..257u32).map(|x| x as u8).collect();
        oracle(&[&big]);
        oracle(&[&big[..1], &big[..3], &big[..8], &big[..255], &big[..256]]);
    }

    #[test]
    fn two_keys_give_two_hashers() {
        let a = SeededState::with_keys(1, 2);
        let b = SeededState::with_keys(3, 4);
        // several inputs, so the inequality is the key's, not one input's luck
        let mut differ = 0;
        for s in [
            "",
            "a",
            "email",
            "a very long attribute name chosen by someone else",
        ] {
            if a.hash_one(s) != b.hash_one(s) {
                differ += 1;
            }
        }
        assert_eq!(differ, 4, "a different key must move every one of these");
    }

    #[test]
    fn the_process_draw_is_not_the_zero_key_and_is_stable() {
        let a = SeededState::default();
        let b = SeededState::default();
        // one draw per process: the two states are the same.
        assert_eq!(a.hash_one("x"), b.hash_one("x"));
        // and it is not the zero key the standard default hasher starts from.
        let zero = SeededState::with_keys(0, 0);
        let mut same = 0;
        for s in ["x", "y", "email", "z"] {
            if a.hash_one(s) == zero.hash_one(s) {
                same += 1;
            }
        }
        assert_ne!(same, 4, "the process draw must not be the zero key");
    }

    #[test]
    fn it_is_a_working_map_hasher() {
        let mut m: SeededHashMap<String, u32> = SeededHashMap::default();
        for i in 0..1000u32 {
            m.insert(format!("k{i}"), i);
        }
        for i in 0..1000u32 {
            assert_eq!(m.get(&format!("k{i}")).copied(), Some(i));
        }
        assert_eq!(m.len(), 1000);

        let mut s: SeededHashSet<String> = SeededHashSet::default();
        assert!(s.insert("a".to_string()));
        assert!(!s.insert("a".to_string()));
        assert!(s.contains("a"));
    }

    #[test]
    fn debug_shows_no_key() {
        let s = SeededState::default();
        let text = format!("{s:?}");
        assert_eq!(text, "SeededState { .. }");
        assert_eq!(format!("{:?}", s.build_hasher()), "SeededHasher { .. }");
    }

    // Known answers of SipHash-1-3 under a key other than zero (the published
    // test key 00..0f), from an independent implementation (the `siphasher`
    // crate's `SipHasher13::new_with_keys`), so the key's mixing is pinned
    // where the zero key cannot see it (`k ^ c` and `k | c` agree at k = 0).
    #[test]
    fn a_nonzero_key_matches_an_independent_siphash13() {
        let (k0, k1) = (0x0706_0504_0302_0100, 0x0f0e_0d0c_0b0a_0908);
        let cases: [(usize, u64); 5] = [
            (0, 0xabac_0158_050f_c4dc),
            (7, 0xd392_7d98_9bb1_1140),
            (8, 0x3690_9511_8d29_9a8e),
            (15, 0xd320_d86d_2a51_9956),
            (64, 0xf179_97ec_4b4a_6065),
        ];
        for (len, want) in cases {
            let msg: Vec<u8> = (0..len as u8).collect();
            let mut h = SeededHasher::new_with_keys(k0, k1);
            h.write(&msg);
            assert_eq!(h.finish(), want, "length {len}");
        }
    }

    fn refusing_draw(_: &mut [u8; 16]) -> bool {
        false
    }

    fn sevens(bytes: &mut [u8; 16]) -> bool {
        *bytes = [7; 16];
        true
    }

    // A host whose randomness source refuses the draw (a hosted target's
    // module start, asked before a request): the state falls back to a key
    // derived from the standard hasher's, never a panic, and the collection
    // works. The test holds its own cache, so it reaches the refusal whatever
    // ran before it in the process.
    #[test]
    fn a_refused_draw_falls_back_without_panicking() {
        let cache = OnceLock::new();
        let (k0, k1) = seed_in(&cache, refusing_draw);
        assert!(cache.get().is_none(), "a refused draw is not cached");
        let state = SeededState::with_keys(k0, k1);
        let mut m: SeededHashMap<String, u32> = SeededHashMap::with_capacity_and_hasher(4, state);
        for i in 0..100u32 {
            m.insert(format!("k{i}"), i);
        }
        assert_eq!(m.get("k42").copied(), Some(42));
        assert_eq!(m.len(), 100);
        // the fallback key is the standard one's, never the zero key
        assert_ne!((k0, k1), (0, 0));
        assert_ne!(
            standard_key(),
            standard_key(),
            "each fallback state takes a fresh standard key"
        );
        // a later state asks again, and a draw that succeeds is cached
        assert_eq!(seed_in(&cache, sevens), key_of(&[7; 16]));
        assert_eq!(cache.get().copied(), Some(key_of(&[7; 16])));
        assert_eq!(seed_in(&cache, refusing_draw), key_of(&[7; 16]));
    }

    /// A model of a hosted target for this file's tests: a process cache of
    /// its own and a draw the test turns on, installed for the current
    /// thread alone, so [`process_seed`] on that thread reads the model.
    pub(super) mod model {
        use super::super::OnceLock;
        use std::cell::Cell;

        pub(in super::super) struct Host {
            pub(in super::super) seed: OnceLock<(u64, u64)>,
            pub(in super::super) draw: fn(&mut [u8; 16]) -> bool,
        }

        thread_local! {
            static HOST: Cell<Option<&'static Host>> = const { Cell::new(None) };
            static GRANTS: Cell<bool> = const { Cell::new(false) };
        }

        pub(in super::super) fn host() -> Option<&'static Host> {
            HOST.with(Cell::get)
        }

        /// Installs a host whose draw refuses until [`grant`].
        pub(in super::super) fn install() -> &'static Host {
            let host: &'static Host = Box::leak(Box::new(Host {
                seed: OnceLock::new(),
                draw: switched,
            }));
            GRANTS.with(|grants| grants.set(false));
            HOST.with(|cell| cell.set(Some(host)));
            host
        }

        /// From here on the model's draw succeeds, with sixteen sevens.
        pub(in super::super) fn grant() {
            GRANTS.with(|grants| grants.set(true));
        }

        fn switched(bytes: &mut [u8; 16]) -> bool {
            if GRANTS.with(Cell::get) {
                *bytes = [7; 16];
            }
            GRANTS.with(Cell::get)
        }
    }

    // The hosted target's two phases: module start, where the draw fails, and
    // a request, where it succeeds. A collection BUILT during the failure
    // takes the drawn key at its first write after, since a state takes its
    // key at its first hash and not when it is built.
    #[test]
    fn a_collection_built_while_the_draw_fails_takes_the_drawn_key_at_its_first_write_after() {
        let host = model::install();
        let drawn = key_of(&[7; 16]);

        // module start: every kind of collection built, nothing written.
        let mut map: SeededHashMap<String, u32> = SeededHashMap::default();
        let mut sized: SeededHashMap<String, u32> =
            SeededHashMap::with_capacity_and_hasher(8, SeededState::default());
        let mut set: SeededHashSet<String> = SeededHashSet::default();
        #[cfg(feature = "wallet")]
        let mut ordered: SeededIndexMap<String, u32> = SeededIndexMap::default();
        // reads of an empty collection ask for no key either
        assert_eq!(map.get("k"), None);
        assert!(!set.contains("k"));
        let copy = map.clone();
        assert_eq!(map.hasher().key.get(), None, "building draws nothing");
        assert_eq!(host.seed.get(), None);

        // a request: the draw succeeds, and the first write keys each one.
        model::grant();
        map.insert("k".to_string(), 1);
        sized.insert("k".to_string(), 1);
        set.insert("k".to_string());
        assert_eq!(map.hasher().key.get(), Some(&drawn));
        assert_eq!(sized.hasher().key.get(), Some(&drawn));
        assert_eq!(set.hasher().key.get(), Some(&drawn));
        #[cfg(feature = "wallet")]
        {
            ordered.insert("k".to_string(), 1);
            assert_eq!(ordered.hasher().key.get(), Some(&drawn));
        }
        assert_eq!(host.seed.get(), Some(&drawn), "the process key is cached");
        assert_eq!(map.get("k"), Some(&1));
        // a clone made while empty takes its own key, the drawn one, later
        let mut copy = copy;
        copy.insert("k".to_string(), 2);
        assert_eq!(copy.hasher().key.get(), Some(&drawn));
    }

    // The other half of the contract: a collection WRITTEN while the draw
    // fails keeps its fallback key for its life (a table that holds entries
    // cannot change key), its clones with it, and it still finds every entry
    // after the draw succeeds; the fallback is not cached, so the next state
    // takes the drawn key.
    #[test]
    fn a_collection_written_while_the_draw_fails_keeps_its_fallback_key_and_works() {
        let host = model::install();
        let drawn = key_of(&[7; 16]);
        let mut early: SeededHashMap<String, u32> = SeededHashMap::default();
        for i in 0..100u32 {
            early.insert(format!("k{i}"), i);
        }
        let fallback = early.hasher().key.get().copied().expect("keyed by a write");
        assert_ne!(fallback, drawn);
        assert_eq!(host.seed.get(), None, "a fallback key is not cached");

        model::grant();
        early.insert("late".to_string(), 100);
        assert_eq!(early.hasher().key.get(), Some(&fallback));
        for i in 0..100u32 {
            assert_eq!(early.get(&format!("k{i}")), Some(&i));
        }
        assert_eq!(early.clone().hasher().key.get(), Some(&fallback));

        let mut later: SeededHashSet<u32> = SeededHashSet::default();
        later.insert(1);
        assert_eq!(later.hasher().key.get(), Some(&drawn));
    }

    // A removal from a standard table, or an `entry` call, hashes its key even
    // while the table is empty, so either keys the state, as the contract says.
    #[test]
    fn an_entry_or_a_removal_on_an_empty_collection_keys_it() {
        let _host = model::install();
        model::grant();
        let drawn = key_of(&[7; 16]);
        let mut removed: SeededHashMap<String, u32> = SeededHashMap::default();
        assert_eq!(removed.remove("k"), None);
        assert_eq!(
            removed.hasher().key.get(),
            Some(&drawn),
            "a removal keys the state"
        );
        let mut set: SeededHashSet<String> = SeededHashSet::default();
        assert!(!set.remove("k"));
        assert_eq!(set.hasher().key.get(), Some(&drawn));
        let mut entered: SeededHashMap<String, u32> = SeededHashMap::default();
        drop(entered.entry("k".to_string()));
        assert_eq!(
            entered.hasher().key.get(),
            Some(&drawn),
            "an entry call keys the state"
        );
        #[cfg(feature = "wallet")]
        {
            let mut ordered: SeededIndexMap<String, u32> = SeededIndexMap::default();
            drop(ordered.entry("k".to_string()));
            assert_eq!(ordered.hasher().key.get(), Some(&drawn));
        }
    }

    #[test]
    fn the_key_is_the_drawn_bytes_little_endian() {
        let mut bytes = [0u8; 16];
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = i as u8;
        }
        assert_eq!(
            key_of(&bytes),
            (0x0706_0504_0302_0100, 0x0f0e_0d0c_0b0a_0908)
        );
    }
}

#[cfg(test)]
#[path = "hash_state_short_write_tests.rs"]
mod short_write_tests;
