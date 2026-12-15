//! The unit tests of `hash_state.rs`'s integer writes: each one's short path
//! against `write` of the integer's native-endian bytes, the definition the
//! default methods follow, and the zero key against the standard default
//! hasher.
#![cfg(test)]

use super::*;
use std::cell::Cell;
use std::collections::hash_map::DefaultHasher;
use std::hash::{BuildHasherDefault, Hash};

thread_local! {
    /// The calls of [`Hasher::write`], the general byte path, on this thread.
    static GENERAL_WRITES: Cell<usize> = const { Cell::new(0) };
    /// The runs of the soundness check's gate, one a hasher a table builds,
    /// on this thread.
    static CHECKS: Cell<usize> = const { Cell::new(0) };
}

/// Counts one call of the general byte path; `write` calls it in the unit
/// tests alone.
pub(super) fn count_general_write() {
    GENERAL_WRITES.with(|count| count.set(count.get().wrapping_add(1)));
}

fn general_writes() -> usize {
    GENERAL_WRITES.with(Cell::get)
}

/// One write through each door of the hasher, at a tail of 3 bytes and past
/// a block: the run the soundness check below feeds both hashers.
fn soundness_step<H: Hasher>(hasher: &mut H, step: usize) {
    match step {
        0 => hasher.write(&[1, 2, 3]),
        1 => hasher.write_u8(0xa5),
        2 => hasher.write_u32(0xdead_beef),
        3 => hasher.write_u64(0x0123_4567_89ab_cdef),
        4 => hasher.write_usize(0x7654_3210),
        5 => hasher.write(b"seventeen bytes!!"),
        _ => hasher.write_u64(u64::MAX),
    }
}

/// The verdict of the soundness check: `None` when the hasher, keyed by
/// zero, hashes as the standard default hasher after every step of the run.
fn soundness() -> Option<String> {
    let mut mine = SeededHasher::new_with_keys(0, 0);
    let mut standard = DefaultHasher::new();
    for step in 0..7 {
        soundness_step(&mut mine, step);
        soundness_step(&mut standard, step);
        if mine.finish() != standard.finish() {
            return Some(format!(
                "SeededHasher keyed by zero is not SipHash-1-3 after step {step} of the \
                 soundness run, so every table of the crate fails here rather than \
                 degrade into a scan"
            ));
        }
    }
    None
}

/// Checks once a process, at the first hasher a table builds, that the hasher
/// is SipHash-1-3, and panics at every table's hasher while it is not. A
/// hasher that gives every key one bucket makes a table's insert a scan, and
/// a test that fills a large table would then run for minutes: this way it
/// fails in its first hash, its message the check's.
pub(super) fn sound_or_every_table_fails() {
    CHECKS.with(|count| count.set(count.get().wrapping_add(1)));
    static VERDICT: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    if let Some(message) = VERDICT.get_or_init(soundness) {
        panic!("{message}");
    }
}

/// The widths of the four integer writes; `0` stands for `usize`.
const WIDTHS: [usize; 4] = [1, 4, 8, 0];

/// The sweep of values each integer width is written with: the edges of
/// every byte and a fixed pseudo-random run, so every byte position holds
/// zero, one, a high bit and a mixed value.
fn sweep() -> Vec<u64> {
    let mut values = vec![0, 1, 0x7f, 0x80, 0xff, 0x100, u64::MAX];
    for shift in 0..64 {
        values.push(1u64 << shift);
        values.push(!(1u64 << shift));
    }
    let mut x = 0x9e37_79b9_7f4a_7c15u64;
    for _ in 0..256 {
        x = x
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        values.push(x);
    }
    values
}

/// Writes `value`, cut to `width`, through that width's integer write, and
/// gives the native-endian bytes the default method would hand `write`.
fn write_integer(hasher: &mut SeededHasher, value: u64, width: usize) -> Vec<u8> {
    match width {
        1 => {
            hasher.write_u8(value as u8);
            (value as u8).to_ne_bytes().to_vec()
        }
        4 => {
            hasher.write_u32(value as u32);
            (value as u32).to_ne_bytes().to_vec()
        }
        8 => {
            hasher.write_u64(value);
            value.to_ne_bytes().to_vec()
        }
        _ => {
            hasher.write_usize(value as usize);
            (value as usize).to_ne_bytes().to_vec()
        }
    }
}

/// The whole state of a hasher, every field.
fn state(h: &SeededHasher) -> (u64, u64, u64, u64, usize, u64, usize) {
    (h.v0, h.v1, h.v2, h.v3, h.length, h.tail, h.ntail)
}

/// One integer written through the short path and through the general path
/// with its native-endian bytes, after a prefix that leaves the tail at
/// `prefix.len() % 8` bytes (past a whole block when it is 8 or more): the
/// two states agree, and the zero key's hash agrees with the standard
/// default hasher fed the same bytes.
fn integer_against_bytes(prefix: &[u8], value: u64, width: usize) {
    let mut short = SeededHasher::new_with_keys(0x0706_0504_0302_0100, 0x0f0e_0d0c_0b0a_0908);
    let mut general = short;
    let mut zero_short = SeededHasher::new_with_keys(0, 0);
    let mut standard = DefaultHasher::new();
    short.write(prefix);
    general.write(prefix);
    zero_short.write(prefix);
    standard.write(prefix);
    let bytes = write_integer(&mut short, value, width);
    write_integer(&mut zero_short, value, width);
    general.write(&bytes);
    standard.write(&bytes);
    let at = format!("prefix {} width {width} value {value:#x}", prefix.len());
    assert_eq!(state(&short), state(&general), "{at}");
    assert_eq!(short.finish(), general.finish(), "{at}");
    assert_eq!(zero_short.finish(), standard.finish(), "{at}");
}

// The integer writes take a short path of their own; the hash they give is
// the hash of the integer's native-endian bytes through `write`, the default
// methods' definition, for every width, at every tail position and past a
// block, over the sweep of values. A state of the two paths that differed
// would move every table's buckets.
#[test]
fn integer_writes_hash_as_their_native_endian_bytes_at_every_tail_position() {
    let filler: Vec<u8> = (0..24u8).map(|b| b.wrapping_mul(37) ^ 0x5a).collect();
    let values = sweep();
    for prefix_len in 0..=17 {
        for &value in &values {
            for width in WIDTHS {
                integer_against_bytes(&filler[..prefix_len], value, width);
            }
        }
    }
}

// A run of mixed writes (integers of each width and byte strings of every
// length up to two words, chosen by a fixed sequence), the hash compared
// after every write with the same run through `write` alone.
#[test]
fn a_run_of_mixed_writes_hashes_as_its_bytes() {
    let mut short = SeededHasher::new_with_keys(3, 5);
    let mut general = short;
    let mut x = 0x2545_f491_4f6c_dd1du64;
    for step in 0..4096 {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        let pick = (x % 6) as usize;
        if let Some(&width) = WIDTHS.get(pick) {
            let bytes = write_integer(&mut short, x.rotate_left(29), width);
            general.write(&bytes);
        } else {
            let len = (x >> 8) as usize % 17;
            let bytes: Vec<u8> = (0..len).map(|i| (x >> (i % 8 * 8)) as u8).collect();
            short.write(&bytes);
            general.write(&bytes);
        }
        assert_eq!(short.finish(), general.finish(), "step {step}");
    }
}

// The keys the crate's tables hash (a `str`, which ends in a `write_u8`, and
// a byte array, which opens with a `write_usize` length) hash under the zero
// key as the standard default hasher hashes them.
#[test]
fn table_keys_hash_as_the_standard_default_hasher_under_the_zero_key() {
    let mine = SeededState::with_keys(0, 0);
    let standard = BuildHasherDefault::<DefaultHasher>::default();
    for s in ["", "OP_DUP", "OP_CHECKSIG", "a key longer than one word"] {
        assert_eq!(mine.hash_one(s), standard.hash_one(s), "{s:?}");
    }
    for fill in [0u8, 0x5a, 0xff] {
        let txid = [fill; 32];
        assert_eq!(mine.hash_one(txid), standard.hash_one(txid));
        assert_eq!(mine.hash_one(&txid[..7]), standard.hash_one(&txid[..7]));
    }
    let tuple = (7u8, 9u32, 11u64, 13usize);
    assert_eq!(mine.hash_one(tuple), standard.hash_one(tuple));
    // The signed writes, `bool` and `char` reach the short path through the
    // default methods, which call the unsigned writes of their width.
    let signed = (-7i8, -9i32, i64::MIN, -13isize, true, 'k');
    assert_eq!(mine.hash_one(signed), standard.hash_one(signed));
}

/// A door of the hasher by its name, and one write through it.
type Door = (&'static str, fn(&mut SeededHasher));

// The integer writes never call the general byte path: each takes the short
// path, the speed this change is for. A state or a hash cannot show which
// path ran (both give one state, the point of the tests above), so the calls
// of `write` are counted, each door on its own. A door whose override is
// taken out calls `write` once through its default method.
#[test]
fn the_integer_writes_take_the_short_path_and_never_call_write() {
    let mut hasher = SeededHasher::new_with_keys(1, 2);
    let doors: [Door; 10] = [
        ("write_u8", |h| h.write_u8(1)),
        ("write_u32", |h| h.write_u32(2)),
        ("write_u64", |h| h.write_u64(3)),
        ("write_usize", |h| h.write_usize(4)),
        ("write_i8", |h| h.write_i8(-5)),
        ("write_i32", |h| h.write_i32(-6)),
        ("write_i64", |h| h.write_i64(-7)),
        ("write_isize", |h| h.write_isize(-8)),
        ("bool", |h| true.hash(h)),
        ("char", |h| 'k'.hash(h)),
    ];
    for (door, write) in doors {
        let before = general_writes();
        write(&mut hasher);
        assert_eq!(
            general_writes(),
            before,
            "{door} called the general byte path"
        );
    }
    let before = general_writes();
    hasher.write(&[9]);
    assert_eq!(
        general_writes(),
        before + 1,
        "the count reads the general byte path"
    );
}

// The soundness check every table's hasher runs in the unit tests passes on
// this hasher, and a hash through a table's state runs it: the gate's runs on
// this thread are counted, one for the one hasher the hash builds.
#[test]
fn the_soundness_check_passes_and_a_table_runs_it() {
    assert_eq!(soundness(), None);
    let state = SeededState::with_keys(0, 0);
    let before = CHECKS.with(Cell::get);
    assert_eq!(
        state.hash_one(0xa5u8),
        BuildHasherDefault::<DefaultHasher>::default().hash_one(0xa5u8)
    );
    assert_eq!(
        CHECKS.with(Cell::get),
        before.wrapping_add(1),
        "a table's hasher ran the soundness check"
    );
}
