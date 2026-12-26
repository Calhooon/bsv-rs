//! A byte member's object form allocates from the entries present, never from a
//! key's number (#1859): an object whose one key is a large index is refused for
//! the bytes a small wrong index costs, and a value that is a long list is passed
//! over for what a short one costs; and an object read, its values one digit, costs
//! by its entries, a byte an entry with its keys in order and a note of the index
//! and the byte, under half the entry's own text, out of it (#1861).
//! Counted by this binary's own allocator (`dhat`'s).
#![cfg(feature = "wallet")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // Test assertions.

use bsv_rs::wallet::SignableTransaction;

#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

#[path = "support/heap_count.rs"]
mod heap_count;
#[path = "support/heap_peak.rs"]
mod heap_peak;

/// One profiler a process: the tests of this file run one at a time.
static PROFILER: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// The bytes asked of the allocator to refuse `member` as a transaction.
fn refused(member: &str) -> u64 {
    let body = format!(r#"{{"tx":{member},"reference":""}}"#);
    let (counted, read) = heap_count::least_heap(
        || (),
        |()| serde_json::from_str::<SignableTransaction>(&body).map(|read| read.tx),
    );
    assert!(read.is_err(), "{member:.60} is read");
    counted.bytes
}

/// The most bytes held at once while `member` is read as a transaction, counted
/// again while it is above `enough` ([`heap_peak::least_within`]), and whether it
/// was read.
fn peak(member: &str, enough: u64) -> (u64, bool) {
    let body = format!(r#"{{"tx":{member},"reference":""}}"#);
    let mut was_read = false;
    let peak = heap_peak::least_within(enough, || {
        let profiler = dhat::Profiler::builder().testing().build();
        let read = serde_json::from_str::<SignableTransaction>(&body).map(|read| read.tx);
        let peak = dhat::HeapStats::get().max_bytes as u64;
        drop(profiler);
        was_read = read.is_ok();
        peak
    });
    (peak, was_read)
}

/// The bytes asked of the allocator to read `member` as a transaction, and the
/// bytes read.
fn read(member: &str) -> (u64, Vec<u8>) {
    let body = format!(r#"{{"tx":{member},"reference":""}}"#);
    let (counted, read) = heap_count::least_heap(
        || (),
        |()| serde_json::from_str::<SignableTransaction>(&body).map(|read| read.tx),
    );
    (counted.bytes, read.expect("the object is read"))
}

/// `0..entries` in an order that is the same on every run and no order at all.
fn shuffled(entries: usize) -> Vec<usize> {
    let mut keys: Vec<usize> = (0..entries).collect();
    let mut draw = 0x1859_9e37_79b9_7f4a_u64;
    for last in (1..entries).rev() {
        draw ^= draw << 13;
        draw ^= draw >> 7;
        draw ^= draw << 17;
        keys.swap(last, (draw % (last as u64 + 1)) as usize);
    }
    keys
}

/// The object whose keys are `keys` in that order, each value one digit (the
/// least text an entry has).
fn object(keys: impl Iterator<Item = usize>) -> String {
    let entries: Vec<String> = keys.map(|i| format!(r#""{i}":{}"#, i % 10)).collect();
    format!("{{{}}}", entries.join(","))
}

/// An object's keys in order and in reverse: the same bytes. In order each
/// entry is a byte pushed; from the first key out of order
/// each entry is noted, its index and its byte, in blocks that grow by a
/// sixteenth of the notes, and placed by its index once the last is read, in a
/// vector sized from the entries (its capacity its length). Measured at 1,793
/// and 28,673 entries, values of one digit (the least text an entry has), the
/// two sizes the map keyed by index that first held such an object was pinned
/// at:
///
/// - the bytes asked of the allocator in all: 114,643 reversed (63.94 an entry)
///   and 4,088 in order (2.28) at 1,793; 499,501 reversed (17.42) and 65,528
///   in order (2.29) at 28,673. A block grown counts whole each time, so the
///   first block, 8,192 bytes of notes, is most of it at the smaller size;
/// - the peak: 5,821 bytes at 1,793 entries (3.25 an entry, 0.39 times the
///   15,028 bytes of text) and 114,889 at 28,673 (4.01 an entry, 0.42 times
///   the 275,621 of text), where the map held 69.6 bytes an entry (124,681 and
///   1,994,761 bytes, 8.30 and 7.24 times the text).
///
/// Pinned as ceilings: 3 bytes an entry asked in order; reversed, 70 an entry
/// at 1,793 and 20 at 28,673, and a peak of 6 bytes an entry. None grows with
/// a key's number, and a reading that costs twice an entry fails here.
#[test]
fn an_object_out_of_order_costs_by_its_entries_alone_1859() {
    let _serial = PROFILER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let byte = |index: usize| u8::try_from(index % 10).unwrap();
    for (entries, asked) in [(1_793_usize, 70), (28_673, 20)] {
        let expected: Vec<u8> = (0..entries).map(byte).collect();
        let (in_order, bytes) = read(&object(0..entries));
        assert_eq!(bytes, expected, "in order");
        let text = object((0..entries).rev());
        let (reversed, bytes) = read(&text);
        assert_eq!(bytes, expected, "reversed");
        assert_eq!(bytes.capacity(), entries, "gathered at its size");
        let (peak, _) = peak(&text, 6 * entries as u64);
        println!(
            "{entries} entries, {} bytes of text: {in_order} bytes in order, {reversed} bytes \
             reversed, peak {peak} bytes",
            text.len()
        );
        let count = entries as u64;
        assert!(in_order <= 3 * count, "in order: {in_order} bytes");
        assert!(reversed <= asked * count, "reversed: {reversed} bytes");
        assert!(
            peak <= 6 * count,
            "reversed: a peak of {peak} bytes for {entries} entries"
        );
    }
}

/// The peak of an object out of order against its own text, at every size
/// from 2 entries to 600 and then a quarter more each time to 158,462, 624
/// sizes: its keys last to first and shuffled, and to 10,000 entries one key
/// repeated alone and half the entries last to first with the first key again:
/// no more than its text and half again at every one, and under its text from 20
/// bytes of text on. Measured, the most is 1.23 times, for `{"0":0,"0":0}` (16
/// bytes for 13 of text: the first note's eight, and the first byte's eight
/// before it), and 0.44 times past 100 bytes of text. With the notes in blocks of
/// 16 bytes and a list of them, as this change first held one, it was 2.53
/// times at 9 entries last to first; in the map keyed by index 8.30 at 1,793.
#[test]
fn an_object_out_of_order_is_held_in_less_than_its_text_at_every_size_1859() {
    let _serial = PROFILER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut sizes: Vec<usize> = (2..=600).collect();
    while let Some(&last) = sizes.last().filter(|&&last| last < 150_000) {
        sizes.push(last + last / 4);
    }
    // The most against the text, of every text and of those past 100 bytes.
    let mut worst = [(0.0_f64, 0, ""); 2];
    for &entries in &sizes {
        let half = entries / 2;
        let orders = if entries > 10_000 { 2 } else { 4 };
        for (order, text) in [
            ("reversed", object((0..entries).rev())),
            ("shuffled", object(shuffled(entries).into_iter())),
            ("one key", object(std::iter::repeat_n(0, entries))),
            (
                "half repeated",
                object((0..half).rev().chain((half..entries).map(|_| half - 1))),
            ),
        ]
        .into_iter()
        .take(orders)
        {
            let length = text.len() as u64;
            let ceiling = if length < 20 { length * 3 / 2 } else { length };
            let (peak, read) = peak(&text, ceiling);
            assert!(read, "{entries} entries {order}");
            assert!(
                peak <= ceiling,
                "{entries} entries {order}: a peak of {peak} bytes for {length} of text"
            );
            let against_text = peak as f64 / length as f64;
            for (most, from) in worst.iter_mut().zip([0, 100]) {
                if length > from && against_text > most.0 {
                    *most = (against_text, entries, order);
                }
            }
        }
    }
    println!("the most against the text, of all and past 100 bytes: {worst:.3?}");
}

/// A small object whose repeated keys leave a gap is refused for what the least
/// refusal costs, the refusal's own words: its notes stand in one block, never
/// in a block and a list of blocks (which was 130 bytes against 118, and this
/// test fails on it).
#[test]
fn a_small_object_of_repeated_keys_is_refused_for_what_one_entry_costs_1861() {
    let _serial = PROFILER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let (one, read_one) = peak(r#"{"1":1}"#, 0);
    let (small, read_small) = peak(r#"{"8192":0,"8192":0,"64":0,"64":0,"64":0}"#, one);
    println!("five entries: {small} bytes, one: {one}");
    assert!(!read_one && !read_small);
    assert_eq!(small, one);
}

#[test]
fn a_lone_large_index_is_refused_for_what_a_small_one_costs_1859() {
    let _serial = PROFILER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let small = refused(r#"{"1":1}"#);
    // Past the byte bound, at its last index, and past a u64.
    for key in ["4294967295", "268435455", "18446744073709551616"] {
        let large = refused(&format!(r#"{{"{key}":1}}"#));
        println!("{key}: {large} bytes, the key 1: {small} bytes");
        assert!(large <= small + 64, "{key}: {large} bytes against {small}");
        // Measured at 248, 216 and 248 bytes, in the order of the keys.
        assert!(large <= 512, "{key}: {large} bytes");
    }
}

/// A list of 20,001 lists in a value's place costs what a list of one does. What
/// a value nested deep costs, a byte a level, is held in
/// `tests/auth_message_byte_object_heap_1861.rs`.
#[test]
fn a_long_list_in_a_values_place_costs_what_a_short_one_does_1859() {
    let _serial = PROFILER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let small = refused(r#"{"0":[[]]}"#);
    let large = refused(&format!(r#"{{"0":[{}[]]}}"#, "[],".repeat(20_000)));
    println!("20,001 lists in a value: {large} bytes, one: {small} bytes");
    assert_eq!(large, small);
}
