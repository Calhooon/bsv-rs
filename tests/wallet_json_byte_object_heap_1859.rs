//! A byte member's object form allocates from the entries present, never from a
//! key's number (#1859): an object whose one key is a large index is refused for
//! the bytes a small wrong index costs, and a value that is no byte is passed
//! over with nothing held; and an object read costs by its entries, a byte an
//! entry with its keys in order and the index-keyed map's entry out of it.
//! Counted by this binary's own allocator (`dhat`'s).
#![cfg(feature = "wallet")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // Test assertions.

use bsv_rs::wallet::SignableTransaction;

#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

#[path = "support/heap_count.rs"]
mod heap_count;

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

/// The most bytes held at once while `member` is read as a transaction.
fn peak(member: &str) -> u64 {
    let body = format!(r#"{{"tx":{member},"reference":""}}"#);
    let profiler = dhat::Profiler::builder().testing().build();
    let read = serde_json::from_str::<SignableTransaction>(&body).map(|read| read.tx);
    let peak = dhat::HeapStats::get().max_bytes as u64;
    drop(profiler);
    assert!(read.is_ok(), "the object is read");
    peak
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

/// An object's keys in order and in reverse: the same bytes. In order each
/// entry is its key's text and a byte pushed; the first key out of order moves
/// the reading to the map keyed by index, which holds a hash, the index and
/// the value an entry beside its table and is copied as it doubles, until the
/// last entry says which indices are there and the bytes are gathered into a
/// vector sized once from the entries (its capacity its length). The map
/// doubles at 1,793, 3,585 and so on to 229,377 entries between 1,000 and
/// 250,000, and an object costs the most just past a doubling. Measured at
/// each of the eight, values of one digit (the least text an entry has):
///
/// - the bytes asked of the allocator in all are the most an entry at 229,377
///   entries: 32,951,821 reversed (143.66 an entry) and 1,789,432 in order
///   (7.80 an entry); at 1,793 they are 253,571 (141.42) and 10,150 (5.66);
/// - the peak is 69.6 bytes an entry at every one of the eight, and the most
///   against the text at 1,793 entries: 124,681 bytes for an object of 15,028
///   bytes of text, 8.30 times it (6.62 times at 229,377: 15,958,025 bytes for
///   2,412,038 of text).
///
/// Pinned as ceilings, 150 bytes an entry reversed, 9 in order and a peak of
/// 9 times the text reversed, at 1,793 entries, the worst against the text,
/// and at 28,673 (4,093,076 bytes reversed, 142.75 an entry; 197,783 in order,
/// 6.90; a peak of 1,994,761 for 275,621 of text, 7.24 times): 229,377 was
/// measured once, since eight counts of it take two minutes under this
/// binary's allocator, and its 143.66 an entry is under the same ceiling. None
/// grows with a key's number, and a reading that costs twice an entry fails
/// here.
#[test]
fn an_object_out_of_order_costs_by_its_entries_alone_1859() {
    let _serial = PROFILER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let byte = |index: usize| u8::try_from(index % 10).unwrap();
    let object = |keys: &mut dyn Iterator<Item = usize>| {
        let entries: Vec<String> = keys.map(|i| format!(r#""{i}":{}"#, byte(i))).collect();
        format!("{{{}}}", entries.join(","))
    };
    // The first doubling of the map past 1,000 entries, and the fifth.
    for entries in [1_793_usize, 28_673] {
        let expected: Vec<u8> = (0..entries).map(byte).collect();
        let (in_order, bytes) = read(&object(&mut (0..entries)));
        assert_eq!(bytes, expected, "in order");
        let text = object(&mut (0..entries).rev());
        let (reversed, bytes) = read(&text);
        assert_eq!(bytes, expected, "reversed");
        assert_eq!(bytes.capacity(), entries, "gathered at its size");
        let peak = peak(&text);
        println!(
            "{entries} entries, {} bytes of text: {in_order} bytes in order, {reversed} bytes \
             reversed, peak {peak} bytes",
            text.len()
        );
        let count = entries as u64;
        assert!(in_order <= 9 * count, "in order: {in_order} bytes");
        assert!(reversed <= 150 * count, "reversed: {reversed} bytes");
        assert!(
            peak <= 9 * text.len() as u64,
            "reversed: a peak of {peak} bytes for {} of text",
            text.len()
        );
    }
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
        assert!(large < 1024, "{key}: {large} bytes");
    }
}

#[test]
fn a_value_that_is_no_byte_is_held_nowhere_1859() {
    let _serial = PROFILER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let small = refused(r#"{"0":[[]]}"#);
    let large = refused(&format!(r#"{{"0":[{}[]]}}"#, "[],".repeat(20_000)));
    println!("20,001 lists in a value: {large} bytes, one: {small} bytes");
    assert_eq!(large, small);
}
