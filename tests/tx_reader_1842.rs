//! `TxReader`, the streaming reader for one transaction (#1842), held to this crate's
//! whole-transaction readers: `Transaction::from_binary`, and `SpendingTransaction::from_bytes`
//! where an amount is 2^53 or more.
//!
//! The transactions are every one the files under `tests/` hold (`harvest`): a string of hex or
//! base64 or a list of bytes that is one, the plain form of an extended one, and each raw entry of
//! a BEEF found anywhere in those bytes. The specification's corpora are read where `BSV_SPEC_DIR`
//! names a checkout of it at the commit `tests/sibling/PIN` holds; without one those rows are
//! skipped, said in the output. The reader's allocations are counted in `tests/memory_profiling.rs`.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // Test assertions.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use bsv_rs::primitives::{from_base64, from_hex, sha256, sha256d, Writer};
use bsv_rs::transaction::{
    BeefStream, Element, SpendingTransaction, Transaction, TxEvent, TxReadReason, TxReader, TxStep,
    Txid,
};
use serde_json::Value;

#[path = "support/tx_events.rs"]
mod tx_events;
use tx_events::{agrees_with_the_whole_parse, read, Reading};

/// The most bytes of a transaction that is cut at each of its boundaries.
const EVERY_CUT: usize = 4 * 1024;

// ------------------------------------------------------------------------------------------------
// The transactions
// ------------------------------------------------------------------------------------------------

/// The distinct transactions of the files under `tests/`, by their hash.
fn harvest() -> &'static [Vec<u8>] {
    static FOUND: OnceLock<Vec<Vec<u8>>> = OnceLock::new();
    FOUND.get_or_init(|| {
        let mut found = BTreeMap::new();
        let mut folders = vec![Path::new(env!("CARGO_MANIFEST_DIR")).join("tests")];
        while let Some(folder) = folders.pop() {
            for entry in std::fs::read_dir(folder).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    folders.push(path);
                } else {
                    harvest_file(&path, &mut found);
                }
            }
        }
        found.into_values().collect()
    })
}

type Found = BTreeMap<[u8; 32], Vec<u8>>;

fn harvest_file(path: &Path, found: &mut Found) {
    let bytes = std::fs::read(path).unwrap();
    match path.extension().and_then(|e| e.to_str()) {
        Some("json") => harvest_value(&serde_json::from_slice(&bytes).unwrap(), found),
        Some("bin") => harvest_bytes(&bytes, found),
        _ => {
            for run in bytes.split(|b| !b.is_ascii_hexdigit()) {
                harvest_text(std::str::from_utf8(run).unwrap(), found);
            }
            // A Rust constant written over several lines: the literals of each `concat!`, joined.
            for joined in String::from_utf8_lossy(&bytes).split("concat!(").skip(1) {
                let literals = joined.lines().take_while(|line| !line.starts_with(')'));
                let text: String = literals.filter_map(|line| line.split('"').nth(1)).collect();
                harvest_text(&text, found);
            }
        }
    }
}

fn harvest_value(value: &Value, found: &mut Found) {
    match value {
        Value::String(text) => harvest_text(text, found),
        Value::Array(list) => {
            let bytes: Option<Vec<u8>> = list
                .iter()
                .map(|v| v.as_u64().and_then(|n| u8::try_from(n).ok()))
                .collect();
            match bytes {
                Some(bytes) => harvest_bytes(&bytes, found),
                None => list.iter().for_each(|v| harvest_value(v, found)),
            }
        }
        Value::Object(fields) => fields.values().for_each(|v| harvest_value(v, found)),
        _ => {}
    }
}

fn harvest_text(text: &str, found: &mut Found) {
    if let Ok(bytes) = from_hex(text) {
        harvest_bytes(&bytes, found);
    } else if let Ok(bytes) = from_base64(text) {
        harvest_bytes(&bytes, found);
    }
}

fn harvest_bytes(bytes: &[u8], found: &mut Found) {
    // The shortest transaction: a version, two counts of zero, a lock time.
    if bytes.len() < 10 {
        return;
    }
    let mut keep = |tx: Vec<u8>| {
        found.entry(sha256(&tx)).or_insert(tx);
    };
    if SpendingTransaction::from_bytes(bytes).is_ok() {
        keep(bytes.to_vec());
    }
    if let Ok(tx) = Transaction::from_ef(bytes) {
        keep(tx.to_binary());
    }
    for (at, word) in bytes.windows(4).enumerate() {
        if matches!(word, [1 | 2, 0, 0xBE, 0xEF]) {
            for element in BeefStream::new(&bytes[at..]).map_while(Result::ok) {
                if let Element::Tx { body, .. } = element {
                    keep(body.raw);
                }
            }
        }
    }
}

/// A transaction of these inputs' and outputs' scripts, each amount `satoshis`.
fn transaction(unlocking: &[usize], locking: &[usize], satoshis: u64) -> Vec<u8> {
    let mut writer = Writer::new();
    writer.write_u32_le(2);
    writer.write_var_int(unlocking.len() as u64);
    for (i, len) in unlocking.iter().enumerate() {
        writer.write_bytes(&sha256(&[i as u8]));
        writer.write_u32_le(i as u32);
        writer.write_var_bytes(&vec![0x51; *len]);
        writer.write_u32_le(0xFFFF_FFFE);
    }
    writer.write_var_int(locking.len() as u64);
    for len in locking {
        writer.write_u64_le(satoshis);
        writer.write_var_bytes(&vec![0xAC; *len]);
    }
    writer.write_u32_le(800_000);
    writer.into_bytes()
}

/// The shapes no vector is counted on for: no input, no output, empty scripts, a length and a
/// count at each width's edge, an amount above 2^53.
fn shapes() -> Vec<Vec<u8>> {
    vec![
        transaction(&[], &[], 0),
        transaction(&[0], &[0], 0),
        transaction(&[], &[3], 1),
        transaction(&[2, 0], &[], 1),
        transaction(&[1], &[2, 0, 1], u64::MAX),
        transaction(&[252], &[253], 1 << 53),
        transaction(&[0; 3], &[1; 253], (1 << 53) - 1),
        transaction(&[65_535], &[65_536], 1),
    ]
}

/// `work` on every item, the items dealt over a few threads.
fn on_threads<T: Sync>(items: &[T], work: impl Fn(&T) -> usize + Sync) -> usize {
    const THREADS: usize = 4;
    std::thread::scope(|scope| {
        let workers: Vec<_> = (0..THREADS)
            .map(|n| {
                scope.spawn({
                    let work = &work;
                    move || {
                        items
                            .iter()
                            .skip(n)
                            .step_by(THREADS)
                            .map(work)
                            .sum::<usize>()
                    }
                })
            })
            .collect();
        workers.into_iter().map(|w| w.join().unwrap()).sum()
    })
}

// ------------------------------------------------------------------------------------------------
// The differential
// ------------------------------------------------------------------------------------------------

#[test]
fn every_transaction_of_the_vectors_reads_as_the_whole_parse_reads_it() {
    let found = harvest();
    let above = found
        .iter()
        .filter(|tx| Transaction::from_binary(tx).is_err())
        .count();
    println!(
        "{} transactions, {} bytes, {above} with an amount of 2^53 or more",
        found.len(),
        found.iter().map(Vec::len).sum::<usize>()
    );
    assert!(
        found.len() >= FLOOR,
        "the vectors hold {} transactions",
        found.len()
    );
    for tx in found.iter().chain(&shapes()) {
        assert!(agrees_with_the_whole_parse(tx), "{} bytes", tx.len());
    }
}

/// The transactions the vectors held when this was written; more may be added.
const FLOOR: usize = 1_000;

#[test]
fn the_cuts_between_chunks_change_no_event() {
    let mut all: Vec<Vec<u8>> = harvest().to_vec();
    all.extend(shapes());
    let cuts = on_threads(&all, |tx| {
        let whole = read([tx.as_slice()]);
        assert_eq!(whole.verdict, Ok(()));
        // A byte at a time, with an empty chunk between each two.
        let bytes = tx.chunks(1).flat_map(|byte| [byte, &[]]);
        assert_eq!(read(bytes), whole);
        if tx.len() <= EVERY_CUT {
            for at in 0..=tx.len() {
                let (front, back) = tx.split_at(at);
                assert_eq!(read([front, back]), whole, "cut at {at}");
            }
            return tx.len() + 1;
        }
        let mut state = tx.len() as u64;
        let mut cuts = 0;
        for most in [3, 40, 700, 9_000, 70_000] {
            let mut rest = tx.as_slice();
            let pieces = std::iter::from_fn(|| {
                // Knuth's MMIX generator: the same cuts in every run.
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                let len = (1 + (state >> 33) as usize % most).min(rest.len());
                let (piece, after) = rest.split_at(len);
                rest = after;
                cuts += 1;
                (!piece.is_empty()).then_some(piece)
            });
            assert_eq!(read(pieces), whole, "pieces of at most {most} bytes");
        }
        cuts
    });
    println!("{cuts} cut points over {} transactions", all.len());
}

#[test]
fn every_truncation_is_refused_where_the_bytes_end() {
    let mut all: Vec<Vec<u8>> = harvest().to_vec();
    all.extend(shapes());
    all.retain(|tx| tx.len() <= EVERY_CUT);
    let cut = on_threads(&all, |tx| {
        let mut reader = TxReader::new();
        for (at, byte) in tx.iter().enumerate() {
            let refusal = reader.finish().unwrap_err();
            assert_eq!(
                (refusal.offset, refusal.reason),
                (at as u64, TxReadReason::Truncated)
            );
            assert!(SpendingTransaction::from_bytes(&tx[..at]).is_err());
            assert!(!agrees_with_the_whole_parse(&tx[..at]));
            let mut chunk = std::slice::from_ref(byte);
            while let TxStep::Event(_) = reader.next(&mut chunk).unwrap() {}
        }
        assert_eq!(reader.finish(), Ok(()));
        tx.len()
    });
    println!("{cut} truncations of {} transactions", all.len());
}

#[test]
fn every_single_byte_change_is_judged_as_the_whole_parse_judges_it() {
    let mut set: Vec<Vec<u8>> = harvest()
        .iter()
        .filter(|tx| tx.len() <= 110)
        .take(24)
        .cloned()
        .collect();
    set.extend(shapes().into_iter().filter(|tx| tx.len() <= 700));
    let changes: Vec<(usize, usize)> = set
        .iter()
        .enumerate()
        .flat_map(|(n, tx)| (0..tx.len()).map(move |at| (n, at)))
        .collect();
    let accepted = on_threads(&changes, |&(n, at)| {
        let mut tx = set[n].clone();
        (1..=255u8)
            .filter(|by| {
                tx[at] ^= by;
                let accepted = agrees_with_the_whole_parse(&tx);
                tx[at] ^= by;
                accepted
            })
            .count()
    });
    println!(
        "{} single-byte changes of {} transactions, {accepted} still a transaction",
        changes.len() * 255,
        set.len()
    );
    assert!(accepted > 0 && accepted < changes.len() * 255);
}

// ------------------------------------------------------------------------------------------------
// The refusals and the end
// ------------------------------------------------------------------------------------------------

/// The refusal of `bytes`, the same however they are cut.
fn refusal(bytes: &[u8]) -> (u64, TxReadReason) {
    let whole = read([bytes]);
    assert_eq!(read(bytes.chunks(1)), whole);
    let refusal = whole.verdict.unwrap_err();
    (refusal.offset, refusal.reason)
}

#[test]
fn a_length_is_refused_as_the_node_refuses_it_at_its_first_byte() {
    // SV Node v1.2.3 `src/serialize.h:315-340`: each width's least value, one below it, and one
    // above 32 bits; at each of the four places a transaction has a length.
    let wide: [&[u8]; 3] = [
        &[0xFD, 0xFC, 0],
        &[0xFE, 0xFF, 0xFF, 0, 0],
        &[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0],
    ];
    let large: &[u8] = &[0xFF, 0, 0, 0, 0, 1, 0, 0, 0];
    let least: [&[u8]; 3] = [
        &[0xFD, 0xFD, 0],
        &[0xFE, 0, 0, 1, 0],
        &[0xFE, 0xFF, 0xFF, 0xFF, 0xFF],
    ];
    let one = transaction(&[0], &[0], 1);
    // The input count, its script's length, the output count, its script's length.
    for at in [4, 41, 46, 55] {
        assert!(one[at] <= 1, "a length stands at {at}");
        let with = |length: &[u8]| [&one[..at], length, &one[at + 1..]].concat();
        for length in wide {
            let bytes = with(length);
            assert_eq!(
                refusal(&bytes),
                (at as u64, TxReadReason::NonCanonicalLength)
            );
            assert!(!agrees_with_the_whole_parse(&bytes));
        }
        assert_eq!(
            refusal(&with(large)),
            (at as u64, TxReadReason::LengthTooLarge)
        );
        assert!(!agrees_with_the_whole_parse(&with(large)));
        // The least value of a width, and the greatest length, are read; the bytes then run out.
        for length in least {
            let bytes = with(length);
            let end = bytes.len() as u64;
            assert_eq!(refusal(&bytes), (end, TxReadReason::Truncated));
        }
    }
}

#[test]
fn a_refusal_says_where_and_why() {
    let words = |bytes: &[u8]| read([bytes]).verdict.unwrap_err().to_string();
    assert_eq!(
        words(&[1, 0, 0]),
        "invalid transaction at byte 3: the bytes end inside the transaction"
    );
    assert_eq!(
        words(&[1, 0, 0, 0, 0xFD, 1, 0]),
        "invalid transaction at byte 4: a length is written wider than it needs"
    );
    assert_eq!(
        words(&[1, 0, 0, 0, 0xFF, 0, 0, 0, 0, 1, 0, 0, 0]),
        "invalid transaction at byte 4: a length is above 32 bits"
    );
}

#[test]
fn transactions_are_read_one_after_another_from_one_stream() {
    let all = shapes();
    let stream = all.concat();
    for size in [1, 7, 4_096, stream.len()] {
        let mut chunks = stream.chunks(size);
        let mut chunk: &[u8] = &[];
        for tx in &all {
            let mut reader = TxReader::new();
            let end = loop {
                match reader.next(&mut chunk).unwrap() {
                    TxStep::Event(TxEvent::End { txid, len }) => break (txid, len),
                    TxStep::Event(_) => {}
                    TxStep::NeedMore => chunk = chunks.next().expect("the stream goes on"),
                    other => panic!("{other:?} before the end"),
                }
            };
            assert_eq!(end, (Txid::from_wire_bytes(sha256d(tx)), tx.len() as u64));
            // The reader is done and takes no byte of what follows.
            let left = chunk.len();
            assert_eq!(reader.next(&mut chunk), Ok(TxStep::Done));
            assert_eq!((chunk.len(), reader.finish()), (left, Ok(())));
        }
        assert!(chunk.is_empty() && chunks.next().is_none());
    }
}

#[test]
fn the_end_needs_no_byte_and_the_lock_time_needs_four() {
    let tx = transaction(&[1], &[1], 1);
    let (front, last) = tx.split_at(tx.len() - 1);
    let mut reader = TxReader::new();
    let mut chunk = front;
    while let TxStep::Event(_) = reader.next(&mut chunk).unwrap() {}
    assert_eq!(reader.finish().unwrap_err().offset, front.len() as u64);
    chunk = last;
    assert_eq!(
        reader.next(&mut chunk),
        Ok(TxStep::Event(TxEvent::LockTime(800_000)))
    );
    // Whole before the end is taken, and the end comes with no byte in hand.
    assert_eq!(reader.finish(), Ok(()));
    let end = TxEvent::End {
        txid: Txid::from_wire_bytes(sha256d(&tx)),
        len: tx.len() as u64,
    };
    assert_eq!(reader.next(&mut chunk), Ok(TxStep::Event(end)));
    assert_eq!(reader.next(&mut chunk), Ok(TxStep::Done));
}

#[test]
fn debug_prints_no_byte_of_a_script() {
    let event = TxEvent::Script(&[0xAB, 0xCD]);
    assert_eq!(format!("{event:?}"), "Script(2 bytes)");
    let mut reader = TxReader::new();
    let mut chunk: &[u8] = &[0xAB; 3];
    assert_eq!(reader.next(&mut chunk), Ok(TxStep::NeedMore));
    assert_eq!(
        format!("{reader:?}"),
        "TxReader { next: Field(Version), pos: 3, refused: None, .. }"
    );
}

// ------------------------------------------------------------------------------------------------
// The specification's corpora
// ------------------------------------------------------------------------------------------------

/// The rows of `file` in the specification's checkout, when `BSV_SPEC_DIR` names one: a checkout
/// at another commit than `tests/sibling/PIN`'s is refused.
fn specification_rows(file: &str) -> Option<Vec<Value>> {
    let Some(root) = std::env::var_os("BSV_SPEC_DIR").map(PathBuf::from) else {
        eprintln!(
            "SKIP: {file} is not read: BSV_SPEC_DIR names no checkout of the specification at \
             the commit of tests/sibling/PIN"
        );
        return None;
    };
    let pin = include_str!("sibling/PIN").trim();
    let head = std::process::Command::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(&root)
        .output()
        .unwrap();
    assert_eq!(
        String::from_utf8(head.stdout).unwrap().trim(),
        pin,
        "BSV_SPEC_DIR's commit"
    );
    let text = std::fs::read_to_string(root.join("corpus").join(file)).unwrap();
    Some(
        text.lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect(),
    )
}

/// Reads `hex` whole and in chunks, holds it to the whole parse, and answers its txid's text.
fn txid_of(hex: &Value) -> String {
    let bytes = from_hex(hex.as_str().unwrap()).unwrap();
    assert!(agrees_with_the_whole_parse(&bytes));
    let Reading { parts, .. } = read(bytes.chunks(1_000));
    assert_eq!(parts.bytes(), bytes);
    parts.end.unwrap().0.to_string()
}

#[test]
fn the_specifications_transactions_read_to_their_txids() {
    if let Some(rows) = specification_rows("tx/tx.jsonl") {
        assert_eq!(rows.len(), 40);
        for row in &rows {
            let mut id = sha256d(&from_hex(row["tx"].as_str().unwrap()).unwrap());
            id.reverse();
            assert_eq!(
                txid_of(&row["tx"]),
                bsv_rs::primitives::to_hex(&id),
                "{}",
                row["id"]
            );
        }
        println!("tx/tx.jsonl: {} rows", rows.len());
    }
    if let Some(rows) = specification_rows("wire/ef.jsonl") {
        let plain: Vec<_> = rows.iter().filter(|r| r.get("tx_hex").is_some()).collect();
        assert_eq!(plain.len(), 19);
        for row in &plain {
            assert_eq!(txid_of(&row["tx_hex"]), row["subject"], "{}", row["id"]);
        }
        println!("wire/ef.jsonl: {} plain transactions", plain.len());
    }
}
