//! A heap pin for the whole-BEEF reader's retained transaction bytes
//! (bsv-rs #1607). [`Beef::from_binary`] reads each raw transaction entry
//! through its collect path; the reader holds the entry's bytes once, beside
//! each script's own cached bytes, and does not keep a second whole copy of
//! the serialization it already holds.
//!
//! Measured with `dhat::Alloc` as the global allocator, reading the live
//! (retained) heap of the parsed [`Beef`] through `support/heap_count.rs` (the
//! least of several counts), the same idiom as the other BEEF heap pins. One
//! test, so no serial guard is needed; the fixture is built by this crate's
//! own writer and is a few megabytes, well under a door's input byte cap.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use bsv_rs::script::LockingScript;
use bsv_rs::transaction::{Beef, Transaction, TransactionInput, TransactionOutput};

#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

#[path = "support/heap_count.rs"]
mod heap_count;

/// A BEEF of `k` script-heavy transactions, each one input spending a distinct
/// parent and one output whose locking script is an `OP_FALSE OP_RETURN` of
/// `script_data` payload bytes. No proof. Built by this crate's own writer, so
/// it cannot drift from the wire format.
fn script_heavy_beef(k: u32, script_data: usize) -> Vec<u8> {
    let mut beef = Beef::new();
    for i in 0..k {
        let parent = format!("{:02x}", (i % 251) + 1).repeat(32);
        let mut tx = Transaction::new();
        tx.add_input(TransactionInput::new(parent.parse().unwrap(), i))
            .unwrap();
        // OP_FALSE OP_RETURN <OP_PUSHDATA4 script_data bytes>.
        let mut script = vec![0x00, 0x6a, 0x4e];
        script.extend_from_slice(&(script_data as u32).to_le_bytes());
        script.extend(std::iter::repeat_n(0xab, script_data));
        tx.add_output(TransactionOutput::new(
            0,
            LockingScript::from_binary(&script).unwrap(),
        ))
        .unwrap();
        beef.merge_raw_tx(tx.to_binary(), None).unwrap();
    }
    beef.to_binary().unwrap()
}

/// The multiple of the input bytes the parsed BEEF is pinned below: the reader
/// holds one whole copy of each transaction (`BeefTx.raw_tx`) beside each
/// script's own cached bytes, so a script-heavy bundle retains about twice its
/// bytes. A reader that kept a second whole copy of each transaction's
/// serialization held about three times its bytes and crosses this ceiling.
const RETAINED_MULTIPLE_CEILING: f64 = 2.6;

#[test]
fn the_whole_beef_reader_keeps_one_copy_of_each_transactions_bytes_1607() {
    let bytes = script_heavy_beef(12, 1_000_000);
    let input = bytes.len();

    // Warm any one-time initializer before the measured parse.
    let _ = Beef::from_binary(&bytes).unwrap();

    let (counted, _beef) = heap_count::least_heap(
        || bytes.clone(),
        |b| Beef::from_binary(&b).expect("the BEEF parses"),
    );
    let retained = counted.live;
    let multiple = retained as f64 / input as f64;
    println!(
        "retained live heap of the parsed BEEF: {retained} bytes for {input} input bytes \
         ({multiple:.3}x)"
    );
    assert!(
        multiple < RETAINED_MULTIPLE_CEILING,
        "the parsed BEEF retained {retained} bytes ({multiple:.3}x the {input} input bytes), \
         past the {RETAINED_MULTIPLE_CEILING}x ceiling: the whole-BEEF reader keeps a second \
         whole copy of each transaction's serialization beside the one it already holds"
    );
    // The fixture stays well under a door's input byte cap.
    assert!(input < 64 * 1024 * 1024, "the fixture is under 64 MiB");

    // The footprint change moves no byte and no id: the parsed BEEF round-trips
    // to the input bytes, and every entry still holds its raw bytes whose hash
    // is its txid.
    let mut beef = Beef::from_binary(&bytes).unwrap();
    assert_eq!(beef.to_binary().unwrap(), bytes, "the BEEF round-trips");
    for entry in beef.txs() {
        let raw = entry.raw_tx().expect("the entry holds its bytes");
        assert_eq!(
            entry.txid(),
            Transaction::from_binary(raw).unwrap().txid(),
            "the held bytes hash to the entry's txid"
        );
    }
}
