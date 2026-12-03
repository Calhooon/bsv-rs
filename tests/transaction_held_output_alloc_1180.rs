//! The held spent output (#1180) costs the same whatever output it names: the
//! Extended Format writer and reader allocate as much for an input spending
//! output `u32::MAX` as for one spending output 0, counted by this binary's
//! own allocator (`dhat`'s, the crate forbidding `unsafe`; a source transaction built to hold the output at its index,
//! as before #1180, allocated in proportion to the index).
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used)] // Test assertions.

use bsv_rs::script::{LockingScript, UnlockingScript};
use bsv_rs::transaction::{Transaction, TransactionInput, TransactionOutput, Txid};

#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

fn transaction(vout: u32) -> Transaction {
    let txid = Txid::from_hex(&"a4".repeat(32)).unwrap();
    let lock =
        LockingScript::from_hex("76a914000000000000000000000000000000000000000088ac").unwrap();
    let mut input = TransactionInput::new(txid, vout);
    input.set_source_output(TransactionOutput::new(1_000, lock.clone()));
    input.set_unlocking_script(UnlockingScript::from_hex("00").unwrap());
    let mut tx = Transaction::new();
    tx.add_input(input).unwrap();
    tx.add_output(TransactionOutput::new(900, lock)).unwrap();
    tx
}

/// Allocations and bytes across `to_ef` then `from_ef` of the EF written.
fn counted(tx: &Transaction) -> (u64, u64) {
    let before = dhat::HeapStats::get();
    let ef = tx.to_ef().unwrap();
    let read = Transaction::from_ef(&ef).unwrap();
    let after = dhat::HeapStats::get();
    assert_eq!(read.to_ef().unwrap(), ef);
    (
        after.total_blocks - before.total_blocks,
        after.total_bytes - before.total_bytes,
    )
}

#[test]
fn the_ef_reader_and_writer_allocate_as_much_at_the_largest_output_number_as_at_zero_1180() {
    let _profiler = dhat::Profiler::builder().testing().build();
    let low = transaction(0);
    let high = transaction(u32::MAX);
    // One pass each first, so a lazily filled cache is not counted once.
    counted(&low);
    counted(&high);
    let at_zero = counted(&low);
    let at_max = counted(&high);
    assert!(at_zero.0 > 0, "the counter counts");
    assert_eq!(at_zero, at_max, "(allocations, bytes) at 0 and at u32::MAX");
}
