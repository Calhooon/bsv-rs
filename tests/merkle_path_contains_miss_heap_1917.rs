//! A miss of `MerklePath::contains` asks the heap for nothing (#1917). It
//! answered through a lookup that builds its error, the transaction id
//! written as text, and threw the error away for a `false`.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test assertions

use bsv_rs::transaction::{MerklePath, Txid};

#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

#[path = "support/heap_count.rs"]
mod heap_count;

// The one test of this binary: the profiler counts the whole process.
#[test]
fn a_miss_of_contains_allocates_nothing_1917() {
    let held = Txid::from_wire_bytes([0xaa; 32]);
    let absent = Txid::from_wire_bytes([0x07; 32]);
    let path = MerklePath::from_coinbase_txid(held, 100);
    assert!(path.contains(held));

    let (counted, answer) = heap_count::least_heap(|| (), |()| path.contains(absent));
    assert!(!answer);
    assert_eq!(
        (counted.blocks, counted.bytes),
        (0, 0),
        "a miss of contains allocated"
    );
}
