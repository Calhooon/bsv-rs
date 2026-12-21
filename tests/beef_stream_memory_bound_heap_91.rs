//! The element bound is judged before the allocation it would need
//! (bsv-rs#91, the root guide's rule 5): a reader that declines a transaction
//! of 100 MB at its script's length allocates nothing of that size. The whole
//! reading, the decline included, stays under one megabyte of heap, where the
//! same bytes read with no budget hold the element.
//!
//! Measured with `dhat::Alloc` as the global allocator, as the other budget
//! heap tests are. One test, so no neighbour's heap is counted; the fixture,
//! this crate's own writer's, is built before the profiler starts.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use std::collections::HashMap;

use bsv_rs::script::{LockingScript, Script, UnlockingScript};
use bsv_rs::transaction::beef_stream::Hash32;
use bsv_rs::transaction::{
    MerklePath, StreamMemoryBound, StreamMemoryBudget, StreamVerifier, Transaction,
    TransactionInput, TransactionOutput, Verdict,
};

#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

const HEIGHT: u32 = 800_000;
const ELEMENT: usize = 100_000_000;
const LIMIT: u64 = 64 * 1024;
/// The heap a declined reading may reach: the stream's 16 KiB chunk, the
/// element's bytes ahead of the script, and room; a hundredth of the element.
const CEILING: u64 = 1_000_000;

/// The BEEF of one proven transaction whose output's script is one push of
/// `ELEMENT` bytes, and the headers that carry its root.
fn fixture() -> (Vec<u8>, HashMap<u64, Hash32>) {
    let mut script = Script::new();
    script.write_bin(&vec![0x6b; ELEMENT]);
    let mut tx = Transaction::new();
    let mut phantom = TransactionInput::new("aa".repeat(32).parse().unwrap(), 0);
    phantom.set_unlocking_script(UnlockingScript::new());
    tx.add_input(phantom).unwrap();
    tx.add_output(TransactionOutput::new(
        1_000,
        LockingScript::from_binary(&script.to_binary()).unwrap(),
    ))
    .unwrap();
    tx.merkle_path = Some(MerklePath::from_coinbase_txid(tx.txid(), HEIGHT));
    let root = tx.hash();
    (
        tx.to_beef(false).unwrap(),
        HashMap::from([(u64::from(HEIGHT), root)]),
    )
}

#[test]
fn a_declined_element_of_100_mb_allocates_nothing_of_that_size_91() {
    let (beef, headers) = fixture();
    assert!(beef.len() > ELEMENT);
    // The bytes are a valid BEEF: with no budget the reading reaches its end,
    // and holds the element while it does.
    let profiler = dhat::Profiler::builder().testing().build();
    let unbounded = StreamVerifier::new(beef.as_slice(), &headers, None)
        .run()
        .unwrap();
    let unbounded_peak = dhat::HeapStats::get().max_bytes as u64;
    drop(profiler);
    assert!(unbounded.is_valid(), "{unbounded:?}");
    assert!(
        unbounded_peak >= ELEMENT as u64,
        "the unbounded reading holds the element: {unbounded_peak}"
    );

    let profiler = dhat::Profiler::builder().testing().build();
    let verdict = StreamVerifier::new(beef.as_slice(), &headers, None)
        .with_stream_memory_budget(StreamMemoryBudget::new().with_element_bytes(Some(LIMIT)))
        .run()
        .unwrap();
    let peak = dhat::HeapStats::get().max_bytes as u64;
    drop(profiler);

    let Verdict::ReaderDeclined(decline) = &verdict else {
        panic!("expected the reader's decline: {verdict:?}");
    };
    assert_eq!(decline.bound, StreamMemoryBound::Element);
    assert_eq!(decline.limit, LIMIT);
    assert!(decline.needed > ELEMENT as u64, "the length is known whole");
    println!("declined reading: peak {peak} bytes; unbounded: {unbounded_peak} bytes");
    assert!(
        peak < CEILING,
        "a reading declined at {LIMIT} bytes held {peak} bytes of heap: the bound must be \
         judged at the script's length, before its bytes are kept (bsv-rs #91)"
    );
}
