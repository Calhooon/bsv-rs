//! A heap pin for the opt-in parse-side budget (bsv-rs #1244): a parse a budget
//! refuses holds only the count-only pre-scan's heap, far below the budget,
//! because the pre-scan refuses before the reader builds anything. Measured
//! with `dhat::Alloc` as the global allocator, the same relative-measurement
//! idiom as `beef_link_heap_budget_749c.rs`. One test; `dhat`'s one profiler
//! per process.
//!
//! The fixture is built by this crate's own writer.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use bsv_rs::script::LockingScript;
use bsv_rs::transaction::{
    Beef, BeefParseBudget, Transaction, TransactionInput, TransactionOutput,
};
use bsv_rs::Error;

#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

/// A one-transaction BEEF of `n` empty-script outputs. Built by this crate's own
/// writer; the per-element struct overhead grows with `n` while the bytes stay
/// small.
fn many_output_beef(n: u32) -> Vec<u8> {
    let mut tx = Transaction::new();
    tx.add_input(TransactionInput::new("11".repeat(32).parse().unwrap(), 0))
        .unwrap();
    for _ in 0..n {
        tx.add_output(TransactionOutput::new(1, LockingScript::new()))
            .unwrap();
    }
    let mut beef = Beef::new();
    beef.merge_raw_tx(tx.to_binary(), None).unwrap();
    beef.to_binary().unwrap()
}

// A parse the cap refuses holds only the pre-scan's own heap: the reader never
// builds the elements. Well below the cap itself.
const PRE_SCAN_HEAP_CEILING: usize = 256 * 1024;

#[test]
fn a_refused_parse_peaks_below_its_cap_before_the_allocation_1244() {
    let n = 60_000u32;
    let bytes = many_output_beef(n); // built before the profiler
                                     // The pre-scan charges size_of::<TransactionOutput>() per output
                                     // (parse_budget::tx_entry_heap), a struct that is smaller on a 32-bit
                                     // target, so a cap fixed to the 64-bit size would not be crossed there.
                                     // Derive the cap from the same per-output size the code charges: half the
                                     // outputs' overhead, which the n-output parse exceeds on any pointer width.
    let per_output = core::mem::size_of::<TransactionOutput>() as u64;
    let cap = per_output * u64::from(n) / 2;
    let budget = BeefParseBudget::per_parse_bytes(Some(cap));

    // Warm one-time initializers before the profiler so the measured peak is
    // the refused parse's own heap, not a first-call cost.
    let _ = Beef::from_binary_with_parse_budget(&bytes, &budget);

    let profiler = dhat::Profiler::builder().testing().build();
    let refused = Beef::from_binary_with_parse_budget(&bytes, &budget);
    let peak = dhat::HeapStats::get().max_bytes;
    drop(profiler);

    assert!(
        matches!(refused, Err(Error::BeefResourceLimit(_))),
        "the parse is refused in its own resource class"
    );
    println!("peak heap of the refused parse: {peak} bytes (cap {cap})");
    assert!(
        peak < PRE_SCAN_HEAP_CEILING,
        "a refused parse held {peak} bytes, past the {PRE_SCAN_HEAP_CEILING}-byte pre-scan \
         ceiling: the count-only pre-scan refuses before the reader builds the elements"
    );
    assert!(
        peak < cap as usize,
        "a refused parse holds far less than the cap it crosses"
    );
}
