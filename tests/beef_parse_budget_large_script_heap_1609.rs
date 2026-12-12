//! The upper edge of the opt-in parse-side budget's bound on a single large-script
//! transaction (bsv-rs #1609): an admitted parse's real peak heap stays within
//! about twice the smallest budget that admits it. This is the shape whose peak is
//! almost all one script's bytes, held twice over (the entry's own raw bytes and
//! the script's cached bytes), so a charge that counts the serialized span too few
//! times admits a read whose peak runs past twice the budget. It is the companion
//! to the lower-edge pin (`beef_parse_budget_lower_edge_1609.rs`): together they
//! hold the serialized-byte charge to the two copies a read keeps -- one more
//! refuses a read that fits, one fewer admits a read past the bound.
//!
//! Measured with `dhat::Alloc` as the global allocator, the same relative idiom as
//! the other budget heap tests. One test; `dhat`'s one profiler per process, so
//! this shape sits in its own file. The fixture is built by this crate's own
//! transaction writer and `Beef::to_binary`.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use bsv_rs::script::LockingScript;
use bsv_rs::transaction::{
    Beef, BeefParseBudget, Transaction, TransactionInput, TransactionOutput,
};
use bsv_rs::Error;

#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

/// A BEEF of one transaction with a single very large locking script, built by
/// this crate's own writer. Its heap is almost all the script's bytes, kept twice
/// over (the entry's raw bytes and the script's own cached bytes), so the retained
/// serialized bytes are the charge term that decides whether its peak fits in
/// twice the budget. Small enough on the wire to stay well under a door's cap.
fn one_large_script_beef(script_bytes: usize) -> Vec<u8> {
    let mut tx = Transaction::new();
    tx.add_input(TransactionInput::new("11".repeat(32).parse().unwrap(), 0))
        .unwrap();
    let script = LockingScript::from_hex(&"51".repeat(script_bytes)).unwrap();
    tx.add_output(TransactionOutput::new(1, script)).unwrap();
    let mut beef = Beef::new();
    beef.merge_raw_tx(tx.to_binary(), None).unwrap();
    beef.to_binary().unwrap()
}

/// Whether the parse-side budget admits `bytes` at `budget`.
fn admits(bytes: &[u8], budget: u64) -> bool {
    let b = BeefParseBudget::per_parse_bytes(Some(budget));
    !matches!(
        Beef::from_binary_with_parse_budget(bytes, &b),
        Err(Error::BeefResourceLimit(_))
    )
}

/// The smallest budget that admits `bytes`, by binary search over the public door:
/// the charge the budget's model computes for this parse. Run before the profiler.
fn min_admitting_budget(bytes: &[u8]) -> u64 {
    let mut lo = 0u64;
    let mut hi = 1u64 << 36;
    while !admits(bytes, hi) {
        hi <<= 1;
    }
    while lo + 1 < hi {
        let mid = lo + (hi - lo) / 2;
        if admits(bytes, mid) {
            hi = mid;
        } else {
            lo = mid;
        }
    }
    hi
}

/// The documented bound: an admitted parse's real peak heap is at most about twice
/// the smallest budget that admits it.
const DOCUMENTED_MULTIPLE: u64 = 2;

/// An admitted large-single-script parse's real peak heap stays within about twice
/// the smallest budget that admits it (bsv-rs #1609). RED if the charge counts a
/// transaction's serialized bytes too few times (the script is kept twice over, so
/// a single copy's charge leaves the peak past twice the smallest admitting
/// budget); GREEN once the charge counts the two copies a read keeps.
#[test]
fn an_admitted_large_script_parse_stays_within_the_documented_bound_1609() {
    let bytes = one_large_script_beef(4_000_000); // built before the profiler
    assert!(
        bytes.len() < 64 * 1024 * 1024,
        "the fixture stays far below a door's input byte cap"
    );
    assert!(
        Beef::from_binary(&bytes).is_ok(),
        "the transaction is a valid BEEF"
    );

    let budget = min_admitting_budget(&bytes);
    let warm = BeefParseBudget::per_parse_bytes(Some(budget));
    assert!(Beef::from_binary_with_parse_budget(&bytes, &warm).is_ok());

    let budget_obj = BeefParseBudget::per_parse_bytes(Some(budget));
    let profiler = dhat::Profiler::builder().testing().build();
    let parsed = Beef::from_binary_with_parse_budget(&bytes, &budget_obj);
    let peak = dhat::HeapStats::get().max_bytes as u64;
    let admitted = parsed.is_ok();
    drop(parsed);
    drop(profiler);

    assert!(
        admitted,
        "the parse is admitted at its smallest admitting budget"
    );
    println!(
        "large-script admitted parse: peak {peak} bytes, budget {budget}, \
         ratio {:.2}x (bound {DOCUMENTED_MULTIPLE}x)",
        peak as f64 / budget as f64
    );
    assert!(
        peak <= DOCUMENTED_MULTIPLE.saturating_mul(budget),
        "an admitted parse held {peak} bytes, past {DOCUMENTED_MULTIPLE} times its \
         {budget}-byte smallest admitting budget: the budget must count each \
         transaction's serialized bytes at the two copies a read keeps (its own raw \
         bytes and the script's cached bytes), not one (bsv-rs #1609)"
    );
}
