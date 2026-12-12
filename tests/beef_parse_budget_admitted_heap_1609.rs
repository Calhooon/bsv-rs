//! A heap pin for the opt-in parse-side budget's bound (bsv-rs #1609): an
//! admitted parse's real peak heap stays within about twice the smallest budget
//! that admits it, the bound the module documents. Measured with `dhat::Alloc`
//! as the global allocator, the same relative-measurement idiom as
//! `beef_parse_budget_heap_1244.rs` and `beef_link_heap_budget_749c.rs`. One
//! test; `dhat`'s one profiler per process.
//!
//! The defect this pins: before #1609 the budget charged a BUMP its leaves alone
//! and left out the long-lived rows the structure-check index keeps for the
//! whole parse (one per BUMP, one per level-0 hash a BUMP proves), so a bundle of
//! many distinct BUMPs was admitted at a budget several times below its real
//! peak heap. On the pre-fix charge model the smallest admitting budget is a
//! small fraction of the real peak, so this assertion fails; once the budget
//! counts the index rows, the real peak falls within about twice it.
//!
//! The fixture is built by this crate's own BUMP writer and `Beef::to_binary`.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use bsv_rs::transaction::{Beef, BeefParseBudget, MerklePath, Txid};
use bsv_rs::Error;

#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

/// A BEEF of `n` distinct single-leaf coinbase BUMPs and no transactions, built
/// by this crate's own writer: its heap is dominated by what the structure-check
/// index keeps for the whole parse (growing with the total of BUMPs and level-0
/// hashes), the long-lived term #1609 adds to the charge. Each BUMP is at a
/// distinct height so none is folded away. Small on the wire (well under the
/// 64 MiB a door reads), so the input stays far below any input cap.
fn many_bump_beef(n: u32) -> Vec<u8> {
    let mut beef = Beef::new();
    for h in 1..=n {
        let mut txb = [0u8; 32];
        txb[..4].copy_from_slice(&h.to_le_bytes());
        beef.merge_bump(MerklePath::from_coinbase_txid(
            Txid::from_wire_bytes(txb),
            h,
        ));
    }
    beef.to_binary().unwrap()
}

/// Whether the parse-side budget admits `bytes` at `budget`: admitted unless the
/// budget declined it (a resource limit), a plain parse error counting as
/// admitted (the budget did not refuse it).
fn admits(bytes: &[u8], budget: u64) -> bool {
    let b = BeefParseBudget::per_parse_bytes(Some(budget));
    !matches!(
        Beef::from_binary_with_parse_budget(bytes, &b),
        Err(Error::BeefResourceLimit(_))
    )
}

/// The smallest budget that admits `bytes`, by binary search over the public
/// door: the charge the budget's model computes for this parse. Run before the
/// profiler, so its own parses are not measured.
fn min_admitting_budget(bytes: &[u8]) -> u64 {
    let mut lo = 0u64;
    let mut hi = 1u64 << 34;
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

/// The documented bound: an admitted parse's real peak heap is at most about
/// twice the smallest budget that admits it.
const DOCUMENTED_MULTIPLE: u64 = 2;

/// An admitted many-BUMP parse's real peak heap stays within about twice the
/// smallest budget that admits it (bsv-rs #1609). RED before the charge model
/// counted the structure-check index's long-lived rows (the smallest admitting
/// budget was a small fraction of the real peak, so the peak was several times
/// it); GREEN once the charge counts them.
#[test]
fn an_admitted_many_bump_parse_stays_within_the_documented_bound_1609() {
    let n = 2_000u32;
    let bytes = many_bump_beef(n); // built before the profiler
    assert!(
        bytes.len() < 64 * 1024 * 1024,
        "the fixture stays far below a door's input byte cap"
    );
    assert!(
        Beef::from_binary(&bytes).is_ok(),
        "the bundle is a valid BEEF"
    );

    // The smallest budget that admits this parse (the model's charge), found
    // before the profiler so its parses are not measured.
    let budget = min_admitting_budget(&bytes);

    // Warm one-time initializers before the profiler so the measured peak is the
    // parse's own heap, not a first-call cost.
    let warm = BeefParseBudget::per_parse_bytes(Some(budget));
    assert!(
        Beef::from_binary_with_parse_budget(&bytes, &warm).is_ok(),
        "the parse is admitted at its smallest admitting budget"
    );

    let budget_obj = BeefParseBudget::per_parse_bytes(Some(budget));
    let profiler = dhat::Profiler::builder().testing().build();
    let parsed = Beef::from_binary_with_parse_budget(&bytes, &budget_obj);
    let peak = dhat::HeapStats::get().max_bytes as u64;
    // Hold the result past the peak read so its retained heap is in the measure.
    let admitted = parsed.is_ok();
    drop(parsed);
    drop(profiler);

    assert!(
        admitted,
        "the parse is admitted at its smallest admitting budget"
    );
    println!(
        "many-BUMP admitted parse: peak {peak} bytes, budget {budget}, \
         ratio {:.2}x (bound {DOCUMENTED_MULTIPLE}x)",
        peak as f64 / budget as f64
    );
    assert!(
        peak <= DOCUMENTED_MULTIPLE.saturating_mul(budget),
        "an admitted parse held {peak} bytes, past {DOCUMENTED_MULTIPLE} times its \
         {budget}-byte smallest admitting budget: the budget must count the long-lived \
         structure-check index rows the parse retains, not a BUMP's leaves alone (bsv-rs #1609)"
    );
}
