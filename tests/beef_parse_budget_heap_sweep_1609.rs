//! The #1609 parse-heap bound is a promise about EVERY honest input of the shape
//! it speaks of, not about the one size the point test
//! (`beef_parse_budget_input_heavy_heap_1609.rs`) measures. This sweeps the real
//! peak heap of an admitted parse, measured exactly as that test measures it
//! (`dhat::Alloc` as the global allocator, the smallest admitting budget as the
//! unit), across a range of honest sizes and the honest shapes whose retained
//! structures the collect path grows: a transaction of many distinct-parent
//! inputs (the point test's shape) at a quarter, a half, once, twice, four and
//! eight times its size AND at each size where a push-grown buffer sits just past
//! a doubling or rehash threshold (its worst overshoot), a transaction of many
//! outputs at the same thresholds, and a consolidation of many inputs that all
//! name one parent. Each point's peak must stay within twice its smallest
//! admitting budget, the same bound the point test pins.
//!
//! The collect path's re-read sizes each buffer to the real count at every swept
//! size, so each point's peak stays within the budget. The point test stays
//! exactly as it is beside this.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use bsv_rs::transaction::{
    Beef, BeefParseBudget, Transaction, TransactionInput, TransactionOutput, Txid,
};
use bsv_rs::Error;

#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

/// The shape of a swept fixture.
#[derive(Clone, Copy, Debug)]
enum Shape {
    /// `n` inputs, each naming a distinct source txid, one output.
    ManyInputs,
    /// One input, `n` outputs.
    ManyOutputs,
    /// `n` inputs, all naming the same source txid (a consolidation sweep).
    Consolidation,
}

/// A BEEF of one transaction of the given shape and size `n`, built by this
/// crate's own writer; small on the wire (well under a door's 64 MiB cap).
fn shaped_beef(shape: Shape, n: u32) -> Vec<u8> {
    let mut tx = Transaction::new();
    match shape {
        Shape::ManyInputs => {
            for i in 0..n {
                let mut txb = [0x11u8; 32];
                txb[..4].copy_from_slice(&i.to_le_bytes());
                tx.add_input(TransactionInput::new(Txid::from_wire_bytes(txb), 0))
                    .unwrap();
            }
            tx.add_output(TransactionOutput::new(
                1,
                bsv_rs::script::LockingScript::new(),
            ))
            .unwrap();
        }
        Shape::ManyOutputs => {
            tx.add_input(TransactionInput::new(
                Txid::from_wire_bytes([0x11u8; 32]),
                0,
            ))
            .unwrap();
            for _ in 0..n {
                tx.add_output(TransactionOutput::new(
                    1,
                    bsv_rs::script::LockingScript::new(),
                ))
                .unwrap();
            }
        }
        Shape::Consolidation => {
            let one = Txid::from_wire_bytes([0x22u8; 32]);
            for i in 0..n {
                tx.add_input(TransactionInput::new(one, i)).unwrap();
            }
            tx.add_output(TransactionOutput::new(
                1,
                bsv_rs::script::LockingScript::new(),
            ))
            .unwrap();
        }
    }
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

/// The smallest budget that admits `bytes` (the budget model's charge), by
/// binary search over the public door. Run before the profiler.
fn min_admitting_budget(bytes: &[u8]) -> u64 {
    let mut lo = 0u64;
    let mut hi = 1u64 << 20;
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

/// The real peak heap of one admitted parse, measured as the point test
/// measures it: a fresh profiler around the one parse, the result held past the
/// peak read.
fn measure_peak(bytes: &[u8], budget: u64) -> u64 {
    let budget_obj = BeefParseBudget::per_parse_bytes(Some(budget));
    let profiler = dhat::Profiler::builder().testing().build();
    let parsed = Beef::from_binary_with_parse_budget(bytes, &budget_obj);
    let peak = dhat::HeapStats::get().max_bytes as u64;
    let admitted = parsed.is_ok();
    drop(parsed);
    drop(profiler);
    assert!(
        admitted,
        "the parse is admitted at its smallest admitting budget"
    );
    peak
}

const DOCUMENTED_MULTIPLE: u64 = 2;

/// The swept points: the point test's shape at a quarter/half/once/twice/four/
/// eight of its 16,385, plus each capacity-growth threshold these sizes sit
/// just past (`3,640 * 2^k + 1`, where 1 MiB / 288 = 3,640 is the budgeted
/// step, and `2^k + 1`, where a `with_capacity(n)` hash table rehashes);
/// the many-output shape at the same orders; the consolidation at two sizes.
fn sweep_points() -> Vec<(Shape, u32)> {
    let mut pts = Vec::new();
    // The point test's shape, the six scaled sizes.
    for n in [4096u32, 8192, 16_385, 32_770, 65_540, 131_080] {
        pts.push((Shape::ManyInputs, n));
    }
    // Sizes just past each capacity-growth and rehash threshold, many-input shape.
    for n in [
        3_641u32, 7_281, 14_561, 29_121, 58_241, 16_385, 32_769, 65_537,
    ] {
        pts.push((Shape::ManyInputs, n));
    }
    // The many-output shape at a spread of sizes and thresholds.
    for n in [4_096u32, 16_385, 29_121, 32_769, 58_241, 65_540] {
        pts.push((Shape::ManyOutputs, n));
    }
    // A consolidation of many inputs naming one parent.
    for n in [16_385u32, 58_241] {
        pts.push((Shape::Consolidation, n));
    }
    pts
}

/// Every swept point's admitted parse holds at most twice its smallest admitting
/// budget (bsv-rs #1609): the published bound over a sweep of honest sizes and
/// shapes, not at the single point the sibling test measures. The collect-path
/// re-read sizes each buffer to the real count at every swept size.
#[test]
fn the_parse_heap_bound_holds_over_a_sweep_of_sizes_and_shapes_1609() {
    let points = sweep_points();
    let mut worst_ratio = 0.0f64;
    let mut over = 0usize;
    for (shape, n) in points {
        let bytes = shaped_beef(shape, n); // built before the profiler
        assert!(
            bytes.len() < 64 * 1024 * 1024,
            "the fixture stays below a door's cap"
        );
        assert!(Beef::from_binary(&bytes).is_ok(), "a valid BEEF");
        let budget = min_admitting_budget(&bytes);
        let peak = measure_peak(&bytes, budget);
        let ratio = peak as f64 / budget as f64;
        if ratio > worst_ratio {
            worst_ratio = ratio;
        }
        let bound = DOCUMENTED_MULTIPLE.saturating_mul(budget);
        let verdict = if peak <= bound { "ok " } else { "OVER" };
        if peak > bound {
            over += 1;
        }
        println!(
            "{verdict} {shape:?} n={n}: peak {peak} budget {budget} bound {bound} ratio {ratio:.3}x"
        );
    }
    println!(
        "sweep worst ratio {worst_ratio:.3}x (bound {DOCUMENTED_MULTIPLE}x), points over {over}"
    );
    assert_eq!(
        over, 0,
        "an admitted parse held more than {DOCUMENTED_MULTIPLE} times its smallest admitting \
         budget at {over} swept size(s): the collect path's re-read must size each buffer to \
         the real element count, not grow it past the count the budget charges (bsv-rs #1609)"
    );
}
