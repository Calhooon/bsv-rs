#![cfg(test)]
//! Unit pins for the opt-in parse-side budget (bsv-rs #1244): the exact edge, a
//! shared decline's whole pool, the off-by-default fast path, saturation, that
//! an input is charged its whole struct, that the pre-scan and the decoder agree
//! on a generated corpus, and that a concurrent draw on one shared pool draws
//! the only slot once. Every fixture is built by this crate's own writers.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use super::*;
use crate::script::LockingScript;
use crate::transaction::{Beef, MerklePath, Transaction, TransactionInput, TransactionOutput};

fn is_limit(r: &Result<()>) -> bool {
    matches!(r, Err(crate::Error::BeefResourceLimit(_)))
}

fn is_parse_limit(r: &Result<()>) -> bool {
    matches!(r, Err(crate::Error::BeefElementResourceLimit(_)))
}

/// A caller-set cap declines at its exact edge: at the cap the charge is
/// admitted, one byte under it is refused, one byte over it is admitted, and
/// a cap of zero refuses any non-empty charge while admitting an empty one.
#[test]
fn a_cap_declines_at_its_exact_edge() {
    let leaves = 100u64;
    let want = leaves * peak_heap_per_leaf();

    let mut m = BeefParseBudget::per_parse_bytes(Some(want)).meter();
    assert!(m.charge_bump(leaves, 0).is_ok(), "at the cap: admitted");

    let mut m = BeefParseBudget::per_parse_bytes(Some(want - 1)).meter();
    assert!(is_limit(&m.charge_bump(leaves, 0)), "one under: refused");

    let mut m = BeefParseBudget::per_parse_bytes(Some(want + 1)).meter();
    assert!(m.charge_bump(leaves, 0).is_ok(), "one over: admitted");

    let mut m = BeefParseBudget::per_parse_bytes(Some(0)).meter();
    assert!(is_limit(&m.charge_bump(leaves, 0)), "zero budget: refused");

    let mut m = BeefParseBudget::per_parse_bytes(Some(0)).meter();
    assert!(m.charge_bump(0, 0).is_ok(), "zero budget, empty: admitted");
}

/// A decline leaves no partial state in a shared pool: the reservation a
/// refused parse took is returned when its meter is dropped, so the pool is
/// whole again for the next caller.
#[test]
fn a_shared_decline_leaves_no_partial_state() {
    let pool = BeefParseBudget::shared(1024);
    {
        let mut m = pool.meter();
        assert!(is_limit(&m.charge_bump(1_000, 0)), "over the pool: refused");
    }
    assert_eq!(
        pool.remaining(),
        Some(1024),
        "the pool is whole after a decline"
    );
}

/// The default budget is unbounded, so its meter charges nothing and reports
/// itself unbounded (the off-by-default fast path).
#[test]
fn the_default_meter_is_unbounded() {
    let mut m = BeefParseBudget::default().meter();
    assert!(m.is_unbounded(), "the default is off");
    assert!(
        m.charge_bump(u64::MAX, 0).is_ok(),
        "an unbounded meter refuses nothing"
    );
    assert!(
        m.charge_tx(u64::MAX, 0).is_ok(),
        "an unbounded meter refuses nothing"
    );
}

/// A charge whose running sum would pass `u64::MAX` saturates and stays
/// refused against any finite cap: it never wraps to a small value that a
/// finite cap would admit.
#[test]
fn a_charge_sum_that_would_overflow_saturates_and_stays_refused() {
    let mut m = BeefParseBudget::per_parse_bytes(Some(u64::MAX - 1)).meter();
    // A leaf count whose peak charge alone passes u64::MAX saturates there.
    assert!(
        is_limit(&m.charge_bump(u64::MAX, 0)),
        "a saturating peak charge is refused, not wrapped"
    );
    // A second charge cannot wrap the saturated running sum back under the cap.
    assert!(
        is_limit(&m.charge_tx(u64::MAX, 0)),
        "the saturated sum stays refused"
    );
}

/// Each input is charged its whole struct: the input `Vec` backing holds the
/// inline source-output slot at full size even when it is unset, so the charge
/// is the whole `TransactionInput`, not the struct less that slot.
#[test]
fn an_input_is_charged_its_whole_struct_1244() {
    use core::mem::size_of;
    assert_eq!(
        tx_entry_heap(1, 0),
        size_of::<Transaction>() as u64 + size_of::<TransactionInput>() as u64,
        "one input is charged the whole TransactionInput struct"
    );
    assert_eq!(
        tx_entry_heap(0, 1),
        size_of::<Transaction>() as u64 + size_of::<TransactionOutput>() as u64,
        "one output is charged the whole TransactionOutput struct"
    );
}

/// A proportional budget judges each element by its own wire span, keeps no
/// running total across elements, and refuses an element whose struct overhead
/// is disproportionate to its wire size (bsv-rs #1293).
#[test]
fn a_proportional_bound_judges_each_element_by_its_own_wire_1293() {
    assert_eq!(
        BeefParseBudget::per_element_overhead_multiple(32).remaining(),
        None,
        "a proportional budget has no pool"
    );
    let per_leaf = peak_heap_per_leaf();
    let leaves = 1_000u64;
    let overhead = leaves
        .checked_mul(per_leaf)
        .expect("no overflow for a small count");

    // A multiple of one admits an element iff its overhead is at most its own
    // wire bytes: the exact edge, refused one wire byte under, admitted one over.
    let one = BeefParseBudget::per_element_overhead_multiple(1);
    assert!(
        one.meter().charge_bump(leaves, overhead).is_ok(),
        "overhead == wire at 1x: admitted at the edge"
    );
    assert!(
        is_parse_limit(&one.meter().charge_bump(leaves, overhead - 1)),
        "one wire byte under the edge: refused"
    );
    assert!(
        one.meter().charge_bump(leaves, overhead + 1).is_ok(),
        "one wire byte over: admitted"
    );

    // At a generous multiple a disproportionate element (its overhead far past
    // the multiple of its wire) is refused, a well-proportioned one admitted.
    let gen = BeefParseBudget::per_element_overhead_multiple(32);
    let wire_bad = overhead / 33; // 32 * wire_bad < overhead for any per-leaf size
    assert!(
        is_parse_limit(&gen.meter().charge_bump(leaves, wire_bad)),
        "a leaf of too few wire bytes: refused at 32x"
    );
    assert!(
        gen.meter().charge_bump(leaves, overhead).is_ok(),
        "a well-proportioned BUMP: admitted at 32x"
    );

    // Each element is judged alone: no running total, so a large passing entry
    // does not spend a budget that a later entry draws on.
    let mut m = gen.meter();
    assert!(
        m.charge_tx(overhead, overhead).is_ok(),
        "a large entry: admitted"
    );
    assert!(
        m.charge_tx(overhead, overhead).is_ok(),
        "a second, judged alone, not against the earlier one: admitted"
    );
    assert!(
        is_parse_limit(&m.charge_tx(overhead, 1)),
        "a disproportionate entry after them: refused on its own wire"
    );

    // An empty element adds nothing and is admitted at any multiple, zero
    // included; a multiple of zero refuses any element that adds overhead.
    assert!(
        BeefParseBudget::per_element_overhead_multiple(0)
            .meter()
            .charge_bump(0, 0)
            .is_ok(),
        "an empty element at a zero multiple: admitted"
    );
    assert!(
        is_parse_limit(
            &BeefParseBudget::per_element_overhead_multiple(0)
                .meter()
                .charge_bump(1, 10)
        ),
        "a zero multiple refuses any element that adds overhead"
    );

    // The proportional meter is not the unbounded one: the pre-scan runs for it.
    assert!(
        !BeefParseBudget::per_element_overhead_multiple(32)
            .meter()
            .is_unbounded(),
        "a proportional budget is not off"
    );
}

/// The proportional path saturates at the type edge instead of wrapping (bsv-rs
/// #1293): a peak or an allowance that would pass `u64::MAX` is held there, so
/// neither a huge count nor a huge multiple wraps into a spurious admit or a
/// spurious refusal. Mirrors `a_charge_sum_that_would_overflow_saturates_and_stays_refused`
/// for the fixed form; unreachable with in-memory input, a listed boundary cell.
#[test]
fn a_proportional_charge_saturates_at_the_type_edge_1293() {
    // The largest multiple makes the allowance saturate to u64::MAX for any
    // non-zero wire, so an element of any overhead is admitted (no wrap to a
    // small allowance that would refuse it).
    let max_mult = BeefParseBudget::per_element_overhead_multiple(u64::MAX);
    assert!(
        max_mult.meter().charge_bump(u64::MAX, 1).is_ok(),
        "a saturated allowance admits the largest charge"
    );
    assert!(
        max_mult.meter().charge_tx(u64::MAX, 1).is_ok(),
        "the same for a transaction entry"
    );

    // A peak that saturates to u64::MAX against a finite, small allowance stays
    // refused: the saturation does not wrap back under the allowance.
    let tight = BeefParseBudget::per_element_overhead_multiple(1);
    assert!(
        is_parse_limit(&tight.meter().charge_bump(u64::MAX, 1_000)),
        "a saturated peak stays refused against a finite allowance"
    );

    // Allowance and peak both at the type edge: admitted, not refused, since the
    // peak is not strictly greater than the saturated allowance.
    assert!(
        max_mult.meter().charge_bump(u64::MAX, 2).is_ok(),
        "a saturated peak at a saturated allowance is admitted at the edge"
    );
}

// The per-element struct overhead the pre-scan charges for a frame, read with a
// cap so large nothing is refused: the committed overhead after the whole scan.
fn scan_overhead(bytes: &[u8]) -> u64 {
    let mut meter = BeefParseBudget::per_parse_bytes(Some(u64::MAX)).meter();
    charge_frame(bytes, &mut meter).expect("a boundless cap refuses nothing");
    meter.committed
}

// The per-element struct overhead the DECODER's parsed structure implies, from
// the counts the decoder actually built: the same weights, from the other side.
fn decoder_overhead(beef: &Beef) -> u64 {
    let mut c = 0u64;
    for entry in beef.txs() {
        let (n_in, n_out) = if entry.is_txid_only() {
            (0, 0)
        } else {
            let tx = Transaction::from_binary(entry.raw_tx().expect("a raw entry")).expect("parse");
            (tx.inputs().len() as u64, tx.outputs().len() as u64)
        };
        c = c.saturating_add(tx_entry_heap(n_in, n_out));
    }
    for bump in beef.bumps() {
        let leaves: u64 = bump.path.iter().map(|level| level.len() as u64).sum();
        c = c.saturating_add(leaves.saturating_mul(retained_heap_per_leaf()));
    }
    c
}

fn raw_tx(n_in: u32, n_out: u32, script_bytes: usize) -> Vec<u8> {
    let mut tx = Transaction::new();
    for i in 0..n_in {
        tx.add_input(TransactionInput::new("11".repeat(32).parse().unwrap(), i))
            .unwrap();
    }
    for _ in 0..n_out {
        let script = if script_bytes == 0 {
            LockingScript::new()
        } else {
            LockingScript::from_hex(&"51".repeat(script_bytes)).unwrap()
        };
        tx.add_output(TransactionOutput::new(1, script)).unwrap();
    }
    tx.to_binary()
}

/// The pre-scan and the decoder agree on every frame of a generated corpus: the
/// overhead the count-only pre-scan charges equals the overhead the decoder's
/// parsed structure implies, so a frame the decoder accepts is charged the full
/// structure (a later decoder that accepts a form the scan stops at would
/// charge less here and fail this).
#[test]
fn the_scan_and_the_decoder_agree_on_a_corpus_1244() {
    let mut corpus: Vec<Vec<u8>> = Vec::new();

    // Raw-entry BEEFs of varied input/output counts and script widths.
    for &(n_in, n_out, script) in &[
        (1u32, 1u32, 0usize),
        (1, 0, 0),
        (0, 1, 0),
        (3, 2, 0),
        (5, 1, 0),
        (1, 5, 0),
        (2, 3, 40),
        (4, 4, 7),
    ] {
        let mut beef = Beef::new();
        beef.merge_raw_tx(raw_tx(n_in, n_out, script), None)
            .unwrap();
        corpus.push(beef.to_binary().unwrap());
    }

    // Several raw entries in one BEEF.
    {
        let mut beef = Beef::new();
        beef.merge_raw_tx(raw_tx(1, 1, 0), None).unwrap();
        beef.merge_raw_tx(raw_tx(2, 2, 0), None).unwrap();
        beef.merge_raw_tx(raw_tx(1, 3, 8), None).unwrap();
        corpus.push(beef.to_binary().unwrap());
    }

    // A proven transaction (a from-coinbase path proves its txid) with a BUMP,
    // plus a txid-only entry.
    {
        let mut tx = Transaction::new();
        tx.add_input(TransactionInput::new("22".repeat(32).parse().unwrap(), 0))
            .unwrap();
        tx.add_output(TransactionOutput::new(1, LockingScript::new()))
            .unwrap();
        let subject = tx.txid();
        let path = MerklePath::from_coinbase_txid(subject, 800_000);
        let mut beef = Beef::new();
        beef.merge_bump(path);
        beef.merge_transaction(tx);
        beef.merge_txid_only("33".repeat(32).parse().unwrap());
        corpus.push(beef.to_binary().unwrap());
    }

    for bytes in &corpus {
        let beef = Beef::from_binary(bytes).expect("the corpus frame is a valid BEEF");
        assert_eq!(
            scan_overhead(bytes),
            decoder_overhead(&beef),
            "the pre-scan and the decoder charge the same per-element overhead"
        );
    }
}

/// Two parses on clones of one shared pool, sized to hold exactly one of them,
/// draw concurrently against a barrier: exactly one takes the only slot, and
/// the pool is whole once both return. A deterministic invariant whatever the
/// thread order (the atomic reservation admits one draw from the single slot).
/// Native only: the test harness never runs on wasm32, and the reservation
/// uses no thread of its own.
#[cfg(not(target_arch = "wasm32"))]
#[test]
fn a_concurrent_shared_draw_bounds_the_pool_1244() {
    use std::sync::{Arc, Barrier, Mutex};

    let want = 1_000_000u64;
    let pool = BeefParseBudget::shared(want); // room for exactly one parse's peak
    let results: Arc<Mutex<Vec<bool>>> = Arc::new(Mutex::new(Vec::new()));
    let started = Arc::new(Barrier::new(2));
    let held = Arc::new(Barrier::new(2));

    std::thread::scope(|s| {
        for _ in 0..2 {
            let pool = pool.clone();
            let results = Arc::clone(&results);
            let started = Arc::clone(&started);
            let held = Arc::clone(&held);
            s.spawn(move || {
                let mut meter = pool.meter();
                started.wait();
                let ok = meter.charge_tx(want, 0).is_ok();
                results.lock().unwrap().push(ok);
                // Hold the reservation until both have drawn, so neither returns
                // its slot before the other has tried.
                held.wait();
                drop(meter);
            });
        }
    });

    let admitted = results.lock().unwrap().iter().filter(|&&ok| ok).count();
    assert_eq!(
        admitted, 1,
        "exactly one concurrent parse draws the only slot"
    );
    assert_eq!(
        pool.remaining(),
        Some(want),
        "the pool is whole once both parses return"
    );
}
