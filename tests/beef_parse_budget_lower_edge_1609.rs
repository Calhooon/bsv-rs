//! The lower edge of the opt-in parse-side budget's bound (bsv-rs #1609): a read
//! whose real peak heap fits well within a budget is admitted, not refused. The
//! upper edge (an admitted parse's peak stays within about twice its budget) is
//! pinned by `beef_parse_budget_admitted_heap_1609.rs` and
//! `beef_parse_budget_input_heavy_heap_1609.rs`; this pins the other side, so the
//! charge neither admits a read past the bound nor refuses one the documentation
//! says it admits.
//!
//! The shape is a bundle of script-heavy transactions, where each transaction's
//! serialized bytes are a large part of its heap: the reader keeps those bytes
//! twice over (the entry's own raw bytes and the scripts' cached bytes inside the
//! outputs), so a charge that counts the serialized span once too many over-states
//! a script-heavy parse's retained heap and refuses a read that fits. This test
//! gives the parse a budget an eighth above its measured real peak heap -- a read
//! well within the documented bound -- and holds that it is admitted.
//!
//! Measured with `dhat::Alloc` as the global allocator, the same relative idiom as
//! the two upper-edge heap tests. One test; `dhat`'s one profiler per process, so
//! this shape sits in its own file. The fixture is built by this crate's own
//! transaction writer and `Beef::to_binary`.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use bsv_rs::script::LockingScript;
use bsv_rs::transaction::{
    Beef, BeefParseBudget, Transaction, TransactionInput, TransactionOutput, Txid,
};
use bsv_rs::Error;

#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

/// A BEEF of `n` transactions, each one input and one output carrying a large
/// locking script, built by this crate's own writer. Each transaction's
/// serialized bytes are almost all script, so the two the reader keeps (the
/// entry's raw bytes and the script's own cached bytes) dominate the entry's heap:
/// the shape where charging the serialized span one time too many over-states the
/// retained heap. Small on the wire (well under the 64 MiB a door reads).
fn script_heavy_beef(n: u32, script_bytes: usize) -> Vec<u8> {
    let mut beef = Beef::new();
    for i in 0..n {
        let mut tx = Transaction::new();
        let mut txb = [0x33u8; 32];
        txb[..4].copy_from_slice(&i.to_le_bytes());
        tx.add_input(TransactionInput::new(Txid::from_wire_bytes(txb), 0))
            .unwrap();
        let script = LockingScript::from_hex(&"51".repeat(script_bytes)).unwrap();
        tx.add_output(TransactionOutput::new(1, script)).unwrap();
        beef.merge_raw_tx(tx.to_binary(), None).unwrap();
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

/// A read given a budget this far above its real peak heap is well within the
/// documented bound (the bound admits a read whose peak is at most about twice its
/// budget, so a peak an eighth under its budget has ample room) and must be
/// admitted. The numerator and denominator of `budget = peak * 9 / 8`.
const HEADROOM_NUM: u64 = 9;
const HEADROOM_DEN: u64 = 8;

/// A script-heavy parse whose real peak heap sits well within a budget is admitted
/// (bsv-rs #1609). RED before the charge was re-aligned to the bytes a read retains
/// (it counted each transaction's serialized span one time too many, so a
/// script-heavy bundle's charge ran above its real peak and the budget refused a
/// read that fit); GREEN once the charge counts the serialized span at the two
/// copies a read keeps.
#[test]
fn a_script_heavy_read_well_inside_the_bound_is_admitted_1609() {
    let bytes = script_heavy_beef(400, 8_000); // built before the profiler
    assert!(
        bytes.len() < 64 * 1024 * 1024,
        "the fixture stays far below a door's input byte cap"
    );
    assert!(
        Beef::from_binary(&bytes).is_ok(),
        "the bundle is a valid BEEF"
    );

    // Warm one-time initializers before the profiler so the measured peak is the
    // parse's own heap, not a first-call cost.
    let warm = BeefParseBudget::unbounded();
    assert!(Beef::from_binary_with_parse_budget(&bytes, &warm).is_ok());

    let profiler = dhat::Profiler::builder().testing().build();
    let parsed = Beef::from_binary(&bytes);
    let peak = dhat::HeapStats::get().max_bytes as u64;
    // Hold the result past the peak read so its retained heap is in the measure.
    let ok = parsed.is_ok();
    drop(parsed);
    drop(profiler);
    assert!(ok, "the unbudgeted parse succeeds");

    // A budget an eighth above the real peak: the parse's peak is well within the
    // documented bound at this budget, so it must be admitted.
    let budget = peak.saturating_mul(HEADROOM_NUM) / HEADROOM_DEN;
    println!(
        "script-heavy read: peak {peak} bytes, budget {budget} \
         ({HEADROOM_NUM}/{HEADROOM_DEN} of peak)"
    );
    assert!(
        admits(&bytes, budget),
        "a script-heavy parse of real peak {peak} bytes was refused at a budget of \
         {budget} bytes, an eighth above its peak: the charge must count each \
         transaction's serialized bytes at the two copies a read keeps, not one more, \
         so the budget admits a read that fits well within it (bsv-rs #1609)"
    );
}
