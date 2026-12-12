//! A heap pin for the opt-in parse-side budget's bound on the shape that broke
//! it (bsv-rs #1609): a single transaction of many inputs. Its admitted parse's
//! real peak heap must stay within about twice the smallest budget that admits
//! it, the bound the module documents. Measured with `dhat::Alloc` as the global
//! allocator, the same relative-measurement idiom as
//! `beef_parse_budget_admitted_heap_1609.rs`. One test; `dhat`'s one profiler per
//! process, so this shape sits in its own file beside the many-BUMP one.
//!
//! The defect this pins: before #1609 the per-transaction charge counted the
//! inputs' and outputs' structs and one copy of each input's cached txid, but not
//! the transaction's own retained serialized bytes, nor the cached-txid list's
//! doubling growth slot. A transaction of many inputs was admitted at a budget
//! well under its real peak heap, so the peak ran past twice it (measured about
//! 2.4 times at the smallest admitting budget). Once the charge counts the whole
//! retained heap, the real peak falls within about twice it (measured about 1.8
//! times at the worst input count, where the doubling buffers sit at their growth
//! cap).
//!
//! The input count is chosen just over a power of two, where the push-grown
//! buffers sit near their doubling cap and the peak-to-budget ratio is at its
//! worst. The fixture is built by this crate's own transaction writer and
//! `Beef::to_binary`.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use bsv_rs::transaction::{
    Beef, BeefParseBudget, Transaction, TransactionInput, TransactionOutput, Txid,
};
use bsv_rs::Error;

#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

/// A BEEF of one transaction with `n` inputs, each naming a distinct source
/// txid (so the reader's cached list of input txids does not collapse), and one
/// output, built by this crate's own writer. Its heap is dominated by the
/// per-input structs and the transaction's retained serialized bytes, the terms
/// #1609 adds to the charge. Small on the wire (well under the 64 MiB a door
/// reads), so the input stays far below any input cap.
fn one_tx_many_inputs_beef(n: u32) -> Vec<u8> {
    let mut tx = Transaction::new();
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
    let mut beef = Beef::new();
    beef.merge_raw_tx(tx.to_binary(), None).unwrap();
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

/// An admitted many-input transaction parse's real peak heap stays within about
/// twice the smallest budget that admits it (bsv-rs #1609). RED before the charge
/// counted the retained serialized bytes and the cached-txid list's doubling slot
/// (the smallest admitting budget was well under the real peak, so the peak ran
/// past twice it); GREEN once the charge counts the whole retained heap.
#[test]
fn an_admitted_many_input_parse_stays_within_the_documented_bound_1609() {
    // Just over a power of two: the push-grown buffers sit near their doubling
    // cap, the worst peak-to-budget ratio.
    let n = 16_385u32;
    let bytes = one_tx_many_inputs_beef(n); // built before the profiler
    assert!(
        bytes.len() < 64 * 1024 * 1024,
        "the fixture stays far below a door's input byte cap"
    );
    assert!(
        Beef::from_binary(&bytes).is_ok(),
        "the transaction is a valid BEEF"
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
        "many-input admitted parse: peak {peak} bytes, budget {budget}, \
         ratio {:.2}x (bound {DOCUMENTED_MULTIPLE}x)",
        peak as f64 / budget as f64
    );
    assert!(
        peak <= DOCUMENTED_MULTIPLE.saturating_mul(budget),
        "an admitted parse held {peak} bytes, past {DOCUMENTED_MULTIPLE} times its \
         {budget}-byte smallest admitting budget: the budget must count the transaction's \
         retained serialized bytes and the cached-txid list's doubling slot, not the \
         inputs' structs and one txid copy alone (bsv-rs #1609)"
    );
}
