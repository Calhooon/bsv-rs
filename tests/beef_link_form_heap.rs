//! The opt-in whole-form link bound refuses BEFORE the allocation that would
//! cross it: a refused link's peak heap stays near the ceiling, the bound
//! honoured before the clone that would cross it (bsv-rs #749).
//!
//! A chain of distinct unproven parents is linked under the opt-in form ceiling,
//! which charges every link and refuses the moment the running figure crosses the
//! caller's bound, before the clone that would hold past it. So a refused link's
//! peak heap stays near the ceiling (plus the transient shared-parent stub
//! templates the walk holds, at most the figure again, and a fixed baseline).
//!
//! Measured with `dhat::Alloc` (a dev-dependency) as the global allocator, the
//! BEEF parsed OUTSIDE the profiler so the measured peak is the LINK's own heap,
//! not the parse. One test; `dhat`'s one profiler per process, the same
//! relative-measurement idiom as `beef_link_heap_budget_749c.rs`.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use bsv_rs::script::LockingScript;
use bsv_rs::transaction::{
    Beef, BeefLinkLimits, MerklePath, Transaction, TransactionInput, TransactionOutput,
};

#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

fn op_true() -> LockingScript {
    LockingScript::from_binary(&[0x51]).expect("OP_TRUE")
}

/// A BEEF of a coinbase-proven source and a chain of `n` distinct unproven
/// parents. Built by this crate's own writer; returns the bytes and chain top.
fn chain_beef(n: u32) -> (Vec<u8>, String) {
    let mut source = Transaction::new();
    source
        .add_input(TransactionInput::new("22".repeat(32).parse().unwrap(), 0))
        .unwrap();
    source
        .add_output(TransactionOutput::new(1000, op_true()))
        .unwrap();
    let src_id = source.id();
    let mut beef = Beef::new();
    let bump = beef.merge_bump(MerklePath::from_coinbase_txid(
        src_id.parse().unwrap(),
        800_000,
    ));
    beef.merge_raw_tx(source.to_binary(), Some(bump)).unwrap();
    let mut prev = src_id;
    let mut top = prev.clone();
    for _ in 0..n {
        let mut t = Transaction::new();
        t.add_input(TransactionInput::new(prev.parse().unwrap(), 0))
            .unwrap();
        t.add_output(TransactionOutput::new(1, op_true())).unwrap();
        let id = t.id();
        beef.merge_raw_tx(t.to_binary(), None).unwrap();
        prev = id.clone();
        top = id;
    }
    (beef.to_binary().unwrap(), top)
}

/// The ceiling the caller sets on the whole linked form.
const CEILING: u64 = 4 * 1024 * 1024;

#[test]
fn a_refused_link_holds_near_the_form_ceiling_749() {
    let (bytes, subject) = chain_beef(20_000);

    // Warm one-time initializers before any profiler so the measured peak is the
    // link's own heap, not a first-call cost.
    drop(Transaction::from_beef(
        &bytes,
        Some(subject.parse().unwrap()),
    ));

    // The BEEF is parsed OUTSIDE the profiler and held across the link (the door
    // needs &self), so it is live at the profiler's start; the heap LINKING adds
    // is the peak minus that live baseline.
    let parsed = Beef::from_binary(&bytes).expect("parses");

    // The same link with the form ceiling unset, for the relative measure.
    let unset = BeefLinkLimits::unbounded();
    let p1 = dhat::Profiler::builder().testing().build();
    let base1 = dhat::HeapStats::get().curr_bytes as u64;
    let full = parsed
        .find_atomic_transaction_limited(subject.parse().unwrap(), &unset)
        .expect("links with the ceiling unset")
        .expect("subject present");
    let unset_add = (dhat::HeapStats::get().max_bytes as u64).saturating_sub(base1);
    drop(full);
    drop(p1);

    // The same link under a form ceiling: refused before the allocation that
    // would cross it.
    let p2 = dhat::Profiler::builder().testing().build();
    let base2 = dhat::HeapStats::get().curr_bytes as u64;
    let limits = BeefLinkLimits::default().with_max_linked_form_heap_bytes(Some(CEILING));
    let refused = parsed.find_atomic_transaction_limited(subject.parse().unwrap(), &limits);
    let refused_add = (dhat::HeapStats::get().max_bytes as u64).saturating_sub(base2);
    drop(parsed);
    drop(p2);

    assert!(
        matches!(refused, Err(bsv_rs::Error::BeefResourceLimit(_))),
        "the form is refused under the ceiling: {refused:?}"
    );

    println!(
        "linking added: ceiling-unset {unset_add} bytes, refused-at-{CEILING} {refused_add} bytes"
    );

    // The refused link stops early: the heap it adds is the form built up to the
    // ceiling plus the equal-sized transient shared-parent stub templates and a
    // fixed baseline, so at most a small multiple of the ceiling. Stated
    // constant: the templates (<= the ceiling) plus 4 MiB.
    let stated_constant: u64 = CEILING + 4 * 1024 * 1024;
    assert!(
        refused_add < CEILING + stated_constant,
        "a refused link added {refused_add} bytes, past the ceiling {CEILING} plus the stated \
         constant {stated_constant}: the refusal did not come before the allocation"
    );

    // And well under the heap the same link adds with the ceiling unset.
    assert!(
        refused_add * 2 < unset_add,
        "a refused link added {refused_add} bytes, not well under the {unset_add} the same link \
         adds with the ceiling unset: the ceiling did not stop the materialization early"
    );
}
