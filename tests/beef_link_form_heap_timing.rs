//! A SECOND guard that the opt-in whole-form link bound refuses BEFORE the
//! allocation, on a different shape from `beef_link_form_heap.rs` (bsv-rs #749).
//!
//! `beef_link_form_heap.rs` measures a distinct-parent chain; this measures a
//! shared-parent fan-in, where the form charge is accumulated at each REPEAT
//! stub as well as at the full links. A tight form ceiling refuses the fan-in
//! after only a few stubs, so a refused link's peak stays near the ceiling.
//! Were the form check moved AFTER the clone that builds the form (rather than
//! before it), the refused peak would rise toward the heap the link holds with
//! the bounds lifted, which this guard would catch.
//!
//! Measured with `dhat::Alloc` as the global allocator, the BEEF parsed OUTSIDE
//! the profiler so the measured peak is the link's own heap. One test per
//! binary: `dhat`'s one profiler per process.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use bsv_rs::script::LockingScript;
use bsv_rs::transaction::{Beef, BeefLinkLimits, Transaction, TransactionInput, TransactionOutput};

#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

fn op_true() -> LockingScript {
    LockingScript::from_binary(&[0x51]).expect("OP_TRUE")
}

/// A BEEF of one unproven parent of `n` one-byte outputs and an unproven child
/// spending `m` of them (one input per output). The child's linked form holds
/// one full link of the parent plus `m - 1` repeat stubs, each carrying the
/// parent's outputs. Built by this crate's own writer; returns the bytes and the
/// child txid.
fn fanin_beef(n: u32, m: u32) -> (Vec<u8>, String) {
    assert!(m <= n);
    let mut parent = Transaction::new();
    parent
        .add_input(TransactionInput::new("11".repeat(32).parse().unwrap(), 0))
        .unwrap();
    for _ in 0..n {
        parent
            .add_output(TransactionOutput::new(1, op_true()))
            .unwrap();
    }
    let pid = parent.id();
    let mut child = Transaction::new();
    for k in 0..m {
        child
            .add_input(TransactionInput::new(pid.parse().unwrap(), k))
            .unwrap();
    }
    child
        .add_output(TransactionOutput::new(1, op_true()))
        .unwrap();
    let cid = child.id();
    let mut beef = Beef::new();
    beef.merge_raw_tx(parent.to_binary(), None).unwrap();
    beef.merge_raw_tx(child.to_binary(), None).unwrap();
    (beef.to_binary().unwrap(), cid)
}

/// A tight ceiling, below the fan-in's whole-form figure.
const CEILING: u64 = 256 * 1024;

#[test]
fn a_refused_fan_in_link_holds_near_the_form_ceiling_749() {
    // A parent of 300 one-byte outputs spent 300 ways: the form holds ~299 stubs
    // of the 300-output parent; a 256 KiB form ceiling refuses it after a handful
    // of stubs. Opt the shared-parent wire and heap bounds out (unbounded) so the
    // FORM ceiling is the only bound under test.
    let (bytes, subject) = fanin_beef(300, 300);

    // Warm one-time initializers before any profiler.
    drop(Transaction::from_beef(
        &bytes,
        Some(subject.parse().unwrap()),
    ));

    let parsed = Beef::from_binary(&bytes).expect("parses");

    // The same link with the shared-parent bounds lifted and the form ceiling
    // unset, for the relative measure.
    let unbounded = BeefLinkLimits::unbounded();
    let p1 = dhat::Profiler::builder().testing().build();
    let base1 = dhat::HeapStats::get().curr_bytes as u64;
    let full = parsed
        .find_atomic_transaction_limited(subject.parse().unwrap(), &unbounded)
        .expect("links unbounded")
        .expect("subject present");
    let unbounded_add = (dhat::HeapStats::get().max_bytes as u64).saturating_sub(base1);
    drop(full);
    drop(p1);

    // The same link under a tight form ceiling, the shared-parent bounds still
    // lifted so only the form ceiling can refuse: refused before the allocation
    // that would cross it.
    let limits = BeefLinkLimits::unbounded().with_max_linked_form_heap_bytes(Some(CEILING));
    let p2 = dhat::Profiler::builder().testing().build();
    let base2 = dhat::HeapStats::get().curr_bytes as u64;
    let refused = parsed.find_atomic_transaction_limited(subject.parse().unwrap(), &limits);
    let refused_add = (dhat::HeapStats::get().max_bytes as u64).saturating_sub(base2);
    drop(parsed);
    drop(p2);

    assert!(
        matches!(refused, Err(bsv_rs::Error::BeefResourceLimit(_))),
        "the fan-in form is refused under the tight ceiling: {refused:?}"
    );
    println!(
        "fan-in: bounds-lifted {unbounded_add} bytes, refused-at-{CEILING} {refused_add} bytes"
    );

    // The refusal stopped the walk early: its peak stays near the ceiling, well
    // under what a check placed AFTER the form was built would hold. A late check
    // would make the two comparable.
    assert!(
        refused_add.saturating_mul(8) < unbounded_add,
        "a refused fan-in link added {refused_add} bytes, not well under the {unbounded_add} the \
         same link adds with the bounds lifted: the ceiling did not refuse before the allocation"
    );
    // And near the ceiling itself: at most the ceiling plus a fixed 2 MiB.
    assert!(
        refused_add < CEILING + 2 * 1024 * 1024,
        "a refused fan-in link added {refused_add} bytes, past the ceiling {CEILING} plus 2 MiB"
    );
}
