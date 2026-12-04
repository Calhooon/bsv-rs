//! The link bound must weigh the HEAP a repeat clone holds, not its wire bytes
//! alone (bsv-rs #749 fold-c — the declined-late / accepted sibling of the
//! shared-proof fold).
//!
//! Linking hands every repeat input a clone of the parent stub it spends and
//! meters the stub's weight against [`BeefLinkLimits`], refusing BEFORE the
//! clone. The #749 meter charged `stub.to_binary().len()` — a flat wire-byte
//! count. But a parsed stub's clone holds far more heap than its wire bytes: a
//! one-byte-locked output is ~10 wire bytes yet ~150 heap bytes once cloned
//! (its struct in the output `Vec`, its script's own container). So a child of
//! a parent of N one-byte outputs spent M ways re-materialized ~M*N*150 heap
//! while the wire meter saw only ~M*N*10 — a 16 MiB budget admitting hundreds
//! of MB of heap, past the 128 MB Worker isolate (the same out-of-memory kill /
//! wasm32 abort the #749 bound was shipped to refuse, reached through the
//! overlay lookup resolver and every door that parses a stranger's BEEF).
//!
//! These fixtures are built by this crate's own writer and reader, so they
//! cannot drift from the wire format, and are sized only to what each test needs
//! to cross or clear the bound, never a weaponized answer.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use bsv_rs::script::LockingScript;
use bsv_rs::transaction::{Beef, BeefLinkLimits, Transaction, TransactionInput, TransactionOutput};
use bsv_rs::Error;

fn op_true() -> LockingScript {
    LockingScript::from_binary(&[0x51]).expect("OP_TRUE")
}

/// A BEEF of one unproven parent of `n` one-byte outputs and an unproven child
/// spending `m` of them (one input per output, `m <= n`). No proof, so the
/// stub meter weighs only the parent's bytes each repeat input re-materializes.
/// Built by this crate's own writer; returns the BEEF bytes and the child txid.
fn fanin_beef(n: u32, m: u32) -> (Vec<u8>, String) {
    assert!(m <= n);
    let parent = fanin_parent(n);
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
    beef.merge_raw_tx(parent.to_binary(), None)
        .expect("the parent is one transaction");
    beef.merge_raw_tx(child.to_binary(), None)
        .expect("the child is one transaction");
    (beef.to_binary().expect("the BEEF is writable"), cid)
}

/// The parent of [`fanin_beef`]: one input, `n` one-byte outputs.
fn fanin_parent(n: u32) -> Transaction {
    let mut parent = Transaction::new();
    parent
        .add_input(TransactionInput::new("11".repeat(32).parse().unwrap(), 0))
        .unwrap();
    for _ in 0..n {
        parent
            .add_output(TransactionOutput::new(1, op_true()))
            .unwrap();
    }
    parent
}

/// What the `n - 1` repeat clones of `fanin_beef(n, n)` are charged, by the meter's
/// arithmetic over this target's struct sizes: (wire, heap). Each repeat costs the
/// stub's wire bytes to the wire bound, and those bytes and the stub's struct
/// backings (one `Transaction`, its input and its `n` outputs, each at its
/// `size_of`) to the heap bound.
fn repeat_charges(n: u32) -> (u64, u64) {
    use core::mem::size_of;
    let stub_wire = fanin_parent(n).to_binary().len() as u64;
    let structs = size_of::<Transaction>()
        // An input is charged less its held `source_output` (#1180), as the meter charges it.
        + size_of::<TransactionInput>()
        - size_of::<Option<TransactionOutput>>()
        + n as usize * size_of::<TransactionOutput>();
    let repeats = u64::from(n - 1);
    (repeats * stub_wire, repeats * (stub_wire + structs as u64))
}

/// A sweep a tenth wider than the narrowest whose repeats the default heap bound
/// refuses on this target: 738 outputs where pointers are 64 bits wide, 979 where
/// they are 32 (the struct backings are smaller there, so more clones fit).
fn past_the_heap_bound() -> u32 {
    let mut n = 2;
    while repeat_charges(n).1 <= BeefLinkLimits::DEFAULT_MAX_LINK_HEAP_BYTES {
        n += 1;
    }
    n + n / 10
}

#[test]
fn a_many_output_sweep_whose_heap_passes_the_budget_is_refused_under_the_default_749c() {
    // A wide sweep of one parent: each repeat clone weighs ~7 KB on the wire meter,
    // a few MB in all, well under the 16 MiB wire default, so it LINKED while
    // holding tens of MB of heap. The heap bound weighs the clone's heap (its
    // output/input struct backings), crossing the 56 MiB default, so the default
    // refuses it as a resource limit of its own class: the shape the wire count
    // alone did not catch. The width is derived from this target's struct sizes.
    let n = past_the_heap_bound();
    let (wire, heap) = repeat_charges(n);
    assert!(
        wire <= BeefLinkLimits::DEFAULT_MAX_LINK_BYTES
            && heap > BeefLinkLimits::DEFAULT_MAX_LINK_HEAP_BYTES,
        "{n} outputs: the heap bound, not the wire bound, is the one crossed ({wire}, {heap})"
    );
    let (bytes, subject) = fanin_beef(n, n);
    let err = Transaction::from_beef(&bytes, Some(subject.parse().unwrap()))
        .expect_err("a wide sweep of one parent re-materializes past the default heap budget");
    assert!(
        matches!(&err, Error::BeefResourceLimit(text) if text.contains(" heap bytes ")),
        "the refusal is the heap bound's resource limit, not {err:?}"
    );
    // The same answer links for a caller that trusts its source and opts out.
    let tx = Transaction::from_beef_with_limits(
        &bytes,
        Some(subject.parse().unwrap()),
        &BeefLinkLimits::unbounded(),
    )
    .expect("an unbounded link accepts the sweep");
    assert_eq!(tx.id(), subject);
}

#[test]
fn an_honest_small_fan_in_sweep_still_links_under_the_default_749c() {
    // Fan-in 20 — the largest shared-parent fan any real dependent's BEEF
    // carries — links far under the default on both the wire and heap meters.
    let (bytes, subject) = fanin_beef(20, 20);
    let tx = Transaction::from_beef(&bytes, Some(subject.parse().unwrap()))
        .expect("an honest fan-in sweep links under the default bound");
    assert_eq!(tx.id(), subject);
}
