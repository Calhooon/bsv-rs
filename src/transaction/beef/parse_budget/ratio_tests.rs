#![cfg(test)]
//! The sizing figures of the proportional parse budget (bsv-rs #1293): the
//! per-element struct overhead over its own wire bytes of every kind of element
//! at its worst valid shape, computed from the types' own sizes on the build the
//! test runs on, each figure held by the door itself (admitted at its ceiling,
//! refused one under it, the refusal naming the element's own wire span and
//! overhead), and the figures the rustdoc of
//! [`BeefParseBudget::per_element_overhead_multiple`] states proved at compile
//! time for each target a workflow tests on (64-bit, 32-bit x86) or builds for
//! (wasm32): the table of the build's own target is chosen by `cfg` and held to
//! its sizes by a `const` assertion, so `cargo check --tests` on a target proves
//! its column where no test runs.
//!
//! A valid element here is one an honest writer emits: a transaction with at
//! least one input and one output (the node's rule), a txid-only BEEF entry, and
//! a BUMP proving a real block's transaction. Every fixture is built by this
//! crate's own writers.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use super::sizes::{
    bump_k, bump_shape, ceil_div, tx_wire, txid_only_k, DEEPEST, THIS_TARGET, TX_COUNTS,
};
use super::*;
use crate::script::{LockingScript, UnlockingScript};
use crate::transaction::{Beef, MerklePath, Transaction, TransactionInput, TransactionOutput};

fn parse_limit<T>(r: &Result<T>) -> bool {
    matches!(r, Err(crate::Error::BeefElementResourceLimit(_)))
}

/// Whether `r` is the proportional refusal of one element of `wire` wire bytes
/// and `overhead` bytes of overhead: the span the charge judged is the
/// element's own, to the byte.
fn refused_naming<T>(r: &Result<T>, wire: u64, overhead: u64) -> bool {
    let want = format!("one element of {wire} wire bytes would retain {overhead} bytes");
    matches!(r, Err(crate::Error::BeefElementResourceLimit(m)) if m.contains(&want))
}

/// A transaction of `n_in` inputs and `n_out` outputs, every script empty: the
/// fewest wire bytes a transaction of those counts can carry.
fn empty_script_tx(n_in: u32, n_out: u32) -> Vec<u8> {
    let mut tx = Transaction::new();
    for i in 0..n_in {
        let mut input = TransactionInput::new("11".repeat(32).parse().unwrap(), i);
        input.unlocking_script = Some(UnlockingScript::new());
        tx.add_input(input).unwrap();
    }
    for _ in 0..n_out {
        tx.add_output(TransactionOutput::new(1, LockingScript::new()))
            .unwrap();
    }
    tx.to_binary()
}

/// The proof of the last transaction of a block of `2^(h-1) + 1` transactions,
/// `h` levels: every sibling below the top a duplicate (the fewest wire bytes a
/// leaf carries), the top sibling a hash, at block height 0 (the shortest height
/// varint). For one level, a coinbase-only block's lone leaf. Written by the
/// merkle-path writer.
fn right_edge_bump(h: u32) -> Vec<u8> {
    let txid = "33".repeat(32).parse().unwrap();
    if h == 1 {
        return MerklePath::from_coinbase_txid(txid, 0).to_binary().unwrap();
    }
    let pos: u64 = 1 << (h - 1);
    let mut path = vec![vec![
        MerklePathLeaf::new_txid(pos, txid),
        MerklePathLeaf::new_duplicate(pos + 1),
    ]];
    for l in 1..h - 1 {
        path.push(vec![MerklePathLeaf::new_duplicate((pos >> l) + 1)]);
    }
    path.push(vec![MerklePathLeaf::new(
        0,
        MerkleHash::from_wire_bytes([9; 32]),
    )]);
    MerklePath::new(0, path).unwrap().to_binary().unwrap()
}

/// A transaction's figure, held at the transaction door: its ceiling admits it,
/// one under refuses it.
fn tx_figure(bytes: &[u8]) -> u64 {
    let mut r = crate::primitives::Reader::new(bytes);
    let overhead = scan_one_tx(&mut r).unwrap();
    let k = ceil_div(overhead, bytes.len() as u64);
    let at = Transaction::from_binary_with_parse_budget(
        bytes,
        &BeefParseBudget::per_element_overhead_multiple(k),
    );
    assert!(at.is_ok(), "a valid transaction is admitted at its ceiling");
    let under = Transaction::from_binary_with_parse_budget(
        bytes,
        &BeefParseBudget::per_element_overhead_multiple(k - 1),
    );
    let wire = bytes.len() as u64;
    assert!(
        refused_naming(&under, wire, overhead),
        "refused one under it"
    );
    k
}

/// A BUMP's figure, held at the merkle-path door the same way.
fn bump_figure(bytes: &[u8]) -> u64 {
    let mut r = crate::primitives::Reader::new(bytes);
    let leaves = scan_one_bump(&mut r).unwrap();
    let overhead = leaves * peak_heap_per_leaf();
    let k = ceil_div(overhead, bytes.len() as u64);
    let at = MerklePath::from_binary_with_parse_budget(
        bytes,
        &BeefParseBudget::per_element_overhead_multiple(k),
    );
    assert!(at.is_ok(), "a valid BUMP is admitted at its ceiling");
    let under = MerklePath::from_binary_with_parse_budget(
        bytes,
        &BeefParseBudget::per_element_overhead_multiple(k - 1),
    );
    let wire = bytes.len() as u64;
    assert!(
        refused_naming(&under, wire, overhead),
        "refused one under it"
    );
    k
}

/// The figure of a txid-only entry: a transaction struct for its 33 wire bytes
/// (the format byte and the txid), held at the BEEF door.
fn txid_only_figure() -> u64 {
    let mut beef = Beef::new();
    beef.merge_txid_only("22".repeat(32).parse().unwrap());
    let bytes = beef.to_binary().unwrap();
    let k = ceil_div(tx_entry_heap(0, 0), 33);
    let at = Beef::from_binary_with_parse_budget(
        &bytes,
        &BeefParseBudget::per_element_overhead_multiple(k),
    );
    assert!(
        !parse_limit(&at),
        "a txid-only entry is admitted at its ceiling"
    );
    let under = Beef::from_binary_with_parse_budget(
        &bytes,
        &BeefParseBudget::per_element_overhead_multiple(k - 1),
    );
    let overhead = tx_entry_heap(0, 0);
    assert!(refused_naming(&under, 33, overhead), "refused one under it");
    k
}

/// The figures on the build this test runs on, held by the doors: every shape
/// the const figures are computed from is written by this crate's writers and
/// its wire bytes and leaves read back equal to the const layout, and each
/// door admits it at this target's figure and refuses it one under. The
/// figures of every target are proved at compile time above.
#[test]
fn every_element_kind_has_its_measured_figure_1293() {
    for n in TX_COUNTS {
        let n32 = u32::try_from(n).expect("a small count");
        for (n_in, n_out) in [(1, n32), (n32, 1)] {
            let bytes = empty_script_tx(n_in, n_out);
            let (i, o) = (u64::from(n_in), u64::from(n_out));
            assert_eq!(bytes.len() as u64, tx_wire(i, o), "{n_in} in, {n_out} out");
            assert_eq!(
                tx_figure(&bytes),
                ceil_div(THIS_TARGET.tx(i, o), tx_wire(i, o)),
                "the transaction door, {n_in} in, {n_out} out"
            );
        }
    }
    for h in 1..=DEEPEST {
        let bytes = right_edge_bump(h);
        let mut r = crate::primitives::Reader::new(&bytes);
        let scanned = scan_one_bump(&mut r);
        assert_eq!(
            scanned.map(|leaves| (leaves, bytes.len() as u64)),
            Some(bump_shape(h)),
            "the BUMP of {h} levels"
        );
        assert_eq!(bump_figure(&bytes), bump_k(THIS_TARGET, h), "{h} levels");
    }
    assert_eq!(txid_only_figure(), txid_only_k(THIS_TARGET), "txid-only");
}
