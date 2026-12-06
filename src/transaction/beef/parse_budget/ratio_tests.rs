#![cfg(test)]
//! The sizing figures of the proportional parse budget (bsv-rs #1293): the
//! per-element struct overhead over its own wire bytes of every kind of element
//! at its worst valid shape, computed from the types' own sizes on the build the
//! test runs on, each figure held by the door itself (admitted at its ceiling,
//! refused one under it), and the 64-bit figures the rustdoc of
//! [`BeefParseBudget::per_element_overhead_multiple`] states pinned.
//!
//! A valid element here is one an honest writer emits: a transaction with at
//! least one input and one output (the node's rule), a txid-only BEEF entry, and
//! a BUMP proving a real block's transaction. Every fixture is built by this
//! crate's own writers.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use super::*;
use crate::script::{LockingScript, UnlockingScript};
use crate::transaction::{Beef, MerklePath, Transaction, TransactionInput, TransactionOutput};

/// The deepest BUMP the format allows (BRC-74's 64 levels, which the readers
/// hold).
const DEEPEST: u32 = 64;

/// The per-element ratio's ceiling: the least multiple that admits an element
/// of `overhead` struct bytes over `wire` wire bytes (`check_proportional`
/// admits `overhead <= multiple * wire`).
fn ceiling(overhead: u64, wire: u64) -> u64 {
    overhead.div_ceil(wire)
}

fn parse_limit<T>(r: &Result<T>) -> bool {
    matches!(r, Err(crate::Error::BeefElementResourceLimit(_)))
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
    let k = ceiling(overhead, bytes.len() as u64);
    let at = Transaction::from_binary_with_parse_budget(
        bytes,
        &BeefParseBudget::per_element_overhead_multiple(k),
    );
    assert!(at.is_ok(), "a valid transaction is admitted at its ceiling");
    let under = Transaction::from_binary_with_parse_budget(
        bytes,
        &BeefParseBudget::per_element_overhead_multiple(k - 1),
    );
    assert!(parse_limit(&under), "and refused one under it");
    k
}

/// A BUMP's figure, held at the merkle-path door the same way.
fn bump_figure(bytes: &[u8]) -> u64 {
    let mut r = crate::primitives::Reader::new(bytes);
    let leaves = scan_one_bump(&mut r).unwrap();
    let k = ceiling(leaves * peak_heap_per_leaf(), bytes.len() as u64);
    let at = MerklePath::from_binary_with_parse_budget(
        bytes,
        &BeefParseBudget::per_element_overhead_multiple(k),
    );
    assert!(at.is_ok(), "a valid BUMP is admitted at its ceiling");
    let under = MerklePath::from_binary_with_parse_budget(
        bytes,
        &BeefParseBudget::per_element_overhead_multiple(k - 1),
    );
    assert!(parse_limit(&under), "and refused one under it");
    k
}

/// The figure of a txid-only entry: a transaction struct for its 33 wire bytes
/// (the format byte and the txid), held at the BEEF door.
fn txid_only_figure() -> u64 {
    let mut beef = Beef::new();
    beef.merge_txid_only("22".repeat(32).parse().unwrap());
    let bytes = beef.to_binary().unwrap();
    let k = ceiling(tx_entry_heap(0, 0), 33);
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
    assert!(parse_limit(&under), "and refused one under it");
    k
}

/// The struct sizes the charge is made of, so a figure is computed for a target
/// the test cannot run on as for the one it runs on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Sizes {
    transaction: u64,
    input: u64,
    output: u64,
    stream_leaf: u64,
    path_leaf: u64,
    hash: u64,
}

impl Sizes {
    /// This build's sizes, the ones `tx_entry_heap` and `peak_heap_per_leaf`
    /// read.
    fn native() -> Self {
        use core::mem::size_of;
        Sizes {
            transaction: size_of::<Transaction>() as u64,
            input: size_of::<TransactionInput>() as u64,
            output: size_of::<TransactionOutput>() as u64,
            stream_leaf: size_of::<crate::transaction::beef_stream::Leaf>() as u64,
            path_leaf: size_of::<MerklePathLeaf>() as u64,
            hash: size_of::<MerkleHash>() as u64,
        }
    }

    /// The sizes on `wasm32-unknown-unknown` (32-bit pointers), read from that
    /// target's compiler at the tree this test lands with; no 32-bit target runs
    /// the test on this crate's hosts, so its figures are computed from these.
    const WASM32: Sizes = Sizes {
        transaction: 160,
        input: 176,
        output: 72,
        stream_leaf: 56,
        path_leaf: 48,
        hash: 32,
    };

    fn tx(&self, n_in: u64, n_out: u64) -> u64 {
        self.transaction + n_in * self.input + n_out * self.output
    }

    fn bump(&self, leaves: u64) -> u64 {
        leaves * (self.stream_leaf + self.path_leaf + self.hash)
    }
}

/// The shapes measured: their counts and wire bytes, read from the bytes this
/// crate's writers wrote.
struct Shapes {
    /// `(inputs, outputs, wire)` of each transaction of empty scripts.
    txs: Vec<(u64, u64, u64)>,
    /// `(leaves, wire)` of the right-edge BUMP of each level count, 1 to 64.
    bumps: Vec<(u64, u64)>,
}

fn shapes() -> Shapes {
    let mut txs = Vec::new();
    for n in [1u32, 2, 3, 4, 8, 16, 64, 256, 4096] {
        for (n_in, n_out) in [(1, n), (n, 1)] {
            let bytes = empty_script_tx(n_in, n_out);
            tx_figure(&bytes);
            txs.push((u64::from(n_in), u64::from(n_out), bytes.len() as u64));
        }
    }
    let bumps = (1..=DEEPEST)
        .map(|h| {
            let bytes = right_edge_bump(h);
            bump_figure(&bytes);
            let mut r = crate::primitives::Reader::new(&bytes);
            (scan_one_bump(&mut r).unwrap(), bytes.len() as u64)
        })
        .collect();
    Shapes { txs, bumps }
}

/// The figures of one target: a txid-only entry, the worst transaction of the
/// shapes measured and the limits its two counts approach (an output's struct
/// over its 9 wire bytes, an input's over its 41), and the BUMP by level count.
#[derive(Debug, PartialEq, Eq)]
struct Figures {
    txid_only: u64,
    transaction: u64,
    bump_by_levels: Vec<u64>,
}

fn figures(sizes: Sizes, shapes: &Shapes) -> Figures {
    let counted = shapes
        .txs
        .iter()
        .map(|&(i, o, wire)| ceiling(sizes.tx(i, o), wire))
        .max()
        .unwrap();
    let transaction = counted
        .max(ceiling(sizes.output, 9))
        .max(ceiling(sizes.input, 41));
    Figures {
        txid_only: ceiling(sizes.tx(0, 0), 33),
        transaction,
        bump_by_levels: shapes
            .bumps
            .iter()
            .map(|&(leaves, wire)| ceiling(sizes.bump(leaves), wire))
            .collect(),
    }
}

/// The figures on the build this test runs on, held by the doors, and the
/// figures the rustdoc of `per_element_overhead_multiple` states pinned (the
/// 64-bit ones where the test runs on a 64-bit target; the 32-bit ones computed
/// from `Sizes::WASM32`): a change of a struct's size moves a figure and fails
/// here, so the rustdoc is written again from the new figures.
#[test]
fn every_element_kind_has_its_measured_figure_1293() {
    let shapes = shapes();
    let native = figures(Sizes::native(), &shapes);
    // The arithmetic is the doors' own: each figure is the one its door holds.
    assert_eq!(native.txid_only, txid_only_figure(), "the txid-only door");
    for (h, k) in native.bump_by_levels.iter().enumerate() {
        assert_eq!(*k, bump_figure(&right_edge_bump(h as u32 + 1)));
    }
    let wasm32 = figures(Sizes::WASM32, &shapes);
    eprintln!(
        "sizes {:?}\nnative {native:?}\nwasm32 {wasm32:?}",
        Sizes::native()
    );
    let worst = |f: &Figures| *f.bump_by_levels.iter().max().unwrap();
    #[cfg(target_pointer_width = "64")]
    {
        assert_eq!(native.txid_only, 8, "a txid-only entry, 64-bit");
        assert_eq!(native.transaction, 14, "a transaction, 64-bit");
        assert_eq!(native.bump_by_levels[19], 18, "a BUMP of 20 levels, 64-bit");
        assert_eq!(worst(&native), 19, "the deepest-ratio BUMP, 64-bit");
    }
    // The deepest ratio of a BUMP is reached at 30 to 32 levels on both targets
    // (a leaf's three structs have one size on both), and a BUMP of 64 levels
    // is 15: the varints of its larger offsets carry more wire bytes.
    for f in [&native, &wasm32] {
        let at_worst: Vec<usize> = (1..=DEEPEST as usize)
            .filter(|h| f.bump_by_levels[h - 1] == worst(f))
            .collect();
        assert_eq!(
            at_worst,
            vec![30, 31, 32],
            "the levels of the deepest ratio"
        );
        assert_eq!(f.bump_by_levels[DEEPEST as usize - 1], 15, "64 levels");
        let at_18_or_more: Vec<usize> = (1..=DEEPEST as usize)
            .filter(|h| f.bump_by_levels[h - 1] >= 18)
            .collect();
        assert_eq!(at_18_or_more, (16..=35).collect::<Vec<_>>(), "18 or more");
        assert_eq!(f.bump_by_levels[0], 4, "one level");
    }
    assert_eq!(wasm32.txid_only, 5, "a txid-only entry, 32-bit");
    assert_eq!(wasm32.transaction, 8, "a transaction, 32-bit");
    assert_eq!(wasm32.bump_by_levels[19], 18, "a BUMP of 20 levels, 32-bit");
    assert_eq!(worst(&wasm32), 19, "the deepest-ratio BUMP, 32-bit");
}
