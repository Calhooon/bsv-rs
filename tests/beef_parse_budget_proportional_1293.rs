//! The PROPORTIONAL per-element parse budget (bsv-rs #1293): each element (each
//! BUMP, each transaction entry) is admitted only when its own per-element
//! struct overhead is at most a multiple of its own wire bytes. An element of
//! honest proportions is admitted at any size and count (the budget bounds no
//! total), while a single element whose per-element struct overhead is large
//! against its own wire bytes is refused before it is built, in the parse
//! decline's own class ([`Error::BeefElementResourceLimit`]), distinct from the
//! fixed and shared forms' link-and-absolute bound.
//!
//! The honest fixtures (a valid BUMP, a wide hash-leaf BUMP, a many-transaction
//! bundle, a txid-only entry, a transaction of ordinary outputs) are built by
//! this crate's own writers. The one low-wire BUMP the readers refuse (five
//! thousand duplicate leaves at one offset, a shape no writer of this crate
//! emits) is built from raw BRC-74 bytes (STATED): the pre-scan reads the leaf
//! count and refuses before the decoder runs, so the raw bytes need only be
//! scan-readable. A BUMP dense in duplicate leaves at distinct offsets, which
//! the readers admit, is written by this crate's writers in
//! `src/transaction/beef/parse_budget/ratio_tests.rs`.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use bsv_rs::script::LockingScript;
use bsv_rs::transaction::beef_stream::Leaf;
use bsv_rs::transaction::{
    Beef, BeefParseBudget, MerkleHash, MerklePath, MerklePathLeaf, Transaction, TransactionInput,
    TransactionOutput, BEEF_V2,
};
use bsv_rs::{Error, Result};

/// A multiple above the figures of the honest shapes these tests write (a
/// coinbase BUMP, a wide hash-leaf BUMP, ordinary transactions) and under the
/// 68 a BUMP dense in duplicate leaves can need: a multiple under a kind's
/// figure refuses input the reader admits (the table of
/// `BeefParseBudget::per_element_overhead_multiple`).
const K: u64 = 32;

fn is_parse_limit<T>(r: &Result<T>) -> bool {
    matches!(r, Err(Error::BeefElementResourceLimit(_)))
}

fn varint(n: u64) -> Vec<u8> {
    if n < 0xfd {
        vec![n as u8]
    } else if n <= 0xffff {
        let mut v = vec![0xfd];
        v.extend_from_slice(&(n as u16).to_le_bytes());
        v
    } else if n <= 0xffff_ffff {
        let mut v = vec![0xfe];
        v.extend_from_slice(&(n as u32).to_le_bytes());
        v
    } else {
        let mut v = vec![0xff];
        v.extend_from_slice(&n.to_le_bytes());
        v
    }
}

/// Raw BRC-74 BUMP bytes: one level of `n` duplicate leaves (offset 0, flag 01,
/// no hash), each two wire bytes while its struct overhead is a whole leaf, so
/// the element's overhead is disproportionate to its wire.
fn dense_dup_bump_bytes(n: u64) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&varint(1)); // block height
    v.push(1); // tree height: one level
    v.extend_from_slice(&varint(n)); // leaf count
    for _ in 0..n {
        v.extend_from_slice(&varint(0)); // offset 0 (one wire byte)
        v.push(1); // duplicate flag, no hash follows
    }
    v
}

/// A wide level of hash leaves, written by the merkle-path writer: large in wire
/// and in heap together, so its per-element overhead is proportional to its wire
/// and the proportional budget never refuses it for its size.
fn wide_hash_bump_bytes(n: u64) -> Vec<u8> {
    let leaves = (0..n)
        .map(|i| MerklePathLeaf::new(i, MerkleHash::from_wire_bytes([7; 32])))
        .collect();
    MerklePath {
        block_height: 800_000,
        path: vec![leaves],
    }
    .to_binary()
    .unwrap()
}

/// A BEEF of `n` well-proportioned raw transactions (one input, one output of a
/// 25-byte locking script each), built by this crate's writers: a bundle whose
/// total heap is large but whose every element is in honest proportion.
fn many_tx_bundle(n: u32) -> Vec<u8> {
    let script = LockingScript::from_hex(&"51".repeat(25)).unwrap();
    let mut beef = Beef::new();
    for i in 0..n {
        let mut tx = Transaction::new();
        tx.add_input(TransactionInput::new("11".repeat(32).parse().unwrap(), i))
            .unwrap();
        tx.add_output(TransactionOutput::new(1, script.clone()))
            .unwrap();
        beef.merge_raw_tx(tx.to_binary(), None).unwrap();
    }
    beef.to_binary().unwrap()
}

/// A raw BEEF V2 frame carrying `count` dense duplicate-leaf BUMPs: the frame
/// pre-scan reaches the leading one and refuses there.
fn beef_of_dense_bumps(count: u64, leaves_each: u64) -> Vec<u8> {
    let mut v = BEEF_V2.to_le_bytes().to_vec();
    v.extend_from_slice(&varint(count));
    for _ in 0..count {
        v.extend_from_slice(&dense_dup_bump_bytes(leaves_each));
    }
    v
}

/// A valid BUMP and a wide level of hash leaves are both admitted by the
/// proportional budget: an element of honest proportions is never refused for
/// its size.
#[test]
fn an_honest_bump_is_admitted_by_the_proportional_budget_1293() {
    let budget = BeefParseBudget::per_element_overhead_multiple(K);

    // A valid coinbase BUMP: the door returns Ok (the budget admits it, the
    // decoder accepts it).
    let valid = MerklePath::from_coinbase_txid("22".repeat(32).parse().unwrap(), 800_000)
        .to_binary()
        .unwrap();
    assert!(
        MerklePath::from_binary_with_parse_budget(&valid, &budget).is_ok(),
        "a valid BUMP is admitted by the proportional budget"
    );

    // A wide level of hash leaves: the proportional budget admits it whatever its
    // size (its overhead is proportional to its wire). The decoder may reject the
    // wide shape, but never with the parse decline.
    let wide = wide_hash_bump_bytes(6_000);
    assert!(
        !is_parse_limit(&MerklePath::from_binary_with_parse_budget(&wide, &budget)),
        "a wide hash-leaf BUMP is never refused by the proportional budget for its size"
    );
}

/// A dense duplicate-leaf BUMP is refused by the proportional budget at the
/// standalone merkle-path door, in the parse decline's own class, before the
/// reader builds the leaves.
#[test]
fn a_dense_duplicate_leaf_bump_is_refused_1293() {
    let budget = BeefParseBudget::per_element_overhead_multiple(K);
    let dense = dense_dup_bump_bytes(5_000);
    let refused = MerklePath::from_binary_with_parse_budget(&dense, &budget);
    assert!(
        is_parse_limit(&refused),
        "a dense duplicate-leaf BUMP is refused in the parse decline's own class"
    );
    // The decline reads as a decline, never as invalid.
    if let Err(e) = &refused {
        assert!(e.is_decline(), "the parse refusal is a decline");
    }
}

/// An honest bundle of many well-proportioned transactions is admitted whatever
/// its total size: the proportional budget bounds no total.
#[test]
fn an_honest_many_element_bundle_is_admitted_1293() {
    let budget = BeefParseBudget::per_element_overhead_multiple(K);
    let bundle = many_tx_bundle(2_000);
    assert!(
        Beef::from_binary(&bundle).is_ok(),
        "the bundle is a valid BEEF"
    );
    assert!(
        Beef::from_binary_with_parse_budget(&bundle, &budget).is_ok(),
        "a large honest bundle is admitted by the proportional budget"
    );
}

/// A frame of several dense duplicate-leaf BUMPs is refused at the earliest
/// offending element, through the whole-BEEF door.
#[test]
fn a_bundle_of_dense_bumps_is_refused_at_the_earliest_1293() {
    let budget = BeefParseBudget::per_element_overhead_multiple(K);
    let frame = beef_of_dense_bumps(3, 5_000);
    assert!(
        is_parse_limit(&Beef::from_binary_with_parse_budget(&frame, &budget)),
        "a frame of dense BUMPs is refused at the earliest offending element"
    );
}

/// The unbounded budget admits every one of these, dense shapes included, exactly
/// as the plain door reads them: the proportional budget changes nothing when it
/// is not set.
#[test]
fn the_unbounded_budget_admits_them_all_1293() {
    let unbounded = BeefParseBudget::unbounded();
    for dense in [dense_dup_bump_bytes(5_000), wide_hash_bump_bytes(6_000)] {
        let plain = MerklePath::from_binary(&dense);
        let with = MerklePath::from_binary_with_parse_budget(&dense, &unbounded);
        assert_eq!(
            plain.is_ok(),
            with.is_ok(),
            "the unbounded door matches the plain door's verdict"
        );
        assert!(
            !is_parse_limit(&with),
            "the unbounded budget never declines for the parse budget"
        );
    }
    let bundle = many_tx_bundle(2_000);
    assert!(
        Beef::from_binary_with_parse_budget(&bundle, &unbounded).is_ok(),
        "the unbounded budget admits the honest bundle"
    );
}

/// A transaction of `n` outputs of an empty (zero-byte) locking script: each
/// output is a whole output struct for nine wire bytes, a higher per-element
/// overhead-to-wire ratio than an output of an ordinary script. Built by this
/// crate's writer, zero inputs so the outputs dominate the ratio.
fn low_wire_output_tx(n: u32) -> Transaction {
    let mut tx = Transaction::new();
    for _ in 0..n {
        tx.add_output(TransactionOutput::new(1, LockingScript::new()))
            .unwrap();
    }
    tx
}

/// A transaction of `n` outputs of an ordinary 25-byte locking script, the
/// honest proportion the empty-output transaction is set against.
fn ordinary_output_tx(n: u32) -> Transaction {
    let script = LockingScript::from_hex(&"51".repeat(25)).unwrap();
    let mut tx = Transaction::new();
    for _ in 0..n {
        tx.add_output(TransactionOutput::new(1, script.clone()))
            .unwrap();
    }
    tx
}

/// A BEEF the writer emits carrying one ordinary raw transaction and one
/// txid-only entry (a transaction struct for a one-byte marker and a 32-byte
/// txid, a fixed overhead for few wire bytes).
fn beef_with_txid_only() -> Vec<u8> {
    let script = LockingScript::from_hex(&"51".repeat(25)).unwrap();
    let mut tx = Transaction::new();
    tx.add_input(TransactionInput::new("11".repeat(32).parse().unwrap(), 0))
        .unwrap();
    tx.add_output(TransactionOutput::new(1, script)).unwrap();
    let mut beef = Beef::new();
    beef.merge_raw_tx(tx.to_binary(), None).unwrap();
    beef.merge_txid_only("22".repeat(32).parse().unwrap());
    beef.to_binary().unwrap()
}

/// The transaction path's proportional charge end to end (bsv-rs #1293): at a
/// multiple between an empty output's overhead-to-wire ratio (a struct for nine
/// wire bytes) and an ordinary output's, the transaction door and the whole-BEEF
/// door refuse the empty-output transaction and admit the ordinary one, while
/// the unbounded budget admits both. Pins the per-element wire span the frame
/// scan charges for a transaction entry, computed from the output struct so the
/// cells hold whatever the struct's size.
#[test]
fn a_transaction_of_low_wire_outputs_is_refused_on_the_transaction_path_1293() {
    let out = core::mem::size_of::<TransactionOutput>() as u64;
    // A multiple of struct/15 sits between the empty output's ratio (struct/9)
    // and the ordinary output's (struct/34) once the output count dominates the
    // fixed transaction overhead: it refuses the one and admits the other.
    let k = (out / 15).max(1);
    let budget = BeefParseBudget::per_element_overhead_multiple(k);

    let empty = low_wire_output_tx(5_000).to_binary();
    let ordinary = ordinary_output_tx(5_000).to_binary();

    assert!(
        is_parse_limit(&Transaction::from_binary_with_parse_budget(&empty, &budget)),
        "a transaction of low-wire outputs is refused on the transaction door"
    );
    assert!(
        Transaction::from_binary_with_parse_budget(&ordinary, &budget).is_ok(),
        "a transaction of ordinary outputs is admitted at the same multiple"
    );
    assert!(
        Transaction::from_binary_with_parse_budget(
            &empty,
            &BeefParseBudget::per_element_overhead_multiple(K)
        )
        .is_ok(),
        "a valid transaction of empty-script outputs is admitted at a multiple above its figure"
    );
    assert!(
        core::mem::size_of::<TransactionOutput>() as u64 <= 9 * K,
        "an empty-script output's struct over its 9 wire bytes is under K"
    );

    // Wrapped in a BEEF, the frame scan charges the same transaction entry.
    let mut beef = Beef::new();
    beef.merge_raw_tx(empty.clone(), None).unwrap();
    let framed = beef.to_binary().unwrap();
    assert!(
        is_parse_limit(&Beef::from_binary_with_parse_budget(&framed, &budget)),
        "the same transaction wrapped in a BEEF is refused at the frame scan"
    );

    let unbounded = BeefParseBudget::unbounded();
    assert!(Transaction::from_binary_with_parse_budget(&empty, &unbounded).is_ok());
    assert!(Transaction::from_binary_with_parse_budget(&ordinary, &unbounded).is_ok());
    assert!(Beef::from_binary_with_parse_budget(&framed, &unbounded).is_ok());
}

/// A txid-only BEEF entry, a fixed overhead for few wire bytes, is admitted at
/// a multiple above its figure, and refused when the multiple is sized below
/// it: a caller sizes the multiple above the largest figure of the elements it
/// reads, or a valid entry is refused (bsv-rs #1293).
#[test]
fn a_txid_only_entry_is_admitted_at_the_documented_multiple_1293() {
    let bytes = beef_with_txid_only();
    assert!(Beef::from_binary(&bytes).is_ok(), "the BEEF parses");

    assert!(
        Beef::from_binary_with_parse_budget(
            &bytes,
            &BeefParseBudget::per_element_overhead_multiple(K)
        )
        .is_ok(),
        "a txid-only entry is admitted at a multiple above its figure"
    );

    assert!(
        is_parse_limit(&Beef::from_binary_with_parse_budget(
            &bytes,
            &BeefParseBudget::per_element_overhead_multiple(1)
        )),
        "a multiple below a fixed-overhead entry's ratio refuses a valid entry"
    );
}

/// An honest BUMP whose siblings below the top are duplicates (the proof of the
/// last transaction of a block of 2^19 + 1, at block height 0, the shortest
/// height varint, the top sibling a hash) is admitted at its figure, computed
/// from the structs' sizes on the target the test runs on, and refused one
/// under it and at 16, under the figure on every target (bsv-rs #1293): a
/// multiple under a kind's figure refuses valid input.
#[test]
fn a_deep_honest_bump_of_duplicate_siblings_is_refused_under_its_figure_1293() {
    let h = 20u32;
    let pos: u64 = 1 << (h - 1);
    let mut path = vec![vec![
        MerklePathLeaf::new_txid(pos, "33".repeat(32).parse().unwrap()),
        MerklePathLeaf::new_duplicate(pos + 1),
    ]];
    for l in 1..h - 1 {
        path.push(vec![MerklePathLeaf::new_duplicate((pos >> l) ^ 1)]);
    }
    path.push(vec![MerklePathLeaf::new(
        0,
        MerkleHash::from_wire_bytes([9; 32]),
    )]);
    let bytes = MerklePath::new(0, path).unwrap().to_binary().unwrap();
    assert!(MerklePath::from_binary(&bytes).is_ok(), "a valid BUMP");
    let per_leaf = core::mem::size_of::<Leaf>()
        + core::mem::size_of::<MerklePathLeaf>()
        + core::mem::size_of::<MerkleHash>();
    let figure = (u64::from(h + 1) * per_leaf as u64).div_ceil(bytes.len() as u64);
    assert!(figure > 16, "the figure of this BUMP is above 16");
    for (k, admitted) in [(K, true), (figure, true), (figure - 1, false), (16, false)] {
        let r = MerklePath::from_binary_with_parse_budget(
            &bytes,
            &BeefParseBudget::per_element_overhead_multiple(k),
        );
        assert_eq!(r.is_ok(), admitted, "at {k}");
        assert_eq!(is_parse_limit(&r), !admitted, "at {k}");
    }
}

/// A BEEF of one raw transaction of ten ordinary outputs, then a txid-only
/// entry: the raw transaction's figure is well under the txid-only entry's, so
/// the edge of the BEEF is the txid-only entry's own.
fn beef_with_txid_only_after_a_light_raw_tx() -> Vec<u8> {
    let script = LockingScript::from_hex(&"51".repeat(25)).unwrap();
    let mut tx = Transaction::new();
    tx.add_input(TransactionInput::new("11".repeat(32).parse().unwrap(), 0))
        .unwrap();
    for _ in 0..10 {
        tx.add_output(TransactionOutput::new(1, script.clone()))
            .unwrap();
    }
    let mut beef = Beef::new();
    beef.merge_raw_tx(tx.to_binary(), None).unwrap();
    beef.merge_txid_only("22".repeat(32).parse().unwrap());
    beef.to_binary().unwrap()
}

/// The frame scan judges each element by its own wire span, wherever it sits in
/// the frame (bsv-rs #1293): a txid-only entry after a raw one is admitted at
/// its figure and refused one under it, and a dense BUMP after a valid one is
/// named by its own byte length.
#[test]
fn an_element_in_a_frame_is_judged_by_its_own_span_1293() {
    let bytes = beef_with_txid_only_after_a_light_raw_tx();
    let edge = (core::mem::size_of::<Transaction>() as u64).div_ceil(33);
    assert!(Beef::from_binary_with_parse_budget(
        &bytes,
        &BeefParseBudget::per_element_overhead_multiple(edge)
    )
    .is_ok());
    assert!(is_parse_limit(&Beef::from_binary_with_parse_budget(
        &bytes,
        &BeefParseBudget::per_element_overhead_multiple(edge - 1)
    )));

    let valid = MerklePath::from_coinbase_txid("22".repeat(32).parse().unwrap(), 800_000)
        .to_binary()
        .unwrap();
    let dense = dense_dup_bump_bytes(5_000);
    let mut frame = BEEF_V2.to_le_bytes().to_vec();
    frame.extend_from_slice(&varint(2));
    frame.extend_from_slice(&valid);
    frame.extend_from_slice(&dense);
    match Beef::from_binary_with_parse_budget(
        &frame,
        &BeefParseBudget::per_element_overhead_multiple(K),
    ) {
        Err(Error::BeefElementResourceLimit(m)) => assert!(
            m.contains(&format!("one element of {} wire bytes", dense.len())),
            "{m}"
        ),
        other => panic!("{other:?}"),
    }
}
