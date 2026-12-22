#![cfg(test)]
//! #1793: the whole-transaction door finds each unproven transaction's proven
//! floor once a verification ([`Floors`]), where the walk it replaced read the
//! whole unproven ancestry at every input. The count [`floor_reads`] pins one
//! read per unproven transaction; on the tree's BEEF fixtures and a generated
//! set of small graphs [`Floors::of`] equals the walk on every transaction.
#![allow(clippy::unwrap_used, clippy::expect_used)] // #134: test code

use super::{proven_floor_walk, Floors, FLOOR_READS, FLOOR_STEPS};
use crate::block::ChainParams;
use crate::script::{LockingScript, NotJudgedCause, UnlockingScript};
use crate::transaction::beef_stream::proven_floor_1793_tests::{
    fixture_transactions, graph, proven, spend, Seeded,
};
use crate::transaction::{
    AlwaysValidChainTracker, MerklePath, Transaction, TransactionInput, TransactionOutput,
};

fn floor_reads() -> u64 {
    FLOOR_READS.with(std::cell::Cell::get)
}

#[test]
fn each_unproven_transactions_floor_is_read_once_in_a_verification_1793() {
    for n in [64usize, 256] {
        let mut tx = proven(800_000, 0xa1, 1);
        for _ in 0..n {
            tx = spend(&[(tx, 0)], 1);
        }
        let before = floor_reads();
        let ok = futures::executor::block_on(tx.verify_with_chain_params(
            &AlwaysValidChainTracker::new(1_000_000),
            None,
            None,
            &ChainParams::mainnet(),
        ))
        .unwrap();
        assert!(ok);
        // One read a source: the n - 1 unproven links some link spends (the
        // subject is no source); the walk read n(n-1)/2 transactions.
        assert_eq!(
            floor_reads() - before,
            n as u64 - 1,
            "floor reads at {n} links"
        );
    }
}

/// The transactions of `tx`'s graph compared, and those whose floor differs
/// from the walk's, each asked of a fresh [`Floors`] and of one shared.
fn against_walk(tx: &Transaction) -> (usize, usize, usize) {
    let by_txid = tx.reachable_by_txid();
    let shared = Floors::new(&by_txid);
    let (mut differing, mut found) = (0, 0);
    for txid in by_txid.keys() {
        let want = proven_floor_walk(txid, &by_txid);
        found += usize::from(want.is_some());
        let fresh = Floors::new(&by_txid).of(txid);
        differing += usize::from(fresh != want) + usize::from(shared.of(txid) != want);
    }
    (by_txid.len(), differing, found)
}

#[test]
fn the_floor_equals_the_walk_on_every_fixture_and_generated_graph_1793() {
    let (mut compared, mut differing, mut found) = (0, 0, 0);
    let fixtures = fixture_transactions();
    let mut rng = Seeded(0x1793_f100);
    let graphs: Vec<Transaction> = (0..400).map(|_| graph(&mut rng)).collect();
    for tx in fixtures.iter().chain(&graphs) {
        let (c, d, f) = against_walk(tx);
        compared += c;
        differing += d;
        found += f;
    }
    eprintln!(
        "whole-transaction floors: {} graphs ({} fixture), {compared} compared, {found} with a floor, {differing} differing",
        fixtures.len() + graphs.len(),
        fixtures.len()
    );
    assert!(!fixtures.is_empty() && compared > 2_000 && found > 1_000);
    assert_eq!(differing, 0);
}

/// The floor code's steps on the reachable graph of `tx` (every transaction's
/// floor asked of one [`Floors`]), and the graph's inputs and outputs.
fn steps_on(tx: &Transaction) -> (u64, u64) {
    let by_txid = tx.reachable_by_txid();
    let size: usize = by_txid
        .values()
        .map(|t| t.inputs().len() + t.outputs().len())
        .sum();
    let floors = Floors::new(&by_txid);
    let before = FLOOR_STEPS.with(std::cell::Cell::get);
    for txid in by_txid.keys() {
        floors.of(txid);
    }
    (FLOOR_STEPS.with(std::cell::Cell::get) - before, size as u64)
}

/// `tx` with one more input naming (not linking) `source`'s output `vout`.
fn naming(mut tx: Transaction, source: &Transaction, vout: u32) -> Transaction {
    let mut input = TransactionInput::new(source.txid(), vout);
    input.set_unlocking_script(UnlockingScript::new());
    tx.add_input(input).unwrap();
    tx
}

/// One proven P of `n` outputs, an unproven M spending each of them (one
/// input links P, the rest name it), and S spending M.
fn fan(n: u32) -> Transaction {
    let p = proven(800_000, 0xf4, n as usize);
    let m = (1..n).fold(spend(&[(p.clone(), 0)], 1), |m, vout| naming(m, &p, vout));
    spend(&[(m, 0)], 1)
}

/// One proven P of `n` outputs, `n` unproven transactions each spending one
/// of them, and S spending all `n`.
fn two_layer_fan(n: u32) -> Transaction {
    let p = proven(800_000, 0xf2, n as usize);
    let layer: Vec<(Transaction, u32)> = (0..n)
        .map(|vout| (spend(&[(p.clone(), vout)], 1), 0))
        .collect();
    spend(&layer, 1)
}

/// A raw transaction of the ambiguous 64-byte length (CVE-2017-12842)
/// spending `source`, its merkle path claiming `height`: the path is set
/// aside, so it is judged as unproven and proves no height.
fn set_aside(source: Transaction, height: u32) -> Transaction {
    let mut input = TransactionInput::with_source_transaction(source, 0);
    input.set_unlocking_script(UnlockingScript::new());
    let mut tx = Transaction::new();
    tx.add_input(input).unwrap();
    tx.add_output(TransactionOutput::new(
        900_000,
        LockingScript::from_hex("61616151").unwrap(),
    ))
    .unwrap();
    assert_eq!(tx.to_binary().len(), 64);
    tx.merkle_path = Some(MerklePath::from_coinbase_txid(tx.txid(), height));
    tx
}

/// One set-aside T over a proven P, an unproven M spending T's output at
/// each of its `n` inputs (one links T, the rest name it), and S spending M.
fn fan_over_a_set_aside_parent(n: u32) -> Transaction {
    let t = set_aside(proven(700_000, 0xe4, 1), 950_000);
    let m = (1..n).fold(spend(&[(t.clone(), 0)], 1), |m, _| naming(m, &t, 0));
    spend(&[(m, 0)], 1)
}

/// A stack of `k` diamonds over one proven root: each splits in two and
/// joins (one branch links the split, the other names it, so the owned tree
/// does not double at each level).
fn diamonds(k: usize) -> Transaction {
    let mut top = proven(800_000, 0xd1, 2);
    for _ in 0..k {
        let split = spend(&[(top, 0)], 2);
        let b = naming(spend(&[], 1), &split, 1);
        let a = spend(&[(split, 0)], 1);
        top = spend(&[(a, 0), (b, 0)], 2);
    }
    spend(&[(top, 0)], 1)
}

#[test]
fn the_floor_code_is_linear_on_a_fan_a_chain_and_diamonds_1793() {
    let mut shapes: Vec<(String, Transaction)> = [64u32, 256, 1_024]
        .into_iter()
        .map(|n| (format!("fan {n}"), fan(n)))
        .collect();
    let mut link = proven(800_000, 0xa1, 1);
    for _ in 0..512 {
        link = spend(&[(link, 0)], 1);
    }
    shapes.push(("chain 512".into(), link));
    // Each of the 256 transactions reads P's height: P's length is read once
    // a verification, not once a floor.
    shapes.push(("two-layer fan 256".into(), two_layer_fan(256)));
    shapes.push(("diamonds 128".into(), diamonds(128)));
    // A set-aside parent's absent height is kept as absent: its length is
    // read once, not at every input.
    shapes.push((
        "fan 1024 over a set-aside parent".into(),
        fan_over_a_set_aside_parent(1_024),
    ));
    for (name, tx) in &shapes {
        let (steps, size) = steps_on(tx);
        eprintln!("{name}: {steps} steps over {size} inputs and outputs");
        // The walk inside a floor read, or a length read at every input,
        // costs the square of the shape here.
        assert!(steps <= 3 * size, "{name}: {steps} steps over {size}");
    }
}

/// The verdict on a subject unlocking with `OP_2` a coin locked by `OP_2MUL`,
/// the coin spending a set-aside T (its path claiming a Chronicle height)
/// over a parent proven at `parent_height`, the tracker answering no tip.
fn verdict_behind_a_set_aside_parent(
    chain: &ChainParams,
    parent_height: u32,
) -> crate::Result<bool> {
    let t = set_aside(proven(parent_height, 0xc4, 1), chain.chronicle_height + 10);
    let mut coin = spend(&[(t, 0)], 0);
    coin.add_output(TransactionOutput::new(
        800_000,
        LockingScript::from_hex("8d").unwrap(),
    ))
    .unwrap();
    let mut input = TransactionInput::with_source_transaction(coin, 0);
    input.set_unlocking_script(UnlockingScript::from_hex("52").unwrap());
    let mut subject = Transaction::new();
    subject.add_input(input).unwrap();
    subject
        .add_output(TransactionOutput::new(
            700_000,
            LockingScript::from_hex("51").unwrap(),
        ))
        .unwrap();
    let tracker = AlwaysValidChainTracker::new(chain.chronicle_height + 200);
    futures::executor::block_on(subject.verify_with_chain_params(&tracker, None, None, chain))
}

#[test]
fn a_set_aside_ancestor_lends_its_descendants_no_proven_floor_1793() {
    // P proven below Chronicle, T of 64 bytes spending P with a path claiming
    // a Chronicle height, a coin locked by OP_2MUL spending T, and the subject
    // unlocking it with OP_2. T's path is set aside, so the coin's floor is
    // P's height and its era interval spans Chronicle's activation, where
    // OP_2MUL's verdict differs: the era is unsettled. Read from T's path, the
    // floor would be Chronicle's alone and the subject valid.
    let chain = ChainParams::mainnet();
    let verdict = verdict_behind_a_set_aside_parent(&chain, chain.genesis_height + 1_000);
    match verdict {
        Err(crate::Error::TransactionNotJudged {
            cause:
                NotJudgedCause::CoinEraUnsettled {
                    floor,
                    spend_height,
                },
            ..
        }) => {
            assert_eq!(
                floor,
                chain.genesis_height + 1_000,
                "the floor is P's height"
            );
            // The tracker answers no mining tip: the spend height is Chronicle's.
            assert_eq!(spend_height, chain.chronicle_height);
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_parent_proven_after_chronicle_behind_a_set_aside_transaction_settles_the_era_1793() {
    // The same shape with P proven after Chronicle: T proves no height and
    // lends none, so the coin's floor is P's height, its era interval lies
    // after Chronicle's activation, and the subject is valid there.
    let chain = ChainParams::mainnet();
    let verdict = verdict_behind_a_set_aside_parent(&chain, chain.chronicle_height + 10);
    assert_eq!(verdict, Ok(true), "{verdict:?}");
}

#[test]
fn a_proven_copy_of_a_source_wins_over_a_more_linked_unproven_copy_1793() {
    // P carried twice under one txid: B unproven, linking its source Q (an
    // unproven transaction naming a coin nobody carries), and A proven with
    // no link. A proof beats every link count, so the gather keeps A in either
    // order of meeting, and the verification stops at P's proof without
    // reading Q. Kept by link count, B would win and Q be judged.
    let mut q = Transaction::new();
    let mut input = TransactionInput::new("ee".repeat(32).parse().unwrap(), 0);
    input.set_unlocking_script(UnlockingScript::new());
    q.add_input(input).unwrap();
    q.add_output(TransactionOutput::new(
        1_000_000,
        LockingScript::from_hex("51").unwrap(),
    ))
    .unwrap();
    let b = spend(&[(q.clone(), 0)], 2);
    let mut a = naming(Transaction::new(), &q, 0);
    for output in b.outputs() {
        a.add_output(output.clone()).unwrap();
    }
    assert_eq!(a.id(), b.id());
    a.merkle_path = Some(MerklePath::from_coinbase_txid(a.txid(), 800_000));
    for (first, second) in [(&a, &b), (&b, &a)] {
        let subject = spend(&[(first.clone(), 0), (second.clone(), 1)], 1);
        let by_txid = subject.reachable_by_txid();
        assert!(
            by_txid[&a.id()].merkle_path.is_some(),
            "the proven copy is kept"
        );
    }
    let subject = spend(&[(a.clone(), 0), (b, 1)], 1);
    let verdict = futures::executor::block_on(subject.verify_with_chain_params(
        &AlwaysValidChainTracker::new(1_000_000),
        None,
        None,
        &ChainParams::mainnet(),
    ));
    assert_eq!(verdict, Ok(true), "{verdict:?}");
}
