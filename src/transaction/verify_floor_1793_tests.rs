#![cfg(test)]
//! #1793: the whole-transaction door finds each unproven transaction's proven
//! floor once a verification ([`Floors`]), where the walk it replaced read the
//! whole unproven ancestry at every input. The count [`floor_reads`] pins one
//! read per unproven transaction; on the tree's BEEF fixtures and a generated
//! set of small graphs [`Floors::of`] equals the walk on every transaction.
#![allow(clippy::unwrap_used, clippy::expect_used)] // #134: test code

use super::{proven_floor_walk, Floors, FLOOR_READS, FLOOR_STEPS};
use crate::block::ChainParams;
use crate::script::UnlockingScript;
use crate::transaction::beef_stream::proven_floor_1793_tests::{
    fixture_transactions, graph, proven, spend, Seeded,
};
use crate::transaction::{AlwaysValidChainTracker, Transaction, TransactionInput};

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
    shapes.push(("diamonds 128".into(), diamonds(128)));
    for (name, tx) in &shapes {
        let (steps, size) = steps_on(tx);
        eprintln!("{name}: {steps} steps over {size} inputs and outputs");
        // The walk inside a floor read, or a length read at every input,
        // costs the square of the shape here.
        assert!(steps <= 3 * size, "{name}: {steps} steps over {size}");
    }
}
