#![cfg(test)]
//! #1793: the whole-transaction door finds each unproven transaction's proven
//! floor once a verification ([`Floors`]), where the walk it replaced read the
//! whole unproven ancestry at every input. The count [`floor_reads`] pins one
//! read per unproven transaction; on the tree's BEEF fixtures and a generated
//! set of small graphs [`Floors::of`] equals the walk on every transaction.
#![allow(clippy::unwrap_used, clippy::expect_used)] // #134: test code

use super::{floor_reads, proven_floor_walk, Floors};
use crate::block::ChainParams;
use crate::transaction::beef_stream::proven_floor_1793_tests::{
    fixture_transactions, graph, proven, spend, Seeded,
};
use crate::transaction::{AlwaysValidChainTracker, Transaction};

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
