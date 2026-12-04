//! The opt-in parse-side struct-overhead budget (bsv-rs #1244): with a budget
//! set, a parse whose per-element struct overhead would cross it is refused
//! before the allocation, in a resource class of its own; with nothing set every
//! door reads a valid bundle of any size, exactly as the plain door does. The
//! budget is on the per-element struct overhead a parse adds, not a script's own
//! bytes, so a budget below an input's own size still admits a large
//! single-script output.
//!
//! Every fixture is built by this crate's own writers.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use bsv_rs::script::LockingScript;
use bsv_rs::transaction::{
    Beef, BeefParseBudget, MerkleHash, MerklePath, MerklePathLeaf, Transaction, TransactionInput,
    TransactionOutput,
};
use bsv_rs::{Error, Result};

fn is_resource_limit<T>(r: &Result<T>) -> bool {
    matches!(r, Err(Error::BeefResourceLimit(_)))
}

fn source_input() -> TransactionInput {
    TransactionInput::new("11".repeat(32).parse().unwrap(), 0)
}

/// A one-transaction BEEF whose transaction has `n` empty-script outputs: a
/// bundle whose per-element struct overhead grows with the output count while
/// its bytes stay small.
fn many_output_beef(n: u32) -> Vec<u8> {
    let mut tx = Transaction::new();
    tx.add_input(source_input()).unwrap();
    for _ in 0..n {
        tx.add_output(TransactionOutput::new(1, LockingScript::new()))
            .unwrap();
    }
    let mut beef = Beef::new();
    beef.merge_raw_tx(tx.to_binary(), None).unwrap();
    beef.to_binary().unwrap()
}

/// A one-transaction BEEF whose transaction has a single output of a large
/// locking script: its bytes are large but its per-element overhead is one
/// output's struct.
fn large_script_beef(script_bytes: usize) -> Vec<u8> {
    let script = LockingScript::from_hex(&"51".repeat(script_bytes)).unwrap();
    let mut tx = Transaction::new();
    tx.add_input(source_input()).unwrap();
    tx.add_output(TransactionOutput::new(1, script)).unwrap();
    let mut beef = Beef::new();
    beef.merge_raw_tx(tx.to_binary(), None).unwrap();
    beef.to_binary().unwrap()
}

/// The bytes of one BUMP of `n` hash leaves at level 0, written by the merkle
/// path writer. A wide level is not a valid tree, so the plain reader refuses
/// it; the point is the leaf count the pre-scan reads.
fn wide_bump_bytes(n: u64) -> Vec<u8> {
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

/// A valid single-leaf BUMP's bytes (a coinbase txid path).
fn valid_bump_bytes() -> Vec<u8> {
    MerklePath::from_coinbase_txid("22".repeat(32).parse().unwrap(), 800_000)
        .to_binary()
        .unwrap()
}

const MODEST_CAP: u64 = 64 * 1024;

/// A bundle of many tiny outputs is refused under a modest cap, in the resource
/// class of its own, before the reader builds the outputs.
#[test]
fn a_tiny_element_bundle_is_refused_under_a_modest_cap_1244() {
    let bytes = many_output_beef(20_000);
    let budget = BeefParseBudget::per_parse_bytes(Some(MODEST_CAP));
    let refused = Beef::from_binary_with_parse_budget(&bytes, &budget);
    assert!(
        is_resource_limit(&refused),
        "a bundle of many tiny outputs is refused under a modest cap"
    );
}

/// The same bundle is admitted with no cap set, by the default and the
/// unbounded budget alike, exactly as the plain door reads it.
#[test]
fn the_same_bundle_is_admitted_with_no_cap_set_1244() {
    let bytes = many_output_beef(20_000);
    let plain = Beef::from_binary(&bytes);
    assert!(plain.is_ok(), "the bundle is a valid BEEF");
    assert!(
        Beef::from_binary_with_parse_budget(&bytes, &BeefParseBudget::default()).is_ok(),
        "the default budget admits it"
    );
    assert!(
        Beef::from_binary_with_parse_budget(&bytes, &BeefParseBudget::unbounded()).is_ok(),
        "the unbounded budget admits it"
    );
}

/// A single large-script output is admitted under a cap far below its own bytes:
/// the budget counts the one output's struct overhead, not the script's bytes.
#[test]
fn a_large_script_output_is_admitted_under_a_cap_below_its_bytes_1244() {
    let script_bytes = 512 * 1024;
    let bytes = large_script_beef(script_bytes);
    assert!(
        bytes.len() > 2 * (MODEST_CAP as usize),
        "the fixture's bytes are well above the cap"
    );
    let budget = BeefParseBudget::per_parse_bytes(Some(MODEST_CAP));
    assert!(
        Beef::from_binary_with_parse_budget(&bytes, &budget).is_ok(),
        "a large single-script output is admitted under a cap below its bytes"
    );
}

/// A wide BUMP is refused under a modest cap at the standalone merkle-path door,
/// before the reader builds the leaves.
#[test]
fn a_wide_bump_is_refused_under_a_modest_cap_1244() {
    let bytes = wide_bump_bytes(6_000);
    let budget = BeefParseBudget::per_parse_bytes(Some(MODEST_CAP));
    let refused = MerklePath::from_binary_with_parse_budget(&bytes, &budget);
    assert!(
        is_resource_limit(&refused),
        "a wide BUMP is refused under a modest cap"
    );
}

/// The unbounded merkle-path door returns exactly what the plain door returns,
/// and never the resource decline: the default path is unchanged.
#[test]
fn the_unbounded_merkle_path_door_matches_the_plain_door_1244() {
    for bytes in [wide_bump_bytes(6_000), valid_bump_bytes()] {
        let plain = MerklePath::from_binary(&bytes);
        let unbounded =
            MerklePath::from_binary_with_parse_budget(&bytes, &BeefParseBudget::unbounded());
        assert_eq!(
            plain.is_ok(),
            unbounded.is_ok(),
            "the unbounded door matches the plain door's verdict"
        );
        assert!(
            !is_resource_limit(&unbounded),
            "the unbounded door never declines for the budget"
        );
    }
    // A valid BUMP is admitted under a generous cap.
    let valid = valid_bump_bytes();
    let generous = BeefParseBudget::per_parse_bytes(Some(16 * 1024 * 1024));
    assert!(
        MerklePath::from_binary_with_parse_budget(&valid, &generous).is_ok(),
        "a valid BUMP is admitted under a generous cap"
    );
}

/// The transaction and the four BEEF doors take a budget and, unbounded, read
/// the subject exactly as their plain siblings do.
#[test]
fn every_door_takes_a_budget_and_is_unchanged_unbounded_1244() {
    let bytes = large_script_beef(4096);
    let unbounded = BeefParseBudget::unbounded();

    let subject_plain = Transaction::from_beef_subject(&bytes, None);
    let subject_budget = Transaction::from_beef_subject_with_budget(&bytes, None, &unbounded);
    assert_eq!(subject_plain.is_ok(), subject_budget.is_ok());

    let beef_plain = Transaction::from_beef(&bytes, None);
    let beef_budget = Transaction::from_beef_with_parse_budget(&bytes, None, &unbounded);
    assert_eq!(beef_plain.is_ok(), beef_budget.is_ok());

    // A standalone raw transaction door.
    let mut tx = Transaction::new();
    tx.add_input(source_input()).unwrap();
    tx.add_output(TransactionOutput::new(1, LockingScript::new()))
        .unwrap();
    let raw = tx.to_binary();
    let raw_plain = Transaction::from_binary(&raw);
    let raw_budget = Transaction::from_binary_with_parse_budget(&raw, &unbounded);
    assert_eq!(raw_plain.is_ok(), raw_budget.is_ok());
}

/// A shared pool refuses a parse that would overdraw it and admits one that
/// fits, and the pool is whole again once each parse returns (a decline leaves
/// no partial state).
#[test]
fn a_shared_pool_bounds_a_parse_and_is_whole_after_it_1244() {
    let bytes = many_output_beef(20_000);

    let small = BeefParseBudget::shared(MODEST_CAP);
    assert!(
        is_resource_limit(&Beef::from_binary_with_parse_budget(&bytes, &small)),
        "a shared pool below the parse refuses it"
    );
    assert_eq!(
        small.remaining(),
        Some(MODEST_CAP),
        "the pool is whole again once the refused parse returns"
    );

    let large = BeefParseBudget::shared(64 * 1024 * 1024);
    assert!(
        Beef::from_binary_with_parse_budget(&bytes, &large).is_ok(),
        "a shared pool above the parse admits it"
    );
    assert_eq!(
        large.remaining(),
        Some(64 * 1024 * 1024),
        "the pool is whole again once the admitted parse returns"
    );
}
