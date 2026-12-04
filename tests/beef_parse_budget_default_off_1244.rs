//! With no budget set (the default), every in-memory reader door admits a large
//! honest bundle exactly as its plain sibling does, and does no extra scanning
//! (bsv-rs #1244). The default [`BeefParseBudget`] is unbounded, so nothing is
//! refused and no existing behaviour moves.
//!
//! Every fixture is built by this crate's own writers.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use bsv_rs::script::LockingScript;
use bsv_rs::transaction::{
    Beef, BeefParseBudget, MerklePath, Transaction, TransactionInput, TransactionOutput,
};

/// A proven transaction (a from-coinbase path proves its txid) with `extra`
/// further transactions merged beside it, and the subject's txid and bump.
fn honest_bundle(extra: u32) -> (Vec<u8>, bsv_rs::transaction::Txid, Vec<u8>) {
    let mut tx = Transaction::new();
    tx.add_input(TransactionInput::new("11".repeat(32).parse().unwrap(), 0))
        .unwrap();
    tx.add_output(TransactionOutput::new(1, LockingScript::new()))
        .unwrap();
    let subject = tx.txid();
    let path = MerklePath::from_coinbase_txid(subject, 800_000);
    let bump_bytes = path.to_binary().unwrap();

    let mut beef = Beef::new();
    beef.merge_bump(path);
    beef.merge_transaction(tx);
    for i in 0..extra {
        let mut other = Transaction::new();
        other
            .add_input(TransactionInput::new("22".repeat(32).parse().unwrap(), i))
            .unwrap();
        other
            .add_output(TransactionOutput::new(1, LockingScript::new()))
            .unwrap();
        beef.merge_transaction(other);
    }
    (beef.to_binary().unwrap(), subject, bump_bytes)
}

/// The large honest bundle is admitted through every in-memory door with the
/// default (unbounded) budget, each matching its plain sibling's verdict.
#[test]
fn a_large_honest_bundle_is_admitted_through_every_door_by_default_1244() {
    let (bytes, subject, bump_bytes) = honest_bundle(500);
    let off = BeefParseBudget::default();

    assert_eq!(
        Beef::from_binary(&bytes).is_ok(),
        Beef::from_binary_with_parse_budget(&bytes, &off).is_ok(),
    );
    assert!(
        Beef::from_binary_with_parse_budget(&bytes, &off).is_ok(),
        "the bundle is a valid BEEF, admitted by default"
    );

    assert_eq!(
        Transaction::from_beef(&bytes, Some(subject)).is_ok(),
        Transaction::from_beef_with_parse_budget(&bytes, Some(subject), &off).is_ok(),
    );
    assert_eq!(
        Transaction::from_beef_subject(&bytes, Some(subject)).is_ok(),
        Transaction::from_beef_subject_with_budget(&bytes, Some(subject), &off).is_ok(),
    );

    let subject_tx = Transaction::from_beef_subject(&bytes, Some(subject)).unwrap();
    let raw = subject_tx.to_binary();
    assert_eq!(
        Transaction::from_binary(&raw).is_ok(),
        Transaction::from_binary_with_parse_budget(&raw, &off).is_ok(),
    );

    assert_eq!(
        MerklePath::from_binary(&bump_bytes).is_ok(),
        MerklePath::from_binary_with_parse_budget(&bump_bytes, &off).is_ok(),
    );
    assert!(
        MerklePath::from_binary_with_parse_budget(&bump_bytes, &off).is_ok(),
        "the bump is valid, admitted by default"
    );
}

/// The atomic door admits an honest atomic bundle by default, matching its
/// plain sibling.
#[test]
fn the_atomic_door_admits_by_default_1244() {
    let mut tx = Transaction::new();
    tx.add_input(TransactionInput::new("33".repeat(32).parse().unwrap(), 0))
        .unwrap();
    tx.add_output(TransactionOutput::new(1, LockingScript::new()))
        .unwrap();
    let atomic = tx.to_atomic_beef(true).unwrap();
    let off = BeefParseBudget::default();
    assert_eq!(
        Transaction::from_atomic_beef(&atomic).is_ok(),
        Transaction::from_atomic_beef_with_parse_budget(&atomic, &off).is_ok(),
    );
    assert!(
        Transaction::from_atomic_beef_with_parse_budget(&atomic, &off).is_ok(),
        "the atomic bundle is admitted by default"
    );
}
