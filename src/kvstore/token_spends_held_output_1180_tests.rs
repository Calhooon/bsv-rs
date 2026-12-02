//! A token spend signed over an input that holds its spent output aside signs
//! as the same input linked to its source transaction (#1180).
#![cfg(test)]
#![allow(clippy::unwrap_used)] // Test assertions.

use super::SigningProtocol;
use crate::primitives::PrivateKey;
use crate::script::templates::P2PKH;
use crate::script::{LockingScript, ScriptTemplate};
use crate::transaction::{Transaction, TransactionInput, TransactionOutput};
use crate::wallet::{Counterparty, ProtoWallet, Protocol, SecurityLevel};

fn spend(input: TransactionInput, lock: LockingScript) -> Transaction {
    let mut tx = Transaction::new();
    tx.add_input(input).unwrap();
    tx.add_output(TransactionOutput::new(900, lock)).unwrap();
    tx
}

#[tokio::test]
async fn a_held_spent_output_signs_as_a_linked_source_output_1180() {
    let key = PrivateKey::from_hex(&"11".repeat(32)).unwrap();
    let lock = P2PKH::new().lock(&key.public_key().hash160()).unwrap();
    let mut parent = Transaction::new();
    parent
        .add_output(TransactionOutput::new(1_000, lock.clone()))
        .unwrap();
    let linked = TransactionInput::with_source_transaction(parent.clone(), 0);
    let mut held = TransactionInput::new(parent.txid(), 0);
    held.set_source_output(TransactionOutput::new(1_000, lock.clone()));
    let protocol = SigningProtocol {
        protocol: Protocol::new(SecurityLevel::App, "kvstore"),
        key_id: "1".into(),
        counterparty: Counterparty::Self_,
    };
    let wallet = ProtoWallet::new(Some(key));
    let a = protocol
        .sign(&wallet, &spend(linked, lock.clone()), 0, None)
        .await
        .unwrap();
    let b = protocol
        .sign(&wallet, &spend(held, lock), 0, None)
        .await
        .unwrap();
    assert_eq!(a, b);
    assert_eq!(a.last(), Some(&0x41), "SIGHASH_ALL | FORKID");
    assert!(a.len() > 70, "a whole signature push");
}
