#![cfg(test)]
//! The contacts manager reads a listed output's own id and output through the
//! subject door, never its input ancestry, so a listed source whose ancestry is
//! a pathological shared-parent fan-in (outside the fields the manager reads) no
//! longer re-materialises that ancestry: `listed_source` answers from the
//! subject alone where the former whole-BEEF link was refused by the #749 heap
//! bound (bsv-rs #749).

use super::*;
use crate::script::LockingScript;
use crate::transaction::{Beef, Transaction, TransactionInput, TransactionOutput};
use crate::wallet::{ListOutputsResult, Outpoint, ProtoWallet, WalletOutput};

fn op_true() -> LockingScript {
    LockingScript::from_binary(&[0x51]).unwrap()
}

/// A BEEF whose subject (the listed output's transaction) spends a shared
/// parent of 700 one-byte outputs 700 ways: linking its ancestry
/// re-materialises ~699 stubs of that parent, over the default #749 heap bound,
/// which the subject door never pays because it reads the subject alone. (The
/// fan-in that `tests/beef_link_heap_749c.rs` pins as refused under the default.)
fn listed_with_fanin_ancestry() -> (Vec<u8>, [u8; 32]) {
    let mut parent = Transaction::new();
    parent
        .add_input(TransactionInput::new("11".repeat(32).parse().unwrap(), 0))
        .unwrap();
    for _ in 0..700 {
        parent
            .add_output(TransactionOutput::new(1, op_true()))
            .unwrap();
    }
    let pid = parent.id();
    let mut child = Transaction::new();
    for k in 0..700 {
        child
            .add_input(TransactionInput::new(pid.parse().unwrap(), k))
            .unwrap();
    }
    child
        .add_output(TransactionOutput::new(1, op_true()))
        .unwrap();
    let cid = child.id();
    let mut beef = Beef::new();
    beef.merge_raw_tx(parent.to_binary(), None).unwrap();
    beef.merge_raw_tx(child.to_binary(), None).unwrap();
    let mut txid = [0u8; 32];
    txid.copy_from_slice(&crate::primitives::from_hex(&cid).unwrap());
    (beef.to_binary().unwrap(), txid)
}

#[test]
fn listed_source_reads_the_subject_alone_over_a_pathological_ancestry_749() {
    let (beef, txid) = listed_with_fanin_ancestry();
    let output = WalletOutput {
        satoshis: 1,
        locking_script: None,
        spendable: true,
        custom_instructions: None,
        tags: None,
        outpoint: Outpoint { txid, vout: 0 },
        labels: None,
    };
    let existing = ListOutputsResult {
        total_outputs: 1,
        beef: Some(beef),
        outputs: vec![output.clone()],
    };
    // The subject door reads the listed output without linking its ancestry, so
    // the pathological fan-in never trips the #749 heap bound. With the former
    // from_beef door, linking the fan-in is refused and this is an Err.
    let source = ContactsManager::<ProtoWallet>::listed_source(&existing, &output)
        .expect("the subject door reads the listed output over any ancestry");
    assert_eq!(source.satoshis, 1);
}
