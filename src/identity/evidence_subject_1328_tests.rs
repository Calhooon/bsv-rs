#![cfg(test)]
//! #1328: the evidence door's choice of its subject answers as it did before
//! the choice was read from the BEEF's shared subject rule. [`parse_evidence`]
//! is run over BEEFs this crate's writer made (a proven parent and a child
//! spending both of its outputs, as V2, V1 and Atomic, and an empty BEEF),
//! each cut at every length, each byte flipped two ways and one byte
//! appended, at three output indices and under an unbounded and a zero parse
//! budget; beside them a BEEF holding one txid alone, one of 257 txids and
//! bytes past the size bound. Each answer (the subject's bytes and id, or the
//! refusal's code and line) is a line, and the count and digest of the lines,
//! taken on the code before the change, are pinned: every refusal of the
//! door is reached, the empty BEEF's (`TransactionEvidence.ts:119`) and the
//! txid-only subject's (`:120-121`) among them.

use super::*;
use crate::primitives::{sha256, to_hex};
use crate::script::{LockingScript, UnlockingScript};
use crate::transaction::{BeefParseBudget, MerklePath, TransactionInput, TransactionOutput, Txid};

fn op_true() -> LockingScript {
    LockingScript::from_binary(&[0x51]).unwrap()
}

/// A proven parent of two outputs and a child spending both, linked.
fn child() -> Transaction {
    let mut parent = Transaction::new();
    let mut first = TransactionInput::new("22".repeat(32).parse().unwrap(), 0);
    first.unlocking_script = Some(UnlockingScript::from_binary(&[0x51]).unwrap());
    parent.add_input(first).unwrap();
    for amount in [1_000, 2_000] {
        parent
            .add_output(TransactionOutput::new(amount, op_true()))
            .unwrap();
    }
    parent.merkle_path = Some(MerklePath::from_coinbase_txid(parent.txid(), 800_000));
    let mut child = Transaction::new();
    for index in 0..2 {
        let mut input = TransactionInput::new(parent.txid(), index);
        input.source_transaction = Some(Box::new(parent.clone()));
        input.unlocking_script = Some(UnlockingScript::from_binary(&[0x52]).unwrap());
        child.add_input(input).unwrap();
    }
    for amount in [2_500, 400] {
        child
            .add_output(TransactionOutput::new(amount, op_true()))
            .unwrap();
    }
    child
}

/// The input, every prefix of it, every byte flipped, and one byte appended.
fn variants(bytes: &[u8]) -> Vec<Vec<u8>> {
    let mut all = vec![bytes.to_vec()];
    all.extend((0..bytes.len()).map(|len| bytes[..len].to_vec()));
    for at in 0..bytes.len() {
        for mask in [0x01, 0xff] {
            let mut flipped = bytes.to_vec();
            flipped[at] ^= mask;
            all.push(flipped);
        }
    }
    let mut longer = bytes.to_vec();
    longer.push(0);
    all.push(longer);
    all
}

fn answer(out: &mut Vec<String>, name: &str, at: usize, bytes: &[u8], index: u32, zero: bool) {
    let budget = if zero {
        BeefParseBudget::per_parse_bytes(Some(0))
    } else {
        BeefParseBudget::default()
    };
    let line = match parse_evidence(bytes, index, &budget) {
        Ok(subject) => format!("ok {} {}", subject.id(), to_hex(&subject.to_binary())),
        Err(refusal) => format!("err {refusal:?}"),
    };
    out.push(format!("{name} {at} {index} {zero} {line}"));
}

#[test]
fn the_evidence_doors_subject_answers_as_before_the_choice_was_shared_1328() {
    let child = child();
    let absent: Txid = "33".repeat(32).parse().unwrap();
    let mut txid_only = Beef::new();
    txid_only.merge_txid_only(absent);
    let mut many = Beef::new();
    for n in 0..=TRANSACTIONS {
        let mut wire = [0u8; 32];
        wire[..8].copy_from_slice(&(n as u64 + 1).to_le_bytes());
        many.merge_txid_only(Txid::from_wire_bytes(wire));
    }
    let mut out = Vec::new();
    for (name, bytes) in [
        ("v2", child.to_beef(false).unwrap()),
        ("v1", child.to_beef_v1(false).unwrap()),
        ("atomic", child.to_atomic_beef(false).unwrap()),
        ("empty", Beef::new().to_binary().unwrap()),
        ("txid-only", txid_only.to_binary().unwrap()),
    ] {
        for (at, input) in variants(&bytes).iter().enumerate() {
            for index in 0..3 {
                for zero in [false, true] {
                    answer(&mut out, name, at, input, index, zero);
                }
            }
        }
    }
    answer(&mut out, "many", 0, &many.to_binary().unwrap(), 0, false);
    answer(
        &mut out,
        "large",
        0,
        &vec![0; CANDIDATE_BYTES + 1],
        0,
        false,
    );
    let all = out.join("\n");
    for site in [
        ":101",
        ":104",
        ":116",
        ":117",
        ":119\"",
        ":120-121",
        ":126",
        "bsv-rs#1390",
    ] {
        assert!(all.contains(site), "the refusal at {site} is reached");
    }
    assert_eq!(
        (out.len(), to_hex(&sha256(all.as_bytes())).as_str()),
        (
            14_264,
            "28b84fbf3fcd6bf677a6d73549c7f52751ee7d53a33fbe5e4f554fd817ef5e5e"
        ),
        "the evidence door's answer moved"
    );
}
