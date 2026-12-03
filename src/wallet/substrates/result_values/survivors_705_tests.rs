//! #705: survivors of the complete mutation run of 2026-12-02 (`nightly.yml`
//! run 46886154726 at `6d0e5577`) that no answer reaches through
//! `HttpWalletJson`, pinned on the functions themselves.
//!
//! `action_binding::sign`'s spend keys and scripts: the client builds the
//! request from `SignActionArgs`, whose spends are keyed by a `u32` and carry
//! bytes, so its text is always a canonical index and even-length hex; the
//! guards are the reference's (`WalletResultValidation.ts:1208-1225` (with `hex`, :917-925) at
//! `ts-stack@edf6e03`) on a request it reads as given. `beef::parse`'s count
//! bounds: every caller reads any refusal of the parse in one sentence, so
//! each bound is pinned as the early refusal it is (this crate's own bound: the reference's
//! `WalletResultBEEF.ts` reads each element and refuses at the underflow, `#take`, :13-19 at
//! `ts-stack@edf6e03`), against the reader's own underflow past it. `scalars::linkage`'s
//! counterparty: the counterparty linkage request carries a key, never `self`
//! or `anyone`, whose acceptance is the specific linkage's alone.
#![cfg(test)]

use super::beef::{self, parse, Input, Transaction};
use super::{action_binding, bytes, record, scalars};
use crate::Error;
use serde_json::{json, value::RawValue};

fn one_input(script: &[u8]) -> Transaction {
    Transaction {
        txid: "11".repeat(32),
        version: 1,
        inputs: vec![Input {
            txid: "22".repeat(32),
            index: 0,
            script: script.to_vec(),
            sequence: u32::MAX,
            satoshis: None,
        }],
        outputs: Vec::new(),
        lock_time: 0,
    }
}

fn words(answer: crate::Result<()>) -> String {
    match answer {
        Err(Error::WalletError(words)) => words,
        other => panic!("expected a WalletError, got {other:?}"),
    }
}

#[test]
fn a_spend_key_that_is_no_canonical_index_is_refused_705() {
    let tx = one_input(&[0x51]);
    for key in ["01", "00", "+0", "x", ""] {
        let request = json!({ "spends": { key: { "unlockingScript": "51" } } });
        assert_eq!(
            words(action_binding::sign(&tx, "signAction", &request)),
            format!(
                "Invalid signAction result request.spends.{key}: expected a canonical input index"
            ),
            "{key:?}"
        );
    }
    let request = json!({ "spends": { "0": { "unlockingScript": "51" } } });
    action_binding::sign(&tx, "signAction", &request).unwrap();
}

#[test]
fn a_spend_script_that_is_no_even_length_hex_is_refused_705() {
    let tx = one_input(&[0x51]);
    for script in ["zz", "515", "5g"] {
        let request = json!({ "spends": { "0": { "unlockingScript": script } } });
        assert_eq!(
            words(action_binding::sign(&tx, "signAction", &request)),
            "Invalid signAction result request.spends.0.unlockingScript: expected an \
             even-length hex string",
            "{script:?}"
        );
    }
}

const V1: [u8; 4] = [0x01, 0x00, 0xbe, 0xef];

fn beef_of(body: &[u8]) -> Vec<u8> {
    [&V1[..], body].concat()
}

fn early(bytes: &[u8]) -> bool {
    match parse(bytes) {
        Err(Error::WalletError(words)) => words == "invalid result BEEF",
        Err(Error::ReaderUnderflow { .. }) => false,
        Err(other) => panic!("unexpected refusal {other:?}"),
        Ok(_) => panic!("parsed"),
    }
}

/// A V1 BEEF of no BUMP and one transaction whose bytes after its version
/// are `rest`.
fn one_transaction(rest: &[u8]) -> Vec<u8> {
    beef_of(&[&[0x00, 0x01][..], &[1, 0, 0, 0], rest].concat())
}

fn input_bytes() -> Vec<u8> {
    [&[0u8; 36][..], &[0x00], &[0xff; 4]].concat()
}

#[test]
fn an_input_count_past_the_bytes_left_is_refused_before_any_input_is_read_705() {
    // One input needs 41 bytes; 40 are left.
    assert!(early(&one_transaction(&[&[0x01][..], &[0u8; 40]].concat())));
}

#[test]
fn an_output_count_past_the_bytes_left_is_refused_before_any_output_is_read_705() {
    // One output needs 9 bytes; 8 are left.
    let rest = [&[0x01][..], &input_bytes(), &[0x01], &[0u8; 8]].concat();
    assert!(early(&one_transaction(&rest)));
}

#[test]
fn a_leaf_count_past_the_bytes_left_is_refused_before_any_leaf_is_read_705() {
    // One BUMP of height 1 whose level claims one leaf, a leaf needing two
    // bytes; one is left.
    assert!(early(&beef_of(&[0x01, 0x00, 0x01, 0x01, 0x00])));
}

#[test]
fn a_bump_count_is_judged_against_the_bytes_left_705() {
    // Three BUMPs claimed over two bytes: refused before a BUMP is read.
    assert!(early(&beef_of(&[0x03, 0x00, 0x01])));
    // Two over two: no early refusal, the second byte's level unread.
    assert!(!early(&beef_of(&[0x02, 0x00, 0x01])));
}

#[test]
fn every_count_bound_passes_what_it_bounds_705() {
    // The control: a transaction of one input and one output, its lock time
    // and its no-BUMP byte, framed whole, parses.
    let rest = [
        &[0x01][..],
        &input_bytes(),
        &[0x01],
        &[0u8; 8],
        &[0x00],
        &[0u8; 4],
        &[0x00],
    ]
    .concat();
    let envelope = parse(&one_transaction(&rest)).unwrap();
    assert_eq!(envelope.transactions.len(), 1);
    let tx: &beef::Transaction = envelope.transactions[0].as_ref().unwrap();
    assert_eq!((tx.inputs.len(), tx.outputs.len()), (1, 1));
}

#[test]
fn a_counterparty_linkage_answers_the_requested_key_not_self_705() {
    let body = r#"{"prover":"02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9","verifier":"02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5","counterparty":"0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798","revelationTime":"2026-10-19T00:00:00.000Z","encryptedLinkage":[1,2,3,4,5,6,7,8],"encryptedLinkageProof":[8,7,6,5,4,3,2,1]}"#;
    let raw: &RawValue = serde_json::from_str(body).unwrap();
    let call = "revealCounterpartyKeyLinkage";
    let result = record(Some(raw), call, "value").unwrap();
    let fields = bytes::Fields::default();
    for counterparty in ["self", "anyone"] {
        let request = json!({ "counterparty": counterparty });
        assert_eq!(
            words(scalars::linkage(&result, call, &request, &fields)),
            "Invalid revealCounterpartyKeyLinkage result counterparty: expected the requested \
             counterparty",
            "{counterparty}"
        );
    }
    let request = json!({ "counterparty": "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798" });
    scalars::linkage(&result, call, &request, &fields).unwrap();
}
