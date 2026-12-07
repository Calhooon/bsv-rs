//! #705: two survivors of the complete mutation run of 2026-12-02 in the
//! code-5 reader, pinned on its functions. No body reaches either through
//! `HttpWalletJson`: `is_review_body` admits only a code of 5, which
//! `safe_integer` always takes, and every `noSendChange` outpoint has passed
//! the result checks' `requireOutpoint` before `outpoint` reads it. Each is
//! the reference's rule (`Number.isSafeInteger`; `requireOutpoint`,
//! `WalletResultValidation.ts:1430-1441` at `ts-stack@edf6e03`) on a value
//! read as given.
#![cfg(test)]

use super::{outpoint, safe_integer};
use serde_json::json;

#[test]
fn a_code_is_a_safe_integer_or_no_code_705() {
    for (value, safe) in [
        (json!(5), true),
        (json!(5.0), true),
        (json!(-9_007_199_254_740_991_i64), true),
        (json!(5.5), false),
        (json!(9_007_199_254_740_992.0), false),
        (json!(1e300), false),
        (json!("5"), false),
    ] {
        assert_eq!(safe_integer(Some(&value)), safe, "{value}");
    }
    assert!(!safe_integer(None));
}

#[test]
fn an_outpoint_index_is_canonical_decimal_digits_705() {
    let txid = "33".repeat(32);
    for index in ["+1", "01", "00", "1a", ""] {
        let text = json!(format!("{txid}.{index}"));
        let refused = outpoint(&text, "createAction", "noSendChange[0]").unwrap_err();
        assert_eq!(
            refused.to_string(),
            crate::Error::WalletError(
                "Invalid createAction result noSendChange[0]: expected a canonical transaction \
                 outpoint"
                    .into()
            )
            .to_string(),
            "{index:?}"
        );
    }
    let read = outpoint(
        &json!(format!("{txid}.10")),
        "createAction",
        "noSendChange[0]",
    )
    .unwrap();
    assert_eq!(read.vout, 10);
}

/// The internalize review path reads the remittance's Atomic BEEF (a
/// counterparty transaction the caller passed to internalize) under the
/// configured parse budget (bsv-rs#1244): a disproportionate BEEF is parsed
/// under an unbounded budget (its subject read, then the body refused for its
/// members) and declined under a budget below its per-element overhead, the
/// decline its own answer before the subject is found, never a txid refusal
/// (bsv-rs#1390). RED without the budget (the parse through the plain
/// `Beef::from_binary`), and RED without the decline distinction.
#[test]
fn the_internalize_review_reads_the_remittance_beef_under_its_budget_1390() {
    use crate::transaction::{
        Beef, BeefParseBudget, Transaction, TransactionInput, TransactionOutput, Txid,
    };
    let mut tx = Transaction::new();
    tx.add_input(TransactionInput::new("11".repeat(32).parse().unwrap(), 0))
        .unwrap();
    tx.add_output(TransactionOutput::new(
        1,
        crate::script::LockingScript::from_hex("51").unwrap(),
    ))
    .unwrap();
    for _ in 0..4000 {
        tx.add_output(TransactionOutput::new(
            1,
            crate::script::LockingScript::new(),
        ))
        .unwrap();
    }
    let txid: Txid = tx.id().parse().unwrap();
    let mut beef = Beef::new();
    beef.merge_raw_tx(tx.to_binary(), None).unwrap();
    let atomic = beef.to_binary_atomic(txid).unwrap();

    let data: serde_json::Map<String, serde_json::Value> = serde_json::from_value(json!({
        "isError": true,
        "code": 5,
        "sendWithResults": [],
        "txid": txid.to_string(),
        "reviewActionResults": [],
    }))
    .unwrap();

    let low = super::internalize_members(
        &data,
        &atomic,
        &BeefParseBudget::per_parse_bytes(Some(4 * 1024)),
    );
    let unbounded = super::internalize_members(&data, &atomic, &BeefParseBudget::unbounded());
    // Under the low budget the parse declines, so the subject is not found and
    // the body is refused for its txid; under the unbounded budget the subject
    // is read and the body is judged further. The two differ, so the budget
    // (not another check) decided.
    assert!(
        matches!(low, Err(ref e) if e.is_decline()),
        "the low budget declines the remittance BEEF as its own answer: {low:?}"
    );
    assert_ne!(
        format!("{low:?}"),
        format!("{unbounded:?}"),
        "the parse budget decides whether the remittance BEEF is read"
    );
}

/// A review-action-result's competing BEEF (the wallet's answer) is read under
/// the configured parse budget (bsv-rs#1390): a double-spend result whose
/// competing BEEF is disproportionate is read under an unbounded budget and
/// declined under a budget below the BEEF's per-element overhead, the decline
/// its own answer, never read as a malformed `competingBeef` member; an honest
/// competing BEEF is read under either. RED without the budget (the parse
/// through the plain `Beef::from_binary`), and RED without the decline
/// distinction.
#[test]
fn a_review_action_result_reads_the_competing_beef_under_its_budget_1390() {
    use crate::primitives::SeededHashSet;
    use crate::script::LockingScript;
    use crate::transaction::{
        Beef, BeefParseBudget, Transaction, TransactionInput, TransactionOutput,
    };
    use serde_json::Value;

    // A competing transaction with `extra` further empty-script outputs, and a
    // BEEF that holds it: its per-element struct overhead grows with the count
    // while its wire stays small.
    fn competing(extra: u32) -> (Vec<u8>, String) {
        let mut tx = Transaction::new();
        tx.add_input(TransactionInput::new("22".repeat(32).parse().unwrap(), 0))
            .unwrap();
        tx.add_output(TransactionOutput::new(
            1,
            LockingScript::from_hex("51").unwrap(),
        ))
        .unwrap();
        for _ in 0..extra {
            tx.add_output(TransactionOutput::new(1, LockingScript::new()))
                .unwrap();
        }
        let txid = tx.id();
        let mut beef = Beef::new();
        beef.merge_raw_tx(tx.to_binary(), None).unwrap();
        (beef.to_binary().unwrap(), txid)
    }

    let action_txid = "aa".repeat(32);
    let bytes_value = |bytes: &[u8]| Value::Array(bytes.iter().map(|&b| json!(b)).collect());
    let item = |beef: &[u8], competing_txid: &str| {
        json!({
            "txid": action_txid,
            "status": "doubleSpend",
            "competingTxs": [competing_txid],
            "competingBeef": bytes_value(beef),
        })
    };
    let judge = |beef: &[u8], competing_txid: &str, budget: &BeefParseBudget| {
        let allowed: SeededHashSet<String> = std::iter::once(action_txid.clone()).collect();
        let mut reviewed = SeededHashSet::default();
        super::review_action_result(
            0,
            &item(beef, competing_txid),
            &allowed,
            &mut reviewed,
            budget,
        )
    };
    let low = BeefParseBudget::per_parse_bytes(Some(4 * 1024));

    let (big, big_txid) = competing(4000);
    assert!(
        judge(&big, &big_txid, &BeefParseBudget::unbounded()).is_ok(),
        "an unbounded budget reads the competing BEEF"
    );
    let refused = judge(&big, &big_txid, &low).unwrap_err();
    assert!(
        refused.is_decline(),
        "a budget below the BEEF's per-element overhead declines as its own answer, not a malformed competingBeef: {refused}"
    );
    assert!(
        !refused.to_string().contains("competingBeef"),
        "the decline is not read as a malformed competingBeef member: {refused}"
    );

    let (honest, honest_txid) = competing(0);
    assert!(
        judge(&honest, &honest_txid, &low).is_ok(),
        "an honest competing BEEF is read under the low budget too"
    );
}
