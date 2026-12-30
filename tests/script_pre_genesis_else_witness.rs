//! A second `OP_ELSE` for one `OP_IF` is judged by the spent coin's era at the
//! default doors that prove a coin's height (`Transaction::verify` and the
//! streaming reader; GHSA-h4m7-c6p8-725m).
//!
//! The node gates `SCRIPT_ERR_UNBALANCED_CONDITIONAL` for a second `OP_ELSE` on
//! `utxo_after_genesis` (bitcoin-sv v1.2.3 `6504a3af`
//! `src/script/interpreter.cpp:827-830`, read at `:411`;
//! `conditional_tracker.cpp:51-55`): a coin created before Genesis may hold any
//! number, a coin from Genesis on at most one.
//!
//! Each case carries the recorded block-path verdict of the judge
//! (`bsv-script-lean` `bsvs eval`, `spec@387dab35`; the forge-oracle
//! `check_script` evaluator) from `tests/vectors/pre_genesis_else_witness.json`,
//! so this test needs no judge present. `before` holds a coin below mainnet's
//! Genesis height whose conditional the judge accepts; `at` holds the same
//! scripts on a coin at Genesis height, which the judge refuses; `control`
//! holds a conditional with a construct a coin before Genesis refuses, which
//! the pre-Genesis re-check keeps refused.
//!
//! Each spend is built through this crate's own writer: a parent proven at the
//! coin's height and an unproven child spending it, read at a tip whose next
//! block is 900,100 and whose Genesis height is mainnet's.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::Cursor;

use bsv_rs::script::{LockingScript, UnlockingScript};
use bsv_rs::transaction::beef_stream::ChainTip;
use bsv_rs::transaction::{
    verify_stream, verify_stream_two_pass, MerklePath, MockChainTracker, Transaction,
    TransactionInput, TransactionOutput, Verdict, WorkBudget,
};

const NEXT_BLOCK: u32 = 900_100;
const COIN_VALUE: u64 = 10_000;

fn hexb(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn parent(lock: &[u8], height: u32) -> Transaction {
    let mut tx = Transaction::new();
    let mut input = TransactionInput::new("ab".repeat(32).parse().unwrap(), 0);
    // A proven parent off exactly 64 bytes (a 64-byte entry is judged unproven,
    // CVE-2017-12842); a proven entry's input script is never executed.
    let unlocking = if 60 + lock.len() == 64 {
        vec![0x00]
    } else {
        Vec::new()
    };
    input.set_unlocking_script(UnlockingScript::from_binary(&unlocking).unwrap());
    tx.add_input(input).unwrap();
    tx.add_output(TransactionOutput::new(
        COIN_VALUE,
        LockingScript::from_binary(lock).unwrap(),
    ))
    .unwrap();
    tx.merkle_path = Some(MerklePath::from_coinbase_txid(tx.txid(), height));
    tx
}

fn spend(lock: &[u8], unlock: &[u8], version: u32, coin_height: u32) -> Transaction {
    let coin = parent(lock, coin_height);
    let mut tx = Transaction::new();
    tx.set_version(version);
    let mut input = TransactionInput::with_source_transaction(coin, 0);
    input.sequence = 0xffff_ffff;
    input.set_unlocking_script(UnlockingScript::from_binary(unlock).unwrap());
    tx.add_input(input).unwrap();
    tx.add_output(TransactionOutput::new(
        9_000,
        LockingScript::from_binary(&[0x51]).unwrap(),
    ))
    .unwrap();
    tx
}

fn tracker(tx: &Transaction) -> MockChainTracker {
    let mut p = tx.inputs()[0].source_transaction.as_ref().unwrap();
    while p.merkle_path.is_none() {
        p = p.inputs()[0].source_transaction.as_ref().unwrap();
    }
    let proof = p.merkle_path.as_ref().unwrap();
    let mut t = MockChainTracker::new(NEXT_BLOCK - 1)
        .with_mining_tip(Some(ChainTip::new(NEXT_BLOCK - 1, 1_700_000_000)));
    t.add_root(
        proof.block_height,
        proof.compute_root(Some(p.txid())).unwrap().to_string(),
    );
    t
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Answer {
    Valid,
    Refused,
    Other,
}

fn stream(verdict: &Verdict, tx: &Transaction) -> Answer {
    match verdict {
        Verdict::Valid { .. } => Answer::Valid,
        Verdict::SpendRefused { txid, .. } if *txid == tx.hash() => Answer::Refused,
        _ => Answer::Other,
    }
}

fn whole(result: bsv_rs::Result<bool>) -> Answer {
    match result {
        Ok(true) => Answer::Valid,
        Ok(false) => Answer::Other,
        Err(bsv_rs::Error::TransactionError(t))
            if t.starts_with("Script validation failed for input 0: ") =>
        {
            Answer::Refused
        }
        Err(_) => Answer::Other,
    }
}

/// The verdict of each default door that proves a coin's height on `tx`: the
/// whole-transaction verifier and its budgeted forms, and the streaming reader.
async fn doors(tx: &Transaction) -> Vec<(&'static str, Answer)> {
    let headers = tracker(tx);
    let verify = whole(tx.verify(&headers, None, None).await);
    let budget_input = whole(
        tx.verify_with_work_budget(&headers, None, None, Some(u64::MAX))
            .await,
    );
    let budgets = whole(
        tx.verify_with_work_budgets(&headers, None, None, WorkBudget::new())
            .await,
    );
    let beef = tx.to_beef(false).unwrap();
    let one_shot = stream(&verify_stream(beef.as_slice(), &headers, None).unwrap(), tx);
    let two_pass = stream(
        &verify_stream_two_pass(Cursor::new(&beef), &headers, None).unwrap(),
        tx,
    );
    vec![
        ("verify", verify),
        ("verify_with_work_budget", budget_input),
        ("verify_with_work_budgets", budgets),
        ("verify_stream", one_shot),
        ("verify_stream_two_pass", two_pass),
    ]
}

struct Case {
    group: String,
    lock: Vec<u8>,
    unlock: Vec<u8>,
    version: u32,
    coin_height: u32,
    want: Answer,
}

/// The recorded cases of a group, the judge's block verdict mapped to the
/// answer each default door must give.
fn cases(group: &str) -> Vec<Case> {
    let raw = include_str!("vectors/pre_genesis_else_witness.json");
    let v: serde_json::Value = serde_json::from_str(raw).unwrap();
    v["cases"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["group"] == group)
        .map(|c| Case {
            group: c["group"].as_str().unwrap().to_string(),
            lock: hexb(c["lock"].as_str().unwrap()),
            unlock: hexb(c["unlock"].as_str().unwrap()),
            version: u32::try_from(c["version"].as_u64().unwrap()).unwrap(),
            coin_height: u32::try_from(c["coin_height"].as_u64().unwrap()).unwrap(),
            want: if c["block"] == "valid" {
                Answer::Valid
            } else {
                Answer::Refused
            },
        })
        .collect()
}

async fn check(group: &str) {
    let rows = cases(group);
    assert!(!rows.is_empty(), "no {group} cases in the vector");
    let mut wrong = Vec::new();
    for case in &rows {
        let tx = spend(&case.lock, &case.unlock, case.version, case.coin_height);
        for (door, answer) in doors(&tx).await {
            if answer != case.want {
                wrong.push(format!(
                    "{} v{} {}/{} through {door}: {answer:?}, want {:?}",
                    case.group,
                    case.version,
                    hex_str(&case.lock),
                    hex_str(&case.unlock),
                    case.want,
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

fn hex_str(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[tokio::test]
async fn a_coin_before_genesis_allows_a_second_op_else_at_the_height_proving_default_doors() {
    check("before").await;
}

#[tokio::test]
async fn a_coin_from_genesis_refuses_a_second_op_else_at_the_height_proving_default_doors() {
    // A control: the gate is the coin's era, not the crate's mode. Green with
    // and without the source change.
    check("at").await;
}

#[tokio::test]
async fn the_pre_genesis_recheck_refuses_a_conditional_a_coin_before_genesis_refuses() {
    // A control: a conditional carrying a construct a coin before Genesis
    // refuses is refused at the default doors. Green with and without the
    // source change.
    check("control").await;
}
