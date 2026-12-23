//! `Transaction::verify` answers a chunk-materialisation decline in its
//! decline class, never as an invalid script: a caller's `memory_limit`
//! bounds the chunk headers of the scripts a verify materialises, beside
//! everything else the run holds, and a locking script of more chunks than
//! that is declined before it is judged; with none set the budget is
//! 32,000,000 bytes (GHSA-752g-c73c-cpq3).
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code

use bsv_rs::script::{LockingScript, ScriptResource, UnlockingScript};
use bsv_rs::transaction::{
    MerklePath, MockChainTracker, Transaction, TransactionInput, TransactionOutput,
};
use bsv_rs::Error;

/// A proven parent locked by `lock`, and a child spending its output 0 with
/// `OP_1`.
fn child_of(lock: &[u8]) -> Transaction {
    let mut parent = Transaction::new();
    let mut funding = TransactionInput::new("aa".repeat(32).parse().unwrap(), 0);
    funding.unlocking_script = Some(UnlockingScript::new());
    parent.inputs_mut().push(funding);
    parent.outputs_mut().push(TransactionOutput::new(
        1_000,
        LockingScript::from_binary(lock).unwrap(),
    ));
    parent.merkle_path = Some(MerklePath::from_coinbase_txid(parent.txid(), 800_000));

    let mut input = TransactionInput::new(parent.txid(), 0);
    input.unlocking_script = Some(UnlockingScript::from_binary(&[0x51]).unwrap());
    input.source_transaction = Some(Box::new(parent));
    let mut child = Transaction::new();
    child.inputs_mut().push(input);
    child.outputs_mut().push(TransactionOutput::new(
        900,
        LockingScript::from_binary(&[0x51]).unwrap(),
    ));
    child
}

fn verify(tx: &Transaction, memory_limit: Option<usize>) -> Result<bool, Error> {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(tx.verify(&MockChainTracker::always_valid(800_100), None, memory_limit))
}

#[test]
fn transaction_verify_answers_a_chunk_decline_as_declined() {
    // OP_NOP x 2.1M: past 32,000,000 bytes native and on wasm32.
    let lock = vec![0x61u8; 2_100_000];
    for (named, budget) in [(Some(1_000), 1_000), (None, 32_000_000)] {
        match verify(&child_of(&lock), named) {
            Err(Error::ScriptEvaluationDeclined {
                input_index, limit, ..
            }) => {
                assert_eq!(input_index, 0);
                assert_eq!(limit.resource, ScriptResource::ElementSize);
                assert_eq!(limit.limit, budget, "the budget is the caller's figure");
            }
            other => panic!("expected a decline, got {other:?}"),
        }
    }
    // Under a budget that holds it the same transaction is judged: valid.
    assert_eq!(verify(&child_of(&lock), Some(usize::MAX)), Ok(true));
}
