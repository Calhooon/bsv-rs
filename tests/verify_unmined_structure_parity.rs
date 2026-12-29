//! `Transaction::verify` and its work-budget and chain-parameter siblings agree
//! with the references (`ts-stack@edf6e03` `@bsv/sdk`, `go-sdk@2ca481c`) and with
//! this crate's own mining-path and streaming checks on a class of unproven
//! transaction they reject before the fee and the scripts. Fixtures are built by
//! this crate's own writer, so they cannot drift from the wire format.
#![cfg(feature = "transaction")]

use bsv_rs::primitives::PrivateKey;
use bsv_rs::script::template::SignOutputs;
use bsv_rs::script::templates::P2PKH;
use bsv_rs::script::{Script, ScriptTemplate, UnlockingScript};
use bsv_rs::transaction::{
    Beef, ChainTracker, MerklePath, MockChainTracker, Transaction, TransactionInput,
    TransactionOutput,
};
use bsv_rs::Error;

/// Builds `(beef, subject_txid)`: a proven 1-satoshi P2PKH funding output and a
/// signed unproven spend with `inputs` inputs and one output paying `payout`.
/// Every input's script is signed valid, so only the structure or the value
/// judgment can refuse the spend.
async fn proven_funding_and_spend(inputs: usize, payout: u64) -> (Vec<u8>, String) {
    let key = PrivateKey::random();
    let lock = P2PKH::new().lock(&key.public_key().hash160()).unwrap();

    // A proven, non-coinbase funding transaction with one 1-satoshi output.
    let mut funding = Transaction::new();
    funding.inputs_mut().push(TransactionInput {
        source_txid: Some("aa".repeat(32).parse().unwrap()),
        source_output_index: 0,
        unlocking_script: Some(UnlockingScript::from_script(Script::new())),
        ..Default::default()
    });
    funding
        .outputs_mut()
        .push(TransactionOutput::new(1, lock.clone()));
    let funding_txid = funding.id();
    funding.merkle_path = Some(MerklePath::from_coinbase_txid(
        funding_txid.parse().unwrap(),
        800_000,
    ));

    let mut spend = Transaction::new();
    for _ in 0..inputs {
        spend
            .add_input_from_tx(
                funding.clone(),
                0,
                P2PKH::unlock(&key, SignOutputs::All, false),
            )
            .unwrap();
    }
    spend
        .outputs_mut()
        .push(TransactionOutput::new(payout, lock));
    spend.sign().await.unwrap();
    let txid = spend.id();
    (spend.to_beef(false).unwrap(), txid)
}

/// The tip 100 blocks over the proof's height, so the offset-0 proof is deep
/// enough to count (the reference's `MerklePath.verify`, #734).
fn tracker() -> impl ChainTracker {
    MockChainTracker::always_valid(800_100)
}

fn refusal_names_the_structure_check(result: &bsv_rs::Result<bool>) -> bool {
    matches!(result, Err(Error::TransactionError(msg)) if msg.contains("more than once"))
}

#[tokio::test]
async fn verify_refuses_the_unproven_bundle_the_references_reject() {
    let (beef, txid) = proven_funding_and_spend(2, 2).await;
    let parsed = Transaction::from_beef(&beef, Some(txid.parse().unwrap())).unwrap();
    let result = parsed.verify(&tracker(), None, None).await;
    assert!(
        refusal_names_the_structure_check(&result),
        "expected the reference's structure refusal, got {result:?}"
    );
}

#[tokio::test]
async fn the_reference_refusal_does_not_hinge_on_the_output_amount() {
    // The references refuse this bundle before the value judgment, so a payout
    // equal to one input's value is still refused.
    let (beef, txid) = proven_funding_and_spend(2, 1).await;
    let parsed = Transaction::from_beef(&beef, Some(txid.parse().unwrap())).unwrap();
    let result = parsed.verify(&tracker(), None, None).await;
    assert!(
        refusal_names_the_structure_check(&result),
        "expected the reference's structure refusal, got {result:?}"
    );
}

#[tokio::test]
async fn an_ordinary_valid_spend_still_verifies() {
    let (beef, txid) = proven_funding_and_spend(1, 1).await;
    let parsed = Transaction::from_beef(&beef, Some(txid.parse().unwrap())).unwrap();
    let result = parsed.verify(&tracker(), None, None).await;
    assert!(
        matches!(result, Ok(true)),
        "a valid spend must verify, got {result:?}"
    );
}

#[tokio::test]
async fn the_streaming_verifier_refuses_the_same_bundle() {
    // `Beef::verify_valid` runs the streaming reader's rules, which already
    // refuse this bundle; pinned so the two doors stay in step.
    let (beef, _txid) = proven_funding_and_spend(2, 2).await;
    let mut b = Beef::from_binary(&beef).unwrap();
    assert!(
        !b.verify_valid(true).valid,
        "the streaming verifier must refuse this bundle"
    );
}
