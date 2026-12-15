//! #816: `Transaction::sign` drives a wallet-aware PushDrop unlock.
//! `PushDrop::unlock_with_owned_wallet` returns a `ScriptTemplateUnlock`
//! whose signature is awaited, so an input carries it as its
//! `unlocking_script_template`: the fee model sizes the input (73 bytes) and
//! `Transaction::sign` awaits the wallet, the reference's shape (the template
//! `unlock` returns set on the input, `tx.sign()` awaiting its `sign`:
//! `packages/sdk/src/script/templates/PushDrop.ts:219-264`,
//! `packages/sdk/src/transaction/Transaction.ts:939-1043` at
//! `ts-stack@85a1a4a6`).
//!
//! The bytes are #803's recording, `tests/vectors/pushdrop_wallet_unlock_803.json`
//! (the reference's own template over a `ProtoWallet` of the scalar 9): each
//! script `Transaction::sign` writes is compared with the recorded one and
//! with the one the borrowed door, `PushDrop::unlock_with_wallet`, writes for
//! the same input.
//!
//! Hermetic: the counting wallet of #318 (`tests/support/identity_reveal_wallet.rs`);
//! no network, no port.
#![cfg(feature = "wallet")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code: a failed unwrap is the test failing

#[path = "support/identity_reveal_wallet.rs"]
mod identity_reveal_wallet;

use bsv_rs::primitives::{from_hex, PublicKey};
use bsv_rs::script::template::{ScriptTemplateUnlock, SignOutputs, SigningContext};
use bsv_rs::script::templates::PushDrop;
use bsv_rs::script::{LockingScript, Script};
use bsv_rs::transaction::{
    ChangeDistribution, FeeModel, SatoshisPerKilobyte, Transaction, TransactionOutput,
};
use bsv_rs::wallet::{Counterparty, Protocol, SecurityLevel};
use bsv_rs::Error;
use identity_reveal_wallet::Counting;
use serde_json::Value;
use std::sync::Arc;

const VECTOR: &str = include_str!("vectors/pushdrop_wallet_unlock_803.json");

fn cases() -> Vec<Value> {
    let vector: Value = serde_json::from_str(VECTOR).unwrap();
    assert_eq!(vector["issue"], 803);
    let cases = vector["cases"].as_array().unwrap().clone();
    assert_eq!(cases.len(), 23, "the recording's case count");
    cases
}

fn named(name: &str) -> Value {
    cases()
        .into_iter()
        .find(|case| case["name"] == name)
        .unwrap_or_else(|| panic!("no case {name}"))
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap()
}

fn protocol() -> Protocol {
    Protocol::new(SecurityLevel::Counterparty, "pushdrop wallet unlock")
}

fn counterparty(case: &Value) -> Counterparty {
    match text(&case["counterparty"]) {
        "self" => Counterparty::Self_,
        "anyone" => Counterparty::Anyone,
        hex => Counterparty::Other(PublicKey::from_hex(hex).unwrap()),
    }
}

fn sign_outputs(case: &Value) -> SignOutputs {
    match text(&case["sign_outputs"]) {
        "all" => SignOutputs::All,
        "none" => SignOutputs::None,
        "single" => SignOutputs::Single,
        other => panic!("sign outputs {other}"),
    }
}

fn input_index(case: &Value) -> usize {
    case["input_index"].as_u64().unwrap() as usize
}

/// The case's template over a wallet the template owns: a clone of `wallet`,
/// which shares its record of calls.
fn owned_template(wallet: &Counting, case: &Value) -> ScriptTemplateUnlock {
    PushDrop::unlock_with_owned_wallet(
        Arc::new(wallet.clone()),
        case["originator"].as_str().map(str::to_string),
        protocol(),
        text(&case["key_id"]),
        counterparty(case),
        sign_outputs(case),
        case["anyone_can_pay"].as_bool().unwrap(),
    )
}

/// The case's transaction with nothing to sign yet.
fn transaction(case: &Value) -> Transaction {
    Transaction::from_binary(&from_hex(text(&case["transaction"])).unwrap()).unwrap()
}

/// Gives the case's input its spent output and the owned-wallet template.
fn carry(tx: &mut Transaction, wallet: &Counting, case: &Value) {
    let input = &mut tx.inputs_mut()[input_index(case)];
    input.set_source_output(TransactionOutput::new(
        case["source_satoshis"].as_u64().unwrap(),
        LockingScript::from_hex(text(&case["locking_script"])).unwrap(),
    ));
    input.unlocking_script_template = Some(Box::new(owned_template(wallet, case)));
}

/// The two-step script: the borrowed door's, signed over the same bytes and
/// set by hand.
async fn two_step(case: &Value) -> String {
    let wallet = Counting::of_scalar(9);
    let raw_tx = from_hex(text(&case["transaction"])).unwrap();
    let lock = Script::from_hex(text(&case["locking_script"])).unwrap();
    PushDrop::unlock_with_wallet(
        &wallet,
        case["originator"].as_str(),
        protocol(),
        text(&case["key_id"]),
        counterparty(case),
        sign_outputs(case),
        case["anyone_can_pay"].as_bool().unwrap(),
    )
    .sign(SigningContext::new(
        &raw_tx,
        input_index(case),
        case["source_satoshis"].as_u64().unwrap(),
        &lock,
    ))
    .await
    .unwrap()
    .to_hex()
}

#[tokio::test]
async fn transaction_sign_drives_the_owned_wallet_unlock_to_the_recorded_bytes_816() {
    for case in cases() {
        let name = &case["name"];
        let wallet = Counting::of_scalar(9);
        let mut tx = transaction(&case);
        carry(&mut tx, &wallet, &case);
        assert!(wallet.calls().is_empty(), "{name}: nothing asked yet");

        tx.sign()
            .await
            .unwrap_or_else(|error| panic!("{name}: {error}"));

        let input = &tx.inputs()[input_index(&case)];
        let script = input.unlocking_script.as_ref().unwrap().to_hex();
        assert_eq!(script, text(&case["unlocking_script"]), "{name}: recorded");
        assert_eq!(script, two_step(&case).await, "{name}: the two-step script");
        assert_eq!(wallet.calls(), ["create_signature"], "{name}");
        assert_eq!(
            wallet.originators(),
            [case["originator"].as_str().map(str::to_string)],
            "{name}"
        );
        // The template stays on its input, so the transaction signs again
        // to the same bytes.
        assert!(input.unlocking_script_template.is_some(), "{name}");
        tx.sign().await.unwrap();
        let again = &tx.inputs()[input_index(&case)];
        assert_eq!(
            again.unlocking_script.as_ref().unwrap().to_hex(),
            script,
            "{name}"
        );
        assert_eq!(wallet.calls().len(), 2, "{name}");
    }
}

#[tokio::test]
async fn fee_sizes_an_input_that_carries_the_owned_wallet_unlock_816() {
    let case = named("input_0_all");
    let wallet = Counting::of_scalar(9);
    let model = SatoshisPerKilobyte::new(1000);

    // With neither script nor template the fee model refuses the input: the
    // two-step shape cannot be sized.
    let mut bare = transaction(&case);
    for input in bare.inputs_mut() {
        input.unlocking_script = None;
    }
    let refused = model.compute_fee(&bare).unwrap_err();
    assert_eq!(
        refused,
        Error::FeeModelError(
            "Input 0 must have an unlocking script or template for fee computation".into()
        )
    );

    // Each input carrying the template is sized at the reference's 73 bytes.
    let mut tx = bare.clone();
    let inputs = tx.inputs().len();
    assert_eq!(inputs, 3);
    for index in 0..inputs {
        let mut at = case.clone();
        at["input_index"] = index.into();
        carry(&mut tx, &wallet, &at);
        let template = tx.inputs()[index]
            .unlocking_script_template
            .as_ref()
            .unwrap();
        assert_eq!(template.estimate_length(), 73);
    }
    // 73 bytes of script and its one-byte length where the bare input holds
    // the one-byte length of an empty script.
    assert_eq!(tx.estimate_size(), bare.estimate_size() + inputs * 73);
    let fee = model.compute_fee(&tx).unwrap();
    assert_eq!(fee, tx.estimate_size() as u64);

    // `fee()` computes the change from that size, and the signed transaction
    // is no longer than the estimate.
    let paid: u64 = tx.outputs().iter().map(|o| o.satoshis.unwrap()).sum();
    assert!(paid + fee < 3000, "the three 1000-satoshi inputs pay it");
    let mut change = TransactionOutput::new(0, LockingScript::from_hex("51").unwrap());
    change.satoshis = None;
    change.change = true;
    tx.add_output(change).unwrap();
    let fee = model.compute_fee(&tx).unwrap();
    // `fee(None, ..)`, which sizes the transaction itself (one satoshi a byte
    // of `estimate_size`), on a copy carrying the same templates.
    let mut unpriced = tx.clone();
    for index in 0..inputs {
        let mut at = case.clone();
        at["input_index"] = index.into();
        carry(&mut unpriced, &wallet, &at);
    }
    unpriced.fee(None, ChangeDistribution::Equal).await.unwrap();
    assert_eq!(
        unpriced.outputs().last().unwrap().satoshis,
        Some(3000 - paid - unpriced.estimate_size() as u64)
    );
    tx.fee(Some(fee), ChangeDistribution::Equal).await.unwrap();
    assert_eq!(
        tx.outputs().last().unwrap().satoshis,
        Some(3000 - paid - fee)
    );
    assert!(wallet.calls().is_empty(), "sizing asks the wallet nothing");
    // The size the fee was computed from, read before any script is written.
    let estimated = tx.estimate_size();
    tx.sign().await.unwrap();
    assert_eq!(wallet.calls().len(), 3);
    assert!(tx.to_binary().len() <= estimated);
}

/// A future that may cross threads.
fn sendable<F: std::future::Future + Send>(future: F) -> F {
    future
}

#[tokio::test]
async fn the_future_of_sign_over_an_owned_wallet_unlock_is_send_816() {
    fn send_sync_static<T: Send + Sync + 'static>(_: &T) {}

    let case = named("input_1_all");
    let wallet = Counting::of_scalar(9);
    // The template crosses threads and is shared between them.
    send_sync_static(&owned_template(&wallet, &case));
    // A `dyn` wallet behind its `Arc` is taken too.
    let dynamic: Arc<dyn bsv_rs::wallet::WalletInterface> = Arc::new(wallet.clone());
    send_sync_static(&PushDrop::unlock_with_owned_wallet(
        dynamic,
        None,
        protocol(),
        "1",
        Counterparty::Self_,
        SignOutputs::All,
        false,
    ));

    let mut tx = transaction(&case);
    carry(&mut tx, &wallet, &case);
    // A compile-time claim (`sendable`, and `spawn` asks `Send + 'static`),
    // then run as a spawned task.
    let signed = tokio::spawn(async move { sendable(tx.sign()).await.map(|()| tx) })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        signed.inputs()[1]
            .unlocking_script
            .as_ref()
            .unwrap()
            .to_hex(),
        text(&case["unlocking_script"])
    );
}

#[tokio::test]
async fn the_synchronous_sign_refuses_an_owned_wallet_unlock_and_asks_nothing_816() {
    let case = named("input_0_all");
    let wallet = Counting::of_scalar(9);
    let template = owned_template(&wallet, &case);
    let raw_tx = from_hex(text(&case["transaction"])).unwrap();
    let lock = Script::from_hex(text(&case["locking_script"])).unwrap();
    let refused = template
        .sign(&SigningContext::new(&raw_tx, 0, 1000, &lock))
        .unwrap_err();
    // The class is the one a template answers when it makes no signature,
    // never a script's verdict.
    let words = "This unlocking template asks a wallet for its signature, which the synchronous \
                 sign cannot await. Sign the input through Transaction::sign.";
    assert_eq!(refused, Error::CryptoError(words.into()));
    assert!(wallet.calls().is_empty(), "no wallet call");
    // Bytes that are no transaction and an input index past any are refused
    // in the same words (that the context is not read is held by the unit
    // test in src/script/template.rs).
    let unread = template
        .sign(&SigningContext::new(&[0xff], 9, 1000, &lock))
        .unwrap_err();
    assert_eq!(unread, Error::CryptoError(words.into()));
    assert!(wallet.calls().is_empty(), "no wallet call");
    // The estimate is answered all the same.
    assert_eq!(template.estimate_length(), 73);
    assert!(format!("{template:?}").contains("estimate_length: 73"));
}

#[tokio::test]
async fn two_owned_wallet_inputs_are_awaited_in_input_order_816() {
    let (zero, one) = (named("input_0_all"), named("input_1_single"));
    assert_eq!(zero["transaction"], one["transaction"]);
    let wallet = Counting::of_scalar(9);
    let mut tx = transaction(&zero);
    // Set in the other order: the order of signing is the inputs'.
    carry(&mut tx, &wallet, &one);
    carry(&mut tx, &wallet, &zero);
    tx.sign().await.unwrap();

    for case in [&zero, &one] {
        assert_eq!(
            tx.inputs()[input_index(case)]
                .unlocking_script
                .as_ref()
                .unwrap()
                .to_hex(),
            text(&case["unlocking_script"]),
            "{}",
            case["name"]
        );
    }
    // The wallet was asked for input 0's digest, then input 1's: the data of
    // each recorded call, in that order.
    let asked: Vec<Vec<u8>> = wallet
        .signature_args
        .lock()
        .unwrap()
        .iter()
        .map(|args| args.data.clone().unwrap())
        .collect();
    let recorded =
        |case: &Value| -> Vec<u8> { from_hex(text(&case["calls"][0]["args"]["data"])).unwrap() };
    assert_eq!(asked, [recorded(&zero), recorded(&one)]);
    assert_ne!(recorded(&zero), recorded(&one));
}

#[tokio::test]
async fn a_wallet_error_at_one_input_ends_the_signing_before_the_next_is_asked_816() {
    let (zero, one) = (named("input_0_all"), named("input_1_all"));
    let wallet = Counting::of_scalar(9);
    let thrown = Error::WalletError("the wallet declined".into());
    *wallet.signature_error.lock().unwrap() = Some(thrown.clone());
    let mut tx = transaction(&zero);
    carry(&mut tx, &wallet, &zero);
    carry(&mut tx, &wallet, &one);
    let before = tx.to_binary();

    // The wallet's error as it came, and input 1's wallet never asked, where
    // templates started together would each have asked.
    assert_eq!(tx.sign().await.unwrap_err(), thrown);
    assert_eq!(wallet.calls(), ["create_signature"]);
    // Both templates are still on their inputs and no byte moved.
    assert!(tx
        .inputs()
        .iter()
        .take(2)
        .all(|input| input.unlocking_script_template.is_some()));
    assert_eq!(tx.to_binary(), before);

    // With the wallet answering, the same transaction signs.
    *wallet.signature_error.lock().unwrap() = None;
    tx.sign().await.unwrap();
    assert_eq!(wallet.calls().len(), 3);
}

#[tokio::test]
async fn a_wallet_error_at_a_later_input_leaves_the_earlier_inputs_script_written_816() {
    let (zero, one) = (named("input_0_all"), named("input_1_all"));
    let answering = Counting::of_scalar(9);
    let declining = Counting::of_scalar(9);
    let thrown = Error::WalletError("the wallet declined".into());
    *declining.signature_error.lock().unwrap() = Some(thrown.clone());
    let mut tx = transaction(&zero);
    carry(&mut tx, &answering, &zero);
    carry(&mut tx, &declining, &one);
    let script = |tx: &Transaction, index: usize| {
        tx.inputs()[index]
            .unlocking_script
            .as_ref()
            .map(bsv_rs::UnlockingScript::to_hex)
    };
    let (zero_before, one_before) = (script(&tx, 0), script(&tx, 1));
    assert_ne!(
        zero_before.as_deref(),
        Some(text(&zero["unlocking_script"]))
    );

    // Input 0's wallet answers and input 1's declines: the error is input
    // 1's, input 0's script is written already and input 1's is as it was.
    assert_eq!(tx.sign().await.unwrap_err(), thrown);
    assert_eq!(answering.calls(), ["create_signature"]);
    assert_eq!(declining.calls(), ["create_signature"]);
    assert_eq!(
        script(&tx, 0).as_deref(),
        Some(text(&zero["unlocking_script"]))
    );
    assert_eq!(script(&tx, 1), one_before);
    // Every template is still on its input, the failed one's too.
    assert!(tx
        .inputs()
        .iter()
        .take(2)
        .all(|input| input.unlocking_script_template.is_some()));

    // So the same transaction is signed again once the wallet answers: both
    // inputs asked once more, both scripts the recorded ones.
    *declining.signature_error.lock().unwrap() = None;
    tx.sign().await.unwrap();
    assert_eq!(answering.calls().len(), 2);
    assert_eq!(declining.calls().len(), 2);
    for case in [&zero, &one] {
        assert_eq!(
            script(&tx, input_index(case)).as_deref(),
            Some(text(&case["unlocking_script"])),
            "{}",
            case["name"]
        );
    }
}

#[tokio::test]
async fn the_borrowed_doors_refusal_is_answered_through_sign_before_the_wallet_816() {
    let case = named("input_0_all");
    let wallet = Counting::of_scalar(9);
    let mut tx = transaction(&case);
    let mut past = case.clone();
    past["source_satoshis"] = 2_100_000_000_000_001u64.into();
    carry(&mut tx, &wallet, &past);
    let refusal =
        Error::TransactionError("sourceSatoshis must be a valid number of satoshis".into());
    assert_eq!(tx.sign().await.unwrap_err(), refusal);
    assert!(wallet.calls().is_empty(), "no wallet call");

    // The same amount on the output of a linked source transaction, which the
    // reference's `sign` refuses ahead of every template in words of its own
    // (`Transaction.ts:969` at `ts-stack@85a1a4a6`): here `sign` judges no
    // source amount and the refusal is the template's, the wallet unasked.
    let mut linked = transaction(&case);
    let spent = linked.inputs()[0].source_output_index as usize;
    let lock = LockingScript::from_hex(text(&case["locking_script"])).unwrap();
    let mut source = Transaction::new();
    for _ in 0..=spent {
        source
            .add_output(TransactionOutput::new(2_100_000_000_000_001, lock.clone()))
            .unwrap();
    }
    let input = &mut linked.inputs_mut()[0];
    input.source_transaction = Some(Box::new(source));
    input.unlocking_script_template = Some(Box::new(owned_template(&wallet, &case)));
    assert_eq!(
        linked.inputs()[0].source_satoshis(),
        Some(2_100_000_000_000_001)
    );
    assert_eq!(linked.sign().await.unwrap_err(), refusal);
    assert!(wallet.calls().is_empty(), "no wallet call");
}
