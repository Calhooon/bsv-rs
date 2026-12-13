//! `SatoshisPerKilobyte::compute_fee` at a rate of zero charges nothing, as the
//! node's fee formula does (`CFeeRate::GetFee`, bitcoin-sv v1.2.3
//! `src/amount.cpp:28-44`): the fee is the floor of size times rate over 1000,
//! and the node raises a fee of zero to one satoshi for a rate above zero
//! alone. The cells are that formula's at 10, 999, 1000, 1001 and 2500 bytes
//! and at rates of 0, 1, 500 and 1000 sat/kB. The doors that can hold a rate
//! of zero are held one by one: the constructor, the public field, a live
//! policy's cached rate and its fallback rate; then what follows from the fee:
//! the change `Transaction::fee` leaves, and `Transaction::verify`'s answer
//! for a transaction that pays no fee.

#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code: a failed unwrap is the test failing

use bsv_rs::primitives::ec::PrivateKey;
use bsv_rs::script::templates::P2PKH;
use bsv_rs::script::{LockingScript, ScriptTemplate, SignOutputs, UnlockingScript};
use bsv_rs::transaction::{
    AlwaysValidChainTracker, ChangeDistribution, FeeModel, LivePolicy, LivePolicyConfig,
    MerklePath, SatoshisPerKilobyte, Transaction, TransactionInput, TransactionOutput,
};

/// The sizes of the cells, in bytes: the smallest transaction there is, and
/// both sides of one kilobyte.
const SIZES: [usize; 5] = [10, 999, 1000, 1001, 2500];

/// A transaction whose size, as the fee model reads it, is `size` bytes: no
/// input and, above the 10 bytes of an empty transaction, one output of 21
/// bytes of frame and fields (a 3-byte script length among them) and the
/// script's bytes.
fn of_size(size: usize) -> Transaction {
    let mut tx = Transaction::new();
    if size > 10 {
        let script_len = size - 21;
        assert!((253..=0xffff).contains(&script_len), "a 3-byte length");
        tx.add_output(TransactionOutput::new(
            1,
            LockingScript::from_binary(&vec![0x51; script_len]).unwrap(),
        ))
        .unwrap();
    }
    assert_eq!(tx.estimate_size(), size, "the shape is {size} bytes");
    tx
}

#[test]
fn a_rate_of_zero_charges_no_fee_as_the_node_does() {
    for size in SIZES {
        let tx = of_size(size);
        assert_eq!(
            SatoshisPerKilobyte::new(0).compute_fee(&tx),
            Ok(0),
            "{size} bytes at a rate of zero, by the constructor"
        );
        assert_eq!(
            SatoshisPerKilobyte { value: 0 }.compute_fee(&tx),
            Ok(0),
            "{size} bytes at a rate of zero, by the field"
        );
    }
}

#[test]
fn a_live_policy_holding_a_rate_of_zero_charges_no_fee() {
    let cached = LivePolicy::default();
    cached.set_rate(0);
    assert_eq!(cached.effective_rate(), 0);

    let config = LivePolicyConfig::default()
        .with_policy_url("https://policy.example/v1/policy".to_string())
        .with_fallback_rate(0);
    let fallback = LivePolicy::with_config(config).unwrap();
    assert_eq!(fallback.effective_rate(), 0);

    for size in SIZES {
        let tx = of_size(size);
        assert_eq!(cached.compute_fee(&tx), Ok(0), "{size} bytes, cached");
        assert_eq!(fallback.compute_fee(&tx), Ok(0), "{size} bytes, fallback");
    }
}

/// `(rate in sat/kB, the node's fee at each of SIZES)`.
const POSITIVE_RATES: [(u64, [u64; 5]); 3] = [
    // 10, 999 and 1000 bytes floor to 0 or 1: the one-satoshi minimum
    (1, [1, 1, 1, 1, 2]),
    (500, [5, 499, 500, 500, 1250]),
    (1000, [10, 999, 1000, 1001, 2500]),
];

#[test]
fn a_rate_above_zero_keeps_the_floor_and_the_one_satoshi_minimum() {
    for (rate, fees) in POSITIVE_RATES {
        for (size, fee) in SIZES.into_iter().zip(fees) {
            assert_eq!(
                SatoshisPerKilobyte::new(rate).compute_fee(&of_size(size)),
                Ok(fee),
                "{size} bytes at {rate} sat/kB"
            );
        }
    }
}

/// The coin's amount in the two spends below.
const COIN: u64 = 50_000;

fn key() -> PrivateKey {
    PrivateKey::from_hex("0000000000000000000000000000000000000000000000000000000000000001")
        .unwrap()
}

fn pay_to_key() -> LockingScript {
    P2PKH::new().lock(&key().public_key().hash160()).unwrap()
}

/// A transaction that spends one proven coin of `COIN` satoshis locked to
/// `key()`, with no output yet and its input not signed.
fn spend_of_a_proven_coin() -> Transaction {
    let mut source = Transaction::new();
    let mut coin = TransactionInput::new("11".repeat(32).parse().unwrap(), 0);
    coin.unlocking_script = Some(UnlockingScript::new());
    source.add_input(coin).unwrap();
    source
        .add_output(TransactionOutput::new(COIN, pay_to_key()))
        .unwrap();
    source.merkle_path = Some(MerklePath::from_coinbase_txid(source.txid(), 800_000));

    let mut spend = Transaction::new();
    spend
        .add_input_from_tx(source, 0, P2PKH::unlock(&key(), SignOutputs::All, false))
        .unwrap();
    spend
}

#[tokio::test]
async fn the_change_at_a_rate_of_zero_is_the_whole_surplus() {
    let mut spend = spend_of_a_proven_coin();
    spend
        .add_output(TransactionOutput::new_change(pay_to_key()))
        .unwrap();

    let fee = SatoshisPerKilobyte::new(0).compute_fee(&spend).unwrap();
    spend
        .fee(Some(fee), ChangeDistribution::Equal)
        .await
        .unwrap();

    assert_eq!(fee, 0);
    assert_eq!(spend.outputs().len(), 1);
    assert_eq!(spend.outputs()[0].satoshis, Some(COIN));
}

#[tokio::test]
async fn a_transaction_paying_no_fee_verifies_under_a_rate_of_zero() {
    let mut spend = spend_of_a_proven_coin();
    spend
        .add_output(TransactionOutput::new(COIN, pay_to_key()))
        .unwrap();
    spend.sign().await.unwrap();

    let tracker = AlwaysValidChainTracker::new(800_100);
    let free = SatoshisPerKilobyte::new(0);
    assert_eq!(spend.verify(&tracker, Some(&free), None).await, Ok(true));

    // A rate above zero still asks its fee of the same transaction.
    let one = SatoshisPerKilobyte::new(1);
    assert_eq!(
        spend.verify(&tracker, Some(&one), None).await,
        Err(bsv_rs::Error::TransactionError(
            "Fee is too low".to_string()
        ))
    );
}
