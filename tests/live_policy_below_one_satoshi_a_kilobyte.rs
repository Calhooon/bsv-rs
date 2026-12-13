//! A live fee policy pays by the exact ratio its service states, `satoshis`
//! for `bytes`: the fee is the floor of size times satoshis over bytes, at
//! least one satoshi where the satoshis are above zero, and zero where they
//! are zero (the node's formula, `CFeeRate::GetFee`, bitcoin-sv v1.2.3
//! `src/amount.cpp:28-44`, on the ratio). A policy below one satoshi a
//! kilobyte (1 satoshi for 2000 bytes) is therefore no rate of zero, and a
//! policy between two whole rates (3 satoshis for 2000 bytes) is not the
//! lower one.
//!
//! The doors that hand the policy's rate out as a whole number of satoshis a
//! kilobyte (`refresh`, `cached_rate`, `effective_rate`) round it up: the
//! least whole rate that pays the policy at every size, so a policy above
//! zero never reads as a rate of 0 and a `SatoshisPerKilobyte` built from
//! the number pays at least the policy's fee.
//!
//! Run with: `cargo test --features "full,http" --test live_policy_below_one_satoshi_a_kilobyte`

#![cfg(all(feature = "transaction", feature = "http"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code: a failed unwrap is the test failing

use bsv_rs::primitives::ec::PrivateKey;
use bsv_rs::script::templates::P2PKH;
use bsv_rs::script::{LockingScript, ScriptTemplate, SignOutputs, UnlockingScript};
use bsv_rs::transaction::{
    AlwaysValidChainTracker, FeeModel, LivePolicy, MerklePath, SatoshisPerKilobyte, Transaction,
    TransactionInput, TransactionOutput,
};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicU64, Ordering};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

/// The sizes of the cells, in bytes: below, at and above 2000 and 4000 bytes.
const SIZES: [usize; 9] = [250, 1000, 1999, 2000, 2001, 3000, 3999, 4000, 10_000];

/// A transaction whose size, as the fee model reads it, is `size` bytes: no
/// input and one output, its script's length written in one byte below 253,
/// in three up to 65,535 and in five from there.
fn of_size(size: usize) -> Transaction {
    let script_len = if size < 10 + 8 + 1 + 253 {
        size - 19
    } else if size < 10 + 8 + 5 + 65_536 {
        size - 21
    } else {
        size - 23
    };
    let mut tx = Transaction::new();
    tx.add_output(TransactionOutput::new(
        1,
        LockingScript::from_binary(&vec![0x51; script_len]).unwrap(),
    ))
    .unwrap();
    assert_eq!(tx.estimate_size(), size, "the shape is {size} bytes");
    tx
}

/// A live policy that has read `satoshis` for `bytes` from its service, and
/// the whole rate `refresh` answered.
async fn holding(satoshis: u64, bytes: u64) -> (LivePolicy, u64) {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/policy"))
        .respond_with(ResponseTemplate::new(200).set_body_json(
            json!({"policy": {"miningFee": {"satoshis": satoshis, "bytes": bytes}}}),
        ))
        .mount(&server)
        .await;
    let model = LivePolicy::with_url(&format!("{}/v1/policy", server.uri())).unwrap();
    let whole = model.refresh().await.unwrap();
    assert_eq!(model.effective_rate(), whole);
    assert_eq!(model.cached_rate(), Some(whole));
    (model, whole)
}

/// The policy's own fee for `size` bytes under `satoshis` for `bytes`, in
/// this file's integers: the floor of size times satoshis over bytes, at
/// least one satoshi where the satoshis are above zero.
fn ratio_fee(satoshis: u64, bytes: u64, size: usize) -> u64 {
    let fee = u64::try_from(u128::from(satoshis) * size as u128 / u128::from(bytes)).unwrap();
    if fee == 0 && satoshis > 0 {
        1
    } else {
        fee
    }
}

/// The fees a model computes at [`SIZES`].
fn fees(model: &dyn FeeModel) -> [u64; 9] {
    SIZES.map(|size| model.compute_fee(&of_size(size)).unwrap())
}

#[tokio::test]
async fn a_policy_below_one_satoshi_a_kilobyte_pays_by_its_ratio() {
    // 1 satoshi for 2000 bytes: one satoshi up to 3999 bytes, two at 4000
    let (model, whole) = holding(1, 2000).await;
    assert_eq!(whole, 1, "the whole rate reported, rounded up");
    assert_eq!(fees(&model), [1, 1, 1, 1, 1, 1, 1, 2, 5]);

    // the same ratio as a service states it over 10,000 bytes
    let (model, whole) = holding(5, 10_000).await;
    assert_eq!(whole, 1);
    assert_eq!(fees(&model), [1, 1, 1, 1, 1, 1, 1, 2, 5]);

    // 1 satoshi for 4000 bytes
    let (model, whole) = holding(1, 4000).await;
    assert_eq!(whole, 1);
    assert_eq!(fees(&model), [1, 1, 1, 1, 1, 1, 1, 1, 2]);

    // the smallest policy there is: one satoshi, whatever the size
    let (model, whole) = holding(1, 1_000_000_000).await;
    assert_eq!(whole, 1);
    assert_eq!(fees(&model), [1; 9]);
}

#[tokio::test]
async fn a_policy_of_three_satoshis_for_two_thousand_bytes_pays_by_its_ratio() {
    let (model, whole) = holding(3, 2000).await;
    assert_eq!(whole, 2, "the whole rate reported, rounded up");
    assert_eq!(fees(&model), [1, 1, 2, 3, 3, 4, 5, 6, 15]);
    // a model built from the whole rate pays the policy and up to one
    // satoshi a kilobyte more
    assert_eq!(
        fees(&SatoshisPerKilobyte::new(whole)),
        [1, 2, 3, 4, 4, 6, 7, 8, 20]
    );
    // the rate rounded down, the number reported until it was rounded up,
    // paid less from 1999 bytes
    assert_eq!(
        fees(&SatoshisPerKilobyte::new(1)),
        [1, 1, 1, 2, 2, 3, 3, 4, 10]
    );
}

/// The finding: a caller that reads the policy's rate as a whole number and
/// builds its own `SatoshisPerKilobyte` from it. A policy above zero and
/// below one satoshi a kilobyte read as a rate of 0, and a model at a rate
/// of 0 charges nothing: that caller's transaction paid no fee under a
/// policy that asks one. Each whole-rate door hands out 1 for such a policy,
/// and the model built from it pays at least the policy's fee at the sizes
/// of [`SIZES`] and below, at and above the policy's bytes.
#[tokio::test]
async fn a_policy_below_one_satoshi_a_kilobyte_never_reads_as_a_rate_of_zero() {
    for (satoshis, bytes) in [
        (1u64, 2000u64),
        (5, 10_000),
        (1, 4000),
        (7, 100_000),
        (999, 1_000_000),
        (1, 1_000_000_000),
    ] {
        let (model, refreshed) = holding(satoshis, bytes).await;
        let own = SatoshisPerKilobyte::new(refreshed);
        // below, at and above the policy's bytes, where a transaction of
        // that size is built here
        let around = [bytes - 1, bytes, bytes + 1, 2 * bytes, 3 * bytes + 1]
            .into_iter()
            .filter(|&size| size <= 100_001)
            .map(|size| usize::try_from(size).unwrap());
        for size in SIZES.into_iter().chain(around) {
            let tx = of_size(size);
            let policy_fee = model.compute_fee(&tx).unwrap();
            assert_eq!(policy_fee, ratio_fee(satoshis, bytes, size));
            let own_fee = own.compute_fee(&tx).unwrap();
            assert!(
                own_fee >= policy_fee && own_fee >= 1,
                "{size} bytes under {satoshis} for {bytes}: {own_fee} paid, {policy_fee} asked"
            );
        }
        assert_eq!(refreshed, 1, "refresh under {satoshis} for {bytes}");
        assert_eq!(model.cached_rate(), Some(1), "{satoshis} for {bytes}");
        assert_eq!(model.effective_rate(), 1, "{satoshis} for {bytes}");
    }
}

/// The class: over a grid of policies, whole rates among them, and sizes
/// from the smallest transaction of this shape to 100,000 bytes, a model
/// built from the whole rate a door hands out pays at least the policy's
/// fee. A policy that is a whole number of satoshis a kilobyte reads as that
/// number, the one it read as, and the model pays exactly the policy's fee;
/// any other reads as the next whole rate up, and the model pays at most one
/// satoshi more for each kilobyte started. A policy of zero reads as 0. The
/// census: 29 policies that are a whole rate, 34 rounded up, and 328 of
/// their 544 cells where the model pays more than the policy.
#[tokio::test]
async fn a_model_built_from_the_whole_rate_pays_at_least_the_policy_at_every_size() {
    let transactions: Vec<(usize, Transaction)> = [19usize, 271, 274, 999, 1001, 30_001, 100_000]
        .into_iter()
        .chain(SIZES)
        .map(|size| (size, of_size(size)))
        .collect();
    let (mut whole_rates, mut rounded_up, mut cells_above) = (0u32, 0u32, 0u32);
    for satoshis in [0u64, 1, 2, 3, 7, 999, 1000] {
        for bytes in [1u64, 3, 999, 1000, 1001, 2000, 4000, 10_000, 100_000] {
            let (model, whole) = holding(satoshis, bytes).await;
            let rounded_down = satoshis * 1000 / bytes;
            let is_whole = satoshis * 1000 % bytes == 0;
            assert_eq!(whole == 0, satoshis == 0, "{satoshis} for {bytes}");
            if is_whole {
                whole_rates += 1;
                assert_eq!(whole, rounded_down, "{satoshis} for {bytes}");
            } else {
                rounded_up += 1;
                assert_eq!(whole, rounded_down + 1, "{satoshis} for {bytes}");
            }
            let own = SatoshisPerKilobyte::new(whole);
            for (size, tx) in &transactions {
                let policy_fee = model.compute_fee(tx).unwrap();
                assert_eq!(policy_fee, ratio_fee(satoshis, bytes, *size));
                let own_fee = own.compute_fee(tx).unwrap();
                let cell = format!("{size} bytes under {satoshis} for {bytes}");
                if is_whole {
                    assert_eq!(own_fee, policy_fee, "{cell}");
                    continue;
                }
                assert!(own_fee >= policy_fee, "{cell}");
                let kilobytes_started = u64::try_from(size.div_ceil(1000)).unwrap();
                assert!(own_fee <= policy_fee + kilobytes_started, "{cell}");
                if own_fee > policy_fee {
                    cells_above += 1;
                }
            }
        }
    }
    assert_eq!(
        (whole_rates, rounded_up, cells_above),
        (29, 34, 328),
        "the census of the grid"
    );
}

/// A control, the same before and after the ratio: a policy of zero
/// satoshis charges nothing at any size.
#[tokio::test]
async fn a_policy_of_zero_satoshis_charges_no_fee() {
    for bytes in [1, 1000, 2000] {
        let (model, whole) = holding(0, bytes).await;
        assert_eq!(whole, 0);
        assert_eq!(fees(&model), [0; 9], "0 satoshis for {bytes} bytes");
    }
}

/// A control, the same before and after the ratio: a policy stated for a
/// kilobyte, and a rate set by hand, pay what the whole rate pays.
#[tokio::test]
async fn a_policy_stated_for_a_kilobyte_pays_what_its_whole_rate_pays() {
    for (satoshis, bytes, rate) in [
        (1, 1000, 1),
        (100, 1000, 100),
        (1, 1, 1000),
        (500, 1000, 500),
    ] {
        let (model, whole) = holding(satoshis, bytes).await;
        assert_eq!(whole, rate);
        assert_eq!(fees(&model), fees(&SatoshisPerKilobyte::new(rate)));
        model.set_rate(rate);
        assert_eq!(fees(&model), fees(&SatoshisPerKilobyte::new(rate)));
    }
}

#[tokio::test]
async fn a_rate_set_by_hand_replaces_the_ratio_a_policy_stated() {
    let (model, _) = holding(1, 2000).await;
    assert_eq!(model.compute_fee(&of_size(4000)), Ok(2));
    model.set_rate(1);
    assert_eq!(model.effective_rate(), 1);
    assert_eq!(model.compute_fee(&of_size(4000)), Ok(4));
    model.set_rate(0);
    assert_eq!(model.compute_fee(&of_size(4000)), Ok(0));
}

fn key() -> PrivateKey {
    PrivateKey::from_bytes(&[7u8; 32]).unwrap()
}

fn pay_to_key() -> LockingScript {
    P2PKH::new().lock(&key().public_key().hash160()).unwrap()
}

/// A signed spend of a proven coin of 50,000 satoshis paying `fee`.
async fn spend_paying(fee: u64) -> Transaction {
    const COIN: u64 = 50_000;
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
        .add_output(TransactionOutput::new(COIN - fee, pay_to_key()))
        .unwrap();
    spend.sign().await.unwrap();
    spend
}

#[tokio::test]
async fn a_transaction_paying_no_fee_is_refused_under_a_policy_below_one_satoshi_a_kilobyte() {
    let (model, _) = holding(1, 2000).await;
    let tracker = AlwaysValidChainTracker::new(800_100);
    assert_eq!(
        spend_paying(0)
            .await
            .verify(&tracker, Some(&model), None)
            .await,
        Err(bsv_rs::Error::TransactionError(
            "Fee is too low".to_string()
        ))
    );
    assert_eq!(
        spend_paying(1)
            .await
            .verify(&tracker, Some(&model), None)
            .await,
        Ok(true)
    );
}

/// A deterministic xorshift.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// The `i`th policy a service can set: 0 to 1,000 satoshis for 1 to 100,000
/// bytes.
fn drawn_policy(i: u64) -> (u64, u64) {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15 ^ (i + 1).wrapping_mul(0x2545_f491_4f6c_dd1d));
    (rng.below(1001), 1 + rng.below(100_000))
}

/// Answers the `n`th `GET /v1/policy` with the `n`th drawn policy.
struct DrawnPolicies(AtomicU64);
impl Respond for DrawnPolicies {
    fn respond(&self, _: &Request) -> ResponseTemplate {
        let (satoshis, bytes) = drawn_policy(self.0.fetch_add(1, Ordering::SeqCst));
        let body: Value = json!({"miningFee": {"satoshis": satoshis, "bytes": bytes}});
        ResponseTemplate::new(200).set_body_json(body)
    }
}

/// The class, over policies a service can set: 4,000 drawn policies, each
/// read by one model and asked the fee of a transaction of a drawn size.
/// Every fee is the ratio's, worked out here in its own integers, and the
/// whole rate `refresh` answers is the ratio rounded up, a model built from
/// it never paying less than the ratio. The census counts the policies below
/// one satoshi a kilobyte (194), the draws where the rate rounded down, the
/// number `refresh` answered until it rounded up, paid less (3,861), among
/// them those where it paid nothing (194), and the draws where a model built
/// from the whole rate pays more than the ratio (3,823).
#[tokio::test]
async fn four_thousand_drawn_policies_pay_by_their_ratio() {
    const N: u64 = 4_000;
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/policy"))
        .respond_with(DrawnPolicies(AtomicU64::new(0)))
        .mount(&server)
        .await;
    let model = LivePolicy::with_url(&format!("{}/v1/policy", server.uri())).unwrap();
    let mut rng = Rng(0x0123_4567_89ab_cdef);
    let (mut below_a_kilobyte_rate, mut paid_less, mut paid_nothing) = (0u64, 0u64, 0u64);
    let mut pays_more = 0u64;
    for i in 0..N {
        let (satoshis, bytes) = drawn_policy(i);
        let rounded_down = satoshis * 1000 / bytes;
        let whole = (satoshis * 1000).div_ceil(bytes);
        assert_eq!(model.refresh().await, Ok(whole), "draw {i}");
        let size = 274 + usize::try_from(rng.below(60_000)).unwrap();
        let by_ratio = ratio_fee(satoshis, bytes, size);
        let tx = of_size(size);
        assert_eq!(
            model.compute_fee(&tx),
            Ok(by_ratio),
            "draw {i}: {size} bytes at {satoshis} for {bytes}"
        );
        let by_whole_rate = SatoshisPerKilobyte::new(whole).compute_fee(&tx).unwrap();
        assert!(by_whole_rate >= by_ratio, "draw {i}");
        if by_whole_rate > by_ratio {
            pays_more += 1;
        }
        let by_rate_rounded_down = SatoshisPerKilobyte::new(rounded_down)
            .compute_fee(&tx)
            .unwrap();
        if satoshis > 0 && rounded_down == 0 {
            below_a_kilobyte_rate += 1;
        }
        if by_rate_rounded_down < by_ratio {
            paid_less += 1;
            if by_rate_rounded_down == 0 {
                paid_nothing += 1;
            }
        }
    }
    assert_eq!(
        (below_a_kilobyte_rate, paid_less, paid_nothing, pays_more),
        (194, 3861, 194, 3823),
        "the census of the draws"
    );
}
