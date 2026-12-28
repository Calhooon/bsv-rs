//! #452: the actual input check returns a typed `SpendRefusal` before conversion.
#![cfg(test)]
#![allow(clippy::unwrap_used, clippy::panic)] // Hermetic regression witnesses (#452).

use super::*;
use crate::block::{ActivationHeightsError, ChainParams};
use crate::script::{LockingScript, NotJudgedCause, UnlockingScript};
use crate::transaction::{MerklePath, Transaction, TransactionInput, TransactionOutput};

#[cfg(test)] // Keep the fixture visibly test-only to the lexical architecture guard.
fn stop(chain: ChainParams, coin: u32, tip_height: u32) -> Stop {
    stop_with_evaluation(
        &Evaluation {
            chain: Some(chain),
            ..Evaluation::NONE
        },
        coin,
        tip_height,
    )
}

#[cfg(test)]
fn stop_with_evaluation(evaluation: &Evaluation, coin: u32, tip_height: u32) -> Stop {
    let mut parent = Transaction::new();
    let mut input = TransactionInput::new("aa".repeat(32).parse().unwrap(), 0);
    input.set_unlocking_script(UnlockingScript::new());
    parent.add_input(input).unwrap();
    parent
        .add_output(TransactionOutput::new(
            1_000,
            LockingScript::from_hex("51").unwrap(),
        ))
        .unwrap();
    parent.merkle_path = Some(MerklePath::from_coinbase_txid(parent.txid(), coin));
    let mut tx = Transaction::new();
    let mut input = TransactionInput::with_source_transaction(parent, 0);
    input.set_unlocking_script(UnlockingScript::new());
    tx.add_input(input).unwrap();
    tx.add_output(TransactionOutput::new(
        900,
        LockingScript::from_hex("51").unwrap(),
    ))
    .unwrap();
    let tip = Some(
        ChainTip::new(tip_height, 0)
            .with_genesis_height(1)
            .with_csv_height(0),
    );
    let mut index = BeefIndex::new();
    for element in BeefStream::new(tx.to_beef(false).unwrap().as_slice()) {
        let result = match element.unwrap() {
            Element::Bump(bump) => index.fold_bump_decoded(&bump, true),
            element => index
                .fold_one::<true>(&element, 0, &mut || false, evaluation, tip)
                .map(|_| ()),
        };
        if let Err(stop) = result {
            return stop;
        }
    }
    panic!("expected an input outside the verifier's scope")
}

fn assert_refusal(stop: Stop, expected: NotJudgedCause, sentence: &str) {
    match &stop {
        Stop::Spend {
            input: Some(0),
            why: why @ SpendRefusal::NotJudged { input: 0, cause },
            ..
        } => {
            assert_eq!(*cause, expected);
            assert_eq!(why.to_string(), sentence);
            assert!(!why.to_string().contains("Script validation failed"));
        }
        other => panic!("expected a typed NotJudged spend refusal, got {other:?}"),
    }
    assert!(
        matches!(Verdict::from(stop), Verdict::NotJudged { input: 0, cause, .. } if cause == expected)
    );
}

#[test]
fn a_pre_genesis_spend_returns_a_not_judged_spend_refusal_452() {
    // The candidate block is 9,999, one below Genesis; the coin's own height
    // is no refusal (#1850).
    assert_refusal(
        stop(ChainParams::regtest(), 9_998, 9_998),
        NotJudgedCause::PreGenesisSpend {
            height: 9_999,
            genesis_height: 10_000,
        },
        "input 0 not judged: spend height 9999 is before Genesis height 10000.",
    );
}

#[test]
fn an_overflowing_tip_returns_a_not_judged_spend_refusal_452() {
    assert_refusal(stop(ChainParams::regtest(), 10_000, u32::MAX),
        NotJudgedCause::TipHeightOverflow { tip: u32::MAX },
        "input 0 not judged: tip height 4294967295 cannot produce a spend height within u32 (maximum 4294967295).");
}

#[test]
fn a_zero_activation_returns_a_not_judged_spend_refusal_452() {
    let mut chain = ChainParams::regtest();
    chain.genesis_height = 0;
    assert_refusal(stop(chain, 10_000, 15_000),
        NotJudgedCause::ZeroActivationHeight(ActivationHeightsError::ZeroGenesis),
        "input 0 not judged: Genesis activation height 0 is outside the supported range 1..=4294967295.");
    let mut chain = ChainParams::regtest();
    chain.chronicle_height = 0;
    assert_refusal(stop(chain, 10_000, 15_000),
        NotJudgedCause::ZeroActivationHeight(ActivationHeightsError::ZeroChronicle),
        "input 0 not judged: Chronicle activation height 0 is outside the supported range 1..=4294967295.");
}

#[test]
fn work_exhaustion_returns_a_not_judged_spend_refusal_378() {
    assert_refusal(
        stop_with_evaluation(
            &Evaluation {
                work: crate::transaction::WorkBudget::default().with_per_input(Some(0)),
                ..Evaluation::NONE
            },
            10_000,
            15_000,
        ),
        NotJudgedCause::WorkBudgetExceeded {
            input: 0,
            budget: 0,
            work_done: 0,
        },
        "input 0 not judged: exceeded work budget 0 units after 0 units of work.",
    );
}

/// The arm of `Verdict` a verdict is, by a match with no wildcard: an arm
/// added to the enum does not compile here until it is named, and the test
/// below then wants a sample of it.
#[cfg(test)]
fn arm_of(verdict: &Verdict) -> usize {
    match verdict {
        Verdict::Valid { .. } => 0,
        Verdict::Invalid { .. } => 1,
        Verdict::SpendRefused { .. } => 2,
        Verdict::Unverifiable { .. } => 3,
        Verdict::NotJudged { .. } => 4,
        Verdict::ReaderDeclined(_) => 5,
    }
}

/// The number of arms `arm_of` names.
#[cfg(test)]
const ARMS: usize = 6;

/// `Verdict::is_decline` (#91) classes every arm of `Verdict`: a decline is a
/// reading that stopped short of a verdict on the bytes, never `is_valid()`.
/// A plant that flips any arm's answer turns this red.
#[test]
fn verdict_is_decline_classes_every_arm_91() {
    let txid = [7u8; 32];
    let cause = NotJudgedCause::TipHeightOverflow { tip: u32::MAX };
    let samples: [(Verdict, bool); 7] = [
        (
            Verdict::Valid {
                subject: None,
                roots: Vec::new(),
            },
            false,
        ),
        (
            Refusal::new(1, Reason::Truncated { needed: 1 }).into(),
            false,
        ),
        (
            Verdict::SpendRefused {
                offset: 1,
                txid,
                input: Some(0),
                why: SpendRefusal::CreatesValue,
            },
            false,
        ),
        (
            Verdict::SpendRefused {
                offset: 1,
                txid,
                input: Some(0),
                why: SpendRefusal::NotJudged { input: 0, cause },
            },
            true,
        ),
        (
            Verdict::Unverifiable {
                offset: 1,
                txid,
                input: Some(0),
                check: MiningCheck::Finality,
            },
            true,
        ),
        (
            Verdict::NotJudged {
                offset: 1,
                txid,
                input: 0,
                cause,
            },
            true,
        ),
        (
            Verdict::ReaderDeclined(ReaderDecline::new(1, 0, StreamMemoryBound::Element, 1, 2)),
            true,
        ),
    ];
    let mut seen = [false; ARMS];
    for (verdict, decline) in &samples {
        seen[arm_of(verdict)] = true;
        assert_eq!(verdict.is_decline(), *decline, "{verdict:?}");
        if *decline {
            assert!(!verdict.is_valid(), "{verdict:?}");
        }
    }
    assert_eq!(seen, [true; ARMS], "a sample of every arm");
}
