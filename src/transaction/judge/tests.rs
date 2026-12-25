//! Every refusal of the entry is a verdict or not judged, by its own row (#1848).
#![cfg(test)]

use super::*;
use crate::primitives::from_hex;
use {CoinsRefusal as C, InputRefusal as I, TransactionRefusal as T};

/// The name of a refusal's variant, by a match with no wildcard arm at any level: a variant
/// added to `JudgeRefusal` or to a refusal it wraps has no name here, and no row below,
/// until it is given both.
const fn name(refusal: &JudgeRefusal) -> &'static str {
    match refusal {
        JudgeRefusal::Outputs(T::NotCoinbase) => "Outputs(NotCoinbase)",
        JudgeRefusal::Outputs(T::IsCoinbase) => "Outputs(IsCoinbase)",
        JudgeRefusal::Outputs(T::NoInputs) => "Outputs(NoInputs)",
        JudgeRefusal::Outputs(T::NoOutputs) => "Outputs(NoOutputs)",
        JudgeRefusal::Outputs(T::Oversize { .. }) => "Outputs(Oversize)",
        JudgeRefusal::Outputs(T::AmountNotSet { .. }) => "Outputs(AmountNotSet)",
        JudgeRefusal::Outputs(T::AmountNegative { .. }) => "Outputs(AmountNegative)",
        JudgeRefusal::Outputs(T::AmountTooLarge { .. }) => "Outputs(AmountTooLarge)",
        JudgeRefusal::Outputs(T::TotalTooLarge { .. }) => "Outputs(TotalTooLarge)",
        JudgeRefusal::Outputs(T::TooManySigOps { .. }) => "Outputs(TooManySigOps)",
        JudgeRefusal::Outputs(T::CoinbaseScriptLength { .. }) => "Outputs(CoinbaseScriptLength)",
        JudgeRefusal::Outputs(T::PayToScriptHash { .. }) => "Outputs(PayToScriptHash)",
        JudgeRefusal::Outputs(T::NullOutpoint { .. }) => "Outputs(NullOutpoint)",
        JudgeRefusal::Outputs(T::DuplicateOutpoint { .. }) => "Outputs(DuplicateOutpoint)",
        JudgeRefusal::CoinCount { .. } => "CoinCount",
        JudgeRefusal::CarriedCoinDiffers { .. } => "CarriedCoinDiffers",
        JudgeRefusal::OriginUnknown { .. } => "OriginUnknown",
        JudgeRefusal::CoinAboveSpend { .. } => "CoinAboveSpend",
        JudgeRefusal::SameBlockOutsideBlock { .. } => "SameBlockOutsideBlock",
        JudgeRefusal::UnminedInBlock { .. } => "UnminedInBlock",
        JudgeRefusal::Word { .. } => "Word",
        JudgeRefusal::Coins(C::MissingCoin { .. }) => "Coins(MissingCoin)",
        JudgeRefusal::Coins(C::ConfiscationNotJudged) => "Coins(ConfiscationNotJudged)",
        JudgeRefusal::Coins(C::PrematureCoinbase { .. }) => "Coins(PrematureCoinbase)",
        JudgeRefusal::Coins(C::PrematureConfiscation { .. }) => "Coins(PrematureConfiscation)",
        JudgeRefusal::Coins(C::MaturityNotJudged { .. }) => "Coins(MaturityNotJudged)",
        JudgeRefusal::Coins(C::ValueOutOfRange { .. }) => "Coins(ValueOutOfRange)",
        JudgeRefusal::Coins(C::AmountNotSet { .. }) => "Coins(AmountNotSet)",
        JudgeRefusal::Coins(C::OutputsOutOfRange { .. }) => "Coins(OutputsOutOfRange)",
        JudgeRefusal::Coins(C::InputsBelowOutputs { .. }) => "Coins(InputsBelowOutputs)",
        JudgeRefusal::Script { refusal, .. } => match refusal {
            I::Transaction(_) => "Script(Transaction)",
            I::InputIndex { .. } => "Script(InputIndex)",
            I::Invalid(_) => "Script(Invalid)",
            I::Declined(_) => "Script(Declined)",
        },
    }
}

/// The node's reason where this crate states it for the refusal.
fn stated(refusal: &JudgeRefusal) -> Option<String> {
    let text = refusal.to_string();
    match refusal {
        JudgeRefusal::Outputs(refusal) => refusal.reject_reason().map(str::to_string),
        JudgeRefusal::Coins(refusal) => refusal.reject_reason().map(str::to_string),
        JudgeRefusal::UnminedInBlock { .. } => text.split(':').next().map(str::to_string),
        _ => None,
    }
}

/// The entry's answer for one input that spends a coin of 1,001 under `lock`.
fn script_refusal(lock: &[u8], work_limit: Option<u64>) -> JudgeRefusal {
    let bytes = "0100000001070707070707070707070707070707070707070707070707070707070707070700\
                 00000000ffffffff01e803000000000000015100000000";
    let bytes = from_hex(bytes).expect("hex");
    let (tx, _) = SpendingTransaction::from_plain_or_extended(&bytes).expect("a transaction");
    let context = SpendContext::new(ChainParams::main(), 950_000, Word::Block);
    let context = match work_limit {
        Some(units) => context.with_work_limit(units),
        None => context,
    };
    let coin = CoinFacts::new(1_001, CoinOrigin::MinedAt(949_000));
    tx.judge_against_coins(&[(coin, lock)], &context)
        .expect_err("refused")
}

/// Every variant and its class: for a verdict the node's reason and where SV Node v1.2.3
/// gives it, for the rest `not judged`.
const CLASSES: &str = "\
Outputs(NotCoinbase)            bad-cb-missing                            src/validation.cpp:577-580
Outputs(IsCoinbase)             bad-tx-coinbase                           src/validation.cpp:600-602
Outputs(NoInputs)               bad-txns-vin-empty                        src/validation.cpp:526-528
Outputs(NoOutputs)              bad-txns-vout-empty                       src/validation.cpp:530-532
Outputs(Oversize)               bad-txns-oversize                         src/validation.cpp:534-537
Outputs(AmountNotSet)           not judged
Outputs(AmountNegative)         bad-txns-vout-negative                    src/validation.cpp:542-545
Outputs(AmountTooLarge)         bad-txns-vout-toolarge                    src/validation.cpp:547-550
Outputs(TotalTooLarge)          bad-txns-txouttotal-toolarge              src/validation.cpp:552-556
Outputs(TooManySigOps)          bad-txn-sigops                            src/validation.cpp:559-566
Outputs(CoinbaseScriptLength)   bad-cb-length                             src/validation.cpp:587-589
Outputs(PayToScriptHash)        bad-txns-vout-p2sh                        src/validation.cpp:609-622
Outputs(NullOutpoint)           bad-txns-prevout-null                     src/validation.cpp:627-630
Outputs(DuplicateOutpoint)      bad-txns-inputs-duplicate                 src/validation.cpp:632-635
CoinCount                       not judged
CarriedCoinDiffers              not judged
OriginUnknown                   not judged
CoinAboveSpend                  not judged
SameBlockOutsideBlock           not judged
UnminedInBlock                  bad-txns-inputs-missingorspent            src/validation.cpp:3326-3331
Word                            not judged
Coins(MissingCoin)              bad-txns-inputs-missingorspent            src/validation.cpp:3326-3331
Coins(ConfiscationNotJudged)    not judged
Coins(PrematureCoinbase)        bad-txns-premature-spend-of-coinbase      src/validation.cpp:2617-2624
Coins(PrematureConfiscation)    bad-txns-premature-spend-of-confiscation  src/validation.cpp:2628-2635
Coins(MaturityNotJudged)        not judged
Coins(ValueOutOfRange)          bad-txns-inputvalues-outofrange           src/validation.cpp:2639-2643
Coins(AmountNotSet)             not judged
Coins(OutputsOutOfRange)        bad-txns-txouttotal-toolarge              src/validation.cpp:552-556
Coins(InputsBelowOutputs)       bad-txns-in-belowout                      src/validation.cpp:2646-2651
Script(Transaction)             not judged
Script(InputIndex)              not judged
Script(Invalid)                 blk-bad-inputs                            src/validation.cpp:3429-3430
Script(Declined)                not judged
";

/// One refusal of each variant.
fn one_of_each() -> Vec<JudgeRefusal> {
    let outputs = [
        T::NotCoinbase,
        T::IsCoinbase,
        T::NoInputs,
        T::NoOutputs,
        T::Oversize { size: 0 },
        T::AmountNotSet { output: 0 },
        T::AmountNegative { output: 0 },
        T::AmountTooLarge { output: 0 },
        T::TotalTooLarge { output: 0 },
        T::TooManySigOps { count: 0 },
        T::CoinbaseScriptLength { length: 0 },
        T::PayToScriptHash { output: 0 },
        T::NullOutpoint { input: 0 },
        T::DuplicateOutpoint { input: 0 },
    ];
    let (value_in, value_out, input, depth) = (1, 2, 0, 0);
    let coins = [
        C::MissingCoin { input },
        C::ConfiscationNotJudged,
        C::PrematureCoinbase { input, depth },
        C::PrematureConfiscation { input, depth },
        C::MaturityNotJudged { input },
        C::ValueOutOfRange { input },
        C::AmountNotSet { output: 0 },
        C::OutputsOutOfRange { output: 0 },
        C::InputsBelowOutputs {
            value_in,
            value_out,
        },
    ];
    let (height, genesis_height) = (1, 2);
    let cause = NotJudgedCause::PreGenesisSpend {
        height,
        genesis_height,
    };
    let script = |refusal| JudgeRefusal::Script { input, refusal };
    let own = [
        JudgeRefusal::CoinCount {
            coins: 0,
            inputs: 1,
        },
        JudgeRefusal::CarriedCoinDiffers { input },
        JudgeRefusal::OriginUnknown { input },
        JudgeRefusal::CoinAboveSpend { input, height },
        JudgeRefusal::SameBlockOutsideBlock { input },
        JudgeRefusal::UnminedInBlock { input },
        JudgeRefusal::Word { input, cause },
        script(I::Transaction(
            crate::Error::TransactionError(String::new()),
        )),
        script(I::InputIndex {
            index: 1,
            inputs: 1,
        }),
        // `OP_0` as the locking script: the node's `SCRIPT_ERR_EVAL_FALSE`
        script_refusal(&[0x00], None),
        script_refusal(&[0x51], Some(0)),
    ];
    let outputs = outputs.into_iter().map(JudgeRefusal::Outputs);
    let coins = coins.into_iter().map(JudgeRefusal::Coins);
    outputs.chain(coins).chain(own).collect()
}

/// Every variant has one row, and `not_judged` answers the row's class: a verdict carries
/// the node's reason and line, and where this crate states a reason it is the row's.
#[test]
fn every_refusal_is_a_verdict_or_not_judged_by_its_own_row() {
    let mut rows: Vec<(&str, &str)> = CLASSES
        .lines()
        .filter_map(|line| line.split_once(' '))
        .collect();
    assert_eq!(rows.len(), 34);
    for refusal in one_of_each() {
        let row = name(&refusal);
        let at = rows.iter().position(|(named, _)| *named == row);
        let (_, class) = rows.swap_remove(at.unwrap_or_else(|| panic!("{row} has no row")));
        let mut class = class.split_whitespace();
        let (reason, line) = (class.next(), class.next());
        let verdict = line.is_some_and(|line| line.starts_with("src/validation.cpp:"));
        assert_eq!(
            (reason, line) == (Some("not"), Some("judged")),
            !verdict,
            "{row}"
        );
        assert_eq!(refusal.not_judged(), !verdict, "{row}");
        let unstated = ["Coins(OutputsOutOfRange)", "Script(Invalid)"].contains(&row);
        match stated(&refusal) {
            Some(stated) => {
                assert_eq!((Some(stated.as_str()), verdict), (reason, true), "{row}")
            }
            None => assert!(!verdict || unstated, "{row} states no reason"),
        }
    }
    assert_eq!(rows, [], "a row with no refusal");
}

/// The money range of the outputs, at its edges: the three refusals in the node's order.
#[test]
fn the_outputs_range_is_the_nodes_three_refusals_in_its_order() {
    let judged = |amounts: &[u64]| outputs_in_range(amounts.iter().copied());
    assert_eq!(judged(&[]), Ok(()));
    assert_eq!(judged(&[MAX_MONEY]), Ok(()));
    assert_eq!(judged(&[0, MAX_MONEY, 0]), Ok(()));
    let too_large = |output| Err(T::AmountTooLarge { output });
    assert_eq!(judged(&[MAX_MONEY + 1]), too_large(0));
    assert_eq!(judged(&[1, i64::MAX as u64]), too_large(1));
    let negative = |output| Err(T::AmountNegative { output });
    assert_eq!(judged(&[1 << 63]), negative(0));
    assert_eq!(judged(&[1, u64::MAX]), negative(1));
    let total = |output| Err(T::TotalTooLarge { output });
    assert_eq!(judged(&[MAX_MONEY, 1]), total(1));
    assert_eq!(judged(&[MAX_MONEY, 0, MAX_MONEY]), total(2));
    // an amount is judged before the sum it would take above the limit
    assert_eq!(judged(&[MAX_MONEY, u64::MAX]), negative(1));
    assert_eq!(judged(&[MAX_MONEY, MAX_MONEY + 1]), too_large(1));
}
