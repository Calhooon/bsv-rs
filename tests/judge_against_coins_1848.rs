//! One entry that judges a transaction against the coins its caller supplies (#1848):
//! `SpendingTransaction::from_plain_or_extended` and `SpendingTransaction::judge_against_coins`.
//!
//! (a) on every spend of `vectors/spend_valid.json`, `script_valid.json` and
//! `script_invalid.json`, at versions 1 and 2, both eras of the spend and of the coin and both
//! words, the entry's verdict, error and work are `verify_input`'s under
//! `ChainParams::word_for_input`; (b) on generated transactions of 1 to 50 inputs whose coins mix
//! the eras, plain and extended bytes give one answer, and that answer is `check_inputs` then
//! `verify_input` for each input, composed by hand; (c) each origin's word or typed answer; (d)
//! the carried coin; (e) amounts on both sides of 2^53, of the money limit and of 2^64 - 1; (f)
//! the coin rules in the node's order; (g) the count of coins, the budgets and the shared
//! midstates; (h) the script fixtures the node oracle was asked; (i) outputs outside the money
//! range are the node's refusal, before any answer that is not judged and before any script;
//! (j) which element the entry reads: the confiscation marker in the first output and no other,
//! the first carried coin that differs, the first input with no word.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // Test code: a failed unwrap is the test failing.

use std::fs;

use bsv_rs::block::ChainParams;
use bsv_rs::primitives::{from_hex, PrivateKey};
use bsv_rs::script::templates::P2PKH;
use bsv_rs::script::{LockingScript, NotJudgedCause, SignOutputs, UnlockingScript, Word};
use bsv_rs::transaction::{
    check_inputs, check_regular_transaction, CoinFacts, CoinOrigin, CoinsRefusal, InputRefusal,
    InputRules, JudgeRefusal, SpendContext, SpendingTransaction, Transaction, TransactionInput,
    TransactionJudged, TransactionOutput, TransactionRefusal, TxFormat, Txid,
};
use serde_json::Value;

/// `MAX_MONEY` (`src/amount.h:130`).
const MAX_MONEY: u64 = 2_100_000_000_000_000;
/// Regtest: Genesis at 10,000, Chronicle at 15,000.
const BEFORE_CHRONICLE: u32 = 12_000;
const AFTER_CHRONICLE: u32 = 16_000;
/// `OP_1 OP_2MUL OP_2 OP_EQUAL`: valid for a coin of the Chronicle era alone.
const CHRONICLE_LOCK: &[u8] = &[0x51, 0x8d, 0x52, 0x87];
const TRUE_LOCK: &[u8] = &[0x51];

fn regtest() -> ChainParams {
    ChainParams::regtest()
}

fn context(spend_height: u32, word: Word) -> SpendContext {
    SpendContext::new(regtest(), spend_height, word)
}

// ============================================================================
// A transaction as its fields, written plain and extended by hand
// ============================================================================

#[derive(Clone, Debug)]
struct RawInput {
    txid: [u8; 32],
    index: u32,
    unlock: Vec<u8>,
    sequence: u32,
}

#[derive(Clone, Debug)]
struct Raw {
    version: u32,
    inputs: Vec<RawInput>,
    outputs: Vec<(u64, Vec<u8>)>,
    lock_time: u32,
}

fn var_int(out: &mut Vec<u8>, n: usize) {
    match n {
        0..=0xfc => out.push(n as u8),
        0xfd..=0xffff => {
            out.push(0xfd);
            out.extend((n as u16).to_le_bytes());
        }
        _ => {
            out.push(0xfe);
            out.extend((n as u32).to_le_bytes());
        }
    }
}

fn script(out: &mut Vec<u8>, bytes: &[u8]) {
    var_int(out, bytes.len());
    out.extend(bytes);
}

impl Raw {
    /// One input for each unlocking script, the outpoints `(n + 1) x 32 : 0`.
    fn spending(unlocks: &[&[u8]], outputs: &[u64]) -> Self {
        let input = |(n, unlock): (usize, &&[u8])| RawInput {
            txid: [n as u8 + 1; 32],
            index: 0,
            unlock: unlock.to_vec(),
            sequence: u32::MAX,
        };
        Self {
            version: 2,
            inputs: unlocks.iter().enumerate().map(input).collect(),
            outputs: outputs.iter().map(|&n| (n, TRUE_LOCK.to_vec())).collect(),
            lock_time: 0,
        }
    }

    fn of(tx: &Transaction) -> Self {
        let input = |input: &TransactionInput| RawInput {
            txid: input.get_source_txid_bytes().unwrap(),
            index: input.source_output_index,
            unlock: input.unlocking_script.as_ref().unwrap().to_binary(),
            sequence: input.sequence,
        };
        let output = |output: &TransactionOutput| {
            (output.satoshis.unwrap(), output.locking_script.to_binary())
        };
        Self {
            version: tx.version(),
            inputs: tx.inputs().iter().map(input).collect(),
            outputs: tx.outputs().iter().map(output).collect(),
            lock_time: tx.lock_time(),
        }
    }

    /// The bytes: plain with no `carried`, extended with the coin each input carries.
    fn bytes(&self, carried: Option<&[(u64, Vec<u8>)]>) -> Vec<u8> {
        let mut out = self.version.to_le_bytes().to_vec();
        if carried.is_some() {
            out.extend([0, 0, 0, 0, 0, 0xEF]);
        }
        var_int(&mut out, self.inputs.len());
        for (n, input) in self.inputs.iter().enumerate() {
            out.extend(input.txid);
            out.extend(input.index.to_le_bytes());
            script(&mut out, &input.unlock);
            out.extend(input.sequence.to_le_bytes());
            if let Some(carried) = carried {
                out.extend(carried[n].0.to_le_bytes());
                script(&mut out, &carried[n].1);
            }
        }
        var_int(&mut out, self.outputs.len());
        for (amount, lock) in &self.outputs {
            out.extend(amount.to_le_bytes());
            script(&mut out, lock);
        }
        out.extend(self.lock_time.to_le_bytes());
        out
    }

    fn plain(&self) -> Vec<u8> {
        self.bytes(None)
    }

    fn extended(&self, coins: &[Coin]) -> Vec<u8> {
        let carried: Vec<_> = coins
            .iter()
            .map(|(c, lock)| (c.satoshis, lock.clone()))
            .collect();
        self.bytes(Some(&carried))
    }
}

/// A coin as the caller holds it: its facts and its locking script.
type Coin = (CoinFacts, Vec<u8>);
type Answer = Result<TransactionJudged, JudgeRefusal>;

fn coin(satoshis: u64, origin: CoinOrigin, lock: &[u8]) -> Coin {
    (CoinFacts::new(satoshis, origin), lock.to_vec())
}

fn lent(coins: &[Coin]) -> Vec<(CoinFacts, &[u8])> {
    coins
        .iter()
        .map(|(c, lock)| (*c, lock.as_slice()))
        .collect()
}

fn judge_bytes(bytes: &[u8], coins: &[Coin], context: &SpendContext) -> (TxFormat, Answer) {
    let (tx, format) = SpendingTransaction::from_plain_or_extended(bytes).unwrap();
    (format, tx.judge_against_coins(&lent(coins), context))
}

fn judge(raw: &Raw, coins: &[Coin], context: &SpendContext) -> Answer {
    let (format, answer) = judge_bytes(&raw.plain(), coins, context);
    assert_eq!(format, TxFormat::Plain);
    answer
}

/// A deterministic generator (xorshift64*).
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

// ============================================================================
// (a) The entry against `verify_input` under `word_for_input`
// ============================================================================

struct SpendCase {
    file: &'static str,
    index: usize,
    lock: Vec<u8>,
    unlock: Vec<u8>,
}

const SPEND_FILES: [&str; 3] = [
    "spend_valid.json",
    "script_valid.json",
    "script_invalid.json",
];

fn spend_cases() -> Vec<SpendCase> {
    let mut cases = Vec::new();
    for file in SPEND_FILES {
        let text = fs::read_to_string(format!("tests/vectors/{file}")).unwrap();
        let vectors: Vec<Value> = serde_json::from_str(&text).unwrap();
        for (index, vector) in vectors.iter().enumerate() {
            let hex = |key: &str| from_hex(vector[key].as_str().unwrap_or_default()).ok();
            let (Some(unlock), Some(lock)) = (hex("scriptSig"), hex("scriptPubKey")) else {
                continue;
            };
            cases.push(SpendCase {
                file,
                index,
                lock,
                unlock,
            });
        }
    }
    cases
}

/// The origins a spend at `spend` under `word` may have, each with the height
/// `word_for_input` is asked with.
fn origins(spend: u32, word: Word) -> Vec<(CoinOrigin, Option<u32>)> {
    let mut origins = vec![(
        CoinOrigin::MinedAt(BEFORE_CHRONICLE - 1_000),
        Some(BEFORE_CHRONICLE - 1_000),
    )];
    if spend == AFTER_CHRONICLE {
        origins.push((CoinOrigin::MinedAt(15_500), Some(15_500)));
    }
    origins.push(match word {
        Word::Block => (CoinOrigin::SameBlock, Some(spend)),
        // an unmined parent: `word_for_input`'s `None`
        Word::Standard => (CoinOrigin::Unmined, None),
    });
    origins
}

#[test]
fn the_entry_equals_verify_input_under_word_for_input_on_every_vector_spend_1848() {
    let params = regtest();
    let mut runs = std::collections::BTreeMap::new();
    let mut differences = Vec::new();
    for case in spend_cases() {
        *runs.entry((case.file, "spends")).or_insert(0usize) += 1;
        for version in [1u32, 2] {
            let mut raw = Raw::spending(&[&case.unlock], &[]);
            raw.version = version;
            let bytes = raw.plain();
            let prepared = SpendingTransaction::from_bytes(&bytes).unwrap();
            let (entry, _) = SpendingTransaction::from_plain_or_extended(&bytes).unwrap();
            for spend in [BEFORE_CHRONICLE, AFTER_CHRONICLE] {
                for word in [Word::Block, Word::Standard] {
                    for (origin, height) in origins(spend, word) {
                        let flags = params.word_for_input(word, Some(spend), height).unwrap();
                        let rules = InputRules::under(flags).unwrap();
                        let door = prepared.verify_input(0, &case.lock, 1, &rules);
                        let coins = [(CoinFacts::new(1, origin), case.lock.as_slice())];
                        let ours = entry.judge_against_coins(&coins, &context(spend, word));
                        *runs.entry((case.file, "runs")).or_insert(0) += 1;
                        let same = match (&ours, &door) {
                            (Ok(judged), Ok(verified)) => {
                                judged.fee == 1 && judged.work_spent == verified.work_spent
                            }
                            (Err(JudgeRefusal::Script { input: 0, refusal }), Err(door)) => {
                                refusal == door
                                    && refusal.to_string() == door.to_string()
                                    && ours.as_ref().unwrap_err().not_judged()
                                        == !matches!(door, InputRefusal::Invalid(_))
                            }
                            _ => false,
                        };
                        if !same {
                            differences.push(format!(
                                "{} #{} v{version} spend {spend} {word:?} {origin:?}: \
                                 entry {ours:?}, door {door:?}",
                                case.file, case.index
                            ));
                        }
                    }
                }
            }
        }
    }
    println!("the entry against verify_input: {runs:?}");
    assert!(differences.is_empty(), "{}", differences.join("\n"));
    let spends = |file| runs[&(file, "spends")];
    assert_eq!(
        SPEND_FILES.map(spends),
        [458, 598, 432],
        "the spends of the three vector files"
    );
    // 2 versions; 2 origins before Chronicle and 3 after it, under each of 2 words
    assert_eq!(
        SPEND_FILES.map(|file| runs[&(file, "runs")]),
        [458, 598, 432].map(|n| n * 20)
    );
}

// ============================================================================
// (b) Plain against extended, and both against the pieces composed by hand
// ============================================================================

/// A generated transaction and its coins.
struct Generated {
    raw: Raw,
    coins: Vec<Coin>,
}

/// `inputs` inputs: every sixth a signed pay-to-public-key-hash spend, the others scripts whose
/// verdict follows the coin's era or does not; coins of both eras, and of the spend's own block
/// or of none. With `faults`, a coin may be a young coinbase's or worth the money limit.
fn generated(inputs: usize, seed: u64, word: Word, faults: bool) -> Generated {
    let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    let key = PrivateKey::from_bytes(&[7u8; 32]).unwrap();
    let address = key.public_key().to_address();
    let mut spend = Transaction::new();
    let mut coins = Vec::new();
    for n in 0..inputs {
        let origin = match (rng.below(6), word) {
            (0, _) => CoinOrigin::MinedAt(10_000),
            (1, _) => CoinOrigin::MinedAt(14_999),
            (2, _) => CoinOrigin::MinedAt(15_000),
            (3, _) => CoinOrigin::MinedAt(15_950),
            (4, _) => CoinOrigin::MinedAt(AFTER_CHRONICLE),
            (_, Word::Block) => CoinOrigin::SameBlock,
            (_, Word::Standard) => CoinOrigin::Unmined,
        };
        let chronicle = !matches!(origin, CoinOrigin::MinedAt(height) if height < 15_000);
        let (lock, unlock) = match rng.below(4) {
            _ if n % 6 == 0 => (
                P2PKH::lock_from_address(&address).unwrap().to_binary(),
                None,
            ),
            0 => (TRUE_LOCK.to_vec(), Some(vec![])),
            1 => (vec![0x52, 0x87], Some(vec![0x52])),
            // valid by the coin's era alone; without faults, only where it is valid
            _ if chronicle || faults => (CHRONICLE_LOCK.to_vec(), Some(vec![])),
            _ => (TRUE_LOCK.to_vec(), Some(vec![])),
        };
        let mut facts = CoinFacts::new(10_000, origin);
        if faults && unlock.is_some() {
            match rng.below(40) {
                0 => facts = facts.with_coinbase(true),
                1 => facts.satoshis = MAX_MONEY,
                _ => {}
            }
        }
        let mut funding = Transaction::new();
        let mut mined = TransactionInput::new(Txid::from_wire_bytes([n as u8 + 1; 32]), n as u32);
        mined.unlocking_script = Some(UnlockingScript::new());
        funding.add_input(mined).unwrap();
        let funded = LockingScript::from_binary(&lock).unwrap();
        funding
            .add_output(TransactionOutput::new(facts.satoshis, funded))
            .unwrap();
        let mut input = TransactionInput::with_source_transaction(funding, 0);
        match unlock {
            Some(unlock) => {
                input.set_unlocking_script(UnlockingScript::from_binary(&unlock).unwrap());
            }
            None => {
                input.set_unlocking_script_template(P2PKH::unlock(&key, SignOutputs::All, false));
            }
        }
        spend.add_input(input).unwrap();
        coins.push((facts, lock));
    }
    spend.add_p2pkh_output(&address, Some(9_000)).unwrap();
    futures::executor::block_on(spend.sign()).unwrap();
    Generated {
        raw: Raw::of(&spend),
        coins,
    }
}

/// The two answers equal: a fee and work by their fields, a refusal whole.
fn same(ours: &Answer, hand: &Result<(u64, u64), JudgeRefusal>) -> bool {
    match (ours, hand) {
        (Ok(judged), Ok((fee, work))) => judged.fee == *fee && judged.work_spent == *work,
        (Err(ours), Err(hand)) => ours == hand,
        _ => false,
    }
}

/// The answer composed by hand, the fee and the work: `check_inputs`, then `verify_input` for
/// each input in order under `word_for_input`.
fn hand(raw: &Raw, coins: &[Coin], spend: u32, word: Word) -> Result<(u64, u64), JudgeRefusal> {
    let bytes = raw.plain();
    let tx = Transaction::from_binary(&bytes).unwrap();
    let position = |txid: &[u8; 32], index: u32| {
        let same = |input: &RawInput| input.txid == *txid && input.index == index;
        raw.inputs.iter().position(same)
    };
    let fee = check_inputs(&tx, spend, |txid, index| {
        Some(coins[position(txid.as_wire_bytes(), index)?].0)
    })
    .map_err(JudgeRefusal::Coins)?;
    let prepared = SpendingTransaction::from_bytes(&bytes).unwrap();
    let mut work_spent = 0;
    for (input, (facts, lock)) in coins.iter().enumerate() {
        let height = match facts.origin {
            CoinOrigin::MinedAt(height) => height,
            _ => spend,
        };
        let flags = regtest()
            .word_for_input(word, Some(spend), Some(height))
            .unwrap();
        let rules = InputRules::under(flags).unwrap();
        match prepared.verify_input(input, lock, facts.satoshis, &rules) {
            Ok(verified) => work_spent += verified.work_spent,
            Err(refusal) => return Err(JudgeRefusal::Script { input, refusal }),
        }
    }
    Ok((fee, work_spent))
}

#[test]
fn plain_and_extended_bytes_give_one_answer_and_it_is_the_pieces_composed_by_hand_1848() {
    let (mut transactions, mut valid, mut refused) = (0, 0, 0);
    let mut differences = Vec::new();
    for inputs in 1..=50usize {
        for (word, faults) in [
            (Word::Block, false),
            (Word::Block, true),
            (Word::Standard, false),
            (Word::Standard, true),
        ] {
            let seed = inputs as u64 * 4 + u64::from(faults) * 2 + u64::from(word == Word::Block);
            let Generated { raw, coins } = generated(inputs, seed, word, faults);
            let context = context(AFTER_CHRONICLE, word);
            let (plain_format, plain) = judge_bytes(&raw.plain(), &coins, &context);
            let (extended_format, extended) = judge_bytes(&raw.extended(&coins), &coins, &context);
            assert_eq!(
                (plain_format, extended_format),
                (TxFormat::Plain, TxFormat::Extended)
            );
            let hand = hand(&raw, &coins, AFTER_CHRONICLE, word);
            transactions += 1;
            match &plain {
                Ok(_) => valid += 1,
                Err(_) => refused += 1,
            }
            if plain != extended || !same(&plain, &hand) {
                differences.push(format!(
                    "{inputs} inputs {word:?} faults {faults}: plain {plain:?}, \
                     extended {extended:?}, by hand {hand:?}"
                ));
            }
            if !faults {
                assert!(plain.is_ok(), "{inputs} inputs {word:?}: {plain:?}");
            }
        }
    }
    println!(
        "plain against extended: {transactions} transactions, {valid} valid, {refused} refused"
    );
    assert!(differences.is_empty(), "{}", differences.join("\n"));
    assert_eq!(transactions, 200);
    assert!(
        valid >= 100 && refused >= 30,
        "{valid} valid, {refused} refused"
    );
}

// ============================================================================
// (c) Each origin: the word it gets, or its typed answer
// ============================================================================

/// One input that spends `CHRONICLE_LOCK`: valid exactly where the coin's era is Chronicle's.
fn era_spend() -> Raw {
    Raw::spending(&[&[]], &[9])
}

fn era_answer(origin: CoinOrigin, spend: u32, word: Word) -> Answer {
    let coins = [coin(10, origin, CHRONICLE_LOCK)];
    judge(&era_spend(), &coins, &context(spend, word))
}

fn invalid_at(answer: &Answer, at: usize) -> bool {
    matches!(
        answer,
        Err(JudgeRefusal::Script { input, refusal: InputRefusal::Invalid(_) }) if *input == at
    ) && !answer.as_ref().unwrap_err().not_judged()
}

#[test]
fn a_mined_coin_takes_its_own_era_and_the_spend_the_transactions_1848() {
    for word in [Word::Block, Word::Standard] {
        // the coin's era is its own height's, never the spend's
        let answer = era_answer(CoinOrigin::MinedAt(14_999), AFTER_CHRONICLE, word);
        assert!(invalid_at(&answer, 0), "{answer:?}");
        let answer = era_answer(CoinOrigin::MinedAt(15_000), AFTER_CHRONICLE, word);
        assert_eq!(answer.unwrap().fee, 1);
        let answer = era_answer(CoinOrigin::MinedAt(AFTER_CHRONICLE), AFTER_CHRONICLE, word);
        assert_eq!(answer.unwrap().fee, 1);
        // a height above the spend's is not judged
        let above = era_answer(
            CoinOrigin::MinedAt(AFTER_CHRONICLE + 1),
            AFTER_CHRONICLE,
            word,
        );
        let height = AFTER_CHRONICLE + 1;
        assert_eq!(
            above,
            Err(JudgeRefusal::CoinAboveSpend { input: 0, height })
        );
        // a coin from before Genesis is judged, by its own era too: an executed `OP_RETURN`
        // on a true stack fails for it alone (#1850)
        let before = era_answer(CoinOrigin::MinedAt(9_999), AFTER_CHRONICLE, word);
        assert!(invalid_at(&before, 0), "{before:?}");
        for (height, valid) in [(9_999, false), (10_000, true)] {
            let coins = [coin(10, CoinOrigin::MinedAt(height), &[0x51, 0x6a])];
            let answer = judge(&era_spend(), &coins, &context(AFTER_CHRONICLE, word));
            assert_eq!(answer.is_ok(), valid, "{height}: {answer:?}");
            assert_eq!(invalid_at(&answer, 0), !valid, "{height}: {answer:?}");
        }
        let coins = [coin(10, CoinOrigin::MinedAt(9_999), TRUE_LOCK)];
        let answer = judge(&era_spend(), &coins, &context(AFTER_CHRONICLE, word));
        assert_eq!(answer.unwrap().fee, 1);
        // and a spend from before Genesis has none
        let spend = era_answer(CoinOrigin::MinedAt(9_000), 9_999, word);
        let cause = NotJudgedCause::PreGenesisSpend {
            height: 9_999,
            genesis_height: 10_000,
        };
        assert_eq!(spend, Err(JudgeRefusal::Word { input: 0, cause }));
    }
}

#[test]
fn a_coin_of_the_same_block_has_the_spends_height_under_the_block_word_alone_1848() {
    let answer = era_answer(CoinOrigin::SameBlock, AFTER_CHRONICLE, Word::Block);
    assert_eq!(answer.unwrap().fee, 1);
    let answer = era_answer(CoinOrigin::SameBlock, BEFORE_CHRONICLE, Word::Block);
    assert!(invalid_at(&answer, 0), "{answer:?}");
    for spend in [BEFORE_CHRONICLE, AFTER_CHRONICLE] {
        let answer = era_answer(CoinOrigin::SameBlock, spend, Word::Standard);
        assert_eq!(
            answer,
            Err(JudgeRefusal::SameBlockOutsideBlock { input: 0 })
        );
    }
}

#[test]
fn an_unmined_coin_has_the_spends_height_under_the_standard_word_and_is_refused_in_a_block_1848() {
    let answer = era_answer(CoinOrigin::Unmined, AFTER_CHRONICLE, Word::Standard);
    assert_eq!(answer.unwrap().fee, 1);
    let answer = era_answer(CoinOrigin::Unmined, BEFORE_CHRONICLE, Word::Standard);
    assert!(invalid_at(&answer, 0), "{answer:?}");
    for spend in [BEFORE_CHRONICLE, AFTER_CHRONICLE] {
        let answer = era_answer(CoinOrigin::Unmined, spend, Word::Block);
        let refusal = answer.unwrap_err();
        assert_eq!(refusal, JudgeRefusal::UnminedInBlock { input: 0 });
        assert!(!refusal.not_judged());
        assert!(refusal
            .to_string()
            .starts_with("bad-txns-inputs-missingorspent"));
    }
    // refused before any script runs: a script that would spend all the work is never reached
    let raw = Raw::spending(&[&[], &[]], &[1]);
    let coins = [
        coin(10, CoinOrigin::MinedAt(15_000), &[0x00]),
        coin(10, CoinOrigin::Unmined, TRUE_LOCK),
    ];
    let answer = judge(&raw, &coins, &context(AFTER_CHRONICLE, Word::Block));
    assert_eq!(answer, Err(JudgeRefusal::UnminedInBlock { input: 1 }));
}

#[test]
fn an_unknown_origin_is_never_given_an_era_and_never_judged_1848() {
    for word in [Word::Block, Word::Standard] {
        for spend in [BEFORE_CHRONICLE, AFTER_CHRONICLE] {
            // a script any era passes: no era makes this a verdict
            let coins = [coin(10, CoinOrigin::Unknown, TRUE_LOCK)];
            let answer = judge(&era_spend(), &coins, &context(spend, word));
            assert_eq!(answer, Err(JudgeRefusal::OriginUnknown { input: 0 }));
        }
    }
    // the input is named, and an unknown coin is asked before the coins' rules and any script
    let raw = Raw::spending(&[&[], &[], &[]], &[1]);
    let coins = [
        coin(MAX_MONEY + 1, CoinOrigin::MinedAt(15_000), &[0x00]),
        coin(10, CoinOrigin::MinedAt(15_000), TRUE_LOCK),
        coin(10, CoinOrigin::Unknown, TRUE_LOCK),
    ];
    let answer = judge(&raw, &coins, &context(AFTER_CHRONICLE, Word::Block));
    assert_eq!(answer, Err(JudgeRefusal::OriginUnknown { input: 2 }));
}

/// Every answer that is no verdict: an `Err`, `not_judged`, and never a fee by `is_ok`, by `?`
/// or by `ok()`. No conversion into the crate's `Error` exists (a `compile_fail` doc test of
/// `JudgeRefusal`).
#[test]
fn an_answer_that_is_not_judged_is_never_read_as_valid_1848() {
    let block = context(AFTER_CHRONICLE, Word::Block);
    let standard = context(AFTER_CHRONICLE, Word::Standard);
    let one = era_spend();
    let ok = [coin(10, CoinOrigin::MinedAt(15_000), TRUE_LOCK)];
    let carried = [coin(11, CoinOrigin::MinedAt(15_000), TRUE_LOCK)];
    let not_judged: Vec<(&str, Answer)> = vec![
        ("no coins", judge(&one, &[], &block)),
        (
            "a carried coin that differs",
            judge_bytes(&one.extended(&carried), &ok, &block).1,
        ),
        (
            "an unknown origin",
            judge(&one, &[coin(10, CoinOrigin::Unknown, TRUE_LOCK)], &block),
        ),
        (
            "a coin above the spend",
            judge(
                &one,
                &[coin(10, CoinOrigin::MinedAt(16_001), TRUE_LOCK)],
                &block,
            ),
        ),
        (
            "a coin of the spend's block under the standard word",
            judge(
                &one,
                &[coin(10, CoinOrigin::SameBlock, TRUE_LOCK)],
                &standard,
            ),
        ),
        (
            "a spend from before Genesis",
            judge(&one, &ok, &context(9_999, Word::Block)),
        ),
        (
            "a coinbase's coin in no block that is not known",
            judge(
                &one,
                &[(
                    CoinFacts::new(10, CoinOrigin::Unknown).with_coinbase(true),
                    TRUE_LOCK.to_vec(),
                )],
                &block,
            ),
        ),
        (
            "a work budget exhausted",
            judge(&one, &ok, &block.clone().with_work_limit(0)),
        ),
    ];
    assert_eq!(not_judged.len(), 8);
    for (name, answer) in not_judged {
        assert!(!answer.is_ok(), "{name}: {answer:?}");
        assert!(answer.clone().ok().is_none(), "{name}");
        let through_question_mark = || -> Result<u64, JudgeRefusal> { Ok(answer.clone()?.fee) };
        let refusal = through_question_mark().expect_err(name);
        assert!(refusal.not_judged(), "{name}: {refusal:?}");
    }
    // and the coins' own not-judged answers
    let unknown_coinbase = CoinFacts::new(10, CoinOrigin::MinedAt(15_000));
    let confiscation = Raw {
        outputs: vec![(1, vec![0x00, 0x6a, 0x04, b'c', b'f', b't', b'x'])],
        ..era_spend()
    };
    let answer = judge(
        &confiscation,
        &[(unknown_coinbase, TRUE_LOCK.to_vec())],
        &block,
    );
    let refusal = answer.unwrap_err();
    assert_eq!(
        refusal,
        JudgeRefusal::Coins(CoinsRefusal::ConfiscationNotJudged)
    );
    assert!(refusal.not_judged());
}

// ============================================================================
// (d) The carried coin
// ============================================================================

#[test]
fn a_carried_coin_that_differs_is_refused_by_its_input_and_never_judged_in_the_callers_place_1848()
{
    let block = context(AFTER_CHRONICLE, Word::Block);
    let raw = Raw::spending(&[&[], &[]], &[1]);
    let callers = [
        coin(10, CoinOrigin::MinedAt(15_000), TRUE_LOCK),
        coin(10, CoinOrigin::MinedAt(15_000), TRUE_LOCK),
    ];
    // carried and caller's equal: judged, the caller's fee
    let (format, answer) = judge_bytes(&raw.extended(&callers), &callers, &block);
    assert_eq!(format, TxFormat::Extended);
    assert_eq!(answer.unwrap().fee, 19);

    // the amount alone differs, at input 1
    let mut carried = callers.clone();
    carried[1].0.satoshis = 11;
    let (_, answer) = judge_bytes(&raw.extended(&carried), &callers, &block);
    assert_eq!(answer, Err(JudgeRefusal::CarriedCoinDiffers { input: 1 }));

    // the script alone differs, at input 0
    let mut carried = callers.clone();
    carried[0].1 = vec![0x51, 0x51, 0x87];
    let (_, answer) = judge_bytes(&raw.extended(&carried), &callers, &block);
    assert_eq!(answer, Err(JudgeRefusal::CarriedCoinDiffers { input: 0 }));

    // the sender's coin would pass and pay a fee; the caller's script fails and its amount is
    // below the outputs: neither the sender's verdict nor the caller's is given
    let senders = [
        coin(10, CoinOrigin::MinedAt(15_000), TRUE_LOCK),
        coin(10, CoinOrigin::MinedAt(15_000), TRUE_LOCK),
    ];
    let failing = [
        coin(10, CoinOrigin::MinedAt(15_000), &[0x00]),
        coin(10, CoinOrigin::MinedAt(15_000), TRUE_LOCK),
    ];
    let (_, answer) = judge_bytes(&raw.extended(&senders), &failing, &block);
    assert_eq!(answer, Err(JudgeRefusal::CarriedCoinDiffers { input: 0 }));
    // the same transaction as plain bytes: the caller's coin decides
    let answer = judge(&raw, &failing, &block);
    assert!(invalid_at(&answer, 0), "{answer:?}");
    // a sender that claims more value than the caller holds
    let mut rich = callers.clone();
    rich[0].0.satoshis = 1_000;
    let poor = Raw::spending(&[&[], &[]], &[500]);
    let (_, answer) = judge_bytes(&poor.extended(&rich), &callers, &block);
    assert_eq!(answer, Err(JudgeRefusal::CarriedCoinDiffers { input: 0 }));
    let below = CoinsRefusal::InputsBelowOutputs {
        value_in: 20,
        value_out: 500,
    };
    assert_eq!(
        judge(&poor, &callers, &block),
        Err(JudgeRefusal::Coins(below))
    );
}

#[test]
fn the_extended_marker_is_all_six_bytes_1848() {
    // plain bytes whose first input's outpoint begins `00 00 00 00 EF`: five of the six
    let mut raw = Raw::spending(&[&[]], &[9]);
    raw.inputs[0].txid[..5].copy_from_slice(&[0, 0, 0, 0, 0xEF]);
    let plain = raw.plain();
    assert_eq!(plain[5..10], [0, 0, 0, 0, 0xEF]);
    let (tx, format) = SpendingTransaction::from_plain_or_extended(&plain).unwrap();
    assert_eq!(format, TxFormat::Plain);
    assert_eq!(tx.plain_bytes(), plain);
    // a byte after the plain transaction is refused
    let mut longer = plain.clone();
    longer.push(0);
    assert!(SpendingTransaction::from_plain_or_extended(&longer).is_err());
    assert_eq!(
        tx.txid().to_string(),
        Transaction::from_binary(&plain).unwrap().id()
    );
    // the one plain transaction with all six: 10 bytes, no input, no output
    let ten = [2, 0, 0, 0, 0, 0, 0, 0, 0, 0xEF];
    let (tx, format) = SpendingTransaction::from_plain_or_extended(&ten).unwrap();
    assert_eq!((format, tx.input_count()), (TxFormat::Plain, 0));
    assert_eq!(tx.plain_bytes(), ten);
    // extended bytes: the plain bytes and the txid are the transaction's own
    let coins = [coin(10, CoinOrigin::MinedAt(15_000), TRUE_LOCK)];
    let (tx, format) = SpendingTransaction::from_plain_or_extended(&raw.extended(&coins)).unwrap();
    assert_eq!(format, TxFormat::Extended);
    assert_eq!(tx.plain_bytes(), plain);
    // a byte more, a byte fewer, a marker byte changed: refused
    let extended = raw.extended(&coins);
    let mut more = extended.clone();
    more.push(0);
    assert!(SpendingTransaction::from_plain_or_extended(&more).is_err());
    let fewer = &extended[..extended.len() - 1];
    assert!(SpendingTransaction::from_plain_or_extended(fewer).is_err());
    for at in 4..10 {
        let mut changed = extended.clone();
        changed[at] ^= 1;
        assert!(
            SpendingTransaction::from_plain_or_extended(&changed).is_err(),
            "{at}"
        );
    }
}

// ============================================================================
// (e) Amounts: read at every value, refused by the money range
// ============================================================================

#[test]
fn every_64_bit_amount_is_read_and_the_refusal_is_the_money_ranges_1848() {
    let block = context(AFTER_CHRONICLE, Word::Block);
    let amounts = [
        (1 << 53) - 1,
        1 << 53,
        (1 << 53) + 1,
        MAX_MONEY - 1,
        MAX_MONEY,
        MAX_MONEY + 1,
        u64::MAX - 1,
        u64::MAX,
    ];
    let (mut read, mut in_range) = (0, 0);
    let mined = |satoshis| [coin(satoshis, CoinOrigin::MinedAt(15_000), TRUE_LOCK)];
    for amount in amounts {
        // as the coin's amount, carried by extended bytes; and as an output's
        let raw = Raw::spending(&[&[]], &[amount]);
        let coins = mined(amount);
        // the money range's refusal of the output, as the node reads the amount
        let outputs = if amount > i64::MAX as u64 {
            TransactionRefusal::AmountNegative { output: 0 }
        } else {
            TransactionRefusal::AmountTooLarge { output: 0 }
        };
        for bytes in [raw.plain(), raw.extended(&coins)] {
            let (tx, _) = SpendingTransaction::from_plain_or_extended(&bytes).unwrap();
            assert_eq!(tx.plain_bytes(), raw.plain(), "{amount}");
            read += 1;
            let answer = tx.judge_against_coins(&lent(&coins), &block);
            let expected = if amount <= MAX_MONEY {
                in_range += 1;
                Ok(0)
            } else {
                Err(JudgeRefusal::Outputs(outputs))
            };
            assert_eq!(answer.map(|judged| judged.fee), expected, "{amount}");
        }
        if amount > MAX_MONEY {
            // an output above the limit beside a coin within it
            let answer = judge(&raw, &mined(MAX_MONEY), &block);
            assert_eq!(answer, Err(JudgeRefusal::Outputs(outputs)));
            // a coin above the limit beside an output within it: the coins' range
            let small = Raw::spending(&[&[]], &[1]);
            let refused = CoinsRefusal::ValueOutOfRange { input: 0 };
            let answer = judge(&small, &coins, &block);
            assert_eq!(answer, Err(JudgeRefusal::Coins(refused)));
        }
    }
    assert_eq!((read, in_range), (16, 4));
}

// ============================================================================
// (f) The coin rules, in the node's order
// ============================================================================

fn coinbase(satoshis: u64, height: u32) -> Coin {
    let facts = CoinFacts::new(satoshis, CoinOrigin::MinedAt(height)).with_coinbase(true);
    (facts, TRUE_LOCK.to_vec())
}

#[test]
fn a_coinbase_coin_is_mature_at_a_depth_of_100_1848() {
    let block = context(AFTER_CHRONICLE, Word::Block);
    let raw = Raw::spending(&[&[]], &[9]);
    let early = judge(&raw, &[coinbase(10, AFTER_CHRONICLE - 99)], &block);
    let premature = CoinsRefusal::PrematureCoinbase {
        input: 0,
        depth: 99,
    };
    assert_eq!(early, Err(JudgeRefusal::Coins(premature)));
    assert!(!early.unwrap_err().not_judged());
    let mature = judge(&raw, &[coinbase(10, AFTER_CHRONICLE - 100)], &block);
    assert_eq!(mature.unwrap().fee, 1);
    // of the spend's own block: a depth of 0
    let same = (
        CoinFacts::new(10, CoinOrigin::SameBlock).with_coinbase(true),
        TRUE_LOCK.to_vec(),
    );
    let premature = CoinsRefusal::PrematureCoinbase { input: 0, depth: 0 };
    assert_eq!(
        judge(&raw, &[same], &block),
        Err(JudgeRefusal::Coins(premature))
    );
}

#[test]
fn the_money_range_is_asked_of_each_coin_and_of_the_sum_before_the_outputs_1848() {
    let block = context(AFTER_CHRONICLE, Word::Block);
    let two = Raw::spending(&[&[], &[]], &[1]);
    let mined = |satoshis| coin(satoshis, CoinOrigin::MinedAt(15_000), TRUE_LOCK);
    // each coin within the range, the sum above it
    let answer = judge(&two, &[mined(MAX_MONEY), mined(1)], &block);
    let out_of_range = |input| Err(JudgeRefusal::Coins(CoinsRefusal::ValueOutOfRange { input }));
    assert_eq!(answer, out_of_range(1));
    let answer = judge(&two, &[mined(MAX_MONEY - 1), mined(1)], &block);
    assert_eq!(answer.unwrap().fee, MAX_MONEY - 1);
    // a sum that leaves 64 bits is out of range, before the outputs are compared: these coins
    // wrap to 1, below the 5 of the outputs
    let wraps = Raw::spending(&[&[], &[]], &[5]);
    let answer = judge(&wraps, &[mined(u64::MAX), mined(2)], &block);
    assert_eq!(answer, out_of_range(0));
    let answer = judge(&wraps, &[mined(2), mined(u64::MAX)], &block);
    assert_eq!(answer, out_of_range(1));
    // maturity before the range, input by input
    let answer = judge(
        &two,
        &[coinbase(MAX_MONEY + 1, AFTER_CHRONICLE), mined(1)],
        &block,
    );
    let premature = CoinsRefusal::PrematureCoinbase { input: 0, depth: 0 };
    assert_eq!(answer, Err(JudgeRefusal::Coins(premature)));
    // value in against value out
    let below = CoinsRefusal::InputsBelowOutputs {
        value_in: 4,
        value_out: 5,
    };
    assert_eq!(
        judge(&wraps, &[mined(2), mined(2)], &block),
        Err(JudgeRefusal::Coins(below))
    );
    assert_eq!(judge(&wraps, &[mined(2), mined(3)], &block).unwrap().fee, 0);
    // the coins before the scripts: a failing script beside coins below the outputs
    let failing = coin(2, CoinOrigin::MinedAt(15_000), &[0x00]);
    assert_eq!(
        judge(&wraps, &[failing, mined(2)], &block),
        Err(JudgeRefusal::Coins(below))
    );
}

// ============================================================================
// (g) The count of coins, the budgets, the shared midstates
// ============================================================================

#[test]
fn the_number_of_coins_is_the_number_of_inputs_1848() {
    let block = context(AFTER_CHRONICLE, Word::Block);
    let raw = Raw::spending(&[&[], &[], &[]], &[1]);
    let mined = coin(10, CoinOrigin::MinedAt(15_000), TRUE_LOCK);
    for coins in [0usize, 1, 2, 4, 50] {
        let given = vec![mined.clone(); coins];
        let refusal = JudgeRefusal::CoinCount { coins, inputs: 3 };
        assert_eq!(judge(&raw, &given, &block), Err(refusal.clone()), "{coins}");
        assert!(refusal.not_judged());
        // extended bytes too, whatever they carry
        let carried = vec![mined.clone(); 3];
        let (_, answer) = judge_bytes(&raw.extended(&carried), &given, &block);
        assert_eq!(answer, Err(refusal));
    }
    assert_eq!(judge(&raw, &vec![mined; 3], &block).unwrap().fee, 29);
    // no input, no coin: nothing to index
    let empty = Raw::spending(&[], &[]);
    assert_eq!(judge(&empty, &[], &block).unwrap().fee, 0);
}

#[test]
fn the_work_of_every_input_is_charged_to_the_contexts_one_budget_1848() {
    let block = context(AFTER_CHRONICLE, Word::Block);
    let raw = Raw::spending(&[&[0x51], &[0x51], &[0x51]], &[1]);
    let lock: &[u8] = &[0x51, 0x87];
    let coins = vec![coin(10, CoinOrigin::MinedAt(15_000), lock); 3];
    let total = judge(&raw, &coins, &block).unwrap().work_spent;
    assert!(total >= 3 && total.is_multiple_of(3), "{total}");
    let exact = judge(&raw, &coins, &block.clone().with_work_limit(total));
    assert_eq!(exact.unwrap().work_spent, total);
    // one unit short: the last input declines, which is no verdict
    let short = judge(&raw, &coins, &block.clone().with_work_limit(total - 1));
    let Err(JudgeRefusal::Script { input: 2, refusal }) = &short else {
        panic!("{short:?}");
    };
    assert!(matches!(refusal, InputRefusal::Declined(_)), "{refusal:?}");
    assert!(short.unwrap_err().not_judged());
    // what one input needs, for three: the second declines
    let third = judge(&raw, &coins, &block.clone().with_work_limit(total / 3));
    assert!(
        matches!(&third, Err(JudgeRefusal::Script { input: 1, refusal })
        if matches!(refusal, InputRefusal::Declined(_))),
        "{third:?}"
    );
    // a memory budget is each input's
    let tight = judge(&raw, &coins, &block.clone().with_memory_limit(0));
    assert!(
        matches!(&tight, Err(JudgeRefusal::Script { input: 0, refusal })
        if matches!(refusal, InputRefusal::Declined(_))),
        "{tight:?}"
    );
}

/// A transaction of signed pay-to-public-key-hash inputs alone.
fn signed(inputs: usize) -> Generated {
    let key = PrivateKey::from_bytes(&[7u8; 32]).unwrap();
    let address = key.public_key().to_address();
    let mut spend = Transaction::new();
    for n in 0..inputs {
        let mut funding = Transaction::new();
        let mut mined = TransactionInput::new(Txid::from_wire_bytes([n as u8 + 1; 32]), 0);
        mined.unlocking_script = Some(UnlockingScript::new());
        funding.add_input(mined).unwrap();
        let lock = P2PKH::lock_from_address(&address).unwrap();
        funding
            .add_output(TransactionOutput::new(10_000, lock))
            .unwrap();
        let mut input = TransactionInput::with_source_transaction(funding, 0);
        input.set_unlocking_script_template(P2PKH::unlock(&key, SignOutputs::All, false));
        spend.add_input(input).unwrap();
    }
    spend.add_p2pkh_output(&address, Some(9_000)).unwrap();
    futures::executor::block_on(spend.sign()).unwrap();
    let lock = P2PKH::lock_from_address(&address).unwrap().to_binary();
    Generated {
        raw: Raw::of(&spend),
        coins: vec![coin(10_000, CoinOrigin::MinedAt(15_000), &lock); inputs],
    }
}

#[test]
fn the_midstates_are_hashed_once_for_all_the_inputs_1848() {
    let Generated { raw, coins } = signed(3);
    let block = context(AFTER_CHRONICLE, Word::Block);
    let judged = judge(&raw, &coins, &block).unwrap();
    assert_eq!(judged.fee, 21_000);
    let flags = regtest()
        .word_for_input(Word::Block, Some(AFTER_CHRONICLE), Some(15_000))
        .unwrap();
    let rules = InputRules::under(flags).unwrap();
    let bytes = raw.plain();
    let work = |prepared: &SpendingTransaction, input: usize| {
        let (facts, lock) = &coins[input];
        let verified = prepared.verify_input(input, lock, facts.satoshis, &rules);
        verified.unwrap().work_spent
    };
    let shared = SpendingTransaction::from_bytes(&bytes).unwrap();
    let once: u64 = (0..3).map(|input| work(&shared, input)).sum();
    let each: u64 = (0..3)
        .map(|input| work(&SpendingTransaction::from_bytes(&bytes).unwrap(), input))
        .sum();
    assert!(once < each, "midstates shared {once}, rebuilt {each}");
    assert_eq!(judged.work_spent, once);
}

// ============================================================================
// (h) The script fixtures the node oracle was asked
// ============================================================================

/// A fixture: its name, the transaction, its coins, the spend's height and word, and the input
/// whose scripts fail (`None`: every input passes).
struct Fixture {
    name: &'static str,
    raw: Raw,
    coins: Vec<Coin>,
    spend: u32,
    word: Word,
    fails_at: Option<usize>,
}

fn fixtures() -> Vec<Fixture> {
    let one = |name, unlock: &[u8], lock: &[u8], origin, spend, word, fails: bool| Fixture {
        name,
        raw: Raw::spending(&[unlock], &[9]),
        coins: vec![coin(10, origin, lock)],
        spend,
        word,
        fails_at: fails.then_some(0),
    };
    let mined = CoinOrigin::MinedAt;
    let (before, after) = (BEFORE_CHRONICLE, AFTER_CHRONICLE);
    let (block, standard) = (Word::Block, Word::Standard);
    let era = CHRONICLE_LOCK;
    let mut fixtures = vec![
        one("true", &[], TRUE_LOCK, mined(12_000), after, block, false),
        one("false", &[], &[0x00], mined(12_000), after, block, true),
        one(
            "number-equal",
            &[0x52],
            &[0x52, 0x87],
            mined(12_000),
            after,
            block,
            false,
        ),
        one(
            "number-unequal",
            &[0x53],
            &[0x52, 0x87],
            mined(12_000),
            after,
            block,
            true,
        ),
        one(
            "era/coin-14999-block",
            &[],
            era,
            mined(14_999),
            after,
            block,
            true,
        ),
        one(
            "era/coin-15000-block",
            &[],
            era,
            mined(15_000),
            after,
            block,
            false,
        ),
        one(
            "era/coin-14999-standard",
            &[],
            era,
            mined(14_999),
            after,
            standard,
            true,
        ),
        one(
            "era/coin-15000-standard",
            &[],
            era,
            mined(15_000),
            after,
            standard,
            false,
        ),
        one(
            "era/same-block-16000",
            &[],
            era,
            CoinOrigin::SameBlock,
            after,
            block,
            false,
        ),
        one(
            "era/same-block-12000",
            &[],
            era,
            CoinOrigin::SameBlock,
            before,
            block,
            true,
        ),
        one(
            "era/unmined-16000",
            &[],
            era,
            CoinOrigin::Unmined,
            after,
            standard,
            false,
        ),
        one(
            "era/unmined-12000",
            &[],
            era,
            CoinOrigin::Unmined,
            before,
            standard,
            true,
        ),
    ];
    let Generated { raw, coins } = signed(3);
    let mut broken = raw.clone();
    // a byte of the second input's signature
    broken.inputs[1].unlock[10] ^= 0x55;
    for word in [block, standard] {
        fixtures.push(Fixture {
            name: "p2pkh-x3",
            raw: raw.clone(),
            coins: coins.clone(),
            spend: after,
            word,
            fails_at: None,
        });
        fixtures.push(Fixture {
            name: "p2pkh-x3-broken-signature",
            raw: broken.clone(),
            coins: coins.clone(),
            spend: after,
            word,
            fails_at: Some(1),
        });
    }
    fixtures
}

/// Each fixture answers as the node oracle answered it (the pull request holds each verdict).
#[test]
fn the_script_fixtures_answer_as_the_node_oracle_did_1848() {
    let fixtures = fixtures();
    assert_eq!(fixtures.len(), 16);
    for fixture in &fixtures {
        let context = context(fixture.spend, fixture.word);
        let answer = judge(&fixture.raw, &fixture.coins, &context);
        let name = (fixture.name, fixture.word);
        match fixture.fails_at {
            None => assert!(answer.is_ok(), "{name:?}: {answer:?}"),
            Some(input) => assert!(invalid_at(&answer, input), "{name:?}: {answer:?}"),
        }
    }
}

// ============================================================================
// (i) Outputs outside the money range: the node's refusal, before anything not judged
// ============================================================================

/// The three shapes of outputs outside the money range, each with the node's refusal
/// (`src/validation.cpp:542-556`): one output above the limit, one the node reads as negative,
/// two within the limit whose sum is not.
fn outputs_out_of_range() -> [(Vec<u64>, TransactionRefusal, &'static str); 3] {
    [
        (
            vec![MAX_MONEY + 1],
            TransactionRefusal::AmountTooLarge { output: 0 },
            "bad-txns-vout-toolarge",
        ),
        (
            vec![u64::MAX],
            TransactionRefusal::AmountNegative { output: 0 },
            "bad-txns-vout-negative",
        ),
        (
            vec![MAX_MONEY, 1],
            TransactionRefusal::TotalTooLarge { output: 1 },
            "bad-txns-txouttotal-toolarge",
        ),
    ]
}

/// The node refuses outputs outside the money range before it looks at an input
/// (`src/validation.cpp:540-557`). So does the entry: whatever is not known of a coin, and
/// whatever its script does, the answer is that refusal, a verdict.
#[test]
fn outputs_outside_the_money_range_are_refused_before_anything_not_judged_and_any_script_1848() {
    let block = context(AFTER_CHRONICLE, Word::Block);
    let standard = context(AFTER_CHRONICLE, Word::Standard);
    let mined = CoinOrigin::MinedAt(15_000);
    let mut refused = 0;
    for (amounts, refusal, reason) in outputs_out_of_range() {
        let raw = Raw::spending(&[&[]], &amounts);
        let carried = [coin(11, mined, TRUE_LOCK)];
        let answers: Vec<(&str, Answer)> = vec![
            ("alone", judge(&raw, &[coin(10, mined, TRUE_LOCK)], &block)),
            (
                "an unknown origin",
                judge(&raw, &[coin(10, CoinOrigin::Unknown, TRUE_LOCK)], &block),
            ),
            (
                "a failing script",
                judge(&raw, &[coin(MAX_MONEY, mined, &[0x00])], &block),
            ),
            (
                "a coin above the spend",
                judge(
                    &raw,
                    &[coin(10, CoinOrigin::MinedAt(16_001), TRUE_LOCK)],
                    &block,
                ),
            ),
            ("no coins", judge(&raw, &[], &block)),
            (
                "a carried coin that differs",
                judge_bytes(
                    &raw.extended(&carried),
                    &[coin(10, mined, TRUE_LOCK)],
                    &block,
                )
                .1,
            ),
            (
                "a coin of the spend's block under the standard word",
                judge(
                    &raw,
                    &[coin(10, CoinOrigin::SameBlock, TRUE_LOCK)],
                    &standard,
                ),
            ),
            (
                "a coin from before Genesis",
                judge(&raw, &[coin(10, CoinOrigin::MinedAt(1), TRUE_LOCK)], &block),
            ),
            (
                "a work budget exhausted",
                judge(
                    &raw,
                    &[coin(MAX_MONEY, mined, TRUE_LOCK)],
                    &block.clone().with_work_limit(0),
                ),
            ),
        ];
        for (name, answer) in answers {
            let name = format!("{amounts:?} with {name}");
            assert_eq!(answer, Err(JudgeRefusal::Outputs(refusal)), "{name}");
            let answer = answer.unwrap_err();
            assert!(!answer.not_judged(), "{name}");
            assert_eq!(refusal.reject_reason(), Some(reason), "{name}");
            assert!(answer.to_string().starts_with(reason), "{name}: {answer}");
            refused += 1;
        }
    }
    assert_eq!(refused, 27);
}

/// The entry's refusal of the outputs is `check_regular_transaction`'s, on generated amounts
/// around every edge of the range; and where the regular check passes, the entry gives none.
#[test]
fn the_entrys_refusal_of_the_outputs_is_the_regular_checks_1848() {
    let block = context(AFTER_CHRONICLE, Word::Block);
    let edges = [
        0,
        1,
        MAX_MONEY / 2,
        MAX_MONEY / 2 + 1,
        MAX_MONEY - 1,
        MAX_MONEY,
        MAX_MONEY + 1,
        i64::MAX as u64,
        1 << 63,
        u64::MAX,
    ];
    let mut rng = Rng(0x1848_0DD5);
    let (mut refused, mut passed) = (0, 0);
    for _ in 0..2_000 {
        let count = 1 + rng.below(4) as usize;
        let amounts: Vec<u64> = (0..count)
            .map(|_| edges[rng.below(edges.len() as u64) as usize])
            .collect();
        let raw = Raw::spending(&[&[]], &amounts);
        let input = TransactionInput::new(Txid::from_wire_bytes([1; 32]), 0);
        let pays = |&amount: &u64| {
            TransactionOutput::new(amount, LockingScript::from_binary(TRUE_LOCK).unwrap())
        };
        let outputs = amounts.iter().map(pays).collect();
        let tx = Transaction::with_params(2, vec![input], outputs, 0);
        let regular = check_regular_transaction(&tx, AFTER_CHRONICLE, &regtest());
        // an unknown origin: the entry's answer is not judged, unless the outputs are refused
        let answer = judge(&raw, &[coin(10, CoinOrigin::Unknown, TRUE_LOCK)], &block);
        match regular {
            Err(refusal) => {
                assert_eq!(answer, Err(JudgeRefusal::Outputs(refusal)), "{amounts:?}");
                refused += 1;
            }
            Ok(()) => {
                let unknown = JudgeRefusal::OriginUnknown { input: 0 };
                assert_eq!(answer, Err(unknown), "{amounts:?}");
                passed += 1;
            }
        }
    }
    assert_eq!(
        (refused + passed, refused > 500, passed > 100),
        (2_000, true, true)
    );
}

// ============================================================================
// (j) Which element the entry reads
// ============================================================================

/// The first bytes of a confiscation transaction's first locking script
/// (`src/frozentxo_db.cpp:625-626`).
const CONFISCATION_MARKER: &[u8] = &[0x00, 0x6a, 0x04, b'c', b'f', b't', b'x'];

/// One input, `1 x 32 : 0` with an empty script, and an output of 1 satoshi for each locking
/// script, as the crate's own writer writes it.
fn written(locks: &[&[u8]]) -> Vec<u8> {
    let mut input = TransactionInput::new(Txid::from_wire_bytes([1; 32]), 0);
    input.unlocking_script = Some(UnlockingScript::new());
    let pays = |lock: &&[u8]| TransactionOutput::new(1, LockingScript::from_binary(lock).unwrap());
    let outputs = locks.iter().map(pays).collect();
    let bytes = Transaction::with_params(2, vec![input], outputs, 0).to_binary();
    // the writer kept every locking script, in its place
    let by_hand = Raw {
        outputs: locks.iter().map(|lock| (1, lock.to_vec())).collect(),
        ..Raw::spending(&[&[]], &[])
    };
    assert_eq!(bytes, by_hand.plain());
    bytes
}

/// `CFrozenTXODB::IsConfiscationTx` (`src/frozentxo_db.cpp:614-636`) reads `tx.vout.front()` and
/// no other output. A transaction whose first locking script begins with the marker is a
/// confiscation transaction, valid only if it is on a list the caller holds
/// (`src/validation.cpp:2562-2587`): not judged, whatever its other outputs and its scripts are.
/// The same outputs with the marker anywhere but first are an ordinary transaction's: the coins
/// and the scripts decide.
#[test]
fn the_confiscation_marker_is_read_in_the_first_output_and_no_other_1848() {
    let block = context(AFTER_CHRONICLE, Word::Block);
    let mined = |lock: &[u8]| [coin(10, CoinOrigin::MinedAt(15_000), lock)];
    let not_judged = JudgeRefusal::Coins(CoinsRefusal::ConfiscationNotJudged);
    let marker = CONFISCATION_MARKER;
    let longer = [marker, &[0x01, 0x00]].concat();
    let first: [&[&[u8]]; 5] = [
        &[marker, TRUE_LOCK],
        &[marker, TRUE_LOCK, TRUE_LOCK],
        &[&longer, TRUE_LOCK],
        &[marker, marker],
        &[marker, TRUE_LOCK, marker],
    ];
    for locks in first {
        let bytes = written(locks);
        let (format, answer) = judge_bytes(&bytes, &mined(TRUE_LOCK), &block);
        assert_eq!(format, TxFormat::Plain);
        assert_eq!(answer, Err(not_judged.clone()), "{locks:?}");
        // before any script: a failing one changes nothing
        let (_, answer) = judge_bytes(&bytes, &mined(&[0x00]), &block);
        assert_eq!(answer, Err(not_judged.clone()), "{locks:?}");
    }
    assert!(not_judged.not_judged());

    // the opposite arrangement: the marker last, or anywhere but first
    let short = &marker[..6];
    let elsewhere: [&[&[u8]]; 5] = [
        &[TRUE_LOCK, marker],
        &[TRUE_LOCK, TRUE_LOCK, marker],
        &[TRUE_LOCK, marker, TRUE_LOCK],
        &[TRUE_LOCK, marker, marker],
        // six of the seven bytes first, all seven last
        &[short, marker],
    ];
    for locks in elsewhere {
        let bytes = written(locks);
        let (_, answer) = judge_bytes(&bytes, &mined(TRUE_LOCK), &block);
        let fee = 10 - locks.len() as u64;
        assert_eq!(
            answer.as_ref().map(|judged| judged.fee),
            Ok(fee),
            "{locks:?}"
        );
        // an ordinary transaction: its script is run
        let (_, answer) = judge_bytes(&bytes, &mined(&[0x00]), &block);
        assert!(invalid_at(&answer, 0), "{locks:?}: {answer:?}");
        // extended bytes too
        let raw = Raw {
            outputs: locks.iter().map(|lock| (1, lock.to_vec())).collect(),
            ..Raw::spending(&[&[]], &[])
        };
        let coins = mined(TRUE_LOCK);
        let (format, answer) = judge_bytes(&raw.extended(&coins), &coins, &block);
        assert_eq!(format, TxFormat::Extended);
        assert_eq!(answer.map(|judged| judged.fee), Ok(fee), "{locks:?}");
    }
}

/// Where the coins of two inputs differ from the ones the bytes carry, the first is named.
#[test]
fn the_first_carried_coin_that_differs_is_the_one_named_1848() {
    let block = context(AFTER_CHRONICLE, Word::Block);
    let raw = Raw::spending(&[&[], &[], &[]], &[1]);
    let callers = vec![coin(10, CoinOrigin::MinedAt(15_000), TRUE_LOCK); 3];
    for differ in [[0usize, 1], [0, 2], [1, 2]] {
        let mut carried = callers.clone();
        carried[differ[0]].0.satoshis = 11;
        carried[differ[1]].1 = vec![0x51, 0x51, 0x87];
        let (_, answer) = judge_bytes(&raw.extended(&carried), &callers, &block);
        let input = differ[0];
        assert_eq!(answer, Err(JudgeRefusal::CarriedCoinDiffers { input }));
    }
}

/// Where two inputs have no word, each for its own reason, the first is the answer.
#[test]
fn the_first_input_with_no_word_is_the_one_named_1848() {
    let block = context(AFTER_CHRONICLE, Word::Block);
    let raw = Raw::spending(&[&[], &[], &[]], &[1]);
    let above = AFTER_CHRONICLE + 1;
    let refusals = [
        (
            CoinOrigin::Unknown,
            JudgeRefusal::OriginUnknown { input: 0 },
        ),
        (
            CoinOrigin::MinedAt(above),
            JudgeRefusal::CoinAboveSpend {
                input: 0,
                height: above,
            },
        ),
        (
            CoinOrigin::Unmined,
            JudgeRefusal::UnminedInBlock { input: 0 },
        ),
    ];
    let at = |refusal: &JudgeRefusal, at: usize| match refusal.clone() {
        JudgeRefusal::OriginUnknown { .. } => JudgeRefusal::OriginUnknown { input: at },
        JudgeRefusal::CoinAboveSpend { height, .. } => {
            JudgeRefusal::CoinAboveSpend { input: at, height }
        }
        JudgeRefusal::UnminedInBlock { .. } => JudgeRefusal::UnminedInBlock { input: at },
        other => panic!("{other:?}"),
    };
    let mut asked = 0;
    for (first_origin, first) in &refusals {
        for (second_origin, second) in &refusals {
            if first == second {
                continue;
            }
            for places in [[0usize, 1], [0, 2], [1, 2]] {
                let mut coins = vec![coin(10, CoinOrigin::MinedAt(15_000), TRUE_LOCK); 3];
                coins[places[0]].0.origin = *first_origin;
                coins[places[1]].0.origin = *second_origin;
                let answer = judge(&raw, &coins, &block);
                assert_eq!(answer, Err(at(first, places[0])), "{coins:?}");
                // alone, the later one is named
                coins[places[0]].0.origin = CoinOrigin::MinedAt(15_000);
                let answer = judge(&raw, &coins, &block);
                assert_eq!(answer, Err(at(second, places[1])), "{coins:?}");
                asked += 1;
            }
        }
    }
    assert_eq!(asked, 18);
}
