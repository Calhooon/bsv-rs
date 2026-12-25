//! The transaction checks of a block (#1844), held to SV Node v1.2.3: its own fixtures under the
//! rules of before Genesis (`src/test/transaction_tests.cpp:120-122`), the specification's
//! `tx/rules` rows with the verdict the node gave each, both sides of every limit, and the node's
//! order wherever two faults meet. `tests/spec_corpora.rs` judges the chain rows and
//! `tests/transaction_checks_beef_1844.rs` compares these functions with the BEEF reader.
//!
//! The fixtures are read in place from the checkouts `BSV_NODE_DIR` and `BSV_SPEC_DIR` name, never
//! copied. A test whose variable is unset says SKIP; the `vectors` step of `ci.yml` sets both, and
//! `the_vectors_step_reads_the_fixtures` holds that.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code: a failed unwrap is the test failing

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use bsv_rs::block::ChainParams;
use bsv_rs::primitives::from_hex;
use bsv_rs::primitives::hash::sha256;
use bsv_rs::script::{LockingScript, UnlockingScript};
use bsv_rs::transaction::{
    check_coinbase_transaction, check_inputs, check_regular_transaction, is_final, CoinFacts,
    CoinOrigin, CoinsRefusal, Transaction, TransactionInput, TransactionOutput, TransactionRefusal,
    TxReader, TxStep, Txid,
};
use serde_json::Value;

#[path = "support/parsed_tx.rs"]
mod parsed_tx;
use parsed_tx::parsed_tx;

const GENESIS: u32 = 620_538;
const MAX_MONEY: u64 = 2_100_000_000_000_000;
const P2SH: [u8; 23] = {
    let mut script = [7; 23];
    script[0] = 0xa9;
    script[1] = 0x14;
    script[22] = 0x87;
    script
};

// ============================================================================
// Building
// ============================================================================

fn input(tag: u8, index: u32) -> TransactionInput {
    TransactionInput::new(Txid::from_wire_bytes([tag; 32]), index)
}

fn null_input() -> TransactionInput {
    input(0, u32::MAX)
}

fn unlocked(mut input: TransactionInput, script: &[u8]) -> TransactionInput {
    input.set_unlocking_script(UnlockingScript::from_binary(script).unwrap());
    input
}

fn output(satoshis: u64, script: &[u8]) -> TransactionOutput {
    TransactionOutput::new(satoshis, LockingScript::from_binary(script).unwrap())
}

fn tx(inputs: Vec<TransactionInput>, outputs: Vec<TransactionOutput>) -> Transaction {
    Transaction::with_params(1, inputs, outputs, 0)
}

fn regular(tx: &Transaction, height: u32) -> Result<(), TransactionRefusal> {
    check_regular_transaction(tx, height, &ChainParams::main())
}

fn coinbase(tx: &Transaction, height: u32) -> Result<(), TransactionRefusal> {
    check_coinbase_transaction(tx, height, &ChainParams::main())
}

/// The reject reason, or none for a transaction taken.
fn reason(verdict: Result<(), TransactionRefusal>) -> Option<&'static str> {
    verdict.err().map(|refusal| {
        let reason = refusal.reject_reason().expect("a reason of the node's");
        assert!(refusal.to_string().starts_with(reason), "{refusal}");
        reason
    })
}

// ============================================================================
// The node's fixtures and the specification's
// ============================================================================

/// The checkout a variable names, or none (SKIP) when it is unset.
fn checkout(variable: &str) -> Option<PathBuf> {
    let dir = std::env::var_os(variable).map(PathBuf::from);
    if dir.is_none() {
        eprintln!("SKIP: {variable} is unset: its fixtures were not read");
    }
    dir
}

/// The transactions of one of the node's fixture files, at v1.2.3 by its digest.
fn node_transactions(dir: &Path, file: &str, digest: &str) -> Vec<Transaction> {
    let bytes = std::fs::read(dir.join("src/test/data").join(file)).unwrap();
    assert_eq!(
        hex::encode(sha256(&bytes)),
        digest,
        "{file} is not v1.2.3's"
    );
    let rows: Vec<Value> = serde_json::from_slice(&bytes).unwrap();
    rows.iter()
        .filter(|row| row[0].is_array())
        .map(|row| {
            let bytes = from_hex(row[1].as_str().unwrap()).unwrap();
            parsed_tx(&bytes[..length(&bytes)])
        })
        .collect()
}

/// The bytes the transaction at the front takes: the node reads one from a stream and leaves what
/// follows it, which one of its fixtures has.
fn length(bytes: &[u8]) -> usize {
    let (mut reader, mut rest) = (TxReader::new(), bytes);
    while reader.next(&mut rest).unwrap() != TxStep::Done {
        assert!(
            !rest.is_empty() || reader.finish().is_ok(),
            "a whole transaction"
        );
    }
    bytes.len() - rest.len()
}

#[test]
fn the_nodes_own_transactions_get_its_answers() {
    let Some(dir) = checkout("BSV_NODE_DIR") else {
        return;
    };
    let judge = |tx: &Transaction| {
        if tx.is_coinbase() {
            coinbase(tx, 0)
        } else {
            regular(tx, 0)
        }
    };
    let valid = node_transactions(
        &dir,
        "tx_valid.json",
        "20e42308ead38db645454c4def763288e8cef2e5c47a4d9088e53dc7fc01419d",
    );
    assert_eq!(valid.len(), 93);
    for tx in &valid {
        assert_eq!(judge(tx), Ok(()), "{}", tx.id());
    }
    let invalid = node_transactions(
        &dir,
        "tx_invalid.json",
        "536a533f00714374d15fb24f601b989a87f9447a7a414a6532380e41c09c4fbe",
    );
    assert_eq!(invalid.len(), 68);
    let mut reasons = BTreeMap::new();
    for tx in &invalid {
        *reasons.entry(reason(judge(tx))).or_insert(0) += 1;
    }
    println!("tx_valid.json: 93 taken; tx_invalid.json: {reasons:?}");
    // the 57 with no refusal here fail on their scripts
    let expected = [
        (None, 57),
        (Some("bad-cb-length"), 2),
        (Some("bad-txns-inputs-duplicate"), 1),
        (Some("bad-txns-prevout-null"), 2),
        (Some("bad-txns-txouttotal-toolarge"), 1),
        (Some("bad-txns-vin-empty"), 2),
        (Some("bad-txns-vout-empty"), 1),
        (Some("bad-txns-vout-negative"), 1),
        (Some("bad-txns-vout-toolarge"), 1),
    ];
    assert_eq!(reasons, BTreeMap::from(expected));
}

#[test]
fn the_specifications_transaction_rules_get_the_nodes_verdicts() {
    let Some(dir) = checkout("BSV_SPEC_DIR") else {
        return;
    };
    let head = std::process::Command::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(&dir)
        .output()
        .unwrap();
    let head = String::from_utf8(head.stdout).unwrap();
    assert_eq!(head, include_str!("sibling/PIN"), "BSV_SPEC_DIR's commit");
    let text = std::fs::read_to_string(dir.join("corpus/tx/tx.jsonl")).unwrap();
    let (mut judged, mut before_genesis) = (0, 0);
    for line in text.lines() {
        let row: Value = serde_json::from_str(line).unwrap();
        let family = row["family"].as_str().unwrap();
        if !family.starts_with("tx/rules/") {
            continue;
        }
        judged += 1;
        let height = u32::try_from(row["params"]["spend_height"].as_u64().unwrap()).unwrap();
        before_genesis += u32::from(height < GENESIS);
        let tx = parsed_tx(&from_hex(row["tx"].as_str().unwrap()).unwrap());
        let first_in_its_block = family.starts_with("tx/rules/coinbase/");
        let ours = if first_in_its_block {
            coinbase(&tx, height)
        } else {
            regular(&tx, height)
        };
        let node = &row["expect"]["sv-node@v1.2.3"];
        assert_eq!(reason(ours), node["code"].as_str(), "{}", row["id"]);
        assert_eq!(ours.is_ok(), node["verdict"] == "valid", "{}", row["id"]);
        if ours.is_ok() && !first_in_its_block {
            // a block takes the row, so its coins pay for it too
            let coins = row["prevouts"].as_array().unwrap();
            let fee = check_inputs(&tx, height, |txid, index| {
                let coin = coins.iter().find(|coin| {
                    coin["txid"] == txid.to_string() && coin["vout"] == u64::from(index)
                })?;
                let made_at = u32::try_from(coin["height"].as_u64()?).unwrap();
                Some(CoinFacts::new(
                    coin["satoshis"].as_u64()?,
                    CoinOrigin::MinedAt(made_at),
                ))
            });
            assert!(fee.is_ok(), "{}: {fee:?}", row["id"]);
            assert!(is_final(&tx, height, 0), "{}", row["id"]);
        }
    }
    println!("tx/rules: {judged} rows, {before_genesis} before Genesis");
    assert_eq!((judged, before_genesis), (18, 7));
}

/// The `vectors` step checks out what the two tests above read, and runs them.
#[test]
fn the_vectors_step_reads_the_fixtures() {
    let ci = Path::new(env!("CARGO_MANIFEST_DIR")).join(".github/workflows/ci.yml");
    let ci = std::fs::read_to_string(ci).unwrap();
    let held = |ci: &str| {
        let checks = ci.split_once("\n  checks:\n").unwrap().1;
        let checkouts = checks.split_once("\n      - name: vectors\n").unwrap();
        let step = checkouts.1.split_once("\n      - name: ").unwrap().0;
        let listed = |file: &str| checkouts.0.lines().any(|line| line.trim() == file);
        listed("/src/test/data/tx_valid.json")
            && listed("/src/test/data/tx_invalid.json")
            && listed("/corpus/tx/tx.jsonl")
            && step.contains(" --test transaction_checks ")
            && !step.contains("continue-on-error")
    };
    assert!(held(&ci));
    for part in [
        "            /src/test/data/tx_valid.json\n",
        "            /src/test/data/tx_invalid.json\n",
        "            /corpus/tx/tx.jsonl\n",
        " --test transaction_checks",
    ] {
        let without = ci.replacen(part, "", 1);
        assert_ne!(without, ci, "{part:?} is not in ci.yml");
        assert!(!held(&without), "{part:?}");
    }
}

// ============================================================================
// Both sides of every limit
// ============================================================================

#[test]
fn the_pay_to_script_hash_rule_starts_at_genesis_and_spares_a_coinbase() {
    let pays = tx(
        vec![input(1, 0)],
        vec![output(1, &[0x51]), output(1, &P2SH)],
    );
    assert_eq!(regular(&pays, GENESIS - 1), Ok(()));
    let refused = Err(TransactionRefusal::PayToScriptHash { output: 1 });
    assert_eq!(regular(&pays, GENESIS), refused);
    let first = tx(
        vec![unlocked(null_input(), &[1, 1])],
        vec![output(1, &P2SH)],
    );
    assert_eq!(coinbase(&first, GENESIS), Ok(()));
    // the height is the parameters', and only the exact 23 bytes are the form
    let sooner = ChainParams::main().with_genesis_height(100);
    assert_eq!(check_regular_transaction(&pays, 99, &sooner), Ok(()));
    assert_eq!(check_regular_transaction(&pays, 100, &sooner), refused);
    let (mut other_push, mut other_end) = (P2SH, P2SH);
    other_push[1] = 0x13;
    other_end[22] = 0x88;
    for near in [
        &other_push[..],
        &other_end,
        &P2SH[..22],
        &[&P2SH[..], &[0]].concat(),
        // a hash of 19 bytes and one of 21, each between the form's own first and last bytes
        &[&P2SH[..21], &[0x87]].concat(),
        &[&P2SH[..22], &[0x15, 0x87]].concat(),
    ] {
        assert_eq!(
            regular(&tx(vec![input(1, 0)], vec![output(1, near)]), GENESIS),
            Ok(())
        );
    }
}

#[test]
fn a_transaction_before_genesis_has_at_most_a_million_bytes() {
    // 4 + 1 + 41 + 1 + 8 + 5 + 4 bytes around the script
    let sized = |size: usize| tx(vec![input(1, 0)], vec![output(1, &vec![0x61; size - 64])]);
    for (size, height, expected) in [
        (1_000_000, GENESIS - 1, Ok(())),
        (
            1_000_001,
            GENESIS - 1,
            Err(TransactionRefusal::Oversize { size: 1_000_001 }),
        ),
        (1_000_001, GENESIS, Ok(())),
    ] {
        let tx = sized(size);
        assert_eq!(tx.to_binary().len(), size);
        assert_eq!(regular(&tx, height), expected);
    }
}

#[test]
fn a_transaction_before_genesis_has_at_most_20_000_signature_operations() {
    let refused = |count| Err(TransactionRefusal::TooManySigOps { count });
    let checksigs = |count: usize| vec![0xac; count];
    let paying = |scripts: &[&[u8]]| {
        let outputs = scripts.iter().map(|script| output(1, script)).collect();
        tx(vec![input(1, 0)], outputs)
    };
    assert_eq!(regular(&paying(&[&checksigs(20_000)]), 0), Ok(()));
    assert_eq!(regular(&paying(&[&checksigs(20_001)]), 0), refused(20_001));
    assert_eq!(regular(&paying(&[&checksigs(20_001)]), GENESIS), Ok(()));
    // OP_CHECKSIGVERIFY counts for one, both multisigs for 20 whatever is pushed before them
    let multisigs = |count: usize| [0x51, 0xaf, 0x52, 0xae].repeat(count);
    assert_eq!(regular(&paying(&[&multisigs(500)]), 0), Ok(()));
    let above = [multisigs(500), vec![0xad]].concat();
    assert_eq!(regular(&paying(&[&above]), 0), refused(20_001));
    // every script counts, the unlocking ones and a coinbase's too
    let mut both = paying(&[&checksigs(10_000), &checksigs(5_000)]);
    both.inputs_mut()[0]
        .set_unlocking_script(UnlockingScript::from_binary(&checksigs(5_000)).unwrap());
    assert_eq!(regular(&both, 0), Ok(()));
    both.inputs_mut()[0]
        .set_unlocking_script(UnlockingScript::from_binary(&checksigs(5_001)).unwrap());
    assert_eq!(regular(&both, 0), refused(20_001));
    let first = tx(
        vec![unlocked(null_input(), &[0xac, 0xac])],
        vec![output(1, &checksigs(19_999))],
    );
    assert_eq!(coinbase(&first, 0), refused(20_001));
    assert_eq!(coinbase(&first, GENESIS), Ok(()));
    // an operation inside a push is data, one after OP_RETURN or a stray OP_ENDIF is counted
    let pushed = [&[0x4d, 0x21, 0x4e][..], &checksigs(20_001)].concat();
    assert_eq!(regular(&paying(&[&pushed]), 0), Ok(()));
    for before in [&[0x6a][..], &[0x68, 0x6a]] {
        let script = [before, &checksigs(20_001)].concat();
        assert_eq!(regular(&paying(&[&script]), 0), refused(20_001));
    }
    // the count of a script ends at 0xff and at a push cut short, and keeps what came before
    for cut in [&[0xff][..], &[0x4e, 0xff, 0xff, 0xff, 0x00], &[0x4c, 0xff]] {
        let short = [cut, &[0xac; 200]].concat();
        let after = [&checksigs(20_000)[..], &short].concat();
        assert_eq!(regular(&paying(&[&after]), 0), Ok(()), "{cut:?}");
        let after = [&checksigs(20_001)[..], &short].concat();
        assert_eq!(regular(&paying(&[&after]), 0), refused(20_001), "{cut:?}");
    }
}

#[test]
fn an_amount_and_the_sum_stop_at_the_money_limit() {
    let paying = |amounts: &[u64]| {
        let outputs = amounts.iter().map(|&amount| output(amount, &[0x51]));
        tx(vec![input(1, 0)], outputs.collect())
    };
    let verdict = |amounts: &[u64]| regular(&paying(amounts), GENESIS);
    assert_eq!(verdict(&[MAX_MONEY]), Ok(()));
    assert_eq!(verdict(&[0, MAX_MONEY - 1, 1, 0]), Ok(()));
    let total = |output| Err(TransactionRefusal::TotalTooLarge { output });
    assert_eq!(verdict(&[MAX_MONEY - 1, 2]), total(1));
    assert_eq!(verdict(&[MAX_MONEY, 0, 1]), total(2));
    let large = |output| Err(TransactionRefusal::AmountTooLarge { output });
    assert_eq!(verdict(&[0, MAX_MONEY + 1]), large(1));
    assert_eq!(verdict(&[i64::MAX as u64]), large(0));
    let negative = |output| Err(TransactionRefusal::AmountNegative { output });
    assert_eq!(verdict(&[1 << 63]), negative(0));
    assert_eq!(verdict(&[0, 0, u64::MAX]), negative(2));
    // the sum does not wrap: 10,000 outputs of the limit
    assert_eq!(verdict(&vec![MAX_MONEY; 10_000]), total(1));
    // an amount never set is refused by a variant of its own, at its own place among the outputs
    let mut unset = paying(&[1, 1, u64::MAX]);
    unset.outputs_mut()[1].satoshis = None;
    let refusal = regular(&unset, GENESIS).unwrap_err();
    assert_eq!(refusal, TransactionRefusal::AmountNotSet { output: 1 });
    assert_eq!(refusal.reject_reason(), None);
}

#[test]
fn a_coinbases_script_has_2_to_100_bytes() {
    for height in [0, GENESIS] {
        for (length, taken) in [(0, false), (1, false), (2, true), (100, true), (101, false)] {
            let first = tx(
                vec![unlocked(null_input(), &vec![0x51; length])],
                vec![output(1, &[0x51])],
            );
            let refused = Err(TransactionRefusal::CoinbaseScriptLength { length });
            let expected = if taken { Ok(()) } else { refused };
            assert_eq!(coinbase(&first, height), expected);
            assert_eq!(regular(&first, height), Err(TransactionRefusal::IsCoinbase));
        }
    }
    // no script yet is a script of no bytes
    let bare = tx(vec![null_input()], vec![output(1, &[0x51])]);
    let refused = Err(TransactionRefusal::CoinbaseScriptLength { length: 0 });
    assert_eq!(coinbase(&bare, 0), refused);
}

#[test]
fn a_coinbase_is_one_input_with_the_whole_null_outpoint() {
    let verdicts = |inputs: Vec<TransactionInput>| {
        let inputs = inputs.into_iter().map(|input| unlocked(input, &[1, 1]));
        let tx = tx(inputs.collect(), vec![output(1, &[0x51])]);
        (regular(&tx, GENESIS), coinbase(&tx, GENESIS))
    };
    let missing = Err(TransactionRefusal::NotCoinbase);
    let taken_as_first = (Err(TransactionRefusal::IsCoinbase), Ok(()));
    assert_eq!(verdicts(vec![null_input()]), taken_as_first);
    // half a null outpoint is an outpoint
    assert_eq!(verdicts(vec![input(0, 0)]), (Ok(()), missing));
    assert_eq!(verdicts(vec![input(1, u32::MAX)]), (Ok(()), missing));
    // two inputs are no coinbase
    let null = |input| (Err(TransactionRefusal::NullOutpoint { input }), missing);
    assert_eq!(verdicts(vec![input(1, 0), null_input()]), null(1));
    assert_eq!(verdicts(vec![null_input(), null_input()]), null(0));
    // an input that names nothing is written, and judged, as 32 zero bytes
    let mut nameless = null_input();
    nameless.source_txid = None;
    assert_eq!(verdicts(vec![nameless]), taken_as_first);
}

#[test]
fn an_outpoint_is_its_txid_and_its_index() {
    let verdict = |inputs| regular(&tx(inputs, vec![output(1, &[0x51])]), GENESIS);
    assert_eq!(verdict(vec![input(1, 0), input(1, 1), input(2, 0)]), Ok(()));
    let twice = Err(TransactionRefusal::DuplicateOutpoint { input: 2 });
    assert_eq!(verdict(vec![input(1, 0), input(1, 1), input(1, 0)]), twice);
    // an input named by its linked source repeats one named by the same txid
    let source = tx(vec![input(9, 0)], vec![output(1, &[0x51])]);
    let named = TransactionInput::new(source.txid(), 0);
    let mut linked = TransactionInput::with_source_transaction(source, 0);
    linked.source_txid = None;
    let twice = Err(TransactionRefusal::DuplicateOutpoint { input: 1 });
    assert_eq!(verdict(vec![named, linked]), twice);
}

#[test]
fn a_lock_time_is_a_height_below_500_000_000_and_a_time_from_it() {
    let locked = |lock_time, sequences: &[u32]| {
        let inputs = sequences.iter().map(|&sequence| {
            let mut input = input(1, 0);
            input.sequence = sequence;
            input
        });
        Transaction::with_params(1, inputs.collect(), vec![], lock_time)
    };
    for (lock_time, height, cutoff, expected) in [
        (0, 0, 0, true),
        (0, 0, i64::MIN, true),
        (1, 1, i64::MAX, false),
        (1, 2, i64::MIN, true),
        (499_999_999, 499_999_999, i64::MAX, false),
        (499_999_999, 500_000_000, 0, true),
        (500_000_000, u32::MAX, 500_000_000, false),
        (500_000_000, 0, 500_000_001, true),
        (u32::MAX, u32::MAX, i64::from(u32::MAX), false),
        (u32::MAX, 0, 1 << 32, true),
        // a time before 1970 is below every lock
        (500_000_000, u32::MAX, -1, false),
    ] {
        let tx = locked(lock_time, &[u32::MAX, u32::MAX - 1]);
        assert_eq!(
            is_final(&tx, height, cutoff),
            expected,
            "{lock_time} {height} {cutoff}"
        );
        // sequences that are all final lift the lock, and so do none
        assert!(is_final(
            &locked(lock_time, &[u32::MAX, u32::MAX]),
            height,
            cutoff
        ));
        assert!(is_final(&locked(lock_time, &[]), height, cutoff));
    }
}

/// `check_inputs` of one input for each coin, at height 2,000.
fn spend(
    coins: &[Option<CoinFacts>],
    outputs: Vec<TransactionOutput>,
) -> Result<u64, CoinsRefusal> {
    let inputs = (0..).zip(coins).map(|(index, _)| input(1, index));
    let mut asked = Vec::new();
    let answer = check_inputs(&tx(inputs.collect(), outputs), 2_000, |txid, index| {
        assert_eq!(txid.as_wire_bytes(), &[1; 32]);
        asked.push(index);
        coins[index as usize]
    });
    let missing = coins.iter().position(Option::is_none);
    let expected = 0..missing.map_or(coins.len(), |at| at + 1);
    assert!(
        asked.iter().map(|&i| i as usize).eq(expected),
        "each coin is asked for once"
    );
    answer
}

#[test]
fn a_coin_matures_at_its_depth() {
    let depth = |depth: i64| u32::try_from(2_000 - depth).unwrap();
    let both = CoinFacts::new(7, CoinOrigin::MinedAt(0))
        .with_coinbase(true)
        .with_confiscation(true);
    for (coin, matures) in [
        (CoinFacts::new(7, CoinOrigin::MinedAt(0)), i64::MIN),
        (
            CoinFacts::new(7, CoinOrigin::MinedAt(0)).with_coinbase(true),
            100,
        ),
        (
            CoinFacts::new(7, CoinOrigin::MinedAt(0)).with_confiscation(true),
            1_000,
        ),
        (both, 1_000),
    ] {
        for at in [
            -i64::from(u32::MAX - 2_000),
            -1,
            0,
            99,
            100,
            101,
            999,
            1_000,
            1_001,
            2_000,
        ] {
            let mut coin = coin;
            coin.origin = CoinOrigin::MinedAt(depth(at));
            let expected = if at >= matures {
                Ok(7)
            } else if coin.coinbase && at < 100 {
                Err(CoinsRefusal::PrematureCoinbase {
                    input: 0,
                    depth: at,
                })
            } else {
                Err(CoinsRefusal::PrematureConfiscation {
                    input: 0,
                    depth: at,
                })
            };
            assert_eq!(spend(&[Some(coin)], vec![]), expected, "{coin:?}");
        }
    }
}

/// The twelve cells of an origin and the kind of transaction that made the coin, spent at height
/// 2,000. The node asks a depth of a coinbase's coin and of a confiscation's alone
/// (`src/validation.cpp:2616-2636`), so an ordinary coin passes from every origin.
#[test]
fn a_coin_is_as_deep_as_its_origin_says() {
    let coinbase = |depth| Err(CoinsRefusal::PrematureCoinbase { input: 0, depth });
    let confiscation = |depth| Err(CoinsRefusal::PrematureConfiscation { input: 0, depth });
    let not_judged = Err(CoinsRefusal::MaturityNotJudged { input: 0 });
    let unmined = 2_000 - 0x7FFF_FFFF;
    // each origin: the answer for an ordinary coin, a coinbase's and a confiscation's
    let cells = [
        // a height: 100 blocks deep, which a coinbase's coin needs and a confiscation's is short of
        (
            CoinOrigin::MinedAt(1_900),
            [Ok(7), Ok(7), confiscation(100)],
        ),
        // the spend's own block: the coin's height is the spend's, the depth 0
        (CoinOrigin::SameBlock, [Ok(7), coinbase(0), confiscation(0)]),
        // in no block: the node holds the coin at `MEMPOOL_HEIGHT`, `0x7FFFFFFF`
        // (`src/protocol_era.h:14`, `src/txmempool.cpp:54`), and its depth, the spend's height
        // less that one, is below both maturities (`src/validation.cpp:2617-2635`)
        (
            CoinOrigin::Unmined,
            [Ok(7), coinbase(unmined), confiscation(unmined)],
        ),
        // not known: not a pass, and not the node's refusal
        (CoinOrigin::Unknown, [Ok(7), not_judged, not_judged]),
    ];
    let mut asked = 0;
    for (origin, [ordinary, of_coinbase, of_confiscation]) in cells {
        let coin = CoinFacts::new(7, origin);
        for (coin, expected) in [
            (coin, ordinary),
            (coin.with_coinbase(true), of_coinbase),
            (coin.with_confiscation(true), of_confiscation),
        ] {
            assert_eq!(spend(&[Some(coin)], vec![]), expected, "{coin:?}");
            asked += 1;
        }
        // a coinbase that is a confiscation transaction too is asked as a coinbase first
        let both = coin.with_coinbase(true).with_confiscation(true);
        let expected = of_coinbase.and(of_confiscation);
        assert_eq!(spend(&[Some(both)], vec![]), expected, "{both:?}");
    }
    assert_eq!(asked, 12);
    // the answer is no verdict: it has no reason of the node's, it names its input, a coin that
    // is missing is found before it, and a refusal of an earlier coin stands before it
    let undecided = CoinFacts::new(7, CoinOrigin::Unknown).with_coinbase(true);
    let good = CoinFacts::new(7, CoinOrigin::Unmined);
    let refusal = spend(&[Some(good), Some(undecided)], vec![]).unwrap_err();
    assert_eq!(refusal, CoinsRefusal::MaturityNotJudged { input: 1 });
    assert_eq!(refusal.reject_reason(), None);
    let missing = Err(CoinsRefusal::MissingCoin { input: 1 });
    assert_eq!(spend(&[Some(undecided), None], vec![]), missing);
    let early = CoinFacts::new(7, CoinOrigin::SameBlock).with_coinbase(true);
    assert_eq!(spend(&[Some(early), Some(undecided)], vec![]), coinbase(0));
    // a coin in no block is premature at every height: the node's two heights are `int32_t`,
    // so the depth is 0 at its last one, and a height above those is no pass either
    let spend_at = |height, coin| {
        let spends = tx(vec![input(1, 0)], vec![]);
        check_inputs(&spends, height, |_, _| Some(coin))
    };
    for (height, depth) in [
        (0, -0x7FFF_FFFF),
        (0x7FFF_FFFE, -1),
        (0x7FFF_FFFF, 0),
        (0x8000_0063, 0),
        (0x8000_03E7, 0),
        (u32::MAX, 0),
    ] {
        let unmined = CoinFacts::new(7, CoinOrigin::Unmined);
        let of_coinbase = spend_at(height, unmined.with_coinbase(true));
        assert_eq!(of_coinbase, coinbase(depth), "{height}");
        let of_confiscation = spend_at(height, unmined.with_confiscation(true));
        assert_eq!(of_confiscation, confiscation(depth), "{height}");
        let reason = of_confiscation.unwrap_err().reject_reason();
        assert_eq!(reason, Some("bad-txns-premature-spend-of-confiscation"));
        assert_eq!(spend_at(height, unmined), Ok(7), "{height}");
    }
    // a height is counted from at every value, the spend's own included
    for (height, depth) in [(2_000, 0), (1_901, 99), (2_001, -1)] {
        let mined = CoinFacts::new(7, CoinOrigin::MinedAt(height)).with_coinbase(true);
        assert_eq!(spend(&[Some(mined)], vec![]), coinbase(depth));
    }
}

#[test]
fn the_coins_and_the_outputs_stop_at_the_money_limit() {
    let coins = |values: &[u64]| -> Vec<_> {
        values
            .iter()
            .map(|&value| Some(CoinFacts::new(value, CoinOrigin::MinedAt(1))))
            .collect()
    };
    let paying = |amounts: &[u64]| amounts.iter().map(|&n| output(n, &[0x51])).collect();
    let fee = |values: &[u64], amounts: &[u64]| spend(&coins(values), paying(amounts));
    assert_eq!(fee(&[MAX_MONEY - 1, 1], &[]), Ok(MAX_MONEY));
    assert_eq!(fee(&[MAX_MONEY], &[MAX_MONEY - 1, 1]), Ok(0));
    assert_eq!(fee(&[5, 6], &[4]), Ok(7));
    let range = |input| Err(CoinsRefusal::ValueOutOfRange { input });
    for value in [MAX_MONEY + 1, 1 << 63, u64::MAX] {
        assert_eq!(fee(&[0, value], &[]), range(1));
        assert_eq!(fee(&[MAX_MONEY, value], &[]), range(1));
    }
    assert_eq!(fee(&[MAX_MONEY, 1, u64::MAX], &[]), range(1));
    let below = Err(CoinsRefusal::InputsBelowOutputs {
        value_in: 9,
        value_out: 10,
    });
    assert_eq!(fee(&[9], &[4, 6]), below);
    // outputs `check_regular_transaction` refuses get no fee either
    let outputs = |output| Err(CoinsRefusal::OutputsOutOfRange { output });
    assert_eq!(fee(&[MAX_MONEY], &[MAX_MONEY, 1]), outputs(1));
    assert_eq!(fee(&[MAX_MONEY], &[u64::MAX, 1]), outputs(0));
    let mut unset: Vec<_> = paying(&[1, 1]);
    unset[1].satoshis = None;
    let refused = Err(CoinsRefusal::AmountNotSet { output: 1 });
    assert_eq!(spend(&coins(&[9]), unset), refused);
}

#[test]
fn a_confiscation_transaction_is_not_judged() {
    let coin = [Some(CoinFacts::new(9, CoinOrigin::MinedAt(1)))];
    let marked = [0x00, 0x6a, 0x04, 0x63, 0x66, 0x74, 0x78];
    let longer = [&marked[..], &[0x15; 22]].concat();
    for script in [&marked[..], &longer] {
        let refusal = spend(&coin, vec![output(0, script)]).unwrap_err();
        assert_eq!(refusal, CoinsRefusal::ConfiscationNotJudged);
        assert_eq!(refusal.reject_reason(), None);
    }
    // the first output alone, and all 7 bytes
    assert_eq!(
        spend(&coin, vec![output(0, &[]), output(0, &marked)]),
        Ok(9)
    );
    assert_eq!(spend(&coin, vec![output(0, &marked[..6])]), Ok(9));
    let other = [0x00, 0x6a, 0x04, 0x63, 0x66, 0x74, 0x79];
    assert_eq!(spend(&coin, vec![output(0, &other)]), Ok(9));
}

// ============================================================================
// Two faults: the node's order
// ============================================================================

/// One fault of a transaction by itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fault {
    /// Asked as the other kind of transaction.
    Kind,
    NoInputs,
    NoOutputs,
    Oversize,
    Negative,
    TooLarge,
    Total,
    SigOps,
    ScriptHash,
    Null,
    Duplicate,
    ScriptLength,
}

use Fault::{
    Duplicate, Kind, Negative, NoInputs, NoOutputs, Null, Oversize, ScriptHash, ScriptLength,
    SigOps, TooLarge, Total,
};

impl Fault {
    /// Its reason and its place in the node's order. Faults of one place are found by one loop,
    /// at the input or output that comes first.
    fn node(self, first_in_block: bool) -> (u8, &'static str) {
        match self {
            Kind if first_in_block => (0, "bad-cb-missing"),
            Kind => (0, "bad-tx-coinbase"),
            NoInputs => (1, "bad-txns-vin-empty"),
            NoOutputs => (2, "bad-txns-vout-empty"),
            Oversize => (3, "bad-txns-oversize"),
            Negative => (4, "bad-txns-vout-negative"),
            TooLarge => (4, "bad-txns-vout-toolarge"),
            Total => (4, "bad-txns-txouttotal-toolarge"),
            SigOps => (5, "bad-txn-sigops"),
            ScriptHash => (6, "bad-txns-vout-p2sh"),
            ScriptLength => (6, "bad-cb-length"),
            Null => (7, "bad-txns-prevout-null"),
            Duplicate => (7, "bad-txns-inputs-duplicate"),
        }
    }
}

/// A transaction with these faults, those of inputs and of outputs in the order given; none when
/// one shape cannot hold them.
fn faulty(faults: &[Fault], first_in_block: bool) -> Option<Transaction> {
    let has = |fault| faults.contains(&fault);
    let coinbase_shape = first_in_block != has(Kind);
    let mut inputs = if coinbase_shape {
        let script: &[u8] = if has(ScriptLength) { &[1] } else { &[1, 1] };
        vec![unlocked(null_input(), script)]
    } else {
        vec![input(1, 0)]
    };
    let mut outputs = vec![output(1, &[0x51])];
    for fault in faults {
        match fault {
            Kind | NoInputs | NoOutputs | ScriptLength => {}
            // of an output's script, but where there is no output of an input's
            Oversize | SigOps => {
                let script = if *fault == SigOps {
                    vec![0xac; 20_001]
                } else {
                    vec![0x61; 1_000_000]
                };
                if !has(NoOutputs) {
                    outputs.push(output(0, &script));
                } else if coinbase_shape {
                    return None;
                } else {
                    inputs.push(unlocked(input(2, 0), &script));
                }
            }
            Negative => outputs.push(output(1 << 63, &[])),
            TooLarge => outputs.push(output(MAX_MONEY + 1, &[])),
            Total => outputs.push(output(MAX_MONEY, &[])),
            ScriptHash => outputs.push(output(0, &P2SH)),
            Null => inputs.push(null_input()),
            Duplicate => inputs.push(input(1, 0)),
        }
    }
    let input_fault = has(Null) || has(Duplicate);
    let output_fault = outputs.len() > 1;
    if has(NoInputs) {
        // a transaction of no input is no coinbase
        if input_fault || coinbase_shape || inputs.len() > 1 {
            return None;
        }
        inputs.clear();
    }
    if has(NoOutputs) {
        if output_fault {
            return None;
        }
        outputs.clear();
    }
    // a second input makes a coinbase none, and only a coinbase has the script's rule
    if coinbase_shape && input_fault || !coinbase_shape && has(ScriptLength) {
        return None;
    }
    Some(tx(inputs, outputs))
}

#[test]
fn two_faults_of_a_transaction_get_the_nodes_reason() {
    // `ScriptHash` is no fault before Genesis or of a coinbase, nor is `SigOps` from Genesis on;
    // a transaction above the size of after Genesis is not built here
    let before = [
        Kind, NoInputs, NoOutputs, Oversize, Negative, TooLarge, Total, SigOps, Null, Duplicate,
    ];
    let after = [
        Kind, NoInputs, NoOutputs, Negative, TooLarge, Total, ScriptHash, Null, Duplicate,
    ];
    let first = [
        Kind,
        NoOutputs,
        Oversize,
        Negative,
        TooLarge,
        Total,
        SigOps,
        ScriptLength,
        NoInputs,
    ];
    let mut pairs = 0;
    for (faults, height, first_in_block) in [
        (&before[..], GENESIS - 1, false),
        (&after, GENESIS, false),
        (&first, GENESIS - 1, true),
    ] {
        let judge = if first_in_block { coinbase } else { regular };
        for &a in faults {
            if let Some(tx) = faulty(&[a], first_in_block) {
                let expected = Some(a.node(first_in_block).1);
                assert_eq!(reason(judge(&tx, height)), expected, "{a:?}");
            }
            for &b in faults.iter().filter(|&&b| b != a) {
                let Some(tx) = faulty(&[a, b], first_in_block) else {
                    continue;
                };
                let nodes = [a, b].map(|fault| fault.node(first_in_block));
                // `min_by_key` keeps the first of two equal places: the earlier output or input
                let expected = nodes.iter().min_by_key(|node| node.0).map(|node| node.1);
                assert_eq!(reason(judge(&tx, height)), expected, "{a:?} then {b:?}");
                pairs += 1;
            }
        }
    }
    println!("two faults of a transaction: {pairs} pairs");
    assert_eq!(pairs, TRANSACTION_PAIRS);
}

/// The ordered pairs of faults one transaction can hold, over the three calls above.
const TRANSACTION_PAIRS: usize = 174;

#[test]
fn two_faults_of_the_coins_get_the_nodes_reason() {
    let made = |satoshis, height| CoinFacts::new(satoshis, CoinOrigin::MinedAt(height));
    // the faults of one coin, in the order the node asks
    let missing = "bad-txns-inputs-missingorspent";
    let one = [
        (
            Some(made(1, 1_999).with_coinbase(true)),
            "bad-txns-premature-spend-of-coinbase",
        ),
        (
            Some(made(1, 1_100).with_confiscation(true)),
            "bad-txns-premature-spend-of-confiscation",
        ),
        (
            Some(made(MAX_MONEY + 1, 1)),
            "bad-txns-inputvalues-outofrange",
        ),
        (None, missing),
    ];
    let good = Some(made(1, 1));
    let judge = |coins: &[Option<CoinFacts>], outputs: Vec<TransactionOutput>| {
        spend(coins, outputs).unwrap_err().reject_reason()
    };
    let mut pairs = 0;
    for (a, reason_a) in one {
        assert_eq!(judge(&[good, a], vec![]), Some(reason_a));
        // of two coins, the earlier one's; but a missing coin is found before any is judged
        for (b, reason_b) in one {
            let expected = if b.is_none() { missing } else { reason_a };
            assert_eq!(
                judge(&[a, good, b], vec![]),
                Some(expected),
                "{reason_a}, {reason_b}"
            );
            pairs += 1;
        }
        // of a coin and the outputs, the coin's
        for amount in [Some(2), Some(MAX_MONEY + 1), None] {
            let mut pays = output(0, &[0x51]);
            pays.satoshis = amount;
            assert_eq!(judge(&[a], vec![pays]), Some(reason_a));
            pairs += 1;
        }
        // of a coin and a confiscation transaction, the coin's only when it is missing
        let marked = output(0, &[0x00, 0x6a, 0x04, 0x63, 0x66, 0x74, 0x78]);
        let expected = a.is_none().then_some(missing);
        assert_eq!(judge(&[a], vec![marked]), expected);
        pairs += 1;
    }
    // of one coin's own faults
    let all = made(MAX_MONEY + 1, 1_999)
        .with_coinbase(true)
        .with_confiscation(true);
    let later = made(MAX_MONEY + 1, 1_999).with_confiscation(true);
    let coinbase = made(MAX_MONEY + 1, 1_999).with_coinbase(true);
    let kinds = made(1, 1_999).with_coinbase(true).with_confiscation(true);
    for (coin, expected) in [
        (all, one[0].1),
        (coinbase, one[0].1),
        (kinds, one[0].1),
        (later, one[1].1),
    ] {
        assert_eq!(judge(&[Some(coin)], vec![]), Some(expected));
        pairs += 1;
    }
    // the sum passes the limit at the second coin, before the third is found immature
    let rich = Some(made(MAX_MONEY, 1));
    assert_eq!(judge(&[rich, good, one[0].0], vec![]), Some(one[2].1));
    assert_eq!(judge(&[rich, one[0].0, good], vec![]), Some(one[0].1));
    pairs += 2;
    println!("two faults of the coins: {pairs} pairs");
    assert_eq!(pairs, 38);
}
