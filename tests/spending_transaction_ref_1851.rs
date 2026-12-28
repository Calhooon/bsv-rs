//! A transaction judged from the bytes its caller holds (#1851): `SpendingTransactionRef` answers
//! what `SpendingTransaction` answers.
//!
//! (a) every spend of `vectors/spend_valid.json`, `script_valid.json` and `script_invalid.json`,
//! at versions 1 and 2, in the default mode and under both words of both eras, and through
//! `judge_against_coins` under both words: verdict, words and work; (b) signed inputs of every
//! kind of hash type, judged one after another on one preparation, so the midstates each input
//! is charged are the same; (c) the two readers over every truncation and every single-byte
//! change of a set of transactions; (d) the refusals before evaluation.
//!
//! The digests of all 256 hash types are `src/transaction/spending_ref/tests.rs`, the node's own
//! digest vectors `conformance_node_words_1059.rs`, the heap `spending_transaction_ref_heap_1851.rs`.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // Test code: a failed unwrap is the test failing.

use std::fs;

use bsv_rs::block::ChainParams;
use bsv_rs::primitives::bsv::sighash::{parse_transaction, TxSighashCache};
use bsv_rs::primitives::{from_hex, to_var_int, PrivateKey};
use bsv_rs::script::{ProtocolEra, ScriptFlags, Word};
use bsv_rs::transaction::{
    CoinFacts, CoinOrigin, InputRefusal, InputRules, InputVerified, JudgeRefusal, SpendContext,
    SpendingTransaction, SpendingTransactionRef,
};
use serde_json::Value;

/// Regtest: Genesis at 10,000, Chronicle at 15,000.
const BEFORE_CHRONICLE: u32 = 12_000;
const AFTER_CHRONICLE: u32 = 16_000;

/// The default mode and the block and standard words of both eras.
fn modes() -> Vec<InputRules> {
    let mut modes = vec![InputRules::reference_default()];
    for era in [ProtocolEra::PostGenesis, ProtocolEra::PostChronicle] {
        for word in [ScriptFlags::block(era), ScriptFlags::standard(era)] {
            modes.push(InputRules::under(word).unwrap());
        }
    }
    modes
}

/// An answer with everything compared: the verdict and every field of its error, the words, and
/// the work of a pass.
fn same(a: &Result<InputVerified, InputRefusal>, b: &Result<InputVerified, InputRefusal>) -> bool {
    a == b && format!("{a:?}") == format!("{b:?}")
}

fn scripted(out: &mut Vec<u8>, script: &[u8]) {
    out.extend(to_var_int(script.len() as u64));
    out.extend(script);
}

/// The bytes of a transaction whose input `n` spends output `n` of `(n + 1) x 32`.
fn bytes_of(version: u32, unlocks: &[Vec<u8>], outputs: &[(u64, Vec<u8>)], lock: u32) -> Vec<u8> {
    let mut out = version.to_le_bytes().to_vec();
    out.extend(to_var_int(unlocks.len() as u64));
    for (n, unlock) in unlocks.iter().enumerate() {
        out.extend([n as u8 + 1; 32]);
        out.extend((n as u32).to_le_bytes());
        scripted(&mut out, unlock);
        out.extend((u32::MAX - n as u32).to_le_bytes());
    }
    out.extend(to_var_int(outputs.len() as u64));
    for (satoshis, script) in outputs {
        out.extend(satoshis.to_le_bytes());
        scripted(&mut out, script);
    }
    out.extend(lock.to_le_bytes());
    out
}

// ============================================================================
// (a) Every spend of the vector files
// ============================================================================

#[test]
fn every_vector_spend_has_one_verdict_one_text_and_one_work_1851() {
    let (mut spends, mut runs, mut passed) = ([0usize; 3], 0usize, 0usize);
    let mut differences = Vec::new();
    let modes = modes();
    let files = [
        "spend_valid.json",
        "script_valid.json",
        "script_invalid.json",
    ];
    for (file, name) in files.into_iter().enumerate() {
        let text = fs::read_to_string(format!("tests/vectors/{name}")).unwrap();
        for (row, vector) in serde_json::from_str::<Vec<Value>>(&text)
            .unwrap()
            .iter()
            .enumerate()
        {
            let hex = |key: &str| from_hex(vector[key].as_str().unwrap()).unwrap();
            let (unlock, lock) = (hex("scriptSig"), hex("scriptPubKey"));
            spends[file] += 1;
            for version in [1, 2] {
                // an output longer than a one-byte length can say, and one after it
                let outputs = [(1, vec![0x61; 253]), (0, vec![0x51])];
                let bytes = bytes_of(version, std::slice::from_ref(&unlock), &outputs, 0);
                let held = SpendingTransaction::from_bytes(&bytes).unwrap();
                let lent = SpendingTransactionRef::from_bytes(&bytes).unwrap();
                for rules in &modes {
                    let answers = [
                        held.verify_input(0, &lock, 1, rules),
                        lent.verify_input(0, &lock, 1, rules),
                    ];
                    runs += 1;
                    passed += usize::from(answers[1].is_ok());
                    if !same(&answers[0], &answers[1]) {
                        differences.push(format!("{name} #{row} v{version}: {answers:?}"));
                    }
                }
                for word in [Word::Block, Word::Standard] {
                    for height in [BEFORE_CHRONICLE, AFTER_CHRONICLE] {
                        let context = SpendContext::new(ChainParams::regtest(), height, word);
                        let coin = CoinFacts::new(1, CoinOrigin::MinedAt(height));
                        let coins = [(coin, lock.as_slice())];
                        let answers = [
                            held.judge_against_coins(&coins, &context),
                            lent.judge_against_coins(&coins, &context),
                        ];
                        runs += 1;
                        if format!("{:?}", answers[0]) != format!("{:?}", answers[1]) {
                            differences.push(format!("{name} #{row} v{version}: {answers:?}"));
                        }
                    }
                }
            }
        }
    }
    println!(
        "spends {}; differences {} (runs {runs}, passed {passed})",
        spends.iter().sum::<usize>(),
        differences.len()
    );
    assert!(differences.is_empty(), "{}", differences.join("\n"));
    assert_eq!(spends, [458, 598, 432]);
    assert_eq!(runs, 1488 * 2 * 9);
    assert!(passed > 5_000, "{passed}");
}

// ============================================================================
// (b) Signed inputs of every kind of hash type, on one preparation
// ============================================================================

/// `<key> OP_CHECKSIG`, with an `OP_CODESEPARATOR` that has not run when the key is checked.
fn pay_to_key(key: &PrivateKey) -> Vec<u8> {
    let mut lock = vec![33];
    lock.extend(key.public_key().to_compressed());
    lock.extend([0xac, 0xab]);
    lock
}

/// A transaction with an input signed under each of `scopes`, more inputs than outputs.
fn signed(scopes: &[u32], lock: &[u8], key: &PrivateKey) -> Vec<u8> {
    let outputs: Vec<_> = (0..scopes.len() as u64 / 2)
        .map(|n| (n * 1_000, vec![0x61; 250 + n as usize]))
        .collect();
    let unsigned = bytes_of(2, &vec![Vec::new(); scopes.len()], &outputs, 7);
    let tx = parse_transaction(&unsigned).unwrap();
    let cache = TxSighashCache::new(tx.version, tx.inputs, tx.outputs, tx.locktime);
    let unlocks: Vec<_> = scopes
        .iter()
        .enumerate()
        .map(|(input, &scope)| {
            let digest = cache.sighash_dispatched_for_signing(input, lock, 1_000, scope);
            let mut signature = key.sign(&digest).unwrap().to_der();
            signature.push(scope as u8);
            let mut unlock = Vec::new();
            scripted(&mut unlock, &signature);
            unlock
        })
        .collect();
    bytes_of(2, &unlocks, &outputs, 7)
}

#[test]
fn signed_inputs_of_every_kind_of_hash_type_are_valid_and_charged_alike_1851() {
    let key = PrivateKey::from_bytes(&[7; 32]).unwrap();
    let lock = pay_to_key(&key);
    let mut scopes = Vec::new();
    for base in [1, 2, 3] {
        for dispatch in [0x40, 0x60] {
            for anyone in [0, 0x80] {
                scopes.push(base | dispatch | anyone);
            }
        }
    }
    scopes.extend_from_within(..);
    let bytes = signed(&scopes, &lock, &key);
    let held = SpendingTransaction::from_bytes(&bytes).unwrap();
    let lent = SpendingTransactionRef::from_bytes(&bytes).unwrap();
    let word = InputRules::under(ScriptFlags::block(ProtocolEra::PostChronicle)).unwrap();
    for rules in [InputRules::reference_default(), word] {
        for (input, scope) in scopes.iter().enumerate() {
            let owned = held.verify_input(input, &lock, 1_000, &rules);
            let in_place = lent.verify_input(input, &lock, 1_000, &rules);
            assert!(in_place.is_ok(), "{scope:#04x}: {in_place:?}");
            assert!(
                same(&owned, &in_place),
                "{scope:#04x}: {owned:?} {in_place:?}"
            );
            // another amount: the BIP-143 digest commits to it, the original does not
            let other = lent.verify_input(input, &lock, 1_001, &rules);
            assert_eq!(other.is_ok(), scope & 0x20 != 0, "{scope:#04x}");
            assert!(same(
                &held.verify_input(input, &lock, 1_001, &rules),
                &other
            ));
        }
    }
    // a work budget one short of an input's work declines, in the same words; its work passes
    let fresh = || SpendingTransactionRef::from_bytes(&bytes).unwrap();
    for input in 0..scopes.len() {
        let work = fresh().verify_input(input, &lock, 1_000, &word).unwrap();
        for (budget, passes) in [(work.work_spent, true), (work.work_spent - 1, false)] {
            let rules = word.with_work_limit(budget);
            let in_place = fresh().verify_input(input, &lock, 1_000, &rules);
            let owned = SpendingTransaction::from_bytes(&bytes).unwrap();
            let owned = owned.verify_input(input, &lock, 1_000, &rules);
            assert!(same(&owned, &in_place), "{owned:?} {in_place:?}");
            assert_eq!(in_place.is_ok(), passes);
            assert_eq!(matches!(in_place, Err(InputRefusal::Declined(_))), !passes);
        }
    }
}

// ============================================================================
// (c) The two readers over changed bytes
// ============================================================================

/// The transactions whose bytes are changed: no input and no output, one of each, scripts on
/// both sides of the 3-byte length, amounts of 2^53 and above, and signed ones.
fn transactions() -> Vec<Vec<u8>> {
    let key = PrivateKey::from_bytes(&[9; 32]).unwrap();
    let of = |unlocks: &[usize], outputs: &[(u64, usize)]| {
        let unlocks: Vec<_> = unlocks.iter().map(|&len| vec![0x51; len]).collect();
        let outputs: Vec<_> = outputs
            .iter()
            .map(|&(satoshis, len)| (satoshis, vec![0x52; len]))
            .collect();
        bytes_of(1, &unlocks, &outputs, 500_000)
    };
    vec![
        of(&[], &[]),
        of(&[0], &[(1, 1)]),
        of(&[3, 0, 5], &[(1, 0), (2, 7)]),
        of(&[252], &[(3, 253)]),
        of(&[253, 1], &[]),
        of(&[1], &[(1 << 53, 1), (u64::MAX, 2)]),
        signed(&[0x41, 0xc3, 0x62], &pay_to_key(&key), &key),
    ]
}

/// Whether the two readers and what they read answer alike; and whether the bytes were read.
fn alike(bytes: &[u8]) -> (bool, bool) {
    let (held, lent) = match (
        SpendingTransaction::from_bytes(bytes),
        SpendingTransactionRef::from_bytes(bytes),
    ) {
        (Ok(held), Ok(lent)) => (held, lent),
        (Err(held), Err(lent)) => {
            return (
                held == lent && format!("{held:?}{held}") == format!("{lent:?}{lent}"),
                false,
            );
        }
        _ => return (false, false),
    };
    let shape = format!("{held:?}").replacen("SpendingTransaction", "SpendingTransactionRef", 1);
    let mut equal = shape == format!("{lent:?}") && held.input_count() == lent.input_count();
    // the last input, and an index past it
    for input in [held.input_count().saturating_sub(1), held.input_count()] {
        for rules in [
            InputRules::reference_default(),
            InputRules::under(ScriptFlags::block(ProtocolEra::PostGenesis)).unwrap(),
        ] {
            equal &= same(
                &held.verify_input(input, &[0x51], 1, &rules),
                &lent.verify_input(input, &[0x51], 1, &rules),
            );
        }
    }
    (equal, true)
}

#[test]
fn the_two_types_refuse_the_same_bytes_1851() {
    let (mut cases, mut read, mut differ) = (0usize, 0usize, Vec::new());
    let mut ask = |bytes: &[u8], what: &dyn Fn() -> String| {
        let (equal, was_read) = alike(bytes);
        cases += 1;
        read += usize::from(was_read);
        if !equal {
            differ.push(what());
        }
    };
    for (n, bytes) in transactions().iter().enumerate() {
        ask(bytes, &|| format!("#{n}"));
        for end in 0..bytes.len() {
            ask(&bytes[..end], &|| format!("#{n} cut at {end}"));
        }
        let mut longer = bytes.clone();
        longer.push(0);
        ask(&longer, &|| format!("#{n} and a byte"));
        let mut changed = bytes.clone();
        for at in 0..bytes.len() {
            for change in 1..=255u8 {
                changed[at] = bytes[at] ^ change;
                ask(&changed, &|| format!("#{n} byte {at} ^ {change:#04x}"));
            }
            changed[at] = bytes[at];
        }
    }
    let refused = cases - read;
    println!(
        "cases {cases}; verdicts that differ {} (read {read}, refused {refused})",
        differ.len()
    );
    assert_eq!(differ, Vec::<String>::new());
    assert!(read > 100_000 && refused > 10_000, "{read} {refused}");
}

// ============================================================================
// (d) The refusals before evaluation, and the coins
// ============================================================================

#[test]
fn an_amount_of_2_53_is_the_default_modes_refusal_before_the_index_1851() {
    let bytes = bytes_of(1, &[vec![]], &[(1 << 53, vec![0x51])], 0);
    let lent = SpendingTransactionRef::from_bytes(&bytes).unwrap();
    let default = InputRules::reference_default();
    for input in [0, 9] {
        let refused = lent.verify_input(input, &[0x51], 1, &default);
        assert!(matches!(refused, Err(InputRefusal::Transaction(_))));
    }
    let word = InputRules::under(ScriptFlags::block(ProtocolEra::PostGenesis)).unwrap();
    assert!(lent.verify_input(0, &[0x51], 1, &word).is_ok());
    assert_eq!(
        lent.verify_input(1, &[0x51], 1, &word),
        Err(InputRefusal::InputIndex {
            index: 1,
            inputs: 1
        })
    );
}

#[test]
fn judging_against_coins_gives_the_same_fee_refusals_and_work_1851() {
    let key = PrivateKey::from_bytes(&[5; 32]).unwrap();
    let lock = pay_to_key(&key);
    let bytes = signed(&[0x41, 0x43, 0xc1, 0x42], &lock, &key);
    let context = SpendContext::new(ChainParams::regtest(), AFTER_CHRONICLE, Word::Block);
    let coin = |satoshis, origin| (CoinFacts::new(satoshis, origin), lock.as_slice());
    let mined = CoinOrigin::MinedAt(15_000);
    let good = vec![coin(1_000, mined); 4];
    let with = |at: usize, other| {
        let mut coins = good.clone();
        coins[at] = other;
        coins
    };
    let script_at = |answer: &JudgeRefusal, at: usize| matches!(answer, JudgeRefusal::Script { input, .. } if *input == at);
    // a new preparation each time, whose midstates are not computed yet
    let ask = |coins: &[(CoinFacts, &[u8])], context: &SpendContext| {
        let held = SpendingTransaction::from_bytes(&bytes).unwrap();
        let lent = SpendingTransactionRef::from_bytes(&bytes).unwrap();
        let answers = [
            held.judge_against_coins(coins, context),
            lent.judge_against_coins(coins, context),
        ];
        assert_eq!(answers[0], answers[1]);
        answers[1].clone()
    };
    // the outputs are 0 and 1,000
    let judged = ask(&good, &context).unwrap();
    assert_eq!(judged.fee, 3_000);
    let refused = |coins: &[(CoinFacts, &[u8])], context| ask(coins, context).unwrap_err();
    assert!(matches!(
        refused(&good[..3], &context),
        JudgeRefusal::CoinCount {
            coins: 3,
            inputs: 4
        }
    ));
    let unknown = with(2, coin(1_000, CoinOrigin::Unknown));
    assert_eq!(
        refused(&unknown, &context),
        JudgeRefusal::OriginUnknown { input: 2 }
    );
    assert!(script_at(&refused(&with(1, coin(999, mined)), &context), 1));
    let short = context.clone().with_work_limit(judged.work_spent - 1);
    assert!(script_at(&refused(&good, &short), 3));
    let whole = context.with_work_limit(judged.work_spent);
    assert_eq!(ask(&good, &whole), Ok(judged));
}

/// `Spend::new` builds an index past its other inputs (it inserts this input at
/// the clamped position but runs at the given index). A CHECKSIG at that index,
/// under an original or Chronicle scope, hashes the reference's `one`
/// (`SignatureHashOriginal`'s out-of-range result), so a signature over it
/// verifies, as `TxSighashCache` gives it; a FORKID scope's preimage names an
/// input the transaction has none of, so its signature verifies against nothing
/// (#1908).
#[test]
fn a_checksig_at_an_index_past_the_inputs_hashes_the_reference_one_1908() {
    use bsv_rs::script::{LockingScript, Spend, SpendParams, UnlockingScript};
    // The original digest's out-of-range constant, internal byte order.
    let mut one = [0u8; 32];
    one[0] = 1;
    let key = PrivateKey::from_bytes(&[9; 32]).unwrap();
    let mut lock = vec![33];
    lock.extend(key.public_key().to_compressed());
    lock.push(0xac); // OP_CHECKSIG
    let spend_with = |scope: u8| {
        let mut sig = key.sign(&one).unwrap().to_der();
        sig.push(scope);
        let mut unlock = vec![sig.len() as u8];
        unlock.extend(&sig);
        Spend::new(SpendParams {
            source_txid: [0; 32],
            source_output_index: 0,
            source_satoshis: 1,
            locking_script: LockingScript::from_binary(&lock).unwrap(),
            transaction_version: 2,
            other_inputs: vec![], // one input, built here; index 1 names none
            outputs: vec![],
            input_index: 1,
            unlocking_script: UnlockingScript::from_binary(&unlock).unwrap(),
            input_sequence: u32::MAX,
            lock_time: 0,
            memory_limit: None,
            work_limit: None,
        })
    };
    // 0x61 = FORKID | CHRONICLE | ALL: dispatches to the original digest and
    // passes the default's SIGHASH_FORKID gate; Chronicle is legal at version 2.
    assert!(
        matches!(spend_with(0x61).validate(), Ok(true)),
        "a CHECKSIG over the reference's `one` must verify at an index past the inputs"
    );
    // A FORKID-only scope at the same index verifies against nothing.
    assert!(spend_with(0x41).validate().is_err());
}

/// The bytes a block holds, read in place, hash the reference's `one` for an
/// index past the inputs under an original or Chronicle scope, as the owned
/// cache gives it, and verify against nothing under a FORKID scope (#1908). The
/// test door reaches the digest at an index `verify_input` would refuse.
#[cfg(feature = "internal-test-doors")]
#[test]
fn the_in_place_digest_of_an_index_past_the_inputs_is_the_reference_one_1908() {
    use bsv_rs::transaction::digest_in_place_for_test;
    // One input, no output: version, 1 input (outpoint, empty script, sequence),
    // 0 outputs, lock time.
    let bytes = from_hex(
        "0100000001070707070707070707070707070707070707070707070707070707070707070700000000\
                  00ffffffff0000000000",
    )
    .unwrap();
    let mut one = [0u8; 32];
    one[0] = 1;
    let subscript = [0x51];
    for scope in [0x01u32, 0x02, 0x03, 0x61, 0x81] {
        assert_eq!(
            digest_in_place_for_test(&bytes, 1, &subscript, 1, scope),
            Some(one),
            "scope {scope:#04x}"
        );
    }
    assert_eq!(
        digest_in_place_for_test(&bytes, 1, &subscript, 1, 0x41),
        None
    );
}
