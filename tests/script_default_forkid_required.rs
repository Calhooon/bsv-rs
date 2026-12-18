//! The default mode refuses a signature without `SIGHASH_FORKID`.
//!
//! The reference's default refuses it since `ts-stack@21972f250`
//! (`packages/sdk/src/script/Spend.ts:604-622` at `ts-stack@9bb8cd069`:
//! `#enforceSignatureForkId`, run after the hash type and before low S), as
//! bitcoin-sv refuses it in every block past the fork and go-sdk refuses it.
//! Until this fix the crate's default answered such a spend valid, judged
//! over the original digest. One gate serves the four signature opcodes:
//! each is proven here on its own, at versions 1 and 2, then a P2PKH spend
//! through every default-mode door, and a coin from before Genesis, whose
//! second judgment runs only after the first answered valid.
//!
//! The fixtures are this crate's writer's: a parent proven at a height and an
//! unproven child spending its output, signed by `SigningContext`. The cells'
//! answers are typed from the node's rule, never computed from the code
//! under test.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::future::Future;
use std::io::Cursor;

use bsv_rs::block::ChainParams;
use bsv_rs::primitives::bsv::sighash::TxOutput;
use bsv_rs::primitives::{hash160, to_hex, PrivateKey};
use bsv_rs::script::{LockingScript, Script, SigningContext, Spend, SpendParams, UnlockingScript};
use bsv_rs::transaction::beef_stream::{ChainTip, SpendRefusal};
use bsv_rs::transaction::{
    verify_input, verify_stream, verify_stream_async, verify_stream_two_pass,
    verify_stream_two_pass_with_chain_params, AsyncByteSource, AsyncStreamVerifier, InputRefusal,
    InputRules, MerklePath, MockChainTracker, SpendingTransaction, StreamVerifier, Transaction,
    TransactionInput, TransactionOutput, Verdict, WorkBudget,
};

/// The default mode's refusal, the flag words' and the reference's words.
const REFUSAL: &str = "The signature must use SIGHASH_FORKID.";
/// `SIGHASH_ALL` without the bit, and with it.
const ALL: u32 = 0x01;
const FORKID_ALL: u32 = 0x41;
/// Above mainnet's Genesis (620,538): a coin the chain's doors judge.
const AFTER_GENESIS: u32 = 800_000;
/// Below it: a coin the default doors judge twice (`pre_genesis.rs`).
const BEFORE_GENESIS: u32 = 600_000;
const NEXT_BLOCK: u32 = 900_100;
const COIN_VALUE: u64 = 10_000;

fn key() -> PrivateKey {
    PrivateKey::from_hex("7e57000000000000000000000000000000000000000000000000000000000002")
        .unwrap()
}

fn push(data: &[u8]) -> Vec<u8> {
    let mut script = Script::new();
    script.write_bin(data);
    script.to_binary()
}

/// A signature by `key()` over input 0 of `tx` with `code`, in `scope`.
fn signature(tx: &Transaction, code: &[u8], value: u64, scope: u32) -> Vec<u8> {
    let raw = tx.to_binary();
    let code = Script::from_binary(code).unwrap();
    let digest = SigningContext::new(&raw, 0, value, &code)
        .compute_sighash(scope)
        .unwrap();
    let mut signature = key().sign(&digest).unwrap().to_der();
    signature.push(u8::try_from(scope).unwrap());
    signature
}

// ---------------------------------------------------------------------------
// The four sites, on `Spend` alone.
// ---------------------------------------------------------------------------

/// The locking script of each signature opcode for `key()`, and whether its
/// unlocking script opens with the multisig dummy.
fn sites() -> Vec<(&'static str, Vec<u8>, bool)> {
    let mut key_push = vec![0x21];
    key_push.extend(key().public_key().to_compressed());
    let with = |head: &[u8], tail: &[u8]| [head, key_push.as_slice(), tail].concat();
    vec![
        ("OP_CHECKSIG", with(&[], &[0xac]), false),
        ("OP_CHECKSIGVERIFY", with(&[], &[0xad, 0x51]), false),
        ("OP_CHECKMULTISIG", with(&[0x51], &[0x51, 0xae]), true),
        (
            "OP_CHECKMULTISIGVERIFY",
            with(&[0x51], &[0x51, 0xaf, 0x51]),
            true,
        ),
    ]
}

/// `Spend` without a word on input 0 of a version-`version` transaction
/// spending `lock`, its signature in `scope`.
fn site_spend(version: u32, lock: &[u8], dummy: bool, scope: u32) -> Spend {
    let mut tx = Transaction::new();
    tx.set_version(version);
    tx.add_input(TransactionInput::new("00".repeat(32).parse().unwrap(), 0))
        .unwrap();
    tx.add_output(TransactionOutput::new(
        9_000,
        LockingScript::from_hex("51").unwrap(),
    ))
    .unwrap();
    let mut unlocking = if dummy { vec![0x00] } else { vec![] };
    unlocking.extend(push(&signature(&tx, lock, COIN_VALUE, scope)));
    Spend::new(SpendParams {
        source_txid: [0; 32],
        source_output_index: 0,
        source_satoshis: COIN_VALUE,
        locking_script: LockingScript::from_binary(lock).unwrap(),
        transaction_version: i32::try_from(version).unwrap(),
        other_inputs: vec![],
        outputs: vec![TxOutput {
            satoshis: 9_000,
            script: vec![0x51],
        }],
        input_index: 0,
        unlocking_script: UnlockingScript::from_binary(&unlocking).unwrap(),
        input_sequence: tx.inputs()[0].sequence,
        lock_time: 0,
        memory_limit: None,
        work_limit: None,
    })
}

/// Every base hash type without the bit (`SIGHASH_ALL`, `SIGHASH_NONE`,
/// `SIGHASH_SINGLE`, each alone and with `SIGHASH_ANYONECANPAY`), and an
/// undefined base type (`0x04`) without it: the gate reads the bit, never one
/// hash type.
const WITHOUT_FORKID: [u32; 7] = [0x01, 0x02, 0x03, 0x81, 0x82, 0x83, 0x04];

/// The default's answer to a signature in `scope` at `version`, as the node's
/// rule and the reference's order give it: an undefined base type is the hash
/// type's refusal, checked before the fork ID (at version 1 in the DER
/// wrapper's words, #417; at version 2 in #23's sentence); a defined base type
/// without the bit is the fork ID's; with the bit the spend verifies.
fn default_answer(version: u32, scope: u32) -> Result<bool, String> {
    if scope & 0x1f == 0x04 {
        return Err(if version == 1 {
            "The signature format is invalid.".to_owned()
        } else {
            format!("The signature's hash type (0x{scope:02x}) has no defined base type.")
        });
    }
    if scope & 0x40 == 0 {
        return Err(REFUSAL.to_owned());
    }
    Ok(true)
}

/// Each row of `scopes` at each of the four opcodes, at versions 1 and 2,
/// against `default_answer`.
fn wrong_answers(scopes: &[u32]) -> Vec<String> {
    let mut wrong = Vec::new();
    for version in [1, 2] {
        for (site, lock, dummy) in sites() {
            for &scope in scopes {
                let answer = site_spend(version, &lock, dummy, scope)
                    .validate()
                    .map_err(|e| e.message);
                if answer != default_answer(version, scope) {
                    wrong.push(format!(
                        "{site} at version {version}, type 0x{scope:02x}: {answer:?}"
                    ));
                }
            }
        }
    }
    wrong
}

#[test]
fn the_default_refuses_a_signature_without_forkid_at_every_signature_opcode_forkid_default() {
    let wrong = wrong_answers(&WITHOUT_FORKID);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The same rows with the bit are judged as before the fix: a defined base
/// type verifies, the undefined one keeps the hash type's refusal.
#[test]
fn the_default_verifies_the_same_spend_signed_with_forkid_at_every_signature_opcode_forkid_default()
{
    let with: Vec<u32> = WITHOUT_FORKID.iter().map(|s| s | 0x40).collect();
    let wrong = wrong_answers(&with);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

// ---------------------------------------------------------------------------
// A P2PKH spend through every default-mode door.
// ---------------------------------------------------------------------------

fn p2pkh_lock() -> Vec<u8> {
    let pkh = to_hex(&hash160(&key().public_key().to_compressed()));
    LockingScript::from_hex(&format!("76a914{pkh}88ac"))
        .unwrap()
        .to_binary()
}

/// An unproven version-`version` child spending a P2PKH coin proven at
/// `height`, signed in `scope`.
fn p2pkh_spend(version: u32, height: u32, scope: u32) -> Transaction {
    let lock = p2pkh_lock();
    let mut parent = Transaction::new();
    let mut input = TransactionInput::new("ab".repeat(32).parse().unwrap(), 0);
    input.set_unlocking_script(UnlockingScript::new());
    parent.add_input(input).unwrap();
    parent
        .add_output(TransactionOutput::new(
            COIN_VALUE,
            LockingScript::from_binary(&lock).unwrap(),
        ))
        .unwrap();
    parent.merkle_path = Some(MerklePath::from_coinbase_txid(parent.txid(), height));

    let mut tx = Transaction::new();
    tx.set_version(version);
    tx.add_input(TransactionInput::with_source_transaction(parent, 0))
        .unwrap();
    tx.add_output(TransactionOutput::new(
        9_000,
        LockingScript::from_hex("51").unwrap(),
    ))
    .unwrap();
    let mut unlocking = push(&signature(&tx, &lock, COIN_VALUE, scope));
    unlocking.extend(push(&key().public_key().to_compressed()));
    tx.inputs_mut()[0].set_unlocking_script(UnlockingScript::from_binary(&unlocking).unwrap());
    tx
}

// The tip is mainnet's: the default doors judge by mainnet's heights.
fn tracker(tx: &Transaction) -> MockChainTracker {
    let tip = ChainTip::new(NEXT_BLOCK - 1, 1_700_000_000);
    let mut tracker = MockChainTracker::new(NEXT_BLOCK - 1).with_mining_tip(Some(tip));
    let parent = tx.inputs()[0].source_transaction.as_ref().unwrap();
    let proof = parent.merkle_path.as_ref().unwrap();
    tracker.add_root(
        proof.block_height,
        proof.compute_root(Some(parent.txid())).unwrap().to_string(),
    );
    tracker
}

struct Chunk(Option<Vec<u8>>);
impl AsyncByteSource for Chunk {
    fn next_chunk(&mut self) -> impl Future<Output = std::io::Result<Option<Vec<u8>>>> {
        std::future::ready(Ok(self.0.take()))
    }
}

/// What a door answered: valid, refused by input 0's scripts in its text,
/// or anything else (named).
#[derive(Clone, Debug, PartialEq, Eq)]
enum Answer {
    Valid,
    Refused(String),
    Other(String),
}

fn stream_answer(verdict: &Verdict, tx: &Transaction) -> Answer {
    match verdict {
        Verdict::Valid { .. } => Answer::Valid,
        Verdict::SpendRefused {
            txid,
            input: Some(0),
            why: SpendRefusal::Script(text),
            ..
        } if *txid == tx.hash() => Answer::Refused(text.clone()),
        other => Answer::Other(format!("{other:?}")),
    }
}

fn whole_answer(result: bsv_rs::Result<bool>) -> Answer {
    match result {
        Ok(true) => Answer::Valid,
        Err(bsv_rs::Error::TransactionError(text))
            if text.starts_with("Script validation failed for input 0: ") =>
        {
            Answer::Refused(text)
        }
        other => Answer::Other(format!("{other:?}")),
    }
}

fn input_answer(result: Result<bsv_rs::transaction::InputVerified, InputRefusal>) -> Answer {
    match result {
        Ok(_) => Answer::Valid,
        Err(InputRefusal::Invalid(error)) => Answer::Refused(error.message),
        Err(other) => Answer::Other(format!("{other:?}")),
    }
}

/// Every default-mode door, named, on `tx`; with `chain`, the doors that
/// take the chain's parameters too.
async fn every_default_door(tx: &Transaction, chain: bool) -> Vec<(&'static str, Answer)> {
    let tracker = tracker(tx);
    let beef = tx.to_beef(false).unwrap();
    let parent = tx.inputs()[0].source_transaction.as_ref().unwrap();
    let output = &parent.outputs()[0];
    let (lock, value, raw) = (
        output.locking_script.to_binary(),
        output.satoshis.unwrap(),
        tx.to_binary(),
    );
    let prepared = SpendingTransaction::from_bytes(&raw).unwrap();
    let streamed = AsyncStreamVerifier::new(None)
        .run(&mut Chunk(Some(beef.clone())), &tracker)
        .await;
    let streamed_fn = verify_stream_async(&mut Chunk(Some(beef.clone())), &tracker, None).await;
    let rules = InputRules::reference_default();
    let mut doors = vec![
        (
            "verify",
            whole_answer(tx.verify(&tracker, None, None).await),
        ),
        (
            "verify_with_work_budget",
            whole_answer(
                tx.verify_with_work_budget(&tracker, None, None, Some(u64::MAX))
                    .await,
            ),
        ),
        (
            "verify_with_work_budgets",
            whole_answer(
                tx.verify_with_work_budgets(&tracker, None, None, WorkBudget::new())
                    .await,
            ),
        ),
        (
            "Transaction::from_beef then verify",
            whole_answer(
                Transaction::from_beef(&beef, None)
                    .unwrap()
                    .verify(&tracker, None, None)
                    .await,
            ),
        ),
        (
            "verify_stream",
            stream_answer(&verify_stream(beef.as_slice(), &tracker, None).unwrap(), tx),
        ),
        (
            "verify_stream_two_pass",
            stream_answer(
                &verify_stream_two_pass(Cursor::new(&beef), &tracker, None).unwrap(),
                tx,
            ),
        ),
        (
            "StreamVerifier",
            stream_answer(
                &StreamVerifier::new(beef.as_slice(), &tracker, None)
                    .run()
                    .unwrap(),
                tx,
            ),
        ),
        ("AsyncStreamVerifier", stream_answer(&streamed.unwrap(), tx)),
        (
            "verify_stream_async",
            stream_answer(&streamed_fn.unwrap(), tx),
        ),
        (
            "verify_input",
            input_answer(verify_input(&lock, value, &raw, 0, &rules)),
        ),
        (
            "SpendingTransaction::verify_input",
            input_answer(prepared.verify_input(0, &lock, value, &rules)),
        ),
    ];
    if chain {
        let main = ChainParams::mainnet();
        doors.extend([
            (
                "verify_with_chain_params",
                whole_answer(
                    tx.verify_with_chain_params(&tracker, None, None, &main)
                        .await,
                ),
            ),
            (
                "verify_with_chain_params_and_work_budget",
                whole_answer(
                    tx.verify_with_chain_params_and_work_budget(
                        &tracker,
                        None,
                        None,
                        Some(u64::MAX),
                        &main,
                    )
                    .await,
                ),
            ),
            (
                "verify_stream_two_pass_with_chain_params",
                stream_answer(
                    &verify_stream_two_pass_with_chain_params(
                        Cursor::new(&beef),
                        &tracker,
                        None,
                        &main,
                    )
                    .unwrap(),
                    tx,
                ),
            ),
            (
                "StreamVerifier::with_chain_params",
                stream_answer(
                    &StreamVerifier::new(beef.as_slice(), &tracker, None)
                        .with_chain_params(main.clone())
                        .run()
                        .unwrap(),
                    tx,
                ),
            ),
        ]);
    }
    doors
}

/// Each door's answer that is not a refusal in the gate's words.
async fn not_refused(height: u32, chain: bool) -> Vec<String> {
    let mut wrong = Vec::new();
    for version in [1, 2] {
        let tx = p2pkh_spend(version, height, ALL);
        for (door, answer) in every_default_door(&tx, chain).await {
            match answer {
                Answer::Refused(text) if text.contains(REFUSAL) => {}
                other => wrong.push(format!("version {version} through {door}: {other:?}")),
            }
        }
    }
    wrong
}

#[tokio::test]
async fn a_p2pkh_spend_without_forkid_is_refused_at_every_default_door_forkid_default() {
    let wrong = not_refused(AFTER_GENESIS, true).await;
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[tokio::test]
async fn the_same_p2pkh_spend_with_forkid_is_valid_at_every_default_door_forkid_default() {
    let mut wrong = Vec::new();
    for version in [1, 2] {
        let tx = p2pkh_spend(version, AFTER_GENESIS, FORKID_ALL);
        for (door, answer) in every_default_door(&tx, true).await {
            if answer != Answer::Valid {
                wrong.push(format!("version {version} through {door}: {answer:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A coin from before Genesis is judged twice by the default doors: the
/// second judgment (`pre_genesis.rs`) runs only on an input the first
/// answered valid, and runs the same gate. Neither keeps the old acceptance;
/// the same spend with the bit stays valid there.
#[tokio::test]
async fn a_coin_from_before_genesis_keeps_no_acceptance_without_forkid_forkid_default() {
    let wrong = not_refused(BEFORE_GENESIS, false).await;
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    let mut wrong = Vec::new();
    for version in [1, 2] {
        let tx = p2pkh_spend(version, BEFORE_GENESIS, FORKID_ALL);
        for (door, answer) in every_default_door(&tx, false).await {
            if answer != Answer::Valid {
                wrong.push(format!("version {version} through {door}: {answer:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
