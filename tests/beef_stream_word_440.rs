//! #440: real signatures and the node's two eras through the live verifier.
//! Synthetic transactions/BUMPs are made by this crate's writer. No network.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashMap;
use std::future::Future;
use std::io::Cursor;

use bsv_rs::block::ChainParams;
use bsv_rs::primitives::{PrivateKey, Writer};
use bsv_rs::script::{LockingScript, NotJudgedCause, Script, SigningContext, UnlockingScript};
use bsv_rs::transaction::beef_stream::{ChainTip, Hash32, Headers, MiningCheck, SpendRefusal};
use bsv_rs::transaction::{
    verify_stream_two_pass, verify_stream_two_pass_with_chain_params, AsyncStreamVerifier,
    MerklePath, MockChainTracker, Progress, StreamVerifier, Transaction, TransactionInput,
    TransactionOutput, Verdict, BEEF_V1,
};

const GENESIS: u32 = 620_538;
const CHRONICLE: u32 = 943_816;
const FORKID: &str = "The signature must use SIGHASH_FORKID.";
const HASH_GATE: &str = "The signature must not use SIGHASH_CHRONICLE before Chronicle.";

struct HeaderFacts {
    roots: HashMap<u64, Hash32>,
    tip: Option<ChainTip>,
}

impl Headers for HeaderFacts {
    fn carries(&self, height: u64, root: &Hash32) -> bool {
        self.roots.get(&height) == Some(root)
    }
    fn mining_tip(&self) -> Option<ChainTip> {
        self.tip
    }
}

fn tip(height: u32) -> ChainTip {
    ChainTip::new(height, 0)
}

fn key() -> PrivateKey {
    PrivateKey::from_hex(&format!("{:064x}", 42)).unwrap()
}

fn p2pk() -> LockingScript {
    let mut script = Script::new();
    script
        .write_bin(&key().public_key().to_compressed())
        .write_opcode(0xac);
    LockingScript::from_script(script)
}

fn parent(lock: LockingScript, proven: Option<u32>) -> Transaction {
    let mut source = Transaction::new();
    let mut input = if proven.is_some() {
        // Each proven parent names a distinct external coin, derived from the
        // parent's lock and height: the streamed bundle spends each coin by at
        // most one input, so two proven parents on a shared outpoint would be a
        // double-spend. The coin's identity is a don't-care for the era rules
        // here (a proven entry's input script is not executed, and the coin's
        // era is its BUMP height), so a distinct placeholder changes nothing
        // those rules observe.
        let coin = {
            let mut t = Transaction::new();
            t.set_lock_time(proven.unwrap_or(0));
            t.add_output(TransactionOutput::new(0, lock.clone()))
                .unwrap();
            t.id().parse().unwrap()
        };
        TransactionInput::new(coin, 0)
    } else {
        TransactionInput::with_source_transaction(
            parent(LockingScript::from_hex("51").unwrap(), Some(GENESIS)),
            0,
        )
    };
    input.set_unlocking_script(UnlockingScript::new());
    source.set_lock_time(proven.unwrap_or(0));
    source.add_input(input).unwrap();
    source
        .add_output(TransactionOutput::new(1_000, lock))
        .unwrap();
    // CVE-2017-12842 (the fourth way): a 64-byte PROVEN entry is judged as
    // unproven (its path is not used). These fixtures need a proven parent
    // coin, so keep it off exactly 64 bytes; a proven entry's input script is
    // not executed, so a byte here changes nothing the era rules observe.
    if proven.is_some() && source.to_binary().len() == 64 {
        source.inputs_mut()[0].set_unlocking_script(UnlockingScript::from_binary(&[0x00]).unwrap());
    }
    source.merkle_path = proven.map(|height| MerklePath::from_coinbase_txid(source.txid(), height));
    source
}

fn transaction(lock: LockingScript, source_height: Option<u32>) -> Transaction {
    let mut tx = Transaction::new();
    let mut input = TransactionInput::with_source_transaction(parent(lock, source_height), 0);
    input.set_unlocking_script(UnlockingScript::new());
    tx.add_input(input).unwrap();
    tx.add_output(TransactionOutput::new(
        900,
        LockingScript::from_hex("51").unwrap(),
    ))
    .unwrap();
    tx
}

fn sign(tx: &mut Transaction, vin: usize, scope: u32) {
    let source = tx.inputs()[vin].source_transaction.as_ref().unwrap();
    let lock = &source.outputs()[0].locking_script;
    let raw = tx.to_binary();
    let digest = SigningContext::new(&raw, vin, 1_000, lock.as_script())
        .compute_sighash(scope)
        .unwrap();
    let mut signature = key().sign(&digest).unwrap().to_der();
    signature.push(scope as u8);
    let mut unlock = Script::new();
    unlock.write_bin(&signature);
    tx.inputs_mut()[vin].set_unlocking_script(UnlockingScript::from_script(unlock));
}

fn signed(scope: u32, source_height: Option<u32>) -> Transaction {
    let mut tx = transaction(p2pk(), source_height);
    sign(&mut tx, 0, scope);
    tx
}

fn facts(tx: &Transaction, height: Option<u32>) -> HeaderFacts {
    let bytes = tx.to_beef(false).unwrap();
    let roots = bsv_rs::transaction::BeefStream::new(bytes.as_slice())
        .filter_map(|e| match e.unwrap() {
            bsv_rs::transaction::Element::Bump(b) => Some((b.block_height, b.root)),
            _ => None,
        })
        .collect();
    HeaderFacts {
        roots,
        tip: height.map(tip),
    }
}

fn verdict(tx: &Transaction, height: Option<u32>, node: bool) -> Verdict {
    let bytes = tx.to_beef(false).unwrap();
    let headers = facts(tx, height);
    if node {
        let two = verify_stream_two_pass_with_chain_params(
            Cursor::new(&bytes),
            &headers,
            Some(tx.hash()),
            &ChainParams::mainnet(),
        )
        .unwrap();
        let one = StreamVerifier::new(bytes.as_slice(), &headers, Some(tx.hash()))
            .with_chain_params(ChainParams::mainnet())
            .run()
            .unwrap();
        assert_eq!(one, two);
        two
    } else {
        verify_stream_two_pass(Cursor::new(&bytes), &headers, Some(tx.hash())).unwrap()
    }
}

fn refused(verdict: Verdict, tx: &Transaction, message: &str) {
    match verdict {
        Verdict::SpendRefused {
            txid,
            input: Some(0),
            why: SpendRefusal::Script(got),
            ..
        } => {
            assert_eq!(txid, tx.hash());
            assert_eq!(got, message);
        }
        other => panic!("expected {message}, got {other:?}"),
    }
}

/// The default refuses a signature without the bit as the live door does,
/// in the same words (the reference's default since ts-stack@21972f250).
#[test]
fn original_digest_01_is_refused_by_default_as_the_live_door_requires_forkid() {
    for source_height in [Some(CHRONICLE - 1), None] {
        let tx = signed(0x01, source_height);
        for tip_height in [Some(CHRONICLE), None] {
            refused(verdict(&tx, tip_height, false), &tx, FORKID);
            refused(verdict(&tx, tip_height, true), &tx, FORKID);
        }
    }
}

#[test]
fn version_1_chronicle_signature_spends_a_proven_pre_chronicle_coin() {
    let tx = signed(0x61, Some(CHRONICLE - 1));
    refused(
        verdict(&tx, Some(CHRONICLE), false),
        &tx,
        "The signature format is invalid.",
    );
    // Chronicle's activation block is tip + 1, even for a proven parent.
    assert!(verdict(&tx, Some(CHRONICLE - 1), true).is_valid());
    // A chain context between Genesis and Chronicle rejects that hash type.
    refused(verdict(&tx, Some(CHRONICLE - 2), true), &tx, HASH_GATE);
}

#[test]
fn version_1_substr_passes_default_and_the_post_chronicle_word() {
    let mut tx = transaction(
        LockingScript::from_hex("b301bb87").unwrap(),
        Some(CHRONICLE),
    );
    tx.inputs_mut()[0].set_unlocking_script(UnlockingScript::from_hex("03aabbcc5151").unwrap());
    assert!(verdict(&tx, Some(CHRONICLE), false).is_valid());
    assert!(verdict(&tx, Some(CHRONICLE), true).is_valid());
}

#[test]
fn an_unproven_parents_coin_era_rule_is_unsettled_a_spend_era_rule_is_judged_1793() {
    // Only the coin-era bit (UTXO_AFTER_CHRONICLE) varies across an unproven
    // coin's floor and spend eras: both runs share the spend height. So a
    // coin-era rule (an opcode gate) can disagree and leave the coin unsettled
    // (#1793), while a spend-era rule (a signature's Chronicle flag, set by the
    // spend height) is the same in both runs and is judged.
    let unsettled = |v: &Verdict| {
        matches!(
            v,
            Verdict::NotJudged {
                cause: NotJudgedCause::CoinEraUnsettled { .. },
                ..
            }
        )
    };
    // OP_NOP4 is a coin-era rule: discouraged before Chronicle, a no-op after.
    let mut tx = transaction(LockingScript::from_hex("b301bb87").unwrap(), None);
    tx.inputs_mut()[0].set_unlocking_script(UnlockingScript::from_hex("03aabbcc5151").unwrap());
    assert!(unsettled(&verdict(&tx, Some(CHRONICLE - 1), true)));
    assert!(unsettled(&verdict(&tx, None, true)));
    // A SIGHASH_CHRONICLE signature is a spend-era rule: spent at or after
    // Chronicle it is legal in the floor run and the spend run alike, so taken.
    let signed = signed(0x61, None);
    assert!(verdict(&signed, Some(CHRONICLE - 1), true).is_valid());
    assert!(verdict(&signed, None, true).is_valid());
    // Spent before Chronicle, the single spend era refuses the signature.
    refused(
        verdict(&signed, Some(CHRONICLE - 2), true),
        &signed,
        HASH_GATE,
    );
}

/// A coin proven below Genesis is judged at the live door by its own word: a
/// signed spend of it is valid, and one that breaks a rule of its era alone
/// (an executed `OP_RETURN` on a true stack) is refused, where a coin of the
/// Genesis height is spent by it (#1850).
#[test]
fn a_pre_genesis_coin_is_judged_at_the_live_door_1850() {
    let tx = signed(0x61, Some(GENESIS - 1));
    let returns = |height| transaction(LockingScript::from_hex("516a").unwrap(), Some(height));
    for tip in [Some(CHRONICLE), None] {
        assert!(verdict(&tx, tip, true).is_valid());
        refused(
            verdict(&returns(GENESIS - 1), tip, true),
            &returns(GENESIS - 1),
            "A coin created before Genesis: an executed OP_RETURN fails the script (SCRIPT_ERR_OP_RETURN).",
        );
        assert!(verdict(&returns(GENESIS), tip, true).is_valid());
    }
}

#[test]
fn no_tip_uses_latest_transaction_era_but_keeps_a_proven_coins_era() {
    let tx = signed(0x61, Some(CHRONICLE - 1));
    assert!(verdict(&tx, None, true).is_valid());
    // OP_NOP4 is discouraged on this old coin, even with no mining tip.
    let tx = transaction(
        LockingScript::from_hex("b351").unwrap(),
        Some(CHRONICLE - 1),
    );
    match verdict(&tx, None, true) {
        Verdict::SpendRefused {
            why: SpendRefusal::Script(s),
            ..
        } => assert!(s.contains("discouraged"), "{s}"),
        other => panic!("old coin must retain its opcode gate: {other:?}"),
    }
}

#[test]
fn each_input_uses_its_own_bump_height() {
    let mut tx = signed(0x61, Some(CHRONICLE - 1));
    let mut input = TransactionInput::with_source_transaction(parent(p2pk(), Some(CHRONICLE)), 0);
    input.set_unlocking_script(UnlockingScript::new());
    tx.add_input(input).unwrap();
    sign(&mut tx, 0, 0x61);
    sign(&mut tx, 1, 0x61);
    assert!(verdict(&tx, Some(CHRONICLE), true).is_valid());
}

fn reversed(tx: &Transaction, duplicate: bool) -> Vec<u8> {
    let source = tx.inputs()[0].source_transaction.as_ref().unwrap();
    let proof = source.merkle_path.as_ref().unwrap();
    let mut w = Writer::new();
    w.write_u32_le(BEEF_V1);
    w.write_var_int(1);
    w.write_bytes(
        &proof
            .to_binary()
            .expect("the path holds only states a BUMP writes (#817)"),
    );
    w.write_var_int(if duplicate { 3 } else { 2 });
    for (tx, proven) in [(tx, false), (source.as_ref(), true)]
        .into_iter()
        .chain(duplicate.then_some((tx, false)))
    {
        w.write_bytes(&tx.to_binary());
        w.write_u8(u8::from(proven));
        if proven {
            w.write_var_int(0);
        }
    }
    w.into_bytes()
}

#[test]
fn deferred_duplicate_and_decoded_cursor_keep_the_word_and_output_retention() {
    let tx = signed(0x61, Some(CHRONICLE - 1));
    for duplicate in [false, true] {
        let bytes = reversed(&tx, duplicate);
        let headers = facts(&tx, Some(CHRONICLE));
        let referenced = bsv_rs::transaction::referenced_outpoints(bytes.as_slice()).unwrap();
        let mut reader =
            StreamVerifier::retaining(bytes.as_slice(), &headers, Some(tx.hash()), referenced)
                .with_chain_params(ChainParams::mainnet());
        assert_eq!(reader.step().unwrap(), Progress::Stepped); // BUMP
        assert_eq!(reader.step().unwrap(), Progress::Stepped); // held child
        assert_eq!(reader.index().deferred().0, 1);
        let cursor =
            bsv_rs::transaction::Cursor::from_binary(&reader.cursor().to_binary()).unwrap();
        let offset = cursor.offset() as usize;
        let resumed = StreamVerifier::resume(cursor, &bytes[offset..], &headers)
            .with_chain_params(ChainParams::mainnet());
        assert!(resumed.run().unwrap().is_valid());
    }
}

#[tokio::test]
async fn whole_transaction_and_async_reader_use_the_same_height_facts() {
    for (scope, accepted) in [(0x01, false), (0x61, true)] {
        let tx = signed(scope, Some(CHRONICLE - 1));
        let bytes = tx.to_beef(false).unwrap();
        let headers = facts(&tx, Some(CHRONICLE));
        let mut tracker = MockChainTracker::new(CHRONICLE + 99).with_mining_tip(headers.tip);
        for (height, root) in headers.roots {
            tracker.add_root(
                height as u32,
                bsv_rs::transaction::beef_stream::display_hex(&root),
            );
        }
        assert_eq!(
            tx.verify_with_chain_params(&tracker, None, None, &ChainParams::mainnet())
                .await
                .is_ok(),
            accepted
        );
        let mut reader =
            AsyncStreamVerifier::new(Some(tx.hash())).with_chain_params(ChainParams::mainnet());
        assert_eq!(
            reader
                .run(&mut Chunk(Some(bytes)), &tracker)
                .await
                .unwrap()
                .is_valid(),
            accepted
        );
    }
}

struct Chunk(Option<Vec<u8>>);
impl bsv_rs::transaction::AsyncByteSource for Chunk {
    fn next_chunk(&mut self) -> impl Future<Output = std::io::Result<Option<Vec<u8>>>> {
        std::future::ready(Ok(self.0.take()))
    }
}

#[test]
fn a_second_inputs_older_coin_keeps_its_opcode_gate() {
    let lock = LockingScript::from_hex("b301bb87").unwrap();
    let unlock = UnlockingScript::from_hex("03aabbcc5151").unwrap();
    let mut tx = transaction(lock.clone(), Some(CHRONICLE));
    tx.inputs_mut()[0].set_unlocking_script(unlock.clone());
    let mut input = TransactionInput::with_source_transaction(parent(lock, Some(CHRONICLE - 1)), 0);
    input.set_unlocking_script(unlock);
    tx.add_input(input).unwrap();
    assert!(verdict(&tx, Some(CHRONICLE), false).is_valid());
    match verdict(&tx, Some(CHRONICLE), true) {
        Verdict::SpendRefused {
            input: Some(1),
            why: SpendRefusal::Script(s),
            ..
        } => assert!(s.contains("discouraged"), "{s}"),
        other => panic!("second input must use its older coin's opcode gate: {other:?}"),
    }
}

#[test]
fn pause_inside_a_transaction_reapplies_chain_facts_after_decoding_the_cursor() {
    let mut tx = signed(0x61, Some(CHRONICLE - 1));
    let mut input = TransactionInput::with_source_transaction(parent(p2pk(), Some(CHRONICLE)), 0);
    input.set_unlocking_script(UnlockingScript::new());
    tx.add_input(input).unwrap();
    sign(&mut tx, 0, 0x61);
    sign(&mut tx, 1, 0x61);
    let bytes = tx.to_beef(false).unwrap();
    let headers = facts(&tx, None);
    let mut reader = StreamVerifier::new(bytes.as_slice(), &headers, None)
        .with_chain_params(ChainParams::mainnet());
    loop {
        match reader.step_until(&mut || true).unwrap() {
            bsv_rs::transaction::Timed::Paused => break,
            bsv_rs::transaction::Timed::Progress(Progress::Stepped) => {}
            other @ bsv_rs::transaction::Timed::Progress(_) => {
                panic!("expected an input pause: {other:?}")
            }
        }
    }
    let cursor = bsv_rs::transaction::Cursor::from_binary(&reader.cursor().to_binary()).unwrap();
    let at = cursor.offset() as usize;
    assert!(StreamVerifier::resume(cursor, &bytes[at..], &headers)
        .with_chain_params(ChainParams::mainnet())
        .run()
        .unwrap()
        .is_valid());
}

#[test]
fn a_word_keeps_resource_declines_distinct_and_only_referenced_scripts() {
    let tx = signed(0x61, Some(CHRONICLE - 1));
    let bytes = tx.to_beef(false).unwrap();
    let headers = facts(&tx, None);
    let referenced = bsv_rs::transaction::referenced_outpoints(bytes.as_slice()).unwrap();
    let mut reader = StreamVerifier::retaining(bytes.as_slice(), &headers, None, referenced)
        .with_chain_params(ChainParams::mainnet());
    reader.set_memory_limit(Some(0));
    assert!(matches!(
        reader.run().unwrap(),
        Verdict::SpendRefused {
            input: Some(0),
            why: SpendRefusal::Resource(_),
            ..
        }
    ));
}

#[test]
fn regtest_activation_defaults_and_tip_overflow_are_used_without_network_guessing() {
    let tx = signed(0x61, Some(14_999));
    let bytes = tx.to_beef(false).unwrap();
    let before = facts(&tx, Some(14_998));
    let word = verify_stream_two_pass_with_chain_params(
        Cursor::new(&bytes),
        &before,
        None,
        &ChainParams::regtest(),
    )
    .unwrap();
    refused(word, &tx, HASH_GATE);
    let at = facts(&tx, Some(14_999));
    assert!(verify_stream_two_pass_with_chain_params(
        Cursor::new(&bytes),
        &at,
        None,
        &ChainParams::regtest()
    )
    .unwrap()
    .is_valid());
    assert!(
        matches!(verdict(&tx, Some(u32::MAX), true), Verdict::NotJudged {
        txid, input: 0, cause: NotJudgedCause::TipHeightOverflow { tip: u32::MAX }, ..
    } if txid == tx.hash())
    );
}

/// #1720: the sync reader under mainnet's parameters, with the tip and the
/// spend height the caller gives (each optional).
fn at_spend_height(tx: &Transaction, tip: Option<u32>, spend: Option<u32>) -> Verdict {
    let bytes = tx.to_beef(false).unwrap();
    let headers = facts(tx, tip);
    let reader = StreamVerifier::new(bytes.as_slice(), &headers, Some(tx.hash()))
        .with_chain_params(ChainParams::mainnet());
    match spend {
        Some(height) => reader.with_spend_height(height),
        None => reader,
    }
    .run()
    .unwrap()
}

/// #1720: the async reader, the same facts through a tracker.
async fn at_spend_height_async(tx: &Transaction, tip: Option<u32>, spend: Option<u32>) -> Verdict {
    let bytes = tx.to_beef(false).unwrap();
    let mut reader =
        AsyncStreamVerifier::new(Some(tx.hash())).with_chain_params(ChainParams::mainnet());
    if let Some(height) = spend {
        reader = reader.with_spend_height(height);
    }
    reader
        .run(&mut Chunk(Some(bytes)), &tracker_of(tx, tip))
        .await
        .unwrap()
}

fn tracker_of(tx: &Transaction, tip: Option<u32>) -> MockChainTracker {
    let headers = facts(tx, tip);
    let mut tracker = MockChainTracker::new(CHRONICLE + 99).with_mining_tip(headers.tip);
    for (height, root) in headers.roots {
        tracker.add_root(
            height as u32,
            bsv_rs::transaction::beef_stream::display_hex(&root),
        );
    }
    tracker
}

#[tokio::test]
async fn spend_height_1720_without_a_tip_judges_the_era_at_that_height_not_the_latest() {
    // A Chronicle hash type on a coin proven before Chronicle: valid from the
    // Chronicle height on, refused one block before it.
    let tx = signed(0x61, Some(CHRONICLE - 1));
    for (spend, valid) in [
        (Some(CHRONICLE - 1), false),
        (Some(CHRONICLE), true),
        (None, true),
    ] {
        let sync = at_spend_height(&tx, None, spend);
        let unsync = at_spend_height_async(&tx, None, spend).await;
        assert_eq!(sync, unsync, "{spend:?}");
        if valid {
            assert!(sync.is_valid(), "{spend:?}: {sync:?}");
        } else {
            refused(sync, &tx, HASH_GATE);
        }
        // The height means what the tip's height + 1 means.
        if let Some(height) = spend {
            assert_eq!(at_spend_height(&tx, Some(height - 1), None), unsync);
        }
    }
}

#[tokio::test]
async fn spend_height_1720_with_a_tip_is_not_read() {
    let tx = signed(0x61, Some(CHRONICLE - 1));
    for (tip, spend, valid) in [
        (CHRONICLE - 1, CHRONICLE - 1, true),
        (CHRONICLE - 2, CHRONICLE, false),
    ] {
        for verdict in [
            at_spend_height(&tx, Some(tip), Some(spend)),
            at_spend_height_async(&tx, Some(tip), Some(spend)).await,
        ] {
            if valid {
                assert!(verdict.is_valid(), "{verdict:?}");
            } else {
                refused(verdict, &tx, HASH_GATE);
            }
        }
    }
}

#[tokio::test]
async fn spend_height_1720_answers_no_finality_and_without_one_today_holds() {
    let mut tx = transaction(p2pk(), Some(CHRONICLE - 1));
    tx.set_lock_time(1);
    tx.inputs_mut()[0].sequence = 0;
    sign(&mut tx, 0, 0x41);
    for spend in [Some(CHRONICLE), None] {
        for verdict in [
            at_spend_height(&tx, None, spend),
            at_spend_height_async(&tx, None, spend).await,
        ] {
            assert!(
                matches!(verdict, Verdict::Unverifiable { txid, check: MiningCheck::Finality, .. } if txid == tx.hash()),
                "{spend:?}: {verdict:?}"
            );
        }
    }
    // With a tip, the same lock time is judged final.
    assert!(at_spend_height(&tx, Some(CHRONICLE), Some(CHRONICLE - 1)).is_valid());
}

#[test]
fn spend_height_1720_without_a_tip_rules_the_p2sh_output_by_its_era() {
    let mut tx = signed(0x41, Some(CHRONICLE - 1));
    let p2sh = format!("a914{}87", "00".repeat(20));
    tx.add_output(TransactionOutput::new(
        1,
        LockingScript::from_hex(&p2sh).unwrap(),
    ))
    .unwrap();
    sign(&mut tx, 0, 0x41);
    let bytes = tx.to_beef(false).unwrap();
    let headers = facts(&tx, None);
    let chain = ChainParams::mainnet();
    let judged = |spend: Option<u32>| {
        let reader = StreamVerifier::new(bytes.as_slice(), &headers, Some(tx.hash()))
            .with_chain_params(chain.clone());
        match spend {
            Some(height) => reader.with_spend_height(height),
            None => reader,
        }
        .run()
        .unwrap()
    };
    for spend in [Some(GENESIS), None] {
        assert!(
            matches!(
                judged(spend),
                Verdict::SpendRefused {
                    why: SpendRefusal::P2shOutput { vout: 1 },
                    ..
                }
            ),
            "{spend:?}"
        );
    }
    // Before Genesis the output rule does not apply; the spend is then not judged.
    assert!(matches!(
        judged(Some(GENESIS - 1)),
        Verdict::NotJudged {
            cause: NotJudgedCause::PreGenesisSpend { .. },
            ..
        }
    ));
}

#[tokio::test]
async fn spend_height_1720_without_chain_params_rules_the_p2sh_output_by_mainnets_genesis() {
    // Without chain parameters the rule reads mainnet's Genesis height; the
    // spend height alone, with no tip, still chooses the side of it.
    let mut tx = signed(0x41, Some(CHRONICLE - 1));
    let p2sh = format!("a914{}87", "00".repeat(20));
    tx.add_output(TransactionOutput::new(
        1,
        LockingScript::from_hex(&p2sh).unwrap(),
    ))
    .unwrap();
    sign(&mut tx, 0, 0x41);
    let bytes = tx.to_beef(false).unwrap();
    let headers = facts(&tx, None);
    for (spend, refused) in [
        (Some(GENESIS), true),
        (None, true),
        (Some(GENESIS - 1), false),
    ] {
        let mut sync = StreamVerifier::new(bytes.as_slice(), &headers, Some(tx.hash()));
        let mut unsync = AsyncStreamVerifier::new(Some(tx.hash()));
        if let Some(height) = spend {
            sync = sync.with_spend_height(height);
            unsync = unsync.with_spend_height(height);
        }
        let sync = sync.run().unwrap();
        let unsync = unsync
            .run(&mut Chunk(Some(bytes.clone())), &tracker_of(&tx, None))
            .await
            .unwrap();
        assert_eq!(sync, unsync, "{spend:?}");
        if refused {
            assert!(
                matches!(
                    sync,
                    Verdict::SpendRefused {
                        why: SpendRefusal::P2shOutput { vout: 1 },
                        ..
                    }
                ),
                "{spend:?}: {sync:?}"
            );
        } else {
            // Before Genesis the output rule does not apply.
            assert!(sync.is_valid(), "{spend:?}: {sync:?}");
        }
    }
}

/// The two-input spend of the pause test, its second input a Chronicle hash
/// type on a coin proven before Chronicle.
fn two_inputs() -> Transaction {
    let mut tx = signed(0x41, Some(CHRONICLE - 1));
    let mut input =
        TransactionInput::with_source_transaction(parent(p2pk(), Some(CHRONICLE - 2)), 0);
    input.set_unlocking_script(UnlockingScript::new());
    tx.add_input(input).unwrap();
    sign(&mut tx, 0, 0x41);
    sign(&mut tx, 1, 0x61);
    tx
}

#[test]
fn spend_height_1720_holds_across_a_pause_and_resume() {
    let tx = two_inputs();
    let bytes = tx.to_beef(false).unwrap();
    let headers = facts(&tx, None);
    let mut reader = StreamVerifier::new(bytes.as_slice(), &headers, None)
        .with_chain_params(ChainParams::mainnet())
        .with_spend_height(CHRONICLE - 1);
    loop {
        match reader.step_until(&mut || true).unwrap() {
            bsv_rs::transaction::Timed::Paused => break,
            bsv_rs::transaction::Timed::Progress(Progress::Stepped) => {}
            other @ bsv_rs::transaction::Timed::Progress(_) => {
                panic!("expected an input pause: {other:?}")
            }
        }
    }
    let cursor = bsv_rs::transaction::Cursor::from_binary(&reader.cursor().to_binary()).unwrap();
    let at = cursor.offset() as usize;
    let resumed = |height: Option<u32>| {
        let reader = StreamVerifier::resume(cursor.clone(), &bytes[at..], &headers)
            .with_chain_params(ChainParams::mainnet());
        match height {
            Some(height) => reader.with_spend_height(height),
            None => reader,
        }
        .run()
        .unwrap()
    };
    match resumed(Some(CHRONICLE - 1)) {
        Verdict::SpendRefused {
            input: Some(1),
            why: SpendRefusal::Script(message),
            ..
        } => assert_eq!(message, HASH_GATE),
        other => panic!("the resumed input is judged at the height: {other:?}"),
    }
    // Not cursor state: a resume that does not reapply it is in the latest era.
    assert!(resumed(None).is_valid());
}

/// A source that yields its bytes, then fails.
struct Failing(Option<Vec<u8>>);
impl bsv_rs::transaction::AsyncByteSource for Failing {
    fn next_chunk(&mut self) -> impl Future<Output = std::io::Result<Option<Vec<u8>>>> {
        std::future::ready(match self.0.take() {
            Some(bytes) => Ok(Some(bytes)),
            None => Err(std::io::Error::other("paused")),
        })
    }
}

#[tokio::test]
async fn spend_height_1720_holds_across_an_async_pause_and_resume() {
    let tx = two_inputs();
    let bytes = tx.to_beef(false).unwrap();
    let tracker = tracker_of(&tx, None);
    // The child is the last entry: its bytes and its one-byte proof flag.
    let split = bytes.len() - tx.to_binary().len() - 1;
    for (height, valid) in [(Some(CHRONICLE - 1), false), (None, true)] {
        let mut reader = AsyncStreamVerifier::new(None)
            .with_chain_params(ChainParams::mainnet())
            .with_spend_height(CHRONICLE - 1);
        let mut source = Failing(Some(bytes[..split].to_vec()));
        assert!(reader.run(&mut source, &tracker).await.is_err());
        let cursor =
            bsv_rs::transaction::Cursor::from_binary(&reader.cursor().to_binary()).unwrap();
        let cursor_at = cursor.offset() as usize;
        assert_eq!(cursor_at, split, "the pause stands before the child");
        let mut resumed =
            AsyncStreamVerifier::resume(cursor).with_chain_params(ChainParams::mainnet());
        if let Some(height) = height {
            resumed = resumed.with_spend_height(height);
        }
        let rest = bytes[cursor_at..].to_vec();
        let verdict = resumed.run(&mut Chunk(Some(rest)), &tracker).await.unwrap();
        if valid {
            assert!(verdict.is_valid(), "{verdict:?}");
        } else {
            assert!(
                matches!(&verdict, Verdict::SpendRefused { input: Some(1), why: SpendRefusal::Script(m), .. } if m == HASH_GATE),
                "{verdict:?}"
            );
        }
    }
}
