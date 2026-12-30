//! #452: scope refusals carry an input and typed cause, never a script failure.
//! #451: supplied `ChainParams` alone decide Genesis, including the P2SH check.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::future::Future;
use std::io::Cursor;

use bsv_rs::block::{ActivationHeightsError, ChainParams};
use bsv_rs::primitives::{Reader, Writer};
use bsv_rs::script::{LockingScript, NotJudgedCause, UnlockingScript};
use bsv_rs::transaction::beef_stream::{ChainTip, Hash32, Headers, SpendRefusal};
use bsv_rs::transaction::{
    verify_stream_two_pass_with_chain_params, AsyncByteSource, AsyncStreamVerifier, Beef,
    MerklePath, MockChainTracker, StreamVerifier, Transaction, TransactionInput, TransactionOutput,
    Verdict, BEEF_V1,
};
use bsv_rs::Error;

const GENESIS: u32 = 620_538;
const CHRONICLE: u32 = 943_816;

#[derive(Clone, Copy, Debug)]
enum Case {
    Spend,
    Tip,
    ZeroGenesis,
    ZeroChronicle,
}

impl Case {
    fn sentence(self) -> &'static str {
        match self {
            Self::Spend => "input 0 not judged: spend height 620537 is before Genesis height 620538.",
            Self::Tip => "input 0 not judged: tip height 4294967295 cannot produce a spend height within u32 (maximum 4294967295).",
            Self::ZeroGenesis => "input 0 not judged: Genesis activation height 0 is outside the supported range 1..=4294967295.",
            Self::ZeroChronicle => "input 0 not judged: Chronicle activation height 0 is outside the supported range 1..=4294967295.",
        }
    }

    fn tip_height(self) -> u32 {
        match self {
            Self::Spend => GENESIS - 2,
            Self::Tip => u32::MAX,
            _ => CHRONICLE,
        }
    }
}

fn assert_cause(case: Case, found: NotJudgedCause) {
    match (case, found) {
        (
            Case::Spend,
            NotJudgedCause::PreGenesisSpend {
                height,
                genesis_height,
            },
        ) => {
            assert_eq!((height, genesis_height), (GENESIS - 1, GENESIS));
        }
        (Case::Tip, NotJudgedCause::TipHeightOverflow { tip }) => assert_eq!(tip, u32::MAX),
        (Case::ZeroGenesis, NotJudgedCause::ZeroActivationHeight(which)) => {
            assert_eq!(which, ActivationHeightsError::ZeroGenesis);
        }
        (Case::ZeroChronicle, NotJudgedCause::ZeroActivationHeight(which)) => {
            assert_eq!(which, ActivationHeightsError::ZeroChronicle);
        }
        other => panic!("wrong typed cause: {other:?}"),
    }
}

fn assert_stream(case: Case, verdict: Verdict, tx: &Transaction) {
    assert!(!verdict.is_valid());
    match verdict {
        Verdict::NotJudged {
            txid,
            input,
            offset,
            cause,
        } => {
            assert_eq!(txid, tx.hash());
            assert_eq!(input, 0);
            assert!(offset > 0);
            assert_cause(case, cause);
            let sentence = format!("input {input} not judged: {cause}");
            assert_eq!(sentence, case.sentence());
            assert!(!sentence.contains("Script validation failed"));
        }
        other => panic!("expected NotJudged for {case:?}, got {other:?}"),
    }
}

fn assert_whole(case: Case, error: &Error, tx: &Transaction) {
    assert_eq!(*error, error.clone());
    match error {
        Error::TransactionNotJudged {
            txid,
            input_index,
            cause,
        } => {
            assert_eq!(**txid, tx.txid());
            assert_eq!(*input_index, 0);
            assert_cause(case, *cause);
        }
        other => panic!("expected TransactionNotJudged for {case:?}, got {other:?}"),
    }
    assert_eq!(
        error.to_string(),
        format!("transaction {} {}", tx.id(), case.sentence())
    );
    assert!(!error.to_string().contains("Script validation failed"));
}

fn source(height: u32) -> Transaction {
    let mut tx = Transaction::new();
    // The outpoint carries the height so two sources at different heights name
    // distinct coins (each source is one proven spender of its own coin).
    let mut input = TransactionInput::new("aa".repeat(32).parse().unwrap(), height);
    input.set_unlocking_script(UnlockingScript::new());
    tx.add_input(input).unwrap();
    tx.add_output(TransactionOutput::new(
        1_000,
        LockingScript::from_hex("51").unwrap(),
    ))
    .unwrap();
    tx.set_lock_time(height);
    tx.merkle_path = Some(MerklePath::from_coinbase_txid(tx.txid(), height));
    tx
}

fn spending(case: Case) -> Transaction {
    let height = if matches!(case, Case::Spend) {
        GENESIS - 3
    } else {
        GENESIS
    };
    spending_coins_at(&[height])
}

fn spending_coins_at(heights: &[u32]) -> Transaction {
    let mut tx = Transaction::new();
    for &height in heights {
        let mut input = TransactionInput::with_source_transaction(source(height), 0);
        input.set_unlocking_script(UnlockingScript::new());
        tx.add_input(input).unwrap();
    }
    tx.add_output(TransactionOutput::new(
        900,
        LockingScript::from_hex("51").unwrap(),
    ))
    .unwrap();
    tx
}

/// A tip naming its own Genesis height; where it disagrees with the chain
/// parameters a test supplies, the parameters decide (#451).
fn tip(height: u32, tip_genesis: u32) -> ChainTip {
    ChainTip::new(height, 0)
        .with_genesis_height(tip_genesis)
        .with_csv_height(0)
}

fn chain(case: Case) -> ChainParams {
    let mut chain = ChainParams::mainnet();
    match case {
        Case::ZeroGenesis => chain.genesis_height = 0,
        Case::ZeroChronicle => chain.chronicle_height = 0,
        _ => {}
    }
    chain
}

fn tracker(tx: &Transaction, tip: Option<ChainTip>) -> MockChainTracker {
    let mut tracker = MockChainTracker::new(CHRONICLE).with_mining_tip(tip);
    for input in tx.inputs() {
        let source = input.source_transaction.as_ref().unwrap();
        let proof = source.merkle_path.as_ref().unwrap();
        tracker.add_root(
            proof.block_height,
            proof.compute_root(Some(source.txid())).unwrap().to_string(),
        );
    }
    tracker
}

fn bytes(tx: &Transaction, deferred: bool) -> Vec<u8> {
    let bytes = tx.to_beef(false).unwrap();
    if !deferred {
        return bytes;
    }
    let beef = Beef::from_binary(&bytes).unwrap();
    let mut writer = Writer::new();
    writer.write_u32_le(BEEF_V1);
    writer.write_var_int(beef.bumps().len() as u64);
    for bump in beef.bumps() {
        writer.write_bytes(
            &bump
                .to_binary()
                .expect("the path holds only states a BUMP writes (#817)"),
        );
    }
    writer.write_var_int(beef.txs().len() as u64);
    for entry in beef.txs().iter().rev() {
        entry
            .to_writer(&mut writer, BEEF_V1)
            .expect("the BEEF is writable");
    }
    writer.into_bytes()
}

struct Chunk(Option<Vec<u8>>);
impl AsyncByteSource for Chunk {
    fn next_chunk(&mut self) -> impl Future<Output = std::io::Result<Option<Vec<u8>>>> {
        std::future::ready(Ok(self.0.take()))
    }
}

async fn stream_case(case: Case) {
    let tx = spending(case);
    for tip in [Some(tip(case.tip_height(), GENESIS)), None] {
        if matches!(case, Case::Tip | Case::Spend) && tip.is_none() {
            continue;
        }
        let tracker = tracker(&tx, tip);
        for deferred in [false, true] {
            let bytes = bytes(&tx, deferred);
            let reader = StreamVerifier::new(bytes.as_slice(), &tracker, Some(tx.hash()))
                .with_chain_params(chain(case));
            assert_stream(case, reader.run().unwrap(), &tx);
            assert_stream(
                case,
                verify_stream_two_pass_with_chain_params(
                    Cursor::new(&bytes),
                    &tracker,
                    Some(tx.hash()),
                    &chain(case),
                )
                .unwrap(),
                &tx,
            );
            let mut reader =
                AsyncStreamVerifier::new(Some(tx.hash())).with_chain_params(chain(case));
            assert_stream(
                case,
                reader.run(&mut Chunk(Some(bytes)), &tracker).await.unwrap(),
                &tx,
            );
        }
    }
}

async fn whole_case(case: Case) {
    let tx = spending(case);
    for tip in [Some(tip(case.tip_height(), GENESIS)), None] {
        if matches!(case, Case::Tip | Case::Spend) && tip.is_none() {
            continue;
        }
        let tracker = tracker(&tx, tip);
        assert_whole(
            case,
            &tx.verify_with_chain_params(&tracker, None, None, &chain(case))
                .await
                .unwrap_err(),
            &tx,
        );
    }
}

/// A coin from before Genesis is judged beside one of the Genesis height, by
/// both readers of the stream and by the push reader (#1850).
#[tokio::test]
async fn a_pre_genesis_coin_is_judged_by_the_stream_1850() {
    let tx = spending_coins_at(&[GENESIS, GENESIS - 1]);
    for tip in [Some(tip(CHRONICLE, GENESIS)), None] {
        let tracker = tracker(&tx, tip);
        for deferred in [false, true] {
            let bytes = bytes(&tx, deferred);
            let chain = ChainParams::mainnet();
            let reader = StreamVerifier::new(bytes.as_slice(), &tracker, Some(tx.hash()))
                .with_chain_params(chain.clone());
            assert!(reader.run().unwrap().is_valid());
            let two_pass = verify_stream_two_pass_with_chain_params(
                Cursor::new(&bytes),
                &tracker,
                Some(tx.hash()),
                &chain,
            );
            assert!(two_pass.unwrap().is_valid());
            let mut reader = AsyncStreamVerifier::new(Some(tx.hash())).with_chain_params(chain);
            let pushed = reader.run(&mut Chunk(Some(bytes)), &tracker).await;
            assert!(pushed.unwrap().is_valid());
        }
    }
}

#[tokio::test]
async fn a_pre_genesis_spend_is_not_judged_452() {
    stream_case(Case::Spend).await;
    whole_case(Case::Spend).await;
}

#[tokio::test]
async fn an_overflowing_tip_is_not_judged_by_the_stream_452() {
    stream_case(Case::Tip).await;
}

#[tokio::test]
async fn a_zero_activation_is_not_judged_by_the_stream_452() {
    stream_case(Case::ZeroGenesis).await;
    stream_case(Case::ZeroChronicle).await;
}

#[tokio::test]
async fn a_pre_genesis_coin_is_judged_by_the_whole_path_1850() {
    let tx = spending_coins_at(&[GENESIS, GENESIS - 1]);
    for tip in [Some(tip(CHRONICLE, GENESIS)), None] {
        let answer = tx
            .verify_with_chain_params(&tracker(&tx, tip), None, None, &ChainParams::mainnet())
            .await;
        assert_eq!(answer, Ok(true));
    }
}

#[tokio::test]
async fn an_overflowing_tip_is_not_judged_by_the_whole_path_452() {
    whole_case(Case::Tip).await;
}

#[tokio::test]
async fn a_zero_activation_is_not_judged_by_the_whole_path_452() {
    whole_case(Case::ZeroGenesis).await;
    whole_case(Case::ZeroChronicle).await;
}

#[tokio::test]
async fn chain_params_alone_decide_when_the_tip_disagrees_451() {
    let tx = spending(Case::Tip);
    let tracker = tracker(&tx, Some(tip(CHRONICLE, u32::MAX)));
    assert!(tx
        .verify_with_chain_params(&tracker, None, None, &ChainParams::mainnet())
        .await
        .unwrap());
    assert!(
        StreamVerifier::new(tx.to_beef(false).unwrap().as_slice(), &tracker, None)
            .with_chain_params(ChainParams::mainnet())
            .run()
            .unwrap()
            .is_valid()
    );

    // P2SH output rejection previously read the obsolete field, even though
    // the input's word already read ChainParams. Exercise that distinct site.
    let mut p2sh = tx.clone();
    p2sh.outputs_mut()[0].locking_script =
        LockingScript::from_hex("a914000000000000000000000000000000000000000087").unwrap();
    for (height, obsolete, refused) in [(GENESIS - 1, u32::MAX, true), (GENESIS - 2, 1, false)] {
        let tracker = tracker_for_p2sh(&p2sh, height, obsolete);
        let verdict = StreamVerifier::new(p2sh.to_beef(false).unwrap().as_slice(), &tracker, None)
            .with_chain_params(ChainParams::mainnet())
            .run()
            .unwrap();
        assert_eq!(
            matches!(
                &verdict,
                Verdict::SpendRefused {
                    why: SpendRefusal::P2shOutput { .. },
                    ..
                }
            ),
            refused,
            "{verdict:?}"
        );
    }
}

fn tracker_for_p2sh(tx: &Transaction, height: u32, obsolete: u32) -> MockChainTracker {
    tracker(tx, Some(tip(height, obsolete)))
}

/// The error names the transaction and the input that hold the cause: here the
/// second input of an unproven ancestor, whose own coin is in no block and
/// could be of either era.
#[tokio::test]
async fn a_not_judged_error_names_the_unproven_ancestor_452() {
    let unproven = |parent: Transaction, lock: &str| {
        let mut tx = Transaction::new();
        let mut input = TransactionInput::with_source_transaction(parent, 0);
        input.set_unlocking_script(UnlockingScript::new());
        tx.add_input(input).unwrap();
        let lock = LockingScript::from_hex(lock).unwrap();
        tx.add_output(TransactionOutput::new(900, lock)).unwrap();
        tx
    };
    // `OP_NOP4` is OP_SUBSTR for a coin made from Chronicle on.
    let coin = unproven(source(GENESIS), "b301bb87");
    let mut ancestor = spending(Case::Tip);
    let mut input = TransactionInput::with_source_transaction(coin.clone(), 0);
    input.set_unlocking_script(UnlockingScript::from_hex("03aabbcc5151").unwrap());
    ancestor.add_input(input).unwrap();
    let root = unproven(ancestor.clone(), "51");
    let tracker = tracker(&coin, Some(tip(CHRONICLE, GENESIS)));
    let error = root
        .verify_with_chain_params(&tracker, None, None, &ChainParams::mainnet())
        .await
        .unwrap_err();
    assert!(
        matches!(
            &error,
            Error::TransactionNotJudged { txid, input_index: 1, cause: NotJudgedCause::CoinEraUnsettled { .. } }
                if **txid == ancestor.txid()
        ),
        "{error:?}"
    );
    assert_ne!(root.id(), ancestor.id());
}

#[tokio::test]
async fn an_out_of_scope_word_precedes_a_missing_unlocking_script_452() {
    let mut tx = spending(Case::Spend);
    tx.inputs_mut()[0].unlocking_script = None;
    let tracker = tracker(&tx, Some(tip(Case::Spend.tip_height(), GENESIS)));
    let error = tx
        .verify_with_chain_params(&tracker, None, None, &ChainParams::mainnet())
        .await
        .unwrap_err();
    assert_whole(Case::Spend, &error, &tx);
}

struct WideHeightHeaders {
    height: u64,
    root: Hash32,
}

impl Headers for WideHeightHeaders {
    fn carries(&self, height: u64, root: &Hash32) -> bool {
        height == self.height && root == &self.root
    }
}

#[test]
fn a_source_height_above_u32_is_reachable_through_streaming_headers_452() {
    let tx = spending(Case::Tip);
    let beef = Beef::from_binary(&tx.to_beef(false).unwrap()).unwrap();
    assert_eq!(beef.bumps().len(), 1);
    let bump = beef.bumps()[0]
        .to_binary()
        .expect("the path holds only states a BUMP writes (#817)");
    let mut reader = Reader::new(&bump);
    reader.read_var_int().unwrap();
    let height = u64::from(u32::MAX) + 1;
    let mut writer = Writer::new();
    writer.write_u32_le(BEEF_V1);
    writer.write_var_int(1);
    writer.write_var_int(height);
    writer.write_bytes(reader.read_remaining());
    writer.write_var_int(beef.txs().len() as u64);
    for entry in beef.txs() {
        entry
            .to_writer(&mut writer, BEEF_V1)
            .expect("the BEEF is writable");
    }
    let headers = WideHeightHeaders {
        height,
        root: tx.inputs()[0].source_transaction.as_ref().unwrap().hash(),
    };
    let bytes = writer.into_bytes();
    for verdict in [
        StreamVerifier::new(bytes.as_slice(), &headers, None)
            .with_chain_params(ChainParams::mainnet())
            .run()
            .unwrap(),
        verify_stream_two_pass_with_chain_params(
            Cursor::new(&bytes),
            &headers,
            None,
            &ChainParams::mainnet(),
        )
        .unwrap(),
    ] {
        match verdict {
            Verdict::NotJudged {
                txid,
                input: 0,
                cause: NotJudgedCause::SourceHeightOverflow { height: actual },
                ..
            } => {
                assert_eq!(txid, tx.hash());
                assert_eq!(actual, height);
            }
            other => panic!("expected SourceHeightOverflow, got {other:?}"),
        }
    }
}
