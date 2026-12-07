//! #817: `Transaction::verify`'s walk.
//!
//! The order: the graph is walked as a queue read from its front, as the
//! reference's `Transaction.verify` walks it (`txQueue[queueIndex++]`,
//! `Transaction.ts:1747-1749` at `ts-stack@edf6e03`; each source pushed at
//! its input, `:1385-1387`), so of two refusals in one graph the one named
//! is the one the reference's queue reaches. Until #817 the walk was a
//! stack, and the later input's branch was judged ahead. The expected
//! words are this crate's own for each refusal, the order the reference's
//! lines read at the pin (no recording: both sides refuse every graph
//! here).
//!
//! The tip: one verification asks its tracker's `current_height` at most
//! once, whatever the count of offset-0 proofs in the graph (one request a
//! proof at an HTTP tracker since #734, until #817). `MerklePath::verify`
//! on its own asks at each call, as before.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used)]

use std::sync::atomic::{AtomicUsize, Ordering};

use async_trait::async_trait;
use bsv_rs::block::ChainParams;
use bsv_rs::script::{LockingScript, UnlockingScript};
use bsv_rs::transaction::{
    ChainTracker, ChainTrackerError, MerklePath, MockChainTracker, Transaction, TransactionInput,
    TransactionOutput,
};

/// A transaction of one input spending `seed`x32:0 with an empty unlocking
/// script and one output of `satoshis` locked by `lock`, proven alone in a
/// block at `height` (a lone leaf, offset 0).
fn proven(seed: &str, satoshis: u64, lock: &str, height: u32) -> Transaction {
    let mut input = TransactionInput::new(seed.repeat(32).parse().unwrap(), 0);
    input.set_unlocking_script(UnlockingScript::from_hex("").unwrap());
    let mut tx = Transaction::new();
    tx.add_input(input).unwrap();
    tx.add_output(TransactionOutput::new(
        satoshis,
        LockingScript::from_hex(lock).unwrap(),
    ))
    .unwrap();
    tx.merkle_path = Some(MerklePath::from_coinbase_txid(tx.txid(), height));
    tx
}

/// An unproven transaction spending output 0 of each of `sources` with an
/// empty unlocking script, one output of 1 satoshi locked by `OP_1`.
fn spending(sources: Vec<Transaction>) -> Transaction {
    let mut tx = Transaction::new();
    for source in sources {
        let mut input = TransactionInput::with_source_transaction(source, 0);
        input.set_unlocking_script(UnlockingScript::from_hex("").unwrap());
        tx.add_input(input).unwrap();
    }
    tx.add_output(TransactionOutput::new(
        1,
        LockingScript::from_hex("51").unwrap(),
    ))
    .unwrap();
    tx
}

/// A proof 10 blocks under the tip of 800,010: refused by the depth rule.
fn shallow() -> Transaction {
    proven("aa", 1, "51", 800_000)
}

/// An unproven transaction whose one input's script fails: it spends a
/// deep proven coin locked by `OP_0`.
fn failing() -> Transaction {
    spending(vec![proven("cc", 1, "00", 700_000)])
}

async fn refusal(subject: &Transaction) -> String {
    subject
        .verify(&MockChainTracker::always_valid(800_010), None, None)
        .await
        .unwrap_err()
        .to_string()
}

#[tokio::test]
async fn a_shallow_proof_on_the_earlier_input_is_named_ahead_of_the_script_of_a_later_branch_817() {
    let shallow = shallow();
    let words = refusal(&spending(vec![shallow.clone(), failing()])).await;
    assert!(
        words.contains(&format!(
            "Invalid merkle path for transaction {}",
            shallow.id()
        )),
        "the earlier input's source is judged ahead: {words}"
    );
}

#[tokio::test]
async fn a_failing_script_under_the_earlier_input_is_named_ahead_of_a_later_shallow_proof_817() {
    let words = refusal(&spending(vec![failing(), shallow()])).await;
    assert!(
        words.contains("Script validation failed for input 0"),
        "the earlier input's source is judged ahead: {words}"
    );
}

/// A level is judged whole ahead of the next: the subject's two sources,
/// then theirs. A stack descends the later source's branch to its end
/// ahead of the earlier source.
#[tokio::test]
async fn the_walk_judges_a_level_ahead_of_the_next_817() {
    // Input 0: an unproven transaction whose script fails (one level
    // down). Input 1: an unproven transaction over a shallow proof (two
    // levels down). A queue judges input 0's source ahead and names the
    // script; a stack took input 1's source ahead and went on down to the
    // shallow proof.
    let over_shallow = spending(vec![shallow()]);
    let words = refusal(&spending(vec![failing(), over_shallow])).await;
    assert!(
        words.contains("Script validation failed for input 0"),
        "{words}"
    );
}

/// The queue against a depth-first walk in input order: the later input's
/// source is judged ahead of the earlier source's own source. A pin, green
/// on the base too (a stack popped the later input's branch first and named
/// the same refusal); a walk that went down input 0 to its end names the
/// shallow proof.
#[tokio::test]
async fn the_later_inputs_source_is_judged_ahead_of_the_earlier_sources_own_source_817() {
    // Input 0: an unproven transaction over a shallow proof (two levels
    // down). Input 1: a failing script one level down.
    let words = refusal(&spending(vec![spending(vec![shallow()]), failing()])).await;
    assert!(
        words.contains("Script validation failed for input 0"),
        "{words}"
    );
}

/// A tracker that answers every root and counts each question.
struct Counting {
    height: Result<u32, ChainTrackerError>,
    heights: AtomicUsize,
    roots: AtomicUsize,
}

impl Counting {
    fn at(height: Result<u32, ChainTrackerError>) -> Self {
        Self {
            height,
            heights: AtomicUsize::new(0),
            roots: AtomicUsize::new(0),
        }
    }
}

#[async_trait]
impl ChainTracker for Counting {
    async fn is_valid_root_for_height(
        &self,
        _root: &str,
        _height: u32,
    ) -> Result<bool, ChainTrackerError> {
        self.roots.fetch_add(1, Ordering::SeqCst);
        Ok(true)
    }

    async fn current_height(&self) -> Result<u32, ChainTrackerError> {
        self.heights.fetch_add(1, Ordering::SeqCst);
        self.height.clone()
    }
}

/// Three offset-0 proofs, each deep under a tip of 800,000.
fn three_proofs() -> Transaction {
    spending(vec![
        proven("a1", 1, "51", 700_000),
        proven("a2", 1, "51", 700_001),
        proven("a3", 1, "51", 700_002),
    ])
}

#[tokio::test]
async fn one_verification_reads_the_tip_once_for_every_offset_0_proof_817() {
    let tracker = Counting::at(Ok(800_000));
    assert_eq!(three_proofs().verify(&tracker, None, None).await, Ok(true));
    assert_eq!(
        (
            tracker.heights.load(Ordering::SeqCst),
            tracker.roots.load(Ordering::SeqCst)
        ),
        (1, 3),
        "the tip asked once, each root asked"
    );
    // A second verification asks again: nothing is kept past one walk.
    assert_eq!(three_proofs().verify(&tracker, None, None).await, Ok(true));
    assert_eq!(tracker.heights.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn the_chain_parameter_form_reads_the_tip_once_for_every_offset_0_proof_817() {
    // The same walk under a chain-derived word: the tracker names no mining
    // tip, so the one question of the tip is the proofs' reading.
    let tracker = Counting::at(Ok(800_000));
    assert_eq!(
        three_proofs()
            .verify_with_chain_params(&tracker, None, None, &ChainParams::mainnet())
            .await,
        Ok(true)
    );
    assert_eq!(
        (
            tracker.heights.load(Ordering::SeqCst),
            tracker.roots.load(Ordering::SeqCst)
        ),
        (1, 3),
        "the tip asked once, each root asked"
    );
}

#[tokio::test]
async fn the_one_tip_read_judges_every_proof_of_the_walk_817() {
    // The middle proof is 99 blocks under the tip the walk read: refused,
    // by the height the walk asked for at the proof ahead of it (a deep
    // proof on each side, so in either order of the walk a proof is judged
    // ahead of it).
    let tracker = Counting::at(Ok(800_000));
    let under = proven("b2", 1, "51", 799_901);
    let subject = spending(vec![
        proven("b1", 1, "51", 700_000),
        under.clone(),
        proven("b3", 1, "51", 700_001),
    ]);
    let words = subject
        .verify(&tracker, None, None)
        .await
        .unwrap_err()
        .to_string();
    assert!(
        words.contains(&format!(
            "Invalid merkle path for transaction {}",
            under.id()
        )),
        "{words}"
    );
    assert_eq!(tracker.heights.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_tip_the_tracker_cannot_answer_fails_the_verification_and_is_not_kept_817() {
    let tracker = Counting::at(Err(ChainTrackerError::NetworkError("down".to_string())));
    assert!(three_proofs().verify(&tracker, None, None).await.is_err());
    assert_eq!(
        (
            tracker.heights.load(Ordering::SeqCst),
            tracker.roots.load(Ordering::SeqCst)
        ),
        (1, 0),
        "asked once, the walk ended there, no root asked"
    );
    assert!(three_proofs().verify(&tracker, None, None).await.is_err());
    assert_eq!(tracker.heights.load(Ordering::SeqCst), 2, "asked again");
}

#[tokio::test]
async fn a_proof_verified_alone_asks_the_tip_at_each_call_817() {
    let tracker = Counting::at(Ok(800_000));
    let tx = proven("d1", 1, "51", 700_000);
    let path = tx.merkle_path.as_ref().unwrap();
    for _ in 0..3 {
        assert_eq!(path.verify(tx.txid(), &tracker).await, Ok(true));
    }
    assert_eq!(tracker.heights.load(Ordering::SeqCst), 3);
}
