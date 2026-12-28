//! The height each verifier proves a coin at, and the setting by which a coin
//! proven below Genesis is not judged (#1910).
//!
//! The first two tests hold where the stream verifier and the in-memory path
//! differ on one bundle; neither path is changed here.
//!
//! Every fixture is built by this crate's own writers; no network, no ports.
#![cfg(all(feature = "transaction", feature = "block"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "support/beef_frame.rs"]
mod beef_frame;

use std::io::Cursor;

use beef_frame::frame;
use bsv_rs::block::ChainParams;
use bsv_rs::script::{input_script_flags, LockingScript, NotJudgedCause, UnlockingScript, Word};
use bsv_rs::transaction::beef_stream::ChainTip;
use bsv_rs::transaction::{
    verify_stream_two_pass_with_chain_params, AsyncByteSource, AsyncStreamVerifier, BeefTx,
    CoinFacts, CoinOrigin, JudgeRefusal, MerklePath, MockChainTracker, SpendContext,
    SpendingTransaction, StreamVerifier, Transaction, TransactionInput, TransactionOutput, Verdict,
    WorkBudget, BEEF_V2,
};
use bsv_rs::Error;

const GENESIS: u32 = 620_538;
const CHRONICLE: u32 = 943_816;
const BELOW: u32 = 600_000;
const ABOVE: u32 = 700_000;
const TIP: u32 = 950_000;

/// A push of 521 bytes, dropped, then `OP_1`: a push is at most 520 bytes for
/// a coin made before Genesis, so the word of such a coin refuses this lock
/// and every later coin's takes it.
fn old_coin_refuses() -> Vec<u8> {
    let mut lock = vec![0x4d, 0x09, 0x02];
    lock.extend([7; 521]);
    lock.extend([0x75, 0x51]);
    lock
}

/// `OP_1 OP_2MUL`: taken for a coin made after Chronicle, refused for an
/// earlier one.
const CHRONICLE_COIN_ONLY: [u8; 2] = [0x51, 0x8d];

fn output(satoshis: u64, lock: &[u8]) -> TransactionOutput {
    TransactionOutput::new(satoshis, LockingScript::from_binary(lock).unwrap())
}

/// A transaction paying `lock`, its input naming an output of no bundle: used
/// where a BUMP proves it.
fn coin(lock: &[u8]) -> Transaction {
    let mut tx = Transaction::new();
    let mut input = TransactionInput::new("ab".repeat(32).parse().unwrap(), 0);
    input.set_unlocking_script(UnlockingScript::new());
    tx.add_input(input).unwrap();
    tx.add_output(output(1_000, lock)).unwrap();
    tx
}

/// A transaction spending `parent`'s output 0 with no unlocking script, and
/// paying `lock`.
fn spending(parent: &Transaction, lock: &[u8]) -> Transaction {
    let mut tx = Transaction::new();
    let mut input = TransactionInput::new(parent.txid(), 0);
    input.set_unlocking_script(UnlockingScript::new());
    tx.add_input(input).unwrap();
    tx.add_output(output(900, lock)).unwrap();
    tx
}

fn bump(tx: &Transaction, height: u32) -> MerklePath {
    MerklePath::from_coinbase_txid(tx.txid(), height)
}

fn proven(tx: &Transaction, index: usize) -> BeefTx {
    BeefTx::from_tx(tx.clone(), Some(index))
}

fn unindexed(tx: &Transaction) -> BeefTx {
    BeefTx::from_tx(tx.clone(), None)
}

/// A BEEF and what the chain says of it: each BUMP's root at its height.
struct Bundle {
    bytes: Vec<u8>,
    subject: Transaction,
    roots: Vec<(u32, String)>,
}

fn bundle(bumps: &[MerklePath], entries: &[BeefTx], subject: &Transaction) -> Bundle {
    let root = |path: &MerklePath| {
        let root = path.compute_root(None).unwrap().to_string();
        (path.block_height, root)
    };
    Bundle {
        bytes: frame(BEEF_V2, bumps, entries),
        subject: subject.clone(),
        roots: bumps.iter().map(root).collect(),
    }
}

struct Chunk(Option<Vec<u8>>);
impl AsyncByteSource for Chunk {
    fn next_chunk(
        &mut self,
    ) -> impl std::future::Future<Output = std::io::Result<Option<Vec<u8>>>> {
        std::future::ready(Ok(self.0.take()))
    }
}

impl Bundle {
    fn tracker(&self, tip: Option<u32>) -> MockChainTracker {
        let tip = tip.map(|height| ChainTip::new(height, 0));
        let mut tracker = MockChainTracker::new(TIP).with_mining_tip(tip);
        for (height, root) in &self.roots {
            tracker.add_root(*height, root.clone());
        }
        tracker
    }

    /// The stream verifier, its asynchronous twin and the two-pass entry: one
    /// answer. `named` gives them the subject's txid.
    async fn stream(&self, chain: &ChainParams, tip: Option<u32>, named: bool) -> Verdict {
        let tracker = self.tracker(tip);
        let subject = named.then(|| self.subject.hash());
        let one = StreamVerifier::new(self.bytes.as_slice(), &tracker, subject)
            .with_chain_params(chain.clone())
            .run()
            .unwrap();
        let source = Cursor::new(&self.bytes);
        let two =
            verify_stream_two_pass_with_chain_params(source, &tracker, subject, chain).unwrap();
        let mut pushed = AsyncStreamVerifier::new(subject).with_chain_params(chain.clone());
        let mut source = Chunk(Some(self.bytes.clone()));
        let pushed = pushed.run(&mut source, &tracker).await.unwrap();
        assert_eq!(one, two, "the two-pass entry");
        assert_eq!(one, pushed, "the asynchronous twin");
        one
    }

    /// The bundle linked in memory, at the three entries that take chain
    /// parameters: one answer.
    async fn memory(&self, chain: &ChainParams, tip: Option<u32>) -> Result<bool, Error> {
        let tracker = self.tracker(tip);
        let tx = Transaction::from_beef(&self.bytes, Some(self.subject.txid())).unwrap();
        let plain = tx
            .verify_with_chain_params(&tracker, None, None, chain)
            .await;
        let budget = tx
            .verify_with_chain_params_and_work_budget(&tracker, None, None, None, chain)
            .await;
        let work = WorkBudget::default();
        let budgets = tx
            .verify_with_chain_params_and_work_budgets(&tracker, None, None, work, chain)
            .await;
        assert_eq!(plain, budget, "the budgeted entry");
        assert_eq!(plain, budgets, "the entry of the three budgets");
        plain
    }
}

/// A script refusal, a verdict: the word the coin was given refused it.
fn refused_by_script(answer: &Result<bool, Error>) -> bool {
    matches!(answer, Err(Error::TransactionError(text)) if text.starts_with("Script validation failed"))
}

/// Two BUMPs at different heights carry one parent's txid. The stream proves
/// the coin by the EARLIEST of them, the in-memory linker by the LAST, and
/// neither by the index the entry names, so the two paths differ on the coin's
/// height, and here on the verdict.
#[tokio::test]
async fn two_bumps_of_one_parent_the_stream_takes_the_earliest_and_memory_the_last_1910() {
    let chain = ChainParams::mainnet();
    let parent = coin(&old_coin_refuses());
    let child = spending(&parent, &[0x51]);
    for index in [0, 1] {
        for (heights, stream_takes, memory_takes) in
            [([BELOW, ABOVE], false, true), ([ABOVE, BELOW], true, false)]
        {
            let bumps = heights.map(|height| bump(&parent, height));
            let bundle = bundle(&bumps, &[proven(&parent, index), unindexed(&child)], &child);
            for named in [false, true] {
                let stream = bundle.stream(&chain, Some(TIP), named).await;
                if stream_takes {
                    assert!(stream.is_valid(), "{heights:?}: {stream:?}");
                } else {
                    let refused = matches!(stream, Verdict::SpendRefused { .. });
                    assert!(refused, "{heights:?}: {stream:?}");
                }
            }
            let memory = bundle.memory(&chain, Some(TIP)).await;
            if memory_takes {
                assert_eq!(memory, Ok(true), "{heights:?}");
            } else {
                assert!(refused_by_script(&memory), "{heights:?}: {memory:?}");
            }
        }
    }
}

/// An unproven coin whose proven ancestor is above Chronicle. A stream read
/// with no subject keeps no ancestor links, so the coin's floor is Genesis and
/// its era unsettled; the in-memory path, and a stream told its subject, find
/// the ancestor and judge the coin.
#[tokio::test]
async fn an_unproven_coin_has_the_genesis_floor_in_a_stream_with_no_subject_1910() {
    let chain = ChainParams::mainnet();
    let ancestor = coin(&[0x51, 0x51, 0x75]);
    let parent = spending(&ancestor, &CHRONICLE_COIN_ONLY);
    let child = spending(&parent, &[0x51]);
    let bundle = bundle(
        &[bump(&ancestor, CHRONICLE + 5)],
        &[proven(&ancestor, 0), unindexed(&parent), unindexed(&child)],
        &child,
    );
    let stream = bundle.stream(&chain, Some(TIP), false).await;
    let unsettled = NotJudgedCause::CoinEraUnsettled {
        floor: GENESIS,
        spend_height: TIP + 1,
    };
    match stream {
        Verdict::NotJudged { txid, cause, .. } => {
            assert_eq!((txid, cause), (child.hash(), unsettled));
        }
        other => panic!("expected an unsettled era, got {other:?}"),
    }
    assert!(bundle.stream(&chain, Some(TIP), true).await.is_valid());
    assert_eq!(bundle.memory(&chain, Some(TIP)).await, Ok(true));
}

// --- The setting, off by default: a coin proven below Genesis is not judged. ---

/// Mainnet's parameters with the setting on.
fn not_judging() -> ChainParams {
    ChainParams::mainnet().with_pre_genesis_coins_not_judged(true)
}

fn pre_genesis(height: u32) -> NotJudgedCause {
    NotJudgedCause::PreGenesisCoin {
        height,
        genesis_height: GENESIS,
    }
}

/// The tips each shape is read at: one past Chronicle, and none.
const TIPS: [Option<u32>; 2] = [Some(TIP), None];

impl Bundle {
    /// The stream doors leave input 0 of `spender` not judged, its coin at
    /// `height`.
    async fn stream_leaves(&self, spender: &Transaction, height: u32) {
        for (tip, named) in TIPS.into_iter().flat_map(|t| [(t, false), (t, true)]) {
            match self.stream(&not_judging(), tip, named).await {
                Verdict::NotJudged {
                    txid, input, cause, ..
                } => assert_eq!(
                    (txid, input, cause),
                    (spender.hash(), 0, pre_genesis(height))
                ),
                other => panic!("the stream at {tip:?}, named {named}: {other:?}"),
            }
        }
    }

    /// The in-memory entries leave input 0 of `spender` not judged, its coin
    /// at `height`.
    async fn memory_leaves(&self, spender: &Transaction, height: u32) {
        for tip in TIPS {
            let expected = Error::TransactionNotJudged {
                txid: Box::new(spender.txid()),
                input_index: 0,
                cause: pre_genesis(height),
            };
            let answer = self.memory(&not_judging(), tip).await;
            assert_eq!(answer, Err(expected), "in memory at {tip:?}");
        }
    }

    async fn stream_takes(&self, chain: &ChainParams) {
        for (tip, named) in TIPS.into_iter().flat_map(|t| [(t, false), (t, true)]) {
            let answer = self.stream(chain, tip, named).await;
            assert!(answer.is_valid(), "the stream at {tip:?}: {answer:?}");
        }
    }

    async fn memory_takes(&self, chain: &ChainParams) {
        for tip in TIPS {
            let answer = self.memory(chain, tip).await;
            assert_eq!(answer, Ok(true), "in memory at {tip:?}");
        }
    }

    /// Every door takes the bundle with the setting off, and leaves it not
    /// judged with the setting on.
    async fn both_leave(&self, spender: &Transaction, height: u32) {
        self.stream_takes(&ChainParams::mainnet()).await;
        self.memory_takes(&ChainParams::mainnet()).await;
        self.stream_leaves(spender, height).await;
        self.memory_leaves(spender, height).await;
    }

    /// Every door takes the bundle, the setting off or on.
    async fn both_take(&self) {
        for chain in [ChainParams::mainnet(), not_judging()] {
            self.stream_takes(&chain).await;
            self.memory_takes(&chain).await;
        }
    }
}

/// A lock every coin's word takes, so that only the setting moves an answer.
const ANY_COIN: [u8; 1] = [0x51];

#[tokio::test]
async fn a_parent_proven_by_its_own_bump_index_below_genesis_is_not_judged_1910() {
    let parent = coin(&ANY_COIN);
    let child = spending(&parent, &ANY_COIN);
    let entries = [proven(&parent, 0), unindexed(&child)];
    let bundle = bundle(&[bump(&parent, BELOW)], &entries, &child);
    bundle.both_leave(&child, BELOW).await;
}

/// A parent with no BUMP index whose txid a BUMP below Genesis carries, and
/// the child spending it, over the parent's own ancestor at `ancestor_height`:
/// a stream asks each input of an entry with no index to name an element.
/// Answers the bundle, the parent and the child.
fn leaf_bundle(ancestor_height: u32, child_first: bool) -> (Bundle, Transaction, Transaction) {
    let ancestor = coin(&ANY_COIN);
    let parent = spending(&ancestor, &ANY_COIN);
    let child = spending(&parent, &ANY_COIN);
    let bumps = [bump(&ancestor, ancestor_height), bump(&parent, BELOW)];
    let mut entries = [proven(&ancestor, 0), unindexed(&parent), unindexed(&child)];
    if child_first {
        entries.rotate_right(1);
    }
    (bundle(&bumps, &entries, &child), parent, child)
}

/// The two doors differ on whose input they name. The stream runs the inputs
/// of an entry with no index, a BUMP's leaf or not, so over an ancestor below
/// Genesis it names the parent's; the in-memory path takes the parent as
/// proven, runs none of its inputs and names the child's. Over an ancestor
/// above Genesis (a height no chain gives, set to reach the child's input)
/// both name the child's.
#[tokio::test]
async fn a_raw_parent_that_is_a_leaf_of_a_bump_below_genesis_is_not_judged_1910() {
    for child_first in [false, true] {
        let (bundle, _, child) = leaf_bundle(ABOVE, child_first);
        bundle.both_leave(&child, BELOW).await;

        let (bundle, parent, child) = leaf_bundle(BELOW - 1, child_first);
        bundle.stream_takes(&ChainParams::mainnet()).await;
        bundle.memory_takes(&ChainParams::mainnet()).await;
        bundle.stream_leaves(&parent, BELOW - 1).await;
        bundle.memory_leaves(&child, BELOW).await;
    }
}

#[tokio::test]
async fn a_child_written_before_its_parent_below_genesis_is_not_judged_1910() {
    let parent = coin(&ANY_COIN);
    let child = spending(&parent, &ANY_COIN);
    let entries = [unindexed(&child), proven(&parent, 0)];
    let bundle = bundle(&[bump(&parent, BELOW)], &entries, &child);
    bundle.both_leave(&child, BELOW).await;
}

/// Each door answers by the BUMP it takes, as the first test of this file
/// holds: the stream by the earliest, the in-memory path by the last. The two
/// doors differ on one bundle, whichever comes first.
#[tokio::test]
async fn two_bumps_of_one_parent_about_genesis_each_door_answers_by_the_one_it_takes_1910() {
    let parent = coin(&ANY_COIN);
    let child = spending(&parent, &ANY_COIN);
    for index in [0, 1] {
        let entries = [proven(&parent, index), unindexed(&child)];
        let below_first = [bump(&parent, BELOW), bump(&parent, ABOVE)];
        let below_first = bundle(&below_first, &entries, &child);
        below_first.stream_leaves(&child, BELOW).await;
        below_first.memory_takes(&not_judging()).await;

        let below_last = [bump(&parent, ABOVE), bump(&parent, BELOW)];
        let below_last = bundle(&below_last, &entries, &child);
        below_last.stream_takes(&not_judging()).await;
        below_last.memory_leaves(&child, BELOW).await;
    }
}

/// A 64-byte transaction's proof is set aside (CVE-2017-12842), so its coin is
/// judged as an unproven one: unchanged by the setting. One byte longer, the
/// proof counts and the coin is not judged.
#[tokio::test]
async fn a_64_byte_parent_is_unproven_and_stays_judged_1910() {
    let ancestor = coin(&ANY_COIN);
    // `OP_1` and OP_NOPs: one item left on the stack, at either length.
    for (nops, length) in [(3, 64), (4, 65)] {
        let mut lock = ANY_COIN.to_vec();
        lock.extend(vec![0x61; nops]);
        let parent = spending(&ancestor, &lock);
        assert_eq!(parent.to_binary().len(), length);
        let child = spending(&parent, &ANY_COIN);
        let bumps = [bump(&ancestor, ABOVE), bump(&parent, BELOW)];
        let entries = [proven(&ancestor, 0), proven(&parent, 1), unindexed(&child)];
        let bundle = bundle(&bumps, &entries, &child);
        if length == 64 {
            bundle.both_take().await;
        } else {
            bundle.both_leave(&child, BELOW).await;
        }
    }
}

/// The Genesis height itself is after Genesis: the coin is judged there and
/// one above, and is not judged one below.
#[tokio::test]
async fn a_coin_at_the_genesis_height_is_judged_and_one_below_is_not_1910() {
    let parent = coin(&ANY_COIN);
    let child = spending(&parent, &ANY_COIN);
    let entries = [proven(&parent, 0), unindexed(&child)];
    for height in [GENESIS, GENESIS + 1] {
        let bundle = bundle(&[bump(&parent, height)], &entries, &child);
        bundle.both_take().await;
    }
    let bundle = bundle(&[bump(&parent, GENESIS - 1)], &entries, &child);
    bundle.both_leave(&child, GENESIS - 1).await;
}

/// An unproven coin is judged whatever the setting. Where the unproven
/// transaction that made it spends a coin proven below Genesis, that input,
/// not the coin, is what each door leaves not judged.
#[tokio::test]
async fn an_unproven_coin_is_judged_and_its_makers_old_coin_is_not_1910() {
    let ancestor = coin(&ANY_COIN);
    let parent = spending(&ancestor, &ANY_COIN);
    let child = spending(&parent, &ANY_COIN);
    let entries = [proven(&ancestor, 0), unindexed(&parent), unindexed(&child)];
    bundle(&[bump(&ancestor, ABOVE)], &entries, &child)
        .both_take()
        .await;
    bundle(&[bump(&ancestor, BELOW)], &entries, &child)
        .both_leave(&parent, BELOW)
        .await;
}

#[test]
fn a_coin_the_caller_says_was_mined_below_genesis_is_not_judged_1910() {
    let spend = spending(&coin(&ANY_COIN), &ANY_COIN);
    let judged = |chain: ChainParams, word: Word, origin: CoinOrigin| {
        let (tx, _) = SpendingTransaction::from_plain_or_extended(&spend.to_binary()).unwrap();
        let context = SpendContext::new(chain, TIP + 1, word);
        tx.judge_against_coins(&[(CoinFacts::new(1_000, origin), &ANY_COIN)], &context)
            .map(|judged| judged.fee)
    };
    for word in [Word::Standard, Word::Block] {
        let mined = |chain, height| judged(chain, word, CoinOrigin::MinedAt(height));
        let left = |height| {
            Err(JudgeRefusal::Word {
                input: 0,
                cause: pre_genesis(height),
            })
        };
        for height in [BELOW, GENESIS - 1] {
            assert_eq!(mined(ChainParams::mainnet(), height), Ok(100));
            assert_eq!(mined(not_judging(), height), left(height));
        }
        for height in [GENESIS, GENESIS + 1] {
            assert_eq!(mined(not_judging(), height), Ok(100));
        }
    }
    let unmined = judged(not_judging(), Word::Standard, CoinOrigin::Unmined);
    assert_eq!(unmined, Ok(100));
}

/// The resolver itself: the cause for a proven height below Genesis alone,
/// after the refusals it already had; every other word the setting-off one.
/// `input_script_flags` does not read the setting.
#[test]
fn the_word_resolver_gives_the_cause_after_the_refusals_it_had_1910() {
    let (off, on) = (ChainParams::mainnet(), not_judging());
    assert_eq!(off.clone().with_pre_genesis_coins_not_judged(false), off);
    for word in [Word::Standard, Word::Block] {
        for spend in [None, Some(GENESIS), Some(CHRONICLE), Some(TIP)] {
            for height in [0, BELOW, GENESIS - 1] {
                let old = off.word_for_input(word, spend, Some(height));
                assert!(old.is_ok(), "{old:?}");
                let new = on.word_for_input(word, spend, Some(height));
                assert_eq!(new, Err(pre_genesis(height)));
            }
            for height in [None, Some(GENESIS), Some(GENESIS + 1), Some(CHRONICLE)] {
                let old = off.word_for_input(word, spend, height);
                assert_eq!(on.word_for_input(word, spend, height), old);
            }
        }
        for chain in [
            off.clone().with_genesis_height(0),
            off.clone().with_chronicle_height(0),
            off.clone(),
        ] {
            let old = chain.word_for_input(word, Some(GENESIS - 1), Some(BELOW));
            assert!(old.is_err());
            let chain = chain.with_pre_genesis_coins_not_judged(true);
            let new = chain.word_for_input(word, Some(GENESIS - 1), Some(BELOW));
            assert_eq!(new, old);
        }
        let mined = word == Word::Block;
        let flags = input_script_flags(&on, TIP, Some(BELOW), mined).unwrap();
        assert_eq!(Ok(flags), off.word_for_input(word, Some(TIP), Some(BELOW)));
    }
}
