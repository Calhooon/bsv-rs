//! The height each verifier proves a coin at, and the setting by which a coin
//! proven below Genesis is not judged (#1910).
//!
//! The first test proves a coin by the same BUMP (the last of two) on both
//! paths; the second holds an unproven coin's Genesis floor; the last section
//! holds where the two paths differ with the setting on. Neither is changed here.
//!
//! Every fixture is built by this crate's own writers; no network, no ports.
#![cfg(all(feature = "transaction", feature = "block"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "support/beef_frame.rs"]
mod beef_frame;

use std::io::Cursor;

use beef_frame::frame;
use bsv_rs::block::ChainParams;
use bsv_rs::primitives::sha256;
use bsv_rs::script::{
    input_script_flags, LockingScript, NotJudgedCause, ScriptFlags, ScriptFlagsError,
    UnlockingScript, Word,
};
use bsv_rs::transaction::beef_stream::{ChainTip, Kind, MiningCheck, SpendRefusal};
use bsv_rs::transaction::{
    verify_stream_two_pass_with_chain_params, AsyncByteSource, AsyncStreamVerifier, BeefTx,
    CoinFacts, CoinOrigin, JudgeRefusal, MerklePath, MockChainTracker, SpendContext,
    SpendingTransaction, StreamVerifier, Transaction, TransactionInput, TransactionOutput, Txid,
    Verdict, WorkBudget, BEEF_V2,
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
/// where a BUMP proves it. The outpoint is unique to `lock`, so two coins of
/// different locks never name one outpoint and are never a double-spend of it;
/// one lock is one transaction, as its output and txid already are.
fn coin(lock: &[u8]) -> Transaction {
    let mut tx = Transaction::new();
    let source = Txid::from_display_bytes(sha256(lock));
    let mut input = TransactionInput::new(source, 0);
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

/// Two BUMPs at different heights carry one parent's txid. The stream and the
/// in-memory linker both prove the coin by the LAST of them (its greatest
/// written position), as `Beef::find_bump` does, and neither by the index the
/// entry names, so the two paths agree on the coin's height whichever BUMP is
/// last (`docs/CONTRACTS.md`). When that height is below Genesis the coin's word
/// refuses a 520-byte-plus push with the setting off and the setting leaves the
/// coin not judged with it on; when it is above, every door takes the push.
#[tokio::test]
async fn two_bumps_of_one_parent_both_doors_prove_by_the_last_1910() {
    let chain = ChainParams::mainnet();
    let parent = coin(&old_coin_refuses());
    let child = spending(&parent, &[0x51]);
    for index in [0, 1] {
        let entries = [proven(&parent, index), unindexed(&child)];

        // The last BUMP above Genesis: the oversized push is taken at every
        // door, the setting off or on.
        let above_last = bundle(
            &[bump(&parent, BELOW), bump(&parent, ABOVE)],
            &entries,
            &child,
        );
        above_last.stream_takes(&chain).await;
        above_last.memory_takes(&chain).await;
        above_last.stream_takes(&not_judging()).await;
        above_last.memory_takes(&not_judging()).await;

        // The last BUMP below Genesis: with the setting off the coin's word
        // refuses the push at every door, with it on the setting leaves the
        // coin not judged there.
        let below_last = bundle(
            &[bump(&parent, ABOVE), bump(&parent, BELOW)],
            &entries,
            &child,
        );
        for named in [false, true] {
            let stream = below_last.stream(&chain, Some(TIP), named).await;
            assert!(matches!(stream, Verdict::SpendRefused { .. }), "{stream:?}");
        }
        let memory = below_last.memory(&chain, Some(TIP)).await;
        assert!(refused_by_script(&memory), "{memory:?}");
        below_last.stream_leaves(&child, BELOW).await;
        below_last.memory_leaves(&child, BELOW).await;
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

/// Each door answers by the LAST BUMP, as the first test of this file holds:
/// the stream and the in-memory path both read the last carrier, so the two
/// doors agree on one bundle whichever BUMP is last. The setting leaves the
/// coin not judged when that last BUMP is below Genesis.
#[tokio::test]
async fn two_bumps_of_one_parent_about_genesis_each_door_answers_by_the_last_1910() {
    let parent = coin(&ANY_COIN);
    let child = spending(&parent, &ANY_COIN);
    for index in [0, 1] {
        let entries = [proven(&parent, index), unindexed(&child)];
        let below_last = [bump(&parent, ABOVE), bump(&parent, BELOW)];
        let below_last = bundle(&below_last, &entries, &child);
        below_last.stream_leaves(&child, BELOW).await;
        below_last.memory_leaves(&child, BELOW).await;

        let above_last = [bump(&parent, BELOW), bump(&parent, ABOVE)];
        let above_last = bundle(&above_last, &entries, &child);
        above_last.stream_takes(&not_judging()).await;
        above_last.memory_takes(&not_judging()).await;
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
    }
}

/// `input_script_flags` honors the setting too: a coin proven one below
/// Genesis is refused in the cause's words, one at Genesis or with no proven
/// height has its word. With the setting off each has the word it had.
#[test]
fn input_script_flags_refuses_a_coin_below_genesis_under_the_setting_1910() {
    let (off, on) = (ChainParams::mainnet(), not_judging());
    let refusal = ScriptFlagsError::NotApplicable(
        "The source output was created before Genesis; its script era is unsupported.",
    );
    let bits = |chain: &ChainParams, height, mined| {
        input_script_flags(chain, TIP, height, mined).map(ScriptFlags::bits)
    };
    for (mined, below, at, unproven) in [
        (false, 0x0015_47ff, 0x001d_47ff, 0x003d_47ff),
        (true, 0x0015_462f, 0x001d_462f, 0x003d_462f),
    ] {
        assert_eq!(bits(&off, Some(GENESIS - 1), mined), Ok(below));
        assert_eq!(bits(&on, Some(GENESIS - 1), mined), Err(refusal.clone()));
        for chain in [&off, &on] {
            assert_eq!(bits(chain, Some(GENESIS), mined), Ok(at));
            assert_eq!(bits(chain, None, mined), Ok(unproven));
        }
    }
}

/// The refusals `input_script_flags` already had come before the setting's.
#[test]
fn input_script_flags_gives_its_older_refusals_first_under_the_setting_1910() {
    let mainnet = ChainParams::mainnet;
    for chain in [
        mainnet().with_genesis_height(0),
        mainnet().with_chronicle_height(0),
        mainnet(),
    ] {
        for mined in [false, true] {
            let old = input_script_flags(&chain, GENESIS - 1, Some(BELOW), mined);
            assert!(old.is_err());
            let chain = chain.clone().with_pre_genesis_coins_not_judged(true);
            let new = input_script_flags(&chain, GENESIS - 1, Some(BELOW), mined);
            assert_eq!(new, old);
        }
    }
}

// --- With the setting on, where the two paths answer differently (stated in
// docs/CONTRACTS.md). The stream judges every raw entry with no BUMP index,
// parents before children, and asks its other rules of a transaction before
// its coins; the in-memory path starts at the subject, goes from child to
// parent, stops at a proof and asks fewer rules. ---

/// `OP_1 OP_NOP`: every coin's word takes it. A second lock, so that a coin
/// is another transaction than one of [`ANY_COIN`].
const ANY_COIN_TOO: [u8; 2] = [0x51, 0x61];

/// The first bytes of a confiscation transaction's first lock.
const CONFISCATION: [u8; 7] = [0x00, 0x6a, 0x04, 0x63, 0x66, 0x74, 0x78];

/// `OP_0`: every coin's word refuses it.
const NO_COIN: [u8; 1] = [0x00];

/// A transaction spending output 0 of each of `parents`, in order.
fn spending_each(parents: &[&Transaction], lock: &[u8]) -> Transaction {
    let mut tx = Transaction::new();
    for parent in parents {
        let mut input = TransactionInput::new(parent.txid(), 0);
        input.set_unlocking_script(UnlockingScript::new());
        tx.add_input(input).unwrap();
    }
    tx.add_output(output(900, lock)).unwrap();
    tx
}

impl Bundle {
    /// The stream doors at each tip, the subject named or not, all answer
    /// what `is` asks.
    async fn stream_answers(&self, chain: &ChainParams, is: impl Fn(&Verdict) -> bool) {
        for (tip, named) in TIPS.into_iter().flat_map(|t| [(t, false), (t, true)]) {
            let answer = self.stream(chain, tip, named).await;
            assert!(is(&answer), "the stream at {tip:?}, {named}: {answer:?}");
        }
    }

    /// The in-memory entries refuse a script at each tip.
    async fn memory_refuses_a_script(&self, chain: &ChainParams) {
        for tip in TIPS {
            let answer = self.memory(chain, tip).await;
            assert!(refused_by_script(&answer), "at {tip:?}: {answer:?}");
        }
    }

    /// The bundle is valid at every door with the setting off; with it on the
    /// stream leaves `spender` not judged and the in-memory path, which never
    /// reaches that spend, still takes the payment.
    async fn stream_alone_leaves(&self, spender: &Transaction, height: u32) {
        self.stream_takes(&ChainParams::mainnet()).await;
        self.memory_takes(&ChainParams::mainnet()).await;
        self.stream_leaves(spender, height).await;
        self.memory_takes(&not_judging()).await;
    }
}

/// `old` proven below Genesis and `later` above it, each by its index, then
/// `spends` with no index, the last the subject.
fn two_coins(old: &Transaction, later: &Transaction, spends: &[&Transaction]) -> Bundle {
    let mut entries = vec![proven(old, 0), proven(later, 1)];
    entries.extend(spends.iter().map(|tx| unindexed(tx)));
    let bumps = [bump(old, BELOW), bump(later, ABOVE)];
    bundle(&bumps, &entries, spends[spends.len() - 1])
}

/// `entries` over one BUMP, `old`'s below Genesis.
fn bundle_of_one_bump(old: &Transaction, entries: &[BeefTx], subject: &Transaction) -> Bundle {
    bundle(&[bump(old, BELOW)], entries, subject)
}

fn refuses_script_of(tx: &Transaction) -> impl Fn(&Verdict) -> bool {
    let refused = tx.hash();
    move |answer| {
        matches!(answer, Verdict::SpendRefused { txid, why: SpendRefusal::Script(_), .. }
            if *txid == refused)
    }
}

/// The parent has no index and is a leaf of a BUMP above Genesis: its own
/// coin is judged, but the stream runs the parent's input, whose coin is old.
#[tokio::test]
async fn a_leaf_parent_above_genesis_over_an_old_coin_the_stream_alone_leaves_1910() {
    let ancestor = coin(&ANY_COIN);
    let parent = spending(&ancestor, &ANY_COIN);
    let child = spending(&parent, &ANY_COIN);
    let bumps = [bump(&ancestor, BELOW), bump(&parent, ABOVE)];
    let entries = [proven(&ancestor, 0), unindexed(&parent), unindexed(&child)];
    let bundle = bundle(&bumps, &entries, &child);
    bundle.stream_alone_leaves(&parent, BELOW).await;
}

/// The subject itself has no index and is a leaf of a BUMP.
#[tokio::test]
async fn a_leaf_subject_over_an_old_coin_the_stream_alone_leaves_1910() {
    let ancestor = coin(&ANY_COIN);
    let subject = spending(&ancestor, &ANY_COIN);
    let bumps = [bump(&ancestor, BELOW), bump(&subject, ABOVE)];
    let entries = [proven(&ancestor, 0), unindexed(&subject)];
    let bundle = bundle(&bumps, &entries, &subject);
    bundle.stream_alone_leaves(&subject, BELOW).await;
}

/// The unproven spend of an old coin stands behind a parent proven by its
/// index, where the in-memory path stops.
#[tokio::test]
async fn a_spend_of_an_old_coin_behind_a_proven_entry_the_stream_alone_leaves_1910() {
    let ancestor = coin(&ANY_COIN);
    let behind = spending(&ancestor, &ANY_COIN);
    let parent = spending(&behind, &ANY_COIN);
    let child = spending(&parent, &ANY_COIN);
    let bumps = [bump(&ancestor, BELOW), bump(&parent, ABOVE)];
    let entries = [
        proven(&ancestor, 0),
        unindexed(&behind),
        proven(&parent, 1),
        unindexed(&child),
    ];
    let bundle = bundle(&bumps, &entries, &child);
    bundle.stream_alone_leaves(&behind, BELOW).await;
}

/// The spend of an old coin is no ancestor of the subject. A stream told its
/// subject still reads every entry, so it stops at that spend before its end.
#[tokio::test]
async fn a_spend_of_an_old_coin_outside_the_subjects_ancestry_the_stream_alone_leaves_1910() {
    let (old, coin_of_subject) = (coin(&ANY_COIN), coin(&ANY_COIN_TOO));
    let outside = spending(&old, &ANY_COIN);
    let subject = spending(&coin_of_subject, &ANY_COIN);
    let bundle = two_coins(&old, &coin_of_subject, &[&outside, &subject]);
    let off = ChainParams::mainnet();
    assert!(bundle.stream(&off, Some(TIP), false).await.is_valid());
    bundle.memory_takes(&off).await;
    bundle.stream_leaves(&outside, BELOW).await;
    bundle.memory_takes(&not_judging()).await;
}

/// A transaction spending `parent`'s output 0 and paying more than it holds.
fn inflating(parent: &Transaction) -> Transaction {
    let mut tx = spending(parent, &ANY_COIN);
    tx.add_output(output(1_000, &ANY_COIN)).unwrap();
    tx
}

/// The stream refuses `tx` for `why`.
fn refuses(tx: &Transaction, why: SpendRefusal) -> impl Fn(&Verdict) -> bool {
    let refused = tx.hash();
    move |answer| match answer {
        Verdict::SpendRefused {
            txid, why: given, ..
        } => (txid, given) == (&refused, &why),
        _ => false,
    }
}

/// The stream refuses the bytes for `asked`.
fn invalid(asked: Kind) -> impl Fn(&Verdict) -> bool {
    move |answer| matches!(answer, Verdict::Invalid { kind, .. } if *kind == asked)
}

/// The child spends an old coin and a parent whose own script fails. The
/// stream judges the parent first and refuses, the in-memory path the child
/// first and leaves it. With the setting off both refuse the parent.
#[tokio::test]
async fn a_failed_parent_of_a_child_spending_an_old_coin_the_stream_alone_refuses_1910() {
    let (old, refusing) = (coin(&ANY_COIN), coin(&NO_COIN));
    let parent = spending(&refusing, &ANY_COIN);
    let child = spending_each(&[&old, &parent], &ANY_COIN);
    let bundle = two_coins(&old, &refusing, &[&parent, &child]);
    let off = ChainParams::mainnet();
    bundle
        .stream_answers(&off, refuses_script_of(&parent))
        .await;
    bundle.memory_refuses_a_script(&off).await;
    let on = not_judging();
    bundle.stream_answers(&on, refuses_script_of(&parent)).await;
    bundle.memory_leaves(&child, BELOW).await;

    // So too where the parent pays more than its coin holds.
    let good = coin(&ANY_COIN_TOO);
    let parent = inflating(&good);
    let child = spending_each(&[&old, &parent], &ANY_COIN);
    let bundle = two_coins(&old, &good, &[&parent, &child]);
    bundle
        .stream_answers(&on, refuses(&parent, SpendRefusal::CreatesValue))
        .await;
    bundle.memory_leaves(&child, BELOW).await;
}

/// The mirror: the parent spends the old coin and the child's own script
/// fails. The stream leaves the parent, the in-memory path refuses the child.
#[tokio::test]
async fn a_failed_child_of_a_parent_spending_an_old_coin_memory_alone_refuses_1910() {
    let old = coin(&ANY_COIN);
    let parent = spending(&old, &NO_COIN);
    let child = spending(&parent, &ANY_COIN);
    let entries = [proven(&old, 0), unindexed(&parent), unindexed(&child)];
    let bundle = bundle_of_one_bump(&old, &entries, &child);
    let off = ChainParams::mainnet();
    bundle.stream_answers(&off, refuses_script_of(&child)).await;
    bundle.memory_refuses_a_script(&off).await;
    bundle.stream_leaves(&parent, BELOW).await;
    bundle.memory_refuses_a_script(&not_judging()).await;

    // So too where the child pays more than its coin holds.
    let parent = spending(&old, &ANY_COIN);
    let child = inflating(&parent);
    let entries = [proven(&old, 0), unindexed(&parent), unindexed(&child)];
    let bundle = bundle_of_one_bump(&old, &entries, &child);
    bundle.stream_leaves(&parent, BELOW).await;
    for tip in TIPS {
        assert_eq!(bundle.memory(&not_judging(), tip).await, Ok(false));
    }

    // And where the child names a transaction the bundle does not hold.
    let child = spending_each(&[&parent, &coin(&ANY_COIN_TOO)], &ANY_COIN);
    let entries = [proven(&old, 0), unindexed(&parent), unindexed(&child)];
    let bundle = bundle_of_one_bump(&old, &entries, &child);
    bundle.stream_leaves(&parent, BELOW).await;
    for tip in TIPS {
        let answer = bundle.memory(&not_judging(), tip).await;
        assert!(
            matches!(answer, Err(Error::TransactionError(_))),
            "{answer:?}"
        );
    }
}

/// Parent and child each spend an old coin: neither door judges, and each
/// names the spend it meets first, the stream the parent's, the in-memory
/// path the child's.
#[tokio::test]
async fn two_spends_of_old_coins_each_door_names_the_one_it_meets_first_1910() {
    let (first, second) = (coin(&ANY_COIN), coin(&ANY_COIN_TOO));
    let parent = spending(&first, &ANY_COIN);
    let child = spending_each(&[&second, &parent], &ANY_COIN);
    let bumps = [bump(&first, BELOW), bump(&second, BELOW + 1)];
    let entries = [
        proven(&first, 0),
        proven(&second, 1),
        unindexed(&parent),
        unindexed(&child),
    ];
    let bundle = bundle(&bumps, &entries, &child);
    bundle.stream_leaves(&parent, BELOW).await;
    bundle.memory_leaves(&child, BELOW + 1).await;
}

/// One spend of an old coin, `old` proven below Genesis by its index.
fn old_spend(old: &Transaction, spend: &Transaction) -> Bundle {
    let entries = [proven(old, 0), unindexed(spend)];
    bundle_of_one_bump(old, &entries, spend)
}

/// The stream refuses the P2SH output before it asks the coin's word; the
/// in-memory path has no such rule.
#[tokio::test]
async fn a_spend_of_an_old_coin_with_a_p2sh_output_the_stream_alone_refuses_1910() {
    let old = coin(&ANY_COIN);
    let mut lock = vec![0xa9, 0x14];
    lock.extend([7; 20]);
    lock.push(0x87);
    let spend = spending(&old, &lock);
    let bundle = old_spend(&old, &spend);
    let refused = refuses(&spend, SpendRefusal::P2shOutput { vout: 0 });
    bundle.stream_answers(&not_judging(), refused).await;
    bundle.memory_leaves(&spend, BELOW).await;
}

/// The stream asks finality before the coin's word: it refuses with a tip and
/// asks for one without. The in-memory path has no such rule.
#[tokio::test]
async fn a_spend_of_an_old_coin_that_is_not_final_the_stream_alone_refuses_1910() {
    let old = coin(&ANY_COIN);
    let mut spend = Transaction::new();
    let mut input = TransactionInput::new(old.txid(), 0);
    input.set_unlocking_script(UnlockingScript::new());
    input.sequence = 1;
    spend.add_input(input).unwrap();
    spend.add_output(output(900, &ANY_COIN)).unwrap();
    spend.set_lock_time(TIP + 1);
    let bundle = old_spend(&old, &spend);
    let (off, on) = (ChainParams::mainnet(), not_judging());
    for (chain, named) in [(&off, false), (&off, true), (&on, false), (&on, true)] {
        let answer = bundle.stream(chain, Some(TIP), named).await;
        let why = SpendRefusal::NonFinal { lock_time: TIP + 1 };
        assert!(
            matches!(&answer, Verdict::SpendRefused { why: given, .. } if *given == why),
            "{answer:?}"
        );
        let answer = bundle.stream(chain, None, named).await;
        let check = MiningCheck::Finality;
        assert!(
            matches!(&answer, Verdict::Unverifiable { check: given, .. } if *given == check),
            "{answer:?}"
        );
    }
    bundle.memory_takes(&off).await;
    bundle.memory_leaves(&spend, BELOW).await;
}

/// The old coin is a coinbase's or a confiscation's: the stream asks its
/// maturity before its word, so without a tip it asks for one, and with a tip
/// too low it refuses. Where the coin is mature both doors leave it.
#[tokio::test]
async fn an_old_coin_that_must_mature_the_stream_asks_its_maturity_first_1910() {
    let mut coinbase = Transaction::new();
    let mut input = TransactionInput::new("00".repeat(32).parse().unwrap(), u32::MAX);
    input.set_unlocking_script(UnlockingScript::from_binary(&[0x51, 0x51]).unwrap());
    coinbase.add_input(input).unwrap();
    coinbase.add_output(output(1_000, &ANY_COIN)).unwrap();
    let confiscation = coin(&CONFISCATION);

    for (old, asked) in [
        (coinbase, MiningCheck::CoinbaseMaturity),
        (confiscation, MiningCheck::ConfiscationMaturity),
    ] {
        let spend = spending(&old, &ANY_COIN);
        let entries = [proven(&old, 0), unindexed(&spend)];
        let height = GENESIS - 1;
        let bundle = bundle(&[bump(&old, height)], &entries, &spend);
        for named in [false, true] {
            let on = not_judging();
            for chain in [&ChainParams::mainnet(), &on] {
                let answer = bundle.stream(chain, None, named).await;
                assert!(
                    matches!(&answer, Verdict::Unverifiable { check, .. } if *check == asked),
                    "{answer:?}"
                );
            }
            let height = u64::from(height);
            let why = match asked {
                MiningCheck::CoinbaseMaturity => SpendRefusal::PrematureCoinbase { height },
                _ => SpendRefusal::PrematureConfiscation { height },
            };
            let answer = bundle.stream(&on, Some(GENESIS), named).await;
            assert!(refuses(&spend, why)(&answer), "{answer:?}");
            match bundle.stream(&on, Some(TIP), named).await {
                Verdict::NotJudged { cause, .. } => assert_eq!(cause, pre_genesis(GENESIS - 1)),
                other => panic!("mature: {other:?}"),
            }
        }
        bundle.memory_leaves(&spend, height).await;
        let answer = bundle.memory(&ChainParams::mainnet(), None).await;
        assert_eq!(answer.is_ok(), asked == MiningCheck::CoinbaseMaturity);
        let answer = bundle.memory(&not_judging(), Some(GENESIS)).await;
        assert!(
            matches!(&answer, Err(Error::TransactionNotJudged { cause, .. }) if *cause == pre_genesis(height)),
            "{answer:?}"
        );
    }
}

/// The stream declines a confiscation form before it asks the coin's word, so
/// the two doors name different causes; neither judges.
#[tokio::test]
async fn a_confiscation_form_spending_an_old_coin_each_door_names_its_cause_1910() {
    let old = coin(&ANY_COIN);
    let spend = spending(&old, &CONFISCATION);
    let bundle = old_spend(&old, &spend);
    let declines = |answer: &Verdict| {
        let asked = NotJudgedCause::Confiscation;
        matches!(answer, Verdict::NotJudged { cause, .. } if *cause == asked)
    };
    bundle.stream_answers(&not_judging(), declines).await;
    bundle.memory_leaves(&spend, BELOW).await;
}

/// The stream refuses the spend of a coin an earlier entry spent before it
/// asks the coins' words; the in-memory path keeps no such record.
#[tokio::test]
async fn a_coin_spent_twice_beside_an_old_coin_the_stream_alone_refuses_1910() {
    let (old, later) = (coin(&ANY_COIN), coin(&ANY_COIN_TOO));
    let first = spending(&later, &ANY_COIN);
    let second = spending_each(&[&old, &later], &ANY_COIN);
    let bundle = two_coins(&old, &later, &[&first, &second]);
    let refused = refuses(&second, SpendRefusal::OutputNotAvailable { vout: 0 });
    bundle.stream_answers(&not_judging(), refused).await;
    bundle.memory_leaves(&second, BELOW).await;
}

/// The stream refuses what makes the bytes no sound bundle: an entry whose
/// parent the bundle does not hold, a BUMP whose root the headers do not
/// carry. The in-memory path has read none of them when it meets the coin:
/// the height it names is the BUMP's, its root not yet asked of the tracker.
#[tokio::test]
async fn an_unsound_bundle_over_an_old_coin_the_stream_alone_refuses_1910() {
    let old = coin(&ANY_COIN);
    let on = not_judging();

    let orphan = coin(&ANY_COIN_TOO);
    let child = spending_each(&[&old, &orphan], &ANY_COIN);
    let entries = [proven(&old, 0), unindexed(&orphan), unindexed(&child)];
    let unsound = bundle_of_one_bump(&old, &entries, &child);
    unsound
        .stream_answers(&on, invalid(Kind::InputNamesNoElement))
        .await;
    unsound.memory_leaves(&child, BELOW).await;

    // An entry outside the named subject's ancestry, which the stream reaches
    // only when the old coin's spend is judged. The old coin's last BUMP is
    // below Genesis (the door the stream and the in-memory path both read), so
    // with the setting off every door judges that spend — the stream going on
    // to refuse the outside entry, the in-memory path taking its own ancestry —
    // and with the setting on both leave the spend not judged before the stream
    // gets there.
    let spend = spending(&old, &ANY_COIN);
    let outside = coin(&ANY_COIN_TOO);
    let bumps = [bump(&old, ABOVE), bump(&old, BELOW), bump(&outside, TIP)];
    let entries = [proven(&old, 0), proven(&outside, 2), unindexed(&spend)];
    let unrelated = bundle(&bumps, &entries, &spend);
    for tip in TIPS {
        let off = unrelated.stream(&ChainParams::mainnet(), tip, true).await;
        assert!(invalid(Kind::UnrelatedTransaction)(&off), "{off:?}");
    }
    unrelated.memory_takes(&ChainParams::mainnet()).await;
    unrelated.stream_leaves(&spend, BELOW).await;
    unrelated.memory_leaves(&spend, BELOW).await;

    let mut bundle = old_spend(&old, &spend);
    bundle.roots.clear();
    bundle
        .stream_answers(&on, invalid(Kind::RootNotCarried))
        .await;
    bundle.memory_leaves(&spend, BELOW).await;
    for tip in TIPS {
        let off = bundle.memory(&ChainParams::mainnet(), tip).await;
        assert!(
            off.is_err(),
            "the root is asked with the setting off: {off:?}"
        );
    }
}

/// The spends of a bundle, the subject last, and what the stream answers.
type Shape<'a> = (&'a [&'a Transaction], Box<dyn Fn(&Verdict) -> bool>);

/// Where no old coin is met the two paths differ alike with the setting off
/// and on: the stream refuses or declines what the in-memory path never asks
/// of the subject, or never reaches, and the in-memory path answers valid.
#[tokio::test]
async fn with_no_old_coin_the_stream_alone_refuses_whatever_the_setting_1910() {
    let (one, two) = (coin(&ANY_COIN), coin(&ANY_COIN_TOO));
    let p2sh = [&[0xa9, 0x14][..], &[7; 20], &[0x87]].concat();
    let to_p2sh = spending(&one, &p2sh);
    let confiscation = spending(&one, &CONFISCATION);
    let first = spending(&one, &ANY_COIN);
    let second = spending(&one, &ANY_COIN_TOO);
    let (creating, refused) = (inflating(&one), coin(&NO_COIN));
    let failing = spending(&refused, &ANY_COIN);
    let orphan = spending(&coin(&[0x52]), &ANY_COIN);
    let subject = spending(&two, &ANY_COIN);

    // Each spend with no index, the subject last.
    let shapes: [Shape<'_>; 7] = [
        (
            &[&to_p2sh],
            Box::new(refuses(&to_p2sh, SpendRefusal::P2shOutput { vout: 0 })),
        ),
        (
            &[&confiscation],
            Box::new(|answer| {
                let asked = NotJudgedCause::Confiscation;
                matches!(answer, Verdict::NotJudged { cause, .. } if *cause == asked)
            }),
        ),
        (
            &[&first, &second],
            Box::new(refuses(
                &second,
                SpendRefusal::OutputNotAvailable { vout: 0 },
            )),
        ),
        (
            &[&creating, &subject],
            Box::new(refuses(&creating, SpendRefusal::CreatesValue)),
        ),
        (&[&failing, &subject], Box::new(refuses_script_of(&failing))),
        (
            &[&orphan, &subject],
            Box::new(invalid(Kind::InputNamesNoElement)),
        ),
        (&[&subject], Box::new(invalid(Kind::RootNotCarried))),
    ];
    for (index, (spends, is)) in shapes.into_iter().enumerate() {
        let coins = [&one, &two, &refused];
        let bumps = [0, 1, 2].map(|i| bump(coins[i], ABOVE + i as u32));
        let mut entries: Vec<_> = (0..3).map(|i| proven(coins[i], i)).collect();
        entries.extend(spends.iter().map(|tx| unindexed(tx)));
        let mut bundle = bundle(&bumps, &entries, spends[spends.len() - 1]);
        if index == 6 {
            // The root of a BUMP the subject does not rest on.
            bundle.roots.remove(0);
        }
        for chain in [ChainParams::mainnet(), not_judging()] {
            bundle.stream_answers(&chain, &is).await;
            bundle.memory_takes(&chain).await;
        }
    }

    // An entry outside the ancestry, refused where the subject is named.
    let bundle = two_coins(&one, &two, &[&subject]);
    for chain in [ChainParams::mainnet(), not_judging()] {
        for tip in TIPS {
            let answer = bundle.stream(&chain, tip, true).await;
            assert!(invalid(Kind::UnrelatedTransaction)(&answer), "{answer:?}");
        }
        bundle.memory_takes(&chain).await;
    }
}

// --- A parent the bundle names by its txid alone. ---

impl Bundle {
    /// The in-memory entries refuse the bundle for a parent they hold no bytes
    /// of, at each tip.
    async fn memory_lacks_a_parent(&self, chain: &ChainParams) {
        for tip in TIPS {
            let answer = self.memory(chain, tip).await;
            assert!(
                matches!(&answer, Err(Error::TransactionError(text))
                    if text.contains("is missing an associated source transaction")),
                "in memory at {tip:?}: {answer:?}"
            );
        }
    }
}

/// A parent proven below Genesis and written as its txid alone gives no output
/// to judge: both paths refuse its spend, the setting off or on. Where its
/// bytes follow its txid both paths judge the coin, and the setting leaves it.
#[tokio::test]
async fn a_txid_only_parent_below_genesis_is_not_judged_1910() {
    let parent = coin(&ANY_COIN);
    let child = spending(&parent, &ANY_COIN);
    let stub = || BeefTx::from_txid(parent.txid());
    let bumps = [bump(&parent, BELOW)];

    let alone = bundle(&bumps, &[stub(), unindexed(&child)], &child);
    for chain in [ChainParams::mainnet(), not_judging()] {
        let refused = refuses(&child, SpendRefusal::ParentIsTxidOnly);
        alone.stream_answers(&chain, refused).await;
        alone.memory_lacks_a_parent(&chain).await;
    }

    let entries = [stub(), proven(&parent, 0), unindexed(&child)];
    let held = bundle(&bumps, &entries, &child);
    held.both_leave(&child, BELOW).await;
}

/// A parent written both ways in another order, where the two paths differ
/// with the setting off too. The stream judges a spend by what it has read when
/// the parent's first entry is in, the in-memory path by the parent's last
/// entry: the path that has the txid alone refuses, the other judges.
#[tokio::test]
async fn a_parent_written_by_txid_and_in_full_each_path_reads_one_of_them_1910() {
    let parent = coin(&ANY_COIN);
    let child = spending(&parent, &ANY_COIN);
    let stub = || BeefTx::from_txid(parent.txid());
    let full = || proven(&parent, 0);
    let bumps = [bump(&parent, BELOW)];
    let settings = [ChainParams::mainnet(), not_judging()];

    for entries in [
        [full(), stub(), unindexed(&child)],
        [full(), unindexed(&child), stub()],
    ] {
        let txid_last = bundle(&bumps, &entries, &child);
        txid_last.stream_takes(&settings[0]).await;
        txid_last.stream_leaves(&child, BELOW).await;
        for chain in &settings {
            txid_last.memory_lacks_a_parent(chain).await;
        }
    }
    for entries in [
        [stub(), unindexed(&child), full()],
        [unindexed(&child), stub(), full()],
    ] {
        let spend_first = bundle(&bumps, &entries, &child);
        for chain in &settings {
            let refused = refuses(&child, SpendRefusal::ParentIsTxidOnly);
            spend_first.stream_answers(chain, refused).await;
        }
        spend_first.memory_takes(&settings[0]).await;
        spend_first.memory_leaves(&child, BELOW).await;
    }
}

// --- The two paths over generated bundles. ---

/// A seeded xorshift64*: the bundles replay from their seed.
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        (self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) % n as u64) as usize
    }
    fn one_in(&mut self, n: usize) -> bool {
        self.below(n) == 0
    }
}

/// How a generated bundle holds a transaction.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Held {
    /// By the index of a BUMP that carries it.
    Indexed,
    /// With no index, its txid a leaf of a BUMP.
    Leaf,
    /// With no index, in no BUMP.
    Unproven,
}

/// A transaction of a generated bundle.
struct Node {
    tx: Transaction,
    held: Held,
    /// The entries whose output each input spends, by position.
    parents: Vec<usize>,
    /// The height of the last BUMP that carries it.
    height: Option<u32>,
    /// Its outputs' lock is one an old coin's word refuses.
    refusing: bool,
}

impl Node {
    /// Its proof counts: a BUMP carries it and its length is not 64 bytes.
    fn is_proven(&self) -> bool {
        self.height.is_some() && self.tx.to_binary().len() != 64
    }
}

/// A generated bundle: entry 0 on, each spending earlier ones, the last the
/// subject and every other its ancestor.
struct Generated {
    nodes: Vec<Node>,
    bundle: Bundle,
    /// Which of [`SHAPES`] it holds.
    shapes: [bool; 7],
}

/// The shapes #1910 names, each of a coin a spend in the bundle takes.
const SHAPES: [&str; 7] = [
    "a parent proven by its own index",
    "a raw parent that is a leaf of a BUMP",
    "a parent written by its txid too",
    "a child written before its parent",
    "two BUMPs of one parent",
    "an unproven parent over a proven one",
    "a parent of 64 bytes in a BUMP",
];

/// What this test says of a bundle, from its plan alone: the spends of coins
/// proven below Genesis each path runs, as (the spender, its input).
type Spends = Vec<(usize, usize)>;

impl Generated {
    fn new(rng: &mut Rng) -> Self {
        let count = 2 + rng.below(6);
        let mut nodes: Vec<Node> = Vec::new();
        let mut bumps: Vec<MerklePath> = Vec::new();
        let mut index_of: Vec<Option<usize>> = Vec::new();
        let mut carriers: Vec<usize> = Vec::new();
        // The outputs no input spends yet: each coin is spent at most once.
        let mut unspent: Vec<(usize, u32)> = Vec::new();
        for at in 0..count {
            let last = at == count - 1;
            let mut spends = Vec::new();
            if last {
                // The subject spends an output of each entry nothing spends.
                for node in 0..at {
                    if !nodes.iter().any(|n| n.parents.contains(&node)) {
                        spends.push((node, 0));
                    }
                }
            } else if at > 0 && !rng.one_in(3) {
                for _ in 0..1 + rng.below(2) {
                    if !unspent.is_empty() {
                        spends.push(unspent.swap_remove(rng.below(unspent.len())));
                    }
                }
            }
            let parents: Vec<usize> = spends.iter().map(|(node, _)| *node).collect();
            let held = match rng.below(4) {
                _ if spends.is_empty() => Held::Indexed,
                0 => Held::Indexed,
                1 => Held::Leaf,
                _ => Held::Unproven,
            };
            // One input and one output of a four-byte lock: 64 bytes.
            let ambiguous = !last && spends.len() == 1 && rng.one_in(4);
            let refusing = !ambiguous && rng.one_in(8);

            let mut tx = Transaction::new();
            let mut value = 0;
            for (node, vout) in &spends {
                let mut input = TransactionInput::new(nodes[*node].tx.txid(), *vout);
                input.set_unlocking_script(UnlockingScript::new());
                tx.add_input(input).unwrap();
                value += nodes[*node].tx.outputs()[*vout as usize].satoshis.unwrap();
            }
            if spends.is_empty() {
                let mut seed = rng.0.to_le_bytes().to_vec();
                seed.push(at as u8);
                let source = Txid::from_display_bytes(sha256(&seed));
                let mut input = TransactionInput::new(source, 0);
                input.set_unlocking_script(UnlockingScript::new());
                tx.add_input(input).unwrap();
                value = 40_000_000;
            }
            let lock = match (ambiguous, refusing) {
                (true, _) => vec![0x51, 0x61, 0x61, 0x61],
                (_, true) => old_coin_refuses(),
                _ => ANY_COIN.to_vec(),
            };
            let outputs = if ambiguous { 1 } else { 3 };
            for vout in 0..outputs {
                tx.add_output(output(value / 4, &lock)).unwrap();
                unspent.push((at, vout));
            }
            assert_eq!(ambiguous, tx.to_binary().len() == 64);

            let mut height = None;
            let mut index = None;
            let before = bumps.len();
            if held != Held::Unproven {
                for _ in 0..1 + usize::from(rng.one_in(4)) {
                    // One BUMP a height, as each root here is a txid.
                    let nth = bumps.len() as u32;
                    let of = match rng.below(8) {
                        0 if nth == 0 => GENESIS - 1,
                        1 if nth == 0 => GENESIS,
                        0..=3 => BELOW + nth,
                        _ => ABOVE + nth,
                    };
                    // The index names any BUMP that carries it, not the last.
                    if index.is_none() || rng.one_in(2) {
                        index = Some(bumps.len());
                    }
                    bumps.push(bump(&tx, of));
                    height = Some(of);
                }
            }
            carriers.push(bumps.len() - before);
            index_of.push(index.filter(|_| held == Held::Indexed));
            nodes.push(Node {
                tx,
                held,
                parents,
                height,
                refusing,
            });
        }

        let mut shapes = [false; 7];
        for parent in nodes.iter().flat_map(|node| &node.parents) {
            let (node, twice) = (&nodes[*parent], carriers[*parent] == 2);
            let proven_above = node.parents.iter().any(|p| nodes[*p].is_proven());
            shapes[0] |= node.held == Held::Indexed;
            shapes[1] |= node.held == Held::Leaf;
            shapes[4] |= twice;
            shapes[5] |= node.held == Held::Unproven && proven_above;
            shapes[6] |= node.height.is_some() && !node.is_proven();
        }

        let mut order: Vec<usize> = (0..count).collect();
        let shuffled = rng.one_in(2);
        if shuffled {
            for at in (1..count).rev() {
                order.swap(at, rng.below(at + 1));
            }
        }
        let place = |of: usize| order.iter().position(|at| *at == of);
        shapes[3] = (0..count).any(|at| nodes[at].parents.iter().any(|p| place(*p) > place(at)));
        let mut entries = Vec::new();
        for at in order.iter().copied() {
            let node = &nodes[at];
            // Its txid alone ahead of its bytes, where no spend waits for it:
            // the test above holds the other orders.
            if !shuffled && node.height.is_some() && rng.one_in(4) {
                entries.push(BeefTx::from_txid(node.tx.txid()));
                shapes[2] |= at != count - 1;
            }
            entries.push(BeefTx::from_tx(node.tx.clone(), index_of[at]));
        }
        let bundle = bundle(&bumps, &entries, &nodes[count - 1].tx);
        Self {
            nodes,
            bundle,
            shapes,
        }
    }

    fn old_spends_of(&self, at: usize) -> impl Iterator<Item = (usize, usize)> + '_ {
        let old = |parent: &Node| parent.is_proven() && parent.height < Some(GENESIS);
        let parents = self.nodes[at].parents.iter().enumerate();
        parents
            .filter(move |(_, parent)| old(&self.nodes[**parent]))
            .map(move |(input, _)| (at, input))
    }

    /// The stream runs the inputs of every entry that no index proves.
    fn stream_spends(&self) -> Spends {
        let runs = |node: &Node| node.held != Held::Indexed || !node.is_proven();
        (0..self.nodes.len())
            .filter(|at| runs(&self.nodes[*at]))
            .flat_map(|at| self.old_spends_of(at))
            .collect()
    }

    /// The in-memory path goes from the subject to its parents and stops at a
    /// transaction a BUMP proves, its index written or not.
    fn memory_spends(&self) -> Spends {
        let (mut stack, mut seen) = (vec![self.nodes.len() - 1], Vec::new());
        while let Some(at) = stack.pop() {
            if !self.nodes[at].is_proven() && !seen.contains(&at) {
                seen.push(at);
                stack.extend(&self.nodes[at].parents);
            }
        }
        seen.iter().flat_map(|at| self.old_spends_of(*at)).collect()
    }

    /// Whether an old coin of `spends` has the lock its word refuses.
    fn refuses(&self, spends: &Spends) -> bool {
        let coin = |(at, input): &(usize, usize)| self.nodes[*at].parents[*input];
        spends.iter().any(|spend| self.nodes[coin(spend)].refusing)
    }

    /// The old coin's spend an answer names by its spender and input, where it
    /// is one of `spends`, and the height of that coin.
    fn named(
        &self,
        spends: &Spends,
        input: usize,
        is: impl Fn(&Transaction) -> bool,
    ) -> Option<((usize, usize), NotJudgedCause)> {
        let named = |spend: &&(usize, usize)| spend.1 == input && is(&self.nodes[spend.0].tx);
        let spend = *spends.iter().find(named)?;
        let coin = &self.nodes[self.nodes[spend.0].parents[input]];
        Some((spend, pre_genesis(coin.height?)))
    }
}

/// The two paths over generated bundles, the setting off and on. What each path
/// runs is read from the bundle's plan, not from either answer: a path leaves a
/// bundle where it runs the spend of an old coin and takes it where it runs
/// none, so an answer that `docs/CONTRACTS.md` does not state fails here. The
/// two differences it states of these bundles are counted: the stream alone
/// runs such a spend, or both run several and each names the one it meets first.
#[tokio::test]
async fn the_two_paths_agree_over_generated_bundles_1910() {
    const BUNDLES: usize = 3_000;
    let (off, on) = (ChainParams::mainnet(), not_judging());
    let mut rng = Rng(0x1910_1910_1910_1910);
    let (mut both_take, mut both_leave, mut elsewhere, mut stream_alone) = (0, 0, 0, 0);
    let (mut refused, mut shapes) = (0, [0; 7]);
    for number in 0..BUNDLES {
        let made = Generated::new(&mut rng);
        for (count, held) in shapes.iter_mut().zip(made.shapes) {
            *count += usize::from(held);
        }
        let (stream_runs, memory_runs) = (made.stream_spends(), made.memory_spends());
        assert!(memory_runs.iter().all(|spend| stream_runs.contains(spend)));
        let tip = TIPS[rng.below(2)];
        let named = rng.one_in(2);

        // Off: each path judges the coins it runs under their own word.
        let stream = made.bundle.stream(&off, tip, named).await;
        let script = |why: &SpendRefusal| matches!(why, SpendRefusal::Script(_));
        let script = matches!(&stream, Verdict::SpendRefused { why, .. } if script(why));
        let refuses = made.refuses(&stream_runs);
        let answer = (stream.is_valid(), script);
        assert_eq!(answer, (!refuses, refuses), "off, {number}: {stream:?}");
        let memory = made.bundle.memory(&off, tip).await;
        let refuses = made.refuses(&memory_runs);
        let answer = (memory == Ok(true), refused_by_script(&memory));
        assert_eq!(answer, (!refuses, refuses), "off, {number}: {memory:?}");
        refused += usize::from(refuses);

        // On: the spend each path leaves is one it runs, its coin's height named.
        let stream = match made.bundle.stream(&on, tip, named).await {
            Verdict::NotJudged {
                txid, input, cause, ..
            } => {
                let left = made.named(&stream_runs, input as usize, |tx| tx.hash() == txid);
                let (spend, expected) = left.expect("a spend the stream runs");
                assert_eq!(cause, expected, "the stream, {number}");
                Some(spend)
            }
            other => {
                assert!(other.is_valid(), "the stream, {number}: {other:?}");
                None
            }
        };
        let memory = match made.bundle.memory(&on, tip).await {
            Err(Error::TransactionNotJudged {
                txid,
                input_index,
                cause,
            }) => {
                let left = made.named(&memory_runs, input_index, |tx| tx.txid() == *txid);
                let (spend, expected) = left.expect("a spend the in-memory path runs");
                assert_eq!(cause, expected, "in memory, {number}");
                Some(spend)
            }
            other => {
                assert_eq!(other, Ok(true), "in memory, {number}");
                None
            }
        };
        let runs = (!stream_runs.is_empty(), !memory_runs.is_empty());
        assert_eq!((stream.is_some(), memory.is_some()), runs, "{number}");
        match (stream, memory) {
            (None, None) => both_take += 1,
            (Some(one), Some(other)) if one == other => both_leave += 1,
            (Some(_), Some(_)) => elsewhere += 1,
            _ => stream_alone += 1,
        }
    }
    println!(
        "{BUNDLES} bundles: {both_take} both take, {both_leave} both leave at one spend; \
         stated: {elsewhere} left at two spends, {stream_alone} the stream alone leaves; \
         {refused} refused by both with the setting off"
    );
    // Every answer and every shape is reached often enough to mean something.
    for reached in [both_take, both_leave, elsewhere, stream_alone, refused] {
        assert!(reached >= BUNDLES / 50, "{reached}");
    }
    for (shape, reached) in SHAPES.iter().zip(shapes) {
        println!("{reached} bundles hold {shape}");
        assert!(reached >= BUNDLES / 50, "{shape}: {reached}");
    }
}
