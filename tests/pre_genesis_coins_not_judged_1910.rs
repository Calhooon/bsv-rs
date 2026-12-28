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
use bsv_rs::script::{LockingScript, NotJudgedCause, UnlockingScript};
use bsv_rs::transaction::beef_stream::ChainTip;
use bsv_rs::transaction::{
    verify_stream_two_pass_with_chain_params, AsyncByteSource, AsyncStreamVerifier, BeefTx,
    MerklePath, MockChainTracker, StreamVerifier, Transaction, TransactionInput, TransactionOutput,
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
