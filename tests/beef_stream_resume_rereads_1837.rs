//! A cursor taken after a terminal reading that stopped short of a verdict on
//! the bytes (a decline: the caller's memory bound, missing mining context,
//! the verifier's scope or work budget, or a script's resource limit) stands
//! at the boundary before the undecided element, so a resume re-reads that
//! element and reaches the verdict a straight reading reaches, rather than
//! reading past it. The contract `Verdict::is_decline` advertises
//! (supply what was missing or try under a larger budget, then resume) holds
//! for every decline it names, across the synchronous and asynchronous
//! readers. The fixtures are the crate's own writer's; every outpoint is
//! synthetic.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code: a failed unwrap is the test failing

use std::collections::HashMap;
use std::future::Future;

use bsv_rs::primitives::to_hex;
use bsv_rs::script::{LockingScript, Script, UnlockingScript};
use bsv_rs::transaction::beef_stream::{
    AsyncByteSource, BeefStream, ChainTip, Element, Hash32, Headers, SpendRefusal,
    StreamMemoryBudget,
};
use bsv_rs::transaction::{
    AsyncStreamVerifier, Beef, Cursor, MerklePath, MockChainTracker, Progress, StreamVerifier,
    Transaction, TransactionInput, TransactionOutput, Verdict,
};

const HEIGHT: u32 = 800_000;
const PUSHED: usize = 600;
const BUDGET: usize = 1_000; // above the 600-byte push, below its duplicate
const OP_DUP: u8 = 0x76;
const OP_2DROP: u8 = 0x6d;
const OP_0: u8 = 0x00;
const OP_1: u8 = 0x51;

/// The caller's chain view: the active-chain roots it carries and the mining
/// tip it has (none declines the checks that need it).
struct Chain {
    roots: HashMap<u64, Hash32>,
    tip: Option<ChainTip>,
}

impl Headers for Chain {
    fn carries(&self, height: u64, root: &Hash32) -> bool {
        self.roots.get(&height) == Some(root)
    }
    fn mining_tip(&self) -> Option<ChainTip> {
        self.tip
    }
}

fn a_tip() -> ChainTip {
    ChainTip::new(HEIGHT, 1_700_000_000)
        .with_genesis_height(1)
        .with_csv_height(0)
}

fn op_true_output(sats: u64) -> TransactionOutput {
    TransactionOutput::new(sats, LockingScript::from_binary(&[OP_1]).unwrap())
}

/// A transaction proven at `HEIGHT` with two outputs: output 0 locked by
/// `out0_lock`, output 1 by `OP_TRUE`. (`from_coinbase_txid` names the proof;
/// the transaction itself carries an ordinary input, so spending it reaches no
/// coinbase-maturity rule.)
fn proven_parent(out0_lock: &[u8]) -> Transaction {
    let mut parent = Transaction::new();
    let mut phantom = TransactionInput::new("aa".repeat(32).parse().unwrap(), 0);
    phantom.set_unlocking_script(UnlockingScript::new());
    parent.add_input(phantom).unwrap();
    parent
        .add_output(TransactionOutput::new(
            1_000,
            LockingScript::from_binary(out0_lock).unwrap(),
        ))
        .unwrap();
    parent.add_output(op_true_output(1_000)).unwrap();
    parent.merkle_path = Some(MerklePath::from_coinbase_txid(parent.txid(), HEIGHT));
    parent
}

/// A version-2 child spending `parent`'s `vout` with `unlock`, `lock_time` and
/// input `sequence`, paying one `OP_TRUE` output.
fn child(
    parent: &Transaction,
    vout: u32,
    unlock: &[u8],
    lock_time: u32,
    sequence: u32,
) -> Transaction {
    let mut input = TransactionInput::with_source_transaction(parent.clone(), vout);
    input.set_unlocking_script(UnlockingScript::from_binary(unlock).unwrap());
    input.sequence = sequence;
    let mut tx = Transaction::new();
    tx.set_version(2);
    tx.set_lock_time(lock_time);
    tx.add_input(input).unwrap();
    tx.add_output(op_true_output(900)).unwrap();
    tx
}

/// The bundle, the declining transaction merged first so it stands before the
/// valid one: `a` is the transaction a decline stops at, `b` an unrelated valid
/// transaction spending the same parent's other output.
struct Fixture {
    beef: Vec<u8>,
    roots: HashMap<u64, Hash32>,
    declining: Hash32,
}

fn bundle(parent: &Transaction, a: &Transaction, b: &Transaction) -> Fixture {
    let mut beef = Beef::new();
    beef.merge_transaction(a.clone());
    beef.merge_transaction(b.clone());
    let fixture = Fixture {
        beef: beef.to_binary().unwrap(),
        roots: HashMap::from([(u64::from(HEIGHT), parent.hash())]),
        declining: a.hash(),
    };
    // The declining transaction is present and is not the last entry, so a
    // resume that reads past it reaches the valid one and ends.
    let order: Vec<Hash32> = BeefStream::new(fixture.beef.as_slice())
        .filter_map(|e| match e.unwrap() {
            Element::Tx { txid, .. } => Some(txid),
            _ => None,
        })
        .collect();
    let at = order
        .iter()
        .position(|t| *t == fixture.declining)
        .expect("the declining transaction is in the bundle");
    assert!(
        at + 1 < order.len(),
        "it must not be the last entry: {order:?}"
    );
    fixture
}

/// Output 0 duplicates a 600-byte push (so its spend passes a 1000-byte stack
/// budget on the push but not on the duplicate) and leaves `OP_0` (false): a
/// resource decline under the budget, an invalid script without one.
fn resource_fixture() -> Fixture {
    let mut lock0 = Script::new();
    lock0
        .write_opcode(OP_DUP)
        .write_opcode(OP_2DROP)
        .write_opcode(OP_0);
    let parent = proven_parent(&lock0.to_binary());
    let mut unlock = Script::new();
    unlock.write_bin(&[0x5a; PUSHED]);
    let a = child(&parent, 0, &unlock.to_binary(), 0, u32::MAX);
    let b = child(&parent, 1, &[], 0, u32::MAX);
    bundle(&parent, &a, &b)
}

/// Output 0 leaves `OP_0` (false): any positive work budget declines its spend
/// before the script runs; without one the script is invalid.
fn work_fixture() -> Fixture {
    let parent = proven_parent(&[OP_0]);
    let a = child(&parent, 0, &[], 0, u32::MAX);
    let b = child(&parent, 1, &[], 0, u32::MAX);
    bundle(&parent, &a, &b)
}

/// Output 0 is `OP_TRUE`, but the spending transaction is non-final (a future
/// lock time and a non-final sequence): its finality cannot be judged without a
/// mining tip (`Unverifiable`), and under a tip it is refused as non-final.
fn unverifiable_fixture() -> Fixture {
    let parent = proven_parent(&[OP_1]);
    // A future lock time with a non-final sequence (0xFFFFFFFE; `add_input`
    // turns 0 into the final 0xFFFFFFFF).
    let a = child(&parent, 0, &[], 2_000_000, 0xFFFF_FFFE);
    let b = child(&parent, 1, &[], 0, u32::MAX);
    bundle(&parent, &a, &b)
}

fn no_tip(roots: &HashMap<u64, Hash32>) -> Chain {
    Chain {
        roots: roots.clone(),
        tip: None,
    }
}

fn with_tip(roots: &HashMap<u64, Hash32>) -> Chain {
    Chain {
        roots: roots.clone(),
        tip: Some(a_tip()),
    }
}

/// Steps the reader to its terminal verdict, keeping the reader so its cursor
/// can be read.
fn run_to_verdict<R: std::io::Read, H: Headers>(reader: &mut StreamVerifier<R, H>) -> Verdict {
    loop {
        if let Progress::Verdict(v) = reader.step().unwrap() {
            return v;
        }
    }
}

fn cursor_offset(reader_cursor: Cursor) -> (Cursor, usize) {
    let back = Cursor::from_binary(&reader_cursor.to_binary()).unwrap();
    let at = back.offset() as usize;
    (back, at)
}

// ---------------------------------------------------------------------------
// Synchronous reader: a resume after each decline re-reads the element.
// ---------------------------------------------------------------------------

#[test]
fn sync_resume_after_a_resource_decline_re_reads_the_element_1837() {
    let f = resource_fixture();
    let mut reader = StreamVerifier::new(f.beef.as_slice(), no_tip(&f.roots), None);
    reader.set_memory_limit(Some(BUDGET));
    assert!(matches!(
        run_to_verdict(&mut reader),
        Verdict::SpendRefused { ref txid, why: SpendRefusal::Resource(_), .. } if *txid == f.declining
    ));
    let (cursor, at) = cursor_offset(reader.cursor());
    let resumed = StreamVerifier::resume(cursor, &f.beef[at..], with_tip(&f.roots))
        .run()
        .unwrap();
    assert!(!resumed.is_valid(), "{resumed:?}");
}

#[test]
fn sync_resume_after_a_work_decline_re_reads_the_element_1837() {
    let f = work_fixture();
    let mut reader = StreamVerifier::new(f.beef.as_slice(), no_tip(&f.roots), None);
    reader.set_work_limit(Some(0));
    assert!(matches!(
        run_to_verdict(&mut reader),
        Verdict::NotJudged { ref txid, .. } if *txid == f.declining
    ));
    let (cursor, at) = cursor_offset(reader.cursor());
    let mut resumed = StreamVerifier::resume(cursor, &f.beef[at..], with_tip(&f.roots));
    resumed.set_work_limit(None);
    let resumed = resumed.run().unwrap();
    assert!(!resumed.is_valid(), "{resumed:?}");
}

#[test]
fn sync_resume_after_an_unverifiable_reading_re_reads_the_element_1837() {
    let f = unverifiable_fixture();
    let mut reader = StreamVerifier::new(f.beef.as_slice(), no_tip(&f.roots), None);
    assert!(matches!(
        run_to_verdict(&mut reader),
        Verdict::Unverifiable { ref txid, .. } if *txid == f.declining
    ));
    let (cursor, at) = cursor_offset(reader.cursor());
    // The tip the resume supplies answers the check the first reading lacked.
    let resumed = StreamVerifier::resume(cursor, &f.beef[at..], with_tip(&f.roots))
        .run()
        .unwrap();
    assert!(!resumed.is_valid(), "{resumed:?}");
}

// ---------------------------------------------------------------------------
// Controls: the behaviour that must stay as it is.
// ---------------------------------------------------------------------------

#[test]
fn sync_resume_after_a_reader_declined_still_re_reads_the_element_1837() {
    // The reader's own element memory bound (`Verdict::ReaderDeclined`) already
    // rewound before this change; it still does. (The budget is reader state,
    // not cursor state, so the resume reads with the default bound.)
    let f = resource_fixture();
    let mut reader = StreamVerifier::new(f.beef.as_slice(), no_tip(&f.roots), None)
        .with_stream_memory_budget(StreamMemoryBudget::new().with_element_bytes(Some(100)));
    let verdict = run_to_verdict(&mut reader);
    assert!(
        matches!(verdict, Verdict::ReaderDeclined(_)),
        "the reader's element bound declines: {verdict:?}"
    );
    let (cursor, at) = cursor_offset(reader.cursor());
    let resumed = StreamVerifier::resume(cursor, &f.beef[at..], with_tip(&f.roots))
        .run()
        .unwrap();
    assert!(!resumed.is_valid(), "{resumed:?}");
}

#[test]
fn a_non_decline_verdict_keeps_the_decoder_frame_1837() {
    // The cursor rewinds for a decline alone: a verdict on the bytes (an
    // invalid script, not a decline) keeps the decoder's own frame, so the fix
    // does not over-rewind.
    let f = resource_fixture();
    let a_start = BeefStream::new(f.beef.as_slice())
        .find_map(|e| match e.unwrap() {
            Element::Tx { offset, txid, .. } if txid == f.declining => Some(offset),
            _ => None,
        })
        .unwrap();
    let mut reader = StreamVerifier::new(f.beef.as_slice(), no_tip(&f.roots), None);
    // No budget: the declining transaction's script runs and leaves false.
    let verdict = run_to_verdict(&mut reader);
    assert!(
        matches!(
            &verdict,
            Verdict::SpendRefused {
                why: SpendRefusal::Script(_),
                ..
            }
        ),
        "{verdict:?}"
    );
    assert!(!verdict.is_decline(), "a script refusal is not a decline");
    assert!(
        reader.cursor().offset() > a_start,
        "a verdict on the bytes keeps the decoder frame past the element"
    );
}

#[test]
fn the_cursor_rewinds_to_the_declined_element_1837() {
    // The direct witness of the rewind: after each decline the cursor stands at
    // the declined element's own offset, so a resume reads it again.
    for f in [resource_fixture(), work_fixture(), unverifiable_fixture()] {
        let a_start = BeefStream::new(f.beef.as_slice())
            .find_map(|e| match e.unwrap() {
                Element::Tx { offset, txid, .. } if txid == f.declining => Some(offset),
                _ => None,
            })
            .unwrap();
        let mut reader = StreamVerifier::new(f.beef.as_slice(), no_tip(&f.roots), None);
        reader.set_memory_limit(Some(BUDGET));
        reader.set_work_limit(Some(0));
        let verdict = run_to_verdict(&mut reader);
        assert!(verdict.is_decline(), "{verdict:?}");
        assert!(
            reader.cursor().offset() <= a_start,
            "the cursor rewinds to (at or before) the declined element at {a_start}, not past it \
             (it is at {}): {verdict:?}",
            reader.cursor().offset()
        );
    }
}

// ---------------------------------------------------------------------------
// Asynchronous reader: the same, through its own doors.
// ---------------------------------------------------------------------------

struct Chunk(Option<Vec<u8>>);
impl AsyncByteSource for Chunk {
    fn next_chunk(&mut self) -> impl Future<Output = std::io::Result<Option<Vec<u8>>>> {
        std::future::ready(Ok(self.0.take()))
    }
}

fn tracker(tip: Option<ChainTip>, root: &Hash32) -> MockChainTracker {
    let mut t = MockChainTracker::new(HEIGHT).with_mining_tip(tip);
    let mut reversed = *root;
    reversed.reverse();
    t.add_root(HEIGHT, to_hex(&reversed));
    t
}

async fn async_resume(f: &Fixture, budget: Option<usize>, work: Option<u64>) -> Verdict {
    let root = f.roots[&u64::from(HEIGHT)];
    let mut reader = AsyncStreamVerifier::new(None);
    if let Some(b) = budget {
        reader.set_memory_limit(Some(b));
    }
    if let Some(w) = work {
        reader.set_work_limit(Some(w));
    }
    let verdict = reader
        .run(&mut Chunk(Some(f.beef.clone())), &tracker(None, &root))
        .await
        .unwrap();
    assert!(verdict.is_decline(), "first reading declines: {verdict:?}");
    let a_start = BeefStream::new(f.beef.as_slice())
        .find_map(|e| match e.unwrap() {
            Element::Tx { offset, txid, .. } if txid == f.declining => Some(offset as usize),
            _ => None,
        })
        .unwrap();
    assert!(
        (reader.cursor().offset() as usize) <= a_start,
        "the async cursor rewinds to (at or before) the declined element at {a_start}, not past \
         it (it is at {}): {verdict:?}",
        reader.cursor().offset()
    );
    let (cursor, at) = cursor_offset(reader.cursor());
    let mut resumed = AsyncStreamVerifier::resume(cursor);
    resumed.set_memory_limit(None);
    resumed.set_work_limit(None);
    resumed
        .run(
            &mut Chunk(Some(f.beef[at..].to_vec())),
            &tracker(Some(a_tip()), &root),
        )
        .await
        .unwrap()
}

#[tokio::test]
async fn async_resume_after_a_resource_decline_re_reads_the_element_1837() {
    let f = resource_fixture();
    let resumed = async_resume(&f, Some(BUDGET), None).await;
    assert!(!resumed.is_valid(), "{resumed:?}");
}

#[tokio::test]
async fn async_resume_after_a_work_decline_re_reads_the_element_1837() {
    let f = work_fixture();
    let resumed = async_resume(&f, None, Some(0)).await;
    assert!(!resumed.is_valid(), "{resumed:?}");
}

#[tokio::test]
async fn async_resume_after_an_unverifiable_reading_re_reads_the_element_1837() {
    let f = unverifiable_fixture();
    let resumed = async_resume(&f, None, None).await;
    assert!(!resumed.is_valid(), "{resumed:?}");
}
