//! The shapes the readings of the index's door found passing its bound
//! (bsv-rs#91), each a test of the law it broke:
//!
//! - the roots a valid verdict answers are copied once, the caller's copy,
//!   charged before it is made, on both readers (64,512 one-leaf BUMPs, 7,168
//!   of them a txid carried again);
//! - a budget tightened after a verdict is judged at the next call, which
//!   declines and makes nothing sized by the input (10,000 one-leaf BUMPs);
//! - a wake is judged before it is made, with what its step took counted, so
//!   the step's peak never passes the bound it read under and both readers
//!   decide alike (4,000 children held on a txid-only entry, and on a raw
//!   parent read after them);
//! - a decline changes nothing, so a reader resumed from any cursor's bytes,
//!   one taken after the decline among them, decides exactly as a fresh
//!   reader at the same bound (three BUMPs, repeats among them), and a
//!   declined call leaves the cursor's bytes as they stood (the stream's end,
//!   a transaction's fold, a hold, a release);
//! - a cursor read back decides as its reader whatever the order of calls (a
//!   budget set after unbounded spends of an earlier pass's outpoints), and a
//!   hold needs one figure whatever the process's hash seed.
//!
//! The heap is read by a profiler started for one call: what the call
//! allocated past what it freed of its own blocks is at most [`SLACK`] times
//! what the figure rose by inside it, and [`C`].
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use std::sync::{Mutex, MutexGuard};

use bsv_rs::primitives::Writer;
use bsv_rs::script::{LockingScript, Script, UnlockingScript};
use bsv_rs::transaction::beef_stream::{AsyncByteSource, Hash32, HeadersFn};
use bsv_rs::transaction::{
    referenced_outpoints, AsyncStreamVerifier, ChainTracker, ChainTrackerError, Cursor, MerklePath,
    MerklePathLeaf, Progress, StreamMemoryBudget, StreamVerifier, Transaction, TransactionInput,
    TransactionOutput, Txid, Verdict, BEEF_V2,
};

#[path = "support/heap_peak.rs"]
mod heap_peak;

#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

/// One test at a time: a profiler counts every thread's blocks.
fn serial() -> MutexGuard<'static, ()> {
    static PROFILER: Mutex<()> = Mutex::new(());
    PROFILER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The most a call's heap may pass the figure's rise by, as the sweep's.
const SLACK: f64 = 1.25;
/// The reader's chunk and its few boxes (`docs/CONTRACTS.md`).
const C: u64 = 24 * 1024;

type Every = HeadersFn<fn(u64, &Hash32) -> bool>;

fn every() -> Every {
    let yes: fn(u64, &Hash32) -> bool = |_, _| true;
    HeadersFn(yes)
}

/// A tracker that carries every root.
struct EveryRoot;

#[async_trait::async_trait]
impl ChainTracker for EveryRoot {
    async fn is_valid_root_for_height(&self, _: &str, _: u32) -> Result<bool, ChainTrackerError> {
        Ok(true)
    }
    async fn current_height(&self) -> Result<u32, ChainTrackerError> {
        Ok(900_000)
    }
}

/// A source of `size`-byte chunks.
struct Chunks<'a>(&'a [u8], usize);

impl AsyncByteSource for Chunks<'_> {
    fn next_chunk(
        &mut self,
    ) -> impl std::future::Future<Output = std::io::Result<Option<Vec<u8>>>> {
        let n = self.1.min(self.0.len());
        let (chunk, rest) = self.0.split_at(n);
        self.0 = rest;
        std::future::ready(Ok((!chunk.is_empty()).then(|| chunk.to_vec())))
    }
}

// --- The fixtures, built by this crate's writer -----------------------------

enum Entry {
    Proven(Transaction, u64),
    Unproven(Transaction),
    TxidOnly(Hash32),
}

fn beef(bumps: &[Vec<u8>], entries: &[Entry]) -> Vec<u8> {
    let mut w = Writer::new();
    w.write_u32_le(BEEF_V2);
    w.write_var_int(bumps.len() as u64);
    for bump in bumps {
        w.write_bytes(bump);
    }
    w.write_var_int(entries.len() as u64);
    for entry in entries {
        match entry {
            Entry::Proven(tx, at) => {
                w.write_u8(1);
                w.write_var_int(*at);
                w.write_bytes(&tx.to_binary());
            }
            Entry::Unproven(tx) => {
                w.write_u8(0);
                w.write_bytes(&tx.to_binary());
            }
            Entry::TxidOnly(txid) => {
                w.write_u8(2);
                w.write_bytes(txid);
            }
        }
    }
    w.into_bytes()
}

fn input(txid: Hash32, vout: u32) -> TransactionInput {
    let mut input = TransactionInput::new(Txid::from_wire_bytes(txid), vout);
    let mut script = Script::new();
    script.write_bin(&[0x5a; 8]);
    input.set_unlocking_script(UnlockingScript::from_binary(&script.to_binary()).unwrap());
    input
}

/// A transaction of `inputs` and `outputs` outputs of `value` each, every
/// locking script `lock`.
fn tx(inputs: Vec<TransactionInput>, outputs: usize, value: u64, lock: &[u8]) -> Transaction {
    let mut tx = Transaction::new();
    for input in inputs {
        tx.add_input(input).unwrap();
    }
    for _ in 0..outputs {
        let script = LockingScript::from_binary(lock).unwrap();
        tx.add_output(TransactionOutput::new(value, script))
            .unwrap();
    }
    tx
}

fn phantom(tag: u8, n: u64) -> Hash32 {
    let mut txid = [0u8; 32];
    txid[..8].copy_from_slice(&n.to_le_bytes());
    txid[31] = tag;
    txid
}

/// A locking script an 8-byte push spends.
const SPENDABLE: &[u8] = &[0x75, 0x51];

/// A proven transaction of `outputs` outputs at `height` and its BUMP.
fn proven(outputs: usize, height: u32) -> (Transaction, Vec<u8>) {
    let mut parent = tx(
        vec![input(phantom(0xaa, u64::from(height)), 0)],
        outputs,
        10_000,
        SPENDABLE,
    );
    let path = MerklePath::from_coinbase_txid(parent.txid(), height);
    let bump = path.to_binary().unwrap();
    parent.merkle_path = Some(path);
    (parent, bump)
}

/// A BUMP at `height` whose level 0 carries every txid of `txids`, a whole
/// block of a power of two: no level above it is stored.
fn block_bump(height: u32, txids: &[Hash32]) -> Vec<u8> {
    let levels = txids.len().trailing_zeros() as usize;
    assert!(txids.len().is_power_of_two() && levels > 0);
    let mut path = vec![txids
        .iter()
        .enumerate()
        .map(|(o, t)| MerklePathLeaf::new_txid(o as u64, Txid::from_wire_bytes(*t)))
        .collect::<Vec<_>>()];
    path.extend((1..levels).map(|_| Vec::new()));
    let bump = MerklePath {
        block_height: height,
        path,
    };
    bump.to_binary().unwrap()
}

// --- The readings -------------------------------------------------------------

fn index_budget(limit: u64) -> StreamMemoryBudget {
    StreamMemoryBudget::new().with_index_bytes(Some(limit))
}

/// The verdict of the reader over a `Read` under `budget`, from `cursor`'s
/// bytes when one is given, and the most its index stood at inside any step.
fn sync_reading(
    bytes: &[u8],
    structure: bool,
    budget: &StreamMemoryBudget,
    cursor: Option<Cursor>,
) -> (Verdict, u64) {
    let mut reader = match cursor {
        Some(cursor) => {
            let rest = &bytes[cursor.offset() as usize..];
            StreamVerifier::resume(cursor, rest, every())
        }
        None if structure => StreamVerifier::structure_only(bytes, every(), None),
        None => StreamVerifier::new(bytes, every(), None),
    }
    .with_stream_memory_budget(budget.clone());
    let mut peak = 0;
    loop {
        let step = reader.step().unwrap();
        peak = peak.max(reader.index().held_peak_bytes());
        if let Progress::Verdict(verdict) = step {
            return (verdict, peak);
        }
    }
}

/// The asynchronous reader's verdict under `budget`, in chunks of `size`.
fn async_reading(
    bytes: &[u8],
    structure: bool,
    budget: &StreamMemoryBudget,
    size: usize,
) -> Verdict {
    let reader = if structure {
        AsyncStreamVerifier::structure_only(None)
    } else {
        AsyncStreamVerifier::new(None)
    };
    let mut reader = reader.with_stream_memory_budget(budget.clone());
    futures::executor::block_on(reader.run(&mut Chunks(bytes, size), &EveryRoot)).unwrap()
}

/// The most each step of an unbounded reading held at once.
fn peaks(bytes: &[u8], structure: bool) -> Vec<u64> {
    let mut reader = if structure {
        StreamVerifier::structure_only(bytes, every(), None)
    } else {
        StreamVerifier::new(bytes, every(), None)
    };
    let mut peaks = Vec::new();
    loop {
        let step = reader.step().unwrap();
        peaks.push(reader.index().held_peak_bytes());
        if let Progress::Verdict(verdict) = step {
            assert!(verdict.is_valid(), "{verdict:?}");
            return peaks;
        }
    }
}

/// What `call` allocated past what it freed of its own blocks, read by a
/// profiler started for it alone.
fn rise<T>(call: impl FnOnce() -> T) -> (T, u64) {
    let profiler = dhat::Profiler::builder().testing().build();
    let answer = call();
    let stats = dhat::HeapStats::get();
    drop(profiler);
    (answer, stats.max_bytes as u64)
}

/// The heap a call rose by against what its figure rose by inside it.
fn within(rise: u64, figure_rise: u64) -> bool {
    rise as f64 <= SLACK * figure_rise as f64 + C as f64
}

// --- The roots a verdict answers ---------------------------------------------

/// 64,512 one-leaf BUMPs, 7,168 of them a txid carried again, and no
/// transaction: the verdict's roots are the BUMPs'.
fn many_bumps() -> Vec<u8> {
    let bumps: Vec<Vec<u8>> = (0..64_512u64)
        .map(|i| {
            let txid = phantom(0x01, if i < 57_344 { i } else { i - 57_344 });
            MerklePath::from_coinbase_txid(Txid::from_wire_bytes(txid), 800_000 + i as u32)
                .to_binary()
                .unwrap()
        })
        .collect();
    beef(&bumps, &[])
}

/// The step that answers a valid verdict copies its roots once, for the
/// caller, charged before it is made: the reader keeps none, and a verdict
/// answered again is copied again, judged again; on both readers (a kept
/// copy beside the answered one once doubled the roots past the figure).
#[test]
fn the_roots_a_verdict_answers_are_copied_once_and_charged_91() {
    let _serial = serial();
    let bytes = many_bumps();
    let n = peaks(&bytes, true).len();
    let budget = index_budget(u64::MAX - 1);
    let mut reader = StreamVerifier::structure_only(bytes.as_slice(), every(), None)
        .with_stream_memory_budget(budget.clone());
    for _ in 1..n {
        assert_eq!(reader.step().unwrap(), Progress::Stepped);
    }
    for call in ["the verdict", "the verdict again"] {
        let before = reader.index().held_bytes();
        let ((), rose) = rise(|| {
            let step = reader.step().unwrap();
            assert!(
                matches!(&step, Progress::Verdict(v) if v.is_valid()),
                "{step:?}"
            );
        });
        let figure = reader.index().held_peak_bytes() - before;
        assert!(
            within(rose, figure),
            "{call}: the heap rose {rose}, the figure {figure}"
        );
        assert_eq!(
            reader.index().held_bytes(),
            before,
            "{call}: the copy left with it"
        );
    }

    // The asynchronous reader: the whole run under one profiler, the bytes
    // its own (one chunk), against the most its figure stood at.
    let (verdict, rose) = rise(|| async_reading(&bytes, true, &budget, bytes.len()));
    assert!(verdict.is_valid(), "{verdict:?}");
    let (_, peak) = sync_reading(&bytes, true, &budget, None);
    assert!(
        within(rose, peak + bytes.len() as u64),
        "async: the heap rose {rose}, the figure {peak} beside the chunk"
    );
}

// --- A budget tightened after a verdict -------------------------------------

/// `n` one-leaf BUMPs and no transaction.
fn one_leaf_bumps(n: u64) -> Vec<u8> {
    let bumps: Vec<Vec<u8>> = (0..n)
        .map(|i| {
            let txid = Txid::from_wire_bytes(phantom(0x04, i));
            MerklePath::from_coinbase_txid(txid, 800_000 + i as u32)
                .to_binary()
                .unwrap()
        })
        .collect();
    beef(&bumps, &[])
}

/// A verdict is kept; a budget set after it is judged at the next call, as
/// one set between two steps is: tightened below what the answer's copy of
/// the roots needs beside the index, the call answers the decline and makes
/// nothing sized by the input; loosened again, the kept verdict is answered
/// whole. On both readers (the verdict was once answered under the budget
/// it was reached under, copying 10,000 roots past a bound of 100).
#[test]
fn a_budget_tightened_after_a_verdict_is_judged_at_the_next_call_91() {
    let _serial = serial();
    let bytes = one_leaf_bumps(10_000);
    let tight = index_budget(100);
    let declined = |verdict: &Verdict, how: &str| {
        let Verdict::ReaderDeclined(decline) = verdict else {
            panic!("{how}: {verdict:?}");
        };
        assert_eq!(decline.limit, 100, "{how}");
        assert!(decline.needed > 400_000, "{how}: {decline:?}");
    };
    // Each reading is of a reader of its own, so the call after the budget is
    // set is read each time, and answers the most its two calls made.
    let mut valid = None;
    let sync = heap_peak::least_within(4_095, || {
        let mut reader = StreamVerifier::structure_only(bytes.as_slice(), every(), None);
        let kept = loop {
            if let Progress::Verdict(verdict) = reader.step().unwrap() {
                break verdict;
            }
        };
        assert!(kept.is_valid(), "{kept:?}");
        let mut reader = reader.with_stream_memory_budget(tight.clone());
        let made = ["sync", "sync again"].map(|call| {
            let (step, rose) = rise(|| reader.step().unwrap());
            let Progress::Verdict(verdict) = step else {
                panic!("{call}: {step:?}");
            };
            declined(&verdict, call);
            rose
        });
        let mut reader = reader.with_stream_memory_budget(StreamMemoryBudget::new());
        assert_eq!(reader.step().unwrap(), Progress::Verdict(kept.clone()));
        valid = Some(kept);
        made[0].max(made[1])
    });
    assert!(sync < 4_096, "sync: a call made {sync} bytes");
    let valid = valid.unwrap();

    let made = heap_peak::least_within(4_095, || {
        let mut reader = AsyncStreamVerifier::structure_only(None);
        let first = futures::executor::block_on(reader.run(&mut Chunks(&bytes, 4_096), &EveryRoot));
        assert_eq!(first.unwrap(), valid);
        let mut reader = reader.with_stream_memory_budget(tight.clone());
        let made = ["async", "async again"].map(|call| {
            let (verdict, rose) = rise(|| {
                futures::executor::block_on(reader.run(&mut Chunks(&[], 1), &EveryRoot)).unwrap()
            });
            declined(&verdict, call);
            rose
        });
        let mut reader = reader.with_stream_memory_budget(StreamMemoryBudget::new());
        let again = futures::executor::block_on(reader.run(&mut Chunks(&[], 1), &EveryRoot));
        assert_eq!(again.unwrap(), valid);
        made[0].max(made[1])
    });
    assert!(made < 4_096, "async: a call made {made} bytes");
}

// --- A declined call changes nothing ----------------------------------------

/// 101 one-leaf BUMPs and a proven transaction last: the end's copy of the
/// roots is what passes a bound just above what the index holds.
fn bumps_then_a_proven_subject() -> Vec<u8> {
    let (subject, bump) = proven(1, 799_999);
    let mut bumps: Vec<Vec<u8>> = (0..101u64)
        .map(|i| {
            let txid = Txid::from_wire_bytes(phantom(0x05, i));
            MerklePath::from_coinbase_txid(txid, 800_000 + i as u32)
                .to_binary()
                .unwrap()
        })
        .collect();
    bumps.push(bump);
    beef(&bumps, &[Entry::Proven(subject, 101)])
}

/// Under every bound one byte below a step's unbounded peak, and just above
/// what the index holds at the end, the call that declines leaves the
/// cursor's bytes as they stood before it, and a call after it declines the
/// same with the same bytes; on the asynchronous reader resumed from the
/// cursor before that call too. (The decline at the stream's end once came
/// after the walk had counted its work, and a fresh decline of a transaction
/// once added a pending record to the cursor.)
#[test]
fn a_declined_call_changes_no_cursor_byte_91() {
    let _serial = serial();
    for (name, bytes, structure) in [
        (
            "BUMPs, then a proven subject",
            bumps_then_a_proven_subject(),
            true,
        ),
        ("txid-only wake", children_before(true, 64), true),
        ("raw parent wake", children_before(false, 64), false),
    ] {
        let peaks = peaks(&bytes, structure);
        let at_end = {
            let mut reader = StreamVerifier::structure_only(bytes.as_slice(), every(), None);
            while !matches!(reader.step().unwrap(), Progress::Verdict(_)) {}
            reader.index().held_bytes()
        };
        let mut limits: Vec<u64> = peaks.iter().map(|p| p - 1).collect();
        limits.extend([at_end, at_end + 1, at_end + 64]);
        limits.sort_unstable();
        limits.dedup();
        let mut declines = 0;
        for limit in limits {
            let budget = index_budget(limit);
            let mut reader = if structure {
                StreamVerifier::structure_only(bytes.as_slice(), every(), None)
            } else {
                StreamVerifier::new(bytes.as_slice(), every(), None)
            }
            .with_stream_memory_budget(budget.clone());
            let (verdict, before) = loop {
                let before = reader.cursor().to_binary();
                if let Progress::Verdict(verdict) = reader.step().unwrap() {
                    break (verdict, before);
                }
            };
            if !matches!(verdict, Verdict::ReaderDeclined(_)) {
                continue;
            }
            declines += 1;
            let how = format!("{name}: under {limit}");
            assert_eq!(reader.cursor().to_binary(), before, "{how}: sync");
            assert_eq!(
                reader.step().unwrap(),
                Progress::Verdict(verdict.clone()),
                "{how}: sync again"
            );
            assert_eq!(reader.cursor().to_binary(), before, "{how}: sync again");

            let cursor = Cursor::from_binary(&before).unwrap();
            let rest = &bytes[cursor.offset() as usize..];
            let mut reader = AsyncStreamVerifier::resume(cursor).with_stream_memory_budget(budget);
            for call in ["async", "async again"] {
                let answer =
                    futures::executor::block_on(reader.run(&mut Chunks(rest, 7), &EveryRoot));
                assert_eq!(answer.unwrap(), verdict, "{how}: {call}");
                assert_eq!(reader.cursor().to_binary(), before, "{how}: {call}");
            }
        }
        assert!(declines > 2, "{name}: {declines} declines");
    }
}

// --- A cursor read back decides as its reader -----------------------------

/// A proven parent of 16 outputs, a child spending ten of them, a child
/// spending the other six: an earlier pass wants all sixteen.
fn two_children_of_sixteen() -> Vec<u8> {
    let (parent, bump) = proven(16, 800_000);
    let p = parent.hash();
    let first = tx((0..10).map(|v| input(p, v)).collect(), 1, 1_000, SPENDABLE);
    let second = tx((10..16).map(|v| input(p, v)).collect(), 1, 1_000, SPENDABLE);
    beef(
        &[bump],
        &[
            Entry::Proven(parent, 0),
            Entry::Unproven(first),
            Entry::Unproven(second),
        ],
    )
}

/// A reader of two passes stepped with no budget past the child that spends
/// ten of the outpoints it wants, then given a budget, decides under every
/// bound from nothing to past its peak as a reader resumed from its cursor's
/// bytes under the same budget decides (its set of outpoints wanted once kept
/// the room of sixteen with no budget, where one read back takes the room of
/// six, and the two declined at different bounds).
#[test]
fn a_budget_set_after_unbounded_spends_resumes_read_back_as_its_reader_91() {
    let _serial = serial();
    let bytes = two_children_of_sixteen();
    let referenced = || referenced_outpoints(bytes.as_slice()).unwrap();
    let stepped = || {
        let mut reader = StreamVerifier::retaining(bytes.as_slice(), every(), None, referenced());
        for _ in 0..3 {
            assert_eq!(reader.step().unwrap(), Progress::Stepped);
        }
        reader
    };
    let peak = stepped().index().held_bytes() * 2 + 4_096;
    let mut both = [0usize; 2];
    for limit in 0..=peak {
        let budget = index_budget(limit);
        let reader = stepped();
        let cursor = Cursor::from_binary(&reader.cursor().to_binary()).unwrap();
        let rest = &bytes[cursor.offset() as usize..];
        let mut reader = reader.with_stream_memory_budget(budget.clone());
        let mut back =
            StreamVerifier::resume(cursor, rest, every()).with_stream_memory_budget(budget);
        let decide = |reader: &mut StreamVerifier<&[u8], Every>| loop {
            if let Progress::Verdict(verdict) = reader.step().unwrap() {
                break verdict;
            }
        };
        let (own, read_back) = (decide(&mut reader), decide(&mut back));
        assert_eq!(read_back, own, "under {limit}");
        both[usize::from(own.is_valid())] += 1;
    }
    assert!(both[0] > 0 && both[1] > 0, "{both:?}");
}

/// The process's hash seed a child of this test prints its figure under.
const SEED_CHILD: &str = "BSV_RS_DOOR_SHAPES_SEED_CHILD_91";

/// 64 children held on `A`, one on `D`, then a child on `A`, `D` and five
/// more, none of them read: under every bound from what the index holds
/// before the last child to past its hold's peak, read back from one cursor,
/// the figures the declines need are the same in every process, whatever the
/// hash seed (they once moved by 512 bytes with the order a hashed set read
/// the waits in).
#[test]
fn a_hold_needs_one_figure_whatever_the_hash_seed_91() {
    let _serial = serial();
    if std::env::var_os(SEED_CHILD).is_some() {
        let a = phantom(0x06, 0);
        let d = phantom(0x06, 1);
        let (anchor, bump) = proven(1, 800_000);
        let mut entries = vec![Entry::Proven(anchor, 0)];
        entries.extend((0..64).map(|v| Entry::Unproven(tx(vec![input(a, v)], 1, 1, SPENDABLE))));
        entries.push(Entry::Unproven(tx(vec![input(d, 0)], 1, 1, SPENDABLE)));
        let mut last = vec![input(a, 64), input(d, 1)];
        last.extend((2..7).map(|i| input(phantom(0x06, i), 0)));
        entries.push(Entry::Unproven(tx(last, 1, 1, SPENDABLE)));
        let bytes = beef(&[bump], &entries);
        let mut reader = StreamVerifier::structure_only(bytes.as_slice(), every(), None);
        while reader.index().deferred().0 < 65 {
            assert_eq!(reader.step().unwrap(), Progress::Stepped);
        }
        let held = reader.index().held_bytes();
        let cursor = reader.cursor().to_binary();
        // Every bound from what the index holds to past the hold's peak: the
        // figure each declines needing.
        let mut needed = Vec::new();
        for limit in (held..held + 40_000).step_by(8) {
            let cursor = Cursor::from_binary(&cursor).unwrap();
            let rest = &bytes[cursor.offset() as usize..];
            let mut reader = StreamVerifier::resume(cursor, rest, every())
                .with_stream_memory_budget(index_budget(limit));
            if let Progress::Verdict(Verdict::ReaderDeclined(decline)) = reader.step().unwrap() {
                needed.push(decline.needed);
            }
        }
        assert!(needed.len() > 100, "{}", needed.len());
        println!("NEEDED {needed:?}");
        return;
    }
    let child = || {
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .env(SEED_CHILD, "1")
            .args([
                "--exact",
                "a_hold_needs_one_figure_whatever_the_hash_seed_91",
                "--nocapture",
            ])
            .output()
            .unwrap();
        let stdout = String::from_utf8(out.stdout).unwrap();
        let line = stdout.lines().find(|l| l.starts_with("NEEDED "));
        line.unwrap_or_else(|| panic!("{stdout}")).to_string()
    };
    let first = child();
    for _ in 1..16 {
        assert_eq!(child(), first);
    }
}

// --- The wakes ------------------------------------------------------------

/// `n` children held on `P`, then `P`: a txid-only entry a second BUMP
/// proves (`txid_only`), else a raw parent of 4,000 outputs read after them.
fn children_before(txid_only: bool, n: u32) -> Vec<u8> {
    let (anchor, first) = proven(1, 800_000);
    let (parent, second) = proven(n as usize, 800_001);
    let p = parent.hash();
    let mut entries = vec![Entry::Proven(anchor, 0)];
    entries.extend((0..n).map(|v| Entry::Unproven(tx(vec![input(p, v)], 1, 1, SPENDABLE))));
    entries.push(if txid_only {
        Entry::TxidOnly(p)
    } else {
        Entry::Proven(parent, 1)
    });
    beef(&[first, second], &entries)
}

/// Under each bound one byte below a step's unbounded peak (the opening step
/// to stand above every step before it), the reading declines at that step,
/// no step's peak passes the bound, and both readers answer alike: the wake
/// of 4,000 children is judged with the step that makes it (it once grew the
/// ready set past the bound, by 172,868 bytes, and the asynchronous reader
/// answered valid where the other declined).
#[test]
fn a_wake_is_judged_with_its_step_and_both_readers_agree_91() {
    let _serial = serial();
    for (txid_only, structure) in [(true, true), (false, true), (false, false)] {
        let bytes = children_before(txid_only, 4_000);
        let peaks = peaks(&bytes, structure);
        let mut judged = 0;
        let mut before = 0;
        for (step, peak) in peaks.iter().enumerate() {
            // The holds raise the peak a little at a time: judged at each
            // 500th, and wherever the peak leaps (a table's doubling, the
            // wake of the 4,000).
            let (above, leap) = (*peak > before, peak.saturating_sub(before) > 4_096);
            before = before.max(*peak);
            if !above || !(leap || step.is_multiple_of(500)) {
                continue;
            }
            let budget = index_budget(peak - 1);
            let (verdict, most) = sync_reading(&bytes, structure, &budget, None);
            let name = format!("txid-only {txid_only}, structure {structure}, step {step}");
            assert!(most < *peak, "{name}: held {most} under {}", peak - 1);
            let Verdict::ReaderDeclined(decline) = &verdict else {
                panic!("{name}: {verdict:?}");
            };
            assert_eq!(decline.needed, *peak, "{name}");
            for size in [9, bytes.len()] {
                assert_eq!(
                    async_reading(&bytes, structure, &budget, size),
                    verdict,
                    "{name}"
                );
            }
            judged += 1;
        }
        assert!(judged > 3, "{judged}");
    }
}

// --- A decline changes nothing ---------------------------------------------

/// Three BUMPs: 16 txids; 16 of which 4 the opening one carries; 64 of which 28
/// the opening two carry.
fn three_bumps() -> Vec<u8> {
    let first: Vec<Hash32> = (0..16).map(|i| phantom(0x03, i)).collect();
    let mut second: Vec<Hash32> = (100..112).map(|i| phantom(0x03, i)).collect();
    second.extend(first.iter().take(4));
    let mut third: Vec<Hash32> = (200..228).map(|i| phantom(0x03, i)).collect();
    third.extend(first.iter().chain(&second[..12]).take(36));
    third.extend((0..8).map(|i| phantom(0x03, 300 + i)));
    third.truncate(64);
    let bumps = [
        block_bump(800_000, &first),
        block_bump(800_001, &second),
        block_bump(800_002, &third),
    ];
    beef(&bumps, &[])
}

/// Under every bound from nothing to past the most a reading holds, a
/// reader resumed from each cursor's bytes (the one taken after a decline
/// among them, its budget set again) answers what a fresh reader answers at
/// that bound, the same decline with the same figure: a declined fold is
/// decided before any table changes, and every table ends a step at the room
/// a cursor read back gives it (a declined BUMP once left its tables grown,
/// and the resumed reader declined at another figure, or where the fresh one
/// read on).
#[test]
fn a_decline_changes_nothing_and_a_resumed_reader_decides_as_a_fresh_one_91() {
    let _serial = serial();
    for (name, bytes, structure) in [
        ("three BUMPs", three_bumps(), true),
        ("txid-only wake", children_before(true, 600), true),
        ("raw parent wake", children_before(false, 600), false),
    ] {
        let peaks = peaks(&bytes, structure);
        let most = *peaks.iter().max().unwrap();
        // Every step's peak and one byte below it, and a spread between.
        let mut limits: Vec<u64> = peaks.iter().flat_map(|p| [p - 1, *p]).collect();
        limits.extend((0..=40).map(|i| most / 40 * i));
        limits.sort_unstable();
        limits.dedup();
        // The shapes of 4,000 children: their last steps, where the wakes are.
        let tail = peaks.len().saturating_sub(4);
        let spread = (most / 40).max(1);
        limits.retain(|l| {
            peaks.len() < 100
                || peaks[tail..].iter().any(|p| p.abs_diff(*l) <= 1)
                || l.is_multiple_of(spread)
        });
        let mut declines = 0;
        for limit in limits {
            let budget = index_budget(limit);
            let (fresh, _) = sync_reading(&bytes, structure, &budget, None);
            declines += usize::from(matches!(fresh, Verdict::ReaderDeclined(_)));
            let mut reader = if structure {
                StreamVerifier::structure_only(bytes.as_slice(), every(), None)
            } else {
                StreamVerifier::new(bytes.as_slice(), every(), None)
            }
            .with_stream_memory_budget(budget.clone());
            let mut steps = 0usize;
            loop {
                let step = reader.step().unwrap();
                steps += 1;
                // Each cursor of a short reading; of a long one each 200th
                // and those of its last steps, where its wakes are.
                let ended = matches!(step, Progress::Verdict(_));
                if peaks.len() < 100
                    || steps.is_multiple_of(200)
                    || steps + 4 >= peaks.len()
                    || ended
                {
                    // The cursor as the reader hands it, and read back.
                    let cursor = reader.cursor();
                    let back = Cursor::from_binary(&cursor.to_binary()).unwrap();
                    let at = cursor.offset();
                    for (how, cursor) in [("in memory", cursor), ("read back", back)] {
                        let (resumed, _) = sync_reading(&bytes, structure, &budget, Some(cursor));
                        assert_eq!(
                            resumed, fresh,
                            "{name}: under {limit}, resumed {how} at {at}"
                        );
                    }
                }
                if let Progress::Verdict(verdict) = step {
                    assert_eq!(verdict, fresh, "{name}: under {limit}");
                    break;
                }
            }
        }
        assert!(declines > 10, "{name}: {declines} declines");
    }
}
