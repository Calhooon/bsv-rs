//! The shapes the readings of the index's door found passing its bound
//! (bsv-rs#91), each a test of the law it broke:
//!
//! - the roots a valid verdict answers are copied once, the caller's copy,
//!   charged before it is made, on both readers (64,512 one-leaf BUMPs, 7,168
//!   of them a txid carried again);
//! - the copy a spend check is judged on is charged before it is made, where
//!   a two-pass reader resumed past a held child releases it (a child of a
//!   4,000,000-byte locking script no first pass wants);
//! - a wake is judged before it is made, with what its step took counted, so
//!   the step's peak never passes the bound it read under and both readers
//!   decide alike (4,000 children held on a txid-only entry, and on a raw
//!   parent read after them);
//! - a decline changes nothing, so a reader resumed from any cursor's bytes,
//!   one taken after the decline among them, decides exactly as a fresh
//!   reader at the same bound (three BUMPs, repeats among them).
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

// --- The copy a spend check is judged on ------------------------------------

/// A child of a 4,000,000-byte locking script no one spends, written before
/// the proven parent it spends.
fn child_of_a_wide_script() -> Vec<u8> {
    let (parent, bump) = proven(1, 800_000);
    let wide = vec![0x51; 4_000_000];
    let child = tx(vec![input(parent.hash(), 0)], 1, 1_000, &wide);
    beef(&[bump], &[Entry::Unproven(child), Entry::Proven(parent, 0)])
}

/// A two-pass reader resumed past the child it holds (its element bound
/// smaller than the child, which it holds by its entry) releases it once
/// the parent is in: the copy of the child's outputs its scripts are judged
/// on is charged before it is made, so no step's heap passes its figure (an
/// uncharged copy once took the heap to twice the figure, the reading
/// answering valid under both bounds).
#[test]
fn a_release_charges_the_copy_its_scripts_are_judged_on_91() {
    let _serial = serial();
    let bytes = child_of_a_wide_script();
    let referenced = referenced_outpoints(bytes.as_slice()).unwrap();
    let mut reader = StreamVerifier::retaining(bytes.as_slice(), every(), None, referenced);
    for _ in 0..2 {
        assert_eq!(
            reader.step().unwrap(),
            Progress::Stepped,
            "the BUMP, the child held"
        );
    }
    let cursor = Cursor::from_binary(&reader.cursor().to_binary()).unwrap();
    drop(reader);
    let rest = &bytes[cursor.offset() as usize..];
    let budget = StreamMemoryBudget::new()
        .with_element_bytes(Some(1_000))
        .with_index_bytes(Some(u64::MAX - 1));
    let mut reader =
        StreamVerifier::resume(cursor, rest, every()).with_stream_memory_budget(budget);
    let mut released = false;
    loop {
        let before = reader.index().held_bytes();
        let (step, rose) = rise(|| reader.step().unwrap());
        let figure = reader.index().held_peak_bytes() - before;
        assert!(
            within(rose, figure),
            "the heap rose {rose}, the figure {figure}"
        );
        released |= figure > 4_000_000;
        if let Progress::Verdict(verdict) = step {
            assert!(verdict.is_valid(), "{verdict:?}");
            break;
        }
    }
    assert!(released, "the release's copy is counted");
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

/// Under each bound one byte below a step's unbounded peak (the first step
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

/// Three BUMPs: 16 txids; 16 of which 4 the first carries; 64 of which 28
/// the first two carry.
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
                // Each cursor of a short reading; of a long one each 500th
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
