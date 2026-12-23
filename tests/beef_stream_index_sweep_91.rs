//! The index's heap against the bytes it says it asked for and holds
//! (bsv-rs#91), swept at the return of every public call, on both readers
//! and the bare element stream, over the three corpora of the stream's fuzz
//! targets, a seeded matrix of generated shapes and the shapes the reads
//! named, each read in every mode, with a subject and with none, under a
//! budget unset, set (the element bound beside it), zero, tightened in the
//! middle of the reading to what the index holds and to half of it, and on
//! a reader resumed from its cursor's bytes (`StreamVerifier::resume` and
//! `AsyncStreamVerifier::resume`); after the verdict, a budget tightened to
//! 100 bytes and one set loose again, a call after each.
//!
//! The figure is [`BeefIndex::held_bytes`] after a call. The heap a reader
//! holds after a call is at most [`SLACK`] times the figure and [`C`], beside
//! the element a pause or a decline left in hand (the element's, which
//! `element_bytes` bounds); a bare element stream holds at most [`C`] after
//! each element. Inside a call nothing is judged: a spend check's own memory
//! is the interpreter's (`docs/CONTRACTS.md`). Each fixture is built by this
//! crate's own writer before the profiler starts.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use std::sync::{Mutex, MutexGuard};

use bsv_rs::primitives::Writer;
use bsv_rs::script::{LockingScript, Script, UnlockingScript};
use bsv_rs::transaction::beef_stream::{AsyncByteSource, Hash32, HeadersFn, Referenced};
use bsv_rs::transaction::{
    referenced_outpoints, AsyncStreamVerifier, BeefIndex, BeefStream, ChainTracker,
    ChainTrackerError, Cursor, MerklePath, Progress, StreamMemoryBudget, StreamVerifier, Timed,
    Transaction, TransactionInput, TransactionOutput, Txid, BEEF_V2,
};

#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

fn serial() -> MutexGuard<'static, ()> {
    static PROFILER: Mutex<()> = Mutex::new(());
    PROFILER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The most the heap may be over the figure: the allocator's rounding of a
/// block to its size class, and a hashed table's bytes for its room, which
/// the figure reads from the table's capacity by the layout the table's
/// crate gives it, rounded down to a whole group of control bytes.
const SLACK: f64 = 1.25;
/// What the reader holds that is no function of the counts: the stream's chunk
/// of 16,384 bytes and the reader's few boxes (`docs/CONTRACTS.md`).
const C: u64 = 24 * 1024;

type Every = HeadersFn<fn(u64, &Hash32) -> bool>;

fn every() -> Every {
    let yes: fn(u64, &Hash32) -> bool = |_, _| true;
    HeadersFn(yes)
}

/// A tracker that carries every root and knows no tip.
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

/// A tracker that carries every root and fails, retryably, at every third
/// question: the reading is driven again from where it paused.
struct Flaky(std::sync::atomic::AtomicU64);

#[async_trait::async_trait]
impl ChainTracker for Flaky {
    async fn is_valid_root_for_height(&self, _: &str, _: u32) -> Result<bool, ChainTrackerError> {
        if self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst) % 3 == 2 {
            return Err(ChainTrackerError::NetworkError("a pause".into()));
        }
        Ok(true)
    }
    async fn current_height(&self) -> Result<u32, ChainTrackerError> {
        Ok(900_000)
    }
}

// --- The fixtures -----------------------------------------------------------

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

fn lock(empty: bool) -> LockingScript {
    let bytes: &[u8] = if empty { &[] } else { &[0x75, 0x51] };
    LockingScript::from_binary(bytes).unwrap()
}

fn input(txid: Hash32, vout: u32, empty: bool) -> TransactionInput {
    let mut input = TransactionInput::new(Txid::from_wire_bytes(txid), vout);
    let unlock = if empty {
        UnlockingScript::new()
    } else {
        let mut script = Script::new();
        script.write_bin(&[0x5a; 8]);
        UnlockingScript::from_binary(&script.to_binary()).unwrap()
    };
    input.set_unlocking_script(unlock);
    input
}

fn tx(inputs: Vec<TransactionInput>, outputs: usize, value: u64, empty: bool) -> Transaction {
    let mut tx = Transaction::new();
    for input in inputs {
        tx.add_input(input).unwrap();
    }
    for _ in 0..outputs {
        tx.add_output(TransactionOutput::new(value, lock(empty)))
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

/// A proven transaction of `outputs` outputs at `height` and its BUMP.
fn proven(outputs: usize, height: u32, empty: bool) -> (Transaction, Vec<u8>) {
    let mut parent = tx(
        vec![input(phantom(0xaa, u64::from(height)), 0, true)],
        outputs,
        10_000,
        empty,
    );
    let path = MerklePath::from_coinbase_txid(parent.txid(), height);
    let bump = path.to_binary().unwrap();
    parent.merkle_path = Some(path);
    (parent, bump)
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Mode {
    Spends,
    Structure,
    TwoPass,
}

#[derive(Clone, Copy, Debug)]
enum Plan {
    Unset,
    Set,
    Zero,
    /// A bound no reading reaches, tightened half way to the figure then held.
    Tightened,
    /// Read half way with none, the cursor's bytes read back, resumed under
    /// a bound no reading reaches.
    Resumed,
    /// Read half way with none, then a bound of half what the index holds.
    Halved,
}

const PLANS: [Plan; 6] = [
    Plan::Unset,
    Plan::Set,
    Plan::Zero,
    Plan::Tightened,
    Plan::Resumed,
    Plan::Halved,
];

const GENEROUS: u64 = u64::MAX - 1;

struct Case {
    name: String,
    bytes: Vec<u8>,
    subject: Option<Hash32>,
    mode: Mode,
    plan: Plan,
    /// The earlier pass's answer, the caller's, read before any profiler.
    referenced: Option<Referenced>,
}

/// A small generator, the same answers for the same seed.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
}

/// A generated BEEF: proven parents, unproven transactions spending earlier
/// outputs, a repeat now and then, written parents ahead, children ahead or
/// shuffled; with the last unproven transaction's txid for a subject.
fn generated(seed: u64) -> (Vec<u8>, Option<Hash32>) {
    let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
    let empty = rng.below(2) == 0;
    let mut bumps = Vec::new();
    let mut proven_entries = Vec::new();
    let mut unspent: Vec<(Hash32, u32)> = Vec::new();
    for p in 0..=rng.below(3) {
        let outputs = [1usize, 3, 40, 600][rng.below(4) as usize];
        let (parent, bump) = proven(outputs, 800_000 + p as u32, empty);
        let txid = parent.hash();
        unspent.extend((0..outputs as u32).map(|v| (txid, v)));
        proven_entries.push(Entry::Proven(parent, p));
        bumps.push(bump);
    }
    let mut unproven = Vec::new();
    // One seed in eight is wide enough that the tables of transactions, of
    // waits and of the ready set double past their least rooms, and the set
    // of wanted outpoints settles as it drains.
    let most = if seed % 8 == 7 { 120 } else { 40 };
    for _ in 0..rng.below(most) {
        if unspent.is_empty() {
            break;
        }
        let n = 1 + rng.below(unspent.len().min(30) as u64) as usize;
        let inputs = (0..n)
            .map(|_| {
                let (txid, vout) = unspent.swap_remove(rng.below(unspent.len() as u64) as usize);
                input(txid, vout, empty)
            })
            .collect::<Vec<_>>();
        let outputs = 1 + rng.below(5) as usize;
        let t = tx(inputs, outputs, 1, empty);
        unspent.extend((0..outputs as u32).map(|v| (t.hash(), v)));
        if unspent.is_empty() {
            break;
        }
        unproven.push(t);
    }
    if !unproven.is_empty() && rng.below(3) == 0 {
        let again = unproven[rng.below(unproven.len() as u64) as usize].clone();
        unproven.push(again);
    }
    let subject = unproven.last().map(Transaction::hash);
    match rng.below(3) {
        0 => {}
        1 => unproven.reverse(),
        _ => {
            for i in (1..unproven.len()).rev() {
                unproven.swap(i, rng.below(i as u64 + 1) as usize);
            }
        }
    }
    let mut entries = proven_entries;
    entries.extend(unproven.into_iter().map(Entry::Unproven));
    (beef(&bumps, &entries), subject)
}

/// The shapes the reads found the index's figure missed: a set of wanted
/// outpoints doubled by a repeated child, an output table built and dropped
/// when no output is kept, and the atomic walk's work list.
fn named() -> Vec<(String, Vec<u8>, Option<Hash32>, Mode)> {
    let mut shapes = Vec::new();
    // A proven parent of 19,116 outputs and a child spending them all, twice.
    let n = 19_116;
    let (parent, bump) = proven(n, 800_000, false);
    let p = parent.hash();
    let wide = tx(
        (0..n as u32).map(|v| input(p, v, false)).collect(),
        1,
        1_000,
        false,
    );
    shapes.push((
        "a child of 19,116 inputs given twice".into(),
        beef(
            &[bump],
            &[
                Entry::Proven(parent, 0),
                Entry::Unproven(wide.clone()),
                Entry::Unproven(wide),
            ],
        ),
        None,
        Mode::TwoPass,
    ));
    // A proven transaction of 65,536 outputs no earlier pass names.
    let (parent, bump) = proven(65_536, 800_000, true);
    shapes.push((
        "65,536 outputs, none wanted".into(),
        beef(&[bump], &[Entry::Proven(parent, 0)]),
        None,
        Mode::TwoPass,
    ));
    // A subject of 60,000 inputs on one proven parent: the walk's work list.
    let n = 60_000;
    let (parent, bump) = proven(n, 800_000, true);
    let p = parent.hash();
    let wide = tx(
        (0..n as u32).map(|v| input(p, v, true)).collect(),
        1,
        1,
        true,
    );
    let subject = wide.hash();
    named_by_the_door_reads(&mut shapes);
    shapes.push((
        "a subject of 60,000 inputs".into(),
        beef(&[bump], &[Entry::Proven(parent, 0), Entry::Unproven(wide)]),
        Some(subject),
        Mode::Structure,
    ));
    wide_scripts(&mut shapes);
    shapes
}

/// The spend check's own memory, gone when the step returns: a parent of a
/// 500,000-byte locking script of `OP_NOP`s and a child of 100 bytes that
/// spends it, read in order; and a child of a 1,000,000-byte unlocking
/// script held before its parent.
fn wide_scripts(shapes: &mut Vec<(String, Vec<u8>, Option<Hash32>, Mode)>) {
    let mut nops = vec![0x61; 500_000];
    nops.push(0x51);
    let mut parent = tx(vec![input(phantom(0xab, 0), 0, false)], 0, 1, false);
    parent
        .add_output(TransactionOutput::new(
            10_000,
            LockingScript::from_binary(&nops).unwrap(),
        ))
        .unwrap();
    let path = MerklePath::from_coinbase_txid(parent.txid(), 800_000);
    let bump = path.to_binary().unwrap();
    parent.merkle_path = Some(path);
    let child = tx(vec![input(parent.hash(), 0, false)], 1, 1_000, false);
    shapes.push((
        "a parent of a 500,000-byte locking script, then its child".into(),
        beef(&[bump], &[Entry::Proven(parent, 0), Entry::Unproven(child)]),
        None,
        Mode::Spends,
    ));
    let (parent, bump) = proven(1, 800_000, false);
    let mut wide = TransactionInput::new(Txid::from_wire_bytes(parent.hash()), 0);
    let mut unlock = Script::new();
    unlock.write_bin(&vec![0x5a; 1_000_000]);
    wide.set_unlocking_script(UnlockingScript::from_binary(&unlock.to_binary()).unwrap());
    let child = tx(vec![wide], 1, 1_000, false);
    shapes.push((
        "a child of a 1,000,000-byte unlocking script before its parent".into(),
        beef(&[bump], &[Entry::Unproven(child), Entry::Proven(parent, 0)]),
        None,
        Mode::Spends,
    ));
}

/// A BUMP at `height` whose level 0 carries every txid of `txids`, a whole
/// block of a power of two: no level above it is stored.
fn block_bump(height: u32, txids: &[Hash32]) -> Vec<u8> {
    let levels = txids.len().trailing_zeros() as usize;
    let mut path = vec![txids
        .iter()
        .enumerate()
        .map(|(o, t)| {
            bsv_rs::transaction::MerklePathLeaf::new_txid(o as u64, Txid::from_wire_bytes(*t))
        })
        .collect::<Vec<_>>()];
    path.extend((1..levels).map(|_| Vec::new()));
    MerklePath {
        block_height: height,
        path,
    }
    .to_binary()
    .unwrap()
}

/// The shapes the readings of the door found passing it (#91), each at a
/// scale the sweep reads in every plan: the roots a verdict answers over
/// many BUMPs, a two-pass release of a child of a wide script, a wake of
/// many held children by a txid-only entry and by a raw parent read after
/// them, and a decline among three BUMPs with repeats.
fn named_by_the_door_reads(shapes: &mut Vec<(String, Vec<u8>, Option<Hash32>, Mode)>) {
    let bumps: Vec<Vec<u8>> = (0..256u64)
        .map(|i| {
            let txid = phantom(0x01, if i < 224 { i } else { i - 224 });
            MerklePath::from_coinbase_txid(Txid::from_wire_bytes(txid), 800_000 + i as u32)
                .to_binary()
                .unwrap()
        })
        .collect();
    shapes.push((
        "256 one-leaf BUMPs, 32 a txid again".into(),
        beef(&bumps, &[]),
        None,
        Mode::Structure,
    ));
    let (parent, bump) = proven(1, 800_000, false);
    let mut child = tx(vec![input(parent.hash(), 0, false)], 0, 1, false);
    let wide = LockingScript::from_binary(&vec![0x51; 50_000]).unwrap();
    child
        .add_output(TransactionOutput::new(1_000, wide))
        .unwrap();
    shapes.push((
        "a child of a 50,000-byte script before its parent".into(),
        beef(&[bump], &[Entry::Unproven(child), Entry::Proven(parent, 0)]),
        None,
        Mode::TwoPass,
    ));
    for txid_only in [true, false] {
        let (anchor, first) = proven(1, 800_000, false);
        let (parent, second) = proven(64, 800_001, false);
        let p = parent.hash();
        let mut entries = vec![Entry::Proven(anchor, 0)];
        entries
            .extend((0..64u32).map(|v| Entry::Unproven(tx(vec![input(p, v, false)], 1, 1, false))));
        entries.push(if txid_only {
            Entry::TxidOnly(p)
        } else {
            Entry::Proven(parent, 1)
        });
        shapes.push((
            format!(
                "64 children woken by a {}",
                if txid_only {
                    "txid-only entry"
                } else {
                    "raw parent"
                }
            ),
            beef(&[first, second], &entries),
            None,
            if txid_only {
                Mode::Structure
            } else {
                Mode::Spends
            },
        ));
    }
    let first: Vec<Hash32> = (0..16).map(|i| phantom(0x03, i)).collect();
    let mut second: Vec<Hash32> = (100..112).map(|i| phantom(0x03, i)).collect();
    second.extend(first.iter().take(4));
    let mut third: Vec<Hash32> = (200..228).map(|i| phantom(0x03, i)).collect();
    third.extend(first.iter().chain(&second[..12]).take(36));
    third.extend((0..8).map(|i| phantom(0x03, 300 + i)));
    third.truncate(64);
    shapes.push((
        "three BUMPs, repeats among them".into(),
        beef(
            &[
                block_bump(800_000, &first),
                block_bump(800_001, &second),
                block_bump(800_002, &third),
            ],
            &[],
        ),
        None,
        Mode::Structure,
    ));
}

fn corpus() -> Vec<(String, Vec<u8>)> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/corpus");
    let mut inputs = Vec::new();
    for target in [
        "fuzz_beef_parser",
        "fuzz_beef_async_reader",
        "fuzz_cursor_resume",
    ] {
        let mut files: Vec<_> = std::fs::read_dir(root.join(target))
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        files.sort();
        for file in files {
            let name = format!("{target}/{}", file.file_name().unwrap().to_string_lossy());
            inputs.push((name, std::fs::read(&file).unwrap()));
        }
    }
    inputs
}

// --- The readings -----------------------------------------------------------

type Sync<'a> = StreamVerifier<&'a [u8], Every>;

fn open(case: &Case) -> Option<Sync<'_>> {
    let bytes = case.bytes.as_slice();
    Some(match case.mode {
        Mode::Spends => StreamVerifier::new(bytes, every(), case.subject),
        Mode::Structure => StreamVerifier::structure_only(bytes, every(), case.subject),
        Mode::TwoPass => {
            StreamVerifier::retaining(bytes, every(), case.subject, case.referenced.clone()?)
        }
    })
}

fn budget(limit: Option<u64>) -> StreamMemoryBudget {
    StreamMemoryBudget::new().with_index_bytes(limit)
}

/// A budget that bounds the element in hand too, by a figure no element reaches.
fn both(limit: Option<u64>) -> StreamMemoryBudget {
    budget(limit).with_element_bytes(Some(GENEROUS))
}

/// One public call of a reading and what was measured at it.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Call {
    Open,
    Set,
    Step,
    Cursor,
    Resume,
}

/// The heap after each call, the figure after it, and the elements read
/// when it ended.
#[derive(Debug, Clone, Copy)]
struct Measured {
    call: Call,
    live: u64,
    figure: u64,
    read: u64,
}

/// Whether a profiler of this test runs: a pass with none reads no heap.
static PROFILING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// A profiler, marked running while it lives.
struct Profiled(#[allow(dead_code)] dhat::Profiler);

impl Drop for Profiled {
    fn drop(&mut self) {
        PROFILING.store(false, std::sync::atomic::Ordering::SeqCst);
    }
}

fn profiler() -> Profiled {
    let profiler = dhat::Profiler::builder().testing().build();
    PROFILING.store(true, std::sync::atomic::Ordering::SeqCst);
    Profiled(profiler)
}

fn heap() -> (u64, u64) {
    if !PROFILING.load(std::sync::atomic::Ordering::SeqCst) {
        return (0, 0);
    }
    let stats = dhat::HeapStats::get();
    (stats.curr_bytes as u64, stats.max_bytes as u64)
}

/// Runs the plan's calls on a reading, each wrapped by `around`, which is
/// handed the call and the reader after it (or `None` if the call returns no
/// reader to read: the reading has ended).
fn drive_sync<'a>(
    case: &'a Case,
    steps: usize,
    reads: bool,
    mut around: impl FnMut(Call, &mut dyn FnMut() -> Option<Measured>),
) {
    let mut reader: Option<Sync<'a>> = None;
    let half = steps / 2;
    let mut ended = false;
    // The elements read after a call, by the cursor, in a pass with no profiler.
    let read = |r: &Sync<'_>| if reads { r.cursor().elements_read() } else { 0 };
    let opened = |reader: &mut Option<Sync<'a>>| {
        *reader = open(case);
        reader.as_ref().map(|r| Measured {
            read: read(r),
            ..measure_of(Call::Open, r.index())
        })
    };
    around(Call::Open, &mut || opened(&mut reader));
    if reader.is_none() {
        return;
    }
    let first = first_bound(case.plan);
    if first.is_some() {
        around(Call::Set, &mut || {
            let r = reader.take().unwrap();
            let r = r.with_stream_memory_budget(both(first));
            let m = Measured {
                read: read(&r),
                ..measure_of(Call::Set, r.index())
            };
            reader = Some(r);
            Some(m)
        });
    }
    // Under a bound set from the start the steps are taken by `step_until`,
    // its clock spent at every 2,048th input, so a long transaction pauses
    // and is read on from the input it reached.
    let paused = matches!(case.plan, Plan::Set);
    let mut asked = 0u64;
    let mut clock = move || {
        asked += 1;
        asked.is_multiple_of(2_048)
    };
    let mut step = 0;
    while step < steps || (paused && !ended && step < 2 * steps + 64) {
        step += 1;
        if step - 1 == half {
            match case.plan {
                Plan::Tightened | Plan::Halved => around(Call::Set, &mut || {
                    let r = reader.take().unwrap();
                    let now = tightened(case.plan, r.index().held_bytes());
                    let r = r.with_stream_memory_budget(budget(Some(now)));
                    let m = Measured {
                        read: read(&r),
                        ..measure_of(Call::Set, r.index())
                    };
                    reader = Some(r);
                    Some(m)
                }),
                Plan::Resumed => {
                    // The cursor's bytes, the caller's, taken before the call.
                    let mut bytes = Some(reader.take().unwrap().cursor().to_binary());
                    around(Call::Resume, &mut || {
                        let bytes = bytes.take().unwrap();
                        let cursor = Cursor::from_binary(&bytes).unwrap();
                        drop(bytes);
                        let at = cursor.offset() as usize;
                        let rest = case.bytes.get(at..).unwrap_or_default();
                        let r = StreamVerifier::resume(cursor, rest, every())
                            .with_stream_memory_budget(budget(Some(GENEROUS)));
                        let m = Measured {
                            read: read(&r),
                            ..measure_of(Call::Resume, r.index())
                        };
                        reader = Some(r);
                        Some(m)
                    });
                }
                _ => {}
            }
        }
        if ended {
            break;
        }
        around(Call::Step, &mut || {
            let r = reader.as_mut().unwrap();
            let progress = if paused {
                match r.step_until(&mut clock) {
                    Ok(Timed::Paused) => Ok(Progress::Stepped),
                    Ok(Timed::Progress(progress)) => Ok(progress),
                    Err(e) => Err(e),
                }
            } else {
                r.step()
            };
            if !matches!(progress, Ok(Progress::Stepped)) {
                ended = true;
            }
            // The verdict is the caller's value: let go before the heap is read.
            drop(progress);
            let m = measure_of(Call::Step, r.index());
            Some(Measured { read: read(r), ..m })
        });
        around(Call::Cursor, &mut || {
            let r = reader.as_ref().unwrap();
            drop(r.cursor());
            Some(Measured {
                read: read(r),
                ..measure_of(Call::Cursor, r.index())
            })
        });
    }
    if !ended {
        return;
    }
    // After the verdict: a budget tightened to 100 bytes, then loose again,
    // and a call after each.
    for limit in [Some(100), None] {
        around(Call::Set, &mut || {
            let r = reader
                .take()
                .unwrap()
                .with_stream_memory_budget(budget(limit));
            let m = Measured {
                read: read(&r),
                ..measure_of(Call::Set, r.index())
            };
            reader = Some(r);
            Some(m)
        });
        around(Call::Step, &mut || {
            let r = reader.as_mut().unwrap();
            drop(r.step());
            Some(Measured {
                read: read(r),
                ..measure_of(Call::Step, r.index())
            })
        });
    }
}

/// The bound a plan opens under.
fn first_bound(plan: Plan) -> Option<u64> {
    match plan {
        Plan::Unset | Plan::Resumed | Plan::Halved => None,
        Plan::Set | Plan::Tightened => Some(GENEROUS),
        Plan::Zero => Some(0),
    }
}

/// The bound a plan sets half way, where the index holds `now`.
fn tightened(plan: Plan, now: u64) -> u64 {
    match plan {
        Plan::Halved => now / 2,
        _ => now,
    }
}

fn measure_of(call: Call, index: &BeefIndex) -> Measured {
    Measured {
        call,
        live: heap().0,
        figure: index.held_bytes(),
        read: 0,
    }
}

/// The steps a reading takes to its verdict, read once with no profiler.
fn steps_of(case: &Case) -> usize {
    let Some(mut reader) = open(case) else {
        return 0;
    };
    let mut steps = 1;
    while matches!(reader.step(), Ok(Progress::Stepped)) {
        steps += 1;
    }
    steps
}

/// The most a bare element stream of `bytes` allocated inside the read of each
/// element, by its position on the wire.
fn element_rises(bytes: &[u8]) -> Vec<u64> {
    let mut rises = Vec::new();
    let mut stream = BeefStream::new(bytes);
    loop {
        let _profiler = profiler();
        let next = stream.next();
        rises.push(heap().1);
        if !matches!(next, Some(Ok(_))) {
            break;
        }
    }
    rises
}

/// The bare element stream under the element bound (one no element reaches,
/// and one of 1,024 bytes): after each element, the element the caller's
/// and let go, the heap the stream holds is at most [`C`].
fn sweep_stream(case: &Case, failures: &mut Vec<String>, worst: &mut f64) -> usize {
    let mut calls = 0;
    for limit in [GENEROUS, 1_024] {
        let _profiler = profiler();
        let budget = StreamMemoryBudget::new().with_element_bytes(Some(limit));
        let mut stream = BeefStream::new(case.bytes.as_slice()).with_stream_memory_budget(budget);
        loop {
            let next = stream.next();
            let more = matches!(next, Some(Ok(_)));
            drop(next);
            let m = Measured {
                call: Call::Step,
                live: heap().0,
                figure: 0,
                read: 0,
            };
            judge(case, "stream", calls, 0, &m, failures, worst);
            calls += 1;
            if !more {
                break;
            }
        }
    }
    calls
}

/// Reads `case` on the synchronous reader, twice: once under one profiler for
/// the live heap at the return of each call, and once with no profiler for
/// the elements read after each call.
fn sweep_sync(case: &Case, failures: &mut Vec<String>, worst: &mut f64) -> usize {
    let steps = steps_of(case);
    let rises = element_rises(&case.bytes);
    let mut after = Vec::with_capacity(4 * steps + 16);
    {
        let _profiler = profiler();
        drive_sync(case, steps, false, |_, call| {
            if let Some(m) = call() {
                after.push(m);
            }
        });
    }
    let mut reads = Vec::with_capacity(4 * steps + 16);
    drive_sync(case, steps, true, |_, call| {
        reads.extend(call().map(|m| m.read));
    });
    let mut before_read = 0u64;
    for (i, m) in after.iter().enumerate() {
        let now_read = reads.get(i).copied().unwrap_or(before_read);
        // The element last read, or the next, held after a pause or a decline.
        let in_hand = (now_read.saturating_sub(1)..=now_read)
            .filter_map(|k| rises.get(k as usize))
            .copied()
            .max()
            .unwrap_or(0);
        judge(case, "sync", i, in_hand, m, failures, worst);
        before_read = now_read;
    }
    after.len()
}

/// The heap at the return of a call against the figure: at most [`SLACK`]
/// times it and [`C`], beside `in_hand`, the element a pause or a decline
/// left in hand.
fn judge(
    case: &Case,
    reader: &str,
    i: usize,
    in_hand: u64,
    m: &Measured,
    failures: &mut Vec<String>,
    worst: &mut f64,
) {
    let at = format!(
        "{} [{reader}, {:?}, {:?}, call {i} {:?}]",
        case.name, case.mode, case.plan, m.call
    );
    let bound = SLACK * m.figure as f64 + C as f64;
    let live = m.live.saturating_sub(in_hand);
    if live as f64 > bound {
        failures.push(format!(
            "{at}: {} bytes live, the figure {}",
            m.live, m.figure
        ));
    }
    *worst = worst.max(live as f64 / bound);
}

// --- The asynchronous reader ------------------------------------------------

/// A source of `size`-byte chunks that fails, retryably, after each one: a
/// `run` reads one chunk and returns, so the heap is read between runs.
struct Chunked<'a> {
    bytes: &'a [u8],
    size: usize,
    fail: bool,
}

impl AsyncByteSource for Chunked<'_> {
    async fn next_chunk(&mut self) -> std::io::Result<Option<Vec<u8>>> {
        if self.fail {
            self.fail = false;
            return Err(std::io::Error::other("a pause"));
        }
        if self.bytes.is_empty() {
            return Ok(None);
        }
        let n = self.size.min(self.bytes.len());
        let (chunk, rest) = self.bytes.split_at(n);
        self.bytes = rest;
        self.fail = true;
        Ok(Some(chunk.to_vec()))
    }
}

/// The BUMPs of `bytes`, each a question the tracker may fail.
fn count_bumps(bytes: &[u8]) -> usize {
    BeefStream::new(bytes)
        .take_while(Result::is_ok)
        .filter(|e| matches!(e, Ok(bsv_rs::transaction::beef_stream::Element::Bump(_))))
        .count()
}

fn open_async(case: &Case) -> Option<AsyncStreamVerifier> {
    Some(match case.mode {
        Mode::Spends => AsyncStreamVerifier::new(case.subject),
        Mode::Structure => AsyncStreamVerifier::structure_only(case.subject),
        Mode::TwoPass => return None,
    })
}

fn drive_async(
    case: &Case,
    chunk: usize,
    mut around: impl FnMut(&mut dyn FnMut() -> Option<Measured>),
) {
    let Some(reader) = open_async(case) else {
        return;
    };
    let mut reader = Some(reader);
    let first = first_bound(case.plan);
    if first.is_some() {
        around(&mut || {
            let r = reader
                .take()
                .unwrap()
                .with_stream_memory_budget(both(first));
            let m = measure_of(Call::Set, r.index());
            reader = Some(r);
            Some(m)
        });
    }
    let mut source = Chunked {
        bytes: &case.bytes,
        size: chunk,
        fail: false,
    };
    // Under a bound tightened on the way the tracker fails now and then too.
    let flaky = Flaky(std::sync::atomic::AtomicU64::new(0));
    let tracker: &dyn ChainTracker = if matches!(case.plan, Plan::Tightened) {
        &flaky
    } else {
        &EveryRoot
    };
    let runs = 2 * (case.bytes.len() / chunk + 2) + count_bumps(&case.bytes);
    let mut done = false;
    for run in 0..runs {
        if run == runs / 2 && matches!(case.plan, Plan::Tightened | Plan::Halved) {
            around(&mut || {
                let r = reader.take().unwrap();
                let now = tightened(case.plan, r.index().held_bytes());
                let r = r.with_stream_memory_budget(budget(Some(now)));
                let m = measure_of(Call::Set, r.index());
                reader = Some(r);
                Some(m)
            });
        }
        if run == runs / 2 && matches!(case.plan, Plan::Resumed) {
            // The cursor's bytes, the caller's, taken before the call; the
            // source read on from the cursor's offset.
            let mut bytes = Some(reader.take().unwrap().cursor().to_binary());
            around(&mut || {
                let cursor = Cursor::from_binary(&bytes.take().unwrap()).unwrap();
                let at = cursor.offset() as usize;
                source = Chunked {
                    bytes: case.bytes.get(at..).unwrap_or_default(),
                    size: chunk,
                    fail: false,
                };
                let r = AsyncStreamVerifier::resume(cursor)
                    .with_stream_memory_budget(both(Some(GENEROUS)));
                let m = measure_of(Call::Resume, r.index());
                reader = Some(r);
                Some(m)
            });
        }
        around(&mut || {
            let r = reader.as_mut().unwrap();
            let answer = futures::executor::block_on(r.run(&mut source, tracker));
            done = answer.is_ok();
            // The verdict is the caller's value: let go before the heap is read.
            drop(answer);
            Some(measure_of(Call::Step, r.index()))
        });
        around(&mut || {
            let r = reader.as_ref().unwrap();
            drop(r.cursor());
            Some(measure_of(Call::Cursor, r.index()))
        });
        if done {
            break;
        }
    }
    if !done {
        return;
    }
    // After the verdict: a budget tightened to 100 bytes, then loose again,
    // and a run after each.
    for limit in [Some(100), None] {
        around(&mut || {
            let r = reader
                .take()
                .unwrap()
                .with_stream_memory_budget(budget(limit));
            let m = measure_of(Call::Set, r.index());
            reader = Some(r);
            Some(m)
        });
        around(&mut || {
            let r = reader.as_mut().unwrap();
            drop(futures::executor::block_on(r.run(&mut source, tracker)));
            Some(measure_of(Call::Step, r.index()))
        });
    }
}

fn sweep_async(case: &Case, failures: &mut Vec<String>, worst: &mut f64) -> usize {
    if open_async(case).is_none() {
        return 0;
    }
    let chunk = (case.bytes.len() / 64).max(256);
    // Every run a step and a cursor, a run more for each tracker failure.
    let steps = 2 * (case.bytes.len() / chunk + 2) + count_bumps(&case.bytes) + 8;
    let element = element_rises(&case.bytes).into_iter().max().unwrap_or(0);
    let mut after = Vec::with_capacity(4 * steps + 16);
    {
        let _profiler = profiler();
        drive_async(case, chunk, |call| after.extend(call()));
    }
    // A run holds its chunk, and the element in hand across runs.
    let held = element + 2 * chunk as u64;
    for (i, m) in after.iter().enumerate() {
        judge(case, "async", i, held, m, failures, worst);
    }
    after.len()
}

// --- The sweep --------------------------------------------------------------

fn cases_of(name: &str, bytes: &[u8], subject: Option<Hash32>, modes: &[Mode]) -> Vec<Case> {
    let mut cases = Vec::new();
    for &mode in modes {
        let subjects = if subject.is_some() {
            vec![None, subject]
        } else {
            vec![None]
        };
        for subject in subjects {
            for plan in PLANS {
                cases.push(Case {
                    name: name.to_string(),
                    bytes: bytes.to_vec(),
                    subject,
                    mode,
                    plan,
                    referenced: referenced_outpoints(bytes).ok(),
                });
            }
        }
    }
    cases
}

fn run(cases: &[Case]) {
    let mut failures = Vec::new();
    let (mut calls, mut worst) = (0usize, 0f64);
    let n = cases.len();
    for case in cases {
        calls += sweep_sync(case, &mut failures, &mut worst);
        calls += sweep_async(case, &mut failures, &mut worst);
        if matches!(case.plan, Plan::Unset) && case.subject.is_none() {
            calls += sweep_stream(case, &mut failures, &mut worst);
        }
    }
    println!("{n} readings, {calls} calls judged, the most of its bound a call used {worst:.3}");
    // Each kind of failure counted, with its earliest examples.
    let mut kinds: std::collections::BTreeMap<String, Vec<&String>> =
        std::collections::BTreeMap::default();
    for failure in &failures {
        let at = failure.split_once(" [").map_or("", |(_, k)| k);
        let at = at.split(", call ").next().unwrap_or("");
        let what = failure.split_once("]: ").map_or("", |(_, w)| w);
        let what = what
            .split_once(' ')
            .map_or("", |(_, x)| x.split(',').next().unwrap_or(""));
        kinds
            .entry(format!("{at}: {what}"))
            .or_default()
            .push(failure);
    }
    for (kind, list) in &kinds {
        println!("{:6} {kind}", list.len());
        for example in list.iter().take(3) {
            println!("         {example}");
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {calls} calls past the bound (bsv-rs#91):\n{}",
        failures.len(),
        failures
            .iter()
            .take(40)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
}

const MODES: [Mode; 3] = [Mode::Spends, Mode::Structure, Mode::TwoPass];

#[test]
fn the_index_heap_stays_within_its_figure_over_the_fuzz_corpora_91() {
    let _serial = serial();
    let mut cases = Vec::new();
    for (name, bytes) in corpus() {
        // A subject the corpus input does not carry: the atomic rule runs.
        cases.extend(cases_of(&name, &bytes, Some(phantom(1, 1)), &MODES));
    }
    run(&cases);
}

#[test]
fn the_index_heap_stays_within_its_figure_over_generated_shapes_91() {
    let _serial = serial();
    let mut cases = Vec::new();
    for seed in 0..48u64 {
        let (bytes, subject) = generated(seed);
        cases.extend(cases_of(&format!("seed {seed}"), &bytes, subject, &MODES));
    }
    run(&cases);
}

#[test]
fn the_index_heap_stays_within_its_figure_on_the_shapes_it_once_missed_91() {
    let _serial = serial();
    let mut cases = Vec::new();
    for (name, bytes, subject, mode) in named() {
        for plan in PLANS {
            cases.push(Case {
                name: name.clone(),
                bytes: bytes.clone(),
                subject,
                mode,
                plan,
                referenced: referenced_outpoints(bytes.as_slice()).ok(),
            });
        }
    }
    run(&cases);
}
