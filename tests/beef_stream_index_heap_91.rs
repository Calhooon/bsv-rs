//! The index bound of the streaming readers (bsv-rs#91): the figure
//! `BeefIndex::held_bytes` answers, which `StreamMemoryBudget::index_bytes` is
//! judged against, is the bytes the index's collections have asked for and
//! still hold, each grow, shrink and rebuild judged with its old and new room
//! together before it is made. Its promise, held here by `dhat`, is that
//! between two public calls the heap the reader holds is at most `SLACK`
//! times that figure and a constant `C`: live after each step against
//! `held_bytes`. Inside a step the spend check's own memory (the scripts the
//! interpreter parses, the sighash writer's copy) is no part of the figure,
//! and no figure is promised there.
//!
//! The shapes are the ones an earlier count at fixed rates missed: each
//! grow-only table just past a doubling (its old and new buckets alive
//! together), a held set filled then drained (the table of waits, hashed,
//! counted from its length on the way), a hold and a release in turn at the edge of the
//! waits' growth and at the edge of their shrink, a set of outpoints handed
//! in at twice its room, many held and a few woken among them, scripts of no
//! bytes, a table of waits emptied and then the table of transactions past a
//! doubling, and a budget newly set on a reader whose waits have drained and
//! one tightened in the middle of a drain. The second test holds a
//! table of waits drained under a bound to what the same transactions read
//! parents ahead hold.
//!
//! Each fixture is built by this crate's own writer before the profiler starts.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};

use bsv_rs::primitives::{sha256d, Writer};
use bsv_rs::script::{LockingScript, Script, UnlockingScript};
use bsv_rs::transaction::beef_stream::Hash32;
use bsv_rs::transaction::{
    referenced_outpoints, BeefStream, MerkleHash, MerklePath, MerklePathLeaf, Progress,
    StreamMemoryBudget, StreamVerifier, Transaction, TransactionInput, TransactionOutput, Txid,
    Verdict, BEEF_V2,
};

#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

fn serial() -> MutexGuard<'static, ()> {
    static PROFILER: Mutex<()> = Mutex::new(());
    PROFILER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

const HEIGHT: u32 = 800_000;
/// The most the heap the index holds may be over the bytes it asked for:
/// the allocator's own rounding of each block, a table's buckets read by the
/// layout its crate gives it, and an ordered table's nodes and the
/// table of waits' rooms, each counted at the most its length can take.
const SLACK: f64 = 1.25;
/// What the reader holds that is no function of the counts: the stream's chunk
/// of 16,384 bytes and the reader's few boxes (16,958 bytes in all, measured).
/// The element in hand and the work of its fold (a BUMP's root, a script's
/// run) are the element's, which `element_bytes` bounds: the peak is read past
/// a bare element stream's.
const C: u64 = 24 * 1024;

/// What a table of waits drained under a bound may hold over the same
/// transactions read parents ahead: an emptied node of each ordered table of
/// the held set (1,088 bytes measured).
const EMPTIED: u64 = 4 * 1024;

type Headers = HashMap<u64, Hash32>;

/// One entry of a BEEF as this test writes it.
enum Entry {
    /// A transaction proven by the BUMP at the index.
    Proven(Transaction, u64),
    /// A transaction with no proof.
    Unproven(Transaction),
    /// A txid a BUMP proves.
    TxidOnly(Hash32),
}

/// A BEEF of `bumps` (each a BUMP's bytes) and `entries`, in that order.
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

/// `OP_DROP OP_1`, which an eight-byte push unlocks; `None` for no bytes.
fn lock(empty: bool) -> LockingScript {
    let bytes: &[u8] = if empty { &[] } else { &[0x75, 0x51] };
    LockingScript::from_binary(bytes).unwrap()
}

/// An input spending `txid`'s output `vout`, unlocked by an eight-byte push or
/// by no bytes.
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

/// A transaction spending `inputs`, with `outputs` outputs of `value`.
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

/// A txid no transaction of a fixture has: `n` in its leading eight bytes and
/// `tag` in its last.
fn phantom(tag: u8, n: u64) -> Hash32 {
    let mut txid = [0u8; 32];
    txid[..8].copy_from_slice(&n.to_le_bytes());
    txid[31] = tag;
    txid
}

/// A proven transaction of `outputs` outputs at `height`, its one-leaf BUMP's
/// bytes, and the root its header carries.
fn proven(outputs: usize, height: u32) -> (Transaction, Vec<u8>, Hash32) {
    let mut parent = tx(
        vec![input(phantom(0xaa, 0), 0, true)],
        outputs,
        10_000,
        false,
    );
    let path = MerklePath::from_coinbase_txid(parent.txid(), height);
    let bump = path.to_binary().unwrap();
    parent.merkle_path = Some(path);
    let root = parent.hash();
    (parent, bump, root)
}

/// A BUMP of a full tree whose level 0 is `txids` (a power of two of them) at
/// `height`, and its root.
fn full_bump(txids: &[Hash32], height: u32) -> (Vec<u8>, Hash32) {
    let levels = txids.len().trailing_zeros() as usize;
    let mut path = vec![txids
        .iter()
        .enumerate()
        .map(|(i, txid)| MerklePathLeaf::new_txid(i as u64, Txid::from_wire_bytes(*txid)))
        .collect::<Vec<_>>()];
    path.extend((1..levels).map(|_| Vec::new()));
    let bump = MerklePath::new(height, path).unwrap().to_binary().unwrap();
    let mut row: Vec<Hash32> = txids.to_vec();
    while row.len() > 1 {
        row = row
            .chunks(2)
            .map(|pair| sha256d(&[pair[0], pair[1]].concat()))
            .collect();
    }
    (bump, row[0])
}

/// A fixture: its bytes, its headers, how it is read and how far.
struct Shape {
    name: String,
    bytes: Vec<u8>,
    headers: Headers,
    mode: Mode,
    /// The steps read; `None` reads to the verdict.
    steps: Option<usize>,
}

#[derive(Clone, Copy)]
enum Mode {
    Spends,
    Structure,
    TwoPass,
}

fn open(shape: &Shape) -> StreamVerifier<&[u8], &Headers> {
    let bytes = shape.bytes.as_slice();
    match shape.mode {
        Mode::Spends => StreamVerifier::new(bytes, &shape.headers, None),
        Mode::Structure => StreamVerifier::structure_only(bytes, &shape.headers, None),
        Mode::TwoPass => {
            let referenced = referenced_outpoints(bytes).unwrap();
            StreamVerifier::retaining(bytes, &shape.headers, None, referenced)
        }
    }
}

/// `shape` opened under an index bound of `limit`.
fn bounded(shape: &Shape, limit: Option<u64>) -> StreamVerifier<&[u8], &Headers> {
    open(shape).with_stream_memory_budget(StreamMemoryBudget::new().with_index_bytes(limit))
}

/// A bound no shape reaches: every fold is judged as one, every table
/// settles its room, and nothing declines.
const GENEROUS: Option<u64> = Some(u64::MAX - 1);

/// A chain of `n` links from a proven parent, parents ahead: the table of
/// transactions just past a doubling at `n` + 1 entries.
fn chain(n: usize) -> (Vec<u8>, Headers, Vec<Entry>) {
    let (parent, bump, root) = proven(1, HEIGHT);
    let mut prev = parent.hash();
    let mut entries = vec![Entry::Proven(parent, 0)];
    for i in 0..n {
        let link = tx(vec![input(prev, 0, false)], 1, 9_999 - i as u64, false);
        prev = link.hash();
        entries.push(Entry::Unproven(link));
    }
    let bytes = beef(std::slice::from_ref(&bump), &entries);
    (bytes, HashMap::from([(u64::from(HEIGHT), root)]), entries)
}

/// The chain written children ahead: each link held for the one written after
/// it, all released one a step once the proven parent is read.
fn reversed_chain(n: usize) -> (Vec<u8>, Headers) {
    let (parent, bump, root) = proven(1, HEIGHT);
    let (_, headers, mut entries) = chain(n);
    entries.remove(0);
    entries.reverse();
    entries.push(Entry::Proven(parent, 0));
    let _ = root;
    (beef(&[bump], &entries), headers)
}

/// `n` held transactions, each waiting on a distinct parent never read, then a
/// proven parent of `m` + `n` outputs, then `m` times a transaction held on a
/// parent written right after it, released once that parent folds; last, the
/// `n` parents, each spending one of the proven parent's outputs, which
/// release the `n` held. The waits of the held set stand at `n` and `n` + 1 in
/// turn.
fn alternation(n: usize, m: usize) -> (Vec<u8>, Headers) {
    alternation_at(n, n, m)
}

/// As [`alternation`], `big` held ahead and all but `n` of them released
/// before the turns begin: the waits stand at `n` and `n` + 1 in turn in a
/// table grown for `big`.
fn alternation_at(big: usize, n: usize, m: usize) -> (Vec<u8>, Headers) {
    let (parent, bump, root) = proven(big + m, HEIGHT);
    let p = parent.hash();
    let parent_of = |vout: usize| tx(vec![input(p, vout as u32, false)], 1, 9_000, false);
    let mut late: Vec<Transaction> = (0..big).map(|i| parent_of(m + i)).collect();
    let mut entries: Vec<Entry> = late
        .iter()
        .map(|q| Entry::Unproven(tx(vec![input(q.hash(), 0, false)], 1, 8_000, false)))
        .collect();
    entries.push(Entry::Proven(parent, 0));
    entries.extend(late.split_off(n).into_iter().map(Entry::Unproven));
    for j in 0..m {
        let q = parent_of(j);
        entries.push(Entry::Unproven(tx(
            vec![input(q.hash(), 0, false)],
            1,
            8_000,
            false,
        )));
        entries.push(Entry::Unproven(q));
    }
    entries.extend(late.into_iter().map(Entry::Unproven));
    (
        beef(&[bump], &entries),
        HashMap::from([(u64::from(HEIGHT), root)]),
    )
}

/// A transaction spending one output of each of `k` parents, written before
/// them: held on `k` distinct txids, so the table of waits grows to hold `k`,
/// then each parent (spending an output of a proven transaction) wakes one,
/// and the table stands at length 0; then a chain of `links` from the
/// child's output, parents ahead.
fn wide_child(k: usize, links: usize) -> (Vec<u8>, Headers) {
    wide_child_in(k, links, true)
}

/// As [`wide_child`], the child written before its parents or after them.
fn wide_child_in(k: usize, links: usize, child_first: bool) -> (Vec<u8>, Headers) {
    let (parent, bump, root) = proven(k, HEIGHT);
    let p = parent.hash();
    let parents: Vec<Transaction> = (0..k)
        .map(|v| tx(vec![input(p, v as u32, false)], 1, 9_000, false))
        .collect();
    let child = tx(
        parents.iter().map(|q| input(q.hash(), 0, false)).collect(),
        1,
        8_000,
        false,
    );
    let mut prev = child.hash();
    let mut entries = vec![Entry::Proven(parent, 0)];
    entries.extend(parents.into_iter().map(Entry::Unproven));
    if child_first {
        entries.insert(0, Entry::Unproven(child));
    } else {
        entries.push(Entry::Unproven(child));
    }
    for i in 0..links {
        let link = tx(vec![input(prev, 0, false)], 1, 7_999 - i as u64, false);
        prev = link.hash();
        entries.push(Entry::Unproven(link));
    }
    (
        beef(&[bump], &entries),
        HashMap::from([(u64::from(HEIGHT), root)]),
    )
}

/// The steps an unbounded reading of `shape` takes before its verdict.
fn steps_to_end(shape: &Shape) -> usize {
    let mut reader = open(shape);
    let mut steps = 0;
    loop {
        match reader.step().unwrap() {
            Progress::Stepped => steps += 1,
            Progress::Verdict(verdict) => {
                assert!(verdict.is_valid(), "{}: {verdict:?}", shape.name);
                return steps;
            }
        }
    }
}

fn shapes() -> Vec<Shape> {
    let mut shapes = Vec::new();
    // The table of transactions just past a doubling (7,169 entries).
    let (bytes, headers, _) = chain(7_168);
    shapes.push(Shape {
        name: "a chain of 7,168 links (transactions past a doubling)".into(),
        bytes,
        headers,
        mode: Mode::Spends,
        steps: None,
    });
    // The proven and repeat tables past a doubling: 8,192 txids in two BUMPs,
    // then carried again by two more.
    let a: Vec<Hash32> = (0..4_096).map(|i| phantom(1, i)).collect();
    let b: Vec<Hash32> = (0..4_096).map(|i| phantom(2, i)).collect();
    let mut bumps = Vec::new();
    let mut headers = Headers::new();
    for (i, set) in [&a, &b, &a, &b].into_iter().enumerate() {
        let (bump, root) = full_bump(set, HEIGHT + i as u32);
        bumps.push(bump);
        headers.insert(u64::from(HEIGHT) + i as u64, root);
    }
    shapes.push(Shape {
        name: "8,192 txids proven, then carried again (both tables past a doubling)".into(),
        bytes: beef(&bumps, &[Entry::TxidOnly(a[0])]),
        headers,
        mode: Mode::Structure,
        steps: None,
    });
    // The vector of BUMP roots past a doubling: 4,097 BUMPs.
    let mut bumps = Vec::new();
    let mut headers = Headers::new();
    for i in 0..4_097u32 {
        let txid = phantom(3, u64::from(i));
        bumps.push(
            MerklePath::from_coinbase_txid(Txid::from_wire_bytes(txid), HEIGHT + i)
                .to_binary()
                .unwrap(),
        );
        headers.insert(u64::from(HEIGHT + i), txid);
    }
    shapes.push(Shape {
        name: "4,097 BUMPs (the roots past a doubling)".into(),
        bytes: beef(&bumps, &[Entry::TxidOnly(phantom(3, 0))]),
        headers,
        mode: Mode::Structure,
        steps: None,
    });
    // Held then drained, and every step between.
    let (bytes, headers) = reversed_chain(2_000);
    shapes.push(Shape {
        name: "2,000 held, then drained".into(),
        bytes,
        headers,
        mode: Mode::Spends,
        steps: None,
    });
    // A hold and a release in turn at the edge of the waits' growth.
    let (bytes, headers) = alternation(7_168, 7_168);
    shapes.push(Shape {
        name: "7,168 held, then a hold and a release in turn 7,168 times".into(),
        bytes,
        headers,
        mode: Mode::Structure,
        steps: None,
    });
    // A set of outpoints handed in at twice its room: a repeated transaction of
    // 14,336 inputs named twice in the earlier pass.
    let (parent, bump, root) = proven(14_336, HEIGHT);
    let p = parent.hash();
    let wide = tx(
        (0..14_336).map(|v| input(p, v, false)).collect(),
        1,
        1_000,
        false,
    );
    shapes.push(Shape {
        name: "a set of 14,336 outpoints handed in at twice its room".into(),
        bytes: beef(
            &[bump],
            &[
                Entry::Proven(parent, 0),
                Entry::Unproven(wide.clone()),
                Entry::Unproven(wide),
            ],
        ),
        headers: HashMap::from([(u64::from(HEIGHT), root)]),
        mode: Mode::TwoPass,
        steps: None,
    });
    // 14,336 held on parents never read, 100 woken, 100 more held.
    let (parent, bump, root) = proven(100, HEIGHT);
    let p = parent.hash();
    let woken: Vec<Transaction> = (0..100)
        .map(|v| tx(vec![input(p, v, false)], 1, 9_000, false))
        .collect();
    let mut entries: Vec<Entry> = (0..14_336u64)
        .map(|i| {
            let prev = woken
                .get(i as usize)
                .map_or_else(|| phantom(4, i), Transaction::hash);
            Entry::Unproven(tx(vec![input(prev, 0, false)], 1, 8_000, false))
        })
        .collect();
    entries.push(Entry::Proven(parent, 0));
    entries.extend(woken.into_iter().map(Entry::Unproven));
    entries.extend(
        (0..100).map(|i| Entry::Unproven(tx(vec![input(phantom(5, i), 0, false)], 1, 1, false))),
    );
    let steps = 14_336 + 1 + 100 + 100 + 100;
    shapes.push(Shape {
        name: "14,336 held, 100 woken, 100 more held".into(),
        bytes: beef(&[bump], &entries),
        headers: HashMap::from([(u64::from(HEIGHT), root)]),
        mode: Mode::Spends,
        steps: Some(steps),
    });
    // Scripts of no bytes: 7,168 held, each an empty unlocking script and an
    // output of an empty locking script.
    let entries: Vec<Entry> = (0..7_168u64)
        .map(|i| Entry::Unproven(tx(vec![input(phantom(6, i), 0, true)], 1, 1, true)))
        .collect();
    shapes.push(Shape {
        name: "7,168 held, scripts of no bytes".into(),
        bytes: beef(&[], &entries),
        headers: Headers::new(),
        mode: Mode::Spends,
        steps: Some(7_168),
    });
    // A hold and a release in turn where a hashed table of waits once shrank:
    // 7,168 waits drained to 1,792, then the waits at 1,792 and 1,793 in turn.
    let (bytes, headers) = alternation_at(7_168, 1_792, 7_168);
    shapes.push(Shape {
        name: "7,168 held, drained to 1,792, then a hold and a release in turn 7,168 times".into(),
        bytes,
        headers,
        mode: Mode::Structure,
        steps: None,
    });
    // The table of waits grown for 3,585 and emptied, then the table of
    // transactions past a doubling (7,169 entries).
    let (bytes, headers) = wide_child(3_585, 3_582);
    shapes.push(Shape {
        name: "a child of 3,585 parents released, then transactions past a doubling".into(),
        bytes,
        headers,
        mode: Mode::Structure,
        steps: None,
    });
    shapes
}

/// The most a bare element stream of `bytes` holds over its reading: its
/// chunk and the element in hand.
fn stream_peak(bytes: &[u8]) -> u64 {
    let _profiler = dhat::Profiler::builder().testing().build();
    for element in BeefStream::new(bytes) {
        if element.is_err() {
            break;
        }
    }
    dhat::HeapStats::get().max_bytes as u64
}

/// What a reading of `shape` held: the most the figure stood at after a
/// step, and the worst multiple of the figure the live heap past `C` was
/// after a step, and at which step.
struct Read {
    most: u64,
    live_k: f64,
    worst_step: usize,
}

/// The index bound a reading opens under, and the bounds set on it later,
/// each before the step it names.
struct Plan {
    first: Option<u64>,
    then: Vec<(usize, Option<u64>)>,
}

impl Plan {
    /// A bound no shape reaches, from the start.
    fn generous() -> Self {
        Self {
            first: GENEROUS,
            then: Vec::new(),
        }
    }

    /// `reader` with the bound this plan sets before step `step`, if any.
    fn before<'a>(
        &self,
        step: usize,
        reader: StreamVerifier<&'a [u8], &'a Headers>,
    ) -> StreamVerifier<&'a [u8], &'a Headers> {
        match self.then.iter().find(|(at, _)| *at == step) {
            Some((_, limit)) => {
                reader.with_stream_memory_budget(StreamMemoryBudget::new().with_index_bytes(*limit))
            }
            None => reader,
        }
    }
}

/// The live heap and the figure after each step of a reading of `shape`
/// under `plan` (the opening pair before the opening step).
fn live_after_each_step(shape: &Shape, steps: usize, plan: &Plan) -> Vec<(u64, u64)> {
    // Its room taken before the profiler starts, so it counts nothing.
    let mut after = Vec::with_capacity(steps + 1);
    let _profiler = dhat::Profiler::builder().testing().build();
    let mut reader = bounded(shape, plan.first);
    after.push((dhat::HeapStats::get().curr_bytes as u64, 0));
    for step in 0..steps {
        reader = plan.before(step, reader);
        assert_eq!(
            reader.step().unwrap(),
            Progress::Stepped,
            "{}: step {step}",
            shape.name
        );
        let live = dhat::HeapStats::get().curr_bytes as u64;
        after.push((live, reader.index().held_bytes()));
    }
    drop(reader);
    after
}

/// Reads `shape` under `plan`, a bound it never reaches or one newly set or
/// tightened on the way: the live heap judged after every step, at the
/// return of the call, against the figure.
fn read(shape: &Shape, plan: &Plan) -> Read {
    let steps = shape.steps.unwrap_or_else(|| steps_to_end(shape));
    let after = live_after_each_step(shape, steps, plan);
    let (mut most, mut live_k, mut worst_step) = (0u64, 0f64, 0);
    for (step, (live, figure)) in after.iter().copied().enumerate().skip(1) {
        most = most.max(figure);
        let k = live.saturating_sub(C) as f64 / figure as f64;
        if k > live_k {
            (live_k, worst_step) = (k, step);
        }
        assert!(
            live as f64 <= SLACK * figure as f64 + C as f64,
            "{}, after step {step}: {live} bytes live where the figure is {figure} (bsv-rs#91)",
            shape.name
        );
    }
    Read {
        most,
        live_k,
        worst_step,
    }
}

#[test]
fn the_index_holds_at_most_slack_times_its_figure_and_a_constant_91() {
    let _serial = serial();
    // The reader's own parts, no function of the counts: the live heap of a
    // reader of one BUMP and one transaction past its figure.
    let (parent, bump, root) = proven(1, HEIGHT);
    let one = beef(&[bump], &[Entry::Proven(parent, 0)]);
    let headers = HashMap::from([(u64::from(HEIGHT), root)]);
    let fixed = {
        let _profiler = dhat::Profiler::builder().testing().build();
        let mut reader = StreamVerifier::new(one.as_slice(), &headers, None);
        reader.step().unwrap();
        reader.step().unwrap();
        let live = dhat::HeapStats::get().curr_bytes as u64;
        live.saturating_sub(reader.index().held_bytes())
    };
    println!("the reader's own parts: {fixed} bytes");
    assert!(fixed <= C, "the reader's own parts are {fixed} bytes");
    let mut worst: f64 = 0.0;
    for shape in shapes() {
        let read = read(&shape, &Plan::generous());
        println!(
            "{}: the most figure {}, over the figure live {:.3} (after step {})",
            shape.name, read.most, read.live_k, read.worst_step
        );
        assert!(
            read.most > 200_000,
            "{}: a shape large enough to read the slack",
            shape.name
        );
        worst = worst.max(read.live_k);
    }
    // A budget newly set on a reader whose table of waits has drained, and
    // one tightened in the middle of a drain: every step judged after it.
    let (bytes, headers) = wide_child(3_585, 3_582);
    let drained = Shape {
        name: "a child of 3,585 parents released, a bound first set then".into(),
        bytes,
        headers,
        mode: Mode::Structure,
        steps: None,
    };
    let (bytes, headers) = alternation(7_168, 0);
    let draining = Shape {
        name: "7,168 held and drained, the bound tightened half way".into(),
        bytes,
        headers,
        mode: Mode::Structure,
        steps: None,
    };
    let tight = most_figure(&draining);
    let plans = [
        (
            drained,
            Plan {
                first: None,
                then: vec![(3_585 + 3, GENEROUS)],
            },
        ),
        (
            draining,
            Plan {
                first: GENEROUS,
                then: vec![(7_169 + 7_168, Some(tight))],
            },
        ),
    ];
    for (shape, plan) in plans {
        let read = read(&shape, &plan);
        println!(
            "{}: the most figure {}, over the figure live {:.3} (after step {})",
            shape.name, read.most, read.live_k, read.worst_step
        );
        worst = worst.max(read.live_k);
    }
    // A budget newly set, and one tightened, on a reader that drained most of
    // a large hold: the bound then is the most the rest of the reading holds
    // at its peak, the heap within the figure, and the reading ends valid.
    let (bytes, headers) = reversed_chain(2_000);
    let shape = Shape {
        name: "2,000 held".into(),
        bytes,
        headers,
        mode: Mode::Spends,
        steps: None,
    };
    let all = steps_to_end(&shape);
    let rest = {
        let mut reader = open(&shape);
        for _ in 0..all - 100 {
            reader.step().unwrap();
        }
        let mut most = reader.index().held_bytes();
        while reader.step().unwrap() == Progress::Stepped {
            most = most.max(reader.index().held_peak_bytes());
        }
        most.max(reader.index().held_peak_bytes())
    };
    for first in [None, Some(u64::MAX - 1)] {
        let _profiler = dhat::Profiler::builder().testing().build();
        let mut reader = open(&shape)
            .with_stream_memory_budget(StreamMemoryBudget::new().with_index_bytes(first));
        for _ in 0..all - 100 {
            assert_eq!(reader.step().unwrap(), Progress::Stepped);
        }
        let limit = reader.index().held_bytes();
        let live = dhat::HeapStats::get().curr_bytes as u64;
        assert!(
            live as f64 <= SLACK * limit as f64 + C as f64,
            "{first:?}: {live} bytes live under a bound of {limit} (bsv-rs#91)"
        );
        worst = worst.max(live.saturating_sub(C) as f64 / limit as f64);
        let reader = reader
            .with_stream_memory_budget(StreamMemoryBudget::new().with_index_bytes(Some(rest)));
        assert!(
            matches!(reader.run().unwrap(), Verdict::Valid { .. }),
            "{first:?}"
        );
    }
    println!("the most heap over the figure, past C: {worst:.3}");
}

/// The most the index of an unbounded reading of `shape` held at once,
/// read with no profiler.
fn most_figure(shape: &Shape) -> u64 {
    let mut reader = open(shape);
    let mut most = 0;
    while reader.step().unwrap() == Progress::Stepped {
        most = most.max(reader.index().held_peak_bytes());
    }
    most
}

/// The live heap of a reading of `shape` once `steps` steps are read, opened
/// under `first`.
fn live_after(shape: &Shape, steps: usize, first: Option<u64>) -> u64 {
    let _profiler = dhat::Profiler::builder().testing().build();
    let mut reader = bounded(shape, first);
    for _ in 0..steps {
        assert_eq!(reader.step().unwrap(), Progress::Stepped, "{}", shape.name);
    }
    let live = dhat::HeapStats::get().curr_bytes as u64;
    drop(reader);
    live
}

#[test]
fn a_table_of_waits_drained_under_a_bound_holds_what_parents_first_holds_91() {
    let _serial = serial();
    // Two readings written children ahead, each drained, against the same
    // transactions written parents ahead: a child of 3,585 parents (its table
    // of waits grown for 3,585 txids, 8,192 buckets of 57 bytes, drained as
    // each parent folds), and a chain of 2,000 links written backwards (each
    // link waits on the next, the table drained as each released link
    // folds). Under a bound, once the last held transaction is folded the
    // reader holds what the parents-ahead reading holds, but for an emptied
    // node of each ordered table of the held set; with no bound it keeps the
    // table's room, as the line always has.
    let k = 3_585;
    let wide = |child_first| {
        let (bytes, headers) = wide_child_in(k, 0, child_first);
        Shape {
            name: format!("a child of {k} parents, child first: {child_first}"),
            bytes,
            headers,
            mode: Mode::Structure,
            steps: None,
        }
    };
    let (bytes, headers) = reversed_chain(2_000);
    let backwards = Shape {
        name: "a chain of 2,000 links written backwards".into(),
        bytes,
        headers,
        mode: Mode::Spends,
        steps: None,
    };
    let (bytes, headers, _) = chain(2_000);
    let forwards = Shape {
        name: "a chain of 2,000 links".into(),
        bytes,
        headers,
        mode: Mode::Spends,
        steps: None,
    };
    for (children_first, parents_first) in [(wide(true), wide(false)), (backwards, forwards)] {
        let steps = steps_to_end(&children_first);
        let base = live_after(&parents_first, steps_to_end(&parents_first), GENEROUS);
        // A bound from the start, the room given back at each wake (a bound
        // set between two steps gives it back at the next step, held by the
        // unit tests of the held set).
        let bounded = live_after(&children_first, steps, GENEROUS);
        let unbounded = live_after(&children_first, steps, None);
        println!(
            "{}: parents first {base}; children first: bounded {bounded}, no bound \
             {unbounded} (bytes live)",
            children_first.name
        );
        assert!(
            bounded <= base + EMPTIED,
            "{}: {bounded} bytes live, parents first {base} (bsv-rs#91)",
            children_first.name
        );
    }
}

/// `children` transactions of up to `per` inputs each, written ahead, that
/// spend between them output 1 of each of `parents` transactions, a chain
/// from a proven root written after them (each link spending output 0 of the
/// one before): the table of waits grows to `parents` txids, each waited on
/// once, then drains as each parent folds, a child released at its last
/// parent. Every element is small, so the heap read past the element stream's
/// peak is the index's.
fn wide_hold(children: usize, per: usize, parents: usize) -> (Vec<u8>, Headers) {
    let (root_tx, bump, root) = proven(1, HEIGHT);
    let mut prev = root_tx.hash();
    let parent_txs: Vec<Transaction> = (0..parents)
        .map(|i| {
            let link = tx(
                vec![input(prev, 0, true)],
                2,
                9_000 - i as u64 % 1_000,
                true,
            );
            prev = link.hash();
            link
        })
        .collect();
    let mut entries: Vec<Entry> = parent_txs
        .chunks(per)
        .take(children)
        .map(|chunk| {
            Entry::Unproven(tx(
                chunk.iter().map(|q| input(q.hash(), 1, true)).collect(),
                1,
                8_000,
                true,
            ))
        })
        .collect();
    assert_eq!(entries.len(), children);
    entries.push(Entry::Proven(root_tx, 0));
    entries.extend(parent_txs.into_iter().map(Entry::Unproven));
    (
        beef(&[bump], &entries),
        HashMap::from([(u64::from(HEIGHT), root)]),
    )
}

// What the table of waits holds for a held input at its worst is asked of
// the door before it is made: 145 children of 198 inputs each (the last of 161) held on 28,673
// distinct parents, one bucket and one list of one offset each, then drained
// to 14,336, as the table of transactions doubles; read under a bound from the start, and with a bound
// newly set there, every step judged, inside it and after it.
#[test]
fn the_waits_of_a_held_input_at_their_worst_are_asked_for_first_91() {
    let _serial = serial();
    let (bytes, headers) = wide_hold(145, 198, 28_673);
    let shape = Shape {
        name: "145 children held on 28,673 parents, drained".into(),
        bytes,
        headers,
        mode: Mode::Structure,
        steps: None,
    };
    // The children, the grandparent, then 14,337 parents and the 72 children
    // they release: the waits stand at 14,336.
    let drained = 145 + 1 + 14_337 + 72;
    let plans = [
        ("a bound from the start", Plan::generous()),
        (
            "a bound first set at 14,336 waits",
            Plan {
                first: None,
                then: vec![(drained, GENEROUS)],
            },
        ),
    ];
    for (how, plan) in plans {
        let read = read(&shape, &plan);
        println!(
            "{}, {how}: the most figure {}, over the figure live {:.3} (after step {})",
            shape.name, read.most, read.live_k, read.worst_step
        );
    }
}

// A reader of two passes resumed from its cursor holds what it counts: the
// cursor's clone keeps the room of the set of outpoints an earlier pass handed
// in, and the figure says so; a bound below it declines at the opening step
// naming it, and one with room for the tail beside it reads on to the
// verdict. A transaction of 19,116 inputs given twice and one tail
// transaction, resumed before the tail under a bound of 500 bytes.
#[test]
fn a_resumed_two_pass_reader_holds_what_it_counts_91() {
    let _serial = serial();
    let n = 19_116;
    let (parent, bump, root) = proven(n, HEIGHT);
    let p = parent.hash();
    let wide = tx(
        (0..n as u32).map(|v| input(p, v, false)).collect(),
        1,
        1_000,
        false,
    );
    let tail = tx(vec![input(wide.hash(), 0, false)], 1, 900, false);
    let shape = Shape {
        name: "a transaction of 19,116 inputs given twice, then a tail".into(),
        bytes: beef(
            &[bump],
            &[
                Entry::Proven(parent, 0),
                Entry::Unproven(wide.clone()),
                Entry::Unproven(wide),
                Entry::Unproven(tail),
            ],
        ),
        headers: HashMap::from([(u64::from(HEIGHT), root)]),
        mode: Mode::TwoPass,
        steps: None,
    };
    let _profiler = dhat::Profiler::builder().testing().build();
    let cursor = {
        let mut reader = open(&shape);
        for _ in 0..4 {
            assert_eq!(reader.step().unwrap(), Progress::Stepped);
        }
        reader.cursor()
    };
    let held = cursor.index().held_bytes();
    let rest = &shape.bytes[cursor.offset() as usize..];
    // Under a bound below what the cursor's clone holds, the opening step
    // declines naming that figure, before anything is read.
    let verdict = StreamVerifier::resume(cursor.clone(), rest, &shape.headers)
        .with_stream_memory_budget(StreamMemoryBudget::new().with_index_bytes(Some(500)))
        .run()
        .unwrap();
    match verdict {
        Verdict::ReaderDeclined(decline) => assert_eq!(decline.needed, held, "{decline:?}"),
        other => panic!("{other:?}"),
    }
    let mut reader = StreamVerifier::resume(cursor, rest, &shape.headers)
        .with_stream_memory_budget(StreamMemoryBudget::new().with_index_bytes(Some(held + 4096)));
    let verdict = loop {
        let live = dhat::HeapStats::get().curr_bytes as u64;
        let figure = reader.index().held_bytes();
        println!(
            "{live} bytes live, the figure {figure}: {:.3} over it",
            live.saturating_sub(C) as f64 / figure as f64
        );
        assert!(
            live as f64 <= SLACK * figure as f64 + C as f64,
            "{live} bytes live where the figure is {figure} (bsv-rs#91)"
        );
        if let Progress::Verdict(verdict) = reader.step().unwrap() {
            break verdict;
        }
    };
    assert!(verdict.is_valid(), "{verdict:?}");
}

// Nothing sized by the entry is built before the index bound judges a hold:
// one unproven transaction of 7,169 inputs, each on a parent never read,
// declined under a bound of 0, allocates past the element's own peak no
// more than the reader's own parts.
#[test]
fn a_hold_declined_builds_nothing_sized_by_its_entry_91() {
    let _serial = serial();
    let held = tx(
        (0..7_169u64)
            .map(|i| input(phantom(7, i), 0, false))
            .collect(),
        1,
        1,
        false,
    );
    let bytes = beef(&[], &[Entry::Unproven(held)]);
    let headers = Headers::new();
    let element = stream_peak(&bytes);
    let peak = {
        let _profiler = dhat::Profiler::builder().testing().build();
        let verdict = StreamVerifier::structure_only(bytes.as_slice(), &headers, None)
            .with_stream_memory_budget(StreamMemoryBudget::new().with_index_bytes(Some(0)))
            .run()
            .unwrap();
        assert!(verdict.is_decline(), "{verdict:?}");
        dhat::HeapStats::get().max_bytes as u64
    };
    let over = peak.saturating_sub(element);
    println!("the peak {peak}, the element stream's {element}: {over} bytes over");
    assert!(
        over <= C,
        "{over} bytes past the element's peak at the decline (bsv-rs#91)"
    );
}

/// A BUMP of 2^`levels` leaves at `height` that proves `txids` in order, the
/// rest of its level 0 plain hashes: its bytes and its root.
fn part_bump(txids: &[Hash32], levels: u32, height: u32) -> (Vec<u8>, Hash32) {
    let mut row: Vec<Hash32> = txids.to_vec();
    row.extend((txids.len() as u64..1 << levels).map(|i| phantom(9, i)));
    let leaves = row.iter().enumerate().map(|(i, hash)| {
        if i < txids.len() {
            MerklePathLeaf::new_txid(i as u64, Txid::from_wire_bytes(*hash))
        } else {
            MerklePathLeaf::new(i as u64, MerkleHash::from_wire_bytes(*hash))
        }
    });
    let mut path = vec![leaves.collect::<Vec<_>>()];
    path.extend((1..levels).map(|_| Vec::new()));
    // Built by its fields: `new` refuses no repeat, and none is trimmed.
    let bump = MerklePath {
        block_height: height,
        path,
    };
    while row.len() > 1 {
        row = row
            .chunks(2)
            .map(|pair| sha256d(&[pair[0], pair[1]].concat()))
            .collect();
    }
    (bump.to_binary().unwrap(), row[0])
}

/// The worst live heap of `after` against the most the contract allows of
/// its figure: the live bytes, the figure and the allowance there.
fn worst_against_the_contract(after: &[(u64, u64)]) -> (u64, u64, f64) {
    let allowed = |figure: u64| SLACK * figure as f64 + C as f64;
    after
        .iter()
        .skip(1)
        .map(|(live, figure)| (*live, *figure, allowed(*figure)))
        .max_by(|a, b| (a.0 as f64 / a.2).total_cmp(&(b.0 as f64 / b.2)))
        .unwrap()
}

/// A BUMP that carries one txid at two of its leaves where the table of
/// repeats is full to its capacity (7,168 pairs in 8,192 buckets): the second
/// leaf is a pair the table holds, which adds nothing, and the map's own
/// insert once doubled the table there with nothing asked of the ledger, so
/// the heap passed the contract (bsv-rs#91).
#[test]
fn a_txid_carried_twice_by_a_bump_at_a_full_table_stays_within_the_figure_91() {
    let _serial = serial();
    let full: Vec<Hash32> = (0..7_168).map(|i| phantom(1, i)).collect();
    let mut twice = full.clone();
    twice.push(full[0]);
    let (one, one_root) = part_bump(&full, 13, HEIGHT);
    let (two, two_root) = part_bump(&twice, 13, HEIGHT + 1);
    let shape = Shape {
        name: "7,168 txids carried again, one of them twice".into(),
        bytes: beef(&[one, two], &[Entry::TxidOnly(full[0])]),
        headers: HashMap::from([
            (u64::from(HEIGHT), one_root),
            (u64::from(HEIGHT) + 1, two_root),
        ]),
        mode: Mode::Structure,
        steps: None,
    };
    let steps = steps_to_end(&shape);
    let after = live_after_each_step(&shape, steps, &Plan::generous());
    let (live, figure, allowed) = worst_against_the_contract(&after);
    println!("MEASURED {live} bytes live, the figure {figure}, allowed {allowed:.0}");
    assert!(
        live as f64 <= allowed,
        "{live} bytes live where the figure is {figure} (bsv-rs#91)"
    );
}

/// The waits filled to the edge of each doubling of their table, from 64
/// buckets to 8,192, one woken and one held in turn there, then woken down to
/// 15 and to none: a stage a wide child held on the parents that fill the
/// table, its turns each a child held and its parent read. The same churn of
/// the table alone, to 32,768 buckets, is the door's own test
/// (`a_table_of_waits_cycled_at_every_doubling_counts_its_room_91`).
fn waits_cycled_at_every_doubling() -> (Vec<u8>, Headers) {
    let edges: Vec<usize> = (6..=13).map(|bits| (1usize << bits) / 8 * 7).collect();
    let turns: usize = edges.iter().sum();
    let last = edges[edges.len() - 1];
    let (parent, bump, root) = proven(last + turns, HEIGHT);
    let p = parent.hash();
    let parent_of = |vout: usize| tx(vec![input(p, vout as u32, true)], 1, 9_000, true);
    let held_on = |qs: &[Transaction]| {
        let inputs = qs.iter().map(|q| input(q.hash(), 0, true)).collect();
        Entry::Unproven(tx(inputs, 1, 1, true))
    };
    let mut entries = vec![Entry::Proven(parent, 0)];
    let (mut waited, mut vout) = (Vec::new(), 0);
    for edge in edges {
        // One short of the edge, then the edge and one less in turn.
        let more: Vec<Transaction> = (waited.len()..edge - 1)
            .map(|_| {
                vout += 1;
                parent_of(vout - 1)
            })
            .collect();
        entries.push(held_on(&more));
        waited.extend(more);
        for _ in 0..edge {
            let q = parent_of(vout);
            vout += 1;
            entries.push(held_on(std::slice::from_ref(&q)));
            entries.push(Entry::Unproven(q));
        }
    }
    entries.extend(waited.into_iter().rev().map(Entry::Unproven));
    let headers = HashMap::from([(u64::from(HEIGHT), root)]);
    (beef(&[bump], &entries), headers)
}

#[test]
fn the_waits_cycled_at_every_doubling_stay_within_the_figure_91() {
    let _serial = serial();
    let (bytes, headers) = waits_cycled_at_every_doubling();
    let shape = Shape {
        name: "the waits cycled at every doubling, then woken down".into(),
        bytes,
        headers,
        mode: Mode::Structure,
        steps: None,
    };
    let steps = steps_to_end(&shape);
    let after = live_after_each_step(&shape, steps, &Plan::generous());
    let (live, figure, allowed) = worst_against_the_contract(&after);
    println!(
        "MEASURED {live} bytes live, the figure {figure}, allowed {allowed:.0}, {steps} steps"
    );
    assert!(
        live as f64 <= allowed,
        "{live} bytes live where the figure is {figure} (bsv-rs#91)"
    );
}
