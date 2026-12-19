//! The index's counts against a walk of its entries (#91): after every step
//! of a reading, inside a transaction paused under a budget, and through a
//! cursor's bytes and a resume, on seeded BEEFs this crate's writer builds.
#![cfg(test)] // Test-only, file-wide: the lexical architecture guards read it so.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // Test code: a failed unwrap is the test failing.

use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};

#[cfg(target_pointer_width = "64")]
use super::deferred::{HeldInput, HeldOutput, HeldSpends, HeldTx};
#[cfg(target_pointer_width = "64")]
use super::held::Waiter;
use super::held::{rate, Held, Waiters, FIRST_ROOM};
use super::*;
use crate::primitives::Writer;
use crate::script::{LockingScript, UnlockingScript};
use crate::transaction::{
    MerklePath, MockChainTracker, Transaction, TransactionInput, TransactionOutput,
};

const HEIGHT: u64 = 1_000;
const CASES: u64 = 120;

/// A locking script of `len` bytes and a few more that an empty unlocking
/// script spends: a minimal push of `len` bytes, dropped, then `OP_1`.
fn locking(len: usize) -> LockingScript {
    let mut bytes = match len {
        0 => vec![0x00],
        1..=75 => vec![len as u8],
        76..=255 => vec![0x4c, len as u8],
        _ => vec![0x4d, (len & 0xff) as u8, (len >> 8) as u8],
    };
    bytes.extend(std::iter::repeat_n(0x5a, len));
    bytes.extend([0x75, 0x51]);
    LockingScript::from_binary(&bytes).unwrap()
}

fn spend(prev: &Transaction, vout: u32) -> TransactionInput {
    let mut input = TransactionInput::new(prev.txid(), vout);
    input.set_unlocking_script(UnlockingScript::from_binary(&[]).unwrap());
    input
}

/// A seeded BEEF: a proven funding transaction, unproven transactions that
/// spend outputs of the earlier ones at random and leave others unspent,
/// and a sink that spends output 0 of every one of them, so the sink is an
/// atomic subject. Without a subject, a txid-only entry another BUMP proves,
/// a third BUMP that proves the funding transaction again, a second copy of
/// the funding transaction and, last, the txid-only entry's transaction in
/// full are written too.
struct Case {
    seed: u64,
    bytes: Vec<u8>,
    headers: SeededHashMap<u64, Hash32>,
    subject: Option<Hash32>,
}

fn case(seed: u64) -> Case {
    let mut rng = StdRng::seed_from_u64(seed);
    let mut funding = Transaction::new();
    funding
        .add_input(TransactionInput::new(
            Transaction::new().txid(), // any txid: a proven transaction's inputs are not followed
            0,
        ))
        .unwrap();
    for _ in 0..rng.random_range(2..6u32) {
        funding
            .add_output(TransactionOutput::new(
                1_000_000,
                locking(rng.random_range(0..300)),
            ))
            .unwrap();
    }
    // The unspent outputs, output 0 of each kept for the sink and the
    // funding transaction's last for the txid-only entry's transaction.
    let mut open: Vec<(usize, u32)> = (1..funding.output_count() as u32).map(|v| (0, v)).collect();
    funding
        .add_output(TransactionOutput::new(
            1_000,
            locking(rng.random_range(0..300)),
        ))
        .unwrap();
    let stub_vout = funding.output_count() as u32 - 1;
    let mut txs = vec![funding];
    for _ in 0..rng.random_range(1..7) {
        let mut tx = Transaction::new();
        let n_in = rng.random_range(1..=open.len().clamp(1, 3));
        for _ in 0..n_in {
            if open.is_empty() {
                break;
            }
            let (from, vout) = open.swap_remove(rng.random_range(0..open.len()));
            tx.add_input(spend(&txs[from], vout)).unwrap();
        }
        if tx.input_count() == 0 {
            break;
        }
        for _ in 0..rng.random_range(2..5u32) {
            tx.add_output(TransactionOutput::new(0, locking(rng.random_range(0..300))))
                .unwrap();
        }
        let at = txs.len();
        open.extend((1..tx.output_count() as u32).map(|v| (at, v)));
        txs.push(tx);
    }
    let mut sink = Transaction::new();
    for tx in &txs {
        sink.add_input(spend(tx, 0)).unwrap();
    }
    sink.add_output(TransactionOutput::new(0, locking(rng.random_range(0..300))))
        .unwrap();
    txs.push(sink);

    let with_subject = rng.random_bool(0.5);
    let mut unproven: Vec<&Transaction> = txs[1..].iter().collect();
    if rng.random_bool(0.5) {
        unproven.reverse(); // children first: each held for a parent (bsv-rs#240)
    }
    let stub = {
        let mut t = Transaction::new();
        t.add_input(spend(&txs[0], stub_vout)).unwrap();
        t.add_output(TransactionOutput::new(1, locking(1))).unwrap();
        t
    };
    let mut bumps = vec![MerklePath::from_coinbase_txid(txs[0].txid(), HEIGHT as u32)];
    let mut headers: SeededHashMap<u64, Hash32> =
        std::iter::once((HEIGHT, txs[0].hash())).collect();
    if !with_subject {
        bumps.push(MerklePath::from_coinbase_txid(
            stub.txid(),
            HEIGHT as u32 + 1,
        ));
        headers.insert(HEIGHT + 1, stub.hash());
        // The funding txid proven again at a later height: a txid a later
        // BUMP carries again, held in its own table.
        bumps.push(MerklePath::from_coinbase_txid(
            txs[0].txid(),
            HEIGHT as u32 + 2,
        ));
        headers.insert(HEIGHT + 2, txs[0].hash());
    }
    let mut w = Writer::new();
    w.write_u32_le(BEEF_V2);
    w.write_var_int(bumps.len() as u64);
    for b in &bumps {
        w.write_bytes(&b.to_binary().unwrap());
    }
    let extra = if with_subject { 0 } else { 3 };
    w.write_var_int((1 + unproven.len() + extra) as u64);
    let proven = |w: &mut Writer| {
        w.write_u8(1);
        w.write_var_int(0);
        w.write_bytes(&txs[0].to_binary());
    };
    proven(&mut w);
    if !with_subject {
        w.write_u8(2);
        w.write_bytes(stub.txid().as_wire_bytes());
    }
    for tx in unproven {
        w.write_u8(0);
        w.write_bytes(&tx.to_binary());
    }
    if !with_subject {
        proven(&mut w); // a repeat: its outputs are not kept again
                        // The txid-only entry's transaction in full: its entry made raw.
        w.write_u8(1);
        w.write_var_int(1);
        w.write_bytes(&stub.to_binary());
    }
    Case {
        seed,
        bytes: w.into_bytes(),
        headers,
        subject: with_subject.then(|| txs.last().unwrap().hash()),
    }
}

/// What the walk says the index holds, and what its doors answer.
fn check(index: &BeefIndex, at: &str) -> Held {
    let walked = Held::walk(index.txs.values());
    assert_eq!(index.held, walked, "{at}: the counts against the walk");
    // Each entry taken out of the counts leaves what a walk of the others counts.
    for (txid, entry) in &index.txs {
        let mut held = index.held;
        held.remove(entry);
        let others = Held::walk(index.txs.iter().filter(|(t, _)| *t != txid).map(|(_, e)| e));
        assert_eq!(held, others, "{at}: the counts with an entry removed");
    }
    assert_eq!(
        index.deferred.bytes,
        index.deferred.bytes_walked(),
        "{at}: the held set's figure against a walk"
    );
    assert!(
        index
            .deferred
            .waits_walked(|txid| index.txs.contains_key(txid)),
        "{at}: the waits against a walk"
    );
    assert_eq!(
        index.held_bytes(),
        held_bytes_walked(index, walked),
        "{at}: held_bytes against a walk"
    );
    let (count, bytes) = index.retained_outputs();
    let (c, b) = index
        .txs
        .values()
        .flat_map(|e| e.outputs.iter().flat_map(|o| o.iter()).flatten())
        .fold((0, 0), |(c, b), out| (c + 1, b + out.script.len() as u64));
    assert_eq!((count, bytes), (c, b), "{at}: retained_outputs");
    let edges: usize = index.txs.values().map(|e| e.prevs.len()).sum();
    let tables = index.bumps.len() + index.proven.len() + index.proven_again.len();
    assert_eq!(
        index.entries(),
        (tables + index.txs.len() + edges) as u64,
        "{at}: entries"
    );
    walked
}

/// The figure `held_bytes` answers, from a walk of the entries and of the
/// transactions held for a parent, each count at its rate.
fn held_bytes_walked(index: &BeefIndex, walked: Held) -> u64 {
    let [_, script_bytes, slots, edges] = walked.counts();
    rate::BUMP * index.bumps.len() as u64
        + rate::PROVEN * (index.proven.len() + index.proven_again.len()) as u64
        + rate::TX * index.txs.len() as u64
        + rate::WANTED * index.wanted_charged
        + rate::SLOT * slots
        + script_bytes
        + rate::EDGE * edges
        + index.deferred.bytes_walked()
}

/// The cursor's bytes read back count the entries the cursor's index counts,
/// and answer the same figure: a reader resumed from it reads on from the
/// figure the cursor was taken at.
fn check_cursor(cursor: &Cursor, at: &str) {
    check(&cursor.index, at);
    let again = Cursor::from_binary(&cursor.to_binary()).unwrap();
    check(&again.index, at);
    assert_eq!(
        again.index.held, cursor.index.held,
        "{at}: through the cursor's bytes"
    );
    assert_eq!(
        again.index.deferred(),
        cursor.index.deferred(),
        "{at}: the held set"
    );
    assert_eq!(
        again.index.held_bytes(),
        cursor.index.held_bytes(),
        "{at}: the figure through the cursor's bytes"
    );
}

/// What the readings of the cases reached, so a generator that stops
/// reaching a path fails rather than passes on less.
#[derive(Default, Debug)]
struct Reach {
    retained: u64,
    spent: u64,
    dropped: u64,
    edges: u64,
    deferred: u64,
    wanted: u64,
    proven_again: u64,
    removed_edges: u64,
    paused: u64,
    resumed: u64,
}

type Reader<'a> = StreamVerifier<&'a [u8], &'a SeededHashMap<u64, Hash32>>;

fn open(case: &Case, two_pass: bool) -> Reader<'_> {
    let bytes = case.bytes.as_slice();
    if two_pass {
        let referenced = referenced_outpoints(bytes).unwrap();
        StreamVerifier::retaining(bytes, &case.headers, case.subject, referenced)
    } else {
        StreamVerifier::new(bytes, &case.headers, case.subject)
    }
}

fn read(case: &Case, two_pass: bool, rng: &mut StdRng, reach: &mut Reach) {
    let mut reader = open(case, two_pass);
    let mut before = check(reader.index(), "start").counts();
    let mut step = 0;
    loop {
        step += 1;
        let budget = rng.random_bool(0.3);
        let mut calls = 0;
        let mut spent = || {
            calls += 1;
            budget && calls > 1
        };
        let timed = reader.step_until(&mut spent).unwrap();
        let at = format!("seed {}, step {step}", case.seed);
        let [outputs, _, slots, edges] = check(reader.index(), &at).counts();
        reach.retained += u64::from(outputs > 0);
        reach.spent += u64::from(outputs < before[0]);
        reach.dropped += u64::from(slots < before[2]);
        reach.edges += u64::from(edges > 0);
        let index = reader.index();
        reach.deferred += u64::from(index.deferred().1 > 0);
        reach.wanted += u64::from(index.wanted_outpoints().is_some_and(|n| n > 0));
        reach.proven_again += u64::from(!index.proven_again.is_empty());
        // An entry with edges, whose edges differ from the other entries' together.
        reach.removed_edges += u64::from(index.txs.values().any(|e| {
            let own = e.prevs.len() as u64;
            own > 0 && own != edges - own
        }));
        before = [outputs, 0, slots, edges];
        check_cursor(&reader.cursor(), &at);
        match timed {
            Timed::Paused => reach.paused += 1,
            Timed::Progress(Progress::Stepped) => {}
            Timed::Progress(Progress::Verdict(verdict)) => {
                assert!(verdict.is_valid(), "{at}: {verdict:?}");
                return;
            }
        }
        if rng.random_bool(0.2) {
            let cursor = Cursor::from_binary(&reader.cursor().to_binary()).unwrap();
            let offset = saturating_usize(cursor.offset());
            reader = StreamVerifier::resume(cursor, &case.bytes[offset..], &case.headers);
            check(reader.index(), &format!("{at}, resumed"));
            reach.resumed += 1;
        }
    }
}

use crate::primitives::saturating_usize;

#[test]
fn the_held_counts_equal_a_walk_of_the_index_at_every_step_91() {
    let mut reach = Reach::default();
    let mut rng = StdRng::seed_from_u64(91);
    for seed in 0..CASES {
        let case = case(seed);
        for two_pass in [false, true] {
            read(&case, two_pass, &mut rng, &mut reach);
        }
    }
    // Every path of the upkeep reached many times over.
    for (name, n) in [
        ("retained", reach.retained),
        ("spent", reach.spent),
        ("dropped", reach.dropped),
        ("edges", reach.edges),
        ("deferred", reach.deferred),
        ("wanted", reach.wanted),
        ("proven_again", reach.proven_again),
        ("removed_edges", reach.removed_edges),
        ("paused", reach.paused),
        ("resumed", reach.resumed),
    ] {
        assert!(n >= 20, "{name} reached {n} times: {reach:?}");
    }
}

#[test]
fn held_bytes_counts_each_part_of_the_index_91() {
    // One proven funding transaction of two or more outputs, read with spends
    // checked: its BUMP, then the transaction's entry, its table's slots and
    // its outputs' scripts, each at its rate.
    let case = case(7);
    let mut reader = open(&case, false);
    reader.step().unwrap(); // the BUMP
    let index = reader.index();
    assert_eq!(index.proven.len(), 1);
    assert_eq!(index.held_bytes(), 40 + 41);
    reader.step().unwrap(); // a second BUMP or the funding transaction
    let index = reader.index();
    let (_, script_bytes) = index.retained_outputs();
    let [_, _, slots, edges] = index.held.counts();
    let expected = 40 * index.bumps.len() as u64
        + 41 * (index.proven.len() + index.proven_again.len()) as u64
        + 105 * index.txs.len() as u64
        + 24 * slots
        + script_bytes
        + 32 * edges
        + index.deferred.bytes;
    assert_eq!(index.held_bytes(), expected);
}

/// The rates are the sizes of what they cover on a 64-bit target, written
/// once as numbers (#91): a build of another width counts the same figure,
/// and the compile-time assertion of `held.rs` holds each at or above its
/// size there.
#[cfg(target_pointer_width = "64")]
#[test]
fn the_rates_are_the_sizes_of_a_64_bit_target_91() {
    let pairs = [
        (rate::BUMP, size_of::<(u64, Hash32)>()),
        (rate::PROVEN, size_of::<(Hash32, u64)>() + 1),
        (rate::TX, size_of::<(Hash32, TxEntry)>() + 1),
        (rate::EDGE, size_of::<Hash32>()),
        (rate::SLOT, size_of::<Option<Retained>>()),
        (rate::WANTED, size_of::<(Hash32, u32)>() + 1),
        (rate::HELD_TX, size_of::<(u64, HeldTx)>() + 8),
        (
            rate::HELD_INPUT,
            size_of::<HeldInput>()
                + size_of::<(Hash32, Waiters)>()
                + 1
                + FIRST_ROOM * size_of::<Waiter>(),
        ),
        (rate::SPENDS, size_of::<HeldSpends>()),
        (rate::UNLOCKING, size_of::<Box<[u8]>>()),
        (rate::HELD_OUTPUT, size_of::<HeldOutput>()),
    ];
    for (i, (rate, size)) in pairs.into_iter().enumerate() {
        assert_eq!(rate, size as u64, "rate {i}");
    }
}

/// A list of the table of waits takes the room the held input's rate counts
/// at its first push (#91), and holds under twice its length after: the
/// standard library's growth, which the rate stands on, on every target.
#[test]
fn a_list_of_waiters_takes_four_slots_at_its_first_push_91() {
    let mut waiters = Waiters::new();
    waiters.push(0);
    assert_eq!(waiters.capacity(), FIRST_ROOM);
    for n in 2..=1_000 {
        waiters.push(n);
        let len = waiters.len();
        assert!(
            waiters.capacity() <= FIRST_ROOM.max(2 * len - 1),
            "{} slots of room at {len}",
            waiters.capacity()
        );
    }
}

/// A child of `k` parents written before them, each parent spending an
/// output of a proven transaction: the child held on `k` txids, each parent's
/// fold a wake, the child released after the last.
fn child_before_its_parents(k: u32) -> (Vec<u8>, SeededHashMap<u64, Hash32>) {
    let mut funding = Transaction::new();
    funding
        .add_input(TransactionInput::new(Transaction::new().txid(), 0))
        .unwrap();
    for _ in 0..k {
        funding
            .add_output(TransactionOutput::new(1_000, locking(0)))
            .unwrap();
    }
    let parents: Vec<Transaction> = (0..k)
        .map(|v| {
            let mut t = Transaction::new();
            t.add_input(spend(&funding, v)).unwrap();
            t.add_output(TransactionOutput::new(900, locking(0)))
                .unwrap();
            t
        })
        .collect();
    let mut child = Transaction::new();
    for parent in &parents {
        child.add_input(spend(parent, 0)).unwrap();
    }
    child
        .add_output(TransactionOutput::new(800, locking(0)))
        .unwrap();
    let bump = MerklePath::from_coinbase_txid(funding.txid(), HEIGHT as u32);
    let headers = std::iter::once((HEIGHT, funding.hash())).collect();
    let mut w = Writer::new();
    w.write_u32_le(BEEF_V2);
    w.write_var_int(1);
    w.write_bytes(&bump.to_binary().unwrap());
    w.write_var_int(2 + u64::from(k));
    w.write_u8(0);
    w.write_bytes(&child.to_binary());
    w.write_u8(1);
    w.write_var_int(0);
    w.write_bytes(&funding.to_binary());
    for parent in &parents {
        w.write_u8(0);
        w.write_bytes(&parent.to_binary());
    }
    (w.into_bytes(), headers)
}

/// Under an index bound the table of waits gives its room back as it drains
/// (#91), at the fold that wakes a txid: after every step its room is under
/// four times its length and a few, and none once the last parent has
/// folded, before the child it released is; with no bound the table keeps
/// its room, as it always has. Both readings end valid.
#[test]
fn under_a_bound_the_table_of_waits_follows_its_length_at_every_step_91() {
    let k = 1_000;
    let (bytes, headers) = child_before_its_parents(k);
    let drained = 3 + k as usize; // the BUMP, the child, the funding, the parents
    for limit in [Some(u64::MAX), None] {
        let mut reader = StreamVerifier::structure_only(bytes.as_slice(), &headers, None)
            .with_stream_memory_budget(StreamMemoryBudget::new().with_index_bytes(limit));
        let mut steps = 0;
        let verdict = loop {
            match reader.step().unwrap() {
                Progress::Stepped => steps += 1,
                Progress::Verdict(verdict) => break verdict,
            }
            let (room, len) = reader.judge.index.deferred.waits_room();
            if steps == drained {
                assert_eq!(len, 0, "the last parent folded");
                assert_eq!(
                    room == 0,
                    limit.is_some(),
                    "{limit:?}: {room} after the drain"
                );
            }
            if limit.is_some() {
                assert!(
                    room <= 4 * len + 3,
                    "step {steps}: room {room}, length {len}"
                );
            }
        };
        assert!(verdict.is_valid(), "{limit:?}: {verdict:?}");
        assert_eq!(steps, drained + 1, "the child released");
    }
}

/// A source of one chunk, for the asynchronous reader.
struct Whole(Option<Vec<u8>>);

impl AsyncByteSource for Whole {
    fn next_chunk(
        &mut self,
    ) -> impl std::future::Future<Output = std::io::Result<Option<Vec<u8>>>> {
        core::future::ready(Ok(self.0.take()))
    }
}

/// A bound first set, or set again, on a reader whose table of waits has
/// drained with no bound gives that table's room back at the call, on both
/// readers (#91); a budget with no index bound leaves it as it is.
#[test]
fn a_bound_set_on_a_drained_reader_gives_the_table_of_waits_back_91() {
    let (bytes, headers) = child_before_its_parents(1_000);
    let bound = |limit| StreamMemoryBudget::new().with_index_bytes(limit);
    let mut sync = StreamVerifier::structure_only(bytes.as_slice(), &headers, None);
    let verdict = loop {
        if let Progress::Verdict(verdict) = sync.step().unwrap() {
            break verdict;
        }
    };
    assert!(verdict.is_valid(), "{verdict:?}");
    let (room, len) = sync.judge.index.deferred.waits_room();
    assert!(room >= 1_000 && len == 0, "drained, the room kept: {room}");
    let sync = sync.with_stream_memory_budget(bound(None));
    assert_eq!(
        sync.judge.index.deferred.waits_room(),
        (room, 0),
        "no bound"
    );
    let sync = sync.with_stream_memory_budget(bound(Some(u64::MAX)));
    assert_eq!(sync.judge.index.deferred.waits_room(), (0, 0), "a bound");

    let funding = headers.get(&HEIGHT).unwrap();
    let mut tracker = MockChainTracker::new(HEIGHT as u32 + 200);
    tracker.add_root(HEIGHT as u32, display_hex(funding));
    let mut not_sync = AsyncStreamVerifier::new(None);
    let verdict = futures::executor::block_on(not_sync.run(&mut Whole(Some(bytes)), &tracker));
    assert!(verdict.unwrap().is_valid());
    let (room, len) = not_sync.judge.index.deferred.waits_room();
    assert!(room >= 1_000 && len == 0, "drained, the room kept: {room}");
    let not_sync = not_sync.with_stream_memory_budget(bound(None));
    assert_eq!(
        not_sync.judge.index.deferred.waits_room(),
        (room, 0),
        "no bound"
    );
    let not_sync = not_sync.with_stream_memory_budget(bound(Some(1 << 20)));
    assert_eq!(
        not_sync.judge.index.deferred.waits_room(),
        (0, 0),
        "a bound"
    );
}
