//! The index's counts against a walk of its entries (#91): after every step
//! of a reading, inside a transaction paused under a budget, and through a
//! cursor's bytes and a resume, on seeded BEEFs this crate's writer builds.
#![cfg(test)] // Test-only, file-wide: the lexical architecture guards read it so.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // Test code: a failed unwrap is the test failing.

use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};

use super::door::door_tests::Walked;
use super::door::Owns;
use super::held::{Held, Waiters};
use super::*;
use crate::primitives::SeededHashMap;
use crate::primitives::Writer;
use crate::script::{LockingScript, UnlockingScript};
use crate::transaction::{MerklePath, Transaction, TransactionInput, TransactionOutput};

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
    for (txid, entry) in index.txs.iter() {
        let live = held::live_of(entry.outputs.as_deref());
        assert_eq!(entry.live, live, "{at}: an entry's unspent outputs");
        let mut held = index.held;
        held.remove(entry);
        let others = Held::walk(index.txs.iter().filter(|(t, _)| *t != txid).map(|(_, e)| e));
        assert_eq!(held, others, "{at}: the counts with an entry removed");
    }
    assert_eq!(
        index.deferred.bytes,
        index.deferred.bytes_walked().0,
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
        held_bytes_walked(index),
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

/// The figure `held_bytes` answers, read afresh from each collection's
/// room and what its values own (#91): the ledger's running count, kept by
/// every grow, shrink and release of the door, against a walk of the index.
fn held_bytes_walked(index: &BeefIndex) -> u64 {
    index.bumps.walked()
        + index.proven.walked()
        + index.proven_again.walked()
        + index.proven_last.walked()
        + index.txs.walked()
        + index.wanted.walked()
        + index.spent.walked()
        + index.deferred.bytes_walked().1
}

/// The cursor's bytes read back count the entries the cursor's index counts;
/// each side's figure is the bytes its own collections hold, read afresh
/// (a table read back may take another room than the one it was written from).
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

/// A list of the table of waits takes one slot at its opening push, four at
/// the next, and doubles its room when full after that, each room asked of the ledger before it is
/// made (#91): the count follows the room on every target.
#[test]
fn a_list_of_waiters_counts_its_room_at_every_push_91() {
    let mut ledger = door::Ledger::default();
    let mut waiters = Waiters::new();
    for n in 0..1_000 {
        waiters.put(&mut ledger, n).unwrap();
        let room = match n {
            0 => 1,
            1..=3 => 4,
            _ => (n + 1).next_power_of_two(),
        };
        assert_eq!(ledger.held(), waiters.owned(), "at {n}");
        assert_eq!(waiters.owned(), 8 * room, "at {n}");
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

/// A cursor's bytes read back hold the figure of the reader they were
/// written from, after every step, under a bound (#91): each table of the
/// index ends a step at the least room that holds it and the held set is
/// counted from its lengths, so a resumed reader judges what the reader it
/// came from judged. The table of waits drains to nothing.
#[test]
fn a_cursor_read_back_holds_the_figure_of_its_reader_at_every_step_91() {
    let k = 1_000;
    let (bytes, headers) = child_before_its_parents(k);
    let mut reader = StreamVerifier::new(bytes.as_slice(), &headers, None)
        .with_stream_memory_budget(StreamMemoryBudget::new().with_index_bytes(Some(u64::MAX)));
    let mut steps = 0;
    let verdict = loop {
        match reader.step().unwrap() {
            Progress::Stepped => steps += 1,
            Progress::Verdict(verdict) => break verdict,
        }
        let back = Cursor::from_binary(&reader.cursor().to_binary()).unwrap();
        assert_eq!(
            back.index.held_bytes(),
            reader.index().held_bytes(),
            "step {steps}"
        );
    };
    assert!(verdict.is_valid(), "{verdict:?}");
    assert_eq!(reader.judge.index.deferred.waits_len(), 0, "drained");
    assert_eq!(steps, 4 + k as usize, "the child released");
}

/// Two children of one proven parent, written before it: the leading one
/// spends its output 0, the other its output 1 and, with `later`, an output of
/// a transaction written after the parent, which spends its output 2. A txid
/// a second BUMP proves is written ahead of all, so the table of transactions
/// has room for the parent and its fold asks for nothing but the wake.
fn two_children_before_their_parent(later: bool) -> Vec<u8> {
    let mut parent = Transaction::new();
    parent
        .add_input(TransactionInput::new(Transaction::new().txid(), 0))
        .unwrap();
    for _ in 0..3 {
        parent
            .add_output(TransactionOutput::new(1_000, locking(0)))
            .unwrap();
    }
    let child = |vout: u32, outputs: usize, also: Option<&Transaction>| {
        let mut t = Transaction::new();
        t.add_input(spend(&parent, vout)).unwrap();
        if let Some(other) = also {
            t.add_input(spend(other, 0)).unwrap();
        }
        for _ in 0..outputs {
            t.add_output(TransactionOutput::new(1, locking(0))).unwrap();
        }
        t
    };
    let ahead = Transaction::new().txid();
    let mut w = Writer::new();
    w.write_u32_le(BEEF_V2);
    w.write_var_int(2);
    for (txid, height) in [(parent.txid(), HEIGHT), (ahead, HEIGHT + 1)] {
        let bump = MerklePath::from_coinbase_txid(txid, height as u32);
        w.write_bytes(&bump.to_binary().unwrap());
    }
    let after = later.then(|| child(2, 1, None));
    w.write_var_int(4 + u64::from(later));
    w.write_u8(2);
    w.write_bytes(ahead.as_wire_bytes());
    for child in [child(0, 1, None), child(1, 2, after.as_ref())] {
        w.write_u8(0);
        w.write_bytes(&child.to_binary());
    }
    w.write_u8(1);
    w.write_var_int(0);
    w.write_bytes(&parent.to_binary());
    if let Some(after) = after {
        w.write_u8(0);
        w.write_bytes(&after.to_binary());
    }
    w.into_bytes()
}

/// Headers that carry every root.
fn every_root() -> HeadersFn<fn(u64, &Hash32) -> bool> {
    let yes: fn(u64, &Hash32) -> bool = |_, _| true;
    HeadersFn(yes)
}

/// The cursor after the BUMPs of `bytes` and the txid ahead, its position set to the last a
/// position takes, where every later offset saturates to one, and the bytes
/// it reads on.
fn at_the_last_position(bytes: &[u8]) -> (Cursor, &[u8]) {
    let mut reader = StreamVerifier::structure_only(bytes, every_root(), None);
    for _ in 0..3 {
        assert_eq!(reader.step().unwrap(), Progress::Stepped);
    }
    let cursor = reader.cursor();
    let rest = &bytes[saturating_usize(cursor.offset())..];
    let mut stored = cursor.to_binary();
    // The magic's four bytes, the mode byte and the absent subject's.
    stored[6..14].copy_from_slice(&u64::MAX.to_le_bytes());
    (Cursor::from_binary(&stored).unwrap(), rest)
}

/// The index's two figures against a walk of what it holds, and no held
/// transaction waiting on more parents than it names.
fn figures(index: &BeefIndex, at: &str) {
    assert_eq!(index.held_bytes(), held_bytes_walked(index), "{at}: held");
    let owned = index.deferred.bytes_walked().0;
    assert_eq!(index.deferred.bytes, owned, "{at}: the held set");
    let mut held = index.deferred.held.values();
    assert!(held.all(|tx| tx.missing <= tx.inputs.len()), "{at}: waits");
}

/// What the index counts against a walk of it, and nothing left held.
fn nothing_held(index: &BeefIndex, at: &str) {
    check(index, at);
    assert_eq!(index.deferred(), (0, 0), "{at}: the held set");
}

/// Two transactions held at one stream offset (#91): a cursor whose position
/// is the last a `u64` holds gives every later entry that offset, so one
/// parent wakes the offset twice. The count of the parents it waits on once
/// passed zero there, a panic where overflow is checked.
#[test]
fn a_resumed_cursor_that_holds_two_at_one_offset_wakes_them_once_91() {
    let bytes = two_children_before_their_parent(false);
    let (cursor, rest) = at_the_last_position(&bytes);
    let mut reader = StreamVerifier::resume(cursor, rest, every_root());
    let verdict = loop {
        match reader.step().unwrap() {
            Progress::Stepped => figures(reader.index(), "held twice"),
            Progress::Verdict(verdict) => break verdict,
        }
    };
    assert!(verdict.is_valid(), "{verdict:?}");
    nothing_held(reader.index(), "the end");
}

/// The same by the public fold, whose caller names the offsets (#91): two
/// elements at one offset, then the parent of both.
#[test]
fn the_public_fold_of_two_elements_at_one_offset_wakes_them_once_91() {
    let bytes = two_children_before_their_parent(false);
    let mut index = BeefIndex::structure_only();
    for element in BeefStream::new(bytes.as_slice()) {
        let mut element = element.unwrap();
        if let Element::Tx { offset, body, .. } = &mut element {
            let at = std::mem::take(offset);
            body.inputs.iter_mut().for_each(|i| i.at -= at);
            body.outputs.iter_mut().for_each(|o| o.at -= at);
        }
        index.fold(&element, &every_root()).unwrap();
        figures(&index, "folded at one offset");
    }
    nothing_held(&index, "the end");
}

/// A wake is judged at what it makes where one offset waits on a parent
/// twice (#91): at every bound the call that declines leaves the cursor's
/// bytes as they stood.
#[test]
fn a_wake_of_one_offset_twice_is_judged_before_it_changes_anything_91() {
    for later in [false, true] {
        let bytes = two_children_before_their_parent(later);
        let (cursor, rest) = at_the_last_position(&bytes);
        let mut reader = StreamVerifier::resume(cursor.clone(), rest, every_root());
        let mut most = 0;
        while reader.step().unwrap() == Progress::Stepped {
            most = most.max(reader.index().held_peak_bytes());
        }
        let mut declines = 0;
        for limit in 0..=most {
            let mut reader = StreamVerifier::resume(cursor.clone(), rest, every_root())
                .with_stream_memory_budget(StreamMemoryBudget::new().with_index_bytes(Some(limit)));
            let mut before = reader.cursor().to_binary();
            loop {
                match reader.step().unwrap() {
                    Progress::Stepped => before = reader.cursor().to_binary(),
                    Progress::Verdict(Verdict::ReaderDeclined(_)) => {
                        let after = reader.cursor().to_binary();
                        assert_eq!(after, before, "{later}: declined at {limit}");
                        declines += 1;
                        break;
                    }
                    Progress::Verdict(_) => break,
                }
            }
            assert!(reader.index().held_peak_bytes() <= limit.max(reader.index().held_bytes()));
        }
        assert!(declines > 0, "{later}");
    }
}

/// A clone of a reader's index is the caller's value (#91): it keeps the
/// count of what it holds and none of the reader's limit, so its public
/// folds never answer the reader's decline.
#[test]
fn a_clone_of_a_readers_index_answers_no_decline_91() {
    let bytes = two_children_before_their_parent(false);
    let elements: Vec<Element> = BeefStream::new(bytes.as_slice())
        .map(|element| element.unwrap())
        .collect();
    // The reader stops at its BUMP under one bound, past it under the other.
    for (limit, stepped) in [(400, false), (1_000, true)] {
        let mut reader = StreamVerifier::new(bytes.as_slice(), every_root(), None)
            .with_stream_memory_budget(StreamMemoryBudget::new().with_index_bytes(Some(limit)));
        assert_eq!(reader.step().unwrap() == Progress::Stepped, stepped);
        let mut own = reader.index().clone();
        assert_eq!(own.held_bytes(), reader.index().held_bytes(), "{limit}");
        assert_eq!(own.held_peak_bytes(), own.held_bytes(), "{limit}");
        for (i, element) in elements.iter().enumerate().skip(usize::from(stepped)) {
            let folded = match element {
                Element::Bump(bump) => own.fold_bump(bump, true),
                other => own.fold(other, &every_root()),
            };
            assert_eq!(folded, Ok(()), "{limit}: element {i}");
        }
        nothing_held(&own, "a clone read to the end");
        assert!(own.held_peak_bytes() > limit, "{limit}: past the bound");
        // The reader the clone was taken from keeps its limit.
        let verdict = reader.run().unwrap();
        assert!(verdict.is_decline(), "{limit}: {verdict:?}");
    }
}

/// A spender that records several coins against a maker the bundle makes,
/// the maker folded after the spender: the maker's fold lets those coins go
/// and the set settles to its least room, so the reader's held bytes equal a
/// cursor round trip's at every step, the set's shrink included (#91).
fn spender_before_maker(k: u32) -> (Vec<u8>, SeededHashMap<u64, Hash32>) {
    let mut maker = Transaction::new();
    maker
        .add_input(TransactionInput::new(Transaction::new().txid(), 0))
        .unwrap();
    for _ in 0..k {
        // A non-trivial locking script so the maker's fold sets the held peak,
        // and the spent set's shrink at that fold is read against a real figure.
        maker
            .add_output(TransactionOutput::new(1_000, locking(500)))
            .unwrap();
    }
    let mut spender = Transaction::new();
    for v in 0..k {
        spender.add_input(spend(&maker, v)).unwrap();
    }
    spender
        .add_output(TransactionOutput::new(500, locking(0)))
        .unwrap();
    let bump_s = MerklePath::from_coinbase_txid(spender.txid(), HEIGHT as u32);
    let bump_m = MerklePath::from_coinbase_txid(maker.txid(), HEIGHT as u32 + 1);
    let headers = [(HEIGHT, spender.hash()), (HEIGHT + 1, maker.hash())]
        .into_iter()
        .collect();
    let mut w = Writer::new();
    w.write_u32_le(BEEF_V2);
    w.write_var_int(2);
    w.write_bytes(&bump_s.to_binary().unwrap());
    w.write_bytes(&bump_m.to_binary().unwrap());
    w.write_var_int(2);
    w.write_u8(1);
    w.write_var_int(0);
    w.write_bytes(&spender.to_binary());
    w.write_u8(1);
    w.write_var_int(1);
    w.write_bytes(&maker.to_binary());
    (w.into_bytes(), headers)
}

#[test]
fn a_shrinking_spent_set_holds_the_figure_of_its_reader_at_every_step_91() {
    let (bytes, headers) = spender_before_maker(5);
    for two_pass in [false, true] {
        let mut reader = if two_pass {
            StreamVerifier::retaining(
                bytes.as_slice(),
                &headers,
                None,
                referenced_outpoints(bytes.as_slice()).unwrap(),
            )
        } else {
            StreamVerifier::new(bytes.as_slice(), &headers, None)
        }
        .with_stream_memory_budget(StreamMemoryBudget::new().with_index_bytes(Some(u64::MAX)));
        let verdict = loop {
            match reader.step().unwrap() {
                Progress::Stepped => {}
                Progress::Verdict(verdict) => break verdict,
            }
            let back = Cursor::from_binary(&reader.cursor().to_binary()).unwrap();
            assert_eq!(
                back.index.held_bytes(),
                reader.index().held_bytes(),
                "two_pass {two_pass}: a reader and its cursor round trip hold the same bytes"
            );
        };
        assert!(verdict.is_valid(), "two_pass {two_pass}: {verdict:?}");
    }
}

#[test]
fn a_reader_does_not_decline_at_the_unbounded_peak_of_a_shrinking_spent_set_91() {
    let (bytes, headers) = spender_before_maker(5);
    for two_pass in [false, true] {
        // The unbounded peak.
        let mut peak = 0;
        let mut reader = if two_pass {
            StreamVerifier::retaining(
                bytes.as_slice(),
                &headers,
                None,
                referenced_outpoints(bytes.as_slice()).unwrap(),
            )
        } else {
            StreamVerifier::new(bytes.as_slice(), &headers, None)
        }
        .with_stream_memory_budget(StreamMemoryBudget::new().with_index_bytes(Some(u64::MAX)));
        loop {
            match reader.step().unwrap() {
                Progress::Stepped => peak = peak.max(reader.index().held_peak_bytes()),
                Progress::Verdict(verdict) => {
                    assert!(verdict.is_valid(), "two_pass {two_pass}: {verdict:?}");
                    peak = peak.max(reader.index().held_peak_bytes());
                    break;
                }
            }
        }
        // At a bound equal to the unbounded peak the reader must not decline.
        let mut reader = if two_pass {
            StreamVerifier::retaining(
                bytes.as_slice(),
                &headers,
                None,
                referenced_outpoints(bytes.as_slice()).unwrap(),
            )
        } else {
            StreamVerifier::new(bytes.as_slice(), &headers, None)
        }
        .with_stream_memory_budget(StreamMemoryBudget::new().with_index_bytes(Some(peak)));
        let verdict = loop {
            match reader.step().unwrap() {
                Progress::Stepped => {}
                Progress::Verdict(verdict) => break verdict,
            }
        };
        assert!(
            verdict.is_valid(),
            "two_pass {two_pass}: a reader at a bound equal to its own peak must not decline: {verdict:?}"
        );
    }
}
