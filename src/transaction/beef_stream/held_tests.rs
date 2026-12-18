//! The index's counts against a walk of its entries (#91): after every step
//! of a reading, inside a transaction paused under a budget, and through a
//! cursor's bytes and a resume, on seeded BEEFs this crate's writer builds.
#![cfg(test)] // Test-only, file-wide: the lexical architecture guards read it so.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // Test code: a failed unwrap is the test failing.

use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};

use super::held::{settle, settle_set, settled_heap, table_heap, tree_heap, Held};
use super::*;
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
    for (txid, entry) in &index.txs {
        let mut held = index.held;
        held.remove(entry);
        let others = Held::walk(index.txs.iter().filter(|(t, _)| *t != txid).map(|(_, e)| e));
        assert_eq!(held, others, "{at}: the counts with an entry removed");
    }
    assert_eq!(
        index.deferred.heap(),
        index.deferred.heap_walked(),
        "{at}: the held set against a walk"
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

/// The bytes `held_bytes` answers, from a walk of the entries and of the
/// transactions held for a parent, and the capacity each table reports.
fn held_bytes_walked(index: &BeefIndex, walked: Held) -> u64 {
    let [_, script_bytes, slots, edges] = walked.counts();
    let wanted = index
        .wanted
        .as_ref()
        .map_or(0, |wanted| table_heap::<(Hash32, u32)>(wanted.capacity()));
    (bumps_room(index) * size_of::<(u64, Hash32)>()) as u64
        + table_heap::<(Hash32, u64)>(index.proven.capacity())
        + table_heap::<(Hash32, u64)>(index.proven_again.capacity())
        + table_heap::<(Hash32, TxEntry)>(index.txs.capacity())
        + wanted
        + slots * size_of::<Option<Retained>>() as u64
        + script_bytes
        + edges * 32
        + index.deferred.heap_walked()
}

/// The cursor's bytes read back count the entries the cursor's index counts.
/// The heap of each is its own tables' (`held_bytes` against a walk, in
/// `check`): an index read back built its tables afresh, so their room may
/// differ from the room of the tables it was written from.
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

#[test]
fn held_bytes_counts_each_part_of_the_index_91() {
    // One proven funding transaction of two outputs, read with spends checked:
    // its BUMP's vector and table, then the transaction's table and its two
    // outputs' slots and scripts, each table at the capacity it reports.
    let case = case(7);
    let mut reader = open(&case, false);
    reader.step().unwrap(); // the BUMP
    let index = reader.index();
    let bump = (bumps_room(index) * size_of::<(u64, Hash32)>()) as u64;
    let proven = table_heap::<(Hash32, u64)>(index.proven.capacity());
    assert!(bump > 0 && proven > 0);
    assert_eq!(index.held_bytes(), bump + proven);
    reader.step().unwrap(); // a second BUMP or the funding transaction
    let index = reader.index();
    let (_, script_bytes) = index.retained_outputs();
    let [_, _, slots, edges] = index.held.counts();
    let expected = (bumps_room(index) * size_of::<(u64, Hash32)>()) as u64
        + table_heap::<(Hash32, u64)>(index.proven.capacity())
        + table_heap::<(Hash32, u64)>(index.proven_again.capacity())
        + table_heap::<(Hash32, TxEntry)>(index.txs.capacity())
        + slots * size_of::<Option<Retained>>() as u64
        + script_bytes
        + edges * 32
        + index.deferred.heap();
    assert_eq!(index.held_bytes(), expected);
}

/// The room of the vector of BUMP roots: 4, then doubled, as pushes grow it.
fn bumps_room(index: &BeefIndex) -> usize {
    let len = index.bumps.len();
    let grown = if len == 0 {
        0
    } else {
        len.next_power_of_two().max(4)
    };
    grown.max(index.bumps.capacity())
}

/// A hash table's heap from the capacity it reports: four buckets at a
/// capacity of 3, eight at 7, sixteen at 14, each a `T` and a control byte,
/// and one group of 16 control bytes more; nothing for a table never grown.
#[test]
fn a_table_is_counted_by_its_buckets_91() {
    assert_eq!(table_heap::<[u8; 40]>(0), 0);
    assert_eq!(table_heap::<[u8; 40]>(3), 4 * 40 + 4 + 16);
    assert_eq!(table_heap::<[u8; 40]>(7), 8 * 40 + 8 + 16);
    assert_eq!(table_heap::<[u8; 40]>(14), 16 * 40 + 16 + 16);
    assert_eq!(table_heap::<[u8; 40]>(28), 32 * 40 + 32 + 16);
    // A capacity tombstones lowered still names the buckets it lies in.
    assert_eq!(table_heap::<[u8; 40]>(20), 32 * 40 + 32 + 16);
    // The data rounds up to the control bytes' 16-byte alignment.
    assert_eq!(table_heap::<[u8; 12]>(3), 48 + 4 + 16);
    assert_eq!(table_heap::<[u8; 12]>(usize::MAX), u64::MAX);
    let mut map: SeededHashMap<u64, u64> = SeededHashMap::default();
    for i in 0..1000 {
        map.insert(i, i);
        let buckets = (map.capacity() * 8).div_ceil(7).next_power_of_two().max(4);
        assert!(buckets >= map.len(), "{i}");
    }
}

/// The buckets a table holds, read where the marks of removals cannot lower
/// them: a cleared copy reports the whole room of its buckets.
fn buckets_heap<T: Clone + Eq + std::hash::Hash>(table: &SeededHashSet<T>) -> u64 {
    let mut probe = table.clone();
    probe.clear();
    table_heap::<T>(probe.capacity())
}

/// A table grown by inserts and settled after each removal holds the fewest
/// buckets for its entries at every length (#91), so its heap is
/// `settled_heap` of its length, through a fill and a drain in an order that
/// leaves the marks of removals, and through a drain in the order of the fill.
#[test]
fn a_settled_table_holds_the_fewest_buckets_at_every_length_91() {
    for order in [0u64, 1] {
        let mut table: SeededHashSet<u64> = SeededHashSet::default();
        for n in 0..2_000u64 {
            table.insert(n.wrapping_mul(0x9E37_79B9_7F4A_7C15));
            assert_eq!(buckets_heap(&table), settled_heap::<u64>(table.len()));
        }
        for n in 0..2_000u64 {
            let key = if order == 0 { n } else { 1_999 - n };
            let before = table.len();
            assert!(table.remove(&key.wrapping_mul(0x9E37_79B9_7F4A_7C15)));
            settle_set(&mut table, before);
            assert_eq!(
                buckets_heap(&table),
                settled_heap::<u64>(table.len()),
                "after {n} removals"
            );
        }
        assert_eq!(table.capacity(), 0, "an emptied table lets its buckets go");
    }
    let mut map: SeededHashMap<u64, usize> = SeededHashMap::default();
    for n in 0..300u64 {
        map.insert(n, 1);
    }
    for n in 0..300u64 {
        let before = map.len();
        map.remove(&n);
        settle(&mut map, before);
        let mut probe = map.clone();
        probe.clear();
        assert_eq!(
            table_heap::<(u64, usize)>(probe.capacity()),
            settled_heap::<(u64, usize)>(map.len())
        );
    }
}

/// An ordered table is counted at one internal node per five entries past
/// the root, the most its nodes may take: nothing empty, one node to five
/// entries, two to ten.
#[test]
fn an_ordered_table_is_counted_at_its_most_nodes_91() {
    let word = size_of::<usize>();
    let node = ((word + 11 * 8 + 11 * 8 + 4).next_multiple_of(8) + 12 * word) as u64;
    assert_eq!(tree_heap::<u64, u64>(0), 0);
    assert_eq!(tree_heap::<u64, u64>(1), node);
    assert_eq!(tree_heap::<u64, u64>(5), node);
    assert_eq!(tree_heap::<u64, u64>(6), 2 * node);
    assert_eq!(tree_heap::<u64, u64>(usize::MAX), u64::MAX);
}
