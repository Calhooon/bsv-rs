//! The memory budget a caller sets on the streaming readers (bsv-rs#91):
//! `StreamMemoryBudget { element_bytes, index_bytes }`, off by default, and the
//! one decline past a bound, `ReaderDecline`, carried as
//! `Verdict::ReaderDeclined` and `StreamError::ReaderDeclined`.
//!
//! The rules held here, each by a test that fails without it: a budget that
//! bounds nothing changes no step and no cursor; a decline is never read as
//! valid or invalid at any door; the element bound is judged at the length,
//! before a byte the length promises is read; the index bound is judged by
//! `BeefIndex::held_bytes` at the entry that passes it, named at its own offset;
//! the two readers and a resumed cursor decline alike; a budget of exactly what
//! a BEEF needs passes and one byte less declines. The heap proof of the third
//! rule is `beef_stream_memory_bound_heap_91.rs`.
//!
//! The fixture is the crate's own writer's: a parent proven by a one-leaf BUMP
//! and a chain of version-2 transactions, each spending the one before with a
//! push the parent's `OP_DROP OP_1` drops. Every outpoint is synthetic.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code: a failed unwrap is the test failing

use std::collections::HashMap;
use std::future::Future;
use std::io::Read;

use bsv_rs::primitives::Writer;
use bsv_rs::script::{LockingScript, Script, UnlockingScript};
use bsv_rs::transaction::beef_stream::{
    AsyncByteSource, Hash32, InputRef, Leaf, OutputRef, StreamError,
};
use bsv_rs::transaction::{
    AsyncStreamVerifier, Beef, BeefStream, Cursor, Element, MerklePath, MockChainTracker, Progress,
    ReaderDecline, StreamMemoryBound, StreamMemoryBudget, StreamVerifier, Transaction,
    TransactionInput, TransactionOutput, Verdict,
};

const HEIGHT: u32 = 800_000;
const OP_DROP: u8 = 0x75;
const OP_1: u8 = 0x51;

struct Fixture {
    beef: Vec<u8>,
    headers: HashMap<u64, Hash32>,
    /// The chain's last transaction.
    subject: Hash32,
}

/// A locking script that drops the unlocking push, answers true, and carries
/// `pad` bytes more after an `OP_RETURN`-free push it drops itself.
fn lock(pad: usize) -> LockingScript {
    let mut script = Script::new();
    script.write_opcode(OP_DROP);
    if pad > 0 {
        script.write_bin(&vec![0x6b; pad]).write_opcode(OP_DROP);
    }
    script.write_opcode(OP_1);
    LockingScript::from_binary(&script.to_binary()).unwrap()
}

/// The BEEF of a chain: a proven parent, then one transaction a figure of
/// `pads`, each spending the one before, its output's script padded by that
/// figure.
fn chain(parent_pad: usize, pads: &[usize]) -> Fixture {
    let mut parent = Transaction::new();
    let mut phantom = TransactionInput::new("aa".repeat(32).parse().unwrap(), 0);
    phantom.set_unlocking_script(UnlockingScript::new());
    parent.add_input(phantom).unwrap();
    parent
        .add_output(TransactionOutput::new(100_000, lock(parent_pad)))
        .unwrap();
    parent.merkle_path = Some(MerklePath::from_coinbase_txid(parent.txid(), HEIGHT));
    let root = parent.hash();

    let mut tip = parent;
    for (i, pad) in pads.iter().enumerate() {
        let mut unlock = Script::new();
        unlock.write_bin(&[0x5a; 8]);
        let mut input = TransactionInput::with_source_transaction(tip, 0);
        input.set_unlocking_script(UnlockingScript::from_binary(&unlock.to_binary()).unwrap());
        let mut next = Transaction::new();
        next.set_version(2);
        next.add_input(input).unwrap();
        next.add_output(TransactionOutput::new(90_000 - i as u64, lock(*pad)))
            .unwrap();
        tip = next;
    }
    Fixture {
        subject: tip.hash(),
        beef: tip.to_beef(false).unwrap(),
        headers: HashMap::from([(u64::from(HEIGHT), root)]),
    }
}

/// The BEEF with its transactions written last to earliest: every unproven
/// transaction ahead of the parent it spends, held until the parent is in.
fn reversed(bytes: &[u8]) -> Vec<u8> {
    let beef = Beef::from_binary(bytes).unwrap();
    let mut writer = Writer::new();
    writer.write_u32_le(beef.version);
    writer.write_var_int(beef.bumps().len() as u64);
    for bump in beef.bumps() {
        bump.to_writer(&mut writer).unwrap();
    }
    writer.write_var_int(beef.txs().len() as u64);
    for entry in beef.txs().iter().rev() {
        entry.to_writer(&mut writer, beef.version).unwrap();
    }
    writer.into_bytes()
}

fn elements(bytes: &[u8]) -> Vec<Element> {
    BeefStream::new(bytes).map(Result::unwrap).collect()
}

/// What the reader holds of an element at its end, by the budget's model.
fn need(element: &Element) -> u64 {
    let n = match element {
        Element::Bump(bump) => {
            let leaves: usize = bump.levels.iter().map(Vec::len).sum();
            leaves * (size_of::<Leaf>() + size_of::<(u8, u64)>())
        }
        Element::Tx { body, .. } => {
            body.raw.len()
                + body.inputs.len() * size_of::<InputRef>()
                + body.outputs.len() * size_of::<OutputRef>()
        }
        Element::TxidOnly { .. } => 0,
    };
    n as u64
}

fn element_budget(bytes: u64) -> StreamMemoryBudget {
    StreamMemoryBudget::new().with_element_bytes(Some(bytes))
}

fn index_budget(bytes: u64) -> StreamMemoryBudget {
    StreamMemoryBudget::new().with_index_bytes(Some(bytes))
}

fn read(f: &Fixture, budget: StreamMemoryBudget) -> Verdict {
    StreamVerifier::new(f.beef.as_slice(), &f.headers, None)
        .with_stream_memory_budget(budget)
        .run()
        .unwrap()
}

fn declined(verdict: &Verdict) -> &ReaderDecline {
    match verdict {
        Verdict::ReaderDeclined(decline) => decline,
        other => panic!("expected the reader's decline: {other:?}"),
    }
}

/// What the index holds after each step of an unbounded reading, to its end:
/// the spend-checking reader, or the structure reader held to the subject (an
/// edge an input is then kept at the fold).
fn held_after_each_step(f: &Fixture, structure: bool) -> Vec<u64> {
    let mut reader = if structure {
        StreamVerifier::structure_only(f.beef.as_slice(), &f.headers, Some(f.subject))
    } else {
        StreamVerifier::new(f.beef.as_slice(), &f.headers, None)
    };
    let mut held = Vec::new();
    loop {
        match reader.step().unwrap() {
            Progress::Stepped => held.push(reader.index().held_bytes()),
            Progress::Verdict(verdict) => {
                assert!(verdict.is_valid(), "{verdict:?}");
                return held;
            }
        }
    }
}

struct Chunks(Vec<Vec<u8>>);
impl Chunks {
    fn of(bytes: &[u8], size: usize) -> Self {
        let mut chunks: Vec<Vec<u8>> = bytes.chunks(size).map(<[u8]>::to_vec).collect();
        chunks.reverse();
        Self(chunks)
    }
}
impl AsyncByteSource for Chunks {
    fn next_chunk(&mut self) -> impl Future<Output = std::io::Result<Option<Vec<u8>>>> {
        std::future::ready(Ok(self.0.pop()))
    }
}

fn tracker(f: &Fixture) -> MockChainTracker {
    let mut tracker = MockChainTracker::new(HEIGHT);
    let mut root = f.headers[&u64::from(HEIGHT)];
    root.reverse();
    tracker.add_root(HEIGHT, bsv_rs::primitives::to_hex(&root));
    tracker
}

// Rule 1: with no bound set, the reading is the reading with no budget.
#[test]
fn a_budget_that_bounds_nothing_changes_no_step_and_no_cursor_91() {
    assert_eq!(StreamMemoryBudget::new(), StreamMemoryBudget::default());
    assert_eq!(StreamMemoryBudget::new().element_bytes, None);
    assert_eq!(StreamMemoryBudget::new().index_bytes, None);
    let straight = chain(40, &[300, 20, 700]);
    let back = Fixture {
        beef: reversed(&straight.beef),
        headers: straight.headers.clone(),
        subject: straight.subject,
    };
    for f in [&straight, &back] {
        let mut plain = StreamVerifier::new(f.beef.as_slice(), &f.headers, None);
        let mut unbounded = StreamVerifier::new(f.beef.as_slice(), &f.headers, None)
            .with_stream_memory_budget(StreamMemoryBudget::new());
        loop {
            let (a, b) = (plain.step().unwrap(), unbounded.step().unwrap());
            assert_eq!(a, b);
            assert_eq!(plain.cursor().to_binary(), unbounded.cursor().to_binary());
            if let Progress::Verdict(verdict) = a {
                assert!(verdict.is_valid(), "{verdict:?}");
                break;
            }
        }
    }
}

// Rule 2: a decline is never a valid verdict and never an invalid one, at any
// door of the stream readers that answers "valid or not".
#[test]
fn a_decline_is_never_read_as_valid_or_invalid_at_any_door_91() {
    let f = chain(40, &[300, 20, 700]);
    assert!(read(&f, StreamMemoryBudget::new()).is_valid());
    for budget in [element_budget(64), index_budget(64)] {
        // `run`, `Verdict::is_valid` and `Verdict::is_decline`.
        let verdict = read(&f, budget.clone());
        declined(&verdict);
        assert!(!verdict.is_valid());
        assert!(verdict.is_decline());
        assert!(!matches!(
            verdict,
            Verdict::Invalid { .. } | Verdict::Valid { .. }
        ));
        // `step`, and the verdict latched: every later step answers it.
        let mut stepped = StreamVerifier::new(f.beef.as_slice(), &f.headers, None)
            .with_stream_memory_budget(budget.clone());
        let latched = loop {
            if let Progress::Verdict(verdict) = stepped.step().unwrap() {
                break verdict;
            }
        };
        assert_eq!(latched, verdict);
        assert_eq!(stepped.step().unwrap(), Progress::Verdict(verdict));
        // The structure-only reader.
        let structure = StreamVerifier::structure_only(f.beef.as_slice(), &f.headers, None)
            .with_stream_memory_budget(budget)
            .run()
            .unwrap();
        declined(&structure);
    }
    // A verdict on the bytes is no decline.
    assert!(!read(&f, StreamMemoryBudget::new()).is_decline());
    let mut broken = Fixture {
        beef: f.beef.clone(),
        headers: f.headers.clone(),
        subject: f.subject,
    };
    broken.beef.push(0);
    let invalid = read(&broken, StreamMemoryBudget::new());
    assert!(matches!(invalid, Verdict::Invalid { .. }), "{invalid:?}");
    assert!(!invalid.is_decline() && !invalid.is_valid());

    // `BeefStream`: the decline is an error of its own, never `Refused`, and
    // the stream ends there as it ends on a refusal.
    let mut stream =
        BeefStream::new(f.beef.as_slice()).with_stream_memory_budget(element_budget(64));
    let stopped = loop {
        match stream.next_element() {
            Ok(Some(_)) => {}
            Ok(None) => panic!("the stream reached its end under a 64-byte element bound"),
            Err(error) => break error,
        }
    };
    let StreamError::ReaderDeclined(decline) = &stopped else {
        panic!("expected the reader's decline: {stopped:?}");
    };
    assert_eq!(decline.bound, StreamMemoryBound::Element);
    assert_eq!(stopped.to_string(), decline.to_string());
    assert!(stream.next().is_none());
    let mut iterated =
        BeefStream::new(f.beef.as_slice()).with_stream_memory_budget(element_budget(64));
    assert!(iterated.any(|item| matches!(item, Err(StreamError::ReaderDeclined(_)))));
    assert!(iterated.next().is_none());
    // The stream keeps no index: its index bound bounds nothing.
    let unbounded = BeefStream::new(f.beef.as_slice()).with_stream_memory_budget(index_budget(0));
    assert_eq!(
        unbounded.map(Result::unwrap).count(),
        elements(&f.beef).len()
    );
}

/// A source that hands out one byte a read and counts them.
struct ByteByByte<'a> {
    bytes: &'a [u8],
    served: usize,
}
impl Read for ByteByByte<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match (self.bytes.get(self.served), buf.first_mut()) {
            (Some(byte), Some(slot)) => {
                *slot = *byte;
                self.served += 1;
                Ok(1)
            }
            _ => Ok(0),
        }
    }
}

// Rule 3: the element bound is judged at the script's length: the decline is
// answered before one byte of the script is read from the source.
#[test]
fn the_element_bound_is_judged_at_the_script_length_91() {
    const LIMIT: u64 = 64 * 1024;
    let f = chain(70_000, &[]);
    let all = elements(&f.beef);
    let (ordinal, offset, body) = all
        .iter()
        .enumerate()
        .find_map(|(i, element)| match element {
            Element::Tx { offset, body, .. } => Some((i as u64, *offset, body)),
            _ => None,
        })
        .unwrap();
    let script = body.outputs[0].script.clone();
    assert!(script.len() > 70_000);
    let needed = (script.end + size_of::<InputRef>() + size_of::<OutputRef>()) as u64;

    let mut source = ByteByByte {
        bytes: &f.beef,
        served: 0,
    };
    let verdict = StreamVerifier::new(&mut source, &f.headers, None)
        .with_stream_memory_budget(element_budget(LIMIT))
        .run()
        .unwrap();
    let decline = declined(&verdict);
    assert_eq!(decline.offset, offset, "the transaction's leading byte");
    assert_eq!(decline.element, ordinal);
    assert_eq!(decline.bound, StreamMemoryBound::Element);
    assert_eq!(decline.limit, LIMIT);
    assert_eq!(decline.needed, needed, "known at the length, whole");
    assert_eq!(
        source.served as u64,
        offset + script.start as u64,
        "nothing of the script was read"
    );
    assert_eq!(
        decline.to_string(),
        format!(
            "the reader declined at its element memory bound: element {ordinal} at offset {offset} needs {needed} bytes, the limit is {LIMIT}"
        )
    );
}

// Rule 3, a BUMP: its leaf is judged before it is kept.
#[test]
fn a_bump_past_the_element_bound_is_declined_at_its_leaf_91() {
    let f = chain(0, &[10]);
    let leaf = (size_of::<Leaf>() + size_of::<(u8, u64)>()) as u64;
    let Element::Bump(bump) = &elements(&f.beef)[0] else {
        panic!("the BUMP leads");
    };
    let verdict = read(&f, element_budget(leaf - 1));
    let decline = declined(&verdict);
    assert_eq!(
        (decline.offset, decline.element, decline.bound),
        (bump.offset, 0, StreamMemoryBound::Element)
    );
    assert_eq!((decline.limit, decline.needed), (leaf - 1, leaf));
}

// Rule 4: the index bound is judged by the reader's own count, at the entry
// that passes it, named at that entry's offset.
#[test]
fn the_index_bound_declines_at_the_entry_that_passes_it_91() {
    let f = chain(40, &[300, 20, 700, 5]);
    let all = elements(&f.beef);
    let held = held_after_each_step(&f, false);
    assert_eq!(held.len(), all.len(), "in order, one step an element");
    for (i, element) in all.iter().enumerate() {
        // The first entry to hold more than every entry before it.
        if held[..i].iter().any(|before| *before >= held[i]) {
            continue;
        }
        let limit = held[i] - 1;
        let verdict = read(&f, index_budget(limit));
        let decline = declined(&verdict);
        assert_eq!(decline.offset, element.offset(), "entry {i}");
        assert_eq!(decline.element, i as u64);
        assert_eq!(decline.bound, StreamMemoryBound::Index);
        assert_eq!((decline.limit, decline.needed), (limit, held[i]));
    }
    assert!(held[0] > 0 && held.windows(2).any(|w| w[1] > w[0]));
}

// Rule 4, out of order: a transaction held for a parent counts where it is
// held, and one released later is named at its own offset, the reader standing
// at the last element read.
#[test]
fn a_held_entry_and_a_released_one_are_named_at_their_own_offsets_91() {
    let straight = chain(40, &[300, 20, 700, 5]);
    let f = Fixture {
        beef: reversed(&straight.beef),
        headers: straight.headers.clone(),
        subject: straight.subject,
    };
    let all = elements(&f.beef);
    let last = all.len() as u64 - 1;
    for structure in [false, true] {
        let held = held_after_each_step(&f, structure);
        assert!(
            held.len() > all.len(),
            "the releases are steps of their own"
        );
        // The entries a step folds: the elements, then the held transactions
        // in wire order (each waits on the one written after it).
        let released: Vec<&Element> = all[1..all.len() - 1].iter().rev().collect();
        let entry_of = |step: usize| all.get(step).unwrap_or_else(|| released[step - all.len()]);
        let mut at_a_release = 0;
        for step in 0..held.len() {
            if held[..step].iter().any(|before| *before >= held[step]) {
                continue;
            }
            let limit = held[step] - 1;
            let reader = if structure {
                StreamVerifier::structure_only(f.beef.as_slice(), &f.headers, Some(f.subject))
            } else {
                StreamVerifier::new(f.beef.as_slice(), &f.headers, None)
            };
            let verdict = reader
                .with_stream_memory_budget(index_budget(limit))
                .run()
                .unwrap();
            let decline = declined(&verdict);
            let entry = entry_of(step);
            assert_eq!(decline.offset, entry.offset(), "step {step}");
            assert_eq!(decline.element, (step as u64).min(last), "step {step}");
            assert_eq!((decline.limit, decline.needed), (limit, held[step]));
            at_a_release += usize::from(step >= all.len());
        }
        if structure {
            assert!(at_a_release > 0, "a release passed the bound: {held:?}");
        }
    }
}

// Rule 5 (the cells over every BEEF of the tree are
// `tests/beef_two_readers_agree.rs`): the asynchronous reader, at any chunk
// size, and a reading resumed from any cursor decline with the same fields.
#[tokio::test]
async fn the_asynchronous_reader_and_a_resumed_cursor_decline_alike_91() {
    let straight = chain(40, &[300, 20, 700, 5]);
    let back = Fixture {
        beef: reversed(&straight.beef),
        headers: straight.headers.clone(),
        subject: straight.subject,
    };
    for f in [&straight, &back] {
        let tracker = tracker(f);
        let largest = elements(&f.beef).iter().map(need).max().unwrap();
        let peak = *held_after_each_step(f, false).iter().max().unwrap();
        for budget in [
            element_budget(largest - 1),
            element_budget(largest / 2),
            index_budget(peak - 1),
            index_budget(peak / 2),
            index_budget(0),
            StreamMemoryBudget::new()
                .with_element_bytes(Some(largest - 1))
                .with_index_bytes(Some(peak / 2)),
        ] {
            let sync = read(f, budget.clone());
            declined(&sync);
            for size in [1, 7, 16 * 1024, f.beef.len()] {
                let mut reader =
                    AsyncStreamVerifier::new(None).with_stream_memory_budget(budget.clone());
                let mut source = Chunks::of(&f.beef, size);
                let verdict = reader.run(&mut source, &tracker).await.unwrap();
                assert_eq!(verdict, sync, "chunks of {size} under {budget:?}");
                // Latched: a second drive answers the decline again.
                assert_eq!(reader.run(&mut source, &tracker).await.unwrap(), sync);
            }
            // A reading resumed from every cursor before the decline.
            let mut plain = StreamVerifier::new(f.beef.as_slice(), &f.headers, None)
                .with_stream_memory_budget(budget.clone());
            while plain.step().unwrap() == Progress::Stepped {
                let cursor = Cursor::from_binary(&plain.cursor().to_binary()).unwrap();
                let rest = &f.beef[cursor.offset() as usize..];
                let resumed = StreamVerifier::resume(cursor.clone(), rest, &f.headers)
                    .with_stream_memory_budget(budget.clone())
                    .run()
                    .unwrap();
                assert_eq!(
                    resumed,
                    sync,
                    "resumed at {} under {budget:?}",
                    cursor.offset()
                );
                let mut reader =
                    AsyncStreamVerifier::resume(cursor).with_stream_memory_budget(budget.clone());
                let verdict = reader
                    .run(&mut Chunks::of(rest, 5), &tracker)
                    .await
                    .unwrap();
                assert_eq!(verdict, sync);
            }
        }
    }
}

// Rule 6: a budget of exactly what a BEEF needs passes; one byte less declines.
#[tokio::test]
async fn a_budget_of_exactly_what_a_beef_needs_passes_and_one_byte_less_declines_91() {
    let straight = chain(40, &[300, 20, 700, 5]);
    let back = Fixture {
        beef: reversed(&straight.beef),
        headers: straight.headers.clone(),
        subject: straight.subject,
    };
    for f in [&straight, &back] {
        let tracker = tracker(f);
        let largest = elements(&f.beef).iter().map(need).max().unwrap();
        let peak = *held_after_each_step(f, false).iter().max().unwrap();
        let exact = StreamMemoryBudget::new()
            .with_element_bytes(Some(largest))
            .with_index_bytes(Some(peak));
        assert!(read(f, exact.clone()).is_valid());
        let mut reader = AsyncStreamVerifier::new(None).with_stream_memory_budget(exact.clone());
        let verdict = reader.run(&mut Chunks::of(&f.beef, 9), &tracker).await;
        assert!(verdict.unwrap().is_valid());

        let verdict = read(f, exact.clone().with_element_bytes(Some(largest - 1)));
        let decline = declined(&verdict);
        assert_eq!(decline.bound, StreamMemoryBound::Element);
        assert_eq!((decline.limit, decline.needed), (largest - 1, largest));

        let verdict = read(f, exact.with_index_bytes(Some(peak - 1)));
        let decline = declined(&verdict);
        assert_eq!(decline.bound, StreamMemoryBound::Index);
        assert_eq!((decline.limit, decline.needed), (peak - 1, peak));
    }
}

// The budget is no cursor state, and a decline is a place to continue from:
// the cursor after it, resumed under a budget that admits the rest, reads to
// the verdict of the whole.
#[test]
fn a_cursor_carries_no_budget_and_a_decline_resumes_under_a_larger_one_91() {
    let straight = chain(40, &[300, 20, 700, 5]);
    let back = Fixture {
        beef: reversed(&straight.beef),
        headers: straight.headers.clone(),
        subject: straight.subject,
    };
    for f in [&straight, &back] {
        let whole = read(f, StreamMemoryBudget::new());
        assert!(whole.is_valid());
        let largest = elements(&f.beef).iter().map(need).max().unwrap();
        let held = held_after_each_step(f, false);
        let peak = *held.iter().max().unwrap();
        let mut budgets = vec![element_budget(largest - 1), element_budget(200)];
        budgets.extend(held.iter().map(|h| index_budget(h - 1)));
        budgets.push(index_budget(peak / 3));
        for budget in budgets {
            let mut reader = StreamVerifier::new(f.beef.as_slice(), &f.headers, None)
                .with_stream_memory_budget(budget);
            let verdict = loop {
                if let Progress::Verdict(verdict) = reader.step().unwrap() {
                    break verdict;
                }
            };
            if verdict.is_valid() {
                continue;
            }
            declined(&verdict);
            let cursor = Cursor::from_binary(&reader.cursor().to_binary()).unwrap();
            let rest = &f.beef[cursor.offset() as usize..];
            // No budget rides the cursor: a resume with none set reads on.
            let resumed = StreamVerifier::resume(cursor.clone(), rest, &f.headers);
            assert_eq!(resumed.run().unwrap(), whole, "after {verdict:?}");
            let ample = StreamMemoryBudget::new()
                .with_element_bytes(Some(largest))
                .with_index_bytes(Some(peak));
            let resumed =
                StreamVerifier::resume(cursor, rest, &f.headers).with_stream_memory_budget(ample);
            assert_eq!(resumed.run().unwrap(), whole, "after {verdict:?}");
        }
    }
}
