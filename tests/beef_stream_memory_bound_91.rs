//! The memory budget a caller sets on the streaming readers (bsv-rs#91):
//! `StreamMemoryBudget { element_bytes, index_bytes }`, off by default, and the
//! one decline past a bound, `ReaderDecline`, carried as
//! `Verdict::ReaderDeclined` and `StreamError::ReaderDeclined`.
//!
//! The rules held here, each by a test that fails without it: a budget that
//! bounds nothing changes no step and no cursor; a decline is never read as
//! valid or invalid at any door; the element bound is judged at the length,
//! before a byte the length promises is read; the index bound is judged by
//! the bytes the index asks for and holds at the entry that passes it, named at its own offset;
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
    AsyncByteSource, ChainTip, Hash32, InputRef, Leaf, OutputRef, StreamError,
};
use bsv_rs::transaction::{
    AsyncStreamVerifier, Beef, BeefStream, ChainTracker, ChainTrackerError, Cursor, Element,
    MerklePath, MockChainTracker, Progress, ReaderDecline, StreamMemoryBound, StreamMemoryBudget,
    StreamVerifier, Timed, Transaction, TransactionInput, TransactionOutput, Verdict,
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
            bump.levels.len() * size_of::<Vec<Leaf>>()
                + leaves * (size_of::<Leaf>() + size_of::<(u8, u64)>())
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
    steps_of(f, structure).held
}

/// After each step of an unbounded reading, what the index holds and the
/// most it held at once inside the step, and that most inside the step that
/// answered the verdict.
struct Steps {
    held: Vec<u64>,
    peak: Vec<u64>,
    verdict_peak: u64,
}

impl Steps {
    /// The most the index held at once over the whole reading: the least
    /// index bound it reads under.
    fn most(&self) -> u64 {
        self.peak.iter().copied().fold(self.verdict_peak, u64::max)
    }
}

fn steps_of(f: &Fixture, structure: bool) -> Steps {
    let mut reader = if structure {
        StreamVerifier::structure_only(f.beef.as_slice(), &f.headers, Some(f.subject))
    } else {
        StreamVerifier::new(f.beef.as_slice(), &f.headers, None)
    };
    let (mut held, mut peak) = (Vec::new(), Vec::new());
    loop {
        let step = reader.step().unwrap();
        let index = reader.index();
        match step {
            Progress::Stepped => {
                held.push(index.held_bytes());
                peak.push(index.held_peak_bytes());
            }
            Progress::Verdict(verdict) => {
                assert!(verdict.is_valid(), "{verdict:?}");
                let verdict_peak = index.held_peak_bytes();
                return Steps {
                    held,
                    peak,
                    verdict_peak,
                };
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
            Ok(None) => panic!("the stream reached its end under an element bound of 64 bytes"),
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
    // Its table of levels, one slot a level of the tree, is held first.
    let levels = (bump.levels.len() * size_of::<Vec<Leaf>>()) as u64;
    let verdict = read(&f, element_budget(levels + leaf - 1));
    let decline = declined(&verdict);
    assert_eq!(
        (decline.offset, decline.element, decline.bound),
        (bump.offset, 0, StreamMemoryBound::Element)
    );
    assert_eq!(
        (decline.limit, decline.needed),
        (levels + leaf - 1, levels + leaf)
    );
}

// Rule 4: the index bound is judged by the reader's own count, at the entry
// that passes it, named at that entry's offset: the most the index holds at
// once in the step that folds it, its bytes asked for and still held.
#[test]
fn the_index_bound_declines_at_the_entry_that_passes_it_91() {
    let f = chain(40, &[300, 20, 700, 5]);
    let all = elements(&f.beef);
    let held = steps_of(&f, false).peak;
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
// held, at the entry that holds it, by the most its step held at once; a
// release frees more than its fold leaves, so the figure after it falls.
#[test]
fn a_held_entry_and_a_released_one_are_named_at_their_own_offsets_91() {
    let straight = chain(40, &[300, 20, 700, 5, 9, 9, 9, 9, 9, 9]);
    let f = Fixture {
        beef: reversed(&straight.beef),
        headers: straight.headers.clone(),
        subject: straight.subject,
    };
    let all = elements(&f.beef);
    let last = all.len() as u64 - 1;
    for structure in [false, true] {
        let steps = steps_of(&f, structure);
        let (held, peak) = (&steps.held, &steps.peak);
        assert!(
            held.len() > all.len(),
            "the releases are steps of their own"
        );
        // The entries a step folds: the elements, then the held transactions
        // in wire order (each waits on the one written after it).
        let released: Vec<&Element> = all[1..all.len() - 1].iter().rev().collect();
        let entry_of = |step: usize| all.get(step).unwrap_or_else(|| released[step - all.len()]);
        for step in 0..held.len() {
            // A step that holds more at once than every one before: the bound
            // set just below it before that step (a bound set between steps
            // is judged at the next, #91) declines at the entry the step
            // folds.
            if peak[..step].iter().any(|before| *before >= peak[step]) {
                continue;
            }
            let limit = peak[step] - 1;
            let mut reader = if structure {
                StreamVerifier::structure_only(f.beef.as_slice(), &f.headers, Some(f.subject))
            } else {
                StreamVerifier::new(f.beef.as_slice(), &f.headers, None)
            };
            for _ in 0..step {
                assert_eq!(reader.step().unwrap(), Progress::Stepped);
            }
            let verdict = reader
                .with_stream_memory_budget(index_budget(limit))
                .run()
                .unwrap();
            let decline = declined(&verdict);
            let entry = entry_of(step);
            assert_eq!(decline.offset, entry.offset(), "step {step}");
            assert_eq!(decline.element, (step as u64).min(last), "step {step}");
            assert_eq!((decline.limit, decline.needed), (limit, peak[step]));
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
        let peak = steps_of(f, false).most();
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
        let peak = steps_of(f, false).most();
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
        let peak = steps_of(f, false).most();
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

// ---------------------------------------------------------------------------
// The bound at every moment (#91): a budget set or tightened
// on a reader that holds something is judged by what it holds now, and a
// decline is never read as an end.
// ---------------------------------------------------------------------------

/// The BEEF of a proven parent of `n` outputs and one child that spends them
/// all, so a reading can pause between the child's inputs.
fn fan(n: usize) -> Fixture {
    let mut parent = Transaction::new();
    let mut phantom = TransactionInput::new("aa".repeat(32).parse().unwrap(), 0);
    phantom.set_unlocking_script(UnlockingScript::new());
    parent.add_input(phantom).unwrap();
    for _ in 0..n {
        parent
            .add_output(TransactionOutput::new(10_000, lock(0)))
            .unwrap();
    }
    parent.merkle_path = Some(MerklePath::from_coinbase_txid(parent.txid(), HEIGHT));
    let root = parent.hash();
    let mut child = Transaction::new();
    for vout in 0..n {
        let mut unlock = Script::new();
        unlock.write_bin(&[0x5a; 8]);
        let mut input = TransactionInput::with_source_transaction(parent.clone(), vout as u32);
        input.set_unlocking_script(UnlockingScript::from_binary(&unlock.to_binary()).unwrap());
        child.add_input(input).unwrap();
    }
    child
        .add_output(TransactionOutput::new(1_000, lock(0)))
        .unwrap();
    Fixture {
        subject: child.hash(),
        beef: child.to_beef(false).unwrap(),
        headers: HashMap::from([(u64::from(HEIGHT), root)]),
    }
}

/// The reading of `f` from `cursor` under `budget`, synchronous.
fn resumed(f: &Fixture, cursor: &Cursor, budget: StreamMemoryBudget) -> (Verdict, Cursor) {
    let rest = &f.beef[cursor.offset() as usize..];
    let mut reader =
        StreamVerifier::resume(cursor.clone(), rest, &f.headers).with_stream_memory_budget(budget);
    let verdict = loop {
        if let Progress::Verdict(verdict) = reader.step().unwrap() {
            break verdict;
        }
    };
    (verdict, reader.cursor())
}

/// The same, asynchronous, the rest in chunks of five bytes.
async fn resumed_async(f: &Fixture, cursor: &Cursor, budget: StreamMemoryBudget) -> Verdict {
    let rest = &f.beef[cursor.offset() as usize..];
    let mut reader = AsyncStreamVerifier::resume(cursor.clone()).with_stream_memory_budget(budget);
    reader
        .run(&mut Chunks::of(rest, 5), &tracker(f))
        .await
        .unwrap()
}

// The cursor a decline left, resumed under the same budget, declines again at
// the same offset with the same kind and figure; under a tighter one it may
// decline sooner, with the figure held at that moment; it never reads to
// `Valid`. Resumed with no budget it reads on (the caller chose no bound).
#[tokio::test]
async fn a_decline_resumed_under_the_same_budget_declines_again_91() {
    let straight = chain(40, &[300, 20, 700, 5]);
    let back = Fixture {
        beef: reversed(&straight.beef),
        headers: straight.headers.clone(),
        subject: straight.subject,
    };
    for f in [&straight, &back] {
        let whole = read(f, StreamMemoryBudget::new());
        let largest = elements(&f.beef).iter().map(need).max().unwrap();
        let held = held_after_each_step(f, false);
        let mut budgets: Vec<StreamMemoryBudget> =
            held.iter().map(|h| index_budget(h - 1)).collect();
        budgets.push(element_budget(largest - 1));
        let mut index_declines = 0;
        for budget in budgets {
            let mut reader = StreamVerifier::new(f.beef.as_slice(), &f.headers, None)
                .with_stream_memory_budget(budget.clone());
            let verdict = loop {
                if let Progress::Verdict(verdict) = reader.step().unwrap() {
                    break verdict;
                }
            };
            if verdict.is_valid() {
                continue;
            }
            let decline = declined(&verdict).clone();
            index_declines += usize::from(decline.bound == StreamMemoryBound::Index);
            let cursor = Cursor::from_binary(&reader.cursor().to_binary()).unwrap();
            let tighter = match decline.bound {
                StreamMemoryBound::Element => element_budget(0),
                _ => index_budget(0),
            };
            for again in [budget.clone(), tighter] {
                let (verdict, after) = resumed(f, &cursor, again.clone());
                assert!(
                    matches!(verdict, Verdict::ReaderDeclined(_)),
                    "{again:?} after {decline:?} from {}: {verdict:?}",
                    cursor.offset()
                );
                let second = declined(&verdict);
                assert_eq!(second.bound, decline.bound, "{again:?} after {decline:?}");
                if again == budget {
                    // The same budget: the same offset, kind and figure.
                    assert_eq!(
                        (second.offset, second.needed),
                        (decline.offset, decline.needed),
                        "{again:?} after {decline:?}"
                    );
                } else {
                    // A tighter one: perhaps sooner, with the figure held then.
                    assert!(
                        second.offset <= decline.offset,
                        "{again:?} after {decline:?}"
                    );
                    assert!(second.needed > second.limit, "{again:?} after {decline:?}");
                }
                // And the cursor this second decline leaves, once more.
                let (verdict, _) = resumed(f, &after, again.clone());
                declined(&verdict);
                let verdict = resumed_async(f, &cursor, again.clone()).await;
                assert_eq!(declined(&verdict).bound, decline.bound, "{again:?}");
            }
            let (verdict, _) = resumed(f, &cursor, StreamMemoryBudget::new());
            assert_eq!(verdict, whole, "no budget after {decline:?}");
        }
        assert!(index_declines > 0);
    }
}

// Inside a transaction: a cursor paused between the inputs of a
// transaction, resumed under an index bound below what its index holds,
// declines at its first step, never reading on to `Valid`; its own cursor
// then declines again under the same budget.
#[tokio::test]
async fn a_cursor_paused_inside_a_transaction_is_judged_at_its_first_step_91() {
    let f = fan(4);
    let mut reader = StreamVerifier::new(f.beef.as_slice(), &f.headers, None);
    let paused = loop {
        match reader.step_until(&mut || true).unwrap() {
            Timed::Paused => break Cursor::from_binary(&reader.cursor().to_binary()).unwrap(),
            Timed::Progress(Progress::Stepped) => {}
            Timed::Progress(Progress::Verdict(verdict)) => panic!("no pause: {verdict:?}"),
        }
    };
    let rest = &f.beef[paused.offset() as usize..];
    let holds = StreamVerifier::resume(paused.clone(), rest, &f.headers)
        .index()
        .held_bytes();
    let budget = index_budget(holds - 1);
    let mut resumed_reader = StreamVerifier::resume(paused.clone(), rest, &f.headers)
        .with_stream_memory_budget(budget.clone());
    let first = resumed_reader.step_until(&mut || false).unwrap();
    let Timed::Progress(Progress::Verdict(verdict)) = first else {
        panic!("the first step reads on: {first:?}");
    };
    let decline = declined(&verdict);
    assert_eq!(
        (decline.bound, decline.limit, decline.needed),
        (StreamMemoryBound::Index, holds - 1, holds)
    );
    let after = resumed_reader.cursor();
    let (verdict, _) = resumed(&f, &after, budget.clone());
    assert_eq!(declined(&verdict).needed, holds);
    let verdict = resumed_async(&f, &paused, budget.clone()).await;
    assert_eq!(declined(&verdict).needed, holds);
    // With no budget the pause reads on to the verdict of the whole.
    let (verdict, _) = resumed(&f, &paused, StreamMemoryBudget::new());
    assert!(verdict.is_valid(), "{verdict:?}");
}

// A bound set or tightened between two steps is
// judged by what the reader holds at the next step: the index as it stands,
// and an element the reader holds unfolded (a pause inside it).
#[test]
fn a_budget_tightened_between_steps_declines_at_the_next_step_91() {
    let straight = chain(40, &[300, 20, 700, 5]);
    let back = Fixture {
        beef: reversed(&straight.beef),
        headers: straight.headers.clone(),
        subject: straight.subject,
    };
    for f in [&straight, &back] {
        let held = held_after_each_step(f, false);
        for (k, holds) in held.iter().enumerate() {
            let mut reader = StreamVerifier::new(f.beef.as_slice(), &f.headers, None);
            for _ in 0..=k {
                assert_eq!(reader.step().unwrap(), Progress::Stepped);
            }
            assert_eq!(reader.index().held_bytes(), *holds);
            let mut reader = reader.with_stream_memory_budget(index_budget(holds - 1));
            let progress = reader.step().unwrap();
            // The step gives back first the room of the waits it no longer
            // needs (a bound first set or tightened is judged at the next
            // step, which makes any shrink): it reads on only under the bound.
            let verdict = match progress {
                Progress::Verdict(verdict) if verdict.is_decline() => verdict,
                other => {
                    assert!(
                        reader.index().held_bytes() < *holds,
                        "step {k} read on past a bound below what it holds: {other:?}"
                    );
                    continue;
                }
            };
            let decline = declined(&verdict);
            assert_eq!(
                (decline.bound, decline.needed),
                (StreamMemoryBound::Index, *holds),
                "step {k}"
            );
            assert_eq!(decline.offset, reader.cursor().offset(), "step {k}");
        }
    }
    // An element the reader paused inside: tightened to below it, the next
    // step declines it and does not fold it.
    let f = fan(4);
    let child = elements(&f.beef).pop().unwrap();
    let mut reader = StreamVerifier::new(f.beef.as_slice(), &f.headers, None);
    while reader.step_until(&mut || true).unwrap() != Timed::Paused {}
    let before = reader.cursor();
    let mut reader = reader.with_stream_memory_budget(element_budget(need(&child) - 1));
    let Progress::Verdict(verdict) = reader.step().unwrap() else {
        panic!("the paused element was folded past the bound");
    };
    let decline = declined(&verdict);
    assert_eq!(
        (decline.bound, decline.offset, decline.needed),
        (StreamMemoryBound::Element, child.offset(), need(&child))
    );
    assert_eq!(reader.cursor(), before, "the element stays unfolded");
}

/// A source of `chunks` that fails once, retryably, before chunk `fail_at`.
struct Flaky {
    chunks: Vec<Vec<u8>>,
    fail_at: Option<usize>,
    served: usize,
}
impl AsyncByteSource for Flaky {
    fn next_chunk(&mut self) -> impl Future<Output = std::io::Result<Option<Vec<u8>>>> {
        let answer = if self.fail_at == Some(self.served) {
            self.fail_at = None;
            Err(std::io::Error::other("the source failed once"))
        } else {
            let chunk = self.chunks.get(self.served).cloned();
            self.served += 1;
            Ok(chunk)
        };
        std::future::ready(answer)
    }
}

// The asynchronous reader: a drive the source broke off inside an
// element, driven again under a bound below what the element holds, declines
// before it reads another byte; one broken off between elements, driven again
// under an index bound below the index, declines the same way.
#[tokio::test]
async fn a_budget_tightened_between_drives_declines_at_the_next_drive_91() {
    let f = chain(40, &[300, 20, 700, 5]);
    let tracker = tracker(&f);
    let all = elements(&f.beef);
    let chunks: Vec<Vec<u8>> = f.beef.chunks(7).map(<[u8]>::to_vec).collect();
    // The chunk that ends inside the third element.
    let third = &all[2];
    let inside = (third.offset() as usize + 30) / 7;
    let mut source = Flaky {
        chunks: chunks.clone(),
        fail_at: Some(inside),
        served: 0,
    };
    let mut reader = AsyncStreamVerifier::new(None);
    assert!(reader.run(&mut source, &tracker).await.is_err());
    let served = source.served;
    let mut reader = reader.with_stream_memory_budget(element_budget(2));
    let verdict = reader.run(&mut source, &tracker).await.unwrap();
    let decline = declined(&verdict);
    assert_eq!(
        (decline.bound, decline.offset),
        (StreamMemoryBound::Element, third.offset())
    );
    assert!(decline.needed > 2);
    assert_eq!(source.served, served, "no byte read past the bound");
    // Between elements: the index as it stands.
    let mut source = Flaky {
        chunks,
        fail_at: Some(inside),
        served: 0,
    };
    let mut reader = AsyncStreamVerifier::new(None);
    assert!(reader.run(&mut source, &tracker).await.is_err());
    let holds = reader.cursor().index().held_bytes();
    let mut reader = reader.with_stream_memory_budget(index_budget(holds - 1));
    let verdict = reader.run(&mut source, &tracker).await.unwrap();
    let decline = declined(&verdict);
    assert_eq!(
        (decline.bound, decline.needed),
        (StreamMemoryBound::Index, holds)
    );
    assert_eq!(reader.run(&mut source, &tracker).await.unwrap(), verdict);
}

/// A source that serves one byte a read and fails once, retryably, at byte
/// `fail_at`.
struct FlakyBytes<'a> {
    bytes: &'a [u8],
    served: usize,
    fail_at: Option<usize>,
}
impl Read for FlakyBytes<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.fail_at == Some(self.served) {
            self.fail_at = None;
            return Err(std::io::Error::other("the source failed once"));
        }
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

// At every door a decline is answered again
// at every later call, never as an end. `BeefStream::next_element` answers it
// at each call; as an iterator the stream yields it once and then ends, as it
// does on a refusal (a fused iterator). A stream broken off inside a script
// and tightened below what it holds declines without reading another byte.
#[test]
fn a_stream_that_declined_answers_its_decline_at_every_call_91() {
    let f = chain(70_000, &[]);
    let mut stream =
        BeefStream::new(f.beef.as_slice()).with_stream_memory_budget(element_budget(1_000));
    let first = loop {
        match stream.next_element() {
            Ok(Some(_)) => {}
            Ok(None) => panic!("the stream ended under the bound"),
            Err(error) => break error,
        }
    };
    let StreamError::ReaderDeclined(decline) = &first else {
        panic!("{first:?}");
    };
    for _ in 0..3 {
        match stream.next_element() {
            Err(StreamError::ReaderDeclined(again)) => assert_eq!(&again, decline),
            other => panic!("a declined stream answered {other:?}"),
        }
    }
    assert!(stream.next().is_none(), "the iterator ends after a decline");
    assert!(matches!(
        stream.next_element(),
        Err(StreamError::ReaderDeclined(_))
    ));
    // Broken off inside the parent's 70,000-byte script, then bounded below it.
    let tx = elements(&f.beef)
        .into_iter()
        .find(|e| matches!(e, Element::Tx { .. }))
        .unwrap();
    let inside = tx.offset() as usize + 2_000;
    let mut stream = BeefStream::new(FlakyBytes {
        bytes: &f.beef,
        served: 0,
        fail_at: Some(inside),
    });
    let broken = loop {
        match stream.next_element() {
            Ok(Some(_)) => {}
            Ok(None) => panic!("the source's failure was not met"),
            Err(error) => break error,
        }
    };
    assert!(matches!(broken, StreamError::Io(_)), "{broken:?}");
    let mut stream = stream.with_stream_memory_budget(element_budget(1_000));
    let Err(StreamError::ReaderDeclined(decline)) = stream.next_element() else {
        panic!("read on past the bound");
    };
    assert_eq!(decline.offset, tx.offset());
    assert!(decline.needed > 70_000, "the script's length was admitted");
    assert_eq!(
        stream.offset(),
        inside as u64,
        "no byte read past the bound"
    );
}

// A bound of `u64::MAX` bounds nothing
// that can exist, so a length of `u64::MAX` reads as it reads with no budget;
// one less is passed by no sum that overflowed.
#[test]
fn an_element_bound_of_u64_max_bounds_nothing_and_one_less_declines_91() {
    let mut bytes = vec![0x02, 0x00, 0xBE, 0xEF, 0x00, 0x01, 0x00];
    bytes.extend_from_slice(&1u32.to_le_bytes());
    bytes.push(0x01);
    bytes.extend_from_slice(&[0x11; 32]);
    bytes.extend_from_slice(&0u32.to_le_bytes());
    bytes.push(0xFF);
    bytes.extend_from_slice(&u64::MAX.to_le_bytes());
    assert_eq!(bytes.len(), 57);
    let headers: HashMap<u64, Hash32> = HashMap::new();
    let run = |budget: Option<StreamMemoryBudget>| {
        let reader = StreamVerifier::new(bytes.as_slice(), &headers, None);
        match budget {
            Some(budget) => reader.with_stream_memory_budget(budget),
            None => reader,
        }
        .run()
        .unwrap()
    };
    let plain = run(None);
    assert!(matches!(plain, Verdict::Invalid { .. }), "{plain:?}");
    assert_eq!(run(Some(StreamMemoryBudget::new())), plain);
    assert_eq!(run(Some(element_budget(u64::MAX))), plain);
    assert_eq!(
        run(Some(
            index_budget(u64::MAX).with_element_bytes(Some(u64::MAX))
        )),
        plain
    );
    let verdict = run(Some(element_budget(u64::MAX - 1)));
    let decline = declined(&verdict);
    assert_eq!(
        (decline.offset, decline.limit, decline.needed),
        (7, u64::MAX - 1, u64::MAX)
    );
}

// An input script's length promises the sequence
// after it and the reference the input is kept by, so the decline falls at the
// length, before the script or the reference is kept, never past the bound.
#[test]
fn an_input_script_length_promises_its_sequence_and_its_reference_91() {
    let f = chain(40, &[300]);
    let all = elements(&f.beef);
    // The first transaction on the wire, the proven parent.
    let Some(Element::Tx { offset, body, .. }) = all.get(1) else {
        panic!("the parent follows the BUMP");
    };
    let input = &body.inputs[0];
    // The bytes up to the input's script, the script, the sequence and the
    // input's reference.
    let through = (input.script.end + 4 + size_of::<InputRef>()) as u64;
    let verdict = read(&f, element_budget(through - 1));
    let decline = declined(&verdict);
    assert_eq!(
        (decline.offset, decline.limit, decline.needed),
        (*offset, through - 1, through)
    );
    let largest = all.iter().map(need).max().unwrap();
    assert!(read(&f, element_budget(largest)).is_valid());
}

// A BUMP's table of levels is judged at its tree height,
// before it is allocated: under a bound below it nothing of the BUMP is kept.
#[test]
fn a_bump_table_of_levels_is_judged_at_its_tree_height_91() {
    let f = chain(0, &[10]);
    let Element::Bump(bump) = &elements(&f.beef)[0] else {
        panic!("the BUMP leads");
    };
    let levels = (bump.levels.len() * size_of::<Vec<Leaf>>()) as u64;
    for limit in [0, levels - 1] {
        let verdict = read(&f, element_budget(limit));
        let decline = declined(&verdict);
        assert_eq!(
            (decline.offset, decline.limit, decline.needed),
            (bump.offset, limit, levels)
        );
    }
}

// ---------------------------------------------------------------------------
// The index bound, exact before each fold (#91): the figure is the bytes the
// index asked for and holds, judged at each ask of the fold of a BUMP, a
// txid-only entry, a transaction and a hold, before anything is built for it.
// ---------------------------------------------------------------------------

/// A BEEF with every fold the index makes: two BUMPs (the parent's and a
/// txid's alone), that txid's entry, two links held children first, the
/// proven parent that releases them, and a third link read in order.
fn every_fold() -> Fixture {
    let straight = chain(40, &[300, 20, 9]);
    let beef = Beef::from_binary(&straight.beef).unwrap();
    let alone: Hash32 = [0x3c; 32];
    let alone_bump = MerklePath::from_coinbase_txid(
        bsv_rs::transaction::Txid::from_wire_bytes(alone),
        HEIGHT + 1,
    );
    let mut headers = straight.headers.clone();
    headers.insert(u64::from(HEIGHT) + 1, alone);
    let mut w = Writer::new();
    w.write_u32_le(beef.version);
    w.write_var_int(2);
    beef.bumps()[0].to_writer(&mut w).unwrap();
    alone_bump.to_writer(&mut w).unwrap();
    let txs = beef.txs();
    w.write_var_int(5);
    w.write_u8(2);
    w.write_bytes(&alone);
    txs[2].to_writer(&mut w, beef.version).unwrap();
    txs[1].to_writer(&mut w, beef.version).unwrap();
    txs[0].to_writer(&mut w, beef.version).unwrap();
    txs[3].to_writer(&mut w, beef.version).unwrap();
    Fixture {
        beef: w.into_bytes(),
        headers,
        subject: straight.subject,
    }
}

fn open(f: &Fixture, mode: u8) -> StreamVerifier<&[u8], &HashMap<u64, Hash32>> {
    let bytes = f.beef.as_slice();
    match mode {
        0 => StreamVerifier::new(bytes, &f.headers, None),
        1 => StreamVerifier::structure_only(bytes, &f.headers, None),
        _ => {
            let referenced = bsv_rs::transaction::referenced_outpoints(bytes).unwrap();
            StreamVerifier::retaining(bytes, &f.headers, None, referenced)
        }
    }
}

/// The most the index held at once inside each step of an unbounded
/// reading in `mode`, and the most over the whole reading, the verdict's
/// step among it.
fn figures(f: &Fixture, mode: u8) -> (Vec<u64>, u64) {
    let mut reader = open(f, mode);
    let mut peaks = Vec::new();
    while reader.step().unwrap() == Progress::Stepped {
        peaks.push(reader.index().held_peak_bytes());
    }
    let most = peaks
        .iter()
        .copied()
        .fold(reader.index().held_peak_bytes(), u64::max);
    (peaks, most)
}

// The judge before the fold (#91): at every fold that raises the most the
// index holds at once, a bound one byte below that most, set just before the
// fold, declines there, needing that most exactly, with the index as it stood
// before the step (nothing folded for the entry); the cursor it leaves,
// read back, declines again at the same offset under the same budget or
// reads on to the whole's verdict (its tables rebuilt at their entries'
// room), and reads to the whole's verdict
// under the most the reading needs; and that most, set from the start, reads
// to `Valid`: no stream that fits is declined. With spends, for the structure
// and for two passes.
#[test]
fn the_index_bound_is_exact_before_every_fold_and_folds_nothing_it_declines_91() {
    let f = every_fold();
    let mut declined_at = Vec::new();
    for mode in 0..3u8 {
        let (held, most) = figures(&f, mode);
        let whole = open(&f, mode).run().unwrap();
        assert!(whole.is_valid(), "{mode}: {whole:?}");
        let fits = open(&f, mode).with_stream_memory_budget(index_budget(most));
        assert_eq!(fits.run().unwrap(), whole, "{mode}: the most it needs");
        for step in 0..held.len() {
            // The least bound set just before the step that it reads on
            // under: found by halving, since a step that reads on under a bound reads on
            // under every larger one.
            let under = |limit: u64| {
                let mut reader = open(&f, mode);
                for _ in 0..step {
                    reader.step().unwrap();
                }
                let before = reader.index().clone();
                let mut reader = reader.with_stream_memory_budget(index_budget(limit));
                let progress = reader.step().unwrap();
                (before, reader, progress)
            };
            let (mut low, mut high) = (0u64, u64::MAX - 1);
            while low < high {
                let mid = low + (high - low) / 2;
                match under(mid).2 {
                    Progress::Stepped => high = mid,
                    Progress::Verdict(_) => low = mid + 1,
                }
            }
            let need = low;
            assert!(need > 0, "{mode}, step {step}");
            let budget = index_budget(need - 1);
            let (before, reader, progress) = under(need - 1);
            let Progress::Verdict(verdict) = progress else {
                panic!("{mode}, step {step}: read on below the least it reads on under");
            };
            let decline = declined(&verdict).clone();
            assert_eq!(decline.needed, need, "{mode}, step {step}");
            let (_, fits, _) = under(need);
            assert!(
                fits.index().held_peak_bytes() <= need,
                "{mode}, step {step}: the step that reads on under {need} held {}",
                fits.index().held_peak_bytes()
            );
            assert_eq!(reader.index(), &before, "{mode}, step {step}: a fold");
            declined_at.push(decline.offset);
            if mode == 2 {
                // A two-pass cursor carries the outpoints left alone, which a
                // resumed reader counts (below): it may read on.
                continue;
            }
            let cursor = Cursor::from_binary(&reader.cursor().to_binary()).unwrap();
            let (again, _) = resumed(&f, &cursor, budget);
            // Its twin, read back from the cursor's bytes, declines at the
            // same entry, or reads on to the whole's verdict: its tables are
            // rebuilt at the room their entries take, which may be less
            // than the reader's.
            match &again {
                Verdict::ReaderDeclined(again) => assert_eq!(
                    (again.offset, again.bound),
                    (decline.offset, decline.bound),
                    "{mode}, step {step}"
                ),
                other => assert_eq!(other, &whole, "{mode}, step {step}"),
            }
            let (rest, _) = resumed(&f, &cursor, index_budget(most));
            assert_eq!(rest, whole, "{mode}, step {step}");
        }
    }
    // Each kind of fold declined at least once: a BUMP, a txid-only entry, a
    // hold, a proven transaction, a transaction read in order.
    let all = elements(&f.beef);
    let at = |i: usize| all[i].offset();
    for (kind, i) in [
        ("a BUMP", 1),
        ("a txid", 2),
        ("a hold", 3),
        ("a proven one", 5),
        ("in order", 6),
    ] {
        assert!(
            declined_at.contains(&at(i)),
            "no decline at {kind}: {declined_at:?}"
        );
    }
}

// A reader resumed from a two-pass cursor's bytes counts the set of
// outpoints it reads back (#91): the outpoints not yet spent, never more than
// the reader the cursor was taken from holds; under a bound exactly what it
// holds, as the outpoints still wanted keep the least room that holds them.
#[test]
fn a_resumed_two_pass_reader_counts_the_outpoints_its_cursor_carries_91() {
    let f = every_fold();
    for bound in [None, Some(u64::MAX)] {
        let mut reader = open(&f, 2).with_stream_memory_budget(index_budget_of(bound));
        let named = reader.index().wanted_outpoints().unwrap();
        let mut spent_some = false;
        while reader.step().unwrap() == Progress::Stepped {
            let left = reader.index().wanted_outpoints().unwrap();
            let cursor = Cursor::from_binary(&reader.cursor().to_binary()).unwrap();
            let rest = &f.beef[cursor.offset() as usize..];
            let resumed = StreamVerifier::resume(cursor, rest, &f.headers);
            assert_eq!(resumed.index().wanted_outpoints(), Some(left));
            let (now, again) = (reader.index().held_bytes(), resumed.index().held_bytes());
            assert!(again <= now, "{again} read back, {now} held");
            if bound.is_some() {
                assert_eq!(again, now, "under a bound, read back");
            }
            spent_some |= left < named;
        }
        assert!(spent_some);
    }
}

/// A budget of `index` bytes for the index alone.
fn index_budget_of(index: Option<u64>) -> StreamMemoryBudget {
    StreamMemoryBudget::new().with_index_bytes(index)
}

// A budget first seen inside an element, after the source failed there, is
// answered at the frame before that element: the cursor it leaves reads, with
// no budget, to the whole's verdict, and declines again under the same budget
// at the same offset.
#[test]
fn a_bound_first_seen_inside_an_element_answers_the_frame_before_it_91() {
    let f = chain(40, &[300, 20, 700, 5]);
    let whole = read(&f, StreamMemoryBudget::new());
    for element in elements(&f.beef).iter().skip(1) {
        let inside = element.offset() as usize + 7;
        let mut reader = StreamVerifier::new(
            FlakyBytes {
                bytes: &f.beef,
                served: 0,
                fail_at: Some(inside),
            },
            &f.headers,
            None,
        );
        loop {
            match reader.step() {
                Ok(Progress::Stepped) => {}
                Ok(Progress::Verdict(verdict)) => panic!("the failure was not met: {verdict:?}"),
                Err(_) => break,
            }
        }
        let holds = reader.index().held_bytes();
        let budget = index_budget(holds - 1);
        let mut reader = reader.with_stream_memory_budget(budget.clone());
        let Progress::Verdict(verdict) = reader.step().unwrap() else {
            panic!("read on past the bound");
        };
        let decline = declined(&verdict).clone();
        assert_eq!(decline.needed, holds);
        let cursor = Cursor::from_binary(&reader.cursor().to_binary()).unwrap();
        assert!(
            cursor.offset() <= element.offset(),
            "the cursor stands inside the element"
        );
        let (rest, _) = resumed(&f, &cursor, StreamMemoryBudget::new());
        assert_eq!(rest, whole, "at {inside}");
        let (again, _) = resumed(&f, &cursor, budget);
        assert_eq!(declined(&again), &decline, "at {inside}");
    }
}

/// A chain tracker that answers as `inner` but fails once, retryably, at its
/// `fail_at`th request for the mining tip.
struct TipFailsOnce {
    inner: MockChainTracker,
    fail_at: usize,
    asked: std::sync::atomic::AtomicUsize,
}

#[async_trait::async_trait]
impl ChainTracker for TipFailsOnce {
    async fn is_valid_root_for_height(
        &self,
        root: &str,
        height: u32,
    ) -> Result<bool, ChainTrackerError> {
        self.inner.is_valid_root_for_height(root, height).await
    }

    async fn current_height(&self) -> Result<u32, ChainTrackerError> {
        self.inner.current_height().await
    }

    async fn mining_tip(&self) -> Result<Option<ChainTip>, ChainTrackerError> {
        let n = self.asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
        if n == self.fail_at {
            return Err(ChainTrackerError::NetworkError("transient".into()));
        }
        self.inner.mining_tip().await
    }
}

// The decline names the same element as its resumed twin: a reader holding
// an element it read and has not folded (a pause inside a transaction on the
// synchronous reader, a retryable tracker error on the asynchronous one), on
// an element past the first, tightened below what its index holds, declines
// with the very fields its own cursor declines with once resumed.
#[tokio::test]
async fn a_decline_with_an_element_in_hand_names_what_its_resumed_cursor_names_91() {
    // Synchronous: paused between the inputs of the third element.
    let f = fan(4);
    let mut reader = StreamVerifier::new(f.beef.as_slice(), &f.headers, None);
    while reader.step_until(&mut || true).unwrap() != Timed::Paused {}
    let holds = reader.index().held_bytes();
    let budget = index_budget(holds - 1);
    let mut reader = reader.with_stream_memory_budget(budget.clone());
    let Progress::Verdict(verdict) = reader.step().unwrap() else {
        panic!("the paused reader read on past a bound below what it holds");
    };
    let first = declined(&verdict).clone();
    let cursor = Cursor::from_binary(&reader.cursor().to_binary()).unwrap();
    assert!(cursor.elements_read() >= 1, "an element past the first");
    let (again, _) = resumed(&f, &cursor, budget.clone());
    assert_eq!(declined(&again), &first, "the synchronous reader");
    let again = resumed_async(&f, &cursor, budget).await;
    assert_eq!(
        declined(&again),
        &first,
        "the synchronous reader's cursor, driven"
    );

    // Asynchronous: the tracker fails once at the tip the fourth element asks.
    let f = chain(40, &[300, 20, 700, 5]);
    let failing = TipFailsOnce {
        inner: tracker(&f),
        fail_at: 2,
        asked: std::sync::atomic::AtomicUsize::new(0),
    };
    let mut source = Chunks::of(&f.beef, 7);
    let mut reader = AsyncStreamVerifier::new(None);
    assert!(reader.run(&mut source, &failing).await.is_err());
    let holds = reader.cursor().index().held_bytes();
    let budget = index_budget(holds - 1);
    let mut reader = reader.with_stream_memory_budget(budget.clone());
    let verdict = reader.run(&mut source, &failing).await.unwrap();
    let first = declined(&verdict).clone();
    let cursor = reader.cursor();
    assert!(cursor.elements_read() >= 1, "an element past the first");
    let again = resumed_async(&f, &cursor, budget.clone()).await;
    assert_eq!(declined(&again), &first, "the asynchronous reader");
    let (again, _) = resumed(&f, &cursor, budget);
    assert_eq!(
        declined(&again),
        &first,
        "the asynchronous reader's cursor, stepped"
    );
}

/// A chain tracker that answers as `inner` but fails once, retryably: at its
/// `root_at`th root check or its `tip_at`th request for the mining tip.
struct FailsOnce {
    inner: MockChainTracker,
    root_at: usize,
    tip_at: usize,
    roots: std::sync::atomic::AtomicUsize,
    tips: std::sync::atomic::AtomicUsize,
}

#[async_trait::async_trait]
impl ChainTracker for FailsOnce {
    async fn is_valid_root_for_height(
        &self,
        root: &str,
        height: u32,
    ) -> Result<bool, ChainTrackerError> {
        let n = self.roots.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
        if n == self.root_at {
            return Err(ChainTrackerError::NetworkError("transient".into()));
        }
        self.inner.is_valid_root_for_height(root, height).await
    }

    async fn current_height(&self) -> Result<u32, ChainTrackerError> {
        self.inner.current_height().await
    }

    async fn mining_tip(&self) -> Result<Option<ChainTip>, ChainTrackerError> {
        let n = self.tips.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
        if n == self.tip_at {
            return Err(ChainTrackerError::NetworkError("transient".into()));
        }
        self.inner.mining_tip().await
    }
}

// A decline names the element where the reader stands when it is made, never
// one an earlier call left (#91): a reader of a BUMP, a proven parent and a
// child or two, broken off by a tracker that fails once (at a root check or at
// a tip, the asynchronous reader) or by a source that fails once (the
// synchronous one), then tightened one byte below what its index holds,
// declines with the very fields its own cursor declines with once resumed,
// on both readers.
#[tokio::test]
async fn a_decline_after_a_failed_call_names_the_element_its_cursor_names_91() {
    let mut checked = 0;
    for pads in [&[300][..], &[300, 20]] {
        let f = chain(40, pads);
        for (root_at, tip_at, over) in [
            (1, 0, 1),
            (0, 1, 1),
            (0, 2, 1),
            (0, 3, 1),
            (1, 0, 0),
            (0, 1, 0),
            (0, 2, 0),
            (0, 3, 0),
        ] {
            let failing = FailsOnce {
                inner: tracker(&f),
                root_at,
                tip_at,
                roots: std::sync::atomic::AtomicUsize::new(0),
                tips: std::sync::atomic::AtomicUsize::new(0),
            };
            let mut source = Chunks::of(&f.beef, 7);
            let mut reader = AsyncStreamVerifier::new(None);
            if reader.run(&mut source, &failing).await.is_ok() {
                continue;
            }
            let holds = reader.index().held_bytes();
            if holds < over {
                continue; // broken off at the first BUMP, before it is held
            }
            // Below what it holds, judged as the call begins; or at it, so
            // the fold in hand is what passes the bound.
            let budget = index_budget(holds - over);
            let mut reader = reader.with_stream_memory_budget(budget.clone());
            let verdict = reader.run(&mut source, &failing).await.unwrap();
            let at = format!("{pads:?}, root {root_at}, tip {tip_at}, {over} under");
            let Verdict::ReaderDeclined(first) = verdict else {
                assert!(over == 0 && verdict.is_valid(), "{at}: {verdict:?}");
                continue;
            };
            let cursor = reader.cursor();
            let again = resumed_async(&f, &cursor, budget.clone()).await;
            assert_eq!(declined(&again), &first, "{at}: the asynchronous twin");
            let (again, _) = resumed(&f, &cursor, budget);
            assert_eq!(declined(&again), &first, "{at}: the synchronous twin");
            checked += 1;
        }
        for fail_at in (5..f.beef.len()).step_by(29) {
            let mut reader = StreamVerifier::new(
                FlakyBytes {
                    bytes: &f.beef,
                    served: 0,
                    fail_at: Some(fail_at),
                },
                &f.headers,
                None,
            );
            loop {
                match reader.step() {
                    Ok(Progress::Stepped) => {}
                    Ok(Progress::Verdict(verdict)) => panic!("{fail_at}: {verdict:?}"),
                    Err(_) => break,
                }
            }
            let holds = reader.index().held_bytes();
            if holds == 0 {
                continue; // broken off inside the first BUMP
            }
            let budget = index_budget(holds - 1);
            let mut reader = reader.with_stream_memory_budget(budget.clone());
            let Progress::Verdict(verdict) = reader.step().unwrap() else {
                panic!("{fail_at}: read on past the bound");
            };
            let first = declined(&verdict).clone();
            let cursor = reader.cursor();
            let (again, _) = resumed(&f, &cursor, budget.clone());
            assert_eq!(declined(&again), &first, "{fail_at}: the synchronous twin");
            let again = resumed_async(&f, &cursor, budget).await;
            assert_eq!(declined(&again), &first, "{fail_at}: the asynchronous twin");
            checked += 1;
        }
    }
    assert!(checked >= 8, "{checked}");
}
