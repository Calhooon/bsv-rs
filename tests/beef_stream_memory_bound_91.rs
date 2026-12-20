//! The element memory bound a caller sets on the streaming readers
//! (bsv-rs#91): `StreamMemoryBudget { element_bytes }`, off by default, and the
//! one decline past it, `ReaderDecline`, carried as `Verdict::ReaderDeclined`
//! and `StreamError::ReaderDeclined`.
//!
//! The rules held here, each by a test that fails without it: a budget that
//! bounds nothing changes no step and no cursor; a decline is never read as
//! valid or invalid at any door; the bound is judged at each site an element
//! grows (a transaction's field, a script's length before any byte of the
//! script, a BUMP's tree height and each leaf) on all three readers, which
//! decline alike; a budget set or tightened on a reader that holds something
//! is judged at its next call; a budget of exactly what a BEEF needs passes
//! and one byte less declines; a cursor carries no budget and the cursor a
//! decline leaves declines again under the same budget at the same place. The
//! heap proof of the length rule is `beef_stream_memory_bound_heap_91.rs`.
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
    AsyncByteSource, Hash32, InputRef, Leaf, Node, OutputRef, StreamError,
};
use bsv_rs::transaction::{
    AsyncStreamVerifier, Beef, BeefStream, Cursor, Element, Kind, MerklePath, MockChainTracker,
    Progress, ReaderDecline, StreamMemoryBound, StreamMemoryBudget, StreamVerifier, Timed,
    Transaction, TransactionInput, TransactionOutput, Verdict,
};

const HEIGHT: u32 = 800_000;
const OP_DROP: u8 = 0x75;
const OP_1: u8 = 0x51;

struct Fixture {
    beef: Vec<u8>,
    headers: HashMap<u64, Hash32>,
}

/// A locking script that drops the unlocking push, answers true, and carries
/// `pad` bytes more in a push it drops itself.
fn lock(pad: usize) -> LockingScript {
    let mut script = Script::new();
    script.write_opcode(OP_DROP);
    if pad > 0 {
        script.write_bin(&vec![0x6b; pad]).write_opcode(OP_DROP);
    }
    script.write_opcode(OP_1);
    LockingScript::from_binary(&script.to_binary()).unwrap()
}

/// A proven parent of `outputs` outputs, its output scripts padded by `pad`.
fn parent(pad: usize, outputs: usize) -> Transaction {
    let mut parent = Transaction::new();
    let mut phantom = TransactionInput::new("aa".repeat(32).parse().unwrap(), 0);
    phantom.set_unlocking_script(UnlockingScript::new());
    parent.add_input(phantom).unwrap();
    for _ in 0..outputs {
        parent
            .add_output(TransactionOutput::new(100_000, lock(pad)))
            .unwrap();
    }
    parent.merkle_path = Some(MerklePath::from_coinbase_txid(parent.txid(), HEIGHT));
    parent
}

/// A spend of `vout` of `source`, its push one the source's script drops.
fn spend(source: Transaction, vout: u32) -> TransactionInput {
    let mut unlock = Script::new();
    unlock.write_bin(&[0x5a; 8]);
    let mut input = TransactionInput::with_source_transaction(source, vout);
    input.set_unlocking_script(UnlockingScript::from_binary(&unlock.to_binary()).unwrap());
    input
}

/// The BEEF of a chain: a proven parent, then one transaction a figure of
/// `pads`, each spending the one before, its output's script padded by that
/// figure.
fn chain(parent_pad: usize, pads: &[usize]) -> Fixture {
    let mut tip = parent(parent_pad, 1);
    let root = tip.hash();
    for (i, pad) in pads.iter().enumerate() {
        let mut next = Transaction::new();
        next.set_version(2);
        next.add_input(spend(tip, 0)).unwrap();
        next.add_output(TransactionOutput::new(90_000 - i as u64, lock(*pad)))
            .unwrap();
        tip = next;
    }
    Fixture {
        beef: tip.to_beef(false).unwrap(),
        headers: HashMap::from([(u64::from(HEIGHT), root)]),
    }
}

/// The BEEF of a proven parent of `n` outputs and one child that spends them
/// all, so a reading can pause between the child's inputs.
fn fan(n: usize) -> Fixture {
    let parent = parent(0, n);
    let root = parent.hash();
    let mut child = Transaction::new();
    for vout in 0..n {
        child.add_input(spend(parent.clone(), vout as u32)).unwrap();
    }
    child
        .add_output(TransactionOutput::new(1_000, lock(0)))
        .unwrap();
    Fixture {
        beef: child.to_beef(false).unwrap(),
        headers: HashMap::from([(u64::from(HEIGHT), root)]),
    }
}

/// The BEEF with its transactions written last to earliest: every unproven
/// transaction ahead of the parent it spends, held until the parent is in.
fn reversed(f: &Fixture) -> Fixture {
    let beef = Beef::from_binary(&f.beef).unwrap();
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
    Fixture {
        beef: writer.into_bytes(),
        headers: f.headers.clone(),
    }
}

/// The chain the tests read, and the same chain with its children first.
fn both() -> [Fixture; 2] {
    let straight = chain(40, &[300, 20, 700, 5]);
    let back = reversed(&straight);
    [straight, back]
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

fn largest(f: &Fixture) -> u64 {
    elements(&f.beef).iter().map(need).max().unwrap()
}

fn element_budget(bytes: u64) -> StreamMemoryBudget {
    StreamMemoryBudget::new().with_element_bytes(Some(bytes))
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

/// The asynchronous reader's verdict on `bytes`, in chunks of `size`, from
/// `cursor` when one is given.
fn read_async(
    f: &Fixture,
    bytes: &[u8],
    cursor: Option<Cursor>,
    budget: StreamMemoryBudget,
    size: usize,
) -> Verdict {
    let reader = cursor.map_or_else(
        || AsyncStreamVerifier::new(None),
        AsyncStreamVerifier::resume,
    );
    let mut reader = reader.with_stream_memory_budget(budget);
    futures::executor::block_on(reader.run(&mut Chunks::of(bytes, size), &tracker(f))).unwrap()
}

/// The decline of `BeefStream` under `budget`, every element before it read.
fn stream_decline(bytes: &[u8], budget: StreamMemoryBudget) -> ReaderDecline {
    let mut stream = BeefStream::new(bytes).with_stream_memory_budget(budget);
    loop {
        match stream.next_element() {
            Ok(Some(_)) => {}
            Ok(None) => panic!("the stream reached its end under the bound"),
            Err(StreamError::ReaderDeclined(decline)) => return decline,
            Err(other) => panic!("expected the reader's decline: {other:?}"),
        }
    }
}

/// The one decline the three readers answer on `f` under `budget`: the
/// reader over a `Read`, the asynchronous reader at three chunk sizes and the
/// element stream.
fn on_all_three(f: &Fixture, budget: &StreamMemoryBudget) -> ReaderDecline {
    let sync = declined(&read(f, budget.clone())).clone();
    for size in [1, 7, f.beef.len()] {
        let verdict = read_async(f, &f.beef, None, budget.clone(), size);
        assert_eq!(declined(&verdict), &sync, "chunks of {size}");
    }
    assert_eq!(stream_decline(&f.beef, budget.clone()), sync, "BeefStream");
    sync
}

/// A source that hands out one byte a read and counts them; it fails once,
/// retryably, at byte `fail_at`.
struct ByteByByte<'a> {
    bytes: &'a [u8],
    served: usize,
    fail_at: Option<usize>,
}
impl<'a> ByteByByte<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            served: 0,
            fail_at: None,
        }
    }
}
impl Read for ByteByByte<'_> {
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

// With no bound set, the reading is the reading with no budget.
#[test]
fn a_budget_that_bounds_nothing_changes_no_step_and_no_cursor_91() {
    assert_eq!(StreamMemoryBudget::new(), StreamMemoryBudget::default());
    assert_eq!(StreamMemoryBudget::new().element_bytes, None);
    for f in &both() {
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
        let unbounded = BeefStream::new(f.beef.as_slice())
            .with_stream_memory_budget(StreamMemoryBudget::new())
            .map(Result::unwrap)
            .collect::<Vec<_>>();
        assert_eq!(unbounded, elements(&f.beef));
    }
}

// A decline is never a valid verdict and never an invalid one, at any door of
// the stream readers that answers "valid or not".
#[test]
fn a_decline_is_never_read_as_valid_or_invalid_at_any_door_91() {
    let f = chain(40, &[300, 20, 700]);
    let budget = element_budget(64);
    assert!(read(&f, StreamMemoryBudget::new()).is_valid());
    // `run`, `Verdict::is_valid` and `Verdict::is_decline`.
    let verdict = read(&f, budget.clone());
    assert_eq!(declined(&verdict).bound, StreamMemoryBound::Element);
    assert!(!verdict.is_valid());
    assert!(verdict.is_decline());
    // `step`, and the verdict latched: every later step answers it.
    let mut stepped = StreamVerifier::new(f.beef.as_slice(), &f.headers, None)
        .with_stream_memory_budget(budget.clone());
    let latched = loop {
        if let Progress::Verdict(verdict) = stepped.step().unwrap() {
            break verdict;
        }
    };
    assert_eq!(latched, verdict);
    assert_eq!(stepped.step().unwrap(), Progress::Verdict(verdict.clone()));
    // The structure-only reader.
    let structure = StreamVerifier::structure_only(f.beef.as_slice(), &f.headers, None)
        .with_stream_memory_budget(budget.clone())
        .run()
        .unwrap();
    assert_eq!(structure, verdict);
    // The asynchronous reader, latched: a second drive answers it again.
    let mut reader = AsyncStreamVerifier::new(None).with_stream_memory_budget(budget.clone());
    let mut source = Chunks::of(&f.beef, 9);
    let tracker = tracker(&f);
    let first = futures::executor::block_on(reader.run(&mut source, &tracker)).unwrap();
    assert_eq!(first, verdict);
    let again = futures::executor::block_on(reader.run(&mut source, &tracker)).unwrap();
    assert_eq!(again, verdict);
    // A verdict on the bytes is no decline.
    let mut broken = f.beef.clone();
    broken.push(0);
    let invalid = read(
        &Fixture {
            beef: broken,
            headers: f.headers.clone(),
        },
        StreamMemoryBudget::new(),
    );
    assert!(matches!(invalid, Verdict::Invalid { .. }), "{invalid:?}");
    assert!(!invalid.is_decline() && !invalid.is_valid());

    // `BeefStream`: the decline is an error of its own, never `Refused`.
    let mut stream = BeefStream::new(f.beef.as_slice()).with_stream_memory_budget(budget);
    let ended = loop {
        match stream.next_element() {
            Ok(Some(_)) => {}
            Ok(None) => panic!("the stream reached its end under an element bound of 64 bytes"),
            Err(error) => break error,
        }
    };
    let StreamError::ReaderDeclined(decline) = &ended else {
        panic!("expected the reader's decline: {ended:?}");
    };
    assert_eq!(decline, declined(&verdict));
    assert_eq!(ended.to_string(), decline.to_string());
}

// The sites, a transaction's fixed field: under one byte less than the largest
// transaction holds, the decline falls at its last field (the lock time), on
// all three readers; the whole bound admits the BEEF.
#[test]
fn a_transaction_field_past_the_bound_declines_before_it_is_kept_91() {
    for f in &both() {
        let all = elements(&f.beef);
        let tx = all
            .iter()
            .enumerate()
            .max_by_key(|(_, element)| need(element))
            .unwrap();
        assert!(matches!(tx.1, Element::Tx { .. }));
        let limit = need(tx.1) - 1;
        let decline = on_all_three(f, &element_budget(limit));
        assert_eq!(
            decline,
            ReaderDecline::new(
                tx.1.offset(),
                tx.0 as u64,
                StreamMemoryBound::Element,
                limit,
                limit + 1
            )
        );
        assert!(read(f, element_budget(limit + 1)).is_valid());
    }
}

// The sites, a script's length: the decline is answered before one byte of
// the script is read from the source, with the whole of what the length
// promises, on all three readers.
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

    let mut source = ByteByByte::new(&f.beef);
    let verdict = StreamVerifier::new(&mut source, &f.headers, None)
        .with_stream_memory_budget(element_budget(LIMIT))
        .run()
        .unwrap();
    let decline = declined(&verdict);
    assert_eq!(
        decline,
        &ReaderDecline::new(offset, ordinal, StreamMemoryBound::Element, LIMIT, needed),
        "known at the length, whole"
    );
    assert_eq!(
        source.served as u64,
        offset + script.start as u64,
        "nothing of the script was read"
    );
    assert_eq!(&on_all_three(&f, &element_budget(LIMIT)), decline);
    let mut stream =
        BeefStream::new(ByteByByte::new(&f.beef)).with_stream_memory_budget(element_budget(LIMIT));
    while let Ok(Some(_)) = stream.next_element() {}
    assert_eq!(stream.offset(), offset + script.start as u64);
    assert_eq!(
        decline.to_string(),
        format!(
            "the reader declined at its element memory bound: element {ordinal} at offset {offset} needs {needed} bytes, the limit is {LIMIT}"
        )
    );
}

// The sites, an input script's length: it promises the sequence after it and
// the reference the input is kept by, so the decline falls at the length.
#[test]
fn an_input_script_length_promises_its_sequence_and_its_reference_91() {
    let f = chain(40, &[300]);
    let all = elements(&f.beef);
    // The first transaction on the wire, the proven parent.
    let Some(Element::Tx { offset, body, .. }) = all.get(1) else {
        panic!("the parent follows the BUMP");
    };
    let input = &body.inputs[0];
    let through = (input.script.end + 4 + size_of::<InputRef>()) as u64;
    let decline = on_all_three(&f, &element_budget(through - 1));
    assert_eq!(
        (
            decline.offset,
            decline.element,
            decline.limit,
            decline.needed
        ),
        (*offset, 1, through - 1, through)
    );
    let mut source = ByteByByte::new(&f.beef);
    let verdict = StreamVerifier::new(&mut source, &f.headers, None)
        .with_stream_memory_budget(element_budget(through - 1))
        .run()
        .unwrap();
    assert_eq!(declined(&verdict), &decline);
    assert_eq!(
        source.served as u64,
        offset + input.script.start as u64,
        "declined at the length, before the script and its sequence"
    );
    assert!(read(&f, element_budget(largest(&f))).is_valid());
}

// The sites, a BUMP's tree height: its table of levels is judged before it is
// allocated; under a bound below it nothing of the BUMP is kept.
#[test]
fn a_bump_table_of_levels_is_judged_at_its_tree_height_91() {
    let f = chain(0, &[10]);
    let Element::Bump(bump) = &elements(&f.beef)[0] else {
        panic!("the BUMP leads");
    };
    let levels = (bump.levels.len() * size_of::<Vec<Leaf>>()) as u64;
    for limit in [0, levels - 1] {
        let decline = on_all_three(&f, &element_budget(limit));
        assert_eq!(
            decline,
            ReaderDecline::new(bump.offset, 0, StreamMemoryBound::Element, limit, levels)
        );
    }
}

// The sites, a BUMP's leaf: judged before it is kept.
#[test]
fn a_bump_past_the_element_bound_is_declined_at_its_leaf_91() {
    let f = chain(0, &[10]);
    let leaf = (size_of::<Leaf>() + size_of::<(u8, u64)>()) as u64;
    let Element::Bump(bump) = &elements(&f.beef)[0] else {
        panic!("the BUMP leads");
    };
    let levels = (bump.levels.len() * size_of::<Vec<Leaf>>()) as u64;
    let limit = levels + leaf - 1;
    let decline = on_all_three(&f, &element_budget(limit));
    assert_eq!(
        decline,
        ReaderDecline::new(bump.offset, 0, StreamMemoryBound::Element, limit, limit + 1)
    );
}

// A budget of exactly what a BEEF needs passes on every reader; one byte less
// declines.
#[test]
fn a_budget_of_exactly_what_a_beef_needs_passes_and_one_byte_less_declines_91() {
    for f in &both() {
        let exact = element_budget(largest(f));
        assert!(read(f, exact.clone()).is_valid());
        assert!(read_async(f, &f.beef, None, exact.clone(), 9).is_valid());
        let streamed = BeefStream::new(f.beef.as_slice())
            .with_stream_memory_budget(exact)
            .map(Result::unwrap)
            .count();
        assert_eq!(streamed, elements(&f.beef).len());
        let decline = on_all_three(f, &element_budget(largest(f) - 1));
        assert_eq!(
            (decline.limit, decline.needed),
            (largest(f) - 1, largest(f))
        );
    }
}

// The asynchronous reader at any chunk size and a reading resumed from any
// cursor taken before the decline decline with the same fields.
#[test]
fn the_asynchronous_reader_and_a_resumed_cursor_decline_alike_91() {
    for f in &both() {
        for budget in [
            element_budget(largest(f) - 1),
            element_budget(largest(f) / 2),
            element_budget(200),
        ] {
            let sync = read(f, budget.clone());
            declined(&sync);
            let mut plain = StreamVerifier::new(f.beef.as_slice(), &f.headers, None)
                .with_stream_memory_budget(budget.clone());
            while plain.step().unwrap() == Progress::Stepped {
                let cursor = Cursor::from_binary(&plain.cursor().to_binary()).unwrap();
                let rest = &f.beef[cursor.offset() as usize..];
                let resumed = StreamVerifier::resume(cursor.clone(), rest, &f.headers)
                    .with_stream_memory_budget(budget.clone())
                    .run()
                    .unwrap();
                assert_eq!(resumed, sync, "resumed at {}", cursor.offset());
                let verdict = read_async(f, rest, Some(cursor), budget.clone(), 5);
                assert_eq!(verdict, sync);
            }
        }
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

// The budget is no cursor state, and a decline is a place to continue from:
// the cursor after it stands before the element declined; resumed with no
// budget, or under one that admits the rest, it reads to the verdict of the
// whole; under the same budget it declines again with the same fields, and
// under a tighter one no later.
#[test]
fn a_decline_resumes_under_no_budget_and_declines_again_under_the_same_91() {
    for f in &both() {
        let whole = read(f, StreamMemoryBudget::new());
        assert!(whole.is_valid());
        let all = elements(&f.beef);
        for budget in [
            element_budget(largest(f) - 1),
            element_budget(200),
            element_budget(64),
        ] {
            let mut reader = StreamVerifier::new(f.beef.as_slice(), &f.headers, None)
                .with_stream_memory_budget(budget.clone());
            let verdict = loop {
                if let Progress::Verdict(verdict) = reader.step().unwrap() {
                    break verdict;
                }
            };
            let decline = declined(&verdict).clone();
            let cursor = Cursor::from_binary(&reader.cursor().to_binary()).unwrap();
            assert!(
                cursor.offset() <= decline.offset,
                "the cursor stands before the element declined"
            );
            assert_eq!(cursor.elements_read(), decline.element);
            assert_eq!(all[decline.element as usize].offset(), decline.offset);
            // No budget rides the cursor: a resume with none set reads on.
            let (rest, _) = resumed(f, &cursor, StreamMemoryBudget::new());
            assert_eq!(rest, whole, "after {decline:?}");
            let (rest, _) = resumed(f, &cursor, element_budget(largest(f)));
            assert_eq!(rest, whole, "after {decline:?}");
            // The same budget: the same decline; and its cursor once more.
            let (again, after) = resumed(f, &cursor, budget.clone());
            assert_eq!(declined(&again), &decline);
            let (again, _) = resumed(f, &after, budget.clone());
            assert_eq!(declined(&again), &decline);
            let rest = &f.beef[cursor.offset() as usize..];
            let again = read_async(f, rest, Some(cursor.clone()), budget.clone(), 5);
            assert_eq!(declined(&again), &decline);
            // A tighter one: at the same element, no later.
            let (tighter, _) = resumed(f, &cursor, element_budget(0));
            let tighter = declined(&tighter);
            assert_eq!(
                (tighter.offset, tighter.element),
                (decline.offset, decline.element)
            );
            // The asynchronous reader's own cursor stands at the same place.
            let mut reader = AsyncStreamVerifier::new(None).with_stream_memory_budget(budget);
            let verdict =
                futures::executor::block_on(reader.run(&mut Chunks::of(&f.beef, 7), &tracker(f)))
                    .unwrap();
            assert_eq!(declined(&verdict), &decline);
            assert_eq!(reader.cursor().to_binary(), cursor.to_binary());
        }
    }
}

// A budget set or tightened between two steps of the reader over a `Read` is
// judged by what it holds at the next step: an element a pause left in hand,
// tightened below it, declines there and is not folded.
#[test]
fn a_budget_tightened_between_steps_declines_at_the_next_step_91() {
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
    assert_eq!(decline.element, before.elements_read());
    assert_eq!(reader.cursor(), before, "the element stays unfolded");
    // Resumed under the same budget it declines again at the same place.
    let (again, _) = resumed(&f, &before, element_budget(need(&child) - 1));
    assert_eq!(declined(&again), decline);
    // A source broken off inside an element, then bounded below what it
    // holds: the next step declines without reading another byte.
    let f = chain(70_000, &[]);
    let tx = elements(&f.beef)
        .into_iter()
        .find(|e| matches!(e, Element::Tx { .. }))
        .unwrap();
    let inside = tx.offset() as usize + 2_000;
    let mut source = ByteByByte::new(&f.beef);
    source.fail_at = Some(inside);
    let mut reader = StreamVerifier::new(source, &f.headers, None);
    while reader.step().is_ok() {}
    let mut reader = reader.with_stream_memory_budget(element_budget(1_000));
    let Progress::Verdict(verdict) = reader.step().unwrap() else {
        panic!("read on past the bound");
    };
    let decline = declined(&verdict);
    assert_eq!((decline.offset, decline.element), (tx.offset(), 1));
    assert!(decline.needed > 70_000, "the script's length was admitted");
    let cursor = reader.cursor();
    assert!(cursor.offset() <= tx.offset(), "the frame before it");
    assert_eq!(cursor.elements_read(), decline.element);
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

// The asynchronous reader: a drive the source broke off inside an element,
// driven again under a bound below what the element holds, declines before it
// reads another byte.
#[test]
fn a_budget_tightened_between_drives_declines_at_the_next_drive_91() {
    let f = chain(40, &[300, 20, 700, 5]);
    let tracker = tracker(&f);
    let third = &elements(&f.beef)[2];
    let mut source = Flaky {
        chunks: f.beef.chunks(7).map(<[u8]>::to_vec).collect(),
        fail_at: Some((third.offset() as usize + 30) / 7),
        served: 0,
    };
    let mut reader = AsyncStreamVerifier::new(None);
    assert!(futures::executor::block_on(reader.run(&mut source, &tracker)).is_err());
    let served = source.served;
    let mut reader = reader.with_stream_memory_budget(element_budget(2));
    let verdict = futures::executor::block_on(reader.run(&mut source, &tracker)).unwrap();
    let decline = declined(&verdict);
    assert_eq!(
        (decline.bound, decline.offset, decline.element),
        (StreamMemoryBound::Element, third.offset(), 2)
    );
    assert!(decline.needed > 2);
    assert_eq!(source.served, served, "no byte read past the bound");
    let cursor = reader.cursor();
    assert!(cursor.offset() <= third.offset(), "the frame before it");
    assert_eq!(cursor.elements_read(), decline.element);
}

// A declined `BeefStream` answers its decline at every later call of
// `next_element`, never as an end; as an iterator it yields it once and then
// ends, as it does on a refusal. A stream broken off inside a script and
// tightened below what it holds declines without reading another byte.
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
    let mut iterated =
        BeefStream::new(f.beef.as_slice()).with_stream_memory_budget(element_budget(1_000));
    assert!(iterated.any(|item| matches!(item, Err(StreamError::ReaderDeclined(_)))));
    assert!(iterated.next().is_none());
    // Broken off inside the parent's 70,000-byte script, then bounded below it.
    let tx = elements(&f.beef)
        .into_iter()
        .find(|e| matches!(e, Element::Tx { .. }))
        .unwrap();
    let inside = tx.offset() as usize + 2_000;
    let mut source = ByteByByte::new(&f.beef);
    source.fail_at = Some(inside);
    let mut stream = BeefStream::new(source);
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

// A bound of `u64::MAX` bounds nothing that can exist, so a length of
// `u64::MAX` reads as it reads with no budget; one less is passed by no sum
// that overflowed.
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
    let f = Fixture {
        beef: bytes,
        headers: HashMap::new(),
    };
    let plain = StreamVerifier::new(f.beef.as_slice(), &f.headers, None)
        .run()
        .unwrap();
    assert!(matches!(plain, Verdict::Invalid { .. }), "{plain:?}");
    assert_eq!(read(&f, StreamMemoryBudget::new()), plain);
    assert_eq!(read(&f, element_budget(u64::MAX)), plain);
    let verdict = read(&f, element_budget(u64::MAX - 1));
    let decline = declined(&verdict);
    assert_eq!(
        (decline.offset, decline.limit, decline.needed),
        (7, u64::MAX - 1, u64::MAX)
    );
}

/// The BEEF of a proven parent and one child whose one input carries an
/// unlocking push of `push` bytes the parent's `OP_DROP OP_1` drops.
fn long_unlock(push: usize) -> Fixture {
    let parent = parent(0, 1);
    let root = parent.hash();
    let mut unlock = Script::new();
    unlock.write_bin(&vec![0x5a; push]);
    let mut input = TransactionInput::with_source_transaction(parent, 0);
    input.set_unlocking_script(UnlockingScript::from_binary(&unlock.to_binary()).unwrap());
    let mut child = Transaction::new();
    child.add_input(input).unwrap();
    child
        .add_output(TransactionOutput::new(1_000, lock(0)))
        .unwrap();
    Fixture {
        beef: child.to_beef(false).unwrap(),
        headers: HashMap::from([(u64::from(HEIGHT), root)]),
    }
}

/// Each of the three readers reads `f` with no budget until its source fails
/// once at byte `inside`, then takes `budget`: the decline it answers at its
/// next call, which reads no byte more from the source. The three agree.
fn tightened_inside(f: &Fixture, inside: usize, budget: &StreamMemoryBudget) -> ReaderDecline {
    let mut source = ByteByByte::new(&f.beef);
    source.fail_at = Some(inside);
    let sync = {
        let mut reader = StreamVerifier::new(&mut source, &f.headers, None);
        while reader.step().is_ok() {}
        let mut reader = reader.with_stream_memory_budget(budget.clone());
        let Progress::Verdict(verdict) = reader.step().unwrap() else {
            panic!("read on past the bound");
        };
        declined(&verdict).clone()
    };
    assert_eq!(source.served, inside, "StreamVerifier read past the bound");

    let mut source = ByteByByte::new(&f.beef);
    source.fail_at = Some(inside);
    let mut stream = BeefStream::new(&mut source);
    while let Ok(Some(_)) = stream.next_element() {}
    let mut stream = stream.with_stream_memory_budget(budget.clone());
    let Err(StreamError::ReaderDeclined(streamed)) = stream.next_element() else {
        panic!("BeefStream read on past the bound");
    };
    drop(stream);
    assert_eq!(source.served, inside, "BeefStream read past the bound");
    assert_eq!(streamed, sync, "BeefStream");

    let mut source = Flaky {
        chunks: f.beef.chunks(1).map(<[u8]>::to_vec).collect(),
        fail_at: Some(inside),
        served: 0,
    };
    let tracker = tracker(f);
    let mut reader = AsyncStreamVerifier::new(None);
    assert!(futures::executor::block_on(reader.run(&mut source, &tracker)).is_err());
    let mut reader = reader.with_stream_memory_budget(budget.clone());
    let verdict = futures::executor::block_on(reader.run(&mut source, &tracker)).unwrap();
    assert_eq!(
        source.served, inside,
        "AsyncStreamVerifier read past the bound"
    );
    assert_eq!(declined(&verdict), &sync, "AsyncStreamVerifier");
    sync
}

/// The child of `f`, its ordinal on the wire, and the bytes its first input
/// holds through its sequence and its reference: the script's end in the
/// child's bytes, then 4 and an `InputRef`.
fn child_input(f: &Fixture) -> (Element, u64, std::ops::Range<usize>, u64) {
    let all = elements(&f.beef);
    let ordinal = all.len() as u64 - 1;
    let child = all.into_iter().last().unwrap();
    let Element::Tx { body, .. } = &child else {
        panic!("the child ends the BEEF");
    };
    let script = body.inputs[0].script.clone();
    let through = (script.end + 4 + size_of::<InputRef>()) as u64;
    (child, ordinal, script, through)
}

// A source broken off inside an input's unlocking script, then bounded above
// what the reader holds and below what the script's length promised (the rest
// of the script, the sequence and the input's reference): the next call of
// each reader declines with the whole promise, before it reads the rest.
#[test]
fn a_budget_tightened_inside_an_input_script_declines_before_its_rest_is_read_91() {
    let f = long_unlock(70_000);
    let (child, ordinal, script, through) = child_input(&f);
    assert!(script.len() > 70_000 && script.start < 2_000);
    let inside = child.offset() as usize + 2_000;
    let decline = tightened_inside(&f, inside, &element_budget(10_000));
    assert_eq!(
        decline,
        ReaderDecline::new(
            child.offset(),
            ordinal,
            StreamMemoryBound::Element,
            10_000,
            through
        )
    );
    assert!(read(&f, StreamMemoryBudget::new()).is_valid());
}

// A source broken off inside an input's sequence, then bounded one byte below
// what the input holds whole (its script, the sequence and its reference):
// the next call of each reader declines at that figure, before it reads the
// rest of the sequence.
#[test]
fn a_budget_tightened_inside_an_input_sequence_declines_before_its_rest_is_read_91() {
    let f = long_unlock(300);
    let (child, ordinal, script, through) = child_input(&f);
    let inside = child.offset() as usize + script.end + 2;
    let decline = tightened_inside(&f, inside, &element_budget(through - 1));
    assert_eq!(
        decline,
        ReaderDecline::new(
            child.offset(),
            ordinal,
            StreamMemoryBound::Element,
            through - 1,
            through
        )
    );
}

// A tree height over 64 is invalid bytes under any budget: each reader refuses
// it as with no budget, never declines it for the table it would promise.
#[test]
fn a_tree_height_over_64_is_refused_under_a_budget_never_declined_91() {
    let f = chain(0, &[10]);
    let Element::Bump(bump) = &elements(&f.beef)[0] else {
        panic!("the BUMP leads");
    };
    // The BUMP's block height is 800,000, a varint of five bytes.
    let at = bump.offset as usize + 5;
    assert_eq!(usize::from(f.beef[at]), bump.levels.len());
    let mut beef = f.beef.clone();
    beef[at] = 65;
    let f = Fixture {
        beef,
        headers: f.headers,
    };
    let budget = element_budget(64);
    let plain = read(&f, StreamMemoryBudget::new());
    let Verdict::Invalid { offset, kind, .. } = &plain else {
        panic!("{plain:?}");
    };
    assert_eq!((*offset, *kind), (at as u64, Kind::TreeHeightOver64));
    assert_eq!(read(&f, budget.clone()), plain);
    for size in [1, 7, f.beef.len()] {
        assert_eq!(read_async(&f, &f.beef, None, budget.clone(), size), plain);
    }
    let mut stream = BeefStream::new(f.beef.as_slice()).with_stream_memory_budget(budget);
    let Err(StreamError::Refused(refusal)) = stream.next_element() else {
        panic!("BeefStream did not refuse the tree height");
    };
    assert_eq!(
        (refusal.offset, refusal.reason.kind()),
        (at as u64, Kind::TreeHeightOver64)
    );
}

// A leaf hash is no tree height: a BUMP whose leaf hash leads with a byte of 1
// to 64 reads under a budget of exactly what it holds, on each reader, and one
// byte less declines at the leaf, not at its hash.
#[test]
fn a_leaf_hash_leading_with_a_height_byte_is_no_tree_height_91() {
    let (f, bump) = (0..)
        .find_map(|pad| {
            let f = chain(pad, &[]);
            let Element::Bump(bump) = elements(&f.beef).swap_remove(0) else {
                panic!("the BUMP leads");
            };
            let Node::Hash(hash) = bump.levels[0][0].node else {
                panic!("the BUMP proves its transaction by hash");
            };
            (hash[0] >= 32 && hash[0] <= 64).then_some((f, bump))
        })
        .unwrap();
    let held = need(&Element::Bump(bump.clone()));
    assert!(held < 32 * size_of::<Vec<Leaf>>() as u64);
    let exact = element_budget(held);
    let plain = BeefStream::new(f.beef.as_slice()).next().unwrap().unwrap();
    let mut stream = BeefStream::new(f.beef.as_slice()).with_stream_memory_budget(exact.clone());
    assert_eq!(stream.next().unwrap().unwrap(), plain, "BeefStream");
    // The bump read, each verifier declines later, at the transaction.
    let decline = on_all_three(&f, &exact);
    assert_eq!((decline.element, decline.limit), (1, held));
    let decline = on_all_three(&f, &element_budget(held - 1));
    assert_eq!(
        decline,
        ReaderDecline::new(bump.offset, 0, StreamMemoryBound::Element, held - 1, held)
    );
}
