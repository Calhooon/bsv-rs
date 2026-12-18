//! The index bound counts what the index holds (bsv-rs#91): the figure
//! `BeefIndex::held_bytes` answers, which `StreamMemoryBudget::index_bytes` is
//! judged against, is the heap the index holds, each table at its room. Held
//! here by `dhat` over the shapes that an earlier count left out: many distinct
//! missing parents with empty scripts (the held set's tables and lists), a fill
//! then a drain (tables that keep their room as entries leave), many small
//! entries and an honest chain, each at two sizes so a ratio that grows with
//! the input fails.
//!
//! The heap a reader's index holds is read as the live heap the reader lets go
//! when it is dropped, its own few fixed parts (the stream's chunk, the
//! decoder's scratch) among it; the ratio is that over the figure, pinned at
//! 1.25 or less (1.08 at most at the sizes read here, falling as they grow),
//! and what is over the figure is held to a constant, `FIXED`. One test, so no neighbour's heap is counted; each fixture is
//! built by this crate's own writer before the profiler starts.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use std::collections::HashMap;

use bsv_rs::primitives::Writer;
use bsv_rs::script::{LockingScript, Script, UnlockingScript};
use bsv_rs::transaction::beef_stream::Hash32;
use bsv_rs::transaction::{
    Beef, MerklePath, Progress, StreamVerifier, Transaction, TransactionInput, TransactionOutput,
    BEEF_V2,
};

#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

const HEIGHT: u32 = 800_000;
/// The most the heap the index holds may be over the figure it is judged by.
const RATIO: f64 = 1.25;
/// The reader's own fixed parts the drop lets go beside the index: the
/// stream's chunk of 16 KiB, the decoder's scratch and the reader's few boxes.
/// A constant, never a function of the input.
const FIXED: u64 = 20_000;

type Headers = HashMap<u64, Hash32>;

/// A locking script that drops the unlocking push and answers true.
fn lock() -> LockingScript {
    LockingScript::from_binary(&[0x75, 0x51]).unwrap()
}

/// A proven transaction of `outputs` outputs, and the headers that carry it.
fn proven(outputs: usize) -> (Transaction, Headers) {
    let mut tx = Transaction::new();
    let mut phantom = TransactionInput::new("aa".repeat(32).parse().unwrap(), 0);
    phantom.set_unlocking_script(UnlockingScript::new());
    tx.add_input(phantom).unwrap();
    for _ in 0..outputs {
        tx.add_output(TransactionOutput::new(10_000, lock()))
            .unwrap();
    }
    tx.merkle_path = Some(MerklePath::from_coinbase_txid(tx.txid(), HEIGHT));
    let root = tx.hash();
    (tx, HashMap::from([(u64::from(HEIGHT), root)]))
}

/// A transaction spending `parent`'s output `vout` with a push of 8 bytes.
fn spend(parent: Transaction, vout: u32, value: u64) -> Transaction {
    let mut unlock = Script::new();
    unlock.write_bin(&[0x5a; 8]);
    let mut input = TransactionInput::with_source_transaction(parent, vout);
    input.set_unlocking_script(UnlockingScript::from_binary(&unlock.to_binary()).unwrap());
    let mut tx = Transaction::new();
    tx.add_input(input).unwrap();
    tx.add_output(TransactionOutput::new(value, lock()))
        .unwrap();
    tx
}

/// An honest chain of `n` links from a proven parent, in BRC-62's order.
fn chain(n: usize) -> (Vec<u8>, Headers) {
    let (mut tip, headers) = proven(1);
    for i in 0..n {
        tip = spend(tip, 0, 9_999 - i as u64);
    }
    (tip.to_beef(false).unwrap(), headers)
}

/// A BEEF's entries written last to earliest: each transaction held for the
/// one written after it, and all released once the proven parent arrives.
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

/// One unproven transaction of `n` inputs, each naming a distinct parent the
/// BEEF never carries, each with an empty unlocking script.
fn missing_parents(n: usize) -> Vec<u8> {
    let mut tx = Transaction::new();
    for i in 0..n {
        let mut txid = [0u8; 32];
        txid[..8].copy_from_slice(&(i as u64 + 1).to_le_bytes());
        let mut input =
            TransactionInput::new(bsv_rs::primitives::to_hex(&txid).parse().unwrap(), 0);
        input.set_unlocking_script(UnlockingScript::new());
        tx.add_input(input).unwrap();
    }
    tx.add_output(TransactionOutput::new(1, lock())).unwrap();
    let mut writer = Writer::new();
    writer.write_u32_le(BEEF_V2);
    writer.write_var_int(0);
    writer.write_var_int(1);
    writer.write_u8(0);
    writer.write_bytes(&tx.to_binary());
    writer.into_bytes()
}

/// A proven parent of `n` outputs and `n` small transactions, each spending
/// one of them.
fn many_small(n: usize) -> (Vec<u8>, Headers) {
    let (parent, headers) = proven(n);
    let mut beef = Beef::from_binary(&parent.to_beef(false).unwrap()).unwrap();
    for vout in 0..n {
        beef.merge_transaction(spend(parent.clone(), vout as u32, 9_000));
    }
    (beef.to_binary().unwrap(), headers)
}

/// The heap a reader of `bytes` lets go when it is dropped after `steps`
/// steps, and the figure its index answers then.
fn measured(bytes: &[u8], headers: &Headers, steps: usize) -> (u64, u64) {
    let mut reader = StreamVerifier::new(bytes, headers, None);
    for step in 0..steps {
        assert_eq!(reader.step().unwrap(), Progress::Stepped, "step {step}");
    }
    let counted = reader.index().held_bytes();
    let live = dhat::HeapStats::get().curr_bytes as u64;
    drop(reader);
    let left = dhat::HeapStats::get().curr_bytes as u64;
    (live - left, counted)
}

/// The steps an unbounded reading of `bytes` takes before its verdict.
fn steps_of(bytes: &[u8], headers: &Headers) -> usize {
    let mut reader = StreamVerifier::new(bytes, headers, None);
    let mut steps = 0;
    while reader.step().unwrap() == Progress::Stepped {
        steps += 1;
    }
    steps
}

#[test]
fn the_index_figure_is_the_heap_the_index_holds_91() {
    // Each shape at two sizes, and where it is read: a name, the BEEF, its
    // headers and the steps taken.
    let mut cases: Vec<(String, Vec<u8>, Headers, usize)> = Vec::new();
    let none = Headers::new();
    for n in [8_000, 16_000] {
        cases.push((
            format!("{n} missing parents"),
            missing_parents(n),
            none.clone(),
            1,
        ));
    }
    for n in [1_000, 2_000] {
        let (bytes, headers) = chain(n);
        let back = reversed(&bytes);
        let all = steps_of(&back, &headers);
        // Filled: every child held, the parent not read.
        cases.push((
            format!("{n} held, filled"),
            back.clone(),
            headers.clone(),
            n + 1,
        ));
        // Half drained, then drained: the releases run one a step.
        cases.push((
            format!("{n} held, half drained"),
            back.clone(),
            headers.clone(),
            n + 2 + n / 2,
        ));
        cases.push((format!("{n} held, drained"), back, headers.clone(), all));
        cases.push((format!("a chain of {n}"), bytes, headers, n + 2));
        let (bytes, headers) = many_small(n);
        cases.push((format!("{n} small entries"), bytes, headers, n + 2));
    }
    let _profiler = dhat::Profiler::builder().testing().build();
    let mut worst: f64 = 0.0;
    for (name, bytes, headers, steps) in &cases {
        let (heap, counted) = measured(bytes, headers, *steps);
        let ratio = heap as f64 / counted as f64;
        println!("{name}: heap {heap} bytes, counted {counted} bytes, ratio {ratio:.3}");
        assert!(
            counted > 100_000,
            "{name}: a shape large enough to read a ratio"
        );
        assert!(
            ratio <= RATIO,
            "{name}: the index holds {heap} bytes where it counts {counted} (bsv-rs#91)"
        );
        assert!(
            heap <= counted + FIXED,
            "{name}: {heap} bytes let go, {counted} counted: more than the reader's own parts"
        );
        worst = worst.max(ratio);
    }
    println!("the most heap over the figure: {worst:.3}");
}
