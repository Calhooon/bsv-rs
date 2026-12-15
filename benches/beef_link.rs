//! `Transaction::from_beef` over a chain of small transactions (#1607): the
//! whole-buffer reader and the input linking it drives.
//!
//! The fixture is a BEEF of `CHAIN` raw transactions, each spending the one
//! before it by that transaction's id and carrying one small data output; the
//! last is the subject, so reading it links the whole chain into the subject
//! with its sources attached. The reader holds each entry's serialized bytes
//! once; linking reads each transaction's length and identity from what is
//! held, building neither, so this row counts the link path.
//!
//! The fixture is built at set-up by this crate's own writers from a fixed
//! outpoint, outside the timed routine, and read once and asserted linked
//! before it is timed. The row carries no speed claim: it is counted,
//! instructions and heap, on every release by `speed-stage1.yml`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: benchmark setup
#![allow(missing_docs)] // #135: Criterion entry point

use bsv_rs::script::LockingScript;
use bsv_rs::transaction::{Beef, Transaction, TransactionInput, TransactionOutput};
use criterion::{black_box, criterion_group, criterion_main, Criterion, Throughput};

/// The number of transactions linked into one chain.
const CHAIN: u32 = 500;
/// The payload bytes of each transaction's one data output.
const DATA: usize = 100;

/// A BEEF of `CHAIN` raw transactions, each spending the one before it and
/// carrying one small data output; the last is the subject.
fn chain() -> Vec<u8> {
    let mut beef = Beef::new();
    let mut prev: String = "11".repeat(32);
    for _ in 0..CHAIN {
        let mut tx = Transaction::new();
        tx.add_input(TransactionInput::new(prev.parse().unwrap(), 0))
            .unwrap();
        let mut script = vec![0x00, 0x6a, 0x4e];
        script.extend_from_slice(&(DATA as u32).to_le_bytes());
        script.extend(std::iter::repeat_n(0xab, DATA));
        tx.add_output(TransactionOutput::new(
            0,
            LockingScript::from_binary(&script).unwrap(),
        ))
        .unwrap();
        prev = tx.id();
        beef.merge_raw_tx(tx.to_binary(), None).unwrap();
    }
    beef.to_binary().unwrap()
}

fn bench(c: &mut Criterion) {
    let bytes = chain();
    let subject = Transaction::from_beef(&bytes, None).unwrap();
    assert_eq!(subject.inputs().len(), 1, "the subject reads one input");
    println!(
        "BSV_BENCH_FIXTURE beef_link/chain bytes={} transactions={CHAIN}",
        bytes.len()
    );
    let mut group = c.benchmark_group("beef_link");
    group.throughput(Throughput::Bytes(bytes.len() as u64));
    group.bench_function("chain", |b| {
        b.iter(|| black_box(Transaction::from_beef(black_box(&bytes), None).unwrap()));
    });
    group.finish();
}

criterion_group!(benches, bench);
criterion_main!(benches);
