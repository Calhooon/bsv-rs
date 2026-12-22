//! While the streaming reader runs an input's scripts, the interpreter reads
//! them where they lie, lent by whoever holds them, and of a pushed element
//! the stack's item is the one copy (bsv-rs#91). Counted by the allocator on
//! every path that lends: an element read in order, one reached again by a
//! resumed cursor, the asynchronous reader, the second of two passes, a child
//! held for its parent, a lock the index keeps, the pay-to-script-hash step
//! and the second judgement of a coin from before Genesis.
//!
//! The count: the bytes a reading that runs scripts allocates over what the
//! structure reader allocates on the same BEEF, in scripts. A copy anywhere in
//! a run is one more. Measured with `dhat::Alloc` as the global allocator, as
//! the other budget heap tests are; one test, so no neighbour's heap is
//! counted, and every fixture, this crate's own writer's, and every reader is
//! built before the profiler starts.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use std::collections::HashMap;
use std::future::Future;
use std::io::Cursor as Bytes;

#[path = "support/heap_count.rs"]
mod heap_count;

use bsv_rs::primitives::hash::hash160;
use bsv_rs::primitives::Writer;
use bsv_rs::script::{LockingScript, Script, UnlockingScript};
use bsv_rs::transaction::beef_stream::{Cursor, Hash32};
use bsv_rs::transaction::{
    verify_stream_two_pass, AsyncByteSource, AsyncStreamVerifier, BeefTx, MerklePath,
    MockChainTracker, Progress, StreamVerifier, Timed, Transaction, TransactionInput,
    TransactionOutput, Verdict, BEEF_V2,
};

#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

const LARGE: usize = 200_000;
const AFTER_GENESIS: u32 = 800_000;
const BEFORE_GENESIS: u32 = 500_000;

/// The script of pushes, each of `size` zero bytes, `count` of them.
fn pushes(count: usize, size: usize) -> Vec<u8> {
    let mut script = Script::new();
    for _ in 0..count {
        script.write_bin(&vec![0; size]);
    }
    script.to_binary()
}

/// A transaction of `inputs` (each a parent's id, an output of it and the
/// unlocking script) that pays one satoshi to each of `locks`.
fn tx(inputs: &[(String, u32, &[u8])], locks: &[&[u8]]) -> Transaction {
    let mut tx = Transaction::new();
    for (parent, vout, unlock) in inputs {
        let mut input = TransactionInput::new(parent.parse().unwrap(), *vout);
        input.set_unlocking_script(UnlockingScript::from_binary(unlock).unwrap());
        tx.add_input(input).unwrap();
    }
    for lock in locks {
        let lock = LockingScript::from_binary(lock).unwrap();
        tx.add_output(TransactionOutput::new(1, lock)).unwrap();
    }
    tx
}

/// A BEEF and what it takes to read it.
struct Fixture {
    beef: Vec<u8>,
    height: u32,
    root: Hash32,
    /// The bytes of the script whose copies are counted.
    script: usize,
}

impl Fixture {
    /// A proven parent whose outputs carry `locks`, one a script of `unlocks`,
    /// and the child that spends them all; the child's entry ahead of its
    /// parent's when `child_first`.
    fn of(locks: &[&[u8]], unlocks: &[&[u8]], height: u32, child_first: bool) -> Self {
        let parent = tx(&[("aa".repeat(32), 0, &[])], locks);
        let spent = unlocks.iter().zip(0..);
        let inputs: Vec<_> = spent.map(|(unlock, i)| (parent.id(), i, *unlock)).collect();
        let child = tx(&inputs, &[&[0x51]]);
        let mut writer = Writer::new();
        writer.write_u32_le(BEEF_V2);
        writer.write_var_int(1);
        MerklePath::from_coinbase_txid(parent.txid(), height)
            .to_writer(&mut writer)
            .unwrap();
        writer.write_var_int(2);
        let mut entries = [(&parent, Some(0)), (&child, None)];
        if child_first {
            entries.reverse();
        }
        for (tx, proof) in entries {
            BeefTx::from_raw_tx(tx.to_binary(), proof)
                .unwrap()
                .to_writer(&mut writer, BEEF_V2)
                .unwrap();
        }
        let scripts = locks.iter().chain(unlocks);
        Self {
            beef: writer.into_bytes(),
            height,
            root: parent.hash(),
            script: scripts.map(|s| s.len()).max().unwrap(),
        }
    }

    fn headers(&self) -> HashMap<u64, Hash32> {
        HashMap::from([(u64::from(self.height), self.root)])
    }

    fn reader(&self, scripts: bool) -> StreamVerifier<&[u8], HashMap<u64, Hash32>> {
        if scripts {
            StreamVerifier::new(&self.beef, self.headers(), None)
        } else {
            StreamVerifier::structure_only(&self.beef, self.headers(), None)
        }
    }
}

/// The bytes `read` allocates on what `prepare` built, freed or not. It ends
/// at a valid verdict.
fn allocated<P>(prepare: impl FnMut() -> P, read: impl FnMut(P) -> Verdict) -> u64 {
    let (counted, verdict) = heap_count::least_heap(prepare, read);
    assert!(verdict.is_valid(), "{verdict:?}");
    counted.bytes
}

/// A way to read a fixture: whether scripts run, then the bytes it allocates.
type Reading = fn(&Fixture, bool) -> u64;

fn in_order(fixture: &Fixture, scripts: bool) -> u64 {
    allocated(|| fixture.reader(scripts), |reader| reader.run().unwrap())
}

/// The child read again from the cursor a pause left at its second input (the
/// structure reader, which runs no script and so never pauses, from the cursor
/// before the child): the allocation of the resumed reader alone.
fn resumed(fixture: &Fixture, scripts: bool) -> u64 {
    allocated(
        || {
            let cursor = paused(fixture, scripts);
            let at = usize::try_from(cursor.offset()).unwrap();
            StreamVerifier::resume(cursor, &fixture.beef[at..], fixture.headers())
        },
        |reader| reader.run().unwrap(),
    )
}

fn paused(fixture: &Fixture, scripts: bool) -> Cursor {
    let mut reader = fixture.reader(scripts);
    loop {
        let before = reader.cursor();
        let cursor = match reader.step_until(&mut || true).unwrap() {
            Timed::Paused => reader.cursor(),
            Timed::Progress(Progress::Stepped) if !scripts && before.offset() > 100 => before,
            Timed::Progress(Progress::Stepped) => continue,
            Timed::Progress(done) => panic!("{done:?}"),
        };
        let input = scripts.then_some(1);
        assert_eq!(cursor.input_reached(), input, "where the pause fell");
        return cursor;
    }
}

struct Whole(Option<Vec<u8>>);

impl AsyncByteSource for Whole {
    fn next_chunk(&mut self) -> impl Future<Output = std::io::Result<Option<Vec<u8>>>> {
        std::future::ready(Ok(self.0.take()))
    }
}

fn asynchronous(fixture: &Fixture, scripts: bool) -> u64 {
    let mut tracker = MockChainTracker::new(fixture.height + 1);
    let mut root = fixture.root;
    root.reverse();
    tracker.add_root(fixture.height, bsv_rs::primitives::to_hex(&root));
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    allocated(
        || {
            let reader = if scripts {
                AsyncStreamVerifier::new(None)
            } else {
                AsyncStreamVerifier::structure_only(None)
            };
            (reader, Whole(Some(fixture.beef.clone())))
        },
        |(mut reader, mut source)| runtime.block_on(reader.run(&mut source, &tracker)).unwrap(),
    )
}

/// Two passes, over the structure reader twice.
fn two_pass(fixture: &Fixture, scripts: bool) -> u64 {
    if !scripts {
        return 2 * in_order(fixture, false);
    }
    let headers = fixture.headers();
    allocated(
        || (),
        |()| verify_stream_two_pass(Bytes::new(&fixture.beef), &headers, None).unwrap(),
    )
}

#[test]
fn a_pushed_element_is_copied_once_a_run_and_its_script_never_91() {
    // `OP_DROP OP_1`, under one push.
    let drop_one: &[u8] = &[0x75, 0x51];
    let push = pushes(1, LARGE);
    let small = pushes(1, 1);
    let plain = || Fixture::of(&[drop_one], &[&push], AFTER_GENESIS, false);

    // The lock holds the push: `OP_DROP <push> OP_DROP OP_1`.
    let lock = [&[0x75], push.as_slice(), drop_one].concat();
    let locked = Fixture::of(&[&lock], &[&small], AFTER_GENESIS, false);

    // The redeem script holds the push: `<push> OP_DROP OP_1`.
    let redeem = [push.as_slice(), drop_one].concat();
    let mut spend = Script::new();
    spend.write_bin(&redeem);
    let hash = [&[0xa9, 0x14], hash160(&redeem).as_slice(), &[0x87]].concat();
    let redeemed = Fixture::of(&[&hash], &[&spend.to_binary()], AFTER_GENESIS, false);

    // Eighteen pushes of 500 bytes, within the size an era before Genesis
    // allows a script and a push: nine `OP_2DROP`, then `OP_1`.
    let era = [[0x6d; 9].as_slice(), &[0x51]].concat();
    let early = Fixture::of(&[&era], &[&pushes(18, 500)], BEFORE_GENESIS, false);

    let paused = Fixture::of(&[drop_one; 2], &[&push, &push], AFTER_GENESIS, false);
    let held = Fixture::of(&[drop_one], &[&push], AFTER_GENESIS, true);

    // The copies, each named: the stack's item of a run, or a script kept
    // because its element is gone.
    let paths: [(&str, Fixture, Reading, u64); 8] = [
        (
            "an element in order: the stack's item",
            plain(),
            in_order,
            1,
        ),
        ("a resumed cursor: the stack's item", paused, resumed, 1),
        (
            "the asynchronous reader: the stack's item",
            plain(),
            asynchronous,
            1,
        ),
        ("the second pass: the stack's item", plain(), two_pass, 1),
        (
            "a held child: its script kept, the stack's item",
            held,
            in_order,
            2,
        ),
        (
            "a retained lock: its script kept, the stack's item",
            locked,
            in_order,
            2,
        ),
        (
            "a redeem script: an item each of the two runs",
            redeemed,
            in_order,
            2,
        ),
        (
            "before Genesis: an item each of the two judgements",
            early,
            in_order,
            2,
        ),
    ];
    let mut wrong = Vec::new();
    for (path, fixture, read, copies) in paths {
        let over = read(&fixture, true).saturating_sub(read(&fixture, false));
        let script = fixture.script as u64;
        println!("{path}: {over} bytes over the structure reader, a script of {script}");
        // Rounded to whole scripts; what is left over is the index's own.
        let found = (over + script / 2) / script;
        if found != copies {
            wrong.push(format!("{path}: {found} copies, not {copies}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
