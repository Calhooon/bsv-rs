//! A heap pin for the verify walk's source-length reads (bsv-rs #1793).
//! [`Transaction::verify`] reads each source's serialized length to apply the
//! merkle inner-node guard and to read the source's proof height. It reads that
//! length from the source's fields (`wire_len`), so the work it does is bounded
//! by the source it reads rather than by building the source's whole
//! serialization to measure it.
//!
//! The source is a proven parent whose bytes are dominated by one large data
//! output, with a handful of small spendable outputs its subject spends. Its
//! outputs are few, so parsing it once is cheap, while its serialization is
//! large, so building that serialization to measure its length would stand out
//! in the heap: the pin holds the transient heap `verify` allocates below a
//! small multiple of the source's own bytes.
//!
//! Measured with `dhat::Alloc` as the global allocator, reading the transient
//! (total) heap the call allocates through `support/heap_count.rs` (the least of
//! several counts), the idiom of `beef_link_heap_1607.rs`. One test, so no
//! serial guard is needed; the fixture is built by this crate's own writer and
//! reader and is a few hundred kilobytes, well under a door's input byte cap.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use bsv_rs::script::{LockingScript, UnlockingScript};
use bsv_rs::transaction::{
    Beef, MerklePath, MockChainTracker, Transaction, TransactionInput, TransactionOutput, Txid,
};

#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

#[path = "support/heap_count.rs"]
mod heap_count;

/// The spendable `OP_TRUE` outputs of the parent, one for each input the subject spends.
const SPENT: u32 = 24;
/// The payload bytes of the parent's one large data output. It carries the
/// parent's serialized size without adding spendable outputs, so parsing the
/// parent once is cheap while building its serialization to measure it is not.
const DATA: usize = 256_000;
/// The parent's confirmed height; the tracker's tip is set well past it so the
/// offset-0 proof is deep enough to prove (#734).
const HEIGHT: u32 = 800_000;

/// `OP_TRUE`, a one-byte output locking script any empty unlocking script spends.
fn op_true() -> LockingScript {
    LockingScript::from_binary(&[0x51]).unwrap()
}

/// An `OP_FALSE OP_RETURN` data output of `payload` bytes: a large, unspent
/// output that carries the parent's serialized size.
fn data_output(payload: usize) -> LockingScript {
    let mut script = vec![0x00, 0x6a, 0x4e];
    script.extend_from_slice(&(payload as u32).to_le_bytes());
    script.extend(std::iter::repeat_n(0xab, payload));
    LockingScript::from_binary(&script).unwrap()
}

/// A BEEF of one proven parent and an unproven subject spending every one of the
/// parent's [`SPENT`] small `OP_TRUE` outputs with empty unlocking scripts; the
/// parent also carries one large [`DATA`]-byte data output it does not spend.
/// Built by this crate's own writer, so it cannot drift from the wire format.
/// Linked through `from_beef`, every input of the subject resolves to the one
/// proven parent by txid. Returns the BEEF bytes, the subject txid and the parent's
/// serialized length.
fn proven_fan() -> (Vec<u8>, Txid, usize) {
    let mut parent = Transaction::new();
    parent
        .add_input(TransactionInput::new("11".repeat(32).parse().unwrap(), 0))
        .unwrap();
    for _ in 0..SPENT {
        parent
            .add_output(TransactionOutput::new(1, op_true()))
            .unwrap();
    }
    parent
        .add_output(TransactionOutput::new(0, data_output(DATA)))
        .unwrap();
    let pid: Txid = parent.txid();
    let parent_wire = parent.to_binary().len();

    let mut beef = Beef::new();
    let bump = beef.merge_bump(MerklePath::from_coinbase_txid(pid, HEIGHT));
    beef.merge_raw_tx(parent.to_binary(), Some(bump)).unwrap();

    let mut subject = Transaction::new();
    for k in 0..SPENT {
        let mut input = TransactionInput::new(pid, k);
        input.set_unlocking_script(UnlockingScript::from_binary(&[]).unwrap());
        subject.add_input(input).unwrap();
    }
    subject
        .add_output(TransactionOutput::new(1, op_true()))
        .unwrap();
    let sid = subject.txid();
    beef.merge_raw_tx(subject.to_binary(), None).unwrap();
    (beef.to_binary().unwrap(), sid, parent_wire)
}

/// The multiple of the parent's own serialized bytes the warm verify walk's
/// transient heap is pinned below. With every cache warm, reading each source
/// length from its fields (`wire_len`) allocates nothing, so the walk's
/// transient stays well under one parent's worth (the measured figure is a
/// fraction of it: the subject's own small per-call work). A walk that built
/// each source's whole serialization to measure its length would allocate far
/// more and cross this bound; the ceiling sits between the two with wide margin
/// either way.
const TRANSIENT_MULTIPLE_CEILING: f64 = 2.0;

#[test]
fn verify_reads_each_proven_sources_length_without_rebuilding_it_1793() {
    let (bytes, subject, parent_wire) = proven_fan();
    let input = bytes.len();
    assert!(
        input < 64 * 1024 * 1024,
        "the fixture is under a door's cap"
    );

    let tracker = MockChainTracker::always_valid(HEIGHT + 200);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();

    // Linking and a warm-up verify are prepared before the profiler starts: the
    // warm-up fills every cache the walk reads (each source's id and its
    // scripts' serialized lengths), so the measured verify reads them warm. A
    // warm `wire_len` reads a cached length and allocates nothing; building a
    // source's serialization to measure its length (`to_binary().len()`) would
    // allocate inside the measured verify. So the count isolates the source
    // length read from the one-time cost of parsing and materializing the
    // sources.
    let (counted, verified) = heap_count::least_heap(
        || {
            let linked = Transaction::from_beef(&bytes, Some(subject)).unwrap();
            runtime
                .block_on(linked.verify(&tracker, None, None))
                .expect("the proven fan verifies");
            linked
        },
        |linked| {
            runtime
                .block_on(linked.verify(&tracker, None, None))
                .expect("the proven fan verifies")
        },
    );
    assert!(verified, "the proven fan verifies");
    let transient = counted.bytes;
    let multiple = transient as f64 / parent_wire as f64;
    println!(
        "verify allocated {transient} transient bytes reading a {parent_wire}-byte proven parent \
         spent {SPENT} ways ({multiple:.2}x the parent)"
    );
    assert!(
        multiple < TRANSIENT_MULTIPLE_CEILING,
        "verifying a proven parent of {parent_wire} bytes allocated {transient} transient bytes \
         ({multiple:.2}x the parent), past the {TRANSIENT_MULTIPLE_CEILING}x ceiling: the walk builds \
         the whole proven source's serialization to read its length instead of reading it from the \
         source's fields (`wire_len`)"
    );
}
