//! A heap pin for the whole-BEEF linker (bsv-rs #1607). Linking reads each
//! transaction's serialized length from its fields (`wire_len`) and its id from
//! the id already known, so a linked transaction and its linked sources hold
//! their scripts' bytes once and no rebuilt serialization beside them. A linker
//! that rebuilt each serialization to measure or hash it left it cached on every
//! node it links, about three times the input in all.
//!
//! Measured with `dhat::Alloc` as the global allocator, reading the live heap
//! the call leaves through `support/heap_count.rs` (the least of several
//! counts), the idiom of `beef_collect_tx_copy_1607.rs`. One test, so no serial
//! guard is needed; each fixture is built by this crate's own writer and is a
//! few megabytes.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use bsv_rs::script::LockingScript;
use bsv_rs::transaction::{
    Beef, BeefLinkLimits, MerklePath, Transaction, TransactionInput, TransactionOutput, Txid,
};

#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

#[path = "support/heap_count.rs"]
mod heap_count;

/// The parents each fixture holds.
const PARENTS: u32 = 12;
/// The payload bytes of each parent's one data output.
const DATA: usize = 1_000_000;
/// The multiple of the input bytes a linked result is pinned below: the linked
/// form holds each script's bytes once (about 1.0 times the input); a node that
/// kept a rebuilt serialization crosses it (2.0 to 3.0 times).
const LIVE_MULTIPLE_CEILING: f64 = 1.5;

/// A transaction spending `prev:0` with one `OP_FALSE OP_RETURN` output of
/// `DATA` payload bytes.
fn data_tx(prev: Txid) -> Transaction {
    let mut tx = Transaction::new();
    tx.add_input(TransactionInput::new(prev, 0)).unwrap();
    let mut script = vec![0x00, 0x6a, 0x4e];
    script.extend_from_slice(&(DATA as u32).to_le_bytes());
    script.extend(std::iter::repeat_n(0xab, DATA));
    tx.add_output(TransactionOutput::new(
        0,
        LockingScript::from_binary(&script).unwrap(),
    ))
    .unwrap();
    tx
}

/// A BEEF of `PARENTS` script-heavy transactions in a chain, each spending the
/// one before it; the last is the subject.
fn chain() -> Vec<u8> {
    let mut beef = Beef::new();
    let mut prev: Txid = "11".repeat(32).parse().unwrap();
    for _ in 0..PARENTS {
        let tx = data_tx(prev);
        prev = tx.txid();
        beef.merge_raw_tx(tx.to_binary(), None).unwrap();
    }
    beef.to_binary().unwrap()
}

/// A BEEF of `PARENTS` script-heavy parents (each proven by a BUMP of its own
/// when `proven`) and a small subject spending every one; the subject's id.
fn fan(proven: bool) -> (Vec<u8>, Txid) {
    let mut beef = Beef::new();
    let mut subject = Transaction::new();
    for i in 0..PARENTS {
        let parent = data_tx(format!("{:064x}", i + 1).parse().unwrap());
        let bump = proven
            .then(|| beef.merge_bump(MerklePath::from_coinbase_txid(parent.txid(), 800_000 + i)));
        beef.merge_raw_tx(parent.to_binary(), bump).unwrap();
        subject
            .add_input(TransactionInput::new(parent.txid(), 0))
            .unwrap();
    }
    subject
        .add_output(TransactionOutput::new(
            0,
            LockingScript::from_binary(&[0x6a]).unwrap(),
        ))
        .unwrap();
    let id = subject.txid();
    beef.merge_raw_tx(subject.to_binary(), None).unwrap();
    (beef.to_binary().unwrap(), id)
}

/// The multiple of the input bytes linking the chain may allocate in all: about
/// 6.9 times; a linker that rebuilt each stub's serialization to weigh it
/// allocated about 10.6 to 11.5 times.
const TOTAL_MULTIPLE_CEILING: f64 = 8.5;

/// Asserts the live heap `measured` leaves is below the ceiling's multiple of
/// `input` bytes, and gives what was counted.
fn holds_below<T>(
    what: &str,
    input: usize,
    mut measured: impl FnMut() -> T,
) -> heap_count::Counted {
    let _ = measured(); // warm any one-time initializer
    let (counted, _value) = heap_count::least_heap(|| (), |()| measured());
    let multiple = counted.live as f64 / input as f64;
    println!(
        "{what}: live {} bytes for {input} input bytes ({multiple:.3}x)",
        counted.live
    );
    assert!(
        multiple < LIVE_MULTIPLE_CEILING,
        "{what} left {} live bytes ({multiple:.3}x the {input} input bytes), past the \
         {LIVE_MULTIPLE_CEILING}x ceiling: a linked node keeps a rebuilt serialization",
        counted.live
    );
    counted
}

#[test]
fn linking_a_beef_keeps_no_rebuilt_serialization_1607() {
    // The unproven walk: each source's id and length read without a rebuild.
    let bytes = chain();
    let counted = holds_below("from_beef over a chain", bytes.len(), || {
        Transaction::from_beef(&bytes, None).unwrap()
    });
    let total = counted.bytes as f64 / bytes.len() as f64;
    println!(
        "from_beef over a chain: allocated {} bytes in all ({total:.3}x)",
        counted.bytes
    );
    assert!(
        total < TOTAL_MULTIPLE_CEILING,
        "linking the chain allocated {} bytes ({total:.3}x the input), past the \
         {TOTAL_MULTIPLE_CEILING}x ceiling: the linker rebuilds a serialization to weigh a stub",
        counted.bytes
    );

    // The proof-ambiguity guard over proven parents.
    let (bytes, _) = fan(true);
    holds_below("from_beef over proven parents", bytes.len(), || {
        Transaction::from_beef(&bytes, None).unwrap()
    });

    // The opt-in whole-form weight, and the signing door's clone weight, over
    // a held BEEF (what they leave cached on its entries counts).
    let (bytes, id) = fan(false);
    let beef = Beef::from_binary(&bytes).unwrap();
    let limits = BeefLinkLimits::default().with_max_linked_form_heap_bytes(Some(u64::MAX / 2));
    holds_below("a form-bounded link", bytes.len(), || {
        beef.find_atomic_transaction_limited(id, &limits)
            .unwrap()
            .unwrap()
    });
    holds_below("the signing door", bytes.len(), || {
        beef.find_transaction_for_signing(id).unwrap().unwrap()
    });
}
