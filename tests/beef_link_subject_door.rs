//! The subject door builds none of the linked form (bsv-rs #749).
//!
//! `Transaction::from_beef_subject` returns the subject with its own fields and
//! links no input ancestry, where `Transaction::from_beef` re-materialises the
//! whole linked form. The identity revocation and the contacts manager read a
//! listed output's own id and output alone, so they take the subject door and
//! never hold the ancestry they do not use.
//!
//! Both doors parse the BEEF the same way; the difference is the LINK. The
//! test calls `Transaction::from_beef_subject` itself and pins its answer (the
//! chain top, no input linked). Beside it, it measures the post-parse step of
//! each door's body on one pre-parsed BEEF (the parse excluded from the
//! profiler, as `beef_link_form_heap.rs` does): `from_beef`'s
//! `find_atomic_transaction` against the subject door's body, `find_txid` then
//! clone. That body builds none of the linked form, where `from_beef`
//! re-materialises it.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use bsv_rs::script::LockingScript;
use bsv_rs::transaction::{Beef, MerklePath, Transaction, TransactionInput, TransactionOutput};

#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

fn op_true() -> LockingScript {
    LockingScript::from_binary(&[0x51]).expect("OP_TRUE")
}

/// A BEEF of a coinbase-proven source and a chain of `n` distinct unproven
/// parents. Built by this crate's own writer; returns the bytes and chain top.
fn chain_beef(n: u32) -> (Vec<u8>, String) {
    let mut source = Transaction::new();
    source
        .add_input(TransactionInput::new("22".repeat(32).parse().unwrap(), 0))
        .unwrap();
    source
        .add_output(TransactionOutput::new(1000, op_true()))
        .unwrap();
    let src_id = source.id();
    let mut beef = Beef::new();
    let bump = beef.merge_bump(MerklePath::from_coinbase_txid(
        src_id.parse().unwrap(),
        800_000,
    ));
    beef.merge_raw_tx(source.to_binary(), Some(bump)).unwrap();
    let mut prev = src_id;
    let mut top = prev.clone();
    for _ in 0..n {
        let mut t = Transaction::new();
        t.add_input(TransactionInput::new(prev.parse().unwrap(), 0))
            .unwrap();
        t.add_output(TransactionOutput::new(1, op_true())).unwrap();
        let id = t.id();
        beef.merge_raw_tx(t.to_binary(), None).unwrap();
        prev = id.clone();
        top = id;
    }
    (beef.to_binary().unwrap(), top)
}

#[test]
fn the_subject_door_builds_none_of_the_linked_form_749() {
    let (bytes, subject) = chain_beef(5_000);

    // Warm one-time initializers before any profiler.
    drop(Transaction::from_beef(
        &bytes,
        Some(subject.parse().unwrap()),
    ));

    // Parse once, OUTSIDE the profiler, so the measured peak is the LINK's heap.
    let parsed = Beef::from_binary(&bytes).expect("parses");

    // from_beef's post-parse step: link the whole input ancestry.
    let p1 = dhat::Profiler::builder().testing().build();
    let base1 = dhat::HeapStats::get().curr_bytes as u64;
    let linked = parsed
        .find_atomic_transaction(subject.parse().unwrap())
        .expect("within the link bound")
        .expect("links");
    let linked_add = (dhat::HeapStats::get().max_bytes as u64).saturating_sub(base1);
    let linked_id = linked.id();
    drop(linked);
    drop(p1);

    // The subject door's body after its parse (`find_txid` then clone): the
    // subject alone, no ancestry. The door itself is called below.
    let p2 = dhat::Profiler::builder().testing().build();
    let base2 = dhat::HeapStats::get().curr_bytes as u64;
    let subject_tx = parsed
        .find_txid(subject.parse().unwrap())
        .and_then(|b| b.tx().cloned())
        .expect("the subject is in the BEEF");
    let subject_add = (dhat::HeapStats::get().max_bytes as u64).saturating_sub(base2);
    let subject_id = subject_tx.id();
    drop(subject_tx);
    drop(p2);
    drop(parsed);

    // The door itself: it reads the chain top and links no input ancestry.
    let door_tx = Transaction::from_beef_subject(&bytes, Some(subject.parse().unwrap()))
        .expect("the subject door reads the chain top");
    assert_eq!(door_tx.id(), subject);
    assert!(
        door_tx
            .inputs()
            .iter()
            .all(|i| i.source_transaction.is_none()),
        "the subject door links no input ancestry"
    );
    let linked_door =
        Transaction::from_beef(&bytes, Some(subject.parse().unwrap())).expect("links");
    assert!(
        linked_door
            .inputs()
            .iter()
            .all(|i| i.source_transaction.is_some()),
        "the linking door links the ancestry the subject door leaves out"
    );

    // The subject's own fields are the same answer either door gives.
    assert_eq!(linked_id, subject, "from_beef's subject is the chain top");
    assert_eq!(
        subject_id, subject,
        "the subject door's subject is the chain top"
    );

    println!("linking added: form {linked_add} bytes, subject-only {subject_add} bytes");

    // The subject door builds none of the form: its heap stays far under the
    // form the whole-ancestry link holds.
    assert!(
        subject_add.saturating_mul(20) < linked_add,
        "the subject door added {subject_add} bytes, not far under the {linked_add} the \
         whole-ancestry link holds: it is still re-materialising the ancestry"
    );
}
