//! `Beef::find_transaction_for_signing` hands every input that names a held
//! parent a FULL clone of that parent, unmetered until #749 bounded it: a
//! parent of many outputs named by many inputs is cloned once per input, the
//! same shared-parent re-materialization `add_input_proof` bounds, reached
//! through the signing door too (a caller signing against an untrusted BEEF).
//! The door meters the wire and heap each clone holds under the default link
//! bounds, every clone charged (the one for the first input naming a parent
//! included); since #101 a trip answers `Err(BeefResourceLimit)`, as
//! `find_atomic_transaction` answers an overrun of its own meter, which
//! charges the repeats alone, never `Ok(None)`, which means the BEEF holds no
//! such transaction. Built by this crate's own writer; hermetic.

use bsv_rs::script::LockingScript;
use bsv_rs::transaction::{Beef, BeefLinkLimits, Transaction, TransactionInput, TransactionOutput};
use bsv_rs::Error;

fn op_true() -> LockingScript {
    LockingScript::from_binary(&[0x51]).unwrap()
}

/// A parent of `outs` outputs, and a child whose `ins` inputs each NAME that
/// parent (by txid, with no source transaction) so the signing door links them.
/// The BEEF holds both.
fn signing_beef(outs: u32, ins: u32) -> (Vec<u8>, String) {
    let parent = signing_parent(outs);
    let pid = parent.id();

    let mut child = Transaction::new();
    for k in 0..ins {
        child
            .add_input(TransactionInput::new(pid.parse().unwrap(), k))
            .unwrap();
    }
    child
        .add_output(TransactionOutput::new(1, op_true()))
        .unwrap();
    let cid = child.id();

    let mut beef = Beef::new();
    beef.merge_raw_tx(parent.to_binary(), None)
        .expect("the parent is one transaction");
    beef.merge_raw_tx(child.to_binary(), None)
        .expect("the child is one transaction");
    (beef.to_binary().expect("the BEEF is writable"), cid)
}

/// The parent of [`signing_beef`]: one input, `outs` one-byte outputs.
fn signing_parent(outs: u32) -> Transaction {
    let mut parent = Transaction::new();
    parent
        .add_input(TransactionInput::new(
            format!("{:064x}", 7u64).parse().unwrap(),
            0,
        ))
        .unwrap();
    for _ in 0..outs {
        parent
            .add_output(TransactionOutput::new(1, op_true()))
            .unwrap();
    }
    parent
}

/// What the signing door charges for `n` inputs naming an `n`-output parent, by its
/// arithmetic over this target's struct sizes: (wire, heap). Each input's full clone
/// costs the parent's wire bytes to the wire bound, and those bytes and the clone's
/// struct backings (one `Transaction`, its input and its `n` outputs, each at its
/// `size_of`) to the heap bound.
fn clone_charges(n: u32) -> (u64, u64) {
    use core::mem::size_of;
    let wire = signing_parent(n).to_binary().len() as u64;
    let structs = size_of::<Transaction>()
        // An input is charged less its held `source_output` (#1180), as the meter charges it.
        + size_of::<TransactionInput>()
        - size_of::<Option<TransactionOutput>>()
        + n as usize * size_of::<TransactionOutput>();
    let clones = u64::from(n);
    (clones * wire, clones * (wire + structs as u64))
}

#[test]
fn find_transaction_for_signing_refuses_a_shared_parent_re_materialization_749c() {
    // A wide parent named by as many inputs: one full clone of all its outputs per
    // input, past the 56 MiB default heap bound. BEFORE the fold-c the signing door
    // cloned each unmetered and answered `Some`. The fold meters the clones and
    // refuses, as linking a BEEF that would overrun the default does:
    // `Err(BeefResourceLimit)` since #101, apart from absence. The width is a tenth
    // past the narrowest the heap bound refuses on this target, by its struct sizes:
    // 738 where pointers are 64 bits wide, 977 where they are 32.
    let mut n = 1;
    while clone_charges(n).1 <= BeefLinkLimits::DEFAULT_MAX_LINK_HEAP_BYTES {
        n += 1;
    }
    let n = n + n / 10;
    let (wire, heap) = clone_charges(n);
    assert!(
        wire <= BeefLinkLimits::DEFAULT_MAX_LINK_BYTES
            && heap > BeefLinkLimits::DEFAULT_MAX_LINK_HEAP_BYTES,
        "{n} inputs: the heap bound, not the wire bound, is the one crossed ({wire}, {heap})"
    );
    let (bytes, child) = signing_beef(n, n);
    let beef = Beef::from_binary(&bytes).expect("the BEEF parses");
    let answer = beef.find_transaction_for_signing(child.parse().unwrap());
    assert!(
        matches!(&answer, Err(Error::BeefResourceLimit(text)) if text.contains(" heap bytes ")),
        "the signing door refuses the shared-parent re-materialization by its heap bound: {:?}",
        answer.map(|tx| tx.map(|t| t.id()))
    );
}

#[test]
fn find_transaction_for_signing_still_links_an_honest_small_signing_beef_749c() {
    // The honest case the door exists for: a child with a few inputs naming a
    // small parent links every source and answers `Ok(Some)`, unchanged.
    let (bytes, child) = signing_beef(2, 2);
    let beef = Beef::from_binary(&bytes).expect("the BEEF parses");
    let linked = beef
        .find_transaction_for_signing(child.parse().unwrap())
        .expect("an honest small signing BEEF is within the bounds")
        .expect("an honest small signing BEEF still links its sources");
    assert_eq!(linked.id(), child);
    assert!(
        linked
            .inputs()
            .iter()
            .all(|i| i.source_transaction.is_some()),
        "every named source was linked"
    );
}

#[test]
fn find_transaction_for_signing_refuses_by_the_wire_bound_too_749c() {
    // One input naming a parent of 17 outputs of 1 MiB: one clone past the
    // 16 MiB wire bound, under the 56 MiB heap bound. The first clone is
    // charged here, so the wire bound alone refuses it.
    let filler = LockingScript::from_binary(&vec![0u8; 1 << 20]).unwrap();
    let mut parent = Transaction::new();
    parent
        .add_input(TransactionInput::new(
            format!("{:064x}", 7u64).parse().unwrap(),
            0,
        ))
        .unwrap();
    for _ in 0..17 {
        parent
            .add_output(TransactionOutput::new(1, filler.clone()))
            .unwrap();
    }
    let mut child = Transaction::new();
    child
        .add_input(TransactionInput::new(parent.id().parse().unwrap(), 0))
        .unwrap();
    child
        .add_output(TransactionOutput::new(1, op_true()))
        .unwrap();
    let mut beef = Beef::new();
    beef.merge_raw_tx(parent.to_binary(), None)
        .expect("the parent is one transaction");
    beef.merge_raw_tx(child.to_binary(), None)
        .expect("the child is one transaction");
    let beef = Beef::from_binary(&beef.to_binary().expect("the BEEF is writable"))
        .expect("the BEEF parses");
    let answer = beef.find_transaction_for_signing(child.txid());
    assert!(
        matches!(&answer, Err(Error::BeefResourceLimit(m)) if m.contains("wire bytes")),
        "the signing door refuses one clone past the wire bound: {:?}",
        answer.map(|tx| tx.map(|t| t.id()))
    );
}
