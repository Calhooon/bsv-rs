//! The link bound must see the BUMP, not the transaction bytes alone
//! (bsv-rs #749 fold — the sibling of the shared-parent output amplification).
//!
//! Linking attaches a BEEF's proof (`MerklePath`) to every proven transaction
//! it links and to every stub a repeat input spends. A transaction's
//! `to_binary` serializes only its four fields, never the attached path, so the
//! #749 stub byte-meter — which charges `stub.to_binary().len()` — did not weigh
//! the BUMP at all. A BEEF of K proven parents sharing ONE K-leaf BUMP therefore
//! holds ~2K deep copies of that O(K) path (one per parent linked, one per
//! map-held stub), none of them charged: the default `from_beef` links it with
//! `Ok`, re-materializing O(K^2) heap from a small answer — the same
//! out-of-memory kill / wasm32 abort the parent bound was shipped to refuse,
//! reached through the overlay lookup resolver and every other door that parses
//! a stranger's BEEF.
//!
//! These fixtures are built by this crate's own writer and reader, so they
//! cannot drift from the wire format, and the BUMP is the exact shape a measured
//! probe reached quadratic heap on — K distinct proven parents at one BUMP's
//! level 0, a subject spending one output of each (no repeat inputs at all, so
//! the stub byte-meter charges nothing before the fix). Sized only to what each
//! test needs to cross or clear the bound, never a weaponized answer.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code: a failed expect is the test failing

use bsv_rs::script::{LockingScript, UnlockingScript};
use bsv_rs::transaction::{
    Beef, BeefLinkLimits, MerklePath, MerklePathLeaf, Transaction, TransactionInput,
    TransactionOutput,
};
use bsv_rs::Error;

const SATS: u64 = 1_000;

fn op_true() -> LockingScript {
    LockingScript::from_binary(&[0x51]).expect("OP_TRUE")
}

/// A BEEF whose `parents` distinct transactions are all proven by ONE BUMP
/// (each at its level 0), with an unproven subject spending output 0 of every
/// one of them — one input per parent, so no two inputs spend the same parent
/// and the repeat-input stub meter never fires. Returns the BEEF bytes and the
/// subject's txid. Built by this crate's own writer (`to_binary`) and parsed
/// back by `from_beef`, the BUMP assembled from the crate's own `MerklePath`.
fn shared_bump_beef(parents: usize) -> (Vec<u8>, String) {
    assert!(
        parents.is_power_of_two(),
        "the BUMP's tree height is log2(parents)"
    );
    // One tiny transaction per parent, each with a distinct txid (a distinct
    // prevout) and one spendable OP_TRUE output.
    let parents: Vec<Transaction> = (0..parents)
        .map(|i| {
            let mut p = Transaction::new();
            let mut input = TransactionInput::new(format!("{:064x}", i + 1).parse().unwrap(), 0);
            input.unlocking_script = Some(UnlockingScript::new());
            p.inputs_mut().push(input);
            p.outputs_mut()
                .push(TransactionOutput::new(SATS, op_true()));
            p
        })
        .collect();

    // ONE BUMP proving all of them: every parent's txid is a level-0 leaf, the
    // higher levels empty up to the tree height, as a probe built it.
    let leaves: Vec<MerklePathLeaf> = parents
        .iter()
        .enumerate()
        .map(|(i, p)| MerklePathLeaf::new_txid(i as u64, p.txid()))
        .collect();
    let height = parents.len().trailing_zeros() as usize;
    let mut path = vec![leaves];
    for _ in 1..height {
        path.push(Vec::new());
    }
    let bump = MerklePath::new(800_000, path).expect("one BUMP proving every parent");

    let mut beef = Beef::new();
    let bump_index = beef.merge_bump(bump);
    for p in &parents {
        beef.merge_raw_tx(p.to_binary(), Some(bump_index))
            .expect("each parent is one transaction");
    }

    // The subject spends output 0 of every parent: one input per parent, all
    // distinct, so every parent is linked exactly once (no repeat inputs).
    let mut subject = Transaction::new();
    for p in &parents {
        let mut input = TransactionInput::new(p.txid(), 0);
        input.unlocking_script = Some(UnlockingScript::new());
        subject.inputs_mut().push(input);
    }
    subject
        .outputs_mut()
        .push(TransactionOutput::new(SATS, op_true()));
    let subject_txid = subject.id();
    beef.merge_raw_tx(subject.to_binary(), None)
        .expect("the subject is one transaction");

    (
        beef.to_binary().expect("the BEEF is writable"),
        subject_txid,
    )
}

#[test]
fn a_shared_bump_cloned_per_proven_parent_is_refused_by_the_byte_bound_749b() {
    // 64 proven parents sharing one 64-leaf BUMP. The fix charges the BUMP's
    // HEAP at each clone (the leaf structs, ~64*64 of them, far past this
    // explicit 128 KiB HEAP budget; until #843 each leaf's hash text too).
    // The shared proof is a HEAP
    // amplification (one copy in the wire, K copies in memory), so the #749
    // fold-c charges it to `max_link_heap_bytes`, not the wire `max_link_bytes`;
    // the wire bound stays at its default here. BEFORE the fix the stub meter
    // weighs only the four transaction fields, never the attached path, and
    // these inputs never repeat a parent, so NOTHING is charged and the BEEF
    // links with `Ok`.
    let budget = BeefLinkLimits::default().with_max_link_heap_bytes(Some(128 * 1024));
    let (bytes, subject) = shared_bump_beef(64);

    let err = Transaction::from_beef_with_limits(&bytes, Some(subject.parse().unwrap()), &budget)
        .expect_err("the BUMP cloned once per proven parent re-materializes past the byte budget");
    assert!(
        matches!(err, Error::BeefResourceLimit(_)),
        "the refusal is a resource limit of its own class, not {err:?}"
    );

    // Told apart from an absent txid (`Ok(None)`) and an invalid BEEF on the
    // Beef door too.
    let beef = Beef::from_binary(&bytes).expect("the BEEF parses");
    let trip = beef
        .find_atomic_transaction_limited(subject.parse().unwrap(), &budget)
        .expect_err("the Beef door refuses the same amplified BUMP");
    assert!(
        matches!(trip, Error::BeefResourceLimit(_)),
        "named resource class, not {trip:?}"
    );
    assert!(
        beef.find_atomic_transaction_limited("ab".repeat(32).parse().unwrap(), &budget)
            .expect("an absent txid is Ok(None), not the resource error")
            .is_none(),
        "an absent txid stays a told-apart Ok(None)"
    );
}

#[test]
fn the_refused_shared_bump_links_when_the_bound_is_lifted_749b() {
    // The same answer links in full for a caller that trusts its source and
    // opts out: the bound is a default, not a wall. (Every parent linked;
    // the subject's inputs each carry their source.)
    let (bytes, subject) = shared_bump_beef(64);
    let tx = Transaction::from_beef_with_limits(
        &bytes,
        Some(subject.parse().unwrap()),
        &BeefLinkLimits::unbounded(),
    )
    .expect("an unbounded link accepts the shared BUMP");
    assert_eq!(tx.id(), subject);
    assert_eq!(
        tx.inputs()
            .iter()
            .filter(|i| i.source_transaction.is_some())
            .count(),
        64,
        "every proven parent linked to the subject"
    );
}

#[test]
fn an_honest_single_proven_parent_links_under_the_default_bound_749b() {
    // The ordinary SPV shape — one proven ancestor under a small BUMP — carries
    // a few dozen proof bytes, far under the default 16 MiB, so charging the
    // BUMP refuses none of it. One parent, one two-leaf-shaped BUMP, the subject
    // spends its single output.
    let mut parent = Transaction::new();
    let mut pin = TransactionInput::new("11".repeat(32).parse().unwrap(), 0);
    pin.unlocking_script = Some(UnlockingScript::new());
    parent.inputs_mut().push(pin);
    parent
        .outputs_mut()
        .push(TransactionOutput::new(SATS, op_true()));
    let parent_txid = parent.id();

    let mut beef = Beef::new();
    let bump_index = beef.merge_bump(MerklePath::from_coinbase_txid(
        parent_txid.parse().unwrap(),
        800_000,
    ));
    beef.merge_raw_tx(parent.to_binary(), Some(bump_index))
        .expect("the parent is one transaction");

    let mut subject = Transaction::new();
    let mut sin = TransactionInput::new(parent_txid.parse().unwrap(), 0);
    sin.unlocking_script = Some(UnlockingScript::new());
    subject.inputs_mut().push(sin);
    subject
        .outputs_mut()
        .push(TransactionOutput::new(SATS, op_true()));
    let subject_txid = subject.id();
    beef.merge_raw_tx(subject.to_binary(), None)
        .expect("the subject is one transaction");
    let bytes = beef.to_binary().expect("the BEEF is writable");

    let tx = Transaction::from_beef(&bytes, Some(subject_txid.parse().unwrap()))
        .expect("an honest single-proof BEEF links under the default bound");
    assert_eq!(tx.id(), subject_txid);
}

/// One parent with `outputs` outputs, proven by its own BUMP when `proven`,
/// and an unproven subject spending every one of them (the parent, one empty
/// input and `outputs` one-byte-locked outputs, is never of the length
/// `is_ambiguous_merkle_leaf` sets aside, so its proof is always attached):
/// the parent is linked in full once and handed to each later input as a stub.
/// Returns the BEEF's bytes and the subject's txid.
fn repeat_parent_beef(outputs: u32, proven: bool) -> (Vec<u8>, String) {
    let mut parent = Transaction::new();
    let mut pin = TransactionInput::new("22".repeat(32).parse().unwrap(), 0);
    pin.unlocking_script = Some(UnlockingScript::new());
    parent.inputs_mut().push(pin);
    for _ in 0..outputs {
        parent
            .outputs_mut()
            .push(TransactionOutput::new(SATS, op_true()));
    }
    let mut beef = Beef::new();
    let bump_index =
        proven.then(|| beef.merge_bump(MerklePath::from_coinbase_txid(parent.txid(), 800_000)));
    beef.merge_raw_tx(parent.to_binary(), bump_index)
        .expect("the parent is one transaction");
    let mut subject = Transaction::new();
    for vout in 0..outputs {
        let mut input = TransactionInput::new(parent.txid(), vout);
        input.unlocking_script = Some(UnlockingScript::new());
        subject.inputs_mut().push(input);
    }
    subject
        .outputs_mut()
        .push(TransactionOutput::new(SATS, op_true()));
    let subject_txid = subject.id();
    beef.merge_raw_tx(subject.to_binary(), None)
        .expect("the subject is one transaction");
    (
        beef.to_binary().expect("the BEEF is writable"),
        subject_txid,
    )
}

/// The least heap budget under which the BEEF links: the heap its link charges.
fn heap_charged(bytes: &[u8], subject: &str) -> u64 {
    let links = |budget: u64| {
        let limits = BeefLinkLimits::unbounded().with_max_link_heap_bytes(Some(budget));
        Transaction::from_beef_with_limits(bytes, Some(subject.parse().unwrap()), &limits).is_ok()
    };
    let (mut refused, mut linked) = (0u64, 1u64 << 24);
    assert!(links(linked), "the fixture links under 16 MiB of heap");
    if links(refused) {
        return 0;
    }
    while linked - refused > 1 {
        let middle = refused + (linked - refused) / 2;
        if links(middle) {
            linked = middle;
        } else {
            refused = middle;
        }
    }
    linked
}

#[test]
fn a_stub_is_charged_the_proof_it_carries_at_the_map_and_at_every_repeat_1321() {
    // A proven parent spent once holds its proof twice (the parent linked in
    // full and the stub kept for later inputs), so that link charges two
    // proofs. Spent three times, it holds it four times: the two repeat inputs
    // each clone the stub with its proof. The same three inputs over an
    // unproven parent charge the two repeat stubs alone. So the proofs in the
    // three-input link are its charge less the unproven one's, and they are
    // twice the one-input link's: a stub charged without its proof gives one
    // proof there, the equal of the one-input link's.
    let (once, once_subject) = repeat_parent_beef(1, true);
    let (thrice, thrice_subject) = repeat_parent_beef(3, true);
    let (bare, bare_subject) = repeat_parent_beef(3, false);
    let two_proofs = heap_charged(&once, &once_subject);
    let four_proofs_and_stubs = heap_charged(&thrice, &thrice_subject);
    let stubs = heap_charged(&bare, &bare_subject);
    assert!(two_proofs > 0, "a proven parent's proof is charged");
    assert!(stubs > 0, "a repeat input's stub is charged");
    assert_eq!(
        four_proofs_and_stubs - stubs,
        2 * two_proofs,
        "each repeat stub and the kept stub are charged the proof they carry"
    );
}
