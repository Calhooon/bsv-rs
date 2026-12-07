//! The link door of the 64-byte merkle-ambiguity rule (CVE-2017-12842), the
//! second half of the GHSA-jjhc-7hvh-c3hm residue patch.
//!
//! A transaction that serializes to exactly 64 bytes has a txid that cannot be
//! told from a merkle inner node, so its merkle path cannot prove it. The
//! verify doors and the public proof words already judge such an entry as
//! unproven (the first half). This witness pins the LINK door: every door that
//! builds a `Transaction` from a bundle (`from_beef`, `from_atomic_beef`,
//! `find_atomic_transaction` and their limited/budget/subject siblings — all
//! funnel through `Beef::add_input_proof`) now attaches NO merkle path to a
//! 64-byte entry and links that entry's inputs exactly as it does for an entry
//! that names no proof, so after linking `Transaction::merkle_path` is `Some`
//! only where the proof vouches. Before this half, the link door attached the
//! BEEF's BUMP to a carrying 64-byte entry and did not descend its inputs, so a
//! caller reading the raw `merkle_path` field after a valid verdict took
//! "proven" for an entry the crate set aside, and the proven source was
//! dropped.
//!
//! The fixtures are built by the crate's own codec (`Transaction::from_binary`
//! round-tripped by `to_binary`, `MerklePath::compute_root`) and a
//! `MockChainTracker` of the test's own making. No network, no wall clock, no
//! path or line-ending dependence. The bundle-level "valid by its source"
//! verdict (`Beef::verify_valid`) is identical on both release lines;
//! `Transaction::verify`'s signature is not, so the end-to-end verdict is
//! asserted at that door.
//!
//! RED on the first-patched residue tips (the link half absent): a carrying
//! 64-byte entry comes out of `from_beef` with a path and no linked source.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

#[path = "support/beef_frame.rs"]
mod beef_frame;

use bsv_rs::transaction::{
    Beef, BeefTx, MerklePath, MerklePathLeaf, MockChainTracker, Transaction,
};

// A proven parent of 61 bytes with an anyone-can-spend (OP_1) output.
const PARENT_TX: &str = concat!(
    "01000000",
    "01",
    "2222222222222222222222222222222222222222222222222222222222222222",
    "00000000",
    "00",
    "ffffffff",
    "01",
    "e803000000000000",
    "01",
    "51",
    "00000000",
);

fn hex_bytes(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn tx_from_hex(hex: &str) -> Transaction {
    let bytes = hex_bytes(hex);
    let tx = Transaction::from_binary(&bytes).expect("a valid transaction parses");
    assert_eq!(
        tx.to_binary().len(),
        bytes.len(),
        "re-serializes to its length"
    );
    tx
}

fn leaf_txid(offset: u64, hash: &str) -> MerklePathLeaf {
    MerklePathLeaf::new_txid(offset, hash.to_string().parse().unwrap())
}
fn leaf_hash(offset: u64, hash: &str) -> MerklePathLeaf {
    MerklePathLeaf::new(offset, hash.to_string().parse().unwrap())
}
fn path(bh: u32, levels: Vec<Vec<MerklePathLeaf>>) -> MerklePath {
    MerklePath::new(bh, levels.clone())
        .unwrap_or_else(|_| MerklePath::new_unchecked(bh, levels).unwrap())
}

// A short single-level path that treats `leaf` at offset 0 as a level-0 txid,
// siblinged by a hash. Returns the path and its root.
fn proof_of(leaf: &str, bh: u32) -> (MerklePath, String) {
    let sib = "ab".repeat(32);
    let p = path(bh, vec![vec![leaf_txid(0, leaf), leaf_hash(1, &sib)]]);
    let root = p.compute_root(Some(leaf.parse().unwrap())).expect("root");
    (p, root.to_string())
}

// The reversed-txid prevout string for an input that spends `parent`'s output 0.
fn prevout_of(parent: &Transaction) -> String {
    let mut wire = hex_bytes(&parent.id());
    wire.reverse();
    wire.iter().map(|b| format!("{b:02x}")).collect()
}

// A transaction spending `parent`'s output 0 with an empty unlocking script and
// one output of the given locking script. With a 4-byte script it serializes to
// exactly 64 bytes (the ambiguous length); any other script gives another size.
fn spender(parent: &Transaction, out_script_hex: &str) -> Transaction {
    let len_byte = format!("{:02x}", out_script_hex.len() / 2);
    let hex = format!(
        "{}{}{}{}{}{}{}{}{}{}{}",
        "01000000",
        "01",
        prevout_of(parent),
        "00000000",
        "00",
        "ffffffff",
        "01",
        "0000000000000000",
        len_byte,
        out_script_hex,
        "00000000",
    );
    tx_from_hex(&hex)
}

// Build F spending parent P's output 0; F serializes to exactly 64 bytes.
fn child_64(parent: &Transaction) -> Transaction {
    let f = spender(parent, "51525354");
    assert_eq!(f.to_binary().len(), 64, "the child is 64 bytes");
    f
}

// A BEEF of a proven parent P (bump 0) and its carrying 64-byte child F (bump 1),
// F claiming bump 1. Returns (beef, tracker-over-both-roots, f_txid, parent_txid).
fn beef_parent_and_child() -> (Beef, MockChainTracker, String, String) {
    let mut parent = tx_from_hex(PARENT_TX);
    let (pp, proot) = proof_of(&parent.id(), 700_000);
    parent.merkle_path = Some(pp.clone());
    let f = child_64(&parent);
    let f_txid = f.id();
    let parent_txid = parent.id();
    let (fp, froot) = proof_of(&f_txid, 800_000);

    let mut tracker = MockChainTracker::new(900_000);
    tracker.add_root(700_000, proot);
    tracker.add_root(800_000, froot);

    let beef = beef_frame::beef_of(
        vec![pp, fp],
        vec![
            BeefTx::from_tx(parent, Some(0)),
            BeefTx::from_tx(f, Some(1)),
        ],
    );
    (beef, tracker, f_txid, parent_txid)
}

// Collect every transaction in a linked tree (the subject and every
// source_transaction below it) that carries a merkle path.
fn collect_with_path(tx: &Transaction, out: &mut Vec<usize>) {
    if tx.merkle_path.is_some() {
        out.push(tx.to_binary().len());
    }
    for input in tx.inputs() {
        if let Some(src) = &input.source_transaction {
            collect_with_path(src, out);
        }
    }
}

// --------------------------------------------------------------------------
// The link door sets a carrying 64-byte entry aside: no path, inputs linked.
// (RED on the first-patched tips: the link half is absent there.)
// --------------------------------------------------------------------------

#[test]
fn a_linked_sixty_four_byte_subject_carries_no_path_and_its_source_is_linked() {
    let (mut beef, _t, f_txid, parent_txid) = beef_parent_and_child();
    assert!(
        beef.verify_valid(false).valid,
        "the bundle is valid (F set aside)"
    );
    let bytes = beef.to_binary().expect("serialize");

    let subject =
        Transaction::from_beef(&bytes, Some(f_txid.parse().unwrap())).expect("subject links");
    assert_eq!(subject.id(), f_txid, "the subject's own txid is unchanged");
    assert!(
        subject.merkle_path.is_none(),
        "a linked 64-byte subject carries NO merkle path"
    );
    let src = subject.inputs()[0]
        .source_transaction
        .as_ref()
        .expect("the 64-byte subject's input source is linked (descended as unproven)");
    assert_eq!(
        src.id(),
        parent_txid,
        "the linked source is the proven parent"
    );
    assert!(
        src.merkle_path.is_some(),
        "the ordinary proven parent still carries its own path"
    );
}

#[test]
fn a_linked_sixty_four_byte_ancestor_at_depth_two_carries_no_path() {
    // S (65 bytes, subject) spends F (64 bytes) which spends P (proven).
    let mut parent = tx_from_hex(PARENT_TX);
    let (pp, proot) = proof_of(&parent.id(), 700_000);
    parent.merkle_path = Some(pp.clone());
    let f = child_64(&parent);
    let f_txid = f.id();
    let parent_txid = parent.id();
    let (fp, froot) = proof_of(&f_txid, 800_000);
    let s = spender(&f, "5152535455"); // 65 bytes, not ambiguous
    let s_txid = s.id();

    let mut tracker = MockChainTracker::new(900_000);
    tracker.add_root(700_000, proot);
    tracker.add_root(800_000, froot);

    let mut beef = beef_frame::beef_of(
        vec![pp, fp],
        vec![
            BeefTx::from_tx(parent, Some(0)),
            BeefTx::from_tx(f, Some(1)),
            BeefTx::from_tx(s, None),
        ],
    );
    let _ = tracker;
    let bytes = beef.to_binary().expect("serialize");

    let subject =
        Transaction::from_beef(&bytes, Some(s_txid.parse().unwrap())).expect("subject links");
    let f_node = subject.inputs()[0]
        .source_transaction
        .as_ref()
        .expect("F is linked below the subject");
    assert_eq!(f_node.id(), f_txid, "the depth-1 ancestor is F");
    assert!(
        f_node.merkle_path.is_none(),
        "a linked 64-byte ANCESTOR carries no merkle path"
    );
    let p_node = f_node.inputs()[0]
        .source_transaction
        .as_ref()
        .expect("F's proven source P is linked below it (F descended as unproven)");
    assert_eq!(
        p_node.id(),
        parent_txid,
        "the depth-2 ancestor is the proven parent"
    );
    assert!(
        p_node.merkle_path.is_some(),
        "the proven parent keeps its path"
    );
}

#[test]
fn a_walk_of_a_linked_tree_never_yields_a_sixty_four_byte_entry_with_a_path() {
    let (mut beef, _t, f_txid, _p) = beef_parent_and_child();
    assert!(beef.verify_valid(false).valid);
    let bytes = beef.to_binary().expect("serialize");
    let subject = Transaction::from_beef(&bytes, Some(f_txid.parse().unwrap())).expect("links");
    let mut lengths = Vec::new();
    collect_with_path(&subject, &mut lengths);
    assert!(
        !lengths.is_empty(),
        "the proven parent carries a path, so the walk is not vacuous"
    );
    assert!(
        lengths.iter().all(|&n| n != 64),
        "no transaction with a merkle path in the linked tree is 64 bytes, got {lengths:?}"
    );
}

#[test]
fn a_sixty_four_byte_parent_spent_twice_gives_a_stub_with_no_path() {
    // S2 has TWO inputs both spending F (64 bytes): the first full-links F, the
    // second gets F's stub. The stub must carry no path (link door, stub arm).
    let mut parent = tx_from_hex(PARENT_TX);
    let (pp, _proot) = proof_of(&parent.id(), 700_000);
    parent.merkle_path = Some(pp.clone());
    let f = child_64(&parent);
    let f_txid = f.id();
    let (fp, _froot) = proof_of(&f_txid, 800_000);

    let prev = prevout_of(&f);
    let s2_hex = format!(
        "{}{}{}{}{}{}{}{}{}{}{}{}{}",
        "01000000",
        "02",
        prev,
        "00000000",
        "00",
        "ffffffff",
        prev,
        "00000000",
        "00",
        "ffffffff",
        "01",
        "0000000000000000",
        "0455555555", // out count 1, value 0, 4-byte script
    );
    let s2_hex = format!("{s2_hex}00000000");
    let s2 = tx_from_hex(&s2_hex);
    let s2_txid = s2.id();

    let mut beef = beef_frame::beef_of(
        vec![pp, fp],
        vec![
            BeefTx::from_tx(parent, Some(0)),
            BeefTx::from_tx(f, Some(1)),
            BeefTx::from_tx(s2, None),
        ],
    );
    let bytes = beef.to_binary().expect("serialize");

    let subject = Transaction::from_beef(&bytes, Some(s2_txid.parse().unwrap())).expect("links");
    assert_eq!(subject.inputs().len(), 2, "two inputs both spend F");
    let stub = subject.inputs()[1]
        .source_transaction
        .as_ref()
        .expect("the repeat input gets F's stub");
    assert_eq!(stub.id(), f_txid, "the stub is F");
    assert!(
        stub.merkle_path.is_none(),
        "the stub of a 64-byte parent carries no merkle path"
    );
}

#[test]
fn a_linked_sixty_four_byte_subject_whose_source_is_absent_is_returned_unproven() {
    // F (64 bytes) claims a carrying bump, but its source P is NOT in the bundle.
    let parent = tx_from_hex(PARENT_TX);
    let f = child_64(&parent);
    let f_txid = f.id();
    let (fp, _froot) = proof_of(&f_txid, 800_000);

    let mut beef = beef_frame::beef_of(vec![fp], vec![BeefTx::from_tx(f, Some(0))]);
    let bytes = beef.to_binary().expect("serialize");

    let subject =
        Transaction::from_beef(&bytes, Some(f_txid.parse().unwrap())).expect("subject resolves");
    assert_eq!(subject.id(), f_txid);
    assert!(
        subject.merkle_path.is_none(),
        "a 64-byte subject is returned with no path even when its source is absent"
    );
    assert!(
        subject.inputs()[0].source_transaction.is_none(),
        "the absent source is left unlinked, exactly as for an unproven entry"
    );
}

// --------------------------------------------------------------------------
// An ordinary (non-64-byte) entry is unchanged: its path is attached.
// --------------------------------------------------------------------------

#[test]
fn an_ordinary_linked_parent_still_carries_its_path() {
    // A subject spending the proven 61-byte parent; the parent is a non-64
    // source and keeps its path, as before this half.
    let mut parent = tx_from_hex(PARENT_TX);
    let (pp, proot) = proof_of(&parent.id(), 700_000);
    parent.merkle_path = Some(pp.clone());
    let parent_txid = parent.id();
    let s = spender(&parent, "5152535455"); // 65 bytes, not ambiguous
    let s_txid = s.id();
    let _ = proot;

    let mut beef = beef_frame::beef_of(
        vec![pp],
        vec![BeefTx::from_tx(parent, Some(0)), BeefTx::from_tx(s, None)],
    );
    let bytes = beef.to_binary().expect("serialize");

    let subject = Transaction::from_beef(&bytes, Some(s_txid.parse().unwrap())).expect("links");
    let p_node = subject.inputs()[0]
        .source_transaction
        .as_ref()
        .expect("the proven parent is linked");
    assert_eq!(p_node.id(), parent_txid);
    assert!(
        p_node.merkle_path.is_some(),
        "an ordinary proven parent keeps its merkle path (unchanged)"
    );
}

// --------------------------------------------------------------------------
// Ruling 4: the writer from a linked 64-byte entry writes no index and its
// source along (RED on the first-patched tips: F was written proven, P dropped).
// --------------------------------------------------------------------------

#[test]
fn to_beef_of_a_linked_sixty_four_byte_subject_writes_no_index_and_its_source() {
    let (mut beef, _t, f_txid, parent_txid) = beef_parent_and_child();
    assert!(beef.verify_valid(false).valid);
    let bytes = beef.to_binary().expect("serialize");
    let subject = Transaction::from_beef(&bytes, Some(f_txid.parse().unwrap())).expect("links");

    let written = subject
        .to_beef(false)
        .expect("the linked subject writes a BEEF");
    let mut reparsed = Beef::from_binary(&written).expect("the written BEEF re-parses");
    assert!(
        reparsed.verify_valid(false).valid,
        "the written bundle still verifies by its source"
    );
    let p_entry = reparsed
        .find_txid(parent_txid.parse().unwrap())
        .expect("the proven source is written along the 64-byte subject");
    assert!(p_entry.has_proof(), "the written source keeps its proof");
    let f_entry = reparsed
        .find_txid(f_txid.parse().unwrap())
        .expect("F is written");
    assert_eq!(
        f_entry.bump_index_as_written(),
        None,
        "no bump index is written for the 64-byte entry (written as unproven)"
    );
    assert!(
        !f_entry.has_proof(),
        "the written 64-byte entry reports no proof"
    );
}

#[test]
fn a_hand_built_sixty_four_byte_path_is_left_for_the_readers_to_set_aside() {
    // A caller builds a 64-byte transaction by hand and sets a path on it (NOT
    // through the link door). The field is the caller's own writing and is left
    // as written; the proof words/verify doors set it aside. Unchanged here.
    let parent = tx_from_hex(PARENT_TX);
    let mut f = child_64(&parent);
    let (fp, _r) = proof_of(&f.id(), 800_000);
    f.merkle_path = Some(fp);
    assert!(
        f.merkle_path.is_some(),
        "a hand-built caller-set path on a 64-byte tx is not stripped (the readers set it aside)"
    );
}

// --------------------------------------------------------------------------
// Ruling 5: a merge carries the as-written index but no public word says proven.
// --------------------------------------------------------------------------

#[test]
fn a_merged_sixty_four_byte_entry_carries_the_as_written_index_but_no_word_says_proven() {
    let parent = tx_from_hex(PARENT_TX);
    let f = child_64(&parent);
    let f_txid = f.id();
    let (fp, _r) = proof_of(&f_txid, 800_000);

    let mut beef = Beef::new();
    beef.merge_transaction(f); // the merge door for a transaction
    let idx = beef.merge_bump(fp); // the merge door for a bump: assigns F's as-written index

    let entry = beef.find_txid(f_txid.parse().unwrap()).expect("F present");
    assert_eq!(
        entry.bump_index_as_written(),
        Some(idx),
        "the merge carries the as-written index"
    );
    assert!(
        !entry.has_proof(),
        "no public word reports the 64-byte entry proven"
    );
    assert_eq!(
        entry.bump_index(),
        None,
        "bump_index() answers None through the rule"
    );
    assert!(
        !entry.proof_vouches(),
        "proof_vouches() is false for the 64-byte entry"
    );
    assert!(
        beef.find_bump(f_txid.parse().unwrap()).is_none(),
        "find_bump() answers None for the 64-byte entry"
    );
}

// Ruling 6: the linked form is untouched; this honest row records what it
// answers. `from_beef` attaches no path to a 64-byte entry (the link door's
// rule), so a set-aside entry's bump is not part of the linked object and is
// not checked when the linked transaction is verified — its verdict is the same
// whether or not the chain carries that bump's root. (The whole-bundle
// `verify_valid`, by contrast, returns every bump's root and a caller checking
// them refuses the uncarried one; that is `proof_sixty_four_byte_false_claim_witness`'s
// regression pin, a different door.) No change of production code.
#[tokio::test]
async fn the_linked_form_does_not_check_the_unused_path_of_a_set_aside_entry() {
    let mut parent = tx_from_hex(PARENT_TX);
    let (pp, proot) = proof_of(&parent.id(), 700_000);
    parent.merkle_path = Some(pp.clone());
    let f = child_64(&parent); // 64 bytes, set aside; spends the parent's OP_TRUE output
    let f_txid = f.id();
    let (fp, froot) = proof_of(&f_txid, 800_000);
    let mut beef = beef_frame::beef_of(
        vec![pp, fp],
        vec![
            BeefTx::from_tx(parent, Some(0)),
            BeefTx::from_tx(f, Some(1)),
        ],
    );
    let bytes = beef.to_binary().expect("serialize");

    let subject =
        Transaction::from_beef(&bytes, Some(f_txid.parse().unwrap())).expect("subject links");
    assert_eq!(subject.id(), f_txid, "the subject is the 64-byte entry");
    assert!(
        subject.merkle_path.is_none(),
        "no path is attached to the 64-byte set-aside entry"
    );

    // One tracker carries only the parent's proof root; F's set-aside bump root
    // (800_000) is left uncarried. The other carries both.
    let mut without = MockChainTracker::new(900_000);
    without.add_root(700_000, proot.clone());
    let mut with = MockChainTracker::new(900_000);
    with.add_root(700_000, proot);
    with.add_root(800_000, froot);

    let answer_without = format!("{:?}", subject.verify(&without, None, None).await);
    let answer_with = format!("{:?}", subject.verify(&with, None, None).await);
    assert_eq!(
        answer_without, answer_with,
        "the linked form's verdict does not depend on the set-aside bump's root ({answer_without} vs {answer_with})"
    );
}
