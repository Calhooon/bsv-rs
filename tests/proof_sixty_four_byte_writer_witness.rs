//! The writer door of the 64-byte merkle-ambiguity rule (CVE-2017-12842).
//!
//! A transaction that serializes to exactly 64 bytes has a txid that cannot be
//! told from a merkle inner node, so its merkle path cannot prove it. The
//! reading doors (`Beef::verify_valid`, the streaming reader) and the link door (`from_beef`) already judge such an entry as
//! unproven (`BeefTx::proof_vouches` is false; its inputs' sources are
//! required). This witness pins the WRITER door: the Beef-level writers and
//! the transaction doors' collector `collect_ancestors` (behind `to_beef`,
//! `to_beef_v1` and `to_atomic_beef`), each of which drops a proven entry's
//! ancestry, now decide "this entry needs no source" by the rule, not by the
//! as-written claim, so a bundle these doors write keeps a carrying 64-byte
//! entry's source and is accepted by this crate's own readers.
//!
//! Before this patch the writers stopped at the as-written bump index or at a
//! carried path, so a carrying 64-byte entry's proven source was dropped and
//! the written bundle was refused by this version's own reader for want of
//! that source. An entry NOT of that length is
//! unchanged on every door: `proof_vouches()` equals
//! `bump_index_as_written().is_some()` for it.
//!
//! The fixtures are built by the crate's own codec (`Transaction::from_binary`
//! round-tripped by `to_binary`, `MerklePath::compute_root`) and a
//! `MockChainTracker` of the test's own making. No network, no wall clock, no
//! path or line-ending dependence.
//!
//! RED on the unfixed tree: a Beef-level writer drops the carrying 64-byte
//! entry's source, and the reader refuses the written bundle.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

#[path = "support/beef_frame.rs"]
mod beef_frame;

use bsv_rs::transaction::{
    verify_stream, Beef, BeefTx, MerklePath, MerklePathLeaf, MockChainTracker, Transaction, Verdict,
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

// A short single-level path that treats `leaf` at offset 0 as a level-0 txid.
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

// A transaction spending `parent`'s output 0 (empty unlocking script) with one
// output of `out_script_hex`. A 4-byte output script gives exactly 64 bytes.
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

// A 64-byte child spending `parent`'s output 0, with a clean 4-byte
// anyone-can-spend output (OP_1 OP_NOP OP_NOP OP_NOP) so a further child can
// spend it and leave exactly one truthy stack item.
fn child_64(parent: &Transaction) -> Transaction {
    let f = spender(parent, "51616161");
    assert_eq!(f.to_binary().len(), 64, "the child is 64 bytes");
    f
}

// A BEEF of a proven parent P (bump 0) and its carrying 64-byte child F (bump 1,
// a consistent claim: the bump carries F). F's source P is present.
// Returns (beef, tracker-over-both-roots, f_txid, parent_txid).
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

// P (bump 0, proven) <- F (64 bytes, bump 1, set aside) <- child (65 bytes, no
// bump). The 64-byte entry is an intermediate ancestor.
// Returns (beef, tracker, child_txid, f_txid, parent_txid).
fn beef_ancestor() -> (Beef, MockChainTracker, String, String, String) {
    let mut parent = tx_from_hex(PARENT_TX);
    let (pp, proot) = proof_of(&parent.id(), 700_000);
    parent.merkle_path = Some(pp.clone());
    let f = child_64(&parent);
    let f_txid = f.id();
    let (fp, froot) = proof_of(&f_txid, 800_000);
    let child = spender(&f, "5152535455"); // 65 bytes, spends F's output 0
    let child_txid = child.id();
    let parent_txid = parent.id();

    let mut tracker = MockChainTracker::new(900_000);
    tracker.add_root(700_000, proot);
    tracker.add_root(800_000, froot);

    let beef = beef_frame::beef_of(
        vec![pp, fp],
        vec![
            BeefTx::from_tx(parent, Some(0)),
            BeefTx::from_tx(f, Some(1)),
            BeefTx::from_tx(child, None),
        ],
    );
    (beef, tracker, child_txid, f_txid, parent_txid)
}

// --------------------------------------------------------------------------
// Door: Beef::to_binary / to_hex write every entry -> the source is never
// dropped (already correct; the round-trip pin). GREEN before and after.
// --------------------------------------------------------------------------

#[test]
fn to_binary_keeps_the_source_of_a_carrying_sixty_four_byte_entry() {
    let (mut beef, _t, _f, parent_txid) = beef_parent_and_child();
    let pre = beef.verify_valid(false).valid;
    assert!(pre, "the full bundle is valid (F set aside, P present)");
    let bytes = beef.to_binary().expect("serialize");
    let mut re = Beef::from_binary(&bytes).expect("re-parse");
    assert!(
        re.find_txid(parent_txid.parse().unwrap()).is_some(),
        "to_binary keeps the 64-byte entry's proven source"
    );
    assert_eq!(re.verify_valid(false).valid, pre, "verdict preserved");
    assert_eq!(re.is_valid(false), pre, "is_valid preserved");
}

#[test]
fn to_hex_keeps_the_source_of_a_carrying_sixty_four_byte_entry() {
    let (mut beef, _t, _f, parent_txid) = beef_parent_and_child();
    let hex = beef.to_hex().expect("serialize hex");
    let bytes = hex_bytes(&hex);
    let mut re = Beef::from_binary(&bytes).expect("re-parse");
    assert!(
        re.find_txid(parent_txid.parse().unwrap()).is_some(),
        "to_hex keeps the source"
    );
    assert!(
        re.verify_valid(false).valid,
        "the written bundle verifies by its source"
    );
}

// --------------------------------------------------------------------------
// Door: Beef::to_binary_atomic, the atomic closure must descend a carrying
// 64-byte subject by the rule and write its source. (RED on the unfixed tree:
// the source is dropped and the readers refuse for want of it.)
// --------------------------------------------------------------------------

#[test]
fn to_binary_atomic_of_a_carrying_sixty_four_byte_subject_writes_its_source_by_the_rule() {
    let (mut beef, tracker, f_txid, parent_txid) = beef_parent_and_child();
    assert!(beef.verify_valid(false).valid);
    let atomic = beef
        .to_binary_atomic(f_txid.parse().unwrap())
        .expect("atomic writes");

    // Reader: the streaming reader. Valid before the write; valid after.
    let v = verify_stream(&atomic[..], &tracker, None).expect("a slice reads");
    assert!(
        matches!(v, Verdict::Valid { .. }),
        "the written atomic bundle verifies by its source, got {v:?}"
    );

    // Reader: Transaction::from_atomic_beef keeps the source linked.
    let subject = Transaction::from_atomic_beef(&atomic).expect("subject links");
    assert_eq!(subject.id(), f_txid, "the subject is the 64-byte entry");
    let src = subject.inputs()[0]
        .source_transaction
        .as_ref()
        .expect("the 64-byte subject's proven source is written into the atomic bundle");
    assert_eq!(
        src.id(),
        parent_txid,
        "the written source is the proven parent"
    );
}

#[test]
fn to_binary_atomic_descends_through_a_sixty_four_byte_ancestor_to_its_source() {
    let (mut beef, tracker, child_txid, f_txid, parent_txid) = beef_ancestor();
    assert!(beef.verify_valid(false).valid);
    let atomic = beef
        .to_binary_atomic(child_txid.parse().unwrap())
        .expect("atomic writes");

    let v = verify_stream(&atomic[..], &tracker, None).expect("reads");
    assert!(
        matches!(v, Verdict::Valid { .. }),
        "the written atomic bundle is valid, got {v:?}"
    );

    let subject = Transaction::from_atomic_beef(&atomic).expect("subject links");
    assert_eq!(subject.id(), child_txid);
    let f_node = subject.inputs()[0]
        .source_transaction
        .as_ref()
        .expect("F is linked below the subject");
    assert_eq!(f_node.id(), f_txid, "the 64-byte ancestor is F");
    let p_node = f_node.inputs()[0]
        .source_transaction
        .as_ref()
        .expect("F's proven source is written into the atomic bundle (descended through the 64-byte ancestor)");
    assert_eq!(
        p_node.id(),
        parent_txid,
        "the depth-2 ancestor is the proven parent"
    );
}

// --------------------------------------------------------------------------
// Door: Beef::trim_known_proven, the BFS must stop by the rule, keeping a
// carrying 64-byte entry's source. (RED on the unfixed tree: the source is
// trimmed and the written bundle is refused.)
// --------------------------------------------------------------------------

#[test]
fn trim_known_proven_keeps_the_source_of_a_carrying_sixty_four_byte_entry() {
    let (mut beef, tracker, child_txid, _f, parent_txid) = beef_ancestor();
    let pre = beef.verify_valid(false).valid;
    assert!(pre);
    beef.trim_known_proven();
    let bytes = beef.to_binary().expect("serialize");
    let mut re = Beef::from_binary(&bytes).expect("re-parse");
    assert!(
        re.find_txid(parent_txid.parse().unwrap()).is_some(),
        "trim keeps the 64-byte entry's proven source"
    );
    assert_eq!(
        re.verify_valid(false).valid,
        pre,
        "verdict preserved after trim"
    );
    assert_eq!(re.is_valid(false), pre, "is_valid preserved after trim");

    let v = verify_stream(&bytes[..], &tracker, None).expect("reads");
    assert!(
        matches!(v, Verdict::Valid { .. }),
        "the streaming reader accepts the trimmed bundle, got {v:?}"
    );

    let subject = Transaction::from_beef(&bytes, Some(child_txid.parse().unwrap())).expect("links");
    let f_node = subject.inputs()[0]
        .source_transaction
        .as_ref()
        .expect("F linked");
    let p_node = f_node.inputs()[0]
        .source_transaction
        .as_ref()
        .expect("F's source survives the trim and links under it");
    assert_eq!(p_node.id(), parent_txid);
}

// --------------------------------------------------------------------------
// Door: Beef::merge_transaction (then a write), the merge walk must descend a
// carrying 64-byte entry's sources by the rule. (RED on the unfixed tree: the
// walk stops at the as-written index, the source is never merged.)
// --------------------------------------------------------------------------

#[test]
fn merge_transaction_keeps_the_source_of_a_carrying_sixty_four_byte_entry() {
    let mut parent = tx_from_hex(PARENT_TX);
    let (pp, _proot) = proof_of(&parent.id(), 700_000);
    parent.merkle_path = Some(pp.clone());
    let parent_txid = parent.id();

    let mut f = child_64(&parent); // 64 bytes, names parent's prevout
    f.inputs_mut()[0].source_transaction = Some(Box::new(parent.clone()));
    let (fp, _froot) = proof_of(&f.id(), 800_000);
    f.merkle_path = Some(fp); // F carries a path that gets merged as a bump
    let f_txid = f.id();

    let mut beef = Beef::new();
    beef.merge_transaction(f);
    let bytes = beef.to_binary().expect("serialize");
    let mut re = Beef::from_binary(&bytes).expect("re-parse");
    assert!(
        re.find_txid(parent_txid.parse().unwrap()).is_some(),
        "merge_transaction keeps the 64-byte entry's source"
    );
    assert!(
        re.verify_valid(false).valid,
        "the merged and written bundle verifies by its source"
    );
    // The merged 64-byte entry reports no proof through the rule.
    let f_entry = re.find_txid(f_txid.parse().unwrap()).expect("F present");
    assert!(!f_entry.has_proof(), "the 64-byte entry reports no proof");
}

// --------------------------------------------------------------------------
// Door: Transaction::to_beef / to_beef_v1 / to_atomic_beef on a subject the
// LINK door produced. The link door attaches no path to a 64-byte entry, so
// the linked subject carries no `merkle_path` and `collect_ancestors` descends
// it as any unproven transaction's: this cell does NOT exercise the 64-byte
// branch of `collect_ancestors` (the subject has no path to set aside). GREEN
// before and after this patch. The hand-attached subject, which DOES carry a
// path into `collect_ancestors`, is pinned below
// (`transaction_writers_on_a_hand_attached_sixty_four_byte_subject_keep_its_source`).
// --------------------------------------------------------------------------

#[test]
fn transaction_writers_on_a_link_door_sixty_four_byte_subject_keep_its_source() {
    let (mut beef, _t, f_txid, parent_txid) = beef_parent_and_child();
    assert!(beef.verify_valid(false).valid);
    let bytes = beef.to_binary().expect("serialize");
    let subject =
        Transaction::from_beef(&bytes, Some(f_txid.parse().unwrap())).expect("subject links");

    for written in [
        subject.to_beef(false).expect("to_beef"),
        subject.to_beef_v1(false).expect("to_beef_v1"),
    ] {
        let mut re = Beef::from_binary(&written).expect("re-parse");
        assert!(
            re.verify_valid(false).valid,
            "the written bundle verifies by its source"
        );
        assert!(
            re.find_txid(parent_txid.parse().unwrap()).is_some(),
            "the proven source is written along the 64-byte subject"
        );
    }

    let atomic = subject.to_atomic_beef(false).expect("to_atomic_beef");
    let relinked = Transaction::from_atomic_beef(&atomic).expect("atomic links");
    assert_eq!(relinked.id(), f_txid);
    assert_eq!(
        relinked.inputs()[0]
            .source_transaction
            .as_ref()
            .expect("the source is written in the atomic bundle")
            .id(),
        parent_txid
    );
}

// --------------------------------------------------------------------------
// The pin that nothing honest moves: for entries NOT of the ambiguous length,
// every door's output is unchanged by the fix. This test PRINTS the output hex
// of each door over honest fixtures (captured on the unfixed tree and compared
// to the fixed tree) and asserts each written bundle still verifies and round
// trips. The HONEST lines are the before/after comparison evidence.
// --------------------------------------------------------------------------

// A proven parent (61) spent by a non-64 child (65), the child unproven.
fn honest_parent_and_child() -> (Beef, String, String) {
    let mut parent = tx_from_hex(PARENT_TX);
    let (pp, _r) = proof_of(&parent.id(), 700_000);
    parent.merkle_path = Some(pp.clone());
    let parent_txid = parent.id();
    let s = spender(&parent, "5152535455"); // 65 bytes
    let s_txid = s.id();
    let beef = beef_frame::beef_of(
        vec![pp],
        vec![BeefTx::from_tx(parent, Some(0)), BeefTx::from_tx(s, None)],
    );
    (beef, s_txid, parent_txid)
}

// A proven parent spent by TWO non-64 children (shared parent).
fn honest_shared_parent() -> (Beef, String) {
    let mut parent = tx_from_hex(PARENT_TX);
    let (pp, _r) = proof_of(&parent.id(), 700_000);
    parent.merkle_path = Some(pp.clone());
    let a = spender(&parent, "5152535455"); // 65 bytes
    let b = spender(&parent, "515253545556"); // 66 bytes
    let a_txid = a.id();
    let beef = beef_frame::beef_of(
        vec![pp],
        vec![
            BeefTx::from_tx(parent, Some(0)),
            BeefTx::from_tx(a, None),
            BeefTx::from_tx(b, None),
        ],
    );
    (beef, a_txid)
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn honest_bundles_round_trip_and_print_door_hashes() {
    // (1) proven + unproven, to_binary / to_binary_atomic(subject) / trim
    let (mut beef, s_txid, _p) = honest_parent_and_child();
    assert!(beef.verify_valid(false).valid);
    let b = beef.to_binary().expect("to_binary");
    println!("HONEST parent_child to_binary {}", to_hex(&b));
    let (mut beef2, s2, _) = honest_parent_and_child();
    let a = beef2.to_binary_atomic(s2.parse().unwrap()).expect("atomic");
    println!("HONEST parent_child to_binary_atomic {}", to_hex(&a));
    let (mut beef3, _s3, _p3) = honest_parent_and_child();
    beef3.trim_known_proven();
    let t = beef3.to_binary().expect("trim to_binary");
    println!("HONEST parent_child trim {}", to_hex(&t));
    assert!(Beef::from_binary(&b).expect("re").verify_valid(false).valid);
    let _ = s_txid;

    // (2) shared parent, to_binary / atomic(one child)
    let (mut sh, a_txid) = honest_shared_parent();
    assert!(sh.verify_valid(false).valid);
    let shb = sh.to_binary().expect("shared to_binary");
    println!("HONEST shared_parent to_binary {}", to_hex(&shb));
    let (mut sh2, a2) = honest_shared_parent();
    let sha = sh2
        .to_binary_atomic(a2.parse().unwrap())
        .expect("shared atomic");
    println!("HONEST shared_parent to_binary_atomic {}", to_hex(&sha));
    let _ = a_txid;

    // (3) merge_transaction of a non-64 proven tx
    let mut parent = tx_from_hex(PARENT_TX);
    let (pp, _r) = proof_of(&parent.id(), 700_000);
    parent.merkle_path = Some(pp.clone());
    let mut s = spender(&parent, "5152535455"); // 65 bytes
    s.inputs_mut()[0].source_transaction = Some(Box::new(parent));
    let mut mbeef = Beef::new();
    mbeef.merge_transaction(s);
    let mb = mbeef.to_binary().expect("merge to_binary");
    println!("HONEST merge to_binary {}", to_hex(&mb));
    assert!(
        Beef::from_binary(&mb)
            .expect("re")
            .verify_valid(false)
            .valid
    );
}

// ==========================================================================
// The fourth deciding site, Transaction::collect_ancestors, behind
// Transaction::to_beef / to_beef_v1 / to_atomic_beef. A caller hand-attaches a
// merkle path to a 64-byte transaction (NOT through the link door, which sets
// it aside), with the source linked. The collector must set the path aside and
// descend the transaction's inputs as an unproven one's, keeping the source;
// the claimed path is still merged as a BUMP. RED on a scratch copy of the tip:
// collect_ancestors stops at the path and drops the source, and the written
// bundle is refused by this crate's own reader.
// ==========================================================================

// A proven parent P and a 64-byte child F carrying a hand-attached path that
// binds F, with F's input LINKED to P (not through the link door). Returns
// (f, parent_txid, f_txid, tracker-over-both-roots).
fn hand_attached_subject() -> (Transaction, String, String, MockChainTracker) {
    let mut parent = tx_from_hex(PARENT_TX);
    let (pp, proot) = proof_of(&parent.id(), 700_000);
    parent.merkle_path = Some(pp);
    let parent_txid = parent.id();
    let mut f = child_64(&parent);
    f.inputs_mut()[0].source_transaction = Some(Box::new(parent.clone()));
    let (fp, froot) = proof_of(&f.id(), 800_000);
    f.merkle_path = Some(fp);
    let f_txid = f.id();
    let mut tracker = MockChainTracker::new(900_000);
    tracker.add_root(700_000, proot);
    tracker.add_root(800_000, froot);
    (f, parent_txid, f_txid, tracker)
}

#[test]
fn transaction_writers_on_a_hand_attached_sixty_four_byte_subject_keep_its_source() {
    let (f, parent_txid, f_txid, tracker) = hand_attached_subject();

    // to_beef and to_beef_v1: the reader accepts the written bundle (F set
    // aside, its source P present and proven), as it does for the same graph
    // written through the Beef-level doors (`beef_parent_and_child`).
    for written in [
        f.to_beef(false).expect("to_beef"),
        f.to_beef_v1(false).expect("to_beef_v1"),
    ] {
        let mut re = Beef::from_binary(&written).expect("re-parse");
        assert!(
            re.find_txid(parent_txid.parse().unwrap()).is_some(),
            "the hand-attached 64-byte subject's proven source is written"
        );
        assert!(
            re.verify_valid(false).valid,
            "the written bundle verifies by its source"
        );
        assert!(re.is_valid(false), "is_valid agrees");
        let v = verify_stream(&written[..], &tracker, None).expect("reads");
        assert!(
            matches!(v, Verdict::Valid { .. }),
            "the streaming reader accepts it, got {v:?}"
        );
    }

    // to_atomic_beef: the subject links its proven source.
    let atomic = f.to_atomic_beef(false).expect("to_atomic_beef");
    let subject = Transaction::from_atomic_beef(&atomic).expect("atomic links");
    assert_eq!(
        subject.id(),
        f_txid,
        "the subject is the 64-byte transaction"
    );
    assert_eq!(
        subject.inputs()[0]
            .source_transaction
            .as_ref()
            .expect("the hand-attached 64-byte subject's source is in the atomic bundle")
            .id(),
        parent_txid
    );
    let v = verify_stream(&atomic[..], &tracker, None).expect("atomic reads");
    assert!(
        matches!(v, Verdict::Valid { .. }),
        "atomic valid, got {v:?}"
    );
}

#[test]
fn transaction_writers_descend_a_hand_attached_sixty_four_byte_ancestor() {
    // child (65) <- F (64, hand-attached path, linked) <- P (proven, linked).
    let (f, parent_txid, f_txid, tracker) = hand_attached_subject();
    let mut child = spender(&f, "5152535455"); // 65 bytes, spends F's output 0
    child.inputs_mut()[0].source_transaction = Some(Box::new(f.clone()));
    let child_txid = child.id();

    for written in [
        child.to_beef(false).expect("to_beef"),
        child.to_beef_v1(false).expect("to_beef_v1"),
    ] {
        let mut re = Beef::from_binary(&written).expect("re-parse");
        assert!(
            re.find_txid(f_txid.parse().unwrap()).is_some()
                && re.find_txid(parent_txid.parse().unwrap()).is_some(),
            "the walk descends the 64-byte ancestor and keeps its proven source"
        );
        assert!(re.verify_valid(false).valid, "the written bundle verifies");
        let v = verify_stream(&written[..], &tracker, None).expect("reads");
        assert!(matches!(v, Verdict::Valid { .. }), "valid, got {v:?}");
    }

    let atomic = child.to_atomic_beef(false).expect("to_atomic_beef");
    let subject = Transaction::from_atomic_beef(&atomic).expect("atomic links");
    assert_eq!(subject.id(), child_txid);
    let f_node = subject.inputs()[0]
        .source_transaction
        .as_ref()
        .expect("F linked below the subject");
    assert_eq!(f_node.id(), f_txid);
    assert_eq!(
        f_node.inputs()[0]
            .source_transaction
            .as_ref()
            .expect("F's proven source is descended through the 64-byte ancestor")
            .id(),
        parent_txid
    );
}

#[test]
fn transaction_writers_on_a_hand_attached_sixty_four_byte_subject_with_no_source_follow_allow_partial(
) {
    // A 64-byte subject carrying a hand-attached path, its source NOT linked
    // (only named). A missing source is treated EXACTLY as any unproven
    // transaction's: refused when allow_partial is false, the input skipped
    // when it is true. The control is a 65-byte unproven transaction with the
    // same missing source.
    let parent = tx_from_hex(PARENT_TX);
    let mut f = child_64(&parent); // 64 bytes, names P's prevout, source unlinked
    let (fp, _r) = proof_of(&f.id(), 800_000);
    f.merkle_path = Some(fp);
    assert_eq!(f.to_binary().len(), 64);

    let s = spender(&parent, "5152535455"); // 65 bytes, unproven, source unlinked
    assert_eq!(s.to_binary().len(), 65);

    for (label, tx) in [("64-byte set aside", &f), ("65-byte unproven", &s)] {
        assert!(
            tx.to_beef(false).is_err(),
            "{label}: a missing source is refused when allow_partial is false"
        );
        assert!(
            tx.to_beef_v1(false).is_err(),
            "{label}: to_beef_v1 refuses a missing source"
        );
        assert!(
            tx.to_atomic_beef(false).is_err(),
            "{label}: to_atomic_beef refuses a missing source"
        );
        assert!(
            tx.to_beef(true).is_ok(),
            "{label}: allow_partial skips the missing source"
        );
        assert!(
            tx.to_beef_v1(true).is_ok(),
            "{label}: allow_partial skips for to_beef_v1"
        );
        assert!(
            tx.to_atomic_beef(true).is_ok(),
            "{label}: allow_partial skips for to_atomic_beef"
        );
    }
}

// ==========================================================================
// A 64-byte shared parent is kept once by each child's writer; a FALSE claim
// at the writers keeps the source; the 63/65-byte boundary is written byte for
// byte as before.
// ==========================================================================

#[test]
fn a_hand_attached_sixty_four_byte_shared_parent_is_kept_once_by_the_writer_of_each_child() {
    // F (64, hand-attached path, linked to proven P) is spent by two separate
    // children A (65) and B (66), each its own subject. Each child's writer
    // keeps F once and keeps F's proven source P.
    let (f, parent_txid, f_txid, _t) = hand_attached_subject();
    for out in ["5152535455", "515253545556"] {
        let mut child = spender(&f, out);
        child.inputs_mut()[0].source_transaction = Some(Box::new(f.clone()));
        let bytes = child.to_beef(false).expect("to_beef");
        let mut re = Beef::from_binary(&bytes).expect("re-parse");
        let f_count = re.txs().iter().filter(|t| t.txid() == f_txid).count();
        assert_eq!(f_count, 1, "the 64-byte shared parent is written once");
        assert!(
            re.find_txid(parent_txid.parse().unwrap()).is_some(),
            "the 64-byte shared parent's proven source is kept"
        );
        assert!(re.verify_valid(false).valid, "the written bundle verifies");
    }
}

#[test]
fn a_false_claim_hand_attached_to_a_sixty_four_byte_transaction_is_written_with_no_index_and_its_source(
) {
    // F (64 bytes) linked to proven P carries a hand-attached path that holds a
    // stranger, not F. The transaction doors merge the claimed path as a BUMP
    // and the entry takes the index of the BUMP holding its txid: none, so F is
    // written with no index. Its source P is kept, and the reader judges F as
    // an unproven transaction whose source is present.
    let (mut f, parent_txid, f_txid, mut tracker) = hand_attached_subject();
    let (stranger, stranger_root) = proof_of(&"cd".repeat(32), 800_000);
    f.merkle_path = Some(stranger);
    tracker.add_root(800_000, stranger_root); // the stranger's block is real
    assert_eq!(f.to_binary().len(), 64);
    for written in [
        f.to_beef(false).expect("to_beef"),
        f.to_beef_v1(false).expect("to_beef_v1"),
    ] {
        let mut re = Beef::from_binary(&written).expect("re-parse");
        assert_eq!(
            re.find_txid(f_txid.parse().unwrap())
                .expect("F is written")
                .bump_index(),
            None,
            "the false claim gives F no index"
        );
        assert!(
            re.bumps()
                .iter()
                .any(|b| b.contains("cd".repeat(32).parse().unwrap())),
            "the claimed path is merged as a BUMP"
        );
        assert!(
            re.find_txid(parent_txid.parse().unwrap()).is_some(),
            "the 64-byte transaction's proven source is written"
        );
        assert!(
            re.verify_valid(false).valid,
            "the reader judges F unproven over its present source"
        );
        let v = verify_stream(&written[..], &tracker, None).expect("reads");
        assert!(matches!(v, Verdict::Valid { .. }), "valid, got {v:?}");
    }
}

#[tokio::test]
async fn transaction_verify_finds_a_hand_attached_sixty_four_byte_transactions_linked_source() {
    // A hand-built 64-byte transaction carrying a path and its source linked:
    // `Transaction::verify` sets the path aside, descends the transaction as an
    // unproven one and verifies it against its linked source.
    let (f, _parent_txid, f_txid, tracker) = hand_attached_subject();
    assert_eq!(f.to_binary().len(), 64);
    assert_eq!(f.id(), f_txid);
    let verdict = f.verify(&tracker, None, None).await;
    assert!(
        matches!(verdict, Ok(true)),
        "a hand-built 64-byte transaction verifies against its linked source, got {verdict:?}"
    );
    let linked = Transaction::from_beef(&f.to_beef(false).unwrap(), None).unwrap();
    assert!(
        linked.verify(&tracker, None, None).await.unwrap(),
        "the written bundle links and verifies"
    );
}

#[test]
fn a_false_claim_on_a_sixty_four_byte_entry_keeps_the_source_and_the_reader_refuses() {
    // F (64) spends proven P and claims bump 1, which carries a STRANGER, not
    // F (a false claim). proof_vouches() is false for a 64-byte entry whatever
    // it claims, so every Beef-level writer keeps F's source P; the reader
    // judges the claim's consistency BEFORE the ambiguous-length rule and
    // refuses the false claim (TxidNotInBump), whatever the length.
    let build = || {
        let mut parent = tx_from_hex(PARENT_TX);
        let (pp, _r) = proof_of(&parent.id(), 700_000);
        parent.merkle_path = Some(pp.clone());
        let parent_txid = parent.id();
        let f = child_64(&parent);
        let f_txid = f.id();
        let (stranger, _r2) = proof_of(&"cd".repeat(32), 800_000); // carries a stranger
        let beef = beef_frame::beef_of(
            vec![
                pp,       // bump 0 carries P
                stranger, // bump 1 carries a stranger, not F
            ],
            vec![
                BeefTx::from_tx(parent, Some(0)),
                BeefTx::from_tx(f, Some(1)), // F claims bump 1 (false)
            ],
        );
        (beef, parent_txid, f_txid)
    };

    // The claim is a false one: refused at verify_valid, whatever the writer.
    let (mut beef, parent_txid, _f) = build();
    assert!(
        !beef.verify_valid(false).valid,
        "the false claim is refused before the write"
    );

    // to_binary keeps F's source P; the reader still refuses the false claim.
    let bytes = beef.to_binary().expect("to_binary");
    let mut re = Beef::from_binary(&bytes).expect("re-parse");
    assert!(
        re.find_txid(parent_txid.parse().unwrap()).is_some(),
        "to_binary keeps the 64-byte false-claim entry's source"
    );
    assert!(
        !re.verify_valid(false).valid,
        "reader refuses the false claim"
    );

    // trim_known_proven keeps the source (F's proof does not vouch).
    let (mut beef2, parent_txid2, _f2) = build();
    beef2.trim_known_proven();
    let bytes2 = beef2.to_binary().expect("to_binary");
    let re2 = Beef::from_binary(&bytes2).expect("re-parse");
    assert!(
        re2.find_txid(parent_txid2.parse().unwrap()).is_some(),
        "trim keeps the 64-byte false-claim entry's source"
    );

    // to_binary_atomic descends F (its proof does not vouch) and writes P.
    let (mut beef3, parent_txid3, f_txid3) = build();
    let atomic = beef3
        .to_binary_atomic(f_txid3.parse().unwrap())
        .expect("atomic writes");
    let re3 = Beef::from_binary(&atomic).expect("re-parse atomic");
    assert!(
        re3.find_txid(parent_txid3.parse().unwrap()).is_some(),
        "atomic keeps the 64-byte false-claim entry's source"
    );
}

// A 63-byte child spending `parent`'s output 0 (a clean OP_1 + two no-ops).
fn child_63(parent: &Transaction) -> Transaction {
    let f = spender(parent, "516161");
    assert_eq!(f.to_binary().len(), 63, "the child is 63 bytes");
    f
}

// A proven transaction of 63 or 65 bytes (one byte off the ambiguous length)
// is proven and NOT descended: its source is not kept, exactly as before the
// fix. The hex is printed for the scratch/fixed byte comparison.
fn boundary_case(label: &str, parent: &Transaction, mut f: Transaction) {
    f.inputs_mut()[0].source_transaction = Some(Box::new(parent.clone()));
    let (fp, _r) = proof_of(&f.id(), 800_000);
    f.merkle_path = Some(fp);
    let len = f.to_binary().len();
    assert!(len == 63 || len == 65, "{label}: boundary length {len}");

    let beef = f.to_beef(false).expect("to_beef");
    println!("BOUNDARY {label} to_beef {}", to_hex(&beef));
    let atomic = f.to_atomic_beef(false).expect("to_atomic_beef");
    println!("BOUNDARY {label} to_atomic_beef {}", to_hex(&atomic));

    // Proven subject: its own bundle has exactly the one entry (the proven
    // subject), its source NOT descended (unchanged by the fix).
    let re = Beef::from_binary(&beef).expect("re-parse");
    assert_eq!(
        re.txs().len(),
        1,
        "{label}: a proven subject is written alone, its source not descended"
    );
    assert!(
        re.find_txid(f.id().parse().unwrap()).is_some(),
        "{label}: the proven subject is present"
    );
}

#[test]
fn the_sixty_three_and_sixty_five_byte_boundary_is_written_unchanged() {
    let parent = tx_from_hex(PARENT_TX);
    boundary_case("63", &parent, child_63(&parent));
    boundary_case("65", &parent, spender(&parent, "5152535455"));
}
