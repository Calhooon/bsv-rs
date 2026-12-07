//! A transaction that serializes to exactly 64 bytes has a txid that cannot be
//! told from a merkle inner node (two concatenated 32-byte child hashes hashed
//! the same way). CVE-2017-12842. The SPV/BEEF proof doors never take such a
//! transaction as PROVEN by its path: it is judged as an UNPROVEN transaction.
//!
//! This witness pins the residue of that rule's first patch:
//!
//!  1. The false claim is refused again. A 64-byte entry whose named proof
//!     does NOT carry it at the lowest level, or whose index names no bump, is
//!     refused in the words every version before today used
//!     (`TxidNotInBump` / `BumpIndexNamesNoBump`), BEFORE the ambiguous-length
//!     rule sets anything aside, at every proof door. The first patch skipped
//!     the consistency check for a 64-byte entry, so a false claim with
//!     verifying inputs reached a valid verdict (regression on both lines at
//!     the streaming and transaction doors; on the stable line at the
//!     whole-bundle door too).
//!
//!  2. The public words tell the truth. For an entry the rule sets aside,
//!     `BeefTx::has_proof()`, `BeefTx::bump_index()`, `Beef::find_bump()` and
//!     the decoder's `Element::Tx { bump_index }` each answer as for an entry
//!     with no proof; a valid verdict still returns EVERY proof's root, as
//!     every published version does, and a bundle whose set-aside entry names a
//!     proof the chain does not carry is refused. The index as written stays
//!     available by `bump_index_as_written` (a round trip of the bundle's bytes
//!     is identical), and `proof_vouches` is the one public predicate a caller
//!     asks for "proven".
//!
//! The fixtures are built by the crate's own codec (`Transaction::from_binary`
//! round-tripped by `to_binary`, `MerklePath::compute_root`) and a
//! `MockChainTracker` of the test's own making. No network, no wall clock, no
//! path or line-ending dependence.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

#[path = "support/beef_frame.rs"]
mod beef_frame;

use bsv_rs::transaction::{
    verify_stream, Beef, BeefTx, ChainTracker, Cursor, Element, MerklePath, MerklePathLeaf,
    MockChainTracker, Progress, StreamVerifier, Transaction, Verdict,
};

// A genuine transaction that serializes to exactly 64 bytes: 1 input (empty
// script, prevout 0x11..11), 1 output (4-byte script), locktime. Its input's
// source is a value no transaction can be produced for without a second
// preimage, so a forged entry of this shape can never supply it.
const SIXTYFOUR_BYTE_TX: &str = concat!(
    "01000000",
    "01",
    "1111111111111111111111111111111111111111111111111111111111111111",
    "00000000",
    "00",
    "ffffffff",
    "01",
    "0000000000000000",
    "04",
    "51525354",
    "00000000",
);

// A proven parent of 61 bytes with an anyone-can-spend (OP_TRUE) output.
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
// siblinged by a hash `sib`. Returns the path and its root.
fn proof_of(leaf: &str, bh: u32) -> (MerklePath, String) {
    let sib = "ab".repeat(32);
    let p = path(bh, vec![vec![leaf_txid(0, leaf), leaf_hash(1, &sib)]]);
    let root = p.compute_root(Some(leaf.parse().unwrap())).expect("root");
    (p, root.to_string())
}

// Build F spending parent P's output 0 with an empty unlocking script; F
// serializes to exactly 64 bytes whatever P's txid is.
fn child_spending(parent: &Transaction) -> Transaction {
    let mut wire = hex_bytes(&parent.id());
    wire.reverse();
    let prevout: String = wire.iter().map(|b| format!("{b:02x}")).collect();
    let f_hex = format!(
        "{}{}{}{}{}{}{}{}{}{}{}",
        "01000000",
        "01",
        prevout,
        "00000000",
        "00",
        "ffffffff",
        "01",
        "0000000000000000",
        "04",
        "51525354",
        "00000000",
    );
    let mut f = tx_from_hex(&f_hex);
    assert_eq!(f.to_binary().len(), 64, "the child is 64 bytes");
    f.inputs_mut()[0].source_transaction = Some(Box::new(parent.clone()));
    f
}

// A BEEF of a proven parent (bump 0) and its 64-byte child F, F claiming
// `f_bump_index` into a bumps array [parent_proof, f_proof]. `f_carries`
// decides whether F's claimed bump carries F (case a) or a stranger (case e).
// Returns (beef, tracker-over-both-roots, f_txid, parent_txid).
fn beef_parent_and_child(
    f_bump_index: Option<usize>,
    f_carries: bool,
) -> (Beef, MockChainTracker, String, String) {
    let mut parent = tx_from_hex(PARENT_TX);
    let (pp, proot) = proof_of(&parent.id(), 700_000);
    parent.merkle_path = Some(pp.clone());
    let f = child_spending(&parent);
    let f_txid = f.id();
    let parent_txid = parent.id();

    // F's claimed bump: carries F (case a) or a stranger hash (case e).
    let (fp, froot) = if f_carries {
        proof_of(&f_txid, 800_000)
    } else {
        proof_of(&"cd".repeat(32), 800_000)
    };

    let mut tracker = MockChainTracker::new(900_000);
    tracker.add_root(700_000, proot);
    tracker.add_root(800_000, froot);

    let beef = beef_frame::beef_of(
        vec![pp, fp],
        vec![
            BeefTx::from_tx(parent, Some(0)),
            BeefTx::from_tx(f, f_bump_index),
        ],
    );
    (beef, tracker, f_txid, parent_txid)
}

// --------------------------------------------------------------------------
// Ruling 1: the false claim is refused again, at every proof door.
// (RED on v0.8.15 / v0.9.0-beta.11: the first patch accepts these as valid.)
// --------------------------------------------------------------------------

#[test]
fn a_sixty_four_byte_subject_whose_named_bump_does_not_carry_it_is_refused_at_verify_valid() {
    // case (e): F claims bump 1 which carries a stranger, not F; F's inputs verify.
    let (mut beef, _t, _f, _p) = beef_parent_and_child(Some(1), false);
    assert!(
        !beef.verify_valid(false).valid,
        "a 64-byte entry whose named bump does not carry it must be refused"
    );
}

#[test]
fn a_sixty_four_byte_subject_whose_named_bump_does_not_carry_it_is_refused_at_verify_structure() {
    let (mut beef, _t, _f, _p) = beef_parent_and_child(Some(1), false);
    assert!(
        beef.verify_structure().is_err(),
        "the structure reader must refuse a 64-byte non-carrying claim"
    );
}

#[test]
fn a_sixty_four_byte_subject_whose_named_bump_does_not_carry_it_is_refused_by_the_streaming_reader()
{
    let (beef, tracker, _f, _p) = beef_parent_and_child(Some(1), false);
    let bytes = beef_to_bytes(beef);
    let verdict = verify_stream(&bytes[..], &tracker, None).expect("a slice reads");
    assert!(
        !matches!(verdict, Verdict::Valid { .. }),
        "the streaming reader must refuse a 64-byte non-carrying claim, got {verdict:?}"
    );
}

#[test]
fn a_sixty_four_byte_entry_with_a_dangling_bump_index_and_valid_inputs_is_refused() {
    // case (c): F claims bump index 5, out of range; F's inputs verify.
    let (mut beef, tracker, _f, _p) = beef_parent_and_child(Some(5), false);
    assert!(
        !beef.verify_valid(false).valid,
        "an out-of-range bump index must be refused at verify_valid"
    );
    let (beef2, _, _, _) = beef_parent_and_child(Some(5), false);
    let bytes = beef_to_bytes(beef2);
    let v = verify_stream(&bytes[..], &tracker, None).expect("reads");
    assert!(
        !matches!(v, Verdict::Valid { .. }),
        "an out-of-range bump index must be refused by the streaming reader, got {v:?}"
    );
}

#[tokio::test]
async fn a_sixty_four_byte_transaction_whose_path_does_not_carry_it_is_refused_at_transaction_verify(
) {
    // The transaction door: F carries its own merkle path, which does NOT bind
    // F's txid. Yesterday the compute_root refusal fired; the first patch
    // ignored the path and judged F unproven, reaching a valid verdict.
    let mut parent = tx_from_hex(PARENT_TX);
    let (pp, proot) = proof_of(&parent.id(), 700_000);
    parent.merkle_path = Some(pp);
    let mut f = child_spending(&parent);
    let (stranger, _r) = proof_of(&"cd".repeat(32), 800_000);
    f.merkle_path = Some(stranger);
    let mut tracker = MockChainTracker::new(900_000);
    tracker.add_root(700_000, proot);
    let verdict = f.verify(&tracker, None, None).await;
    let msg = format!("{verdict:?}");
    assert!(
        verdict.is_err(),
        "a 64-byte transaction whose path does not bind it must be refused"
    );
    // Ruling 1: the false claim is refused in the proof words every version
    // before today used (the compute_root refusal), not the unrelated
    // "no source transaction" the first patch reached via source-reachability.
    assert!(
        msg.contains("Merkle Path"),
        "the refusal names the merkle path that does not bind the txid, got {msg}"
    );
}

#[test]
fn a_forged_standalone_sixty_four_byte_entry_with_a_false_claim_is_refused() {
    // The forged shape: a 64-byte entry whose input source (0x11..11) no
    // transaction can supply, claiming a bump that does not carry it. Refused
    // by the false-claim check (the claim is judged before the set-aside).
    let f = tx_from_hex(SIXTYFOUR_BYTE_TX);
    let (bump, _root) = proof_of(&"cd".repeat(32), 800_000); // carries a stranger, not F
    let mut beef = beef_frame::beef_of(vec![bump], vec![BeefTx::from_tx(f, Some(0))]);
    assert!(
        !beef.verify_valid(false).valid,
        "a forged 64-byte entry with a non-carrying bump claim must be refused"
    );
}

// --------------------------------------------------------------------------
// The published fix's intended cells are unchanged: a consistent (carrying)
// 64-byte entry is judged as unproven, valid when its input source is present.
// --------------------------------------------------------------------------

#[test]
fn a_consistent_sixty_four_byte_entry_is_judged_unproven_and_valid_when_its_source_is_present() {
    // case (a): F claims bump 1 which carries F; F spends the present proven parent.
    let (mut beef, _t, _f, _p) = beef_parent_and_child(Some(1), true);
    assert!(
        beef.verify_valid(false).valid,
        "a consistent 64-byte entry whose input source is present verifies as unproven"
    );
}

// --------------------------------------------------------------------------
// Ruling 2: the public words tell the truth for a set-aside entry.
// (RED on the published tips: has_proof/bump_index/find_bump still say yes.)
// --------------------------------------------------------------------------

#[test]
fn the_proof_words_tell_the_truth_for_a_set_aside_sixty_four_byte_entry() {
    let (mut beef, _t, f_txid, parent_txid) = beef_parent_and_child(Some(1), true);
    assert!(
        beef.verify_valid(false).valid,
        "the bundle is valid (F set aside)"
    );

    let f = beef.find_txid(f_txid.parse().unwrap()).expect("F present");
    assert!(
        !f.has_proof(),
        "has_proof() answers no proof for a set-aside entry"
    );
    assert_eq!(
        f.bump_index(),
        None,
        "bump_index() answers None for a set-aside entry"
    );
    assert!(
        beef.find_bump(f_txid.parse().unwrap()).is_none(),
        "find_bump() answers None for a set-aside entry's txid"
    );

    // The genuine proven parent still answers yes through every word.
    let p = beef
        .find_txid(parent_txid.parse().unwrap())
        .expect("parent present");
    assert!(p.has_proof(), "a genuine proof still has_proof()");
    assert_eq!(
        p.bump_index(),
        Some(0),
        "a genuine proof still reports its bump index"
    );
    assert!(
        beef.find_bump(parent_txid.parse().unwrap()).is_some(),
        "find_bump() answers a genuine proof"
    );
}

// The bundle whose set-aside entry names a bump no other entry vouches through:
// F (64 bytes) claims bump 1 which carries F (a consistent claim), so F is set
// aside; the parent (proven) is bump 0. Returns the beef, F's txid, and both
// bump heights with their root values, so a test can build a tracker that does
// or does not carry F's set-aside bump root. Deterministic (fixed fixtures), so
// repeated calls give the same beef and roots.
fn beef_set_aside_named_root() -> (Beef, String, (u32, String), (u32, String)) {
    beef_set_aside_named_root_at(800_000)
}

// As above, with F's set-aside bump at a chosen height (for the era-read pin).
fn beef_set_aside_named_root_at(f_height: u32) -> (Beef, String, (u32, String), (u32, String)) {
    let mut parent = tx_from_hex(PARENT_TX);
    let (pp, proot) = proof_of(&parent.id(), 700_000);
    parent.merkle_path = Some(pp.clone());
    let f = child_spending(&parent);
    let f_txid = f.id();
    let (fp, froot) = proof_of(&f.id(), f_height);
    let beef = beef_frame::beef_of(
        vec![pp, fp],
        vec![
            BeefTx::from_tx(parent, Some(0)),
            BeefTx::from_tx(f, Some(1)),
        ],
    );
    (beef, f_txid, (700_000, proot), (f_height, froot))
}

// The in-memory verify with a tracker: structurally valid AND every root a
// valid verdict returns carried by the chain. This is how a caller checks the
// in-memory path against a tracker — `verify_valid` returns the roots and the
// caller checks each — so a returned root the chain does not carry refuses the
// bundle.
async fn in_memory_valid_with_tracker(beef: &mut Beef, tracker: &MockChainTracker) -> bool {
    let result = beef.verify_valid(false);
    if !result.valid {
        return false;
    }
    for (height, root) in &result.roots {
        if !tracker
            .is_valid_root_for_height(root, *height)
            .await
            .unwrap_or(false)
        {
            return false;
        }
    }
    true
}

// --------------------------------------------------------------------------
// Ruling 1 (the roots decision, MATCH): a valid verdict returns EVERY proof's
// root, a set-aside entry's proof among them, in the in-memory form and the
// stream form, exactly as every published version does.
// (RED on the -4 tips: those excluded a bump that vouched for nothing.)
// --------------------------------------------------------------------------

#[test]
fn a_valid_verdict_returns_every_proofs_root_including_that_of_a_set_aside_entry() {
    // F (64 bytes) is set aside; bump 1 (F's proof, 800_000) is referenced only
    // by F; bump 0 (the parent's proof, 700_000) vouches for the parent. The
    // chain carries both roots, so the bundle is valid and BOTH roots return.
    let (mut beef, _f_txid, (p_h, _p_r), (f_h, _f_r)) = beef_set_aside_named_root();
    let result = beef.verify_valid(false);
    assert!(result.valid, "the bundle is valid (F set aside)");
    assert!(
        result.roots.contains_key(&p_h),
        "the parent's proof root is returned"
    );
    assert!(
        result.roots.contains_key(&f_h),
        "the set-aside entry's proof root is returned too (every proof's root)"
    );

    // The streaming form returns every proof's root the same way.
    let (stream_beef, _, (ph, pr), (fh, fr)) = beef_set_aside_named_root();
    let mut tracker = MockChainTracker::new(900_000);
    tracker.add_root(ph, pr);
    tracker.add_root(fh, fr);
    let bytes = beef_to_bytes(stream_beef);
    match verify_stream(&bytes[..], &tracker, None).expect("reads") {
        Verdict::Valid { roots, .. } => {
            assert!(
                roots.iter().any(|(h, _)| *h == u64::from(p_h)),
                "the parent's proof root is returned by the streaming verdict"
            );
            assert!(
                roots.iter().any(|(h, _)| *h == u64::from(f_h)),
                "the set-aside entry's proof root is returned too by the streaming verdict"
            );
        }
        other => panic!("expected Valid, got {other:?}"),
    }
}

// --------------------------------------------------------------------------
// Ruling 1, the regression pin: a bundle whose set-aside entry names a proof
// the chain does NOT carry — its source proven by a real proof, its spend valid
// — is refused by the in-memory verify with a tracker, by a caller that checks
// the roots `verify_valid` returns, and by the stream verifier with a tracker,
// each as at the base. (RED on the -4 tips: those excluded the set-aside bump's
// root, so the in-memory caller was never handed it and accepted.)
// --------------------------------------------------------------------------

#[tokio::test]
async fn the_uncarried_proof_of_a_set_aside_entry_is_refused_as_the_published_versions_do() {
    let (mut beef, _f_txid, (p_h, p_r), (f_h, _f_r)) = beef_set_aside_named_root();
    // Every proof's root is returned, so the uncarried one is handed to a caller.
    let result = beef.verify_valid(false);
    assert!(result.valid, "structurally valid (F set aside)");
    assert!(
        result.roots.contains_key(&f_h),
        "the set-aside entry's uncarried proof root is returned, so a caller checks it"
    );

    // A tracker that carries only the parent's proof root, not F's set-aside one.
    let mut partial = MockChainTracker::new(900_000);
    partial.add_root(p_h, p_r);

    // (1) the in-memory verify with the tracker / a caller that checks the
    //     returned roots: refused (a returned root the chain does not carry).
    assert!(
        !in_memory_valid_with_tracker(&mut beef, &partial).await,
        "the in-memory verify with the tracker refuses the uncarried root"
    );

    // (2) the stream verifier with the tracker: refused.
    let (stream_beef, _, _, _) = beef_set_aside_named_root();
    let bytes = beef_to_bytes(stream_beef);
    let v = verify_stream(&bytes[..], &partial, None).expect("reads");
    assert!(
        !matches!(v, Verdict::Valid { .. }),
        "the stream verifier refuses the uncarried root, got {v:?}"
    );
}

// --------------------------------------------------------------------------
// Ruling 1(c): the same bundle with that proof's root carried — valid, the
// entry judged unproven, every public proof word saying no proof.
// --------------------------------------------------------------------------

#[test]
fn the_same_bundle_with_the_root_carried_is_valid_and_the_entry_unproven() {
    let (mut beef, f_txid, (p_h, p_r), (f_h, f_r)) = beef_set_aside_named_root();
    let result = beef.verify_valid(false);
    assert!(result.valid, "valid when F's bump root is carried");
    let f = beef.find_txid(f_txid.parse().unwrap()).expect("F present");
    assert!(
        !f.has_proof(),
        "has_proof() answers no proof for the set-aside entry"
    );
    assert_eq!(
        f.bump_index(),
        None,
        "bump_index() answers None for the set-aside entry"
    );
    assert!(
        beef.find_bump(f_txid.parse().unwrap()).is_none(),
        "find_bump() answers None for the set-aside entry's txid"
    );

    let (stream_beef, _, _, _) = beef_set_aside_named_root();
    let mut tracker = MockChainTracker::new(900_000);
    tracker.add_root(p_h, p_r);
    tracker.add_root(f_h, f_r);
    let bytes = beef_to_bytes(stream_beef);
    assert!(
        matches!(
            verify_stream(&bytes[..], &tracker, None).expect("reads"),
            Verdict::Valid { .. }
        ),
        "the stream verdict is valid when the set-aside entry's root is carried"
    );
}

// --------------------------------------------------------------------------
// Ruling 7: the era read. A set-aside entry is never in the proven txids list,
// so its bump height is never used to decide a source's era; and under the
// roots decision every bump's root is checked. So a set-aside source whose path
// names a height BELOW the chain's Genesis height, with a root the chain does
// not carry, is refused AT THE ROOT — before any pre-Genesis judgment — in both
// the in-memory and the stream forms. The height cannot loosen a verdict. No
// change of production code.
// --------------------------------------------------------------------------

#[tokio::test]
async fn a_set_aside_source_below_genesis_with_an_uncarried_root_is_refused_at_the_root_7() {
    const BELOW_GENESIS: u32 = 600_000; // mainnet Genesis is 620_538
    let (mut beef, _f_txid, (p_h, p_r), (f_h, _f_r)) = beef_set_aside_named_root_at(BELOW_GENESIS);
    let result = beef.verify_valid(false);
    assert!(result.valid, "structurally valid (F set aside)");
    assert!(
        result.roots.contains_key(&f_h),
        "F's below-Genesis bump root is returned, so a caller checks it"
    );

    // A tracker carrying only the parent's root, not F's below-Genesis one.
    let mut partial = MockChainTracker::new(900_000);
    partial.add_root(p_h, p_r);

    // in-memory: refused at the root (a returned root not carried)
    let (mut beef2, _, _, _) = beef_set_aside_named_root_at(BELOW_GENESIS);
    assert!(
        !in_memory_valid_with_tracker(&mut beef2, &partial).await,
        "the in-memory form refuses the uncarried below-Genesis root"
    );

    // stream: refused at the root; the era read is never reached
    let (stream_beef, _, _, _) = beef_set_aside_named_root_at(BELOW_GENESIS);
    let bytes = beef_to_bytes(stream_beef);
    let v = verify_stream(&bytes[..], &partial, None).expect("reads");
    assert!(
        !matches!(v, Verdict::Valid { .. }),
        "the stream form refuses the uncarried below-Genesis root, got {v:?}"
    );
}

#[test]
fn the_decoder_element_hides_the_bump_index_of_a_set_aside_entry() {
    // A valid bundle; the 64-byte entry's decoded element must answer no proof.
    let (mut beef, _t, f_txid, _p) = beef_parent_and_child(Some(1), true);
    assert!(beef.verify_valid(false).valid);
    let bytes = beef_to_bytes(beef);
    let f_hash = txid_to_hash32(&f_txid);
    let mut saw_f = false;
    for element in bsv_rs::transaction::BeefStream::new(&bytes[..]) {
        if let Element::Tx {
            txid,
            bump_index,
            body,
            ..
        } = element.expect("element")
        {
            if txid == f_hash {
                saw_f = true;
                assert_eq!(body.raw.len(), 64, "it is the 64-byte entry");
                assert_eq!(
                    bump_index, None,
                    "the decoder element hides a set-aside entry's bump index"
                );
            }
        }
    }
    assert!(saw_f, "the 64-byte entry was decoded");
}

// --------------------------------------------------------------------------
// Ruling 2c: a round trip of such a bundle's bytes is identical.
// --------------------------------------------------------------------------

#[test]
fn a_bundle_with_a_set_aside_entry_round_trips_identically() {
    let (beef, _t, _f, _p) = beef_parent_and_child(Some(1), true);
    let bytes = beef_to_bytes(beef);
    let mut reparsed = Beef::from_binary(&bytes).expect("re-parse");
    let bytes2 = reparsed.to_binary().expect("re-serialize");
    assert_eq!(
        bytes, bytes2,
        "a round trip of the bundle's bytes is identical"
    );
}

// --------------------------------------------------------------------------
// A reading paused at every element boundary and resumed answers as the
// unpaused reading does — the whole Verdict, which carries the verdict, a
// refusal's kind and offset, and the roots a valid verdict returns. The unit is
// the element boundary (the cursor stands between two elements); the decoder's
// per-element ambiguous-length rule is stateless, so the elements a resumed
// reader emits are unchanged by the pause, and the cursor round trip is
// identity. (The cursor's bytes are unchanged from every published version.)
// --------------------------------------------------------------------------

/// Every pause-point verdict and cursor round trip of one witness bundle.
fn paused_resume_equals_whole(beef: Beef, tracker: &MockChainTracker, label: &str) {
    let bytes = beef_to_bytes(beef);
    let whole = verify_stream(&bytes[..], tracker, None).expect("a slice reads");
    let mut n = 0usize;
    let mut reader = StreamVerifier::new(&bytes[..], tracker, None);
    while let Progress::Stepped = reader.step().expect("steps") {
        n += 1;
    }
    for k in 0..=n {
        let mut reader = StreamVerifier::new(&bytes[..], tracker, None);
        let mut early: Option<Verdict> = None;
        for _ in 0..k {
            if let Progress::Verdict(v) = reader.step().expect("steps") {
                early = Some(v);
                break;
            }
        }
        if let Some(v) = early {
            assert_eq!(v, whole, "{label}: the frame ended before k={k}");
            continue;
        }
        let cursor = reader.cursor();
        let stored = cursor.to_binary();
        let restored = Cursor::from_binary(&stored).expect("the cursor reads back");
        assert_eq!(restored, cursor, "{label}: cursor round trip at k={k}");
        assert_eq!(
            restored.to_binary(),
            stored,
            "{label}: byte round trip at k={k}"
        );
        let rest = &bytes[restored.offset() as usize..];
        let resumed = StreamVerifier::resume(restored, rest, tracker)
            .run()
            .expect("resume");
        assert_eq!(resumed, whole, "{label}: resumed verdict at k={k}");
    }
}

/// A 64-byte entry as an ancestor: the parent (proven) is spent by F (64 bytes,
/// set aside), which is spent by a child; F's BUMP vouches for nothing.
fn beef_sixty_four_ancestor() -> (Beef, MockChainTracker) {
    let mut parent = tx_from_hex(PARENT_TX);
    let (pp, proot) = proof_of(&parent.id(), 700_000);
    parent.merkle_path = Some(pp.clone());
    let f = child_spending(&parent);
    let (fp, froot) = proof_of(&f.id(), 800_000);
    let child = child_spending(&f);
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
    (beef, tracker)
}

#[test]
fn every_pause_point_of_each_witness_bundle_resumes_to_the_whole_verdict() {
    // (1) the false claim: F names bump 1, which carries a stranger not F.
    let (beef, t, _f, _p) = beef_parent_and_child(Some(1), false);
    paused_resume_equals_whole(beef, &t, "false-claim");
    // (2) and (5) a set-aside entry with its source, two proofs of which bump 1
    //     vouches for nothing: F named bump 1, which carries F; F set aside.
    let (beef, t, _f, _p) = beef_parent_and_child(Some(1), true);
    paused_resume_equals_whole(beef, &t, "set-aside-and-two-proof");
    // (4) an ordinary proven payment: the parent is proven; F has no claim.
    let (beef, t, _f, _p) = beef_parent_and_child(None, true);
    paused_resume_equals_whole(beef, &t, "proven-parent");
    // (3) a 64-byte entry of that length as an ancestor.
    let (beef, t) = beef_sixty_four_ancestor();
    paused_resume_equals_whole(beef, &t, "ancestor");
}

// --------------------------------------------------------------------------
// Helpers.
// --------------------------------------------------------------------------

fn beef_to_bytes(mut beef: Beef) -> Vec<u8> {
    beef.to_binary().expect("beef bytes")
}

fn txid_to_hash32(txid: &str) -> [u8; 32] {
    let mut v = hex_bytes(txid);
    v.reverse(); // wire order
    let mut h = [0u8; 32];
    h.copy_from_slice(&v);
    h
}
