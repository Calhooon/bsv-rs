//! The proof fold refuses a path a step of whose own path hashes 64 bytes that
//! decode as a transaction, and leaves a decoding pair off the own path alone.
//!
//! BRC-240 "Merkle Path Verification Rules for SPV Verifiers" section 3.2, the
//! same rule as BRC-237 condition (e): when a named transaction's inclusion is
//! proven, each step of its own path, read in the order hashed, is refused when
//! the 64 bytes decode as a transaction. A pair off the own path is a pair the
//! tree gives and is hashed plainly (BRC-240 section 2.3; vectors P10, A8, S14,
//! "the anchor holds"). The fold takes exactly the declared tree height of
//! steps (section 3.3).
//!
//! The named cases below: N3 and N4 are the published refusal vectors (the
//! bytes read by the crate's own BUMP reader); M19 is the same shape built from
//! the crate's own types (a level of the subject's own path that decodes). A8
//! is the published vector whose decoding pair is off the subject's own path,
//! and S14 is the same shape built from the crate's own types. The subject in
//! N3, N4 and M19 is refused; in A8 and S14 it is not.

#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code
use bsv_rs::primitives::from_hex;
use bsv_rs::transaction::{Beef, MerkleHash, MerklePath, MerklePathLeaf, Txid};

// A real 64-byte transaction (BRC-240/BRC-237 "T64"): one input whose unlocking
// script is 51515151, one output with an empty locking script.
const T64: &str = "40787e2b013ab07cad586de9433539ffc6c8d5710e46c423fe7a1dad88ad694fcb93d10fb7000000000451515151ffffffff01a0860100000000000000000000";

// The published BRC-240 BUMP paths and the transaction each proves.
const N3_PATH: &str = "fdf1030302040240787e2b013ab07cad586de9433539ffc6c8d5710e46c423fe7a1dad88ad694f0500cb93d10fb7000000000451515151ffffffff01a0860100000000000000000000010300a8fbb99897e99d950c4a2108df90062be478e695566e63ef5da19b59139704c101000042d0855f129f7bae63d01c1373acf851badc4cd7b81c7da106291fce6cde00be";
const N3_TXID: &str = "4f69ad88ad1d7afe23c4460e71d5c8c6ff393543e96d58ad7cb03a012b7e7840";

const N4_PATH: &str = "fdf2030202000268d0cee401007bce40315e706401e6cb38f5423d0772d503323f418d2b56d6de01000d639231e4000000000451515151ffffffff018813000000000000000000000001010061bd8cb4019fb9cbdba77103f3a8db261d534107af4e3bcdd2fe7b2785a47f0f";
const N4_TXID: &str = "ded6562b8d413f3203d572073d42f538cbe60164705e3140ce7b0001e4ced068";

// A8 is BRC-240's P10: a pair off the subject's own path decodes; the subject
// (Z, at offset 0) is still proven.
const A8_PATH: &str = "fdf30302040002c27dd6b748bcddc4e839ae7fd7a1f1dad6b4bf8696c4e35d431786152ff7d77e01004cf1507493cf98ddbb9a32780293ba92e1436310114eb8ec1a6a37e129ed14700200737fd80101ac8ca9ec9859ecd4e8b2d44e582dff9a3ff6a67c2ad3e13a7645780300e1917ade82000000000451515151ffffffff018813000000000000000000000000";
const A8_TXID: &str = "7ed7f72f158617435de3c49686bfb4d6daf1a1d77fae39e8c4ddbc48b7d67dc2";
const A8_ROOT: &str = "d66e0d018612abf0d35536594bfd48160998e3e33262456e73f2a349887a7cb4";

/// The display-order hex of the first and last 32 bytes of a 64-byte value: the
/// two halves as they stand beside each other at a level of a path.
fn halves_as_leaf_hashes(sixty_four_hex: &str) -> (String, String) {
    let bytes = from_hex(sixty_four_hex).expect("hex");
    assert_eq!(bytes.len(), 64);
    let mut first: Vec<u8> = bytes[..32].to_vec();
    let mut last: Vec<u8> = bytes[32..].to_vec();
    // A leaf hash is display order (the hash reversed); the fold reverses it
    // back, so a leaf of the reversed half gives that half internally.
    first.reverse();
    last.reverse();
    (bsv_rs::to_hex(&first), bsv_rs::to_hex(&last))
}

fn leaf(offset: u64, hash: &str) -> MerklePathLeaf {
    MerklePathLeaf::new(offset, MerkleHash::from_hex(hash).expect("leaf hash hex"))
}

// --- the published refusal vectors ---

#[test]
fn n3_a_published_path_whose_step_decodes_is_refused() {
    let path = MerklePath::from_binary(&from_hex(N3_PATH).expect("hex")).expect("N3 parses");
    assert!(
        path.compute_root(Some(Txid::from_hex(N3_TXID).expect("N3 txid")))
            .is_err(),
        "N3: the subject's step-0 hashes T64, so the proof is refused"
    );
    // The fold takes the declared tree height (one level taller than the real
    // block's, three levels), not a height it searches for.
    assert_eq!(path.path.len(), 3, "N3 declares tree height 3");
}

#[test]
fn n4_a_published_honest_subject_whose_sibling_completes_a_transaction_is_refused() {
    let path = MerklePath::from_binary(&from_hex(N4_PATH).expect("hex")).expect("N4 parses");
    assert!(
        path.compute_root(Some(Txid::from_hex(N4_TXID).expect("N4 txid")))
            .is_err(),
        "N4: step-0 hashes 64 bytes that decode, so the proof is refused"
    );
    assert_eq!(path.path.len(), 2, "N4 declares tree height 2");
}

// --- the same refusal shape, built from the crate's own types (M19) ---

#[test]
fn m19_a_level_of_the_subjects_own_path_that_decodes_is_refused() {
    let (first, last) = halves_as_leaf_hashes(T64);
    // Tree height 1: the subject at offset 0, its sibling at offset 1, so the
    // one step hashes T64. The subject's txid is the first half (display order).
    let path = MerklePath {
        block_height: 1,
        path: vec![vec![leaf(0, &first), leaf(1, &last)]],
    };
    let subject = Txid::from_hex(&first).expect("M19 subject txid");
    assert!(
        path.compute_root(Some(subject)).is_err(),
        "M19: the one step of the subject's own path decodes, so it is refused"
    );
    assert_eq!(path.path.len(), 1, "a tree height of 1, one step folded");
}

// --- the off-path cases that are NOT refused ---

#[test]
fn a8_a_published_pair_off_the_subjects_own_path_is_not_refused() {
    let path = MerklePath::from_binary(&from_hex(A8_PATH).expect("hex")).expect("A8 parses");
    let root = path
        .compute_root(Some(Txid::from_hex(A8_TXID).expect("A8 txid")))
        .expect("A8: the decoding pair is off the subject's own path, so it is proven");
    assert_eq!(root.to_string(), A8_ROOT, "A8 folds to the block's root");
    assert_eq!(path.path.len(), 2, "A8 declares tree height 2");
}

#[test]
fn s14_a_built_pair_off_the_subjects_own_path_is_not_refused() {
    let (first, last) = halves_as_leaf_hashes(T64);
    // Tree height 2, four leaves. The subject Z is at offset 0; the decoding
    // pair is at offsets 2 and 3, which form the subject's sibling subtree at
    // level 1 and are never a step of the subject's own path.
    let z = "11".repeat(32);
    let sibling0 = "22".repeat(32);
    let path = MerklePath {
        block_height: 2,
        path: vec![
            vec![
                leaf(0, &z),
                leaf(1, &sibling0),
                leaf(2, &first),
                leaf(3, &last),
            ],
            vec![],
        ],
    };
    let root = path
        .compute_root(Some(Txid::from_hex(&z).expect("S14 subject txid")))
        .expect("S14: the decoding pair is off Z's own path, so Z is proven");
    assert_eq!(root.to_string().len(), 64, "a 32-byte root in display hex");
    assert_eq!(path.path.len(), 2, "a tree height of 2, two steps folded");
}

// --- the same rule at the BEEF proof fold ---
//
// A BEEF's BUMP proves every hashed level-0 leaf, so each is a named subject
// and the step-decodes rule holds at the proof fold too: `Beef::verify_valid`
// (through `verify_structure` and the in-memory `bump_root`) and the streaming
// `verify_stream` (through `fold_bump`). The same shape M19 built, at those
// doors. The lone-BUMP parse leaves the check off (A8 and N3/N4 parse above).

/// The M19 shape (tree height 1, the one step hashes T64), the subject at
/// offset 0.
fn m19_bump() -> MerklePath {
    let (first, last) = halves_as_leaf_hashes(T64);
    MerklePath {
        block_height: 1,
        path: vec![vec![leaf(0, &first), leaf(1, &last)]],
    }
}

#[test]
fn the_structural_bump_fold_refuses_a_decoding_own_path_step() {
    let mut beef = Beef::new();
    beef.merge_bump(m19_bump());
    assert!(
        !beef.verify_valid(true).valid,
        "verify_valid's structural fold refuses a BUMP with a decoding own-path step"
    );
}

#[test]
fn the_stream_verifier_refuses_a_decoding_own_path_step() {
    use bsv_rs::transaction::{verify_stream, Kind, Verdict};
    use std::collections::HashMap;

    let mut beef = Beef::new();
    beef.merge_bump(m19_bump());
    let bytes = beef.to_binary().expect("the writer writes the BUMP bytes");
    // Headers that carry the BUMP's root at its height, so the stream reaches
    // the own-path step check rather than refusing the root as uncarried.
    let root: [u8; 32] = *m19_bump()
        .compute_root(None)
        .expect("the root computes with no named subject")
        .as_wire_bytes();
    let headers: HashMap<u64, [u8; 32]> = HashMap::from([(1u64, root)]);
    let verdict = verify_stream(bytes.as_slice(), &headers, None).expect("the stream reads");
    assert!(
        matches!(
            verdict,
            Verdict::Invalid {
                kind: Kind::StepIsTransaction,
                ..
            }
        ),
        "the stream verifier refuses a BUMP with a decoding own-path step: {verdict:?}"
    );
}
