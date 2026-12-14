//! The streaming BEEF reader judges a transaction's proof index against the
//! bundle's proof count at full width before it is narrowed to the platform's
//! index, so an index past the platform's range names no proof on every target,
//! as the in-memory reader reads it (`beef/collect.rs`). (#1195)
//!
//! The witness is a refusal on every width. A 64-bit host reaches it because
//! the index fits its range; this test states that same answer, read on a
//! 32-bit target under the interpreter, a local check CI does not run yet. The index is written as a
//! nine-byte varint so the same source drives both widths.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code: a failed unwrap is the test failing

#[path = "support/beef_frame.rs"]
mod beef_frame;

use bsv_rs::transaction::{
    verify_stream, BeefTx, MerklePath, MerklePathLeaf, MockChainTracker, Reason, Transaction,
    Verdict,
};

// A proven transaction of 61 bytes: one input, one anyone-can-spend output.
const PROVEN_TX: &str = concat!(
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
    Transaction::from_binary(&hex_bytes(hex)).expect("a valid transaction parses")
}

fn proof_of(leaf: &str, bh: u32) -> (MerklePath, String) {
    let sib = "ab".repeat(32);
    let levels = vec![vec![
        MerklePathLeaf::new_txid(0, leaf.parse().unwrap()),
        MerklePathLeaf::new(1, sib.parse().unwrap()),
    ]];
    let p = MerklePath::new(bh, levels.clone())
        .unwrap_or_else(|_| MerklePath::new_unchecked(bh, levels).unwrap());
    let root = p.compute_root(Some(leaf.parse().unwrap())).expect("root");
    (p, root.to_string())
}

/// A bundle of one proven transaction, its proof at index 0, with that index
/// rewritten to 2^32 (a nine-byte varint). The index is judged against the
/// proof count at full width before it is narrowed, so it names no proof and
/// the bundle is refused in the same words on every target.
#[test]
fn a_streaming_proof_index_above_the_platform_range_names_no_proof_1195() {
    let mut tx = tx_from_hex(PROVEN_TX);
    let raw_len = tx.to_binary().len();
    let (proof, root) = proof_of(&tx.id(), 700_000);
    tx.merkle_path = Some(proof.clone());
    let mut beef = beef_frame::beef_of(vec![proof], vec![BeefTx::from_tx(tx, Some(0))]);

    let bytes = beef.to_binary().expect("beef bytes");
    let mut tracker = MockChainTracker::new(900_000);
    tracker.add_root(700_000, root);
    let control = verify_stream(&bytes[..], &tracker, None).expect("a slice reads");
    assert!(
        matches!(control, Verdict::Valid { .. }),
        "the unmutated bundle is valid, got {control:?}"
    );
    // The only entry is a raw transaction with a proof index: a format byte (1)
    // then the index as a varint, then the raw transaction. The index (0) is a
    // one-byte varint `00` just before the raw transaction. Rewrite it to the
    // nine-byte varint for 2^32 so the reader sees an index past a 32-bit
    // platform's range, leaving the format byte and the transaction untouched.
    let idx_pos = bytes.len() - raw_len - 1;
    assert_eq!(
        bytes[idx_pos - 1],
        0x01,
        "the format byte is raw-tx-and-index"
    );
    assert_eq!(bytes[idx_pos], 0x00, "the proof index is 0");
    let mut mutated = bytes[..idx_pos].to_vec();
    mutated.extend_from_slice(&[0xFF, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00]);
    mutated.extend_from_slice(&bytes[idx_pos + 1..]);

    let verdict = verify_stream(&mutated[..], &tracker, None).expect("a slice reads");
    match verdict {
        Verdict::Invalid {
            reason: Reason::BumpIndexNamesNoBump { index },
            ..
        } => assert_eq!(index, 1u64 << 32),
        other => {
            panic!("a proof index past the platform's range must name no proof, got {other:?}")
        }
    }

    // The collecting reader refuses it at the read, in the stream's words, on
    // every target: a kept index above `u32::MAX` is refused, never narrowed
    // (#1650).
    let held = bsv_rs::transaction::Beef::from_binary(&mutated)
        .expect_err("the collecting reader refuses an index past a 32-bit index");
    assert!(
        held.to_string()
            .contains("BumpIndexNamesNoBump { index: 4294967296 }"),
        "the in-memory reader names no proof either, got {held}"
    );
}
