//! The public items the 64-byte proof residue patch adds: the predicate
//! `BeefTx::proof_vouches` (the one word a caller asks for "proven") and the
//! as-written accessor `BeefTx::bump_index_as_written` (the index the writer
//! writes, so a round trip is identical). These reference items that do not
//! exist on the first-patched versions, so this file compiles only with the
//! patch; the behaviour the regression closes is pinned by its sibling witness
//! `proof_sixty_four_byte_false_claim_witness.rs`.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "support/beef_frame.rs"]
mod beef_frame;

use bsv_rs::transaction::{BeefTx, MerklePath, MerklePathLeaf, Transaction};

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
    Transaction::from_binary(&hex_bytes(hex)).expect("parses")
}
fn proof_of(leaf: &str, bh: u32) -> MerklePath {
    let sib = "ab".repeat(32);
    let levels = vec![vec![
        MerklePathLeaf::new_txid(0, leaf.to_string().parse().unwrap()),
        MerklePathLeaf::new(1, sib.parse().unwrap()),
    ]];
    MerklePath::new(bh, levels.clone())
        .unwrap_or_else(|_| MerklePath::new_unchecked(bh, levels).unwrap())
}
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
    assert_eq!(f.to_binary().len(), 64);
    f.inputs_mut()[0].source_transaction = Some(Box::new(parent.clone()));
    f
}

#[test]
fn proof_vouches_is_true_for_proven_false_for_set_aside_and_for_no_proof() {
    let mut parent = tx_from_hex(PARENT_TX);
    parent.merkle_path = Some(proof_of(&parent.id(), 700_000));
    let f = child_spending(&parent);
    let f_txid = f.id();
    let parent_txid = parent.id();

    let mut beef = beef_frame::beef_of(
        vec![proof_of(&parent_txid, 700_000), proof_of(&f_txid, 800_000)],
        vec![
            BeefTx::from_tx(parent, Some(0)),
            BeefTx::from_tx(f, Some(1)),
        ],
    );
    assert!(beef.verify_valid(false).valid, "F set aside, bundle valid");

    let f = beef.find_txid(f_txid.parse().unwrap()).unwrap();
    assert!(
        !f.proof_vouches(),
        "the predicate is false for a set-aside 64-byte entry"
    );
    assert_eq!(
        f.bump_index_as_written(),
        Some(1),
        "the index as written is preserved for the writer"
    );
    assert_eq!(
        f.bump_index(),
        None,
        "the public bump index answers through the rule"
    );

    let p = beef.find_txid(parent_txid.parse().unwrap()).unwrap();
    assert!(
        p.proof_vouches(),
        "the predicate is true for a genuine proven entry"
    );
    assert_eq!(p.bump_index_as_written(), Some(0));
    assert_eq!(p.bump_index(), Some(0));

    // An entry with no proof claim.
    let bare = BeefTx::from_tx(tx_from_hex(SIXTYFOUR_BYTE_TX), None);
    assert!(
        !bare.proof_vouches(),
        "the predicate is false for an entry with no proof claim"
    );
    assert_eq!(bare.bump_index_as_written(), None);
    assert_eq!(bare.bump_index(), None);
}

#[test]
fn a_genuine_proof_of_the_ambiguous_length_still_vouches_for_nothing() {
    // Even a genuinely-carrying path of the ambiguous length is set aside: the
    // predicate is false (the whole point of the rule), and the index as
    // written is still readable.
    let mut parent = tx_from_hex(PARENT_TX);
    parent.merkle_path = Some(proof_of(&parent.id(), 700_000));
    let f = child_spending(&parent);
    let f_txid = f.id();
    let mut beef = beef_frame::beef_of(
        vec![
            proof_of(&parent.id(), 700_000),
            proof_of(&f_txid, 800_000), // carries F
        ],
        vec![
            BeefTx::from_tx(parent, Some(0)),
            BeefTx::from_tx(f, Some(1)),
        ],
    );
    assert!(beef.verify_valid(false).valid);
    let f = beef.find_txid(f_txid.parse().unwrap()).unwrap();
    assert!(!f.proof_vouches());
    assert_eq!(f.bump_index_as_written(), Some(1));
}
