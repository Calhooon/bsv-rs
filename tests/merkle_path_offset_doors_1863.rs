//! A block merkle path's two doors bound a level-0 leaf offset differently
//! (`docs/DIVERGENCES.md`, #1863): `MerklePath::new` and `new_unchecked` build
//! a path whose level-0 offsets lie outside the tree its level count describes
//! and the path answers from its leaves; `MerklePath::from_binary` refuses the
//! same path, written by this crate's own writer, at the read. A pin of the
//! present answer at each door: red when either door moves.

#![cfg(feature = "transaction")]

use bsv_rs::primitives::sha256d;
use bsv_rs::transaction::{MerkleHash, MerklePath, MerklePathLeaf, Txid};

const TXID: [u8; 32] = [0x11; 32];
const SIBLING: [u8; 32] = [0x22; 32];

/// One level, whose tree holds the offsets 0 and 1: a txid at offset 2 and its
/// sibling at offset 3, both at or above 2 to the power of the level count.
fn levels() -> Vec<Vec<MerklePathLeaf>> {
    vec![vec![
        MerklePathLeaf::new_txid(2, Txid::from_wire_bytes(TXID)),
        MerklePathLeaf::new(3, MerkleHash::from_wire_bytes(SIBLING)),
    ]]
}

#[test]
fn the_constructors_build_a_level_0_offset_outside_the_tree_and_from_binary_refuses_it_1863() {
    let pair = [TXID, SIBLING].concat();
    let root = sha256d(&pair);
    let txid = Txid::from_wire_bytes(TXID);

    let mut written = Vec::new();
    for built in [
        MerklePath::new(100, levels()),
        MerklePath::new_unchecked(100, levels()),
    ] {
        // The constructors' door: the path is built and answers from its leaves.
        let path = built.expect("a constructor builds the path");
        let computed = path.compute_root(Some(txid)).expect("the path answers");
        assert_eq!(*computed.as_wire_bytes(), root);
        written.push(path.to_binary().expect("the writer writes the path"));
    }
    assert_eq!(written[0], written[1]);

    // The reader's door: the same path, in this crate's own bytes, is refused
    // at the offset.
    let refusal = MerklePath::from_binary(&written[0]).expect_err("the reader refuses the offset");
    let words = refusal.to_string();
    assert!(words.contains("invalid BUMP at byte 3"), "{words}");

    // The bound is the tree's: the same pair inside it (offsets 0 and 1) reads.
    let inside = MerklePath::new(
        100,
        vec![vec![
            MerklePathLeaf::new_txid(0, txid),
            MerklePathLeaf::new(1, MerkleHash::from_wire_bytes(SIBLING)),
        ]],
    )
    .expect("a path inside its tree builds");
    let bytes = inside.to_binary().expect("the writer writes the path");
    let read = MerklePath::from_binary(&bytes).expect("the reader reads it");
    let read_root = read.compute_root(Some(txid)).expect("the path answers");
    assert_eq!(*read_root.as_wire_bytes(), root);
}
