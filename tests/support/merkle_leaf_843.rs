//! A recorded BUMP leaf (an offset, a hash text, a txid flag, a duplicate
//! flag: the reference's object) as this crate holds one since #843, where a
//! leaf is an offset and one `MerkleNode`. Shared by the tests that replay a
//! recording of leaves.
#![allow(dead_code)] // each includer reads its own part

use bsv_rs::transaction::MerklePathLeaf;

/// The recorded leaf, or `None` for a state a `MerklePathLeaf` cannot hold
/// (#843): no hash and no duplicate flag, a hash that is not 64 hex digits,
/// a duplicate that carries a hash, a duplicate flagged as a txid.
pub(crate) fn typed_leaf(
    offset: u64,
    hash: Option<&str>,
    txid: bool,
    duplicate: bool,
) -> Option<MerklePathLeaf> {
    match (hash, txid, duplicate) {
        (None, false, true) => Some(MerklePathLeaf::new_duplicate(offset)),
        (Some(hash), true, false) => Some(MerklePathLeaf::new_txid(offset, hash.parse().ok()?)),
        (Some(hash), false, false) => Some(MerklePathLeaf::new(offset, hash.parse().ok()?)),
        _ => None,
    }
}

/// [`typed_leaf`] for a recording every leaf of which is one of the three
/// forms a flag byte writes.
pub(crate) fn leaf(offset: u64, hash: Option<&str>, txid: bool, duplicate: bool) -> MerklePathLeaf {
    typed_leaf(offset, hash, txid, duplicate).unwrap_or_else(|| {
        panic!("a leaf no flag byte writes: offset {offset}, hash {hash:?}, txid {txid}, duplicate {duplicate}")
    })
}
