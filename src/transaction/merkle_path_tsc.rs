//! `MerklePath::from_tsc_proof`: a merkle path from a TSC proof (the form a
//! node or a service answers: the transaction's index in its block, one node
//! per level from the leaf up, `*` for a node that duplicates its sibling),
//! as the reference's `convertProofToMerklePath` builds one
//! (`ts-stack@57c5f130`
//! `packages/wallet/wallet-toolbox/src/utility/tscProofToMerklePath.ts:10-79`,
//! the same at the head of its `main` on 2026-12-01), so no caller builds a
//! leaf by hand (#101).
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::merkle_path::{MerkleHash, MerklePath, MerklePathLeaf};
use super::Txid;
use crate::{Error, Result};

/// The largest height and index the reference takes (`0x7fffffff`, `:19`, `:22`).
const MAX_TSC_FIELD: u64 = 0x7fff_ffff;

/// The most levels a TSC proof carries in the reference (`:25`).
const MAX_TSC_LEVELS: usize = 32;

fn refused(words: impl Into<String>) -> Error {
    Error::MerklePathError(words.into())
}

impl MerklePath {
    /// Builds the merkle path a TSC proof states for `txid`: the
    /// transaction at `index` of the block at `height`, `nodes[i]` the node
    /// beside it at level `i` (64 hex digits of either case, the display
    /// order of a txid, or `*` for a node that duplicates its sibling).
    ///
    /// The reference's `convertProofToMerklePath` (`ts-stack@57c5f130`
    /// `wallet-toolbox/src/utility/tscProofToMerklePath.ts:10-79`), check for
    /// check and in its order and words, each refusal an
    /// [`Error::MerklePathError`]:
    ///
    /// 1. a height past `0x7fffffff`: `TSC proof height is invalid.`;
    /// 2. an index past `0x7fffffff`: `TSC proof index is invalid.`;
    /// 3. no node, or more than 32: `TSC proof nodes must contain between 1
    ///    and 32 levels.`;
    /// 4. with fewer than 31 nodes, an index at or past `2^nodes`:
    ///    `TSC proof index exceeds its tree height.` (from 31 nodes no index
    ///    the check before it takes reaches `2^nodes`);
    /// 5. a node that is neither `*` nor 64 hex digits: `TSC proof node <level>
    ///    is invalid.`.
    ///
    /// At each level the node is the leaf beside the working position (the
    /// position with its low bit flipped), a [`MerkleNode::Duplicate`] for
    /// `*`, and at level 0 also where the node is the txid itself (a block's
    /// last transaction paired with itself), else a [`MerkleNode::Hash`];
    /// level 0 also holds the txid at `index`, a [`MerkleNode::Txid`]; each
    /// level's leaves are in offset order, as the readers hold them. The
    /// path is then judged by [`new`](Self::new), as the reference hands it
    /// to its `MerklePath` constructor (`:78`); a duplicate at a left
    /// position is paired with the working hash, as the reference's walk
    /// pairs it (`MerklePath.ts:60`).
    ///
    /// The path's root is the proof's own, checked against no block: a
    /// proof no block could give (a `*` at a left position) is built as
    /// the reference builds it. [`MerklePath::verify`] against a chain
    /// tracker is the caller's step before the path is read as a proof.
    ///
    /// The reference takes the block's height in place of the proof's
    /// `target` (a block hash or header), as this door does: the target is
    /// the caller's to resolve to a height before the path is built.
    ///
    /// ```
    /// use bsv_rs::transaction::{MerklePath, Txid};
    ///
    /// let txid: Txid = "11".repeat(32).parse()?;
    /// let sibling = "22".repeat(32);
    /// let path = MerklePath::from_tsc_proof(txid, 1, &[sibling.as_str(), "*"], 800_000)?;
    /// assert!(path.contains(txid));
    /// assert_eq!(path.path.len(), 2);
    /// # Ok::<(), bsv_rs::Error>(())
    /// ```
    ///
    /// [`MerkleNode::Duplicate`]: super::MerkleNode::Duplicate
    /// [`MerkleNode::Hash`]: super::MerkleNode::Hash
    /// [`MerkleNode::Txid`]: super::MerkleNode::Txid
    ///
    /// # Errors
    ///
    /// `Error::MerklePathError`, in the reference's words, for a height or an
    /// index above `0x7fffffff`, for no node or more than 32, for an index the
    /// tree's height cannot hold, and for a node that is neither `*` nor 64 hex
    /// digits; then what [`MerklePath::new`] refuses of the path built.
    pub fn from_tsc_proof<S: AsRef<str>>(
        txid: Txid,
        index: u64,
        nodes: &[S],
        height: u32,
    ) -> Result<Self> {
        if u64::from(height) > MAX_TSC_FIELD {
            return Err(refused("TSC proof height is invalid."));
        }
        if index > MAX_TSC_FIELD {
            return Err(refused("TSC proof index is invalid."));
        }
        if nodes.is_empty() || nodes.len() > MAX_TSC_LEVELS {
            return Err(refused(
                "TSC proof nodes must contain between 1 and 32 levels.",
            ));
        }
        // The reference skips this check from 31 nodes (`:36`); an index is at
        // most 0x7fffffff here, below 2^31, so the check never refuses there and
        // is made at every length (a u64 shift by at most 32).
        if index >= 1u64 << nodes.len() {
            return Err(refused("TSC proof index exceeds its tree height."));
        }
        let mut path: Vec<Vec<MerklePathLeaf>> = Vec::with_capacity(nodes.len());
        let mut position = index;
        for (level, node) in nodes.iter().enumerate() {
            let text = node.as_ref();
            let sibling_offset = position ^ 1;
            let sibling = if text == "*" {
                MerklePathLeaf::new_duplicate(sibling_offset)
            } else {
                let hash = MerkleHash::from_hex(text)
                    .map_err(|_| refused(format!("TSC proof node {level} is invalid.")))?;
                if level == 0 && hash.as_wire_bytes() == txid.as_wire_bytes() {
                    MerklePathLeaf::new_duplicate(sibling_offset)
                } else {
                    MerklePathLeaf::new(sibling_offset, hash)
                }
            };
            let leaves = if level == 0 {
                let own = MerklePathLeaf::new_txid(index, txid);
                if index % 2 == 1 {
                    vec![sibling, own]
                } else {
                    vec![own, sibling]
                }
            } else {
                vec![sibling]
            };
            path.push(leaves);
            position /= 2;
        }
        MerklePath::new(height, path)
    }
}
