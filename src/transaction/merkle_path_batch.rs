//! [`MerklePath::combine_many`] (#1165), beside `merkle_path.rs` for its
//! line ceiling: the proofs of one block folded into one compound path in a
//! single pass.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::merkle_node::MerkleNode;
use super::merkle_path::{MerklePath, MerklePathLeaf};
use crate::primitives::{SeededHashMap, SeededState};

impl MerklePath {
    /// Folds many paths of one block into one compound path in a single pass,
    /// the batch "merge the proofs of one block" step (root rule 11;
    /// `Beef::merge_bump` folds one proof at a time): every
    /// leaf unioned by offset (the first node at an offset kept, a held hash
    /// another path flags as a txid flagged, as [`combine_verified`](Self::combine_verified) does), each level
    /// indexed by offset once and reused across the paths, then sorted once and
    /// trimmed once. Linear in the total leaf count, where folding `combine`
    /// over the paths one at a time re-sorts and re-trims the whole growing
    /// compound each step and is quadratic in the count.
    ///
    /// The caller passes paths of the same block height and computed root (so
    /// the root is not recomputed here), in the order a fold of `combine` would
    /// take them. For paths whose leaves at one offset carry one hash and whose
    /// every level-0 hash climbs to the one root (what `Beef`'s
    /// `one_pass_is_exact` asks before either door calls this), the result is
    /// byte-for-byte that fold: a node a step would drop as redundant is
    /// redundant given any superset of txids, and every path carries the nodes
    /// its own txid needs, so the final leaf set does not depend on the merge
    /// order (pinned by a differential against the per-path fold over seeded
    /// block trees, `merkle_path_batch_tests.rs`). A group of one path is
    /// returned as it stands, as a fold with nothing to combine leaves it
    /// (untrimmed).
    ///
    /// # Panics
    ///
    /// Panics if `paths` is empty.
    pub(crate) fn combine_many(paths: &[MerklePath]) -> MerklePath {
        debug_assert!(
            !paths.is_empty(),
            "combine_many needs at least one path (its callers pass a block's proofs, never none)"
        );
        #[allow(
            clippy::indexing_slicing,
            reason = "its callers pass a block's proofs, never none, as its `# Panics` says"
        )]
        let (head, rest) = (&paths[0], &paths[1..]);
        let mut compound = head.clone();
        if rest.is_empty() {
            return compound;
        }
        let max_levels = paths.iter().map(|p| p.path.len()).max().unwrap_or(0);
        while compound.path.len() < max_levels {
            compound.path.push(Vec::new());
        }
        let mut index: Vec<SeededHashMap<u64, usize>> =
            compound.path.iter().map(|level| slots(level, 0)).collect();
        for other in rest {
            let levels = index.iter_mut().zip(compound.path.iter_mut());
            for ((at, level), other_level) in levels.zip(&other.path) {
                unite(level, at, other_level);
            }
        }
        for level in &mut compound.path {
            level.sort_by_key(|l| l.offset);
        }
        compound.trim();
        compound
    }
}

/// Each offset of `level` to the slot of its earliest leaf, with room for
/// `more` offsets beside them, so a union looks an offset up in constant time.
pub(super) fn slots(level: &[MerklePathLeaf], more: usize) -> SeededHashMap<u64, usize> {
    let mut at =
        SeededHashMap::with_capacity_and_hasher(level.len() + more, SeededState::default());
    for (i, leaf) in level.iter().enumerate() {
        at.entry(leaf.offset).or_insert(i);
    }
    at
}

/// Unites `other_level` into `level`, whose slots `at` holds: the earliest leaf
/// at an offset keeps its place and its hash, with the txid flag OR-ed (a
/// held hash the other path flags is flagged; a held duplicate stays one, as
/// it holds no bytes to flag and the roots agree, so the other's txid is its
/// sibling's and level 0 still holds it), and a leaf at a new offset is
/// appended, its slot recorded. The slots stay valid: leaves are only pushed.
pub(super) fn unite(
    level: &mut Vec<MerklePathLeaf>,
    at: &mut SeededHashMap<u64, usize>,
    other_level: &[MerklePathLeaf],
) {
    for other_leaf in other_level {
        let held = at.get(&other_leaf.offset).copied();
        if let Some(leaf) = held.and_then(|i| level.get_mut(i)) {
            if let (MerkleNode::Hash(hash), true) = (&leaf.node, other_leaf.is_txid()) {
                leaf.node = MerkleNode::Txid(hash.as_txid());
            }
        } else {
            at.insert(other_leaf.offset, level.len());
            level.push(other_leaf.clone());
        }
    }
}
