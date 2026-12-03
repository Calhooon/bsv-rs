//! [`MerklePath::combine_many`] (#1165), beside `merkle_path.rs` for its
//! line ceiling: the proofs of one block folded into one compound path in a
//! single pass.

use super::merkle_node::MerkleNode;
use super::merkle_path::MerklePath;
use crate::primitives::SeededHashMap;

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
        let mut compound = paths[0].clone();
        if paths.len() == 1 {
            return compound;
        }
        let max_levels = paths.iter().map(|p| p.path.len()).max().unwrap_or(0);
        while compound.path.len() < max_levels {
            compound.path.push(Vec::new());
        }
        let mut index: Vec<SeededHashMap<u64, usize>> = compound
            .path
            .iter()
            .map(|level| {
                let mut at =
                    SeededHashMap::with_capacity_and_hasher(level.len(), Default::default());
                for (i, leaf) in level.iter().enumerate() {
                    at.entry(leaf.offset).or_insert(i);
                }
                at
            })
            .collect();
        for other in &paths[1..] {
            for (h, other_level) in other.path.iter().enumerate() {
                let at = &mut index[h];
                let level = &mut compound.path[h];
                for other_leaf in other_level {
                    match at.get(&other_leaf.offset) {
                        Some(&i) => {
                            // A held hash the other path flags is flagged; a
                            // held duplicate stays one, as `combine_verified`
                            // keeps it.
                            let leaf = &mut level[i];
                            if let (MerkleNode::Hash(hash), true) =
                                (&leaf.node, other_leaf.is_txid())
                            {
                                leaf.node = MerkleNode::Txid(hash.as_txid());
                            }
                        }
                        None => {
                            at.insert(other_leaf.offset, level.len());
                            level.push(other_leaf.clone());
                        }
                    }
                }
            }
        }
        for level in &mut compound.path {
            level.sort_by_key(|l| l.offset);
        }
        compound.trim();
        compound
    }
}
