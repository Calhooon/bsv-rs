//! One path for many transactions of a block, beside `merkle_path.rs` for its
//! line ceiling: built from the block's list ([`MerklePath::from_leaves`],
//! #1843), or the proofs of one block folded into one compound path in a
//! single pass (the crate's own `combine_many_verified`, #1165, for a caller
//! that has checked them), or paths of one block combined to one answer in
//! every order ([`MerklePath::combine_many`], #1843).
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::merkle_node::MerkleNode;
use super::merkle_path::{tree_height_error, MerklePath, MerklePathLeaf, MAX_TREE_HEIGHT};
use super::merkle_path_walk::{PairMemo, RootWalker};
use super::{MerkleHash, Txid};
use crate::block::merkle::to_parents;
use crate::primitives::{to_index, Hash32, SeededHashMap, SeededState};
use crate::{Error, Result};
use std::collections::BTreeMap;

impl MerklePath {
    /// Builds the path that proves the transactions at `positions` of a block, from the
    /// block's transaction ids in block order and internal byte order
    /// ([`Txid::as_wire_bytes`]).
    ///
    /// The path flags each of them as a transaction id, holds each sibling their climbs need and
    /// cannot compute, and marks the copy of an odd last node as a duplicate. The nodes are
    /// those of SV Node's branch (bitcoin-sv@6504a3af `src/consensus/merkle.cpp:284-289`), and
    /// the root is what [`merkle_root`](crate::block::merkle_root) answers for `leaves`. The order
    /// of `positions` and a repeated one change nothing.
    ///
    /// ```
    /// use bsv_rs::block::merkle_root;
    /// use bsv_rs::transaction::{MerklePath, Txid};
    ///
    /// let leaves = [[1; 32], [2; 32], [3; 32]];
    /// let path = MerklePath::from_leaves(100, &leaves, &[2])?;
    /// let root = path.compute_root(Some(Txid::from_wire_bytes(leaves[2])))?;
    /// assert_eq!(*root.as_wire_bytes(), merkle_root(&leaves).root);
    /// # Ok::<(), bsv_rs::Error>(())
    /// ```
    ///
    /// # Errors
    ///
    /// `Error::MerklePathError` for an empty list, for no position, for a position past the
    /// list's last leaf, and for a list whose [`mutated`](crate::block::MerkleRoot::mutated)
    /// flag is set: two positions of such a list can carry one transaction.
    pub fn from_leaves(block_height: u32, leaves: &[Hash32], positions: &[u64]) -> Result<Self> {
        if leaves.is_empty() {
            return Err(refused("Cannot build a path from an empty list of leaves"));
        }
        if positions.is_empty() {
            return Err(refused("Cannot build a path for no position"));
        }
        let mut proven = Vec::with_capacity(positions.len());
        for &offset in positions {
            let held = to_index(offset).ok();
            let Some(at) = held.filter(|&at| at < leaves.len()) else {
                return Err(Error::MerklePathError(format!(
                    "Position {offset} is past the last of {} leaves",
                    leaves.len()
                )));
            };
            proven.push(at);
        }
        proven.sort_unstable();
        proven.dedup();
        // each place of `proven` holds a leaf: it was read above
        let ids = proven.iter().filter_map(|&at| Some((at, leaves.get(at)?)));
        let txid = |(at, id): (usize, &Hash32)| {
            MerklePathLeaf::new_txid(at as u64, Txid::from_wire_bytes(*id))
        };
        let mut level: Vec<MerklePathLeaf> = ids.map(txid).collect();

        // `proven` holds the places of the proven leaves' ancestors on the level `nodes` is.
        let mut nodes = leaves.to_vec();
        let mut path = Vec::new();
        let mut mutated = false;
        while nodes.len() > 1 {
            let siblings = proven.iter().map(|at| at ^ 1);
            let needed = siblings.filter(|at| proven.binary_search(at).is_err());
            level.extend(needed.map(|at| match nodes.get(at) {
                Some(node) => MerklePathLeaf::new(at as u64, MerkleHash::from_wire_bytes(*node)),
                None => MerklePathLeaf::new_duplicate(at as u64),
            }));
            level.sort_unstable_by_key(|leaf| leaf.offset);
            path.push(std::mem::take(&mut level));
            mutated |= to_parents(&mut nodes);
            for at in &mut proven {
                *at >>= 1;
            }
            proven.dedup();
        }
        if mutated {
            return Err(refused("Cannot build a path from a mutated list of leaves"));
        }
        if path.is_empty() {
            // a block of one transaction: its id is the root
            path.push(level);
        }
        Ok(Self { block_height, path })
    }

    /// Combines paths of one block into one path that proves every transaction
    /// they flag, or refuses the group. The answer does not depend on the order
    /// of `paths`: the verdict is one, and so are the bytes of an `Ok`.
    ///
    /// The result holds each node the paths hold, once, a transaction id
    /// flagged where any path flags it, and is trimmed as
    /// [`trim`](Self::trim) trims. For paths that agree wherever they meet
    /// these are the bytes of a fold of [`combine`](Self::combine) over them.
    ///
    /// ```
    /// use bsv_rs::transaction::MerklePath;
    ///
    /// let leaves = [[1; 32], [2; 32], [3; 32], [4; 32]];
    /// let one = |at| MerklePath::from_leaves(100, &leaves, &[at]);
    /// let both = MerklePath::combine_many(&[one(0)?, one(3)?])?;
    /// assert_eq!(both.txids().len(), 2);
    /// assert_eq!(
    ///     both.to_binary()?,
    ///     MerklePath::from_leaves(100, &leaves, &[0, 3])?.to_binary()?
    /// );
    /// assert_eq!(
    ///     MerklePath::combine_many(&[one(3)?, one(0)?])?.to_binary()?,
    ///     both.to_binary()?
    /// );
    /// assert!(MerklePath::combine_many(&[]).is_err());
    /// # Ok::<(), bsv_rs::Error>(())
    /// ```
    ///
    /// # Errors
    ///
    /// `Error::MerklePathError`, judged in this order, each for the whole group
    /// before the next: for no path; for a path of more than 64 levels; for
    /// paths of different block heights; for paths of different level counts
    /// (all four before any path is hashed); for a path whose root does not
    /// compute; for paths of different roots; for paths that disagree at an
    /// offset of one level (unequal 32 bytes, or a duplicate marker against a
    /// hash; a flag against the same bytes is no disagreement); and for a
    /// result that would not prove every transaction they flag: one in which
    /// a level-0 hash does not climb to the paths' root, and one that
    /// [`compute_root`](Self::compute_root) refuses for a transaction an input
    /// flags, in that refusal's own words. An `Ok` is a result
    /// `compute_root(Some(txid))` accepts for every such transaction, by the
    /// same refusals.
    pub fn combine_many(paths: &[Self]) -> Result<Self> {
        let Some(head) = paths.first() else {
            return Err(refused("Cannot combine an empty list of paths"));
        };
        let tallest = paths.iter().map(|p| p.path.len()).max().unwrap_or(0);
        if tallest > MAX_TREE_HEIGHT {
            return Err(tree_height_error(tallest));
        }
        if paths.iter().any(|p| p.block_height != head.block_height) {
            return Err(refused("Cannot combine paths with different block heights"));
        }
        if paths.iter().any(|p| p.path.len() != tallest) {
            return Err(refused("Cannot combine paths of different level counts"));
        }
        // the paths of one block share the nodes near its root: each is hashed once
        let mut pairs = PairMemo::default();
        let mut root = None;
        let mut one_root = true;
        for path in paths {
            let Ok(computed) = path.compute_root_in(None, Some(&mut pairs)) else {
                return Err(refused("Cannot combine a path whose root does not compute"));
            };
            one_root &= *root.get_or_insert(computed) == computed;
        }
        if !one_root {
            return Err(refused("Cannot combine paths with different roots"));
        }
        // Each level as a set keyed by offset: what it holds, and so what is
        // answered, is the same whichever path is read first.
        let mut levels = vec![BTreeMap::new(); tallest];
        for path in paths {
            for (level, leaves) in levels.iter_mut().zip(&path.path) {
                for leaf in leaves {
                    let held = level.entry(leaf.offset).or_insert_with(|| leaf.clone());
                    if held.hash() != leaf.hash() {
                        return Err(refused("Cannot combine paths that disagree at an offset"));
                    }
                    if leaf.is_txid() {
                        held.node = leaf.node.clone();
                    }
                }
            }
        }
        let path = levels.into_iter().map(|l| l.into_values().collect());
        let mut combined = Self {
            block_height: head.block_height,
            path: path.collect(),
        };
        combined.trim();
        // Level 0 keeps every transaction id a path flags, at its offset (the
        // union holds it and a trim drops no flagged leaf), so the result
        // proves them all where the climbs below answer the paths' root.
        if climbed_root(&combined.path)? != root {
            return Err(refused(
                "Cannot combine paths into one that does not climb to their root",
            ));
        }
        Ok(combined)
    }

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
    /// take them; the public [`combine_many`](Self::combine_many) trusts its
    /// caller with neither and does not fold through this. For paths whose leaves at one offset carry one hash and whose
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
    pub(crate) fn combine_many_verified(paths: &[Self]) -> Self {
        debug_assert!(
            !paths.is_empty(),
            "combine_many_verified needs at least one path (its callers pass a block's proofs, never none)"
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

/// The one root every level-0 hash of `path` climbs to from its own offset, in
/// one walk that finds or computes each node once; none where a climb lacks a
/// node, where two climbs differ, and where level 0 holds no hash.
///
/// Each climbs as `compute_root(Some(txid))` climbs a transaction, through the
/// same [`RootWalker::root_from`] with its checks set, so a climb that stops
/// where it meets an earlier one meets one that was checked. A refusal of such
/// a climb alone (the plain climb from the same leaf answers) is returned as
/// it is: it is `compute_root`'s own. An unflagged hash a trim left stands
/// beside a flagged one and climbs the same steps, or stands with no leaf
/// beside it, in a path built by hand (a trim drops an unflagged hash only
/// where the leaf beside it is held and unflagged): that one lacks a node, so
/// its group is refused, as `combine_many`'s `# Errors` say of a level-0 hash
/// that does not climb, though `compute_root` accepts the result for every
/// flag and a fold of `combine` answers it. Where `compute_root` climbs from an
/// earlier leaf of the same bytes, that leaf has climbed here too.
fn climbed_root(path: &[Vec<MerklePathLeaf>]) -> Result<Option<MerkleHash>> {
    let mut walker = RootWalker::shared(path);
    let mut root = None;
    for leaf in path.first().map_or(&[][..], Vec::as_slice) {
        let Some(txid) = leaf.hash().map(MerkleHash::as_txid) else {
            continue;
        };
        let climbed = match walker.root_from(txid, leaf.offset, true) {
            Ok(climbed) => climbed,
            Err(refusal) if walker.root_from(txid, leaf.offset, false).is_ok() => {
                return Err(refusal)
            }
            Err(_) => return Ok(None),
        };
        if *root.get_or_insert(climbed) != climbed {
            return Ok(None);
        }
    }
    Ok(root)
}

/// A refusal of a door above, in words that name no input.
fn refused(why: &str) -> Error {
    Error::MerklePathError(why.to_string())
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
