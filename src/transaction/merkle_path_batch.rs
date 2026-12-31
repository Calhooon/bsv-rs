//! One path for many transactions of a block, beside `merkle_path.rs` for its
//! line ceiling: built from the block's list ([`MerklePath::from_leaves`],
//! #1843), or the proofs of one block folded into one compound path in a
//! single pass (the crate's own `combine_many_verified`, #1165, for a caller
//! that has checked them), or paths of one block combined to one answer in
//! every order ([`MerklePath::combine_many`], #1843).
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::merkle_node::MerkleNode;
use super::merkle_path::{tree_height_error, MerklePath, MerklePathLeaf, MAX_TREE_HEIGHT};
use super::merkle_path_walk::{hash_pair, PairMemo, RootWalker};
use super::{MerkleHash, Txid};
use crate::block::merkle::to_parents;
use crate::primitives::{to_index, Hash32, SeededHashMap, SeededHashSet, SeededState};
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
    /// [`trim`](Self::trim) trims. Each node above level 0 that a transaction's
    /// climb or a kept marker reads and that no path holds, where the paths give
    /// the nodes below it instead, is held too, so the proofs of one
    /// block unite. Two forms of one node agree: a duplicate
    /// marker at an odd offset and the bytes of the node on its left, the
    /// padding of an odd level. Where no path holds or computes that left node,
    /// as after a [`trim`](Self::trim), the bytes are that node's where they
    /// climb to the paths' root. The marker is kept; on level 0 only where a path
    /// flags the transaction on its left beside it, or flags those bytes, a flag
    /// that goes to that transaction. One path given again and again is itself.
    ///
    /// For true proofs of one block these are the bytes of a fold of
    /// [`combine`](Self::combine) over them, in any order, with two exceptions
    /// among three proofs or more, for a fold trims at each step:
    ///
    /// - One proof holds a marker and another that node's bytes. A fold refuses
    ///   where it meets the two before the proof that shows them one node, or
    ///   after a step dropped the nodes that showed it; this call reads every
    ///   proof at once.
    /// - One proof holds a marker on level 0 without the leaf beside it, and
    ///   another that leaf in a pair no proof flags. A fold keeps the marker where
    ///   a step before it dropped the pair; this call drops it in every order.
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
    /// offset of one level (unequal 32 bytes, or a duplicate marker against
    /// bytes that are not its left node's, or that no left node gives and that
    /// do not climb to the root, or at an even offset; a flag
    /// against the same bytes is no disagreement); and for a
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
        let mut roots = Vec::with_capacity(paths.len());
        for path in paths {
            let Ok(computed) = path.compute_root_in(None, Some(&mut pairs)) else {
                return Err(refused("Cannot combine a path whose root does not compute"));
            };
            roots.push(computed);
        }
        match roots.split_first() {
            Some((root, rest)) if rest.iter().all(|other| other == root) => {
                let combined = united(&paths.iter().collect::<Vec<_>>(), *root)?;
                climbs_to(&combined, *root)?;
                Ok(combined)
            }
            _ => Err(refused("Cannot combine paths with different roots")),
        }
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
/// flag. Where `compute_root` climbs from an
/// earlier leaf of the same bytes, that leaf has climbed here too.
pub(in crate::transaction) fn climbed_root(
    path: &[Vec<MerklePathLeaf>],
) -> Result<Option<MerkleHash>> {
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

/// The one union behind [`combine`](MerklePath::combine), `Beef::merge_bump` and
/// [`combine_many`](MerklePath::combine_many): the nodes of paths of one block and one `root`,
/// trimmed (#1863). The answer is one in every order of `paths`: each level is a set keyed by
/// offset, and every rule reads the set.
///
/// - Equal bytes agree, and a transaction id flag on either is kept.
/// - A duplicate marker at an odd offset says its node equals the one on its left: the padding of
///   an odd level, where no transaction stands (SV Node v1.2.3 `src/consensus/merkle.cpp:122-130`,
///   `:269-270`). It is one node with bytes equal to that left node, as the union holds or
///   computes it, or, where it does neither, as its climb to `root` proves it
///   ([`left_nodes_proved`]), and as the trimmed result reads it. The marker is kept; on level 0 [`pad`] says
///   which form stands, and a transaction id flag goes to the left node, where the transaction is.
/// - Anything else is a disagreement: one of the paths at least is wrong.
///
/// The union is trimmed by [`trimmed_union`].
///
/// Each door asks [`climbs_to`] of the answer.
pub(super) fn united(paths: &[&MerklePath], root: MerkleHash) -> Result<MerklePath> {
    let disagree = || refused("Cannot combine paths that disagree at an offset");
    let tallest = paths.iter().map(|p| p.path.len()).max().unwrap_or(0);
    let mut levels = vec![BTreeMap::<u64, MerklePathLeaf>::new(); tallest];
    // the leaves with bytes that met a marker, each with its level
    let mut padding: Vec<(usize, MerklePathLeaf)> = Vec::new();
    for path in paths {
        for (h, (level, leaves)) in levels.iter_mut().zip(&path.path).enumerate() {
            for leaf in leaves {
                let held = level.entry(leaf.offset).or_insert_with(|| leaf.clone());
                match (held.hash(), leaf.hash()) {
                    (a, b) if a == b => {
                        if leaf.is_txid() {
                            held.node = leaf.node.clone();
                        }
                    }
                    (None, _) => padding.push((h, leaf.clone())),
                    (_, None) => padding.push((h, std::mem::replace(held, leaf.clone()))),
                    _ => return Err(disagree()),
                }
            }
        }
    }
    let path = levels.into_iter().map(|l| l.into_values().collect());
    let mut united = MerklePath {
        block_height: paths.first().map_or(0, |p| p.block_height),
        path: path.collect(),
    };
    let Some(proved) = left_nodes_proved(&united.path, &padding, root) else {
        return Err(disagree());
    };
    put(&mut united.path, proved);
    if padding.iter().any(|(_, leaf)| leaf.offset % 2 == 0)
        || !reads_as_the_left_node(&united.path, &padding, false)
    {
        return Err(disagree());
    }
    let itself = one_path_again(paths.iter().copied());
    if let Some(level) = united.path.first_mut().filter(|_| !itself) {
        pad(level, paths, &padding);
    }
    let united = trimmed_union(united, itself);
    // A trim drops a held node that the level below computes. Where the two differ, a marker
    // would now copy other bytes than the ones it stands for, and a marker dropped with it
    // would have hidden that its own node is another.
    if !reads_as_the_left_node(&united.path, &padding, true) {
        return Err(disagree());
    }
    Ok(united)
}

/// Gives each padding of `level`, the level 0 of the union of `paths`, its one form. A copy of
/// the transaction on its left that a path flags is a marker, and the flag goes to that
/// transaction. A marker that met bytes (`padding`) stands where a path that holds it flags the
/// transaction on its left; elsewhere the bytes stand, for a merge of that path alone would drop
/// the marker with the pair it closes, and the answer would follow the order of the merges.
fn pad(level: &mut [MerklePathLeaf], paths: &[&MerklePath], padding: &[(usize, MerklePathLeaf)]) {
    let met = || {
        padding
            .iter()
            .filter(|(h, _)| *h == 0)
            .map(|(_, leaf)| leaf)
    };
    let mut stands = SeededHashSet::<u64>::default();
    if met().next().is_some() {
        for path in paths {
            let leaves = || path.path.iter().take(1).flatten();
            let markers = leaves().filter(|leaf| leaf.is_duplicate());
            let markers: SeededHashSet<u64> = markers.map(|leaf| leaf.offset).collect();
            let flags = leaves().filter(|leaf| leaf.is_txid());
            stands.extend(
                flags
                    .map(|leaf| leaf.offset ^ 1)
                    .filter(|at| markers.contains(at)),
            );
        }
    }
    for leaf in met().filter(|leaf| leaf.is_txid() || !stands.contains(&leaf.offset)) {
        let held = level.binary_search_by_key(&leaf.offset, |l| l.offset);
        if let Some(held) = held.ok().and_then(|i| level.get_mut(i)) {
            if !held.is_txid() {
                held.node = leaf.node.clone();
            }
        }
    }
    for pair in 1..level.len() {
        if let Some([left, copy]) = level.get_mut(pair - 1..=pair) {
            let padding = copy.offset % 2 == 1 && left.offset == copy.offset ^ 1;
            if padding && copy.is_txid() && left.hash() == copy.hash() {
                left.node = std::mem::replace(&mut copy.node, MerkleNode::Duplicate);
            }
        }
    }
}

/// The union of two paths that each compute `root`, for the doors that take two. One that flags
/// no transaction proves none, and is answered as it is: a trim can leave it no level-0 leaf.
pub(super) fn united_pair(
    one: &MerklePath,
    other: &MerklePath,
    root: MerkleHash,
) -> Result<MerklePath> {
    let union = united(&[one, other], root)?;
    let mut leaves = union.path.iter().take(1).flatten();
    if leaves.any(MerklePathLeaf::is_txid) {
        climbs_to(&union, root)?;
    }
    Ok(union)
}

/// Refuses a `union` in which a level-0 hash does not climb to `root`. Level 0 keeps every
/// transaction id a united path flags, at its offset or its padding's left one (a trim drops no
/// flagged leaf), so a union not refused proves them all.
fn climbs_to(union: &MerklePath, root: MerkleHash) -> Result<()> {
    if climbed_root(&union.path)? == Some(root) {
        return Ok(());
    }
    Err(refused(
        "Cannot combine paths into one that does not climb to their root",
    ))
}

/// The union `path`, each level sorted and each offset held once, trimmed as
/// [`trim`](MerklePath::trim) trims, with each node [`nodes_read_from_below`] names given in its
/// own place: the last step of every merge, so paths that agree and prove what they flag unite
/// into one that does, and into the same one whether they are merged at once or one at a time.
/// One path given again and again (`itself`) that computes such a node is itself.
fn trimmed_union(mut union: MerklePath, itself: bool) -> MerklePath {
    let read = nodes_read_from_below(&union.path);
    if read.is_empty() || !itself {
        let given = given(&union.path, read);
        union.trim();
        put(&mut union.path, given);
    }
    union
}

/// Puts each leaf of `leaves`, given with its level, into `path`, whose levels are sorted by offset
/// and stay so; a leaf at an offset its level holds already is left out. Each level is written once
/// however many leaves it takes: an insert a leaf would move the rest of the level each time.
fn put(path: &mut [Vec<MerklePathLeaf>], mut leaves: Vec<(usize, MerklePathLeaf)>) {
    leaves.sort_by_key(|(height, leaf)| (*height, leaf.offset));
    for run in leaves.chunk_by(|(one, _), (next, _)| one == next) {
        let level = run.first().and_then(|(height, _)| path.get_mut(*height));
        let Some(level) = level else { continue };
        level.extend(run.iter().map(|(_, leaf)| leaf.clone()));
        #[cfg(test)]
        LEAVES_WRITTEN.with(|n| n.set(n.get() + level.len() as u64));
        // two sorted runs, which a stable sort merges, the held leaf ahead at one offset
        level.sort_by_key(|leaf| leaf.offset);
        level.dedup_by_key(|leaf| leaf.offset);
    }
}

#[cfg(test)]
thread_local! {
    /// The leaves [`put`] wrote on this thread, those of each level it wrote counted whole: a count
    /// of work that is no clock, read by the tests that hold a merge linear.
    pub(super) static LEAVES_WRITTEN: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Whether every path of `paths` is the first one again.
fn one_path_again<'a>(mut paths: impl Iterator<Item = &'a MerklePath>) -> bool {
    paths
        .next()
        .is_some_and(|first| paths.all(|path| path.path == first.path))
}

/// The nodes above level 0, each by its level and offset, that `path` reads from the level below
/// and does not store: beside a climb of a transaction it flags, and on the left of a duplicate
/// marker, whose bytes they are. A trim that drops an unflagged pair under one would lose the
/// proof, or the bytes the marker stands for, and a reader of the BUMP computes none but from
/// level 0 (#1863). None where nothing is flagged. Linear in the leaves and the nodes the climbs
/// pass, but for a sort.
pub(in crate::transaction) fn nodes_read_from_below(
    path: &[Vec<MerklePathLeaf>],
) -> Vec<(usize, u64)> {
    let flags = path.iter().take(1).flatten().filter(|leaf| leaf.is_txid());
    let mut climbs: Vec<u64> = flags.map(|leaf| leaf.offset).collect();
    if climbs.is_empty() {
        return Vec::new();
    }
    climbs.sort_unstable();
    let mut read = Vec::new();
    for (height, level) in path.iter().enumerate().skip(1) {
        for offset in &mut climbs {
            *offset >>= 1;
        }
        climbs.dedup();
        let mut held: Vec<u64> = level.iter().map(|leaf| leaf.offset).collect();
        held.sort_unstable();
        let passed = |at: u64| climbs.binary_search(&at).is_ok();
        let markers = level.iter().filter(|leaf| leaf.is_duplicate());
        let markers = markers.map(|leaf| leaf.offset);
        let markers = markers.filter(|&at| at % 2 == 1 && !passed(at));
        let beside = climbs.iter().copied().chain(markers).map(|at| at ^ 1);
        let unstored = beside.filter(|&at| !passed(at) && held.binary_search(&at).is_err());
        read.extend(unstored.map(|at| (height, at)));
    }
    read
}

/// The leaf of each node of `read` that `path` computes; one it cannot is left to [`climbs_to`],
/// which refuses the climb that reads it.
fn given(path: &[Vec<MerklePathLeaf>], read: Vec<(usize, u64)>) -> Vec<(usize, MerklePathLeaf)> {
    if read.is_empty() {
        return Vec::new();
    }
    let mut walker = RootWalker::new(path);
    let leaf = |(height, offset): (usize, u64)| {
        let node = walker.sibling(height, (height, offset ^ 1)).ok()??;
        Some((height, MerklePathLeaf::new(offset, node)))
    };
    read.into_iter().filter_map(leaf).collect()
}

/// The node on the left of each leaf of `padding` that `path` neither holds nor computes: that
/// leaf's bytes, where they climb to `root`. A trim drops an unflagged pair, and with it the node a
/// kept marker copies; the root commits to that node still. A node above that `path` gives does not
/// by itself: no climb need read it, so it can be false. None where a leaf's bytes do not climb: the
/// marker and the bytes disagree.
///
/// Linear in the leaves and the nodes the climbs pass: each node is passed once.
fn left_nodes_proved(
    path: &[Vec<MerklePathLeaf>],
    padding: &[(usize, MerklePathLeaf)],
    root: MerkleHash,
) -> Option<Vec<(usize, MerklePathLeaf)>> {
    let mut proved = Vec::new();
    if padding.is_empty() {
        return Some(proved);
    }
    let mut walker = RootWalker::new(path);
    let mut passed = SeededHashMap::default();
    for (height, leaf) in padding.iter().filter(|(_, leaf)| leaf.offset % 2 == 1) {
        let Some(own) = leaf.hash() else { continue };
        let left = leaf.offset ^ 1;
        if walker.sibling(*height, (*height, leaf.offset)).is_err() {
            if !climbs_from(
                &mut walker,
                &mut passed,
                path.len(),
                (*height, left),
                own,
                root,
            ) {
                return None;
            }
            proved.push((*height, MerklePathLeaf::new(left, own)));
        }
    }
    Some(proved)
}

/// Whether `node`, put at its level and offset `at`, climbs to `root` through the walker's path, of
/// `levels` levels, and is each node the path holds or computes on the way. `passed` holds the nodes
/// of the climbs before it, each of which reached the root: a climb that meets one ends there.
fn climbs_from(
    walker: &mut RootWalker<'_>,
    passed: &mut SeededHashMap<(usize, u64), MerkleHash>,
    levels: usize,
    at: (usize, u64),
    mut node: MerkleHash,
    root: MerkleHash,
) -> bool {
    let (from, mut offset) = at;
    for height in from..levels {
        let given = walker.sibling(height, (height, offset ^ 1));
        if given.is_ok_and(|given| given != Some(node)) {
            return false;
        }
        if let Some(met) = passed.insert((height, offset), node) {
            return met == node;
        }
        node = match (walker.sibling(height, (height, offset)), offset % 2) {
            (Ok(None), 0) => hash_pair(node, node),
            (Ok(Some(right)), 0) => hash_pair(node, right),
            (Ok(Some(left)), _) => hash_pair(left, node),
            (Ok(None) | Err(_), _) => return false,
        };
        offset >>= 1;
    }
    offset == 0 && node == root
}

/// Whether the node on the left of each leaf of `padding` (its level, a leaf at an odd offset),
/// held in `path` or computed from the level below, is that leaf's bytes. Once `trimmed`, both
/// nodes of the pair are asked, and one that `path` no longer reads says nothing: no climb reads
/// it either. One walker: each node is found or computed once.
fn reads_as_the_left_node(
    path: &[Vec<MerklePathLeaf>],
    padding: &[(usize, MerklePathLeaf)],
    trimmed: bool,
) -> bool {
    if padding.is_empty() {
        return true;
    }
    let mut walker = RootWalker::new(path);
    padding.iter().all(|(h, leaf)| {
        let left = walker.sibling(*h, (*h, leaf.offset));
        if !trimmed {
            return left.is_ok_and(|left| left == leaf.hash());
        }
        // `Ok(None)` is the marker itself, kept
        let own = walker.sibling(*h, (*h, leaf.offset ^ 1));
        let mut nodes = [left, own].into_iter().flatten().flatten();
        nodes.all(|node| Some(node) == leaf.hash())
    })
}

/// A refusal of a door above, in words that name no input.
fn refused(why: &str) -> Error {
    Error::MerklePathError(why.to_string())
}

/// Each offset of `level` to the slot of its earliest leaf, with room for
/// `more` offsets beside them, so a union looks an offset up in constant time.
fn slots(level: &[MerklePathLeaf], more: usize) -> SeededHashMap<u64, usize> {
    let mut at =
        SeededHashMap::with_capacity_and_hasher(level.len() + more, SeededState::default());
    for (i, leaf) in level.iter().enumerate() {
        at.entry(leaf.offset).or_insert(i);
    }
    at
}

/// Unites `other_level` into `level`, whose slots `at` holds: the earliest leaf
/// at an offset keeps its place and its hash, with the txid flag OR-ed (a
/// held hash the other path flags is flagged; a held duplicate has no bytes to
/// flag, and [`combine_many_verified`](MerklePath::combine_many_verified)'s
/// callers pass no group that holds one against bytes), and a leaf at a new
/// offset is appended, its slot recorded. The slots stay valid: leaves are only pushed.
fn unite(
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
