//! The one-pass fold of a block's proofs (#1165): [`Beef::merge_beefs`], the
//! batch form of a loop of [`Beef::merge_beef`], and the test both it and
//! `Transaction::to_beef` ask before they fold a block's proofs in one pass
//! ([`one_pass_is_exact`]). Where the test does not hold, each door folds the
//! proofs one at a time, as it did before, so its bytes and its refusals are
//! those of the per-proof fold on every input.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::merge_entry::filed_txid;
use super::Beef;
use crate::primitives::{SeededHashMap, SeededHashSet};
use crate::transaction::merkle_path::{MerkleHash, MerklePath, MerklePathLeaf};
use crate::transaction::merkle_path_batch::{climbed_root, nodes_read_from_below};
use crate::transaction::{Transaction, Txid};
use crate::Result;

impl Beef {
    /// Merges many BEEFs into this one, the batch form of a loop of
    /// [`merge_beef`](Self::merge_beef) over `sources` in order: the same
    /// bytes, the same refusal and the same state after it, on every input.
    ///
    /// Each source is judged in order by `merge_beef`'s verdict; at the first
    /// refusal the sources before it are merged and the refusal returned, as
    /// the loop leaves them. When this BEEF is empty and
    /// [`one_pass_is_exact`] holds for the sources' proofs, the proofs of each
    /// block across every source are folded into one compound BUMP once
    /// (`MerklePath::combine_many_verified`) and each entry is placed with its BUMP
    /// index resolved from one map built over the merged BUMPs, linear in the
    /// leaves and entries, where the loop re-combines each proof into the
    /// growing compound (re-trimming it per proof) and scans a BUMP's level 0
    /// per entry. Otherwise (a proof that is not whole, flags no txid, reads
    /// a node its own trim drops or holds a level-0 marker without the leaf
    /// beside it, two proofs of a block the loop could keep apart, a txid at
    /// level 0 of two blocks' proofs, an entry's txid that no proof of its
    /// block flags, two proofs disagreeing at a node, a target that holds
    /// anything) the sources are merged by the
    /// loop itself, so the result is the loop's by construction there. An
    /// entry no merged BUMP holds still runs `try_to_validate_bump_index`'s
    /// scan, so many unproven entries against one large compound cost their
    /// product, and a bundle the test refuses (which the bytes of a source can
    /// choose) costs the per-proof fold, quadratic in a block's proof count.
    ///
    /// # Errors
    ///
    /// What [`merge_beef`](Self::merge_beef) refuses, for the first source it
    /// refuses, the sources before it merged.
    // The key-value store's token merge is its only caller; off without it.
    #[cfg_attr(
        not(feature = "kvstore"),
        allow(dead_code, reason = "used with `kvstore` alone")
    )]
    pub(crate) fn merge_beefs(&mut self, sources: &[Self]) -> Result<()> {
        let refs: Vec<&Self> = sources.iter().collect();
        let mut orders: Vec<Vec<usize>> = Vec::with_capacity(sources.len());
        for (r, src) in sources.iter().enumerate() {
            let order = src.written_order();
            if let Err(refusal) = src.snapshot_verdict(&order) {
                self.merge_judged_sources(refs.get(..r).unwrap_or_default(), &orders);
                return Err(refusal);
            }
            orders.push(order);
        }
        self.merge_judged_sources(&refs, &orders);
        Ok(())
    }

    /// [`merge_beefs`](Self::merge_beefs) for this repository's fuzz crate:
    /// `sources` merged into a new BEEF, that BEEF and the answer.
    /// `fuzz_beef_parser` holds it to a loop of `merge_beef`. It lends no
    /// BEEF of a caller's mutably, so it is no `&mut` door of `Beef`
    /// (`tests/beef_rows_843b.rs` lists those). NO PART OF THE API: the
    /// `internal-test-doors` feature alone builds it.
    #[cfg(any(test, feature = "internal-test-doors"))]
    #[doc(hidden)]
    pub fn merge_beefs_for_fuzz(sources: &[Self]) -> (Self, Result<()>) {
        let mut merged = Self::new();
        let answer = merged.merge_beefs(sources);
        (merged, answer)
    }

    /// Sources each judged mergeable (their `written_order`s in `orders`),
    /// merged in one pass where that is exact, else one at a time. Shared by
    /// the batch [`merge_beefs`](Self::merge_beefs) and the single-source
    /// [`merge_beef`](Self::merge_beef) (a one-element slice), so one source
    /// holding many proofs of one block folds in one pass too, the bytes and
    /// the refusals the per-source loop's on every input.
    pub(in crate::transaction) fn merge_judged_sources(
        &mut self,
        sources: &[&Self],
        orders: &[Vec<usize>],
    ) {
        let empty = self.bumps().is_empty() && self.txs().is_empty();
        if sources.is_empty() || !empty {
            for (src, order) in sources.iter().zip(orders) {
                self.merge_judged(src, order);
            }
            return;
        }
        let groups = block_groups(sources);
        let entry_txids: SeededHashSet<MerkleHash> = sources
            .iter()
            .flat_map(|src| src.txs().iter())
            .filter_map(|tx| {
                if tx.is_txid_only() {
                    return Some(MerkleHash::of_txid(tx.txid()));
                }
                tx.written_tx_bytes()
                    .map(|raw| MerkleHash::of_txid(filed_txid(tx, &raw)))
            })
            .collect();
        if !one_pass_is_exact(&groups, &entry_txids) {
            for (src, order) in sources.iter().zip(orders) {
                self.merge_judged(src, order);
            }
            return;
        }
        self.mark_mutated();
        // Each group is a distinct (block height, root) by `block_groups`, and
        // the target is empty here (the `empty` guard above), so no group's
        // compound combines with another's or with a held BUMP: appending it
        // directly (`push_bump`) is byte-for-byte what the general merge
        // (`merge_bump`) produces, and folds in step with the block count.
        for group in &groups {
            self.push_bump(MerklePath::combine_many_verified(group));
        }
        let bump_of = self.resolved_bump_leaves();
        for (src, order) in sources.iter().zip(orders) {
            for entry in order.iter().filter_map(|&i| src.txs().get(i)) {
                self.merge_beef_entry_indexed(entry, &bump_of);
            }
        }
    }

    /// `Transaction::to_beef`'s merge of the ancestry it collected: `proofs`
    /// (each path with the txid it proves, in the walk's order) as BUMPs, then
    /// `ancestors` in dependency order, each entry alone (#764's fold) with the
    /// index of the last BUMP holding its txid and that leaf flagged, as
    /// `try_to_validate_bump_index` gives them. Where [`one_pass_is_exact`]
    /// holds for the proofs grouped by block height and the root each computes
    /// for its own txid, each group is folded in one pass and the entries are
    /// placed by one map, linear; otherwise the proofs are merged one at a
    /// time by [`merge_bump`](Self::merge_bump) and each entry's BUMP is
    /// found by the scan, so the bytes are the per-proof fold's on every input.
    pub(in crate::transaction) fn merge_ancestry(
        &mut self,
        proofs: &[(Txid, MerklePath)],
        ancestors: Vec<Transaction>,
    ) {
        if let Some(groups) = groups_by_proven_root(proofs) {
            if one_pass_is_exact(&groups, &SeededHashSet::default()) {
                // Each group is a distinct (block height, root) by
                // `groups_by_proven_root` and the beef is empty (a fresh
                // `Beef::with_version`), so appending each group's compound
                // directly (`push_bump`) is byte-for-byte what the general
                // merge (`merge_bump`) produces (`to_beef`/`to_atomic_beef`,
                // the same placement as the batch merge above).
                for group in &groups {
                    self.push_bump(MerklePath::combine_many_verified(group));
                }
                let bump_of = self.resolved_bump_leaves();
                for ancestor in ancestors {
                    let id = ancestor.txid();
                    let placed = bump_of.get(&id).copied();
                    self.push_transaction(id, ancestor, placed.map(|(i, _)| i));
                    if let Some(leaf) = placed {
                        self.flag_resolved_leaf(leaf);
                    }
                }
                return;
            }
        }
        for (_, path) in proofs {
            self.merge_bump(path.clone());
        }
        for ancestor in ancestors {
            self.push_transaction(ancestor.txid(), ancestor, None);
        }
    }

    /// The loop [`merge_beefs`](Self::merge_beefs) answers as, kept as the
    /// oracle of its differentials.
    #[cfg(test)]
    pub(crate) fn merge_beefs_by_loop(&mut self, sources: &[Self]) -> Result<()> {
        sources.iter().try_for_each(|src| self.merge_beef(src))
    }
}

/// Every source's BUMPs, each level sorted by offset as `merge_beef` sorts it,
/// grouped by block height and computed root in the order first met, the
/// groups `merge_bump` would combine; a BUMP whose root does not compute is a
/// group of its own, as `merge_bump` appends it.
pub(super) fn block_groups(sources: &[&Beef]) -> Vec<Vec<MerklePath>> {
    let mut groups: Vec<Vec<MerklePath>> = Vec::new();
    let mut by_root: SeededHashMap<(u32, MerkleHash), usize> = SeededHashMap::default();
    for bump in sources.iter().flat_map(|src| src.bumps().iter()) {
        let mut bump = bump.clone();
        for level in &mut bump.path {
            level.sort_by_key(|leaf| leaf.offset);
        }
        match bump.compute_root(None) {
            Ok(root) => push_grouped(&mut groups, &mut by_root, (bump.block_height, root), bump),
            Err(_) => groups.push(vec![bump]),
        }
    }
    groups
}

/// The proofs grouped by block height and the root each computes for the
/// txid it proves, in the order first met; `None` where a root does not
/// compute (the per-proof fold then decides how such a path is kept).
pub(super) fn groups_by_proven_root(proofs: &[(Txid, MerklePath)]) -> Option<Vec<Vec<MerklePath>>> {
    let mut groups: Vec<Vec<MerklePath>> = Vec::new();
    let mut by_root: SeededHashMap<(u32, MerkleHash), usize> = SeededHashMap::default();
    for (txid, path) in proofs {
        let root = path.compute_root(Some(*txid)).ok()?;
        push_grouped(
            &mut groups,
            &mut by_root,
            (path.block_height, root),
            path.clone(),
        );
    }
    Some(groups)
}

/// `path` added to the group of its block height and root `key`, a group
/// opened at the end when the key is new: the grouping step of
/// [`block_groups`] and [`groups_by_proven_root`].
fn push_grouped(
    groups: &mut Vec<Vec<MerklePath>>,
    by_root: &mut SeededHashMap<(u32, MerkleHash), usize>,
    key: (u32, MerkleHash),
    path: MerklePath,
) {
    let at = *by_root.entry(key).or_insert(groups.len());
    match groups.get_mut(at) {
        Some(group) => group.push(path),
        None => groups.push(vec![path]),
    }
}

/// Whether folding each group of `groups` in one pass
/// (`MerklePath::combine_many_verified`) and placing every entry by one map gives the
/// bytes the per-proof fold gives (each proof combined into the growing
/// compound and trimmed, each entry placed and its leaf flagged as it comes).
/// It holds when:
///
/// - every path is whole (`MerklePath::new_unchecked` accepts it: no repeated
///   offset, every level-0 hash climbing to one root), flags a txid at level 0
///   (a trim keeps that leaf), and holds every node above level 0 that its
///   climbs and its markers read (`nodes_read_from_below`: a trim drops a
///   plain level-0 pair even where the node above it is not carried, and the
///   per-proof fold then gives that node, which the one pass does not); a
///   whole path's root is its group's key in both groupings, so no two
///   groups' compounds are one block's;
/// - no path holds a duplicate marker on level 0 without the leaf beside it
///   (`holds_an_unpaired_marker`, #1863): the per-proof fold keeps or drops
///   that marker by the proofs merged before it, and the one pass drops it
///   wherever a path of the group holds the leaf beside it;
/// - no per-proof `combine` of a group refuses: its paths hold one level
///   count and no climb takes a step that reads as a transaction
///   (`unites_in_any_order`, #1863);
/// - the paths of a group agree at every node they share (its hash and its
///   duplicate flag; the txid flag is OR-ed by both folds), so a node the
///   per-proof fold drops and takes back from a later proof is the node the
///   one pass keeps (defensive: the first leaf kept at a shared offset is the
///   same in both folds, and no generated bundle parts without this check);
/// - a level-0 hash sits at one offset of one group, so the last BUMP holding
///   a txid is the only one, whenever the loop places it;
/// - every level-0 hash that is an entry's txid (`entry_txids`) is flagged by
///   some path of its group, so the leaf the per-proof fold flags when it
///   places the entry is one the one pass holds flagged too, and no trim in
///   between could drop it (an untrimmed BUMP holding an entry's txid as a
///   plain pair parts without it; the transaction door passes no entry, its
///   proofs each flagging the txid they prove).
///
/// Every honest bundle (each txid in one block, proofs of one block agreeing,
/// each proof minimal) passes; a door falls back to the per-proof fold where
/// it does not. The conditions are sufficient, not necessary.
pub(in crate::transaction) fn one_pass_is_exact(
    groups: &[Vec<MerklePath>],
    entry_txids: &SeededHashSet<MerkleHash>,
) -> bool {
    exact(groups, entry_txids, true)
}

/// [`one_pass_is_exact`] with its trim check left out: true exactly where
/// every other condition holds, so a test can count the bundles the trim
/// check alone refuses.
#[cfg(test)]
pub(super) fn exact_but_for_the_trim_check(
    groups: &[Vec<MerklePath>],
    entry_txids: &SeededHashSet<MerkleHash>,
) -> bool {
    exact(groups, entry_txids, false)
}

/// [`one_pass_is_exact`]'s conditions, the trim check asked where
/// `trim_check` (always, outside the tests).
fn exact(
    groups: &[Vec<MerklePath>],
    entry_txids: &SeededHashSet<MerkleHash>,
    trim_check: bool,
) -> bool {
    let mut placed: SeededHashMap<MerkleHash, (usize, u64)> = SeededHashMap::default();
    let mut flagged: SeededHashSet<MerkleHash> = SeededHashSet::default();
    for (g, group) in groups.iter().enumerate() {
        let mut node: SeededHashMap<(usize, u64), Option<MerkleHash>> = SeededHashMap::default();
        for path in group {
            let (whole, proves) = whole_and_proving(path);
            // The whole-path test keeps a path the reader would refuse (a
            // plain level-0 leaf that climbs to another root) with the
            // per-proof fold: its own trim can drop that leaf and pass the
            // trim check below, while the per-proof fold reads its root from
            // the leaf that stands ahead and keeps it apart.
            if !proves || whole.is_err() {
                return false;
            }
            // A trim drops a plain level-0 pair even where the node above it is
            // not carried. The per-proof fold gives that node in its place, or
            // keeps a path beside itself as it is; the one pass does neither.
            if trim_check && !nodes_read_from_below(&path.path).is_empty() {
                return false;
            }
            if holds_an_unpaired_marker(path) {
                return false;
            }
            for (h, level) in path.path.iter().enumerate() {
                for leaf in level {
                    // A node's form is its hash, none for a duplicate; the
                    // txid flag is OR-ed by both folds.
                    let form = leaf.hash();
                    if *node.entry((h, leaf.offset)).or_insert(form) != form {
                        return false;
                    }
                    let Some(hash) = form.filter(|_| h == 0) else {
                        continue;
                    };
                    if *placed.entry(hash).or_insert((g, leaf.offset)) != (g, leaf.offset) {
                        return false;
                    }
                    if leaf.is_txid() {
                        flagged.insert(hash);
                    }
                }
            }
        }
        if !unites_in_any_order(group) {
            return false;
        }
    }
    entry_txids_flagged(&placed, entry_txids, &flagged)
}

/// Whether the per-proof fold refuses no pair of `group`, whole paths of one root that agree at
/// every offset two of them hold and that each hold what they read (#1863): they hold one level
/// count, and no transaction's climb takes a step that reads as a transaction. Two climbs of as
/// many steps to one root then pass and read one value a node, so neither path's climb reads
/// another node in the union than alone.
fn unites_in_any_order(group: &[MerklePath]) -> bool {
    let [first, rest @ ..] = group else {
        return true;
    };
    let climbs = |path: &MerklePath| matches!(climbed_root(&path.path), Ok(Some(_)));
    rest.is_empty()
        || rest.iter().all(|path| path.path.len() == first.path.len()) && group.iter().all(climbs)
}

/// Whether `path` holds a duplicate marker on level 0 and not the leaf beside it, at `offset ^ 1`
/// (#1863). No climb reads such a marker, so the path is whole with it. A trim drops an unflagged
/// pair and leaves a marker that stands alone, so a fold keeps this one where the merge before it
/// dropped the pair another path closes with it. A plain hash that stands alone climbs to no root,
/// so its path is not whole. Linear in level 0.
fn holds_an_unpaired_marker(path: &MerklePath) -> bool {
    let markers = || path.level0().iter().filter(|leaf| leaf.is_duplicate());
    if markers().next().is_none() {
        return false;
    }
    let held: SeededHashSet<u64> = path.level0().iter().map(|leaf| leaf.offset).collect();
    markers().any(|marker| !held.contains(&(marker.offset ^ 1)))
}

/// [`exact`]'s two readings of one path: the path as `MerklePath::new_unchecked`
/// answers it (whole where `Ok`), and whether it flags a txid at level 0.
fn whole_and_proving(path: &MerklePath) -> (Result<MerklePath>, bool) {
    let whole = MerklePath::new_unchecked(path.block_height, path.path.clone());
    // A path flagging no txid: once trimmed, its compound can hold no
    // level-0 leaf, its root then computes from nothing and the
    // per-proof fold keeps its group's next proof apart. Defensive
    // beside `exact`'s trim check, which refuses such a path too: no
    // generated bundle or directed cell parts without this clause.
    let proves = path.level0().iter().any(MerklePathLeaf::is_txid);
    (whole, proves)
}

/// [`exact`]'s last condition: every level-0 hash `placed` that is an entry's
/// txid (`entry_txids`) is among the `flagged`.
fn entry_txids_flagged(
    placed: &SeededHashMap<MerkleHash, (usize, u64)>,
    entry_txids: &SeededHashSet<MerkleHash>,
    flagged: &SeededHashSet<MerkleHash>,
) -> bool {
    // A hash sits in one group alone, so the flags gathered over every group
    // are its group's.
    !placed
        .keys()
        .any(|hash| entry_txids.contains(hash) && !flagged.contains(hash))
}
