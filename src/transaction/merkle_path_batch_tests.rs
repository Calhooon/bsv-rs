#![cfg(test)]
//! `MerklePath::combine_many_verified` folds many proofs of one block into the SAME
//! compound the per-path fold of `combine` builds, byte for byte. The batch
//! folds in one pass where the per-path fold re-trims the whole growing
//! compound at each proof, so the bytes on the wire do not change.

use rand::rngs::StdRng;
use rand::seq::SliceRandom;
use rand::{RngExt, SeedableRng};

use super::merkle_path::{MerkleHash, MerklePath, MerklePathLeaf};
use super::merkle_path_batch::{united, LEAVES_WRITTEN};
use super::merkle_path_walk::{hash_pair, pairs_hashed};
use crate::util::growth_tests::{assert_count_grows_within, least_time_ratio};

pub(super) fn random_hash(rng: &mut StdRng) -> MerkleHash {
    MerkleHash::from_wire_bytes(rng.random())
}

/// A full block tree of `n` leaves, level 0 to the root.
pub(super) fn block_tree(rng: &mut StdRng, n: usize) -> Vec<Vec<MerkleHash>> {
    let mut levels: Vec<Vec<MerkleHash>> = vec![(0..n).map(|_| random_hash(rng)).collect()];
    while levels.last().unwrap().len() > 1 {
        let below = levels.last().unwrap().clone();
        let above: Vec<MerkleHash> = below
            .chunks(2)
            .map(|pair| {
                let left = pair[0];
                let right = *pair.get(1).unwrap_or(&left);
                hash_pair(left, right)
            })
            .collect();
        levels.push(above);
    }
    levels
}

/// The single-txid path proving the leaf at offset `o` of the block.
pub(super) fn single_block_path(levels: &[Vec<MerkleHash>], o: u64) -> MerklePath {
    let height = levels.len() - 1;
    let mut path = vec![Vec::new(); height];
    path[0].push(MerklePathLeaf::new_txid(o, levels[0][o as usize].as_txid()));
    for (h, level) in path.iter_mut().enumerate() {
        let so = (o >> h) ^ 1;
        match levels[h].get(so as usize) {
            Some(hash) => level.push(MerklePathLeaf::new(so, *hash)),
            None => level.push(MerklePathLeaf::new_duplicate(so)),
        }
    }
    MerklePath::new_unchecked(800_000, path).unwrap()
}

/// The compound of folding `combine` over the paths one at a time (the merge
/// each builder did before `combine_many_verified`).
pub(super) fn fold_compound(paths: &[MerklePath]) -> MerklePath {
    let mut compound = paths[0].clone();
    for p in &paths[1..] {
        compound.combine(p).expect("same block, same root");
    }
    compound
}

/// `combine_many_verified` writes the bytes the per-path fold of `combine` writes,
/// whatever the count and whatever the offsets. (A node a step would drop as
/// redundant stays redundant under any superset of txids, and every path
/// carries the nodes its own txid needs, so the final leaf set does not depend
/// on the merge order.) The widths stay small: the fold this is checked against
/// is quadratic, and the linear-time pin is a separate test.
#[test]
fn the_batch_proof_merge_writes_the_bytes_the_per_path_fold_writes() {
    let mut rng = StdRng::seed_from_u64(0xB10C);
    for &n in &[2usize, 3, 8, 64, 200, 256] {
        let levels = block_tree(&mut rng, n);
        let mut all: Vec<u64> = (0..n as u64).collect();
        for &k in &[1usize, 2, 3, 7, n / 2 + 1, n] {
            let k = k.min(n).max(1);
            all.shuffle(&mut rng);
            let mut chosen: Vec<u64> = all.iter().copied().take(k).collect();
            chosen.sort_unstable();
            let paths: Vec<MerklePath> = chosen
                .iter()
                .map(|&o| single_block_path(&levels, o))
                .collect();
            let folded = fold_compound(&paths).to_binary().unwrap();
            let batched = MerklePath::combine_many_verified(&paths)
                .to_binary()
                .unwrap();
            assert_eq!(
                folded, batched,
                "n={n} k={k}: combine_many_verified must write the per-path fold's bytes"
            );
        }
    }
}

/// `combine_many_verified` folds correctly when the first path is already a compound
/// (multi-txid and trimmed), as `Beef::merge_beefs` feeds it parsed compound
/// BUMPs rather than single-txid paths: the batch writes the per-path fold's
/// bytes whether the first path is a lone proof or a compound of several.
#[test]
fn the_batch_folds_a_compound_first_path_as_the_fold_does() {
    let mut rng = StdRng::seed_from_u64(0x00C0_FFEE);
    for &n in &[8usize, 64, 128] {
        let levels = block_tree(&mut rng, n);
        let mut all: Vec<u64> = (0..n as u64).collect();
        all.shuffle(&mut rng);
        // A compound of several single-txid proofs, trimmed by combine_many_verified.
        let first: Vec<MerklePath> = all
            .iter()
            .copied()
            .take(n / 2)
            .map(|o| single_block_path(&levels, o))
            .collect();
        let compound = MerklePath::combine_many_verified(&first);
        // Fold that compound with further single-txid proofs of the same block.
        let mut paths = vec![compound];
        paths.extend(
            all.iter()
                .copied()
                .skip(n / 2)
                .take(n / 4)
                .map(|o| single_block_path(&levels, o)),
        );
        let folded = fold_compound(&paths).to_binary().unwrap();
        let batched = MerklePath::combine_many_verified(&paths)
            .to_binary()
            .unwrap();
        assert_eq!(
            folded, batched,
            "n={n}: a compound first path must fold as the per-path fold does"
        );
    }
}

/// `combine_many_verified` extends a first path shorter than a later one to the later
/// one's levels, and holds each node of both (`one_pass_is_exact` passes no
/// two of one block that differ in height). Red on a `combine_many_verified` that does not add the
/// levels. `combine_verified` refuses the pair: a leaf of the shorter path climbs past its root.
#[test]
fn combine_many_verified_extends_a_shorter_first_path_and_combine_verified_refuses_it() {
    let hash = |b: u8| MerkleHash::from_wire_bytes([b; 32]);
    let short = MerklePath {
        block_height: 900_000,
        path: vec![vec![
            MerklePathLeaf::new_txid(0, hash(0xa0).as_txid()),
            MerklePathLeaf::new(1, hash(0xa1)),
        ]],
    };
    let tall = MerklePath {
        block_height: 900_000,
        path: vec![
            vec![
                MerklePathLeaf::new_txid(2, hash(0xa2).as_txid()),
                MerklePathLeaf::new(3, hash(0xa3)),
            ],
            vec![MerklePathLeaf::new(0, hash(0xb0))],
        ],
    };
    let level0 = [short.path[0].clone(), tall.path[0].clone()].concat();
    let mut receiver = short.clone();
    let root = short.compute_root(None).unwrap();
    assert!(receiver.combine_verified(&tall, root).is_err());
    assert_eq!(receiver.path, short.path, "refused, as it was");
    let batched = MerklePath::combine_many_verified(&[short, tall]);
    assert_eq!(
        batched.path,
        [level0, Vec::new()],
        "the later path's levels"
    );
}

/// `trim` judges a level-0 leaf's peer by the first leaf at the peer's offset,
/// as the scan's `find` read it, where a hand-built level holds two leaves at
/// one offset (every reader refuses that state; the public field builds it):
/// the first at offset 1 is not a txid, so the pair at 0 and 1 is dropped,
/// both leaves at 1 with it. Red on a `trim` that asks whether any leaf at the
/// peer's offset is a txid.
#[test]
fn trim_reads_the_first_leaf_at_a_peer_offset_as_the_scan_did() {
    let hash = |b: u8| MerkleHash::from_wire_bytes([b; 32]);
    let mut path = MerklePath {
        block_height: 900_001,
        path: vec![vec![
            MerklePathLeaf::new(0, hash(0xc0)),
            MerklePathLeaf::new(1, hash(0xc1)),
            MerklePathLeaf::new_txid(1, hash(0xc2).as_txid()),
        ]],
    };
    path.trim();
    assert!(
        path.path[0].is_empty(),
        "the pair dropped: {:?}",
        path.path[0]
    );
}

/// The union of the single-txid proofs of the even offsets `0, 2, ..` of a
/// block of `2 * k` leaves, untrimmed (each level's leaves once, by offset):
/// `k` txids, each beside a plain sibling, and the nodes above.
fn untrimmed_union(rng: &mut StdRng, k: usize, start: u64) -> MerklePath {
    let levels = block_tree(rng, 4 * k);
    let mut union = MerklePath {
        block_height: 900_002,
        path: vec![Vec::new(); levels.len() - 1],
    };
    let mut seen: std::collections::HashSet<(usize, u64)> = std::collections::HashSet::new();
    for i in 0..k as u64 {
        let proof = single_block_path(&levels, start + 2 * i);
        for (h, level) in proof.path.into_iter().enumerate() {
            for leaf in level {
                if seen.insert((h, leaf.offset)) {
                    union.path[h].push(leaf);
                }
            }
        }
    }
    union
}

/// The most copies of its input a linear `trim` or `combine_verified` may
/// cost: measured at 24 and 30 on a loaded host, against 809 and 1,546 for the
/// scans they replaced, so the bound is about five times from each.
const COPIES_BOUND: f64 = 150.0;

/// `run` on `input` against a copy of `input`, the least of nine timings of
/// each taken in turn ([`least_time_ratio`]): the ratio of the copy and the
/// run to the copy alone, at most `bound`, with a failure that names `what`.
///
/// No counter reaches the slow forms these two tests refuse: a `find` over a
/// level and a `contains` over a `Vec` hash, link and allocate nothing. So
/// they stay on the clock, in the form that keeps a host's speed and load out
/// of the verdict: both sides touch the same input at the same size, so a
/// slow host, a busy allocator or a cold cache slows the two alike, and the
/// ratio is the operation's cost in copies of its input. A linear operation
/// costs a few copies whatever the size; the scan costs a copy per leaf, so at
/// the tens of thousands of leaves here it is hundreds of copies past the bound.
fn assert_cheap_beside_a_copy<T: Clone>(what: &str, input: &T, bound: f64, run: impl Fn(T)) {
    let (t_copy, t_run, ratio) = least_time_ratio(
        9,
        || drop(std::hint::black_box(input.clone())),
        || run(input.clone()),
    );
    assert!(
        ratio <= bound,
        "{what}: a copy {t_copy:?}, the copy and the run {t_run:?}, ratio {ratio:.1} \
         (at most {bound}; a scan of a level costs about a copy per leaf)"
    );
}

/// `trim` is linear in a compound's leaves: on 32,768 txids it costs a few
/// dozen copies of the compound, where the scan it replaced (a `find` over
/// level 0 per plain leaf, a `Vec` searched per node above) cost about eight
/// hundred. Red on the scan.
#[test]
fn trim_is_linear_in_the_compound() {
    let mut rng = StdRng::seed_from_u64(0x7121);
    let compound = untrimmed_union(&mut rng, 32768, 0);
    assert_cheap_beside_a_copy("trim", &compound, COPIES_BOUND, |mut p| p.trim());
}

/// `combine_verified` is linear in the leaves of the two paths it merges: on
/// two compounds of 8,192 txids each their union costs a few dozen copies of
/// them, where the `find` over the receiver's level per leaf of the other it
/// replaced cost about fifteen hundred, and the climb of the result hashes each
/// node above level 0 at most three times, by the count. Red on the `find`, and on a
/// climb that walks each leaf to the root alone.
#[test]
fn combine_verified_is_linear_in_the_two_paths() {
    let mut rng = StdRng::seed_from_u64(0xC0B1);
    let pair = |rng: &mut StdRng, k: usize| {
        let levels = block_tree(rng, 4 * k);
        let proofs = |start: u64| -> Vec<MerklePath> {
            (0..k as u64)
                .map(|i| single_block_path(&levels, start + 4 * i))
                .collect()
        };
        (
            MerklePath::combine_many_verified(&proofs(0)),
            MerklePath::combine_many_verified(&proofs(2)),
        )
    };
    let two = pair(&mut rng, 8192);
    let root = two.0.compute_root(None).unwrap();
    let before = pairs_hashed();
    two.0.clone().combine_verified(&two.1, root).unwrap();
    let hashed = pairs_hashed() - before;
    // a node's two children each climb through it, and a climb beside it computes it once more
    assert!(hashed <= 3 * 32_768, "{hashed} pairs of 32,768 leaves");
    assert_cheap_beside_a_copy("a union", &two, COPIES_BOUND, |(one, other)| {
        drop(united(&[&one, &other], root).unwrap());
    });
}

/// The union is linear where every node is written in two forms: 16,384 pairs
/// of one node on one level (so every pair climbs to one root), each right one
/// a marker in one path and its flagged bytes in the other. Each marker asks for its left node once and each
/// flag moves by one search of its level. Red on a scan of the level for either.
#[test]
fn a_union_of_markers_and_their_bytes_is_linear_in_the_two_paths_1863() {
    let mut rng = StdRng::seed_from_u64(0x1863);
    let (mut marked, mut copied) = (Vec::new(), Vec::new());
    let node = random_hash(&mut rng);
    for left in (0..32_768u64).step_by(2) {
        marked.extend([
            MerklePathLeaf::new(left, node),
            MerklePathLeaf::new_duplicate(left + 1),
        ]);
        copied.extend([
            MerklePathLeaf::new(left, node),
            MerklePathLeaf::new_txid(left + 1, node.as_txid()),
        ]);
    }
    let path = |level: Vec<MerklePathLeaf>| MerklePath {
        block_height: 900_003,
        path: vec![level],
    };
    let two = (path(marked), path(copied));
    let root = two.0.compute_root(None).unwrap();
    let mut whole = two.0.clone();
    whole.combine_verified(&two.1, root).unwrap();
    assert_eq!(whole.txids().len(), 16_384);
    assert_eq!(whole.path[0].len(), 32_768);
    assert_cheap_beside_a_copy(
        "a union of two forms",
        &two,
        COPIES_BOUND,
        |(one, other)| drop(united(&[&one, &other], root).unwrap()),
    );
}

/// The climbs that prove the bytes a marker met are linear together: 16,384 markers whose left
/// nodes neither path gives, each climbing to the root through one level of given nodes, hash each
/// node they pass once. Red where each climbs to the root alone (15 pairs a marker).
#[test]
fn the_climbs_of_bytes_no_left_node_gives_are_linear_1863() {
    let leaf = random_hash(&mut StdRng::seed_from_u64(0x1863_0004));
    let above = (0..16_384).map(|at| MerklePathLeaf::new(at, hash_pair(leaf, leaf)));
    let mut levels = vec![Vec::new(); 15];
    levels[1].extend(above);
    let path = |odd: &dyn Fn(u64) -> MerklePathLeaf| {
        let mut path = levels.clone();
        path[0].push(MerklePathLeaf::new(0, leaf));
        path[0].extend((0..16_384).map(|at| odd(2 * at + 1)));
        MerklePath {
            block_height: 900_004,
            path,
        }
    };
    let marked = path(&MerklePathLeaf::new_duplicate);
    let written = path(&|at| MerklePathLeaf::new(at, leaf));
    let root = marked.compute_root(None).unwrap();
    let before = pairs_hashed();
    united(&[&marked, &written], root).unwrap();
    let hashed = pairs_hashed() - before;
    // one for each marker, and each node above twice: computed beside a climb, and passed by one
    assert!(hashed <= 4 * 16_384, "{hashed} pairs of 16,384 markers");
}

/// The leaves the union of `one` and `other` writes to put nodes into their levels, and the union.
fn leaves_written(one: &MerklePath, other: &MerklePath) -> (u64, MerklePath) {
    let root = one.compute_root(None).unwrap();
    let before = LEAVES_WRITTEN.with(std::cell::Cell::get);
    let union = united(&[one, other], root).unwrap();
    (LEAVES_WRITTEN.with(std::cell::Cell::get) - before, union)
}

/// The left nodes that the climbs prove are put into their level in one write of it, not one
/// each: `k` markers on level 1 of a path `from_binary` reads, against the bytes of the nodes on
/// their left, which neither path gives. Red where each node is inserted by itself, which
/// moves the leaves after it: `k * k / 2` moves.
#[test]
fn the_left_nodes_a_union_proves_are_put_in_one_write_of_their_level_1863() {
    let leaf = random_hash(&mut StdRng::seed_from_u64(0x1863_0005));
    let node = hash_pair(leaf, leaf);
    let written = |k: u64| {
        let path = |odd: &dyn Fn(u64) -> MerklePathLeaf| {
            let mut path = vec![Vec::new(); k.ilog2() as usize + 2];
            path[0].push(MerklePathLeaf::new_txid(0, leaf.as_txid()));
            path[0].push(MerklePathLeaf::new(1, leaf));
            path[1].extend((0..k).map(|at| odd(2 * at + 1)));
            let mut above = hash_pair(node, node);
            path[2].extend((1..k).map(|at| MerklePathLeaf::new(at, above)));
            for level in &mut path[3..] {
                above = hash_pair(above, above);
                level.push(MerklePathLeaf::new(1, above));
            }
            let path = MerklePath::new_unchecked(900_005, path).unwrap();
            MerklePath::from_binary(&path.to_binary().unwrap()).unwrap()
        };
        let marked = path(&MerklePathLeaf::new_duplicate);
        let bytes = path(&|at| MerklePathLeaf::new(at, node));
        let (count, union) = leaves_written(&marked, &bytes);
        let offsets: Vec<u64> = union.path[1].iter().map(|leaf| leaf.offset).collect();
        // all but offset 0, which level 0 computes and the trim drops
        assert_eq!(offsets, (1..2 * k).collect::<Vec<_>>());
        count
    };
    let counts = (written(4_096), written(16_384));
    assert_count_grows_within("left nodes put", 4, 5, counts);
    assert!(counts.1 <= 2 * 16_384, "{} leaves of 32,767", counts.1);
}

/// The nodes a union gives in place of the pairs its trim drops are put into their level in one
/// write of it, not one each: true proofs of `k` transactions of a block of `8 * k`, each with a
/// pair on level 0 in place of the node above it, beside the true proofs of `k` transactions of
/// the block's other half. Red where each node is inserted by itself, ahead of the `k` nodes of
/// the other half: over `k * k` moves.
#[test]
fn the_nodes_a_union_gives_are_put_in_one_write_of_their_level_1863() {
    let mut rng = StdRng::seed_from_u64(0x1863_0006);
    let mut written = |k: u64| {
        let levels = block_tree(&mut rng, 8 * k as usize);
        let half = |from: u64| {
            let own = (0..k).map(|at| single_block_path(&levels, from + 4 * at));
            MerklePath::combine_many_verified(&own.collect::<Vec<_>>())
        };
        let (mut paired, stored) = (half(0), half(4 * k));
        let nodes = std::mem::take(&mut paired.path[1]);
        for leaf in &nodes {
            for at in [2 * leaf.offset, 2 * leaf.offset + 1] {
                let hash = levels[0][at as usize];
                paired.path[0].push(MerklePathLeaf::new(at, hash));
            }
        }
        paired.path[0].sort_by_key(|leaf| leaf.offset);
        let paired = MerklePath::new_unchecked(paired.block_height, paired.path).unwrap();
        let (count, union) = leaves_written(&paired, &stored);
        assert_eq!(union.path[1], [nodes, stored.path[1].clone()].concat());
        assert_eq!(union.txids().len() as u64, 2 * k);
        count
    };
    let counts = (written(1_024), written(4_096));
    assert_count_grows_within("nodes given", 4, 5, counts);
    assert!(counts.1 <= 2 * 4_096, "{} leaves of 8,192", counts.1);
}

/// Every proof of one block, one path a transaction.
fn every_proof(rng: &mut StdRng, n: usize) -> Vec<MerklePath> {
    let levels = block_tree(rng, n);
    (0..n as u64)
        .map(|o| single_block_path(&levels, o))
        .collect()
}

/// The pairs `combine_many` hashes for every proof of a block of `n`.
fn pairs_combine_many_hashes(n: usize) -> u64 {
    let paths = every_proof(&mut StdRng::seed_from_u64(0x1843), n);
    let before = pairs_hashed();
    let combined = MerklePath::combine_many(&paths).unwrap();
    let hashed = pairs_hashed() - before;
    assert_eq!(combined.txids().len(), n);
    hashed
}

/// The public `combine_many` hashes in proportion to the nodes of the tree its
/// paths hold, not to their product with the transactions they flag: for every
/// proof of a block of `n` transactions, the inputs' roots (each pair the
/// proofs share hashed once) and one walk of the result, under five pairs a
/// transaction. A walk for each flag is 10,000 times 10,000 pairs at the last
/// size.
#[test]
fn combine_many_hashes_the_tree_once_not_once_a_flag_1843() {
    for n in [100usize, 1_000, 10_000] {
        let hashed = pairs_combine_many_hashes(n);
        println!("combine_many of {n} proofs: {hashed} pairs hashed");
        assert!(
            hashed <= 5 * n as u64,
            "{n} proofs: {hashed} pairs hashed, over five a transaction"
        );
    }
}

/// The empty group, the level bound, the block heights and the level counts
/// are judged for every path before any path is hashed: a group of one large
/// valid path and one such path is refused with no pair hashed, in both orders.
#[test]
fn combine_many_judges_every_path_before_it_hashes_one_1843() {
    let mut rng = StdRng::seed_from_u64(0x1843);
    let large = MerklePath::combine_many_verified(&every_proof(&mut rng, 1_024));
    let mut tall = large.clone();
    tall.path.resize(65, Vec::new());
    let mut other_height = large.clone();
    other_height.block_height += 1;
    let mut short = large.clone();
    short.path.pop();
    let before = pairs_hashed();
    assert!(MerklePath::combine_many(&[]).is_err());
    for bad in [tall, other_height, short] {
        assert!(MerklePath::combine_many(&[large.clone(), bad.clone()]).is_err());
        assert!(MerklePath::combine_many(&[bad, large.clone()]).is_err());
    }
    assert_eq!(pairs_hashed() - before, 0, "pairs hashed before a guard");
    assert!(MerklePath::combine_many(&[large.clone(), large]).is_ok());
    assert!(pairs_hashed() > before, "the count reads this door's pairs");
}
