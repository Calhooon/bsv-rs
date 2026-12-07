#![cfg(test)]
//! `MerklePath::combine_many` folds many proofs of one block into the SAME
//! compound the per-path fold of `combine` builds, byte for byte. The batch
//! folds in one pass where the per-path fold re-trims the whole growing
//! compound at each proof, so the bytes on the wire do not change.

use rand::rngs::StdRng;
use rand::seq::SliceRandom;
use rand::{RngExt, SeedableRng};

use super::merkle_path::{MerkleHash, MerklePath, MerklePathLeaf};
use super::merkle_path_walk::hash_pair;

fn random_hash(rng: &mut StdRng) -> MerkleHash {
    MerkleHash::from_wire_bytes(rng.random())
}

/// A full block tree of `n` leaves, level 0 to the root.
fn block_tree(rng: &mut StdRng, n: usize) -> Vec<Vec<MerkleHash>> {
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
fn single_block_path(levels: &[Vec<MerkleHash>], o: u64) -> MerklePath {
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
/// each builder did before `combine_many`).
fn fold_compound(paths: &[MerklePath]) -> MerklePath {
    let mut compound = paths[0].clone();
    for p in &paths[1..] {
        compound.combine(p).expect("same block, same root");
    }
    compound
}

/// `combine_many` writes the bytes the per-path fold of `combine` writes,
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
            let batched = MerklePath::combine_many(&paths).to_binary().unwrap();
            assert_eq!(
                folded, batched,
                "n={n} k={k}: combine_many must write the per-path fold's bytes"
            );
        }
    }
}

/// `combine_many` folds correctly when the first path is already a compound
/// (multi-txid and trimmed), as `Beef::merge_beefs` feeds it parsed compound
/// BUMPs rather than single-txid paths: the batch writes the per-path fold's
/// bytes whether the first path is a lone proof or a compound of several.
#[test]
fn the_batch_folds_a_compound_first_path_as_the_fold_does() {
    let mut rng = StdRng::seed_from_u64(0xC0FFEE);
    for &n in &[8usize, 64, 128] {
        let levels = block_tree(&mut rng, n);
        let mut all: Vec<u64> = (0..n as u64).collect();
        all.shuffle(&mut rng);
        // A compound of several single-txid proofs, trimmed by combine_many.
        let first: Vec<MerklePath> = all
            .iter()
            .copied()
            .take(n / 2)
            .map(|o| single_block_path(&levels, o))
            .collect();
        let compound = MerklePath::combine_many(&first);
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
        let batched = MerklePath::combine_many(&paths).to_binary().unwrap();
        assert_eq!(
            folded, batched,
            "n={n}: a compound first path must fold as the per-path fold does"
        );
    }
}

/// `combine_many` extends a first path shorter than a later one to the later
/// one's levels, as `combine_verified` extends its receiver: a group whose
/// first path has fewer levels (built by hand; no two whole paths of one root
/// differ in height) folds to the bytes of the per-path fold of
/// `combine_verified`. Red on a `combine_many` that does not add the levels.
#[test]
fn combine_many_extends_a_shorter_first_path_as_combine_verified_does() {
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
    let mut folded = short.clone();
    folded.combine_verified(&tall);
    let batched = MerklePath::combine_many(&[short, tall]);
    assert_eq!(batched.path.len(), 2, "the later path's levels");
    assert_eq!(batched.to_binary().unwrap(), folded.to_binary().unwrap());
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

/// The least of nine timings of `run` on a fresh copy of `input` each time.
fn least_of_nine<T: Clone>(input: &T, run: impl Fn(T)) -> std::time::Duration {
    run(input.clone());
    (0..9)
        .map(|_| {
            let copy = input.clone();
            let started = std::time::Instant::now();
            run(copy);
            started.elapsed()
        })
        .min()
        .unwrap()
}

/// `trim` is linear in a compound's leaves: four times the leaves cost about
/// four times the time, where the scan it replaced (a `find` over level 0 per
/// plain leaf, a `Vec` searched per node above) cost sixteen. The bound,
/// eight, sits between them; the least of nine timings absorbs a spike. Red on
/// the scan.
#[test]
fn trim_is_linear_in_the_compound() {
    let mut rng = StdRng::seed_from_u64(0x7121);
    let small = untrimmed_union(&mut rng, 8192, 0);
    let big = untrimmed_union(&mut rng, 32768, 0);
    let t_small = least_of_nine(&small, |mut p| p.trim());
    let t_big = least_of_nine(&big, |mut p| p.trim());
    let ratio = t_big.as_secs_f64() / t_small.as_secs_f64().max(1e-9);
    assert!(
        ratio <= 8.0,
        "four times the leaves: {t_small:?} then {t_big:?}, ratio {ratio:.1} (linear ~4, quadratic ~16)"
    );
}

/// `combine_verified` is linear in the leaves of the two paths it merges:
/// four times the leaves cost about four times the time, where the `find`
/// over the receiver's level per leaf of the other it replaced cost sixteen.
/// Red on the `find`.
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
            MerklePath::combine_many(&proofs(0)),
            MerklePath::combine_many(&proofs(2)),
        )
    };
    let small = pair(&mut rng, 2048);
    let big = pair(&mut rng, 8192);
    let merge = |(mut receiver, other): (MerklePath, MerklePath)| receiver.combine_verified(&other);
    let t_small = least_of_nine(&small, merge);
    let t_big = least_of_nine(&big, merge);
    let ratio = t_big.as_secs_f64() / t_small.as_secs_f64().max(1e-9);
    assert!(
        ratio <= 8.0,
        "four times the leaves: {t_small:?} then {t_big:?}, ratio {ratio:.1} (linear ~4, quadratic ~16)"
    );
}
