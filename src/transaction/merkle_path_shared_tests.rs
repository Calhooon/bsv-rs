//! #93: the walk that hashes through one verification's memo of pairs
//! computes, for every proof and every txid asked, the root and the refusal
//! that `compute_root` computes for that proof alone, and hashes each distinct
//! node of a block once across its proofs.
#![cfg(test)]

use rand::rngs::StdRng;
use rand::seq::SliceRandom;
use rand::{RngExt, SeedableRng};

use super::merkle_path::linear_unit_tests::linear_root_equivalence_tests::{damage, random_path};
use super::merkle_path::{MerklePath, MerklePathLeaf};
use super::merkle_path_batch_tests::{block_tree, fold_compound, random_hash, single_block_path};
use super::merkle_path_walk::PairMemo;
use super::{pairs_hashed, Txid};
use crate::primitives::SeededHashSet;

/// Every txid a proof can be asked: each level-0 hash, one it does not hold,
/// and none.
fn asked(mp: &MerklePath) -> Vec<Option<Txid>> {
    let mut asked: Vec<Option<Txid>> = vec![None, Some(Txid::from_wire_bytes([7; 32]))];
    asked.extend(
        mp.path
            .first()
            .into_iter()
            .flatten()
            .filter_map(MerklePathLeaf::hash)
            .map(|hash| Some(hash.as_txid())),
    );
    asked
}

/// The proofs of one round: the single paths of up to two blocks named at one
/// height (nodes shared within a block), copies of a block's compound, those
/// paths with a forged sibling above some level or damaged, and the random
/// shapes of the linear differential, in a shuffled order.
fn round(rng: &mut StdRng) -> Vec<MerklePath> {
    let mut proofs = Vec::new();
    for _ in 0..rng.random_range(1..=2) {
        let n = rng.random_range(2..=200);
        let levels = block_tree(rng, n);
        let mut singles: Vec<MerklePath> = (0..rng.random_range(1..=12))
            .map(|_| single_block_path(&levels, rng.random_range(0..n as u64)))
            .collect();
        if rng.random_bool(0.5) {
            let compound = fold_compound(&singles);
            for _ in 0..rng.random_range(1..=3) {
                proofs.push(compound.clone());
            }
        }
        for single in &singles {
            if rng.random_bool(0.3) {
                // The same leaf and lower nodes, a forged sibling above.
                let mut forged = single.clone();
                let h = rng.random_range(0..forged.path.len());
                if let Some(leaf) = forged.path[h].last_mut() {
                    *leaf = MerklePathLeaf::new(leaf.offset, random_hash(rng));
                }
                proofs.push(forged);
            }
            if rng.random_bool(0.2) {
                let mut damaged = single.clone();
                damage(rng, &mut damaged.path);
                proofs.push(damaged);
            }
        }
        proofs.append(&mut singles);
    }
    for _ in 0..rng.random_range(0..=3) {
        proofs.push(MerklePath {
            block_height: 800_000,
            path: random_path(rng),
        });
    }
    proofs.shuffle(rng);
    proofs
}

#[test]
fn the_shared_walk_computes_every_root_and_refusal_the_walk_alone_computes_93() {
    let mut rng = StdRng::seed_from_u64(0x93_5A4E);
    let mut compared = 0usize;
    let mut refused = 0usize;
    for _ in 0..400 {
        let mut pairs = PairMemo::default();
        for mp in round(&mut rng) {
            for txid in asked(&mp) {
                let alone = mp.compute_root(txid);
                let shared = mp.compute_root_in(txid, Some(&mut pairs));
                assert_eq!(
                    format!("{shared:?}"),
                    format!("{alone:?}"),
                    "{mp:?} {txid:?}"
                );
                compared += 1;
                refused += usize::from(alone.is_err());
            }
        }
    }
    // The run compares both outcomes, roots and refusals, in number.
    assert!(compared > 20_000 && refused > 2_000, "{compared} {refused}");
}

/// Proofs of one block walked in offset order hash each distinct node once:
/// the pairs hashed with the memo are the block's distinct parents on the
/// proofs' paths, where the walk alone hashes one pair a level a proof.
#[test]
fn the_proofs_of_one_block_hash_each_node_once_93() {
    let mut rng = StdRng::seed_from_u64(93);
    let levels = block_tree(&mut rng, 1 << 10);
    let offsets: Vec<u64> = (0..100).map(|i| i * 7).collect();
    let proofs: Vec<MerklePath> = offsets
        .iter()
        .map(|o| single_block_path(&levels, *o))
        .collect();
    let distinct: SeededHashSet<(u32, u64)> = offsets
        .iter()
        .flat_map(|o| (1..=10).map(move |h| (h, o >> h)))
        .collect();

    let before = pairs_hashed();
    for (mp, o) in proofs.iter().zip(&offsets) {
        mp.compute_root(Some(levels[0][*o as usize].as_txid()))
            .unwrap();
    }
    let alone = pairs_hashed() - before;

    let mut pairs = PairMemo::default();
    let before = pairs_hashed();
    for (mp, o) in proofs.iter().zip(&offsets) {
        mp.compute_root_in(Some(levels[0][*o as usize].as_txid()), Some(&mut pairs))
            .unwrap();
    }
    let shared = pairs_hashed() - before;

    assert_eq!(alone, 100 * 10);
    assert_eq!(shared, distinct.len() as u64);
    assert!(shared * 2 < alone, "{shared} of {alone}");
}

/// What one verification keeps across its proofs lives inside the
/// verification, with no heap: its size is fixed, whatever the input.
#[test]
fn what_a_verification_keeps_is_a_fixed_size_93() {
    let size = std::mem::size_of::<super::merkle_path_verify::ProofRead>();
    assert!(size <= 3_800, "{size} bytes");
}
