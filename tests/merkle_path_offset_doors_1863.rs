//! A block merkle path's constructors and its binary reader draw one bound on
//! a leaf's offset (#1863): on each level, below 2 to the power of the levels
//! from it to the root. `MerklePath::new`, `new_unchecked` and `from_binary`
//! are asked for one path at offsets on both sides of the bound of each level,
//! and answer alike.
//!
//! Until #1863 the constructors built a path at an offset outside its tree and
//! this file pinned that. Migration: a caller that builds a path by hand gives
//! each leaf its offset in its own level, below 2 to the power of the levels
//! from it to the root.
#![cfg(all(feature = "transaction", feature = "block"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code: a failed unwrap is the test failing

use bsv_rs::block::merkle_parent;
use bsv_rs::primitives::sha256d;
use bsv_rs::transaction::{MerkleHash, MerklePath, MerklePathLeaf, MockChainTracker, Txid};

const TXID: [u8; 32] = [0x11; 32];
const SIBLING: [u8; 32] = [0x22; 32];

fn hash(bytes: [u8; 32]) -> MerkleHash {
    MerkleHash::from_wire_bytes(bytes)
}

/// The bytes this crate's writer writes for `path`, valid or not.
fn written(path: &[Vec<MerklePathLeaf>]) -> Vec<u8> {
    MerklePath {
        block_height: 100,
        path: path.to_vec(),
    }
    .to_binary()
    .expect("the writer judges no offset")
}

/// A path of `levels` levels proving `TXID` at `offset`, each level holding the
/// one sibling the climb reads, and the root it climbs to.
fn climb(levels: usize, offset: u64) -> (Vec<Vec<MerklePathLeaf>>, [u8; 32]) {
    let mut path = vec![vec![MerklePathLeaf::new_txid(
        offset,
        Txid::from_wire_bytes(TXID),
    )]];
    path.resize(levels, Vec::new());
    let (mut at, mut working) = (offset, TXID);
    for (level, leaves) in path.iter_mut().enumerate() {
        let beside = sha256d(&[SIBLING, [level as u8; 32]].concat());
        leaves.push(MerklePathLeaf::new(at ^ 1, hash(beside)));
        working = if at & 1 == 1 {
            merkle_parent(&beside, &working)
        } else {
            merkle_parent(&working, &beside)
        };
        at >>= 1;
    }
    (path, working)
}

/// The number of offsets `level` of a tree of `levels` levels holds.
fn width(levels: usize, level: usize) -> u128 {
    1u128 << (levels - level)
}

/// Offsets around `width`, the ones a leaf's `u64` holds: `(offset, inside)`.
fn around(width: u128) -> Vec<(u64, bool)> {
    let near = [
        0,
        width / 2,
        width - 2,
        width - 1,
        width,
        width + 1,
        width * 2 - 1,
        width * 2,
        u128::from(u64::MAX),
    ];
    let mut offsets: Vec<(u64, bool)> = near
        .into_iter()
        .filter_map(|offset| Some((u64::try_from(offset).ok()?, offset < width)))
        .collect();
    offsets.sort_unstable();
    offsets.dedup();
    offsets
}

/// Whether each door takes `path`: `new`, `new_unchecked`, `from_binary`.
fn doors(path: &[Vec<MerklePathLeaf>]) -> [bool; 3] {
    [
        MerklePath::new(100, path.to_vec()).is_ok(),
        MerklePath::new_unchecked(100, path.to_vec()).is_ok(),
        MerklePath::from_binary(&written(path)).is_ok(),
    ]
}

/// The proven leaf on both sides of level 0's bound, in trees of 1 to 64
/// levels: the three doors give one verdict, the bound's, and a path taken
/// climbs to its root.
#[test]
fn the_three_doors_answer_a_proven_offset_alike_1863() {
    let (mut inside, mut outside) = (0, 0);
    for levels in 1..=64 {
        for (offset, within) in around(width(levels, 0)) {
            let (path, root) = climb(levels, offset);
            assert_eq!(doors(&path), [within; 3], "{levels} levels, {offset}");
            if within {
                let read = MerklePath::new(100, path).unwrap();
                let proven = read.compute_root(Some(Txid::from_wire_bytes(TXID)));
                assert_eq!(*proven.unwrap().as_wire_bytes(), root);
                inside += 1;
            } else {
                outside += 1;
            }
        }
    }
    println!("inside {inside}, outside {outside}");
    assert!(inside >= 64 * 3 && outside >= 60 * 4, "{inside} {outside}");
}

/// One leaf more on each level in turn, on both sides of that level's bound,
/// beside a proof that does not read it: `new_unchecked` and `from_binary` give
/// one verdict, the bound's. (`new` takes no leaf above level 0 that no proof
/// reads, so it takes neither side.) On level 0 the leaf is a duplicate marker,
/// since a hash there climbs to a root of its own.
#[test]
fn the_unchecked_constructor_and_the_reader_answer_a_leaf_of_every_level_alike_1863() {
    let (mut inside, mut outside) = (0, 0);
    for levels in 1..=64 {
        let (path, _) = climb(levels, 0);
        for level in 0..levels {
            for (offset, within) in around(width(levels, level)) {
                if offset < 2 {
                    continue; // the proof's own two nodes
                }
                let mut path = path.clone();
                path[level].push(if level == 0 {
                    MerklePathLeaf::new_duplicate(offset)
                } else {
                    MerklePathLeaf::new(offset, hash(SIBLING))
                });
                let [strict, unchecked, read] = doors(&path);
                let at = format!("{levels} levels, level {level}, {offset}");
                assert_eq!([unchecked, read], [within; 2], "{at}");
                assert!(!strict || (level == 0 && within), "{at}");
                if within {
                    inside += 1;
                } else {
                    outside += 1;
                }
            }
        }
    }
    println!("inside {inside}, outside {outside}");
    assert!(inside > 4_000 && outside > 6_000, "{inside} {outside}");
}

/// The words each constructor refuses `path` in: `new`, then `new_unchecked`.
fn refusals(path: &[Vec<MerklePathLeaf>]) -> [String; 2] {
    [
        MerklePath::new(100, path.to_vec()),
        MerklePath::new_unchecked(100, path.to_vec()),
    ]
    .map(|refused| refused.expect_err("outside the tree").to_string())
}

/// The refusal names the offset, its level and the tree. Above level 0 it is
/// `new_unchecked`'s alone: `new` has refused the offset before it, as one no
/// transaction of level 0 needs, in the words it had before #1863.
#[test]
fn an_offset_outside_the_tree_is_refused_in_these_words_1863() {
    let (path, _) = climb(1, 2);
    let words = "merkle path error: Invalid offset: 2, at height: 0, outside a tree of 1 levels";
    assert_eq!(refusals(&path), [words; 2]);

    let (mut path, _) = climb(3, 0);
    path[1].push(MerklePathLeaf::new(4, hash(SIBLING)));
    assert_eq!(
        refusals(&path),
        [
            "merkle path error: Invalid offset: 4, at height: 1, with legal offsets: 1",
            "merkle path error: Invalid offset: 4, at height: 1, outside a tree of 3 levels",
        ]
    );
}

/// The tree's bound is judged last: a path with an offset outside its tree that
/// was refused for something else before #1863 is refused in the same words.
#[test]
fn a_path_refused_before_the_bound_keeps_its_words_1863() {
    let txid = |offset| MerklePathLeaf::new_txid(offset, Txid::from_wire_bytes(TXID));
    let beside = |offset| MerklePathLeaf::new(offset, hash(SIBLING));
    let other = |offset| MerklePathLeaf::new(offset, hash([offset as u8; 32]));
    let (mut twice_above, _) = climb(2, 0);
    twice_above[1].extend([beside(2), beside(2)]);
    let legal = "Invalid offset: 2, at height: 1, with legal offsets: 1";
    let cases = [
        (
            vec![vec![txid(2), txid(2)]],
            ["Duplicate offset: 2, at height: 0"; 2],
        ),
        (twice_above, [legal, "Duplicate offset: 2, at height: 1"]),
        (
            vec![vec![txid(2)]],
            ["MissingSibling { level: 0, offset: 3 }"; 2],
        ),
        (
            vec![vec![txid(0), beside(1), other(2), other(3)]],
            ["Mismatched roots"; 2],
        ),
        (
            vec![vec![MerklePathLeaf::new_duplicate(2)]],
            ["Transaction ID is undefined"; 2],
        ),
    ];
    for (path, words) in cases {
        let words = words.map(|words| format!("merkle path error: {words}"));
        assert_eq!(refusals(&path), words, "{path:?}");
    }
}

/// `verify` reads a leaf's offset for its coinbase rule, offset 0. The offset
/// that climbs as offset 0 does and is not 0 is the tree's width, outside it:
/// neither constructor builds such a path, so none reaches the rule.
#[tokio::test]
async fn no_constructor_builds_a_path_that_climbs_as_the_coinbase_at_another_offset_1863() {
    for levels in 1..=63 {
        let (coinbase, root) = climb(levels, 0);
        let (aliased, same) = climb(levels, 1 << levels);
        assert_eq!(root, same, "the climbs hash alike");
        assert!(MerklePath::new(100, aliased.clone()).is_err());
        assert!(MerklePath::new_unchecked(100, aliased).is_err());

        // At its own offset the path is built, and the rule judges it.
        let path = MerklePath::new(100, coinbase).unwrap();
        let mut young = MockChainTracker::new(150);
        young.add_root(100, hash(root).to_string());
        let mut deep = MockChainTracker::new(250);
        deep.add_root(100, hash(root).to_string());
        let txid = Txid::from_wire_bytes(TXID);
        assert!(!path.verify(txid, &young).await.unwrap(), "{levels}");
        assert!(path.verify(txid, &deep).await.unwrap(), "{levels}");
    }
}
