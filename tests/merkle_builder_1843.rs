//! A merkle root built one leaf at a time, a root of subtrees and a path from a list of leaves
//! (#1843), held to `merkle_root` and to a tree written here from SV Node's
//! own test (v1.2.3 `src/test/merkle_tests.cpp:27-76`).
//!
//! The rule is `src/consensus/merkle.cpp` at the same tag: an empty list and one leaf `:249-255`,
//! the pairs `:263-267`, the odd last leaf `:269-270`, the lift `:215-222,239-244`, the flag
//! `:210-213`, the branch `:284-289`. The specification's corpora are asked in `spec_corpora.rs`
//! and the builder's heap in `memory_profiling.rs`.
#![cfg(all(feature = "block", feature = "transaction"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code: a failed unwrap is the test failing

use bsv_rs::block::{
    merkle_parent, merkle_root, merkle_root_of_subtrees, MerkleRoot, MerkleRootBuilder,
    SubtreeError,
};
use bsv_rs::primitives::{sha256d, Hash32};
use bsv_rs::transaction::{MerkleHash, MerklePath, MerklePathLeaf, Txid};
use bsv_rs::Error;

const HEIGHT: u32 = 900_000;
/// The sizes past 1,024: a power of two and its neighbours, twice, and the issue's own.
const LARGE: [usize; 8] = [4_095, 4_096, 4_097, 65_535, 65_536, 65_537, 99_999, 100_000];

/// `n` leaves, each unlike the others.
fn leaves(n: usize) -> Vec<Hash32> {
    (0..n as u64).map(|i| sha256d(&i.to_le_bytes())).collect()
}

fn built(leaves: &[Hash32]) -> MerkleRoot {
    let mut builder = MerkleRootBuilder::new();
    leaves.iter().for_each(|leaf| builder.push(*leaf));
    assert_eq!(builder.len(), leaves.len() as u64);
    assert_eq!(builder.is_empty(), leaves.is_empty());
    builder.root()
}

/// Every level of the tree, the leaves first (`merkle_tests.cpp:27-59`).
fn tree(leaves: &[Hash32]) -> Vec<Vec<Hash32>> {
    let mut levels = vec![leaves.to_vec()];
    while levels.last().unwrap().len() > 1 {
        let below = levels.last().unwrap();
        let parents = below.chunks(2);
        let parents = parents.map(|pair| merkle_parent(&pair[0], pair.last().unwrap()));
        let parents = parents.collect();
        levels.push(parents);
    }
    levels
}

/// The branch of the leaf at `at` (`merkle_tests.cpp:62-76`): beside an odd last node, itself.
fn branch(tree: &[Vec<Hash32>], at: usize) -> Vec<Hash32> {
    let below_the_root = &tree[..tree.len() - 1];
    let beside = |(h, level): (usize, &Vec<Hash32>)| level[((at >> h) ^ 1).min(level.len() - 1)];
    below_the_root.iter().enumerate().map(beside).collect()
}

/// The path of the leaf at `at` alone, written from the tree.
fn path_of(tree: &[Vec<Hash32>], at: usize) -> MerklePath {
    let txid = MerklePathLeaf::new_txid(at as u64, Txid::from_wire_bytes(tree[0][at]));
    let mut path = Vec::new();
    for (h, level) in tree[..tree.len() - 1].iter().enumerate() {
        let sibling = (at >> h) ^ 1;
        path.push(vec![match level.get(sibling) {
            Some(hash) => MerklePathLeaf::new(sibling as u64, MerkleHash::from_wire_bytes(*hash)),
            None => MerklePathLeaf::new_duplicate(sibling as u64),
        }]);
    }
    match path.first_mut() {
        Some(level) => level.insert(at & 1, txid),
        None => path.push(vec![txid]),
    }
    MerklePath {
        block_height: HEIGHT,
        path,
    }
}

fn refusal<T: std::fmt::Debug>(answer: Result<T, Error>) -> String {
    match answer.unwrap_err() {
        Error::MerklePathError(why) => why,
        other => panic!("{other:?}"),
    }
}

// ============================================================================
// The builder
// ============================================================================

/// Asked after each leaf at every size to 1,024 and at the large ones, and filled anew for each
/// large one.
#[test]
fn the_builder_answers_as_the_whole_list_at_every_size() {
    let all = leaves(100_000);
    let mut builder = MerkleRootBuilder::new();
    let mut sizes = 0;
    for n in 0..=all.len() {
        if n > 0 {
            builder.push(all[n - 1]);
        }
        if n <= 1_024 || LARGE.contains(&n) {
            let whole = merkle_root(&all[..n]);
            assert_eq!(builder.root(), whole, "{n} leaves");
            assert_eq!(builder.root(), whole, "{n} leaves, asked again");
            assert_eq!(built(&all[..n]), whole, "{n} leaves, a new builder");
            assert_eq!(builder.len(), n as u64);
            assert!(!whole.mutated);
            sizes += 1;
        }
    }
    println!("the builder: {sizes} sizes");
    assert_eq!(sizes, 1_025 + LARGE.len());
    let empty = MerkleRootBuilder::new().root();
    assert_eq!((empty.root, empty.mutated), ([0; 32], false));
}

/// Every suffix of every list of 1 to 64 leaves repeated once, the empty suffix included. One
/// list a size is flagged: the suffix of as many leaves as the size's lowest set bit.
#[test]
fn a_repeated_suffix_is_flagged_once_a_size() {
    let (mut lists, mut flagged) = (0, 0);
    for n in 1..=64_usize {
        for suffix in 0..=n {
            let mut list = leaves(n);
            list.extend_from_within(n - suffix..);
            let ours = built(&list);
            assert_eq!(ours, merkle_root(&list), "{n} leaves, {suffix} repeated");
            assert_eq!(ours.root, tree(&list).last().unwrap()[0]);
            assert_eq!(ours.mutated, suffix == 1 << n.trailing_zeros());
            lists += 1;
            flagged += usize::from(ours.mutated);
        }
    }
    println!("mutation: {lists} lists, {flagged} flagged");
    assert_eq!((lists, flagged), (2_144, 64));

    let six = leaves(6);
    let eight = [&six[..], &six[4..]].concat();
    assert_eq!(built(&eight).root, merkle_root(&six).root);
    assert!(built(&eight).mutated && !built(&six).mutated);
}

/// Up to three repetitions one after another, each of the size's lowest set bit, keep the root
/// and set the flag (`merkle_tests.cpp:88-161`).
#[test]
fn repeated_repetitions_keep_the_root_and_set_the_flag() {
    for n in 1..=300_usize {
        let mut list = leaves(n);
        let root = merkle_root(&list).root;
        for _ in 0..3 {
            let last = 1 << list.len().trailing_zeros();
            if last >= list.len() {
                break;
            }
            list.extend_from_within(list.len() - last..);
            let ours = built(&list);
            assert_eq!((ours.root, ours.mutated), (root, true), "{n} leaves");
            assert_eq!(ours, merkle_root(&list));
        }
    }
}

/// Every list of up to 7 leaves of three values: equal siblings at every place and level, and
/// each cut into subtrees at every size.
#[test]
fn every_short_list_of_three_values_agrees_whole_built_and_cut() {
    let mut flagged = 0;
    for n in 0..=7_usize {
        for code in 0..3_usize.pow(u32::try_from(n).unwrap()) {
            let digit = |i| u8::try_from(code / 3_usize.pow(i) % 3).unwrap();
            let list: Vec<Hash32> = (0..n).map(|i| [digit(i as u32); 32]).collect();
            let whole = merkle_root(&list);
            assert_eq!(built(&list), whole, "{list:?}");
            for size in [1, 2, 4, 8] {
                assert_eq!(cut(&list, size), Ok(whole), "{size}: {list:?}");
            }
            flagged += usize::from(whole.mutated);
        }
    }
    assert!(flagged > 1_000, "{flagged}");
}

// ============================================================================
// Subtrees
// ============================================================================

/// The root of `list` through its subtrees of `size` leaves.
fn cut(list: &[Hash32], size: usize) -> Result<MerkleRoot, SubtreeError> {
    let subtrees: Vec<(MerkleRoot, u64)> = list
        .chunks(size)
        .map(|part| (merkle_root(part), part.len() as u64))
        .collect();
    merkle_root_of_subtrees(&subtrees)
}

/// Every size to 300 leaves and every power of two to 512: a last subtree of every length, and
/// one subtree alone where the list is no longer than it.
#[test]
fn a_list_cut_into_subtrees_has_the_lists_root() {
    let all = leaves(300);
    for n in 0..=all.len() {
        let whole = merkle_root(&all[..n]);
        for bits in 0..=9 {
            assert_eq!(cut(&all[..n], 1 << bits), Ok(whole), "{n} by 2^{bits}");
        }
    }
}

#[test]
fn subtrees_that_are_not_the_lists_are_refused() {
    let of = |n: usize| (merkle_root(&leaves(n)), n as u64);
    let answer = |lengths: &[usize]| {
        let subtrees: Vec<_> = lengths.iter().map(|&n| of(n)).collect();
        merkle_root_of_subtrees(&subtrees)
    };
    let unlike = |index, leaves, first| {
        Err(SubtreeError::UnlikeTheFirst {
            index,
            leaves,
            first,
        })
    };
    // the leading subtree is no power of two, whatever follows
    for lengths in [&[3, 2][..], &[3, 3], &[6, 6, 1], &[5, 0]] {
        let leaves = lengths[0] as u64;
        assert_eq!(answer(lengths), Err(SubtreeError::NotPowerOfTwo { leaves }));
    }
    // the last is larger than the others, by one leaf and by a power of two
    assert_eq!(answer(&[4, 5]), unlike(1, 5, 4));
    assert_eq!(answer(&[4, 8]), unlike(1, 8, 4));
    assert_eq!(answer(&[1, 1, 2]), unlike(2, 2, 1));
    // one before the last is smaller or larger
    assert_eq!(answer(&[4, 2, 4]), unlike(1, 2, 4));
    assert_eq!(answer(&[4, 4, 3, 1]), unlike(2, 3, 4));
    assert_eq!(answer(&[4, 8, 4]), unlike(1, 8, 4));
    // a subtree of no leaves
    assert_eq!(answer(&[0]), Err(SubtreeError::Empty { index: 0 }));
    assert_eq!(answer(&[0, 4]), Err(SubtreeError::Empty { index: 0 }));
    assert_eq!(answer(&[4, 4, 0]), Err(SubtreeError::Empty { index: 2 }));
    // one subtree of any number of leaves is the whole list, and none the empty one
    for n in 1..=9 {
        assert_eq!(answer(&[n]), Ok(of(n).0), "{n}");
    }
    assert_eq!(answer(&[]), Ok(merkle_root(&[])));
    // the widest counts, two of which pass 64 bits
    let wide = (of(1).0, 1 << 63);
    assert!(merkle_root_of_subtrees(&[wide, wide, wide]).is_ok());
    assert!(merkle_root_of_subtrees(&[wide, (of(1).0, u64::MAX)]).is_err());
}

/// The flag is a subtree's own or that of two equal subtrees; a lift sets none.
#[test]
fn the_flag_of_subtrees_is_the_lists() {
    let plain = |byte: u8| MerkleRoot {
        root: [byte; 32],
        mutated: false,
    };
    let flag = |subtrees: &[(MerkleRoot, u64)]| merkle_root_of_subtrees(subtrees).unwrap().mutated;
    assert!(!flag(&[(plain(1), 4), (plain(2), 1)]));
    assert!(!flag(&[(plain(1), 4), (plain(2), 4), (plain(3), 4)]));
    assert!(flag(&[(plain(1), 4), (plain(1), 4)]));
    for at in 0..3 {
        let mut subtrees = [(plain(1), 4), (plain(2), 4), (plain(3), 2)];
        subtrees[at].0.mutated = true;
        assert!(flag(&subtrees), "{at}");
    }
}

// ============================================================================
// Paths
// ============================================================================

/// The path of one leaf: written, read back, its root the list's, its nodes the node's branch.
fn holds_one_leaf(list: &[Hash32], tree: &[Vec<Hash32>], root: Hash32, at: usize) {
    let path = MerklePath::from_leaves(HEIGHT, list, &[at as u64]).unwrap();
    let what = format!("{at} of {}", list.len());
    let bytes = path.to_binary().unwrap();
    assert_eq!(bytes, path_of(tree, at).to_binary().unwrap(), "{what}");

    let read = MerklePath::from_binary(&bytes).unwrap();
    assert_eq!(read.block_height, HEIGHT);
    let txid = Txid::from_wire_bytes(list[at]);
    assert_eq!(read.txids(), [txid], "{what}");
    let computed = read.compute_root(Some(txid)).unwrap();
    assert_eq!(*computed.as_wire_bytes(), root, "{what}");

    let mut node = list[at];
    let mut beside = Vec::new();
    for (h, level) in read.path.iter().enumerate().take(tree.len() - 1) {
        let sibling = ((at >> h) ^ 1) as u64;
        let held = level.iter().find(|leaf| leaf.offset == sibling).unwrap();
        let hash = held.hash().map_or(node, |hash| *hash.as_wire_bytes());
        assert_eq!(held.is_duplicate(), sibling >= tree[h].len() as u64);
        beside.push(hash);
        node = tree[h + 1][at >> (h + 1)];
    }
    assert_eq!(beside, branch(tree, at), "{what}");
}

#[test]
fn a_path_from_leaves_proves_every_leaf() {
    let all = leaves(100_000);
    let mut paths = 0;
    for n in 1..=128 {
        let (list, tree) = (&all[..n], tree(&all[..n]));
        for at in 0..n {
            holds_one_leaf(list, &tree, merkle_root(list).root, at);
            paths += 1;
        }
    }
    assert_eq!(paths, 8_256);
    for n in LARGE {
        let (list, tree) = (&all[..n], tree(&all[..n]));
        for at in [0, n / 2, n - 1] {
            holds_one_leaf(list, &tree, merkle_root(list).root, at);
            paths += 1;
        }
    }
    println!("paths of one leaf: {paths}");
}

/// One path for many positions: each position computes the list's root, and, where `fold` asks,
/// its bytes are those of a fold of `combine` over the paths of each position alone.
fn holds_many(list: &[Hash32], tree: &[Vec<Hash32>], positions: &[u64], fold: bool) {
    let path = MerklePath::from_leaves(HEIGHT, list, positions).unwrap();
    let bytes = path.to_binary().unwrap();
    let single: Vec<MerklePath> = positions
        .iter()
        .map(|&at| path_of(tree, usize::try_from(at).unwrap()))
        .collect();
    if fold {
        let mut folded = single[0].clone();
        for path in &single[1..] {
            folded.combine(path).unwrap();
        }
        assert_eq!(bytes, folded.to_binary().unwrap(), "{positions:?}");
    }
    let read = MerklePath::from_binary(&bytes).unwrap();
    let txid = |at: &u64| Txid::from_wire_bytes(list[usize::try_from(*at).unwrap()]);
    assert_eq!(read.txids().len(), positions.len());
    for at in positions {
        let root = read.compute_root(Some(txid(at))).unwrap();
        assert_eq!(*root.as_wire_bytes(), tree.last().unwrap()[0]);
    }
    assert!(read
        .txids()
        .iter()
        .eq(positions.iter().map(txid).collect::<Vec<_>>().iter()));
}

#[test]
fn one_path_for_many_positions_is_the_paths_of_each_combined() {
    // every set of positions of every list of up to 9 leaves
    for n in 1..=9_usize {
        let list = leaves(n);
        let tree = tree(&list);
        for set in 1..1_u64 << n {
            let positions: Vec<u64> = (0..n as u64).filter(|at| set >> at & 1 == 1).collect();
            holds_many(&list, &tree, &positions, true);
        }
    }
    // of every list of up to 128 leaves: every position, every second, the ends, a scattered set
    let list = leaves(100_000);
    for n in 1..=128_u64 {
        let (list, tree) = (&list[..n as usize], tree(&list[..n as usize]));
        let sets: [Vec<u64>; 5] = [
            (0..n).collect(),
            (0..n).step_by(2).collect(),
            (0..n).skip(1).step_by(2).chain([n - 1]).collect(),
            vec![0, n - 1],
            (0..n)
                .filter(|at| (at * 37 + n) % 5 == 0 || *at == n / 2)
                .collect(),
        ];
        for mut positions in sets {
            positions.dedup();
            holds_many(list, &tree, &positions, true);
        }
    }
    // 1,000 positions of 100,000 leaves, the last among them
    let positions: Vec<u64> = (0..1_000).map(|i| i * 100 + (i * 37) % 100).collect();
    let positions = [&positions[..999], &[99_999]].concat();
    holds_many(&list, &tree(&list), &positions, false);
    // the order of the positions and a repeated one change nothing
    let bytes = |positions: &[u64]| {
        let path = MerklePath::from_leaves(HEIGHT, &list[..11], positions);
        path.unwrap().to_binary().unwrap()
    };
    assert_eq!(bytes(&[10, 3, 3, 0, 10]), bytes(&[0, 3, 10]));
}

#[test]
fn a_path_from_leaves_refuses_what_it_cannot_prove() {
    let list = leaves(6);
    let answer = |list: &[Hash32], at: &[u64]| refusal(MerklePath::from_leaves(HEIGHT, list, at));
    let empty = "Cannot build a path from an empty list of leaves";
    assert_eq!(answer(&[], &[0]), empty);
    assert_eq!(answer(&[], &[]), empty);
    assert_eq!(answer(&list, &[]), "Cannot build a path for no position");
    for n in 1..=6 {
        for past in [n as u64, n as u64 + 1, 1 << 32, u64::MAX] {
            let why = format!("Position {past} is past the last of {n} leaves");
            assert_eq!(answer(&list[..n], &[past]), why);
            assert_eq!(answer(&list[..n], &[0, past]), why);
        }
    }
    let mutated = "Cannot build a path from a mutated list of leaves";
    for n in 1..=64_usize {
        let mut list = leaves(n);
        list.extend_from_within(n - (1 << n.trailing_zeros())..);
        for at in 0..list.len() as u64 {
            assert_eq!(answer(&list, &[at]), mutated, "{n} leaves, {at}");
        }
    }
    assert_eq!(answer(&[[1; 32], [1; 32], [2; 32]], &[2]), mutated);
    // one leaf twice in a list that is not flagged is proven at each place
    let twice = [[1; 32], [2; 32], [1; 32], [3; 32]];
    let path = MerklePath::from_leaves(HEIGHT, &twice, &[2]).unwrap();
    let root = path.compute_root(None).unwrap();
    assert_eq!(*root.as_wire_bytes(), merkle_root(&twice).root);
}
