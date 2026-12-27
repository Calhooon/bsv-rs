#![cfg(test)]
//! `MerklePath::position_of` (#1846), on trees built here, level by level, and on paths from
//! every door a path comes through: `from_leaves`, `new`, `new_unchecked`, the fields set by
//! hand, and the binary reader.

use super::merkle_path::{MerkleHash, MerklePath, MerklePathLeaf};
use super::Txid;
use crate::block::{merkle_parent, merkle_root};

type Hash32 = [u8; 32];

/// A hash no other `(a, b)` gives.
fn id(a: u64, b: u64) -> Hash32 {
    let (mut left, mut right) = ([0x5a; 32], [0xa5; 32]);
    left[..8].copy_from_slice(&a.to_le_bytes());
    right[..8].copy_from_slice(&b.to_le_bytes());
    merkle_parent(&left, &right)
}

fn block(n: usize) -> Vec<Hash32> {
    (0..n as u64).map(|i| id(n as u64, i)).collect()
}

fn txid(hash: Hash32) -> Txid {
    Txid::from_wire_bytes(hash)
}

fn hash(bytes: Hash32) -> MerkleHash {
    MerkleHash::from_wire_bytes(bytes)
}

/// The tree of `leaves`, level 0 to the root: the last node of an odd level pairs with itself.
fn tree(leaves: &[Hash32]) -> Vec<Vec<Hash32>> {
    let mut levels = vec![leaves.to_vec()];
    while levels.last().unwrap().len() > 1 {
        let below = levels.last().unwrap();
        let pair = |pair: &[Hash32]| merkle_parent(&pair[0], pair.get(1).unwrap_or(&pair[0]));
        let above = below.chunks(2).map(pair).collect();
        levels.push(above);
    }
    assert_eq!(levels.last().unwrap()[0], merkle_root(leaves).root);
    levels
}

/// The place in `levels[level]` of the node the padded tree shows at `offset` of that level:
/// `offset` itself for a node of the block, and the node a padding copies for one past it.
fn shown(levels: &[Vec<Hash32>], level: usize, offset: u64) -> usize {
    let top = levels.len() - 1;
    let mut at = 0usize;
    for below in (level..top).rev() {
        let right = ((offset >> (below - level)) & 1) as usize;
        let child = 2 * at + right;
        at = if child < levels[below].len() {
            child
        } else {
            2 * at
        };
    }
    at
}

/// How the node beside the working hash is written where it equals it.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Twin {
    Hash,
    Marker,
}

/// The levels of a path that climbs from `offset` of the padded tree to the block's root: the
/// leaf flagged as a txid, each node beside the climb at its own offset.
fn levels_from(levels: &[Vec<Hash32>], offset: u64, twin: Twin) -> Vec<Vec<MerklePathLeaf>> {
    let own = levels[0][shown(levels, 0, offset)];
    if levels.len() == 1 {
        return vec![vec![MerklePathLeaf::new_txid(offset, txid(own))]];
    }
    let mut path = vec![Vec::new(); levels.len() - 1];
    path[0].push(MerklePathLeaf::new_txid(offset, txid(own)));
    for (level, leaves) in path.iter_mut().enumerate() {
        let (at, beside) = (offset >> level, (offset >> level) ^ 1);
        let node = levels[level][shown(levels, level, beside)];
        let equal = node == levels[level][shown(levels, level, at)];
        leaves.push(if equal && twin == Twin::Marker {
            MerklePathLeaf::new_duplicate(beside)
        } else {
            MerklePathLeaf::new(beside, hash(node))
        });
    }
    path
}

/// The path of `levels` through each door that takes levels: `new`, `new_unchecked`, the
/// fields set by hand, and each of those written and read. A door that refuses gives none.
fn doors(levels: &[Vec<MerklePathLeaf>]) -> Vec<(&'static str, MerklePath)> {
    let by_hand = MerklePath {
        block_height: 7,
        path: levels.to_vec(),
    };
    let built = [
        ("new", MerklePath::new(7, levels.to_vec()).ok()),
        (
            "new_unchecked",
            MerklePath::new_unchecked(7, levels.to_vec()).ok(),
        ),
        ("the fields", Some(by_hand)),
    ];
    let mut paths = Vec::new();
    for (door, path) in built {
        let Some(path) = path else { continue };
        let read = path.to_binary().ok();
        if let Some(read) = read.and_then(|bytes| MerklePath::from_binary(&bytes).ok()) {
            paths.push(("the reader", read));
        }
        paths.push((door, path));
    }
    paths
}

fn refusal(path: &MerklePath, id: Hash32, root: Hash32) -> String {
    path.position_of(txid(id), hash(root))
        .expect_err("refused")
        .to_string()
}

#[test]
fn every_position_of_every_block_of_1_to_128_before_and_after_a_write_and_a_read() {
    let (mut right, mut right_read, mut right_compound) = (0, 0, 0);
    for n in 1..=128usize {
        let leaves = block(n);
        let root = hash(merkle_root(&leaves).root);
        let all: Vec<u64> = (0..n as u64).collect();
        let compound = MerklePath::from_leaves(n as u32, &leaves, &all).unwrap();
        for (i, leaf) in leaves.iter().enumerate() {
            let path = MerklePath::from_leaves(n as u32, &leaves, &[i as u64]).unwrap();
            assert_eq!(path.position_of(txid(*leaf), root).unwrap(), i as u64);
            right += 1;
            let read = MerklePath::from_binary(&path.to_binary().unwrap()).unwrap();
            assert_eq!(read.position_of(txid(*leaf), root).unwrap(), i as u64);
            right_read += 1;
            assert_eq!(compound.position_of(txid(*leaf), root).unwrap(), i as u64);
            right_compound += 1;
        }
    }
    assert_eq!((right, right_read, right_compound), (8_256, 8_256, 8_256));
}

/// The two doors together (#1843): the path `combine_many` answers for proofs of one block
/// gives every transaction it flags that transaction's place in the block. 500 generated groups
/// of two to five paths, single climbs and compound ones, the padding of an odd level written as
/// a marker or as a hash of the same bytes.
#[test]
fn every_flag_of_a_combined_group_is_at_its_place_in_the_block() {
    let (mut groups, mut flags, mut wrong) = (0, 0, 0);
    for g in 0..500u64 {
        let draw =
            |at: u64, below: usize| (id(g, at)[0] as usize * 256 + id(g, at)[1] as usize) % below;
        let n = 1 + draw(0, 128);
        let leaves = block(n);
        let levels = tree(&leaves);
        let root = hash(merkle_root(&leaves).root);
        // paths that write one padding two ways disagree, so a group writes it one way
        let twin = [Twin::Marker, Twin::Hash][draw(1, 2)];
        let mut places = std::collections::BTreeSet::new();
        let paths: Vec<MerklePath> = (0..2 + draw(2, 4) as u64)
            .map(|k| {
                let own = [3, 4, 5].map(|at| draw(10 * k + at, n) as u64);
                if twin == Twin::Marker && k % 2 == 1 {
                    places.extend(own);
                    return MerklePath::from_leaves(7, &leaves, &own).unwrap();
                }
                places.insert(own[0]);
                MerklePath::new(7, levels_from(&levels, own[0], twin)).unwrap()
            })
            .collect();
        let combined = MerklePath::combine_many(&paths).unwrap();
        groups += 1;
        let flagged = combined.txids();
        assert_eq!(flagged.len(), places.len(), "group {g}: every flag is kept");
        for own in flagged {
            let place = leaves.iter().position(|leaf| txid(*leaf) == own).unwrap() as u64;
            assert!(places.contains(&place), "group {g}: no path flags {place}");
            flags += 1;
            wrong += usize::from(combined.position_of(own, root).ok() != Some(place));
        }
    }
    println!("groups {groups}, flags {flags}, position_of wrong {wrong}");
    assert_eq!((groups, wrong), (500, 0));
    assert!(flags > groups, "{flags}");
}

/// The block of three, its tree, and its root.
fn three() -> (Vec<Hash32>, Vec<Vec<Hash32>>, Hash32) {
    let leaves = block(3);
    let levels = tree(&leaves);
    let root = levels[2][0];
    (leaves, levels, root)
}

#[test]
fn a_transaction_the_path_does_not_hold_is_refused() {
    let (leaves, _, root) = three();
    let path = MerklePath::from_leaves(1, &leaves, &[2]).unwrap();
    let why = refusal(&path, leaves[0], root);
    assert!(why.contains("not found in the Merkle Path"), "{why}");
    assert!(why.contains(&txid(leaves[0]).to_string()), "{why}");
}

#[test]
fn a_wrong_root_is_refused() {
    let (leaves, _, root) = three();
    let path = MerklePath::from_leaves(1, &leaves, &[2]).unwrap();
    assert_eq!(path.position_of(txid(leaves[2]), hash(root)).unwrap(), 2);
    let mut other = root;
    other[31] ^= 1;
    let why = refusal(&path, leaves[2], other);
    assert!(why.contains("computes the root"), "{why}");
    // the root of another block, and a node of this one that is not its root
    for other in [merkle_root(&block(4)).root, tree(&leaves)[1][0]] {
        let why = refusal(&path, leaves[2], other);
        assert!(why.contains("computes the root"), "{why}");
    }
}

#[test]
fn the_third_of_three_at_offset_3_is_refused() {
    let (leaves, levels, root) = three();
    for twin in [Twin::Marker, Twin::Hash] {
        let mut path = levels_from(&levels, 3, twin);
        if twin == Twin::Hash {
            // the left node written as a hash that is no leaf of the same bytes at offset 2
            // would be the transaction at offset 2: keep the marker's case apart by the flag
            assert_eq!(path[0][1].hash(), Some(hash(leaves[2])));
            path[0][1] = MerklePathLeaf::new_duplicate(2);
        }
        for (door, path) in doors(&path) {
            assert_eq!(
                *path
                    .compute_root(Some(txid(leaves[2])))
                    .unwrap()
                    .as_wire_bytes(),
                root,
                "{door}: the path proves the transaction to the root"
            );
            let why = refusal(&path, leaves[2], root);
            assert!(
                why.contains("Offset 3 is the right-hand node of two equal nodes at level 0"),
                "{door}: {why}"
            );
        }
    }
}

#[test]
fn the_third_of_three_is_at_offset_2_where_a_hash_beside_it_holds_it_at_offset_3_and_2() {
    let (leaves, levels, root) = three();
    // offset 3 flagged, offset 2 the same bytes as a hash: the lowest offset is the one judged
    let path = levels_from(&levels, 3, Twin::Hash);
    let seen = doors(&path);
    assert!(seen.len() >= 3, "{}", seen.len());
    for (door, path) in seen {
        let at = path.position_of(txid(leaves[2]), hash(root));
        assert_eq!(at.unwrap(), 2, "{door}");
    }
}

#[test]
fn the_sixth_of_six_at_offset_7_is_refused_where_the_equal_pair_is_one_level_up() {
    let leaves = block(6);
    let levels = tree(&leaves);
    let root = levels[3][0];
    // offsets 6 and 7 of the padded tree show the fifth and the sixth again
    let own = MerklePathLeaf::new_txid(7, txid(leaves[5]));
    let fifth = MerklePathLeaf::new(6, hash(leaves[4]));
    let first_four = MerklePathLeaf::new(0, hash(levels[2][0]));
    for beside in [
        MerklePathLeaf::new(2, hash(levels[1][2])),
        MerklePathLeaf::new_duplicate(2),
    ] {
        let path = vec![
            vec![fifth.clone(), own.clone()],
            vec![beside],
            vec![first_four.clone()],
        ];
        let seen = doors(&path);
        assert!(seen.len() >= 3, "{}", seen.len());
        for (door, path) in seen {
            assert_eq!(
                *path
                    .compute_root(Some(txid(leaves[5])))
                    .unwrap()
                    .as_wire_bytes(),
                root,
                "{door}"
            );
            let why = refusal(&path, leaves[5], root);
            assert!(
                why.contains("Offset 7 is the right-hand node of two equal nodes at level 1"),
                "{door}: {why}"
            );
        }
    }
    // and at its own place it is answered
    let path = MerklePath::from_leaves(1, &leaves, &[5]).unwrap();
    assert_eq!(path.position_of(txid(leaves[5]), hash(root)).unwrap(), 5);
}

#[test]
fn offset_6_in_a_path_of_two_levels_is_refused() {
    let (own, beside, above) = (id(900, 0), id(900, 1), id(900, 2));
    // offset 6 is even and its half, 3, is odd
    let root = merkle_parent(&above, &merkle_parent(&own, &beside));
    let path = vec![
        vec![
            MerklePathLeaf::new_txid(6, txid(own)),
            MerklePathLeaf::new(7, hash(beside)),
        ],
        vec![MerklePathLeaf::new(2, hash(above))],
    ];
    let mut by = Vec::new();
    for (door, path) in doors(&path) {
        assert_eq!(
            *path.compute_root(Some(txid(own))).unwrap().as_wire_bytes(),
            root,
            "{door}"
        );
        let why = refusal(&path, own, root);
        assert!(
            why.contains("Offset 6 lies outside a tree of 2 levels"),
            "{door}: {why}"
        );
        by.push(door);
    }
    // the fields hold it; the constructors and the reader refuse it (#1863)
    assert_eq!(by, ["the fields"]);
}

#[test]
fn the_third_of_three_at_offset_2_is_answered_where_its_padding_is_written_as_a_hash() {
    let (leaves, levels, root) = three();
    let path = vec![
        vec![
            MerklePathLeaf::new_txid(2, txid(leaves[2])),
            MerklePathLeaf::new(3, hash(leaves[2])),
        ],
        vec![MerklePathLeaf::new(0, hash(levels[1][0]))],
    ];
    let seen = doors(&path);
    assert!(seen.len() >= 3, "{}", seen.len());
    for (door, path) in seen {
        let at = path.position_of(txid(leaves[2]), hash(root));
        assert_eq!(at.unwrap(), 2, "{door}");
    }
}

#[test]
fn a_block_of_one_transaction_is_position_0_and_no_other() {
    let own = id(1, 0);
    let path = MerklePath::from_coinbase_txid(txid(own), 1);
    assert_eq!(path.position_of(txid(own), hash(own)).unwrap(), 0);
    for offset in [1, 2, 3, u64::MAX] {
        let path = MerklePath {
            block_height: 1,
            path: vec![vec![MerklePathLeaf::new_txid(offset, txid(own))]],
        };
        assert!(path.position_of(txid(own), hash(own)).is_err(), "{offset}");
    }
    let none = MerklePath {
        block_height: 1,
        path: Vec::new(),
    };
    assert!(none.position_of(txid(own), hash(own)).is_err());
}

/// A path of `levels` levels that climbs from `offset` by the low `levels` bits of it, with
/// its root: nodes that no two of are equal.
fn climb(levels: usize, offset: u64) -> (Hash32, Vec<Vec<MerklePathLeaf>>, Hash32) {
    let own = id(1_000 + levels as u64, offset);
    let mut working = own;
    let mut path = vec![Vec::new(); levels];
    path[0].push(MerklePathLeaf::new_txid(offset, txid(own)));
    for (level, leaves) in path.iter_mut().enumerate() {
        let at = offset.checked_shr(level as u32).unwrap_or(0);
        let beside = id(2_000 + level as u64, offset);
        leaves.push(MerklePathLeaf::new(at ^ 1, hash(beside)));
        working = if at & 1 == 1 {
            merkle_parent(&beside, &working)
        } else {
            merkle_parent(&working, &beside)
        };
    }
    (own, path, working)
}

/// Requirement (1): the offset is answered only inside the tree, whatever built the path.
#[test]
fn an_offset_outside_the_tree_is_never_answered_on_a_path_from_any_door() {
    let (mut inside, mut outside, mut answered_outside) = (0, 0, 0);
    let mut by_door = std::collections::BTreeMap::new();
    for levels in 1..=64usize {
        // the last offset inside, and where the tree has a bound, offsets from it on
        let bound = 1u64.checked_shl(levels as u32);
        let last = bound.map_or(u64::MAX, |bound| bound - 1);
        let mut offsets = vec![(0, true), (last, true), (last / 2, true)];
        if let Some(bound) = bound {
            let past = [
                bound,
                bound + 1,
                bound + (bound - 1),
                bound.wrapping_mul(2),
                u64::MAX,
            ];
            offsets.extend(past.into_iter().filter(|o| *o >= bound).map(|o| (o, false)));
        }
        for (offset, within) in offsets {
            let (own, path, root) = climb(levels, offset);
            let seen = doors(&path);
            for door in ["new", "new_unchecked", "the fields"] {
                // a path outside its tree is held by hand alone (#1863)
                assert_eq!(
                    seen.iter().any(|(name, _)| *name == door),
                    within || door == "the fields",
                    "{door}: offset {offset} of {levels} levels"
                );
            }
            for (door, path) in seen {
                let proven = path.compute_root(Some(txid(own))).unwrap();
                assert_eq!(*proven.as_wire_bytes(), root, "{door} {levels} {offset}");
                let answer = path.position_of(txid(own), hash(root));
                if within {
                    assert_eq!(answer.unwrap(), offset, "{door} {levels} {offset}");
                    inside += 1;
                } else {
                    outside += 1;
                    *by_door.entry(door).or_insert(0) += 1;
                    match answer {
                        Ok(_) => answered_outside += 1,
                        Err(why) => assert!(
                            why.to_string().contains("lies outside a tree of"),
                            "{door} {levels} {offset}: {why}"
                        ),
                    }
                }
            }
        }
    }
    println!("inside {inside}, outside {outside} {by_door:?}, answered outside {answered_outside}");
    assert_eq!(answered_outside, 0);
    assert!(
        inside >= 64 * 3 * 3 && outside >= 63 * 3,
        "{inside} {outside}"
    );
    assert_eq!(by_door.keys().collect::<Vec<_>>(), [&"the fields"]);
}

/// `from_leaves` builds no path for a position past the last leaf, so none to ask.
#[test]
fn from_leaves_builds_no_path_past_the_last_leaf() {
    for n in 1..=128usize {
        let leaves = block(n);
        for past in [
            n as u64,
            n as u64 + 1,
            (n as u64).next_power_of_two(),
            u64::MAX,
        ] {
            if past >= n as u64 {
                assert!(MerklePath::from_leaves(1, &leaves, &[past]).is_err());
                assert!(MerklePath::from_leaves(1, &leaves, &[0, past]).is_err());
            }
        }
    }
}

/// Requirement (2): for every block of 1 to 128 and every offset of its padded tree, a path
/// that climbs from that offset to the block's root answers the offset where it is a place of
/// the block and no place a padding shows.
#[test]
fn no_transaction_is_reported_at_a_place_a_padding_shows() {
    let (mut real, mut shown_only, mut answered, mut lowest) = (0, 0, 0, 0);
    for n in 1..=128usize {
        let leaves = block(n);
        let levels = tree(&leaves);
        let root = merkle_root(&leaves).root;
        let width = 1u64 << (levels.len() - 1);
        for offset in 0..width {
            let at = shown(&levels, 0, offset);
            let own = leaves[at];
            for twin in [Twin::Marker, Twin::Hash] {
                let path = levels_from(&levels, offset, twin);
                let seen = doors(&path);
                assert!(
                    seen.iter().any(|(door, _)| *door == "new_unchecked"),
                    "{n} {offset}"
                );
                for (door, path) in seen {
                    let proven = path.compute_root(Some(txid(own))).unwrap();
                    assert_eq!(*proven.as_wire_bytes(), root, "{door} {n} {offset}");
                    let answer = path.position_of(txid(own), hash(root));
                    if (offset as usize) < n {
                        assert_eq!(answer.unwrap(), offset, "{door} {n} {offset} {twin:?}");
                        real += 1;
                        continue;
                    }
                    shown_only += 1;
                    match answer {
                        // the bytes beside it, written as a hash, are the transaction's own
                        // at a lower offset: that offset is judged, and it is its place
                        Ok(place) if twin == Twin::Hash && place as usize == at => lowest += 1,
                        Ok(_) => answered += 1,
                        Err(why) => assert!(
                            why.to_string()
                                .contains("is the right-hand node of two equal"),
                            "{door} {n} {offset} {twin:?}: {why}"
                        ),
                    }
                }
            }
        }
    }
    println!(
        "places of a block {real}, places a padding shows {shown_only}, of them answered \
         {answered}, judged at the lower offset that holds the same bytes {lowest}"
    );
    assert_eq!(answered, 0);
    assert!(
        real >= 8_256 * 2 * 3 && shown_only >= 1_000,
        "{real} {shown_only}"
    );
}

#[test]
fn the_lowest_offset_that_holds_the_transaction_is_the_one_judged() {
    // a list that repeats its two transactions keeps the root of the two
    let leaves = block(2);
    let pair = merkle_parent(&leaves[0], &leaves[1]);
    let root = merkle_parent(&pair, &pair);
    for order in [[0u64, 2], [2, 0]] {
        let level0 = order.map(|offset| MerklePathLeaf::new_txid(offset, txid(leaves[0])));
        let mut level0 = level0.to_vec();
        level0.push(MerklePathLeaf::new(1, hash(leaves[1])));
        level0.push(MerklePathLeaf::new(3, hash(leaves[1])));
        let path = MerklePath {
            block_height: 1,
            path: vec![level0, vec![]],
        };
        assert_eq!(
            path.position_of(txid(leaves[0]), hash(root)).unwrap(),
            0,
            "{order:?}"
        );
    }
    // alone at offset 2 it is the right-hand copy, one level up
    let path = MerklePath {
        block_height: 1,
        path: vec![
            vec![
                MerklePathLeaf::new_txid(2, txid(leaves[0])),
                MerklePathLeaf::new(3, hash(leaves[1])),
            ],
            vec![MerklePathLeaf::new(0, hash(pair))],
        ],
    };
    let why = refusal(&path, leaves[0], root);
    assert!(
        why.contains("Offset 2 is the right-hand node of two equal nodes at level 1"),
        "{why}"
    );
}

/// Rule 2 is `compute_root`'s climb with the transaction named: what it refuses is refused
/// here in its words, a level that lacks the node beside the climb and a step it does not take
/// (the pair of `merkle_path_walk`'s own tests).
#[test]
fn what_compute_root_refuses_for_a_named_transaction_is_refused_in_its_words() {
    let (leaves, levels, root) = three();
    let lacking = MerklePath {
        block_height: 1,
        path: vec![
            vec![MerklePathLeaf::new_txid(0, txid(leaves[0]))],
            vec![MerklePathLeaf::new(1, hash(levels[1][1]))],
        ],
    };
    let pair = crate::primitives::from_hex(
        "40787e2b013ab07cad586de9433539ffc6c8d5710e46c423fe7a1dad88ad694f\
         cb93d10fb7000000000451515151ffffffff01a0860100000000000000000000",
    )
    .unwrap();
    let (left, right): (Hash32, Hash32) = (
        pair[..32].try_into().unwrap(),
        pair[32..].try_into().unwrap(),
    );
    let step = MerklePath {
        block_height: 1,
        path: vec![vec![
            MerklePathLeaf::new_txid(0, txid(left)),
            MerklePathLeaf::new(1, hash(right)),
        ]],
    };
    for (path, own, root) in [
        (lacking, leaves[0], root),
        (step, left, merkle_parent(&left, &right)),
    ] {
        let theirs = path.compute_root(Some(txid(own))).unwrap_err().to_string();
        assert_eq!(refusal(&path, own, root), theirs);
        // unnamed, the same path computes the root: the refusal is the named climb's
        if let Ok(unnamed) = path.compute_root(None) {
            assert_eq!(*unnamed.as_wire_bytes(), root);
        }
    }
}
