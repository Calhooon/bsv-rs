//! What an `Ok` of a path merge promises (#1863), at `MerklePath::combine`,
//! `MerklePath::combine_many` and `Beef::merge_bump`: one result in every order, every flagged
//! transaction in it computes the paths' root, `MerklePath::position_of` places none of them
//! where the block does not have it, and a duplicate marker stands for the node on its left as
//! the result reads it. [`survey`] asks it of generated groups that hold true and false nodes,
//! markers on every level and offsets past the tree; the tests before it hold each rule alone.
#![cfg(all(feature = "transaction", feature = "block"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code: a failed unwrap is the test failing

use bsv_rs::block::{merkle_parent, merkle_root};
use bsv_rs::script::LockingScript;
use bsv_rs::transaction::{
    Beef, MerkleHash, MerklePath, MerklePathLeaf, MockChainTracker, Transaction, TransactionInput,
    TransactionOutput, Txid,
};
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};
use std::collections::BTreeMap;

const DISAGREE: &str = "merkle path error: Cannot combine paths that disagree at an offset";
const NO_CLIMB: &str =
    "merkle path error: Cannot combine paths into one that does not climb to their root";
/// The offset whose double is past 64 bits.
const HALF: u64 = 1 << 63;

type Bytes = [u8; 32];
type Levels = Vec<Vec<MerklePathLeaf>>;

fn plain(offset: u64, bytes: Bytes) -> MerklePathLeaf {
    MerklePathLeaf::new(offset, MerkleHash::from_wire_bytes(bytes))
}

fn flagged(offset: u64, bytes: Bytes) -> MerklePathLeaf {
    MerklePathLeaf::new_txid(offset, Txid::from_wire_bytes(bytes))
}

fn padding(offset: u64) -> MerklePathLeaf {
    MerklePathLeaf::new_duplicate(offset)
}

/// Every level of a block's tree, level 0 first, and the root last.
fn tree(mut nodes: Vec<Bytes>) -> Vec<Vec<Bytes>> {
    let mut levels = Vec::new();
    while nodes.len() > 1 {
        let pair = |two: &[Bytes]| merkle_parent(&two[0], two.last().unwrap());
        let above = nodes.chunks(2).map(pair).collect();
        levels.push(std::mem::replace(&mut nodes, above));
    }
    levels.push(nodes);
    levels
}

/// Puts `leaf` on `level`, in the place of the leaf that holds its offset.
fn put(path: &mut MerklePath, level: usize, leaf: MerklePathLeaf) {
    let leaves = &mut path.path[level];
    leaves.retain(|held| held.offset != leaf.offset);
    leaves.push(leaf);
    leaves.sort_by_key(|leaf| leaf.offset);
}

/// The proof of the transactions at `positions`, each of `more` put on its level.
fn proof(leaves: &[Bytes], positions: &[u64], more: &[(usize, MerklePathLeaf)]) -> MerklePath {
    let mut path = MerklePath::from_leaves(800_000, leaves, positions).unwrap();
    for (level, leaf) in more {
        put(&mut path, *level, leaf.clone());
    }
    path
}

/// The verdict of `combine`, a refusal asked to leave its receiver as it was.
fn combined(one: &MerklePath, other: &MerklePath) -> Result<Levels, String> {
    let mut receiver = one.clone();
    let verdict = receiver.combine(other).map_err(|e| e.to_string());
    if verdict.is_err() {
        assert_eq!(receiver.path, one.path, "a refusal changed the receiver");
        assert_eq!(receiver.block_height, one.block_height);
    }
    verdict.map(|()| receiver.path)
}

/// The one answer of the three doors to a pair, asked in both orders: where `combine` refuses,
/// `merge_bump` keeps the two paths apart, each as it was given.
fn answer(one: &MerklePath, other: &MerklePath) -> Result<Levels, String> {
    let verdict = combined(one, other);
    assert_eq!(verdict, combined(other, one), "the other order of combine");
    for (first, second) in [(one, other), (other, one)] {
        let mut beef = Beef::new();
        beef.merge_bump(first.clone());
        let index = beef.merge_bump(second.clone());
        let held: Vec<&Levels> = beef.bumps().iter().map(|bump| &bump.path).collect();
        match &verdict {
            Ok(path) => assert_eq!((index, held), (0, vec![path])),
            Err(_) => assert_eq!((index, held), (1, vec![&first.path, &second.path])),
        }
    }
    verdict
}

/// `combine_many`'s one answer to every order of `paths`.
fn answer_of_many(paths: &[MerklePath]) -> Result<Levels, String> {
    let ask = |paths: &[MerklePath]| {
        let verdict = MerklePath::combine_many(paths).map_err(|e| e.to_string());
        verdict.map(|path| path.path)
    };
    let verdict = ask(paths);
    let mut order = paths.to_vec();
    for turn in 1..paths.len() {
        order.rotate_left(1);
        assert_eq!(verdict, ask(&order), "order {turn} of combine_many");
    }
    order.reverse();
    assert_eq!(verdict, ask(&order), "a reversed order of combine_many");
    verdict
}

fn eight() -> Vec<Bytes> {
    (1u8..=8).map(|i| [i; 32]).collect()
}

/// One path carries, beside its true proof of transaction 0, two leaves at 6 and 7 that are no
/// transactions of the block. United with the proof of transaction 4 they would compute the node
/// that proof reads on its right, so its climb would end at another root.
#[test]
fn a_union_whose_transactions_do_not_climb_to_the_root_is_refused() {
    let (block, levels) = (eight(), tree(eight()));
    let right_half = (2, plain(1, levels[2][1]));
    let strays = [
        (0, flagged(6, [0xe6; 32])),
        (0, plain(7, [0xe7; 32])),
        right_half,
    ];
    let one = proof(&block, &[0], &strays);
    let honest = proof(&block, &[4], &[]);
    assert_eq!(
        one.compute_root(None).unwrap(),
        honest.compute_root(None).unwrap()
    );
    assert_eq!(answer(&one, &honest), Err(NO_CLIMB.to_string()));
    assert_eq!(answer_of_many(&[one, honest]), Err(NO_CLIMB.to_string()));
}

/// The whole level 0 of a block, `own` flagged, and nothing above it.
fn level_0_alone(block: &[Bytes], own: &[u64]) -> MerklePath {
    let leaves = (0..).zip(block).map(|(at, id)| match own.contains(&at) {
        true => flagged(at, *id),
        false => plain(at, *id),
    });
    let mut path = MerklePath::from_leaves(800_000, block, own).unwrap();
    path.path.iter_mut().for_each(Vec::clear);
    path.path[0] = leaves.collect();
    path
}

/// The one answer of the doors to true proofs in every order: `combine_many`'s, that of a fold of
/// `combine`, of a loop of `merge_bump`, and of one BEEF of them merged into an empty one.
fn answer_of_every_door(paths: &[MerklePath]) -> MerklePath {
    let whole = MerklePath::combine_many(paths).unwrap();
    assert_eq!(answer_of_many(paths), Ok(whole.path.clone()));
    let reads = |path: &MerklePath| MerklePath::from_binary(&path.to_binary().unwrap()).is_ok();
    // a reader computes a node from level 0 alone, so it does not take every path given by hand
    let read = paths.iter().all(reads);
    assert!(reads(&whole) || !read, "a reader takes the union");
    let mut order = paths.to_vec();
    for turn in 0..2 * paths.len() {
        if turn == paths.len() {
            order.reverse();
        }
        order.rotate_left(1);
        let mut fold = order[0].clone();
        let mut looped = Beef::new();
        let mut bytes = vec![0x02, 0x00, 0xbe, 0xef, u8::try_from(paths.len()).unwrap()];
        for path in &order {
            fold.combine(path).unwrap();
            looped.merge_bump(path.clone());
            bytes.extend(path.to_binary().unwrap());
        }
        bytes.push(0);
        assert_eq!(fold.path, whole.path, "a fold of combine");
        assert_eq!(looped.bumps().len(), 1, "a loop of merge_bump");
        assert_eq!(looped.bumps()[0].path, whole.path, "a loop of merge_bump");
        if read {
            let mut batch = Beef::new();
            let source = Beef::from_binary(&bytes).unwrap();
            batch.merge_beef(&source).unwrap();
            assert_eq!(batch.bumps().len(), 1, "one BEEF of them");
            assert_eq!(batch.bumps()[0].path, whole.path, "one BEEF of them");
        }
    }
    let root = paths[0].compute_root(None).unwrap();
    for txid in paths.iter().flat_map(MerklePath::txids) {
        assert_eq!(whole.compute_root(Some(txid)).unwrap(), root);
    }
    whole
}

/// Two paths that hold a whole level 0 and nothing above it: the node above the pair neither
/// flags stands in neither path. The union gives that node in the pair's place, as the block's
/// own proof of the two does.
#[test]
fn a_union_gives_the_node_a_proof_computed_from_a_pair_it_drops() {
    let block = [[1; 32], [2; 32], [3; 32], [4; 32]];
    let pair = [level_0_alone(&block, &[0]), level_0_alone(&block, &[1])];
    let both = proof(&block, &[0, 1], &[]);
    assert_eq!(answer(&pair[0], &pair[1]), Ok(both.path.clone()));
    assert_eq!(answer_of_every_door(&pair).path, both.path);
    let [one, other] = pair;
    let third = proof(&block, &[1], &[]);
    assert_eq!(answer_of_every_door(&[one, other, third]).path, both.path);

    // a node two levels above its transactions, one of the pairs under it given and one not
    let (block, levels) = (eight(), tree(eight()));
    let mut deep = level_0_alone(&block, &[0]);
    deep.path[0].truncate(6);
    deep.path[1] = vec![plain(3, levels[1][3])];
    let both = proof(&block, &[0, 1], &[(1, plain(3, levels[1][3]))]);
    let doors = answer_of_every_door(&[deep, level_0_alone(&block, &[1]), both.clone()]);
    assert_eq!(doors.path, both.path);
}

/// Two paths that agree, each with nodes 2 and 3 of level 1 written out in place of the node above
/// them: the union, which computed that node, holds it too, one correct node more than before.
#[test]
fn a_union_of_two_paths_that_write_out_a_pair_holds_the_node_above_it() {
    let (block, levels) = (eight(), tree(eight()));
    let with = |at: u64| {
        let whole = (4..8).map(|i| (0, plain(i, block[i as usize])));
        let pair = [2, 3].map(|i| (1, plain(i, levels[1][i as usize])));
        let mut path = proof(&block, &[at], &whole.chain(pair).collect::<Vec<_>>());
        path.path[2].clear();
        path
    };
    let union = answer(&with(0), &with(1)).unwrap();
    let above_level_0 = [
        [1, 2, 3].map(|i| plain(i, levels[1][i as usize])).to_vec(),
        vec![plain(1, levels[2][1])],
    ];
    assert_eq!(union[0].len(), 2);
    assert_eq!(union[1..], above_level_0);
}

/// A path merged with itself is itself, and merged into a BEEF again and again is one BUMP.
#[test]
fn a_path_merged_with_itself_is_itself() {
    let mut paths = Vec::new();
    for size in 2..=9u8 {
        let block: Vec<Bytes> = (1..=size).map(|i| [i; 32]).collect();
        let last = u64::from(size) - 1;
        paths.push(proof(&block, &[0], &[]));
        paths.push(proof(&block, &[0, last], &[]));
        if size.is_power_of_two() {
            paths.push(level_0_alone(&block, &[0]));
            paths.push(level_0_alone(&block, &[1, last]));
        }
    }
    for path in &paths {
        let merged = answer_of_every_door(&[path.clone(), path.clone()]);
        assert_eq!(merged.path, path.path);
    }

    // a step of its climb reads as a transaction: `combine` refuses it, and it is one BUMP still
    let step = step_pair();
    let path = proof(&[step[0], step[1], [3; 32], [4; 32]], &[0], &[]);
    assert!(combined(&path, &path).is_err());
    paths.push(path);
    for path in &paths {
        let mut beef = Beef::new();
        for _ in 0..4 {
            assert_eq!(beef.merge_bump(path.clone()), 0);
        }
        assert_eq!(beef.bumps().len(), 1);
        assert_eq!(beef.bumps()[0].path, path.path);
    }
}

/// The two halves of a 64-byte transaction (BRC-240's), the ids of two leaves beside each other.
fn step_pair() -> [Bytes; 2] {
    let halves = bsv_rs::primitives::from_hex(T64).unwrap();
    [&halves[..32], &halves[32..]].map(|half| half.try_into().unwrap())
}

const T64: &str =
    "40787e2b013ab07cad586de9433539ffc6c8d5710e46c423fe7a1dad88ad694fcb93d10fb7000000000451515151ffffffff01a0860100000000000000000000";

/// Two true proofs of one transaction, a level's padding a marker in one and its bytes in the
/// other, its left node computed from a pair neither flags. The trim drops the pair, and the
/// union gives the node in its place, so the marker still stands for those bytes: a third proof
/// that holds them alone agrees too.
#[test]
fn a_marker_whose_left_node_the_trim_drops_is_no_disagreement() {
    let block: Vec<Bytes> = (1u8..=6).map(|i| [i; 32]).collect();
    let levels = tree(block.clone());
    let with = |pad: MerklePathLeaf| {
        let pair = [(0, plain(4, block[4])), (0, plain(5, block[5]))];
        let [left, right] = pair;
        proof(&block, &[0], &[left, right, (1, pad)])
    };
    let marked = with(padding(3));
    let written = with(plain(3, levels[1][2]));
    let kept = proof(
        &block,
        &[0],
        &[(1, plain(2, levels[1][2])), (1, padding(3))],
    );
    assert_eq!(answer(&marked, &written), Ok(kept.path.clone()));
    let alone = proof(&block, &[0], &[(1, plain(3, levels[1][2]))]);
    for paths in [
        vec![marked.clone(), written.clone()],
        vec![marked, written, alone],
    ] {
        assert_eq!(answer_of_every_door(&paths).path, kept.path);
    }
}

/// The proof of the first two of a block's transactions as the public `trim` leaves it: `pads`, each
/// a level and its padding, beside the pairs of level 0 from `from` on, which nothing flags. The trim
/// drops the pairs and, with them, each padding's left node.
fn trimmed_first_two(block: &[Bytes], from: u64, pads: &[(usize, MerklePathLeaf)]) -> MerklePath {
    let mut more = pads.to_vec();
    more.extend(
        (from..)
            .zip(&block[from as usize..])
            .map(|(at, id)| (0, plain(at, *id))),
    );
    let mut path = proof(block, &[0], &more);
    path.trim();
    assert_eq!(path.path[0].len(), 2, "the trim drops the pairs");
    MerklePath::from_binary(&path.to_binary().unwrap()).unwrap()
}

/// Two true proofs, a padding a marker in one and its bytes in the other, whose left node the
/// public `trim` took from both: the node above the pair proves the bytes, so the two unite, and so
/// does each order of them and a third proof, at every door.
#[test]
fn a_marker_is_its_bytes_where_the_node_above_proves_them() {
    let block: Vec<Bytes> = (1u8..=6).map(|i| [i; 32]).collect();
    let node = tree(block.clone())[1][2];
    let marked = trimmed_first_two(&block, 4, &[(1, padding(3))]);
    let written = trimmed_first_two(&block, 4, &[(1, plain(3, node))]);
    for path in [&marked, &written] {
        let offsets: Vec<u64> = path.path[1].iter().map(|leaf| leaf.offset).collect();
        assert_eq!(offsets, [1, 3], "no left node");
    }
    let kept = proof(&block, &[0], &[(1, plain(2, node)), (1, padding(3))]);
    assert_eq!(answer(&marked, &written), Ok(kept.path.clone()));
    let pair = [marked.clone(), written.clone()];
    assert_eq!(answer_of_every_door(&pair).path, kept.path);

    // three true proofs, the third giving the left node or computing it: all six orders
    let fifth = proof(&block, &[4], &[]);
    let given = proof(&block, &[0], &[(1, plain(2, node))]);
    for third in [fifth, given] {
        answer_of_every_door(&[marked.clone(), written.clone(), third]);
    }
}

/// The node above a padding's pair can be the left node of a padding itself, gone with it: the
/// next node above proves the bytes of both.
#[test]
fn a_marker_is_its_bytes_where_a_node_further_up_proves_them() {
    let block: Vec<Bytes> = (1u8..=10).map(|i| [i; 32]).collect();
    let levels = tree(block.clone());
    let (low, high) = (levels[1][4], levels[2][2]);
    let with = |low, high| trimmed_first_two(&block, 8, &[(1, low), (2, high)]);
    let paths = [
        with(padding(5), padding(3)),
        with(plain(5, low), padding(3)),
        with(plain(5, low), plain(3, high)),
        proof(&block, &[8], &[]),
    ];
    for one in &paths {
        for other in &paths {
            answer_of_every_door(&[one.clone(), other.clone()]);
        }
    }
    answer_of_every_door(&paths[..3]);
    answer_of_every_door(&paths);
}

/// A node above that a path gives and no transaction's climb reads proves nothing: here it is the
/// parent of false bytes beside a marker, its own parent another node than the one the climbs read,
/// so the bytes do not reach the root and are not taken as the marker's left node (#1863's third
/// read). The block's own two nodes in their place do reach it, and unite.
#[test]
fn a_marker_is_not_its_bytes_by_a_node_above_that_no_climb_reads() {
    let block: Vec<Bytes> = (1u8..=10).map(|i| [i; 32]).collect();
    let levels = tree(block.clone());
    let marked = trimmed_first_two(&block, 8, &[(1, padding(5)), (2, padding(3))]);
    let with = |low: Bytes, above: Bytes| {
        let more = [(1, plain(5, low)), (2, plain(2, above))];
        let path = proof(&block, &[0], &more);
        MerklePath::from_binary(&path.to_binary().unwrap()).unwrap()
    };
    let stray = [0xee; 32];
    let root = marked.compute_root(None).unwrap();
    for written in [
        with(stray, merkle_parent(&stray, &stray)),
        // the block's own bytes, which reach the root, under a node that is not theirs
        with(levels[1][4], stray),
    ] {
        assert_eq!(written.compute_root(None).unwrap(), root);
        assert_eq!(answer(&marked, &written), Err(DISAGREE.to_string()));
        let pair = [marked.clone(), written];
        assert_eq!(answer_of_many(&pair), Err(DISAGREE.to_string()));
    }

    let own = with(levels[1][4], levels[2][2]);
    let both = answer_of_every_door(&[marked, own]);
    assert!(both.path[1].contains(&plain(4, levels[1][4])));
}

/// Where the node above does not prove the bytes, or no node above is given that could, a marker
/// whose left node no path gives is still a disagreement.
#[test]
fn a_marker_whose_bytes_no_node_above_proves_is_refused() {
    let refused = |marked: &MerklePath, written: &MerklePath| {
        assert_eq!(answer(marked, written), Err(DISAGREE.to_string()));
        let pair = [marked.clone(), written.clone()];
        assert_eq!(answer_of_many(&pair), Err(DISAGREE.to_string()));
    };
    // the node above is another node's parent
    let six: Vec<Bytes> = (1u8..=6).map(|i| [i; 32]).collect();
    let marked = trimmed_first_two(&six, 4, &[(1, padding(3))]);
    refused(
        &marked,
        &trimmed_first_two(&six, 4, &[(1, plain(3, [0xee; 32]))]),
    );
    // the same a level further up
    let ten: Vec<Bytes> = (1u8..=10).map(|i| [i; 32]).collect();
    let with = |low| trimmed_first_two(&ten, 8, &[(1, low), (2, padding(3))]);
    refused(&with(padding(5)), &with(plain(5, [0xee; 32])));
    // the block's own bytes, the node above them and the one beside it in neither path
    let fourteen: Vec<Bytes> = (1u8..=14).map(|i| [i; 32]).collect();
    let own = tree(fourteen.clone())[1][6];
    let with = |low| trimmed_first_two(&fourteen, 8, &[(1, low)]);
    refused(&with(padding(7)), &with(plain(7, own)));
}

/// A marker in a pair one path does not flag goes with the pair when a merge drops it, so it does
/// not choose the form of the padding for a path merged after; and a flag on the padding's bytes
/// goes to the transaction they copy, a marker met or not.
#[test]
fn the_form_of_a_padding_does_not_follow_the_order_of_the_merges() {
    let block: Vec<Bytes> = (1u8..=5).map(|i| [i; 32]).collect();
    let levels = tree(block.clone());
    let first = proof(&block, &[0], &[]);
    let pair = proof(&block, &[0], &[(0, plain(4, block[4])), (0, padding(5))]);
    let last = |leaf: MerklePathLeaf, copy: MerklePathLeaf| {
        let mut path = proof(&block, &[4], &[(1, plain(0, levels[1][0]))]);
        path.path[0] = vec![leaf, copy];
        path
    };
    let written = last(flagged(4, block[4]), plain(5, block[4]));
    let bytes = proof(&block, &[0, 4], &[]);
    let mut kept = bytes.path.clone();
    kept[0].retain(|leaf| leaf.offset != 5);
    kept[0].push(plain(5, block[4]));
    let doors = answer_of_every_door(&[pair.clone(), first.clone(), written.clone()]);
    assert_eq!(doors.path, kept);

    let copied = last(plain(4, block[4]), flagged(5, block[4]));
    for paths in [
        vec![pair, first.clone(), copied.clone()],
        vec![written, first, copied],
    ] {
        assert_eq!(answer_of_every_door(&paths).path, bytes.path);
    }
}

/// Two paths that share no offset and hold no marker, one flagging the copy of the block's last
/// transaction beside that transaction's own bytes: the union flags the transaction and writes its
/// copy as a marker, 32 bytes shorter than the two leaves as given.
#[test]
fn a_flagged_copy_beside_its_own_bytes_is_written_as_a_marker() {
    let block: Vec<Bytes> = (1u8..=5).map(|i| [i; 32]).collect();
    let levels = tree(block.clone());
    let first = proof(&block, &[0], &[]);
    let copied = MerklePath::new(
        800_000,
        vec![
            vec![plain(4, block[4]), flagged(5, block[4])],
            vec![plain(3, levels[1][2])],
            vec![plain(0, levels[2][0])],
        ],
    )
    .unwrap();
    let union = answer_of_every_door(&[first, copied]);
    assert_eq!(union.path[0][2..], [flagged(4, block[4]), padding(5)]);
    let mut as_given = union.clone();
    as_given.path[0].truncate(2);
    as_given.path[0].extend([plain(4, block[4]), flagged(5, block[4])]);
    let size = |path: &MerklePath| path.to_binary().unwrap().len();
    assert_eq!(size(&as_given) - size(&union), 32);
}

/// The form of a level-0 padding that one path writes as a marker and another as bytes, with no
/// flag beside the marker in its own path, and the copy one path flags beside its flagged
/// transaction: a marker where a path flags the copy, the bytes where only the other path flags the
/// transaction, and neither leaf where no path flags either.
#[test]
fn the_form_of_a_level_0_padding_follows_the_flags_beside_it() {
    let block: Vec<Bytes> = (1u8..=5).map(|i| [i; 32]).collect();
    let last = block[4];
    let first = |more: &[(usize, MerklePathLeaf)]| proof(&block, &[0], more);
    let marked = first(&[(0, plain(4, last)), (0, padding(5))]);
    let own = |four, five| proof(&block, &[4], &[(0, four), (0, five)]);
    let union = |one: &MerklePath, other: MerklePath| {
        answer_of_every_door(&[one.clone(), other]).path[0][2..].to_vec()
    };
    let as_marker = vec![flagged(4, last), padding(5)];
    let copy = own(plain(4, last), flagged(5, last));
    assert_eq!(union(&marked, copy), as_marker);
    let bytes = own(flagged(4, last), plain(5, last));
    let as_bytes = [flagged(4, last), plain(5, last)];
    assert_eq!(union(&marked, bytes), as_bytes);
    let unflagged = proof(&block, &[1], &[(0, plain(4, last)), (0, plain(5, last))]);
    assert_eq!(union(&marked, unflagged), []);
    let both = own(flagged(4, last), flagged(5, last));
    assert_eq!(union(&first(&[]), both), as_marker);
}

/// Two paths of a block of six that agree wherever they meet, one with an unflagged pair on level 0
/// under the node its marker copies: the union holds that node, one more than its proofs read.
#[test]
fn a_union_holds_the_node_a_kept_marker_copies() {
    let block: Vec<Bytes> = (1u8..=6).map(|i| [i; 32]).collect();
    let levels = tree(block.clone());
    let pair = [(0, plain(4, block[4])), (0, plain(5, block[5]))];
    let marker = [(1, padding(3))];
    let first = proof(&block, &[0], &[&pair[..], &marker[..]].concat());
    let union = answer_of_every_door(&[first, proof(&block, &[1], &[])]);
    let beside = [plain(1, levels[1][1]), plain(2, levels[1][2]), padding(3)];
    assert_eq!(union.path[1], beside);
    assert_eq!(union.to_binary().unwrap().len(), 181);
}

/// Three true proofs of a block of 14, one with a marker whose bytes, in the second, only the third
/// proves. The count of BUMPs a loop of `merge_bump` ends with follows the order, as the changelog
/// says, and so does the verdict of a loop of `combine`; no proof is lost in any, and
/// `combine_many` has one answer.
#[test]
fn a_loop_over_three_proofs_can_end_with_one_bump_more_by_order() {
    let block: Vec<Bytes> = (1u8..=14).map(|i| [i; 32]).collect();
    let node = tree(block.clone())[1][6];
    let paths = [
        trimmed_first_two(&block, 8, &[(1, padding(7))]),
        trimmed_first_two(&block, 8, &[(1, plain(7, node))]),
        proof(&block, &[12], &[]),
    ];
    assert!(answer_of_many(&paths).is_ok());
    let root = paths[0].compute_root(None).unwrap();
    for (order, bumps) in [
        ([0, 1, 2], 2),
        ([1, 0, 2], 2),
        ([0, 2, 1], 1),
        ([1, 2, 0], 1),
        ([2, 0, 1], 1),
        ([2, 1, 0], 1),
    ] {
        let mut looped = Beef::new();
        let mut fold = paths[order[0]].clone();
        let mut refused = false;
        for path in order.map(|i| &paths[i]) {
            looped.merge_bump(path.clone());
            refused |= fold.combine(path).is_err();
        }
        assert_eq!(looped.bumps().len(), bumps, "{order:?}");
        assert_eq!(refused, bumps == 2, "{order:?}");
        for path in &paths {
            for txid in path.txids() {
                let proves = |bump: &MerklePath| {
                    let computed = bump.compute_root(Some(txid));
                    computed.is_ok_and(|to| to == root)
                };
                assert!(looped.bumps().iter().any(proves), "{order:?}");
            }
        }
    }
}

/// Three proofs of a block of seven, the last with a marker on level 0 and not the leaf beside it.
/// No climb reads such a marker, and the loop of `merge_bump` keeps it where the merge before it
/// dropped the pair it closes. One BEEF of the three is merged to the loop's BUMP in each of the
/// six orders: the one pass dropped the marker in every one. The first group is the one the
/// generator met (seed 13), its marker at the even offset; the second is three true proofs.
#[test]
fn a_marker_without_the_leaf_beside_it_is_merged_by_the_batch_as_by_the_loop() {
    let block: Vec<Bytes> = (1u8..=7).map(|i| [i; 32]).collect();
    let last = block[6];
    let met = [
        proof(&block, &[2], &[]),
        proof(&block, &[4], &[(0, padding(6)), (0, plain(7, last))]),
        proof(&block, &[2, 4, 5], &[(0, padding(6))]),
    ];
    let honest = [
        proof(&block, &[2], &[]),
        proof(&block, &[4], &[(0, plain(6, last)), (0, padding(7))]),
        proof(&block, &[0], &[(0, padding(7))]),
    ];
    let root = met[0].compute_root(None).unwrap();
    for (paths, marker) in [(met, 6), (honest, 7)] {
        let mut kept = Vec::new();
        for order in [
            [0, 1, 2],
            [0, 2, 1],
            [1, 0, 2],
            [1, 2, 0],
            [2, 0, 1],
            [2, 1, 0],
        ] {
            let mut looped = Beef::new();
            let mut bytes = vec![0x02, 0x00, 0xbe, 0xef, 3];
            for path in order.map(|i| &paths[i]) {
                looped.merge_bump(path.clone());
                bytes.extend(path.to_binary().unwrap());
            }
            bytes.push(0);
            let mut batch = Beef::new();
            batch
                .merge_beef(&Beef::from_binary(&bytes).unwrap())
                .unwrap();
            let [one] = looped.bumps() else {
                panic!("one BUMP of the loop, {order:?}");
            };
            assert_eq!(batch.bumps().len(), 1, "{order:?}");
            assert_eq!(batch.bumps()[0].path, one.path, "{order:?}");
            for txid in paths.iter().flat_map(MerklePath::txids) {
                assert_eq!(one.compute_root(Some(txid)).unwrap(), root);
            }
            if one.path[0].iter().any(|leaf| leaf.offset == marker) {
                kept.push(order);
            }
        }
        assert!(kept.contains(&[0, 1, 2]), "the loop keeps it: {kept:?}");
    }
}

/// Up to four true proofs of one block in any form (level 0 whole or not, a node above given or
/// computed, a padding a marker or its bytes, the bytes at times flagged, a third of them as the
/// public `trim` leaves them): every door gives one path in every order.
#[test]
fn every_group_of_true_proofs_is_one_path_at_every_door() {
    let mut rng = StdRng::seed_from_u64(0x1863_0d00);
    let (mut trimmed_paths, mut proved_above) = (0, 0);
    for _ in 0..4_000 {
        let size = rng.random_range(2..=12);
        let block: Vec<Bytes> = (0..size).map(|_| rng.random()).collect();
        let levels = tree(block.clone());
        let count = rng.random_range(2..=4);
        let mut paths = (0..count)
            .map(|_| match rng.random_range(0..5) {
                0..=2 => proof_with_every_padding(&mut rng, &block, &levels),
                _ => true_proof(&mut rng, &block, &levels),
            })
            .collect::<Vec<_>>();
        if let (true, false, Some(last)) = (size % 2 == 1, rng.random_range(0..4) > 0, block.last())
        {
            let copy = paths[0].path[0].last_mut().unwrap();
            if copy.offset == size && copy.hash().is_some() {
                *copy = flagged(size, *last);
            }
        }
        trimmed_paths += trim_some(&mut rng, &mut paths);
        proved_above += usize::from(meets_a_marker_without_its_left_node(&paths));
        answer_of_every_door(&paths);
    }
    println!("trimmed paths {trimmed_paths}, groups a node above proves {proved_above}");
    assert!(trimmed_paths >= 500 && proved_above >= 10);
}

/// Trims a third of `paths` as the public `trim` does, one whose proofs the trim keeps, and counts
/// those it changed.
fn trim_some(rng: &mut StdRng, paths: &mut [MerklePath]) -> usize {
    let mut changed = 0;
    for path in paths {
        if rng.random_range(0..3) != 0 {
            continue;
        }
        let mut trimmed = path.clone();
        trimmed.trim();
        let asked = path.txids().into_iter().map(Some).chain([None]);
        let roots = |path: &MerklePath| {
            let root = |named| path.compute_root(named).ok();
            asked.clone().map(root).collect::<Vec<_>>()
        };
        if trimmed.path != path.path && roots(&trimmed) == roots(path) {
            *path = trimmed;
            changed += 1;
        }
    }
    changed
}

/// The leaves of `paths`, level by level.
fn every_leaf(paths: &[MerklePath]) -> Levels {
    let mut held: Levels = vec![Vec::new(); paths[0].path.len()];
    for path in paths {
        for (level, leaves) in held.iter_mut().zip(&path.path) {
            level.extend(leaves.iter().cloned());
        }
    }
    held
}

/// The block's node at `offset` of a level.
fn node_of(levels: &[Vec<Bytes>], level: usize, offset: u64) -> Option<Bytes> {
    let at = usize::try_from(offset).ok()?;
    levels.get(level)?.get(at).copied()
}

/// Whether a marker of `paths` meets bytes where no path holds or computes the node on its left.
fn meets_a_marker_without_its_left_node(paths: &[MerklePath]) -> bool {
    let held = every_leaf(paths);
    let met = markers_met(paths);
    met.iter()
        .any(|&(level, offset, _)| read(&held, level, offset ^ 1).is_none())
}

/// A true proof of one transaction with the whole of level 0 and the padding of each odd level,
/// a marker or its bytes: a trim leaves the paddings without their left nodes.
fn proof_with_every_padding(
    rng: &mut StdRng,
    block: &[Bytes],
    levels: &[Vec<Bytes>],
) -> MerklePath {
    let own = rng.random_range(0..block.len() as u64);
    let mut path = proof(block, &[own], &[]);
    for (at, id) in (0..).zip(block).filter(|&(at, _)| at != own) {
        put(&mut path, 0, plain(at, *id));
    }
    for (level, nodes) in levels.iter().enumerate().take(path.path.len()) {
        let (pad, last) = (nodes.len() as u64, *nodes.last().unwrap());
        if pad % 2 == 1 {
            let leaf = if rng.random() {
                padding(pad)
            } else {
                plain(pad, last)
            };
            put(&mut path, level, leaf);
        }
    }
    path
}

/// A true proof of one or two transactions, each node its climbs read given, or computed from
/// the level below, down to level 0.
fn true_proof(rng: &mut StdRng, block: &[Bytes], levels: &[Vec<Bytes>]) -> MerklePath {
    let some = |rng: &mut StdRng| rng.random_range(0..block.len() as u64);
    let own = [some(rng), some(rng)];
    let mut path = proof(block, &own, &[]);
    for level in (0..path.path.len()).rev() {
        for leaf in path.path[level].clone() {
            let at = leaf.offset;
            let nodes = &levels[level];
            if leaf.is_duplicate() {
                if rng.random() {
                    put(&mut path, level, plain(at, nodes[at as usize - 1]));
                }
                continue;
            }
            let below = level.checked_sub(1).map(|below| (below, &levels[below]));
            let Some((below, under)) = below.filter(|_| rng.random()) else {
                continue;
            };
            path.path[level].retain(|held| held.offset != at || rng.random_range(0..4) == 0);
            put(&mut path, below, plain(2 * at, under[2 * at as usize]));
            let right = under.get(2 * at as usize + 1);
            let right = right.map_or(padding(2 * at + 1), |node| plain(2 * at + 1, *node));
            put(&mut path, below, right);
        }
    }
    path
}

/// The double of 2^63 is no offset of the level below: a marker just past it has no node on its
/// left, and never reads the first nodes of the tree as that node.
#[test]
fn a_marker_past_the_tree_has_no_node_on_its_left() {
    let (block, levels) = (eight(), tree(eight()));
    for (level, start) in [(1, 0), (1, 2), (2, 0)] {
        let bytes = levels[level][start as usize];
        let at = HALF + start + 1;
        let marked = proof(&block, &[0, 4], &[(level, padding(at))]);
        let written = proof(&block, &[0, 4], &[(level, plain(at, bytes))]);
        assert_eq!(answer(&marked, &written), Err(DISAGREE.to_string()));
        assert_eq!(
            answer_of_many(&[marked, written]),
            Err(DISAGREE.to_string())
        );
    }
}

/// A trim drops a marker where the level below computes its node. The bytes the marker met must
/// still be that node's: here they are not, though every transaction climbs to the root.
#[test]
fn a_marker_the_trim_drops_stands_for_the_node_the_result_computes() {
    let (block, levels) = (eight(), tree(eight()));
    let stray = [0xee; 32];
    let marked = proof(&block, &[0], &[(1, plain(2, stray)), (1, padding(3))]);
    let half = (2, plain(1, levels[2][1]));
    let written = proof(&block, &[0, 4, 6], &[(1, plain(3, stray)), half]);
    assert_eq!(answer(&marked, &written), Err(DISAGREE.to_string()));
    assert_eq!(
        answer_of_many(&[marked, written]),
        Err(DISAGREE.to_string())
    );
}

/// A transaction id stands on level 0 alone: a flag on a padding's bytes above it is not given
/// to the node on their left, nor to the leaf of level 0 at that node's offset, which the second
/// proof holds.
#[test]
fn a_flag_above_level_0_does_not_move_to_the_left_node() {
    let (block, levels) = (eight(), tree(eight()));
    let left = plain(2, levels[1][2]);
    for positions in [&[0][..], &[0, 2]] {
        let marked = proof(&block, positions, &[(1, left.clone()), (1, padding(3))]);
        let copied = proof(&block, positions, &[(1, flagged(3, levels[1][2]))]);
        assert_eq!(answer(&marked, &copied).unwrap(), marked.path);
        assert_eq!(answer_of_many(&[marked.clone(), copied]), Ok(marked.path));
    }
}

/// A path of 65 levels, built by hand, whose climb reads a node at the last 64-bit offset of
/// level 1: its double is past 64 bits, so no node stands below it. `compute_root`, `verify` and
/// `position_of` refuse it, and `Transaction::verify` a transaction that carries it; they paired two leaves of level 0 that no tree has there. One level less has a root.
#[tokio::test]
async fn an_offset_whose_double_is_past_64_bits_has_no_node_below() {
    let spent = TransactionInput::new(Txid::from_wire_bytes([9; 32]), 0);
    let paid = TransactionOutput::new(1, LockingScript::from_binary(&[0x51]).unwrap());
    let mut tx = Transaction::with_params(1, vec![spent], vec![paid], 0);
    let txid = tx.txid();
    let own = *txid.as_wire_bytes();
    let mut path = vec![vec![flagged(0, own), plain(1, [2; 32])]];
    path[0].extend([plain(u64::MAX - 1, [3; 32]), plain(u64::MAX, [4; 32])]);
    path.extend((1..64).map(|level| {
        let left = (1u64 << (64 - level)).wrapping_mul(2).wrapping_sub(2);
        vec![plain(1, [5; 32]), plain(left, [6; 32])]
    }));
    path.push(Vec::new());
    let tall = MerklePath {
        block_height: 800_000,
        path,
    };
    let refusal = "Missing hash at height 1, offset 18446744073709551615";
    for named in [None, Some(txid)] {
        let answer = tall.compute_root(named).unwrap_err().to_string();
        assert!(answer.contains(refusal), "{answer}");
    }
    let tracker = MockChainTracker::always_valid(u32::MAX);
    let answer = tall.verify(txid, &tracker).await.unwrap_err().to_string();
    assert!(answer.contains(refusal), "{answer}");
    let any = MerkleHash::from_wire_bytes([0; 32]);
    let answer = tall.position_of(txid, any).unwrap_err().to_string();
    assert!(answer.contains(refusal), "{answer}");
    tx.merkle_path = Some(tall);
    let answer = tx.verify(&tracker, None, None).await;
    let answer = answer.unwrap_err().to_string();
    assert!(answer.contains(refusal), "{answer}");
}

/// The node of `path` at `offset` of `level`, held or computed from the level below: this file's
/// own reading, `None` where the path has none.
fn read(path: &[Vec<MerklePathLeaf>], level: usize, offset: u64) -> Option<Bytes> {
    let held = path.get(level)?.iter().find(|leaf| leaf.offset == offset);
    if let Some(leaf) = held {
        return leaf.hash().map(|hash| *hash.as_wire_bytes());
    }
    let (below, left) = (level.checked_sub(1)?, offset.checked_mul(2)?);
    let first = read(path, below, left)?;
    let marked = |leaf: &MerklePathLeaf| leaf.offset == left + 1 && leaf.is_duplicate();
    let second = match path[below].iter().any(marked) {
        true => first,
        false => read(path, below, left + 1)?,
    };
    Some(merkle_parent(&first, &second))
}

/// A place where one path of a group holds a marker and another the bytes given.
type Met = (usize, u64, Bytes);

fn markers_met(paths: &[MerklePath]) -> Vec<Met> {
    let mut held: BTreeMap<(usize, u64), (bool, Vec<Bytes>)> = BTreeMap::new();
    for path in paths {
        for (level, leaf) in (0..)
            .zip(&path.path)
            .flat_map(|(h, l)| l.iter().map(move |x| (h, x)))
        {
            let place = held.entry((level, leaf.offset)).or_default();
            match leaf.hash() {
                Some(hash) => place.1.push(*hash.as_wire_bytes()),
                None => place.0 = true,
            }
        }
    }
    let met = held.into_iter().filter(|(_, (marked, _))| *marked);
    met.flat_map(|((h, o), (_, all))| all.into_iter().map(move |bytes| (h, o, bytes)))
        .collect()
}

/// Whether `result` reads each marker that met bytes as those bytes, by whichever of the two nodes
/// it still has: one whose left node the trim dropped with the pair under it says nothing.
fn stands_for_its_bytes(result: &[Vec<MerklePathLeaf>], met: &[Met]) -> bool {
    met.iter().all(|&(level, offset, bytes)| {
        let nodes = [offset ^ 1, offset].map(|at| read(result, level, at));
        offset % 2 == 1 && nodes.into_iter().flatten().all(|node| node == bytes)
    })
}

/// What generated groups are asked, and how many of them met each shape.
#[derive(Debug, Default)]
pub(crate) struct Asked {
    groups: usize,
    ok: usize,
    refused: usize,
    /// Groups whose union does not climb to the root.
    met_no_climb: usize,
    /// Groups whose marker past the tree met the bytes its doubled offset would read.
    met_past_the_tree: usize,
    /// Groups whose marker met bytes at a node a flagged transaction computes.
    met_under_the_trim: usize,
    /// Groups whose marker met the block's bytes, and those whose marker met false ones, beside no
    /// left node and under a node a path gives.
    met_true_under_a_node: usize,
    met_false_under_a_node: usize,
    /// Unions that hold a node no path of theirs gives or computes: the block's own, or a false one.
    own_node_taken: usize,
    false_node_taken: usize,
    positions_asked: usize,
    orders_differ: usize,
    receiver_changed: usize,
    doors_differ: usize,
    /// Paths written as the public `trim` leaves them.
    trimmed_paths: usize,
    /// Groups a reader takes as one BEEF, and those whose merge is not the loop's.
    batches: usize,
    batch_differs: usize,
    /// Transactions a path proved and the merge does not, or the merge flags and no path did.
    proof_lost_or_gained: usize,
    root_wrong: usize,
    place_wrong: usize,
    marker_wrong: usize,
}

impl Asked {
    pub(crate) fn violations(&self) -> usize {
        self.orders_differ
            + self.receiver_changed
            + self.doors_differ
            + self.batch_differs
            + self.false_node_taken
            + self.proof_lost_or_gained
            + self.root_wrong
            + self.place_wrong
            + self.marker_wrong
    }

    /// An `Ok` of any door, asked for its transactions' roots, their places and its markers.
    fn judge(&mut self, block: &[Bytes], root: MerkleHash, result: &Levels, met: &[Met]) {
        let path = MerklePath {
            block_height: 800_000,
            path: result.clone(),
        };
        let own_root = root == MerkleHash::from_wire_bytes(merkle_root(block).root);
        let climbs = |txid| path.compute_root(Some(txid)).is_ok_and(|to| to == root);
        self.root_wrong += usize::from(!path.txids().into_iter().all(climbs));
        for txid in path.txids().into_iter().filter(|_| own_root) {
            self.positions_asked += 1;
            if let Ok(place) = path.position_of(txid, root) {
                let own = (0u64..)
                    .zip(block)
                    .find(|(_, id)| *id == txid.as_wire_bytes());
                self.place_wrong += usize::from(own.map(|(at, _)| at) != Some(place));
            }
        }
        self.marker_wrong += usize::from(!stands_for_its_bytes(result, met));
    }

    fn ask(&mut self, block: &[Bytes], paths: &[MerklePath]) {
        self.groups += 1;
        self.met_shapes(block, paths);
        let Ok(root) = paths[0].compute_root(None) else {
            panic!("a generated path computes a root");
        };
        self.ask_many(block, root, paths);
        self.ask_loop(block, root, paths);
        self.ask_pair(block, root, &paths[0], &paths[1]);
    }

    fn met_shapes(&mut self, block: &[Bytes], paths: &[MerklePath]) {
        let levels = tree(block.to_vec());
        let flags = || paths.iter().flat_map(|path| &path.path[0]);
        let met = markers_met(paths);
        let aliased = |&(h, offset, bytes): &Met| {
            let start = offset
                .checked_sub(HALF + 1)
                .and_then(|at| usize::try_from(at).ok());
            h > 0 && start.and_then(|at| levels[h].get(at)) == Some(&bytes)
        };
        let beneath = |&(h, offset, _): &Met| {
            h > 0 && flags().any(|leaf| leaf.is_txid() && leaf.offset >> h == offset)
        };
        self.met_past_the_tree += usize::from(met.iter().any(aliased));
        self.met_under_the_trim += usize::from(met.iter().any(beneath));
        let all = every_leaf(paths);
        let under = |&&(h, offset, _): &&Met| {
            let given = |leaf: &MerklePathLeaf| leaf.offset == offset >> 1;
            offset % 2 == 1
                && read(&all, h, offset ^ 1).is_none()
                && all.get(h + 1).is_some_and(|up| up.iter().any(given))
        };
        let own = |&&(h, offset, bytes): &&Met| node_of(&levels, h, offset ^ 1) == Some(bytes);
        let (own, others): (Vec<&Met>, Vec<&Met>) = met.iter().filter(under).partition(own);
        self.met_true_under_a_node += usize::from(!own.is_empty());
        self.met_false_under_a_node += usize::from(!others.is_empty());
    }

    /// Each node of `union` that no path of `paths` gives or computes is one of the block's.
    fn judge_taken(&mut self, block: &[Bytes], paths: &[MerklePath], union: &Levels) {
        let (levels, all) = (tree(block.to_vec()), every_leaf(paths));
        for (h, leaf) in (0usize..)
            .zip(union)
            .flat_map(|(h, level)| level.iter().map(move |leaf| (h, leaf)))
        {
            let Some(hash) = leaf.hash() else { continue };
            let given = all[h].iter().any(|held| held.offset == leaf.offset);
            if !given && read(&all, h, leaf.offset).is_none() {
                let own = node_of(&levels, h, leaf.offset) == Some(*hash.as_wire_bytes());
                self.own_node_taken += usize::from(own);
                self.false_node_taken += usize::from(!own);
            }
        }
    }

    fn ask_many(&mut self, block: &[Bytes], root: MerkleHash, paths: &[MerklePath]) {
        let ask = |paths: &[MerklePath]| {
            let verdict = MerklePath::combine_many(paths).map_err(|e| e.to_string());
            verdict.map(|path| path.path)
        };
        let verdict = ask(paths);
        let mut order = paths.to_vec();
        for _ in 0..2 {
            for _ in 0..paths.len() {
                order.rotate_left(1);
                self.orders_differ += usize::from(ask(&order) != verdict);
            }
            order.reverse();
        }
        self.met_no_climb += usize::from(verdict == Err(NO_CLIMB.to_string()));
        match verdict {
            Ok(result) => {
                self.ok += 1;
                self.judge(block, root, &result, &markers_met(paths));
                self.judge_taken(block, paths, &result);
            }
            Err(_) => self.refused += 1,
        }
    }

    /// The loop of `merge_bump` over the group: the batch of one BEEF gives the same BUMPs, and
    /// each transaction a path proves is proved still, and no other flagged.
    fn ask_loop(&mut self, block: &[Bytes], root: MerkleHash, paths: &[MerklePath]) {
        let mut looped = Beef::new();
        let mut bytes = vec![0x02, 0x00, 0xbe, 0xef, u8::try_from(paths.len()).unwrap()];
        for path in paths {
            looped.merge_bump(path.clone());
            bytes.extend(path.to_binary().unwrap());
        }
        bytes.push(0);
        if let Ok(source) = Beef::from_binary(&bytes) {
            let mut batch = Beef::new();
            batch.merge_beef(&source).unwrap();
            let held = |beef: &Beef| -> Vec<Levels> {
                beef.bumps().iter().map(|bump| bump.path.clone()).collect()
            };
            self.batches += 1;
            self.batch_differs += usize::from(held(&batch) != held(&looped));
        }
        let proves =
            |path: &MerklePath, txid| path.compute_root(Some(txid)).is_ok_and(|to| to == root);
        let given: Vec<Txid> = paths.iter().flat_map(MerklePath::txids).collect();
        for path in paths {
            for txid in path.txids().into_iter().filter(|&txid| proves(path, txid)) {
                let kept = looped.bumps().iter().any(|bump| proves(bump, txid));
                self.proof_lost_or_gained += usize::from(!kept);
            }
        }
        for bump in looped.bumps() {
            self.judge_taken(block, paths, &bump.path);
        }
        let many = MerklePath::combine_many(paths).ok();
        for path in looped.bumps().iter().chain(&many) {
            let gained = path
                .txids()
                .into_iter()
                .filter(|txid| !given.contains(txid));
            self.proof_lost_or_gained += gained.count();
        }
        if let Some(many) = many {
            let lost = given.iter().filter(|&&txid| !proves(&many, txid));
            self.proof_lost_or_gained += lost.count();
        }
    }

    fn ask_pair(
        &mut self,
        block: &[Bytes],
        root: MerkleHash,
        one: &MerklePath,
        other: &MerklePath,
    ) {
        let pair = [one.clone(), other.clone()];
        let met = markers_met(&pair);
        let mut answers = Vec::new();
        for (first, second) in [(one, other), (other, one)] {
            let mut receiver = first.clone();
            let verdict = receiver.combine(second);
            let changed = receiver.path != first.path;
            self.receiver_changed += usize::from(verdict.is_err() && changed);
            let answer = verdict.map(|()| receiver.path).map_err(|e| e.to_string());
            let mut beef = Beef::new();
            beef.merge_bump(first.clone());
            let index = beef.merge_bump(second.clone());
            let held: Vec<&Levels> = beef.bumps().iter().map(|bump| &bump.path).collect();
            let apart = vec![&first.path, &second.path];
            let alike = match &answer {
                Ok(result) => (index, held) == (0, vec![result]),
                Err(_) if first.path == second.path => (index, held) == (0, vec![&first.path]),
                Err(_) => (index, held) == (1, apart),
            };
            self.doors_differ += usize::from(!alike);
            // a path no union proves, held once where it is given twice
            let as_given = answer.is_err() && first.path == second.path;
            if let ([bump], false) = (beef.bumps(), as_given) {
                self.judge(block, root, &bump.path, &met);
            }
            if let Ok(result) = &answer {
                self.judge(block, root, result, &met);
                self.judge_taken(block, &pair, result);
            }
            answers.push(answer);
        }
        self.orders_differ += usize::from(answers[0] != answers[1]);
        // a pair that flags no transaction proves none: `combine` answers it, `combine_many` asks
        // it to climb as any other
        let flags = pair.iter().any(|path| !path.txids().is_empty());
        let many = MerklePath::combine_many(&pair).map_err(|e| e.to_string());
        let many = many.map(|path| path.path);
        let alike = many == answers[0] || (!flags && many == Err(NO_CLIMB.to_string()));
        self.doors_differ += usize::from(!alike);
    }
}

/// One node to put on a path: its level, its offset and the bytes its left neighbour or itself
/// has in the block, or bytes that no node has.
fn site(rng: &mut StdRng, levels: &[Vec<Bytes>], stray: Bytes) -> (usize, u64, Bytes) {
    let height = levels.len() - 1;
    let level = rng.random_range(0..height);
    let width = 1u64 << (height - level);
    let within = rng.random_range(0..width);
    let offset = match rng.random_range(0..8) {
        0 | 4 => HALF + within,
        1 => HALF - 1 - within,
        2 => u64::MAX - within,
        3 => width + within,
        _ => within,
    };
    let near = offset & (width - 1);
    let start = if rng.random() { near } else { near & !1 };
    let own = levels[level].get(start as usize).copied();
    let bytes = own.filter(|_| rng.random_range(0..4) != 0);
    (level, offset, bytes.unwrap_or(stray))
}

/// A leaf at a site: a marker, the bytes, or the bytes flagged.
fn form(rng: &mut StdRng, offset: u64, bytes: Bytes) -> MerklePathLeaf {
    match rng.random_range(0..5) {
        0 | 1 => padding(offset),
        2 | 3 => plain(offset, bytes),
        _ => flagged(offset, bytes),
    }
}

/// Two to four paths of one block that compute its root by their first leaf, with the same few
/// sites written on some of them in one form or another, the sites' left nodes on some.
fn group(rng: &mut StdRng, block: &[Bytes]) -> Vec<MerklePath> {
    let levels = tree(block.to_vec());
    let root = levels.last().unwrap()[0];
    let stray: Bytes = rng.random();
    let sites: Vec<_> = (0..rng.random_range(0..=3))
        .map(|_| site(rng, &levels, stray))
        .collect();
    let count = [2, 2, 3, 4][rng.random_range(0..4usize)];
    let mut paths = Vec::with_capacity(count);
    while paths.len() < count {
        let some = |rng: &mut StdRng| rng.random_range(0..block.len() as u64);
        let own: Vec<u64> = (0..rng.random_range(1..=3)).map(|_| some(rng)).collect();
        let mut path = proof(block, &own, &[]);
        // each node the first leaf reads stands on its level, whatever the sites compute below
        for (level, nodes) in levels.iter().enumerate().take(path.path.len()) {
            let beside = (own.iter().min().unwrap() >> level) ^ 1;
            let held = path.path[level].iter().any(|leaf| leaf.offset == beside);
            if let (false, Some(node)) = (held, nodes.get(beside as usize)) {
                put(&mut path, level, plain(beside, *node));
            }
        }
        let honest = path.clone();
        for &(level, offset, bytes) in &sites {
            if rng.random_range(0..4) != 0 {
                let leaf = form(rng, offset, bytes);
                put(&mut path, level, leaf);
            }
            if rng.random_range(0..3) == 0 {
                put(&mut path, level, plain(offset ^ 1, bytes));
            }
        }
        let computes = |path: &MerklePath| {
            let root = MerkleHash::from_wire_bytes(root);
            path.compute_root(None).is_ok_and(|to| to == root)
        };
        paths.push(if computes(&path) { path } else { honest });
    }
    paths
}

/// `groups` groups from `seed`, of blocks of 2 to 9 transactions, up to four levels.
pub(crate) fn survey(seed: u64, groups: usize) -> Asked {
    let mut rng = StdRng::seed_from_u64(seed);
    let mut asked = Asked::default();
    for _ in 0..groups {
        let size = rng.random_range(2..=9);
        let block: Vec<Bytes> = (0..size).map(|_| rng.random()).collect();
        let mut paths = group(&mut rng, &block);
        asked.trimmed_paths += trim_some(&mut rng, &mut paths);
        asked.ask(&block, &paths);
    }
    asked
}

/// The promise of an `Ok`, asked of 3,000 generated groups at each door and in each order.
#[test]
fn every_ok_of_a_merge_is_one_result_that_proves_what_it_flags() {
    let asked = survey(0x1863_000f, 3_000);
    println!("{asked:#?}");
    assert_eq!(asked.violations(), 0, "{asked:#?}");
    assert_eq!(asked.ok + asked.refused, 3_000);
    assert!(asked.ok >= 800 && asked.refused >= 500 && asked.positions_asked >= 10_000);
    let met = [
        asked.met_no_climb,
        asked.met_past_the_tree,
        asked.met_under_the_trim,
    ];
    assert!(met.iter().all(|&groups| groups >= 20), "{met:?}");
    assert!(
        asked.trimmed_paths >= 200 && asked.batches >= 1_000,
        "{asked:#?}"
    );
}

/// Two to four paths of one block that compute its root, with a padding, true or not, a marker on
/// some and its bytes on others, its left node on none, and above it one node or more that no
/// transaction's climb reads: the block's, the parent of the bytes below it, or another.
fn group_under_unread_nodes(rng: &mut StdRng, block: &[Bytes]) -> Vec<MerklePath> {
    let levels = tree(block.to_vec());
    let root = MerkleHash::from_wire_bytes(levels.last().unwrap()[0]);
    let height = levels.len() - 1;
    let odd: Vec<usize> = (0..height - 1)
        .filter(|&h| levels[h].len() % 2 == 1)
        .collect();
    let (level, offset) = match rng.random_range(0..4) {
        1.. if !odd.is_empty() => {
            let level = odd[rng.random_range(0..odd.len())];
            (level, levels[level].len() as u64)
        }
        _ => {
            let level = rng.random_range(0..height - 1);
            let within = rng.random_range(0..1u64 << (height - level));
            (level, within | 1)
        }
    };
    let stray: Bytes = rng.random();
    let own = node_of(&levels, level, offset ^ 1).filter(|_| rng.random());
    let low = own.unwrap_or(stray);
    // the nodes above it, up to a random level
    let (mut above, mut node) = (Vec::new(), low);
    for h in level + 1..rng.random_range(level + 2..=height) {
        let at = offset >> (h - level);
        node = match rng.random_range(0..8) {
            0 => rng.random(),
            1..=3 => node_of(&levels, h, at).unwrap_or(stray),
            _ => merkle_parent(&node, &node),
        };
        above.push((h, plain(at, node)));
    }
    let count = [2, 2, 3, 4][rng.random_range(0..4usize)];
    let mut paths = Vec::with_capacity(count);
    for turn in 0..count {
        let own: Vec<u64> = (0..rng.random_range(1..=2))
            .map(|_| rng.random_range(0..block.len() as u64))
            .collect();
        let honest = proof(block, &own, &[]);
        let mut path = honest.clone();
        let put_new = |path: &mut MerklePath, h: usize, leaf: MerklePathLeaf| {
            if path.path[h].iter().all(|held| held.offset != leaf.offset) {
                put(path, h, leaf);
            }
        };
        let written = match turn {
            0 => padding(offset),
            1 => plain(offset, low),
            _ => form(rng, offset, low),
        };
        put_new(&mut path, level, written);
        for (h, leaf) in &above {
            if rng.random_range(0..4) != 0 {
                put_new(&mut path, *h, leaf.clone());
            }
        }
        // the paddings above it, which a climb from it takes
        for (h, nodes) in levels.iter().enumerate().take(height).skip(level + 1) {
            if nodes.len() % 2 == 1 && rng.random_range(0..4) != 0 {
                put_new(&mut path, h, padding(nodes.len() as u64));
            }
        }
        let computes = path.compute_root(None).is_ok_and(|to| to == root);
        paths.push(if computes { path } else { honest });
    }
    let turns = rng.random_range(0..count);
    paths.rotate_left(turns);
    paths
}

/// `groups` groups of [`group_under_unread_nodes`] from `seed`, of blocks of 5 to 24 transactions.
fn survey_under_unread_nodes(seed: u64, groups: usize) -> Asked {
    let mut rng = StdRng::seed_from_u64(seed);
    let mut asked = Asked::default();
    for _ in 0..groups {
        let size = rng.random_range(5..=24);
        let block: Vec<Bytes> = (0..size).map(|_| rng.random()).collect();
        let paths = group_under_unread_nodes(&mut rng, &block);
        asked.ask(&block, &paths);
    }
    asked
}

/// A node above a marker that no transaction's climb reads decides nothing: a union takes, for a
/// left node no path gives, the block's own node or none, at each door and in each order.
#[test]
fn no_union_takes_a_false_node_under_a_node_no_climb_reads() {
    let asked = survey_under_unread_nodes(0x1863_0d05, 3_000);
    println!("{asked:#?}");
    assert_eq!(asked.violations(), 0, "{asked:#?}");
    let met = [
        asked.met_true_under_a_node,
        asked.met_false_under_a_node,
        asked.own_node_taken,
    ];
    assert!(met.iter().all(|&groups| groups >= 200), "{met:?}");
}
