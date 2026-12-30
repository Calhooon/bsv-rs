//! What an `Ok` of a path merge promises (#1863), at `MerklePath::combine`,
//! `MerklePath::combine_many` and `Beef::merge_bump`: one result in every order, every flagged
//! transaction in it computes the paths' root, `MerklePath::position_of` places none of them
//! where the block does not have it, and a duplicate marker stands for the node on its left as
//! the result reads it. [`survey`] asks it of generated groups that hold true and false nodes,
//! markers on every level and offsets past the tree; the tests before it hold each rule alone.
#![cfg(all(feature = "transaction", feature = "block"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code: a failed unwrap is the test failing

use bsv_rs::block::{merkle_parent, merkle_root};
use bsv_rs::transaction::{Beef, MerkleHash, MerklePath, MerklePathLeaf, Txid};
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

/// Two paths that hold a whole level 0 and nothing above it: a trim drops the pair neither
/// flags, and the node above it stands in neither path. Each keeps its proof apart.
#[test]
fn a_union_that_lost_a_node_a_proof_reads_is_refused() {
    let block = [[1; 32], [2; 32], [3; 32], [4; 32]];
    let whole = |own: u64| {
        let mut path = proof(
            &block,
            &[own],
            &[(0, plain(2, [3; 32])), (0, plain(3, [4; 32]))],
        );
        path.path[1].clear();
        path
    };
    assert_eq!(answer(&whole(0), &whole(1)), Err(NO_CLIMB.to_string()));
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

/// Whether `result` reads each marker that met bytes as those bytes: held, by the node on its
/// left; dropped by the trim, by whichever of the two nodes it still has.
fn stands_for_its_bytes(result: &[Vec<MerklePathLeaf>], met: &[Met]) -> bool {
    met.iter().all(|&(level, offset, bytes)| {
        let left = read(result, level, offset ^ 1);
        let held = result[level].iter().any(|leaf| leaf.offset == offset);
        let own = || read(result, level, offset);
        let dropped = || {
            [left, own()]
                .into_iter()
                .flatten()
                .all(|node| node == bytes)
        };
        offset % 2 == 1 && if held { left == Some(bytes) } else { dropped() }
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
    positions_asked: usize,
    orders_differ: usize,
    receiver_changed: usize,
    doors_differ: usize,
    root_wrong: usize,
    place_wrong: usize,
    marker_wrong: usize,
}

impl Asked {
    pub(crate) fn violations(&self) -> usize {
        self.orders_differ
            + self.receiver_changed
            + self.doors_differ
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
            }
            Err(_) => self.refused += 1,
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
                Err(_) => (index, held) == (1, apart),
            };
            self.doors_differ += usize::from(!alike);
            if let [bump] = beef.bumps() {
                self.judge(block, root, &bump.path, &met);
            }
            if let Ok(result) = &answer {
                self.judge(block, root, result, &met);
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
        let paths = group(&mut rng, &block);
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
}
