//! One answer for both orders of a path merge (#1863): `MerklePath::combine`, `MerklePath::combine_many`
//! and `Beef::merge_bump` read two paths of one block by one rule. A duplicate marker at an odd
//! offset and the bytes of the node on its left are one node, and the marker is kept; any other
//! difference at an offset is a disagreement, which the first two refuse and the third answers by
//! keeping the two paths apart.
//!
//! [`survey`] asks the three doors both orders of generated pairs, and asks
//! `MerklePath::position_of` of every transaction the merged paths flag; the tests after it hold
//! each answer by itself.
#![cfg(all(feature = "transaction", feature = "block"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code: a failed unwrap is the test failing

use bsv_rs::block::merkle_parent;
use bsv_rs::transaction::{Beef, MerkleHash, MerklePath, MerklePathLeaf, Txid};
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};

#[path = "support/beef_seeds_817.rs"]
mod seeds;

const HEIGHT: u32 = 800_000;
const DISAGREE: &str = "merkle path error: Cannot combine paths that disagree at an offset";

type Bytes = [u8; 32];

fn hash(bytes: Bytes) -> MerkleHash {
    MerkleHash::from_wire_bytes(bytes)
}

fn node(offset: u64, bytes: Bytes) -> MerklePathLeaf {
    MerklePathLeaf::new(offset, hash(bytes))
}

fn flag(offset: u64, bytes: Bytes) -> MerklePathLeaf {
    MerklePathLeaf::new_txid(offset, Txid::from_wire_bytes(bytes))
}

fn marker(offset: u64) -> MerklePathLeaf {
    MerklePathLeaf::new_duplicate(offset)
}

/// A path as given: no constructor judges it, each level sorted as a reader sorts it.
fn raw(mut path: Vec<Vec<MerklePathLeaf>>) -> MerklePath {
    for level in &mut path {
        level.sort_by_key(|leaf| leaf.offset);
    }
    MerklePath {
        block_height: HEIGHT,
        path,
    }
}

/// A block the node accepts: every level of its tree, level 0 first.
struct Block(Vec<Vec<Bytes>>);

impl Block {
    fn of(leaves: Vec<Bytes>) -> Self {
        let mut levels = vec![leaves];
        while levels.last().unwrap().len() > 1 {
            let below = levels.last().unwrap();
            let pair = |p: &[Bytes]| merkle_parent(&p[0], p.get(1).unwrap_or(&p[0]));
            let above = below.chunks(2).map(pair).collect();
            levels.push(above);
        }
        Self(levels)
    }

    fn random(rng: &mut StdRng, size: usize) -> Self {
        Self::of((0..size).map(|_| rng.random()).collect())
    }

    fn root(&self) -> MerkleHash {
        hash(self.0.last().unwrap()[0])
    }

    fn height(&self) -> usize {
        self.0.len() - 1
    }

    fn size(&self) -> u64 {
        self.0[0].len() as u64
    }

    /// The node at any offset of a tree filled out to its full width: past a level's last node
    /// stand the copies its padding makes, a repeated run of transactions at level 0.
    fn at(&self, level: usize, offset: u64) -> Bytes {
        let mut offset = offset;
        while offset >= self.0[level].len() as u64 {
            let up = (0..=self.height() - level)
                .find(|&up| {
                    let len = self.0[level + up].len() as u64;
                    len % 2 == 1 && offset >> up == len
                })
                .expect("one ancestor is the padding of its level");
            offset -= 1 << up;
        }
        self.0[level][offset as usize]
    }

    /// The path that flags `positions`, each padding node a marker or its bytes as `marked` says.
    fn path(&self, positions: &[u64], mut marked: impl FnMut() -> bool) -> MerklePath {
        let mut held: Vec<u64> = positions.to_vec();
        held.sort_unstable();
        held.dedup();
        let flags = held.iter().map(|&o| flag(o, self.at(0, o)));
        let mut path = vec![flags.collect::<Vec<_>>()];
        path.resize(self.height(), Vec::new());
        for (h, level) in path.iter_mut().enumerate() {
            for beside in held.iter().map(|o| o ^ 1) {
                if held.binary_search(&beside).is_err() {
                    let pads = beside % 2 == 1 && self.at(h, beside) == self.at(h, beside - 1);
                    level.push(match pads && marked() {
                        true => marker(beside),
                        false => node(beside, self.at(h, beside)),
                    });
                }
            }
            for offset in &mut held {
                *offset >>= 1;
            }
            held.dedup();
        }
        raw(path)
    }
}

/// What two orders of one pair are asked of one door.
#[derive(Debug, Default)]
pub(crate) struct Survey {
    pairs: usize,
    /// Paths written as the public `trim` leaves them.
    trimmed_paths: usize,
    by_kind: [usize; KINDS],
    combine_orders_differ: usize,
    merge_bump_orders_differ: usize,
    combine_many_orders_differ: usize,
    ok_differs: usize,
    refused_receiver_changed: usize,
    combined: usize,
    disagreed: usize,
    refused_otherwise: usize,
    appended: usize,
    honest: usize,
    honest_mixed: usize,
    honest_refused: usize,
    /// Honest pairs with a marker beside the proofs whose bytes nothing in either path proves, and
    /// those a door unites all the same.
    honest_unproven: usize,
    honest_unproven_united: usize,
    positions_asked: usize,
    positions_refused: usize,
    positions_wrong: usize,
    /// Pairs `combine_many` answers and `combine` refuses, or the other way about.
    many_verdict_differs: usize,
    /// Pairs one BEEF holds apart, merged into an empty one: asked, and answered otherwise than
    /// a `merge_bump` of each.
    batches: usize,
    batch_differs: usize,
    /// Answers that hold a node neither path gives or computes and the block's tree does not have.
    false_node_taken: usize,
    repeated_run_hidden: usize,
    /// Pairs refused in both orders for a root that does not compute, in the words of the path
    /// asked first: each names the node its own path lacks.
    words_name_either_path: usize,
    /// Flagged transactions the door's answer does not prove at their place in the block. The
    /// merged path proves each one there, so both stay at 0.
    combine_unkept: usize,
    merge_bump_unkept: usize,
}

const KINDS: usize = 22;

/// The kind of [`pair_under_an_unread_node`]; the last kind is the pair of different level counts.
const UNREAD: usize = 20;

/// Whether `kind` holds two proofs of one honest block, written with the node's own values.
fn honest(kind: usize) -> bool {
    matches!(kind, 0..=4 | 18 | 19)
}

/// A pair of paths of `block`, `kind` naming how they differ.
fn pair(rng: &mut StdRng, block: &Block, kind: usize) -> (MerklePath, MerklePath) {
    if kind == UNREAD {
        return pair_under_an_unread_node(rng, block);
    }
    if kind >= 18 {
        return pair_of_whole_level_0(rng, block, kind);
    }
    let size = block.size();
    let width = 1u64 << block.height();
    let some = |rng: &mut StdRng, below: u64| -> Vec<u64> {
        let count = rng.random_range(1..=3);
        (0..count).map(|_| rng.random_range(0..below)).collect()
    };
    let last = size - 1;
    match kind {
        // proofs of one block: every padding a marker; every one its bytes; each side its own
        // form; each padding either form; the last transaction, whose padding is the lowest
        0 => (
            block.path(&some(rng, size), || true),
            block.path(&some(rng, size), || true),
        ),
        1 => (
            block.path(&some(rng, size), || false),
            block.path(&some(rng, size), || false),
        ),
        2 => (
            block.path(&some(rng, size), || true),
            block.path(&some(rng, size), || false),
        ),
        3 => {
            let (p, q) = (some(rng, size), some(rng, size));
            let one = block.path(&p, || rng.random());
            (one, block.path(&q, || rng.random()))
        }
        4 => (
            block.path(&[last], || true),
            block.path(&[last, rng.random_range(0..size)], || false),
        ),
        // a copy, or a transaction of a repeated run, claimed by one side; by both
        5 => {
            let q = some(rng, width);
            let one = block.path(&some(rng, size), || rng.random());
            (one, block.path(&q, || rng.random()))
        }
        6 => {
            let (p, q) = (some(rng, width), some(rng, width));
            let one = block.path(&p, || rng.random());
            (one, block.path(&q, || rng.random()))
        }
        // the padding of the last transaction claimed: its marker against the flag on its bytes,
        // the left node flagged on neither, either or both sides
        7 if size % 2 == 1 => {
            let own = block.at(0, last);
            let mut one = block.path(&[last], || true);
            let mut other = block.path(&[last + 1], || rng.random());
            if rng.random() {
                one.path[0] = vec![node(last, own), marker(last + 1)];
            }
            if rng.random() {
                other.path[0] = vec![flag(last, own), flag(last + 1, own)];
            }
            (one, other)
        }
        _ => {
            // one node more on each side, at one offset of one level, in forms that differ
            let (p, q) = (some(rng, size), some(rng, size));
            let mut one = block.path(&p, || rng.random());
            let mut other = block.path(&q, || rng.random());
            let h = rng.random_range(0..block.height());
            let across = width >> h;
            let odd = rng.random_range(0..across) | 1;
            let any = rng.random_range(0..across);
            let stray: Bytes = rng.random();
            let of_level = |bytes: Bytes, offset: u64, flagged: bool| match flagged {
                true => flag(offset, bytes),
                false => node(offset, bytes),
            };
            let flagged = h == 0 && rng.random();
            match kind {
                // the block's node against other bytes
                7 | 8 => {
                    one.path[h].push(node(any, block.at(h, any)));
                    other.path[h].push(of_level(stray, any, flagged));
                }
                // a marker against the block's node, at an odd offset and at an even one
                9 => {
                    one.path[h].push(marker(odd));
                    other.path[h].push(of_level(block.at(h, odd), odd, flagged));
                }
                10 => {
                    one.path[h].push(marker(odd - 1));
                    other.path[h].push(of_level(block.at(h, odd - 1), odd - 1, flagged));
                }
                // a marker at an even offset against the bytes of the node on its right
                11 => {
                    one.path[h].push(marker(odd - 1));
                    one.path[h].push(node(odd, stray));
                    other.path[h].push(of_level(stray, odd - 1, flagged));
                }
                // a marker against bytes no transaction has, the left node in neither path
                12 => {
                    one.path[h].push(marker(odd));
                    other.path[h].push(of_level(stray, odd, flagged));
                }
                // the same, those bytes also given as the left node beside the marker
                13 => {
                    one.path[h].extend([node(odd - 1, stray), marker(odd)]);
                    other.path[h].push(of_level(stray, odd, flagged));
                }
                // the block's node against a marker whose left node is given that node's bytes
                14 => {
                    let real = block.at(h, odd);
                    one.path[h].extend([node(odd - 1, real), marker(odd)]);
                    other = block.path(&[((odd - 1) << h).min(last)], || rng.random());
                }
                // an offset held twice in one path
                15 => {
                    let h = if other.path[h].is_empty() { 0 } else { h };
                    let held = other.path[h][0].clone();
                    other.path[h].push(match rng.random_range(0..3) {
                        0 => held,
                        1 => marker(held.offset),
                        _ => node(held.offset, stray),
                    });
                }
                // whole levels of the block, every node given
                16 => {
                    for (level, nodes) in other.path.iter_mut().zip(&block.0) {
                        for (offset, bytes) in (0u64..).zip(nodes) {
                            if level.iter().all(|leaf| leaf.offset != offset) {
                                level.push(node(offset, *bytes));
                            }
                        }
                    }
                }
                // every padding of both forms, on every level
                _ => {
                    for (h, nodes) in block.0.iter().enumerate().take(block.height()) {
                        let pad = nodes.len() as u64;
                        if pad % 2 == 1 {
                            let bytes = block.at(h, pad);
                            one.path[h].retain(|leaf| leaf.offset != pad);
                            one.path[h].push(marker(pad));
                            other.path[h].retain(|leaf| leaf.offset != pad);
                            other.path[h].push(of_level(bytes, pad, h == 0 && flagged));
                        }
                    }
                }
            }
            (raw(one.path), raw(other.path))
        }
    }
}

/// Pairs in which a node is computed from transactions neither path flags, and a pair of paths
/// of different level counts.
fn pair_of_whole_level_0(rng: &mut StdRng, block: &Block, kind: usize) -> (MerklePath, MerklePath) {
    let size = block.size();
    let own = [rng.random_range(0..size), rng.random_range(0..size)];
    // the proof with the whole of level 0, and nothing above it but what `kept` keeps
    let whole = |at: u64, marked: bool, kept: &dyn Fn(usize, u64) -> bool| {
        let mut path = block.path(&[at], || marked).path;
        for (offset, bytes) in (0..).zip(&block.0[0]) {
            if path[0].iter().all(|leaf| leaf.offset != offset) {
                path[0].push(node(offset, *bytes));
            }
        }
        for (h, level) in path.iter_mut().enumerate().skip(1) {
            level.retain(|leaf| leaf.is_duplicate() || kept(h, leaf.offset));
        }
        raw(path)
    };
    // the offset of each level's padding, where it has one
    let pads: Vec<Option<u64>> = (block.0.iter())
        .map(|nodes| Some(nodes.len() as u64).filter(|len| len % 2 == 1))
        .collect();
    match kind {
        // the padding of every level, a marker against its bytes, its left node in neither path
        18 => {
            let left = |h: usize, offset: u64| pads[h] == Some(offset + 1);
            let kept = |h: usize, offset: u64| !left(h, offset);
            let (mut one, mut other) = (whole(own[0], true, &kept), whole(own[1], false, &kept));
            for (h, pad) in pads.iter().enumerate().take(block.height()) {
                let Some(pad) = *pad else { continue };
                one.path[h].retain(|leaf| leaf.offset != pad);
                one.path[h].push(marker(pad));
                other.path[h].retain(|leaf| leaf.offset != pad);
                other.path[h].push(node(pad, block.at(h, pad)));
            }
            (raw(one.path), raw(other.path))
        }
        // a path of level 0 alone (and the markers of the levels above), beside itself, another
        // such path or a proof
        19 => {
            let only = |at: u64| {
                let mut path = whole(at, true, &|_, _| false);
                for (h, pad) in pads.iter().enumerate().take(block.height()) {
                    path.path[h].retain(|leaf| !leaf.is_duplicate());
                    path.path[h].extend(pad.map(marker));
                }
                raw(path.path)
            };
            let one = only(own[0]);
            let other = match rng.random_range(0..3) {
                0 => one.clone(),
                1 => only(own[1]),
                _ => block.path(&[own[1]], || rng.random()),
            };
            (one, other)
        }
        // the proof of a node of a level above, written as a transaction of a shorter tree
        _ => {
            let up = rng.random_range(0..block.height());
            let shorter = Block(block.0[up..].to_vec());
            let at = rng.random_range(0..shorter.size());
            let one = block.path(&[own[0]], || rng.random());
            (one, shorter.path(&[at], || rng.random()))
        }
    }
}

/// The proofs of two transactions, a padding a marker in one and bytes in the other, its left node
/// in neither, and in either the node above that no climb reads: the block's own two, or bytes no
/// node has and the parent they make.
fn pair_under_an_unread_node(rng: &mut StdRng, block: &Block) -> (MerklePath, MerklePath) {
    let own = [0; 2].map(|_| rng.random_range(0..block.size()));
    let mut two = own.map(|at| block.path(&[at], || true));
    // the padding of a level under another odd or even one, where the block has such a level
    let odd = |&h: &usize| block.0[h].len() % 2 == 1;
    let odd: Vec<usize> = (0..block.height().saturating_sub(1)).filter(odd).collect();
    if let Some(&h) = odd.get(rng.random_range(0..odd.len().max(1))) {
        let pad = block.0[h].len() as u64;
        let low = if rng.random() {
            block.at(h, pad)
        } else {
            rng.random()
        };
        let up = node(pad >> 1, merkle_parent(&low, &low));
        let pads = |level: usize| Some(block.0[level].len() as u64).filter(|len| len % 2 == 1);
        for (path, leaf) in two.iter_mut().zip([marker(pad), node(pad, low)]) {
            let above = (h + 1..block.height()).filter_map(|h| Some((h, marker(pads(h)?))));
            let more = [(h, leaf), (h + 1, up.clone())].into_iter().chain(above);
            for (level, leaf) in more {
                if rng.random_range(0..8) != 0
                    && path.path[level].iter().all(|l| l.offset != leaf.offset)
                {
                    path.path[level].push(leaf);
                }
            }
        }
    }
    let [one, other] = two.map(|path| raw(path.path));
    match rng.random() {
        true => (one, other),
        false => (other, one),
    }
}

/// Whether `union` holds a node that neither path gives or computes and that is not the one the
/// block's tree, filled out to its full width, has there.
fn takes_a_false_node(block: &Block, given: [&MerklePath; 2], union: &MerklePath) -> bool {
    let mut both = given[0].path.clone();
    for (level, leaves) in both.iter_mut().zip(&given[1].path) {
        level.extend(leaves.iter().cloned());
    }
    let has = |h: usize, at: u64| at >> (block.height() - h) == 0;
    let taken = |(h, leaf): (usize, &MerklePathLeaf)| {
        let given = both[h].iter().any(|held| held.offset == leaf.offset);
        let false_node = |node: MerkleHash| {
            read(&both, h, leaf.offset).is_none()
                && !(has(h, leaf.offset) && hash(block.at(h, leaf.offset)) == node)
        };
        !given && leaf.hash().is_some_and(false_node)
    };
    let leaves = (0..).zip(&union.path);
    let mut leaves = leaves.flat_map(|(h, level)| level.iter().map(move |leaf| (h, leaf)));
    leaves.any(taken)
}

/// `one` combined with `other`: the nodes, or the refusal's words; and whether a refusal left the
/// receiver as it was.
fn combine(one: &MerklePath, other: &MerklePath) -> (Result<MerklePath, String>, bool) {
    let mut receiver = one.clone();
    match receiver.combine(other) {
        Ok(()) => (Ok(receiver), true),
        Err(refusal) => {
            let same = receiver.path == one.path && receiver.block_height == one.block_height;
            (Err(refusal.to_string()), same)
        }
    }
}

fn combine_many(paths: &[&MerklePath]) -> Result<MerklePath, String> {
    let paths: Vec<MerklePath> = paths.iter().map(|&path| path.clone()).collect();
    MerklePath::combine_many(&paths).map_err(|refusal| refusal.to_string())
}

fn nodes(answer: &Result<MerklePath, String>) -> Result<&Vec<Vec<MerklePathLeaf>>, &String> {
    answer.as_ref().map(|path| &path.path)
}

fn merged(paths: &[&MerklePath]) -> Beef {
    let mut beef = Beef::new();
    for &path in paths {
        beef.merge_bump(path.clone());
    }
    beef
}

/// `paths` held apart by one BEEF as a reader gives it, that BEEF merged into an empty one.
fn batch(paths: &[&MerklePath]) -> Option<Beef> {
    let mut bytes = vec![0x02, 0x00, 0xbe, 0xef, paths.len() as u8];
    for path in paths {
        bytes.extend(path.to_binary().unwrap());
    }
    bytes.push(0);
    let mut beef = Beef::new();
    beef.merge_beef(&Beef::from_binary(&bytes).ok()?).unwrap();
    Some(beef)
}

/// The bytes of each BUMP, as a set: the index of a BUMP follows the order of arrival.
fn bumps(beef: &Beef) -> Vec<Vec<u8>> {
    let mut bumps: Vec<Vec<u8>> = beef
        .bumps()
        .iter()
        .map(|b| b.to_binary().unwrap())
        .collect();
    bumps.sort();
    bumps
}

fn proves(path: &MerklePath, txid: Txid, root: MerkleHash) -> bool {
    path.compute_root(Some(txid))
        .is_ok_and(|computed| computed == root)
}

/// The node at `offset` of `level` that `path` holds or computes: this file's own reading.
fn read(path: &[Vec<MerklePathLeaf>], level: usize, offset: u64) -> Option<Bytes> {
    let mut held = path.get(level)?.iter().filter(|leaf| leaf.offset == offset);
    if let Some(hash) = held.find_map(MerklePathLeaf::hash) {
        return Some(*hash.as_wire_bytes());
    }
    let (below, left) = (level.checked_sub(1)?, offset.checked_mul(2)?);
    let first = read(path, below, left)?;
    let marked = |leaf: &MerklePathLeaf| leaf.offset == left + 1 && leaf.is_duplicate();
    match path[below].iter().any(marked) {
        true => Some(merkle_parent(&first, &first)),
        false => Some(merkle_parent(&first, &read(path, below, left + 1)?)),
    }
}

/// Whether the two paths of one honest block prove the bytes of each padding one writes as a marker
/// and the other as bytes: by its left node, or, where neither gives it, by their climb to `root`.
fn proves_every_padding(one: &MerklePath, other: &MerklePath, root: MerkleHash) -> bool {
    let mut both = one.path.clone();
    for (level, leaves) in both.iter_mut().zip(&other.path) {
        level.extend(leaves.iter().cloned());
    }
    let proved = |(level, leaf): (usize, &MerklePathLeaf)| {
        let marked = both[level]
            .iter()
            .any(|held| held.offset == leaf.offset && held.is_duplicate());
        let (mut node, mut at) = match leaf.hash() {
            Some(hash) if marked => (*hash.as_wire_bytes(), leaf.offset ^ 1),
            _ => return true,
        };
        if let Some(left) = read(&both, level, at) {
            return left == node;
        }
        for h in level..both.len() {
            if read(&both, h, at).is_some_and(|given| given != node) {
                return false;
            }
            let marked = both[h]
                .iter()
                .any(|held| held.offset == at ^ 1 && held.is_duplicate());
            node = match read(&both, h, at ^ 1) {
                _ if marked => merkle_parent(&node, &node),
                Some(right) if at % 2 == 0 => merkle_parent(&node, &right),
                Some(left) => merkle_parent(&left, &node),
                None => return false,
            };
            at >>= 1;
        }
        at == 0 && hash(node) == root
    };
    let leaves = (0..).zip(&both);
    let mut leaves = leaves.flat_map(|(h, level)| level.iter().map(move |leaf| (h, leaf)));
    leaves.all(proved)
}

impl Survey {
    /// Every transaction `path` flags, asked its place: the block's, or a refusal.
    fn ask_positions(&mut self, block: &Block, path: &MerklePath) {
        for txid in path.txids() {
            self.positions_asked += 1;
            let Ok(place) = path.position_of(txid, block.root()) else {
                self.positions_refused += 1;
                continue;
            };
            let leaves = &block.0[0];
            let own = leaves.iter().position(|leaf| leaf == txid.as_wire_bytes());
            self.positions_wrong += usize::from(own.map(|at| at as u64) != Some(place));
            self.repeated_run_hidden += usize::from(place >= block.size());
        }
    }

    fn ask(&mut self, block: &Block, kind: usize, one: &MerklePath, other: &MerklePath) {
        let count = |tally: &mut usize, yes: bool| *tally += usize::from(yes);
        self.pairs += 1;
        self.by_kind[kind] += 1;
        let ((ab, kept_ab), (ba, kept_ba)) = (combine(one, other), combine(other, one));
        let lacks = |answer: &Result<MerklePath, String>| {
            let lacks_a_node = |words: &String| words.contains(": Missing hash at height ");
            answer.as_ref().is_err_and(lacks_a_node)
        };
        let by_words = nodes(&ab) != nodes(&ba) && lacks(&ab) && lacks(&ba);
        count(&mut self.words_name_either_path, by_words);
        let differ = nodes(&ab) != nodes(&ba) && !by_words;
        count(&mut self.combine_orders_differ, differ);
        count(&mut self.refused_receiver_changed, !(kept_ab && kept_ba));
        let (many, other_order) = (combine_many(&[one, other]), combine_many(&[other, one]));
        count(
            &mut self.combine_many_orders_differ,
            nodes(&many) != nodes(&other_order),
        );
        count(&mut self.many_verdict_differs, ab.is_ok() != many.is_ok());
        if let (Ok(_), Ok(_)) = (&ab, &many) {
            count(&mut self.ok_differs, nodes(&ab) != nodes(&many));
        }
        let (beef, reversed) = (merged(&[one, other]), merged(&[other, one]));
        count(
            &mut self.merge_bump_orders_differ,
            bumps(&beef) != bumps(&reversed),
        );
        count(&mut self.appended, beef.bumps().len() == 2);
        if let Some(batch) = batch(&[one, other]) {
            self.batches += 1;
            let held = |beef: &Beef| -> Vec<_> {
                let bumps = beef.bumps().iter();
                bumps.map(|bump| bump.path.clone()).collect()
            };
            count(&mut self.batch_differs, held(&batch) != held(&beef));
        }
        match &ab {
            Ok(_) => self.combined += 1,
            Err(words) if words == DISAGREE => self.disagreed += 1,
            Err(_) => self.refused_otherwise += 1,
        }
        if honest(kind) {
            self.honest += 1;
            let forms = |path: &MerklePath| path.path.iter().flatten().any(|l| l.is_duplicate());
            count(&mut self.honest_mixed, forms(one) != forms(other));
            let refused = ab.is_err() || many.is_err() || beef.bumps().len() != 1;
            if proves_every_padding(one, other, block.root()) {
                count(&mut self.honest_refused, refused);
            } else {
                self.honest_unproven += 1;
                count(&mut self.honest_unproven_united, ab.is_ok() || many.is_ok());
            }
        }
        let results = [&ab, &many].into_iter().filter_map(|r| r.as_ref().ok());
        // the shorter tree of the last kind has no place in the block for what it flags
        let placed = |_: &&MerklePath| kind + 1 < KINDS;
        let merged = results.chain(beef.bumps()).chain(reversed.bumps());
        for path in merged.filter(placed) {
            self.ask_positions(block, path);
            let taken = takes_a_false_node(block, [one, other], path);
            count(&mut self.false_node_taken, taken);
        }
        let whole = |path: &MerklePath| MerklePath::from_binary(&path.to_binary().unwrap()).is_ok();
        let read = whole(one) && whole(other);
        for path in [one, other].into_iter().filter(|_| read) {
            for txid in path.txids() {
                if !proves(path, txid, block.root()) {
                    continue;
                }
                let moved = |path: &MerklePath| !proves(path, txid, block.root());
                count(&mut self.combine_unkept, ab.as_ref().is_ok_and(moved));
                let moved = beef.bumps().iter().all(moved);
                count(&mut self.merge_bump_unkept, moved);
            }
        }
    }
}

/// `pairs` pairs from `seed`, of each kind in turn, of blocks of 2 to 17 transactions and one in
/// sixteen of up to 100.
pub(crate) fn survey(seed: u64, pairs: usize) -> Survey {
    let mut rng = StdRng::seed_from_u64(seed);
    let mut survey = Survey::default();
    for i in 0..pairs {
        let size = match i % 16 {
            0 => rng.random_range(18..=100u32),
            _ => rng.random_range(2..=17u32),
        };
        let block = Block::random(&mut rng, size as usize);
        let kind = i % KINDS;
        let (mut one, mut other) = pair(&mut rng, &block, kind);
        for path in [&mut one, &mut other] {
            // as the public `trim` leaves it, where each transaction it flags still climbs
            let mut trimmed = path.clone();
            trimmed.trim();
            let root = |path: &MerklePath, named| path.compute_root(named).ok();
            let asked = path.txids().into_iter().map(Some).chain([None]);
            let kept = asked.map(|named| root(&trimmed, named) == root(path, named));
            let kept = kept.reduce(|all, one| all && one).unwrap();
            if rng.random_range(0..3) == 0 && kept && trimmed.path != path.path {
                *path = trimmed;
                survey.trimmed_paths += 1;
            }
        }
        survey.ask(&block, kind, &one, &other);
    }
    survey
}

/// 11,000 generated pairs, twenty-two kinds: both orders of a pair have one answer at each door, a
/// refusal changes nothing, two honest proofs are never refused, and no merged path places a
/// transaction where the block does not have it. The kinds are each met, and so is each answer.
#[test]
fn both_orders_of_a_pair_have_one_answer_at_the_three_doors() {
    let asked = survey(0x1863_0000, 11_000);
    println!("{asked:#?}");
    assert!(asked.by_kind.iter().all(|&pairs| pairs == 500));
    assert!(asked.combined >= 2_000 && asked.disagreed >= 2_000 && asked.appended >= 2_000);
    assert!(asked.trimmed_paths >= 500);
    assert!(asked.honest_mixed >= 500 && asked.positions_asked >= 50_000);
    let refused = asked.disagreed + asked.refused_otherwise;
    assert_eq!((asked.pairs, asked.combined + refused), (11_000, 11_000));
    let orders = [
        asked.combine_orders_differ,
        asked.merge_bump_orders_differ,
        asked.combine_many_orders_differ,
    ];
    assert_eq!(orders, [0; 3], "pairs whose orders differ, by door");
    assert_eq!(asked.ok_differs, 0, "combine and combine_many, both Ok");
    assert_eq!(asked.many_verdict_differs, 0, "their verdicts");
    assert!(
        asked.batches >= 5_000,
        "read as one BEEF: {}",
        asked.batches
    );
    assert_eq!(asked.batch_differs, 0, "the batch and the loop");
    assert_eq!(asked.refused_receiver_changed, 0);
    assert_eq!(asked.false_node_taken, 0, "a node of no path and no block");
    assert_eq!(asked.honest_refused, 0);
    assert_eq!(asked.honest_unproven_united, 0);
    assert_eq!((asked.positions_wrong, asked.repeated_run_hidden), (0, 0));
    let moved = (asked.combine_unkept, asked.merge_bump_unkept);
    assert_eq!(
        moved,
        (0, 0),
        "every flagged transaction of a merged path keeps its place"
    );
}

/// The answer of the three doors to one pair, asked in both orders: the one path they agree on,
/// or `None` where `combine` and `combine_many` refuse the pair as a disagreement, each receiver
/// as it was, and `merge_bump` keeps the two apart.
fn one_answer(one: &MerklePath, other: &MerklePath) -> Option<MerklePath> {
    let mut answers = Vec::new();
    for (first, second) in [(one, other), (other, one)] {
        let (combined, receiver_kept) = combine(first, second);
        assert!(receiver_kept, "a refusal changed the receiver");
        let many = combine_many(&[first, second]);
        assert_eq!(nodes(&many), nodes(&combined), "combine_many as combine");
        let mut beef = Beef::new();
        assert_eq!(beef.merge_bump(first.clone()), 0);
        let index = beef.merge_bump(second.clone());
        match &combined {
            Ok(path) => {
                assert_eq!((index, beef.bumps().len()), (0, 1));
                assert_eq!(beef.bumps()[0].path, path.path);
            }
            Err(words) => {
                assert_eq!(words, DISAGREE);
                assert_eq!((index, beef.bumps().len()), (1, 2));
                assert_eq!(beef.bumps()[0].path, first.path, "the held BUMP");
                assert_eq!(beef.bumps()[1].path, second.path, "the BUMP given");
            }
        }
        answers.push(combined.ok());
    }
    let (reversed, answer) = (answers.pop().unwrap(), answers.pop().unwrap());
    let path = |answer: &Option<MerklePath>| answer.as_ref().map(|path| path.path.clone());
    assert_eq!(path(&answer), path(&reversed), "the other order");
    answer
}

const A: Bytes = [0xa1; 32];
const B: Bytes = [0xb2; 32];
const C: Bytes = [0xc3; 32];
const OTHER: Bytes = [0xee; 32];

/// The proof of the last of a block's three transactions, its level 0 as given.
fn third(level0: Vec<MerklePathLeaf>) -> MerklePath {
    raw(vec![level0, vec![node(0, merkle_parent(&A, &B))]])
}

/// The padding of an odd level written as a marker and as its bytes is one node: the marker is
/// kept, on level 0 and above it.
#[test]
fn a_marker_and_the_bytes_of_its_left_node_are_one_node() {
    let marked = third(vec![flag(2, C), marker(3)]);
    let written = third(vec![flag(2, C), node(3, C)]);
    assert_eq!(one_answer(&marked, &written).unwrap().path, marked.path);

    // six transactions: level 1 holds three nodes, and its padding stands at offset 3
    let block = Block::of((1u8..=6).map(|i| [i; 32]).collect());
    for (p, q) in [
        ([4, 4], [4, 4]),
        ([4, 4], [5, 5]),
        ([0, 4], [4, 4]),
        ([5, 5], [1, 4]),
    ] {
        let (marked, written) = (block.path(&p, || true), block.path(&q, || false));
        let whole = block.path(&[p, q].concat(), || true);
        assert_eq!(one_answer(&marked, &written).unwrap().path, whole.path);
    }
}

/// A transaction id flagged on the padding names the transaction on its left: the flag goes there,
/// whether or not either path flags the left node, and the proof is kept.
#[test]
fn a_flag_on_the_padding_goes_to_the_transaction_on_its_left() {
    let whole = third(vec![flag(2, C), marker(3)]);
    let txid = Txid::from_wire_bytes(C);
    let root = whole.compute_root(None).unwrap();
    for left in [flag(2, C), node(2, C)] {
        for beside in [flag(2, C), node(2, C)] {
            let marked = third(vec![left.clone(), marker(3)]);
            let copied = third(vec![beside, flag(3, C)]);
            let answer = one_answer(&marked, &copied).unwrap();
            assert_eq!(answer.path, whole.path);
            assert_eq!(answer.txids(), [txid], "listed once");
            assert_eq!(answer.position_of(txid, root).unwrap(), 2);
        }
    }
}

/// A block of eight and a proof of its first transaction, with `leaves` beside it on `level`,
/// none of them a node the proof reads.
fn first_of_eight(block: &Block, level: usize, leaves: &[MerklePathLeaf]) -> MerklePath {
    let mut path = block.path(&[0], || true);
    path.path[level].extend_from_slice(leaves);
    raw(path.path)
}

/// Every other difference is a disagreement: unequal bytes; a marker against bytes that are not
/// its left node's, the left node held or computed; a marker whose left node no path gives; a
/// marker at an even offset, against the bytes on its right or its left as against any.
#[test]
fn any_other_difference_at_an_offset_is_a_disagreement() {
    let block = Block::of((1u8..=8).map(|i| [i; 32]).collect());
    let with = |level: usize, leaves: &[MerklePathLeaf]| first_of_eight(&block, level, leaves);
    let own = |level: usize, offset: u64| node(offset, block.at(level, offset));

    let pairs = [
        ("unequal bytes", 1, vec![own(1, 2)], vec![node(2, OTHER)]),
        (
            "other bytes than the left node's",
            0,
            vec![own(0, 4), marker(5)],
            vec![own(0, 5)],
        ),
        (
            "the same above level 0",
            1,
            vec![own(1, 2), marker(3)],
            vec![own(1, 3)],
        ),
        // the node above the pair is held, and is not the parent of these bytes with themselves
        ("no left node", 0, vec![marker(5)], vec![own(0, 5)]),
        ("no left node above", 1, vec![marker(3)], vec![own(1, 3)]),
        ("an even offset", 0, vec![marker(4)], vec![own(0, 4)]),
        ("a flag there", 0, vec![marker(4)], vec![flag(4, [5; 32])]),
        (
            "an even offset, the bytes on its right",
            0,
            vec![marker(4), node(5, OTHER)],
            vec![node(4, OTHER), node(5, OTHER)],
        ),
        (
            "an even offset, the bytes on its left",
            0,
            vec![node(3, OTHER), marker(4)],
            vec![node(4, OTHER)],
        ),
    ];
    for (what, level, one, other) in pairs {
        let answer = one_answer(&with(level, &one), &with(level, &other));
        assert!(answer.is_none(), "{what}");
    }

    // the left node computed from two transactions, the marker beside it against other bytes
    let computing = block.path(&[4, 5], || true);
    assert!(one_answer(&with(1, &[marker(3)]), &computing).is_none());
}

/// A marker agrees only with the node the merged path holds or computes at its left, so a marker
/// and a node that are not that one node are kept apart.
#[test]
fn a_marker_never_stands_for_other_bytes_than_the_merged_path_reads() {
    let block = Block::of((1u8..=8).map(|i| [i; 32]).collect());
    let honest = block.path(&[4], || true);
    let real = block.at(1, 3);
    let wrong = first_of_eight(&block, 1, &[node(2, real), marker(3)]);
    let wrong = MerklePath::from_binary(&wrong.to_binary().unwrap()).expect("a reader reads it");
    assert_eq!(wrong.compute_root(None).unwrap(), block.root());
    assert!(one_answer(&honest, &wrong).is_none());

    let mut beef = Beef::new();
    beef.merge_bump(honest);
    beef.merge_bump(wrong);
    let txid = Txid::from_wire_bytes([5; 32]);
    let held = beef.find_bump(txid).unwrap();
    assert_eq!(held.position_of(txid, block.root()).unwrap(), 4);
}

/// A path built by hand that holds one offset twice: one leaf where the two are one node, a
/// disagreement where they are not.
#[test]
fn an_offset_held_twice_in_one_path_is_judged_by_the_same_rule() {
    let whole = third(vec![flag(2, C), marker(3)]);
    let twice = |leaf: MerklePathLeaf| third(vec![flag(2, C), marker(3), leaf]);
    for leaf in [marker(3), node(3, C)] {
        let mut receiver = twice(leaf);
        receiver.combine(&whole).unwrap();
        assert_eq!(receiver.path, whole.path);
    }
    let unequal = twice(node(3, OTHER));
    let (answer, receiver_kept) = combine(&unequal, &whole);
    assert_eq!(nodes(&answer), Err(&DISAGREE.to_string()));
    assert!(receiver_kept);
}

/// `merge_bump` tries every BUMP of the block, not the first alone: a path that disagrees with
/// one held BUMP joins the next it agrees with.
#[test]
fn a_path_joins_the_first_held_bump_it_agrees_with() {
    let block = Block::of((1u8..=8).map(|i| [i; 32]).collect());
    let wrong = first_of_eight(&block, 1, &[node(2, OTHER)]);
    let mut beef = Beef::new();
    assert_eq!(beef.merge_bump(wrong.clone()), 0);
    assert_eq!(beef.merge_bump(block.path(&[6], || true)), 1);
    assert_eq!(beef.merge_bump(block.path(&[7], || true)), 1);
    assert_eq!(beef.bumps().len(), 2);
    assert_eq!(beef.bumps()[0].path, wrong.path);
    assert_eq!(beef.bumps()[1].path, block.path(&[6, 7], || true).path);
}

/// `bump` merged as `Beef::merge_bump` merged it until #1863: into the first held BUMP of its
/// block and root, the leaf held first kept at each offset and flagged where either flags it.
fn merge_bump_until_1863(held: &mut Vec<MerklePath>, bump: &MerklePath) {
    let root = bump.compute_root(None).ok();
    let same = |own: &&mut MerklePath| {
        own.block_height == bump.block_height
            && root.is_some()
            && own.compute_root(None).ok() == root
    };
    let Some(own) = held.iter_mut().find(same) else {
        return held.push(bump.clone());
    };
    let more = bump.path.len().max(own.path.len());
    own.path.resize(more, Vec::new());
    for (level, given) in own.path.iter_mut().zip(&bump.path) {
        for leaf in given {
            match level.iter_mut().find(|l| l.offset == leaf.offset) {
                None => level.push(leaf.clone()),
                Some(l) if leaf.is_txid() && !l.is_duplicate() => {
                    *l = flag(l.offset, *l.hash().unwrap().as_wire_bytes());
                }
                Some(_) => {}
            }
        }
    }
    own.trim();
}

/// The BUMPs of every BEEF the recorded vectors hold, each alone and beside the next in both
/// orders, merge to the bytes they merged to until #1863.
#[test]
fn every_recorded_beefs_bumps_merge_to_the_bytes_they_did() {
    let read = seeds::seeds().into_iter();
    let read: Vec<(String, Beef)> = read
        .filter_map(|(name, bytes)| Some((name, Beef::from_binary(&bytes).ok()?)))
        .collect();
    assert!(read.len() >= 300, "the recorded BEEFs read: {}", read.len());
    let mut combined = 0;
    let mut ask = |name: &str, sources: [&[MerklePath]; 2]| {
        let (mut beef, mut held) = (Beef::new(), Vec::new());
        let given = sources.concat();
        for bump in &given {
            beef.merge_bump(bump.clone());
            merge_bump_until_1863(&mut held, bump);
        }
        combined += given.len() - held.len();
        let written = |path: &MerklePath| path.to_binary().map_err(|e| e.to_string());
        let now: Vec<_> = beef.bumps().iter().map(written).collect();
        let until: Vec<_> = held.iter().map(written).collect();
        assert_eq!(now, until, "{name}");
    };
    for (k, (name, beef)) in read.iter().enumerate() {
        ask(name, [beef.bumps(), &[]]);
        if let Some((_, next)) = read.get(k + 1) {
            ask(name, [beef.bumps(), next.bumps()]);
            ask(name, [next.bumps(), beef.bumps()]);
        }
    }
    println!("{} BEEFs, {combined} BUMPs combined", read.len());
    assert!(combined >= 150, "BUMPs combined: {combined}");
}
