//! The public `MerklePath::combine_many` (#1843): paths of one block combined
//! into one path, or the group refused, with one answer for every order of the
//! group, an `Ok` only for a result that `compute_root(Some(txid))` accepts for
//! every transaction an input flags; and the per-offset merge under `MerklePath::combine` and
//! `Beef::merge_bump` where two paths hold unequal bytes at one offset, pinned
//! as it answers (the row of `docs/DIVERGENCES.md` that names this file).
#![cfg(all(feature = "transaction", feature = "block"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code: a failed unwrap is the test failing

use bsv_rs::block::merkle_parent;
use bsv_rs::primitives::from_hex;
use bsv_rs::transaction::{Beef, MerkleHash, MerklePath, MerklePathLeaf, MockChainTracker, Txid};

const HEIGHT: u32 = 800_000;

/// A seeded generator (xorshift64*): the groups are the same on every run.
struct Seeded(u64);

impl Seeded {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    fn hash(&mut self) -> [u8; 32] {
        let mut bytes = [0u8; 32];
        for chunk in bytes.chunks_mut(8) {
            chunk.copy_from_slice(&self.next().to_le_bytes());
        }
        bytes
    }
}

/// A block of `n` transactions: every level of its tree, level 0 first, an odd
/// level's last node paired with itself.
fn tree(rng: &mut Seeded, n: usize) -> Vec<Vec<[u8; 32]>> {
    tree_of((0..n).map(|_| rng.hash()).collect())
}

/// Every level of the tree of `leaves`, as [`tree`] builds them.
fn tree_of(leaves: Vec<[u8; 32]>) -> Vec<Vec<[u8; 32]>> {
    let mut levels = vec![leaves];
    while levels.last().unwrap().len() > 1 {
        let below = levels.last().unwrap();
        let above = below
            .chunks(2)
            .map(|pair| merkle_parent(&pair[0], pair.get(1).unwrap_or(&pair[0])))
            .collect();
        levels.push(above);
    }
    levels
}

fn proof(levels: &[Vec<[u8; 32]>], positions: &[u64]) -> MerklePath {
    MerklePath::from_leaves(HEIGHT, &levels[0], positions).unwrap()
}

fn node(levels: &[Vec<[u8; 32]>], level: usize, offset: u64) -> MerklePathLeaf {
    let bytes = levels[level][offset as usize];
    MerklePathLeaf::new(offset, MerkleHash::from_wire_bytes(bytes))
}

fn altered(leaf: &MerklePathLeaf) -> MerklePathLeaf {
    let mut bytes = *leaf.hash().expect("a node of bytes").as_wire_bytes();
    bytes[7] ^= 0x40;
    MerklePathLeaf::new(leaf.offset, MerkleHash::from_wire_bytes(bytes))
}

/// Every order of `0..k`.
fn orders(k: usize) -> Vec<Vec<usize>> {
    if k == 0 {
        return vec![Vec::new()];
    }
    let mut all = Vec::new();
    for shorter in orders(k - 1) {
        for at in 0..k {
            let mut order = shorter.clone();
            order.insert(at, k - 1);
            all.push(order);
        }
    }
    all
}

/// What `combine_many` answers: the result's bytes, or the refusal's text.
fn answer(paths: &[MerklePath]) -> Result<Vec<u8>, String> {
    match MerklePath::combine_many(paths) {
        Ok(path) => Ok(path.to_binary().unwrap()),
        Err(refusal) => Err(refusal.to_string()),
    }
}

/// The answers of every order of `group`: the first order's, the orders asked,
/// and how many of them answered another verdict or another result than the first.
fn in_every_order(group: &[MerklePath]) -> (Result<Vec<u8>, String>, usize, usize, usize) {
    let first = answer(group);
    let (mut asked, mut verdicts, mut results) = (0, 0, 0);
    for order in orders(group.len()) {
        let paths: Vec<MerklePath> = order.iter().map(|&i| group[i].clone()).collect();
        let this = answer(&paths);
        asked += 1;
        if this.is_ok() != first.is_ok() {
            verdicts += 1;
        } else if this != first {
            results += 1;
        }
    }
    (first, asked, verdicts, results)
}

/// 5,000 generated groups of two to five paths of one block, single proofs and
/// compound ones, in every order: one verdict and one result. The result is
/// the path of the union of their positions, the bytes a fold of `combine`
/// writes, and holds every transaction id an input flags, flagged, at its
/// offset, each climbing to the block's root.
#[test]
fn every_order_of_a_group_answers_one_verdict_and_one_result() {
    let mut rng = Seeded(0x1843_0001);
    let (mut groups, mut asked, mut verdicts, mut results) = (0, 0, 0, 0);
    for _ in 0..5_000 {
        let n = 1 + rng.below(20);
        let levels = tree(&mut rng, n);
        let size = 2 + rng.below(4);
        let mut union = Vec::new();
        let group: Vec<MerklePath> = (0..size)
            .map(|_| {
                let positions: Vec<u64> =
                    (0..1 + rng.below(3)).map(|_| rng.below(n) as u64).collect();
                union.extend(&positions);
                proof(&levels, &positions)
            })
            .collect();

        let (first, orders, v, r) = in_every_order(&group);
        groups += 1;
        asked += orders;
        verdicts += v;
        results += r;

        let bytes = first.expect("paths of one block combine");
        let whole = proof(&levels, &union);
        assert_eq!(bytes, whole.to_binary().unwrap(), "the union's path");
        let mut folded = group[0].clone();
        for path in &group[1..] {
            folded.combine(path).unwrap();
        }
        assert_eq!(bytes, folded.to_binary().unwrap(), "the fold's bytes");

        let combined = MerklePath::from_binary(&bytes).unwrap();
        let root = group[0].compute_root(None).unwrap();
        for path in &group {
            for flagged in path.path[0].iter().filter(|leaf| leaf.is_txid()) {
                assert!(combined.path[0].contains(flagged), "flagged at its offset");
                assert_eq!(combined.compute_root(flagged.txid()).unwrap(), root);
            }
        }
    }
    println!("groups {groups}, orders {asked}, verdicts that differ by order {verdicts}, results that differ by order {results}");
    assert_eq!((groups, verdicts, results), (5_000, 0, 0));
    assert!(asked > 100_000, "every order of every group: {asked}");
}

/// A position of the block whose node beside its ancestor on `level` exists.
fn position_with_a_sibling(rng: &mut Seeded, levels: &[Vec<[u8; 32]>], level: usize) -> u64 {
    loop {
        let p = rng.below(levels[0].len()) as u64;
        if (((p >> level) ^ 1) as usize) < levels[level].len() {
            return p;
        }
    }
}

/// A position under the ancestor of `p` on `level`.
fn position_under(rng: &mut Seeded, levels: &[Vec<[u8; 32]>], level: usize, p: u64) -> u64 {
    loop {
        let q = rng.below(levels[0].len()) as u64;
        if q >> level == p >> level {
            return q;
        }
    }
}

/// A level-0 offset neither `p` nor `q` nor the leaf beside either.
fn offset_apart(rng: &mut Seeded, levels: &[Vec<[u8; 32]>], p: u64, q: u64) -> u64 {
    loop {
        let r = rng.below(levels[0].len()) as u64;
        if ![p, p ^ 1, q, q ^ 1].contains(&r) {
            return r;
        }
    }
}

/// The place in `level` a path that proves `p` does not read: its own ancestor
/// above level 0, an offset apart from both proofs on level 0.
fn unread(rng: &mut Seeded, levels: &[Vec<[u8; 32]>], level: usize, p: u64, q: u64) -> u64 {
    if level == 0 {
        offset_apart(rng, levels, p, q)
    } else {
        p >> level
    }
}

/// One altered group of two paths: `kind` names the alteration and `level`
/// the level it is made on.
fn altered_group(
    rng: &mut Seeded,
    levels: &[Vec<[u8; 32]>],
    kind: usize,
    level: usize,
) -> Vec<MerklePath> {
    let p = position_with_a_sibling(rng, levels, level);
    let q = position_under(rng, levels, level, p);
    let (mut one, mut other) = (proof(levels, &[p]), proof(levels, &[q]));
    match kind {
        // the bytes of a node both proofs read, changed in one of them
        0 => {
            let shared = (p >> level) ^ 1;
            let held = other.path[level]
                .iter_mut()
                .find(|leaf| leaf.offset == shared)
                .expect("both proofs hold the node beside their ancestor");
            *held = altered(held);
        }
        // the bytes of a node neither proof reads, changed in one of them
        1 => {
            let at = unread(rng, levels, level, p, q);
            one.path[level].push(node(levels, level, at));
            other.path[level].push(altered(&node(levels, level, at)));
        }
        // a duplicate marker against a real node
        2 => {
            let at = unread(rng, levels, level, p, q);
            one.path[level].push(MerklePathLeaf::new_duplicate(at));
            other.path[level].push(node(levels, level, at));
        }
        // a flagged transaction against an unflagged hash of other bytes
        3 => {
            let at = offset_apart(rng, levels, p, q);
            one.path[0].push(altered(&node(levels, 0, at)));
            other = proof(levels, &[at]);
        }
        // a sibling removed from a proof of one transaction
        4 => other.path[level].retain(|leaf| leaf.offset != (q >> level) ^ 1),
        // a transaction flagged with no sibling beside it, in a path whose own
        // root computes from its first: only the result's climb refuses it
        _ => {
            let at = offset_apart(rng, levels, p, p);
            let lone = Txid::from_wire_bytes(levels[0][at as usize]);
            one = proof(levels, &[p]);
            other = one.clone();
            other.path[0].push(MerklePathLeaf::new_txid(at, lone));
            assert!(other.compute_root(None).is_ok(), "its root still computes");
        }
    }
    for path in [&mut one, &mut other] {
        for leaves in &mut path.path {
            leaves.sort_by_key(|leaf| leaf.offset);
        }
    }
    vec![one, other]
}

/// 3,000 altered groups, with up to two honest proofs beside the altered pair:
/// `Err` in every order, in one text. Each alteration that has a level is made
/// on every level of its block in turn, so a disagreement is met at every
/// level, in a node the proofs read and in one neither reads.
#[test]
fn an_altered_group_is_refused_in_every_order() {
    let mut rng = Seeded(0x1843_0002);
    let (mut groups, mut asked, mut accepted, mut texts) = (0, 0, 0, 0);
    let mut by_kind = [0usize; 6];
    let mut levels_met = [[false; 6]; 6];
    for i in 0..3_000 {
        let n = 8 + rng.below(25);
        let levels = tree(&mut rng, n);
        let kind = i % 6;
        let level = (i / 6) % (levels.len() - 1);
        let mut group = altered_group(&mut rng, &levels, kind, level);
        // an honest proof beside the pair; beside the lone flag, which another
        // proof's sibling would complete, the pair's own first proof again
        for _ in 0..rng.below(3) {
            let honest = proof(&levels, &[rng.below(n) as u64]);
            group.push(if kind == 5 { group[0].clone() } else { honest });
        }

        let (first, orders, verdicts, results) = in_every_order(&group);
        groups += 1;
        asked += orders;
        by_kind[kind] += 1;
        levels_met[kind][level] = true;
        if first.is_ok() || verdicts > 0 {
            accepted += 1;
        }
        texts += results;
    }
    println!("altered groups {groups} (each kind {by_kind:?}), orders {asked}, Ok in any order {accepted}, texts that differ by order {texts}");
    assert_eq!((groups, accepted, texts), (3_000, 0, 0));
    for kind in [0, 1, 2, 4] {
        assert!(levels_met[kind][..3].iter().all(|&met| met), "kind {kind}");
    }
}

/// A proof of one transaction of `levels` that also carries, whole, a proof of
/// one transaction of each block of `outside` (blocks of as many transactions),
/// every leaf of it moved past the tree's width on its level, the first block's
/// by one width and each later block's by one more, its transaction id still
/// flagged there.
fn carrying_leaves_outside_its_tree(
    rng: &mut Seeded,
    levels: &[Vec<[u8; 32]>],
    outside: &[&[Vec<[u8; 32]>]],
) -> MerklePath {
    let size = levels[0].len();
    let mut path = proof(levels, &[rng.below(size) as u64]);
    let width = 1u64 << path.path.len();
    for (block, widths) in outside.iter().zip(1u64..) {
        let carried = proof(block, &[rng.below(size) as u64]);
        for (level, (held, leaves)) in path.path.iter_mut().zip(&carried.path).enumerate() {
            for leaf in leaves {
                let mut moved = leaf.clone();
                moved.offset += (widths * width) >> level;
                held.push(moved);
            }
        }
    }
    path
}

/// A group one of whose paths carries leaves at offsets outside its tree is
/// refused in every order, in one text: 400 groups, blocks of two to 100
/// transactions, the path alone and beside up to three proofs of its block.
/// The leaves outside are a proof of a block of other bytes and, in every
/// second group, further out a proof of the path's own block, so that the
/// first hash of level 0 and the last both climb to the block's root and one
/// between them does not. The path's own root computes and is its block's.
#[test]
fn a_group_with_a_path_carrying_leaves_outside_its_tree_is_refused_in_every_order() {
    let mut rng = Seeded(0x1843_0000_0000_0004);
    let (mut groups, mut asked, mut accepted, mut texts) = (0, 0, 0, 0);
    for g in 0..400usize {
        let size = 2 + g % 99;
        let levels = tree(&mut rng, size);
        let other = tree(&mut rng, size);
        let outside: &[&[Vec<[u8; 32]>]] = if g % 2 == 0 {
            &[&other]
        } else {
            &[&other, &levels]
        };
        let carrying = carrying_leaves_outside_its_tree(&mut rng, &levels, outside);
        let root = MerkleHash::from_wire_bytes(levels.last().unwrap()[0]);
        assert_eq!(carrying.compute_root(None).unwrap(), root, "group {g}");
        let mut group = vec![carrying];
        for _ in 0..(g / 2) % 4 {
            group.push(proof(&levels, &[rng.below(size) as u64]));
        }
        let (first, orders, verdicts, results) = in_every_order(&group);
        assert_eq!(
            first,
            Err(
                "merkle path error: Cannot combine paths into one that does not climb to their root"
                    .to_string()
            ),
            "group {g}"
        );
        groups += 1;
        asked += orders;
        accepted += verdicts;
        texts += results;
    }
    println!("groups {groups}, orders {asked}, Ok in any order {accepted}, texts that differ by order {texts}");
    assert_eq!((groups, accepted, texts), (400, 0, 0));
}

fn refusal(paths: &[MerklePath]) -> String {
    answer(paths).expect_err("refused")
}

/// Each refusal in its own words, in both orders of its pair.
#[test]
fn each_refusal_is_in_its_words_in_both_orders() {
    let mut rng = Seeded(0x1843_0003);
    let levels = tree(&mut rng, 8);
    let (p0, p6) = (proof(&levels, &[0]), proof(&levels, &[6]));
    let both = |one: &MerklePath, other: &MerklePath| {
        let forward = refusal(&[one.clone(), other.clone()]);
        assert_eq!(forward, refusal(&[other.clone(), one.clone()]));
        forward
    };
    let words = |text: &str| format!("merkle path error: {text}");

    assert_eq!(refusal(&[]), words("Cannot combine an empty list of paths"));

    let mut tall = p6.clone();
    tall.path.resize(65, Vec::new());
    assert_eq!(
        both(&p0, &tall),
        words("Invalid tree height: 65, over the maximum height 64")
    );

    let mut other_block = p6.clone();
    other_block.block_height += 1;
    assert_eq!(
        both(&p0, &other_block),
        words("Cannot combine paths with different block heights")
    );

    // one height and one root, two level counts
    let (a, b, d) = ([1u8; 32], [2u8; 32], [4u8; 32]);
    let ab = merkle_parent(&a, &b);
    let two_levels = MerklePath::from_leaves(HEIGHT, &[a, b, ab, d], &[1, 3]).unwrap();
    let one_level = MerklePath::from_leaves(HEIGHT, &[ab, merkle_parent(&ab, &d)], &[0]).unwrap();
    assert_eq!(
        two_levels.compute_root(None).unwrap(),
        one_level.compute_root(None).unwrap()
    );
    assert_eq!(
        both(&two_levels, &one_level),
        words("Cannot combine paths of different level counts")
    );

    let mut rootless = p6.clone();
    rootless.path[1].clear();
    assert_eq!(
        both(&p0, &rootless),
        words("Cannot combine a path whose root does not compute")
    );

    let another = tree(&mut rng, 8);
    assert_eq!(
        both(&p0, &proof(&another, &[6])),
        words("Cannot combine paths with different roots")
    );

    // a duplicate marker where the other path flags a transaction
    let three = tree(&mut rng, 3);
    let mut marked = proof(&three, &[0]);
    marked.path[0].push(MerklePathLeaf::new_duplicate(2));
    let marked = MerklePath::from_binary(&marked.to_binary().unwrap()).expect("a reader reads it");
    assert_eq!(
        both(&marked, &proof(&three, &[2])),
        words("Cannot combine paths that disagree at an offset")
    );

    // a transaction flagged with no sibling beside it, in neither path
    let mut lone = p0.clone();
    lone.path[0].push(MerklePathLeaf::new_txid(
        6,
        Txid::from_wire_bytes(levels[0][6]),
    ));
    assert!(lone.compute_root(None).is_ok());
    assert_eq!(
        both(&p0, &lone),
        words("Cannot combine paths into one that does not climb to their root")
    );
}

/// A group that flags no transaction. A path of one unflagged leaf, twice: the
/// leaf is the root, nothing is left to prove, and the answer is that path. A
/// single path of a larger block with its flag taken off: a trim keeps no leaf
/// of an unflagged pair, so the result would hold nothing that climbs to the
/// root, and the group is refused.
#[test]
fn a_group_that_flags_nothing_answers_its_lone_leaf_or_is_refused() {
    let lone = MerkleHash::from_wire_bytes([9u8; 32]);
    let mut unflagged = MerklePath::from_coinbase_txid(Txid::from_wire_bytes([9u8; 32]), HEIGHT);
    unflagged.path[0][0] = MerklePathLeaf::new(0, lone);
    let twice = MerklePath::combine_many(&[unflagged.clone(), unflagged.clone()]).unwrap();
    assert_eq!(twice.path, unflagged.path);
    assert_eq!(twice.txids(), Vec::<Txid>::new());
    let once = MerklePath::combine_many(std::slice::from_ref(&unflagged)).unwrap();
    assert_eq!(once.path, unflagged.path);

    let mut rng = Seeded(0x1843_0004);
    let levels = tree(&mut rng, 4);
    let mut plain = proof(&levels, &[0]);
    plain.path[0][0] = node(&levels, 0, 0);
    assert!(plain.compute_root(None).is_ok());
    assert_eq!(
        refusal(&[plain]),
        "merkle path error: Cannot combine paths into one that does not climb to their root"
    );
}

/// One path is answered trimmed, as any group is: a single proof as it stands.
#[test]
fn a_group_of_one_proof_answers_that_proof() {
    let mut rng = Seeded(0x1843_0005);
    let levels = tree(&mut rng, 11);
    for position in 0..11 {
        let single = proof(&levels, &[position]);
        let answered = MerklePath::combine_many(std::slice::from_ref(&single)).unwrap();
        assert_eq!(answered.path, single.path);
    }
}

/// The merge under `combine` and `Beef::merge_bump`, as it answers where two
/// paths of one root hold unequal bytes at one offset: the leaf already held
/// stays, so the result depends on which path came first, and `combine_many`
/// refuses the pair in both orders. `wrong` holds, beside its proof of the
/// first transaction, bytes at offset 2 of level 1 that its own proof does not
/// read; the proof of the seventh transaction reads the node there.
#[test]
fn combine_and_merge_bump_keep_the_held_bytes_where_two_paths_hold_unequal_bytes() {
    let mut rng = Seeded(0x1843_0006);
    let levels = tree(&mut rng, 8);
    let right = proof(&levels, &[6]);
    let mut wrong = proof(&levels, &[0]);
    let unequal = altered(&node(&levels, 1, 2));
    wrong.path[1].push(unequal.clone());
    let wrong = MerklePath::from_binary(&wrong.to_binary().unwrap()).expect("a reader reads it");
    let root = right.compute_root(None).unwrap();
    assert_eq!(wrong.compute_root(None).unwrap(), root);

    // the path that holds the unequal bytes first: they stay
    let mut held_wrong = wrong.clone();
    held_wrong.combine(&right).unwrap();
    assert!(held_wrong.path[1].contains(&unequal));

    // the other order: the block's own bytes stay
    let mut held_right = right.clone();
    held_right.combine(&wrong).unwrap();
    assert!(held_right.path[1].contains(&node(&levels, 1, 2)));
    assert_ne!(held_right.path, held_wrong.path);

    // `Beef::merge_bump` writes the same two paths
    for (first, second, combined) in [(&wrong, &right, &held_wrong), (&right, &wrong, &held_right)]
    {
        let mut beef = Beef::new();
        assert_eq!(beef.merge_bump(first.clone()), 0);
        assert_eq!(beef.merge_bump(second.clone()), 0);
        assert_eq!(beef.bumps().len(), 1);
        assert_eq!(
            beef.bumps()[0].to_binary().unwrap(),
            combined.to_binary().unwrap()
        );
    }

    let words = "merkle path error: Cannot combine paths that disagree at an offset";
    assert_eq!(refusal(&[wrong.clone(), right.clone()]), words);
    assert_eq!(refusal(&[right, wrong]), words);
}

// Paths of this tree's tests, by their names there.
const N3_PATH: &str = "fdf1030302040240787e2b013ab07cad586de9433539ffc6c8d5710e46c423fe7a1dad88ad694f0500cb93d10fb7000000000451515151ffffffff01a0860100000000000000000000010300a8fbb99897e99d950c4a2108df90062be478e695566e63ef5da19b59139704c101000042d0855f129f7bae63d01c1373acf851badc4cd7b81c7da106291fce6cde00be";
const N3_TXID: &str = "4f69ad88ad1d7afe23c4460e71d5c8c6ff393543e96d58ad7cb03a012b7e7840";
const N4_PATH: &str = "fdf2030202000268d0cee401007bce40315e706401e6cb38f5423d0772d503323f418d2b56d6de01000d639231e4000000000451515151ffffffff018813000000000000000000000001010061bd8cb4019fb9cbdba77103f3a8db261d534107af4e3bcdd2fe7b2785a47f0f";
const N4_TXID: &str = "ded6562b8d413f3203d572073d42f538cbe60164705e3140ce7b0001e4ced068";

fn read(hex: &str) -> MerklePath {
    MerklePath::from_binary(&from_hex(hex).unwrap()).unwrap()
}

/// `path` with each choice of its level-0 hashes flagged, the choice it was
/// read with among them.
fn each_flagging(path: &MerklePath) -> Vec<MerklePath> {
    let hashes = path.path[0].iter().filter(|leaf| leaf.hash().is_some());
    (0..1u32 << hashes.count())
        .map(|choice| {
            let mut flagged = path.clone();
            let hashes = flagged.path[0].iter_mut().filter(|l| l.hash().is_some());
            for (i, leaf) in hashes.enumerate() {
                let hash = leaf.hash().unwrap();
                *leaf = if choice >> i & 1 == 1 {
                    MerklePathLeaf::new_txid(
                        leaf.offset,
                        Txid::from_wire_bytes(*hash.as_wire_bytes()),
                    )
                } else {
                    MerklePathLeaf::new(leaf.offset, hash)
                };
            }
            flagged
        })
        .collect()
}

/// Asks `combine_many` every order of `group` and, of each `Ok`, asks
/// `compute_root(Some(txid))` for every transaction a path of the group flags:
/// the group's root, each time, and `verify` true against a tracker that holds
/// that root under a tip 100 blocks on. Answers the `Ok` results and the flags asked of them.
fn proved_by_compute_root(group: &[MerklePath]) -> (usize, usize) {
    let (mut oks, mut flags) = (0, 0);
    let flagged = |path: &MerklePath| {
        let level0 = path.path.first().into_iter().flatten();
        level0
            .filter_map(MerklePathLeaf::txid)
            .collect::<Vec<Txid>>()
    };
    let txids: Vec<Txid> = group.iter().flat_map(flagged).collect();
    for order in orders(group.len()) {
        let paths: Vec<MerklePath> = order.iter().map(|&i| group[i].clone()).collect();
        let Ok(result) = MerklePath::combine_many(&paths) else {
            continue;
        };
        let root = group[0].compute_root(None).unwrap();
        // the tip 100 blocks on: `verify` asks it of a transaction at offset 0
        let mut tracker = MockChainTracker::new(result.block_height + 100);
        tracker.add_root(result.block_height, root.to_string());
        oks += 1;
        for &txid in &txids {
            let computed = result.compute_root(Some(txid));
            assert_eq!(computed.map_err(|e| e.to_string()), Ok(root), "{txid}");
            let verified = futures::executor::block_on(result.verify(txid, &tracker));
            assert!(verified.unwrap(), "{txid} verifies");
            flags += 1;
        }
    }
    (oks, flags)
}

/// The door's promise, asked of `compute_root` itself: every `Ok` of
/// `combine_many`, in every order of its group, is a result that
/// `compute_root(Some(txid))` accepts with the group's root for every
/// transaction an input flags. Asked of 600 generated groups of two to five
/// paths (one block in four holding one transaction id at two positions), of
/// 300 altered groups, and of N3_PATH and N4_PATH with each choice of their
/// level-0 hashes flagged, alone and in pairs.
#[test]
fn an_ok_result_proves_every_flag_by_compute_root() {
    let mut rng = Seeded(0x1843_0007);
    let (mut oks, mut flags) = (0, 0);
    let mut ask = |group: &[MerklePath]| {
        let (o, f) = proved_by_compute_root(group);
        oks += o;
        flags += f;
        o
    };
    for i in 0..600 {
        let n = 4 + rng.below(17);
        let mut leaves: Vec<[u8; 32]> = (0..n).map(|_| rng.hash()).collect();
        if i % 4 == 0 {
            // not beside each other: the builder refuses a pair of one id
            let at = rng.below(n - 2);
            leaves[at + 2] = leaves[at];
        }
        let levels = tree_of(leaves);
        let group: Vec<MerklePath> = (0..2 + rng.below(4))
            .map(|_| {
                let positions: Vec<u64> =
                    (0..1 + rng.below(3)).map(|_| rng.below(n) as u64).collect();
                proof(&levels, &positions)
            })
            .collect();
        assert!(ask(&group) > 0, "paths of one block combine");
    }
    for i in 0..300 {
        let n = 8 + rng.below(25);
        let levels = tree(&mut rng, n);
        let level = (i / 6) % (levels.len() - 1);
        ask(&altered_group(&mut rng, &levels, i % 6, level));
    }
    for hex in [N3_PATH, N4_PATH] {
        let flaggings = each_flagging(&read(hex));
        for one in &flaggings {
            ask(std::slice::from_ref(one));
            for other in &flaggings {
                ask(&[one.clone(), other.clone()]);
            }
        }
    }
    println!("Ok results {oks}, flags {flags}, compute_root refuses 0");
    assert!(flags > oks, "every Ok result was asked for its flags");
}

/// A result that `compute_root(Some(txid))` refuses for a transaction an input
/// flags is refused in every order, in the words of that refusal: N3_PATH and
/// N4_PATH, each alone, twice, and beside each of its flaggings.
#[test]
fn a_result_compute_root_refuses_for_a_flag_is_refused_in_every_order_in_its_words() {
    let mut asked = 0;
    for (hex, txid) in [(N3_PATH, N3_TXID), (N4_PATH, N4_TXID)] {
        let path = read(hex);
        let txid = Txid::from_hex(txid).unwrap();
        let words = path.compute_root(Some(txid)).unwrap_err().to_string();
        let mut groups = vec![vec![path.clone()], vec![path.clone(), path.clone()]];
        for flagging in each_flagging(&path) {
            groups.push(vec![path.clone(), flagging.clone()]);
            groups.push(vec![flagging, path.clone(), path.clone()]);
        }
        for group in groups {
            let (first, orders, verdicts, results) = in_every_order(&group);
            assert_eq!(first, Err(words.clone()));
            assert_eq!((verdicts, results), (0, 0), "one refusal in every order");
            asked += orders;
        }
    }
    println!("orders asked {asked}, refused {asked}");
}
