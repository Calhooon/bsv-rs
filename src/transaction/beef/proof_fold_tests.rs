#![cfg(test)]
//! #1165: the one-pass fold of a block's proofs answers as the per-proof fold
//! on every input. `Beef::merge_beefs` against a loop of `merge_beef` (its
//! bytes, its refusal and the state it leaves) and `Transaction::to_beef`
//! against the recursive walk, on generated bundles built to reach the corners
//! where a one-pass fold would part from the per-proof one (a txid at level 0
//! of two blocks' proofs, an unproven entry held as a plain leaf, two proofs
//! of one block disagreeing at a node, a refused source, a target that holds
//! something) and their neighbours, and on every BEEF the recorded vectors
//! hold.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code: a failed unwrap is the test failing

use std::collections::HashSet;

use rand::rngs::StdRng;
use rand::seq::IndexedRandom;
use rand::{RngExt, SeedableRng};

use super::super::beef_tx::{BeefTx, BEEF_V1, BEEF_V2};
use super::iterative_equivalence_tests::legacy_to_beef;
use super::prepass_621_tests::seeds;
use super::proof_fold::one_pass_is_exact;
use super::proof_fold_trim_tests::{refused_by_the_trim_check_alone, trim_alone};
use super::Beef;
use crate::primitives::{to_hex, SeededHashSet};
use crate::script::LockingScript;
use crate::transaction::merkle_path_walk::hash_pair;
use crate::transaction::pairs_hashed;
use crate::transaction::{
    MerkleHash, MerkleNode, MerklePath, MerklePathLeaf, Transaction, TransactionInput,
    TransactionOutput, Txid,
};
use crate::util::growth_tests::assert_count_grows_within;

/// A transaction whose id is its own: one input naming `tag` and `n`, one output.
pub(super) fn tx(tag: u8, n: u32) -> Transaction {
    let mut t = Transaction::new();
    t.inputs_mut().push(TransactionInput {
        source_txid: Some(to_hex(&[tag; 32]).parse().unwrap()),
        source_output_index: n,
        ..Default::default()
    });
    t.outputs_mut().push(TransactionOutput::new(
        1_000 + u64::from(n),
        LockingScript::default(),
    ));
    t
}

/// A block: its height and its tree, level 0 (the leaves) to the root.
pub(super) struct Block {
    pub(super) height: u32,
    pub(super) levels: Vec<Vec<MerkleHash>>,
}

impl Block {
    pub(super) fn new(height: u32, leaves: Vec<String>) -> Self {
        let leaves: Vec<MerkleHash> = leaves.into_iter().map(|l| l.parse().unwrap()).collect();
        let mut levels = vec![leaves];
        while levels.last().unwrap().len() > 1 {
            let below = levels.last().unwrap().clone();
            levels.push(
                below
                    .chunks(2)
                    .map(|p| hash_pair(p[0], *p.get(1).unwrap_or(&p[0])))
                    .collect(),
            );
        }
        Self { height, levels }
    }

    /// The path proving the leaf at `o`: the leaf flagged txid where `flag`,
    /// each missing sibling a duplicate, or (`hash_form`) the node's own hash
    /// carried at the sibling's offset, which climbs to the same root.
    pub(super) fn path(&self, o: u64, flag: bool, hash_form: bool) -> MerklePath {
        let own = self.levels[0][o as usize];
        let leaf = if flag {
            MerklePathLeaf::new_txid(o, own.as_txid())
        } else {
            MerklePathLeaf::new(o, own)
        };
        let height = (self.levels.len() - 1).max(1);
        let mut path = vec![Vec::new(); height];
        path[0].push(leaf);
        let below_root = self.levels.len() - 1;
        for (h, (level, nodes)) in path
            .iter_mut()
            .zip(&self.levels)
            .take(below_root)
            .enumerate()
        {
            let so = (o >> h) ^ 1;
            let node = match nodes.get(so as usize) {
                Some(hash) => MerklePathLeaf::new(so, *hash),
                None if hash_form => MerklePathLeaf::new(so, nodes[(o >> h) as usize]),
                None => MerklePathLeaf::new_duplicate(so),
            };
            level.push(node);
        }
        MerklePath::new_unchecked(self.height, path).unwrap()
    }

    fn offset_of(&self, txid: &str) -> Option<u64> {
        self.levels[0]
            .iter()
            .position(|l| l == txid)
            .map(|i| i as u64)
    }
}

/// An index below `len`, drawn through `u64` so that a seed gives the same
/// draw on every target: a draw through `usize` reads 32 bits of the stream on
/// a 32-bit target and 64 on a 64-bit one, so the generated corpus would
/// differ by width (#96). On a 64-bit target the draw is the `usize` one.
pub(super) fn index(rng: &mut StdRng, len: usize) -> usize {
    usize::try_from(rng.random_range(0..len as u64)).unwrap()
}

/// A random filler leaf.
fn filler(rng: &mut StdRng) -> String {
    to_hex(&rng.random::<[u8; 32]>())
}

/// A leaf's hash set to `hash`, its txid flag kept (a duplicate becomes a
/// plain hash: the typed leaf holds no duplicate that carries one).
fn set_hash(leaf: &mut MerklePathLeaf, hash: MerkleHash) {
    leaf.node = if leaf.is_txid() {
        MerkleNode::Txid(hash.as_txid())
    } else {
        MerkleNode::Hash(hash)
    };
}

/// Blocks over a pool of transactions: each block a few leaves, each a pool
/// transaction or a filler; a pool transaction is mostly in one block, now
/// and then in two (the corner).
fn blocks(rng: &mut StdRng, pool: &[Transaction]) -> Vec<Block> {
    let count = rng.random_range(1..=3);
    let mut used: HashSet<usize> = HashSet::new();
    (0..count)
        .map(|b| {
            let n = rng.random_range(1..=7);
            let leaves = (0..n)
                .map(|_| {
                    let i = index(rng, pool.len());
                    let again = used.contains(&i);
                    if rng.random_bool(0.6) && (!again || rng.random_bool(0.15)) {
                        used.insert(i);
                        pool[i].id()
                    } else {
                        filler(rng)
                    }
                })
                .collect::<Vec<_>>();
            // One block's leaves are distinct, as a block's txids are.
            let mut seen = HashSet::new();
            let leaves = leaves
                .into_iter()
                .map(|l| {
                    if seen.insert(l.clone()) {
                        l
                    } else {
                        filler(rng)
                    }
                })
                .collect();
            Block::new(800_000 + b as u32 * (1 + rng.random_range(0..2)), leaves)
        })
        .collect()
}

/// A source: a few BUMPs (each a random leaf's path of a random block, the
/// leaf flagged or not, now and then the hash form, now and then whole and
/// not minimal, `Block::or_expanded`) and a few entries (a pool
/// transaction raw, proven by a path of a block holding it or not, or its
/// txid alone), V2, or now and then V1 with a txid alone, which the writers
/// refuse (`merge_beef`'s verdict).
fn source(rng: &mut StdRng, pool: &[Transaction], blocks: &[Block]) -> Beef {
    let v1 = rng.random_bool(0.08);
    let mut beef = if v1 {
        Beef::with_version(BEEF_V1)
    } else {
        Beef::new()
    };
    for _ in 0..rng.random_range(0..3) {
        let block = blocks.choose(rng).unwrap();
        let o = index(rng, block.levels[0].len()) as u64;
        let path = block.path(o, rng.random_bool(0.7), rng.random_bool(0.2));
        beef.merge_bump(block.or_expanded(rng, path, o));
    }
    for _ in 0..rng.random_range(0..4) {
        let t = pool.choose(rng).unwrap();
        let id = t.id();
        match rng.random_range(0..10) {
            0 if !v1 || rng.random_bool(0.5) => {
                beef.merge_txid_only(t.txid());
            }
            1..=5 => {
                let holding: Vec<&Block> = blocks
                    .iter()
                    .filter(|b| b.offset_of(&id).is_some())
                    .collect();
                if let Some(block) = holding.choose(rng) {
                    let o = block.offset_of(&id).unwrap();
                    let path = block.path(o, true, rng.random_bool(0.2));
                    let bi = beef.merge_bump(block.or_expanded(rng, path, o));
                    beef.merge_raw_tx(t.to_binary(), Some(bi)).unwrap();
                } else {
                    beef.merge_raw_tx(t.to_binary(), None).unwrap();
                }
            }
            _ => {
                beef.merge_raw_tx(t.to_binary(), None).unwrap();
            }
        }
    }
    beef
}

/// `merge_beefs` and the loop of `merge_beef` into a clone of `target`: the
/// same answer and the same bytes after it. Whether the one pass ran.
pub(super) fn compare(label: &str, target: &Beef, sources: &[Beef]) -> bool {
    let mut batch = target.clone();
    let answer = batch.merge_beefs(sources).map_err(|e| e.to_string());
    let mut fold = target.clone();
    let expected = fold.merge_beefs_by_loop(sources).map_err(|e| e.to_string());
    assert_eq!(answer, expected, "{label}: the loop's answer");
    assert_eq!(
        batch.to_binary().map_err(|e| e.to_string()),
        fold.to_binary().map_err(|e| e.to_string()),
        "{label}: the loop's bytes"
    );
    // The state, not the bytes alone: the entries in the loop's order, each
    // with the BUMP index it writes, and the loop's BUMPs.
    let rows = |beef: &Beef| -> Vec<_> {
        beef.txs()
            .iter()
            .map(|t| (t.txid(), t.bump_index_as_written()))
            .collect()
    };
    assert_eq!(rows(&batch), rows(&fold), "{label}: the loop's entries");
    let bumps =
        |beef: &Beef| -> Vec<_> { beef.bumps().iter().map(|b| b.to_binary().ok()).collect() };
    assert_eq!(bumps(&batch), bumps(&fold), "{label}: the loop's BUMPs");
    let entry_txids = sources
        .iter()
        .flat_map(|s| s.txs().iter().map(|t| MerkleHash::of_txid(t.txid())))
        .collect();
    target.bumps().is_empty()
        && target.txs().is_empty()
        && one_pass_is_exact(
            &super::proof_fold::block_groups(&sources.iter().collect::<Vec<_>>()),
            &entry_txids,
        )
}

/// `merge_beefs` answers as a loop of `merge_beef` over generated bundles:
/// the same refusal, the same state after it, the same bytes, with the one
/// pass taken where its test holds and the loop elsewhere, both reached many
/// times. Red on a `merge_beefs` that folds every bundle in one pass (a txid at
/// level 0 of two blocks' proofs is given the later BUMP where the loop keeps
/// the earlier) or judges every source before it merges any (a refusal leaves
/// the target empty where the loop leaves the sources before it).
#[test]
fn merge_beefs_answers_as_the_merge_beef_loop_on_generated_bundles() {
    let mut rng = StdRng::seed_from_u64(1165);
    let (mut one_pass, mut by_loop, mut refused, mut by_trim) = (0, 0, 0, 0);
    for case in 0..600 {
        let pool: Vec<Transaction> = (0..rng.random_range(2..9)).map(|n| tx(0x51, n)).collect();
        let blocks = blocks(&mut rng, &pool);
        let sources: Vec<Beef> = (0..rng.random_range(1..5))
            .map(|_| source(&mut rng, &pool, &blocks))
            .collect();
        let mut target = Beef::new();
        if rng.random_bool(0.1) {
            let held = source(&mut rng, &pool, &blocks);
            drop(target.merge_beef(&held));
        }
        if compare(&format!("case {case}"), &target, &sources) {
            one_pass += 1;
        } else {
            by_loop += 1;
            let empty = target.bumps().is_empty() && target.txs().is_empty();
            by_trim += usize::from(empty && refused_by_the_trim_check_alone(&sources));
        }
        let mut probe = Beef::new();
        refused += usize::from(probe.merge_beefs_by_loop(&sources).is_err());
    }
    assert!(one_pass >= 150, "the one pass reached: {one_pass}");
    assert!(by_loop >= 150, "the loop reached: {by_loop}");
    assert!(refused >= 20, "a refusal reached: {refused}");
    assert!(by_trim >= 20, "the trim check alone reached: {by_trim}");
}

/// Two sources whose BUMPs of two blocks both hold one transaction's txid at
/// level 0, flagged (`txid_in_two_blocks`) or plain beside an unproven entry
/// of it (`plain_in_two_blocks`): the loop gives the entry the BUMP present
/// when it is placed, the earlier; the one pass, unguarded, the later. Red on
/// a `merge_beefs` without its test.
#[test]
fn a_txid_at_level_zero_of_two_blocks_is_merged_as_the_loop_merges_it() {
    let t = tx(0x61, 0);
    let (u, v) = (tx(0x61, 1), tx(0x61, 2));
    let id = t.id();
    // `txid_in_two_blocks`: T proven at 700000 and at 700001.
    let a = Block::new(700_000, vec![id.clone(), to_hex(&[0xa1; 32])]);
    let b = Block::new(700_001, vec![id.clone(), to_hex(&[0xa2; 32])]);
    let mut first = Beef::new();
    let bi = first.merge_bump(a.path(0, true, false));
    first.merge_raw_tx(t.to_binary(), Some(bi)).unwrap();
    let mut second = Beef::new();
    let bi = second.merge_bump(b.path(0, true, false));
    second.merge_raw_tx(t.to_binary(), Some(bi)).unwrap();
    let sources = [
        Beef::from_binary(&first.to_binary().unwrap()).unwrap(),
        Beef::from_binary(&second.to_binary().unwrap()).unwrap(),
    ];
    assert!(!compare("txid_in_two_blocks", &Beef::new(), &sources));

    // `plain_in_two_blocks`: T raw and unproven; U proven at 600000 and V at
    // 600001, each BUMP holding T as its plain offset-1 leaf.
    let mut first = Beef::new();
    first.merge_raw_tx(t.to_binary(), None).unwrap();
    let c = Block::new(600_000, vec![u.id(), id.clone()]);
    let d = Block::new(600_001, vec![v.id(), id]);
    let mut second = Beef::new();
    let bi = second.merge_bump(c.path(0, true, false));
    second.merge_raw_tx(u.to_binary(), Some(bi)).unwrap();
    let bi = second.merge_bump(d.path(0, true, false));
    second.merge_raw_tx(v.to_binary(), Some(bi)).unwrap();
    let sources = [
        Beef::from_binary(&first.to_binary().unwrap()).unwrap(),
        Beef::from_binary(&second.to_binary().unwrap()).unwrap(),
    ];
    assert!(!compare("plain_in_two_blocks", &Beef::new(), &sources));
}

/// A refused source leaves merged what came before it, as the loop leaves it,
/// and returns the loop's refusal. Red on a `merge_beefs` that judges every
/// source before it merges any.
#[test]
fn a_refused_source_leaves_the_sources_before_it_merged() {
    let t = tx(0x71, 0);
    let block = Block::new(710_000, vec![t.id(), to_hex(&[0xb1; 32])]);
    let mut good = Beef::new();
    let bi = good.merge_bump(block.path(0, true, false));
    good.merge_raw_tx(t.to_binary(), Some(bi)).unwrap();
    let mut bad = Beef::with_version(BEEF_V1);
    bad.merge_txid_only(tx(0x71, 1).txid());
    let mut merged = Beef::new();
    let refusal = merged
        .merge_beefs(&[good.clone(), bad.clone()])
        .unwrap_err();
    let mut expected = Beef::new();
    expected.merge_beef(&good).unwrap();
    assert_eq!(Err(refusal), expected.merge_beef(&bad));
    assert_eq!(merged.to_binary().unwrap(), expected.to_binary().unwrap());
    assert_eq!(merged.txs().len(), 1, "the good source merged");
    // The fuzz crate's door is the same function into a new BEEF.
    let (mut by_door, answer) = Beef::merge_beefs_for_fuzz(&[good, bad]);
    assert!(answer.is_err());
    assert_eq!(by_door.to_binary().unwrap(), expected.to_binary().unwrap());
}

/// A random transaction graph whose proven parents carry the paths of
/// generated blocks: now and then a parent in two blocks, a path in the hash
/// form, a path that does not hold its transaction's txid, a path whose
/// sibling is wrong, a path whole and not minimal. `to_beef` and
/// `to_atomic_beef` write the recursive walk's bytes on each, the one pass
/// and the trim check's refusal each reached. Red on a `to_beef` that folds
/// every proof set in one pass.
#[test]
fn to_beef_writes_the_recursive_walks_bytes_on_generated_graphs() {
    let mut rng = StdRng::seed_from_u64(11650);
    let (mut one_pass, mut by_trim) = (0, 0);
    for case in 0..600 {
        let pool: Vec<Transaction> = (0..rng.random_range(2..8)).map(|n| tx(0x81, n)).collect();
        let blocks = blocks(&mut rng, &pool);
        let mut subject = Transaction::new();
        let mut proofs = Vec::new();
        for parent in &pool {
            let mut parent = parent.clone();
            let id = parent.id();
            let holding: Vec<&Block> = blocks
                .iter()
                .filter(|b| b.offset_of(&id).is_some())
                .collect();
            if let Some(block) = holding.choose(&mut rng) {
                let o = block.offset_of(&id).unwrap();
                let path = block.path(o, rng.random_bool(0.6), rng.random_bool(0.2));
                let mut path = block.or_expanded(&mut rng, path, o);
                match rng.random_range(0..12) {
                    // Not this transaction's leaf.
                    0 => set_hash(&mut path.path[0][0], filler(&mut rng).parse().unwrap()),
                    // A sibling that is wrong.
                    1 if path.path[0].len() > 1 => {
                        set_hash(&mut path.path[0][1], filler(&mut rng).parse().unwrap());
                    }
                    _ => {}
                }
                proofs.push((parent.txid(), path.clone()));
                parent.merkle_path = Some(path);
            }
            let mut input = TransactionInput::new(id.parse().unwrap(), 0);
            input.source_transaction = Some(Box::new(parent));
            subject.inputs_mut().push(input);
        }
        subject
            .outputs_mut()
            .push(TransactionOutput::new(500, LockingScript::default()));
        for atomic in [false, true] {
            let new = if atomic {
                subject.to_atomic_beef(true)
            } else {
                subject.to_beef(true)
            };
            assert_eq!(
                new.map_err(|e| e.to_string()),
                legacy_to_beef(&subject, true, atomic).map_err(|e| e.to_string()),
                "case {case} atomic {atomic}: the recursive walk's bytes"
            );
        }
        let groups = super::proof_fold::groups_by_proven_root(&proofs);
        let groups = groups.unwrap_or_default();
        one_pass += usize::from(
            !groups.is_empty() && one_pass_is_exact(&groups, &SeededHashSet::default()),
        );
        by_trim += usize::from(trim_alone(&groups, &SeededHashSet::default()));
    }
    assert!(one_pass >= 50, "the one pass reached: {one_pass}");
    assert!(by_trim >= 20, "the trim check alone reached: {by_trim}");
}

/// Three parents proven in one block by paths that flag no txid: the
/// recursive walk combines the second into the first, the trim drops their
/// plain pair, the compound's root then computes from nothing and the third
/// path starts a BUMP of its own; `to_beef` writes those two BUMPs, where one
/// pass would write one. Red on a `to_beef` without its test.
#[test]
fn to_beef_keeps_apart_the_proofs_the_walk_keeps_apart() {
    let parents: Vec<Transaction> = (0..3).map(|n| tx(0x91, n)).collect();
    let block = Block::new(
        720_000,
        parents
            .iter()
            .map(Transaction::id)
            .chain([to_hex(&[0x92; 32])])
            .collect(),
    );
    let mut subject = Transaction::new();
    for (o, parent) in parents.iter().enumerate() {
        let mut parent = parent.clone();
        parent.merkle_path = Some(block.path(o as u64, false, false));
        let mut input = TransactionInput::new(parent.id().parse().unwrap(), 0);
        input.source_transaction = Some(Box::new(parent));
        subject.inputs_mut().push(input);
    }
    subject
        .outputs_mut()
        .push(TransactionOutput::new(500, LockingScript::default()));
    let written = subject.to_beef(true).unwrap();
    assert_eq!(written, legacy_to_beef(&subject, true, false).unwrap());
    assert_eq!(written[4], 2, "two BUMPs, the count after the version word");
}

/// On every BEEF the recorded vectors hold (`tests/support/beef_seeds_817.rs`)
/// that `Beef::from_binary` reads: `merge_beefs` of it alone and of it beside
/// the next answers as the loop of `merge_beef`, and `to_beef` and
/// `to_atomic_beef` of each transaction it links write the recursive walk's
/// bytes.
#[test]
fn the_one_pass_answers_as_the_per_proof_fold_on_every_recorded_beef() {
    let read: Vec<(String, Beef)> = seeds::seeds()
        .into_iter()
        .filter_map(|(name, bytes)| Beef::from_binary(&bytes).ok().map(|b| (name, b)))
        .collect();
    assert!(read.len() >= 300, "the recorded BEEFs read: {}", read.len());
    let mut linked = 0;
    for (k, (name, beef)) in read.iter().enumerate() {
        compare(name, &Beef::new(), std::slice::from_ref(beef));
        if let Some((_, next)) = read.get(k + 1) {
            compare(
                &format!("{name} and the next"),
                &Beef::new(),
                &[beef.clone(), next.clone()],
            );
        }
        for entry in beef.txs().iter().filter(|t| !t.is_txid_only()).take(3) {
            let Ok(Some(subject)) = beef.find_atomic_transaction(entry.txid()) else {
                continue;
            };
            linked += 1;
            for atomic in [false, true] {
                let new = if atomic {
                    subject.to_atomic_beef(true)
                } else {
                    subject.to_beef(true)
                };
                assert_eq!(
                    new.map_err(|e| e.to_string()),
                    legacy_to_beef(&subject, true, atomic).map_err(|e| e.to_string()),
                    "{name} {}: the recursive walk's bytes",
                    entry.txid()
                );
            }
        }
    }
    assert!(linked >= 300, "transactions linked and written: {linked}");
}

/// The map `merge_beefs` and `to_beef` place entries by: a level-0 hash to the
/// last BUMP holding it and the first leaf of it there, the BUMP the scan's
/// `rposition` finds and the leaf `contains_and_mark` flags.
#[test]
fn the_resolved_map_names_the_last_bump_and_its_first_leaf_of_a_hash() {
    let a = MerkleHash::from_wire_bytes([0xa1; 32]);
    let b = MerkleHash::from_wire_bytes([0xb2; 32]);
    let mut beef = Beef::new();
    beef.merge_bump(
        MerklePath::new_unchecked(
            10,
            vec![vec![
                MerklePathLeaf::new_txid(0, a.as_txid()),
                MerklePathLeaf::new(1, b),
            ]],
        )
        .unwrap(),
    );
    beef.merge_bump(
        MerklePath::new_unchecked(
            11,
            vec![vec![
                MerklePathLeaf::new(0, b),
                MerklePathLeaf::new_txid(1, a.as_txid()),
            ]],
        )
        .unwrap(),
    );
    let map = beef.resolved_bump_leaves();
    assert_eq!(map.len(), 2);
    assert_eq!(map.get(&a.as_txid()), Some(&(1, 1)));
    assert_eq!(map.get(&b.as_txid()), Some(&(1, 0)));

    // One BUMP's level 0 holding a hash at two offsets (built through the
    // test door): the first leaf of it is named, as the scan flags it.
    let held = MerklePath {
        block_height: 12,
        path: vec![vec![
            MerklePathLeaf::new(0, b),
            MerklePathLeaf::new(1, a),
            MerklePathLeaf::new(2, a),
            MerklePathLeaf::new(3, b),
        ]],
    };
    let mut beef = Beef::with_rows_for_test(BEEF_V2, Vec::new(), vec![held]);
    let map = beef.resolved_bump_leaves();
    assert_eq!(map.get(&a.as_txid()), Some(&(0, 1)));
    assert_eq!(map.get(&b.as_txid()), Some(&(0, 0)));
    let mut scanned = beef.bumps()[0].clone();
    assert!(scanned.contains_and_mark(a.as_txid()));
    beef.flag_resolved_leaf((0, 1));
    assert_eq!(
        beef.bumps()[0].to_binary().unwrap(),
        scanned.to_binary().unwrap(),
        "the leaf the scan flags"
    );
}

/// Into a target that already holds a BEEF, `merge_beefs` answers as the loop
/// of `merge_beef`: the one pass asks an empty target, and without that test
/// it parts from the loop on a few of these bundles. Red on a `merge_beefs`
/// without its empty-target test.
#[test]
fn merge_beefs_into_a_held_target_answers_as_the_loop() {
    let mut rng = StdRng::seed_from_u64(11651);
    for case in 0..2200 {
        let pool: Vec<Transaction> = (0..rng.random_range(2..9)).map(|n| tx(0x51, n)).collect();
        let blocks = blocks(&mut rng, &pool);
        let sources: Vec<Beef> = (0..rng.random_range(1..5))
            .map(|_| source(&mut rng, &pool, &blocks))
            .collect();
        let mut target = Beef::new();
        drop(target.merge_beef(&source(&mut rng, &pool, &blocks)));
        compare(&format!("held case {case}"), &target, &sources);
    }
}

/// Four parents proven in one block, the second's path set by hand with a
/// second leaf flagged txid whose hash is no leaf of the block: that path is
/// not whole, so the per-proof fold keeps its block's proofs as `combine`
/// leaves them and `to_beef` writes the recursive walk's bytes. Red on a
/// `to_beef` whose test takes such a path as whole.
#[test]
fn to_beef_keeps_a_path_that_is_not_whole_as_the_walk_keeps_it() {
    let parents: Vec<Transaction> = (0..4).map(|n| tx(0x95, n)).collect();
    let block = Block::new(
        740_000,
        parents
            .iter()
            .map(Transaction::id)
            .chain((0..4).map(|k| to_hex(&[0x40 + k; 32])))
            .collect(),
    );
    let mut subject = Transaction::new();
    for (o, parent) in parents.iter().enumerate() {
        let mut parent = parent.clone();
        let mut path = block.path(o as u64, true, false);
        if o == 1 {
            path.path[0].push(MerklePathLeaf::new_txid(
                7,
                Txid::from_wire_bytes([0x77; 32]),
            ));
        }
        parent.merkle_path = Some(path);
        let mut input = TransactionInput::new(parent.txid(), 0);
        input.source_transaction = Some(Box::new(parent));
        subject.inputs_mut().push(input);
    }
    subject
        .outputs_mut()
        .push(TransactionOutput::new(500, LockingScript::default()));
    for atomic in [false, true] {
        let new = if atomic {
            subject.to_atomic_beef(true)
        } else {
            subject.to_beef(true)
        };
        assert_eq!(
            new.map_err(|e| e.to_string()),
            legacy_to_beef(&subject, true, atomic).map_err(|e| e.to_string()),
            "atomic {atomic}: the recursive walk's bytes"
        );
    }
}

/// An unproven entry whose txid a BUMP holds as a plain leaf beside its plain
/// sibling, under a node the BUMP's flagged leaf needs. The source's BUMP is
/// set through the test door, untrimmed: level 0 holds X at 0 flagged, its
/// sibling at 1, and Y at 2 and its sibling at 3 plain; level 2 holds node 1.
/// Y is held raw with no index. A second source carries the flagged path of
/// leaf 4 of the same block. The loop flags Y when it places it, so the next
/// combine keeps the pair; a one pass that did not ask whether an entry's txid
/// is flagged by a proof would trim the pair before it places Y. Red on a
/// `one_pass_is_exact` without both its trim check and its entry clause
/// (either alone leaves it green: the other keeps the pair).
#[test]
fn an_entry_held_as_a_plain_pair_of_an_untrimmed_bump_is_merged_as_the_loop_merges_it() {
    let (x, y, w) = (tx(0x85, 0), tx(0x85, 1), tx(0x85, 2));
    let mut leaves: Vec<String> = (0..8u8).map(|k| to_hex(&[0x30 + k; 32])).collect();
    leaves[0] = x.id();
    leaves[2] = y.id();
    leaves[4] = w.id();
    let block = Block::new(750_000, leaves);
    let level0 = &block.levels[0];
    let untrimmed = MerklePath {
        block_height: block.height,
        path: vec![
            vec![
                MerklePathLeaf::new_txid(0, level0[0].as_txid()),
                MerklePathLeaf::new(1, level0[1]),
                MerklePathLeaf::new(2, level0[2]),
                MerklePathLeaf::new(3, level0[3]),
            ],
            Vec::new(),
            vec![MerklePathLeaf::new(1, block.levels[2][1])],
        ],
    };
    let held = BeefTx::from_raw_tx(y.to_binary(), None).unwrap();
    let a = Beef::with_rows_for_test(BEEF_V2, vec![held], vec![untrimmed]);
    let mut b = Beef::new();
    let bi = b.merge_bump(block.path(4, true, false));
    b.merge_raw_tx(w.to_binary(), Some(bi)).unwrap();
    let mut forced = Beef::new();
    for g in super::proof_fold::block_groups(&[&a, &b]) {
        forced.merge_bump(MerklePath::combine_many_verified(&g));
    }
    let mut by_loop = Beef::new();
    by_loop
        .merge_beefs_by_loop(&[a.clone(), b.clone()])
        .unwrap();
    assert_ne!(
        forced
            .bumps()
            .iter()
            .map(|p| p.to_binary().ok())
            .collect::<Vec<_>>(),
        by_loop
            .bumps()
            .iter()
            .map(|p| p.to_binary().ok())
            .collect::<Vec<_>>(),
        "an unguarded one pass trims the pair the loop keeps"
    );
    assert!(!compare("plain_pair_in_one_block", &Beef::new(), &[a, b]));
}

/// A whole path whose own trim loses its root: level 0 holds X at 0 flagged
/// and the leaves at 1, 2 and 3 plain, level 1 nothing and level 2 the node
/// at 1, so the node at level 1 offset 1 is computed from the plain pair at
/// 2 and 3, which a trim drops. The reader takes the path as written. The
/// loop's combine with a later proof of the block trims the compound and so
/// keeps the block's later proofs apart; a one pass that took the path as
/// foldable would fold all three. Both doors fall back here: `merge_beefs`
/// answers as the loop and `to_beef`/`to_atomic_beef` as the recursive walk,
/// in each of the six orders of the three parents. Red on a
/// `one_pass_is_exact` without its trim check.
#[test]
fn a_whole_path_whose_trim_drops_its_level_one_node_is_merged_as_the_loop_merges_it() {
    let (x, w, z) = (tx(0x86, 0), tx(0x86, 1), tx(0x86, 2));
    let mut leaves: Vec<String> = (0..8u8).map(|k| to_hex(&[0x60 + k; 32])).collect();
    leaves[0] = x.id();
    leaves[4] = w.id();
    leaves[6] = z.id();
    let block = Block::new(760_000, leaves);
    let level0 = &block.levels[0];
    let untrimmed = MerklePath::new_unchecked(
        block.height,
        vec![
            vec![
                MerklePathLeaf::new_txid(0, level0[0].as_txid()),
                MerklePathLeaf::new(1, level0[1]),
                MerklePathLeaf::new(2, level0[2]),
                MerklePathLeaf::new(3, level0[3]),
            ],
            Vec::new(),
            vec![MerklePathLeaf::new(1, block.levels[2][1])],
        ],
    )
    .unwrap();
    let mut trimmed = untrimmed.clone();
    trimmed.trim();
    assert!(
        trimmed.compute_root(Some(x.txid())).is_err(),
        "the path's own trim loses its root"
    );
    let held = BeefTx::from_raw_tx(x.to_binary(), Some(0)).unwrap();
    let mut a = Beef::with_rows_for_test(BEEF_V2, vec![held], vec![untrimmed.clone()]);
    let a = Beef::from_binary(&a.to_binary().unwrap()).unwrap();
    let with = |t: &Transaction, o: u64| {
        let mut beef = Beef::new();
        let bi = beef.merge_bump(block.path(o, true, false));
        beef.merge_raw_tx(t.to_binary(), Some(bi)).unwrap();
        beef
    };
    let (b, c) = (with(&w, 4), with(&z, 6));
    assert!(!compare(
        "trim_drops_level_one",
        &Beef::new(),
        &[a.clone(), b.clone(), c.clone()]
    ));
    let mut by_loop = Beef::new();
    by_loop.merge_beefs_by_loop(&[a, b, c]).unwrap();
    assert_eq!(
        by_loop.bumps().len(),
        2,
        "the loop keeps the later proofs apart"
    );

    let all = [
        (&x, untrimmed),
        (&w, block.path(4, true, false)),
        (&z, block.path(6, true, false)),
    ];
    for perm in [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ] {
        let mut subject = Transaction::new();
        for (parent, path) in perm.iter().map(|&i| all[i].clone()) {
            let mut parent = parent.clone();
            parent.merkle_path = Some(path);
            let mut input = TransactionInput::new(parent.txid(), 0);
            input.source_transaction = Some(Box::new(parent));
            subject.inputs_mut().push(input);
        }
        subject
            .outputs_mut()
            .push(TransactionOutput::new(500, LockingScript::default()));
        for atomic in [false, true] {
            let new = if atomic {
                subject.to_atomic_beef(true)
            } else {
                subject.to_beef(true)
            };
            assert_eq!(
                new.map_err(|e| e.to_string()),
                legacy_to_beef(&subject, true, atomic).map_err(|e| e.to_string()),
                "order {perm:?} atomic {atomic}: the recursive walk's bytes"
            );
        }
    }
}

/// The per-proof `merge_beef`: its snapshot verdict, then the per-proof fold
/// (`merge_judged`). The oracle `merge_beef` is held to, byte for byte and
/// refusal for refusal.
fn base_merge_beef(target: &mut Beef, other: &Beef) -> Result<(), String> {
    let order = other.written_order();
    other.snapshot_verdict(&order).map_err(|e| e.to_string())?;
    target.merge_judged(other, &order);
    Ok(())
}

/// Whether merging `sources` in order into `target` takes the one pass at its
/// first step (an empty target whose first source passes the one-pass test),
/// so the generated corpus is known to reach the fast path, not only the
/// fallback that is the base path by construction.
fn takes_the_one_pass(target: &Beef, sources: &[Beef]) -> bool {
    let Some(first) = sources.first() else {
        return false;
    };
    if !target.bumps().is_empty() || !target.txs().is_empty() {
        return false;
    }
    let entry_txids: SeededHashSet<MerkleHash> = first
        .txs()
        .iter()
        .map(|t| MerkleHash::of_txid(t.txid()))
        .collect();
    one_pass_is_exact(&super::proof_fold::block_groups(&[first]), &entry_txids)
}

/// `merge_beef` answers as the per-proof `merge_beef` (its snapshot
/// verdict then the per-proof fold) on every generated bundle: the same
/// refusal at each source, the same bytes and the same state (the entries in
/// their written order with the BUMP index each writes, and the BUMPs) after
/// a sequence of merges. Over 100,000 cases: a single bundle or a pair, into
/// an empty target or one already holding something, in the order drawn and
/// reversed, so overlapping and disjoint blocks, proofs that agree and that
/// disagree, and proven and unproven mixes all reach the door both ways. The
/// one pass and the per-proof fallback are both reached many times.
#[test]
fn merge_beef_answers_as_the_base_merge_beef_on_generated_bundles() {
    let mut rng = StdRng::seed_from_u64(0x6d1228);
    let (mut one_pass, mut fallback) = (0u64, 0u64);
    let rows = |beef: &Beef| -> Vec<_> {
        beef.txs()
            .iter()
            .map(|t| (t.txid(), t.bump_index_as_written()))
            .collect::<Vec<_>>()
    };
    let bumps = |beef: &Beef| -> Vec<_> {
        beef.bumps()
            .iter()
            .map(|b| b.to_binary().ok())
            .collect::<Vec<_>>()
    };
    for case in 0..100_000u32 {
        let pool: Vec<Transaction> = (0..rng.random_range(2..7)).map(|n| tx(0x51, n)).collect();
        let blocks = blocks(&mut rng, &pool);
        let mut sources: Vec<Beef> = (0..rng.random_range(1..=2))
            .map(|_| source(&mut rng, &pool, &blocks))
            .collect();
        if rng.random_bool(0.5) {
            sources.reverse();
        }
        // The target: mostly empty (the one-pass door), sometimes seeded so
        // the second step merges into a non-empty target (the fallback).
        let seed = if rng.random_bool(0.25) {
            Some(source(&mut rng, &pool, &blocks))
        } else {
            None
        };
        let start = || {
            let mut b = Beef::new();
            if let Some(ref s) = seed {
                drop(b.merge_beef(s)); // the same start for both sides
            }
            b
        };

        if takes_the_one_pass(&start(), &sources) {
            one_pass += 1;
        } else {
            fallback += 1;
        }

        let mut fixed = start();
        let fixed_answers: Vec<_> = sources
            .iter()
            .map(|s| fixed.merge_beef(s).map_err(|e| e.to_string()))
            .collect();

        let mut base = start();
        let base_answers: Vec<_> = sources
            .iter()
            .map(|s| base_merge_beef(&mut base, s))
            .collect();

        assert_eq!(fixed_answers, base_answers, "case {case}: the refusals");
        assert_eq!(
            fixed.to_binary().map_err(|e| e.to_string()),
            base.to_binary().map_err(|e| e.to_string()),
            "case {case}: the bytes"
        );
        assert_eq!(rows(&fixed), rows(&base), "case {case}: the entries");
        assert_eq!(bumps(&fixed), bumps(&base), "case {case}: the BUMPs");
    }
    assert!(one_pass >= 1_000, "the one pass reached: {one_pass}");
    assert!(fallback >= 1_000, "the fallback reached: {fallback}");
}

/// `merge_beef` answers as the per-proof `merge_beef` on every BEEF the
/// recorded vectors hold (`tests/support/beef_seeds_817.rs`), alone and beside
/// the next, into an empty target: the same refusal, the same bytes and the
/// same state. The recorded corpus through the door.
#[test]
fn merge_beef_answers_as_the_base_merge_beef_on_every_recorded_beef() {
    let read: Vec<(String, Beef)> = seeds::seeds()
        .into_iter()
        .filter_map(|(name, bytes)| Beef::from_binary(&bytes).ok().map(|b| (name, b)))
        .collect();
    assert!(read.len() >= 300, "the recorded BEEFs read: {}", read.len());
    let rows = |beef: &Beef| -> Vec<_> {
        beef.txs()
            .iter()
            .map(|t| (t.txid(), t.bump_index_as_written()))
            .collect::<Vec<_>>()
    };
    let bumps = |beef: &Beef| -> Vec<_> {
        beef.bumps()
            .iter()
            .map(|b| b.to_binary().ok())
            .collect::<Vec<_>>()
    };
    let check = |label: &str, sources: &[&Beef]| {
        let mut fixed = Beef::new();
        let fixed_ans: Vec<_> = sources
            .iter()
            .map(|s| fixed.merge_beef(s).map_err(|e| e.to_string()))
            .collect();
        let mut base = Beef::new();
        let base_ans: Vec<_> = sources
            .iter()
            .map(|s| base_merge_beef(&mut base, s))
            .collect();
        assert_eq!(fixed_ans, base_ans, "{label}: the refusals");
        assert_eq!(
            fixed.to_binary().map_err(|e| e.to_string()),
            base.to_binary().map_err(|e| e.to_string()),
            "{label}: the bytes"
        );
        assert_eq!(rows(&fixed), rows(&base), "{label}: the entries");
        assert_eq!(bumps(&fixed), bumps(&base), "{label}: the BUMPs");
    };
    for (k, (name, beef)) in read.iter().enumerate() {
        check(name, &[beef]);
        if let Some((_, next)) = read.get(k + 1) {
            check(&format!("{name} and the next"), &[beef, next]);
        }
    }
}

// ---- the one-pass placement across blocks (the same-height different-root
// case): the one-pass loops append each distinct group's compound directly
// (`push_bump`), in step with the block count, the bytes the per-proof fold's.
// The tests below hold that step and the byte-for-byte agreement. ----

/// A single V2 BEEF holding `k` proofs, each at the SAME block height but a
/// DISTINCT root (a 2-leaf one-level path, the first leaf a flagged txid, the
/// second an arbitrary sibling chosen per `i`): the shape `Beef::from_binary`
/// keeps a stranger's wire bundle in (each BUMP pushed, never combined, all one
/// height). Assembled with `push_bump` (no fold) and round-tripped through the
/// wire, so it is a parsed bundle.
fn same_height_diff_root_bundle(k: usize) -> Beef {
    let mut beef = Beef::new();
    for i in 0..k as u64 {
        let mut leaf0 = [0u8; 32];
        leaf0[0] = 0x11;
        leaf0[1..9].copy_from_slice(&i.to_le_bytes());
        let mut sib = [0u8; 32];
        sib[0] = 0x9a;
        sib[1..9].copy_from_slice(&i.to_le_bytes());
        let path = vec![vec![
            MerklePathLeaf::new_txid(0, MerkleHash::from_display_bytes(leaf0).as_txid()),
            MerklePathLeaf::new(1, MerkleHash::from_display_bytes(sib)),
        ]];
        beef.push_bump(MerklePath::new_unchecked(800_000, path).unwrap());
    }
    Beef::from_binary(&beef.to_binary().unwrap()).expect("a V2 bundle of same-height proofs parses")
}

/// A subject sweeping `k` coins, each parent proven at the SAME block height but
/// a DISTINCT root: `to_beef` collects `k` proofs of `k` one-height "blocks" and
/// places each compound. A `from_beef` of a crafted bundle then a `to_beef`
fn same_height_diff_root_sweep(k: usize) -> Transaction {
    let mut spend = Transaction::new();
    for i in 0..k {
        let mut p = Transaction::new();
        p.inputs_mut().push(TransactionInput {
            source_txid: Some("aa".repeat(32).parse().unwrap()),
            source_output_index: i as u32,
            ..Default::default()
        });
        p.outputs_mut().push(TransactionOutput::new(
            1_000 + i as u64,
            LockingScript::default(),
        ));
        let mut sib = [0u8; 32];
        sib[0] = 0x9a;
        sib[1..9].copy_from_slice(&(i as u64).to_le_bytes());
        let path = vec![vec![
            MerklePathLeaf::new_txid(0, p.txid()),
            MerklePathLeaf::new(1, MerkleHash::from_display_bytes(sib)),
        ]];
        p.merkle_path = Some(MerklePath::new_unchecked(800_000, path).unwrap());
        spend.inputs_mut().push(TransactionInput {
            source_txid: Some(p.id().parse().unwrap()),
            source_output_index: 0,
            source_transaction: Some(Box::new(p)),
            ..Default::default()
        });
    }
    spend
        .outputs_mut()
        .push(TransactionOutput::new(500, LockingScript::default()));
    spend
}

/// One `merge_beef` of a bundle holding many proofs of ONE block height but
/// different roots folds them with work that grows in step with the block
/// count, the bytes the per-proof fold's (`base_merge_beef`). Four times the
/// blocks cost about four times the work. The work is the merkle pairs hashed,
/// a count no host or load moves; the bound is eight.
#[test]
fn one_merge_beef_of_many_same_height_blocks_is_linear_in_the_block_count() {
    const SMALL: usize = 512;
    const BIG: usize = 2048; // four times SMALL

    let pairs = |bundle: &Beef| {
        let before = pairs_hashed();
        let mut target = Beef::new();
        target.merge_beef(bundle).unwrap();
        assert_ne!(target.to_binary().unwrap(), <[u8; 0]>::default());
        pairs_hashed() - before
    };
    let counts = (
        pairs(&same_height_diff_root_bundle(SMALL)),
        pairs(&same_height_diff_root_bundle(BIG)),
    );

    // The merge is correct and byte-for-byte the per-proof fold's: every proof
    // its own BUMP (distinct roots), and the bytes, refusals and state equal
    // `base_merge_beef` (the snapshot verdict then `merge_judged`).
    for &k in &[1usize, 2, 7, 64, 300] {
        let bundle = same_height_diff_root_bundle(k);
        let mut fixed = Beef::new();
        let fixed_answer = fixed.merge_beef(&bundle).map_err(|e| e.to_string());
        let mut base = Beef::new();
        let base_answer = base_merge_beef(&mut base, &bundle);
        assert_eq!(fixed_answer, base_answer, "k={k}: the refusal");
        assert_eq!(
            fixed.to_binary().unwrap(),
            base.to_binary().unwrap(),
            "k={k}: same-height blocks merge byte for byte as the per-proof fold"
        );
        assert_eq!(fixed.bumps().len(), k, "k={k}: one BUMP per distinct root");
    }

    assert_count_grows_within(
        "merge_beef of same-height different-root blocks, merkle pairs hashed at 512 and 2,048",
        4,
        8,
        counts,
    );
}

/// `to_beef` of a subject sweeping coins proven at ONE block height but
/// different roots folds the ancestry with work that grows in step with the
/// block count, the bytes the recursive walk's (`legacy_to_beef`), plain and
/// atomic.
#[test]
fn to_beef_of_many_same_height_blocks_is_linear_in_the_block_count() {
    const SMALL: usize = 512;
    const BIG: usize = 2048; // four times SMALL

    let pairs = |tx: &Transaction| {
        let before = pairs_hashed();
        assert_ne!(tx.to_beef(true).unwrap(), <[u8; 0]>::default());
        pairs_hashed() - before
    };
    let counts = (
        pairs(&same_height_diff_root_sweep(SMALL)),
        pairs(&same_height_diff_root_sweep(BIG)),
    );

    // Byte-for-byte the recursive walk's, plain and atomic, and one BUMP per
    // distinct root.
    for &k in &[1usize, 2, 7, 64, 300] {
        let tx = same_height_diff_root_sweep(k);
        for atomic in [false, true] {
            let new = if atomic {
                tx.to_atomic_beef(true)
            } else {
                tx.to_beef(true)
            };
            let old = legacy_to_beef(&tx, true, atomic);
            assert_eq!(
                new.map_err(|e| e.to_string()),
                old.map_err(|e| e.to_string()),
                "k={k} atomic={atomic}: to_beef of same-height blocks equals the recursive walk"
            );
        }
        let beef = Beef::from_binary(&tx.to_beef(true).unwrap()).unwrap();
        assert_eq!(beef.bumps().len(), k, "k={k}: one BUMP per distinct root");
    }

    assert_count_grows_within(
        "to_beef of a same-height different-root sweep, merkle pairs hashed at 512 and 2,048",
        4,
        8,
        counts,
    );
}
