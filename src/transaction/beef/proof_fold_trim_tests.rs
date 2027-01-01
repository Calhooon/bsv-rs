#![cfg(test)]
//! #1165: the trim check of `one_pass_is_exact` (a path that reads a node its
//! own trim drops stays with the per-proof fold). Its cost, held by a count
//! of the pairs hashed and no clock; the entry clause beside it, pinned on a
//! path whose trim keeps its root; and the generator's whole path that is
//! not minimal, with the count of the bundles the trim check alone refuses.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code: a failed unwrap is the test failing

use rand::rngs::StdRng;
use rand::RngExt;

use super::super::beef_tx::{BeefTx, BEEF_V2};
use super::iterative_equivalence_tests::legacy_to_beef;
use super::proof_fold::{block_groups, exact_but_for_the_trim_check, one_pass_is_exact};
use super::proof_fold_tests::{compare, index, tx, Block};
use super::Beef;
use crate::primitives::{to_hex, SeededHashSet};
use crate::script::LockingScript;
use crate::transaction::merkle_path_walk::{hash_pair, pair_decodes_as_transaction, PAIRS_HASHED};
use crate::transaction::{
    MerkleHash, MerklePath, MerklePathLeaf, Transaction, TransactionInput, TransactionOutput,
};

impl Block {
    /// `path` (the proof of the leaf at `o`), now and then (`rng`, 15 in 100)
    /// whole and not minimal: at one level above 0 the carried sibling is
    /// replaced by every leaf under it, written at level 0 as plain leaves,
    /// so the sibling is computed from plain pairs no node above carries. The
    /// path stays whole and its own trim drops those pairs and with them its
    /// root. Left as it is where no sibling above level 0 has a complete
    /// subtree in the block.
    pub(super) fn or_expanded(&self, rng: &mut StdRng, path: MerklePath, o: u64) -> MerklePath {
        if !rng.random_bool(0.15) {
            return path;
        }
        let leaves = self.levels[0].len() as u64;
        let eligible: Vec<usize> = (1..path.path.len())
            .filter(|&h| ((((o >> h) ^ 1) + 1) << h) <= leaves)
            .collect();
        if eligible.is_empty() {
            return path;
        }
        let h = eligible[index(rng, eligible.len())];
        let so = (o >> h) ^ 1;
        let mut levels = path.path;
        levels[h].retain(|leaf| leaf.offset != so);
        for at in (so << h)..((so + 1) << h) {
            if levels[0].iter().all(|leaf| leaf.offset != at) {
                levels[0].push(MerklePathLeaf::new(at, self.levels[0][at as usize]));
            }
        }
        levels[0].sort_by_key(|leaf| leaf.offset);
        MerklePath::new_unchecked(path.block_height, levels).unwrap()
    }
}

/// Whether the trim check alone keeps `sources` from the one pass into an
/// empty target: every other condition of `one_pass_is_exact` holds and some
/// path reads a node its own trim drops.
pub(super) fn refused_by_the_trim_check_alone(sources: &[Beef]) -> bool {
    let entry_txids: SeededHashSet<MerkleHash> = sources
        .iter()
        .flat_map(|s| s.txs().iter().map(|t| MerkleHash::of_txid(t.txid())))
        .collect();
    trim_alone(
        &block_groups(&sources.iter().collect::<Vec<_>>()),
        &entry_txids,
    )
}

/// The same over groups: the test holds without its trim check and not with.
pub(super) fn trim_alone(
    groups: &[Vec<MerklePath>],
    entry_txids: &SeededHashSet<MerkleHash>,
) -> bool {
    exact_but_for_the_trim_check(groups, entry_txids) && !one_pass_is_exact(groups, entry_txids)
}

/// A whole compound proof of a block of `n` leaves, every one flagged txid
/// and no node above level 0 carried, and the pairs `one_pass_is_exact`
/// hashes to judge it.
fn pairs_hashed_for_an_all_flagged_proof(n: u32) -> u64 {
    let leaves: Vec<String> = (0..n)
        .map(|k| to_hex(&[k.to_le_bytes(), [0x65; 4]].concat().repeat(4)))
        .collect();
    let block = Block::new(780_000, leaves);
    let mut levels = vec![Vec::new(); block.levels.len() - 1];
    levels[0] = block.levels[0]
        .iter()
        .enumerate()
        .map(|(o, hash)| MerklePathLeaf::new_txid(o as u64, hash.as_txid()))
        .collect();
    let path = MerklePath::new_unchecked(block.height, levels).unwrap();
    let before = PAIRS_HASHED.with(std::cell::Cell::get);
    assert!(one_pass_is_exact(&[vec![path]], &SeededHashSet::default()));
    PAIRS_HASHED.with(std::cell::Cell::get) - before
}

/// The test the one pass asks is itself one pass: for a compound proof whose
/// every leaf is flagged, the pairs it hashes grow with the leaves, not with
/// their square. A count, so no load on the host moves it. Red on a trim
/// check that computes the trimmed path's root once for each flagged leaf
/// (each such walk rebuilds the tree: 4 times the leaves, 16 times the pairs).
#[test]
fn the_test_hashes_pairs_linearly_in_an_all_flagged_proof() {
    let (small, large) = (
        pairs_hashed_for_an_all_flagged_proof(128),
        pairs_hashed_for_an_all_flagged_proof(512),
    );
    assert!(small >= 127, "the proof is walked: {small}");
    assert!(
        large <= 5 * small,
        "4 times the leaves, at most 5 times the pairs hashed: {small} then {large}"
    );
}

/// An unproven entry whose txid a BUMP holds as a plain leaf beside its plain
/// sibling, under a node the BUMP carries: level 0 holds X at 0 flagged, its
/// sibling at 1, and Y at 2 and its sibling at 3 plain; level 1 holds node 1
/// and level 2 node 1, so the path's own trim keeps its root and the trim
/// check passes it. Y is held raw with no index. A second source carries the
/// flagged path of leaf 4 of the same block. The loop flags Y when it places
/// it, so the next combine keeps the pair; a one pass that did not ask
/// whether an entry's txid is flagged by a proof would trim the pair before
/// it places Y. Red on a `merge_beefs` whose test leaves out the entry clause.
#[test]
fn an_entry_held_as_a_plain_pair_under_a_carried_node_is_merged_as_the_loop_merges_it() {
    let (x, y, w) = (tx(0x87, 0), tx(0x87, 1), tx(0x87, 2));
    let mut leaves: Vec<String> = (0..8u8).map(|k| to_hex(&[0x70 + k; 32])).collect();
    leaves[0] = x.id();
    leaves[2] = y.id();
    leaves[4] = w.id();
    let block = Block::new(770_000, leaves);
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
            vec![MerklePathLeaf::new(1, block.levels[1][1])],
            vec![MerklePathLeaf::new(1, block.levels[2][1])],
        ],
    };
    let mut trimmed = untrimmed.clone();
    trimmed.trim();
    assert!(
        MerklePath::new_unchecked(trimmed.block_height, trimmed.path.clone()).is_ok(),
        "its own trim is whole, so the trim check passes it"
    );
    let held = BeefTx::from_raw_tx(y.to_binary(), None).unwrap();
    let a = Beef::with_rows_for_test(BEEF_V2, vec![held], vec![untrimmed]);
    let mut b = Beef::new();
    let bi = b.merge_bump(block.path(4, true, false));
    b.merge_raw_tx(w.to_binary(), Some(bi)).unwrap();
    let entry_txids: SeededHashSet<MerkleHash> = [a.clone(), b.clone()]
        .iter()
        .flat_map(|s| s.txs().iter().map(|t| MerkleHash::of_txid(t.txid())))
        .collect();
    let groups = block_groups(&[&a, &b]);
    assert!(
        !exact_but_for_the_trim_check(&groups, &entry_txids),
        "the entry clause refuses"
    );
    assert!(
        exact_but_for_the_trim_check(&groups, &SeededHashSet::default()),
        "nothing else refuses"
    );
    assert!(!compare(
        "plain_pair_under_a_carried_node",
        &Beef::new(),
        &[a, b]
    ));
}

/// A hand-set path that is not whole (a plain pair of junk hashes ahead of its
/// txid, under the carried node at level 1 offset 0) whose own trim drops that
/// pair and is whole: only the whole-path condition keeps it from the one
/// pass. `to_beef` and `to_atomic_beef` write the recursive walk's bytes. Red
/// on a `one_pass_is_exact` without its whole-path condition.
#[test]
fn to_beef_keeps_a_path_whose_junk_pair_its_trim_drops_as_the_walk_keeps_it() {
    let (x, w) = (tx(0x88, 0), tx(0x88, 1));
    let mut leaves: Vec<String> = (0..8u8).map(|k| to_hex(&[0x90 + k; 32])).collect();
    leaves[2] = x.id();
    leaves[4] = w.id();
    let block = Block::new(771_000, leaves);
    let mut bad = block.path(2, true, false);
    bad.path[0].push(MerklePathLeaf::new(
        0,
        MerkleHash::from_display_bytes([0xee; 32]),
    ));
    bad.path[0].push(MerklePathLeaf::new(
        1,
        MerkleHash::from_display_bytes([0xef; 32]),
    ));
    bad.path[0].sort_by_key(|l| l.offset);
    bad.path[1] = vec![MerklePathLeaf::new(0, block.levels[1][0])];
    assert!(
        MerklePath::new_unchecked(bad.block_height, bad.path.clone()).is_err(),
        "not whole"
    );
    let mut trimmed = bad.clone();
    trimmed.trim();
    assert!(
        MerklePath::new_unchecked(trimmed.block_height, trimmed.path).is_ok(),
        "its trim is whole"
    );
    let mut subject = Transaction::new();
    for (parent, path) in [(&x, bad), (&w, block.path(4, true, false))] {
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
            "atomic {atomic}: the recursive walk's bytes"
        );
    }
}

/// A target that holds a BUMP and no entry is no empty target (#817's
/// complete run: the one pass asks for a target with no BUMP and no entry,
/// both). The target's BUMP holds T as a plain level-0 leaf; the sources are
/// T raw and unproven, then T proven in a later block. The loop gives the
/// unproven source's T the BUMP present when it is placed, the target's, and
/// leaves it there; the one pass would place it after every source's BUMP is
/// in and give it the later one. Into an empty target the same sources are
/// a bundle the one pass takes, so the target alone decides.
#[test]
fn a_target_holding_a_bump_and_no_entry_is_merged_as_the_loop_merges_it_817() {
    let t = tx(0x62, 0);
    let id = t.id();
    let held = Block::new(650_000, vec![to_hex(&[0xb1; 32]), id.clone()]);
    let proving = Block::new(650_001, vec![id, to_hex(&[0xb2; 32])]);
    let mut unproven = Beef::new();
    unproven.merge_raw_tx(t.to_binary(), None).unwrap();
    let mut proven = Beef::new();
    let bi = proven.merge_bump(proving.path(0, true, false));
    proven.merge_raw_tx(t.to_binary(), Some(bi)).unwrap();
    let sources = [
        Beef::from_binary(&unproven.to_binary().unwrap()).unwrap(),
        Beef::from_binary(&proven.to_binary().unwrap()).unwrap(),
    ];
    assert!(compare("an empty target", &Beef::new(), &sources));

    let mut target = Beef::new();
    target.merge_bump(held.path(0, true, false));
    assert!(target.txs().is_empty() && target.bumps().len() == 1);
    assert!(!compare("a BUMP and no entry", &target, &sources));
    let mut merged = target.clone();
    merged.merge_beefs(&sources).unwrap();
    assert_eq!(merged.bumps().len(), 2);
    assert_eq!(merged.txs()[0].bump_index_as_written(), Some(0));
}

/// A transaction whose inputs are `parents`, each with the proof beside it.
fn spending(parents: &[(Transaction, MerklePath)]) -> Transaction {
    let mut subject = Transaction::new();
    for (parent, path) in parents {
        let mut parent = parent.clone();
        parent.merkle_path = Some(path.clone());
        let mut input = TransactionInput::new(parent.txid(), 0);
        input.source_transaction = Some(Box::new(parent));
        subject.inputs_mut().push(input);
    }
    let output = TransactionOutput::new(500, LockingScript::default());
    subject.outputs_mut().push(output);
    subject
}

/// Every batch door asked the proofs of `parents`, true proofs of one root, in both orders:
/// `merge_beefs` of a BEEF each and `merge_beef` of one BEEF of them all answer as the loop, and
/// `to_beef`, `to_beef_v1` and `to_atomic_beef` write the loop's BUMPs; every BUMP merged is
/// whole, under the proofs' root. The BUMPs of a loop.
fn every_batch_door_is_the_loop(parents: &[(Transaction, MerklePath)]) -> usize {
    let root = parents[0].1.compute_root(None).unwrap();
    let mut order = parents.to_vec();
    let mut held = 0;
    for _ in 0..2 {
        order.reverse();
        let source = |(parent, path): &(Transaction, MerklePath)| {
            let entry = BeefTx::from_raw_tx(parent.to_binary(), Some(0)).unwrap();
            Beef::with_rows_for_test(BEEF_V2, vec![entry], vec![path.clone()])
        };
        let each: Vec<Beef> = order.iter().map(source).collect();
        compare("a BEEF each", &Beef::new(), &each);
        let raw = |(i, (parent, _)): (usize, &(Transaction, MerklePath))| {
            BeefTx::from_raw_tx(parent.to_binary(), Some(i)).unwrap()
        };
        let entries = order.iter().enumerate().map(raw).collect();
        let paths = order.iter().map(|(_, path)| path.clone()).collect();
        let all = Beef::with_rows_for_test(BEEF_V2, entries, paths);
        compare("one BEEF", &Beef::new(), std::slice::from_ref(&all));
        let mut merged = Beef::new();
        // refused where a reader would not take a path `MerklePath::new` builds
        drop(merged.merge_beef(&all));
        for bump in merged.bumps() {
            let whole = MerklePath::new_unchecked(bump.block_height, bump.path.clone());
            assert_eq!(whole.unwrap().compute_root(None).unwrap(), root);
        }

        let mut looped = Beef::new();
        // the walk takes a transaction's last input first
        for (_, path) in order.iter().rev() {
            looped.merge_bump(path.clone());
        }
        held = looped.bumps().len();
        let mut bumps = vec![u8::try_from(held).unwrap()];
        for bump in looped.bumps() {
            bumps.extend(bump.to_binary().unwrap());
        }
        let subject = spending(&order);
        // the BUMPs stand after the version word; before it an atomic BEEF names its subject
        let doors = [
            (4, subject.to_beef(true)),
            (4, subject.to_beef_v1(true)),
            (40, subject.to_atomic_beef(true)),
        ];
        for (at, written) in doors {
            let written = written.unwrap();
            assert!(written[at..].starts_with(&bumps), "the loop's BUMPs");
        }
    }
    held
}

/// Two whole paths of one root and different level counts: `A` beside the node `B`, and `X` and
/// `Y` under `B` with `A` above. One pass wrote both on one level, whose root is another. Red on
/// a `one_pass_is_exact` that does not ask a block's paths for one level count.
#[test]
fn paths_of_two_level_counts_are_kept_apart_at_every_batch_door_1863() {
    let (a, x) = (tx(0x8a, 0), tx(0x8a, 1));
    let node = |t: &Transaction| MerkleHash::of_txid(t.txid());
    let y = MerkleHash::from_wire_bytes([0xbb; 32]);
    let above = hash_pair(node(&x), y);
    let path = |levels| MerklePath::new(800_000, levels).unwrap();
    let short = path(vec![vec![
        MerklePathLeaf::new_txid(0, a.txid()),
        MerklePathLeaf::new(1, above),
    ]]);
    let tall = path(vec![
        vec![
            MerklePathLeaf::new_txid(2, x.txid()),
            MerklePathLeaf::new(3, y),
        ],
        vec![MerklePathLeaf::new(0, node(&a))],
    ]);
    assert_eq!(every_batch_door_is_the_loop(&[(a, short), (x, tall)]), 2);
}

/// Two whole paths of one block, a step of one read as a 64-byte transaction: the loop keeps the
/// two apart, and so does the batch. Red on a `one_pass_is_exact` that does not check the steps.
#[test]
fn a_step_that_reads_as_a_transaction_is_kept_apart_at_every_batch_door_1863() {
    // the second half of BRC-240's 64-byte transaction, and an id whose bytes read as the first:
    // a version, one input, the start of its outpoint
    let half = "cb93d10fb7000000000451515151ffffffff01a0860100000000000000000000";
    let half: [u8; 32] = crate::primitives::from_hex(half)
        .unwrap()
        .try_into()
        .unwrap();
    let first = (0..).map(|n| tx(0x8b, n));
    let first = first
        .take(100_000)
        .find(|t| {
            let id = MerkleHash::of_txid(t.txid());
            pair_decodes_as_transaction(id.as_wire_bytes(), &half)
        })
        .unwrap();
    let other = tx(0x8c, 0);
    let half = MerkleHash::from_wire_bytes(half);
    let leaves = [
        &first.id(),
        &half.to_string(),
        &other.id(),
        &to_hex(&[7; 32]),
    ];
    let block = Block::new(800_000, leaves.map(String::clone).to_vec());
    let proofs = [
        (first, block.path(0, true, false)),
        (other, block.path(2, true, false)),
    ];
    assert_eq!(every_batch_door_is_the_loop(&proofs), 2);
}

/// Two whole paths of one block, the first with a node beside its proof that no climb of it
/// reads and that is not the block's; the second computes that node from the level below. One
/// pass read the first's. Red on a `one_pass_is_exact` that does not ask each path to hold the
/// nodes it reads.
#[test]
fn a_node_one_path_never_reads_is_not_read_by_the_next_at_any_batch_door_1863() {
    let (first, other) = (tx(0x8d, 0), tx(0x8d, 1));
    let mut leaves: Vec<String> = (0..16u8).map(|k| to_hex(&[0xc0 + k; 32])).collect();
    leaves[0] = first.id();
    leaves[8] = other.id();
    let block = Block::new(800_000, leaves);
    let mut one = block.path(0, true, false);
    let stray = MerkleHash::from_wire_bytes([0xee; 32]);
    one.path[2].push(MerklePathLeaf::new(3, stray));
    let mut two = block.path(8, true, false);
    two.path[2].clear();
    two.path[1].push(MerklePathLeaf::new(6, block.levels[1][6]));
    two.path[1].push(MerklePathLeaf::new(7, block.levels[1][7]));
    assert_eq!(
        every_batch_door_is_the_loop(&[(first, one), (other, two)]),
        2
    );
}

/// Three true proofs of one block of seven, the last with the padding's marker on level 0 and not
/// the leaf beside it. No climb reads that marker: a merge keeps it where the one before it dropped
/// the pair it closes, and the one pass dropped it always. Red on a `one_pass_is_exact` that takes
/// a path holding one.
#[test]
fn a_marker_without_the_leaf_beside_it_is_merged_as_the_loop_at_every_batch_door_1863() {
    let proved = [0, 1, 2].map(|n| tx(0x8e, n));
    let mut leaves: Vec<String> = (0..7u8).map(|k| to_hex(&[0xd0 + k; 32])).collect();
    for (at, parent) in [2, 4, 0].into_iter().zip(&proved) {
        leaves[at] = parent.id();
    }
    let block = Block::new(800_000, leaves);
    let last = MerklePathLeaf::new(6, block.levels[0][6]);
    let marker = MerklePathLeaf::new_duplicate(7);
    let mut paths = [2, 4, 0].map(|at| block.path(at, true, false));
    paths[1].path[0].extend([last, marker.clone()]);
    paths[2].path[0].push(marker);
    for turn in 0..3 {
        let mut proofs: Vec<_> = proved.iter().cloned().zip(paths.clone()).collect();
        proofs.rotate_left(turn);
        assert_eq!(every_batch_door_is_the_loop(&proofs), 1);
    }
}
