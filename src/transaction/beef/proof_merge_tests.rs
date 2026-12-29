#![cfg(test)]
//! The proofs of one block merge into a bundle with work that grows with
//! their count, the bytes unchanged. `to_beef` and the key-value store's token merge
//! (`Beef::merge_beefs`) fold a block's proofs into one compound BUMP in a
//! single pass, where folding `combine` over the proofs one at a time re-trims
//! the whole growing compound per proof.

use crate::primitives::to_hex;
use crate::script::LockingScript;
use crate::transaction::beef_tx::BEEF_V2;
use crate::transaction::merkle_path_walk::hash_pair;
use crate::transaction::pairs_hashed;
use crate::transaction::{
    Beef, MerkleHash, MerklePath, MerklePathLeaf, Transaction, TransactionInput, TransactionOutput,
};
use crate::util::growth_tests::assert_count_grows_within;

/// The parent of two nodes given as display text, as display text.
fn pair_text(left: &str, right: &str) -> String {
    hash_pair(left.parse().unwrap(), right.parse().unwrap()).to_string()
}

/// A transaction spending `k` coins, each the output of a distinct parent
/// proven in ONE block (all paths sharing the block's root): a wallet sweeping
/// many coins received in one block. `to_beef` collects the ancestry and merges
/// the `k` proofs of that block into one compound BUMP. Built with this crate's
/// own merkle hashing so every path computes the block root and the proofs
/// combine.
fn one_block_sweep(k: usize) -> Transaction {
    // Distinct parents; collect their txids as the block's first `k` leaves.
    let parents: Vec<Transaction> = (0..k)
        .map(|i| {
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
            p
        })
        .collect();

    // A full block tree over N = next power of two leaves (the first `k` the
    // parents' txids, the rest filler), built with the crate's hash_pair so each
    // parent's path computes the same root.
    let n = k.next_power_of_two().max(2);
    let mut levels: Vec<Vec<String>> = vec![(0..n)
        .map(|i| {
            if i < k {
                parents[i].id()
            } else {
                let mut h = [0u8; 32];
                h[0] = 0xff;
                h[1..9].copy_from_slice(&(i as u64).to_le_bytes());
                to_hex(&h)
            }
        })
        .collect()];
    while levels.last().unwrap().len() > 1 {
        let below = levels.last().unwrap().clone();
        let above: Vec<String> = below
            .chunks(2)
            .map(|pair| pair_text(&pair[0], pair.get(1).unwrap_or(&pair[0])))
            .collect();
        levels.push(above);
    }
    let height = levels.len() - 1;

    let mut spend = Transaction::new();
    for (i, parent) in parents.into_iter().enumerate() {
        let o = i as u64;
        let mut path = vec![Vec::new(); height];
        path[0].push(MerklePathLeaf::new_txid(
            o,
            levels[0][o as usize].parse().unwrap(),
        ));
        for (h, level) in path.iter_mut().enumerate() {
            let so = (o >> h) ^ 1;
            level.push(MerklePathLeaf::new(
                so,
                levels[h][so as usize].parse().unwrap(),
            ));
        }
        let mut parent = parent;
        parent.merkle_path = Some(MerklePath::new_unchecked(800_000, path).unwrap());
        spend.inputs_mut().push(TransactionInput {
            source_txid: Some(parent.id().parse().unwrap()),
            source_output_index: 0,
            source_transaction: Some(Box::new(parent)),
            ..Default::default()
        });
    }
    spend
        .outputs_mut()
        .push(TransactionOutput::new(500, LockingScript::default()));
    spend
}

/// `k` source BEEFs, each one transaction proven in the SAME block (so their
/// proofs combine into one compound), built with the crate's writer.
pub(crate) fn same_block_source_beefs(k: usize) -> Vec<Beef> {
    let txs: Vec<Transaction> = (0..k)
        .map(|i| {
            let mut t = Transaction::new();
            t.inputs_mut().push(TransactionInput {
                source_txid: Some("bb".repeat(32).parse().unwrap()),
                source_output_index: i as u32,
                ..Default::default()
            });
            t.outputs_mut().push(TransactionOutput::new(
                2_000 + i as u64,
                LockingScript::default(),
            ));
            t
        })
        .collect();
    let n = k.next_power_of_two().max(2);
    let mut levels: Vec<Vec<String>> = vec![(0..n)
        .map(|i| {
            if i < k {
                txs[i].id()
            } else {
                let mut h = [0u8; 32];
                h[0] = 0xee;
                h[1..9].copy_from_slice(&(i as u64).to_le_bytes());
                to_hex(&h)
            }
        })
        .collect()];
    while levels.last().unwrap().len() > 1 {
        let below = levels.last().unwrap().clone();
        levels.push(
            below
                .chunks(2)
                .map(|p| pair_text(&p[0], p.get(1).unwrap_or(&p[0])))
                .collect(),
        );
    }
    let height = levels.len() - 1;
    txs.into_iter()
        .enumerate()
        .map(|(i, tx)| {
            let o = i as u64;
            let mut path = vec![Vec::new(); height];
            path[0].push(MerklePathLeaf::new_txid(
                o,
                levels[0][o as usize].parse().unwrap(),
            ));
            for (h, level) in path.iter_mut().enumerate() {
                let so = (o >> h) ^ 1;
                level.push(MerklePathLeaf::new(
                    so,
                    levels[h][so as usize].parse().unwrap(),
                ));
            }
            let mut beef = Beef::new();
            let bi = beef.merge_bump(MerklePath::new_unchecked(800_000, path).unwrap());
            beef.merge_raw_tx(tx.to_binary(), Some(bi)).unwrap();
            beef
        })
        .collect()
}

/// `merge_beefs` writes the bytes a fold of `merge_beef` writes, so the kvstore
/// global store's token merge keeps its wire bytes while the merge of a block's
/// proofs goes from quadratic to linear in the token count.
#[test]
fn merge_beefs_writes_the_bytes_the_merge_beef_fold_writes() {
    for &k in &[1usize, 2, 3, 7, 64, 300] {
        let sources = same_block_source_beefs(k);
        let mut batch = Beef::new();
        batch.merge_beefs(&sources).unwrap();
        let mut fold = Beef::new();
        for s in &sources {
            fold.merge_beef(s).unwrap();
        }
        assert_eq!(
            batch.to_binary().unwrap(),
            fold.to_binary().unwrap(),
            "same-block k={k}: batch merge must equal the per-source fold byte for byte"
        );
        // The merge is correct: one compound BUMP proving every token.
        assert_eq!(
            batch.bumps().len(),
            1,
            "k={k}: one block, one compound BUMP"
        );
        assert_eq!(
            batch.bumps()[0].txids().len(),
            k,
            "k={k}: every token proven"
        );
    }
    // Distinct blocks, distinct txids: each proof its own BUMP (the HashMap-miss
    // path), with some heights shared so both merge paths run.
    let distinct: Vec<Beef> = (0..40u32)
        .map(|i| {
            let mut t = Transaction::new();
            t.inputs_mut().push(TransactionInput {
                source_txid: Some("cc".repeat(32).parse().unwrap()),
                source_output_index: i,
                ..Default::default()
            });
            t.outputs_mut().push(TransactionOutput::new(
                5_000 + u64::from(i),
                LockingScript::default(),
            ));
            let mut sib = [0u8; 32];
            sib[0] = 0xdd;
            sib[1] = i as u8;
            let path = vec![vec![
                MerklePathLeaf::new_txid(0, t.txid()),
                MerklePathLeaf::new(1, MerkleHash::from_display_bytes(sib)),
            ]];
            let mut beef = Beef::new();
            let bi = beef.merge_bump(MerklePath::new_unchecked(700_000 + i / 2, path).unwrap());
            beef.merge_raw_tx(t.to_binary(), Some(bi)).unwrap();
            beef
        })
        .collect();
    let mut batch = Beef::new();
    batch.merge_beefs(&distinct).unwrap();
    let mut fold = Beef::new();
    for s in &distinct {
        fold.merge_beef(s).unwrap();
    }
    assert_eq!(
        batch.to_binary().unwrap(),
        fold.to_binary().unwrap(),
        "distinct blocks: batch merge must equal the per-source fold byte for byte"
    );
}

/// The proofs of one block merge into a bundle with work that grows with
/// their COUNT, not its square. `to_beef` folds a block's proofs into one
/// compound BUMP in a single linear pass; folding `combine` over the proofs
/// one at a time re-walks and re-trims the whole growing compound per proof
/// and is quadratic, so a wallet sweeping coins proven in one block, or any
/// builder serialising such a transaction, paid work in the square of the
/// count. Four times the coins must cost about four times the work, not
/// sixteen. The work is the merkle pairs hashed, a count no host or load
/// moves; the bound, eight, sits between them. Red on the per-proof fold.
/// The count sees the pairs hashed alone: a step that hashes nothing (a
/// scan placing entries) is not held here; `trim` and `combine_verified`
/// keep their own tests in `merkle_path_batch_tests.rs`.
#[test]
fn the_proofs_of_one_block_merge_into_a_bundle_in_linear_time() {
    const SMALL: usize = 512;
    const BIG: usize = 2048; // four times SMALL

    let pairs = |tx: &Transaction| {
        let before = pairs_hashed();
        assert_ne!(tx.to_beef(true).unwrap(), <[u8; 0]>::default());
        pairs_hashed() - before
    };
    let small_tx = one_block_sweep(SMALL);
    let big_tx = one_block_sweep(BIG);
    let counts = (pairs(&small_tx), pairs(&big_tx));

    // The merge is correct: one compound BUMP for the block, holding every
    // coin's proof, and the bundle parses back.
    let beef = Beef::from_binary(&big_tx.to_beef(true).unwrap()).unwrap();
    assert_eq!(beef.bumps().len(), 1, "one block is one compound BUMP");
    assert_eq!(
        beef.bumps()[0].txids().len(),
        BIG,
        "the compound proves every coin"
    );

    assert_count_grows_within(
        "to_beef of a one-block sweep, merkle pairs hashed at 512 and 2,048 coins",
        4,
        8,
        counts,
    );
}

/// A block whose even offsets are proven transactions and whose odd offsets are
/// their block-siblings, each an unproven transaction included raw. A proven
/// transaction's proof flags its own leaf and carries its sibling's txid as a
/// plain level-0 leaf (flag `00`); merging the sibling raw flags that leaf
/// (`try_to_validate_bump_index` through `contains_and_mark`, #765). `k` proven
/// and `k` sibling sources, alternating, all proving one block.
fn same_block_with_sibling_entries(k: usize) -> Vec<Beef> {
    let txs: Vec<Transaction> = (0..2 * k)
        .map(|i| {
            let mut t = Transaction::new();
            t.inputs_mut().push(TransactionInput {
                source_txid: Some("77".repeat(32).parse().unwrap()),
                source_output_index: i as u32,
                ..Default::default()
            });
            t.outputs_mut().push(TransactionOutput::new(
                3_000 + i as u64,
                LockingScript::default(),
            ));
            t
        })
        .collect();
    let n = (2 * k).next_power_of_two().max(2);
    let mut levels: Vec<Vec<String>> = vec![(0..n)
        .map(|i| {
            if i < 2 * k {
                txs[i].id()
            } else {
                let mut h = [0u8; 32];
                h[0] = 0xcc;
                h[1..9].copy_from_slice(&(i as u64).to_le_bytes());
                to_hex(&h)
            }
        })
        .collect()];
    while levels.last().unwrap().len() > 1 {
        let below = levels.last().unwrap().clone();
        levels.push(
            below
                .chunks(2)
                .map(|p| pair_text(&p[0], p.get(1).unwrap_or(&p[0])))
                .collect(),
        );
    }
    let height = levels.len() - 1;
    let mut sources = Vec::new();
    for i in 0..k {
        // The proven even leaf 2i: its proof flags 2i and carries the sibling
        // 2i+1 (an unproven transaction's txid) as a plain leaf.
        let o = (2 * i) as u64;
        let mut path = vec![Vec::new(); height];
        path[0].push(MerklePathLeaf::new_txid(
            o,
            levels[0][o as usize].parse().unwrap(),
        ));
        for (h, level) in path.iter_mut().enumerate() {
            let so = (o >> h) ^ 1;
            level.push(MerklePathLeaf::new(
                so,
                levels[h][so as usize].parse().unwrap(),
            ));
        }
        let mut beef = Beef::new();
        let bi = beef.merge_bump(MerklePath::new_unchecked(820_000, path).unwrap());
        beef.merge_raw_tx(txs[2 * i].to_binary(), Some(bi)).unwrap();
        sources.push(beef);
        // The sibling 2i+1, unproven: its own BEEF, no proof.
        let mut sib = Beef::new();
        sib.merge_raw_tx(txs[2 * i + 1].to_binary(), None).unwrap();
        sources.push(sib);
    }
    sources
}

/// An entry whose txid a merged proof holds only as a plain (unflagged) level-0
/// leaf flags that leaf, as a fold of `merge_beef` does (#765): the kvstore
/// global store's token merge (`Beef::merge_beefs`) resolves each entry's BUMP
/// index from one map built over the merged bumps, and the resolved index alone
/// would leave the leaf unflagged, so the leaf is flagged on the way, writing
/// the bytes the scan the fold runs writes. Red on a tree whose
/// `merge_beef_entry_indexed` does not flag the resolved leaf.
#[test]
fn merge_beefs_flags_a_sibling_leaf_as_the_merge_beef_fold_does() {
    for &k in &[1usize, 2, 5, 16] {
        let sources = same_block_with_sibling_entries(k);
        let mut batch = Beef::new();
        batch.merge_beefs(&sources).unwrap();
        let mut fold = Beef::new();
        for s in &sources {
            fold.merge_beef(s).unwrap();
        }
        assert_eq!(
            batch.to_binary().unwrap(),
            fold.to_binary().unwrap(),
            "k={k}: a sibling entry must flag its level-0 leaf as the per-source fold does"
        );
        assert_eq!(
            batch.bumps().len(),
            1,
            "k={k}: one block, one compound BUMP"
        );
        assert_eq!(
            batch.bumps()[0].txids().len(),
            2 * k,
            "k={k}: the proven leaves and the sibling leaves are all flagged"
        );
    }
}

/// The key-value store's token merge (`Beef::merge_beefs`) folds a block's
/// proofs into one compound BUMP with work that grows with the token count,
/// the bytes equal to a fold of `merge_beef`. Four times the tokens must cost
/// about four times the work, not sixteen. The work is the merkle pairs
/// hashed, a count no host or load moves; the bound, eight, sits between
/// them. Red on the loop of `merge_beef` (`merge_beefs_by_loop`).
#[test]
fn the_token_bundle_merge_is_linear_in_the_count() {
    const SMALL: usize = 512;
    const BIG: usize = 2048; // four times SMALL

    let small = same_block_source_beefs(SMALL);
    let big = same_block_source_beefs(BIG);

    let pairs = |sources: &[Beef]| {
        let before = pairs_hashed();
        let mut merged = Beef::new();
        merged.merge_beefs(sources).unwrap();
        assert_ne!(merged.to_binary().unwrap(), <[u8; 0]>::default());
        pairs_hashed() - before
    };
    let counts = (pairs(&small), pairs(&big));

    // The merge is correct at the larger count: one compound BUMP proving every
    // token, and the bytes equal the per-source fold's near the boundary.
    let mut batch = Beef::new();
    batch.merge_beefs(&big).unwrap();
    assert_eq!(batch.bumps().len(), 1, "one block is one compound BUMP");
    assert_eq!(
        batch.bumps()[0].txids().len(),
        BIG,
        "the compound proves every token"
    );

    assert_count_grows_within(
        "merge_beefs of one-block tokens, merkle pairs hashed at 512 and 2,048 tokens",
        4,
        8,
        counts,
    );
}

/// `to_beef` writes exactly the recursive walk's bytes when an unproven
/// ancestor is a block-sibling of a proven one, so the proven one's proof
/// carries the unproven one's txid as a plain level-0 leaf: the entry's BUMP
/// index is resolved from one map, and resolving it alone would leave the
/// leaf unflagged, so the leaf is flagged on the way (#765), as the recursive
/// walk's scan (`try_to_validate_bump_index`, `contains_and_mark`) flags it.
/// Red on a tree whose resolved entry placement does not flag the leaf.
#[test]
fn to_beef_flags_an_unproven_block_siblings_leaf_as_the_recursive_walk_does() {
    use super::iterative_equivalence_tests::legacy_to_beef;
    use crate::script::{LockingScript, UnlockingScript};

    let mk = |vout: u32, sats: u64| {
        let mut t = Transaction::new();
        let mut input = TransactionInput::new("dd".repeat(32).parse().unwrap(), vout);
        input.unlocking_script = Some(UnlockingScript::from_hex("51").unwrap());
        t.inputs_mut().push(input);
        t.outputs_mut().push(TransactionOutput::new(
            sats,
            LockingScript::from_hex("51").unwrap(),
        ));
        t
    };
    // A and B are the two leaves of a block; A is proven, B is its unproven
    // sibling, so A's proof flags A and carries B's txid as a plain leaf.
    let a = mk(0, 1_000);
    let b = mk(1, 2_000);
    let root = pair_text(&a.id(), &b.id());
    let mut a = a;
    a.merkle_path = Some(
        MerklePath::new_unchecked(
            850_000,
            vec![vec![
                MerklePathLeaf::new_txid(0, a.txid()),
                MerklePathLeaf::new(1, MerkleHash::of_txid(b.txid())),
            ]],
        )
        .unwrap(),
    );
    assert_eq!(
        a.merkle_path
            .as_ref()
            .unwrap()
            .compute_root(Some(a.txid()))
            .unwrap()
            .to_string(),
        root
    );
    // S spends an output of A (proven) and of B (the unproven sibling).
    let mut s = Transaction::new();
    let mut ia = TransactionInput::new(a.id().parse().unwrap(), 0);
    ia.unlocking_script = Some(UnlockingScript::from_hex("51").unwrap());
    ia.source_transaction = Some(Box::new(a));
    let mut ib = TransactionInput::new(b.id().parse().unwrap(), 0);
    ib.unlocking_script = Some(UnlockingScript::from_hex("51").unwrap());
    ib.source_transaction = Some(Box::new(b));
    s.inputs_mut().push(ia);
    s.inputs_mut().push(ib);
    s.outputs_mut().push(TransactionOutput::new(
        500,
        LockingScript::from_hex("51").unwrap(),
    ));

    for atomic in [false, true] {
        let new = if atomic {
            s.to_atomic_beef(true)
        } else {
            s.to_beef(true)
        };
        let old = legacy_to_beef(&s, true, atomic);
        assert_eq!(
            new.map_err(|e| e.to_string()),
            old.map_err(|e| e.to_string()),
            "atomic {atomic}: the unproven sibling's leaf must be flagged as the recursive walk flags it"
        );
    }
    let beef = Beef::from_binary(&s.to_beef(true).unwrap()).unwrap();
    assert_eq!(beef.bumps().len(), 1, "one block, one BUMP");
    assert_eq!(
        beef.bumps()[0].txids().len(),
        2,
        "the proven leaf and the sibling leaf are both flagged"
    );
}

/// A single BEEF carrying `k` proofs of one block as `k` separate BUMPs, the
/// shape `Beef::from_binary` keeps a stranger's wire bundle in (it pushes each
/// BUMP, never combining them). Every proof is of the same block tree, so all
/// `k` BUMPs share one root. Assembled as a V2 wire BEEF (version, the BUMP
/// count, each proof, then zero transactions) and parsed back, so it is a
/// parsed bundle, not one built by merging.
fn one_block_bundle(k: usize) -> Beef {
    let n = k.next_power_of_two().max(2);
    let mut levels: Vec<Vec<String>> = vec![(0..n)
        .map(|i| {
            let mut h = [0u8; 32];
            h[0] = 0x5a;
            h[1..9].copy_from_slice(&(i as u64).to_le_bytes());
            to_hex(&h)
        })
        .collect()];
    while levels.last().unwrap().len() > 1 {
        let below = levels.last().unwrap().clone();
        levels.push(
            below
                .chunks(2)
                .map(|p| pair_text(&p[0], p.get(1).unwrap_or(&p[0])))
                .collect(),
        );
    }
    let height = levels.len() - 1;

    let mut wire: Vec<u8> = Vec::new();
    wire.extend_from_slice(&BEEF_V2.to_le_bytes());
    write_var_int(&mut wire, k as u64);
    for o in 0..k as u64 {
        let mut path = vec![Vec::new(); height];
        path[0].push(MerklePathLeaf::new_txid(
            o,
            levels[0][o as usize].parse().unwrap(),
        ));
        for (h, level) in path.iter_mut().enumerate() {
            let so = (o >> h) ^ 1;
            level.push(MerklePathLeaf::new(
                so,
                levels[h][so as usize].parse().unwrap(),
            ));
        }
        let proof = MerklePath::new_unchecked(800_000, path).unwrap();
        wire.extend_from_slice(&proof.to_binary().unwrap());
    }
    write_var_int(&mut wire, 0); // zero transactions

    Beef::from_binary(&wire).expect("a V2 bundle of same-block proofs parses")
}

/// A Bitcoin varint, enough for the counts this test uses.
fn write_var_int(out: &mut Vec<u8>, v: u64) {
    if v < 0xFD {
        out.push(v as u8);
    } else if v <= 0xFFFF {
        out.push(0xFD);
        out.extend_from_slice(&(v as u16).to_le_bytes());
    } else if v <= 0xFFFF_FFFF {
        out.push(0xFE);
        out.extend_from_slice(&(v as u32).to_le_bytes());
    } else {
        out.push(0xFF);
        out.extend_from_slice(&v.to_le_bytes());
    }
}

/// One `merge_beef` of one bundle holding many proofs of one block folds them
/// into one compound BUMP with work that grows in step with their count, the
/// bytes unchanged. Four times the proofs cost about four times the work. The
/// work is the merkle pairs hashed, a count no host or load moves; the bound
/// is eight.
#[test]
fn one_merge_beef_of_a_one_block_bundle_is_linear_in_the_proof_count() {
    const SMALL: usize = 512;
    const BIG: usize = 2048; // four times SMALL

    let small = one_block_bundle(SMALL);
    let big = one_block_bundle(BIG);

    let pairs = |bundle: &Beef| {
        let before = pairs_hashed();
        let mut target = Beef::new();
        target.merge_beef(bundle).unwrap();
        assert_ne!(target.to_binary().unwrap(), <[u8; 0]>::default());
        pairs_hashed() - before
    };
    let counts = (pairs(&small), pairs(&big));

    // The merge is correct: one compound BUMP for the block, proving every
    // proof's leaf.
    let mut target = Beef::new();
    target.merge_beef(&big).unwrap();
    assert_eq!(target.bumps().len(), 1, "one block is one compound BUMP");
    assert_eq!(
        target.bumps()[0].txids().len(),
        BIG,
        "the compound proves every leaf"
    );

    assert_count_grows_within(
        "one merge_beef of a one-block bundle, merkle pairs hashed at 512 and 2,048 proofs",
        4,
        8,
        counts,
    );
}
