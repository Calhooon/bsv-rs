//! Unit tests of `Beef`, continued: large pushes, BUMP indices in a merge, `to_ef`, sibling leaves.
#![cfg(test)]

use super::unit_tests::{add_proven_tx, add_raw_tx, make_raw_tx};
use super::*;
use crate::primitives::from_hex;
use crate::transaction::{MerkleHash, Transaction};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transaction::MerklePathLeaf;

    // ── Test 5: Large OP_PUSHDATA2 script round-trip ────────────────────

    #[test]
    fn test_beef_large_pushdata_scripts() {
        // Create a transaction with a locking script > 256 bytes (needs OP_PUSHDATA2).
        let mut beef = Beef::new();

        // 400-byte script filled with a recognizable pattern.
        let script: Vec<u8> = (0..400).map(|i| ((i * 7 + 3) % 256) as u8).collect();
        let raw_tx = make_raw_tx(None, 10_000, Some(&script));
        let txid = add_raw_tx(&mut beef, raw_tx.clone(), None);

        // Round-trip through serialization.
        let bin = beef.to_binary().expect("the BEEF is writable");
        let parsed = Beef::from_binary(&bin).unwrap();

        let found = parsed.find_txid(txid.parse().unwrap()).unwrap();
        let recovered_raw = found.raw_tx().unwrap();
        assert_eq!(
            recovered_raw, &raw_tx,
            "raw tx with large script should survive round-trip"
        );

        // Verify the script bytes are embedded in the raw tx.
        let script_pos = recovered_raw
            .windows(script.len())
            .position(|w| w == script.as_slice())
            .expect("script bytes not found in recovered raw tx");
        assert!(
            script_pos > 0,
            "script should be at a nonzero offset in the tx"
        );
    }

    // ── Test 6: merge_beef remaps bump indices correctly ────────────────

    #[test]
    fn test_merge_beef_bump_indices_remapped() {
        // BEEF A: tx_a proven at block 100 (bump index 0 in A).
        let mut beef_a = Beef::new();
        let raw_a = make_raw_tx(None, 1000, None);
        let txid_a = add_proven_tx(&mut beef_a, raw_a, 100);

        // BEEF B: tx_b proven at block 200 (bump index 0 in B — different from A).
        let mut beef_b = Beef::new();
        let raw_b = make_raw_tx(None, 2000, None);
        let txid_b = add_proven_tx(&mut beef_b, raw_b, 200);

        // Before merge, both have bump index 0 in their respective BEEFs.
        assert_eq!(
            beef_a
                .find_txid(txid_a.parse().unwrap())
                .unwrap()
                .bump_index(),
            Some(0)
        );
        assert_eq!(
            beef_b
                .find_txid(txid_b.parse().unwrap())
                .unwrap()
                .bump_index(),
            Some(0)
        );

        // Merge B into A.
        beef_a
            .merge_beef(&beef_b)
            .expect("the source BEEF writes and reads back");

        // After merge, A should have 2 bumps.
        assert_eq!(beef_a.bumps().len(), 2);

        // tx_a should still reference the bump at block 100.
        let btx_a = beef_a.find_txid(txid_a.parse().unwrap()).unwrap();
        let bump_a = btx_a.bump_index().unwrap();
        assert_eq!(beef_a.bumps()[bump_a].block_height, 100);
        assert!(beef_a.bumps()[bump_a].contains(txid_a.parse().unwrap()));

        // tx_b should reference the bump at block 200 (remapped index).
        let btx_b = beef_a.find_txid(txid_b.parse().unwrap()).unwrap();
        let bump_b = btx_b.bump_index().unwrap();
        assert_eq!(beef_a.bumps()[bump_b].block_height, 200);
        assert!(beef_a.bumps()[bump_b].contains(txid_b.parse().unwrap()));

        // The bump indices should be different.
        assert_ne!(bump_a, bump_b, "Bump indices should differ after merge");
    }

    // ── Test 7: trim reduces size for ARC compatibility ─────────────────

    #[test]
    fn test_trim_reduces_size_for_arc_compatibility() {
        // Build a BEEF:
        //   A0 (proven, block 10) <- A1 (proven, block 11) <- B (unproven)
        //                                                      <- C (unproven, tip)
        // Also add an unrelated proven tx D at block 12.
        // Total: 4 txs. After trim, A0 should be removed (deep ancestor of
        // proven A1). Remaining: A1, B, C, D => but A1 is proven, B depends on
        // A1 (unproven), C depends on B.
        // Actually let's build a cleaner chain:
        //   A0 (proven) <- A1 (unproven) <- A2 (unproven) <- tip
        // Then prove A1. After trim, A0 removed. Remaining: A1, A2, tip (3 txs).
        let mut beef = Beef::new();

        let raw_a0 = make_raw_tx(None, 50_000, None);
        let txid_a0 = add_proven_tx(&mut beef, raw_a0, 10);

        let raw_a1 = make_raw_tx(Some(&txid_a0), 40_000, None);
        let txid_a1 = add_raw_tx(&mut beef, raw_a1, None);

        let raw_a2 = make_raw_tx(Some(&txid_a1), 30_000, None);
        let txid_a2 = add_raw_tx(&mut beef, raw_a2, None);

        // Add two more unrelated proven txs to bulk up.
        let raw_d = make_raw_tx(None, 20_000, None);
        let txid_d = add_proven_tx(&mut beef, raw_d, 12);

        let raw_e = make_raw_tx(None, 15_000, None);
        let txid_e = add_proven_tx(&mut beef, raw_e, 13);

        assert_eq!(beef.txs().len(), 5);

        let size_before = beef.to_binary().expect("the BEEF is writable").len();

        // Prove A1.
        let bump_a1 = MerklePath::from_coinbase_txid(txid_a1.parse().unwrap(), 11);
        let bi = beef.merge_bump(bump_a1);
        beef.set_bump_index(txid_a1.parse().unwrap(), Some(bi))
            .unwrap();

        beef.trim_known_proven();

        let size_after = beef.to_binary().expect("the BEEF is writable").len();

        // A0 removed, bump for block 10 removed.
        assert!(
            beef.find_txid(txid_a0.parse().unwrap()).is_none(),
            "A0 should be trimmed"
        );
        assert!(beef.find_txid(txid_a1.parse().unwrap()).is_some());
        assert!(beef.find_txid(txid_a2.parse().unwrap()).is_some());
        assert!(beef.find_txid(txid_d.parse().unwrap()).is_some());
        assert!(beef.find_txid(txid_e.parse().unwrap()).is_some());
        assert_eq!(beef.txs().len(), 4);
        assert!(
            size_after < size_before,
            "Trimmed BEEF ({size_after} bytes) should be smaller than original ({size_before} bytes)"
        );
    }

    // ── BEEF-to-EF extraction tests ────────────────────────────────────

    /// Helper: builds a raw transaction with 2 inputs spending two different
    /// previous txids at vout 0. Both use empty unlocking scripts.
    fn make_raw_tx_2_inputs(prev_txid_a: &str, prev_txid_b: &str, satoshis: u64) -> Vec<u8> {
        let mut raw = vec![0x01, 0x00, 0x00, 0x00]; // version
        raw.push(0x02); // 2 inputs

        // Input 0: prev_txid_a
        let mut txid_a = from_hex(prev_txid_a).unwrap();
        txid_a.reverse();
        raw.extend_from_slice(&txid_a);
        raw.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // vout=0
        raw.push(0x00); // empty unlocking script
        raw.extend_from_slice(&[0xff, 0xff, 0xff, 0xff]); // sequence

        // Input 1: prev_txid_b
        let mut txid_b = from_hex(prev_txid_b).unwrap();
        txid_b.reverse();
        raw.extend_from_slice(&txid_b);
        raw.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // vout=0
        raw.push(0x00); // empty unlocking script
        raw.extend_from_slice(&[0xff, 0xff, 0xff, 0xff]); // sequence

        raw.push(0x01); // 1 output
        raw.extend_from_slice(&satoshis.to_le_bytes());
        raw.push(0x00); // empty locking script
        raw.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // locktime
        raw
    }

    #[test]
    fn test_beef_to_ef_basic() {
        use crate::script::UnlockingScript;

        // Create a BEEF with 1 proven parent + 1 new (unproven) tx
        let mut beef = Beef::new();

        // Parent tx: coinbase-like, output of 10000 sats
        let parent_raw = make_raw_tx(None, 10_000, None);
        let parent_txid = add_proven_tx(&mut beef, parent_raw.clone(), 100);

        // New tx: spends parent's output
        let new_raw = make_raw_tx(Some(&parent_txid), 9000, None);
        let new_txid = add_raw_tx(&mut beef, new_raw.clone(), None);

        // Parse the new tx from raw bytes
        let mut new_tx = Transaction::from_binary(&new_raw).unwrap();
        assert_eq!(new_tx.id(), new_txid);

        // Parse the parent from raw bytes and attach as source_transaction
        let parent_tx = Transaction::from_binary(&parent_raw).unwrap();
        new_tx.inputs_mut()[0].source_transaction = Some(Box::new(parent_tx));

        // Set an empty unlocking script (required by to_ef)
        new_tx.inputs_mut()[0].unlocking_script = Some(UnlockingScript::new());

        // Call to_ef()
        let ef_bytes = new_tx.to_ef().unwrap();

        // Verify EF bytes start with version (4 bytes) then EF marker
        assert_eq!(
            &ef_bytes[0..4],
            &[0x01, 0x00, 0x00, 0x00],
            "version should be 1"
        );
        assert_eq!(
            &ef_bytes[4..10],
            &[0x00, 0x00, 0x00, 0x00, 0x00, 0xEF],
            "EF marker should follow version"
        );

        // Round-trip: parse with from_ef(), verify txid matches
        let parsed = Transaction::from_ef(&ef_bytes).unwrap();
        assert_eq!(parsed.id(), new_txid, "EF round-trip should preserve txid");

        // Verify the source satoshis are embedded
        let source_sats = parsed.inputs()[0].source_satoshis().unwrap();
        assert_eq!(
            source_sats, 10_000,
            "source satoshis should be from parent output"
        );
    }

    #[test]
    fn test_beef_to_ef_multiple_inputs() {
        use crate::script::UnlockingScript;

        // Create a BEEF with 2 proven parents + 1 new tx with 2 inputs
        let mut beef = Beef::new();

        let first_parent_raw = make_raw_tx(None, 5000, None);
        let first_parent_txid = add_proven_tx(&mut beef, first_parent_raw.clone(), 100);

        let second_parent_raw = make_raw_tx(None, 7000, None);
        let second_parent_txid = add_proven_tx(&mut beef, second_parent_raw.clone(), 101);

        // New tx spends both parents
        let new_raw = make_raw_tx_2_inputs(&first_parent_txid, &second_parent_txid, 11_000);
        let new_txid = add_raw_tx(&mut beef, new_raw.clone(), None);

        // Parse and attach source_transactions
        let mut new_tx = Transaction::from_binary(&new_raw).unwrap();
        assert_eq!(new_tx.inputs().len(), 2);

        let first_parent_tx = Transaction::from_binary(&first_parent_raw).unwrap();
        let second_parent_tx = Transaction::from_binary(&second_parent_raw).unwrap();

        new_tx.inputs_mut()[0].source_transaction = Some(Box::new(first_parent_tx));
        new_tx.inputs_mut()[0].unlocking_script = Some(UnlockingScript::new());

        new_tx.inputs_mut()[1].source_transaction = Some(Box::new(second_parent_tx));
        new_tx.inputs_mut()[1].unlocking_script = Some(UnlockingScript::new());

        // Call to_ef() — should succeed with both inputs
        let ef_bytes = new_tx.to_ef().unwrap();

        // Verify EF marker
        assert_eq!(&ef_bytes[4..10], &[0x00, 0x00, 0x00, 0x00, 0x00, 0xEF]);

        // Round-trip through from_ef()
        let parsed = Transaction::from_ef(&ef_bytes).unwrap();
        assert_eq!(parsed.id(), new_txid, "EF round-trip txid mismatch");
        assert_eq!(parsed.inputs().len(), 2, "should have 2 inputs");

        // Verify both parent outputs are embedded
        assert_eq!(
            parsed.inputs()[0].source_satoshis().unwrap(),
            5000,
            "input 0 should embed parent A's 5000 sats"
        );
        assert_eq!(
            parsed.inputs()[1].source_satoshis().unwrap(),
            7000,
            "input 1 should embed parent B's 7000 sats"
        );
    }

    #[test]
    fn test_beef_to_ef_large_pushdata_script() {
        use crate::script::UnlockingScript;

        // Parent has a PushDrop-style locking script > 256 bytes
        let mut beef = Beef::new();
        let big_script: Vec<u8> = (0..400).map(|i| ((i * 13 + 7) % 256) as u8).collect();
        let parent_raw = make_raw_tx(None, 20_000, Some(&big_script));
        let parent_txid = add_proven_tx(&mut beef, parent_raw.clone(), 200);

        // New tx spends the parent
        let new_raw = make_raw_tx(Some(&parent_txid), 19_000, None);
        let _new_txid = add_raw_tx(&mut beef, new_raw.clone(), None);

        let mut new_tx = Transaction::from_binary(&new_raw).unwrap();
        let parent_tx = Transaction::from_binary(&parent_raw).unwrap();

        // Verify parent has the big script in its output
        let parent_script_bytes = parent_tx.outputs()[0].locking_script.to_binary();
        assert_eq!(parent_script_bytes.len(), big_script.len());

        new_tx.inputs_mut()[0].source_transaction = Some(Box::new(parent_tx));
        new_tx.inputs_mut()[0].unlocking_script = Some(UnlockingScript::new());

        let ef_bytes = new_tx.to_ef().unwrap();

        // Round-trip and verify the full script is preserved
        let parsed = Transaction::from_ef(&ef_bytes).unwrap();
        let embedded_script = parsed.inputs()[0]
            .source_locking_script()
            .unwrap()
            .to_binary();
        assert_eq!(
            embedded_script, big_script,
            "EF should preserve the full >256-byte locking script"
        );
    }

    #[test]
    fn test_beef_to_ef_missing_parent_fails() {
        // Create a new tx that spends a parent, but DON'T attach source_transaction
        let mut beef = Beef::new();

        let parent_raw = make_raw_tx(None, 10_000, None);
        let parent_txid = add_proven_tx(&mut beef, parent_raw, 100);

        let new_raw = make_raw_tx(Some(&parent_txid), 9000, None);
        let _new_txid = add_raw_tx(&mut beef, new_raw.clone(), None);

        // Parse the new tx but do NOT attach source_transaction
        let mut new_tx = Transaction::from_binary(&new_raw).unwrap();
        // Set unlocking script so we get past that check
        new_tx.inputs_mut()[0].unlocking_script = Some(crate::script::UnlockingScript::new());

        // to_ef() should fail because source_transaction is missing
        let result = new_tx.to_ef();
        assert!(
            result.is_err(),
            "to_ef() should fail without source_transaction"
        );
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("source transactions"),
            "Error should mention source transactions, got: {err_msg}"
        );
    }

    #[test]
    fn test_trim_known_proven_noop_when_nothing_to_trim() {
        let mut beef = Beef::new();

        // Single proven tx — nothing to trim
        let raw = vec![
            0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0x00,
            0xff, 0xff, 0xff, 0xff, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
        ];
        let txid = beef
            .merge_raw_tx(raw, None)
            .expect("the bytes are one transaction")
            .txid();
        let bump = MerklePath::from_coinbase_txid(txid.to_string().parse().unwrap(), 100);
        let bi = beef.merge_bump(bump);
        beef.set_bump_index(txid, Some(bi)).unwrap();

        beef.trim_known_proven();
        assert_eq!(beef.txs().len(), 1); // Still there
    }

    #[test]
    fn test_merge_beef_bump_index_not_assigned_from_sibling() {
        // Reproduces the production bug where tx[1] gets assigned bump[0]
        // because tx[1]'s txid appears as a SIBLING hash in bump[0]'s path.
        //
        // Setup: Two independent proven txs (TX_A and TX_B) in separate BEEFs.
        // TX_B's txid appears as a sibling in TX_A's merkle path.
        // After merge_beef, TX_B must reference its OWN bump, not TX_A's.

        let tx_a_raw = make_raw_tx(None, 1000, None);
        let tx_b_raw = make_raw_tx(None, 2000, Some(&[0x01])); // different script → different txid

        let tx_a_id = BeefTx::from_raw_tx(tx_a_raw.clone(), None)
            .expect("the bytes are one transaction")
            .txid();
        let tx_b_id = BeefTx::from_raw_tx(tx_b_raw.clone(), None)
            .expect("the bytes are one transaction")
            .txid();

        // Build BEEF 1 with TX_A proven. Its merkle path has TX_B's txid as a sibling.
        let mut beef1 = Beef::new();
        add_raw_tx(&mut beef1, tx_a_raw, None);

        let bump_a = MerklePath {
            block_height: 100,
            path: vec![vec![
                MerklePathLeaf::new_txid(0, tx_a_id),
                // TX_B appears as sibling: NOT a txid, just a sibling hash.
                MerklePathLeaf::new(1, MerkleHash::of_txid(tx_b_id)),
            ]],
        };
        let bi_a = beef1.merge_bump(bump_a);
        beef1.set_bump_index(tx_a_id, Some(bi_a)).unwrap();

        // Build BEEF 2 with TX_B proven in a different block.
        let mut beef2 = Beef::new();
        add_raw_tx(&mut beef2, tx_b_raw, None);

        let bump_b = MerklePath::from_coinbase_txid(tx_b_id.to_string().parse().unwrap(), 200);
        let bi_b = beef2.merge_bump(bump_b);
        beef2.set_bump_index(tx_b_id, Some(bi_b)).unwrap();

        // Merge BEEF 2 into BEEF 1.
        beef1
            .merge_beef(&beef2)
            .expect("the source BEEF writes and reads back");

        // TX_A should still point to bump[0] (height=100)
        let tx_a = beef1.find_txid(tx_a_id).unwrap();
        assert_eq!(tx_a.bump_index(), Some(0), "TX_A should keep bump[0]");

        // TX_B must point to its OWN bump (height=200), NOT bump[0].
        let tx_b = beef1.find_txid(tx_b_id).unwrap();
        let tx_b_bump_idx = tx_b.bump_index().expect("TX_B should have a bump index");
        assert_eq!(
            beef1.bumps()[tx_b_bump_idx].block_height, 200,
            "TX_B's bump must be at height 200 (its own proof), not height 100 (where it's a sibling)"
        );

        // The BEEF should be valid
        assert!(beef1.is_valid(false), "Merged BEEF should be valid");
    }

    #[test]
    fn test_try_to_validate_bump_index_takes_a_sibling_leaf_and_flags_it_765() {
        // A tx's txid held at level 0 only as a leaf flagged `00` beside
        // another tx's: the BUMP proves it (same block, same root), so
        // `try_to_validate_bump_index` takes it and flags the leaf, as the
        // reference's `#tryToValidateBumpIndex` does (`Beef.ts:1334-1338`).
        // From v0.3.5 (`ef98e246`) to #765 this pinned `None`.
        let mut beef = Beef::new();

        // A bump that proves SOME OTHER tx (txid=true for it) and holds
        // `tx_id` beside it (txid=false).
        let tx_raw = make_raw_tx(None, 1234, None);
        let tx_id = BeefTx::from_raw_tx(tx_raw.clone(), None)
            .expect("the bytes are one transaction")
            .txid();
        let other_txid = "d".repeat(64);

        let bump = MerklePath {
            block_height: 500,
            path: vec![vec![
                MerklePathLeaf::new_txid(0, other_txid.parse().unwrap()),
                // our tx, flagged `00`
                MerklePathLeaf::new(1, MerkleHash::of_txid(tx_id)),
            ]],
        };
        beef.merge_bump(bump);

        // merge_raw_tx (bump_index=None) runs try_to_validate_bump_index.
        beef.merge_raw_tx(tx_raw, None)
            .expect("the bytes are one transaction");

        let tx = beef.find_txid(tx_id).unwrap();
        assert_eq!(tx.bump_index(), Some(0), "the sibling leaf's BUMP");
        assert!(
            beef.bumps()[0].path[0][1].is_txid(),
            "the leaf flagged on the way"
        );
    }

    #[test]
    fn test_update_bump_indices_takes_a_sibling_leaf_and_flags_it_765() {
        // update_bump_indices (called by merge_bump) gives an entry the BUMP
        // holding its txid as a leaf flagged `00` and flags the leaf, as the
        // reference's `#tryMarkTxProvenByBump` does (`Beef.ts:813-822`).
        // From v0.3.5 (`ef98e246`) to #765 this pinned `None`.
        let mut beef = Beef::new();

        let tx_raw = make_raw_tx(None, 1000, None);
        let tx_id = add_raw_tx(&mut beef, tx_raw, None);

        // Create a bump where tx_id is a SIBLING (txid=false), not a leaf
        let other_txid = "c".repeat(64);
        let bump = MerklePath {
            block_height: 100,
            path: vec![vec![
                MerklePathLeaf::new_txid(0, other_txid.parse().unwrap()),
                // our tx, flagged `00`
                MerklePathLeaf::new(1, tx_id.parse().unwrap()),
            ]],
        };

        beef.merge_bump(bump);

        let tx = beef.find_txid(tx_id.parse().unwrap()).unwrap();
        assert_eq!(tx.bump_index(), Some(0), "the sibling leaf's BUMP");
        assert!(
            beef.bumps()[0].path[0][1].is_txid(),
            "the leaf flagged on the way"
        );
    }
}
