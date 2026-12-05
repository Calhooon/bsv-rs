//! Unit tests of `Beef`: constructors, txid-only doors, the trim, round trips, the shared helpers.
#![cfg(test)]

use super::*;
use crate::primitives::from_hex;
use crate::transaction::Transaction;
pub(super) use tests::{add_proven_tx, add_raw_tx, make_raw_tx};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::primitives::Writer;
    use crate::transaction::beef_tx::BEEF_V1;

    #[test]
    fn test_new_beef() {
        let beef = Beef::new();
        assert_eq!(beef.version, BEEF_V2);
        assert!(beef.bumps().is_empty());
        assert!(beef.txs().is_empty());
    }

    #[test]
    fn test_beef_v1_version() {
        let beef = Beef::with_version(BEEF_V1);
        assert_eq!(beef.version, BEEF_V1);
    }

    #[test]
    fn test_merge_txid_only() {
        let mut beef = Beef::new();
        let txid = "a".repeat(64);
        beef.merge_txid_only(txid.parse().unwrap());
        assert_eq!(beef.txs().len(), 1);
        assert!(beef.txs()[0].is_txid_only());
        assert!(beef.find_txid(txid.parse().unwrap()).is_some());
    }

    #[test]
    fn test_make_txid_only() {
        let mut beef = Beef::new();

        // Create a simple raw transaction (minimal valid tx)
        // Version (4) + input count (1) + input (41) + output count (1) + output (9) + locktime (4)
        let raw_tx = vec![
            0x01, 0x00, 0x00, 0x00, // version
            0x01, // input count
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // prev txid (32 bytes)
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, // vout
            0x00, // script length
            0xff, 0xff, 0xff, 0xff, // sequence
            0x01, // output count
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // satoshis
            0x00, // script length
            0x00, 0x00, 0x00, 0x00, // locktime
        ];

        let beef_tx = beef
            .merge_raw_tx(raw_tx, None)
            .expect("the bytes are one transaction");
        let txid = beef_tx.txid();

        // Verify it's not txid-only
        assert!(!beef.txs()[0].is_txid_only());

        // Convert to txid-only
        let result = beef.make_txid_only(txid);
        assert!(result.is_some());
        assert!(beef.txs()[0].is_txid_only());

        // Verify the txid is still findable
        assert!(beef.find_txid(txid).is_some());

        // Converting again should succeed (already txid-only)
        let result2 = beef.make_txid_only(txid);
        assert!(result2.is_some());

        // Non-existent txid should return None
        let fake_txid = "b".repeat(64);
        assert!(beef.make_txid_only(fake_txid.parse().unwrap()).is_none());
    }

    #[test]
    fn test_merge_bump() {
        let mut beef = Beef::new();
        let bump = MerklePath::from_coinbase_txid("a".repeat(64).parse().unwrap(), 100);
        let idx = beef.merge_bump(bump);
        assert_eq!(idx, 0);
        assert_eq!(beef.bumps().len(), 1);
    }

    #[test]
    fn test_is_valid_empty() {
        let mut beef = Beef::new();
        // Empty BEEF should be valid
        assert!(beef.is_valid(false));
    }

    #[test]
    fn test_default() {
        let beef = Beef::default();
        assert_eq!(beef.version, BEEF_V2);
    }

    #[test]
    fn test_trim_known_proven_removes_deep_ancestors() {
        // Build a BEEF with chain: TX_A (proven) <- TX_B (unproven) <- TX_C (unproven, tip)
        // Then prove TX_B. After trim, TX_A should be removed since TX_B is now self-sufficient.
        let mut beef = Beef::new();

        // TX_A: a "coinbase-like" tx (no real inputs for our purposes)
        let tx_a_raw = vec![
            0x01, 0x00, 0x00, 0x00, // version
            0x01, // input count
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, // prev txid (all zeros = coinbase)
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff,
            0x00, // script length
            0xff, 0xff, 0xff, 0xff, // sequence
            0x01, // output count
            0xe8, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // 1000 satoshis
            0x00, // script length
            0x00, 0x00, 0x00, 0x00, // locktime
        ];
        let tx_a_id = {
            let btx = beef
                .merge_raw_tx(tx_a_raw.clone(), None)
                .expect("the bytes are one transaction");
            btx.txid()
        };

        // Give TX_A a proof (BUMP)
        let bump_a = MerklePath::from_coinbase_txid(tx_a_id.to_string().parse().unwrap(), 100);
        let bump_idx_a = beef.merge_bump(bump_a);
        beef.set_bump_index(tx_a_id, Some(bump_idx_a)).unwrap();

        // TX_B: spends TX_A (input references tx_a_id)
        let tx_a_id_bytes = from_hex(&tx_a_id.to_string()).unwrap();
        let mut tx_b_raw = vec![0x01, 0x00, 0x00, 0x00, 0x01]; // version + 1 input
                                                               // prev txid (reversed tx_a_id)
        let mut prev_txid = tx_a_id_bytes.clone();
        prev_txid.reverse();
        tx_b_raw.extend_from_slice(&prev_txid);
        tx_b_raw.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // vout
        tx_b_raw.push(0x00); // script length
        tx_b_raw.extend_from_slice(&[0xff, 0xff, 0xff, 0xff]); // sequence
        tx_b_raw.push(0x01); // output count
        tx_b_raw.extend_from_slice(&[0xd0, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]); // 2000 sats
        tx_b_raw.push(0x00); // script length
        tx_b_raw.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // locktime
        let tx_b_id = {
            let btx = beef
                .merge_raw_tx(tx_b_raw, None)
                .expect("the bytes are one transaction");
            btx.txid()
        };

        // TX_C: spends TX_B (tip, unproven)
        let tx_b_id_bytes = from_hex(&tx_b_id.to_string()).unwrap();
        let mut tx_c_raw = vec![0x01, 0x00, 0x00, 0x00, 0x01];
        let mut prev_txid_b = tx_b_id_bytes.clone();
        prev_txid_b.reverse();
        tx_c_raw.extend_from_slice(&prev_txid_b);
        tx_c_raw.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
        tx_c_raw.push(0x00);
        tx_c_raw.extend_from_slice(&[0xff, 0xff, 0xff, 0xff]);
        tx_c_raw.push(0x01);
        tx_c_raw.extend_from_slice(&[0xb8, 0x0b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
        tx_c_raw.push(0x00);
        tx_c_raw.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
        let _tx_c_id = {
            let btx = beef
                .merge_raw_tx(tx_c_raw, None)
                .expect("the bytes are one transaction");
            btx.txid()
        };

        // Before trim: 3 txs (A proven, B unproven, C unproven)
        assert_eq!(beef.txs().len(), 3);

        // Now "prove" TX_B
        let bump_b = MerklePath::from_coinbase_txid(tx_b_id.to_string().parse().unwrap(), 101);
        let bump_idx_b = beef.merge_bump(bump_b);
        beef.set_bump_index(tx_b_id, Some(bump_idx_b)).unwrap();

        // Trim: TX_A should be removed (only ancestor of now-proven TX_B)
        beef.trim_known_proven();

        assert_eq!(beef.txs().len(), 2); // TX_B and TX_C remain
        assert!(beef.find_txid(tx_b_id).is_some()); // TX_B kept (proven, needed by TX_C)
        assert!(beef.find_txid(_tx_c_id).is_some()); // TX_C kept (tip)
        assert!(beef.find_txid(tx_a_id).is_none()); // TX_A removed (unnecessary)

        // BUMP for TX_A's block should be removed, BUMP for TX_B's block kept
        assert_eq!(beef.bumps().len(), 1);
        assert_eq!(beef.bumps()[0].block_height, 101);
    }

    #[test]
    fn test_beef_v1_binary_roundtrip_preserves_bytes() {
        // Simple P2PKH transaction
        let tx_hex = "0100000001c997a5e56e104102fa209c6a852dd90660a20b2d9c352423edce25857fcd3704000000004847304402204e45e16932b8af514961a1d3a1a25fdf3f4f7732e9d624c6c61548ab5fb8cd410220181522ec8eca07de4860a4acdd12909d831cc56cbbac4622082221a8768d1d0901ffffffff0200ca9a3b00000000434104ae1a62fe09c5f51b13905f07f06b99a2f7159b2225f374cd378d71302fa28414e7aab37397f554a7df5f142c21c1b7303b8a0626f1baded5c72a704f7e6cd84cac00286bee0000000043410411db93e1dcdb8a016b49840f8c53bc1eb68a382e97b1482ecad7b148a6909a5cb2e0eaddfb84ccf9744464f82e160bfa9b8b64f9d4c03f999b8643f656b412a3ac00000000";
        let tx = Transaction::from_hex(tx_hex).unwrap();
        let tx_bytes = tx.to_binary();

        // Build BEEF V1 manually
        let mut writer = Writer::new();
        writer.write_u32_le(BEEF_V1);
        writer.write_var_int(0); // 0 bumps
        writer.write_var_int(1); // 1 tx
        writer.write_bytes(&tx_bytes); // raw tx
        writer.write_u8(0); // no bump
        let original = writer.into_bytes();

        // Round-trip
        let mut beef = Beef::from_binary(&original).unwrap();
        let reserialized = beef.to_binary().expect("the BEEF is writable");

        assert_eq!(
            original, reserialized,
            "BEEF V1 round-trip must preserve exact bytes"
        );
    }

    #[test]
    fn test_beef_v2_binary_roundtrip_preserves_bytes() {
        // Simple P2PKH transaction
        let tx_hex = "0100000001c997a5e56e104102fa209c6a852dd90660a20b2d9c352423edce25857fcd3704000000004847304402204e45e16932b8af514961a1d3a1a25fdf3f4f7732e9d624c6c61548ab5fb8cd410220181522ec8eca07de4860a4acdd12909d831cc56cbbac4622082221a8768d1d0901ffffffff0200ca9a3b00000000434104ae1a62fe09c5f51b13905f07f06b99a2f7159b2225f374cd378d71302fa28414e7aab37397f554a7df5f142c21c1b7303b8a0626f1baded5c72a704f7e6cd84cac00286bee0000000043410411db93e1dcdb8a016b49840f8c53bc1eb68a382e97b1482ecad7b148a6909a5cb2e0eaddfb84ccf9744464f82e160bfa9b8b64f9d4c03f999b8643f656b412a3ac00000000";
        let tx = Transaction::from_hex(tx_hex).unwrap();
        let tx_bytes = tx.to_binary();

        // Build BEEF V2 manually
        let mut writer = Writer::new();
        writer.write_u32_le(BEEF_V2);
        writer.write_var_int(0); // 0 bumps
        writer.write_var_int(1); // 1 tx
        writer.write_u8(0); // RawTx format
        writer.write_bytes(&tx_bytes);
        let original = writer.into_bytes();

        let mut beef = Beef::from_binary(&original).unwrap();
        let reserialized = beef.to_binary().expect("the BEEF is writable");

        assert_eq!(
            original, reserialized,
            "BEEF V2 round-trip must preserve exact bytes"
        );
    }

    /// Helper: builds a raw transaction that spends a given previous txid at vout 0.
    /// If `prev_txid` is None, creates a coinbase-like tx (all-zero prev hash).
    /// `satoshis` controls the output value.
    /// `extra_script_bytes` can be provided to inflate the locking script.
    pub(crate) fn make_raw_tx(
        prev_txid: Option<&str>,
        satoshis: u64,
        extra_script_bytes: Option<&[u8]>,
    ) -> Vec<u8> {
        let mut raw = vec![0x01, 0x00, 0x00, 0x00]; // version
        raw.push(0x01); // 1 input

        // prev txid (reversed for wire format) or all zeros
        match prev_txid {
            Some(txid_hex) => {
                let mut txid_bytes = from_hex(txid_hex).unwrap();
                txid_bytes.reverse();
                raw.extend_from_slice(&txid_bytes);
            }
            None => {
                raw.extend_from_slice(&[0u8; 32]);
            }
        }
        raw.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // vout=0
        raw.push(0x00); // empty unlocking script
        raw.extend_from_slice(&[0xff, 0xff, 0xff, 0xff]); // sequence

        raw.push(0x01); // 1 output
        raw.extend_from_slice(&satoshis.to_le_bytes()); // satoshis

        // locking script
        match extra_script_bytes {
            Some(script) => {
                // write script length as varint
                let len = script.len() as u64;
                if len < 0xFD {
                    raw.push(len as u8);
                } else if len <= 0xFFFF {
                    raw.push(0xFD);
                    raw.extend_from_slice(&(len as u16).to_le_bytes());
                } else {
                    raw.push(0xFE);
                    raw.extend_from_slice(&(len as u32).to_le_bytes());
                }
                raw.extend_from_slice(script);
            }
            None => {
                raw.push(0x00); // empty script
            }
        }
        raw.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // locktime
        raw
    }

    /// Helper: adds a raw tx to a beef and returns its txid.
    pub(crate) fn add_raw_tx(beef: &mut Beef, raw: Vec<u8>, bump_index: Option<usize>) -> String {
        beef.merge_raw_tx(raw, bump_index)
            .expect("the bytes are one transaction")
            .id()
    }

    /// Helper: adds a raw tx to a beef, creates a coinbase-style BUMP for it, and
    /// sets the bump index. Returns the txid.
    pub(crate) fn add_proven_tx(beef: &mut Beef, raw: Vec<u8>, block_height: u32) -> String {
        let txid = add_raw_tx(beef, raw, None);
        let bump = MerklePath::from_coinbase_txid(txid.parse().unwrap(), block_height);
        let bi = beef.merge_bump(bump);
        beef.set_bump_index(txid.parse().unwrap(), Some(bi))
            .unwrap();
        txid
    }

    // ── Test 1: merge_beef preserves raw tx bytes ────────────────────────

    #[test]
    fn test_merge_beef_preserves_raw_tx_bytes() {
        // Create BEEF A with a large-script tx (simulating PushDrop-style data).
        let mut beef_a = Beef::new();
        let big_script: Vec<u8> = (0..512).map(|i| (i % 256) as u8).collect();
        let raw_a = make_raw_tx(None, 5000, Some(&big_script));
        let txid_a = add_proven_tx(&mut beef_a, raw_a.clone(), 100);

        // Create BEEF B with a different tx.
        let mut beef_b = Beef::new();
        let raw_b = make_raw_tx(None, 3000, None);
        let txid_b = add_proven_tx(&mut beef_b, raw_b.clone(), 101);

        // Merge B into A.
        beef_a
            .merge_beef(&beef_b)
            .expect("the source BEEF writes and reads back");

        // Serialize, parse back.
        let bin = beef_a.to_binary().expect("the BEEF is writable");
        let parsed = Beef::from_binary(&bin).unwrap();

        // Verify raw bytes of both txs survived the round-trip.
        let found_a = parsed.find_txid(txid_a.parse().unwrap()).unwrap();
        assert_eq!(
            found_a.raw_tx().unwrap(),
            &raw_a,
            "TX A raw bytes differ after merge round-trip"
        );

        let found_b = parsed.find_txid(txid_b.parse().unwrap()).unwrap();
        assert_eq!(
            found_b.raw_tx().unwrap(),
            &raw_b,
            "TX B raw bytes differ after merge round-trip"
        );
    }

    // ── Test 2: trim with 5 txs, 2 deep ancestors removed ───────────────

    #[test]
    fn test_trim_known_proven_removes_deep_ancestors_5tx() {
        // Chain: A0 (proven) <- A1 (unproven) <- B (unproven) <- C (unproven) <- D (tip, unproven)
        // Then prove B. After trim, A0 and A1 (deep ancestors of proven B) should be removed.
        // Remaining: B, C, D (3 txs).
        let mut beef = Beef::new();

        let raw_a0 = make_raw_tx(None, 10_000, None);
        let txid_a0 = add_proven_tx(&mut beef, raw_a0, 100);

        let raw_a1 = make_raw_tx(Some(&txid_a0), 9000, None);
        let txid_a1 = add_raw_tx(&mut beef, raw_a1, None);

        let raw_b = make_raw_tx(Some(&txid_a1), 8000, None);
        let txid_b = add_raw_tx(&mut beef, raw_b, None);

        let raw_c = make_raw_tx(Some(&txid_b), 7000, None);
        let txid_c = add_raw_tx(&mut beef, raw_c, None);

        let raw_d = make_raw_tx(Some(&txid_c), 6000, None);
        let txid_d = add_raw_tx(&mut beef, raw_d, None);

        assert_eq!(beef.txs().len(), 5);

        // Now prove B.
        let bump_b = MerklePath::from_coinbase_txid(txid_b.parse().unwrap(), 200);
        let bi = beef.merge_bump(bump_b);
        beef.set_bump_index(txid_b.parse().unwrap(), Some(bi))
            .unwrap();

        beef.trim_known_proven();

        assert_eq!(beef.txs().len(), 3, "Should keep B, C, D only");
        assert!(
            beef.find_txid(txid_a0.parse().unwrap()).is_none(),
            "A0 should be trimmed"
        );
        assert!(
            beef.find_txid(txid_a1.parse().unwrap()).is_none(),
            "A1 should be trimmed"
        );
        assert!(
            beef.find_txid(txid_b.parse().unwrap()).is_some(),
            "B should remain (proven)"
        );
        assert!(
            beef.find_txid(txid_c.parse().unwrap()).is_some(),
            "C should remain"
        );
        assert!(
            beef.find_txid(txid_d.parse().unwrap()).is_some(),
            "D should remain (tip)"
        );
    }

    // ── Test 3: V1 <-> V2 round-trip preserving data ────────────────────

    #[test]
    fn test_beef_v1_v2_roundtrip() {
        // Build a V2 BEEF with 2 txs.
        let mut beef_v2 = Beef::with_version(BEEF_V2);
        let raw_1 = make_raw_tx(None, 1000, None);
        let txid_1 = add_proven_tx(&mut beef_v2, raw_1.clone(), 50);
        let raw_2 = make_raw_tx(Some(&txid_1), 500, None);
        let txid_2 = add_raw_tx(&mut beef_v2, raw_2.clone(), None);

        // Serialize as V2, parse back.
        let v2_bin = beef_v2.to_binary().expect("the BEEF is writable");
        let mut parsed_v2 = Beef::from_binary(&v2_bin).unwrap();
        assert_eq!(parsed_v2.version, BEEF_V2);
        assert_eq!(parsed_v2.txs().len(), 2);

        // Switch to V1, serialize, parse back.
        parsed_v2.version = BEEF_V1;
        let v1_bin = parsed_v2.to_binary().expect("the BEEF is writable");
        let parsed_v1 = Beef::from_binary(&v1_bin).unwrap();

        assert_eq!(parsed_v1.version, BEEF_V1);
        assert_eq!(parsed_v1.txs().len(), 2);

        // Verify both txids present and raw bytes preserved.
        let found_1 = parsed_v1.find_txid(txid_1.parse().unwrap()).unwrap();
        assert_eq!(found_1.raw_tx().unwrap(), &raw_1);
        let found_2 = parsed_v1.find_txid(txid_2.parse().unwrap()).unwrap();
        assert_eq!(found_2.raw_tx().unwrap(), &raw_2);

        // Verify bump is preserved.
        assert_eq!(parsed_v1.bumps().len(), 1);
        assert!(parsed_v1.bumps()[0].contains(txid_1.parse().unwrap()));
    }

    // ── Test 4: V1 serialization format (raw_tx BEFORE has_bump) ────────

    #[test]
    fn test_beef_v1_serialization_format() {
        let mut beef = Beef::with_version(BEEF_V1);
        let raw_tx = make_raw_tx(None, 2000, None);
        let txid = add_proven_tx(&mut beef, raw_tx.clone(), 300);
        let _ = txid; // used indirectly via the bump

        let bin = beef.to_binary().expect("the BEEF is writable");

        // V1 format:
        //   4 bytes: version (0x0100BEEF LE -> 01 00 BE EF)
        //   varint:  bump count
        //   bumps...
        //   varint:  tx count
        //   For each tx:
        //     raw_tx bytes
        //     1 byte: has_bump (0 or 1)
        //     [varint bump_index if has_bump == 1]
        //
        // Verify the version marker.
        assert_eq!(&bin[0..4], &[0x01, 0x00, 0xBE, 0xEF]);

        // After version + bumps + tx-count varint, we should find raw_tx bytes
        // followed by has_bump=1 and bump_index=0.
        // Find the raw_tx inside the serialized BEEF.
        let tx_start = bin
            .windows(raw_tx.len())
            .position(|w| w == raw_tx.as_slice())
            .expect("raw tx bytes not found in BEEF binary");

        let after_tx = tx_start + raw_tx.len();
        // has_bump byte should be 1 (proven).
        assert_eq!(bin[after_tx], 0x01, "has_bump should be 1 for proven tx");
        // bump index should be 0 (varint encoding of 0).
        assert_eq!(bin[after_tx + 1], 0x00, "bump index should be 0");
    }
}
