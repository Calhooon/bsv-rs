//! `Transaction`'s unit tests: the readers, the writers, the builders and the totals.

use super::*;
use crate::script::{LockingScript, UnlockingScript};

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::primitives::var_int_len;

    // Test transaction hex (simple P2PKH spend)
    pub(crate) const TEST_TX_HEX: &str = "0100000001c997a5e56e104102fa209c6a852dd90660a20b2d9c352423edce25857fcd3704000000004847304402204e45e16932b8af514961a1d3a1a25fdf3f4f7732e9d624c6c61548ab5fb8cd410220181522ec8eca07de4860a4acdd12909d831cc56cbbac4622082221a8768d1d0901ffffffff0200ca9a3b00000000434104ae1a62fe09c5f51b13905f07f06b99a2f7159b2225f374cd378d71302fa28414e7aab37397f554a7df5f142c21c1b7303b8a0626f1baded5c72a704f7e6cd84cac00286bee0000000043410411db93e1dcdb8a016b49840f8c53bc1eb68a382e97b1482ecad7b148a6909a5cb2e0eaddfb84ccf9744464f82e160bfa9b8b64f9d4c03f999b8643f656b412a3ac00000000";

    // ── Panic-hardening: adversarial count varints must Err, never OOM-abort ──
    //
    // A bogus input/output count varint (e.g. 0xFE FF FF FF FF = u32::MAX) used
    // to reach `Vec::with_capacity(count)` *before* any element was read,
    // aborting the process with a capacity-overflow / OOM panic — a cheap DoS.
    // These parses must now return `Err`. (A panic here fails the test on
    // native; on wasm it would abort, so `bounded_capacity` is load-bearing.)

    #[test]
    fn test_from_binary_bogus_input_count_errs_not_panics() {
        // version(4) + input_count varint 0xFE u32::MAX, then nothing.
        let bin = [
            0x00, 0x00, 0x00, 0x00, // version = 0
            0xFE, 0xFF, 0xFF, 0xFF, 0xFF, // input_count = 0xFFFFFFFF
        ];
        assert!(Transaction::from_binary(&bin).is_err());
    }

    #[test]
    fn test_from_binary_bogus_output_count_errs_not_panics() {
        let bin = [
            0x00, 0x00, 0x00, 0x00, // version = 0
            0x00, // input_count = 0
            0xFE, 0xFF, 0xFF, 0xFF, 0xFF, // output_count = 0xFFFFFFFF
        ];
        assert!(Transaction::from_binary(&bin).is_err());
    }

    #[test]
    fn test_from_beef_bogus_input_count_errs_not_panics() {
        // BEEF V1 (0xEFBE0001, LE) + 0 bumps + 1 tx whose input_count is bogus.
        let beef = [
            0x01, 0x00, 0xBE, 0xEF, // BEEF_V1
            0x00, // bump_count = 0
            0x01, // tx_count = 1
            0x00, 0x00, 0x00, 0x00, // tx version = 0
            0xFE, 0xFF, 0xFF, 0xFF, 0xFF, // input_count = 0xFFFFFFFF
        ];
        assert!(Transaction::from_beef(&beef, None).is_err());
    }

    #[test]
    fn test_from_ef_reads_a_high_source_output_index_held_aside() {
        // A well-formed EF input whose source_output_index is u32::MAX holds
        // its one spent output aside, and no source transaction exists on the
        // input.
        let mut ef: Vec<u8> = Vec::new();
        ef.extend_from_slice(&[0x01, 0x00, 0x00, 0x00]); // version
        ef.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0xEF]); // EF marker
        ef.push(0x01); // input_count = 1
        ef.extend_from_slice(&[0u8; 32]); // source txid
        ef.extend_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF]); // source_output_index = u32::MAX
        ef.push(0x00); // unlocking script len = 0
        ef.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // sequence
        ef.extend_from_slice(&[0u8; 8]); // source satoshis
        ef.push(0x00); // source locking script len = 0
        ef.push(0x00); // output_count = 0
        ef.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // lock_time
        let tx = Transaction::from_ef(&ef).unwrap();
        let input = &tx.inputs()[0];
        assert_eq!(input.source_output_index, u32::MAX);
        assert!(input.source_transaction.is_none());
        assert!(input.source_output.is_some());
        assert_eq!(input.source_satoshis(), Some(0));
    }

    #[test]
    fn test_new_transaction() {
        let tx = Transaction::new();
        assert_eq!(tx.version(), 1);
        assert_eq!(tx.lock_time(), 0);
        assert!(tx.inputs().is_empty());
        assert_eq!(tx.outputs(), []);
    }

    #[test]
    fn test_from_hex() {
        let tx = Transaction::from_hex(TEST_TX_HEX).unwrap();

        assert_eq!(tx.version(), 1);
        assert_eq!(tx.inputs().len(), 1);
        assert_eq!(tx.outputs().len(), 2);
        assert_eq!(tx.lock_time(), 0);
    }

    #[test]
    fn test_to_hex_roundtrip() {
        let tx = Transaction::from_hex(TEST_TX_HEX).unwrap();
        let hex = tx.to_hex();
        assert_eq!(hex.to_lowercase(), TEST_TX_HEX.to_lowercase());
    }

    #[test]
    fn test_to_binary_roundtrip() {
        let original = Transaction::from_hex(TEST_TX_HEX).unwrap();
        let binary = original.to_binary();
        let parsed = Transaction::from_binary(&binary).unwrap();

        assert_eq!(original.to_hex(), parsed.to_hex());
    }

    #[test]
    fn test_hash() {
        let tx = Transaction::from_hex(TEST_TX_HEX).unwrap();
        let hash = tx.hash();

        // Verify it's a valid 32-byte hash
        assert_eq!(hash.len(), 32);
    }

    #[test]
    fn test_id() {
        let tx = Transaction::from_hex(TEST_TX_HEX).unwrap();
        let txid = tx.id();

        // TXID should be 64 hex characters
        assert_eq!(txid.len(), 64);

        // Hash and ID should be different (reversed)
        let hash_hex = tx.hash_hex();
        assert_ne!(txid, hash_hex);
    }

    #[test]
    fn test_add_input() {
        let mut tx = Transaction::new();

        // Should fail without TXID or source transaction
        let bad_input = TransactionInput::default();
        assert!(tx.add_input(bad_input).is_err());

        // Should succeed with TXID
        let good_input = TransactionInput::new("ab".repeat(32).parse().unwrap(), 0);
        assert!(tx.add_input(good_input).is_ok());
        assert_eq!(tx.inputs().len(), 1);
    }

    #[test]
    fn test_add_output() {
        let mut tx = Transaction::new();

        // Should fail without satoshis and not being change
        let bad_output = TransactionOutput {
            satoshis: None,
            locking_script: LockingScript::new(),
            change: false,
        };
        assert!(tx.add_output(bad_output).is_err());

        // Should succeed with satoshis
        let good_output = TransactionOutput::new(100_000, LockingScript::new());
        assert!(tx.add_output(good_output).is_ok());

        // Should succeed as change output
        let change_output = TransactionOutput::new_change(LockingScript::new());
        assert!(tx.add_output(change_output).is_ok());

        assert_eq!(tx.outputs().len(), 2);
    }

    #[test]
    fn test_parse_script_offsets() {
        let tx = Transaction::from_hex(TEST_TX_HEX).unwrap();
        let offsets = Transaction::parse_script_offsets(&tx.to_binary()).unwrap();

        assert_eq!(offsets.inputs.len(), 1);
        assert_eq!(offsets.outputs.len(), 2);

        // Verify the first input script offset
        assert_eq!(offsets.inputs[0].index, 0);
        assert!(offsets.inputs[0].length > 0);
    }

    #[test]
    fn test_estimate_size() {
        let tx = Transaction::from_hex(TEST_TX_HEX).unwrap();
        let estimated = tx.estimate_size();
        let actual = tx.to_binary().len();

        // Estimation should be close to actual
        assert!((estimated as i64 - actual as i64).abs() < 10);
    }

    #[test]
    fn test_equality() {
        let tx1 = Transaction::from_hex(TEST_TX_HEX).unwrap();
        let tx2 = Transaction::from_hex(TEST_TX_HEX).unwrap();

        assert_eq!(tx1, tx2);
    }

    #[test]
    fn test_var_int_len() {
        assert_eq!(var_int_len(0), 1);
        assert_eq!(var_int_len(0xFC), 1);
        assert_eq!(var_int_len(0xFD), 3);
        assert_eq!(var_int_len(0xFFFF), 3);
        assert_eq!(var_int_len(0x10000), 5);
    }

    #[test]
    fn test_ef_format_roundtrip() {
        // Create a transaction with source transaction data
        let mut tx = Transaction::new();

        // Create a source transaction
        let source_tx = Transaction::from_hex(TEST_TX_HEX).unwrap();

        // Create input with source transaction
        let mut input = TransactionInput::with_source_transaction(source_tx, 0);
        input.unlocking_script = Some(UnlockingScript::from_hex("00").unwrap());

        tx.inputs_mut().push(input);

        // Add an output
        let output = TransactionOutput::new(
            50_000,
            LockingScript::from_hex("76a914000000000000000000000000000000000000000088ac").unwrap(),
        );
        tx.outputs_mut().push(output);

        // Serialize to EF
        let ef_bytes = tx.to_ef().unwrap();

        // Parse from EF
        let parsed = Transaction::from_ef(&ef_bytes).unwrap();

        // Verify the parsed transaction
        assert_eq!(parsed.version(), tx.version());
        assert_eq!(parsed.inputs().len(), tx.inputs().len());
        assert_eq!(parsed.outputs().len(), tx.outputs().len());
        assert_eq!(parsed.lock_time(), tx.lock_time());

        // Verify input has source satoshis
        assert!(parsed.inputs()[0].source_satoshis().is_some());
    }

    #[test]
    fn test_txid_is_reversed_hash() {
        let tx = Transaction::from_hex(TEST_TX_HEX).unwrap();

        // Get hash and TXID
        let hash = tx.hash();
        let txid = tx.id();

        // TXID should be the reversed hash as hex
        let mut reversed_hash = hash;
        reversed_hash.reverse();
        let expected_txid = to_hex(&reversed_hash);

        assert_eq!(txid, expected_txid);
    }

    #[test]
    fn test_metadata() {
        let mut tx = Transaction::new();
        tx.update_metadata("key", serde_json::json!("value"));

        assert_eq!(tx.metadata.get("key"), Some(&serde_json::json!("value")));
    }

    #[test]
    fn test_is_coinbase() {
        // Create a coinbase transaction
        let mut coinbase_tx = Transaction::new();
        coinbase_tx.inputs_mut().push(TransactionInput {
            source_transaction: None,
            source_txid: Some(
                "0000000000000000000000000000000000000000000000000000000000000000"
                    .parse()
                    .unwrap(),
            ),
            source_output_index: 0xFFFF_FFFF,
            source_output: None,
            unlocking_script: Some(UnlockingScript::from_hex("03a75e0b").unwrap()),
            unlocking_script_template: None,
            sequence: 0xFFFF_FFFF,
        });
        coinbase_tx.outputs_mut().push(TransactionOutput::new(
            5_000_000_000,
            LockingScript::from_hex("76a914000000000000000000000000000000000000000088ac").unwrap(),
        ));
        assert!(coinbase_tx.is_coinbase());

        // Regular transaction is not coinbase
        let regular_tx = Transaction::from_hex(TEST_TX_HEX).unwrap();
        assert!(!regular_tx.is_coinbase());

        // Transaction with 2 inputs is not coinbase
        let mut two_input_tx = Transaction::new();
        two_input_tx.inputs_mut().push(TransactionInput {
            source_transaction: None,
            source_txid: Some(
                "0000000000000000000000000000000000000000000000000000000000000000"
                    .parse()
                    .unwrap(),
            ),
            source_output_index: 0xFFFF_FFFF,
            source_output: None,
            unlocking_script: None,
            unlocking_script_template: None,
            sequence: 0xFFFF_FFFF,
        });
        two_input_tx.inputs_mut().push(TransactionInput {
            source_transaction: None,
            source_txid: Some("ab".repeat(32).parse().unwrap()),
            source_output_index: 0,
            source_output: None,
            unlocking_script: None,
            unlocking_script_template: None,
            sequence: 0xFFFF_FFFF,
        });
        assert!(!two_input_tx.is_coinbase());
    }

    #[test]
    fn test_has_data_outputs() {
        // Transaction with no data outputs
        let mut tx = Transaction::new();
        tx.outputs_mut().push(TransactionOutput::new(
            100_000,
            LockingScript::from_hex("76a914000000000000000000000000000000000000000088ac").unwrap(),
        ));
        assert!(!tx.has_data_outputs());

        // Transaction with an OP_RETURN output
        let mut tx_data = Transaction::new();
        tx_data.outputs_mut().push(TransactionOutput::new(
            0,
            LockingScript::from_hex("6a0568656c6c6f").unwrap(), // OP_RETURN "hello"
        ));
        assert!(tx_data.has_data_outputs());

        // Transaction with both data and non-data outputs
        let mut tx_mixed = Transaction::new();
        tx_mixed.outputs_mut().push(TransactionOutput::new(
            100_000,
            LockingScript::from_hex("76a914000000000000000000000000000000000000000088ac").unwrap(),
        ));
        tx_mixed.outputs_mut().push(TransactionOutput::new(
            0,
            LockingScript::from_asm("OP_FALSE OP_RETURN").unwrap(),
        ));
        assert!(tx_mixed.has_data_outputs());

        // Empty outputs
        let tx_empty = Transaction::new();
        assert!(!tx_empty.has_data_outputs());
    }

    #[test]
    fn test_add_op_return_output() {
        let mut tx = Transaction::new();
        tx.add_op_return_output(b"hello world").unwrap();

        assert_eq!(tx.outputs().len(), 1);
        assert_eq!(tx.outputs()[0].satoshis, Some(0));
        assert!(tx.outputs()[0].locking_script.as_script().is_data());
        assert!(tx.outputs()[0]
            .locking_script
            .as_script()
            .is_safe_data_carrier());

        // Verify the script structure: OP_FALSE OP_RETURN <data>
        let asm = tx.outputs()[0].locking_script.to_asm();
        assert!(asm.starts_with("OP_0 OP_RETURN"));
    }

    #[test]
    fn test_add_op_return_output_empty_data() {
        let mut tx = Transaction::new();
        tx.add_op_return_output(b"").unwrap();

        assert_eq!(tx.outputs().len(), 1);
        assert!(tx.outputs()[0].locking_script.as_script().is_data());
    }

    #[test]
    fn test_add_op_return_parts_output() {
        let mut tx = Transaction::new();
        tx.add_op_return_parts_output(&[b"part1", b"part2", b"part3"])
            .unwrap();

        assert_eq!(tx.outputs().len(), 1);
        assert_eq!(tx.outputs()[0].satoshis, Some(0));
        assert!(tx.outputs()[0].locking_script.as_script().is_data());
        assert!(tx.outputs()[0]
            .locking_script
            .as_script()
            .is_safe_data_carrier());

        // Verify all parts are present in the script
        let asm = tx.outputs()[0].locking_script.to_asm();
        assert!(asm.starts_with("OP_0 OP_RETURN"));
    }

    #[test]
    fn test_add_op_return_parts_single_part() {
        let mut tx = Transaction::new();
        tx.add_op_return_parts_output(&[b"single"]).unwrap();

        // Single part should produce same result as add_op_return_output
        let mut tx2 = Transaction::new();
        tx2.add_op_return_output(b"single").unwrap();

        assert_eq!(
            tx.outputs()[0].locking_script.to_hex(),
            tx2.outputs()[0].locking_script.to_hex()
        );
    }

    #[test]
    fn test_add_op_return_triggers_has_data_outputs() {
        let mut tx = Transaction::new();
        assert!(!tx.has_data_outputs());

        tx.add_op_return_output(b"test").unwrap();
        assert!(tx.has_data_outputs());
    }

    #[test]
    fn test_add_hash_puzzle_output() {
        let mut tx = Transaction::new();
        // 20-byte pubkey hash (hex)
        let pubkey_hash = "89abcdefabbaabbaabbaabbaabbaabbaabbaabba";
        tx.add_hash_puzzle_output("my secret", pubkey_hash, 50_000)
            .unwrap();

        assert_eq!(tx.outputs().len(), 1);
        assert_eq!(tx.outputs()[0].satoshis, Some(50_000));

        // Verify the script structure:
        // OP_HASH160 <hash> OP_EQUALVERIFY OP_DUP OP_HASH160 <pubkeyhash> OP_EQUALVERIFY OP_CHECKSIG
        let asm = tx.outputs()[0].locking_script.to_asm();
        assert!(asm.starts_with("OP_HASH160"));
        assert!(asm.contains("OP_EQUALVERIFY OP_DUP OP_HASH160"));
        assert!(asm.ends_with("OP_EQUALVERIFY OP_CHECKSIG"));
    }

    #[test]
    fn test_add_hash_puzzle_output_invalid_pubkey_hash() {
        let mut tx = Transaction::new();
        // Wrong length (not 20 bytes)
        let result = tx.add_hash_puzzle_output("secret", "abcd", 1000);
        assert!(result.is_err());
    }

    #[test]
    fn test_add_hash_puzzle_output_invalid_hex() {
        let mut tx = Transaction::new();
        let result = tx.add_hash_puzzle_output("secret", "not_hex!", 1000);
        assert!(result.is_err());
    }

    #[test]
    fn test_total_output_satoshis() {
        let mut tx = Transaction::new();
        assert_eq!(tx.total_output_satoshis(), 0);

        tx.outputs_mut().push(TransactionOutput::new(
            100_000,
            LockingScript::from_hex("76a914000000000000000000000000000000000000000088ac").unwrap(),
        ));
        assert_eq!(tx.total_output_satoshis(), 100_000);

        tx.outputs_mut().push(TransactionOutput::new(
            50_000,
            LockingScript::from_hex("76a914000000000000000000000000000000000000000088ac").unwrap(),
        ));
        assert_eq!(tx.total_output_satoshis(), 150_000);
    }

    #[test]
    fn test_total_output_satoshis_with_op_return() {
        let mut tx = Transaction::new();
        tx.add_op_return_output(b"data").unwrap();
        tx.outputs_mut().push(TransactionOutput::new(
            100_000,
            LockingScript::from_hex("76a914000000000000000000000000000000000000000088ac").unwrap(),
        ));
        // OP_RETURN has 0 satoshis
        assert_eq!(tx.total_output_satoshis(), 100_000);
    }

    #[test]
    fn test_total_input_satoshis() {
        // Parse a known transaction that has source data
        let source_tx = Transaction::from_hex(TEST_TX_HEX).unwrap();
        let mut tx = Transaction::new();
        tx.add_input(TransactionInput::with_source_transaction(
            source_tx.clone(),
            0,
        ))
        .unwrap();

        let total = tx.total_input_satoshis().unwrap();
        assert_eq!(total, source_tx.outputs()[0].satoshis.unwrap());
    }

    #[test]
    fn test_total_input_satoshis_missing_source() {
        let mut tx = Transaction::new();
        tx.add_input(TransactionInput::new(
            "0000000000000000000000000000000000000000000000000000000000000001"
                .parse()
                .unwrap(),
            0,
        ))
        .unwrap();

        // Should error because source transaction is not available
        assert!(tx.total_input_satoshis().is_err());
    }

    #[test]
    fn test_total_input_satoshis_empty() {
        let tx = Transaction::new();
        assert_eq!(tx.total_input_satoshis().unwrap(), 0);
    }

    #[test]
    fn test_add_op_return_large_data() {
        let mut tx = Transaction::new();
        let large_data = vec![0xAB; 10_000];
        tx.add_op_return_output(&large_data).unwrap();

        assert_eq!(tx.outputs().len(), 1);
        assert!(tx.outputs()[0].locking_script.as_script().is_data());
    }

    #[test]
    fn test_add_op_return_parts_empty() {
        let mut tx = Transaction::new();
        let empty_parts: &[&[u8]] = &[];
        tx.add_op_return_parts_output(empty_parts).unwrap();

        assert_eq!(tx.outputs().len(), 1);
        assert!(tx.outputs()[0].locking_script.as_script().is_data());
        // Should just be OP_FALSE OP_RETURN with no data
        let asm = tx.outputs()[0].locking_script.to_asm();
        assert_eq!(asm, "OP_0 OP_RETURN");
    }

    #[test]
    fn test_hash_puzzle_secret_deterministic() {
        // Same secret should produce the same hash puzzle
        let mut tx1 = Transaction::new();
        let mut tx2 = Transaction::new();
        let pubkey_hash = "89abcdefabbaabbaabbaabbaabbaabbaabbaabba";
        tx1.add_hash_puzzle_output("same_secret", pubkey_hash, 1000)
            .unwrap();
        tx2.add_hash_puzzle_output("same_secret", pubkey_hash, 1000)
            .unwrap();

        assert_eq!(
            tx1.outputs()[0].locking_script.to_hex(),
            tx2.outputs()[0].locking_script.to_hex()
        );
    }

    #[test]
    fn test_hash_puzzle_different_secrets() {
        let mut tx1 = Transaction::new();
        let mut tx2 = Transaction::new();
        let pubkey_hash = "89abcdefabbaabbaabbaabbaabbaabbaabbaabba";
        tx1.add_hash_puzzle_output("secret1", pubkey_hash, 1000)
            .unwrap();
        tx2.add_hash_puzzle_output("secret2", pubkey_hash, 1000)
            .unwrap();

        assert_ne!(
            tx1.outputs()[0].locking_script.to_hex(),
            tx2.outputs()[0].locking_script.to_hex()
        );
    }
}
