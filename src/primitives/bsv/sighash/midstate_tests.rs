//! Unit tests of the transaction parser, the constants and the three BIP-143 midstate functions.
#![cfg(test)]

use super::*;

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_simple_transaction() {
        // A simple 1-input, 1-output transaction
        let raw = hex::decode(
            "01000000\
             01\
             0000000000000000000000000000000000000000000000000000000000000000\
             ffffffff\
             00\
             ffffffff\
             01\
             0000000000000000\
             00\
             00000000",
        )
        .unwrap();

        let tx = parse_transaction(&raw).unwrap();
        assert_eq!(tx.version, 1);
        assert_eq!(tx.inputs.len(), 1);
        assert_eq!(tx.outputs.len(), 1);
        assert_eq!(tx.locktime, 0);
        assert_eq!(tx.inputs[0].output_index, 0xffff_ffff); // Coinbase marker
        assert_eq!(tx.inputs[0].sequence, 0xffff_ffff);
    }

    #[test]
    fn test_sighash_constants() {
        assert_eq!(SIGHASH_ALL, 0x01);
        assert_eq!(SIGHASH_NONE, 0x02);
        assert_eq!(SIGHASH_SINGLE, 0x03);
        assert_eq!(SIGHASH_FORKID, 0x40);
        assert_eq!(SIGHASH_ANYONECANPAY, 0x80);
    }

    #[test]
    fn test_base_type_extraction() {
        // Test that base type extraction works correctly
        assert_eq!(SIGHASH_ALL & SIGHASH_BASE_MASK, SIGHASH_ALL);
        assert_eq!(
            (SIGHASH_ALL | SIGHASH_FORKID) & SIGHASH_BASE_MASK,
            SIGHASH_ALL
        );
        assert_eq!(
            (SIGHASH_SINGLE | SIGHASH_ANYONECANPAY | SIGHASH_FORKID) & SIGHASH_BASE_MASK,
            SIGHASH_SINGLE
        );
    }

    #[test]
    fn test_hash_prevouts_anyonecanpay() {
        let inputs = vec![TxInput {
            txid: [1u8; 32],
            output_index: 0,
            script: vec![],
            sequence: 0xffff_ffff,
        }];

        // With ANYONECANPAY, should return zeros
        let hash = compute_hash_prevouts(&inputs, SIGHASH_ALL | SIGHASH_ANYONECANPAY);
        assert_eq!(hash, [0u8; 32]);

        // Without ANYONECANPAY, should return actual hash
        let hash = compute_hash_prevouts(&inputs, SIGHASH_ALL);
        assert_ne!(hash, [0u8; 32]);
    }

    #[test]
    fn test_hash_sequence_conditions() {
        let inputs = vec![TxInput {
            txid: [1u8; 32],
            output_index: 0,
            script: vec![],
            sequence: 0xffff_ffff,
        }];

        // ANYONECANPAY: zeros
        let hash = compute_hash_sequence(&inputs, SIGHASH_ALL | SIGHASH_ANYONECANPAY);
        assert_eq!(hash, [0u8; 32]);

        // SINGLE: zeros
        let hash = compute_hash_sequence(&inputs, SIGHASH_SINGLE);
        assert_eq!(hash, [0u8; 32]);

        // NONE: zeros
        let hash = compute_hash_sequence(&inputs, SIGHASH_NONE);
        assert_eq!(hash, [0u8; 32]);

        // ALL: actual hash
        let hash = compute_hash_sequence(&inputs, SIGHASH_ALL);
        assert_ne!(hash, [0u8; 32]);
    }

    #[test]
    fn test_hash_outputs_all() {
        let outputs = vec![
            TxOutput {
                satoshis: 1000,
                script: vec![0x76, 0xa9],
            },
            TxOutput {
                satoshis: 2000,
                script: vec![0x76, 0xa9, 0x14],
            },
        ];

        // ALL: hash all outputs
        let hash = compute_hash_outputs(&outputs, 0, SIGHASH_ALL);
        assert_ne!(hash, [0u8; 32]);
    }

    #[test]
    fn test_hash_outputs_single() {
        let outputs = vec![
            TxOutput {
                satoshis: 1000,
                script: vec![0x76, 0xa9],
            },
            TxOutput {
                satoshis: 2000,
                script: vec![0x76, 0xa9, 0x14],
            },
        ];

        // SINGLE with valid index
        let hash = compute_hash_outputs(&outputs, 0, SIGHASH_SINGLE);
        assert_ne!(hash, [0u8; 32]);

        // SINGLE with out-of-range index
        let hash = compute_hash_outputs(&outputs, 5, SIGHASH_SINGLE);
        assert_eq!(hash, [0u8; 32]);
    }

    #[test]
    fn test_hash_outputs_none() {
        let outputs = vec![TxOutput {
            satoshis: 1000,
            script: vec![0x76, 0xa9],
        }];

        // NONE: zeros
        let hash = compute_hash_outputs(&outputs, 0, SIGHASH_NONE);
        assert_eq!(hash, [0u8; 32]);
    }

    /// Each midstate writer reserves the bytes it writes and no more, for
    /// every arm a scope reaches it by: `hashPrevouts` (every scope without
    /// ANYONECANPAY), `hashSequence` (ALL without it), `hashOutputs` over
    /// every output (ALL) or the signed input's alone (SINGLE in range); NONE
    /// and SINGLE past the outputs write none. Scripts at each width of the
    /// length prefix: 0, 252, 253, 65,535 and 65,536 bytes.
    #[test]
    fn each_midstate_writer_reserves_what_it_writes_514() {
        let outputs: Vec<TxOutput> = [0usize, 252, 253, 65_535, 65_536]
            .iter()
            .map(|&len| TxOutput {
                satoshis: len as u64,
                script: vec![0x51; len],
            })
            .collect();
        for n in [0usize, 1, 3, 300] {
            let inputs: Vec<TxInput> = (0..n)
                .map(|i| TxInput {
                    txid: [i as u8; 32],
                    output_index: i as u32,
                    script: vec![0; i % 7],
                    sequence: i as u32,
                })
                .collect();
            for writer in [prevouts_bytes(&inputs), sequence_bytes(&inputs)] {
                assert_eq!(
                    writer.as_bytes().len(),
                    writer.into_bytes().capacity(),
                    "{n} inputs"
                );
            }
        }
        let mut arms: Vec<&[TxOutput]> = vec![&outputs, &outputs[..0]];
        arms.extend(outputs.iter().map(std::slice::from_ref));
        for arm in arms {
            let written = outputs_bytes(arm).into_bytes();
            assert_eq!(written.len(), written.capacity(), "{} outputs", arm.len());
        }
    }

    /// A length past `usize` or past `isize::MAX` reserves nothing, and so
    /// cannot panic; any other is reserved whole.
    #[test]
    fn a_length_no_buffer_can_hold_reserves_nothing_514() {
        assert_eq!(sized_writer(None).into_bytes().capacity(), 0);
        let past = isize::MAX.unsigned_abs() + 1;
        assert_eq!(sized_writer(Some(past)).into_bytes().capacity(), 0);
        assert_eq!(sized_writer(Some(usize::MAX)).into_bytes().capacity(), 0);
        assert_eq!(sized_writer(Some(41)).into_bytes().capacity(), 41);
        assert_eq!(
            output_len(&TxOutput {
                satoshis: 0,
                script: vec![0; 65_536],
            }),
            Some(65_536 + 8 + 5)
        );
    }

    /// Each midstate writer writes exactly the bytes its hash reads, into a
    /// buffer reserved at their length and no more: the outpoints (each
    /// txid, then its index little-endian), the sequences (little-endian)
    /// and the outputs (the value little-endian, the script's length prefix,
    /// the script), each written out here byte by byte. A writer that writes
    /// nothing holds its capacity to its length too, so the length is held
    /// to the bytes as well (#514).
    #[test]
    fn each_midstate_writer_writes_its_bytes_at_their_length_514() {
        let inputs = [
            TxInput {
                txid: [0x11; 32],
                output_index: 0x0403_0201,
                script: Vec::new(),
                sequence: 0xfeff_fffd,
            },
            TxInput {
                txid: [0x22; 32],
                output_index: 7,
                script: vec![0x51],
                sequence: 1,
            },
        ];
        let outputs = [
            TxOutput {
                satoshis: 0x0102,
                script: Vec::new(),
            },
            TxOutput {
                satoshis: 5,
                script: vec![0x6a; 253],
            },
        ];
        let mut prevouts = vec![0x11; 32];
        prevouts.extend([1, 2, 3, 4]);
        prevouts.extend([0x22; 32]);
        prevouts.extend([7, 0, 0, 0]);
        let sequences = vec![0xfd, 0xff, 0xff, 0xfe, 1, 0, 0, 0];
        let mut written = vec![2, 1, 0, 0, 0, 0, 0, 0, 0];
        written.extend([5, 0, 0, 0, 0, 0, 0, 0, 0xfd, 0xfd, 0]);
        written.extend([0x6a; 253]);
        let cases = [
            ("prevouts", prevouts_bytes(&inputs), prevouts, 72),
            ("sequences", sequence_bytes(&inputs), sequences, 8),
            ("outputs", outputs_bytes(&outputs), written, 273),
        ];
        for (what, writer, want, len) in cases {
            let got = writer.into_bytes();
            assert_eq!((got.len(), got.capacity()), (len, len), "{what}");
            assert_eq!(got, want, "{what}");
        }
    }
}
