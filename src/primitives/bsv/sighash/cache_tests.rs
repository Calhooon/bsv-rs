//! Unit tests of [`SighashCache`] and [`TxSighashCache`]: every scope class against the free functions, and the work reservation.
#![cfg(test)]

use super::super::dispatch::{output_size, SIGHASH_ONE};
use super::super::*;

#[cfg(test)]
mod tests {
    use super::*;

    /// The streaming original digest (`compute_sighash_original_for_signing`,
    /// which hashes the preimage as it is written) equals the double SHA-256 of
    /// the materialised preimage (`build_sighash_preimage_original`) byte for
    /// byte, for every scope class, input and subscript. This guards the two
    /// `PreimageSink` impls (the `Writer` and the `Sha256d`) against any
    /// divergence between them.
    #[test]
    fn the_streamed_original_digest_equals_the_materialised_one() {
        let tx = cache_test_tx(3, 3);
        let subscripts: [&[u8]; 4] = [
            &[0x51],
            &[0xab, 0x51, 0xab, 0x52],       // code separators
            &[0x51, 0x01, 0xaa, 0x52],       // a push
            &[0x51, 0x4e, 1, 0, 0, 0, 0xaa], // a PUSHDATA4
        ];
        let scopes = [
            SIGHASH_ALL,
            SIGHASH_NONE,
            SIGHASH_SINGLE,
            SIGHASH_ALL | SIGHASH_ANYONECANPAY,
            SIGHASH_NONE | SIGHASH_ANYONECANPAY,
            SIGHASH_SINGLE | SIGHASH_ANYONECANPAY,
            // The original digest is the dispatch target without FORKID, and
            // with the CHRONICLE bit even when FORKID is present.
            SIGHASH_ALL | SIGHASH_CHRONICLE,
            SIGHASH_ALL | SIGHASH_FORKID | SIGHASH_CHRONICLE,
        ];
        for &scope in &scopes {
            for subscript in subscripts {
                for input_index in 0..tx.inputs.len() {
                    let params = SighashParams {
                        version: tx.version,
                        inputs: &tx.inputs,
                        outputs: &tx.outputs,
                        locktime: tx.locktime,
                        input_index,
                        subscript,
                        satoshis: 1,
                        scope,
                    };
                    let streamed = compute_sighash_original_for_signing(&params);
                    // The two `one` cases return the constant without a preimage.
                    let base = scope & 0x1f;
                    let is_one = input_index >= tx.inputs.len()
                        || (base == SIGHASH_SINGLE && input_index >= tx.outputs.len());
                    let expected = if is_one {
                        SIGHASH_ONE
                    } else {
                        sha256d(&build_sighash_preimage_original(&params))
                    };
                    assert_eq!(
                        streamed, expected,
                        "scope {scope:#x} subscript {subscript:02x?} input {input_index}"
                    );
                }
            }
        }
    }

    // ========================================================================
    // SighashCache byte-equality tests (mirrors the native-engine-poc spike's
    // scope-class tests): the cached path must be byte-identical to fresh
    // per-call computation for EVERY scope class and every input.
    // ========================================================================

    /// Deterministic little tx builder: `n_in` inputs, `n_out` outputs.
    fn cache_test_tx(n_in: usize, n_out: usize) -> RawTransaction {
        let inputs = (0..n_in)
            .map(|i| {
                let mut txid = [0u8; 32];
                txid[0] = i as u8;
                txid[31] = 0xaa;
                TxInput {
                    txid,
                    output_index: i as u32,
                    script: vec![],
                    sequence: 0xffff_ffff - i as u32,
                }
            })
            .collect();
        let outputs = (0..n_out)
            .map(|i| {
                let mut script = vec![0x76, 0xa9, 0x14];
                script.extend((0..20).map(|j| (i + j) as u8));
                script.extend([0x88, 0xac]);
                TxOutput {
                    satoshis: 1000 + i as u64,
                    script,
                }
            })
            .collect();
        RawTransaction {
            version: 1,
            inputs,
            outputs,
            locktime: 17,
        }
    }

    const CACHE_TEST_LOCK: [u8; 25] = [
        0x76, 0xa9, 0x14, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 0x88, 0xac,
    ];

    /// The owned, shared cache of the spend path (bsv-low #591): for every
    /// scope byte and every input of one transaction, interleaved on one
    /// cache, the digest equals 0.4.3's dispatched free function over the
    /// whole input list, the original digest's `one` cases included (an
    /// in-range SINGLE past the outputs).
    #[test]
    fn tx_sighash_cache_equals_the_dispatched_free_function_every_scope_byte() {
        let tx = cache_test_tx(7, 3);
        let shared = TxSighashCache::new(
            tx.version,
            tx.inputs.clone(),
            tx.outputs.clone(),
            tx.locktime,
        );
        for i in 0..tx.inputs.len() {
            for scope in 0u32..=0xff {
                let expected = compute_sighash_dispatched_for_signing(&SighashParams {
                    version: tx.version,
                    inputs: &tx.inputs,
                    outputs: &tx.outputs,
                    locktime: tx.locktime,
                    input_index: i,
                    subscript: &CACHE_TEST_LOCK,
                    satoshis: 500 + i as u64,
                    scope,
                });
                let got = shared.sighash_dispatched_for_signing(
                    i,
                    &CACHE_TEST_LOCK,
                    500 + i as u64,
                    scope,
                );
                assert_eq!(got, expected, "input {i}, scope {scope:#04x}");
            }
        }
        // The original digest past the inputs is `one`, as the free
        // function's.
        assert_eq!(
            shared.sighash_dispatched_for_signing(7, &CACHE_TEST_LOCK, 1, SIGHASH_ALL),
            SIGHASH_ONE
        );
        // The BIP-143 digest past the inputs is the same out-of-range
        // sentinel, and equals the free function's there: no input to index.
        assert_eq!(
            shared.sighash_dispatched_for_signing(
                7,
                &CACHE_TEST_LOCK,
                1,
                SIGHASH_ALL | SIGHASH_FORKID
            ),
            SIGHASH_ONE
        );
        assert_eq!(
            compute_sighash_dispatched_for_signing(&SighashParams {
                version: tx.version,
                inputs: &tx.inputs,
                outputs: &tx.outputs,
                locktime: tx.locktime,
                input_index: 7,
                subscript: &CACHE_TEST_LOCK,
                satoshis: 1,
                scope: SIGHASH_ALL | SIGHASH_FORKID,
            }),
            SIGHASH_ONE
        );
    }

    #[test]
    fn work_reservation_matches_serialized_hash_inputs_every_scope() {
        let tx = cache_test_tx(3, 2);
        // Separators in opcode position, in pushes, and truncated pushes.
        for code in [
            vec![0xab, 1, 0xab, 0x51],
            vec![0x4c],
            vec![0x4d, 2, 0, 7],
            vec![],
        ] {
            for scope in 0..=255 {
                for index in 0..tx.inputs.len() {
                    let cache = TxSighashCache::new(
                        tx.version,
                        tx.inputs.clone(),
                        tx.outputs.clone(),
                        tx.locktime,
                    );
                    let params = SighashParams {
                        version: tx.version,
                        inputs: &tx.inputs,
                        outputs: &tx.outputs,
                        locktime: tx.locktime,
                        input_index: index,
                        subscript: &code,
                        satoshis: 1,
                        scope,
                    };
                    let original = scope & SIGHASH_FORKID == 0 || scope & SIGHASH_CHRONICLE != 0;
                    let base = scope & SIGHASH_BASE_MASK;
                    let preimage = if original {
                        if base == SIGHASH_SINGLE && index >= tx.outputs.len() {
                            0
                        } else {
                            build_sighash_preimage_original(&params).len() as u64 + 32
                        }
                    } else {
                        build_sighash_preimage(&params).len() as u64 + 32
                    };
                    let mut expected = preimage;
                    if !original {
                        if scope & SIGHASH_ANYONECANPAY == 0 {
                            expected += tx.inputs.len() as u64 * 36 + 32;
                            if base != SIGHASH_NONE && base != SIGHASH_SINGLE {
                                expected += tx.inputs.len() as u64 * 4 + 32;
                            }
                        }
                        if base != SIGHASH_NONE && base != SIGHASH_SINGLE {
                            expected += tx.outputs.iter().map(output_size).sum::<u64>() + 32;
                        } else if base == SIGHASH_SINGLE && index < tx.outputs.len() {
                            expected += output_size(&tx.outputs[index]) + 32;
                        }
                    }
                    assert_eq!(
                        cache.hashing_work(index, &code, scope, 0).0,
                        expected,
                        "cold {scope:#x} {index}"
                    );
                    cache.sighash_dispatched_for_signing(index, &code, 1, scope);
                    let warm = if !original && base == SIGHASH_SINGLE && index < tx.outputs.len() {
                        preimage + output_size(&tx.outputs[index]) + 32
                    } else {
                        preimage
                    };
                    assert_eq!(
                        cache.hashing_work(index, &code, scope, 0).0,
                        warm,
                        "warm {scope:#x} {index}"
                    );
                }
            }
        }
    }

    /// Every scope class (ALL/NONE/SINGLE × ANYONECANPAY, FORKID set, plus
    /// non-standard base values that behave as ALL), one shared cache across
    /// all inputs must equal the free function on every call.
    #[test]
    fn sighash_cache_preimage_equals_free_functions_all_scope_classes() {
        let tx = cache_test_tx(7, 3);
        let scopes = [
            SIGHASH_ALL | SIGHASH_FORKID,
            SIGHASH_NONE | SIGHASH_FORKID,
            SIGHASH_SINGLE | SIGHASH_FORKID,
            SIGHASH_ALL | SIGHASH_FORKID | SIGHASH_ANYONECANPAY,
            SIGHASH_NONE | SIGHASH_FORKID | SIGHASH_ANYONECANPAY,
            SIGHASH_SINGLE | SIGHASH_FORKID | SIGHASH_ANYONECANPAY,
            // non-standard base values behave as ALL in both paths
            0x04 | SIGHASH_FORKID,
            0x1f | SIGHASH_FORKID,
        ];
        for &scope in &scopes {
            let mut cache = SighashCache::new(&tx);
            for i in 0..tx.inputs.len() {
                let params = SighashParams {
                    version: tx.version,
                    inputs: &tx.inputs,
                    outputs: &tx.outputs,
                    locktime: tx.locktime,
                    input_index: i,
                    subscript: &CACHE_TEST_LOCK,
                    satoshis: 500 + i as u64,
                    scope,
                };
                let cached = cache
                    .preimage(i, &CACHE_TEST_LOCK, 500 + i as u64, scope)
                    .unwrap();
                assert_eq!(
                    cached,
                    build_sighash_preimage(&params),
                    "preimage: scope {scope:#x} input {i}"
                );
                assert_eq!(
                    cache
                        .sighash(i, &CACHE_TEST_LOCK, 500 + i as u64, scope)
                        .unwrap(),
                    compute_sighash(&params),
                    "sighash (display order): scope {scope:#x} input {i}"
                );
                assert_eq!(
                    cache
                        .sighash_for_signing(i, &CACHE_TEST_LOCK, 500 + i as u64, scope)
                        .unwrap(),
                    compute_sighash_for_signing(&params),
                    "sighash (signing order): scope {scope:#x} input {i}"
                );
            }
        }
    }

    /// Interleaving different scopes on ONE cache must be byte-identical to
    /// fresh per-call computation (cached values must never leak across scope
    /// classes).
    #[test]
    fn sighash_cache_mixed_scopes_on_one_cache() {
        let tx = cache_test_tx(6, 2);
        let scopes = [
            SIGHASH_ALL | SIGHASH_FORKID,
            SIGHASH_SINGLE | SIGHASH_FORKID,
            SIGHASH_NONE | SIGHASH_FORKID | SIGHASH_ANYONECANPAY,
            SIGHASH_ALL | SIGHASH_FORKID,
            SIGHASH_SINGLE | SIGHASH_FORKID | SIGHASH_ANYONECANPAY,
            SIGHASH_NONE | SIGHASH_FORKID,
        ];
        let mut cache = SighashCache::new(&tx);
        for (i, &scope) in scopes.iter().enumerate() {
            let cached = cache.preimage(i, &CACHE_TEST_LOCK, 42, scope).unwrap();
            let fresh = build_sighash_preimage(&SighashParams {
                version: tx.version,
                inputs: &tx.inputs,
                outputs: &tx.outputs,
                locktime: tx.locktime,
                input_index: i,
                subscript: &CACHE_TEST_LOCK,
                satoshis: 42,
                scope,
            });
            assert_eq!(cached, fresh, "input {i} scope {scope:#x}");
        }
    }

    /// SINGLE with `input_index` >= `outputs.len()` must hit the zeros branch,
    /// and still equal the free function exactly (the fund-loss family).
    #[test]
    fn sighash_cache_single_out_of_range_zeros() {
        let tx = cache_test_tx(5, 2);
        let scope = SIGHASH_SINGLE | SIGHASH_FORKID;
        let mut cache = SighashCache::new(&tx);
        for i in 2..5 {
            let cached = cache.preimage(i, &CACHE_TEST_LOCK, 42, scope).unwrap();
            let fresh = build_sighash_preimage(&SighashParams {
                version: tx.version,
                inputs: &tx.inputs,
                outputs: &tx.outputs,
                locktime: tx.locktime,
                input_index: i,
                subscript: &CACHE_TEST_LOCK,
                satoshis: 42,
                scope,
            });
            assert_eq!(cached, fresh, "input {i}");
            // zeros branch really taken (hashOutputs field)
            assert_eq!(&cached[cached.len() - 40..cached.len() - 8], &[0u8; 32]);
        }
    }

    /// `from_parts` and `new(&tx)` must be equivalent.
    #[test]
    fn sighash_cache_from_parts_equals_new() {
        let tx = cache_test_tx(3, 3);
        let scope = SIGHASH_ALL | SIGHASH_FORKID;
        let mut a = SighashCache::new(&tx);
        let mut b = SighashCache::from_parts(tx.version, &tx.inputs, &tx.outputs, tx.locktime);
        for i in 0..3 {
            assert_eq!(
                a.preimage(i, &CACHE_TEST_LOCK, 7, scope).unwrap(),
                b.preimage(i, &CACHE_TEST_LOCK, 7, scope).unwrap(),
            );
        }
    }

    /// Out-of-range input index is an error (not a panic) on the cache API.
    #[test]
    fn sighash_cache_input_index_out_of_range_errors() {
        let tx = cache_test_tx(2, 1);
        let mut cache = SighashCache::new(&tx);
        let scope = SIGHASH_ALL | SIGHASH_FORKID;
        assert!(cache.preimage(2, &CACHE_TEST_LOCK, 1, scope).is_err());
        assert!(cache.sighash(9, &CACHE_TEST_LOCK, 1, scope).is_err());
        assert!(cache
            .sighash_for_signing(2, &CACHE_TEST_LOCK, 1, scope)
            .is_err());
        // In-range still fine after the errors.
        assert!(cache.preimage(1, &CACHE_TEST_LOCK, 1, scope).is_ok());
    }

    /// The midstates really are cached: a second call in the same scope class
    /// must not recompute (observed via the cache fields).
    #[test]
    fn sighash_cache_midstates_computed_once() {
        let tx = cache_test_tx(4, 2);
        let mut cache = SighashCache::new(&tx);

        // ANYONECANPAY never populates the prevouts cache.
        cache
            .preimage(
                0,
                &CACHE_TEST_LOCK,
                1,
                SIGHASH_ALL | SIGHASH_FORKID | SIGHASH_ANYONECANPAY,
            )
            .unwrap();
        assert!(cache.hash_prevouts.is_none());
        assert!(cache.hash_sequence.is_none());

        // ALL populates all three midstates once.
        cache
            .preimage(0, &CACHE_TEST_LOCK, 1, SIGHASH_ALL | SIGHASH_FORKID)
            .unwrap();
        let prevouts = cache.hash_prevouts;
        let sequence = cache.hash_sequence;
        let outputs_all = cache.hash_outputs_all;
        assert!(prevouts.is_some() && sequence.is_some() && outputs_all.is_some());

        // Further calls reuse the same cached values.
        cache
            .preimage(3, &CACHE_TEST_LOCK, 1, SIGHASH_ALL | SIGHASH_FORKID)
            .unwrap();
        assert_eq!(cache.hash_prevouts, prevouts);
        assert_eq!(cache.hash_sequence, sequence);
        assert_eq!(cache.hash_outputs_all, outputs_all);

        // SINGLE caches per-index output hashes.
        cache
            .preimage(1, &CACHE_TEST_LOCK, 1, SIGHASH_SINGLE | SIGHASH_FORKID)
            .unwrap();
        assert!(cache.hash_outputs_single.contains_key(&1));
        // Out-of-range SINGLE (zeros) is not cached.
        cache
            .preimage(3, &CACHE_TEST_LOCK, 1, SIGHASH_SINGLE | SIGHASH_FORKID)
            .unwrap();
        assert!(!cache.hash_outputs_single.contains_key(&3));
    }

    /// A push whose data or its length bytes end the scriptCode is whole
    /// (`GetOp`, `script.h:164-195`): the original digest writes every byte of
    /// it, a whole push after earlier opcodes included.
    #[test]
    fn the_original_digest_writes_a_push_that_ends_the_script_code_whole() {
        let inputs = vec![TxInput {
            txid: [7u8; 32],
            output_index: 0,
            script: Vec::new(),
            sequence: 0xffff_ffff,
        }];
        let outputs = vec![TxOutput {
            satoshis: 1,
            script: vec![0x51],
        }];
        for subscript in [
            vec![0x51, 0x4c, 0x00],
            vec![0x51, 0x01, 0xaa],
            vec![0x51, 0x4e, 0, 0, 0, 0],
            vec![0x51, 0x51, 0x4d, 0, 0],
            vec![0x51, 0x51, 0x51, 0x4e, 1, 0, 0, 0, 0xaa],
        ] {
            let preimage = build_sighash_preimage_original(&SighashParams {
                version: 1,
                inputs: &inputs,
                outputs: &outputs,
                locktime: 0,
                input_index: 0,
                subscript: &subscript,
                satoshis: 1,
                scope: SIGHASH_ALL,
            });
            let mut written = vec![subscript.len() as u8];
            written.extend_from_slice(&subscript);
            written.extend_from_slice(&[0xff; 4]);
            assert!(
                preimage
                    .windows(written.len())
                    .any(|w| w == written.as_slice()),
                "scriptCode {subscript:02x?} not written whole"
            );
        }
    }

    /// The work reserved for the original digest counts the scriptCode's
    /// length prefix over the bytes written, separators removed: 60
    /// separators beside 200 other bytes are a one-byte prefix, where the
    /// script's own 260 bytes would take three.
    #[test]
    fn the_original_digest_reserves_the_prefix_of_the_script_code_written() {
        let tx = cache_test_tx(2, 2);
        let mut code = vec![0xab; 60];
        code.extend_from_slice(&[0x51; 200]);
        for scope in [
            SIGHASH_ALL,
            SIGHASH_NONE,
            SIGHASH_SINGLE | SIGHASH_ANYONECANPAY,
        ] {
            let cache = TxSighashCache::new(
                tx.version,
                tx.inputs.clone(),
                tx.outputs.clone(),
                tx.locktime,
            );
            let preimage = build_sighash_preimage_original(&SighashParams {
                version: tx.version,
                inputs: &tx.inputs,
                outputs: &tx.outputs,
                locktime: tx.locktime,
                input_index: 1,
                subscript: &code,
                satoshis: 1,
                scope,
            });
            assert_eq!(
                cache.hashing_work(1, &code, scope, 0).0,
                preimage.len() as u64 + 32,
                "scope {scope:#x}"
            );
        }
    }

    /// The original digest's preimage reserves the bytes its scope writes and
    /// no more, and they are the bytes the interpreter charges less the
    /// second hash's 32: under NONE no output is written and under SINGLE the
    /// outputs up to the signed input's, each but its own as the null output,
    /// so a large output past them is never reserved (one input, outputs of 0
    /// and 1,000,000 bytes: under `0x02`, `0x22`, `0x03` and `0x23` fewer
    /// than 70 bytes written, where every output was reserved, 1,000,114
    /// bytes). A scriptCode with separators and one cut short by a truncated
    /// push write fewer bytes than their length; those are not reserved
    /// either.
    #[test]
    fn the_original_preimage_reserves_what_its_scope_writes_514() {
        let inputs: Vec<TxInput> = (0..3u8)
            .map(|i| TxInput {
                txid: [i; 32],
                output_index: u32::from(i),
                script: vec![],
                sequence: 7 - u32::from(i),
            })
            .collect();
        let outputs = [
            TxOutput {
                satoshis: 1,
                script: vec![],
            },
            TxOutput {
                satoshis: 2,
                script: vec![0; 1_000_000],
            },
            TxOutput {
                satoshis: 3,
                script: vec![0x51; 300],
            },
        ];
        let mut separated = vec![0xab; 60];
        separated.extend_from_slice(&[0x51; 200]);
        // a PUSHDATA2 of 0x0200 bytes with 3 present: the walk stops short
        let truncated = vec![0x51, 0xab, 0x4d, 0x00, 0x02, 1, 2, 3];
        for (n_in, n_out) in [(1, 2), (3, 3), (2, 1)] {
            for code in [
                vec![],
                vec![0x51; 253],
                separated.clone(),
                truncated.clone(),
            ] {
                for base in [SIGHASH_NONE, SIGHASH_SINGLE, SIGHASH_ALL, 0, 4] {
                    for flags in [0, SIGHASH_ANYONECANPAY, SIGHASH_CHRONICLE | SIGHASH_FORKID] {
                        let scope = base | flags;
                        let cache = TxSighashCache::new(
                            1,
                            inputs[..n_in].to_vec(),
                            outputs[..n_out].to_vec(),
                            0,
                        );
                        for index in 0..n_in {
                            if base == SIGHASH_SINGLE && index >= n_out {
                                continue;
                            }
                            let preimage = build_sighash_preimage_original(&SighashParams {
                                version: 1,
                                inputs: &inputs[..n_in],
                                outputs: &outputs[..n_out],
                                locktime: 0,
                                input_index: index,
                                subscript: &code,
                                satoshis: 1,
                                scope,
                            });
                            let case = format!(
                                "{n_in} in, {n_out} out, scope {scope:#x}, input {index}, code {}",
                                code.len()
                            );
                            assert_eq!(preimage.capacity(), preimage.len(), "{case}");
                            assert_eq!(
                                cache.hashing_work(index, &code, scope, 0).0,
                                preimage.capacity() as u64 + 32,
                                "{case}"
                            );
                        }
                    }
                }
            }
        }
    }
}
