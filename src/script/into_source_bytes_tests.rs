#![cfg(test)]
//! The selector primitive `Script::into_source_bytes` (step 2 of #601).
//!
//! A script built from bytes (`from_binary`, `from_hex`) and never parsed is
//! handed its own bytes, moved out with no copy; being the bytes given, they
//! parse to the chunks the verify path would build (the reparse below states
//! it; the byte equality already implies it). A script built from chunks,
//! or one already parsed, keeps the chunk path and is handed back whole
//! (`Err`), unchanged; a bounded read the budget declines fills nothing, so
//! its script is still handed its bytes. It is RED before `into_source_bytes` exists (compile
//! error: the method is not defined).

use super::cache::Cache;
use super::Script;
use crate::script::chunk::ScriptChunk;
use crate::script::op::{
    OP_1, OP_16, OP_CODESEPARATOR, OP_ENDIF, OP_IF, OP_NOTIF, OP_PUSHDATA1, OP_PUSHDATA2,
    OP_PUSHDATA4, OP_RETURN, OP_VERIF, OP_VERNOTIF,
};

/// `(op, data)` of each chunk, the shape the chunk parse yields.
type OpData = (u8, Option<Vec<u8>>);

fn chunks_of(script: &Script) -> Vec<OpData> {
    script
        .chunks()
        .iter()
        .map(|chunk| (chunk.op, chunk.data.clone()))
        .collect()
}

/// A `from_binary` script yields exactly its source bytes (moved, below), and
/// those bytes parse to the very chunks a never-parsed script would parse: the
/// Bytes path and the Chunks path agree on this script.
fn assert_binary_yields_and_reparses(bytes: &[u8]) {
    let Ok(script) = Script::from_binary(bytes) else {
        panic!("Script::from_binary refused {bytes:02x?}");
    };
    // The chunks the verify path would build (a fresh, separately parsed copy,
    // so parsing the oracle does not parse the script under test).
    let Ok(oracle) = Script::from_binary(bytes) else {
        panic!("Script::from_binary refused {bytes:02x?}");
    };
    let expected = chunks_of(&oracle);
    let Ok(source) = script.into_source_bytes() else {
        panic!("a from_binary script was handed back on {bytes:02x?}");
    };
    assert_eq!(source, bytes, "source bytes drifted on {bytes:02x?}");
    let Ok(reparsed) = Script::from_binary(&source) else {
        panic!("Script::from_binary refused the source bytes {source:02x?}");
    };
    assert_eq!(
        chunks_of(&reparsed),
        expected,
        "the source bytes parse to other chunks on {bytes:02x?}"
    );
}

#[test]
fn a_from_binary_script_yields_its_source_bytes_and_they_reparse() {
    let cases: &[&[u8]] = &[
        // Empty and single opcodes.
        &[],
        &[0x00],      // OP_0, no data
        &[OP_1],      // OP_1
        &[OP_16],     // OP_16
        &[0x61],      // OP_NOP
        &[OP_RETURN], // a lone top-level OP_RETURN
        // Top-level OP_RETURN folding the rest as data.
        &[OP_RETURN, 0xaa, 0xbb, 0xcc],
        &[OP_1, OP_RETURN, 0xaa, 0xbb],
        // Conditional-depth edges around an OP_RETURN (#634).
        &[OP_IF, OP_RETURN, 0xaa],
        &[OP_IF, OP_ENDIF, OP_RETURN, 0xaa],
        &[OP_ENDIF, OP_RETURN, OP_1],
        &[OP_NOTIF, OP_RETURN, OP_1],
        &[OP_VERIF, OP_RETURN, OP_1],
        &[OP_VERNOTIF, OP_RETURN, OP_1],
        // Complete direct pushes.
        &[0x03, 0xaa, 0xbb, 0xcc],
        &[0x03, 0xaa, 0xbb, 0xcc, OP_1],
        // Truncated direct pushes (declare more than the script holds).
        &[0x01],
        &[0x05, 0xaa, 0xbb],
        &[0x4b],
        // PUSHDATA1/2/4: missing length, empty, partial and complete.
        &[OP_PUSHDATA1],
        &[OP_PUSHDATA1, 0x03, 0xaa],
        &[OP_PUSHDATA1, 0x03, 0xaa, 0xbb, 0xcc],
        &[OP_PUSHDATA2],
        &[OP_PUSHDATA2, 0x02, 0x00, 0xaa, 0xbb],
        &[OP_PUSHDATA2, 0xff, 0xff],
        &[OP_PUSHDATA4],
        &[OP_PUSHDATA4, 0x02, 0x00, 0x00, 0x00, 0xaa, 0xbb],
        &[OP_PUSHDATA4, 0xff, 0xff, 0xff, 0xff],
        // A code separator at the start, in the middle and at the last position.
        &[OP_CODESEPARATOR, 0x01, 0xaa, OP_1],
        &[0x01, 0xaa, OP_CODESEPARATOR, 0x01, 0xbb],
        &[0x02, 0xaa, 0xbb, OP_1, OP_CODESEPARATOR],
        // A P2PKH locking script (a real-world shape).
        &[
            0x76, 0xa9, 0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x88,
            0xac,
        ],
    ];
    for case in cases {
        assert_binary_yields_and_reparses(case);
    }
}

#[test]
fn every_direct_push_at_every_truncation_offset_yields_its_bytes() {
    for op in 0x01u8..OP_PUSHDATA1 {
        let declared = op as usize;
        for have in 0..=(declared + 1) {
            let mut bytes = vec![op];
            bytes.resize(1 + have, 0xab);
            assert_binary_yields_and_reparses(&bytes);
        }
    }
}

#[test]
fn pushdata_headers_at_every_truncation_offset_yield_their_bytes() {
    let lengths: &[usize] = &[0, 1, 2, 3, 75, 76, 255, 256];
    for &(op, header) in &[(OP_PUSHDATA1, 1usize), (OP_PUSHDATA2, 2), (OP_PUSHDATA4, 4)] {
        // A one-byte length cannot declare 256 (it would write 0 again).
        for &declared in lengths.iter().filter(|&&d| header > 1 || d <= 0xff) {
            let mut full = vec![op];
            for i in 0..header {
                full.push(((declared >> (8 * i)) & 0xff) as u8);
            }
            for cut in 0..=header {
                assert_binary_yields_and_reparses(&full[..1 + cut]);
            }
            let data_cap = declared.min(8);
            for have in 0..=(data_cap + 1) {
                let mut bytes = full.clone();
                bytes.resize(full.len() + have, 0xcd);
                assert_binary_yields_and_reparses(&bytes);
            }
        }
    }
}

#[test]
fn a_from_hex_script_yields_its_source_bytes() {
    let hexes = [
        "",
        "00",
        "51",
        "6a",
        "76a914000000000000000000000000000000000000000088ac",
        "4c04deadbeef",
    ];
    for hex in hexes {
        let Ok(script) = Script::from_hex(hex) else {
            panic!("Script::from_hex refused {hex:?}");
        };
        let Ok(bytes) = crate::primitives::from_hex(hex) else {
            panic!("from_hex refused {hex:?}");
        };
        let Ok(source) = script.into_source_bytes() else {
            // An empty hex builds `Script::new()` (a from-chunks script), which
            // is handed back, where `from_binary(&[])` answers `Ok(vec![])`: the
            // two arms agree on the empty script (no chunk, no byte).
            // Every non-empty hex is a from-bytes script.
            assert!(
                hex.is_empty(),
                "a from_hex script was handed back on {hex:?}"
            );
            continue;
        };
        assert_eq!(source, bytes, "from_hex source bytes drifted on {hex:?}");
    }
}

#[test]
fn the_moved_bytes_keep_the_scripts_own_buffer_no_copy() {
    // The move is what makes "the script's bytes once" true: the returned `Vec`
    // owns the very heap buffer the cache held, not a copy. A pointer-identity
    // check proves it directly (and is RED if `into_source_bytes` ever clones).
    let bytes = vec![
        0x76u8, 0xa9, 0x14, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20,
        0x88, 0xac,
    ];
    let cache = Cache::from_bytes(bytes.clone(), None);
    let before = cache.bytes().as_ptr();
    let Ok(source) = cache.into_source_bytes() else {
        panic!("a from_bytes cache was handed back");
    };
    assert_eq!(
        source.as_ptr(),
        before,
        "into_source_bytes copied the bytes instead of moving them"
    );
    assert_eq!(source, bytes);
}

#[test]
fn a_parsed_from_binary_script_is_handed_back_unchanged() {
    // Reading a script's chunks parses it; a parsed script keeps the chunk path.
    let bytes = [0x03u8, 0xaa, 0xbb, 0xcc, OP_1];
    let Ok(script) = Script::from_binary(&bytes) else {
        panic!("Script::from_binary refused");
    };
    let before = chunks_of(&script); // parses the script
    match script.into_source_bytes() {
        Ok(moved) => panic!("a parsed script yielded source bytes {moved:02x?}"),
        Err(handed_back) => {
            assert_eq!(
                chunks_of(&handed_back),
                before,
                "the handed-back chunks drifted"
            );
            assert_eq!(
                handed_back.to_binary(),
                bytes,
                "the handed-back bytes drifted"
            );
        }
    }
}

#[test]
fn a_hand_built_script_is_handed_back_unchanged() {
    // A script built from chunks is the `00 07` class: its chunks need not be
    // its bytes' parse, so it must never be routed to the Bytes path.
    let chunks = vec![
        ScriptChunk {
            op: 0x00,
            data: Some(vec![0x07]), // OP_0 carrying a byte: not its bytes' parse
        },
        ScriptChunk {
            op: OP_1,
            data: None,
        },
    ];
    let script = Script::from_chunks(chunks.clone());
    let before = chunks_of(&script);
    match script.into_source_bytes() {
        Ok(moved) => panic!("a hand-built script yielded source bytes {moved:02x?}"),
        Err(handed_back) => {
            assert_eq!(
                chunks_of(&handed_back),
                before,
                "the handed-back chunks drifted"
            );
        }
    }
    // `Script::new` is a from-chunks script too (an empty chunk list), so it is
    // handed back.
    assert!(
        Script::new().into_source_bytes().is_err(),
        "an empty from-chunks script was routed to the Bytes path"
    );
}

#[test]
fn a_hand_built_script_whose_bytes_were_read_is_handed_back() {
    // The `00 07` chunks with their serialization cached: bytes held, yet not
    // the chunks' source.
    let script = Script::from_chunks(vec![ScriptChunk {
        op: 0x00,
        data: Some(vec![0x07]),
    }]);
    let _ = script.to_binary();
    let _ = script.to_hex();
    assert!(
        script.into_source_bytes().is_err(),
        "a hand-built script with cached bytes was routed to the Bytes path"
    );
}

#[test]
fn a_declined_bounded_read_keeps_the_script_on_the_bytes_path() {
    let bytes = [OP_1, OP_1, OP_1];
    let Ok(script) = Script::from_binary(&bytes) else {
        panic!("Script::from_binary refused");
    };
    assert!(
        script.chunks_within(1).is_err(),
        "a one-byte header budget held three chunks"
    );
    assert_eq!(
        script.into_source_bytes().ok(),
        Some(bytes.to_vec()),
        "a declined walk moved the script off the Bytes path"
    );
}

#[test]
fn an_edited_script_is_handed_back() {
    // Editing a script fills its chunk cache through the write door, so it is no
    // longer a never-parsed from-bytes script.
    let Ok(mut script) = Script::from_binary(&[0x51u8, 0x52]) else {
        panic!("Script::from_binary refused");
    };
    script.write_opcode(OP_1);
    assert!(
        script.into_source_bytes().is_err(),
        "an edited script was routed to the Bytes path"
    );
}

/// A deterministic SplitMix64 (no rng crate, no files, no clock).
struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

#[test]
fn a_deterministic_random_corpus_yields_its_source_bytes() {
    let mut rng = SplitMix64(0x0601_0602_0601_0602);
    for _ in 0..20_000 {
        let len = (rng.next_u64() % 300) as usize;
        let bytes: Vec<u8> = (0..len).map(|_| (rng.next_u64() & 0xff) as u8).collect();
        assert_binary_yields_and_reparses(&bytes);
    }
}

#[test]
fn a_script_too_long_for_a_small_buffer_yields_its_bytes() {
    let mut bytes = vec![0x61u8; 70_000]; // OP_NOP x N
    assert_binary_yields_and_reparses(&bytes);
    bytes.clear();
    bytes.push(OP_PUSHDATA2);
    bytes.push(0x00);
    bytes.push(0x01); // declares 256 bytes
    bytes.resize(3 + 256, 0xee);
    bytes.push(OP_1);
    assert_binary_yields_and_reparses(&bytes);
}

#[test]
fn the_fuzz_door_yields_the_source_bytes() {
    // `source_bytes_of_binary_for_test`, the fuzz crate's door: a from_binary
    // script yields its exact bytes on every shape the target feeds it.
    let cases: &[&[u8]] = &[
        &[],
        &[OP_1, 0x02, 0xaa, 0xbb, OP_16],
        &[OP_1, OP_PUSHDATA2, 0x05, 0x00, 0xcc],
        &[OP_1, OP_RETURN, 0xde, 0xad],
        &[OP_CODESEPARATOR, OP_1],
    ];
    for bytes in cases {
        assert_eq!(
            super::source_bytes_of_binary_for_test(bytes),
            Some(bytes.to_vec()),
            "the fuzz door drifted on {bytes:02x?}"
        );
    }
}
