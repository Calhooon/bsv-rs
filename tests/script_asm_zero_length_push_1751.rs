//! A zero-length push is written `OP_0` by `to_asm`, as the reference writes
//! it: `ts-stack@9bb8cd069` `packages/sdk/src/script/Script.ts:720-724`
//! (`#_chunkToString`: a chunk with empty data and an opcode at or below
//! `OP_PUSHDATA4` is `OP_0`, since `c1bb543ea`). Before, this crate wrote the
//! empty data's hex, the empty token, which `from_asm` skips: `4c00` read back
//! as the empty script, the push lost without a word.
//!
//! The table is the reference's answer at `9bb8cd069`, run under bun
//! (`Script.fromHex(..).toASM()` and `fromASM` of that text, `fromASM(..)`
//! and its `toHex`, `new Script([{ op, data: [] }]).toASM()` for every
//! opcode from `0x00` to `OP_1`'s `0x51` the guard's edge decides),
//! transcribed.
#![cfg(feature = "script")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use bsv_rs::script::{Script, ScriptChunk};

/// Bytes, the text the reference writes, the bytes that text reads back as.
const FROM_BYTES: &[(&str, &str, &str)] = &[
    ("00", "OP_0", "00"),
    ("4c00", "OP_0", "00"),
    ("4d0000", "OP_0", "00"),
    ("4e00000000", "OP_0", "00"),
    ("0100", "00", "0100"),
    ("514c0051", "OP_1 OP_0 OP_1", "510051"),
    ("514d000051", "OP_1 OP_0 OP_1", "510051"),
];

/// Text, the bytes the reference reads, the text those bytes write.
const FROM_TEXT: &[(&str, &str, &str)] = &[
    ("OP_0", "00", "OP_0"),
    ("OP_FALSE", "00", "OP_0"),
    ("0", "00", "OP_0"),
    ("00", "0100", "00"),
    ("OP_1 OP_0 OP_1", "510051", "OP_1 OP_0 OP_1"),
];

#[test]
fn a_zero_length_push_is_written_op_0_and_reads_back_1751() {
    for &(hex, asm, back) in FROM_BYTES {
        let script = Script::from_hex(hex).unwrap();
        assert_eq!(script.to_asm(), asm, "{hex}");
        assert_eq!(Script::from_asm(asm).unwrap().to_hex(), back, "{hex}");
    }
    for &(text, hex, asm) in FROM_TEXT {
        let script = Script::from_asm(text).unwrap();
        assert_eq!(script.to_hex(), hex, "{text}");
        assert_eq!(script.to_asm(), asm, "{text}");
    }
}

#[test]
fn a_push_opcode_holding_empty_data_is_written_op_0_1751() {
    // a push opcode at or below OP_PUSHDATA4 with empty data is OP_0;
    // OP_1NEGATE (0x4f), OP_RESERVED (0x50) and OP_1 with empty data are no
    // push opcodes, and their text stays the empty data's hex, the empty
    // text, as the reference writes it
    for (op, asm) in [
        (0x00, "OP_0"),
        (0x01, "OP_0"),
        (0x4b, "OP_0"),
        (0x4c, "OP_0"),
        (0x4d, "OP_0"),
        (0x4e, "OP_0"),
        (0x4f, ""),
        (0x50, ""),
        (0x51, ""),
    ] {
        let chunk = ScriptChunk::new(op, Some(vec![]));
        assert_eq!(chunk.to_asm(), asm, "op {op:#04x}");
        assert_eq!(
            Script::from_chunks(vec![chunk]).to_asm(),
            asm,
            "op {op:#04x}"
        );
    }
}
