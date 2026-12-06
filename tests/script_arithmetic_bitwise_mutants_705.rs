//! `src/script/spend/arithmetic.rs`'s and `src/script/spend/bitwise.rs`'s
//! mutants the complete mutation run of 2026-12-02 left standing (#705, run
//! 46886154726), killed here through `Spend`, the interpreter's public door.
//!
//! Every script is a locking script over an empty unlocking script; it ends
//! in a byte comparison of the opcode's result with the bytes the rule gives,
//! so a result of another value or another encoding fails the spend. Each
//! runs in the default mode and under the block word of both eras, where the
//! rules below are the same.
//!
//! The rules (bitcoin-sv v1.2.3 `src/script/interpreter.cpp`; the TypeScript
//! SDK's `Spend.ts` at `ts-stack@57c5f130`, `:1441-1538`, computes the same values):
//!
//! * `OP_1SUB` is `n - 1`, `OP_NEGATE` `-n`, `OP_ABS` `|n|`, `OP_0NOTEQUAL`
//!   1 for any `n` but zero and 0 for zero (`:1222-1275`);
//! * `OP_SUB` is `a - b`; `OP_BOOLAND` is 1 when both operands are not zero,
//!   `OP_BOOLOR` 1 when either is not (`:1277-1378`);
//! * `OP_LSHIFT` and `OP_RSHIFT` shift the bytes of the second item as one
//!   big-endian bit string by the count on top, keeping its width: bits moved
//!   past either end are gone, a count of zero changes nothing, a count of the
//!   width or more leaves zero bytes, and a negative count is refused
//!   (`:1121-1187`, `RShift` and `LShift` at `:65-116`).
#![cfg(feature = "script")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code: a failed unwrap is the test failing

use bsv_rs::script::op::{
    OP_0, OP_0NOTEQUAL, OP_1, OP_1NEGATE, OP_1SUB, OP_2, OP_3, OP_4, OP_5, OP_8, OP_ABS,
    OP_BOOLAND, OP_BOOLOR, OP_EQUAL, OP_LSHIFT, OP_NEGATE, OP_RSHIFT, OP_SUB,
};
use bsv_rs::script::{
    LockingScript, ProtocolEra, Script, ScriptFlags, Spend, SpendParams, UnlockingScript,
};

/// One step of a script: an opcode, or a push of bytes.
enum Step<'a> {
    Op(u8),
    Push(&'a [u8]),
}
use Step::{Op, Push};

/// The three modes every rule here holds in.
fn modes() -> [Option<ScriptFlags>; 3] {
    [
        None,
        Some(ScriptFlags::block(ProtocolEra::PostGenesis)),
        Some(ScriptFlags::block(ProtocolEra::PostChronicle)),
    ]
}

/// `steps` as a locking script, spent by an empty unlocking script at
/// version 2 under `word` (none: the default mode): `Ok` with the verdict,
/// or the refusal's words.
fn run(steps: &[Step<'_>], word: Option<ScriptFlags>) -> Result<bool, String> {
    let mut lock = Script::new();
    for step in steps {
        match step {
            Op(opcode) => {
                lock.write_opcode(*opcode);
            }
            Push(bytes) => {
                lock.write_bin(bytes);
            }
        }
    }
    let mut spend = Spend::new(SpendParams {
        source_txid: [0u8; 32],
        source_output_index: 0,
        source_satoshis: 1000,
        locking_script: LockingScript::from_script(lock),
        transaction_version: 2,
        other_inputs: vec![],
        outputs: vec![],
        input_index: 0,
        unlocking_script: UnlockingScript::new(),
        input_sequence: 0xffff_ffff,
        lock_time: 0,
        memory_limit: None,
        work_limit: None,
    });
    if let Some(word) = word {
        spend.set_flags(word);
    }
    spend.validate().map_err(|error| error.message.clone())
}

/// `operands`, then `opcode`, leave exactly `result` on the stack, in every
/// mode.
fn gives(name: &str, operands: &[Step<'_>], opcode: u8, result: &[u8]) {
    for word in modes() {
        let mut steps: Vec<Step<'_>> = Vec::new();
        for operand in operands {
            steps.push(match operand {
                Op(opcode) => Op(*opcode),
                Push(bytes) => Push(bytes),
            });
        }
        steps.push(Op(opcode));
        steps.push(Push(result));
        steps.push(Op(OP_EQUAL));
        assert_eq!(run(&steps, word), Ok(true), "{name} under {word:?}");
    }
}

#[test]
fn op_1sub_takes_one_from_its_operand_705() {
    gives("5 - 1", &[Op(OP_5)], OP_1SUB, &[4]);
    gives("1 - 1", &[Op(OP_1)], OP_1SUB, &[]);
    gives("0 - 1", &[Op(OP_0)], OP_1SUB, &[0x81]);
    gives("-1 - 1", &[Op(OP_1NEGATE)], OP_1SUB, &[0x82]);
    gives("128 - 1", &[Push(&[0x80, 0x00])], OP_1SUB, &[0x7f]);
}

#[test]
fn op_negate_changes_its_operands_sign_705() {
    gives("-(5)", &[Op(OP_5)], OP_NEGATE, &[0x85]);
    gives("-(-5)", &[Push(&[0x85])], OP_NEGATE, &[5]);
    gives("-(0)", &[Op(OP_0)], OP_NEGATE, &[]);
    gives("-(128)", &[Push(&[0x80, 0x00])], OP_NEGATE, &[0x80, 0x80]);
}

#[test]
fn op_abs_drops_its_operands_sign_705() {
    gives("|-1|", &[Op(OP_1NEGATE)], OP_ABS, &[1]);
    gives("|-5|", &[Push(&[0x85])], OP_ABS, &[5]);
    gives("|5|", &[Op(OP_5)], OP_ABS, &[5]);
    gives("|0|", &[Op(OP_0)], OP_ABS, &[]);
    gives("|-128|", &[Push(&[0x80, 0x80])], OP_ABS, &[0x80, 0x00]);
}

#[test]
fn op_0notequal_is_one_for_any_number_but_zero_705() {
    gives("5", &[Op(OP_5)], OP_0NOTEQUAL, &[1]);
    gives("-5", &[Push(&[0x85])], OP_0NOTEQUAL, &[1]);
    gives("1", &[Op(OP_1)], OP_0NOTEQUAL, &[1]);
    gives("0", &[Op(OP_0)], OP_0NOTEQUAL, &[]);
}

#[test]
fn op_sub_takes_the_top_operand_from_the_one_below_705() {
    gives("5 - 3", &[Op(OP_5), Op(OP_3)], OP_SUB, &[2]);
    gives("3 - 5", &[Op(OP_3), Op(OP_5)], OP_SUB, &[0x82]);
    gives("4 - 4", &[Op(OP_4), Op(OP_4)], OP_SUB, &[]);
    gives("2 - (-3)", &[Op(OP_2), Push(&[0x83])], OP_SUB, &[5]);
}

#[test]
fn op_booland_is_one_when_both_operands_are_not_zero_705() {
    gives("1 and 0", &[Op(OP_1), Op(OP_0)], OP_BOOLAND, &[]);
    gives("0 and 1", &[Op(OP_0), Op(OP_1)], OP_BOOLAND, &[]);
    gives("0 and 0", &[Op(OP_0), Op(OP_0)], OP_BOOLAND, &[]);
    gives("5 and -5", &[Op(OP_5), Push(&[0x85])], OP_BOOLAND, &[1]);
}

#[test]
fn op_boolor_is_one_when_either_operand_is_not_zero_705() {
    gives("0 or 0", &[Op(OP_0), Op(OP_0)], OP_BOOLOR, &[]);
    gives("0 or 5", &[Op(OP_0), Op(OP_5)], OP_BOOLOR, &[1]);
    gives("5 or 0", &[Op(OP_5), Op(OP_0)], OP_BOOLOR, &[1]);
    gives("5 or -5", &[Op(OP_5), Push(&[0x85])], OP_BOOLOR, &[1]);
}

#[test]
fn a_shift_by_zero_bits_changes_nothing_705() {
    for opcode in [OP_LSHIFT, OP_RSHIFT] {
        gives(
            "three bytes by 0",
            &[Push(&[0x12, 0x34, 0x56]), Op(OP_0)],
            opcode,
            &[0x12, 0x34, 0x56],
        );
        gives("one byte by 0", &[Push(&[0xff]), Op(OP_0)], opcode, &[0xff]);
    }
}

#[test]
fn a_negative_shift_count_is_refused_705() {
    // -1, and -(2^64): nine bytes, below every 64-bit count.
    let far_below: &[u8] = &[0, 0, 0, 0, 0, 0, 0, 0, 0x81];
    for (opcode, name) in [(OP_LSHIFT, "OP_LSHIFT"), (OP_RSHIFT, "OP_RSHIFT")] {
        for count in [&[0x81][..], far_below] {
            // The node's number length before Chronicle is 750,000 bytes and
            // the default mode has none: nine bytes are read in every mode.
            for word in modes() {
                let steps = [Push(&[0x12, 0x34]), Push(count), Op(opcode)];
                assert_eq!(
                    run(&steps, word),
                    Err(format!(
                        "{name} requires the top item on the stack not to be negative."
                    )),
                    "{name} by {count:02x?} under {word:?}"
                );
            }
        }
    }
}

#[test]
fn a_right_shift_moves_whole_bytes_and_carries_bits_down_705() {
    let value: &[u8] = &[0x12, 0x34, 0x56];
    gives(
        "by 4",
        &[Push(value), Op(OP_4)],
        OP_RSHIFT,
        &[0x01, 0x23, 0x45],
    );
    gives(
        "by 8",
        &[Push(value), Op(OP_8)],
        OP_RSHIFT,
        &[0x00, 0x12, 0x34],
    );
    gives(
        "by 12",
        &[Push(value), Push(&[12])],
        OP_RSHIFT,
        &[0x00, 0x01, 0x23],
    );
    gives(
        "by 16",
        &[Push(value), Push(&[16])],
        OP_RSHIFT,
        &[0x00, 0x00, 0x12],
    );
    gives(
        "by 23",
        &[Push(&[0xff, 0xff, 0xff]), Push(&[23])],
        OP_RSHIFT,
        &[0x00, 0x00, 0x01],
    );
    gives(
        "by the width",
        &[Push(&[0xff, 0xff, 0xff]), Push(&[24])],
        OP_RSHIFT,
        &[0x00, 0x00, 0x00],
    );
    gives(
        "past the width",
        &[Push(&[0xff, 0xff, 0xff]), Push(&[25])],
        OP_RSHIFT,
        &[0x00, 0x00, 0x00],
    );
}

#[test]
fn a_left_shift_moves_whole_bytes_and_carries_bits_up_705() {
    let value: &[u8] = &[0x12, 0x34, 0x56];
    gives(
        "by 4",
        &[Push(value), Op(OP_4)],
        OP_LSHIFT,
        &[0x23, 0x45, 0x60],
    );
    gives(
        "by 8",
        &[Push(value), Op(OP_8)],
        OP_LSHIFT,
        &[0x34, 0x56, 0x00],
    );
    gives(
        "by 12",
        &[Push(value), Push(&[12])],
        OP_LSHIFT,
        &[0x45, 0x60, 0x00],
    );
    gives(
        "by 16",
        &[Push(value), Push(&[16])],
        OP_LSHIFT,
        &[0x56, 0x00, 0x00],
    );
    gives(
        "by 23",
        &[Push(&[0xff, 0xff, 0xff]), Push(&[23])],
        OP_LSHIFT,
        &[0x80, 0x00, 0x00],
    );
    gives(
        "by the width",
        &[Push(&[0xff, 0xff, 0xff]), Push(&[24])],
        OP_LSHIFT,
        &[0x00, 0x00, 0x00],
    );
    gives(
        "past the width",
        &[Push(&[0xff, 0xff, 0xff]), Push(&[25])],
        OP_LSHIFT,
        &[0x00, 0x00, 0x00],
    );
}
