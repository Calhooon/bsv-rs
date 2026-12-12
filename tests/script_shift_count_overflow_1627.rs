//! `OP_LSHIFT`/`OP_RSHIFT` with a shift count above `i64::MAX` (#1627), through
//! `Spend`, the interpreter's public door.
//!
//! The width-preserving shifts read their count as a script number. A
//! non-negative count at or above the element's bit width discards every bit,
//! so the result is the element's width in zero bytes and the script
//! continues; the node holds the count whole (a `CScriptNum`, a `bint` after
//! Genesis), tests `n >= values.size() * bits_per_byte` on the full value and
//! fills the element with zeroes (bitcoin-sv v1.2.3 `src/script/interpreter.cpp`
//! `:1121-1152`, `LShift`/`RShift` at `:65-116`). A count encoded as a 9-byte
//! script number has a magnitude above `i64::MAX`, so the earlier reading
//! refused it as if it were negative; here it is accepted as the zeroed result,
//! the node's and the reference's answer, while a genuinely negative count is
//! still refused.
#![cfg(feature = "script")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code

use bsv_rs::script::op::{OP_EQUAL, OP_LSHIFT, OP_RSHIFT};
use bsv_rs::script::{
    LockingScript, ProtocolEra, Script, ScriptFlags, Spend, SpendParams, UnlockingScript,
};

/// A minimal script number for `+2^63`: nine little-endian bytes whose top
/// byte is `0x00` (positive) with the `2^63` bit in the eighth byte. Its
/// magnitude is one above `i64::MAX`, so a signed narrowing of it overflows.
const COUNT_ABOVE_I64_MAX: [u8; 9] = [0, 0, 0, 0, 0, 0, 0, 0x80, 0];

/// A minimal script number for `-1`.
const NEGATIVE_ONE: [u8; 1] = [0x81];

/// The three modes the shift opcodes run in: the default mode and the block
/// word of both post-Genesis eras.
fn modes() -> [Option<ScriptFlags>; 3] {
    [
        None,
        Some(ScriptFlags::block(ProtocolEra::PostGenesis)),
        Some(ScriptFlags::block(ProtocolEra::PostChronicle)),
    ]
}

/// A locking script built from `(opcode byte | push bytes)` steps, spent by an
/// empty unlocking script at version 2 under `word`: the verdict, or the
/// refusal's words.
fn run(steps: &[Result<u8, &[u8]>], word: Option<ScriptFlags>) -> Result<bool, String> {
    let mut lock = Script::new();
    for step in steps {
        match step {
            Ok(opcode) => {
                lock.write_opcode(*opcode);
            }
            Err(bytes) => {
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
    spend.validate().map_err(|error| error.message)
}

#[test]
fn a_shift_count_above_i64_max_leaves_a_zeroed_element_1627() {
    // A two-byte element shifted by a count above `i64::MAX` is two zero
    // bytes, and the script runs on: `<buf> <count> OP_SHIFT <zeroes> OP_EQUAL`
    // ends truthy only when the shift produced exactly the zeroed element.
    for opcode in [OP_LSHIFT, OP_RSHIFT] {
        for word in modes() {
            let steps = [
                Err(&[0xff, 0xff][..]),
                Err(&COUNT_ABOVE_I64_MAX[..]),
                Ok(opcode),
                Err(&[0x00, 0x00][..]),
                Ok(OP_EQUAL),
            ];
            assert_eq!(
                run(&steps, word),
                Ok(true),
                "opcode {opcode:#x} under {word:?} must zero the element and continue"
            );
        }
    }
}

#[test]
fn a_negative_shift_count_is_still_refused_1627() {
    for opcode in [OP_LSHIFT, OP_RSHIFT] {
        for word in modes() {
            let steps = [Err(&[0xff, 0xff][..]), Err(&NEGATIVE_ONE[..]), Ok(opcode)];
            let refusal = run(&steps, word).expect_err("a negative count is refused");
            assert!(
                refusal.contains("not to be negative"),
                "opcode {opcode:#x} under {word:?}: {refusal}"
            );
        }
    }
}
