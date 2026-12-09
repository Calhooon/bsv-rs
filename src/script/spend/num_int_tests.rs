//! The `Int` arm against today's engine, opcode by opcode (#514): every arm of
//! the flag's opcode table of [`Number`] holds the answer of the same opcode
//! written here over `num-bigint`'s `BigInt` (the engine `BigNumber` holds
//! without the flag; with it `BigNumber` is on `Int`, so its arm would compare
//! `Int` with itself), each operand read from its bytes and each answer written
//! as a `BigInt` alone, on small, large and mixed operands, so a fault in one
//! arm of the flag's table fails a library unit test; and the opcode that pushes
//! the stack's depth makes its number through the flag's engine.

use super::super::num::Number;
use super::super::{Spend, SpendParams};
use crate::primitives::number::bigint_script::{big_of_script_bytes, script_bytes_of_big};
use crate::primitives::number::{Int, MADE_FROM_U64};
use crate::script::op::{
    OP_0NOTEQUAL, OP_1, OP_1ADD, OP_1SUB, OP_2DIV, OP_2MUL, OP_ABS, OP_ADD, OP_BOOLAND, OP_BOOLOR,
    OP_DEPTH, OP_DIV, OP_GREATERTHAN, OP_GREATERTHANOREQUAL, OP_LESSTHAN, OP_LESSTHANOREQUAL,
    OP_MAX, OP_MIN, OP_MOD, OP_MUL, OP_NEGATE, OP_NOP, OP_NOT, OP_NUMEQUAL, OP_NUMEQUALVERIFY,
    OP_NUMNOTEQUAL, OP_SUB,
};
use crate::script::script_num::ScriptNum;
use crate::script::{LockingScript, UnlockingScript};
use num_bigint::BigInt;
use num_traits::{Signed, Zero};

/// Small, at the small range's edge, past it, and of both signs; the last is
/// twice the 17-byte `0x05` run, so their quotient is a large result demoted.
const OPERANDS: [&[u8]; 15] = [
    &[],
    &[1],
    &[0x81],
    &[0x7f],
    &[0x80, 0x00],
    &[0x03, 0x80],
    &[0xff; 16],
    &[
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0x7f,
    ],
    &[0x05; 17],
    &[
        0x05, 0x05, 0x05, 0x05, 0x05, 0x05, 0x05, 0x05, 0x05, 0x05, 0x05, 0x05, 0x05, 0x05, 0x05,
        0x05, 0x85,
    ],
    &[
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x01,
    ],
    &[0x02; 33],
    &[
        0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x80,
    ],
    &[0x07],
    &[0x0a; 17],
];

const UNARY: [u8; 9] = [
    OP_1ADD,
    OP_1SUB,
    OP_2MUL,
    OP_2DIV,
    OP_NEGATE,
    OP_ABS,
    OP_NOT,
    OP_0NOTEQUAL,
    // an opcode neither table names: the `Int` arm and today's answer the operand
    OP_NOP,
];

const BINARY: [u8; 17] = [
    OP_ADD,
    OP_SUB,
    OP_MUL,
    OP_DIV,
    OP_MOD,
    OP_BOOLAND,
    OP_BOOLOR,
    OP_NUMEQUAL,
    OP_NUMEQUALVERIFY,
    OP_NUMNOTEQUAL,
    OP_LESSTHAN,
    OP_GREATERTHAN,
    OP_LESSTHANOREQUAL,
    OP_GREATERTHANOREQUAL,
    OP_MIN,
    OP_MAX,
    // an opcode neither table names: the `Int` arm and today's answer zero
    OP_NOP,
];

/// A script number read from its bytes as a `BigInt` alone, after
/// `ScriptNum`'s refusal.
fn big(bytes: &[u8]) -> BigInt {
    ScriptNum::from_bytes(bytes, false).unwrap_or_else(|e| panic!("{e}"));
    big_of_script_bytes(bytes)
}

/// A comparison's result as a number: 1 when it holds, 0 otherwise.
fn truth(holds: bool) -> BigInt {
    BigInt::from(u8::from(holds))
}

/// Today's answer to a unary opcode, over the `BigInt` alone.
fn today_unary(n: &BigInt, op: u8) -> BigInt {
    match op {
        OP_1ADD => n + 1u32,
        OP_1SUB => n - 1u32,
        OP_2MUL => n << 1u32,
        OP_2DIV => n / 2u32,
        OP_NEGATE => -n,
        OP_ABS => n.abs(),
        OP_NOT => truth(n.is_zero()),
        OP_0NOTEQUAL => truth(!n.is_zero()),
        _ => n.clone(),
    }
}

/// Today's answer to a binary opcode, over the `BigInt` alone.
fn today_binary(a: &BigInt, b: &BigInt, op: u8) -> BigInt {
    match op {
        OP_ADD => a + b,
        OP_SUB => a - b,
        OP_MUL => a * b,
        OP_DIV => a / b,
        OP_MOD => a % b,
        OP_BOOLAND => truth(!a.is_zero() && !b.is_zero()),
        OP_BOOLOR => truth(!a.is_zero() || !b.is_zero()),
        OP_NUMEQUAL | OP_NUMEQUALVERIFY => truth(a == b),
        OP_NUMNOTEQUAL => truth(a != b),
        OP_LESSTHAN => truth(a < b),
        OP_GREATERTHAN => truth(a > b),
        OP_LESSTHANOREQUAL => truth(a <= b),
        OP_GREATERTHANOREQUAL => truth(a >= b),
        OP_MIN => a.min(b).clone(),
        OP_MAX => a.max(b).clone(),
        _ => BigInt::zero(),
    }
}

fn int(bytes: &[u8]) -> Int {
    <Int as Number>::decode(bytes, false).unwrap_or_else(|e| panic!("{e}"))
}

#[test]
fn the_int_arm_answers_every_unary_opcode_as_todays_engine_514() {
    for op in UNARY {
        for a in OPERANDS {
            assert_eq!(
                script_bytes_of_big(&today_unary(&big(a), op)),
                int(a).unary(op).encode(),
                "op {op:#x} on {a:02x?}"
            );
        }
    }
}

#[test]
fn the_int_arm_answers_every_binary_opcode_as_todays_engine_514() {
    for op in BINARY {
        for a in OPERANDS {
            for b in OPERANDS {
                if matches!(op, OP_DIV | OP_MOD) && big(b).is_zero() {
                    continue;
                }
                assert_eq!(
                    script_bytes_of_big(&today_binary(&big(a), &big(b), op)),
                    int(a).binary(int(b), op).encode(),
                    "op {op:#x} on {a:02x?} and {b:02x?}"
                );
            }
        }
    }
}

/// `OP_DEPTH`'s number is made by the interpreter's `Num`, as `OP_SIZE`'s is:
/// under the flag, by `Int` (until #514's fold it was made by `BigNumber`
/// whatever the flag, the same bytes from the other engine).
#[test]
fn op_depth_pushes_a_number_the_flag_s_engine_made_514() {
    let mut spend = Spend::new(SpendParams {
        source_txid: [0u8; 32],
        source_output_index: 0,
        source_satoshis: 1000,
        locking_script: LockingScript::from_binary(&[OP_1, OP_DEPTH])
            .unwrap_or_else(|e| panic!("{e}")),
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
    let before = MADE_FROM_U64.with(std::cell::Cell::get);
    let verdict = spend.validate();
    let made = MADE_FROM_U64.with(std::cell::Cell::get) - before;
    assert!(verdict.is_ok(), "{verdict:?}");
    assert_eq!(spend.stack, vec![vec![1], vec![1]]);
    assert_eq!(made, 1, "the depth's number was not made by `Int`");
}
