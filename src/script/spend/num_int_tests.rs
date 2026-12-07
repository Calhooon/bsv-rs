//! The `Int` arm against the `BigNumber` arm, opcode by opcode (#514): every
//! arm of the two opcode tables of [`Number`] holds the same answer on small,
//! large and mixed operands, so a fault in one arm of the flag's table fails a
//! library unit test; and the opcode that pushes the stack's depth makes its
//! number through the flag's engine.

use super::super::num::Number;
use super::super::{Spend, SpendParams};
use crate::primitives::number::{Int, MADE_FROM_U64};
use crate::primitives::BigNumber;
use crate::script::op::{
    OP_0NOTEQUAL, OP_1, OP_1ADD, OP_1SUB, OP_2DIV, OP_2MUL, OP_ABS, OP_ADD, OP_BOOLAND, OP_BOOLOR,
    OP_DEPTH, OP_DIV, OP_GREATERTHAN, OP_GREATERTHANOREQUAL, OP_LESSTHAN, OP_LESSTHANOREQUAL,
    OP_MAX, OP_MIN, OP_MOD, OP_MUL, OP_NEGATE, OP_NOP, OP_NOT, OP_NUMEQUAL, OP_NUMEQUALVERIFY,
    OP_NUMNOTEQUAL, OP_SUB,
};
use crate::script::{LockingScript, UnlockingScript};

/// Small, at the small range's edge, past it, and of both signs.
const OPERANDS: [&[u8]; 14] = [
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
    // an opcode neither table names: both arms answer the operand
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
    // an opcode neither table names: both arms answer zero
    OP_NOP,
];

fn big(bytes: &[u8]) -> BigNumber {
    <BigNumber as Number>::decode(bytes, false).unwrap_or_else(|e| panic!("{e}"))
}

fn int(bytes: &[u8]) -> Int {
    <Int as Number>::decode(bytes, false).unwrap_or_else(|e| panic!("{e}"))
}

#[test]
fn both_number_arms_answer_every_unary_opcode_alike_514() {
    for op in UNARY {
        for a in OPERANDS {
            assert_eq!(
                big(a).unary(op).encode(),
                int(a).unary(op).encode(),
                "op {op:#x} on {a:02x?}"
            );
        }
    }
}

#[test]
fn both_number_arms_answer_every_binary_opcode_alike_514() {
    for op in BINARY {
        for a in OPERANDS {
            for b in OPERANDS {
                if matches!(op, OP_DIV | OP_MOD) && big(b).is_zero() {
                    continue;
                }
                assert_eq!(
                    big(a).binary(big(b), op).encode(),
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
