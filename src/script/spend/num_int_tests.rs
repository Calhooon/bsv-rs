//! The `Int` arm against today's engine, opcode by opcode (#514): every arm of
//! the flag's opcode table of [`Number`] holds the answer of the same opcode
//! written here over `num-bigint`'s `BigInt` (the engine `BigNumber` holds
//! without the flag; with it `BigNumber` is on `Int`, so its arm would compare
//! `Int` with itself), each operand read from its bytes and each answer written
//! as a `BigInt` alone, on small, large and mixed operands, so a fault in one
//! arm of the flag's table fails a library unit test; and the opcode that pushes
//! the stack's depth makes its number through the flag's engine.
#![cfg(test)]

use super::super::num::Number;
use super::super::{owner::OwnedRun as Spend, SpendParams};
use crate::primitives::bigint_script::{big_of_script_bytes, script_bytes_of_big};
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

/// `unlock` then `lock`, in the default mode at version 2.
fn validate(unlock: &[u8], lock: &[u8]) -> Result<bool, crate::script::ScriptEvaluationError> {
    let mut spend = Spend::new(SpendParams {
        source_txid: [0u8; 32],
        source_output_index: 0,
        source_satoshis: 1000,
        locking_script: LockingScript::from_binary(lock).unwrap_or_else(|e| panic!("{e}")),
        transaction_version: 2,
        other_inputs: vec![],
        outputs: vec![],
        input_index: 0,
        unlocking_script: UnlockingScript::from_binary(unlock).unwrap_or_else(|e| panic!("{e}")),
        input_sequence: 0xffff_ffff,
        lock_time: 0,
        memory_limit: None,
        work_limit: None,
    });
    spend.validate()
}

/// A 24-byte number (three limbs of 64 bits, six of 32) pushed twice, the
/// top one negative where `negative_top`.
fn two_wide_operands(negative_top: bool) -> Vec<u8> {
    let mut operand = vec![0xff; 23];
    operand.push(0x7f);
    let mut unlock = Vec::new();
    for i in 0..2 {
        unlock.push(24);
        unlock.extend_from_slice(&operand);
        if i == 1 && negative_top {
            if let Some(top) = unlock.last_mut() {
                *top |= 0x80;
            }
        }
    }
    unlock
}

/// The step's verdict under an engine that refuses a buffer of more than
/// `ceiling` bytes: a decline of the resource class, never a verdict.
fn declined_under(
    ceiling: usize,
    unlock: &[u8],
    lock: &[u8],
) -> crate::script::ScriptResourceLimit {
    let result = crate::primitives::number::with_engine_ceiling(ceiling, || validate(unlock, lock));
    let error = match result {
        Err(e) => e,
        Ok(v) => panic!("ceiling {ceiling} lock {lock:02x?}: {v}"),
    };
    let limit = error
        .resource_limit
        .unwrap_or_else(|| panic!("a decline, not a verdict: {}", error.message));
    assert_eq!(
        limit.resource,
        crate::script::ScriptResource::Stack,
        "{}",
        error.message
    );
    limit
}

// #514, the design's section 2.2: an engine reservation the allocator refuses
// after the step's probe granted its room is the decline the probe gives, at
// the read, the arithmetic and the shift alike; with the room granted the
// same scripts run to their verdicts.
#[test]
fn an_engine_refusal_is_a_decline_at_the_read_the_binary_opcodes_and_the_left_shift_514() {
    use crate::script::op::{OP_DROP, OP_NOP7};
    let sites: [&[u8]; 5] = [
        // the read: the operand's limbs
        &[OP_1ADD, OP_DROP, OP_DROP, OP_1],
        // the arithmetic: the sum's buffer grown by one limb (a difference
        // of opposite signs is a sum of the magnitudes)
        &[OP_ADD, OP_DROP, OP_1],
        &[OP_SUB, OP_DROP, OP_1],
        // the product, the engine's own under the transform's threshold (a
        // square here: the two operands' magnitudes are equal)
        &[OP_MUL, OP_DROP, OP_1],
        // the left shift's result
        &[OP_DROP, OP_1, OP_NOP7, OP_DROP, OP_1],
    ];
    for (i, lock) in sites.iter().enumerate() {
        let unlock = two_wide_operands(i == 2);
        let ran = validate(&unlock, lock);
        assert!(matches!(ran, Ok(true)), "site {i} with room: {ran:?}");
        // the read alone is refused at no room; every other site's operands
        // are read in exactly 24 bytes and its result asks for more
        let ceiling = if i == 0 { 0 } else { 24 };
        declined_under(ceiling, &unlock, lock);
    }
}

// #514, the design's section 2.2: a unary result and a right shift's result
// refused by the engine after the read was granted are declines too (the
// right shift's buffer is never larger than its read's, so it is refused by
// count, the read's one reservation granted).
#[test]
fn an_engine_refusal_of_a_unary_result_or_a_right_shift_is_a_decline_514() {
    use crate::script::op::{OP_DROP, OP_NOP8};
    let unlock = two_wide_operands(false);
    // the read's 24 bytes granted; the sum's buffer grown by one limb refused
    let lock = [OP_1ADD, OP_DROP, OP_DROP, OP_1];
    let unary = declined_under(24, &unlock, &lock);
    // the read's decline holds what the sum's does: the operand's bytes in hand
    let read = declined_under(0, &unlock, &lock);
    assert_eq!(read.limit, unary.limit);
    // a binary opcode's read holds both operands' bytes, as its sum's decline does
    let lock = [OP_ADD, OP_DROP, OP_1];
    let sum = declined_under(24, &unlock, &lock);
    let read = declined_under(0, &unlock, &lock);
    assert_eq!(
        read.limit, sum.limit,
        "the top operand's read holds the other's bytes too"
    );
    let lock = [OP_DROP, OP_1, OP_NOP8, OP_DROP, OP_1];
    let ran = validate(&unlock, &lock);
    assert!(
        matches!(ran, Ok(true)),
        "the right shift with room: {ran:?}"
    );
    let error = crate::primitives::number::with_engine_grants(1, || validate(&unlock, &lock))
        .err()
        .unwrap_or_else(|| panic!("the right shift ran with its buffer refused"));
    let limit = error
        .resource_limit
        .unwrap_or_else(|| panic!("a decline, not a verdict: {}", error.message));
    assert_eq!(
        limit.resource,
        crate::script::ScriptResource::Stack,
        "{}",
        error.message
    );
}

// #514, the design's step L6: every arithmetic opcode whose result the engine
// computes fallibly, its `Err` path reached. Each script checks its answer
// (`OP_NUMEQUAL` against the answer written here over `num-bigint`'s `BigInt`):
// with room it runs, and under an engine that grants the operands' reads
// alone (one reservation each) and refuses every reservation after them (the
// result's buffer or the divide's scratch) it is declined at the opcode's
// own step,
// the locking script's first instruction. A refusal swallowed there leaves a
// wrong number on the stack, so the script is then a verdict at
// `OP_NUMEQUAL` or a decline at its read of the answer, two instructions
// later, and fails here. The operands are 24 bytes, past the inline form's
// 16, so each is read into the large form.
#[test]
fn every_arithmetic_engine_refusal_is_a_decline_at_its_own_step_514() {
    use crate::script::op::OP_NUMEQUAL;
    use crate::script::ExecutionContext;
    use num_bigint::BigInt;
    let wide = |negative: bool| {
        let mut bytes = vec![0xff; 23];
        bytes.push(if negative { 0xff } else { 0x7f });
        bytes
    };
    let push = |script: &mut Vec<u8>, bytes: &[u8]| {
        script.push(u8::try_from(bytes.len()).unwrap_or_else(|e| panic!("{e}")));
        script.extend_from_slice(bytes);
    };
    let (pos, neg) = (wide(false), wide(true));
    let (a, b) = (big_of_script_bytes(&pos), big_of_script_bytes(&neg));
    let short = big_of_script_bytes(&[0xff; 20]);
    let cases: [(u8, &[&BigInt], BigInt); 9] = [
        (OP_1ADD, &[&a], &a + 1),
        (OP_1SUB, &[&b], &b - 1),
        (OP_2MUL, &[&a], &a * 2),
        (OP_2DIV, &[&b], &b / 2),
        (OP_ADD, &[&a, &a], &a + &a),
        (OP_SUB, &[&a, &b], &a - &b),
        (OP_MUL, &[&a, &b], &a * &b),
        (OP_DIV, &[&b, &short], &b / &short),
        (OP_MOD, &[&a, &short], &a % &short),
    ];
    for (opcode, operands, answer) in cases {
        let mut unlock = Vec::new();
        for operand in operands {
            push(&mut unlock, &script_bytes_of_big(operand));
        }
        let mut lock = vec![opcode];
        push(&mut lock, &script_bytes_of_big(&answer));
        lock.push(OP_NUMEQUAL);
        let ran = validate(&unlock, &lock);
        assert!(matches!(ran, Ok(true)), "{opcode:#x} with room: {ran:?}");
        let refused = crate::primitives::number::with_engine_grants(operands.len(), || {
            validate(&unlock, &lock)
        });
        let error = refused
            .err()
            .unwrap_or_else(|| panic!("{opcode:#x} ran with its buffer refused"));
        assert!(
            error.resource_limit.is_some(),
            "{opcode:#x}: a verdict, not a decline: {}",
            error.message
        );
        assert_eq!(
            (error.context, error.program_counter),
            (ExecutionContext::LockingScript, 0),
            "{opcode:#x}: declined past its own step: {}",
            error.message
        );
    }
}
