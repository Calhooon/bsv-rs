//! `OP_BIN2NUM` and `OP_NUM2BIN` charge their value operand's decode against
//! the step memory budget before it is allocated, as every other number read
//! is, so a caller's `memory_limit` bounds these two doors too. Under a set
//! budget, a value operand whose decode would pass the budget is a resource
//! decline ([`ScriptResource::Stack`]), not a verdict, and a value operand that
//! fits the budget is read, declined by its size at neither door. The default
//! mode's budget is unbounded, so no input is refused by its size there, as at
//! the number read, the numeric shifts and the splice operands.
//!
//! Every fixture is this file's own small script; no network, no services.
#![cfg(feature = "script")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code: a failed unwrap is the test failing

use bsv_rs::script::op::{OP_1, OP_BIN2NUM, OP_NUM2BIN};
use bsv_rs::script::{LockingScript, Script, ScriptResource, Spend, SpendParams, UnlockingScript};

/// A script number of `len` bytes with the widest positive magnitude it holds,
/// so its minimal encoding is `len` bytes (its top byte is `0x7f`).
fn widest(len: usize) -> Vec<u8> {
    let mut bytes = vec![0xff; len];
    bytes[len - 1] = 0x7f;
    bytes
}

/// A default-mode `Spend` of `unlock` against `lock` under `memory_limit`.
fn spend(unlock: Script, lock: Script, memory_limit: Option<usize>) -> Spend {
    Spend::new(SpendParams {
        source_txid: [0u8; 32],
        source_output_index: 0,
        source_satoshis: 1_000,
        locking_script: LockingScript::from_script(lock),
        transaction_version: 1,
        other_inputs: vec![],
        outputs: vec![],
        input_index: 0,
        unlocking_script: UnlockingScript::from_script(unlock),
        input_sequence: 0xffff_ffff,
        lock_time: 0,
        memory_limit,
        work_limit: None,
    })
}

/// A value operand whose decode is charged over the budget below, its length
/// past the reservation floor's half so the charge is tested (`number_room`
/// skips a charge under the floor); its own pushed bytes still fit the budget.
const OPERAND: usize = 70_000;

/// Holds the pushed operand on the stack, but not the decode's larger working
/// set.
const BUDGET: usize = 100_000;

/// A resource decline carrying the stack budget, not a verdict.
fn is_stack_decline(err: &bsv_rs::script::ScriptEvaluationError) -> bool {
    err.is_resource_limit()
        && matches!(
            err.resource_limit.as_ref().map(|r| r.resource),
            Some(ScriptResource::Stack)
        )
}

#[test]
fn the_value_operand_decode_of_both_doors_is_charged_against_the_budget_1541() {
    // OP_BIN2NUM: the sole operand's decode.
    let mut bin_unlock = Script::new();
    bin_unlock.write_bin(&widest(OPERAND));
    let mut bin_lock = Script::new();
    bin_lock.write_opcode(OP_BIN2NUM);
    let err = spend(bin_unlock, bin_lock, Some(BUDGET))
        .validate()
        .expect_err("OP_BIN2NUM must charge its value operand's decode");
    assert!(
        is_stack_decline(&err),
        "OP_BIN2NUM decode must decline against the budget, got {err:?}"
    );

    // OP_NUM2BIN: the value operand's decode, with a size operand of one byte
    // (the decode is charged before the size-versus-value length check).
    let mut num_unlock = Script::new();
    num_unlock.write_bin(&widest(OPERAND));
    num_unlock.write_opcode(OP_1);
    let mut num_lock = Script::new();
    num_lock.write_opcode(OP_NUM2BIN);
    let err = spend(num_unlock, num_lock, Some(BUDGET))
        .validate()
        .expect_err("OP_NUM2BIN must charge its value operand's decode");
    assert!(
        is_stack_decline(&err),
        "OP_NUM2BIN decode must decline against the budget, got {err:?}"
    );
}

#[test]
fn an_unbounded_budget_does_not_refuse_the_same_operand_by_its_size_1541() {
    // The default mode's budget is unbounded, so the same operand is read, not
    // refused for its size: no resource decline (it is a plain verdict either
    // way, never a ScriptResource decline).
    let mut bin_unlock = Script::new();
    bin_unlock.write_bin(&widest(OPERAND));
    let mut bin_lock = Script::new();
    bin_lock.write_opcode(OP_BIN2NUM);
    match spend(bin_unlock, bin_lock, None).validate() {
        Ok(_) => {}
        Err(err) => assert!(
            !err.is_resource_limit(),
            "an unbounded budget must not refuse the operand by its size, got {err:?}"
        ),
    }
}

/// A value operand whose decode is charged well under a set budget (its length
/// past the reservation floor's half so the charge is tested, its push and its
/// charge both within the budget).
const UNDER_OPERAND: usize = 40_000;

/// Comfortably above the pushed operand and its decode's working set.
const UNDER_BUDGET: usize = 300_000;

#[test]
fn a_value_operand_that_fits_a_set_budget_is_read_at_both_doors_1541() {
    // OP_BIN2NUM: the operand's decode fits the budget, so it is read, not
    // declined for its size; the budget does not over-refuse a fitting operand.
    let mut bin_unlock = Script::new();
    bin_unlock.write_bin(&widest(UNDER_OPERAND));
    let mut bin_lock = Script::new();
    bin_lock.write_opcode(OP_BIN2NUM);
    match spend(bin_unlock, bin_lock, Some(UNDER_BUDGET)).validate() {
        Ok(_) => {}
        Err(err) => assert!(
            !err.is_resource_limit(),
            "OP_BIN2NUM must not refuse a fitting value operand by its size, got {err:?}"
        ),
    }

    // OP_NUM2BIN: the value operand's decode fits the budget, so it is not
    // declined; whatever the size-versus-value length check then decides is a
    // verdict, not a resource decline.
    let mut num_unlock = Script::new();
    num_unlock.write_bin(&widest(UNDER_OPERAND));
    num_unlock.write_opcode(OP_1);
    let mut num_lock = Script::new();
    num_lock.write_opcode(OP_NUM2BIN);
    match spend(num_unlock, num_lock, Some(UNDER_BUDGET)).validate() {
        Ok(_) => {}
        Err(err) => assert!(
            !err.is_resource_limit(),
            "OP_NUM2BIN must not refuse a fitting value operand by its size, got {err:?}"
        ),
    }
}
