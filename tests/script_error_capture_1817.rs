//! The interpreter's error carries, in its `stack` and `alt_stack` fields, a
//! best-effort copy of the stacks for debugging. A full copy holds the stacks'
//! bytes a second time; when a caller sets a `memory_limit`, a large copy is
//! bounded by the budget the stacks themselves are bounded by, so a refusal
//! taken with large stacks near the budget does not hold a second copy beside
//! them. A small copy is always kept. These tests drive the public `Spend`
//! door and read the public error fields.
#![cfg(feature = "script")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test assertions

use bsv_rs::script::op::{OP_CAT, OP_DUP};
use bsv_rs::script::{
    LockingScript, Script, ScriptEvaluationError, Spend, SpendParams, UnlockingScript,
};

/// One stack element large enough that a copy of it is weighed against the
/// budget rather than kept as a negligible transient.
const ELEMENT: usize = 200_000;

/// A spend whose locking script pushes one `ELEMENT`-byte element and then
/// runs `opcode`, under the caller's `memory_limit`; its refusal.
fn refuse(memory_limit: Option<usize>, opcode: u8) -> ScriptEvaluationError {
    let mut lock = Script::new();
    lock.write_bin(&vec![0u8; ELEMENT]).write_opcode(opcode);
    let mut spend = Spend::new(SpendParams {
        source_txid: [0; 32],
        source_output_index: 0,
        source_satoshis: 1000,
        locking_script: LockingScript::from_script(lock),
        transaction_version: 2,
        other_inputs: vec![],
        outputs: vec![],
        input_index: 0,
        unlocking_script: UnlockingScript::new(),
        input_sequence: u32::MAX,
        lock_time: 0,
        memory_limit,
        work_limit: None,
    });
    spend.validate().expect_err("the script refuses")
}

/// A resource decline taken with the main stack near a caller's memory budget
/// carries no second copy of that stack: the capture is empty, while the byte
/// count the error reports is unchanged. The element is pushed (200 kB of a
/// 300 kB budget), then `OP_DUP` would double it past the budget and is
/// declined with the element still on the stack; a full copy would hold the
/// element's bytes a second time beside the live stack.
#[test]
fn a_resource_decline_near_a_memory_budget_carries_no_second_copy_of_the_stack() {
    let error = refuse(Some(300_000), OP_DUP);
    assert!(
        error.is_resource_limit(),
        "the refusal is a resource decline"
    );
    assert_eq!(error.stack_mem, ELEMENT, "the byte count the error reports");
    assert!(
        error.stack.is_empty(),
        "no second copy of the near-budget stack"
    );
    assert!(error.alt_stack.is_empty());
}

/// The same bound holds for a verdict refusal, not a resource decline alone:
/// every refusal reaches the one error constructor, so a verdict taken with
/// the main stack near a caller's budget carries no second copy either.
/// `OP_CAT` wants two items and finds one, the element still present.
#[test]
fn a_verdict_near_a_memory_budget_carries_no_second_copy_of_the_stack() {
    let error = refuse(Some(300_000), OP_CAT);
    assert!(
        !error.is_resource_limit(),
        "the refusal is a verdict, not a decline"
    );
    assert_eq!(error.stack_mem, ELEMENT, "the byte count the error reports");
    assert!(
        error.stack.is_empty(),
        "no second copy of the near-budget stack"
    );
    assert!(error.alt_stack.is_empty());
}

/// The capture is bounded by the budget, not disabled whenever a budget is
/// set: under a budget with room for a full copy beside the live stack, the
/// refusal keeps the full stack. The same 200 kB stack is captured in full
/// under a 1 MB budget.
#[test]
fn a_refusal_under_a_budget_with_room_keeps_the_full_stack() {
    let error = refuse(Some(1_000_000), OP_CAT);
    assert!(!error.is_resource_limit());
    assert_eq!(error.stack_mem, ELEMENT);
    assert_eq!(
        error.stack,
        vec![vec![0u8; ELEMENT]],
        "the full stack is captured"
    );
    assert!(error.alt_stack.is_empty());
}

/// With no memory budget the capture is the full stack: a refusal copies the
/// whole stack into the error. The default evaluation mode sets no budget, so
/// its error carries the full stack.
#[test]
fn with_no_memory_budget_a_refusal_keeps_the_full_stack_capture() {
    let error = refuse(None, OP_CAT);
    assert!(!error.is_resource_limit());
    assert_eq!(error.stack_mem, ELEMENT);
    assert_eq!(
        error.stack,
        vec![vec![0u8; ELEMENT]],
        "the full stack is captured"
    );
    assert!(error.alt_stack.is_empty());
}
