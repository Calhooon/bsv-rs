//! The interpreter chooses the branch the open conditionals select, the
//! executing test read from the node's conditional count (bsv-rs#1244). These
//! pin the verdict and the refusal wording for a family of nested conditionals:
//! every mix of true and false branches, an `OP_ELSE` in each position, an
//! unbalanced `OP_ENDIF`, a second `OP_ELSE`, and a deeply nested conditional,
//! built by the crate's own script writer. A count out of step with the
//! conditionals would execute a branch the conditionals skip and move one of
//! these verdicts.

#![cfg(feature = "script")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code
use bsv_rs::primitives::bsv::sighash::TxOutput;
use bsv_rs::script::op::{OP_0, OP_1, OP_ENDIF, OP_IF};
use bsv_rs::script::{LockingScript, ScriptChunk, Spend, SpendParams, UnlockingScript};

/// Run a locking script with an empty unlocking script at the given version,
/// returning the verdict or the refusal message.
fn run(locking: LockingScript, version: i32) -> Result<bool, String> {
    let mut spend = Spend::new(SpendParams {
        source_txid: [0u8; 32],
        source_output_index: 0,
        source_satoshis: 0,
        locking_script: locking,
        transaction_version: version,
        other_inputs: vec![],
        outputs: vec![TxOutput {
            satoshis: 0,
            script: vec![],
        }],
        input_index: 0,
        unlocking_script: UnlockingScript::new(),
        input_sequence: 0xffff_ffff,
        lock_time: 0,
        memory_limit: None,
        work_limit: None,
    });
    spend.validate().map_err(|e| e.message)
}

fn run_asm(asm: &str) -> Result<bool, String> {
    run(LockingScript::from_asm(asm).expect("asm parses"), 1)
}

#[test]
fn the_chosen_branch_is_the_one_the_conditionals_select_1244() {
    // True branch runs, else branch skipped: top is the true-branch value.
    assert_eq!(run_asm("OP_1 OP_IF OP_2 OP_ELSE OP_3 OP_ENDIF"), Ok(true));
    // False: the else branch runs. OP_0 leaves an empty top, which is falsey,
    // so a true branch of OP_1 and an else branch of OP_0 tell the two apart.
    assert_eq!(run_asm("OP_1 OP_IF OP_1 OP_ELSE OP_0 OP_ENDIF"), Ok(true));
    assert_eq!(
        run_asm("OP_0 OP_IF OP_1 OP_ELSE OP_0 OP_ENDIF"),
        Err("The top stack element must be truthy after script evaluation.".to_string()),
    );
    // If the false arm were executed it would push two items and break the
    // clean-stack rule; skipping it leaves exactly one.
    assert_eq!(
        run_asm("OP_0 OP_IF OP_1 OP_1 OP_ELSE OP_1 OP_ENDIF"),
        Ok(true)
    );
    // If the true arm of a false conditional ran, the clean stack would carry
    // two items.
    assert_eq!(
        run_asm("OP_1 OP_IF OP_1 OP_1 OP_ELSE OP_1 OP_ENDIF"),
        Err(
            "The clean stack rule requires exactly one item to be on the stack after script execution, found 2."
                .to_string()
        ),
    );
}

#[test]
fn a_false_conditional_nested_in_a_true_one_skips_its_body_1244() {
    // Outer true, inner false: the inner else branch runs (push the final OP_1
    // via the else). An inner-false that was not counted would run the inner
    // true arm and change the top.
    assert_eq!(
        run_asm("OP_1 OP_IF OP_0 OP_IF OP_0 OP_ELSE OP_1 OP_ENDIF OP_ENDIF"),
        Ok(true),
    );
    // Outer false: the whole body, inner conditional and all, is skipped; the
    // trailing OP_1 outside the conditional is the only value pushed.
    assert_eq!(
        run_asm("OP_0 OP_IF OP_1 OP_IF OP_1 OP_ENDIF OP_1 OP_ENDIF OP_1"),
        Ok(true),
    );
    // A true conditional revived from a false one by an OP_ELSE, under a true
    // outer: the else body runs.
    assert_eq!(
        run_asm("OP_1 OP_IF OP_0 OP_IF OP_1 OP_ELSE OP_1 OP_ENDIF OP_ENDIF"),
        Ok(true),
    );
}

#[test]
fn an_unbalanced_or_doubled_conditional_is_refused_in_its_words_1244() {
    assert_eq!(
        run_asm("OP_1 OP_IF OP_1"),
        Err("Every OP_IF, OP_NOTIF, or OP_ELSE must be terminated with OP_ENDIF prior to the end of the script.".to_string()),
    );
    assert_eq!(
        run_asm("OP_1 OP_ENDIF"),
        Err("OP_ENDIF requires a preceeding OP_IF.".to_string()),
    );
    assert_eq!(
        run_asm("OP_1 OP_ELSE OP_ENDIF"),
        Err("OP_ELSE requires a preceeding OP_IF.".to_string()),
    );
    assert_eq!(
        run_asm("OP_1 OP_IF OP_1 OP_ELSE OP_1 OP_ELSE OP_1 OP_ENDIF"),
        Err("OP_ELSE may only be used once for each OP_IF or OP_NOTIF after Genesis.".to_string()),
    );
}

/// A deeply nested conditional, built here from the crate's own script chunks,
/// so the chosen branch is correct at depth.
const DEEP: usize = 4096;

#[test]
fn a_deeply_nested_conditional_executes_1244() {
    // (OP_1 OP_IF) x DEEP, OP_1, (OP_ENDIF) x DEEP: every level active, the
    // single trailing OP_1 the only survivor on the stack.
    let mut chunks: Vec<ScriptChunk> = Vec::new();
    for _ in 0..DEEP {
        chunks.push(ScriptChunk::new_opcode(OP_1));
        chunks.push(ScriptChunk::new_opcode(OP_IF));
    }
    chunks.push(ScriptChunk::new_opcode(OP_1));
    for _ in 0..DEEP {
        chunks.push(ScriptChunk::new_opcode(OP_ENDIF));
    }
    assert_eq!(run(LockingScript::from_chunks(chunks), 1), Ok(true));
}

#[test]
fn a_deep_body_skipped_by_an_outer_false_is_not_executed_1244() {
    // OP_0 OP_IF (OP_1 OP_IF) x DEEP OP_1 (OP_ENDIF) x DEEP OP_ENDIF OP_1.
    // The outer conditional is false, so the whole deep body is skipped and the
    // final OP_1 is the only value pushed. Were the outer-false ever lost from
    // the count on the way down, the deep body's OP_1 would execute and the
    // clean-stack rule would see two items.
    let mut chunks: Vec<ScriptChunk> = Vec::new();
    chunks.push(ScriptChunk::new_opcode(OP_0));
    chunks.push(ScriptChunk::new_opcode(OP_IF));
    for _ in 0..DEEP {
        chunks.push(ScriptChunk::new_opcode(OP_1));
        chunks.push(ScriptChunk::new_opcode(OP_IF));
    }
    chunks.push(ScriptChunk::new_opcode(OP_1));
    for _ in 0..DEEP {
        chunks.push(ScriptChunk::new_opcode(OP_ENDIF));
    }
    chunks.push(ScriptChunk::new_opcode(OP_ENDIF));
    chunks.push(ScriptChunk::new_opcode(OP_1));
    assert_eq!(run(LockingScript::from_chunks(chunks), 1), Ok(true));
}
