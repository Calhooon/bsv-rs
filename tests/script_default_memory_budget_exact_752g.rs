//! The default memory budget is its figure exactly (GHSA-752g-c73c-cpq3), read
//! on the heap within 1,000 bytes. `dhat` counts every thread of the process,
//! and libtest's own thread allocates as it starts a test and records another's
//! end, which no lock the tests share holds back; so this test is the only one
//! of its file. The budget's other tests, whose margins are wide, are in
//! `script_default_memory_budget_752g.rs`.
#![cfg(feature = "script")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use bsv_rs::script::op::{OP_1, OP_ADD, OP_DIV, OP_DROP, OP_DUP, OP_NUM2BIN};
use bsv_rs::script::{
    LockingScript, Script, ScriptChunk, ScriptResource, ScriptResourceLimit, Spend, SpendParams,
    UnlockingScript,
};

#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

/// The budget of a caller who sets none.
const DEFAULT: usize = 32_000_000;
/// Two operands of this length and an `OP_DIV`'s charge pass the budget.
const QUOTIENT: u32 = 2_700_000;
/// The longest two operands an `OP_ADD` takes under the default budget: they
/// and its charge of twice their bytes beside the headers of [`spend`]'s 7
/// chunks, 32,000,000 bytes exactly on 64-bit pointers.
const SUM_AT: u32 = ((DEFAULT - 7 * size_of::<ScriptChunk>()) / 6) as u32;

/// `OP_1 <n> OP_NUM2BIN OP_DUP <opcode> OP_DROP OP_1` with no budget set:
/// `None` when it is valid, else its decline.
fn spend(n: u32, opcode: u8) -> Option<ScriptResourceLimit> {
    let mut lock = Script::new();
    lock.write_opcode(OP_1)
        .write_bin(&n.to_le_bytes())
        .write_opcode(OP_NUM2BIN)
        .write_opcode(OP_DUP)
        .write_opcode(opcode)
        .write_opcode(OP_DROP)
        .write_opcode(OP_1);
    let answer = Spend::new(SpendParams {
        source_txid: [0; 32],
        source_output_index: 0,
        source_satoshis: 1_000,
        locking_script: LockingScript::from_binary(&lock.to_binary()).unwrap(),
        transaction_version: 2,
        other_inputs: vec![],
        outputs: vec![],
        input_index: 0,
        unlocking_script: UnlockingScript::new(),
        input_sequence: u32::MAX,
        lock_time: 0,
        memory_limit: None,
        work_limit: None,
    })
    .validate();
    match answer {
        Ok(valid) => {
            assert!(valid);
            None
        }
        Err(error) => Some(error.resource_limit.expect("a decline, never a verdict")),
    }
}

/// The figure is the budget exactly: a sum that fills it is computed and holds
/// no more, one of operands a byte longer is declined, and so is a division
/// past it.
#[test]
fn the_default_budget_admits_a_step_of_exactly_its_figure_752g() {
    let profiler = dhat::Profiler::builder().testing().build();
    let answer = spend(SUM_AT, OP_ADD);
    let peak = dhat::HeapStats::get().max_bytes;
    drop(profiler);
    println!("{peak} bytes of heap at most");
    assert_eq!(answer, None);
    // the budget, and the few hundred bytes a run's own fields take
    assert!(peak <= DEFAULT + 1_000, "{peak} bytes");
    for (n, opcode) in [(SUM_AT + 1, OP_ADD), (QUOTIENT, OP_DIV)] {
        let limit = spend(n, opcode).expect("a decline");
        assert_eq!(
            (limit.resource, limit.limit),
            (ScriptResource::Stack, DEFAULT as u64)
        );
    }
}
