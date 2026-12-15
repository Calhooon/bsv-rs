//! Arithmetic guard metadata stays off the heap (#378). For single-digit
//! operands num-bigint allocates the two decode buffers and `ScriptNum` the
//! one-byte result; the interpreter needs no additional allocation. Under the
//! unstable `a8-numbers` the operands are read into the engine's inline form
//! and only the result's encoding is allocated: one block of one byte (#514,
//! the design's step L6).
#![cfg(feature = "script")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test assertions

use bsv_rs::script::{op::*, LockingScript, Script, Spend, SpendParams, UnlockingScript};

#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

#[path = "support/heap_count.rs"]
mod heap_count;

/// A spend of `OP_2 OP_3 OP_MUL` stepped to the multiplication.
fn spend_at_the_multiplication() -> Spend {
    let mut lock = Script::new();
    lock.write_opcode(OP_2)
        .write_opcode(OP_3)
        .write_opcode(OP_MUL);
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
        memory_limit: None,
        work_limit: None,
    });
    spend.step().unwrap();
    spend.step().unwrap();
    spend
}

#[test]
fn arithmetic_guard_metadata_allocates_nothing() {
    // The least of several counts of the step, each on a spend prepared
    // before its profiler starts: the harness's own thread can add to one
    // (`support/heap_count.rs`). The spend is kept past the count, so the
    // live figure holds the result it pushed. The two pushes run before the
    // profiler starts, so the interpreter's small-integer constants, filled
    // once a process, are in no count.
    let (counted, (done, _spend)) =
        heap_count::least_heap(spend_at_the_multiplication, |mut spend| {
            let done = spend.step().unwrap();
            (done, spend)
        });
    assert!(done);
    #[cfg(not(feature = "a8-numbers"))]
    {
        assert!(counted.blocks <= 3, "{counted:?}");
        assert!(counted.bytes <= 17, "{counted:?}");
    }
    #[cfg(feature = "a8-numbers")]
    assert_eq!((counted.blocks, counted.bytes), (1, 1), "{counted:?}");
    assert_eq!(counted.live, 1, "{counted:?}");
}
