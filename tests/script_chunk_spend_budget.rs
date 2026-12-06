//! The `Spend` construction chunk budget: a caller's `memory_limit` bounds the
//! script-to-chunks materialisation of a verify (one shared budget across both
//! scripts), and no budget set reads a many-opcode script as the default mode's
//! uncapped `Spend` does. These pins check the construction verdict (a resource
//! decline, or an admitted script), not the live heap, so they are safe under
//! parallel test threads (no `dhat` global allocator).
#![cfg(feature = "script")]
#![allow(clippy::result_large_err)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code

use bsv_rs::primitives::bsv::sighash::TxOutput;
use bsv_rs::script::chunk::ScriptChunk;
use bsv_rs::script::{LockingScript, ScriptResource, Spend, SpendParams, UnlockingScript};

/// A set chunk-header budget: a script past it declines at construction before
/// the allocation. Floored at the 32 MB default by `materialise_chunks`.
const BUDGET: usize = 32_000_000;

/// A locking script of `n` single-byte non-push opcodes (`OP_NOP`): `n` chunks,
/// no push data.
fn many_opcode_script(n: usize) -> Vec<u8> {
    vec![0x61; n] // OP_NOP
}

/// Builds a default-mode spend of `locking` by a trivial push-only unlocking,
/// under the chunk-header budget `memory_limit`.
fn spend_of(locking: &[u8], memory_limit: Option<usize>) -> Spend {
    Spend::new(SpendParams {
        source_txid: [0x11; 32],
        source_output_index: 0,
        source_satoshis: 1_000,
        locking_script: LockingScript::from_binary(locking).unwrap(),
        transaction_version: 2,
        other_inputs: Vec::new(),
        outputs: vec![TxOutput {
            satoshis: 900,
            script: vec![0x51],
        }],
        input_index: 0,
        unlocking_script: UnlockingScript::from_binary(&[0x51]).unwrap(),
        input_sequence: 0xffff_ffff,
        lock_time: 0,
        memory_limit,
        work_limit: Some(50_000_000),
    })
}

#[test]
fn a_spend_with_no_budget_reads_a_many_opcode_script_as_the_default_mode_does() {
    // With no budget set the chunk materialisation is uncapped, as the default
    // mode's `Spend` is: a script past the default chunk ceiling is materialised
    // and judged, NOT declined at construction. The count exceeds the native
    // ceiling (DEFAULT_CHUNK_HEADER_LIMIT / size_of::<ScriptChunk>()) so a budget
    // of the default would have declined it (guards the `None` => uncapped arm in
    // src/script/spend/limits.rs).
    let over_default = (BUDGET / core::mem::size_of::<ScriptChunk>()) + 100_000;
    let locking = many_opcode_script(over_default);
    let verdict = spend_of(&locking, None).validate();
    // A push-only unlocking (`OP_1`) then `OP_NOP` x N leaves a single truthy
    // item at version 2 (relaxed): a normal valid verdict, not a resource
    // decline. The point is only that construction did not refuse it for size.
    assert_eq!(
        verdict.as_ref().err().and_then(|e| e.resource_limit),
        None,
        "no budget set must not decline a {over_default}-opcode script at construction",
    );
    assert_eq!(
        verdict.ok(),
        Some(true),
        "the uncapped spend judges the script"
    );
}

#[test]
fn the_chunk_budget_is_shared_across_both_scripts() {
    // ONE budget shared across both scripts, not `budget` per script: an
    // unlocking script that consumes most of a set budget leaves a smaller
    // remainder for the locking script, which declines against it at
    // construction. Guards the `remaining = budget - unlocking` charge in
    // src/script/spend/limits.rs: a per-script `chunks_within(budget)` would
    // admit the locking script and no decline would fire.
    // The set budget is floored at the 32 MB default, `BUDGET / size_of::<ScriptChunk>()`
    // chunks on this target (1,000,000 where pointers are 64 bits wide, 2,000,000
    // where they are 32); each script alone holds 0.6 of that, together 1.2.
    let per = BUDGET / core::mem::size_of::<ScriptChunk>() / 10 * 6;
    let unlocking = vec![0x51u8; per]; // OP_1 opcode chunks, under the budget alone
    let locking = vec![0x61u8; per]; // OP_NOP chunks, under the budget alone
    let mut spend = spend_with_unlocking(&unlocking, &locking, Some(BUDGET));
    let err = spend
        .validate()
        .expect_err("the two scripts together exceed the shared budget");
    assert_eq!(
        err.resource_limit.map(|limit| limit.resource),
        Some(ScriptResource::ElementSize),
        "the locking script declines against the remainder the unlocking left: {}",
        err.message
    );
    // Reported against the one budget the two share: the budget itself and
    // the headers both scripts had charged when it was crossed, never the
    // remainder alone.
    let limit = err.resource_limit.unwrap();
    assert_eq!(limit.limit, BUDGET as u64, "the budget, not the remainder");
    assert!(
        limit.attempted > BUDGET as u64,
        "the headers both scripts had charged, {} bytes, pass the budget",
        limit.attempted
    );
    assert_eq!(
        err.message,
        format!(
            "Script chunk headers reach {} bytes, past the budget of {BUDGET} bytes",
            limit.attempted
        )
    );
}

#[test]
fn a_declined_spend_declines_at_step_too() {
    // The construction decline is reported by `step` as well as `validate`:
    // a caller that steps never executes a script whose chunks were declined.
    let locking = many_opcode_script(2_000_000);
    let mut spend = spend_of(&locking, Some(BUDGET));
    let err = spend.step().expect_err("a declined spend declines at step");
    assert_eq!(
        err.resource_limit.map(|limit| limit.resource),
        Some(ScriptResource::ElementSize),
        "{}",
        err.message
    );
    assert_eq!(err.resource_limit.unwrap().limit, BUDGET as u64);
}

#[test]
fn a_small_memory_limit_keeps_the_chunk_floor() {
    // A stack budget far below the chunk floor does not lower the chunk
    // budget below 32,000,000 bytes: a 100,000-opcode script is materialised
    // and run, not declined at construction.
    let locking = many_opcode_script(100_000);
    let verdict = spend_of(&locking, Some(1)).validate();
    assert_ne!(
        verdict
            .as_ref()
            .err()
            .and_then(|e| e.resource_limit)
            .map(|limit| limit.resource),
        Some(ScriptResource::ElementSize),
        "the chunk floor admits the script: {:?}",
        verdict.as_ref().err().map(|e| &e.message)
    );
}

/// A spend of `locking` by `unlocking`, under the chunk-header budget.
fn spend_with_unlocking(unlocking: &[u8], locking: &[u8], memory_limit: Option<usize>) -> Spend {
    Spend::new(SpendParams {
        source_txid: [0x11; 32],
        source_output_index: 0,
        source_satoshis: 1_000,
        locking_script: LockingScript::from_binary(locking).unwrap(),
        transaction_version: 2,
        other_inputs: Vec::new(),
        outputs: vec![TxOutput {
            satoshis: 900,
            script: vec![0x51],
        }],
        input_index: 0,
        unlocking_script: UnlockingScript::from_binary(unlocking).unwrap(),
        input_sequence: 0xffff_ffff,
        lock_time: 0,
        memory_limit,
        work_limit: Some(50_000_000),
    })
}
