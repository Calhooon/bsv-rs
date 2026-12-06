//! The push-only gate on the verify path (version ≤ 1, where the default mode
//! requires a push-only unlocking script) judges the unlocking script by the
//! chunks already materialised under the budget in force, not a default size
//! ceiling of its own. So a caller that sets nothing reads every genuinely
//! push-only script the reference's `Spend` reads, however many opcodes it
//! holds, and a caller's set budget declines a long script before the
//! allocation, in the resource class, rather than reading it as not push-only.
//!
//! These pins check the verdict (an admitted push-only script that proceeds to
//! execution, or a resource decline), not the live heap, so they are safe under
//! parallel test threads (no `dhat` global allocator).
#![cfg(feature = "script")]
#![allow(clippy::result_large_err)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code

use bsv_rs::primitives::bsv::sighash::TxOutput;
use bsv_rs::script::chunk::ScriptChunk;
use bsv_rs::script::{LockingScript, ScriptResource, Spend, SpendParams, UnlockingScript};

/// The default chunk-header ceiling of the decoders (`DEFAULT_CHUNK_HEADER_LIMIT`),
/// mirrored here as the budget floor.
const DEFAULT_CEILING: usize = 32_000_000;

/// A genuinely push-only unlocking script of `n` single-byte push opcodes
/// (`OP_1`), each a chunk of its own: at `n` past the native ceiling
/// (`DEFAULT_CEILING / size_of::<ScriptChunk>()`), a script a gate with a
/// default ceiling of its own would refuse; the whole script is push-only.
fn push_only_past_the_ceiling() -> Vec<u8> {
    let n = DEFAULT_CEILING / core::mem::size_of::<ScriptChunk>() + 50_000;
    vec![0x51; n] // OP_1, a push opcode (op <= OP_16)
}

/// A version-1 spend (push-only required) of `locking` by `unlocking`, under the
/// chunk-header budget `memory_limit`.
fn spend_v1(unlocking: &[u8], locking: &[u8], memory_limit: Option<usize>) -> Spend {
    Spend::new(SpendParams {
        source_txid: [0x11; 32],
        source_output_index: 0,
        source_satoshis: 1_000,
        locking_script: LockingScript::from_binary(locking).unwrap(),
        transaction_version: 1,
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
        work_limit: None,
    })
}

#[test]
fn a_push_only_unlocking_past_the_default_ceiling_reads_with_no_budget() {
    // Direction 1 (a caller who sets nothing reads what the reference reads):
    // a genuinely push-only unlocking script past the default chunk ceiling,
    // no budget set. The gate must NOT refuse it for size: it passes the
    // push-only check and execution proceeds (here to the clean-stack rule,
    // since the pushes leave many items). Guards the gate's judgement on the
    // materialised chunks in src/script/spend/mod.rs: reverting it to
    // `Script::is_push_only` reddens this (the push-only refusal returns).
    let unlocking = push_only_past_the_ceiling();
    let verdict = spend_v1(&unlocking, &[], None).validate();
    let err = verdict.expect_err("the pushes leave many items, so the clean stack rule refuses");
    assert!(
        !err.message.contains("push operations"),
        "the gate must not read a genuinely push-only script as not push-only: {}",
        err.message
    );
    assert!(
        err.message.contains("clean stack"),
        "execution proceeds past the gate to the clean-stack rule: {}",
        err.message
    );
    assert_eq!(
        err.resource_limit, None,
        "no budget set is a verdict, not a resource decline",
    );
}

#[test]
fn a_push_only_unlocking_past_the_default_ceiling_reads_under_a_budget_that_admits_it() {
    // Direction 1 again, under a set budget LARGER than the script: the gate
    // follows the caller's budget, not a hidden default ceiling. The script's
    // chunk headers (~33.6 MB native) fit a 64 MB budget, so materialisation
    // does not decline; the gate then judges the complete chunks and admits
    // the push-only script. Reverting the gate to `Script::is_push_only`
    // reddens this (its hidden 32 MB default refuses despite the 64 MB budget).
    let unlocking = push_only_past_the_ceiling();
    let verdict = spend_v1(&unlocking, &[], Some(64_000_000)).validate();
    let err = verdict.expect_err("the pushes leave many items, so the clean stack rule refuses");
    assert!(
        !err.message.contains("push operations"),
        "a budget that admits the script must not have the gate refuse it: {}",
        err.message
    );
    assert!(
        err.message.contains("clean stack"),
        "execution proceeds past the gate to the clean-stack rule: {}",
        err.message
    );
}

#[test]
fn a_push_only_unlocking_past_a_tight_budget_declines_in_the_resource_class() {
    // Direction 2 (the check applies under the budget a caller sets): the same
    // script under a tight budget (floored at the 32 MB default) exceeds it, so
    // materialisation declines BEFORE the allocation, in the resource class, and
    // `validate` returns that decline without reaching the push-only gate. The
    // decline is never read as an invalid script and is never the push-only
    // refusal. This bound is the change's own, absent from beta's unbounded gate.
    let unlocking = push_only_past_the_ceiling();
    let err = spend_v1(&unlocking, &[], Some(1))
        .validate()
        .expect_err("the script's chunk headers exceed the floored budget");
    assert_eq!(
        err.resource_limit.map(|limit| limit.resource),
        Some(ScriptResource::ElementSize),
        "a tight budget declines the long script in the resource class: {}",
        err.message
    );
    assert!(
        !err.message.contains("push operations"),
        "the decline is a resource limit, not the push-only verdict: {}",
        err.message
    );
}
