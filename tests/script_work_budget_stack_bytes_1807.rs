//! A caller's work budget charges the bytes of each element pushed onto either
//! stack, so an opt-in `work_limit` bounds the running cost of the
//! size-dependent opcodes (the big-number arithmetic and the element copies and
//! builds), not only the opcode count. Every charge precedes its work; without
//! a budget the charge is a no-op and the default mode is unchanged. The proof
//! is a size asked (the charged units), never a clock or a large allocation:
//! every operand is a few hundred kilobytes, bounded and quick.
#![cfg(feature = "script")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use bsv_rs::script::{LockingScript, ScriptResource, Spend, SpendParams, UnlockingScript};

const K: usize = 100_000;

/// A PUSHDATA4 of `n` bytes of 0xff (read as an `n`-byte script number).
fn pushdata4(n: usize) -> Vec<u8> {
    let mut v = vec![0x4eu8];
    v.extend_from_slice(&(n as u32).to_le_bytes());
    v.extend(std::iter::repeat_n(0xffu8, n));
    v
}

fn spend(unlock: &[u8], work_limit: Option<u64>) -> Spend {
    spend_limited(unlock, work_limit, None)
}

fn spend_limited(unlock: &[u8], work_limit: Option<u64>, memory_limit: Option<usize>) -> Spend {
    Spend::new(SpendParams {
        source_txid: [0u8; 32],
        source_output_index: 0,
        source_satoshis: 1_000,
        locking_script: LockingScript::new(),
        transaction_version: 2, // default mode relaxes push-only above v1 (#816)
        other_inputs: vec![],
        outputs: vec![],
        input_index: 0,
        unlocking_script: UnlockingScript::from_binary(unlock).unwrap(),
        input_sequence: 0xffff_ffff,
        lock_time: 0,
        memory_limit,
        work_limit,
    })
}

/// Two `K`-byte numbers and `OP_MUL` (a bounded ~200 KB product).
fn mul_script() -> Vec<u8> {
    let mut s = pushdata4(K);
    s.extend(pushdata4(K));
    s.push(0x95); // OP_MUL
    s
}

fn work_declined(spend: &Result<bool, bsv_rs::script::ScriptEvaluationError>) -> bool {
    matches!(
        spend,
        Err(e) if e.resource_limit.as_ref().map(|l| l.resource) == Some(ScriptResource::Work)
    )
}

#[test]
fn a_work_budget_charges_the_bytes_pushed_onto_the_stack() {
    // A single K-byte push, with a budget large enough to complete: the charged
    // work reflects the K bytes written to the stack, not just the one opcode.
    let mut sp = spend(&pushdata4(K), Some(10_000_000));
    let r = sp.validate();
    assert!(
        r.is_ok(),
        "the push completes under a generous budget: {r:?}"
    );
    assert!(
        sp.work_spent() >= K as u64,
        "work_spent={} should reflect the {K} bytes pushed",
        sp.work_spent()
    );
}

#[test]
fn a_tight_work_budget_bounds_a_large_operand_multiply() {
    // A tight budget now bounds the whole size-dependent evaluation: the op is
    // declined as a resource limit (Work), never a verdict.
    let mut sp = spend(&mul_script(), Some(1_000));
    let r = sp.validate();
    assert!(
        work_declined(&r),
        "a {K}-byte multiply must decline under work_limit=1000: {r:?}"
    );
}

#[test]
fn a_tight_work_budget_bounds_repeated_copies() {
    // One K-byte push, then three OP_DUP copies. A budget that admits the opening
    // push but not the copies declines on a copy: a copy writes its bytes too.
    let mut s = pushdata4(K);
    s.push(0x76); // OP_DUP
    s.push(0x76);
    s.push(0x76);
    let mut sp = spend(&s, Some((K as u64) + (K as u64) / 2)); // 1.5 * K
    let r = sp.validate();
    assert!(
        work_declined(&r),
        "repeated copies of a {K}-byte element must decline under 1.5*K: {r:?}"
    );
}

#[test]
fn the_default_mode_completes_without_a_budget() {
    // No budget: the charge is a no-op and the evaluation is unchanged.
    let mut sp = spend(&mul_script(), None);
    assert!(sp.validate().is_ok(), "default (no budget) completes");
}

/// The stack-bytes charge precedes the stack memory reservation: on one push
/// whose `work_limit` and `memory_limit` are both too small to admit it, the
/// charge runs before the reservation, so the decline is `Work`, not the stack
/// memory budget's `Stack`. Moving the charge after `reserve_stack` flips this
/// push to `Stack` (the plant that no shipped or new test caught before this pin).
#[test]
fn a_push_charges_work_before_it_reserves_the_stack_1807() {
    // One K-byte push. work_limit (K/2) and memory_limit (K/2) are each below
    // K, so either budget alone would refuse this push; the order decides which.
    let mut sp = spend_limited(&pushdata4(K), Some((K as u64) / 2), Some(K / 2));
    let r = sp.validate();
    let resource = match &r {
        Err(e) => e.resource_limit.as_ref().map(|l| l.resource),
        Ok(_) => None,
    };
    assert_eq!(
        resource,
        Some(ScriptResource::Work),
        "a push whose work charge and stack reservation both overflow must \
         decline as Work (the charge precedes the reservation), not Stack: {r:?}"
    );
}
