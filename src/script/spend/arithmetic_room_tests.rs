#![cfg(test)]

//! The arithmetic result's room (bsv-rs#374) at a small scale: the element
//! bound and the allocator's ceiling are this file's models
//! (`ELEMENT_BOUND`, `ALLOCATOR_CEILING`), so a product past them costs
//! bytes, not gigabytes. The real bound is
//! `tests/script_arithmetic_result_bound_374.rs`'s, by hand.

use super::{ALLOCATOR_CEILING, ELEMENT_BOUND};
use crate::script::evaluation_error::{ScriptEvaluationError, ScriptResource, ScriptResourceLimit};
use crate::script::flags::{ProtocolEra, ScriptFlags};
use crate::script::op::{
    OP_0, OP_1, OP_1ADD, OP_ADD, OP_DIV, OP_DROP, OP_DUP, OP_INVERT, OP_MOD, OP_MUL, OP_NIP,
    OP_NOP7, OP_NOP8, OP_NUM2BIN, OP_NUMEQUALVERIFY, OP_SIZE, OP_WITHIN,
};
use crate::script::spend::{Spend, SpendParams};
use crate::script::{LockingScript, Script, UnlockingScript};

/// A script number of `len` bytes with the largest positive magnitude it can
/// hold: `len * 8 - 1` bits.
fn widest(len: usize) -> Vec<u8> {
    let mut bytes = vec![0xff; len];
    bytes[len - 1] = 0x7f;
    bytes
}

/// `operands` pushed, then `lock`, at `version`, under `word`.
fn run(
    operands: &[Vec<u8>],
    lock: &Script,
    version: i32,
    word: Option<ScriptFlags>,
) -> Result<bool, ScriptEvaluationError> {
    let mut unlock = Script::new();
    for operand in operands {
        unlock.write_bin(operand);
    }
    let mut spend = Spend::new(SpendParams {
        source_txid: [0u8; 32],
        source_output_index: 0,
        source_satoshis: 1000,
        locking_script: LockingScript::from_script(lock.clone()),
        transaction_version: version,
        other_inputs: vec![],
        outputs: vec![],
        input_index: 0,
        unlocking_script: UnlockingScript::from_script(unlock),
        input_sequence: 0xffff_ffff,
        lock_time: 0,
        memory_limit: None,
        work_limit: None,
    });
    if let Some(word) = word {
        spend.set_flags(word);
    }
    spend.validate()
}

/// `opcode OP_DROP OP_1`.
fn then_true(opcode: u8) -> Script {
    let mut lock = Script::new();
    lock.write_opcode(opcode)
        .write_opcode(OP_DROP)
        .write_opcode(OP_1);
    lock
}

fn with_bound<T>(bound: usize, f: impl FnOnce() -> T) -> T {
    ELEMENT_BOUND.with(|b| b.set(bound));
    let out = f();
    ELEMENT_BOUND.with(|b| b.set(super::MAX_SCRIPT_ELEMENT_SIZE));
    out
}

fn declined(result: Result<bool, ScriptEvaluationError>) -> (String, ScriptResourceLimit) {
    let error = result.expect_err("a decline");
    let limit = error.resource_limit.expect("a resource limit");
    (error.message, limit)
}

/// Two 600-byte operands under a bound of 1,000: the product has at least
/// 9,597 bits, 1,200 bytes, and is declined from the operands' bytes before
/// either is decoded.
#[test]
fn a_product_past_the_element_bound_is_declined_before_its_operands_are_decoded() {
    let (message, limit) = with_bound(1000, || {
        declined(run(
            &[widest(600), widest(600)],
            &then_true(OP_MUL),
            2,
            None,
        ))
    });
    assert_eq!(
        limit,
        ScriptResourceLimit {
            resource: ScriptResource::ElementSize,
            limit: 1000,
            attempted: 1200,
            work_spent: None,
        }
    );
    assert_eq!(
        message,
        "Script element allocation has exceeded 1000 bytes: OP_MUL needs at least 1200 bytes for its result, from operands of 600 and 600 bytes."
    );
}

/// Two 500-byte operands: a product of 7,998 bits, 1,000 bytes, at the bound
/// and pushed.
#[test]
fn a_product_at_the_element_bound_is_pushed() {
    let mut lock = Script::new();
    lock.write_opcode(OP_MUL)
        .write_opcode(OP_SIZE)
        .write_number(1000)
        .write_opcode(OP_NUMEQUALVERIFY)
        .write_opcode(OP_DROP)
        .write_opcode(OP_1);
    let verdict = with_bound(1000, || run(&[widest(500), widest(500)], &lock, 2, None));
    assert_eq!(verdict.map_err(|e| e.message), Ok(true));
}

/// `OP_1ADD` of 2^7999 - 1 (1,000 bytes) is 2^7999, 1,001 bytes: nothing
/// bounds it below its operand, so its exact length is judged at the push.
#[test]
fn a_sum_one_byte_past_the_element_bound_is_declined_by_its_length() {
    let (message, limit) = with_bound(1000, || {
        declined(run(&[widest(1000)], &then_true(OP_1ADD), 2, None))
    });
    assert_eq!((limit.limit, limit.attempted), (1000, 1001));
    assert_eq!(
        message,
        "Script element allocation has exceeded 1000 bytes: OP_1ADD needs 1001 bytes for its result, from an operand of 1000 bytes."
    );
}

/// Under a word the element bound does not apply: the number-length limit
/// bounds the operands at their read (32,000,000 bytes after Chronicle on the
/// block path) and the 1,200-byte product is pushed.
#[test]
fn under_a_word_the_element_bound_does_not_bound_a_product() {
    let word = ScriptFlags::block(ProtocolEra::PostChronicle);
    let verdict = with_bound(1000, || {
        run(
            &[widest(600), widest(600)],
            &then_true(OP_MUL),
            2,
            Some(word),
        )
    });
    assert_eq!(verdict.map_err(|e| e.message), Ok(true));
}

/// A non-minimal operand at version 1 is the read's verdict before the bound
/// is judged, as the reference reads both operands before its budget test.
#[test]
fn an_operands_encoding_verdict_precedes_the_bound() {
    let mut padded = widest(600);
    padded.push(0x00);
    let error = with_bound(1000, || {
        run(&[widest(600), padded], &then_true(OP_MUL), 1, None).expect_err("the read's verdict")
    });
    assert!(!error.is_resource_limit(), "{}", error.message);
    // the reference's words in the default mode (bsv-rs#397)
    assert_eq!(error.message, "non-minimally encoded script number");
}

/// Runs `operands` then `lock` under a modelled allocator that refuses more
/// than `ceiling` bytes at once.
fn under_ceiling(
    ceiling: usize,
    operands: &[Vec<u8>],
    lock: &Script,
) -> Result<bool, ScriptEvaluationError> {
    ALLOCATOR_CEILING.with(|c| c.set(ceiling));
    let result = run(operands, lock, 2, None);
    ALLOCATOR_CEILING.with(|c| c.set(usize::MAX));
    result
}

/// The decline of a step the modelled allocator refused: no budget's limit,
/// `held` the bytes the evaluation held (both stacks and the step's operands
/// off them; `0` before the re-review of PR #370's third fold, whatever the
/// step held), the step's bytes past them attempted.
fn refused(result: Result<bool, ScriptEvaluationError>, held: u64, asked: u64) -> String {
    let (message, limit) = declined(result);
    assert_eq!(
        limit,
        ScriptResourceLimit {
            resource: ScriptResource::Stack,
            limit: held,
            attempted: held + asked,
            work_spent: None,
        }
    );
    message
}

/// `OP_MUL` of two 40,000-byte operands: the product needs at most 80,000
/// bytes, which a ceiling of 100,000 grants, and the step six times the
/// operands' 80,000 (num-bigint's Toom-3 scratch), which it refuses: the
/// decline names the step's 480,000 bytes, where the arithmetic would have
/// asked past the ceiling (bsv-rs#374, the review of PR #370's fold 2).
#[test]
fn a_product_whose_step_passes_the_allocators_ceiling_is_declined() {
    let message = refused(
        under_ceiling(
            100_000,
            &[widest(40_000), widest(40_000)],
            &then_true(OP_MUL),
        ),
        80_000,
        mul_charge(40_000, 40_000),
    );
    assert_eq!(
        message,
        format!("Stack memory usage has exceeded 80000 bytes: the allocator refused the {} bytes OP_MUL's step may need, from operands of 40000 and 40000 bytes.", mul_charge(40_000, 40_000))
    );
}

/// The charge of an `OP_MUL` step on operands of `a` and `b` bytes, in
/// figures written here by hand: 6 times their bytes, and under the unstable
/// `a8-numbers` 7 times them and the transform's tables (1,572,864 bytes on
/// 64-bit pointers, 786,432 on 32-bit ones) where the shorter operand can
/// hold the transform's threshold, `threshold_limbs` (#514, the design's steps L3
/// and L4).
fn mul_charge(a: usize, b: usize) -> u64 {
    let operands = (a + b) as u64;
    if cfg!(feature = "a8-numbers") {
        let limb = std::mem::size_of::<usize>();
        let tables = if a.min(b) + limb > threshold_limbs() * limb {
            if limb == 8 {
                1_572_864
            } else {
                786_432
            }
        } else {
            0
        };
        7 * operands + tables
    } else {
        6 * operands
    }
}

/// The transform's threshold in limbs (`MUL_NTT_THRESHOLD`) under the
/// unstable `a8-numbers`: 1,024 on 64-bit pointers, 512 on 32-bit ones; 512
/// without the flag, the length this test has always run there.
fn threshold_limbs() -> usize {
    if cfg!(feature = "a8-numbers") && std::mem::size_of::<usize>() == 8 {
        1024
    } else {
        512
    }
}

/// The charge's boundary at the transform's threshold, run through the
/// interpreter: a shorter operand one byte under what can hold the
/// threshold's limbs is
/// charged its multiple alone (at its charge it runs, one byte under it
/// declines), and one byte more is charged the tables beside it under the
/// unstable `a8-numbers` (one byte under that charge declines). The longer
/// operand holds each step past the reservation floor.
#[test]
fn the_tables_are_charged_from_the_first_length_that_reaches_the_transform_514() {
    let limb = std::mem::size_of::<usize>();
    let last_rung = (threshold_limbs() - 1) * limb;
    for shorter in [last_rung, last_rung + 1] {
        let operands = [widest(shorter), widest(9_000)];
        let charge = mul_charge(shorter, 9_000);
        let at = run_mem(
            &operands,
            &then_true(OP_MUL),
            Some(usize::try_from(charge).unwrap()),
        );
        assert_eq!(at.map_err(|e| e.message), Ok(true), "{shorter} bytes");
        let over = declined(run_mem(
            &operands,
            &then_true(OP_MUL),
            Some(usize::try_from(charge - 1).unwrap()),
        ))
        .1;
        let in_hand = (shorter + 9_000) as u64;
        assert_eq!(
            (over.limit, over.attempted),
            (charge - 1, charge + in_hand),
            "{shorter} bytes"
        );
    }
    // the tables' own figure at the boundary, read from the function that
    // charges them
    #[cfg(feature = "a8-numbers")]
    {
        let cap: u64 = if limb == 8 { 1_572_864 } else { 786_432 };
        let charge = super::super::num_int::transform_tables;
        let (last, past, long) = (widest(last_rung), widest(last_rung + 1), widest(9_000));
        assert_eq!(charge(OP_MUL, &[&last, &long]), 0);
        assert_eq!(charge(OP_MUL, &[&long, &last]), 0);
        assert_eq!(charge(OP_MUL, &[&past, &past]), cap);
        assert_eq!(charge(OP_ADD, &[&past, &past]), 0);
        assert_eq!(charge(OP_MUL, &[&past]), 0);
    }
}

/// `OP_DIV` and `OP_MOD` of a 40,000-byte dividend by a 600-byte divisor: a
/// quotient or remainder of at most 40,000 bytes, and a step of its charge
/// (`div_charge`: twelve times the operands' 40,600, six under the unstable
/// `a8-numbers` on 64-bit pointers), refused.
#[test]
fn a_division_whose_step_passes_the_allocators_ceiling_is_declined() {
    let charge = divide_514::div_charge(&widest(40_000), &widest(600));
    assert!(charge > 100_000);
    for (opcode, name) in [(OP_DIV, "OP_DIV"), (OP_MOD, "OP_MOD")] {
        let message = refused(
            under_ceiling(100_000, &[widest(40_000), widest(600)], &then_true(opcode)),
            40_600,
            charge,
        );
        assert_eq!(
            message,
            format!("Stack memory usage has exceeded 40600 bytes: the allocator refused the {charge} bytes {name}'s step may need, from operands of 40000 and 600 bytes.")
        );
    }
}

/// `OP_ADD` of two 40,000-byte operands and `OP_1ADD` of one: results of
/// 40,001 bytes, under the 64 KiB a result was asked of the allocator from,
/// and steps twice the operands' bytes (their digits, the result's encoding
/// beside them), refused under a ceiling of 70,000.
#[test]
fn a_sum_whose_step_passes_the_allocators_ceiling_is_declined() {
    let message = refused(
        under_ceiling(
            70_000,
            &[widest(40_000), widest(40_000)],
            &then_true(OP_ADD),
        ),
        80_000,
        160_000,
    );
    assert!(message.ends_with("the allocator refused the 160000 bytes OP_ADD's step may need, from operands of 40000 and 40000 bytes."), "{message}");
    let message = refused(
        under_ceiling(70_000, &[widest(40_000)], &then_true(OP_1ADD)),
        40_000,
        80_000,
    );
    assert!(message.ends_with("the allocator refused the 80000 bytes OP_1ADD's step may need, from an operand of 40000 bytes."), "{message}");
}

/// The steps above under a ceiling that grants them: computed, not declined.
#[test]
fn a_step_the_allocator_grants_is_computed() {
    let operands = [widest(40_000), widest(40_000)];
    for opcode in [OP_MUL, OP_DIV, OP_MOD, OP_ADD] {
        let ceiling = usize::try_from(mul_charge(40_000, 40_000))
            .unwrap()
            .max(1_000_000);
        let verdict = under_ceiling(ceiling, &operands, &then_true(opcode));
        assert_eq!(verdict.map_err(|e| e.message), Ok(true));
    }
}

/// A number read outside the arithmetic opcodes (`OP_WITHIN`'s three) asks
/// the allocator for its digits first: 50,000 bytes read as 75,008, refused
/// under a ceiling of 70,000, the first operand popped and read while the
/// other two are on the stack: 150,000 bytes held.
#[test]
fn a_number_read_the_allocator_refuses_is_a_decline() {
    let operand = widest(50_000);
    let message = refused(
        under_ceiling(
            70_000,
            &[operand.clone(), operand.clone(), operand],
            &then_true(OP_WITHIN),
        ),
        150_000,
        75_008,
    );
    assert_eq!(message, "Stack memory usage has exceeded 150000 bytes");
}

/// `OP_LSHIFTNUM` of 1 by 320,000 bits: a result of 40,001 bytes, its digits
/// and its encoding asked first (80,020 bytes), refused under 70,000.
#[test]
fn a_left_shift_the_allocator_refuses_is_a_decline() {
    let message = refused(
        under_ceiling(70_000, &[vec![1], encode(320_000)], &then_true(OP_NOP7)),
        4,
        80_020,
    );
    assert_eq!(message, "Stack memory usage has exceeded 4 bytes");
}

/// `OP_LSHIFTNUM` under a word asks the allocator for its result's digits and
/// its encoding before the shift: twice the result's exact length (the bits
/// over 8, plus 1) and 16. 1 shifted by 320,000 bits is 40,001 bytes, 80,018
/// asked, refused under 70,000 with the two operands' 4 bytes held (the
/// complete mutation run of 2026-12-02, #705: `splice.rs:335:40`, `335:44`,
/// `342:53`, `342:59`).
#[test]
fn a_left_shift_under_a_word_the_allocator_refuses_is_a_decline_705() {
    // the block word: its number length (32,000,000 bytes) holds the result
    let word = ScriptFlags::block(ProtocolEra::PostChronicle);
    ALLOCATOR_CEILING.with(|c| c.set(70_000));
    let result = run(
        &[vec![1], encode(320_000)],
        &then_true(OP_NOP7),
        2,
        Some(word),
    );
    ALLOCATOR_CEILING.with(|c| c.set(usize::MAX));
    let message = refused(result, 4, 80_018);
    assert_eq!(message, "Stack memory usage has exceeded 4 bytes");
}

/// `OP_RSHIFTNUM` asks the allocator for twice its value's bytes and 16
/// before the shift: a 40,000-byte value shifted by one bit asks 80,016,
/// refused under 70,000 (its read's 60,008 granted) with the two operands'
/// 40,001 bytes held (#705: `splice.rs:385:49`, `385:72`).
#[test]
fn a_right_shift_the_allocator_refuses_is_a_decline_705() {
    let message = refused(
        under_ceiling(70_000, &[widest(40_000), vec![1]], &then_true(OP_NOP8)),
        40_001,
        80_016,
    );
    assert_eq!(message, "Stack memory usage has exceeded 40001 bytes");
}

/// A binary opcode reads its top operand first, as the reference reads
/// `bn2` first (`Spend.ts:1560-1561`): under the standard word's 10,000-byte
/// number length both operands overflow, and the refusal names the top's
/// 10,002 bytes, not the deeper 10,001 (the re-review of PR #370's third
/// fold).
#[test]
fn a_binary_opcode_judges_its_top_operand_first() {
    let word = ScriptFlags::standard(ProtocolEra::PostGenesis);
    for opcode in [OP_ADD, OP_MUL] {
        let error = run(
            &[widest(10_001), widest(10_002)],
            &then_true(opcode),
            2,
            Some(word),
        )
        .expect_err("the overflow");
        assert_eq!(
            error.message,
            "Script number overflow: 10002 bytes, the limit is 10000 bytes."
        );
    }
}

/// `n` as a minimal script number.
fn encode(n: i64) -> Vec<u8> {
    crate::script::script_num::ScriptNum::to_bytes(&crate::primitives::BigNumber::from_i64(n))
}

// --- The step memory budget (bsv-rs#1244) ---
//
// The guards COUNT a step's working memory (`step_peak`) and charge it against
// `Spend::step_memory_budget` BEFORE the allocator is asked, so a caller's
// `memory_limit` bounds a step's transient too and declines over it even when
// the allocator would grant it (the host that grants then is killed). With NO
// caller budget the default-mode step budget is `u64::MAX`, uncapped as the
// reference's `Spend` is (bsv-rs#331), so a do-nothing caller's step is never
// declined for its size; under a word it is `u64::MAX` too (the node has no
// per-step transient bound — it bounds the stack-memory COUNT, `check_node_budget`).
// These tests set the allocator's ceiling to `usize::MAX` (it never refuses),
// so a decline here is the budget's, not the allocator's; each caller-budget
// case is RED on a scratch copy with the `peak > step_memory_budget()` charge
// removed (the step runs, no budget decline). The three guard-call sites each
// take a caller's budget: the arithmetic result (`arithmetic_room`), the
// numeric shift (`number_room` from `splice.rs`) and the number read
// (`number_room` from `num.rs`).

/// `operands` then `lock` at version 2 in the default mode, with `memory_limit`
/// as given and the allocator granting everything (ceiling `usize::MAX`).
fn run_mem(
    operands: &[Vec<u8>],
    lock: &Script,
    memory_limit: Option<usize>,
) -> Result<bool, ScriptEvaluationError> {
    let mut unlock = Script::new();
    for operand in operands {
        unlock.write_bin(operand);
    }
    let mut spend = Spend::new(SpendParams {
        source_txid: [0u8; 32],
        source_output_index: 0,
        source_satoshis: 1000,
        locking_script: LockingScript::from_script(lock.clone()),
        transaction_version: 2,
        other_inputs: vec![],
        outputs: vec![],
        input_index: 0,
        unlocking_script: UnlockingScript::from_script(unlock),
        input_sequence: 0xffff_ffff,
        lock_time: 0,
        memory_limit,
        work_limit: None,
    });
    spend.validate()
}

/// Site 1 (the arithmetic result, `arithmetic_room`): a caller's `memory_limit`
/// caps its division step. `OP_DIV` of a 20,000-byte dividend by a 600-byte
/// divisor holds its charge past them (`div_charge`: twelve times their
/// 20,600 bytes, 247,200, or six under the unstable `a8-numbers` on 64-bit
/// pointers, 123,600), over a caller budget of 100,000, declined though the
/// allocator grants it. RED on a scratch copy with the
/// `peak > step_memory_budget()` charge removed (the step computes, no budget
/// decline).
#[test]
fn a_callers_budget_caps_a_division_step_1244() {
    let charge = divide_514::div_charge(&widest(20_000), &widest(600));
    let (message, limit) = declined(run_mem(
        &[widest(20_000), widest(600)],
        &then_true(OP_DIV),
        Some(100_000),
    ));
    assert_eq!(limit.resource, ScriptResource::Stack);
    assert_eq!((limit.limit, limit.attempted), (100_000, 20_600 + charge));
    assert_eq!(
        message,
        format!("Stack memory usage has exceeded 100000 bytes: OP_DIV's step would hold {charge} bytes past its operands, over the memory budget, from operands of 20000 and 600 bytes.")
    );
}

/// Site 2 (the numeric shift, `number_room` from `splice.rs`): a shift's
/// working memory is charged against the budget too. `OP_LSHIFTNUM` of 1 by
/// 320,000 bits holds 80,020 bytes, over a caller budget of 70,000, declined
/// though the allocator grants it. RED on a scratch copy with the charge
/// removed.
#[test]
fn a_shift_step_over_the_budget_declines_before_allocating_1244() {
    let (message, limit) = declined(run_mem(
        &[vec![1], encode(320_000)],
        &then_true(OP_NOP7),
        Some(70_000),
    ));
    assert_eq!(limit.resource, ScriptResource::Stack);
    assert_eq!(limit.limit, 70_000);
    assert_eq!(
        message,
        "Stack memory usage has exceeded 70000 bytes: the step would hold 80020 bytes past its operands, over the memory budget."
    );
}

/// Site 3 (the number read, `number_room` from `num.rs`): reading a 60,000-byte
/// non-minimal operand as a number holds 90,008 bytes (its digits, plus the
/// non-minimal shrink and the trailer), over a caller budget of 80,000,
/// declined at the read before the allocation. The number read is the guard
/// every operand-reading opcode shares, so a caller's budget reaches it too.
/// RED on a scratch copy with the charge removed (the read reaches its
/// non-minimal verdict, no budget decline).
#[test]
fn a_callers_budget_caps_a_number_read_1244() {
    let spend = Spend::new(SpendParams {
        source_txid: [0u8; 32],
        source_output_index: 0,
        source_satoshis: 1000,
        locking_script: LockingScript::from_script(Script::new()),
        transaction_version: 1,
        other_inputs: vec![],
        outputs: vec![],
        input_index: 0,
        unlocking_script: UnlockingScript::from_script(Script::new()),
        input_sequence: 0xffff_ffff,
        lock_time: 0,
        memory_limit: Some(80_000),
        work_limit: None,
    });
    // a 60,000-byte non-minimal operand (a 59,999-byte minimal number, then a
    // zero byte): the read's peak is 60,000 + 60,000 / 2 + 8 = 90,008 bytes,
    // charged against the budget before the allocator is asked.
    let mut operand = widest(59_999);
    operand.push(0x00);
    let error = spend
        .check_number(&operand)
        .expect_err("the read's budget decline");
    let limit = error.resource_limit.expect("a resource limit");
    assert_eq!(limit.resource, ScriptResource::Stack);
    assert_eq!((limit.limit, limit.attempted), (80_000, 60_000 + 90_008));
    assert_eq!(
        error.message,
        "Stack memory usage has exceeded 80000 bytes: the step would hold 90008 bytes past its operands, over the memory budget."
    );
}

/// The budget charge is a strict `>`: a step whose peak is exactly a caller's
/// budget is computed, one byte of budget below it declines. Pins the
/// comparison so a loosening (`>=`, or a wider multiple) turns one case RED.
#[test]
fn a_step_at_the_budget_passes_and_one_byte_over_declines_1244() {
    // OP_MUL of 20,000 + 20,000 holds its multiple of 40,000 past its
    // operands (6 * 40,000 = 240,000 on the default engine), and under the
    // flag the transform's tables beside it
    let charge = mul_charge(20_000, 20_000);
    let at = run_mem(
        &[widest(20_000), widest(20_000)],
        &then_true(OP_MUL),
        Some(usize::try_from(charge).unwrap()),
    );
    assert_eq!(at.map_err(|e| e.message), Ok(true));
    let over = declined(run_mem(
        &[widest(20_000), widest(20_000)],
        &then_true(OP_MUL),
        Some(usize::try_from(charge - 1).unwrap()),
    ))
    .1;
    assert_eq!((over.limit, over.attempted), (charge - 1, charge + 40_000));
}

/// A do-nothing caller is never moved: `OP_MUL` of two 20,000-byte operands
/// (its step 240,000 bytes) under `memory_limit: None` is computed, not
/// declined — the default-mode step budget is uncapped, as the reference's
/// `Spend` is, so no outside input is refused by default for its size.
#[test]
fn a_do_nothing_callers_step_is_uncapped_by_default_1244() {
    let verdict = run_mem(&[widest(20_000), widest(20_000)], &then_true(OP_MUL), None);
    assert_eq!(verdict.map_err(|e| e.message), Ok(true));
}

/// A consensus oracle models a node run with `-maxstackmemoryusageconsensus 0`
/// by `memory_limit: Some(usize::MAX)`: the step budget is then `u64::MAX`, so
/// the step is computed. Nothing a node accepts becomes a budget decline. (A
/// do-nothing `None` caller is uncapped the same way — the row above.)
#[test]
fn a_consensus_oracle_with_an_unbounded_budget_is_not_declined_1244() {
    let verdict = run_mem(
        &[widest(20_000), widest(20_000)],
        &then_true(OP_MUL),
        Some(usize::MAX),
    );
    assert_eq!(verdict.map_err(|e| e.message), Ok(true));
}

/// The ONE shared place the step budget is read from (so a new door, which only
/// sets `memory_limit`, cannot get a different figure): a do-nothing caller
/// (`memory_limit: None`) is UNCAPPED in the default mode (`u64::MAX`, the
/// reference's `Spend`), a caller's `Some(n)` caps the step in the default mode,
/// and `Some(usize::MAX)` (a consensus oracle) is unbounded. UNDER A WORD it is
/// `u64::MAX` whatever the caller sets: the node has no per-step transient
/// bound (it bounds the stack-memory COUNT at `check_node_budget`), so a
/// consensus oracle's steps are bounded by that count alone, never declined for
/// a step's transient — the node's-word half of bsv-rs#1244.
#[test]
fn step_memory_budget_reads_one_shared_budget_1244() {
    let budget = |memory_limit, word: Option<ScriptFlags>| {
        let mut lock = Script::new();
        lock.write_opcode(OP_1);
        let mut spend = Spend::new(SpendParams {
            source_txid: [0u8; 32],
            source_output_index: 0,
            source_satoshis: 1000,
            locking_script: LockingScript::from_script(lock),
            transaction_version: 2,
            other_inputs: vec![],
            outputs: vec![],
            input_index: 0,
            unlocking_script: UnlockingScript::from_script(Script::new()),
            input_sequence: 0xffff_ffff,
            lock_time: 0,
            memory_limit,
            work_limit: None,
        });
        if let Some(word) = word {
            spend.set_flags(word);
        }
        spend.step_memory_budget()
    };
    let word = ScriptFlags::block(ProtocolEra::PostChronicle);
    assert_eq!(budget(None, None), u64::MAX); // default mode: uncapped, the reference's step
    assert_eq!(budget(Some(5_000), None), 5_000); // a caller's budget caps the step
    assert_eq!(budget(Some(usize::MAX), None), usize::MAX as u64); // the consensus oracle: the platform's max budget (u64::MAX on 64-bit, u32::MAX on 32-bit)
                                                                   // Under a word there is no step transient bound (the node has none):
                                                                   // unbounded whatever the caller sets, so a consensus oracle's steps are
                                                                   // bounded by the node's stack-memory count alone (check_node_budget).
    assert_eq!(budget(None, Some(word)), u64::MAX);
    assert_eq!(budget(Some(5_000), Some(word)), u64::MAX);
}

/// The review's three scripts (PR #370, fold 2), by hand: an operand of `len`
/// bytes made by `OP_NUM2BIN` and `OP_INVERT` (`fe ff .. ff`), then `tail`,
/// under the modelled allocator at the review's 4 GiB less the operands the
/// stack holds at the step (the review's allocator counts everything held).
/// Without the step's probe each aborted under the review's allocator (exit
/// 134); with it the sum and the increment were computed and the product
/// declined (`f92e2b4a`, the review's harness); since the default mode reads
/// an operand as the reference does, each is invalid at its read, the
/// reference's verdict, before any room is asked.
fn review_script(len: u32, tail: &[u8], held: usize) -> Result<bool, ScriptEvaluationError> {
    let mut lock = Script::new();
    lock.write_opcode(OP_1)
        .write_bin(&len.to_le_bytes())
        .write_opcode(OP_NUM2BIN)
        .write_opcode(OP_INVERT);
    for &opcode in tail {
        lock.write_opcode(opcode);
    }
    lock.write_opcode(OP_DROP).write_opcode(OP_1);
    under_ceiling((4usize << 30) - held, &[], &lock)
}

/// The reference's verdict on an operand past its read: its words, no
/// resource limit.
fn unreadable(result: Result<bool, ScriptEvaluationError>) {
    let error = result.expect_err("the reference's verdict");
    assert!(error.resource_limit.is_none(), "{}", error.message);
    assert_eq!(error.message, "Invalid string length");
}

/// `OP_1 <2^29> OP_NUM2BIN OP_INVERT OP_DUP OP_ADD`: operands of
/// 4,294,967,295 bits, invalid at the read.
#[test]
#[ignore = "by hand: about 1 GB resident"]
fn the_reviews_sum_of_two_half_gib_operands_is_invalid_at_the_read() {
    unreadable(review_script(1 << 29, &[OP_DUP, OP_ADD], 1 << 30));
}

/// `OP_MUL` of two 300 MiB operands: invalid at the read.
#[test]
#[ignore = "by hand: about 630 MB resident"]
fn the_reviews_product_of_two_300_mib_operands_is_invalid_at_the_read() {
    let len = 300 << 20;
    unreadable(review_script(len, &[OP_DUP, OP_MUL], 2 * len as usize));
}

/// `OP_1ADD` of an operand 16 bytes under 1 GiB: invalid at the read.
#[test]
#[ignore = "by hand: about 1 GB resident"]
fn the_reviews_increment_near_1_gib_is_invalid_at_the_read() {
    let len = (1 << 30) - 16;
    unreadable(review_script(len, &[OP_1ADD], len as usize));
}

/// The largest product the default mode reads: two operands of 67,108,862
/// bytes at 536,870,888 bits each, its step's 805,306,344 bytes refused by
/// the modelled allocator at 512 MiB, a decline before either is decoded.
#[test]
#[ignore = "by hand: about 400 MB resident"]
fn the_largest_readable_product_is_declined_under_a_512_mib_ceiling() {
    let mut operand = vec![0xff; 67_108_862];
    operand[67_108_861] = 0x00;
    let message = refused(
        under_ceiling(512 << 20, &[operand.clone(), operand], &then_true(OP_MUL)),
        134_217_724,
        805_306_344,
    );
    assert!(message.ends_with("the allocator refused the 805306344 bytes OP_MUL's step may need, from operands of 67108862 and 67108862 bytes."), "{message}");
}

#[path = "arithmetic_room_tests_705.rs"]
mod survivors_705;

#[path = "arithmetic_room_div_tests.rs"]
mod divide_514;

/// Under the unstable `a8-numbers` a divide or a remainder that can take the
/// top rung is charged the transform's tables beside its multiple, one limb
/// either side of each bound of the engine's rule on the magnitudes (a
/// divisor of 4,096 limbs, a quotient of as many); a divide that cannot reach
/// it, and every other opcode, is charged none (#514, the design's step L5).
/// The figures here are `widest`'s, whose magnitude is one bit under its
/// bytes'.
#[cfg(feature = "a8-numbers")]
#[test]
fn a_divide_that_can_reach_the_transform_is_charged_its_tables_514() {
    use crate::primitives::number::{DIV_NEWTON_THRESHOLD_BYTES, NTT_TABLE_BYTES};
    let (t, limb) = (DIV_NEWTON_THRESHOLD_BYTES, std::mem::size_of::<usize>());
    let tables = NTT_TABLE_BYTES as u64;
    let charge = |opcode: u8, lens: &[usize]| {
        let operands: Vec<Vec<u8>> = lens.iter().map(|&len| widest(len)).collect();
        let operands: Vec<&[u8]> = operands.iter().map(Vec::as_slice).collect();
        super::super::num_int::transform_tables(opcode, &operands)
    };
    for opcode in [OP_DIV, OP_MOD] {
        // the divisor's last byte of the limb below the threshold, and one more
        assert_eq!(charge(opcode, &[4 * t, t - limb]), 0);
        assert_eq!(charge(opcode, &[4 * t, t - limb + 1]), tables);
        // the quotient: a dividend of 8,190 limbs and of 8,191 over 4,096
        assert_eq!(charge(opcode, &[2 * t - 2 * limb, t]), 0);
        assert_eq!(charge(opcode, &[2 * t - 2 * limb + 1, t]), tables);
        assert_eq!(charge(opcode, &[2 * t, t]), tables);
        // a long dividend over a short divisor, and a short quotient
        assert_eq!(charge(opcode, &[64 * t, t / 2]), 0);
        assert_eq!(charge(opcode, &[8 * t, 8 * t]), 0);
    }
    assert_eq!(charge(OP_ADD, &[4 * t, 2 * t]), 0);
    assert_eq!(charge(OP_MUL, &[2 * t, t]), tables);
}

#[cfg(all(test, feature = "a8-numbers"))]
#[path = "arithmetic_room_tests_514.rs"]
mod padded_514;
