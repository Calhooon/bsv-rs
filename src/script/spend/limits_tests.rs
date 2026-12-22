#![cfg(test)]

//! The element doors' declines at a small scale: the allocator's refusal of
//! an element is this file's model (`ELEMENT_CEILING`), so a step the
//! allocator refuses costs bytes, not gigabytes. A decline's figures are what
//! an embedder reads to tell a resource limit from an invalid script: `limit`
//! the bytes both stacks and the step held off them when the allocator
//! refused, `attempted` those and the bytes asked (the complete mutation run
//! of 2026-12-02, #705). The default mode's 1 GiB element bound itself is
//! held by the three tests at the end, by hand.

use super::{reserve_element, ELEMENT_CEILING};
use crate::script::evaluation_error::{ScriptEvaluationError, ScriptResource, ScriptResourceLimit};
use crate::script::op::{
    OP_0, OP_1, OP_CAT, OP_DROP, OP_DUP, OP_ENDIF, OP_IF, OP_LSHIFT, OP_NOP4, OP_NOP5, OP_NOP6,
    OP_NUM2BIN, OP_RSHIFT, OP_SPLIT,
};
use crate::script::spend::{owner::OwnedRun as Spend, SpendParams};
use crate::script::{LockingScript, Script, UnlockingScript};

/// A spend whose locking script is `opcode` alone, its stack `stack` (the
/// deepest at the bottom), pushed by hand, so no push of the script is asked
/// of the modelled allocator.
fn at(opcode: u8, stack: &[Vec<u8>]) -> Spend {
    let mut lock = Script::new();
    lock.write_opcode(opcode);
    let mut spend = uncapped(lock);
    for item in stack {
        spend.push_stack(item.clone()).unwrap();
    }
    spend
}

/// A default-mode spend of `lock` with an empty unlocking script and no
/// memory budget, as the reference's `Spend` is without one.
fn uncapped(lock: Script) -> Spend {
    Spend::new(SpendParams {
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
        memory_limit: None,
        work_limit: None,
    })
}

/// `opcode` on `stack` under a modelled allocator that refuses an element of
/// more than `ceiling` bytes.
fn under_ceiling(
    ceiling: usize,
    opcode: u8,
    stack: &[Vec<u8>],
) -> Result<bool, ScriptEvaluationError> {
    // The ceiling is the thread's, and the harness runs each test on its own
    // thread; the guard restores it on unwind too.
    struct Restore;
    impl Drop for Restore {
        fn drop(&mut self) {
            ELEMENT_CEILING.with(|c| c.set(usize::MAX));
        }
    }
    let mut spend = at(opcode, stack);
    let _restore = Restore;
    ELEMENT_CEILING.with(|c| c.set(ceiling));
    spend.step()
}

/// The allocator's decline: `held` the bytes both stacks and the step held,
/// `asked` the element's bytes past them; its message.
fn refused(result: Result<bool, ScriptEvaluationError>, held: u64, asked: u64) -> String {
    let error = result.expect_err("a decline");
    assert_eq!(
        error.resource_limit,
        Some(ScriptResourceLimit {
            resource: ScriptResource::Stack,
            limit: held,
            attempted: held + asked,
            work_spent: None,
        })
    );
    assert!(error.is_resource_limit());
    error.message
}

/// `reserve_element` leaves the element room for what was asked past its
/// length, in every build: the element doors and `OP_CAT`'s growth write into
/// that room, so an allocator's refusal is asked before the write and answered
/// as a decline (#705: `limits.rs`, the body replaced with `Ok(())`, nothing
/// asked and the room the write's to grow).
#[test]
fn reserve_element_leaves_room_for_what_was_asked_705() {
    for (held, asked) in [(0usize, 1usize), (0, 100), (3, 40), (64, 1000)] {
        let mut element = vec![7u8; held];
        reserve_element(&mut element, asked).unwrap();
        assert_eq!(element.len(), held);
        assert!(
            element.capacity() >= held + asked,
            "capacity {} for {held} held and {asked} asked",
            element.capacity()
        );
    }
}

/// Under the ceiling every door below runs: the model refuses nothing it is
/// not set to refuse.
#[test]
fn the_element_doors_run_under_a_ceiling_that_holds_their_elements_705() {
    let base = vec![0x5a, 0x5a];
    assert!(matches!(
        under_ceiling(10, OP_CAT, &[base.clone(), vec![1; 7], vec![2; 3]]),
        Ok(true)
    ));
    assert!(matches!(
        under_ceiling(8, OP_SPLIT, &[base.clone(), vec![3; 10], vec![8]]),
        Ok(true)
    ));
    assert!(matches!(
        under_ceiling(8, OP_NOP4, &[base.clone(), vec![4; 10], vec![1], vec![8]]),
        Ok(true)
    ));
    assert!(matches!(
        under_ceiling(8, OP_NOP5, &[base, vec![5; 10], vec![8]]),
        Ok(true)
    ));
}

/// `OP_CAT` of 7 bytes and 3 beside a 2-byte element, the 10-byte result
/// refused under a ceiling of 9: the two operands' 10 bytes held off the
/// stacks with the 2 on it, the 3 more asked (`splice.rs:42:41`, `+` to `*`
/// and `+` to `-`: 21 and 4 held).
#[test]
fn a_cat_the_allocator_refuses_holds_both_operands_705() {
    let message = refused(
        under_ceiling(9, OP_CAT, &[vec![0x5a, 0x5a], vec![1; 7], vec![2; 3]]),
        12,
        3,
    );
    assert_eq!(message, "Stack memory usage has exceeded 12 bytes");
}

/// `OP_SPLIT` of 10 bytes at 8 beside a 2-byte element, the left 8 refused
/// under a ceiling of 5: the data's 10 bytes and the position's 1 held off
/// the stacks (`splice.rs:68:35`, `+` to `*`: 10 held).
#[test]
fn a_split_whose_left_part_the_allocator_refuses_holds_the_data_and_the_position_705() {
    let message = refused(
        under_ceiling(5, OP_SPLIT, &[vec![0x5a, 0x5a], vec![3; 10], vec![8]]),
        13,
        8,
    );
    assert_eq!(message, "Stack memory usage has exceeded 13 bytes");
}

/// `OP_SPLIT` of 10 bytes at 2 beside a 2-byte element, the left 2 granted
/// and the right 8 refused under a ceiling of 5: the data's 10 bytes, the
/// position's 1 and the left part's 2 held (`splice.rs:70:55`, `+` to `*`
/// and `+` to `-`: 22 and 9 held off the stacks).
#[test]
fn a_split_whose_right_part_the_allocator_refuses_holds_the_left_part_too_705() {
    let message = refused(
        under_ceiling(5, OP_SPLIT, &[vec![0x5a, 0x5a], vec![3; 10], vec![2]]),
        15,
        8,
    );
    assert_eq!(message, "Stack memory usage has exceeded 15 bytes");
}

/// `OP_SUBSTR` of 8 bytes at offset 1 of 10 beside a 2-byte element, refused
/// under a ceiling of 5: the data's 10 bytes, the offset's 1 and the length's
/// 1 held off the stacks (`splice.rs:247:43`, `+` to `*`: 11 held;
/// `247:61`, `+` to `*` and `+` to `-`: 11 and 10).
#[test]
fn a_substring_the_allocator_refuses_holds_the_data_and_both_operands_705() {
    let message = refused(
        under_ceiling(
            5,
            OP_NOP4,
            &[vec![0x5a, 0x5a], vec![4; 10], vec![1], vec![8]],
        ),
        14,
        8,
    );
    assert_eq!(message, "Stack memory usage has exceeded 14 bytes");
}

/// `OP_LEFT` and `OP_RIGHT` of 8 bytes of 10 beside a 2-byte element,
/// refused under a ceiling of 5: the data's 10 bytes and the length's 1 held
/// off the stacks (`splice.rs:263:43`, `+` to `*`: 10 held).
#[test]
fn a_left_or_right_the_allocator_refuses_holds_the_data_and_the_length_705() {
    for opcode in [OP_NOP5, OP_NOP6] {
        let message = refused(
            under_ceiling(5, opcode, &[vec![0x5a, 0x5a], vec![5; 10], vec![8]]),
            13,
            8,
        );
        assert_eq!(message, "Stack memory usage has exceeded 13 bytes");
    }
}

/// `OP_LSHIFT` and `OP_RSHIFT` of 10 bytes by 2 bits beside a 2-byte
/// element, the 10-byte result refused under a ceiling of 5: the value's 10
/// bytes and the count's 1 held off the stacks (`bitwise.rs:91:38`, `+` to
/// `*` and `+` to `-`: 10 and 9 held).
#[test]
fn a_shift_the_allocator_refuses_holds_the_value_and_the_count_705() {
    for opcode in [OP_LSHIFT, OP_RSHIFT] {
        let message = refused(
            under_ceiling(5, opcode, &[vec![0x5a, 0x5a], vec![3; 10], vec![2]]),
            13,
            10,
        );
        assert_eq!(message, "Stack memory usage has exceeded 13 bytes");
    }
}

/// `OP_1 <size> OP_NUM2BIN` then `tail`, `OP_DROP OP_1`, run whole.
fn padded_one(size: u32, tail: &[u8]) -> Result<bool, ScriptEvaluationError> {
    let mut lock = Script::new();
    lock.write_opcode(OP_1)
        .write_bin(&size.to_le_bytes())
        .write_opcode(OP_NUM2BIN);
    for &opcode in tail {
        lock.write_opcode(opcode);
    }
    lock.write_opcode(OP_DROP).write_opcode(OP_1);
    uncapped(lock).validate()
}

/// `OP_NUM2BIN` to exactly the default mode's element bound, 2^30 bytes, is
/// valid uncapped: the bound refuses a size past it, not at it
/// (`splice.rs:163:21`, `>` to `>=`: the bound's refusal at 2^30).
#[test]
#[ignore = "by hand: about 2 GB resident; cargo test --lib --features full a_num2bin_to_exactly_the_element_bound_is_valid_705 -- --ignored"]
fn a_num2bin_to_exactly_the_element_bound_is_valid_705() {
    assert_eq!(padded_one(1 << 30, &[]).map_err(|e| e.message), Ok(true));
}

/// `OP_CAT` of two elements of 2^29 bytes, a result of exactly the default
/// mode's element bound, is valid uncapped (`splice.rs:49:49`, `>` to `==`
/// and `>` to `>=`: the bound's refusal at 2^30).
#[test]
#[ignore = "by hand: about 1 GB resident; cargo test --lib --features full a_cat_to_exactly_the_element_bound_is_valid_705 -- --ignored"]
fn a_cat_to_exactly_the_element_bound_is_valid_705() {
    assert_eq!(
        padded_one(1 << 29, &[OP_DUP, OP_CAT]).map_err(|e| e.message),
        Ok(true)
    );
}

/// A push of exactly the default mode's element bound, 2^30 bytes, in a
/// branch not taken, is valid uncapped: the step refuses a push past the
/// bound, executed or not, and not one at it (`step.rs:194:28`, `>` to `==`
/// and `>` to `>=`: the step's refusal at 2^30).
#[test]
#[ignore = "by hand: about 3.2 GB resident; cargo test --lib --features full a_push_of_exactly_the_element_bound_in_a_branch_not_taken_is_valid_705 -- --ignored"]
fn a_push_of_exactly_the_element_bound_in_a_branch_not_taken_is_valid_705() {
    let mut lock = Script::new();
    lock.write_opcode(OP_0)
        .write_opcode(OP_IF)
        .write_bin(&vec![0u8; 1 << 30])
        .write_opcode(OP_ENDIF)
        .write_opcode(OP_1);
    assert_eq!(uncapped(lock).validate().map_err(|e| e.message), Ok(true));
}
