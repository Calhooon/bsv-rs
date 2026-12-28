#![cfg(test)]

//! The element doors' declines at a small scale: the allocator's refusal of
//! an element is this file's model (`ELEMENT_CEILING`), so a step the
//! allocator refuses costs bytes, not gigabytes. A decline's figures are what
//! an embedder reads to tell a resource limit from an invalid script: `limit`
//! the bytes both stacks and the step held off them when the allocator
//! refused, `attempted` those and the bytes asked (the complete mutation run
//! of 2026-12-02, #705). The default mode's 1 GiB element bound itself is
//! held by the three tests at the end, by hand.

use super::{left_of, passes, reserve_element, ELEMENT_CEILING, SLOTS_REFUSED};
use crate::script::evaluation_error::{ScriptEvaluationError, ScriptResource, ScriptResourceLimit};
use crate::script::flags::{ProtocolEra, ScriptFlags};
use crate::script::op::{
    OP_0, OP_1, OP_1ADD, OP_ADD, OP_CAT, OP_DROP, OP_DUP, OP_ENDIF, OP_IF, OP_LSHIFT, OP_NOP4,
    OP_NOP5, OP_NOP6, OP_NUM2BIN, OP_PICK, OP_RSHIFT, OP_SPLIT, OP_TOALTSTACK, OP_TUCK, OP_VERIFY,
};
use crate::script::spend::{
    arithmetic_room::RESERVATION_FLOOR, owner::OwnedRun as Spend, SpendParams,
};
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
/// memory budget (`Some(usize::MAX)`).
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
        memory_limit: Some(usize::MAX),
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

/// The budget's one judgement at both widths of a pointer: `usize::MAX` is no
/// budget at its own width, whatever the count, and every other figure is one, a
/// 32-bit target's `usize::MAX` among them on a 64-bit target.
#[test]
fn the_largest_budget_is_no_budget_at_either_width_752g() {
    let (narrow, wide) = (u64::from(u32::MAX), u64::MAX);
    for none in [narrow, wide] {
        for attempted in [0, narrow, narrow + 1, 1 << 40, wide] {
            assert!(!passes(attempted, none, none), "{attempted} of {none}");
        }
        for budget in [0, 1, 32_000_000, narrow - 1] {
            assert!(!passes(budget, budget, none));
            assert!(passes(budget + 1, budget, none));
        }
        // what one script's headers leave the other's
        assert_eq!(left_of(none, 16, none), none);
        assert_eq!(left_of(1_000, 16, none), 984);
        assert_eq!(left_of(1_000, 1_001, none), 0);
    }
    assert!(passes(narrow + 1, narrow, wide));
}

/// A run that opted out counts past what a 32-bit `usize` holds and is not
/// declined: its headers counted at `u32::MAX` and past it, a step that pushes,
/// one that copies, one that adds and one that refuses answer as they do beside
/// none.
#[test]
fn a_run_that_opted_out_is_judged_past_a_32_bit_count_752g() {
    for headers in [0, u64::from(u32::MAX), 1 << 33] {
        let mut lock = Script::new();
        lock.write_opcode(OP_1)
            .write_opcode(OP_DUP)
            .write_opcode(OP_ADD);
        let mut spend = uncapped(lock);
        spend.program_mem = headers;
        assert_eq!(spend.validate().map_err(|e| e.message), Ok(true));
        assert_eq!(spend.stack, [vec![2u8]]);
        let mut short = at(OP_ADD, &[vec![7]]);
        short.program_mem = headers;
        let refusal = short.step().unwrap_err();
        assert_eq!(refusal.resource_limit, None, "{}", refusal.message);
        assert_eq!(refusal.stack, [vec![7u8]]);
    }
}

/// An element counts only once its slot is there: under a word a step whose slot
/// the allocator refuses leaves the node's count as it was, on either stack, so
/// the step taken again is judged as the one before it.
#[test]
fn an_element_refused_its_slot_is_not_counted_752g() {
    struct Restore;
    impl Drop for Restore {
        fn drop(&mut self) {
            SLOTS_REFUSED.with(|refused| refused.set(false));
        }
    }
    let mut spend = at(OP_1, &[]);
    spend.set_flags(ScriptFlags::block(ProtocolEra::PostChronicle));
    let restore = Restore;
    SLOTS_REFUSED.with(|refused| refused.set(true));
    for _ in 0..3 {
        assert!(spend
            .push_stack(vec![7; 100])
            .unwrap_err()
            .is_resource_limit());
        assert!(spend
            .push_alt_stack(vec![7; 100])
            .unwrap_err()
            .is_resource_limit());
        assert_eq!(
            (spend.node_mem, spend.stack_mem, spend.alt_stack_mem),
            (0, 0, 0)
        );
    }
    drop(restore);
    spend.push_stack(vec![7; 100]).unwrap();
    assert_eq!((spend.node_mem, spend.stack_mem), (132, 100));
}

/// A full stack of many elements asks the budget for its new slots beside the
/// ones it leaves, to the byte, on either stack, and grows by a third.
#[test]
fn a_stack_asks_for_its_new_slots_beside_the_old_752g() {
    const COUNT: usize = 9_000;
    let slot = size_of::<Vec<u8>>();
    let grown = COUNT + COUNT / 3 + 1;
    let asked = ((COUNT + 1) * 32).max((COUNT + grown) * slot);
    for alt in [false, true] {
        for (limit, answer) in [(asked, None), (asked - 1, Some(asked as u64))] {
            let mut spend = at(OP_1, &[]);
            spend.program_mem = 0;
            spend.memory_limit = Some(limit);
            let full = vec![Vec::new(); COUNT];
            assert_eq!(full.capacity(), COUNT);
            let pushed = if alt {
                spend.alt_stack = full;
                spend.push_alt_stack(Vec::new())
            } else {
                spend.stack = full;
                spend.push_stack(Vec::new())
            };
            let declined = pushed.map_err(|e| e.resource_limit.unwrap().attempted);
            assert_eq!(declined.err(), answer, "under {limit}, alt {alt}");
            let stack = if alt { &spend.alt_stack } else { &spend.stack };
            let capacity = if answer.is_none() { grown } else { COUNT };
            assert_eq!(stack.capacity(), capacity);
        }
    }
}

/// The two readings of the budget's one judgement agree: what a run holds never
/// passes the figure the quick one reads, and `SpendRun::over_budget` answers
/// as the exact count does, over stacks of no slot, of few and of enough that
/// their slots count, empty, part full and full, their bytes, the headers and
/// the step's bytes, under each budget where either reading turns and with none.
#[test]
fn the_quick_reading_of_the_budget_answers_as_the_exact_one() {
    // where 24-byte and 12-byte slots reach the floor under which none count
    let slots = [0, 4, 2_730, 2_731, 5_461, 5_462, 9_000];
    let (mut quick, mut exact, mut declined) = (0, 0, 0);
    let mut spend = uncapped(Script::new());
    for (main, alt) in slots.iter().flat_map(|m| slots.map(|a| (*m, a))) {
        for part in [0, 2, 1] {
            let stack = |capacity: usize| {
                let mut stack = Vec::with_capacity(capacity);
                stack.resize(capacity.checked_div(part).unwrap_or(0), Vec::new());
                stack
            };
            (spend.stack, spend.alt_stack) = (stack(main), stack(alt));
            for (bytes, headers) in [(0, 0), (0, 64), (70_000, 64), (70_000, 1 << 33)] {
                (spend.stack_mem, spend.alt_stack_mem) = (bytes, bytes / 2);
                spend.program_mem = headers;
                let (held, most) = (spend.held(), spend.most_held());
                assert!(held <= most, "{held} past {most}: {main} and {alt}, {part}");
                for working in [0, 33, 1 << 20, u64::MAX] {
                    let turns = [held, most].map(|h| h.saturating_add(working));
                    let edges = turns.map(|t| [t.saturating_sub(1), t, t.saturating_add(1)]);
                    let budgets = edges.concat().into_iter().chain([0, u64::MAX]);
                    for budget in budgets.filter_map(|b| usize::try_from(b).ok()) {
                        spend.memory_limit = Some(budget);
                        let of = |limit: Option<ScriptResourceLimit>| {
                            limit.map(|l| (l.resource, l.limit, l.attempted))
                        };
                        let answer = of(spend.over_budget(ScriptResource::Stack, working));
                        let counted = of(spend.over_budget_exact(ScriptResource::Stack, working));
                        assert_eq!(answer, counted, "{main} and {alt}, {part}, under {budget}");
                        if spend.fits(working) {
                            quick += 1;
                        } else if answer.is_none() {
                            exact += 1;
                        } else {
                            declined += 1;
                        }
                    }
                }
            }
        }
    }
    assert!(quick > 1_000 && exact > 1_000 && declined > 1_000);
}

/// A copy is asked of the budget to the byte before it is made, whichever door
/// makes it: `OP_DUP`, `OP_TUCK` and a data push of 100 bytes each run where the
/// budget holds what the run holds and the copy with its 32 bytes, and one byte
/// under it are declined by that figure, not by an allocator that would refuse
/// the copy: the budget is asked first. The stacks are full, so the budget's
/// quick read of them is to the byte too.
#[test]
fn a_copy_is_asked_of_the_budget_to_the_byte() {
    struct Restore;
    impl Drop for Restore {
        fn drop(&mut self) {
            ELEMENT_CEILING.with(|c| c.set(usize::MAX));
        }
    }
    let item = vec![7; 100];
    let mut push = Script::new();
    push.write_bin(&item);
    let four = [item.clone(), item.clone(), item.clone(), item.clone()];
    let doors: [(&str, &dyn Fn() -> Spend); 3] = [
        ("OP_DUP", &|| at(OP_DUP, &four)),
        ("OP_TUCK", &|| at(OP_TUCK, &four)),
        ("a push", &|| uncapped(push.clone())),
    ];
    for (name, build) in doors {
        let mut spend = build();
        assert_eq!(spend.stack.len(), spend.stack.capacity(), "{name}");
        let asked = spend.held() + 132;
        spend.memory_limit = usize::try_from(asked).ok();
        assert_eq!(spend.step().map_err(|e| e.message), Ok(true), "{name}");
        assert_eq!(spend.held(), asked, "{name}");
        let mut spend = build();
        spend.memory_limit = usize::try_from(asked - 1).ok();
        let _restore = Restore;
        ELEMENT_CEILING.with(|c| c.set(0));
        let limit = spend.step().unwrap_err().resource_limit.unwrap();
        let figures = (limit.resource, limit.limit, limit.attempted);
        assert_eq!(figures, (ScriptResource::Stack, asked - 1, asked), "{name}");
    }
}

/// The read of a number far under the size asked of the allocator is asked of
/// the budget to the byte: `OP_PICK`'s count of 300 bytes, popped, is read
/// where the budget holds the rest, its bytes and the 458 the read may take
/// (then refused as past the stack), and declined by that figure one byte under.
#[test]
fn a_short_numbers_read_is_asked_of_the_budget_to_the_byte() {
    let build = || at(OP_PICK, &[Vec::new(), vec![7; 300]]);
    let asked = build().held() - 332 + 300 + 458;
    for (limit, answer) in [(asked, None), (asked - 1, Some((asked - 1, asked)))] {
        let mut spend = build();
        spend.memory_limit = usize::try_from(limit).ok();
        let declined = spend.step().unwrap_err().resource_limit;
        assert_eq!(declined.map(|l| (l.limit, l.attempted)), answer);
    }
}

/// Every count a run keeps, in one reading: what is held, the slots and both
/// stacks' bytes in it, the headers, the node's count, the work, spent and
/// refused, and the steps left.
fn counts(spend: &Spend) -> impl PartialEq + std::fmt::Debug {
    (
        (spend.held(), spend.slots(), spend.program_mem),
        (spend.stack_mem, spend.alt_stack_mem, spend.node_mem),
        (spend.work_spent, spend.ended.is_some(), spend.steps_left),
    )
}

/// The counts are what the stacks hold, whatever the last step answered: each
/// stack's bytes, and under a word the node's count of both, no alt stack
/// having been left by an unlocking script.
fn assert_counts_what_is_held(spend: &Spend) {
    let bytes = |stack: &[Vec<u8>]| stack.iter().map(Vec::len).sum::<usize>();
    let (main, alt) = (bytes(&spend.stack), bytes(&spend.alt_stack));
    assert_eq!((spend.stack_mem, spend.alt_stack_mem), (main, alt));
    let elements = spend.stack.len() + spend.alt_stack.len();
    let node = if spend.flags.is_some() {
        main + alt + 32 * elements
    } else {
        0
    };
    assert_eq!(spend.node_mem, node as u64);
}

/// `reset` puts every count of a run back to what it was before the first step,
/// after a run that ends valid, one the memory budget declines, one the work
/// budget declines and one a step refuses, with both stacks grown past the
/// slots that count as none, in the default mode and under a word: the second
/// run answers as the first. A second `validate` with no `reset` after a valid
/// run counts nothing more, and a step taken after an error leaves the counts
/// what the stacks hold.
#[test]
fn reset_puts_every_count_of_a_run_back_752g() {
    // 6,000 elements on each stack: past the floor (65,536 bytes) on each alone
    // at either width of a slot, 72,000 bytes of 12 and 144,000 of 24
    let many = || {
        let mut lock = Script::new();
        for _ in 0..6_000 {
            lock.write_opcode(OP_1);
        }
        for _ in 0..6_000 {
            lock.write_opcode(OP_1).write_opcode(OP_TOALTSTACK);
        }
        lock
    };
    let valid = many();
    let mut refused = many();
    refused.write_opcode(OP_0).write_opcode(OP_VERIFY);
    let mut declined = many();
    declined
        .write_opcode(OP_1)
        .write_bin(&3_000_000u32.to_le_bytes())
        .write_opcode(OP_NUM2BIN);
    // 18,000 steps and 18,000 bytes written spend 36,000 units
    let runs = [
        ("valid", valid.clone(), 36_000, Ok(true)),
        ("refused", refused, u64::MAX, Err(None)),
        (
            "memory",
            declined,
            u64::MAX,
            Err(Some(ScriptResource::ElementSize)),
        ),
        ("work", valid, 35_999, Err(Some(ScriptResource::Work))),
    ];
    for (name, lock, work_limit, answer) in runs {
        for word in [false, true] {
            let mut spend = uncapped(lock.clone());
            spend.memory_limit = Some(2_000_000);
            spend.work_limit = Some(work_limit);
            if word {
                spend.set_flags(ScriptFlags::block(ProtocolEra::PostChronicle));
            }
            let before = counts(&spend);
            let run = |spend: &mut Spend| {
                spend.validate().map_err(|error| {
                    let resource = error.resource_limit.as_ref().map(|limit| limit.resource);
                    (resource, error.message)
                })
            };
            let first = run(&mut spend);
            // under a word the element is judged as one joining the stack
            let answer = match answer {
                Err(Some(ScriptResource::ElementSize)) if word => Err(Some(ScriptResource::Stack)),
                other => other,
            };
            assert_eq!(
                first.clone().map_err(|e| e.0),
                answer,
                "{name}, word {word}"
            );
            for stack in [&spend.stack, &spend.alt_stack] {
                assert!(stack.len() as u64 * 12 >= RESERVATION_FLOOR, "{name}");
            }
            assert_counts_what_is_held(&spend);
            let after = counts(&spend);
            if first.is_ok() {
                assert_eq!(run(&mut spend), first);
                assert!(counts(&spend) == after, "{name}, word {word}");
            } else {
                // whatever it answers
                drop(spend.step());
                assert_counts_what_is_held(&spend);
            }
            spend.reset();
            assert_eq!(counts(&spend), before, "{name}, word {word}");
            assert_eq!(run(&mut spend), first, "{name}, word {word}");
        }
    }
}

/// A copy the node's policy refuses has spent its work, as a push it refuses
/// has: under a policy of 100 bytes, 60 pushed (one unit and 60) then
/// `OP_DUP` (one and 60 more), refused as the node refuses it.
#[test]
fn a_copy_the_policy_refuses_has_spent_its_work_752g() {
    let mut lock = Script::new();
    lock.write_bin(&[7; 60]).write_opcode(OP_DUP);
    let mut spend = uncapped(lock);
    spend.work_limit = Some(10_000);
    spend.set_flags(ScriptFlags::standard(ProtocolEra::PostChronicle));
    spend.set_stack_memory_policy(100);
    let error = spend.validate().unwrap_err();
    assert_eq!(error.resource_limit, None);
    assert_eq!(
        error.message,
        "Stack size limit exceeded: 184 bytes, the stack memory policy is 100 bytes."
    );
    assert_eq!(spend.work_spent(), 122);
}

/// A non-minimal operand is invalid before the memory budget is asked for its
/// read: 50 zero bytes read by `OP_1ADD` beside 300 bytes under a budget that
/// holds them and not the read, at version 1.
#[test]
fn a_non_minimal_operand_is_invalid_before_the_budget_is_asked_752g() {
    let mut lock = Script::new();
    lock.write_opcode(OP_1)
        .write_bin(&300u16.to_le_bytes())
        .write_opcode(OP_NUM2BIN)
        .write_bin(&[0; 50])
        .write_opcode(OP_1ADD);
    let headers = 5 * size_of::<crate::script::ScriptChunk>();
    let mut spend = uncapped(lock);
    spend.set_require_minimal(true);
    // both elements with their overhead, and 26 bytes
    spend.memory_limit = Some(headers + 440);
    let error = spend.validate().unwrap_err();
    assert_eq!(error.message, "non-minimally encoded script number");
    assert_eq!(error.resource_limit, None);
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
