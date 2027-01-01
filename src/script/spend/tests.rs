#![cfg(test)]

use super::owner::OwnedRun as Spend;
use super::*;
use crate::script::flags::ProtocolEra;
use crate::script::ScriptResource;

#[test]
fn test_is_opcode_disabled() {
    assert!(is_opcode_disabled(OP_2MUL, false));
    assert!(is_opcode_disabled(OP_2DIV, false));
    assert!(!is_opcode_disabled(OP_2MUL, true));
    assert!(!is_opcode_disabled(OP_2DIV, true));
    // BAD_OPCODE in their arms, not "disabled" (interpreter.cpp:360-375)
    assert!(!is_opcode_disabled(OP_VER, false));
    assert!(!is_opcode_disabled(OP_VERIF, false));
    assert!(!is_opcode_disabled(OP_VERNOTIF, false));

    assert!(!is_opcode_disabled(OP_DUP, false));
    assert!(!is_opcode_disabled(OP_MUL, false));
    assert!(!is_opcode_disabled(OP_CAT, false));
}

#[test]
fn test_is_minimal_push() {
    // OP_0 for empty data
    assert!(is_minimal_push(OP_0, Some(&[])));

    // Direct push for small data
    assert!(is_minimal_push(3, Some(&[1, 2, 3])));

    // OP_1 for [1]
    assert!(is_minimal_push(OP_1, Some(&[1])));

    // Non-minimal: using push opcode for [1] instead of OP_1
    assert!(!is_minimal_push(1, Some(&[1])));
}

#[test]
fn test_simple_stack_script() {
    // Test: OP_1 OP_2 OP_ADD OP_3 OP_EQUAL
    // Should leave [1] on stack (true)
    let locking = LockingScript::from_asm("OP_ADD OP_3 OP_EQUAL").unwrap();
    let unlocking = UnlockingScript::from_asm("OP_1 OP_2").unwrap();

    let mut spend = Spend::new(SpendParams {
        source_txid: [0u8; 32],
        source_output_index: 0,
        source_satoshis: 0,
        locking_script: locking,
        transaction_version: 1,
        other_inputs: vec![],
        outputs: vec![],
        input_index: 0,
        unlocking_script: unlocking,
        input_sequence: 0xffff_ffff,
        lock_time: 0,
        memory_limit: None,
        work_limit: None,
    });

    let result = spend.validate();
    assert!(result.is_ok(), "Expected valid spend, got {result:?}");
}

#[test]
fn test_if_else_endif() {
    // Test: OP_1 OP_IF OP_2 OP_ELSE OP_3 OP_ENDIF
    // Should push 2 (true branch)
    let locking = LockingScript::from_asm("OP_IF OP_2 OP_ELSE OP_3 OP_ENDIF").unwrap();
    let unlocking = UnlockingScript::from_asm("OP_1").unwrap();

    let mut spend = Spend::new(SpendParams {
        source_txid: [0u8; 32],
        source_output_index: 0,
        source_satoshis: 0,
        locking_script: locking,
        transaction_version: 1,
        other_inputs: vec![],
        outputs: vec![],
        input_index: 0,
        unlocking_script: unlocking,
        input_sequence: 0xffff_ffff,
        lock_time: 0,
        memory_limit: None,
        work_limit: None,
    });

    let result = spend.validate();
    assert!(result.is_ok(), "Expected valid spend, got {result:?}");
}

#[test]
fn test_hash_operations() {
    // Test that hash operations work
    // SHA256 produces 32 bytes, we check the size is 32 (0x20)
    // Use NIP to remove the hash after SIZE, leaving just the size to compare
    let locking = LockingScript::from_asm("OP_SHA256 OP_SIZE OP_NIP 20 OP_EQUAL").unwrap();
    let unlocking = UnlockingScript::from_asm("00").unwrap();

    let mut spend = Spend::new(SpendParams {
        source_txid: [0u8; 32],
        source_output_index: 0,
        source_satoshis: 0,
        locking_script: locking,
        transaction_version: 1,
        other_inputs: vec![],
        outputs: vec![],
        input_index: 0,
        unlocking_script: unlocking,
        input_sequence: 0xffff_ffff,
        lock_time: 0,
        memory_limit: None,
        work_limit: None,
    });

    let result = spend.validate();
    assert!(result.is_ok(), "Expected valid spend, got {result:?}");
}

#[test]
fn test_failing_script() {
    // Test: just OP_0 should fail (stack has falsy value)
    let locking = LockingScript::from_asm("OP_0").unwrap();
    let unlocking = UnlockingScript::new();

    let mut spend = Spend::new(SpendParams {
        source_txid: [0u8; 32],
        source_output_index: 0,
        source_satoshis: 0,
        locking_script: locking,
        transaction_version: 1,
        other_inputs: vec![],
        outputs: vec![],
        input_index: 0,
        unlocking_script: unlocking,
        input_sequence: 0xffff_ffff,
        lock_time: 0,
        memory_limit: None,
        work_limit: None,
    });

    let result = spend.validate();
    assert!(result.is_err(), "Expected failed validation");
}

/// With no local budget (`memory_limit: Some(usize::MAX)`, `Transaction::verify`'s
/// default since bsv-rs#331) an element the allocator cannot give is a decline,
/// never an abort: its limit the bytes both stacks held, its attempt those and
/// the size asked. No script reaches the allocator's refusal on a 64-bit host
/// (the default mode bounds an element at 1 GiB), so the helper is asked for
/// more than `isize::MAX` bytes, which every allocator refuses.
#[test]
fn an_allocation_the_allocator_refuses_is_a_decline_not_an_abort() {
    let mut spend = Spend::new(SpendParams {
        source_txid: [0u8; 32],
        source_output_index: 0,
        source_satoshis: 0,
        locking_script: LockingScript::from_asm("OP_DROP OP_1").unwrap(),
        transaction_version: 1,
        other_inputs: vec![],
        outputs: vec![],
        input_index: 0,
        unlocking_script: UnlockingScript::from_asm("OP_1").unwrap(),
        input_sequence: 0xffff_ffff,
        lock_time: 0,
        memory_limit: Some(usize::MAX),
        work_limit: None,
    });
    spend.push_stack(vec![0x01; 7]).unwrap();
    let asked = isize::MAX as usize + 1;
    let declined = spend.zeroed_element(0, asked).unwrap_err();
    assert_eq!(
        declined.resource_limit,
        Some(super::super::evaluation_error::ScriptResourceLimit {
            resource: ScriptResource::Stack,
            limit: 7,
            attempted: 7 + asked as u64,
            work_spent: None,
        })
    );
    assert!(declined.is_resource_limit());
    assert_eq!(declined.message, "Stack memory usage has exceeded 7 bytes");
    assert!(spend.copy_element(&[1, 2, 3]).is_ok());
}

/// An error's copy of the stacks, made fallibly since bsv-rs#331 (left empty
/// when the allocator refuses it), is the stacks' copy.
#[test]
fn an_error_snapshot_copies_the_stack() {
    assert_eq!(
        stack::snapshot(&[vec![1], vec![2, 3]]),
        vec![vec![1], vec![2, 3]]
    );
    assert_eq!(stack::snapshot(&[]), <[Vec<u8>; 0]>::default());
}

/// A spend of `locking` (raw bytes) by an empty unlocking script at `version`.
fn spend_at(version: i32, locking: &[u8]) -> Spend {
    Spend::new(SpendParams {
        source_txid: [0u8; 32],
        source_output_index: 0,
        source_satoshis: 1000,
        locking_script: LockingScript::from_binary(locking).unwrap(),
        transaction_version: version,
        other_inputs: vec![],
        outputs: vec![],
        input_index: 0,
        unlocking_script: UnlockingScript::new(),
        input_sequence: 0xffff_ffff,
        lock_time: 0,
        memory_limit: None,
        work_limit: None,
    })
}

// ============================================================================
// The survivors of the release's complete mutation run (#705): the stacks,
// their memory counts, the stack opcodes' guards, the minimal push of a small
// integer and the instruction count. Each test runs a script through
// `Spend::validate`, the public door, unless it says otherwise.
// ============================================================================

/// A default-mode `Spend` of `locking` over an empty unlocking script, at
/// version 2 (no clean-stack rule, no push-only rule), under `memory_limit`.
fn spend_705(locking: LockingScript, memory_limit: Option<usize>) -> Spend {
    spend_with_705(UnlockingScript::new(), locking, 2, memory_limit)
}

fn spend_with_705(
    unlocking: UnlockingScript,
    locking: LockingScript,
    version: i32,
    memory_limit: Option<usize>,
) -> Spend {
    Spend::new(SpendParams {
        source_txid: [0u8; 32],
        source_output_index: 0,
        source_satoshis: 0,
        locking_script: locking,
        transaction_version: version,
        other_inputs: vec![],
        outputs: vec![],
        input_index: 0,
        unlocking_script: unlocking,
        input_sequence: 0xffff_ffff,
        lock_time: 0,
        memory_limit,
        work_limit: None,
    })
}

/// The refusal's words of `locking` at version 2 in the default mode, whose
/// relaxed rules put no minimal-push, clean-stack or low-S rule between the
/// script and the opcode under test.
fn refusal_of(locking: &[u8]) -> String {
    spend_at(2, locking)
        .validate()
        .expect_err("the script is refused")
        .message
}

/// A push of a 33-byte key whose prefix is `02`: the encoding check reads
/// its length and prefix alone, and no signature verifies against it.
fn key_push() -> Vec<u8> {
    let mut push = vec![33, 0x02];
    push.extend_from_slice(&[0x11; 32]);
    push
}

/// A push of the nine-byte script number 2^64: positive, minimally encoded,
/// and past what an `i64` holds.
const COUNT_PAST_I64: [u8; 10] = [9, 0, 0, 0, 0, 0, 0, 0, 0, 1];

#[test]
fn checkmultisig_names_the_keys_the_stack_lacks_and_no_fewer_705() {
    // One item under a key count of two: the keys' refusal with both figures.
    assert!(
        refusal_of(&[OP_1, OP_2, OP_CHECKMULTISIG])
            .contains("stack too small for keys. Need 2, have 1."),
        "{}",
        refusal_of(&[OP_1, OP_2, OP_CHECKMULTISIG])
    );
    // Exactly two items under a key count of two: the keys are there, and the
    // refusal is the signature count's, which the stack no longer holds.
    assert!(
        refusal_of(&[OP_1, OP_1, OP_2, OP_CHECKMULTISIG]).contains("requires item for nSigs."),
        "{}",
        refusal_of(&[OP_1, OP_1, OP_2, OP_CHECKMULTISIG])
    );
}

#[test]
fn checkmultisig_names_the_signatures_the_stack_lacks_and_no_fewer_705() {
    // No item under a signature count of one: the signatures' refusal.
    let mut none = vec![OP_1];
    none.extend(key_push());
    none.extend([OP_1, OP_CHECKMULTISIG]);
    assert!(
        refusal_of(&none).contains("stack too small for sigs. Need 1, have 0."),
        "{}",
        refusal_of(&none)
    );
    // Exactly one (empty) signature under a count of one: the signature is
    // there and fails, and the refusal is the missing dummy's.
    let mut exact = vec![OP_0, OP_1];
    exact.extend(key_push());
    exact.extend([OP_1, OP_CHECKMULTISIG]);
    assert!(
        refusal_of(&exact).contains("requires an extra item (dummy) to be on the stack."),
        "{}",
        refusal_of(&exact)
    );
}

#[test]
fn checkmultisig_refuses_a_key_count_past_an_i64_in_the_default_mode_705() {
    // dummy, no signatures, one key, then a key count of 2^64: the default
    // mode reads a count of any length, and one no `i64` holds is outside
    // the range, never read as a small count.
    let mut script = vec![OP_0, OP_0];
    script.extend(key_push());
    script.extend(COUNT_PAST_I64);
    script.push(OP_CHECKMULTISIG);
    assert!(
        refusal_of(&script).contains("requires a key count between 0 and"),
        "{}",
        refusal_of(&script)
    );
}

#[test]
fn checkmultisig_refuses_a_signature_count_past_an_i64_in_the_default_mode_705() {
    // dummy, one empty signature, a signature count of 2^64, one key, a key
    // count of one.
    let mut script = vec![OP_0, OP_0];
    script.extend(COUNT_PAST_I64);
    script.extend(key_push());
    script.extend([OP_1, OP_CHECKMULTISIG]);
    assert!(
        refusal_of(&script).contains(
            "requires the number of signatures to be no greater than the number of keys."
        ),
        "{}",
        refusal_of(&script)
    );
}

#[test]
fn a_signature_of_74_bytes_is_refused_for_its_format_under_a_word_705() {
    // A checksig signature of 74 bytes whose DER is otherwise well formed
    // (R of 33 bytes, S of 34 with its sign byte, the FORKID hash type): one
    // byte past the longest the strict encoding check admits, so the refusal
    // is the format's, ahead of any reading of its values.
    let mut sig = vec![0x30, 71, 0x02, 33, 0x00];
    sig.extend_from_slice(&[0x81; 32]);
    sig.extend_from_slice(&[0x02, 34, 0x00]);
    sig.extend_from_slice(&[0x81; 33]);
    sig.push(0x41);
    assert_eq!(sig.len(), 74);
    let mut script = vec![74];
    script.extend(&sig);
    script.extend(key_push());
    script.push(OP_CHECKSIG);
    for version in [1, 2] {
        let mut spend = spend_at(version, &script);
        spend.set_flags(ScriptFlags::block(ProtocolEra::PostChronicle));
        let refusal = spend.validate().expect_err("refused").message;
        assert_eq!(refusal, "The signature format is invalid.", "v{version}");
    }
    // One byte shorter (S of 33 bytes) is inside the bound: the format
    // passes, and the refusal is the failed check's.
    let mut sig = vec![0x30, 70, 0x02, 33, 0x00];
    sig.extend_from_slice(&[0x81; 32]);
    sig.extend_from_slice(&[0x02, 33, 0x00]);
    sig.extend_from_slice(&[0x81; 32]);
    sig.push(0x41);
    assert_eq!(sig.len(), 73);
    let mut script = vec![73];
    script.extend(&sig);
    script.extend(key_push());
    script.push(OP_CHECKSIG);
    let mut spend = spend_at(2, &script);
    spend.set_flags(ScriptFlags::block(ProtocolEra::PostChronicle));
    let refusal = spend.validate().expect_err("refused").message;
    assert_ne!(refusal, "The signature format is invalid.");
}

/// `asm` run as a locking script in the default mode at version 2.
fn run_705(asm: &str, memory_limit: Option<usize>) -> Result<bool, ScriptEvaluationError> {
    spend_705(LockingScript::from_asm(asm).unwrap(), memory_limit).validate()
}

/// A run's answer, or its decline's resource and the bytes attempted.
type Budgeted = Result<bool, (ScriptResource, u64)>;

/// `asm` run under a memory budget of `stacks` bytes beside its own chunk
/// headers: its answer, the headers taken off the attempt, and the main stack
/// it left.
fn over_the_headers_705(asm: &str, stacks: usize) -> (Budgeted, Vec<Vec<u8>>) {
    let locking = LockingScript::from_asm(asm).unwrap();
    let headers = size_of_val(locking.as_script().chunks());
    let mut spend = spend_705(locking, Some(headers + stacks));
    let answer = spend.validate().map_err(|error| {
        let limit = error.resource_limit.expect("a resource limit");
        assert_eq!(limit.limit, (headers + stacks) as u64);
        (limit.resource, limit.attempted - headers as u64)
    });
    (answer, spend.stack.clone())
}

/// A two-operand opcode over one item is refused by the shared guard in its
/// own sentence, before anything is popped.
#[test]
fn a_two_operand_opcode_over_one_item_is_refused_in_the_guards_words_705() {
    for name in [
        "OP_EQUAL",
        "OP_EQUALVERIFY",
        "OP_LSHIFT",
        "OP_RSHIFT",
        "OP_ADD",
        "OP_PICK",
        "OP_ROLL",
        "OP_CHECKSIG",
    ] {
        let error = run_705(&format!("OP_1 {name}"), None).expect_err("one item");
        assert_eq!(
            error.message,
            format!("{name} requires at least two items to be on the stack.")
        );
        // nothing was popped ahead of the refusal
        assert_eq!(error.stack, vec![vec![1u8]], "{name}");
    }
}

/// `OP_FROMALTSTACK` gives back the element `OP_TOALTSTACK` took, and takes
/// it off the alt stack: a second one finds the alt stack empty.
#[test]
fn from_alt_stack_returns_the_element_moved_there_and_removes_it_705() {
    assert_eq!(
        run_705("OP_2 OP_TOALTSTACK OP_FROMALTSTACK OP_2 OP_EQUAL", None).map_err(|e| e.message),
        Ok(true)
    );
    let error = run_705("OP_2 OP_TOALTSTACK OP_FROMALTSTACK OP_FROMALTSTACK", None)
        .expect_err("an empty alt stack");
    assert_eq!(
        error.message,
        "OP_FROMALTSTACK requires at least one item to be on the alt stack."
    );
    assert_eq!(error.stack, vec![vec![2u8]]);
    assert_eq!(error.alt_stack, <[Vec<u8>; 0]>::default());
    assert_eq!(error.alt_stack_mem, 0);
}

/// An element that leaves the alt stack leaves its count: six bytes moved
/// there, back, and there again beside one more byte stay inside a budget of
/// the two elements, 38 and 33 bytes.
#[test]
fn an_element_popped_from_the_alt_stack_is_uncounted_705() {
    let script = "aabbccddeeff OP_TOALTSTACK OP_FROMALTSTACK OP_TOALTSTACK OP_1";
    assert_eq!(over_the_headers_705(script, 71).0, Ok(true));
}

/// What the alt stack holds is under the one budget beside the main stack:
/// the element that would pass it is declined with the bytes both would have
/// held (33, 35 and 35), and a script that fills the budget exactly runs.
#[test]
fn an_element_past_the_budget_beside_the_alt_stack_is_declined_and_one_at_it_is_made_705() {
    let script = "OP_1 aabbcc OP_TOALTSTACK ddeeff OP_TOALTSTACK";
    assert_eq!(
        over_the_headers_705(script, 102).0,
        Err((ScriptResource::Stack, 103))
    );
    assert_eq!(over_the_headers_705(script, 103).0, Ok(true));
}

/// A stack that holds exactly its budget is inside it at the next step, the
/// main stack and the alt stack alike.
#[test]
fn a_stack_at_its_budget_is_inside_it_at_the_next_step_705() {
    for (script, stacks) in [("OP_1 OP_NOP", 33), ("OP_1 OP_TOALTSTACK OP_1 OP_NOP", 66)] {
        assert_eq!(over_the_headers_705(script, stacks).0, Ok(true), "{script}");
    }
}

/// The copying stack opcodes run over a stack deeper than the items they
/// read, and refuse a shallower one in their own sentence.
#[test]
fn the_copying_stack_opcodes_run_on_a_deeper_stack_and_refuse_a_shallower_705() {
    for (name, needs, words) in [
        ("OP_2DUP", 2usize, "two"),
        ("OP_OVER", 2, "two"),
        ("OP_2OVER", 4, "four"),
        ("OP_2SWAP", 4, "four"),
        ("OP_2ROT", 6, "six"),
    ] {
        let deeper = format!("{}{name}", "OP_1 ".repeat(needs + 1));
        assert_eq!(
            run_705(&deeper, None).map_err(|e| e.message),
            Ok(true),
            "{name} over {} items",
            needs + 1
        );
        let shallower = format!("{}{name}", "OP_1 ".repeat(needs - 1));
        let error = run_705(&shallower, None).expect_err("too few items");
        assert_eq!(
            error.message,
            format!("{name} requires at least {words} items to be on the stack.")
        );
        assert_eq!(error.stack.len(), needs - 1, "{name}");
    }
}

/// `OP_ROLL` uncounts the element it removes before it pushes it back: a
/// budget of four elements and their seven bytes (135) holds the roll and one
/// more byte after it, and declines a second at 168.
#[test]
fn a_rolled_element_is_uncounted_where_it_was_and_counted_on_top_705() {
    let (answer, stack) = over_the_headers_705("aabbccdd OP_1 OP_1 OP_2 OP_ROLL OP_1 OP_1", 135);
    assert_eq!(answer, Err((ScriptResource::Stack, 168)));
    let rolled = vec![0xaa, 0xbb, 0xcc, 0xdd];
    assert_eq!(stack, [vec![1u8], vec![1], rolled, vec![1]]);
}

/// An error's captured stacks count against the one budget, to the byte, and
/// the error states what the stacks held.
#[test]
fn an_error_copies_the_stacks_where_the_budget_holds_the_copy_752g() {
    let headers = 2 * size_of::<crate::script::ScriptChunk>();
    // the refused run holds its headers and one element of 36 bytes: the copy
    // is 36 more
    for (limit, copied) in [(headers + 72, true), (headers + 71, false)] {
        let locking = LockingScript::from_asm("aabbccdd OP_ADD").unwrap();
        let error = spend_705(locking, Some(limit)).validate().unwrap_err();
        assert_eq!(error.resource_limit, None, "{}", error.message);
        assert_eq!((error.stack_mem, error.alt_stack_mem), (4, 0));
        let expected: &[&[u8]] = if copied {
            &[&[0xaa, 0xbb, 0xcc, 0xdd]]
        } else {
            &[]
        };
        assert_eq!(error.stack, expected, "under {limit}");
    }
}

/// MINIMALDATA on a one-byte push of 2 to 16: only `OP_2` to `OP_16` push it
/// minimally, so a script that pushes it as data by any opcode up to
/// `OP_PUSHDATA4` is refused at version 1.
#[test]
fn a_small_integer_pushed_as_data_by_any_push_opcode_is_not_minimal_705() {
    for value in 2u8..=16 {
        for op in 0x01..=OP_PUSHDATA4 {
            assert!(
                !is_minimal_push(op, Some(&[value])),
                "{value} pushed by opcode {op:#04x}"
            );
        }
        assert!(is_minimal_push(OP_1 + (value - 1), Some(&[value])));
    }
    // through the door: 6, 5 and 4 pushed by OP_PUSHDATA1, OP_PUSHDATA2 and
    // OP_PUSHDATA4, the opcodes as far below OP_1 as each value is above 1
    for (unlocking, value) in [
        ("4c0106", "OP_6"),
        ("4d010005", "OP_5"),
        ("4e0100000004", "OP_4"),
    ] {
        let unlocking = UnlockingScript::from_hex(unlocking).unwrap();
        let locking = LockingScript::from_asm(&format!("{value} OP_EQUAL")).unwrap();
        let error = spend_with_705(unlocking, locking, 1, None)
            .validate()
            .expect_err("a non-minimal push");
        assert_eq!(error.message, "This data is not minimally-encoded. (PC: 0)");
    }
}

/// The instruction count the differential compares is one per instruction
/// reached, in both scripts.
#[cfg(feature = "internal-test-doors")]
#[test]
fn the_instruction_count_is_one_per_instruction_reached_705() {
    let mut spend = spend_with_705(
        UnlockingScript::from_asm("OP_1 OP_2").unwrap(),
        LockingScript::from_asm("OP_ADD OP_3 OP_EQUAL").unwrap(),
        1,
        None,
    );
    assert_eq!(spend.executed_steps(), 0);
    assert_eq!(spend.validate().map_err(|e| e.message), Ok(true));
    assert_eq!(spend.executed_steps(), 5);
}

/// Which program each script of a `Spend` runs, as `(unlocking, locking)`,
/// `true` for the in-place `Bytes` program.
fn programs_601(spend: &Spend) -> (bool, bool) {
    (
        matches!(spend.unlocking_program, Program::Bytes { .. }),
        matches!(spend.locking_program, Program::Bytes { .. }),
    )
}

/// A script given as bytes and never parsed is read in place (the `Bytes`
/// program) in every build, with no feature named; a script whose chunks were
/// parsed before the spend, and one built from chunks, run the `Chunks`
/// program. All three give the same verdict.
#[test]
fn a_script_given_as_bytes_is_read_in_place_by_default_601() {
    let unlocking = [OP_1, OP_2];
    let locking = [OP_ADD, OP_3, OP_EQUAL];

    let mut read_in_place = spend_with_705(
        UnlockingScript::from_binary(&unlocking).unwrap(),
        LockingScript::from_binary(&locking).unwrap(),
        1,
        None,
    );
    assert_eq!(programs_601(&read_in_place), (true, true));
    assert_eq!(read_in_place.validate().map_err(|e| e.message), Ok(true));

    let parsed_unlocking = UnlockingScript::from_binary(&unlocking).unwrap();
    let parsed_locking = LockingScript::from_binary(&locking).unwrap();
    assert_eq!(parsed_unlocking.as_script().chunks().len(), 2);
    assert_eq!(parsed_locking.as_script().chunks().len(), 3);
    let mut parsed = spend_with_705(parsed_unlocking, parsed_locking, 1, None);
    assert_eq!(programs_601(&parsed), (false, false));
    assert_eq!(parsed.validate().map_err(|e| e.message), Ok(true));

    let opcodes = |ops: &[u8]| {
        ops.iter()
            .map(|&op| crate::script::ScriptChunk::new_opcode(op))
            .collect()
    };
    let mut built = spend_with_705(
        UnlockingScript::from_chunks(opcodes(&unlocking)),
        LockingScript::from_chunks(opcodes(&locking)),
        1,
        None,
    );
    assert_eq!(programs_601(&built), (false, false));
    assert_eq!(built.validate().map_err(|e| e.message), Ok(true));
}

/// A default-mode spend of two scripts given as bytes at version 2, under a
/// work budget of 64 so the work a run spends is counted.
fn spend_of_bytes_601(unlocking: &[u8], locking: &[u8]) -> Spend {
    let spend = Spend::new(SpendParams {
        source_txid: [0u8; 32],
        source_output_index: 0,
        source_satoshis: 0,
        locking_script: LockingScript::from_binary(locking).unwrap(),
        transaction_version: 2,
        other_inputs: vec![],
        outputs: vec![],
        input_index: 0,
        unlocking_script: UnlockingScript::from_binary(unlocking).unwrap(),
        input_sequence: 0xffff_ffff,
        lock_time: 0,
        memory_limit: None,
        work_limit: Some(64),
    });
    assert_eq!(programs_601(&spend), (true, true));
    spend
}

/// What a run of a spend leaves: its answer (the refusal's words on an
/// error), the instruction counter, the byte position of the in-place program
/// and the work spent.
fn run_601(spend: &mut Spend) -> (Result<bool, String>, usize, usize, u64) {
    let answer = spend.validate().map_err(|e| e.message);
    (
        answer,
        spend.program_counter,
        spend.byte_pos,
        spend.work_spent,
    )
}

/// A spend of two scripts given as bytes, run to its answer, reset and run
/// again, gives the opening run's answer, position and work count: `reset`
/// puts the in-place program's byte position back, so the second run reads
/// the unlocking script from its opening byte and not from where the locking
/// script ended.
#[test]
fn a_spend_read_in_place_runs_the_same_again_after_reset_601() {
    let mut spend = spend_of_bytes_601(&[OP_1, OP_2], &[OP_ADD, OP_3, OP_EQUAL]);

    let opening = run_601(&mut spend);
    assert_eq!(opening, (Ok(true), 3, 3, 10));

    spend.reset();
    assert_eq!(run_601(&mut spend), opening);
}

/// `reset` puts back each position the in-place program keeps, the state of a
/// spend not yet run: the byte position, the byte the scriptCode starts at and
/// the mark of a top-level `OP_RETURN` after a run that moved all three, and
/// the lexical depth after a refused run that left a conditional open. Each
/// run gives the same answer, position and work count again.
#[test]
fn reset_puts_every_position_of_the_in_place_program_back_601() {
    let positions = |spend: &Spend| {
        (
            spend.byte_pos,
            spend.lex_depth,
            spend.codesep_byte,
            spend.bytes_jumped,
        )
    };

    // A top-level `OP_RETURN` ends the script: the counter lands on it (3) and
    // the byte position jumps to the script's end (4); the trailing OP_0 is not
    // read.
    let mut returned = spend_of_bytes_601(&[], &[OP_1, OP_CODESEPARATOR, OP_RETURN, OP_0]);
    let opening = run_601(&mut returned);
    assert_eq!(opening, (Ok(true), 3, 4, 4));
    assert_eq!(positions(&returned), (4, 0, 2, true));
    returned.reset();
    assert_eq!(positions(&returned), (0, 0, 0, false));
    assert_eq!(run_601(&mut returned), opening);

    let mut open = spend_of_bytes_601(&[], &[OP_1, OP_IF]);
    let refused = run_601(&mut open);
    assert_eq!(
        refused,
        (
            Err("Every OP_IF, OP_NOTIF, or OP_ELSE must be terminated with OP_ENDIF prior to the end of the script.".to_string()),
            2,
            2,
            3
        )
    );
    assert_eq!(positions(&open), (2, 1, 0, false));
    open.reset();
    assert_eq!(positions(&open), (0, 0, 0, false));
    assert_eq!(run_601(&mut open), refused);
}

/// A top-level `OP_RETURN` that ends the unlocking script does not hold the
/// locking script's byte position still: each step clears the mark the jump
/// set and commits the position it read to, so the locking script is read
/// once, instruction by instruction, and the instruction after a top-level
/// `OP_RETURN` is not run in either script.
#[test]
fn a_top_level_return_in_the_unlocking_script_leaves_the_locking_script_walked_601() {
    let mut spend = spend_of_bytes_601(&[OP_1, OP_RETURN, OP_0], &[OP_2, OP_ADD, OP_RETURN, OP_0]);
    assert_eq!(run_601(&mut spend), (Ok(true), 3, 4, 8));
    assert_eq!(spend.stack, vec![vec![3u8]]);
}
