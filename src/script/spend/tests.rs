#![cfg(test)]

use super::*;
use crate::script::flags::{ProtocolEra, ScriptFlags};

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
        input_sequence: 0xffffffff,
        lock_time: 0,
        memory_limit: None,
        work_limit: None,
    });

    let result = spend.validate();
    assert!(result.is_ok(), "Expected valid spend, got {:?}", result);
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
        input_sequence: 0xffffffff,
        lock_time: 0,
        memory_limit: None,
        work_limit: None,
    });

    let result = spend.validate();
    assert!(result.is_ok(), "Expected valid spend, got {:?}", result);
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
        input_sequence: 0xffffffff,
        lock_time: 0,
        memory_limit: None,
        work_limit: None,
    });

    let result = spend.validate();
    assert!(result.is_ok(), "Expected valid spend, got {:?}", result);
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
        input_sequence: 0xffffffff,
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
        input_sequence: 0xffffffff,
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
    assert!(stack::snapshot(&[]).is_empty());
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
