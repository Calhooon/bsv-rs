#![cfg(test)]

//! The survivors of the release's complete mutation run (#705), moved
//! from `arithmetic_room_tests.rs` to keep that file within the ratchet's
//! line bound. A child of its `tests` module, so it reads that module's
//! helpers (`run`, `with_bound`, `then_true`, `refused`, `widest`, the
//! thread-local ceilings) through `super`.

use super::*;

// ============================================================================
// The survivors of the release's complete mutation run (#705): the product's
// least length at the bound's edge and over a zero operand, the order of an
// operand's verdicts and the allocator's, and the reference's read limit at
// its own figure.
// ============================================================================

/// 2^15 as a script number: sixteen bits of magnitude in three bytes.
const TWO_TO_THE_15: [u8; 3] = [0x00, 0x80, 0x00];

/// A product of two sixteen-bit operands has at least 31 bits, four bytes:
/// under a four-byte bound it is computed, and 2^15 squared (31 bits) pushed.
#[test]
fn a_product_whose_least_length_is_the_bound_is_computed_705() {
    let mut lock = Script::new();
    lock.write_opcode(OP_MUL)
        .write_bin(&[0x00, 0x00, 0x00, 0x40])
        .write_opcode(OP_NUMEQUALVERIFY)
        .write_opcode(OP_1);
    let verdict = with_bound(4, || {
        run(
            &[TWO_TO_THE_15.to_vec(), TWO_TO_THE_15.to_vec()],
            &lock,
            2,
            None,
        )
    });
    assert_eq!(verdict.map_err(|e| e.message), Ok(true));
}

/// A product over a zero operand is zero whatever the other operand's
/// length: no least length is judged, in either order.
#[test]
fn a_product_over_a_zero_operand_has_no_least_length_705() {
    for operands in [[vec![], widest(8)], [widest(8), vec![]], [vec![], vec![]]] {
        let mut lock = Script::new();
        lock.write_opcode(OP_MUL)
            .write_opcode(OP_SIZE)
            .write_opcode(OP_NIP)
            .write_opcode(OP_0)
            .write_opcode(OP_NUMEQUALVERIFY)
            .write_opcode(OP_1);
        let verdict = with_bound(4, || run(&operands, &lock, 2, None));
        assert_eq!(verdict.map_err(|e| e.message), Ok(true), "{operands:?}");
    }
}

/// Under MINIMALDATA a minimal operand is judged without its decode, so the
/// allocator is asked once, for the step: an `OP_1ADD` of 50,000 bytes under
/// a ceiling of 70,000 is declined for the step's 100,000 bytes, not for the
/// 75,008 a read of the operand would ask.
#[test]
fn a_minimal_operand_is_judged_without_its_decode_at_version_1_705() {
    ALLOCATOR_CEILING.with(|c| c.set(70_000));
    let result = run(&[widest(50_000)], &then_true(OP_1ADD), 1, None);
    ALLOCATOR_CEILING.with(|c| c.set(usize::MAX));
    let message = refused(result, 50_000, 100_000);
    assert!(message.ends_with("the allocator refused the 100000 bytes OP_1ADD's step may need, from an operand of 50000 bytes."), "{message}");
}

/// An operand past the number length is the overflow's verdict before the
/// allocator is asked for the step: under the standard word's 10,000 bytes
/// and a ceiling that refuses the step, 70,000 bytes are an overflow.
#[test]
fn an_operand_past_the_number_length_is_refused_before_the_allocator_is_asked_705() {
    let word = ScriptFlags::standard(ProtocolEra::PostGenesis);
    for opcode in [OP_1ADD, OP_MUL] {
        ALLOCATOR_CEILING.with(|c| c.set(1_000));
        let operands = if opcode == OP_MUL {
            vec![vec![0x11], widest(70_000)]
        } else {
            vec![widest(70_000)]
        };
        let result = run(&operands, &then_true(opcode), 2, Some(word));
        ALLOCATOR_CEILING.with(|c| c.set(usize::MAX));
        let error = result.expect_err("the overflow");
        assert!(error.resource_limit.is_none(), "{}", error.message);
        assert_eq!(
            error.message,
            "Script number overflow: 70000 bytes, the limit is 10000 bytes."
        );
    }
}

/// A `Spend` of two empty scripts at `version` in the default mode with no
/// memory budget (`Some(usize::MAX)`), for the guards called by name below.
fn idle_spend(version: i32) -> Spend {
    Spend::new(SpendParams {
        source_txid: [0u8; 32],
        source_output_index: 0,
        source_satoshis: 1000,
        locking_script: LockingScript::from_script(Script::new()),
        transaction_version: version,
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

/// The shortest minimal script number the reference cannot read: a magnitude
/// of 536,870,889 bits, one past V8's longest string, in 67,108,862 bytes.
fn one_bit_past_the_read_limit() -> Vec<u8> {
    let mut bytes = vec![0u8; 67_108_862];
    bytes[67_108_861] = 0x01;
    bytes
}

/// The default mode's guard judges an operand as the reference's read does
/// (`BigNumber.ts:1681-1688`): at version 1 a minimal operand one bit past
/// the read limit is `Invalid string length`, and the same magnitude padded
/// with a zero byte is the minimal-encoding refusal, judged ahead of it.
#[test]
fn the_guard_reads_the_limit_after_the_minimal_encoding_at_version_1_705() {
    let spend = idle_spend(1);
    let mut operand = one_bit_past_the_read_limit();
    let error = spend.check_number(&operand).expect_err("past the read");
    assert!(error.resource_limit.is_none());
    assert_eq!(error.message, "Invalid string length");

    operand.push(0x00);
    let error = spend.check_number(&operand).expect_err("not minimal");
    assert!(error.resource_limit.is_none());
    assert_eq!(error.message, "non-minimally encoded script number");
}

/// A product is pushed past the reference's read limit, as the reference's
/// `mul` writes no string (`BigNumber.ts:926-933`): the limit on a result is
/// the sum's and the difference's alone.
#[test]
fn a_product_past_the_read_limit_is_pushed_and_a_sum_is_not_705() {
    let bytes = one_bit_past_the_read_limit();
    let len = bytes.len();
    let value = <crate::script::spend::num::Num as crate::script::spend::num::Number>::decode(
        &bytes, false,
    )
    .unwrap();
    drop(bytes);

    let mut spend = idle_spend(2);
    let error = spend
        .push_arithmetic_result(OP_ADD, &[len, 1], value.clone())
        .expect_err("a sum the reference cannot build");
    assert!(error.resource_limit.is_none());
    assert_eq!(error.message, "Invalid string length");
    assert_eq!(spend.stack, <[Vec<u8>; 0]>::default());

    spend
        .push_arithmetic_result(OP_MUL, &[len, 1], value)
        .expect("a product is pushed");
    assert_eq!(spend.stack.len(), 1);
    assert_eq!(spend.stack[0].len(), len);
    assert_eq!(spend.stack_mem, len);
}
