//! The step's tests of #601's default: the arithmetic loop of the
//! `numbers/spend_loop` rows on both programs, and the form of the step that
//! keeps a script built from chunks at the cost it had before the in-place
//! program was compiled in every build.
#![cfg(test)]

use super::owner::OwnedRun as Spend;
use super::*;

/// A spend of the arithmetic loop the `numbers/spend_loop` rows of
/// `benches/numbers.rs` run (`<a> <b>`, then `OP_2DUP <op> OP_DROP` a thousand
/// times, then `OP_2DROP OP_1`), over the two scripts as built from chunks
/// (`in_place` false, the `Chunks` program) or as given by their bytes (the
/// `Bytes` program).
fn arithmetic_loop(op: u8, size: usize, in_place: bool) -> Spend {
    let mut left = vec![0x11u8; size];
    left[size - 1] = 0x41;
    let mut right = vec![0x07u8; size];
    right[size - 1] = 0x42;
    let mut unlocking = Script::new();
    unlocking.write_bin(&left).write_bin(&right);
    let mut locking = Script::new();
    for _ in 0..1_000 {
        locking
            .write_opcode(OP_2DUP)
            .write_opcode(op)
            .write_opcode(OP_DROP);
    }
    locking.write_opcode(OP_2DROP).write_opcode(OP_1);
    if in_place {
        unlocking = Script::from_binary(&unlocking.to_binary()).unwrap();
        locking = Script::from_binary(&locking.to_binary()).unwrap();
    }
    let spend = Spend::new(SpendParams {
        source_txid: [0u8; 32],
        source_output_index: 0,
        source_satoshis: 0,
        locking_script: LockingScript::from_script(locking),
        transaction_version: 2,
        other_inputs: vec![],
        outputs: vec![],
        input_index: 0,
        unlocking_script: UnlockingScript::from_script(unlocking),
        input_sequence: 0xffff_ffff,
        lock_time: 0,
        memory_limit: None,
        work_limit: Some(1_000_000),
    });
    assert_eq!(
        matches!(spend.unlocking_program, Program::Bytes { .. }),
        in_place
    );
    assert_eq!(
        matches!(spend.locking_program, Program::Bytes { .. }),
        in_place
    );
    spend
}

/// What a run of a spend leaves: its answer (the refusal's words on an
/// error), the instruction counter, the byte position of the in-place program
/// and the work spent.
fn run(spend: &mut Spend) -> (Result<bool, String>, usize, usize, u64) {
    let answer = spend.validate().map_err(|e| e.message);
    (
        answer,
        spend.program_counter,
        spend.byte_pos,
        spend.work_spent,
    )
}

/// The arithmetic loop costs the same on both programs by every count that is
/// no instruction count: for `OP_ADD`, `OP_MUL` and `OP_DIV` on operands of
/// eight and nine bytes, the `Chunks` and the `Bytes` program give the same
/// answer, reach the same instruction counter, spend the same work and leave
/// the same stack. The work is the 3,002 instructions plus the bytes each step
/// wrote onto the stack (#1807), charged in the shared `push_stack` both
/// programs run, so it is one figure for both and grows with the operand and
/// the result (the product costs most, the quotient least).
#[test]
fn the_arithmetic_loop_spends_the_same_work_on_both_programs_601() {
    let work = |op: u8, size: usize| -> u64 {
        match (op, size) {
            (OP_ADD, 8) => 28_021,
            (OP_ADD, 9) => 31_023,
            (OP_MUL, 8) => 35_021,
            (OP_MUL, 9) => 39_023,
            (OP_DIV, 8) => 19_021,
            (OP_DIV, 9) => 21_023,
            _ => unreachable!("unexpected op/size {op:#x}/{size}"),
        }
    };
    for op in [OP_ADD, OP_MUL, OP_DIV] {
        for size in [8usize, 9] {
            let mut chunks = arithmetic_loop(op, size, false);
            let mut bytes = arithmetic_loop(op, size, true);
            let by_chunks = run(&mut chunks);
            let by_bytes = run(&mut bytes);
            assert_eq!(
                by_chunks,
                (Ok(true), 3_002, 0, work(op, size)),
                "{op:#x}/{size}"
            );
            assert_eq!(
                by_bytes,
                (Ok(true), 3_002, 3_002, work(op, size)),
                "{op:#x}/{size}"
            );
            assert_eq!(chunks.stack, bytes.stack, "{op:#x}/{size}");
        }
    }
}

/// The step asks which program is in force once an instruction: one fetch of
/// the handle, one end-of-script test outside it (the switch from the
/// unlocking script), the run of the instruction called from each arm with
/// what the arm read (`#[inline]`, never a second read of the kind), and the
/// test for a coin from before Genesis inlined with its rules out of line.
/// With the program's kind read at the end test, the fetch, the commit and the
/// drop, and the era's check a call, every instruction of a script built from
/// chunks cost more than before the in-place program was compiled in every
/// build (`numbers/spend_loop` of `benches/numbers.rs` read it). The sources
/// are read as text: a count of instructions is no test's to take. Beside it,
/// `validate`'s run of the two scripts takes the script in force at one place,
/// once a script, its bytes or its chunk list, and steps over it through the
/// one fetch of its program the step shares (#91): a script built from chunks
/// no longer pays a call of `Spend::step` and a clone of its handle an
/// instruction beside the call of the instruction's run.
#[test]
fn the_step_reads_the_programs_kind_once_an_instruction_601() {
    let step = include_str!("step.rs").replace("\r\n", "\n");
    assert_eq!(step.matches("self.active_handle()").count(), 2);
    assert_eq!(step.matches("at_script_end()").count(), 1);
    assert!(step.contains("    #[inline]\n    fn run_instruction("));
    assert_eq!(step.matches("self.run_instruction(").count(), 2);
    assert_eq!(step.matches("active_source_bytes()").count(), 0);
    assert_eq!(step.matches(".step_bytes(").count(), 2);
    assert_eq!(step.matches(".step_chunk(").count(), 2);
    assert_eq!(step.matches("self.run_held(").count(), 2);

    let era = include_str!("pre_genesis.rs").replace("\r\n", "\n");
    assert!(era.contains("    #[inline]\n    pub(super) fn pre_genesis_before("));
    assert!(era.contains("    #[inline(never)]\n    fn pre_genesis_rules_before("));
}
