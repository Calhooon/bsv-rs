#![cfg(test)]

//! `validate`'s run of the two scripts (`Spend::run_scripts`, #91), which takes
//! the script in force once a script, its bytes read in place or its chunk
//! list: on either program it reads on from where a spend stepped by hand left
//! it and runs the same again after a reset, and it takes the hold again at the
//! switch to the locking script, whichever program that script runs. A run of
//! the in-place program after a reset is held too by
//! `a_spend_read_in_place_runs_the_same_again_after_reset_601` and
//! `reset_puts_every_position_of_the_in_place_program_back_601` (`tests.rs`).

use super::super::{owner::OwnedRun as Spend, SpendParams};
use crate::script::op::{
    OP_0, OP_1, OP_2, OP_3, OP_ADD, OP_CODESEPARATOR, OP_DROP, OP_ELSE, OP_ENDIF, OP_EQUAL, OP_IF,
    OP_RETURN, OP_VERIFY,
};
use crate::script::{LockingScript, Script, UnlockingScript};

/// Pairs of scripts (unlocking, locking) whose runs pass, fail at an opcode,
/// end with a top-level `OP_RETURN` in either script, hold a push of more
/// than one byte, or leave a conditional open at the switch.
const SCRIPTS: [(&[u8], &[u8]); 8] = [
    (&[OP_1, OP_2], &[OP_ADD, OP_3, OP_EQUAL]),
    (&[OP_1], &[OP_DROP, 0x02, 0xaa, 0xbb, OP_DROP, OP_1]),
    (&[OP_0], &[OP_IF, OP_0, OP_ELSE, OP_1, OP_ENDIF]),
    (&[OP_1, OP_RETURN, OP_0], &[OP_2, OP_ADD, OP_RETURN, OP_0]),
    (&[OP_1], &[OP_1, OP_CODESEPARATOR, OP_RETURN, OP_0]),
    (&[OP_1], &[OP_DROP, OP_0, OP_VERIFY]),
    (&[OP_1, OP_IF], &[OP_1]),
    (&[OP_1, OP_1], &[]),
];

/// A default-mode spend at version 2 of `unlocking` and `locking`, each read
/// in place (`in_place`) or run from its chunks.
fn spend_of(
    unlocking: &[u8],
    unlocking_in_place: bool,
    locking: &[u8],
    locking_in_place: bool,
) -> Spend {
    let script = |bytes: &[u8], in_place: bool| {
        let script = Script::from_binary(bytes).unwrap();
        if in_place {
            script
        } else {
            Script::from_chunks(script.chunks().to_vec())
        }
    };
    let spend = Spend::new(SpendParams {
        source_txid: [0u8; 32],
        source_output_index: 0,
        source_satoshis: 0,
        locking_script: LockingScript::from_script(script(locking, locking_in_place)),
        transaction_version: 2,
        other_inputs: vec![],
        outputs: vec![],
        input_index: 0,
        unlocking_script: UnlockingScript::from_script(script(unlocking, unlocking_in_place)),
        input_sequence: 0xffff_ffff,
        lock_time: 0,
        memory_limit: None,
        work_limit: Some(64),
    });
    assert_eq!(
        (
            matches!(spend.unlocking_program, super::super::Program::Bytes { .. }),
            matches!(spend.locking_program, super::super::Program::Bytes { .. }),
        ),
        (unlocking_in_place, locking_in_place)
    );
    spend
}

/// What `validate` leaves: its answer (the refusal's words on an error), the
/// instruction counter, the work spent, the steps the count took and the
/// stack.
type Reading = (Result<bool, String>, usize, u64, usize, Vec<Vec<u8>>);

fn validated(spend: &mut Spend) -> Reading {
    let answer = spend.validate().map_err(|e| e.message);
    (
        answer,
        spend.program_counter,
        spend.work_spent,
        spend.step_bound() - spend.steps_left,
        spend.stack.clone(),
    )
}

/// A spend of the one program (`in_place`) stepped by hand `k` times by
/// `Spend::step`, for every `k` from none to the step that ends the run, then
/// run by `validate`, is judged as the spend run by `validate` alone: the same
/// answer, counter, work, steps counted and stack, the byte position where it
/// ends the same. The hand steps leave the run in either script, at its
/// switch, past a top-level `OP_RETURN` or at the run's end.
fn stepped_by_hand_then_run(in_place: bool) {
    for (unlocking, locking) in SCRIPTS {
        let mut whole = spend_of(unlocking, in_place, locking, in_place);
        let straight = validated(&mut whole);
        let mut k = 0;
        loop {
            let mut spend = spend_of(unlocking, in_place, locking, in_place);
            let mut stepped = 0;
            while stepped < k && matches!(spend.step(), Ok(true)) {
                stepped += 1;
            }
            if stepped < k {
                break;
            }
            let at = format!("{unlocking:02x?} / {locking:02x?}, {k} steps by hand");
            assert_eq!(validated(&mut spend), straight, "{at}");
            assert_eq!(spend.byte_pos, whole.byte_pos, "{at}");
            k += 1;
        }
        // The hand steps reached every step of the run, then its end.
        assert_eq!(k, straight.3 + 1, "{unlocking:02x?} / {locking:02x?}");
    }
}

/// The scripts read in place, stepped by hand, then run.
#[test]
fn a_spend_stepped_by_hand_then_run_reads_on_from_its_steps_91() {
    stepped_by_hand_then_run(true);
}

/// The scripts run from their chunk lists, stepped by hand, then run: the run
/// of a `Chunks` script reads on from the chunk the hand steps left it at.
#[test]
fn a_spend_of_chunks_stepped_by_hand_then_run_reads_on_from_its_steps_91() {
    stepped_by_hand_then_run(false);
}

/// A spend of either program, or of one of each, run to its answer, reset and
/// run again, gives the opening run's answer, counter, work, steps counted and
/// stack: the run takes the script in force afresh from the unlocking
/// script's opening instruction.
#[test]
fn a_spend_of_either_program_runs_the_same_again_after_reset_91() {
    for (unlocking, locking) in SCRIPTS {
        for (u, l) in [(false, false), (false, true), (true, false), (true, true)] {
            let mut spend = spend_of(unlocking, u, locking, l);
            let opening = validated(&mut spend);
            spend.reset();
            assert_eq!(
                validated(&mut spend),
                opening,
                "{unlocking:02x?} in place {u} / {locking:02x?} in place {l}"
            );
        }
    }
}

/// A spend whose two scripts run by different programs, one read in place and
/// the other from its chunks, either way round, is judged as the spend of two
/// `Chunks` programs and as the spend of two read in place: the run takes the
/// hold again at the switch, of whichever program the locking script runs.
#[test]
fn a_spend_of_both_programs_takes_the_hold_again_at_the_switch_91() {
    for (unlocking, locking) in SCRIPTS {
        let mut by_chunks = spend_of(unlocking, false, locking, false);
        let expected = validated(&mut by_chunks);
        for (u, l) in [(true, true), (true, false), (false, true)] {
            let mut spend = spend_of(unlocking, u, locking, l);
            assert_eq!(
                validated(&mut spend),
                expected,
                "{unlocking:02x?} in place {u} / {locking:02x?} in place {l}"
            );
        }
    }
}
