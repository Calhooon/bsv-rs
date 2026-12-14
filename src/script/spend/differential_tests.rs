#![cfg(test)]

//! The unit tests of the in-place differential's door (`differential.rs`):
//! what its comparison refuses, the markers it reads, the oracle it shares
//! and the bound that refuses a program that does not end. A file of its own
//! to keep the door within the ratchet's ceiling for a file.

use super::*;

/// A refusal of `OP_0 OP_VERIFY` with its words replaced by `message`.
fn err(message: &str) -> Result<bool, ScriptEvaluationError> {
    let mut spend = build(&[0x00, 0x69], &[0x51], 2, None, false).expect("built");
    let mut e = spend.validate().expect_err("OP_0 OP_VERIFY fails");
    e.message = message.to_string();
    Err(e)
}

#[test]
fn same_result_refuses_every_differing_field() {
    assert!(same_result(&Ok(true), &Ok(true)));
    assert!(!same_result(&Ok(true), &Ok(false)));
    assert!(!same_result(&Ok(true), &err("a")));
    assert!(!same_result(&err("a"), &Ok(true)));
    assert!(same_result(&err("a"), &err("a")));
    assert!(!same_result(&err("a"), &err("b")));
    let base = err("a").expect_err("an error");
    let edits: [fn(&mut ScriptEvaluationError); 9] = [
        |e| e.source_txid.push('0'),
        |e| e.source_output_index += 1,
        |e| e.program_counter += 1,
        |e| e.stack.push(vec![1]),
        |e| e.alt_stack.push(vec![1]),
        |e| e.if_stack.push(true),
        |e| e.stack_mem += 1,
        |e| e.alt_stack_mem += 1,
        |e| {
            e.resource_limit = Some(crate::script::ScriptResourceLimit::new(
                crate::script::ScriptResource::ElementSize,
                1,
                2,
            ));
        },
    ];
    for (n, edit) in edits.into_iter().enumerate() {
        let mut other = base.clone();
        edit(&mut other);
        assert!(
            !same_result(&Err(base.clone()), &Err(other)),
            "edit {n} not seen"
        );
    }
    let mut other = base.clone();
    other.context = match base.context {
        crate::script::evaluation_error::ExecutionContext::UnlockingScript => {
            crate::script::evaluation_error::ExecutionContext::LockingScript
        }
        _ => crate::script::evaluation_error::ExecutionContext::UnlockingScript,
    };
    assert!(!same_result(&Err(base), &Err(other)), "context not seen");
    assert!(shown(&err("a")).contains("\"a\""));
}

#[test]
fn agrees_with_refuses_each_differing_reading() {
    let r = |work, steps, a: &[u8], b: &[u8]| Reading {
        work,
        steps,
        script_codes: [a.to_vec(), b.to_vec()],
    };
    let one = r(1, 1, &[1], &[2]);
    assert!(one.agrees_with(&r(1, 1, &[1], &[2]), "t").is_ok());
    assert!(one.agrees_with(&r(2, 1, &[1], &[2]), "t").is_err());
    assert!(one.agrees_with(&r(1, 2, &[1], &[2]), "t").is_err());
    assert!(one.agrees_with(&r(1, 1, &[9], &[2]), "t").is_err());
    assert!(one.agrees_with(&r(1, 1, &[1], &[9]), "t").is_err());
}

#[test]
fn apply_moves_the_verdict_of_a_mode() {
    // A non-push unlocking script at version 1: the default mode refuses
    // it, the push-only rule off runs it to a true verdict.
    let (u, l) = ([0x51u8, 0x76], [0x87u8]);
    let mut d = build(&u, &l, 1, None, false).expect("built");
    apply(&mut d, Mode::Default);
    assert!(d.validate().is_err());
    let mut o = build(&u, &l, 1, None, false).expect("built");
    apply(&mut o, Mode::DefaultPushOnlyOff);
    assert_eq!(o.validate().ok(), Some(true));
}

#[test]
fn the_markers_read_the_program_the_steps_and_the_script_code_705() {
    // `OP_1` spent by `OP_DUP OP_CODESEPARATOR OP_EQUAL`: four
    // instructions, the scriptCode after them the byte past the
    // separator. Each marker is read on a forced `Bytes` run and on a
    // `Chunks` run, so a marker that answers a constant is seen.
    for force_bytes in [true, false] {
        let mut spend = build(&[0x51], &[0x76, 0xab, 0x87], 2, None, force_bytes).expect("built");
        assert_eq!(spend.unlocking_is_bytes_program(), force_bytes);
        assert_eq!(spend.locking_is_bytes_program(), force_bytes);
        assert_eq!(spend.executed_steps(), 0, "before the run");
        assert_eq!(spend.validate().ok(), Some(true));
        assert_eq!(spend.executed_steps(), 4, "force_bytes {force_bytes}");
        assert_eq!(
            spend.script_code_bytes_for_test(&[]),
            vec![0x87],
            "force_bytes {force_bytes}"
        );
    }
    // Without a separator the scriptCode is the whole locking script.
    let mut whole = build(&[0x51], &[0x76, 0x87], 2, None, true).expect("built");
    assert_eq!(whole.validate().ok(), Some(true));
    assert_eq!(whole.executed_steps(), 3);
    assert_eq!(whole.script_code_bytes_for_test(&[]), vec![0x76, 0x87]);
}

/// A step that never reports done and never moves is refused at the
/// second step, whatever the bound: it has run one instruction twice and
/// holds what two steps made.
#[test]
fn a_program_that_stands_still_is_refused_at_its_second_step() {
    let mut calls = 0u64;
    let refused = ends_within(&mut calls, u64::MAX, |calls| {
        *calls += 1;
        Some((true, 7))
    });
    assert_eq!(
        refused,
        Err(
            "the program did not end: step 2 left the position at (true, 7), not past (true, 7)"
                .to_string()
        )
    );
    assert_eq!(calls, 2);
    // A step back is refused as a step in place is, in the script in
    // force and from the locking script to the unlocking one.
    for back in [(true, 6), (false, 9)] {
        let mut calls = 0u64;
        let refused = ends_within(&mut calls, u64::MAX, |calls| {
            *calls += 1;
            Some(if *calls == 1 { (true, 7) } else { back })
        });
        assert!(refused.is_err_and(|report| report.starts_with(DID_NOT_END)));
        assert_eq!(calls, 2, "{back:?}");
    }
}

/// A step that never reports done and always moves is refused one step
/// past the bound; a program of exactly the bound's steps ends.
#[test]
fn a_program_that_never_reports_done_is_refused_one_step_past_its_bound() {
    let mut calls = 0usize;
    let refused = ends_within(&mut calls, 5, |calls| {
        *calls += 1;
        Some((false, *calls))
    });
    assert_eq!(
        refused,
        Err("the program did not end: step 6 is past the bound of 5 steps".to_string())
    );
    assert_eq!(calls, 6);
    let mut calls = 0usize;
    let ended = ends_within(&mut calls, 5, |calls| {
        *calls += 1;
        (*calls <= 5).then_some((*calls > 2, *calls))
    });
    assert_eq!(ended, Ok(5));
}

/// The positions a real run leaves, on both programs: `OP_1` spent by a
/// two-byte push, `OP_DROP` and `OP_NOP`. Four instructions in five bytes,
/// so the run ends inside its bound, and each program is read at its own
/// position (the byte after the instruction, or the instruction's index).
#[test]
fn a_run_that_ends_leaves_each_position_past_the_one_before() {
    let (u, l) = ([0x51u8], [0x02u8, 0xaa, 0xbb, 0x75, 0x61]);
    assert_eq!(step_bound(&u, &l), 6);
    for (force_bytes, positions) in [
        (true, [(false, 1), (true, 3), (true, 4)]),
        (false, [(false, 1), (true, 1), (true, 2)]),
    ] {
        let mut spend = build(&u, &l, 2, None, force_bytes).expect("built");
        let mut seen = Vec::new();
        let steps = ends_within(&mut spend, step_bound(&u, &l), |spend| {
            let position = step_of(spend);
            seen.extend(position);
            position
        });
        assert_eq!(steps, Ok(3), "force_bytes {force_bytes}");
        assert_eq!(seen, positions, "force_bytes {force_bytes}");
    }
    // A step that fails ends the run as a step that reports the end does.
    let mut failing = build(&[0x00, 0x69], &[0x51], 2, None, true).expect("built");
    assert_eq!(ends_within(&mut failing, 3, step_of), Ok(1));
}

/// A planted fault: a `Spend` put back at its opening instruction after
/// every step, as an interpreter that does not keep its position would
/// leave it. Its stack grows by one element a step, without end; the run
/// is refused at the second step, on both programs, and the door's report
/// names the program.
#[test]
fn a_spend_put_back_at_its_opening_instruction_is_refused_at_its_second_step() {
    for force_bytes in [true, false] {
        let mut spend =
            build(&[0x51, 0x51, 0x51, 0x51], &[0x61], 2, None, force_bytes).expect("built");
        let refused = ends_within(&mut spend, u64::MAX, |spend| {
            let position = step_of(spend);
            spend.byte_pos = 0;
            spend.program_counter = 0;
            position
        });
        assert_eq!(
            refused,
            Err(
                "the program did not end: step 2 left the position at (false, 1), not past (false, 1)"
                    .to_string()
            ),
            "force_bytes {force_bytes}"
        );
        assert_eq!(spend.stack.len(), 2, "force_bytes {force_bytes}");
    }
}

/// The oracle's `Spend` is the chunk path's own: the same lists, index,
/// decline and bound of its steps as a `Spend` the chunk path builds, under
/// a budget that holds and at a truncated push.
#[test]
fn the_oracle_gives_each_run_what_the_chunk_path_builds() {
    for (u, l, chunks, truncated) in [
        (vec![0x51u8], vec![0x76u8, 0xab, 0x87], 3, None),
        (vec![0x51], vec![0x61, 0x05, 0x01], 2, Some(1)),
    ] {
        let oracle = Oracle::of(&u, &l, Some(1)).expect("read");
        let shared = oracle.spend(&u, &l, 1, Some(1)).expect("built");
        let built = build(&u, &l, 1, Some(1), false).expect("built");
        assert_eq!(
            held(&shared.unlocking_program),
            held(&built.unlocking_program)
        );
        assert_eq!(held(&shared.locking_program), held(&built.locking_program));
        assert_eq!(held(&shared.locking_program).0.len(), chunks);
        assert_eq!(held(&shared.locking_program).1, truncated);
        assert_eq!(shared.construction_stop, built.construction_stop);
        assert_eq!(shared.steps_left, built.steps_left);
        assert_eq!(shared.unlocking_bytes(), u);
        assert_eq!(shared.locking_bytes(), l);
        assert!(!shared.locking_is_bytes_program());
    }
    assert_eq!(
        held(
            &build(&[0x51], &[0x51], 2, None, true)
                .expect("built")
                .locking_program
        )
        .0
        .len(),
        0
    );
}

fn reading(work: u64, steps: u64, code: &[u8]) -> Reading {
    Reading {
        work,
        steps,
        script_codes: [code.to_vec(), Vec::new()],
    }
}

/// A disagreement's report (#705). No input reaches one while the two
/// programs agree, so it is built from two readings that differ: the
/// scriptCode bytes of both in lower-case hex, two digits a byte.
#[test]
fn a_script_code_disagreement_names_both_byte_strings_in_hex_705() {
    let bytes = reading(3, 2, &[0xab, 0x01, 0x0f]);
    assert_eq!(
        bytes.agrees_with(&reading(3, 2, &[0xcd]), "version 2, memory_limit None"),
        Err(
            "scriptCode bytes differ at version 2, memory_limit None, sigs 0:\n  bytes:  ab010f\n  chunks: cd"
                .to_string()
        )
    );
    assert_eq!(
        bytes.agrees_with(&reading(3, 2, &[0xab, 0x01, 0x0f]), "x"),
        Ok(())
    );
}

/// The work and the instruction count are named ahead of the bytes.
#[test]
fn a_work_or_count_disagreement_is_named_ahead_of_the_bytes_705() {
    let bytes = reading(3, 2, &[0xab]);
    assert_eq!(
        bytes.agrees_with(&reading(4, 2, &[0xcd]), "here"),
        Err("work differs at here: bytes 3 chunks 4".to_string())
    );
    assert_eq!(
        bytes.agrees_with(&reading(3, 5, &[0xcd]), "here"),
        Err("instruction count differs at here: bytes 2 chunks 5".to_string())
    );
}

/// The door steps the twin: `run` under a bound below the run's steps refuses
/// by the program's name and never validates, on both programs; at the run's
/// own steps it answers the verdict. A `run` that made no twin would answer
/// under any bound.
#[test]
fn the_door_refuses_by_name_a_run_past_its_bound() {
    let (u, l) = ([0x51u8], [0x02u8, 0xaa, 0xbb, 0x75, 0x61]);
    for force_bytes in [true, false] {
        let make = || build(&u, &l, 2, None, force_bytes);
        assert_eq!(
            run(make, None, 2, "the named program").map(|(_, result)| result.ok()),
            Err(
                "the named program: the program did not end: step 3 is past the bound of 2 steps"
                    .to_string()
            ),
            "force_bytes {force_bytes}"
        );
        assert_eq!(
            run(make, None, 3, "the named program").map(|(_, result)| result.ok()),
            Ok(Some(true)),
            "force_bytes {force_bytes}"
        );
    }
    // The single-run door passes the bound of its two scripts and its
    // program's name: an honest run ends inside it.
    assert_eq!(run_once(&u, &l, true), Ok(true));
    assert_eq!(run_once(&u, &l, false), Ok(true));
}
