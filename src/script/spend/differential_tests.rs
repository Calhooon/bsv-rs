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
        ExecutionContext::UnlockingScript => ExecutionContext::LockingScript,
        ExecutionContext::LockingScript => ExecutionContext::UnlockingScript,
    };
    assert!(!same_result(&Err(base), &Err(other)), "context not seen");
    assert!(shown(&err("a")).contains("\"a\""));
}

#[test]
fn agrees_with_refuses_each_differing_reading() {
    let r = |work, steps, a: &[u8], b: &[u8]| Reading {
        work,
        steps,
        counted: 1,
        script_codes: [a.to_vec(), b.to_vec()],
    };
    let one = r(1, 1, &[1], &[2]);
    assert!(one.agrees_with(&r(1, 1, &[1], &[2]), "t").is_ok());
    assert!(one.agrees_with(&r(2, 1, &[1], &[2]), "t").is_err());
    assert!(one.agrees_with(&r(1, 2, &[1], &[2]), "t").is_err());
    assert!(one.agrees_with(&r(1, 1, &[9], &[2]), "t").is_err());
    assert!(one.agrees_with(&r(1, 1, &[1], &[9]), "t").is_err());
    let mut counted_more = r(1, 1, &[1], &[2]);
    counted_more.counted = 2;
    assert!(one.agrees_with(&counted_more, "t").is_err());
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
        let oracle = Oracle::of(&u, &l, Some(1_000)).expect("read");
        let shared = oracle.spend(&u, &l, 1, Some(1_000)).expect("built");
        let built = build(&u, &l, 1, Some(1_000), false).expect("built");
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
        counted: 0,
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

/// What [`lent_agrees`] answers at `here` for `unlocking`/`locking` lent out of
/// their blocks once `misplace` has moved the locking script's block, against
/// the run that owns `owned` in the locking script's place, its result and its
/// reading as `edit` leaves them.
fn lent_against_owned(
    (unlocking, locking, owned): (&[u8], &[u8], &[u8]),
    misplace: fn(&mut Block),
    edit: fn(&mut Result<bool, ScriptEvaluationError>, &mut Reading),
) -> Result<(), String> {
    let mut blocks = (Block::around(unlocking), Block::around(locking));
    misplace(&mut blocks.1);
    let bound = step_bound(unlocking, blocks.1.script());
    let lent = run(|| Ok(lent_spend(&blocks, 2, None)), None, bound, "lent")?;
    let mut spend = build(unlocking, owned, 2, None, true)?;
    let mut result = spend.validate();
    let mut read = Reading::of(&spend);
    edit(&mut result, &mut read);
    lent_agrees(lent, (&result, &read), "here")
}

/// The comparison of a lent run with the owning run refuses each thing it
/// compares, that thing alone moved on the owning side, and names it: the
/// verdict, an error's `pc` and its stack, the work, the instruction count,
/// the steps counted and the scriptCode bytes under each signature list. The
/// two runs as they stand agree, a true verdict and an error both.
#[test]
fn a_lent_run_that_differs_from_the_owning_run_in_one_thing_is_refused_by_its_name_91() {
    type Edit = fn(&mut Result<bool, ScriptEvaluationError>, &mut Reading);
    // `OP_1` spent by `OP_DUP OP_EQUAL`: true. By `OP_0 OP_VERIFY`: an error.
    let (holds, fails): (&[u8], &[u8]) = (&[0x76, 0x87], &[0x00, 0x69]);
    let cases: [(&[u8], Edit, &str); 8] = [
        (holds, |r, _| *r = Ok(false), "verdict/error differ at here:\n  lent:  Ok(true)\n  owned: Ok(false)"),
        (fails, |r, _| r.as_mut().expect_err("an error").program_counter += 1, "verdict/error differ at here:\n  lent:  Err("),
        (fails, |r, _| r.as_mut().expect_err("an error").stack.push(vec![1]), "verdict/error differ at here:\n  lent:  Err("),
        (holds, |_, read| read.work += 1, "work differs at here, lent against owned: "),
        (holds, |_, read| read.steps += 1, "instruction count differs at here, lent against owned: bytes 3 chunks 4"),
        (holds, |_, read| read.counted += 1, "steps counted differ at here, lent against owned: bytes 3 chunks 4"),
        (holds, |_, read| read.script_codes[0].push(0xab), "scriptCode bytes differ at here, lent against owned, sigs 0:\n  bytes:  7687\n  chunks: 7687ab"),
        (holds, |_, read| read.script_codes[1].push(0xab), "scriptCode bytes differ at here, lent against owned, sigs 1:\n  bytes:  7687\n  chunks: 7687ab"),
    ];
    for (n, (locking, edit, names)) in cases.into_iter().enumerate() {
        let scripts: (&[u8], &[u8], &[u8]) = (&[0x51], locking, locking);
        assert_eq!(lent_against_owned(scripts, |_| {}, |_, _| {}), Ok(()));
        let refused = lent_against_owned(scripts, |_| {}, edit).expect_err(names);
        assert!(refused.starts_with(names), "case {n}: {refused}");
    }
}

/// Two real runs that differ are refused, nothing edited: a loan one byte late
/// and one byte early in its block, by the error each makes of the bytes beside
/// the script, and a loan of another script of the same verdict, work and
/// steps (`OP_1` where the owner holds `OP_2`), by its scriptCode bytes alone.
#[test]
fn a_script_lent_from_the_wrong_place_is_refused_91() {
    let locking: &[u8] = &[0x76, 0x87];
    let moves: [fn(&mut Block); 2] = [|b| b.0.rotate_left(1), |b| b.0.rotate_right(1)];
    for (n, misplace) in moves.into_iter().enumerate() {
        let refused = lent_against_owned((&[0x51], locking, locking), misplace, |_, _| {})
            .expect_err("a loan one byte off");
        assert!(
            refused.starts_with("verdict/error differ at here:\n  lent:  Err(")
                && refused.ends_with("\n  owned: Ok(true)"),
            "move {n}: {refused}"
        );
    }
    assert_eq!(
        lent_against_owned((&[0x51], &[0x51], &[0x52]), |_| {}, |_, _| {}),
        Err("scriptCode bytes differ at here, lent against owned, sigs 0:\n  bytes:  51\n  chunks: 52".to_string())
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

/// The scripts at the step bound of `tests/script_read_in_place_differential_601.rs`,
/// pushes and flow opcodes at the boundary: one-byte instructions alone (the
/// bound of both programs), a push of two bytes last (one under the in-place
/// program's), and a last instruction that fails.
const AT_THE_BOUND: [(&[u8], &[u8]); 9] = [
    (&[0x51], &[0x75, 0x51]),
    (&[0x51], &[0x75, 0x01, 0x11]),
    (&[0x51], &[0x75, 0x02, 0x11]),
    (&[0x51, 0x51], &[]),
    (&[0x51], &[0x63, 0x51, 0x68]),
    (&[0x00], &[0x63, 0x02, 0xaa, 0xbb, 0x68, 0x51]),
    (&[0x51], &[0x51, 0x6a]),
    (&[0x51], &[0x76, 0x68]),
    (&[0x51], &[0x75, 0x00, 0x69]),
];

/// One run of `program` with the interpreter's count written to `left`
/// before `validate`: its result, the steps the count took and the
/// instructions reached.
fn counted_run(
    unlocking: &[u8],
    locking: &[u8],
    version: i32,
    mode: Mode,
    force_bytes: bool,
    left: Option<usize>,
) -> (Result<bool, ScriptEvaluationError>, usize, u64) {
    let mut spend = build(unlocking, locking, version, None, force_bytes).expect("built");
    apply(&mut spend, mode);
    if let Some(left) = left {
        spend.steps_left = left;
    }
    let written = spend.steps_left;
    let result = spend.validate();
    (
        result,
        written.saturating_sub(spend.steps_left),
        spend.executed_steps(),
    )
}

/// The count at the step bound, both programs, every mode: written one over
/// what the run takes, exactly what it takes and one under it. Over and
/// exactly, the run is judged as when unwritten; one under, the step that
/// would take the count past it is refused in the count's words, with no
/// resource limit, after its instruction ran, with the same `pc`, stacks and
/// instruction count on both programs, its words naming each program's own
/// bound (`Spend::step_bound`).
#[test]
fn the_count_at_the_step_bound_is_the_same_on_both_programs_601() {
    const PAST_BOUND: &str = "The interpreter took more steps than";
    for (unlocking, locking) in AT_THE_BOUND {
        for (version, mode) in modes() {
            let at = format!("{unlocking:02x?} / {locking:02x?}, version {version}");
            let (whole, takes, _) = counted_run(unlocking, locking, version, mode, false, None);
            let (whole_bytes, takes_bytes, _) =
                counted_run(unlocking, locking, version, mode, true, None);
            assert!(same_result(&whole, &whole_bytes), "{at}: unwritten");
            assert_eq!(takes, takes_bytes, "{at}: the steps counted");
            let lefts = [Some(takes + 1), Some(takes), takes.checked_sub(1)];
            for (n, left) in lefts.into_iter().enumerate() {
                let Some(left) = left else { continue };
                let chunks = counted_run(unlocking, locking, version, mode, false, Some(left));
                let mut bytes = counted_run(unlocking, locking, version, mode, true, Some(left));
                if n == 2 {
                    // The refusal names its own program's bound: the script's
                    // bytes for the in-place program, its chunks for the other.
                    let bound = |force_bytes| {
                        build(unlocking, locking, version, None, force_bytes)
                            .expect("built")
                            .step_bound()
                    };
                    let words = |bound: usize| {
                        format!("{PAST_BOUND} the {bound} instructions its scripts hold: a defect of the interpreter, not a verdict on the script.")
                    };
                    if let (Err(b), Err(c)) = (&mut bytes.0, &chunks.0) {
                        assert_eq!(b.message, words(bound(true)), "{at}");
                        assert_eq!(c.message, words(bound(false)), "{at}");
                        b.message.clone_from(&c.message);
                    }
                }
                assert!(
                    same_result(&chunks.0, &bytes.0),
                    "{at}, written {left}: bytes {} chunks {}",
                    shown(&bytes.0),
                    shown(&chunks.0)
                );
                assert_eq!(
                    (chunks.1, chunks.2),
                    (bytes.1, bytes.2),
                    "{at}, written {left}"
                );
                if n < 2 {
                    assert!(same_result(&chunks.0, &whole), "{at}, written {left}");
                } else {
                    let error = chunks.0.expect_err("refused one under");
                    assert!(
                        error.message.starts_with(PAST_BOUND),
                        "{at}: {}",
                        error.message
                    );
                    assert_eq!(error.resource_limit, None, "{at}");
                }
            }
        }
    }
}

/// The steps the interpreter's count takes on each program, counted by hand
/// (`Spend::steps_counted`, the figure the differential's door compares): one
/// step a fetched instruction, whatever it does. A run of pushes, one of them
/// carrying two bytes; a branch not taken, whose push is fetched and counted
/// though it does not run; the hand-over from the unlocking to the locking
/// script, which is no step of its own, the locking script's opening
/// instruction running at the step that makes it; and an empty locking
/// script. The differential compares the two programs' counts with each
/// other, so a count wrong by the same figure on both passes it; this test
/// holds the figure itself, on both programs, nothing counted before the run.
#[test]
fn the_steps_counted_are_the_instructions_each_run_fetches_601() {
    let cases: [(&[u8], &[u8], usize); 4] = [
        // OP_1, a push of two bytes, OP_2; then OP_2DROP.
        (&[0x51, 0x02, 0xaa, 0xbb, 0x52], &[0x6d], 4),
        // OP_0; then OP_IF, a push of two bytes not taken, OP_ENDIF, OP_1.
        (&[0x00], &[0x63, 0x02, 0xaa, 0xbb, 0x68, 0x51], 5),
        // OP_1; then OP_DROP, OP_1.
        (&[0x51], &[0x75, 0x51], 3),
        // OP_1 OP_1; then nothing.
        (&[0x51, 0x51], &[], 2),
    ];
    for (unlocking, locking, steps) in cases {
        for force_bytes in [false, true] {
            let at = format!("{unlocking:02x?} / {locking:02x?}, bytes {force_bytes}");
            let mut spend = build(unlocking, locking, 2, None, force_bytes).expect("built");
            assert_eq!(spend.steps_counted(), 0, "{at}: before the run");
            assert_eq!(spend.validate().ok(), Some(true), "{at}");
            assert_eq!(spend.steps_counted(), steps, "{at}");
        }
    }
}

/// A position past the script's end, which no step leaves, fails closed on
/// each program in its fetch's words, with no resource limit, where the end
/// itself answers that the script is done (`Spend::chunks_done`,
/// `Spend::bytes_done`). No script reaches it: the test writes the position,
/// as the step bound's tests write the count. The locking script is in force,
/// so the hand-over (which reads any position at or past the unlocking
/// script's end as its end) is behind the step.
#[test]
fn a_position_past_the_scripts_end_fails_closed_on_both_programs_601() {
    for force_bytes in [false, true] {
        for (position, done) in [(2usize, true), (3, false)] {
            let mut spend = build(&[0x51], &[0x51, 0x51], 2, None, force_bytes).expect("built");
            // The unlocking script's OP_1, then the locking script's opening one.
            assert_eq!(spend.step().ok(), Some(true));
            assert_eq!(spend.step().ok(), Some(true));
            assert_eq!(spend.context, ExecutionContext::LockingScript);
            if force_bytes {
                spend.byte_pos = position;
            } else {
                spend.program_counter = position;
            }
            let answer = spend.step();
            let at = format!("bytes {force_bytes}, position {position}");
            if done {
                assert_eq!(answer.ok(), Some(false), "{at}");
                continue;
            }
            let error = answer.expect_err(&at);
            let words = if force_bytes {
                "The script cannot be read at byte 3 (pc=1)."
            } else {
                "The script cannot be read at chunk 3."
            };
            assert_eq!(error.message, words, "{at}");
            assert_eq!(error.resource_limit, None, "{at}");
        }
    }
}

/// The bound itself, on both programs: a run of one-byte instructions takes
/// exactly it, and one step more is refused at that step in the count's
/// words, naming the bound's own figure, with no resource limit. The step
/// more is made by writing the position back one instruction after the run,
/// which no script does. The script given as bytes and its chunk list hold
/// the same figure here (three one-byte instructions); a push of two bytes
/// moves the in-place bound alone. A bound one larger on either program, or
/// a count set one larger, lets the step more run.
#[test]
fn one_step_past_the_bound_is_refused_at_that_step_on_both_programs_601() {
    const WORDS: &str = "The interpreter took more steps than the 3 instructions its scripts hold: a defect of the interpreter, not a verdict on the script.";
    let (unlocking, locking) = ([0x51u8], [0x75u8, 0x51]);
    assert_eq!(step_bound(&unlocking, &locking), 3);
    for force_bytes in [false, true] {
        let mut spend = build(&unlocking, &locking, 2, None, force_bytes).expect("built");
        assert_eq!(spend.step_bound(), 3, "bytes {force_bytes}");
        assert_eq!(spend.validate().ok(), Some(true), "bytes {force_bytes}");
        assert_eq!(spend.steps_left, 0, "bytes {force_bytes}");
        // The locking script's OP_1 again: the fourth step.
        if force_bytes {
            spend.byte_pos = 1;
        } else {
            spend.program_counter = 1;
        }
        let error = spend.step().expect_err("one step past the bound");
        assert_eq!(error.message, WORDS, "bytes {force_bytes}");
        assert_eq!(error.resource_limit, None, "bytes {force_bytes}");
    }
    // A push of two bytes is one instruction of three bytes: the in-place
    // bound counts bytes, the chunk list its chunks.
    let (unlocking, locking) = ([0x02u8, 0xaa, 0xbb], [0x75u8, 0x51]);
    assert_eq!(step_bound(&unlocking, &locking), 5);
    let bound = |force_bytes| {
        build(&unlocking, &locking, 2, None, force_bytes)
            .expect("built")
            .step_bound()
    };
    assert_eq!((bound(true), bound(false)), (5, 3));
}
