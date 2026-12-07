//! The in-process differential of step 3 of #601: one input run through the
//! `Bytes` program (the cursor read in place) and the `Chunks` program (the
//! parsed list), in a fixed set of evaluation modes, their verdicts, errors,
//! `pc`, resource limits and work compared. The `Chunks` program is the oracle
//! the flag-off verify path keeps; the `Bytes` program must match it bit for
//! bit, and a mismatch here is a defect of the new path. Built only beside the
//! `a8-read-in-place` feature and the `internal-test-doors` feature: no part of
//! the API.
//!
//! The reader is `program::read_in_place_agree_for_test`, called by
//! `tests/script_read_in_place_differential_601.rs` and the fuzz target
//! `fuzz_script_read_in_place`.
#![cfg(all(feature = "a8-read-in-place", feature = "internal-test-doors"))]

use std::sync::Arc;

use crate::primitives::bsv::sighash::{TxInput, TxSighashCache};
use crate::script::evaluation_error::ScriptEvaluationError;
use crate::script::flags::{ProtocolEra, ScriptFlags, DEFAULT_STACK_MEMORY_USAGE_POLICY};
use crate::script::{LockingScript, Script, UnlockingScript};

use super::program::select_program_forced;
use super::Spend;

/// The mode applied identically to both programs.
#[derive(Clone, Copy)]
enum Mode {
    /// The TypeScript default evaluation mode (no word), at the version given.
    Default,
    /// The default mode with the push-only rule off (`set_require_push_only`),
    /// so a non-push unlocking script runs at version 1 too.
    DefaultPushOnlyOff,
    /// The default mode judging a coin created before Genesis
    /// (`set_pre_genesis`): the 520-byte push, the opcode count, the script
    /// size and the other pre-Genesis sites.
    PreGenesis,
    /// A node word: the block or the standard rules of an era.
    Word(ScriptFlags),
}

/// The fourteen modes, each a `(version, mode)`: the default mode, the default
/// mode with the push-only rule off, the default mode judging a pre-Genesis
/// coin, and the node's block and standard words of both eras, at versions 1
/// and 2.
fn modes() -> Vec<(i32, Mode)> {
    let mut out = Vec::new();
    for version in [1i32, 2] {
        out.push((version, Mode::Default));
        out.push((version, Mode::DefaultPushOnlyOff));
        out.push((version, Mode::PreGenesis));
        for era in [ProtocolEra::PostGenesis, ProtocolEra::PostChronicle] {
            out.push((version, Mode::Word(ScriptFlags::block(era))));
            out.push((version, Mode::Word(ScriptFlags::standard(era))));
        }
    }
    out
}

/// Builds a `Spend` for `unlocking`/`locking` at `version`, forcing the `Bytes`
/// program (`force_bytes`) or the `Chunks` program, under `memory_limit` and a
/// work budget high enough to count work without declining. Mirrors
/// `Spend::new`'s transaction assembly with no other inputs or outputs.
fn build(
    unlocking: &[u8],
    locking: &[u8],
    version: i32,
    memory_limit: Option<usize>,
    force_bytes: bool,
) -> Result<Spend, String> {
    let unlocking_script =
        UnlockingScript::from_binary(unlocking).map_err(|e| format!("unlocking: {e}"))?;
    let locking_script =
        LockingScript::from_binary(locking).map_err(|e| format!("locking: {e}"))?;
    let ours = TxInput {
        txid: Default::default(),
        output_index: 0,
        script: unlocking_script.to_binary(),
        sequence: 0xffff_ffff,
    };
    let transaction = Arc::new(TxSighashCache::new(version, vec![ours], Vec::new(), 0));
    let unlocking_program = select_program_forced(script_of(unlocking_script), force_bytes);
    let locking_program = select_program_forced(script_of_locking(locking_script), force_bytes);
    Ok(Spend::from_parts(
        transaction,
        0,
        (Default::default(), 0),
        1000,
        unlocking_program,
        locking_program,
        memory_limit,
        Some(1u64 << 40),
    ))
}

fn script_of(s: UnlockingScript) -> Script {
    s.into_script()
}
fn script_of_locking(s: LockingScript) -> Script {
    s.into_script()
}

/// Applies a mode to a freshly built `Spend`, as `judge_input`'s `apply_mode`
/// applies it, the figures left at their defaults (both programs get the same).
fn apply(spend: &mut Spend, mode: Mode) {
    match mode {
        Mode::Default => {}
        Mode::DefaultPushOnlyOff => spend.set_require_push_only(false),
        Mode::PreGenesis => spend.set_pre_genesis(),
        Mode::Word(word) => spend.set_flags(word),
    }
}

/// The two memory budgets each mode runs under on any input: the node's stack
/// memory policy figure (`DEFAULT_STACK_MEMORY_USAGE_POLICY`, the interpreter's
/// own figure, so one fuzz input cannot grow an element past what a node's
/// policy holds) and a budget of one byte (every push declines, the
/// chunk-header budget at its floor).
pub(super) const BUDGETS: [Option<usize>; 2] = [Some(DEFAULT_STACK_MEMORY_USAGE_POLICY), Some(1)];

/// The two budgets and none (the default mode's `memory_limit: None`, the
/// budget `Transaction::verify` takes by default), for bounded inputs alone:
/// one fuzz input can take an uncapped run past 2 GB.
pub(super) const BUDGETS_AND_UNCAPPED: [Option<usize>; 3] =
    [None, Some(DEFAULT_STACK_MEMORY_USAGE_POLICY), Some(1)];

/// Runs both programs through every mode under each of `budgets` and reports
/// agreement. `Ok(n)` with `n` the number of runs the `Bytes` program was
/// actually selected for (the marker), `Err(detail)` at the first
/// disagreement.
pub(super) fn agree(
    unlocking: &[u8],
    locking: &[u8],
    budgets: &[Option<usize>],
) -> Result<usize, String> {
    let mut bytes_runs = 0usize;
    for (version, mode) in modes() {
        for &memory_limit in budgets {
            let at = format!("version {version}, memory_limit {memory_limit:?}");
            // The Bytes program runs and is read, then dropped before the
            // Chunks program runs, so one input holds one evaluation's stacks
            // (and its error's copy of them) at a time beside the other's error.
            let mut bytes_spend = build(unlocking, locking, version, memory_limit, true)?;
            if bytes_spend.unlocking_is_bytes_program() && bytes_spend.locking_is_bytes_program() {
                bytes_runs += 1;
            }
            apply(&mut bytes_spend, mode);
            let rb = bytes_spend.validate();
            let bytes_read = Reading::of(&bytes_spend);
            drop(bytes_spend);
            let mut chunks_spend = build(unlocking, locking, version, memory_limit, false)?;
            apply(&mut chunks_spend, mode);
            let rc = chunks_spend.validate();
            let chunks_read = Reading::of(&chunks_spend);
            drop(chunks_spend);
            if !same_result(&rb, &rc) {
                return Err(format!(
                    "verdict/error differ at {at}:\n  bytes:  {}\n  chunks: {}",
                    shown(&rb),
                    shown(&rc)
                ));
            }
            bytes_read.agrees_with(&chunks_read, &at)?;
        }
    }
    Ok(bytes_runs)
}

/// What one evaluation is compared by beside its result: the work spent, the
/// instructions reached and the scriptCode bytes the current context would
/// sign. A verdict comparison masks a wrong code-separator offset when a
/// signature check fails on both paths, so the scriptCode bytes are compared
/// directly (design row 16/17): `&[]` exercises the base and the unlocking
/// append; a non-FORKID signature exercises `FindAndDelete`.
struct Reading {
    work: u64,
    steps: u64,
    script_codes: [Vec<u8>; 2],
}

impl Reading {
    fn of(spend: &Spend) -> Self {
        let empty: &[&[u8]] = &[];
        let non_forkid: &[&[u8]] = &[&[0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x01]];
        Reading {
            work: spend.work_spent(),
            steps: spend.executed_steps(),
            script_codes: [
                spend.script_code_bytes_for_test(empty),
                spend.script_code_bytes_for_test(non_forkid),
            ],
        }
    }

    fn agrees_with(&self, chunks: &Reading, at: &str) -> Result<(), String> {
        if self.work != chunks.work {
            return Err(format!(
                "work differs at {at}: bytes {} chunks {}",
                self.work, chunks.work
            ));
        }
        if self.steps != chunks.steps {
            return Err(format!(
                "instruction count differs at {at}: bytes {} chunks {}",
                self.steps, chunks.steps
            ));
        }
        for (sigs, (b, c)) in self
            .script_codes
            .iter()
            .zip(&chunks.script_codes)
            .enumerate()
        {
            if b != c {
                return Err(format!(
                    "scriptCode bytes differ at {at}, sigs {sigs}:\n  bytes:  {}\n  chunks: {}",
                    hex(b),
                    hex(c)
                ));
            }
        }
        Ok(())
    }
}

/// Whether two results are the same in every field: the verdict, or the whole
/// error (its words, context, `pc`, both stacks, the IF stack, the memory
/// figures and the resource limit). Compared field by field rather than by
/// their `Debug` text, which for a stack near the budget is several times its
/// bytes; the destructure names every field, so a field added to the error
/// fails to compile here until it is compared.
fn same_result(
    a: &Result<bool, ScriptEvaluationError>,
    b: &Result<bool, ScriptEvaluationError>,
) -> bool {
    match (a, b) {
        (Ok(x), Ok(y)) => x == y,
        (Err(x), Err(y)) => {
            let ScriptEvaluationError {
                message,
                source_txid,
                source_output_index,
                context,
                program_counter,
                stack,
                alt_stack,
                if_stack,
                stack_mem,
                alt_stack_mem,
                resource_limit,
            } = x;
            *message == y.message
                && *source_txid == y.source_txid
                && *source_output_index == y.source_output_index
                && *context == y.context
                && *program_counter == y.program_counter
                && *stack == y.stack
                && *alt_stack == y.alt_stack
                && *if_stack == y.if_stack
                && *stack_mem == y.stack_mem
                && *alt_stack_mem == y.alt_stack_mem
                && *resource_limit == y.resource_limit
        }
        _ => false,
    }
}

/// A result as a disagreement report shows it: the error's words, `pc`,
/// context, resource limit and the stacks' sizes (a stack's bytes may be
/// near the budget).
fn shown(r: &Result<bool, ScriptEvaluationError>) -> String {
    match r {
        Ok(v) => format!("Ok({v})"),
        Err(e) => format!(
            "Err({:?} at pc {} in {:?}, resource {:?}, stack {} items / {} bytes, alt {} items / {} bytes, if {:?})",
            e.message,
            e.program_counter,
            e.context,
            e.resource_limit,
            e.stack.len(),
            e.stack_mem,
            e.alt_stack.len(),
            e.alt_stack_mem,
            e.if_stack
        ),
    }
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

/// Builds ONE `Spend` for `unlocking`/`locking` at version 2 (so a non-push
/// locking script is not refused by the push-only rule), forcing the `Bytes`
/// or the `Chunks` program, and validates it, for the peak-heap pin
/// (`tests/script_read_in_place_peak_601.rs`): the `Bytes` program must hold the
/// script's bytes once and no chunk list, so its peak is far below the chunk
/// path's. Returns the verdict; the heap of interest is the `Spend`'s, measured
/// by the caller around this call.
pub(super) fn run_once(unlocking: &[u8], locking: &[u8], force_bytes: bool) -> bool {
    match build(unlocking, locking, 2, None, force_bytes) {
        Ok(mut spend) => spend.validate().unwrap_or(false),
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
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
                ))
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
        assert!(
            !same_result(&Err(base.clone()), &Err(other)),
            "context not seen"
        );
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
            let mut spend =
                build(&[0x51], &[0x76, 0xab, 0x87], 2, None, force_bytes).expect("built");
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
}
