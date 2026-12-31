//! The in-process differential of step 3 of #601: one input run through the
//! `Bytes` program (the cursor read in place) and the `Chunks` program (the
//! parsed list), in a fixed set of evaluation modes, their verdicts, errors,
//! `pc`, resource limits and work compared. The `Chunks` program is the oracle
//! (the program a script built from chunks runs); the `Bytes` program, which
//! a script given as bytes runs, must match it bit for bit, and a mismatch
//! here is a defect of the in-place path. Built only with the
//! `internal-test-doors` feature: no part of the API.
//!
//! The reader is `program::read_in_place_agree_for_test`, called by
//! `tests/script_read_in_place_differential_601.rs` and the fuzz target
//! `fuzz_script_read_in_place`.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]
#![cfg(feature = "internal-test-doors")]

use std::sync::Arc;

use crate::primitives::bsv::sighash::{SighashSource, TxInput, TxSighashCache};
use crate::script::chunk_budget::WalkStop;
use crate::script::evaluation_error::{ExecutionContext, ScriptEvaluationError};
use crate::script::flags::{ProtocolEra, ScriptFlags, DEFAULT_STACK_MEMORY_USAGE_POLICY};
use crate::script::op::{OP_1, OP_IF, OP_PUSHDATA1, OP_PUSHDATA4, OP_RETURN};
use crate::script::{LockingScript, Script, ScriptChunk, UnlockingScript};

use super::program::{select_program_forced, Program};
use super::SpendRun;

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
    /// A node word: the block or the standard rules of an era, for a coin of
    /// that era or of before Genesis (`old_coin`).
    Word(ScriptFlags),
}

/// `word` for a coin made before Genesis (`policy.h:225-243`).
fn old_coin(word: ScriptFlags) -> ScriptFlags {
    word.without(ScriptFlags::UTXO_AFTER_GENESIS | ScriptFlags::UTXO_AFTER_CHRONICLE)
}

/// The eighteen modes, each a `(version, mode)`: the default mode, the default
/// mode with the push-only rule off, the default mode judging a pre-Genesis
/// coin, the node's block and standard words of both eras, and those of a
/// post-Chronicle spend of a pre-Genesis coin, at versions 1 and 2.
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
        let spend = ProtocolEra::PostChronicle;
        out.push((version, Mode::Word(old_coin(ScriptFlags::block(spend)))));
        out.push((version, Mode::Word(old_coin(ScriptFlags::standard(spend)))));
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
) -> Result<SpendRun<'static>, String> {
    let (unlocking_script, locking_script) = scripts(unlocking, locking)?;
    Ok(spend_of(
        unlocking_script.to_binary(),
        version,
        memory_limit,
        select_program_forced(unlocking_script, force_bytes),
        select_program_forced(locking_script, force_bytes),
    ))
}

/// The two scripts as every verify door makes them: from their bytes, neither
/// parsed.
fn scripts(unlocking: &[u8], locking: &[u8]) -> Result<(Script, Script), String> {
    let unlocking_script =
        UnlockingScript::from_binary(unlocking).map_err(|e| format!("unlocking: {e}"))?;
    let locking_script =
        LockingScript::from_binary(locking).map_err(|e| format!("locking: {e}"))?;
    Ok((unlocking_script.into_script(), locking_script.into_script()))
}

/// A `Spend` of the two programs by a transaction of `version` whose one input
/// carries `unlocking`, under `memory_limit` and the work budget of [`build`].
fn spend_of<'a>(
    unlocking: Vec<u8>,
    version: i32,
    memory_limit: Option<usize>,
    unlocking_program: Program<'a>,
    locking_program: Program<'a>,
) -> SpendRun<'a> {
    let ours = TxInput {
        txid: Default::default(),
        output_index: 0,
        script: unlocking,
        sequence: 0xffff_ffff,
    };
    let transaction = Arc::new(TxSighashCache::new(version, vec![ours], Vec::new(), 0));
    SpendRun::from_parts(
        SighashSource::Owned(transaction),
        0,
        (Default::default(), 0),
        1000,
        unlocking_program,
        locking_program,
        memory_limit,
        Some(1u64 << 40),
    )
}

/// The `Chunks` oracle of one input under one budget: what the chunk path's
/// own construction made of the two scripts (each chunk list, each
/// truncated-push index, or the decline of the chunk-header budget), made
/// once. The budget, and nothing else of a run, decides it: a mode and a
/// version are applied to a `Spend` already built. Every run under that budget
/// shares the lists, so an input's chunks are parsed once a budget and never
/// once a run (a script of a million opcodes is a list of 32 MB).
struct Oracle {
    unlocking: (Arc<Vec<ScriptChunk>>, Option<usize>),
    locking: (Arc<Vec<ScriptChunk>>, Option<usize>),
    stop: Option<WalkStop>,
    /// The headers the construction charged for the run.
    program_mem: u64,
}

impl Oracle {
    fn of(unlocking: &[u8], locking: &[u8], memory_limit: Option<usize>) -> Result<Self, String> {
        let built = build(unlocking, locking, 2, memory_limit, false)?;
        Ok(Self {
            unlocking: held(&built.unlocking_program),
            locking: held(&built.locking_program),
            stop: built.construction_stop,
            program_mem: built.program_mem,
        })
    }

    /// A `Spend` of the oracle's two `Chunks` programs at `version`: built
    /// over two empty scripts, then given the lists, their headers' charge and the decline that
    /// [`Oracle::of`] read from the chunk path's construction under the same
    /// budget, and the bound of its steps those lists give. Each program's script is the bytes as given, never parsed, as
    /// the scriptCode reads it.
    fn spend(
        &self,
        unlocking: &[u8],
        locking: &[u8],
        version: i32,
        memory_limit: Option<usize>,
    ) -> Result<SpendRun<'static>, String> {
        let (unlocking_script, locking_script) = scripts(unlocking, locking)?;
        let mut spend = spend_of(
            unlocking.to_vec(),
            version,
            memory_limit,
            select_program_forced(Script::new(), false),
            select_program_forced(Script::new(), false),
        );
        spend.unlocking_program = Program::Chunks {
            script: Some(unlocking_script),
            chunks: Arc::clone(&self.unlocking.0),
            raw: None,
            truncated: self.unlocking.1,
        };
        spend.locking_program = Program::Chunks {
            script: Some(locking_script),
            chunks: Arc::clone(&self.locking.0),
            raw: None,
            truncated: self.locking.1,
        };
        spend.construction_stop = self.stop;
        spend.program_mem = self.program_mem;
        // The count of steps is the lists' own, as a construction over them
        // sets it (`SpendRun::count_step`).
        spend.steps_left = spend.step_bound();
        Ok(spend)
    }
}

/// The chunk list and the truncated-push index a `Chunks` program holds (a
/// `Bytes` program holds neither).
fn held(program: &Program<'_>) -> (Arc<Vec<ScriptChunk>>, Option<usize>) {
    match program {
        Program::Chunks {
            chunks, truncated, ..
        } => (Arc::clone(chunks), *truncated),
        Program::Bytes { .. } => (Arc::default(), None),
    }
}

/// The words of a run that does not end, the opening of its report.
const DID_NOT_END: &str = "the program did not end";

/// Steps `subject` until `step` answers `None` (done), holding the two laws of
/// a program with no backward jump: each step leaves the position past the
/// one before it, and the steps number at most `bound`. `Ok` with the steps
/// taken, or `Err` with the law broken at the earliest step that breaks it, so a
/// program that does not end is refused after one step too many and holds
/// nothing that grows with its steps.
fn ends_within<S>(
    subject: &mut S,
    bound: u64,
    mut step: impl FnMut(&mut S) -> Option<(bool, usize)>,
) -> Result<u64, String> {
    let mut steps = 0u64;
    let mut last = None;
    while let Some(now) = step(subject) {
        steps += 1;
        if steps > bound {
            return Err(format!(
                "{DID_NOT_END}: step {steps} is past the bound of {bound} steps"
            ));
        }
        if let Some(last) = last.filter(|last| now <= *last) {
            return Err(format!(
                "{DID_NOT_END}: step {steps} left the position at {now:?}, not past {last:?}"
            ));
        }
        last = Some(now);
    }
    Ok(steps)
}

/// One step of `spend` as `validate`'s loop takes it, for [`ends_within`]:
/// `None` when the step fails, reports the end, or leaves the locking script
/// at its end, else the position it left: whether the locking script is in
/// force, and the byte position (a `Bytes` program) or the instruction index
/// (a `Chunks` program) in it.
fn step_of(spend: &mut SpendRun<'_>) -> Option<(bool, usize)> {
    if !matches!(spend.step(), Ok(true)) {
        return None;
    }
    let locking = spend.context == ExecutionContext::LockingScript;
    if locking && spend.at_script_end() {
        return None;
    }
    let bytes = if locking {
        spend.locking_is_bytes_program()
    } else {
        spend.unlocking_is_bytes_program()
    };
    Some((
        locking,
        if bytes {
            spend.byte_pos
        } else {
            spend.program_counter
        },
    ))
}

/// The steps a run of the two scripts can take: a script has no backward
/// jump, so each instruction runs at most once, and an instruction is at
/// least one byte.
fn step_bound(unlocking: &[u8], locking: &[u8]) -> u64 {
    (unlocking.len() as u64).saturating_add(locking.len() as u64)
}

/// Validates the `Spend` that `make` builds, in `mode`, once a twin of it has
/// ended under [`ends_within`]: a program that does not end is refused on
/// the twin, by `name`, ahead of `validate`'s own count of its steps
/// (`SpendRun::count_step`), and never reaches it. The twin is dropped before
/// the run.
fn run<'a>(
    make: impl Fn() -> Result<SpendRun<'a>, String>,
    mode: Option<Mode>,
    bound: u64,
    name: &str,
) -> Result<(SpendRun<'a>, Result<bool, ScriptEvaluationError>), String> {
    let prepared = || {
        let mut spend = make()?;
        if let Some(mode) = mode {
            apply(&mut spend, mode);
        }
        Ok::<SpendRun<'a>, String>(spend)
    };
    let mut twin = prepared()?;
    ends_within(&mut twin, bound, step_of).map_err(|law| format!("{name}: {law}"))?;
    drop(twin);
    let mut spend = prepared()?;
    let result = spend.validate();
    Ok((spend, result))
}

/// Applies a mode to a freshly built `Spend`, as `judge_input`'s `apply_mode`
/// applies it, the figures left at their defaults (both programs get the same).
fn apply(spend: &mut SpendRun<'_>, mode: Mode) {
    match mode {
        Mode::Default => {}
        Mode::DefaultPushOnlyOff => spend.set_require_push_only(false),
        Mode::PreGenesis => spend.set_pre_genesis(),
        Mode::Word(word) => spend.set_flags(word),
    }
}

/// `script` inside a longer block, as the streaming reader's element holds one:
/// bytes that would open a branch, end the script or push past it lie on both
/// sides, so a run that reads one byte outside its loan answers otherwise.
struct Block(Vec<u8>);

impl Block {
    const BEFORE: [u8; 3] = [OP_RETURN, OP_IF, OP_PUSHDATA4];
    const AFTER: [u8; 3] = [OP_1, OP_PUSHDATA1, 0xff];

    fn around(script: &[u8]) -> Self {
        Self([&Self::BEFORE, script, &Self::AFTER].concat())
    }

    /// The script's bytes, lent.
    fn script(&self) -> &[u8] {
        let end = self.0.len().saturating_sub(Self::AFTER.len());
        self.0.get(Self::BEFORE.len()..end).unwrap_or_default()
    }
}

/// The two memory budgets each mode runs under on any input: the node's stack
/// memory policy figure (`DEFAULT_STACK_MEMORY_USAGE_POLICY`, the interpreter's
/// own figure, so one fuzz input cannot grow an element past what a node's
/// policy holds) and [`TIGHT`], which a script's chunk headers or its stacks
/// soon pass.
pub(super) const BUDGETS: [Option<usize>; 2] =
    [Some(DEFAULT_STACK_MEMORY_USAGE_POLICY), Some(TIGHT)];

/// A budget of a few chunk headers and a few elements, so that a run declines
/// at construction, at a push or at a step by what the script is.
const TIGHT: usize = 1_000;

/// The two budgets and none (`memory_limit: Some(usize::MAX)`), for bounded
/// inputs alone:
/// one fuzz input can take an uncapped run past 2 GB.
pub(super) const BUDGETS_AND_UNCAPPED: [Option<usize>; 3] = [
    Some(usize::MAX),
    Some(DEFAULT_STACK_MEMORY_USAGE_POLICY),
    Some(TIGHT),
];

/// The spend of the two scripts lent out of their longer blocks (#91).
fn lent_spend(blocks: &(Block, Block), version: i32, memory_limit: Option<usize>) -> SpendRun<'_> {
    spend_of(
        blocks.0.script().to_vec(),
        version,
        memory_limit,
        Program::lent(blocks.0.script()),
        Program::lent(blocks.1.script()),
    )
}

/// The run of the scripts lent gave the answer of the run that owned them.
fn lent_agrees(
    (spend, lent): (SpendRun<'_>, Result<bool, ScriptEvaluationError>),
    (owned, read): (&Result<bool, ScriptEvaluationError>, &Reading),
    at: &str,
) -> Result<(), String> {
    if !same_result(&lent, owned) {
        return Err(format!(
            "verdict/error differ at {at}:\n  lent:  {}\n  owned: {}",
            shown(&lent),
            shown(owned)
        ));
    }
    Reading::of(&spend).agrees_with(read, &format!("{at}, lent against owned"))
}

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
    let blocks = (Block::around(unlocking), Block::around(locking));
    let bound = step_bound(unlocking, locking);
    let oracles = budgets
        .iter()
        .map(|&memory_limit| Oracle::of(unlocking, locking, memory_limit))
        .collect::<Result<Vec<_>, _>>()?;
    for (version, mode) in modes() {
        for (&memory_limit, oracle) in budgets.iter().zip(&oracles) {
            let at = format!("version {version}, memory_limit {memory_limit:?}");
            // The Bytes program runs and is read, then dropped before the
            // Chunks program runs, so one input holds one evaluation's stacks
            // (and its error's copy of them) at a time beside the other's error.
            let (bytes_spend, rb) = run(
                || build(unlocking, locking, version, memory_limit, true),
                Some(mode),
                bound,
                &format!("the Bytes program at {at}"),
            )?;
            if bytes_spend.unlocking_is_bytes_program() && bytes_spend.locking_is_bytes_program() {
                bytes_runs += 1;
            }
            let bytes_read = Reading::of(&bytes_spend);
            drop(bytes_spend);
            let make = || Ok(lent_spend(&blocks, version, memory_limit));
            lent_agrees(run(make, Some(mode), bound, &at)?, (&rb, &bytes_read), &at)?;
            let (chunks_spend, rc) = run(
                || oracle.spend(unlocking, locking, version, memory_limit),
                Some(mode),
                bound,
                &format!("the Chunks program at {at}"),
            )?;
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
/// instructions reached, the steps the interpreter's own count took
/// (`SpendRun::count_step`: one a step that ran an instruction, after its run,
/// whichever program ran it) and the scriptCode bytes the current context
/// would sign. A verdict comparison masks a wrong code-separator offset when a
/// signature check fails on both paths, so the scriptCode bytes are compared
/// directly (design row 16/17): `&[]` exercises the base and the unlocking
/// append; a non-FORKID signature exercises `FindAndDelete`.
struct Reading {
    work: u64,
    steps: u64,
    counted: usize,
    script_codes: [Vec<u8>; 2],
}

impl Reading {
    fn of(spend: &SpendRun<'_>) -> Self {
        let empty: &[&[u8]] = &[];
        let non_forkid: &[&[u8]] = &[&[0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x01]];
        Self {
            work: spend.work_spent(),
            steps: spend.executed_steps(),
            counted: spend.steps_counted(),
            script_codes: [
                spend.script_code_bytes_for_test(empty),
                spend.script_code_bytes_for_test(non_forkid),
            ],
        }
    }

    fn agrees_with(&self, chunks: &Self, at: &str) -> Result<(), String> {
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
        if self.counted != chunks.counted {
            return Err(format!(
                "steps counted differ at {at}: bytes {} chunks {}",
                self.counted, chunks.counted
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
/// path's. Returns the verdict (`false` for an error); the heap of interest is the `Spend`'s, measured
/// by the caller around this call.
///
/// # Errors
///
/// A script that is not read, or a program that does not end
/// ([`ends_within`]), with its report.
pub(super) fn run_once(
    unlocking: &[u8],
    locking: &[u8],
    force_bytes: bool,
) -> Result<bool, String> {
    let name = if force_bytes {
        "the Bytes program"
    } else {
        "the Chunks program"
    };
    let (_, result) = run(
        || build(unlocking, locking, 2, None, force_bytes),
        None,
        step_bound(unlocking, locking),
        name,
    )?;
    Ok(result.unwrap_or(false))
}

#[cfg(test)]
#[path = "differential_tests.rs"]
mod tests;
