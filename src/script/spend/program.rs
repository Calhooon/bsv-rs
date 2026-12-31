//! The program a [`Spend`] runs, one per script: either the script's own bytes
//! read in place by the cursor (step 3 of #601,
//! `docs/a8/design-601-read-in-place.md`), or the parsed per-instruction chunk
//! list.
//!
//! The selector ([`select_program`]) routes a script whose bytes are its source
//! (a never-parsed `from_binary`/`from_hex` script, which every verify door
//! builds: design row 29) to the `Bytes` program in every build, and every
//! other script (one built from chunks, or one whose chunks were parsed or
//! edited) to the `Chunks` program, the differential's oracle. The `Bytes` and
//! `Chunks` programs must give the SAME verdict, error, `pc` and work for every
//! input, which the differential pins
//! (`tests/script_read_in_place_differential_601.rs`). The cursor's equivalence
//! property (step 1) is the standing guarantee that the two walks cannot drift.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use std::sync::Arc;

use crate::script::chunk_budget::WalkStop;
use crate::script::evaluation_error::ExecutionContext;
use crate::script::op::{OP_16, OP_EQUAL, OP_HASH160};
use crate::script::{Script, ScriptChunk};

#[cfg(doc)]
use super::Spend;
use super::SpendRun;

/// The length of a script of the pay-to-script-hash shape.
const P2SH_LEN: usize = 23;

/// The node's `IsP2SH`: exactly 23 bytes, `a9 14 <20 bytes> 87`.
pub(crate) fn is_p2sh_shape(locking: &[u8]) -> bool {
    matches!(locking, [OP_HASH160, 0x14, .., OP_EQUAL] if locking.len() == P2SH_LEN)
}

/// The source of one script's instructions.
#[derive(Clone)]
pub(super) enum Program<'a> {
    /// The parsed per-instruction chunk list, materialised under the memory
    /// budget at construction ([`SpendRun::materialise`]) with the truncated-push
    /// index; the `script` kept for the scriptCode's bytes. A script built from
    /// chunks, or one whose chunks were parsed before the `Spend`, runs it.
    Chunks {
        /// The script, kept until [`store_parsed`] moves its chunks out; `None`
        /// after that move, the bytes then read from `raw`/`chunks`. The
        /// differential's forced oracle keeps it `Some` (it holds the chunks in
        /// `chunks` separately and never calls [`store_parsed`]).
        script: Option<Script>,
        chunks: Arc<Vec<ScriptChunk>>,
        /// The script's own bytes, moved out beside its chunks when the script
        /// held them (`from_binary`/`from_hex`); `None` when it was built from
        /// chunks (its bytes are the serialization of `chunks`) or before the
        /// move. Kept so a truncated push's exact bytes survive the move
        /// (#1823); read by borrow, never re-serialized when `Some`.
        raw: Option<Arc<Vec<u8>>>,
        truncated: Option<usize>,
    },
    /// The script's own bytes, read in place by the cursor (step 3 of #601).
    Bytes { bytes: ScriptBytes<'a> },
}

/// Where a script read in place lies. A run takes the slice once a script
/// (`SpendRun::run_scripts`), so no instruction asks which of the two it is.
#[derive(Clone)]
pub(super) enum ScriptBytes<'a> {
    /// Moved out of the caller's `Script` with no copy
    /// ([`Script::into_source_bytes`]): the script's bytes once.
    Owned(Arc<Vec<u8>>),
    /// Borrowed from their holder for the run, no byte of them held here
    /// (#91). The borrow is the proof that the holder keeps them: it can
    /// neither move on nor write while the run stands.
    #[cfg_attr(
        not(any(feature = "transaction", feature = "internal-test-doors")),
        allow(dead_code, reason = "the input core lends, with `transaction`")
    )]
    Lent(&'a [u8]),
}

impl ScriptBytes<'_> {
    /// The script, wherever it lies.
    pub(super) fn as_slice(&self) -> &[u8] {
        match self {
            Self::Owned(bytes) => bytes,
            Self::Lent(bytes) => bytes,
        }
    }
}

#[cfg(any(feature = "transaction", feature = "internal-test-doors"))]
impl<'a> Program<'a> {
    /// The program of a script lent for the run: its bytes, where they lie.
    pub(super) fn lent(bytes: &'a [u8]) -> Self {
        Self::Bytes {
            bytes: ScriptBytes::Lent(bytes),
        }
    }
}

impl Program<'_> {
    /// A `Chunks` program holding `script`, its chunks not yet parsed (filled
    /// under the shared budget by [`SpendRun::materialise`], as the chunk fields
    /// were before #601).
    fn chunks(script: Script) -> Self {
        Self::Chunks {
            script: Some(script),
            chunks: Arc::default(),
            raw: None,
            truncated: None,
        }
    }

    /// The bytes of a `Chunks` program, exactly [`Script::to_binary`]'s for the
    /// script it holds: the held script's when it still holds one (before the
    /// move, and the differential oracle), else the moved-out bytes when the
    /// script kept them, else the serialization of the chunks (a from-chunks
    /// script whose bytes were never built). The three agree byte for byte,
    /// the truncated-push bytes preserved by reading `raw` rather than
    /// re-serializing (#1823).
    fn chunks_bytes(
        script: &Option<Script>,
        chunks: &[ScriptChunk],
        raw: &Option<Arc<Vec<u8>>>,
    ) -> Vec<u8> {
        if let Some(script) = script {
            script.to_binary()
        } else if let Some(raw) = raw {
            raw.as_ref().clone()
        } else {
            Script::serialized_chunks(chunks)
        }
    }

    /// The byte length of [`chunks_bytes`](Self::chunks_bytes) without building
    /// the bytes: the held script's `serialized_len_when_held`, the moved-out
    /// bytes' length, or the chunks' serialized length. Matches the bytes the
    /// copy slices so the memory budget charges what it holds (#1823).
    fn chunks_byte_len(
        script: &Option<Script>,
        chunks: &[ScriptChunk],
        raw: &Option<Arc<Vec<u8>>>,
    ) -> usize {
        if let Some(script) = script {
            script.serialized_len_when_held(chunks)
        } else if let Some(raw) = raw {
            raw.len()
        } else {
            Script::compute_serialized_length(chunks)
        }
    }
}

/// The program for `script` on the normal (non-forced) path: the `Bytes`
/// program when the script's bytes are its source, the `Chunks` program
/// otherwise.
pub(super) fn select_program(script: Script) -> Program<'static> {
    match script.into_source_bytes() {
        Ok(bytes) => Program::Bytes {
            bytes: ScriptBytes::Owned(Arc::new(bytes)),
        },
        Err(script) => Program::chunks(script),
    }
}

/// Forces a program for the differential (the `internal-test-doors` door of
/// step 3): `force_bytes` routes a source-bytes script to the `Bytes` program
/// (a non-source script, whose chunks need not be its bytes' parse, still falls
/// to `Chunks`: #661), `!force_bytes` forces the `Chunks` oracle even for a
/// source-bytes script. No part of the API; the normal path is
/// [`select_program`].
#[cfg(feature = "internal-test-doors")]
pub(super) fn select_program_forced(script: Script, force_bytes: bool) -> Program<'static> {
    if force_bytes {
        select_program(script)
    } else {
        Program::chunks(script)
    }
}

/// The incremental chunk-HEADER charge of a `Bytes` program (design row 23,
/// #1151 kept identical on the Bytes path): one `unit` per instruction the
/// cursor yields, charged against `budget` and refused BEFORE the crossing
/// instruction, so `attempted` and `limit` equal `chunks_within`'s crossing
/// values (the equivalence property pins the instruction count to the chunk
/// count). Returns the header memory charged, or the decline. No allocation,
/// no chunk built. A walk that takes more reads than the script has bytes is
/// stopped ([`WalkStop::Stalled`]), which no script can cause.
pub(super) fn charge_bytes_headers(
    bytes: &[u8],
    unit: usize,
    budget: usize,
) -> Result<u64, WalkStop> {
    use crate::script::chunk_budget::{walk_ceiling, walk_stop};
    use crate::script::cursor::next_op;
    use crate::script::evaluation_error::{ScriptResource, ScriptResourceLimit};
    let mut header_mem = 0u64;
    let mut pos = 0usize;
    let mut depth = 0i64;
    // The walk ends: its reads are charged against the script's length too,
    // in `u64`, so the bound holds on a 32-bit target too.
    let ceiling = walk_ceiling(bytes.len(), unit, budget);
    while let Some(op) = next_op(bytes, pos, &mut depth) {
        header_mem = header_mem.saturating_add(unit as u64);
        if header_mem > ceiling {
            let limit = ScriptResourceLimit {
                resource: ScriptResource::ElementSize,
                limit: ceiling,
                attempted: header_mem,
                work_spent: None,
            };
            return Err(walk_stop(limit, budget, bytes.len()));
        }
        pos = op.next;
    }
    Ok(header_mem)
}

/// What one program's chunk-header charge decided, for [`store_parsed`] once
/// both scripts are charged: a `Chunks` program whose script already holds its
/// chunks is moved (no copy), one parsed under the budget stores the parsed
/// list, and a `Bytes` program stores nothing. Each carries the truncated-push
/// index (the materialisation the chunk path has done since #1151).
pub(super) enum Charged {
    /// The script already holds its chunks: [`store_parsed`] moves them (and
    /// its bytes) out with no copy.
    MoveHeld { truncated: Option<usize> },
    /// A never-parsed script forced to the chunk path (the differential
    /// oracle): its chunks, parsed under the budget, to store.
    Parsed {
        chunks: Vec<ScriptChunk>,
        truncated: Option<usize>,
    },
    /// A `Bytes` program builds no chunk list.
    Bytes,
}

/// Charges one program's chunk-HEADER memory against `budget`. A `Chunks`
/// program whose script already holds its chunks (every normal-path `Chunks`
/// program: a from-chunks or already-parsed script) charges their headers with
/// NO allocation and signals the move; one never parsed (only the differential
/// oracle) parses its chunks under the budget to store. The program is left
/// untouched either way: [`store_parsed`] moves or stores once both scripts are
/// charged, so a decline of the second script holds no list of the unlocking
/// script, as before #601. A `Bytes` program walks the cursor to charge the
/// same `unit` per instruction with no allocation and no chunk built (design
/// row 23). Returns the header memory charged, or the decline (refused BEFORE
/// the crossing instruction).
pub(super) fn charge_program(
    program: &Program<'_>,
    budget: usize,
    unit: usize,
) -> Result<(u64, Charged), WalkStop> {
    use crate::script::evaluation_error::{ScriptResource, ScriptResourceLimit};
    match program {
        // A Chunks program keeps its script until it is charged (`charge_program`
        // runs in `materialise`, before `store_parsed` moves it out), so `script`
        // is `Some` here; the `None` arm below charges nothing, so no panic can
        // start on an already-moved program.
        Program::Chunks { script: None, .. } => Ok((0, Charged::Bytes)),
        Program::Chunks {
            script: Some(script),
            ..
        } => {
            match script.chunks_len_if_held() {
                // The chunks are held: charge their headers with no copy. The
                // decline is `Script::chunks_within`'s on the held path (the
                // header count past the budget, class `ElementSize`), so a
                // held-chunks script over the budget declines exactly as it did
                // when the list was copied.
                Some(len) => {
                    let header_mem = len.saturating_mul(unit);
                    if header_mem > budget {
                        return Err(WalkStop::Limit(ScriptResourceLimit {
                            resource: ScriptResource::ElementSize,
                            limit: budget as u64,
                            attempted: header_mem as u64,
                            work_spent: None,
                        }));
                    }
                    let truncated = script.truncated_push_held();
                    Ok((header_mem as u64, Charged::MoveHeld { truncated }))
                }
                // A never-parsed script forced to the chunk path: parse it
                // under the budget.
                None => {
                    let parsed = script.chunks_within(budget)?;
                    let mem = (parsed.len() as u64).saturating_mul(unit as u64);
                    let truncated = script.truncated_push_held();
                    Ok((
                        mem,
                        Charged::Parsed {
                            chunks: parsed,
                            truncated,
                        },
                    ))
                }
            }
        }
        Program::Bytes { bytes } => Ok((
            charge_bytes_headers(bytes.as_slice(), unit, budget)?,
            Charged::Bytes,
        )),
    }
}

/// Stores what [`charge_program`] decided into its `Chunks` program (nothing
/// for a `Bytes` program), called only after both scripts are charged. A
/// `MoveHeld` moves the script's held chunks out with no copy and shrinks the
/// list to its entries, so a pre-parsed script's chunks are held once in the
/// program; the script is dropped, its bytes read from `raw` (kept only for a
/// truncated push, whose shorter bytes the chunks do not re-serialize to) or
/// the chunks.
pub(super) fn store_parsed(program: &mut Program<'_>, charged: Charged) {
    let Program::Chunks {
        script,
        chunks,
        raw,
        truncated,
    } = program
    else {
        return;
    };
    match charged {
        Charged::MoveHeld { truncated: index } => {
            if let Some(held) = script.take() {
                let (held_chunks, held_raw) = held.into_chunks_and_raw();
                // `MoveHeld` is chosen only when the chunks are held, so
                // `held_chunks` is `Some`; the guard keeps the arm total.
                if let Some(mut list) = held_chunks {
                    // the list itself, moved: no copy of the chunk data. A list
                    // grown past its length keeps only its entries' room in the
                    // `Arc`.
                    if list.capacity() > list.len() {
                        list.shrink_to_fit();
                    }
                    *chunks = Arc::new(list);
                }
                // The bytes are read from the chunks (`chunks_byte_len`) when
                // the two agree exactly, which they do for every chunk list
                // without a truncated push, so a truncated push's shorter
                // bytes are the only ones kept beside the chunks (#1823).
                *raw = held_raw.filter(|_| index.is_some()).map(Arc::new);
            }
            *truncated = index;
        }
        Charged::Parsed {
            chunks: mut list,
            truncated: index,
        } => {
            // the list itself, moved: an `Arc<[_]>` would be a second one beside it
            if list.capacity() > list.len() {
                list.shrink_to_fit();
            }
            *chunks = Arc::new(list);
            *truncated = index;
        }
        Charged::Bytes => {}
    }
}

/// A cheap handle to the active script's storage, cloned off `self` so the
/// per-instruction borrow in [`SpendRun::step`] is not a borrow of `self` (the
/// chunk path has cloned its `Arc` per step since #331; the `Bytes` clone is a
/// refcount bump of the owned bytes, or the lent slice itself).
pub(super) enum ActiveHandle<'a> {
    Chunks(Arc<Vec<ScriptChunk>>, Option<usize>),
    Bytes(ScriptBytes<'a>),
}

impl Program<'_> {
    /// The script's length in bytes, without serialising it.
    fn len(&self) -> usize {
        match self {
            // The script's bytes, whose length a truncated push makes shorter
            // than the chunks' re-serialized length: the figure must match
            // those bytes (#1823). Read from the held script, the moved-out
            // bytes, or the chunks (`chunks_byte_len`).
            Self::Chunks {
                script,
                chunks,
                raw,
                ..
            } => Self::chunks_byte_len(script, chunks, raw),
            Self::Bytes { bytes } => bytes.as_slice().len(),
        }
    }

    /// The most instructions this program can hold: the length of its chunk
    /// list, or of its bytes, each instruction read in place being a byte at
    /// least.
    fn most_instructions(&self) -> usize {
        match self {
            Self::Chunks { chunks, .. } => chunks.len(),
            Self::Bytes { bytes } => bytes.as_slice().len(),
        }
    }
}

impl<'a> SpendRun<'a> {
    /// The most steps a run of this `Spend` can take: the most instructions its
    /// unlocking script can hold and the most its locking script can
    /// (`SpendRun::count_step` has the law).
    pub(super) fn step_bound(&self) -> usize {
        self.unlocking_program
            .most_instructions()
            .saturating_add(self.locking_program.most_instructions())
    }

    /// The program for the active context.
    fn active_program(&self) -> &Program<'a> {
        match self.context {
            ExecutionContext::UnlockingScript => &self.unlocking_program,
            ExecutionContext::LockingScript => &self.locking_program,
        }
    }

    /// The active script's storage handle (an `Arc` clone), for the step fetch.
    pub(super) fn active_handle(&self) -> ActiveHandle<'a> {
        match self.active_program() {
            Program::Chunks {
                chunks, truncated, ..
            } => ActiveHandle::Chunks(Arc::clone(chunks), *truncated),
            Program::Bytes { bytes } => ActiveHandle::Bytes(bytes.clone()),
        }
    }

    /// Whether the active script has no instruction left to run: the chunk list
    /// exhausted by the instruction index (`Chunks`) or the byte cursor at the
    /// end (`Bytes`). The switch from the unlocking to the locking script reads
    /// this of the script in force; `validate`'s run asks it of what it holds.
    pub(super) fn at_script_end(&self) -> bool {
        match self.active_program() {
            Program::Chunks { chunks, .. } => self.program_counter >= chunks.len(),
            Program::Bytes { bytes } => self.byte_pos >= bytes.as_slice().len(),
        }
    }

    /// Whether every instruction of the UNLOCKING script is a push
    /// (`op <= OP_16`), the push-only rule of `validate` (design row 20):
    /// over the chunks as held, or the cursor's `push_only` walk with no
    /// allocation. A truncated push counts as a push on both sides, as it does
    /// at [`Script::is_push_only`].
    pub(super) fn unlocking_is_push_only(&self) -> bool {
        match &self.unlocking_program {
            Program::Chunks { chunks, .. } => chunks.iter().all(|chunk| chunk.op <= OP_16),
            Program::Bytes { bytes } => crate::script::cursor::push_only(bytes.as_slice()),
        }
    }

    /// The active script's length in bytes, with no copy of it made.
    pub(super) fn active_script_len(&self) -> usize {
        self.active_program().len()
    }

    /// Whether the locking script is of the pay-to-script-hash shape; its
    /// length is asked first, so a script of another length is not copied.
    pub(super) fn locking_is_p2sh(&self) -> bool {
        self.locking_code_bytes_len() == P2SH_LEN && is_p2sh_shape(&self.locking_code_bytes())
    }

    /// Puts `script`, an element of the stack, in the locking script's place,
    /// from its start, with a step for each instruction it can hold.
    pub(super) fn run_as_the_locking_script(&mut self, script: Vec<u8>) {
        self.steps_left = script.len();
        self.start_the_locking_script();
        self.locking_program = Program::Bytes {
            bytes: ScriptBytes::Owned(Arc::new(script)),
        };
    }

    /// The active script's source bytes, when it is a `Bytes` program: the
    /// handle of its bytes, or `None` for a `Chunks` program.
    /// `op_return`'s top-level jump reads it to count the rest and set the byte
    /// position to the end (design row 14).
    pub(super) fn active_source_bytes(&self) -> Option<ScriptBytes<'a>> {
        match self.active_program() {
            Program::Bytes { bytes } => Some(bytes.clone()),
            Program::Chunks { .. } => None,
        }
    }

    /// The instruction count of the active `Chunks` script, for `op_return`'s
    /// top-level jump (the chunk path). A `Bytes`
    /// program never reaches this (its jump reads `SpendRun::active_source_bytes`
    /// first); it answers 0 to stay total.
    pub(super) fn active_chunk_len(&self) -> usize {
        match self.active_program() {
            Program::Chunks { chunks, .. } => chunks.len(),
            Program::Bytes { .. } => 0,
        }
    }

    /// The scriptCode base of the active script: its bytes and the byte offset
    /// the scriptCode starts at (the byte after the last executed
    /// `OP_CODESEPARATOR`, or 0). The chunk path reads the offset from the chunk
    /// index `last_code_separator` as the serialized length of the chunks before
    /// it (design row 17); the `Bytes` path keeps the byte offset directly
    /// (`codesep_byte`, set by `op_codeseparator`). The bytes are the script's
    /// own, so the two offsets name the same byte.
    pub(super) fn active_script_code_base(&self) -> (Vec<u8>, usize) {
        match self.active_program() {
            Program::Chunks {
                script,
                chunks,
                raw,
                ..
            } => {
                let start = self.last_code_separator.map_or(0, |i| i + 1);
                let offset =
                    Script::compute_serialized_length(chunks.get(..start).unwrap_or(chunks));
                (Program::chunks_bytes(script, chunks, raw), offset)
            }
            Program::Bytes { bytes } => (bytes.as_slice().to_vec(), self.codesep_byte),
        }
    }

    /// The locking script's bytes, appended to the scriptCode inside the
    /// unlocking script under a word carrying CHRONICLE and in the default mode
    /// (design row 17; `Spend.ts:1688-1690`).
    pub(super) fn locking_code_bytes(&self) -> Vec<u8> {
        match &self.locking_program {
            Program::Chunks {
                script,
                chunks,
                raw,
                ..
            } => Program::chunks_bytes(script, chunks, raw),
            Program::Bytes { bytes } => bytes.as_slice().to_vec(),
        }
    }

    /// The length of the scriptCode tail
    /// [`active_script_code_base`](Self::active_script_code_base) slices (from
    /// the byte after the last executed `OP_CODESEPARATOR`, or 0), computed from
    /// the chunk lengths without serialising them, so the memory budget is asked
    /// before that slice is made (`script_code`). The whole active script it is
    /// sliced from is charged by
    /// [`active_script_code_prefix_len`](Self::active_script_code_prefix_len)
    /// beside it.
    pub(super) fn active_script_code_base_len(&self) -> usize {
        match self.active_program() {
            Program::Chunks {
                script,
                chunks,
                raw,
                ..
            } => {
                let start = self.last_code_separator.map_or(0, |i| i + 1);
                // The prefix before the tail holds no truncated push (one ends
                // the parse, so it is the last chunk, and a code separator
                // cannot follow it), so its chunk length is its byte offset.
                let consumed =
                    Script::compute_serialized_length(chunks.get(..start).unwrap_or(chunks));
                // The whole length is the bytes the tail is sliced from
                // (`active_script_code_base`'s `chunks_bytes`), not the chunks'
                // re-serialized length, which over-counts a truncated push's
                // absent header bytes: the two must name the same tail so the
                // budget charges what the slice holds (#1823).
                Program::chunks_byte_len(script, chunks, raw).saturating_sub(consumed)
            }
            Program::Bytes { bytes } => bytes.as_slice().len().saturating_sub(self.codesep_byte),
        }
    }

    /// The length of the active script before the scriptCode tail: the bytes
    /// [`active_script_code_base`](Self::active_script_code_base) copies the
    /// whole active script into before slicing the tail from them (the chunk
    /// path's `script.to_binary()`, the Bytes path's `to_vec()`). Zero without an
    /// executed `OP_CODESEPARATOR`, where the tail is the whole script; past
    /// zero after one, where the copy still holds the whole script while the tail
    /// alone is sliced. Charged by `script_code` beside the tail so the whole
    /// copy is asked of the budget before it is made, computed without
    /// serialising.
    pub(super) fn active_script_code_prefix_len(&self) -> usize {
        match self.active_program() {
            Program::Chunks { chunks, .. } => {
                let start = self.last_code_separator.map_or(0, |i| i + 1);
                Script::compute_serialized_length(chunks.get(..start).unwrap_or(chunks))
            }
            Program::Bytes { .. } => self.codesep_byte,
        }
    }

    /// The length of [`locking_code_bytes`](Self::locking_code_bytes)'s bytes,
    /// without serialising them.
    pub(super) fn locking_code_bytes_len(&self) -> usize {
        self.locking_program.len()
    }

    /// The unlocking script's bytes (the two test helpers `params_of` and
    /// `chronicle_tests.rs:354`, which read the script a `Spend` holds).
    #[cfg(test)]
    pub(super) fn unlocking_bytes(&self) -> Vec<u8> {
        match &self.unlocking_program {
            Program::Chunks {
                script,
                chunks,
                raw,
                ..
            } => Program::chunks_bytes(script, chunks, raw),
            Program::Bytes { bytes } => bytes.as_slice().to_vec(),
        }
    }

    /// The locking script's bytes (the two test helpers).
    #[cfg(test)]
    pub(super) fn locking_bytes(&self) -> Vec<u8> {
        self.locking_code_bytes()
    }

    /// Whether the unlocking script runs as a `Bytes` program: the differential
    /// marker that proves the new path was taken, not silently a `Chunks`
    /// no-op (design item 2's "flag silently off" answer).
    #[cfg(feature = "internal-test-doors")]
    pub(super) fn unlocking_is_bytes_program(&self) -> bool {
        matches!(self.unlocking_program, Program::Bytes { .. })
    }

    /// Whether the locking script runs as a `Bytes` program, the marker's
    /// second half (both scripts must have taken the new path).
    #[cfg(feature = "internal-test-doors")]
    pub(super) fn locking_is_bytes_program(&self) -> bool {
        matches!(self.locking_program, Program::Bytes { .. })
    }

    /// The number of instructions this evaluation reached (the per-fetch marker
    /// `step_marker`): the differential asserts the `Bytes` and `Chunks`
    /// programs reach the same count for the same input.
    #[cfg(feature = "internal-test-doors")]
    pub(super) fn executed_steps(&self) -> u64 {
        self.step_marker
    }

    /// The steps the interpreter's own count took (`SpendRun::count_step`): the
    /// differential asserts the two programs count the same steps, each of
    /// them from its own bound.
    #[cfg(feature = "internal-test-doors")]
    pub(super) fn steps_counted(&self) -> usize {
        self.step_bound().saturating_sub(self.steps_left)
    }

    /// The scriptCode bytes the current context would sign, for the
    /// differential: the `Bytes` and `Chunks` programs must build byte-identical
    /// scriptCode from the same script and code-separator state, which a verdict
    /// comparison masks when a signature check fails on both paths (design item
    /// 2's reason for comparing these bytes directly).
    #[cfg(feature = "internal-test-doors")]
    pub(super) fn script_code_bytes_for_test(&self, sigs: &[&[u8]]) -> Vec<u8> {
        self.script_code_unbudgeted(sigs).to_binary()
    }
}

/// Runs `unlocking`/`locking` through BOTH programs, forced, in a fixed set of
/// evaluation modes, and reports agreement, for the differential of step 3 of
/// #601 (`tests/script_read_in_place_differential_601.rs`) and this
/// repository's fuzz crate alone (`fuzz_script_read_in_place`), through the
/// `internal-test-doors` feature: NO part of the API, it may change or vanish
/// in any release. Each mode runs under the node's stack memory policy figure
/// and a budget of 1,000 bytes, and with `uncapped` under no budget too
/// (`Some(usize::MAX)`; for bounded inputs alone, as one fuzz input can take an
/// uncapped run past 2 GB). `Ok(n)` with `n` the number of runs the `Bytes`
/// program ran (the marker proving the new path ran, design item 2's "flag
/// silently off" answer); `Err(detail)` at the first run whose two programs
/// disagree in the verdict, the whole error field by field (its words, `pc`,
/// context, both stacks, the IF stack, the memory figures and the resource
/// limit), the work spent, the instruction count or the scriptCode bytes, or,
/// ahead of each run, with the program's name and `the program did not end`
/// when a twin of the run passes the bound of a script's steps (one for each
/// byte of the two scripts) or takes a step that leaves its position where it
/// was: the twin refuses a program that would not end, by its name, before
/// `validate` runs it (whose own count, `SpendRun::count_step`, ends such a run
/// in the interpreter's words). The `Chunks` oracle's lists are parsed once
/// for each budget and shared by its runs.
#[cfg(feature = "internal-test-doors")]
#[doc(hidden)]
pub fn read_in_place_agree_for_test(
    unlocking: &[u8],
    locking: &[u8],
    uncapped: bool,
) -> Result<usize, String> {
    let budgets: &[Option<usize>] = if uncapped {
        &super::differential::BUDGETS_AND_UNCAPPED
    } else {
        &super::differential::BUDGETS
    };
    super::differential::agree(unlocking, locking, budgets)
}

/// Builds and validates ONE `Spend` forcing the `Bytes` program (`force_bytes`)
/// or the `Chunks` program, for the peak-heap pin of step 3 of #601
/// (`tests/script_read_in_place_peak_601.rs`), through the `internal-test-doors`
/// feature: NO part of the API. The caller measures the heap around this call;
/// the `Bytes` program holds the script's bytes once and no chunk list. `Ok`
/// with the verdict (`false` for an error of the evaluation).
///
/// # Errors
///
/// A report opening with the program's name and `the program did not end`
/// when a twin of the run, stepped ahead of it, passes the bound of a script's
/// steps or stands still; a script that is not read.
#[cfg(feature = "internal-test-doors")]
#[doc(hidden)]
pub fn read_in_place_run_for_test(
    unlocking: &[u8],
    locking: &[u8],
    force_bytes: bool,
) -> Result<bool, String> {
    super::differential::run_once(unlocking, locking, force_bytes)
}

#[cfg(test)]
mod store_parsed_capacity_tests {
    use super::{charge_program, store_parsed, Program};
    use crate::script::{Script, ScriptChunk};
    use std::sync::Arc;

    /// `store_parsed` holds the chunk list at its length, not at the room a
    /// grown list keeps: a list built with headroom is shrunk to its entries
    /// before it is stored in the program, so the program keeps no idle room
    /// for the whole evaluation.
    #[test]
    fn a_grown_chunk_list_is_held_at_its_length_not_its_capacity() {
        // A held chunk list with room past its entries (as a parse that grew
        // the list by doubling leaves it).
        let mut list = Vec::with_capacity(64);
        list.push(ScriptChunk::new_opcode(0x51));
        assert!(list.capacity() > list.len());
        let script = Script::from_chunks(list);

        let mut program = Program::chunks(script);
        let (_mem, charged) = charge_program(&program, 1_000_000, 100).expect("charges");
        store_parsed(&mut program, charged);

        let Program::Chunks { chunks, .. } = &program else {
            panic!("a chunk-held script stays a Chunks program");
        };
        assert_eq!(
            chunks.capacity(),
            chunks.len(),
            "the stored list kept idle room ({} past {})",
            chunks.capacity() - chunks.len(),
            chunks.len(),
        );
        // The Arc holds the one list.
        assert_eq!(Arc::strong_count(chunks), 1);
    }

    /// A chunk-held script with no truncated push keeps no serialized bytes
    /// beside its chunks: the bytes are read from the chunks when the two
    /// agree, so `raw` is empty after it is stored.
    #[test]
    fn a_whole_chunk_held_script_keeps_no_bytes_beside_its_chunks() {
        let script = Script::from_chunks(vec![
            ScriptChunk::new_opcode(0x51),
            ScriptChunk::new_push(vec![0x42u8; 1000]),
        ]);
        let mut program = Program::chunks(script);
        let (_mem, charged) = charge_program(&program, 1_000_000, 100).expect("charges");
        store_parsed(&mut program, charged);
        let Program::Chunks { raw, truncated, .. } = &program else {
            panic!("a chunk-held script stays a Chunks program");
        };
        assert!(truncated.is_none(), "a whole script has no truncated push");
        assert!(
            raw.is_none(),
            "a whole chunk-held script kept its serialized bytes beside its chunks",
        );
    }
}
