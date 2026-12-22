//! The interpreter's step: `Spend::step`, one instruction of the walk. Split out of
//! `mod.rs` to keep that file under the 800-line ratchet ceiling (#1319), and cut by
//! extraction in place into its stages, in the order they run (#1323): the stops, the
//! switch to the locking script, then one read of the program's kind whose arm fetches
//! the instruction, charges the work, runs the instruction's checks and its run and
//! commits the byte position (#601), then the step count. Beside it, `validate`'s run of
//! the two scripts, which takes the script in force once a script, its bytes read in place
//! or its chunk list, and runs the same stages over it (#91).
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]
use super::{
    is_minimal_push, is_opcode_disabled, opcode_to_name, ActiveHandle, ExecutionContext,
    ScriptEvaluationError, ScriptResource, Spend, MAX_SCRIPT_ELEMENT_SIZE, OP_ENDIF, OP_IF,
    OP_PUSHDATA4,
};
use crate::script::ScriptChunk;

impl Spend {
    /// Executes a single instruction (step).
    ///
    /// # Returns
    ///
    /// `Ok(true)` if execution should continue, `Ok(false)` if the script is complete.
    ///
    /// # Errors
    ///
    /// A [`ScriptEvaluationError`] at the instruction in hand. Its
    /// `resource_limit` is `Some` for a decline, the script not judged: the
    /// chunk headers past the memory budget at construction, the work budget
    /// spent, a stack past its memory budget, or an element or a stack slot
    /// the budget or the allocator refuses. It is `None` for a verdict on the
    /// script: an `OP_IF`, `OP_NOTIF` or `OP_ELSE` left open at the end of the
    /// unlocking script, a push that declares more bytes than the script
    /// holds, a push over `MAX_SCRIPT_ELEMENT_SIZE`, a disabled opcode, a push
    /// not minimally encoded where the rules ask it, a rule of a coin judged
    /// as one from before Genesis, under a flag word the node's stack memory
    /// policy or consensus limit passed, or the opcode's own failure. It is
    /// `None` too for a defect of the interpreter, failed closed: a script
    /// whose chunk walk stalled at construction, a script it cannot read in
    /// place, or a step past the most its scripts allow.
    pub fn step(&mut self) -> Result<bool, ScriptEvaluationError> {
        self.refuse_a_stopped_run()?;
        self.switch_to_the_locking_script()?;

        // One read of the program's kind a step (#601): each arm asks whether
        // the script in force is done, charges the step, fetches its
        // instruction and runs it. The handle is an `Arc` clone, so `data`
        // borrows it, not `self`, for the `&mut self` calls of the run (as the
        // chunk path has cloned its `Arc` per step since #331).
        match self.active_handle() {
            // The chunk at `program_counter`; none left, the script is done.
            ActiveHandle::Chunks(chunks, truncated) => {
                if !self.step_chunk(&chunks, truncated)? {
                    return Ok(false);
                }
            }
            // The cursor's read at `byte_pos` over the handle's bytes.
            ActiveHandle::Bytes(bytes) => {
                if !self.step_bytes(&bytes)? {
                    return Ok(false);
                }
            }
        }
        // Counted once a step that ran an instruction, after its run and
        // whichever program ran it (#1603).
        self.count_step()
    }

    /// `validate`'s run of the two scripts, with the script in force taken
    /// once a script and not once an instruction (#91): one clone of the
    /// handle before the script's opening step, its bytes read in place or its
    /// chunk list, and every step of that script reads what is held.
    ///
    /// Each step is [`Spend::step`]'s, in its order: the stops, the switch to
    /// the locking script, the fetch, charge, run and commit
    /// ([`Spend::step_bytes`] or [`Spend::step_chunk`]), the count
    /// ([`Spend::count_step`]), then `validate`'s test of the locking script's
    /// end. The script in force changes at the switch alone, and there the
    /// hold is taken again: the locking script may be either program. The
    /// stops run again before the locking script's opening instruction, which
    /// [`Spend::step`] does not do, with the same answer: the switch changes
    /// nothing they read but the alt stack's charge, which it sets to 0. The
    /// run starts from the context and the position in force, so a spend
    /// stepped by hand, then run, reads on from where its steps left it.
    #[inline]
    pub(super) fn run_scripts(&mut self) -> Result<(), ScriptEvaluationError> {
        loop {
            let unlocking = self.context == ExecutionContext::UnlockingScript;
            let over = match self.active_handle() {
                ActiveHandle::Bytes(bytes) => self.run_held(
                    unlocking,
                    |spend| spend.byte_pos >= bytes.len(),
                    |spend| spend.step_bytes(&bytes),
                )?,
                ActiveHandle::Chunks(chunks, truncated) => self.run_held(
                    unlocking,
                    |spend| spend.program_counter >= chunks.len(),
                    |spend| spend.step_chunk(&chunks, truncated),
                )?,
            };
            if over {
                return Ok(());
            }
        }
    }

    /// The steps of the one script held, the script in force, read through
    /// `at_end` (its position at its end or past it) and `step` (one
    /// instruction's fetch, charge, run and commit: `Ok(true)` when an
    /// instruction ran, not yet counted, `Ok(false)` at the script's end), so
    /// both programs take their steps in this one order. `Ok(true)` when the
    /// run is over, `Ok(false)` at the switch to the locking script.
    #[inline]
    fn run_held(
        &mut self,
        unlocking: bool,
        at_end: impl Fn(&Self) -> bool,
        mut step: impl FnMut(&mut Self) -> Result<bool, ScriptEvaluationError>,
    ) -> Result<bool, ScriptEvaluationError> {
        loop {
            self.refuse_a_stopped_run()?;
            if unlocking && at_end(self) {
                self.switch_to_the_locking_script()?;
                return Ok(false);
            }
            if !step(self)? {
                return Ok(true);
            }
            self.count_step()?;
            if !unlocking && at_end(self) {
                return Ok(true);
            }
        }
    }

    /// One instruction of a chunk list: the chunk at `program_counter`, which
    /// answers `None` at the list's end and past it and nowhere else; then the
    /// charge and the run, which moves `program_counter` on. `Ok(true)` when an
    /// instruction ran (not yet counted), `Ok(false)` at the script's end.
    #[inline]
    fn step_chunk(
        &mut self,
        chunks: &[ScriptChunk],
        truncated: Option<usize>,
    ) -> Result<bool, ScriptEvaluationError> {
        let Some(operation) = chunks.get(self.program_counter) else {
            return self.chunks_done(chunks.len());
        };
        self.charge_step()?;
        let is_truncated = truncated == Some(self.program_counter);
        self.run_instruction(operation.op, operation.data.as_deref(), is_truncated)?;
        Ok(true)
    }

    /// One instruction of a script read in place: the cursor's read at
    /// `byte_pos` (design row 4), which answers `None` at the script's end and
    /// past it and nowhere else, the one bounds read of the step; then the
    /// charge, the run and the commit of the position. `Ok(true)` when an
    /// instruction ran (not yet counted), `Ok(false)` at the script's end.
    #[inline]
    fn step_bytes(&mut self, bytes: &[u8]) -> Result<bool, ScriptEvaluationError> {
        let mut depth = self.lex_depth;
        let Some(op) = crate::script::cursor::next_op(bytes, self.byte_pos, &mut depth) else {
            return self.bytes_done(bytes.len());
        };
        self.charge_step()?;
        self.bytes_jumped = false;
        // The cursor names a range inside the script, so a miss is
        // unreachable; it fails closed (`bytes_unreadable`).
        let data = match op.data {
            Some(range) => Some(bytes.get(range).ok_or_else(|| self.bytes_unreadable())?),
            None => None,
        };
        self.run_instruction(op.op, data, op.truncated)?;
        // Commit the byte position and the lexical depth of a successful step
        // (design row 25), unless a top-level `OP_RETURN` already moved the
        // byte position to the script's end (`bytes_jumped`, design row 14).
        if !self.bytes_jumped {
            self.byte_pos = op.next;
            self.lex_depth = depth;
        }
        Ok(true)
    }

    /// The stops before any instruction: a walk stalled at construction, the
    /// work already declined, then the memory limits.
    ///
    /// The memory check is a LOCAL budget, reported as a resource limit (the
    /// reference's `ScriptResourceLimitError`), never as a verdict on the
    /// script. The default mode's, each stack apart; under a word every growth
    /// is charged to the node's count before it happens instead (`charge`).
    #[inline]
    fn refuse_a_stopped_run(&self) -> Result<(), ScriptEvaluationError> {
        if let Some(stop) = self.construction_stop {
            return Err(self.construction_error(stop));
        }
        if let Some(attempted) = self.work_declined {
            return Err(self.work_error(attempted));
        }
        if self.flags.is_none() {
            let limit = self.memory_limit();
            if self.stack_mem > limit {
                return Err(self.resource_error(ScriptResource::Stack, self.stack_mem));
            }
            if self.alt_stack_mem > limit {
                return Err(self.resource_error(ScriptResource::AltStack, self.alt_stack_mem));
            }
        }
        Ok(())
    }

    /// Switches from the unlocking to the locking script when the unlocking
    /// script is complete.
    ///
    /// ts-sdk parity: conditionals must be terminated, the alt stack is
    /// cleared, and the last code separator does not carry across scripts.
    /// Under a word the node's count keeps the cleared alt stack's charge
    /// (`node_mem`): the reference drops the unlocking script's alt stack
    /// without releasing it.
    #[inline]
    fn switch_to_the_locking_script(&mut self) -> Result<(), ScriptEvaluationError> {
        if self.context == ExecutionContext::UnlockingScript && self.at_script_end() {
            if !self.conditionals.is_empty() {
                return Err(self.error(
                    "Every OP_IF, OP_NOTIF, or OP_ELSE must be terminated with OP_ENDIF prior to the end of the unlocking script.",
                ));
            }
            self.alt_stack.clear();
            self.alt_stack_mem = 0;
            self.last_code_separator = None;
            self.conditionals.clear();
            self.returning = false;
            self.context = ExecutionContext::LockingScript;
            self.program_counter = 0;
            // The locking script is walked fresh from its own start.
            self.byte_pos = 0;
            self.lex_depth = 0;
            self.codesep_byte = 0;
        }
        Ok(())
    }

    /// The charge of one step, made once the script in force is known to hold
    /// an instruction and before that instruction is judged.
    #[inline]
    fn charge_step(&mut self) -> Result<(), ScriptEvaluationError> {
        self.charge_work(1)?;
        #[cfg(feature = "internal-test-doors")]
        {
            self.step_marker += 1;
        }
        Ok(())
    }

    /// The `Chunks` program with no chunk at `program_counter`: at the list's
    /// end the script is done; past it, which no step leaves (a top-level
    /// `OP_RETURN` lands on the end), it fails closed.
    #[cold]
    fn chunks_done(&self, len: usize) -> Result<bool, ScriptEvaluationError> {
        if self.program_counter == len {
            Ok(false)
        } else {
            Err(self.chunk_unreadable())
        }
    }

    /// The `Bytes` program with no instruction at `byte_pos`: at the script's
    /// end it is done; past it, which no step leaves, it fails closed.
    #[cold]
    fn bytes_done(&self, len: usize) -> Result<bool, ScriptEvaluationError> {
        if self.byte_pos == len {
            Ok(false)
        } else {
            Err(self.bytes_unreadable())
        }
    }

    /// The `Chunks` program's refusal of a chunk index past its list, which no
    /// step leaves, so it is unreachable; it fails closed as an invalid
    /// script, as the `Bytes` program's miss does, never a pass and never a
    /// panic.
    #[cold]
    fn chunk_unreadable(&self) -> ScriptEvaluationError {
        self.error(&format!(
            "The script cannot be read at chunk {}.",
            self.program_counter
        ))
    }

    /// The `Bytes` program's refusal of a read it cannot make: a byte position
    /// past the script's end or a push's range outside it, each unreachable;
    /// it fails closed as an invalid script (an error with no resource limit),
    /// never a pass and never a panic.
    #[cold]
    fn bytes_unreadable(&self) -> ScriptEvaluationError {
        self.error(&format!(
            "The script cannot be read at byte {} (pc={}).",
            self.byte_pos, self.program_counter
        ))
    }

    /// Runs one fetched instruction, the same for both programs: the checks
    /// made whether it executes or not (the truncated push, the era's check
    /// before it, the oversized push, the disabled opcodes), then the push or
    /// the opcode, then the era's check after it and the instruction counter.
    /// Called from [`Spend::step_chunk`] and from
    /// [`Spend::step_bytes`], with what each read, so the
    /// program's kind is read once a step and not again here: the step that
    /// read the kind at its end test, its fetch, its commit and its drop cost
    /// each of six `numbers/spend_loop` rows 96,306 instructions (about 32 a
    /// step).
    #[inline]
    fn run_instruction(
        &mut self,
        current_opcode: u8,
        data: Option<&[u8]>,
        is_truncated: bool,
    ) -> Result<(), ScriptEvaluationError> {
        // A push that declares more bytes than the script holds: the reference's
        // GetOp fails and the script is SCRIPT_ERR_BAD_OPCODE when the walk
        // reaches it, executed or not (script.h:190-191, interpreter.cpp:450-451).
        if is_truncated {
            return Err(self.error(&format!(
                "A push declares more bytes than the script holds; the script cannot be parsed past it (pc={}).",
                self.program_counter
            )));
        }

        self.pre_genesis_before(current_opcode, data)?;
        // Check for oversized data push
        if let Some(bytes) = data {
            if bytes.len() > MAX_SCRIPT_ELEMENT_SIZE {
                return Err(self.error(&format!(
                    "Data push > {} bytes (pc={})",
                    MAX_SCRIPT_ELEMENT_SIZE, self.program_counter
                )));
            }
        }

        // Determine if we're currently executing (not in a false conditional
        // branch): read from the conditional count, as the node reads it
        // (`conditional_tracker::is_active`, interpreter.cpp:459).
        let is_executing = !self.returning && self.conditionals.is_active();

        // Check for disabled opcodes when executing
        if is_executing && is_opcode_disabled(current_opcode, self.chronicle_opcodes) {
            return Err(self.error(&format!(
                "This opcode is currently disabled. (Opcode: {}, PC: {})",
                opcode_to_name(current_opcode).unwrap_or("UNKNOWN"),
                self.program_counter
            )));
        }

        // Execute opcode
        if is_executing && current_opcode <= OP_PUSHDATA4 {
            // Push data operations
            if self.require_minimal && !is_minimal_push(current_opcode, data) {
                return Err(self.error(&format!(
                    "This data is not minimally-encoded. (PC: {})",
                    self.program_counter
                )));
            }
            let element = self.copy_element(data.unwrap_or_default())?;
            self.push_stack(element)?;
        } else if is_executing || (OP_IF..=OP_ENDIF).contains(&current_opcode) {
            // Execute the opcode
            self.execute_opcode(current_opcode, data)?;
        }

        self.pre_genesis_after()?;
        self.program_counter += 1;
        Ok(())
    }

    /// Counts one step that ran an instruction, and refuses the step past the
    /// most a run can take.
    ///
    /// The law: a script has no backward jump. A step that answers `Ok(true)`
    /// has fetched one instruction of the script in force and left the position
    /// past it, and the script in force changes once, from the unlocking to the
    /// locking script, at a step that runs the locking script's opening
    /// instruction or ends the run. So a run takes at most one such step for
    /// each instruction of its two scripts, whatever each instruction does:
    /// a push, an opcode in a branch not taken, `OP_CODESEPARATOR` and every
    /// conditional move the position by one instruction, a top-level
    /// `OP_RETURN` moves it to the script's end, and a step that fails counts
    /// nothing and ends `validate`. The bound is
    ///
    /// ```text
    /// most(unlocking script) + most(locking script)
    /// ```
    ///
    /// where `most` of a script run from its chunk list is the list's length
    /// (not its byte length: a list built by hand may hold more chunks than
    /// the bytes it writes), and `most` of a script read in place is its
    /// length in bytes, an instruction being a byte at least. The margin is
    /// none: a script of one-byte instructions takes exactly the bound, and the
    /// refusal is the step after it, which no run of any script, mode or flag
    /// word takes. The pay-to-script-hash step and the second judgement of a
    /// coin from before Genesis each build a `Spend` of their own and are
    /// counted by it.
    ///
    /// The count is taken by the step and not by `validate`'s loop, so a
    /// caller that steps a `Spend` itself is held by it too; `validate`'s run
    /// of the two scripts (`Spend::run_scripts`) takes it at the same
    /// point of its steps. The refusal carries no resource
    /// limit, as the fetch's `cannot be read` does: it is a defect of the
    /// interpreter, failed closed, and no budget of the caller's.
    #[inline]
    fn count_step(&mut self) -> Result<bool, ScriptEvaluationError> {
        match self.steps_left.checked_sub(1) {
            Some(left) => {
                self.steps_left = left;
                Ok(true)
            }
            None => Err(self.steps_past_bound()),
        }
    }

    /// [`Spend::count_step`]'s refusal, out of the step's line.
    #[cold]
    #[inline(never)]
    fn steps_past_bound(&self) -> ScriptEvaluationError {
        self.error(&format!(
            "The interpreter took more steps than the {} instructions its scripts hold: a defect of the interpreter, not a verdict on the script.",
            self.step_bound()
        ))
    }
}

#[cfg(test)]
#[path = "step_bound_tests.rs"]
mod step_bound_tests;

#[cfg(test)]
#[path = "run_in_place_tests.rs"]
mod run_in_place_tests;
