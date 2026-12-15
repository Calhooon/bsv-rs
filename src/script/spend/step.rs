//! The interpreter's step: `Spend::step`, one instruction of the walk. Split out of
//! `mod.rs` to keep that file under the 800-line ratchet ceiling (#1319), and cut by
//! extraction in place into its stages, in the order they run (#1323): the stops, the
//! switch to the locking script, the work charge, the fetch, the instruction's checks
//! and its run, the byte position's commit, the step count.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]
use super::{
    is_minimal_push, is_opcode_disabled, opcode_to_name, ActiveHandle, ExecutionContext,
    ScriptEvaluationError, ScriptResource, Spend, MAX_SCRIPT_ELEMENT_SIZE, OP_ENDIF, OP_IF,
    OP_PUSHDATA4,
};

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

        // Are we done with the script in force? (The chunk index past the list,
        // or the byte cursor at the end: `program.rs`.)
        if self.at_script_end() {
            return Ok(false);
        }

        self.charge_work(1)?;
        #[cfg(all(feature = "a8-read-in-place", feature = "internal-test-doors"))]
        {
            self.step_marker += 1;
        }
        #[cfg(feature = "a8-read-in-place")]
        {
            self.bytes_jumped = false;
        }

        self.fetch_and_run()?;
        self.count_step()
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
            #[cfg(feature = "a8-read-in-place")]
            {
                self.byte_pos = 0;
                self.lex_depth = 0;
                self.codesep_byte = 0;
            }
        }
        Ok(())
    }

    /// Fetches the instruction of the program in force, runs it, and commits
    /// the byte position of the `Bytes` program.
    ///
    /// The fetch reads the chunk at `program_counter` (the `Chunks` program),
    /// or the cursor's read at `byte_pos` (the `Bytes` program; design row 4).
    /// The handle is an `Arc` clone so `data` borrows it, not `self`, for the
    /// `&mut self` calls of the run (as the chunk path has cloned its `Arc` per
    /// step since #331).
    #[inline]
    fn fetch_and_run(&mut self) -> Result<(), ScriptEvaluationError> {
        let handle = self.active_handle();
        #[cfg(feature = "a8-read-in-place")]
        let mut next_bytes: Option<(usize, i64)> = None;
        let (current_opcode, data, is_truncated): (u8, Option<&[u8]>, bool) = match &handle {
            ActiveHandle::Chunks(chunks, truncated) => {
                let Some(operation) = chunks.get(self.program_counter) else {
                    return Err(self.chunk_unreadable());
                };
                (
                    operation.op,
                    operation.data.as_deref(),
                    *truncated == Some(self.program_counter),
                )
            }
            #[cfg(feature = "a8-read-in-place")]
            ActiveHandle::Bytes(bytes) => {
                let mut depth = self.lex_depth;
                // `at_script_end` already confirmed an instruction remains
                // (`byte_pos < bytes.len()`), so a miss is unreachable; it fails
                // closed as an invalid script (an error with no resource limit),
                // never a pass and never a panic.
                let unreadable = || {
                    format!(
                        "The script cannot be read at byte {} (pc={}).",
                        self.byte_pos, self.program_counter
                    )
                };
                let Some(op) = crate::script::cursor::next_op(bytes, self.byte_pos, &mut depth)
                else {
                    return Err(self.error(&unreadable()));
                };
                let data = match op.data {
                    Some(range) => match bytes.get(range) {
                        Some(slice) => Some(slice),
                        None => return Err(self.error(&unreadable())),
                    },
                    None => None,
                };
                next_bytes = Some((op.next, depth));
                (op.op, data, op.truncated)
            }
        };

        self.run_instruction(current_opcode, data, is_truncated)?;
        // Commit the byte position and the lexical depth of a successful step
        // (design row 25), unless a top-level `OP_RETURN` already moved the byte
        // position to the script's end (`bytes_jumped`, design row 14).
        #[cfg(feature = "a8-read-in-place")]
        if let ActiveHandle::Bytes(_) = handle {
            if let Some((next, depth)) = next_bytes {
                if !self.bytes_jumped {
                    self.byte_pos = next;
                    self.lex_depth = depth;
                }
            }
        }
        Ok(())
    }

    /// The `Chunks` program's refusal of a chunk index past its list.
    /// `at_script_end` already confirmed a chunk remains (`program_counter <
    /// chunks.len()`), so it is unreachable; it fails closed as an invalid
    /// script, as the `Bytes` program's miss does, never a pass and never a
    /// panic.
    #[cold]
    fn chunk_unreadable(&self) -> ScriptEvaluationError {
        self.error(&format!(
            "The script cannot be read at chunk {}.",
            self.program_counter
        ))
    }

    /// Runs one fetched instruction: the checks made whether it executes or
    /// not (the truncated push, the era's check before it, the oversized push,
    /// the disabled opcodes), then the push or the opcode, then the era's check
    /// after it and the instruction counter.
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
    /// The count is here and not in `validate`, so a caller that steps a
    /// `Spend` itself is held by it too. The refusal carries no resource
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
