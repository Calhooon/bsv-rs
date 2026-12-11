//! The interpreter's step: `Spend::step`, one instruction of the walk. Split out of
//! `mod.rs` to keep that file under the 800-line ratchet ceiling (#1319); the method
//! is unchanged.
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
    pub fn step(&mut self) -> Result<bool, ScriptEvaluationError> {
        if let Some(limit) = self.resource_declined {
            return Err(self.resource_declined_error(limit));
        }
        if let Some(attempted) = self.work_declined {
            return Err(self.work_error(attempted));
        }
        // Check memory limits — a LOCAL budget, reported as a resource limit
        // (the reference's `ScriptResourceLimitError`), never as a verdict on
        // the script. The default mode's, each stack apart; under a word every
        // growth is charged to the node's count before it happens instead
        // (`charge`).
        if self.flags.is_none() {
            let limit = self.memory_limit();
            if self.stack_mem > limit {
                return Err(self.resource_error(ScriptResource::Stack, self.stack_mem));
            }
            if self.alt_stack_mem > limit {
                return Err(self.resource_error(ScriptResource::AltStack, self.alt_stack_mem));
            }
        }

        // Switch from unlocking to locking script when unlocking is complete.
        // ts-sdk parity: conditionals must be terminated, the alt stack is
        // cleared, and the last code separator does not carry across scripts.
        // Under a word the node's count keeps the cleared alt stack's charge
        // (`node_mem`): the reference drops the unlocking script's alt stack
        // without releasing it.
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
            {
                self.byte_pos = 0;
                self.lex_depth = 0;
                self.codesep_byte = 0;
            }
        }

        // One read of the program's kind a step (#601): each arm asks whether
        // the script in force is done, charges the step, fetches its
        // instruction and runs it. The handle is an `Arc` clone, so `data`
        // borrows it, not `self`, for the `&mut self` calls of the run (as the
        // chunk path has cloned its `Arc` per step since #331).
        match self.active_handle() {
            // The chunk at `program_counter`; none left, the script is done.
            ActiveHandle::Chunks(chunks, truncated) => {
                let Some(operation) = chunks.get(self.program_counter) else {
                    return Ok(false);
                };
                self.charge_step()?;
                let is_truncated = truncated == Some(self.program_counter);
                self.run_instruction(operation.op, operation.data.as_deref(), is_truncated)?;
            }
            // The cursor's read at `byte_pos` (design row 4), which answers
            // `None` at the script's end and nowhere else: the one bounds read
            // of the step.
            ActiveHandle::Bytes(bytes) => {
                let mut depth = self.lex_depth;
                let Some(op) = crate::script::cursor::next_op(&bytes, self.byte_pos, &mut depth)
                else {
                    return Ok(false);
                };
                self.charge_step()?;
                self.bytes_jumped = false;
                let data = match op.data {
                    Some(range) => match bytes.get(range) {
                        Some(slice) => Some(slice),
                        // The cursor names a range inside the script, so a miss
                        // is unreachable; it fails closed as an invalid script
                        // (an error with no resource limit), never a pass and
                        // never a panic.
                        None => {
                            return Err(self.error(&format!(
                                "The script cannot be read at byte {} (pc={}).",
                                self.byte_pos, self.program_counter
                            )))
                        }
                    },
                    None => None,
                };
                self.run_instruction(op.op, data, op.truncated)?;
                // Commit the byte position and the lexical depth of a
                // successful step (design row 25), unless a top-level
                // `OP_RETURN` already moved the byte position to the script's
                // end (`bytes_jumped`, design row 14).
                if !self.bytes_jumped {
                    self.byte_pos = op.next;
                    self.lex_depth = depth;
                }
            }
        }
        Ok(true)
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

    /// Runs one fetched instruction, the same for both programs: the checks
    /// made whether it executes or not, then the push or the opcode, then the
    /// instruction counter. Inlined into each arm of [`Spend::step`], so the
    /// program's kind is read once a step and not again here.
    #[inline(always)]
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
}
