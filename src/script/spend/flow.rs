//! The flow opcodes: the NOPs and their discouragement, `OP_VER`, the
//! conditionals (`OP_IF`, `OP_NOTIF`, `OP_VERIF`, `OP_VERNOTIF`, `OP_ELSE`,
//! `OP_ENDIF`), `OP_VERIFY` and `OP_RETURN`; the disabled-opcode rule.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use crate::script::{
    evaluation_error::ScriptEvaluationError,
    op::{opcode_to_name, OP_2DIV, OP_2MUL, OP_NOTIF, OP_VERNOTIF},
    script_num::ScriptNum,
};

use super::SpendRun;

/// `IsOpcodeDisabled` (interpreter.cpp:360-375): `OP_2MUL` and `OP_2DIV`
/// unless the UTXO was created after Chronicle. `OP_VER`, `OP_VERIF` and
/// `OP_VERNOTIF` are not "disabled" there but `BAD_OPCODE` when executed
/// before Chronicle, handled in their arms.
pub(super) fn is_opcode_disabled(op: u8, chronicle_opcodes: bool) -> bool {
    !chronicle_opcodes && matches!(op, OP_2MUL | OP_2DIV)
}

impl SpendRun<'_> {
    // The upgradable NOPs 0xb0-0xb9. Under DISCOURAGE_UPGRADABLE_NOPS an
    // executed one fails the script (interpreter.cpp:765-771 for NOP1,
    // NOP9, NOP10; 520-523 and 563-566 for CHECKLOCKTIMEVERIFY and
    // CHECKSEQUENCEVERIFY, NOPs for a post-Genesis UTXO and without their
    // flags; 606-700 for
    // NOP4-NOP8 before their Chronicle meanings). ts-sdk: "is
    // discouraged by verification flags".
    pub(super) fn op_upgradable_nop(&self, opcode: u8) -> Result<(), ScriptEvaluationError> {
        if self.pre_genesis_locks(opcode) {
            return self.pre_genesis_lock_time(opcode);
        }
        if self.discourage_upgradable_nops {
            return Err(self.discouraged_nop(opcode));
        }
        Ok(())
    }

    // 0xb3-0xb7: NOP4-NOP8 before Chronicle; OP_SUBSTR, OP_LEFT, OP_RIGHT,
    // OP_LSHIFTNUM, OP_RSHIFTNUM for a UTXO created after it
    // (interpreter.cpp:609-764; the NOP branch with the discouragement at
    // each arm's head). The gate is its own switch (bsv-rs#397): the default
    // mode runs them at every version, as the reference's default does
    // (`#skipUnavailablePreChronicleOpcode`, Spend.ts:827-828); under a word,
    // the word's UTXO_AFTER_CHRONICLE.
    pub(super) fn op_nop4_to_nop8(&mut self, opcode: u8) -> Result<(), ScriptEvaluationError> {
        if self.chronicle_opcodes {
            self.op_chronicle_splice(opcode)?;
        } else if self.discourage_upgradable_nops {
            return Err(self.discouraged_nop(opcode));
        }
        Ok(())
    }

    // The refusal of an upgradable NOP the verification flags discourage,
    // naming the opcode (`OP_NOP` for a byte with no name).
    fn discouraged_nop(&self, opcode: u8) -> ScriptEvaluationError {
        self.error(&format!(
            "{} is discouraged by verification flags.",
            opcode_to_name(opcode).unwrap_or("OP_NOP")
        ))
    }

    // OP_VER: four raw little-endian version bytes (Spend.ts:982-991).
    // Under a word only, the UTXO's era gates it (interpreter.cpp:598-608).
    pub(super) fn op_ver(&mut self) -> Result<(), ScriptEvaluationError> {
        if !self.chronicle_opcodes {
            return Err(self.error("OP_VER is disabled until Chronicle."));
        }
        self.push_stack(self.transaction_version.to_le_bytes().to_vec())?;
        Ok(())
    }

    pub(super) fn op_if(
        &mut self,
        opcode: u8,
        is_executing: bool,
    ) -> Result<(), ScriptEvaluationError> {
        let mut f_value = false;
        if is_executing {
            if self.stack.is_empty() {
                return Err(self.error(
                    "OP_IF and OP_NOTIF require at least one item on the stack when they are used!",
                ));
            }
            let buf = self.pop_stack()?;
            // MINIMALIF (interpreter.cpp:795-803, under the version
            // gate): the argument must be empty or exactly 0x01.
            if self.require_minimal_if && !(buf.is_empty() || buf == [1]) {
                return Err(self.error("OP_IF and OP_NOTIF require minimal truth values."));
            }
            f_value = ScriptNum::cast_to_bool(&buf);
            if opcode == OP_NOTIF {
                f_value = !f_value;
            }
        }
        if self.conditionals.op_if(f_value).is_err() {
            return Err(self.allocation_declined(size_of::<bool>()));
        }
        Ok(())
    }

    // OP_VERIF / OP_VERNOTIF (interpreter.cpp:773-812): for a UTXO created
    // after Chronicle, a conditional on "the top element is exactly the
    // transaction version as 4 little-endian bytes"; before Chronicle,
    // skipped when not executing (post-Genesis) and BAD_OPCODE when
    // executed. This arm runs whether or not the branch executes (the
    // opcodes sit in the OP_IF..OP_ENDIF range).
    pub(super) fn op_verif(
        &mut self,
        opcode: u8,
        is_executing: bool,
    ) -> Result<(), ScriptEvaluationError> {
        if !self.chronicle_opcodes {
            if !is_executing {
                return Ok(());
            }
            return Err(self.error(&format!(
                "{} is disabled until Chronicle.",
                opcode_to_name(opcode).unwrap_or("OP_VERIF")
            )));
        }
        let mut f_value = false;
        if is_executing {
            if self.stack.is_empty() {
                return Err(self.error(
                    "OP_VERIF and OP_VERNOTIF require at least one item on the stack when they are used!",
                ));
            }
            let buf = self.pop_stack()?;
            if buf.len() == 4 {
                f_value = buf == self.transaction_version.to_le_bytes();
            }
            if opcode == OP_VERNOTIF {
                f_value = !f_value;
            }
        }
        if self.conditionals.op_if(f_value).is_err() {
            return Err(self.allocation_declined(size_of::<bool>()));
        }
        Ok(())
    }

    pub(super) fn op_else(&mut self) -> Result<(), ScriptEvaluationError> {
        if self.conditionals.is_empty() {
            return Err(self.error("OP_ELSE requires a preceeding OP_IF."));
        }
        // A second OP_ELSE for one OP_IF is refused only for a coin created
        // after Genesis: the node gates SCRIPT_ERR_UNBALANCED_CONDITIONAL on
        // `utxo_after_genesis` (interpreter.cpp:827-830, read at :411;
        // conditional_tracker.cpp:51-55). A coin from before Genesis allows
        // any number.
        if self.conditionals.has_else() && self.utxo_after_genesis {
            return Err(self
                .error("OP_ELSE may only be used once for each OP_IF or OP_NOTIF after Genesis."));
        }
        self.conditionals.op_else();
        Ok(())
    }

    pub(super) fn op_endif(&mut self) -> Result<(), ScriptEvaluationError> {
        if self.conditionals.is_empty() {
            return Err(self.error("OP_ENDIF requires a preceeding OP_IF."));
        }
        self.conditionals.op_endif();
        Ok(())
    }

    pub(super) fn op_verify(&mut self) -> Result<(), ScriptEvaluationError> {
        if self.stack.is_empty() {
            return Err(self.error("OP_VERIFY requires at least one item to be on the stack."));
        }
        let f_value = ScriptNum::cast_to_bool(self.stack_top()?);
        if !f_value {
            return Err(self.error("OP_VERIFY requires the top stack value to be truthy."));
        }
        self.pop_stack()?;
        Ok(())
    }

    pub(super) fn op_return(&mut self) -> Result<(), ScriptEvaluationError> {
        self.pre_genesis_return()?;
        // After Genesis (interpreter.cpp:856-871): at the top level the
        // script ends successfully, whatever follows; inside a conditional,
        // execution stops but the walk continues, so the conditionals must
        // still balance and every later opcode must still parse (`482`).
        if self.conditionals.is_empty() {
            // On the Bytes program the rest is counted with the cursor from the
            // OP_RETURN and the byte position set to the script's end (design
            // row 14); on the Chunks program the chunk count is the end. Either way `program_counter` lands on the
            // instruction count after the step's final increment, so a later
            // error's `pc` is identical.
            if let Some(held) = self.active_source_bytes() {
                let bytes = held.as_slice();
                let total = self
                    .program_counter
                    .saturating_add(crate::script::cursor::count_from(
                        bytes,
                        self.byte_pos,
                        self.lex_depth,
                    ));
                self.program_counter = total.saturating_sub(1);
                self.byte_pos = bytes.len();
                self.bytes_jumped = true;
                return Ok(());
            }
            let end = self.active_chunk_len();
            self.program_counter = end;
            // Counteract the final increment
            if self.program_counter > 0 {
                self.program_counter -= 1;
            }
        } else {
            self.returning = true;
        }
        Ok(())
    }
}
