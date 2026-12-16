//! The arithmetic opcodes on script numbers: the unary ones, the binary ones
//! and comparisons, and `OP_WITHIN`.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use crate::script::{
    evaluation_error::ScriptEvaluationError,
    op::{opcode_to_name, OP_DIV, OP_MOD, OP_NUMEQUALVERIFY},
    script_num::ScriptNum,
};

#[cfg_attr(
    feature = "a8-numbers",
    allow(
        unused_imports,
        reason = "`Number`'s infallible arms are the default build's alone (#514)"
    )
)]
use super::num::{Num, Number};
use super::Spend;

impl Spend {
    // OP_2MUL / OP_2DIV run at every version by default (Spend.ts:828,
    // :1494-1536). Under a word the UTXO's era gates them in `step`
    // (interpreter.cpp:1247-1254, :360-375).
    pub(super) fn op_unary_number(&mut self, opcode: u8) -> Result<(), ScriptEvaluationError> {
        if self.stack.is_empty() {
            return Err(self.error(&format!(
                "{} requires at least one item to be on the stack.",
                opcode_to_name(opcode).unwrap_or("OP")
            )));
        }
        let buf = self.pop_stack()?;
        let lens = [buf.len()];
        self.arithmetic_room(opcode, &[&buf])?;
        let n = self.read_number(&buf)?;
        drop(buf);

        // Owned arithmetic: the result takes the operand's digits
        // (`num.rs`, bsv-rs#374).
        #[cfg(not(feature = "a8-numbers"))]
        let n = n.unary(opcode);
        // the engine's refusal a decline (#514, the design's section 2.2)
        #[cfg(feature = "a8-numbers")]
        let n = self.unary_result(n, opcode, &lens)?;
        self.push_arithmetic_result(opcode, &lens, n)
    }

    pub(super) fn op_binary_number(&mut self, opcode: u8) -> Result<(), ScriptEvaluationError> {
        self.require_two_items(opcode, "OP")?;
        let buf2 = self.pop_stack()?;
        let buf1 = self.pop_stack()?;
        let lens = [buf1.len(), buf2.len()];
        self.arithmetic_room(opcode, &[&buf1, &buf2])?;
        // The top operand read first, as the reference reads `bn2` first
        // (`Spend.ts:1560-1561`); each operand's bytes leave as its number
        // arrives (bsv-rs#374), the number held in their place.
        let bn2 = self.read_number_holding(&buf2, lens[0] as u64)?;
        drop(buf2);
        let bn1 = self.read_number_holding(&buf1, lens[1] as u64)?;
        drop(buf1);

        match opcode {
            OP_DIV if bn2.is_zero() => return Err(self.error("OP_DIV cannot divide by zero!")),
            OP_MOD if bn2.is_zero() => return Err(self.error("OP_MOD cannot divide by zero!")),
            _ => {}
        }
        // Owned where the engine reuses an operand's digits for the result.
        #[cfg(not(feature = "a8-numbers"))]
        let result = bn1.binary(bn2, opcode);
        #[cfg(feature = "a8-numbers")]
        let result = self.binary_result(bn1, bn2, opcode, &lens)?;
        self.push_arithmetic_result(opcode, &lens, result)?;

        if opcode == OP_NUMEQUALVERIFY {
            if !ScriptNum::cast_to_bool(self.stack_top()?) {
                return Err(
                    self.error("OP_NUMEQUALVERIFY requires the top stack item to be truthy.")
                );
            }
            self.pop_stack()?;
        }
        Ok(())
    }

    pub(super) fn op_within(&mut self) -> Result<(), ScriptEvaluationError> {
        if self.stack.len() < 3 {
            return Err(self.error("OP_WITHIN requires at least three items to be on the stack."));
        }
        // Each operand read as it is popped, as the reference reads them
        // (`Spend.ts:1628-1630`): the verdicts in the same order, the others
        // still on the stack while one is read.
        let max_bn = self.pop_number()?;
        let min_bn = self.pop_number()?;
        let x_bn = self.pop_number()?;

        let in_range = x_bn >= min_bn && x_bn < max_bn;
        self.push_stack(if in_range { vec![1] } else { vec![] })?;
        Ok(())
    }
}

impl Spend {
    /// The top element popped and read as a script number.
    fn pop_number(&mut self) -> Result<Num, ScriptEvaluationError> {
        let bytes = self.pop_stack()?;
        self.read_number(&bytes)
    }
}
