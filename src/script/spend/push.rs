//! The push opcodes: the small-integer constants (`OP_1NEGATE`, `OP_0`,
//! `OP_1`-`OP_16`) as their one-byte or empty encodings, the data pushes, and
//! the minimal-push rule.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use crate::script::{
    evaluation_error::ScriptEvaluationError,
    op::{OP_1, OP_1NEGATE, OP_PUSHDATA1, OP_PUSHDATA2},
};

use super::SpendRun;

/// Checks whether an instruction `(op, data)` uses minimal push encoding, the
/// same rule the chunk path read from a `ScriptChunk` (design row 9): a slice
/// of the script's bytes on the `Bytes` path, the chunk's own data on the
/// `Chunks` path.
pub(super) fn is_minimal_push(op: u8, data: Option<&[u8]>) -> bool {
    let Some(data) = data else { return true };

    match data {
        [value @ 1..=16] => return op == OP_1 + (value - 1),
        [0x81] => return op == OP_1NEGATE,
        _ => {}
    }

    if data.len() <= 75 {
        return op as usize == data.len();
    }

    if data.len() <= 255 {
        return op == OP_PUSHDATA1;
    }

    if data.len() <= 65535 {
        return op == OP_PUSHDATA2;
    }

    true
}

impl SpendRun<'_> {
    /// Pushes -1 as a script number: its magnitude 1 with the sign bit set,
    /// one byte.
    pub(super) fn op_1negate(&mut self) -> Result<(), ScriptEvaluationError> {
        self.push_stack_copy(&[0x81])?;
        Ok(())
    }

    /// Pushes 0 as a script number: no bytes.
    pub(super) fn op_0(&mut self) -> Result<(), ScriptEvaluationError> {
        self.push_stack_copy(&[])?;
        Ok(())
    }

    /// Pushes `OP_1` to `OP_16`'s value as a script number: one byte, the
    /// value itself (1 to 16, below the sign bit).
    pub(super) fn op_small_integer(&mut self, opcode: u8) -> Result<(), ScriptEvaluationError> {
        self.push_stack_copy(&[opcode - OP_1 + 1])?;
        Ok(())
    }

    pub(super) fn op_push_data(
        &mut self,
        data: Option<&[u8]>,
    ) -> Result<(), ScriptEvaluationError> {
        // Direct push opcodes - should have data
        let element = self.copy_element(data.unwrap_or_default())?;
        self.push_stack(element)?;
        Ok(())
    }
}
