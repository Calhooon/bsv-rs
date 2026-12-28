//! The stack opcodes: the alt stack moves and the main stack's drops, dups,
//! overs, rotations, swaps, picks and rolls.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use crate::script::{
    evaluation_error::ScriptEvaluationError,
    op::{opcode_to_name, OP_ROLL},
    script_num::ScriptNum,
};

use super::num::{Num, Number};
use super::Spend;

impl Spend {
    pub(super) fn op_toaltstack(&mut self) -> Result<(), ScriptEvaluationError> {
        if self.stack.is_empty() {
            return Err(self.error("OP_TOALTSTACK requires at least one item to be on the stack."));
        }
        let item = self.pop_stack()?;
        self.push_alt_stack(item)?;
        Ok(())
    }

    pub(super) fn op_fromaltstack(&mut self) -> Result<(), ScriptEvaluationError> {
        if self.alt_stack.is_empty() {
            return Err(
                self.error("OP_FROMALTSTACK requires at least one item to be on the alt stack.")
            );
        }
        let item = self.pop_alt_stack()?;
        self.push_stack(item)?;
        Ok(())
    }

    pub(super) fn op_2drop(&mut self) -> Result<(), ScriptEvaluationError> {
        if self.stack.len() < 2 {
            return Err(self.error("OP_2DROP requires at least two items to be on the stack."));
        }
        self.pop_stack()?;
        self.pop_stack()?;
        Ok(())
    }

    pub(super) fn op_2dup(&mut self) -> Result<(), ScriptEvaluationError> {
        if self.stack.len() < 2 {
            return Err(self.error("OP_2DUP requires at least two items to be on the stack."));
        }
        let buf1 = self.copy_element(self.stack_top_n(2)?)?;
        let buf2 = self.copy_element(self.stack_top()?)?;
        self.push_stack(buf1)?;
        self.push_stack(buf2)?;
        Ok(())
    }

    pub(super) fn op_3dup(&mut self) -> Result<(), ScriptEvaluationError> {
        if self.stack.len() < 3 {
            return Err(self.error("OP_3DUP requires at least three items to be on the stack."));
        }
        let buf1 = self.copy_element(self.stack_top_n(3)?)?;
        let buf2 = self.copy_element(self.stack_top_n(2)?)?;
        let buf3 = self.copy_element(self.stack_top()?)?;
        self.push_stack(buf1)?;
        self.push_stack(buf2)?;
        self.push_stack(buf3)?;
        Ok(())
    }

    pub(super) fn op_2over(&mut self) -> Result<(), ScriptEvaluationError> {
        if self.stack.len() < 4 {
            return Err(self.error("OP_2OVER requires at least four items to be on the stack."));
        }
        let buf1 = self.copy_element(self.stack_top_n(4)?)?;
        let buf2 = self.copy_element(self.stack_top_n(3)?)?;
        self.push_stack(buf1)?;
        self.push_stack(buf2)?;
        Ok(())
    }

    pub(super) fn op_2rot(&mut self) -> Result<(), ScriptEvaluationError> {
        if self.stack.len() < 6 {
            return Err(self.error("OP_2ROT requires at least six items to be on the stack."));
        }
        let x6 = self.pop_stack()?;
        let x5 = self.pop_stack()?;
        let (x2, x1) = self.pop_four_push_upper_pair()?;
        self.push_stack(x5)?;
        self.push_stack(x6)?;
        self.push_stack(x1)?;
        self.push_stack(x2)?;
        Ok(())
    }

    pub(super) fn op_2swap(&mut self) -> Result<(), ScriptEvaluationError> {
        if self.stack.len() < 4 {
            return Err(self.error("OP_2SWAP requires at least four items to be on the stack."));
        }
        let (x2, x1) = self.pop_four_push_upper_pair()?;
        self.push_stack(x1)?;
        self.push_stack(x2)?;
        Ok(())
    }

    // The four top items x1 x2 x3 x4 (x4 on top) popped and x3 x4 pushed back
    // in that order: the step `OP_2ROT` and `OP_2SWAP` share. The lower pair
    // is returned for the caller to push where its opcode puts it.
    fn pop_four_push_upper_pair(&mut self) -> Result<(Vec<u8>, Vec<u8>), ScriptEvaluationError> {
        let x4 = self.pop_stack()?;
        let x3 = self.pop_stack()?;
        let x2 = self.pop_stack()?;
        let x1 = self.pop_stack()?;
        self.push_stack(x3)?;
        self.push_stack(x4)?;
        Ok((x2, x1))
    }

    pub(super) fn op_ifdup(&mut self) -> Result<(), ScriptEvaluationError> {
        if self.stack.is_empty() {
            return Err(self.error("OP_IFDUP requires at least one item to be on the stack."));
        }
        // The scan reads the whole element and leaves it in place, so a script
        // can have it read again by every OP_IFDUP: its bytes are charged
        // before it is copied or read (#1899).
        let scanned = self.stack_top()?.len() as u64;
        self.charge_work(scanned)?;
        let top = self.copy_element(self.stack_top()?)?;
        if ScriptNum::cast_to_bool(&top) {
            self.push_stack(top)?;
        }
        Ok(())
    }

    pub(super) fn op_depth(&mut self) -> Result<(), ScriptEvaluationError> {
        let depth = Num::from_u64(self.stack.len() as u64);
        self.push_stack(depth.encode())?;
        Ok(())
    }

    pub(super) fn op_drop(&mut self) -> Result<(), ScriptEvaluationError> {
        if self.stack.is_empty() {
            return Err(self.error("OP_DROP requires at least one item to be on the stack."));
        }
        self.pop_stack()?;
        Ok(())
    }

    pub(super) fn op_dup(&mut self) -> Result<(), ScriptEvaluationError> {
        if self.stack.is_empty() {
            return Err(self.error("OP_DUP requires at least one item to be on the stack."));
        }
        let top = self.copy_element(self.stack_top()?)?;
        self.push_stack(top)?;
        Ok(())
    }

    pub(super) fn op_nip(&mut self) -> Result<(), ScriptEvaluationError> {
        if self.stack.len() < 2 {
            return Err(self.error("OP_NIP requires at least two items to be on the stack."));
        }
        let top = self.pop_stack()?;
        self.pop_stack()?;
        self.push_stack(top)?;
        Ok(())
    }

    pub(super) fn op_over(&mut self) -> Result<(), ScriptEvaluationError> {
        if self.stack.len() < 2 {
            return Err(self.error("OP_OVER requires at least two items to be on the stack."));
        }
        let second = self.copy_element(self.stack_top_n(2)?)?;
        self.push_stack(second)?;
        Ok(())
    }

    pub(super) fn op_pick_roll(&mut self, opcode: u8) -> Result<(), ScriptEvaluationError> {
        self.require_two_items(opcode, "OP_PICK/ROLL")?;
        let n_bytes = self.pop_stack()?;
        let bn = self.read_number(&n_bytes)?;

        let n = bn.to_i64().unwrap_or(i64::MAX);
        let depth = i64::try_from(self.stack.len()).unwrap_or(i64::MAX);
        let refusal = || {
            self.error(&format!(
                "{} requires the top stack element to be 0 or a positive number less than the current size of the stack.",
                opcode_to_name(opcode).unwrap_or("OP_PICK/ROLL")
            ))
        };
        // The range test, then the conversion it makes exact on every target:
        // one refusal for both.
        let (false, Ok(n_idx)) = (n < 0 || n >= depth, usize::try_from(n)) else {
            return Err(refusal());
        };
        // The item's index from the bottom: below the depth by the range test,
        // so the read is there; a miss is the same refusal.
        let at = self.stack.len().saturating_sub(n_idx + 1);
        if self.stack.get(at).is_none() {
            return Err(refusal());
        }

        // OP_PICK copies the item to the top, OP_ROLL moves it there
        if opcode == OP_ROLL {
            // The removal shifts every slot above the item down one, so the work
            // stands in proportion to the roll's depth, not the one unit a step
            // charges; charge the shifted slots before the move so a configured
            // budget bounds the total slots a run shuffles, and the moved item is
            // taken from the stack rather than copied, so a declined roll copies
            // nothing (#1899). No budget charges nothing, as before.
            self.charge_work(n_idx as u64)?;
            let removed = self.stack.remove(at);
            self.stack_mem -= removed.len();
            self.release(removed.len());
            self.push_stack(removed)
        } else {
            let source = self.stack.get(at).ok_or_else(refusal)?;
            let item = self.copy_element(source)?;
            self.push_stack(item)
        }
    }

    pub(super) fn op_rot(&mut self) -> Result<(), ScriptEvaluationError> {
        if self.stack.len() < 3 {
            return Err(self.error("OP_ROT requires at least three items to be on the stack."));
        }
        let x3 = self.pop_stack()?;
        let x2 = self.pop_stack()?;
        let x1 = self.pop_stack()?;
        self.push_stack(x2)?;
        self.push_stack(x3)?;
        self.push_stack(x1)?;
        Ok(())
    }

    pub(super) fn op_swap(&mut self) -> Result<(), ScriptEvaluationError> {
        if self.stack.len() < 2 {
            return Err(self.error("OP_SWAP requires at least two items to be on the stack."));
        }
        let x2 = self.pop_stack()?;
        let x1 = self.pop_stack()?;
        self.push_stack(x2)?;
        self.push_stack(x1)?;
        Ok(())
    }

    pub(super) fn op_tuck(&mut self) -> Result<(), ScriptEvaluationError> {
        if self.stack.len() < 2 {
            return Err(self.error("OP_TUCK requires at least two items to be on the stack."));
        }
        let top = self.copy_element(self.stack_top()?)?;
        let len = top.len();
        self.stack
            .try_reserve(1)
            .map_err(|_| self.allocation_declined(len))?;
        self.reserve_stack(len)?;
        let insert_idx = self.stack.len() - 2;
        self.stack.insert(insert_idx, top);
        self.stack_mem += len;
        Ok(())
    }
}
