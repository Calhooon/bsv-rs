//! The stack opcodes: the alt stack moves and the main stack's drops, dups,
//! overs, rotations, swaps, picks and rolls.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use crate::script::{
    evaluation_error::ScriptEvaluationError,
    op::{opcode_to_name, OP_ROLL},
    script_num::ScriptNum,
};

use super::num::{Num, Number};
use super::SpendRun;

impl SpendRun<'_> {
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
        self.push_copies_of(2, 2)
    }

    pub(super) fn op_3dup(&mut self) -> Result<(), ScriptEvaluationError> {
        if self.stack.len() < 3 {
            return Err(self.error("OP_3DUP requires at least three items to be on the stack."));
        }
        self.push_copies_of(3, 3)
    }

    pub(super) fn op_2over(&mut self) -> Result<(), ScriptEvaluationError> {
        if self.stack.len() < 4 {
            return Err(self.error("OP_2OVER requires at least four items to be on the stack."));
        }
        self.push_copies_of(4, 2)
    }

    /// Copies `count` items to the top in their order, the first the `n`th
    /// from the top: each copy pushed before the next is made, which leaves
    /// the next item `n`th from the top in its turn, so the memory budget is
    /// asked for one copy at a time and counts those before it.
    fn push_copies_of(&mut self, n: usize, count: usize) -> Result<(), ScriptEvaluationError> {
        for _ in 0..count {
            self.push_copy_of_item(n)?;
        }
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
        // `cast_to_bool` scans the top element, which OP_IFDUP leaves in place,
        // so the same element can be re-scanned by every OP_IFDUP; charge the
        // bytes scanned before the scan so a configured budget bounds the total
        // read, not the one unit a step charges (#1899). No budget charges
        // nothing, as before.
        let top_len = self.stack_top()?.len() as u64;
        self.charge_work(top_len)?;
        if ScriptNum::cast_to_bool(self.stack_top()?) {
            self.push_copy_of_item(1)?;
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
        self.push_copy_of_item(1)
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
        self.push_copy_of_item(2)
    }

    pub(super) fn op_pick_roll(&mut self, opcode: u8) -> Result<(), ScriptEvaluationError> {
        self.require_two_items(opcode, "OP_PICK/ROLL")?;
        let n_bytes = self.pop_stack()?;
        let bn = self.read_number(&n_bytes)?;
        drop(n_bytes);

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
            // `Vec::remove` shifts every slot above `at` down one, so the work
            // stands in proportion to the roll's depth, not the one unit a step
            // charges; charge the shifted slots before the move so a configured
            // budget bounds the total slots a run shuffles (#1899). No budget
            // charges nothing, as before.
            self.charge_work(n_idx as u64)?;
            let removed = self.stack.remove(at);
            self.stack_mem -= removed.len();
            self.release(removed.len());
            self.push_stack(removed)
        } else {
            self.push_copy_of_item(n_idx + 1)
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
        let top = self.copy_of_item(1)?;
        let len = top.len();
        // OP_TUCK inserts rather than pushes, so it charges its copied bytes
        // here (as `push_stack` does for every other element written).
        self.charge_stack_bytes(len)?;
        self.reserve_stack(len, false)?;
        let insert_idx = self.stack.len() - 2;
        self.stack.insert(insert_idx, top);
        self.stack_mem += len;
        Ok(())
    }
}
