//! The main and the alt stack: push, pop and peek, and the memory each
//! element is charged (the memory budget in every mode, and the node's count
//! under a word).
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use crate::primitives::to_hex;
use crate::script::evaluation_error::{ScriptEvaluationError, ScriptResource};
use crate::script::op::opcode_to_name;

use super::arithmetic_room::RESERVATION_FLOOR;
use super::limits::{element_bytes, reserve_slots};
use super::SpendRun;

/// The bytes `count` elements' vector headers take in a stack's slots or in a
/// list, beside the elements' own.
pub(super) const fn slot_bytes(count: usize) -> u64 {
    (count as u64).saturating_mul(size_of::<Vec<u8>>() as u64)
}

impl SpendRun<'_> {
    /// A refusal of this evaluation, with its state at the refusal but the two
    /// stacks and the condition snapshot, which the door the refusal leaves by
    /// fills ([`with_the_stacks`](Self::with_the_stacks)).
    pub(super) fn error(&self, message: &str) -> ScriptEvaluationError {
        ScriptEvaluationError::new(
            message,
            to_hex(&self.source_txid),
            self.source_output_index,
            self.context,
            self.program_counter,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            self.stack_mem,
            self.alt_stack_mem,
        )
    }

    /// `error` with the two stacks and the condition snapshot as the refusal
    /// left them, at the doors a run leaves by (`step`, `validate`): the refused
    /// step has released all it held off the stacks by then, so the copy, an
    /// allocation as large as the stacks are, joins the stacks alone. The two
    /// stacks are made where the memory budget holds them beside the stacks and
    /// left out where it does not (`stack_mem` and `alt_stack_mem` say what they
    /// held); the condition snapshot is always filled here, so the refusal
    /// carried in the run holds no copy of it before it is surfaced.
    #[cold]
    pub(super) fn with_the_stacks(
        &self,
        mut error: ScriptEvaluationError,
    ) -> ScriptEvaluationError {
        error.if_stack = self.conditionals.condition_snapshot();
        if self.holds_a_copy_of_the_stacks() {
            error.stack = snapshot(&self.stack);
            error.alt_stack = snapshot(&self.alt_stack);
        }
        error
    }

    // ========================================================================
    // Stack Helpers
    // ========================================================================

    /// Charges `len` bytes to the work budget before an element joins a stack,
    /// so a caller's `work_limit` bounds the running cost of the size-dependent
    /// opcodes whose output or copy is proportional to the bytes they write:
    /// a big-number arithmetic result, a concatenation or `OP_NUM2BIN` build, a
    /// bitwise result, and every element copy (`OP_DUP` and its kin). An
    /// operand an opcode later reads was itself written by such a push, so the
    /// whole class is bounded at this one point; the charge is a byte count, a
    /// loose multiple of the real cost that the bounded operand size keeps a
    /// true bound on elapsed work, never a clock. Every charge precedes its
    /// work, and without a budget the charge is a no-op and the default mode is
    /// unchanged. A repositioning stack op counts the bytes it writes back, a
    /// conservative upper bound on its move.
    pub(super) fn charge_stack_bytes(&mut self, len: usize) -> Result<(), ScriptEvaluationError> {
        self.charge_work(len as u64)
    }

    pub(super) fn push_stack(&mut self, item: Vec<u8>) -> Result<(), ScriptEvaluationError> {
        self.charge_stack_bytes(item.len())?;
        self.reserve_stack(item.len(), false)?;
        self.stack_mem += item.len();
        self.stack.push(item);
        Ok(())
    }

    /// Pushes a copy of `item`, the memory budget asked for it first
    /// ([`copy_room`](Self::copy_room)).
    pub(super) fn push_stack_copy(&mut self, item: &[u8]) -> Result<(), ScriptEvaluationError> {
        self.copy_room(item.len())?;
        let copy = self.copy_element(item)?;
        self.push_stack(copy)
    }

    /// Pushes a copy of the `n`th item from the top.
    pub(super) fn push_copy_of_item(&mut self, n: usize) -> Result<(), ScriptEvaluationError> {
        let item = self.stack_top_n(n)?;
        let copy = if self.fits(element_bytes(item.len())) {
            self.copy_element(item)?
        } else {
            self.copy_of_item(n)?
        };
        self.push_stack(copy)
    }

    /// A copy of the `n`th item from the top, for the caller to put on the
    /// stack, the memory budget asked for it first
    /// ([`copy_room`](Self::copy_room)).
    pub(super) fn copy_of_item(&mut self, n: usize) -> Result<Vec<u8>, ScriptEvaluationError> {
        let len = self.stack_top_n(n)?.len();
        self.copy_room(len)?;
        self.copy_element(self.stack_top_n(n)?)
    }

    /// Room in the memory budget for a copy of `len` bytes about to join a
    /// stack. Where there is room the copy is made and its push asks the rest,
    /// the work budget and then the node's count; where there is none the run
    /// ends here, with the refusal the push would have made first if it has one.
    #[inline]
    fn copy_room(&mut self, len: usize) -> Result<(), ScriptEvaluationError> {
        if self
            .over_budget(ScriptResource::Stack, element_bytes(len))
            .is_none()
        {
            return Ok(());
        }
        self.charge_stack_bytes(len)?;
        self.element_room(0, len)
    }

    pub(super) fn pop_stack(&mut self) -> Result<Vec<u8>, ScriptEvaluationError> {
        let Some(item) = self.stack.pop() else {
            return Err(self.error("Attempted to pop from an empty stack."));
        };
        self.stack_mem -= item.len();
        self.release(item.len());
        Ok(item)
    }

    pub(super) fn stack_top(&self) -> Result<&Vec<u8>, ScriptEvaluationError> {
        self.stack
            .last()
            .ok_or_else(|| self.error("Stack is empty."))
    }

    #[inline]
    pub(super) fn stack_top_n(&self, n: usize) -> Result<&Vec<u8>, ScriptEvaluationError> {
        // The `n`th item from the top, `n` from 1; an `n` of 0 names no item
        // and is refused as an underflow too.
        let item = self
            .stack
            .len()
            .checked_sub(n)
            .and_then(|at| self.stack.get(at));
        item.ok_or_else(|| {
            self.error(&format!(
                "Stack underflow accessing element at index {}. Stack length is {}.",
                n,
                self.stack.len()
            ))
        })
    }

    /// The guard of a two-operand opcode: `<name> requires at least two items
    /// to be on the stack.` when the stack holds fewer than two.
    pub(super) fn require_two_items(
        &self,
        opcode: u8,
        fallback: &str,
    ) -> Result<(), ScriptEvaluationError> {
        if self.stack.len() < 2 {
            return Err(self.error(&format!(
                "{} requires at least two items to be on the stack.",
                opcode_to_name(opcode).unwrap_or(fallback)
            )));
        }
        Ok(())
    }

    pub(super) fn push_alt_stack(&mut self, item: Vec<u8>) -> Result<(), ScriptEvaluationError> {
        self.charge_stack_bytes(item.len())?;
        self.reserve_stack(item.len(), true)?;
        self.alt_stack_mem += item.len();
        self.alt_stack.push(item);
        Ok(())
    }

    pub(super) fn pop_alt_stack(&mut self) -> Result<Vec<u8>, ScriptEvaluationError> {
        let Some(item) = self.alt_stack.pop() else {
            return Err(self.error("Attempted to pop from an empty alt stack."));
        };
        self.alt_stack_mem -= item.len();
        self.release(item.len());
        Ok(item)
    }

    /// Before an element of `len` bytes joins either stack (`alt` the alt one):
    /// in every mode the memory budget's room for it and for its slot, then,
    /// both granted, under a word the charge to the node's count
    /// (`LimitedStack::push_back`, `limitedstack.h:163`, `171`: its size plus
    /// `STACK_ELEMENT_OVERHEAD`). The node moves an element between the two
    /// stacks without a charge (`limitedstack.cpp:290-305`); here it leaves one
    /// and joins the other, released then charged again, the same count at every
    /// step.
    #[inline]
    pub(super) fn reserve_stack(
        &mut self,
        len: usize,
        alt: bool,
    ) -> Result<(), ScriptEvaluationError> {
        self.element_room(0, len)?;
        self.take_slot(len, alt)
    }

    /// The slot of an element of `len` bytes the budgets have room for, then
    /// its charge to the node's count.
    #[inline]
    fn take_slot(&mut self, len: usize, alt: bool) -> Result<(), ScriptEvaluationError> {
        let stack = if alt { &self.alt_stack } else { &self.stack };
        if stack.len() == stack.capacity() {
            self.slot_room(len, alt)?;
        }
        if self.flags.is_some() {
            self.node_mem = self.node_mem.saturating_add(element_bytes(len));
        }
        Ok(())
    }

    /// The bytes of both stacks' slots, counted as none while they are fewer
    /// than [`RESERVATION_FLOOR`] together: the elements' overhead is of their
    /// order. A stack keeps its slots when its elements leave.
    pub(super) fn slots(&self) -> u64 {
        let slots = self.slots_reserved();
        if slots < RESERVATION_FLOOR {
            0
        } else {
            slots
        }
    }

    /// The bytes of both stacks' slots, however few.
    fn slots_reserved(&self) -> u64 {
        slot_bytes(self.stack.capacity()).saturating_add(slot_bytes(self.alt_stack.capacity()))
    }

    /// A slot for an element of `len` bytes on a full stack. Where doubling it would
    /// take the slots, those it leaves among them, to [`RESERVATION_FLOOR`], it
    /// grows by a third, which its elements' overhead pays for (a slot is 24
    /// bytes of their 32 on 64-bit pointers), and the memory budget is asked
    /// first, the slots it leaves held beside the new ones while they are
    /// copied.
    #[inline(never)]
    fn slot_room(&mut self, len: usize, alt: bool) -> Result<(), ScriptEvaluationError> {
        let stack = if alt { &self.alt_stack } else { &self.stack };
        let count = stack.len();
        let doubled = slot_bytes(count.saturating_mul(2).max(4));
        let grown = self.slots_reserved().saturating_add(doubled) >= RESERVATION_FLOOR;
        let more = if grown { count / 3 + 1 } else { 1 };
        if grown {
            let slots = self
                .slots_reserved()
                .saturating_add(slot_bytes(count + more));
            let working = self.held_with(1, slots).saturating_sub(self.held());
            self.memory_room(ScriptResource::Stack, working.saturating_add(len as u64))?;
        }
        let stack = if alt {
            &mut self.alt_stack
        } else {
            &mut self.stack
        };
        reserve_slots(stack, more, grown).map_err(|_| self.allocation_declined(len))
    }

    /// Under a word, releases an element of `len` bytes that left either stack
    /// (`LimitedStack::pop_back`, `erase`, `limitedstack.cpp:211-219`,
    /// `245-268`).
    pub(super) fn release(&mut self, len: usize) {
        if self.flags.is_some() {
            self.node_mem = self.node_mem.saturating_sub(element_bytes(len));
        }
    }
}

/// A copy of `stack` for an error, or an empty one when the allocator refuses
/// any part of it (bsv-rs#331).
pub(super) fn snapshot(stack: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let mut copy = Vec::new();
    if copy.try_reserve_exact(stack.len()).is_err() {
        return Vec::new();
    }
    for item in stack {
        let mut element = Vec::new();
        if element.try_reserve_exact(item.len()).is_err() {
            return Vec::new();
        }
        element.extend_from_slice(item);
        copy.push(element);
    }
    copy
}
