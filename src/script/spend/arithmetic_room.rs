//! The room an arithmetic result needs, judged before it is allocated
//! (bsv-rs#374). `BigNumber`'s operations allocate infallibly (num-bigint has
//! no fallible form), and `OP_MUL`'s result is as long as its two operands
//! together: uncapped (the default mode's `memory_limit: None`, bsv-rs#331)
//! two operands near the 1 GiB element bound ask about 2 GiB, which an
//! allocator that refuses it turns into an abort (on `wasm32` one nobody
//! catches). Every other arithmetic result is at most one byte longer than
//! its longest operand (`OP_ADD`, `OP_SUB`, `OP_1ADD`, `OP_1SUB`, `OP_2MUL`)
//! or no longer (`OP_DIV`, `OP_MOD`, `OP_2DIV`, `OP_NEGATE`, `OP_ABS`,
//! `OP_MIN`, `OP_MAX`, the booleans and comparisons).
//!
//! Before an operand is decoded: the operands' encodings are judged as the
//! reads judge them (their verdicts first), then, in the default mode, a
//! result whose least possible length passes the element bound is declined
//! from the operands' bytes alone. Then the most the step holds past its
//! operands (`step_peak`, a multiple of their bytes, `STEP_PEAK_*`: the
//! decode, the arithmetic's scratch, the result and its encoding, not the
//! result alone) is charged against the step memory budget
//! ([`Spend::step_memory_budget`], bsv-rs#1244): a plain comparison, before
//! any allocation, so where the budget is finite (a caller's `memory_limit`,
//! or the node's count under a word) a host that would grant the memory then
//! be killed when the pages are touched is bounded all the same. With no
//! caller budget the default-mode budget is `u64::MAX`, uncapped as the
//! reference's `Spend` is (bsv-rs#331), so a do-nothing caller's step is
//! never declined for its size. Under the budget the allocator is still asked
//! with `try_reserve_exact`, then released, for the same room, its refusal a
//! decline too. After the arithmetic the default mode declines a result
//! longer than the bound by its exact length (at most two bytes past it).
//!
//! Under a word the element bound does not apply (an element after Genesis is
//! bounded by the stack memory budget alone, `src/consensus/consensus.h:81-82`):
//! the number-length limit bounds every operand at its read and the node's
//! overflow test follows the arithmetic (`script_num.cpp:164`, `194`, `214`).
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use crate::script::{
    evaluation_error::{ScriptEvaluationError, ScriptResource, ScriptResourceLimit},
    op::{opcode_to_name, OP_1ADD, OP_1SUB, OP_ADD, OP_DIV, OP_MOD, OP_MUL, OP_SUB},
};

use super::limits::MAX_SCRIPT_ELEMENT_SIZE;
use super::num::{Num, Number};
use super::reference_read::{self, magnitude_bits};
use super::Spend;
#[cfg(test)]
use std::cell::Cell;
use std::collections::TryReserveError;

/// A step of fewer bytes than this is not asked of the allocator ahead of
/// the arithmetic: the interpreter's other allocations are of its order.
const RESERVATION_FLOOR: u64 = 1 << 16;

/// Every arithmetic opcode but the three below: an operand's digits read
/// while its bytes are held (`BigUint::from_bytes_le`, at most 7 bytes past
/// them, a non-minimal operand's shrink half again), the result computed in
/// one operand's digits (`+`, `-`, `<< 1`, `/ 2`, negation owned), then
/// encoded beside them; measured 1.0 times the operands' bytes.
const STEP_PEAK_LINEAR: u64 = 2;
/// `OP_MUL`: the product's digits (both operands' length) and the multiply's
/// scratch (num-bigint 0.4.8's Toom-3: the six parts, the four sums, the five
/// point products, a third the size at each level of its recursion). Measured
/// at the multiply's worst operand shape (the longer operand one limb under
/// twice the shorter) by `tests/number_mul_peak_514.rs` run on a copy whose
/// step reservation was lowered under the arithmetic (the test as it stands
/// reads the reservation, this constant, past the floor): `num-bigint`, the
/// default build's engine, at most 5.15 times the operands' bytes. Under the
/// unstable `a8-numbers` the figure below is the step's.
#[cfg(not(feature = "a8-numbers"))]
pub(super) const STEP_PEAK_MUL: u64 = 6;
/// `OP_MUL` under the unstable `a8-numbers`, where a product past
/// `MUL_NTT_THRESHOLD` takes this crate's transform (#514, the design's
/// steps L3 and L4): its buffers at most five times the operands' limbs
/// (`NTT_BUFFER_CEILING`, past which the rungs below the transform compute
/// it on 64-bit pointers and the split on 32-bit ones), beside the operands'
/// copies and the product; on 64-bit pointers measured at most 6.62
/// times the operands' bytes over the transform's length classes
/// (`tests/number_mul_peak_ntt_514.rs`), 7 by construction. The twiddle
/// tables are charged beside it (`num_int::transform_tables`).
#[cfg(feature = "a8-numbers")]
pub(super) const STEP_PEAK_MUL: u64 = 7;
/// `OP_DIV`, `OP_MOD`: num-bigint 0.4.8's Burnikel-Ziegler division, which
/// pads the dividend to a power of two of digits (doubled once when its top
/// block is not below the divisor) and recurses on copies of those blocks;
/// measured at most 10.0 times the operands' bytes, a dividend just past a
/// power of two over a divisor just past its 64-digit threshold. Under the
/// unstable `a8-numbers` on 32-bit pointers, where the engine's divide has
/// not been measured on a 32-bit target, the same figure.
#[cfg(not(all(feature = "a8-numbers", target_pointer_width = "64")))]
pub(super) const STEP_PEAK_DIV: u64 = 12;
/// `OP_DIV`, `OP_MOD` under the unstable `a8-numbers` on 64-bit pointers
/// (#514, the design's step L6): this crate's own divide at every length,
/// the basecase, the recursive division and, where the engine's rule on the
/// operands' magnitudes takes the top rung, the reciprocal and Barrett's
/// quotient, whose transform's tables are charged beside the multiple
/// (`num_int::transform_tables`). Measured at most 5.001 times the
/// operands' bytes over every length class of those rungs to a dividend of
/// 8 MiB, an interpreter step's own peak with its reservation lifted
/// (`tests/number_div_peak_514.rs` reads the same classes); its worst at the
/// least length of the top rung, a balanced divide. A zero-padded dividend
/// or divisor, or both, read no more than the minimal operands': the divide
/// works on the magnitudes and the multiple is of the encodings' bytes.
#[cfg(all(feature = "a8-numbers", target_pointer_width = "64"))]
pub(super) const STEP_PEAK_DIV: u64 = 6;

impl Spend {
    /// Room for `opcode`'s result on `operands` (in stack order, the deepest
    /// first), before any is decoded; their encodings judged from the top, as
    /// the reference reads them (`bn2` first, `Spend.ts:1560-1561`).
    pub(super) fn arithmetic_room<const N: usize>(
        &self,
        opcode: u8,
        operands: &[&[u8]; N],
    ) -> Result<(), ScriptEvaluationError> {
        for operand in operands.iter().rev() {
            self.check_number(operand)?;
        }
        // Unary and binary handlers know their operand count. Keep the
        // guard's metadata on the stack, and only scan magnitudes when a
        // product's lower bound is needed (#378).
        let lens = operands.map(<[u8]>::len);
        if self.flags.is_none() && opcode == OP_MUL {
            let bits = operands.map(magnitude_bits);
            let least = encoded_len(least_result_bits(opcode, &bits));
            if least > element_bound() as u64 {
                return Err(self.result_declined(opcode, &lens, least, "at least "));
            }
        }
        let peak = step_peak(opcode, &lens);
        #[cfg(feature = "a8-numbers")]
        let peak = peak.saturating_add(super::num_int::transform_tables(opcode, operands));
        if peak >= RESERVATION_FLOOR {
            // The step's working memory is charged against the step memory
            // budget before the allocator is asked (bsv-rs#1244). The budget
            // is the caller's `memory_limit` where set (uncapped by default,
            // as the reference's `Spend` is); the charge is a plain
            // comparison, so where a caller set one a host that would grant
            // the reservation and then be killed when the pages are touched is
            // bounded all the same.
            if peak > self.step_memory_budget() {
                let in_hand: u64 = lens.iter().map(|&l| l as u64).sum();
                return Err(self.step_over_budget(opcode, &lens, in_hand, peak));
            }
            let room = usize::try_from(peak).unwrap_or(usize::MAX);
            reserve(room).map_err(|_| self.room_refused(opcode, &lens, peak))?;
        }
        Ok(())
    }

    /// Room for a step outside the arithmetic opcodes that allocates at most
    /// `len` bytes past its operands (a number's read, a numeric shift's
    /// result and its encoding): its working memory charged against the step
    /// memory budget first (bsv-rs#1244), then asked of the allocator, the
    /// step holding `in_hand` bytes off the stacks. Its refusal is a decline
    /// ([`step_over_budget`](Self::step_over_budget) over the budget,
    /// [`allocation_declined_holding`](Self::allocation_declined_holding) when
    /// the allocator refuses), never an abort.
    pub(super) fn number_room(&self, in_hand: u64, len: u64) -> Result<(), ScriptEvaluationError> {
        if len >= RESERVATION_FLOOR {
            if len > self.step_memory_budget() {
                return Err(self.step_over_budget_holding(in_hand, len));
            }
            let room = usize::try_from(len).unwrap_or(usize::MAX);
            reserve(room).map_err(|_| self.allocation_declined_holding(in_hand, room))?;
        }
        Ok(())
    }

    /// The step memory budget's refusal of `opcode`'s step, which would hold
    /// `peak` bytes past its operands (`in_hand` of them off the stacks),
    /// checked before the allocator is asked (bsv-rs#1244): a resource decline
    /// ([`ScriptResource::Stack`]) carrying the budget in force
    /// ([`Spend::step_memory_budget`]), so a caller tells it from a verdict and
    /// knows a larger [`SpendParams::memory_limit`](crate::script::SpendParams::memory_limit)
    /// admits the step.
    fn step_over_budget(
        &self,
        opcode: u8,
        operands: &[usize],
        in_hand: u64,
        peak: u64,
    ) -> ScriptEvaluationError {
        let name = opcode_to_name(opcode).unwrap_or("OP");
        let limit = self.step_budget_limit(in_hand, peak);
        self.error(&format!(
            "{limit}: {name}'s step would hold {peak} bytes past its operands, over the \
             memory budget, from {}.",
            describe(operands)
        ))
        .with_resource_limit(limit)
    }

    /// [`step_over_budget`](Self::step_over_budget) for a number read or a
    /// numeric shift (no opcode metadata), the step holding `in_hand` bytes
    /// off the stacks and `peak` past them.
    fn step_over_budget_holding(&self, in_hand: u64, peak: u64) -> ScriptEvaluationError {
        let limit = self.step_budget_limit(in_hand, peak);
        self.error(&format!(
            "{limit}: the step would hold {peak} bytes past its operands, over the memory budget."
        ))
        .with_resource_limit(limit)
    }

    /// The [`ScriptResourceLimit`] a step-budget decline carries: the step
    /// memory budget as the limit, the stacks' bytes plus `in_hand` plus
    /// `peak` as the attempt.
    fn step_budget_limit(&self, in_hand: u64, peak: u64) -> ScriptResourceLimit {
        let held = (self.stack_mem as u64)
            .saturating_add(self.alt_stack_mem as u64)
            .saturating_add(in_hand);
        ScriptResourceLimit {
            resource: ScriptResource::Stack,
            limit: self.step_memory_budget(),
            attempted: held.saturating_add(peak),
            work_spent: None,
        }
    }

    /// Pushes `opcode`'s result: in the default mode a result longer than the
    /// element bound declined by its length, then a sum or difference the
    /// reference cannot build invalid in its words
    /// ([`reference_read::result_refusal`]; the budget's decline first), then
    /// [`push_number`](Self::push_number)'s limit and charge. The number is
    /// freed once encoded, before its bytes join the stack (bsv-rs#348).
    #[allow(
        clippy::cast_possible_truncation,
        reason = "declined length reported not indexed"
    )]
    pub(super) fn push_arithmetic_result(
        &mut self,
        opcode: u8,
        operands: &[usize],
        value: Num,
    ) -> Result<(), ScriptEvaluationError> {
        let bits = Number::bits(&value);
        let len = encoded_len(bits);
        let bytes = value
            .try_encode()
            .map_err(|_| self.allocation_declined_holding(len, len as usize))?;
        drop(value);
        if self.flags.is_none() && bytes.len() > element_bound() {
            let len = bytes.len() as u64;
            return Err(self.result_declined(opcode, operands, len, ""));
        }
        if self.flags.is_none() && matches!(opcode, OP_ADD | OP_SUB | OP_1ADD | OP_1SUB) {
            if let Some(words) = reference_read::result_refusal(bits) {
                // A caller's budget that refuses the push declines first, as
                // a budget's refusal is never read as a verdict (#38).
                self.ensure_stack_mem(bytes.len())?;
                return Err(self.error(words));
            }
        }
        self.push_encoded_number(bytes)
    }

    /// The element bound's decline of a result of `len` bytes (`qualifier`
    /// "at least " when judged before the arithmetic): `Script element
    /// allocation has exceeded 1073741824 bytes: OP_MUL needs at least N bytes
    /// for its result, from operands of A and B bytes.`
    fn result_declined(
        &self,
        opcode: u8,
        operands: &[usize],
        len: u64,
        qualifier: &str,
    ) -> ScriptEvaluationError {
        let limit = ScriptResourceLimit {
            resource: ScriptResource::ElementSize,
            limit: element_bound() as u64,
            attempted: len,
            work_spent: None,
        };
        let name = opcode_to_name(opcode).unwrap_or("OP");
        self.error(&format!(
            "{limit}: {name} needs {qualifier}{len} bytes for its result, from {}.",
            describe(operands)
        ))
        .with_resource_limit(limit)
    }

    /// The allocator's refusal of `len` bytes for `opcode`'s step:
    /// [`allocation_declined`](Self::allocation_declined)'s limit, with the
    /// opcode and the sizes.
    fn room_refused(&self, opcode: u8, operands: &[usize], len: u64) -> ScriptEvaluationError {
        let in_hand = operands.iter().map(|&o| o as u64).sum();
        let declined =
            self.allocation_declined_holding(in_hand, crate::primitives::saturating_usize(len));
        let name = opcode_to_name(opcode).unwrap_or("OP");
        let message = format!(
            "{}: the allocator refused the {len} bytes {name}'s step may need, from {}.",
            declined.message,
            describe(operands)
        );
        ScriptEvaluationError {
            message,
            ..declined
        }
    }
}

/// `operands of A and B bytes`, or `an operand of A bytes`.
fn describe(operands: &[usize]) -> String {
    if let [one] = operands {
        format!("an operand of {one} bytes")
    } else {
        let lens: Vec<String> = operands.iter().map(usize::to_string).collect();
        format!("operands of {} bytes", lens.join(" and "))
    }
}

/// The minimal encoding's length for a magnitude of `bits` bits: one byte for
/// each 8 bits and the sign's room.
fn encoded_len(bits: u64) -> u64 {
    if bits == 0 {
        0
    } else {
        bits / 8 + 1
    }
}

/// The fewest bits `opcode`'s result can have: a product of nonzero operands
/// has at least `a + b - 1`; no other result is bounded below by its operands.
fn least_result_bits(opcode: u8, bits: &[u64]) -> u64 {
    match (opcode, bits) {
        (OP_MUL, &[a, b]) if a > 0 && b > 0 => a + b - 1,
        _ => 0,
    }
}

/// The most bytes `opcode`'s step holds past its operands' own, from their
/// lengths: a multiple of their sum (`STEP_PEAK_*`).
fn step_peak(opcode: u8, lens: &[usize]) -> u64 {
    let total: u64 = lens.iter().map(|&len| len as u64).sum();
    let multiple = match opcode {
        OP_MUL => STEP_PEAK_MUL,
        OP_DIV | OP_MOD => STEP_PEAK_DIV,
        _ => STEP_PEAK_LINEAR,
    };
    total.saturating_mul(multiple)
}

/// The default mode's element bound on an arithmetic result.
#[cfg(not(test))]
fn element_bound() -> usize {
    MAX_SCRIPT_ELEMENT_SIZE
}

/// Asks the allocator for `len` bytes and gives them back: num-bigint's own
/// allocations are infallible, so the room is asked of the allocator first,
/// and its refusal is a decline where the arithmetic's would be an abort.
/// Never inlined, so the frame keeps its name in the symbol table of a build
/// without debug info: `tests/script_budget_before_allocation_348.rs` finds
/// the reservation by it in dhat's backtraces where the build names frames
/// (bsv-rs#401), and by the exact size it asks where it does not.
#[cfg(not(test))]
#[inline(never)]
fn reserve(len: usize) -> Result<(), TryReserveError> {
    Vec::<u8>::new().try_reserve_exact(len)
}

#[cfg(test)]
thread_local! {
    /// The unit tests' model of the bound, so a product past it costs bytes.
    static ELEMENT_BOUND: Cell<usize> = const { Cell::new(MAX_SCRIPT_ELEMENT_SIZE) };
    /// The unit tests' model of an allocator that refuses more than this.
    static ALLOCATOR_CEILING: Cell<usize> = const { Cell::new(usize::MAX) };
}

#[cfg(test)]
fn element_bound() -> usize {
    ELEMENT_BOUND.with(Cell::get)
}

#[cfg(test)]
fn reserve(len: usize) -> Result<(), TryReserveError> {
    let asked = if len > ALLOCATOR_CEILING.with(Cell::get) {
        usize::MAX
    } else {
        len
    };
    Vec::<u8>::new().try_reserve_exact(asked)
}

#[cfg(test)]
#[path = "arithmetic_room_tests.rs"]
mod tests;
