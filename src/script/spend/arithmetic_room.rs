//! The room an arithmetic result needs, judged before it is allocated
//! (bsv-rs#374). The engine asks for every buffer fallibly and its refusal is
//! a decline (#514), but `OP_MUL`'s result is as long as its two operands
//! together: uncapped (the default mode's `memory_limit: None`, bsv-rs#331)
//! two operands near the 1 GiB element bound ask about 2 GiB, which a host
//! may grant and then be killed for when the pages are touched. Every other arithmetic result is at most one byte longer than
//! its longest operand (`OP_ADD`, `OP_SUB`, `OP_1ADD`, `OP_1SUB`, `OP_2MUL`)
//! or no longer (`OP_DIV`, `OP_MOD`, `OP_2DIV`, `OP_NEGATE`, `OP_ABS`,
//! `OP_MIN`, `OP_MAX`, the booleans and comparisons).
//!
//! Before an operand is decoded: the operands' encodings are judged as the
//! reads judge them (their verdicts first), then, in the default mode, a
//! result whose least possible length passes the element bound is declined
//! from the operands' bytes alone. Then the most the step holds past its
//! operands (`step_charge`, a multiple of their bytes, `STEP_PEAK_*`: the
//! decode, the arithmetic's scratch, the result and its encoding, not the
//! result alone; and, for a step that takes the transform, its tables) is
//! charged against the step memory budget
//! ([`SpendRun::step_memory_budget`], bsv-rs#1244): a plain comparison, before
//! any allocation, so where the budget is finite (a caller's `memory_limit`,
//! or the node's count under a word) a host that would grant the memory then
//! be killed when the pages are touched is bounded all the same. With no
//! caller budget the default-mode budget is `u64::MAX`, uncapped as the
//! reference's `Spend` is (bsv-rs#331), so a do-nothing caller's step is
//! never declined for its size. Under the budget the allocator is still asked
//! with `try_reserve_exact`, then released, for the same room; where the room
//! refused is the transform's whole charge, the rungs below the transform's
//! smaller room is asked in its place (`reserve_step`), and only that room's
//! refusal is a decline. After the arithmetic the default mode declines a result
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
use super::SpendRun;
use crate::primitives::number::Rungs;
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
/// `OP_MUL` on the rungs below the transform (#514, the design's step L2;
/// #1520): the product's digits (both operands' length) and the multiply's
/// scratch, the basecase and Karatsuba's split at every length, no table
/// built. Measured at their worst operand shapes by
/// `tests/number_mul_peak_514.rs` within the figure, the operands' decode,
/// the product, the scratch and the result's encoding together. At or under
/// the 6 the first engine's product was charged, so a step a caller's budget
/// admitted before #1520 is admitted on these rungs.
pub(super) const STEP_PEAK_MUL: u64 = 5;
/// `OP_MUL` where a product past `MUL_NTT_THRESHOLD` takes this crate's
/// transform (#514, the design's steps L3 and L4): its buffers at most five
/// times the operands' limbs (`NTT_BUFFER_CEILING`, past which the rungs
/// below the transform compute it on 64-bit pointers and the split on
/// 32-bit ones), beside the operands' copies and the product; on 64-bit
/// pointers measured at most 6.62 times the operands' bytes over the
/// transform's length classes (`tests/number_mul_peak_ntt_514.rs`), 7 by
/// construction. The twiddle tables are charged beside it
/// (`num_int::transform_tables`), and the transform is taken only where the
/// budget holds both (`step_charge`).
pub(super) const STEP_PEAK_MUL_TRANSFORM: u64 = 7;
/// `OP_DIV`, `OP_MOD` on 32-bit pointers, where the engine's divide has not
/// been measured on a 32-bit target: the figure kept from the first engine
/// (`num-bigint` 0.4.8's Burnikel-Ziegler division, measured at most 10.0
/// times the operands' bytes), on every rung; the tables beside it where the
/// divide takes the top rung.
#[cfg(not(target_pointer_width = "64"))]
pub(super) const STEP_PEAK_DIV: u64 = 12;
/// `OP_DIV`, `OP_MOD` on 64-bit pointers (#514, the design's step L6): this crate's own divide at every length,
/// the basecase, the recursive division and, where the engine's rule on the
/// operands' magnitudes takes the top rung, the reciprocal and Barrett's
/// quotient, whose transform's tables are charged beside the multiple
/// (`num_int::transform_tables`). Measured at most 5.001 times the
/// operands' bytes over every length class of those rungs to a dividend of
/// 8 MiB, an interpreter step's own peak with its reservation lifted
/// (`tests/number_div_peak_514.rs` reads the same classes); its worst at the
/// least length of the top rung, a balanced divide. The recursive division
/// past the top rung's threshold, the rung a divide takes where a caller's
/// budget does not hold the tables (#1520), within the same figure
/// (`tests/number_div_peak_514.rs`). A zero-padded dividend
/// or divisor, or both, read no more than the minimal operands': the divide
/// works on the magnitudes and the multiple is of the encodings' bytes.
#[cfg(target_pointer_width = "64")]
pub(super) const STEP_PEAK_DIV: u64 = 6;

impl SpendRun<'_> {
    /// Room for `opcode`'s result on `operands` (in stack order, the deepest
    /// first), before any is decoded; their encodings judged from the top, as
    /// the reference reads them (`bn2` first, `Spend.ts:1560-1561`). The
    /// rungs the step was charged for are the ones the engine takes
    /// (`step_charge`).
    pub(super) fn arithmetic_room<const N: usize>(
        &self,
        opcode: u8,
        operands: &[&[u8]; N],
    ) -> Result<Rungs, ScriptEvaluationError> {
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
        let (peak, rungs) = step_charge(opcode, operands, self.step_memory_budget());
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
            let total: u64 = lens.iter().map(|&l| l as u64).sum();
            let below = rungs_charge(opcode, total, STEP_PEAK_DIV);
            return reserve_step(peak, rungs, below, |room| {
                reserve(usize::try_from(room).unwrap_or(usize::MAX)).is_ok()
            })
            .map_err(|refused| self.room_refused(opcode, &lens, refused));
        }
        Ok(rungs)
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
    /// ([`SpendRun::step_memory_budget`]), so a caller tells it from a verdict and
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

/// The most bytes `opcode`'s step holds past its operands' own on the rungs
/// below the transform, from their lengths: a multiple of their sum
/// (`STEP_PEAK_*`); the unit tests' reading of it.
#[cfg(test)]
fn step_peak(opcode: u8, lens: &[usize]) -> u64 {
    let total: u64 = lens.iter().map(|&len| len as u64).sum();
    total.saturating_mul(rungs_multiple(opcode))
}

/// The multiple of its operands' bytes `opcode`'s step holds past them on
/// the rungs below the transform (`STEP_PEAK_*`).
fn rungs_multiple(opcode: u8) -> u64 {
    match opcode {
        OP_MUL => STEP_PEAK_MUL,
        OP_DIV | OP_MOD => STEP_PEAK_DIV,
        _ => STEP_PEAK_LINEAR,
    }
}

/// What `opcode`'s step on operands of `total` bytes holds past them on the
/// rungs below the transform, a divide's multiple `div` (`STEP_PEAK_DIV`,
/// the target's; a unit test names the other target's).
fn rungs_charge(opcode: u8, total: u64, div: u64) -> u64 {
    let multiple = match opcode {
        OP_DIV | OP_MOD => div,
        _ => rungs_multiple(opcode),
    };
    total.saturating_mul(multiple)
}

/// What `opcode`'s step on `operands` is charged under a step memory budget
/// of `budget`, and the rungs that charge pays for (#1520). A step that can
/// reach the transform (`num_int::transform_tables`: a product whose shorter
/// operand can hold its threshold, a divide that can take the top rung) is
/// charged the transform's multiple and its tables together, on every rung,
/// where the budget holds that whole charge; otherwise, and for every other
/// step, the multiple of the rungs below the transform (`rungs_multiple`), no
/// table built. That multiple is at or under the one the first engine was
/// charged (6 for a product, 12 for a divide), so a step a budget admitted
/// before the switch is admitted after it. With no caller budget (the
/// default, and under a word) a step that can reach the transform takes it,
/// unless the allocator refuses its whole room (`reserve_step`).
pub(super) fn step_charge(opcode: u8, operands: &[&[u8]], budget: u64) -> (u64, Rungs) {
    let total: u64 = operands.iter().map(|o| o.len() as u64).sum();
    let tables = super::num_int::transform_tables(opcode, operands);
    charge_of(opcode, total, tables, budget, STEP_PEAK_DIV)
}

/// [`step_charge`] from the operands' `total` bytes, the transform's
/// `tables` (zero where the step cannot reach it) and a divide's multiple
/// `div`: the target's figures are `step_charge`'s, and a unit test names the
/// other target's.
fn charge_of(opcode: u8, total: u64, tables: u64, budget: u64, div: u64) -> (u64, Rungs) {
    if tables > 0 {
        let multiple = if opcode == OP_MUL {
            STEP_PEAK_MUL_TRANSFORM
        } else {
            div
        };
        let whole = total.saturating_mul(multiple).saturating_add(tables);
        if whole <= budget {
            return (whole, Rungs::Every);
        }
    }
    (rungs_charge(opcode, total, div), Rungs::TableFree)
}

/// The rooms a step charged `peak` for `rungs` asks the allocator for
/// (`ask`, granted or not), in turn, and the rungs the step then takes:
/// first `peak`; where that is the transform's whole charge and is refused
/// (by the allocator, or because it is past what one allocation can hold,
/// `isize::MAX` bytes), the rungs below the transform's smaller room,
/// `below`, as a budget that held the whole holds it, so no step a budget
/// or a host admitted before #1520 is declined. The first room is not held
/// past its ask (`reserve` gives back what it is granted, and here it was
/// granted nothing), so the second is asked alone, never beside it. The
/// room refused last is the `Err`.
fn reserve_step(
    peak: u64,
    rungs: Rungs,
    below: u64,
    mut ask: impl FnMut(u64) -> bool,
) -> Result<Rungs, u64> {
    if ask(peak) {
        return Ok(rungs);
    }
    if rungs == Rungs::TableFree {
        return Err(peak);
    }
    if below < RESERVATION_FLOOR || ask(below) {
        Ok(Rungs::TableFree)
    } else {
        Err(below)
    }
}

/// The default mode's element bound on an arithmetic result.
#[cfg(not(test))]
fn element_bound() -> usize {
    MAX_SCRIPT_ELEMENT_SIZE
}

/// Asks the allocator for `len` bytes and gives them back: the room is asked
/// of the allocator before the arithmetic begins, and its refusal is a
/// decline, as the engine's own refusal is (#514).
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
thread_local! {
    /// Every room the unit tests' allocator was asked for on this thread, in
    /// turn.
    static ASKED: std::cell::RefCell<Vec<usize>> = const { std::cell::RefCell::new(Vec::new()) };
}

#[cfg(test)]
fn reserve(len: usize) -> Result<(), TryReserveError> {
    ASKED.with(|a| a.borrow_mut().push(len));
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
