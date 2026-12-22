//! The interpreter's number arm (#514): [`Number`] for the crate-private
//! `Int`, and the differential door of the engine and its oracle.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use crate::primitives::number::{Int, Rungs};
use crate::script::op::{
    OP_0NOTEQUAL, OP_1ADD, OP_1SUB, OP_2DIV, OP_2MUL, OP_ABS, OP_ADD, OP_BOOLAND, OP_BOOLOR,
    OP_DIV, OP_GREATERTHAN, OP_GREATERTHANOREQUAL, OP_LESSTHAN, OP_LESSTHANOREQUAL, OP_MAX, OP_MIN,
    OP_MOD, OP_MUL, OP_NEGATE, OP_NOT, OP_NUMEQUAL, OP_NUMEQUALVERIFY, OP_NUMNOTEQUAL, OP_SUB,
};
use crate::script::script_num::ScriptNum;
use std::collections::TryReserveError;

use super::num::{Num, Number};
use super::reference_read::magnitude_bits;
use super::SpendRun;
use crate::script::evaluation_error::ScriptEvaluationError;

impl Number for Int {
    fn decode(bytes: &[u8], require_minimal: bool) -> crate::Result<Self> {
        // `ScriptNum::from_bytes`'s refusal in its words, then the value read
        // with no allocation for 16 bytes or fewer
        if require_minimal && !ScriptNum::is_minimally_encoded(bytes) {
            return Err(crate::error::Error::ScriptExecutionError(
                "Non-minimally encoded script number".to_string(),
            ));
        }
        Ok(Self::from_script_bytes(bytes))
    }
    fn try_encode(&self) -> Result<Vec<u8>, TryReserveError> {
        self.try_to_script_bytes()
    }
    fn encode(&self) -> Vec<u8> {
        self.to_script_bytes()
    }
    fn bits(&self) -> u64 {
        Self::bits(self)
    }
    #[cfg(test)]
    fn unary(self, opcode: u8) -> Self {
        self.try_unary(opcode)
            .unwrap_or_else(|_| std::alloc::handle_alloc_error(std::alloc::Layout::new::<u64>()))
    }
    #[cfg(test)]
    fn binary(self, other: Self, opcode: u8) -> Self {
        self.try_binary(other, opcode, Rungs::Every)
            .unwrap_or_else(|_| std::alloc::handle_alloc_error(std::alloc::Layout::new::<u64>()))
    }
}

impl Int {
    /// A unary arithmetic opcode's result, an engine refusal an `Err` the
    /// interpreter maps to a decline (#514, the design's section 2.2).
    pub(super) fn try_unary(self, opcode: u8) -> Result<Self, TryReserveError> {
        Ok(match opcode {
            OP_1ADD => self.try_add(Self::from_i64(1))?,
            OP_1SUB => self.try_sub(Self::from_i64(1))?,
            OP_2MUL => self.try_shl_bits(1)?,
            OP_2DIV => self.try_div(Self::from_i64(2), Rungs::Every)?,
            OP_NEGATE => self.neg(),
            OP_ABS => self.abs(),
            OP_NOT => truth(self.is_zero()),
            OP_0NOTEQUAL => truth(!self.is_zero()),
            _ => self,
        })
    }

    /// A binary arithmetic opcode's result, `self` the operand under the top
    /// one, a product or a divide on `rungs`, an engine refusal an `Err` (a
    /// zero divisor of `OP_DIV` and `OP_MOD` is refused by the caller).
    pub(super) fn try_binary(
        self,
        other: Self,
        opcode: u8,
        rungs: Rungs,
    ) -> Result<Self, TryReserveError> {
        Ok(match opcode {
            OP_ADD => self.try_add(other)?,
            OP_SUB => self.try_sub(other)?,
            OP_MUL => self.try_mul(&other, rungs)?,
            OP_DIV => self.try_div(other, rungs)?,
            OP_MOD => self.try_rem(other, rungs)?,
            OP_BOOLAND => truth(!self.is_zero() && !other.is_zero()),
            OP_BOOLOR => truth(!self.is_zero() || !other.is_zero()),
            OP_NUMEQUAL | OP_NUMEQUALVERIFY => truth(self == other),
            OP_NUMNOTEQUAL => truth(self != other),
            OP_LESSTHAN => truth(self < other),
            OP_GREATERTHAN => truth(self > other),
            OP_LESSTHANOREQUAL => truth(self <= other),
            OP_GREATERTHANOREQUAL => truth(self >= other),
            OP_MIN => self.min(other),
            OP_MAX => self.max(other),
            _ => Self::zero(),
        })
    }
}

impl SpendRun<'_> {
    /// A unary opcode's result; an engine refusal is the decline the
    /// reservation probe gives (`ScriptResource::Stack`), never a verdict.
    pub(super) fn unary_result(
        &self,
        n: Num,
        opcode: u8,
        lens: &[usize],
    ) -> Result<Num, ScriptEvaluationError> {
        n.try_unary(opcode).map_err(|_| self.engine_declined(lens))
    }

    /// A binary opcode's result on the rungs its step was charged for
    /// (`arithmetic_room`); an engine refusal is a decline.
    pub(super) fn binary_result(
        &self,
        a: Num,
        b: Num,
        opcode: u8,
        (lens, rungs): (&[usize], Rungs),
    ) -> Result<Num, ScriptEvaluationError> {
        a.try_binary(b, opcode, rungs)
            .map_err(|_| self.engine_declined(lens))
    }

    /// `x * 2^n`; an engine refusal is a decline.
    pub(super) fn shl_result(
        &self,
        x: &Num,
        n: u64,
        in_hand: u64,
    ) -> Result<Num, ScriptEvaluationError> {
        x.try_shl_bits(n)
            .map_err(|_| self.allocation_declined_holding(in_hand, x.byte_length()))
    }

    /// `x` shifted right toward zero by `n`; an engine refusal is a decline.
    pub(super) fn shr_result(
        &self,
        x: &Num,
        n: u64,
        in_hand: u64,
    ) -> Result<Num, ScriptEvaluationError> {
        x.try_shr_bits_toward_zero(n)
            .map_err(|_| self.allocation_declined_holding(in_hand, x.byte_length()))
    }

    /// A stack element of `len` bytes read as a number, held off the stacks
    /// with `others` more bytes of the step's: the read's refusal in its
    /// words as the inner `Err`, an engine refusal a decline of the two
    /// together as the outer one.
    pub(super) fn decode_number(
        &self,
        bytes: &[u8],
        len: u64,
        others: u64,
    ) -> Result<crate::Result<Num>, ScriptEvaluationError> {
        let in_hand = len + others;
        if self.require_minimal && !ScriptNum::is_minimally_encoded(bytes) {
            return Ok(Num::decode(bytes, true));
        }
        Int::try_from_script_bytes(bytes)
            .map(Ok)
            .map_err(|_| self.allocation_declined_holding(in_hand, bytes.len()))
    }

    /// The decline of an engine refusal of an arithmetic step whose operands
    /// are `lens` bytes.
    fn engine_declined(&self, lens: &[usize]) -> ScriptEvaluationError {
        let in_hand: u64 = lens.iter().map(|&l| l as u64).sum();
        self.allocation_declined_holding(in_hand, crate::primitives::saturating_usize(in_hand))
    }
}

/// A comparison's result as a script number: 1 when it holds, 0 otherwise.
fn truth(holds: bool) -> Int {
    Int::from_i64(i64::from(holds))
}

/// The transform's twiddle tables, charged once beside a step's multiple
/// where the step can reach the transform (#514, the design's section 2.2:
/// the tables outlive the step, bounded by their own figure whatever the
/// operands: `NTT_TABLE_BYTES`, the target's): a product whose shorter
/// operand can reach the transform's threshold, and a divide or a remainder
/// that can take the top rung (the design's step L5: the reciprocal's and
/// Barrett's products ride the transform), judged by the engine's own rule
/// on the operands' magnitudes as the divide reads them
/// (`can_take_top_rung`), so a divisor's zero padding, which lengthens its
/// encoding and not its quotient, is charged what the divide builds. The
/// step's charge (`arithmetic_room.rs`) adds it to its multiple, before any
/// operand is decoded. The cap is charged whatever the transform's length.
/// Under a caller's `memory_limit` that does not hold the multiple and the
/// cap together, such a step is not declined for them: it runs on the rungs
/// below the transform, charged their multiple alone and building no table
/// (`step_charge`, `Rungs::TableFree`, #1520).
pub(super) fn transform_tables(opcode: u8, operands: &[&[u8]]) -> u64 {
    use crate::primitives::number::{
        can_take_top_rung, DIV_NEWTON_THRESHOLD_BYTES, MUL_NTT_THRESHOLD_BYTES, NTT_TABLE_BYTES,
    };
    // a magnitude of `len` bytes holds at most `len` over a limb's bytes
    // rounded up limbs, a limb a pointer's width: a product whose shorter
    // encoding is at most the threshold's bytes less a limb's never reaches
    // the transform, and its padding only adds to the charge
    let limb = size_of::<usize>();
    let reaches = match (opcode, operands) {
        (OP_MUL, &[a, b]) => a.len().min(b.len()).saturating_add(limb) > MUL_NTT_THRESHOLD_BYTES,
        (OP_DIV | OP_MOD, &[dividend, divisor]) => {
            // the encodings first, a magnitude no longer than its own: with
            // the divisor's taken at its longest that can shorten the
            // quotient no further, operands that cannot hold the rung's
            // least shape are not read
            let bits = |len: usize| (len as u64).saturating_mul(8);
            let least = bits(DIV_NEWTON_THRESHOLD_BYTES);
            can_take_top_rung(bits(dividend.len()), bits(divisor.len()).min(least))
                && can_take_top_rung(magnitude_bits(dividend), magnitude_bits(divisor))
        }
        _ => false,
    };
    if reaches {
        NTT_TABLE_BYTES as u64
    } else {
        0
    }
}

/// The differential door of the interpreter's number engine (#514), built
/// only with `internal-test-doors`: one operation on two script numbers
/// through `Int`, every answer of the operands and the result handed back as
/// [`NumberReadingsForTest`], so the caller holds them to the first engine
/// (`tests/support/number_oracle_514.rs`, over `num-bigint`):
/// no build of the library names it.
#[cfg(feature = "internal-test-doors")]
mod agree {
    use super::super::num::{Num, Number};

    /// The longest shift count the door takes, so one input cannot ask for an
    /// unbounded result.
    const SHIFT_COUNT_MAX: u64 = 1 << 16;

    /// The longest value whose decimal text the door writes, in bits (16
    /// KiB): every result of operands of at most 255 bytes, a shift by
    /// [`SHIFT_COUNT_MAX`] among them, is under it. The text is quadratic in
    /// the value's length; past the figure the encodings alone say the two
    /// values are one, and the engine's text has its own tests
    /// (`src/primitives/number/large_tests.rs`).
    const DECIMAL_BITS_MAX: u64 = 1 << 17;

    const _: () = assert!(SHIFT_COUNT_MAX + 255 * 8 <= DECIMAL_BITS_MAX);

    /// The answers of one value of `Int`, each read on its own, in this
    /// order: the encoding, the fallible encoding, the bit and byte lengths,
    /// the bits, the sign (negative), the zero test, `to_i64`, `to_u64`, the
    /// decimal text (of a value to 2^17 bits, else empty) and the form
    /// (small). NO PART OF THE API.
    #[doc(hidden)]
    pub type NumberReadingsForTest = (
        Vec<u8>,
        Option<Vec<u8>>,
        usize,
        usize,
        u64,
        bool,
        bool,
        Option<i64>,
        Option<u64>,
        String,
        bool,
    );

    /// What [`number_engine_run_for_test`] answers: each operand's read (its
    /// readings, or the refusal's words), their ordering (`-1`, `0` or `1`)
    /// and the result's readings, `None` where a read refused or a division
    /// is by zero. NO PART OF THE API.
    #[doc(hidden)]
    pub type NumberRunForTest = (
        Result<NumberReadingsForTest, String>,
        Result<NumberReadingsForTest, String>,
        Option<i64>,
        Option<NumberReadingsForTest>,
    );

    /// Runs operation `op` (taken modulo 11: add, sub, mul, div, rem, neg, abs,
    /// left shift, right shift toward zero, compare, read alone) on the script
    /// numbers `a` and `b` through `Int`, `require_minimal` the read's rule. A
    /// shift's count is `b`'s value, capped at 65,536 bits; a division by zero
    /// is not run. NO PART OF THE API: the repository's own tests and fuzz
    /// crate alone.
    #[doc(hidden)]
    pub fn number_engine_run_for_test(
        op: u8,
        a: &[u8],
        b: &[u8],
        require_minimal: bool,
    ) -> NumberRunForTest {
        let read = |bytes: &[u8]| Num::decode(bytes, require_minimal).map_err(|e| e.to_string());
        let (x, y) = (read(a), read(b));
        let mut run: NumberRunForTest = (
            x.as_ref().map(readings).map_err(Clone::clone),
            y.as_ref().map(readings).map_err(Clone::clone),
            None,
            None,
        );
        let (Ok(x), Ok(y)) = (x, y) else {
            return run;
        };
        let order = ordering(x.cmp(&y));
        run.2 = Some(order);
        let count = y
            .to_u64()
            .map_or(SHIFT_COUNT_MAX, |n| n.min(SHIFT_COUNT_MAX));
        let result = match op % 11 {
            0 => x.add(y),
            1 => x.sub(y),
            2 => x.mul(&y),
            3 | 4 if y.is_zero() => return run,
            3 => x.div(y),
            4 => x.rem(y),
            5 => x.neg(),
            6 => x.abs(),
            7 => x.shl_bits(count),
            8 => x.shr_bits_toward_zero(count),
            9 => Num::from_i64(order),
            _ => x,
        };
        run.3 = Some(readings(&result));
        run
    }

    /// `-1`, `0` or `1` for an ordering.
    fn ordering(order: std::cmp::Ordering) -> i64 {
        order as i64
    }

    /// `Int`'s answers of `y`.
    fn readings(y: &Num) -> NumberReadingsForTest {
        let bits = Number::bits(y);
        let decimal = if bits <= DECIMAL_BITS_MAX {
            y.to_dec_string()
        } else {
            String::new()
        };
        (
            y.encode(),
            y.try_encode().ok(),
            y.bit_length(),
            y.byte_length(),
            bits,
            y.is_negative(),
            y.is_zero(),
            y.to_i64(),
            y.to_u64(),
            decimal,
            y.is_small(),
        )
    }
}
#[cfg(feature = "internal-test-doors")]
#[doc(hidden)]
pub use agree::{number_engine_run_for_test, NumberReadingsForTest, NumberRunForTest};

#[cfg(test)]
#[path = "num_int_tests.rs"]
mod tests;
