//! The interpreter's number arm under the UNSTABLE `a8-numbers` feature
//! (#514): [`Number`] for the crate-private `Int`, and the differential door
//! of the two engines. Declared by `spend/mod.rs` under the feature alone, so
//! a build without it compiles nothing here; the shipped arm, `BigNumber`'s,
//! is `num.rs`'s.

use crate::primitives::number::Int;
use crate::script::op::{
    OP_0NOTEQUAL, OP_1ADD, OP_1SUB, OP_2DIV, OP_2MUL, OP_ABS, OP_ADD, OP_BOOLAND, OP_BOOLOR,
    OP_DIV, OP_GREATERTHAN, OP_GREATERTHANOREQUAL, OP_LESSTHAN, OP_LESSTHANOREQUAL, OP_MAX, OP_MIN,
    OP_MOD, OP_MUL, OP_NEGATE, OP_NOT, OP_NUMEQUAL, OP_NUMEQUALVERIFY, OP_NUMNOTEQUAL, OP_SUB,
};
use crate::script::script_num::ScriptNum;
use std::collections::TryReserveError;

use super::num::Number;

impl Number for Int {
    fn decode(bytes: &[u8], require_minimal: bool) -> crate::Result<Self> {
        // `ScriptNum::from_bytes`'s refusal in its words, then the value read
        // with no allocation for 16 bytes or fewer
        if require_minimal && !ScriptNum::is_minimally_encoded(bytes) {
            return Err(crate::error::Error::ScriptExecutionError(
                "Non-minimally encoded script number".to_string(),
            ));
        }
        Ok(Int::from_script_bytes(bytes))
    }
    fn try_encode(&self) -> Result<Vec<u8>, TryReserveError> {
        self.try_to_script_bytes()
    }
    fn encode(&self) -> Vec<u8> {
        self.to_script_bytes()
    }
    fn bits(&self) -> u64 {
        Int::bits(self)
    }
    fn unary(self, opcode: u8) -> Self {
        match opcode {
            OP_1ADD => self.add(Int::from_i64(1)),
            OP_1SUB => self.sub(Int::from_i64(1)),
            OP_2MUL => self.shl_bits(1),
            OP_2DIV => self.div(Int::from_i64(2)),
            OP_NEGATE => self.neg(),
            OP_ABS => self.abs(),
            OP_NOT => truth(self.is_zero()),
            OP_0NOTEQUAL => truth(!self.is_zero()),
            _ => self,
        }
    }
    fn binary(self, other: Self, opcode: u8) -> Self {
        match opcode {
            OP_ADD => self.add(other),
            OP_SUB => self.sub(other),
            OP_MUL => self.mul(other),
            OP_DIV => self.div(other),
            OP_MOD => self.rem(other),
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
            _ => Int::zero(),
        }
    }
}

/// A comparison's result as a script number: 1 when it holds, 0 otherwise.
fn truth(holds: bool) -> Int {
    Int::from_i64(i64::from(holds))
}

/// The differential door of the interpreter's two number engines (#514), built
/// only with the UNSTABLE `a8-numbers` feature beside `internal-test-doors`:
/// one operation on two script numbers through today's path (`ScriptNum` and
/// `BigNumber`) and through `Int`, every answer compared.
#[cfg(feature = "internal-test-doors")]
mod agree {
    use crate::primitives::BigNumber;
    use crate::script::script_num::ScriptNum;

    use super::super::num::{Num, Number};

    /// The longest shift count the door takes, so one input cannot ask for an
    /// unbounded result.
    const SHIFT_COUNT_MAX: u64 = 1 << 16;

    /// Runs operation `op` (taken modulo 11: add, sub, mul, div, rem, neg, abs,
    /// left shift, right shift toward zero, compare, read alone) on the script
    /// numbers `a` and `b` through both engines, `require_minimal` the read's
    /// rule. A shift's count is `b`'s value, capped at 65,536 bits; a division by
    /// zero is not run. Answers the result's minimal encoding where every answer
    /// agrees, the read's refusal in its words as `Ok(Err(..))` where both refuse
    /// alike, and `Err` naming the first difference: the value's bytes, the
    /// width, the sign, `to_i64`, `to_u64`, a refusal's words, the ordering, the
    /// canonical form. NO PART OF THE API: the repository's own tests and fuzz
    /// crate alone.
    #[doc(hidden)]
    pub fn number_engine_agree_for_test(
        op: u8,
        a: &[u8],
        b: &[u8],
        require_minimal: bool,
    ) -> Result<Result<Vec<u8>, String>, String> {
        let read = |bytes: &[u8]| {
            let today = ScriptNum::from_bytes(bytes, require_minimal).map_err(|e| e.to_string());
            let int = Num::decode(bytes, require_minimal).map_err(|e| e.to_string());
            match (today, int) {
                (Ok(x), Ok(y)) => {
                    same(&x, &y, "the read")?;
                    Ok(Ok((x, y)))
                }
                (Err(x), Err(y)) if x == y => Ok(Err(x)),
                (x, y) => Err(format!("the read of {bytes:02x?}: today {x:?}, Int {y:?}")),
            }
        };
        let (x1, y1) = match read(a)? {
            Ok(pair) => pair,
            Err(words) => return Ok(Err(words)),
        };
        let (x2, y2) = match read(b)? {
            Ok(pair) => pair,
            Err(words) => return Ok(Err(words)),
        };
        if x1.cmp(&x2) != y1.cmp(&y2) {
            return Err(format!("the ordering of {a:02x?} and {b:02x?}"));
        }
        let count = x2
            .to_u64()
            .map_or(SHIFT_COUNT_MAX, |n| n.min(SHIFT_COUNT_MAX));
        let (x, y) = match op % 11 {
            0 => (x1.add(&x2), y1.add(y2)),
            1 => (x1.sub(&x2), y1.sub(y2)),
            2 => (x1.mul(&x2), y1.mul(y2)),
            3 | 4 if x2.is_zero() => return Ok(Ok(Vec::new())),
            3 => (x1.div(&x2), y1.div(y2)),
            4 => (x1.mod_floor(&x2), y1.rem(y2)),
            5 => (x1.neg(), y1.neg()),
            6 => (x1.abs(), y1.abs()),
            7 => (x1.shl_bits(count), y1.shl_bits(count)),
            8 => (
                x1.shr_bits_toward_zero(count),
                y1.shr_bits_toward_zero(count),
            ),
            9 => (
                BigNumber::from_i64(ordering(x1.cmp(&x2))),
                Num::from_i64(ordering(y1.cmp(&y2))),
            ),
            _ => (x1, y1),
        };
        same(&x, &y, "the result")?;
        Ok(Ok(y.encode()))
    }

    /// `-1`, `0` or `1` for an ordering.
    fn ordering(order: std::cmp::Ordering) -> i64 {
        order as i64
    }

    /// Every answer of a value compared: the encoding, the width, the sign, the
    /// two conversions, the text, and the canonical form.
    fn same(x: &BigNumber, y: &Num, what: &str) -> Result<(), String> {
        let differs = |field: &str| Err(format!("{what}: {field} differs: today {x:?}, Int {y:?}"));
        if ScriptNum::to_bytes(x) != y.encode() {
            return differs("the encoding");
        }
        if ScriptNum::try_to_bytes(x).ok() != y.try_encode().ok() {
            return differs("the fallible encoding");
        }
        if x.bit_length() != y.bit_length() || x.byte_length() != y.byte_length() {
            return differs("the width");
        }
        if x.as_bigint().bits() != Number::bits(y) {
            return differs("the bits");
        }
        if x.is_negative() != y.is_negative() || x.is_zero() != y.is_zero() {
            return differs("the sign");
        }
        if x.to_i64() != y.to_i64() || x.to_u64() != y.to_u64() {
            return differs("a conversion");
        }
        if x.to_dec_string() != y.to_dec_string() {
            return differs("the decimal text");
        }
        // the canonical rule: small exactly when the magnitude is below 2^127
        if y.is_small() != (x.bit_length() <= 127) {
            return differs("the form");
        }
        Ok(())
    }
}
#[cfg(feature = "internal-test-doors")]
#[doc(hidden)]
pub use agree::number_engine_agree_for_test;

#[cfg(test)]
#[path = "num_int_tests.rs"]
mod tests;
