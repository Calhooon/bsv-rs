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
use super::Spend;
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

impl Spend {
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

/// The differential door of the interpreter's number engine and its oracle
/// (#514), built only with `internal-test-doors`: one operation on two script
/// numbers through the oracle's path (`ScriptNum`'s refusal, then the value
/// and the arithmetic of `num-bigint`, the engine `BigNumber` held before
/// the crate's own, read and answered as a `BigInt` alone; `BigNumber` is on
/// `Int` too, so neither its methods nor its canonical form sit on this side)
/// and through `Int`, every answer compared. Its texts name the oracle's side
/// `today`.
#[cfg(feature = "internal-test-doors")]
mod agree {
    use crate::primitives::number::bigint_script::{big_of_script_bytes, script_bytes_of_big};
    use crate::script::script_num::ScriptNum;
    use num_bigint::BigInt;
    use num_traits::{Signed, ToPrimitive, Zero};

    use super::super::num::{Num, Number};

    /// A read both engines refuse: their words where they are the same, else
    /// the difference named.
    fn refused_alike<T>(
        bytes: &[u8],
        today: String,
        int: &str,
    ) -> Result<Result<T, String>, String> {
        if today == int {
            Ok(Err(today))
        } else {
            Err(format!(
                "the read of {bytes:02x?}: today {today:?}, Int {int:?}"
            ))
        }
    }

    /// The longest shift count the door takes, so one input cannot ask for an
    /// unbounded result.
    const SHIFT_COUNT_MAX: u64 = 1 << 16;

    /// The longest value whose decimal text the door compares, in bits (16
    /// KiB): every result of operands of at most 255 bytes, a shift by
    /// [`SHIFT_COUNT_MAX`] among them, is under it. The text is quadratic in
    /// the value's length; past the figure the encodings alone say the two
    /// values are one, and the engine's text has its own tests
    /// (`src/primitives/number/large_tests.rs`).
    pub(super) const DECIMAL_BITS_MAX: u64 = 1 << 17;

    const _: () = assert!(SHIFT_COUNT_MAX + 255 * 8 <= DECIMAL_BITS_MAX);

    /// `text()` for a value of at most [`DECIMAL_BITS_MAX`] bits, the empty
    /// text for a longer one.
    pub(super) fn decimal_within(bits: u64, text: impl FnOnce() -> String) -> String {
        if bits <= DECIMAL_BITS_MAX {
            text()
        } else {
            String::new()
        }
    }

    /// Runs operation `op` (taken modulo 11: add, sub, mul, div, rem, neg, abs,
    /// left shift, right shift toward zero, compare, read alone) on the script
    /// numbers `a` and `b` through both engines, `require_minimal` the read's
    /// rule. A shift's count is `b`'s value, capped at 65,536 bits; a division by
    /// zero is not run. Answers the result's minimal encoding where every answer
    /// agrees, the read's refusal in its words as `Ok(Err(..))` where both refuse
    /// alike, and `Err` naming the first difference: the encoding, the
    /// fallible encoding, the bit length, the byte length, the bits, the sign,
    /// the zero test, `to_i64`, `to_u64`, the decimal text (of a value to
    /// [`DECIMAL_BITS_MAX`] bits), the form, a refusal's words or the ordering.
    /// NO PART OF THE API: the repository's own tests and fuzz crate alone.
    #[doc(hidden)]
    pub fn number_engine_agree_for_test(
        op: u8,
        a: &[u8],
        b: &[u8],
        require_minimal: bool,
    ) -> Result<Result<Vec<u8>, String>, String> {
        let read = |bytes: &[u8]| {
            let today = ScriptNum::from_bytes(bytes, require_minimal)
                .map(|_| big_of_script_bytes(bytes))
                .map_err(|e| e.to_string());
            let int = Num::decode(bytes, require_minimal).map_err(|e| e.to_string());
            match (today, int) {
                (Ok(x), Ok(y)) => {
                    same(&x, &y, "the read")?;
                    Ok(Ok((x, y)))
                }
                (Err(x), Err(y)) => refused_alike(bytes, x, &y),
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
        let (a1, a2) = (x1, x2);
        let (x, y) = match op % 11 {
            0 => (&a1 + &a2, y1.add(y2)),
            1 => (&a1 - &a2, y1.sub(y2)),
            2 => (&a1 * &a2, y1.mul(&y2)),
            3 | 4 if a2.is_zero() => return Ok(Ok(Vec::new())),
            3 => (&a1 / &a2, y1.div(y2)),
            4 => (&a1 % &a2, y1.rem(y2)),
            5 => (-&a1, y1.neg()),
            6 => (BigInt::from(a1.magnitude().clone()), y1.abs()),
            7 => (&a1 << count, y1.shl_bits(count)),
            8 => (
                BigInt::from_biguint(a1.sign(), a1.magnitude() >> count),
                y1.shr_bits_toward_zero(count),
            ),
            9 => (
                BigInt::from(ordering(a1.cmp(&a2))),
                Num::from_i64(ordering(y1.cmp(&y2))),
            ),
            _ => (a1, y1),
        };
        same(&x, &y, "the result")?;
        Ok(Ok(y.encode()))
    }

    /// `-1`, `0` or `1` for an ordering.
    fn ordering(order: std::cmp::Ordering) -> i64 {
        order as i64
    }

    /// Every answer of a value compared, each on its own: the encoding, the
    /// fallible encoding, the bit and byte lengths, the bits, the sign, the zero
    /// test, `to_i64`, `to_u64`, the decimal text and the form.
    fn same(x: &BigInt, y: &Num, what: &str) -> Result<(), String> {
        compare(&Readings::of_big(x), &Readings::of_int(y))
            .map_err(|field| format!("{what}: {field} differs: today {x:?}, Int {y:?}"))
    }

    /// The answers of one value the door compares, each read on its own.
    #[derive(Clone, Debug, PartialEq)]
    struct Readings {
        encoding: Vec<u8>,
        fallible_encoding: Option<Vec<u8>>,
        bit_length: usize,
        byte_length: usize,
        bits: u64,
        negative: bool,
        zero: bool,
        to_i64: Option<i64>,
        to_u64: Option<u64>,
        decimal: String,
        small: bool,
    }

    impl Readings {
        /// Today's answers, read from the `BigInt` itself: no `BigNumber`
        /// and no `Int` between the value and its readings.
        fn of_big(v: &BigInt) -> Self {
            let bits = v.bits();
            let encoding = script_bytes_of_big(v);
            Self {
                // today's writer cannot fail short of the allocator: its fallible
                // reading is its plain one, so this compares `Int`'s `try_encode` alone
                fallible_encoding: Some(encoding.clone()),
                encoding,
                bit_length: crate::primitives::saturating_usize(bits),
                byte_length: crate::primitives::saturating_usize(bits.div_ceil(8)),
                bits,
                negative: v.is_negative(),
                zero: v.is_zero(),
                to_i64: v.to_i64(),
                to_u64: v.to_u64(),
                decimal: decimal_within(bits, || v.to_string()),
                // the canonical rule: small exactly when the magnitude is below 2^127
                small: bits <= 127,
            }
        }

        /// `Int`'s answers.
        fn of_int(y: &Num) -> Self {
            Self {
                encoding: y.encode(),
                fallible_encoding: y.try_encode().ok(),
                bit_length: y.bit_length(),
                byte_length: y.byte_length(),
                bits: Number::bits(y),
                negative: y.is_negative(),
                zero: y.is_zero(),
                to_i64: y.to_i64(),
                to_u64: y.to_u64(),
                decimal: decimal_within(Number::bits(y), || y.to_dec_string()),
                small: y.is_small(),
            }
        }
    }

    /// The first reading that differs, by name; each reading is compared on
    /// its own, so a difference in any one of them alone is refused.
    fn compare(today: &Readings, int: &Readings) -> Result<(), &'static str> {
        if today.encoding != int.encoding {
            return Err("the encoding");
        }
        if today.fallible_encoding != int.fallible_encoding {
            return Err("the fallible encoding");
        }
        if today.bit_length != int.bit_length {
            return Err("the bit length");
        }
        if today.byte_length != int.byte_length {
            return Err("the byte length");
        }
        if today.bits != int.bits {
            return Err("the bits");
        }
        if today.negative != int.negative {
            return Err("the sign");
        }
        if today.zero != int.zero {
            return Err("the zero test");
        }
        if today.to_i64 != int.to_i64 {
            return Err("to_i64");
        }
        if today.to_u64 != int.to_u64 {
            return Err("to_u64");
        }
        if today.decimal != int.decimal {
            return Err("the decimal text");
        }
        if today.small != int.small {
            return Err("the form");
        }
        Ok(())
    }

    // #514: the differential door's comparison refuses every difference it
    // compares, each reading on its own: a door that answered `Ok` for any pair,
    // or that compared two readings as one, would let a difference pass.
    #[cfg(test)]
    mod tests {
        use super::{
            big_of_script_bytes, compare, refused_alike, same, script_bytes_of_big, Readings,
        };
        use crate::script::spend::num::Num;
        use num_bigint::BigInt;

        #[test]
        fn two_refusals_agree_only_in_the_same_words_514() {
            let alike = refused_alike::<()>(&[1], "too long".into(), "too long");
            assert_eq!(alike, Ok(Err("too long".to_string())));
            let apart = refused_alike::<()>(&[1], "too long".into(), "not minimal");
            let words = apart.expect_err("two refusals in other words are a difference");
            assert!(
                words.contains("too long") && words.contains("not minimal"),
                "{words}"
            );
        }

        /// The readings of 5 on both sides.
        fn agreeing() -> (Readings, Readings) {
            let today = Readings::of_big(&BigInt::from(5));
            let int = Readings::of_int(&Num::from_i64(5));
            assert_eq!(compare(&today, &int), Ok(()));
            (today, int)
        }

        // The decimal text is compared to the door's figure and no further:
        // a value of exactly that many bits has its text on both sides, one
        // bit more has none on either, and its bytes still decide.
        #[test]
        fn the_decimal_text_is_compared_to_its_bound_and_no_further_514() {
            use super::{decimal_within, Number, DECIMAL_BITS_MAX};
            let seven = || String::from("7");
            assert_eq!(DECIMAL_BITS_MAX, 16 * 1024 * 8);
            assert_eq!(decimal_within(DECIMAL_BITS_MAX, seven), "7");
            assert_eq!(decimal_within(DECIMAL_BITS_MAX + 1, seven), "");
            assert_eq!(decimal_within(0, seven), "7");
            for (bits, has_text) in [(DECIMAL_BITS_MAX, true), (DECIMAL_BITS_MAX + 1, false)] {
                let value = (BigInt::from(1) << bits) - 1;
                let today = Readings::of_big(&value);
                let int =
                    Readings::of_int(&Num::decode(&script_bytes_of_big(&value), true).unwrap());
                assert_eq!(today.bits, bits);
                assert_eq!(compare(&today, &int), Ok(()));
                assert_eq!(
                    (today.decimal.is_empty(), int.decimal.is_empty()),
                    (!has_text, !has_text)
                );
                assert_eq!(today.encoding, int.encoding);
            }
        }

        /// The two sides agree but for the one reading `change` moves on the `Int`
        /// side, which must be the one refused, by its name.
        fn refused_alone(field: &str, change: impl FnOnce(&mut Readings)) {
            let (today, mut int) = agreeing();
            change(&mut int);
            assert_ne!(today, int, "the change moved nothing");
            assert_eq!(compare(&today, &int), Err(field));
        }

        #[test]
        fn the_door_refuses_a_value_that_differs_514() {
            let five = BigInt::from(5);
            for other in [6, -5, 0, 4, i64::MAX] {
                let y = Num::from_i64(other);
                assert!(same(&five, &y, "probe").is_err(), "5 against {other}");
            }
            let large = BigInt::from(1) << 200u32;
            assert!(same(&large, &Num::from_i64(1), "probe").is_err());
            assert!(same(&five, &Num::from_i64(5), "probe").is_ok());
            let refusal = same(&five, &Num::from_i64(6), "probe");
            assert!(
                refusal.is_err_and(|r| r.starts_with("probe: the encoding differs")),
                "the refusal names the encoding"
            );
        }

        /// Today's side reads and writes a script number from the `BigInt`
        /// alone, held to hand-written encodings at the sign and width edges,
        /// and its form reading turns at `2^127` (#514's fold).
        #[test]
        fn todays_side_reads_and_writes_the_bigint_alone_514() {
            let cases: [(i64, &[u8]); 10] = [
                (0, &[]),
                (1, &[0x01]),
                (-1, &[0x81]),
                (127, &[0x7f]),
                (128, &[0x80, 0x00]),
                (-128, &[0x80, 0x80]),
                (255, &[0xff, 0x00]),
                (-255, &[0xff, 0x80]),
                (256, &[0x00, 0x01]),
                (-32_768, &[0x00, 0x80, 0x80]),
            ];
            for (value, bytes) in cases {
                let v = BigInt::from(value);
                assert_eq!(script_bytes_of_big(&v), bytes, "{value}");
                assert_eq!(big_of_script_bytes(bytes), v, "{value}");
            }
            assert_eq!(big_of_script_bytes(&[0x80]), BigInt::from(0));
            let top = (BigInt::from(1) << 127u32) - 1;
            assert!(Readings::of_big(&top).small);
            assert!(Readings::of_big(&-&top).small);
            assert!(!Readings::of_big(&(&top + 1)).small);
            let mut wide = vec![0u8; 16];
            wide.push(0x80);
            wide.push(0x80);
            assert_eq!(script_bytes_of_big(&-(BigInt::from(1) << 135u32)), wide);
        }

        #[test]
        fn the_encoding_alone_differing_is_refused_514() {
            refused_alone("the encoding", |r| r.encoding.push(0));
        }

        #[test]
        fn the_fallible_encoding_alone_differing_is_refused_514() {
            refused_alone("the fallible encoding", |r| r.fallible_encoding = None);
        }

        #[test]
        fn the_bit_length_alone_differing_is_refused_514() {
            refused_alone("the bit length", |r| r.bit_length += 1);
        }

        #[test]
        fn the_byte_length_alone_differing_is_refused_514() {
            refused_alone("the byte length", |r| r.byte_length += 1);
        }

        #[test]
        fn the_bits_alone_differing_is_refused_514() {
            refused_alone("the bits", |r| r.bits += 1);
        }

        #[test]
        fn the_sign_alone_differing_is_refused_514() {
            refused_alone("the sign", |r| r.negative = !r.negative);
        }

        #[test]
        fn the_zero_test_alone_differing_is_refused_514() {
            refused_alone("the zero test", |r| r.zero = !r.zero);
        }

        #[test]
        fn the_signed_conversion_alone_differing_is_refused_514() {
            refused_alone("to_i64", |r| r.to_i64 = None);
        }

        #[test]
        fn the_unsigned_conversion_alone_differing_is_refused_514() {
            refused_alone("to_u64", |r| r.to_u64 = None);
        }

        #[test]
        fn the_decimal_text_alone_differing_is_refused_514() {
            refused_alone("the decimal text", |r| r.decimal.push('0'));
        }

        #[test]
        fn the_form_alone_differing_is_refused_514() {
            refused_alone("the form", |r| r.small = !r.small);
        }
    }
}
#[cfg(feature = "internal-test-doors")]
#[doc(hidden)]
pub use agree::number_engine_agree_for_test;

#[cfg(test)]
#[path = "num_int_tests.rs"]
mod tests;
