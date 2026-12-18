//! The first engine's side of the number engine's two differential doors
//! (#514): each door hands the crate's answer as bytes or as plain readings,
//! and the judgment against `num-bigint` is made here, by the caller, so no
//! build of the library names `num-bigint`. Shared by the fuzz targets
//! `fuzz_number_engine`, `fuzz_script_numbers` and `fuzz_script_numbers_long`
//! and by the library's unit tests (`#[path]`, as
//! `primitives::number_oracle`). Each judgment answers `Err` naming the
//! first difference.
#![allow(dead_code)]

use bsv_rs::primitives::number_engine_mul_for_test;
use bsv_rs::script::{number_engine_run_for_test, NumberReadingsForTest, ScriptNum};
use num_bigint::{BigInt, Sign};

#[path = "script_bytes_big_514.rs"]
mod script_bytes;
pub(crate) use script_bytes::{big_of_script_bytes, script_bytes_of_big};

// ---------------------------------------------------------------------------
// The engine's door: multiply and divide.
// ---------------------------------------------------------------------------

/// A value as `primitives::number_engine_mul_for_test` hands it: byte 0 its
/// sign (1 negative), then its magnitude, little-endian.
fn big_of_door(value: &[u8]) -> BigInt {
    match value.split_first() {
        Some((&1, magnitude)) => BigInt::from_bytes_le(Sign::Minus, magnitude),
        Some((_, magnitude)) => BigInt::from_bytes_le(Sign::Plus, magnitude),
        None => BigInt::ZERO,
    }
}

/// Runs the operation `input` names through the engine's door and holds its
/// answer to `num-bigint`: a product to `x y`; a divide's dividend to the one
/// its code names (the left operand for code 0; for code 1 `x y` alone with
/// bit 6, else `x y + |y| - 1` of `x`'s sign), its quotient and remainder to
/// [`judge_divide`]. `Ok(())` where they agree; an engine's refusal is a
/// difference.
pub(crate) fn number_engine_mul_agree(input: &[u8]) -> Result<(), String> {
    let op = input.first().copied().unwrap_or(0);
    let values: Vec<BigInt> = number_engine_mul_for_test(input)?
        .iter()
        .map(|v| big_of_door(v))
        .collect();
    let lengths = |x: &BigInt, y: &BigInt| format!("op {op}: {} x {} bits", x.bits(), y.bits());
    match values.as_slice() {
        [] => Ok(()),
        [x, y, product] if *product == x * y => Ok(()),
        [x, y, _] => Err(format!(
            "{}: the engine's product differs from num-bigint's",
            lengths(x, y)
        )),
        [x, y, dividend, q, r] => {
            if *dividend != dividend_of(op, x, y) {
                return Err(format!(
                    "{}: the dividend differs from num-bigint's",
                    lengths(x, y)
                ));
            }
            judge_divide(dividend, y, q, r).map_err(|what| format!("{}: {what}", lengths(x, y)))
        }
        _ => Err(format!(
            "op {op}: the door answered {} values",
            values.len()
        )),
    }
}

/// The dividend a divide of operation byte `op` names over `x` and `y`.
fn dividend_of(op: u8, x: &BigInt, y: &BigInt) -> BigInt {
    if op & 0x03 != 0x01 {
        return x.clone();
    }
    let rest = if op & 0x40 != 0 {
        BigInt::ZERO
    } else {
        (BigInt::from(y.magnitude().clone()) - 1u32).max(BigInt::ZERO)
    };
    let rest = if x.sign() == Sign::Minus { -rest } else { rest };
    x * y + rest
}

/// A quotient and remainder of `x` by `y` (not zero) held to the definition,
/// each part apart, then to `num-bigint`'s (truncated toward zero, the
/// remainder of the dividend's sign): the first part it fails, named.
pub(crate) fn judge_divide(
    x: &BigInt,
    y: &BigInt,
    q: &BigInt,
    r: &BigInt,
) -> Result<(), &'static str> {
    if q * y + r != *x {
        return Err("x is not q y + r");
    }
    if r.magnitude() >= y.magnitude() {
        return Err("the remainder is not below the divisor");
    }
    if !(r.sign() == Sign::NoSign || r.sign() == x.sign()) {
        return Err("the remainder is not of the dividend's sign");
    }
    if (q, r) != (&(x / y), &(x % y)) {
        return Err("the quotient or remainder differs from num-bigint's");
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// The interpreter's door: script numbers through `Int`.
// ---------------------------------------------------------------------------

/// The longest shift count the door takes, `script::number_engine_run_for_test`'s
/// own figure.
const SHIFT_COUNT_MAX: u64 = 1 << 16;

/// The longest value whose decimal text the door writes, in bits (16 KiB),
/// the door's own figure: past it both sides leave the text empty and the
/// encodings alone say the two values are one.
pub(crate) const DECIMAL_BITS_MAX: u64 = 1 << 17;

/// `text()` for a value of at most [`DECIMAL_BITS_MAX`] bits, the empty
/// text for a longer one.
pub(crate) fn decimal_within(bits: u64, text: impl FnOnce() -> String) -> String {
    if bits <= DECIMAL_BITS_MAX {
        text()
    } else {
        String::new()
    }
}

/// Runs operation `op` (taken modulo 11: add, sub, mul, div, rem, neg, abs,
/// left shift, right shift toward zero, compare, read alone) on the script
/// numbers `a` and `b` through the interpreter's door (`Int`) and here through
/// `ScriptNum`'s refusal and `num-bigint`'s own arithmetic, each value read
/// and answered as a `BigInt` alone (this side's texts name it `today`).
/// Answers the result's minimal encoding where every answer agrees, the
/// read's refusal in its words as `Ok(Err(..))` where both refuse alike, and
/// `Err` naming the first difference: a reading of a value, a refusal's
/// words or the ordering.
pub(crate) fn number_engine_agree(
    op: u8,
    a: &[u8],
    b: &[u8],
    require_minimal: bool,
) -> Result<Result<Vec<u8>, String>, String> {
    let run = number_engine_run_for_test(op, a, b, require_minimal);
    let read = |bytes: &[u8], int: &Result<NumberReadingsForTest, String>| {
        let today = ScriptNum::from_bytes(bytes, require_minimal)
            .map(|_| big_of_script_bytes(bytes))
            .map_err(|e| e.to_string());
        match (today, int) {
            (Ok(x), Ok(y)) => {
                same(&x, &named(y), "the read")?;
                Ok(Ok(x))
            }
            (Err(x), Err(y)) => refused_alike(bytes, x, y),
            (x, y) => Err(format!("the read of {bytes:02x?}: today {x:?}, Int {y:?}")),
        }
    };
    let a1 = match read(a, &run.0)? {
        Ok(x) => x,
        Err(words) => return Ok(Err(words)),
    };
    let a2 = match read(b, &run.1)? {
        Ok(x) => x,
        Err(words) => return Ok(Err(words)),
    };
    let order = a1.cmp(&a2) as i64;
    if run.2 != Some(order) {
        return Err(format!("the ordering of {a:02x?} and {b:02x?}"));
    }
    let count = u64::try_from(&a2).map_or(SHIFT_COUNT_MAX, |n| n.min(SHIFT_COUNT_MAX));
    let x = match op % 11 {
        0 => &a1 + &a2,
        1 => &a1 - &a2,
        2 => &a1 * &a2,
        3 | 4 if a2.sign() == Sign::NoSign => return Ok(Ok(Vec::new())),
        3 => &a1 / &a2,
        4 => &a1 % &a2,
        5 => -&a1,
        6 => BigInt::from(a1.magnitude().clone()),
        7 => &a1 << count,
        8 => BigInt::from_biguint(a1.sign(), a1.magnitude() >> count),
        9 => BigInt::from(order),
        _ => a1,
    };
    let Some(y) = run.3.as_ref().map(named) else {
        return Err(format!("op {op}: the door answered no result"));
    };
    same(&x, &y, "the result")?;
    Ok(Ok(y.encoding))
}

/// A read both engines refuse: their words where they are the same, else
/// the difference named.
fn refused_alike<T>(bytes: &[u8], today: String, int: &str) -> Result<Result<T, String>, String> {
    if today == int {
        Ok(Err(today))
    } else {
        Err(format!(
            "the read of {bytes:02x?}: today {today:?}, Int {int:?}"
        ))
    }
}

/// Every answer of a value compared, each on its own.
fn same(x: &BigInt, y: &Readings, what: &str) -> Result<(), String> {
    compare(&of_big(x), y)
        .map_err(|field| format!("{what}: {field} differs: today {x:?}, Int {y:?}"))
}

/// Today's answers, read from the `BigInt` itself: nothing of the crate
/// between the value and its readings.
fn of_big(v: &BigInt) -> Readings {
    let bits = v.bits();
    let encoding = script_bytes_of_big(v);
    let length = |n: u64| usize::try_from(n).unwrap_or(usize::MAX);
    Readings {
        // today's writer cannot fail short of the allocator: its fallible
        // reading is its plain one, so this compares `Int`'s `try_encode` alone
        fallible_encoding: Some(encoding.clone()),
        encoding,
        bit_length: length(bits),
        byte_length: length(bits.div_ceil(8)),
        bits,
        negative: v.sign() == Sign::Minus,
        zero: v.sign() == Sign::NoSign,
        to_i64: i64::try_from(v).ok(),
        to_u64: u64::try_from(v).ok(),
        decimal: decimal_within(bits, || v.to_string()),
        // the canonical rule: small exactly when the magnitude is below 2^127
        small: bits <= 127,
    }
}

/// The answers of one value, by name: the door's readings
/// (`NumberReadingsForTest`, a tuple in this order) or this side's.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Readings {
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

/// The door's readings by name.
fn named(r: &NumberReadingsForTest) -> Readings {
    let (encoding, fallible_encoding, bit_length, byte_length, bits, negative, zero, to_i64) =
        (r.0.clone(), r.1.clone(), r.2, r.3, r.4, r.5, r.6, r.7);
    Readings {
        encoding,
        fallible_encoding,
        bit_length,
        byte_length,
        bits,
        negative,
        zero,
        to_i64,
        to_u64: r.8,
        decimal: r.9.clone(),
        small: r.10,
    }
}

/// The first reading that differs, by name; each reading is compared on
/// its own, so a difference in any one of them alone is refused.
fn compare(today: &Readings, int: &Readings) -> Result<(), &'static str> {
    let fields: [(bool, &'static str); 11] = [
        (today.encoding == int.encoding, "the encoding"),
        (
            today.fallible_encoding == int.fallible_encoding,
            "the fallible encoding",
        ),
        (today.bit_length == int.bit_length, "the bit length"),
        (today.byte_length == int.byte_length, "the byte length"),
        (today.bits == int.bits, "the bits"),
        (today.negative == int.negative, "the sign"),
        (today.zero == int.zero, "the zero test"),
        (today.to_i64 == int.to_i64, "to_i64"),
        (today.to_u64 == int.to_u64, "to_u64"),
        (today.decimal == int.decimal, "the decimal text"),
        (today.small == int.small, "the form"),
    ];
    match fields.iter().find(|(agree, _)| !agree) {
        Some((_, field)) => Err(field),
        None => Ok(()),
    }
}

// #514: the comparison refuses every difference it compares, each reading on
// its own: a judgment that answered `Ok` for any pair, or that compared two
// readings as one, would let a difference pass.
#[cfg(test)]
mod tests {
    use super::{
        big_of_script_bytes, compare, decimal_within, named, number_engine_run_for_test, of_big,
        refused_alike, same, script_bytes_of_big, Readings, DECIMAL_BITS_MAX,
    };
    use num_bigint::BigInt;

    /// `Int`'s readings of `v`, by the door's read alone (operation 10).
    fn int_of(v: &BigInt) -> Readings {
        named(
            &number_engine_run_for_test(10, &script_bytes_of_big(v), &[], false)
                .0
                .expect("a minimal encoding reads"),
        )
    }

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
        let today = of_big(&BigInt::from(5));
        let int = int_of(&BigInt::from(5));
        assert_eq!(compare(&today, &int), Ok(()));
        (today, int)
    }

    // The decimal text is compared to the door's figure and no further:
    // a value of exactly that many bits has its text on both sides, one
    // bit more has none on either, and its bytes still decide.
    #[test]
    fn the_decimal_text_is_compared_to_its_bound_and_no_further_514() {
        let seven = || String::from("7");
        assert_eq!(DECIMAL_BITS_MAX, 16 * 1024 * 8);
        assert_eq!(decimal_within(DECIMAL_BITS_MAX, seven), "7");
        assert_eq!(decimal_within(DECIMAL_BITS_MAX + 1, seven), "");
        assert_eq!(decimal_within(0, seven), "7");
        for (bits, has_text) in [(DECIMAL_BITS_MAX, true), (DECIMAL_BITS_MAX + 1, false)] {
            let value = (BigInt::from(1) << bits) - 1;
            let today = of_big(&value);
            let int = int_of(&value);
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
            let y = int_of(&BigInt::from(other));
            assert!(same(&five, &y, "probe").is_err(), "5 against {other}");
        }
        let large = BigInt::from(1) << 200u32;
        assert!(same(&large, &int_of(&BigInt::from(1)), "probe").is_err());
        assert!(same(&five, &int_of(&five), "probe").is_ok());
        let refusal = same(&five, &int_of(&BigInt::from(6)), "probe");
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
        assert!(of_big(&top).small);
        assert!(of_big(&-&top).small);
        assert!(!of_big(&(&top + 1)).small);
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
