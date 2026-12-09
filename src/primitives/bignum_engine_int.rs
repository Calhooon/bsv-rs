//! `BigNumber`'s engine under the UNSTABLE `a8-numbers` feature (#514): the
//! crate-private `Int` (`src/primitives/number/`), the same functions
//! `bignum_engine.rs` gives over `BigInt`, with the same answers.
//!
//! An operation whose operands are all in `Int`'s small form (an `i128`
//! inline, every value of `-(2^127 - 1) ..= 2^127 - 1`) is computed there
//! where its result stays in that range; every other operation, and every
//! operation without a small-form path (the text and byte forms, `pow`,
//! `modpow`, `gcd`), is the first engine's function on the values as
//! `BigInt`, its result put back in `Int`'s canonical form. The differential
//! tests (`bignum_differential_tests.rs`) hold every public `BigNumber`
//! operation to the first engine's answer.

use super::bignum_engine_big as big;
use super::number::Int;
use num_bigint::{BigInt, ParseBigIntError};
use std::borrow::Cow;
use std::cmp::Ordering;

/// The engine's value.
pub(crate) type E = Int;

/// The engine's value lent as a `BigInt`, built for the call where it is
/// held in the small form.
pub(crate) type BigRef<'a> = Cow<'a, BigInt>;

/// The value lent as a `BigInt`.
pub(crate) fn as_big(value: &E) -> BigRef<'_> {
    value.bigint()
}

/// The value moved out as a `BigInt`.
pub(crate) fn into_big(value: E) -> BigInt {
    value.into_bigint()
}

/// A `BigInt` as the engine's value, in its canonical form.
pub(crate) fn from_big(value: BigInt) -> E {
    Int::from_bigint(value)
}

/// A value of the small range (every `i64` and `u64` is one).
fn small(value: i128) -> E {
    Int::from_small_value(value).unwrap_or_else(|| from_big(BigInt::from(value)))
}

/// The first engine's answer on `a`, back in the canonical form.
fn unary_big(a: &E, op: impl FnOnce(&BigInt) -> BigInt) -> E {
    from_big(op(&a.bigint()))
}

/// A binary operation: the small form's where both operands are small and
/// the result stays in the small range, the first engine's otherwise.
fn binary(
    a: &E,
    b: &E,
    small_op: impl FnOnce(i128, i128) -> Option<i128>,
    big_op: impl FnOnce(&BigInt, &BigInt) -> BigInt,
) -> E {
    small_result(a, b, small_op).unwrap_or_else(|| from_big(big_op(&a.bigint(), &b.bigint())))
}

/// The small form's answer where both operands are small and it stays in
/// the small range.
fn small_result(a: &E, b: &E, small_op: impl FnOnce(i128, i128) -> Option<i128>) -> Option<E> {
    small_op(a.small_value()?, b.small_value()?).and_then(Int::from_small_value)
}

// ----------------------------------------------------------------------------
// Construction
// ----------------------------------------------------------------------------

/// Zero.
pub(crate) fn zero() -> E {
    Int::zero()
}

/// One.
pub(crate) fn one() -> E {
    small(1)
}

/// The value of an `i64`.
pub(crate) fn from_i64(value: i64) -> E {
    small(i128::from(value))
}

/// The value of a `u64`.
pub(crate) fn from_u64(value: u64) -> E {
    small(i128::from(value))
}

/// Hexadecimal digits read as an unsigned value, `None` for a text that is
/// not hex.
pub(crate) fn parse_hex_unsigned(digits: &str) -> Option<E> {
    big::parse_hex_unsigned(digits).map(from_big)
}

/// A decimal text, its sign included.
pub(crate) fn parse_dec(text: &str) -> Result<E, ParseBigIntError> {
    big::parse_dec(text).map(from_big)
}

/// Big-endian bytes, unsigned.
pub(crate) fn from_bytes_be(bytes: &[u8]) -> E {
    from_big(big::from_bytes_be(bytes))
}

/// Little-endian bytes, unsigned.
pub(crate) fn from_bytes_le(bytes: &[u8]) -> E {
    from_big(big::from_bytes_le(bytes))
}

/// Big-endian bytes in two's complement.
pub(crate) fn from_signed_bytes_be(bytes: &[u8]) -> E {
    from_big(big::from_signed_bytes_be(bytes))
}

// ----------------------------------------------------------------------------
// The magnitude's forms
// ----------------------------------------------------------------------------

/// The magnitude in lower-case hex, no leading zero (`0` for zero).
pub(crate) fn magnitude_hex(value: &E) -> String {
    big::magnitude_hex(&value.bigint())
}

/// The magnitude's bytes, big-endian or little-endian (`[0]` for zero).
pub(crate) fn magnitude_bytes(value: &E, big_endian: bool) -> Vec<u8> {
    big::magnitude_bytes(&value.bigint(), big_endian)
}

/// The decimal text, its sign included.
pub(crate) fn to_dec_string(value: &E) -> String {
    value.to_dec_string()
}

// ----------------------------------------------------------------------------
// Arithmetic
// ----------------------------------------------------------------------------

/// `a + b`.
pub(crate) fn add(a: &E, b: &E) -> E {
    binary(a, b, i128::checked_add, big::add)
}

/// `a - b`.
pub(crate) fn sub(a: &E, b: &E) -> E {
    binary(a, b, i128::checked_sub, big::sub)
}

/// `a + b`, `a` taken: the small form's sum where both are small and it
/// stays in the small range, else `num-bigint`'s owned sum.
pub(crate) fn add_owned(a: E, b: &E) -> E {
    match small_result(&a, b, i128::checked_add) {
        Some(result) => result,
        None => from_big(big::add_owned(a.into_bigint(), &b.bigint())),
    }
}

/// `a + b`, both taken.
pub(crate) fn add_owned_pair(a: E, b: E) -> E {
    a.add(b)
}

/// `a - b`, `b` taken: the small form's difference where both are small and
/// it stays in the small range, else `num-bigint`'s, into `b`'s buffer.
pub(crate) fn sub_owned_rhs(a: &E, b: E) -> E {
    match small_result(a, &b, i128::checked_sub) {
        Some(result) => result,
        None => from_big(big::sub_owned_rhs(&a.bigint(), b.into_bigint())),
    }
}

/// `a * b`.
pub(crate) fn mul(a: &E, b: &E) -> E {
    binary(a, b, i128::checked_mul, big::mul)
}

/// `a / b`, truncated toward zero; the caller has refused a zero divisor.
pub(crate) fn div(a: &E, b: &E) -> E {
    binary(a, b, i128::checked_div, big::div)
}

/// `a % b`, of the dividend's sign; the caller has refused a zero divisor.
pub(crate) fn rem(a: &E, b: &E) -> E {
    binary(a, b, i128::checked_rem, big::rem)
}

/// `-a`.
pub(crate) fn neg(a: &E) -> E {
    a.clone().neg()
}

/// `-a`, `a` taken.
pub(crate) fn neg_owned(a: E) -> E {
    a.neg()
}

/// `|a|`.
pub(crate) fn abs(a: &E) -> E {
    a.clone().abs()
}

/// `a^exp`.
pub(crate) fn pow(a: &E, exp: u32) -> E {
    unary_big(a, |x| big::pow(x, exp))
}

/// `a * 2^bits`, the sign kept.
pub(crate) fn shl(a: &E, bits: u64) -> E {
    a.shl_bits(bits)
}

/// A right shift of the magnitude, the sign kept (toward zero).
pub(crate) fn shr_toward_zero(a: &E, bits: u64) -> E {
    a.shr_bits_toward_zero(bits)
}

/// `base^exp mod modulus`, the first engine's.
pub(crate) fn modpow(base: &E, exp: &E, modulus: &E) -> E {
    from_big(big::modpow(
        &base.bigint(),
        &exp.bigint(),
        &modulus.bigint(),
    ))
}

/// The greatest common divisor, the first engine's.
pub(crate) fn gcd(a: &E, b: &E) -> E {
    from_big(big::gcd(&a.bigint(), &b.bigint()))
}

// ----------------------------------------------------------------------------
// Reading the value
// ----------------------------------------------------------------------------

/// The order of `a` and `b`.
pub(crate) fn cmp(a: &E, b: &E) -> Ordering {
    Ord::cmp(a, b)
}

/// Whether the value is zero.
pub(crate) fn is_zero(a: &E) -> bool {
    Int::is_zero(a)
}

/// Whether the value is below zero.
pub(crate) fn is_negative(a: &E) -> bool {
    Int::is_negative(a)
}

/// Whether the value is above zero.
pub(crate) fn is_positive(a: &E) -> bool {
    !a.is_zero() && !a.is_negative()
}

/// Whether the value is even.
pub(crate) fn is_even(a: &E) -> bool {
    match a.small_value() {
        Some(x) => x & 1 == 0,
        None => big::is_even(&a.bigint()),
    }
}

/// The magnitude's bits (0 for zero).
pub(crate) fn bits(a: &E) -> u64 {
    Int::bits(a)
}

/// The value as an `i64`, if it fits.
pub(crate) fn to_i64(a: &E) -> Option<i64> {
    Int::to_i64(a)
}

/// The value as a `u64`, if it is not negative and fits.
pub(crate) fn to_u64(a: &E) -> Option<u64> {
    Int::to_u64(a)
}

/// Feeds the value to a hasher (the canonical form's, so equal values hash
/// alike).
pub(crate) fn hash<H: std::hash::Hasher>(a: &E, state: &mut H) {
    <Int as std::hash::Hash>::hash(a, state);
}
