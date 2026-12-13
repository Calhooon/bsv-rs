//! `BigNumber`'s engine under the UNSTABLE `a8-numbers` feature (#514): the
//! crate-private `Int` (`src/primitives/number/`), the same functions
//! `bignum_engine.rs` gives over `BigInt`, with the same answers.
//!
//! An operation whose operands are all in `Int`'s small form (an `i128`
//! inline, every value of `-(2^127 - 1) ..= 2^127 - 1`) is computed there
//! where its result stays in that range; add, subtract, negate, the absolute
//! value, the shifts, the parity, the byte forms, the decimal and
//! hexadecimal texts and the multiply (the rungs below the transform's
//! threshold and the transform above it) are `Int`'s own engine's
//! (`number/large.rs`, `number/large/mul.rs`, `number/large/ntt.rs` and
//! `number/large/ntt32.rs`), the divide (`number/large/div.rs`)
//! and the text readers (`number/large/text.rs`,
//! `num-bigint`'s leniency and its refusals' words kept); every other
//! operation (`pow`, `modpow`, `gcd`) is the
//! first engine's function on the values as `BigInt`, its result put back
//! in `Int`'s canonical form. The differential
//! tests (`bignum_differential_tests.rs`) hold every public `BigNumber`
//! operation to the first engine's answer.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::bignum_engine_big as big;
use super::number::{Int, TextRefusal};
use num_bigint::BigInt;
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

/// A copy of `a`, the engine's buffer reserved first (a refusal handed to
/// the allocator's failure handler, as `BigNumber`'s operations are
/// infallible).
fn owned(a: &E) -> E {
    a.copy()
}

/// The first engine's answer on `a`, back in the canonical form.
fn unary_big(a: &E, op: impl FnOnce(&BigInt) -> BigInt) -> E {
    from_big(op(&a.bigint()))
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
/// not hex (the engine's reader, the first engine's leniency kept: a `_`
/// between digits skipped, one leading `+` taken).
pub(crate) fn parse_hex_unsigned(digits: &str) -> Option<E> {
    Int::from_hex_magnitude_text(digits).ok()
}

/// A decimal text, its sign included (the engine's reader, the first
/// engine's leniency kept, and a refusal in the first engine's words).
pub(crate) fn parse_dec(text: &str) -> Result<E, &'static str> {
    Int::from_dec_text(text).map_err(TextRefusal::words)
}

/// Big-endian bytes, unsigned (the engine's reader).
pub(crate) fn from_bytes_be(bytes: &[u8]) -> E {
    Int::from_magnitude_bytes(bytes, true)
}

/// Little-endian bytes, unsigned (the engine's reader).
pub(crate) fn from_bytes_le(bytes: &[u8]) -> E {
    Int::from_magnitude_bytes(bytes, false)
}

/// Big-endian bytes in two's complement (the engine's reader).
pub(crate) fn from_signed_bytes_be(bytes: &[u8]) -> E {
    Int::from_signed_bytes_be(bytes)
}

// ----------------------------------------------------------------------------
// The magnitude's forms
// ----------------------------------------------------------------------------

/// The magnitude in lower-case hex, no leading zero (`0` for zero).
pub(crate) fn magnitude_hex(value: &E) -> String {
    value.magnitude_hex()
}

/// The magnitude's bytes, big-endian or little-endian (`[0]` for zero).
pub(crate) fn magnitude_bytes(value: &E, big_endian: bool) -> Vec<u8> {
    value.magnitude_bytes(big_endian)
}

/// The magnitude's big-endian bytes through a fallible reservation, or `None`
/// where the allocator cannot hold them, so the checked byte door frames a
/// caller's scalar with no allocation that could abort (#1605). The bytes are
/// [`magnitude_bytes`]'s big-endian form for a non-zero magnitude. Zero yields
/// no bytes, as the default engine's door answers it, so the checked byte door
/// reads one answer under either engine; the engine's own writer, which
/// [`magnitude_bytes`] shares, keeps its single zero byte.
pub(crate) fn try_magnitude_bytes_be(value: &E) -> Option<Vec<u8>> {
    if value.is_zero() {
        return Some(Vec::new());
    }
    value.try_magnitude_bytes_be()
}

/// The decimal text, its sign included.
pub(crate) fn to_dec_string(value: &E) -> String {
    value.to_dec_string()
}

// ----------------------------------------------------------------------------
// Arithmetic
// ----------------------------------------------------------------------------

/// `a + b`. `owned(a)` copies `a` at its exact length and the sum then
/// reserves one more limb, a second allocation where `num-bigint`'s `&a + &b`
/// makes one; no speed is claimed at this step.
pub(crate) fn add(a: &E, b: &E) -> E {
    small_result(a, b, i128::checked_add).unwrap_or_else(|| owned(a).add_ref(b))
}

/// `a - b`.
pub(crate) fn sub(a: &E, b: &E) -> E {
    small_result(a, b, i128::checked_sub).unwrap_or_else(|| owned(a).sub_ref(b))
}

/// `a + b`, `a` taken: the engine's sum in `a`'s buffer.
pub(crate) fn add_owned(a: E, b: &E) -> E {
    a.add_ref(b)
}

/// `a + b`, both taken.
pub(crate) fn add_owned_pair(a: E, b: E) -> E {
    a.add(b)
}

/// `a - b`, `b` taken: `-(b - a)`, the engine's difference in `b`'s buffer.
pub(crate) fn sub_owned_rhs(a: &E, b: E) -> E {
    b.sub_ref(a).neg()
}

/// `a * b`: the small form's where it stays in the small range, else the
/// engine's multiply (`number/large/mul.rs`, step L2), on copies of the
/// operands. `owned` copies each operand at its exact length before the
/// product's buffer and the scratch are reserved, two allocations where
/// `num-bigint`'s `&a * &b` copies neither operand; no speed is claimed at
/// this step.
pub(crate) fn mul(a: &E, b: &E) -> E {
    small_result(a, b, i128::checked_mul).unwrap_or_else(|| owned(a).mul(owned(b)))
}

/// `a / b`, truncated toward zero; the caller has refused a zero divisor.
/// The engine's divide (`number/large/div.rs`, step L5), on copies of the
/// operands.
pub(crate) fn div(a: &E, b: &E) -> E {
    small_result(a, b, i128::checked_div).unwrap_or_else(|| owned(a).div(owned(b)))
}

/// `a % b`, of the dividend's sign; the caller has refused a zero divisor.
pub(crate) fn rem(a: &E, b: &E) -> E {
    small_result(a, b, i128::checked_rem).unwrap_or_else(|| owned(a).rem(owned(b)))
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
    a.is_even()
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

/// A script number's bytes as the value, read by the number type itself:
/// sixteen bytes or fewer with no allocation, a longer number's limbs from
/// the element (#514, step L7).
#[cfg(feature = "script")]
pub(crate) fn from_script_bytes(bytes: &[u8]) -> E {
    Int::from_script_bytes(bytes)
}

/// The minimal script encoding's length, the number type's own count.
#[cfg(feature = "script")]
pub(crate) fn script_len(a: &E) -> usize {
    a.script_len()
}

/// Writes the minimal script encoding into the empty `bytes`, whose capacity
/// is already [`script_len`], from the number type's own limbs.
#[cfg(feature = "script")]
pub(crate) fn write_script(a: &E, bytes: &mut Vec<u8>) {
    a.write_script(bytes);
}

#[cfg(test)]
#[path = "bignum_engine_int_tests.rs"]
mod tests;
