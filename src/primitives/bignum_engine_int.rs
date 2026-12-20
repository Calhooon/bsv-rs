//! `BigNumber`'s engine (#514): the crate-private `Int`
//! (`src/primitives/number/`), the same functions the first engine
//! (`bignum_engine.rs`, the unit tests' oracle) gives over `BigInt`, with the
//! same answers.
//!
//! An operation whose operands are all in `Int`'s small form (an `i128`
//! inline, every value of `-(2^127 - 1) ..= 2^127 - 1`) is computed there
//! where its result stays in that range; add, subtract, negate, the absolute
//! value, the shifts, the parity, the byte forms, the decimal and
//! hexadecimal texts and the multiply (the rungs below the transform's
//! threshold and the transform above it) are `Int`'s own engine's
//! (`number/large.rs`, `number/large/mul.rs`, `number/large/ntt.rs` and
//! `number/large/ntt32.rs`), the divide (`number/large/div.rs`),
//! the text readers (`number/large/text.rs`,
//! `num-bigint`'s leniency and its refusals' words kept) and `pow`, `modpow`
//! and `gcd` (`number/powers.rs`, over the engine's multiply and divide): no
//! operation carries a value to `num-bigint`
//! (`tests/arch_number_engine_no_bridge_514.rs`). The differential
//! tests (`bignum_differential_tests.rs`) hold every public `BigNumber`
//! operation to the first engine's answer.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::number::{Int, TextRefusal};
#[cfg(all(test, feature = "script"))]
use num_bigint::BigInt;
use std::cmp::Ordering;

/// The engine's value.
pub(crate) type E = Int;

/// The engine's value lent as a `BigInt`, built for the call where it is
/// held in the small form (the unit tests' reading).
#[cfg(all(test, feature = "script"))]
pub(crate) type BigRef<'a> = std::borrow::Cow<'a, BigInt>;

/// The value lent as a `BigInt` (the unit tests' reading).
#[cfg(all(test, feature = "script"))]
pub(crate) fn as_big(value: &E) -> BigRef<'_> {
    value.bigint()
}

/// The value moved out as a `BigInt` (the unit tests' reading).
#[cfg(all(test, feature = "script"))]
pub(crate) fn into_big(value: E) -> BigInt {
    value.into_bigint()
}

/// A `BigInt` as the engine's value, in its canonical form (the unit tests'
/// door).
#[cfg(all(test, feature = "script"))]
pub(crate) fn from_big(value: BigInt) -> E {
    Int::from_bigint(value)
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
    Int::from_i64(1)
}

/// The value of an `i64`.
pub(crate) fn from_i64(value: i64) -> E {
    Int::from_i64(value)
}

/// The value of a `u64`.
pub(crate) fn from_u64(value: u64) -> E {
    Int::from_u64(value)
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

/// `a + b`, both borrowed: the sum written into one buffer of the longer
/// operand's length, grown only where a carry leaves its top limb: one
/// allocation, as `num-bigint`'s `&a + &b` makes one.
pub(crate) fn add(a: &E, b: &E) -> E {
    a.sum_ref(b, false)
}

/// `a - b`, both borrowed, as [`add`].
pub(crate) fn sub(a: &E, b: &E) -> E {
    a.sum_ref(b, true)
}

/// `a + b`, `a` taken: the engine's sum in `a`'s buffer.
pub(crate) fn add_owned(a: E, b: &E) -> E {
    a.add_ref(b)
}

/// `a + |b|`, `a` taken (`modulo`'s correction of a negative remainder):
/// the engine's sum or difference in `a`'s buffer, `b` read where it lies
/// and never copied for its magnitude.
pub(crate) fn add_abs_owned(a: E, b: &E) -> E {
    if b.is_negative() {
        a.sub_ref(b)
    } else {
        a.add_ref(b)
    }
}

/// `a - b`, `b` taken: `-(b - a)`, the engine's difference in `b`'s buffer.
pub(crate) fn sub_owned_rhs(a: &E, b: E) -> E {
    b.sub_ref(a).neg()
}

/// `a * b`: the small form's where it stays in the small range, else the
/// engine's multiply (`number/large/mul.rs`), which reads both operands where
/// they lie: the product's buffer is the one reservation below Karatsuba's
/// threshold, as `num-bigint`'s `&a * &b` makes one.
pub(crate) fn mul(a: &E, b: &E) -> E {
    a.mul(b)
}

/// `a / b`, truncated toward zero; the caller has refused a zero divisor.
/// The engine's divide (`number/large/div.rs`, step L5), on a copy of the
/// dividend with room for the limb its normalisation may carry into, the
/// divisor read where it lies where its top bit is set; a dividend below the
/// divisor reserves nothing.
pub(crate) fn div(a: &E, b: &E) -> E {
    a.div_ref(b)
}

/// `a % b`, of the dividend's sign, as [`div`]; the caller has refused a
/// zero divisor.
pub(crate) fn rem(a: &E, b: &E) -> E {
    a.rem_ref(b)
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

/// `a^exp`, the engine's (`number/powers.rs`).
pub(crate) fn pow(a: &E, exp: u32) -> E {
    a.pow(exp)
}

/// `a * 2^bits`, the sign kept.
pub(crate) fn shl(a: &E, bits: u64) -> E {
    a.shl_bits(bits)
}

/// A right shift of the magnitude, the sign kept (toward zero).
pub(crate) fn shr_toward_zero(a: &E, bits: u64) -> E {
    a.shr_bits_toward_zero(bits)
}

/// `base^exp mod modulus`, as `BigInt::modpow` answers it, the engine's
/// (`number/powers.rs`); the caller has refused a zero modulus and a
/// negative exponent.
pub(crate) fn modpow(base: &E, exp: &E, modulus: &E) -> E {
    base.modpow(exp, modulus)
}

/// The greatest common divisor, the engine's (`number/powers.rs`).
pub(crate) fn gcd(a: &E, b: &E) -> E {
    a.gcd(b)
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

// they read the value through the script number's doors (`bignum_inner.rs`)
#[cfg(all(test, feature = "script"))]
#[path = "bignum_engine_int_tests.rs"]
mod tests;
