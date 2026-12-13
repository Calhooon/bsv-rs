//! `BigNumber`'s engine: `num-bigint`'s `BigInt`, the value every public
//! method of `bignum.rs` and `bignum_arith.rs` holds and reaches through this
//! one seam (#514). Each function is the expression the method wrote over the
//! value before the seam, moved here unchanged.
//!
//! With the UNSTABLE `a8-numbers` feature the seam is `bignum_engine_int.rs`
//! (the crate-private `Int`), and this file is still built: it is that
//! engine's large form and, in the unit tests, the oracle (`bignum_oracle.rs`
//! builds `BigNumber`'s own files over it).
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use num_bigint::{BigInt, BigUint, ParseBigIntError, Sign};
use num_integer::Integer;
use num_traits::{One, Signed, ToPrimitive, Zero};
use std::cmp::Ordering;

/// The engine's value.
pub(crate) type E = BigInt;

/// The engine's value lent as a `BigInt` (the crate-private doors of
/// `bignum_inner.rs`).
#[cfg(feature = "script")]
pub(crate) type BigRef<'a> = &'a BigInt;

/// The value lent as a `BigInt`.
#[cfg(feature = "script")]
#[inline]
pub(crate) fn as_big(value: &E) -> BigRef<'_> {
    value
}

/// The value moved out as a `BigInt`.
#[cfg(feature = "script")]
#[inline]
pub(crate) fn into_big(value: E) -> BigInt {
    value
}

/// A `BigInt` as the engine's value.
#[cfg(feature = "script")]
#[inline]
pub(crate) fn from_big(value: BigInt) -> E {
    value
}

// ----------------------------------------------------------------------------
// Construction
// ----------------------------------------------------------------------------

/// Zero.
#[inline]
pub(crate) fn zero() -> E {
    BigInt::zero()
}

/// One.
#[inline]
pub(crate) fn one() -> E {
    BigInt::one()
}

/// The value of an `i64`.
#[inline]
pub(crate) fn from_i64(value: i64) -> E {
    BigInt::from(value)
}

/// The value of a `u64`.
#[inline]
pub(crate) fn from_u64(value: u64) -> E {
    BigInt::from(value)
}

/// Hexadecimal digits read as an unsigned value, `None` for a text that is
/// not hex.
#[inline]
pub(crate) fn parse_hex_unsigned(digits: &str) -> Option<E> {
    BigUint::parse_bytes(digits.as_bytes(), 16).map(BigInt::from)
}

/// A decimal text, its sign included.
#[inline]
pub(crate) fn parse_dec(text: &str) -> Result<E, ParseBigIntError> {
    text.parse::<BigInt>()
}

/// Big-endian bytes, unsigned.
#[inline]
pub(crate) fn from_bytes_be(bytes: &[u8]) -> E {
    BigInt::from_bytes_be(Sign::Plus, bytes)
}

/// Little-endian bytes, unsigned.
#[inline]
pub(crate) fn from_bytes_le(bytes: &[u8]) -> E {
    BigInt::from_bytes_le(Sign::Plus, bytes)
}

/// Big-endian bytes in two's complement.
#[inline]
pub(crate) fn from_signed_bytes_be(bytes: &[u8]) -> E {
    BigInt::from_signed_bytes_be(bytes)
}

// ----------------------------------------------------------------------------
// The magnitude's forms
// ----------------------------------------------------------------------------

/// The magnitude in lower-case hex, no leading zero (`0` for zero).
#[inline]
pub(crate) fn magnitude_hex(value: &E) -> String {
    let abs = value.magnitude();
    format!("{abs:x}")
}

/// The magnitude's bytes, big-endian or little-endian (`[0]` for zero).
#[inline]
pub(crate) fn magnitude_bytes(value: &E, big_endian: bool) -> Vec<u8> {
    if big_endian {
        value.magnitude().to_bytes_be()
    } else {
        value.magnitude().to_bytes_le()
    }
}

/// The magnitude's big-endian bytes, framed into a buffer taken by one fallible
/// reservation, or `None` where the allocator cannot hold them.
///
/// The bytes are [`magnitude_bytes`]'s big-endian form, byte for byte, built
/// without its infallible allocation: a magnitude of `n` bits is written low
/// word first into a buffer reserved to its exact length (`bits().div_ceil(8)`)
/// and then reversed, so the checked byte door frames a caller's scalar with no
/// allocation that could abort (#1605). Zero yields an empty buffer.
pub(crate) fn try_magnitude_bytes_be(value: &E) -> Option<Vec<u8>> {
    let byte_len = usize::try_from(value.bits().div_ceil(8)).ok()?;
    let mut out = Vec::new();
    out.try_reserve_exact(byte_len).ok()?;
    out.resize(byte_len, 0);
    // The magnitude's little-endian bytes: each `u64` digit's low bytes into the
    // next eight slots, the top digit's significant bytes filling the last
    // (short) chunk. `reverse` then gives the big-endian form.
    for (chunk, word) in out.chunks_mut(8).zip(value.magnitude().iter_u64_digits()) {
        for (slot, byte) in chunk.iter_mut().zip(word.to_le_bytes()) {
            *slot = byte;
        }
    }
    out.reverse();
    Some(out)
}

/// The decimal text, its sign included.
#[inline]
pub(crate) fn to_dec_string(value: &E) -> String {
    value.to_string()
}

// ----------------------------------------------------------------------------
// Arithmetic
// ----------------------------------------------------------------------------

/// `a + b`.
#[inline]
pub(crate) fn add(a: &E, b: &E) -> E {
    a + b
}

/// `a - b`.
#[inline]
pub(crate) fn sub(a: &E, b: &E) -> E {
    a - b
}

/// `a + b`, `a`'s buffer taken for the sum (the sign corrections of
/// `mod_inverse` and `mod_pow`).
#[inline]
pub(crate) fn add_owned(a: E, b: &E) -> E {
    a + b
}

/// `a + b`, both operands taken, the sum written into one of their buffers
/// (`modulo`'s correction of a negative remainder).
#[inline]
pub(crate) fn add_owned_pair(a: E, b: E) -> E {
    a + b
}

/// `a - b`, `b`'s buffer taken for the difference (the extended Euclid step
/// of `mod_inverse`, `b` the product it has just built).
#[inline]
pub(crate) fn sub_owned_rhs(a: &E, b: E) -> E {
    a - b
}

/// `a * b`.
#[inline]
pub(crate) fn mul(a: &E, b: &E) -> E {
    a * b
}

/// `a / b`, truncated toward zero; the caller has refused a zero divisor.
#[inline]
pub(crate) fn div(a: &E, b: &E) -> E {
    a / b
}

/// `a % b`, of the dividend's sign; the caller has refused a zero divisor.
#[inline]
pub(crate) fn rem(a: &E, b: &E) -> E {
    a % b
}

/// `-a`.
#[inline]
pub(crate) fn neg(a: &E) -> E {
    -a
}

/// `-a`, `a`'s buffer taken (a negative hex text read).
#[inline]
pub(crate) fn neg_owned(a: E) -> E {
    -a
}

/// `|a|`.
#[inline]
pub(crate) fn abs(a: &E) -> E {
    a.abs()
}

/// `a^exp`.
#[inline]
pub(crate) fn pow(a: &E, exp: u32) -> E {
    a.pow(exp)
}

/// `a * 2^bits`, the sign kept.
#[inline]
pub(crate) fn shl(a: &E, bits: u64) -> E {
    a << bits
}

/// A right shift of the magnitude, the sign kept (toward zero).
#[inline]
pub(crate) fn shr_toward_zero(a: &E, bits: u64) -> E {
    let (sign, magnitude) = a.clone().into_parts();
    BigInt::from_biguint(sign, magnitude >> bits)
}

/// `base^exp mod modulus`, as `BigInt::modpow` answers it; the caller has
/// refused a zero modulus and a negative exponent.
#[inline]
pub(crate) fn modpow(base: &E, exp: &E, modulus: &E) -> E {
    base.modpow(exp, modulus)
}

/// The greatest common divisor.
#[inline]
pub(crate) fn gcd(a: &E, b: &E) -> E {
    a.gcd(b)
}

// ----------------------------------------------------------------------------
// Reading the value
// ----------------------------------------------------------------------------

/// The order of `a` and `b`.
#[inline]
pub(crate) fn cmp(a: &E, b: &E) -> Ordering {
    a.cmp(b)
}

/// Whether the value is zero.
#[inline]
pub(crate) fn is_zero(a: &E) -> bool {
    a.is_zero()
}

/// Whether the value is below zero.
#[inline]
pub(crate) fn is_negative(a: &E) -> bool {
    a.is_negative()
}

/// Whether the value is above zero.
#[inline]
pub(crate) fn is_positive(a: &E) -> bool {
    a.is_positive()
}

/// Whether the value is even.
#[inline]
pub(crate) fn is_even(a: &E) -> bool {
    a.is_even()
}

/// The magnitude's bits (0 for zero).
#[inline]
pub(crate) fn bits(a: &E) -> u64 {
    a.bits()
}

/// The value as an `i64`, if it fits.
#[inline]
pub(crate) fn to_i64(a: &E) -> Option<i64> {
    a.to_i64()
}

/// The value as a `u64`, if it is not negative and fits.
#[inline]
pub(crate) fn to_u64(a: &E) -> Option<u64> {
    a.to_u64()
}

/// Feeds the value to a hasher.
#[inline]
pub(crate) fn hash<H: std::hash::Hasher>(a: &E, state: &mut H) {
    std::hash::Hash::hash(a, state);
}

/// A script number's bytes as the value: the magnitude little-endian, the
/// sign bit of the last byte cleared in place, no copy of the operand
/// (bsv-rs#374). `ScriptNum::from_bytes`'s reading.
#[cfg(feature = "script")]
pub(crate) fn from_script_bytes(bytes: &[u8]) -> E {
    let negative = bytes.last().is_some_and(|last| last & 0x80 != 0);
    let mut magnitude = BigUint::from_bytes_le(bytes);
    if negative {
        magnitude.set_bit(bytes.len() as u64 * 8 - 1, false);
    }
    let sign = if negative { Sign::Minus } else { Sign::Plus };
    BigInt::from_biguint(sign, magnitude)
}

/// The minimal script encoding's length: one byte for each 8 bits of the
/// magnitude and the sign's room (0 for zero).
#[cfg(feature = "script")]
pub(crate) fn script_len(a: &E) -> usize {
    match a.bits() {
        0 => 0,
        bits => crate::primitives::saturating_usize(bits / 8 + 1),
    }
}

/// Writes the minimal script encoding into the empty `bytes`, whose capacity
/// is already [`script_len`]: the sign byte's room is reserved before the
/// magnitude is written, so nothing grows.
#[cfg(feature = "script")]
pub(crate) fn write_script(a: &E, bytes: &mut Vec<u8>) {
    let len = script_len(a);
    bytes.resize(len, 0);
    for (chunk, digit) in bytes.chunks_mut(8).zip(a.iter_u64_digits()) {
        // A chunk of `chunks_mut(8)` holds at most a digit's eight bytes.
        let digit = digit.to_le_bytes();
        let (digit, _) = digit.split_at(chunk.len());
        chunk.copy_from_slice(digit);
    }
    if a.is_negative() {
        if let Some(last) = bytes.last_mut() {
            *last |= 0x80;
        }
    }
}
