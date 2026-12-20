//! The powers and the greatest common divisor on the number engine (#514,
//! the design's step L7): `BigNumber`'s `pow`, `mod_pow` and `gcd`, each
//! over `Int`'s own multiply, divide and
//! remainder, with `num-bigint`'s answers (`powers_tests.rs` holds each to
//! them). No interpreter opcode reaches them. Every value they hold is
//! reserved fallibly through the engine, and a refusal is an `Err` the
//! infallible forms hand to the allocator's failure handler, as `BigNumber`'s
//! other operations do.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::large::LIMB_BYTES;
use super::{large, refused, Int, Repr, Rungs};
use std::collections::TryReserveError;

/// The fewest bits a power `exp` of a magnitude of `base_bits` bits can
/// have: a magnitude of `b` bits is at least `2^(b-1)`, so its power `e` is
/// at least `2^(e(b-1))`, of `e(b-1) + 1` bits; zero's power is zero
/// (bits 0) and any power 0 is one. Counted in a `u128`, which holds every
/// such count, past what a `u64` of bits can name.
pub(super) fn least_power_bits(base_bits: u64, exp: u32) -> u128 {
    match (base_bits, exp) {
        (_, 0) => 1,
        (0, _) => 0,
        (bits, exp) => u128::from(exp) * u128::from(bits - 1) + 1,
    }
}

/// Whether a magnitude of `bits` bits, held in whole limbs of `limb_bytes`,
/// needs more than `reach` bytes.
pub(super) fn past_reach(bits: u128, limb_bytes: u64, reach: u64) -> bool {
    let limb_bytes = u128::from(limb_bytes);
    bits.div_ceil(limb_bytes * 8) * limb_bytes > u128::from(reach)
}

impl Int {
    /// Whether bit `at` of the magnitude is set (a bit past the top is clear).
    fn magnitude_bit(&self, at: u64) -> bool {
        match &self.0 {
            Repr::Small { .. } => {
                at < 128 && (self.as_small().unwrap_or_default().unsigned_abs() >> at) & 1 == 1
            }
            Repr::Large(value) => large::bit(value, at),
        }
    }

    /// `self^exp`, as `num-bigint`'s `BigInt::pow` answers it: any value to
    /// the power 0 is one (zero's among them), a negative base's odd power is
    /// negative. Left to right over the exponent's bits, at most 32 turns:
    /// the power so far squared, then times the base where the bit is set.
    /// It holds the power and its product, the square read from the power
    /// itself. A result whose fewest bits, judged before any power is
    /// computed, are past what one vector can hold is refused as a size past
    /// a vector's reach (`large::too_large`), as `shl_bits` and the byte
    /// forms refuse theirs, with nothing reserved; a result past that reach
    /// whose fewest bits are within it (its true size is at most `e·b` bits;
    /// the bound is exact for a power of two and a lower bound otherwise) is
    /// refused at the reservation that passes it, after the powers below it
    /// (#1520).
    pub(crate) fn try_pow(&self, exp: u32) -> Result<Self, TryReserveError> {
        let least = least_power_bits(self.bits(), exp);
        if past_reach(least, LIMB_BYTES as u64, large::vector_reach()) {
            return Err(large::too_large());
        }
        let mut power = Self::small(1);
        for at in (0..u32::BITS - exp.leading_zeros()).rev() {
            power = power.try_mul(&power, Rungs::Every)?;
            if (exp >> at) & 1 == 1 {
                power = power.try_mul(self, Rungs::Every)?;
            }
        }
        Ok(power)
    }

    /// [`try_pow`](Self::try_pow), infallible.
    pub(crate) fn pow(&self, exp: u32) -> Self {
        refused(self.try_pow(exp))
    }

    /// `self^exp mod modulus`, as `num-bigint`'s `BigInt::modpow` answers it:
    /// the power of the magnitudes reduced by `|modulus|`, then signed as a
    /// floored remainder is, so a nonzero result takes the modulus's sign and
    /// a negative base's odd power is counted from the modulus. The exponent's
    /// magnitude is read; the caller has refused a zero modulus and a negative
    /// exponent. Left to right over the exponent's bits, one turn a bit, each
    /// product reduced before the next, so nothing held passes twice the
    /// modulus's length beside the operands.
    pub(crate) fn try_modpow(&self, exp: &Self, modulus: &Self) -> Result<Self, TryReserveError> {
        let reduce = |value: Self, by: &Self| value.try_rem(by.try_clone()?, Rungs::Every);
        let m = modulus.try_clone()?.abs();
        let base = reduce(self.try_clone()?.abs(), &m)?;
        // one, reduced: zero where `|modulus|` is one
        let mut power = reduce(Self::small(1), &m)?;
        for at in (0..exp.bits()).rev() {
            power = reduce(power.try_mul(&power, Rungs::Every)?, &m)?;
            if exp.magnitude_bit(at) {
                power = reduce(power.try_mul(&base, Rungs::Every)?, &m)?;
            }
        }
        if power.is_zero() {
            return Ok(power);
        }
        let odd_negative = self.is_negative() && !exp.is_even();
        Ok(match (odd_negative, modulus.is_negative()) {
            (false, false) => power,
            (true, false) => m.try_sub(power)?,
            (false, true) => m.try_sub(power)?.neg(),
            (true, true) => power.neg(),
        })
    }

    /// [`try_modpow`](Self::try_modpow), infallible.
    pub(crate) fn modpow(&self, exp: &Self, modulus: &Self) -> Self {
        refused(self.try_modpow(exp, modulus))
    }

    /// The greatest common divisor of the magnitudes, as `num-bigint`'s
    /// `gcd` answers it: never negative, the other magnitude where one is
    /// zero, zero for two zeros. Euclid's remainders, each strictly below the
    /// last divisor, so the loop ends; it holds the two values and a
    /// remainder.
    pub(crate) fn try_gcd(&self, other: &Self) -> Result<Self, TryReserveError> {
        let mut a = self.try_clone()?.abs();
        let mut b = other.try_clone()?.abs();
        while !b.is_zero() {
            let rest = a.try_rem(b.try_clone()?, Rungs::Every)?;
            a = b;
            b = rest;
        }
        Ok(a)
    }

    /// [`try_gcd`](Self::try_gcd), infallible.
    pub(crate) fn gcd(&self, other: &Self) -> Self {
        refused(self.try_gcd(other))
    }
}

#[cfg(test)]
#[path = "powers_tests.rs"]
mod tests;
