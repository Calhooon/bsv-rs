//! The powers and the greatest common divisor on the number engine (#514,
//! the design's step L7): `BigNumber`'s `pow`, `mod_pow` and `gcd` under the
//! UNSTABLE `a8-numbers`, each over `Int`'s own multiply, divide and
//! remainder, with `num-bigint`'s answers (`powers_tests.rs` holds each to
//! them). No interpreter opcode reaches them. Every value they hold is
//! reserved fallibly through the engine, and a refusal is an `Err` the
//! infallible forms hand to the allocator's failure handler, as `BigNumber`'s
//! other operations do.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::{large, refused, Int, Repr};
use std::collections::TryReserveError;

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
    /// It holds the power, its copy and their product.
    pub(crate) fn try_pow(&self, exp: u32) -> Result<Self, TryReserveError> {
        let mut power = Self::small(1);
        for at in (0..u32::BITS - exp.leading_zeros()).rev() {
            let copy = power.try_clone()?;
            power = power.try_mul(copy)?;
            if (exp >> at) & 1 == 1 {
                power = power.try_mul(self.try_clone()?)?;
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
        let reduce = |value: Self, by: &Self| value.try_rem(by.try_clone()?);
        let m = modulus.try_clone()?.abs();
        let base = reduce(self.try_clone()?.abs(), &m)?;
        // one, reduced: zero where `|modulus|` is one
        let mut power = reduce(Self::small(1), &m)?;
        for at in (0..exp.bits()).rev() {
            let copy = power.try_clone()?;
            power = reduce(power.try_mul(copy)?, &m)?;
            if exp.magnitude_bit(at) {
                power = reduce(power.try_mul(base.try_clone()?)?, &m)?;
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
            let rest = a.try_rem(b.try_clone()?)?;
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
