//! The bridge to `num-bigint` (#514, the design's section 5): the engine's
//! value converted to `BigInt` and back, each conversion's buffer reserved
//! first. No operation of the interpreter's crosses it: the multiply (steps
//! L2 to L4) and the divide with its remainder (step L5) are the engine's
//! own at every length. `BigNumber`'s operations without a rung of their own
//! cross here, and the engine's tests read `num-bigint`'s answers through
//! it.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::{with_room, Large, Limb};
use num_bigint::{BigInt, BigUint, Sign};
use std::collections::TryReserveError;

#[cfg(test)]
thread_local! {
    /// How many values crossed to `num-bigint` or back on this thread: a
    /// test's witness that a door reads, computes and writes on the engine
    /// alone (#514, step L7).
    pub(crate) static CROSSINGS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// The value as `num-bigint`'s `BigInt`.
pub(in crate::primitives::number) fn to_bigint(value: &Large) -> Result<BigInt, TryReserveError> {
    #[cfg(test)]
    CROSSINGS.with(|crossed| crossed.set(crossed.get() + 1));
    let mut digits: Vec<u32> = with_room(value.mag.len() * (Limb::BITS / 32) as usize)?;
    for &limb in &value.mag {
        #[cfg(target_pointer_width = "64")]
        digits.extend([low_half(limb), low_half(limb >> 32)]);
        #[cfg(target_pointer_width = "32")]
        digits.push(limb);
    }
    let sign = match (value.mag.is_empty(), value.negative) {
        (true, _) => Sign::NoSign,
        (false, true) => Sign::Minus,
        (false, false) => Sign::Plus,
    };
    Ok(BigInt::from_biguint(sign, BigUint::new(digits)))
}

/// The low 32 bits of a limb.
#[cfg(target_pointer_width = "64")]
fn low_half(limb: Limb) -> u32 {
    u32::try_from(limb & u64::from(u32::MAX)).unwrap_or(u32::MAX)
}

/// A `BigInt` in the engine's form.
pub(in crate::primitives::number) fn from_bigint(value: &BigInt) -> Result<Large, TryReserveError> {
    #[cfg(test)]
    CROSSINGS.with(|crossed| crossed.set(crossed.get() + 1));
    let magnitude = value.magnitude();
    #[cfg(target_pointer_width = "64")]
    let digits = magnitude.iter_u64_digits();
    #[cfg(target_pointer_width = "32")]
    let digits = magnitude.iter_u32_digits();
    let mut mag = with_room(digits.len())?;
    mag.extend(digits);
    Ok(Large::from_parts(value.sign() == Sign::Minus, mag))
}
