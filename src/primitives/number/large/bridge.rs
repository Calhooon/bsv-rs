//! The bridge to `num-bigint` (#514, the design's section 5): the engine's
//! value converted to `BigInt` and back, the engine's side of each
//! conversion reserved first (`num-bigint`'s own buffers, here and in the
//! operation, are allocated as it allocates them), so an operation whose
//! rung is not yet built here (a multiply at and past the transform's
//! threshold, and divide, until the design's later steps) is today's
//! engine's answer and holds what today's engine holds.
//! Each operand is converted and dropped before the next, so a bridged step
//! holds no more than one operand twice beside today's peak. `BigNumber`'s
//! operations without a rung of their own cross here too.

use super::{with_room, Large, Limb};
use num_bigint::{BigInt, BigUint, Sign};
use std::collections::TryReserveError;

/// The value as `num-bigint`'s `BigInt`.
pub(in crate::primitives::number) fn to_bigint(value: &Large) -> Result<BigInt, TryReserveError> {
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
    let magnitude = value.magnitude();
    #[cfg(target_pointer_width = "64")]
    let digits = magnitude.iter_u64_digits();
    #[cfg(target_pointer_width = "32")]
    let digits = magnitude.iter_u32_digits();
    let mut mag = with_room(digits.len())?;
    mag.extend(digits);
    Ok(Large::from_parts(value.sign() == Sign::Minus, mag))
}

/// `a * b`, through `num-bigint`.
pub(in crate::primitives::number) fn mul(a: Large, b: Large) -> Result<Large, TryReserveError> {
    let (x, y) = into_pair(a, b)?;
    from_bigint(&(x * y))
}

/// `a / b` truncated toward zero, through `num-bigint` (`b` not zero: the
/// caller refuses a zero divisor).
pub(in crate::primitives::number) fn div(a: Large, b: Large) -> Result<Large, TryReserveError> {
    let (x, y) = into_pair(a, b)?;
    from_bigint(&(x / y))
}

/// `a % b` of the dividend's sign, through `num-bigint` (`b` not zero).
pub(in crate::primitives::number) fn rem(a: Large, b: Large) -> Result<Large, TryReserveError> {
    let (x, y) = into_pair(a, b)?;
    from_bigint(&(x % y))
}

/// Both operands as `BigInt`s, each engine value dropped once converted.
fn into_pair(a: Large, b: Large) -> Result<(BigInt, BigInt), TryReserveError> {
    let x = to_bigint(&a)?;
    drop(a);
    let y = to_bigint(&b)?;
    drop(b);
    Ok((x, y))
}
