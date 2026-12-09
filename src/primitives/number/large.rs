//! The seam to the large form's engine: the one place [`Int`](super::Int)
//! names its implementation, today `num-bigint`'s `BigInt` (`BigNumber`'s
//! engine without `a8-numbers` and the large form of its engine with it, and the
//! oracle of the differential tests).

use num_bigint::BigInt;
use num_traits::{Signed, ToPrimitive};

/// The large form's value.
pub(super) type Large = BigInt;

/// The value as an `i128`, if it fits.
pub(super) fn to_i128(value: &Large) -> Option<i128> {
    value.to_i128()
}

/// An `i128` in the large form.
pub(super) fn from_i128(value: i128) -> Large {
    BigInt::from(value)
}

/// `|value|`.
pub(super) fn abs(value: Large) -> Large {
    BigInt::from(value.into_parts().1)
}

/// Whether the value is below zero.
pub(super) fn is_negative(value: &Large) -> bool {
    value.is_negative()
}

/// The magnitude's bits (0 for zero).
pub(super) fn bits(value: &Large) -> u64 {
    value.bits()
}

/// A right shift of the magnitude, the sign kept, as `BigNumber`'s
/// `shr_bits_toward_zero` computes it.
pub(super) fn shr_toward_zero(value: &Large, bits: u64) -> Large {
    BigInt::from_biguint(value.sign(), value.magnitude() >> bits)
}

/// A script number's bytes read as `ScriptNum::from_bytes` reads them (one
/// function for both).
pub(super) fn from_script_bytes(bytes: &[u8]) -> Large {
    crate::primitives::bignum::script_bytes_to_bigint(bytes)
}

/// The magnitude's `len` little-endian bytes written into `bytes`, whose
/// capacity is already `len`, as `ScriptNum::to_bytes` writes them.
pub(super) fn write_magnitude(value: &Large, len: usize, bytes: &mut Vec<u8>) {
    bytes.resize(len, 0);
    for (chunk, digit) in bytes.chunks_mut(8).zip(value.iter_u64_digits()) {
        chunk.copy_from_slice(&digit.to_le_bytes()[..chunk.len()]);
    }
}
