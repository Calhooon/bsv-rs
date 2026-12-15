//! Bitcoin Script number encoding.
//!
//! Bitcoin Script uses a special little-endian sign-magnitude encoding for numbers
//! on the stack. This module provides conversion between this format and `BigNumber`.
//!
//! # Format
//!
//! - Little-endian byte order
//! - Sign bit in the MSB of the last byte (0x80)
//! - Zero is represented as an empty array
//! - Negative zero `[0x80]` is treated as false
//! - Numbers must be minimally encoded (no unnecessary padding)
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use crate::primitives::BigNumber;
use crate::Result;
#[cfg(any(not(feature = "a8-numbers"), test))]
use std::collections::TryReserveError;

/// Bitcoin Script number utilities.
///
/// Provides conversion between stack byte arrays and `BigNumber` values,
/// following Bitcoin's sign-magnitude little-endian encoding.
#[derive(Debug)]
pub struct ScriptNum;

impl ScriptNum {
    /// Converts stack bytes to a `BigNumber`.
    ///
    /// # Arguments
    ///
    /// * `bytes` - The stack element bytes
    /// * `require_minimal` - If true, rejects non-minimally encoded numbers
    ///
    /// # Returns
    ///
    /// The decoded `BigNumber` value, or an error if encoding is invalid
    ///
    /// # Errors
    ///
    /// `Error::ScriptExecutionError` when `require_minimal` is set and `bytes`
    /// is not the minimal encoding of its number.
    pub fn from_bytes(bytes: &[u8], require_minimal: bool) -> Result<BigNumber> {
        // Empty array is zero
        if bytes.is_empty() {
            return Ok(BigNumber::zero());
        }

        // Check minimal encoding if required
        if require_minimal && !Self::is_minimally_encoded(bytes) {
            return Err(crate::error::Error::ScriptExecutionError(
                "Non-minimally encoded script number".to_string(),
            ));
        }

        // The engine reads the element itself, the sign bit cleared in place,
        // no copy of the operand (bsv-rs#374); under the UNSTABLE
        // `a8-numbers` sixteen bytes or fewer with no allocation, a longer
        // number's limbs from the element (#514)
        Ok(BigNumber::from_script_bytes(bytes))
    }

    /// Converts a `BigNumber` to stack bytes (minimal encoding).
    ///
    /// # Arguments
    ///
    /// * `value` - The `BigNumber` to encode
    ///
    /// # Returns
    ///
    /// The minimally-encoded byte array
    #[must_use]
    pub fn to_bytes(value: &BigNumber) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(Self::encoded_len(value));
        Self::write(value, &mut bytes);
        bytes
    }

    /// [`to_bytes`](Self::to_bytes) with its one allocation asked of the
    /// allocator first: a refusal is an `Err`, never an abort (bsv-rs#374).
    /// Under `a8-numbers` the interpreter writes through `Int` instead.
    #[cfg(any(not(feature = "a8-numbers"), test))]
    pub(crate) fn try_to_bytes(value: &BigNumber) -> std::result::Result<Vec<u8>, TryReserveError> {
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(Self::encoded_len(value))?;
        Self::write(value, &mut bytes);
        Ok(bytes)
    }

    /// The minimal encoding's length: one byte for each 8 bits of the
    /// magnitude and the sign's room (0 for zero), the engine's count.
    fn encoded_len(value: &BigNumber) -> usize {
        value.script_len()
    }

    /// Writes the minimal encoding into the empty `bytes`, whose capacity is
    /// already [`encoded_len`](Self::encoded_len): the sign byte's room is
    /// reserved before the magnitude is written, so nothing grows; the
    /// engine's own digits (#514).
    fn write(value: &BigNumber, bytes: &mut Vec<u8>) {
        value.write_script(bytes);
    }

    /// Checks if bytes are minimally encoded as a script number.
    ///
    /// A number is minimally encoded if:
    /// - It's empty (zero), or
    /// - The last byte is non-zero after removing the sign bit, or
    /// - The second-to-last byte has its high bit set (justifying the extra byte)
    #[must_use]
    pub fn is_minimally_encoded(bytes: &[u8]) -> bool {
        match bytes {
            [] => true,
            // If the last byte is non-zero when we mask out the sign bit,
            // the encoding is minimal
            [.., last_byte] if (last_byte & 0x7f) != 0 => true,
            // The last byte is either 0x00 or 0x80 (just a sign byte)
            // This is only valid if we have more than one byte and the
            // second-to-last byte has its high bit set
            [.., before_last, _] => (before_last & 0x80) != 0,
            [_] => false,
        }
    }

    /// Casts a byte array to a boolean value.
    ///
    /// Returns false for:
    /// - Empty array
    /// - Array of all zeros
    /// - Negative zero `[0x80]` or `[0x00, ..., 0x80]`
    ///
    /// Returns true otherwise.
    #[must_use]
    pub fn cast_to_bool(bytes: &[u8]) -> bool {
        if bytes.is_empty() {
            return false;
        }

        for (i, &byte) in bytes.iter().enumerate() {
            if byte != 0 {
                // Check for negative zero: all zeros except 0x80 in the last byte
                if i == bytes.len() - 1 && byte == 0x80 {
                    return false;
                }
                return true;
            }
        }

        false
    }

    /// Minimally encodes bytes in-place.
    ///
    /// Removes unnecessary trailing zeros while preserving the sign.
    #[must_use]
    pub fn minimally_encode(bytes: &[u8]) -> Vec<u8> {
        if bytes.is_empty() {
            return Vec::new();
        }

        // Decode and re-encode to get minimal form
        match Self::from_bytes(bytes, false) {
            Ok(bn) => Self::to_bytes(&bn),
            Err(_) => bytes.to_vec(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_zero() {
        // Zero should encode to empty array
        assert_eq!(ScriptNum::to_bytes(&BigNumber::zero()), Vec::<u8>::new());

        // Empty array should decode to zero
        let bn = ScriptNum::from_bytes(&[], true).unwrap();
        assert!(bn.is_zero());
    }

    #[test]
    fn test_positive_numbers() {
        // 1 -> [0x01]
        let bn = BigNumber::from_i64(1);
        assert_eq!(ScriptNum::to_bytes(&bn), vec![0x01]);

        // 127 -> [0x7f]
        let bn = BigNumber::from_i64(127);
        assert_eq!(ScriptNum::to_bytes(&bn), vec![0x7f]);

        // 128 -> [0x80, 0x00] (needs extra byte for sign)
        let bn = BigNumber::from_i64(128);
        assert_eq!(ScriptNum::to_bytes(&bn), vec![0x80, 0x00]);

        // 255 -> [0xff, 0x00]
        let bn = BigNumber::from_i64(255);
        assert_eq!(ScriptNum::to_bytes(&bn), vec![0xff, 0x00]);

        // 256 -> [0x00, 0x01]
        let bn = BigNumber::from_i64(256);
        assert_eq!(ScriptNum::to_bytes(&bn), vec![0x00, 0x01]);
    }

    #[test]
    fn test_negative_numbers() {
        // -1 -> [0x81]
        let bn = BigNumber::from_i64(-1);
        assert_eq!(ScriptNum::to_bytes(&bn), vec![0x81]);

        // -127 -> [0xff]
        let bn = BigNumber::from_i64(-127);
        assert_eq!(ScriptNum::to_bytes(&bn), vec![0xff]);

        // -128 -> [0x80, 0x80]
        let bn = BigNumber::from_i64(-128);
        assert_eq!(ScriptNum::to_bytes(&bn), vec![0x80, 0x80]);

        // -255 -> [0xff, 0x80]
        let bn = BigNumber::from_i64(-255);
        assert_eq!(ScriptNum::to_bytes(&bn), vec![0xff, 0x80]);
    }

    #[test]
    fn test_roundtrip() {
        let test_values = [
            0i64, 1, -1, 127, -127, 128, -128, 255, -255, 256, -256, 1000, -1000,
        ];

        for val in test_values {
            let bn = BigNumber::from_i64(val);
            let bytes = ScriptNum::to_bytes(&bn);
            let decoded = ScriptNum::from_bytes(&bytes, true).unwrap();
            assert_eq!(bn, decoded, "Roundtrip failed for {val}");
        }
    }

    #[test]
    fn encoding_across_limb_boundaries_keeps_the_sign_and_exact_bytes() {
        for len in [1, 7, 8, 9, 15, 16, 17, 31, 32, 33, 65] {
            for high in [0x01, 0x7f, 0x80, 0xff] {
                let mut magnitude = vec![0x5a; len];
                magnitude[len - 1] = high;
                let positive = BigNumber::from_bytes_le(&magnitude);
                if high & 0x80 != 0 {
                    magnitude.push(0);
                }
                assert_eq!(ScriptNum::to_bytes(&positive), magnitude);
                assert_eq!(ScriptNum::try_to_bytes(&positive).unwrap(), magnitude);
                *magnitude.last_mut().unwrap() |= 0x80;
                assert_eq!(ScriptNum::to_bytes(&positive.neg()), magnitude);
                assert_eq!(ScriptNum::try_to_bytes(&positive.neg()).unwrap(), magnitude);
            }
        }
    }

    /// The three byte doors at each boundary, in every build (the engine
    /// `num-bigint`'s, or the number type's under the UNSTABLE `a8-numbers`):
    /// zero and negative zero, one byte, a full limb, one bit past it, a
    /// megabyte and the largest script number a coin after Chronicle reads,
    /// both signs, against bytes written here from the magnitude alone; each
    /// encoding in one allocation of exactly its length (#514).
    #[test]
    fn every_byte_door_answers_each_boundary_in_exact_bytes_and_one_exact_allocation_514() {
        // negative zero reads as zero, which writes no byte
        for bytes in [&[0x80][..], &[0x00, 0x80], &[0x00, 0x00, 0x00, 0x80]] {
            let value = ScriptNum::from_bytes(bytes, false).unwrap();
            assert!(value.is_zero() && !value.is_negative(), "{bytes:02x?}");
            assert_eq!(ScriptNum::to_bytes(&value), [] as [u8; 0]);
        }
        let lens = (1..=17).chain([31, 32, 33, 63, 64, 65, 1 << 20, 32_000_000]);
        let mut seen = 0u32;
        for len in lens {
            for high in [0x01u8, 0x7f, 0x80, 0xff] {
                let mut magnitude = vec![0xa5u8; len];
                if let Some(top) = magnitude.last_mut() {
                    *top = high;
                }
                for negative in [false, true] {
                    // the minimal encoding, written from the magnitude alone
                    let mut expected = magnitude.clone();
                    if high & 0x80 != 0 {
                        expected.push(0);
                    }
                    if negative {
                        if let Some(last) = expected.last_mut() {
                            *last |= 0x80;
                        }
                    }
                    let unsigned = BigNumber::from_bytes_le(&magnitude);
                    let value = if negative { unsigned.neg() } else { unsigned };
                    let written = ScriptNum::to_bytes(&value);
                    assert!(written == expected, "{len} bytes, {high:#x}, {negative}");
                    assert_eq!(written.capacity(), expected.len(), "{len} bytes");
                    let tried = ScriptNum::try_to_bytes(&value).unwrap();
                    assert!(tried == expected, "{len} bytes, {high:#x}, {negative}");
                    assert_eq!(tried.capacity(), expected.len(), "{len} bytes");
                    let read = ScriptNum::from_bytes(&expected, true).unwrap();
                    assert!(read == value, "{len} bytes, {high:#x}, {negative}");
                    seen += 1;
                }
            }
        }
        assert_eq!(seen, 25 * 4 * 2);
    }

    #[test]
    fn test_minimal_encoding() {
        // Minimally encoded
        assert!(ScriptNum::is_minimally_encoded(&[]));
        assert!(ScriptNum::is_minimally_encoded(&[0x01]));
        assert!(ScriptNum::is_minimally_encoded(&[0x7f]));
        assert!(ScriptNum::is_minimally_encoded(&[0x80, 0x00]));
        assert!(ScriptNum::is_minimally_encoded(&[0x81]));

        // Not minimally encoded
        assert!(!ScriptNum::is_minimally_encoded(&[0x00])); // Should be empty
        assert!(!ScriptNum::is_minimally_encoded(&[0x80])); // Negative zero should be empty
        assert!(!ScriptNum::is_minimally_encoded(&[0x01, 0x00])); // 1 with extra byte
    }

    #[test]
    fn test_cast_to_bool() {
        // False cases
        assert!(!ScriptNum::cast_to_bool(&[]));
        assert!(!ScriptNum::cast_to_bool(&[0x00]));
        assert!(!ScriptNum::cast_to_bool(&[0x00, 0x00]));
        assert!(!ScriptNum::cast_to_bool(&[0x80])); // Negative zero
        assert!(!ScriptNum::cast_to_bool(&[0x00, 0x80])); // Negative zero

        // True cases
        assert!(ScriptNum::cast_to_bool(&[0x01]));
        assert!(ScriptNum::cast_to_bool(&[0x81])); // -1
        assert!(ScriptNum::cast_to_bool(&[0x00, 0x01]));
        assert!(ScriptNum::cast_to_bool(&[0x7f]));
    }

    #[test]
    fn test_non_minimal_decoding() {
        // Non-minimal encoding should fail with require_minimal=true
        let result = ScriptNum::from_bytes(&[0x00], true);
        assert!(result.is_err());

        // But should succeed with require_minimal=false
        let bn = ScriptNum::from_bytes(&[0x00], false).unwrap();
        assert!(bn.is_zero());
    }

    /// How many values `f` carried to `num-bigint` or back (#514).
    #[cfg(feature = "a8-numbers")]
    fn crossed_by<T>(f: impl FnOnce() -> T) -> (T, u64) {
        use crate::primitives::number::CROSSINGS;
        CROSSINGS.with(|n| n.set(0));
        let out = f();
        (out, CROSSINGS.with(std::cell::Cell::get))
    }

    #[cfg(feature = "a8-numbers")]
    #[test]
    fn the_byte_doors_read_and_write_on_the_number_engine_with_no_value_carried_across_514() {
        use crate::primitives::number::bigint_script::{big_of_script_bytes, script_bytes_of_big};
        // the count reads a crossing: a value lent as `num-bigint`'s is one
        let (_, crossed) = crossed_by(|| BigNumber::from_i64(5).as_bigint().bits());
        assert_eq!(crossed, 1);
        let mut seed = 0x5eed_0514_0007_0002u64;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let lens = (0..=40).chain([63, 64, 65, 255, 256, 257, 4095, 4096, 4097]);
        let (mut small, mut large, mut negative) = (0u32, 0u32, 0u32);
        for len in lens {
            for kind in 0..6 {
                let mut bytes: Vec<u8> = (0..len).map(|_| next().to_le_bytes()[0]).collect();
                if let Some(top) = bytes.last_mut() {
                    match kind {
                        // a sign byte alone on top, a clear top byte, a negative zero's shape
                        0 => *top = 0x80,
                        1 => *top = 0x00,
                        2 => *top |= 0x80,
                        3 => *top &= 0x7f,
                        _ => {}
                    }
                }
                if kind == 5 {
                    bytes.iter_mut().for_each(|b| *b = 0xff);
                }
                // the first engine's reading and writing, with no `BigNumber` between
                let first = big_of_script_bytes(&bytes);
                let (value, crossed) = crossed_by(|| ScriptNum::from_bytes(&bytes, false));
                let value = value.expect("no rule asked");
                assert_eq!(crossed, 0, "from_bytes of {len} bytes crossed");
                assert_eq!(value.to_dec_string(), first.to_string(), "{len} bytes");
                let (written, crossed) = crossed_by(|| ScriptNum::to_bytes(&value));
                assert_eq!(crossed, 0, "to_bytes of {len} bytes crossed");
                assert_eq!(written, script_bytes_of_big(&first), "{len} bytes");
                assert_eq!(written.capacity(), written.len(), "{len} bytes");
                let (tried, crossed) = crossed_by(|| ScriptNum::try_to_bytes(&value));
                assert_eq!(crossed, 0, "try_to_bytes of {len} bytes crossed");
                assert_eq!(tried.expect("room"), written, "{len} bytes");
                // the minimal rule's verdict is the bytes' own, before any read
                assert_eq!(
                    ScriptNum::from_bytes(&bytes, true).is_ok(),
                    ScriptNum::is_minimally_encoded(&bytes),
                    "{len} bytes"
                );
                if ScriptNum::is_minimally_encoded(&bytes) {
                    assert_eq!(written, bytes, "{len} minimal bytes written back");
                }
                small += u32::from(written.len() <= 16);
                large += u32::from(written.len() > 16);
                negative += u32::from(value.is_negative());
            }
        }
        assert!(
            small >= 90 && large >= 150 && negative >= 60,
            "{small} {large} {negative}"
        );
    }
}
