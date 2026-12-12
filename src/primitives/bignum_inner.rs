//! `BigNumber`'s internal value, lent inside the crate alone (#843d23): no
//! public signature names `num_bigint::BigInt`, so a `num-bigint` major is
//! never this crate's break. The interpreter's arithmetic is the one caller
//! (`src/script/script_num.rs`, `src/script/spend/arithmetic.rs`,
//! `arithmetic_room.rs`); outside the crate a value crosses through its text
//! (`to_hex` and `from_hex`, `to_dec_string` and `from_dec_str`).
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::{engine, BigNumber};
use num_bigint::BigInt;

/// A script number's bytes as an integer: the magnitude little-endian, the
/// sign bit of the last byte cleared in place, no copy of the operand
/// (bsv-rs#374). The one reading `ScriptNum::from_bytes` and the large form of
/// the interpreter's `Int` (#514) share.
pub(crate) fn script_bytes_to_bigint(bytes: &[u8]) -> BigInt {
    let negative = bytes.last().is_some_and(|last| last & 0x80 != 0);
    let mut magnitude = num_bigint::BigUint::from_bytes_le(bytes);
    if negative {
        magnitude.set_bit(bytes.len() as u64 * 8 - 1, false);
    }
    let sign = if negative {
        num_bigint::Sign::Minus
    } else {
        num_bigint::Sign::Plus
    };
    BigInt::from_biguint(sign, magnitude)
}

impl BigNumber {
    /// The internal `BigInt`, borrowed (built for the call where the value is
    /// held in `Int`'s small form, under the UNSTABLE `a8-numbers`, #514).
    /// Crate-private (#843d23).
    pub(crate) fn as_bigint(&self) -> engine::BigRef<'_> {
        engine::as_big(&self.inner)
    }

    /// The internal `BigInt`, moved out (the interpreter's owned arithmetic,
    /// bsv-rs#374: no copy of the digits; under the UNSTABLE `a8-numbers` a
    /// value held in `Int`'s small form is built as a `BigInt` for the call).
    /// Crate-private (#843d23).
    pub(crate) fn into_bigint(self) -> BigInt {
        engine::into_big(self.inner)
    }

    /// A `BigNumber` holding `inner`. Crate-private (#843d23).
    pub(crate) fn from_bigint(inner: BigInt) -> Self {
        Self {
            inner: engine::from_big(inner),
        }
    }
}
