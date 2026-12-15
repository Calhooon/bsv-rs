//! `BigNumber`'s internal value, lent inside the crate alone (#843d23): no
//! public signature names `num_bigint::BigInt`, so a `num-bigint` major is
//! never this crate's break. The interpreter's arithmetic is the one caller
//! (`src/script/script_num.rs`, `src/script/spend/arithmetic.rs`,
//! `arithmetic_room.rs`); outside the crate a value crosses through its text
//! (`to_hex` and `from_hex`, `to_dec_string` and `from_dec_str`).
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::{engine, BigNumber};
// under `a8-numbers` the unit tests' reading alone (#514, step L7)
#[cfg(any(not(feature = "a8-numbers"), test))]
use num_bigint::BigInt;

impl BigNumber {
    /// The internal `BigInt`, borrowed (built for the call where the value is
    /// held in `Int`'s small form, under the UNSTABLE `a8-numbers`, #514).
    /// Crate-private (#843d23).
    #[cfg(any(not(feature = "a8-numbers"), test))]
    pub(crate) fn as_bigint(&self) -> engine::BigRef<'_> {
        engine::as_big(&self.inner)
    }

    /// The internal `BigInt`, moved out (the interpreter's owned arithmetic,
    /// bsv-rs#374: no copy of the digits; under the UNSTABLE `a8-numbers` a
    /// value held in `Int`'s small form is built as a `BigInt` for the call).
    /// Crate-private (#843d23).
    #[cfg(any(not(feature = "a8-numbers"), test))]
    pub(crate) fn into_bigint(self) -> BigInt {
        engine::into_big(self.inner)
    }

    /// A `BigNumber` holding `inner`. Crate-private (#843d23).
    #[cfg(any(not(feature = "a8-numbers"), test))]
    pub(crate) fn from_bigint(inner: BigInt) -> Self {
        Self {
            inner: engine::from_big(inner),
        }
    }

    /// A script number's bytes as a `BigNumber`, read by the engine with no
    /// value carried between engines: `ScriptNum::from_bytes`'s reading
    /// (bsv-rs#374; the number type's own under the UNSTABLE `a8-numbers`,
    /// #514, step L7). Crate-private.
    pub(crate) fn from_script_bytes(bytes: &[u8]) -> Self {
        Self {
            inner: engine::from_script_bytes(bytes),
        }
    }

    /// The minimal script encoding's length, the engine's count.
    /// Crate-private.
    pub(crate) fn script_len(&self) -> usize {
        engine::script_len(&self.inner)
    }

    /// Writes the minimal script encoding into the empty `bytes`, whose
    /// capacity is already [`script_len`](Self::script_len), from the
    /// engine's own digits. Crate-private.
    pub(crate) fn write_script(&self, bytes: &mut Vec<u8>) {
        engine::write_script(&self.inner, bytes);
    }
}
