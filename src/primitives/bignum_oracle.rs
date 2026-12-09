//! The oracle of `BigNumber`'s differential tests under the UNSTABLE
//! `a8-numbers` feature (#514): `bignum.rs` and its children built a second
//! time over the first engine (`bignum_engine.rs`, `num-bigint`'s `BigInt`),
//! so every public operation is compared with the same method's answer
//! before the flag. Built in the unit tests alone.

use super::bignum_engine_big as bignum_engine;

// The same files as `bignum`, on purpose: the oracle is their second build.
#[allow(dead_code, unused_imports, clippy::duplicate_mod)]
#[path = "bignum.rs"]
mod bignum;

pub(crate) use bignum::BigNumber as Oracle;

#[cfg(test)]
#[path = "bignum_differential_tests.rs"]
mod differential_tests;
