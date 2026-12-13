//! The operands of `numbers`, `numbers_mib` and `numbers_large` (#514): fixed seeds, so a run is the same
//! run every time. Each operand is `n` bytes of xorshift output whose most significant byte has
//! `0x40` set and `0x80` clear: a positive number of exactly `n` bytes, minimally encoded as a
//! script number, with no sign bit. Built outside every timed closure.
#![allow(dead_code)] // each bench uses its own part of the module

use bsv_rs::primitives::BigNumber;
use num_bigint::{BigInt, Sign};

/// The two seeds of a row: the left operand's, then the right's.
pub(crate) const SEEDS: [u64; 2] = [0x9e37_79b9_7f4a_7c15, 0xdead_beef_cafe_f00d];

/// `n` bytes from xorshift64 started at `seed`, most significant byte first, that byte's
/// `0x40` set and `0x80` clear.
pub(crate) fn big_endian(seed: u64, n: usize) -> Vec<u8> {
    assert!(n > 0, "an operand has at least one byte");
    let mut state = seed;
    let mut bytes = Vec::with_capacity(n);
    while bytes.len() < n {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        bytes.extend_from_slice(&state.to_le_bytes());
    }
    bytes.truncate(n);
    bytes[0] = (bytes[0] & 0x7f) | 0x40;
    bytes
}

/// The same bytes least significant first: a script number's order.
pub(crate) fn little_endian(seed: u64, n: usize) -> Vec<u8> {
    let mut bytes = big_endian(seed, n);
    bytes.reverse();
    bytes
}

/// The operand as `num-bigint` holds it (the oracle's side of a pair).
pub(crate) fn oracle(seed: u64, n: usize) -> BigInt {
    BigInt::from_bytes_be(Sign::Plus, &big_endian(seed, n))
}

/// The operand as this crate's `BigNumber` holds it (the engine's side of a pair).
pub(crate) fn engine(seed: u64, n: usize) -> BigNumber {
    BigNumber::from_bytes_be(&big_endian(seed, n))
}
