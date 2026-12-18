#![no_main]
//! The number engine's multiply and divide against `num-bigint` (#514, the
//! design's section 3.1): one input
//! names an operation (the engine's whole ladder, a square, the transform
//! alone, the transform with its longest length held short so the split
//! above it is reached, each transform the target's or, by one bit, the
//! 32-bit form, so a 64-bit host reaches both; or, by the same bit, the
//! divide and remainder at each of its rungs (the basecase, the recursion
//! and, from Newton's threshold, the reciprocal and Barrett's quotient), of
//! the left operand or of a dividend whose remainder is the largest or that
//! leaves none, each held to `a = q b + r`, `|r| < |b|`, `r` of the
//! dividend's sign) and two magnitudes by their lengths, kinds (random,
//! every limb all ones, #378's witness, a repeated pattern), a seed and a
//! pattern, so a few bytes name an operand at any threshold. Through the door
//! `primitives::number_engine_mul_for_test` (`#[doc(hidden)]`, built only
//! with `internal-test-doors`), which hands the operands and the engine's
//! answer back as bytes, held to `num-bigint` here
//! (`tests/support/number_oracle_514.rs`). Never panics, save on a real difference.
//!
//! Input format: byte 0 the operation and the signs, bytes 1 to 4 the two
//! lengths in limbs (little-endian; a product's at most 4096, a divide's
//! quotient and divisor at most twice Newton's threshold and one), byte 5 the
//! two kinds, byte 6 the seed, the rest the pattern. A divide whose byte 0
//! has bit 6 set takes a dividend with no remainder.
use libfuzzer_sys::fuzz_target;

#[path = "../../tests/support/number_oracle_514.rs"]
mod oracle;

fuzz_target!(|data: &[u8]| {
    if let Err(detail) = oracle::number_engine_mul_agree(data) {
        panic!("the number engine differs: {detail}");
    }
});
