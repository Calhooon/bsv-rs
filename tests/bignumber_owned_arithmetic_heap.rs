//! `BigNumber`'s owned arithmetic on this crate's engine (#514, #1520):
//! where its modular arithmetic hands the engine a value it owns, the engine
//! writes the answer into that value's buffer, so each place allocates fewer
//! blocks than the same steps written on `BigNumber` from two borrowed
//! operands: counted by `dhat` on fixed inputs. The same steps on `num-bigint`
//! (the first engine) are run beside them for their answers and their counts,
//! which the test prints and does not judge.
//!
//! The places, each an owned form of the engine's seam
//! (`src/primitives/bignum_engine_int.rs`):
//!
//! - the extended Euclid step of `mod_inverse`, `r = old_r - q * r` and
//!   `s = old_s - q * s`: each difference written into the buffer of the
//!   product it follows (`sub_owned_rhs`); and the sign correction after the
//!   loop, `old_s + modulus`, into `old_s`'s (`add_owned`);
//! - `modulo`'s correction of a negative remainder, `remainder + |divisor|`
//!   (`add_abs_owned`): written into the remainder's buffer, the divisor read
//!   where it lies, so the whole `modulo` is one block;
//! - `mod_pow` under a negative modulus: the power by the modulus's
//!   magnitude, and one block beyond it, the magnitude's copy;
//! - `from_hex` of a negative text: the value read negated in place
//!   (`neg_owned`), so a negative text costs what its magnitude's text costs.
//!
//! On aarch64 the inverse of the first fixed value modulo the field prime
//! counted 46 blocks of 1,552 bytes (the same steps from borrowed operands
//! 69 blocks; on `num-bigint` 70 blocks of 2,224 bytes). With
//! `sub_owned_rhs` written as `a.clone().sub_ref(&b)` it counts 91 blocks
//! and the test fails; with `add_abs_owned` taking a copy of the divisor's
//! magnitude `modulo` counts 2 blocks and the test fails.
#![cfg(feature = "primitives")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use bsv_rs::primitives::BigNumber;
use num_bigint::BigInt;
use num_traits::{One, Signed, Zero};

#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

#[path = "support/heap_count.rs"]
mod heap_count;

/// The blocks and bytes `f` allocates, the least of several counts (the
/// harness's own thread can add to one; `support/heap_count.rs`), and its
/// answer.
fn heap<T>(mut f: impl FnMut() -> T) -> (u64, u64, T) {
    let (counted, value) = heap_count::least_heap(|| (), |()| f());
    (counted.blocks, counted.bytes, value)
}

/// A fixed 256-bit value, below both curve constants.
const A_HEX: &str = "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a";
/// A fixed value whose inverse modulo the field prime is reached through a
/// negative `old_s`, so the sign correction runs.
const B_HEX: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const P_HEX: &str = "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f";
const N_HEX: &str = "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141";

fn big(hex: &str) -> BigInt {
    BigInt::parse_bytes(hex.as_bytes(), 16).unwrap()
}

fn number(hex: &str) -> BigNumber {
    BigNumber::from_hex(hex).unwrap()
}

/// `mod_inverse` as it stood before the seam; `borrowed` writes each
/// difference and the sign correction from two borrowed operands instead.
/// Answers the inverse, the loop's steps and whether the correction ran.
fn mod_inverse_before(a: &BigInt, m: &BigInt, borrowed: bool) -> (Option<BigInt>, usize, bool) {
    let mut old_r = a.clone();
    let mut r = m.clone();
    let mut old_s = BigInt::one();
    let mut s = BigInt::zero();
    let mut steps = 0;
    while !r.is_zero() {
        steps += 1;
        let quotient = &old_r / &r;
        let temp_r = r.clone();
        r = if borrowed {
            &old_r - &(&quotient * &r)
        } else {
            &old_r - &quotient * &r
        };
        old_r = temp_r;
        let temp_s = s.clone();
        s = if borrowed {
            &old_s - &(&quotient * &s)
        } else {
            &old_s - &quotient * &s
        };
        old_s = temp_s;
    }
    if old_r != BigInt::one() && old_r != -BigInt::one() {
        return (None, steps, false);
    }
    let corrected = old_s.is_negative();
    let result = match (corrected, borrowed) {
        (false, _) => old_s,
        (true, false) => old_s + m,
        (true, true) => &old_s + m,
    };
    (Some(result), steps, corrected)
}

/// `mod_inverse`'s steps written on `BigNumber` from two borrowed operands:
/// each difference and the sign correction a value of its own, each pair
/// stepped with no copy, as `mod_inverse` steps it.
fn mod_inverse_borrowed(a: &BigNumber, m: &BigNumber) -> BigNumber {
    let mut old_r = a.clone();
    let mut r = m.clone();
    let mut old_s = BigNumber::one();
    let mut s = BigNumber::zero();
    while !r.is_zero() {
        let quotient = old_r.div(&r);
        let next_r = old_r.sub(&quotient.mul(&r));
        old_r = std::mem::replace(&mut r, next_r);
        let next_s = old_s.sub(&quotient.mul(&s));
        old_s = std::mem::replace(&mut s, next_s);
    }
    if old_s.is_negative() {
        old_s.add(m)
    } else {
        old_s
    }
}

/// `(blocks, bytes)` at most `(blocks_than, bytes_than)`, each.
fn at_most(counted: (u64, u64), than: (u64, u64), what: &str) {
    assert!(
        counted.0 <= than.0 && counted.1 <= than.1,
        "{what}: {counted:?} blocks and bytes, against {than:?}"
    );
}

fn same_value(number: &BigNumber, value: &BigInt) {
    assert_eq!(number.to_dec_string(), value.to_string());
}

/// The inverse's blocks and bytes at most the code before the seam's, and
/// its blocks below the same steps written from borrowed operands, on
/// `num-bigint` and on `BigNumber`.
fn inverse_costs_what_it_cost_before(a_hex: &str, expect_correction: bool) {
    let (a, m) = (big(a_hex), big(P_HEX));
    let (a_n, m_n) = (number(a_hex), number(P_HEX));
    let (blocks, bytes, answer) = heap(|| a_n.mod_inverse(&m_n));
    let (blocks_before, bytes_before, (expected, steps, corrected)) =
        heap(|| mod_inverse_before(&a, &m, false));
    let (_, _, (borrowed, _, _)) = heap(|| mod_inverse_before(&a, &m, true));
    let (blocks_engine_borrowed, _, engine_borrowed) = heap(|| mod_inverse_borrowed(&a_n, &m_n));
    let expected = expected.unwrap();
    same_value(&answer.unwrap(), &expected);
    same_value(&engine_borrowed, &expected);
    assert_eq!(borrowed.unwrap(), expected);
    assert_eq!(corrected, expect_correction);
    assert!(steps >= 20, "the inverse takes {steps} steps");
    eprintln!(
        "mod_inverse over {steps} steps (correction {corrected}): {blocks} blocks and {bytes} bytes; \
         the first engine's {blocks_before} and {bytes_before}; borrowed on this engine \
         {blocks_engine_borrowed} blocks"
    );
    assert!(
        blocks < blocks_engine_borrowed,
        "the owned form ({blocks}) must cost less than the borrowed one ({blocks_engine_borrowed})"
    );
}

fn a_negative_dividends_positive_remainder_allocates_what_it_allocated_before() {
    let (a, n) = (-big(A_HEX), big(N_HEX));
    let (a_n, n_n) = (number(A_HEX).neg(), number(N_HEX));
    let (blocks, bytes, answer) = heap(|| a_n.modulo(&n_n));
    // `modulo` before the seam: the remainder, then `remainder + |divisor|`,
    // both owned (one block for the remainder, one for the divisor's copy).
    let (blocks_before, bytes_before, expected) = heap(|| {
        let result = &a % &n;
        assert!(result.is_negative());
        result + BigInt::from(n.magnitude().clone())
    });
    let (blocks_borrowed, _, _) = heap(|| {
        let result = &a % &n;
        &result + &n.abs()
    });
    same_value(&answer, &expected);
    eprintln!(
        "modulo: {blocks} blocks and {bytes} bytes; the first engine's {blocks_before} and \
         {bytes_before}, from borrowed operands {blocks_borrowed}"
    );
    // the same correction from borrowed operands on this engine
    let (blocks_engine_borrowed, _, _) = heap(|| {
        let remainder = a_n.mod_floor(&n_n);
        remainder.add(&n_n.abs())
    });
    eprintln!("modulo from borrowed operands on this engine: {blocks_engine_borrowed} blocks");
    assert!(
        blocks < blocks_engine_borrowed,
        "{blocks} against {blocks_engine_borrowed}"
    );
    // one block, the remainder's: the correction is written into it and the
    // divisor read where it lies, never copied for its magnitude (#514)
    assert_eq!(blocks, 1, "modulo of a negative 256-bit value");
}

fn mod_pow_of_a_negative_modulus_allocates_what_the_power_by_its_magnitude_allocates() {
    let (a, e, m) = (big(A_HEX), BigInt::from(3), -big(N_HEX));
    let (a_n, e_n, m_n) = (number(A_HEX), BigNumber::from_i64(3), number(N_HEX).neg());
    let (blocks, bytes, answer) = heap(|| a_n.mod_pow(&e_n, &m_n));
    // `mod_pow` of a negative modulus: the modulus's magnitude, then
    // `modpow` of the base (already in [0, |m|)) by it; the answer is the
    // residue in [0, |m|), not the old `answer + modulus`, which was negative.
    let (blocks_before, bytes_before, expected) = heap(|| {
        let magnitude = m.abs();
        a.modpow(&e, &magnitude)
    });
    assert!(!expected.is_negative() && expected < m.abs());
    same_value(&answer, &expected);
    eprintln!(
        "mod_pow: {blocks} blocks and {bytes} bytes; the first engine's {blocks_before} and \
         {bytes_before}"
    );
    // the same power by the modulus's magnitude on this engine
    let magnitude = number(N_HEX);
    let (blocks_magnitude, bytes_magnitude, by_magnitude) = heap(|| a_n.mod_pow(&e_n, &magnitude));
    assert_eq!(answer, by_magnitude);
    // one block beyond it, the magnitude's copy
    at_most(
        (blocks, bytes),
        (blocks_magnitude + 1, bytes_magnitude + 32),
        "mod_pow of a negative modulus",
    );
}

fn a_negative_hex_text_allocates_what_its_magnitudes_text_allocates() {
    let negative = format!("-{A_HEX}");
    let (blocks, bytes, value) = heap(|| BigNumber::from_hex(&negative).unwrap());
    let (blocks_magnitude, bytes_magnitude, magnitude) =
        heap(|| BigNumber::from_hex(A_HEX).unwrap());
    assert_eq!(value, magnitude.neg());
    // The negation takes the value read: no block beyond the magnitude's.
    assert_eq!((blocks, bytes), (blocks_magnitude, bytes_magnitude));
    // a borrowed negation is a copy
    let (blocks_negated, _, _) = heap(|| BigNumber::from_hex(A_HEX).unwrap().neg());
    assert!(blocks < blocks_negated, "{blocks} against {blocks_negated}");
}

/// One test, so no neighbour allocates while it counts (the profiler counts
/// the whole process; `tests/arch_heap_measuring_tests_take_the_guard.rs`);
/// the harness's own thread still can, so each count is the least of several.
#[test]
fn bignumber_owned_arithmetic_allocates_less_than_its_borrowed_steps_1520() {
    inverse_costs_what_it_cost_before(A_HEX, false);
    inverse_costs_what_it_cost_before(B_HEX, true);
    a_negative_dividends_positive_remainder_allocates_what_it_allocated_before();
    mod_pow_of_a_negative_modulus_allocates_what_the_power_by_its_magnitude_allocates();
    a_negative_hex_text_allocates_what_its_magnitudes_text_allocates();
}
