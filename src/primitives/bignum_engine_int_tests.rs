//! `bignum_engine_int.rs`'s unit tests (#514, step L7): `BigNumber`'s text
//! readers on the number engine carry no value to `num-bigint` or back, read
//! by the bridge's count of the values it carried; and `modulo`'s
//! correction and `mod_inverse` by the engine's count of its reservations.
#![cfg(test)]

use crate::primitives::BigNumber;
use num_bigint::BigInt;

/// How many values `f` carried to `num-bigint` or back.
fn crossed_by<T>(f: impl FnOnce() -> T) -> (T, u64) {
    use crate::primitives::number::CROSSINGS;
    CROSSINGS.with(|n| n.set(0));
    let out = f();
    (out, CROSSINGS.with(std::cell::Cell::get))
}

#[test]
fn the_text_readers_carry_no_value_to_num_bigint_514() {
    // the count reads a crossing: a value lent as `num-bigint`'s is one
    let (_, crossed) = crossed_by(|| BigNumber::from_i64(5).as_bigint().bits());
    assert_eq!(crossed, 1, "a small value lent");
    let long = "123456789".repeat(40);
    let (_, crossed) = crossed_by(|| BigNumber::from_bigint(long.parse::<BigInt>().expect("dec")));
    assert_eq!(crossed, 1, "a large value taken");
    let texts = [
        "0",
        "5",
        "-5",
        "+5",
        "1_000",
        "ff",
        "-0xFF",
        "",
        "-",
        "x",
        "1 2",
        &long,
        &format!("-{long}"),
    ];
    let (mut taken, mut refused) = (0u32, 0u32);
    for text in texts {
        let from_hex: fn(&str) -> _ = BigNumber::from_hex;
        for (door, read) in [
            ("from_hex", from_hex),
            ("from_dec_str", BigNumber::from_dec_str),
        ] {
            let (answer, crossed) = crossed_by(|| read(text));
            assert_eq!(crossed, 0, "{door}({text:?}) crossed");
            match answer {
                Ok(_) => taken += 1,
                Err(_) => refused += 1,
            }
        }
    }
    assert!(
        taken >= 16 && refused >= 6,
        "{taken} taken, {refused} refused"
    );
}

/// The limbs of an operand of `len` 64-bit limbs in one of the extreme
/// shapes, most significant first: every bit set; one bit on top and none
/// below (a power of the limb's base); the top limb's high bit alone
/// beside every lower limb full; the top limb one and every lower limb
/// full; the top limb full and every lower limb zero; alternating limbs.
fn extreme(len: usize, shape: usize) -> Vec<u64> {
    (0..len)
        .map(|i| {
            let top = i == 0;
            match shape {
                0 => u64::MAX,
                1 => u64::from(top),
                2 if top => 1 << 63,
                2 => u64::MAX,
                3 if top => 1,
                3 => u64::MAX,
                4 if top => u64::MAX,
                4 => 0,
                _ if i % 2 == 0 => 0xaaaa_aaaa_aaaa_aaaa,
                _ => 0x5555_5555_5555_5555,
            }
        })
        .collect()
}

/// The shapes [`extreme`] knows.
const SHAPES: usize = 6;

/// The hexadecimal text of limbs, most significant first, with its sign.
fn hex_of(limbs: &[u64], negative: bool) -> String {
    use std::fmt::Write as _;
    let body = limbs.iter().fold(String::new(), |mut out, l| {
        let _ = write!(out, "{l:016x}");
        out
    });
    format!("{}{body}", if negative { "-" } else { "" })
}

/// The sum, the difference, the product, the quotient, the remainder and
/// the floored remainder through `BigNumber` on the number engine against
/// the same methods over `num-bigint`, for every pair of lengths from one to
/// sixteen limbs, every pair of extreme shapes and the four pairs of signs:
/// the short operands' doors (both operands borrowed for the product, the
/// longer copied for the sum, the dividend copied with its spare limb) give
/// every answer bit for bit.
#[test]
fn short_operands_agree_with_the_oracle_at_every_pair_of_lengths_514() {
    use crate::primitives::bignum_oracle::Oracle;
    let mut cases = 0u32;
    for la in 1..=16 {
        for lb in 1..=16 {
            for (sa, sb) in (0..SHAPES).flat_map(|x| (0..SHAPES).map(move |y| (x, y))) {
                for (na, nb) in [(false, false), (false, true), (true, false), (true, true)] {
                    let (ta, tb) = (hex_of(&extreme(la, sa), na), hex_of(&extreme(lb, sb), nb));
                    let (a, b) = (
                        BigNumber::from_hex(&ta).expect("hex"),
                        BigNumber::from_hex(&tb).expect("hex"),
                    );
                    let (x, y) = (
                        Oracle::from_hex(&ta).expect("hex"),
                        Oracle::from_hex(&tb).expect("hex"),
                    );
                    let what = format!("{ta} and {tb}");
                    assert_eq!(a.add(&b).to_hex(), x.add(&y).to_hex(), "add {what}");
                    assert_eq!(a.sub(&b).to_hex(), x.sub(&y).to_hex(), "sub {what}");
                    assert_eq!(a.mul(&b).to_hex(), x.mul(&y).to_hex(), "mul {what}");
                    assert_eq!(a.mul(&a).to_hex(), x.mul(&x).to_hex(), "sqr {what}");
                    assert_eq!(a.div(&b).to_hex(), x.div(&y).to_hex(), "div {what}");
                    assert_eq!(
                        a.mod_floor(&b).to_hex(),
                        x.mod_floor(&y).to_hex(),
                        "mod {what}"
                    );
                    // the operands are left as they were
                    assert_eq!(a.to_hex(), x.to_hex(), "left operand {what}");
                    assert_eq!(b.to_hex(), y.to_hex(), "right operand {what}");
                    cases += 1;
                }
            }
        }
    }
    assert_eq!(cases, 16 * 16 * 36 * 4);
}

/// How many large-engine values `f` built from values held in the small form.
fn large_built_by<T>(f: impl FnOnce() -> T) -> (T, u64) {
    use crate::primitives::number::BIG_FROM_SMALL;
    BIG_FROM_SMALL.with(|n| n.set(0));
    let out = f();
    (out, BIG_FROM_SMALL.with(std::cell::Cell::get))
}

/// The owned sum and difference read a small operand beside a large one from
/// the stack, as the borrowed forms do: `modulo`'s sign correction and
/// `mod_inverse`'s step widen none; and a small value's bytes are written
/// from the stack (#514).
#[test]
fn the_owned_sum_and_a_small_values_bytes_widen_no_small_operand_514() {
    let prime = BigNumber::secp256k1_prime();
    for v in [-5i64, -1, 7] {
        let (_, built) = large_built_by(|| BigNumber::from_i64(v).modulo(&prime));
        assert_eq!(built, 0, "modulo of {v} by the prime");
    }
    let (_, built) = large_built_by(|| BigNumber::from_bytes_be(&[0x5a; 32]).mod_inverse(&prime));
    assert_eq!(built, 0, "mod_inverse by the prime");
    let (bytes, built) = large_built_by(|| BigNumber::from_i64(7).to_bytes_be_min());
    assert_eq!((bytes, built), (vec![7], 0), "a small value's bytes");
}

/// The engine's reservations for `-(0x5a..5a) mod p`, 32 bytes: the
/// remainder's copy, the correction written into it.
const MODULO_OF_A_NEGATIVE_256_BIT_VALUE: usize = 1;
/// The engine's reservations for `0x5a..5a`'s inverse modulo p, 32 bytes,
/// on 64-bit limbs (44 with a small operand widened in the owned sum).
#[cfg(target_pointer_width = "64")]
const MOD_INVERSE_OF_A_256_BIT_VALUE: usize = 41;
/// The same on 32-bit limbs: two more, each the width of a limb and no
/// buffer for a small operand. The sixth step divides a 252-bit remainder by
/// a 35-bit one: one 64-bit limb, divided in place beside the remainder's one
/// limb, but two 32-bit limbs, which take the long division's shifted copy of
/// the divisor and a quotient of their own (one reservation more). The eighth
/// step's product of a 2-bit quotient and a 223-bit coefficient is 225 bits:
/// four of its five 64-bit limbs, but all eight of its eight 32-bit ones, so
/// the difference written into it reserves its carry limb (one more).
#[cfg(target_pointer_width = "32")]
const MOD_INVERSE_OF_A_256_BIT_VALUE: usize = 43;

/// The reservations `f` asks of the number engine.
fn engine_reservations<T>(f: impl FnOnce() -> T) -> (T, usize) {
    use crate::primitives::number::{engine_grants_left, with_engine_grants};
    with_engine_grants(1000, || {
        let out = f();
        (out, 1000 - engine_grants_left())
    })
}

/// The engine's reservations of `modulo`'s correction of a negative
/// remainder (into the remainder's buffer, or one buffer for the answer
/// beside a small remainder) and of `mod_inverse` (#514). A copy made by
/// `clone` is no reservation of the engine's: the divisor's copy that the
/// correction no longer makes and the first pair `mod_inverse` now lends are
/// counted by `dhat` (`tests/bignumber_owned_arithmetic_heap.rs`,
/// `tests/shamir_heap_514.rs`).
#[test]
fn modulo_and_mod_inverse_reserve_no_buffer_for_a_small_operand_514() {
    let prime = BigNumber::secp256k1_prime();
    let minus_prime = prime.neg();
    // -5 under a large divisor: the remainder is -5 itself (no reservation),
    // and the correction's one buffer is the answer's
    for divisor in [&prime, &minus_prime] {
        let (answer, reserved) = engine_reservations(|| BigNumber::from_i64(-5).modulo(divisor));
        assert_eq!(answer, prime.sub(&BigNumber::from_i64(5)));
        assert_eq!(reserved, 1, "modulo of -5 by {}", divisor.to_hex());
    }
    // a 256-bit negative value: its remainder, then the correction in it
    let value = BigNumber::from_bytes_be(&[0x5a; 32]);
    let (answer, reserved) = engine_reservations(|| value.neg().modulo(&prime));
    assert_eq!(answer, prime.sub(&value));
    assert_eq!(reserved, MODULO_OF_A_NEGATIVE_256_BIT_VALUE);
    let (inverse, reserved) = engine_reservations(|| value.mod_inverse(&prime).unwrap());
    assert_eq!(inverse.mul(&value).modulo(&prime), BigNumber::one());
    assert_eq!(reserved, MOD_INVERSE_OF_A_256_BIT_VALUE);
}
