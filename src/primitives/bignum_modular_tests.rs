//! `BigNumber::mod_inverse` and `BigNumber::mod_pow` for every sign of operand
//! and modulus: the inverse and the residue as fixed cases, and a seeded
//! property over every sign and many magnitudes. What the reference answers
//! for each fixed case is a recorded run, held by
//! `tests/bignum_modular_reference_1679.rs`: the TypeScript SDK's
//! `BigNumber.invm` refuses what is `None` here and answers every `Some` here
//! but `(-1, 7)` and `(-8, 7)`, where it answers 1 and this crate 6.
#![cfg(test)]

use super::*;

#[cfg(test)]
mod tests {
    use super::*;
    use num_bigint::BigInt;
    use num_integer::Integer;
    use num_traits::{One, Signed};

    fn n(v: i64) -> BigNumber {
        BigNumber::from_i64(v)
    }

    /// The same value in the number library, read through its decimal text.
    fn lib(v: &BigNumber) -> BigInt {
        v.to_dec_string().parse().expect("decimal text")
    }

    fn from_lib(v: &BigInt) -> BigNumber {
        BigNumber::from_dec_str(&v.to_string()).expect("decimal text")
    }

    /// `(operand, modulus, inverse)`: `None` where none exists or the modulus is
    /// refused (zero or negative: the reference's `invm` throws
    /// "Modulus for invm must be positive and non-zero").
    const INVERSES: &[(i64, i64, Option<i64>)] = &[
        (3, 7, Some(5)),
        (17, 7, Some(5)),
        (-3, 7, Some(2)),
        (-10, 7, Some(2)),
        // The reference's `invm` answers 1 for this row and the next; this crate 6.
        (-1, 7, Some(6)),
        (-8, 7, Some(6)),
        (-6, 7, Some(1)),
        (1, 2, Some(1)),
        (-1, 2, Some(1)),
        (3, 1, Some(0)),
        (0, 1, Some(0)),
        (-5, 1, Some(0)),
        (0, 7, None),
        (7, 7, None),
        (-7, 7, None),
        (6, 9, None),
        (-6, 9, None),
        (3, 0, None),
        (0, 0, None),
        (3, -7, None),
        (-3, -7, None),
        (3, -1, None),
        (0, -1, None),
    ];

    /// `(base, exponent, modulus, answer)`: the residue in `[0, |modulus|)`, the
    /// sign of the modulus ignored (Go's `big.Int.Exp`; the TypeScript SDK's
    /// reduction context refuses a modulus below two and a negative base).
    const POWERS: &[(i64, i64, i64, i64)] = &[
        (3, 5, 7, 5),
        (-3, 5, 7, 2),
        (-3, 4, 7, 4),
        (3, 5, -7, 5),
        (-3, 5, -7, 2),
        (-3, 4, -7, 4),
        (3, 0, 7, 1),
        (-3, 0, 7, 1),
        (0, 0, 7, 1),
        (0, 5, 7, 0),
        (3, 0, -7, 1),
        (3, 0, 1, 0),
        (3, 5, 1, 0),
        (0, 0, 1, 0),
        (-3, 0, 1, 0),
        (3, 0, -1, 0),
        (3, 5, -1, 0),
        (-2, 3, -1, 0),
        (-10, 3, 7, 1),
        (10, 3, -7, 6),
    ];

    #[test]
    fn mod_inverse_answers_the_inverse_in_range_or_none_for_every_sign_of_operand_and_modulus() {
        for &(a, m, want) in INVERSES {
            assert_eq!(
                n(a).mod_inverse(&n(m)),
                want.map(n),
                "mod_inverse({a}, {m})"
            );
        }
    }

    #[test]
    fn mod_pow_answers_the_residue_for_every_sign_of_base_and_modulus() {
        for &(b, e, m, want) in POWERS {
            assert_eq!(
                n(b).mod_pow(&n(e), &n(m)),
                n(want),
                "mod_pow({b}, {e}, {m})"
            );
        }
    }

    /// A seeded generator (SplitMix64): the cases are the same on every run.
    struct Gen(u64);

    impl Gen {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }

        /// A non-negative value of up to `max_bytes` bytes, small ones often.
        fn magnitude(&mut self, max_bytes: u64) -> BigNumber {
            let len = match self.next() % 4 {
                0 => 1,
                1 => 2,
                _ => 1 + self.next() % max_bytes,
            };
            let bytes: Vec<u8> = (0..len).map(|_| (self.next() & 0xff) as u8).collect();
            BigNumber::from_bytes_be(&bytes)
        }
    }

    /// Every sign of operand and modulus, over seeded magnitudes and the moduli
    /// one and two: an inverse wherever one exists, in `[0, |m|)`, with
    /// `a * inv = 1 (mod m)`; `None` where none does or the modulus is negative;
    /// the power equal to the number library's `modpow` taken to the residue in
    /// `[0, |m|)`.
    /// A product of two values of the small form that leaves it is the
    /// number library's, read before any inverse is taken: Euclid's loop
    /// shrinks its remainder only by exact products, so a wrong one fails here
    /// and never runs that loop without end.
    fn products_past_the_small_form_are_exact() {
        let edge = [i128::MAX, -(1 << 126), (1 << 64) + 3, -(1 << 100) - 7, 3];
        for x in edge {
            for y in edge {
                let (bx, by) = (from_lib(&BigInt::from(x)), from_lib(&BigInt::from(y)));
                assert_eq!(lib(&bx.mul(&by)), BigInt::from(x) * y, "{x} * {y}");
            }
        }
    }

    #[test]
    fn modular_inverse_and_power_hold_for_every_sign_over_seeded_magnitudes() {
        products_past_the_small_form_are_exact();
        let mut g = Gen(0x6d6f_645f_7369_676e);
        for round in 0..600 {
            let a_mag = g.magnitude(40);
            let m_mag = match round % 10 {
                0 => BigNumber::one(),
                1 => n(2),
                _ => g.magnitude(40),
            };
            if m_mag.is_zero() {
                continue;
            }
            let e = g.magnitude(6);
            for (a, m) in [
                (a_mag.clone(), m_mag.clone()),
                (a_mag.neg(), m_mag.clone()),
                (a_mag.clone(), m_mag.neg()),
                (a_mag.neg(), m_mag.neg()),
            ] {
                let (la, lm) = (lib(&a), lib(&m));
                let abs_m = lm.abs();
                let coprime = la.gcd(&abs_m).is_one();

                let inv = a.mod_inverse(&m);
                if lm.is_positive() && coprime {
                    let inv = inv.unwrap_or_else(|| panic!("no inverse of {la} mod {lm}"));
                    let li = lib(&inv);
                    assert!(!li.is_negative() && li < lm, "{li} out of [0, {lm})");
                    assert_eq!(
                        (&la * &li).mod_floor(&lm),
                        BigInt::one().mod_floor(&lm),
                        "{la} * {li} mod {lm}"
                    );
                } else {
                    assert_eq!(inv, None, "mod_inverse({la}, {lm})");
                }

                let want = la.modpow(&lib(&e), &abs_m).mod_floor(&abs_m);
                let got = a.mod_pow(&e, &m);
                assert_eq!(got, from_lib(&want), "mod_pow({la}, {}, {lm})", lib(&e));
                assert!(!lib(&got).is_negative() && lib(&got) < abs_m);
                if e.is_zero() && abs_m.is_one() {
                    assert!(got.is_zero());
                }
            }
        }
    }
}
