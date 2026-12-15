//! The field's `const` checks run as tests (#514, step L3): each refuses a
//! wrong figure beside the right one, so a check weakened to pass anything
//! fails here, where the compiler alone would see the right figures pass.
#![cfg(test)]

use super::*;

/// 29 * 2^55 + 1: of the first prime's form, two-adicity 55, its listed
/// factor 29, and 3 passes Lucas's figures on it; it is composite
/// (Fermat's test to base 2 refuses it).
const COMPOSITE: u64 = 29 * (1 << 55) + 1;

#[test]
fn the_primes_check_refuses_each_wrong_figure_514() {
    let [g0, g1, g2] = GENERATORS;
    assert!(primes_hold(PRIMES, TWO_ADICITY, GENERATORS));
    // a square is no generator: its `(p - 1) / 2` power is one
    assert!(!primes_hold(PRIMES, TWO_ADICITY, [9, g1, g2]));
    // a generator's 29th power has order `(p - 1) / 29`
    let short = powmod(g0, 29, PRIMES[0]);
    assert!(!primes_hold(PRIMES, TWO_ADICITY, [short, g1, g2]));
    // a two-adicity that is not the prime's
    assert!(!primes_hold(PRIMES, [56, 55, 55], GENERATORS));
    // a composite of the form, which Fermat's test alone refuses
    assert!(!primes_hold(
        [COMPOSITE, PRIMES[1], PRIMES[2]],
        [55, 55, 55],
        GENERATORS
    ));
    // a prime at or past 2^62
    assert!(!primes_hold(
        [1 << 62, PRIMES[1], PRIMES[2]],
        TWO_ADICITY,
        GENERATORS
    ));
    // a prime of the first form whose own two-adicity is below the longest
    // transform's: 59 is 29 * 2 + 1, and 2 generates its group
    assert!(!primes_hold(
        [59, PRIMES[1], PRIMES[2]],
        [1, 55, 55],
        [2, g1, g2]
    ));
}

/// The reduction's answer is the residue itself, below `p`, where each half's
/// Shoup product comes back in its upper range (a low half that is a
/// multiple of `p` and more, a high half at every size).
#[test]
fn a_wide_coefficient_reduces_to_its_residue_below_the_prime_514() {
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut highs = vec![0, 1, u64::MAX];
    for _ in 0..64 {
        seed = seed
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        highs.push(seed);
    }
    let mut past_twice = 0u32;
    for pr in &P {
        for multiple in 0..=3u64 {
            for rest in [0, 1, pr.p / 4, pr.p / 2, pr.p - 1] {
                let low = multiple * pr.p + rest;
                for &high in &highs {
                    let x = (wide(high) << 64) | wide(low);
                    assert_eq!(reduce_wide(x, pr), lo(x % wide(pr.p)), "{x} mod {}", pr.p);
                    let halves =
                        shoup_mul(high, pr.r, pr.r_q, pr.p) + shoup_mul(low, 1, pr.one_q, pr.p);
                    past_twice += u32::from(halves >= 2 * pr.p);
                }
            }
        }
    }
    // the sum of the halves passes `2p` on these values, so both steps down are read
    assert!(past_twice >= 100, "{past_twice}");
}

#[test]
fn the_table_check_refuses_a_term_more_or_less_and_a_width_short_514() {
    assert!(table_is_the_bound(&MAX_TERMS));
    for at in 0..MAX_TERMS.len() {
        for wrong in [MAX_TERMS[at] + 1, MAX_TERMS[at] - 1] {
            let mut table = MAX_TERMS;
            table[at] = wrong;
            assert!(!table_is_the_bound(&table), "width {at}: {wrong}");
        }
    }
    assert!(!table_is_the_bound(&MAX_TERMS[..MAX_TERMS.len() - 1]));
}

#[test]
fn five_limb_order_and_all_ones_answer_as_u128_does_514() {
    let values: [Wide5; 6] = [
        [0; 5],
        [1, 0, 0, 0, 0],
        [0, 0, 0, 0, 1],
        [u64::MAX, 0, 0, 0, 1],
        [0, 1, 0, 0, 1],
        [5, 0, 0, 0, 2],
    ];
    for a in values {
        for b in values {
            let by_limbs = a.iter().rev().lt(b.iter().rev());
            assert_eq!(less5(a, b), by_limbs, "{a:?} < {b:?}");
        }
    }
    for bits in 0..=128u32 {
        let want = u128::MAX.checked_shr(128 - bits).unwrap_or(0);
        let got = all_ones(bits);
        assert_eq!(
            (got[0], got[1], got[2..].to_vec()),
            (want as u64, (want >> 64) as u64, vec![0; 3]),
            "{bits} bits"
        );
    }
}

#[test]
fn montgomerys_constant_inverts_every_odd_word_514() {
    for p in PRIMES
        .into_iter()
        .chain([1, 3, 0xffff_ffff_ffff_ffff, 0x8000_0000_0000_0001])
    {
        assert_eq!(p.wrapping_mul(neg_inv(p)), u64::MAX, "{p}");
    }
}
