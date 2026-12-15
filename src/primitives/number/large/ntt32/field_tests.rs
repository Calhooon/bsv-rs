//! The 32-bit field's `const` checks run as tests (#514, step L4): each
//! refuses a wrong figure beside the right one, so a check weakened to pass
//! anything fails here, where the compiler alone would see the right figures
//! pass.
#![cfg(test)]

use super::*;

#[test]
fn the_primes_check_refuses_each_wrong_figure_514() {
    for i in 0..3 {
        assert!(is_prime_with_its_generator(
            PRIMES[i],
            GENERATORS[i],
            FACTORS[i]
        ));
    }
    let (p, g) = (PRIMES[0], GENERATORS[0]);
    // a square is no generator: its `(p - 1) / 2` power is one
    assert!(!is_prime_with_its_generator(p, 9, FACTORS[0]));
    // a generator's 7th power has order `(p - 1) / 7`
    assert!(!is_prime_with_its_generator(p, power(g, 7, p), FACTORS[0]));
    // a factor of `p - 1` left out of the list
    assert!(!is_prime_with_its_generator(p, g, (&[7], 23)));
    // a listed factor that does not divide `p - 1`
    assert!(!is_prime_with_its_generator(p, g, (&[7, 17, 3], 23)));
    // a power of two that is not `p - 1`'s
    assert!(!is_prime_with_its_generator(p, g, (FACTORS[0].0, 22)));
    // 13 with its generator 2, and a power of two past `p - 1`'s whose shift
    // leaves one
    assert!(is_prime_with_its_generator(13, 2, (&[3], 2)));
    assert!(!is_prime_with_its_generator(13, 2, (&[], 3)));
    // a composite of the form: 2's `p - 1` power modulo 9 is not one
    assert!(!is_prime_with_its_generator(9, 2, (&[], 3)));
}

#[test]
fn the_table_check_refuses_a_term_more_or_less_514() {
    assert!(the_terms_are_the_bounds(&MAX_TERMS));
    for at in 0..MAX_TERMS.len() {
        for wrong in [MAX_TERMS[at] + 1, MAX_TERMS[at] - 1] {
            let mut table = MAX_TERMS;
            table[at] = wrong;
            assert!(!the_terms_are_the_bounds(&table), "width {at}: {wrong}");
        }
    }
}

#[test]
fn the_bound_reads_each_coefficient_at_its_largest_514() {
    // one bit: each product is one, so `M - 1` terms fit and `M` do not
    assert!(bound_holds(MODULUS - 1, 1));
    assert!(!bound_holds(MODULUS, 1));
    // two bits: each product is nine
    let most = (MODULUS - 1) / 9;
    assert!(bound_holds(most, 2));
    assert!(!bound_holds(most + 1, 2));
}
