//! The 32-bit transform's field (#514, the design's step L4, section 3.3):
//! the three primes below 2^30 and their constants, the bound every product
//! is held to and the `const` assertions that hold the compiler to it, the
//! modular arithmetic of a butterfly on 32-bit words with 64-bit products
//! alone (wasm32's `i64.mul`: no 128-bit product outside the `const`
//! evaluation), and Garner's recombination of a coefficient's residues.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

/// One word of the transform: a limb on a target of 32-bit pointers.
pub(super) type Word = u32;

/// The three primes, each `c * 2^k + 1` below 2^30 (the design, section
/// 3.3), the largest at the front: 998,244,353, 754,974,721 and 469,762,049.
pub(super) const PRIMES: [Word; 3] = [119 * (1 << 23) + 1, 45 * (1 << 24) + 1, 7 * (1 << 26) + 1];

/// A generator of each prime's multiplicative group.
const GENERATORS: [Word; 3] = [3, 11, 3];

/// The odd primes that divide each `p - 1`, and its power of two.
#[allow(
    dead_code,
    reason = "read by the `const _` assertions alone, which the 1.88 minimum does not count as a use (newer compilers do)"
)]
const FACTORS: [(&[Word], u32); 3] = [(&[7, 17], 23), (&[3, 5], 24), (&[7], 26)];

/// The primes' product, `M`, about 2^88.19: a coefficient of a product is
/// right only while its true value is below it.
pub(super) const MODULUS: u128 = 354_035_816_797_982_335_891_931_137;

/// The longest transform the form admits, as a power of two: the least power
/// of two in a `p - 1` (the root bound of section 3.3).
pub(in crate::primitives::number::large) const NTT_MAX_LOG: u32 = 23;

/// The shortest transform the planner chooses, as a power of two.
pub(super) const NTT_MIN_LOG: u32 = 4;

/// The most coefficients a product may pass its transform's length by, its
/// lowest ones computed beside it (section 1.1, item 2).
pub(super) const NTT_PEEL_LIMIT: usize = 64;

/// The narrowest coefficient, in bits: one word.
pub(super) const MIN_BITS: u32 = 32;

/// The most terms a coefficient of the product may sum at each width from
/// [`MIN_BITS`] up (section 1.1, item 1): the largest count whose sum of
/// `(2^bits - 1)^2` is below [`MODULUS`], each held by the `const` assertion
/// below. At 43 bits a coefficient could sum four terms: no width past 42.
pub(super) const MAX_TERMS: [u32; 11] = [
    19_192_320, // 32 bits
    4_798_080, 1_199_520, 299_880, 74_970, // 36
    18_742, 4_685, 1_171, 292, // 40
    73, 18, // 42
];

/// The twiddle tables' cap: a level whose butterflies span more words than
/// this computes its twiddles as it goes.
pub(super) const NTT_TABLE_HALF_CAP: usize = 1 << 13;

/// The most bytes the twiddle tables of a thread hold, whatever the
/// operands: three primes, two directions, a table of `2 * cap` twiddles of
/// two words (the twiddle and its quotient).
pub(crate) const NTT_TABLE_BYTES: usize = 3 * 2 * (2 * NTT_TABLE_HALF_CAP) * 8;

/// The low word of `wide`, by its bytes (no cast).
pub(super) const fn low(wide: u64) -> Word {
    let [a, b, c, d, ..] = wide.to_le_bytes();
    Word::from_le_bytes([a, b, c, d])
}

/// The high word of `x`.
pub(super) const fn high(x: u64) -> Word {
    low(x >> 32)
}

/// `a * b` in 64 bits (`From` is not `const`).
pub(super) const fn product(a: Word, b: Word) -> u64 {
    a as u64 * b as u64
}

/// `a * b mod p`, by division (the constants' and the tables').
pub(super) const fn times(a: Word, b: Word, p: Word) -> Word {
    low(product(a, b) % p as u64)
}

/// `base^exp mod p`, the exponent's bits from the top.
pub(super) const fn power(base: Word, exp: Word, p: Word) -> Word {
    let mut acc = 1;
    let mut bit = Word::BITS;
    while bit > 0 {
        bit -= 1;
        acc = times(acc, acc, p);
        if (exp >> bit) & 1 == 1 {
            acc = times(acc, base, p);
        }
    }
    acc
}

/// A factor below `p` and its Shoup quotient, `floor(w 2^32 / p)`.
pub(super) type Twiddle = [Word; 2];

/// `w` with its quotient.
pub(super) const fn twiddle(w: Word, p: Word) -> Twiddle {
    [w, low(((w as u64) << 32) / p as u64)]
}

/// One prime and its constants.
#[derive(Clone, Copy, Debug)]
pub(super) struct Field {
    /// The prime.
    pub(super) p: Word,
    /// `-p^-1 mod 2^32`, Montgomery's constant.
    neg_inv: Word,
    /// `2^32 mod p`: one in Montgomery's form.
    pub(super) r: Twiddle,
    /// One, for its quotient.
    one: Twiddle,
    /// A generator of the multiplicative group.
    generator: Word,
}

impl Field {
    /// The constants of the prime `p`.
    const fn new(p: Word, generator: Word) -> Self {
        // Newton's iteration on the 2-adic inverse: right to three bits for
        // an odd `p`, twice as many at each step
        let mut inv = p;
        let mut right = 3;
        while right < Word::BITS {
            inv = inv.wrapping_mul(2u32.wrapping_sub(p.wrapping_mul(inv)));
            right *= 2;
        }
        Self {
            p,
            neg_inv: inv.wrapping_neg(),
            r: twiddle(low((1 << 32) % p as u64), p),
            one: twiddle(1, p),
            generator,
        }
    }

    /// The root of order `2h`, `h` a power of two, or its inverse.
    pub(super) const fn root(&self, h: usize, inverse: bool) -> Word {
        // `(p - 1) / 2h`: `p` is odd, so the shift drops the bit `p - 1` clears
        let w = power(self.generator, self.p >> (h.trailing_zeros() + 1), self.p);
        if inverse {
            power(w, self.p - 2, self.p)
        } else {
            w
        }
    }

    /// `x * w mod p` in `[0, 2p)` by Shoup's quotient, for any word `x`.
    #[inline]
    pub(super) fn shoup(&self, x: Word, [w, quotient]: Twiddle) -> Word {
        let q = high(product(x, quotient));
        x.wrapping_mul(w).wrapping_sub(q.wrapping_mul(self.p))
    }

    /// Montgomery's reduction: `a b 2^-32 mod p` in `[0, 2p)`, for `a b`
    /// below `p 2^32` (both below `2p`, or one below `4p` and one below `p`).
    #[inline]
    pub(super) fn montgomery(&self, a: Word, b: Word) -> Word {
        let t = product(a, b);
        let m = low(t).wrapping_mul(self.neg_inv);
        high(t + product(m, self.p))
    }

    /// `x` from `[0, 4p)` brought to `[0, 2p)`.
    #[inline]
    pub(super) fn half(&self, x: Word) -> Word {
        less(x, 2 * self.p)
    }

    /// `x` from `[0, 2p)` brought to `[0, p)`.
    #[inline]
    pub(super) fn canonical(&self, x: Word) -> Word {
        less(x, self.p)
    }

    /// A coefficient modulo `p`, in `[0, p)`.
    #[inline]
    pub(super) fn reduce(&self, x: u64) -> Word {
        // high * 2^32 + low, each part below 2p
        let sum = self.shoup(high(x), self.r) + self.shoup(low(x), self.one);
        self.canonical(self.half(sum))
    }

    /// `x - y mod p`, both in `[0, p)`.
    #[inline]
    pub(super) fn minus(&self, x: Word, y: Word) -> Word {
        self.canonical(x + self.p - y)
    }

    /// The factor that undoes a transform of length `n` and the `2^-32` of
    /// the pointwise products.
    pub(super) fn scale(&self, n: usize) -> Twiddle {
        // `times` reduces each product, so `n` is taken as it is
        let n = low(n as u64);
        twiddle(
            times(power(n, self.p - 2, self.p), self.r[0], self.p),
            self.p,
        )
    }
}

/// `x` less `m` where it is not below it.
#[inline]
fn less(x: Word, m: Word) -> Word {
    if x < m {
        x
    } else {
        x - m
    }
}

/// The three fields.
pub(super) const FIELDS: [Field; 3] = [
    Field::new(PRIMES[0], GENERATORS[0]),
    Field::new(PRIMES[1], GENERATORS[1]),
    Field::new(PRIMES[2], GENERATORS[2]),
];

/// Garner's constants: `p0^-1 mod p1`, `p0 mod p2` and `(p0 p1)^-1 mod p2`.
// `times` reduces each product of `power`, so `p0` is taken as it is
const INVERSE_0_1: Twiddle = twiddle(power(PRIMES[0], PRIMES[1] - 2, PRIMES[1]), PRIMES[1]);
const PRIME_0_2: Twiddle = twiddle(PRIMES[0] % PRIMES[2], PRIMES[2]);
const INVERSE_01_2: Twiddle = twiddle(
    power(
        times(PRIMES[0], PRIMES[1], PRIMES[2]),
        PRIMES[2] - 2,
        PRIMES[2],
    ),
    PRIMES[2],
);

/// A coefficient's value from its three residues (Garner's step), below
/// [`MODULUS`], in three words, by 64-bit products alone.
#[inline]
pub(super) fn recombine([r0, r1, r2]: [Word; 3]) -> [Word; 3] {
    let [f0, f1, f2] = &FIELDS;
    // y1 = (r1 - r0) / p0 mod p1; p0 is below 2 p1
    let d1 = f1.minus(r1, f1.canonical(r0));
    let y1 = f1.canonical(f1.shoup(d1, INVERSE_0_1));
    // y2 = (r2 - r0 - p0 y1) / (p0 p1) mod p2; p0 is below 3 p2
    let d2 = f2.minus(r2, f2.canonical(f2.half(r0)));
    let d2 = f2.minus(d2, f2.canonical(f2.shoup(y1, PRIME_0_2)));
    let y2 = f2.canonical(f2.shoup(d2, INVERSE_01_2));
    // r0 + p0 y1 + (p0 p1) y2, the last product a word at a time
    let pair = product(PRIMES[0], PRIMES[1]);
    let base = u64::from(r0) + product(f0.p, y1);
    let (near, far) = (product(low(pair), y2), product(high(pair), y2));
    let t0 = u64::from(low(base)) + u64::from(low(near));
    let t1 = (base >> 32) + (near >> 32) + u64::from(low(far)) + (t0 >> 32);
    [low(t0), low(t1), low((far >> 32) + (t1 >> 32))]
}

// ----------------------------------------------------------------------------
// The bound, held by the compiler (section 3.3)
// ----------------------------------------------------------------------------

/// Whether `terms` products of two coefficients of `bits` bits, every bit
/// one, sum below [`MODULUS`].
pub(super) const fn bound_holds(terms: u128, bits: u32) -> bool {
    let most = (1u128 << bits) - 1;
    terms * (most * most) < MODULUS
}

/// Whether every width's admitted terms are the bound's own: held, and one
/// more refused.
#[allow(
    dead_code,
    reason = "used by the `const _` assertions alone, which the 1.88 minimum does not count as a use (newer compilers do): allowed here, it is where 1.88 starts its dead-code walk, so every item it calls counts as used"
)]
#[allow(
    clippy::indexing_slicing,
    reason = "evaluated in the `const` assertions alone, where an index out of range is a compile error"
)]
const fn the_terms_are_the_bounds(table: &[u32]) -> bool {
    let mut bits = MIN_BITS;
    let mut at = 0;
    while at < table.len() {
        let terms = table[at] as u128;
        if !bound_holds(terms, bits) || bound_holds(terms + 1, bits) {
            return false;
        }
        at += 1;
        bits += 1;
    }
    true
}

/// Whether `p` is a prime, by Lucas's test: its generator `g`'s order is
/// `p - 1` (`g^(p-1)` is one, and no `g^((p-1)/q)` is, for each prime `q` of
/// `p - 1`: two and the `odd` ones listed, which with `2^log` divide it
/// whole).
#[allow(
    dead_code,
    reason = "used by the `const _` assertions alone, which the 1.88 minimum does not count as a use (newer compilers do): allowed here, it is where 1.88 starts its dead-code walk, so every item it calls counts as used"
)]
#[allow(
    clippy::indexing_slicing,
    reason = "evaluated in the `const` assertions alone, where an index out of range is a compile error"
)]
const fn is_prime_with_its_generator(p: Word, g: Word, (odd, log): (&[Word], u32)) -> bool {
    let order = p - 1;
    if order.trailing_zeros() != log || power(g, order, p) != 1 || power(g, order / 2, p) == 1 {
        return false;
    }
    let mut rest = order >> log;
    let mut at = 0;
    while at < odd.len() {
        if !rest.is_multiple_of(odd[at]) || power(g, order / odd[at], p) == 1 {
            return false;
        }
        while rest.is_multiple_of(odd[at]) {
            rest /= odd[at];
        }
        at += 1;
    }
    rest == 1
}

const _: () = assert!(
    is_prime_with_its_generator(PRIMES[0], GENERATORS[0], FACTORS[0])
        && is_prime_with_its_generator(PRIMES[1], GENERATORS[1], FACTORS[1])
        && is_prime_with_its_generator(PRIMES[2], GENERATORS[2], FACTORS[2]),
    "a transform prime or its generator is wrong"
);
const _: () = assert!(
    product(PRIMES[0], PRIMES[1]) as u128 * PRIMES[2] as u128 == MODULUS,
    "the modulus is the primes' product"
);
// the lazy butterflies' values: 4p below the word for the largest prime
const _: () = assert!(PRIMES[0] < 1 << 30 && PRIMES[0] > PRIMES[1] && PRIMES[1] > PRIMES[2]);
// the root bound: a primitive root of the longest length modulo each prime
const _: () = assert!(
    FACTORS[0].1 == NTT_MAX_LOG && FACTORS[1].1 >= NTT_MAX_LOG && FACTORS[2].1 >= NTT_MAX_LOG
);
const _: () = assert!(
    the_terms_are_the_bounds(&MAX_TERMS),
    "a width's admitted terms are not the bound's"
);
// at the longest length the shorter operand holds at most half its words
const _: () = assert!(bound_holds(1 << (NTT_MAX_LOG - 1), MIN_BITS));
// Montgomery's constant: p * -p^-1 is -1
const _: () = assert!(
    PRIMES[0].wrapping_mul(FIELDS[0].neg_inv) == Word::MAX
        && PRIMES[1].wrapping_mul(FIELDS[1].neg_inv) == Word::MAX
        && PRIMES[2].wrapping_mul(FIELDS[2].neg_inv) == Word::MAX
);
// Garner's constants, and the ranges its two reductions read
// `times` reduces each product, so each prime is taken as it is
const _: () = assert!(times(INVERSE_0_1[0], PRIMES[0], PRIMES[1]) == 1);
const _: () = assert!(
    times(
        INVERSE_01_2[0],
        times(PRIME_0_2[0], PRIMES[1], PRIMES[2]),
        PRIMES[2]
    ) == 1
);
const _: () = assert!(PRIMES[0] / 2 < PRIMES[1] && PRIMES[0] / 3 < PRIMES[2]);
const _: () = assert!(NTT_TABLE_HALF_CAP.is_power_of_two());
const _: () = assert!(
    NTT_TABLE_BYTES == 786_432,
    "the tables' cap, a fixed figure"
);

#[cfg(test)]
#[path = "field_tests.rs"]
mod tests;
