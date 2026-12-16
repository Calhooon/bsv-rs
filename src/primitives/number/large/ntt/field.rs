//! The transform's field (#514, the design's step L3, section 3.3): the
//! three primes and their constants, the bound every product is held to and
//! the `const` assertions that hold the compiler to it, the modular
//! arithmetic of a butterfly (Shoup's quotients, Montgomery's reduction) and
//! Garner's recombination of a coefficient's three residues.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

// ----------------------------------------------------------------------------
// The primes and their constants
// ----------------------------------------------------------------------------

/// The three primes, each `c * 2^k + 1` below 2^62 (the design, section 3.3).
pub(super) const PRIMES: [u64; 3] = [
    29 * (1 << 57) + 1, // 4,179,340,454,199,820,289
    69 * (1 << 55) + 1, // 2,485,986,994,308,513,793
    57 * (1 << 55) + 1, // 2,053,641,430,080,946,177
];

/// A generator of each prime's multiplicative group.
pub(super) const GENERATORS: [u64; 3] = [3, 5, 7];

/// The power of two in each `p - 1`.
#[allow(
    dead_code,
    reason = "read by the `const _` assertions alone, which the 1.88 minimum does not count as a use (newer compilers do)"
)]
pub(super) const TWO_ADICITY: [u32; 3] = [57, 55, 55];

/// The longest transform the form admits, as a power of two: the least
/// two-adicity of the three primes (the root bound of section 3.3).
pub(in crate::primitives::number::large) const NTT_MAX_LOG: u32 = 55;

/// The shortest transform the planner chooses.
pub(super) const NTT_MIN_LOG: u32 = 4;

/// The most coefficients a product may pass its transform length by, their
/// low coefficients computed by a short product (section 1.1, item 2).
pub(super) const NTT_PEEL_LIMIT: usize = 64;

/// The widest coefficient the packing chooses, in bits.
pub(super) const MAX_BITS: u32 = 90;

/// The narrowest: one limb.
pub(super) const MIN_BITS: u32 = 64;

/// The most terms a coefficient of the product may sum at each width from
/// [`MIN_BITS`] to [`MAX_BITS`]: `terms * (2^bits - 1)^2` below the three
/// primes' product, held by the `const` assertions below at each width, and
/// each the largest so (its successor breaks the bound).
pub(super) const MAX_TERMS: [u64; (MAX_BITS - MIN_BITS + 1) as usize] = [
    62_703_498_864_623_616, // 64 bits
    15_675_874_716_155_904,
    3_918_968_679_038_976,
    979_742_169_759_744,
    244_935_542_439_936,
    61_233_885_609_984,
    15_308_471_402_496, // 70
    3_827_117_850_624,
    956_779_462_656,
    239_194_865_664,
    59_798_716_416,
    14_949_679_104,
    3_737_419_776,
    934_354_944,
    233_588_736,
    58_397_184,
    14_599_296, // 80
    3_649_824,
    912_456,
    228_114,
    57_028,
    14_257,
    3_564,
    891,
    222,
    55,
    13, // 90
];

/// The twiddle tables' cap: a level of the transform whose butterflies span
/// more than this many entries computes its twiddles as it goes.
pub(super) const NTT_TABLE_HALF_CAP: usize = 1 << 13;

/// The most bytes the twiddle tables of a thread hold, whatever the
/// operands: three primes, two directions, a table of `2 * cap` entries of
/// two words (the twiddle and its quotient).
pub(crate) const NTT_TABLE_BYTES: usize = 3 * 2 * (2 * NTT_TABLE_HALF_CAP) * 16;

/// The low 64 bits of `x`, by its bytes (no cast).
pub(super) const fn lo(x: u128) -> u64 {
    let b = x.to_le_bytes();
    u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

/// The high 64 bits of `x`.
pub(super) const fn hi(x: u128) -> u64 {
    lo(x >> 64)
}

/// A 64-bit value widened (`From` is not `const`).
pub(super) const fn wide(x: u64) -> u128 {
    x as u128
}

/// `a * b mod p`, by division (for the constants and the tables).
pub(super) const fn mulmod(a: u64, b: u64, p: u64) -> u64 {
    lo((wide(a) * wide(b)) % wide(p))
}

/// `base^exp mod p`, `p` above one (each product reduced by `mulmod`, so
/// `base` may be any word).
pub(super) const fn powmod(base: u64, mut exp: u64, p: u64) -> u64 {
    let mut acc = 1;
    let mut b = base;
    while exp > 0 {
        if exp & 1 == 1 {
            acc = mulmod(acc, b, p);
        }
        b = mulmod(b, b, p);
        exp >>= 1;
    }
    acc
}

/// `a^-1 mod p` (`p` prime, `a` not a multiple of it).
pub(super) const fn invmod(a: u64, p: u64) -> u64 {
    powmod(a, p - 2, p)
}

/// Shoup's quotient of `w`: `floor(w * 2^64 / p)`.
pub(super) const fn shoup(w: u64, p: u64) -> u64 {
    lo((wide(w) << 64) / wide(p))
}

/// One step of Newton's iteration on the 2-adic inverse of `p`: twice as
/// many bits of `inv` right.
const fn newton(p: u64, inv: u64) -> u64 {
    inv.wrapping_mul(2u64.wrapping_sub(p.wrapping_mul(inv)))
}

/// `-p^-1 mod 2^64`, `p` odd: `p` is its own inverse to three bits, and five
/// steps make 96.
pub(super) const fn neg_inv(p: u64) -> u64 {
    newton(p, newton(p, newton(p, newton(p, newton(p, p))))).wrapping_neg()
}

/// One prime's constants.
#[derive(Clone, Copy, Debug)]
pub(super) struct Prime {
    /// The prime.
    pub(super) p: u64,
    /// `-p^-1 mod 2^64`, Montgomery's constant.
    pub(super) neg_inv: u64,
    /// `2^64 mod p`.
    pub(super) r: u64,
    /// `2^64 mod p`'s Shoup quotient.
    pub(super) r_q: u64,
    /// `floor(2^64 / p)`: the Shoup quotient of 1.
    pub(super) one_q: u64,
    /// A generator of the multiplicative group.
    pub(super) g: u64,
    /// `floor(2^126 / p)`, Barrett's reading of the prime: a twiddle's Shoup
    /// quotient is taken from it without a division ([`shoup_quick`]).
    pub(super) barrett: u128,
    /// At index `log`, the root of order `2^log` and its inverse (one at
    /// zero), computed by the compiler, so no product raises a root to a
    /// power at run time.
    pub(super) roots: [[u64; 2]; LOGS],
    /// At index `log`, the scale that undoes a transform of `2^log`
    /// ([`scale_for`]), computed by the compiler.
    pub(super) scales: [Twiddle; LOGS],
}

/// The entries of a prime's tables of roots and scales: one a transform
/// length the form admits, and the length one.
const LOGS: usize = NTT_MAX_LOG as usize + 1;

/// One prime's constants from the prime and its generator.
pub(super) const fn prime(p: u64, g: u64) -> Prime {
    let r = lo((1u128 << 64) % wide(p));
    let mut roots = [[1, 1]; LOGS];
    let mut scales = [[0, 0]; LOGS];
    let (mut root_slots, mut scale_slots): (&mut [[u64; 2]], &mut [Twiddle]) =
        (&mut roots, &mut scales);
    let mut log = 0u32;
    while let ([root_slot, root_rest @ ..], [scale_slot, scale_rest @ ..]) =
        (root_slots, scale_slots)
    {
        if log > 0 {
            let root = powmod(g, p >> log, p);
            *root_slot = [root, invmod(root, p)];
        }
        *scale_slot = scale_of(1 << log, p, r);
        (root_slots, scale_slots) = (root_rest, scale_rest);
        log += 1;
    }
    Prime {
        p,
        neg_inv: neg_inv(p),
        r,
        r_q: shoup(r, p),
        one_q: shoup(1, p),
        g,
        barrett: (1u128 << 126) / wide(p),
        roots,
        scales,
    }
}

/// The three primes' constants.
pub(super) const P: [Prime; 3] = [
    prime(PRIMES[0], GENERATORS[0]),
    prime(PRIMES[1], GENERATORS[1]),
    prime(PRIMES[2], GENERATORS[2]),
];

/// One in Montgomery's form, `2^64 mod p`, is below each prime: the
/// transform's running powers start from it unreduced.
const _: () = assert!(P[0].r < P[0].p && P[1].r < P[1].p && P[2].r < P[2].p);

/// Garner's constants: `p0^-1 mod p1`, `p0 mod p2`, `(p0 p1)^-1 mod p2`, each
/// with its Shoup quotient, and `p0 p1`.
pub(super) struct Garner {
    pub(super) inv01: u64,
    inv01_q: u64,
    pub(super) p0_mod_p2: u64,
    p0_mod_p2_q: u64,
    pub(super) inv012: u64,
    inv012_q: u64,
    p0p1: u128,
}

/// Garner's constants from the three primes.
pub(super) const fn garner(p: [u64; 3]) -> Garner {
    let inv01 = invmod(p[0], p[1]);
    let p0_mod_p2 = p[0] % p[2];
    // `mulmod` reduces the product, so `p0` is taken as it is
    let inv012 = invmod(mulmod(p[0], p[1], p[2]), p[2]);
    Garner {
        inv01,
        inv01_q: shoup(inv01, p[1]),
        p0_mod_p2,
        p0_mod_p2_q: shoup(p0_mod_p2, p[2]),
        inv012,
        inv012_q: shoup(inv012, p[2]),
        p0p1: wide(p[0]) * wide(p[1]),
    }
}

/// The recombination's constants.
pub(super) const GARNER: Garner = garner(PRIMES);

// ----------------------------------------------------------------------------
// The bound, held by the compiler (section 3.3)
// ----------------------------------------------------------------------------

/// A number of up to five limbs, least significant first.
pub(super) type Wide5 = [u64; 5];

/// `a * m`, `a` of five limbs (the top limb's carry dropped: the callers
/// keep the product inside four).
#[allow(
    clippy::indexing_slicing,
    reason = "evaluated in the `const` assertions alone, where an index out of range is a compile error"
)]
pub(super) const fn mul5(a: Wide5, m: u64) -> Wide5 {
    let mut out = [0u64; 5];
    let mut carry = 0u128;
    let mut i = 0;
    while i < 5 {
        let t = wide(a[i]) * wide(m) + carry;
        out[i] = lo(t);
        carry = t >> 64;
        i += 1;
    }
    out
}

/// `a < b`.
#[allow(
    clippy::indexing_slicing,
    reason = "evaluated in the `const` assertions alone, where an index out of range is a compile error"
)]
pub(super) const fn less5(a: Wide5, b: Wide5) -> bool {
    let mut i = 5;
    while i > 0 {
        i -= 1;
        if a[i] < b[i] {
            return true;
        }
        if a[i] > b[i] {
            return false;
        }
    }
    false
}

/// `2^bits - 1`, `bits` at most 128.
#[allow(
    clippy::indexing_slicing,
    reason = "evaluated in the `const` assertions alone, where an index out of range is a compile error"
)]
pub(super) const fn all_ones(bits: u32) -> Wide5 {
    let mut out = [0u64; 5];
    let mut i = 0;
    let mut from = 0u32;
    while i < 5 {
        // the bits left for this limb and those above it
        let left = bits.saturating_sub(from);
        out[i] = if left >= 64 {
            u64::MAX
        } else {
            (1u64 << left) - 1
        };
        i += 1;
        from += 64;
    }
    out
}

/// `a * b` for `a`, `b` below 2^128, in five limbs.
#[allow(
    clippy::indexing_slicing,
    reason = "evaluated in the `const` assertions alone, where an index out of range is a compile error"
)]
pub(super) const fn square_ones(bits: u32) -> Wide5 {
    let a = all_ones(bits);
    // (2^b - 1)^2 = 2^2b - 2^(b+1) + 1, computed limb by limb: a * a[0] + a * a[1] << 64
    let low = mul5(a, a[0]);
    let high = mul5(a, a[1]);
    let mut out = [0u64; 5];
    let mut carry = 0u128;
    let mut i = 0;
    while i < 5 {
        let shifted = if i == 0 { 0 } else { high[i - 1] };
        let t = wide(low[i]) + wide(shifted) + carry;
        out[i] = lo(t);
        carry = t >> 64;
        i += 1;
    }
    out
}

/// The three primes' product, `M`.
pub(super) const fn modulus() -> Wide5 {
    mul5(mul5([PRIMES[0], 0, 0, 0, 0], PRIMES[1]), PRIMES[2])
}

/// Whether `terms` coefficients of `bits` bits each, every one `2^bits - 1`
/// in both operands, sum below `M`: the transform's answer is right.
pub(super) const fn bound_holds(terms: u64, bits: u32) -> bool {
    less5(mul5(square_ones(bits), terms), modulus())
}

/// Each width's admitted terms, and its successor's refusal (the table is
/// the bound's own, not a smaller figure).
#[allow(
    dead_code,
    reason = "used by the `const _` assertions alone, which the 1.88 minimum does not count as a use (newer compilers do): allowed here, it is where 1.88 starts its dead-code walk, so every item it calls counts as used"
)]
#[allow(
    clippy::indexing_slicing,
    reason = "evaluated in the `const` assertions alone, where an index out of range is a compile error"
)]
pub(super) const fn table_is_the_bound(table: &[u64]) -> bool {
    let mut i = 0;
    let mut bits = MIN_BITS;
    while i < table.len() {
        if !bound_holds(table[i], bits) || bound_holds(table[i] + 1, bits) {
            return false;
        }
        i += 1;
        bits += 1;
    }
    bits == MAX_BITS + 1
}

/// Each prime's form: below 2^62, `c * 2^k + 1` with `k` its two-adicity,
/// `4p` below the word (the lazy butterflies' values), its generator of order
/// `p - 1` (no `(p - 1) / q` power is 1 for the primes `q` of `p - 1`: 2 and
/// the odd cofactor's, which are 29, 3 and 23, 3 and 19).
#[allow(
    dead_code,
    reason = "used by the `const _` assertions alone, which the 1.88 minimum does not count as a use (newer compilers do): allowed here, it is where 1.88 starts its dead-code walk, so every item it calls counts as used"
)]
#[allow(
    clippy::indexing_slicing,
    reason = "evaluated in the `const` assertions alone, where an index out of range is a compile error"
)]
pub(super) const fn primes_hold(primes: [u64; 3], adicity: [u32; 3], generators: [u64; 3]) -> bool {
    let odd_factors: [&[u64]; 3] = [&[29], &[3, 23], &[3, 19]];
    let mut i = 0;
    while i < 3 {
        let p = primes[i];
        // below 2^62 is `4p` below the word: the one test says both
        if p >= 1 << 62 {
            return false;
        }
        let order = p - 1;
        if order.trailing_zeros() != adicity[i] || adicity[i] < NTT_MAX_LOG {
            return false;
        }
        // the odd cofactor is the product of the factors listed
        let mut odd = order >> adicity[i];
        let fs = odd_factors[i];
        let mut j = 0;
        while j < fs.len() {
            while odd.is_multiple_of(fs[j]) {
                odd /= fs[j];
            }
            if powmod(generators[i], order / fs[j], p) == 1 {
                return false;
            }
            j += 1;
        }
        if odd != 1 || powmod(generators[i], order / 2, p) == 1 {
            return false;
        }
        // Fermat's test to several bases: each is prime (a composite of this
        // form passes none of them in practice; the property tests check the
        // products)
        let bases = [2u64, 3, 5, 7, 11, 13];
        let mut k = 0;
        while k < bases.len() {
            if powmod(bases[k], order, p) != 1 {
                return false;
            }
            k += 1;
        }
        i += 1;
    }
    true
}

const _: () = assert!(
    primes_hold(PRIMES, TWO_ADICITY, GENERATORS),
    "a transform prime or its generator is wrong"
);
// Montgomery's constants: p * -p^-1 is -1
const _: () = assert!(
    PRIMES[0].wrapping_mul(P[0].neg_inv) == u64::MAX
        && PRIMES[1].wrapping_mul(P[1].neg_inv) == u64::MAX
        && PRIMES[2].wrapping_mul(P[2].neg_inv) == u64::MAX,
    "a Montgomery constant is wrong"
);
// Garner's constants
const _: () = assert!(
    mulmod(GARNER.inv01, PRIMES[0], PRIMES[1]) == 1
        && mulmod(
            GARNER.inv012,
            mulmod(GARNER.p0_mod_p2, PRIMES[1], PRIMES[2]),
            PRIMES[2],
        ) == 1,
    "a Garner constant is wrong"
);
const _: () = assert!(
    table_is_the_bound(&MAX_TERMS),
    "a width's admitted terms break the bound"
);
// at the longest length, one-limb coefficients: the shorter operand holds at
// most half the length's coefficients, the bound admits that many terms
const _: () = assert!(bound_holds(1 << (NTT_MAX_LOG - 1), MIN_BITS));
// the peel never passes the shortest transform's length twice over (the
// planner holds it to the length itself)
const _: () = assert!(NTT_PEEL_LIMIT <= 1 << (NTT_MIN_LOG + 2));
const _: () = assert!(NTT_TABLE_HALF_CAP.is_power_of_two());
const _: () = assert!(
    NTT_TABLE_BYTES == 1_572_864,
    "the tables' cap, a fixed figure"
);

// ----------------------------------------------------------------------------
// The modular arithmetic of a butterfly
// ----------------------------------------------------------------------------

/// `x * w mod p` by Shoup's quotient `w_q`, in `[0, 2p)`, for any `x` below
/// 2^64 and `w` below `p`.
#[inline]
pub(super) fn shoup_mul(x: u64, w: u64, w_q: u64, p: u64) -> u64 {
    let q = hi(wide(x) * wide(w_q));
    x.wrapping_mul(w).wrapping_sub(q.wrapping_mul(p))
}

/// Montgomery's reduction of `a * b`: `a b 2^-64 mod p` in `[0, 2p)`, for
/// `a b` below `p 2^64` (`a` below `4p` and `b` below `p`, or both below
/// `2p`).
#[inline]
pub(super) fn redc(a: u64, b: u64, pr: &Prime) -> u64 {
    let t = wide(a) * wide(b);
    let m = lo(t).wrapping_mul(pr.neg_inv);
    hi(t + wide(m) * wide(pr.p))
}

/// `x` less `m` where it is not below it.
#[inline]
pub(super) fn sub_if(x: u64, m: u64) -> u64 {
    if x >= m {
        x - m
    } else {
        x
    }
}

/// A coefficient below 2^128 modulo `p`: `hi 2^64 + lo`.
#[inline]
pub(super) fn reduce_wide(x: u128, pr: &Prime) -> u64 {
    let h = shoup_mul(hi(x), pr.r, pr.r_q, pr.p); // [0, 2p)
    let l = shoup_mul(lo(x), 1, pr.one_q, pr.p); // [0, 2p)
    sub_if(sub_if(h + l, 2 * pr.p), pr.p)
}

/// A twiddle and its Shoup quotient.
pub(super) type Twiddle = [u64; 2];

/// The scale that undoes a transform of length `n` and Montgomery's
/// `2^-64`.
pub(super) fn scale_for(n: usize, pr: &Prime) -> Twiddle {
    // a transform's length is a power of two: the compiler's table
    match pr.scales.get(n.trailing_zeros() as usize) {
        Some(&scale) if n.is_power_of_two() => scale,
        _ => scale_of(n as u64, pr.p, pr.r),
    }
}

/// The scale that undoes a transform of length `n` and Montgomery's `2^-64`
/// modulo `p`, `r` being `2^64 mod p`.
const fn scale_of(n: u64, p: u64, r: u64) -> Twiddle {
    // `powmod` reduces each product, so `n` is taken as it is
    let s = mulmod(invmod(n, p), r, p);
    [s, shoup(s, p)]
}

/// Shoup's quotient of `w` below `p`, `floor(w 2^64 / p)`, with no division:
/// Barrett's estimate `floor(w b / 2^62)` (`b` the prime's
/// [`barrett`](Prime::barrett), below `2^66`, so the product fits) is never
/// above it and at most one below, as `b` is below `2^126 / p` by less than
/// one and `w` is below `2^62` (`primes_hold`); one step raises it where the
/// remainder is not below `p`. The tables' twiddles are built with it, the
/// quotient [`shoup`]'s division gives (`ntt_tables_tests.rs` holds the two equal).
pub(super) fn shoup_quick(w: u64, pr: &Prime) -> u64 {
    let q = lo((wide(w) * pr.barrett) >> 62);
    let rest = (wide(w) << 64).wrapping_sub(wide(q) * wide(pr.p));
    q.wrapping_add(u64::from(rest >= wide(pr.p)))
}

/// The root of order `2^log` modulo `pr.p`, and its inverse: the compiler's
/// table, or past it the power.
pub(super) fn roots(pr: &Prime, log: u32) -> [u64; 2] {
    pr.roots.get(log as usize).copied().unwrap_or_else(|| {
        // `(p - 1) / 2^log`: `p` is odd and every caller's `log` is at least
        // one, so the shift drops the bit `p - 1` clears
        let root = powmod(pr.g, pr.p >> log, pr.p);
        [root, invmod(root, pr.p)]
    })
}

/// The powers `w^0, w^1, ..` of the root of order `2h` (its inverse where
/// `inverse`) in Montgomery's form, computed as they go: a level above the
/// tables' cap.
pub(super) fn running(pr: &Prime, h: usize, inverse: bool) -> impl Iterator<Item = u64> + '_ {
    let [root, inv] = roots(pr, h.trailing_zeros() + 1);
    let step = mulmod(if inverse { inv } else { root }, pr.r, pr.p);
    // `r`, one in Montgomery's form, is below `p` (a `const` assertion of the
    // field)
    std::iter::successors(Some(pr.r), move |&w| Some(sub_if(redc(w, step, pr), pr.p)))
}

/// One coefficient's value from its three residues (Garner's step): below
/// `p0 p1 p2`, in three limbs.
pub(super) fn recombine(r: [u64; 3]) -> [u64; 3] {
    let [p0, p1, p2] = PRIMES;
    let g = &GARNER;
    // y1 = (r1 - r0) p0^-1 mod p1
    let r0_1 = sub_if(r[0], p1);
    let d1 = if r[1] >= r0_1 {
        r[1] - r0_1
    } else {
        r[1] + p1 - r0_1
    };
    let y1 = sub_if(shoup_mul(d1, g.inv01, g.inv01_q, p1), p1);
    // y2 = (r2 - (r0 + p0 y1)) (p0 p1)^-1 mod p2
    let r0_2 = sub_if(sub_if(r[0], p2), p2);
    let v = sub_if(
        r0_2 + sub_if(shoup_mul(y1, g.p0_mod_p2, g.p0_mod_p2_q, p2), p2),
        p2,
    );
    let d2 = if r[2] >= v { r[2] - v } else { r[2] + p2 - v };
    let y2 = sub_if(shoup_mul(d2, g.inv012, g.inv012_q, p2), p2);
    // x = r0 + p0 y1 + p0 p1 y2
    let a = wide(r[0]) + wide(p0) * wide(y1);
    let b_lo = wide(lo(g.p0p1)) * wide(y2);
    let b_hi = wide(hi(g.p0p1)) * wide(y2);
    let s0 = wide(lo(a)) + wide(lo(b_lo));
    let s1 = wide(hi(a)) + wide(hi(b_lo)) + wide(lo(b_hi)) + (s0 >> 64);
    let s2 = wide(hi(b_hi)) + (s1 >> 64);
    [lo(s0), lo(s1), lo(s2)]
}

#[cfg(test)]
#[path = "field_tests.rs"]
mod tests;
