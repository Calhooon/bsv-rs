//! #514, the design's step L5: the divide held to four other paths on every
//! case: `num-bigint` (today's engine, the oracle the conformance corpus
//! judges); the definition itself, `a = q b + r` with `r < b`, its product
//! and sum written here in base 256 (a few KiB a side, sharing no code with
//! either engine); the same identity by residues of 61-bit primes (section
//! 3.3), linear and so read at every length; and `BigNumber`'s public
//! operations (on `Int` under the flag). The lengths: every divisor and
//! quotient to 24 limbs, and the threshold and one limb either side of every
//! constant the divide's path reads (its own two, and the multiply's, which
//! its products reach), each against quotients of one limb, around the
//! recursion's threshold, one limb either side of the divisor's length, and
//! of several blocks. The operands: random limbs, every limb all ones,
//! #378's witness shape, a power of two, and dividends built from a quotient
//! and a remainder at their ends (an exact multiple, the largest
//! remainder), which is where a quotient's estimate is wrong. Beside the
//! property: the correction's bound reached and not passed, the scratch
//! exactly the recursion's and none below the recursive threshold at any
//! depth, Newton's threshold at 16 KiB, the depth bound, the engine's own buffers,
//! every refusal an `Err`, and the sweep of section 3.5 (an ignored test,
//! run by hand in a release build).
#![cfg(test)]

use super::super::mul::{mag_mul, MUL_KARATSUBA_THRESHOLD, MUL_NTT_THRESHOLD};
use super::super::{magnitude_bytes, to_bigint, with_engine_ceiling};
use super::*;
use crate::primitives::BigNumber;

// ---------------------------------------------------------------------------
// The generator
// ---------------------------------------------------------------------------

struct Draw(u64);

impl Draw {
    /// SplitMix64.
    fn word(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn sign(&mut self) -> bool {
        self.word() & 1 == 1
    }

    /// Exactly `len` limbs of `shape`, the top one not zero.
    fn limbs(&mut self, len: usize, shape: Shape) -> Vec<Limb> {
        let mut v: Vec<Limb> = (0..len)
            .map(|i| match shape {
                Shape::Random => self.word() as Limb,
                Shape::AllOnes => Limb::MAX,
                Shape::Witness => Limb::MAX - Limb::from(i == 0),
                Shape::PowerOfTwo => 0,
                // the least normalized top over all ones: the divisor whose
                // top half says least of the whole
                Shape::LowOnes => Limb::MAX * Limb::from(i < len / 2),
            })
            .collect();
        if let Some(top) = v.last_mut() {
            match shape {
                Shape::PowerOfTwo | Shape::LowOnes => *top = 1 << (Limb::BITS - 1),
                _ => *top = (*top).max(1),
            }
        }
        v
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Shape {
    Random,
    AllOnes,
    /// #378's witness: every bit but the lowest.
    Witness,
    /// A lone top bit.
    PowerOfTwo,
    /// A lone top bit over a low half of ones.
    LowOnes,
}

const SHAPES: [Shape; 5] = [
    Shape::Random,
    Shape::AllOnes,
    Shape::Witness,
    Shape::PowerOfTwo,
    Shape::LowOnes,
];

fn value(negative: bool, mag: &[Limb]) -> Large {
    Large::from_parts(negative, mag.to_vec())
}

/// `q b + r`, by the engine's multiply and add (held by their own tests; a
/// fault there is a dividend of another value, still judged by every path).
fn dividend(q: &[Limb], b: &[Limb], r: &[Limb]) -> Vec<Limb> {
    let mut a = mag_mul(q, b).unwrap();
    a.push(0);
    add_at(&mut a, r);
    Large::from_parts(false, a).mag
}

/// `b - 1` (`b` not zero).
fn less_one(b: &[Limb]) -> Vec<Limb> {
    let mut r = b.to_vec();
    sub_at(&mut r, &[1]);
    r
}

// ---------------------------------------------------------------------------
// The plain path and the residues
// ---------------------------------------------------------------------------

/// `q b + r` in base 256, one digit of `q` at a time.
fn plain_identity(q: &[u8], b: &[u8], r: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = r.to_vec();
    out.resize(q.len() + b.len() + 1, 0);
    for (i, &digit) in q.iter().enumerate() {
        let mut carry = 0u32;
        for (at, out) in out.iter_mut().enumerate().skip(i) {
            let x = b.get(at - i).copied().unwrap_or(0);
            if carry == 0 && at - i >= b.len() {
                break;
            }
            let t = u32::from(*out) + u32::from(digit) * u32::from(x) + carry;
            *out = (t & 0xff) as u8;
            carry = t >> 8;
        }
    }
    while out.len() > 1 && out.last() == Some(&0) {
        out.pop();
    }
    out
}

fn mul_mod(x: u64, y: u64, p: u64) -> u64 {
    (u128::from(x) * u128::from(y) % u128::from(p)) as u64
}

fn pow_mod(mut x: u64, mut e: u64, p: u64) -> u64 {
    let mut out = 1;
    while e != 0 {
        if e & 1 == 1 {
            out = mul_mod(out, x, p);
        }
        x = mul_mod(x, x, p);
        e >>= 1;
    }
    out
}

/// Miller and Rabin's test at the twelve bases that decide every 64-bit
/// number.
fn is_prime(p: u64) -> bool {
    let twos = (p - 1).trailing_zeros();
    [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37]
        .iter()
        .all(|&base| {
            let mut x = pow_mod(base, (p - 1) >> twos, p);
            if x == 1 || x == p - 1 {
                return true;
            }
            (1..twos).any(|_| {
                x = mul_mod(x, x, p);
                x == p - 1
            })
        })
}

/// A prime of 61 bits.
fn prime(draw: &mut Draw) -> u64 {
    loop {
        let p = (draw.word() >> 3) | (1 << 60) | 1;
        if is_prime(p) {
            return p;
        }
    }
}

fn residue(mag: &[Limb], p: u64) -> u64 {
    mag.iter().rev().fold(0u64, |acc, &limb| {
        (((u128::from(acc) << Limb::BITS) | u128::from(limb)) % u128::from(p)) as u64
    })
}

// ---------------------------------------------------------------------------
// One case, every path
// ---------------------------------------------------------------------------

fn bytes_of(v: &Large) -> Vec<u8> {
    magnitude_bytes(v, false).unwrap()
}

fn big_number(v: &Large) -> BigNumber {
    let n = BigNumber::from_bytes_le(&bytes_of(v));
    if v.negative {
        n.neg()
    } else {
        n
    }
}

/// The plain path runs below this many bytes multiplied together.
const PLAIN_CELLS: usize = 1 << 21;

fn case(primes: &[u64], a: &Large, b: &Large) {
    let ctx = || {
        format!(
            "{}{} over {}{} limbs",
            if a.negative { "-" } else { "" },
            a.mag.len(),
            if b.negative { "-" } else { "" },
            b.mag.len()
        )
    };
    let q = div(a.clone(), b.clone()).unwrap();
    let r = rem(a.clone(), b.clone()).unwrap();
    let (x, y) = (to_bigint(a).unwrap(), to_bigint(b).unwrap());
    assert_eq!(to_bigint(&q).unwrap(), &x / &y, "quotient, {}", ctx());
    assert_eq!(to_bigint(&r).unwrap(), &x % &y, "remainder, {}", ctx());
    // under a8-numbers `BigNumber`'s divide is this engine's: these two pin
    // its wiring, `num-bigint` above and the residues below pin the answer
    assert_eq!(
        big_number(a).div(&big_number(b)),
        big_number(&q),
        "BigNumber's quotient, {}",
        ctx()
    );
    assert_eq!(
        big_number(a).mod_floor(&big_number(b)),
        big_number(&r),
        "BigNumber's remainder, {}",
        ctx()
    );
    // the signs: the quotient's the product of the two, the remainder's the
    // dividend's, zero never below zero
    assert_eq!(
        q.negative,
        a.negative != b.negative && !q.mag.is_empty(),
        "{}",
        ctx()
    );
    assert_eq!(r.negative, a.negative && !r.mag.is_empty(), "{}", ctx());
    // the definition, by residues at every length and plainly at the small
    assert_eq!(mag_cmp(&r.mag, &b.mag), Ordering::Less, "{}", ctx());
    for &p in primes {
        let whole = (u128::from(mul_mod(residue(&q.mag, p), residue(&b.mag, p), p))
            + u128::from(residue(&r.mag, p)))
            % u128::from(p);
        assert_eq!(whole as u64, residue(&a.mag, p), "modulo {p}, {}", ctx());
    }
    if q.mag.len() * b.mag.len() * LIMB_BYTES * LIMB_BYTES <= PLAIN_CELLS {
        assert_eq!(
            plain_identity(&bytes_of(&q), &bytes_of(b), &bytes_of(&r)),
            bytes_of(a),
            "plain, {}",
            ctx()
        );
    }
}

/// Every operand shape at a quotient of `m` limbs by a divisor of `n`: the
/// dividend of each shape at the length that gives it, and dividends built
/// from the quotient's and the remainder's ends. Returns the cases run.
fn every_shape(draw: &mut Draw, primes: &[u64], m: usize, n: usize) -> usize {
    let mut cases = 0;
    let mut run = |a: &[Limb], b: &[Limb], signs: (bool, bool)| {
        case(primes, &value(signs.0, a), &value(signs.1, b));
        cases += 1;
    };
    for shape in SHAPES {
        let b = draw.limbs(n, shape);
        // `m` limbs of quotient, the top one zero or not as the tops decide
        let a = draw.limbs(m + n - 1, shape);
        run(&a, &b, (draw.sign(), draw.sign()));
        let random = draw.limbs(m + n - 1, Shape::Random);
        run(&random, &b, (draw.sign(), draw.sign()));
        // the quotient and the remainder at their ends
        let q = draw.limbs(m, Shape::AllOnes);
        run(&dividend(&q, &b, &[]), &b, (draw.sign(), draw.sign()));
        let mut q = q;
        sub_at(&mut q, &[3]);
        run(
            &dividend(&q, &b, &less_one(&b)),
            &b,
            (draw.sign(), draw.sign()),
        );
    }
    cases
}

// ---------------------------------------------------------------------------
// The property at every length class
// ---------------------------------------------------------------------------

#[test]
fn every_divide_to_24_limbs_is_num_bigints_514() {
    let mut draw = Draw(0x514_0001);
    let primes = [prime(&mut draw), prime(&mut draw), prime(&mut draw)];
    let mut cases = 0;
    for n in 1..=24 {
        for m in 1..=24 {
            cases += every_shape(&mut draw, &primes, m, n);
        }
    }
    assert_eq!(cases, 24 * 24 * 20);
}

/// The quotient lengths read beside a divisor of `n` limbs.
fn quotients(n: usize) -> Vec<usize> {
    let mut all = vec![
        1,
        2,
        DIV_DC_THRESHOLD - 1,
        DIV_DC_THRESHOLD,
        DIV_DC_THRESHOLD + 1,
        n.saturating_sub(1).max(1),
        n,
        n + 1,
        2 * n + 1,
        3 * n + n / 3,
    ];
    all.sort_unstable();
    all.dedup();
    all
}

/// The property around one threshold `t`, at divisors of `t - 1`, `t` and
/// `t + 1` limbs and at twice `t` (the length whose halves are `t`).
fn around(seed: u64, t: usize) {
    let mut draw = Draw(seed);
    let primes = [prime(&mut draw), prime(&mut draw), prime(&mut draw)];
    let mut cases = 0;
    for n in [t - 1, t, t + 1, 2 * t - 1, 2 * t, 2 * t + 1] {
        for m in quotients(n) {
            cases += every_shape(&mut draw, &primes, m, n);
        }
    }
    assert!(cases >= 6 * 8 * 20, "{cases} cases around {t}");
}

#[test]
fn around_the_recursive_threshold_is_num_bigints_514() {
    around(0x514_0002, DIV_DC_THRESHOLD);
}

#[test]
fn around_the_products_karatsuba_threshold_is_num_bigints_514() {
    // a product of the recursion is of half the divisor's length
    around(0x514_0003, MUL_KARATSUBA_THRESHOLD);
    around(0x514_0004, 2 * MUL_KARATSUBA_THRESHOLD);
}

/// Where a product of the recursion reaches the length the multiply's own
/// door hands to the transform: the recursion calls the rungs below it,
/// which answer at any length.
#[test]
fn around_the_products_transform_threshold_is_num_bigints_514() {
    let mut draw = Draw(0x514_0005);
    let primes = [prime(&mut draw), prime(&mut draw), prime(&mut draw)];
    let mut cases = 0;
    for n in [
        2 * MUL_NTT_THRESHOLD - 1,
        2 * MUL_NTT_THRESHOLD,
        2 * MUL_NTT_THRESHOLD + 1,
    ] {
        for m in [1, DIV_DC_THRESHOLD, MUL_NTT_THRESHOLD, n - 1, n, n + 1] {
            cases += every_shape(&mut draw, &primes, m, n);
        }
    }
    assert_eq!(cases, 3 * 6 * 20);
}

/// Newton's threshold, where a divide leaves the file: one limb either side,
/// in the divisor and in the quotient, and the two long shapes that stay (a
/// long divisor under a short quotient, a short divisor under a long one).
#[test]
fn around_newtons_threshold_is_num_bigints_514() {
    let t = DIV_NEWTON_THRESHOLD;
    let mut draw = Draw(0x514_0006);
    let primes = [prime(&mut draw), prime(&mut draw), prime(&mut draw)];
    let mut crossed = 0;
    for n in [t - 1, t, t + 1] {
        for m in [t - 1, t, t + 1] {
            let b = draw.limbs(n, Shape::LowOnes);
            let q = draw.limbs(m, Shape::AllOnes);
            let a = dividend(&q, &b, &less_one(&b));
            crossed += usize::from(waits_for_newton(a.len(), b.len()));
            case(&primes, &value(draw.sign(), &a), &value(draw.sign(), &b));
            let a = draw.limbs(m + n - 1, Shape::Random);
            case(&primes, &value(draw.sign(), &a), &value(draw.sign(), &b));
            let (a, b) = (
                draw.limbs(m + n - 1, Shape::AllOnes),
                draw.limbs(n, Shape::AllOnes),
            );
            case(&primes, &value(draw.sign(), &a), &value(draw.sign(), &b));
        }
    }
    assert!(crossed >= 4, "{crossed} divides crossed the bridge");
    for (m, n) in [(3, 3 * t), (100, 2 * t), (3 * t, 2), (2 * t, 100)] {
        every_shape(&mut draw, &primes, m, n);
    }
}

#[test]
fn the_bridge_is_taken_where_quotient_and_divisor_both_reach_newtons_threshold_514() {
    let t = DIV_NEWTON_THRESHOLD;
    // `m + n - 1` limbs over `n`: a quotient of at most `m`
    assert!(waits_for_newton(t + t - 1, t));
    assert!(!waits_for_newton(t + t - 2, t));
    assert!(!waits_for_newton(9 * t, t - 1));
    assert!(!waits_for_newton(t - 1, t));
    assert!(waits_for_newton(9 * t, 2 * t));
}

#[test]
fn newtons_threshold_is_16_kib_on_every_limb_width_514() {
    assert_eq!(DIV_NEWTON_THRESHOLD * LIMB_BYTES, 16 * 1024);
}

/// A block below the recursive threshold is the basecase's and asks no
/// scratch at any depth, the deepest first: a recursion entered below the
/// threshold is refused at once, not after the whole tree.
#[test]
fn a_block_below_the_recursive_threshold_asks_no_scratch_at_any_depth_514() {
    for depth in (0..=DIV_DEPTH_LIMIT).rev() {
        for (m, n) in [(1, 1), (2, 3), (DIV_DC_THRESHOLD - 1, DIV_DC_THRESHOLD - 1)] {
            assert_eq!(
                divide_scratch(m, n, depth),
                Some(0),
                "{m} by {n} at {depth}"
            );
        }
    }
}

#[test]
fn every_sign_pair_truncates_toward_zero_with_the_dividends_remainder_514() {
    let mut draw = Draw(0x514_0007);
    let primes = [prime(&mut draw)];
    for (m, n) in [(1, 1), (2, 3), (DIV_DC_THRESHOLD, DIV_DC_THRESHOLD + 2)] {
        let b = draw.limbs(n, Shape::Random);
        let q = draw.limbs(m, Shape::Random);
        for r in [vec![], less_one(&b)] {
            let a = dividend(&q, &b, &r);
            for a_negative in [false, true] {
                for b_negative in [false, true] {
                    let (x, y) = (value(a_negative, &a), value(b_negative, &b));
                    case(&primes, &x, &y);
                    assert_eq!(
                        div(x.clone(), y.clone()).unwrap(),
                        value(a_negative != b_negative, &q)
                    );
                    assert_eq!(rem(x, y).unwrap(), value(a_negative, &r));
                }
            }
        }
    }
}

#[test]
fn a_dividend_below_the_divisor_is_the_remainder_and_allocates_nothing_514() {
    let mut draw = Draw(0x514_0008);
    for (short, long) in [(0, 1), (1, 2), (3, 70), (70, 70)] {
        let b = draw.limbs(long, Shape::AllOnes);
        let a = if short == long {
            less_one(&b)
        } else {
            draw.limbs(short, Shape::Random)
        };
        with_engine_ceiling(0, || {
            let (x, y) = (value(true, &a), value(false, &b));
            assert_eq!(div(x.clone(), y.clone()).unwrap(), Large::default());
            assert_eq!(rem(x.clone(), y).unwrap(), x);
        });
    }
}

/// The callers refuse a zero divisor (`OP_DIV` and `OP_MOD` in their words,
/// `BigNumber` by its documented panic); one reaching the engine is an
/// `Err`, never a panic and never an answer.
#[test]
fn a_zero_divisor_reaching_the_engine_is_an_err_514() {
    let a = value(true, &[7, 7, 7]);
    for a in [a, Large::default()] {
        assert!(div(a.clone(), Large::default()).is_err());
        assert!(rem(a, Large::default()).is_err());
    }
}

// ---------------------------------------------------------------------------
// The correction
// ---------------------------------------------------------------------------

fn corrections() -> [[u64; 3]; 2] {
    CORRECTIONS.with(|c| c.replace([[0; 3]; 2]))
}

/// The bound is the arithmetic's: the recursion's quotient is wrong by two
/// on a divisor whose top says least (a lone top bit over ones) under the
/// largest remainder, by one under none, and a digit by one the same way.
/// A bound of one fewer answers an `Err` here.
#[test]
fn the_correction_reaches_its_bound_and_never_passes_it_514() {
    let mut draw = Draw(0x514_0009);
    corrections();
    let t = DIV_DC_THRESHOLD;
    for (m, n) in [(t, 2 * t), (t, 2 * t + 3), (2 * t, 4 * t), (3 * t, 6 * t)] {
        // ones under the top `m` limbs, which are a lone top bit
        let mut b = vec![Limb::MAX; n - m];
        b.resize(n - 1, 0);
        b.push(1 << (Limb::BITS - 1));
        let mut q = draw.limbs(m, Shape::AllOnes);
        sub_at(&mut q, &[3]);
        for (r, want) in [(less_one(&b), 2), (vec![], 1)] {
            let a = dividend(&q, &b, &r);
            let (got, rest) = mag_divrem(a, b.clone()).unwrap();
            assert_eq!(value(false, &got), value(false, &q), "{m} by {n}");
            assert_eq!(value(false, &rest), value(false, &r), "{m} by {n}");
            let seen = corrections()[1];
            assert!(seen[want] >= 1, "{m} by {n}: {seen:?}, not {want}");
        }
    }
    // a digit: the divisor's third limb is what its top two do not say
    let b = [Limb::MAX, 0, 1 << (Limb::BITS - 1)];
    let q = [Limb::MAX - 3, Limb::MAX - 3];
    let (got, _) = mag_divrem(dividend(&q, &b, &less_one(&b)), b.to_vec()).unwrap();
    assert_eq!(value(false, &got), value(false, &q));
    let seen = corrections()[0];
    assert!(seen[1] >= 1 && seen[2] == 0, "{seen:?}");
}

/// A remainder below zero by `k` divisors takes `k` corrections: `limit` of
/// them are made, and one more is the engine's refusal.
#[test]
fn a_correction_past_the_bound_is_an_err_514() {
    let b: [Limb; 2] = [5, 1 << (Limb::BITS - 1)];
    let run = |k: u32, limit: u32| {
        let (mut q, mut rest) = ([9 as Limb], [0 as Limb; 4]);
        for _ in 0..k {
            sub_at(&mut rest, &b);
        }
        correct(&mut q, &mut rest, &b, k > 0, limit).map(|()| (q[0], rest))
    };
    for limit in [DIGIT_CORRECTION_LIMIT, DIV_CORRECTION_LIMIT] {
        for k in 0..=limit {
            assert_eq!(run(k, limit).unwrap(), (9 - k as Limb, [0; 4]));
        }
        assert!(run(limit + 1, limit).is_err(), "past {limit}");
    }
    assert_eq!((DIGIT_CORRECTION_LIMIT, DIV_CORRECTION_LIMIT), (1, 2));
}

// ---------------------------------------------------------------------------
// The scratch, the depth, the buffers, the refusals
// ---------------------------------------------------------------------------

/// The operands as the recursion takes them: the divisor's top bit set, the
/// dividend's top limbs below it.
fn normalized(draw: &mut Draw, m: usize, n: usize) -> (Vec<Limb>, Vec<Limb>) {
    let mut b = draw.limbs(n, Shape::Random);
    b[n - 1] |= 1 << (Limb::BITS - 1);
    let mut a = draw.limbs(m + n, Shape::Random);
    a[m + n - 1] = b[n - 1] - 1;
    (a, b)
}

#[test]
fn the_recursion_is_the_basecase_and_uses_exactly_its_scratch_514() {
    let mut draw = Draw(0x514_000a);
    let t = DIV_DC_THRESHOLD;
    for (m, n) in [
        (t, t),
        (t, 2 * t),
        (2 * t + 1, 2 * t),
        (5 * t, 5 * t + 1),
        (9 * t + 2, 4 * t),
        (t + 1, 11 * t),
    ] {
        let (a, b) = normalized(&mut draw, m, n);
        let (mut want, mut left) = (vec![0; m], a.clone());
        divide_basecase(&mut want, &mut left, &b).unwrap();
        let need = div_scratch(m, n).unwrap();
        assert!(need >= n, "{m} by {n} recurses");
        // a scratch of exactly the computed length, its limbs dirty
        let (mut q, mut rest) = (vec![0x5a; m], a.clone());
        divide_blocks(&mut q, &mut rest, &b, &mut vec![0x5a; need]).unwrap();
        assert_eq!((&q, &rest), (&want, &left), "{m} by {n}");
        let mut rest = a.clone();
        assert!(
            divide_blocks(&mut q, &mut rest, &b, &mut vec![0; need - 1]).is_err(),
            "{m} by {n}: one limb short of the scratch is an Err"
        );
        // past the depth bound a block is the basecase's, with no scratch
        if m <= n {
            assert_eq!(divide_scratch(m, n, DIV_DEPTH_LIMIT), Some(0));
            let mut rest = a.clone();
            divide(&mut q, &mut rest, &b, &mut [], DIV_DEPTH_LIMIT).unwrap();
            assert_eq!((&q, &rest), (&want, &left), "{m} by {n} past the depth");
        }
    }
}

/// The engine's own buffers past the operands (a limb of the dividend, the
/// quotient, the scratch) at each length class, as a multiple of the
/// operands' limbs: read beside `STEP_PEAK_DIV` (12), which charges the
/// decode (one more) and the result's encoding (at most one) besides.
#[test]
fn the_divides_buffers_hold_at_most_twice_the_operands_514() {
    let mut worst = (0f64, 0, 0);
    let mut classes = 0;
    let mut n = 1;
    while n <= 2 * DIV_NEWTON_THRESHOLD {
        for n in [n.max(2) - 1, n, n + 1] {
            for m in quotients(n) {
                let limbs = m + n - 1 + n;
                let held = 1 + m + div_scratch(m, n).unwrap();
                let multiple = held as f64 / limbs as f64;
                if n > 8 && multiple > worst.0 {
                    worst = (multiple, m, n);
                }
                classes += 1;
            }
        }
        n *= 2;
    }
    eprintln!("the divide's buffers: at most {worst:?} over {classes} classes");
    assert!(classes > 200, "{classes} classes");
    assert!(worst.0 <= 2.0, "{worst:?}");
}

#[test]
fn every_divide_reservation_refused_is_an_err_514() {
    let mut draw = Draw(0x514_000b);
    let t = DIV_DC_THRESHOLD;
    for (m, n) in [(2, 1), (3, 2), (t, t + 1), (3 * t, 2 * t)] {
        // exact buffers, so the dividend's extra limb is asked for
        let a = value(false, &draw.limbs(m + n, Shape::Random));
        let b = value(true, &draw.limbs(n, Shape::Random));
        with_engine_ceiling(0, || {
            assert!(div(a.clone(), b.clone()).is_err(), "{m} by {n}");
            assert!(rem(a.clone(), b.clone()).is_err(), "{m} by {n}");
        });
    }
    // the dividend's and the quotient's buffers granted, the scratch refused
    let (m, n) = (t, 8 * t);
    // a top limb of all ones: the quotient is of `m` limbs whatever the rest
    let a = value(false, &draw.limbs(m + n - 1, Shape::AllOnes));
    let b = value(false, &draw.limbs(n, Shape::Random));
    let need = div_scratch(m, n).unwrap();
    assert!(need > m, "the scratch is the larger");
    let spare = |v: &Large| {
        let mut mag = Vec::with_capacity(v.mag.len() + 1);
        mag.extend_from_slice(&v.mag);
        Large::from_parts(false, mag)
    };
    with_engine_ceiling(m * LIMB_BYTES, || {
        assert!(div(spare(&a), b.clone()).is_err(), "the scratch refused");
    });
    with_engine_ceiling((m - 1) * LIMB_BYTES, || {
        assert!(div(spare(&a), b.clone()).is_err(), "the quotient refused");
    });
    with_engine_ceiling(need * LIMB_BYTES, || {
        assert!(div(spare(&a), b.clone()).is_ok(), "each granted");
    });
    // past Newton's threshold the bridge's refusal is an `Err` too
    let t = DIV_NEWTON_THRESHOLD;
    let a = value(false, &draw.limbs(2 * t, Shape::Random));
    let b = value(false, &draw.limbs(t, Shape::Random));
    with_engine_ceiling(0, || {
        assert!(div(a.clone(), b.clone()).is_err());
        assert!(rem(a.clone(), b.clone()).is_err());
    });
}

// ---------------------------------------------------------------------------
// The sweep of section 3.5 (run by hand in a release build)
// ---------------------------------------------------------------------------

/// A timing of `reps` runs, in nanoseconds a run.
fn per_run(time: std::time::Duration, reps: usize) -> f64 {
    time.as_nanos() as f64 / reps as f64
}

/// One level of the recursion at a quotient of the divisor's length, its two
/// divisions the basecase.
fn one_level(q: &mut [Limb], a: &mut [Limb], b: &[Limb], scratch: &mut [Limb]) {
    let n = b.len();
    let k = n / 2;
    let depth = DIV_DEPTH_LIMIT - 1;
    let (q0, q1) = q.split_at_mut(k);
    divide_by_top(depth, scratch, q1, &mut a[k..], b).unwrap();
    divide_by_top(depth, scratch, q0, &mut a[..n + k], b).unwrap();
}

/// The sweep: one level of the recursion against the basecase, then the
/// whole divide against `num-bigint`, two attempts; the record is
/// `docs/a8/sweep-514-l5.md`. Run with
/// `cargo test --release --lib --features "full,a8-numbers" sweep_514_l5 -- --ignored --nocapture`.
#[test]
#[ignore = "a timing, run by hand in a release build"]
fn sweep_514_l5() {
    use crate::util::growth_tests::least_time_ratio;
    let mut draw = Draw(0x40);
    for attempt in 1..=2 {
        println!("attempt {attempt}");
        for n in (16..=128).step_by(8) {
            let (a, b) = normalized(&mut draw, n, n);
            let (mut q, mut work) = (vec![0; n], a.clone());
            let mut scratch = vec![0; 8 * n];
            let reps = 200_000 / (n * n) + 20;
            // The basecase and one level timed in turn, the least of seven
            // of each (`least_time_ratio`); the ratio printed is the
            // basecase's time over the level's.
            let (mut wq, mut ws) = (q.clone(), work.clone());
            let (base, level, _) = least_time_ratio(
                7,
                || {
                    (0..reps).for_each(|_| {
                        work.copy_from_slice(&a);
                        divide_basecase(&mut q, &mut work, &b).unwrap();
                    });
                },
                || {
                    (0..reps).for_each(|_| {
                        ws.copy_from_slice(&a);
                        one_level(&mut wq, &mut ws, &b, &mut scratch);
                    });
                },
            );
            let (base, level) = (per_run(base, reps), per_run(level, reps));
            println!(
                "level n={n:3} basecase {base:9.0} recursive {level:9.0} ratio {:.3}",
                base / level
            );
        }
        for n in [2usize, 4, 8, 16, 32, 64, 128, 256, 512, 1024, 2048, 4096] {
            let mut row = format!("ladder n={n:4}");
            for m in [n, 4 * n, n / 4] {
                if m == 0 {
                    continue;
                }
                let a = draw.limbs(m + n, Shape::Random);
                let b = draw.limbs(n, Shape::Random);
                let (x, y) = (
                    to_bigint(&value(false, &a)).unwrap(),
                    to_bigint(&value(false, &b)).unwrap(),
                );
                let reps = 200_000 / (m * n) + 1;
                // This engine and `num-bigint` timed in turn, the least of
                // seven of each (`least_time_ratio`).
                let (ours, theirs, _) = least_time_ratio(
                    7,
                    || {
                        (0..reps).for_each(|_| {
                            std::hint::black_box(mag_divrem(a.clone(), b.clone()).unwrap());
                        });
                    },
                    || {
                        (0..reps).for_each(|_| {
                            std::hint::black_box(&x / &y);
                        });
                    },
                );
                let (ours, theirs) = (per_run(ours, reps), per_run(theirs, reps));
                row += &format!(" | quotient {m:5}: {ours:10.0} ns, {:.3}", theirs / ours);
            }
            println!("{row}");
        }
    }
}
