//! #514, the design's step L2: the multiply below the transform held to
//! three other paths on every case: `num-bigint` (today's engine, the
//! oracle the conformance corpus judges), a product written here in its
//! plainest form (base-256 schoolbook over little-endian bytes, sharing no
//! code with either engine; up to a few KiB), and `BigNumber`'s public
//! multiply (on `Int`). The lengths: every limb count to 80
//! for products and squares, and at EVERY threshold of the file
//! (`MUL_KARATSUBA_THRESHOLD`, `SQR_KARATSUBA_THRESHOLD`,
//! `MUL_NTT_THRESHOLD`, and the unbalanced form's edge where the shorter
//! operand is half the longer) the threshold and one limb either side,
//! balanced and unbalanced, the squares among them. The operands: random
//! limbs, every limb all ones, #378's witness shape (all ones but the
//! lowest bit), a power of two, and one operand all ones beside a random
//! one. Each threshold's reach is counted with a floor. Beside the
//! property: each rung against the basecase directly, the scratch
//! reserved exactly as the recursion uses it (one limb short an `Err`, for
//! a product and a square alike, at lengths written from the thresholds so
//! both limb widths reach every rung), the scratch's figure against lengths
//! written out by hand, the depth bound one level under it, the engine's
//! own buffers at each length class (the peak the rungs add), every
//! reservation refused under an allocator ceiling or by a count of grants
//! an `Err`, and the sweep of section 3.5 (an ignored test, run by hand in
//! a release build).
#![cfg(test)]

use super::super::{magnitude_bytes, to_bigint, with_engine_ceiling, with_engine_grants};
use super::*;
use crate::primitives::BigNumber;

// ---------------------------------------------------------------------------
// The plain product: base-256 schoolbook over little-endian bytes
// ---------------------------------------------------------------------------

fn plain_mul(a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut out = vec![0u32; a.len() + b.len() + 1];
    for (i, &x) in a.iter().enumerate() {
        let mut carry = 0u32;
        for (j, &y) in b.iter().enumerate() {
            let t = out[i + j] + u32::from(x) * u32::from(y) + carry;
            out[i + j] = t & 0xff;
            carry = t >> 8;
        }
        let mut k = i + b.len();
        while carry != 0 {
            let t = out[k] + carry;
            out[k] = t & 0xff;
            carry = t >> 8;
            k += 1;
        }
    }
    let mut bytes: Vec<u8> = out.into_iter().map(|v| v as u8).collect();
    while bytes.last() == Some(&0) {
        bytes.pop();
    }
    bytes
}

// ---------------------------------------------------------------------------
// The generator
// ---------------------------------------------------------------------------

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn limb(&mut self) -> Limb {
        self.next() as Limb
    }
}

/// The operand kinds.
#[derive(Clone, Copy, Debug)]
enum Kind {
    Random,
    AllOnes,
    /// #378's witness shape: every bit but the lowest.
    Witness,
    /// A lone top bit.
    PowerOfTwo,
}

const KINDS: [Kind; 4] = [Kind::Random, Kind::AllOnes, Kind::Witness, Kind::PowerOfTwo];

/// A magnitude of exactly `len` limbs (its top limb nonzero) of `kind`.
fn limbs(rng: &mut Rng, len: usize, kind: Kind) -> Vec<Limb> {
    let mut v: Vec<Limb> = match kind {
        Kind::Random => (0..len).map(|_| rng.limb()).collect(),
        Kind::AllOnes => vec![Limb::MAX; len],
        Kind::Witness => {
            let mut v = vec![Limb::MAX; len];
            if let Some(low) = v.first_mut() {
                *low = Limb::MAX - 1;
            }
            v
        }
        Kind::PowerOfTwo => {
            let mut v = vec![0; len];
            if let Some(top) = v.last_mut() {
                *top = 1 << (Limb::BITS - 1);
            }
            v
        }
    };
    if v.last() == Some(&0) {
        if let Some(top) = v.last_mut() {
            *top = 1;
        }
    }
    v
}

fn value(negative: bool, mag: &[Limb]) -> Large {
    Large::from_parts(negative, mag.to_vec())
}

fn bytes_of(mag: &[Limb]) -> Vec<u8> {
    magnitude_bytes(Operand::Large(&value(false, mag)), false).unwrap()
}

fn bn(v: &Large) -> BigNumber {
    let bytes = magnitude_bytes(Operand::Large(v), false).unwrap();
    let n = BigNumber::from_bytes_le(&bytes);
    if v.negative {
        n.neg()
    } else {
        n
    }
}

/// The plain product is run below this many bytes of operands multiplied
/// together (a few KiB a side).
const PLAIN_CELLS: usize = 1 << 22;

/// One case: `a * b` through the engine, `num-bigint`, `BigNumber` and,
/// where small enough, the plain product; and the square of `a` the same.
fn case(a: &Large, b: &Large) {
    let ctx = || format!("{} x {} limbs", a.mag.len(), b.mag.len());
    let product = mul(a, b).unwrap();
    let want = to_bigint(a).unwrap() * to_bigint(b).unwrap();
    assert_eq!(to_bigint(&product).unwrap(), want, "num-bigint {}", ctx());
    let by_bn = bn(a).mul(&bn(b));
    assert_eq!(by_bn, bn(&product), "BigNumber {}", ctx());
    let (ab, bb) = (bytes_of(&a.mag), bytes_of(&b.mag));
    if ab.len() * bb.len() <= PLAIN_CELLS {
        assert_eq!(
            magnitude_bytes(Operand::Large(&product), false).unwrap(),
            plain_mul(&ab, &bb),
            "plain {}",
            ctx()
        );
        assert_eq!(
            is_negative(&product),
            a.negative != b.negative && !product.mag.is_empty()
        );
    }
}

/// The square of `a`, by `mul` of two equal values (the square's path).
fn square_case(a: &Large) {
    let ctx = || format!("square of {} limbs", a.mag.len());
    let product = mul(a, a).unwrap();
    let big = to_bigint(a).unwrap();
    assert_eq!(
        to_bigint(&product).unwrap(),
        &big * &big,
        "num-bigint {}",
        ctx()
    );
    assert!(!product.negative, "{}", ctx());
    let ab = bytes_of(&a.mag);
    if ab.len() * ab.len() <= PLAIN_CELLS {
        assert_eq!(
            magnitude_bytes(Operand::Large(&product), false).unwrap(),
            plain_mul(&ab, &ab),
            "plain {}",
            ctx()
        );
    }
}

fn is_negative(v: &Large) -> bool {
    v.negative
}

// ---------------------------------------------------------------------------
// The property at every threshold
// ---------------------------------------------------------------------------

/// Every threshold of the file, with its name.
fn thresholds() -> Vec<(&'static str, usize)> {
    vec![
        ("MUL_KARATSUBA_THRESHOLD", MUL_KARATSUBA_THRESHOLD),
        ("SQR_KARATSUBA_THRESHOLD", SQR_KARATSUBA_THRESHOLD),
        ("MUL_NTT_THRESHOLD", MUL_NTT_THRESHOLD),
        ("SQR_NTT_THRESHOLD", SQR_NTT_THRESHOLD),
    ]
}

/// The threshold and one limb either side.
fn around(t: usize) -> [usize; 3] {
    [t - 1, t, t + 1]
}

#[test]
fn every_product_and_square_to_80_limbs_is_num_bigints_514() {
    let mut rng = Rng(0x2545_f491_4f6c_dd1d);
    for n in 1..=80usize {
        for k in 1..=n {
            for kind in KINDS {
                if !matches!(kind, Kind::Random) && k % 7 != 0 && k != n {
                    continue;
                }
                let a = value(rng.next() & 1 == 1, &limbs(&mut rng, n, kind));
                let b = value(rng.next() & 1 == 1, &limbs(&mut rng, k, Kind::Random));
                case(&a, &b);
            }
        }
        for kind in KINDS {
            square_case(&value(false, &limbs(&mut rng, n, kind)));
        }
    }
}

#[test]
fn every_threshold_and_one_limb_either_side_is_num_bigints_514() {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let mut reach = std::collections::BTreeMap::<&str, usize>::new();
    for (name, t) in thresholds() {
        for short in around(t) {
            // balanced: the other operand of the same length and one limb
            // either side; unbalanced: half the longer, one limb either side
            // (the unbalanced form's edge), and past three times with a
            // remainder block
            let longs = [
                short,
                short + 1,
                2 * short - 1,
                2 * short,
                2 * short + 1,
                3 * short + short / 3,
            ];
            for long in longs {
                for kind in KINDS {
                    let a = value(rng.next() & 1 == 1, &limbs(&mut rng, long, kind));
                    let b = value(rng.next() & 1 == 1, &limbs(&mut rng, short, kind));
                    case(&a, &b);
                    // one operand all ones beside a random one
                    let r = value(false, &limbs(&mut rng, short, Kind::Random));
                    case(&a, &r);
                    *reach.entry(name).or_default() += 2;
                }
            }
            for kind in KINDS {
                square_case(&value(false, &limbs(&mut rng, short, kind)));
                *reach.entry(name).or_default() += 1;
            }
        }
    }
    for (name, _) in thresholds() {
        let n = reach.get(name).copied().unwrap_or(0);
        assert!(n >= 150, "{name} reached {n} times");
    }
}

/// The unbalanced form's own edge, where the shorter operand is half the
/// longer (the split's bound): each side of it, around every threshold.
#[test]
fn the_unbalanced_edge_is_num_bigints_514() {
    let mut rng = Rng(0x0123_4567_89ab_cdef);
    for t in [
        MUL_KARATSUBA_THRESHOLD,
        MUL_KARATSUBA_THRESHOLD + 5,
        MUL_NTT_THRESHOLD / 2,
        MUL_NTT_THRESHOLD - 1,
    ] {
        for long in [2 * t - 2, 2 * t - 1, 2 * t, 2 * t + 1] {
            for kind in KINDS {
                let a = value(true, &limbs(&mut rng, long, kind));
                let b = value(false, &limbs(&mut rng, t, kind));
                case(&a, &b);
                case(&b, &a);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Each rung against the basecase, the scratch, the buffers
// ---------------------------------------------------------------------------

/// The basecase product of two magnitudes, the reference for the rungs.
fn basecase(a: &[Limb], b: &[Limb]) -> Vec<Limb> {
    let mut out = vec![0; a.len() + b.len()];
    let (a, b) = if a.len() >= b.len() { (a, b) } else { (b, a) };
    mul_basecase(&mut out, a, b);
    out
}

#[test]
fn each_rung_is_the_basecase_and_uses_exactly_its_scratch_514() {
    let mut rng = Rng(0xfeed_face_dead_beef);
    // the lengths are written from the thresholds, so each limb width
    // reaches the same rungs: Karatsuba at its threshold and one limb past
    // it, the unbalanced form at its edge and with a remainder block, a
    // basecase product, the square's threshold (as an operand's own length
    // and under a remainder block), and the longest lengths under the
    // transform's
    let (t, s, top) = (
        MUL_KARATSUBA_THRESHOLD,
        SQR_KARATSUBA_THRESHOLD,
        MUL_NTT_THRESHOLD - 1,
    );
    let mut split_products = 0;
    let mut split_squares = 0;
    for (n, k) in [
        (t, t),
        (t + 1, t),
        (2 * t - 1, t),
        (2 * t, t),
        (2 * t + 1, t + 1),
        (3 * t - 8, t - 6),
        (s, t),
        (2 * s + s / 2, s),
        (top, top),
        (top, 5 * t + 20),
        (top + top / 3, top),
    ] {
        split_products += usize::from(mul_scratch(n, k, 0).unwrap() > 0);
        split_squares += usize::from(sqr_scratch(n, 0).unwrap() > 0);
        for kind in KINDS {
            let a = limbs(&mut rng, n, kind);
            let b = limbs(&mut rng, k, kind);
            let want = basecase(&a, &b);
            let need = mul_scratch(n, k, 0).unwrap();
            let mut out = vec![Limb::MAX; n + k];
            // a scratch of exactly the computed length, its limbs dirty
            let mut scratch = vec![0x5a as Limb; need];
            mul_slices(&mut out, &a, &b, &mut scratch, 0).unwrap();
            assert_eq!(out, want, "{n} x {k} {kind:?}");
            if need > 0 {
                let mut short = vec![0 as Limb; need - 1];
                let mut out = vec![0; n + k];
                assert!(
                    mul_slices(&mut out, &a, &b, &mut short, 0).is_err(),
                    "{n} x {k}: one limb short of the scratch is an Err"
                );
            }
            // the square of `a`
            let want = basecase(&a, &a);
            let need = sqr_scratch(n, 0).unwrap();
            let mut out = vec![Limb::MAX; 2 * n];
            let mut scratch = vec![0x5a as Limb; need];
            sqr_slices(&mut out, &a, &mut scratch, 0).unwrap();
            assert_eq!(out, want, "square of {n} {kind:?}");
            if need > 0 {
                let mut short = vec![0 as Limb; need - 1];
                let mut out = vec![0; 2 * n];
                assert!(
                    sqr_slices(&mut out, &a, &mut short, 0).is_err(),
                    "square of {n}: one limb short of the scratch is an Err"
                );
            }
            let mut out = vec![Limb::MAX; 2 * n];
            sqr_basecase(&mut out, &a);
            assert_eq!(out, want, "basecase square of {n} {kind:?}");
        }
    }
    // ten of the eleven products and nine of the eleven squares split
    assert_eq!(
        (split_products, split_squares),
        (10, 9),
        "the lengths that reach a rung above the basecase"
    );
}

/// The scratch's figure against lengths written out by hand, not through
/// the function: a product or a square under its threshold asks nothing;
/// one split of `n` limbs asks `4 * ceil(n / 2) + 1` (the two differences
/// and the middle's `2m + 1`, the middle product's `2m`); two splits ask
/// the two levels' sum; the unbalanced form asks one block's product (twice
/// the shorter operand) beside a block's own scratch.
#[test]
fn the_scratch_is_the_recursions_own_length_at_one_and_two_splits_514() {
    let (t, s) = (MUL_KARATSUBA_THRESHOLD, SQR_KARATSUBA_THRESHOLD);
    let one_split = |n: usize| 4 * n.div_ceil(2) + 1;
    assert_eq!(mul_scratch(t - 1, t - 1, 0), Some(0));
    assert_eq!(mul_scratch(8 * t, t - 1, 0), Some(0));
    assert_eq!(mul_scratch(t, t, 0), Some(one_split(t)));
    assert_eq!(mul_scratch(t + 1, t, 0), Some(one_split(t + 1)));
    assert_eq!(mul_scratch(t, t + 1, 0), Some(one_split(t + 1)));
    assert_eq!(
        mul_scratch(2 * t, 2 * t, 0),
        Some(one_split(2 * t) + one_split(t))
    );
    assert_eq!(mul_scratch(2 * t, t, 0), Some(2 * t + one_split(t)));
    assert_eq!(mul_scratch(5 * t + 3, t, 0), Some(2 * t + one_split(t)));
    assert_eq!(sqr_scratch(s - 1, 0), Some(0));
    assert_eq!(sqr_scratch(s, 0), Some(one_split(s)));
    assert_eq!(sqr_scratch(2 * s, 0), Some(one_split(2 * s) + one_split(s)));
}

/// The unbalanced form's figure is a full block's scratch beside the
/// block's product, whatever the longer operand's length: where the longer
/// holds more blocks than a block holds limbs, and one level under the
/// depth bound, where a last block of a splitting length is the basecase's.
#[test]
fn the_unbalanced_scratch_is_a_full_blocks_at_any_length_and_depth_514() {
    let t = MUL_KARATSUBA_THRESHOLD;
    let full = 4 * t.div_ceil(2) + 1;
    assert_eq!(mul_scratch(t, t, 0), Some(full));
    assert_eq!(mul_scratch(t * (t + 2), t, 0), Some(2 * t + full));
    let last = MUL_DEPTH_LIMIT - 1;
    assert_eq!(mul_scratch(3 * t + 2, t + 1, last), Some(2 * (t + 1)));
}

/// The depth bound: a product forced past it falls to the basecase and is
/// still right.
#[test]
fn a_product_past_the_depth_bound_is_the_basecase_514() {
    let mut rng = Rng(7);
    let a = limbs(&mut rng, 300, Kind::Random);
    let b = limbs(&mut rng, 200, Kind::AllOnes);
    assert_eq!(mul_scratch(300, 200, MUL_DEPTH_LIMIT), Some(0));
    let mut out = vec![0; 500];
    mul_slices(&mut out, &a, &b, &mut [], MUL_DEPTH_LIMIT).unwrap();
    assert_eq!(out, basecase(&a, &b));
    let mut out = vec![0; 600];
    sqr_slices(&mut out, &a, &mut [], MUL_DEPTH_LIMIT).unwrap();
    assert_eq!(out, basecase(&a, &a));
}

/// One level under the depth bound a rung splits once and its products are
/// the basecase's, whatever their lengths: the scratch is that one split's
/// alone (written out by hand), the rung is right with exactly that much,
/// and a level that handed its own depth down would split again and find no
/// room.
#[test]
fn one_level_under_the_depth_bound_splits_once_514() {
    let mut rng = Rng(9);
    let (t, s) = (MUL_KARATSUBA_THRESHOLD, SQR_KARATSUBA_THRESHOLD);
    let last = MUL_DEPTH_LIMIT - 1;
    // Karatsuba: the split's own room, nothing for the three products
    let (a, b) = (
        limbs(&mut rng, 2 * t, Kind::Random),
        limbs(&mut rng, 2 * t, Kind::AllOnes),
    );
    let need = 4 * t + 1;
    assert_eq!(mul_scratch(2 * t, 2 * t, last), Some(need));
    let mut out = vec![Limb::MAX; 4 * t];
    mul_slices(&mut out, &a, &b, &mut vec![0x5a; need], last).unwrap();
    assert_eq!(out, basecase(&a, &b));
    // the unbalanced form: one block's product, nothing for the block's own
    let long = limbs(&mut rng, 4 * t, Kind::Random);
    let need = 4 * t;
    assert_eq!(mul_scratch(4 * t, 2 * t, last), Some(need));
    let mut out = vec![Limb::MAX; 6 * t];
    mul_slices(&mut out, &long, &b, &mut vec![0x5a; need], last).unwrap();
    assert_eq!(out, basecase(&long, &b));
    // the square: the split's own room, nothing for the three half squares
    let a = limbs(&mut rng, 2 * s, Kind::Random);
    let need = 4 * s + 1;
    assert_eq!(sqr_scratch(2 * s, last), Some(need));
    let mut out = vec![Limb::MAX; 4 * s];
    sqr_slices(&mut out, &a, &mut vec![0x5a; need], last).unwrap();
    assert_eq!(out, basecase(&a, &a));
}

/// The engine's own buffers (the product and the scratch) as a multiple of
/// the operands' limbs, at each length class of the rungs: the peak this
/// step adds past the operands, held here under 6, the default build's
/// `STEP_PEAK_MUL` before #1520 (5 since, to which the integration test
/// holds the step's whole peak). The worst reading is printed.
#[test]
fn the_rungs_buffers_stay_under_step_peak_mul_514() {
    let mut worst: f64 = 0.0;
    let mut classes = 0;
    let mut short = 1usize;
    while short < MUL_NTT_THRESHOLD {
        for s in [short.saturating_sub(1).max(1), short, short + 1] {
            for long in [s, s + 1, 2 * s - 1, 2 * s, 2 * s + 1, 64 * s] {
                let held = long + s + mul_scratch(long, s, 0).unwrap();
                let multiple = held as f64 / (long + s) as f64;
                worst = worst.max(multiple);
                classes += 1;
            }
            let held = 2 * s + sqr_scratch(s, 0).unwrap();
            worst = worst.max(held as f64 / s as f64);
            classes += 1;
        }
        short *= 2;
    }
    for s in around(MUL_NTT_THRESHOLD - 1) {
        let held = 2 * s + mul_scratch(s, s, 0).unwrap();
        worst = worst.max(held as f64 / (2 * s) as f64);
        // a square's multiple is of its one operand
        let held = 2 * s + sqr_scratch(s, 0).unwrap();
        worst = worst.max(held as f64 / s as f64);
    }
    assert!(classes > 100, "{classes} classes");
    assert!(worst <= 6.0, "the rungs hold {worst:.2} times the operands");
    eprintln!("the rungs' buffers: at most {worst:.2} times the operands over {classes} classes");
}

// ---------------------------------------------------------------------------
// Refusals
// ---------------------------------------------------------------------------

/// A product and a square ask the allocator once for the product and, from
/// the rungs that split, once for the scratch, and nothing else: each of
/// the two refused by count is an `Err`, whichever of the two buffers is the
/// larger (a ceiling reaches the scratch only where it is the larger one),
/// and with both granted the answer is `num-bigint`'s.
#[test]
fn a_multiply_asks_for_its_product_and_its_scratch_alone_514() {
    let mut rng = Rng(17);
    let (t, s) = (MUL_KARATSUBA_THRESHOLD, SQR_KARATSUBA_THRESHOLD);
    // (the longer, the shorter, the reservations): the basecase asks for the
    // product alone; Karatsuba's scratch is longer than its product, the
    // unbalanced form's shorter where the longer operand is many blocks
    for (n, k, asked) in [
        (t - 1, t - 1, 1),
        (2 * t, 2 * t, 2),
        (40 * t, t, 2),
        (3 * t + 5, t + 2, 2),
    ] {
        let a = value(false, &limbs(&mut rng, n, Kind::Random));
        let b = value(true, &limbs(&mut rng, k, Kind::Random));
        let want = to_bigint(&a).unwrap() * to_bigint(&b).unwrap();
        for grants in 0..asked {
            let refused = with_engine_grants(grants, || mul(&a, &b));
            assert!(refused.is_err(), "{n} x {k} with {grants} grants");
        }
        let product = with_engine_grants(asked, || mul(&a, &b));
        let product = product.unwrap_or_else(|e| panic!("{n} x {k} asked again: {e:?}"));
        assert_eq!(to_bigint(&product).unwrap(), want, "{n} x {k}");
    }
    for (n, asked) in [(s - 1, 1), (s, 2), (2 * s + 1, 2)] {
        let a = value(true, &limbs(&mut rng, n, Kind::Random));
        let big = to_bigint(&a).unwrap();
        for grants in 0..asked {
            let refused = with_engine_grants(grants, || mul(&a, &a));
            assert!(refused.is_err(), "square of {n} with {grants} grants");
        }
        let square = with_engine_grants(asked, || mul(&a, &a));
        let square = square.unwrap_or_else(|e| panic!("square of {n} asked again: {e:?}"));
        assert_eq!(to_bigint(&square).unwrap(), &big * &big, "square of {n}");
    }
}

#[test]
fn every_multiply_reservation_refused_is_an_err_514() {
    let mut rng = Rng(11);
    for (n, k) in [(3, 2), (30, 30), (100, 40), (200, 200)] {
        let a = value(false, &limbs(&mut rng, n, Kind::Random));
        let b = value(true, &limbs(&mut rng, k, Kind::Random));
        with_engine_ceiling(0, || {
            assert!(mul(&a, &b).is_err(), "{n} x {k}");
            assert!(mul(&a, &a).is_err(), "square of {n}");
        });
        // the product's buffer granted, the scratch refused
        let product_bytes = (n + k) * LIMB_BYTES;
        if mul_scratch(n, k, 0).unwrap() > n + k {
            with_engine_ceiling(product_bytes, || {
                assert!(mul(&a, &b).is_err(), "scratch of {n} x {k}");
            });
        }
    }
    // a zero operand asks for nothing
    let a = value(false, &limbs(&mut rng, 40, Kind::AllOnes));
    with_engine_ceiling(0, || {
        assert_eq!(mul(&a, &Large::default()).unwrap(), Large::default());
    });
}

// ---------------------------------------------------------------------------
// The sweep of section 3.5 (run by hand in a release build)
// ---------------------------------------------------------------------------

/// The least of `rounds` timings of `f`, in nanoseconds.
fn least(rounds: usize, mut f: impl FnMut()) -> u128 {
    (0..rounds)
        .map(|_| {
            let start = std::time::Instant::now();
            f();
            start.elapsed().as_nanos()
        })
        .min()
        .unwrap_or(0)
}

/// The sweep: each rung timed against the one below it at lengths from
/// below to above the threshold, two attempts; the record is
/// `docs/a8/sweep-514-l2.md`. Run with
/// `cargo test --release --lib --features full sweep_514_l2 -- --ignored --nocapture`.
#[test]
#[ignore = "a timing, run by hand in a release build"]
fn sweep_514_l2() {
    let mut rng = Rng(0x40);
    for attempt in 1..=2 {
        println!("attempt {attempt}");
        // basecase against one Karatsuba level (its products the basecase)
        for n in (8..=96).step_by(4) {
            let a = limbs(&mut rng, n, Kind::Random);
            let b = limbs(&mut rng, n, Kind::Random);
            let reps = 20_000 / n;
            let mut out = vec![0; 2 * n];
            let base = least(7, || {
                for _ in 0..reps {
                    mul_basecase(&mut out, &a, &b);
                }
            });
            let mut scratch = vec![0; 4 * n.div_ceil(2) + 1];
            let kara = least(7, || {
                for _ in 0..reps {
                    mul_karatsuba(&mut scratch, MUL_DEPTH_LIMIT - 1, &a, &b, &mut out).unwrap();
                }
            });
            let sq_base = least(7, || {
                for _ in 0..reps {
                    sqr_basecase(&mut out, &a);
                }
            });
            // one Karatsuba level of the square, its half squares the basecase
            let sq_kara_forced = least(7, || {
                for _ in 0..reps {
                    sqr_one_level(&mut out, &a, &mut scratch);
                }
            });
            println!(
                "mul n={n:3} basecase {:9} karatsuba {:9} ratio {:.3} | sqr basecase {:9} karatsuba {:9} ratio {:.3}",
                base / reps as u128,
                kara / reps as u128,
                base as f64 / kara as f64,
                sq_base / reps as u128,
                sq_kara_forced / reps as u128,
                sq_base as f64 / sq_kara_forced as f64
            );
        }
        // the whole ladder against num-bigint (its Karatsuba to 256 limbs,
        // its Toom-3 past them) up to the transform's threshold
        for n in [64usize, 128, 192, 256, 320, 384, 448, 512, 640, 768, 1024] {
            let a = limbs(&mut rng, n, Kind::Random);
            let b = limbs(&mut rng, n, Kind::Random);
            let (big_a, big_b) = (
                to_bigint(&value(false, &a)).unwrap(),
                to_bigint(&value(false, &b)).unwrap(),
            );
            let reps = (200_000 / (n * n)).max(3);
            let ours = least(7, || {
                for _ in 0..reps {
                    std::hint::black_box(mag_mul(&a, &b).unwrap());
                }
            });
            let theirs = least(7, || {
                for _ in 0..reps {
                    std::hint::black_box(&big_a * &big_b);
                }
            });
            let ours_sq = least(7, || {
                for _ in 0..reps {
                    std::hint::black_box(mag_sqr(&a).unwrap());
                }
            });
            let theirs_sq = least(7, || {
                for _ in 0..reps {
                    std::hint::black_box(&big_a * &big_a);
                }
            });
            let short = limbs(&mut rng, n / 4, Kind::Random);
            let bs = to_bigint(&value(false, &short)).unwrap();
            let ours_un = least(7, || {
                for _ in 0..reps {
                    std::hint::black_box(mag_mul(&a, &short).unwrap());
                }
            });
            let theirs_un = least(7, || {
                for _ in 0..reps {
                    std::hint::black_box(&big_a * &bs);
                }
            });
            println!(
                "ladder n={n:4} mul num-bigint/engine {:.3} | sqr {:.3} | unbal (n/4) {:.3}",
                theirs as f64 / ours as f64,
                theirs_sq as f64 / ours_sq as f64,
                theirs_un as f64 / ours_un as f64
            );
        }
    }
}

/// One Karatsuba level of the square, its half squares the basecase (the
/// sweep's timing of the rung against the basecase).
fn sqr_one_level(out: &mut [Limb], a: &[Limb], scratch: &mut [Limb]) {
    let m = a.len().div_ceil(2);
    let (a0, a1) = a.split_at(m);
    let (middle, after) = scratch.split_at_mut(2 * m + 1);
    let (z1, _) = after.split_at_mut(2 * m);
    abs_diff(&mut middle[..m], a0, a1);
    sqr_basecase(z1, &middle[..m]);
    {
        let (z0, z2) = out.split_at_mut(2 * m);
        sqr_basecase(z0, a0);
        sqr_basecase(z2, a1);
    }
    fold_middle(out, middle, z1, m, true).unwrap();
}

// ---------------------------------------------------------------------------
// The doors that take the engine's multiply
// ---------------------------------------------------------------------------

/// The reservations `body` asks of the engine's allocator.
fn reservations(body: impl FnOnce()) -> usize {
    const START: usize = 1 << 20;
    with_engine_grants(START, || {
        body();
        START - super::super::GRANTS.with(std::cell::Cell::get)
    })
}

/// `Int`'s multiply and `BigNumber`'s take this file's rungs below the
/// transform's threshold: a Karatsuba product asks the engine for its
/// product and its scratch and nothing else (the bridge, which multiplies
/// nothing now, asked for three conversions), and `BigNumber`'s asks for
/// nothing beside them: it reads both operands where they lie.
#[test]
fn the_number_types_multiply_below_the_transform_is_this_files_514() {
    let mut rng = Rng(19);
    let t = MUL_KARATSUBA_THRESHOLD;
    let a = value(false, &limbs(&mut rng, t + 1, Kind::Random));
    let b = value(true, &limbs(&mut rng, t, Kind::Random));
    let want = to_bigint(&a).unwrap() * to_bigint(&b).unwrap();
    let (x, y) = (
        crate::primitives::number::Int::from_large(a.clone()),
        crate::primitives::number::Int::from_large(b.clone()),
    );
    let mut product = None;
    assert_eq!(
        reservations(|| product = x.try_mul(&y, Rungs::Every).ok()),
        2
    );
    assert_eq!(product.map(|p| p.bigint().into_owned()), Some(want));
    let (x, y) = (bn(&a), bn(&b));
    assert_eq!(reservations(|| drop(x.mul(&y))), 2);
}

/// The engine's differential door on its seeds' shapes and a planted short
/// input: every operation agrees with `num-bigint`.
#[cfg(feature = "internal-test-doors")]
#[test]
fn the_engine_door_agrees_on_its_seed_shapes_514() {
    use crate::primitives::number_oracle::number_engine_mul_agree as door;
    let input = |op: u8, la: u16, lb: u16, kinds: u8| {
        let mut v = vec![op];
        v.extend_from_slice(&la.to_le_bytes());
        v.extend_from_slice(&lb.to_le_bytes());
        v.extend_from_slice(&[kinds, 9, 0xde, 0xad]);
        v
    };
    for (op, la, lb, kinds) in [
        (0, 512, 512, 0x11),
        (1, 513, 513, 0x11),
        (2, 1024, 1023, 0x11),
        (3 | (2 << 4), 300, 200, 0x11),
        (4 | 8, 700, 512, 0x22),
        (2, 4000, 520, 0x31),
        (0x82, 256, 256, 0x10),
        (0x82, 256, 256, 0x11),
        (0x82, 333, 256, 0x10),
        (0x82, 4000, 260, 0x31),
        (0x83 | (2 << 4), 300, 200, 0x11),
        (0, 0, 5, 0x00),
    ] {
        assert_eq!(door(&input(op, la, lb, kinds)), Ok(()), "{op} {la}x{lb}");
    }
    assert_eq!(door(&[1, 2, 3]), Ok(()));
}

#[path = "mul_threshold_tests.rs"]
mod threshold;

// they read `BigNumber`'s value through the script number's doors
#[cfg(all(test, feature = "script"))]
#[path = "mul_copy_tests.rs"]
mod copies;
