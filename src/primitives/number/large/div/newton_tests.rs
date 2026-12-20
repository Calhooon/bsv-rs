//! The top rung's unit tests (#514, the design's step L5 and section 3.3):
//! the reciprocal against its bound on `num-bigint`'s own quotient, at every
//! short length with the base held short so every level of Newton's step is
//! reached, and at the base and one limb either side; Barrett's block and the
//! whole rung against the basecase and against the definition `a = q b + r`,
//! `0 <= r < b`; the correction's bound reached and never passed, one past
//! it an `Err`; every reservation refused an `Err`.
#![cfg(test)]

use super::super::super::{to_bigint, with_engine_ceiling, Large};
use super::super::tests as below;
use super::super::{divide_basecase, divide_by_top};
use super::*;
use num_bigint::BigInt;

/// `SplitMix64`, seeded.
struct Draw(u64);

impl Draw {
    fn word(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

/// The shapes of a divisor: random limbs, every limb all ones, a lone top
/// bit, a lone top bit over ones (the top says least), #378's witness (every
/// bit but the lowest) and ones over zeros.
const SHAPES: usize = 6;

/// A divisor of `n` limbs of `shape`, its top bit set.
fn divisor(draw: &mut Draw, n: usize, shape: usize) -> Vec<Limb> {
    let top: Limb = 1 << (Limb::BITS - 1);
    let mut d: Vec<Limb> = match shape % SHAPES {
        0 => (0..n).map(|_| draw.word() as Limb).collect(),
        1 => vec![Limb::MAX; n],
        2 => vec![0; n],
        3 => {
            let mut d = vec![Limb::MAX; n];
            d[n - 1] = 0;
            d
        }
        4 => {
            let mut d = vec![Limb::MAX; n];
            d[0] = Limb::MAX - 1;
            d
        }
        _ => {
            let mut d = vec![0; n];
            d[n / 2..].fill(Limb::MAX);
            d
        }
    };
    d[n - 1] |= top;
    d
}

fn big(mag: &[Limb]) -> BigInt {
    to_bigint(&Large::from_parts(false, mag.to_vec())).unwrap()
}

/// `B^limbs`.
fn power(limbs: usize) -> BigInt {
    BigInt::from(1) << (limbs * Limb::BITS as usize)
}

fn taken<const N: usize>(
    cell: &'static std::thread::LocalKey<std::cell::Cell<[u64; N]>>,
) -> [u64; N] {
    cell.with(|c| c.replace([0; N]))
}

/// What a reciprocal of `d` is short of the floor of the true value by: the
/// bound says at most two (under three, a whole number), never above it.
fn shortfall(d: &[Limb], x: &[Limb]) -> u32 {
    assert_eq!(x.len(), d.len() + 1, "a reciprocal of {} limbs", d.len());
    let floor = power(2 * d.len()) / big(d);
    let short = floor - big(x);
    assert!(
        short >= BigInt::from(0) && short <= BigInt::from(STEP_GUARD),
        "a reciprocal of {} limbs is short by {short}",
        d.len()
    );
    u32::try_from(short).unwrap()
}

// ---------------------------------------------------------------------------
// The reciprocal
// ---------------------------------------------------------------------------

/// Every length to 160 limbs with the base at its least, so each length
/// takes every level of Newton's step down to three limbs: the reciprocal is
/// never above the true value and short of its floor by at most two.
#[test]
fn every_reciprocal_to_160_limbs_holds_its_bound_514() {
    let mut draw = Draw(0x514_0501);
    let mut seen = [0u64; 3];
    taken(&STEPS);
    for k in 2..=160 {
        for shape in 0..SHAPES {
            let d = divisor(&mut draw, k, shape);
            let x = reciprocal(&d, RECIPROCAL_LEAST, 0).unwrap();
            seen[shortfall(&d, &x) as usize] += 1;
        }
    }
    let steps = taken(&STEPS);
    eprintln!("reciprocals short by 0, 1, 2: {seen:?}; steps by sign: {steps:?}");
    // both signs of the residual are taken, and the bound's whole range seen
    assert!(steps[0] > 100 && steps[1] > 100, "{steps:?}");
    assert!(seen[0] > 0 && seen[1] > 0, "{seen:?}");
}

/// The guard limb is what the bound stands on. On the divisor whose top
/// half says least (a lone top bit, ones below the half), a step from a half
/// with no guard limb (`2h = k`) passes the bound or is refused; the step
/// from the half with its guard limb holds it.
#[test]
fn a_step_without_its_guard_limb_passes_the_bound_514() {
    for k in [8usize, 32, 64, 100] {
        let mut d = vec![Limb::MAX; k];
        d[k / 2..].fill(0);
        d[k - 1] = 1 << (Limb::BITS - 1);
        let floor = power(2 * k) / big(&d);
        let step = |h: usize| {
            let xh = reciprocal(&d[k - h..], RECIPROCAL_LEAST, 0).unwrap();
            newton_step(&d, &xh).map(|x| &floor - big(&x))
        };
        assert!(step(k / 2 + 1).unwrap() <= BigInt::from(STEP_GUARD));
        let without = step(k / 2);
        assert!(
            without
                .as_ref()
                .map_or(true, |short| *short > BigInt::from(STEP_GUARD)),
            "{k} limbs without the guard limb: {without:?}"
        );
    }
}

#[test]
fn the_reciprocal_at_its_base_and_one_limb_either_side_holds_its_bound_514() {
    let mut draw = Draw(0x514_0503);
    taken(&STEPS);
    for base in [RECIPROCAL_LEAST, 40, 96] {
        for k in [
            base - 1,
            base,
            base + 1,
            2 * base - 3,
            2 * base - 2,
            2 * base,
        ] {
            if k < 2 {
                continue;
            }
            for shape in 0..SHAPES {
                let d = divisor(&mut draw, k, shape);
                let x = reciprocal(&d, base, 0).unwrap();
                shortfall(&d, &x);
            }
            let steps: u64 = taken(&STEPS).iter().sum();
            // below the base no step; at it one or more
            assert_eq!(steps == 0, k < base.max(RECIPROCAL_LEAST), "{k} at {base}");
        }
    }
    assert_eq!(RECIPROCAL_BASE * size_of::<Limb>(), 4096);
    assert_eq!((RECIPROCAL_LEAST, STEP_GUARD), (3, 2));
}

/// A length whose halvings pass the depth bound is the engine's refusal,
/// never a recursion without an end.
#[test]
fn a_reciprocal_past_the_depth_bound_is_an_err_514() {
    let mut draw = Draw(0x514_0504);
    let d = divisor(&mut draw, 64, 0);
    assert!(reciprocal(&d, RECIPROCAL_LEAST, RECIPROCAL_DEPTH_LIMIT).is_err());
    // six levels take a step: 64 limbs, then 33, 17, 9, 5 and 3
    assert!(reciprocal(&d, RECIPROCAL_LEAST, RECIPROCAL_DEPTH_LIMIT - 5).is_err());
    assert!(reciprocal(&d, RECIPROCAL_LEAST, RECIPROCAL_DEPTH_LIMIT - 6).is_ok());
    // below the base no level is taken, whatever the depth
    assert!(reciprocal(&d, 65, RECIPROCAL_DEPTH_LIMIT).is_ok());
}

// ---------------------------------------------------------------------------
// The whole rung against the basecase
// ---------------------------------------------------------------------------

/// A dividend of `m + n` limbs whose top `n` are below `b`: `q b + r` for a
/// quotient of `kind` (random, all ones, a lone low limb, zero) and a
/// remainder of `rest` (none, random below `b`, `b - 1`).
fn dividend(draw: &mut Draw, m: usize, b: &[Limb], kind: usize, rest: usize) -> Vec<Limb> {
    let q: Vec<Limb> = match kind % 4 {
        0 => (0..m).map(|_| draw.word() as Limb).collect(),
        1 => vec![Limb::MAX; m],
        2 => {
            let mut q = vec![0; m];
            q[0] = 1 + (draw.word() as Limb) / 2;
            q
        }
        _ => vec![0; m],
    };
    let r = match rest % 3 {
        0 => BigInt::from(0),
        1 => {
            big(&(0..b.len())
                .map(|_| draw.word() as Limb)
                .collect::<Vec<_>>())
                % big(b)
        }
        _ => big(b) - 1,
    };
    let value = big(&q) * big(b) + r;
    let mut a = super::super::super::from_bigint(&value).unwrap().mag;
    a.resize(m + b.len(), 0);
    a
}

/// The rung's answer for `a` over `b` at a reciprocal base, against the
/// basecase's and the definition.
fn against_the_basecase(a: &[Limb], b: &[Limb], base: usize) {
    let m = a.len() - b.len();
    let (mut want, mut left) = (vec![0; m], a.to_vec());
    divide_basecase(&mut want, &mut left, b).unwrap();
    let (mut q, mut rest) = (vec![0x5a; m], a.to_vec());
    divide_from(&mut q, &mut rest, b, base).unwrap();
    assert_eq!((&q, &rest), (&want, &left), "{m} by {}", b.len());
    // the definition, on `num-bigint`'s arithmetic
    let r = big(&rest[..b.len()]);
    assert!(rest[b.len()..].iter().all(|&limb| limb == 0));
    assert!(r < big(b));
    assert_eq!(big(&q) * big(b) + r, big(a), "{m} by {}", b.len());
}

/// Every quotient and divisor to 40 limbs, the reciprocal's base at its
/// least: each block length, each shape of divisor, each end of the quotient
/// and of the remainder.
#[test]
fn every_divide_to_40_limbs_by_the_top_rung_is_the_basecases_514() {
    let mut draw = Draw(0x514_0505);
    taken(&RAISED);
    let mut cases = 0;
    for n in 2..=40 {
        for m in n..=(n + 6).max(2 * n + 2) {
            let (shape, kind, rest) = (cases % SHAPES, (cases / SHAPES) % 4, cases % 3);
            let b = divisor(&mut draw, n, shape);
            let a = dividend(&mut draw, m, &b, kind, rest);
            against_the_basecase(&a, &b, RECIPROCAL_LEAST);
            cases += 1;
        }
    }
    let raised = taken(&RAISED);
    eprintln!("{cases} divides; Barrett's quotients by corrections: {raised:?}");
    assert!(cases > 900, "{cases}");
    // the estimate is the quotient or one below it: both seen
    assert!(raised[0] > 100 && raised[1] > 100, "{raised:?}");
}

/// Barrett's estimate is one below the quotient wherever the remainder is
/// zero under a divisor that is no power of two (the estimate is below the
/// true ratio, which is then a whole number): the correction's bound is
/// reached there, and never passed.
#[test]
fn an_exact_multiple_takes_the_one_correction_514() {
    let mut draw = Draw(0x514_0506);
    for (m, n) in [(2, 2), (7, 5), (40, 40), (97, 31), (130, 64)] {
        for shape in [0, 1, 3, 4] {
            let b = divisor(&mut draw, n, shape);
            let a = dividend(&mut draw, m, &b, 1, 0);
            taken(&RAISED);
            against_the_basecase(&a, &b, RECIPROCAL_LEAST);
            let raised = taken(&RAISED);
            assert!(raised[1] >= 1, "{m} by {n}, shape {shape}: {raised:?}");
        }
    }
}

/// A remainder of `k` divisors and less takes `k` corrections: `limit` of
/// them are made, and one more is the engine's refusal.
#[test]
fn a_raise_past_the_bound_is_an_err_514() {
    let b: [Limb; 2] = [5, 1 << (Limb::BITS - 1)];
    let run = |k: u32, limit: u32| {
        let (mut q, mut rest) = ([9 as Limb, 0], [3 as Limb, 0, 0, 0]);
        for _ in 0..k {
            add_at(&mut rest, &b);
        }
        raise(&mut q, &mut rest, &b, limit).map(|()| (q[0], rest))
    };
    for k in 0..=BARRETT_CORRECTION_LIMIT {
        let limit = BARRETT_CORRECTION_LIMIT;
        assert_eq!(run(k, limit).unwrap(), (9 + k as Limb, [3, 0, 0, 0]));
    }
    assert!(run(BARRETT_CORRECTION_LIMIT + 1, BARRETT_CORRECTION_LIMIT).is_err());
    assert!(run(3, 2).is_err() && run(2, 2).is_ok());
    assert_eq!(BARRETT_CORRECTION_LIMIT, 1);
    // a remainder of very many divisors: the bound's turns are taken and no
    // more, then the refusal
    for limit in [1, 2] {
        let (mut q, mut rest) = ([9 as Limb, 0], [3 as Limb, 0, 0, 1]);
        assert!(raise(&mut q, &mut rest, &b, limit).is_err());
        assert_eq!(q[0], 9 + Limb::from(limit), "past {limit}");
    }
    // a quotient that cannot be raised (all ones) is a refusal too
    let (mut q, mut rest) = ([Limb::MAX], [3 as Limb, 0, 0]);
    add_at(&mut rest, &b);
    assert!(raise(&mut q, &mut rest, &b, 1).is_err());
}

/// A reciprocal that is not the divisor's is caught, never believed: one
/// above the true value leaves a remainder below zero, one far below it a
/// second correction; each is an `Err`.
#[test]
fn a_wrong_reciprocal_is_an_err_never_a_wrong_answer_514() {
    let mut draw = Draw(0x514_0507);
    let n = 12;
    let b = divisor(&mut draw, n, 0);
    let a = dividend(&mut draw, n, &b, 1, 2);
    let good = guarded_reciprocal(&b, RECIPROCAL_LEAST).unwrap();
    let run = |recip: &[Limb]| {
        let (mut q, mut rest) = (vec![0; n], a.clone());
        barrett(&mut q, &mut rest, &b, recip).map(|()| q)
    };
    assert!(run(&good).is_ok());
    let mut high = good.clone();
    add_at(&mut high, &[0, 0, 0, 1]);
    assert!(run(&high).is_err(), "a reciprocal above the true value");
    let mut low = good.clone();
    sub_at(&mut low, &[0, 0, 0, 0, 1]);
    assert!(run(&low).is_err(), "a reciprocal far below the true value");
    // a reciprocal of another length is refused before any limb is read
    assert!(run(&good[1..]).is_err() || run(&good[..n]).is_err());
}

// ---------------------------------------------------------------------------
// The products' ladder
// ---------------------------------------------------------------------------

/// The rung's products at the transform's threshold and one limb either
/// side, with the base short so the lengths are reached by every level.
#[test]
fn around_the_products_transform_threshold_the_top_rung_is_the_basecases_514() {
    let mut draw = Draw(0x514_0508);
    let t = MUL_NTT_THRESHOLD;
    let mut cases = 0;
    for n in [t - 2, t - 1, t, t + 1, 2 * t - 1, 2 * t, 2 * t + 1] {
        for m in [n, n + 1, 2 * n + 3] {
            let b = divisor(&mut draw, n, cases);
            let a = dividend(&mut draw, m, &b, cases, cases);
            against_the_basecase(&a, &b, 64);
            cases += 1;
        }
    }
    assert_eq!(cases, 21);
}

/// A product is the ladder's: the transform's at its threshold, the rungs'
/// below it, the same limbs either way.
#[test]
fn a_product_is_the_ladders_on_both_sides_of_the_transform_514() {
    let mut draw = Draw(0x514_0509);
    let t = MUL_NTT_THRESHOLD;
    for (la, lb) in [
        (0, 5),
        (3, 0),
        (t - 1, t + 9),
        (t, t),
        (t + 1, t),
        (3 * t, t),
    ] {
        let a: Vec<Limb> = (0..la).map(|_| draw.word() as Limb).collect();
        let b: Vec<Limb> = (0..lb).map(|_| draw.word() as Limb).collect();
        let got = product(&a, &b).unwrap();
        assert_eq!(got.len(), la + lb);
        assert_eq!(big(&got), big(&a) * big(&b), "{la} by {lb}");
    }
}

/// The rung a product takes, by its witness: in a thread of its own, whose
/// transform tables start empty, a product whose shorter operand is one limb
/// under the transform's threshold builds none, and one at it builds them.
#[cfg(target_pointer_width = "64")]
#[test]
fn a_product_builds_the_transforms_tables_from_its_threshold_and_not_below_514() {
    let t = MUL_NTT_THRESHOLD;
    for (shorter, builds) in [(t - 1, false), (t, true)] {
        let tables = std::thread::spawn(move || {
            let (a, b) = (vec![Limb::MAX; shorter], vec![Limb::MAX; t + 9]);
            product(&a, &b).unwrap();
            transform::table_bytes()
        })
        .join()
        .unwrap();
        assert_eq!(tables > 0, builds, "a shorter operand of {shorter} limbs");
    }
}

/// Newton's step refuses a reciprocal of the top whose length is not the
/// step's (a half with its guard limb, `2 <= h <= k`): one of two limbs, whose
/// update is longer than the divisor, and one longer than the divisor, whose
/// place in the step's buffer is shorter than it, are each an `Err`, never an
/// answer and never a panic.
#[test]
fn a_step_from_a_half_of_the_wrong_length_is_an_err_514() {
    let k = 8;
    let mut d = vec![Limb::MAX; k];
    d[k - 1] = 1 << (Limb::BITS - 1);
    for xh_len in [2, k + 2] {
        assert!(newton_step(&d, &vec![0; xh_len]).is_err(), "{xh_len} limbs");
    }
    // the step's own half reaches the same lines and answers
    let h = k / 2 + 1;
    let xh = reciprocal(&d[k - h..], RECIPROCAL_LEAST, 0).unwrap();
    shortfall(&d, &newton_step(&d, &xh).unwrap());
}

/// The peel (the design's section 1.1, item 2). This rung's products pass
/// the divisor's length by a limb or two (the estimate: the divisor's length
/// and one by its length and two), so at a divisor of a power of two of
/// limbs they sit just past a power of two: the transform's plan holds them
/// whole in the transform length of the divisor's own square length, on both
/// forms, and does not double.
#[test]
fn a_product_a_few_limbs_past_a_power_of_two_keeps_its_transform_length_514() {
    use super::super::super::ntt32;
    use super::super::super::plan::Plan;
    let log_of = |plan: Plan| match plan {
        Plan::Whole { log, .. } => Some(log),
        _ => None,
    };
    for bytes in [32usize << 10, 64 << 10, 256 << 10, 1 << 20] {
        #[cfg(target_pointer_width = "64")]
        {
            use super::super::super::ntt;
            let n = bytes / 8;
            let at = log_of(ntt::plan(n, n, false, ntt::NTT_MAX_LOG));
            assert!(at.is_some(), "{n} limbs");
            let estimate = ntt::plan(n + 2, n + 1, false, ntt::NTT_MAX_LOG);
            assert_eq!(log_of(estimate), at, "{n} limbs: {estimate:?}");
            assert!(
                matches!(estimate, Plan::Whole { peel, .. } if peel > 0),
                "{estimate:?}"
            );
        }
        let n = bytes / 4;
        let plan = |la: usize, lb: usize| {
            ntt32::plan(la, lb, false, ntt32::NTT_MAX_LOG, ntt32::budget(la + lb))
        };
        let at = log_of(plan(n, n));
        assert!(at.is_some(), "{n} limbs of 32 bits");
        let estimate = plan(n + 2, n + 1);
        assert_eq!(log_of(estimate), at, "{n} limbs of 32 bits: {estimate:?}");
    }
}

// ---------------------------------------------------------------------------
// The refusals
// ---------------------------------------------------------------------------

/// Every buffer of the rung is asked of the allocator before it is written: under a ceiling
/// below what it holds the divide is an `Err`, at every ceiling from none up
/// to the one that grants it, and the answer where it is granted is right.
#[test]
fn every_reservation_of_the_top_rung_refused_is_an_err_514() {
    let mut draw = Draw(0x514_050a);
    let (m, n) = (23, 17);
    let b = divisor(&mut draw, n, 0);
    let a = dividend(&mut draw, m, &b, 0, 1);
    let mut granted = None;
    let mut refused = 0;
    for limbs in 0..40 * (m + n) {
        let (mut q, mut rest) = (vec![0; m], a.clone());
        let done = with_engine_ceiling(limbs * size_of::<Limb>(), || {
            divide_from(&mut q, &mut rest, &b, RECIPROCAL_LEAST)
        });
        match done {
            Ok(()) => {
                granted = Some(limbs);
                let (mut want, mut left) = (vec![0; m], a);
                divide_basecase(&mut want, &mut left, &b).unwrap();
                assert_eq!((q, rest), (want, left));
                break;
            }
            Err(_) => refused += 1,
        }
    }
    let granted = granted.expect("some ceiling grants the divide");
    eprintln!("the top rung at {m} by {n} limbs is granted at {granted} limbs");
    // the reciprocal, the divisor's copy and a product at least
    assert!(refused > 2 * n, "refused under {refused} ceilings");
    // and an empty divisor is the engine's refusal, never a panic
    assert!(divide_from(&mut [0], &mut [0, 0], &[], RECIPROCAL_LEAST).is_err());
}

// ---------------------------------------------------------------------------
// The fuzz doors' reach
// ---------------------------------------------------------------------------

fn rungs() -> [u64; 3] {
    super::super::RUNGS.with(|c| c.replace([0; 3]))
}

/// The engine door's divide on the shapes of `fuzz_number_engine`'s seeds
/// (`fuzz/corpus-gen/src/number_engine.rs`, written there in limbs of 64
/// bits; here by this target's thresholds, the same lengths on 64-bit
/// pointers): each agrees with `num-bigint`, and each reaches the rung its
/// name says, so the fuzz target starts from every rung.
#[cfg(feature = "internal-test-doors")]
#[test]
fn the_engine_door_divides_on_its_seed_shapes_at_every_rung_514() {
    use super::super::DIV_DC_THRESHOLD;
    use crate::primitives::number_oracle::number_engine_mul_agree as door;
    let input = |op: u8, la: usize, lb: usize, kinds: u8, seed: u8| {
        let (la, lb) = (u16::try_from(la).unwrap(), u16::try_from(lb).unwrap());
        let mut v = vec![op];
        v.extend_from_slice(&la.to_le_bytes());
        v.extend_from_slice(&lb.to_le_bytes());
        v.extend_from_slice(&[kinds, seed]);
        v
    };
    let (dc, t) = (DIV_DC_THRESHOLD, DIV_NEWTON_THRESHOLD);
    // (the input, whether the recursion runs, whether the top rung runs)
    let seeds = [
        // the basecase; the recursion's threshold and one limb either side
        (input(0x80, dc + 10, dc - 20, 0x00, 7), false, false),
        (input(0x80, 3 * dc - 1, dc - 1, 0x11, 11), false, false),
        (input(0x80, 3 * dc, dc, 0x11, 11), true, false),
        (input(0x80, 3 * dc + 1, dc + 1, 0x11, 11), true, false),
        // blocks, a quotient under the divisor, no remainder
        (input(0x8c, 5 * dc + 3, 2 * dc, 0x20, 12), true, false),
        (input(0x88, 9 * dc, 7 * dc + 20, 0x02, 11), true, false),
        (input(0xc1, 5 * dc, 2 * dc + 20, 0x12, 15), true, false),
        // Newton's threshold: the quotient one limb short, at it, and the
        // largest remainder at it
        (input(0x80, 2 * t - 2, t, 0x11, 13), true, false),
        (input(0x80, 2 * t - 1, t, 0x11, 13), true, true),
        (input(0x81, t, t, 0x10, 14), true, true),
        // all ones over all ones, the divisor one limb either side of it
        (input(0x80, 2 * (t - 1), t - 1, 0x11, 9), true, false),
        (input(0x80, 2 * (t + 1), t + 1, 0x11, 9), true, true),
        // a quotient under the divisor, several blocks, no remainder
        (input(0x80, 3 * t + 1, 2 * t + 1, 0x10, 12), true, true),
        (input(0x8c, 3 * t + 1, t, 0x01, 13), true, true),
        (input(0xc1, t + 3, t + 1, 0x00, 14), true, true),
    ];
    for (seed, recursion, top) in seeds {
        rungs();
        taken(&RAISED);
        assert_eq!(door(&seed), Ok(()), "{:02x?}", &seed[..5]);
        let [_, by_top, newton] = rungs();
        assert_eq!(
            (by_top > 0, newton > 0),
            (recursion, top),
            "{:02x?}",
            &seed[..5]
        );
        if top && seed[0] & 0x40 != 0 {
            assert!(taken(&RAISED)[1] > 0, "no remainder: the one correction");
        }
    }
}

/// The long form of `fuzz_script_numbers`' input (a pattern repeated to two
/// lengths in bytes) at its seeds' lengths (`fuzz/corpus-gen/src/main.rs`):
/// a divide of those operands takes the recursion, and the top rung.
#[test]
fn the_long_script_numbers_seeds_reach_the_recursion_and_the_top_rung_514() {
    use super::super::super::{div, from_le_magnitude, rem};
    let pattern = [0x5au8, 0x13, 0x7e, 0x21, 0x44, 0x6b, 0x35];
    let number = |len: usize, from: usize| {
        let bytes: Vec<u8> = pattern
            .iter()
            .cycle()
            .skip(from)
            .take(len)
            .copied()
            .collect();
        from_le_magnitude(&bytes).unwrap()
    };
    for (la, lb, top) in [(1500, 600, false), (76 * 1024, 36 * 1024, true)] {
        let (a, b) = (number(la, 0), number(lb, pattern.len() / 2));
        rungs();
        let q = div(a.clone(), b.clone(), super::super::super::Rungs::Every).unwrap();
        let r = rem(a.clone(), b.clone(), super::super::super::Rungs::Every).unwrap();
        let [_, by_top, newton] = rungs();
        assert!(by_top > 0, "{la} by {lb} bytes takes the recursion");
        assert_eq!(newton > 0, top, "{la} by {lb} bytes");
        let (x, y) = (to_bigint(&a).unwrap(), to_bigint(&b).unwrap());
        assert_eq!(
            (to_bigint(&q).unwrap(), to_bigint(&r).unwrap()),
            (&x / &y, &x % &y)
        );
    }
}

// ---------------------------------------------------------------------------
// The long lengths and the sweep (run by hand in a release build)
// ---------------------------------------------------------------------------

/// The top rung through the engine's doors from Newton's threshold to 256
/// KiB of divisor: where the reciprocal takes four levels to seven, a
/// quotient under the divisor, of its length and of several blocks; a
/// quotient of all ones over no remainder (the one correction) and over the
/// largest, and a random dividend, each against `num-bigint`, `BigNumber`
/// and the residues. Run with
/// `cargo test --release --lib --features full the_top_rung_to_a_quarter_mebibyte -- --ignored`.
#[test]
#[ignore = "long operands, run in a release build"]
fn the_top_rung_to_a_quarter_mebibyte_is_num_bigints_514() {
    use below::Shape;
    let t = DIV_NEWTON_THRESHOLD;
    let mut draw = below::Draw(0x514_050b);
    let primes = [0; 3].map(|_| below::prime(&mut draw));
    taken(&RAISED);
    let pairs = [
        (t, t),
        (t + 1, 2 * t - 1),
        (2 * t, 2 * t),
        (2 * t + 1, 2 * t + 1),
        (4 * t + 9, 2 * t),
        (t, 4 * t + 1),
        (4 * t + 1, 4 * t + 1),
        (2 * t, 8 * t + 3),
        (8 * t + 3, 8 * t + 3),
    ];
    for (m, n) in pairs {
        let b = draw.limbs(n, Shape::Random);
        let q = draw.limbs(m, Shape::AllOnes);
        for r in [vec![], below::less_one(&b)] {
            let a = below::dividend(&q, &b, &r);
            below::case(
                &primes,
                &below::value(draw.sign(), &a),
                &below::value(draw.sign(), &b),
            );
        }
        let (a, b) = (
            draw.limbs(m + n - 1, Shape::Random),
            draw.limbs(n, Shape::AllOnes),
        );
        below::case(
            &primes,
            &below::value(draw.sign(), &a),
            &below::value(draw.sign(), &b),
        );
    }
    let raised = taken(&RAISED);
    eprintln!("Barrett's quotients by corrections: {raised:?}");
    assert!(raised[0] > 0 && raised[1] > 0, "{raised:?}");
}

/// The sweep of section 3.5 for this rung: at each length of a balanced
/// divide, the recursive division (below the threshold as built, at and
/// above it one level by hand over halves below it), this rung at four
/// reciprocal bases, and `num-bigint`; the record is
/// `docs/a8/sweep-514-l5.md`. Run with
/// `cargo test --release --lib --features full sweep_514_l5_top -- --ignored --nocapture`.
#[test]
#[ignore = "a timing, run by hand in a release build"]
fn sweep_514_l5_top() {
    let t = DIV_NEWTON_THRESHOLD;
    let mut draw = below::Draw(0x41);
    for attempt in 1..=2 {
        println!("attempt {attempt}");
        for n in [
            t / 16,
            t / 8,
            t / 4,
            3 * t / 8,
            t / 2 - 2,
            t / 2,
            3 * t / 4,
            t - 2,
            2 * t,
            8 * t,
        ] {
            let (a, b) = below::normalized(&mut draw, n, n);
            let (mut q, mut work) = (vec![0; n], a.clone());
            let reps = 4 * t / n + 1;
            let recursive = if n < 2 * t {
                let need = div_scratch(n - n / 2, n, DIV_NEWTON_THRESHOLD)
                    .unwrap()
                    .max(div_scratch(n, n, DIV_NEWTON_THRESHOLD).unwrap());
                let mut scratch = vec![0; need];
                below::least(reps, || {
                    work.copy_from_slice(&a);
                    if n < t {
                        divide_blocks(&mut q, &mut work, &b, &mut scratch, DIV_NEWTON_THRESHOLD)
                            .unwrap();
                    } else {
                        let (q0, q1) = q.split_at_mut(n / 2);
                        divide_by_top(
                            (0, DIV_NEWTON_THRESHOLD),
                            &mut scratch,
                            q1,
                            &mut work[n / 2..],
                            &b,
                        )
                        .unwrap();
                        divide_by_top(
                            (0, DIV_NEWTON_THRESHOLD),
                            &mut scratch,
                            q0,
                            &mut work[..n + n / 2],
                            &b,
                        )
                        .unwrap();
                    }
                })
            } else {
                f64::NAN
            };
            let mut row = format!("n={n:6} recursive {recursive:12.0}");
            for base in [t / 16, t / 8, t / 4, t / 2] {
                let ns = below::least(reps, || {
                    work.copy_from_slice(&a);
                    divide_from(&mut q, &mut work, &b, base).unwrap();
                });
                row += &format!(" | base {base:4}: {ns:12.0}");
            }
            let (x, y) = (big(&a), big(&b));
            let theirs = below::least(reps, || {
                std::hint::black_box(&x / &y);
            });
            println!("{row} | num-bigint {theirs:12.0}");
        }
    }
}
