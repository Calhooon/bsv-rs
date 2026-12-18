//! `div.rs`'s unit tests of the bounds its loops state (#514, the design's
//! step L5), beside `div_tests.rs`: the corrections (two a recursive step,
//! one a digit), each reached and never passed, and one past either an
//! `Err`; a digit's estimate, two steps down and no more, whatever the
//! divisor; and the recursion's depth, a few levels past the halvings from
//! Newton's threshold down to the recursive one. A loop that ends only
//! because its operands are as the caller promised turns without an end on a
//! fault anywhere before it, and a test that never ends says nothing: each
//! bound here is one the code states.

#![cfg(test)]
use super::*;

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
            let (got, rest) = mag_divrem(a, b.clone(), DIV_NEWTON_THRESHOLD).unwrap();
            assert_eq!(value(false, &got), value(false, &q), "{m} by {n}");
            assert_eq!(value(false, &rest), value(false, &r), "{m} by {n}");
            let seen = corrections()[1];
            assert!(seen[want] >= 1, "{m} by {n}: {seen:?}, not {want}");
        }
    }
    // a digit: the divisor's third limb is what its top two do not say
    let b = [Limb::MAX, 0, 1 << (Limb::BITS - 1)];
    let q = [Limb::MAX - 3, Limb::MAX - 3];
    let (got, _) = mag_divrem(
        dividend(&q, &b, &less_one(&b)),
        b.to_vec(),
        DIV_NEWTON_THRESHOLD,
    )
    .unwrap();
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
        // a remainder half a range below zero, very many divisors away: the
        // bound's turns are taken and no more, then the refusal
        let (mut q, mut rest) = ([9 as Limb], [0, 0, 0, 1 << (Limb::BITS - 1)]);
        assert!(correct(&mut q, &mut rest, &b, true, limit).is_err());
        assert_eq!(q[0], 9 - Limb::from(limit), "past {limit}");
    }
    assert_eq!((DIGIT_CORRECTION_LIMIT, DIV_CORRECTION_LIMIT), (1, 2));
}

/// A digit's estimate is taken down `ESTIMATE_STEPS` times and no more. On
/// a divisor whose top bit is set, two steps are what the arithmetic needs
/// (the third would start past a limb). On one whose top bit is not set,
/// which the divide's own shift never hands over, a loop turning until the
/// digit's product fits would take as many steps as the digit is too large
/// by, most of a limb's range here: the loop ends at two all the same, and
/// the basecase answers such a digit with the correction's refusal.
#[test]
fn a_digits_estimate_takes_two_steps_down_and_no_more_514() {
    assert_eq!(ESTIMATE_STEPS, 2);
    let top: Limb = 1 << (Limb::BITS - 1);
    // `(B / 2 - 1) B + B / 2` over `B / 2` is `B - 1` with nothing left:
    // two steps down, each adding the top limb to what is left
    assert_eq!(estimate([top - 1, top, 0], top, Limb::MAX), Limb::MAX - 2);
    // a top limb of one: five, then four, then three, where the product
    // would fit at two
    assert_eq!(estimate([0, 5, 0], 1, Limb::MAX), 3);
    // and all ones, where the product would fit half a limb's range below
    assert_eq!(estimate([0, Limb::MAX, 0], 1, Limb::MAX), Limb::MAX - 2);
    // the basecase on that divisor: the digit is too large by more than the
    // correction's bound, an `Err` at once
    let (mut q, mut a) = ([0 as Limb], [0, Limb::MAX, 0]);
    assert!(divide_basecase(&mut q, &mut a, &[Limb::MAX, 1]).is_err());
}

/// The depth bound sits a few levels past the halvings from Newton's
/// threshold down to the recursive one (six, on either limb width), so a
/// walk of the recursion costs at most two to the bound whatever lengths it
/// is given; the reciprocal's own bound, one call a level, is the longer.
#[test]
fn the_recursions_depth_bound_is_a_few_levels_past_its_halvings_514() {
    let halvings = (DIV_NEWTON_THRESHOLD / DIV_DC_THRESHOLD).ilog2() + 1;
    assert_eq!((halvings, DIV_DEPTH_LIMIT), (6, 12));
    // the deepest block the recursion splits: one limb under Newton's
    // threshold, halved at each level, is under the recursive threshold at
    // the sixth and not before
    let mut block = DIV_NEWTON_THRESHOLD - 1;
    for level in 1..=halvings {
        assert!(block >= DIV_DC_THRESHOLD, "level {level}: {block} limbs");
        block /= 2;
    }
    assert!(block < DIV_DC_THRESHOLD);
    // a quotient of that length under a longer divisor asks its scratch and
    // divides by the recursion's every level, as the basecase does
    let mut draw = Draw(0x514_000d);
    let (m, n) = (DIV_NEWTON_THRESHOLD - 1, DIV_NEWTON_THRESHOLD + 2);
    let (a, b) = normalized(&mut draw, m, n);
    let (mut want, mut left) = (vec![0; m], a.clone());
    divide_basecase(&mut want, &mut left, &b).unwrap();
    let need = div_scratch(m, n, DIV_NEWTON_THRESHOLD).unwrap();
    let (mut q, mut rest) = (vec![0; m], a);
    rungs();
    divide_blocks(
        &mut q,
        &mut rest,
        &b,
        &mut vec![0; need],
        DIV_NEWTON_THRESHOLD,
    )
    .unwrap();
    assert_eq!((&q, &rest), (&want, &left));
    // every level's two halves took a step by the divisor's top: one at the
    // top, then two a level for six levels
    assert_eq!(rungs()[1], (1 << (halvings + 1)) - 1);
}

/// A block's two halves ask one scratch between them: for every block the
/// recursion splits, from the recursive threshold to one limb under Newton's,
/// at every depth to the bound, the larger of the two halves' figures is the
/// larger of the shorter half's and a two-limb half's. So the longer half of
/// an odd block (one limb more) never asks more than the shorter, and a
/// two-limb half never more than either: the scratch's figure does not turn
/// on which of the two is asked for.
#[test]
fn a_blocks_two_halves_ask_one_scratch_between_them_514() {
    for depth in 0..=DIV_DEPTH_LIMIT {
        for m in DIV_DC_THRESHOLD..DIV_NEWTON_THRESHOLD {
            let k = m / 2;
            let half =
                |limbs: usize| by_top_scratch(limbs, m, depth, DIV_NEWTON_THRESHOLD).unwrap();
            assert_eq!(
                half(m - k).max(half(k)),
                half(2).max(half(k)),
                "a block of {m} limbs at depth {depth}"
            );
        }
    }
}

/// Both corrections of a step by the divisor's top through the top rung's
/// path: a quotient of Newton's threshold under a divisor twice as long whose
/// top says least (a lone top bit over ones) and the largest remainder, so
/// `divide_by_top` takes its quotient from the top rung, its product on the
/// whole ladder, and corrects it twice; the answer is `num-bigint`'s.
#[test]
fn a_step_by_the_top_through_the_top_rung_takes_both_corrections_514() {
    let (m, n) = (DIV_NEWTON_THRESHOLD, 2 * DIV_NEWTON_THRESHOLD);
    let mut b = vec![Limb::MAX; n - m];
    b.resize(n - 1, 0);
    b.push(1 << (Limb::BITS - 1));
    let mut q = Draw(0x514_0010).limbs(m, Shape::AllOnes);
    sub_at(&mut q, &[3]);
    let a = dividend(&q, &b, &less_one(&b));
    let (x, y) = (
        to_bigint(&value(false, &a)).unwrap(),
        to_bigint(&value(false, &b)).unwrap(),
    );
    corrections();
    rungs();
    let (got, rest) = mag_divrem(a, b, DIV_NEWTON_THRESHOLD).unwrap();
    let [_, by_top, newton] = rungs();
    assert!(
        by_top > 0 && newton > 0,
        "{by_top} by the top, {newton} top rungs"
    );
    assert!(corrections()[1][2] >= 1, "both corrections");
    assert_eq!(to_bigint(&value(false, &got)).unwrap(), &x / &y);
    assert_eq!(to_bigint(&value(false, &rest)).unwrap(), &x % &y);
}

/// The divide takes the top rung exactly where `takes_top_rung` says, the
/// rule the interpreter's charge reads: one limb either side of the
/// threshold in the quotient and in the divisor, the quotient under, at and
/// over the divisor's length.
#[test]
fn the_top_rung_is_taken_exactly_where_its_rule_says_514() {
    let t = DIV_NEWTON_THRESHOLD;
    let mut draw = Draw(0x514_0011);
    for (m, n) in [
        (t - 1, t),
        (t, t - 1),
        (t, t),
        (t - 1, t + 1),
        (t, t + 1),
        (t + 1, t),
    ] {
        let (mut a, b) = normalized(&mut draw, m, n);
        let mut q = vec![0; m];
        let mut scratch = vec![0; div_scratch(m, n, DIV_NEWTON_THRESHOLD).unwrap()];
        rungs();
        divide_blocks(&mut q, &mut a, &b, &mut scratch, DIV_NEWTON_THRESHOLD).unwrap();
        assert_eq!(rungs()[2] > 0, takes_top_rung(m, n), "{m} by {n}");
    }
    let limb_bits = (LIMB_BYTES * 8) as u64;
    let bits = |limbs: usize| limbs as u64 * limb_bits;
    assert!(can_take_top_rung(bits(2 * t - 1), bits(t)));
    assert!(!can_take_top_rung(bits(2 * t - 2), bits(t)));
    assert!(!can_take_top_rung(bits(4 * t), bits(t - 1)));
}

/// A block below the recursive threshold is the basecase's and asks no
/// scratch at any depth, the deepest first: a recursion entered below the
/// threshold is refused at once, not after the whole tree.
#[test]
fn a_block_below_the_recursive_threshold_asks_no_scratch_at_any_depth_514() {
    for depth in (0..=DIV_DEPTH_LIMIT).rev() {
        for (m, n) in [(1, 1), (2, 3), (DIV_DC_THRESHOLD - 1, DIV_DC_THRESHOLD - 1)] {
            assert_eq!(
                divide_scratch(m, n, depth, TOP),
                Some(0),
                "{m} by {n} at {depth}"
            );
        }
    }
}
