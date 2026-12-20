//! `door.rs`'s unit tests: the door's decoding of an input pinned by figures
//! written here by hand (its generator's draws, each operand kind's limbs,
//! the lengths, signs, square and form an input names), the 32-bit
//! transform's repacking by a product written out, and a refusal reported
//! as an `Err`. The oracle (`primitives::number_oracle`) compares the engine with
//! `num-bigint` on whatever operands the door builds, so a fault in its
//! decoding moves no verdict: these figures are what hold it.

#![cfg(test)]
use super::*;
use crate::primitives::number::large::with_engine_ceiling;
use crate::primitives::number_oracle::{judge_divide, number_engine_mul_agree};
use num_bigint::BigInt;

/// A limb's share of a 64-bit draw: the whole draw on 64-bit pointers, its
/// low half on 32-bit ones.
fn limb_of(draw: u64) -> Limb {
    draw as Limb
}

/// The first `n` limbs of `bytes` read little-endian at the build's limb
/// width: a limb of 8 bytes on 64-bit pointers, of 4 on 32-bit ones.
fn limbs_of_bytes(bytes: &[u8], n: usize) -> Vec<Limb> {
    const WIDTH: usize = size_of::<Limb>();
    assert!(bytes.len() >= n * WIDTH, "too few bytes for {n} limbs");
    bytes
        .as_chunks::<WIDTH>()
        .0
        .iter()
        .take(n)
        .map(|c| Limb::from_le_bytes(*c))
        .collect()
}

/// `input`'s bytes: the operation, the two lengths, the kinds, the seed and
/// the pattern.
fn input(op: u8, la: u16, lb: u16, kinds: u8, seed: u8, pattern: &[u8]) -> Vec<u8> {
    let mut v = vec![op];
    v.extend_from_slice(&la.to_le_bytes());
    v.extend_from_slice(&lb.to_le_bytes());
    v.extend_from_slice(&[kinds, seed]);
    v.extend_from_slice(pattern);
    v
}

#[test]
fn the_generator_draws_xorshift_from_its_seed_514() {
    // xorshift64 (13, 7, 17), computed apart from this crate
    let mut rng = Rng(9);
    assert_eq!(
        [rng.next(), rng.next(), rng.next()],
        [0x2_4493_2249, 0x9002_4936_6c01_b64d, 0x43e8_a144_3abf_8661]
    );
    let mut rng = Rng(1);
    assert_eq!(
        [rng.next(), rng.next()],
        [0x4082_2041, 0x1000_4106_0c01_1441]
    );
}

#[test]
fn each_operand_kind_gives_its_limbs_514() {
    // random from the seed (odd already): the generator's draws
    let want: Vec<Limb> = [0x2_4493_2249, 0x9002_4936_6c01_b64d, 0x43e8_a144_3abf_8661]
        .map(limb_of)
        .to_vec();
    assert_eq!(operand(3, 0, 9, &[]), want);
    // an even seed is made odd: 8 draws as 9
    assert_eq!(operand(3, 0, 8, &[]), want);
    // all ones; #378's witness; the kind taken modulo 4 (6 is the witness)
    assert_eq!(operand(2, 1, 0, &[]), [Limb::MAX, Limb::MAX]);
    assert_eq!(operand(3, 2, 0, &[]), [Limb::MAX - 1, Limb::MAX, Limb::MAX]);
    assert_eq!(operand(2, 6, 0, &[]), [Limb::MAX - 1, Limb::MAX]);
    // the pattern repeated across the limbs' bytes, the lowest first: the
    // limbs are the bytes 1, 2, 3, 1, 2, 3, ... cut at the build's limb width
    assert_eq!(
        operand(2, 3, 0, &[1, 2, 3]),
        limbs_of_bytes(&[1, 2, 3, 1, 2, 3, 1, 2, 3, 1, 2, 3, 1, 2, 3, 1], 2)
    );
    assert_eq!(
        operand(3, 3, 0, &[7, 0, 0, 0, 0]),
        limbs_of_bytes(
            &[7, 0, 0, 0, 0, 7, 0, 0, 0, 0, 7, 0, 0, 0, 0, 7, 0, 0, 0, 0, 7, 0, 0, 0],
            3
        )
    );
    // an empty pattern is 0xa5 throughout
    assert_eq!(operand(2, 3, 0, &[]), [Limb::MAX / 0xff * 0xa5; 2]);
    assert_eq!(operand(0, 1, 0, &[]), <[Limb; 0]>::default());
}

#[test]
fn an_input_names_its_lengths_kinds_and_signs_514() {
    // lengths modulo 4097: 4100 is 3, 4102 is 5; kinds 0x21: the left all
    // ones, the right #378's witness; bit 2 the left's sign
    let case = decode(&input(0x04, 4100, 4102, 0x21, 9, &[])).unwrap();
    assert_eq!((case.op, case.la, case.lb), (0x04, 3, 5));
    assert_eq!(case.x.mag, [Limb::MAX; 3]);
    assert_eq!(case.y.mag, operand(5, 2, 0, &[]));
    assert_eq!((case.x.negative, case.y.negative), (true, false));
    assert_eq!(case.form, Form::Ladder);
    // bit 3 the right's sign; the right random, from the seed 9 * 256 + 0x77
    let case = decode(&input(0x08, 1, 2, 0x01, 9, &[])).unwrap();
    assert_eq!((case.x.negative, case.y.negative), (false, true));
    let mut rng = Rng(0x977);
    assert_eq!(case.y.mag, [limb_of(rng.next()), limb_of(rng.next())]);
    // a short input is no case
    assert!(decode(&[1, 2, 3, 4, 5, 6]).is_none());
}

#[test]
fn an_input_names_a_square_and_its_form_514() {
    // a square: the right operand the left's magnitude, its own sign
    let case = decode(&input(0x01 | 0x08, 2, 7, 0x00, 9, &[])).unwrap();
    assert_eq!(case.y.mag, case.x.mag);
    assert_eq!(case.y.mag.len(), 2);
    assert!(case.y.negative && !case.x.negative);
    assert_eq!(case.form, Form::Ladder);
    // a product is no square
    let case = decode(&input(0x00, 2, 7, 0x00, 9, &[])).unwrap();
    assert_eq!(case.y.mag.len(), 7);
    // the forms: bit 7 takes the divide for 0 and 1, the 32-bit transform
    // for 2 and 3
    let form = |op| decode(&input(op, 1, 1, 0, 0, &[])).unwrap().form;
    assert_eq!(form(0x80), Form::Divide);
    assert_eq!(form(0x81), Form::DivideFull);
    assert_eq!(form(0x8d), Form::DivideFull);
    // bit 6 on the full dividend's code: no remainder; on the divide's own
    // code it names nothing
    assert_eq!(form(0xc1), Form::DivideExact);
    assert_eq!(form(0xcd), Form::DivideExact);
    assert_eq!(form(0xc0), Form::Divide);
    assert_eq!(
        form(0x02),
        Form::Transform(super::super::transform::NTT_MAX_LOG)
    );
    assert_eq!(
        form(0x82),
        Form::Transform32(super::super::ntt32::NTT_MAX_LOG)
    );
    // the short longest length: 4 + (op >> 4) % 8
    assert_eq!(form(0x03), Form::Transform(4));
    assert_eq!(form(0x53), Form::Transform(9));
    assert_eq!(form(0x73), Form::Transform(11));
    assert_eq!(form(0xd3), Form::Transform32(9));
    assert_eq!(form(0xf3), Form::Transform32(11));
}

#[test]
fn a_divide_names_its_two_operands_and_the_full_dividend_is_written_514() {
    // bit 7 on a square's code: the right operand its own, not the left's copy
    let case = decode(&input(0x81, 2, 7, 0x00, 9, &[])).unwrap();
    assert_eq!((case.x.mag.len(), case.y.mag.len()), (2, 7));
    // 3 * 5 + 4 = 19; of the left's sign, -19, whose remainder by 5 is -4
    let full = |x: i8, y: u8| {
        let v = |n: i8| Large::from_parts(n < 0, vec![Limb::from(n.unsigned_abs())]);
        full_dividend(&v(x), &v(y as i8), true).unwrap()
    };
    assert_eq!(full(3, 5), Large::from_parts(false, vec![19]));
    assert_eq!(full(-3, 5), Large::from_parts(true, vec![19]));
    // a zero divisor: the product alone, and the door answers no case
    assert_eq!(full(3, 0).mag, Vec::<Limb>::new());
    // no remainder asked: the product alone, 15 and -15
    let v = |n: i8| Large::from_parts(n < 0, vec![Limb::from(n.unsigned_abs())]);
    let exact = |x: i8| full_dividend(&v(x), &v(5), false).unwrap();
    assert_eq!(exact(3), Large::from_parts(false, vec![15]));
    assert_eq!(exact(-3), Large::from_parts(true, vec![15]));
    assert_eq!(
        number_engine_mul_agree(&input(0x80, 3, 0, 0x00, 9, &[])),
        Ok(())
    );
}

/// A divide's lengths are taken modulo its own cap, three times Newton's
/// threshold and two limbs, the same bytes on both limb widths; every other
/// form's modulo 4,097.
#[test]
fn a_divide_names_lengths_to_three_times_newtons_threshold_and_two_514() {
    #[cfg(target_pointer_width = "64")]
    const LONGEST: u16 = 12_290;
    #[cfg(target_pointer_width = "32")]
    const LONGEST: u16 = 24_578;
    assert_eq!(DOOR_DIV_MAX_LIMBS, usize::from(LONGEST));
    for op in [0x80, 0x81, 0xc1, 0x8c] {
        // the cap itself, and one past it, which is zero
        let case = decode(&input(op, LONGEST, 4_100, 0x11, 9, &[])).unwrap();
        assert_eq!((case.la, case.lb), (usize::from(LONGEST), 4_100), "{op:#x}");
        let case = decode(&input(op, LONGEST + 1, LONGEST + 4, 0x11, 9, &[])).unwrap();
        assert_eq!((case.la, case.lb), (0, 3), "{op:#x}");
    }
    // the transforms' codes with the same bit keep the multiply's cap
    for op in [0x00, 0x01, 0x82, 0x83, 0x40] {
        let case = decode(&input(op, LONGEST, 4_100, 0x11, 9, &[])).unwrap();
        assert_eq!(
            (case.la, case.lb),
            (usize::from(LONGEST) % 4_097, 3),
            "{op:#x}"
        );
    }
}

#[test]
fn each_part_of_the_divides_judgment_refuses_a_wrong_answer_514() {
    let n = |v: i64| BigInt::from(v);
    // 17 by 5 and by -5, -17 by 5: the answers truncated toward zero
    assert_eq!(judge_divide(&n(17), &n(5), &n(3), &n(2)), Ok(()));
    assert_eq!(judge_divide(&n(17), &n(-5), &n(-3), &n(2)), Ok(()));
    assert_eq!(judge_divide(&n(-17), &n(5), &n(-3), &n(-2)), Ok(()));
    assert_eq!(judge_divide(&n(15), &n(5), &n(3), &n(0)), Ok(()));
    // each wrong answer meets the first part it breaks
    assert_eq!(
        judge_divide(&n(17), &n(5), &n(3), &n(3)),
        Err("x is not q y + r")
    );
    assert_eq!(
        judge_divide(&n(15), &n(5), &n(2), &n(5)),
        Err("the remainder is not below the divisor")
    );
    assert_eq!(
        judge_divide(&n(17), &n(5), &n(4), &n(-3)),
        Err("the remainder is not of the dividend's sign")
    );
    assert_eq!(
        judge_divide(&n(-17), &n(5), &n(-4), &n(3)),
        Err("the remainder is not of the dividend's sign")
    );
    // a refusal of the engine's divide is reported
    let x = Large::from_parts(false, vec![Limb::MAX; 120]);
    let y = Large::from_parts(false, vec![Limb::MAX; 60]);
    let refused = with_engine_ceiling(0, || divide(&x, &y, &x));
    assert!(refused.is_err());
    assert_eq!(divide(&x, &y, &x).map(|v| v.len()), Ok(5));
}

#[test]
fn the_divide_forms_agree_at_the_divides_thresholds_514() {
    let t = div::DIV_DC_THRESHOLD as u16;
    let n = DIV_NEWTON_THRESHOLD as u16;
    for (op, la, lb, kinds) in [
        // the recursion's threshold and a block past it, every sign pair
        (0x80, 2 * t, t, 0x11),
        (0x84, 2 * t + 1, t + 1, 0x22),
        (0x88, 3 * t, t - 1, 0x01),
        (0x8c, 5 * t, 2 * t, 0x10),
        // the full dividend: the largest remainder, each quotient limb given
        (0x81, t, t, 0x11),
        (0x85, 2 * t, t + 1, 0x12),
        // no remainder: the quotient the left operand
        (0xc1, t, t, 0x10),
        (0xc5, 2 * t, t + 1, 0x02),
        // Newton's threshold: the quotient one limb short of it, where the
        // recursion answers, then at it, where the top rung does; and an
        // exact multiple there, the top rung's one correction
        (0x80, 2 * n - 2, n, 0x11),
        (0x80, 2 * n - 1, n, 0x11),
        (0xc1, n, n, 0x10),
    ] {
        assert_eq!(
            number_engine_mul_agree(&input(op, la, lb, kinds, 9, &[])),
            Ok(()),
            "op {op:#x}: {la} by {lb}"
        );
    }
}

#[test]
fn the_transforms_give_the_written_product_and_sign_514() {
    // (2^width - 1 + 2^width) * 2 = 2^(width+2) - 2 = 3 * 2^width + (2^width - 2):
    // the limbs `Limb::MAX - 1` and 3, the lowest first
    let x = Large::from_parts(true, vec![Limb::MAX, 1]);
    let y = Large::from_parts(false, vec![2]);
    let want = [Limb::MAX - 1, 3];
    let got = transform_32(&x, &y, super::super::ntt32::NTT_MAX_LOG).unwrap();
    assert_eq!((got.negative, got.mag.as_slice()), (true, &want[..]));
    let got = transform(&x, &y, super::super::transform::NTT_MAX_LOG).unwrap();
    assert_eq!((got.negative, got.mag.as_slice()), (true, &want[..]));
    let both = Large::from_parts(true, vec![2]);
    let got = transform_32(&x, &both, super::super::ntt32::NTT_MAX_LOG).unwrap();
    assert!(!got.negative);
    let got = transform(&x, &both, super::super::transform::NTT_MAX_LOG).unwrap();
    assert!(!got.negative);
    // a product of several words each way: the repacking keeps every byte
    let x = Large::from_parts(false, vec![0x0102_0304, 0x0506_0708, 0x090a_0b0c]);
    let y = Large::from_parts(false, vec![0x0d0e_0f10, 0x1112_1314]);
    let want = mul(&x, &y).unwrap();
    let got = transform_32(&x, &y, super::super::ntt32::NTT_MAX_LOG).unwrap();
    assert_eq!(got.mag, want.mag);
}

#[test]
fn a_refusal_is_reported_514() {
    let refused = with_engine_ceiling(0, || {
        number_engine_mul_agree(&input(0x02, 600, 600, 0x11, 9, &[]))
    });
    assert!(refused.is_err());
    assert_eq!(
        number_engine_mul_agree(&input(0x02, 600, 600, 0x11, 9, &[])),
        Ok(())
    );
}

#[test]
fn a_value_is_handed_as_its_sign_then_its_limbs_lowest_first_514() {
    let width = size_of::<Limb>();
    let mut want = vec![1u8];
    want.extend(Limb::MAX.to_le_bytes());
    want.extend((3 as Limb).to_le_bytes());
    assert_eq!(
        door_bytes(&Large::from_parts(true, vec![Limb::MAX, 3])),
        want
    );
    assert_eq!(want.len(), 1 + 2 * width);
    assert_eq!(door_bytes(&Large::from_parts(false, Vec::new())), vec![0u8]);
}

/// The door's answer for a value of `limbs`, the lowest first, written by
/// hand: its sign's byte, then each limb little-endian.
fn handed(negative: bool, limbs: &[Limb]) -> Vec<u8> {
    let mut out = vec![u8::from(negative)];
    for limb in limbs {
        out.extend(limb.to_le_bytes());
    }
    out
}

/// The door answers a case with its values, never the empty answer of no
/// case nor one of other bytes: the oracle reads an empty answer as nothing
/// to judge, so a form that answered none would pass every judgment unread.
/// The figures are written by hand over all-ones limbs, with `B` a limb's
/// base and `M = B - 1`: `M M = [1, M - 1]`, `(B^2 - 1) / M = B + 1`, and
/// `M M + M - 1 = [M, M - 1]`.
#[test]
fn each_form_answers_its_values_and_no_case_answers_none_1520() {
    const M: Limb = Limb::MAX;
    let door =
        |op: u8, la: u16, lb: u16| number_engine_mul_for_test(&input(op, la, lb, 0x11, 9, &[]));
    let (m, zero) = (handed(false, &[M]), handed(false, &[]));
    // a product on the ladder, with a sign, and a square: x, y and x y
    let product = handed(false, &[1, M - 1]);
    assert_eq!(
        door(0x00, 1, 1),
        Ok(vec![m.clone(), m.clone(), product.clone()])
    );
    assert_eq!(
        door(0x04, 1, 1),
        Ok(vec![
            handed(true, &[M]),
            m.clone(),
            handed(true, &[1, M - 1])
        ])
    );
    assert_eq!(
        door(0x01, 1, 7),
        Ok(vec![m.clone(), m.clone(), product.clone()])
    );
    // a divide: x, y, the dividend (x itself), the quotient and the remainder
    let two = handed(false, &[M, M]);
    assert_eq!(
        door(0x80, 2, 1),
        Ok(vec![
            two.clone(),
            m.clone(),
            two,
            handed(false, &[1, 1]),
            zero.clone()
        ])
    );
    // its largest remainder, of `x y + |y| - 1`, and its exact form, of `x y`
    let full = handed(false, &[M, M - 1]);
    assert_eq!(
        door(0x81, 1, 1),
        Ok(vec![
            m.clone(),
            m.clone(),
            full,
            m.clone(),
            handed(false, &[M - 1])
        ])
    );
    assert_eq!(
        door(0xc1, 1, 1),
        Ok(vec![m.clone(), m.clone(), product, m, zero])
    );
    // each transform alone: the operands as the case names them and the
    // ladder's own product of them
    for (op, la, lb) in [
        (0x02, 600, 600),
        (0x82, 256, 256),
        (0x13, 40, 24),
        (0x93, 40, 24),
    ] {
        let bytes = input(op, la, lb, 0x10, 9, &[]);
        let case = decode(&bytes).unwrap();
        let want = mul(&case.x, &case.y).unwrap();
        assert_eq!(
            number_engine_mul_for_test(&bytes),
            Ok(vec![
                door_bytes(&case.x),
                door_bytes(&case.y),
                door_bytes(&want)
            ]),
            "op {op:#x}"
        );
        assert_eq!(want.mag.len(), usize::from(la + lb), "op {op:#x}");
    }
    // no case: a zero divisor in each divide, and an input short of its seven bytes
    for op in [0x80, 0x81, 0xc1] {
        assert_eq!(door(op, 3, 0), Ok(Vec::new()), "op {op:#x}");
    }
    assert_eq!(number_engine_mul_for_test(&[0x80; 6]), Ok(Vec::new()));
}
