//! `Int`'s unit tests: the canonical rule at the small range's bounds, the
//! script encoding at every length to 33 bytes, and every operation against
//! `num-bigint`'s own arithmetic on generated values, each value read from its
//! bytes and each answer read as a `BigInt` alone (`BigNumber` is on `Int`,
//! so no `BigNumber` and no `Int` sits on the oracle's side).
#![cfg(test)]

use super::Int;
use crate::primitives::bigint_script::{big_of_script_bytes, script_bytes_of_big};
use crate::script::script_num::ScriptNum;
use num_bigint::BigInt;
use num_traits::{Signed, ToPrimitive, Zero};

/// Today's engine's answer on two values, a `BigInt` alone.
fn today(x: &BigInt, y: &BigInt, op: impl FnOnce(&BigInt, &BigInt) -> BigInt) -> BigInt {
    op(x, y)
}

fn int(bytes: &[u8]) -> Int {
    Int::from_script_bytes(bytes)
}

/// A script number read from its bytes as a `BigInt` alone, after
/// `ScriptNum`'s refusal.
fn big(bytes: &[u8]) -> BigInt {
    ScriptNum::from_bytes(bytes, false).unwrap_or_else(|e| panic!("{e}"));
    big_of_script_bytes(bytes)
}

fn agree(v: &BigInt, y: &Int) {
    // Today's answers are read from the `BigInt` alone: no `BigNumber` and no
    // `Int` between the value and its readings.
    let bits = v.bits();
    assert_eq!(script_bytes_of_big(v), y.to_script_bytes(), "{v:?} {y:?}");
    assert_eq!(y.try_to_script_bytes().ok(), Some(y.to_script_bytes()));
    assert_eq!(bits, y.bits());
    assert_eq!(crate::primitives::saturating_usize(bits), y.bit_length());
    assert_eq!(
        crate::primitives::saturating_usize(bits.div_ceil(8)),
        y.byte_length()
    );
    assert_eq!(v.is_negative(), y.is_negative());
    assert_eq!(v.is_zero(), y.is_zero());
    assert_eq!(v.to_i64(), y.to_i64());
    assert_eq!(v.to_u64(), y.to_u64());
    assert_eq!(v.to_string(), y.to_dec_string());
    assert_eq!(y.is_small(), bits <= 127, "the canonical form of {v:?}");
}

/// The size is compared with the dependency's `BigInt`, today's value, and
/// never with `BigNumber`, which holds `Int` itself and so
/// grows with any fault of its size (#514's fold).
#[test]
fn the_type_is_the_size_of_todays_number_on_64_bit_targets_514() {
    #[cfg(target_pointer_width = "64")]
    assert_eq!(size_of::<Int>(), size_of::<BigInt>());
}

/// On 32-bit targets the small form's two words and a tag, padded to a `u64`'s
/// alignment (24 bytes on wasm32, 20 on i686): run by the 32-bit job (#514).
#[test]
#[cfg(target_pointer_width = "32")]
fn the_type_is_two_words_and_a_tag_on_32_bit_targets_514() {
    assert_eq!(size_of::<Int>(), 16 + align_of::<u64>());
}

#[test]
fn the_small_range_is_symmetric_and_its_bounds_promote_514() {
    let max = Int::small(i128::MAX);
    let min = Int::small(-i128::MAX);
    assert!(max.is_small() && min.is_small());
    let past = max.clone().add(Int::from_i64(1));
    let below = min.clone().sub(Int::from_i64(1));
    assert!(!past.is_small() && !below.is_small());
    assert_eq!(past.clone().sub(Int::from_i64(1)), max);
    assert!(past.clone().sub(Int::from_i64(1)).is_small());
    assert_eq!(below.neg(), past);
    assert_eq!(min.clone().neg(), max);
    assert_eq!(min.abs(), max);
    assert_eq!(max.div(Int::from_i64(-1)), Int::small(-i128::MAX));
}

/// A left shift whose answer the small form holds is computed there, and no
/// large-engine value is built for it; one bit past the range builds one.
#[test]
fn a_left_shift_that_stays_small_builds_no_large_value_514() {
    use super::BIG_FROM_SMALL;
    let built_by = |value: i128, bits: u64| {
        BIG_FROM_SMALL.with(|made| made.set(0));
        let shifted = Int::small(value).shl_bits(bits);
        (shifted, BIG_FROM_SMALL.with(std::cell::Cell::get))
    };
    for (value, bits) in [
        (1i128, 0u64),
        (1, 126),
        (-1, 126),
        (3, 125),
        (i128::MAX, 0),
        (-(1 << 100), 26),
    ] {
        let (shifted, built) = built_by(value, bits);
        assert_eq!(built, 0, "{value} << {bits}");
        assert!(shifted.is_small());
        assert_eq!(shifted, Int::small(value << bits));
    }
    for value in [1i128, -1] {
        let (shifted, built) = built_by(value, 127);
        assert_eq!(built, 1, "{value} << 127");
        assert!(!shifted.is_small());
    }
}

#[test]
fn every_length_to_33_bytes_reads_and_writes_as_today_514() {
    for len in 0..=33usize {
        for pattern in [0x00u8, 0x01, 0x5a, 0x7f, 0x80, 0xff] {
            for top in [0x00u8, 0x01, 0x7f, 0x80, 0x81, 0xff] {
                let mut bytes = vec![pattern; len];
                if let Some(last) = bytes.last_mut() {
                    *last = top;
                }
                agree(&big(&bytes), &int(&bytes));
            }
        }
    }
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn bytes(&mut self) -> Vec<u8> {
        let len = [0, 1, 2, 4, 7, 8, 9, 15, 16, 17, 24, 32, 33][(self.next() % 13) as usize];
        (0..len).map(|_| self.next() as u8).collect()
    }
}

#[test]
fn every_operation_answers_as_todays_engine_on_generated_values_514() {
    let mut rng = Rng(0x5140_5140_5140_5140);
    for _ in 0..20_000 {
        let (a, b) = (rng.bytes(), rng.bytes());
        let (xa, xb, ya, yb) = (big(&a), big(&b), int(&a), int(&b));
        let order = xa.cmp(&xb);
        assert_eq!(order, ya.cmp(&yb), "{a:02x?} {b:02x?}");
        assert_eq!(order.is_eq(), ya == yb);
        agree(&today(&xa, &xb, |p, q| p + q), &ya.clone().add(yb.clone()));
        agree(&today(&xa, &xb, |p, q| p - q), &ya.clone().sub(yb.clone()));
        agree(&today(&xa, &xb, |p, q| p * q), &ya.mul(&yb));
        if !xb.is_zero() {
            agree(&today(&xa, &xb, |p, q| p / q), &ya.clone().div(yb.clone()));
            agree(&today(&xa, &xb, |p, q| p / q), &ya.div_ref(&yb));
            agree(&today(&xa, &xb, |p, q| p % q), &ya.rem_ref(&yb));
            agree(&today(&xa, &xb, |p, q| p % q), &ya.clone().rem(yb));
        }
        agree(&today(&xa, &xa, |p, _| -p), &ya.clone().neg());
        agree(
            &today(&xa, &xa, |p, _| BigInt::from(p.magnitude().clone())),
            &ya.clone().abs(),
        );
        let n = rng.next() % 200;
        agree(&today(&xa, &xa, |p, _| p << n), &ya.shl_bits(n));
        agree(
            &today(&xa, &xa, |p, _| {
                BigInt::from_biguint(p.sign(), p.magnitude() >> n)
            }),
            &ya.shr_bits_toward_zero(n),
        );
    }
}

/// A result of large operands that falls back into the small range is demoted
/// and answers as today's engine, read from the `BigInt` alone: a sum and a
/// difference of two 17-byte operands at the values 0, 1, 2 and their
/// negations, and a quotient and a remainder at 1, 2 and their negations
/// (#514's fold: an oracle that read today's side through `BigNumber` passed a
/// demotion fault, a demoted 2 held as 3).
#[test]
fn a_large_result_demoted_to_the_small_form_answers_as_todays_engine_514() {
    let base = BigInt::from(1) << 130u32;
    for k in [0i64, 1, 2] {
        for sign in [1i64, -1] {
            let small = BigInt::from(k * sign);
            let a = &base + &small;
            let (xa, xb) = (script_bytes_of_big(&a), script_bytes_of_big(&base));
            let (ya, yb) = (int(&xa), int(&xb));
            assert!(!ya.is_small() && !yb.is_small());
            agree(&(&a - &base), &ya.clone().sub(yb.clone()));
            agree(&(&base - &a), &yb.clone().sub(ya.clone()));
            let product = &base * BigInt::from(k * sign);
            let yp = int(&script_bytes_of_big(&product));
            if k != 0 {
                agree(&(&product / &base), &yp.div(yb.clone()));
                let d = (&base + BigInt::from(k)) * BigInt::from(sign);
                agree(&(&d % &base), &int(&script_bytes_of_big(&d)).rem(yb));
            }
            agree(&(&a + -&base), &ya.add(int(&script_bytes_of_big(&-&base))));
        }
    }
}

#[test]
fn the_value_moved_out_in_the_large_form_is_the_value_held_514() {
    let bound = BigInt::from(i128::MAX);
    let values = [
        BigInt::zero(),
        BigInt::from(1),
        BigInt::from(-7),
        BigInt::from(i64::MIN),
        bound.clone(),
        -bound.clone(),
        &bound + BigInt::from(1),
        -(&bound + BigInt::from(1)),
        BigInt::from(1) << 300u32,
        -(BigInt::from(1) << 300u32),
    ];
    for value in values {
        let held = Int::from_bigint(value.clone());
        assert_eq!(held.into_bigint(), value, "{value} moved out");
    }
}

/// A sum of two owned operands is written into the longer one's buffer, so
/// where that buffer already holds the room no reservation is asked; the
/// shorter one's buffer, grown instead, would ask for one and be refused
/// under an allocator that grants none.
#[test]
fn a_sum_is_written_into_the_longer_operands_buffer_514() {
    // a sum of two 32-byte operands that grows no limb: its buffer keeps the
    // one spare limb its reservation asked for
    let mut bytes = vec![0x11; 31];
    bytes.push(0x01);
    let longer = int(&bytes)
        .try_add(int(&bytes))
        .unwrap_or_else(|e| panic!("{e}"));
    let shorter_bytes = [0x22; 20];
    let shorter = int(&shorter_bytes);
    assert!(!longer.is_small() && !shorter.is_small());
    let expected = big(&bytes) * 2 + big(&shorter_bytes);
    let sum = super::with_engine_grants(0, move || longer.try_add(shorter))
        .unwrap_or_else(|e| panic!("the longer buffer's room was asked again: {e}"));
    agree(&expected, &sum);
}

#[test]
fn an_int_prints_its_decimal_value_514() {
    assert_eq!(format!("{:?}", Int::from_i64(-12_345)), "Int(-12345)");
    let wide = BigInt::from(7u8) << 200u32;
    assert_eq!(
        format!("{:?}", Int::from_bigint(wide.clone())),
        format!("Int({wide})")
    );
}

/// Two small operands whose sum, difference or product leaves the small range
/// build that result in the engine's form at once: one reservation, the
/// result's, and no operand widened into a buffer of its own; every answer is
/// today's, at the small range's edges, each sign and a word either side.
/// An operation of `Int`'s that can refuse a reservation.
type Op = fn(Int, Int) -> Result<Int, std::collections::TryReserveError>;

#[test]
fn a_small_result_past_the_small_range_takes_one_reservation_514() {
    use super::large::with_engine_grants;
    let max = i128::MAX;
    let mut edges = vec![0i128, 1, 2, 3, max, max - 1, max / 2, max / 2 + 1];
    for k in [32u32, 63, 64, 65, 96, 125, 126] {
        edges.extend([1i128 << k, (1i128 << k) - 1, (1i128 << k) + 1]);
    }
    let mut rng = Rng(0x5140_0000_5140_0001);
    for _ in 0..64 {
        let bytes = rng.bytes();
        if let Some(v) = int(&bytes).as_small() {
            edges.push(v.abs());
        }
    }
    let values: Vec<i128> = edges.iter().flat_map(|&v| [v, -v]).collect();
    let mut past = 0;
    for &a in &values {
        for &b in &values {
            let (xa, xb) = (BigInt::from(a), BigInt::from(b));
            let (ya, yb) = (Int::small(a), Int::small(b));
            let cases: [(BigInt, Op); 3] = [
                (&xa + &xb, Int::try_add),
                (&xa - &xb, Int::try_sub),
                (&xa * &xb, |p, q| {
                    p.try_mul(&q, crate::primitives::number::Rungs::Every)
                }),
            ];
            for (want, op) in cases {
                let held = with_engine_grants(1, || op(ya.clone(), yb.clone()));
                let got = held.unwrap_or_else(|_| panic!("{a} {b}: more than one reservation"));
                agree(&want, &got);
                if !got.is_small() {
                    past += 1;
                    let refused = with_engine_grants(0, || op(ya.clone(), yb.clone()));
                    assert!(refused.is_err(), "{a} {b}: a refusal is an Err");
                }
            }
            agree(&(&xa + &xb), &ya.clone().add_ref(&yb));
            agree(&(&xa - &xb), &ya.sub_ref(&yb));
        }
    }
    assert!(past > 1000, "{past} results past the small range");
}

/// A sum or difference of two borrowed values at every pair of lengths from
/// two to fourteen limbs (the eight bytes a limb asked, then a top byte of one;
/// the carry runs four limbs a trip, then one), each pair of signs, the limbs
/// all ones (a carry through every limb, out of the top), alternating or
/// random: today's answer and its canonical form, a small value beside a
/// large one among them; a result of one sign is never demoted and holds no
/// zero limb on top, which `agree` reads in its bytes.
#[test]
fn a_borrowed_sum_answers_as_todays_engine_at_every_length_and_sign_514() {
    let mut x = 0x0514_ad05_u64;
    let mut cases = 0;
    for la in 1..=13usize {
        for lb in 1..=13usize {
            for shape in 0..3 {
                let mut bytes = |limbs: usize| -> Vec<u8> {
                    let mut b: Vec<u8> = (0..limbs * 8)
                        .map(|i| {
                            x ^= x << 13;
                            x ^= x >> 7;
                            x ^= x << 17;
                            [
                                0xff,
                                if i % 2 == 0 { 0xff } else { 0x00 },
                                x.to_le_bytes()[0],
                            ][shape]
                        })
                        .collect();
                    // the sign bit clear, so the value is positive and its
                    // length the one asked
                    b.push(0x01);
                    b
                };
                let (a, b) = (bytes(la), bytes(lb));
                for (na, nb) in [(false, false), (false, true), (true, false), (true, true)] {
                    let (mut xa, mut xb) = (big(&a), big(&b));
                    let (mut ya, mut yb) = (int(&a), int(&b));
                    if na {
                        (xa, ya) = (-xa, ya.neg());
                    }
                    if nb {
                        (xb, yb) = (-xb, yb.neg());
                    }
                    agree(&(&xa + &xb), &ya.sum_ref(&yb, false));
                    agree(&(&xa - &xb), &ya.sum_ref(&yb, true));
                    cases += 2;
                }
            }
        }
    }
    assert_eq!(cases, 13 * 13 * 3 * 4 * 2);
}

/// A positive script number of `len` magnitude bytes, each `fill` but the
/// top one, `top`.
fn positive(len: usize, fill: u8, top: u8) -> Vec<u8> {
    let mut bytes = vec![fill; len];
    bytes[len - 1] = top;
    bytes.push(0);
    bytes
}

/// The reservations `op` asks of the engine.
fn reservations<T>(op: impl FnOnce() -> T) -> usize {
    use super::large::{engine_grants_left, with_engine_grants};
    with_engine_grants(1000, || {
        op();
        1000 - engine_grants_left()
    })
}

/// The borrowed forms `BigNumber` takes reserve what they write and nothing
/// for an operand (#514, the rows the switch made slower): a remainder by a
/// divisor of whole limbs with its top bit set (the curve's prime and order)
/// reserves the dividend's copy and the quotient, a divisor whose top bit is
/// clear its shifted copy beside them, a dividend below its divisor one copy
/// for the remainder and nothing for the quotient, and a small operand beside
/// a large one nothing: it is read from the stack. Each answer is
/// `num-bigint`'s on every pair of signs.
#[test]
fn a_borrowed_operation_reserves_nothing_for_an_operand_514() {
    let wide = positive(64, 0x5a, 0x5a);
    let whole = positive(32, 0xff, 0xff);
    let clear = positive(32, 0xff, 0x7f);
    let below = positive(32, 0x33, 0x33);
    let small = vec![7];
    let counts = |a: &[u8], b: &[u8]| {
        let (ya, yb) = (int(a), int(b));
        [
            reservations(|| ya.div_ref(&yb)),
            reservations(|| ya.rem_ref(&yb)),
            reservations(|| ya.mul(&yb)),
            reservations(|| ya.sum_ref(&yb, true)),
        ]
    };
    assert_eq!(counts(&wide, &whole), [2, 2, 1, 1]);
    assert_eq!(counts(&wide, &clear), [3, 3, 1, 1]);
    assert_eq!(counts(&below, &whole), [0, 1, 1, 1]);
    assert_eq!(counts(&small, &whole), [0, 0, 1, 1]);
    // by one limb: the dividend's copy and the remainder's limb
    assert_eq!(counts(&whole, &small), [2, 2, 1, 1]);
    let mut cases = 0;
    for a in [&wide, &whole, &clear, &below, &small] {
        for b in [&wide, &whole, &clear, &below, &small] {
            for (na, nb) in [(false, false), (false, true), (true, false), (true, true)] {
                let (mut xa, mut xb, mut ya, mut yb) = (big(a), big(b), int(a), int(b));
                if na {
                    (xa, ya) = (-xa, ya.neg());
                }
                if nb {
                    (xb, yb) = (-xb, yb.neg());
                }
                agree(&(&xa / &xb), &ya.div_ref(&yb));
                agree(&(&xa % &xb), &ya.rem_ref(&yb));
                agree(&(&xa * &xb), &ya.mul(&yb));
                agree(&(&xa - &xb), &ya.sum_ref(&yb, true));
                cases += 1;
            }
        }
    }
    assert_eq!(cases, 100);
}

/// The owned sum and difference and the magnitude's bytes reserve nothing
/// for a small operand beside a large one (#514): a large value owned takes
/// the sum in its own buffer (a sum grows it by the limb a carry may need), a
/// small one owned beside a large one borrowed is the borrowed sum's one
/// buffer, and a small value's bytes are the output's one reservation.
/// Before, each widened the small operand into a buffer of its own first.
#[test]
fn an_owned_sum_reserves_nothing_for_a_small_operand_beside_a_large_one_514() {
    let below = positive(32, 0x33, 0x33);
    let small = vec![7];
    let (large, seven) = (int(&below), int(&small));
    let counted = [
        // the large value's buffer holds the result
        reservations(|| large.clone().add_ref(&seven)),
        reservations(|| large.clone().sub_ref(&seven)),
        reservations(|| large.clone().add(seven.clone())),
        reservations(|| seven.clone().sub(large.clone())),
        // a small value owned beside a large one: the result's buffer alone
        reservations(|| seven.clone().add_ref(&large)),
        reservations(|| seven.clone().sub_ref(&large)),
        // a small value's bytes: the output's buffer alone
        reservations(|| seven.magnitude_bytes(true)),
        reservations(|| seven.try_magnitude_bytes_be()),
    ];
    assert_eq!(counted, [1, 0, 1, 0, 1, 1, 1, 1]);
    let mut cases = 0;
    for (a, b) in [(&below, &small), (&small, &below)] {
        for (na, nb) in [(false, false), (false, true), (true, false), (true, true)] {
            let (mut xa, mut xb, mut ya, mut yb) = (big(a), big(b), int(a), int(b));
            if na {
                (xa, ya) = (-xa, ya.neg());
            }
            if nb {
                (xb, yb) = (-xb, yb.neg());
            }
            agree(&(&xa + &xb), &ya.clone().add_ref(&yb));
            agree(&(&xa - &xb), &ya.clone().sub_ref(&yb));
            agree(&(&xa + &xb), &ya.clone().add(yb.clone()));
            agree(&(&xa - &xb), &ya.clone().sub(yb));
            assert_eq!(ya.magnitude_bytes(true), xa.magnitude().to_bytes_be());
            assert_eq!(ya.magnitude_bytes(false), xa.magnitude().to_bytes_le());
            cases += 1;
        }
    }
    assert_eq!(cases, 8);
}
