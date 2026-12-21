//! The unit tests' hold on the divide where it leaves the engine (#514, the
//! design's step L5): in the unit tests `large::div` and `large::rem`, the
//! two doors `Int` and with it `BigNumber` and the interpreter take, are the
//! functions of this file. Each runs the engine's own door (`div.rs`) and
//! holds its answer to `num-bigint`'s before a caller sees it.
//!
//! Why here. A caller may stand a loop on a quotient: Euclid's, in
//! `BigNumber::mod_inverse`, ends because each remainder is below the one
//! before it. On a wrong quotient it never ends, so a fault in the divide
//! would hang every test that inverts a number (the curve's, the
//! polynomial's, the shares') where it should fail it; a test that never
//! ends gives no verdict. Held here, the wrong answer fails the test that
//! asked for it, at the divide that went wrong.
//!
//! The comparison reads the engine's limbs directly and reserves nothing
//! through the engine's own helpers, so a test's allocator ceiling and its
//! count of grants see the divide alone; a refusal passes through unjudged,
//! and a zero divisor, which every caller refuses before the engine is
//! asked, is the engine's refusal as before.

#![cfg(test)]
use super::div as engine;
use super::{Large, Limb, Operand, Part, Rungs};
use num_bigint::{BigInt, BigUint, Sign};
use std::collections::TryReserveError;

/// The engine's door of one operation.
type Door = fn(Large, Large, Rungs) -> Result<Large, TryReserveError>;

/// `value` as `num-bigint`'s, from its limbs' bytes.
fn num_bigint_of(value: &Large) -> BigInt {
    let bytes: Vec<u8> = value
        .mag
        .iter()
        .flat_map(|l| Limb::to_le_bytes(*l))
        .collect();
    let sign = if value.negative {
        Sign::Minus
    } else {
        Sign::Plus
    };
    BigInt::from_biguint(sign, BigUint::from_bytes_le(&bytes))
}

/// `a / b` by the engine on `rungs`, held to `num-bigint`'s quotient.
pub(in crate::primitives::number) fn div(
    a: Large,
    b: Large,
    rungs: Rungs,
) -> Result<Large, TryReserveError> {
    held((a, b, rungs), engine::div, |x, y| x / y, "quotient")
}

/// `a % b` by the engine on `rungs`, held to `num-bigint`'s remainder.
pub(in crate::primitives::number) fn rem(
    a: Large,
    b: Large,
    rungs: Rungs,
) -> Result<Large, TryReserveError> {
    held((a, b, rungs), engine::rem, |x, y| x % y, "remainder")
}

/// `operand` as `num-bigint`'s.
fn num_bigint_of_operand(operand: Operand<'_>) -> BigInt {
    match operand {
        Operand::Large(value) => num_bigint_of(value),
        Operand::Small(value) => BigInt::from(value),
    }
}

/// One part of `a` over `b`, both borrowed, by the engine on `rungs`, held
/// to `num-bigint`'s as [`held`] holds an owned door's.
pub(in crate::primitives::number) fn divide_ref(
    (a, b): (Operand<'_>, Operand<'_>),
    part: Part,
    rungs: Rungs,
) -> Result<Large, TryReserveError> {
    let (x, y) = (num_bigint_of_operand(a), num_bigint_of_operand(b));
    let answer = engine::divide_ref((a, b), part, rungs)?;
    let (oracle, what): (fn(&BigInt, &BigInt) -> BigInt, _) = match part {
        Part::Quotient => (|x, y| x / y, "quotient"),
        Part::Remainder => (|x, y| x % y, "remainder"),
    };
    if y != BigInt::from(0) {
        if let Err(words) = judge(&answer, &x, &y, oracle, what) {
            panic!("{words}");
        }
    }
    Ok(answer)
}

/// Whether `answer` is `oracle`'s on `x` and `y`; the words of the
/// difference where it is not.
fn judge(
    answer: &Large,
    x: &BigInt,
    y: &BigInt,
    oracle: fn(&BigInt, &BigInt) -> BigInt,
    what: &str,
) -> Result<(), String> {
    if num_bigint_of(answer) == oracle(x, y) {
        return Ok(());
    }
    Err(format!(
        "the engine's {what} of {} bits by {} is not num-bigint's",
        x.bits(),
        y.bits()
    ))
}

/// `door`'s answer on `a` and `b`, which is `oracle`'s on the same values
/// or the test fails here.
fn held(
    (a, b, rungs): (Large, Large, Rungs),
    door: Door,
    oracle: fn(&BigInt, &BigInt) -> BigInt,
    what: &str,
) -> Result<Large, TryReserveError> {
    let operands = (!b.mag.is_empty()).then(|| (num_bigint_of(&a), num_bigint_of(&b)));
    let answer = door(a, b, rungs)?;
    if let Some((x, y)) = operands {
        if let Err(words) = judge(&answer, &x, &y, oracle, what) {
            panic!("{words}");
        }
    }
    Ok(answer)
}

fn value(negative: bool, mag: &[Limb]) -> Large {
    Large::from_parts(negative, mag.to_vec())
}

/// The doors answer as the engine's own on each sign pair, and a refusal
/// and a zero divisor pass through as the engine gives them.
#[test]
fn the_held_doors_answer_as_the_engines_own_514() {
    let (a, b) = ([7, 0, 9, 3], [5, 11]);
    for (na, nb) in [(false, false), (false, true), (true, false), (true, true)] {
        let (x, y) = (value(na, &a), value(nb, &b));
        assert_eq!(
            div(x.clone(), y.clone(), Rungs::Every).unwrap(),
            engine::div(x.clone(), y.clone(), Rungs::Every).unwrap()
        );
        assert_eq!(
            rem(x.clone(), y.clone(), Rungs::Every).unwrap(),
            engine::rem(x, y, Rungs::Every).unwrap()
        );
    }
    let (x, zero) = (value(false, &a), value(false, &[]));
    assert!(
        div(x.clone(), zero.clone(), Rungs::Every).is_err()
            && rem(x.clone(), zero, Rungs::Every).is_err()
    );
    let y = value(false, &b);
    super::with_engine_ceiling(0, || {
        assert!(
            div(x.clone(), y.clone(), Rungs::Every).is_err()
                && rem(x.clone(), y.clone(), Rungs::Every).is_err()
        );
    });
}

/// The reading the comparison stands on: the limbs' bytes from the lowest
/// up, and the sign; zero has none.
#[test]
fn a_value_is_read_from_its_limbs_and_its_sign_514() {
    assert_eq!(num_bigint_of(&value(false, &[])), BigInt::from(0));
    assert_eq!(num_bigint_of(&value(false, &[5])), BigInt::from(5));
    assert_eq!(num_bigint_of(&value(true, &[5])), BigInt::from(-5));
    let two_limbs = (BigInt::from(3) << Limb::BITS) + 7;
    assert_eq!(num_bigint_of(&value(false, &[7, 3])), two_limbs);
    assert_eq!(num_bigint_of(&value(true, &[7, 3])), -two_limbs);
}

/// The judgment of an answer, each wrong one in its words: 100 over 7 is 14
/// and leaves 2, -100 over 7 is -14 and leaves -2 (the dividend's sign);
/// one off the quotient, a remainder of the wrong sign and a quotient of
/// zero, which never ends Euclid's loop, are each refused.
#[test]
fn a_wrong_answer_is_refused_in_its_words_514() {
    let n = |v: i64| BigInt::from(v);
    let quotient = |answer: &Large, x: i64| judge(answer, &n(x), &n(7), |x, y| x / y, "quotient");
    let remainder = |answer: &Large, x: i64| judge(answer, &n(x), &n(7), |x, y| x % y, "remainder");
    assert_eq!(quotient(&value(false, &[14]), 100), Ok(()));
    assert_eq!(quotient(&value(true, &[14]), -100), Ok(()));
    assert_eq!(remainder(&value(false, &[2]), 100), Ok(()));
    assert_eq!(remainder(&value(true, &[2]), -100), Ok(()));
    let words = |what: &str| {
        Err(format!(
            "the engine's {what} of 7 bits by 3 is not num-bigint's"
        ))
    };
    assert_eq!(quotient(&value(false, &[13]), 100), words("quotient"));
    assert_eq!(quotient(&value(false, &[14]), -100), words("quotient"));
    assert_eq!(quotient(&Large::default(), 100), words("quotient"));
    assert_eq!(remainder(&value(false, &[2]), -100), words("remainder"));
    assert_eq!(remainder(&value(false, &[9]), 100), words("remainder"));
}
