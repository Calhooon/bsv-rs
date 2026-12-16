//! What `BigNumber`'s short operations ask of the allocator (#514): no copy
//! of an operand they only read.

#![cfg(test)]
use super::*;

/// `BigNumber`'s short operations copy no operand they do not write into:
/// a product of two 32-byte values asks for its product alone (it asked for
/// a copy of each operand too); a sum of two 32-byte values for one buffer,
/// the longer operand's copy, which no carry grows (it asked for a copy and
/// then grew it by a limb); a quotient of a value twice that length by one
/// of 32 bytes for the dividend's copy with its spare limb, the divisor's
/// copy and the quotient (the dividend's copy was grown by a limb). The
/// operands are sized in bytes, four limbs on 64-bit pointers and eight on
/// 32-bit ones, so each is past the small range on both widths and the
/// counts are the same on each: four 32-bit limbs with the top two bits
/// clear are below 2^126, a small value, whose sum with itself reserves
/// nothing.
#[test]
fn short_bignumber_operations_copy_no_operand_they_do_not_write_514() {
    const OPERAND_BYTES: usize = 32;
    const LEN: usize = OPERAND_BYTES / LIMB_BYTES;
    let mut rng = Rng(23);
    // each top limb's top two bits clear, so no sum carries past its top limb
    let mut short = |len| {
        let mut l = limbs(&mut rng, len, Kind::Random);
        if let Some(top) = l.last_mut() {
            *top = (*top >> 2) | 1;
        }
        l
    };
    let a = value(false, &short(LEN));
    let b = value(true, &short(LEN));
    let wide = value(false, &short(2 * LEN));
    let (x, y, w) = (bn(&a), bn(&b), bn(&wide));
    assert_eq!(reservations(|| drop(x.mul(&y))), 1, "product");
    assert_eq!(reservations(|| drop(x.mul(&x))), 1, "square");
    assert_eq!(reservations(|| drop(x.add(&x))), 1, "sum");
    assert_eq!(reservations(|| drop(w.add(&x))), 1, "sum, longer left");
    assert_eq!(reservations(|| drop(x.add(&w))), 1, "sum, longer right");
    assert_eq!(reservations(|| drop(w.sub(&x))), 1, "difference");
    assert_eq!(
        reservations(|| drop(x.sub(&w))),
        1,
        "difference, longer right"
    );
    assert_eq!(reservations(|| drop(w.div(&y))), 3, "quotient");
    assert_eq!(reservations(|| drop(w.mod_floor(&y))), 3, "remainder");
    // and every answer is the oracle's
    let (big_a, big_b, big_w) = (
        to_bigint(&a).unwrap(),
        to_bigint(&b).unwrap(),
        to_bigint(&wide).unwrap(),
    );
    assert_eq!(*x.mul(&y).as_bigint(), &big_a * &big_b);
    assert_eq!(*x.add(&w).as_bigint(), &big_a + &big_w);
    assert_eq!(*x.sub(&w).as_bigint(), &big_a - &big_w);
    assert_eq!(*w.div(&y).as_bigint(), &big_w / &big_b);
    assert_eq!(*w.mod_floor(&y).as_bigint(), &big_w % &big_b);
}
