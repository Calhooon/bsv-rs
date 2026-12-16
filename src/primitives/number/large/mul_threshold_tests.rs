//! `mul.rs`'s door to the transform (#514, the design's steps L3 and L4): a
//! product at the transform's threshold leaves the rungs, one limb under it
//! stays, each held by what it asks of the allocator.

#![cfg(test)]
use super::*;

/// A product at or past the transform's threshold leaves `mul.rs`'s
/// rungs for the transform: its answer is `num-bigint`'s, and a refusal there
/// is an `Err` too.
#[test]
fn a_product_at_the_transform_threshold_leaves_the_rungs_514() {
    let mut rng = Rng(13);
    let a = value(false, &limbs(&mut rng, MUL_NTT_THRESHOLD, Kind::AllOnes));
    let b = value(true, &limbs(&mut rng, MUL_NTT_THRESHOLD + 3, Kind::Random));
    case(&a, &b);
    with_engine_ceiling(0, || assert!(mul(a.clone(), b.clone()).is_err()));
    // which path a product took, by what it asks of the allocator (the
    // tables built above): the transform, on either width, asks for its
    // three residues and the other operand's buffer, each on its own, beside
    // its product, more than the rungs' two and the bridge's three
    assert!(reservations(|| drop(mul(a.clone(), b.clone()))) > 3);
    let under = value(
        false,
        &limbs(&mut rng, MUL_NTT_THRESHOLD - 1, Kind::AllOnes),
    );
    assert_eq!(reservations(|| drop(mul(under.clone(), b.clone()))), 2);
}

/// A square leaves the rungs at its own threshold, not the product's: one
/// limb under `SQR_NTT_THRESHOLD` it stays on the rungs (the product and the
/// scratch), at it it takes the transform (more than the rungs' two
/// reservations and the bridge's three).
#[cfg(target_pointer_width = "64")]
#[test]
fn a_square_leaves_the_rungs_at_its_own_threshold_514() {
    let mut rng = Rng(17);
    let under = value(false, &limbs(&mut rng, SQR_NTT_THRESHOLD - 1, Kind::Random));
    case(&under, &under);
    assert_eq!(reservations(|| drop(mul(under.clone(), under.clone()))), 2);
    let at = value(false, &limbs(&mut rng, SQR_NTT_THRESHOLD, Kind::Random));
    case(&at, &at);
    assert!(reservations(|| drop(mul(at.clone(), at.clone()))) > 3);
}

/// The transform's thresholds as the instruction counts set them, one limb
/// under, at and past each, for every operation that reads them: the
/// product and the square (each operand all ones, random, and one of each),
/// and the divide and the remainder whose divisor and quotient sit there
/// (a dividend of twice the length), each against `num-bigint`; a product of
/// the bench's 4 KiB stays on the rungs (the product and the scratch alone).
#[test]
fn the_transforms_counted_thresholds_answer_as_num_bigint_on_every_side_514() {
    use crate::primitives::number::large::{div, rem};
    let mut rng = Rng(0x5140_1024_0000_0001);
    let mut cases = 0;
    for t in [MUL_NTT_THRESHOLD, SQR_NTT_THRESHOLD] {
        for n in [t - 1, t, t + 1] {
            for kind in KINDS {
                let a = value(rng.next() & 1 == 1, &limbs(&mut rng, n, kind));
                let b = value(rng.next() & 1 == 1, &limbs(&mut rng, n, Kind::Random));
                case(&a, &b);
                square_case(&a);
                let long = value(rng.next() & 1 == 1, &limbs(&mut rng, 2 * n, kind));
                let want = to_bigint(&long).unwrap();
                let by = to_bigint(&a).unwrap();
                let q = div(long.clone(), a.clone()).unwrap();
                assert_eq!(to_bigint(&q).unwrap(), &want / &by, "{n} limbs");
                let r = rem(long, a).unwrap();
                assert_eq!(to_bigint(&r).unwrap(), &want % &by, "{n} limbs");
                cases += 4;
            }
        }
    }
    assert_eq!(cases, 2 * 3 * KINDS.len() * 4);
    #[cfg(target_pointer_width = "64")]
    {
        let a = value(false, &limbs(&mut rng, 512, Kind::Random));
        let b = value(false, &limbs(&mut rng, 512, Kind::Random));
        assert_eq!(reservations(|| drop(mul(a.clone(), b.clone()))), 2);
    }
}
