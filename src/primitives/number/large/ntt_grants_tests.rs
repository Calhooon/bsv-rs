//! `ntt.rs`'s reservations counted (#514, the design's step L3): each
//! reservation of the transform refused in turn by a count of grants, and
//! the split's depth bound one level under it, read by the reservations the
//! halves ask.

#![cfg(test)]
use super::super::super::with_engine_grants;
use super::*;

/// Each reservation of the transform refused in turn is an `Err`, by a
/// count of grants: a ceiling reaches only the first of the buffers of one
/// size, so the later residues, the other operand's buffer and the peel's
/// small buffers were refused by no ceiling. The tables built first, a
/// product asks for its own buffer, the three residues, the other operand's
/// (none for a square), the peel's three (none without a peel), or for the
/// block form the three kept transforms and the three of a block.
#[test]
fn each_transform_reservation_refused_in_turn_is_an_err_514() {
    let mut rng = Rng(23);
    // (longer, shorter, square, the plan's form, the reservations)
    for (la, lb, square, form, want) in [
        (515, 512, false, "whole with a peel", 8),
        (512, 512, false, "whole", 5),
        (512, 512, true, "square", 4),
        (6 * 512, 512, false, "blocks", 7),
    ] {
        let a = limbs(&mut rng, la, Kind::Random);
        let b = if square {
            a.clone()
        } else {
            limbs(&mut rng, lb, Kind::AllOnes)
        };
        let chosen = plan(la, lb, square, NTT_MAX_LOG);
        let named = match chosen {
            Plan::Whole { peel: 0, .. } if square => "square",
            Plan::Whole { peel: 0, .. } => "whole",
            Plan::Whole { .. } => "whole with a peel",
            Plan::Blocks { .. } => "blocks",
            Plan::Split => "split",
        };
        assert_eq!(named, form, "{la}x{lb}");
        let want_product = oracle(&a, &b);
        // the tables built for this length
        assert_eq!(
            trimmed(mag_mul_ntt(&a, &b, NTT_MAX_LOG).unwrap()),
            want_product
        );
        let mut asked = 0;
        let got = with_engine_grants(usize::MAX, || {
            let p = mag_mul_ntt(&a, &b, NTT_MAX_LOG);
            asked = usize::MAX - super::super::super::GRANTS.with(std::cell::Cell::get);
            p
        });
        assert_eq!(trimmed(got.unwrap()), want_product, "{form}");
        assert_eq!(asked, want, "{form}: the reservations asked");
        for grants in 0..want {
            assert!(
                with_engine_grants(grants, || mag_mul_ntt(&a, &b, NTT_MAX_LOG)).is_err(),
                "{form}: refused after {grants} grants"
            );
        }
    }
}

/// One level under the split's depth bound a product splits once and each
/// half is the rungs below the transform: the halves ask for a product and a
/// scratch each, so a split that handed its depth down unchanged (and split
/// again, by the transform) asks for more.
#[test]
fn one_level_under_the_split_depth_splits_once_514() {
    let mut rng = Rng(31);
    let a = limbs(&mut rng, 90, Kind::AllOnes);
    let b = limbs(&mut rng, 70, Kind::Random);
    let want = oracle(&a, &b);
    let mut asked = 0;
    let mut out = vec![0; 160];
    with_engine_grants(usize::MAX, || {
        mul_add(&mut out, &a, &b, 6, NTT_SPLIT_DEPTH - 1).unwrap();
        asked = usize::MAX - super::super::super::GRANTS.with(std::cell::Cell::get);
    });
    assert_eq!(trimmed(out), want);
    // the two halves (45 and 45 limbs beside 70), each a Karatsuba product:
    // its buffer and its scratch
    assert_eq!(asked, 4);
}
