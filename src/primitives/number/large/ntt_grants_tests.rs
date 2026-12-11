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

/// A product builds the tables for the transform length it takes, no more
/// and no fewer: 8 by 7 limbs is one transform of 2^4 words, so each of the
/// six tables holds 16 entries. A thread of its own: its tables start empty.
#[test]
fn a_product_builds_the_tables_of_its_own_transform_length_514() {
    std::thread::spawn(|| {
        let a = vec![Limb::MAX; 8];
        assert_eq!(
            plan(8, 7, false, NTT_MAX_LOG),
            Plan::Whole {
                log: 4,
                bits: 64,
                peel: 0
            }
        );
        assert_eq!(table_entries(), 0);
        assert_eq!(
            trimmed(mag_mul_ntt(&a, &a[..7], NTT_MAX_LOG).unwrap()),
            oracle(&a, &a[..7])
        );
        assert_eq!(table_entries(), 6 * 16);
    })
    .join()
    .unwrap();
}

/// A block form cheaper than the whole product, both within the buffers'
/// limit, is the plan: 31 by 1 limbs in two blocks of 16 at 2^4 is 80
/// transform words of work, the whole product at 2^5 is 96.
#[test]
fn a_cheaper_block_form_within_the_limit_is_the_plan_514() {
    let want = Plan::Blocks {
        log: 4,
        bits: 64,
        block: 16,
    };
    assert_eq!(plan(31, 1, false, NTT_MAX_LOG), want);
    assert_eq!(plan(1, 31, false, NTT_MAX_LOG), want);
    let mut rng = Rng(41);
    let a = limbs(&mut rng, 31, Kind::Random);
    let b = limbs(&mut rng, 1, Kind::AllOnes);
    assert_eq!(
        trimmed(mag_mul_ntt(&a, &b, NTT_MAX_LOG).unwrap()),
        oracle(&a, &b)
    );
}

/// The block form at the most terms its width admits is listed, and none
/// past it: 3000 by 2862 limbs at 2^11 has no block below 90 bits (the
/// shorter's 2036 coefficients there leave 13 words of 2049), and 13 is the
/// most terms a 90-bit coefficient may sum.
#[test]
fn a_block_form_at_the_most_terms_its_width_admits_is_listed_514() {
    let at_11: Vec<_> = block_plans(3000, 2862, 12)
        .filter(|(p, _)| matches!(p, Plan::Blocks { log: 11, .. }))
        .collect();
    let want = Plan::Blocks {
        log: 11,
        bits: 90,
        block: 13,
    };
    assert_eq!(at_11, [(want, 165)]);
    assert_eq!(MAX_TERMS[(90 - MIN_BITS) as usize], 13);
    for (p, _) in block_plans(3000, 2862, 12) {
        let Plan::Blocks { bits, block, .. } = p else {
            panic!("{p:?}");
        };
        let cb = count(2862, bits);
        assert!(
            block.min(cb) as u64 <= MAX_TERMS[(bits - MIN_BITS) as usize],
            "{p:?}"
        );
    }
}
