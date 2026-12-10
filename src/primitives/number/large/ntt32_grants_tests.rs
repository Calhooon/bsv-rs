//! `ntt32.rs`'s reservations counted (#514, the design's step L4): each
//! reservation of the 32-bit transform refused in turn by a count of grants.

#![cfg(test)]
use super::super::super::with_engine_grants;
use super::*;

/// Each reservation of the 32-bit transform refused in turn is an `Err`, by
/// a count of grants as well as by a ceiling: the tables built first, a
/// product asks for its own buffer and each buffer its plan holds, one by
/// one (the whole form's three residues, its three peels when it peels and
/// the other operand's transform, which a square does not ask for; the
/// block form's six), and nothing else.
#[test]
fn each_32_bit_transform_reservation_refused_in_turn_is_an_err_514() {
    let mut words = Words(29);
    let shapes = [
        (1100, 1024, "whole"),
        (40_000, 1024, "blocks"),
        (1100, 1100, "square"),
    ];
    for (la, lb, form) in shapes {
        let square = form == "square";
        let a = words.operand(la, Drawn);
        let b = if square {
            a.clone()
        } else {
            words.operand(lb, Ones)
        };
        let (named, buffers) = match plan_of(la, lb, square) {
            // a square transforms its one operand: no other operand's buffer
            Plan::Whole { peel, .. } if square => ("square", 3 + if peel > 0 { 3 } else { 0 }),
            Plan::Whole { peel, .. } => ("whole", 3 + if peel > 0 { 3 } else { 0 } + 1),
            Plan::Blocks { .. } => ("blocks", 6),
            Plan::Split => ("split", 0),
        };
        assert_eq!(named, form, "{la}x{lb}");
        let want = number(&a) * number(&b);
        // the tables built for this length
        assert_eq!(
            BigUint::new(mag_mul_ntt(&a, &b, NTT_MAX_LOG).unwrap()),
            want
        );
        let mut asked = 0;
        let got = with_engine_grants(usize::MAX, || {
            let p = mag_mul_ntt(&a, &b, NTT_MAX_LOG);
            asked = usize::MAX - super::super::super::GRANTS.with(std::cell::Cell::get);
            p
        });
        assert_eq!(BigUint::new(got.unwrap()), want, "{form}");
        assert_eq!(asked, 1 + buffers, "{form}: the reservations asked");
        for grants in 0..asked {
            assert!(
                with_engine_grants(grants, || mag_mul_ntt(&a, &b, NTT_MAX_LOG)).is_err(),
                "{form}: refused after {grants} grants"
            );
        }
    }
}
