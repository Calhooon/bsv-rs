//! #1679: `BigNumber::mod_inverse` and `BigNumber::mod_pow` against the
//! reference's answers, run and recorded cell by cell:
//! `vectors/bignum_modular_reference_1679.json`
//! (`support/bignum_modular_reference_1679.mjs`, Node v22.18.0, the reference
//! bundled at `ts-stack@0eb7779e79`, `@bsv/sdk` 4.2.3). A row holds the call,
//! and the reference's answer or the words it threw. The inverse is its
//! `BigNumber.invm`; it has no modular power on its number type, so the power
//! is taken through its reduction context (`toRed`, `redPow`, `fromRed`).
//!
//! This crate answers as recorded for every cell but the enumerated ones
//! below, each with this crate's answer: an inverse the reference refuses is
//! `None` here, and where the reference refuses a power this crate answers a
//! residue. The lists' lengths are pinned, and a listed cell whose recorded
//! answer equals this crate's fails, so no row outlives its difference.

#![cfg(feature = "primitives")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code: a failed unwrap is the test failing

use bsv_rs::primitives::BigNumber;
use serde_json::Value;

const VECTOR: &str = include_str!("vectors/bignum_modular_reference_1679.json");

/// `(operand, modulus, this crate's answer)`: the inverse cells where the
/// reference answers another number. It answers 1 for both; this crate
/// answers 6 (`-1 * 6 = -6 = 1 (mod 7)`, `-8 * 6 = -48 = 1 (mod 7)`).
const INVERSE_DIFFERENCES: &[(i64, i64, i64)] = &[(-1, 7, 6), (-8, 7, 6)];

/// `(base, exponent, modulus, this crate's answer)`: the power cells the
/// reference refuses ("toRed works only with positives" for a negative base,
/// "modulus must be greater than 1" for a modulus below two), where this
/// crate answers the residue in `[0, |modulus|)`.
const POWER_DIFFERENCES: &[(i64, i64, i64, i64)] = &[
    (-3, 5, 7, 2),
    (-3, 4, 7, 4),
    (3, 5, -7, 5),
    (-3, 5, -7, 2),
    (-3, 4, -7, 4),
    (-3, 0, 7, 1),
    (3, 0, -7, 1),
    (3, 0, 1, 0),
    (3, 5, 1, 0),
    (0, 0, 1, 0),
    (-3, 0, 1, 0),
    (3, 0, -1, 0),
    (3, 5, -1, 0),
    (-2, 3, -1, 0),
    (-10, 3, 7, 1),
    (10, 3, -7, 6),
];

fn n(v: i64) -> BigNumber {
    BigNumber::from_i64(v)
}

fn cells(member: &str) -> Vec<Value> {
    let vector: Value = serde_json::from_str(VECTOR).unwrap();
    vector[member].as_array().unwrap().clone()
}

fn int(cell: &Value, member: &str) -> i64 {
    cell[member].as_i64().unwrap()
}

/// The reference's answer as a number, `None` where it threw.
fn recorded(cell: &Value) -> Option<BigNumber> {
    if cell["ok"].as_bool().unwrap() {
        Some(BigNumber::from_dec_str(cell["answer"].as_str().unwrap()).unwrap())
    } else {
        assert!(!cell["error"].as_str().unwrap().is_empty());
        None
    }
}

#[test]
fn the_vector_names_its_run_and_holds_every_cell_1679() {
    let vector: Value = serde_json::from_str(VECTOR).unwrap();
    let reference = &vector["reference"];
    assert_eq!(reference["repository"], "ts-stack");
    assert_eq!(
        reference["commit"],
        "0eb7779e792bfe724a8ec5c7076c59704eccc414"
    );
    assert_eq!(reference["package"], "@bsv/sdk");
    assert_eq!(reference["version"], "4.2.3");
    assert_eq!(reference["node"], "v22.18.0");
    assert_eq!(cells("inverse").len(), 23);
    assert_eq!(cells("power").len(), 20);
}

#[test]
fn mod_inverse_answers_as_the_reference_ran_but_for_two_stated_cells_1679() {
    assert_eq!(INVERSE_DIFFERENCES.len(), 2);
    let mut stated = 0;
    for cell in cells("inverse") {
        let (a, m) = (int(&cell, "operand"), int(&cell, "modulus"));
        let call = cell["call"].as_str().unwrap();
        let ours = n(a).mod_inverse(&n(m));
        let theirs = recorded(&cell);
        match INVERSE_DIFFERENCES.iter().find(|d| (d.0, d.1) == (a, m)) {
            Some(&(_, _, answer)) => {
                stated += 1;
                assert_eq!(ours, Some(n(answer)), "{call}");
                assert_ne!(ours, theirs, "{call}: a stated difference that is none");
            }
            None => assert_eq!(ours, theirs, "{call}"),
        }
    }
    assert_eq!(stated, INVERSE_DIFFERENCES.len(), "a stated cell is no row");
}

#[test]
fn mod_pow_answers_as_the_reference_ran_and_a_residue_where_it_refuses_1679() {
    assert_eq!(POWER_DIFFERENCES.len(), 16);
    let mut stated = 0;
    for cell in cells("power") {
        let (b, e, m) = (
            int(&cell, "base"),
            int(&cell, "exponent"),
            int(&cell, "modulus"),
        );
        let call = cell["call"].as_str().unwrap();
        let ours = n(b).mod_pow(&n(e), &n(m));
        let theirs = recorded(&cell);
        match POWER_DIFFERENCES
            .iter()
            .find(|d| (d.0, d.1, d.2) == (b, e, m))
        {
            Some(&(_, _, _, answer)) => {
                stated += 1;
                assert_eq!(ours, n(answer), "{call}");
                assert_eq!(theirs, None, "{call}: the reference answers this cell");
            }
            None => assert_eq!(Some(ours), theirs, "{call}"),
        }
    }
    assert_eq!(stated, POWER_DIFFERENCES.len(), "a stated cell is no row");
}
