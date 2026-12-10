//! `BigNumber::from_hex` and `BigNumber::from_dec_str` accept text forms the
//! reference refuses, a divergence recorded in `docs/DIVERGENCES.md` (#1566).
//!
//! This crate decodes a caller's text through num-bigint's radix reader
//! (`parse_hex_unsigned` wraps `BigUint::parse_bytes`, `parse_dec` is a
//! `BigInt` parse; `src/primitives/bignum_engine.rs`), which skips a `_`
//! between digits and strips a leading `+`; `from_hex` additionally strips a
//! single `0x`/`0X` prefix and, in sequence, a doubled `0x0X` one. The
//! reference (`ts-sdk@9e3ede6b` `BigNumber.ts`: a hexadecimal text through
//! `BigInt('0x' + s)`, a decimal through the per-digit parser) refuses a `_`
//! between digits and any `0x`/`0X` prefix, and strips a leading `+` as this
//! crate does.
//!
//! These tests pin the lenient decode as it stands (0.9.x keeps it; a later
//! minor tightens the `_` and the doubled prefix with a migration note), so it
//! cannot move unseen, and read the divergence row off `docs/DIVERGENCES.md`.
//! They change no behaviour: the forms below decode today and after the record.

#![cfg(feature = "primitives")]
#![allow(clippy::expect_used, clippy::unwrap_used)] // Parse assertions on known-good input.

use bsv_rs::primitives::BigNumber;
use std::path::Path;

/// `docs/DIVERGENCES.md`, read from the crate root.
fn divergence_list() -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("docs/DIVERGENCES.md");
    std::fs::read_to_string(&path).expect("the divergence list reads")
}

#[test]
fn from_hex_accepts_an_underscore_between_digits_1566() {
    // Underscore grouping the reference refuses; the number is the clean one.
    assert_eq!(BigNumber::from_hex("f_f").unwrap().to_dec_string(), "255");
    assert_eq!(
        BigNumber::from_hex("dead_beef").unwrap().to_dec_string(),
        "3735928559"
    );
}

#[test]
fn from_hex_accepts_a_doubled_prefix_1566() {
    // `0x` then `0X` stripped in sequence; the reference refuses any prefix.
    assert_eq!(
        BigNumber::from_hex("0x0Xff").unwrap().to_dec_string(),
        "255"
    );
}

#[test]
fn from_hex_accepts_a_leading_plus_as_the_reference_does_1566() {
    // Parity: the reference strips a leading `+` too. Pinned as a guard so a
    // later tightening does not refuse an input the reference accepts.
    assert_eq!(BigNumber::from_hex("+ff").unwrap().to_dec_string(), "255");
}

#[test]
fn from_hex_accepts_a_single_prefix_a_documented_convenience_1566() {
    // The crate's own documented convenience (the function's doc example);
    // pinned as a guard so a later tightening keeps it.
    assert_eq!(BigNumber::from_hex("0xff").unwrap().to_dec_string(), "255");
    assert_eq!(BigNumber::from_hex("0Xff").unwrap().to_dec_string(), "255");
}

#[test]
fn from_dec_str_accepts_an_underscore_between_digits_1566() {
    assert_eq!(
        BigNumber::from_dec_str("1_000").unwrap().to_dec_string(),
        "1000"
    );
}

#[test]
fn from_dec_str_accepts_a_leading_plus_as_the_reference_does_1566() {
    // Parity guard, as the hex one.
    assert_eq!(BigNumber::from_dec_str("+5").unwrap().to_dec_string(), "5");
}

#[test]
fn the_divergence_is_recorded_1566() {
    let list = divergence_list();
    assert!(
        list.contains("the lenient parse, recorded"),
        "docs/DIVERGENCES.md records the BigNumber string-parse leniency"
    );
}
