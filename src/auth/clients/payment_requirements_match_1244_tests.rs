#![cfg(test)]
//! #1244: a request authorizes one payment and reuses it only while the
//! answer's payment requirements hold. `requirements_match` reports whether a
//! later answer's amount, paying-server identity and derivation prefix still
//! match the prepared payment; a change in any one stops the request. The
//! amount and the prefix changes are also pinned end to end in
//! `tests/auth_fetch_423_payment.rs`; the paying-server identity is the
//! session-verified sender, invariant across a request's answers, so this is
//! the pin that a later edit cannot drop silently.

use super::*;

fn prepared() -> PaymentData {
    PaymentData {
        satoshis: 7,
        server: "02fe8d1eb1bcb3432b1db5833ff5f2226d9cb5e65cee430558c18ed3a3c86ce1af".into(),
        prefix: "BAUG".into(),
        suffix: "c3VmZml4".into(),
        transaction: "dHg".into(),
        txid: None,
        attempts: 0,
        maximum: 3,
    }
}

#[test]
fn a_matching_answer_reuses_the_prepared_payment_1244() {
    let held = prepared();
    assert!(requirements_match(
        &held,
        held.satoshis,
        &held.server,
        &held.prefix
    ));
}

#[test]
fn a_changed_amount_does_not_match_the_prepared_payment_1244() {
    let held = prepared();
    assert!(!requirements_match(
        &held,
        held.satoshis + 1,
        &held.server,
        &held.prefix
    ));
}

#[test]
fn a_changed_paying_server_does_not_match_the_prepared_payment_1244() {
    let held = prepared();
    let other = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    assert_ne!(held.server, other);
    assert!(!requirements_match(
        &held,
        held.satoshis,
        other,
        &held.prefix
    ));
}

#[test]
fn a_changed_derivation_prefix_does_not_match_the_prepared_payment_1244() {
    let held = prepared();
    assert!(!requirements_match(
        &held,
        held.satoshis,
        &held.server,
        "BQYH"
    ));
}
