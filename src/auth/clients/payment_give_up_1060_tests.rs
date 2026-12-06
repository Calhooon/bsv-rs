#![cfg(test)]
//! #1060: the sentence a paid request gives up in names the bound that
//! decided: the caller's ceiling, or the timer's where the ceiling is above
//! the longest delay every target's timer holds.

use super::*;

fn prepared() -> PaymentData {
    PaymentData {
        satoshis: 7,
        server: "02fe8d1eb1bcb3432b1db5833ff5f2226d9cb5e65cee430558c18ed3a3c86ce1af".into(),
        prefix: "BAUG".into(),
        suffix: "c3VmZml4".into(),
        transaction: "dHg".into(),
        txid: None,
        attempts: 1,
        maximum: 3,
    }
}

#[test]
fn the_give_up_names_the_timers_bound_above_it_1060() {
    let text = waits_too_long("https://a.example", &prepared(), 2_147_484, Some(u64::MAX));
    assert!(
        text.contains("wait 2147484 seconds, above the 2147483647 milliseconds accepted"),
        "{text}"
    );
}

#[test]
fn the_give_up_names_the_callers_ceiling_below_it_1060() {
    let text = waits_too_long("https://a.example", &prepared(), 600, Some(5_000));
    assert_eq!(
        text,
        "Paid request to https://a.example was asked to wait 600 seconds, above the 5000 \
         milliseconds accepted, after 1/3 attempts. Sent 7 satoshis to \
         02fe8d1eb1bcb3432b1db5833ff5f2226d9cb5e65cee430558c18ed3a3c86ce1af."
    );
}
