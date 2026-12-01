//! The order of the reference's option checks (#1168), beside `core_tests.rs`
//! for its line ceiling.
#![cfg(test)]

use super::*;

const SHA1_SECRET: &[u8] = b"12345678901234567890";

// The order of the reference's checks (`withDefaultValidateOptions` reads the
// skew before `withDefaultOptions` reads the digit count, which it reads before
// the period): of two faults the earlier is named.
#[test]
fn the_digit_count_is_named_before_the_period_1168() {
    let options = TotpOptions {
        digits: 0,
        period: 0,
        ..Default::default()
    };
    assert_eq!(
        Totp::generate(SHA1_SECRET, Some(options)),
        Err(crate::Error::TotpError(
            "TOTP digits must be an integer between 1 and 10.".to_string()
        ))
    );
}

#[test]
fn the_skew_is_named_before_the_digit_count_1168() {
    let validate_options = TotpValidateOptions {
        options: TotpOptions {
            digits: 11,
            period: 0,
            ..Default::default()
        },
        skew: 101,
    };
    assert_eq!(
        Totp::validate(SHA1_SECRET, "000000", Some(validate_options)),
        Err(crate::Error::TotpError(
            "TOTP skew must be an integer between 0 and 100.".to_string()
        ))
    );
}
