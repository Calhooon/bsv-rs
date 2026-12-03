#![no_main]
//! The TOTP doors (#1168): `Totp::generate` and `Totp::validate` on any
//! options, passcode and secret. Byte 0 the digit count, bytes 1-4 the period
//! (`u32`, little-endian), bytes 5-12 the timestamp (`u64`, little-endian,
//! seconds), byte 13 the skew, byte 14 the algorithm (its value modulo 3),
//! byte 15 the secret's length, then the secret and the passcode (UTF-8 with
//! bad sequences replaced). Never panics; an `Err` exactly for an option
//! outside its range (read by the target's own check, not the crate's), in
//! the reference's order and words; a generated code has the digit count's
//! length in ASCII digits and validates at its own time under any skew.
use bsv_rs::totp::{Algorithm, Totp, TotpOptions, TotpValidateOptions};
use bsv_rs::Error;
use libfuzzer_sys::fuzz_target;

const DIGITS: &str = "TOTP digits must be an integer between 1 and 10.";
const PERIOD: &str = "TOTP period must be an integer between 1 and 86400 seconds.";
const SKEW: &str = "TOTP skew must be an integer between 0 and 100.";

fuzz_target!(|data: &[u8]| {
    if data.len() < 16 {
        return;
    }
    let digits = u32::from(data[0]);
    let period = u64::from(u32::from_le_bytes(data[1..5].try_into().unwrap()));
    let timestamp = u64::from_le_bytes(data[5..13].try_into().unwrap());
    let skew = u32::from(data[13]);
    let algorithm = match data[14] % 3 {
        0 => Algorithm::Sha1,
        1 => Algorithm::Sha256,
        _ => Algorithm::Sha512,
    };
    let rest = &data[16..];
    let (secret, passcode) = rest.split_at(usize::from(data[15]).min(rest.len()));
    let passcode = String::from_utf8_lossy(passcode);

    let options = TotpOptions::default()
        .with_digits(digits)
        .with_period(period)
        .with_timestamp(Some(timestamp))
        .with_algorithm(algorithm);
    let validate_options = |skew| {
        TotpValidateOptions::default()
            .with_options(options.clone())
            .with_skew(skew)
    };

    // The options' own verdict, in the reference's order: the digit count
    // before the period, the skew ahead of both at `validate`.
    let options_fault = if !(1..=10).contains(&digits) {
        Some(DIGITS)
    } else if !(1..=86_400).contains(&period) {
        Some(PERIOD)
    } else {
        None
    };
    let validate_fault = if skew > 100 {
        Some(SKEW)
    } else {
        options_fault
    };

    let generated = Totp::generate(secret, Some(options.clone()));
    let validated = Totp::validate(secret, &passcode, Some(validate_options(skew)));
    match options_fault {
        Some(fault) => assert_eq!(generated, Err(refused(fault))),
        None => {
            let code = generated.unwrap();
            assert_eq!(code.len(), digits as usize);
            assert!(code.bytes().all(|b| b.is_ascii_digit()));
            assert_eq!(
                Totp::validate(secret, &code, Some(validate_options(skew.min(100)))),
                Ok(true)
            );
        }
    }
    match validate_fault {
        Some(fault) => assert_eq!(validated, Err(refused(fault))),
        None => {
            // An answer, never a refusal; a passcode of another length never
            // matches.
            let valid = validated.unwrap();
            if passcode.trim().len() != digits as usize {
                assert!(!valid);
            }
        }
    }
});

fn refused(fault: &str) -> Error {
    Error::TotpError(fault.to_string())
}
