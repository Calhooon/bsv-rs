//! The skew window at the two ends of the counter's range (#1168), beside
//! `core_tests.rs` for its line ceiling.
#![cfg(test)]

use super::*;

const SHA1_SECRET: &[u8] = b"12345678901234567890";

/// The code at `counter`, ten digits, a period of one second (so the
/// timestamp is the counter).
fn code_at(counter: u64) -> String {
    Totp::generate(SHA1_SECRET, Some(at(counter))).unwrap()
}

fn at(counter: u64) -> TotpOptions {
    TotpOptions {
        digits: 10,
        period: 1,
        timestamp: Some(counter),
        ..Default::default()
    }
}

fn validated_at(counter: u64, skew: u32, passcode: &str) -> bool {
    let options = TotpValidateOptions {
        options: at(counter),
        skew,
    };
    Totp::validate(SHA1_SECRET, passcode, Some(options)).unwrap()
}

// A step of the window past the top of the counter's range is skipped (the
// reference never reaches that top: it refuses the timestamp first,
// `totp.ts:170-177`): the code of counter 0 is not accepted at the top
// counter, which a wrapped step accepted.
#[test]
fn a_window_at_the_top_of_the_counter_does_not_wrap_to_zero_1168() {
    let top = u64::MAX;
    let wrapped = code_at(0);
    assert_ne!(wrapped, code_at(top));
    assert_ne!(wrapped, code_at(top - 1));
    assert!(!validated_at(top, 1, &wrapped));
    // The whole window the range allows is still read.
    assert!(validated_at(top, 1, &code_at(top)));
    assert!(validated_at(top, 1, &code_at(top - 1)));
    // One step below the top, the step up is inside the range and read; two
    // steps up is not, and the code of counter 0 stays refused.
    assert!(validated_at(top - 1, 2, &code_at(top)));
    assert!(!validated_at(top - 1, 2, &wrapped));
    // The widest window at the top reads none of the counters 0 to 99.
    for counter in 0..100 {
        assert!(!validated_at(top, 100, &code_at(counter)));
    }
}

// A step of the window below counter 0 is skipped, as the reference skips it
// (`totp.ts:91`): the code of the top counter is not accepted at counter 0.
#[test]
fn a_window_at_the_bottom_of_the_counter_does_not_wrap_to_the_top_1168() {
    let wrapped = code_at(u64::MAX);
    assert_ne!(wrapped, code_at(0));
    assert_ne!(wrapped, code_at(1));
    assert!(!validated_at(0, 1, &wrapped));
    assert!(validated_at(0, 1, &code_at(0)));
    assert!(validated_at(0, 1, &code_at(1)));
    // One step above the bottom, the step down is inside the range and read.
    assert!(validated_at(1, 2, &code_at(0)));
    assert!(!validated_at(1, 2, &wrapped));
    for step in 0..100 {
        assert!(!validated_at(0, 100, &code_at(u64::MAX - step)));
    }
}
