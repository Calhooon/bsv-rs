//! The base64 argument validator reads a string's length and padding as the
//! reference does (`ts-stack@57c5f130` `validationHelpers.ts:444-462`): padding
//! is legal only in the last two positions, and the length and padding must
//! form a whole base64 quantum, so a non-canonical length is refused and
//! canonical base64 is accepted unchanged. (bsv-rs #1627)
//!
//! Run with: `cargo test --features wallet --test wallet_base64_padding_1627`

#![cfg(feature = "wallet")]

use bsv_rs::wallet::validation::{validate_base64_string, validate_optional_base64_string};

/// A lone padding character, and strings that trim to one, are refused by both
/// doors, as the reference refuses them.
#[test]
fn a_lone_padding_character_is_refused_1627() {
    for input in ["=", " = ", "==", " == ", "===", "a=", "=a", "=0"] {
        assert!(
            validate_base64_string(input, "b", None, None).is_err(),
            "accepted {input:?}"
        );
        assert!(
            validate_optional_base64_string(Some(input), "b", None, None).is_err(),
            "optional accepted {input:?}"
        );
    }
}

/// Canonical base64 of a few whole quanta is accepted, unchanged.
#[test]
fn canonical_base64_is_still_accepted_1627() {
    for input in ["QUFB", "AAA=", "AA==", "SGVsbG8h", "YQ=="] {
        assert_eq!(
            validate_base64_string(input, "b", None, None).as_deref(),
            Ok(input),
            "refused {input:?}"
        );
    }
}

/// The reference's base64 structural verdict, restated plainly from
/// `ts-stack@57c5f130` `validationHelpers.ts:444-462` with signed arithmetic
/// (independent of the validator's `saturating_sub`), ignoring the decoded
/// size bounds this property does not exercise.
fn reference_accepts(s: &str) -> bool {
    let t = s.trim();
    if t.is_empty() {
        return false;
    }
    // `countBase64Padding` (`:444-455`): padding is legal only in the last two
    // positions (`i < value.length - 2`, a signed comparison).
    let len = t.chars().count() as i64;
    let mut padding: i64 = 0;
    for (i, c) in t.chars().enumerate() {
        if matches!(c, 'A'..='Z' | 'a'..='z' | '0'..='9' | '+' | '/') {
            continue;
        }
        if c != '=' || (i as i64) < len - 2 {
            return false;
        }
        padding += 1;
    }
    // `validateBase64Padding` (`:457-462`).
    if padding > 2 {
        return false;
    }
    if padding > 0 && len % 4 != 0 {
        return false;
    }
    let remainder = len % 4;
    remainder == 0 || remainder == 4 - padding
}

/// Every string over the base64-relevant ASCII alphabet, up to five bytes, is
/// accepted or refused exactly as the reference judges it, through both doors.
/// The alphabet is ASCII so a character's index equals its byte offset and a
/// string's character count equals its byte length, the one place the
/// validator (bytes) and the oracle (characters) must meet.
#[test]
fn every_base64_string_is_judged_as_the_reference_judges_it_1627() {
    const ALPHABET: &[u8] = b"Aa0+/= ";
    let mut cases = 0u64;
    for len in 0..=5usize {
        let total = (ALPHABET.len() as u64).pow(len as u32);
        for n in 0..total {
            let mut n = n;
            let mut bytes = Vec::with_capacity(len);
            for _ in 0..len {
                bytes.push(ALPHABET[(n % ALPHABET.len() as u64) as usize]);
                n /= ALPHABET.len() as u64;
            }
            let s = std::str::from_utf8(&bytes).unwrap();
            let got = validate_base64_string(s, "b", None, None).is_ok();
            let want = reference_accepts(s);
            assert_eq!(got, want, "validator and reference disagree on {s:?}");
            let optional = validate_optional_base64_string(Some(s), "b", None, None).is_ok();
            assert_eq!(optional, got, "the optional door differs on {s:?}");
            cases += 1;
        }
    }
    assert_eq!(cases, 19_608, "the generated corpus changed size");
}

/// A non-ASCII argument, carrying a multi-byte character at each position of a
/// short string, is refused through both doors, as the reference refuses it
/// (the character is not base64, whatever the byte length is).
#[test]
fn a_non_ascii_base64_argument_is_refused_1627() {
    for c in ["\u{e9}", "\u{20ac}", "\u{1f600}"] {
        for k in 0..4usize {
            let input = format!("{}{c}{}", "A".repeat(k), "=".repeat(k % 3));
            assert!(
                validate_base64_string(&input, "b", None, None).is_err(),
                "accepted {input:?}"
            );
            assert!(
                validate_optional_base64_string(Some(&input), "b", None, None).is_err(),
                "optional accepted {input:?}"
            );
        }
    }
    // The absent optional is still accepted as none.
    assert_eq!(
        validate_optional_base64_string(None, "b", None, None),
        Ok(None)
    );
}
