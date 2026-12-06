#![cfg(test)]
#![allow(clippy::unwrap_used, clippy::expect_used)] // test code

//! The two `x-bsv-auth-signature` readers agree with a plain oracle (#1313).

use super::super::decode_signature_header;
use super::signature;
use crate::primitives::{from_hex, to_hex};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};

/// The signature header is read by two doors: the message-header helper
/// (`decode_signature_header`) and the live response reader (`signature`), which
/// calls the same form check. This generated test pins both against a plain oracle
/// (the definition: a nonempty, even-length, at-most-2048-character all-hex
/// string, decoded with `from_hex`) over a small alphabet of shapes built by the
/// crate's own writer, so neither drifts from the other or from the reference's
/// even-length hex. (The live reader also trims per fetch's joined-value rule, so
/// surrounding white space is out of this comparison.)
#[test]
fn the_two_signature_header_readers_agree_with_the_oracle_1313() {
    let url = "https://example.test";
    let name = HeaderName::from_static("x-bsv-auth-signature");

    let mut shapes: Vec<String> = [0usize, 1, 2, 32, 71, 72, 1024, 1025]
        .into_iter()
        .map(|len| to_hex(&vec![0xABu8; len]))
        .collect();
    shapes.extend(["zz", "++++", "a/a=", "abc", "deadbee", "DEADBEEF"].map(String::from));

    for text in shapes {
        let oracle: Option<Vec<u8>> = (!text.is_empty()
            && text.len() <= 2048
            && text.len().is_multiple_of(2)
            && text.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .then(|| from_hex(&text).unwrap());

        let helper = decode_signature_header(&text).ok();

        let mut map = HeaderMap::new();
        map.insert(&name, HeaderValue::from_str(&text).unwrap());
        let live = signature(url, &map).ok();

        assert_eq!(helper, oracle, "helper reader vs oracle on {text:?}");
        assert_eq!(live, oracle, "live reader vs oracle on {text:?}");
        assert_eq!(helper, live, "the two readers agree on {text:?}");
    }
}

/// The two readers' one intended difference: the live response reader trims a
/// header value's surrounding white space before the hex gate (fetch joins
/// repeated values and the reader follows its `trim_ascii` rule), while the
/// message-header helper reads the caller's text as given and declines a value
/// that is not all-hex. This pins that difference, so a later edit cannot make
/// the helper trim or the live reader stop trimming without a red test.
#[test]
fn the_helper_declines_surrounding_white_space_the_live_reader_trims_1313() {
    // The helper reads a plain string and declines any surrounding white space,
    // because a space, tab or newline is not a hex digit.
    for text in [" ab", "ab ", " ab ", "\tab", "ab\n", " ab\n"] {
        assert!(
            decode_signature_header(text).is_err(),
            "the helper declines surrounding white space: {text:?}"
        );
    }

    // The live reader trims a header value's surrounding white space before the
    // hex gate, so a value that is "ab" after trimming decodes to [0xab]. (A
    // header value carries no newline, so the trimmed forms use space and tab.)
    let url = "https://example.test";
    let name = HeaderName::from_static("x-bsv-auth-signature");
    for text in [" ab", "ab ", " ab ", "\tab\t"] {
        let mut map = HeaderMap::new();
        map.insert(&name, HeaderValue::from_str(text).unwrap());
        assert_eq!(
            signature(url, &map).ok(),
            Some(vec![0xab]),
            "the live reader trims and decodes: {text:?}"
        );
    }
}
