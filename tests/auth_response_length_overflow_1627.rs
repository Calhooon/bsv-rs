//! Regression (bsv-rs #1627): the BRC-104 transport payload reader
//! `HttpResponse::from_payload` reads each length as a plain varint (#1489),
//! the all-ones form its empty/missing sentinel. An 8-byte length whose value
//! lies past the signed range, yet is not the all-ones sentinel, was read
//! through a signed reinterpretation that turned it negative; the field,
//! header-count and body readers take a non-positive length as empty, so such
//! a length was folded to an absent field or an empty body and the frame read
//! on. The reader now holds such a value at the signed ceiling, so the field's
//! own bounds refuse it as too long.
//!
//! Each `..._is_refused_1627` is RED on the pre-fix reader (it returned `Ok`
//! with a misread field or body) and GREEN after; the controls guard that the
//! all-ones empty sentinel and an honest response still decode.
#![cfg(feature = "auth")]
#![allow(clippy::unwrap_used)]

use bsv_rs::auth::transports::HttpResponse;

/// The nine bytes of an `0xff` varint carrying `value`: the prefix then the
/// value little-endian. For `value` past the signed range a signed read of
/// those eight bytes is negative yet is not the all-ones empty sentinel.
fn eight_byte_len(value: u64) -> [u8; 9] {
    let mut bytes = [0u8; 9];
    bytes[0] = 0xff;
    bytes[1..].copy_from_slice(&value.to_le_bytes());
    bytes
}

/// The all-ones varint: the empty/missing sentinel the reader reads as -1.
const ALL_ONES: [u8; 9] = [0xff; 9];

/// Values past the signed range that are not the all-ones sentinel: the signed
/// boundary, one past it, and one below the sentinel.
fn past_the_signed_range() -> [u64; 3] {
    [1u64 << 63, (1u64 << 63) + 1, u64::MAX - 1]
}

/// `[request_id: 32][status]`, a 32-byte id then the single-byte status 200.
fn head() -> Vec<u8> {
    let mut payload = vec![0u8; 32];
    payload.push(200);
    payload
}

#[test]
fn an_oversized_body_length_is_refused_1627() {
    for value in past_the_signed_range() {
        let mut payload = head();
        payload.push(0x00); // header count 0
        payload.extend_from_slice(&eight_byte_len(value)); // body length (last field)
        assert!(
            HttpResponse::from_payload(&payload).is_err(),
            "a body length of {value:#x} must be refused, not read as an empty body",
        );
    }
}

#[test]
fn an_oversized_header_count_is_refused_1627() {
    for value in past_the_signed_range() {
        let mut payload = head();
        payload.extend_from_slice(&eight_byte_len(value)); // header count
        payload.extend_from_slice(&ALL_ONES); // body = -1 (empty)
        assert!(
            HttpResponse::from_payload(&payload).is_err(),
            "a header count of {value:#x} must be refused, not read as no headers",
        );
    }
}

#[test]
fn an_oversized_header_value_length_is_refused_1627() {
    for value in past_the_signed_range() {
        let mut payload = head();
        payload.push(0x01); // header count 1
        payload.push(0x01); // key length 1
        payload.push(b'K'); // key "K"
        payload.extend_from_slice(&eight_byte_len(value)); // value length
        payload.extend_from_slice(&ALL_ONES); // body = -1 (empty)
        assert!(
            HttpResponse::from_payload(&payload).is_err(),
            "a header value length of {value:#x} must be refused, not read as an empty value",
        );
    }
}

#[test]
fn the_all_ones_sentinel_and_an_honest_response_still_decode_1627() {
    // The all-ones body length is the empty-body sentinel, read as -1: an
    // empty body, not a refusal.
    let mut payload = head();
    payload.push(0x00); // header count 0
    payload.extend_from_slice(&ALL_ONES); // body length -1 (empty)
    let decoded =
        HttpResponse::from_payload(&payload).expect("the all-ones body length reads as empty");
    assert_eq!(decoded.status, 200);
    assert_eq!(decoded.body, <[u8; 0]>::default());

    // An honest response round-trips.
    let response = HttpResponse {
        request_id: [9u8; 32],
        status: 200,
        headers: vec![("x-bsv-data".to_string(), "abc".to_string())],
        body: b"OK".to_vec(),
    };
    let decoded = HttpResponse::from_payload(&response.to_payload()).unwrap();
    assert_eq!(decoded.status, 200);
    assert_eq!(decoded.headers, response.headers);
    assert_eq!(decoded.body, b"OK");
}
