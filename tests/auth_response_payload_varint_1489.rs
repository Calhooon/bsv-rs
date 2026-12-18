//! The BRC-104 transport payload decoder `HttpResponse::from_payload` reads
//! each length prefix (the status, the header count, each header name and value
//! length, and the body length) as a plain Bitcoin varint: a non-minimal
//! encoding is read for its value, and the all-ones form is read as the empty
//! sentinel. The reference reads a response through its strict reader, which
//! reads every length with `readVarIntNumStrict` and refuses a non-canonical
//! (over-long) encoding `non-canonical varInt` and a value past `2^53 - 1`
//! `number too large to retain precision - use readVarIntBn` (`ts-stack@edf6e03`
//! `packages/sdk/src/auth/clients/AuthFetch.ts:428-495`,
//! `packages/sdk/src/primitives/readVarIntNumStrict.ts`). This crate's own
//! authenticated response reader `Response::from_authenticated_payload`
//! (`src/auth/clients/response.rs`) reads every length that strict way through
//! the shared `crate::auth::compact_size`, as the BRC-104 request reader
//! (`HttpRequest::from_payload`) and the certificate reader do; the status
//! field of the payload decoder keeps its `u16` width check.
//!
//! This witness pins the two response decoders on the same bytes: the payload
//! decoder reads a non-canonical or all-ones length, the strict reader refuses
//! it in the reference's words, and a canonical response reads alike through
//! both.
//!
//! Run with:
//! `cargo test --features "auth,http" --test auth_response_payload_varint_1489`
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code: a failed unwrap is the test failing
#![cfg(all(feature = "auth", feature = "http"))]

use bsv_rs::auth::transports::http::{HttpRequest, HttpResponse};
use bsv_rs::auth::Response;
use bsv_rs::Error;

/// A response payload: a 32-byte request id of zero, then the given status,
/// header-count and body-length length bytes, so the whole frame carries no
/// header and no body. Only the three length encodings vary.
fn response(status: &[u8], header_count: &[u8], body_len: &[u8]) -> Vec<u8> {
    let mut payload = vec![0u8; 32];
    payload.extend_from_slice(status);
    payload.extend_from_slice(header_count);
    payload.extend_from_slice(body_len);
    payload
}

/// The strict authenticated reader over a payload whose first 32 bytes are the
/// zero request id.
fn strict(payload: &[u8]) -> Result<Option<Response>, Error> {
    Response::from_authenticated_payload(payload, &[0u8; 32], "02", 16 * 1024 * 1024)
}

#[test]
fn a_non_canonical_status_reads_at_the_payload_decoder_where_the_strict_reader_refuses_1489() {
    // 65535 in the 5-byte (0xFE) form: non-canonical, the 3-byte (0xFD) form is
    // minimal. The payload decoder reads it at the field width and the value
    // fits `u16`, so it reads back as the largest `u16`; the strict reader
    // refuses the encoding before it reads the value.
    let payload = response(&[0xFE, 0xFF, 0xFF, 0x00, 0x00], &[0x00], &[0x00]);
    let decoded =
        HttpResponse::from_payload(&payload).expect("the payload decoder reads the value");
    assert_eq!(decoded.status, u16::MAX);
    assert_eq!(
        strict(&payload).expect_err("the strict reader refuses the non-canonical length"),
        Error::AuthError("non-canonical varInt".to_string())
    );
}

#[test]
fn a_non_canonical_header_count_reads_at_the_payload_decoder_where_the_strict_reader_refuses_1489()
{
    // A header count of zero in the 3-byte (0xFD) form: non-canonical. The
    // payload decoder reads zero headers; the strict reader refuses the length.
    let payload = response(&[0xC8], &[0xFD, 0x00, 0x00], &[0x00]);
    let decoded =
        HttpResponse::from_payload(&payload).expect("the payload decoder reads the value");
    assert_eq!(decoded.status, 200);
    assert_eq!(
        decoded.headers,
        <[(std::string::String, std::string::String); 0]>::default()
    );
    assert_eq!(
        strict(&payload).expect_err("the strict reader refuses the non-canonical length"),
        Error::AuthError("non-canonical varInt".to_string())
    );
}

#[test]
fn the_all_ones_length_reads_as_empty_at_the_payload_decoder_where_the_strict_reader_refuses_1489()
{
    // The all-ones (0xFF then eight 0xFF) form is the payload decoder's empty
    // sentinel: read as -1, it yields no headers. The strict reader reads the
    // count unsigned and refuses the value past the safe-integer range.
    let payload = response(&[0xC8], &[0xFF; 9], &[0x00]);
    let decoded =
        HttpResponse::from_payload(&payload).expect("the payload decoder reads the sentinel");
    assert_eq!(decoded.status, 200);
    assert_eq!(
        decoded.headers,
        <[(std::string::String, std::string::String); 0]>::default()
    );
    assert_eq!(
        strict(&payload).expect_err("the strict reader refuses the over-large length"),
        Error::AuthError("number too large to retain precision - use readVarIntBn".to_string())
    );
}

#[test]
fn the_request_reader_refuses_a_non_canonical_length_1489() {
    // The BRC-104 request reader reads every length the strict way, so a method
    // length in the 3-byte (0xFD) form is refused where the response payload
    // decoder would read it.
    let mut payload = vec![0u8; 32];
    payload.extend_from_slice(&[0xFD, 0x03, 0x00]); // non-canonical method length 3
    payload.extend_from_slice(b"GET");
    assert_eq!(
        HttpRequest::from_payload(&payload)
            .expect_err("the request reader refuses the non-canonical length"),
        Error::AuthError("non-canonical varInt".to_string())
    );
}

#[test]
fn a_canonical_response_reads_alike_through_both_readers_1489() {
    // The one encoding every writer here and the reference produce reads the
    // same through the payload decoder and the strict reader: no divergence on
    // a canonical frame.
    let response = HttpResponse {
        request_id: [0u8; 32],
        status: 200,
        headers: Vec::new(),
        body: Vec::new(),
    };
    let payload = response.to_payload();
    let decoded = HttpResponse::from_payload(&payload).expect("the payload decoder reads it");
    assert_eq!(decoded.status, 200);
    let strict = strict(&payload)
        .expect("the strict reader reads it")
        .expect("the request id matches");
    assert_eq!(strict.status, 200);
}

#[test]
fn a_non_canonical_body_length_reads_at_the_payload_decoder_where_the_strict_reader_refuses_1489() {
    // Status 200 and a zero header count are both canonical, so the strict
    // reader reaches the body length; that length is zero in the 3-byte (0xFD)
    // form, non-canonical. The payload decoder reads an empty body; the strict
    // reader refuses the length before it reads the body.
    let payload = response(&[0xC8], &[0x00], &[0xFD, 0x00, 0x00]);
    let decoded =
        HttpResponse::from_payload(&payload).expect("the payload decoder reads the value");
    assert_eq!(decoded.status, 200);
    assert_eq!(decoded.body, <[u8; 0]>::default());
    assert_eq!(
        strict(&payload).expect_err("the strict reader refuses the non-canonical length"),
        Error::AuthError("non-canonical varInt".to_string())
    );
}

#[test]
fn a_non_canonical_header_name_length_reads_at_the_payload_decoder_where_the_strict_reader_refuses_1489(
) {
    // Status and header count canonical, one header whose name length is one in
    // the 3-byte (0xFD) form, non-canonical. The payload decoder reads the
    // header; the strict reader reaches the name length and refuses it.
    let mut payload = vec![0u8; 32];
    payload.extend_from_slice(&[0xC8]); // status 200
    payload.extend_from_slice(&[0x01]); // header count 1
    payload.extend_from_slice(&[0xFD, 0x01, 0x00]); // header name length 1, non-canonical
    payload.extend_from_slice(b"x"); // header name
    payload.extend_from_slice(&[0x01]); // header value length 1, canonical
    payload.extend_from_slice(b"y"); // header value
    payload.extend_from_slice(&[0x00]); // body length 0
    let decoded =
        HttpResponse::from_payload(&payload).expect("the payload decoder reads the value");
    assert_eq!(decoded.status, 200);
    assert_eq!(decoded.headers, vec![("x".to_string(), "y".to_string())]);
    assert_eq!(
        strict(&payload).expect_err("the strict reader refuses the non-canonical length"),
        Error::AuthError("non-canonical varInt".to_string())
    );
}

#[test]
fn a_canonical_response_with_a_body_reads_alike_through_both_readers_1489() {
    // A writer-built frame carrying a body reads the same status and body
    // through the payload decoder and the strict reader: no divergence on a
    // canonical frame whose body length the writer encodes minimally.
    let response = HttpResponse {
        request_id: [0u8; 32],
        status: 200,
        headers: Vec::new(),
        body: b"hello".to_vec(),
    };
    let payload = response.to_payload();
    let decoded = HttpResponse::from_payload(&payload).expect("the payload decoder reads it");
    assert_eq!(decoded.status, 200);
    assert_eq!(decoded.body, b"hello".to_vec());
    let strict = strict(&payload)
        .expect("the strict reader reads it")
        .expect("the request id matches");
    assert_eq!(strict.status, 200);
    assert_eq!(strict.body, b"hello".to_vec());
}
