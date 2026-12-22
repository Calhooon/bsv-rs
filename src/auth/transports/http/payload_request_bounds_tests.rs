#![cfg(test)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

//! The request reader's conformance to the reference's `deserializeRequestPayload`
//! (ts-stack `SimplifiedFetchTransport.ts:588-690`): a canonical length at every
//! field, each field's byte cap, a zero-length or repeated header name refused,
//! and the body and whole-payload caps. The reference's words at each site.
//!
//! The canonical length is the one shared step with the authenticated response
//! reader (`crate::auth::compact_size`, the reference's `readVarIntNumStrict`);
//! it is checked here against a plainest-form oracle that shares no code with it,
//! and the whole request reader against a second such oracle over generated
//! payloads, so no wrong-answer shape passes unseen.

use super::{write_varint, HttpRequest, MAX_REQUEST_PAYLOAD_BYTES};
use crate::auth::compact_size;
use crate::{Error, Result};

/// The words of the refusal `result` carries.
fn words<T>(result: Result<T>) -> String {
    match result {
        Err(Error::AuthError(words)) => words,
        Err(other) => panic!("another error: {other}"),
        Ok(_) => panic!("the payload was read"),
    }
}

/// A valid request whose fields are small, as the writer writes it.
fn base() -> HttpRequest {
    HttpRequest {
        request_id: [0u8; 32],
        method: "POST".into(),
        path: "/p".into(),
        search: "?q=1".into(),
        headers: vec![("content-type".into(), "text/plain".into())],
        body: b"B".to_vec(),
    }
}

/// A canonical (minimal) CompactSize for any `u64` (the sentinel for `u64::MAX`).
fn canon(value: u64) -> Vec<u8> {
    let bytes = value.to_le_bytes();
    if value < 0xfd {
        vec![bytes[0]]
    } else if value <= 0xffff {
        in_form(value, 0xfd)
    } else if value <= 0xffff_ffff {
        in_form(value, 0xfe)
    } else {
        in_form(value, 0xff)
    }
}

/// `value` written in the `prefix` form whether or not it is that form's minimum;
/// its low bytes, so a value too large for the form is written truncated.
fn in_form(value: u64, prefix: u8) -> Vec<u8> {
    let bytes = value.to_le_bytes();
    let mut out = vec![prefix];
    let width = match prefix {
        0xfd => 2,
        0xfe => 4,
        _ => 8,
    };
    out.extend_from_slice(&bytes[..width]);
    out
}

// ===================== directed word pins =====================

#[test]
fn a_non_canonical_length_is_refused_1489() {
    // The method length 3, spelled in the 3-byte form that is for 253 and up.
    let mut payload = vec![0u8; 32];
    payload.extend_from_slice(&in_form(3, 0xfd));
    payload.extend_from_slice(b"GET");
    assert_eq!(
        words(HttpRequest::from_payload(&payload)),
        "non-canonical varInt"
    );
}

#[test]
fn a_length_past_the_safe_integer_is_refused_1489() {
    // The method length as 2^53, which a JavaScript number cannot hold exactly.
    let mut payload = vec![0u8; 32];
    payload.extend_from_slice(&in_form(1 << 53, 0xff));
    assert_eq!(
        words(HttpRequest::from_payload(&payload)),
        "number too large to retain precision - use readVarIntBn"
    );
}

#[test]
fn a_method_over_its_cap_is_refused_1489() {
    let request = HttpRequest {
        method: "A".repeat(33),
        ..base()
    };
    assert_eq!(
        words(HttpRequest::from_payload(&request.to_payload())),
        "Authenticated request contains an invalid method length"
    );
}

#[test]
fn a_path_over_its_cap_is_refused_1489() {
    let request = HttpRequest {
        path: "A".repeat(8193),
        ..base()
    };
    assert_eq!(
        words(HttpRequest::from_payload(&request.to_payload())),
        "Authenticated request path exceeds its byte limit"
    );
}

#[test]
fn a_query_over_its_cap_is_refused_1489() {
    let request = HttpRequest {
        search: "A".repeat(8193),
        ..base()
    };
    assert_eq!(
        words(HttpRequest::from_payload(&request.to_payload())),
        "Authenticated request query exceeds its byte limit"
    );
}

#[test]
fn a_header_count_over_its_cap_is_refused_1489() {
    let mut payload = vec![0u8; 32];
    payload.extend(write_varint(0)); // method -> GET
    payload.extend(write_varint(-1)); // path empty
    payload.extend(write_varint(-1)); // search empty
    payload.extend(&in_form(513, 0xfd)); // 513 headers, one past the cap
    assert_eq!(
        words(HttpRequest::from_payload(&payload)),
        "Authenticated request header count exceeds its limit"
    );
}

#[test]
fn a_zero_length_header_name_is_refused_1489() {
    let request = HttpRequest {
        headers: vec![(String::new(), "v".into())],
        ..base()
    };
    assert_eq!(
        words(HttpRequest::from_payload(&request.to_payload())),
        "Authenticated request header name exceeds its byte limit"
    );
}

#[test]
fn a_header_name_over_its_cap_is_refused_1489() {
    let request = HttpRequest {
        headers: vec![("A".repeat(1025), "v".into())],
        ..base()
    };
    assert_eq!(
        words(HttpRequest::from_payload(&request.to_payload())),
        "Authenticated request header name exceeds its byte limit"
    );
}

#[test]
fn a_header_value_over_its_cap_is_refused_1489() {
    let request = HttpRequest {
        headers: vec![("x-big".into(), "A".repeat(32 * 1024 + 1))],
        ..base()
    };
    assert_eq!(
        words(HttpRequest::from_payload(&request.to_payload())),
        "Authenticated request header value exceeds its byte limit"
    );
}

#[test]
fn an_x_bsv_payment_value_over_the_ordinary_cap_is_read_1489() {
    // The payment header carries its Atomic BEEF under the larger ceiling; a
    // value over the ordinary 32 KiB cap but within the aggregate is read.
    let request = HttpRequest {
        headers: vec![("x-bsv-payment".into(), "A".repeat(40_000))],
        ..base()
    };
    let read = HttpRequest::from_payload(&request.to_payload()).unwrap();
    assert_eq!(read.headers, request.headers);
}

#[test]
fn the_payment_header_ceiling_applies_in_any_case_of_its_name_1489() {
    // The larger ceiling keys on the payment header's name without regard to
    // case; a value over the ordinary 32 KiB cap under `X-BSV-Payment` reads,
    // while the same value under a near name takes the ordinary cap and is
    // refused.
    let payment = HttpRequest {
        headers: vec![("X-BSV-Payment".into(), "A".repeat(40_000))],
        ..base()
    };
    let read = HttpRequest::from_payload(&payment.to_payload()).unwrap();
    assert_eq!(read.headers, payment.headers);

    let near = HttpRequest {
        headers: vec![("x-bsv-paymenx".into(), "A".repeat(40_000))],
        ..base()
    };
    assert_eq!(
        words(HttpRequest::from_payload(&near.to_payload())),
        "Authenticated request header value exceeds its byte limit"
    );
}

#[test]
fn the_aggregate_header_bytes_cap_is_refused_1489() {
    // Nine headers, each value within the per-value cap, together past 256 KiB.
    let headers = (0..9)
        .map(|index| (format!("h{index}"), "A".repeat(30 * 1024)))
        .collect();
    let request = HttpRequest { headers, ..base() };
    assert_eq!(
        words(HttpRequest::from_payload(&request.to_payload())),
        "Authenticated request headers exceed their byte limit"
    );
}

#[test]
fn a_duplicate_header_name_is_refused_1489() {
    let request = HttpRequest {
        headers: vec![("dup".into(), "a".into()), ("dup".into(), "b".into())],
        ..base()
    };
    assert_eq!(
        words(HttpRequest::from_payload(&request.to_payload())),
        "Authenticated request contains duplicate header: dup"
    );
}

/// A repeated name past 64 bytes is written as its length, never itself,
/// and one of 64 bytes whole (#1671).
#[test]
fn a_duplicate_header_name_past_its_bound_is_written_as_its_length_1671() {
    for (length, shown) in [
        (64, "m".repeat(64)),
        (65, "a header name of 65 characters".to_owned()),
    ] {
        let name = "m".repeat(length);
        let request = HttpRequest {
            headers: vec![(name.clone(), "a".into()), (name, "b".into())],
            ..base()
        };
        assert_eq!(
            words(HttpRequest::from_payload(&request.to_payload())),
            format!("Authenticated request contains duplicate header: {shown}")
        );
    }
}

#[test]
fn a_body_over_its_cap_is_refused_1489() {
    let mut payload = vec![0u8; 32];
    payload.extend(write_varint(0)); // method -> GET
    payload.extend(write_varint(-1)); // path
    payload.extend(write_varint(-1)); // search
    payload.extend(write_varint(0)); // no headers
    payload.extend(&in_form(16 * 1024 * 1024 + 1, 0xfe)); // body one past 16 MiB
    assert_eq!(
        words(HttpRequest::from_payload(&payload)),
        "Authenticated request body exceeds the configured limit"
    );
}

#[test]
fn a_payload_over_its_cap_is_refused_1489() {
    let payload = vec![0u8; MAX_REQUEST_PAYLOAD_BYTES + 1];
    assert_eq!(
        words(HttpRequest::from_payload(&payload)),
        "Authenticated request payload exceeds the configured limit"
    );
}

#[test]
fn the_writers_request_still_reads_back_1489() {
    let request = base();
    let read = HttpRequest::from_payload(&request.to_payload()).unwrap();
    assert_eq!(read.method, request.method);
    assert_eq!(read.path, request.path);
    assert_eq!(read.search, request.search);
    assert_eq!(read.headers, request.headers);
    assert_eq!(read.body, request.body);
}

/// A field whose length is exactly its cap is accepted and reads back whole:
/// the method at 32 bytes, the path and query at 8192, a header name at 1024
/// and a non-payment header value at 32 KiB (the reference's own field bounds,
/// `SimplifiedFetchTransport.ts:25-33`), with a body that keeps the whole
/// payload inside its 16 MiB cap. The one-over refusals are pinned above; this
/// pins the boundary itself, so an off-by-one toward `>=` cannot refuse a valid
/// request unseen (no default refuses a valid input for its size).
#[test]
fn the_fields_at_their_caps_read_back_1489() {
    // Built from the literal caps, not the constants, so lowering any one cap
    // by a byte refuses this request and reddens the test.
    let request = HttpRequest {
        request_id: [7u8; 32],
        method: "M".repeat(32),
        path: format!("/{}", "p".repeat(8191)),
        search: format!("?{}", "s".repeat(8191)),
        headers: vec![("h".repeat(1024), "v".repeat(32 * 1024))],
        body: vec![0xAB; 1024],
    };
    assert_eq!(request.method.len(), 32);
    assert_eq!(request.path.len(), 8192);
    assert_eq!(request.search.len(), 8192);
    assert_eq!(request.headers[0].0.len(), 1024);
    assert_eq!(request.headers[0].1.len(), 32 * 1024);
    let payload = request.to_payload();
    assert!(payload.len() <= MAX_REQUEST_PAYLOAD_BYTES);
    let read = HttpRequest::from_payload(&payload).expect("a field at its cap is accepted");
    assert_eq!(read.method, request.method);
    assert_eq!(read.path, request.path);
    assert_eq!(read.search, request.search);
    assert_eq!(read.headers, request.headers);
    assert_eq!(read.body, request.body);
}

// ===================== property: the shared decoder =====================

/// The reference's canonical CompactSize, in the plainest form, sharing no code
/// with [`compact_size`]: a value below its form's minimum is non-canonical, a
/// value past `2^53 - 1` too large, the `-1` sentinel read only when `signed`.
fn oracle_varint(bytes: &[u8], signed: bool) -> core::result::Result<(i64, usize), &'static str> {
    let first = *bytes.first().ok_or("truncated")?;
    if first < 0xfd {
        return Ok((i64::from(first), 1));
    }
    let (width, minimum) = match first {
        0xfd => (3usize, 0xfd_u64),
        0xfe => (5, 0x1_0000),
        _ => (9, 0x1_0000_0000),
    };
    if bytes.len() < width {
        return Err("truncated");
    }
    let value = match first {
        0xfd => u64::from(u16::from_le_bytes([bytes[1], bytes[2]])),
        0xfe => u64::from(u32::from_le_bytes([bytes[1], bytes[2], bytes[3], bytes[4]])),
        _ => u64::from_le_bytes([
            bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7], bytes[8],
        ]),
    };
    if value < minimum {
        return Err("non-canonical");
    }
    if signed && value == u64::MAX {
        return Ok((-1, width));
    }
    if value > (1u64 << 53) - 1 {
        return Err("too large");
    }
    Ok((value as i64, width))
}

/// The decoder's answer mapped onto the oracle's vocabulary.
fn decoder(bytes: &[u8], signed: bool) -> core::result::Result<(i64, usize), &'static str> {
    match compact_size::read(bytes, signed) {
        Ok(value) => Ok(value),
        Err(compact_size::Stop::Truncated) => Err("truncated"),
        Err(compact_size::Stop::Fault(Error::AuthError(w))) if w == "non-canonical varInt" => {
            Err("non-canonical")
        }
        Err(compact_size::Stop::Fault(_)) => Err("too large"),
    }
}

#[test]
fn the_decoder_matches_a_plain_oracle_over_generated_varints_1489() {
    let values: [u64; 17] = [
        0,
        1,
        0xfc,
        0xfd,
        0xfe,
        0xff,
        0x100,
        0xffff,
        0x1_0000,
        0x00ff_ffff,
        0xffff_ffff,
        0x1_0000_0000,
        (1 << 53) - 1,
        1 << 53,
        (1 << 53) + 1,
        u64::MAX - 1,
        u64::MAX,
    ];
    let mut cases: Vec<Vec<u8>> = Vec::new();
    // Every value in its canonical form and in each wider form, and the sentinel.
    for &value in &values {
        cases.push(canon(value));
        if value <= 0xffff {
            cases.push(in_form(value, 0xfd));
        }
        if value <= 0xffff_ffff {
            cases.push(in_form(value, 0xfe));
        }
        cases.push(in_form(value, 0xff));
    }
    // The single-byte values and truncations of each wider prefix.
    for byte in 0u8..=0xfc {
        cases.push(vec![byte]);
    }
    for prefix in [0xfd_u8, 0xfe, 0xff] {
        cases.push(vec![prefix]);
        cases.push(vec![prefix, 0x00]);
    }
    cases.push(Vec::new());
    let mut checked = 0;
    for bytes in &cases {
        for signed in [false, true] {
            assert_eq!(
                decoder(bytes, signed),
                oracle_varint(bytes, signed),
                "{bytes:02x?} signed={signed}"
            );
            checked += 1;
        }
    }
    assert!(checked >= 200, "only {checked} varint cases");
}

// ===================== property: the whole request reader =====================

/// A field of a generated request payload.
struct Field {
    /// The declared length, written canonically unless `non_canonical`.
    length: i64,
    /// Encode the length in a wider-than-minimal form.
    non_canonical: bool,
    /// The bytes that follow (their count may differ from `length`).
    bytes: Vec<u8>,
}

impl Field {
    fn write(&self, out: &mut Vec<u8>) {
        if self.non_canonical && self.length >= 0 {
            out.extend_from_slice(&in_form(self.length as u64, 0xff));
        } else {
            out.extend(write_varint(self.length));
        }
        out.extend_from_slice(&self.bytes);
    }
}

/// The reference's `deserializeRequestPayload` accept/reject and fields, in the
/// plainest form, using [`oracle_varint`] and sharing no code with the reader.
#[allow(clippy::type_complexity)]
fn oracle_request(
    payload: &[u8],
) -> core::result::Result<(String, String, String, Vec<(String, String)>, Vec<u8>), ()> {
    if payload.len() > 16 * 1024 * 1024 {
        return Err(());
    }
    let mut cursor = 32usize;
    if payload.len() < 32 {
        return Err(());
    }
    let text =
        |cursor: &mut usize, signed: bool, max: i64| -> core::result::Result<Option<String>, ()> {
            let (length, width) = oracle_varint(&payload[*cursor..], signed).map_err(|_| ())?;
            *cursor += width;
            if length > max {
                return Err(());
            }
            if length <= 0 {
                return Ok(None);
            }
            let end = *cursor + usize::try_from(length).map_err(|_| ())?;
            let slice = payload.get(*cursor..end).ok_or(())?;
            let string = core::str::from_utf8(slice).map_err(|_| ())?.to_owned();
            *cursor = end;
            Ok(Some(string))
        };
    let method = text(&mut cursor, false, 32)?.unwrap_or_else(|| "GET".to_owned());
    let path = text(&mut cursor, true, 8192)?.unwrap_or_default();
    let search = text(&mut cursor, true, 8192)?.unwrap_or_default();
    let (count, width) = oracle_varint(&payload[cursor..], false).map_err(|_| ())?;
    cursor += width;
    if count > 512 {
        return Err(());
    }
    let mut headers: Vec<(String, String)> = Vec::new();
    let mut total = 0i64;
    for _ in 0..count.max(0) {
        let (key_length, key_width) = oracle_varint(&payload[cursor..], false).map_err(|_| ())?;
        cursor += key_width;
        if !(1..=1024).contains(&key_length) {
            return Err(());
        }
        let key_end = cursor + usize::try_from(key_length).map_err(|_| ())?;
        let key = core::str::from_utf8(payload.get(cursor..key_end).ok_or(())?)
            .map_err(|_| ())?
            .to_owned();
        cursor = key_end;
        let (value_length, value_width) =
            oracle_varint(&payload[cursor..], false).map_err(|_| ())?;
        cursor += value_width;
        let max_value = if key.eq_ignore_ascii_case("x-bsv-payment") {
            256 * 1024
        } else {
            32 * 1024
        };
        if value_length > max_value {
            return Err(());
        }
        if value_length < 0 {
            return Err(());
        }
        let value_end = cursor + usize::try_from(value_length).map_err(|_| ())?;
        let value = core::str::from_utf8(payload.get(cursor..value_end).ok_or(())?)
            .map_err(|_| ())?
            .to_owned();
        cursor = value_end;
        total += key_length + value_length;
        if total > 256 * 1024 {
            return Err(());
        }
        if headers.iter().any(|(existing, _)| existing == &key) {
            return Err(());
        }
        headers.push((key, value));
    }
    let (body_length, body_width) = oracle_varint(&payload[cursor..], true).map_err(|_| ())?;
    cursor += body_width;
    if !(-1..=16 * 1024 * 1024).contains(&body_length) {
        return Err(());
    }
    let body = if body_length > 0 {
        let end = cursor + usize::try_from(body_length).map_err(|_| ())?;
        let slice = payload.get(cursor..end).ok_or(())?.to_vec();
        cursor = end;
        slice
    } else {
        Vec::new()
    };
    if cursor != payload.len() {
        return Err(());
    }
    Ok((method, path, search, headers, body))
}

/// Assemble a payload from a method field, a count and header fields, and a body.
fn assemble(
    method: &Field,
    path: &Field,
    search: &Field,
    header_count: &Field,
    header_fields: &[Field],
    body: &Field,
) -> Vec<u8> {
    let mut out = vec![0u8; 32];
    method.write(&mut out);
    path.write(&mut out);
    search.write(&mut out);
    header_count.write(&mut out);
    for field in header_fields {
        field.write(&mut out);
    }
    body.write(&mut out);
    out
}

fn plain(length: i64, bytes: &[u8]) -> Field {
    Field {
        length,
        non_canonical: false,
        bytes: bytes.to_vec(),
    }
}

#[test]
fn the_request_reader_matches_a_plain_oracle_over_generated_payloads_1489() {
    // A small alphabet of each field's shapes; every combination is read by the
    // reader and by the oracle, and their accept/reject (and fields, when both
    // accept) must agree.
    let methods = [
        plain(0, b""),
        plain(3, b"GET"),
        Field {
            length: 3,
            non_canonical: true,
            bytes: b"GET".to_vec(),
        },
        plain(2, b"\xff\xff"), // not UTF-8
    ];
    let targets = [plain(-1, b""), plain(2, b"/x"), plain(1, b"\xff")];
    let header_shapes: [(Field, Vec<Field>); 6] = [
        (plain(0, b""), vec![]),
        (plain(1, b""), vec![plain(1, b"k"), plain(1, b"v")]),
        (plain(1, b""), vec![plain(0, b""), plain(1, b"v")]), // zero-length name
        (
            plain(2, b""),
            vec![
                plain(1, b"k"),
                plain(1, b"a"),
                plain(1, b"k"),
                plain(1, b"b"),
            ],
        ), // duplicate name
        (plain(1, b""), vec![plain(1, b"k"), plain(-1, b"")]), // sentinel value length
        (
            plain(1, b""),
            vec![plain(13, b"x-bsv-payment"), plain(1, b"p")],
        ),
    ];
    let bodies = [
        plain(-1, b""),
        plain(0, b""),
        plain(1, b"B"),
        plain(2, b"B"),
    ];

    let mut checked = 0;
    let mut disagreements = 0;
    for method in &methods {
        for path in &targets {
            for search in &targets {
                for (count, fields) in &header_shapes {
                    for body in &bodies {
                        let payload = assemble(method, path, search, count, fields, body);
                        let read = HttpRequest::from_payload(&payload);
                        let oracle = oracle_request(&payload);
                        assert_eq!(
                            read.is_ok(),
                            oracle.is_ok(),
                            "accept disagreement on {payload:02x?}: reader={read:?} oracle_ok={}",
                            oracle.is_ok()
                        );
                        if let (Ok(read), Ok(oracle)) = (read, oracle) {
                            assert_eq!(read.method, oracle.0, "method {payload:02x?}");
                            assert_eq!(read.path, oracle.1, "path {payload:02x?}");
                            assert_eq!(read.search, oracle.2, "search {payload:02x?}");
                            assert_eq!(read.headers, oracle.3, "headers {payload:02x?}");
                            assert_eq!(read.body, oracle.4, "body {payload:02x?}");
                        } else {
                            disagreements += 1;
                        }
                        checked += 1;
                    }
                }
            }
        }
    }
    assert!(checked >= 500, "only {checked} payloads");
    assert!(disagreements > 0, "no payload was refused by either reader");
}

/// The writers' empty path, search and body, each the reference's
/// `writeVarIntNum(-1)` (`ts-stack@edf6e03`
/// `packages/sdk/src/auth/clients/AuthFetch.ts:574,624`, written for the path
/// and search at `:659-660` and for the body at `:673`), nine bytes of `0xFF`,
/// and a field that is not empty its length and bytes: the bytes written out
/// here by hand, so the writers' one helper of each form cannot drift unseen.
#[test]
fn the_writers_mark_an_empty_path_search_and_body_as_the_reference_does_1328() {
    let none = [0xFF; 9];
    let request = HttpRequest {
        request_id: [7; 32],
        method: "GET".into(),
        path: String::new(),
        search: String::new(),
        headers: vec![("x-bsv-a".into(), "b".into())],
        body: Vec::new(),
    };
    let mut expected = vec![7; 32];
    expected.extend_from_slice(&[3, b'G', b'E', b'T']);
    expected.extend_from_slice(&none);
    expected.extend_from_slice(&none);
    expected.extend_from_slice(&[1, 7]);
    expected.extend_from_slice(b"x-bsv-a");
    expected.extend_from_slice(&[1, b'b']);
    expected.extend_from_slice(&none);
    assert_eq!(request.to_payload(), expected);

    let request = HttpRequest {
        path: "/p".into(),
        search: "?q".into(),
        headers: Vec::new(),
        body: vec![9],
        ..request
    };
    let mut expected = vec![7; 32];
    expected.extend_from_slice(&[3, b'G', b'E', b'T', 2, b'/', b'p', 2, b'?', b'q', 0, 1, 9]);
    assert_eq!(request.to_payload(), expected);

    let response = super::HttpResponse {
        request_id: [7; 32],
        status: 200,
        headers: Vec::new(),
        body: Vec::new(),
    };
    let mut expected = vec![7; 32];
    expected.extend_from_slice(&[200, 0]);
    expected.extend_from_slice(&none);
    assert_eq!(response.to_payload(), expected);
}
