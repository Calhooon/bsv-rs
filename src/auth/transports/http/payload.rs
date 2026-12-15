//! The BRC-104 general payload's frames, `HttpRequest` and `HttpResponse`, and their varint codec.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use crate::auth::compact_size;
use crate::primitives::bounded_capacity;
use crate::{Error, Result};

// The request reader's caps, the reference's constants
// (ts-stack@edf6e03 SimplifiedFetchTransport.ts:25-33, used at :595-676).
const MAX_REQUEST_PAYLOAD_BYTES: usize = 16 * 1024 * 1024;
const MAX_REQUEST_BODY_BYTES: i64 = 16 * 1024 * 1024;
const MAX_REQUEST_METHOD_BYTES: i64 = 32;
const MAX_REQUEST_TARGET_COMPONENT_BYTES: i64 = 8192;
const MAX_REQUEST_HEADERS: i64 = 512;
const MAX_REQUEST_HEADER_KEY_BYTES: i64 = 1024;
const MAX_REQUEST_HEADER_VALUE_BYTES: i64 = 32 * 1024;
const MAX_REQUEST_HEADER_BYTES: i64 = 256 * 1024;

#[cfg(test)]
#[path = "payload_refusals_tests.rs"]
mod refusals_tests;

#[cfg(test)]
#[path = "payload_request_bounds_tests.rs"]
mod request_bounds_tests;

/// Deserialized HTTP request from General message payload.
#[derive(Clone)] // Debug redacts every header value but the public names (auth/header_debug.rs)
pub struct HttpRequest {
    /// Request ID (32 bytes, for correlation).
    pub request_id: [u8; 32],
    /// HTTP method (GET, POST, PUT, DELETE, etc.).
    pub method: String,
    /// URL path (e.g., "/api/users").
    pub path: String,
    /// URL query/search string (e.g., "?foo=bar").
    pub search: String,
    /// HTTP headers (key-value pairs).
    pub headers: Vec<(String, String)>,
    /// Request body.
    pub body: Vec<u8>,
}

impl HttpRequest {
    /// Returns the combined URL postfix (path + search).
    #[must_use]
    pub fn url_postfix(&self) -> String {
        format!("{}{}", self.path, self.search)
    }
}

impl HttpRequest {
    /// Deserializes an HTTP request from payload bytes.
    ///
    /// Format: `[request_id: 32][method: varint+str][path: varint+str][search: varint+str][headers: varint+pairs][body: varint+bytes]`
    ///
    /// # Errors
    ///
    /// `Error::AuthError` when the payload is over its limit or short, a length is not a
    /// canonical varint, a field passes its byte cap or is not UTF-8, a header name repeats,
    /// or bytes follow the body.
    pub fn from_payload(payload: &[u8]) -> Result<Self> {
        // The reference's `deserializeRequestPayload` reads the whole request
        // through canonical CompactSize lengths with a cap on each field and
        // refuses a repeated header name (SimplifiedFetchTransport.ts:588-690).
        if payload.len() > MAX_REQUEST_PAYLOAD_BYTES {
            return Err(Error::AuthError(
                "Authenticated request payload exceeds the configured limit".into(),
            ));
        }
        let mut cursor = 0;
        let request_id = read_request_id(payload, "Payload too short for request ID")?;
        cursor += 32;
        let method = read_strict_text(
            payload,
            &mut cursor,
            false,
            MAX_REQUEST_METHOD_BYTES,
            "Authenticated request contains an invalid method length",
            "method",
        )?
        .unwrap_or_else(|| "GET".to_string());
        let path = read_strict_text(
            payload,
            &mut cursor,
            true,
            MAX_REQUEST_TARGET_COMPONENT_BYTES,
            "Authenticated request path exceeds its byte limit",
            "path",
        )?
        .unwrap_or_default();
        let search = read_strict_text(
            payload,
            &mut cursor,
            true,
            MAX_REQUEST_TARGET_COMPONENT_BYTES,
            "Authenticated request query exceeds its byte limit",
            "search",
        )?
        .unwrap_or_default();
        let headers = read_request_headers(payload, &mut cursor)?;
        let body = read_strict_body(payload, &mut cursor)?;
        if cursor != payload.len() {
            return Err(Error::AuthError(
                "Authenticated request contains trailing bytes".into(),
            ));
        }
        Ok(Self {
            request_id,
            method,
            path,
            search,
            headers,
            body,
        })
    }

    /// Serializes this HTTP request into payload bytes.
    ///
    /// Format: `[request_id: 32][method: varint+str][path: varint+str][search: varint+str][headers: varint+pairs][body: varint+bytes]`
    /// Empty strings use varint(-1) convention to match TypeScript SDK format.
    #[must_use]
    pub fn to_payload(&self) -> Vec<u8> {
        let mut payload = Vec::new();

        // Write request ID (32 bytes)
        payload.extend_from_slice(&self.request_id);

        // Write method (varint length + string)
        let method_bytes = self.method.as_bytes();
        payload.extend(write_varint(len_field(method_bytes.len())));
        payload.extend_from_slice(method_bytes);

        // Write path (varint length + string, or -1 if empty)
        if self.path.is_empty() {
            payload.extend(write_varint(-1));
        } else {
            let path_bytes = self.path.as_bytes();
            payload.extend(write_varint(len_field(path_bytes.len())));
            payload.extend_from_slice(path_bytes);
        }

        // Write search (varint length + string, or -1 if empty)
        if self.search.is_empty() {
            payload.extend(write_varint(-1));
        } else {
            let search_bytes = self.search.as_bytes();
            payload.extend(write_varint(len_field(search_bytes.len())));
            payload.extend_from_slice(search_bytes);
        }

        write_headers(&mut payload, &self.headers);

        // Write body (varint length + bytes, or -1 if empty)
        if self.body.is_empty() {
            payload.extend(write_varint(-1));
        } else {
            payload.extend(write_varint(len_field(self.body.len())));
            payload.extend_from_slice(&self.body);
        }

        payload
    }
}

/// HTTP response to be serialized as General message payload.
#[derive(Clone)] // Debug redacts every header value but the public names (auth/header_debug.rs)
pub struct HttpResponse {
    /// Request ID (32 bytes, from response header).
    pub request_id: [u8; 32],
    /// HTTP status code.
    pub status: u16,
    /// HTTP headers (only x-bsv-* and authorization, excluding x-bsv-auth-*).
    pub headers: Vec<(String, String)>,
    /// Response body.
    pub body: Vec<u8>,
}

impl HttpResponse {
    /// Serializes this HTTP response into payload bytes.
    ///
    /// Format: `[request_id: 32][status: varint][headers: varint+pairs][body: varint+bytes]`
    #[must_use]
    pub fn to_payload(&self) -> Vec<u8> {
        let mut payload = Vec::new();

        // Write request ID (32 bytes)
        payload.extend_from_slice(&self.request_id);

        // Write status (varint)
        payload.extend(write_varint(i64::from(self.status)));

        write_headers(&mut payload, &self.headers);

        // Write body (varint length + bytes, or -1 if empty)
        if self.body.is_empty() {
            payload.extend(write_varint(-1));
        } else {
            payload.extend(write_varint(len_field(self.body.len())));
            payload.extend_from_slice(&self.body);
        }

        payload
    }

    /// Deserializes an HTTP response from payload bytes.
    ///
    /// # Errors
    ///
    /// `Error::AuthError` when the payload is short for a field, a varint is incomplete, the
    /// status is outside `u16`, a header is not UTF-8, or bytes follow the body.
    pub fn from_payload(payload: &[u8]) -> Result<Self> {
        let mut cursor = 0;

        // Read request ID (32 bytes)
        let request_id = read_request_id(payload, "Response payload too short for request ID")?;
        cursor += 32;

        // Read status (varint): judged at full width, a value past the u16
        // status field refused rather than folded to its low 16 bits.
        let (status, bytes_read) = read_varint(rest(payload, cursor))?;
        cursor += bytes_read;
        let status = u16::try_from(status).map_err(|_| {
            Error::AuthError(format!(
                "authenticated response status out of range: {status}"
            ))
        })?;

        // Read headers (varint count, then pairs)
        let headers = read_headers(
            payload,
            &mut cursor,
            "Response payload too short for header key",
            "Response payload too short for header value",
        )?;

        // Read body (varint length + bytes, -1 means empty). Strict (bsv-rs #843):
        // a body shorter than its length prefix is refused, as the request reader
        // and the reference's StrictResponseReader do; a lenient short body let an
        // over-claim swallow a suffix past this check.
        let body = read_body(payload, &mut cursor, "Response payload too short for body")?;

        // Refuse any trailing bytes after the body: the reference does too
        // (AuthFetch.ts StrictResponseReader.assertFinished; bsv-rs #843).
        if cursor != payload.len() {
            return Err(Error::AuthError(
                "Authenticated response contains trailing bytes.".into(),
            ));
        }

        Ok(Self {
            request_id,
            status,
            headers,
            body,
        })
    }
}

/// The 32-byte request ID at the front of a payload, `short` the refusal's
/// words when the payload is shorter than that.
fn read_request_id(payload: &[u8], short: &str) -> Result<[u8; 32]> {
    payload
        .first_chunk()
        .copied()
        .ok_or_else(|| Error::AuthError(short.into()))
}

/// The bytes of `payload` from `cursor` on: empty when `cursor` is at or past
/// its end, which no read reaches (each moves the cursor by the bytes it read).
fn rest(payload: &[u8], cursor: usize) -> &[u8] {
    payload.get(cursor..).unwrap_or_default()
}

/// One text field at `cursor` (a lenient varint length, then UTF-8 bytes), the
/// cursor moved past it; the field-width codec `HttpResponse::from_payload`'s.
/// `None` for a length of 0 or less, `short` the refusal's words when fewer
/// bytes remain than the length, `name` the field's name in the UTF-8 refusal.
fn read_text(
    payload: &[u8],
    cursor: &mut usize,
    short: &str,
    name: &str,
) -> Result<Option<String>> {
    let (len, bytes_read) = read_varint(rest(payload, *cursor))?;
    *cursor += bytes_read;
    take_field(payload, cursor, len, short, name)
}

/// The `len` bytes of one text field at `cursor` as UTF-8, the cursor moved past
/// them: `None` for a length of 0 or less, `short` the refusal's words when
/// fewer bytes remain than the length, `name` the field's name in the UTF-8
/// refusal. Shared by the field-width codec and the strict request reader.
fn take_field(
    payload: &[u8],
    cursor: &mut usize,
    len: i64,
    short: &str,
    name: &str,
) -> Result<Option<String>> {
    if len <= 0 {
        return Ok(None);
    }
    let field = take(payload, *cursor, len).ok_or_else(|| Error::AuthError(short.into()))?;
    let text = String::from_utf8(field.to_vec())
        .map_err(|e| Error::AuthError(format!("Invalid {name} UTF-8: {e}")))?;
    *cursor += field.len();
    Ok(Some(text))
}

/// A canonical length at `cursor` (the reference's `readVarIntNumStrict`,
/// through [`compact_size`]), the cursor moved past it; the `-1` sentinel read
/// only when `signed`. A short read keeps this reader's own varint words.
fn read_strict_len(payload: &[u8], cursor: &mut usize, signed: bool) -> Result<i64> {
    let remaining = rest(payload, *cursor);
    match compact_size::read(remaining, signed) {
        Ok((value, width)) => {
            *cursor += width;
            Ok(value)
        }
        Err(compact_size::Stop::Truncated) => {
            Err(Error::AuthError(truncation_words(remaining).into()))
        }
        Err(compact_size::Stop::Fault(error)) => Err(error),
    }
}

/// This reader's words when a canonical length runs past the bytes.
fn truncation_words(rest: &[u8]) -> &'static str {
    match rest.first() {
        Some(0xfd) => "Incomplete varint (fd)",
        Some(0xfe) => "Incomplete varint (fe)",
        Some(0xff) => "Incomplete varint (ff)",
        _ => "Empty varint",
    }
}

/// One text field at `cursor` under the request reader's rules (a canonical
/// length, the `-1` sentinel only when `signed`), the cursor moved past it:
/// `None` for a length of 0 or less, a length past `max` refused with `over`,
/// `name` the field's name in the too-short and UTF-8 refusals.
fn read_strict_text(
    payload: &[u8],
    cursor: &mut usize,
    signed: bool,
    max: i64,
    over: &str,
    name: &str,
) -> Result<Option<String>> {
    let len = read_strict_len(payload, cursor, signed)?;
    if len > max {
        return Err(Error::AuthError(over.into()));
    }
    take_field(
        payload,
        cursor,
        len,
        &format!("Payload too short for {name}"),
        name,
    )
}

/// The request's header pairs at `cursor` under the reference's bounds
/// (SimplifiedFetchTransport.ts:633-671): a count capped at 512, the running
/// total of name and value bytes capped at 256 KiB, and a repeated name
/// refused; each pair's own caps are [`read_request_header`]'s.
fn read_request_headers(payload: &[u8], cursor: &mut usize) -> Result<Vec<(String, String)>> {
    let declared = read_strict_len(payload, cursor, false)?;
    if declared > MAX_REQUEST_HEADERS {
        return Err(Error::AuthError(
            "Authenticated request header count exceeds its limit".into(),
        ));
    }
    let (count, capacity) = header_count(declared, payload.len().saturating_sub(*cursor));
    let mut headers = Vec::with_capacity(capacity);
    let mut header_bytes: i64 = 0;
    for _ in 0..count {
        let (key, value, pair_bytes) = read_request_header(payload, cursor)?;
        header_bytes += pair_bytes;
        if header_bytes > MAX_REQUEST_HEADER_BYTES {
            return Err(Error::AuthError(
                "Authenticated request headers exceed their byte limit".into(),
            ));
        }
        if headers.iter().any(|(existing, _)| existing == &key) {
            return Err(Error::AuthError(format!(
                "Authenticated request contains duplicate header: {key}"
            )));
        }
        headers.push((key, value));
    }
    Ok(headers)
}

/// One request header name and value at `cursor`, with the name's `1` to `1024`
/// byte bound and the value's cap (256 KiB for `x-bsv-payment`, else 32 KiB);
/// the third field is their declared byte count, for the aggregate bound.
fn read_request_header(payload: &[u8], cursor: &mut usize) -> Result<(String, String, i64)> {
    let key_len = read_strict_len(payload, cursor, false)?;
    if !(1..=MAX_REQUEST_HEADER_KEY_BYTES).contains(&key_len) {
        return Err(Error::AuthError(
            "Authenticated request header name exceeds its byte limit".into(),
        ));
    }
    let key = take_field(
        payload,
        cursor,
        key_len,
        "Payload too short for header key",
        "header key",
    )?
    .unwrap_or_default();
    let value_len = read_strict_len(payload, cursor, false)?;
    let max_value = if key.eq_ignore_ascii_case("x-bsv-payment") {
        MAX_REQUEST_HEADER_BYTES
    } else {
        MAX_REQUEST_HEADER_VALUE_BYTES
    };
    if value_len > max_value {
        return Err(Error::AuthError(
            "Authenticated request header value exceeds its byte limit".into(),
        ));
    }
    let value = take_field(
        payload,
        cursor,
        value_len,
        "Payload too short for header value",
        "header value",
    )?
    .unwrap_or_default();
    Ok((key, value, key_len + value_len))
}

/// The request's body at `cursor` under the reference's bound (a canonical
/// length from `-1` to 16 MiB), the cursor moved past it: empty for `-1` or 0.
fn read_strict_body(payload: &[u8], cursor: &mut usize) -> Result<Vec<u8>> {
    let len = read_strict_len(payload, cursor, true)?;
    if !(-1..=MAX_REQUEST_BODY_BYTES).contains(&len) {
        return Err(Error::AuthError(
            "Authenticated request body exceeds the configured limit".into(),
        ));
    }
    if len <= 0 {
        return Ok(Vec::new());
    }
    let field = take(payload, *cursor, len)
        .ok_or_else(|| Error::AuthError("Payload too short for body".into()))?;
    *cursor += field.len();
    Ok(field.to_vec())
}

/// The header pairs at `cursor` (varint count, then each name and value a
/// text field), the cursor moved past them; a count of 0 or less is none, and
/// a name or value of length 0 or less is empty. `short_key` and `short_value`
/// are the refusals' words when a name or a value runs past the payload.
fn read_headers(
    payload: &[u8],
    cursor: &mut usize,
    short_key: &str,
    short_value: &str,
) -> Result<Vec<(String, String)>> {
    let (declared, bytes_read) = read_varint(rest(payload, *cursor))?;
    *cursor += bytes_read;
    let (count, capacity) = header_count(declared, payload.len().saturating_sub(*cursor));
    let mut headers = Vec::with_capacity(capacity);
    for _ in 0..count {
        let key = read_text(payload, cursor, short_key, "header key")?.unwrap_or_default();
        let value = read_text(payload, cursor, short_value, "header value")?.unwrap_or_default();
        headers.push((key, value));
    }
    Ok(headers)
}

/// The number of header pairs a `declared` count stands for (none when 0 or
/// less) and the bounded pre-allocation for them: each pair is at least two
/// bytes (a name length and a value length), so a bogus count cannot out-run
/// the bytes remaining and abort before any read.
fn header_count(declared: i64, remaining: usize) -> (usize, usize) {
    let count = if declared > 0 {
        crate::primitives::saturating_usize(declared.unsigned_abs())
    } else {
        0
    };
    (count, bounded_capacity(count, remaining, 2))
}

/// The body at `cursor` (varint length + bytes), the cursor moved past it:
/// empty for a length of 0 or less, `short` the refusal's words when fewer
/// bytes remain than the length.
fn read_body(payload: &[u8], cursor: &mut usize, short: &str) -> Result<Vec<u8>> {
    let (body_len, bytes_read) = read_varint(rest(payload, *cursor))?;
    *cursor += bytes_read;
    if body_len <= 0 {
        return Ok(Vec::new());
    }
    let field = take(payload, *cursor, body_len).ok_or_else(|| Error::AuthError(short.into()))?;
    *cursor += field.len();
    Ok(field.to_vec())
}

/// The `len` bytes of `payload` at `cursor`, or `None` when fewer remain.
///
/// Compared to the bytes remaining, never `cursor + len`: on a 32-bit target
/// (wasm32) a length near `u32::MAX` wrapped that sum past the check, and an
/// `i64` cast to `usize` truncated a longer length to a shorter one (#108).
fn take(payload: &[u8], cursor: usize, len: i64) -> Option<&[u8]> {
    let len = crate::primitives::to_index(u64::try_from(len).ok()?).ok()?;
    if len > payload.len().checked_sub(cursor)? {
        return None;
    }
    payload.get(cursor..cursor + len)
}

/// Reads a varint from the given bytes, returning (value, `bytes_consumed`).
/// Reads a Bitcoin-style varint from bytes.
/// Returns (value, `bytes_consumed`).
/// Note: Returns i64 to handle the -1 (0xFFFFFFFFFFFFFFFF) convention for empty fields.
fn read_varint(bytes: &[u8]) -> Result<(i64, usize)> {
    let Some((&first, body)) = bytes.split_first() else {
        return Err(Error::AuthError("Empty varint".into()));
    };

    if first < 253 {
        Ok((i64::from(first), 1))
    } else if first == 253 {
        // 0xFD: 2 bytes little-endian
        let Some(&value) = body.first_chunk() else {
            return Err(Error::AuthError("Incomplete varint (fd)".into()));
        };
        Ok((i64::from(u16::from_le_bytes(value)), 3))
    } else if first == 254 {
        // 0xFE: 4 bytes little-endian
        let Some(&value) = body.first_chunk() else {
            return Err(Error::AuthError("Incomplete varint (fe)".into()));
        };
        Ok((i64::from(u32::from_le_bytes(value)), 5))
    } else {
        // 0xFF: 8 bytes little-endian
        let Some(&value) = body.first_chunk() else {
            return Err(Error::AuthError("Incomplete varint (ff)".into()));
        };
        let value = u64::from_le_bytes(value);
        // The all-ones form is the empty/missing sentinel, read as -1. A value
        // past the signed range otherwise stands for a length longer than any
        // payload this decoder frames, so it is read at the ceiling: the
        // field's own bounds then refuse it as too long, rather than fold it to
        // the sentinel's empty reading.
        if value == u64::MAX {
            Ok((-1, 9))
        } else {
            Ok((i64::try_from(value).unwrap_or(i64::MAX), 9))
        }
    }
}

/// Writes the headers a request's and a response's payloads share: a varint
/// count, then each name and value with its varint length.
fn write_headers(payload: &mut Vec<u8>, headers: &[(String, String)]) {
    payload.extend(write_varint(len_field(headers.len())));
    for (key, value) in headers {
        let key_bytes = key.as_bytes();
        payload.extend(write_varint(len_field(key_bytes.len())));
        payload.extend_from_slice(key_bytes);
        let val_bytes = value.as_bytes();
        payload.extend(write_varint(len_field(val_bytes.len())));
        payload.extend_from_slice(val_bytes);
    }
}

/// A length or count as the varint writer's signed field: the length itself up to
/// `i64::MAX`, else `i64::MAX` (no `str`, `Vec` or header slice is that long), and
/// never the negative empty/missing form.
fn len_field(len: usize) -> i64 {
    i64::try_from(len).unwrap_or(i64::MAX)
}

/// Writes a value as a Bitcoin-style varint.
/// Use value = -1 for "empty/missing" convention (writes 0xFF followed by 8 bytes of 0xFF).
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "writer narrows by chosen prefix: a negative value returns first, so each cast takes a non-negative value below its tier's bound"
)]
fn write_varint(value: i64) -> Vec<u8> {
    if value < 0 {
        // -1 means "empty/missing" - write as 0xFF followed by 8 bytes of 0xFF
        vec![0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]
    } else if value < 253 {
        vec![value as u8]
    } else if value < 0x10000 {
        let v = value as u16;
        let bytes = v.to_le_bytes();
        vec![0xFD, bytes[0], bytes[1]]
    } else if value < 0x1_0000_0000 {
        let v = value as u32;
        let bytes = v.to_le_bytes();
        vec![0xFE, bytes[0], bytes[1], bytes[2], bytes[3]]
    } else {
        let v = value as u64;
        let bytes = v.to_le_bytes();
        vec![
            0xFF, bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // =================
    // BRC-104 Varint tests (Bitcoin-style)
    // =================

    #[test]
    fn test_varint_roundtrip() {
        let test_values: Vec<i64> =
            vec![0, 1, 127, 128, 252, 253, 255, 256, 65535, 65536, 1_000_000];

        for value in test_values {
            let encoded = write_varint(value);
            let (decoded, _bytes_read) = read_varint(&encoded).unwrap();
            assert_eq!(decoded, value, "Varint roundtrip failed for {value}");
        }

        // Test -1 (empty field convention)
        let encoded = write_varint(-1);
        let (decoded, _bytes_read) = read_varint(&encoded).unwrap();
        assert_eq!(decoded, -1, "Varint roundtrip failed for -1");
    }

    /// The writer's 4-byte form ends below 2^32 and the 8-byte form starts at it: each value at
    /// that boundary and on both sides of it is written at its width and read back as itself
    /// (#1363: the boundary's literal is written with separators, its value unchanged).
    #[test]
    fn a_varint_at_two_to_the_32_and_its_neighbours_round_trips_at_its_width() {
        let cases: [(i64, u8, usize); 4] = [
            (0xffff_fffe, 0xFE, 5),
            (0xffff_ffff, 0xFE, 5),
            (0x1_0000_0000, 0xFF, 9),
            (0x1_0000_0001, 0xFF, 9),
        ];
        for (value, prefix, width) in cases {
            let encoded = write_varint(value);
            assert_eq!(encoded.len(), width, "width of {value}");
            assert_eq!(encoded[0], prefix, "prefix of {value}");
            let (decoded, read) = read_varint(&encoded).unwrap();
            assert_eq!((decoded, read), (value, width), "round trip of {value}");
        }
    }

    #[test]
    fn test_varint_encoding_sizes() {
        // 0-252: 1 byte (Bitcoin-style)
        assert_eq!(write_varint(0).len(), 1);
        assert_eq!(write_varint(127).len(), 1);
        assert_eq!(write_varint(252).len(), 1);

        // 253-65535: 3 bytes (0xFD prefix + 2 bytes)
        assert_eq!(write_varint(253).len(), 3);
        assert_eq!(write_varint(65535).len(), 3);

        // 65536-4294967295: 5 bytes (0xFE prefix + 4 bytes)
        assert_eq!(write_varint(65536).len(), 5);

        // -1 (empty convention): 9 bytes (0xFF prefix + 8 bytes)
        assert_eq!(write_varint(-1).len(), 9);
    }

    #[test]
    fn test_varint_empty_error() {
        let result = read_varint(&[]);
        assert!(result.is_err());
    }

    // =================
    // HttpRequest tests
    // =================

    #[test]
    fn test_http_request_roundtrip() {
        let request = HttpRequest {
            request_id: [42u8; 32],
            method: "POST".to_string(),
            path: "/api/v1/users".to_string(),
            search: "?foo=bar".to_string(),
            headers: vec![
                ("content-type".to_string(), "application/json".to_string()),
                ("x-bsv-custom".to_string(), "value".to_string()),
            ],
            body: b"hello world".to_vec(),
        };

        let payload = request.to_payload();
        let decoded = HttpRequest::from_payload(&payload).unwrap();

        assert_eq!(decoded.request_id, request.request_id);
        assert_eq!(decoded.method, request.method);
        assert_eq!(decoded.path, request.path);
        assert_eq!(decoded.search, request.search);
        assert_eq!(decoded.url_postfix(), "/api/v1/users?foo=bar");
        assert_eq!(decoded.headers, request.headers);
        assert_eq!(decoded.body, request.body);
    }

    #[test]
    fn test_http_request_get_default() {
        // Empty method should default to GET
        let mut payload = vec![0u8; 32]; // request_id
        payload.extend(write_varint(0)); // empty method → defaults to GET
        payload.extend(write_varint(-1)); // empty path (uses -1 convention)
        payload.extend(write_varint(-1)); // empty search (uses -1 convention)
        payload.extend(write_varint(0)); // no headers
        payload.extend(write_varint(-1)); // no body (uses -1 convention)

        let request = HttpRequest::from_payload(&payload).unwrap();
        assert_eq!(request.method, "GET");
    }

    #[test]
    fn test_http_request_with_large_body() {
        let request = HttpRequest {
            request_id: [1u8; 32],
            method: "PUT".to_string(),
            path: "/data".to_string(),
            search: String::new(),
            headers: vec![],
            body: vec![0xAB; 10000], // 10KB body
        };

        let payload = request.to_payload();
        let decoded = HttpRequest::from_payload(&payload).unwrap();

        assert_eq!(decoded.body.len(), 10000);
        assert_eq!(decoded.body[0], 0xAB);
    }

    #[test]
    fn test_http_request_payload_too_short() {
        let payload = vec![0u8; 10]; // Too short for request_id
        let result = HttpRequest::from_payload(&payload);
        assert!(result.is_err());
    }

    // =================
    // HttpResponse tests
    // =================

    #[test]
    fn test_http_response_roundtrip() {
        let response = HttpResponse {
            request_id: [99u8; 32],
            status: 200,
            headers: vec![
                ("content-type".to_string(), "text/plain".to_string()),
                ("x-bsv-data".to_string(), "abc".to_string()),
            ],
            body: b"OK".to_vec(),
        };

        let payload = response.to_payload();
        let decoded = HttpResponse::from_payload(&payload).unwrap();

        assert_eq!(decoded.request_id, response.request_id);
        assert_eq!(decoded.status, response.status);
        assert_eq!(decoded.headers, response.headers);
        assert_eq!(decoded.body, response.body);
    }

    #[test]
    fn test_http_response_status_codes() {
        for status in [200, 201, 400, 401, 403, 404, 500, 503] {
            let response = HttpResponse {
                request_id: [0u8; 32],
                status,
                headers: vec![],
                body: vec![],
            };

            let payload = response.to_payload();
            let decoded = HttpResponse::from_payload(&payload).unwrap();
            assert_eq!(decoded.status, status);
        }
    }

    #[test]
    fn test_http_response_empty_body() {
        let response = HttpResponse {
            request_id: [0u8; 32],
            status: 204, // No Content
            headers: vec![],
            body: vec![],
        };

        let payload = response.to_payload();
        let decoded = HttpResponse::from_payload(&payload).unwrap();
        assert_eq!(decoded.body, [] as [u8; 0]);
    }
}
