//! The BRC-104 general payload's frames, `HttpRequest` and `HttpResponse`, and their varint codec.

use crate::primitives::bounded_capacity;
use crate::{Error, Result};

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
    pub fn url_postfix(&self) -> String {
        format!("{}{}", self.path, self.search)
    }
}

impl HttpRequest {
    /// Deserializes an HTTP request from payload bytes.
    ///
    /// Format: `[request_id: 32][method: varint+str][path: varint+str][search: varint+str][headers: varint+pairs][body: varint+bytes]`
    pub fn from_payload(payload: &[u8]) -> Result<Self> {
        let mut cursor = 0;

        // Read request ID (32 bytes)
        if payload.len() < 32 {
            return Err(Error::AuthError("Payload too short for request ID".into()));
        }
        let mut request_id = [0u8; 32];
        request_id.copy_from_slice(&payload[..32]);
        cursor += 32;

        // Read method (varint length + string)
        let (method_len, bytes_read) = read_varint(&payload[cursor..])?;
        cursor += bytes_read;
        let method = if method_len > 0 {
            let field = take(payload, cursor, method_len)
                .ok_or_else(|| Error::AuthError("Payload too short for method".into()))?;
            let len = field.len();
            let s = String::from_utf8(field.to_vec())
                .map_err(|e| Error::AuthError(format!("Invalid method UTF-8: {e}")))?;
            cursor += len;
            s
        } else {
            "GET".to_string()
        };

        // Read path (varint length + string, -1 means empty)
        let (path_len, bytes_read) = read_varint(&payload[cursor..])?;
        cursor += bytes_read;
        let path = if path_len > 0 {
            let field = take(payload, cursor, path_len)
                .ok_or_else(|| Error::AuthError("Payload too short for path".into()))?;
            let len = field.len();
            let s = String::from_utf8(field.to_vec())
                .map_err(|e| Error::AuthError(format!("Invalid path UTF-8: {e}")))?;
            cursor += len;
            s
        } else {
            String::new()
        };

        // Read search (varint length + string, -1 means empty)
        let (search_len, bytes_read) = read_varint(&payload[cursor..])?;
        cursor += bytes_read;
        let search = if search_len > 0 {
            let field = take(payload, cursor, search_len)
                .ok_or_else(|| Error::AuthError("Payload too short for search".into()))?;
            let len = field.len();
            let s = String::from_utf8(field.to_vec())
                .map_err(|e| Error::AuthError(format!("Invalid search UTF-8: {e}")))?;
            cursor += len;
            s
        } else {
            String::new()
        };

        // Read headers (varint count, then pairs of varint+string)
        let (header_count, bytes_read) = read_varint(&payload[cursor..])?;
        cursor += bytes_read;
        let count = if header_count > 0 {
            // Saturated, never truncated: a count past `usize` runs out of bytes.
            crate::primitives::saturating_usize(header_count.unsigned_abs())
        } else {
            0
        };
        // Bound the pre-allocation: each header is >= 2 bytes (key len varint +
        // value len varint), so a bogus count cannot OOM-abort before any read.
        let mut headers = Vec::with_capacity(bounded_capacity(
            count,
            payload.len().saturating_sub(cursor),
            2,
        ));
        for _ in 0..count {
            // Read key
            let (key_len, bytes_read) = read_varint(&payload[cursor..])?;
            cursor += bytes_read;
            let field = take(payload, cursor, key_len.max(0))
                .ok_or_else(|| Error::AuthError("Payload too short for header key".into()))?;
            let klen = field.len();
            let key = String::from_utf8(field.to_vec())
                .map_err(|e| Error::AuthError(format!("Invalid header key UTF-8: {e}")))?;
            cursor += klen;

            // Read value
            let (val_len, bytes_read) = read_varint(&payload[cursor..])?;
            cursor += bytes_read;
            let field = take(payload, cursor, val_len.max(0))
                .ok_or_else(|| Error::AuthError("Payload too short for header value".into()))?;
            let vlen = field.len();
            let value = String::from_utf8(field.to_vec())
                .map_err(|e| Error::AuthError(format!("Invalid header value UTF-8: {e}")))?;
            cursor += vlen;

            headers.push((key, value));
        }

        // Read body (varint length + bytes, -1 means empty)
        let (body_len, bytes_read) = read_varint(&payload[cursor..])?;
        cursor += bytes_read;
        let body = if body_len > 0 {
            let field = take(payload, cursor, body_len)
                .ok_or_else(|| Error::AuthError("Payload too short for body".into()))?;
            cursor += field.len();
            field.to_vec()
        } else {
            Vec::new()
        };

        // Refuse any trailing bytes after the body: the reference does too
        // (SimplifiedFetchTransport.ts:682; bsv-rs #843).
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
    pub fn to_payload(&self) -> Vec<u8> {
        let mut payload = Vec::new();

        // Write request ID (32 bytes)
        payload.extend_from_slice(&self.request_id);

        // Write method (varint length + string)
        let method_bytes = self.method.as_bytes();
        payload.extend(write_varint(method_bytes.len() as i64));
        payload.extend_from_slice(method_bytes);

        // Write path (varint length + string, or -1 if empty)
        if self.path.is_empty() {
            payload.extend(write_varint(-1));
        } else {
            let path_bytes = self.path.as_bytes();
            payload.extend(write_varint(path_bytes.len() as i64));
            payload.extend_from_slice(path_bytes);
        }

        // Write search (varint length + string, or -1 if empty)
        if self.search.is_empty() {
            payload.extend(write_varint(-1));
        } else {
            let search_bytes = self.search.as_bytes();
            payload.extend(write_varint(search_bytes.len() as i64));
            payload.extend_from_slice(search_bytes);
        }

        // Write headers (varint count, then pairs)
        payload.extend(write_varint(self.headers.len() as i64));
        for (key, value) in &self.headers {
            let key_bytes = key.as_bytes();
            payload.extend(write_varint(key_bytes.len() as i64));
            payload.extend_from_slice(key_bytes);
            let val_bytes = value.as_bytes();
            payload.extend(write_varint(val_bytes.len() as i64));
            payload.extend_from_slice(val_bytes);
        }

        // Write body (varint length + bytes, or -1 if empty)
        if self.body.is_empty() {
            payload.extend(write_varint(-1));
        } else {
            payload.extend(write_varint(self.body.len() as i64));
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
    pub fn to_payload(&self) -> Vec<u8> {
        let mut payload = Vec::new();

        // Write request ID (32 bytes)
        payload.extend_from_slice(&self.request_id);

        // Write status (varint)
        payload.extend(write_varint(i64::from(self.status)));

        // Write headers (varint count, then pairs)
        payload.extend(write_varint(self.headers.len() as i64));
        for (key, value) in &self.headers {
            let key_bytes = key.as_bytes();
            payload.extend(write_varint(key_bytes.len() as i64));
            payload.extend_from_slice(key_bytes);
            let val_bytes = value.as_bytes();
            payload.extend(write_varint(val_bytes.len() as i64));
            payload.extend_from_slice(val_bytes);
        }

        // Write body (varint length + bytes, or -1 if empty)
        if self.body.is_empty() {
            payload.extend(write_varint(-1));
        } else {
            payload.extend(write_varint(self.body.len() as i64));
            payload.extend_from_slice(&self.body);
        }

        payload
    }

    /// Deserializes an HTTP response from payload bytes.
    pub fn from_payload(payload: &[u8]) -> Result<Self> {
        let mut cursor = 0;

        // Read request ID (32 bytes)
        if payload.len() < 32 {
            return Err(Error::AuthError(
                "Response payload too short for request ID".into(),
            ));
        }
        let mut request_id = [0u8; 32];
        request_id.copy_from_slice(&payload[..32]);
        cursor += 32;

        // Read status (varint): judged at full width, a value past the u16
        // status field refused rather than folded to its low 16 bits.
        let (status, bytes_read) = read_varint(&payload[cursor..])?;
        cursor += bytes_read;
        let status = u16::try_from(status).map_err(|_| {
            Error::AuthError(format!(
                "authenticated response status out of range: {status}"
            ))
        })?;

        // Read headers (varint count, then pairs)
        let (header_count, bytes_read) = read_varint(&payload[cursor..])?;
        cursor += bytes_read;
        let count = if header_count > 0 {
            // Saturated, never truncated: a count past `usize` runs out of bytes.
            crate::primitives::saturating_usize(header_count.unsigned_abs())
        } else {
            0
        };
        // Bound the pre-allocation: each header is >= 2 bytes (key len varint +
        // value len varint), so a bogus count cannot OOM-abort before any read.
        let mut headers = Vec::with_capacity(bounded_capacity(
            count,
            payload.len().saturating_sub(cursor),
            2,
        ));
        for _ in 0..count {
            let (key_len, bytes_read) = read_varint(&payload[cursor..])?;
            cursor += bytes_read;
            let field = take(payload, cursor, key_len.max(0)).ok_or_else(|| {
                Error::AuthError("Response payload too short for header key".into())
            })?;
            let klen = field.len();
            let key = String::from_utf8(field.to_vec())
                .map_err(|e| Error::AuthError(format!("Invalid header key UTF-8: {e}")))?;
            cursor += klen;

            let (val_len, bytes_read) = read_varint(&payload[cursor..])?;
            cursor += bytes_read;
            let field = take(payload, cursor, val_len.max(0)).ok_or_else(|| {
                Error::AuthError("Response payload too short for header value".into())
            })?;
            let vlen = field.len();
            let value = String::from_utf8(field.to_vec())
                .map_err(|e| Error::AuthError(format!("Invalid header value UTF-8: {e}")))?;
            cursor += vlen;

            headers.push((key, value));
        }

        // Read body (varint length + bytes, -1 means empty)
        let (body_len, bytes_read) = read_varint(&payload[cursor..])?;
        cursor += bytes_read;
        let body = if body_len > 0 {
            // Strict (bsv-rs #843): refuse a body shorter than its length prefix,
            // as the request reader and the reference's StrictResponseReader do; a
            // lenient short body let an over-claim swallow a suffix past this check.
            let field = take(payload, cursor, body_len)
                .ok_or_else(|| Error::AuthError("Response payload too short for body".into()))?;
            cursor += field.len();
            field.to_vec()
        } else {
            Vec::new()
        };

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

/// The `len` bytes of `payload` at `cursor`, or `None` when fewer remain.
///
/// Compared to the bytes remaining, never `cursor + len`: on a 32-bit target
/// (wasm32) a length near `u32::MAX` wrapped that sum past the check, and an
/// `i64` cast to `usize` truncated a longer length to a shorter one (#108).
fn take(payload: &[u8], cursor: usize, len: i64) -> Option<&[u8]> {
    let len = usize::try_from(len).ok()?;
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
    if bytes.is_empty() {
        return Err(Error::AuthError("Empty varint".into()));
    }

    let first = bytes[0];
    if first < 253 {
        Ok((i64::from(first), 1))
    } else if first == 253 {
        // 0xFD: 2 bytes little-endian
        if bytes.len() < 3 {
            return Err(Error::AuthError("Incomplete varint (fd)".into()));
        }
        let value = u16::from_le_bytes([bytes[1], bytes[2]]);
        Ok((i64::from(value), 3))
    } else if first == 254 {
        // 0xFE: 4 bytes little-endian
        if bytes.len() < 5 {
            return Err(Error::AuthError("Incomplete varint (fe)".into()));
        }
        let value = u32::from_le_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]);
        Ok((i64::from(value), 5))
    } else {
        // 0xFF: 8 bytes little-endian
        if bytes.len() < 9 {
            return Err(Error::AuthError("Incomplete varint (ff)".into()));
        }
        let value = u64::from_le_bytes([
            bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7], bytes[8],
        ]);
        // Check if this is -1 (all 1s) which is used for "empty/missing"
        if value == u64::MAX {
            Ok((-1, 9))
        } else {
            Ok((value as i64, 9))
        }
    }
}

/// Writes a value as a Bitcoin-style varint.
/// Use value = -1 for "empty/missing" convention (writes 0xFF followed by 8 bytes of 0xFF).
#[allow(
    clippy::cast_possible_truncation,
    reason = "writer narrows by chosen prefix"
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
        let test_values: Vec<i64> = vec![0, 1, 127, 128, 252, 253, 255, 256, 65535, 65536, 1000000];

        for value in test_values {
            let encoded = write_varint(value);
            let (decoded, _bytes_read) = read_varint(&encoded).unwrap();
            assert_eq!(decoded, value, "Varint roundtrip failed for {}", value);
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
        assert!(decoded.body.is_empty());
    }
}
