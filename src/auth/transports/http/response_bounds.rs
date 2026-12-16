//! Header bounds and mappings from SimplifiedFetchTransport.ts:234-356 (#416).

use reqwest::header::HeaderMap;

use super::headers;
use crate::{Error, Result};

#[cfg(test)]
#[path = "response_bounds_tests.rs"]
mod tests;

/// Fetch joins repeated header values and exposes each wire byte as Latin-1.
/// Encode that text as UTF-8 when measuring it or writing the signed payload.
pub(super) fn value(map: &HeaderMap, name: &str) -> Option<String> {
    if !map.contains_key(name) {
        return None;
    }
    Some(
        map.get_all(name)
            .iter()
            .map(|value| {
                value
                    .as_bytes()
                    .trim_ascii()
                    .iter()
                    .map(|byte| char::from(*byte))
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join(", "),
    )
}

pub(super) fn malformed(url: &str, header: &str, marker: &str, cause: &str) -> Error {
    Error::AuthError(format!(
        "Failed to parse {header} returned by {}: {marker}. {cause}",
        crate::util::debug_redact::Url(url)
    ))
}

pub(super) fn signature(url: &str, map: &HeaderMap) -> Result<Vec<u8>> {
    let text = value(map, headers::SIGNATURE).unwrap_or_default();
    let invalid = || {
        malformed(
            url,
            headers::SIGNATURE,
            "[invalid]",
            super::SIGNATURE_HEADER_FORM,
        )
    };
    super::decode_signature_header(&text).map_err(|_| invalid())
}

pub(super) fn request_id(map: &HeaderMap) -> Result<Option<Vec<u8>>> {
    let Some(text) = value(map, headers::REQUEST_ID) else {
        return Ok(None);
    };
    if !base64_shape(&text) {
        return Err(Error::AuthError(
            "Authenticated response request ID must be canonical base64".into(),
        ));
    }
    let invalid = || {
        Error::AuthError("Authenticated response request ID must encode exactly 32 bytes".into())
    };
    // A canonical encoding of 32 bytes is 44 characters. Avoid allocating
    // an arbitrarily long decoded value merely to reject its byte count.
    if text.len() != 44 {
        return Err(invalid());
    }
    let bytes = crate::primitives::from_base64(&text).map_err(|_| invalid())?;
    if bytes.len() != 32 || crate::primitives::to_base64(&bytes) != text {
        return Err(invalid());
    }
    Ok(Some(bytes))
}

/// The reference's regex checks framing; padding bits are checked separately
/// by decode/re-encode and use the second (32-byte) diagnostic.
fn base64_shape(text: &str) -> bool {
    let (body, suffix) = if let Some(body) = text.strip_suffix("==") {
        (body, 2)
    } else if let Some(body) = text.strip_suffix('=') {
        (body, 1)
    } else {
        (text, 0)
    };
    text.len().is_multiple_of(4)
        && body.len() % 4 == (4 - suffix) % 4
        && body
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'+' || byte == b'/')
}

/// The signed headers of a received response: every header read as `fetch`
/// reads it (`value`), the public list built from them
/// (`super::signed_response_headers`), then the reference's bounds on that
/// list, walked in byte order as `Headers.forEach` walks the names
/// (`SimplifiedFetchTransport.ts:313-340` at `ts-stack@57c5f130`).
pub(super) fn signed_headers(map: &HeaderMap) -> Result<Vec<(String, String)>> {
    let read = map
        .keys()
        .map(|name| (name.as_str(), value(map, name.as_str()).unwrap_or_default()));
    let signed = super::signed_response_headers(read)?;
    // Headers.forEach walks byte-sorted names before the reference sorts the
    // signed subset by localeCompare. Preserve its first-refusal order too.
    let mut by_bytes: Vec<_> = signed.iter().collect();
    by_bytes.sort_unstable_by(|(a, _), (b, _)| a.cmp(b));
    let mut total = 0;
    for (index, (name, text)) in by_bytes.into_iter().enumerate() {
        if name.is_empty() || name.len() > 1024 || text.len() > 32 * 1024 {
            return Err(Error::AuthError(
                "Authenticated response contains an oversized signed header".into(),
            ));
        }
        total += name.len() + text.len();
        if index >= 512 || total > 256 * 1024 {
            return Err(Error::AuthError(
                "Authenticated response signed headers exceed their limit".into(),
            ));
        }
    }
    Ok(signed)
}
