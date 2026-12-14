//! The upload route's required headers, read and validated as the reference's
//! uploader does before any of them is sent (`ts-stack@57c5f13`
//! `packages/sdk/src/storage/StorageUploader.ts:245-300`,
//! `validateUploadHeaders`, called at `:405-408`; `providerRecord` at
//! `:163-172`).
//!
//! The answer's `requiredHeaders` member is held as written ([`RequiredHeaders`]):
//! absent (no extra header, `:404-406`), not an object (refused in
//! `providerRecord`'s words), or its members in the order a JavaScript object
//! walks them (`Reflect.ownKeys` of the parsed record: array-index names ahead
//! in ascending order, then the others where they were inserted; a name
//! written twice keeps its place and its last value, as `JSON.parse` keeps
//! it). [`validate`] then judges each member in that order, in the
//! reference's words:
//!
//! - the name `__proto__`, `constructor` or `prototype`, a lowercased name
//!   that is not an HTTP token in lower case, or one of `connection`, `host`,
//!   `proxy-authorization`, `proxy-connection`, `te`, `trailer`,
//!   `transfer-encoding`, `upgrade`: `Upload route returned an unsafe
//!   required header name.`;
//! - `content-length`: a safe integer, or a string of decimal digits with no
//!   leading zero, equal to the file's size, else `Upload route returned a
//!   mismatched Content-Length header.`;
//! - any other value that is not a string: `Upload route returned an invalid
//!   required header.`; one carrying a CR or an LF: `Upload route returned an
//!   unsafe required header value.`;
//! - the names and values past 64 KiB of UTF-8 in all: `Upload route
//!   returned too many required header bytes.`.
//!
//! The names kept are lowercased, and two names that lowercase alike are one
//! header, the later value in the walk's order.
//!
//! The work is linear in the names: the reader and [`validate`] each keep a
//! name's place and its later value in one pass through a hash map from name
//! to place, never a scan of the names held. And the reader bounds the member
//! before that work, in the reference's order: the reference reads at most
//! 1 MiB of answer before it parses it (`MAX_PROVIDER_RESPONSE_BYTES`,
//! `readProviderJSON`, `:7`, `:174-243`), so once the member's names and
//! values come to more than 1 MiB of JSON text (counted from below: each
//! name and string value its UTF-8 bytes and quotes, any other value one
//! byte, a colon and a comma a member) the reader keeps no more of them and
//! the member is refused in that function's words, `Storage provider
//! response exceeds the configured size limit.`, ahead of the answer's other
//! checks.

use crate::primitives::SeededIndexMap;
use crate::{Error, Result};
use serde::de::{Deserialize, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde_json::Value;
use std::fmt;
use std::hash::{Hash, Hasher};

/// The header names the reference refuses (`StorageUploader.ts:9-18`).
const UNSAFE_HEADER_NAMES: &[&str] = &[
    "connection",
    "host",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// The bound on the names and values, in UTF-8 bytes (`:290`).
const MAX_HEADER_BYTES: usize = 64 * 1024;

/// The reference's bound on a provider's answer, in bytes (`:7`).
const MAX_PROVIDER_RESPONSE_BYTES: usize = 1024 * 1024;

/// The reference's refusal of an answer past that bound (`:178-179`, `:229-230`).
const OVERSIZED: &str = crate::util::idle_gap::PROVIDER_RESPONSE_TOO_LARGE;

/// The largest integer a JavaScript number holds exactly.
const MAX_SAFE_INTEGER: f64 = 9_007_199_254_740_991.0;

/// The `requiredHeaders` member of an upload route's answer, as written.
#[derive(Clone, Default)]
pub(crate) enum RequiredHeaders {
    /// The member is absent.
    #[default]
    Absent,
    /// The member is present and not an object (`null`, an array, a scalar).
    NotObject,
    /// The object's members in a JavaScript object's walk order.
    Entries(Vec<(String, Value)>),
    /// The object's members come to more than 1 MiB of JSON text; none kept.
    Oversized,
}

/// A header name as a hash map's key. Under `cfg(test)` each hash and each
/// comparison is counted (`work`), so a test can hold the reader's and the
/// validator's work to a linear count.
#[derive(Clone)]
struct Name(String);

impl Hash for Name {
    fn hash<H: Hasher>(&self, state: &mut H) {
        count_work();
        self.0.hash(state);
    }
}

impl PartialEq for Name {
    fn eq(&self, other: &Self) -> bool {
        count_work();
        self.0 == other.0
    }
}

impl Eq for Name {}

#[cfg(test)]
thread_local! {
    static WORK: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn count_work() {
    WORK.with(|w| w.set(w.get() + 1));
}

#[cfg(not(test))]
#[inline(always)]
fn count_work() {}

/// The hashes and comparisons of names counted on this thread since the last
/// call, which resets the count.
#[cfg(test)]
fn work() -> u64 {
    WORK.with(|w| w.replace(0))
}

/// A lower bound on the bytes of JSON text that wrote a member: its name and
/// a string value with their quotes (their UTF-8 bytes, which no escape
/// shortens), any other value one byte, the colon and a comma.
fn member_text_floor(name: &str, value: &Value) -> usize {
    let value_bytes = match value {
        Value::String(text) => text.len() + 2,
        _ => 1,
    };
    name.len() + 2 + 1 + value_bytes + 1
}

impl<'de> Deserialize<'de> for RequiredHeaders {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        deserializer.deserialize_any(HeadersVisitor)
    }
}

struct HeadersVisitor;

impl<'de> Visitor<'de> for HeadersVisitor {
    type Value = RequiredHeaders;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any JSON value")
    }

    fn visit_map<A: MapAccess<'de>>(
        self,
        mut map: A,
    ) -> std::result::Result<Self::Value, A::Error> {
        // The braces: the member's text is at least one byte past its members'.
        let mut text_floor = 1usize;
        let mut entries: SeededIndexMap<Name, Value> = SeededIndexMap::default();
        while let Some((key, value)) = map.next_entry::<String, Value>()? {
            text_floor = text_floor.saturating_add(member_text_floor(&key, &value));
            if text_floor > MAX_PROVIDER_RESPONSE_BYTES {
                drop(entries);
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                return Ok(RequiredHeaders::Oversized);
            }
            // A name written again keeps its place and takes the later value.
            entries.insert(Name(key), value);
        }
        let entries = entries.into_iter().map(|(Name(key), value)| (key, value));
        Ok(RequiredHeaders::Entries(js_walk_order(entries.collect())))
    }

    fn visit_seq<A: SeqAccess<'de>>(
        self,
        mut seq: A,
    ) -> std::result::Result<Self::Value, A::Error> {
        while seq.next_element::<IgnoredAny>()?.is_some() {}
        Ok(RequiredHeaders::NotObject)
    }

    fn visit_unit<E>(self) -> std::result::Result<Self::Value, E> {
        Ok(RequiredHeaders::NotObject)
    }

    fn visit_none<E>(self) -> std::result::Result<Self::Value, E> {
        Ok(RequiredHeaders::NotObject)
    }

    fn visit_bool<E>(self, _: bool) -> std::result::Result<Self::Value, E> {
        Ok(RequiredHeaders::NotObject)
    }

    fn visit_i64<E>(self, _: i64) -> std::result::Result<Self::Value, E> {
        Ok(RequiredHeaders::NotObject)
    }

    fn visit_u64<E>(self, _: u64) -> std::result::Result<Self::Value, E> {
        Ok(RequiredHeaders::NotObject)
    }

    fn visit_f64<E>(self, _: f64) -> std::result::Result<Self::Value, E> {
        Ok(RequiredHeaders::NotObject)
    }

    fn visit_str<E>(self, _: &str) -> std::result::Result<Self::Value, E> {
        Ok(RequiredHeaders::NotObject)
    }
}

/// The array index a name is, when it is one (`"0"` or a decimal with no
/// leading zero, below 2^32 - 1).
fn array_index(name: &str) -> Option<u64> {
    let canonical = name == "0"
        || (!name.is_empty()
            && !name.starts_with('0')
            && name.len() <= 10
            && name.bytes().all(|b| b.is_ascii_digit()));
    if !canonical {
        return None;
    }
    name.parse::<u64>()
        .ok()
        .filter(|&n| n < u64::from(u32::MAX))
}

/// The members in the order `Reflect.ownKeys` walks a parsed object.
fn js_walk_order(entries: Vec<(String, Value)>) -> Vec<(String, Value)> {
    let (mut indices, others): (Vec<_>, Vec<_>) = entries
        .into_iter()
        .partition(|(name, _)| array_index(name).is_some());
    indices.sort_by_key(|(name, _)| array_index(name));
    indices.extend(others);
    indices
}

/// Whether a lowercased name is a token of lower-case letters, digits and
/// `!#$%&'*+.^_`|~-` (`/^[!#$%&'*+.^_`|~0-9a-z-]+$/`, `:266`).
fn is_lower_token(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || b"!#$%&'*+.^_`|~-".contains(&b)
        })
}

fn refused(words: &str) -> Error {
    Error::OverlayError(words.to_string())
}

/// The `content-length` value as the reference reads it, when it is one
/// (`:270-282`): a safe integer written as its decimal, a string as given.
#[allow(
    clippy::cast_possible_truncation,
    reason = "range checked before this cast"
)]
fn content_length_text(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text.clone()),
        Value::Number(number) => {
            let n = number.as_f64()?;
            (n.fract() == 0.0 && n.abs() <= MAX_SAFE_INTEGER).then(|| format!("{}", n as i64))
        }
        _ => None,
    }
}

/// The headers to send, or the reference's refusal of the earliest member it
/// refuses. `expected_content_length` is the file's size.
#[allow(
    clippy::cast_precision_loss,
    reason = "the file's size compared as a double, as the reference's `Number(canonical) !== expectedContentLength` compares it (`StorageUploader.ts:250-253`); exact below 2^53"
)]
pub(crate) fn validate(
    headers: &RequiredHeaders,
    expected_content_length: usize,
) -> Result<Vec<(String, String)>> {
    let entries = match headers {
        RequiredHeaders::Absent => return Ok(Vec::new()),
        RequiredHeaders::NotObject => {
            return Err(refused(
                "Storage provider returned a malformed JSON object.",
            ))
        }
        RequiredHeaders::Oversized => return Err(refused(OVERSIZED)),
        RequiredHeaders::Entries(entries) => entries,
    };
    // One value a lowercased name, at the place it was first kept.
    let mut kept: SeededIndexMap<Name, String> = SeededIndexMap::default();
    let mut encoded_bytes = 0usize;
    for (key, value) in entries {
        if matches!(key.as_str(), "__proto__" | "constructor" | "prototype") {
            return Err(refused(
                "Upload route returned an unsafe required header name.",
            ));
        }
        let name = header_name(key)?;
        let text = if name == "content-length" {
            let canonical = content_length_text(value)
                .filter(|text| {
                    is_decimal(text)
                        && text.parse::<f64>().ok() == Some(expected_content_length as f64)
                })
                .ok_or_else(|| {
                    refused("Upload route returned a mismatched Content-Length header.")
                })?;
            encoded_bytes += name.len() + canonical.len();
            canonical
        } else {
            let Value::String(text) = value else {
                return Err(refused("Upload route returned an invalid required header."));
            };
            if text.contains(['\r', '\n']) {
                return Err(refused(
                    "Upload route returned an unsafe required header value.",
                ));
            }
            encoded_bytes += name.len() + text.len();
            if encoded_bytes > MAX_HEADER_BYTES {
                return Err(refused(
                    "Upload route returned too many required header bytes.",
                ));
            }
            text.clone()
        };
        kept.insert(Name(name), text);
    }
    Ok(kept
        .into_iter()
        .map(|(Name(name), text)| (name, text))
        .collect())
}

/// A required header's name lowercased, refused when it is no token or a
/// name the reference never lets a host set.
fn header_name(key: &str) -> Result<String> {
    let name = key.to_lowercase();
    if !is_lower_token(&name) || UNSAFE_HEADER_NAMES.contains(&name.as_str()) {
        return Err(refused(
            "Upload route returned an unsafe required header name.",
        ));
    }
    Ok(name)
}

/// `/^(0|[1-9]\d*)$/`.
fn is_decimal(text: &str) -> bool {
    text == "0"
        || (text.starts_with(|c: char| ('1'..='9').contains(&c))
            && text.bytes().all(|b| b.is_ascii_digit()))
}

/// A header's value is printed only under a public name (the secret `Debug`
/// class); a value that is not a string by its JSON text under the same rule.
impl fmt::Debug for RequiredHeaders {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RequiredHeaders::Absent => f.write_str("Absent"),
            RequiredHeaders::NotObject => f.write_str("NotObject"),
            RequiredHeaders::Oversized => f.write_str("Oversized"),
            RequiredHeaders::Entries(entries) => {
                let texts: Vec<(String, String)> = entries
                    .iter()
                    .map(|(name, value)| {
                        let text = match value {
                            Value::String(text) => text.clone(),
                            other => other.to_string(),
                        };
                        (name.clone(), text)
                    })
                    .collect();
                fmt::Debug::fmt(&crate::util::debug_redact::HeaderList(&texts), f)
            }
        }
    }
}

#[cfg(test)]
#[path = "upload_headers_tests.rs"]
mod tests;
