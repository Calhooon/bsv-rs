//! Materialize only the finite-depth code-5 schema, skipping extensions on raw
//! JSON at every record. Scalar type errors stay errors without walking a
//! malformed field's arbitrary descendants into serde Value.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::Object;
use crate::util::json;
use crate::wallet::substrates::byte_fields;
use serde_json::{value::RawValue, Value};

pub(in crate::wallet::substrates) fn body(text: &str) -> Option<Value> {
    let raw = json::from_str(text).ok()?;
    project(raw, Shape::Envelope)
}

/// Read a byte member from the projection (#1457): the array form the
/// projection decoded to its base64 text by [`project`], read back here
/// with no value per byte, or the historical object form as `byte_array` reads
/// it (`BRC100ByteEncoding.ts:52-86`).
pub(in crate::wallet::substrates) fn projected_bytes(value: &Value) -> Option<Vec<u8>> {
    match value {
        Value::String(text) => crate::primitives::from_base64(text)
            .ok()
            .filter(|bytes| bytes.len() <= byte_fields::MAX_BYTES),
        other => byte_fields::byte_array(other),
    }
}

#[derive(Clone, Copy)]
enum Shape {
    /// A member kept by its presence alone (`true`), its value never parsed.
    Presence,
    Scalar,
    Bytes,
    Strings,
    Envelope,
    Sends,
    Reviews,
    Send,
    Review,
}

impl Shape {
    fn fields(self) -> &'static [(&'static str, Self)] {
        match self {
            Shape::Envelope => &[
                ("isError", Shape::Scalar),
                ("code", Shape::Scalar),
                ("message", Shape::Scalar),
                ("txid", Shape::Scalar),
                ("tx", Shape::Bytes),
                ("noSendChange", Shape::Strings),
                ("sendWithResults", Shape::Sends),
                ("reviewActionResults", Shape::Reviews),
                // its presence alone, which internalizeAction's held answer
                // refuses (#1058); the createAction and signAction reading
                // never reads it
                ("signableTransaction", Shape::Presence),
            ],
            Shape::Send => &[("txid", Shape::Scalar), ("status", Shape::Scalar)],
            Shape::Review => &[
                ("txid", Shape::Scalar),
                ("status", Shape::Scalar),
                ("competingTxs", Shape::Strings),
                ("competingBeef", Shape::Bytes),
            ],
            _ => &[],
        }
    }
}

/// A `Shape::Bytes` member decoded with no value per element and carried as
/// base64 text (#1457): the array form through `bytes::read` (the success
/// path's reader), the historical object form through
/// `byte_fields::read_byte_member` (what `byte_array` reads of it); a scalar
/// `Some(Null)`, as the reference refuses a string byte member; an object that
/// is no byte member `None`, left for the object branch to keep as the
/// reference buffers it (`BRC100ByteEncoding.ts:52-71`).
fn project_bytes(raw: &RawValue, text: &str) -> Option<Value> {
    if text.starts_with('[') {
        return Some(match super::bytes::read(Some(raw), "", "", None, None) {
            Ok(bytes) => Value::String(crate::primitives::to_base64(&bytes)),
            Err(_) => Value::Null,
        });
    }
    if !text.starts_with('{') {
        return Some(Value::Null);
    }
    byte_fields::read_byte_member(raw, byte_fields::MAX_BYTES)
        .map(|bytes| Value::String(crate::primitives::to_base64(&bytes)))
}

fn project(raw: &RawValue, shape: Shape) -> Option<Value> {
    if matches!(shape, Shape::Presence) {
        return Some(Value::Bool(true));
    }
    let text = raw.get();
    if matches!(shape, Shape::Bytes) {
        if let Some(value) = project_bytes(raw, text) {
            return Some(value);
        }
        // An object that is no byte member falls through to the object branch.
    }
    if text.starts_with('{') {
        let object: Object<'_> = json::from_str(text).ok()?;
        let mut result = serde_json::Map::new();
        if matches!(shape, Shape::Bytes) {
            for (key, value) in object {
                result.insert(key, project(value, Shape::Scalar)?);
            }
        } else {
            for (key, shape) in shape.fields() {
                if let Some(value) = object.get(*key) {
                    result.insert((*key).into(), project(value, *shape)?);
                }
            }
        }
        return Some(Value::Object(result));
    }
    if text.starts_with('[') {
        let element = match shape {
            Shape::Sends => Shape::Send,
            Shape::Reviews => Shape::Review,
            Shape::Strings => Shape::Scalar,
            _ => return Some(Value::Array(Vec::new())),
        };
        let items: Vec<&RawValue> = json::from_str(text).ok()?;
        return items
            .into_iter()
            .map(|v| project(v, element))
            .collect::<Option<Vec<_>>>()
            .map(Value::Array);
    }
    // Nonfinite numbers cannot satisfy any scalar error predicate. Null has
    // the same rejection there; strings retain their representation residue.
    json::from_str(text).ok().or_else(|| {
        text.as_bytes()
            .first()
            .is_some_and(|b| b.is_ascii_digit() || *b == b'-')
            .then_some(Value::Null)
    })
}

#[cfg(all(test, feature = "http"))]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: tests
    use super::*;

    /// The byte member read through the projection (`project` then
    /// `projected_bytes`) is the bytes `byte_array` reads from the same form,
    /// for every form. The oracle is `byte_array` on the parsed value, sharing
    /// no code with the projection's array decode (#1457).
    fn agree(text: &str) {
        let raw: &RawValue = crate::util::json::from_str(text).unwrap();
        let projected = project(raw, Shape::Bytes).unwrap();
        let via_projection = projected_bytes(&projected);
        let oracle = crate::util::json::from_str::<Value>(text)
            .ok()
            .and_then(|value| byte_fields::byte_array(&value));
        assert_eq!(via_projection, oracle, "form {text}");
    }

    #[test]
    fn the_projection_reads_every_byte_member_form_as_byte_array_does_1457() {
        // Generated shapes: each length, the array form, the historical object
        // form, its reverse order and a repeated leading key.
        for n in 0..=8usize {
            let bytes: Vec<u8> = (0..n).map(|i| (i * 31 % 256) as u8).collect();
            let array: Vec<String> = bytes.iter().map(u8::to_string).collect();
            agree(&format!("[{}]", array.join(",")));
            // the integral-float array form (`1.0`, `-0`, `2e0`)
            let floats: Vec<String> = bytes.iter().map(|b| format!("{b}.0")).collect();
            agree(&format!("[{}]", floats.join(",")));
            if n > 0 {
                let pairs: Vec<String> = bytes
                    .iter()
                    .enumerate()
                    .map(|(i, b)| format!("\"{i}\":{b}"))
                    .collect();
                agree(&format!("{{{}}}", pairs.join(",")));
                let mut reversed = pairs;
                reversed.reverse();
                agree(&format!("{{{}}}", reversed.join(",")));
            }
        }
        // Edge forms: empty, out of range, a gap, a leading-zero key, a
        // repeated key, a non-byte element, a nested value, and the scalar
        // forms the reference refuses as byte members.
        for text in [
            "[]",
            "{}",
            "[256]",
            "[-1]",
            "[1,\"x\"]",
            "[[1]]",
            "[1.5]",
            "[-0,2e0]",
            "{\"1\":1}",
            "{\"0\":1,\"2\":2}",
            "{\"00\":1}",
            "{\"0\":9,\"0\":1}",
            "{\"2\":255,\"0\":1,\"1\":2}",
            "{\"0\":256}",
            "{\"0\":\"1\"}",
            "{\"0\":null}",
            "{\"0\":1.5}",
            "\"0102\"",
            "5",
            "true",
            "null",
        ] {
            agree(text);
        }
    }
}
