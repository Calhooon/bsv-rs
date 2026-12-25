//! A byte field of a wallet's JSON body read as the reference's
//! `HTTPWalletJSON` reads an array of byte numbers (#339, #365;
//! `ts-stack@edf6e03` `normalizeBRC100ByteArray`, `BRC100ByteEncoding.ts:5-23`,
//! `:81-86`): an array of integers 0 to 255, or the historical object form
//! `JSON.stringify(new Uint8Array(..))` writes. A success answer's byte
//! members are checked by `result_values` (`bytes.rs`, `raw_tree.rs`), and the
//! typed shapes read theirs by `types/json_forms.rs` ([`typed_object_bytes`]).
//!
//! [`byte_array`] reads a byte member off a materialized [`Value`], one value
//! per element; [`read_byte_member`] reads the same member straight from its
//! `RawValue` text with no value per element, for the readers that hold the
//! member's bytes alone (`result_values/bytes.rs`'s object fallback and the
//! overlay lookup facilitator). The two agree on every byte member, pinned by
//! a seeded property test with [`byte_array`] as the oracle.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use crate::primitives::SeededIndexMap;
use crate::util::json;
use serde::de::{Deserialize, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde_json::value::RawValue;
#[cfg(feature = "http")]
use serde_json::Value;
use std::borrow::Cow;
use std::fmt;

/// The wallet substrates' one byte bound (#526): the reference's
/// `MAX_WALLET_WIRE_FRAME_BYTES` (`ts-stack@edf6e03`
/// `packages/sdk/src/wallet/substrates/WalletWire.ts:9`), read by
/// `validateWalletResult` (`WalletResultValidation.ts:632-636`, `:680-733`,
/// `:873-879`): `bytes`' default bound here and in `result_values/bytes.rs`,
/// and the request, response and total-byte caps of
/// `result_values/boundary.rs`, `raw_tree.rs` and `wire.rs`; and, under their
/// own names (#532), the HTTP wire substrate's frame cap (`http_wire.rs`), the
/// argument validators' byte bound (`validation/crypto.rs`) and the wire
/// processor's (`wire/validation.rs`).
pub(crate) const MAX_BYTES: usize = 256 * 1024 * 1024;

/// `normalizeBRC100ByteArray` (`BRC100ByteEncoding.ts:81-86`), then
/// `bytes(value, call, field)` (`WalletResultValidation.ts:868-906`): an
/// array of integers 0 to 255, or the historical object form, at most 256 MiB.
///
/// The materialized reading `result_values/bytes.rs`'s object fallback left for
/// [`read_byte_member`] (#1457); now the reference's byte-array form for the
/// `http` substrate's review-action reader and the oracle its property tests
/// pin the streaming readers against, so it is read only with that feature.
#[cfg(feature = "http")]
pub(crate) fn byte_array(value: &Value) -> Option<Vec<u8>> {
    let bytes: Vec<u8> = match value {
        Value::Array(items) if items.len() <= MAX_BYTES => {
            items.iter().map(byte).collect::<Option<_>>()?
        }
        Value::Object(_) => historical_bytes(value)?,
        _ => return None,
    };
    (bytes.len() <= MAX_BYTES).then_some(bytes)
}

/// `normalizeHistoricalByteObject` (`BRC100ByteEncoding.ts:52-71`): the
/// object `JSON.stringify(new Uint8Array(..))` writes, at least one key, its
/// keys exactly `"0"` to `"n-1"`, each a byte. `Object.keys` lists integer
/// keys ascending whatever their order in the text, so each index is looked
/// up; `n` keys holding every index below `n` are exactly those. An empty
/// object is refused, as the reference's walker leaves it.
#[cfg(feature = "http")]
fn historical_bytes(value: &Value) -> Option<Vec<u8>> {
    let keys = value.as_object().filter(|keys| !keys.is_empty())?;
    (0..keys.len())
        .map(|i| keys.get(&i.to_string()).and_then(byte))
        .collect()
}

/// `isByte` (`BRC100ByteEncoding.ts:32-34`): `Number.isInteger` from 0 to
/// 255, so `1.0` and `-0` are bytes as `JSON.parse` reads them.
#[cfg(feature = "http")]
fn byte(value: &Value) -> Option<u8> {
    if let Some(n) = value.as_u64() {
        return u8::try_from(n).ok();
    }
    // an integral float in range: the first byte not below it is its value
    let n = (value.as_f64()).filter(|n| (0.0..=255.0).contains(n) && n.fract() == 0.0)?;
    (0..=u8::MAX).find(|&b| f64::from(b) >= n)
}

/// `byte` on a JSON number read by a visitor rather than off a [`Value`]: the
/// same accept set as [`byte`], an integer `0` to `255` or an integral float
/// in range (`1.0`, `-0`, `1e2`).
fn byte_from_f64(n: f64) -> Option<u8> {
    if (0.0..=255.0).contains(&n) && n.fract() == 0.0 {
        // The first byte not below it is its value, as `byte` reads one, with
        // no cast.
        (0..=u8::MAX).find(|&b| f64::from(b) >= n)
    } else {
        None
    }
}

/// A byte member's element or value read off its `RawValue` text, the same
/// accept set as [`byte`]: a JSON number in range, anything else (a string, a
/// container, a bool, null) no byte.
fn byte_from_raw(raw: &RawValue) -> Option<u8> {
    json::from_str::<f64>(raw.get())
        .ok()
        .and_then(byte_from_f64)
}

/// Read a byte member straight from its JSON text with no [`Value`] per
/// element, the same accept set as [`byte_array`] (`normalizeBRC100ByteArray`,
/// `BRC100ByteEncoding.ts:81-86`): an array of integers `0` to `255`, or the
/// historical object form `{"0": 1, ..}` whose distinct keys are exactly `"0"`
/// to `"n-1"` (a repeated key its last value, as `JSON.parse` keeps it) and
/// whose values are bytes, at most `max` bytes. Anything else (a scalar, an
/// empty object, a gap or a non-index key, a non-byte value, a length past
/// `max`) is `None`, as [`byte_array`] refuses it.
pub(crate) fn read_byte_member(raw: &RawValue, max: usize) -> Option<Vec<u8>> {
    read_member(raw, max, false)
}

/// As [`read_byte_member`], but an empty object `{}` is the empty byte array,
/// the one way the overlay lookup facilitator's field reader differs from
/// [`byte_array`] (`normalizeBRC100ByteFields`, `ts-stack@edf6e03`
/// `LookupResolver.ts:327-357`). The overlay lookup answer reader is its one
/// caller, so it is read under `overlay` with `http` (and in this file's tests).
#[cfg(all(feature = "http", any(feature = "overlay", test)))]
pub(crate) fn read_lookup_byte_field(raw: &RawValue, max: usize) -> Option<Vec<u8>> {
    read_member(raw, max, true)
}

/// Visit the member's text as a byte member or `None`; `empty_object_bytes`
/// reads `{}` as the empty byte array.
fn read_member(raw: &RawValue, max: usize, empty_object_bytes: bool) -> Option<Vec<u8>> {
    json::any_from_str(
        ByteMember {
            max,
            empty_object_bytes,
        },
        raw.get(),
    )
    .ok()
    .flatten()
}

/// `max` bytes at most; a byte member or `None`. `empty_object_bytes` reads an
/// empty object as the empty byte array (the lookup facilitator) rather than
/// `None` (`byte_array`).
struct ByteMember {
    max: usize,
    empty_object_bytes: bool,
}

impl<'de> Visitor<'de> for ByteMember {
    type Value = Option<Vec<u8>>;

    fn expecting(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str("an array of bytes or the historical object form")
    }

    // A scalar is no byte member: serde's default visit methods refuse it, which
    // this reader answers as `None`, as `byte_array` refuses a scalar.

    /// The array form: a byte an element, at most `max`, none held past a
    /// non-byte or the bound (`byte_array`'s `Value::Array` arm).
    fn visit_seq<A: SeqAccess<'de>>(self, mut elements: A) -> Result<Self::Value, A::Error> {
        let mut bytes = Vec::new();
        while let Some(element) = elements.next_element::<&RawValue>()? {
            if bytes.len() >= self.max {
                return Ok(None);
            }
            match byte_from_raw(element) {
                Some(b) => bytes.push(b),
                None => return Ok(None),
            }
        }
        Ok(Some(bytes))
    }

    /// The historical object form ([`object_form`]). An empty object is the
    /// empty byte array for the lookup facilitator, else `None` (`byte_array`).
    fn visit_map<A: MapAccess<'de>>(self, fields: A) -> Result<Self::Value, A::Error> {
        let read = object_form(fields, self.max, |fields| {
            fields.next_value::<&RawValue>().map(byte_from_raw)
        })?;
        Ok(read.filter(|bytes| self.empty_object_bytes || !bytes.is_empty()))
    }
}

/// The historical object form off `fields`, each value read by `read_byte`:
/// the distinct indices exactly `0` to `n-1`, a repeated index its last value,
/// each value a byte (`historical_bytes`), or `None`; no key at all is no bytes,
/// which the caller judges. The common form `JSON.stringify(new Uint8Array(..))`
/// writes, `"0"` to `"n-1"` in order, streams straight to its bytes; only a
/// reorder, a gap, a repeat or a non-byte spills to a sparse map keyed by
/// index (never grown to the index, so a lone large index holds no table of
/// its own).
fn object_form<'de, A: MapAccess<'de>>(
    mut fields: A,
    max: usize,
    read_byte: impl Fn(&mut A) -> Result<Option<u8>, A::Error>,
) -> Result<Option<Vec<u8>>, A::Error> {
    let mut inorder: Vec<u8> = Vec::new();
    let mut spill: Option<SeededIndexMap<u64, Option<u8>>> = None;
    while let Some(key) = fields.next_key::<Cow<'de, str>>()? {
        let Some(index) = canonical_index(&key, max) else {
            return Ok(None);
        };
        let byte = read_byte(&mut fields)?;
        match (&mut spill, byte) {
            (None, Some(b)) if index == inorder.len() as u64 => inorder.push(b),
            (None, _) => {
                let mut filled: SeededIndexMap<u64, Option<u8>> = SeededIndexMap::default();
                for (i, &b) in inorder.iter().enumerate() {
                    filled.insert(i as u64, Some(b));
                }
                filled.insert(index, byte);
                spill = Some(filled);
            }
            (Some(map), _) => {
                map.insert(index, byte);
            }
        }
    }
    let Some(entries) = spill else {
        return Ok(Some(inorder));
    };
    let mut bytes = Vec::with_capacity(entries.len());
    for index in 0..entries.len() as u64 {
        match entries.get(&index) {
            Some(&Some(b)) => bytes.push(b),
            _ => return Ok(None),
        }
    }
    Ok(Some(bytes))
}

/// The historical object form off any deserializer's map, for the typed
/// members (`types/json_forms.rs`): at least one key, as
/// `normalizeHistoricalByteObject` requires (`BRC100ByteEncoding.ts:52-71`).
pub(crate) fn typed_object_bytes<'de, A: MapAccess<'de>>(
    fields: A,
) -> Result<Option<Vec<u8>>, A::Error> {
    let read = object_form(fields, MAX_BYTES, |fields| {
        fields.next_value::<Element>().map(|element| element.0)
    })?;
    Ok(read.filter(|bytes| !bytes.is_empty()))
}

/// An object form's value off any deserializer: its byte, or `None` for a value
/// of any other kind, which is passed over with nothing held. It is no error
/// here, since a later entry of the same key replaces it.
struct Element(Option<u8>);

impl<'de> Deserialize<'de> for Element {
    fn deserialize<D: Deserializer<'de>>(from: D) -> Result<Self, D::Error> {
        from.deserialize_any(ElementVisitor).map(Self)
    }
}

struct ElementVisitor;

impl<'de> Visitor<'de> for ElementVisitor {
    type Value = Option<u8>;

    fn expecting(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str("a JSON value")
    }

    fn visit_u64<E>(self, n: u64) -> Result<Self::Value, E> {
        Ok(u8::try_from(n).ok())
    }

    fn visit_i64<E>(self, n: i64) -> Result<Self::Value, E> {
        Ok(u8::try_from(n).ok())
    }

    fn visit_f64<E>(self, n: f64) -> Result<Self::Value, E> {
        Ok(byte_from_f64(n))
    }

    fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut items: A) -> Result<Self::Value, A::Error> {
        while items.next_element::<IgnoredAny>()?.is_some() {}
        Ok(None)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut fields: A) -> Result<Self::Value, A::Error> {
        while fields.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
        Ok(None)
    }
}

/// `key` as a canonical decimal index below `max` (`"0"`, `"1"`, not `"00"`,
/// not `"01"`, not a value `max` or past it): the form `Object.keys` lists for
/// the historical byte object, so a non-canonical or out-of-range key is no
/// index and the object is no byte member.
fn canonical_index(key: &str, max: usize) -> Option<u64> {
    // Digits alone, no leading zero but `"0"` itself (`Object.keys`' decimal
    // form), a value below `max`. The decimal form is checked by the digits,
    // not by re-rendering the parsed value.
    let digits = key.as_bytes();
    let canonical = match digits {
        [b'0'] => true,
        [first, ..] if *first != b'0' => digits.iter().all(u8::is_ascii_digit),
        _ => false,
    };
    if !canonical {
        return None;
    }
    let index = key.parse::<u64>().ok()?;
    (index < max as u64).then_some(index)
}

#[cfg(all(test, feature = "http"))]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code
    use super::*;
    use serde_json::json;

    #[test]
    fn the_historical_object_form_is_read_by_its_indexes_in_any_text_order() {
        let read = |text: &str| byte_array(&json::from_str(text).unwrap());
        assert_eq!(read(r#"{"0":1,"1":2,"2":255}"#), Some(vec![1, 2, 255]));
        assert_eq!(read(r#"{"2":255,"0":1,"1":2}"#), Some(vec![1, 2, 255]));
        // a repeated key is its last value, as JSON.parse keeps it
        assert_eq!(read(r#"{"0":9,"0":1}"#), Some(vec![1]));
        assert_eq!(read("[1,2,255]"), Some(vec![1, 2, 255]));
        assert_eq!(read("[]"), Some(vec![]));
        // `Number.isInteger`: an integral float and negative zero are bytes
        assert_eq!(read("[1.0,-0.0,2e0]"), Some(vec![1, 0, 2]));
        assert_eq!(read(r#"{"0":255.0}"#), Some(vec![255]));
        // the integer text `-0` (#365)
        assert_eq!(read(r#"{"0":-0,"1":1}"#), Some(vec![0, 1]));
        assert_eq!(read("[-0]"), Some(vec![0]));
    }

    #[test]
    fn an_object_not_the_historical_form_is_refused() {
        for text in [
            "{}",
            r#"{"1":1}"#,
            r#"{"0":1,"2":2}"#,
            r#"{"00":1}"#,
            r#"{"0":1,"01":2}"#,
            r#"{"0":1,"length":1}"#,
            r#"{"0":256}"#,
            r#"{"0":-1}"#,
            r#"{"0":"1"}"#,
            r#"{"0":null}"#,
            r#"{"0":1.5}"#,
        ] {
            assert_eq!(byte_array(&json::from_str(text).unwrap()), None, "{text}");
        }
        assert_eq!(byte_array(&json!("0102")), None);
        assert_eq!(byte_array(&json!([1, 256])), None);
    }

    fn raw(text: &str) -> Box<RawValue> {
        RawValue::from_string(text.to_owned()).unwrap()
    }

    /// The oracle: [`byte_array`] off a materialized `Value`, the plainest
    /// reading, sharing no code with the streaming seed.
    fn oracle(text: &str) -> Option<Vec<u8>> {
        byte_array(&json::from_str(text).unwrap())
    }

    /// The oracle for the lookup field: an empty object is the empty byte array,
    /// else [`byte_array`].
    fn lookup_oracle(text: &str) -> Option<Vec<u8>> {
        let value: Value = json::from_str(text).unwrap();
        match value.as_object() {
            Some(object) if object.is_empty() => Some(Vec::new()),
            _ => byte_array(&value),
        }
    }

    /// Every byte-member shape over a small alphabet: the array form (each kind
    /// of element, in order and out) and the historical object form (every
    /// order of a few index and non-index keys, repeats, a gap, a non-byte
    /// value). The seeded streaming reader answers what the oracle answers, byte
    /// for byte, on each (#1457).
    fn corpus() -> Vec<String> {
        let values = [
            "0", "1", "255", "1.0", "-0", "2e0", "256", "-1", "1.5", "\"x\"", "true", "null",
            "[1]", "{}",
        ];
        let mut texts = Vec::new();
        // Arrays of length 0 to 3 over a compact element set.
        let elems = ["0", "255", "1.0", "-0", "256", "\"x\""];
        texts.push("[]".to_owned());
        for a in elems {
            texts.push(format!("[{a}]"));
            for b in elems {
                texts.push(format!("[{a},{b}]"));
                for c in ["1", "256", "[1]"] {
                    texts.push(format!("[{a},{b},{c}]"));
                }
            }
        }
        // Objects: every ordering of up to three entries drawn from a pool
        // holding two keys of `"0"` (a repeat), a gap key `"2"`, a non-index key
        // `"x"` and a non-canonical `"00"`, each paired with a value.
        let entries = [
            ("0", "1"),
            ("1", "2"),
            ("2", "255"),
            ("0", "7"),
            ("x", "1"),
            ("00", "1"),
            ("1", "256"),
        ];
        let object = |pairs: &[(&str, &str)]| {
            let body: Vec<String> = pairs.iter().map(|(k, v)| format!("\"{k}\":{v}")).collect();
            format!("{{{}}}", body.join(","))
        };
        texts.push("{}".to_owned());
        for &e1 in &entries {
            texts.push(object(&[e1]));
            for &e2 in &entries {
                texts.push(object(&[e1, e2]));
                for &e3 in &entries {
                    texts.push(object(&[e1, e2, e3]));
                }
            }
        }
        // Each bare value, a scalar no byte member (but the oracle's reading).
        for v in values {
            texts.push(v.to_owned());
        }
        texts
    }

    #[test]
    fn the_streaming_byte_reader_answers_what_byte_array_answers_1457() {
        for text in corpus() {
            assert_eq!(
                read_byte_member(&raw(&text), MAX_BYTES),
                oracle(&text),
                "read_byte_member disagrees on {text}"
            );
            assert_eq!(
                read_lookup_byte_field(&raw(&text), MAX_BYTES),
                lookup_oracle(&text),
                "read_lookup_byte_field disagrees on {text}"
            );
        }
    }

    #[test]
    fn the_streaming_byte_reader_holds_a_large_object_form_without_a_value_per_byte_1457() {
        // The historical object form of 4096 bytes in order; the oracle reads
        // it the same, and the reader holds its bytes, not a map of them.
        let body: String = (0..4096u32)
            .map(|i| format!("\"{i}\":{}", i % 256))
            .collect::<Vec<_>>()
            .join(",");
        let text = format!("{{{body}}}");
        let expected: Vec<u8> = (0..4096u32).map(|i| (i % 256) as u8).collect();
        assert_eq!(
            read_byte_member(&raw(&text), MAX_BYTES),
            Some(expected.clone())
        );
        assert_eq!(oracle(&text), Some(expected));
        // Reordered: the same bytes, by index.
        let reversed: String = (0..64u32)
            .rev()
            .map(|i| format!("\"{i}\":{i}"))
            .collect::<Vec<_>>()
            .join(",");
        let text = format!("{{{reversed}}}");
        let expected: Vec<u8> = (0..64u32).map(|i| i as u8).collect();
        assert_eq!(
            read_byte_member(&raw(&text), MAX_BYTES),
            Some(expected.clone())
        );
        assert_eq!(oracle(&text), Some(expected));
    }

    #[test]
    fn a_lone_large_index_holds_no_table_of_its_own_1457() {
        // An index far past the entry count is no byte member and allocates no
        // slot for its index (it is refused, as the oracle refuses it).
        let text = r#"{"1000000":1}"#;
        assert_eq!(read_byte_member(&raw(text), MAX_BYTES), None);
        assert_eq!(oracle(text), None);
        // One past `max` is refused at the index, never resized to.
        assert_eq!(read_byte_member(&raw(r#"{"0":1}"#), 0), None);
    }

    /// The oracle at an arbitrary `max`: [`byte_array`]'s reading with its byte
    /// bound set to `max` rather than `MAX_BYTES`, so the array form holds at
    /// most `max` elements and the historical object form's indices are exactly
    /// `0` to `n-1` with `n` at most `max`. The plainest form off a materialized
    /// `Value`, sharing no byte decoder with the streaming reader ([`byte`]
    /// reads a `Value`, the reader a `RawValue`).
    fn oracle_bounded(text: &str, max: usize, empty_object_bytes: bool) -> Option<Vec<u8>> {
        let value: Value = json::from_str(text).unwrap();
        match &value {
            Value::Array(items) => {
                if items.len() > max {
                    return None;
                }
                items.iter().map(byte).collect()
            }
            Value::Object(keys) if keys.is_empty() => empty_object_bytes.then(Vec::new),
            Value::Object(keys) => {
                if keys.len() > max {
                    return None;
                }
                (0..keys.len())
                    .map(|i| keys.get(&i.to_string()).and_then(byte))
                    .collect()
            }
            _ => None,
        }
    }

    #[test]
    fn the_streaming_byte_reader_answers_the_small_max_oracle_1457() {
        // The property holds at a small bound too, not at `MAX_BYTES` alone:
        // the array form at most `max` elements (the element bound in
        // `ByteMember::visit_seq`), the object form every index below `max`
        // (`canonical_index`'s `index < max`). Each shape read under, at and
        // over the bound.
        for max in [0usize, 1, 2, 3] {
            for text in corpus() {
                assert_eq!(
                    read_byte_member(&raw(&text), max),
                    oracle_bounded(&text, max, false),
                    "read_byte_member disagrees on {text} under {max}"
                );
                assert_eq!(
                    read_lookup_byte_field(&raw(&text), max),
                    oracle_bounded(&text, max, true),
                    "read_lookup_byte_field disagrees on {text} under {max}"
                );
            }
        }
    }

    #[test]
    fn the_array_bound_at_zero_and_a_u64_overflow_index_are_refused_1457() {
        // An array bound at zero holds no element (`ByteMember::visit_seq`'s
        // `bytes.len() >= self.max` guard), as the oracle at zero refuses it.
        assert_eq!(read_byte_member(&raw("[1]"), 0), None);
        assert_eq!(
            read_byte_member(&raw("[1]"), 0),
            oracle_bounded("[1]", 0, false)
        );
        // An index past `u64` is no canonical index (`canonical_index`'s
        // `key.parse::<u64>().ok()?`), so the object is no byte member, as the
        // oracle refuses it.
        let overflow = r#"{"18446744073709551616":1}"#;
        assert_eq!(read_byte_member(&raw(overflow), MAX_BYTES), None);
        assert_eq!(
            read_byte_member(&raw(overflow), MAX_BYTES),
            oracle(overflow)
        );
    }
}
