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

use crate::primitives::to_index;
use crate::util::json;
use serde::de::{
    Deserialize, DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Unexpected,
    Visitor,
};
use serde_json::value::RawValue;
#[cfg(feature = "http")]
use serde_json::Value;
use std::cell::Cell;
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
/// writes, `"0"` to `"n-1"` in order, streams straight to its bytes; from the
/// first reorder, gap, repeat or non-byte on, each entry is noted as it came
/// ([`Entries`]) and placed by its index once the last is read ([`placed`]).
/// Nothing is sized from an index: a lone large index holds its own note alone.
fn object_form<'de, A: MapAccess<'de>>(
    mut fields: A,
    max: usize,
    read_byte: impl Fn(&mut A) -> Result<Option<u8>, A::Error>,
) -> Result<Option<Vec<u8>>, A::Error> {
    let mut inorder: Vec<u8> = Vec::new();
    let mut noted: Option<Entries> = None;
    while let Some(key) = fields.next_key_seed(Index { max })? {
        let Some(index) = key else {
            return Ok(None);
        };
        match (&mut noted, read_byte(&mut fields)?) {
            (None, Some(b)) if index == inorder.len() as u64 => inorder.push(b),
            (None, byte) => noted.insert(Entries::default()).note(index, byte),
            (Some(entries), byte) => entries.note(index, byte),
        }
    }
    Ok(match noted {
        None => Some(inorder),
        Some(entries) => placed(inorder, entries),
    })
}

/// An object form's key as its index below `max`, or `None` for a key that is
/// none ([`canonical_index`]). It is judged in the text the deserializer
/// lends, so this reader keeps nothing of a key, however long it is; one written
/// with an escape is held by the JSON reader ([`Element`]).
struct Index {
    max: usize,
}

impl<'de> DeserializeSeed<'de> for Index {
    type Value = Option<u64>;

    fn deserialize<D: Deserializer<'de>>(self, from: D) -> Result<Self::Value, D::Error> {
        from.deserialize_str(self)
    }
}

impl<'de> Visitor<'de> for Index {
    type Value = Option<u64>;

    // The words of serde's own `String` reader, as is `visit_bytes`.
    fn expecting(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str("a string")
    }

    fn visit_str<E>(self, key: &str) -> Result<Self::Value, E> {
        Ok(canonical_index(key, self.max))
    }

    fn visit_bytes<E: serde::de::Error>(self, key: &[u8]) -> Result<Self::Value, E> {
        match std::str::from_utf8(key) {
            Ok(key) => self.visit_str(key),
            Err(_) => Err(E::invalid_value(Unexpected::Bytes(key), &self)),
        }
    }
}

/// The most bytes one block of [`Entries`] holds.
const NOTE_BLOCK: usize = 1 << 13;

/// The entries of an object form from its first out of order on, in the order
/// they came: each a note of its index, seven bits a byte after the first six,
/// and its byte, so an entry is held in less than half its own text (two bytes
/// for an index below 64, five for one of seven digits, where its text is six
/// and twelve). The notes stand in blocks of [`NOTE_BLOCK`]; the one being
/// written grows by a sixteenth of all the notes, eight bytes at least, so what
/// is asked for and not yet written is never more than that, and a full one is
/// never copied to grow.
#[derive(Default)]
struct Entries {
    /// The blocks that are full, oldest first.
    full: Vec<Vec<u8>>,
    /// The block being written.
    last: Vec<u8>,
    /// The bytes of every note.
    bytes: usize,
    /// How many entries are noted.
    count: u64,
    /// The highest index noted.
    highest: u64,
}

impl Entries {
    /// Notes `index` with its byte, or as holding a value that is no byte.
    ///
    /// The first byte is the index's low six bits above two flags (`1`: more of
    /// the index follows; `2`: no byte); each byte after it seven bits more,
    /// its top bit set while more follow; then the entry's byte, if it has one.
    fn note(&mut self, index: u64, byte: Option<u8>) {
        let mut rest = index >> 6;
        let groups = (u64::BITS - rest.leading_zeros()).div_ceil(7) as usize;
        let length = 1 + groups + usize::from(byte.is_some());
        if self.last.capacity() - self.last.len() < length {
            if self.last.len() + length > NOTE_BLOCK {
                self.full.push(std::mem::take(&mut self.last));
            }
            let room = NOTE_BLOCK - self.last.len();
            let more = (self.bytes / 16).clamp(8, NOTE_BLOCK).min(room);
            self.last.reserve_exact(more.max(length));
        }
        let [low, ..] = index.to_le_bytes();
        let flags = u8::from(rest != 0) | (u8::from(byte.is_none()) << 1);
        self.last.push(((low & 0x3f) << 2) | flags);
        while rest != 0 {
            let [low, ..] = rest.to_le_bytes();
            rest >>= 7;
            self.last.push((low & 0x7f) | (u8::from(rest != 0) << 7));
        }
        self.last.extend(byte);
        self.bytes += length;
        self.count += 1;
        self.highest = self.highest.max(index);
    }

    /// Hands `keep` every note in the order it was made and holds on to those
    /// it answers true for, each moved down over the ones let go in its own
    /// block and the block cut to what is left, so no note is held twice.
    fn retain(&mut self, mut keep: impl FnMut(u64, Option<u8>) -> bool) {
        for block in self.full.iter_mut().chain([&mut self.last]) {
            let mut kept = 0;
            {
                let cells = Cell::from_mut(block.as_mut_slice()).as_slice_of_cells();
                let (mut notes, mut into) = (cells.iter(), cells.iter());
                loop {
                    let start = notes.clone();
                    let Some(first) = notes.next().map(Cell::get) else {
                        break;
                    };
                    let mut index = u64::from(first >> 2);
                    let mut more = first & 1 != 0;
                    let mut shift = 6;
                    while more {
                        let next = notes.next().map_or(0, Cell::get);
                        index |= u64::from(next & 0x7f).checked_shl(shift).unwrap_or(0);
                        more = next & 0x80 != 0;
                        shift += 7;
                    }
                    let byte = if first & 2 == 0 {
                        notes.next().map(Cell::get)
                    } else {
                        None
                    };
                    if keep(index, byte) {
                        let length = start.len() - notes.len();
                        for (from, to) in start.take(length).zip(&mut into) {
                            to.set(from.get());
                        }
                        kept += length;
                    }
                }
            }
            block.truncate(kept);
            block.shrink_to_fit();
        }
    }
}

/// The bytes of an object form whose first `bytes.len()` entries came in order
/// and whose later ones are `entries`: each note placed at its index, a later
/// one over an earlier, and the object a byte member when every index below
/// the highest holds a byte at the end. An index at or past the entries
/// present leaves a gap below it, so it is refused before anything is sized,
/// and what is sized is by the entries present.
///
/// The notes are read a quarter of the indices at a time, each reading placing
/// its own indices and letting their notes go ([`Entries::retain`]), so the
/// bytes and the notes are never both whole at once.
fn placed(mut bytes: Vec<u8>, mut entries: Entries) -> Option<Vec<u8>> {
    let held = bytes.len();
    if entries.highest >= (held as u64).saturating_add(entries.count) {
        return None;
    }
    entries.last.shrink_to_fit();
    let length = to_index(entries.highest).ok()?.checked_add(1)?.max(held);
    let at_once = (length - held).div_ceil(4);
    let mut from = 0;
    loop {
        let upto = from.max(held).saturating_add(at_once).min(length);
        bytes.reserve_exact(upto - bytes.len());
        bytes.resize(upto, 0);
        // A bit an index of this reading: set while the index holds a byte.
        let mut marks = vec![0u8; (upto - from).div_ceil(8)];
        let already = held.saturating_sub(from);
        for index in 0..already {
            if let Some(mark) = marks.get_mut(index / 8) {
                *mark |= 1 << (index % 8);
            }
        }
        let mut missing = upto - from - already;
        entries.retain(|index, byte| {
            let here = to_index(index)
                .ok()
                .filter(|&index| index < upto)
                .and_then(|index| Some((bytes.get_mut(index)?, index.checked_sub(from)?)));
            let Some((slot, offset)) = here else {
                return true;
            };
            if let Some(mark) = marks.get_mut(offset / 8) {
                let bit = 1 << (offset % 8);
                let marked = *mark & bit != 0;
                match byte {
                    Some(byte) => {
                        *slot = byte;
                        *mark |= bit;
                        missing -= usize::from(!marked);
                    }
                    None => {
                        *mark &= !bit;
                        missing += usize::from(marked);
                    }
                }
            }
            false
        });
        if missing != 0 {
            return None;
        }
        if upto == length {
            return Some(bytes);
        }
        from = upto;
    }
}

/// The historical object form off any deserializer's map, for the typed
/// members (`types/json_forms.rs`). An object of no key is `None`, as
/// `normalizeHistoricalByteObject` requires a key (`BRC100ByteEncoding.ts:52-71`),
/// or with `empty_object_bytes` the empty byte array, as the reference's reader
/// of a named byte field takes it (`normalizeBRC100ByteFields`, `:126-144`),
/// which the authentication message's `payload` and `signature` are read by
/// (#1861).
pub(crate) fn typed_object_bytes<'de, A: MapAccess<'de>>(
    fields: A,
    empty_object_bytes: bool,
) -> Result<Option<Vec<u8>>, A::Error> {
    let read = object_form(fields, MAX_BYTES, |fields| {
        fields.next_value::<Element>().map(|element| element.0)
    })?;
    Ok(read.filter(|bytes| empty_object_bytes || !bytes.is_empty()))
}

/// An object form's value off any deserializer: its byte, or `None` for a value
/// of any other kind, which this reader passes over and keeps nothing of. It is
/// no error here, since a later entry of the same key replaces it.
///
/// The JSON reader holds, until the whole text has been read: a key or a value
/// written with an escape, up to about twice its length where the escape comes
/// late; a byte for each level a value nests, in a buffer that doubles as it
/// grows; and a decimal of more significant digits than a `u64` holds, up to
/// about twice its length (`tests/auth_message_byte_object_heap_1861.rs`).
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

#[cfg(test)]
#[path = "byte_fields_old_table_tests.rs"]
mod old_table_tests;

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
