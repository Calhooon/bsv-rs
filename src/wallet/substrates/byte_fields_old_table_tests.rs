//! The object form's reader answers what the reader before it answered, on
//! generated objects (#1861): until then an object out of order was held in a
//! map keyed by index, about 70 bytes an entry; it is kept here, as it stood,
//! as the oracle of the notes that replaced it.
#![cfg(test)]

use super::{canonical_index, object_form, Element};
use crate::primitives::SeededIndexMap;
use serde::de::{DeserializeSeed, Deserializer, MapAccess, Visitor};
use std::borrow::Cow;
use std::fmt;

/// `object_form` as #1859 left it: the map keyed by index.
fn old_object_form<'de, A: MapAccess<'de>>(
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

/// An object read by one of the two readers under `max`.
struct Object {
    max: usize,
    old: bool,
}

impl<'de> Visitor<'de> for Object {
    type Value = Option<Vec<u8>>;

    fn expecting(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str("an object")
    }

    fn visit_map<A: MapAccess<'de>>(self, fields: A) -> Result<Self::Value, A::Error> {
        let element = |fields: &mut A| fields.next_value::<Element>().map(|element| element.0);
        if self.old {
            old_object_form(fields, self.max, element)
        } else {
            object_form(fields, self.max, element)
        }
    }
}

impl<'de> DeserializeSeed<'de> for Object {
    type Value = Option<Vec<u8>>;

    fn deserialize<D: Deserializer<'de>>(self, from: D) -> Result<Self::Value, D::Error> {
        from.deserialize_map(self)
    }
}

/// The verdict and the error text of one reader on `text`.
fn read(text: &str, max: usize, old: bool) -> Result<Option<Vec<u8>>, String> {
    let mut from = serde_json::Deserializer::from_str(text);
    let read = Object { max, old }.deserialize(&mut from);
    read.and_then(|bytes| from.end().map(|()| bytes))
        .map_err(|refusal| refusal.to_string())
}

/// A sequence of numbers that is the same on every run.
struct Draws(u64);

impl Draws {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, bound: usize) -> usize {
        (self.next() % bound as u64) as usize
    }
}

/// A generated object: `entries` indices in order, last to first or shuffled,
/// then one of the faults a round may plant (a missing index, a repeated key,
/// a key spelt `"01"`, a key far past the entries, a key at the bound, a key
/// that is no index, a long one and one written with an escape among them, a
/// value of every kind of JSON, or a text the JSON reader refuses), or none.
fn generated(draws: &mut Draws, entries: usize) -> String {
    let mut keys: Vec<String> = (0..entries).map(|index| index.to_string()).collect();
    match draws.below(4) {
        0 => {}
        1 => keys.reverse(),
        // In order, then out of it.
        2 => {
            let from = draws.below(entries + 1);
            keys[from..].reverse();
        }
        _ => {
            for last in (1..entries).rev() {
                keys.swap(last, draws.below(last + 1));
            }
        }
    }
    let mut fields: Vec<(String, String)> = keys
        .into_iter()
        .map(|key| (key, draws.below(256).to_string()))
        .collect();
    let at = |draws: &mut Draws, fields: &Vec<(String, String)>| draws.below(fields.len() + 1);
    for _ in 0..draws.below(3) {
        let value = [
            "7",
            "256",
            "-1",
            "1.5",
            "\"7\"",
            "null",
            "true",
            "[1,[2]]",
            "{\"0\":1}",
            "1.0",
            "-0",
            "2e0",
            "1e400",
            "false",
            "{}",
            "\"a long text \\u00e9 \\n \\\" with escapes\"",
            "\"\\ud83d\\ude00\"",
            "\"\\ud800\"",
            "\"a\nb\"",
            "{\"\\\"a\":[{\"\\n\":\"\\\\\"}]}",
            "{\"\\udc00\":1}",
            "[\"\\ud800\"]",
        ][draws.below(22)]
        .to_owned();
        let place = at(draws, &fields);
        let pick = draws.below(fields.len().max(1));
        match draws.below(9) {
            0 if !fields.is_empty() => drop(fields.remove(pick)),
            1 if !fields.is_empty() => {
                let key = fields[pick].0.clone();
                fields.insert(place, (key, value));
            }
            2 => fields.insert(place, (format!("0{}", draws.below(entries + 2)), value)),
            3 => fields.insert(place, ((entries + draws.below(5)).to_string(), value)),
            4 => {
                let far = [1_000_000, 268_435_455, 268_435_456, u64::MAX][draws.below(4)];
                fields.insert(place, (far.to_string(), value));
            }
            5 if !fields.is_empty() => fields[pick].1 = value,
            6 => {
                let key = [
                    "x",
                    "",
                    "-1",
                    "1.0",
                    "+1",
                    " 1",
                    "1 ",
                    "1e0",
                    "0x1",
                    "\\u0030",
                    "\\u0031",
                    "\\n",
                    "0\\\"",
                    "\\ud800",
                    "\\udc00\\u0030",
                    "\\q",
                    "0\n",
                    "\u{661}",
                ][draws.below(18)];
                fields.insert(place, (key.to_owned(), value));
            }
            // A long key: digits alone, after a zero, or with an escape in it.
            7 => {
                let digits = "9".repeat(20 + draws.below(2_000));
                let key = match draws.below(4) {
                    0 => digits,
                    1 => format!("0{digits}"),
                    2 => format!("{digits}\\u0039"),
                    _ => format!("\\\"{digits}"),
                };
                fields.insert(place, (key, value));
            }
            _ => {}
        }
    }
    let body: Vec<String> = fields
        .iter()
        .map(|(key, value)| format!("\"{key}\":{value}"))
        .collect();
    format!("{{{}}}", body.join(","))
}

/// 50,400 generated objects, most of a few entries and some whose notes fill
/// several blocks, each under the byte bound and under a small one: the two
/// readers answer the same bytes, the same refusal and the same error text on
/// every one. The old reader keeps each key in a `String`, the one in use
/// judges it where it stands. Plant: place a note's byte without its mark in
/// `placed`, or let go a note that `keep` answers true for, and this fails.
#[test]
fn the_notes_answer_what_the_map_keyed_by_index_answered_1861() {
    let mut draws = Draws(0x1861_1859_9e37_79b9);
    let (mut objects, mut differences, mut read_as_bytes, mut errors) = (0, 0, 0, 0);
    for round in 0..50_400 {
        let entries = match round % 126 {
            0 => 4_096 + draws.below(30_000),
            1..=5 => draws.below(400),
            _ => draws.below(12),
        };
        let text = generated(&mut draws, entries);
        for max in [super::MAX_BYTES, entries.max(1), entries + 3] {
            let (old, new) = (read(&text, max, true), read(&text, max, false));
            read_as_bytes += usize::from(matches!(new, Ok(Some(_))));
            errors += usize::from(new.is_err());
            if old != new {
                differences += 1;
                println!("{text:.200} under {max}: {old:.200?} then, {new:.200?} now");
            }
        }
        objects += 1;
    }
    println!(
        "objects {objects}, differences {differences} (read as bytes {read_as_bytes}, \
         refused in the JSON reader's words {errors}, of {} readings)",
        objects * 3
    );
    assert_eq!(objects, 50_400);
    assert!(
        read_as_bytes > 20_000 && errors > 1_000,
        "the rounds are of every kind"
    );
    assert_eq!(differences, 0);
}
