#![cfg(test)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code: a failed unwrap is the test failing

//! The reader against an oracle that shares no code with it: `serde_json`'s
//! own reader, and a walk of the value by the fixture's shape that finds an
//! array where a struct is read. On every generated value the reader answers
//! the refusal where the walk finds one, and `serde_json`'s answer (the same
//! value, the same words) everywhere else, a refused text written as its
//! length (`agrees`).

use super::{from_slice, from_str, from_value};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;

#[derive(Debug, PartialEq, Deserialize)]
struct Outer {
    a: Option<u32>,
    inner: Option<Inner>,
    list: Option<Vec<Inner>>,
    pair: Option<(Inner, u32)>,
    kind: Option<Kind>,
    map: Option<BTreeMap<String, Inner>>,
    wrapped: Option<Wrapped>,
}

#[derive(Debug, PartialEq, Deserialize)]
struct Inner {
    count: Option<u32>,
    label: Option<String>,
    child: Option<Box<Inner>>,
    kinds: Option<Vec<Kind>>,
}

/// A newtype struct: `serde_json` reads it as the value it wraps.
#[derive(Debug, PartialEq, Deserialize)]
struct Wrapped(Inner);

#[derive(Debug, PartialEq, Deserialize)]
enum Kind {
    Unit,
    New(Inner),
    Pair(u32, u32),
    Fields { z: u32 },
}

/// The fixture's shape, written out for the oracle.
#[derive(Clone, Copy)]
enum Shape {
    Outer,
    Inner,
    InnerList,
    Pair,
    Kind,
    Kinds,
    Map,
    Scalar,
}

/// The oracle's walk: is there an array where `shape` reads a struct?
fn array_in_struct_place(value: &Value, shape: Shape) -> bool {
    match (shape, value) {
        (Shape::Outer | Shape::Inner, Value::Array(_)) => true,
        (Shape::Outer | Shape::Inner, Value::Object(members)) => members.iter().any(|(name, v)| {
            let member = match name.as_str() {
                "inner" | "wrapped" | "child" => Shape::Inner,
                "list" => Shape::InnerList,
                "pair" => Shape::Pair,
                "kind" => Shape::Kind,
                "kinds" => Shape::Kinds,
                "map" => Shape::Map,
                _ => Shape::Scalar,
            };
            array_in_struct_place(v, member)
        }),
        (Shape::Kinds, Value::Array(items)) => items
            .iter()
            .any(|item| array_in_struct_place(item, Shape::Kind)),
        (Shape::Map, Value::Object(members)) => members
            .values()
            .any(|v| array_in_struct_place(v, Shape::Inner)),
        (Shape::InnerList, Value::Array(items)) => items
            .iter()
            .any(|item| array_in_struct_place(item, Shape::Inner)),
        (Shape::Pair, Value::Array(items)) => items
            .first()
            .is_some_and(|item| array_in_struct_place(item, Shape::Inner)),
        (Shape::Kind, Value::Object(members)) => {
            members.iter().any(|(name, v)| match name.as_str() {
                "New" => array_in_struct_place(v, Shape::Inner),
                "Fields" => matches!(v, Value::Array(_)),
                _ => false,
            })
        }
        _ => false,
    }
}

/// A small seeded generator, so the run is the same on every machine.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

fn scalar(rng: &mut Rng) -> Value {
    match rng.below(5) {
        0 => Value::Null,
        1 => json!(rng.below(1000)),
        2 => json!(format!("s{}", rng.below(10))),
        3 => json!(true),
        _ => json!(-1),
    }
}

/// A value for `shape`: mostly its own form, sometimes its fields as an
/// array in declaration order, sometimes another shape's.
fn generate(rng: &mut Rng, shape: Shape, depth: u32) -> Value {
    if depth > 6 || rng.below(10) == 0 {
        return scalar(rng);
    }
    match shape {
        Shape::Scalar => scalar(rng),
        Shape::Outer | Shape::Inner => {
            let fields: Vec<(&str, Shape)> = match shape {
                Shape::Outer => vec![
                    ("a", Shape::Scalar),
                    ("inner", Shape::Inner),
                    ("list", Shape::InnerList),
                    ("pair", Shape::Pair),
                    ("kind", Shape::Kind),
                    ("map", Shape::Map),
                    ("wrapped", Shape::Inner),
                ],
                _ => vec![
                    ("count", Shape::Scalar),
                    ("label", Shape::Scalar),
                    ("child", Shape::Inner),
                    ("kinds", Shape::Kinds),
                ],
            };
            let mut values: Vec<(&str, Value)> = Vec::new();
            for (name, s) in fields {
                if rng.below(3) != 0 {
                    values.push((name, generate(rng, s, depth + 1)));
                }
            }
            if rng.below(4) == 0 {
                Value::Array(values.into_iter().map(|(_, v)| v).collect())
            } else {
                Value::Object(
                    values
                        .into_iter()
                        .map(|(k, v)| (k.to_string(), v))
                        .collect(),
                )
            }
        }
        Shape::InnerList => Value::Array(
            (0..rng.below(4))
                .map(|_| generate(rng, Shape::Inner, depth + 1))
                .collect(),
        ),
        Shape::Kinds => Value::Array(
            (0..rng.below(3))
                .map(|_| generate(rng, Shape::Kind, depth + 1))
                .collect(),
        ),
        Shape::Map => Value::Object(
            (0..rng.below(3))
                .map(|at| (format!("k{at}"), generate(rng, Shape::Inner, depth + 1)))
                .collect(),
        ),
        Shape::Pair => json!([generate(rng, Shape::Inner, depth + 1), rng.below(9)]),
        Shape::Kind => kind(rng, depth),
    }
}

/// A value for `Kind`: every variant kind in its own form, as a bare name,
/// and with content of another form.
fn kind(rng: &mut Rng, depth: u32) -> Value {
    let name = ["Unit", "New", "Pair", "Fields", "Other"][rng.below(5) as usize];
    match rng.below(6) {
        0 => json!(name),
        1 => json!({ name: scalar(rng) }),
        2 => json!({ name: generate(rng, Shape::Inner, depth + 1) }),
        3 => json!({ name: [rng.below(9), rng.below(9)] }),
        4 => json!({ name: { "z": rng.below(9) } }),
        _ => json!({ name: [rng.below(9)] }),
    }
}

/// The five kinds of refusal that name a refused text.
const QUOTING: [&str; 5] = [
    "invalid type: string ",
    "invalid value: string ",
    "unknown variant ",
    "unknown field ",
    "duplicate field ",
];

/// The reader's refusal against `serde_json`'s: the same category, line and
/// column, and the same words, but where the oracle's hold a refused text
/// (between `"` or `` ` ``, no escape in this corpus) the reader's hold its
/// length as `<N bytes>`.
fn agrees(here: &serde_json::Error, plain: &serde_json::Error) -> bool {
    let place = |e: &serde_json::Error| (e.classify(), e.line(), e.column());
    if place(here) != place(plain) {
        return false;
    }
    let (here, plain) = (here.to_string(), plain.to_string());
    if let Some(agreed) = kind_agrees(&here, &plain) {
        return agreed;
    }
    if here == plain {
        return !QUOTING.iter().any(|kind| plain.starts_with(kind));
    }
    QUOTING.iter().any(|kind| {
        let (Some(quoted), Some(written)) = (plain.strip_prefix(kind), here.strip_prefix(kind))
        else {
            return false;
        };
        let Some(mark) = quoted.chars().next().filter(|c| matches!(c, '"' | '`')) else {
            return false;
        };
        let Some((text, after)) = quoted[1..].split_once(mark) else {
            return false;
        };
        written == format!("<{} bytes>{after}", text.len())
    })
}

/// Where the oracle's words hold a refused number, boolean or character
/// (between backticks after its kind), whether the reader's hold the kind's
/// name in its place and every other word as the oracle's; `None` where the
/// oracle's hold none.
fn kind_agrees(here: &str, plain: &str) -> Option<bool> {
    for kind in ["invalid type: ", "invalid value: "] {
        for (opening, named) in [
            ("integer `", "an integer"),
            ("floating point `", "a number"),
            ("boolean `", "a boolean"),
            ("character `", "a character"),
        ] {
            let Some(value) = plain
                .strip_prefix(kind)
                .and_then(|rest| rest.strip_prefix(opening))
            else {
                continue;
            };
            let (_, after) = value.split_once('`')?;
            return Some(here == format!("{kind}{named}{after}"));
        }
    }
    None
}

/// A refused number, boolean or character is written as its kind, never its
/// value (#1671): through the reader's own error type (a `Value`, a struct's
/// member) and below it (a bare value read from text).
#[test]
fn a_refusal_writes_a_refused_number_or_boolean_as_its_kind_1671() {
    #[derive(Debug, Deserialize)]
    struct Texts {
        #[allow(dead_code)]
        label: Option<String>,
        #[allow(dead_code)]
        a: Option<u8>,
        #[allow(dead_code)]
        b: Option<bool>,
    }
    for (text, words, value) in [
        (
            r#"{"label":12345678901234}"#,
            "invalid type: an integer, expected a string",
            "12345678901234",
        ),
        (
            r#"{"label":-12345678901234}"#,
            "invalid type: an integer, expected a string",
            "12345678901234",
        ),
        (
            r#"{"label":1234567.890625}"#,
            "invalid type: a number, expected a string",
            "1234567",
        ),
        (
            r#"{"label":true}"#,
            "invalid type: a boolean, expected a string",
            "true",
        ),
        (
            r#"{"a":999999999999}"#,
            "invalid value: an integer, expected u8",
            "999999999999",
        ),
        (
            r#"{"a":-999999999999}"#,
            "invalid value: an integer, expected u8",
            "999999999999",
        ),
        (
            r#"{"a":1e20}"#,
            "invalid type: a number, expected u8",
            "1e+20",
        ),
        (
            r#"{"b":12345678901234}"#,
            "invalid type: an integer, expected a boolean",
            "12345678901234",
        ),
    ] {
        let here = from_str::<Texts>(text).unwrap_err();
        let plain = serde_json::from_str::<Texts>(text).unwrap_err();
        assert!(plain.to_string().contains(value), "{text}: {plain}");
        assert!(here.to_string().starts_with(words), "{text}: {here}");
        assert!(!here.to_string().contains(value), "{text}: {here}");
        assert!(!format!("{here:?}").contains(value), "{text}: {here:?}");
        assert!(agrees(&here, &plain), "{text}: {here} / {plain}");
        let parsed: Value = serde_json::from_str(text).unwrap();
        let here = from_value::<Texts>(parsed.clone()).unwrap_err();
        let plain = serde_json::from_value::<Texts>(parsed).unwrap_err();
        assert_eq!(here.to_string(), words, "{text}");
        assert!(agrees(&here, &plain), "{text}: {here} / {plain}");
    }
    // A bare value, refused below the reader's own error type.
    for (text, words, value) in [
        (
            "12345678901234",
            "invalid type: an integer, expected a string",
            "1234567",
        ),
        (
            "1234567.890625",
            "invalid type: a number, expected a string",
            "1234567",
        ),
        ("true", "invalid type: a boolean, expected a string", "true"),
    ] {
        let here = from_str::<String>(text).unwrap_err();
        let plain = serde_json::from_str::<String>(text).unwrap_err();
        assert!(plain.to_string().contains(value), "{text}: {plain}");
        assert!(here.to_string().starts_with(words), "{text}: {here}");
        assert!(!here.to_string().contains(value), "{text}: {here}");
        assert!(agrees(&here, &plain), "{text}: {here} / {plain}");
    }
}

/// One value through the three readers, each against the oracle.
fn judge(value: &Value) -> bool {
    let refused = array_in_struct_place(value, Shape::Outer);
    let text = value.to_string();
    let plain_text = serde_json::from_str::<Outer>(&text);
    let plain_value = serde_json::from_value::<Outer>(value.clone());
    let answers = [
        ("from_str", from_str::<Outer>(&text), &plain_text),
        (
            "from_slice",
            from_slice::<Outer>(text.as_bytes()),
            &plain_text,
        ),
        (
            "from_value",
            from_value::<Outer>(value.clone()),
            &plain_value,
        ),
    ];
    for (door, here, plain) in answers {
        match (&here, plain, refused) {
            // The refusal, or `serde_json`'s own where it refuses a member
            // read before the array is reached.
            (Err(e), _, true) => assert!(
                e.to_string().contains("invalid type: sequence, expected")
                    || plain.as_ref().is_err_and(|p| agrees(e, p)),
                "{door} {text}: {e}"
            ),
            (Ok(a), Ok(b), false) => assert_eq!(a, b, "{door} {text}"),
            (Err(a), Err(b), false) => assert!(agrees(a, b), "{door} {text}: {a} / {b}"),
            _ => panic!("{door} {text}: here {here:?}, serde_json {plain:?}, refused {refused}"),
        }
    }
    refused
}

#[test]
fn a_struct_is_read_from_an_object_alone_at_every_depth_1670() {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let (mut refused, mut read) = (0, 0);
    for _ in 0..20_000 {
        let value = generate(&mut rng, Shape::Outer, 0);
        if judge(&value) {
            refused += 1;
        } else {
            read += 1;
        }
    }
    // Both arms reached, each many times over.
    assert!(
        refused > 2_000 && read > 2_000,
        "refused {refused}, read {read}"
    );
}

#[test]
fn the_cells_by_hand_1670() {
    // A top-level array, a nested one, a struct variant's array: refused.
    for text in [
        "[1]",
        r#"{"inner":[1,"z"]}"#,
        r#"{"list":[{"count":1},[2]]}"#,
        r#"{"pair":[[1],2]}"#,
        r#"{"kind":{"New":[1]}}"#,
        r#"{"kind":{"Fields":[1]}}"#,
    ] {
        let e = from_str::<Outer>(text).expect_err(text);
        assert!(
            e.to_string()
                .starts_with("invalid type: sequence, expected"),
            "{text}: {e}"
        );
    }
    // Arrays where an array is read, and the object forms: read.
    let read: Outer = from_str(
        r#"{"a":1,"inner":{"count":2},"list":[{"label":"z"}],"pair":[{},3],"kind":{"Fields":{"z":4}}}"#,
    )
    .unwrap();
    assert_eq!(read.kind, Some(Kind::Fields { z: 4 }));
    assert_eq!(read.pair.map(|p| p.1), Some(3));
    let read: Outer = from_str(r#"{"kind":{"Pair":[1,2]}}"#).unwrap();
    assert_eq!(read.kind, Some(Kind::Pair(1, 2)));
    // A byte after the value is refused as `serde_json` refuses it.
    assert_eq!(
        from_str::<Value>("{} 1").unwrap_err().to_string(),
        serde_json::from_str::<Value>("{} 1")
            .unwrap_err()
            .to_string()
    );
}

#[test]
fn a_raw_value_is_read_through_the_reader_1670() {
    #[derive(Deserialize)]
    struct Holder<'a> {
        #[serde(borrow)]
        raw: &'a serde_json::value::RawValue,
        boxed: Box<serde_json::value::RawValue>,
    }
    let text = r#"{"raw":[1, {"a":2}],"boxed":{"b":[3]}}"#;
    let held: Holder<'_> = from_str(text).unwrap();
    assert_eq!(held.raw.get(), r#"[1, {"a":2}]"#);
    assert_eq!(held.boxed.get(), r#"{"b":[3]}"#);
}

#[test]
fn every_variant_kind_answers_as_serde_json_answers_1670() {
    // Each variant kind as a bare name, with content of every form but an
    // array where a struct variant is read: through text, bytes and a
    // `Value`, the verdict is `serde_json`'s own and the refusal `agrees`.
    let mut cells = Vec::new();
    for name in ["Unit", "New", "Pair", "Fields", "Other"] {
        cells.push(json!({ "kind": name }));
        for content in [
            json!(null),
            json!(1),
            json!("z"),
            json!(true),
            json!({}),
            json!({ "z": 1 }),
            json!({ "count": 1 }),
            json!([1, 2]),
        ] {
            if !(matches!(name, "New" | "Fields") && content.is_array()) {
                cells.push(json!({ "kind": { name: content } }));
            }
        }
    }
    cells.push(json!({ "kind": 1 }));
    cells.push(json!({ "kind": null }));
    cells.push(json!({ "kind": {} }));
    cells.push(json!({ "kind": { "Unit": null, "Pair": [1, 2] } }));
    for value in cells {
        let text = value.to_string();
        let plain_text = serde_json::from_str::<Outer>(&text);
        let plain_value = serde_json::from_value::<Outer>(value.clone());
        for (door, here, plain) in [
            ("from_str", from_str::<Outer>(&text), &plain_text),
            (
                "from_slice",
                from_slice::<Outer>(text.as_bytes()),
                &plain_text,
            ),
            ("from_value", from_value::<Outer>(value), &plain_value),
        ] {
            match (&here, plain) {
                (Ok(a), Ok(b)) => assert_eq!(a, b, "{door} {text}"),
                (Err(a), Err(b)) => assert!(agrees(a, b), "{door} {text}: {a} / {b}"),
                _ => panic!("{door} {text}: here {here:?}, serde_json {plain:?}"),
            }
        }
    }
    // A struct variant's content as an array: refused through every entry.
    let value = json!({ "kind": { "Fields": [1] } });
    let text = value.to_string();
    for e in [
        from_str::<Outer>(&text).unwrap_err(),
        from_slice::<Outer>(text.as_bytes()).unwrap_err(),
        from_value::<Outer>(value).unwrap_err(),
    ] {
        assert!(
            e.to_string()
                .starts_with("invalid type: sequence, expected"),
            "{e}"
        );
    }
}

#[test]
fn a_refusal_writes_a_refused_text_as_its_length_1671() {
    // The five kinds, each through text and a `Value`: the text's length in
    // its place, `serde_json`'s category, line and column, no run of the text.
    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Strict {
        #[allow(dead_code)]
        n: Option<u32>,
        #[allow(dead_code)]
        k: Option<Kind>,
        #[allow(dead_code)]
        c: Option<char>,
    }
    for (text, words) in [
        (
            r#"{"n":"SECRETVALUE"}"#,
            "invalid type: string <11 bytes>, expected u32",
        ),
        (
            r#"{"c":"SECRETVALUE"}"#,
            "invalid value: string <11 bytes>, expected a character",
        ),
        (
            r#"{"k":"SECRETVALUE"}"#,
            "unknown variant <11 bytes>, expected one of `Unit`, `New`, `Pair`, `Fields`",
        ),
        (
            r#"{"SECRETVALUE":1}"#,
            "unknown field <11 bytes>, expected one of `n`, `k`, `c`",
        ),
        (r#"{"n":1,"n":2}"#, "duplicate field <1 bytes>"),
    ] {
        let here = from_str::<Strict>(text).unwrap_err();
        let plain = serde_json::from_str::<Strict>(text).unwrap_err();
        assert!(here.to_string().starts_with(words), "{text}: {here}");
        assert!(!here.to_string().contains("SECR"), "{text}: {here}");
        assert!(agrees(&here, &plain), "{text}: {here} / {plain}");
        if !text.contains(r#""n":2"#) {
            let value: Value = serde_json::from_str(text).unwrap();
            let here = from_value::<Strict>(value.clone()).unwrap_err();
            let plain = serde_json::from_value::<Strict>(value).unwrap_err();
            assert_eq!(here.to_string(), words, "{text}");
            assert!(agrees(&here, &plain), "{text}: {here} / {plain}");
        }
    }
    // An escaped text is counted as its bytes, not its escapes.
    let here = from_str::<Strict>(r#"{"n":"a\"\\\n\u0001é"}"#).unwrap_err();
    assert!(
        here.to_string()
            .starts_with("invalid type: string <7 bytes>, expected u32"),
        "{here}"
    );
}

/// A text that is no JSON is refused without a sample of it (#1671): a
/// marker stands on each side of the place each text breaks, and neither
/// form of the refusal carries it, through the reader's text and byte
/// entries, which every typed read of the crate goes through.
#[test]
fn a_syntax_refusal_carries_no_sample_of_its_text_1671() {
    for text in [
        r#"{"a":xMARKER1671}"#,
        r#"{"a":"MARKER1671" MARKER1671}"#,
        r#"{"MARKER1671" "MARKER1671"}"#,
        r#"["MARKER1671",MARKER1671]"#,
        r#"{"a":"MARKER1671"#,
        r#"{"a":"MARKER1671\qMARKER1671"}"#,
        r#"{"a":tMARKER1671}"#,
        r#"{"a":1.MARKER1671}"#,
        "\"MARKER1671\u{1}MARKER1671\"",
        r#"{"a":"MARKER1671"}MARKER1671"#,
        "MARKER1671",
    ] {
        let by_text = from_str::<Value>(text).unwrap_err();
        let by_bytes = from_slice::<Value>(text.as_bytes()).unwrap_err();
        for error in [by_text, by_bytes] {
            assert!(error.is_syntax() || error.is_eof(), "{text}: {error}");
            for out in [error.to_string(), format!("{error:?}")] {
                assert!(!out.contains("MARKER"), "{text}: {out}");
            }
        }
    }
}
