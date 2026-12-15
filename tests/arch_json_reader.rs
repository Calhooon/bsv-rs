//! Every JSON the library reads goes through its one reader (#1670).
//!
//! The rule: under `src/`, outside the one reader, no expression builds a
//! typed value from JSON text or from a JSON value except through the one
//! reader. `src/util/json.rs` reads a struct from a JSON object alone, by its
//! members' names, at every depth, where `serde_json`'s own readers also take
//! a JSON array as the struct's fields in order.
//!
//! Two holds, and what neither sees.
//!
//! 1. The compiler's list. Clippy's `disallowed_methods` (`clippy.toml`,
//!    denied in `src/lib.rs`, run by the lint job in every build it lints:
//!    the host's targets, each feature slice and `wasm32-unknown-unknown`)
//!    refuses a call of the functions it names, by the item the call resolves
//!    to: `serde_json`'s free readers, the inherent constructors of its
//!    `Deserializer` and `StreamDeserializer` and `Deserializer::into_iter`, a
//!    response's own `json` reader, and `IntoDeserializer::into_deserializer`.
//!    It refuses those items alone. A path names a function, an inherent
//!    method or a trait's method for every type, never one type's impl of a
//!    trait, so it cannot name `T::deserialize(value)` (serde's
//!    `Deserialize::deserialize`, whose other calls are every handwritten
//!    `Deserialize` impl's), a `Value`'s own `Deserializer` methods
//!    (`value.deserialize_any(v)`) or `Value`'s `FromStr`.
//! 2. This guard, on the token stream. It reads every file under `src/` with
//!    the shared scanner (`tests/arch_support/mod.rs`: comments, literals and
//!    `#[cfg(test)]` items are no code), once as a native build and once as a
//!    wasm32 build, a raw identifier (`r#name`) read as its name, and refuses
//!    in the code of every file but the reader's and the files of tests
//!    (`*_tests.rs`, `tests.rs`) these direct forms, and no others:
//!    - a path through `serde_json` to one of its readers (`from_str`,
//!      `from_slice`, `from_value`, `from_reader`, `from_trait`,
//!      `Deserializer`, `StreamDeserializer`, the module `de`), at any depth
//!      of the path, named in a `use` list nested to any depth, a glob of one
//!      of its modules, the module `value` named itself, or the crate renamed
//!      (`serde_json as`, `self as`);
//!    - a response's own JSON reader, `.json()`, `.json::<T>()` or called by
//!      its path (`Response::json(r)`) (a request's `.json(&body)` writes and
//!      is not refused);
//!    - `into_deserializer`, and a `Value` read from text by `FromStr` written
//!      with `Value` in the call (`t.parse::<Value>()`, `Value::from_str(t)`,
//!      `<Value as FromStr>::from_str(t)`);
//!    - a `deserialize` or `deserialize_<kind>` call, by method or by path,
//!      with a turbofish or without, named as a function value
//!      (`.map(T::deserialize)`), and a call of a function of the crate whose
//!      signature names `Deserializer`, whose deserializer is not one the
//!      enclosing function was handed (a parameter of a `fn` whose signature
//!      names `Deserializer`, or serde's `MapAccessDeserializer` or
//!      `SeqAccessDeserializer` over an access).
//!
//! What neither the compiler's list nor this guard sees is a read reached
//! through an indirection, of every kind: a name bound to the JSON crate's
//! types or functions by another item (a type alias, a re-export), a call
//! through a trait object or a function pointer, a generic helper handed the
//! JSON crate's deserializer, a call a macro assembles from pieces, and code
//! generated or included at build time; and a dependency's own function that
//! reads JSON from text it is handed.
//!
//! Not every door that reads a struct has a test that sends it an array, and
//! nothing here ties a call of the one reader to a test: a census of the
//! doors that checks itself is not one of these holds.
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

mod arch_support;

use arch_support::{code_tokens, Token};

/// The one reader.
const READER: &str = "src/util/json.rs";

/// `serde_json`'s readers, by the name a path or a `use` gives them.
const READERS: &[&str] = &[
    "from_str",
    "from_slice",
    "from_value",
    "from_reader",
    "from_trait",
    "Deserializer",
    "StreamDeserializer",
    "de",
];

/// The tokens with each raw identifier (`r # name`) read as its name, so
/// every rule below reads `r#deserialize` as `deserialize`.
fn unraw<'a>(tokens: &[Token<'a>]) -> Vec<Token<'a>> {
    let mut out = Vec::with_capacity(tokens.len());
    let mut i = 0;
    while let Some(token) = tokens.get(i) {
        let raw = token.text == "r"
            && !token.literal
            && tokens.get(i + 1).is_some_and(|t| t.text == "#")
            && tokens
                .get(i + 2)
                .is_some_and(|t| t.text.starts_with(|c: char| c.is_alphabetic() || c == '_'));
        if raw {
            out.push(tokens[i + 2]);
            i += 3;
        } else {
            out.push(*token);
            i += 1;
        }
    }
    out
}

/// Does the path or `use` tree that follows `serde_json ::` at `at` reach a
/// reader: a reader's name at any depth of the path or of a nested list,
/// the module `value` named itself (its `from_value` then called as
/// `value::from_value`), a glob, or a rename (`self as`)? `end` is the end of
/// the enclosing list, or the tokens' length for a path at the top.
fn path_reads(tokens: &[Token<'_>], at: usize, end: usize) -> bool {
    let top = end >= tokens.len();
    let mut i = at;
    while i < end {
        let Some(token) = tokens.get(i) else {
            return false;
        };
        let next = tokens.get(i + 1).map(|t| t.text);
        if token.text == "{" {
            // A nested list: read to its own close, then on to the next tree.
            let close = arch_support::group_end(tokens, i).min(end);
            if path_reads(tokens, i + 1, close.saturating_sub(1)) {
                return true;
            }
            if top {
                return false;
            }
            i = close;
            continue;
        }
        if token.text == "," && !top {
            i += 1;
            continue;
        }
        let reads = READERS.contains(&token.text)
            || token.text == "*"
            || (token.text == "value" && next != Some("::"))
            || (token.text == "self" && next == Some("as"));
        if reads {
            return true;
        }
        match next {
            Some("::") => i += 2,
            _ if top => return false,
            _ => {
                // Inside a list: skip to the next `,` at this depth.
                let mut j = i + 1;
                while j < end && tokens[j].text != "," {
                    j = match tokens[j].text {
                        "{" | "(" | "[" => arch_support::group_end(tokens, j),
                        _ => j + 1,
                    };
                }
                i = j;
            }
        }
    }
    false
}

/// The index past a turbofish (`:: < .. >`) at `at`, or `at` itself.
fn past_turbofish(tokens: &[Token<'_>], at: usize) -> usize {
    if tokens.get(at).map(|t| t.text) != Some("::")
        || tokens.get(at + 1).map(|t| t.text) != Some("<")
    {
        return at;
    }
    let mut depth = 0usize;
    for (i, token) in tokens.iter().enumerate().skip(at + 1) {
        match token.text {
            "<" => depth += 1,
            ">" => {
                depth -= 1;
                if depth == 0 {
                    return i + 1;
                }
            }
            ">>" => {
                depth = depth.saturating_sub(2);
                if depth == 0 {
                    return i + 1;
                }
            }
            _ => {}
        }
    }
    tokens.len()
}

/// The names of the parameters of the `fn` whose body holds `at`, when its
/// signature names `Deserializer`: the deserializers it was handed.
fn handed_deserializers<'a>(tokens: &[Token<'a>], at: usize) -> Vec<&'a str> {
    for fn_at in (0..at).rev().filter(|&i| tokens[i].text == "fn") {
        let Some(body) = body_of(tokens, fn_at) else {
            continue;
        };
        if body >= at || arch_support::group_end(tokens, body) <= at {
            continue;
        }
        let signature = &tokens[fn_at..body];
        if !signature.iter().any(|t| t.text == "Deserializer") {
            return Vec::new();
        }
        let Some(open) = (fn_at..body).find(|&i| tokens[i].text == "(") else {
            return Vec::new();
        };
        let close = arch_support::group_end(tokens, open).min(body);
        return (open + 1..close)
            .filter(|&i| tokens.get(i + 1).is_some_and(|t| t.text == ":"))
            .map(|i| tokens[i].text)
            .collect();
    }
    Vec::new()
}

/// The index of the body's `{` of the `fn` at `fn_at`, outside the groups
/// of its signature (`[u8; 32]`); none for a declaration (`;`).
fn body_of(tokens: &[Token<'_>], fn_at: usize) -> Option<usize> {
    let mut body = fn_at + 1;
    while let Some(token) = tokens.get(body) {
        match token.text {
            "{" => return Some(body),
            ";" => return None,
            "(" | "[" => body = arch_support::group_end(tokens, body),
            _ => body += 1,
        }
    }
    None
}

/// The crate's own functions generic over a deserializer, by name: each
/// `fn` (other than serde's `deserialize` and a visitor's `visit_*`) whose
/// signature names `Deserializer`. A call of one is a deserialize call.
fn deserializer_helpers<'a>(tokens: &[Token<'a>]) -> Vec<&'a str> {
    let mut out = Vec::new();
    for fn_at in (0..tokens.len()).filter(|&i| tokens[i].text == "fn") {
        let (Some(name), Some(body)) = (tokens.get(fn_at + 1), body_of(tokens, fn_at)) else {
            continue;
        };
        let serde_own = name.text == "deserialize" || name.text.starts_with("visit_");
        if !serde_own && tokens[fn_at..body].iter().any(|t| t.text == "Deserializer") {
            out.push(name.text);
        }
    }
    out
}

/// Is the expression of `tokens[from..to]` a deserializer the enclosing
/// function was handed, or serde's own adapter over an access it was handed?
fn is_handed(tokens: &[Token<'_>], from: usize, to: usize, handed: &[&str]) -> bool {
    match tokens.get(from..to) {
        Some([one]) => handed.contains(&one.text),
        Some([adapter, colons, new, ..]) => {
            matches!(
                adapter.text,
                "MapAccessDeserializer" | "SeqAccessDeserializer"
            ) && colons.text == "::"
                && new.text == "new"
        }
        _ => false,
    }
}

/// Is one of the arguments of the call whose `(` is at `open` (or, with
/// `first`, its first) a deserializer the enclosing function was handed?
fn hands_on(tokens: &[Token<'_>], open: usize, first: bool, handed: &[&str]) -> bool {
    let close = arch_support::group_end(tokens, open).saturating_sub(1);
    let mut from = open + 1;
    let mut i = from;
    while i <= close {
        if i == close || tokens[i].text == "," {
            if is_handed(tokens, from, i, handed) {
                return true;
            }
            if first {
                return false;
            }
            from = i + 1;
            i += 1;
            continue;
        }
        i = match tokens[i].text {
            "(" | "[" | "{" => arch_support::group_end(tokens, i),
            _ => i + 1,
        };
    }
    false
}

/// Does the path that ends before `at` (its `::`) name `Value`: `Value ::`,
/// `serde_json :: Value ::`, `< Value as FromStr > ::`?
fn qualified_by_value(tokens: &[Token<'_>], at: usize) -> bool {
    let mut i = at;
    while i > 0 {
        i -= 1;
        let text = tokens[i].text;
        if text == "Value" {
            return true;
        }
        let path = matches!(text, "::" | "<" | ">" | "as")
            || text.starts_with(|c: char| c.is_alphanumeric() || c == '_');
        if !path || tokens[i].literal {
            return false;
        }
    }
    false
}

/// The sites of `tokens` that read JSON outside the reader, as `line: text`.
/// `helpers` are the crate's functions generic over a deserializer.
fn sites(tokens: &[Token<'_>], helpers: &[&str]) -> Vec<String> {
    let tokens = unraw(tokens);
    let tokens = tokens.as_slice();
    let mut out = Vec::new();
    for (at, token) in tokens.iter().enumerate() {
        if token.literal {
            continue;
        }
        let prev = at.checked_sub(1).map(|i| tokens[i].text);
        let next = tokens.get(at + 1).map(|t| t.text);
        let path_or_method = matches!(prev, Some("." | "::"));
        // `serde_json :: <path reaching a reader>`, or `serde_json as`.
        if token.text == "serde_json"
            && (next == Some("as")
                || (next == Some("::") && path_reads(tokens, at + 2, tokens.len())))
        {
            out.push(format!("{}: serde_json reader", token.line));
        }
        // `. json ( )`, `. json :: <`, or a path's `:: json (` / `:: json :: <`.
        if token.text == "json"
            && matches!(
                (prev, next, tokens.get(at + 2).map(|t| t.text)),
                (Some("."), Some("("), Some(")"))
                    | (Some("." | "::"), Some("::"), Some("<"))
                    | (Some("::"), Some("("), _)
            )
        {
            out.push(format!("{}: a response's json reader", token.line));
        }
        // A value turned into a deserializer by hand.
        if token.text == "into_deserializer" {
            out.push(format!("{}: a value read by hand", token.line));
        }
        // A `Value` read from text by `FromStr`: `t.parse::<Value>()`,
        // `Value::from_str(t)`, `<Value as FromStr>::from_str(t)`.
        let parse_value = token.text == "parse"
            && path_or_method
            && next == Some("::")
            && tokens[at + 1..past_turbofish(tokens, at + 1)]
                .iter()
                .any(|t| t.text == "Value");
        let from_str_value =
            token.text == "from_str" && prev == Some("::") && qualified_by_value(tokens, at - 1);
        if parse_value || from_str_value {
            out.push(format!("{}: a value read from text by FromStr", token.line));
        }
        // `T::deserialize(x)`, `T::deserialize::<D>(x)`, `seed.deserialize(x)`,
        // `x.deserialize_any(v)`, `Deserializer::deserialize_map(x, v)`, a
        // helper generic over its deserializer (`read_hex(x)`), or one named
        // as a function value (`.map(T::deserialize)`): `x` is a deserializer
        // the enclosing function was handed.
        let deserialize = token.text == "deserialize" || token.text.starts_with("deserialize_");
        let helper = helpers.contains(&token.text)
            && !matches!(prev, Some("fn" | "."))
            && tokens.get(past_turbofish(tokens, at + 1)).map(|t| t.text) == Some("(");
        if (deserialize && path_or_method) || helper {
            let handed = handed_deserializers(tokens, at);
            let open = past_turbofish(tokens, at + 1);
            let ok = if tokens.get(open).map(|t| t.text) != Some("(") {
                false
            } else if prev == Some(".") {
                // The receiver: `x . deserialize_any (`; `seed . deserialize (`
                // hands its argument.
                (token.text != "deserialize"
                    && at >= 2
                    && is_handed(tokens, at - 2, at - 1, &handed))
                    || (token.text == "deserialize" && hands_on(tokens, open, true, &handed))
            } else {
                // A path call: the deserializer is the first argument of a
                // serde method, any argument of a helper.
                hands_on(tokens, open, !helper || deserialize, &handed)
            };
            if !ok {
                out.push(format!("{}: a deserializer not handed in", token.line));
            }
        }
    }
    out
}

/// A file of tests under `src/` (`*_tests.rs`, `tests.rs`), compiled into
/// the library's test build alone: its oracles read with `serde_json`.
fn is_test_file(path: &str) -> bool {
    path.ends_with("_tests.rs") || path.ends_with("/tests.rs")
}

#[test]
fn every_json_read_goes_through_the_one_reader_1670() {
    let sources: Vec<_> = arch_support::sources()
        .into_iter()
        .filter(|s| s.path != READER && !is_test_file(&s.path))
        .collect();
    assert!(
        sources.len() > 500,
        "the sources were read: {}",
        sources.len()
    );
    let builds: Vec<Vec<_>> = sources
        .iter()
        .map(|s| {
            [false, true]
                .map(|wasm| unraw(&code_tokens(&s.text, wasm)))
                .to_vec()
        })
        .collect();
    // The crate's functions generic over a deserializer, in every file and
    // under either target: a call of one anywhere is read as a deserialize.
    let mut helpers: Vec<&str> = builds
        .iter()
        .flatten()
        .flat_map(|t| deserializer_helpers(t))
        .collect();
    helpers.sort_unstable();
    helpers.dedup();
    let mut errors = Vec::new();
    for (source, tokens) in sources.iter().zip(&builds) {
        for build in tokens {
            for site in sites(build, &helpers) {
                errors.push(format!("{}:{site}", source.path));
            }
        }
    }
    errors.sort();
    errors.dedup();
    assert!(
        errors.is_empty(),
        "read JSON through crate::util::json:\n{}",
        errors.join("\n")
    );
    // The reader itself holds the calls it wraps.
    let reader = arch_support::read(READER);
    assert_ne!(
        sites(&code_tokens(&reader, false), &[]),
        [] as [std::string::String; 0]
    );
}

/// The sites of a fixture's text, read as the guard reads a file under
/// `src/`: the helpers of the text itself, under `wasm` or not.
fn fixture_sites(text: &str, wasm: bool) -> Vec<String> {
    let tokens = code_tokens(text, wasm);
    let helpers = deserializer_helpers(&unraw(&tokens));
    sites(&tokens, &helpers)
}

#[test]
fn the_guard_finds_each_form_it_names_1670() {
    let refused = [
        "fn f() { let v: T = serde_json::from_str(t)?; }",
        "fn f() { let v = serde_json::from_slice::<T>(b); }",
        "fn f() { serde_json::from_value(v) }",
        "fn f() { let d = serde_json::Deserializer::from_str(t); }",
        "use serde_json::{from_str, Value};",
        "use serde_json::from_slice;",
        "use serde_json::de::Deserializer;",
        "async fn f() { let v: T = response.json().await?; }",
        "async fn f() { let v = response.json::<T>().await?; }",
        "fn f() { serde_json::value::from_value(v) }",
        "use serde_json::value::from_value;",
        "use serde_json::value::{from_value as read, Value};",
        "use serde_json::{value::{RawValue, from_value}, Value};",
        "use serde_json::value;",
        "use serde_json::*;",
        "use serde_json::value::*;",
        "use serde_json as sj;",
        "extern crate serde_json as sj;",
        "use serde_json::{self as sj, Value};",
        "fn f() { serde_json::r#from_str(t) }",
        "fn f() { r#serde_json::from_str(t) }",
        "async fn f() { reqwest::Response::json(r).await }",
        "async fn f() { Response::json::<T>(r).await }",
        "fn f(v: Value) { T::deserialize(v) }",
        "fn f(v: Value) { <T as Deserialize>::deserialize(v) }",
        "fn f(v: Value) { v.deserialize_any(visitor) }",
        "fn f(v: Value) { Deserializer::deserialize_map(v, visitor) }",
        "fn f(v: Value) { T::deserialize(v.into_deserializer()) }",
        "fn de<'de, D: Deserializer<'de>>(d: D) { let v = Value::deserialize(d)?; T::deserialize(v) }",
        "macro_rules! m { () => { serde_json::from_str(t) } }",
        // A turbofish, a raw identifier, a renamed import, a fully
        // qualified path and a function value of a deserialize.
        "fn f(v: Value) { T::deserialize::<serde_json::Value>(v) }",
        "fn f(v: Value) { <T>::deserialize::<Value>(v) }",
        "fn f(v: Value) { T::r#deserialize(v) }",
        "fn f(v: Value) { v.r#deserialize_any(visitor) }",
        "use serde::Deserialize as De; fn f(v: Value) { De::deserialize(v) }",
        "fn f(v: Value) { <T as ::serde::de::Deserialize<'_>>::deserialize(v) }",
        "fn f(v: Vec<Value>) { v.into_iter().map(T::deserialize) }",
        "fn f(v: Value, s: S) { DeserializeSeed::deserialize(s, v) }",
        "fn f(v: Value, s: S) { s.deserialize(&v) }",
        // A nested list of a `use`, to any depth, and a raw path.
        "use serde_json::{value::{RawValue}, from_str};",
        "use serde_json::{value::{map::{Map}, RawValue}, de::Read};",
        "use serde_json::{value::{RawValue}, r#from_str};",
        "fn f() { ::serde_json::r#from_value(v) }",
        // A stream of values.
        "fn f() { serde_json::Deserializer::from_str(t).into_iter::<T>() }",
        // A `Value` read from text by `FromStr`, then deserialized.
        "fn f() { let v = t.parse::<serde_json::Value>()?; }",
        "fn f() { let v = t.parse::<Value>()?; T::deserialize(v) }",
        "fn f() { let v = serde_json::Value::from_str(t)?; }",
        "fn f() { let v = <Value as std::str::FromStr>::from_str(t)?; }",
        // A helper of the crate generic over its deserializer, handed a
        // value by hand, by name or by path.
        "fn read<'de, D: Deserializer<'de>>(d: D) -> T { T::deserialize(d) } fn f(v: Value) { read(v) }",
        "fn read<'de, D>(d: D) -> T where D: Deserializer<'de> { T::deserialize(d) } fn f(v: Value) { self::read(&v) }",
    ];
    for text in refused {
        assert!(!fixture_sites(text, false).is_empty(), "{text}");
    }
    let read = [
        "fn f() { let v: T = crate::util::json::from_str(t)?; }",
        "fn f() { let v = serde_json::to_string(&x); let w = serde_json::Value::Null; }",
        "use serde_json::{json, Value};",
        "fn f() { request.json(&body) }",
        "// serde_json::from_str(t)",
        "const S: &str = \"serde_json::from_str\";",
        "#[cfg(test)] mod tests { fn f() { serde_json::from_str(t) } }",
        "use serde_json::value::RawValue;",
        "use serde_json::{value::RawValue, Map, Value};",
        "fn f(x: &serde_json::value::Value) {}",
        "fn deserialize<D: Deserializer<'de>>(deserializer: D) -> R { String::deserialize(deserializer) }",
        "fn visit_some<D: Deserializer<'de>>(self, from: D) -> R { from.deserialize_any(Bytes) }",
        "fn f<D: Deserializer<'de>>(deserializer: D) -> R { deserializer\n.deserialize_any(V) }",
        "fn visit_map<A: MapAccess<'de>, D: Deserializer<'de>>(self, map: A) { T::deserialize(MapAccessDeserializer::new(map)) }",
        "fn d<'de, D>(deserializer: D) -> Result<[u8; 32], D::Error> where D: Deserializer<'de> { String::deserialize(deserializer) }",
        "fn d<D: Deserializer<'de>>(deserializer: D) { struct V; impl Visitor for V { fn visit_str(self) {} } deserializer.deserialize_str(V) }",
        "fn d<'de, D: Deserializer<'de>>(deserializer: D) -> R { T::deserialize::<D>(deserializer) }",
        "fn read<'de, D: Deserializer<'de>>(d: D) -> T { T::deserialize(d) } fn deserialize<'de, D: Deserializer<'de>>(d: D) -> T { read(d) }",
        "fn f() { let n = t.parse::<u64>()?; let w = crate::util::json::from_str::<Value>(t)?; }",
    ];
    for text in read {
        for wasm in [false, true] {
            assert!(fixture_sites(text, wasm).is_empty(), "{text}");
        }
    }
}

/// Code under a wasm32 `cfg` is read by the guard's wasm32 pass, whatever
/// target the test runs on, as the lint job's wasm32 Clippy line lints it
/// (`tests/arch_ci_clippy_wasm32_1670.rs`).
#[test]
fn the_guard_reads_code_under_the_wasm32_cfg_1670() {
    let text = "#[cfg(target_arch = \"wasm32\")] fn f(t: &str) -> T { serde_json::from_str(t).unwrap() }\n\
                #[cfg(not(target_arch = \"wasm32\"))] fn g(v: Value) -> T { T::deserialize::<Value>(v).unwrap() }";
    let wasm = fixture_sites(text, true);
    let native = fixture_sites(text, false);
    assert_eq!(wasm, ["1: serde_json reader"], "{wasm:?}");
    assert!(
        native.contains(&"2: a deserializer not handed in".to_owned()),
        "{native:?}"
    );
}

#[test]
fn every_reader_is_a_disallowed_method_1670() {
    // Clippy refuses each reader by the item it resolves to, in the library
    // alone, and the reader's file alone carries the allowance.
    let clippy = arch_support::read("clippy.toml");
    for path in [
        "serde_json::from_str",
        "serde_json::from_slice",
        "serde_json::from_reader",
        "serde_json::from_value",
        "serde_json::Deserializer::new",
        "serde_json::Deserializer::from_str",
        "serde_json::Deserializer::from_slice",
        "serde_json::Deserializer::from_reader",
        "serde_json::StreamDeserializer::new",
        "serde_json::Deserializer::into_iter",
        "serde::de::IntoDeserializer::into_deserializer",
        "reqwest::Response::json",
    ] {
        assert!(
            clippy.contains(&format!("path = \"{path}\"")),
            "clippy.toml's disallowed-methods does not name {path}"
        );
    }
    let lib = arch_support::read("src/lib.rs");
    assert!(lib.contains("#![cfg_attr(not(test), deny(clippy::disallowed_methods))]"));
    let mut allowed = Vec::new();
    for source in arch_support::sources() {
        if source.text.contains("clippy::disallowed_methods") && source.path != "src/lib.rs" {
            allowed.push(source.path);
        }
    }
    assert_eq!(allowed, [READER], "the allowance of disallowed_methods");
}
