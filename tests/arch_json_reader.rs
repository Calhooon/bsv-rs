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
//!    (`value.deserialize_any(v)`) or `Value`'s `FromStr`. It is denied for
//!    the library as shipped alone (`cfg_attr(not(test), ..)`): there the
//!    compiler holds every path to a listed item, however it is imported. It
//!    is off in the library's unit tests by design: a differential test reads
//!    through the JSON crate's own reader on purpose, as the independent judge
//!    of this crate's reader.
//! 2. This guard, on the token stream. It reads every file under `src/` with
//!    the shared scanner (`tests/arch_support/mod.rs`: comments and literals
//!    are no code), every token of it: nothing under a `cfg` is skipped, so
//!    code for any target and a test module inside a library file are read
//!    as the code beside them, and a raw identifier (`r#name`) is read as its
//!    name. It refuses in the code of every file but the reader's and the
//!    files of tests (`*_tests.rs`, `tests.rs`, each test-only by its own
//!    opening `#![cfg(test)]` alone) these direct forms, and no others:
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
//!    In a test module inside a library file, where the lint is off, it
//!    holds the spellings it reads: the JSON crate's name written out before
//!    a path or a `use` list that reaches a reader as above, a reader's name
//!    imported by `use`, the module `value` imported by its own name, a glob
//!    and a rename, and the forms of the three items after the first. It
//!    claims no path it cannot resolve there: a module of the JSON crate
//!    imported by `self` in a list, then called through.
//!
//! What neither the compiler's list nor this guard sees is a read reached
//! through an indirection, of every kind: a name bound to the JSON crate's
//! types or functions by another item (a type alias, a re-export), a call
//! through a trait object or a function pointer, a generic helper handed the
//! JSON crate's deserializer, a call a macro assembles from pieces, and code
//! generated or included at build time; and a dependency's own function that
//! reads JSON from text it is handed. In a test module inside a library
//! file, where the lint is off, this guard does not see a reader called
//! through a module imported by `self` in a list
//! (`use serde_json::value::{self, RawValue};` then `value::from_value(v)`).
//!
//! Beside them, a pinned list: every hand-written `Deserialize` and every
//! visitor's `visit_seq` under `src/` (`SEQ_READERS`, found by the same token
//! reading: a `;` inside a header's `(..)` or `[..]` ends nothing, and an
//! impl of `Deserialize` or of a `Visitor` whose body it cannot find fails by
//! its file and line), the one way a door can take an array where a reader of the code
//! expects an object; one that appears or goes fails. The doors' own tests
//! (`tests/json_answer_object_form.rs`, `tests/json_doors_auth_1673.rs`,
//! `tests/json_doors_wallet_1673.rs`) send arrays through the public API;
//! nothing here ties each call of the one reader to such a test.
//!
//! A second pinned list: every type under `src/` written in a form that
//! is read from a buffer (`#[serde(untagged)]`, on the enum or on
//! a variant, a `#[serde(flatten)]` member, `#[serde(tag = ..)]` internally
//! tagged, `#[serde(tag = .., content = ..)]` adjacently tagged; `BUFFERING`,
//! found by the same scanner with the attributes kept). No such type reads a
//! derived struct from a buffer: a row names the plain struct the type is
//! read through (`#[serde(try_from = ..)]`; the struct derives `Deserialize`
//! and carries no buffering form and no conversion of its own) with its
//! tests, or the pinned field types (of every struct and of every variant,
//! tuple and struct alike) that hold no derived struct, or the fact that it
//! reads nothing. Beside it, every `with`, `deserialize_with`, `from` and
//! `try_from` a `#[serde(..)]` names under `src/` is a row of
//! `SERDE_HELPERS`, with its tests or the reason it reads no derived struct.
//! A helper a `with` or a `deserialize_with` names is read to its body: one
//! that calls `deserialize` more than once is a row of `SECOND_READS`, by
//! the file that holds it, with the reason no later call reads a derived
//! struct from a value the first read.
//!
//! The contract of these lists (#1673), in three parts.
//!
//! What the guard holds: what a contributor writes by habit or by mistake.
//! A type written in a buffering form, wherever its attributes stand and in
//! whatever order (nothing under a `cfg` is skipped, so a field, a variant
//! or a `match` arm under one is read as any member, its attributes
//! counted); a helper a `#[serde(..)]` names, and the second
//! read in its body; a file named `*_tests.rs` or `tests.rs` that is not
//! test-only. Such a file is test-only by its own opening inner attribute
//! alone, a `#![cfg(..)]` that is test-only (`test`, or an `all(..)` with
//! `test` as one of its own terms, never an `any(..)`, a `not(..)` or a
//! feature), and no `mod` line of another file decides it; else it is read
//! as any file.
//!
//! What the guard refuses unread: a form it cannot read fails, each unless
//! a row of `UNREAD_SITES` with its reason: a `cfg_attr` that carries
//! `serde(`, derives `Deserialize` or carries `path`; a `macro_rules!` whose
//! name is a raw identifier or whose body writes `serde(` or `Deserialize`;
//! a `macro_rules!` whose body holds an attribute (`#[..]` or `#![..]`)
//! whose brackets hold a metavariable (`$name`, or a `$( .. )` repetition),
//! the one rule for every attribute a macro writes from what it is handed;
//! a `struct` or `enum` header it cannot read to its body; an impl of
//! `Deserialize` or of a `Visitor` whose body it cannot find; an `include!`; a
//! `#[path = ..]` that names a file outside the files read; `Deserialize`,
//! `Serialize` or `include` imported under another name; and a type that
//! flattens or tags a type parameter. A file's own opening inner attribute
//! is the one thing that makes code test-only: a type in a file that is
//! test-only is not read, and a test inside a library file reads JSON
//! through the one reader like the code beside it.
//!
//! What review holds: this guard is no proof against a spelling written to
//! hide a reader. A reader reached through an indirection of the kinds named
//! above (an alias, a re-export, a trait object, a generic helper, a
//! procedural macro, code generated at build time) is passed by it, and is
//! held by the review of the change that writes it.
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

mod arch_support;

use arch_support::Token;

/// Every code token of a text, nothing under any `cfg` skipped.
fn code_tokens(text: &str) -> Vec<Token<'_>> {
    arch_support::every_code_token(text, false)
}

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
            // The `>` of a function type's `->` closes nothing.
            ">" if tokens[i - 1].text == "-" => {}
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
/// A `Self` inside an `impl` for `Value` is its name (`blocks`).
fn qualified_by_value(tokens: &[Token<'_>], blocks: &[(usize, usize, &str)], at: usize) -> bool {
    let mut i = at;
    while i > 0 {
        i -= 1;
        let text = arch_support::type_named(tokens, blocks, i);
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
    let blocks = arch_support::impl_blocks(tokens);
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
            && (at + 1..past_turbofish(tokens, at + 1))
                .any(|i| arch_support::type_named(tokens, &blocks, i) == "Value");
        let from_str_value = token.text == "from_str"
            && prev == Some("::")
            && qualified_by_value(tokens, &blocks, at - 1);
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
/// the library's test build alone: its oracles read with `serde_json`. The
/// name alone makes none, and no `mod` line of another file makes one: the
/// file's own inner attributes, the ones it opens with, hold a
/// `#![cfg(..)]` that is test-only. A `cfg` is test-only when it is `test`,
/// or an `all(..)` that holds `test` as one of its own terms
/// ([`test_only`]); an `any(..)`, a `not(..)` and a feature of any name are
/// not, and an inner attribute of a module inside the file is not the
/// file's. A file so named that does not open so is read as any file.
fn is_test_file(path: &str, sources: &[(String, String)]) -> bool {
    let named = path.ends_with("_tests.rs") || path.ends_with("/tests.rs");
    let inner = |line: &str| {
        line.strip_prefix("#![cfg(")
            .and_then(|l| l.strip_suffix(")]"))
            .is_some_and(test_only)
    };
    named
        && sources
            .iter()
            .find(|(p, _)| p == path)
            .is_some_and(|(_, text)| opening_inner_attributes(text).any(inner))
}

/// The inner attributes a file opens with, each a trimmed line: those that
/// stand before its first item, its doc comments, comments and blank lines
/// passed over. An inner attribute of a module inside the file stands after
/// that module's line, an item, and is none of them.
fn opening_inner_attributes(text: &str) -> impl Iterator<Item = &str> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("//"))
        .take_while(|l| l.starts_with("#!["))
}

/// A `cfg` predicate, its text between `cfg(` and `)`, that holds only in a
/// test build: `test`, or `all(..)` with `test` as one of its own terms.
fn test_only(predicate: &str) -> bool {
    let predicate = predicate.trim();
    if predicate == "test" {
        return true;
    }
    let Some(terms) = predicate
        .strip_prefix("all(")
        .and_then(|p| p.strip_suffix(')'))
    else {
        return false;
    };
    let mut depth = 0usize;
    let mut start = 0;
    let mut own = Vec::new();
    for (at, c) in terms.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                own.push(&terms[start..at]);
                start = at + 1;
            }
            _ => {}
        }
    }
    own.push(&terms[start..]);
    own.iter().any(|term| term.trim() == "test")
}

/// The sources as (path, text).
fn tree() -> Vec<(String, String)> {
    arch_support::sources()
        .into_iter()
        .map(|s| (s.path, s.text))
        .collect()
}

/// The reader rule against `sources` (path, text): every site outside the
/// one reader and the files of tests that reads JSON another way, a line
/// each; and the count of the files read.
fn reader_rule_errors(sources: &[(String, String)]) -> (Vec<String>, usize) {
    let read: Vec<&(String, String)> = sources
        .iter()
        .filter(|(p, _)| p != READER && !is_test_file(p, sources))
        .collect();
    let builds: Vec<_> = read
        .iter()
        .map(|(_, text)| unraw(&code_tokens(text)))
        .collect();
    // The crate's functions generic over a deserializer, in every file and
    // under either target: a call of one anywhere is read as a deserialize.
    let mut helpers: Vec<&str> = builds
        .iter()
        .flat_map(|t| deserializer_helpers(t))
        .collect();
    helpers.sort_unstable();
    helpers.dedup();
    let mut errors = Vec::new();
    for ((path, _), tokens) in read.iter().zip(&builds) {
        for site in sites(tokens, &helpers) {
            errors.push(format!("{path}:{site}"));
        }
    }
    errors.sort();
    errors.dedup();
    (errors, read.len())
}

#[test]
fn every_json_read_goes_through_the_one_reader_1670() {
    let (errors, read) = reader_rule_errors(&tree());
    assert!(read > 500, "the sources were read: {read}");
    assert!(
        errors.is_empty(),
        "read JSON through crate::util::json:\n{}",
        errors.join("\n")
    );
    // The reader itself holds the calls it wraps.
    let reader = arch_support::read(READER);
    assert_ne!(sites(&code_tokens(&reader), &[]), Vec::<String>::new());
}

/// The sites of a fixture's text, read as the guard reads a file under
/// `src/`: the helpers of the text itself.
fn fixture_sites(text: &str) -> Vec<String> {
    let tokens = code_tokens(text);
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
        // The same inside an `impl` for `Value`, which writes the name `Self`.
        "impl Read for serde_json::Value { fn read(t: &str) -> Option<Self> { Self::from_str(t).ok() } }",
        "impl Read for Value { fn read(t: &str) -> Option<Self> { t.parse::<Self>().ok() } }",
        // A helper of the crate generic over its deserializer, handed a
        // value by hand, by name or by path.
        "fn read<'de, D: Deserializer<'de>>(d: D) -> T { T::deserialize(d) } fn f(v: Value) { read(v) }",
        "fn read<'de, D>(d: D) -> T where D: Deserializer<'de> { T::deserialize(d) } fn f(v: Value) { self::read(&v) }",
        "fn read<'de, D: Deserializer<'de>>(d: D) -> T { T::deserialize(d) } fn f(v: Value) { read::<fn() -> u8>(v) }",
    ];
    for text in refused {
        assert!(!fixture_sites(text).is_empty(), "{text}");
    }
    let read = [
        "fn f() { let v: T = crate::util::json::from_str(t)?; }",
        "fn f() { let v = serde_json::to_string(&x); let w = serde_json::Value::Null; }",
        "use serde_json::{json, Value};",
        "fn f() { request.json(&body) }",
        "// serde_json::from_str(t)",
        "const S: &str = \"serde_json::from_str\";",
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
        // A `Self` that is no `Value`.
        "impl Read for Held { fn read(t: &str) -> Option<Self> { Self::from_str(t).ok() } }",
        "impl From<Value> for Held { fn read(t: &str) -> Option<Self> { t.parse::<Self>().ok() } }",
    ];
    for text in read {
        assert!(fixture_sites(text).is_empty(), "{text}");
    }
}

/// Code under a wasm32 `cfg`, or under its `not`, is read as any code,
/// whatever target the test runs on, as the lint job's wasm32 Clippy line
/// lints it.
#[test]
fn the_guard_reads_code_under_the_wasm32_cfg_1670() {
    let text = "#[cfg(target_arch = \"wasm32\")] fn f(t: &str) -> T { serde_json::from_str(t).unwrap() }\n\
                #[cfg(not(target_arch = \"wasm32\"))] fn g(v: Value) -> T { T::deserialize::<Value>(v).unwrap() }";
    let found = fixture_sites(text);
    assert!(
        found.contains(&"1: serde_json reader".to_owned()),
        "{found:?}"
    );
    assert!(
        found.contains(&"2: a deserializer not handed in".to_owned()),
        "{found:?}"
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

/// The bound of what is held, as the header states it: a reader called
/// through a module of the JSON crate imported by `self` in a list is not
/// refused by this guard, in a test module inside a library file or outside
/// one; outside a test module the lint holds it, by the item the path
/// resolves to (`serde_json::from_value`), denied for the library as shipped
/// alone. A change of this bound changes this test with it.
#[test]
fn a_module_imported_by_self_is_held_by_the_lint_alone_1673() {
    let item = "use serde_json::value::{self, RawValue};\nfn f(v: Value) -> T {\n    value::from_value(v).unwrap()\n}";
    let in_test = format!("#[cfg(test)]\nmod tests {{\n{item}\n}}");
    assert_eq!(
        fixture_sites(&in_test),
        <[String; 0]>::default(),
        "{in_test}"
    );
    assert_eq!(fixture_sites(item), <[String; 0]>::default(), "{item}");
    let clippy = arch_support::read("clippy.toml");
    assert!(clippy.contains("path = \"serde_json::from_value\""));
    let lib = arch_support::read("src/lib.rs");
    assert!(lib.contains("#![cfg_attr(not(test), deny(clippy::disallowed_methods))]"));
}

/// Every hand-written `Deserialize` and every visitor's `visit_seq` under
/// `src/` (files of tests aside), each the file, the kind (`impl` or
/// `visit_seq`), the type it stands in, and what it reads. A derived struct is
/// read from an object alone through the one reader; these are the one way a
/// door can take a JSON array where a reader of the code expects an object,
/// so one that appears or goes is a change a reviewer sees here.
const SEQ_READERS: &[(&str, &str, &str, &str)] = &[
    (
        "src/auth/certificates/certificate_json.rs",
        "impl",
        "Certificate",
        "an object, through its derived remote struct",
    ),
    (
        "src/auth/transports/socketio/codec.rs",
        "impl",
        "DispatchHead",
        "an event's argument array: whether `data[0]` is `authMessage` and a `data[1]` is present",
    ),
    (
        "src/auth/transports/socketio/codec.rs",
        "impl",
        "Strict",
        "any value, checked and dropped: whether it is the text `authMessage`",
    ),
    (
        "src/auth/transports/socketio/codec.rs",
        "visit_seq",
        "DispatchHeadVisitor",
        "the argument array: the event name and whether a second argument is present",
    ),
    (
        "src/auth/transports/socketio/codec.rs",
        "visit_seq",
        "StrictVisitor",
        "a list, each item checked and dropped",
    ),
    (
        "src/auth/types.rs",
        "impl",
        "AuthMessage",
        "an object, through a derived struct; its certificate texts through the one reader",
    ),
    (
        "src/identity/client_record_lenient.rs",
        "impl",
        "Wtf8",
        "a string's bytes",
    ),
    (
        "src/overlay/facilitators/answer_body.rs",
        "impl",
        "Checked",
        "any value, checked and dropped",
    ),
    (
        "src/overlay/facilitators/answer_body.rs",
        "impl",
        "IgnoredKey",
        "a member name, dropped",
    ),
    (
        "src/overlay/facilitators/answer_body.rs",
        "impl",
        "Key",
        "a member name",
    ),
    (
        "src/overlay/facilitators/answer_body.rs",
        "impl",
        "OutputsMember",
        "the `outputs` member: a list's length",
    ),
    (
        "src/overlay/facilitators/answer_body.rs",
        "impl",
        "Shape",
        "an answer's shape: any value",
    ),
    (
        "src/overlay/facilitators/answer_body.rs",
        "impl",
        "TypeMember",
        "the `type` member: any value",
    ),
    (
        "src/overlay/facilitators/answer_body.rs",
        "visit_seq",
        "CheckedVisitor",
        "a list, each item checked and dropped",
    ),
    (
        "src/overlay/facilitators/answer_body.rs",
        "visit_seq",
        "OutputsVisitor",
        "a list: its length",
    ),
    (
        "src/overlay/facilitators/answer_body.rs",
        "visit_seq",
        "ShapeVisitor",
        "a list: no answer's shape",
    ),
    (
        "src/overlay/facilitators/answer_body.rs",
        "visit_seq",
        "TypeVisitor",
        "a list: not `output-list`",
    ),
    (
        "src/primitives/ec/public_key.rs",
        "impl",
        "PublicKey",
        "a hex string",
    ),
    (
        "src/storage/upload_headers.rs",
        "impl",
        "RequiredHeaders",
        "any value: an object's headers, or none",
    ),
    (
        "src/storage/upload_headers.rs",
        "visit_seq",
        "HeadersVisitor",
        "a list: not an object",
    ),
    (
        "src/util/json.rs",
        "visit_seq",
        "Fields",
        "the one reader: an array in a struct's place, refused",
    ),
    (
        "src/util/json.rs",
        "visit_seq",
        "Wrap",
        "the one reader: a list, its items read through it",
    ),
    (
        "src/wallet/substrates/byte_fields.rs",
        "visit_seq",
        "ByteMember",
        "a list of byte numbers",
    ),
    (
        "src/wallet/substrates/byte_fields.rs",
        "impl",
        "Element",
        "a value of any shape in an object of byte numbers: its byte, or none",
    ),
    (
        "src/wallet/substrates/byte_fields.rs",
        "visit_seq",
        "ElementVisitor",
        "a list where a byte stands: passed over, no byte",
    ),
    (
        "src/wallet/substrates/result_values/bytes.rs",
        "visit_seq",
        "ByteArray",
        "a list of byte numbers",
    ),
    (
        "src/wallet/types.rs",
        "impl",
        "Outpoint",
        "a `txid.vout` string",
    ),
    (
        "src/wallet/types/internalize_output.rs",
        "impl",
        "InternalizeOutput",
        "an object, through a derived struct",
    ),
    (
        "src/wallet/types/json_forms.rs",
        "impl",
        "Bytes",
        "a list of byte numbers, or an object of them by index; no struct",
    ),
    (
        "src/wallet/types/json_forms.rs",
        "visit_seq",
        "BytesVisitor",
        "a list of byte numbers",
    ),
    (
        "src/wallet/types/json_forms.rs",
        "impl",
        "KeyringRevealer",
        "`certifier` or a public key's hex string",
    ),
    (
        "src/wallet/types/json_forms.rs",
        "visit_seq",
        "Bytes",
        "a list of byte numbers",
    ),
];

/// The type the `impl` at `at` stands in: the last name of the path after
/// its `for`, generics aside (`Wrap` of `impl<..> Visitor<'de> for Wrap<V>`).
fn impl_type<'a>(tokens: &[Token<'a>], at: usize, body: usize) -> &'a str {
    let header = &tokens[at..body];
    let Some(after) = header.iter().position(|t| t.text == "for") else {
        return "";
    };
    let mut name = "";
    for token in &header[after + 1..] {
        if matches!(token.text, "<" | "where") {
            break;
        }
        if token
            .text
            .starts_with(|c: char| c.is_alphabetic() || c == '_')
        {
            name = token.text;
        }
    }
    name
}

/// The index of the body's `{` of the `impl` at `at`: the first `{` or `;`
/// outside every `(..)` and `[..]` of its header, so the `;` of a
/// `[u8; 32]` ends nothing. `Err` holds the index where the header ended
/// with no body found: a `;`, or the end of the text.
fn impl_body(tokens: &[Token<'_>], at: usize) -> Result<usize, usize> {
    let mut depth = 0usize;
    for (i, token) in tokens.iter().enumerate().skip(at + 1) {
        match token.text {
            "(" | "[" => depth += 1,
            ")" | "]" => depth = depth.saturating_sub(1),
            "{" if depth == 0 => return Ok(i),
            ";" if depth == 0 => return Err(i),
            _ => {}
        }
    }
    Err(tokens.len())
}

/// The traits whose impls [`seq_readers`] reads to their bodies.
const READER_TRAITS: &[&str] = &["Deserialize", "Visitor"];

/// The lines of the impls of a [`READER_TRAITS`] trait whose body
/// [`impl_body`] cannot find: a header it does not read is refused, never
/// passed unread.
fn unread_impls(tokens: &[Token<'_>]) -> Vec<usize> {
    (0..tokens.len())
        .filter(|&at| tokens[at].text == "impl" && !tokens[at].literal)
        .filter_map(|at| {
            let stop = impl_body(tokens, at).err()?;
            let header = &tokens[at..stop];
            let reader = header
                .windows(2)
                .any(|w| READER_TRAITS.contains(&w[0].text) && w[1].text == "<");
            (reader && header.iter().any(|t| t.text == "for")).then_some(tokens[at].line)
        })
        .collect()
}

/// The hand-written `Deserialize` impls and the `visit_seq` functions of one
/// build's tokens, each as (kind, type).
fn seq_readers<'a>(tokens: &[Token<'a>]) -> Vec<(&'static str, &'a str)> {
    let mut out = Vec::new();
    let mut impls = Vec::new();
    for at in (0..tokens.len()).filter(|&i| tokens[i].text == "impl" && !tokens[i].literal) {
        let Ok(body) = impl_body(tokens, at) else {
            continue;
        };
        let name = impl_type(tokens, at, body);
        impls.push((body, arch_support::group_end(tokens, body), name));
        let header = &tokens[at..body];
        let deserialize = header
            .windows(2)
            .any(|w| w[0].text == "Deserialize" && w[1].text == "<");
        if deserialize && header.iter().any(|t| t.text == "for") {
            out.push(("impl", name));
        }
    }
    for at in
        (1..tokens.len()).filter(|&i| tokens[i].text == "visit_seq" && tokens[i - 1].text == "fn")
    {
        let enclosing = impls
            .iter()
            .filter(|(open, close, _)| *open < at && at < *close)
            .max_by_key(|(open, _, _)| *open)
            .map_or("", |(_, _, name)| *name);
        out.push(("visit_seq", enclosing));
    }
    out
}

/// The pinned list of [`SEQ_READERS`] against what the token reading finds
/// in `sources` (path, text), native and wasm32 together: one found with no
/// row, or a row found nowhere, as a line each.
fn seq_reader_errors(sources: &[(String, String)]) -> Vec<String> {
    let mut found = std::collections::BTreeSet::new();
    let mut unread = Vec::new();
    for (path, text) in sources.iter().filter(|(p, _)| !is_test_file(p, sources)) {
        let tokens = code_tokens(text);
        for (kind, name) in seq_readers(&tokens) {
            found.insert((path.clone(), kind, name.to_owned()));
        }
        unread.extend(unread_impls(&tokens).into_iter().map(|line| {
            format!("an impl not read: {path}:{line}, its body not found after its header")
        }));
    }
    let pinned: std::collections::BTreeSet<_> = SEQ_READERS
        .iter()
        .map(|(path, kind, name, _)| ((*path).to_owned(), *kind, (*name).to_owned()))
        .collect();
    let mut errors: Vec<String> = found
        .difference(&pinned)
        .map(|(p, k, n)| {
            format!("found, no row: (\"{p}\", \"{k}\", \"{n}\", \"<what it reads>\"),")
        })
        .collect();
    errors.extend(
        pinned
            .difference(&found)
            .map(|(p, k, n)| format!("a row found nowhere: {p} {k} {n}")),
    );
    errors.extend(unread);
    errors
}

#[test]
fn every_hand_written_deserialize_and_visit_seq_is_pinned_1673() {
    let sources: Vec<_> = arch_support::sources()
        .into_iter()
        .map(|s| (s.path, s.text))
        .collect();
    let errors = seq_reader_errors(&sources);
    assert!(errors.is_empty(), "{}", errors.join("\n"));
}

/// Two faults planted in the tree as read: a new `visit_seq` in a visitor,
/// and a pinned `Deserialize` taken away; each is a line of the guard.
#[test]
fn the_seq_reader_pin_refuses_one_that_appears_or_goes_1673() {
    let mut sources: Vec<_> = arch_support::sources()
        .into_iter()
        .map(|s| (s.path, s.text))
        .collect();
    sources.push((
        "src/planted.rs".to_owned(),
        "struct V; impl<'de> Visitor<'de> for V { fn visit_seq<A>(self, a: A) {} }".to_owned(),
    ));
    assert_eq!(
        seq_reader_errors(&sources),
        ["found, no row: (\"src/planted.rs\", \"visit_seq\", \"V\", \"<what it reads>\"),"]
    );
    sources.pop();
    let (_, text) = sources
        .iter_mut()
        .find(|(p, _)| p == "src/wallet/types.rs")
        .expect("the outpoint's file");
    *text = text.replace("impl<'de> Deserialize<'de> for Outpoint", "impl Outpoint");
    assert_eq!(
        seq_reader_errors(&sources),
        ["a row found nowhere: src/wallet/types.rs impl Outpoint"]
    );
}

/// An impl whose header holds a `;` inside its brackets is read to its
/// body, and one whose body cannot be found is refused by its file and
/// line, never passed unread.
#[test]
fn an_impl_the_guard_cannot_read_is_refused_1673() {
    let mut sources: Vec<_> = arch_support::sources()
        .into_iter()
        .map(|s| (s.path, s.text))
        .collect();
    sources.push((
        "src/planted.rs".to_owned(),
        "struct W<T>(T);\nimpl<'de> Deserialize<'de> for W<[u8; 32]> {\n    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {\n        d.deserialize_seq(V)\n    }\n}".to_owned(),
    ));
    assert_eq!(
        seq_reader_errors(&sources),
        ["found, no row: (\"src/planted.rs\", \"impl\", \"W\", \"<what it reads>\"),"]
    );
    sources.pop();
    sources.push((
        "src/planted.rs".to_owned(),
        "struct W;\nimpl<'de> Visitor<'de>\n    for W".to_owned(),
    ));
    assert_eq!(
        seq_reader_errors(&sources),
        ["an impl not read: src/planted.rs:2, its body not found after its header"]
    );
}

/// How a type written in a buffering form (`#[serde(untagged)]`, a
/// `#[serde(flatten)]` member, a tag) is held: a type read in such a
/// form reads what it buffered outside the one reader's wrapper, where a
/// struct is read from an array as its members in order.
enum Held {
    /// It is written in a buffering form and read in none: its
    /// `#[serde(try_from = ..)]` names a plain struct (its file, its name)
    /// that derives `Deserialize`, names every member and carries no
    /// buffering form and no conversion of its own, so the one reader holds
    /// it as it holds every struct; and the tests (file, functions) that
    /// read an array in its place and in a nested struct's, and a member
    /// written twice, and assert the refusal.
    Wire(
        &'static str,
        &'static str,
        &'static str,
        &'static [&'static str],
    ),
    /// Its buffered part holds no derived struct an array can stand in: the
    /// field types of the type and of each struct it buffers, each as (file,
    /// type, the types of its fields or of its variants' payloads joined by
    /// `; `), and why none is such a struct. A field that changes fails it.
    NoStruct(
        &'static [(&'static str, &'static str, &'static str)],
        &'static str,
    ),
    /// It derives `Serialize` alone: nothing is read.
    SerializeOnly,
}

/// Every type under `src/` that carries `#[serde(untagged)]` or a
/// `#[serde(flatten)]` member, by file, and how it is held.
const BUFFERING: &[(&str, &str, Held)] = &[
    (
        "src/auth/certificates/master.rs",
        "MasterCertificate",
        Held::NoStruct(
            &[
                (
                    "src/auth/certificates/master.rs",
                    "MasterCertificate",
                    "Certificate; SeededIndexMap < String , String >",
                ),
                (
                    "src/auth/certificates/certificate.rs",
                    "Certificate",
                    CERTIFICATE_FIELDS,
                ),
            ],
            CERTIFICATE_WHY,
        ),
    ),
    (
        "src/auth/certificates/verifiable.rs",
        "VerifiableCertificate",
        Held::NoStruct(
            &[
                (
                    "src/auth/certificates/verifiable.rs",
                    "VerifiableCertificate",
                    VERIFIABLE_FIELDS,
                ),
                (
                    "src/auth/certificates/certificate.rs",
                    "Certificate",
                    CERTIFICATE_FIELDS,
                ),
            ],
            CERTIFICATE_WHY,
        ),
    ),
    ("src/auth/types.rs", "WireMember", Held::SerializeOnly),
    (
        "src/identity/token_maps.rs",
        "Member",
        Held::NoStruct(
            &[(
                "src/identity/token_maps.rs",
                "Member",
                "SeededIndexMap < String , serde_json :: Value >; IgnoredAny",
            )],
            "a map of JSON values, or any value ignored",
        ),
    ),
    (
        "src/overlay/types.rs",
        "LookupAnswer",
        Held::Wire(
            "src/overlay/types.rs",
            "AnswerWire",
            "src/overlay/answer_wire_tests.rs",
            &[
                "an_answer_as_an_array_is_refused_1673",
                "an_output_list_item_as_an_array_is_refused_1673",
                "a_formula_as_an_array_is_refused_1673",
                "a_member_written_twice_in_an_item_or_a_formula_is_refused_1673",
            ],
        ),
    ),

    (
        "src/registry/types.rs",
        "DefinitionData",
        Held::Wire(
            "src/registry/types/wire.rs",
            "DefinitionWire",
            "src/registry/wire_read_tests.rs",
            &[
                "a_definition_as_an_array_is_refused_1673",
                "a_definitions_field_descriptor_as_an_array_is_refused_1673",
                "a_definition_with_a_member_written_twice_is_refused_1673",
                "a_field_descriptor_with_a_member_written_twice_is_refused_1673",
            ],
        ),
    ),
    (
        "src/registry/types.rs",
        "RegistryRecord",
        Held::Wire(
            "src/registry/types/wire.rs",
            "RecordWire",
            "src/registry/wire_read_tests.rs",
            &[
                "a_record_as_an_array_is_refused_1673",
                "a_records_field_descriptor_as_an_array_is_refused_1673",
            ],
        ),
    ),
    (
        "src/wallet/substrates/http_json/key_requests.rs",
        "JsonCreateHmacRequest",
        Held::SerializeOnly,
    ),
    (
        "src/wallet/substrates/http_json/key_requests.rs",
        "JsonCreateSignatureRequest",
        Held::SerializeOnly,
    ),
    (
        "src/wallet/substrates/http_json/key_requests.rs",
        "JsonDecryptRequest",
        Held::SerializeOnly,
    ),
    (
        "src/wallet/substrates/http_json/key_requests.rs",
        "JsonEncryptRequest",
        Held::SerializeOnly,
    ),
    (
        "src/wallet/substrates/http_json/key_requests.rs",
        "JsonGetPublicKeyRequest",
        Held::SerializeOnly,
    ),
    (
        "src/wallet/substrates/http_json/key_requests.rs",
        "JsonVerifyHmacRequest",
        Held::SerializeOnly,
    ),
    (
        "src/wallet/substrates/http_json/key_requests.rs",
        "JsonVerifySignatureRequest",
        Held::SerializeOnly,
    ),
    (
        "src/wallet/types/certificates.rs",
        "CertificateResult",
        Held::NoStruct(
            &[
                (
                    "src/wallet/types/certificates.rs",
                    "CertificateResult",
                    "WalletCertificate; Option < crate :: primitives :: SeededIndexMap < String , String > >; Option < String >",
                ),
                (
                    "src/wallet/types/certificates.rs",
                    "WalletCertificate",
                    WALLET_CERTIFICATE_FIELDS,
                ),
            ],
            WALLET_CERTIFICATE_WHY,
        ),
    ),
    (
        "src/wallet/types/certificates.rs",
        "IdentityCertificate",
        Held::NoStruct(
            &[
                (
                    "src/wallet/types/certificates.rs",
                    "IdentityCertificate",
                    "WalletCertificate; IdentityCertifier; crate :: primitives :: SeededIndexMap < String , String >; crate :: primitives :: SeededIndexMap < String , String >",
                ),
                (
                    "src/wallet/types/certificates.rs",
                    "WalletCertificate",
                    WALLET_CERTIFICATE_FIELDS,
                ),
            ],
            WALLET_CERTIFICATE_WHY,
        ),
    ),
    (
        "src/wallet/types/linkage.rs",
        "RevealCounterpartyKeyLinkageResult",
        Held::NoStruct(
            &[
                (
                    "src/wallet/types/linkage.rs",
                    "RevealCounterpartyKeyLinkageResult",
                    "KeyLinkageResult; String",
                ),
                (
                    "src/wallet/types/linkage.rs",
                    "KeyLinkageResult",
                    LINKAGE_FIELDS,
                ),
            ],
            LINKAGE_WHY,
        ),
    ),
    (
        "src/wallet/types/linkage.rs",
        "RevealSpecificKeyLinkageResult",
        Held::NoStruct(
            &[
                (
                    "src/wallet/types/linkage.rs",
                    "RevealSpecificKeyLinkageResult",
                    "KeyLinkageResult; Protocol; String; u8",
                ),
                (
                    "src/wallet/types/linkage.rs",
                    "KeyLinkageResult",
                    LINKAGE_FIELDS,
                ),
            ],
            LINKAGE_WHY,
        ),
    ),
];

/// The fields of `auth::Certificate`.
const CERTIFICATE_FIELDS: &str = "CertificateType; [ u8 ; 32 ]; PublicKey; PublicKey; Option < Outpoint >; SeededIndexMap < String , String >; Option < Vec < u8 > >; Option < Vec < u8 > >";
/// Why a certificate buffered by a flattened member holds no derived struct.
const CERTIFICATE_WHY: &str = "the certificate's type, serial number, keys and signature are read from text by hand-written readers, the revocation outpoint by a visitor that takes a text or an object and no array, the fields a map of texts, the last field skipped";
/// The fields of `auth::VerifiableCertificate`.
const VERIFIABLE_FIELDS: &str =
    "Certificate; SeededIndexMap < String , String >; Option < SeededIndexMap < String , String > >";
/// The fields of `wallet::WalletCertificate`.
const WALLET_CERTIFICATE_FIELDS: &str = "String; String; String; String; String; String; crate :: primitives :: SeededIndexMap < String , String >";
/// Why a wallet certificate buffered by a flattened member holds no derived
/// struct.
const WALLET_CERTIFICATE_WHY: &str =
    "the wallet certificate's members are texts and a map of texts";
/// The fields of `wallet::KeyLinkageResult`.
const LINKAGE_FIELDS: &str = "Vec < u8 >; Vec < u8 >; PublicKey; PublicKey; PublicKey";
/// Why a linkage buffered by a flattened member holds no derived struct.
const LINKAGE_WHY: &str =
    "the linkage's members are lists of byte numbers and public keys read from hex text";

/// The index of the `{` or `;` that ends the header of the `struct` or `enum`
/// whose keyword is at `at`, outside its generics (a braced const-generic
/// default, `<const N: usize = { 1 }>`, is passed over) and a tuple struct's
/// fields; none when the header runs to the end unread.
fn header_end(tokens: &[Token<'_>], at: usize) -> Option<usize> {
    let mut angle = 0usize;
    let mut i = at + 2;
    while i < tokens.len() {
        match tokens[i].text {
            _ if tokens[i].literal => {}
            "<" => angle += 1,
            ">" if angle > 0 && tokens[i - 1].text != "-" => angle -= 1,
            "{" | ";" if angle == 0 => return Some(i),
            "(" | "[" | "{" => {
                i = arch_support::group_end(tokens, i);
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// The index of the body's `{` of the `struct` or `enum` whose keyword is at
/// `at`, if it has one.
fn item_body(tokens: &[Token<'_>], at: usize) -> Option<usize> {
    header_end(tokens, at).filter(|&i| tokens[i].text == "{")
}

/// The types that buffer their input in one file's tokens (attributes kept):
/// the item after a `#[serde(.. untagged ..)]` or a `#[serde(tag = ..)]`
/// (internally tagged, or adjacently with `content = ..`), the item whose
/// body holds a `#[serde(.. flatten ..)]` or a variant's own
/// `#[serde(untagged)]`.
fn buffering_types<'a>(tokens: &[Token<'a>]) -> Vec<&'a str> {
    let items: Vec<usize> = (0..tokens.len().saturating_sub(1))
        .filter(|&i| matches!(tokens[i].text, "struct" | "enum") && !tokens[i].literal)
        .collect();
    let mut out = Vec::new();
    for at in 0..tokens.len().saturating_sub(3) {
        let serde = tokens[at].text == "#"
            && tokens[at + 1].text == "["
            && tokens[at + 2].text == "serde"
            && tokens[at + 3].text == "(";
        if !serde {
            continue;
        }
        let close = arch_support::group_end(tokens, at + 3);
        let words = &tokens[at + 4..close.saturating_sub(1)];
        let has = |word: &str| words.iter().any(|t| t.text == word && !t.literal);
        // A member's or a variant's attribute names the item whose body
        // holds it; a container's names the item after it.
        let holder = || {
            items
                .iter()
                .rev()
                .filter(|&&i| i < at)
                .find(|&&i| {
                    item_body(tokens, i)
                        .is_some_and(|body| arch_support::group_end(tokens, body) > at)
                })
                .map(|&i| tokens[i + 1].text)
        };
        let name = if has("untagged") || has("tag") {
            holder().or_else(|| items.iter().find(|&&i| i > at).map(|&i| tokens[i + 1].text))
        } else if has("flatten") {
            holder()
        } else {
            None
        };
        out.extend(name);
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// The types of the fields of the `struct` named `name` (or of the payloads
/// of the `enum`'s variants) in `tokens` (attributes gone), each joined by
/// one space, the list joined by `; `; none when no such item is found.
fn field_types(tokens: &[Token<'_>], name: &str) -> Option<String> {
    let at = (0..tokens.len().saturating_sub(1)).find(|&i| {
        matches!(tokens[i].text, "struct" | "enum")
            && !tokens[i].literal
            && tokens[i + 1].text == name
    })?;
    let body = item_body(tokens, at)?;
    Some(group_field_types(tokens, body, tokens[at].text == "enum").join("; "))
}

/// The field types of the braced group opened at `body`: a struct's fields
/// (`enumeration` false), or each variant's payload, a tuple variant's
/// joined and a struct variant's fields each in turn.
fn group_field_types(tokens: &[Token<'_>], body: usize, enumeration: bool) -> Vec<String> {
    let end = arch_support::group_end(tokens, body).saturating_sub(1);
    let mut types = Vec::new();
    let mut i = body + 1;
    while i < end {
        let start = match tokens[i].text {
            ":" if !enumeration => Some(i + 1),
            "(" if enumeration => {
                let close = arch_support::group_end(tokens, i);
                types.push(arch_support::joined(&tokens[i + 1..close - 1]));
                i = close;
                continue;
            }
            "{" if enumeration => {
                types.extend(group_field_types(tokens, i, false));
                i = arch_support::group_end(tokens, i);
                continue;
            }
            "(" | "[" | "{" => {
                i = arch_support::group_end(tokens, i);
                continue;
            }
            _ => None,
        };
        let Some(start) = start else {
            i += 1;
            continue;
        };
        // The type runs to the `,` outside its generics and groups.
        let mut angle = 0usize;
        let mut j = start;
        while j < end {
            match tokens[j].text {
                "<" => angle += 1,
                ">" if tokens[j - 1].text != "-" => angle = angle.saturating_sub(1),
                "," if angle == 0 => break,
                "(" | "[" | "{" => {
                    j = arch_support::group_end(tokens, j);
                    continue;
                }
                _ => {}
            }
            j += 1;
        }
        types.push(arch_support::joined(&tokens[start..j]));
        i = j + 1;
    }
    types
}

/// Does the type named `name` in `tokens` (attributes kept) derive
/// `Deserialize` or carry a hand-written one?
fn reads(tokens: &[Token<'_>], name: &str) -> bool {
    let derived = (0..tokens.len().saturating_sub(1))
        .filter(|&i| {
            matches!(tokens[i].text, "struct" | "enum")
                && !tokens[i].literal
                && tokens[i + 1].text == name
        })
        .any(|at| {
            arch_support::attributes_before(tokens, at)
                .iter()
                .any(|a| a.starts_with("derive") && a.contains("Deserialize"))
        });
    derived
        || seq_readers(tokens)
            .iter()
            .any(|(kind, n)| *kind == "impl" && *n == name)
}

/// The attributes of the `struct` or `enum` named `name`, each joined.
fn attributes_of(tokens: &[Token<'_>], name: &str) -> Option<Vec<String>> {
    (0..tokens.len().saturating_sub(1))
        .find(|&i| {
            matches!(tokens[i].text, "struct" | "enum")
                && !tokens[i].literal
                && tokens[i + 1].text == name
        })
        .map(|at| arch_support::attributes_before(tokens, at))
}

/// What keeps the type `name` (in `own`) from being read through the plain
/// struct `wire` (in `read`) alone: its `try_from` names another, or the
/// struct is gone, derives no `Deserialize`, buffers its input in a form of
/// its own, or is itself read through a conversion.
fn wire_fault(own: &[Token<'_>], name: &str, read: &[Token<'_>], wire: &str) -> Option<String> {
    let names_wire = attributes_of(own, name).is_some_and(|attributes| {
        attributes.iter().any(|a| {
            a.starts_with("serde")
                && (a.contains(&format!("try_from = \"{wire}\""))
                    || a.contains(&format!("try_from = \"wire::{wire}\"")))
        })
    });
    if !names_wire {
        return Some(format!("it is not read through `try_from` {wire}"));
    }
    let Some(attributes) = attributes_of(read, wire) else {
        return Some(format!("its wire struct {wire} is gone"));
    };
    let derives = attributes
        .iter()
        .any(|a| a.starts_with("derive") && a.contains("Deserialize"));
    let converts = attributes
        .iter()
        .any(|a| a.starts_with("serde") && a.contains("from ="));
    if !derives || converts {
        return Some(format!("its wire struct {wire} is no plain derived struct"));
    }
    buffering_types(read)
        .contains(&wire)
        .then(|| format!("its wire struct {wire} buffers its input"))
}

/// The list of [`BUFFERING`] against `sources` (path, text): a buffering type
/// with no row, a row found nowhere, a test that is gone, a pinned field list
/// that no longer reads so, a serialize-only type that reads, a test-only
/// type outside a file of tests; a line each.
fn buffering_errors(sources: &[(String, String)]) -> Vec<String> {
    let text = |path: &str| {
        sources
            .iter()
            .find(|(p, _)| p == path)
            .map(|(_, t)| t.as_str())
    };
    let mut found = std::collections::BTreeSet::new();
    for (path, source) in sources.iter().filter(|(p, _)| !is_test_file(p, sources)) {
        let tokens = arch_support::every_code_token(source, true);
        for name in buffering_types(&tokens) {
            found.insert((path.clone(), name.to_owned()));
        }
    }
    let mut errors = Vec::new();
    for (path, name) in &found {
        if !BUFFERING.iter().any(|(p, n, _)| p == path && n == name) {
            errors.push(format!(
                "found, no row: (\"{path}\", \"{name}\", <its test or its reason>),"
            ));
        }
    }
    for (path, name, held) in BUFFERING {
        if !found.contains(&((*path).to_owned(), (*name).to_owned())) {
            errors.push(format!("a row found nowhere: {path} {name}"));
            continue;
        }
        match held {
            Held::Wire(wire_file, wire, file, tests) => {
                let own = arch_support::every_code_token(text(path).unwrap_or(""), true);
                let read = arch_support::every_code_token(text(wire_file).unwrap_or(""), true);
                if let Some(fault) = wire_fault(&own, name, &read, wire) {
                    errors.push(format!("{path} {name}: {fault}"));
                }
                for test in *tests {
                    if !has_test(text(file), test) {
                        errors.push(format!("{path} {name}: its test {file} {test} is gone"));
                    }
                }
            }
            Held::NoStruct(pins, why) => {
                for (file, item, pinned) in *pins {
                    let read = text(file)
                        .and_then(|t| field_types(&code_tokens(t), item))
                        .unwrap_or_default();
                    if read != *pinned {
                        errors.push(format!(
                            "{path} {name}: the fields of {file} {item} read \"{read}\", the reason ({why}) pins \"{pinned}\""
                        ));
                    }
                }
            }
            Held::SerializeOnly => {
                let tokens = arch_support::every_code_token(text(path).unwrap_or(""), true);
                if reads(&tokens, name) {
                    errors.push(format!(
                        "{path} {name}: listed serialize-only, and it reads"
                    ));
                }
            }
        }
    }
    errors
}

/// Is the test `test` a `#[test]` function of the file's `source`?
fn has_test(source: Option<&str>, test: &str) -> bool {
    let needle = format!("#[test]\nfn {test}() {{");
    source.is_some_and(|t| t.contains(&needle))
}

/// How a function a `#[serde(..)]` names to read a member or a type is held.
enum Helper {
    /// It names the plain struct a type is read through: the tests (file,
    /// functions) that see an array in that struct's place refused.
    Test(&'static str, &'static [&'static str]),
    /// It reads no derived struct behind a buffered value: why.
    Reason(&'static str),
}

/// Why a helper that reads text reads no struct.
const TEXT: &str = "reads a JSON text and decodes it by hand; no struct";

/// Every `with`, `deserialize_with`, `from` and `try_from` a `#[serde(..)]`
/// under `src/` names, as (the key, the path named), and how it is held.
const SERDE_HELPERS: &[(&str, &str, Helper)] = &[
    ("deserialize_with", "byte_array::optional_byte_member", Helper::Reason(
        "reads a list of byte numbers, an object of them by index, or null; no struct",
    )),
    ("deserialize_with", "byte_array::optional_byte_field", Helper::Reason(
        "reads a list of byte numbers, an object of them by index or of no key, or null; no struct",
    )),
    ("deserialize_with", "byte_array::byte_member", Helper::Reason(
        "reads a list of byte numbers, or an object of them by index; no struct",
    )),
    ("deserialize_with", "present", Helper::Reason(
        "reads an optional derived struct through the deserializer it is handed, inside the reader's wrapper: the struct that names it buffers nothing",
    )),
    ("deserialize_with", "written", Helper::Reason(
        "reads a JSON value of any shape as it is, through the deserializer it is handed, inside the reader's wrapper; no struct",
    )),
    ("try_from", "AnswerWire", Helper::Test(
        "src/overlay/answer_wire_tests.rs",
        &[
            "an_answer_as_an_array_is_refused_1673",
            "an_answer_chooses_its_variant_by_its_type_alone_1673",
        ],
    )),
    ("try_from", "wire::DefinitionWire", Helper::Test(
        "src/registry/wire_read_tests.rs",
        &[
            "a_definition_as_an_array_is_refused_1673",
            "a_definition_is_the_first_variant_whose_members_are_written_1673",
        ],
    )),
    ("try_from", "wire::RecordWire", Helper::Test(
        "src/registry/wire_read_tests.rs",
        &["a_record_as_an_array_is_refused_1673"],
    )),
    ("with", "base64_32_bytes", Helper::Reason(TEXT)),
    ("with", "base64_bytes", Helper::Reason(TEXT)),
    ("with", "byte_array_option", Helper::Reason(
        "reads a list of byte numbers, or null; no struct",
    )),
    ("with", "certificate_type_base64", Helper::Reason(TEXT)),
    ("with", "crate::wallet::types::hex_txid", Helper::Reason(TEXT)),
    ("with", "hex_bytes", Helper::Reason(TEXT)),
    ("with", "hex_bytes_option", Helper::Reason(TEXT)),
    ("with", "hex_txid", Helper::Reason(TEXT)),
    ("with", "hex_txid_option", Helper::Reason(TEXT)),
    ("with", "hex_txid_vec_option", Helper::Reason(
        "reads a list of JSON texts, or null, each decoded by hand; no struct",
    )),
    ("with", "protocol_tuple", Helper::Reason(
        "reads a `[level, name]` tuple; no struct",
    )),
    ("with", "review_txid", Helper::Reason(TEXT)),
    ("with", "revocation_outpoint_json", Helper::Reason(
        "reads a text, or an object through the hand-written `Outpoint` reader over the map it is handed, inside the reader's wrapper; no array",
    )),
    ("with", "signature_hex", Helper::Reason(TEXT)),
];

/// A helper a `with` or a `deserialize_with` names whose body calls
/// `deserialize` more than once, by (the file that holds its body, its name,
/// the calls), and why no call after the first reads a derived struct from a
/// value the first read: such a read stands outside the one reader. A helper
/// of the same name in another file is a row of its own.
const SECOND_READS: &[(&str, &str, usize, &str)] = &[
    (
        "src/auth/certificates/certificate_json.rs",
        "revocation_outpoint_json",
        3,
        "each call asks the deserializer or the map access the helper is handed, inside the reader's wrapper: an optional value, then a value of any shape, then the hand-written `Outpoint` reader over the map; no value is read and then read again",
    ),
    (
        "src/wallet/types/json_forms.rs",
        "byte_array_option",
        2,
        "an optional value, then the list of byte numbers inside it, each asked of the deserializer the visitor is handed; no struct, and no value read again",
    ),
];

/// A site the scanner cannot class, by (file, kind, name), and why it reads
/// no struct behind a buffered value: a `cfg_attr` that carries `serde(` or
/// derives `Deserialize` (named by its tokens), a `macro_rules!` whose body
/// writes either (by the macro's name, the reason naming what each of its
/// uses expands to), a `struct` or `enum` header not read to its body (by
/// the type's name); and what it does not read at all: an `include!` (by its
/// argument), a `#[path = ..]` that names a file outside the files read (by
/// the path), `Deserialize` or `Serialize` imported under another name, a
/// `macro_rules!` whose name is a raw identifier or whose body holds an
/// attribute whose brackets hold a metavariable, a
/// `cfg_attr` that carries `path`, `include` imported under another name,
/// and a type that flattens or tags a type parameter (`generic`, by the
/// type's name).
const UNREAD_SITES: &[(&str, &str, &str, &str)] = &[
    (
        "src/primitives/mod.rs",
        "path",
        "../../tests/support/number_oracle_514.rs",
        "the number engine's oracle, built under `cfg(test)` alone: it reads no JSON",
    ),
    (
        "src/primitives/mod.rs",
        "path",
        "../../tests/support/script_bytes_big_514.rs",
        "the oracle's script-byte helpers, built under `cfg(test)` alone: they read no JSON",
    ),
    (
        "src/auth/types.rs",
        "generic",
        "WireMember",
        "it derives `Serialize` alone: nothing is read through its parameter",
    ),
    (
        "src/error/decline.rs",
        "macro_rules",
        "classed",
        "it writes the `cfg` it is handed on a `match` arm and makes no type",
    ),
    (
        "src/util/non_exhaustive.rs",
        "macro_rules",
        "non_exhaustive_enum",
        "it writes the attributes of the enum written whole in its call, where this guard reads them as it reads any item's",
    ),
    (
        "src/wallet/key_args.rs",
        "macro_rules",
        "key_args",
        "it derives `Clone` alone on the struct written in its call, whose attributes this guard reads there; no use names a serde attribute",
    ),
];

/// Do `tokens` write `serde(` or name `Deserialize`?
fn writes_serde(tokens: &[Token<'_>]) -> bool {
    tokens.iter().enumerate().any(|(i, t)| {
        !t.literal
            && (t.text == "Deserialize"
                || (t.text == "serde" && tokens.get(i + 1).is_some_and(|n| n.text == "(")))
    })
}

/// The `with`, `deserialize_with`, `from` and `try_from` values of every
/// `#[serde(..)]` in one file's tokens (attributes kept), as (key, path).
fn serde_helpers(tokens: &[Token<'_>]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for at in 0..tokens.len().saturating_sub(3) {
        if !(tokens[at].text == "#" && tokens[at + 1].text == "[" && tokens[at + 2].text == "serde")
        {
            continue;
        }
        let close = arch_support::group_end(tokens, at + 1);
        for w in tokens[at + 3..close].windows(3) {
            let key = matches!(w[0].text, "with" | "deserialize_with" | "from" | "try_from");
            if key && !w[0].literal && w[1].text == "=" && w[2].literal {
                out.push((w[0].text.to_owned(), w[2].text.trim_matches('"').to_owned()));
            }
        }
    }
    out
}

/// The bodies in one file's tokens of the helper a `#[serde(..)]` names by
/// `key` and `path`: for `deserialize_with`, each `fn` of the path's last
/// name; for `with`, each inline `mod` of that name, or the whole file when
/// it is that module's (`<name>.rs`, `<name>/mod.rs`).
fn helper_bodies<'t, 'a>(
    file: &str,
    tokens: &'t [Token<'a>],
    key: &str,
    path: &str,
) -> Vec<&'t [Token<'a>]> {
    let name = path.rsplit("::").next().unwrap_or(path);
    let module = key == "with";
    let own = [format!("/{name}.rs"), format!("/{name}/mod.rs")];
    if module && own.iter().any(|end| file.ends_with(end.as_str())) {
        return vec![tokens];
    }
    let keyword = if module { "mod" } else { "fn" };
    (0..tokens.len().saturating_sub(1))
        .filter(|&i| tokens[i].text == keyword && !tokens[i].literal && tokens[i + 1].text == name)
        .filter_map(|i| body_of(tokens, i))
        .map(|open| &tokens[open..arch_support::group_end(tokens, open)])
        .collect()
}

/// The calls of `deserialize` or a `deserialize_<kind>` in a helper's body,
/// by any spelling; a `fn` of that name is a definition and no call.
fn deserialize_calls(body: &[Token<'_>]) -> usize {
    (0..body.len())
        .filter(|&i| {
            let t = body[i].text;
            !body[i].literal
                && (t == "deserialize" || t.starts_with("deserialize_"))
                && (i == 0 || body[i - 1].text != "fn")
        })
        .count()
}

/// [`SECOND_READS`] against `sources` (path, text): a helper whose body is
/// found nowhere, one that calls `deserialize` more than once with no row or
/// another count than its row's, and a row found nowhere; a line each.
fn second_read_errors(sources: &[(String, String)]) -> Vec<String> {
    let scanned: Vec<(&str, Vec<Token<'_>>)> = sources
        .iter()
        .filter(|(p, _)| !is_test_file(p, sources))
        .map(|(path, text)| {
            let tokens = arch_support::every_code_token(text, true);
            (path.as_str(), unraw(&tokens))
        })
        .collect();
    let mut named = std::collections::BTreeSet::new();
    for (_, tokens) in &scanned {
        named.extend(
            serde_helpers(tokens)
                .into_iter()
                .filter(|(key, _)| matches!(key.as_str(), "with" | "deserialize_with")),
        );
    }
    let mut errors = Vec::new();
    let mut found = std::collections::BTreeSet::new();
    for (key, path) in &named {
        let mut bodies = 0usize;
        for (file, tokens) in &scanned {
            for body in helper_bodies(file, tokens, key, path) {
                bodies += 1;
                let calls = deserialize_calls(body);
                if calls > 1 {
                    let name = path.rsplit("::").next().unwrap_or(path).to_owned();
                    found.insert(((*file).to_owned(), name, calls));
                }
            }
        }
        if bodies == 0 {
            errors.push(format!(
                "{key} {path}: its body is found nowhere under src/"
            ));
        }
    }
    for (file, name, calls) in &found {
        let row = SECOND_READS
            .iter()
            .find(|(f, n, _, _)| f == file && n == name);
        match row {
            Some((_, _, pinned, why)) if pinned == calls && !why.trim().is_empty() => {}
            Some((_, _, pinned, _)) => errors.push(format!(
                "{file} {name}: its body calls `deserialize` {calls} times, its row says {pinned}"
            )),
            None => errors.push(format!(
                "{file} {name}: its body calls `deserialize` {calls} times and a read after the first stands outside the one reader; no row: (\"{file}\", \"{name}\", {calls}, <why none reads a derived struct from a value the first read>),"
            )),
        }
    }
    for (file, name, _, _) in SECOND_READS {
        if !found.iter().any(|(f, n, _)| f == file && n == name) {
            errors.push(format!(
                "a row found nowhere: {file} {name} (a second read)"
            ));
        }
    }
    errors
}

/// The sites of one file's tokens (attributes kept) the scanner cannot
/// class, as (kind, name).
fn unread_sites(tokens: &[Token<'_>]) -> Vec<(&'static str, String)> {
    let mut out = Vec::new();
    for at in 0..tokens.len().saturating_sub(2) {
        let t = tokens[at].text;
        if tokens[at].literal {
            continue;
        }
        if t == "cfg_attr" && tokens[at + 1].text == "(" && at >= 1 && tokens[at - 1].text == "[" {
            let close = arch_support::group_end(tokens, at + 1);
            // A `path` behind a `cfg_attr` names a file by a condition: which
            // file the module is, the scanner does not read.
            let path = (at + 2..close.saturating_sub(1))
                .any(|i| tokens[i].text == "path" && tokens[i + 1].text == "=");
            if writes_serde(&tokens[at + 2..close]) || path {
                out.push(("cfg_attr", arch_support::joined(&tokens[at..close])));
            }
        } else if t == "macro_rules" && tokens[at + 1].text == "!" {
            let open = at + 3;
            if tokens
                .get(open)
                .is_some_and(|o| matches!(o.text, "{" | "(" | "["))
            {
                let close = arch_support::group_end(tokens, open);
                let body = &tokens[open..close];
                if writes_serde(body) || writes_attributes_it_is_handed(body) {
                    out.push(("macro_rules", tokens[at + 2].text.to_owned()));
                }
            } else {
                // A name that is no one token (`r#name`): its body is not read.
                out.push(("macro_rules", arch_support::joined(&tokens[at + 2..at + 5])));
            }
        } else if matches!(t, "struct" | "enum") && header_end(tokens, at).is_none() {
            out.push(("header", tokens[at + 1].text.to_owned()));
        } else if t == "include" && tokens[at + 1].text == "!" {
            // Code from a file the scanner does not read. `include_str!` and
            // `include_bytes!` make a value, never an item, and are not this.
            out.push(("include", arch_support::joined(&tokens[at + 2..at + 5])));
        } else if matches!(t, "Deserialize" | "Serialize" | "include")
            && tokens[at + 1].text == "as"
            && tokens[at + 2].text != "_"
        {
            // The derive named by another word: a derive list is read by
            // the word `Deserialize`; and `include` by another word, whose
            // call is then no `include!` the scanner refuses.
            out.push(("renamed", format!("{t} as {}", tokens[at + 2].text)));
        }
    }
    // A type that flattens or tags a type parameter buffers whatever its
    // user names: no field list pins it.
    for name in buffering_types(tokens) {
        let at = (0..tokens.len().saturating_sub(2)).find(|&i| {
            matches!(tokens[i].text, "struct" | "enum")
                && !tokens[i].literal
                && tokens[i + 1].text == name
        });
        let generic = at.is_some_and(|at| {
            let end = header_end(tokens, at).unwrap_or(at + 2);
            tokens[at + 2].text == "<"
                && (at + 3..end).any(|i| {
                    matches!(tokens[i - 1].text, "<" | ",")
                        && tokens[i].text != "const"
                        && tokens[i].text != "'"
                        && !tokens[i].text.starts_with('\'')
                })
        });
        if generic {
            out.push(("generic", name.to_owned()));
        }
    }
    out
}

/// Does a macro's body hold an attribute (`#[..]` or `#![..]`) whose
/// brackets hold a metavariable (`$name`, or a `$( .. )` repetition)? The
/// attribute is then written where the macro is called, from what the call
/// hands it: an attribute handed whole, a `cfg_attr` or a `path` carrying a
/// fragment, a derive list from a repetition. `$crate` is no metavariable.
fn writes_attributes_it_is_handed(body: &[Token<'_>]) -> bool {
    (0..body.len()).any(|i| {
        if body[i].literal || body[i].text != "#" {
            return false;
        }
        let open = if body.get(i + 1).is_some_and(|t| t.text == "!") {
            i + 2
        } else {
            i + 1
        };
        body.get(open).is_some_and(|t| t.text == "[" && !t.literal)
            && body[open..arch_support::group_end(body, open)]
                .windows(2)
                .any(|w| w[0].text == "$" && !w[0].literal && w[1].text != "crate")
    })
}

/// The file a `#[path = ".."]` of the file `from` names, its `..` resolved.
fn path_target(from: &str, literal: &str) -> String {
    let mut parts: Vec<&str> = from.split('/').collect();
    parts.pop();
    for part in literal.trim_matches('"').split('/') {
        match part {
            ".." => {
                parts.pop();
            }
            "." | "" => {}
            part => parts.push(part),
        }
    }
    parts.join("/")
}

/// The `#[path = ".."]` attributes of one file's tokens (attributes kept)
/// that name a file this guard does not read: none of `read`.
fn unread_paths(from: &str, tokens: &[Token<'_>], read: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    for at in 0..tokens.len().saturating_sub(4) {
        let path = tokens[at].text == "#"
            && tokens[at + 1].text == "["
            && tokens[at + 2].text == "path"
            && tokens[at + 3].text == "="
            && tokens[at + 4].literal;
        if path && !read.contains(&path_target(from, tokens[at + 4].text).as_str()) {
            out.push(tokens[at + 4].text.trim_matches('"').to_owned());
        }
    }
    out
}

/// [`SERDE_HELPERS`] and [`UNREAD_SITES`] against `sources` (path, text): a
/// helper or a site with no row, a row found nowhere, a test that is gone; a
/// line each.
fn serde_form_errors(sources: &[(String, String)]) -> Vec<String> {
    let text = |path: &str| {
        sources
            .iter()
            .find(|(p, _)| p == path)
            .map(|(_, t)| t.as_str())
    };
    let mut helpers = std::collections::BTreeSet::new();
    let mut sites = std::collections::BTreeSet::new();
    for (path, source) in sources.iter().filter(|(p, _)| !is_test_file(p, sources)) {
        let tokens = arch_support::every_code_token(source, true);
        helpers.extend(serde_helpers(&tokens));
        for (kind, name) in unread_sites(&tokens) {
            sites.insert((path.clone(), kind, name));
        }
        let read: Vec<&str> = sources.iter().map(|(p, _)| p.as_str()).collect();
        for name in unread_paths(path, &tokens, &read) {
            sites.insert((path.clone(), "path", name));
        }
    }
    let mut errors = Vec::new();
    let reasons = SERDE_HELPERS.iter().filter_map(|(k, p, held)| match held {
        Helper::Reason(why) => Some((*k, *p, *why)),
        Helper::Test(..) => None,
    });
    let site_reasons = UNREAD_SITES.iter().map(|(_, k, n, why)| (*k, *n, *why));
    for (kind, name, why) in reasons.chain(site_reasons) {
        if why.trim().is_empty() {
            errors.push(format!("{kind} {name}: a row with no reason"));
        }
    }
    for (key, path) in &helpers {
        if !SERDE_HELPERS.iter().any(|(k, p, _)| k == key && p == path) {
            errors.push(format!(
                "found, no row: (\"{key}\", \"{path}\", <its tests or its reason>),"
            ));
        }
    }
    for (key, path, held) in SERDE_HELPERS {
        if !helpers.contains(&((*key).to_owned(), (*path).to_owned())) {
            errors.push(format!("a row found nowhere: {key} {path}"));
        } else if let Helper::Test(file, tests) = held {
            for test in *tests {
                if !has_test(text(file), test) {
                    errors.push(format!("{key} {path}: its test {file} {test} is gone"));
                }
            }
        }
    }
    for (path, kind, name) in &sites {
        if !UNREAD_SITES
            .iter()
            .any(|(p, k, n, _)| p == path && k == kind && n == name)
        {
            errors.push(format!("not classed: {path} {kind} {name}"));
        }
    }
    for (path, kind, name, _) in UNREAD_SITES {
        if !sites.contains(&((*path).to_owned(), *kind, (*name).to_owned())) {
            errors.push(format!("a row found nowhere: {path} {kind} {name}"));
        }
    }
    errors.extend(second_read_errors(sources));
    errors
}

#[test]
fn every_serde_helper_and_unread_form_is_classed_1673() {
    let sources: Vec<_> = arch_support::sources()
        .into_iter()
        .map(|s| (s.path, s.text))
        .collect();
    let errors = serde_form_errors(&sources);
    assert!(errors.is_empty(), "{}", errors.join("\n"));
}

#[test]
fn every_type_that_buffers_its_input_is_held_1673() {
    let sources: Vec<_> = arch_support::sources()
        .into_iter()
        .map(|s| (s.path, s.text))
        .collect();
    let errors = buffering_errors(&sources);
    assert!(errors.is_empty(), "{}", errors.join("\n"));
}

/// Five faults planted in the tree as read, each a line of the guard: a new
/// type that buffers its input, a listed type's test taken away, a field that
/// no longer matches a reason's pin, a listed type renamed, and a
/// serialize-only type that comes to read.
#[test]
fn the_buffering_guard_refuses_each_planted_fault_1673() {
    let tree: Vec<_> = arch_support::sources()
        .into_iter()
        .map(|s| (s.path, s.text))
        .collect();
    let planted = |path: &str, from: &str, to: &str| {
        let mut sources = tree.clone();
        let (_, text) = sources
            .iter_mut()
            .find(|(p, _)| p == path)
            .expect("the planted file");
        assert!(text.contains(from), "{path}: {from}");
        *text = text.replace(from, to);
        buffering_errors(&sources)
    };
    let mut sources = tree.clone();
    sources.push((
        "src/planted.rs".to_owned(),
        "#[derive(Deserialize)]\n#[serde(untagged)]\nenum Planted { A(Inner) }".to_owned(),
    ));
    assert_eq!(
        buffering_errors(&sources),
        ["found, no row: (\"src/planted.rs\", \"Planted\", <its test or its reason>),"]
    );
    assert_eq!(
        planted(
            "src/registry/wire_read_tests.rs",
            "fn a_records_field_descriptor_as_an_array_is_refused_1673",
            "fn a_record_is_read_1673",
        ),
        ["src/registry/types.rs RegistryRecord: its test src/registry/wire_read_tests.rs a_records_field_descriptor_as_an_array_is_refused_1673 is gone"]
    );
    let field = planted(
        "src/wallet/types/linkage.rs",
        "pub prover: PublicKey,",
        "pub prover: Prover,",
    );
    assert_eq!(field.len(), 2, "{field:?}");
    assert!(
        field
            .iter()
            .all(|e| e.contains("KeyLinkageResult read \"Vec < u8 >; Vec < u8 >; Prover;")),
        "{field:?}"
    );
    assert_eq!(
        planted(
            "src/identity/token_maps.rs",
            "enum Member {",
            "enum TokenMember {",
        ),
        [
            "found, no row: (\"src/identity/token_maps.rs\", \"TokenMember\", <its test or its reason>),",
            "a row found nowhere: src/identity/token_maps.rs Member",
        ]
    );
    assert_eq!(
        planted(
            "src/auth/types.rs",
            "#[derive(Serialize)]\n#[serde(untagged)]\nenum WireMember",
            "#[derive(Serialize, Deserialize)]\n#[serde(untagged)]\nenum WireMember",
        ),
        ["src/auth/types.rs WireMember: listed serialize-only, and it reads"]
    );
}

/// The faults the guard's newer reads are attacked by, each planted in the
/// tree as read and each a line of the guard: a type internally and one
/// adjacently tagged, a listed type's test taken away, a helper `with`,
/// `deserialize_with` and `from` name with no row, a struct variant added to
/// a pinned enum, a `cfg_attr` of each of three forms, a macro whose body
/// derives `Deserialize`, a flattened member behind a braced const-generic
/// default, and a header the scanner cannot read.
#[test]
fn the_guard_refuses_each_form_it_could_not_class_1673() {
    let tree: Vec<_> = arch_support::sources()
        .into_iter()
        .map(|s| (s.path, s.text))
        .collect();
    let with_file = |text: &str| {
        let mut sources = tree.clone();
        sources.push(("src/planted.rs".to_owned(), text.to_owned()));
        let mut errors = buffering_errors(&sources);
        errors.extend(serde_form_errors(&sources));
        errors
    };
    let no_row = |name: &str| {
        vec![format!(
            "found, no row: (\"src/planted.rs\", \"{name}\", <its test or its reason>),"
        )]
    };
    assert_eq!(
        with_file(
            "#[derive(Deserialize)]\n#[serde(tag = \"kind\")]\nenum Inside { A { inner: Inner } }"
        ),
        no_row("Inside")
    );
    assert_eq!(
        with_file("#[derive(Deserialize)]\n#[serde(tag = \"t\", content = \"c\")]\nenum Beside { A(Inner) }"),
        no_row("Beside")
    );
    assert_eq!(
        with_file("#[derive(Deserialize)]\nstruct Bound<const N: usize = { 1 }> {\n    #[serde(flatten)]\n    inner: Inner,\n}"),
        no_row("Bound")
    );
    for (key, path) in [
        ("with", "read_inner"),
        ("deserialize_with", "read_inner"),
        ("from", "Raw"),
        ("try_from", "Raw"),
    ] {
        // A helper that reads a member has a body, which is read too.
        let mut expected = vec![format!(
            "found, no row: (\"{key}\", \"{path}\", <its tests or its reason>),"
        )];
        if path == "read_inner" {
            expected.push(format!(
                "{key} {path}: its body is found nowhere under src/"
            ));
        }
        assert_eq!(
            with_file(&format!(
                "#[derive(Deserialize)]\n#[serde({key} = \"{path}\")]\nstruct Held {{ a: u8 }}"
            )),
            expected
        );
    }
    for attribute in [
        "cfg_attr(feature = \"x\", serde(flatten))",
        "cfg_attr(feature = \"x\", serde(untagged))",
        "cfg_attr(feature = \"x\", derive(Deserialize))",
    ] {
        let errors = with_file(&format!(
            "#[derive(Debug)]\n#[{attribute}]\nstruct Gated {{ a: u8 }}"
        ));
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(
            errors[0].starts_with("not classed: src/planted.rs cfg_attr cfg_attr ("),
            "{errors:?}"
        );
    }
    assert_eq!(
        with_file("macro_rules! reader {\n    ($name:ident) => {\n        #[derive(Deserialize)]\n        struct $name { a: u8 }\n    };\n}"),
        ["not classed: src/planted.rs macro_rules reader"]
    );
    assert_eq!(
        with_file("struct Broken<T {\n    a: T,\n}"),
        ["not classed: src/planted.rs header Broken"]
    );
    let mut sources = tree.clone();
    let (_, text) = sources
        .iter_mut()
        .find(|(p, _)| p == "src/identity/token_maps.rs")
        .expect("the member's file");
    *text = text.replace(
        "enum Member {",
        "enum Member {\n    Extra { inner: SomeStruct },",
    );
    let errors = buffering_errors(&sources);
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(
        errors[0].contains("Member read \"SomeStruct; SeededIndexMap"),
        "{errors:?}"
    );
    let planted = |path: &str, from: &str, to: &str| {
        let mut sources = tree.clone();
        let (_, text) = sources
            .iter_mut()
            .find(|(p, _)| p == path)
            .expect("the planted file");
        assert!(text.contains(from), "{path}: {from}");
        *text = text.replace(from, to);
        let mut errors = buffering_errors(&sources);
        errors.extend(serde_form_errors(&sources));
        errors
    };
    assert_eq!(
        planted(
            "src/overlay/answer_wire_tests.rs",
            "fn an_answer_as_an_array_is_refused_1673",
            "fn an_answer_is_read_1673",
        ),
        [
            "src/overlay/types.rs LookupAnswer: its test src/overlay/answer_wire_tests.rs an_answer_as_an_array_is_refused_1673 is gone",
            "try_from AnswerWire: its test src/overlay/answer_wire_tests.rs an_answer_as_an_array_is_refused_1673 is gone",
        ]
    );
    // A type read through its wire struct: the conversion taken away, the
    // wire struct flattening a member, and the wire struct itself converted.
    assert_eq!(
        planted(
            "src/registry/types.rs",
            "#[serde(try_from = \"wire::RecordWire\")]\n",
            "",
        ),
        [
            "src/registry/types.rs RegistryRecord: it is not read through `try_from` RecordWire",
            "a row found nowhere: try_from wire::RecordWire",
        ]
    );
    assert_eq!(
        planted(
            "src/registry/types/wire.rs",
            "pub(super) struct RecordWire(DefinitionWire);",
            "pub(super) struct RecordWire {\n    #[serde(flatten)]\n    rest: DefinitionWire,\n}",
        ),
        [
            "found, no row: (\"src/registry/types/wire.rs\", \"RecordWire\", <its test or its reason>),",
            "src/registry/types.rs RegistryRecord: its wire struct RecordWire buffers its input",
        ]
    );
    assert_eq!(
        planted(
            "src/overlay/types.rs",
            "#[derive(Deserialize)]\nstruct AnswerWire {",
            "#[derive(Deserialize)]\n#[serde(from = \"Looser\")]\nstruct AnswerWire {",
        ),
        [
            "src/overlay/types.rs LookupAnswer: its wire struct AnswerWire is no plain derived struct",
            "found, no row: (\"from\", \"Looser\", <its tests or its reason>),",
        ]
    );
}

/// The forms the guard does not read, each planted in the tree as read and
/// each refused: a variant's own `untagged`, an `include!`, a `#[path]` that
/// names a file outside the files read, `Deserialize` and `Serialize`
/// imported under another name, a macro named by a raw identifier, a macro
/// whose body holds an attribute whose brackets hold a metavariable (in
/// each form: an attribute handed whole, inner or outer, a `cfg_attr`, a
/// `path` or a `doc` carrying a fragment, a derive list from a repetition),
/// and a type that flattens or tags a type parameter.
#[test]
fn the_guard_refuses_each_form_it_does_not_read_1673() {
    let tree: Vec<_> = arch_support::sources()
        .into_iter()
        .map(|s| (s.path, s.text))
        .collect();
    let with_file = |text: &str| {
        let mut sources = tree.clone();
        sources.push(("src/planted.rs".to_owned(), text.to_owned()));
        let mut errors = buffering_errors(&sources);
        errors.extend(serde_form_errors(&sources));
        errors
    };
    let no_row = |name: &str| {
        format!("found, no row: (\"src/planted.rs\", \"{name}\", <its test or its reason>),")
    };
    let not_classed = |site: &str| format!("not classed: src/planted.rs {site}");
    assert_eq!(
        with_file("#[derive(Deserialize)]\nenum Mixed {\n    A,\n    #[serde(untagged)]\n    B(Inner),\n}"),
        [no_row("Mixed")]
    );
    assert_eq!(
        with_file("include!(\"generated.rs\");"),
        [not_classed("include ( \"generated.rs\" )")]
    );
    assert_eq!(
        with_file("#[path = \"../outside/reader.rs\"]\nmod reader;"),
        [not_classed("path ../outside/reader.rs")]
    );
    assert_eq!(
        with_file("#[path = \"util/json.rs\"]\nmod reader;"),
        Vec::<String>::new()
    );
    assert_eq!(
        with_file("use serde::Deserialize as Read;\n#[derive(Read)]\nstruct Quiet { a: u8 }"),
        [not_classed("renamed Deserialize as Read")]
    );
    assert_eq!(
        with_file("use serde::{Serialize as Write};"),
        [not_classed("renamed Serialize as Write")]
    );
    assert_eq!(
        with_file("macro_rules! r#reader {\n    () => {};\n}"),
        [not_classed("macro_rules r # reader")]
    );
    assert_eq!(
        with_file("macro_rules! shaped {\n    ($(#[$meta:meta])* $name:ident) => {\n        $(#[$meta])*\n        struct $name { a: u8 }\n    };\n}"),
        [not_classed("macro_rules shaped")]
    );
    assert_eq!(
        with_file("macro_rules! derived {\n    ($($word:ident),*) => {\n        #[derive($($word),*)]\n        struct Made { a: u8 }\n    };\n}"),
        [not_classed("macro_rules derived")]
    );
    // An attribute whose brackets hold a metavariable, in every form: a
    // `path` from a literal fragment, a `cfg_attr` carrying a fragment, an
    // inner attribute, and a `doc` from an expression.
    for (name, body) in [
        ("load", "($p:literal) => { #[path = $p] mod r; };"),
        (
            "gated",
            "($a:meta) => { #[cfg_attr(feature = \"x\", $a)] struct S { a: u8 } };",
        ),
        ("inner", "($a:meta) => { mod m { #![$a] } };"),
        ("noted", "($d:expr) => { #[doc = $d] struct S { a: u8 } };"),
    ] {
        assert_eq!(
            with_file(&format!("macro_rules! {name} {{\n    {body}\n}}")),
            [not_classed(&format!("macro_rules {name}"))],
            "{body}"
        );
    }
    // `$crate` is no metavariable, and an attribute with none passes.
    assert_eq!(with_file(
        "macro_rules! plain {\n    () => { #[derive(Debug)] #[$crate::marker] struct S { a: $crate::A } };\n}"
    ), Vec::<String>::new());
    assert_eq!(
        with_file(
            "#[derive(Deserialize)]\nstruct Wrapper<T> {\n    #[serde(flatten)]\n    inner: T,\n}"
        ),
        [no_row("Wrapper"), not_classed("generic Wrapper")]
    );
    assert_eq!(
        with_file("#[derive(Deserialize)]\n#[serde(tag = \"t\")]\nenum Tagged<'a, T> { A(&'a T) }"),
        [no_row("Tagged"), not_classed("generic Tagged")]
    );
    assert_eq!(
        with_file("#[derive(Deserialize)]\nstruct Sized<const N: usize> {\n    #[serde(flatten)]\n    inner: Inner,\n}"),
        [no_row("Sized")]
    );
}

/// The habits the guard was passed by, each planted in the tree as read and
/// each refused (#1673): a helper that reads a JSON value and then a derived
/// struct from it; a file named as a file of tests that is not test-only by
/// its own opening inner attribute, whatever `mod` line names it (in its
/// parent, under a `#[path = ..]`, or of that name in another folder), and
/// a listed one whose inner attribute is taken away; and a
/// member under `#[cfg(test)]` standing before a flattened member, an
/// untagged variant (after a shift in its own discriminant too), or a
/// buffering attribute of its own, and a `match` arm under it whose guard
/// compares, before an arm that reads; and a function type's `->` inside a
/// field's generics, which ends no field.
#[test]
fn the_guard_refuses_each_habit_it_was_passed_by_1673() {
    let tree = tree();
    let planted = |path: &str, from: &str, to: &str| {
        let mut sources = tree.clone();
        let (_, text) = sources
            .iter_mut()
            .find(|(p, _)| p == path)
            .expect("the planted file");
        assert!(text.contains(from), "{path}: {from}");
        *text = text.replace(from, to);
        sources
    };
    let with_file = |path: &str, text: &str| {
        let mut sources = tree.clone();
        sources.push((path.to_owned(), text.to_owned()));
        sources
    };
    let both = |sources: &[(String, String)]| {
        let mut errors = buffering_errors(sources);
        errors.extend(serde_form_errors(sources));
        errors
    };
    // A second read in a helper's body.
    let second = planted(
        "src/overlay/types.rs",
        "    serde_json::Value::deserialize(deserializer).map(Some)\n",
        "    let value = serde_json::Value::deserialize(deserializer)?;\n    Inner::deserialize(value).map(Some).map_err(D::Error::custom)\n",
    );
    assert_eq!(
        serde_form_errors(&second),
        ["src/overlay/types.rs written: its body calls `deserialize` 2 times and a read after the first stands outside the one reader; no row: (\"src/overlay/types.rs\", \"written\", 2, <why none reads a derived struct from a value the first read>),"]
    );
    // A helper of a listed name in another file is no row's.
    let namesake = with_file(
        "src/planted.rs",
        "mod byte_array_option {\n    fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Inner, D::Error> {\n        let value = Value::deserialize(d)?;\n        Inner::deserialize(value).map_err(D::Error::custom)\n    }\n}",
    );
    assert_eq!(
        serde_form_errors(&namesake),
        ["src/planted.rs byte_array_option: its body calls `deserialize` 2 times and a read after the first stands outside the one reader; no row: (\"src/planted.rs\", \"byte_array_option\", 2, <why none reads a derived struct from a value the first read>),"]
    );
    // A file named as a file of tests that no `cfg` makes one.
    let named = with_file(
        "src/planted_tests.rs",
        "pub fn read(text: &str) -> Held {\n    serde_json::from_str(text).unwrap()\n}",
    );
    assert!(!is_test_file("src/planted_tests.rs", &named));
    assert_eq!(
        reader_rule_errors(&named).0,
        ["src/planted_tests.rs:2: serde_json reader"]
    );
    let gated = with_file("src/planted_tests.rs", "#![cfg(test)]\nfn read() {}");
    assert!(is_test_file("src/planted_tests.rs", &gated));
    let all = with_file(
        "src/planted_tests.rs",
        "//! Tests.\n#![allow(dead_code)]\n#![cfg(all(feature = \"wallet\", test))]\nfn read() {}",
    );
    assert!(is_test_file("src/planted_tests.rs", &all));
    // A `cfg` that merely names `test` is no test build's alone, and a `mod`
    // line's `cfg` of any kind, test-only or not, is not the file's own: the
    // file is read as any file, its read refused; so is one whose sole
    // `#![cfg(test)]` is a nested module's.
    let read = "serde_json::from_str::<Held>(text)";
    for (gate, nested) in [
        ("#[cfg(test)]", false),
        ("#[cfg(test)]", true),
        ("#[cfg(feature = \"internal-test-doors\")]", false),
        ("#[cfg(any(test, feature = \"wallet\"))]", false),
        ("#[cfg(all(any(test, feature = \"wallet\")))]", false),
        ("#[cfg(not(test))]", false),
        ("", true),
    ] {
        let body = if nested {
            format!("mod inner {{\n    #![cfg(test)]\n}}\nfn read(text: &str) {{ {read}; }}")
        } else {
            format!("fn read(text: &str) {{ {read}; }}")
        };
        let mut sources = with_file("src/planted_tests.rs", &body);
        let lib = sources
            .iter_mut()
            .find(|(p, _)| p == "src/lib.rs")
            .expect("the crate root");
        lib.1.push_str(&format!("\n{gate}\nmod planted_tests;\n"));
        assert!(!is_test_file("src/planted_tests.rs", &sources), "{gate}");
        let line = if nested { 4 } else { 1 };
        assert_eq!(
            reader_rule_errors(&sources).0,
            [format!("src/planted_tests.rs:{line}: serde_json reader")],
            "{gate} {nested}"
        );
    }
    // A `mod` line of that name in another file, under `#[cfg(test)]`, makes
    // no file of that name elsewhere test-only.
    let mut elsewhere = with_file(
        "src/overlay/p_tests.rs",
        &format!("fn read(text: &str) {{ {read}; }}"),
    );
    let lib = elsewhere
        .iter_mut()
        .find(|(p, _)| p == "src/lib.rs")
        .expect("the crate root");
    lib.1.push_str("\n#[cfg(test)]\nmod p_tests;\n");
    assert!(!is_test_file("src/overlay/p_tests.rs", &elsewhere));
    assert_eq!(
        reader_rule_errors(&elsewhere).0,
        ["src/overlay/p_tests.rs:1: serde_json reader"]
    );
    // A file named by a gated `#[path = ..]` line, with no inner attribute.
    let mut by_path = with_file(
        "src/planted_tests.rs",
        &format!("fn read(text: &str) {{ {read}; }}"),
    );
    by_path.push((
        "src/planted.rs".to_owned(),
        "#[cfg(test)]\n#[path = \"planted_tests.rs\"]\nmod planted_tests;\n".to_owned(),
    ));
    assert!(!is_test_file("src/planted_tests.rs", &by_path));
    assert_eq!(
        reader_rule_errors(&by_path).0,
        ["src/planted_tests.rs:1: serde_json reader"]
    );
    // A listed file of tests whose own inner attribute is taken away, its
    // `mod` line still under `#[cfg(test)]`.
    let ungated = planted(
        "src/wallet/types/json_forms_tests.rs",
        "#![cfg(test)]\n",
        "",
    );
    assert_eq!(
        buffering_errors(&ungated),
        ["found, no row: (\"src/wallet/types/json_forms_tests.rs\", \"Held\", <its test or its reason>),"]
    );
    // A member under `#[cfg(test)]` is read as any member.
    let no_row = |name: &str| {
        vec![format!(
            "found, no row: (\"src/planted.rs\", \"{name}\", <its test or its reason>),"
        )]
    };
    for (name, text) in [
        ("Probed", "#[derive(Deserialize)]\nstruct Probed {\n    #[cfg(test)]\n    probe: u8,\n    #[serde(flatten)]\n    inner: Inner,\n}"),
        ("Twice", "#[derive(Deserialize)]\nstruct Twice {\n    #[cfg(test)]\n    #[serde(flatten)]\n    probe: Probe,\n    #[serde(flatten)]\n    inner: Inner,\n}"),
        ("Varied", "#[derive(Deserialize)]\nenum Varied {\n    #[cfg(test)]\n    Probe(u8),\n    #[serde(untagged)]\n    Other(Inner),\n}"),
        ("After", "#[derive(Deserialize)]\nstruct First {\n    #[cfg(test)]\n    probe: u8,\n}\n#[derive(Deserialize)]\n#[serde(untagged)]\nenum After { A(Inner) }"),
        ("Shifted", "#[derive(Deserialize)]\n#[repr(u8)]\nenum Shifted {\n    #[cfg(test)]\n    A = 1 << 2,\n    #[serde(untagged)]\n    B(Inner),\n}"),
    ] {
        assert_eq!(both(&with_file("src/planted.rs", text)), no_row(name), "{text}");
    }
    // An arm under `#[cfg(test)]` with a comparison in its guard is read,
    // and so is the arm after it.
    let guarded = "fn f(x: u8, t: &str) -> u8 {\n    match x {\n        #[cfg(test)]\n        y if y < 1 => 0,\n        _ => serde_json::from_str(t).unwrap(),\n    }\n}";
    assert_eq!(
        fixture_sites(guarded),
        ["5: serde_json reader"],
        "{guarded}"
    );
    // Nothing under a false `cfg` is skipped, so no guess of where it ends
    // can hide what follows: a member that calls a macro (a pattern), an arm
    // or a field named by a weak keyword, a tuple field of a function
    // pointer's type, and an inline module of tests.
    for (text, found) in [
        (
            "fn f(x: u8, t: &str) -> u8 {\n    match x {\n        #[cfg(test)]\n        m!() => 0,\n        _ => serde_json::from_str(t).unwrap(),\n    }\n}\nfn g(t: &str) -> u8 {\n    serde_json::from_str(t).unwrap()\n}",
            &["5: serde_json reader", "9: serde_json reader"][..],
        ),
        (
            "fn f(x: u8, t: &str) -> u8 {\n    match x {\n        #[cfg(test)]\n        union => 0,\n        _ => serde_json::from_str(t).unwrap(),\n    }\n}\nfn g(t: &str) -> u8 {\n    serde_json::from_str(t).unwrap()\n}",
            &["5: serde_json reader", "9: serde_json reader"],
        ),
        (
            "struct S {\n    #[cfg(test)]\n    union: u8,\n    b: u8,\n}\nfn g(t: &str) -> u8 {\n    serde_json::from_str(t).unwrap()\n}",
            &["7: serde_json reader"],
        ),
        (
            "enum E {\n    A(#[cfg(test)] fn() -> u8, u8),\n    B,\n}\nfn g(t: &str) -> u8 {\n    serde_json::from_str(t).unwrap()\n}",
            &["6: serde_json reader"],
        ),
        (
            "#[cfg(test)]\nmod t {\n    fn f(t: &str) -> u8 {\n        serde_json::from_str(t).unwrap()\n    }\n}",
            &["4: serde_json reader"],
        ),
    ] {
        assert_eq!(fixture_sites(text), found, "{text}");
    }
    // A weak keyword's field under a false `cfg` with a buffering member
    // after it: the type is found.
    assert_eq!(
        both(&with_file(
            "src/planted.rs",
            "#[derive(Deserialize)]\nstruct Weak {\n    #[cfg(test)]\n    union: u8,\n    #[serde(flatten)]\n    inner: Inner,\n}"
        )),
        no_row("Weak")
    );
    // A function type's `->` inside a field's generics ends no field.
    assert_eq!(
        field_types(
            &code_tokens("struct S { a: HashMap<Box<dyn Fn() -> u8>, V>, b: u8 }"),
            "S"
        )
        .as_deref(),
        Some("HashMap < Box < dyn Fn ( ) - > u8 > , V >; u8")
    );
    // The three forms written to hide a reader, each refused unread.
    let not_classed = |site: &str| vec![format!("not classed: src/planted.rs {site}")];
    assert_eq!(
        both(&with_file(
            "src/planted.rs",
            "macro_rules! gated {\n    ($attr:meta, $name:ident) => {\n        #[cfg_attr(feature = \"x\", $attr)]\n        struct $name { a: u8 }\n    };\n}"
        )),
        not_classed("macro_rules gated")
    );
    assert_eq!(
        both(&with_file(
            "src/planted.rs",
            "#[cfg_attr(feature = \"x\", path = \"other.rs\")]\nmod reader;"
        )),
        not_classed("cfg_attr cfg_attr ( feature = \"x\" , path = \"other.rs\" )")
    );
    assert_eq!(
        both(&with_file(
            "src/planted.rs",
            "use core::include as pull;\npull!(\"generated.rs\");"
        )),
        not_classed("renamed include as pull")
    );
}
