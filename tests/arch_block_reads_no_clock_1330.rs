//! A proof-of-work answer depends only on its inputs: no code under `src/block/` reads a clock.
//!
//! `check_proof_of_work` sees a hash, bits and a limit, and `next_work_required` is given the
//! new header's time as an argument, so every answer of the module is the same on every target
//! and at every hour. This guard reads every file under `src/block/` with the shared scanner
//! (`tests/arch_support/mod.rs`: comments, literals and `#[cfg(test)]` items are no code), once
//! as a native build and once as a wasm32 build, and refuses in the code:
//!
//! - a path segment `time` (`std::time`, `core::time`, `crate::util::time`, a `use` group that
//!   opens with it; a later member of a group is caught where it is used, by `time::`, by a
//!   clock's name or by a helper's);
//! - a name of a clock: `SystemTime`, `Instant`, `UNIX_EPOCH`, `now`, `Date` (wasm32's
//!   `js_sys::Date`), the crates `web_time`, `chrono` and `js_sys`;
//! - every function `src/util/time.rs` defines, read from that file, so a new helper there is
//!   refused here without an edit.
//!
//! The bound: a lexical guard over identifiers; a clock reached through a function of another
//! module that `block` calls under another name is outside it.
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

mod arch_support;

use arch_support::{code_tokens, Token};

/// The module's folder.
const MODULE: &str = "src/block/";

/// The crate's clock helpers, each a `fn` of this file.
const CLOCK_HELPERS: &str = "src/util/time.rs";

/// Names of a clock the module never holds.
const CLOCK_NAMES: [&str; 8] = [
    "SystemTime",
    "Instant",
    "UNIX_EPOCH",
    "now",
    "Date",
    "web_time",
    "chrono",
    "js_sys",
];

/// The files under `src/block/` the guard must read: a scan that finds fewer read nothing.
const AT_LEAST: usize = 8;

/// Every function name `src/util/time.rs` defines.
fn clock_helpers() -> Vec<String> {
    let text = arch_support::read(CLOCK_HELPERS);
    let tokens = code_tokens(&text, false);
    let mut names: Vec<String> = tokens
        .windows(2)
        .filter(|pair| pair[0].text == "fn" && !pair[1].literal)
        .map(|pair| pair[1].text.to_string())
        .collect();
    names.sort();
    names.dedup();
    names
}

/// The refusals of one file's code tokens.
fn clock_reads(path: &str, tokens: &[Token<'_>], helpers: &[String]) -> Vec<String> {
    let mut errors = Vec::new();
    for (at, token) in tokens.iter().enumerate() {
        if token.literal {
            continue;
        }
        let before = at.checked_sub(1).and_then(|i| tokens.get(i));
        let after = tokens.get(at + 1);
        let path_segment = before.is_some_and(|t| t.text == "::" || t.text == "{")
            || after.is_some_and(|t| t.text == "::");
        let named = if token.text == "time" && path_segment {
            Some("a path through `time`")
        } else if CLOCK_NAMES.contains(&token.text) {
            Some("a clock's name")
        } else if helpers.iter().any(|h| h == token.text) {
            Some("a clock helper of `src/util/time.rs`")
        } else {
            None
        };
        if let Some(what) = named {
            errors.push(format!(
                "{path}:{}: `{}` is {what}: a proof-of-work answer depends only on its inputs",
                token.line, token.text
            ));
        }
    }
    errors
}

/// The refusals of one file's text, read as a native and as a wasm32 build.
fn file_errors(path: &str, text: &str, helpers: &[String]) -> Vec<String> {
    let mut errors = clock_reads(path, &code_tokens(text, false), helpers);
    for error in clock_reads(path, &code_tokens(text, true), helpers) {
        if !errors.contains(&error) {
            errors.push(error);
        }
    }
    errors
}

#[test]
fn no_file_under_src_block_reads_a_clock() {
    let helpers = clock_helpers();
    assert!(
        helpers.iter().any(|h| h == "current_time_ms"),
        "{CLOCK_HELPERS}: its helpers were not read ({helpers:?})"
    );
    let mut errors = Vec::new();
    let mut read = 0;
    for source in arch_support::sources() {
        let path = format!("src/{}", source.path.trim_start_matches("src/"));
        if !path.starts_with(MODULE) {
            continue;
        }
        read += 1;
        errors.extend(file_errors(&path, &source.text, &helpers));
    }
    assert!(
        read >= AT_LEAST,
        "{MODULE}: {read} files read, fewer than {AT_LEAST}: the scan read nothing"
    );
    assert!(errors.is_empty(), "{}", errors.join("\n"));
}

#[test]
fn every_spelling_of_a_clock_read_is_refused() {
    let helpers = clock_helpers();
    let planted = [
        "fn f() -> std::time::SystemTime { std::time::SystemTime::now() }",
        "use std::time::Instant;\nfn f() { let _ = Instant::now(); }",
        "fn f() -> u64 { crate::util::time::current_time_secs() }",
        "use crate::util::{time};\nfn f() -> u64 { time::current_time_ms() }",
        "use crate::util::time::*;\nfn f() -> u64 { current_time_ms() }",
        "#[cfg(target_arch = \"wasm32\")]\nfn f() -> f64 { js_sys::Date::now() }",
        "use core::time as t;\nfn f() {}",
    ];
    for text in planted {
        assert!(
            !file_errors("src/block/planted.rs", text, &helpers).is_empty(),
            "a clock read passed the guard:\n{text}"
        );
    }
    let quiet = [
        "pub struct HeaderLink { pub time: u32 }\nfn f(l: &HeaderLink) -> u32 { l.time }",
        "// std::time::SystemTime::now() in a comment\nfn f() {}",
        "fn f() -> &'static str { \"Instant\" }",
        "#[cfg(test)]\nmod tests { fn f() { let _ = std::time::Instant::now(); } }",
    ];
    for text in quiet {
        let errors = file_errors("src/block/quiet.rs", text, &helpers);
        assert!(errors.is_empty(), "{text}\n{}", errors.join("\n"));
    }
}
