//! The library narrows a full-width value to the platform's index through one
//! judged, bounded conversion, and the truncation lint keeps the class closed
//! (#1197). `src/lib.rs` denies `clippy::cast_possible_truncation` for the
//! library (`cfg_attr(not(test), ..)`: the unit tests' own casts are not the
//! library's), and the Clippy step of `ci.yml` runs
//! `cargo clippy --all-targets --all-features -- -D warnings`, so any `as`
//! narrowing in the library fails the build unless the site carries its own
//! `#[allow(clippy::cast_possible_truncation, reason = "...")]`.
//!
//! This file holds what that rests on and nothing the compiler holds: the deny
//! in `src/lib.rs`, that no allowance of the lint is an inner attribute (none
//! re-opens the class for a whole module or the crate) and none silences it
//! through a lint group, that every allowance carries a reason, and the census
//! of allowances by the kind of item they sit on, so an allowance added moves a
//! figure here and a reviewer reads it. A new narrowing enters by raising the
//! deny (caught by the build), by moving the census (caught here), or inside a
//! function that already carries an allowance, which neither sees: a reviewer's
//! matter. No allowance sits on a whole `impl`, trait or module. CI's Clippy
//! step runs on a 64-bit host, so code under `cfg(target_arch = "wasm32")` is
//! never linted: a cast there is a reviewer's matter too.
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

use std::fs;
use std::path::{Path, PathBuf};

const LINT: &str = "cast_possible_truncation";
const LIB_LEVEL: &str = "#![cfg_attr(not(test), deny(clippy::cast_possible_truncation))]";

/// The census of allowances under `src/`: one allowance sitting on a whole item
/// (a `fn`), one sitting on a statement. A figure that moves is
/// a change a reviewer reads. The item allowances are the pre-existing bounded
/// casts (a writer's chosen prefix, limb arithmetic, a height or index bounded
/// above before the cast); the statement allowances sit on the one statement
/// they cover.
const ITEM_ALLOWANCES: usize = 57;
const STATEMENT_ALLOWANCES: usize = 2;

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("a source directory") {
        let path = entry.expect("an entry").path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// One allowance attribute found in a file: whether it is an inner attribute
/// (`#![`), its body with whitespace collapsed, its line, and the line of code
/// it sits on (the next line that is no attribute, comment or blank).
struct Allowance {
    inner: bool,
    body: String,
    line: usize,
    target: String,
}

/// The line of code after an attribute: the next line that is not blank, a
/// comment or another attribute.
fn target_line(lines: &[&str], mut i: usize) -> String {
    while i < lines.len() {
        let t = lines[i].trim();
        if t.is_empty() || t.starts_with("//") || t.starts_with("#[") || t.starts_with("#![") {
            i += 1;
            continue;
        }
        return t.to_string();
    }
    String::new()
}

/// Every `allow(..)` of the lint a file carries, read whether written plainly
/// or inside a `cfg_attr`, over one or several lines, and never from inside a
/// line comment, and every `allow(..)` or `expect(..)` of `clippy::pedantic`,
/// the group that holds the lint, which lowers the deny for its scope without
/// naming it. A `deny(..)` (the library's level line) is not an allowance.
fn allowances(text: &str) -> Vec<Allowance> {
    let lines: Vec<&str> = text.lines().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let trimmed = lines[i].trim();
        let inner = trimmed.starts_with("#![");
        let outer = trimmed.starts_with("#[");
        if !(inner || outer) {
            i += 1;
            continue;
        }
        // Gather the attribute to its closing `)]`, over as many lines as it
        // spans. A line comment is never an attribute, so it is skipped above.
        let start = i;
        let mut body = String::new();
        loop {
            body.push_str(lines[i].trim());
            body.push(' ');
            if lines[i].contains(")]") || i + 1 >= lines.len() {
                break;
            }
            i += 1;
        }
        let after = i + 1;
        let body: String = body.split_whitespace().collect::<Vec<_>>().join(" ");
        i = after;
        let names_group = body.contains("clippy::pedantic")
            && (body.contains("allow(") || body.contains("expect("));
        if !body.contains(LINT) && !names_group {
            continue;
        }
        // The library's deny level line carries the lint but is not an allowance.
        if body.contains("deny(") && !body.contains("allow(") {
            continue;
        }
        out.push(Allowance {
            inner,
            body,
            line: start + 1,
            target: target_line(&lines, after),
        });
    }
    out
}

#[test]
fn the_library_denies_the_narrowing_lint_once() {
    let lib = fs::read_to_string("src/lib.rs").expect("src/lib.rs");
    assert_eq!(
        lib.matches(LIB_LEVEL).count(),
        1,
        "src/lib.rs denies {LINT} once, for the library outside the unit tests"
    );
}

/// The census's two figures and the refusals, over files.
#[derive(Default)]
struct Census {
    items: usize,
    statements: usize,
    errors: Vec<String>,
}

/// Whether the line an allowance sits on opens a whole `impl`, trait or
/// module: an allowance on a trait covers every default body in it, as one on
/// an `impl` covers every method.
fn opens_impl_or_module(target: &str) -> bool {
    let bare = ["pub(crate) ", "pub(super) ", "pub ", "unsafe "]
        .iter()
        .fold(target, |t, prefix| t.strip_prefix(prefix).unwrap_or(t));
    bare.starts_with("impl ")
        || bare.starts_with("impl<")
        || bare.starts_with("mod ")
        || bare.starts_with("trait ")
}

/// Whether the line an allowance sits on is a whole function, of any
/// qualifiers (`pub const fn`, `pub(crate) unsafe fn`, ...): the qualifiers
/// taken off the front, the word `fn` leading, so `let hash_fn = ..` is a
/// statement.
fn is_item(target: &str) -> bool {
    let bare = [
        "pub(crate) ",
        "pub(super) ",
        "pub ",
        "const ",
        "async ",
        "unsafe ",
    ]
    .iter()
    .fold(target, |t, prefix| t.strip_prefix(prefix).unwrap_or(t));
    bare.starts_with("fn ")
}

/// Reads one file's allowances into the census.
fn judge(path: &str, text: &str, census: &mut Census) {
    for Allowance {
        inner,
        body,
        line,
        target,
    } in allowances(text)
    {
        let errors = &mut census.errors;
        if inner {
            errors.push(format!(
                "{path}:{line}: an inner attribute allows {LINT} for a whole module or the crate"
            ));
            continue;
        }
        // Only `clippy::pedantic` holds the lint; the others are refused when
        // named beside it.
        for group in [
            "clippy::all",
            "clippy::pedantic",
            "clippy::style",
            "warnings",
        ] {
            if body.contains(group) {
                errors.push(format!(
                    "{path}:{line}: `{body}` silences {LINT} through the group `{group}`"
                ));
            }
        }
        if !body.contains("reason = \"") {
            errors.push(format!(
                "{path}:{line}: an allowance of {LINT} with no reason"
            ));
        }
        if opens_impl_or_module(&target) {
            errors.push(format!(
                "{path}:{line}: an allowance of {LINT} on `{target}` opens the class for a whole impl or module"
            ));
            continue;
        }
        if is_item(&target) {
            census.items += 1;
        } else {
            census.statements += 1;
        }
    }
}

#[test]
fn every_allowance_is_an_outer_reasoned_allow_and_the_census_holds() {
    let mut files = Vec::new();
    rust_files(Path::new("src"), &mut files);
    files.sort();

    let mut census = Census::default();
    for file in &files {
        let text = fs::read_to_string(file).expect("a source file");
        judge(&file.to_string_lossy(), &text, &mut census);
    }

    let Census {
        items,
        statements,
        mut errors,
    } = census;
    if items != ITEM_ALLOWANCES {
        errors.push(format!(
            "allowances of {LINT} sitting on a whole item number {items}, the census says {ITEM_ALLOWANCES}"
        ));
    }
    if statements != STATEMENT_ALLOWANCES {
        errors.push(format!(
            "allowances of {LINT} sitting on a statement number {statements}, the census says {STATEMENT_ALLOWANCES}"
        ));
    }
    assert!(errors.is_empty(), "{}", errors.join("\n"));
}

/// The scanner reads every shape of allowance, and each refusal is reached by a
/// planted line: an inner allow, a multi-line `cfg_attr`, a group that holds the
/// lint, an allow with no reason, and one on a whole `impl` or module.
#[test]
fn the_scanner_reads_every_shape_of_allowance_1197() {
    let planted = "#![allow(clippy::cast_possible_truncation)]\n\
                   #[cfg_attr(x, allow(\n  clippy::cast_possible_truncation,\n  reason = \"r\"))]\n\
                   fn f() {}\n\
                   #![allow(clippy::pedantic)]\n";
    let found = allowances(planted);
    assert_eq!(found.len(), 3);
    assert!(found[0].inner && !found[0].body.contains("reason"));
    assert!(!found[1].inner);
    assert_eq!(found[1].target, "fn f() {}");
    assert!(found[2].inner);

    let refused = |text: &str, words: &str| {
        let mut census = Census::default();
        judge("planted.rs", text, &mut census);
        assert!(
            census.errors.iter().any(|e| e.contains(words)),
            "{text:?} refused with {words:?}: {:?}",
            census.errors
        );
    };
    refused(
        "#![allow(clippy::cast_possible_truncation, reason = \"r\")]\n",
        "an inner attribute",
    );
    refused(
        "#[allow(clippy::pedantic, reason = \"r\")]\nfn f() {}\n",
        "through the group `clippy::pedantic`",
    );
    refused(
        "#[allow(clippy::cast_possible_truncation)]\nfn f() {}\n",
        "with no reason",
    );
    for target in [
        "impl Foo {",
        "impl<T> Foo<T> {",
        "pub(crate) mod m {",
        "mod m {",
        "pub trait T {",
        "trait T {",
    ] {
        refused(
            &format!("#[allow(clippy::cast_possible_truncation, reason = \"r\")]\n{target}\n"),
            "opens the class for a whole impl or module",
        );
    }

    // Counted where they sit: a function of any qualifiers is an item, a `let`
    // a statement.
    let mut census = Census::default();
    judge(
        "planted.rs",
        "#[allow(clippy::cast_possible_truncation, reason = \"r\")]\npub(crate) unsafe fn f() {}\n\
         #[allow(clippy::cast_possible_truncation, reason = \"r\")]\npub const fn g() {}\n\
         #[allow(clippy::cast_possible_truncation, reason = \"r\")]\nlet x = y as u8;\n\
         #[allow(clippy::cast_possible_truncation, reason = \"r\")]\nlet hash_fn = |x: u64| x as u8;\n",
        &mut census,
    );
    assert!(census.errors.is_empty(), "{:?}", census.errors);
    assert_eq!((census.items, census.statements), (2, 2));
}
