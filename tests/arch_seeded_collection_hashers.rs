//! Every hashed map or set the library holds keys through the crate's
//! per-process hasher ([`SeededState`], through the aliases [`SeededHashMap`],
//! [`SeededHashSet`] and [`SeededIndexMap`]), seeded once per process from the
//! crate's randomness on every target it builds (#1166).
//!
//! The gate is the compiler's, not a scan of text. `clippy.toml` names the
//! standard hashed map and set and `indexmap`'s map and set under
//! `disallowed-types`; `src/lib.rs` denies the lint for the library
//! (`cfg_attr(not(test), ..)`: the unit tests' own collections are not the
//! library's), `Cargo.toml` allows it for every other target, and the Clippy
//! step of `ci.yml` runs `cargo clippy --all-targets --all-features -- -D
//! warnings`. So every use in the library of one of those types by name, a
//! binding with no written type (`let seen = HashSet::new()`), a turbofish, a
//! `use`, a field, a return and a parameter alike, fails the build, unless the
//! site carries `#[allow(clippy::disallowed_types, reason = "...")]` with one
//! of the reasons of [`REASONS`].
//!
//! This file holds what that rests on, and nothing the compiler holds: the
//! four names in `clippy.toml`, the lint's level in `src/lib.rs` and
//! `Cargo.toml`, the Clippy step's command, and the allowances themselves:
//! each one an outer `#[allow(clippy::disallowed_types, reason = "...")]` with
//! a reason of [`REASONS`] (the alias reason in `primitives/hash_state.rs`
//! alone), no inner `#![allow(..)]` of the lint, no `allow` of a group that
//! holds it (`clippy::all`, `clippy::style`, `warnings`), written plainly or
//! inside a `cfg_attr`, an allowance for a value derived within a call sitting
//! on the one statement that builds the collection and never on a whole item,
//! and their count per reason pinned in [`CENSUS`], so an allowance added
//! moves a figure here.
//!
//! What the lint cannot see: a collection a dependency builds or names under
//! its own alias over the standard hasher (no path in this crate names the
//! standard type), and a type that is not one of the four names (a hasher
//! state used through another collection). Neither is held here.
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

use std::fs;
use std::path::{Path, PathBuf};

/// The reasons an allowance may carry. The alias reason belongs to the alias
/// definitions alone (`primitives/hash_state.rs`).
// The three reasons of a value this crate makes count 0 since #1166's second
// fix-up; they are kept so a return names its reason here.
const OWN_TRANSACTION_ID: &str = "keyed by a transaction identifier this crate derives";
const OWN_NAME: &str = "keyed by a name this crate itself defines";
const OWN_CALL_VALUE: &str = "keyed by a value this crate derives within the call";
const CALLERS_MAP: &str = "a door taking its caller's map";
const PUBLIC_SHAPE: &str = "a public shape released on the standard hasher";
const ALIAS: &str = "the alias names the standard type with this crate's hasher";
const REASONS: &[&str] = &[
    OWN_TRANSACTION_ID,
    OWN_NAME,
    OWN_CALL_VALUE,
    CALLERS_MAP,
    PUBLIC_SHAPE,
    ALIAS,
];

/// The allowances under `src/`, counted by reason. A figure that moves is a
/// change a reviewer reads: a new allowance names its reason here.
const CENSUS: &[(&str, usize)] = &[
    (OWN_TRANSACTION_ID, 0),
    (OWN_NAME, 0),
    (OWN_CALL_VALUE, 0),
    (CALLERS_MAP, 21),
    (PUBLIC_SHAPE, 11),
    (ALIAS, 3),
];

const LINT: &str = "clippy::disallowed_types";
const LIB_LEVEL: &str = "#![cfg_attr(not(test), deny(clippy::disallowed_types))]";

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

/// One lint attribute in a text: whether it is inner (`#![`), its body with
/// whitespace collapsed, its line, and the line of code it sits on (the next
/// line that is no attribute, comment or blank).
struct Attribute {
    inner: bool,
    body: String,
    line: usize,
    target: String,
}

/// The line of code after an attribute's closing bracket: the next line that
/// is not blank, a comment or another attribute's own text.
fn target_line(after: &str) -> String {
    let mut depth = 0i32;
    for line in after.lines().skip(1) {
        let line = line.trim();
        let opens_attribute = line.starts_with("#[");
        if depth > 0 || opens_attribute {
            for c in line.chars() {
                match c {
                    '(' | '[' => depth += 1,
                    ')' | ']' => depth -= 1,
                    _ => {}
                }
            }
            continue;
        }
        if line.is_empty() || line.starts_with("//") {
            continue;
        }
        return line.to_string();
    }
    String::new()
}

/// Every `#[allow(..)]`, `#![allow(..)]`, `#[expect(..)]` and `#![expect(..)]`
/// of a text, each read to its closing bracket, and every `cfg_attr` that
/// carries one, read as the `allow` or `expect` it carries.
fn lint_attributes(text: &str) -> Vec<Attribute> {
    let mut out = Vec::new();
    for (open, inner) in [("#[", false), ("#![", true)] {
        let mut from = 0;
        while let Some(rel) = text[from..].find(open) {
            let at = from + rel;
            from = at + open.len();
            let rest = &text[from..];
            let conditional = rest.starts_with("cfg_attr(");
            if !(rest.starts_with("allow(") || rest.starts_with("expect(") || conditional) {
                continue;
            }
            let mut depth = 0i32;
            let mut end = rest.len();
            for (i, c) in rest.char_indices() {
                match c {
                    '(' | '[' => depth += 1,
                    ')' => depth -= 1,
                    ']' if depth == 0 => {
                        end = i;
                        break;
                    }
                    ']' => depth -= 1,
                    _ => {}
                }
            }
            let mut body = rest[..end].split_whitespace().collect::<Vec<_>>().join(" ");
            if conditional {
                // `cfg_attr(<condition>, allow(..))` is judged as its `allow(..)`.
                let carried = ["allow(", "expect("]
                    .iter()
                    .filter_map(|word| body.find(word))
                    .min();
                let Some(carried) = carried else { continue };
                body = body[carried..body.len() - 1].to_string();
            }
            out.push(Attribute {
                inner,
                body,
                line: text[..at].lines().count() + 1,
                target: target_line(&rest[end..]),
            });
        }
    }
    out
}

/// A walked path as the text this file compares: its components joined by `/`, whatever
/// separator the platform wrote (a Windows walk gives `src\primitives\hash_state.rs`). The
/// one normaliser of the file: `judge` reads every path through it, so no comparison below
/// depends on the separator of the host that walked the tree.
fn slashed(path: &str) -> String {
    path.replace('\\', "/")
}

/// The refusals for one file's text, and the reasons its allowances carry.
fn judge(path: &str, text: &str) -> (Vec<String>, Vec<String>) {
    let path = &slashed(path);
    let mut errors = Vec::new();
    let mut reasons = Vec::new();
    let mut seen_in_attributes = 0;
    for attribute in lint_attributes(text) {
        let Attribute {
            inner,
            body,
            line,
            target,
        } = attribute;
        for group in ["clippy::all", "clippy::style", "warnings"] {
            if body.contains(group) {
                errors.push(format!(
                    "{path}:{line}: `{body}` silences {LINT} with the group `{group}`"
                ));
            }
        }
        if !body.contains(LINT) {
            continue;
        }
        seen_in_attributes += 1;
        if inner {
            errors.push(format!(
                "{path}:{line}: an inner attribute allows {LINT} for a whole module"
            ));
            continue;
        }
        if !body.starts_with("allow(") {
            errors.push(format!(
                "{path}:{line}: {LINT} is answered by `allow` with a reason, not `{body}`"
            ));
            continue;
        }
        let reason = body
            .split("reason = \"")
            .nth(1)
            .and_then(|r| r.split('"').next());
        match reason {
            Some(r) if REASONS.contains(&r) => {
                if r == ALIAS && path != "src/primitives/hash_state.rs" {
                    errors.push(format!(
                        "{path}:{line}: the alias reason belongs to the alias definitions alone"
                    ));
                }
                if r == OWN_CALL_VALUE && !target.starts_with("let ") {
                    errors.push(format!(
                        "{path}:{line}: an allowance for a value derived within the call sits on the statement that builds the collection, not on `{target}`"
                    ));
                }
                reasons.push(r.to_string());
            }
            Some(r) => errors.push(format!(
                "{path}:{line}: the reason `{r}` is none of the listed reasons"
            )),
            None => errors.push(format!(
                "{path}:{line}: an allowance of {LINT} with no reason"
            )),
        }
    }
    let mentions = text.matches(LINT).count();
    let level = usize::from(path == "src/lib.rs" && text.contains(LIB_LEVEL));
    if mentions != seen_in_attributes + level {
        errors.push(format!(
            "{path}: {LINT} is named {mentions} times, {seen_in_attributes} of them in a lint attribute"
        ));
    }
    (errors, reasons)
}

#[test]
fn every_allowance_carries_a_listed_reason_and_the_census_holds() {
    let mut files = Vec::new();
    rust_files(Path::new("src"), &mut files);
    files.sort();
    let mut errors = Vec::new();
    let mut reasons = Vec::new();
    for file in &files {
        let text = fs::read_to_string(file).expect("a source file");
        let (e, r) = judge(&file.to_string_lossy(), &text);
        errors.extend(e);
        reasons.extend(r);
    }
    for (reason, want) in CENSUS {
        let got = reasons.iter().filter(|r| r == reason).count();
        if got != *want {
            errors.push(format!(
                "the reason `{reason}` is carried by {got} allowances, the census says {want}"
            ));
        }
    }
    assert_eq!(CENSUS.len(), REASONS.len(), "a reason without a census row");
    assert!(errors.is_empty(), "{}", errors.join("\n"));
}

#[test]
fn the_lint_names_the_four_collections_and_is_denied_in_the_library() {
    let clippy = fs::read_to_string("clippy.toml").expect("clippy.toml");
    let list = clippy
        .split("disallowed-types")
        .nth(1)
        .expect("clippy.toml carries disallowed-types");
    for path in [
        "std::collections::HashMap",
        "std::collections::HashSet",
        "indexmap::IndexMap",
        "indexmap::IndexSet",
    ] {
        assert!(
            list.contains(&format!("path = \"{path}\"")),
            "clippy.toml's disallowed-types does not name {path}"
        );
    }
    let lib = fs::read_to_string("src/lib.rs").expect("src/lib.rs");
    assert_eq!(
        lib.matches(LIB_LEVEL).count(),
        1,
        "src/lib.rs denies the lint once"
    );
    let manifest = fs::read_to_string("Cargo.toml").expect("Cargo.toml");
    let lints = manifest
        .split("[lints.clippy]")
        .nth(1)
        .expect("Cargo.toml carries [lints.clippy]");
    let lints = lints.split("\n[").next().unwrap_or(lints);
    assert!(
        lints.contains("disallowed_types = \"allow\""),
        "Cargo.toml allows the lint for the targets other than the library"
    );
    let ci = fs::read_to_string(".github/workflows/ci.yml").expect("ci.yml");
    let step = ci
        .split("- name: Clippy")
        .nth(1)
        .expect("ci.yml has a Clippy step");
    let step = step.split("\n      - name:").next().unwrap_or(step);
    assert!(
        step.contains("cargo clippy --all-targets --all-features -- -D warnings"),
        "the Clippy step runs the library under -D warnings"
    );
}

// Each refusal of the allowance rule on a planted text.
#[test]
fn the_allowance_rule_refuses_each_planted_escape() {
    let ok = "#[allow(clippy::disallowed_types, reason = \"keyed by a name this crate itself defines\")]\nstatic X: u8 = 0;";
    assert_eq!(
        judge("src/a.rs", ok).0,
        <[std::string::String; 0]>::default()
    );
    let multiline = "#[allow(\n    clippy::disallowed_types,\n    reason = \"a door taking its caller's map\"\n)]\nfn f() {}";
    assert_eq!(
        judge("src/a.rs", multiline).0,
        <[std::string::String; 0]>::default()
    );
    let statement = "fn f() {\n    #[allow(clippy::disallowed_types, reason = \"keyed by a value this crate derives within the call\")]\n    let mut spends = std::collections::HashMap::new();\n}";
    assert_eq!(
        judge("src/a.rs", statement).0,
        <[std::string::String; 0]>::default()
    );
    let conditional = "#[cfg_attr(all(), allow(clippy::disallowed_types, reason = \"a door taking its caller's map\"))]\nfn f() {}";
    assert_eq!(
        judge("src/a.rs", conditional).0,
        <[std::string::String; 0]>::default()
    );
    // the library's own level is a `cfg_attr` that carries no `allow`
    assert_eq!(
        judge("src/lib.rs", LIB_LEVEL).0,
        <[std::string::String; 0]>::default()
    );

    let planted: &[(&str, &str)] = &[
        (
            "#![allow(clippy::disallowed_types, reason = \"a door taking its caller's map\")]",
            "inner attribute",
        ),
        ("#[allow(clippy::disallowed_types)]\nfn f() {}", "no reason"),
        (
            "#[allow(clippy::disallowed_types, reason = \"because\")]\nfn f() {}",
            "none of the listed reasons",
        ),
        (
            "#[expect(clippy::disallowed_types, reason = \"a door taking its caller's map\")]\nfn f() {}",
            "not `expect",
        ),
        ("#[allow(clippy::style)]\nfn f() {}", "the group `clippy::style`"),
        ("#![allow(warnings)]", "the group `warnings`"),
        (
            "#[allow(clippy::disallowed_types, reason = \"the alias names the standard type with this crate's hasher\")]\ntype T = u8;",
            "alias reason belongs",
        ),
        ("// clippy::disallowed_types in a comment", "named 1 times, 0 of them"),
        (
            "#[cfg_attr(all(), allow(clippy::style))]\nfn f() {}",
            "the group `clippy::style`",
        ),
        (
            "#![cfg_attr(all(), allow(clippy::disallowed_types, reason = \"a door taking its caller's map\"))]",
            "inner attribute",
        ),
        (
            "#[cfg_attr(all(), allow(clippy::disallowed_types))]\nfn f() {}",
            "no reason",
        ),
        (
            "#[allow(clippy::disallowed_types, reason = \"keyed by a value this crate derives within the call\")]\nfn f() {}",
            "not on `fn f() {}`",
        ),
        (
            "#[allow(\n    clippy::disallowed_types,\n    reason = \"keyed by a value this crate derives within the call\"\n)]\n// a comment\n#[inline]\npub(crate) async fn f() {}",
            "not on `pub(crate) async fn f() {}`",
        ),
        (
            "#[allow(clippy::disallowed_types, reason = \"keyed by a value this crate derives within the call\")]\nuse std::collections::HashMap;",
            "not on `use std::collections::HashMap;`",
        ),
    ];
    for (text, words) in planted {
        let (errors, _) = judge("src/a.rs", text);
        assert!(
            errors.iter().any(|e| e.contains(words)),
            "the plant `{text}` was not refused with `{words}`: {errors:?}"
        );
    }
    // The alias reason is the alias file's.
    let alias = "#[allow(clippy::disallowed_types, reason = \"the alias names the standard type with this crate's hasher\")]\npub type T = u8;";
    assert_eq!(
        judge("src/primitives/hash_state.rs", alias).0,
        <[std::string::String; 0]>::default()
    );
}

/// The full matrix of 2026-12-02 (run 46968256619) walked `src` on Windows and handed `judge`
/// `src\primitives\hash_state.rs`, which no text with `/` ends with: the alias file's three
/// allowances were refused there alone. The path's text is the failing input, not the host.
#[test]
fn a_windows_walked_path_names_the_alias_file_and_the_crate_root_matrix_b13() {
    let alias = "#[allow(clippy::disallowed_types, reason = \"the alias names the standard type with this crate's hasher\")]\npub type T = u8;";
    for path in [
        "src/primitives/hash_state.rs",
        "src\\primitives\\hash_state.rs",
    ] {
        let (errors, reasons) = judge(path, alias);
        assert!(errors.is_empty(), "{path}: {errors:?}");
        assert_eq!(reasons, [ALIAS], "{path}");
    }
    // another file keeps the refusal under either separator
    for path in [
        "src/a/hash_state.rs.bak",
        "src\\b\\primitives_hash_state.rs",
        "src/c/primitives/hash_state.rs",
        "src\\c\\primitives\\hash_state.rs",
    ] {
        assert!(
            judge(path, alias)
                .0
                .iter()
                .any(|e| e.contains("alias reason belongs")),
            "{path}"
        );
    }
    // the crate root's level line is read as the crate root's under either separator
    let root = format!("{LIB_LEVEL}\n");
    for path in ["src/lib.rs", "src\\lib.rs"] {
        assert!(judge(path, &root).0.is_empty(), "{path}");
    }
    // and a file that only ends in `lib.rs` is not the crate root
    assert_ne!(
        judge("src/a/stdlib.rs", &root).0,
        <[std::string::String; 0]>::default()
    );
}
