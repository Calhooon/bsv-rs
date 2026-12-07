//! The `semver` check's allowance (#1361). The check's tool, cargo-semver-checks, reads its lint
//! configuration from the manifest's `[package.metadata.cargo-semver-checks.lints]` table, and
//! the manifest allows two of its lints in a patch: `function_must_use_added` and
//! `inherent_method_must_use_added`, the lints that rate an added `#[must_use]` as a minor
//! change. An added `#[must_use]` changes no byte, answer or signature; a build that drops such
//! a result is told so by the `unused_must_use` warning.
//!
//! This file holds the table to exactly those two entries at the `allow` level, so the
//! allowance cannot grow unseen: a third entry, another level, another lint (one the tool rates
//! as a break, `function_missing` among them) or a second place the tool reads its
//! configuration from (another table naming the tool, a dotted key, the workspace's table or
//! `[lints] workspace = true`) fails here. Read at the string level, line by line; a line
//! comment is not an entry.
#![allow(clippy::expect_used, clippy::panic)] // Manifest reads are test assertions.

use std::fs;

/// The one table the tool's configuration is written in.
const TABLE: &str = "[package.metadata.cargo-semver-checks.lints]";

/// The entries the table holds, in order: the tool's two lints for an added `#[must_use]`
/// (each rated a minor change by cargo-semver-checks 0.51.0), allowed in a patch.
const ALLOWED: &[&str] = &[
    "function_must_use_added = \"allow\"",
    "inherent_method_must_use_added = \"allow\"",
];

/// A line with its line comment cut and its ends trimmed; a `#` inside a quoted text is kept.
fn code_of(line: &str) -> &str {
    let mut quoted = false;
    for (i, c) in line.char_indices() {
        match c {
            '"' => quoted = !quoted,
            '#' if !quoted => return line[..i].trim(),
            _ => {}
        }
    }
    line.trim()
}

/// Every refusal of a manifest's text: empty when the allowance is exactly the two entries.
fn refusals(manifest: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut headers = 0;
    let mut in_table = false;
    let mut in_lints = false;
    let mut entries = Vec::new();
    for (n, line) in manifest.lines().enumerate() {
        let code = code_of(line);
        let at = n + 1;
        if code.starts_with('[') {
            in_table = code == TABLE;
            in_lints = code == "[lints]";
            if in_table {
                headers += 1;
            } else if code.contains("cargo-semver-checks") {
                out.push(format!(
                    "line {at}: a table other than `{TABLE}` names the tool: `{code}`"
                ));
            }
            if code.starts_with("[workspace") {
                out.push(format!(
                    "line {at}: a workspace table, whose configuration the tool can read: `{code}`"
                ));
            }
            continue;
        }
        if code.is_empty() {
            continue;
        }
        if in_table {
            entries.push((at, code.to_string()));
        } else if code.contains("cargo-semver-checks") {
            out.push(format!(
                "line {at}: a key outside `{TABLE}` names the tool: `{code}`"
            ));
        } else if in_lints && code.replace(' ', "").starts_with("workspace=") {
            out.push(format!(
                "line {at}: `[lints]` opts into the workspace's lints: `{code}`"
            ));
        }
    }
    if headers != 1 {
        out.push(format!(
            "`{TABLE}` is written {headers} times, where it is written once"
        ));
    }
    let held: Vec<&str> = entries.iter().map(|(_, e)| e.as_str()).collect();
    if held != ALLOWED {
        for (at, entry) in &entries {
            if !ALLOWED.contains(&entry.as_str()) {
                out.push(format!(
                    "line {at}: an entry the allowance does not hold: `{entry}`"
                ));
            }
        }
        out.push(format!(
            "the table holds {held:?}, where it holds exactly {ALLOWED:?}"
        ));
    }
    out
}

#[test]
fn the_semver_allowance_is_exactly_the_two_must_use_lints_1361() {
    let manifest = fs::read_to_string("Cargo.toml").expect("the manifest");
    let found = refusals(&manifest);
    assert!(
        found.is_empty(),
        "the semver check's allowance:\n{}",
        found.join("\n")
    );
}

/// The manifest's own table, as a base the plants below edit.
fn base() -> String {
    format!(
        "[package]\nname = \"x\"\n\n# why\n{TABLE}\n# a\n{}\n# b\n{}\n\n[dependencies]\n",
        ALLOWED[0], ALLOWED[1]
    )
}

#[test]
fn the_checker_refuses_each_way_the_allowance_could_grow_1361() {
    assert!(
        refusals(&base()).is_empty(),
        "the base reads clean: {:?}",
        refusals(&base())
    );
    let plants: &[(&str, String)] = &[
        (
            "a third entry",
            base().replace("# b\n", "struct_must_use_added = \"allow\"\n# b\n"),
        ),
        (
            "a lint the tool rates as a break",
            base().replace("# b\n", "function_missing = \"allow\"\n# b\n"),
        ),
        (
            "one of the two removed",
            base().replace(&format!("{}\n", ALLOWED[1]), ""),
        ),
        (
            "another level",
            base().replace(ALLOWED[0], "function_must_use_added = \"warn\""),
        ),
        (
            "another required update",
            base().replace(
                ALLOWED[0],
                "function_must_use_added = { required-update = \"minor\" }",
            ),
        ),
        (
            "the order moved",
            base()
                .replace(ALLOWED[0], "@")
                .replace(ALLOWED[1], ALLOWED[0])
                .replace('@', ALLOWED[1]),
        ),
        (
            "the table written twice",
            format!("{}{TABLE}\nfunction_missing = \"allow\"\n", base()),
        ),
        ("no table", base().replace(&format!("{TABLE}\n"), "")),
        (
            "another table naming the tool",
            format!(
                "{}[package.metadata.cargo-semver-checks]\nlints = {{}}\n",
                base()
            ),
        ),
        (
            "a dotted key",
            format!(
                "{}[package.metadata]\ncargo-semver-checks.lints.function_missing = \"allow\"\n",
                base()
            ),
        ),
        (
            "the workspace's table",
            format!(
                "{}[workspace.metadata.cargo-semver-checks.lints]\nfunction_missing = \"allow\"\n",
                base()
            ),
        ),
        (
            "[lints] workspace = true",
            format!("{}[lints]\nworkspace = true\n", base()),
        ),
    ];
    for (what, text) in plants {
        assert!(!refusals(text).is_empty(), "{what} reads clean:\n{text}");
    }
    // A comment is not an entry: one naming another lint changes nothing.
    let commented = base().replace("# b\n", "# function_missing = \"allow\"\n");
    assert!(
        refusals(&commented).is_empty(),
        "a comment read as an entry: {:?}",
        refusals(&commented)
    );
}
