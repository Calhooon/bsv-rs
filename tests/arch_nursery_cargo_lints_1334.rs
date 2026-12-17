//! The nursery and cargo lints of Clippy are taken lint by lint, never as a group (#1334).
//! `Cargo.toml`'s `[lints.clippy]` table binds every target (the library, its unit tests, the
//! integration tests, the benches, the examples and `build.rs`), and the Clippy step of `ci.yml`
//! runs with `-D warnings`, so a lint denied there fails the build at a new site in any target.
//!
//! This file holds what that rests on and nothing the compiler holds: the table names each
//! declined lint once at `"allow"` with its reason on the comment line above it, denies the
//! cargo lints but the one declined, names the Clippy toolchain its lints were read on and no
//! group of either kind; every lint `ADOPTED` names is denied there; and no source file lowers
//! a lint the table denies by name (`ADOPTED` and the cargo lints) or either group, by an
//! `allow(..)` or an `expect(..)`, plain or inside a `cfg_attr`, outer or inner, over one line
//! or several, but at a site `ALLOWED` names, by an `expect(..)` with its reason, which the
//! compiler reports once the lint no longer fires there. Read at the string level: an
//! attribute is read where it opens its line. The toolchain the table names is the stable the
//! gates' table names (`tools/gates/gates.toml`), so a new stable asks for the lints to be read
//! again on it.
//!
//! The lints rustc leaves off are taken the same way in `[lints.rust]` (#1336): every lint
//! `RUSTC_ADOPTED` names is denied there once, no group of rustc that holds one
//! (`RUSTC_GROUPS`) is named at any level, and no source lowers one or such a group, by its bare
//! name, under the same reading of attributes.
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

#[path = "support/lint_attributes.rs"]
mod lint_attributes;

use lint_attributes::{
    attributes, lint_table, names_path, reason_above, rows, rust_files, rustc_table,
};
use std::fs;
use std::path::{Path, PathBuf};

/// The lints declined, each allowed in the table with its reason above it.
const DECLINED: &[&str] = &[
    "missing_const_for_fn",
    "redundant_pub_crate",
    "suboptimal_flops",
    "option_if_let_else",
    "significant_drop_tightening",
    "multiple_crate_versions",
];

/// The cargo lints the table denies: the cargo group less `multiple_crate_versions`, declined.
const CARGO_DENIED: &[&str] = &[
    "cargo_common_metadata",
    "negative_feature_names",
    "redundant_feature_names",
    "wildcard_dependencies",
];

/// The nursery lints adopted so far, each denied in the table: a lint is added here in the
/// change that leaves it no site in any target.
const ADOPTED: &[&str] = &[
    "branches_sharing_code",
    "collection_is_never_read",
    "derive_partial_eq_without_eq",
    "doc_link_code",
    "equatable_if_let",
    "future_not_send",
    "iter_on_single_items",
    "iter_with_drain",
    "literal_string_with_formatting_args",
    "needless_collect",
    "needless_pass_by_ref_mut",
    "or_fun_call",
    "redundant_clone",
    "significant_drop_in_scrutinee",
    "single_option_map",
    "string_lit_as_bytes",
    "trait_duplication_in_bounds",
    "tuple_array_conversions",
    "unused_peekable",
    "useless_let_if_seq",
];

/// The lints rustc leaves off that `Cargo.toml`'s `[lints.rust]` denies by name (#1336), each
/// added here in the change that leaves it no site in any target.
const RUSTC_ADOPTED: &[&str] = &["let_underscore_drop"];

/// The groups of rustc that hold an adopted lint, never named by the table or a source: an
/// allowance of one lowers the lint as its own name does.
const RUSTC_GROUPS: &[&str] = &["let_underscore"];

/// The allowances of a lint the table denies that a source keeps, each a file and the lint as
/// its allowance names it (`clippy::<lint>`, or a rustc lint's bare name), written as an `expect`
/// with the reason beside it.
const ALLOWED: &[(&str, &str)] = &[
    // `MasterCertificate::create_keyring_for_verifier` takes its caller's map with any hasher;
    // its future is `Send` for a `Sync` hasher alone, and a `Sync` bound would retype a public
    // item. The two private helpers it calls take the same hasher.
    ("src/auth/certificates/master.rs", "clippy::future_not_send"),
    ("src/auth/certificates/master.rs", "clippy::future_not_send"),
    ("src/auth/certificates/master.rs", "clippy::future_not_send"),
];

/// The Clippy toolchain the table's lints were read on, named by a comment of the table. It
/// moves with that comment when the lints are read again on a later toolchain, and it is the
/// stable `tools/gates/gates.toml` names.
const TOOLCHAIN: &str = "1.100.1";

/// The groups the table never names: each lint of them is taken by name.
const GROUPS: &[&str] = &["nursery", "cargo"];

/// The refusals of the declined lints: each `"allow"` exactly once with a reason above it.
fn declined_refusals(table: &str) -> Vec<String> {
    let rows = rows(table);
    let mut errors = Vec::new();
    for lint in DECLINED {
        let found: Vec<_> = rows.iter().filter(|(_, key, _)| key == lint).collect();
        match found.as_slice() {
            [(line, _, level)] => {
                if level != "allow" {
                    errors.push(format!("{lint} is \"{level}\", not \"allow\""));
                }
                // The toolchain's comment is no lint's reason.
                match reason_above(table, *line) {
                    Some(words) if !words.contains("Clippy ") => {}
                    _ => errors.push(format!("{lint} has no reason on the line above it")),
                }
            }
            [] => errors.push(format!("{lint} is not in the table")),
            _ => errors.push(format!("{lint} is written {} times", found.len())),
        }
    }
    errors
}

/// The refusals of the denied lints: each cargo lint and each adopted lint `"deny"` exactly once.
fn denied_refusals(table: &str, adopted: &[&str]) -> Vec<String> {
    let rows = rows(table);
    let mut errors = Vec::new();
    for lint in CARGO_DENIED.iter().chain(adopted) {
        let levels: Vec<&str> = rows
            .iter()
            .filter(|(_, key, _)| key == lint)
            .map(|(_, _, level)| level.as_str())
            .collect();
        if levels != ["deny"] {
            errors.push(format!(
                "{lint} is {levels:?} in the table, not one \"deny\""
            ));
        }
        if DECLINED.contains(lint) {
            errors.push(format!("{lint} is both declined and denied"));
        }
    }
    errors
}

/// The refusals of `[lints.rust]`: each adopted rustc lint `"deny"` exactly once, and no group
/// that holds one named at any level.
fn rustc_refusals(table: &str, adopted: &[&str]) -> Vec<String> {
    let rows = rows(table);
    let mut errors = Vec::new();
    for lint in adopted {
        let levels: Vec<&str> = rows
            .iter()
            .filter(|(_, key, _)| key == lint)
            .map(|(_, _, level)| level.as_str())
            .collect();
        if levels != ["deny"] {
            errors.push(format!(
                "{lint} is {levels:?} in [lints.rust], not one \"deny\""
            ));
        }
    }
    for (_, key, level) in &rows {
        if RUSTC_GROUPS.contains(&key.as_str()) {
            errors.push(format!("the group {key} is named, at \"{level}\""));
        }
    }
    errors
}

/// The refusals of the table's form: no key written twice, no group, the toolchain named once.
fn form_refusals(table: &str, toolchain: &str) -> Vec<String> {
    let rows = rows(table);
    let mut errors = Vec::new();
    for (i, (_, key, _)) in rows.iter().enumerate() {
        if rows[..i].iter().any(|(_, earlier, _)| earlier == key) {
            errors.push(format!("{key} is written twice"));
        }
        if GROUPS.contains(&key.as_str()) {
            errors.push(format!("the group {key} is named"));
        }
    }
    let named = format!("Clippy {toolchain}");
    let comments = table
        .lines()
        .filter(|line| line.trim().starts_with('#') && line.contains(&named))
        .count();
    if comments != 1 {
        errors.push(format!(
            "{comments} comment lines name {named}, the toolchain the lints were read on"
        ));
    }
    errors
}

/// The groups no source names: Clippy's by their path, rustc's by their bare name.
fn group_paths() -> Vec<String> {
    GROUPS
        .iter()
        .map(|group| format!("clippy::{group}"))
        .chain(RUSTC_GROUPS.iter().map(|group| (*group).to_string()))
        .collect()
}

/// The lints the tables deny by name that a source may not lower, each as an allowance names
/// it: the cargo lints and the adopted Clippy lints by their path, the adopted rustc lints by
/// their bare name.
fn held(adopted: &[&str], rustc_adopted: &[&str]) -> Vec<String> {
    CARGO_DENIED
        .iter()
        .chain(adopted)
        .map(|lint| format!("clippy::{lint}"))
        .chain(rustc_adopted.iter().map(|lint| (*lint).to_string()))
        .collect()
}

/// Whether a lowering is an allowance the list accepts: one held lint named, no group, an
/// `expect` and never an `allow` (an `allow` outlives the site it was written for unseen), a
/// reason written, and the file and the lint a row of `allowed`.
fn accepted(shown: &str, body: &str, lints: &[String], allowed: &[(&str, &str)]) -> bool {
    lints.len() == 1
        && !group_paths().iter().any(|group| names_path(body, group))
        && body.contains("expect(")
        && !body.contains("allow(")
        && body.contains("reason =")
        && allowed.contains(&(shown, lints[0].as_str()))
}

/// The stable toolchain the gates' table names, from its `stable = "..."` line.
fn gates_stable(gates: &str) -> Option<&str> {
    gates
        .lines()
        .find_map(|line| line.trim().strip_prefix("stable = "))
        .map(|value| value.trim().trim_matches('"'))
}

/// The allowances in a text that lower a held lint or a group: an `allow(` or `expect(` naming
/// one, with its line and the held lints it names.
fn lowerings(text: &str, held: &[String]) -> Vec<(usize, String, Vec<String>)> {
    attributes(text)
        .into_iter()
        .filter(|(_, body)| body.contains("allow(") || body.contains("expect("))
        .filter_map(|(line, body)| {
            let lints: Vec<String> = held
                .iter()
                .filter(|lint| names_path(&body, lint))
                .cloned()
                .collect();
            let group = group_paths().iter().any(|group| names_path(&body, group));
            (group || !lints.is_empty()).then_some((line, body, lints))
        })
        .collect()
}

#[test]
fn the_declined_nursery_and_cargo_lints_are_allowed_once_with_a_reason_1334() {
    let manifest = fs::read_to_string("Cargo.toml").expect("Cargo.toml");
    let errors = declined_refusals(lint_table(&manifest));
    assert!(
        errors.is_empty(),
        "the lint table declines each lint once, with its reason:\n{}",
        errors.join("\n")
    );
}

#[test]
fn the_cargo_lints_and_every_adopted_lint_are_denied_by_name_1334() {
    let manifest = fs::read_to_string("Cargo.toml").expect("Cargo.toml");
    let errors = denied_refusals(lint_table(&manifest), ADOPTED);
    assert!(
        errors.is_empty(),
        "the lint table denies the cargo lints and every adopted lint by name:\n{}",
        errors.join("\n")
    );
}

#[test]
fn the_lint_table_names_its_toolchain_and_no_group_1334() {
    let manifest = fs::read_to_string("Cargo.toml").expect("Cargo.toml");
    let errors = form_refusals(lint_table(&manifest), TOOLCHAIN);
    assert!(
        errors.is_empty(),
        "the lint table names its toolchain once, no group and no key twice:\n{}",
        errors.join("\n")
    );
}

#[test]
fn the_adopted_rustc_lints_are_denied_by_name_1336() {
    let manifest = fs::read_to_string("Cargo.toml").expect("Cargo.toml");
    let errors = rustc_refusals(rustc_table(&manifest), RUSTC_ADOPTED);
    assert!(
        errors.is_empty(),
        "[lints.rust] denies every adopted rustc lint by name and names no group of one:\n{}",
        errors.join("\n")
    );
}

#[test]
fn the_toolchain_the_table_names_is_the_gates_stable_1334() {
    let gates = fs::read_to_string("tools/gates/gates.toml").expect("tools/gates/gates.toml");
    let stable = gates_stable(&gates).expect("tools/gates/gates.toml names CI's stable");
    assert_eq!(
        stable, TOOLCHAIN,
        "CI's stable moved: read the nursery and cargo lints again on it, then move TOOLCHAIN \
         and the table's comment"
    );
}

#[test]
fn no_source_lowers_a_lint_the_table_denies_by_name_1334() {
    let mut files = Vec::new();
    for dir in ["src", "tests", "benches", "examples"] {
        rust_files(Path::new(dir), &mut files);
    }
    files.push(PathBuf::from("build.rs"));
    files.sort();
    for floor in ["src/lib.rs", "tests/arch_nursery_cargo_lints_1334.rs"] {
        assert!(
            files.iter().any(|path| path == Path::new(floor)),
            "the walk reads the tree's sources, {floor} among them"
        );
    }
    let held = held(ADOPTED, RUSTC_ADOPTED);
    let mut errors = Vec::new();
    let mut allowed: Vec<(String, String)> = Vec::new();
    for path in &files {
        let text = fs::read_to_string(path).expect("a source file");
        let shown = path.display().to_string().replace('\\', "/");
        for (line, body, lints) in lowerings(&text, &held) {
            if accepted(&shown, &body, &lints, ALLOWED) {
                allowed.push((shown.clone(), lints[0].clone()));
            } else {
                errors.push(format!("{shown}:{line}: {body}"));
            }
        }
    }
    assert!(
        errors.is_empty(),
        "an allowance lowers a lint the table of Cargo.toml denies by name (#1334):\n{}",
        errors.join("\n")
    );
    allowed.sort();
    let mut expected: Vec<(String, String)> = ALLOWED
        .iter()
        .map(|(path, lint)| ((*path).to_string(), (*lint).to_string()))
        .collect();
    expected.sort();
    assert_eq!(
        allowed, expected,
        "the allowances of a denied lint are the sites ALLOWED names, each with its reason"
    );
}

/// The table as this change writes it, for the plants below.
const GOOD: &str = "\nunwrap_used = \"deny\"\n# read on Clippy 1.100.1\n\
# a\nmissing_const_for_fn = \"allow\"\n# b\nredundant_pub_crate = \"allow\"\n\
# c\nsuboptimal_flops = \"allow\"\n# d\noption_if_let_else = \"allow\"\n\
# e\nsignificant_drop_tightening = \"allow\"\n# f\nmultiple_crate_versions = \"allow\"\n\
cargo_common_metadata = \"deny\"\nnegative_feature_names = \"deny\"\n\
redundant_feature_names = \"deny\"\nwildcard_dependencies = \"deny\"\n";

#[test]
fn the_table_reader_refuses_each_planted_fault_1334() {
    assert_eq!(declined_refusals(GOOD), [] as [std::string::String; 0]);
    assert_eq!(denied_refusals(GOOD, &[]), [] as [std::string::String; 0]);
    assert_eq!(
        form_refusals(GOOD, "1.100.1"),
        [] as [std::string::String; 0]
    );

    let no_reason = GOOD.replace("# c\n", "");
    assert_eq!(
        declined_refusals(&no_reason),
        ["suboptimal_flops has no reason on the line above it"]
    );
    let empty_reason = GOOD.replace("# c\n", "#\n");
    assert_eq!(declined_refusals(&empty_reason).len(), 1);
    let warned = GOOD.replace(
        "option_if_let_else = \"allow\"",
        "option_if_let_else = \"warn\"",
    );
    assert_eq!(declined_refusals(&warned).len(), 1);
    let missing = GOOD.replace("# f\nmultiple_crate_versions = \"allow\"\n", "");
    assert_eq!(
        declined_refusals(&missing),
        ["multiple_crate_versions is not in the table"]
    );
    let twice = format!("{GOOD}# g\nmissing_const_for_fn = \"allow\"\n");
    assert_eq!(declined_refusals(&twice).len(), 1);
    assert_eq!(form_refusals(&twice, "1.100.1").len(), 1);

    let cargo_warned = GOOD.replace(
        "wildcard_dependencies = \"deny\"",
        "wildcard_dependencies = \"warn\"",
    );
    assert_eq!(denied_refusals(&cargo_warned, &[]).len(), 1);
    let table_form = GOOD.replace(
        "negative_feature_names = \"deny\"",
        "negative_feature_names = { level = \"deny\", priority = 1 }",
    );
    assert_eq!(
        denied_refusals(&table_form, &[]),
        [] as [std::string::String; 0]
    );
    assert_eq!(
        denied_refusals(GOOD, &["use_self"]),
        ["use_self is [] in the table, not one \"deny\""]
    );
    let adopted_allowed = format!("{GOOD}use_self = \"allow\"\n");
    assert_eq!(denied_refusals(&adopted_allowed, &["use_self"]).len(), 1);
    assert_eq!(
        denied_refusals(&format!("{GOOD}use_self = \"deny\"\n"), &["use_self"]),
        [] as [std::string::String; 0]
    );
    assert_eq!(
        denied_refusals(GOOD, &["suboptimal_flops"]).len(),
        2,
        "a declined lint adopted is refused twice: its level and the overlap"
    );

    let group = format!("{GOOD}nursery = \"deny\"\n");
    assert_eq!(
        form_refusals(&group, "1.100.1"),
        ["the group nursery is named"]
    );
    let cargo_group = format!("{GOOD}cargo = {{ level = \"deny\", priority = -1 }}\n");
    assert_eq!(form_refusals(&cargo_group, "1.100.1").len(), 1);
    assert_eq!(form_refusals(GOOD, "1.101.0").len(), 1, "another toolchain");
    let no_toolchain = GOOD.replace("# read on Clippy 1.100.1\n", "");
    assert_eq!(form_refusals(&no_toolchain, "1.100.1").len(), 1);
    let toolchain_as_reason = GOOD.replace("# a\n", "");
    assert_eq!(
        declined_refusals(&toolchain_as_reason),
        ["missing_const_for_fn has no reason on the line above it"]
    );

    assert_eq!(
        gates_stable("[toolchains]\n# the stable\nstable = \"1.100.1\"\n"),
        Some("1.100.1")
    );
    assert_eq!(gates_stable("[toolchains]\n"), None);
}

/// `[lints.rust]` as this change writes it, for the plants below.
const RUSTC_GOOD: &str = "\nunsafe_code = \"forbid\"\n# a\nlet_underscore_drop = \"deny\"\n\
missing_docs = \"deny\"\n";

#[test]
fn the_rustc_table_reader_refuses_each_planted_fault_1336() {
    let adopted = &["let_underscore_drop"];
    assert_eq!(
        rustc_refusals(RUSTC_GOOD, adopted),
        [] as [std::string::String; 0]
    );
    let manifest = format!("[lints.rust]{RUSTC_GOOD}\n[lints.clippy]\nunwrap_used = \"deny\"\n");
    assert_eq!(
        rustc_table(&manifest),
        RUSTC_GOOD,
        "the table ends at the next"
    );

    let missing = RUSTC_GOOD.replace("let_underscore_drop = \"deny\"\n", "");
    assert_eq!(
        rustc_refusals(&missing, adopted),
        ["let_underscore_drop is [] in [lints.rust], not one \"deny\""]
    );
    let commented = RUSTC_GOOD.replace("let_underscore_drop", "# let_underscore_drop");
    assert_eq!(rustc_refusals(&commented, adopted).len(), 1);
    for level in ["warn", "allow", "forbid"] {
        let other = RUSTC_GOOD.replace("\"deny\"\nmissing", &format!("\"{level}\"\nmissing"));
        assert_eq!(rustc_refusals(&other, adopted).len(), 1, "{level}");
    }
    let lowered = RUSTC_GOOD.replace(
        "let_underscore_drop = \"deny\"",
        "let_underscore_drop = { level = \"warn\", priority = 1 }",
    );
    assert_eq!(rustc_refusals(&lowered, adopted).len(), 1);
    let twice = format!("{RUSTC_GOOD}let_underscore_drop = \"deny\"\n");
    assert_eq!(rustc_refusals(&twice, adopted).len(), 1);
    let group = format!("{RUSTC_GOOD}let_underscore = {{ level = \"allow\", priority = 1 }}\n");
    assert_eq!(
        rustc_refusals(&group, adopted),
        ["the group let_underscore is named, at \"allow\""]
    );
}

#[test]
fn the_scanner_finds_each_form_of_a_lowering_1334() {
    let held = held(&["use_self"], &["let_underscore_drop"]);
    let refused = [
        "#[allow(clippy::use_self)]\nfn f() {}",
        "#![allow(clippy::wildcard_dependencies)]",
        "#[expect(clippy::cargo_common_metadata)]\nfn f() {}",
        "#[cfg_attr(all(), allow(clippy::use_self))]\nfn f() {}",
        "#![allow(clippy::nursery)]",
        "#[allow(clippy::cargo)]\nfn f() {}",
        "#[allow(\n    clippy::use_self,\n    reason = \"a name\"\n)]\nfn f() {}",
        "fn f() {\n    #[allow(clippy::use_self)]\n    let x = 1;\n}",
        "fn f() {\n    #[allow(let_underscore_drop)]\n    let _ = String::new();\n}",
        "#![allow(let_underscore_drop)]",
        "#[expect(let_underscore_drop)]\nfn f() {}",
        "#[cfg_attr(test, allow(let_underscore_drop))]\nfn f() {}",
        "#![allow(unused, let_underscore_drop)]",
        "#![allow(let_underscore)]",
        "#[allow(\n    unused,\n    let_underscore,\n)]\nfn f() {}",
    ];
    for text in refused {
        assert_eq!(
            lowerings(text, &held).len(),
            1,
            "a lowering not found in {text:?}"
        );
    }
    let passed = [
        "// #[allow(clippy::use_self)]\nfn f() {}",
        "#[allow(clippy::use_self_other)]\nfn f() {}",
        "#[allow(clippy::missing_const_for_fn)]\nfn f() {}",
        "#[allow(clippy::cargo_other)]\nfn f() {}",
        "#![deny(clippy::use_self)]",
        "// #[allow(let_underscore_drop)]\nfn f() {}",
        "#[allow(let_underscore_lock)]\nfn f() {}",
        "#[allow(clippy::let_underscore_future)]\nfn f() {}",
        "#[allow(clippy::let_underscore_drop)]\nfn f() {}",
        "#![deny(let_underscore_drop)]",
        "#![allow(warnings)]",
    ];
    for text in passed {
        assert!(
            lowerings(text, &held).is_empty(),
            "a lowering read in {text:?}"
        );
    }
}

#[test]
fn an_allowance_is_accepted_only_with_one_lint_a_reason_and_its_row_1334() {
    let allowed = [("src/x.rs", "clippy::use_self")];
    let one = ["clippy::use_self".to_string()];
    let with_reason = "#[expect(clippy::use_self, reason = \"a reason\")]";
    assert!(accepted("src/x.rs", with_reason, &one, &allowed));
    let no_reason = "#[expect(clippy::use_self)]";
    assert!(
        !accepted("src/x.rs", no_reason, &one, &allowed),
        "a missing reason"
    );
    assert!(
        !accepted("src/y.rs", with_reason, &one, &allowed),
        "a file the list does not name"
    );
    let two = [
        "clippy::use_self".to_string(),
        "clippy::cargo_common_metadata".to_string(),
    ];
    let second = "#[expect(clippy::use_self, clippy::cargo_common_metadata, reason = \"r\")]";
    assert!(
        !accepted("src/x.rs", second, &two, &allowed),
        "a second lint allowed beside the listed one"
    );
    let allowed_form = "#[allow(clippy::use_self, reason = \"a reason\")]";
    assert!(
        !accepted("src/x.rs", allowed_form, &one, &allowed),
        "an allow in place of an expect"
    );
    let gated_allow = "#[cfg_attr(all(), allow(clippy::use_self, reason = \"a reason\"))]";
    assert!(
        !accepted("src/x.rs", gated_allow, &one, &allowed),
        "an allow under a cfg_attr in place of an expect"
    );
    let gated_expect = "#[cfg_attr(all(), expect(clippy::use_self, reason = \"a reason\"))]";
    assert!(accepted("src/x.rs", gated_expect, &one, &allowed));
    let grouped = "#[expect(clippy::use_self, clippy::nursery, reason = \"a reason\")]";
    assert!(
        !accepted("src/x.rs", grouped, &one, &allowed),
        "a group named"
    );
}
