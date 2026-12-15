//! Every integration test, bench and example builds under every feature slice
//! a workflow names, or carries the gate that skips it there.
//!
//! A test file is gated by a `#![cfg(...)]` at its head, a bench or an example
//! by its `required-features` in `Cargo.toml`. Three test files once named
//! the crate's `script` or `transaction` module with no gate (and some eighty
//! more beside them): they did not compile under a slice the crate ships
//! (`--no-default-features --features compat`, or the default features), and
//! no check saw it, since ci.yml's Clippy step lints the library alone under
//! each slice. Two machines hold the class:
//!
//! - this test, on every pull request: a file that names a feature-gated
//!   module of the crate (`bsv_rs::<module>`, a grouped `use bsv_rs::{..}`
//!   included) is gated, at its head or on the item around the name, by a
//!   feature that turns that module on (`Cargo.toml`'s `[features]` read for
//!   what a feature turns on). A lexical guard: it reads the top-level files of
//!   `tests/`, `benches/` and `examples/` (not a support module a test
//!   includes), and an error variant or a function behind a feature named
//!   through a path that is not a gated module is not seen;
//! - the step `Build every test, bench and example under each feature and each
//!   Clippy slice` of `features.yml`, on dispatch and before every tag: every
//!   target built under each feature alone, under each slice of ci.yml's
//!   Clippy step and under each module feature that does not turn `auth` on
//!   beside `http`, under the workflow's `-Dwarnings`. This test holds that its
//!   slices are the Clippy step's, and that it builds those module pairs.
//!
//! A third holds the module pairs with `http`: `overlay` with `http` and
//! without `auth` once failed to build while every feature alone built, and no
//! slice held the pair. This test holds that ci.yml's Clippy step lints
//! `<module>,http` for each module feature that turns `overlay` on and not
//! `auth`, and that the features workflow builds `<module>,http` for each
//! module feature that does not turn `auth` on (both lists read from
//! `Cargo.toml`'s `[features]` and `src/lib.rs`), so a pair taken out of
//! either workflow fails here.
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

mod arch_support;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use arch_support::{read, scan_tokens_with_attributes, Token};

type Features = BTreeMap<String, Vec<String>>;

/// `Cargo.toml`'s `[features]`: each feature and the features it turns on
/// (`dep:` and `crate/feature` entries left out).
fn features(manifest: &str) -> Features {
    let section = manifest
        .split("\n[features]\n")
        .nth(1)
        .expect("a [features] section");
    let section = section.split("\n[").next().unwrap_or(section);
    let mut out = Features::new();
    for line in section.lines() {
        let Some((name, list)) = line.split_once(" = [") else {
            continue;
        };
        let on = list
            .split('"')
            .skip(1)
            .step_by(2)
            .filter(|f| !f.starts_with("dep:") && !f.contains('/'))
            .map(str::to_string)
            .collect();
        out.insert(name.trim().to_string(), on);
    }
    out
}

/// The features a set of features turns on, itself included.
fn closure(features: &Features, set: &BTreeSet<String>) -> BTreeSet<String> {
    let mut out = set.clone();
    let mut todo: Vec<String> = set.iter().cloned().collect();
    while let Some(f) = todo.pop() {
        for g in features.get(&f).into_iter().flatten() {
            if out.insert(g.clone()) {
                todo.push(g.clone());
            }
        }
    }
    out
}

/// The crate's modules behind a feature of their own name (`src/lib.rs`).
fn gated_modules(lib: &str) -> BTreeSet<String> {
    let lines: Vec<&str> = lib.lines().collect();
    lines
        .windows(2)
        .filter_map(|w| {
            let feature = w[0]
                .strip_prefix("#[cfg(feature = \"")?
                .strip_suffix("\")]")?;
            let module = w[1].strip_prefix("pub mod ")?.strip_suffix(';')?;
            (feature == module).then(|| module.to_string())
        })
        .collect()
}

/// The index past the group that opens at `open`.
fn after_group(tokens: &[Token<'_>], open: usize) -> usize {
    let mut depth = 0usize;
    for (i, t) in tokens.iter().enumerate().skip(open) {
        match t.text {
            "(" | "[" | "{" => depth += 1,
            ")" | "]" | "}" => {
                depth -= 1;
                if depth == 0 {
                    return i + 1;
                }
            }
            _ => {}
        }
    }
    tokens.len()
}

/// The features a cfg predicate holds on every build it admits.
fn guaranteed(tokens: &[Token<'_>], features: &Features) -> BTreeSet<String> {
    let Some(head) = tokens.first() else {
        return BTreeSet::new();
    };
    if head.text == "feature" && tokens.get(1).is_some_and(|t| t.text == "=") {
        let value = tokens.get(2).map_or("", |t| t.text.trim_matches('"'));
        return BTreeSet::from([value.to_string()]);
    }
    if !matches!(head.text, "all" | "any") || tokens.get(1).is_none_or(|t| t.text != "(") {
        return BTreeSet::new();
    }
    let end = after_group(tokens, 1) - 1;
    let mut parts = Vec::new();
    let (mut i, mut from) = (2, 2);
    while i < end {
        match tokens[i].text {
            "(" | "[" | "{" => i = after_group(tokens, i),
            "," => {
                parts.push(closure(features, &guaranteed(&tokens[from..i], features)));
                i += 1;
                from = i;
            }
            _ => i += 1,
        }
    }
    if from < end {
        parts.push(closure(features, &guaranteed(&tokens[from..end], features)));
    }
    if head.text == "all" {
        parts.into_iter().flatten().collect()
    } else {
        let mut parts = parts.into_iter();
        let first = parts.next().unwrap_or_default();
        parts.fold(first, |acc, p| acc.intersection(&p).cloned().collect())
    }
}

/// Each gated module a file names, with its line and the features the file's
/// head gate and the items around the name guarantee there.
fn names(
    text: &str,
    modules: &BTreeSet<String>,
    features: &Features,
) -> Vec<(usize, String, BTreeSet<String>)> {
    let tokens = scan_tokens_with_attributes(text);
    // (end of the span, the features it guarantees)
    let mut spans: Vec<(usize, BTreeSet<String>)> = Vec::new();
    let mut file_gate = BTreeSet::new();
    let mut at_head = true;
    let mut out = Vec::new();
    let mut i = 0;
    while i < tokens.len() {
        spans.retain(|(end, _)| *end > i);
        if tokens[i].text == "#" {
            let inner = tokens.get(i + 1).is_some_and(|t| t.text == "!");
            let bracket = i + 1 + usize::from(inner);
            if tokens.get(bracket).is_some_and(|t| t.text == "[") {
                let end = after_group(&tokens, bracket);
                let attr = &tokens[bracket + 1..end - 1];
                let cfg = attr.first().is_some_and(|t| t.text == "cfg")
                    && attr.get(1).is_some_and(|t| t.text == "(");
                if cfg {
                    let held = guaranteed(&attr[2..attr.len() - 1], features);
                    if inner && at_head {
                        file_gate.extend(held);
                    } else if !inner {
                        // The item the attribute stands on: to its `;` or
                        // to the end of its first braced group.
                        let mut j = end;
                        while j < tokens.len() && !matches!(tokens[j].text, ";" | "{") {
                            j = if matches!(tokens[j].text, "(" | "[") {
                                after_group(&tokens, j)
                            } else {
                                j + 1
                            };
                        }
                        let span_end = if tokens.get(j).is_some_and(|t| t.text == "{") {
                            after_group(&tokens, j)
                        } else {
                            j + 1
                        };
                        spans.push((span_end, held));
                    }
                }
                i = end;
                continue;
            }
        }
        at_head = false;
        let path = tokens[i].text == "bsv_rs" && tokens.get(i + 1).is_some_and(|t| t.text == "::");
        if path {
            let held: BTreeSet<String> = file_gate
                .iter()
                .chain(spans.iter().flat_map(|(_, s)| s))
                .cloned()
                .collect();
            let mut named = Vec::new();
            match tokens.get(i + 2) {
                Some(t) if t.text == "{" => {
                    let end = after_group(&tokens, i + 2);
                    let mut start = true;
                    let mut j = i + 3;
                    while j + 1 < end {
                        match tokens[j].text {
                            "(" | "[" | "{" => {
                                j = after_group(&tokens, j);
                                start = false;
                                continue;
                            }
                            "," => start = true,
                            text if start => {
                                named.push(text.to_string());
                                start = false;
                            }
                            _ => {}
                        }
                        j += 1;
                    }
                }
                Some(t) => named.push(t.text.to_string()),
                None => {}
            }
            for m in named.into_iter().filter(|m| modules.contains(m)) {
                out.push((tokens[i].line, m, held.clone()));
            }
        }
        i += 1;
    }
    out
}

/// `required-features` of each `[[bench]]` and `[[example]]` by its path.
fn required_features(manifest: &str) -> BTreeMap<String, BTreeSet<String>> {
    let mut out = BTreeMap::new();
    for (kind, dir) in [("bench", "benches"), ("example", "examples")] {
        for entry in manifest.split(&format!("[[{kind}]]\n")).skip(1) {
            let entry = entry.split("\n[").next().unwrap_or(entry);
            let name = entry
                .lines()
                .find_map(|l| l.strip_prefix("name = \""))
                .and_then(|l| l.strip_suffix('"'))
                .expect("a target's name");
            let required = entry
                .lines()
                .find_map(|l| l.strip_prefix("required-features = ["))
                .map(|l| {
                    l.split('"')
                        .skip(1)
                        .step_by(2)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();
            out.insert(format!("{dir}/{name}.rs"), required);
        }
    }
    out
}

/// Every name of a gated module that the target's gates do not turn on.
fn ungated(
    file: &str,
    text: &str,
    required: &BTreeSet<String>,
    features: &Features,
    modules: &BTreeSet<String>,
) -> Vec<String> {
    names(text, modules, features)
        .into_iter()
        .filter(|(_, module, held)| {
            let held: BTreeSet<String> = held.union(required).cloned().collect();
            !closure(features, &held).contains(module)
        })
        .map(|(line, module, _)| {
            format!("{file}:{line}: names `bsv_rs::{module}` with no gate that turns `{module}` on")
        })
        .collect()
}

fn targets() -> Vec<String> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut out = Vec::new();
    for dir in ["tests", "benches", "examples"] {
        for entry in fs::read_dir(root.join(dir)).expect("read a target directory") {
            let path = entry.expect("an entry").path();
            if path.extension().is_some_and(|e| e == "rs") {
                let name = path.file_name().expect("a name").to_string_lossy();
                out.push(format!("{dir}/{name}"));
            }
        }
    }
    out.sort();
    out
}

#[test]
fn every_target_naming_a_gated_module_carries_its_gate() {
    let manifest = read("Cargo.toml");
    let features = features(&manifest);
    let modules = gated_modules(&read("src/lib.rs"));
    assert!(
        modules.len() >= 14,
        "the gated modules of src/lib.rs: {modules:?}"
    );
    let required = required_features(&manifest);
    let mut errors = Vec::new();
    let files = targets();
    for file in &files {
        let req = required.get(file).cloned().unwrap_or_default();
        errors.extend(ungated(file, &read(file), &req, &features, &modules));
    }
    assert!(files.len() > 600, "the targets read: {}", files.len());
    assert!(
        errors.is_empty(),
        "targets that do not build under every slice:\n{}",
        errors.join("\n")
    );
}

/// A planted text with `@::` read as the crate's paths (written so, the source
/// names no module of the crate for the readers of the rows).
fn planted(text: &str) -> String {
    text.replace("@::", concat!("bsv", "_rs", "::"))
}

#[test]
fn the_guard_sees_a_head_without_its_gate() {
    let manifest = read("Cargo.toml");
    let features = features(&manifest);
    let modules = gated_modules(&read("src/lib.rs"));
    let none = BTreeSet::new();
    let bare = "//! doc naming @::wallet in a comment\nuse @::script::Script;\n";
    let grouped = "use @::{primitives::hash, transaction::Transaction, Error};\n";
    let gated = "#![cfg(feature = \"script\")]\nuse @::script::Script;\n";
    let implied = "#![cfg(feature = \"wallet\")]\nuse @::{script::Script, transaction::Beef};\n";
    let either =
        "#![cfg(any(feature = \"script\", feature = \"wallet\"))]\nuse @::transaction::Beef;\n";
    let item = "#[cfg(feature = \"transaction\")]\nmod t {\n    use @::transaction::Beef;\n}\n\
                #[cfg(feature = \"transaction\")]\nuse @::transaction::Txid;\nuse @::transaction::X;\n";
    let count = |text: &str, req: &BTreeSet<String>| {
        ungated("t.rs", &planted(text), req, &features, &modules).len()
    };
    assert_eq!(count(bare, &none), 1);
    assert_eq!(count(grouped, &none), 2);
    assert_eq!(count(gated, &none), 0);
    assert_eq!(count(implied, &none), 0);
    assert_eq!(count(either, &none), 1);
    let overlays =
        "#![cfg(any(feature = \"kvstore\", feature = \"registry\"))]\nuse @::wallet::X;\n";
    assert_eq!(count(overlays, &none), 0);
    assert_eq!(count(item, &none), 1);
    assert_eq!(count(bare, &BTreeSet::from(["script".to_string()])), 0);
}

/// The words of the slices a step's text builds or lints, its loop's and the
/// `--features "<slice>"` of a line outside it. A line that builds every target
/// itself (`--all-targets`) or another target's library (`--target`) is no
/// slice of the host's library whose targets another workflow must build: the
/// Clippy step's builds of the Test Suite's own set and of the wasm32 slices,
/// made for the record of the documents a compilation reads.
fn slices(step: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let flat = step.replace("\\\n", " ");
    for line in flat.lines() {
        let line = line.trim();
        if let Some(list) = line.strip_prefix("for slice in ") {
            let list = list.split("; do").next().unwrap_or(list);
            out.extend(
                list.split_whitespace()
                    .map(|w| w.trim_matches('"').to_string()),
            );
        } else if line.starts_with("cargo ")
            && !line.contains("\"$slice\"")
            && !line.contains("--all-targets")
            && !line.contains("--target ")
        {
            if let Some(rest) = line.split("--features \"").nth(1) {
                out.insert(rest.split('"').next().unwrap_or(rest).to_string());
            }
        }
    }
    out
}

fn step<'a>(workflow: &'a str, name: &str) -> &'a str {
    let head = format!("      - name: {name}\n");
    let rest = workflow
        .split(&head)
        .nth(1)
        .unwrap_or_else(|| panic!("no step named `{name}`"));
    rest.split("\n      - ").next().unwrap_or(rest)
}

#[test]
fn the_features_workflow_builds_every_target_under_every_clippy_slice() {
    let clippy = slices(step(&read(".github/workflows/ci.yml"), "Clippy"));
    let features_yml = read(".github/workflows/features.yml");
    let targets = step(
        &features_yml,
        "Build every test, bench and example under each feature and each Clippy slice",
    );
    assert!(clippy.len() >= 16, "the Clippy step's slices: {clippy:?}");
    let built = slices(targets);
    let missing: Vec<_> = clippy.difference(&built).collect();
    assert!(
        missing.is_empty(),
        "Clippy slices whose targets features.yml does not build: {missing:?}"
    );
    for line in [
        "cargo hack check --each-feature --clean-per-run --tests --benches --examples\n",
        "cargo check --all-features --tests --benches --examples\n",
        "cargo check --no-default-features --features \"$slice\" --tests --benches --examples\n",
    ] {
        assert!(
            targets.contains(line),
            "features.yml's targets step lacks `{line}`"
        );
    }
    assert!(
        features_yml.contains("  RUSTFLAGS: -Dwarnings\n"),
        "features.yml builds under -Dwarnings"
    );
}

/// `<module>,http` for each gated module whose features (itself included)
/// pass `keep`, in the modules' order.
fn http_pairs(keep: impl Fn(&BTreeSet<String>) -> bool) -> BTreeSet<String> {
    let features = features(&read("Cargo.toml"));
    gated_modules(&read("src/lib.rs"))
        .into_iter()
        .filter(|m| keep(&closure(&features, &BTreeSet::from([m.clone()]))))
        .map(|m| format!("{m},http"))
        .collect()
}

#[test]
fn the_module_pairs_with_http_are_linted_and_built() {
    let clippy = slices(step(&read(".github/workflows/ci.yml"), "Clippy"));
    let built = slices(step(
        &read(".github/workflows/features.yml"),
        "Build every test, bench and example under each feature and each Clippy slice",
    ));
    let without_auth = |on: &BTreeSet<String>| !on.contains("auth");
    let linted = http_pairs(|on| without_auth(on) && on.contains("overlay"));
    let pairs = http_pairs(without_auth);
    assert_eq!(
        linted.len(),
        4,
        "the module features that turn `overlay` on and not `auth`: {linted:?}"
    );
    assert!(
        pairs.len() >= 12,
        "the module features that do not turn `auth` on: {pairs:?}"
    );
    let unlinted: Vec<_> = linted.difference(&clippy).collect();
    assert!(
        unlinted.is_empty(),
        "module pairs with `http` that ci.yml's Clippy step does not lint: {unlinted:?}"
    );
    let unbuilt: Vec<_> = pairs.difference(&built).collect();
    assert!(
        unbuilt.is_empty(),
        "module pairs with `http` whose targets features.yml does not build: {unbuilt:?}"
    );
}
