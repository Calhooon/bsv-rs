//! Every file of the wallet module denies `clippy::indexing_slicing` outside the
//! unit tests (#1335), so the required Clippy step
//! (`cargo clippy --all-targets --all-features -- -D warnings`) refuses a new
//! index or slice that can panic on a peer's bytes there.
//!
//! The compiler holds the lint once the attribute stands; this file holds the
//! attribute itself. Each library file under `src/wallet/` carries
//! `#![cfg_attr(not(test), deny(clippy::indexing_slicing))]` as an inner
//! attribute of its own (a parent module's would cover it, but a file moved to
//! another parent would then lose it unseen), no file re-opens the lint by an
//! inner `allow`, and every allowance of it is an outer attribute that names
//! its reason. A file compiled for the unit tests alone is left out: its name
//! ends in `tests.rs`, or it opens with `#![cfg(test)]`.
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

use std::fs;
use std::path::{Path, PathBuf};

const DENY: &str = "#![cfg_attr(not(test), deny(clippy::indexing_slicing))]";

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

fn is_test_file(path: &Path, text: &str) -> bool {
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    name.ends_with("tests.rs")
        || text
            .lines()
            .find(|l| !l.starts_with("//") && !l.trim().is_empty())
            .is_some_and(|l| l.trim() == "#![cfg(test)]")
}

/// Whether the file holds the deny as an inner attribute of its own: the
/// line itself, after the module's `//!` documentation and before any item.
fn holds_the_deny(text: &str) -> bool {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("//!"))
        .take_while(|l| l.starts_with("#!["))
        .any(|l| l == DENY)
}

/// The allowances of the lint in a file: each `allow(` attribute that names
/// it, read whole across its lines, with whether it is inner.
fn allowances(text: &str) -> Vec<(bool, String)> {
    let lines: Vec<&str> = text.lines().collect();
    let mut found = Vec::new();
    let mut at = 0;
    while at < lines.len() {
        let line = lines[at].trim_start();
        let inner = line.starts_with("#![allow(");
        if inner || line.starts_with("#[allow(") {
            let mut body = String::new();
            let mut end = at;
            loop {
                body.push_str(lines[end].trim());
                body.push(' ');
                if lines[end].trim_end().ends_with(")]") || end + 1 == lines.len() {
                    break;
                }
                end += 1;
            }
            if body.contains("clippy::indexing_slicing") {
                found.push((inner, body));
            }
            at = end;
        }
        at += 1;
    }
    found
}

fn wallet_files() -> Vec<(PathBuf, String)> {
    let mut files = Vec::new();
    rust_files(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("src/wallet"),
        &mut files,
    );
    files.sort();
    files
        .into_iter()
        .map(|path| {
            let text = fs::read_to_string(&path).expect("a source file");
            (path, text)
        })
        .filter(|(path, text)| !is_test_file(path, text))
        .collect()
}

#[test]
fn every_wallet_reader_file_denies_indexing_slicing() {
    let files = wallet_files();
    assert!(files.len() >= 80, "the wallet's files: {}", files.len());
    let missing: Vec<_> = files
        .iter()
        .filter(|(_, text)| !holds_the_deny(text))
        .map(|(path, _)| path.display().to_string())
        .collect();
    assert!(
        missing.is_empty(),
        "these wallet files do not carry `{DENY}`: {missing:#?}"
    );
}

#[test]
fn no_wallet_file_reopens_the_lint_and_each_allowance_names_its_reason() {
    for (path, text) in wallet_files() {
        for (inner, body) in allowances(&text) {
            assert!(
                !inner,
                "{} re-opens the lint for its whole module: {body}",
                path.display()
            );
            assert!(
                body.contains("reason ="),
                "{} allows the lint without a reason: {body}",
                path.display()
            );
        }
    }
}

#[test]
fn the_scanner_reads_each_shape_it_judges() {
    assert!(holds_the_deny(&format!(
        "//! A module.\n{DENY}\n\nuse x;\n"
    )));
    assert!(holds_the_deny(&format!("{DENY}\nuse x;\n")));
    assert!(!holds_the_deny("//! A module.\n\nuse x;\n"));
    assert!(!holds_the_deny(&format!(
        "//! A module.\nuse x;\n// {DENY}\n"
    )));
    assert!(!holds_the_deny(
        "#![cfg_attr(not(test), warn(clippy::indexing_slicing))]\n"
    ));
    let found = allowances(
        "#![allow(clippy::indexing_slicing)]\n#[allow(\n    clippy::indexing_slicing,\n    reason = \"r\"\n)]\nfn f() {}\n#[allow(clippy::other)]\n",
    );
    assert_eq!(found.len(), 2);
    assert!(found[0].0 && !found[0].1.contains("reason ="));
    assert!(!found[1].0 && found[1].1.contains("reason ="));
    assert!(is_test_file(Path::new("a/b_tests.rs"), ""));
    assert!(is_test_file(
        Path::new("a/b.rs"),
        "//! Doc.\n#![cfg(test)]\n"
    ));
    assert!(!is_test_file(Path::new("a/b.rs"), "//! Doc.\nuse x;\n"));
}
