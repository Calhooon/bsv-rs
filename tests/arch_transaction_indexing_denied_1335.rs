//! Every file of the transaction module denies `clippy::indexing_slicing`
//! outside the unit tests (#1335), so the required Clippy step
//! (`cargo clippy --all-targets --all-features -- -D warnings`) refuses a new
//! index or slice that can panic on a peer's bytes there: the BEEF readers,
//! the merkle path reader, the transaction reader and the rest of the module.
//!
//! The compiler holds the lint once the attribute stands; this file holds the
//! attribute itself. Each library file under `src/transaction/` carries
//! `#![cfg_attr(not(test), deny(clippy::indexing_slicing))]` as an inner
//! attribute of its own (a parent module's would cover it, but a file moved to
//! another parent would then lose it unseen), but the files of [`WAITING`],
//! each with its reason, and of [`HELD_BY_THE_ROOT`], whose first item is
//! public and which the module root's attribute covers. A file compiled for
//! the unit tests alone is left out: its name ends in `tests.rs` or opens
//! with `tests_`, or it opens with `#![cfg(test)]`.
//!
//! An allowance of the lint is not read here: no reading of Rust as text finds
//! every spelling of one. The Clippy step finds each site that indexes under an
//! allowance by runs with the lint forced and at `warn`, and
//! `.github/scripts/indexing_allowed.py` holds those sites to the entries of
//! `tests/indexing_allowed/transaction.txt`, each with its reason.
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

use std::fs;
use std::path::{Path, PathBuf};

const DENY: &str = "#![cfg_attr(not(test), deny(clippy::indexing_slicing))]";

/// The library files that do not carry the attribute yet, relative to
/// `src/transaction/`, each with its reason. The list only shrinks: a file
/// leaves it in the change that denies the lint in it.
const WAITING: &[(&str, &str)] = &[(
    "beef_stream/index.rs",
    "the streaming fold's indexes wait on the cut of its long functions (#1320)",
)];

/// The library files whose first item is public, which carry no attribute of
/// their own: `docs/public-surface.txt`'s writer reads a file's inner
/// attributes as its first item's, so a line there would move with no item
/// changed. Each indexes nothing and reads no outside bytes, and the
/// attribute of `mod.rs`, the module's root, denies the lint in it.
const HELD_BY_THE_ROOT: &[&str] = &["beef/link_limits.rs", "size.rs"];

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
        || name.starts_with("tests_")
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

fn module_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src/transaction")
}

fn relative(path: &Path) -> String {
    let relative = path.strip_prefix(module_root()).expect("under the module");
    relative.to_str().expect("a UTF-8 path").replace('\\', "/")
}

fn waiting(path: &Path) -> bool {
    let relative = relative(path);
    WAITING.iter().any(|&(file, _)| file == relative) || HELD_BY_THE_ROOT.contains(&&*relative)
}

fn transaction_files() -> Vec<(PathBuf, String)> {
    let mut files = Vec::new();
    rust_files(&module_root(), &mut files);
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
fn every_transaction_file_denies_indexing_slicing() {
    let files = transaction_files();
    assert!(
        files.len() >= 95,
        "the transaction module's files: {}",
        files.len()
    );
    let missing: Vec<_> = files
        .iter()
        .filter(|(path, text)| !waiting(path) && !holds_the_deny(text))
        .map(|(path, _)| path.display().to_string())
        .collect();
    assert!(
        missing.is_empty(),
        "these transaction files do not carry `{DENY}`: {missing:#?}"
    );
}

#[test]
fn each_waiting_file_is_a_library_file_without_the_attribute() {
    let files = transaction_files();
    for &(file, reason) in WAITING {
        assert!(!reason.is_empty(), "{file} waits with no reason");
        let held = files
            .iter()
            .find(|(path, _)| relative(path) == file)
            .unwrap_or_else(|| panic!("{file} is no library file of the module"));
        assert!(
            !holds_the_deny(&held.1),
            "{file} carries the attribute: take its row out of WAITING"
        );
    }
}

#[test]
fn the_root_holds_the_files_without_an_attribute_of_their_own() {
    let files = transaction_files();
    let root = files
        .iter()
        .find(|(path, _)| relative(path) == "mod.rs")
        .expect("the module's root");
    assert!(
        holds_the_deny(&root.1),
        "src/transaction/mod.rs does not carry `{DENY}`"
    );
    for &file in HELD_BY_THE_ROOT {
        let held = files
            .iter()
            .find(|(path, _)| relative(path) == file)
            .unwrap_or_else(|| panic!("{file} is no library file of the module"));
        assert!(
            !holds_the_deny(&held.1),
            "{file} carries the attribute: take its row out of HELD_BY_THE_ROOT"
        );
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
    assert!(is_test_file(Path::new("a/b_tests.rs"), ""));
    assert!(is_test_file(Path::new("a/tests_core.rs"), ""));
    assert!(is_test_file(
        Path::new("a/b.rs"),
        "//! Doc.\n#![cfg(test)]\n"
    ));
    assert!(!is_test_file(Path::new("a/b.rs"), "//! Doc.\nuse x;\n"));
}
