//! Every file of the wallet, compat, TOTP, script and block modules denies
//! `clippy::indexing_slicing` outside the unit tests (#1335), so the required
//! Clippy step (`cargo clippy --all-targets --all-features -- -D warnings`)
//! refuses a new index or slice that can panic on a peer's bytes there.
//!
//! The compiler holds the lint once the attribute stands; this file holds the
//! attribute itself. Each library file under the modules of `MODULES` carries
//! `#![cfg_attr(not(test), deny(clippy::indexing_slicing))]` as an inner
//! attribute of its own (a parent module's would cover it, but a file moved to
//! another parent would then lose it unseen), but the files of [`WAITING`],
//! each with its reason. A file compiled for the unit tests alone is left
//! out: its name ends in `tests.rs`, or it opens with `#![cfg(test)]`.
//!
//! An allowance of the lint is not read here: no reading of Rust as text finds
//! every spelling of one. The Clippy step finds each site that indexes under an
//! allowance by runs with the lint forced and at `warn`, and
//! `.github/scripts/indexing_allowed.py` holds those sites to the entries of
//! `tests/indexing_allowed/`, a list a module, each with its reason.
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

use std::fs;
use std::path::{Path, PathBuf};

const DENY: &str = "#![cfg_attr(not(test), deny(clippy::indexing_slicing))]";

/// Each module whose every library file denies the lint, under `src/`, with
/// the least count of its library files (a tree that loses its files fails).
const MODULES: &[(&str, usize)] = &[
    ("wallet", 80),
    ("compat", 13),
    ("totp", 3),
    ("script", 61),
    ("block", 8),
];

/// The library files that do not carry the attribute yet, relative to
/// `src/`, each with its reason: a path ending in `/` names every file under
/// that folder. The list only shrinks: a row leaves it in the change that
/// denies the lint in its files, and a row whose files all carry the
/// attribute, or that names no library file, fails.
const WAITING: &[(&str, &str)] = &[
    (
        "script/spend/",
        "the interpreter's indexes wait on the cut of its long functions (#1323)",
    ),
    (
        "script/cursor.rs",
        "the interpreter's script cursor waits with the interpreter (#1323)",
    ),
    (
        "script/mod.rs",
        "the module's root denies the lint in every file under it, the interpreter's among them, \
         so it waits with the interpreter (#1323)",
    ),
    (
        "script/templates/mod.rs",
        "its first item is public, and `docs/public-surface.txt`'s writer reads a file's inner \
         attributes as that item's, so its line would move with no item changed; it indexes \
         nothing, and the script module root's attribute will cover it",
    ),
];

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

fn src_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src")
}

/// The file's path relative to `src/`, with `/` between its parts.
fn relative(path: &Path) -> String {
    let relative = path.strip_prefix(src_root()).expect("under src/");
    relative.to_str().expect("a UTF-8 path").replace('\\', "/")
}

/// Whether a row of [`WAITING`] names the file: the file itself, or a
/// folder (`/` last) the file stands under.
fn named_by(row: &str, relative: &str) -> bool {
    if row.ends_with('/') {
        relative.starts_with(row)
    } else {
        relative == row
    }
}

fn waiting(relative: &str) -> bool {
    WAITING.iter().any(|&(row, _)| named_by(row, relative))
}

fn module_files(module: &str) -> Vec<(PathBuf, String)> {
    let mut files = Vec::new();
    rust_files(&src_root().join(module), &mut files);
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
fn every_library_file_of_the_modules_denies_indexing_slicing() {
    for &(module, least) in MODULES {
        let files = module_files(module);
        assert!(
            files.len() >= least,
            "the {module} module's files: {}",
            files.len()
        );
        let missing: Vec<_> = files
            .iter()
            .filter(|(path, text)| !waiting(&relative(path)) && !holds_the_deny(text))
            .map(|(path, _)| path.display().to_string())
            .collect();
        assert!(
            missing.is_empty(),
            "these {module} files do not carry `{DENY}`: {missing:#?}"
        );
    }
}

#[test]
fn each_waiting_row_names_library_files_without_the_attribute() {
    let files: Vec<_> = MODULES
        .iter()
        .flat_map(|&(module, _)| module_files(module))
        .collect();
    for &(row, reason) in WAITING {
        assert!(!reason.is_empty(), "{row} waits with no reason");
        let named: Vec<_> = files
            .iter()
            .filter(|(path, _)| named_by(row, &relative(path)))
            .collect();
        assert!(
            !named.is_empty(),
            "{row} names no library file of the modules"
        );
        let denying: Vec<_> = named
            .iter()
            .filter(|(_, text)| holds_the_deny(text))
            .map(|(path, _)| relative(path))
            .collect();
        assert!(
            denying.is_empty(),
            "{row} waits, but these of its files carry the attribute: take them out of \
             WAITING: {denying:#?}"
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
    assert!(is_test_file(
        Path::new("a/b.rs"),
        "//! Doc.\n#![cfg(test)]\n"
    ));
    assert!(!is_test_file(Path::new("a/b.rs"), "//! Doc.\nuse x;\n"));
    assert!(named_by("script/spend/", "script/spend/crypto.rs"));
    assert!(named_by("script/spend/", "script/spend/num/int.rs"));
    assert!(!named_by("script/spend/", "script/spend.rs"));
    assert!(!named_by("script/spend/", "script/spender/a.rs"));
    assert!(named_by("script/mod.rs", "script/mod.rs"));
    assert!(!named_by("script/mod.rs", "script/templates/mod.rs"));
}
