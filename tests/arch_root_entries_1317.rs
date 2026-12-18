//! The names at the top level of the tree are a pinned set (#1317).
//!
//! A tool once took `--help` for its output path and wrote a file of that name at the root of the
//! repository, and a pull request committed it with no gate refusing it. The top level is read as
//! `git ls-files` gives it (the first component of every path git holds) and compared with
//! `ROOT_ENTRIES`: a name the pin does not hold is refused, and so is a pinned name the tree no
//! longer holds, so a new file or folder at the root, or one removed, lands with its line here.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::PathBuf;
use std::process::Command;

/// Every file and folder at the top level of the tree, as git holds them.
const ROOT_ENTRIES: &[&str] = &[
    ".cargo",
    ".gitattributes",
    ".github",
    ".gitignore",
    ".gitleaks.toml",
    ".gitleaksignore",
    "CHANGELOG.md",
    "CLAUDE.md",
    "Cargo.toml",
    "HANDOFF.md",
    "LICENSE-APACHE",
    "LICENSE-MIT",
    "README.md",
    "RELEASING.md",
    "SECURITY.md",
    "_typos.toml",
    "benches",
    "build.rs",
    "changelog.d",
    "clippy.toml",
    "deny.toml",
    "docs",
    "examples",
    "fuzz",
    "ruff.toml",
    "src",
    "taplo.toml",
    "tests",
    "tools",
];

/// The tree's `git ls-files -z` output.
fn listing() -> String {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let out = Command::new("git")
        .current_dir(&root)
        .args(["-c", "core.quotePath=false", "ls-files", "-z"])
        .output()
        .expect("git ls-files runs");
    assert!(out.status.success(), "git ls-files failed");
    String::from_utf8(out.stdout).expect("tracked paths are UTF-8")
}

/// A `-z` listing built from the pin alone, one file under each pinned name: the planted
/// listings start here, so a stray name in the real tree is refused by
/// `the_top_level_of_the_tree_is_the_pinned_set_1317` alone and by no plant beside it.
fn pinned_listing() -> String {
    ROOT_ENTRIES.iter().fold(String::new(), |mut out, name| {
        let _ = write!(out, "{name}/f\0");
        out
    })
}

/// The top-level names of a `-z` listing: the first component of each path.
fn top_level(listing: &str) -> BTreeSet<String> {
    listing
        .split('\0')
        .filter(|path| !path.is_empty())
        .map(|path| path.split('/').next().unwrap_or(path).to_string())
        .collect()
}

/// What the top-level names `found` break of the pin, one line each; empty when they keep it.
fn refusals(found: &BTreeSet<String>) -> Vec<String> {
    let pinned: BTreeSet<&str> = ROOT_ENTRIES.iter().copied().collect();
    let mut out = Vec::new();
    for name in found {
        if !pinned.contains(name.as_str()) {
            out.push(format!(
                "`{name}` stands at the top level of the tree and is no name of ROOT_ENTRIES: \
                 remove it, or pin it there if it belongs"
            ));
        }
    }
    for name in &pinned {
        if !found.contains(*name) {
            out.push(format!(
                "`{name}` is pinned in ROOT_ENTRIES and the tree no longer holds it: \
                 remove its line with it"
            ));
        }
    }
    out
}

#[test]
fn the_top_level_of_the_tree_is_the_pinned_set_1317() {
    let found = refusals(&top_level(&listing()));
    assert!(found.is_empty(), "{}", found.join("\n"));
}

#[test]
fn a_name_added_at_the_top_level_is_refused_1317() {
    for stray in ["--help", "-h", "notes.txt", "scratch"] {
        let planted = format!("{}{stray}\0", pinned_listing());
        let found = refusals(&top_level(&planted));
        assert_eq!(found.len(), 1, "{stray}: {found:?}");
        assert!(
            found[0].starts_with(&format!("`{stray}` stands at the top level")),
            "{}",
            found[0]
        );
    }
    // A file inside a pinned folder is no new top-level name.
    let planted = format!("{}tools/new/file.py\0", pinned_listing());
    assert_eq!(
        refusals(&top_level(&planted)),
        <[std::string::String; 0]>::default()
    );
}

#[test]
fn a_pinned_name_gone_from_the_tree_is_refused_1317() {
    let tree = pinned_listing();
    for gone in ["README.md", "tools", "deny.toml", "changelog.d"] {
        let planted = tree
            .split('\0')
            .filter(|path| !path.is_empty())
            .filter(|path| path.split('/').next() != Some(gone))
            .fold(String::new(), |mut out, path| {
                let _ = write!(out, "{path}\0");
                out
            });
        let found = refusals(&top_level(&planted));
        assert_eq!(found.len(), 1, "{gone}: {found:?}");
        assert!(
            found[0].starts_with(&format!("`{gone}` is pinned in ROOT_ENTRIES")),
            "{}",
            found[0]
        );
    }
}

#[test]
fn the_pin_is_sorted_and_names_each_entry_once_1317() {
    let mut sorted = ROOT_ENTRIES.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(
        sorted, ROOT_ENTRIES,
        "ROOT_ENTRIES is in byte order, each name once"
    );
}
