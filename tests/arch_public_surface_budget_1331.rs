//! A new public item is a reviewed line, and the count of them has a budget (#1331).
//!
//! Two machines hold the public surface by review:
//!
//! - the library denies `unreachable_pub` (`src/lib.rs`, outside `cfg(test)`), so every
//!   item written `pub` is one a caller outside the crate can reach, and an item only the
//!   crate uses is written `pub(super)` or `pub(crate)`; the compiler holds it in every
//!   build of the library, each Clippy slice and each wasm32 slice included. This guard holds the
//!   attribute and refuses an allowance of the lint anywhere under `src/`;
//! - `docs/public-surface.txt` (written by `.github/scripts/public_surface.py`, held to the
//!   sources by its `--check` and `tests/arch_public_surface_843.rs`) holds one line an
//!   item, and this guard holds the count of its item lines to `PUBLIC_ITEMS`: a public
//!   item added moves the budget in the commit that adds its line, and one removed lowers
//!   it in the commit that removes its line (a budget above the count is refused, as an
//!   allowance dies with its line).
//!
//! What it does not see, stated: an item's shape (the snapshot's own check holds that),
//! and an item a `cfg` leaves out of every build the lint runs in.
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

use std::fs;
use std::path::{Path, PathBuf};

const SNAPSHOT: &str = "docs/public-surface.txt";
const LIB: &str = "src/lib.rs";
const LINT: &str = "unreachable_pub";
const DENY: &str = "#![cfg_attr(not(test), deny(unreachable_pub))]";
const THIS: &str = "tests/arch_public_surface_budget_1331.rs";

/// The item lines of `docs/public-surface.txt` on the tip this budget was set on.
const PUBLIC_ITEMS: usize = 4896;

fn read(path: &str) -> String {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    fs::read_to_string(root.join(path)).unwrap_or_else(|e| panic!("{path} is unreadable: {e}"))
}

/// The item lines of a snapshot: every line that is neither blank nor the header's `#`.
fn item_lines(snapshot: &str) -> usize {
    snapshot
        .lines()
        .filter(|line| !line.trim().is_empty() && !line.starts_with('#'))
        .count()
}

/// The count held to the budget, refused above it and below it.
fn judge_budget(count: usize, budget: usize) -> Result<(), String> {
    if count > budget {
        Err(format!(
            "{SNAPSHOT} holds {count} public items, over the budget of {budget} in {THIS}: \
             a new public item is reviewed, and its commit raises PUBLIC_ITEMS to {count} \
             beside the line it adds"
        ))
    } else if count < budget {
        Err(format!(
            "{SNAPSHOT} holds {count} public items, under the budget of {budget} in {THIS}: \
             the commit that removes an item lowers PUBLIC_ITEMS to {count}"
        ))
    } else {
        Ok(())
    }
}

/// A line of code with its comment cut, and whether it was code at all.
fn code_of(line: &str) -> &str {
    match line.find("//") {
        Some(at) => &line[..at],
        None => line,
    }
}

/// Every place the lint is named in one source, judged: in `src/lib.rs` the deny alone,
/// written once; anywhere else, nothing (an allowance of the lint is a hidden `pub`).
fn lint_sites(file: &str, source: &str) -> Vec<String> {
    let mut errors = Vec::new();
    let mut denies = 0;
    for (index, line) in source.lines().enumerate() {
        let code = code_of(line);
        if !code.contains(LINT) {
            continue;
        }
        if file == LIB && code.trim() == DENY {
            denies += 1;
        } else {
            errors.push(format!(
                "{file}:{}: `{}` names `{LINT}` outside the library's one deny; an item only \
                 the crate uses carries `pub(super)` or `pub(crate)`",
                index + 1,
                code.trim()
            ));
        }
    }
    if file == LIB && denies != 1 {
        errors.push(format!(
            "{LIB} carries `{DENY}` {denies} times, where it carries it once"
        ));
    }
    errors
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let mut entries: Vec<_> = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("{} is unreadable: {e}", dir.display()))
        .map(|entry| entry.expect("a directory entry").path())
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn the_public_surface_is_at_its_budget_1331() {
    let count = item_lines(&read(SNAPSHOT));
    if let Err(error) = judge_budget(count, PUBLIC_ITEMS) {
        panic!("{error}");
    }
}

#[test]
fn the_library_denies_unreachable_pub_and_allows_it_nowhere_1331() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    rust_files(&root.join("src"), &mut files);
    assert!(
        files.iter().any(|path| path.ends_with("lib.rs")),
        "src/lib.rs is read"
    );
    let mut errors = Vec::new();
    for path in files {
        let relative = path
            .strip_prefix(root)
            .expect("a path under the crate")
            .to_string_lossy()
            .replace('\\', "/");
        let source = fs::read_to_string(&path).expect("a readable source");
        errors.extend(lint_sites(&relative, &source));
    }
    assert!(errors.is_empty(), "{}", errors.join("\n"));
}

#[test]
fn an_unreviewed_public_item_is_refused_1331() {
    let base = "# header\n\na.rs\t\t\tpub fn one()\nb.rs\t\t\tpub fn two()\n";
    assert_eq!(
        item_lines(base),
        2,
        "the header and a blank line are no items"
    );
    assert_eq!(judge_budget(item_lines(base), 2), Ok(()));

    let added = format!("{base}c.rs\t\t\tpub fn three()\n");
    let over = judge_budget(item_lines(&added), 2).expect_err("an item added past the budget");
    assert!(
        over.contains("over the budget") && over.contains("PUBLIC_ITEMS to 3"),
        "{over}"
    );

    let removed = "# header\na.rs\t\t\tpub fn one()\n";
    let under = judge_budget(item_lines(removed), 2).expect_err("a budget above the count");
    assert!(
        under.contains("under the budget") && under.contains("PUBLIC_ITEMS to 1"),
        "{under}"
    );
}

#[test]
fn a_missing_deny_or_an_allowance_of_the_lint_is_refused_1331() {
    let held = format!("//! docs\n{DENY}\npub mod error;\n");
    assert!(lint_sites(LIB, &held).is_empty());

    let missing = "//! docs\npub mod error;\n";
    let errors = lint_sites(LIB, missing);
    assert!(
        errors.len() == 1 && errors[0].contains("0 times"),
        "{errors:?}"
    );

    let commented = format!("//! docs\n// {DENY}\npub mod error;\n");
    let errors = lint_sites(LIB, &commented);
    assert!(
        errors.len() == 1 && errors[0].contains("0 times"),
        "{errors:?}"
    );

    let twice = format!("{DENY}\n{DENY}\n");
    assert!(lint_sites(LIB, &twice)[0].contains("2 times"));

    let crate_allow = format!("{DENY}\n#![allow(unreachable_pub)]\n");
    let errors = lint_sites(LIB, &crate_allow);
    assert!(
        errors.len() == 1 && errors[0].contains("src/lib.rs:2"),
        "{errors:?}"
    );

    let item_allow = "#[allow(unreachable_pub)]\npub fn helper() {}\n";
    let errors = lint_sites("src/wallet/helper.rs", item_allow);
    assert!(
        errors.len() == 1 && errors[0].contains("src/wallet/helper.rs:1"),
        "{errors:?}"
    );

    let expect = "#[expect(unreachable_pub)]\npub fn helper() {}\n";
    assert_eq!(lint_sites("src/wallet/helper.rs", expect).len(), 1);

    let in_comment = "// unreachable_pub is the library's lint\npub fn helper() {}\n";
    assert!(lint_sites("src/wallet/helper.rs", in_comment).is_empty());
}
