//! A new public item is a reviewed line, and the count of them has a budget (#1331).
//!
//! Two machines hold the public surface by review:
//!
//! - `unreachable_pub` is denied in every target of the package by `Cargo.toml`'s
//!   `[lints.rust]` (#1336): the library, its unit tests, the tests, the benches and the
//!   examples, in every feature slice and both wasm32 slices. Every item written `pub` is one
//!   a caller outside its crate can reach, and an item only its crate uses is written
//!   `pub(super)` or `pub(crate)`. The library keeps its own deny too (`src/lib.rs`, outside
//!   `cfg(test)`, #1331), as the crate root's attributes are a line of the surface's text.
//!   This guard holds the table's line and the attribute, and refuses an allowance of the
//!   lint in any source the package's targets build (`src/`, `tests/`, `benches/`,
//!   `examples/`, `fuzz/`) but the allowances listed in `ALLOWED`, each with its reason
//!   and the number of times its file writes it;
//! - `docs/public-surface.txt` (written by `.github/scripts/public_surface.py`, held to the
//!   sources by its `--check` and `tests/arch_public_surface_843.rs`) holds one line an
//!   item, and this guard holds the count of its item lines to `PUBLIC_ITEMS`: a public
//!   item added moves the budget in the commit that adds its line, and one removed lowers
//!   it in the commit that removes its line (a budget above the count is refused, as an
//!   allowance dies with its line).
//!
//! Beside them it holds the table's other lint of the public surface (#1336):
//! `missing_debug_implementations` at `deny`, once, so every public type implements `Debug`,
//! and the lint's name in no source the package's targets build (no allowance, no list).
//!
//! What it does not see, stated: an item's shape (the snapshot's own check holds that),
//! an item a `cfg` leaves out of every build the lint runs in, an allowance given by a build
//! flag (`RUSTFLAGS`, a cargo configuration file), and the fuzz crates' own builds, which are
//! packages of their own outside the table.
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

use std::fs;
use std::path::{Path, PathBuf};

const SNAPSHOT: &str = "docs/public-surface.txt";
const LIB: &str = "src/lib.rs";
const MANIFEST: &str = "Cargo.toml";
const LINT: &str = "unreachable_pub";
const DENY: &str = "#![cfg_attr(not(test), deny(unreachable_pub))]";
const TABLE: &str = "[lints.rust]";
const TABLE_DENY: &str = "unreachable_pub = \"deny\"";
/// The table's other lint this guard holds (#1336): every public type implements `Debug`,
/// denied in every target by the table alone and allowed nowhere.
const DEBUG_LINT: &str = "missing_debug_implementations";
const DEBUG_TABLE_DENY: &str = "missing_debug_implementations = \"deny\"";
const THIS: &str = "tests/arch_public_surface_budget_1331.rs";
/// The folders whose sources the package's targets build.
const SOURCES: &[&str] = &["src", "tests", "benches", "examples", "fuzz"];

/// The allowances of the lint, each by its file, its code and the number of times its file
/// writes it (one an item it is for), with the reason. A listed allowance gone from its file,
/// or written there another number of times, is refused too: the list only shrinks.
const ALLOWED: &[(&str, &str, usize, &str)] = &[
    (
        "src/primitives/bignum_oracle.rs",
        "#[allow(dead_code, unused_imports, unreachable_pub, clippy::duplicate_mod)]",
        1,
        "the oracle of the unit tests builds `bignum.rs` a second time in a private module; \
         its items are the public `BigNumber`'s and stay `pub`",
    ),
    (
        "src/script/cursor.rs",
        "#[cfg_attr(test, allow(unreachable_pub))]",
        3,
        "the cursor's three fuzz doors are `pub` for the re-export beside `a8-read-in-place` \
         and `internal-test-doors`; the unit tests build them without those features too, so \
         each of the three carries the allowance, and the library's builds hold the lint \
         over the module",
    ),
];

/// The item lines of `docs/public-surface.txt` on the tip this budget was set on;
/// #1671 adds three: the hand-written `Debug` of `Reader` and `Writer`, and
/// `output_debug!`, which writes it for the six records that carry
/// `custom_instructions`, each a derive before; and six of the JSON reader's
/// private error type (its `serde::de::Error`, `Error`, `Debug` and `Display`,
/// and the `Display` of its length and its expected names), no item a caller
/// names; and three more hand-written `Debug`, each a derive before:
/// `LookupAnswer`'s, the crate-private storage `Advertisement`'s and the
/// crate-private `Digits`' (a number's text under judgment); #1328 takes one
/// away: the `Drop` of the parse budget's own reservation, a private type; #1496 adds
/// eight: `PresentedPayment` (its re-export, the struct, its two fields, `new` and its
/// `Debug`), `Response::payment` and `Response::with_payment`; #1720 adds two:
/// `with_spend_height` on the two streaming readers.
const PUBLIC_ITEMS: usize = 5103;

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
    match count.cmp(&budget) {
        std::cmp::Ordering::Greater => Err(format!(
            "{SNAPSHOT} holds {count} public items, over the budget of {budget} in {THIS}: \
             a new public item is reviewed, and its commit raises PUBLIC_ITEMS to {count} \
             beside the line it adds"
        )),
        std::cmp::Ordering::Less => Err(format!(
            "{SNAPSHOT} holds {count} public items, under the budget of {budget} in {THIS}: \
             the commit that removes an item lowers PUBLIC_ITEMS to {count}"
        )),
        std::cmp::Ordering::Equal => Ok(()),
    }
}

/// A line of code with its comment cut, and whether it was code at all.
fn code_of(line: &str) -> &str {
    match line.find("//") {
        Some(at) => &line[..at],
        None => line,
    }
}

/// Every place `unreachable_pub` is named in one source, judged: in `src/lib.rs` the deny
/// alone, written once; a listed allowance at its file; anywhere else, nothing (an
/// allowance of the lint is a hidden `pub`).
fn lint_sites(file: &str, source: &str) -> Vec<String> {
    let why = format!(
        "outside the library's deny and the allowances of ALLOWED in {THIS}; an item only its \
         crate uses carries `pub(super)` or `pub(crate)`"
    );
    named_sites(file, source, LINT, Some(DENY), ALLOWED, &why)
}

/// Every place `missing_debug_implementations` is named in one source: none, as the table
/// alone denies it and no source allows it (an allowance is a public type without `Debug`).
fn debug_lint_sites(file: &str, source: &str) -> Vec<String> {
    let why = "where the table alone denies it and no source allows it; a public type \
               implements `Debug`, redacting what it holds that is secret";
    named_sites(file, source, DEBUG_LINT, None, &[], why)
}

/// Every place `lint` is named in one source, judged: in `src/lib.rs` `lib_deny` alone,
/// written once, when the library carries one; an allowance of `allowed` at its file;
/// anywhere else, nothing.
fn named_sites(
    file: &str,
    source: &str,
    lint: &str,
    lib_deny: Option<&str>,
    allowed: &[(&str, &str, usize, &str)],
    why: &str,
) -> Vec<String> {
    let mut errors = Vec::new();
    let mut denies = 0;
    for (index, line) in source.lines().enumerate() {
        let code = code_of(line);
        if !code.contains(lint) {
            continue;
        }
        if file == LIB && lib_deny == Some(code.trim()) {
            denies += 1;
        } else if allowed
            .iter()
            .any(|(at, allowed, _, _)| *at == file && code.trim() == *allowed)
        {
        } else {
            errors.push(format!(
                "{file}:{}: `{}` names `{lint}` {why}",
                index + 1,
                code.trim()
            ));
        }
    }
    if let Some(deny) = lib_deny.filter(|_| file == LIB && denies != 1) {
        errors.push(format!(
            "{LIB} carries `{deny}` {denies} times, where it carries it once"
        ));
    }
    errors
}

/// Each listed allowance found in the sources read, refused when gone or written another
/// number of times than its row says.
fn allowances_found(sources: &[(String, String)]) -> Vec<String> {
    let mut errors = Vec::new();
    for (file, allowed, times, _) in ALLOWED {
        let found = sources
            .iter()
            .filter(|(path, _)| path == file)
            .flat_map(|(_, source)| source.lines())
            .filter(|line| code_of(line).trim() == *allowed)
            .count();
        if found != *times {
            errors.push(format!(
                "{file} carries the listed allowance `{allowed}` {found} times, where it \
                 carries it {times} times; an allowance gone from its file leaves ALLOWED in \
                 {THIS}"
            ));
        }
    }
    errors
}

/// The manifest's `[lints.rust]`, judged: the table written once, and in it
/// `unreachable_pub` at `deny`, written once, so every target of the package is held.
fn table_sites(manifest: &str) -> Vec<String> {
    table_lint_sites(manifest, LINT, TABLE_DENY)
}

/// The manifest's `[lints.rust]`, judged: the table written once, and in it `lint` named by
/// `deny_line` alone, written once.
fn table_lint_sites(manifest: &str, lint: &str, deny_line: &str) -> Vec<String> {
    let mut errors = Vec::new();
    let mut tables = 0;
    let mut denies = 0;
    let mut in_table = false;
    for (index, line) in manifest.lines().enumerate() {
        let code = match line.find('#') {
            Some(at) => &line[..at],
            None => line,
        }
        .trim();
        if code.starts_with('[') {
            in_table = code == TABLE;
            tables += usize::from(in_table);
            continue;
        }
        if !code.contains(lint) {
            continue;
        }
        if in_table && code == deny_line {
            denies += 1;
        } else {
            errors.push(format!(
                "{MANIFEST}:{}: `{code}` names `{lint}` where `{TABLE}` holds `{deny_line}` \
                 alone",
                index + 1
            ));
        }
    }
    if tables != 1 {
        errors.push(format!(
            "{MANIFEST} writes `{TABLE}` {tables} times, where it writes it once"
        ));
    }
    if denies != 1 {
        errors.push(format!(
            "{MANIFEST}'s `{TABLE}` holds `{deny_line}` {denies} times, where it holds it once"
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

/// Every source the package's targets build, by its path under the crate, less this file.
fn package_sources() -> Vec<(String, String)> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    for folder in SOURCES {
        rust_files(&root.join(folder), &mut files);
    }
    assert!(
        files.iter().any(|path| path.ends_with("lib.rs")),
        "src/lib.rs is read"
    );
    let mut sources = Vec::new();
    for path in files {
        let relative = path
            .strip_prefix(root)
            .expect("a path under the crate")
            .to_string_lossy()
            .replace('\\', "/");
        if relative == THIS {
            continue;
        }
        let source = fs::read_to_string(&path).expect("a readable source");
        sources.push((relative, source));
    }
    sources
}

#[test]
fn every_target_denies_unreachable_pub_and_allows_it_only_where_listed_1336() {
    let sources = package_sources();
    let mut errors = table_sites(&read(MANIFEST));
    for (file, source) in &sources {
        errors.extend(lint_sites(file, source));
    }
    errors.extend(allowances_found(&sources));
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
    assert_eq!(lint_sites(LIB, &held), [] as [std::string::String; 0]);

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
    assert_eq!(
        lint_sites("src/wallet/helper.rs", in_comment),
        [] as [std::string::String; 0]
    );

    let listed = format!("{}\n#[path = \"bignum.rs\"]\nmod bignum;\n", ALLOWED[0].1);
    assert_eq!(
        lint_sites(ALLOWED[0].0, &listed),
        [] as [std::string::String; 0]
    );
    let elsewhere = lint_sites("src/primitives/other.rs", &listed);
    assert!(
        elsewhere.len() == 1 && elsewhere[0].contains("src/primitives/other.rs:1"),
        "{elsewhere:?}"
    );
}

#[test]
fn a_test_or_bench_allowance_of_the_lint_is_refused_1336() {
    let item_allow = "#[allow(unreachable_pub)]\npub fn helper() {}\n";
    for file in [
        "tests/support/helper.rs",
        "benches/support/helper.rs",
        "examples/x.rs",
    ] {
        let errors = lint_sites(file, item_allow);
        assert!(
            errors.len() == 1 && errors[0].contains(&format!("{file}:1")),
            "{errors:?}"
        );
    }
    let crate_allow = "#![allow(unreachable_pub)]\n";
    assert_eq!(lint_sites("tests/a_test.rs", crate_allow).len(), 1);
    let crate_expect = "#![expect(unreachable_pub)]\n";
    assert_eq!(lint_sites("benches/a_bench.rs", crate_expect).len(), 1);
}

#[test]
fn a_listed_allowance_gone_or_written_twice_is_refused_1336() {
    let each = |first: &str| -> Vec<(String, String)> {
        ALLOWED
            .iter()
            .enumerate()
            .map(|(index, (file, allowed, times, _))| {
                let source = if index == 0 {
                    first.to_string()
                } else {
                    format!("{allowed}\nmod item;\n").repeat(*times)
                };
                (file.to_string(), source)
            })
            .collect()
    };
    let (file, allowed, _, _) = ALLOWED[0];
    assert_eq!(
        allowances_found(&each(&format!("{allowed}\nmod bignum;\n"))),
        [] as [std::string::String; 0]
    );

    let errors = allowances_found(&each("mod bignum;\n"));
    assert!(
        errors.len() == 1 && errors[0].contains(file) && errors[0].contains("0 times"),
        "{errors:?}"
    );

    let errors = allowances_found(&each(&format!("{allowed}\n{allowed}\n")));
    assert!(
        errors.len() == 1 && errors[0].contains("2 times"),
        "{errors:?}"
    );

    let mut moved = each("mod bignum;\n");
    moved.push(("src/primitives/other.rs".to_string(), allowed.to_string()));
    let errors = allowances_found(&moved);
    assert!(
        errors.len() == 1 && errors[0].contains("0 times"),
        "{errors:?}"
    );
}

#[test]
fn an_item_allowance_widened_to_its_module_or_dropped_from_a_door_is_refused_1336() {
    let (file, allowed, times, _) = ALLOWED[1];
    assert_eq!(times, 3);
    let door = |n: usize| format!("{allowed}\npub fn door() {{}}\n").repeat(n);
    let sources = |cursor: String| -> Vec<(String, String)> {
        vec![
            (ALLOWED[0].0.to_string(), format!("{}\n", ALLOWED[0].1)),
            (file.to_string(), cursor),
        ]
    };
    assert_eq!(
        allowances_found(&sources(door(3))),
        [] as [std::string::String; 0]
    );
    assert_eq!(lint_sites(file, &door(3)), [] as [std::string::String; 0]);

    let errors = allowances_found(&sources(door(2)));
    assert!(
        errors.len() == 1 && errors[0].contains("2 times") && errors[0].contains("3 times"),
        "{errors:?}"
    );

    let module = "#![cfg_attr(test, allow(unreachable_pub))]\npub fn door() {}\n";
    let errors = lint_sites(file, module);
    assert!(
        errors.len() == 1 && errors[0].contains(&format!("{file}:1")),
        "{errors:?}"
    );
    let errors = allowances_found(&sources(module.to_string()));
    assert!(
        errors.len() == 1 && errors[0].contains("0 times"),
        "{errors:?}"
    );
}

#[test]
fn the_table_line_missing_or_at_another_level_is_refused_1336() {
    let held = format!(
        "[package]\nname = \"x\"\n\n[lints.rust]\n# its reason\nunsafe_code = \"forbid\"\n\
         {TABLE_DENY}\nmissing_docs = \"deny\"\n\n[lints.clippy]\nunwrap_used = \"deny\"\n"
    );
    assert!(table_sites(&held).is_empty(), "{:?}", table_sites(&held));

    let missing = held.replace(&format!("{TABLE_DENY}\n"), "");
    let errors = table_sites(&missing);
    assert!(
        errors.len() == 1 && errors[0].contains("0 times"),
        "{errors:?}"
    );

    let commented = held.replace(TABLE_DENY, &format!("# {TABLE_DENY}"));
    assert_eq!(table_sites(&commented).len(), 1);

    for level in ["warn", "allow", "forbid"] {
        let other = held.replace(TABLE_DENY, &format!("unreachable_pub = \"{level}\""));
        let errors = table_sites(&other);
        assert!(
            errors.len() == 2
                && errors[0].contains("Cargo.toml:7")
                && errors[1].contains("0 times"),
            "{level}: {errors:?}"
        );
    }

    let twice = held.replace(TABLE_DENY, &format!("{TABLE_DENY}\n{TABLE_DENY}"));
    assert!(table_sites(&twice)[0].contains("2 times"));

    let in_clippy = held.replace(
        "unwrap_used = \"deny\"",
        &format!("unwrap_used = \"deny\"\n{TABLE_DENY}"),
    );
    let errors = table_sites(&in_clippy);
    assert!(
        errors.len() == 1 && errors[0].contains("Cargo.toml:12"),
        "{errors:?}"
    );

    let table_twice = format!("{held}\n[lints.rust]\n");
    assert!(table_sites(&table_twice)[0].contains("2 times"));
}

#[test]
fn every_target_denies_missing_debug_implementations_and_allows_it_nowhere_1336() {
    let mut errors = table_lint_sites(&read(MANIFEST), DEBUG_LINT, DEBUG_TABLE_DENY);
    for (file, source) in &package_sources() {
        errors.extend(debug_lint_sites(file, source));
    }
    assert!(errors.is_empty(), "{}", errors.join("\n"));
}

#[test]
fn the_debug_lint_missing_weakened_or_allowed_is_refused_1336() {
    let held = format!(
        "[lints.rust]\nunsafe_code = \"forbid\"\n{TABLE_DENY}\nmissing_docs = \"deny\"\n\
         {DEBUG_TABLE_DENY}\n\n[lints.clippy]\nunwrap_used = \"deny\"\n"
    );
    let sites = |manifest: &str| table_lint_sites(manifest, DEBUG_LINT, DEBUG_TABLE_DENY);
    assert!(sites(&held).is_empty(), "{:?}", sites(&held));
    assert!(table_sites(&held).is_empty(), "{:?}", table_sites(&held));

    let missing = held.replace(&format!("{DEBUG_TABLE_DENY}\n"), "");
    let errors = sites(&missing);
    assert!(
        errors.len() == 1 && errors[0].contains("0 times"),
        "{errors:?}"
    );

    let commented = held.replace(DEBUG_TABLE_DENY, &format!("# {DEBUG_TABLE_DENY}"));
    assert_eq!(sites(&commented).len(), 1);

    for level in ["warn", "allow"] {
        let other = held.replace(DEBUG_TABLE_DENY, &format!("{DEBUG_LINT} = \"{level}\""));
        let errors = sites(&other);
        assert!(
            errors.len() == 2
                && errors[0].contains("Cargo.toml:5")
                && errors[1].contains("0 times"),
            "{level}: {errors:?}"
        );
    }

    let in_clippy = held.replace(
        "unwrap_used = \"deny\"",
        &format!("unwrap_used = \"deny\"\n{DEBUG_TABLE_DENY}"),
    );
    assert!(sites(&in_clippy)[0].contains("Cargo.toml:9"));

    for (file, text) in [
        (
            "src/lib.rs",
            "#![allow(missing_debug_implementations)]\npub mod error;\n",
        ),
        (
            "src/lib.rs",
            "#![deny(missing_debug_implementations)]\npub mod error;\n",
        ),
        (
            "src/wallet/a.rs",
            "#[allow(missing_debug_implementations)]\npub struct A;\n",
        ),
        (
            "src/wallet/a.rs",
            "#[expect(missing_debug_implementations)]\npub struct A;\n",
        ),
        (
            "src/wallet/a.rs",
            "#[cfg_attr(test, allow(missing_debug_implementations))]\n",
        ),
        ("tests/a.rs", "#![allow(missing_debug_implementations)]\n"),
    ] {
        let errors = debug_lint_sites(file, text);
        assert!(
            errors.len() == 1 && errors[0].contains(&format!("{file}:1")),
            "{file}: {errors:?}"
        );
    }
    let in_comment = "// missing_debug_implementations is the table's\npub struct A;\n";
    assert_eq!(
        debug_lint_sites("src/wallet/a.rs", in_comment),
        [] as [std::string::String; 0]
    );
}
