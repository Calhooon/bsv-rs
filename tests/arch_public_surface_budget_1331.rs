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
//!   item, and this guard holds the count of its item lines to a budget: `PUBLIC_ITEMS_BASE`,
//!   the count at the last fold, plus the signed count of every fragment under
//!   `docs/public-surface.d/` (#1187). A change that adds or removes public items adds one
//!   fragment, `<YYYYMMDDTHHMMSSZ>-<slug>.txt`, one line: its signed count, a space and what
//!   it adds or removes (`+2 Response::payment and Response::with_payment`). Two changes
//!   that each add items add two files and edit no shared line. A count above the budget is
//!   refused, and so is one below it (a fragment that overstates, as an allowance dies with
//!   its line), and so is a file of the folder that is no fragment but its `README.md`. The
//!   fold at a release (`python3 -B .github/scripts/public_surface.py fold <version>`) moves
//!   the fragments' sum into `PUBLIC_ITEMS_BASE` and their lines into the folder's
//!   `README.md`, and deletes them; the base is held to the figure that file records before
//!   the fragments plus every line folded there, so an edit of it by hand is refused.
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

/// The item lines of `docs/public-surface.txt` at the last fold (#1187): this line changes at
/// a release alone, by `python3 -B .github/scripts/public_surface.py fold <version>`, which
/// reads and writes it in this form; what each change between folds added or removed is a
/// fragment under `FRAGMENTS`, and what was folded is the folder's `README.md`. It is held
/// to `PUBLIC_ITEMS_BEFORE_THE_FRAGMENTS` plus every line the folds appended there, so an
/// edit by hand is refused.
const PUBLIC_ITEMS_BASE: usize = 5103;
/// The item lines before the first fragment, which never moves: the folder's `README.md`
/// records the same figure (`FOLDED_START`), and the base is it plus every folded line.
const PUBLIC_ITEMS_BEFORE_THE_FRAGMENTS: usize = 5103;
/// The line of the folder's `README.md` that records the figure before the fragments.
const FOLDED_START: &str = "PUBLIC_ITEMS_BASE before the fragments: `";
/// The heading of the folder's `README.md` under which the folds append their lines.
const FOLDED: &str = "## Folded";
/// The budget's fragments, one file a change that adds or removes public items (#1187).
const FRAGMENTS: &str = "docs/public-surface.d";
/// The folder's own file, no fragment: it states the form and keeps what each fold moved.
const FRAGMENTS_GUIDE: &str = "README.md";
/// The form of a fragment, named in every refusal.
const FRAGMENT_FORM: &str = "`docs/public-surface.d/<YYYYMMDDTHHMMSSZ>-<slug>.txt` holding one \
     line, its signed count, a space and what it adds or removes (`+1 Peer::close`)";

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

/// Whether `name` is a fragment's: `<YYYYMMDDTHHMMSSZ>-<slug>.txt`, the slug lower-case
/// letters and digits in words joined by `-`.
fn fragment_name(name: &str) -> bool {
    let Some(stem) = name.strip_suffix(".txt") else {
        return false;
    };
    let (stamp, slug) = (stem.get(..16), stem.get(16..));
    let stamp_ok = stamp.is_some_and(|stamp| {
        stamp.bytes().enumerate().all(|(at, byte)| match at {
            8 => byte == b'T',
            15 => byte == b'Z',
            _ => byte.is_ascii_digit(),
        })
    });
    let slug_ok = slug
        .and_then(|slug| slug.strip_prefix('-'))
        .is_some_and(|slug| {
            slug.split('-').all(|word| {
                !word.is_empty()
                    && word
                        .bytes()
                        .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
            })
        });
    stamp_ok && slug_ok
}

/// The signed count of one fragment, or why it is none: one line ended by one newline, a
/// sign, a count above zero with no leading zero, a space and the words.
fn fragment_count(name: &str, text: &str) -> Result<i64, String> {
    let refused = |why: &str| {
        Err(format!(
            "{FRAGMENTS}/{name}: {why}; a fragment is {FRAGMENT_FORM}"
        ))
    };
    if !fragment_name(name) {
        return refused("not named in the form");
    }
    let Some(line) = text.strip_suffix('\n') else {
        return refused("not ended by a newline");
    };
    if line.contains(['\n', '\r']) {
        return refused("more than one line");
    }
    let Some((count, words)) = line.split_once(' ') else {
        return refused("no words after the count");
    };
    if words.trim().is_empty() || words.starts_with(char::is_whitespace) {
        return refused("no words after the count");
    }
    if !count.starts_with(['+', '-']) {
        return refused("its count is not signed");
    }
    match fragment_count_text(count) {
        Some(value) => Ok(value),
        None => refused("its count is no number above zero"),
    }
}

/// The budget: `base` plus every fragment's count, or every refusal of the folder's files
/// (`files`, each its name and its text, `None` for a folder or a text that is not UTF-8).
fn budget_of(base: usize, files: &[(String, Option<String>)]) -> Result<i64, Vec<String>> {
    let mut sum = i64::try_from(base).expect("a count of lines fits an i64");
    let mut errors = Vec::new();
    for (name, text) in files {
        if name == FRAGMENTS_GUIDE {
            continue;
        }
        let counted = match text {
            Some(text) => fragment_count(name, text),
            None => Err(format!(
                "{FRAGMENTS}/{name}: no UTF-8 file; a fragment is {FRAGMENT_FORM}"
            )),
        };
        match counted {
            Ok(count) => sum += count,
            Err(error) => errors.push(error),
        }
    }
    if !files
        .iter()
        .any(|(name, text)| name == FRAGMENTS_GUIDE && text.is_some())
    {
        errors.push(format!(
            "{FRAGMENTS}/{FRAGMENTS_GUIDE} is missing: the folder keeps its own file, so it \
             stands between releases"
        ));
    }
    if errors.is_empty() {
        Ok(sum)
    } else {
        Err(errors)
    }
}

/// The base a guide's folds account for: the figure it records before the fragments
/// (`FOLDED_START`, once) and that figure plus every line a fold appended under `FOLDED`
/// (`` - `+n` words ``), or why the guide holds no such account.
fn folded_base(guide: &str) -> Result<(i64, i64), String> {
    let refused = |why: &str| {
        Err(format!(
            "{FRAGMENTS}/{FRAGMENTS_GUIDE}: {why}; the base is the figure it records before \
             the fragments (`{FOLDED_START}<n>`.`) plus every line a fold appended under \
             `{FOLDED}`"
        ))
    };
    let starts: Vec<_> = guide
        .lines()
        .filter_map(|line| line.strip_prefix(FOLDED_START))
        .collect();
    let [start] = starts.as_slice() else {
        return refused("the figure before the fragments is not recorded once");
    };
    let Some(Ok(start)) = start.strip_suffix("`.").map(str::parse::<i64>) else {
        return refused("the figure before the fragments is no number");
    };
    let Some((_, folded)) = guide.split_once(&format!("\n{FOLDED}\n")) else {
        return refused("no `## Folded` section");
    };
    let mut base = start;
    for line in folded.lines() {
        let Some(rest) = line.strip_prefix("- `") else {
            continue;
        };
        let count = rest.split_once('`').map(|(count, _)| count);
        match count.and_then(fragment_count_text) {
            Some(count) => base += count,
            None => return refused(&format!("`{line}` is no folded line")),
        }
    }
    Ok((start, base))
}

/// A signed count as a fragment and a folded line write it: a sign and a number above zero
/// with no leading zero.
fn fragment_count_text(count: &str) -> Option<i64> {
    let (sign, digits) = match count.split_at_checked(1) {
        Some(("+", digits)) => (1, digits),
        Some(("-", digits)) => (-1, digits),
        _ => return None,
    };
    if digits.is_empty() || digits.starts_with('0') || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse::<i64>().ok().map(|value| sign * value)
}

/// The base held to what the folds account for: the guide's recorded figure is
/// `before`, and the base is it plus every folded line.
fn judge_base(base: usize, before: usize, guide: &str) -> Result<(), String> {
    let (start, folded) = folded_base(guide)?;
    let as_i64 = |n: usize| i64::try_from(n).expect("a count of lines fits an i64");
    if start != as_i64(before) {
        return Err(format!(
            "{FRAGMENTS}/{FRAGMENTS_GUIDE} records {start} item lines before the fragments, \
             where PUBLIC_ITEMS_BEFORE_THE_FRAGMENTS in {THIS} is {before}: neither moves"
        ));
    }
    if folded != as_i64(base) {
        return Err(format!(
            "PUBLIC_ITEMS_BASE in {THIS} is {base}, where the figure before the fragments and \
             every line folded under `{FOLDED}` in {FRAGMENTS}/{FRAGMENTS_GUIDE} sum to \
             {folded}: a change adds a fragment and edits no base; `python3 -B \
             .github/scripts/public_surface.py fold <version>` alone moves it"
        ));
    }
    Ok(())
}

/// The folder's files, each its name and its text (`None` for a folder or a text that is not
/// UTF-8), by name.
fn fragment_files() -> Vec<(String, Option<String>)> {
    let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join(FRAGMENTS);
    let mut files: Vec<_> = fs::read_dir(&folder)
        .unwrap_or_else(|e| panic!("{FRAGMENTS} is unreadable: {e}"))
        .map(|entry| {
            let path = entry.expect("a directory entry").path();
            let name = path
                .file_name()
                .expect("an entry has a name")
                .to_string_lossy()
                .into_owned();
            let text = path
                .is_file()
                .then(|| fs::read_to_string(&path).ok())
                .flatten();
            (name, text)
        })
        .collect();
    files.sort();
    files
}

/// The count held to the budget, refused above it and below it.
fn judge_budget(count: usize, budget: i64) -> Result<(), String> {
    let count = i64::try_from(count).expect("a count of lines fits an i64");
    match count.cmp(&budget) {
        std::cmp::Ordering::Greater => Err(format!(
            "{SNAPSHOT} holds {count} public items, over the budget of {budget} \
             (PUBLIC_ITEMS_BASE in {THIS} and the fragments under {FRAGMENTS}): a new public \
             item is reviewed, and its commit adds a fragment of `+{}` beside the lines it \
             adds, {FRAGMENT_FORM}",
            count - budget
        )),
        std::cmp::Ordering::Less => Err(format!(
            "{SNAPSHOT} holds {count} public items, under the budget of {budget} \
             (PUBLIC_ITEMS_BASE in {THIS} and the fragments under {FRAGMENTS}): the commit \
             that removes an item adds a fragment of `-{}`, or lowers the fragment that \
             overstates, {FRAGMENT_FORM}",
            budget - count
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
    let budget = budget_of(PUBLIC_ITEMS_BASE, &fragment_files())
        .unwrap_or_else(|errors| panic!("{}", errors.join("\n")));
    let count = item_lines(&read(SNAPSHOT));
    if let Err(error) = judge_budget(count, budget) {
        panic!("{error}");
    }
}

#[test]
fn the_base_moves_only_by_a_fold_1187() {
    let guide = read(&format!("{FRAGMENTS}/{FRAGMENTS_GUIDE}"));
    if let Err(error) = judge_base(PUBLIC_ITEMS_BASE, PUBLIC_ITEMS_BEFORE_THE_FRAGMENTS, &guide) {
        panic!("{error}");
    }

    let guide = "# guide\n\n## Folded\n\n### Before the fragments\n\n\
                 PUBLIC_ITEMS_BASE before the fragments: `10`.\n\nwords\n\n\
                 ### 0.9.4\n\n- `+2` Peer::close and its `Debug`\n- `-1` a private Drop\n";
    assert_eq!(judge_base(11, 10, guide), Ok(()));
    // the base raised by hand, with nothing else changed
    let by_hand = judge_base(12, 10, guide).expect_err("the base edited by hand");
    assert!(by_hand.contains("sum to 11"), "{by_hand}");
    // the base and the recorded figure raised together, no line folded
    let raised = guide.replace("fragments: `10`", "fragments: `11`");
    let both = judge_base(12, 10, &raised).expect_err("the recorded figure moved");
    assert!(both.contains("neither moves"), "{both}");
    // a fold's lines appended: the base moves by their sum
    let folded = format!("{guide}\n### 0.9.5\n\n- `+3` three items\n");
    assert_eq!(judge_base(14, 10, &folded), Ok(()));
    for (text, why) in [
        (
            guide.replace("PUBLIC_ITEMS_BASE before", "Before"),
            "not recorded once",
        ),
        (
            format!("{guide}PUBLIC_ITEMS_BASE before the fragments: `10`.\n"),
            "not recorded once",
        ),
        (guide.replace("`10`.", "`ten`."), "no number"),
        (guide.replace("## Folded", "## Kept"), "no `## Folded`"),
        (guide.replace("- `+2`", "- `2`"), "no folded line"),
        (guide.replace("- `+2`", "- `+02`"), "no folded line"),
    ] {
        let error = judge_base(11, 10, &text).expect_err(why);
        assert!(error.contains(why), "{why}: {error}");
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
        over.contains("over the budget") && over.contains("fragment of `+1`"),
        "{over}"
    );

    let removed = "# header\na.rs\t\t\tpub fn one()\n";
    let under = judge_budget(item_lines(removed), 2).expect_err("a budget above the count");
    assert!(
        under.contains("under the budget") && under.contains("fragment of `-1`"),
        "{under}"
    );
}

/// The folder's files as `fragment_files` gives them: the guide and the named fragments.
fn folder(fragments: &[(&str, &str)]) -> Vec<(String, Option<String>)> {
    let mut files = vec![(FRAGMENTS_GUIDE.to_string(), Some("# guide\n".to_string()))];
    files.extend(
        fragments
            .iter()
            .map(|(name, text)| ((*name).to_string(), Some((*text).to_string()))),
    );
    files
}

#[test]
fn the_budget_is_the_base_and_every_fragment_1187() {
    assert_eq!(budget_of(10, &folder(&[])), Ok(10));
    let two = folder(&[
        (
            "20261217T171500Z-peer-close.txt",
            "+2 Peer::close and its Debug\n",
        ),
        (
            "20261217T171600Z-drop-reader.txt",
            "-1 the Drop of a private reader\n",
        ),
    ]);
    assert_eq!(budget_of(10, &two), Ok(11));
    let snapshot = "# header\na\nb\nc\n";
    assert_eq!(judge_budget(item_lines(snapshot), 3), Ok(()));

    // a fragment that overstates is a budget above the count
    let over = folder(&[("20261217T171500Z-peer-close.txt", "+4 Peer::close\n")]);
    let budget = budget_of(0, &over).expect("a fragment in the form");
    let under = judge_budget(item_lines(snapshot), budget).expect_err("a budget above the count");
    assert!(
        under.contains("under the budget") && under.contains(FRAGMENTS),
        "{under}"
    );
    // an item added with no fragment, or one that understates, is over the budget
    let short = folder(&[("20261217T171500Z-peer-close.txt", "+2 Peer::close\n")]);
    let budget = budget_of(0, &short).expect("a fragment in the form");
    let over = judge_budget(item_lines(snapshot), budget).expect_err("an item past the budget");
    assert!(
        over.contains("fragment of `+1`") && over.contains("<YYYYMMDDTHHMMSSZ>-<slug>.txt"),
        "{over}"
    );
}

#[test]
fn a_fragment_out_of_form_or_a_stray_file_is_refused_1187() {
    let name = "20261217T171500Z-peer-close.txt";
    for (file, text, why) in [
        (name, "1 Peer::close\n", "not signed"),
        (name, "+0 Peer::close\n", "above zero"),
        (name, "+01 Peer::close\n", "above zero"),
        (name, "+x Peer::close\n", "above zero"),
        (name, "+ Peer::close\n", "above zero"),
        (name, "+1\n", "no words"),
        (name, "+1 \n", "no words"),
        (name, "+1  Peer::close\n", "no words"),
        (name, "+1 \tPeer::close\n", "no words"),
        (name, "+1 Peer::close", "newline"),
        (
            name,
            "+1 Peer::close\n+1 Peer::open\n",
            "more than one line",
        ),
        (name, "+1 Peer::close\r\n", "more than one line"),
        (name, "", "newline"),
        (
            "20261217T171500Z-peer-close.md",
            "+1 Peer::close\n",
            "not named",
        ),
        ("peer-close.txt", "+1 Peer::close\n", "not named"),
        (
            "20261217-171500Z-peer-close.txt",
            "+1 Peer::close\n",
            "not named",
        ),
        (
            "20261217T171500Z-Peer-close.txt",
            "+1 Peer::close\n",
            "not named",
        ),
        (
            "20261217T171500Z-peer--close.txt",
            "+1 Peer::close\n",
            "not named",
        ),
        ("20261217T171500Z.txt", "+1 Peer::close\n", "not named"),
        ("readme.md", "# a guide\n", "not named"),
    ] {
        let errors = budget_of(5, &folder(&[(file, text)])).expect_err(file);
        assert!(
            errors.len() == 1
                && errors[0].contains(file)
                && errors[0].contains(why)
                && errors[0].contains(FRAGMENT_FORM),
            "{file} {text:?}: {errors:?}"
        );
    }
    let mut sub = folder(&[]);
    sub.push(("20261217T171500Z-peer-close.txt".to_string(), None));
    assert_eq!(budget_of(5, &sub).expect_err("a folder").len(), 1);

    let errors = budget_of(5, &[]).expect_err("the guide gone");
    assert!(
        errors.len() == 1 && errors[0].contains("README.md is missing"),
        "{errors:?}"
    );
}

#[test]
fn a_missing_deny_or_an_allowance_of_the_lint_is_refused_1331() {
    let held = format!("//! docs\n{DENY}\npub mod error;\n");
    assert_eq!(
        lint_sites(LIB, &held),
        <[std::string::String; 0]>::default()
    );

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
        <[std::string::String; 0]>::default()
    );

    let listed = format!("{}\n#[path = \"bignum.rs\"]\nmod bignum;\n", ALLOWED[0].1);
    assert_eq!(
        lint_sites(ALLOWED[0].0, &listed),
        <[std::string::String; 0]>::default()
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
        <[std::string::String; 0]>::default()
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
        <[std::string::String; 0]>::default()
    );
    assert_eq!(
        lint_sites(file, &door(3)),
        <[std::string::String; 0]>::default()
    );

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
        <[std::string::String; 0]>::default()
    );
}
