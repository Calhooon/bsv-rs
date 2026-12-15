//! #910: the migration page from the newest 0.8 release to 0.9.0,
//! `docs/MIGRATION-0.9.md`, held to the tree. Read as text, no feature:
//!
//! - every test a row names as its "after form" exists, and every function it
//!   names stands in that file, so a fix the page gives is one a test compiles;
//! - every `_910` test of `tests/migration_0_9_forms_910.rs` is named by a row,
//!   so the forms file holds no form the page does not give;
//! - every row of the four tables names the change that made it;
//! - table 1 is in the order the page says it is (most dependents met, then
//!   most sites);
//! - the documents a caller reads to move to 0.9.0 point at the page: the
//!   README, an entry of the changelog above the prereleases and the release
//!   notes' README;
//! - every item the appendix names (the semver tool's) has a row in table 1
//!   or 2, save the lints rows 5 and 9 and table 2 name by lint;
//! - the page carries no long dash;
//! - no cell of table 4 that tells a caller how to keep an old answer spells
//!   out a substitute for a door: each code span there is one call at most,
//!   with no closure and no iterator walk.
//!
//! What it does not hold: that a rustc code a row names is the one a compile
//! of the 0.8 form gives today (the page says how those were read), nor that
//! a break not on the page is absent from the tree (the page's sources and
//! counts say how the list was made).

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read(path: &str) -> String {
    std::fs::read_to_string(root().join(path)).unwrap_or_else(|e| panic!("{path}: {e}"))
}

const PAGE: &str = "docs/MIGRATION-0.9.md";
const FORMS: &str = "tests/migration_0_9_forms_910.rs";

/// The table rows of the page: lines opening with `| ` whose cells are
/// not the header or its rule.
fn rows(page: &str) -> Vec<(usize, Vec<String>)> {
    let mut out = Vec::new();
    for (n, line) in page.lines().enumerate() {
        if !line.starts_with("| ") || line.starts_with("|---") || line.starts_with("| #") {
            continue;
        }
        if line.starts_with("| Item |") || line.starts_with("| What changed |") {
            continue;
        }
        out.push((n + 1, cells(line)));
    }
    out
}

/// A row's cells, a `|` inside a code span or after a backslash read as text.
fn cells(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cell = String::new();
    let mut in_code = false;
    let mut chars = line.trim().trim_start_matches('|').chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '`' => {
                in_code = !in_code;
                cell.push(c);
            }
            '\\' if chars.peek() == Some(&'|') => {
                cell.push('|');
                chars.next();
            }
            '|' if !in_code => {
                out.push(cell.trim().to_string());
                cell.clear();
            }
            _ => cell.push(c),
        }
    }
    if !cell.trim().is_empty() {
        out.push(cell.trim().to_string());
    }
    out
}

/// The code spans of a text.
fn spans(text: &str) -> Vec<String> {
    text.split('`')
        .enumerate()
        .filter(|(i, _)| i % 2 == 1)
        .map(|(_, s)| s.to_string())
        .collect()
}

/// The tables whose last cell is an "after form": tables 1 and 2.
fn after_form_cells(page: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut in_after = false;
    for (n, line) in page.lines().enumerate() {
        if line.starts_with('|') && line.contains("| After form |") {
            in_after = true;
            continue;
        }
        if !line.starts_with('|') {
            in_after = false;
            continue;
        }
        if in_after && !line.starts_with("|---") {
            let c = cells(line);
            out.push((n + 1, c.last().cloned().unwrap_or_default()));
        }
    }
    out
}

#[test]
fn every_after_form_the_page_names_is_a_test_that_exists_910() {
    let page = read(PAGE);
    let cells = after_form_cells(&page);
    assert!(
        cells.len() >= 40,
        "the page's after-form cells: {}",
        cells.len()
    );
    let mut failures = Vec::new();
    for (line, cell) in cells {
        if cell == "none needed" {
            continue;
        }
        let mut file: Option<String> = None;
        let mut named = 0;
        for span in spans(&cell) {
            if std::path::Path::new(&span)
                .extension()
                .is_some_and(|ext| ext == "rs")
            {
                let path = Path::new("tests").join(&span);
                if !root().join(&path).is_file() {
                    failures.push(format!("{PAGE}:{line}: no file {}", path.display()));
                }
                file = Some(span);
                named += 1;
            } else if let Some(f) = &file {
                let text = read(&format!("tests/{f}"));
                if !text.contains(&format!("fn {span}(")) {
                    failures.push(format!("{PAGE}:{line}: tests/{f} has no fn {span}"));
                }
            } else {
                failures.push(format!("{PAGE}:{line}: `{span}` names no file before it"));
            }
        }
        if named == 0 {
            failures.push(format!(
                "{PAGE}:{line}: the after-form cell names no test file"
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn every_form_of_the_forms_file_is_named_by_the_page_910() {
    let page = read(PAGE);
    let forms = read(FORMS);
    let named: BTreeSet<String> = after_form_cells(&page)
        .iter()
        .flat_map(|(_, c)| spans(c))
        .collect();
    let mut missing = Vec::new();
    let mut seen = 0;
    for line in forms.lines() {
        let line = line.trim_start();
        let Some(rest) = line
            .strip_prefix("fn ")
            .or_else(|| line.strip_prefix("async fn "))
        else {
            continue;
        };
        let name = rest.split(['(', '<']).next().unwrap();
        if !name.ends_with("_910") {
            continue;
        }
        seen += 1;
        // a compile-only form is named through its `_compiles_910` test
        let compiles = format!("{}_compiles_910", name.trim_end_matches("_910"));
        if !named.contains(name) && !named.contains(&compiles) {
            missing.push(name.to_string());
        }
    }
    assert!(seen >= 25, "the forms file's _910 functions: {seen}");
    assert!(
        missing.is_empty(),
        "forms the page names no row for: {missing:?}"
    );
}

#[test]
fn every_row_names_the_change_that_made_it_910() {
    let page = read(PAGE);
    let mut failures = Vec::new();
    let mut count = 0;
    for (line, cells) in rows(&page) {
        count += 1;
        let names_one = cells.iter().any(|c| {
            c.split(|ch: char| !(ch == '#' || ch.is_ascii_digit()))
                .any(|w| {
                    w.len() > 1 && w.starts_with('#') && w[1..].chars().all(|d| d.is_ascii_digit())
                })
        });
        if !names_one {
            failures.push(format!("{PAGE}:{line}: no change named (`#<issue>`)"));
        }
    }
    assert!(count >= 60, "the page's rows: {count}");
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn table_one_is_ordered_by_dependents_met_then_sites_910() {
    let page = read(PAGE);
    let mut met = Vec::new();
    for line in page.lines() {
        let c = cells(line);
        if c.len() == 8 && c[0].chars().all(|d| d.is_ascii_digit()) {
            let (n, rest) = c[6]
                .split_once(" of 11 (")
                .expect("a Met cell: `N of 11 (S)`");
            let sites = rest.trim_end_matches(')');
            met.push((
                c[0].parse::<usize>().unwrap(),
                n.parse::<u32>().unwrap(),
                sites.parse::<u32>().unwrap(),
            ));
        }
    }
    assert!(met.len() >= 20, "table 1's rows: {}", met.len());
    for (i, w) in met.windows(2).enumerate() {
        assert_eq!(w[0].0, i + 1, "table 1 is numbered from 1 in order");
        assert!(
            (w[0].1, w[0].2) >= (w[1].1, w[1].2),
            "row {} ({} of 11, {} sites) is ahead of row {} ({} of 11, {} sites)",
            w[0].0,
            w[0].1,
            w[0].2,
            w[1].0,
            w[1].1,
            w[1].2
        );
    }
}

#[test]
fn the_documents_a_caller_reads_point_at_the_page_910() {
    let readme = read("README.md");
    assert!(
        readme.contains("(docs/MIGRATION-0.9.md)"),
        "README.md does not link docs/MIGRATION-0.9.md"
    );
    let changelog = read("CHANGELOG.md");
    let above_the_prereleases = changelog
        .split("\n## [0.9.0-beta.12]")
        .next()
        .expect("CHANGELOG.md has the 0.9.0-beta.12 heading");
    assert!(
        above_the_prereleases.contains("(docs/MIGRATION-0.9.md)"),
        "no entry above 0.9.0-beta.12 in CHANGELOG.md links the page"
    );
    let releases = read("docs/releases/README.md");
    assert!(
        releases.contains("(../MIGRATION-0.9.md)"),
        "docs/releases/README.md does not link the page"
    );
}

/// The appendix's lints a row names by its lint, not item by item: the
/// structs and enums made `#[non_exhaustive]` (rows 5 and 9) and the moved
/// implicit discriminants (table 2's `beef_stream::Kind`, `Reason` row).
const LINTS_NAMED_BY_LINT: [&str; 3] = [
    "struct_marked_non_exhaustive",
    "enum_marked_non_exhaustive",
    "enum_no_repr_variant_discriminant_changed",
];

/// The identifiers in the code spans of tables 1 and 2.
fn break_table_identifiers(page: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut table = 0;
    for line in page.lines() {
        if let Some(rest) = line.strip_prefix("## ") {
            table = rest
                .split('.')
                .next()
                .and_then(|n| n.parse::<u32>().ok())
                .unwrap_or(0);
            continue;
        }
        if !(table == 1 || table == 2) || !line.starts_with('|') {
            continue;
        }
        for span in spans(line) {
            for word in span.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
                if !word.is_empty() {
                    out.insert(word.to_string());
                }
            }
        }
    }
    out
}

/// An appendix item's paths: `a::{B, C}` read as `a::B` and `a::C`, the
/// text after a space dropped.
fn appendix_paths(item: &str) -> Vec<String> {
    let item = item.split(' ').next().unwrap_or("");
    match item.split_once("::{") {
        Some((head, rest)) => rest
            .trim_end_matches('}')
            .split(',')
            .map(|leaf| format!("{head}::{}", leaf.trim()))
            .collect(),
        None => vec![item.to_string()],
    }
}

#[test]
fn every_item_the_appendix_names_has_a_row_910() {
    let page = read(PAGE);
    let appendix = page
        .split("## Appendix")
        .nth(1)
        .expect("the page has its appendix");
    let named = break_table_identifiers(&page);
    let mut missing = Vec::new();
    let mut seen = 0;
    for line in appendix.lines() {
        let Some(bullet) = line.strip_prefix("- `") else {
            continue;
        };
        let Some((lint, items)) = bullet.split_once('`') else {
            continue;
        };
        if LINTS_NAMED_BY_LINT.contains(&lint) {
            continue;
        }
        let items = items.split_once("): ").map_or("", |(_, i)| i);
        for span in spans(items) {
            for path in appendix_paths(&span) {
                seen += 1;
                // `Type.field` is named by its type; `a::b::item` by its last
                // segment, or, an item of a module, by the module
                let head = path.split('.').next().unwrap_or("");
                let segments: Vec<&str> = head.split("::").collect();
                let last = segments.last().copied().unwrap_or("");
                let container = segments.iter().rev().nth(1).copied().unwrap_or("");
                let in_module = container.starts_with(|c: char| c.is_ascii_lowercase());
                if !(named.contains(last) || (in_module && named.contains(container))) {
                    missing.push(format!("{lint}: {path}"));
                }
            }
        }
    }
    assert!(seen >= 100, "the appendix's items read: {seen}");
    assert!(
        missing.is_empty(),
        "items the appendix names with no row in table 1 or 2:\n{}",
        missing.join("\n")
    );
}

#[test]
fn the_page_carries_no_long_dash_910() {
    let page = read(PAGE);
    for (n, line) in page.lines().enumerate() {
        assert!(
            !line.contains('\u{2014}') && !line.contains('\u{2013}'),
            "{PAGE}:{}: a long dash",
            n + 1
        );
    }
}

#[test]
fn the_cell_reader_reads_a_bar_in_code_as_text_910() {
    assert_eq!(cells("| a | `x | y` | b\\|c |"), ["a", "`x | y`", "b|c"]);
    assert_eq!(spans("`a.rs` `f_910`; `b.rs`"), ["a.rs", "f_910", "b.rs"]);
}

/// The page's text between a heading opening with `start` and the next
/// heading of its level.
fn section<'a>(page: &'a str, start: &str) -> &'a str {
    let from = page
        .find(start)
        .unwrap_or_else(|| panic!("{PAGE}: no heading `{start}`"));
    let rest = &page[from + start.len()..];
    let end = rest.find("\n## ").unwrap_or(rest.len());
    &rest[..end]
}

/// What a build of six dependents against `beta` at `8dd4d4c2` met and the
/// page did not say (#910's mend): each form a caller wrote is on the row it
/// belongs to with the compiler's opening line and the fix, the malformed
/// sibling hash is an answer of table 4, and the steps say to move after the
/// crates a caller depends on, numbered in order.
#[test]
fn the_page_names_the_forms_its_measurement_against_callers_met_910() {
    let page = read(PAGE);
    let table_one = section(&page, "## 1. Breaks a dependent meets");
    let table_four = section(&page, "## 4. Answers that change with no compile error");
    let steps = section(&page, "## How to move");
    let rows_one: Vec<Vec<String>> = table_one.lines().map(cells).collect();
    let row = |n: &str| -> String {
        rows_one
            .iter()
            .find(|c| c.first().map(String::as_str) == Some(n))
            .unwrap_or_else(|| panic!("table 1 has no row {n}"))
            .join(" | ")
    };
    let mut missing = Vec::new();
    let mut need = |at: &str, text: &str, needle: &str| {
        if !text.contains(needle) {
            missing.push(format!("{at}: {needle}"));
        }
    };
    let one = row("1");
    need(
        "row 1",
        &one,
        "E0615 `attempted to take value of method hash on type &MerklePathLeaf`",
    );
    need(
        "row 1",
        &one,
        "E0609 `no field duplicate on type &MerklePathLeaf`",
    );
    need("row 1", &one, "`leaf.is_txid()`");
    need(
        "row 1",
        &one,
        "E0277 `the trait bound MerkleHash: Default is not satisfied`",
    );
    need("row 1", &one, "`.ok()`");
    need("row 1", &one, "`MerkleHash::from_hex(&text)?`");
    need("row 1", &one, "not 64 hex digits");
    let three = row("3");
    need(
        "row 3",
        &three,
        "E0599 `no method named as_str found for struct Txid`",
    );
    let nine = row("9");
    need("row 9", &nine, "(`&_` for a match through a reference)");
    need("row 9", &nine, "not accepted");
    let ten = row("10");
    need("row 10", &ten, "`overlay::Steak`");
    need(
        "row 10",
        &ten,
        "E0599 `no associated function or constant named new found for struct HashMap<String, AdmittanceInstructions, SeededState>`",
    );
    need("row 10", &ten, "`Steak::default()`");
    need(
        "table 4",
        table_four,
        "A sibling hash written as text that is not 64 hex digits has no leaf",
    );
    need(
        "steps",
        steps,
        "moves after that other crate has a release on 0.9",
    );
    need("steps", steps, "`cargo tree -d`");
    need("steps", steps, "`cargo tree -i bsv-rs@0.8`");
    need("steps", steps, "`[patch.crates-io]`");
    need(
        "steps",
        steps,
        "there are multiple different versions of crate bsv_rs",
    );
    assert!(
        missing.is_empty(),
        "the page does not say:\n{}",
        missing.join("\n")
    );
    let numbers: Vec<u32> = steps
        .lines()
        .filter_map(|l| l.split_once(". ").and_then(|(n, _)| n.parse().ok()))
        .collect();
    assert_eq!(
        numbers,
        (1..=numbers.len() as u32).collect::<Vec<_>>(),
        "the steps' numbers"
    );
    assert!(numbers.len() >= 5, "the steps: {numbers:?}");
}

/// What a build of ten dependents against `beta` at `b2c7d680`, moved with
/// the page's fixes and run under their own tests, met and the page did not
/// say (#910's completion, `docs/lanes/mig-910d.md`): the thirteen answers
/// that changed with no compile error, each a row of table 4 (the heap
/// meter's two causes one row); the breaks the page lacked, each on a row
/// of table 1 or 2 with the compiler's opening line; the five fixes that did
/// not apply as written, each with the form that does and its trap; the
/// steps' order of work, safe replacement and traps; and the scale.
#[test]
fn the_page_names_what_ten_dependents_met_910() {
    let page = read(PAGE);
    let table_one = section(&page, "## 1. Breaks a dependent meets");
    let table_two = section(&page, "## 2. Breaks no listed dependent meets");
    let table_four = section(&page, "## 4. Answers that change with no compile error");
    let steps = section(&page, "## How to move");
    // read as empty where the heading is absent, so the failure names every
    // statement missing
    let scale = if page.contains("## The scale of the move") {
        section(&page, "## The scale of the move")
    } else {
        ""
    };
    let rows_one: Vec<Vec<String>> = table_one.lines().map(cells).collect();
    let row = |n: &str| -> String {
        rows_one
            .iter()
            .find(|c| c.first().map(String::as_str) == Some(n))
            .unwrap_or_else(|| panic!("table 1 has no row {n}"))
            .join(" | ")
    };
    let four_rows: Vec<String> = table_four
        .lines()
        .filter(|l| l.starts_with("| ") && !l.starts_with("| What changed"))
        .map(str::to_string)
        .collect();
    let mut missing = Vec::new();
    // the thirteen changed answers, each by a phrase of its row and the
    // change that made it, on one row of table 4
    let answers: [(&str, &str, &str); 13] = [
        (
            "the spent output held aside",
            "`input.spent_output()`",
            "#1180",
        ),
        (
            "the link meter's onset",
            "up to 616 of them where 0.8.17 refused from 587",
            "#843",
        ),
        (
            "the typed leaf's heap charge",
            "a BUMP leaf its struct alone",
            "`b9569e11`",
        ),
        (
            "a work decline",
            "`Verdict::NotJudged { cause: NotJudgedCause::WorkBudgetExceeded",
            "#378",
        ),
        (
            "the Chronicle opcodes",
            "run at every transaction version",
            "#397",
        ),
        (
            "the last carrying BUMP",
            "`Beef::find_bump` answers the last BUMP",
            "#817",
        ),
        (
            "the order of entries",
            "a child written before its parent is held",
            "#240",
        ),
        ("a stray OP_ENDIF", "`68 68 6a 51` is 4 chunks", "#634"),
        ("an unflagged sibling leaf", "flagged txid or not", "#765"),
        (
            "the wallet's JSON bytes",
            "`InternalizeActionArgs::tx`",
            "#105",
        ),
        ("a format byte", "format byte other than 0, 1 or 2", "#86"),
        (
            "the admin token's decode",
            "`overlay::decode_overlay_admin_token` is",
            "#544",
        ),
        (
            "an abort's txid text",
            "`AbortAcceptance::txid` (text on a 0.9.0 prerelease)",
            "#843",
        ),
    ];
    for (what, phrase, change) in answers {
        if !four_rows
            .iter()
            .any(|r| r.contains(phrase) && r.contains(change))
        {
            missing.push(format!("table 4, {what}: {phrase} ({change})"));
        }
    }
    let mut need = |at: &str, text: &str, needle: &str| {
        if !text.contains(needle) {
            missing.push(format!("{at}: {needle}"));
        }
    };
    // the breaks the page lacked
    for needle in [
        "`AbortAcceptance::txid` (on a 0.9.0 prerelease",
        "E0277 `the trait bound Txid: From<&str> is not satisfied`",
        "`Error::TransactionNotJudged { txid, .. }` (on a 0.9.0 prerelease",
        "E0308 `expected Box<Txid>, found String`",
    ] {
        need("table 2", table_two, needle);
    }
    let three = row("3");
    for needle in [
        "E0277 `the trait bound Txid: serde::Serialize is not satisfied`",
        "E0277 `the trait bound Txid: Default is not satisfied`",
        "E0277 `the trait bound &Txid: Pattern is not satisfied`",
        "E0608 `cannot index into a value of type Txid`",
        "`Txid::from_hex(&text).ok().and_then(|t| beef.find_txid(t))`",
    ] {
        need("row 3", &three, needle);
    }
    let twenty = row("20");
    for needle in [
        "E0277 `the trait bound Txid: AsRef<[u8]> is not satisfied`",
        "E0277 `the trait bound Txid: TryFrom<Vec<u8>> is not satisfied`",
        "`o.txid.to_string()`",
        "`o.txid.to_display_bytes().to_vec()`",
        "`Txid::from_display_bytes(bytes.as_slice().try_into()?)`",
    ] {
        need("row 20", &twenty, needle);
    }
    // the fixes that did not apply as written
    let one = row("1");
    need(
        "row 1",
        &one,
        "`*leaf = MerklePathLeaf::new_txid(leaf.offset, txid)`",
    );
    need(
        "row 1",
        &one,
        "`beef.edit_bump(i, |p| p.contains_and_mark(txid))?`",
    );
    let seven = row("7");
    for needle in [
        "E0599 `no method named retain found for reference &[BeefTx]`",
        "`retain_txs(|e| ..)`",
        "`retain_bumps(|i, b| ..)`",
        "`edit_bump(i, |b| ..)?`",
        "`beef.set_bump_index(txid, index)?`",
        "`merge_raw_tx(raw, index)?`",
        "`retain_bumps` re-points every entry itself",
    ] {
        need("row 7", &seven, needle);
    }
    need("row 9", &row("9"), "the wildcard trap");
    need("row 9", &row("9"), "`Verdict::NotJudged");
    need(
        "row 12",
        &row("12"),
        "or `.ok()` where a text that is no txid was an answer",
    );
    need(
        "row 6",
        &row("6"),
        "`input.source_txid = input.source_txid.or_else(|| input.get_source_txid().ok())`",
    );
    // the steps and the scale
    need("steps", steps, "`cargo update -p bsv-rs --precise 0.8.17`");
    need(
        "steps",
        steps,
        "a safe search and replace where the field is read",
    );
    need("steps", steps, "Mind the three traps");
    need("scale", scale, "3,758 compile errors");
    need("scale", scale, "Ten rows of table 1 carry 97 percent");
    need("scale", scale, "No additive item removes them");
    assert!(
        missing.is_empty(),
        "the page does not say:\n{}",
        missing.join("\n")
    );
}

/// The calls a code span makes: each `(` opened right after a name, the
/// variant constructors `Some`, `Ok` and `Err` not counted.
fn calls_in(span: &str) -> usize {
    let bytes = span.as_bytes();
    let mut count = 0;
    for (i, b) in bytes.iter().enumerate() {
        if *b != b'(' || i == 0 {
            continue;
        }
        let name: String = span[..i]
            .chars()
            .rev()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        if !name.is_empty() && !["Some", "Ok", "Err"].contains(&name.as_str()) {
            count += 1;
        }
    }
    count
}

/// A cell that tells a caller how to keep or restore an old answer points at
/// this crate's door and never spells out a hand-written substitute for one
/// (a substitute a caller copies leaves out the rules the door applies): in
/// table 4's "To keep the old answer" cells, each code span makes one call at
/// most, with no closure and no iterator walk. RED on the page before the
/// `Beef::find_bump` row pointed at its door, and before two more cells
/// named their doors where they wrote a chain of calls.
#[test]
fn no_restore_cell_spells_out_a_substitute_for_a_door_910() {
    let page = read(PAGE);
    let table_four = section(&page, "## 4. Answers that change with no compile error");
    let mut checked = 0;
    let mut refused = Vec::new();
    for line in table_four.lines() {
        if !line.starts_with("| ") || line.starts_with("| What changed") {
            continue;
        }
        let c = cells(line);
        let keep = c
            .get(2)
            .unwrap_or_else(|| panic!("a table 4 row of fewer than four cells: {line}"));
        checked += 1;
        for span in spans(keep) {
            if calls_in(&span) > 1 || span.contains('|') || span.contains(".iter()") {
                refused.push(format!("`{span}` in the row opening {:.60}", c[0]));
            }
        }
    }
    assert_eq!(checked, 41, "table 4's rows read");
    assert!(
        refused.is_empty(),
        "a restore cell spells out a substitute; point at the door:\n{}",
        refused.join("\n")
    );
}

#[test]
fn the_call_count_reads_one_call_and_refuses_a_chain_910() {
    assert_eq!(calls_in("beef.set_bump_index(txid, None)?"), 1);
    assert_eq!(
        calls_in("StorageDownloaderConfig::with_timeout_ms(Some(30_000))"),
        1
    );
    assert_eq!(calls_in("Error::TransportFault { .. }"), 0);
    assert_eq!(calls_in("a(b().c())"), 3);
}
