//! The migration page held to the changelog of 0.9.0: every entry of the
//! `[0.9.0]` section of `CHANGELOG.md` and of every `[0.9.0-` prerelease
//! section is classed in `docs/MIGRATION-0.9-CLASSES.tsv`, every entry
//! classed as an answer that changes with no compile error names its row of
//! table 4 or table 5 of `docs/MIGRATION-0.9.md`, and every entry classed as
//! a compile error names its row of table 1 or 2. Read as text, no feature.
//!
//! The sections held are those of 0.9.0 and its prereleases alone, named in
//! `held_section`: the `[0.9.1]` section and every later one are outside it,
//! since a later release's changed answers are its own entries' migration
//! lines. An entry is a `### ` heading of a held section, the `### Notes`
//! headings (an entry's parity note) and the headings of the generated line
//! summary block (copies of the page's rows and of the prereleases' entries)
//! excepted. A line of the classes file is `<version>` TAB `<class>` TAB
//! `<heading>`, and for the classes `silent` and `compile` a fourth field.
//! The classes:
//!
//! - `none`: no answer a caller gets changes between 0.8.17 and 0.9.0 (a
//!   change to CI, the documents, the tests, a move of code, an addition, a
//!   fix 0.8.17 already carries, a change to an item 0.8.17 does not have);
//! - `compile`: the caller's 0.8.17 code stops compiling; the fourth field
//!   is a phrase of the item cell of its row of table 1 or 2, or, for a break
//!   those tables do not carry, `no row: ` and the reason;
//! - `silent`: the caller's code compiles and an answer changes (a value, a
//!   verdict, an error's variant or words, a wire byte, a default, a
//!   refusal); the fourth field is a phrase of the first cell of its row of
//!   table 4 or table 5.
//!
//! So an entry with no class fails here, and so does one classed `silent`
//! or `compile` whose row the page does not carry, and a row of table 5 that
//! no `silent` line names.
//!
//! What it does not hold: that an entry's class is right (each class is a
//! reading of the entry against both releases' sources, written in the
//! classes file), nor that a row's words are true (table 5 says, row by row,
//! how a run on both releases shows it, and which clauses were read alone).

use std::collections::BTreeMap;
use std::path::PathBuf;

const CHANGELOG: &str = "CHANGELOG.md";
const PAGE: &str = "docs/MIGRATION-0.9.md";
const CLASSES: &str = "docs/MIGRATION-0.9-CLASSES.tsv";

/// The prefix of a `compile` line's fourth field for a break tables 1 and 2
/// do not carry.
const NO_ROW: &str = "no row: ";

fn read(path: &str) -> String {
    let at = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(path);
    std::fs::read_to_string(&at).unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// The changelog sections held: `[0.9.0]` and every `[0.9.0-` prerelease.
fn held_section(version: &str) -> bool {
    version == "0.9.0" || version.starts_with("0.9.0-")
}

/// The entries of every held section: `(version, heading)`, counted, so a
/// heading that stands twice in one section is classed twice.
fn entries(changelog: &str) -> BTreeMap<(String, String), usize> {
    let mut out = BTreeMap::new();
    let mut version: Option<String> = None;
    let mut generated = false;
    for line in changelog.lines() {
        // the line summary block restates the page's rows and the
        // prereleases' breaking entries; its headings are copies, not entries
        if line.starts_with("<!-- line-summary") {
            generated = !line.starts_with("<!-- line-summary end");
            continue;
        }
        if generated {
            continue;
        }
        if let Some(rest) = line.strip_prefix("## ") {
            version = rest
                .strip_prefix('[')
                .and_then(|r| r.split(']').next())
                .filter(|v| held_section(v))
                .map(str::to_string);
            continue;
        }
        let (Some(v), Some(heading)) = (&version, line.strip_prefix("### ")) else {
            continue;
        };
        if heading.starts_with("Notes") {
            continue;
        }
        *out.entry((v.clone(), plain(heading))).or_insert(0) += 1;
    }
    out
}

/// A heading as the classes file writes it: trimmed, a long dash written
/// `--` (the file carries none).
fn plain(heading: &str) -> String {
    heading.trim().replace('\u{2014}', "--")
}

struct Class {
    line: usize,
    version: String,
    class: String,
    heading: String,
    row: Option<String>,
}

fn classes(text: &str) -> Vec<Class> {
    text.lines()
        .enumerate()
        .filter(|(_, l)| !l.is_empty() && !l.starts_with('#'))
        .map(|(n, l)| {
            let f: Vec<&str> = l.split('\t').collect();
            assert!(
                f.len() == 3 || f.len() == 4,
                "{CLASSES}:{}: three or four tab-separated fields, found {}",
                n + 1,
                f.len()
            );
            Class {
                line: n + 1,
                version: f[0].to_string(),
                class: f[1].to_string(),
                heading: plain(f[2]),
                row: f.get(3).map(std::string::ToString::to_string),
            }
        })
        .collect()
}

/// A section of the page, from its heading to the next `## ` heading.
fn section<'a>(page: &'a str, heading: &str) -> &'a str {
    let start = page
        .find(heading)
        .unwrap_or_else(|| panic!("the page has its section `{heading}`"));
    let rest = &page[start..];
    let end = rest[3..].find("\n## ").map_or(rest.len(), |i| i + 3);
    &rest[..end]
}

/// The cell `at` (counted from 0) of every table row of a section, the
/// header and its rule left out.
fn cells_at(section: &str, at: usize) -> Vec<String> {
    section
        .lines()
        .filter(|l| l.starts_with("| ") && !l.starts_with("|---"))
        .filter(|l| {
            !(l.starts_with("| What changed") || l.starts_with("| #") || l.starts_with("| Item"))
        })
        .map(|l| l[2..].split(" | ").nth(at).unwrap_or("").to_string())
        .collect()
}

/// The first cells of the rows of tables 4 and 5: the answers that change.
fn answer_rows(page: &str) -> Vec<String> {
    let mut out = cells_at(section(page, "## 4. "), 0);
    out.extend(cells_at(section(page, "## 5. "), 0));
    out
}

/// The item cells of the rows of tables 1 and 2: the breaks.
fn break_rows(page: &str) -> Vec<String> {
    let mut out = cells_at(section(page, "## 1. "), 1);
    out.extend(cells_at(section(page, "## 2. "), 0));
    out
}

fn names_a_row(phrase: &str, rows: &[String]) -> bool {
    phrase.len() >= 12 && rows.iter().any(|r| r.contains(phrase))
}

/// What is wrong with a classing of the changelog's entries against the
/// page: an entry unclassed or classed more often than it stands, a class
/// line naming no entry, an unknown class, a `silent` entry whose row tables
/// 4 and 5 do not carry, and a `compile` entry whose row tables 1 and 2 do
/// not carry (and that says no reason why), and a row of table 5 that no
/// `silent` line names.
fn judge(changelog: &str, classes_text: &str, page: &str) -> Vec<String> {
    let mut left = entries(changelog);
    let answers = answer_rows(page);
    let breaks = break_rows(page);
    let mut wrong = Vec::new();
    for c in classes(classes_text) {
        let at = format!("{CLASSES}:{}", c.line);
        match (c.class.as_str(), &c.row) {
            ("none", None) => {}
            ("none", Some(_)) => wrong.push(format!("{at}: a `none` line names no row")),
            ("silent", Some(p)) if names_a_row(p, &answers) => {}
            ("silent", Some(p)) => wrong.push(format!(
                "{at}: no row of table 4 or 5 has a first cell holding `{p}` (at least 12 bytes)"
            )),
            ("silent", None) => {
                wrong.push(format!("{at}: a `silent` line names its row of table 4 or 5"));
            }
            ("compile", Some(p)) if names_a_row(p, &breaks) => {}
            ("compile", Some(p)) if p.len() > NO_ROW.len() + 12 && p.starts_with(NO_ROW) => {}
            ("compile", Some(p)) => wrong.push(format!(
                "{at}: no row of table 1 or 2 has an item cell holding `{p}` (at least 12 bytes), and it is no `{NO_ROW}` reason"
            )),
            ("compile", None) => {
                wrong.push(format!("{at}: a `compile` line names its row of table 1 or 2"));
            }
            (other, _) => wrong.push(format!("{at}: unknown class `{other}`")),
        }
        let key = (c.version.clone(), c.heading.clone());
        match left.get_mut(&key) {
            Some(n) if *n > 0 => *n -= 1,
            _ => wrong.push(format!(
                "{at}: no entry `### {}` stands in `[{}]` (or it is classed more often than it stands)",
                c.heading, c.version
            )),
        }
    }
    let silent: Vec<String> = classes(classes_text)
        .into_iter()
        .filter(|c| c.class == "silent")
        .filter_map(|c| c.row)
        .collect();
    for row in cells_at(section(page, "## 5. "), 0) {
        if !silent.iter().any(|p| row.contains(p.as_str())) {
            wrong.push(format!(
                "table 5 row `{row}`: no `silent` line of {CLASSES} names it"
            ));
        }
    }
    for ((version, heading), n) in left {
        for _ in 0..n {
            wrong.push(format!(
                "unclassed: `[{version}]` `### {heading}`: add a line to {CLASSES} (`none`, `compile` with its row of table 1 or 2, or `silent` with its row of table 4 or 5)"
            ));
        }
    }
    wrong
}

#[test]
fn every_entry_of_0_9_0_is_classed_and_every_changed_answer_or_break_has_its_row() {
    let wrong = judge(&read(CHANGELOG), &read(CLASSES), &read(PAGE));
    assert!(
        wrong.is_empty(),
        "{} finding(s):\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}

#[test]
fn the_classes_cover_0_9_0_and_its_prereleases() {
    let counted: usize = entries(&read(CHANGELOG)).values().sum();
    assert!(counted >= 582, "the entries of 0.9.0's sections: {counted}");
    let silent = classes(&read(CLASSES))
        .iter()
        .filter(|c| c.class == "silent")
        .count();
    assert!(silent >= 40, "entries classed `silent`: {silent}");
}

/// Table 5's nonce row, which says how many nonces 0.8.17 issued 0.9
/// refuses, names the door that keeps a host's own such nonces (#1503) in
/// its cell on keeping the old answer, and that door stands in the public
/// surface. RED on the page before the row named it.
#[test]
fn the_nonce_row_names_the_opt_in_for_a_hosts_own_earlier_nonces_1503() {
    let page = read(PAGE);
    let row = section(&page, "## 5. ")
        .lines()
        .find(|l| l.starts_with("| Nonces are issued"))
        .unwrap_or_else(|| panic!("table 5 has its nonce row"));
    let keep = row[2..].split(" | ").nth(2).unwrap_or("");
    for door in [
        "`verify_nonce_with_options`",
        "`NonceVerifyOptions::accepting_legacy_hmac_key_encoding`",
    ] {
        assert!(
            keep.contains(door),
            "the nonce row's cell on keeping the old answer names {door}: {keep}"
        );
    }
    let surface = read("docs/public-surface.txt");
    for item in [
        "pub async fn verify_nonce_with_options<",
        "impl NonceVerifyOptions\t\tpub fn accepting_legacy_hmac_key_encoding(",
    ] {
        assert!(surface.contains(item), "the public surface has `{item}`");
    }
}

/// The page states the classes' counts and how table 5's rows were shown;
/// each figure is measured from the two files.
#[test]
fn the_page_states_the_counts_of_its_classes_and_of_table_5() {
    let page = read(PAGE);
    let all = classes(&read(CLASSES));
    let count = |class: &str| all.iter().filter(|c| c.class == class).count();
    let no_row = all
        .iter()
        .filter(|c| c.class == "compile" && c.row.as_deref().is_some_and(|r| r.starts_with(NO_ROW)))
        .count();
    let classed = format!(
        "{} entries, {} of the first kind, {} of the second ({} of them with no row, each with its reason) and {} of the third",
        all.len(),
        count("none"),
        count("compile"),
        no_row,
        count("silent")
    );
    assert!(page.contains(&classed), "the page states `{classed}`");
    let shown = cells_at(section(&page, "## 5. "), 4);
    let by = |cell: &str| {
        shown
            .iter()
            .filter(|c| c.trim_end_matches(" |") == cell)
            .count()
    };
    let (whole, part, read_only) = (
        by("run"),
        by("run; a part read, not run"),
        by("read, not run"),
    );
    assert_eq!(
        whole + part + read_only,
        shown.len(),
        "every row of table 5 says how it was shown: {shown:?}"
    );
    let rows = format!(
        "{} rows: {whole} wholly run, {part} run with a part read, not run, and {read_only} read, not run.",
        shown.len()
    );
    assert!(page.contains(&rows), "the page states `{rows}`");
}

#[test]
fn an_unclassed_entry_or_a_missing_row_is_named() {
    let changelog = "## [Unreleased]\n\n### Fixed: ignored (#1)\n\n## [0.9.1] - 2026-02-01\n\n\
                     ### Fixed: a later release (#5)\n\n## [0.9.0] - 2026-01-01\n\n\
                     ### Fixed: a refusal moves (#2)\n\nbody\n\n### Notes: cross-SDK parity\n\n\
                     ### CI: a job (#3)\n\n### Changed (breaking): a field is a method (#6)\n\n\
                     <!-- line-summary 0.9.0 begin -->\n\n### Changed (breaking): a copy (#2)\n\n<!-- line-summary end -->\n\n\
                     ## [0.9.0-beta.1] - 2025-12-01\n\n### Fixed: a word moves (#7)\n\n\
                     ## [0.8.99] - 2026-01-01\n\n### Fixed: older (#4)\n";
    let page = "## 1. Breaks a dependent meets\n\n\
                | # | Item | Written | rustc | Fix | Change | Met | After |\n\
                |---|---|---|---|---|---|---|---|\n\
                | 1 | `Transaction`'s four fields | a | b | c | #6 | 1 | d |\n\n\
                ## 2. Breaks no listed dependent meets\n\n\
                | Item | Written | Fix | Change |\n|---|---|---|---|\n\n\
                ## 4. Answers that change with no compile error\n\n\
                | What changed | For which input | To keep the old answer | Change |\n\
                |---|---|---|---|\n\
                | A refusal moves to another word | x | none | #2 |\n\n\
                ## 5. Answers found by a sweep of the changelog\n\n\
                | What changed | For which input | To keep the old answer | Change | Shown by |\n\
                |---|---|---|---|---|\n\
                | A word moves to another sentence | x | none | #7 | run |\n\n## How\n";
    let whole = "0.9.0\tsilent\tFixed: a refusal moves (#2)\tA refusal moves to another\n\
                 0.9.0\tnone\tCI: a job (#3)\n\
                 0.9.0\tcompile\tChanged (breaking): a field is a method (#6)\t`Transaction`'s four fields\n\
                 0.9.0-beta.1\tsilent\tFixed: a word moves (#7)\tA word moves to another sentence\n";
    assert_eq!(
        judge(changelog, whole, page),
        <[std::string::String; 0]>::default()
    );

    // an entry of a held section with no class is named; one of `[0.9.1]`
    // is outside the held sections and needs none
    let unclassed = whole.replace("0.9.0\tnone\tCI: a job (#3)\n", "");
    let wrong = judge(changelog, &unclassed, page);
    assert_eq!(wrong.len(), 1, "{wrong:?}");
    assert!(wrong[0].starts_with("unclassed: `[0.9.0]` `### CI: a job (#3)`"));
    let later = format!("{whole}0.9.1\tnone\tFixed: a later release (#5)\n");
    assert_eq!(judge(changelog, &later, page).len(), 1);

    // a `silent` line whose row neither table 4 nor table 5 carries (and so
    // the row of table 5 it named before is named by no line)
    let no_row = whole.replace(
        "A word moves to another sentence",
        "A word stays where it was",
    );
    let wrong = judge(changelog, &no_row, page);
    assert_eq!(wrong.len(), 2, "{wrong:?}");
    assert!(wrong[0].contains("no row of table 4 or 5"));
    assert!(wrong[1].starts_with("table 5 row `A word moves to another sentence`"));

    // a `compile` line with no row, or a row tables 1 and 2 do not carry
    let compile_bare = whole.replace("\t`Transaction`'s four fields", "");
    let wrong = judge(changelog, &compile_bare, page);
    assert_eq!(wrong.len(), 1, "{wrong:?}");
    assert!(wrong[0].contains("names its row of table 1 or 2"));
    let compile_wrong = whole.replace("`Transaction`'s four fields", "`Beef`'s four fields");
    let wrong = judge(changelog, &compile_wrong, page);
    assert_eq!(wrong.len(), 1, "{wrong:?}");
    assert!(wrong[0].contains("no row of table 1 or 2"));
    let compile_reason = whole.replace(
        "`Transaction`'s four fields",
        "no row: the tables are the released section's",
    );
    assert_eq!(
        judge(changelog, &compile_reason, page),
        <[std::string::String; 0]>::default()
    );

    // a row of table 5 that no `silent` line names
    let unnamed = page.replace(
        "| A word moves to another sentence |",
        "| A word moves to another sentence | x | none | #7 | run |\n| A row no line names |",
    );
    let wrong = judge(changelog, whole, &unnamed);
    assert_eq!(wrong.len(), 1, "{wrong:?}");
    assert!(wrong[0].starts_with("table 5 row `A row no line names`"));

    // a class line that names no entry
    let stray = format!("{whole}0.9.0\tnone\tFixed: older (#4)\n");
    assert_eq!(judge(changelog, &stray, page).len(), 1);
}
