//! The speed loop's record keeps its form (#1183).
//!
//! `docs/SPEED-LOOP.md` is the one document every speed change of this crate
//! is entered in: a rule, and a table of one row an entry. Read as text:
//!
//! - the table's header is the eight columns, and every entry row has every
//!   column, none empty (a cell with no value yet reads `not measured`);
//! - a date is `YYYY-MM-DD`, a month of 1 to 12 and a day of 1 to 31, and the
//!   rows stand oldest at the top;
//! - the table's section says the day the record opens on, and no entry is
//!   dated before it;
//! - a verdict is one of the rule's four words, and the rule's own table
//!   defines exactly those four;
//! - a kept entry, and a reverted one, names its pull request, its two
//!   commits, its figures (a percent; an entry kept on an allocation pin
//!   alone writes the count's change as a percent beside the counts) and
//!   where its raw runs live; a declined
//!   one carries its figures or opens them with `not a speed change`;
//! - the share and the floor the rule states are the comparison tool's
//!   constants (`MARGIN`, `FLOOR_NS` of `tools/bench-compare/src/main.rs`);
//! - the rule judges each side by the least of its three link layouts,
//!   naming `tools/bench-compare --layouts 3 --ab`, and the tool parses
//!   `--layouts` (#1346);
//! - each of the six issues the loop opens with has an entry whose Change
//!   cell opens with its number (an entry that names the issue in passing
//!   is not that issue's entry);
//! - `benches/README.md`, `benches/CLAUDE.md`, the root guide and
//!   the tests' guide (this binary's row, `tests/rows/arch_speed_loop_record_1183.md`) point
//!   at the record.
//!
//! `a_record_out_of_form_is_refused_1183` plants each refusal above on the
//! tree's own document, so a check that is taken out of `refusals` turns it
//! red.
//!
//! What it does not hold: that a figure is the measurement of a run (the
//! entry names where its runs live; a reader compares), or that a pull
//! request named exists.

#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

use std::path::Path;

/// The record.
const RECORD: &str = "docs/SPEED-LOOP.md";

/// The table's header line, cell for cell.
const COLUMNS: [&str; 8] = [
    "Date",
    "Change",
    "Rows claimed",
    "A",
    "B",
    "Figures",
    "Verdict",
    "Raw runs",
];

/// The rule's words for a verdict.
const VERDICTS: [&str; 4] = ["KEEP", "REVERT", "DECLINE", "OPEN"];

/// A cell with no value yet.
const ABSENT: &str = "not measured";

/// How a figures cell opens for a change the loop does not decide.
const NOT_SPEED: &str = "not a speed change";
/// The judgement over layouts the rule names (#1346).
const LAYOUTS_AB: &str = "`tools/bench-compare --layouts 3 --ab`";

/// How the table's section says the day the record holds entries from.
const OPENS: &str = "The record opens on ";

/// The issues whose opening measurement the loop starts with (#1183's list).
const OPENING: [&str; 6] = ["#90", "#91", "#92", "#93", "#514", "#601"];

fn read(file: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(file);
    std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("{}: {e}", path.display()))
        .replace("\r\n", "\n")
}

/// The text of the section under `heading`, to the next `## ` heading.
fn section<'a>(doc: &'a str, heading: &str) -> Option<&'a str> {
    let at = doc.find(heading)?;
    let rest = &doc[at + heading.len()..];
    Some(rest.split("\n## ").next().unwrap_or(rest))
}

/// The cells of a table line, trimmed; `None` for a line that is no table row.
fn cells(line: &str) -> Option<Vec<String>> {
    let inner = line.trim().strip_prefix('|')?.strip_suffix('|')?;
    Some(inner.split('|').map(|c| c.trim().to_string()).collect())
}

/// The table lines of `text` (header, rule line and rows), in order.
fn table(text: &str) -> Vec<Vec<String>> {
    text.lines().filter_map(cells).collect()
}

fn is_rule_line(row: &[String]) -> bool {
    row.iter()
        .all(|c| !c.is_empty() && c.chars().all(|ch| ch == '-' || ch == ':'))
}

fn is_date(text: &str) -> bool {
    let b = text.as_bytes();
    b.len() == 10
        && b.iter().enumerate().all(|(i, c)| {
            if i == 4 || i == 7 {
                *c == b'-'
            } else {
                c.is_ascii_digit()
            }
        })
        && (1..=12).contains(&text[5..7].parse::<u8>().unwrap_or(0))
        && (1..=31).contains(&text[8..10].parse::<u8>().unwrap_or(0))
}

/// Whether `cell` names a commit: a code span of 7 to 40 lower-case hex digits.
fn names_a_commit(cell: &str) -> bool {
    cell.split('`').skip(1).step_by(2).any(|span| {
        (7..=40).contains(&span.len())
            && span
                .chars()
                .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
    })
}

/// Whether `cell` names a pull request: `pull request #<digits>`.
fn names_a_pull_request(cell: &str) -> bool {
    cell.match_indices("pull request #").any(|(at, needle)| {
        cell[at + needle.len()..]
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_digit())
    })
}

/// Whether `cell` opens with the issue `issue` (`#90`, never `#901`): the
/// entry made for an issue, not one that names it in passing.
fn opens_with_issue(cell: &str, issue: &str) -> bool {
    cell.strip_prefix(issue)
        .is_some_and(|rest| !rest.starts_with(|c: char| c.is_ascii_digit()))
}

/// The value of `const <name>: f64 = <value>;` in the tool's source.
fn tool_constant(source: &str, name: &str) -> f64 {
    let needle = format!("const {name}: f64 = ");
    let at = source
        .find(&needle)
        .unwrap_or_else(|| panic!("the comparison tool declares {name}"));
    let rest = &source[at + needle.len()..];
    let value = rest.split(';').next().expect("a constant ends");
    value
        .trim()
        .parse()
        .unwrap_or_else(|e| panic!("{name} = {value}: {e}"))
}

/// Every way `doc` departs from the record's form; `tool` is the comparison
/// tool's source.
fn refusals(doc: &str, tool: &str) -> Vec<String> {
    let mut out = Vec::new();

    // The rule: its verdict table and the tool's figures.
    match section(doc, "## The rule") {
        None => out.push("the record has no `## The rule` section".to_string()),
        Some(rule) => {
            let defined: Vec<String> = table(rule)
                .into_iter()
                .filter(|row| !is_rule_line(row) && row.first().is_some_and(|c| c != "Verdict"))
                .filter_map(|row| row.first().cloned())
                .collect();
            let expected: Vec<String> = VERDICTS.iter().map(|v| format!("`{v}`")).collect();
            if defined != expected {
                out.push(format!(
                    "the rule defines the verdicts {defined:?}, not {expected:?}"
                ));
            }
            let share = format!("{:.0}%", tool_constant(tool, "MARGIN") * 100.0);
            let floor = format!("{:.0} ns", tool_constant(tool, "FLOOR_NS"));
            let stated = format!("a median over +{share} and over {floor}");
            if !rule.contains(&stated) {
                out.push(format!("the rule does not state the tool's rule: {stated}"));
            }
            let win = format!("by more than {share} and by more than {floor}");
            if !rule.contains(&win) {
                out.push(format!("the rule's `KEEP` does not read: {win}"));
            }
            // Each side in three layouts, a row read at its least (#1346), by the tool's option.
            if !rule.contains(LAYOUTS_AB) || !rule.contains("the least of its three") {
                out.push(format!(
                    "the rule does not judge each side by the least of its three layouts: {LAYOUTS_AB}"
                ));
            }
            if !tool.contains("\"--layouts\" =>") {
                out.push("the comparison tool takes no `--layouts`".to_string());
            }
            if !rule.contains("rule 13") {
                out.push("the rule does not send a trade of safety to rule 13".to_string());
            }
        }
    }

    // The table.
    let Some(body) = section(doc, "## The table") else {
        out.push("the record has no `## The table` section".to_string());
        return out;
    };
    let lines = table(body);
    if lines.first().map(Vec::as_slice) != Some(&COLUMNS.map(String::from)[..]) {
        out.push(format!("the table's header is not {COLUMNS:?}"));
    }
    let rows: Vec<&Vec<String>> = lines
        .iter()
        .skip(1)
        .filter(|row| !is_rule_line(row))
        .collect();
    if rows.is_empty() {
        out.push("the table holds no entry".to_string());
    }
    let opens = body
        .split_once(OPENS)
        .and_then(|(_, rest)| rest.get(..10))
        .filter(|day| is_date(day));
    if opens.is_none() {
        out.push(format!(
            "the table's section does not say `{OPENS}<YYYY-MM-DD>`"
        ));
    }
    let mut last_date = String::new();
    for (n, row) in rows.iter().enumerate() {
        let n = n + 1;
        if row.len() != COLUMNS.len() {
            out.push(format!(
                "entry {n} has {} cells, not {}",
                row.len(),
                COLUMNS.len()
            ));
            continue;
        }
        for (cell, column) in row.iter().zip(COLUMNS) {
            if cell.is_empty() {
                out.push(format!("entry {n} has an empty `{column}` cell"));
            }
        }
        let (date, change, a, b, figures, verdict, runs) = (
            &row[0], &row[1], &row[3], &row[4], &row[5], &row[6], &row[7],
        );
        if !is_date(date) {
            out.push(format!("entry {n}'s date `{date}` is not YYYY-MM-DD"));
        } else if opens.is_some_and(|day| date.as_str() < day) {
            out.push(format!(
                "entry {n} ({date}) is dated before the day the record opens on"
            ));
        } else if *date < last_date {
            out.push(format!("entry {n} ({date}) stands under a later entry"));
        } else {
            last_date.clone_from(date);
        }
        let word = verdict
            .strip_prefix('`')
            .and_then(|v| v.strip_suffix('`'))
            .unwrap_or("");
        if !VERDICTS.contains(&word) {
            out.push(format!(
                "entry {n}'s verdict {verdict} is none of the rule's words"
            ));
            continue;
        }
        if word == "KEEP" || word == "REVERT" {
            if !names_a_pull_request(change) {
                out.push(format!("entry {n} is `{word}` and names no pull request"));
            }
            if !names_a_commit(a) || !names_a_commit(b) {
                out.push(format!(
                    "entry {n} is `{word}` and does not name its two commits"
                ));
            }
            if !figures.contains('%') {
                out.push(format!("entry {n} is `{word}` and carries no figures"));
            }
            if runs == ABSENT {
                out.push(format!(
                    "entry {n} is `{word}` and does not say where its runs live"
                ));
            }
        }
        if word == "DECLINE" && !figures.contains('%') && !figures.starts_with(NOT_SPEED) {
            out.push(format!(
                "entry {n} is `DECLINE` with neither figures nor `{NOT_SPEED}`"
            ));
        }
    }
    for issue in OPENING {
        let entered = rows.iter().any(|row| {
            row.get(1)
                .is_some_and(|change| opens_with_issue(change, issue))
        });
        if !entered {
            out.push(format!("no entry opens with {issue}"));
        }
    }
    out
}

fn tool() -> String {
    read("tools/bench-compare/src/main.rs")
}

#[test]
fn every_entry_of_the_speed_record_has_every_column_and_a_verdict_of_the_rule_1183() {
    let found = refusals(&read(RECORD), &tool());
    assert!(found.is_empty(), "{RECORD}:\n{}", found.join("\n"));
}

/// The record with `from` replaced by `to`, once; the plant must take.
fn planted(doc: &str, from: &str, to: &str) -> String {
    assert!(doc.contains(from), "the record holds `{from}`");
    doc.replacen(from, to, 1)
}

#[test]
fn a_record_out_of_form_is_refused_1183() {
    let doc = read(RECORD);
    let tool = tool();
    // Dated after every entry the record will hold, so the plant stands last by date.
    let entry = "| 2099-12-04 | A change, pull request #1 | `script_spend/seed_block` | \
                 `0123abc` | `4567def` | -8.0% (2.00 to 1.84 ms), then -7.5% | `KEEP` | \
                 a folder |\n";
    let with = |row: &str| {
        planted(
            &doc,
            "\n## Known and not an entry",
            &format!("{row}\n## Known and not an entry"),
        )
    };
    // The control: a kept entry in form is taken.
    let control = refusals(&with(entry), &tool);
    assert!(control.is_empty(), "{control:?}");

    let cases: [(String, &str); 23] = [
        (
            with(&entry.replace(" | a folder |", " |")),
            "has 7 cells, not 8",
        ),
        (
            with(&entry.replace("| a folder |", "|  |")),
            "has an empty `Raw runs` cell",
        ),
        (
            with(&entry.replace("`KEEP`", "`WIN`")),
            "is none of the rule's words",
        ),
        (
            with(&entry.replace("`KEEP`", "KEEP")),
            "is none of the rule's words",
        ),
        (
            with(&entry.replace(", pull request #1", "")),
            "is `KEEP` and names no pull request",
        ),
        (
            with(
                &entry
                    .replace("`KEEP`", "`REVERT`")
                    .replace(", pull request #1", ""),
            ),
            "is `REVERT` and names no pull request",
        ),
        (
            with(&entry.replace("`0123abc`", ABSENT)),
            "does not name its two commits",
        ),
        (
            with(&entry.replace("-8.0% (2.00 to 1.84 ms), then -7.5%", ABSENT)),
            "is `KEEP` and carries no figures",
        ),
        (
            with(&entry.replace("a folder", ABSENT)),
            "does not say where its runs live",
        ),
        (
            with(
                &entry
                    .replace("`KEEP`", "`DECLINE`")
                    .replace("-8.0% (2.00 to 1.84 ms), then -7.5%", ABSENT),
            ),
            "is `DECLINE` with neither figures nor",
        ),
        (
            with(&entry.replace("2099-12-04", "4 December")),
            "is not YYYY-MM-DD",
        ),
        (
            with(&entry.replace("2099-12-04", "2026-12-02")),
            "stands under a later entry",
        ),
        (
            with(&entry.replace("2099-12-04", "2099-13-04")),
            "is not YYYY-MM-DD",
        ),
        (
            with(&entry.replace("2099-12-04", "2099-12-32")),
            "is not YYYY-MM-DD",
        ),
        (
            with(&entry.replace("`4567def`", ABSENT)),
            "does not name its two commits",
        ),
        (
            with(&entry.replace("`0123abc`", "`0123ab`")),
            "does not name its two commits",
        ),
        (
            with(&entry.replace("`4567def`", "`4567deg`")),
            "does not name its two commits",
        ),
        (
            with(&entry.replace("-8.0% (2.00 to 1.84 ms), then -7.5%", "faster")),
            "is `KEEP` and carries no figures",
        ),
        (
            with(&entry.replace("pull request #1", "pull request #")),
            "is `KEEP` and names no pull request",
        ),
        (
            with(
                &entry
                    .replace("`KEEP`", "`DECLINE`")
                    .replace("-8.0% (2.00 to 1.84 ms), then -7.5%", "slower"),
            ),
            "is `DECLINE` with neither figures nor",
        ),
        (
            with(&entry.replace("`KEEP`", "`DECLINE`").replace(
                "-8.0% (2.00 to 1.84 ms), then -7.5%",
                "slower and not a speed change",
            )),
            "is `DECLINE` with neither figures nor",
        ),
        (
            with(&entry.replace("| `script_spend/seed_block` |", "|  |")),
            "has an empty `Rows claimed` cell",
        ),
        (
            with(&entry.replace("`KEEP`", "`OPEN` | `OPEN`")),
            "has 9 cells, not 8",
        ),
    ];
    for (plant, words) in &cases {
        let found = refusals(plant, &tool);
        assert!(
            found.iter().any(|r| r.contains(words)),
            "`{words}` not among {found:?}"
        );
    }

    // A declined change that is no speed change needs no measurement.
    let design = entry
        .replace("`KEEP`", "`DECLINE`")
        .replace("-8.0% (2.00 to 1.84 ms), then -7.5%", NOT_SPEED);
    let found = refusals(&with(&design), &tool);
    assert!(found.is_empty(), "{found:?}");
    // A declined change with its figures is in form too.
    let measured = refusals(&with(&entry.replace("`KEEP`", "`DECLINE`")), &tool);
    assert!(measured.is_empty(), "{measured:?}");

    // The rule itself, and the entries the loop opens with.
    let rule: [(String, &str); 15] = [
        // One build a side, the rule before the layouts (#1346).
        (
            planted(&doc, LAYOUTS_AB, "`tools/bench-compare --ab`"),
            "the least of its three layouts",
        ),
        (
            planted(
                &doc,
                "the least of its three",
                "the median of its one build",
            ),
            "the least of its three layouts",
        ),
        (
            planted(
                &doc,
                "a median over +5% and over 50 ns",
                "a median over +6% and over 50 ns",
            ),
            "does not state the tool's rule",
        ),
        (
            planted(
                &doc,
                "by more than 5% and by more than 50 ns",
                "by more than 5%",
            ),
            "the rule's `KEEP` does not read",
        ),
        (
            planted(&doc, "| `REVERT` |", "| `UNDO` |"),
            "the rule defines the verdicts",
        ),
        (
            planted(&doc, "| 2026-12-03 | #601's", "| 2026-12-03 | An"),
            "no entry opens with #601",
        ),
        // Another entry's Change cell names #90 in passing: that is not #90's entry.
        (
            planted(
                &doc,
                "| 2026-12-03 | #90's opening step",
                "| 2026-12-03 | An opening step",
            ),
            "no entry opens with #90",
        ),
        // `#9` is no opening of `#90`'s entry, nor `#901` of it.
        (
            planted(&doc, "| 2026-12-03 | #90's", "| 2026-12-03 | #901's"),
            "no entry opens with #90",
        ),
        (
            planted(&doc, "rule 13 of the root", "the root"),
            "does not send a trade of safety to rule 13",
        ),
        (
            planted(
                &doc,
                "The record opens on 2026-12-02",
                "The record opens on 2026-13-02",
            ),
            "the table's section does not say",
        ),
        (
            planted(&doc, OPENS, "The record began on "),
            "the table's section does not say",
        ),
        (
            planted(
                &doc,
                "The record opens on 2026-12-02",
                "The record opens on 2026-12-03",
            ),
            "is dated before the day the record opens on",
        ),
        (
            planted(&doc, "## The rule\n", "## A rule\n"),
            "the record has no `## The rule` section",
        ),
        (
            planted(&doc, "## The table\n", "## A table\n"),
            "the record has no `## The table` section",
        ),
        (
            planted(
                &doc,
                "| Date | Change | Rows claimed |",
                "| Date | Change | Rows |",
            ),
            "the table's header is not",
        ),
    ];
    for (plant, words) in &rule {
        let found = refusals(plant, &tool);
        assert!(
            found.iter().any(|r| r.contains(words)),
            "`{words}` not among {found:?}"
        );
    }
    // A table with its header and no entry.
    let at = doc.find("\n| 2026-").expect("the table holds a row");
    let end = doc
        .find("\n\n## Known and not an entry")
        .expect("the section after the table");
    let empty = format!("{}{}", &doc[..at], &doc[end..]);
    assert!(refusals(&empty, &tool)
        .iter()
        .any(|r| r.contains("the table holds no entry")));

    // The tool without its option for layouts, the record's words left as they are.
    let without = tool.replace("\"--layouts\" =>", "\"--layout-count\" =>");
    assert_ne!(without, tool, "the tool parses `--layouts`");
    assert!(refusals(&doc, &without)
        .iter()
        .any(|r| r.contains("takes no `--layouts`")));

    // A constant of the tool moved and the record's words left as they are:
    // the floor, then the share. Each is read in both of the rule's sentences.
    for (from, to) in [
        ("const FLOOR_NS: f64 = 50.0;", "const FLOOR_NS: f64 = 80.0;"),
        ("const MARGIN: f64 = 0.05;", "const MARGIN: f64 = 0.06;"),
    ] {
        let moved = tool.replace(from, to);
        assert_ne!(moved, tool, "the tool declares `{from}`");
        let found = refusals(&doc, &moved);
        for words in [
            "does not state the tool's rule",
            "the rule's `KEEP` does not read",
        ] {
            assert!(
                found.iter().any(|r| r.contains(words)),
                "{to}: `{words}` not among {found:?}"
            );
        }
    }
}

#[test]
fn an_issue_a_pull_request_and_a_commit_are_named_whole_1183() {
    assert!(opens_with_issue("#90's opening step", "#90"));
    assert!(opens_with_issue("#90", "#90"));
    assert!(!opens_with_issue("traced to (#90)", "#90"));
    assert!(!opens_with_issue("#901's opening step", "#90"));
    assert!(names_a_pull_request("pull request #1, then pull request #"));
    assert!(!names_a_pull_request("pull request #"));
    assert!(!names_a_pull_request("pull request #x1"));
    assert!(names_a_pull_request("landed by pull request #12"));
    assert!(!names_a_pull_request("No pull request yet"));
    assert!(names_a_commit("`v0.9.0-beta.13` (`d3aec0f0`)"));
    assert!(!names_a_commit("`v0.9.0-beta.12`"));
    assert!(!names_a_commit("d3aec0f0"));
    assert!(!names_a_commit("`d3aec0`"));
    assert!(names_a_commit(&format!("`{}`", "a".repeat(40))));
    assert!(!names_a_commit(&format!("`{}`", "a".repeat(41))));
    assert!(!names_a_commit("`D3AEC0F0`"));
    assert!(is_date("2026-12-31"));
    assert!(!is_date("2026-00-10"));
    assert!(!is_date("2026-12-00"));
    assert!(!is_date("2026-1-010"));
    assert!(!is_date("2026/12/04"));
    assert!(!is_date("2o26-12-04"));
    assert!(!is_date("2026-12-041"));
}

#[test]
fn the_bench_guide_and_the_root_guide_point_at_the_speed_record_1183() {
    for (file, name) in [
        ("benches/README.md", "../docs/SPEED-LOOP.md"),
        ("benches/CLAUDE.md", "`docs/SPEED-LOOP.md`"),
        ("CLAUDE.md", "`docs/SPEED-LOOP.md`"),
        // the tests' guide names the record in this binary's row, one row a file
        (
            "tests/rows/arch_speed_loop_record_1183.md",
            "`docs/SPEED-LOOP.md`",
        ),
    ] {
        assert!(read(file).contains(name), "{file} names {name}");
    }
}
