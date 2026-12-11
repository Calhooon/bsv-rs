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
//! - the rule names the counts of `speed-stage1.yml` as its judge, defines
//!   a row's readings `SLOWER`, `FASTER` and `LEVEL` by their bounds on
//!   instructions and heap, reads every row by one of three cases (a row one
//!   side holds, a row not exact, every other row), counts every target for
//!   a release and never reads a narrowed run as level for a row it did not
//!   count, says what the counts cannot see, reads a change that claims no
//!   speed, and says a timing on the quiet host is no gate (#1348);
//! - the rule counts a revert before it lands and says when the revert's
//!   counts acquit a row; a kept entry whose figures name a row `SLOWER`
//!   gives the acquitting clause in the record's form, read in any case, and
//!   an entry's clause is refused where a count at B is below its count at A,
//!   where the row is one the entry claims or names nowhere before it, and
//!   where the run is the change's own (#1349);
//! - a timing, when one is taken, judges each side by the least of its three
//!   link layouts, naming `tools/bench-compare --layouts 3 --ab`, and the tool
//!   parses `--layouts` (#1346);
//! - each of the six issues the loop opens with has an entry whose Change
//!   cell opens with its number (an entry that names the issue in passing
//!   is not that issue's entry);
//! - `benches/README.md`, `benches/CLAUDE.md`, the layout (`docs/LAYOUT.md`) and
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

/// The counts that judge a change (#1348): the workflow named in the rule.
const JUDGE: &str = "**The judge is the counts**";
/// The rule's bounds on a row's instructions and heap, as each reading states them (#1348).
const COUNT_BOUNDS: [&str; 2] = [
    "rise over A's by more than 1 percent and by\n  more than 50 instructions, or its heap blocks or its heap bytes rise at all",
    "its instructions fall by more than 1\n  percent and by more than 50 instructions",
];
/// What the rule says of a timing on the quiet host (#1348).
const TIMING_NO_GATE: &str = "A timing on the quiet host is a confirmation,\nnever a gate";
/// What the rule says the counts cannot see (#1348).
const UNSEEN: &str = "**What the counts cannot see.**";
/// The three cases every row of a run is read by, and a narrowed run, each a phrase of the rule
/// with the refusal its absence gives (#1348).
const CASES: [(&str, &str); 9] = [
    (
        "The script names each such row, `NEW <row>` or `REMOVED <row>` in its\n  output and under `new` and `removed` in `stage1.json`, never as a refusal",
        "the rule does not say the script names a new or removed row and no refusal",
    ),
    (
        "- (a) A row that B holds alone is new, and a row that A holds alone is\n  removed: neither is compared, neither reads `SLOWER` and neither holds a\n  tag.",
        "the rule does not set apart a row one side holds",
    ),
    (
        "A\n  release's changelog entry names both lists when they are not empty",
        "the rule does not name the new and removed rows",
    ),
    (
        "For a release, a row not exact on both runs is judged for that\n  release by the timing record of `bench.yml`'s A/B for that row alone",
        "the rule does not judge a release's row not exact on both runs by the timing",
    ),
    (
        "Where that record holds no verdict of the row (a row the\n  timing comparison does not measure), the entry names it with every reading.",
        "the rule does not say what a row the timing record holds no verdict of is",
    ),
    (
        "A bench target that B's manifest no longer declares is not counted at all (the plan reads B's manifest), so the script names none of its rows: its rows are the removed list, named by the reader from A's run or A's bench list.",
        "the rule does not say how a removed bench target's rows are named",
    ),
    (
        "- (c) Every other row is read by the counts",
        "the rule does not read every other row by the counts",
    ),
    (
        "A release's run counts every bench target",
        "the rule does not count every target for a release",
    ),
    (
        "A narrowed run is never read as level for a row it did not count",
        "the rule reads a narrowed run as level for a row it did not count",
    ),
];

/// The rule's paragraph on a revert's counts, and the phrases that bound an acquittal (#1349).
const REVERT_COUNTED: [&str; 6] = [
    "**A revert is counted.**",
    "B that same tree with the change's own\ndiff inverted and nothing else changed",
    "the rise is the change's unless the revert's counts acquit",
    "every reading of the row is exact on the revert's run, at A, at B and at A';",
    "at B the row's instructions are not below its instructions at A by any amount,",
    "A row the change claims is never acquitted.",
];
/// How an entry opens the clause that acquits a row read `SLOWER`, read in lower case (#1349).
const ACQUITTED: &str = "acquitted: `";
/// What follows the acquitted row's code span, read in lower case, up to the run's number.
const ACQUITTED_RUN: &str = "`, the revert's counts, run ";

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
                out.push(format!("a timing's win does not read: {win}"));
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
            // The counts are the judge, read by their bounds; a timing is no gate (#1348).
            if !rule.contains(JUDGE) || !rule.contains("`gh workflow run speed-stage1.yml") {
                out.push(
                    "the rule does not name the counts of `speed-stage1.yml` as its judge"
                        .to_string(),
                );
            }
            for bound in COUNT_BOUNDS {
                if !rule.contains(bound) {
                    out.push(format!(
                        "the rule does not read a row's counts by its bounds: {bound}"
                    ));
                }
            }
            for word in ["`SLOWER`", "`FASTER`", "`LEVEL`"] {
                if !rule.contains(&format!("- {word}:")) {
                    out.push(format!("the rule does not define the reading {word}"));
                }
            }
            if !rule.contains(TIMING_NO_GATE) {
                out.push("the rule does not say a timing on the quiet host is no gate".to_string());
            }
            if !rule.contains(UNSEEN) {
                out.push("the rule does not say what the counts cannot see".to_string());
            }
            for (phrase, why) in CASES {
                if !rule.contains(phrase) {
                    out.push(why.to_string());
                }
            }
            if rule.contains("is no reading: the pair is dispatched again") {
                out.push("the rule still dispatches a row not exact again for ever".to_string());
            }
            if rule.contains("The script names each such row as a refusal") {
                out.push("the rule still names a new or removed row as a refusal".to_string());
            }
            if !rule.contains("**A change that claims no speed.**") {
                out.push("the rule does not read a change that claims no speed".to_string());
            }
            if !REVERT_COUNTED.iter().all(|phrase| rule.contains(phrase)) {
                out.push("the rule does not count a revert before it lands".to_string());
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
        let (date, change, claimed, a, b, figures, verdict, runs) = (
            &row[0], &row[1], &row[2], &row[3], &row[4], &row[5], &row[6], &row[7],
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
        // A kept entry may name a row `SLOWER` only beside the revert's counts that acquit it.
        let lower = figures.to_ascii_lowercase();
        if word == "KEEP" && lower.contains("`slower`") && !lower.contains(ACQUITTED) {
            out.push(format!(
                "entry {n} is `KEEP`, names a row `SLOWER` and gives no revert's counts"
            ));
        }
        out.extend(acquittal_refusals(n, figures, claimed, runs));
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

/// An acquitting clause as the record writes it: the row, the revert's run, and the
/// row's instructions, blocks and bytes at A and at B.
struct Acquittal<'a> {
    row: &'a str,
    run: u64,
    at_a: [u64; 3],
    at_b: [u64; 3],
}

/// Reads `text` (lower case) as `literal` and returns what follows it.
fn after<'a>(text: &'a str, literal: &str) -> Option<&'a str> {
    text.strip_prefix(literal)
}

/// Reads a number as the run prints it (digits, with or without commas).
fn number(text: &str) -> Option<(u64, &str)> {
    let end = text
        .find(|c: char| !c.is_ascii_digit() && c != ',')
        .unwrap_or(text.len());
    let digits: String = text[..end].chars().filter(char::is_ascii_digit).collect();
    if digits.is_empty() || text[..end].ends_with(',') {
        return None;
    }
    Some((digits.parse().ok()?, &text[end..]))
}

/// Reads `<n> instructions, <n> blocks, <n> bytes`.
fn counts(text: &str) -> Option<([u64; 3], &str)> {
    let (instructions, rest) = number(text)?;
    let (blocks, rest) = number(after(rest, " instructions, ")?)?;
    let (bytes, rest) = number(after(rest, " blocks, ")?)?;
    Some(([instructions, blocks, bytes], after(rest, " bytes")?))
}

/// Reads the clause that opens at `at` of a Figures cell: `original` is the cell as
/// written (the row's name), `lower` the same cell in lower case (every other word).
fn acquittal<'a>(original: &'a str, lower: &str, at: usize) -> Option<Acquittal<'a>> {
    let start = at + ACQUITTED.len();
    let len = lower[start..].find('`')?;
    let row = &original[start..start + len];
    let rest = after(&lower[start + len..], ACQUITTED_RUN)?;
    let end = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    let run = rest[..end].parse().ok()?;
    let rest = after(&rest[end..], ", every reading exact: at a ")?;
    let (at_a, rest) = counts(rest)?;
    let (at_b, _) = counts(after(rest, "; at b ")?)?;
    Some(Acquittal {
        row,
        run,
        at_a,
        at_b,
    })
}

/// The number of the first `run <digits>` a cell names, read in any case: the change's own run.
fn first_run(cell: &str) -> Option<u64> {
    let lower = cell.to_ascii_lowercase();
    lower.match_indices("run ").find_map(|(at, _)| {
        let rest = &lower[at + 4..];
        let end = rest
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(rest.len());
        rest[..end].parse().ok()
    })
}

/// What is wrong with each clause of an entry that acquits a row by a revert's counts.
fn acquittal_refusals(n: usize, figures: &str, claimed: &str, runs: &str) -> Vec<String> {
    let lower = figures.to_ascii_lowercase();
    let mut out = Vec::new();
    for (at, _) in lower.match_indices(ACQUITTED) {
        let Some(clause) = acquittal(figures, &lower, at) else {
            out.push(format!(
                "entry {n}'s acquittal is not in the form the record gives"
            ));
            continue;
        };
        let span = format!("`{}`", clause.row);
        if claimed.contains(&span) {
            out.push(format!("entry {n} acquits a row it claims"));
        }
        if !figures[..at].contains(&span) {
            out.push(format!(
                "entry {n} acquits a row its figures do not name before"
            ));
        }
        if clause.at_b.iter().zip(clause.at_a).any(|(b, a)| *b < a) {
            out.push(format!(
                "entry {n} acquits a row whose count at B is below its count at A"
            ));
        }
        if first_run(runs) == Some(clause.run) {
            out.push(format!(
                "entry {n}'s revert's counts name the change's own run"
            ));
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

    // A kept entry naming a row it does not claim `SLOWER` (#1349).
    let slower = "-8.0% (2.00 to 1.84 ms); `other/row` +2.0% `SLOWER`";
    // The clause that acquits it, and the entry carrying a clause.
    let clause = "acquitted: `other/row`, the revert's counts, run 123, every reading exact: \
                  at A 100 instructions, 4 blocks, 40 bytes; at B 100 instructions, 4 blocks, 40 bytes.";
    let keep_acquitted = |clause: &str| {
        entry.replace(
            "-8.0% (2.00 to 1.84 ms), then -7.5%",
            &format!("{slower}; {clause}"),
        )
    };
    let cases: [(String, &str); 32] = [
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
        (
            with(&entry.replace("-8.0% (2.00 to 1.84 ms), then -7.5%", slower)),
            "names a row `SLOWER` and gives no revert's counts",
        ),
        (
            with(&entry.replace(
                "-8.0% (2.00 to 1.84 ms), then -7.5%",
                &format!("{slower}; acquitted: `other/row`, the revert's counts, run none"),
            )),
            "acquittal is not in the form the record gives",
        ),
        // A reading that is not exact acquits nothing.
        (
            with(&keep_acquitted(
                &clause.replace("every reading exact", "a reading"),
            )),
            "acquittal is not in the form the record gives",
        ),
        // A count at B below A's convicts, by any amount (#1349).
        (
            with(&keep_acquitted(
                &clause.replace("at B 100 instructions", "at B 99 instructions"),
            )),
            "count at B is below its count at A",
        ),
        (
            with(&keep_acquitted(&clause.replace(
                "at B 100 instructions, 4 blocks",
                "at B 100 instructions, 3 blocks",
            ))),
            "count at B is below its count at A",
        ),
        (
            with(&keep_acquitted(
                &clause.replace("4 blocks, 40 bytes.", "4 blocks, 39 bytes."),
            )),
            "count at B is below its count at A",
        ),
        // A claimed row is never acquitted.
        (
            with(&keep_acquitted(
                &clause.replace("`other/row`", "`script_spend/seed_block`"),
            )),
            "acquits a row it claims",
        ),
        // The clause names a row the figures read nowhere before it.
        (
            with(&keep_acquitted(
                &clause.replace("`other/row`", "`third/row`"),
            )),
            "acquits a row its figures do not name before",
        ),
        // The revert's counts are another run than the change's own.
        (
            with(&keep_acquitted(clause).replace(" | a folder |", " | run 123 of a workflow |")),
            "revert's counts name the change's own run",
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
    // A kept entry whose `SLOWER` row the revert's counts acquit is in form (#1349),
    // its clause read in any case and its counts with or without commas.
    for control in [
        clause.to_string(),
        clause
            .replace("acquitted:", "Acquitted:")
            .replace("the revert's", "The Revert's")
            .replace("at B 100 instructions", "at B 1,100 instructions"),
    ] {
        let acquitted = refusals(&with(&keep_acquitted(&control)), &tool);
        assert!(acquitted.is_empty(), "{acquitted:?}");
    }

    // The rule itself, and the entries the loop opens with.
    let rule: [(String, &str); 21] = [
        (
            planted(&doc, REVERT_COUNTED[0], "**A revert.**"),
            "the rule does not count a revert before it lands",
        ),
        (
            planted(&doc, REVERT_COUNTED[1], "B a tree without it"),
            "the rule does not count a revert before it lands",
        ),
        (
            planted(&doc, REVERT_COUNTED[2], "the revert's run must read"),
            "the rule does not count a revert before it lands",
        ),
        (
            planted(&doc, REVERT_COUNTED[3], "every claimed reading is exact;"),
            "the rule does not count a revert before it lands",
        ),
        (
            planted(&doc, REVERT_COUNTED[4], "the row does not read `FASTER`,"),
            "the rule does not count a revert before it lands",
        ),
        (
            planted(&doc, REVERT_COUNTED[5], "A claimed row is read alike."),
            "the rule does not count a revert before it lands",
        ),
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
            "a timing's win does not read",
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
            "a timing's win does not read",
        ] {
            assert!(
                found.iter().any(|r| r.contains(words)),
                "{to}: `{words}` not among {found:?}"
            );
        }
    }
}

/// The record's own entry of `PushDrop::lock` acquits its `to_hex` row by the revert's
/// counts and is in form once its verdict reads `KEEP`; a rise of 1.01 percent that the
/// revert brings back by 0.9999 percent, under the line a `FASTER` reading needs, is
/// acquitted by nothing (#1349).
#[test]
fn the_pushdrop_entry_acquits_by_the_revert_and_a_rise_brought_back_under_the_line_does_not_1349() {
    let doc = read(RECORD);
    let tool = tool();
    let line = doc
        .lines()
        .find(|l| l.starts_with("| 2026-12-02 | `PushDrop::lock`"))
        .expect("the record holds the entry of `PushDrop::lock`");
    let kept = line.replacen("| `OPEN` |", "| `KEEP` |", 1);
    assert_ne!(kept, line, "the entry's verdict cell reads `OPEN`");
    let found = refusals(&planted(&doc, line, &kept), &tool);
    assert!(found.is_empty(), "{found:?}");

    // 10,000 to 10,101 on the change's run (+1.01%) and 10,101 to 10,000 on the
    // revert's (-0.9999%): the revert reads the row `LEVEL`, and B is below A.
    let at = "at A 9,629 instructions, 3 blocks, 600 bytes; at B 9,751 instructions";
    let level = kept.replacen(
        at,
        "at A 10,101 instructions, 3 blocks, 600 bytes; at B 10,000 instructions",
        1,
    );
    assert_ne!(
        level, kept,
        "the entry gives the row's counts in the record's form"
    );
    let found = refusals(&planted(&doc, line, &level), &tool);
    assert!(
        found
            .iter()
            .any(|r| r.contains("count at B is below its count at A")),
        "{found:?}"
    );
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
        ("docs/LAYOUT.md", "`docs/SPEED-LOOP.md`"),
        // the tests' guide names the record in this binary's row, one row a file
        (
            "tests/rows/arch_speed_loop_record_1183.md",
            "`docs/SPEED-LOOP.md`",
        ),
    ] {
        assert!(read(file).contains(name), "{file} names {name}");
    }
}

/// The rule judges by the counts (#1348): `speed-stage1.yml` named as the judge, a row's three
/// readings and their bounds, the three cases every row is read by (a row one side holds, a row
/// not exact, every other row) and a narrowed run, what the counts cannot see, a change that
/// claims no speed, and a timing on the quiet host no gate. Each is refused when taken out of the tree's own document.
#[test]
fn the_rule_judges_by_the_counts_and_a_timing_is_no_gate_1348() {
    let doc = read(RECORD);
    let tool = tool();
    let found = refusals(&doc, &tool);
    assert!(found.is_empty(), "{found:?}");
    let mut plants: Vec<(&str, &str, &str)> = vec![
        (JUDGE, "**The judge**", "as its judge"),
        (
            "`gh workflow run speed-stage1.yml",
            "`gh workflow run bench.yml",
            "as its judge",
        ),
        ("- `SLOWER`:", "- slower:", "the reading `SLOWER`"),
        ("- `FASTER`:", "- faster:", "the reading `FASTER`"),
        ("- `LEVEL`:", "- level:", "the reading `LEVEL`"),
        (
            TIMING_NO_GATE,
            "A timing on the quiet host is the gate",
            "is no gate",
        ),
        (UNSEEN, "**What a timing sees.**", "cannot see"),
        (
            "**A change that claims no speed.**",
            "**A change.**",
            "claims no speed",
        ),
    ];
    for bound in COUNT_BOUNDS {
        plants.push((bound, "rise", "by its bounds"));
    }
    for (phrase, why) in CASES {
        plants.push((phrase, "a row", why));
    }
    plants.push((
        "The script names each such row, `NEW <row>`",
        "The script names each such row as a refusal. The script names each such row, `NEW <row>`",
        "names a new or removed row as a refusal",
    ));
    plants.push((
        "A heap count has no bound, since an allocation is never noise.",
        "A heap count has no bound, since an allocation is never noise. A row whose\ncounts are not exact on the run is no reading: the pair is dispatched again.",
        "dispatches a row not exact again for ever",
    ));
    for (from, to, words) in plants {
        let found = refusals(&planted(&doc, from, to), &tool);
        assert!(
            found.iter().any(|r| r.contains(words)),
            "`{from}` replaced: `{words}` not among {found:?}"
        );
    }
}
