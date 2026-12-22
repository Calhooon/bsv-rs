//! The speed loop's record keeps its form (#1183).
//!
//! `docs/SPEED-LOOP.md` is the page every speed change of this crate is
//! entered by: a rule, and a table of one row an entry, each entry a file of
//! its own under `docs/speed-loop.d/` (the table's header, its rule line and
//! the one row, then the entry's own paragraphs), so that two changes that
//! each enter or settle an entry never edit one file. Read as text:
//!
//! - every file of the folder is one entry: its header is the eight columns,
//!   it holds exactly one row, and that row has every column, none empty (a
//!   cell with no value yet reads `not measured`);
//! - a file is named `<date>-<number>-<slug>.md`, its date the row's Date
//!   cell, so the folder's order is the entries' order;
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
//! - an opening count (figures that open with `an opening count`) is
//!   `DECLINE`, names one commit and one build on both sides (A the commit
//!   alone, B the same commit alone or with a note in parentheses) and no pull
//!   request, and a declined entry of one commit and one build opens its
//!   figures so; the rule's paragraph on an opening count stands;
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
//! - the rule says what the `KEEP` of a landed change that a later one mends claims, and a
//!   kept entry of that case names its landed change and the landed mend, both runs, each
//!   claimed row it writes in a code span as kept or not kept, and its guards by a run
//!   other than those two (#601);
//! - a timing, when one is taken, judges each side by the least of its three
//!   link layouts, naming `tools/bench-compare --layouts 3 --ab`, and the tool
//!   parses `--layouts` (#1346);
//! - each of the six issues the loop opens with has an entry whose Change
//!   cell opens with its number (an entry that names the issue in passing
//!   is not that issue's entry);
//! - `benches/README.md`, `benches/CLAUDE.md`, the layout (`docs/LAYOUT.md`) and
//!   the tests' guide (this binary's row, `tests/rows/arch_speed_loop_record_1183.md`) point
//!   at the record, and the layout names the folder of its entries.
//!
//! `a_record_out_of_form_is_refused_1183` plants each refusal above on the
//! tree's own document, so a check that is taken out of `refusals` turns it
//! red.
//!
//! What it does not hold: that a figure is the measurement of a run (the
//! entry names where its runs live; a reader compares), that a pull request
//! named exists, that a claimed row written in plain words stands under a
//! mended entry's `not kept:`, or what the runs under its `the guards:` read.

#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

use std::path::Path;

/// The record.
const RECORD: &str = "docs/SPEED-LOOP.md";
/// The folder of its entries, one file an entry.
const ENTRIES: &str = "docs/speed-loop.d";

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
/// How a figures cell opens for an issue's opening step, counted on one tree.
const OPENING_COUNT: &str = "an opening count";
/// The rule's paragraph on an opening count.
const OPENING_COUNT_RULE: &str = "**An opening count.**";
/// What a landed change's entry reads while a row its own run read `SLOWER` is
/// not yet mended (#514).
const LANDED_SLOWER: &str = "A landed change whose own run of every target reads a row `SLOWER` is
reverted, or mended by a change that follows it; its entry then stays `OPEN`,
naming those rows, until a run of every target on the pair of its A and the
mending change's commit on the line reads none of them `SLOWER`, and then
reads `KEEP` naming both runs.";
/// What such an entry's `KEEP` claims when a claimed row is not `FASTER` on both runs, what
/// stands for its guards when its own change moved a pin, and what it leaves refused (#601).
const MENDED_KEEP: &str =
    "Where a claimed row of such an entry does not read `FASTER` on both runs, and
the second reads no row `SLOWER`, its `KEEP` claims the claimed rows that do,
at least one, and nothing else, the entry naming them after `kept:` and every
other claimed row after `not kept:`; where its own change moved a pin, so that
no guards run can judge its pair, the guards are green when it names after
`the guards:`, each by its run, a guards run of the change red for that pin
alone, every guard `success` on both its sides, the conformance and
node-oracle guards' `success` on the landed commit, the mend's probe with no
mutant missed, and the conformance totals and the node's column unchanged from
its A to the mend. A change that has not landed is still judged whole on its
one run, and a landed change whose `SLOWER` rows nothing mends is still
`REVERT`.";
/// How a mended entry's figures name the run on its A and the mend, read in lower case (#601).
const MEND_RUN: &str = "the mend, run ";
/// What opens a mended entry's claimed rows that are not kept, read in lower case (#601).
const NOT_KEPT: &str = "; not kept: ";
/// What opens the evidence that stands for a mended entry's guards, read in lower case (#601).
const THE_GUARDS: &str = "; the guards: ";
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

/// Whether a table line is the table's header or an entry's row: eight cells, the first a date.
fn is_entry_line(row: &[String]) -> bool {
    row == COLUMNS || (row.len() == COLUMNS.len() && row.first().is_some_and(|c| is_date(c)))
}

/// The heading an entry file's own paragraphs stand under.
const BESIDE: &str = "## Measured beside the entry";

/// What breaks an entry file's form, line by line: line one the header, line two the rule
/// line, line three the one row, then nothing, or a blank line and [`BESIDE`] with its
/// paragraphs. The page's `awk` prints line three of each file, so nothing else may stand there.
fn form_fault(text: &str) -> Option<&'static str> {
    let lines: Vec<&str> = text.lines().collect();
    let line = |n: usize| lines.get(n).copied().and_then(cells);
    if line(0).as_deref() != Some(&COLUMNS.map(String::from)[..]) {
        return Some("line one is not the table's header");
    }
    if !line(1).is_some_and(|row| is_rule_line(&row)) {
        return Some("line two is not the table's rule line");
    }
    if line(2).is_none_or(|row| is_rule_line(&row)) {
        return Some("line three is not the entry's row");
    }
    match lines.get(3..) {
        None | Some([]) => None,
        Some(["", heading, ..]) if *heading == BESIDE => None,
        Some(_) => {
            Some("after its row stands more than a blank line and `## Measured beside the entry`")
        }
    }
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

/// The first commit `cell` names: its first code span of 7 to 40 lower-case hex digits.
fn first_commit(cell: &str) -> Option<&str> {
    cell.split('`')
        .skip(1)
        .step_by(2)
        .find(|span| names_a_commit(&format!("`{span}`")))
}

/// Whether A and B are one commit and one build, so the entry counts one tree: A names its
/// commit alone, and B the same commit alone or followed by a note in parentheses. A side
/// measured with a feature, a flag or a recipe the other lacks says so beside its commit
/// (`` `d2b38cc1`, the feature on ``), and so is not one build.
fn one_build(a: &str, b: &str) -> bool {
    first_commit(a).is_some_and(|commit| {
        let bare = format!("`{commit}`");
        a == bare
            && (b == bare
                || b.strip_prefix(&bare)
                    .and_then(|rest| rest.strip_prefix(" ("))
                    .is_some_and(|note| note.ends_with(')')))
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

/// A record as the tests plant it: the page and its entry files.
type Record = (String, Vec<(String, String)>);

/// The entries of the folder, each `(file name, text)`, in the name's order.
fn entries() -> Vec<(String, String)> {
    let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join(ENTRIES);
    let mut out: Vec<(String, String)> = std::fs::read_dir(&folder)
        .unwrap_or_else(|e| panic!("{}: {e}", folder.display()))
        .map(|entry| {
            let name = entry.expect("a folder entry").file_name();
            let name = name.to_str().expect("a file name in UTF-8").to_string();
            let text = read(&format!("{ENTRIES}/{name}"));
            (name, text)
        })
        .collect();
    out.sort();
    out
}

/// Whether `name` is an entry file's: `<YYYY-MM-DD>-<digits>-<slug>.md`, its slug lower-case
/// letters, digits and hyphens.
fn entry_name_date(name: &str) -> Option<&str> {
    let stem = name.strip_suffix(".md")?;
    let date = stem.get(..10).filter(|d| is_date(d))?;
    let (number, slug) = stem.get(11..)?.split_once('-')?;
    let good = stem.as_bytes().get(10) == Some(&b'-')
        && !number.is_empty()
        && number.bytes().all(|b| b.is_ascii_digit())
        && !slug.is_empty()
        && slug
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    good.then_some(date)
}

/// Every way `doc` and its entry files `files` depart from the record's form; `tool` is the
/// comparison tool's source.
fn refusals(doc: &str, files: &[(String, String)], tool: &str) -> Vec<String> {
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
            if !rule.contains(LANDED_SLOWER) {
                out.push(
                    "the rule does not say how a landed change's `SLOWER` row holds its entry open"
                        .to_string(),
                );
            }
            if !rule.contains(&format!("{LANDED_SLOWER}\n{MENDED_KEEP}\n")) {
                out.push("the rule does not say what a mended entry's `KEEP` claims".to_string());
            }
            if !rule.contains(OPENING_COUNT_RULE) {
                out.push("the rule does not say how an opening count is settled".to_string());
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
    if !body.contains(&format!("{ENTRIES}/*.md")) {
        out.push(format!(
            "the table's section does not say its entries are the files of `{ENTRIES}/`"
        ));
    }
    // An entry lives in its file alone: a row of the table put back on the page is refused.
    if !table(body).is_empty() || doc.lines().filter_map(cells).any(|row| is_entry_line(&row)) {
        out.push(format!(
            "the page holds a row of the table: an entry is a file of `{ENTRIES}/` alone"
        ));
    }
    // One file an entry: its header, its rule line and one row, the name dated by the row.
    let mut owned: Vec<Vec<String>> = Vec::new();
    for (name, text) in files {
        // The entry's table is what stands above its paragraphs; a table under them is figures.
        let (above, beside) = text.split_once(BESIDE).unwrap_or((text, ""));
        let lines = table(above);
        if table(beside).iter().any(|row| is_entry_line(row)) {
            out.push(format!(
                "{name}: under `{BESIDE}` stands a row shaped as an entry's"
            ));
        }
        if lines.first().map(Vec::as_slice) != Some(&COLUMNS.map(String::from)[..]) {
            out.push(format!("{name}: the table's header is not {COLUMNS:?}"));
        }
        if let Some(fault) = form_fault(text) {
            out.push(format!("{name}: {fault}"));
        }
        let rows: Vec<Vec<String>> = lines
            .into_iter()
            .skip(1)
            .filter(|row| !is_rule_line(row))
            .collect();
        if rows.len() != 1 {
            out.push(format!("{name}: holds {} rows, not one entry", rows.len()));
        }
        match entry_name_date(name) {
            None => out.push(format!(
                "{name}: not an entry file's name `<date>-<number>-<slug>.md`"
            )),
            Some(day) => {
                if rows.first().and_then(|row| row.first()).map(String::as_str) != Some(day) {
                    out.push(format!(
                        "{name}: the name's date is not the entry's Date cell"
                    ));
                }
            }
        }
        owned.extend(rows);
    }
    let rows: Vec<&Vec<String>> = owned.iter().collect();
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
        let mended = lower.contains(MEND_RUN) || lower.contains(NOT_KEPT);
        if word == "KEEP" && mended {
            out.extend(mend_refusals(n, change, claimed, figures, runs));
        } else if word == "KEEP" && lower.contains("`slower`") && !lower.contains(ACQUITTED) {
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
        // An opening count: one commit and one build, counted for an issue's opening step and
        // settled `DECLINE` (the rule's paragraph).
        let one_tree = one_build(a, b);
        if figures.starts_with(OPENING_COUNT) {
            if !one_tree {
                out.push(format!(
                    "entry {n} opens with `{OPENING_COUNT}` and does not name one commit and one build on both sides"
                ));
            }
            if word != "DECLINE" {
                out.push(format!(
                    "entry {n} opens with `{OPENING_COUNT}` and is `{word}`, not `DECLINE`"
                ));
            }
            if names_a_pull_request(change) {
                out.push(format!(
                    "entry {n} opens with `{OPENING_COUNT}` and names a pull request"
                ));
            }
        } else if word == "DECLINE" && one_tree {
            out.push(format!(
                "entry {n} is `DECLINE` on one commit and one build and does not open with `{OPENING_COUNT}`"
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

/// The code spans of `text`, in order.
fn spans(text: &str) -> impl Iterator<Item = &str> {
    text.split('`').skip(1).step_by(2)
}

/// What is wrong with a kept entry whose landed change a later landed change mends (#601).
fn mend_refusals(n: usize, change: &str, claimed: &str, figures: &str, runs: &str) -> Vec<String> {
    let mut out = Vec::new();
    let landed = |text: &str| text.split("landed as ").skip(1).any(names_a_commit);
    let both_landed = change
        .split_once("mended by ")
        .is_some_and(|(own, mend)| landed(own) && names_a_pull_request(mend) && landed(mend));
    if !both_landed {
        out.push(format!(
            "entry {n} is kept as mended and does not name its landed change and the landed mend"
        ));
    }
    let lower = figures.to_ascii_lowercase();
    let own = first_run(runs);
    let mend = lower
        .split_once(MEND_RUN)
        .and_then(|(_, rest)| first_run(&format!("run {rest}")));
    let names = |text: &str, run: Option<u64>| {
        run.is_some_and(|run| text.to_ascii_lowercase().contains(&format!("run {run}")))
    };
    if own == mend || !names(figures, own) || !names(runs, mend) {
        out.push(format!(
            "entry {n} is kept as mended and does not name both runs"
        ));
    }
    // The run on its A and the mend, by its own line `rows <n> moved <n> faster <n> slower 0`.
    let level = lower
        .split_once(MEND_RUN)
        .and_then(|(_, rest)| rest.split_once(" slower "))
        .is_some_and(|(_, rest)| rest.starts_with("0 "));
    if !level {
        out.push(format!(
            "entry {n} is kept as mended and its mend's run does not read `slower 0`"
        ));
    }
    // `Kept: <rows>; not kept: <rows>; the guards: <runs>`, in that order.
    let clause = lower.rfind(NOT_KEPT).and_then(|not| {
        let kept = lower[..not].rfind("kept: ")? + "kept: ".len();
        let guards = not + lower[not..].find(THE_GUARDS)?;
        Some((
            &figures[kept..not],
            &figures[not + NOT_KEPT.len()..guards],
            &figures[guards + THE_GUARDS.len()..],
        ))
    });
    let Some((kept, not_kept, guards)) = clause else {
        out.push(format!(
            "entry {n} is kept as mended and does not name its rows kept, its rows not kept and its guards"
        ));
        return out;
    };
    let kept_row = |row: &str| spans(kept).any(|s| s.starts_with(row));
    let listed = |row: &str| {
        spans(kept)
            .chain(spans(not_kept))
            .any(|s| s.starts_with(row))
    };
    if !spans(claimed).any(kept_row) || not_kept.trim().is_empty() || !spans(claimed).all(listed) {
        out.push(format!(
            "entry {n} is kept as mended and leaves a claimed row neither kept nor not kept"
        ));
    }
    let guarded = guards
        .to_ascii_lowercase()
        .split("run ")
        .skip(1)
        .filter_map(|rest| first_run(&format!("run {}", rest.split(' ').next()?)))
        .any(|run| Some(run) != own && Some(run) != mend);
    if !guarded {
        out.push(format!(
            "entry {n} is kept as mended and names no run of its guards"
        ));
    }
    out
}

fn tool() -> String {
    read("tools/bench-compare/src/main.rs")
}

/// An opening count is told from a declined change by its commits, its build and its Change
/// cell (#92):
/// each fault planted on the tree's own entries is refused, and the tree is taken.
#[test]
fn an_opening_count_is_one_commit_and_one_build_and_such_a_decline_is_an_opening_count_92() {
    let doc = read(RECORD);
    let files = entries();
    let tool = tool();
    let taken = refusals(&doc, &files, &tool);
    assert!(taken.is_empty(), "{taken:?}");
    let opening = format!("| {OPENING_COUNT}: the counts, run 49678969160 ");
    let cases: [(Record, &str); 5] = [
        // The phrase on an entry of two different commits.
        (
            (
                doc.clone(),
                planted_entry(&files, "| `1a11598e` (A', ", "| `5db36ebe` (A', "),
            ),
            "does not name one commit and one build on both sides",
        ),
        // The phrase on an entry that names a pull request where a landed change does.
        (
            (
                doc.clone(),
                planted_entry(
                    &files,
                    "| #92's opening step ",
                    "| #92's opening step, pull request #1702 ",
                ),
            ),
            "names a pull request",
        ),
        // A one-commit `DECLINE` without the phrase.
        (
            (
                doc.clone(),
                planted_entry(&files, &opening, "| the counts, run 49678969160 "),
            ),
            "is `DECLINE` on one commit and one build and does not open with",
        ),
        // The phrase under a verdict other than `DECLINE`.
        (
            (
                doc.clone(),
                planted_entry(
                    &files,
                    "a seventh candidate | `DECLINE` |",
                    "a seventh candidate | `OPEN` |",
                ),
            ),
            "is `OPEN`, not `DECLINE`",
        ),
        // The rule's paragraph taken out.
        (
            (
                planted(&doc, OPENING_COUNT_RULE, "**An opening.**"),
                files.clone(),
            ),
            "the rule does not say how an opening count is settled",
        ),
    ];
    for ((doc, files), words) in &cases {
        let found = refusals(doc, files, &tool);
        assert!(
            found.iter().any(|r| r.contains(words)),
            "`{words}` not among {found:?}"
        );
    }
    // An entry of one commit whose sides differ by a feature (#601's), settled `DECLINE` without
    // the phrase, is no opening count and is not refused for lacking it.
    let feature_declined = planted_entry(
        &files,
        "`tests/sibling/column.json` | `KEEP` |",
        "`tests/sibling/column.json` | `DECLINE` |",
    );
    let found = refusals(&doc, &feature_declined, &tool);
    assert!(found.is_empty(), "{found:?}");
    // The same entry carrying the phrase is refused: the phrase is false of it.
    let feature_phrase = planted_entry(
        &feature_declined,
        "the feature on | Measured on 2026-12-05 ",
        "the feature on | an opening count: measured on 2026-12-05 ",
    );
    let found = refusals(&doc, &feature_phrase, &tool);
    let words = "does not name one commit and one build on both sides";
    assert!(
        found.iter().any(|r| r.contains(words)),
        "`{words}` not among {found:?}"
    );
}

#[test]
fn every_entry_of_the_speed_record_has_every_column_and_a_verdict_of_the_rule_1183() {
    let found = refusals(&read(RECORD), &entries(), &tool());
    assert!(found.is_empty(), "{RECORD}:\n{}", found.join("\n"));
}

/// The record with `from` replaced by `to`, once; the plant must take.
fn planted(doc: &str, from: &str, to: &str) -> String {
    assert!(doc.contains(from), "the record holds `{from}`");
    doc.replacen(from, to, 1)
}

/// The entry files with `from` replaced by `to` in the first file that holds it, once; the
/// plant must take.
fn planted_entry(files: &[(String, String)], from: &str, to: &str) -> Vec<(String, String)> {
    let mut out = files.to_vec();
    let (_, text) = out
        .iter_mut()
        .find(|(_, text)| text.contains(from))
        .unwrap_or_else(|| panic!("an entry file holds `{from}`"));
    *text = text.replacen(from, to, 1);
    out
}

/// The entry files with `from` replaced by `to` wherever a file holds it, so a plant that takes
/// an issue's entries away takes every one of them, its opening step and each step after it.
fn planted_every_entry(files: &[(String, String)], from: &str, to: &str) -> Vec<(String, String)> {
    assert!(
        files.iter().any(|(_, text)| text.contains(from)),
        "an entry file holds `{from}`"
    );
    files
        .iter()
        .map(|(name, text)| (name.clone(), text.replace(from, to)))
        .collect()
}

/// The entry files with one more file, `name` holding the table's head and `row`.
fn with_file(files: &[(String, String)], name: &str, row: &str) -> Vec<(String, String)> {
    let head: String = files
        .first()
        .expect("the folder holds an entry")
        .1
        .split_inclusive('\n')
        .take(2)
        .collect();
    let mut out = files.to_vec();
    out.push((name.to_string(), format!("{head}{row}")));
    out.sort();
    out
}

#[test]
fn a_record_out_of_form_is_refused_1183() {
    let doc = read(RECORD);
    let files = entries();
    let tool = tool();
    // Dated after every entry the record will hold, so the plant stands last by date.
    let entry = "| 2099-12-04 | A change, pull request #1 | `script_spend/seed_block` | \
                 `0123abc` | `4567def` | -8.0% (2.00 to 1.84 ms), then -7.5% | `KEEP` | \
                 a folder |\n";
    let with = |row: &str| with_file(&files, "2099-12-04-1-a-change.md", row);
    // The control: a kept entry in form is taken.
    let control = refusals(&doc, &with(entry), &tool);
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
    let cases: [(Vec<(String, String)>, &str); 32] = [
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
        let found = refusals(&doc, plant, &tool);
        assert!(
            found.iter().any(|r| r.contains(words)),
            "`{words}` not among {found:?}"
        );
    }

    // A declined change that is no speed change needs no measurement.
    let design = entry
        .replace("`KEEP`", "`DECLINE`")
        .replace("-8.0% (2.00 to 1.84 ms), then -7.5%", NOT_SPEED);
    let found = refusals(&doc, &with(&design), &tool);
    assert!(found.is_empty(), "{found:?}");
    // A declined change with its figures is in form too.
    let measured = refusals(&doc, &with(&entry.replace("`KEEP`", "`DECLINE`")), &tool);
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
        let acquitted = refusals(&doc, &with(&keep_acquitted(&control)), &tool);
        assert!(acquitted.is_empty(), "{acquitted:?}");
    }

    // The rule itself, and the entries the loop opens with.
    let page = |from: &str, to: &str| (planted(&doc, from, to), files.clone());
    let in_entry = |from: &str, to: &str| (doc.clone(), planted_entry(&files, from, to));
    let in_every = |from: &str, to: &str| (doc.clone(), planted_every_entry(&files, from, to));
    let rule: [(Record, &str); 21] = [
        (
            page(REVERT_COUNTED[0], "**A revert.**"),
            "the rule does not count a revert before it lands",
        ),
        (
            page(REVERT_COUNTED[1], "B a tree without it"),
            "the rule does not count a revert before it lands",
        ),
        (
            page(REVERT_COUNTED[2], "the revert's run must read"),
            "the rule does not count a revert before it lands",
        ),
        (
            page(REVERT_COUNTED[3], "every claimed reading is exact;"),
            "the rule does not count a revert before it lands",
        ),
        (
            page(REVERT_COUNTED[4], "the row does not read `FASTER`,"),
            "the rule does not count a revert before it lands",
        ),
        (
            page(REVERT_COUNTED[5], "A claimed row is read alike."),
            "the rule does not count a revert before it lands",
        ),
        // One build a side, the rule before the layouts (#1346).
        (
            page(LAYOUTS_AB, "`tools/bench-compare --ab`"),
            "the least of its three layouts",
        ),
        (
            page("the least of its three", "the median of its one build"),
            "the least of its three layouts",
        ),
        (
            page(
                "a median over +5% and over 50 ns",
                "a median over +6% and over 50 ns",
            ),
            "does not state the tool's rule",
        ),
        (
            page("by more than 5% and by more than 50 ns", "by more than 5%"),
            "a timing's win does not read",
        ),
        (
            page("| `REVERT` |", "| `UNDO` |"),
            "the rule defines the verdicts",
        ),
        (in_every(" | #601's ", " | An "), "no entry opens with #601"),
        // Another entry's Change cell names #90 in passing: that is not #90's entry. Every
        // entry that opens with #90 is renamed, so none is left to answer.
        (in_every(" | #90's ", " | An "), "no entry opens with #90"),
        // `#9` is no opening of `#90`'s entry, nor `#901` of it.
        (
            in_every(" | #90's ", " | #901's "),
            "no entry opens with #90",
        ),
        (
            page("rule 13 of the root", "the root"),
            "does not send a trade of safety to rule 13",
        ),
        (
            page(
                "The record opens on 2026-12-02",
                "The record opens on 2026-13-02",
            ),
            "the table's section does not say",
        ),
        (
            page(OPENS, "The record began on "),
            "the table's section does not say",
        ),
        (
            page(
                "The record opens on 2026-12-02",
                "The record opens on 2026-12-03",
            ),
            "is dated before the day the record opens on",
        ),
        (
            page("## The rule\n", "## A rule\n"),
            "the record has no `## The rule` section",
        ),
        (
            page("## The table\n", "## A table\n"),
            "the record has no `## The table` section",
        ),
        (
            in_entry(
                "| Date | Change | Rows claimed |",
                "| Date | Change | Rows |",
            ),
            "the table's header is not",
        ),
    ];
    for ((page, files), words) in &rule {
        let found = refusals(page, files, &tool);
        assert!(
            found.iter().any(|r| r.contains(words)),
            "`{words}` not among {found:?}"
        );
    }
    // A folder with no entry.
    assert!(refusals(&doc, &[], &tool)
        .iter()
        .any(|r| r.contains("the table holds no entry")));

    // One file an entry, named by its date: a file of two rows, a file of none, a name whose
    // date is not its row's, names out of the form, and a page that does not name the folder.
    let row = entry.replace("2099-12-04", "2099-12-05");
    let folder: [(Vec<(String, String)>, &str); 6] = [
        (
            with(&format!("{entry}{row}")),
            "holds 2 rows, not one entry",
        ),
        (with(""), "holds 0 rows, not one entry"),
        (
            with_file(&files, "2099-12-05-1-a-change.md", entry),
            "the name's date is not the entry's Date cell",
        ),
        (
            with_file(&files, "2099-12-04-a-change.md", entry),
            "not an entry file's name",
        ),
        (
            with_file(&files, "2099-12-04-1-A_Change.md", entry),
            "not an entry file's name",
        ),
        (
            with_file(&files, "2099-12-04-1-a-change.txt", entry),
            "not an entry file's name",
        ),
    ];
    for (plant, words) in &folder {
        let found = refusals(&doc, plant, &tool);
        assert!(
            found.iter().any(|r| r.contains(words)),
            "`{words}` not among {found:?}"
        );
    }
    let unnamed = planted(&doc, "docs/speed-loop.d/*.md", "docs/speed-loop/*.md");
    assert!(refusals(&unnamed, &files, &tool)
        .iter()
        .any(|r| r.contains("does not say its entries are the files of")));

    // A row put back on the page, in the table's section or under any other heading, with or
    // without the header: the page holds no entry.
    let header = files
        .first()
        .expect("the folder holds an entry")
        .1
        .lines()
        .next()
        .expect("a header")
        .to_string();
    for (at, row) in [
        (
            "\n## Known and not an entry",
            format!("\n{header}\n|---|---|---|---|---|---|---|---|\n{entry}"),
        ),
        ("\n## Known and not an entry", format!("\n{entry}")),
        ("\n## Measured beside an open entry", format!("\n{entry}")),
    ] {
        let in_page = planted(&doc, at, &format!("{row}{at}"));
        assert!(
            refusals(&in_page, &files, &tool)
                .iter()
                .any(|r| r.contains("the page holds a row of the table")),
            "a row before `{at}` is refused"
        );
    }

    // Each file held to its form line by line: a blank line first, the rule line gone, a second
    // row, text between the row and its paragraphs, a heading with no blank line before it.
    let rule_line = "|---|---|---|---|---|---|---|---|\n";
    let form: [(Vec<(String, String)>, &str); 6] = [
        (
            planted_entry(&with(entry), &header, &format!("\n{header}")),
            "line one is not the table's header",
        ),
        (
            planted_entry(
                &with(entry),
                &format!("{header}\n{rule_line}"),
                &format!("{header}\n"),
            ),
            "line two is not the table's rule line",
        ),
        (
            planted_entry(&with(entry), rule_line, &format!("{rule_line}\n")),
            "line three is not the entry's row",
        ),
        (
            with(&format!("{entry}{row}")),
            "after its row stands more than",
        ),
        (
            with(&format!(
                "{entry}\nA line of text.\n\n## Measured beside the entry\n\nA paragraph.\n"
            )),
            "after its row stands more than",
        ),
        (
            with(&format!(
                "{entry}## Measured beside the entry\n\nA paragraph.\n"
            )),
            "after its row stands more than",
        ),
    ];
    for (plant, words) in &form {
        let found = refusals(&doc, plant, &tool);
        assert!(
            found.iter().any(|r| r.contains(words)),
            "`{words}` not among {found:?}"
        );
    }
    // The form's control: a row, a blank line and its paragraphs, a table of figures among
    // them, are taken.
    let figures = "| row | instructions A | instructions B |\n|---|---|---|\n| `r` | 1 | 2 |\n";
    let beside = refusals(
        &doc,
        &with(&format!(
            "{entry}\n## Measured beside the entry\n\nA paragraph.\n\n{figures}"
        )),
        &tool,
    );
    assert!(beside.is_empty(), "{beside:?}");
    // A row shaped as an entry's under the paragraphs' heading is refused, the page's header too.
    for under in [row, format!("{header}\n")] {
        let found = refusals(
            &doc,
            &with(&format!(
                "{entry}\n## Measured beside the entry\n\nA paragraph.\n\n{under}"
            )),
            &tool,
        );
        assert!(
            found
                .iter()
                .any(|r| r.contains("a row shaped as an entry's")),
            "{found:?}"
        );
    }

    // The tool without its option for layouts, the record's words left as they are.
    let without = tool.replace("\"--layouts\" =>", "\"--layout-count\" =>");
    assert_ne!(without, tool, "the tool parses `--layouts`");
    assert!(refusals(&doc, &files, &without)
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
        let found = refusals(&doc, &files, &moved);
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
/// counts and is in form as `KEEP`, as is the hasher's entry beside it; a rise of 1.01 percent that the
/// revert brings back by 0.9999 percent, under the line a `FASTER` reading needs, is
/// acquitted by nothing (#1349).
#[test]
fn the_pushdrop_entry_acquits_by_the_revert_and_a_rise_brought_back_under_the_line_does_not_1349() {
    let doc = read(RECORD);
    let files = entries();
    let tool = tool();
    let line = files
        .iter()
        .flat_map(|(_, text)| text.lines())
        .find(|l| l.starts_with("| 2026-12-02 | `PushDrop::lock`"))
        .expect("the record holds the entry of `PushDrop::lock`")
        .to_string();
    assert!(
        line.contains(" | `KEEP` | "),
        "the entry's verdict cell reads `KEEP`"
    );
    let hasher = files
        .iter()
        .flat_map(|(_, text)| text.lines())
        .find(|l| l.starts_with("| 2026-12-03 | The per-process hasher's integer writes"))
        .expect("the record holds the entry of the hasher's integer writes");
    assert!(
        hasher.contains(" | `KEEP` | "),
        "the entry's verdict cell reads `KEEP`"
    );
    let found = refusals(&doc, &files, &tool);
    assert!(found.is_empty(), "{found:?}");
    let kept = line.clone();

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
    let found = refusals(&doc, &planted_entry(&files, &line, &level), &tool);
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
        ("docs/LAYOUT.md", "`docs/speed-loop.d/`"),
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
    let files = entries();
    let tool = tool();
    let found = refusals(&doc, &files, &tool);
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
        let found = refusals(&planted(&doc, from, to), &files, &tool);
        assert!(
            found.iter().any(|r| r.contains(words)),
            "`{from}` replaced: `{words}` not among {found:?}"
        );
    }
}

/// The rule says how a landed change's `SLOWER` row holds its entry open until
/// a run on its A and the mending change's commit reads it level; a page
/// without the sentence, or with it saying `KEEP` where it says `OPEN`, is
/// refused (#514).
#[test]
fn a_landed_changes_slower_row_holds_its_entry_open_514() {
    let doc = read(RECORD);
    let files = entries();
    let tool = tool();
    let words = "the rule does not say how a landed change's `SLOWER` row holds its entry open";
    assert!(!refusals(&doc, &files, &tool).iter().any(|r| r == words));
    let without = doc.replace(LANDED_SLOWER, "");
    let keep = doc.replace(
        "its entry then stays `OPEN`,",
        "its entry then stays `KEEP`,",
    );
    for (name, planted) in [
        ("without the sentence", without),
        ("`KEEP` for `OPEN`", keep),
    ] {
        assert_ne!(planted, doc, "{name}: nothing planted");
        assert!(
            refusals(&planted, &files, &tool).iter().any(|r| r == words),
            "{name}: taken"
        );
    }
}

/// The entry of a landed change that a later one mends is `KEEP` in the rule's own form, and
/// each thing it must name is refused when it is gone; so is the rule's paragraph, whole or
/// with one of its bounds taken out (#601).
#[test]
fn a_mended_entry_names_both_runs_its_rows_and_its_guards_601() {
    let doc = read(RECORD);
    let files = entries();
    let tool = tool();
    let found = refusals(&doc, &files, &tool);
    assert!(found.is_empty(), "{found:?}");
    let landed = "does not name its landed change and the landed mend";
    let runs = "does not name both runs";
    let clause = "does not name its rows kept, its rows not kept and its guards";
    let rows = "leaves a claimed row neither kept nor not kept";
    let guards = "names no run of its guards";
    let (_, entry) = files
        .iter()
        .find(|(name, _)| name == "2026-12-03-601-read-in-place.md")
        .expect("the entry of #601");
    let (_, evidence) = entry.split_once(THE_GUARDS).expect("its guards");
    let (evidence, _) = evidence.split_once(" | `KEEP`").expect("its verdict");
    let (_, rest) = entry.split_once("Kept: ").expect("its rows kept");
    let (kept, rest) = rest.split_once(NOT_KEPT).expect("its rows not kept");
    let (not_kept, _) = rest.split_once(THE_GUARDS).expect("its guards");
    let both = format!("{kept}{NOT_KEPT}{not_kept}");
    // The claimed rows all named: none of them kept, then no row under `not kept:`.
    let no_row_kept = format!("none{NOT_KEPT}`script_spend/seed_block`, {not_kept}");
    let all_rows_kept = format!("{kept}, `script_bench`{NOT_KEPT}");
    let faults: [(&str, &str, &str); 17] = [
        // A change that has not landed, and one that nothing landed mends.
        ("#1585, landed as `4aae3e86a0`", "#1585", landed),
        (" are mended by pull request #1802,", " stand,", landed),
        ("#1802, landed as `bd762e9bd4`", "#1802", landed),
        ("mended by pull request #1802", "mended by a change", landed),
        // The mend's run still reads a row slower.
        (
            "faster 15 slower 0",
            "faster 14 slower 1",
            "does not read `slower 0`",
        ),
        // Either run gone, or one run given for both.
        (
            "run 51058388475 and run 51073328193",
            "run 51058388475",
            runs,
        ),
        (
            "run 51058388475 and run 51073328193",
            "run 51073328193",
            runs,
        ),
        ("landed pair, run 51058388475", "landed pair, a run", runs),
        (
            "The mend, run 51073328193",
            "The mend, run 51058388475",
            runs,
        ),
        // The rows not kept unnamed, the guards unnamed, a claimed row left out, no row kept.
        ("; not kept: ", "; and ", clause),
        ("; the guards: ", "; and ", clause),
        (
            "the script rows of `script_bench`, `LEVEL`",
            "others, `LEVEL`",
            rows,
        ),
        ("Kept: `script_spend/seed_block`", "Kept: some", rows),
        (&both, &no_row_kept, rows),
        (&both, &all_rows_kept, rows),
        (evidence, "green", guards),
        (evidence, "run 51058388475 and run 51073328193", guards),
    ];
    for (from, to, words) in faults {
        let found = refusals(&doc, &planted_entry(&files, from, to), &tool);
        assert!(
            found.iter().any(|r| r.contains(words)),
            "`{from}` replaced: `{words}` not among {found:?}"
        );
    }
    for (from, to) in [
        (MENDED_KEEP, ""),
        ("the second reads no row `SLOWER`, its", "its"),
        ("at least one, and nothing else", "or none"),
        (
            "every guard `success` on both its sides",
            "whatever it read",
        ),
        ("A change that has not landed is still", "A change is"),
        (
            "nothing mends is still\n`REVERT`",
            "nothing mends is\n`KEEP`",
        ),
    ] {
        let found = refusals(&planted(&doc, from, to), &files, &tool);
        assert!(
            found
                .iter()
                .any(|r| r == "the rule does not say what a mended entry's `KEEP` claims"),
            "`{from}` replaced: {found:?}"
        );
    }
}
