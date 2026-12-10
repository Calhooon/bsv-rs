//! `docs/ARCH-RULES.md` read back by the rules it describes: each architecture test holds the
//! tables and counts its section restates of the test's own constants, and names the first row
//! or count that differs. A module of `arch_support` and, through `#[path]`, of the tests that
//! do not take the scanner.
#![allow(dead_code)] // Each integration test reads a different part of the document.

use std::path::Path;

/// The document every rule's section stands in.
pub(crate) const RULES: &str = "docs/ARCH-RULES.md";

/// The document's text, its line endings read as `\n`.
pub(crate) fn document() -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(RULES);
    std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("{}: {e}", path.display()))
        .replace("\r\n", "\n")
}

/// The text of the section whose heading opens with `heading` (`"3."`, `"Feature"`), to the
/// next `## ` heading; empty when no heading opens so.
pub(crate) fn section<'a>(rules: &'a str, heading: &str) -> &'a str {
    let marker = format!("\n## {heading}");
    rules
        .split(marker.as_str())
        .nth(1)
        .and_then(|rest| rest.split("\n## ").next())
        .unwrap_or("")
}

/// The cells of each table row of a section whose first cell is a code span, trimmed, the
/// first cell without its backticks.
pub(crate) fn rows(section: &str) -> Vec<Vec<String>> {
    section
        .lines()
        .filter(|line| line.starts_with("| `"))
        .map(|line| {
            line.trim()
                .trim_matches('|')
                .split('|')
                .enumerate()
                .map(|(at, cell)| {
                    let cell = cell.trim();
                    if at == 0 {
                        cell.trim_matches('`').to_owned()
                    } else {
                        cell.to_owned()
                    }
                })
                .collect()
        })
        .collect()
}

/// The first two cells of each row, written `first second`.
pub(crate) fn row_pairs(section: &str) -> Vec<String> {
    rows(section)
        .iter()
        .map(|cells| {
            format!(
                "{} {}",
                cells.first().map_or("", String::as_str),
                cells.get(1).map_or("", String::as_str)
            )
        })
        .collect()
}

/// The code spans of a text, in order.
pub(crate) fn spans(text: &str) -> Vec<String> {
    text.split('`')
        .skip(1)
        .step_by(2)
        .map(str::to_owned)
        .collect()
}

/// The text between `from` and the next `to` after it, empty when either is absent.
pub(crate) fn between<'a>(text: &'a str, from: &str, to: &str) -> &'a str {
    text.split_once(from)
        .and_then(|(_, rest)| rest.split_once(to))
        .map_or("", |(inside, _)| inside)
}

/// The first row where the document's rows differ from the test's, both written as text, or
/// `None`.
pub(crate) fn first_differing_row(
    heading: &str,
    document: &[String],
    test: &[String],
) -> Option<String> {
    let label = heading.trim_end_matches('.');
    (0..document.len().max(test.len())).find_map(|at| {
        let (row, held) = (document.get(at), test.get(at));
        (row != held).then(|| {
            format!(
                "{RULES} section {label}, row {}: the document reads {}, the test holds {}",
                at + 1,
                row.map_or("none", String::as_str),
                held.map_or("none", String::as_str),
            )
        })
    })
}

/// Runs of white space read as one space, so a phrase matches across the document's wrapped
/// lines.
pub(crate) fn flatten(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The first of `phrases` the section does not read, named, or `None`. A bold phrase holding a
/// number (`**6 sites in 4 files**`) is read exactly: a second bold phrase of its shape with
/// other numbers beside it is named too.
pub(crate) fn first_missing_phrase(
    heading: &str,
    section: &str,
    phrases: &[String],
) -> Option<String> {
    let label = heading.trim_end_matches('.');
    let flat = flatten(section);
    phrases.iter().find_map(|phrase| {
        let phrase_flat = flatten(phrase);
        if !flat.contains(&phrase_flat) {
            return Some(format!(
                "{RULES} section {label}: the document does not read `{phrase}`"
            ));
        }
        other_count_of_shape(&flat, &phrase_flat).map(|other| {
            format!("{RULES} section {label}: the document reads `{other}` beside `{phrase}`")
        })
    })
}

/// The text with each run of digits read as one `#`.
fn shape(text: &str) -> String {
    let mut out = String::new();
    for c in text.chars() {
        if c.is_ascii_digit() {
            if !out.ends_with('#') {
                out.push('#');
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// A bold span of the text with the shape of `phrase` (a bold phrase holding a number) and
/// other numbers, or `None`.
fn other_count_of_shape(text: &str, phrase: &str) -> Option<String> {
    let bold = phrase.starts_with("**") && phrase.ends_with("**");
    if !bold || !phrase.chars().any(|c| c.is_ascii_digit()) {
        return None;
    }
    let wanted = shape(phrase);
    text.split("**")
        .skip(1)
        .step_by(2)
        .map(|inside| format!("**{inside}**"))
        .find(|span| span != phrase && shape(span) == wanted)
}

/// A number from 0 to 99 as the document writes it in words.
pub(crate) fn words(n: usize) -> String {
    const ONES: [&str; 20] = [
        "zero",
        "one",
        "two",
        "three",
        "four",
        "five",
        "six",
        "seven",
        "eight",
        "nine",
        "ten",
        "eleven",
        "twelve",
        "thirteen",
        "fourteen",
        "fifteen",
        "sixteen",
        "seventeen",
        "eighteen",
        "nineteen",
    ];
    const TENS: [&str; 10] = [
        "", "", "twenty", "thirty", "forty", "fifty", "sixty", "seventy", "eighty", "ninety",
    ];
    match n {
        0..=19 => ONES[n].to_owned(),
        20..=99 if n.is_multiple_of(10) => TENS[n / 10].to_owned(),
        20..=99 => format!("{}-{}", TENS[n / 10], ONES[n % 10]),
        _ => panic!("{n}: the document writes no number past 99 in words"),
    }
}

/// A `(file, count)` list summed by file, in the order each file first appears.
pub(crate) fn sums_by_file<'a>(
    entries: impl IntoIterator<Item = (&'a str, usize)>,
) -> Vec<(String, usize)> {
    let mut sums: Vec<(String, usize)> = Vec::new();
    for (file, count) in entries {
        match sums.iter_mut().find(|(held, _)| held == file) {
            Some((_, sum)) => *sum += count,
            None => sums.push((file.to_owned(), count)),
        }
    }
    sums
}

/// How the document states a list of `n` entries: `**Allowlist: empty.**`, `**Allowlist: one
/// entry.**`, `**Allowlist: four entries.**`.
pub(crate) fn allowlist(n: usize) -> String {
    match n {
        0 => "**Allowlist: empty.**".to_owned(),
        1 => "**Allowlist: one entry.**".to_owned(),
        n => format!("**Allowlist: {} entries.**", words(n)),
    }
}
