//! The design of the script numbers' large form keeps to its records (#514).
//!
//! `docs/a8/design-514-large-form.md` reads its figures from two measurement
//! records kept beside it, `docs/a8/measurement-514-engines.md` and
//! `docs/a8/measurement-514-prototypes.md`. Read as text:
//!
//! - the page links both records, and both are in the tree;
//! - every measured figure on the page (a ratio `x`, a time `us`, `ms` or
//!   `s`, a share `%`) is, in the order the page writes them, a row of
//!   `CELLS`, which names the cell of a record it is copied from (the table
//!   under a heading, its row and its column, or a numbered line of a
//!   record's prose), and that cell writes the figure in the same unit (a
//!   ratio also as a bare cell of a table whose heading says it holds
//!   ratios); so a figure changed on the page, or moved to the value another
//!   cell of a record writes, is refused by name;
//! - every size on the page (`KiB`, `MiB`), which names a row and is no
//!   measured value, is a size a record writes;
//! - the arithmetic of the 32-bit transform's bound the page states (the
//!   product of its three primes, the largest coefficient at its longest
//!   length, the one below the other, the coefficient bound's own shorter
//!   operand, the margin as a factor and in bits) and of the 64-bit form's
//!   (its product's bits, the margin, the shorter operand of 64-, 80- and
//!   88-bit coefficients) is the arithmetic of the primes it names; every
//!   prime the page writes as `c * 2^k + 1` is that number, is prime (a
//!   Miller-Rabin over the bases that decide every number below 3.3 * 10^24)
//!   and has `c` odd, and each form's root bound is its least `k`.
//!
//! `a_figure_changed_on_the_page_is_refused_514` changes one figure of the
//! tree's page to a number no record writes, and
//! `a_figure_moved_to_another_cells_value_is_refused_514` to the value another
//! cell of the same record writes, and each requires the refusal.
//!
//! What it does not hold: that a record's figure is the measurement of a run
//! (the records are the runs' tables as measured; a reader compares), that a
//! size is the size of the row its sentence speaks of, or a figure the page
//! writes with no unit outside section 3.3's bound (a memory multiple).

#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

use std::path::Path;

/// The design page.
const PAGE: &str = "docs/a8/design-514-large-form.md";

/// The two measurement records, by the name the page links each.
const RECORDS: [&str; 2] = [
    "docs/a8/measurement-514-engines.md",
    "docs/a8/measurement-514-prototypes.md",
];

/// The units of a measurement, as the page writes them after a number.
const UNITS: [&str; 7] = ["x", "us", "ms", "s", "KiB", "MiB", "%"];

/// The units of a size, which names a row of a record's table.
const SIZES: [&str; 2] = ["KiB", "MiB"];

/// The engines' record, an index of `RECORDS`.
const E: usize = 0;

/// The prototypes' record, an index of `RECORDS`.
const P: usize = 1;

/// Each measured figure of the page, in the order the page writes them, and
/// the cell it is copied from: the record, the heading whose text opens
/// with the table's name, the row whose leading cells are these, the column
/// of this heading. An empty column names the line under the heading that
/// opens with the row's one cell (a numbered line of the record's prose).
type Cite = (
    &'static str,
    usize,
    &'static str,
    &'static [&'static str],
    &'static str,
);

/// The page's measured figures and their cells.
const CELLS: [Cite; 88] = [
    ("0.53x", P, "mul", &["1 KiB"], "**ntt64**"),
    ("0.49x", P, "mul", &["1 KiB"], "**ntt32**"),
    ("10.9 us", E, "mul", &["1 KiB"], "num-bigint 0.4.8"),
    ("1.97x", E, "mul", &["1 KiB"], "malachite-nz 0.15.0"),
    ("2.65x", E, "mul", &["1 KiB"], "rug 1.30.0 (GMP)"),
    ("1.32x", P, "mul", &["4 KiB"], "**ntt64**"),
    ("1.81x", P, "sqr", &["4 KiB"], "**ntt64**"),
    ("1.69x", P, "unbal", &["64 KiB"], "**ntt64**"),
    ("1.32x", P, "mul", &["4 KiB"], "**ntt64**"),
    ("2.68x", P, "mul", &["16 KiB"], "**ntt64**"),
    ("13.6x", P, "Native, ratio", &["mul", "1 MiB"], "**ntt64**"),
    ("24.2x", P, "Native, ratio", &["mul", "4 MiB"], "**ntt64**"),
    ("42.4x", P, "Native, ratio", &["mul", "16 MiB"], "**ntt64**"),
    (
        "0.54 s",
        P,
        "Native, ratio",
        &["mul", "16 MiB"],
        "**ntt64**",
    ),
    ("2.68x", P, "mul", &["16 KiB"], "**ntt64**"),
    (
        "33.9x",
        P,
        "Native, ratio",
        &["mul", "16 MiB"],
        "rust-mp 1t",
    ),
    ("28.3x", P, "Native, ratio", &["mul", "16 MiB"], "libbeef"),
    ("67.5x", P, "Native, ratio", &["mul", "16 MiB"], "malachite"),
    ("42.7x", P, "Native, ratio", &["mul", "16 MiB"], "**ntt32**"),
    (
        "17.9x",
        P,
        "wasm32-unknown-unknown under Node 23.10",
        &["default features", "1 MiB"],
        "ntt32",
    ),
    (
        "72 ms",
        P,
        "wasm32-unknown-unknown under Node 23.10",
        &["default features", "1 MiB"],
        "ntt32",
    ),
    (
        "52.9x",
        P,
        "wasm32-unknown-unknown under Node 23.10",
        &["default features", "16 MiB"],
        "ntt32",
    ),
    (
        "1.46 s",
        P,
        "wasm32-unknown-unknown under Node 23.10",
        &["default features", "16 MiB"],
        "ntt32",
    ),
    (
        "11.4x",
        P,
        "wasm32-unknown-unknown under Node 23.10",
        &["default features", "1 MiB"],
        "ntt64",
    ),
    (
        "30.3x",
        P,
        "wasm32-unknown-unknown under Node 23.10",
        &["default features", "16 MiB"],
        "ntt64",
    ),
    ("58.5x", P, "Native, ratio", &["sqr", "16 MiB"], "**ntt64**"),
    ("42.4x", P, "Native, ratio", &["mul", "16 MiB"], "**ntt64**"),
    (
        "18.5x",
        P,
        "Native, ratio",
        &["unbal", "16 MiB"],
        "**ntt64**",
    ),
    (
        "11.7x",
        P,
        "Native, ratio",
        &["unbal", "16 MiB"],
        "**ntt32**",
    ),
    ("6.1x", P, "Native, ratio", &["mul", "16 MiB"], "**ssa**"),
    ("3.76 s", P, "Native, ratio", &["mul", "16 MiB"], "**ssa**"),
    ("2.8 s", P, "What the rows say", &["6."], ""),
    ("3.76 s", P, "Native, ratio", &["mul", "16 MiB"], "**ssa**"),
    (
        "18.5x",
        P,
        "Native, ratio",
        &["unbal", "16 MiB"],
        "**ntt64**",
    ),
    (
        "11.7x",
        P,
        "Native, ratio",
        &["unbal", "16 MiB"],
        "**ntt32**",
    ),
    (
        "17.0x",
        P,
        "Native, ratio",
        &["divrem", "8 MiB"],
        "**ntt64**",
    ),
    (
        "9.5x",
        P,
        "Native, ratio",
        &["divrem", "8 MiB"],
        "**ntt32**",
    ),
    (
        "1.46 s",
        P,
        "wasm32-unknown-unknown under Node 23.10",
        &["default features", "16 MiB"],
        "ntt32",
    ),
    (
        "2.55 s",
        P,
        "wasm32-unknown-unknown under Node 23.10",
        &["default features", "16 MiB"],
        "ntt64",
    ),
    (
        "0.95 s",
        P,
        "wasm32-unknown-unknown under Node 23.10",
        &["`+simd128`", "16 MiB"],
        "ntt32",
    ),
    (
        "93.0x",
        P,
        "wasm32-unknown-unknown under Node 23.10",
        &["`+simd128`", "16 MiB"],
        "ntt32",
    ),
    (
        "1.46 s",
        P,
        "wasm32-unknown-unknown under Node 23.10",
        &["default features", "16 MiB"],
        "ntt32",
    ),
    (
        "3.13 s",
        P,
        "wasm32-unknown-unknown under Node 23.10",
        &["`+simd128`", "16 MiB"],
        "ntt64",
    ),
    ("23.5 us", E, "divrem", &["1 KiB"], "num-bigint 0.4.8"),
    ("1.72x", E, "divrem", &["1 KiB"], "malachite-nz 0.15.0"),
    ("1.32x", E, "divrem", &["1 KiB"], "dashu-int 0.6.3"),
    ("0.27x", P, "divrem", &["1 KiB"], "**ntt64**"),
    ("0.58x", P, "divrem", &["4 KiB"], "**ntt64**"),
    ("1.27x", P, "divrem", &["16 KiB"], "**ntt64**"),
    (
        "7.5x",
        P,
        "Native, ratio",
        &["divrem", "1 MiB"],
        "**ntt64**",
    ),
    (
        "13.0x",
        P,
        "Native, ratio",
        &["divrem", "4 MiB"],
        "**ntt64**",
    ),
    (
        "17.0x",
        P,
        "Native, ratio",
        &["divrem", "8 MiB"],
        "**ntt64**",
    ),
    (
        "1.21 s",
        P,
        "Native, ratio",
        &["divrem", "8 MiB"],
        "**ntt64**",
    ),
    ("17.8x", P, "Native, ratio", &["divrem", "8 MiB"], "GMP"),
    (
        "35.8x",
        P,
        "Native, ratio",
        &["divrem", "8 MiB"],
        "malachite",
    ),
    (
        "1%",
        E,
        "getting in and out",
        &["1 MiB"],
        "num-bigint 0.4.8",
    ),
    (
        "0%",
        E,
        "getting in and out",
        &["4 MiB"],
        "num-bigint 0.4.8",
    ),
    ("0%", E, "getting in and out", &["1 MiB"], "ibig 0.3.6"),
    ("21.85 s", E, "mul", &["16 MiB"], "num-bigint 0.4.8"),
    ("365.91 ms", E, "mul", &["1 MiB"], "num-bigint 0.4.8"),
    ("952.62 ms", E, "divrem", &["1 MiB"], "num-bigint 0.4.8"),
    (
        "1%",
        E,
        "getting in and out",
        &["1 MiB"],
        "num-bigint 0.4.8",
    ),
    ("42.4x", P, "Native, ratio", &["mul", "16 MiB"], "**ntt64**"),
    ("58.5x", P, "Native, ratio", &["sqr", "16 MiB"], "**ntt64**"),
    (
        "18.5x",
        P,
        "Native, ratio",
        &["unbal", "16 MiB"],
        "**ntt64**",
    ),
    (
        "17.0x",
        P,
        "Native, ratio",
        &["divrem", "8 MiB"],
        "**ntt64**",
    ),
    (
        "17.9x",
        P,
        "wasm32-unknown-unknown under Node 23.10",
        &["default features", "1 MiB"],
        "ntt32",
    ),
    (
        "52.9x",
        P,
        "wasm32-unknown-unknown under Node 23.10",
        &["default features", "16 MiB"],
        "ntt32",
    ),
    ("21.85 s", E, "mul", &["16 MiB"], "num-bigint 0.4.8"),
    ("4.43 s", E, "What the rows say", &["4."], ""),
    ("0.53x", P, "mul", &["1 KiB"], "**ntt64**"),
    ("1.94x", P, "mul", &["1 KiB"], "malachite (same run)"),
    ("42.7x", P, "Native, ratio", &["mul", "16 MiB"], "**ntt32**"),
    ("42.4x", P, "Native, ratio", &["mul", "16 MiB"], "**ntt64**"),
    ("67.5x", P, "Native, ratio", &["mul", "16 MiB"], "malachite"),
    ("58.6x", P, "Native, ratio", &["sqr", "16 MiB"], "**ntt32**"),
    (
        "106.2x",
        P,
        "Native, ratio",
        &["sqr", "16 MiB"],
        "malachite",
    ),
    (
        "18.5x",
        P,
        "Native, ratio",
        &["unbal", "16 MiB"],
        "**ntt64**",
    ),
    (
        "43.8x",
        P,
        "Native, ratio",
        &["unbal", "16 MiB"],
        "malachite",
    ),
    (
        "17.0x",
        P,
        "Native, ratio",
        &["divrem", "8 MiB"],
        "**ntt64**",
    ),
    (
        "35.8x",
        P,
        "Native, ratio",
        &["divrem", "8 MiB"],
        "malachite",
    ),
    ("0.53x", P, "mul", &["1 KiB"], "**ntt64**"),
    ("1.94x", P, "mul", &["1 KiB"], "malachite (same run)"),
    ("1.97x", E, "mul", &["1 KiB"], "malachite-nz 0.15.0"),
    (
        "0.95 s",
        P,
        "wasm32-unknown-unknown under Node 23.10",
        &["`+simd128`", "16 MiB"],
        "ntt32",
    ),
    (
        "1.46 s",
        P,
        "wasm32-unknown-unknown under Node 23.10",
        &["default features", "16 MiB"],
        "ntt32",
    ),
    ("26.5x", P, "Native, ratio", &["mul", "16 MiB"], "GMP"),
    ("17.8x", P, "Native, ratio", &["divrem", "8 MiB"], "GMP"),
];

/// A file of the tree, read whole.
fn read(path: &str) -> String {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(root.join(path)).unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// Whether `c` may stand inside a number as written (`1,024`, `13.6`).
fn numeric(c: char) -> bool {
    c.is_ascii_digit() || c == '.' || c == ','
}

/// Every figure of `text` written with a unit: the number's text and its
/// unit, in the order they stand. A number is a run of digits with `,` or `.`
/// between digits; its unit follows at once (`0.53x`) or after one space
/// (`10.9 us`), and is not followed by a letter or a digit (`0x40` is no
/// ratio, `4 times` no time).
fn figures(text: &str) -> Vec<(String, &'static str)> {
    let chars: Vec<char> = text.chars().collect();
    let mut found = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let starts = chars[i].is_ascii_digit()
            && (i == 0 || !(numeric(chars[i - 1]) || chars[i - 1] == '^'));
        if !starts {
            i += 1;
            continue;
        }
        let mut j = i;
        while j < chars.len()
            && (chars[j].is_ascii_digit()
                || (numeric(chars[j]) && chars.get(j + 1).is_some_and(char::is_ascii_digit)))
        {
            j += 1;
        }
        let number: String = chars[i..j].iter().collect();
        let mut k = j;
        if chars.get(k) == Some(&' ') {
            k += 1;
        }
        for unit in UNITS {
            let u: Vec<char> = unit.chars().collect();
            let end = k + u.len();
            if end <= chars.len()
                && chars[k..end] == u[..]
                && !chars.get(end).is_some_and(|c| c.is_ascii_alphanumeric())
                && !(unit == "x" && k != j)
            {
                found.push((number.clone(), unit));
                break;
            }
        }
        i = j;
    }
    found
}

/// Whether `text` holds `number` as a number of its own (not a part of a
/// longer one).
fn holds(text: &str, number: &str) -> bool {
    text.match_indices(number).any(|(at, _)| {
        let before = text[..at].chars().next_back();
        let mut rest = text[at + number.len()..].chars();
        let next = rest.next();
        let then = rest.next();
        !before.is_some_and(|c| numeric(c) || c == '^')
            && !next.is_some_and(|c| c.is_ascii_digit())
            && !(next.is_some_and(|c| c == '.' || c == ',')
                && then.is_some_and(|c| c.is_ascii_digit()))
    })
}

/// Whether `record` writes `number` in `unit`: written with that unit as the
/// page writes one, or, for a ratio, as a bare cell of a table under a heading
/// that says its cells are ratios (`## Native, ratio to num-bigint 0.4.8`).
fn writes(record: &str, number: &str, unit: &str) -> bool {
    if figures(record)
        .iter()
        .any(|(n, u)| n == number && *u == unit)
    {
        return true;
    }
    if unit != "x" {
        return false;
    }
    let mut ratios = false;
    record.lines().any(|line| {
        if line.starts_with('#') {
            ratios = line.contains("ratio");
            return false;
        }
        ratios && line.starts_with('|') && holds(line, number)
    })
}

/// The sizes of `page` that neither record writes, each as `<number> <unit>`.
fn unfound(page: &str, records: &[String]) -> Vec<String> {
    figures(page)
        .into_iter()
        .filter(|(_, unit)| SIZES.contains(unit))
        .filter(|(number, unit)| !records.iter().any(|r| writes(r, number, unit)))
        .map(|(number, unit)| format!("{number} {unit}"))
        .collect()
}

/// The cells of a table's row, less the outer bars.
fn row_cells(line: &str) -> Vec<&str> {
    line.trim()
        .trim_start_matches('|')
        .trim_end_matches('|')
        .split('|')
        .map(str::trim)
        .collect()
}

/// The text of the cell `CELLS` names in `record`, and whether its table's
/// heading says it holds ratios; `None` when the record has no such cell.
fn cell(record: &str, table: &str, row: &[&str], column: &str) -> Option<(String, bool)> {
    let mut lines = record.lines();
    let heading = lines
        .by_ref()
        .find(|l| l.starts_with('#') && l.trim_start_matches('#').trim().starts_with(table))?;
    let ratios = heading.contains("ratio");
    let mut under = lines.take_while(|l| !l.starts_with('#'));
    if column.is_empty() {
        return under
            .find(|l| l.trim_start().starts_with(row[0]))
            .map(|l| (l.to_owned(), ratios));
    }
    let header = under.find(|l| l.starts_with('|'))?;
    let at = row_cells(header).iter().position(|c| *c == column)?;
    under
        .take_while(|l| l.starts_with('|'))
        .map(row_cells)
        .find(|cells| cells.len() > at && cells.starts_with(row))
        .map(|cells| (cells[at].to_owned(), ratios))
}

/// Whether the text of a cell writes `number` in `unit`.
fn in_cell(text: &str, ratios: bool, number: &str, unit: &str) -> bool {
    figures(text).iter().any(|(n, u)| n == number && *u == unit)
        || (unit == "x" && ratios && holds(text, number))
}

/// The page's measured figures that are not the figure of the cell `CELLS`
/// names for them, each opening with the page's `<number> <unit>`.
fn misplaced(page: &str, records: &[String]) -> Vec<String> {
    let measured: Vec<(String, &str)> = figures(page)
        .into_iter()
        .filter(|(_, unit)| !SIZES.contains(unit))
        .collect();
    let mut wrong = Vec::new();
    for (at, (number, unit)) in measured.iter().enumerate() {
        let Some(&(cited, record, table, row, column)) = CELLS.get(at) else {
            wrong.push(format!(
                "{number} {unit}: figure {at} of the page cites no cell"
            ));
            continue;
        };
        let mine = figures(cited);
        if mine.len() != 1 || mine[0].0 != *number || mine[0].1 != *unit {
            wrong.push(format!(
                "{number} {unit}: figure {at} of the page, where `CELLS` cites {cited}"
            ));
            continue;
        }
        match cell(&records[record], table, row, column) {
            Some((text, ratios)) if in_cell(&text, ratios, number, unit) => {}
            found => wrong.push(format!(
                "{number} {unit}: figure {at} of the page is not the cell {table} {row:?} \
                 {column} of {}: {found:?}",
                RECORDS[record]
            )),
        }
    }
    if CELLS.len() > measured.len() {
        wrong.push(format!(
            "`CELLS` cites {} figures the page does not write",
            CELLS.len() - measured.len()
        ));
    }
    wrong
}

/// A number written with `,` between its thousands, as the page writes one.
fn grouped(n: u128) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

#[test]
fn the_page_links_its_two_records_514() {
    let page = read(PAGE);
    for record in RECORDS {
        let name = record.rsplit('/').next().expect("a file name");
        assert!(page.contains(&format!("]({name})")), "{PAGE} links {name}");
        assert!(!read(record).trim().is_empty(), "{record} holds the record");
        assert!(
            read(record).contains(&format!("]({})", "design-514-large-form.md")),
            "{record} names the page"
        );
    }
    assert!(
        page.contains("tests/arch_design_514_figures.rs"),
        "{PAGE} names its guard"
    );
}

#[test]
fn every_figure_with_a_unit_on_the_page_is_a_records_514() {
    let page = read(PAGE);
    let records: Vec<String> = RECORDS.iter().map(|r| read(r)).collect();
    let all = figures(&page);
    assert!(
        all.len() >= 100,
        "the page's figures are read ({} found)",
        all.len()
    );
    for unit in UNITS {
        assert!(
            all.iter().any(|(_, u)| *u == unit),
            "a figure in `{unit}` is read"
        );
    }
    let wrong = misplaced(&page, &records);
    assert!(
        wrong.is_empty(),
        "{PAGE} writes figures that are not their cells: {wrong:#?}"
    );
    let missing = unfound(&page, &records);
    assert!(
        missing.is_empty(),
        "{PAGE} writes sizes no record writes: {missing:?}"
    );
}

#[test]
fn a_figure_changed_on_the_page_is_refused_514() {
    let page = read(PAGE);
    let records: Vec<String> = RECORDS.iter().map(|r| read(r)).collect();
    for planted in ["42.4x", "0.54 s", "10.9 us", "365.91 ms", "1%"] {
        assert!(page.contains(planted), "the page writes {planted}");
        let changed = planted.replacen(|c: char| c.is_ascii_digit(), "987654", 1);
        let page = page.replacen(planted, &changed, 1);
        let wrong = misplaced(&page, &records);
        assert_eq!(
            wrong.len(),
            1,
            "{planted} changed to {changed} is refused alone: {wrong:?}"
        );
        assert!(
            wrong[0].starts_with("987654"),
            "the refusal names the changed figure: {wrong:?}"
        );
    }
    let changed = page.replacen("two 16 MiB operands", "two 987654 MiB operands", 1);
    assert_eq!(
        unfound(&changed, &records),
        vec!["987654 MiB".to_owned()],
        "a size no record writes is refused"
    );
    assert!(
        !holds("a 13.65 b", "13.6"),
        "a longer number is not the figure"
    );
    assert!(
        !holds("a 113.6 b", "13.6"),
        "a longer number is not the figure"
    );
    assert!(
        holds("a **13.6** b", "13.6"),
        "a figure in bold is the figure"
    );
    assert!(
        holds("ends 13.6.", "13.6"),
        "a figure ending a sentence is the figure"
    );
    assert!(
        !writes("took 13.7 us", "13.7", "x"),
        "a time is not a ratio"
    );
    assert!(
        !writes("took 13.7 us", "13.7", "ms"),
        "a time in another unit is not the figure"
    );
    assert!(
        writes("## Native, ratio\n| mul | **13.6** |", "13.6", "x"),
        "a ratio table's cell is a ratio"
    );
    assert!(
        !writes("## Memory\n| mul | 13.6 |", "13.6", "x"),
        "another table's cell is no ratio"
    );
    assert_eq!(
        figures("0x40 and 4 times and 2^23 MiB"),
        Vec::<(String, &str)>::new()
    );
}

#[test]
fn a_figure_moved_to_another_cells_value_is_refused_514() {
    let page = read(PAGE);
    let records: Vec<String> = RECORDS.iter().map(|r| read(r)).collect();
    // Each figure moved to the value another cell of the same record writes
    // in the same unit: another row (13.6x is ntt64's `mul` at 1 MiB, 24.2x
    // its 4 MiB row), another column (10.9 us is `num-bigint`'s 1 KiB, 10.0
    // us `astro-float`'s), another table (365.91 ms is `mul` at 1 MiB, 372.07
    // ms `sqr`'s).
    for (planted, moved) in [
        ("ntt64: 13.6x at 1 MiB", "ntt64: 24.2x at 1 MiB"),
        ("hold that size (10.9 us)", "hold that size (10.0 us)"),
        (
            "`num-bigint` 365.91 ms on `mul`",
            "`num-bigint` 372.07 ms on `mul`",
        ),
        ("1.46 s against ntt64 2.55 s", "1.46 s against ntt64 3.13 s"),
    ] {
        assert!(page.contains(planted), "the page writes {planted}");
        let changed = page.replacen(planted, moved, 1);
        let figure = figures(moved)
            .into_iter()
            .find(|f| !figures(planted).contains(f))
            .expect("one figure moves");
        assert!(
            records.iter().any(|r| writes(r, &figure.0, figure.1)),
            "{} {} is a figure a record writes",
            figure.0,
            figure.1
        );
        let wrong = misplaced(&changed, &records);
        assert_eq!(
            wrong.len(),
            1,
            "{planted} moved to {moved} is refused alone: {wrong:?}"
        );
        assert!(
            wrong[0].starts_with(&format!("{} {}", figure.0, figure.1)),
            "the refusal names the moved figure: {wrong:?}"
        );
    }
    let cited = cell(&records[P], "Native, ratio", &["mul", "1 MiB"], "**ntt64**");
    assert_eq!(cited, Some(("**13.6**".to_owned(), true)), "a cell is read");
    assert_eq!(
        cell(&records[P], "What the rows say", &["6."], "").map(|(l, _)| holds(&l, "2.8")),
        Some(true),
        "a numbered line is read"
    );
    assert_eq!(
        cell(&records[P], "Native, ratio", &["mul", "2 MiB"], "**ntt64**"),
        None,
        "a row no table holds is no cell"
    );
}

/// Whether `n` is prime: Miller-Rabin over the bases 2 to 37, which decide
/// every number below 3.3 * 10^24, so every number here (each below 2^64).
fn prime(n: u128) -> bool {
    const BASES: [u128; 12] = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37];
    if n < 2 {
        return false;
    }
    if let Some(&b) = BASES.iter().find(|&&b| n.is_multiple_of(b)) {
        return n == b;
    }
    assert!(
        n < 1 << 64,
        "{n} is below 2^64, so a product of two residues fits"
    );
    let mut d = n - 1;
    let mut s = 0;
    while d.is_multiple_of(2) {
        d /= 2;
        s += 1;
    }
    let power = |mut b: u128, mut e: u128| {
        let mut x = 1;
        while e > 0 {
            if e & 1 == 1 {
                x = x * b % n;
            }
            b = b * b % n;
            e >>= 1;
        }
        x
    };
    BASES.iter().all(|&a| {
        let mut x = power(a, d);
        if x == 1 || x == n - 1 {
            return true;
        }
        (1..s).any(|_| {
            x = x * x % n;
            x == n - 1
        })
    })
}

/// The primes of a form: each the number written, `c * 2^k + 1` with `c`
/// odd, prime, and written so on the page; the root bound the least `k`.
fn the_primes_of_a_form(page: &str, primes: &[(u128, u128, u32)]) -> u32 {
    for &(p, c, k) in primes {
        assert_eq!(p, c * (1 << k) + 1, "{p} = {c} * 2^{k} + 1");
        assert!(c % 2 == 1, "2^{k} is the whole power of two in {p} - 1");
        assert!(prime(p), "{p} is prime");
        assert!(
            page.contains(&format!("{} = {c} * 2^{k} + 1", grouped(p))),
            "{PAGE} writes {p}'s form"
        );
    }
    primes
        .iter()
        .map(|&(_, _, k)| k)
        .min()
        .expect("three primes")
}

/// `log2(x)`, two decimals, as the page writes a count of bits.
fn bits(x: f64) -> String {
    format!("{:.2}", x.log2())
}

#[test]
fn the_32_bit_bound_is_the_arithmetic_of_its_primes_514() {
    let page = read(PAGE);
    let primes: [(u128, u128, u32); 3] = [
        (998_244_353, 119, 23),
        (754_974_721, 45, 24),
        (469_762_049, 7, 26),
    ];
    let least_root = the_primes_of_a_form(&page, &primes);
    assert_eq!(least_root, 23, "the root bound is 2^23");
    assert!(
        page.contains("| 2^23 |"),
        "{PAGE} writes the root bound 2^23"
    );
    let mut product: u128 = 1;
    for (p, _, _) in primes {
        assert!(
            4 * p < 1 << 32,
            "the lazy butterflies' 4p of {p} fits the word"
        );
        product *= p;
    }
    let word = (1u128 << 32) - 1;
    let coefficient = (1u128 << (least_root - 1)) * word * word;
    assert!(
        coefficient < product,
        "the largest coefficient at 2^23 is below the product"
    );
    assert!(
        coefficient < 1 << 86,
        "the largest coefficient is below 2^86"
    );
    assert!(
        page.contains(&grouped(product)),
        "{PAGE} writes the product {product}"
    );
    assert!(
        page.contains(&grouped(coefficient)),
        "{PAGE} writes the coefficient {coefficient}"
    );
    #[allow(clippy::cast_precision_loss)] // Two decimals of a ratio of two numbers near 2^88.
    let (m, c) = (product as f64, coefficient as f64);
    let checks = [
        (format!("about 2^{}", bits(m)), "the product's bits"),
        (
            format!("`M` is {:.2} times it", m / c),
            "the margin as a factor",
        ),
        (format!("{} bits", bits(m / c)), "the margin in bits"),
    ];
    for (text, what) in checks {
        assert!(page.contains(&text), "{PAGE} writes {what}: {text}");
    }
    let shorter = product / (word * word);
    assert_eq!(
        shorter, 19_192_320,
        "the coefficient bound's shorter operand"
    );
    assert!(
        page.contains(&format!(
            "a shorter operand of {} coefficients",
            grouped(shorter)
        )),
        "{PAGE} writes the coefficient bound's shorter operand {shorter}"
    );
    assert_eq!(
        (1u128 << (least_root - 1)) * 4,
        16 << 20,
        "a product of 2^23 coefficients is one of two 16 MiB operands"
    );
    assert!(
        page.contains("2^23 coefficients: a product of two 16 MiB operands"),
        "{PAGE} writes the longest length's operands"
    );
}

#[test]
fn the_64_bit_bound_is_the_arithmetic_of_its_primes_514() {
    let page = read(PAGE);
    let wide: [(u128, u128, u32); 3] = [
        (4_179_340_454_199_820_289, 29, 57),
        (2_485_986_994_308_513_793, 69, 55),
        (2_053_641_430_080_946_177, 57, 55),
    ];
    let least_root = the_primes_of_a_form(&page, &wide);
    assert_eq!(least_root, 55, "the root bound is 2^55");
    assert!(
        page.contains("| 2^55 |"),
        "{PAGE} writes the root bound 2^55"
    );
    for (p, _, _) in wide {
        assert!(p < 1 << 62, "{p} is below 2^62");
    }
    // The product passes 128 bits, so its bits are summed; each prime is
    // exact in a double's 53 bits to within a part in 2^53, far inside the
    // two decimals the page writes.
    #[allow(clippy::cast_precision_loss)]
    let m: f64 = wide.iter().map(|&(p, _, _)| (p as f64).log2()).sum();
    // `(2^64 - 1)^2` fits 128 bits, so `2^54 * (2^64 - 1)^2` is below
    // 2^182, and by less than 2^-60 of a bit: the margin is read against 182.
    let word = u128::from(u64::MAX);
    assert!(
        word.checked_mul(word).is_some(),
        "the largest coefficient is below 2^182"
    );
    let coefficient = f64::from(least_root - 1) + 128.0;
    assert!(
        page.contains("`2^54 * (2^64 - 1)^2`, below 2^182"),
        "{PAGE} writes the coefficient bound"
    );
    let checks = [
        (format!("about 2^{m:.2}"), "the product's bits"),
        (
            format!("| {:.2} bits |", m - coefficient),
            "the margin in bits",
        ),
        (
            format!("a shorter operand of about 2^{:.1} coefficients", m - 128.0),
            "the 64-bit coefficients' shorter operand",
        ),
        (
            format!("80-bit coefficients is bounded at about 2^{:.1}", m - 160.0),
            "the 80-bit coefficients' shorter operand",
        ),
        (
            format!("88-bit ones at about 2^{:.1}", m - 176.0),
            "the 88-bit coefficients' shorter operand",
        ),
    ];
    for (text, what) in checks {
        assert!(page.contains(&text), "{PAGE} writes {what}: {text}");
    }
}

#[test]
fn the_primality_check_refuses_what_is_no_prime_514() {
    assert!(prime(998_244_353), "a transform prime is prime");
    assert!(prime(2), "two is prime");
    assert!(!prime(1), "one is no prime");
    assert!(!prime(3 * (1 << 55) + 1), "3 * 2^55 + 1 is no prime");
    assert!(!prime(998_244_353 * 3), "a multiple of a prime is no prime");
    assert!(
        !prime(3_215_031_751),
        "a strong pseudoprime to the bases 2, 3, 5 and 7 is no prime"
    );
    assert!(
        !prime(2_152_302_898_747),
        "a strong pseudoprime to the bases 2 to 11 is no prime"
    );
}
