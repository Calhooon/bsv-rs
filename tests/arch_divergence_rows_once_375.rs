//! One matter, one row of the root guide's divergence list (#375).
//!
//! Two pull requests that each edit a row of `CLAUDE.md`'s "Known cross-SDK
//! divergences" list can, on their merges, leave the row twice: one copy
//! carrying the later edit, the other the earlier text, with no conflict to
//! say so. Four rows stood twice on `beta` that way until #375 made each one
//! row, and in each pair one copy said what the code no longer does (the
//! link bound's lookup answering `None` where it answers a `Result`, the
//! Teranode broadcaster answering `Ok` for a body past its size bound, the
//! fee-policy reader without its URL check).
//!
//! The rules, read from the text alone: no two rows of the list open with the
//! same [`PREFIX_CHARS`] characters, and no two rows carry the same title (the
//! text before the first `: ` inside a row's opening [`TITLE_CHARS`]
//! characters; the fee-policy pair shared its title and its opening 47
//! characters alone), save the families of [`DISTINCT`], rows that open with
//! one sentence on purpose and are told apart by words each row alone
//! carries. A family whose rows are not exactly its words, one row a word,
//! fails too, so a family that loses a row, gains a twin or changes its
//! opening is read again. Not seen, stated: two rows of one matter whose
//! openings and titles both differ; such a pair is a reader's matter.
//!
//! The same merges double a row of a guide's Files table. Every guide the
//! repository carries (each `CLAUDE.md` at the root and under `src/`,
//! `tests/` and `benches/`, and `docs/ARCH-RULES.md`) is read too: inside one
//! section (the text between two headings, a fenced block skipped) that holds
//! a table whose header opens with `File`, `Path` or `Module`, no two table rows carry
//! the same first cell, a row separated from its table by a blank line
//! counted with it. Pull request #1201 found fourteen files named twice or more
//! that way in five guides, seven of them in the transaction module's. Not
//! seen, stated: one file named under two spellings of its cell (a path and a
//! bare name), and a table whose header opens otherwise, where a repeated
//! first cell can be the table's shape (one row per pair of two columns).

#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// How many characters of a row's opening two rows may not share.
const PREFIX_CHARS: usize = 70;

/// How far into a row its title (the text before the first `: `) is looked for.
const TITLE_CHARS: usize = 200;

/// The list's heading in the root guide.
const HEADING: &str = "## Known cross-SDK divergences (keep this list honest)";

/// The rows that share their opening on purpose: the opening, and for each
/// row of the family the words that row alone carries.
const DISTINCT: &[(&str, &[&str])] = &[
    (
        // #817's four writer refusals, each gone with #843's typed leaf.
        "- Until #843's typed leaf (its row above: a state no leaf holds since,",
        &[
            "`Missing hash at height H, offset O`",
            "`Invalid hash at height H, offset O:",
            "carries a hash, which a BUMP's duplicate flag cannot write",
            "is flagged txid, which a BUMP's duplicate flag cannot write",
        ],
    ),
    (
        // The code-5 body answered to createAction and signAction, and to
        // internalizeAction.
        "- `HttpWalletJson` reads a 400 code-5 body with `reviewActionResults` ",
        &["`HTTPWalletJSON` does (#339)", "(#1058):"],
    ),
];

/// The rows of the list in `guide`, in order.
fn rows(guide: &str) -> Vec<&str> {
    let at = guide
        .find(HEADING)
        .expect("the root guide has its divergence list");
    let section = &guide[at + HEADING.len()..];
    let section = section.split("\n## ").next().unwrap_or(section);
    section.lines().filter(|l| l.starts_with("- ")).collect()
}

/// What is wrong with the rows of `guide`, one line a fault.
fn faults(guide: &str) -> Vec<String> {
    let mut by_opening: BTreeMap<String, Vec<&str>> = BTreeMap::new();
    for row in rows(guide) {
        let opening: String = row.chars().take(PREFIX_CHARS).collect();
        by_opening.entry(opening).or_default().push(row);
    }
    let mut faults = Vec::new();
    for (opening, rows) in &by_opening {
        if rows.len() < 2 {
            continue;
        }
        let Some((_, words)) = DISTINCT.iter().find(|(o, _)| o == opening) else {
            faults.push(format!(
                "{} rows open with {opening:?}: one matter is one row",
                rows.len()
            ));
            continue;
        };
        if rows.len() != words.len() {
            faults.push(format!(
                "{} rows open with {opening:?}, a family of {} distinct rows",
                rows.len(),
                words.len()
            ));
        }
        for word in *words {
            let carrying = rows.iter().filter(|r| r.contains(word)).count();
            if carrying != 1 {
                faults.push(format!(
                    "{carrying} rows opening with {opening:?} carry {word:?}, which one row alone carries"
                ));
            }
        }
    }
    let mut by_title: BTreeMap<String, Vec<&str>> = BTreeMap::new();
    for row in rows(guide) {
        let head: String = row.chars().take(TITLE_CHARS).collect();
        if let Some((title, _)) = head.split_once(": ") {
            by_title.entry(title.to_string()).or_default().push(row);
        }
    }
    for (title, rows) in &by_title {
        let in_a_family = |row: &&str| DISTINCT.iter().any(|(o, _)| row.starts_with(o));
        if rows.len() > 1 && !rows.iter().all(in_a_family) {
            faults.push(format!(
                "{} rows carry the title {title:?}: one matter is one row",
                rows.len()
            ));
        }
    }
    for (opening, _) in DISTINCT {
        if by_opening.get(*opening).is_none_or(|r| r.len() < 2) {
            faults.push(format!(
                "no two rows open with {opening:?}: its entry of DISTINCT goes"
            ));
        }
    }
    faults
}

fn root_guide() -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("CLAUDE.md");
    std::fs::read_to_string(&path).expect("the root guide reads")
}

#[test]
fn no_row_of_the_divergence_list_stands_twice_375() {
    let found = faults(&root_guide());
    assert!(found.is_empty(), "{}", found.join("\n"));
}

#[test]
fn a_row_written_twice_is_refused_375() {
    let guide = root_guide();
    let row = rows(&guide)
        .into_iter()
        .find(|r| r.contains("(#1161)"))
        .expect("the Teranode row of #1161 is a row");
    let twice = guide.replacen(row, &format!("{row}\n{row}"), 1);
    let found = faults(&twice);
    assert_eq!(found.len(), 2, "{found:?}");
    assert!(
        found.iter().all(|f| f.contains("one matter is one row")),
        "{found:?}"
    );
}

#[test]
fn a_row_of_another_opening_and_the_same_title_is_refused_375() {
    let guide = root_guide();
    let row = rows(&guide)
        .into_iter()
        .find(|r| r.contains("(#1161)"))
        .expect("the Teranode row of #1161 is a row");
    let (title, rest) = row.split_once(": ").expect("the row has a title");
    let other = format!("{title}: a later edit of the same matter. {rest}");
    let twice = guide.replacen(row, &format!("{row}\n{other}"), 1);
    let found = faults(&twice);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].contains("rows carry the title"), "{found:?}");
}

#[test]
fn a_family_row_written_twice_is_refused_375() {
    let guide = root_guide();
    let row = rows(&guide)
        .into_iter()
        .find(|r| r.contains("`Missing hash at height H, offset O`"))
        .expect("the hashless leaf's row is a row");
    let twice = guide.replacen(row, &format!("{row}\n{row}"), 1);
    let found = faults(&twice);
    assert!(
        found
            .iter()
            .any(|f| f.contains("a family of 4 distinct rows")),
        "{found:?}"
    );
    assert!(
        found.iter().any(|f| f.contains("2 rows opening with")),
        "{found:?}"
    );
}

/// The headers' first cells that make a table a Files table.
const FILES_HEADERS: &[&str] = &["File", "Path", "Module"];

/// A table row's first cell, trimmed; `None` for a header rule (`|---|`).
fn first_cell(line: &str) -> Option<&str> {
    let body = line.strip_prefix('|')?;
    let cell = body.split(" | ").next().unwrap_or(body).trim();
    let cell = cell.trim_end_matches('|').trim();
    if cell.is_empty() || cell.chars().all(|c| matches!(c, '-' | ':' | ' ')) {
        return None;
    }
    Some(cell)
}

/// The rows of a Files table of `text` that name a file twice in one
/// section, one line a fault, naming `name`, the lines and the cell.
fn files_table_faults(name: &str, text: &str) -> Vec<String> {
    let mut faults = Vec::new();
    let mut seen: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut files_section = false;
    let mut fenced = false;
    let mut flush = |seen: &mut BTreeMap<String, Vec<usize>>| {
        for (cell, lines) in std::mem::take(seen) {
            if lines.len() > 1 {
                faults.push(format!(
                    "{name}: lines {lines:?} of one Files table all name {cell}: one file is one row"
                ));
            }
        }
    };
    for (i, line) in text.lines().enumerate() {
        if line.trim_start().starts_with("```") {
            fenced = !fenced;
            continue;
        }
        if fenced {
            continue;
        }
        if line.starts_with('#') {
            flush(&mut seen);
            files_section = false;
            continue;
        }
        let Some(cell) = first_cell(line) else {
            continue;
        };
        if FILES_HEADERS.contains(&cell) {
            files_section = true;
            continue;
        }
        if files_section {
            seen.entry(cell.to_string()).or_default().push(i + 1);
        }
    }
    flush(&mut seen);
    faults
}

/// Every guide the repository carries, by its path from the root.
fn guides() -> Vec<PathBuf> {
    fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
        let mut entries: Vec<_> = std::fs::read_dir(dir)
            .expect("a guide's folder reads")
            .map(|e| e.expect("a folder entry reads").path())
            .collect();
        entries.sort();
        for path in entries {
            if path.is_dir() {
                walk(&path, out);
            } else if path.file_name().is_some_and(|n| n == "CLAUDE.md") {
                out.push(path);
            }
        }
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut out = vec![root.join("CLAUDE.md"), root.join("docs/ARCH-RULES.md")];
    for dir in ["src", "tests", "benches"] {
        walk(&root.join(dir), &mut out);
    }
    out
}

#[test]
fn no_files_table_names_a_file_twice_375() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let guides = guides();
    assert!(guides.len() > 30, "the guides are found: {}", guides.len());
    let mut found = Vec::new();
    for path in &guides {
        let text = std::fs::read_to_string(path).expect("a guide reads");
        let name = path
            .strip_prefix(root)
            .unwrap_or(path)
            .display()
            .to_string();
        found.extend(files_table_faults(&name, &text));
    }
    assert!(found.is_empty(), "{}", found.join("\n"));
}

#[test]
fn a_files_row_written_twice_is_refused_even_past_a_blank_line_375() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/transaction/CLAUDE.md");
    let guide = std::fs::read_to_string(path).expect("the transaction guide reads");
    let row = guide
        .lines()
        .find(|l| l.starts_with("| `tx_json.rs` |"))
        .expect("the guide's Files table names tx_json.rs");
    let twice = guide.replacen(row, &format!("{row}\n\n{row}"), 1);
    let found = files_table_faults("src/transaction/CLAUDE.md", &twice);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].contains("`tx_json.rs`"), "{found:?}");
}

#[test]
fn a_table_of_another_header_may_repeat_its_first_cell_375() {
    let text = "## Scopes\n\n| Kind | Flag | Byte |\n|---|---|---|\n\
                | `All` | `false` | `0x41` |\n| `All` | `true` | `0xC1` |\n\n\
                ## Files\n\n| File | Purpose |\n|---|---|\n| `a.rs` | one |\n\n\
                ```text\n| `a.rs` | in a fenced block |\n```\n\n\
                ## Next\n\n| File | Purpose |\n|---|---|\n| `a.rs` | another section |\n";
    assert_eq!(files_table_faults("sample", text), Vec::<String>::new());
}
