//! Every row of the root guide's divergence list states its filing in one of
//! three forms (#375).
//!
//! A row says what this crate does (its verdict: `Ours:`, `Theirs:` or both).
//! A row whose verdict names another implementation as the one that differs
//! carries a `Theirs:` clause that opens with that implementation's name and
//! then exactly one of three forms:
//!
//! - `filed: <owner>/<repo>#<number>`, an issue or pull request that exists;
//! - `fixed: <owner>/<repo>@<commit>, <date>` or
//!   `fixed: <owner>/<repo> v<version>, <date>`;
//! - `no public filing`.
//!
//! A row whose verdict is this crate's own (it differs by choice, or follows
//! one of two references that disagree) carries no filing words: its
//! `Theirs:` clause, where it has one, opens with `none`. Outside a `Theirs:`
//! clause no row carries a filing word (`filed`, `filing`, `fixed:`). And the
//! words of a filing's state that is not one of the forms (`pending`,
//! `draft`, `queue`, `to be filed`) appear nowhere in the list, save the
//! phrases of [`ALLOWED`], each a statement of a difference in which the word
//! names a thing of the code, not a filing.
//!
//! Read from the text alone: the number a form names is not fetched here
//! (each was read when the row took its form); a form that names the wrong
//! issue is a reader's matter.
//!
//! The `Theirs:` clauses of the module guides under `src/` are held to the same forms.
//! A line inside the list that is neither a row (`- `) nor indented two spaces is not read; none stands there today.

#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

use std::path::{Path, PathBuf};

/// The list's heading in the root guide.
const HEADING: &str = "## Known cross-SDK divergences (keep this list honest)";

/// The implementations a `Theirs:` clause may name, each with the repository
/// its forms name.
const IMPLEMENTATIONS: &[(&str, &str)] = &[
    ("ts-stack", "bsv-blockchain/ts-stack"),
    ("go-sdk", "bsv-blockchain/go-sdk"),
    ("BRCs", "bsv-blockchain/BRCs"),
];

/// The words of a filing's state that are none of the three forms.
const BANNED: &[&str] = &["pending", "draft", "queue", "to be filed"];

/// Phrases in which a banned word names the code, not a filing.
const ALLOWED: &[&str] = &[
    // The Peer holds general messages while a certificate is being validated.
    "holds general messages for pending certificate validation",
    // The reference's dynamic certificate policies, not ported.
    "Pending dynamic policies remain absent here",
    // The reference's verify walks its graph as a queue.
    "the graph is walked as a queue read from its front",
    "the one the reference's queue reaches",
    // AuthFetch's certificate callbacks release its request queue.
    "release the queue after 500 ms",
];

/// The rows of the list in `guide`, in order, each with its continuation
/// lines joined by a space.
fn rows(guide: &str) -> Vec<String> {
    let at = guide
        .find(HEADING)
        .expect("the root guide has its divergence list");
    let section = &guide[at + HEADING.len()..];
    let section = section.split("\n## ").next().unwrap_or(section);
    let mut rows: Vec<String> = Vec::new();
    let mut open = false;
    for line in section.lines() {
        if let Some(row) = line.strip_prefix("- ") {
            rows.push(row.to_string());
            open = true;
        } else if open && line.starts_with("  ") {
            let last = rows.last_mut().expect("a row is open");
            last.push(' ');
            last.push_str(line.trim());
        } else {
            open = false;
        }
    }
    rows
}

/// Whether `word` stands in `text` as a word, any case, outside `ALLOWED`.
fn has_word(text: &str, word: &str) -> bool {
    let mut text = text.to_string();
    for phrase in ALLOWED {
        text = text.replace(phrase, "");
    }
    let lower = text.to_lowercase();
    let bytes = lower.as_bytes();
    let is_word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    lower.match_indices(word).any(|(at, _)| {
        let before = at == 0 || !is_word(bytes[at - 1]);
        let end = at + word.len();
        let after = end >= bytes.len() || !is_word(bytes[end]);
        before && after
    })
}

/// How many filing forms `text` carries.
fn forms_in(text: &str) -> usize {
    text.matches("filed: ").count()
        + text.matches("fixed: ").count()
        + text.matches("no public filing").count()
}

/// Whether `rest` (a `Theirs:` clause after the implementation's name and
/// its comma) opens with a form that names `repo`.
fn opens_with_a_form(rest: &str, repo: &str) -> bool {
    if rest.starts_with("no public filing") {
        return true;
    }
    if let Some(after) = rest.strip_prefix("filed: ") {
        let Some(number) = after.strip_prefix(repo).and_then(|a| a.strip_prefix('#')) else {
            return false;
        };
        return number.starts_with(|c: char| c.is_ascii_digit());
    }
    if let Some(after) = rest.strip_prefix("fixed: ") {
        let Some(after) = after.strip_prefix(repo) else {
            return false;
        };
        let (what, date) = match after.split_once(", ") {
            Some(pair) => pair,
            None => return false,
        };
        let commit = what
            .strip_prefix('@')
            .is_some_and(|c| c.len() >= 7 && c.chars().all(|c| c.is_ascii_hexdigit()));
        let version = what
            .strip_prefix(" v")
            .is_some_and(|v| !v.is_empty() && v.chars().all(|c| c.is_ascii_digit() || c == '.'));
        let date = date.as_bytes();
        let dated = date.len() >= 10
            && date[..10].iter().enumerate().all(|(i, b)| {
                if i == 4 || i == 7 {
                    *b == b'-'
                } else {
                    b.is_ascii_digit()
                }
            });
        return (commit || version) && dated;
    }
    false
}

/// What is wrong with the row, one line a fault.
fn row_faults(row: &str) -> Vec<String> {
    let opening: String = row.chars().take(60).collect();
    let mut faults = Vec::new();
    if !row.contains("Ours:") && !row.contains("Theirs:") {
        faults.push(format!(
            "{opening:?}: no verdict clause (`Ours:` or `Theirs:`)"
        ));
    }
    for word in BANNED {
        if has_word(row, word) {
            faults.push(format!(
                "{opening:?}: carries {word:?}, no form of a filing"
            ));
        }
    }
    let mut clauses = row.split("Theirs:");
    let before = clauses.next().unwrap_or("");
    if forms_in(before) > 0 || has_word(before, "filed") || has_word(before, "filing") {
        faults.push(format!(
            "{opening:?}: a filing word outside a `Theirs:` clause"
        ));
    }
    for clause in clauses {
        let clause = clause.trim_start();
        let head: String = clause.chars().take(40).collect();
        if clause.starts_with("none") {
            if forms_in(clause) > 0 || has_word(clause, "filed") || has_word(clause, "filing") {
                faults.push(format!(
                    "{opening:?}: `Theirs: {head}` is this crate's verdict and carries a filing word"
                ));
            }
            continue;
        }
        let named = IMPLEMENTATIONS.iter().find_map(|(name, repo)| {
            clause
                .strip_prefix(&format!("{name}, "))
                .map(|r| (r, *repo))
        });
        let Some((rest, repo)) = named else {
            faults.push(format!(
                "{opening:?}: `Theirs: {head}` names no implementation and is not `none`"
            ));
            continue;
        };
        if !opens_with_a_form(rest, repo) {
            faults.push(format!(
                "{opening:?}: `Theirs: {head}` does not open with one of the three forms"
            ));
        }
        if forms_in(clause) != 1 {
            faults.push(format!(
                "{opening:?}: `Theirs: {head}` carries {} forms, where one is the rule",
                forms_in(clause)
            ));
        }
    }
    faults
}

/// What is wrong with the list in `guide`, one line a fault.
fn faults(guide: &str) -> Vec<String> {
    rows(guide).iter().flat_map(|r| row_faults(r)).collect()
}

fn root_guide() -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("CLAUDE.md");
    std::fs::read_to_string(&path).expect("the root guide reads")
}

#[test]
fn every_row_states_its_filing_in_one_of_three_forms_375() {
    let guide = root_guide();
    assert!(rows(&guide).len() > 150, "the rows are read");
    let found = faults(&guide);
    assert!(
        found.is_empty(),
        "{} faults:\n{}",
        found.len(),
        found.join("\n")
    );
}

#[test]
fn each_form_is_read_375() {
    for row in [
        "A. Ours: x. Theirs: ts-stack, filed: bsv-blockchain/ts-stack#1 (the witness: a).",
        "A. Theirs: go-sdk, fixed: bsv-blockchain/go-sdk v1.7.4, 2026-11-06.",
        "A. Theirs: ts-stack, fixed: bsv-blockchain/ts-stack@a2c865b28, 2026-11-02.",
        "A. Ours: x. Theirs: BRCs, no public filing.",
        "A. Ours: x. Theirs: none.",
        "A. Ours: x.",
        "A. Theirs: none (b). Theirs: go-sdk, no public filing.",
    ] {
        assert_eq!(row_faults(row), Vec::<String>::new(), "{row}");
    }
}

#[test]
fn a_row_out_of_form_is_refused_375() {
    for (row, fault) in [
        ("A. no verdict here.", "no verdict clause"),
        (
            "A. Theirs: go-sdk #399 (filed 2026-11-01; answer pending).",
            "names no implementation",
        ),
        (
            "A. Theirs: go-sdk, filed: 2026-11-01.",
            "does not open with",
        ),
        (
            "A. Theirs: go-sdk, filed: bsv-blockchain/ts-stack#1.",
            "does not open with",
        ),
        ("A. Theirs: go-sdk, fixed: v1.7.4.", "does not open with"),
        (
            "A. Theirs: go-sdk, the maintainers will see.",
            "does not open with",
        ),
        (
            "A. Theirs: go-sdk, no public filing; filed: bsv-blockchain/go-sdk#2.",
            "carries 2 forms",
        ),
        (
            "A. Ours: x, no public filing.",
            "outside a `Theirs:` clause",
        ),
        ("A. Filed upstream. Ours: x.", "outside a `Theirs:` clause"),
        ("A. Ours: x. Theirs: none filed.", "this crate's verdict"),
        (
            "A. Ours: x. Theirs: ts-stack, no public filing. Draft: [d].",
            "\"draft\"",
        ),
        ("A. Ours: x (the queue's eighteenth).", "\"queue\""),
        ("A. Ours: x, to be filed.", "\"to be filed\""),
    ] {
        let found = row_faults(row);
        assert!(found.iter().any(|f| f.contains(fault)), "{row}: {found:?}");
    }
}

#[test]
fn an_allowed_phrase_names_the_code_and_a_word_inside_another_is_none_375() {
    assert!(!has_word(
        "the graph is walked as a queue read from its front",
        "queue"
    ));
    assert!(!has_word(
        "tests/wallet_http_json_pending_432.rs",
        "pending"
    ));
    assert!(!has_word("the spending input", "pending"));
    assert!(!has_word("`txQueue[queueIndex++]`", "queue"));
    assert!(has_word("a filing pending there", "pending"));
}

/// Every guide under `src/`, by its path, as `arch_divergence_rows_once_375.rs` walks them.
fn module_guides() -> Vec<PathBuf> {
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
    let mut out = Vec::new();
    walk(&Path::new(env!("CARGO_MANIFEST_DIR")).join("src"), &mut out);
    out
}

/// The paragraphs of `text` (blank-line separated, a fenced block skipped),
/// each with its lines joined by a space.
fn paragraphs(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current: Vec<&str> = Vec::new();
    let mut fenced = false;
    for line in text.lines() {
        if line.trim_start().starts_with("```") {
            fenced = !fenced;
            if !current.is_empty() {
                out.push(current.join(" "));
                current.clear();
            }
            continue;
        }
        if fenced {
            continue;
        }
        if line.trim().is_empty() {
            if !current.is_empty() {
                out.push(current.join(" "));
                current.clear();
            }
        } else {
            current.push(line.trim());
        }
    }
    if !current.is_empty() {
        out.push(current.join(" "));
    }
    out
}

#[test]
fn every_guides_theirs_clause_states_its_filing_in_one_of_three_forms_375() {
    let guides = module_guides();
    assert!(guides.len() > 20, "the module guides are read");
    let mut found = Vec::new();
    for path in &guides {
        let text = std::fs::read_to_string(path).expect("a module guide reads");
        for paragraph in paragraphs(&text) {
            if paragraph.contains("Theirs:") {
                for fault in row_faults(&paragraph) {
                    found.push(format!("{}: {fault}", path.display()));
                }
            }
        }
    }
    assert!(
        found.is_empty(),
        "{} faults:\n{}",
        found.len(),
        found.join("\n")
    );
}

/// The `filed:` forms of the root guide's list, counted: a total that moves is a finding (a row
/// that took a filing, or lost one). 29 since the empty ASM text's row took its issue.
const FILED_FORMS: usize = 29;

#[test]
fn the_asm_text_row_names_its_public_filing_and_the_filed_total_is_pinned_375() {
    let guide = root_guide();
    let rows = rows(&guide);
    let asm: Vec<&String> = rows
        .iter()
        .filter(|row| row.starts_with("TS's `Script.fromASM` splits the text on one space"))
        .collect();
    assert_eq!(asm.len(), 1, "the ASM text row, once");
    assert!(
        asm[0].contains("Theirs: ts-stack, filed: bsv-blockchain/ts-stack#1479"),
        "the ASM text row names its public filing: {}",
        asm[0]
    );
    let filed = rows
        .iter()
        .map(|row| row.matches(", filed: ").count())
        .sum::<usize>();
    assert_eq!(filed, FILED_FORMS, "the `filed:` forms of the list");
}
