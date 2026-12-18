//! One matter, one row of the divergence list, `docs/DIVERGENCES.md` (#375).
//!
//! Two pull requests that each edit a row of the list can, on their merges,
//! leave the row twice: one copy carrying the later edit, the other the
//! earlier text, with no conflict to say so. Four rows stood twice on `beta`
//! that way until #375 made each one row, and in each pair one copy said
//! what the code no longer does (the link bound's lookup answering `None`
//! where it answers a `Result`, the Teranode broadcaster answering `Ok` for a
//! body past its size bound, the fee-policy reader without its URL check).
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
//! openings and titles both differ; such a pair is a reader's matter. The
//! root guide names the list and holds no row of it (no line opening with a
//! row's opening [`PREFIX_CHARS`] characters): a rebase of a change older than
//! the list's page can put a row back there, where no reader of the page would
//! see it.
//!
//! The same merges double a row of a guide's Files table. Every guide the
//! repository carries (each `CLAUDE.md` at the root and under `src/`,
//! `tests/` and `benches/`, `fuzz/fuzz_targets/CLAUDE.md`,
//! `docs/ARCH-RULES.md`, and the two pages that hold what the root guide
//! carried, `docs/LAYOUT.md` and `docs/CONTRACTS.md`) is read too: inside one
//! section (the text between two headings, a fenced block skipped) that holds
//! a table whose header opens with `File`, `Path` or `Module`, no two table rows carry
//! the same first cell, a row separated from its table by a blank line
//! counted with it. Pull request #1201 found fourteen files named twice or more
//! that way in five guides, seven of them in the transaction module's. Not
//! seen, stated: one file named under two spellings of its cell (a path and a
//! bare name), and a table whose header opens otherwise, where a repeated
//! first cell can be the table's shape (one row per pair of two columns).
//!
//! The same merges double a list row of a guide, a line of a Features block
//! and an entry of a released changelog section. Every
//! guide is read once more: inside one section no two list rows
//! carry one bold title, and no two rows without a bold title share their
//! opening [`PREFIX_CHARS`] characters. The root guide holds no Features block
//! since #1330 (the manifest's `[features]` table is the list), and in a
//! Features block no two lines open with one feature's name. In `CHANGELOG.md` no two entries of
//! one `## ` section are one heading and one body. Seven rows stood twice that
//! way (five of the transaction guide, one of the tests' guide, one line of
//! the Features block), each beside a plain earlier wording of itself, and
//! three entries of the `0.9.0-beta.3` section byte for byte. Not seen,
//! stated: an entry kept twice in two wordings (the `0.9.0-beta.3` section
//! holds four such, released history), two rows of one matter under two
//! headings, two list rows of one matter whose titles or openings differ, a
//! list row without a bold title shorter than [`PREFIX_CHARS`] characters (517
//! of the 1,205 flat `- ` rows of the guides read, by a count made once), a
//! numbered or an indented row, and a feature that is not the leading name of
//! its line of the Features block.

#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// How many characters of a row's opening two rows may not share.
const PREFIX_CHARS: usize = 70;

/// How far into a row its title (the text before the first `: `) is looked for.
const TITLE_CHARS: usize = 200;

/// The page that is the list.
const LIST: &str = "docs/DIVERGENCES.md";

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

/// The rows of `list`, in order.
fn rows(list: &str) -> Vec<&str> {
    list.lines().filter(|l| l.starts_with("- ")).collect()
}

/// What is wrong with the rows of `list`, one line a fault.
fn faults(list: &str) -> Vec<String> {
    let mut by_opening: BTreeMap<String, Vec<&str>> = BTreeMap::new();
    for row in rows(list) {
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
    for row in rows(list) {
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

fn read(path: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(path);
    std::fs::read_to_string(&path).expect("the document reads")
}

fn divergence_list() -> String {
    read(LIST)
}

#[test]
fn no_row_of_the_divergence_list_stands_twice_375() {
    let found = faults(&divergence_list());
    assert!(found.is_empty(), "{}", found.join("\n"));
}

/// What is wrong with the root guide `guide` against the list `list`: the
/// list not named in a code span, or a line of the guide that opens with a
/// row's opening [`PREFIX_CHARS`] characters (a row put back).
fn pointer_faults(guide: &str, list: &str) -> Vec<String> {
    let mut faults = Vec::new();
    if !guide.contains(&format!("`{LIST}`")) {
        faults.push(format!("the root guide does not name {LIST}"));
    }
    let openings: std::collections::BTreeSet<String> = rows(list)
        .into_iter()
        .map(|row| row.chars().take(PREFIX_CHARS).collect())
        .collect();
    for line in guide.lines().map(str::trim_start) {
        let opening: String = line.chars().take(PREFIX_CHARS).collect();
        if line.starts_with("- ") && openings.contains(&opening) {
            faults.push(format!(
                "{opening:?} is in the root guide: its place is {LIST}"
            ));
        }
    }
    faults
}

#[test]
fn the_root_guide_names_the_list_and_holds_no_row_of_it_375() {
    let guide = read("CLAUDE.md");
    let list = divergence_list();
    assert_eq!(pointer_faults(&guide, &list), Vec::<String>::new());
    for row in [rows(&list)[0], *rows(&list).last().expect("a row")] {
        let back = format!("{guide}\n{row}\n");
        let found = pointer_faults(&back, &list);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].contains("its place is"), "{found:?}");
    }
    let unnamed = guide.replace(&format!("`{LIST}`"), "the list");
    assert_eq!(
        pointer_faults(&unnamed, &list),
        vec![format!("the root guide does not name {LIST}")]
    );
}

#[test]
fn a_row_written_twice_is_refused_375() {
    let list = divergence_list();
    let row = rows(&list)
        .into_iter()
        .find(|r| r.contains("(#1161)"))
        .expect("the Teranode row of #1161 is a row");
    let twice = list.replacen(row, &format!("{row}\n{row}"), 1);
    let found = faults(&twice);
    assert_eq!(found.len(), 2, "{found:?}");
    assert!(
        found.iter().all(|f| f.contains("one matter is one row")),
        "{found:?}"
    );
}

#[test]
fn a_row_of_another_opening_and_the_same_title_is_refused_375() {
    let list = divergence_list();
    let row = rows(&list)
        .into_iter()
        .find(|r| r.contains("(#1161)"))
        .expect("the Teranode row of #1161 is a row");
    let (title, rest) = row.split_once(": ").expect("the row has a title");
    let other = format!("{title}: a later edit of the same matter. {rest}");
    let twice = list.replacen(row, &format!("{row}\n{other}"), 1);
    let found = faults(&twice);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].contains("rows carry the title"), "{found:?}");
}

#[test]
fn a_family_row_written_twice_is_refused_375() {
    let list = divergence_list();
    let row = rows(&list)
        .into_iter()
        .find(|r| r.contains("`Missing hash at height H, offset O`"))
        .expect("the hashless leaf's row is a row");
    let twice = list.replacen(row, &format!("{row}\n{row}"), 1);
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
    let mut out = vec![
        root.join("CLAUDE.md"),
        root.join("docs/ARCH-RULES.md"),
        root.join("docs/LAYOUT.md"),
        root.join("docs/CONTRACTS.md"),
        root.join("fuzz/fuzz_targets/CLAUDE.md"),
    ];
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
fn a_row_written_twice_in_the_layout_or_contracts_page_is_refused_375() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let read = guides();
    for page in ["docs/LAYOUT.md", "docs/CONTRACTS.md"] {
        assert!(read.contains(&root.join(page)), "the guard reads {page}");
    }
    let layout = std::fs::read_to_string(root.join("docs/LAYOUT.md")).expect("the layout reads");
    let row = layout
        .lines()
        .find(|l| l.starts_with("| `src/lib.rs`"))
        .expect("the crate root's row");
    let found = files_table_faults(
        "docs/LAYOUT.md",
        &layout.replacen(row, &format!("{row}\n{row}"), 1),
    );
    assert_eq!(found.len(), 1, "{found:?}");
    let contracts =
        std::fs::read_to_string(root.join("docs/CONTRACTS.md")).expect("the contracts read");
    let line = contracts
        .lines()
        .find(|l| l.starts_with("- `Spend` = "))
        .expect("the evaluator's contract");
    let found = list_row_faults(
        "docs/CONTRACTS.md",
        &contracts.replacen(line, &format!("{line}\n{line}"), 1),
    );
    assert_eq!(found.len(), 1, "{found:?}");
}

/// A guide's Files table and list rows as the older form wrote them, the
/// plants' text (a guide's own may be cut to its rules, #1330).
const OLDER_GUIDE: &str = "# A module\n\n\
- One reader: the whole reader is a mode of the streaming reader, the elements collected into the value in one pass, each level sorted by offset as it is read.\n\
- **Root check**: `new` and `new_unchecked` check every leaf's root with one walker that indexes each level by offset and computes each node once, shared across the walks.\n\n\
## Files\n\n| File | Purpose |\n|---|---|\n\
| `tx.rs` | The transaction |\n\
| `tx_json.rs` | JSON serialization and deserialization matching the Go SDK's forms |\n";

#[test]
fn a_files_row_written_twice_is_refused_even_past_a_blank_line_375() {
    assert_eq!(
        files_table_faults("sample", OLDER_GUIDE),
        Vec::<String>::new()
    );
    let row = OLDER_GUIDE
        .lines()
        .find(|l| l.starts_with("| `tx_json.rs` |"))
        .expect("the sample's Files table names tx_json.rs");
    let twice = OLDER_GUIDE.replacen(row, &format!("{row}\n\n{row}"), 1);
    let found = files_table_faults("sample", &twice);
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

/// A list row's bold title: the text between `- **` and the next `**`.
fn bold_title(row: &str) -> Option<&str> {
    row.strip_prefix("- **")?.split("**").next()
}

/// The list rows of `text` that stand twice in one section (the text between
/// two headings, a fenced block skipped), one line a fault: two rows of one
/// bold title, or two rows with no bold title that share their opening
/// [`PREFIX_CHARS`] characters.
fn list_row_faults(name: &str, text: &str) -> Vec<String> {
    let mut faults = Vec::new();
    let mut seen: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut fenced = false;
    let mut flush = |seen: &mut BTreeMap<String, Vec<usize>>| {
        for (key, lines) in std::mem::take(seen) {
            if lines.len() > 1 {
                faults.push(format!(
                    "{name}: lines {lines:?} of one section are list rows of {key}: one matter is one row"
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
            continue;
        }
        if !line.starts_with("- ") {
            continue;
        }
        let key = match bold_title(line) {
            Some(title) => format!("the title {title:?}"),
            None if line.chars().count() >= PREFIX_CHARS => {
                let opening: String = line.chars().take(PREFIX_CHARS).collect();
                format!("the opening {opening:?}")
            }
            None => continue,
        };
        seen.entry(key).or_default().push(i + 1);
    }
    flush(&mut seen);
    faults
}

#[test]
fn no_list_row_of_a_guide_stands_twice_in_one_section() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut found = Vec::new();
    for path in guides() {
        let text = std::fs::read_to_string(&path).expect("a guide reads");
        let name = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .display()
            .to_string();
        found.extend(list_row_faults(&name, &text));
    }
    assert!(found.is_empty(), "{}", found.join("\n"));
}

#[test]
fn a_list_row_kept_beside_its_earlier_wording_is_refused() {
    let guide = OLDER_GUIDE;
    assert_eq!(list_row_faults("sample", guide), Vec::<String>::new());
    for opening in ["- One reader: ", "- **Root check**: "] {
        let row = guide
            .lines()
            .find(|l| l.starts_with(opening))
            .expect("the guide holds the row");
        let mut cut = row.len() - 40;
        while !row.is_char_boundary(cut) {
            cut -= 1;
        }
        assert!(cut > PREFIX_CHARS, "{opening}");
        let earlier = format!("{} in an earlier wording.", &row[..cut]);
        let twice = guide.replacen(row, &format!("{earlier}\n{row}"), 1);
        let found = list_row_faults("sample", &twice);
        assert_eq!(found.len(), 1, "{found:?}");
    }
    let apart = "## A\n\n- **Batch**: one\n\n## B\n\n- **Batch**: another section\n\n\
                 ```text\n- **Batch**: in a fenced block\n```\n";
    assert_eq!(list_row_faults("sample", apart), Vec::<String>::new());
}

/// The heading of a Features section.
const FEATURES_HEADING: &str = "\n## Features\n";

/// The lines of the Features block of `guide` (the fenced block under
/// [`FEATURES_HEADING`]) that open with one feature's name (the text before
/// the leading ` = ` of the line), one line a fault; none where `guide` holds
/// no such section.
fn feature_line_faults(guide: &str) -> Vec<String> {
    let Some(at) = guide.find(FEATURES_HEADING) else {
        return Vec::new();
    };
    let section = &guide[at + FEATURES_HEADING.len()..];
    let section = section.split("\n## ").next().unwrap_or(section);
    let block = section.split("```").nth(1).unwrap_or_default();
    let mut seen: BTreeMap<&str, usize> = BTreeMap::new();
    for line in block.lines() {
        if let Some((name, _)) = line.split_once(" = ") {
            *seen.entry(name.trim()).or_default() += 1;
        }
    }
    seen.into_iter()
        .filter(|(_, count)| *count > 1)
        .map(|(name, count)| {
            format!("{count} lines of the Features block open with `{name} = `: one feature is one line")
        })
        .collect()
}

/// A Features block as the root guide held one until #1330.
const FEATURES_SAMPLE: &str = "# T\n\n## Features\n\n```toml\n\
default = [\"primitives\", \"script\"]\n\
tracing = [\"dep:tracing\"]                 # opt-in, NOT in `full`\n\
internal-test-doors = [\"transaction\"]    # no part of the API\n```\n\n## Next\n";

#[test]
fn no_feature_line_of_the_root_guide_stands_twice() {
    let guide = read("CLAUDE.md");
    assert!(
        !guide.contains(FEATURES_HEADING) && !guide.contains("\ninternal-test-doors = "),
        "the root guide holds a Features block again: the manifest's `[features]` is the list"
    );
    assert_eq!(
        feature_line_faults(FEATURES_SAMPLE),
        <[std::string::String; 0]>::default()
    );
    let line = FEATURES_SAMPLE
        .lines()
        .find(|l| l.starts_with("tracing = "))
        .expect("the block names the tracing feature");
    let earlier = "tracing = [\"dep:tracing\"]   # an earlier wording";
    let twice = FEATURES_SAMPLE.replacen(line, &format!("{line}\n{earlier}"), 1);
    let found = feature_line_faults(&twice);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].contains("`tracing = `"), "{found:?}");
}

/// The entries of `changelog` (a `### ` heading and the text under it) that
/// stand twice in one `## ` section with the same heading and the same body.
fn entry_faults(changelog: &str) -> Vec<String> {
    let mut faults = Vec::new();
    for section in changelog.split("\n## ").skip(1) {
        let name = section.lines().next().unwrap_or_default();
        let mut seen: BTreeMap<&str, usize> = BTreeMap::new();
        for entry in section.split("\n### ").skip(1) {
            *seen.entry(entry.trim_end()).or_default() += 1;
        }
        for (entry, count) in seen {
            if count > 1 {
                let heading = entry.lines().next().unwrap_or_default();
                faults.push(format!(
                    "## {name}: {count} entries are `### {heading}` with one body: one change is one entry"
                ));
            }
        }
    }
    faults
}

#[test]
fn no_changelog_entry_stands_twice_byte_for_byte_in_one_section() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("CHANGELOG.md");
    let changelog = std::fs::read_to_string(path).expect("the changelog reads");
    assert!(
        changelog.matches("\n### ").count() > 1000,
        "the entries are found"
    );
    let found = entry_faults(&changelog);
    assert!(found.is_empty(), "{}", found.join("\n"));
    let twice = "# Changelog\n\n## [1.0.0]\n\n### Notes: parity\n\nwords\n\n### Fixed: a\n\nb\n\n\
                 ### Notes: parity\n\nwords\n\n## [0.9.0]\n\n### Notes: parity\n\nwords\n";
    let found = entry_faults(twice);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(
        found[0].contains("[1.0.0]") && found[0].contains("Notes: parity"),
        "{found:?}"
    );
}
