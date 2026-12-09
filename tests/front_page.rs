//! The README's first screen says why to choose this crate, and every sentence of it is worked
//! out again from its producer in the tree (the front-page lane, three design reads of
//! 2026-11-11: D1 to D6).
//!
//! The README ships inside every published crate and is frozen there: crates.io's page for 0.8.6
//! read "0.7.1" and `=0.7.1` through seven releases. So the text before `## Examples` names no
//! version; the install line is `cargo add` without one; each factual sentence of the first screen
//! (everything before `## Interoperability`) carries a marker, `<!-- F1 -->` and on, and the marker's
//! producer below reads the tree ON THIS LINE and says what the sentence may say (its numbers, its
//! names). A sentence whose producer this line lacks fails here, so it is absent from this line's
//! README with its producer (D3); a number on the first screen without a marker fails; a marker
//! without a producer fails; a producer whose marker is absent from the first screen, or a marker
//! written twice (on two lines or one), fails (#883's third fold). Every relative link and anchor
//! of the first screen resolves, and the front files exist. No network and no environment: the
//! files of the tree alone, as `readme_examples.rs`.
//!
//! What F7's `cargo publish` detector finds and what it does not (`runs_cargo_publish`): it reads
//! every workflow, every script under `.github/scripts/` (fixtures aside), every composite action
//! (`action.yml`, `action.yaml` under `.github/actions/`, none today) and every file of the tree a
//! line of those names; it finds `cargo`, any words that begin with `-` or `+`, `publish`. Not
//! found, stated: the command held in a variable (`C=cargo; $C publish`), a script reached by
//! `cd <dir> && ./<script>` outside the scanned folders, an option whose value is a word of its
//! own between `cargo` and `publish` (`cargo --config <k=v> publish`, `cargo -Z <flag> publish`,
//! `cargo --color always publish`; `--config=<k=v>` is found) and a command split by a line
//! continuation (`cargo \` then `publish` on the next line: a line is read alone). None can
//! publish: no workflow but `release.yml` can obtain a registry token (`stored_token`), and
//! crates.io's trusted publisher names `release.yml`.
//!
//! The security page (#849): `SECURITY.md` says where an advisory of this crate is published (this
//! repository's Security tab and nowhere else), that none is filed with the RustSec database since
//! 2026-11-13, so `cargo audit` and `cargo deny` report no later one, and, since the fold of
//! 2026-11-15, what is true of CVE ids: a CVE was requested from GitHub for each of the six
//! advisories published through 2026-11-13, at its publication (`CVE_REQUESTED_849` holds the
//! days), GitHub's record showed no CVE id for any of them on 2026-11-15, a later advisory's CVE
//! id is in the advisory, and the page states no rule about requesting one.
//! `security_page_refusals` holds each sentence, refuses the sentences the page carried until
//! #849 and the three on a CVE that the fold removed (`FORMER_CVE_CLAIMS_849`), and holds the
//! table of the six advisories published through 2026-11-13 to `ADVISORIES_849`: the table is
//! closed, a record of a read of the public databases on 2026-11-14 that no test can make again
//! (no network), so a row that moves fails.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code: a failed read is the test failing

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

/// The install line, whole (D1).
const INSTALL: &str = "cargo add bsv-rs --features transaction,wallet";
/// The first screen's bound in lines (the brief's 45).
const FIRST_SCREEN_LINES: usize = 45;
/// The bound on the first screen's prose, in words: the words a reader reads outside the fenced
/// code, the markers and the link targets left out.
const FIRST_SCREEN_WORDS: usize = 350;
/// The bound on one reason to choose the crate, in words, and on how many there are.
const REASON_WORDS: usize = 45;
const REASONS: usize = 6;
/// The bound on the whole page, in lines: a page a reader finishes.
const PAGE_LINES: usize = 250;
/// The heading of the reasons, the heading of the install line and the quick start, the heading
/// that ends the first screen, and the one that ends the version-free text.
const REASONS_HEADING: &str = "## Why bsv-rs";
const INSTALL_HEADING: &str = "## Quick start";
const FIRST_SCREEN_END: &str = "## Interoperability";
const EXAMPLES_HEADING: &str = "## Examples";

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// A file of the tree, or the reason it cannot be read (a producer this line lacks).
fn read(relative: &str) -> Result<String, String> {
    fs::read_to_string(root().join(relative))
        .map_err(|e| format!("{relative} cannot be read on this line ({e})"))
}

fn readme() -> String {
    read("README.md").unwrap()
}

/// The text before the line that is exactly `heading`.
fn before<'a>(text: &'a str, heading: &str) -> &'a str {
    let mut offset = 0;
    for line in text.split_inclusive('\n') {
        if line.trim_end() == heading {
            return &text[..offset];
        }
        offset += line.len();
    }
    panic!("README.md has no `{heading}` line");
}

/// The first screen: everything before `## Interoperability`, the title, the positioning line,
/// the reasons and the quick start.
fn first_screen(readme: &str) -> &str {
    before(readme, FIRST_SCREEN_END)
}

/// The lines of a text outside its fenced code blocks, with their line numbers from 1: the
/// code of a block is an example file's (`tests/readme_examples.rs`), not a sentence.
fn prose_lines(text: &str) -> Vec<(usize, &str)> {
    let mut fenced = false;
    let mut out = Vec::new();
    for (n, line) in text.lines().enumerate() {
        if line.trim_start().starts_with("```") {
            fenced = !fenced;
            continue;
        }
        if !fenced {
            out.push((n + 1, line));
        }
    }
    out
}

/// The words a reader reads on a line: its markers and its link targets left out, its code
/// spans counted as words.
fn reader_words(line: &str) -> usize {
    let mut text = String::new();
    let mut rest = line;
    loop {
        let comment = rest.find("<!--");
        let target = rest.find("](");
        let Some(at) = [comment, target].into_iter().flatten().min() else {
            text.push_str(rest);
            break;
        };
        text.push_str(&rest[..at]);
        let tail = &rest[at..];
        let skip = if Some(at) == comment {
            tail.find("-->").map(|e| e + 3)
        } else {
            text.push(']');
            tail.find(')').map(|e| e + 1)
        };
        rest = &tail[skip.unwrap_or(tail.len())..];
    }
    text.split_whitespace()
        .filter(|w| w.chars().any(char::is_alphanumeric))
        .count()
}

/// A line's prose: HTML comments, inline code and link targets removed (a number inside a URL,
/// a path or a code span is not a figure the sentence states).
fn prose(line: &str) -> String {
    let mut out = String::new();
    let mut rest = line;
    loop {
        let comment = rest.find("<!--");
        let code = rest.find('`');
        let target = rest.find("](");
        let next = [comment, code, target].into_iter().flatten().min();
        let Some(at) = next else {
            out.push_str(rest);
            break;
        };
        out.push_str(&rest[..at]);
        let tail = &rest[at..];
        let skip = if Some(at) == comment {
            tail.find("-->").map(|e| e + 3)
        } else if Some(at) == code {
            tail[1..].find('`').map(|e| e + 2)
        } else {
            out.push(']');
            tail.find(')').map(|e| e + 1)
        };
        rest = &tail[skip.unwrap_or(tail.len())..];
    }
    out
}

/// The figures a line of prose states: runs of digits (with thousands commas), not part of a word,
/// an identifier or a hyphenated name (`wasm32`, `BRC-100`, `v4` are no figures).
fn figures(prose: &str) -> Vec<u64> {
    let chars: Vec<char> = prose.chars().collect();
    let joins = |c: char| c.is_alphanumeric() || c == '_' || c == '-' || c == '.';
    let mut out = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        if !chars[i].is_ascii_digit() || (i > 0 && joins(chars[i - 1])) {
            i += 1;
            continue;
        }
        let mut digits = String::new();
        let mut j = i;
        while j < chars.len() {
            let c = chars[j];
            if c.is_ascii_digit() {
                digits.push(c);
            } else if c == ',' && chars.get(j + 1).is_some_and(|d| d.is_ascii_digit()) {
                // a thousands comma: three digits follow
            } else {
                break;
            }
            j += 1;
        }
        let word = chars
            .get(j)
            .is_some_and(|&c| c.is_alphanumeric() || c == '_' || c == '-')
            || (chars.get(j) == Some(&'.') && chars.get(j + 1).is_some_and(|d| d.is_ascii_digit()));
        if !word {
            out.push(digits.parse().unwrap());
        }
        i = j.max(i + 1);
    }
    out
}

/// The marker a line carries, `<!-- F<n> -->`, if any (the leading one, where it carries several).
fn marker(line: &str) -> Option<String> {
    markers(line).into_iter().next()
}

/// Every marker a line carries, in order: a line may write one twice, or two (refused).
fn markers(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = line;
    while let Some(at) = rest.find("<!-- F") {
        let tail = &rest[at + 5..];
        let Some(end) = tail.find(" -->") else { break };
        out.push(tail[..end].to_string());
        rest = &tail[end..];
    }
    out
}

/// The integer literal on the first line after `needle` that holds only one (a pinned figure in
/// an `assert_eq!`).
fn pinned_after(text: &str, needle: &str, file: &str) -> Result<u64, String> {
    let at = text
        .find(needle)
        .ok_or_else(|| format!("{file} has no `{needle}`"))?;
    text[at + needle.len()..]
        .lines()
        .map(|l| l.trim().trim_end_matches(','))
        .find(|l| !l.is_empty() && l.chars().all(|c| c.is_ascii_digit()))
        .and_then(|l| l.parse().ok())
        .ok_or_else(|| format!("{file}: no pinned figure after `{needle}`"))
}

fn require(text: &str, needle: &str, file: &str) -> Result<(), String> {
    if text.contains(needle) {
        Ok(())
    } else {
        Err(format!("{file} no longer holds `{needle}`"))
    }
}

/// The backticked names of a line, in order.
fn code_spans(line: &str) -> Vec<String> {
    line.split('`')
        .enumerate()
        .filter(|(i, _)| i % 2 == 1)
        .map(|(_, s)| s.to_string())
        .collect()
}

/// The job of `ci.yml` whose text holds `needle`, and the refusal if it would let the sentence
/// pass on a failure: a `continue-on-error` in it absorbs the failure the sentence relies on
/// (the strength read of 2026-11-11, the captain's ruling R5).
fn judging_job(needle: &str, what: &str) -> Result<String, String> {
    let ci = read(".github/workflows/ci.yml")?;
    let lines: Vec<&str> = ci.lines().collect();
    let starts: Vec<usize> = (0..lines.len())
        .filter(|&i| {
            let l = lines[i];
            l.len() > 3
                && l.starts_with("  ")
                && !l.starts_with("   ")
                && l.ends_with(':')
                && l[2..l.len() - 1]
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        })
        .collect();
    for (n, &start) in starts.iter().enumerate() {
        let end = starts.get(n + 1).copied().unwrap_or(lines.len());
        let job = lines[start..end].join("\n");
        if job.contains(needle) {
            if job.contains("continue-on-error") {
                return Err(format!(
                    "ci.yml's {} job, which {what}, carries `continue-on-error`: its failure is absorbed",
                    lines[start].trim().trim_end_matches(':')
                ));
            }
            return Ok(job);
        }
    }
    Err(format!("no job of ci.yml {what} (`{needle}`)"))
}

/// Whether a line runs `cargo publish` (not a dry run): the word `cargo`, any run of words that
/// begin with `-` or `+` (`+toolchain`, `--locked`, `-q`, `+stable --locked`), then `publish`,
/// whitespace of any kind between them; after an environment assignment, `env` or `xargs`,
/// inside `$(...)`, in any command of the line. `--dry-run` is judged per command (the line split
/// on `&&`, `||`, `;`, `|`), so `cargo publish --dry-run && cargo publish` publishes (the cold
/// re-read's five plants; the captain's ruling T1; the options between the words since #883's
/// third fold). A comment line is not a command, and a comment after a command is cut.
///
/// Four forms are NOT found, stated (the scoped re-read of `e76db545` and the cold read of
/// `35b81937`): the command held in a variable (`C=cargo; $C publish`), a script reached by
/// `cd <dir> && ./<script>` outside the scanned folders (`named_files` reads a path relative to
/// the root), an option whose value is a word of its own (`cargo --config <k=v> publish`,
/// `cargo -Z <flag> publish`: the value ends the run of options) and a command split by a line
/// continuation (each line is read alone). None can publish: no
/// workflow but `release.yml` can obtain a registry token (`stored_token` refuses every stored
/// one, and the OIDC line is accepted in `release.yml`'s publish step alone), and crates.io's
/// trusted publisher names `release.yml`.
fn runs_cargo_publish(line: &str) -> bool {
    let l = line.trim();
    if l.starts_with('#') || l.starts_with("//") {
        return false;
    }
    let l = l.split(" #").next().unwrap_or(l);
    l.split(['&', '|', ';']).any(|command| {
        let words: Vec<&str> = command
            .split_whitespace()
            .map(|w| w.trim_matches(|c: char| "\"'`$()".contains(c)))
            .collect();
        let publishes = words.iter().enumerate().any(|(i, w)| {
            if *w != "cargo" {
                return false;
            }
            words[i + 1..]
                .iter()
                .find(|t| !(t.starts_with('-') || t.starts_with('+')))
                == Some(&"publish")
        });
        publishes && !words.contains(&"--dry-run")
    })
}

/// A workflow called by a job-level `uses:` from outside this repository runs steps no test of
/// this tree can read (it may publish): refused unless named here with its reason. The tree
/// calls none today (every job-level `uses:` is `./.github/workflows/...`).
const REMOTE_WORKFLOWS: &[(&str, &str)] = &[];

/// The composite actions of this tree: every `action.yml` and `action.yaml` under
/// `.github/actions/`. A step's `uses: ./.github/actions/<dir>` runs one, so F7 reads each as it
/// reads a workflow.
fn composite_actions() -> Vec<PathBuf> {
    let mut files = Vec::new();
    files_under(&root().join(".github/actions"), "", &mut files);
    files.retain(|p| {
        p.file_name()
            .is_some_and(|n| n == "action.yml" || n == "action.yaml")
    });
    files.sort();
    files
}

/// How many composite actions the tree holds: none today. A new one moves this count, so its
/// author sees that F7 reads it (`the_composite_actions_are_counted`).
const COMPOSITE_ACTIONS: usize = 0;

/// The repository's relative paths a line names that are files of the tree (a script a `run:`
/// calls: `python3 -B .github/scripts/x.py`, `bash tools/x.sh`, `./tools/ratchet/run`).
fn named_files(line: &str) -> Vec<PathBuf> {
    line.split(|c: char| c.is_whitespace() || "\"'`;&|()=".contains(c))
        .map(|w| w.trim_start_matches("./"))
        .filter(|w| {
            w.contains('/') && !w.starts_with('/') && !w.contains("${") && !w.contains("://")
        })
        .filter(|w| names_a_file_exactly(&root(), w))
        .map(|w| root().join(w))
        .collect()
}

/// Whether `word` (components joined by `/`) names a file under `root` by its exact name: each
/// component an entry of its folder, byte for byte, and the last a file. Asking the file system
/// whether `root.join(word)` is a file is not that: Windows drops a trailing dot or space from a
/// name (a comment's `tests/arch_release_supply_chain_99.rs.` opened that test, whose plants run
/// `cargo publish`: the full matrix of 2026-12-02, run 46968256619, red there alone), and the
/// case-insensitive file systems of macOS and Windows open `TESTS/x.rs` as `tests/x.rs`, so one
/// line named another file on one host than on Linux.
fn names_a_file_exactly(root: &std::path::Path, word: &str) -> bool {
    let mut at = root.to_path_buf();
    for part in word.split('/') {
        let Ok(entries) = fs::read_dir(&at) else {
            return false;
        };
        if !entries
            .flatten()
            .any(|e| e.file_name() == std::ffi::OsStr::new(part))
        {
            return false;
        }
        at.push(part);
    }
    at.is_file()
}

/// Every file under `dir`, recursively, `skip` excepted.
fn files_under(dir: &std::path::Path, skip: &str, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.file_name().is_some_and(|n| n == skip) {
            continue;
        }
        if path.is_dir() {
            files_under(&path, skip, out);
        } else {
            out.push(path);
        }
    }
}

/// One item of a `steps:` list: its opening line, the line after its end (0-based), and the text
/// of its `run:` as YAML reads it (empty when it has none).
struct Step {
    start: usize,
    end: usize,
    run: String,
}

/// A line's indentation in spaces.
fn indent_of(line: &str) -> usize {
    line.len() - line.trim_start_matches(' ').len()
}

/// Whether a line opens a sequence item: `-` followed by a space or the end of the line.
fn is_item(trimmed: &str) -> bool {
    trimmed == "-" || trimmed.starts_with("- ")
}

/// Whether a line opens one or more sequence items, and its text after them.
fn item_rest(line: &str) -> (bool, &str) {
    let mut rest = line.trim_start_matches(' ');
    let mut had = false;
    while is_item(rest) {
        had = true;
        rest = rest[1..].trim_start_matches(' ');
    }
    (had, rest)
}

/// A structural line's key, its column and its value (`None` when the line holds no `key:`):
/// leading `- ` items are passed over, the key is the text before the line's earliest `: ` (or a
/// final `:`), the value what follows, trimmed.
fn key_value(line: &str) -> Option<(usize, &str, &str)> {
    let (_, rest) = item_rest(line);
    let col = line.len() - rest.len();
    if let Some(i) = rest.find(": ") {
        return Some((col, &rest[..i], rest[i + 2..].trim()));
    }
    rest.strip_suffix(':').map(|k| (col, k, ""))
}

/// A block scalar's header (`|` or `>`, at most one chomping indicator and one indentation
/// digit in either order, then nothing or a comment): whether it folds, and its indentation
/// indicator.
fn block_header(value: &str) -> Option<(bool, Option<usize>)> {
    let v = value.split(" #").next().unwrap_or(value).trim_end();
    let folded = match v.chars().next()? {
        '|' => false,
        '>' => true,
        _ => return None,
    };
    let (mut chomp, mut digit) = (false, None);
    for c in v[1..].chars() {
        match c {
            '+' | '-' if !chomp => chomp = true,
            '1'..='9' if digit.is_none() => digit = c.to_digit(10).map(|d| d as usize),
            _ => return None,
        }
    }
    Some((folded, digit))
}

/// Where a quoted scalar that opens `s` closes (the byte after its closing quote), or `None` when
/// it does not close on this line: `''` is a quote inside single quotes, `\` escapes the next
/// character inside double quotes.
fn quoted_end(s: &str) -> Option<usize> {
    let q = s.chars().next().filter(|c| *c == '"' || *c == '\'')?;
    let b = s.as_bytes();
    let mut i = 1;
    while i < b.len() {
        match b[i] {
            b'\\' if q == '"' => i += 2,
            c if c == q as u8 => {
                if q == '\'' && b.get(i + 1) == Some(&b'\'') {
                    i += 2;
                } else {
                    return Some(i + 1);
                }
            }
            _ => i += 1,
        }
    }
    None
}

/// Where a flow collection that opens `s` (`[` or `{`) closes (the byte after its closing
/// bracket), or `None` when it does not close on this line; quoted scalars inside it are passed
/// over whole.
fn flow_end(s: &str) -> Option<usize> {
    let b = s.as_bytes();
    let mut depth = 0usize;
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'[' | b'{' => depth += 1,
            b']' | b'}' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(i + 1);
                }
            }
            b'"' | b'\'' => {
                i += quoted_end(&s[i..])?;
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// Whether the text after a closed scalar or collection is nothing or a comment.
fn nothing_after(rest: &str) -> bool {
    rest.trim().is_empty() || (rest.starts_with(' ') && rest.trim_start().starts_with('#'))
}

/// The earliest character of `text` that `steps_of` does not read, refused by file, line and code
/// point, anywhere in the file (a comment, a quoted value and a block scalar's content
/// included), before any line is read (#883's sixth fold: the narrow read of the fifth found a
/// lone `\r`, U+0085, U+2028 and U+2029 each breaking a line for a YAML parser, Psych 5.3.1,
/// and none for this reader, which splits on `\n` alone, so a comment line holding one put the
/// token, for the parser, in a step that does not publish). Refused: a `\r` not followed by
/// `\n` (a line break in YAML 1.2); every other C0 control save `\n` and the tab (a tab is
/// refused by `steps_of` where it is structure, and read inside a block scalar's content or a
/// comment, where YAML reads it as text); U+007F; every C1 control, U+0080 to U+009F (U+0085,
/// NEL, among them); U+2028 and U+2029; U+FEFF anywhere, at the file's start included.
fn unread_character(name: &str, text: &str) -> Result<(), String> {
    let mut chars = text.chars().peekable();
    let mut line = 1;
    while let Some(c) = chars.next() {
        let refused = match c {
            '\n' | '\t' => false,
            '\r' => chars.peek() != Some(&'\n'),
            '\u{0}'..='\u{1f}' | '\u{7f}'..='\u{9f}' => true,
            '\u{2028}' | '\u{2029}' | '\u{feff}' => true,
            _ => false,
        };
        if refused {
            return Err(format!(
                "{name}:{line}: the character U+{:04X}, which this reader does not read",
                c as u32
            ));
        }
        if c == '\n' {
            line += 1;
        }
    }
    Ok(())
}

/// The steps of a workflow or a composite action, as read by a line reader that is NOT a YAML
/// parser, or the layout refused naming the file and the line (#883's fourth and fifth folds:
/// the narrow reads found a step opened by a bare `-` merged into the step before it, a step
/// whose `name:` said `cargo publish` taken for the publish, lines that looked like a publish
/// step inside a quoted scalar running over several lines, and a `steps:` key inside a `with:`).
///
/// Read: block style, one line at a time. Every block scalar of the file (`key: |` or `key: >`,
/// with a chomping and an indentation indicator) is its content, never a key. A `steps:` key is
/// a line that is exactly `steps:`, a key of a job (its parent a key of `jobs:` at the file's
/// first column) or of a composite action's `runs:`; the list under it is a block list whose
/// items sit at ONE indentation, that of its opening item (deeper than the key, or at the key's
/// own column); a line at that indentation whose leading character is `-`, followed by a space
/// or the end of the line, opens a step, and the step runs to the next such line or to the
/// list's end (a line at the key's column or shallower). A step's keys sit at one column, the
/// item's text after `- ` or, for a bare `-`, the next line's; its `run:` is the key `run` at
/// that column alone (never one inside `with:` or `env:`), read as YAML reads a plain scalar
/// (its continuation lines folded), a one-line quoted scalar, a literal `|` or a folded `>`
/// block (lines folded as YAML 1.2 folds them).
///
/// Refused, loudly, by file and line, anywhere in the file (the forms this reader lists as not
/// read, whatever YAML makes of them):
/// - before any line is read, a character a YAML parser breaks a line at or reads as a mark
///   where this reader, splitting on `\n` alone, does not (`unread_character`: a lone `\r`,
///   the other C0 controls save `\n` and the tab, U+007F, U+0080 to U+009F, U+2028, U+2029,
///   U+FEFF), named by its code point (#883's sixth fold);
/// - a tab in a line's indentation, or anywhere on a line that is not a block scalar's content
///   or a comment (a tab inside a `run: |` block's content, after its leading whitespace, is
///   read);
/// - a top-level line off the first column; a line whose indentation, going back, is no open
///   level's; a list item and a key at one indentation of one mapping; a key written twice in
///   one mapping;
/// - an anchor (`&`), an alias (`*`), a tag (`!`) or a merge key (`<<:`); a document marker
///   (`---`, `...`) or a directive (`%`); an explicit key (`?`) or a line opening with `:`;
/// - a quoted or flow key; a quoted scalar or a flow collection that opens a line and is no
///   list item;
/// - a quoted scalar that does not close on its line, or with text after its close; a flow
///   collection (`[` or `{`) that does not close on its line, or with text after its close; a
///   block scalar header it does not read;
/// - a plain scalar continued on a following line, save a `run:`'s, and a `run:` continuation
///   holding `: `, ` #` or a comment; a plain scalar holding `: `; a line deeper than a quoted,
///   flow or block value that has ended; a line that is neither a key, a list item, a comment
///   nor such a continuation;
/// - a `steps:` key that is not a job's (one in a list item, inside a step, a `with:`, an `env:`
///   or any mapping deeper than a job); a `steps:` key with anything after it (a flow list, an
///   anchor, a comment); a `steps:` with no block list under it; a line under `steps:` it cannot
///   place (deeper than the key and shallower than the items, or a key at the items'
///   indentation);
/// - a step that opens a flow mapping, a scalar or a quoted text; a bare `-` with nothing under
///   it; a line of a step shallower than its keys; a `run:` that is a flow collection.
///
/// What this proves, and what it does not: this is a line reader, not a YAML parser; it refuses
/// the forms and characters listed above and claims nothing of the rest. A differential against
/// a YAML parser (Psych 5.3.1) over 12,000 layouts of `release.yml` generated from a grammar of
/// step forms and of those characters at every kind of position (seeds 6061, 8830 and 20261112,
/// 4,000 each, 2026-11-11, #883's sixth fold; 8,000 on seeds 20261111 and 883 at the fifth)
/// found no layout this reader accepts with the token outside the publishing step, where
/// `c6c09e81`'s reader accepted 95, 82 and 88 (each a lone `\r`, U+0085, U+2028 or U+2029).
/// That run is evidence of the lane (`docs/lanes/front-pages-fold.md`, "Fold 6"), not a test of
/// the tree: a form outside that generator's grammar is not claimed.
fn steps_of(name: &str, text: &str) -> Result<Vec<Step>, String> {
    unread_character(name, text)?;
    let lines: Vec<&str> = text.lines().collect();
    let at = |n: usize, what: &str| format!("{name}:{}: {what}: `{}`", n + 1, lines[n].trim());
    // The content lines of every block scalar and of a `run:`'s plain continuation, and the
    // refusals any structural line earns.
    let mut content = vec![false; lines.len()];
    for (n, l) in lines.iter().enumerate() {
        if l[..l.len() - l.trim_start().len()].contains('\t') {
            return Err(at(
                n,
                "a tab in the indentation, which this reader does not read",
            ));
        }
    }
    // The value of the line before: the column a line under it passes, and what it is.
    #[derive(Clone, Copy)]
    enum Open {
        /// A `run:`'s plain scalar: a line under it is its continuation.
        Run,
        /// Any other plain scalar: a line under it is a continuation this reader does not read.
        Plain,
        /// A quoted scalar, a flow collection or a block scalar, ended: nothing may sit under it.
        Ended,
    }
    let mut open_plain: Option<(usize, Open)> = None;
    // Each structural line's indentation and index, to find a line's parent; the keys of each
    // mapping, by its parent line and its column.
    let mut stack: Vec<(usize, usize)> = Vec::new();
    let mut parent = vec![None; lines.len()];
    let mut keys = BTreeSet::new();
    // Whether each level (a parent line and an indentation) holds list items or keys; the keys
    // whose list sits at their own column; the structural line before.
    let mut levels = std::collections::BTreeMap::new();
    let mut list_at_key = BTreeSet::new();
    let mut previous: Option<usize> = None;
    let mut n = 0;
    while n < lines.len() {
        let t = lines[n].trim();
        if content[n] || t.is_empty() || t.starts_with('#') {
            if t.starts_with('#') {
                // A comment ends a plain scalar: nothing may continue it after.
                open_plain = open_plain.map(|(col, _)| (col, Open::Ended));
            }
            n += 1;
            continue;
        }
        if let Some((col, open)) = open_plain {
            if indent_of(lines[n]) > col {
                match open {
                    Open::Run if t.contains(": ") || t.contains(" #") || t.ends_with(':') => {
                        return Err(at(
                            n,
                            "a plain `run:` continuation this reader does not read",
                        ))
                    }
                    Open::Run => {
                        content[n] = true;
                        n += 1;
                        continue;
                    }
                    Open::Plain => {
                        return Err(at(
                            n,
                            "a plain scalar continued on a following line, which this reader does not read",
                        ))
                    }
                    Open::Ended => {
                        return Err(at(
                            n,
                            "a line deeper than a value that has ended, which this reader does not read",
                        ))
                    }
                }
            }
        }
        open_plain = None;
        if lines[n].contains('\t') {
            return Err(at(n, "a tab, which this reader does not read"));
        }
        if t == "---"
            || t.starts_with("--- ")
            || t == "..."
            || t.starts_with("... ")
            || t.starts_with('%')
        {
            return Err(at(
                n,
                "a document marker or a directive, which this reader does not read",
            ));
        }
        let (had_item, head) = item_rest(lines[n]);
        let dash = lines[n].len() - head.len();
        let dash = lines[n][..dash].rfind('-').unwrap_or(indent_of(lines[n]));
        if head == "?" || head.starts_with("? ") || head == ":" || head.starts_with(": ") {
            return Err(at(n, "an explicit key, which this reader does not read"));
        }
        if head.starts_with(['"', '\'', '[', '{']) {
            let close = if head.starts_with(['"', '\'']) {
                quoted_end(head)
            } else {
                flow_end(head)
            };
            let close = close.ok_or_else(|| {
                at(
                    n,
                    "a quoted scalar or a flow collection that does not close on its line, which this reader does not read",
                )
            })?;
            if head[close..].trim_start().starts_with(':') {
                return Err(at(
                    n,
                    "a quoted key or a flow key, which this reader does not read",
                ));
            }
            if !had_item || !nothing_after(&head[close..]) {
                return Err(at(
                    n,
                    "a quoted scalar or a flow collection that is no key's value and no list item, which this reader does not read",
                ));
            }
        }
        let kv = key_value(lines[n]);
        if kv.is_some_and(|(_, k, _)| k == "<<") {
            return Err(at(n, "a merge key, which this reader does not read"));
        }
        let value = kv.map_or(head, |(_, _, v)| v);
        let marked = |v: &str| v.starts_with(['&', '*', '!']);
        if marked(head) || (kv.is_some() && marked(value)) {
            return Err(at(
                n,
                "an anchor, an alias or a tag, which this reader does not read",
            ));
        }
        if kv.is_none() && !had_item {
            return Err(at(
                n,
                "a line that is no key, no list item and no `run:` continuation, which this reader does not read",
            ));
        }
        let ind = indent_of(lines[n]);
        let mut dedented = false;
        while stack.last().is_some_and(|&(i, _)| i > ind) {
            stack.pop();
            dedented = true;
        }
        if stack
            .last()
            .map_or(ind != 0, |&(i, _)| dedented && i != ind)
        {
            return Err(at(
                n,
                "a line whose indentation is no open level's, which this reader does not read",
            ));
        }
        // A list at its key's own column (`key:` then `- item` under it at that column) is the
        // key's value: the key stays open for the list's items.
        if let Some(p) = previous.filter(|&p| {
            had_item
                && key_value(lines[p])
                    .is_some_and(|(c, _, v)| c == ind && (v.is_empty() || v.starts_with('#')))
        }) {
            list_at_key.insert(p);
        }
        while stack
            .last()
            .is_some_and(|&(i, p)| i > ind || (i == ind && !(had_item && list_at_key.contains(&p))))
        {
            stack.pop();
        }
        parent[n] = stack.last().map(|&(_, p)| p);
        if *levels.entry((parent[n], ind)).or_insert(had_item) != had_item {
            return Err(at(
                n,
                "a list item and a key at one indentation of one mapping, which this reader does not read",
            ));
        }
        stack.push((ind, n));
        if let Some((col, _, _)) = kv.filter(|_| had_item) {
            // The mapping a list item opens: its keys sit at the item's key column.
            stack.push((col, n));
            levels.insert((Some(n), col), false);
        }
        if let Some((col, key, _)) = kv {
            let mapping = if had_item { Some(n) } else { parent[n] };
            if !keys.insert((mapping, col, key.to_string())) {
                return Err(at(n, "a key written twice in one mapping"));
            }
        }
        let value = if value.starts_with('#') { "" } else { value };
        if value.starts_with(['"', '\'']) {
            match quoted_end(value) {
                Some(close) if nothing_after(&value[close..]) => {}
                _ => {
                    return Err(at(
                        n,
                        "a quoted scalar that does not close on its line, which this reader does not read",
                    ))
                }
            }
        }
        if value.starts_with(['[', '{']) {
            match flow_end(value) {
                Some(close) if nothing_after(&value[close..]) => {}
                _ => {
                    return Err(at(
                        n,
                        "a flow collection that does not close on its line, which this reader does not read",
                    ))
                }
            }
        }
        if value.starts_with(['|', '>']) {
            let Some((_, explicit)) = block_header(value) else {
                return Err(at(n, "a block scalar header this reader does not read"));
            };
            let col = kv.map_or(ind, |(c, _, _)| c);
            let n_line = n;
            let mut m = n + 1;
            let first = lines[m.min(lines.len())..]
                .iter()
                .find(|l| !l.trim().is_empty())
                .map(|l| indent_of(l));
            let inner = explicit.map(|d| col + d).or(first).unwrap_or(usize::MAX);
            if inner > col {
                while m < lines.len()
                    && (lines[m].trim().is_empty() || indent_of(lines[m]) >= inner)
                {
                    content[m] = true;
                    m += 1;
                }
            }
            n = m;
            open_plain = Some((col, Open::Ended));
            previous = Some(n_line);
            continue;
        }
        if !value.is_empty() && !value.starts_with(['"', '\'', '[', '{']) {
            let plain = value.split(" #").next().unwrap_or(value);
            if plain.contains(": ") || plain.ends_with(':') {
                return Err(at(
                    n,
                    "a plain scalar holding `: `, which this reader does not read",
                ));
            }
        }
        if !value.is_empty() {
            let open = match kv {
                _ if value.starts_with(['"', '\'', '[', '{']) => Open::Ended,
                Some((_, "run", _)) => Open::Run,
                _ => Open::Plain,
            };
            open_plain = Some((kv.map_or(dash, |(col, _, _)| col), open));
        }
        previous = Some(n);
        n += 1;
    }
    let structural =
        |m: usize| !content[m] && !lines[m].trim().is_empty() && !lines[m].trim().starts_with('#');
    // A key of `jobs:` at the file's first column, or `runs:` there itself (a composite action).
    let job_or_runs = |p: usize| {
        let (had, _) = item_rest(lines[p]);
        match key_value(lines[p]) {
            Some((0, "runs", "")) => !had,
            Some((_, _, v)) if !had && (v.is_empty() || v.starts_with('#')) => parent[p]
                .is_some_and(|g| !item_rest(lines[g]).0 && matches!(key_value(lines[g]), Some((0, "jobs", v)) if v.is_empty() || v.starts_with('#'))),
            _ => false,
        }
    };
    let mut out = Vec::new();
    for n in 0..lines.len() {
        if !structural(n) {
            continue;
        }
        let Some((key_col, "steps", value)) = key_value(lines[n]) else {
            let t = lines[n].trim().trim_start_matches(['-', ' ']);
            if t.starts_with("steps:") {
                return Err(at(n, "a `steps:` key this reader cannot place"));
            }
            continue;
        };
        if !value.is_empty() {
            return Err(at(n, "a `steps:` key this reader cannot place"));
        }
        if item_rest(lines[n]).0 || !parent[n].is_some_and(job_or_runs) {
            return Err(at(n, "a `steps:` key that is not a job's"));
        }
        let Some(first) = (n + 1..lines.len()).find(|&m| structural(m)) else {
            return Err(at(n, "a `steps:` key with no block list under it"));
        };
        let item = indent_of(lines[first]);
        if !is_item(lines[first].trim()) || item < key_col {
            return Err(at(n, "a `steps:` key with no block list under it"));
        }
        let mut starts = Vec::new();
        let mut end = lines.len();
        for (m, line) in lines.iter().enumerate().skip(first) {
            if !structural(m) {
                continue;
            }
            let ind = indent_of(line);
            let dash = is_item(line.trim());
            if ind == item && dash {
                starts.push(m);
            } else if ind > item {
                continue;
            } else if ind > key_col || (ind == item && item > key_col) {
                return Err(at(m, "a line under `steps:` this reader cannot place"));
            } else {
                end = m;
                break;
            }
        }
        for (i, &s) in starts.iter().enumerate() {
            let e = starts.get(i + 1).copied().unwrap_or(end);
            out.push(Step {
                start: s,
                end: e,
                run: run_of(&lines, &content, s, e, item, &at)?,
            });
        }
    }
    Ok(out)
}

/// The text of the `run:` of the step on lines `s..e` whose dash sits at column `item`.
fn run_of(
    lines: &[&str],
    content: &[bool],
    s: usize,
    e: usize,
    item: usize,
    at: &dyn Fn(usize, &str) -> String,
) -> Result<String, String> {
    let after_dash = lines[s][item + 1..].trim_start_matches(' ');
    let structural =
        |m: usize| !content[m] && !lines[m].trim().is_empty() && !lines[m].trim().starts_with('#');
    let keys_col = if after_dash.is_empty() || after_dash.starts_with('#') {
        match (s + 1..e).find(|&m| structural(m)) {
            Some(m) => indent_of(lines[m]),
            None => return Err(at(s, "a step with nothing under it")),
        }
    } else {
        if after_dash.starts_with(['{', '[', '"', '\'', '|', '>', '&', '*', '!'])
            || key_value(lines[s]).is_none()
        {
            return Err(at(s, "a step this reader does not read (no block mapping)"));
        }
        lines[s].len() - after_dash.len()
    };
    let mut run = None;
    for m in s..e {
        if !structural(m) {
            continue;
        }
        let ind = if m == s {
            keys_col
        } else {
            indent_of(lines[m])
        };
        if ind < keys_col {
            return Err(at(m, "a line of a step shallower than its keys"));
        }
        let Some((col, "run", value)) = key_value(lines[m]) else {
            continue;
        };
        if col != keys_col {
            continue;
        }
        run = Some(if let Some((folded, explicit)) = block_header(value) {
            let body: Vec<&str> = (m + 1..e)
                .take_while(|&k| content[k])
                .map(|k| lines[k])
                .collect();
            let first = body
                .iter()
                .find(|l| !l.trim().is_empty())
                .map(|l| indent_of(l));
            let inner = explicit.map(|d| col + d).or(first).unwrap_or(0);
            let body: Vec<&str> = body.iter().map(|l| l.get(inner..).unwrap_or("")).collect();
            if folded {
                fold(&body)
            } else {
                body.join("\n")
            }
        } else if value.starts_with(['|', '>']) {
            return Err(at(m, "a `run:` block header this reader does not read"));
        } else if value.starts_with(['[', '{']) {
            return Err(at(
                m,
                "a `run:` that is a flow collection, which this reader does not read",
            ));
        } else if let Some(q) = value.chars().next().filter(|c| *c == '"' || *c == '\'') {
            if value.len() < 2 || !value.ends_with(q) {
                return Err(at(m, "a quoted `run:` that does not close on its line"));
            }
            value[1..value.len() - 1].to_string()
        } else {
            let mut text = value.split(" #").next().unwrap_or(value).to_string();
            for (k, line) in lines.iter().enumerate().take(e).skip(m + 1) {
                let t = line.trim();
                if !t.is_empty() && indent_of(line) <= keys_col {
                    break;
                }
                if t.starts_with('#') || t.contains(": ") || t.contains(" #") {
                    return Err(at(
                        k,
                        "a plain `run:` continuation this reader does not read",
                    ));
                }
                if t.is_empty() {
                    text.push('\n');
                } else {
                    if !text.is_empty() && !text.ends_with('\n') {
                        text.push(' ');
                    }
                    text.push_str(t);
                }
            }
            text
        });
    }
    Ok(run.unwrap_or_default())
}

/// A folded block's lines as YAML 1.2 folds them: a line break between two lines that begin
/// with no space is a space; blank lines between them are kept as line breaks; a more indented
/// line keeps its breaks.
fn fold(body: &[&str]) -> String {
    let mut out = String::new();
    let mut prev: Option<bool> = None;
    let mut blanks = 0;
    for l in body {
        if l.trim().is_empty() {
            blanks += 1;
            continue;
        }
        let more = l.starts_with(' ');
        match prev {
            None => out.push_str(&"\n".repeat(blanks)),
            Some(p) if !p && !more => {
                out.push_str(if blanks == 0 { " " } else { "" });
                out.push_str(&"\n".repeat(blanks));
            }
            Some(_) => out.push_str(&"\n".repeat(blanks + 1)),
        }
        out.push_str(l);
        prev = Some(more);
        blanks = 0;
    }
    out
}

/// The lines F7 asks of `ci.yml`'s semver step. One step serves both lines: the rule is
/// chosen by the pull request's base (`.github/scripts/semver_rule.sh`), so the sentence holds
/// whatever the tree's version, a prerelease on `beta` or the stable version of the release
/// commit and of `main` after it. From #909 until then each line's `ci.yml` carried its own
/// step and the producer asked the tree for its line's, so the release commit (a stable
/// version on `beta`'s tree) asked `beta`'s file for `main`'s step and failed.
const SEMVER_STEP_NEEDLES: &[&str] = &[
    // the runs of 2026-11-11 and of #886 were of this version:
    // on a stable version it judged a removed function; on a prerelease, equal or
    // stepped, it reported `0 checks` with the release type inferred and judged the
    // removal under an explicit `--release-type minor`
    "cargo install cargo-semver-checks --version 0.51.0",
    "--baseline-rev",
    // the rule, chosen once by the base
    "          . .github/scripts/semver_rule.sh\n",
    "          rule=\"$(semver_rule \"$BASE_REF\" \"$(git rev-parse HEAD^1)\")\"\n",
    // the sentence's clause on `beta` and on a prerelease base (#886): the commit the pull
    // request builds on, held to a minor change, a failed lint let through for the
    // `api-break` label alone, read live, while the base is a prerelease of the breaking line
    // (tests/arch_ci_semver_holds_beta_886.rs pins the step whole)
    "          if [ \"$rule\" = label ]; then\n",
    "            baseline=\"$(git rev-parse HEAD^1)\"\n",
    "check-release --baseline-rev \"$baseline\" --all-features --release-type minor",
    "            labels=$(gh api \"repos/$REPOSITORY/pulls/$PR\" --jq '[.labels[].name] | join(\",\")')\n",
    "if [ \"$status\" = 100 ] && [[ \"$version\" != \"$BREAKING_LINE\"-* ]]; then",
    "if [ \"$status\" = 100 ] && [[ \",$labels,\" == *\",api-break,\"* ]]; then",
    // the sentence's clause on a stable base: the newest stable tag, a version of its
    // major.minor held to a patch, so a removal the version does not allow fails
    "          baseline=\"$(stable_baseline \"$(git rev-parse HEAD^1)\")\"\n",
    "            release_type=(--release-type patch)\n",
    "check-release --baseline-rev \"$baseline\" --all-features ${release_type[@]+\"${release_type[@]}\"}",
];

/// The lines F7 asks of the rule's file: a base branch `beta` and a prerelease base take the
/// label rule, the stable rule's baseline is no prerelease's tag, and a shared major.minor is
/// a patch.
const SEMVER_RULE_NEEDLES: &[&str] = &[
    "  if [ \"$1\" = beta ]; then\n    echo label\n",
    "    *-*) echo label ;;\n",
    "  git describe --tags --abbrev=0 --match 'v[0-9]*' --exclude 'v*-*' \"$1\"\n",
    "    echo patch\n",
];

/// F7's producer on `ci.yml`'s semver step and the rule's file it sources: one step for both
/// lines, read the same at any version of the tree.
fn semver_producer(ci: &str, rules: &str) -> Result<(), String> {
    for needle in SEMVER_STEP_NEEDLES {
        require(ci, needle, "ci.yml")?;
    }
    for needle in SEMVER_RULE_NEEDLES {
        require(rules, needle, ".github/scripts/semver_rule.sh")?;
    }
    Ok(())
}

/// F7's token half: no workflow (release.yml included, the captain's ruling T9) reads a stored
/// registry token or logs in; the one `CARGO_REGISTRY_TOKEN` is release.yml's, from the OIDC
/// exchange, and that exact line is accepted only inside a step of `release.yml` whose `run:`
/// runs `cargo publish` (#883's third fold), the step read by `steps_of` and the publish judged
/// on the `run:` text alone, never a `name:`, an `env:`, a `with:` or a comment (#883's fourth
/// fold), as read by a line reader that is not a YAML parser; the forms and characters
/// `steps_of` lists are refused by file and line, in every workflow and action (#883's fifth and
/// sixth folds), and nothing is claimed of a form outside that list and outside the grammar of
/// the differential against a YAML parser that found no other (`steps_of`'s comment).
fn stored_token(name: &str, text: &str) -> Option<String> {
    const OIDC: &str = "CARGO_REGISTRY_TOKEN: ${{ steps.auth.outputs.token }}";
    let steps = match steps_of(name, text) {
        Ok(steps) => steps,
        Err(why) => return Some(why),
    };
    let publish_steps: Vec<(usize, usize)> = steps
        .iter()
        .filter(|step| step.run.lines().any(runs_cargo_publish))
        .map(|step| (step.start, step.end))
        .collect();
    for (n, line) in text.lines().enumerate() {
        let l = line.trim();
        if l.starts_with('#') {
            continue;
        }
        let in_publish_step = publish_steps.iter().any(|&(s, e)| (s..e).contains(&n));
        if l.contains("CARGO_REGISTR") && !(name == "release.yml" && l == OIDC && in_publish_step) {
            return Some(format!("{name} sets or reads a registry token: `{l}`"));
        }
        if l.contains("secrets") && l.to_ascii_uppercase().contains("CARGO") {
            return Some(format!("{name} reads a stored secret for cargo: `{l}`"));
        }
        let cargo_with_token =
            l.contains("cargo") && (l.contains(" login") || l.contains("--token"));
        if cargo_with_token {
            return Some(format!("{name} hands cargo a token: `{l}`"));
        }
    }
    None
}

/// The combined wasm32 slice's features as `ci.yml` builds them on this line.
fn wasm_slice() -> Result<Vec<String>, String> {
    let ci = read(".github/workflows/ci.yml")?;
    let list = ci
        .lines()
        .find_map(|l| {
            let l = l.trim();
            l.strip_prefix("SLICE_FEATURES: ")
                .or_else(|| {
                    l.strip_prefix("combined) features=")
                        .map(|r| r.split_whitespace().next().unwrap_or(""))
                })
                .map(|r| r.trim_end_matches(';').to_string())
        })
        .ok_or("ci.yml names no combined wasm32 slice")?;
    Ok(list.split(',').map(str::to_string).collect())
}

/// The unit of a performance figure in a line of prose: a number followed by a time or a rate
/// (`12 ns`, `3.5 µs`, `40 MB/s`, `2,000 tx/s`, `3x faster`), if any.
fn performance_unit(prose: &str) -> Option<&'static str> {
    const UNITS: &[&str] = &[
        "ns",
        "µs",
        "us/",
        "ms/",
        "ms",
        "s",
        "×",
        "/s",
        "ops",
        "MB/s",
        "MiB/s",
        "GB/s",
        "GiB/s",
        "tx/s",
        "x faster",
        "times faster",
        "% faster",
        "x slower",
    ];
    let bytes = prose.as_bytes();
    for (i, c) in prose.char_indices() {
        if !c.is_ascii_digit() || bytes.get(i + 1).is_some_and(|b| b.is_ascii_digit()) {
            continue;
        }
        let after = &prose[i + 1..];
        let after = after.trim_start_matches(|c: char| c == '.' || c.is_ascii_digit());
        let after = after.strip_prefix(' ').unwrap_or(after);
        let after = after.strip_prefix('\u{a0}').unwrap_or(after);
        if let Some(unit) = UNITS.iter().find(|u| {
            after.starts_with(*u)
                && !after[u.len()..]
                    .chars()
                    .next()
                    .is_some_and(char::is_alphanumeric)
        }) {
            return Some(unit);
        }
    }
    None
}

/// The lines of `docs/public-surface.txt` that hold `needle`, or the refusal: an item a
/// sentence names is public on this line.
fn public_item(needle: &str) -> Result<(), String> {
    require(
        &read("docs/public-surface.txt")?,
        needle,
        "docs/public-surface.txt",
    )
}

/// A test file of `tests/` that exists on this line and holds `needle`: the test a sentence
/// rests on (the Test Suite runs every file of `tests/`, `tests/arch_ci_runs_every_test.rs`).
fn test_file(name: &str, needle: &str) -> Result<(), String> {
    let file = format!("tests/{name}");
    require(&read(&file)?, needle, &file)
}

/// `Cargo.toml`'s `[lints.<table>]` holds `key = "<level>"`.
fn lint_level(table: &str, key: &str, level: &str) -> Result<(), String> {
    let manifest = read("Cargo.toml")?;
    let section = manifest
        .split(&format!("\n[lints.{table}]\n"))
        .nth(1)
        .ok_or_else(|| format!("Cargo.toml has no [lints.{table}]"))?;
    let section = section.split("\n[").next().unwrap_or(section);
    let want = format!("{key} = \"{level}\"");
    if section.lines().any(|l| l.trim() == want) {
        Ok(())
    } else {
        Err(format!(
            "Cargo.toml's [lints.{table}] does not hold `{want}`"
        ))
    }
}

/// The feature names of `Cargo.toml`'s `[features]`.
fn manifest_features() -> Result<BTreeSet<String>, String> {
    let manifest = read("Cargo.toml")?;
    let section = manifest
        .split("\n[features]\n")
        .nth(1)
        .ok_or("Cargo.toml has no [features]")?;
    let section = section.split("\n[").next().unwrap_or(section);
    Ok(section
        .lines()
        .filter_map(|l| l.split_once(" = ").map(|(k, _)| k.trim().to_string()))
        .filter(|k| !k.is_empty() && !k.starts_with('#'))
        .collect())
}

/// The corpus total pinned in `tests/conformance_scripts.rs`, checked out at a pinned commit and
/// run by a job of `ci.yml` with the corpus present.
fn corpus_total() -> Result<u64, String> {
    let file = "tests/conformance_scripts.rs";
    let text = read(file)?;
    let total = pinned_after(&text, "vectors.len(),", file)?;
    let accounted = pinned_after(
        &text,
        "summary.run + summary.unsupported_total() + summary.skipped.len(),",
        file,
    )?;
    if total != accounted {
        return Err(format!(
            "{file} pins {total} vectors and accounts for {accounted}"
        ));
    }
    let ci = read(".github/workflows/ci.yml")?;
    let at = ci
        .find("repository: bsv-blockchain/ts-stack")
        .ok_or("ci.yml checks out no ts-stack corpus")?;
    let pinned = ci[at..].lines().take(4).any(|l| {
        l.trim().strip_prefix("ref: ").is_some_and(|r| {
            r.trim().len() == 40 && r.trim().chars().all(|c| c.is_ascii_hexdigit())
        })
    });
    if !pinned {
        return Err("ci.yml checks out the ts-stack corpus at no pinned commit".into());
    }
    // the corpus is run, not only checked out: a job runs the test (R5) with the corpus
    // present, or the test skips and passes (the strength re-read's F-4: `ci.yml`'s
    // `BSV_CONFORMANCE_DIR` and its `META.json` check; T9)
    let job = judging_job("--test conformance_scripts", "runs the corpus")?;
    for needle in [
        "BSV_CONFORMANCE_DIR: ${{ github.workspace }}/ts-stack/conformance",
        "test -f \"$BSV_CONFORMANCE_DIR/META.json\"",
    ] {
        require(&job, needle, "the job of ci.yml that runs the corpus")?;
    }
    Ok(total)
}

/// The divergence list of `CLAUDE.md` holds rows, against both other SDKs.
fn divergence_list() -> Result<(), String> {
    let text = read("CLAUDE.md")?;
    let heading = "## Known cross-SDK divergences (keep this list honest)";
    let at = text
        .find(heading)
        .ok_or("CLAUDE.md has no divergence list")?;
    let section = &text[at + heading.len()..];
    let section = section.split("\n## ").next().unwrap_or(section);
    let rows = section.lines().filter(|l| l.starts_with("- ")).count();
    if rows == 0 {
        return Err("CLAUDE.md's divergence list has no row".into());
    }
    for side in ["ts-stack", "go-sdk"] {
        require(section, side, "CLAUDE.md's divergence list")?;
    }
    Ok(())
}

/// The sibling job of `ci.yml` judges the verdicts against bsv-script-lean before every tag is
/// published: its condition admits a tag's call, and release.yml's publish waits on that call.
/// Its figures: the entries the comparison agrees on, the entries and the undecided ones of
/// `tests/sibling/column.json` (`sibling_counts`).
fn sibling_before_every_tag() -> Result<Vec<u64>, String> {
    let (agreed, entries, undecided) = sibling_counts(&read("tests/sibling/column.json")?)?;
    let ci = read(".github/workflows/ci.yml")?;
    let job = ci
        .split("\n  sibling:\n")
        .nth(1)
        .ok_or("ci.yml has no sibling job")?;
    let condition: String = job.lines().take(5).collect();
    let judged = judging_job(
        "\n    name: sibling\n",
        "judges the script verdicts against bsv-script-lean",
    )?;
    require(&judged, "bsv-script-lean", "ci.yml's sibling job")?;
    // "before every tag is published": a tag's call of ci.yml is a push of a tag, never a push
    // to a branch, so the job's push clause admits it, and release.yml's publish waits on that
    // call, so a divergence fails the release. The sentence names no branch: which pull
    // requests run the job is the workflow's, and moves with it (`docs/lanes/fix-line-words.md`:
    // the README of a release is its registry page for good)
    sibling_admits_a_tag(&condition)?;
    let release = read(".github/workflows/release.yml")?;
    let call = release
        .split("\n  ci:\n")
        .nth(1)
        .ok_or("release.yml has no `ci` job")?;
    require(
        call.lines().take(4).collect::<Vec<_>>().join("\n").as_str(),
        "uses: ./.github/workflows/ci.yml",
        "release.yml's ci job",
    )?;
    let publish = release
        .split("\n  publish:\n")
        .nth(1)
        .ok_or("release.yml has no `publish` job")?;
    let needs = publish
        .lines()
        .find(|l| l.trim_start().starts_with("needs:"))
        .ok_or("release.yml's publish job names no `needs`")?;
    if !needs.contains(" ci,") && !needs.contains(" ci]") && !needs.contains("[ci") {
        return Err("release.yml's publish job does not wait on its ci call".into());
    }
    Ok(vec![agreed, entries, undecided])
}

/// The counts of a sibling column: the entries the comparison agrees on, the entries, and the
/// undecided ones (pre-Genesis entries the node's words do not cover). Per corpus the agreed
/// count is one figure under both words (`agree_block` equals `agree_mempool`), and the agreed
/// and the undecided entries are every entry; a column where either fails has no figure to state.
fn sibling_counts(text: &str) -> Result<(u64, u64, u64), String> {
    let column: serde_json::Value =
        serde_json::from_str(text).map_err(|e| format!("tests/sibling/column.json: {e}"))?;
    let corpora = column["corpora"]
        .as_object()
        .filter(|c| !c.is_empty())
        .ok_or("tests/sibling/column.json has no corpora")?;
    let (mut agreed, mut entries, mut undecided) = (0u64, 0u64, 0u64);
    for (name, corpus) in corpora {
        let count = |key: &str| {
            corpus[key].as_u64().ok_or(format!(
                "tests/sibling/column.json: corpus `{name}` has no `{key}`"
            ))
        };
        let (block, mempool) = (count("agree_block")?, count("agree_mempool")?);
        let (all, open) = (count("entries")?, count("undecided")?);
        if block != mempool {
            return Err(format!(
                "tests/sibling/column.json: corpus `{name}` agrees on {block} entries under the block word and {mempool} under the mempool word; the line states one figure"
            ));
        }
        if block + open != all {
            return Err(format!(
                "tests/sibling/column.json: corpus `{name}` agrees on {block} and leaves {open} undecided of {all} entries; the two do not make the whole"
            ));
        }
        agreed += block;
        entries += all;
        undecided += open;
    }
    Ok((agreed, entries, undecided))
}

/// A sentence that names a branch: the registry's page of a release outlives where a branch
/// stands (since #1239).
fn names_a_branch(line: &str) -> Result<(), String> {
    if line.contains("`beta`") || line.contains("`main`") {
        return Err("the line names a branch; the registry's page of a release outlives where a branch stands".into());
    }
    Ok(())
}

/// The claim the three front texts make in the same words: the comparison of the next producer
/// covers the interpreter, before every release, and no more (the default mode is not compared).
const POSITIONING_CLAIM: &str =
    "whose Script interpreter is checked against a Lean specification of the node before every release";

/// A count as the page writes it, with thousands commas (`13,765`).
fn thousands(n: u64) -> String {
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

/// What a marked sentence may say: it checks the line's names against the tree and returns the
/// figures the line must state, exactly.
type Producer = fn(&str) -> Result<Vec<u64>, String>;

/// The markers of the first screen: the positioning line (F1) and the six reasons to choose the
/// crate (F2 to F7). Each stands on the first screen, the rest below it.
const FIRST_SCREEN_MARKERS: &[&str] = &["F1", "F2", "F3", "F4", "F5", "F6", "F7"];

/// Every marker and its producer. A marker the README carries that is not here fails; a
/// producer whose file this line lacks fails while the README carries its marker.
const PRODUCERS: &[(&str, &str, Producer)] = &[
    (
        "F1",
        "Cargo.toml's [features] and `unsafe_code`, ci.yml's sibling job and wasm32 build",
        |line| {
            let names = manifest_features()?;
            for feature in [
                "primitives",
                "script",
                "transaction",
                "wallet",
                "auth",
                "overlay",
                "wasm",
            ] {
                if !names.contains(feature) {
                    return Err(format!(
                        "Cargo.toml has no `{feature}` feature, which the sentence names"
                    ));
                }
            }
            if line.contains("zero-`unsafe`") {
                lint_level("rust", "unsafe_code", "forbid")?;
            }
            // the line claims what the comparison covers: the interpreter, before every release
            if !line.contains(POSITIONING_CLAIM) {
                return Err(format!(
                    "the line does not say `{POSITIONING_CLAIM}`; the comparison covers the interpreter under the node's words, not every verdict"
                ));
            }
            sibling_before_every_tag()?;
            require(
                &read(".github/workflows/ci.yml")?,
                "--target wasm32-unknown-unknown",
                "ci.yml",
            )?;
            Ok(vec![])
        },
    ),
    (
        "F2",
        "tests/sibling/column.json's agreed, entries and undecided counts, ci.yml's sibling job, the two words",
        |line| {
            names_a_branch(line)?;
            let figures = sibling_before_every_tag()?;
            // the comparison leaves the pre-Genesis entries undecided: no sentence claims them all
            let lower = line.to_lowercase();
            for claim in ["every entry", "all entries", "each entry", "all the entries"] {
                if lower.contains(claim) {
                    return Err(format!(
                        "the line says `{claim}`; the comparison leaves the undecided entries open"
                    ));
                }
            }
            // each figure read by its role, not by its place among the line's figures: the
            // generic check compares them sorted, which lets two figures change places
            let [agreed, entries, undecided] = figures[..] else {
                return Err("the column gives no agreed, entries and undecided counts".into());
            };
            let said = prose(line);
            for (role, words) in [
                (
                    "the agreed and the entries counts",
                    format!("agree on {} of {} entries", thousands(agreed), thousands(entries)),
                ),
                (
                    "the undecided count",
                    format!("the other {} are pre-Genesis", thousands(undecided)),
                ),
            ] {
                if !said.contains(&words) {
                    return Err(format!(
                        "the line does not say `{words}`, {role} of tests/sibling/column.json in their words"
                    ));
                }
            }
            // the comparison runs under the node's words, never the default mode: the line
            // names both
            for word in ["ScriptFlags::block", "ScriptFlags::standard"] {
                if !line.contains(word) {
                    return Err(format!(
                        "the line does not name `{word}`; the comparison runs under the node's words"
                    ));
                }
                let name = word.trim_start_matches("ScriptFlags::");
                public_item(&format!("impl ScriptFlags\t\tpub fn {name}(era: ProtocolEra)"))?;
            }
            Ok(figures)
        },
    ),
    (
        "F3",
        "Cargo.toml's lints, fuzz/Cargo.toml's [[bin]] targets and bounded_capacity",
        |line| {
            // fuzzing finds panics, it does not prove there are none: no absolute (the strength
            // re-read's F-4, the captain's ruling T9)
            if line.contains("never") {
                return Err("the line says `never`; fuzzing does not prove an absence".into());
            }
            // the lints are denied, not every panic: `unreachable!` and indexing stand in the
            // library
            for claim in [
                "panics denied",
                "panics are denied",
                "cannot panic",
                "no panic",
                "panic-free",
                "panic free",
            ] {
                if line.to_lowercase().contains(claim) {
                    return Err(format!(
                        "the line says `{claim}`; three lints are denied, not every panic"
                    ));
                }
            }
            lint_level("rust", "unsafe_code", "forbid")?;
            for lint in ["unwrap_used", "expect_used", "panic"] {
                lint_level("clippy", lint, "deny")?;
                // the line names the lints it says are denied, so the claim is theirs alone
                if !line.contains(&format!("`{lint}`")) {
                    return Err(format!(
                        "the line does not name the lint `{lint}`; it says which lints are denied"
                    ));
                }
            }
            let fuzz = read("fuzz/Cargo.toml")?;
            let targets = fuzz.lines().filter(|l| l.trim() == "[[bin]]").count() as u64;
            require(
                &read("src/primitives/encoding/reader.rs")?,
                "pub fn bounded_capacity(",
                "src/primitives/encoding/reader.rs",
            )?;
            Ok(vec![targets])
        },
    ),
    (
        "F4",
        "the owned fields of Transaction and Beef, the typed Txid and the framing law",
        |line| {
            // the private fields and the doors that repair what is derived: the law's tests
            test_file("arch_owned_fields_843.rs", "fn ")?;
            test_file("arch_field_writes_843.rs", "mod sealed")?;
            test_file("transaction_identity_843.rs", "fn ")?;
            test_file("beef_rows_843b.rs", "fn ")?;
            public_item("transaction/transaction/fields.rs\timpl Transaction\t\tpub fn inputs_mut(&mut self)")?;
            public_item("impl Beef\t\tpub fn edit_tx")?;
            if read("docs/public-surface.txt")?.contains("invalidate_caches") {
                return Err("a public `invalidate_caches` is back: a caller's duty".into());
            }
            // a Txid's width, read from its declaration
            let surface = read("docs/public-surface.txt")?;
            let width: u64 = surface
                .lines()
                .find_map(|l| l.split("pub struct Txid([u8; ").nth(1))
                .and_then(|r| r.split(']').next())
                .and_then(|w| w.parse().ok())
                .ok_or("docs/public-surface.txt holds no `pub struct Txid([u8; N])`")?;
            // a whole-buffer reader refuses a trailing byte: every reader door is a row
            test_file(
                "arch_reader_doors_framing_843.rs",
                "a reader that takes a\n//! whole buffer or a whole text consumes all of it or refuses",
            )?;
            if line.contains("64") {
                return Err("the line speaks of a transaction's length".into());
            }
            Ok(vec![width])
        },
    ),
    (
        "F5",
        "the stream's and the one-input door's budgets, and ci.yml's combined wasm32 slice",
        |line| {
            for item in [
                "pub struct StreamVerifier<",
                "impl<R: Read, H: Headers> StreamVerifier<R, H>\t\tpub fn set_memory_limit(",
                "impl<R: Read, H: Headers> StreamVerifier<R, H>\t\tpub fn set_work_limit(",
                "transaction/spending.rs\t\t\tpub fn verify_input(",
                "impl InputRules\t\tpub const fn with_memory_limit(",
                "impl InputRules\t\tpub const fn with_work_limit(",
                "enum InputRefusal\t\tDeclined(",
            ] {
                public_item(item)?;
            }
            // the features the line names are the combined slice's, exactly
            let slice: BTreeSet<String> =
                wasm_slice()?.into_iter().filter(|f| f != "wasm").collect();
            let said: BTreeSet<String> = code_spans(line)
                .into_iter()
                .filter(|s| s.chars().all(|c| c.is_ascii_lowercase()))
                .collect();
            if said != slice {
                return Err(format!(
                    "the README names the features {said:?}; ci.yml's combined wasm32 slice builds {slice:?} (and `wasm`)"
                ));
            }
            require(
                &read(".github/workflows/ci.yml")?,
                "  pull_request:\n",
                "ci.yml",
            )?;
            judging_job("SLICE_FEATURES: ", "builds the combined wasm32 slice").or_else(|_| {
                judging_job("combined) features=", "builds the combined wasm32 slice")
            })?;
            Ok(vec![])
        },
    ),
    (
        "F6",
        "the corpus total pinned in tests/conformance_scripts.rs and CLAUDE.md's divergence list",
        |line| {
            if line.contains("maintainers hear") {
                return Err("the line speaks of another SDK's maintainers".into());
            }
            if line.contains("default `primitives` and `script`") {
                require(
                    &read("Cargo.toml")?,
                    "\ndefault = [\"primitives\", \"script\"]\n",
                    "Cargo.toml",
                )?;
            }
            let total = corpus_total()?;
            divergence_list()?;
            Ok(vec![total])
        },
    ),
    (
        "F7",
        "ci.yml's semver job, release.yml's publish and attestations, release-checks.yml's package",
        |_| {
            // the sentence's two clauses on the one semver step, at any version of the tree
            semver_producer(
                &read(".github/workflows/ci.yml")?,
                &read(".github/scripts/semver_rule.sh")?,
            )?;
            let release = read(".github/workflows/release.yml")?;
            require(&release, "rust-lang/crates-io-auth-action@", "release.yml")?;
            require(&release, "id-token: write", "release.yml")?;
            require(
                &release,
                "CARGO_REGISTRY_TOKEN: ${{ steps.auth.outputs.token }}",
                "release.yml",
            )?;
            // the package built twice and compared, its provenance and SBOM attested, and the
            // page that says how to verify them
            require(
                &read(".github/workflows/release-checks.yml")?,
                "name: Build the package twice and compare",
                "release-checks.yml",
            )?;
            for action in ["actions/attest-build-provenance@", "actions/attest-sbom@"] {
                require(&release, action, "release.yml")?;
            }
            let publish = release
                .split("\n  publish:\n")
                .nth(1)
                .ok_or("release.yml has no `publish` job")?;
            let needs = publish
                .lines()
                .find(|l| l.trim_start().starts_with("needs:"))
                .ok_or("release.yml's publish job names no `needs`")?;
            if !needs.contains(" attest]") && !needs.contains(" attest,") {
                return Err("release.yml's publish job does not wait on its attestations".into());
            }
            let security = read("SECURITY.md")?;
            require(&security, "\n## Verifying a release\n", "SECURITY.md")?;
            require(&security, "gh attestation verify", "SECURITY.md")?;
            let mut scripts = Vec::new();
            files_under(&root().join(".github/scripts"), "fixtures", &mut scripts);
            for entry in fs::read_dir(root().join(".github/workflows")).unwrap() {
                let path = entry.unwrap().path();
                let name = path.file_name().unwrap().to_string_lossy().to_string();
                let text = fs::read_to_string(&path).unwrap();
                if text.lines().any(runs_cargo_publish) && name != "release.yml" {
                    return Err(format!("{name} runs `cargo publish` too"));
                }
                if let Some(why) = stored_token(&name, &text) {
                    return Err(why);
                }
                for line in text.lines() {
                    if let Some(called) = line.strip_prefix("    uses: ") {
                        let called = called.trim();
                        if !called.starts_with("./.github/workflows/")
                            && !REMOTE_WORKFLOWS.iter().any(|(w, _)| *w == called)
                        {
                            return Err(format!(
                                "{name} calls the workflow `{called}`, outside this tree: its steps cannot be read here"
                            ));
                        }
                    }
                    scripts.extend(named_files(line));
                }
            }
            for action in composite_actions() {
                let name = action
                    .strip_prefix(root())
                    .unwrap_or(&action)
                    .display()
                    .to_string();
                let text = fs::read_to_string(&action).unwrap();
                if text.lines().any(runs_cargo_publish) {
                    return Err(format!(
                        "{name} runs `cargo publish`; release.yml's publish step alone may"
                    ));
                }
                if let Some(why) = stored_token(&name, &text) {
                    return Err(why);
                }
                for line in text.lines() {
                    scripts.extend(named_files(line));
                }
            }
            for script in scripts {
                let Ok(text) = fs::read_to_string(&script) else {
                    continue;
                };
                if text.lines().any(runs_cargo_publish) {
                    return Err(format!(
                        "{} runs `cargo publish`; release.yml's publish step alone may",
                        script.strip_prefix(root()).unwrap_or(&script).display()
                    ));
                }
            }
            Ok(vec![])
        },
    ),
    (
        "F8",
        "the corpus pin, the fixtures' replay, the Go SDK's wallet wire vectors, the divergence list",
        |line| {
            corpus_total()?;
            require(&read("docs/FIXTURES.md")?, "# ", "docs/FIXTURES.md")?;
            judging_job("--test fixtures_replay ", "replays the recorded fixtures")?;
            if line.contains("Go SDK's wallet wire vectors") {
                test_file(
                    "wallet_wire_cross_sdk_tests.rs",
                    "`tests/vectors/wallet_wire/` (from go-sdk/",
                )?;
            }
            divergence_list()?;
            Ok(vec![])
        },
    ),
    ("F9", "release.yml's tag forms", |line| {
        // a prerelease is a `-beta.N` tag, which release.yml admits beside the plain `vX.Y.Z`,
        // and `cargo add` takes no prerelease
        names_a_branch(line)?;
        require(
            &read(".github/workflows/release.yml")?,
            r"\.(0|[1-9][0-9]*)(-beta\.(0|[1-9][0-9]*))?$ ]]",
            "release.yml's tag form",
        )?;
        Ok(vec![])
    }),
    ("F10", "src/script/flags.rs's ProtocolEra::at_height", |_| {
        let file = "src/script/flags.rs";
        let text = read(file)?;
        let at = text
            .find("if height < genesis_height {")
            .ok_or_else(|| format!("{file} has no era below Genesis"))?;
        let next = text[at..].lines().nth(1).unwrap_or("").trim();
        if next != "None" {
            return Err(format!(
                "{file}: a height below Genesis answers `{next}`, not `None`"
            ));
        }
        Ok(vec![])
    }),
    ("F11", "SECURITY.md's audit sentence", |line| {
        let security = read("SECURITY.md")?;
        require(
            &security,
            "This crate has had no third-party security audit.",
            "SECURITY.md",
        )?;
        require(
            &security,
            "The advisories published so far were found by this project's own reads",
            "SECURITY.md",
        )?;
        require(
            line,
            "https://github.com/Calhooon/bsv-rs/security/advisories",
            "the README's line",
        )?;
        Ok(vec![])
    }),
    ("F12", "the README itself: no performance figure", |_| {
        let readme = readme();
        for (n, line) in readme.lines().enumerate() {
            if let Some(unit) = performance_unit(&prose(line)) {
                return Err(format!(
                    "README.md:{}: a performance figure (`{unit}`): {line}",
                    n + 1
                ));
            }
        }
        Ok(vec![])
    }),
    (
        "F13",
        "release.yml's release page and CHANGELOG.md's migrations",
        |_| {
            require(
                &read(".github/workflows/release.yml")?,
                "gh release create",
                "release.yml",
            )?;
            require(&read("CHANGELOG.md")?, "Migration", "CHANGELOG.md")?;
            Ok(vec![])
        },
    ),
    ("F14", "docs/ARCHITECTURE.md", |_| {
        require(
            &read("docs/ARCHITECTURE.md")?,
            "## ",
            "docs/ARCHITECTURE.md",
        )?;
        Ok(vec![])
    }),
];

#[test]
fn no_version_is_named_before_the_examples() {
    let readme = readme();
    let text = before(&readme, EXAMPLES_HEADING);
    let mut found = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let chars: Vec<char> = line.chars().collect();
        let literal = (0..chars.len()).any(|i| {
            if i > 0 && chars[i - 1].is_ascii_digit() {
                return false;
            }
            let mut j = i;
            let mut parts = 0;
            loop {
                let start = j;
                while j < chars.len() && chars[j].is_ascii_digit() {
                    j += 1;
                }
                if j == start {
                    return false;
                }
                parts += 1;
                if parts == 3 {
                    return true;
                }
                // a two-part version (`0.8`, `"0.8"`, `bsv-rs@0.8`) goes stale at the next
                // minor as a three-part one does at the next patch (the reads of 2026-11-11)
                if chars.get(j) != Some(&'.') || !chars.get(j + 1).is_some_and(char::is_ascii_digit)
                {
                    return parts == 2;
                }
                j += 1;
            }
        });
        let pin = line.contains("\"=")
            || line.contains("@=")
            || line.contains("= \"=")
            || line.contains("bsv-rs@")
            || line.contains("bsv-rs = \"");
        let requirement = line.contains("version = \"");
        if literal || pin || requirement {
            found.push(format!("README.md:{}: {line}", n + 1));
        }
    }
    assert!(
        found.is_empty(),
        "the README names a version before `{EXAMPLES_HEADING}` (it ships frozen in every published crate; D1):\n{}",
        found.join("\n")
    );
}

#[test]
fn the_install_line_is_cargo_add_without_a_version() {
    let readme = readme();
    let at = readme
        .find(&format!("\n{INSTALL_HEADING}\n"))
        .expect("README.md has no `## Quick start`");
    let section = &readme[at + INSTALL_HEADING.len() + 2..];
    let fence = section
        .find("```")
        .expect("`## Quick start` has no code block");
    let block = &section[fence + 3..];
    let (lang, body) = block.split_once('\n').unwrap();
    let body = &body[..body.find("```").expect("unclosed code block")];
    assert_eq!(
        (lang.trim(), body.trim_end()),
        ("sh", INSTALL),
        "the install block must be exactly ```sh\\n{INSTALL}\\n``` (D1)"
    );
}

#[test]
fn the_first_screen_fits_its_bound() {
    let readme = readme();
    let lines = first_screen(&readme).lines().count();
    assert!(
        lines <= FIRST_SCREEN_LINES,
        "the first screen is {lines} lines before `{FIRST_SCREEN_END}`; at most {FIRST_SCREEN_LINES}"
    );
}

/// The page's budgets, so it cannot grow back: the first screen opens with the title, the
/// positioning line and the reasons and ends with the quick start, whose Rust block starts inside
/// the first screen's line bound; its prose stays under a word bound; there are at most six
/// reasons, each under its own word bound; and the whole page stays under a line bound.
fn page_budget_refusals(readme: &str) -> Vec<String> {
    let mut failures = Vec::new();
    let lines: Vec<&str> = readme.lines().collect();
    if lines.len() > PAGE_LINES {
        failures.push(format!(
            "the page is {} lines; at most {PAGE_LINES}",
            lines.len()
        ));
    }
    let heading_at = |heading: &str| lines.iter().position(|l| l.trim_end() == heading);
    let (Some(reasons), Some(install), Some(end)) = (
        heading_at(REASONS_HEADING),
        heading_at(INSTALL_HEADING),
        heading_at(FIRST_SCREEN_END),
    ) else {
        failures.push(format!(
            "the page lacks `{REASONS_HEADING}`, `{INSTALL_HEADING}` or `{FIRST_SCREEN_END}`"
        ));
        return failures;
    };
    if !(reasons < install && install < end) {
        failures.push(format!(
            "the first screen's headings are out of order: `{REASONS_HEADING}`, `{INSTALL_HEADING}`, then `{FIRST_SCREEN_END}`"
        ));
    }
    match lines.iter().position(|l| l.trim_start() == "```rust") {
        Some(at) if at < FIRST_SCREEN_LINES && at > install && at < end => {}
        Some(at) => failures.push(format!(
            "the page's first Rust block starts at line {}; it is the quick start's, inside the first {FIRST_SCREEN_LINES} lines",
            at + 1
        )),
        None => failures.push("the page has no Rust block".into()),
    }
    let screen = first_screen(readme);
    let words: usize = prose_lines(screen)
        .iter()
        .map(|(_, l)| reader_words(l))
        .sum();
    if words > FIRST_SCREEN_WORDS {
        failures.push(format!(
            "the first screen's prose is {words} words; at most {FIRST_SCREEN_WORDS}"
        ));
    }
    let bullets: Vec<&str> = lines[reasons + 1..install]
        .iter()
        .copied()
        .filter(|l| l.starts_with("- "))
        .collect();
    if bullets.len() > REASONS {
        failures.push(format!(
            "`{REASONS_HEADING}` holds {} reasons; at most {REASONS}",
            bullets.len()
        ));
    }
    for bullet in bullets {
        let n = reader_words(bullet);
        if n > REASON_WORDS {
            failures.push(format!(
                "a reason of {n} words; at most {REASON_WORDS}: {bullet}"
            ));
        }
    }
    failures
}

#[test]
fn the_page_keeps_its_budgets() {
    let failures = page_budget_refusals(&readme());
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// The budgets refuse a page that grows back: each plant is the tree's page with one budget
/// broken and every other kept (a reason's line replaced rather than one added, the Rust block
/// pushed down by blank lines, which carry no words), and it is refused in that budget's words
/// alone, so a plant cannot pass on another budget's refusal.
#[test]
fn a_page_past_its_budgets_is_refused() {
    let readme = readme();
    let last_reason = readme
        .lines()
        .find(|l| l.starts_with("- ") && l.contains("<!-- F7 -->"))
        .expect("README.md has no F7 reason");
    let long_reason = format!("- **A reason.** {}", "word ".repeat(REASON_WORDS + 1));
    let plants: Vec<(&str, String, &str)> = vec![
        (
            "a reason past its words",
            readme.replacen(last_reason, &long_reason, 1),
            "a reason of",
        ),
        (
            "a seventh reason",
            readme.replacen(last_reason, "- **Six.** f\n- **Seven.** g", 1),
            "reasons; at most",
        ),
        (
            "the first Rust block pushed down",
            readme.replacen(
                "\n## Quick start\n",
                &format!("\n{}## Quick start\n", "\n".repeat(FIRST_SCREEN_LINES)),
                1,
            ),
            "first Rust block starts at line",
        ),
        (
            "the first screen's prose past its words",
            readme.replacen(
                &format!("\n{FIRST_SCREEN_END}\n"),
                &format!(
                    "\n{}\n\n{FIRST_SCREEN_END}\n",
                    "word ".repeat(FIRST_SCREEN_WORDS)
                ),
                1,
            ),
            "first screen's prose is",
        ),
        (
            "the page past its lines",
            format!("{readme}{}", "a\n".repeat(PAGE_LINES)),
            "the page is",
        ),
    ];
    for (what, planted, words) in plants {
        assert_ne!(planted, readme, "{what}: the plant changed nothing");
        let refusals = page_budget_refusals(&planted);
        assert!(!refusals.is_empty(), "{what}: the budgets let it through");
        for refusal in &refusals {
            assert!(
                refusal.contains(words),
                "{what}: refused by another budget, so its own check is not shown: {refusal}"
            );
        }
    }
}

#[test]
fn every_marked_sentence_is_worked_out_again_from_its_producer() {
    let readme = readme();
    let mut seen = BTreeSet::new();
    let mut failures = Vec::new();
    let screen = first_screen(&readme).lines().count();
    for (n, line) in readme.lines().enumerate() {
        let all = markers(line);
        if all.len() > 1 {
            failures.push(format!(
                "README.md:{}: the line carries {} markers ({}); a sentence carries one",
                n + 1,
                all.len(),
                all.join(", ")
            ));
        }
        let Some(id) = all.into_iter().next() else {
            continue;
        };
        if !seen.insert(id.clone()) {
            failures.push(format!("README.md:{}: marker {id} twice", n + 1));
            continue;
        }
        if FIRST_SCREEN_MARKERS.contains(&id.as_str()) && n >= screen {
            failures.push(format!(
                "README.md:{}: marker {id} stands below the first screen; it is one of the reasons the first screen gives",
                n + 1
            ));
        }
        let Some((_, source, produce)) = PRODUCERS.iter().find(|(p, _, _)| *p == id) else {
            failures.push(format!(
                "README.md:{}: marker {id} has no producer in tests/front_page.rs (D3: a figure or claim stands only where this test works it out again)",
                n + 1
            ));
            continue;
        };
        match produce(line) {
            Err(why) => failures.push(format!(
                "README.md:{}: {id} ({source}): {why}; a claim whose producer this line lacks is absent from this line's README",
                n + 1
            )),
            Ok(mut want) => {
                let mut said = figures(&prose(line));
                said.sort_unstable();
                want.sort_unstable();
                if said != want {
                    failures.push(format!(
                        "README.md:{}: {id} says {said:?}; the tree says {want:?} ({source})",
                        n + 1
                    ));
                }
            }
        }
    }
    // a dropped marker is seen (#883's third fold): the loop above runs a producer only for the
    // markers it finds, so every producer's marker must be there, or its sentence goes unchecked
    for (id, source, _) in PRODUCERS {
        if !seen.contains(*id) {
            failures.push(format!(
                "marker {id} ({source}) is absent from the README: every producer's marker stands there once, or its sentence is checked by nothing (a sentence a line cannot back leaves with its producer)"
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// F2's figures are derived from the column, and a column whose counts do not add up states no
/// figure: the tree's column gives the agreed, the entries and the undecided counts, and each
/// plant (the two words' agreed counts apart in one corpus, the agreed and the undecided short
/// of the entries) is refused in its own words.
#[test]
fn a_sibling_column_whose_counts_do_not_add_up_is_refused() {
    let text = read("tests/sibling/column.json").unwrap();
    let (agreed, entries, undecided) = sibling_counts(&text).unwrap();
    assert_eq!(agreed + undecided, entries, "the tree's column");
    let column: serde_json::Value = serde_json::from_str(&text).unwrap();
    let name = column["corpora"]
        .as_object()
        .unwrap()
        .keys()
        .next()
        .unwrap()
        .clone();
    let plant = |key: &str, by: i64| {
        let mut planted = column.clone();
        let cell = &mut planted["corpora"][&name][key];
        *cell = serde_json::json!(cell.as_i64().unwrap() + by);
        planted.to_string()
    };
    for (what, planted, words) in [
        (
            "the mempool word's count apart",
            plant("agree_mempool", -1),
            "under the block word",
        ),
        (
            "the undecided count short",
            plant("undecided", 1),
            "do not make the whole",
        ),
    ] {
        match sibling_counts(&planted) {
            Ok(counts) => panic!("{what}: the column is let through with {counts:?}"),
            Err(why) => assert!(why.contains(words), "{what}: refused in other words: {why}"),
        }
    }
    let both = {
        let mut planted: serde_json::Value =
            serde_json::from_str(&plant("agree_block", -1)).unwrap();
        let cell = &mut planted["corpora"][&name]["agree_mempool"];
        *cell = serde_json::json!(cell.as_i64().unwrap() - 1);
        planted.to_string()
    };
    match sibling_counts(&both) {
        Ok(counts) => panic!("both agreed counts short: let through with {counts:?}"),
        Err(why) => assert!(why.contains("do not make the whole"), "both short: {why}"),
    }
}

/// The refusals of the F2 and F3 producers, each on a plant of the tree's line: a reason that
/// claims every entry, swaps two figures, states a figure the column does not give or drops a
/// node word (F2), and one that says panics are denied or leaves the lints unnamed (F3). Each
/// plant is refused for its own reason, in that reason's words.
#[test]
fn a_reason_that_claims_more_than_its_producer_holds_is_refused() {
    let readme = readme();
    let line = |id: &str| {
        readme
            .lines()
            .find(|l| markers(l).first().map(String::as_str) == Some(id))
            .unwrap()
            .to_string()
    };
    let produce = |id: &str| PRODUCERS.iter().find(|(p, _, _)| *p == id).unwrap().2;
    let (f2, f3) = (line("F2"), line("F3"));
    let [agreed, entries, undecided] = sibling_before_every_tag().unwrap()[..] else {
        panic!("the column gives three counts");
    };
    let (agreed, entries, undecided) =
        (thousands(agreed), thousands(entries), thousands(undecided));
    let swapped = format!("agree on {entries} of {agreed} entries");
    let off = format!(
        "the other {} are",
        thousands(undecided.replace(',', "").parse::<u64>().unwrap() + 1)
    );
    let plants = [
        (
            "F2",
            "a sentence that claims every entry",
            f2.replace(
                &format!("agree on {agreed} of"),
                &format!("agree on every entry, {agreed} of"),
            ),
            "says `every entry`",
        ),
        (
            "F2",
            "the agreed and the entries counts swapped",
            f2.replace(&format!("agree on {agreed} of {entries} entries"), &swapped),
            "the agreed and the entries counts",
        ),
        (
            "F2",
            "an undecided count the column does not give",
            f2.replace(&format!("the other {undecided} are"), &off),
            "the undecided count",
        ),
        (
            "F2",
            "the mempool word dropped",
            f2.replace("`ScriptFlags::standard`", "the mempool word"),
            "does not name `ScriptFlags::standard`",
        ),
        (
            "F3",
            "panics denied",
            f3.replace("three panic lints denied", "panics denied"),
            "says `panics denied`",
        ),
        (
            "F3",
            "the lints left unnamed",
            f3.replace(
                "the Clippy lints `unwrap_used`, `expect_used` and `panic` to deny",
                "its panic lints to deny",
            ),
            "does not name the lint `unwrap_used`",
        ),
    ];
    for (id, what, planted, words) in plants {
        let tree = if id == "F2" { &f2 } else { &f3 };
        assert_ne!(&planted, tree, "{id}, {what}: the plant changed nothing");
        match produce(id)(&planted) {
            Ok(f) => panic!("{id}, {what}: the plant is let through with {f:?}"),
            Err(why) => assert!(
                why.contains(words),
                "{id}, {what}: refused in other words: {why}"
            ),
        }
    }
}

/// A publish job of `release.yml` with `steps` in place of its steps, for the token check's
/// plants below.
fn release_with(steps: &str) -> String {
    format!(
        "name: release\non:\n  push:\njobs:\n  publish:\n    runs-on: ubuntu-latest\n    steps:\n{steps}"
    )
}

/// The OIDC token line alone.
const TOKEN: &str = "CARGO_REGISTRY_TOKEN: ${{ steps.auth.outputs.token }}";

/// The token line, at the depth of a step's `env:` under a `- name:` step.
const TOKEN_ENV: &str =
    "        env:\n          CARGO_REGISTRY_TOKEN: ${{ steps.auth.outputs.token }}\n";

#[test]
fn the_token_line_is_read_in_the_publish_step_alone_and_an_unread_layout_is_refused() {
    let publish = "      - name: Publish\n        run: cargo publish\n";
    let accepted = [
        ("in the publish step", format!("{publish}{TOKEN_ENV}")),
        (
            "name: after run:",
            format!("      - run: cargo publish\n        name: Publish\n{TOKEN_ENV}"),
        ),
        (
            "a bare `-` opening the publish step",
            format!("      -\n        name: Publish\n        run: cargo publish\n{TOKEN_ENV}"),
        ),
        (
            "a literal block",
            format!("      - name: Publish\n        run: |\n          set -e\n          cargo publish\n{TOKEN_ENV}"),
        ),
        (
            "a folded block split over two lines",
            format!("      - name: Publish\n        run: >-\n          cargo\n          publish\n{TOKEN_ENV}"),
        ),
        (
            "an indentation indicator",
            format!("      - name: Publish\n        run: |2\n            cargo publish\n{TOKEN_ENV}"),
        ),
        (
            "a quoted run",
            format!("      - name: Publish\n        run: 'cargo publish'\n{TOKEN_ENV}"),
        ),
    ];
    for (layout, steps) in accepted {
        assert_eq!(
            stored_token("release.yml", &release_with(&steps)),
            None,
            "{layout}: the token line in the step that runs `cargo publish` is accepted"
        );
    }
    let refused = [
        (
            "a bare `-` step after the publish step",
            format!("{publish}      -\n        name: Other\n        run: echo hi\n{TOKEN_ENV}"),
            "release.yml sets or reads a registry token",
        ),
        (
            "a step named for `cargo publish` that packages",
            format!("      - name: Check cargo publish would work\n        run: cargo package\n{TOKEN_ENV}"),
            "release.yml sets or reads a registry token",
        ),
        (
            "`cargo publish` in a `with:` value",
            format!("      - uses: x/y@v1\n        with:\n          run: cargo publish\n{TOKEN_ENV}"),
            "release.yml sets or reads a registry token",
        ),
        (
            "a dry run",
            format!("      - name: Dry\n        run: cargo publish --dry-run\n{TOKEN_ENV}"),
            "release.yml sets or reads a registry token",
        ),
        (
            "flow-style steps",
            "      [ { run: cargo publish } ]\n".to_string(),
            "release.yml:8: a quoted scalar or a flow collection that is no key's value and no list item",
        ),
        (
            "an anchored run",
            format!("      - name: Publish\n        run: &r cargo publish\n{TOKEN_ENV}      - run: *r\n"),
            "release.yml:9: an anchor, an alias or a tag",
        ),
        (
            "a tab in the indentation",
            format!("      - name: Publish\n\t        run: cargo publish\n{TOKEN_ENV}"),
            "release.yml:9: a tab in the indentation",
        ),
        (
            "a merge key",
            format!("      - <<: {{ run: cargo publish }}\n{TOKEN_ENV}"),
            "release.yml:8: a merge key",
        ),
        (
            "a line between the key and the items",
            "        - name: Publish\n          run: cargo publish\n       x: 1\n".to_string(),
            "release.yml:10: a line whose indentation is no open level's",
        ),
        (
            "two runs in one step",
            format!("{publish}        run: echo\n"),
            "release.yml:10: a key written twice in one mapping",
        ),
        // #883's fifth fold: the narrow read of the fourth found four layouts where the token
        // line read as the publish step's and YAML puts it in a step that does not publish
        // (Psych 5.3.1): lines that look like a publish step inside a double-quoted (19b) or
        // single-quoted (20) value of several lines, or a `name:` of several lines (23), and a
        // `steps:` key inside a `with:` (10).
        (
            "a double-quoted value of several lines hiding a publish step (19b)",
            format!("      - name: Other\n        uses: x/y@v1\n        env:\n          X: \"\n      - run: cargo publish\n        env:\n        \"\n          {TOKEN}\n"),
            "release.yml:11: a quoted scalar that does not close on its line",
        ),
        (
            "a single-quoted value of several lines hiding a publish step (20)",
            format!("      - name: Other\n        env:\n          X: '\n      - run: cargo publish\n        env:\n        '\n          {TOKEN}\n"),
            "release.yml:10: a quoted scalar that does not close on its line",
        ),
        (
            "a quoted `name:` of several lines hiding a publish step (23)",
            format!("      - name: \"Other\n      - run: cargo publish\n        x\"\n{TOKEN_ENV}"),
            "release.yml:8: a quoted scalar that does not close on its line",
        ),
        (
            "a `steps:` key inside a `with:` (10)",
            format!("      - name: Other\n        uses: x/y@v1\n        with:\n          steps:\n            - run: cargo publish\n              env:\n                {TOKEN}\n"),
            "release.yml:11: a `steps:` key that is not a job's",
        ),
    ];
    for (layout, steps, expected) in refused {
        let why = stored_token("release.yml", &release_with(&steps));
        assert!(
            why.as_deref().is_some_and(|w| w.starts_with(expected)),
            "{layout}: expected a refusal beginning `{expected}`, got {why:?}"
        );
    }
    // #883's sixth fold: the narrow read of the fifth found the reader splitting on `\n` alone
    // where a YAML parser (Psych 5.3.1) also breaks a line at a lone `\r` (YAML 1.2), U+0085,
    // U+2028 and U+2029: a comment line holding a lone `\r` inserted after the tree's own
    // `run: cargo publish` opens, for the parser, a step `Other` holding the publish step's
    // `env:` and the token, and the reader of `c6c09e81` accepted it; so it did the three
    // Unicode breaks on the `run:` line's comment. Each is refused now by its code point.
    let tree = read(".github/workflows/release.yml").unwrap();
    let publish_at = tree
        .lines()
        .position(|l| l == "        run: cargo publish --locked")
        .expect("release.yml's publish step");
    let mut planted: Vec<&str> = tree.lines().collect();
    planted.insert(publish_at + 1, "        # the publish\r      - name: Other");
    let planted = planted.join("\n") + "\n";
    assert_eq!(
        stored_token("release.yml", &planted),
        Some(format!(
            "release.yml:{}: the character U+000D, which this reader does not read",
            publish_at + 2
        )),
        "a lone CR in a comment of the tree's release.yml"
    );
    for (c, code) in [
        ('\u{85}', "U+0085"),
        ('\u{2028}', "U+2028"),
        ('\u{2029}', "U+2029"),
    ] {
        let steps = format!(
            "      - name: Publish\n        run: cargo publish # the publish{c}      - name: Other\n{TOKEN_ENV}"
        );
        assert_eq!(
            stored_token("release.yml", &release_with(&steps)),
            Some(format!(
                "release.yml:9: the character {code}, which this reader does not read"
            )),
            "{code} in a comment of the publish step's `run:` line"
        );
    }
    // A byte-order mark before a layout whose token YAML reads in the publish step: `c6c09e81`
    // accepted it, rightly for that layout (no step moves); it is refused as a character this
    // reader does not read, wherever it sits.
    let bom = format!("\u{feff}{}", release_with(&format!("{publish}{TOKEN_ENV}")));
    assert_eq!(
        stored_token("release.yml", &bom).as_deref(),
        Some("release.yml:1: the character U+FEFF, which this reader does not read")
    );
    let flow = release_with("").replace("    steps:\n", "    steps: [ { run: cargo publish } ]\n");
    assert_eq!(
        stored_token("release.yml", &flow).as_deref(),
        Some("release.yml:7: a `steps:` key this reader cannot place: `steps: [ { run: cargo publish } ]`")
    );
}

#[test]
fn the_composite_actions_are_counted() {
    let found = composite_actions();
    assert_eq!(
        found.len(),
        COMPOSITE_ACTIONS,
        "the tree holds {} composite actions ({found:?}); F7 reads each for `cargo publish` and a registry token: move `COMPOSITE_ACTIONS` with them",
        found.len()
    );
}

#[test]
fn every_figure_on_the_first_screen_carries_a_marker() {
    let readme = readme();
    let unmarked: Vec<String> = prose_lines(first_screen(&readme))
        .into_iter()
        .filter(|(_, l)| marker(l).is_none() && !figures(&prose(l)).is_empty())
        .map(|(n, l)| format!("README.md:{n}: {l}"))
        .collect();
    assert!(
        unmarked.is_empty(),
        "a figure on the first screen with no marker (D3):\n{}",
        unmarked.join("\n")
    );
}

/// GitHub's anchor of a heading: lower case, letters, digits, `-` and `_` kept, spaces to `-`.
fn slug(heading: &str) -> String {
    heading
        .trim()
        .to_lowercase()
        .chars()
        .filter_map(|c| match c {
            ' ' => Some('-'),
            c if c.is_alphanumeric() || c == '-' || c == '_' => Some(c),
            _ => None,
        })
        .collect()
}

#[test]
fn every_relative_link_of_the_first_screen_resolves() {
    let readme = readme();
    let mut failures = Vec::new();
    for (n, line) in first_screen(&readme).lines().enumerate() {
        for piece in line.split("](").skip(1) {
            let target = &piece[..piece.find(')').unwrap_or(piece.len())];
            if target.starts_with("http://") || target.starts_with("https://") {
                continue;
            }
            let (path, anchor) = match target.split_once('#') {
                Some((p, a)) => (p, Some(a)),
                None => (target, None),
            };
            let file = root().join(if path.is_empty() { "README.md" } else { path });
            if !file.exists() {
                failures.push(format!(
                    "README.md:{}: `{target}` is not in the tree",
                    n + 1
                ));
                continue;
            }
            if let Some(anchor) = anchor {
                let text = fs::read_to_string(&file).unwrap_or_default();
                let found = text
                    .lines()
                    .filter_map(|l| l.strip_prefix('#'))
                    .map(|l| slug(l.trim_start_matches('#')))
                    .any(|s| s == anchor);
                if !found {
                    failures.push(format!(
                        "README.md:{}: `{target}`: no heading of {path} has the anchor `{anchor}`",
                        n + 1
                    ));
                }
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn every_badge_shows_a_status() {
    let readme = readme();
    let mut failures = Vec::new();
    for (n, line) in first_screen(&readme).lines().enumerate() {
        if line.contains("img.shields.io/crates/v/") {
            failures.push(format!(
                "README.md:{}: shields' crates.io version badge shows the newest prerelease, not the stable release",
                n + 1
            ));
        }
        let Some(at) = line.find("/actions/workflows/") else {
            continue;
        };
        let rest = &line[at + "/actions/workflows/".len()..];
        let workflow = &rest[..rest.find('/').unwrap_or(rest.len())];
        let text = read(&format!(".github/workflows/{workflow}")).unwrap_or_default();
        let on_main = text
            .split("\n  push:\n")
            .nth(1)
            .and_then(|p| p.lines().next())
            .is_some_and(|l| l.contains("branches:") && l.contains("main"));
        if !on_main || !rest.contains("branch=main") {
            failures.push(format!(
                "README.md:{}: the badge of {workflow} shows no status: the workflow is not run by a push to `main`, or the badge does not read `main`",
                n + 1
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn the_front_files_exist_and_the_manifest_owns_the_pages() {
    for file in ["README.md", "SECURITY.md", "LICENSE-MIT", "LICENSE-APACHE"] {
        assert!(root().join(file).is_file(), "{file} is not in the tree");
    }
    let manifest = read("Cargo.toml").unwrap();
    let package = manifest.split("\n[").next().unwrap();
    for field in [
        "documentation = \"https://docs.rs/bsv-rs\"",
        "readme = \"README.md\"",
        "license = \"MIT OR Apache-2.0\"",
    ] {
        assert!(
            package.lines().any(|l| l.trim() == field),
            "Cargo.toml's [package] lacks `{field}`: the manifest owns the crates.io and docs.rs pages"
        );
    }
}

/// The `about` rule of `.github/scripts/front_pages.py check` compares the repository's About
/// fields with the newest stable tag's manifest, its `documentation` (else its `homepage`), in
/// the last job of that tag's own run (#1026: the run of `v0.9.0-beta.13` ended red there on the
/// homepage of 0.8.17's manifest). So the link the rule reads (the `documentation`, else the
/// `homepage`, as the rule reads them) is the documentation, and the release steps set an About
/// field before the tag that ships it is pushed, never in the sitting after it.
#[test]
fn the_about_fields_are_set_before_the_tag_that_ships_them_1026() {
    let manifest = read("Cargo.toml").unwrap();
    let package = manifest.split("\n[").next().unwrap();
    let field = |name: &str| {
        package.lines().find_map(|l| {
            let (key, value) = l.split_once('=')?;
            (key.trim() == name).then(|| value.trim().trim_matches('"').to_string())
        })
    };
    assert_eq!(
        field("documentation").or_else(|| field("homepage")).as_deref(),
        Some("https://docs.rs/bsv-rs"),
        "the link the About rule reads in Cargo.toml (`documentation`, else `homepage`) is not the documentation"
    );
    let releasing = read("RELEASING.md").unwrap();
    require(
        &releasing,
        "set by hand BEFORE the tag that ships a new manifest description or `documentation` is pushed",
        "RELEASING.md",
    )
    .unwrap();
}

/// The advisories published through 2026-11-13, in the order of publication (#849): the GHSA id,
/// the stable patch its record names, and the ids under which the public RustSec database lists
/// it (none: it lists it under no id), as `crates/bsv-rs/` of `rustsec/advisory-db` read at
/// `4ef2df8e` on 2026-11-14 (the read is in `docs/lanes/fix-849-security-page.md`). The table of
/// `SECURITY.md` is these rows and no other: it is closed, so a row added, dropped or changed
/// fails here and is a decision, never an edit in passing.
const ADVISORIES_849: &[(&str, &str, &[&str])] = &[
    (
        "GHSA-j8hr-pjhm-6h27",
        "0.8.5",
        &["RUSTSEC-2026-0498", "RUSTSEC-2026-0500"],
    ),
    ("GHSA-9c8r-76f3-m426", "0.8.6", &["RUSTSEC-2026-0499"]),
    ("GHSA-84xq-3662-pvx5", "0.8.6", &["RUSTSEC-2026-0497"]),
    ("GHSA-cwxv-4866-5gq2", "0.8.7", &["RUSTSEC-2026-0501"]),
    ("GHSA-gg5p-wgff-v3hr", "0.8.8", &[]),
    ("GHSA-mj2m-jxgv-r446", "0.8.9", &["RUSTSEC-2026-0529"]),
];

/// What the security page says of where an advisory is published, each with what a reader of
/// `cargo audit` or `cargo deny` loses if the sentence goes (#849).
const SECURITY_PAGE_SAYS_849: &[(&str, &str)] = &[
    (
        "the one place where every advisory of this crate is published",
        "the Security tab is the record",
    ),
    (
        "This project files no advisory of this crate with the RustSec advisory database any more (a decision of the project's owner, 2026-11-13)",
        "no advisory is filed with the RustSec database",
    ),
    (
        "neither tool reports an advisory of this crate published after 2026-11-13",
        "`cargo audit` and `cargo deny` report no later advisory",
    ),
    (
        "a clean `cargo audit` or `cargo deny check advisories` says nothing about one",
        "a clean run is no evidence",
    ),
    (
        "The table is closed: it gains no row",
        "the table holds the advisories published through 2026-11-13 alone",
    ),
    (
        "Dependabot reads the GitHub Advisory Database (`github.com/advisories`), which is not this repository's Security tab",
        "Dependabot does not read the Security tab",
    ),
    (
        "A CVE was requested from GitHub for each of the six advisories of the table, at its publication",
        "a CVE was requested for each of the six advisories",
    ),
    (
        "GitHub's record showed no CVE id for any of the six on 2026-11-15",
        "none of the six had a CVE id on the day the record was read",
    ),
    (
        "The CVE id of an advisory published after 2026-11-13, if it has one, is in the advisory on the Security tab",
        "a later advisory's CVE id is read from the advisory",
    ),
    (
        "This page states no rule about requesting one",
        "the page claims no rule about a CVE request",
    ),
    (
        "No file is sent to the RustSec advisory database (\"Published advisories\", below; \"CVE ids\" there says what is true of a CVE id)",
        "the steps after a report name no RustSec file and point at the page's part on CVE ids",
    ),
    (
        "### CVE ids",
        "the part on CVE ids that the steps after a report point at is there",
    ),
    (
        "### How to hear of an advisory",
        "the reader is told what to read in the tools' place",
    ),
    // #1026, the reads of 2026-11-16: the page as nineteen advisories were published, one of
    // them with no patched version.
    (
        "Read again on 2026-11-16, it listed none of the nineteen advisories this repository had published by then, thirteen of them published after 2026-11-13",
        "the GitHub Advisory Database listed none of the nineteen advisories on 2026-11-16",
    ),
    (
        "a Dependabot alert is not how to hear of an advisory of this crate",
        "no Dependabot alert tells of an advisory",
    ),
    (
        "An advisory may be published with no patched version: GHSA-82g9-h6jw-r99f named none on either line on 2026-11-16, and its text says what a caller does instead",
        "an advisory may be published without a patch, and which one was",
    ),
    (
        "(where the advisory names no patched version, as GHSA-82g9-h6jw-r99f, by the advisory alone, until a version is patched)",
        "an unpatched defect is answered by its advisory alone",
    ),
    (
        "`gh api --paginate 'repos/Calhooon/bsv-rs/security-advisories?per_page=100' --jq '.[] | select(.state == \"published\")",
        "the listing command reads every page of the list",
    ),
    (
        "a new release is then no sign that the version you run is patched, and the advisory says what a caller does instead",
        "a release does not mean a patch where the advisory names none",
    ),
];

/// What the page said until #849 and may not say again: each a claim that an advisory of this
/// crate is filed with the RustSec database or reaches `cargo audit` or `cargo deny`, or the
/// page's older words that every advisory is published with a CVE requested (what is true of a
/// CVE since the fold of 2026-11-15 is `SECURITY_PAGE_SAYS_849`'s and `CVE_REQUESTED_849`'s).
const STALE_ADVISORY_CLAIMS_849: &[&str] = &[
    "CVE requested",
    "and in the RustSec advisory database",
    "is also filed with",
    "through `cargo audit` and `cargo deny`",
    "once its maintainers merge the file",
    "This page keeps no table",
];

/// What the page said of a CVE from #849's lane until its fold of 2026-11-15 and may not say
/// again. That no CVE is requested, or one only where the page names the advisory: nobody made
/// that rule (the decision of 2026-11-13 is about the RustSec advisory database alone), and a CVE
/// was requested from GitHub for each of the six advisories. That no advisory of this crate has a
/// CVE id: read so on 2026-11-14, but written in the present tense of advisories for each of which
/// a CVE was requested, so the page gives the dated reading of the six in its place.
/// Each is refused by its literal, case-sensitive text alone (the bound the cold read of the
/// fold found, 2026-11-15): the same rule in another spelling or case (`No CVE is requested`,
/// `This project requests no CVE`) passes, and is a reviewer's matter.
const FORMER_CVE_CLAIMS_849: &[&str] = &[
    "no CVE is requested",
    "only where this page names the advisory and says so",
    "No advisory of this crate has a CVE id",
];

/// The day each of the six advisories was published and a CVE requested from GitHub for it, in
/// the table's order (#849, the fold of 2026-11-15): the day, in UTC, of each published
/// advisory's `published_at` as GitHub's API gave it on 2026-11-15, which is also the day of the
/// comment on #849 that records its release and says a CVE is requested for it (the reads are in
/// `docs/lanes/fix-849-security-page.md`, "The fold of 2026-11-15"). The page's sentence names
/// each advisory with its day; an id or a day that moves fails, as a row of the table does.
const CVE_REQUESTED_849: &[(&str, &str)] = &[
    ("GHSA-j8hr-pjhm-6h27", "2026-11-10"),
    ("GHSA-9c8r-76f3-m426", "2026-11-11"),
    ("GHSA-84xq-3662-pvx5", "2026-11-11"),
    ("GHSA-cwxv-4866-5gq2", "2026-11-12"),
    ("GHSA-gg5p-wgff-v3hr", "2026-11-12"),
    ("GHSA-mj2m-jxgv-r446", "2026-11-13"),
];

/// The six requests as the page lists them: `<id> on <day>` for each row of `CVE_REQUESTED_849`,
/// joined by commas and a last `and`.
fn cve_requests_listed() -> String {
    let named: Vec<String> = CVE_REQUESTED_849
        .iter()
        .map(|(id, day)| format!("{id} on {day}"))
        .collect();
    match named.split_last() {
        Some((last, rest)) => format!("{} and {last}", rest.join(", ")),
        None => String::new(),
    }
}

/// A row of the page's table as read: the GHSA id, the patch, the RustSec ids.
type AdvisoryRow = (String, String, Vec<String>);

/// A row of the page's table: `| [<id>](<the id's page>) | <patch> | <yes: ids, or no> |`.
fn advisory_row(line: &str) -> Result<AdvisoryRow, String> {
    let cells: Vec<&str> = line.trim().trim_matches('|').split('|').collect();
    let [advisory, patch, rustsec] = cells.as_slice() else {
        return Err(format!("a row of {} cells, not three: {line}", cells.len()));
    };
    let advisory = advisory.trim();
    let id = advisory
        .strip_prefix('[')
        .and_then(|rest| rest.split_once("]("))
        .ok_or_else(|| format!("a row whose advisory is no link: {line}"))?;
    let page = format!(
        "https://github.com/Calhooon/bsv-rs/security/advisories/{})",
        id.0
    );
    if id.1 != page {
        return Err(format!(
            "the row of {} links `{}`, not its own page",
            id.0,
            id.1.trim_end_matches(')')
        ));
    }
    let rustsec = rustsec.trim();
    let ids: Vec<String> = if rustsec == "no" {
        Vec::new()
    } else if let Some(list) = rustsec.strip_prefix("yes: ") {
        list.split(", ").map(str::to_string).collect()
    } else {
        let answers = "neither `no` nor `yes: <ids>`";
        return Err(format!("the row of {} says `{rustsec}`, {answers}", id.0));
    };
    let is_rustsec_id = |i: &str| {
        i.strip_prefix("RUSTSEC-")
            .is_some_and(|n| n.len() == 9 && n.chars().all(|c| c.is_ascii_digit() || c == '-'))
    };
    if let Some(bad) = ids.iter().find(|i| !is_rustsec_id(i)) {
        return Err(format!("the row of {} names `{bad}`, no RustSec id", id.0));
    }
    Ok((id.0.to_string(), patch.trim().to_string(), ids))
}

/// Every refusal of a security page's text (#849): a sentence of `SECURITY_PAGE_SAYS_849` it
/// lacks, a claim of `STALE_ADVISORY_CLAIMS_849` or of `FORMER_CVE_CLAIMS_849` it makes, a list of
/// the six CVE requests that is not `CVE_REQUESTED_849`, a table that is not `ADVISORIES_849`.
fn security_page_refusals(page: &str) -> Vec<String> {
    let mut refusals = Vec::new();
    for (sentence, why) in SECURITY_PAGE_SAYS_849 {
        if !page.contains(sentence) {
            refusals.push(format!(
                "SECURITY.md no longer says that {why}: it lacks `{sentence}` (#849)"
            ));
        }
    }
    for claim in STALE_ADVISORY_CLAIMS_849 {
        if let Some((n, line)) = page.lines().enumerate().find(|(_, l)| l.contains(claim)) {
            refusals.push(format!(
                "SECURITY.md:{}: `{claim}` is wording the page carried until #849 and does not carry since: {line}",
                n + 1
            ));
        }
    }
    for claim in FORMER_CVE_CLAIMS_849 {
        if let Some((n, line)) = page.lines().enumerate().find(|(_, l)| l.contains(claim)) {
            refusals.push(format!(
                "SECURITY.md:{}: `{claim}` is a sentence on a CVE that the fold of 2026-11-15 removed (a CVE was requested for each of the six advisories, and nobody made a rule about a later request; #849): {line}",
                n + 1
            ));
        }
    }
    let requests = cve_requests_listed();
    if !page.contains(&requests) {
        refusals.push(format!(
            "SECURITY.md does not give each of the six advisories the day a CVE was requested for it (#849, the fold of 2026-11-15): it lacks `{requests}`"
        ));
    }
    let mut rows = Vec::new();
    for line in page.lines().filter(|l| l.starts_with("| [GHSA-")) {
        match advisory_row(line) {
            Ok(row) => rows.push(row),
            Err(e) => refusals.push(format!("SECURITY.md: {e} (#849)")),
        }
    }
    let pinned: Vec<AdvisoryRow> = ADVISORIES_849
        .iter()
        .map(|(id, patch, ids)| {
            let ids = ids.iter().map(|i| i.to_string()).collect();
            (id.to_string(), patch.to_string(), ids)
        })
        .collect();
    if rows != pinned {
        let named = |rows: &[AdvisoryRow]| {
            rows.iter()
                .map(|(id, patch, ids)| format!("{id} {patch} [{}]", ids.join(", ")))
                .collect::<Vec<_>>()
                .join("; ")
        };
        let (reads, pins) = (named(&rows), named(&pinned));
        refusals.push(format!(
            "SECURITY.md's table is not the closed one (#849): it reads {reads}, pinned {pins}"
        ));
    }
    refusals
}

/// #849: the security page says where an advisory of this crate is published and that none is
/// filed with the RustSec database since 2026-11-13, so that a reader who relies on `cargo audit`
/// or `cargo deny` is told they report no later advisory. Until #849 it said every advisory is
/// published "on GitHub (with a CVE requested) and in the RustSec advisory database" and reaches
/// users "through `cargo audit` and `cargo deny`". The fold of 2026-11-15: the page says what is
/// true of CVE ids (a CVE was requested from GitHub for each of the six advisories at its
/// publication, each named with its day; none had a CVE id on 2026-11-15; a later advisory's is
/// in the advisory) and claims no rule about requesting one, where the lane's page said that a
/// CVE is requested only where the page names the advisory.
#[test]
fn the_security_page_says_where_advisories_are_published_and_that_none_is_filed_to_rustsec_849() {
    let page = read("SECURITY.md").unwrap();
    let refusals = security_page_refusals(&page);
    assert!(refusals.is_empty(), "{}", refusals.join("\n"));

    // Each sentence is held: the page without it is refused by that sentence's name.
    for (sentence, why) in SECURITY_PAGE_SAYS_849 {
        let planted = page.replace(sentence, "");
        assert_ne!(planted, page, "{sentence}");
        let refusals = security_page_refusals(&planted);
        assert!(
            refusals.iter().any(|r| r.contains(why)),
            "{sentence}: {refusals:?}"
        );
    }

    // Each sentence of the page before #849 is refused where it returns.
    for (old, claim) in [
        (
            "3. The patch lands, is tagged and is published to crates.io in one sitting, and the advisory is published then, on GitHub (with a CVE requested) and in the RustSec advisory database: the affected range.",
            "CVE requested",
        ),
        (
            "4. The advisory is what reaches users, through `cargo audit` and `cargo deny`.",
            "through `cargo audit` and `cargo deny`",
        ),
        (
            "Each is also filed with the [RustSec advisory database](https://github.com/rustsec/advisory-db), which `cargo audit` and `cargo deny` read once its maintainers merge the file.",
            "is also filed with",
        ),
        (
            "This page keeps no table of them: a table kept by hand goes stale.",
            "This page keeps no table",
        ),
    ] {
        let planted = format!("{page}\n{old}\n");
        let refusals = security_page_refusals(&planted);
        assert!(
            refusals
                .iter()
                .any(|r| r.contains(&format!("`{claim}` is wording the page carried until #849"))),
            "{old}: {refusals:?}"
        );
    }

    // Each sentence on a CVE that the fold of 2026-11-15 removed is refused where it returns.
    for (old, claim) in [
        (
            "3. The patch lands, is tagged and is published to crates.io in one sitting, and the advisory is published then on this repository's Security tab. No file is sent to the RustSec advisory database and no CVE is requested (\"Published advisories\", below).",
            "no CVE is requested",
        ),
        (
            "A CVE is requested for an advisory only where this page names the advisory and says so, and it names none.",
            "only where this page names the advisory and says so",
        ),
        (
            "No advisory of this crate has a CVE id (GitHub's record on 2026-11-14).",
            "No advisory of this crate has a CVE id",
        ),
    ] {
        let planted = format!("{page}\n{old}\n");
        let refusals = security_page_refusals(&planted);
        assert!(
            refusals.iter().any(|r| r.contains(&format!(
                "`{claim}` is a sentence on a CVE that the fold of 2026-11-15 removed"
            ))),
            "{old}: {refusals:?}"
        );
    }

    // The six requests are the table's six advisories, in its order, each with the day it was
    // published: a day moved, an advisory dropped from the list or two changing places is refused.
    let requested: Vec<&str> = CVE_REQUESTED_849.iter().map(|(id, _)| *id).collect();
    let tabled: Vec<&str> = ADVISORIES_849.iter().map(|(id, _, _)| *id).collect();
    assert_eq!(requested, tabled);
    for (what, planted) in [
        (
            "a day moved",
            page.replace(
                "GHSA-cwxv-4866-5gq2 on 2026-11-12",
                "GHSA-cwxv-4866-5gq2 on 2026-11-13",
            ),
        ),
        (
            "the last day moved",
            page.replace(
                "GHSA-mj2m-jxgv-r446 on 2026-11-13",
                "GHSA-mj2m-jxgv-r446 on 2026-11-14",
            ),
        ),
        (
            "an advisory dropped from the list",
            page.replace("GHSA-84xq-3662-pvx5 on 2026-11-11, ", ""),
        ),
        (
            "two advisories changing places",
            page.replace(
                "GHSA-9c8r-76f3-m426 on 2026-11-11, GHSA-84xq-3662-pvx5 on 2026-11-11",
                "GHSA-84xq-3662-pvx5 on 2026-11-11, GHSA-9c8r-76f3-m426 on 2026-11-11",
            ),
        ),
    ] {
        assert_ne!(planted, page, "{what}");
        let refusals = security_page_refusals(&planted);
        assert!(
            refusals
                .iter()
                .any(|r| r.contains("the day a CVE was requested for it")),
            "{what}: {refusals:?}"
        );
    }

    // The table is closed: a row added, dropped, re-pointed or re-answered is refused.
    let row = |id: &str| {
        page.lines()
            .find(|l| l.starts_with(&format!("| [{id}]")))
            .unwrap_or_else(|| panic!("SECURITY.md has no row of {id}"))
            .to_string()
    };
    let unlisted = row("GHSA-gg5p-wgff-v3hr");
    let listed = row("GHSA-9c8r-76f3-m426");
    for (what, planted, expected) in [
        (
            "a row added",
            page.replace(
                &unlisted,
                &format!(
                    "{unlisted}\n| [GHSA-aaaa-bbbb-cccc](https://github.com/Calhooon/bsv-rs/security/advisories/GHSA-aaaa-bbbb-cccc) | 0.8.10 | no |"
                ),
            ),
            "is not the closed one",
        ),
        (
            "a row dropped",
            page.replace(&format!("{listed}\n"), ""),
            "is not the closed one",
        ),
        (
            "an unlisted advisory answered yes",
            page.replace(
                &unlisted,
                &unlisted.replace("| no |", "| yes: RUSTSEC-2026-0999 |"),
            ),
            "is not the closed one",
        ),
        (
            "a listed advisory answered no",
            page.replace(
                &listed,
                &listed.replace("| yes: RUSTSEC-2026-0499 |", "| no |"),
            ),
            "is not the closed one",
        ),
        (
            "a patch moved",
            page.replace(&listed, &listed.replace("| 0.8.6 |", "| 0.8.5 |")),
            "is not the closed one",
        ),
        (
            "a link to another advisory's page",
            page.replace(
                &listed,
                &listed.replace(
                    "advisories/GHSA-9c8r-76f3-m426)",
                    "advisories/GHSA-84xq-3662-pvx5)",
                ),
            ),
            "not its own page",
        ),
        (
            "an answer that is neither",
            page.replace(&unlisted, &unlisted.replace("| no |", "| pending |")),
            "neither `no` nor `yes: <ids>`",
        ),
        (
            "a yes that names no RustSec id",
            page.replace(
                &listed,
                &listed.replace("RUSTSEC-2026-0499", "GHSA-9c8r-76f3-m426"),
            ),
            "no RustSec id",
        ),
    ] {
        assert_ne!(planted, page, "{what}");
        let refusals = security_page_refusals(&planted);
        assert!(
            refusals.iter().any(|r| r.contains(expected)),
            "{what}: {refusals:?}"
        );
    }
}

/// Whether ci.yml's sibling job's condition lets a tag's call of ci.yml through (F4, "before
/// every tag is published"). A tag's call runs under the caller's event, a push of the tag, so
/// the condition must hold a push clause that leaves out a branch alone
/// (`github.event_name != 'push' || github.ref != 'refs/heads/...'`), and no other clause that
/// reads the event or the ref: a condition that leaves out every push leaves out the tag's call
/// with it.
fn sibling_admits_a_tag(condition: &str) -> Result<(), String> {
    const PUSH_CLAUSE: &str = "github.event_name != 'push' || github.ref != 'refs/heads/";
    let refused = |why: &str| {
        Err(format!(
            "ci.yml's sibling job's condition `{condition}` can leave out a tag's call ({why}); the sentence says it runs before every tag"
        ))
    };
    if condition.contains("refs/tags") {
        return refused("it names a tag");
    }
    if condition.contains("github.event_name ==") {
        return refused("it admits named events alone");
    }
    if !condition.contains(PUSH_CLAUSE) {
        return refused("it holds no push clause that leaves out a branch alone");
    }
    if condition
        .match_indices("github.event_name != 'push'")
        .any(|(at, _)| !condition[at..].starts_with(PUSH_CLAUSE))
    {
        return refused("a push clause leaves out every push");
    }
    if condition
        .match_indices("github.ref")
        .any(|(at, _)| !condition[at..].starts_with("github.ref != 'refs/heads/"))
    {
        return refused("it reads the ref otherwise than to leave out a branch");
    }
    Ok(())
}

#[test]
fn the_sibling_condition_must_let_a_tags_call_through() {
    let ci = read(".github/workflows/ci.yml").unwrap();
    let job = ci.split("\n  sibling:\n").nth(1).unwrap();
    let condition: String = job.lines().take(5).collect();
    assert_eq!(sibling_admits_a_tag(&condition), Ok(()), "{condition}");
    for planted in [
        // every push left out, the tag's call among them
        "if: >-  (github.event_name != 'pull_request' || github.base_ref == 'beta') &&  (github.event_name != 'push')",
        "if: >-  github.event_name != 'push'",
        "if: >-  (github.event_name != 'push' || github.ref != 'refs/heads/main') && github.event_name != 'push'",
        // pull requests alone
        "if: >-  github.event_name == 'pull_request'",
        // a tag named
        "if: >-  (github.event_name != 'push' || github.ref != 'refs/heads/main') && !startsWith(github.ref, 'refs/tags/')",
        // the ref read otherwise
        "if: >-  (github.event_name != 'push' || github.ref != 'refs/heads/main') && github.ref == 'refs/heads/beta'",
    ] {
        assert!(sibling_admits_a_tag(planted).is_err(), "admitted: {planted}");
    }
}

/// The supported lines of `SECURITY.md`, row for row (`docs/lanes/fix-line-words.md`): what
/// each kind of version receives, named by its place among the published versions and never by
/// a branch, so the page
/// a reporter reads is true while a prerelease line is open, at a stable release and after it.
/// Which minors before the latest still receive fixes is each advisory's to state (its patched
/// versions), so the page decides nothing a release has not decided.
const SUPPORTED_LINES: &[&str] = &[
    "| The stable line: the latest patch of the latest stable minor | yes, by a patch release |",
    "| A prerelease of the next minor (`-beta.N`), while one is published | yes, in the next prerelease |",
    "| The stable minor before the latest | as each advisory states: its patched versions name a patch of that minor, or name none |",
    "| Older minors and older prereleases | no: upgrade to the latest patch of the latest stable minor |",
];

/// `SECURITY.md`'s supported lines and its steps after a report, from `## Supported lines` to
/// `## Verifying a release`, refused where they name a branch: the page outlives where a branch
/// stands (a release's tree is its page on the registry and on the default branch for good).
fn security_policy_names_a_branch(page: &str) -> Vec<String> {
    let Some(start) = page.find("\n## Supported lines\n") else {
        return vec!["SECURITY.md has no `## Supported lines`".into()];
    };
    let end = page[start..]
        .find("\n## Verifying a release\n")
        .map_or(page.len(), |e| start + e);
    let mut found = Vec::new();
    let table: Vec<&str> = page[start..end]
        .lines()
        .filter(|l| l.starts_with("| ") && !l.starts_with("| Line |"))
        .collect();
    if table != SUPPORTED_LINES {
        found.push(format!(
            "SECURITY.md's supported lines read {table:?}, not {SUPPORTED_LINES:?}"
        ));
    }
    for line in page[start..end].lines() {
        for branch in ["`main`", "`beta`"] {
            if line.contains(branch) {
                found.push(format!(
                    "SECURITY.md names the branch {branch} as a line: {line}"
                ));
            }
        }
    }
    found
}

#[test]
fn the_security_policy_names_its_lines_by_version_never_by_branch() {
    let page = read("SECURITY.md").unwrap();
    let found = security_policy_names_a_branch(&page);
    assert!(found.is_empty(), "{}", found.join("\n"));
    // the guard refuses the page's words of before: a row on a branch, a step for two branches
    let planted = page.replacen(
        "the latest patch of the latest stable minor |",
        "the latest patch of the minor on `main` |",
        1,
    );
    assert_ne!(planted, page);
    assert!(!security_policy_names_a_branch(&planted).is_empty());
    let planted = page.replacen(
        "for every line that will carry the fix",
        "for `beta` and for the stable line",
        1,
    );
    assert_ne!(planted, page);
    assert!(security_policy_names_a_branch(&planted)
        .iter()
        .any(|f| f.contains("`beta`")));
}

/// `main`'s semver steps as its `ci.yml` wrote them before the one step (`origin/main` at
/// `6298954e`, the install and the check): the stable rule alone, which F7 refuses.
const MAIN_SEMVER_STEPS: &str = r##"      - name: Install cargo-semver-checks 0.51.0
        if: steps.semver-tool.outputs.cache-hit != 'true'
        env:
          RUSTFLAGS: ""
        run: cargo install cargo-semver-checks --version 0.51.0 --locked --root "$RUNNER_TEMP/tools"

      - name: Check against the last release tag
        env:
          BASE_REV: ${{ github.event.pull_request.base.sha }}
        run: |
          # A beta prerelease tag (vX.Y.Z-beta.N) is never main's baseline.
          if [ -n "$BASE_REV" ]; then
            baseline="$(git describe --tags --abbrev=0 --match 'v[0-9]*' --exclude 'v*-*' "$BASE_REV")"
            echo "Checking the PR against $baseline (base $BASE_REV)"
          else
            baseline="$(git describe --tags --abbrev=0 --match 'v[0-9]*' --exclude 'v*-*' --exclude "$GITHUB_REF_NAME" "$GITHUB_SHA")"
            echo "Checking tag $GITHUB_REF_NAME against $baseline"
          fi
          git clone --quiet --shared "$GITHUB_WORKSPACE" "$RUNNER_TEMP/semver-source"
          cd "$RUNNER_TEMP/semver-source" || exit 1
          # The tool reads a 0.x patch (0.8.3 to 0.8.4) and an unchanged version as minor, which
          # lets a minor-level change through. Main's line ships patches, so a version whose
          # major.minor equals the baseline's is held to patch; any other move is inferred
          # by the tool from the version (a 0.x minor bump is semver's major).
          version="$(cargo metadata --no-deps --format-version 1 | jq -r '.packages[] | select(.name == "bsv-rs") | .version')"
          release_type=()
          if [ "$(echo "$version" | cut -d. -f1,2)" = "$(echo "${baseline#v}" | cut -d. -f1,2)" ]; then
            release_type=(--release-type patch)
          fi
          echo "Cargo.toml $version, baseline $baseline: ${release_type[*]:-release type inferred from the version}"
          "$RUNNER_TEMP/tools/bin/cargo-semver-checks" check-release --baseline-rev "$baseline" --all-features "${release_type[@]}"
"##;

/// `beta`'s semver steps as its `ci.yml` wrote them before the one step (the install and the
/// check, comments aside): the label rule chosen by the base branch alone, which F7 refuses.
const BETA_SEMVER_STEPS: &str = r##"      - name: Install cargo-semver-checks 0.51.0
        if: steps.plan.outputs.docs_only != 'true' && steps.semver-tool.outputs.cache-hit != 'true'
        env:
          RUSTFLAGS: ""
        run: cargo install cargo-semver-checks --version 0.51.0 --locked --root "$RUNNER_TEMP/tools"

      - name: Check the public API against the base line's baseline
        if: steps.plan.outputs.docs_only != 'true'
        env:
          GH_TOKEN: ${{ github.token }}
          BASE_REV: ${{ github.event.pull_request.base.sha }}
          BASE_REF: ${{ github.base_ref }}
          PR: ${{ github.event.pull_request.number }}
          REPOSITORY: ${{ github.repository }}
        run: |
          set -euo pipefail
          if [ "$BASE_REF" = beta ]; then
            labels=$(gh api "repos/$REPOSITORY/pulls/$PR" --jq '[.labels[].name] | join(",")')
            echo "labels: ${labels:-none}"
            baseline="$(git rev-parse HEAD^1)"
            echo "Checking the PR against $baseline, the commit it is tested on (base $BASE_REV), as a minor change"
            git clone --quiet --shared "$GITHUB_WORKSPACE" "$RUNNER_TEMP/semver-source"
            cd "$RUNNER_TEMP/semver-source"
            status=0
            "$RUNNER_TEMP/tools/bin/cargo-semver-checks" check-release --baseline-rev "$baseline" --all-features --release-type minor || status=$?
            if [ "$status" = 100 ] && [[ ",$labels," == *",api-break,"* ]]; then
              echo "::notice::The public API breaks above are allowed by the api-break label on this pull request (#886)."
              exit 0
            fi
            exit "$status"
          fi
          baseline="$(git describe --tags --abbrev=0 --match 'v[0-9]*' "$BASE_REV")"
          echo "Checking the PR against $baseline (base $BASE_REV)"
          git clone --quiet --shared "$GITHUB_WORKSPACE" "$RUNNER_TEMP/semver-source"
          cd "$RUNNER_TEMP/semver-source"
          "$RUNNER_TEMP/tools/bin/cargo-semver-checks" check-release --baseline-rev "$baseline" --all-features
"##;

/// F7 asks the tree for one semver step serving both lines, whatever its version: each line's
/// own step of #909 (`main`'s, `beta`'s) is refused, each line it asks of the step or the rule's
/// file, taken out, is refused, and the tree's own step passes. Until then F7 asked a tree at a
/// stable version for `main`'s step, so `beta`'s release commit failed it.
#[test]
fn f7_asks_one_semver_step_for_both_lines_at_any_version() {
    let ci = read(".github/workflows/ci.yml").unwrap();
    let rules = read(".github/scripts/semver_rule.sh").unwrap();
    assert_eq!(semver_producer(&ci, &rules), Ok(()));
    // each line's own step, as the two lines' files carried it, lacks the other line's rule
    assert_eq!(
        semver_producer(MAIN_SEMVER_STEPS, &rules),
        Err("ci.yml no longer holds `          . .github/scripts/semver_rule.sh\n`".to_owned())
    );
    assert_eq!(
        semver_producer(BETA_SEMVER_STEPS, &rules),
        Err("ci.yml no longer holds `          . .github/scripts/semver_rule.sh\n`".to_owned())
    );
    for needle in SEMVER_STEP_NEEDLES {
        assert!(ci.contains(needle), "the tree's ci.yml lacks `{needle}`");
        let planted = ci.replace(needle, "true\n");
        assert!(
            semver_producer(&planted, &rules).is_err(),
            "the step without `{needle}` passes"
        );
    }
    for needle in SEMVER_RULE_NEEDLES {
        let planted = rules.replace(needle, "true\n");
        assert_ne!(planted, rules, "{needle}");
        assert!(
            semver_producer(&ci, &planted).is_err(),
            "the rule without `{needle}` passes"
        );
    }
    // F7 reads no version: its producer is the same function at a prerelease and at a stable
    // version (the release commit's run of every test file at 0.9.0, 0.9.1 and 0.10.0-beta.1
    // is recorded in docs/lanes/fix-line-semver.md)
    let f7 = PRODUCERS
        .iter()
        .find(|(id, _, _)| *id == "F7")
        .expect("F7's producer");
    assert_eq!((f7.2)(""), Ok(vec![]));
}

/// A word of a workflow names a file by its exact name or not at all (the full matrix of
/// 2026-12-02, run 46968256619: `release-checks.yml`'s comment `# tests/arch_release_supply_chain_99.rs.`
/// named that test on Windows, which drops the trailing dot, and F7 read its plants as a
/// publish). The name's text is the failing input: a case variant opens the file on this host's
/// case-insensitive file systems (macOS, Windows), and a trailing dot or space on Windows.
#[test]
fn a_workflow_word_names_a_file_by_its_exact_name_alone_matrix_b13() {
    let exact = root().join("tests/front_page.rs");
    for line in [
        "run: python3 -B tests/front_page.rs",
        "run: python3 -B ./tests/front_page.rs",
    ] {
        assert_eq!(named_files(line), std::slice::from_ref(&exact), "{line}");
    }
    for line in [
        "  # tests/arch_release_supply_chain_99.rs.",
        "  # tests/arch_release_supply_chain_99.rs. ",
        "run: bash TESTS/front_page.rs",
        "run: bash tests/Front_Page.rs",
        "run: bash tests/front_page.RS",
        "run: bash tests/front_page.rs./",
        "run: bash tests/front_page.rs/x",
        "run: bash tests//front_page.rs",
        "run: bash tests",
    ] {
        assert_eq!(named_files(line), Vec::<PathBuf>::new(), "{line}");
    }
    assert!(names_a_file_exactly(&root(), "tests/front_page.rs"));
    for word in [
        "tests/front_page.rs.",
        "tests/front_page.rs ",
        "TESTS/front_page.rs",
        "tests/../tests/front_page.rs",
    ] {
        assert!(!names_a_file_exactly(&root(), word), "{word}");
    }
}

/// The page the issue #1356 rewrote to what is true with `main` as the one line.
const NORTH_STAR: &str = "docs/NORTH-STAR.md";

/// Headings of the page's former plan: a queue or a phase list ranks closed issues as work left.
const NORTH_STAR_FORMER_SECTIONS: &[&str] = &[
    "## The phases",
    "## The ranked research queue",
    "### Stack-matrix research items",
    "## The lines",
];

/// Words that name a second line taking landings, or the branch a release is cut from.
const NORTH_STAR_TWO_LINE_WORDS: &[&str] = &[
    "`beta`",
    "origin/beta",
    "the branch the next release is cut from",
];

/// The sentence that names the one line.
const NORTH_STAR_ONE_LINE: &str = "`main` is the one line.";

/// The cell that says a figure is absent.
const NOT_YET_MEASURED: &str = "not yet measured";

/// The page's section under `heading`, up to the next `## ` heading.
fn section<'a>(text: &'a str, heading: &str) -> Option<&'a str> {
    let start = text.find(&format!("\n{heading}\n"))? + 1;
    let body = &text[start + heading.len()..];
    Some(body.find("\n## ").map_or(body, |end| &body[..end]))
}

/// The workflow text with its `scoreboard` job left out: the collector names every input it
/// would read, which produces none of them.
fn without_collector(text: &str) -> String {
    let mut out = String::new();
    let mut in_collector = false;
    for line in text.lines() {
        let job_header = line.starts_with("  ")
            && !line.starts_with("   ")
            && line.trim_end().ends_with(':')
            && !line.trim_start().starts_with('#');
        if job_header {
            in_collector = line.trim() == "scoreboard:";
        }
        if !in_collector {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

/// The `.json` names a row of the scoreboard writes in backticks.
fn json_names(row: &str) -> Vec<String> {
    code_spans(row)
        .into_iter()
        .filter(|span| span.ends_with(".json"))
        .collect()
}

/// What the page says against #1356's exit: no former plan section, no second line, `main`
/// named as the one line, the work left given as milestones alone (no issue linked there), and
/// no `not yet measured` cell whose input a producer of the tree writes. `workflows` are the
/// workflow texts, `in_tree` answers whether a repository baseline file holds the name.
fn north_star_refusals(
    page: &str,
    workflows: &[(String, String)],
    in_tree: &dyn Fn(&str) -> bool,
) -> Vec<String> {
    let mut refusals = Vec::new();
    for heading in NORTH_STAR_FORMER_SECTIONS {
        if page.lines().any(|line| line.trim_end() == *heading) {
            refusals.push(format!(
                "{NORTH_STAR}: carries the former section `{heading}`"
            ));
        }
    }
    for word in NORTH_STAR_TWO_LINE_WORDS {
        if page.contains(word) {
            refusals.push(format!("{NORTH_STAR}: names a second line: `{word}`"));
        }
    }
    if !page.contains(NORTH_STAR_ONE_LINE) {
        refusals.push(format!("{NORTH_STAR}: lacks `{NORTH_STAR_ONE_LINE}`"));
    }
    match section(page, "## What is left") {
        None => refusals.push(format!("{NORTH_STAR}: lacks `## What is left`")),
        Some(left) => {
            if left.contains("/issues/") {
                refusals.push(format!(
                    "{NORTH_STAR}: `## What is left` links an issue; the work left is its milestones"
                ));
            }
            if !left.contains("/milestone/") {
                refusals.push(format!(
                    "{NORTH_STAR}: `## What is left` links no milestone"
                ));
            }
        }
    }
    let producers: Vec<String> = workflows
        .iter()
        .map(|(_, text)| without_collector(text))
        .collect();
    let scoreboard = section(page, "## The scoreboard").unwrap_or("");
    for row in scoreboard.lines().filter(|line| line.starts_with("| ")) {
        let last = row
            .trim_end()
            .trim_end_matches('|')
            .rsplit('|')
            .next()
            .unwrap_or("");
        if !last.contains(NOT_YET_MEASURED) {
            continue;
        }
        let names = json_names(last);
        if names.is_empty() {
            refusals.push(format!(
                "{NORTH_STAR}: a `{NOT_YET_MEASURED}` cell names no input it waits for: {row}"
            ));
        }
        for name in json_names(row) {
            let file = name.rsplit('/').next().unwrap_or(&name).to_string();
            let produced = producers.iter().any(|text| text.contains(&file));
            if produced || in_tree(&name) {
                refusals.push(format!(
                    "{NORTH_STAR}: a `{NOT_YET_MEASURED}` row names `{name}`, which a producer of the tree writes"
                ));
            }
        }
    }
    refusals
}

fn workflow_texts() -> Vec<(String, String)> {
    let dir = root().join(".github/workflows");
    let mut texts: Vec<(String, String)> = fs::read_dir(&dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "yml"))
        .map(|path| {
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            (name, fs::read_to_string(&path).unwrap())
        })
        .collect();
    texts.sort();
    texts
}

fn baseline_in_tree(name: &str) -> bool {
    name.contains('/') && root().join(name).is_file()
}

/// #1356's exit: the north-star page links no closed plan as work left, names `main` as the one
/// line, and has no `not yet measured` cell whose producer runs.
#[test]
fn the_north_star_page_names_one_line_and_no_measured_cell_as_absent_1356() {
    let page = read(NORTH_STAR).unwrap();
    let refusals = north_star_refusals(&page, &workflow_texts(), &baseline_in_tree);
    assert!(refusals.is_empty(), "{}", refusals.join("\n"));
}

/// Each shape the page carried before #1356, planted into the page of the tree, is refused.
#[test]
fn the_north_star_pages_former_shapes_are_refused_1356() {
    let page = read(NORTH_STAR).unwrap();
    let workflows = workflow_texts();
    let measured_row =
        "| Code health | floors | nightly | `mutation-summary.json`, not yet measured |\n";
    let baseline_row = "| Merkle | paths | bench | `benches/baseline.json`, not yet measured |\n";
    let bare_row = "| Merkle | paths | bench | not yet measured |\n";
    let plants: Vec<(&str, String)> = vec![
        (
            "the queue",
            format!("{page}\n## The ranked research queue\n"),
        ),
        ("the phases", format!("{page}\n## The phases\n")),
        (
            "a second line",
            page.replace(NORTH_STAR_ONE_LINE, "Work lands on `beta`."),
        ),
        (
            "an issue as work left",
            page.replace(
                "\n## What is left\n",
                "\n## What is left\n\n- [#84](https://github.com/Calhooon/bsv-rs/issues/84)\n",
            ),
        ),
        (
            "a produced artifact as absent",
            page.replacen(
                "| Script interpreter |",
                &format!("{measured_row}| Script interpreter |"),
                1,
            ),
        ),
        (
            "a baseline in the tree as absent",
            page.replacen(
                "| Script interpreter |",
                &format!("{baseline_row}| Script interpreter |"),
                1,
            ),
        ),
        (
            "an absent cell naming no input",
            page.replacen(
                "| Script interpreter |",
                &format!("{bare_row}| Script interpreter |"),
                1,
            ),
        ),
    ];
    for (what, planted) in plants {
        assert_ne!(planted, page, "{what}: the plant changed nothing");
        assert!(
            !north_star_refusals(&planted, &workflows, &baseline_in_tree).is_empty(),
            "{what}: not refused"
        );
    }
}

/// The three front texts, the README's positioning line, `Cargo.toml`'s `description` (the
/// crates.io card) and the crate doc's opening paragraph (docs.rs's first screen), say what the
/// crate is: none opens its argument with where it came from, each names the `wasm32` target,
/// and each makes the one claim `POSITIONING_CLAIM` in its words (what the comparison covers).
fn front_text_refusals(readme: &str, manifest: &str, lib: &str) -> Vec<String> {
    let mut failures = Vec::new();
    let positioning = readme
        .lines()
        .find(|l| markers(l).first().map(String::as_str) == Some("F1"))
        .unwrap_or("")
        .to_string();
    let description = manifest
        .split("\n[")
        .next()
        .unwrap_or("")
        .lines()
        .find_map(|l| l.strip_prefix("description = \""))
        .map(|d| d.trim_end_matches('"').to_string())
        .unwrap_or_default();
    let opening: String = lib
        .lines()
        .skip_while(|l| !l.starts_with("//! A "))
        .take_while(|l| *l != "//!")
        .map(|l| l.trim_start_matches("//!").trim())
        .collect::<Vec<_>>()
        .join(" ");
    for (what, text) in [
        ("the README's positioning line", positioning.as_str()),
        ("Cargo.toml's description", description.as_str()),
        ("the crate doc's opening paragraph", opening.as_str()),
    ] {
        if text.is_empty() {
            failures.push(format!("{what} is not found"));
            continue;
        }
        let lower = text.to_lowercase();
        for word in ["ported", "port of", "a port"] {
            if lower.contains(word) {
                failures.push(format!("{what} says `{word}`: {text}"));
            }
        }
        for needed in ["Lean specification", "wasm32", POSITIONING_CLAIM] {
            if !text.contains(needed) {
                failures.push(format!("{what} does not name `{needed}`: {text}"));
            }
        }
    }
    let screen = first_screen(readme).to_lowercase();
    if screen.contains("ported from") || screen.contains("port of") {
        failures.push("the first screen says where the crate was ported from".into());
    }
    failures
}

#[test]
fn the_front_texts_say_what_the_crate_is() {
    let failures = front_text_refusals(
        &readme(),
        &read("Cargo.toml").unwrap(),
        &read("src/lib.rs").unwrap(),
    );
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    // the claim `zero-unsafe` in the description and the crate doc rests on the lint
    lint_level("rust", "unsafe_code", "forbid").unwrap();
}

#[test]
fn a_front_text_that_opens_with_its_origin_is_refused() {
    let readme = readme();
    let manifest = read("Cargo.toml").unwrap();
    let lib = read("src/lib.rs").unwrap();
    let positioning = readme
        .lines()
        .find(|l| l.ends_with("<!-- F1 -->"))
        .unwrap()
        .to_string();
    let description = manifest
        .lines()
        .find(|l| l.starts_with("description = \""))
        .unwrap()
        .to_string();
    let plants = [
        (
            "the README",
            readme.replace(&positioning, "Ported from the TypeScript SDK, for wasm32 and a Lean specification. <!-- F1 -->"),
            manifest.clone(),
            lib.clone(),
        ),
        (
            "the manifest",
            readme.clone(),
            manifest.replace(&description, "description = \"BSV SDK for Rust. Ported from the TypeScript SDK, for native targets and wasm32.\""),
            lib.clone(),
        ),
        (
            "the crate doc",
            readme.clone(),
            manifest.clone(),
            lib.replacen("//! A zero-", "//! A reference-parity port of the TypeScript SDK. A zero-", 1),
        ),
    ];
    for (what, r, m, l) in plants {
        assert!(
            !front_text_refusals(&r, &m, &l).is_empty(),
            "{what}: a text that opens with its origin is let through"
        );
    }
}

/// Each front text that says every Script verdict is checked, in place of what the comparison
/// covers, is refused naming that text, the other two kept.
#[test]
fn a_front_text_that_claims_every_verdict_is_refused() {
    let (readme, manifest, lib) = (
        readme(),
        read("Cargo.toml").unwrap(),
        read("src/lib.rs").unwrap(),
    );
    let wide = "whose Script verdicts are checked against a Lean specification of the node";
    let lib_claim = "whose Script interpreter is checked against\n//! a Lean specification of the node before every release";
    assert!(
        lib.contains(lib_claim),
        "the crate doc's claim is not wrapped as this test reads it"
    );
    for (what, r, m, l) in [
        (
            "the README's positioning line",
            readme.replace(POSITIONING_CLAIM, wide),
            manifest.clone(),
            lib.clone(),
        ),
        (
            "Cargo.toml's description",
            readme.clone(),
            manifest.replace(POSITIONING_CLAIM, wide),
            lib.clone(),
        ),
        (
            "the crate doc's opening paragraph",
            readme.clone(),
            manifest.clone(),
            lib.replace(lib_claim, wide),
        ),
    ] {
        let refusals = front_text_refusals(&r, &m, &l);
        assert_eq!(refusals.len(), 1, "{what}: {refusals:?}");
        assert!(
            refusals[0].starts_with(what) && refusals[0].contains(POSITIONING_CLAIM),
            "{what}: refused in other words: {refusals:?}"
        );
    }
}

/// What the page never carries: a long dash or an en dash, a path in a home folder, a
/// sentence about another SDK's maintainers, or where the crate came from
/// (`docs/CONTRACTS.md` holds the contract prose, in its own words).
fn page_word_refusals(readme: &str) -> Vec<String> {
    let mut failures = Vec::new();
    for (n, line) in readme.lines().enumerate() {
        let lower = line.to_lowercase();
        for (bad, what) in [
            ("\u{2014}", "a long dash"),
            ("\u{2013}", "an en dash"),
            ("~/", "a path in a home folder"),
            ("maintainers hear", "another SDK's maintainers"),
            ("ported from", "where the crate came from"),
        ] {
            if lower.contains(&bad.to_lowercase()) {
                failures.push(format!("README.md:{}: {what} (`{bad}`): {line}", n + 1));
            }
        }
    }
    failures
}

#[test]
fn the_page_carries_no_refused_word() {
    let failures = page_word_refusals(&readme());
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn a_page_carrying_a_refused_word_is_refused() {
    let readme = readme();
    for plant in [
        "a line \u{2014} with a long dash",
        "a line with a path `~/work/some-clone`",
        "its maintainers hear of it first",
        "Ported from the TypeScript SDK",
    ] {
        let planted = format!("{readme}\n{plant}\n");
        assert!(
            !page_word_refusals(&planted).is_empty(),
            "`{plant}` is let through"
        );
    }
}

/// The features table of `## Features` names every feature of `Cargo.toml`'s `[features]` but
/// the test doors, which no consumer enables and the page never names.
fn feature_table_refusals(readme: &str, features: &BTreeSet<String>) -> Vec<String> {
    let mut failures = Vec::new();
    let Some(at) = readme.find("\n## Features\n") else {
        return vec!["the page has no `## Features`".into()];
    };
    let section = &readme[at + 1..];
    let section = &section[..section[3..].find("\n## ").map_or(section.len(), |e| e + 3)];
    let named: BTreeSet<String> = section
        .lines()
        .filter(|l| l.starts_with("| `"))
        .flat_map(|l| {
            let first = l.split(" | ").next().unwrap_or("");
            code_spans(first)
        })
        .collect();
    for feature in features {
        if feature == "internal-test-doors" {
            if readme.contains(feature.as_str()) {
                failures.push(format!(
                    "the page names `{feature}`, which no consumer enables"
                ));
            }
            continue;
        }
        if feature != "default" && !named.contains(feature) {
            failures.push(format!("the features table has no row for `{feature}`"));
        }
    }
    for name in &named {
        if !features.contains(name) {
            failures.push(format!(
                "the features table names `{name}`, no feature of Cargo.toml"
            ));
        }
    }
    failures
}

#[test]
fn the_features_table_names_every_feature_of_the_manifest() {
    let failures = feature_table_refusals(&readme(), &manifest_features().unwrap());
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn a_features_table_that_drifts_from_the_manifest_is_refused() {
    let readme = readme();
    let mut features = manifest_features().unwrap();
    features.insert("a-new-feature".into());
    assert!(!feature_table_refusals(&readme, &features).is_empty());
    let features = manifest_features().unwrap();
    let planted = readme.replacen("| `tracing` |", "| `tracking` |", 1);
    assert_ne!(planted, readme);
    assert!(!feature_table_refusals(&planted, &features).is_empty());
}
