//! A text reader of the lint table of `Cargo.toml` and of the lint attributes of the sources,
//! not a TOML or a Rust parser: a table row is a `key = value` line, its reason the comment
//! line above it; an attribute is read where it opens its line (`#[` or `#![`), gathered to the
//! line where its brackets close, each line read up to its line comment. Read by
//! `tests/arch_nursery_cargo_lints_1334.rs` (the nursery and cargo lints, taken by name) and
//! `tests/arch_pedantic_style_denied_1359.rs` (the pedantic group, denied whole).
#![allow(dead_code)] // Each test reads the part its check needs.

use std::fs;
use std::path::{Path, PathBuf};

/// The text of a table of the manifest: from its heading to the next table.
fn table<'a>(manifest: &'a str, heading: &str) -> &'a str {
    let table = manifest
        .split(heading)
        .nth(1)
        .unwrap_or_else(|| panic!("Cargo.toml carries {heading}"));
    table.split("\n[").next().unwrap_or(table)
}

/// The text of `[lints.clippy]`.
pub(crate) fn lint_table(manifest: &str) -> &str {
    table(manifest, "[lints.clippy]")
}

/// The text of `[lints.rust]`.
pub(crate) fn rustc_table(manifest: &str) -> &str {
    table(manifest, "[lints.rust]")
}

/// Each row of a table text: its line (from 0 in the text), its key and its level.
pub(crate) fn rows(table: &str) -> Vec<(usize, String, String)> {
    let mut out = Vec::new();
    for (i, line) in table.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let value = value.trim();
        let level = if value.starts_with('{') {
            value
                .split("level")
                .nth(1)
                .and_then(|rest| rest.split('"').nth(1))
                .unwrap_or("")
        } else {
            value.trim_matches('"')
        };
        out.push((i, key.trim().to_string(), level.to_string()));
    }
    out
}

/// The text of the comment on the line above a row, if that line is a comment with words.
pub(crate) fn reason_above(table: &str, line: usize) -> Option<String> {
    let above = table.lines().nth(line.checked_sub(1)?)?.trim();
    let words = above.strip_prefix('#')?.trim();
    (!words.is_empty()).then(|| words.to_string())
}

/// Every `.rs` file under `dir`, at any depth; nothing for a directory that is not there.
pub(crate) fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries {
        let path = entry.expect("an entry").path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// Every attribute of a text, whitespace collapsed, with its line: an attribute is read where
/// `#[` or `#![` opens its line, and where one stands later in a line outside the line's
/// strings (an even count of unescaped `"` before it: the body of a macro rustfmt leaves as
/// written), gathered to the line where its brackets close, each line read up to its line
/// comment.
pub(crate) fn attributes(text: &str) -> Vec<(usize, String)> {
    let lines: Vec<&str> = text.lines().collect();
    let mut out = Vec::new();
    for (start, line) in lines.iter().enumerate() {
        let code = line.split("//").next().unwrap_or("");
        for at in openings(code) {
            let mut body = String::new();
            let mut depth: i64 = 0;
            let mut i = start;
            let mut part = &code[at..];
            loop {
                depth += part.matches('[').count() as i64 - part.matches(']').count() as i64;
                body.push_str(part.trim());
                body.push(' ');
                if depth <= 0 || i + 1 >= lines.len() {
                    break;
                }
                i += 1;
                part = lines[i].split("//").next().unwrap_or("");
            }
            let body: String = body.split_whitespace().collect::<Vec<_>>().join(" ");
            out.push((start + 1, body));
        }
    }
    out
}

/// Where attributes open in a line's code: at its first character past its indent, the one
/// read for the whole line, or else at each `#[` or `#![` with an even count of unescaped `"`
/// before it, a `'"'` character literal not counted.
fn openings(code: &str) -> Vec<usize> {
    let indent = code.len() - code.trim_start().len();
    let mut out = Vec::new();
    let mut in_string = false;
    let mut escaped = false;
    let mut skip = 0;
    for (i, c) in code.char_indices() {
        if skip > 0 {
            skip -= 1;
            continue;
        }
        if escaped {
            escaped = false;
            continue;
        }
        match c {
            '\'' if !in_string && code[i..].starts_with("'\"'") => skip = 2,
            '\\' => escaped = true,
            '"' => in_string = !in_string,
            '#' if code[i..].starts_with("#[") || code[i..].starts_with("#![") => {
                if i == indent {
                    // Read to the line's end, so the line holds no other.
                    return vec![i];
                }
                if !in_string {
                    out.push(i);
                }
            }
            _ => {}
        }
    }
    out
}

/// Whether an attribute's text names `clippy::<lint>` as a whole name.
pub(crate) fn names(body: &str, lint: &str) -> bool {
    let needle = format!("clippy::{lint}");
    body.match_indices(&needle).any(|(at, _)| {
        body[at + needle.len()..]
            .chars()
            .next()
            .is_none_or(|c| !(c.is_ascii_alphanumeric() || c == '_'))
    })
}

/// Whether an attribute's text names a lint's path (`clippy::<lint>`, or a rustc lint's bare
/// name) as a whole name: no word character on either side, nor a path before it.
pub(crate) fn names_path(body: &str, path: &str) -> bool {
    let word = |c: char| c.is_ascii_alphanumeric() || c == '_';
    body.match_indices(path).any(|(at, _)| {
        let before = body[..at].chars().next_back();
        let after = body[at + path.len()..].chars().next();
        before.is_none_or(|c| !(word(c) || c == ':')) && after.is_none_or(|c| !word(c))
    })
}
