//! The index's door (bsv-rs#91): every collection the streaming index holds
//! is a type of `src/transaction/beef_stream/door.rs`, whose storage is
//! private there, so each grow, shrink, rebuild and clone is judged by its
//! bytes before it asks the allocator. Two reads hold it:
//!
//! - the fields of the index's types name only the door's types, the types
//!   listed here (each heap-free or another listed type), and no standard
//!   collection: a closed list of the identifiers a field's type may name;
//! - DENIED BY DEFAULT over every file of `beef_stream/` but the door's own:
//!   a token of `RAW` (a collection, a box, a shared box, a `clone`, a
//!   `to_vec`, an `into()`, a `collect`, an `extend`, a string made) in its
//!   code outside a test item is refused, but for the rows of `ALLOWED`, each
//!   a file, a token, the number of lines of that file naming it, and why
//!   none of them makes bytes the input sizes outside the door (or where it
//!   does, what judges them). A new line naming a listed token raises its
//!   count and is refused as an unlisted one is; a row whose count falls is
//!   stale and refused too.
//!
//! What it cannot see, read by a person: an allocation inside a callee in
//! another file (the interpreter a spend check runs, `TxSighashCache::new`'s
//! own body: the copy it is handed is charged here, its own work is not); a
//! line swapped for another naming the same listed token in the same file,
//! which keeps the count; and an allocation by a name not in `RAW` (a
//! `Default::default()` of a collection, `FromIterator::from_iter`, a
//! `Clone::clone(&x)` call, `.repeat(`, `.concat(`, `.join(`, a macro's
//! expansion).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use std::collections::BTreeSet;
use std::path::Path;

const DIR: &str = "src/transaction/beef_stream";

/// The tokens that make a collection, a boxed value or a copy.
const RAW: &[&str] = &[
    "Vec::",
    "vec!",
    "Box::",
    "Arc::",
    "Rc::",
    ".collect",
    ".to_vec",
    "with_capacity",
    "into_boxed_slice",
    ".to_owned",
    ".to_string()",
    "String::",
    "format!",
    "HashMap",
    "HashSet",
    "BTreeMap",
    "BTreeSet",
    "VecDeque",
    ".extend(",
    ".clone()",
    ".cloned()",
    ".into()",
];

/// The element in hand's own parse, bounded by `element_bytes`.
const ELEMENT: &str =
    "the element in hand's own work, sized by the element, which `element_bytes` bounds";
/// The cursor's codec.
const CODEC: &str = "the cursor codec: the caller's value, built or written outside any step";
/// A conversion or copy of a value of fixed size.
const FIXED: &str = "a value of fixed size converted or copied: no byte the input sizes";

/// The tokens a file may name, by file, token and the number of its lines
/// that name it, with the reason.
const ALLOWED: &[(&str, &str, usize, &str)] = &[
    (
        "../beef_stream.rs",
        "Vec::",
        5,
        "the element's own fields, empty until the decoder fills them",
    ),
    (
        "../beef_stream.rs",
        "HashSet",
        4,
        "the decoder's offsets of the element in hand, and the caller's set of a first pass",
    ),
    (
        "../beef_stream.rs",
        ".clone()",
        2,
        "a refusal the stream keeps, of fixed size",
    ),
    ("async_verifier.rs", ".clone()", 2, "a frame, of fixed size"),
    ("async_verifier.rs", ".into()", 2, FIXED),
    (
        "atomic.rs",
        "HashMap",
        2,
        "the whole-BEEF reader's table of the same walk, no index collection",
    ),
    ("bump_root.rs", ".collect", 1, ELEMENT),
    ("bump_root.rs", "HashMap", 11, ELEMENT),
    ("bump_root.rs", "Vec::", 1, ELEMENT),
    ("bump_root.rs", "with_capacity", 4, ELEMENT),
    ("content.rs", "HashSet", 2, ELEMENT),
    ("content.rs", "with_capacity", 1, ELEMENT),
    ("cursor.rs", ".collect", 5, CODEC),
    ("cursor.rs", "Vec::", 2, CODEC),
    ("cursor.rs", "format!", 1, CODEC),
    ("cursor_ranges.rs", ".collect", 2, CODEC),
    ("cursor_tip.rs", ".into()", 2, CODEC),
    (
        "decoder.rs",
        ".collect",
        1,
        "the decoder's mode flag, named `collect`: nothing made",
    ),
    ("decoder.rs", ".into()", 2, "a 32-byte hash"),
    (
        "deferred.rs",
        ".clone()",
        2,
        "a script's range, two numbers",
    ),
    ("deferred.rs", ".into()", 1, FIXED),
    (
        "evaluation.rs",
        ".clone()",
        1,
        "the caller's chain parameters, of fixed size",
    ),
    ("evaluation.rs", ".into()", 1, FIXED),
    ("headers.rs", "HashMap", 1, "the caller's headers, read"),
    (
        "held.rs",
        ".clone()",
        1,
        "an iterator over an entry's outputs, copied to count them",
    ),
    ("held_cursor.rs", "Vec::", 3, CODEC),
    ("held_cursor.rs", "with_capacity", 3, CODEC),
    (
        "index.rs",
        ".clone()",
        1,
        "the index a cursor carries: the caller's value, its rooms counted by its own ledger",
    ),
    ("index.rs", ".into()", 5, FIXED),
    (
        "memory_budget.rs",
        ".clone()",
        4,
        "a decline, of fixed size",
    ),
    ("memory_budget.rs", ".into()", 1, FIXED),
    (
        "memory_budget.rs",
        "Vec::",
        1,
        "`Vec::len` read: nothing made",
    ),
    ("rederive.rs", ".into()", 1, FIXED),
    (
        "spends.rs",
        ".collect",
        2,
        "the sighash copy of a spend check, charged by `Ledger::charge` before it is made",
    ),
    (
        "spends.rs",
        ".to_vec",
        1,
        "the sighash copy of a spend check, charged by `Ledger::charge` before it is made",
    ),
    (
        "spends.rs",
        "Vec::",
        1,
        "an empty script of the sighash copy: nothing made",
    ),
    (
        "spends.rs",
        "Arc::",
        1,
        "the sighash copy's shared box, charged with it",
    ),
    (
        "spends.rs",
        "Box::",
        1,
        "a script's refusal boxed, of fixed size",
    ),
    (
        "spends.rs",
        ".to_string()",
        1,
        "a script's refusal in the interpreter's words",
    ),
    (
        "stream.rs",
        "vec!",
        1,
        "the stream's one read buffer, of a fixed size",
    ),
    (
        "stream.rs",
        "into_boxed_slice",
        1,
        "the stream's one read buffer, of a fixed size",
    ),
    ("verdict.rs", ".into()", 1, FIXED),
    (
        "verifier.rs",
        ".clone()",
        5,
        "a frame, or a kept verdict, which holds no roots: of fixed size",
    ),
    ("verifier.rs", ".into()", 7, FIXED),
    (
        "verifier.rs",
        "HashSet",
        2,
        "the first of two passes: the caller's set, no index",
    ),
    (
        "verifier.rs",
        "Vec::",
        1,
        "a kept verdict's roots, empty: nothing made",
    ),
];

/// The index's types, by file, whose fields are read.
const TYPES: &[(&str, &[&str])] = &[
    ("../beef_stream.rs", &["BeefIndex", "TxEntry", "Retained"]),
    (
        "deferred.rs",
        &[
            "Deferred",
            "HeldTx",
            "HeldSpends",
            "HeldOutput",
            "HeldInput",
        ],
    ),
    ("held.rs", &["Held"]),
];

/// The identifiers a field's type may name: the door's types, the listed
/// types, and heap-free ones (`RawEntry` and `WorkSpent` are `Copy`).
const FIELD_NAMES: &[&str] = &[
    "door",
    "Ledger",
    "List",
    "Boxed",
    "One",
    "Table",
    "Set",
    "Ordered",
    "OrderedSet",
    "Waiters",
    "held",
    "Held",
    "BeefIndex",
    "TxEntry",
    "Retained",
    "Deferred",
    "HeldTx",
    "HeldSpends",
    "HeldOutput",
    "HeldInput",
    "Option",
    "Hash32",
    "RawEntry",
    "WorkSpent",
    "u8",
    "u32",
    "u64",
    "usize",
    "bool",
];

fn read(file: &str) -> String {
    std::fs::read_to_string(Path::new(DIR).join(file)).unwrap()
}

/// `source` with its comments and string literals blanked.
fn code(source: &str) -> String {
    let mut out = String::with_capacity(source.len());
    for line in source.lines() {
        let mut kept = String::new();
        let mut in_str = false;
        let mut chars = line.chars().peekable();
        while let Some(c) = chars.next() {
            if in_str {
                if c == '\\' {
                    chars.next();
                } else if c == '"' {
                    in_str = false;
                    kept.push('"');
                }
                continue;
            }
            if c == '/' && chars.peek() == Some(&'/') {
                break;
            }
            if c == '"' {
                in_str = true;
            }
            kept.push(c);
        }
        out.push_str(&kept);
        out.push('\n');
    }
    out
}

/// The lines of `code` outside test items: an item under `#[cfg(test)]` is
/// skipped to the end of its braces, or its `;`.
fn non_test_lines(code: &str) -> Vec<(usize, String)> {
    let mut lines = Vec::new();
    let mut skipping = false;
    let mut depth: i64 = 0;
    let mut opened = false;
    for (n, line) in code.lines().enumerate() {
        let trimmed = line.trim();
        if !skipping && trimmed.starts_with("#[cfg(test)]") {
            skipping = true;
            depth = 0;
            opened = false;
            continue;
        }
        if skipping {
            for c in line.chars() {
                match c {
                    '{' => {
                        depth += 1;
                        opened = true;
                    }
                    '}' => depth -= 1,
                    _ => {}
                }
            }
            if (opened && depth <= 0) || (!opened && trimmed.ends_with(';')) {
                skipping = false;
            }
            continue;
        }
        lines.push((n + 1, line.to_string()));
    }
    lines
}

fn test_only(source: &str) -> bool {
    source.contains("#![cfg(test)]")
}

/// The lines of a file's code outside test items naming each token of `RAW`.
fn raw_counts(source: &str) -> Vec<(&'static str, usize, Vec<String>)> {
    if test_only(source) {
        return Vec::new();
    }
    let lines = non_test_lines(&code(source));
    let mut found = Vec::new();
    for token in RAW {
        let at: Vec<String> = lines
            .iter()
            .filter(|(_, l)| l.contains(token))
            .map(|(n, l)| format!("{n}: `{}`", l.trim()))
            .collect();
        if !at.is_empty() {
            found.push((*token, at.len(), at));
        }
    }
    found
}

/// What `file` names past its rows of `ALLOWED`: each token whose lines
/// outnumber its row (none for a token with no row), with the lines.
fn unlisted(file: &str, source: &str) -> Vec<String> {
    let mut found = Vec::new();
    for (token, count, lines) in raw_counts(source) {
        let row = ALLOWED
            .iter()
            .find(|(f, t, _, _)| *f == file && *t == token);
        let allowed = row.map_or(0, |(_, _, n, _)| *n);
        if count > allowed {
            found.push(format!(
                "{file}: `{token}` on {count} lines, {allowed} allowed:\n  {}",
                lines.join("\n  ")
            ));
        }
    }
    found
}

/// Every file of the module but the door's own, and the module's root.
fn files() -> Vec<String> {
    let mut seen = vec!["../beef_stream.rs".to_string()];
    for entry in std::fs::read_dir(DIR).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|e| e == "rs") {
            seen.push(path.file_name().unwrap().to_string_lossy().into_owned());
        }
    }
    seen.retain(|f| f != "door.rs");
    seen.sort();
    seen
}

/// The body of `struct name { .. }` in `source`, comments blanked.
fn struct_body(source: &str, name: &str) -> Option<String> {
    let code = code(source);
    let at = code
        .find(&format!("struct {name} {{"))
        .or_else(|| code.find(&format!("struct {name}<")))?;
    let open = at + code[at..].find('{')?;
    let mut depth = 0;
    for (i, c) in code[open..].char_indices() {
        match c {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(code[open + 1..open + i].to_string());
                }
            }
            _ => {}
        }
    }
    None
}

/// The identifiers the field types of `body` name: every identifier but a
/// field's name, an attribute's and a visibility's.
fn type_names(body: &str) -> BTreeSet<String> {
    let body: String = body
        .lines()
        .filter(|l| !l.trim_start().starts_with("#["))
        .collect::<Vec<_>>()
        .join("\n");
    let mut names = BTreeSet::new();
    for field in body.split(',') {
        let Some(colon) = field.find(':').filter(|&c| !field[c..].starts_with("::")) else {
            continue;
        };
        let ty = &field[colon + 1..];
        let mut word = String::new();
        for c in ty.chars().chain(std::iter::once(' ')) {
            if c.is_alphanumeric() || c == '_' {
                word.push(c);
            } else if !word.is_empty() {
                if !word.chars().next().unwrap().is_ascii_digit() {
                    names.insert(std::mem::take(&mut word));
                }
                word.clear();
            }
        }
    }
    names
}

/// The identifiers a struct's fields name that the closed list does not.
fn unlisted_field_names(source: &str, name: &str) -> Vec<String> {
    let body = struct_body(source, name).unwrap_or_else(|| panic!("no struct {name}"));
    type_names(&body)
        .into_iter()
        .filter(|n| !FIELD_NAMES.contains(&n.as_str()) && n != "pub" && n != "super")
        .collect()
}

#[test]
fn the_index_types_hold_only_the_doors_types_91() {
    let mut found = Vec::new();
    for (file, names) in TYPES {
        let source = read(file);
        for name in *names {
            for n in unlisted_field_names(&source, name) {
                found.push(format!("{file}: `{name}` names `{n}`"));
            }
        }
    }
    assert!(
        found.is_empty(),
        "outside the door's types:\n{}",
        found.join("\n")
    );
}

#[test]
fn no_file_but_the_door_makes_a_collection_or_a_copy_unlisted_91() {
    let mut found = Vec::new();
    for file in files() {
        found.extend(unlisted(&file, &read(&file)));
    }
    assert!(
        found.is_empty(),
        "made outside the door, on no row of ALLOWED:\n{}",
        found.join("\n")
    );
    // Every row of `ALLOWED` counts exactly the lines its file names it on.
    for (file, token, count, why) in ALLOWED {
        let named = raw_counts(&read(file))
            .into_iter()
            .find(|(t, _, _)| t == token)
            .map_or(0, |(_, n, _)| n);
        assert_eq!(named, *count, "{file}: `{token}` ({why}): a stale row");
    }
}

/// The read refuses what it is for, in a file with no row and in one with
/// rows: a planted `Vec` field, a planted `Vec::new()`, and a copy of the
/// element's bytes made by `into()`, the one line a reading of the door found
/// passing the read it replaces.
#[test]
fn the_reads_refuse_a_planted_collection_91() {
    let source = "pub(super) struct Held {\n    pub(super) a: u64,\n    b: Vec<u64>,\n}\n";
    assert_eq!(unlisted_field_names(source, "Held"), ["Vec"]);
    let source =
        "fn f() {\n    let x = Vec::new();\n}\n#[cfg(test)]\nfn g() {\n    let y = vec![1];\n}\n";
    let found = unlisted("index_bound.rs", source);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].contains("2: `let x = Vec::new();`"), "{found:?}");
    let index = read("index.rs");
    assert_eq!(unlisted("index.rs", &index), Vec::<String>::new());
    let planted = index.replacen(
        "    pub fn new() -> Self {\n",
        "    pub fn new() -> Self {\n        let _: Vec<u8> = body.raw.as_slice().into();\n",
        1,
    );
    assert_ne!(planted, index, "the plant took");
    let found = unlisted("index.rs", &planted);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(
        found[0].contains("`.into()` on 6 lines, 5 allowed"),
        "{found:?}"
    );
}
