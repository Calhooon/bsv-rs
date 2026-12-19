//! The index's door (bsv-rs#91): every collection the streaming index holds
//! is a type of `src/transaction/beef_stream/door.rs`, whose storage is
//! private there, so each grow, shrink, rebuild and clone is judged by its
//! bytes before it asks the allocator. Two reads hold it:
//!
//! - the fields of the index's types name only the door's types, the types
//!   listed here (each heap-free or another listed type), and no standard
//!   collection: a closed list of the identifiers a field's type may name;
//! - the files that fold into the index (`FOLD`) make no collection and no
//!   boxed value of their own: none of the tokens of `RAW` stands in their
//!   code outside a test item, but for the rows of `ALLOWED`, each with its
//!   reason. Every other file under `beef_stream/` that names the ledger is a
//!   row of `OUTSIDE`, with its reason.
//!
//! What it refuses: a field of an index type that is a `Vec`, a `Box`, a
//! hashed or ordered table or any type not listed; a `Vec::`, `vec!`,
//! `Box::`, `.collect`, `.to_vec`, `with_capacity`, `into_boxed_slice`,
//! `.to_owned`, `String::`, `format!`, a hashed or ordered table or an
//! `.extend(` in a fold file; a new file naming the ledger that is in neither
//! list. What it cannot see, read by a person: an allocation inside a
//! callee in another file (the element's own parse, the sighash cache of a
//! spend check, both the element's, which `element_bytes` bounds), a
//! conversion by `.into()` or `From`, and a `.clone()` of a standard
//! collection reached through `Deref` (a door type's own `Clone` keeps its
//! room, which its ledger counts).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use std::collections::BTreeSet;
use std::path::Path;

const DIR: &str = "src/transaction/beef_stream";

/// The files whose code folds into the index.
const FOLD: &[&str] = &[
    "index.rs",
    "deferred.rs",
    "held.rs",
    "index_bound.rs",
    "rederive.rs",
    "atomic.rs",
];

/// The other files under `beef_stream/` that name the ledger, each with why
/// it is no fold file.
const OUTSIDE: &[(&str, &str)] = &[
    ("door.rs", "the door itself"),
    ("door_tests.rs", "the door's test-only parts"),
    ("held_tests.rs", "unit tests"),
    (
        "cursor.rs",
        "the cursor codec: builds the caller's value from its bytes, outside any step, through the door",
    ),
    (
        "held_cursor.rs",
        "the cursor codec of the held set: builds the caller's value, outside any step, through the door",
    ),
    (
        "verifier.rs",
        "the reader: leases the walk and copies the roots of a kept verdict through the ledger",
    ),
    ("../beef_stream.rs", "the index's fields, held by the field read"),
];

/// The tokens that make a collection or a boxed value.
const RAW: &[&str] = &[
    "Vec::",
    "vec!",
    "Box::",
    ".collect",
    ".to_vec",
    "with_capacity",
    "into_boxed_slice",
    ".to_owned",
    "String::",
    "format!",
    "SeededHash",
    "HashMap",
    "HashSet",
    "BTreeMap",
    "BTreeSet",
    "VecDeque",
    ".extend(",
];

/// A token a fold file may name, with its reason.
const ALLOWED: &[(&str, &str, &str)] = &[
    (
        "atomic.rs",
        "SeededHash",
        "the whole-BEEF reader's table of the same walk, no index collection",
    ),
    (
        "atomic.rs",
        "HashMap",
        "the whole-BEEF reader's table of the same walk, no index collection",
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

/// The raw tokens a file's code outside test items names, by line.
fn raw_tokens(file: &str, source: &str) -> Vec<String> {
    if test_only(source) {
        return Vec::new();
    }
    let mut found = Vec::new();
    for (n, line) in non_test_lines(&code(source)) {
        for token in RAW {
            let allowed = ALLOWED.iter().any(|(f, t, _)| *f == file && t == token);
            if line.contains(token) && !allowed {
                found.push(format!("{file}:{n}: `{token}` in `{}`", line.trim()));
            }
        }
    }
    found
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
fn the_fold_files_make_no_collection_of_their_own_91() {
    let mut found = Vec::new();
    for file in FOLD {
        found.extend(raw_tokens(file, &read(file)));
    }
    assert!(
        found.is_empty(),
        "made outside the door:\n{}",
        found.join("\n")
    );
    // Every row of `ALLOWED` still stands for a token its file names.
    for (file, token, why) in ALLOWED {
        let named = non_test_lines(&code(&read(file)))
            .iter()
            .any(|(_, l)| l.contains(token));
        assert!(named, "{file}: `{token}` ({why}) is named no more");
    }
}

#[test]
fn every_file_that_names_the_ledger_is_listed_91() {
    let mut seen = Vec::new();
    for entry in std::fs::read_dir(DIR).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|e| e == "rs") {
            seen.push(path.file_name().unwrap().to_string_lossy().into_owned());
        }
    }
    seen.push("../beef_stream.rs".into());
    let mut unlisted = Vec::new();
    for file in &seen {
        let source = read(file);
        let listed = FOLD.contains(&file.as_str()) || OUTSIDE.iter().any(|(f, _)| f == file);
        if source.contains("ledger") && !listed {
            unlisted.push(file.clone());
        }
    }
    assert!(
        unlisted.is_empty(),
        "name the ledger, unlisted: {unlisted:?}"
    );
    for (file, why) in OUTSIDE {
        assert!(
            read(file).contains("ledger"),
            "{file} ({why}) names no ledger"
        );
    }
}

/// The two reads refuse what they are for: a planted `Vec` field and a
/// planted `Vec::new()` in a fold.
#[test]
fn the_reads_refuse_a_planted_collection_91() {
    let source = "pub(super) struct Held {\n    pub(super) a: u64,\n    b: Vec<u64>,\n}\n";
    assert_eq!(unlisted_field_names(source, "Held"), ["Vec"]);
    let source =
        "fn f() {\n    let x = Vec::new();\n}\n#[cfg(test)]\nfn g() {\n    let y = vec![1];\n}\n";
    let found = raw_tokens("index.rs", source);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].contains("index.rs:2"), "{found:?}");
}
