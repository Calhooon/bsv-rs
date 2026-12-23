//! The Extended Format has one reader. Every public door that reads one
//! (an `fn from_..ef..` under `src/`, an enumerated list that only
//! shrinks) reads through `Transaction::read_ef` or through another door of
//! the list, holding no reader of its own; and no door, and no other site
//! under `src/`, builds a run of default outputs to hold an input's one spent
//! output at `source_output_index`. The reader holds that output aside on the
//! input (`TransactionInput::source_output`), as the Go SDK does. A new EF
//! door, a reader of its own, or any site that builds a run of default outputs
//! in any spelling is a finding.
//! Read from the source, lexically (`arch_support`).
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

mod arch_support;

/// `(file, door, what it reads through)`.
const DOORS: &[(&str, &str, &str)] = &[
    (
        "src/transaction/transaction/reader.rs",
        "from_ef",
        "Self::read_ef(ef)",
    ),
    (
        "src/transaction/transaction/reader.rs",
        "from_hex_ef",
        "Self::from_ef(&bin)",
    ),
];

/// The code of a file: doc and line comments dropped, a test file skipped.
fn code(text: &str) -> String {
    text.lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The body of `fn name(` in `code`, its braces matched, or `None`.
fn body<'a>(code: &'a str, name: &str) -> Option<&'a str> {
    let at = code.find(&format!("fn {name}("))?;
    let open = at + code[at..].find('{')?;
    let mut depth = 0usize;
    for (offset, c) in code[open..].char_indices() {
        match c {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(&code[open..=open + offset]);
                }
            }
            _ => {}
        }
    }
    None
}

fn production() -> Vec<(String, String)> {
    arch_support::sources()
        .into_iter()
        .filter(|source| !source.path.ends_with("_tests.rs"))
        .map(|source| (source.path, code(&source.text)))
        .collect()
}

/// Every `fn from_..ef..(`: a name that starts `from_` and holds `ef` as a
/// word of its own.
fn ef_doors(code: &str) -> Vec<String> {
    let mut found = Vec::new();
    for piece in code.split("fn from_").skip(1) {
        let name: String = piece
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        if piece[name.len()..].starts_with('(') && name.split('_').any(|word| word == "ef") {
            found.push(format!("from_{name}"));
        }
    }
    found
}

#[test]
fn every_ef_door_is_listed_and_reads_through_the_one_reader() {
    let sources = production();
    let mut found: Vec<(String, String)> = Vec::new();
    for (path, code) in &sources {
        for door in ef_doors(code) {
            found.push((path.clone(), door));
        }
    }
    found.sort();
    let mut listed: Vec<(String, String)> = DOORS
        .iter()
        .map(|(file, door, _)| (file.to_string(), door.to_string()))
        .collect();
    listed.sort();
    assert_eq!(
        found, listed,
        "an EF door appeared or went; list it with what it reads through"
    );
    for (file, door, through) in DOORS {
        let (_, code) = sources
            .iter()
            .find(|(path, _)| path == file)
            .expect("the door's file");
        let body = body(code, door).expect("the door's body");
        assert!(
            body.contains(through),
            "{file}: `{door}` reads through `{through}`"
        );
        assert!(
            !body.contains("Reader::new"),
            "{file}: `{door}` holds a reader of its own"
        );
    }
}

/// The places in `code` that build a run of outputs in any spelling: a
/// repeat `vec![TransactionOutput::..; n]` (a `;` inside the brackets) or a
/// `resize` with an output (an empty output written
/// `TransactionOutput::new(0, LockingScript::new())` builds the same run as
/// `TransactionOutput::default()`, so both spellings are caught). Inside an
/// `impl` of `TransactionOutput` the name is written `Self` (`use_self` is
/// denied), so each `Self` is read as the type its `impl` stands for.
fn output_runs(code: &str) -> Vec<usize> {
    let mut lines = Vec::new();
    let code = arch_support::with_self_named(code);
    for (line, text) in code.lines().enumerate() {
        let squeezed: String = text.split_whitespace().collect();
        let repeat = squeezed
            .match_indices("vec![TransactionOutput::")
            .any(|(at, _)| {
                let mut depth = 0i32;
                for c in squeezed[at + 5..].chars() {
                    match c {
                        '(' | '[' | '{' => depth += 1,
                        ')' | '}' => depth -= 1,
                        ']' if depth == 0 => return false,
                        ']' => depth -= 1,
                        ';' if depth == 0 => return true,
                        _ => {}
                    }
                }
                false
            });
        let resized = squeezed.contains("resize") && squeezed.contains("TransactionOutput::");
        if repeat || resized {
            lines.push(line + 1);
        }
    }
    lines
}

/// No site under `src/` builds a run of outputs to hold one spent output at an
/// index: the spent output is held aside on the input, so nothing is sized to
/// `source_output_index`.
#[test]
fn no_site_builds_a_run_of_outputs_in_any_spelling() {
    let sources = production();
    let mut sites: Vec<String> = Vec::new();
    for (path, code) in &sources {
        for line in output_runs(code) {
            sites.push(format!("{path}:{line}"));
        }
    }
    assert!(
        sites.is_empty(),
        "no site builds a run of default outputs; the spent output is held aside: {sites:?}"
    );
}

/// The run is found in each spelling, the one a `TransactionOutput`'s own
/// `impl` writes among them (`Self`, where `use_self` is denied); a `Self`
/// of another type, and a list that is no run, are passed.
#[test]
fn a_run_of_outputs_is_found_in_each_spelling_1334() {
    for refused in [
        "let outs = vec![TransactionOutput::default(); n];",
        "outs.resize(n, TransactionOutput::new(0, LockingScript::new()));",
        "impl TransactionOutput { fn run(n: usize) -> Vec<Self> { vec![Self::default(); n] } }",
        "impl Default for TransactionOutput { fn pad(o: &mut Vec<Self>) { o.resize(3, Self::default()) } }",
    ] {
        assert_eq!(output_runs(refused), [1], "{refused}");
    }
    for passed in [
        "let outs = vec![TransactionOutput::default(), TransactionOutput::default()];",
        "impl Other { fn run(n: usize) -> Vec<Self> { vec![Self::default(); n] } }",
        "impl From<TransactionOutput> for Other { fn pad(o: &mut Vec<Self>) { o.resize(3, Self::default()) } }",
        "trait Run: Sized { fn run(n: usize) -> Vec<Self> { vec![Self::default(); n] } }",
    ] {
        assert_eq!(output_runs(passed), [0usize; 0], "{passed}");
    }
}
