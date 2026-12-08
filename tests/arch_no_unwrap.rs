//! Executable unwrap/expect sites, with per-file ceilings that may only fall, and
//! `docs/ARCH-RULES.md` section 2's table and count equal to the ceilings.
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

mod arch_support;

use arch_support::rules;

// Counted on efe12e6, excluding comments, literals and cfg-gated test items.
// #78's original 276 also counted documentation and compound-cfg tests.
// A ceiling equals its file's count: a file under its ceiling, or gone, is red
// until the ceiling falls with it (#347).
const CEILINGS: &[(&str, usize)] = &[
    ("src/overlay/overlay_admin_token_template.rs", 3),
    ("src/primitives/hash.rs", 1), // the one keyed HMAC helper (#1327)
    ("src/primitives/p256.rs", 1), // sign_hash, its invariant at the site (#1327)
    ("src/wallet/key_deriver.rs", 1),
];

/// A ceiling entry above its file's count: the file gone or without a site
/// (delete the entry), or with fewer sites (lower the ceiling).
fn stale_ceilings(counts: &[(String, usize)], ceilings: &[(&str, usize)]) -> Vec<String> {
    let mut errors = Vec::new();
    for (file, ceiling) in ceilings {
        let count = counts
            .iter()
            .find(|(path, _)| path == file)
            .map_or(0, |(_, count)| *count);
        if count == 0 {
            errors.push(format!(
                "{file}: ceiling entry {ceiling} matches no unwrap/expect site; delete the entry"
            ));
        } else if count < *ceiling {
            errors.push(format!(
                "{file}: ceiling entry {ceiling} matches {count} unwrap/expect sites; lower its ceiling to {count}"
            ));
        }
    }
    errors
}

#[test]
fn unwrap_and_expect_counts_never_rise() {
    let mut errors = Vec::new();
    let mut counts = Vec::new();
    let mut total = 0;
    for source in arch_support::sources() {
        let tokens = source.tokens();
        let sites: Vec<_> = (0..tokens.len())
            .filter(|at| arch_support::is_call(&tokens, *at, &["unwrap", "expect"]))
            .collect();
        total += sites.len();
        counts.push((source.path.clone(), sites.len()));
        let ceiling = CEILINGS
            .iter()
            .find(|(file, _)| *file == source.path)
            .map_or(0, |(_, count)| *count);
        if sites.len() > ceiling {
            for at in sites {
                errors.push(format!(
                    "{}:{}: {} site; file exceeds ceiling {ceiling}",
                    source.path, tokens[at].line, tokens[at].text,
                ));
            }
        }
    }
    errors.extend(stale_ceilings(&counts, CEILINGS));
    assert!(errors.is_empty(), "{}", errors.join("\n"));
    println!(
        "production unwrap/expect: {total}; ceiling files: {}",
        CEILINGS.len()
    );
}

#[test]
fn scanner_keeps_code_after_test_modules_and_ignores_literal_text() {
    let source = r####"
// value.unwrap();
/* outer /* nested .expect("comment") */ comment */
const DOC: &str = r###"a quote \" .unwrap() #[cfg(test)] { }"###;
fn before() { value . unwrap (); }
#[cfg(test)] mod tests { fn test() { value.unwrap(); } }
fn after() { value.expect("production"); }
#[cfg(all(test, feature = "http"))]
mod http_tests { fn test() { value.unwrap(); } }
#[cfg(any(test, feature = "http"))]
fn also_production() { value.unwrap(); }
#[cfg(test)]
use test_support::Helper;
fn after_test_import() { value.unwrap(); }
fn raw_identifier() { value.r#unwrap(); }
"####;
    let tokens = arch_support::code_tokens(source, false);
    let sites: Vec<_> = (0..tokens.len())
        .filter(|at| arch_support::is_call(&tokens, *at, &["unwrap", "expect"]))
        .map(|at| tokens[at].line)
        .collect();
    assert_eq!(sites, [5, 7, 11, 14, 15]);
}

#[test]
fn a_stale_ceiling_entry_reads_red_naming_the_entry() {
    let counts = [
        ("src/kept.rs".to_owned(), 2),
        ("src/fallen.rs".to_owned(), 1),
    ];
    let errors = stale_ceilings(
        &counts,
        &[("src/kept.rs", 2), ("src/fallen.rs", 3), ("src/gone.rs", 1)],
    );
    assert_eq!(
        errors,
        [
            "src/fallen.rs: ceiling entry 3 matches 1 unwrap/expect sites; lower its ceiling to 1",
            "src/gone.rs: ceiling entry 1 matches no unwrap/expect site; delete the entry",
        ]
    );
}

/// The first row or count where section 2 of `docs/ARCH-RULES.md` differs from `CEILINGS`:
/// its table (the file and its ceiling, row for row), then the count of sites and files it
/// states, or `None`.
fn first_differing_rules_row(rules: &str, ceilings: &[(&str, usize)]) -> Option<String> {
    let section = rules::section(rules, "2.");
    let held: Vec<String> = ceilings
        .iter()
        .map(|(file, ceiling)| format!("{file} {ceiling}"))
        .collect();
    rules::first_differing_row("2.", &rules::row_pairs(section), &held).or_else(|| {
        let total: usize = ceilings.iter().map(|(_, ceiling)| ceiling).sum();
        let count = format!("**{total} sites in {} files**", ceilings.len());
        rules::first_missing_phrase("2.", section, &[count])
    })
}

#[test]
fn the_rules_table_of_ceilings_equals_the_tests() {
    let rules = rules::document();
    assert_eq!(first_differing_rules_row(&rules, CEILINGS), None);
}

#[test]
fn a_rules_row_that_differs_from_the_ceilings_is_named() {
    let rules = rules::document();
    let row = "| `src/wallet/key_deriver.rs` | 1 |";
    assert!(rules.contains(row), "the plant found no key deriver row");
    let changed = rules.replacen(row, "| `src/wallet/key_deriver.rs` | 2 |", 1);
    assert_eq!(
        first_differing_rules_row(&changed, CEILINGS).as_deref(),
        Some(
            "docs/ARCH-RULES.md section 2, row 4: the document reads src/wallet/key_deriver.rs 2, the test holds src/wallet/key_deriver.rs 1"
        )
    );
    let extra = rules.replacen(
        row,
        &format!("| `src/planted.rs` | 1 | planted |\n{row}"),
        1,
    );
    assert_eq!(
        first_differing_rules_row(&extra, CEILINGS).as_deref(),
        Some(
            "docs/ARCH-RULES.md section 2, row 4: the document reads src/planted.rs 1, the test holds src/wallet/key_deriver.rs 1"
        )
    );
    let total: usize = CEILINGS.iter().map(|(_, ceiling)| ceiling).sum();
    let count = format!("**{total} sites in {} files**", CEILINGS.len());
    let recount = rules.replacen(
        &count,
        &format!("**{} sites in {} files**", total + 1, CEILINGS.len()),
        1,
    );
    assert_ne!(recount, rules, "the plant found no count");
    assert_eq!(
        first_differing_rules_row(&recount, CEILINGS),
        Some(format!(
            "docs/ARCH-RULES.md section 2: the document does not read `{count}`"
        ))
    );
    let stale = format!("**{} sites in {} files**", total + 1, CEILINGS.len());
    let doubled = rules.replacen(&count, &format!("{count}, once {stale}"), 1);
    assert_ne!(doubled, rules, "the plant found no count");
    assert_eq!(
        first_differing_rules_row(&doubled, CEILINGS),
        Some(format!(
            "docs/ARCH-RULES.md section 2: the document reads `{stale}` beside `{count}`"
        ))
    );
}

/// The streaming BEEF reader's files, each with the panic macros it may hold.
/// The reader reads bytes from outside; its decoder types a field read in one
/// shape apart from a field read in another, so each `match` over the state and
/// its field kinds is exhaustive with no fallback arm (#1320). A file of the
/// reader that is not listed may hold none, a panic macro added to any of them
/// is red here, as an `unwrap` or `expect` is above, and a file under its
/// ceiling is red until the ceiling falls with it. `assert!` and its kin,
/// slice indexing and arithmetic overflow are outside this scan.
const PANIC_MACRO_CEILINGS: &[(&str, usize)] = &[
    ("src/transaction/beef_stream.rs", 0),
    ("src/transaction/beef_stream/decoder.rs", 0),
    ("src/transaction/beef_stream/index.rs", 1), // `fold_one`'s BUMP arm (#1320)
    ("src/transaction/beef_stream/verifier.rs", 1), // `step`'s `Timed::Paused` arm (#1320)
];

/// Whether `path` is a file of the streaming BEEF reader outside its tests.
fn is_stream_reader_file(path: &str) -> bool {
    let reader = path == "src/transaction/beef_stream.rs"
        || path.starts_with("src/transaction/beef_stream/");
    let test =
        path.ends_with("_tests.rs") || path.ends_with("/tests.rs") || path.contains("_tests/");
    reader && !test
}

/// The errors of the reader's files against their ceilings: a count above its
/// ceiling names each line, a count under it asks the ceiling to fall, and a
/// listed file that is not a source of the reader is named.
fn panic_macro_errors(counts: &[(String, Vec<usize>)], ceilings: &[(&str, usize)]) -> Vec<String> {
    let mut errors = Vec::new();
    for (file, lines) in counts {
        let ceiling = ceilings
            .iter()
            .find(|(path, _)| path == file)
            .map_or(0, |(_, ceiling)| *ceiling);
        if lines.len() > ceiling {
            for line in lines {
                errors.push(format!(
                    "{file}:{line}: a panic macro; the file's ceiling is {ceiling}"
                ));
            }
        } else if lines.len() < ceiling {
            errors.push(format!(
                "{file}: ceiling entry {ceiling} matches {} panic macros; lower its ceiling to {}",
                lines.len(),
                lines.len()
            ));
        }
    }
    for (file, _) in ceilings {
        if !counts.iter().any(|(path, _)| path == file) {
            errors.push(format!("{file}: no such source; move its entry with it"));
        }
    }
    errors
}

/// The lines of the panic macro calls in `tokens` (`panic!`, `unreachable!`,
/// `todo!`, `unimplemented!`).
fn panic_macro_lines(tokens: &[arch_support::Token<'_>]) -> Vec<usize> {
    (0..tokens.len())
        .filter(|at| {
            matches!(
                tokens[*at].text,
                "panic" | "unreachable" | "todo" | "unimplemented"
            ) && tokens.get(at + 1).is_some_and(|t| t.text == "!")
        })
        .map(|at| tokens[at].line)
        .collect()
}

#[test]
fn the_streaming_reader_holds_its_panic_macro_ceilings_1320() {
    let counts: Vec<(String, Vec<usize>)> = arch_support::sources()
        .iter()
        .filter(|source| is_stream_reader_file(&source.path))
        .map(|source| (source.path.clone(), panic_macro_lines(&source.tokens())))
        .collect();
    let errors = panic_macro_errors(&counts, PANIC_MACRO_CEILINGS);
    assert!(errors.is_empty(), "{}", errors.join("\n"));
}

#[test]
fn a_reader_file_over_or_under_its_panic_macro_ceiling_reads_red_1320() {
    let counts = [
        ("src/transaction/beef_stream/held.rs".to_owned(), vec![7]),
        (
            "src/transaction/beef_stream/unlisted.rs".to_owned(),
            vec![3],
        ),
        ("src/transaction/beef_stream/fallen.rs".to_owned(), vec![]),
        ("src/transaction/beef_stream/clean.rs".to_owned(), vec![]),
    ];
    let errors = panic_macro_errors(
        &counts,
        &[
            ("src/transaction/beef_stream/held.rs", 1),
            ("src/transaction/beef_stream/fallen.rs", 1),
            ("src/transaction/beef_stream/gone.rs", 0),
        ],
    );
    assert_eq!(
        errors,
        [
            "src/transaction/beef_stream/unlisted.rs:3: a panic macro; the file's ceiling is 0",
            "src/transaction/beef_stream/fallen.rs: ceiling entry 1 matches 0 panic macros; lower its ceiling to 0",
            "src/transaction/beef_stream/gone.rs: no such source; move its entry with it",
        ]
    );
    assert!(is_stream_reader_file(
        "src/transaction/beef_stream/index.rs"
    ));
    assert!(is_stream_reader_file("src/transaction/beef_stream.rs"));
    assert!(!is_stream_reader_file(
        "src/transaction/beef_stream/cursor_ranges_tests/held.rs"
    ));
    assert!(!is_stream_reader_file(
        "src/transaction/beef_stream/rederive_tests.rs"
    ));
    assert!(!is_stream_reader_file("src/transaction/beef_stream_x.rs"));
}

#[test]
fn the_panic_macro_scan_reads_calls_and_not_names_or_text() {
    let source = r#"
fn a() { unreachable!("x"); }
// panic!("comment")
const T: &str = "todo!()";
fn panic() {}
fn b() { std::panic!("y"); }
#[cfg(test)] mod tests { fn t() { unimplemented!(); } }
fn c() { todo!() }
"#;
    let tokens = arch_support::code_tokens(source, false);
    assert_eq!(panic_macro_lines(&tokens), [2, 6, 8]);
}
