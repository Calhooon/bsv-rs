//! Executable unwrap/expect sites, with per-file ceilings that may only fall, and `docs/ARCH-RULES.md` section 2's table equal to the ceilings.
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

mod arch_support;

// Counted on efe12e6, excluding comments, literals and cfg-gated test items.
// #78's original 276 also counted documentation and compound-cfg tests.
// A ceiling equals its file's count: a file under its ceiling, or gone, is red
// until the ceiling falls with it (#347).
const CEILINGS: &[(&str, usize)] = &[
    ("src/overlay/overlay_admin_token_template.rs", 3),
    ("src/primitives/hash.rs", 1), // the one keyed HMAC helper (#1327)
    ("src/primitives/p256.rs", 1), // sign_hash, its invariant at the site (#1327)
    ("src/transaction/beef_stream/decoder.rs", 23), // 24 until #347 found one gone; in beef_stream.rs until its split (#1187)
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

/// The first row where the table of section 2 of `docs/ARCH-RULES.md`
/// differs from `CEILINGS` (the file and its ceiling, row for row), or `None`.
fn first_differing_rules_row(rules: &str, ceilings: &[(&str, usize)]) -> Option<String> {
    let section = rules
        .split("\n## 2. ")
        .nth(1)
        .and_then(|rest| rest.split("\n## ").next())
        .unwrap_or("");
    let rows: Vec<(String, String)> = section
        .lines()
        .filter_map(|line| line.strip_prefix("| `src/"))
        .map(|rest| {
            let mut cells = rest.split('|');
            let file = format!(
                "src/{}",
                cells.next().unwrap_or("").trim().trim_end_matches('`')
            );
            (file, cells.next().unwrap_or("").trim().to_owned())
        })
        .collect();
    for at in 0..rows.len().max(ceilings.len()) {
        let row = rows.get(at);
        let ceiling = ceilings.get(at);
        let equal = match (row, ceiling) {
            (Some((file, count)), Some((path, value))) => {
                file == path && *count == value.to_string()
            }
            _ => false,
        };
        if !equal {
            let row = row.map_or("none".to_owned(), |(f, c)| format!("{f} {c}"));
            let ceiling = ceiling.map_or("none".to_owned(), |(f, c)| format!("{f} {c}"));
            return Some(format!(
                "docs/ARCH-RULES.md section 2, row {}: the document reads {row}, the test holds {ceiling}",
                at + 1
            ));
        }
    }
    None
}

fn rules_document() -> String {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("docs/ARCH-RULES.md");
    std::fs::read_to_string(path).expect("docs/ARCH-RULES.md reads")
}

#[test]
fn the_rules_table_of_ceilings_equals_the_tests() {
    let rules = rules_document();
    assert_eq!(first_differing_rules_row(&rules, CEILINGS), None);
}

#[test]
fn a_rules_row_that_differs_from_the_ceilings_is_named() {
    let rules = rules_document();
    let row = "| `src/wallet/key_deriver.rs` | 1 |";
    assert!(rules.contains(row), "the plant found no key deriver row");
    let changed = rules.replacen(row, "| `src/wallet/key_deriver.rs` | 2 |", 1);
    assert_eq!(
        first_differing_rules_row(&changed, CEILINGS).as_deref(),
        Some(
            "docs/ARCH-RULES.md section 2, row 5: the document reads src/wallet/key_deriver.rs 2, the test holds src/wallet/key_deriver.rs 1"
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
            "docs/ARCH-RULES.md section 2, row 5: the document reads src/planted.rs 1, the test holds src/wallet/key_deriver.rs 1"
        )
    );
}
