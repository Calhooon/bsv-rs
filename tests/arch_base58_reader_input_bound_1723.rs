//! Every Base58 reader door of a fixed-length value bounds its input length
//! (#1723).
//!
//! `from_base58`, `from_base58_check` and `from_base58_check_with_prefix_length`
//! accept a string of any length, so a door that reads a value of a known
//! decoded length calls the bounded `from_base58_at_most` /
//! `from_base58_check_at_most` instead, which refuse a string too long to be
//! that value. Any other call to an unbounded reader under `src/` is a finding,
//! save the enumerated allowlist (the definitions, the general decoder with no
//! fixed length, and the one reader that bounds its own input before it
//! splits). The list only shrinks. Read from the source, lexically
//! (`arch_support`).
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

mod arch_support;

use std::collections::BTreeSet;

/// The unbounded Base58 readers: each accepts a string of any length.
const FORBIDDEN: &[&str] = &[
    "from_base58",
    "from_base58_check",
    "from_base58_check_with_prefix_length",
];

/// The files allowed to call an unbounded reader, each with the reason it reads
/// no value of a fixed decoded length. This list only shrinks.
const ALLOWED: &[&str] = &[
    // Defines the readers and the bounded `*_at_most` variants.
    "src/primitives/encoding.rs",
    // The general decoder reads a value of no fixed length, so a length bound
    // here would refuse a valid input.
    "src/compat/base58.rs",
    // Bounds the whole string at MAX_POINT_STRING_LENGTH before it splits and
    // reads the coordinates, so its input is already bounded.
    "src/primitives/bsv/polynomial.rs",
];

/// `file:line` of every call to an unbounded Base58 reader in `source`: a
/// forbidden identifier token immediately followed by `(`. The bounded
/// `*_at_most` variants are different identifiers and never match.
fn unbounded_calls(source: &arch_support::Source) -> Vec<String> {
    let tokens = source.tokens();
    let mut hits = Vec::new();
    for pair in tokens.windows(2) {
        if FORBIDDEN.contains(&pair[0].text) && pair[1].text == "(" {
            hits.push(format!("{}:{}", source.path, pair[0].line));
        }
    }
    hits
}

#[test]
fn every_base58_reader_outside_the_allowlist_bounds_its_input_length() {
    let sources = arch_support::sources();

    let paths: BTreeSet<&str> = sources.iter().map(|s| s.path.as_str()).collect();
    for allowed in ALLOWED {
        assert!(
            paths.contains(allowed),
            "an allowlisted file is gone; the list is stale: {allowed}"
        );
    }

    let mut findings = Vec::new();
    let mut allowed_hits = 0usize;
    for source in &sources {
        if source.path.ends_with("_tests.rs") {
            continue;
        }
        let hits = unbounded_calls(source);
        if ALLOWED.contains(&source.path.as_str()) {
            allowed_hits += hits.len();
        } else {
            findings.extend(hits);
        }
    }

    // The matcher works: it finds the calls in the allowlisted definitions and
    // the readers that bound their own input, so an empty finding list is a
    // real result, not an empty scan.
    assert!(
        allowed_hits > 0,
        "the scan found no unbounded Base58 call even in the allowlist; the matcher is broken"
    );
    assert!(
        findings.is_empty(),
        "a Base58 reader outside the allowlist does not bound its input length; call \
         `from_base58_at_most` / `from_base58_check_at_most` with the door's decoded length, or \
         add the file to ALLOWED with its reason:\n{}",
        findings.join("\n")
    );
}
