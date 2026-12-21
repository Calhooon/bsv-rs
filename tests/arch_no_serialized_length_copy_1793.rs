//! No production code reads a serialization's byte length by building and
//! discarding the whole serialization (bsv-rs #1793).
//!
//! `X.to_binary().len()` (and `X.to_hex().len()`) allocate a full copy of a
//! transaction's or script's serialization only to read its length. A
//! transaction reads its length from its fields with `wire_len`, and a script
//! from its cached bytes with `serialized_len`, each equal to the copy's length
//! (`wire_len_equals_serialized_len_1607`) without the allocation. The heap this
//! guards is pinned by `transaction_verify_length_read_heap_1793.rs`.
//!
//! This is a lexical guard over the shared source scanner
//! (`tests/arch_support/mod.rs`): comments, string literals and `#[cfg(test)]`
//! items supply no code token, and the tests that pin the copy's length against
//! the no-copy helpers (`*_tests.rs` files) are not production and are not read.
//! A length read reached through a helper of another name is outside it.
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

mod arch_support;

use arch_support::{code_tokens, Source};

/// The serialization doors whose length is read without a copy.
const COPYING_DOORS: [&str; 2] = ["to_binary", "to_hex"];

/// The files the guard must read: a scan that finds fewer read nothing.
const AT_LEAST: usize = 150;

/// The production source files: every `.rs` under `src/` that is not a test
/// module file. A `*_tests.rs` file pins the real serialization's length
/// against the no-copy helpers and is not production.
fn production_sources() -> Vec<Source> {
    arch_support::sources()
        .into_iter()
        .filter(|s| s.path.starts_with("src/") && !s.path.ends_with("_tests.rs"))
        .collect()
}

/// Every `X.to_binary().len()` / `X.to_hex().len()` in one file's code, by line.
fn copying_length_reads(source: &Source) -> Vec<String> {
    let tokens = code_tokens(&source.text, false);
    let mut hits = Vec::new();
    for (at, token) in tokens.iter().enumerate() {
        if token.literal || !COPYING_DOORS.contains(&token.text) {
            continue;
        }
        let tail = ["(", ")", ".", "len"];
        let matches = tail
            .iter()
            .enumerate()
            .all(|(k, want)| tokens.get(at + 1 + k).is_some_and(|t| &t.text == want));
        if matches {
            hits.push(format!(
                "{}:{}: `{}().len()` builds and discards a whole serialization to read its \
                 length; read it from the fields (`wire_len`) or the cached bytes \
                 (`serialized_len`) instead",
                source.path, token.line, token.text
            ));
        }
    }
    hits
}

#[test]
fn no_production_code_reads_a_serializations_length_by_copying_it_1793() {
    let sources = production_sources();
    assert!(
        sources.len() >= AT_LEAST,
        "read {} production source files, fewer than the {AT_LEAST} expected: the scan found \
         nothing",
        sources.len()
    );
    let mut errors: Vec<String> = sources.iter().flat_map(copying_length_reads).collect();
    errors.sort();
    assert!(
        errors.is_empty(),
        "a serialization is copied only to read its length:\n{}",
        errors.join("\n")
    );
}
