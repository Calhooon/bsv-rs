//! #514: the files that compare the number engine with its oracle read the
//! oracle's side ("today's") from `num-bigint` alone. `BigNumber` is on the
//! crate-private `Int`, the engine the comparison judges, so a test that read
//! today's side through `BigNumber` would pass any fault of `Int`: each of
//! four rounds of reading found one more such test. This pin refuses the
//! identifier `BigNumber` in the code of every file of the set (comments and
//! string literals are not code), save the places of `ALLOWED`, where
//! `BigNumber` is the subject under test and never the side it is judged by,
//! each at the count it holds today and with its reason.
//!
//! The set: the number module's tests and their oracle's reader, the
//! interpreter's number tests and the engines' differential door, the
//! differential tests of `BigNumber` on the two engines, and the fuzz targets
//! and corpus generators that compare a number engine with its oracle. Two
//! parts of the set are held complete by discovery: every `*_tests.rs` of
//! `src/primitives/number/` and every fuzz target whose code names
//! `num_bigint` or a door of the number engine is a member; the other files
//! are named by hand.
//!
//! The reader of code is its own, not `arch_support`'s: that scanner skips the
//! items under `cfg(test)`, and every file of the set is test code.

use std::fs;

fn read(path: &str) -> String {
    fs::read_to_string(path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// Every file that compares the engine with its oracle.
const SET: &[&str] = &[
    // the number module's tests, and the reader their oracle reads through
    "src/primitives/number/number_tests.rs",
    "src/primitives/number/differential_tests.rs",
    "tests/support/script_bytes_big_514.rs",
    // the oracle of the two differential doors, the fuzz targets' and the unit tests'
    "tests/support/number_oracle_514.rs",
    "src/primitives/number/large_tests.rs",
    "src/primitives/number/powers_tests.rs",
    // the interpreter's number tests, and the engines' differential door
    "src/script/spend/num_int_tests.rs",
    "src/script/spend/num_int.rs",
    // the engine's own differential door (`fuzz_number_engine`'s)
    "src/primitives/number/large/door.rs",
    // `BigNumber` on `Int` against `BigNumber` built over `BigInt`
    "src/primitives/bignum_differential_tests.rs",
    // the fuzz targets that compare a number engine, and their seeds' writers
    "fuzz/fuzz_targets/fuzz_script_numbers.rs",
    "fuzz/fuzz_targets/fuzz_script_numbers_long.rs",
    "fuzz/fuzz_targets/fuzz_bignumber_readers.rs",
    "fuzz/fuzz_targets/fuzz_number_engine.rs",
    "fuzz/corpus-gen/src/bignumber_readers.rs",
    "fuzz/corpus-gen/src/number_engine.rs",
];

/// The places where `BigNumber` is the subject under test: the file, the
/// count of the identifier in its code, and why it is no oracle there.
const ALLOWED: &[(&str, usize, &str)] = &[
    (
        "src/primitives/number/powers_tests.rs",
        12,
        "the doors under test, `BigNumber::mod_pow`'s refusal of a zero modulus \
         and a negative exponent ahead of the engine, whose today's side is \
         `num-bigint`'s own `modpow`, which panics on each; and the doors whose \
         result's size an argument sets, held to unwind on a size past a \
         vector's reach as `num-bigint`'s vectors did, `pow` with nothing \
         reserved first (#1520)",
    ),
    (
        "src/primitives/number/large_tests.rs",
        4,
        "a path under test, `BigNumber`'s public operations on `Int` (the \
         design's section 3.2); today's side is `num-bigint`'s own value and \
         the plain oracle written in the file",
    ),
    (
        "src/primitives/bignum_differential_tests.rs",
        45,
        "the type under test, `BigNumber` on `Int`; today's side is `Oracle`, \
         `bignum.rs` built again over `BigInt` (`bignum_oracle.rs`)",
    ),
    (
        "fuzz/fuzz_targets/fuzz_bignumber_readers.rs",
        10,
        "the readers under test, `BigNumber`'s on `Int`; today's side is \
         `num-bigint`'s own readers",
    ),
    (
        "fuzz/corpus-gen/src/bignumber_readers.rs",
        16,
        "the seeds' writer: `BigNumber` there writes a target's inputs and \
         answers no comparison, so it is no side of one; the seeds' bytes are \
         held by `tests/fuzz_corpus_regenerates_802.rs`",
    ),
];

/// The text of `source` with comments, string literals and character
/// literals blanked, so what is left is code.
fn code_of(source: &str) -> String {
    let b = source.as_bytes();
    let mut out = String::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'/' if b.get(i + 1) == Some(&b'/') => {
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if b.get(i + 1) == Some(&b'*') => {
                let mut depth = 0usize;
                while i < b.len() {
                    if b[i] == b'/' && b.get(i + 1) == Some(&b'*') {
                        depth += 1;
                        i += 2;
                    } else if b[i] == b'*' && b.get(i + 1) == Some(&b'/') {
                        depth -= 1;
                        i += 2;
                        if depth == 0 {
                            break;
                        }
                    } else {
                        i += 1;
                    }
                }
                out.push(' ');
            }
            b'r' if (b.get(i + 1) == Some(&b'"') || b.get(i + 1) == Some(&b'#'))
                && (i == 0 || !(b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_')) =>
            {
                let mut j = i + 1;
                let mut hashes = 0;
                while b.get(j) == Some(&b'#') {
                    hashes += 1;
                    j += 1;
                }
                if b.get(j) != Some(&b'"') {
                    out.push('r');
                    i += 1;
                    continue;
                }
                j += 1;
                let close: Vec<u8> = std::iter::once(b'"')
                    .chain(std::iter::repeat_n(b'#', hashes))
                    .collect();
                while j < b.len() && !b[j..].starts_with(&close) {
                    j += 1;
                }
                i = j + close.len();
                out.push_str("\"\"");
            }
            b'"' => {
                i += 1;
                while i < b.len() && b[i] != b'"' {
                    i += if b[i] == b'\\' { 2 } else { 1 };
                }
                i += 1;
                out.push_str("\"\"");
            }
            b'\'' => {
                // a character literal (`'"'`, `'\''`, `'\u{..}'`), else a lifetime
                if b.get(i + 1) == Some(&b'\\') {
                    // past the quote, the backslash and the escaped character
                    let mut j = i + 3;
                    while j < b.len() && b[j] != b'\'' {
                        j += 1;
                    }
                    i = j + 1;
                    out.push_str("' '");
                } else if b.get(i + 2) == Some(&b'\'') {
                    i += 3;
                    out.push_str("' '");
                } else {
                    out.push('\'');
                    i += 1;
                }
            }
            c => {
                out.push(c as char);
                i += 1;
            }
        }
    }
    out
}

/// The count of the identifier `BigNumber` in `code`, a whole word.
fn uses(code: &str) -> usize {
    let word = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    let b = code.as_bytes();
    code.match_indices("BigNumber")
        .filter(|(at, m)| {
            let before = at.checked_sub(1).map(|p| b[p]);
            let after = b.get(at + m.len()).copied();
            !before.is_some_and(word) && !after.is_some_and(word)
        })
        .count()
}

#[test]
fn no_file_that_compares_the_two_engines_reads_today_s_side_through_bignumber_514() {
    for path in SET {
        let found = uses(&code_of(&read(path)));
        let allowed = ALLOWED
            .iter()
            .find(|(p, _, _)| p == path)
            .map_or(0, |(_, n, _)| *n);
        assert_eq!(
            found, allowed,
            "{path} names `BigNumber` {found} times in its code where {allowed} are \
             allowed: `BigNumber` is on `Int`, so today's side is \
             read from `num-bigint`'s `BigInt` alone (a use where `BigNumber` is the \
             subject under test is a row of `ALLOWED`, with its reason)"
        );
    }
}

#[test]
fn every_allowed_place_is_of_the_set_and_gives_its_reason_514() {
    for (path, count, reason) in ALLOWED {
        assert!(SET.contains(path), "{path} is allowed but not of the set");
        assert!(*count > 0, "{path} is allowed no use");
        assert!(reason.len() > 40, "{path} gives no reason");
    }
}

#[test]
fn every_number_test_file_is_of_the_set_514() {
    for entry in fs::read_dir("src/primitives/number").expect("the number module") {
        let path = entry.expect("an entry").path();
        let path = path.to_str().expect("a UTF-8 path").replace('\\', "/");
        if path.ends_with("_tests.rs") {
            assert!(SET.contains(&path.as_str()), "{path} is not of the set");
        }
    }
}

#[test]
fn every_fuzz_target_that_compares_a_number_engine_is_of_the_set_514() {
    // a target that reads the oracle (`num_bigint`) or a door of the engine
    // and its oracle compares the two
    let mut found = 0;
    for entry in fs::read_dir("fuzz/fuzz_targets").expect("the fuzz targets") {
        let path = entry.expect("an entry").path();
        if path.extension().is_none_or(|e| e != "rs") {
            continue;
        }
        let path = path.to_str().expect("a UTF-8 path").replace('\\', "/");
        let code = code_of(&read(&path));
        if code.contains("num_bigint") || code.contains("number_engine_") {
            assert!(SET.contains(&path.as_str()), "{path} is not of the set");
            found += 1;
        }
    }
    assert_eq!(found, 4, "the targets that compare a number engine");
}

#[test]
fn the_reader_of_code_sees_a_use_and_not_a_mention_514() {
    let source = "// BigNumber\n/* BigNumber /* BigNumber */ */\nlet s = \"BigNumber\";\n\
                  let c = '\"'; let r = r#\"BigNumber\"#;\nlet q = ('\\'','\"');\n\
                  let x = BigNumber::zero();\n\
                  let y: BigNumberish = 1; fn f<'a>() {}\n";
    assert_eq!(uses(&code_of(source)), 1);
}
