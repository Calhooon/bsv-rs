//! #514, the design's step L1 (`docs/a8/design-514-large-form.md`, "What the
//! engine is asked today"): the number engine under `src/primitives/number/`
//! adds no panic of its own. Its non-test code holds no `panic!`,
//! `unreachable!`, `todo!`, `unimplemented!` and no run-time `assert!`,
//! `assert_eq!` or `assert_ne!` (a `debug_assert!` and a `const` assertion,
//! `const _: () = assert!(..)`, stand: the first is no release build's, the
//! second the compiler's); `unwrap` and `expect` are `arch_no_unwrap.rs`'s
//! rule, whose ceiling for these files is zero. A refusal of the engine is a
//! `TryReserveError` its caller maps to a decline; on wasm32 a panic is an
//! abort nobody can catch. Read by the shared tokenizer, so comments,
//! strings and `cfg(test)` items are not code; the `*_tests.rs` files are
//! the unit tests'.
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

mod arch_support;

/// The macros a site of the engine may not call.
const REFUSED: &[&str] = &[
    "panic",
    "unreachable",
    "todo",
    "unimplemented",
    "assert",
    "assert_eq",
    "assert_ne",
];

/// The engine's sites of a refused macro in `tokens`, as (line, name).
fn refused_sites(tokens: &[arch_support::Token<'_>]) -> Vec<(usize, String)> {
    (0..tokens.len())
        .filter(|&at| {
            !tokens[at].literal
                && REFUSED.contains(&tokens[at].text)
                && tokens.get(at + 1).is_some_and(|t| t.text == "!")
                // `const _: () = assert!(..)`: the compiler's assertion
                && !(tokens[at].text == "assert" && at > 0 && tokens[at - 1].text == "=")
        })
        .map(|at| (tokens[at].line, tokens[at].text.to_string()))
        .collect()
}

#[test]
fn the_number_engine_holds_no_panic_of_its_own_514() {
    let mut read = 0;
    let mut errors = Vec::new();
    for source in arch_support::sources() {
        if !source.path.starts_with("src/primitives/number/") || source.path.ends_with("_tests.rs")
        {
            continue;
        }
        read += 1;
        for (line, name) in refused_sites(&source.tokens()) {
            errors.push(format!("{}:{line}: {name}!", source.path));
        }
    }
    // the module, the engine and its three parts at least
    assert!(read >= 5, "{read} engine files read");
    assert!(
        errors.is_empty(),
        "panics in the engine:\n{}",
        errors.join("\n")
    );
}

#[test]
fn the_rule_finds_each_refused_macro_and_spares_the_compilers_514() {
    let planted = "fn f(x: u8) {\n    panic!(\"a\");\n    unreachable!();\n    todo!();\n    unimplemented!();\n    assert!(x > 0);\n    assert_eq!(x, 1);\n    assert_ne!(x, 2);\n}\n";
    let tokens = arch_support::code_tokens(planted, false);
    let found: Vec<String> = refused_sites(&tokens).into_iter().map(|(_, n)| n).collect();
    assert_eq!(found, REFUSED);
    let spared = "const _: () = assert!(1 == 1);\nfn g(x: u8) {\n    debug_assert!(x > 0);\n    // panic!(\"a comment\")\n    let _ = \"panic!()\";\n}\n";
    let tokens = arch_support::code_tokens(spared, false);
    assert!(
        refused_sites(&tokens).is_empty(),
        "{:?}",
        refused_sites(&tokens)
    );
}
