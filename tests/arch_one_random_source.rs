//! Every draw of the library goes through one crate-private module, `primitives::random` (#1338).
//!
//! This crate draws private keys, nonces, key IDs, IVs, seeds and serial numbers. Each draw reads
//! the platform's source through `getrandom`, from `src/primitives/random.rs` alone, so the
//! source, its failure and its wasm32 feature are one place's. This guard reads the manifest and
//! every file under `src/` as text (no cargo, no network) and holds:
//!
//! - the manifest: `getrandom` is a normal dependency with `wasm_js` on every build (so a wasm32
//!   build without the crate's `wasm` feature still builds), and `rand` is a development
//!   dependency alone, so no library code compiles that names it;
//! - the sources: no file under `src/` but the module and its unit tests names `getrandom`,
//!   `rand_core`, `rand_chacha`, `OsRng`, `ThreadRng`, `thread_rng` or `SysRng`, and a file that
//!   names `rand` is a row of `SEEDED`, a file compiled only for tests (or one whose `rand` sits in
//!   its `#[cfg(test)]` module), where it names the seeded generator's items alone (`StdRng`,
//!   `SeedableRng`, `RngExt`, `seq`), never a draw from the platform.
//!
//! The bound: a lexical guard over identifiers in the text, comments included (a comment that
//! names a random crate is a change of this list too); a draw reached through another path
//! (a crate re-exporting a source under another name, a dependency that draws for itself, as the
//! curves' signing does not: it is RFC 6979, deterministic) is outside it.
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

mod arch_support;

/// The one module, and its unit tests.
const MODULE: [&str; 2] = ["src/primitives/random.rs", "src/primitives/random_tests.rs"];

/// Names a file outside the module never holds.
const SOURCE_NAMES: [&str; 7] = [
    "getrandom",
    "rand_core",
    "rand_chacha",
    "OsRng",
    "ThreadRng",
    "thread_rng",
    "SysRng",
];

/// The files that name `rand`, each compiled for tests alone, with the generated inputs it seeds.
const SEEDED: [(&str, &str); 9] = [
    (
        "src/overlay/historian.rs",
        "its `#[cfg(test)]` module's random ancestries",
    ),
    (
        "src/transaction/beef/equivalence_tests.rs",
        "the generated BEEF sequences",
    ),
    (
        "src/transaction/beef/proof_fold_tests.rs",
        "the generated bundles",
    ),
    (
        "src/transaction/beef/proof_fold_trim_tests.rs",
        "the generated blocks",
    ),
    (
        "src/transaction/beef_stream/held_tests.rs",
        "the generated BEEFs and the steps paused and resumed",
    ),
    (
        "src/transaction/merkle_path_batch_tests.rs",
        "the generated proofs",
    ),
    (
        "src/transaction/merkle_path_linear_tests.rs",
        "the generated paths",
    ),
    (
        "src/transaction/merkle_path_shared_tests.rs",
        "the generated proofs of one verification",
    ),
    (
        "src/wallet/validation/crypto_der_tests.rs",
        "the generated signature shapes",
    ),
];

/// What a seeded file may name after `rand::`.
const SEEDED_ITEMS: [&str; 4] = ["rngs::StdRng", "SeedableRng", "RngExt", "seq::"];

/// Every `rand::...` path in a text, as the identifier run after `rand::` (and `{...}` groups).
fn rand_paths(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = text.as_bytes();
    let mut at = 0;
    while let Some(found) = text[at..].find("rand::") {
        let start = at + found;
        let ident_before = start > 0 && {
            let c = bytes[start - 1];
            c.is_ascii_alphanumeric() || c == b'_'
        };
        let rest = &text[start + "rand::".len()..];
        // A path's run of identifiers and `::`; a `{...}` group taken whole.
        let mut end = 0;
        let chars: Vec<char> = rest.chars().collect();
        while end < chars.len() {
            let c = chars[end];
            if c.is_ascii_alphanumeric() || c == '_' || c == ':' {
                end += 1;
            } else if c == '{' {
                end = chars[end..]
                    .iter()
                    .position(|&c| c == '}')
                    .map_or(chars.len(), |p| end + p + 1);
                break;
            } else {
                break;
            }
        }
        let end: usize = chars[..end].iter().map(|c| c.len_utf8()).sum();
        if !ident_before {
            out.push(rest[..end].trim().to_string());
        }
        at = start + "rand::".len();
    }
    out
}

/// Whether `word` stands in `text` as a whole identifier.
fn names(text: &str, word: &str) -> bool {
    text.match_indices(word).any(|(i, _)| {
        let before = text[..i].chars().next_back();
        let after = text[i + word.len()..].chars().next();
        let ident = |c: Option<char>| c.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        !ident(before) && !ident(after)
    })
}

/// The refusals of one file's text.
fn file_errors(path: &str, text: &str) -> Vec<String> {
    if MODULE.contains(&path) {
        return Vec::new();
    }
    let mut errors = Vec::new();
    for word in SOURCE_NAMES {
        if names(text, word) {
            errors.push(format!(
                "{path}: names `{word}`: every draw goes through `primitives::random`"
            ));
        }
    }
    let seeded = SEEDED.iter().any(|(file, _)| *file == path);
    let mentions_rand = names(text, "rand");
    if mentions_rand && !seeded {
        errors.push(format!(
            "{path}: names `rand`, and is no row of SEEDED: every draw goes through `primitives::random`"
        ));
    }
    if seeded {
        for item in rand_paths(text) {
            let (prefix, group) = match item.find('{') {
                Some(open) => (&item[..open], item[open + 1..].trim_end_matches('}')),
                None => ("", item.as_str()),
            };
            let parts: Vec<String> = group
                .split(',')
                .map(str::trim)
                .filter(|p| !p.is_empty())
                .map(|p| format!("{prefix}{p}"))
                .collect();
            for part in parts {
                if !SEEDED_ITEMS.iter().any(|allowed| part.starts_with(allowed)) {
                    errors.push(format!(
                        "{path}: names `rand::{part}`: a seeded file names the seeded generator's items alone"
                    ));
                }
            }
        }
    }
    errors
}

#[test]
fn no_file_under_src_but_the_module_names_a_random_source() {
    let mut errors = Vec::new();
    let mut seen = Vec::new();
    for source in arch_support::sources() {
        let path = format!("src/{}", source.path.trim_start_matches("src/"));
        errors.extend(file_errors(&path, &source.text));
        if names(&source.text, "rand") {
            seen.push(path);
        }
    }
    for (file, reason) in SEEDED {
        assert_ne!(reason, "");
        if !seen.iter().any(|p| p == file) {
            errors.push(format!(
                "SEEDED names {file}, which names no `rand`: drop the row"
            ));
        }
    }
    assert!(errors.is_empty(), "{}", errors.join("\n"));
}

#[test]
fn the_module_is_the_one_reader_of_the_source() {
    let text = arch_support::read(MODULE[0]);
    assert!(
        text.contains("getrandom::fill(dest)"),
        "{}: the module reads the source through `getrandom::fill`",
        MODULE[0]
    );
    let lines = text.matches("getrandom::fill").count();
    assert_eq!(lines, 1, "{}: one read of the source", MODULE[0]);
}

#[test]
fn the_manifest_sets_wasm_js_always_and_keeps_rand_for_tests() {
    let manifest = arch_support::read("Cargo.toml");
    let section = |name: &str| -> String {
        let start = manifest
            .find(&format!("\n[{name}]\n"))
            .unwrap_or_else(|| panic!("Cargo.toml has no [{name}]"));
        let body = &manifest[start + name.len() + 4..];
        let end = body.find("\n[").unwrap_or(body.len());
        body[..end].to_string()
    };
    let deps = section("dependencies");
    let dev = section("dev-dependencies");
    let getrandom = deps
        .lines()
        .find(|l| l.starts_with("getrandom "))
        .expect("getrandom is a normal dependency");
    assert!(
        getrandom.contains("\"0.4\"") && getrandom.contains("\"wasm_js\""),
        "getrandom 0.4 with `wasm_js` on every build: {getrandom}"
    );
    assert!(
        !deps
            .lines()
            .any(|l| l.starts_with("rand ") || l.starts_with("rand=")),
        "rand is no normal dependency"
    );
    assert!(
        dev.lines().any(|l| l.starts_with("rand ")),
        "rand is a development dependency"
    );
}

#[test]
fn a_planted_draw_outside_the_module_is_refused() {
    let planted = [
        (
            "src/primitives/ec/private_key.rs",
            "getrandom::fill(&mut bytes)",
        ),
        ("src/auth/peer.rs", "let mut rng = OsRng;"),
        (
            "src/messages/signed.rs",
            "let id: [u8; 32] = rand::random();",
        ),
        (
            "src/transaction/beef/proof_fold_tests.rs",
            "rand::rng().fill_bytes(&mut b)",
        ),
        ("src/overlay/historian.rs", "use rand::rngs::OsRng;"),
        (
            "src/primitives/symmetric.rs",
            "thread_rng().fill_bytes(&mut iv)",
        ),
    ];
    for (path, line) in planted {
        assert!(
            !file_errors(path, line).is_empty(),
            "{path}: `{line}` was not refused"
        );
    }
    for (path, line) in [
        (
            "src/transaction/beef/proof_fold_tests.rs",
            "use rand::{RngExt, SeedableRng};",
        ),
        ("src/primitives/random.rs", "getrandom::fill(dest)"),
        (
            "src/primitives/ec/private_key.rs",
            "crate::primitives::random::fill(&mut b)",
        ),
        ("src/script/x.rs", "let operand = 1;"),
    ] {
        assert!(
            file_errors(path, line).is_empty(),
            "{path}: `{line}` was refused"
        );
    }
}

/// The tokens of one door: a name, `::`, a function and its `(`.
const DOOR_TOKENS: usize = 4;

/// The draws that panic where the source refuses: a function that returns a `Result` never calls
/// one, since it can answer the failure (`try_fill`, `try_key_by_rejection`, `try_bytes32`).
///
/// A key type's own `impl` writes its draw `Self::random(` (`use_self` is denied), so the first
/// name of a door is read through `arch_support::type_named`: a `Self` inside an `impl` of
/// `PrivateKey`, `P256PrivateKey` or `SymmetricKey` is that type's name, and a `Self` anywhere
/// else (another type's `impl`, a trait's declaration) is not.
const PANICKING_DRAWS: [[&str; DOOR_TOKENS]; 5] = [
    ["random", "::", "fill_or_panic", "("],
    ["random", "::", "key_by_rejection", "("],
    ["PrivateKey", "::", "random", "("],
    ["P256PrivateKey", "::", "random", "("],
    ["SymmetricKey", "::", "random", "("],
];

/// Each function of a text that returns a `Result` and calls a panicking draw in its body, as
/// `<fn name>: <door>`. Read by tokens (comments and literals opaque, `#[cfg(test)]` items
/// skipped); a function's body holds its closures and the items nested in it.
fn result_functions_calling_a_panicking_draw(text: &str) -> Vec<String> {
    let tokens = arch_support::code_tokens(text, false);
    let blocks = arch_support::impl_blocks(&tokens);
    let mut out = Vec::new();
    let mut i = 0;
    while i < tokens.len() {
        if tokens[i].text != "fn" || tokens.get(i + 1).is_none() {
            i += 1;
            continue;
        }
        let name = tokens[i + 1].text;
        let mut at = i + 2;
        let mut returns_result = false;
        let mut after_arrow = false;
        let open = loop {
            let Some(t) = tokens.get(at) else { break None };
            match t.text {
                "{" => break Some(at),
                ";" => break None,
                "(" | "[" => {
                    at = arch_support::group_end(&tokens, at);
                    continue;
                }
                ">" if at > 0 && tokens[at - 1].text == "-" => after_arrow = true,
                "->" => after_arrow = true,
                "Result" if after_arrow => returns_result = true,
                _ => {}
            }
            at += 1;
        };
        let Some(open) = open else {
            i = at.max(i + 1);
            continue;
        };
        let end = arch_support::group_end(&tokens, open);
        if returns_result {
            // Each place a door's four tokens could start, inside the body.
            let starts = open..(end + 1).saturating_sub(DOOR_TOKENS);
            for door in PANICKING_DRAWS {
                let called = starts.clone().any(|at| {
                    let rest = &tokens[at + 1..at + DOOR_TOKENS];
                    !tokens[at].literal
                        && arch_support::type_named(&tokens, &blocks, at) == door[0]
                        && rest
                            .iter()
                            .zip(&door[1..])
                            .all(|(t, d)| !t.literal && t.text == *d)
                });
                if called {
                    out.push(format!("{name}: {}", door[..3].concat()));
                }
            }
        }
        i += 2;
    }
    out
}

#[test]
fn no_function_that_returns_a_result_calls_a_draw_that_panics() {
    let mut errors = Vec::new();
    for source in arch_support::sources() {
        let path = format!("src/{}", source.path.trim_start_matches("src/"));
        if MODULE.contains(&path.as_str()) || path.ends_with("_tests.rs") {
            continue;
        }
        for found in result_functions_calling_a_panicking_draw(&source.text) {
            errors.push(format!(
                "{path}: {found}: a function that returns a `Result` answers a failed draw as its error"
            ));
        }
    }
    assert!(errors.is_empty(), "{}", errors.join("\n"));
}

#[test]
fn a_planted_panicking_draw_in_a_result_function_is_refused() {
    for planted in [
        "fn f() -> Result<()> { let k = SymmetricKey::random(); Ok(()) }",
        "pub fn g(x: u8) -> crate::Result<u8> { let r = PrivateKey::random(); Ok(x) }",
        "async fn h() -> Result<Vec<u8>> { let v = (0..2).map(|_| P256PrivateKey::random()).count(); Ok(vec![]) }",
        "fn j() -> Result<[u8; 32]> { let mut b = [0u8; 32]; crate::primitives::random::fill_or_panic(&mut b, \"w\"); Ok(b) }",
        "fn k() -> std::io::Result<u8> { Ok(random::key_by_rejection(|b| Some(b[0]))) }",
        // The draw as a key type's own `impl` writes it, where `use_self` is denied.
        "impl PrivateKey { pub fn fresh() -> Result<Self> { let k = Self::random(); Ok(k) } }",
        "impl<T> Fresh<T> for crate::primitives::SymmetricKey where T: Copy { fn fresh() -> Result<Self> { Ok(Self::random()) } }",
        "impl Outer { fn f() -> u8 { impl PrivateKey { fn g() -> Result<Self> { Ok(Self::random()) } } 0 } }",
        "impl P256PrivateKey { fn pair() -> Result<(Self, u8)> { fn inner() -> u8 { 0 } Ok((Self::random(), inner())) } }",
    ] {
        assert!(
            !result_functions_calling_a_panicking_draw(planted).is_empty(),
            "`{planted}` was not refused"
        );
    }
    for allowed in [
        "pub fn random() -> Self { random::key_by_rejection(|b| Some(Self)) }",
        "fn f() -> Result<()> { let k = random::try_key_by_rejection(|b| Some(b[0]))?; Ok(()) }",
        "fn f() -> Result<()> { // PrivateKey::random()\n Ok(()) }",
        "fn f() -> Result<&'static str> { Ok(\"SymmetricKey::random()\") }",
        "#[cfg(test)] mod tests { fn t() -> Result<()> { let k = PrivateKey::random(); Ok(()) } }",
        "fn f(g: impl Fn() -> Result<()>) -> u8 { let k = PrivateKey::random(); 0 }",
        // A `Self` that is no key type: another type's own `random`, and a trait's declaration.
        "impl Nonce { pub fn fresh() -> Result<Self> { let n = Self::random(); Ok(n) } }",
        "impl From<PrivateKey> for Nonce { fn fresh() -> Result<Self> { Ok(Self::random()) } }",
        "impl PrivateKey { fn f() -> Result<u8> { impl Nonce { fn g() -> Self { Self::random() } } Ok(0) } }",
        "trait Draw: Sized { fn fresh() -> Result<Self> { Ok(Self::random()) } }",
        "fn f(k: impl Into<PrivateKey>) -> Result<u8> { let n = Self::random(); Ok(0) }",
    ] {
        assert!(
            result_functions_calling_a_panicking_draw(allowed).is_empty(),
            "`{allowed}` was refused"
        );
    }
}
