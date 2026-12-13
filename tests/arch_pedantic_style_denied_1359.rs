//! The library denies pedantic lints, each fixed by one rewrite: twelve style lints (#1359),
//! `doc_markdown` (#1360), sixteen lints rewritten by hand (#1363), and `must_use_candidate` and
//! `return_self_not_must_use` (#1361), each answered by `#[must_use]`, five whose fix a caller
//! or a test can see (#1364): `missing_fields_in_debug`, `missing_panics_doc`,
//! `large_stack_arrays`, `maybe_infinite_iter` and `float_cmp`, `missing_errors_doc`
//! (#1362), answered by an `# Errors` section, and three that read a signature (#1368):
//! `needless_pass_by_value`, `unused_async` and `ref_option`. `src/lib.rs` carries one
//! `#![cfg_attr(not(test), deny(..))]` naming them, and the Clippy step of `ci.yml` runs with
//! `-D warnings`, so a new site in the library fails the build.
//!
//! This file holds what that rests on and nothing the compiler holds: the denial in
//! `src/lib.rs`, its level and its list of names, and that no file under `src/` lowers it, by an
//! `allow(..)` or an `expect(..)` naming one of them or the group `clippy::pedantic` that
//! holds them, written plainly or inside a `cfg_attr`, outer or inner, over one line or several.
//! The unit tests' own code (`cfg(test)`) is outside the denial and needs no allowance, so the
//! refusal holds there too. The one exception is `ALLOWED`: each site it names carries an
//! allowance with its reason, and the list holds exactly the allowances the tree carries.
//! Read at the string level.
//!
//! The lint does not read a method of an `#[async_trait]` trait, whose return the macro
//! rewrites to a boxed future, nor a trait method returning `impl Future`, so it cannot hold a
//! public trait's methods. The last test holds them: every method of a public trait in
//! `docs/public-surface.txt` (the public surface tool's lines, held to the sources by
//! `tests/arch_public_surface_843.rs`, every feature's) that returns a `Result`, an alias of one,
//! or a future of one carries an `# Errors` section in its doc comment.
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

use std::fs;
use std::path::{Path, PathBuf};

/// The lints the library denies, in the order `src/lib.rs` names them: the twelve style lints
/// of #1359, then `doc_markdown` (#1360), then the sixteen of #1363, then `must_use_candidate`
/// and `return_self_not_must_use` (#1361), then the five of #1364, then `missing_errors_doc`
/// (#1362), then the three of #1368.
const DENIED: &[&str] = &[
    "uninlined_format_args",
    "cast_lossless",
    "redundant_closure_for_method_calls",
    "map_unwrap_or",
    "single_match_else",
    "explicit_iter_loop",
    "if_not_else",
    "semicolon_if_nothing_returned",
    "implicit_clone",
    "elidable_lifetime_names",
    "redundant_else",
    "unnested_or_patterns",
    "doc_markdown",
    "unreadable_literal",
    "manual_let_else",
    "default_trait_access",
    "items_after_statements",
    "unused_self",
    "trivially_copy_pass_by_ref",
    "unnecessary_wraps",
    "needless_continue",
    "needless_for_each",
    "assigning_clones",
    "format_collect",
    "index_refutable_slice",
    "match_wild_err_arm",
    "match_wildcard_for_single_variants",
    "similar_names",
    "doc_link_with_quotes",
    "must_use_candidate",
    "return_self_not_must_use",
    "missing_fields_in_debug",
    "missing_panics_doc",
    "large_stack_arrays",
    "maybe_infinite_iter",
    "float_cmp",
    "missing_errors_doc",
    "needless_pass_by_value",
    "unused_async",
    "ref_option",
];

/// The allowances of a denied lint the library keeps, each a file and the lint its allowance
/// names, the reason written beside the allowance: a `Result` kept where its lint's rewrite
/// would change the function's return type and so its mutants (#1363), a switch whose fold
/// reads `self` (#660), and the wordlists' array built by a `const fn` the statics alone
/// evaluate, which has no heap and never runs on a stack (#1364); a public signature a fix
/// would retype, the `serialize` of a serde adapter whose signature serde's `with` fixes, the
/// private constructor of each wallet HTTP substrate, to which the public `new` and
/// `with_client` pass their values, and an `async` function that awaits only under a feature,
/// in the builds without it (#1368).
const ALLOWED: &[(&str, &str)] = &[
    ("src/auth/certificates/certificate_json.rs", "ref_option"),
    ("src/auth/certificates/certificate_json.rs", "ref_option"),
    ("src/auth/clients/fallback.rs", "unused_async"),
    ("src/compat/bip39/mnemonic.rs", "unnecessary_wraps"),
    ("src/compat/bip39/wordlists/mod.rs", "large_stack_arrays"),
    ("src/compat/ecies.rs", "unnecessary_wraps"),
    ("src/compat/ecies.rs", "unnecessary_wraps"),
    ("src/primitives/bsv/polynomial.rs", "needless_pass_by_value"),
    ("src/script/spend/key_point.rs", "unused_self"),
    ("src/script/template.rs", "unused_async"),
    (
        "src/script/templates/pushdrop_wallet_unlock.rs",
        "needless_pass_by_value",
    ),
    ("src/storage/downloader.rs", "unused_async"),
    ("src/storage/uploader.rs", "needless_pass_by_value"),
    ("src/storage/uploader.rs", "unused_async"),
    ("src/storage/uploader.rs", "unused_async"),
    ("src/storage/uploader.rs", "unused_async"),
    ("src/storage/uploader.rs", "unused_async"),
    ("src/transaction/fee_models/live_policy.rs", "unused_async"),
    ("src/transaction/transaction/sign_fee.rs", "unused_async"),
    ("src/wallet/client.rs", "unused_async"),
    ("src/wallet/key_deriver.rs", "unnecessary_wraps"),
    ("src/wallet/proto_wallet.rs", "needless_pass_by_value"),
    (
        "src/wallet/substrates/http_json.rs",
        "needless_pass_by_value",
    ),
    (
        "src/wallet/substrates/http_wire.rs",
        "needless_pass_by_value",
    ),
    ("src/wallet/types.rs", "ref_option"),
    ("src/wallet/types.rs", "ref_option"),
    ("src/wallet/types/json_forms.rs", "ref_option"),
    ("src/wallet/types/json_forms.rs", "ref_option"),
    ("src/wallet/types/json_forms.rs", "ref_option"),
    ("src/wallet/wire/processor.rs", "unnecessary_wraps"),
];

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("a source directory") {
        let path = entry.expect("an entry").path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// Every attribute of a text, whitespace collapsed, with its line: a line opening `#[` or `#![`
/// gathered to the line where its brackets close, each line read up to its line comment.
fn attributes(text: &str) -> Vec<(usize, String)> {
    let lines: Vec<&str> = text.lines().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let trimmed = lines[i].trim();
        if !(trimmed.starts_with("#[") || trimmed.starts_with("#![")) {
            i += 1;
            continue;
        }
        let start = i;
        let mut body = String::new();
        let mut depth: i64 = 0;
        loop {
            let code = lines[i].split("//").next().unwrap_or("");
            depth += code.matches('[').count() as i64 - code.matches(']').count() as i64;
            body.push_str(code.trim());
            body.push(' ');
            if depth <= 0 || i + 1 >= lines.len() {
                break;
            }
            i += 1;
        }
        i += 1;
        let body: String = body.split_whitespace().collect::<Vec<_>>().join(" ");
        out.push((start + 1, body));
    }
    out
}

/// The library's denial attributes: those holding `deny(` and naming one of the denied lints.
fn denials(text: &str) -> Vec<String> {
    attributes(text)
        .into_iter()
        .map(|(_, body)| body)
        .filter(|body| body.contains("deny(") && DENIED.iter().any(|lint| names(body, lint)))
        .collect()
}

/// Whether an attribute's text names `clippy::<lint>` as a whole name.
fn names(body: &str, lint: &str) -> bool {
    let needle = format!("clippy::{lint}");
    body.match_indices(&needle).any(|(at, _)| {
        body[at + needle.len()..]
            .chars()
            .next()
            .is_none_or(|c| !(c.is_ascii_alphanumeric() || c == '_'))
    })
}

/// The allowances in a text that lower the denial: an `allow(` or `expect(` naming one of the
/// denied lints or `clippy::pedantic`, with its line.
fn lowerings(text: &str) -> Vec<(usize, String)> {
    attributes(text)
        .into_iter()
        .filter(|(_, body)| {
            (body.contains("allow(") || body.contains("expect("))
                && (names(body, "pedantic") || DENIED.iter().any(|lint| names(body, lint)))
        })
        .collect()
}

/// The lint names a denial attribute lists, sorted.
fn listed(denial: &str) -> Vec<String> {
    let open = denial.find("deny(").expect("a deny") + "deny(".len();
    let close = denial[open..].find(')').expect("a closing parenthesis") + open;
    let mut names: Vec<String> = denial[open..close]
        .split(',')
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(|name| name.strip_prefix("clippy::").unwrap_or(name).to_string())
        .collect();
    names.sort();
    names
}

#[test]
fn the_library_denies_the_pedantic_lints_once_1359() {
    let lib = fs::read_to_string("src/lib.rs").expect("src/lib.rs");
    let found = denials(&lib);
    assert_eq!(
        found.len(),
        1,
        "src/lib.rs carries one denial of the pedantic lints, found {found:?}"
    );
    let denial = &found[0];
    assert!(
        denial.starts_with("#![cfg_attr( not(test), deny(")
            || denial.starts_with("#![cfg_attr(not(test), deny("),
        "the denial is the library's outside the unit tests, an inner attribute: {denial}"
    );
    let mut expected: Vec<String> = DENIED.iter().map(|s| (*s).to_string()).collect();
    expected.sort();
    assert_eq!(
        listed(denial),
        expected,
        "the denial names the denied lints and no other"
    );
}

#[test]
fn no_allowance_lowers_a_denied_style_lint_1359() {
    let mut files = Vec::new();
    rust_files(Path::new("src"), &mut files);
    files.sort();
    let mut errors = Vec::new();
    let mut allowed: Vec<(String, String)> = Vec::new();
    for path in &files {
        let text = fs::read_to_string(path).expect("a source file");
        let shown = path.display().to_string().replace('\\', "/");
        for (line, body) in lowerings(&text) {
            let listed = DENIED
                .iter()
                .filter(|lint| names(&body, lint))
                .map(|lint| (shown.clone(), (*lint).to_string()))
                .collect::<Vec<_>>();
            if listed.len() == 1
                && !names(&body, "pedantic")
                && body.contains("reason =")
                && ALLOWED.contains(&(listed[0].0.as_str(), listed[0].1.as_str()))
            {
                allowed.extend(listed);
            } else {
                errors.push(format!("{shown}:{line}: {body}"));
            }
        }
    }
    assert!(
        errors.is_empty(),
        "an allowance lowers a style lint src/lib.rs denies (#1359):\n{}",
        errors.join("\n")
    );
    allowed.sort();
    let mut expected: Vec<(String, String)> = ALLOWED
        .iter()
        .map(|(path, lint)| ((*path).to_string(), (*lint).to_string()))
        .collect();
    expected.sort();
    assert_eq!(
        allowed, expected,
        "the allowances of a denied lint are the sites ALLOWED names, each with its reason"
    );
}

#[test]
fn the_scanner_finds_each_form_of_a_lowering_1359() {
    let refused = [
        "#[allow(clippy::if_not_else)]\nfn f() {}",
        "#[allow(\n    clippy::cast_lossless,\n    reason = \"a widening\"\n)]\nfn f() {}",
        "#![allow(clippy::uninlined_format_args)]",
        "#[expect(clippy::map_unwrap_or)]\nfn f() {}",
        "#[cfg_attr(all(), allow(clippy::redundant_else))]\nfn f() {}",
        "#![allow(clippy::pedantic)]",
        "/// A doc comment.\n#[allow(clippy::doc_markdown)]\nfn f() {}",
        "#[allow(clippy::must_use_candidate)]\npub fn f() -> u8 {\n    0\n}",
        "#[cfg_attr(not(test), expect(clippy::return_self_not_must_use))]\npub fn g(self) -> Self {\n    self\n}",
        "#[allow(clippy::missing_errors_doc)]\npub fn h() -> Result<(), ()> {\n    Ok(())\n}",
        "fn f() {\n    #[allow(clippy::semicolon_if_nothing_returned)]\n    let x = 1;\n}",
        "#[allow(\n    clippy::cast_possible_truncation, // see [the guard]\n    clippy::if_not_else\n)]\nfn f() {}",
        "#[allow(clippy::manual_let_else, reason = \"a match\")]\nfn f() {}",
        "fn f() {\n    #[allow(clippy::items_after_statements)]\n    const X: u8 = 1;\n}",
        "fn f(a: f64) -> bool {\n    #[allow(clippy::float_cmp, reason = \"exact\")]\n    let b = a == 1.0;\n    b\n}",
        "#[allow(\n    clippy::large_stack_arrays,\n    reason = \"a reason\"\n)]\nfn f() {}",
        "#[allow(\n    clippy::ref_option,\n    reason = \"serde's signature\"\n)]\nfn serialize() {}",
        "#[cfg_attr(not(feature = \"http\"), allow(clippy::unused_async))]\npub async fn f() {}",
        "#[expect(clippy::needless_pass_by_value, reason = \"public\")]\npub fn f(s: String) {}",
    ];
    for text in refused {
        assert_eq!(lowerings(text).len(), 1, "a lowering not found in {text:?}");
    }
    let passed = [
        "// #[allow(clippy::if_not_else)]\nfn f() {}",
        "#[allow(clippy::cast_lossless_other)]\nfn f() {}",
        "#[allow(clippy::float_cmp_const)]\nfn f() {}",
        "#[allow(clippy::needless_pass_by_ref_mut)]\nfn f() {}",
        "#![cfg_attr(not(test), deny(clippy::if_not_else))]",
        "#[allow(clippy::cast_possible_truncation, reason = \"bounded\")]\nfn f() {}",
    ];
    for text in passed {
        assert!(lowerings(text).is_empty(), "a lowering read in {text:?}");
    }
    let one_taken_out = "#![cfg_attr(\n    not(test),\n    deny(\n        clippy::if_not_else,\n        clippy::cast_lossless\n    )\n)]";
    assert_eq!(denials(one_taken_out).len(), 1);
    assert_eq!(
        listed(&denials(one_taken_out)[0]),
        ["cast_lossless", "if_not_else"]
    );
}

/// The return type a surface item's signature names: the text after its last `->` outside
/// brackets, up to a `where`. `None` for an item returning nothing.
fn return_type(item: &str) -> Option<&str> {
    let bytes = item.as_bytes();
    let mut depth: i64 = 0;
    let mut arrow = None;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'-' if bytes.get(i + 1) == Some(&b'>') => {
                if depth == 0 {
                    arrow = Some(i + 2);
                }
                i += 1;
            }
            b'(' | b'<' | b'[' => depth += 1,
            b')' | b'>' | b']' => depth -= 1,
            _ => {}
        }
        i += 1;
    }
    let ret = item[arrow?..].trim();
    Some(ret.split(" where ").next().unwrap_or(ret).trim())
}

/// The last segment of the path a type opens with, after a future's `Output = ` if it names one.
fn head_name(ty: &str) -> &str {
    let ty = ty.rsplit("Future<Output = ").next().unwrap_or(ty);
    let path: &str = ty
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == ':'))
        .next()
        .unwrap_or("");
    path.rsplit("::").next().unwrap_or(path)
}

/// The surface's cells of an item line: file under `src/`, container, item.
fn surface_rows() -> Vec<(String, String, String)> {
    let text = fs::read_to_string("docs/public-surface.txt").expect("docs/public-surface.txt");
    text.lines()
        .filter(|line| !line.starts_with('#'))
        .filter_map(|line| {
            let cells: Vec<&str> = line.split('\t').collect();
            (cells.len() == 4).then(|| (cells[0].into(), cells[1].into(), cells[3].into()))
        })
        .collect()
}

/// The names that stand for a `Result`: `Result` and each public alias whose type is one.
fn result_names(rows: &[(String, String, String)]) -> Vec<String> {
    let mut out = vec!["Result".to_string()];
    for (_, _, item) in rows {
        if let Some(rest) = item.strip_prefix("pub type ") {
            let name: String = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            let value = rest.split_once(" = ").map_or("", |(_, value)| value);
            if head_name(value) == "Result" {
                out.push(name);
            }
        }
    }
    out
}

/// The identifier a text opens with.
fn ident(text: &str) -> &str {
    let end = text
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(text.len());
    &text[..end]
}

/// Whether a method's doc comment in a source text carries `# Errors`: the trait is found by its
/// head, the method by `fn <name>` after it, and the doc lines and attributes above it read.
fn method_documents_errors(text: &str, trait_name: &str, method: &str) -> Option<bool> {
    let lines: Vec<&str> = text.lines().collect();
    let opens = |line: &str, word: &str, name: &str| {
        let code = line.split("//").next().unwrap_or("");
        let needle = format!("{word} ");
        code.match_indices(&needle).any(|(at, _)| {
            !code[..at].ends_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
                && ident(&code[at + needle.len()..]) == name
        })
    };
    let head = lines
        .iter()
        .position(|line| opens(line, "trait", trait_name))?;
    let at = head
        + lines[head..]
            .iter()
            .position(|line| opens(line, "fn", method))?;
    let mut errors = false;
    for line in lines[..at].iter().rev() {
        let line = line.trim();
        if line.starts_with("///") {
            errors |= line == "/// # Errors";
        } else if line.is_empty()
            || line.starts_with("//")
            || line.ends_with(';')
            || line.ends_with('{')
            || line.ends_with('}')
        {
            break;
        }
    }
    Some(errors)
}

/// Each public trait method of the surface that returns a `Result`, as `file`, trait, method.
fn fallible_trait_methods(rows: &[(String, String, String)]) -> Vec<(String, String, String)> {
    let names = result_names(rows);
    rows.iter()
        .filter_map(|(file, container, item)| {
            let trait_name = ident(container.strip_prefix("trait ")?);
            let signature = item.strip_prefix("async ").unwrap_or(item);
            let method = ident(signature.strip_prefix("fn ")?);
            let ret = return_type(item)?;
            names.iter().any(|name| name == head_name(ret)).then(|| {
                (
                    format!("src/{file}"),
                    trait_name.to_string(),
                    method.to_string(),
                )
            })
        })
        .collect()
}

#[test]
fn every_fallible_public_trait_method_documents_its_errors_1362() {
    let rows = surface_rows();
    let methods = fallible_trait_methods(&rows);
    for (trait_name, method) in [
        ("WalletInterface", "get_public_key"),
        ("Broadcaster", "broadcast"),
        ("ChainTracker", "mining_tip"),
        ("AsyncByteSource", "next_chunk"),
        ("SocketIoSink", "send_socketio"),
    ] {
        assert!(
            methods
                .iter()
                .any(|(_, t, m)| t == trait_name && m == method),
            "{trait_name}::{method} is read as a fallible trait method"
        );
    }
    let mut missing = Vec::new();
    for (file, trait_name, method) in &methods {
        let text = fs::read_to_string(file).expect("a surface file");
        match method_documents_errors(&text, trait_name, method) {
            Some(true) => {}
            Some(false) => missing.push(format!("{file}: {trait_name}::{method}")),
            None => missing.push(format!("{file}: {trait_name}::{method} not found")),
        }
    }
    assert!(
        missing.is_empty(),
        "a public trait method that returns a Result carries `# Errors` (#1362), the lint does \
         not read it:\n{}",
        missing.join("\n")
    );
}
