//! A secret value is compared in constant time (#1330).
//!
//! The comparisons of secret values named here are each made through
//! `subtle::ConstantTimeEq`: the ECIES MAC
//! (`electrum_decrypt` and `bitcore_decrypt` of `src/compat/ecies.rs`, through
//! its `constant_time_eq`), the wallet's HMAC tag (`HmacVerifier::verify` of
//! `src/wallet/hmac_tag.rs`), the nonce's tag (`verify_nonce_with_options` of
//! `src/auth/utils/nonce.rs`), the TOTP passcode (`Totp::validate` of
//! `src/totp/core.rs`, through its `constant_time_eq`), and the equality of a
//! private key, a P-256 private key, a symmetric key and a shared secret (the
//! `PartialEq` of `src/primitives/ec/private_key.rs`, `src/primitives/p256.rs`,
//! `src/primitives/symmetric.rs` and `src/primitives/ec/shared_secret.rs`).
//! Each row of [`SITES`] names a file, a function and the names its secret
//! values carry there; read from the source with the shared scanner
//! (`tests/arch_support/mod.rs`, comments and literals no code), the rule is:
//!
//! - the file imports `subtle::ConstantTimeEq` and defines no `ct_eq` of its
//!   own;
//! - the function is found once, and in its body some call of a constant-time
//!   form (a method `ct_eq`, or the row's helper) takes a secret value as its
//!   receiver or among its arguments;
//! - no operand of `==` or `!=`, no receiver or argument of a method of
//!   [`COMPARING_METHODS`] called as a method (`.eq(..)`) or by its path
//!   (`PartialEq::eq(..)`, `<[u8] as PartialEq>::eq(..)`) and no argument of a
//!   macro of [`COMPARING_MACROS`] (`matches!`, the `assert_eq!` forms) names a
//!   secret value, but through its length (`len()`), which is not secret.
//!
//! A renamed function or a renamed value fails the row, so the rule is read
//! again. Not seen, stated: a comparison inside a function the body calls, but
//! the row's helper, which is a row of its own; a secret copied into a value
//! of another name and compared there; a `match` on a secret value; a lookup
//! of one in a map or a set. A key's range check (below the curve's order) is
//! the curve crate's, made on its scalar, and no comparison of two values.
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

mod arch_support;

use arch_support::{code_tokens, group_end, is_call, Token};

/// `(file, function, the secret values' names, the constant-time calls)`.
const SITES: &[(&str, &str, &[&str], &[&str])] = &[
    (
        "src/compat/ecies.rs",
        "electrum_decrypt",
        &["mac", "expected_mac"],
        &["constant_time_eq"],
    ),
    (
        "src/compat/ecies.rs",
        "bitcore_decrypt",
        &["mac", "expected_mac"],
        &["constant_time_eq"],
    ),
    (
        "src/compat/ecies.rs",
        "constant_time_eq",
        &["a", "b"],
        &["ct_eq"],
    ),
    ("src/wallet/hmac_tag.rs", "verify", &["tag"], &["ct_eq"]),
    (
        "src/auth/utils/nonce.rs",
        "verify_nonce_with_options",
        &["tag", "hmac_bytes"],
        &["ct_eq"],
    ),
    (
        "src/totp/core.rs",
        "validate",
        &["passcode", "expected"],
        &["constant_time_eq"],
    ),
    (
        "src/totp/core.rs",
        "constant_time_eq",
        &["a", "b"],
        &["ct_eq"],
    ),
    (
        "src/primitives/ec/private_key.rs",
        "eq",
        &["self", "other"],
        &["ct_eq"],
    ),
    (
        "src/primitives/p256.rs",
        "eq",
        &["self", "other"],
        &["ct_eq"],
    ),
    (
        "src/primitives/symmetric.rs",
        "eq",
        &["self", "other"],
        &["ct_eq"],
    ),
    (
        "src/primitives/ec/shared_secret.rs",
        "eq",
        &["self", "other"],
        &["ct_eq"],
    ),
];

/// The methods that compare by value.
const COMPARING_METHODS: &[&str] = &["eq", "ne", "cmp", "partial_cmp", "starts_with", "ends_with"];

/// The macros that compare by value.
const COMPARING_MACROS: &[&str] = &[
    "matches",
    "assert_eq",
    "assert_ne",
    "debug_assert_eq",
    "debug_assert_ne",
];

/// The tokens that end an operand: a statement's, a block's, an argument's or
/// a closure's edge, and the logical operators.
fn is_edge(text: &str) -> bool {
    matches!(
        text,
        ";" | "{" | "}" | "," | "|" | "&" | "=" | "if" | "let" | "return" | "while" | "match"
    )
}

/// The start of the operand that ends just before `tokens[end]`: balanced
/// groups passed over, stopping at an unbalanced opening or an edge.
fn operand_start(tokens: &[Token<'_>], end: usize) -> usize {
    let mut i = end;
    let mut depth = 0usize;
    while i > 0 {
        let text = tokens[i - 1].text;
        match text {
            ")" | "]" => depth += 1,
            "(" | "[" if depth == 0 => break,
            "(" | "[" => depth -= 1,
            _ if depth == 0 && (is_edge(text) || text == "!" || text == "==") => break,
            _ => {}
        }
        i -= 1;
    }
    i
}

/// The end of the operand that opens at `tokens[start]`.
fn operand_end(tokens: &[Token<'_>], start: usize) -> usize {
    let mut i = start;
    while i < tokens.len() {
        let text = tokens[i].text;
        match text {
            "(" | "[" => {
                i = group_end(tokens, i);
                continue;
            }
            ")" | "]" | "==" | "!" => break,
            _ if is_edge(text) => break,
            _ => {}
        }
        i += 1;
    }
    i
}

/// Whether `tokens` name a secret value other than through its length.
fn names_secret(tokens: &[Token<'_>], secrets: &[&str]) -> bool {
    tokens.iter().enumerate().any(|(at, t)| {
        !t.literal
            && secrets.contains(&t.text)
            && !(tokens.get(at + 1).is_some_and(|n| n.text == ".")
                && tokens.get(at + 2).is_some_and(|n| n.text == "len"))
    })
}

/// The body of `function` in `tokens` (inside its braces), or the fault.
fn body<'a, 'b>(
    tokens: &'b [Token<'a>],
    file: &str,
    function: &str,
) -> Result<&'b [Token<'a>], String> {
    let found: Vec<usize> = (1..tokens.len())
        .filter(|&i| tokens[i - 1].text == "fn" && tokens[i].text == function)
        .collect();
    let [at] = found[..] else {
        return Err(format!(
            "{file}: `fn {function}` found {} times; a row names one function",
            found.len()
        ));
    };
    let open = (at..tokens.len())
        .find(|&i| tokens[i].text == "{")
        .ok_or_else(|| format!("{file}: `fn {function}` has no body"))?;
    Ok(&tokens[open + 1..group_end(tokens, open) - 1])
}

/// The faults of one row against the file's text.
fn site_faults(
    text: &str,
    file: &str,
    function: &str,
    secrets: &[&str],
    forms: &[&str],
) -> Vec<String> {
    let tokens = code_tokens(text, false);
    let mut faults = Vec::new();
    let imports = tokens
        .windows(3)
        .any(|w| w[0].text == "subtle" && w[1].text == "::" && w[2].text == "ConstantTimeEq");
    if !imports {
        faults.push(format!("{file}: imports no `subtle::ConstantTimeEq`"));
    }
    if tokens
        .windows(2)
        .any(|w| w[0].text == "fn" && w[1].text == "ct_eq")
    {
        faults.push(format!("{file}: defines a `ct_eq` of its own"));
    }
    let body = match body(&tokens, file, function) {
        Ok(body) => body,
        Err(fault) => {
            faults.push(fault);
            return faults;
        }
    };
    let mut constant_time = false;
    for at in 0..body.len() {
        let text = body[at].text;
        if body[at].literal {
            continue;
        }
        let comparing_operator =
            text == "==" || (text == "!" && body.get(at + 1).is_some_and(|t| t.text == "="));
        if comparing_operator {
            let left = &body[operand_start(body, at)..at];
            let right_from = at + if text == "==" { 1 } else { 2 };
            let right = &body[right_from..operand_end(body, right_from)];
            if names_secret(left, secrets) || names_secret(right, secrets) {
                faults.push(format!(
                    "{file}:{}: `{function}` compares a secret value with `{}`: compare it through `subtle::ConstantTimeEq`",
                    body[at].line,
                    if text == "==" { "==" } else { "!=" }
                ));
            }
            continue;
        }
        let comparing_macro = COMPARING_MACROS.contains(&text)
            && body.get(at + 1).is_some_and(|t| t.text == "!")
            && body.get(at + 2).is_some_and(|t| t.text == "(");
        if comparing_macro && names_secret(&body[at + 2..group_end(body, at + 2)], secrets) {
            faults.push(format!(
                "{file}:{}: `{function}` compares a secret value with `{text}!`: compare it through `subtle::ConstantTimeEq`",
                body[at].line
            ));
            continue;
        }
        let call = body.get(at + 1).is_some_and(|t| t.text == "(");
        if !call {
            continue;
        }
        let args = &body[at + 1..group_end(body, at + 1)];
        let method = is_call(body, at, &[text]) && body[at - 1].text == ".";
        // `PartialEq::eq(a, b)`, `<[u8] as PartialEq>::eq(a, b)`: the method
        // called by its path, both values among its arguments.
        let path_call = is_call(body, at, &[text]) && body[at - 1].text == "::";
        let receiver = if method {
            &body[operand_start(body, at - 1)..at - 1]
        } else {
            &body[at..at]
        };
        let names = names_secret(receiver, secrets) || names_secret(args, secrets);
        if (method || path_call) && COMPARING_METHODS.contains(&text) && names {
            faults.push(format!(
                "{file}:{}: `{function}` compares a secret value with `{}{text}(..)`: compare it through `subtle::ConstantTimeEq`",
                body[at].line,
                if method { "." } else { "::" }
            ));
        }
        let form = forms.contains(&text) && (method == (text == "ct_eq"));
        if form && names {
            constant_time = true;
        }
    }
    if !constant_time {
        faults.push(format!(
            "{file}: `{function}` compares none of {secrets:?} through {forms:?}"
        ));
    }
    faults
}

fn faults_of(text_of: &dyn Fn(&str) -> String) -> Vec<String> {
    SITES
        .iter()
        .flat_map(|(file, function, secrets, forms)| {
            site_faults(&text_of(file), file, function, secrets, forms)
        })
        .collect()
}

#[test]
fn every_secret_comparison_is_constant_time_1330() {
    let found = faults_of(&|file| arch_support::read(file));
    assert!(found.is_empty(), "{}", found.join("\n"));
}

/// The faults of the tree with every `from` replaced by `to` in `file`.
fn planted(file: &str, from: &str, to: &str) -> Vec<String> {
    faults_of(&|path| {
        let text = arch_support::read(path);
        if path != file {
            return text;
        }
        let changed = text.replace(from, to);
        assert_ne!(changed, text, "the plant `{from}` found nothing in {file}");
        changed
    })
}

#[test]
fn a_secret_compared_by_value_is_refused_1330() {
    let mut missed = Vec::new();
    for (file, from, to, needle) in [
        // each comparison changed to `==` or `!=`
        (
            "src/compat/ecies.rs",
            "    a.ct_eq(b).into()\n",
            "    a == b\n",
            "`constant_time_eq` compares a secret value with `==`",
        ),
        (
            "src/compat/ecies.rs",
            "    if !constant_time_eq(mac, &expected_mac) {\n        return Err(Error::EciesHmacMismatch);",
            "    if mac != expected_mac.as_slice() {\n        return Err(Error::EciesHmacMismatch);",
            "`electrum_decrypt` compares a secret value with `!=`",
        ),
        (
            "src/wallet/hmac_tag.rs",
            "let minimal = bool::from(sha256_hmac(minimal_key, data).ct_eq(tag));",
            "let minimal = sha256_hmac(minimal_key, data) == tag;",
            "`verify` compares a secret value with `==`",
        ),
        (
            "src/wallet/hmac_tag.rs",
            "let legacy = bool::from(sha256_hmac(key.as_bytes(), data).ct_eq(tag));",
            "let legacy = sha256_hmac(key.as_bytes(), data).eq(tag);",
            "`verify` compares a secret value with `.eq(..)`",
        ),
        (
            "src/auth/utils/nonce.rs",
            "if bool::from(tag.as_slice().ct_eq(hmac_bytes)) {",
            "if tag.as_slice() == hmac_bytes {",
            "`verify_nonce_with_options` compares a secret value with `==`",
        ),
        // a comparison beside the constant-time one
        (
            "src/wallet/hmac_tag.rs",
            "        let legacy = bool::from(sha256_hmac(key.as_bytes(), data).ct_eq(tag));\n",
            "        let legacy = bool::from(sha256_hmac(key.as_bytes(), data).ct_eq(tag));\n        debug_assert_eq!(tag, tag);\n",
            "`verify` compares a secret value with `debug_assert_eq!`",
        ),
        (
            "src/compat/ecies.rs",
            "    if !constant_time_eq(mac, &expected_mac) {\n        return Err(Error::EciesHmacMismatch);",
            "    if !constant_time_eq(mac, &expected_mac) || !mac.starts_with(&expected_mac) {\n        return Err(Error::EciesHmacMismatch);",
            "`electrum_decrypt` compares a secret value with `.starts_with(..)`",
        ),
        // the constant-time call gone (the value compared by another door)
        (
            "src/auth/utils/nonce.rs",
            "if bool::from(tag.as_slice().ct_eq(hmac_bytes)) {",
            "if tag.as_slice().starts_with(hmac_bytes) {",
            "`verify_nonce_with_options` compares none of",
        ),
        // the value renamed: the row is read again
        (
            "src/wallet/hmac_tag.rs",
            ".ct_eq(tag)",
            ".ct_eq(mac_tag)",
            "`verify` compares none of",
        ),
        // the function renamed
        (
            "src/compat/ecies.rs",
            "pub fn bitcore_decrypt(",
            "pub fn bitcore_decrypt_v2(",
            "`fn bitcore_decrypt` found 0 times",
        ),
        // a `ct_eq` of the file's own
        (
            "src/compat/ecies.rs",
            "/// Constant-time comparison of two byte slices.\n",
            "fn ct_eq(a: &[u8], b: &[u8]) -> bool { a == b }\n/// Constant-time comparison of two byte slices.\n",
            "defines a `ct_eq` of its own",
        ),
        // the import gone
        (
            "src/auth/utils/nonce.rs",
            "    use subtle::ConstantTimeEq;\n",
            "",
            "imports no `subtle::ConstantTimeEq`",
        ),
        // the TOTP passcode, the keys' and the shared secret's equality
        // changed to `==`
        (
            "src/totp/core.rs",
            "if constant_time_eq(passcode, &expected) {",
            "if passcode == expected {",
            "`validate` compares a secret value with `==`",
        ),
        (
            "src/totp/core.rs",
            "    a.as_bytes().ct_eq(b.as_bytes()).into()\n",
            "    a == b\n",
            "`constant_time_eq` compares a secret value with `==`",
        ),
        (
            "src/primitives/ec/private_key.rs",
            "self.to_bytes().ct_eq(&other.to_bytes()).into()",
            "self.to_bytes() == other.to_bytes()",
            "src/primitives/ec/private_key.rs:435: `eq` compares a secret value with `==`",
        ),
        (
            "src/primitives/p256.rs",
            "self.to_bytes().ct_eq(&other.to_bytes()).into()",
            "self.to_bytes() == other.to_bytes()",
            "src/primitives/p256.rs:255: `eq` compares a secret value with `==`",
        ),
        (
            "src/primitives/symmetric.rs",
            "self.key.ct_eq(&other.key).into()",
            "self.key == other.key",
            "src/primitives/symmetric.rs:315: `eq` compares a secret value with `==`",
        ),
        (
            "src/primitives/ec/shared_secret.rs",
            "self.to_compressed().ct_eq(&other.to_compressed()).into()",
            "self.to_compressed() == other.to_compressed()",
            "src/primitives/ec/shared_secret.rs:126: `eq` compares a secret value with `==`",
        ),
        // the other spellings of a comparison by value
        (
            "src/wallet/hmac_tag.rs",
            "let minimal = bool::from(sha256_hmac(minimal_key, data).ct_eq(tag));",
            "let minimal = PartialEq::eq(&sha256_hmac(minimal_key, data)[..], tag);",
            "`verify` compares a secret value with `::eq(..)`",
        ),
        (
            "src/wallet/hmac_tag.rs",
            "let minimal = bool::from(sha256_hmac(minimal_key, data).ct_eq(tag));",
            "let minimal = <[u8] as PartialEq>::ne(&sha256_hmac(minimal_key, data)[..], tag);",
            "`verify` compares a secret value with `::ne(..)`",
        ),
        (
            "src/wallet/hmac_tag.rs",
            "let minimal = bool::from(sha256_hmac(minimal_key, data).ct_eq(tag));",
            "let minimal = !sha256_hmac(minimal_key, data).ne(tag);",
            "`verify` compares a secret value with `.ne(..)`",
        ),
        (
            "src/auth/utils/nonce.rs",
            "if bool::from(tag.as_slice().ct_eq(hmac_bytes)) {",
            "if bool::from(tag.as_slice().ct_eq(hmac_bytes)) && matches!(tag.as_slice(), [0, ..]) {",
            "`verify_nonce_with_options` compares a secret value with `matches!`",
        ),
        (
            "src/totp/core.rs",
            "if constant_time_eq(passcode, &expected) {",
            "if constant_time_eq(passcode, &expected) {\n                assert_eq!(passcode, expected);",
            "`validate` compares a secret value with `assert_eq!`",
        ),
    ] {
        let found = planted(file, from, to);
        if !found.iter().any(|f| f.contains(needle)) {
            missed.push(format!("{file}: `{needle}` not in {found:?}"));
        }
    }
    assert!(missed.is_empty(), "{}", missed.join("\n"));
}

#[test]
fn a_length_or_a_public_value_compared_by_value_is_no_fault_1330() {
    let text = "use subtle::ConstantTimeEq;\n\
                fn check(mac: &[u8], expected_mac: &[u8], n: usize) -> bool {\n\
                    if mac.len() != expected_mac.len() || n == 3 { return false; }\n\
                    let s = \"mac == expected_mac\";\n\
                    // mac == expected_mac\n\
                    mac.ct_eq(expected_mac).into()\n\
                }\n";
    assert_eq!(
        site_faults(
            text,
            "sample.rs",
            "check",
            &["mac", "expected_mac"],
            &["ct_eq"]
        ),
        Vec::<String>::new()
    );
}
