//! How the crate holds its own ECDH secrets (the bucket #912: lines 1 and 2,
//! and the two copies its reads found), lexically, over non-test code:
//!
//! (1) no call of `mul_scalar` takes an argument that calls `to_bytes`: a
//! point is multiplied by a private key through `PublicKey::mul_secret`,
//! which reads the scalar from `PrivateKey::secret_scalar` and exports no
//! byte copy of it; (2) `secret_scalar`'s return type names `Zeroizing`, so
//! the scalar it lends is wiped when dropped; (3) the hand-written
//! `impl PartialEq for PublicKey` calls `ct_eq` and holds no `=` (so no
//! `==` over the bytes): a `PublicKey` can hold a secret point
//! (`SharedSecret::to_point`, `mul_scalar`).
//!
//! (4) `Schnorr::generate_proof` and the `RPuzzle` signer (`sign_with_k`)
//! read their scalars through `secret_scalar` and copy no private key out
//! through `to_bytes`, `to_hex`, `to_wif` or `to_wif_with_prefix`, and the
//! nonce bytes of `sign_with_k` and `RPuzzle::compute_r_from_k`, converted
//! through the one `k_nonce_bytes`, are held in `Zeroizing`.
//!
//! (5) the secret key-derivation files (`SECRET_SCALAR_FILES`, #1457: BRC-42
//! child derivation, BIP-32 child derivation and its key-order checks) name
//! no `BigNumber`: their scalar arithmetic runs on `k256::Scalar`, which
//! reduces modulo the order in constant time, not on the general number
//! engine. The rule reads the type's name, not the shape of any arithmetic;
//! the field-prime sites of `shamir.rs` and `polynomial.rs` are not listed.
//!
//! The scan's bound: tokens as written, so a scalar copied into a binding
//! on one line and passed on the next, a multiplication under another
//! name, or an alias of `Zeroizing` is not seen; what a wipe leaves in
//! memory (a moved value's old place, the arithmetic's own temporaries) is
//! no claim of this file.
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

mod arch_support;

use arch_support::{group_end, is_call, Source, Token};

fn source(text: &str) -> Source {
    Source {
        path: String::new(),
        text: text.to_owned(),
    }
}

/// The lines of `mul_scalar` calls whose argument calls `to_bytes`.
fn scalar_copies(tokens: &[Token<'_>]) -> Vec<usize> {
    let mut found = Vec::new();
    for at in 0..tokens.len() {
        if !is_call(tokens, at, &["mul_scalar"]) || tokens[at + 1].text != "(" {
            continue;
        }
        let end = group_end(tokens, at + 1);
        if tokens[at + 1..end]
            .iter()
            .any(|t| !t.literal && t.text == "to_bytes")
        {
            found.push(tokens[at].line);
        }
    }
    found
}

/// The tokens from the `fn` named `name` to its body's opening brace.
fn signature<'a>(tokens: &'a [Token<'a>], name: &str) -> Option<&'a [Token<'a>]> {
    let at = tokens
        .windows(2)
        .position(|w| w[0].text == "fn" && w[1].text == name)?;
    let open = tokens[at..].iter().position(|t| t.text == "{")?;
    Some(&tokens[at..at + open])
}

/// The body of `impl PartialEq for PublicKey`, when the text holds one.
fn public_key_eq_body<'a>(tokens: &'a [Token<'a>]) -> Option<&'a [Token<'a>]> {
    let header = ["impl", "PartialEq", "for", "PublicKey", "{"];
    let at = tokens
        .windows(header.len())
        .position(|w| w.iter().map(|t| t.text).eq(header))?;
    let open = at + header.len() - 1;
    Some(&tokens[open..group_end(tokens, open)])
}

fn eq_refusal(tokens: &[Token<'_>]) -> Option<&'static str> {
    let Some(body) = public_key_eq_body(tokens) else {
        return Some("no hand-written `impl PartialEq for PublicKey`");
    };
    if !body.iter().any(|t| !t.literal && t.text == "ct_eq") {
        return Some("`PublicKey`'s `eq` does not call `ct_eq`");
    }
    if body.iter().any(|t| !t.literal && t.text.contains('=')) {
        return Some("`PublicKey`'s `eq` holds an `=`");
    }
    None
}

#[test]
fn no_private_scalar_is_copied_out_for_a_point_multiplication_912() {
    let mut sites = Vec::new();
    for file in arch_support::sources() {
        for line in scalar_copies(&file.tokens()) {
            sites.push(format!("{}:{line}: {}", file.path, file.line(line)));
        }
    }
    assert!(
        sites.is_empty(),
        "a private scalar is copied out through `to_bytes` for `mul_scalar`; \
         multiply through `mul_secret`:\n{}",
        sites.join("\n")
    );

    // The rule refuses each spelling it names and passes the door.
    for planted in [
        "fn f() { b.mul_scalar(&self.to_bytes()) }",
        "fn f() { PublicKey::mul_scalar(&b, &key.to_bytes())?; }",
        "fn f() { b.mul_scalar(&Zeroizing::new(k.to_bytes())) }",
    ] {
        assert_eq!(
            scalar_copies(&source(planted).tokens()).len(),
            1,
            "{planted}"
        );
    }
    for passing in [
        "fn f() { b.mul_secret(self) }",
        "fn f() { b.mul_scalar(&e_bytes) }",
        "fn f() { let s = \"mul_scalar(&k.to_bytes())\"; }",
    ] {
        assert!(
            scalar_copies(&source(passing).tokens()).is_empty(),
            "{passing}"
        );
    }
}

#[test]
fn the_scalar_the_private_key_lends_is_wiped_when_dropped_912() {
    let file = source(&arch_support::read("src/primitives/ec/private_key.rs"));
    let tokens = file.tokens();
    let signature = signature(&tokens, "secret_scalar")
        .expect("`PrivateKey::secret_scalar` is in src/primitives/ec/private_key.rs");
    let arrow = signature
        .iter()
        .position(|t| t.text == ">" || t.text == "->")
        .expect("`secret_scalar` returns a value");
    assert!(
        signature[arrow..].iter().any(|t| t.text == "Zeroizing"),
        "`secret_scalar` returns its scalar outside `Zeroizing`"
    );

    let key = source(&arch_support::read("src/primitives/ec/public_key.rs"));
    let key_tokens = key.tokens();
    let door = signature_and_body(&key_tokens, "mul_secret");
    assert!(
        door.iter().any(|t| t.text == "secret_scalar"),
        "`mul_secret` does not read the scalar through `secret_scalar`"
    );
    assert!(
        !door.iter().any(|t| t.text == "to_bytes"),
        "`mul_secret` copies the scalar out through `to_bytes`"
    );
}

/// The tokens of the `fn` named `name`, its body included.
fn signature_and_body<'a>(tokens: &'a [Token<'a>], name: &str) -> &'a [Token<'a>] {
    let at = tokens
        .windows(2)
        .position(|w| w[0].text == "fn" && w[1].text == name)
        .unwrap_or_else(|| panic!("no `fn {name}`"));
    let open = at
        + tokens[at..]
            .iter()
            .position(|t| t.text == "{")
            .unwrap_or_else(|| panic!("`fn {name}` has no body"));
    &tokens[at..group_end(tokens, open)]
}

#[test]
fn public_key_equality_reads_its_bytes_without_an_early_exit_912() {
    let file = source(&arch_support::read("src/primitives/ec/public_key.rs"));
    assert_eq!(eq_refusal(&file.tokens()), None);

    // The rule refuses the comparison it replaced, a derive and a body that
    // keeps both.
    for planted in [
        "impl PartialEq for PublicKey { fn eq(&self, o: &Self) -> bool { self.to_compressed() == o.to_compressed() } }",
        "#[derive(Clone, PartialEq)] pub struct PublicKey { inner: K }",
        "impl PartialEq for PublicKey { fn eq(&self, o: &Self) -> bool { self.a == o.a && bool::from(self.b().ct_eq(&o.b())) } }",
    ] {
        assert!(eq_refusal(&source(planted).tokens()).is_some(), "{planted}");
    }
    let passing = "impl PartialEq for PublicKey { fn eq(&self, o: &Self) -> bool { self.to_compressed().ct_eq(&o.to_compressed()).into() } }";
    assert_eq!(eq_refusal(&source(passing).tokens()), None);
}

/// The names a function body binds to a private key: each parameter typed
/// `&PrivateKey` and each `let` of `PrivateKey::random()`.
fn private_key_names<'a>(function: &'a [Token<'a>]) -> Vec<&'a str> {
    let mut names = Vec::new();
    for at in 0..function.len().saturating_sub(3) {
        let w = &function[at..at + 4];
        if w[1].text == ":" && w[2].text == "&" && w[3].text == "PrivateKey" {
            names.push(w[0].text);
        }
        if w[0].text == "let" && w[2].text == "=" && w[3].text == "PrivateKey" {
            names.push(w[1].text);
        }
    }
    names
}

/// The lines where a private key named in `function` is copied out through
/// `to_bytes`, `to_hex`, `to_wif` or `to_wif_with_prefix`, and whether a nonce named `nonce` is copied out through
/// `to_bytes_be` or `to_bytes_be_checked` outside `Zeroizing::new(..)`.
fn key_copies(function: &[Token<'_>], nonce: Option<&str>) -> Vec<usize> {
    let names = private_key_names(function);
    let mut found = Vec::new();
    for at in 0..function.len().saturating_sub(2) {
        let w = &function[at..at + 3];
        if w[1].text != "." || w[0].literal {
            continue;
        }
        if names.contains(&w[0].text)
            && matches!(
                w[2].text,
                "to_bytes" | "to_hex" | "to_wif" | "to_wif_with_prefix"
            )
        {
            found.push(w[0].line);
        }
        if Some(w[0].text) == nonce
            && matches!(w[2].text, "to_bytes_be" | "to_bytes_be_checked")
            && !(at >= 4
                && function[at - 4].text == "Zeroizing"
                && function[at - 3].text == "::"
                && function[at - 2].text == "new"
                && function[at - 1].text == "(")
        {
            found.push(w[0].line);
        }
    }
    found
}

#[test]
fn the_proof_and_the_puzzle_signer_copy_no_secret_scalar_out_912() {
    // The third row holds the nonce alone: it binds no private key.
    for (path, name, nonce, holds_key) in [
        (
            "src/primitives/bsv/schnorr.rs",
            "generate_proof",
            None,
            true,
        ),
        (
            "src/script/templates/rpuzzle.rs",
            "sign_with_k",
            Some("k"),
            true,
        ),
        (
            "src/script/templates/rpuzzle.rs",
            "compute_r_from_k",
            Some("k"),
            false,
        ),
        (
            "src/script/templates/rpuzzle.rs",
            "k_nonce_bytes",
            Some("k"),
            false,
        ),
    ] {
        let file = source(&arch_support::read(path));
        let tokens = file.tokens();
        let function = signature_and_body(&tokens, name);
        let lines = key_copies(function, nonce);
        assert!(
            lines.is_empty(),
            "`{name}` in {path} copies a secret out unwiped at lines {lines:?}"
        );
        if holds_key {
            assert!(
                !private_key_names(function).is_empty(),
                "`{name}` in {path} binds no private key the rule can read"
            );
            assert!(
                function.iter().any(|t| t.text == "secret_scalar"),
                "`{name}` in {path} does not read its scalar through `secret_scalar`"
            );
        }
    }

    // The rule refuses each copy the bucket named and passes the door.
    for (planted, nonce) in [
        ("fn f(a: &PrivateKey) { let x = a.to_bytes(); }", None),
        ("fn f(a: &PrivateKey) { let x = a.to_hex(); }", None),
        ("fn f(a: &PrivateKey) { let x = a.to_wif(); }", None),
        (
            "fn f() { let r = PrivateKey::random(); g(&r.to_bytes()); }",
            None,
        ),
        (
            "fn f(k: &BigNumber) { let b = k.to_bytes_be(32); }",
            Some("k"),
        ),
    ] {
        let file = source(planted);
        let tokens = file.tokens();
        assert_eq!(key_copies(&tokens, nonce).len(), 1, "{planted}");
    }
    for (passing, nonce) in [
        (
            "fn f(a: &PrivateKey) { let s = a.secret_scalar(); z.to_bytes() }",
            None,
        ),
        (
            "fn f(k: &BigNumber) { let b = Zeroizing::new(k.to_bytes_be(32)); }",
            Some("k"),
        ),
        ("fn f(a: &PrivateKey) { let s = \"a.to_bytes()\"; }", None),
    ] {
        let file = source(passing);
        let tokens = file.tokens();
        assert!(key_copies(&tokens, nonce).is_empty(), "{passing}");
    }
}

/// The files whose secret scalar arithmetic moved to `k256::Scalar`. The
/// Schnorr `z = r + e*a` secret arithmetic is not here: it already reads its
/// scalars through `secret_scalar` on the curve's scalar type (#912). The
/// field-prime Shamir and polynomial arithmetic keeps `BigNumber` and is out
/// of this class (its branch is on public coordinates).
const SECRET_SCALAR_FILES: &[&str] = &[
    "src/primitives/ec/private_key.rs",
    "src/primitives/ec/public_key.rs",
    "src/compat/bip32.rs",
];

/// The lines of non-test code that name the `BigNumber` token.
fn bignumber_lines(src: &Source) -> Vec<usize> {
    src.tokens()
        .iter()
        .filter(|t| !t.literal && t.text == "BigNumber")
        .map(|t| t.line)
        .collect()
}

#[test]
fn the_secret_key_derivation_files_name_no_bignumber_1457() {
    let mut sites = Vec::new();
    for file in SECRET_SCALAR_FILES {
        let src = Source {
            path: (*file).to_string(),
            text: arch_support::read(file),
        };
        for line in bignumber_lines(&src) {
            sites.push(format!("{file}:{line}: {}", src.line(line)));
        }
    }
    assert!(
        sites.is_empty(),
        "a secret key-derivation file names `BigNumber` in non-test code; its scalar \
         arithmetic must run on the curve library's scalar field (`k256::Scalar`):\n{}",
        sites.join("\n")
    );

    // The rule refuses the moved arithmetic (the pre-move reduction, a modular
    // constant, the import) and passes the clean scalar form and a string.
    for planted in [
        "fn f() { let r = s.add(&BigNumber::from_bytes_be(&hmac)).modulo(&order); }",
        "fn f() { let n = BigNumber::secp256k1_order(); }",
        "use crate::primitives::BigNumber;",
    ] {
        assert!(
            !bignumber_lines(&source(planted)).is_empty(),
            "the rule should refuse: {planted}"
        );
    }
    for passing in [
        "fn f() { let s = <Scalar as Reduce<FieldBytes>>::reduce(&FieldBytes::from(hmac)); }",
        "fn f() { let s = \"BigNumber\"; }",
        "#[cfg(test)] mod tests { use crate::primitives::BigNumber; }",
    ] {
        assert!(
            bignumber_lines(&source(passing)).is_empty(),
            "the rule should pass: {passing}"
        );
    }
}
