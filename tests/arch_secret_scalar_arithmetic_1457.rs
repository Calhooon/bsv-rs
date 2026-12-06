//! The secret key-derivation files carry no general big-number type.
//!
//! The scalar arithmetic of BRC-42 child derivation
//! (`src/primitives/ec/private_key.rs`, `public_key.rs`) and of BIP-32 child
//! derivation and key-order checks (`src/compat/bip32.rs`) runs on the curve
//! library's scalar field (`k256::Scalar`), which reduces modulo the order `n`
//! in constant time, not on the crate's general `BigNumber`. A secret-carrying
//! summand of `(self + hmac) mod n` belongs on the curve's own constant-time
//! scalar type; keeping it there narrows the general number engine's contract
//! toward public values. This rule keeps the class from silently reopening: a
//! secret key-derivation file names no `BigNumber` in non-test code, so its
//! scalar arithmetic cannot drift back onto the general engine.
//!
//! The scan's bound: a lexical token scan over non-test code (comments and
//! string literals are opaque; `#[cfg(test)]` modules are skipped, as the
//! shared scanner skips them). It reads the `BigNumber` type name, not the
//! shape of any arithmetic; the field-prime sites of `shamir.rs` and
//! `polynomial.rs`, which keep `BigNumber`, are not in its list.
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

mod arch_support;

use arch_support::{read, Source};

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

fn source(text: &str) -> Source {
    Source {
        path: String::new(),
        text: text.to_owned(),
    }
}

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
            text: read(file),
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
