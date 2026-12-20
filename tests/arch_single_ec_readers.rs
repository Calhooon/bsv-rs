//! Single-reader pin for EC keys. A public key is read from bytes in production `src/` only by
//! the two key readers that refuse SEC 1 tag `05` before decoding,
//! `src/primitives/ec/public_key.rs` and `src/primitives/p256.rs`, so a new door reads a key
//! through `PublicKey::from_bytes` or `P256PublicKey::from_bytes` and cannot skip the refusal.
//!
//! The doors held are the functions named here, of the curve crates this crate pins (`k256`
//! and `p256` 0.14, `elliptic-curve` 0.14, `sec1` 0.8, `ecdsa` 0.17), that read a point from
//! bytes or a text a caller hands it: `Sec1Point::from_bytes`, `Sec1Point::from_bytes_unchecked`,
//! `Sec1Point::from_untagged_bytes` (and `EncodedPoint`, the older name of `Sec1Point`),
//! `from_sec1_bytes`, `from_sec1_point`, `from_encoded_point`, `from_affine_coordinates`,
//! `from_public_key_der`, `from_public_key_pem`, `from_jwk`, `from_jwk_str` and `decompress`
//! by name, wherever they are called, and `from_bytes` of `AffinePoint` and
//! `ProjectivePoint`. A `use` that renames one of the four point types is refused, so none is
//! reached under another name.
//! Each site is a row of [`SEC1_READERS`] with its count and its reason; any other is refused.
//!
//! Not seen, stated: a point read through `TryFrom<&[u8]>` (`VerifyingKey::try_from`, `try_into`)
//! or k256's `schnorr::VerifyingKey::from_bytes`, which a lexical scan cannot tell from any other
//! conversion.
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

mod arch_support;

use arch_support::{Source, Token};

/// The doors read by name wherever they are called.
const NAMED_DOORS: &[&str] = &[
    "from_sec1_bytes",
    "from_sec1_point",
    "from_encoded_point",
    "from_untagged_bytes",
    "from_bytes_unchecked",
    "from_affine_coordinates",
    "from_public_key_der",
    "from_public_key_pem",
    "from_jwk",
    "from_jwk_str",
    "decompress",
];

/// The point types whose `from_bytes` is a door, and which no `use` renames.
const POINT_TYPES: &[&str] = &[
    "Sec1Point",
    "EncodedPoint",
    "AffinePoint",
    "ProjectivePoint",
];

/// Each site of a door in production `src/`: its file, the door, the count and why it stands.
const SEC1_READERS: &[(&str, &str, usize, &str)] = &[
    (
        "src/primitives/ec/public_key.rs",
        "Sec1Point::from_bytes",
        1,
        "the secp256k1 reader, after its tag-05 refusal",
    ),
    (
        "src/primitives/ec/public_key.rs",
        "from_sec1_point",
        1,
        "decodes the point that reader built",
    ),
    (
        "src/primitives/p256.rs",
        "Sec1Point::from_bytes",
        1,
        "the P-256 reader, after its tag-05 refusal",
    ),
    (
        "src/primitives/p256.rs",
        "from_sec1_point",
        1,
        "decodes the point that reader built",
    ),
    (
        "src/primitives/ec/ecdsa.rs",
        "from_sec1_bytes",
        1,
        "reads `to_compressed()` of a key already parsed, never outside bytes",
    ),
];

/// The doors the tokens call, each with its line: `Type::from_bytes` for a point type, a named
/// door by its name, and `use .. as ..` of a point type as the door `<Type> as`.
fn doors(tokens: &[Token<'_>]) -> Vec<(String, usize)> {
    let mut out = Vec::new();
    for (at, token) in tokens.iter().enumerate() {
        if token.literal {
            continue;
        }
        let next = |k: usize| tokens.get(at + k).filter(|t| !t.literal).map(|t| t.text);
        if POINT_TYPES.contains(&token.text) {
            if next(1) == Some("::") && next(2) == Some("from_bytes") && next(3) == Some("(") {
                out.push((format!("{}::from_bytes", token.text), token.line));
            }
            if next(1) == Some("as") {
                out.push((format!("{} as", token.text), token.line));
            }
        }
        if NAMED_DOORS.contains(&token.text) && next(1) == Some("(") {
            out.push((token.text.to_owned(), token.line));
        }
    }
    out
}

fn sec1_refusals(sources: &[Source]) -> Vec<String> {
    let mut refusals = Vec::new();
    let mut found: Vec<(String, String, usize)> = Vec::new();
    for source in sources {
        if source.path.ends_with("_tests.rs") || source.path.ends_with("/tests.rs") {
            continue;
        }
        for (door, _) in doors(&source.tokens()) {
            // `EncodedPoint` is the older name of `Sec1Point`: one row holds both
            let door = door.replace("EncodedPoint", "Sec1Point");
            match found
                .iter_mut()
                .find(|(path, d, _)| *path == source.path && *d == door)
            {
                Some((_, _, count)) => *count += 1,
                None => found.push((source.path.clone(), door, 1)),
            }
        }
    }
    for (path, door, count) in &found {
        match SEC1_READERS
            .iter()
            .find(|(home, d, _, _)| home == path && d == door)
        {
            None => refusals.push(format!(
                "{path}: reads a key by `{door}` outside the canonical key readers \
                 (route through `PublicKey::from_bytes` or `P256PublicKey::from_bytes`)"
            )),
            Some((_, _, expected, _)) if count != expected => refusals.push(format!(
                "{path}: has {count} `{door}` site(s), expected {expected}"
            )),
            Some(_) => {}
        }
    }
    for (home, door, expected, _) in SEC1_READERS {
        if !found.iter().any(|(path, d, _)| path == home && d == door) {
            refusals.push(format!(
                "{home}: expected {expected} `{door}` site(s), found 0"
            ));
        }
    }
    refusals
}

#[test]
fn sec1_point_from_bytes_stays_in_canonical_key_readers() {
    let refusals = sec1_refusals(&arch_support::sources());
    assert!(refusals.is_empty(), "{}", refusals.join("\n"));

    // Planted: each a second reader in another file, which must be refused by its file.
    let plants = [
        "fn f(b: &[u8]) { let _ = k256::Sec1Point::from_bytes(b); }",
        "fn f(b: &[u8]) { let _ = k256::PublicKey::from_sec1_bytes(b); }",
        "fn f(b: &[u8]) { let _ = p256::ecdsa::VerifyingKey::from_sec1_bytes(b); }",
        "fn f(p: &k256::Sec1Point) { let _ = k256::AffinePoint::from_sec1_point(p); }",
        "fn f(p: &k256::EncodedPoint) { let _ = k256::PublicKey::from_encoded_point(p); }",
        "fn f(b: &[u8]) { let _ = p256::EncodedPoint::from_bytes(b); }",
        "fn f(b: &[u8]) { let _ = k256::Sec1Point::from_untagged_bytes(b.into()); }",
        "fn f(b: &k256::CompressedPoint) { let _ = k256::AffinePoint::from_bytes(b); }",
        "fn f(d: &[u8]) { let _ = p256::PublicKey::from_public_key_der(d); }",
        "fn f(s: &str) { let _ = p256::PublicKey::from_jwk_str(s); }",
        "fn f(x: &k256::FieldBytes) { let _ = k256::AffinePoint::decompress(x, 0u8.into()); }",
        "use k256::Sec1Point as Point;\nfn f(b: &[u8]) { let _ = Point::from_bytes(b); }",
    ];
    let homes: Vec<Source> = [
        "src/primitives/ec/public_key.rs",
        "src/primitives/p256.rs",
        "src/primitives/ec/ecdsa.rs",
    ]
    .iter()
    .map(|path| Source {
        path: (*path).to_owned(),
        text: arch_support::read(path),
    })
    .collect();
    let passed: Vec<&str> = plants
        .iter()
        .filter(|text| {
            let mut planted: Vec<Source> = homes
                .iter()
                .map(|home| Source {
                    path: home.path.clone(),
                    text: home.text.clone(),
                })
                .collect();
            planted.push(Source {
                path: "src/auth/second_reader.rs".to_owned(),
                text: (**text).to_owned(),
            });
            let planted_refusals = sec1_refusals(&planted);
            !(planted_refusals.len() == 1
                && planted_refusals[0].contains("src/auth/second_reader.rs"))
        })
        .copied()
        .collect();
    assert!(
        passed.is_empty(),
        "plants the check did not refuse: {passed:?}"
    );

    // a second door in a reader's own file is refused by its count
    let mut doubled: Vec<Source> = homes;
    doubled[0]
        .text
        .push_str("\nfn g(b: &[u8]) { let _ = k256::Sec1Point::from_bytes(b); }\n");
    let refused = sec1_refusals(&doubled);
    assert_eq!(refused.len(), 1, "{refused:?}");
    assert!(refused[0].contains("has 2"), "{refused:?}");
}
