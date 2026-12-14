//! #92: `PrivateKey::sign` runs RFC 6979 over the secret scalar and builds no
//! signing key. The signatures it gives are the ones the signing-key path
//! gave, byte for byte: the old body is kept here as the oracle
//! (`SigningKey::from` the key, `sign_prehash`, the low-S form) and both are
//! run over seeded keys and digests, the edges among them (the keys 1, 2 and
//! n - 1; the digests 0, n - 1, n, n + 1 and all ones, the digest at or above
//! the order being #125's case).
//!
//! The default run is a few thousand pairs; `SIGN_92_PAIRS=<n>` raises it (a
//! release run of 100,000 is the change's evidence:
//! `SIGN_92_PAIRS=100000 cargo test --release --test primitives_sign_scalar_92`).
#![cfg(feature = "primitives")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code: a failed unwrap is the test failing

use bsv_rs::primitives::ec::{PrivateKey, Signature};
use bsv_rs::primitives::hash::sha256;
use k256::ecdsa::signature::hazmat::PrehashSigner;
use k256::ecdsa::SigningKey;

/// The order n of secp256k1, big endian.
const N: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
    0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
];

/// The default count of seeded pairs, and the floor of `SIGN_92_PAIRS`.
const DEFAULT_PAIRS: usize = 2_000;

fn with_last_byte(base: [u8; 32], last: u8) -> [u8; 32] {
    let mut out = base;
    out[31] = last;
    out
}

/// The signature as the signing-key path made it before #92: the old body of
/// `PrivateKey::sign`, word for word but for the error type.
fn signing_key_path(key: &PrivateKey, digest: &[u8; 32]) -> Signature {
    let signing_key = SigningKey::from_bytes(&key.to_bytes().into()).expect("a valid key");
    let (sig, _recovery_id): (k256::ecdsa::Signature, _) = signing_key
        .sign_prehash(digest)
        .expect("the signing-key path signs a 32-byte digest");
    let mut r = [0u8; 32];
    let mut s = [0u8; 32];
    r.copy_from_slice(&sig.r().to_bytes());
    s.copy_from_slice(&sig.s().to_bytes());
    Signature::new(r, s).to_low_s()
}

fn assert_same(key: &PrivateKey, digest: &[u8; 32], label: &str) {
    let ours = key.sign(digest).expect("sign never refuses a valid key");
    let oracle = signing_key_path(key, digest);
    assert_eq!(
        ours.to_der(),
        oracle.to_der(),
        "{label}: the signature moved for digest {}",
        hex::encode(digest)
    );
    assert!(ours.is_low_s(), "{label}: not the low-S form");
}

fn pairs() -> usize {
    std::env::var("SIGN_92_PAIRS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(DEFAULT_PAIRS)
        .max(DEFAULT_PAIRS)
}

#[test]
fn signatures_are_byte_identical_to_the_signing_key_path_92() {
    let wanted = pairs();
    let mut seed = sha256(b"bsv-rs #92 sign differential");
    let mut signed = 0usize;
    let mut skipped_keys = 0usize;
    let mut at_or_above_n = 0usize;
    while signed < wanted {
        let key_bytes = sha256(&seed);
        seed = sha256(&key_bytes);
        let Ok(key) = PrivateKey::from_bytes(&key_bytes) else {
            skipped_keys += 1;
            continue;
        };
        // One digest in eight is at or above the order, so the reduction of
        // the digest is walked: half of them anywhere in [n, 2^256) (sixteen
        // bytes of ones, which n's sixteenth byte 0xfe stays under, then
        // sixteen seeded bytes), half just above n (n plus a seeded low byte).
        let digest = match signed % 16 {
            7 => {
                let mut d = [0xff; 32];
                d[16..].copy_from_slice(&seed[..16]);
                d
            }
            15 => with_last_byte(N, 0x41 | seed[0]),
            _ => seed,
        };
        if digest >= N {
            at_or_above_n += 1;
        }
        assert_same(&key, &digest, "seeded pair");
        signed += 1;
    }
    assert_eq!(signed, wanted);
    assert!(
        at_or_above_n >= wanted / 8,
        "{at_or_above_n} digests at or above n"
    );
    // A seeded key past the order is a 2^-128 event: none in the stream.
    assert_eq!(skipped_keys, 0);
}

#[test]
fn signatures_at_the_edges_are_byte_identical_to_the_signing_key_path_92() {
    let mut one = [0u8; 32];
    one[31] = 1;
    let mut two = [0u8; 32];
    two[31] = 2;
    let n_minus_one = with_last_byte(N, 0x40);
    let n_plus_one = with_last_byte(N, 0x42);
    let keys = [
        one,
        two,
        n_minus_one,
        sha256(b"edge key"),
        [0x7f; 32],
        [0x01; 32],
    ];
    let digests = [
        [0u8; 32],
        one,
        n_minus_one,
        N,
        n_plus_one,
        [0xff; 32],
        sha256(b"edge digest"),
    ];
    for key_bytes in &keys {
        let key = PrivateKey::from_bytes(key_bytes).expect("an edge key in range");
        for digest in &digests {
            assert_same(&key, digest, "edge pair");
        }
    }
}
