//! #92: the cached deriver keeps each counterparty's shared secret, and
//! every key it derives is byte for byte the key BRC-42 gives, with eviction
//! running (`max_size` 1 and 2) and without.
//!
//! The oracle uses no derivation door of the crate: the shared secret by
//! `PrivateKey::derive_shared_secret`, the HMAC by `sha256_hmac`, the sum
//! `(key + hmac) mod n` by `BigNumber`, the public keys by `public_key`.
#![cfg(feature = "wallet")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // Test assertions.

use bsv_rs::primitives::{sha256, sha256_hmac, BigNumber, PrivateKey, PublicKey};
use bsv_rs::wallet::{
    CacheConfig, CachedKeyDeriver, Counterparty, KeyDeriver, KeyDeriverApi, Protocol, SecurityLevel,
};

/// A key from a seed and a tag, the same for every run.
fn seeded_key(seed: u32, tag: &str) -> PrivateKey {
    let mut round = 0u32;
    loop {
        let bytes = sha256(&[tag.as_bytes(), &seed.to_be_bytes(), &round.to_be_bytes()].concat());
        if let Ok(key) = PrivateKey::from_bytes(&bytes) {
            return key;
        }
        round += 1;
    }
}

/// `(key + HMAC(secret, invoice)) mod n`, the BRC-42 child of `key`.
fn child(key: &PrivateKey, secret: &[u8; 33], invoice: &str) -> PrivateKey {
    let n = BigNumber::secp256k1_order();
    let hmac = sha256_hmac(secret, invoice.as_bytes());
    let sum = BigNumber::from_bytes_be(&key.to_bytes())
        .add(&BigNumber::from_bytes_be(&hmac))
        .modulo(&n);
    PrivateKey::from_bytes(&sum.to_bytes_be(32)).unwrap()
}

/// The four derivations by the oracle: the private key, the public key for
/// self and for the counterparty, and the symmetric key.
fn oracle(
    root: &PrivateKey,
    counterparty: &PrivateKey,
    invoice: &str,
) -> ([u8; 32], [u8; 33], [u8; 33], [u8; 32]) {
    let secret = root
        .derive_shared_secret(&counterparty.public_key())
        .unwrap()
        .to_compressed();
    let mine = child(root, &secret, invoice);
    let theirs = child(counterparty, &secret, invoice).public_key();
    let symmetric = mine.derive_shared_secret(&theirs).unwrap().x();
    (
        mine.to_bytes(),
        mine.public_key().to_compressed(),
        theirs.to_compressed(),
        symmetric,
    )
}

/// Every door of `deriver` against the oracle, for one counterparty.
fn check(
    deriver: &dyn KeyDeriverApi,
    root: &PrivateKey,
    counterparty: &Counterparty,
    counterparty_key: &PrivateKey,
    key_id: &str,
) {
    let protocol = Protocol::new(SecurityLevel::Counterparty, "cached secret");
    let invoice = format!("2-cached secret-{key_id}");
    let (private, public_self, public_other, symmetric) = oracle(root, counterparty_key, &invoice);
    let what = format!("{counterparty:?} {key_id}");
    assert_eq!(
        deriver
            .derive_private_key(&protocol, key_id, counterparty)
            .unwrap()
            .to_bytes(),
        private,
        "{what}"
    );
    assert_eq!(
        deriver
            .derive_private_key_raw(&invoice, counterparty)
            .unwrap()
            .to_bytes(),
        private,
        "{what}"
    );
    let public = |for_self| -> [u8; 33] {
        deriver
            .derive_public_key(&protocol, key_id, counterparty, for_self)
            .unwrap()
            .to_compressed()
    };
    assert_eq!(public(true), public_self, "{what}");
    assert_eq!(public(false), public_other, "{what}");
    assert_eq!(
        deriver
            .derive_symmetric_key(&protocol, key_id, counterparty)
            .unwrap()
            .as_bytes(),
        &symmetric,
        "{what}"
    );
}

#[test]
fn every_cached_derivation_equals_brc42_byte_for_byte_while_eviction_runs_92() {
    let anyone = PrivateKey::from_bytes(&{
        let mut one = [0u8; 32];
        one[31] = 1;
        one
    })
    .unwrap();
    for seed in 0..4u32 {
        let root = seeded_key(seed, "root");
        let others: Vec<PrivateKey> = (0..3).map(|i| seeded_key(seed * 8 + i, "other")).collect();
        let mut parties = vec![
            (Counterparty::Self_, root.clone()),
            (Counterparty::Anyone, anyone.clone()),
        ];
        for other in &others {
            parties.push((Counterparty::Other(other.public_key()), other.clone()));
        }
        let derivers: Vec<Box<dyn KeyDeriverApi>> = vec![
            Box::new(KeyDeriver::new(Some(root.clone()))),
            Box::new(CachedKeyDeriver::new(
                Some(root.clone()),
                Some(CacheConfig::default().with_max_size(1)),
            )),
            Box::new(CachedKeyDeriver::new(
                Some(root.clone()),
                Some(CacheConfig::default().with_max_size(2)),
            )),
            Box::new(CachedKeyDeriver::new(Some(root.clone()), None)),
        ];
        for deriver in &derivers {
            // each counterparty twice, interleaved, so a small cache evicts
            // and derives a counterparty's secret again
            for round in 0..2 {
                for (at, (counterparty, key)) in parties.iter().enumerate() {
                    let key_id = format!("s{seed}-r{round}-{}", (at * 7 + round) % 3);
                    check(deriver.as_ref(), &root, counterparty, key, &key_id);
                }
            }
        }
    }
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct Brc42PrivateVector {
    sender_public_key: String,
    recipient_private_key: String,
    invoice_number: String,
    private_key: String,
}

#[test]
fn the_brc42_private_vectors_hold_through_the_cached_deriver_92() {
    let text = std::fs::read_to_string("tests/vectors/brc42_private.json").unwrap();
    let vectors: Vec<Brc42PrivateVector> = serde_json::from_str(&text).unwrap();
    assert!(!vectors.is_empty());
    for max_size in [1, 2, 1000] {
        for vector in &vectors {
            let root = PrivateKey::from_hex(&vector.recipient_private_key).unwrap();
            let sender =
                Counterparty::Other(PublicKey::from_hex(&vector.sender_public_key).unwrap());
            let deriver = CachedKeyDeriver::new(
                Some(root),
                Some(CacheConfig::default().with_max_size(max_size)),
            );
            for _ in 0..2 {
                assert_eq!(
                    deriver
                        .derive_private_key_raw(&vector.invoice_number, &sender)
                        .unwrap()
                        .to_hex(),
                    vector.private_key
                );
            }
        }
    }
}

/// After use, every refusal of the cached deriver (a malformed protocol, an
/// empty or long key ID, a secret asked for `self`) carries in its text no
/// hex of the root key, the kept secret or a key derived from it.
#[test]
fn the_cached_deriver_refusals_after_use_carry_no_secret_92() {
    let root = seeded_key(92, "root");
    let bob = seeded_key(92, "bob");
    let counterparty = Counterparty::Other(bob.public_key());
    let shared = root.derive_shared_secret(&bob.public_key()).unwrap();
    let deriver = CachedKeyDeriver::new(Some(root.clone()), None);
    let good = Protocol::new(SecurityLevel::Counterparty, "kept secret");
    let child_key = deriver
        .derive_private_key(&good, "1", &counterparty)
        .unwrap();
    let secrets = [
        root.to_hex(),
        child_key.to_hex(),
        bsv_rs::primitives::to_hex(&shared.to_compressed()),
        bsv_rs::primitives::to_hex(&shared.x()),
    ];
    let bad = Protocol::new(SecurityLevel::Counterparty, "kept:secret");
    let long = "k".repeat(801);
    let refusals = [
        deriver
            .derive_private_key(&bad, "1", &counterparty)
            .map(drop),
        deriver
            .derive_private_key(&good, "", &counterparty)
            .map(drop),
        deriver
            .derive_public_key(&good, &long, &counterparty, true)
            .map(drop),
        deriver
            .derive_symmetric_key(&bad, "1", &counterparty)
            .map(drop),
        deriver
            .reveal_specific_secret(&counterparty, &bad, "1")
            .map(drop),
        deriver
            .reveal_counterparty_secret(&Counterparty::Self_)
            .map(drop),
    ];
    for refusal in refusals {
        let error = refusal.expect_err("refused");
        for text in [error.to_string(), format!("{error:?}")] {
            for secret in &secrets {
                assert!(
                    !text.to_lowercase().contains(secret.as_str()),
                    "a refusal's text carries a secret ({} chars)",
                    secret.len()
                );
            }
        }
    }
}
