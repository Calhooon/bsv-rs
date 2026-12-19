//! The cached deriver's kept keys and kept shared secrets (#92): each lies
//! in an allocation of its own that a cache's table never moves, and a
//! symmetric key or a secret is wiped where it lies when it is evicted and
//! when the deriver is dropped: the address each wipe wrote at
//! (`crate::primitives::wipe::record`) is the address the key or the secret
//! lay at in its cache, read before. One key exchange a counterparty. That
//! the writes stay is the `zeroize` crate's: no test sees a write the
//! compiler removed.
#![cfg(test)]

use super::*;
use crate::primitives::ec::public_key::ecdh_count;
use crate::primitives::wipe::record;
use crate::wallet::SecurityLevel;

fn key(tag: u8) -> PrivateKey {
    PrivateKey::from_bytes(&[tag; 32]).unwrap()
}

fn protocol() -> Protocol {
    Protocol::new(SecurityLevel::Counterparty, "secret cache tests")
}

/// The address of the bytes of the symmetric key filed under `id`, where
/// it lies in its cache.
fn symmetric_place(deriver: &CachedKeyDeriver, id: &str) -> usize {
    deriver
        .symmetric_key_cache
        .lock()
        .unwrap()
        .entries
        .get(id)
        .unwrap()
        .value
        .as_bytes()
        .as_ptr()
        .addr()
}

/// The address of the bytes of the secret kept for `counterparty`, where it
/// lies in its cache.
fn secret_place(deriver: &CachedKeyDeriver, counterparty: &PublicKey) -> usize {
    deriver.shared_secrets.place_of(counterparty).unwrap()
}

/// The ECDH multiplications `run` makes on this thread.
fn exchanges(run: impl FnOnce()) -> u64 {
    let before = ecdh_count::read();
    run();
    ecdh_count::read() - before
}

fn symmetric_id(protocol: &Protocol, key_id: &str, counterparty: &Counterparty) -> String {
    CachedKeyDeriver::cache_key("sym", protocol, key_id, counterparty, None).unwrap()
}

#[test]
fn a_cached_private_and_symmetric_key_wipe_on_drop_and_a_public_key_does_not_92() {
    // a public key is no secret and has no drop of its own: it is not wiped
    assert!(!std::mem::needs_drop::<PublicKey>());
    assert!(std::mem::needs_drop::<PrivateKey>());
    assert!(std::mem::needs_drop::<SymmetricKey>());
}

#[test]
fn every_cached_symmetric_key_is_wiped_when_the_deriver_is_dropped_92() {
    let deriver = CachedKeyDeriver::new(Some(key(7)), None);
    let protocol = protocol();
    let mut places = Vec::new();
    let mut secret_places = Vec::new();
    for tag in [9u8, 10, 11] {
        let counterparty = Counterparty::Other(key(tag).public_key());
        deriver
            .derive_symmetric_key(&protocol, "1", &counterparty)
            .unwrap();
        places.push(symmetric_place(
            &deriver,
            &symmetric_id(&protocol, "1", &counterparty),
        ));
        secret_places.push(secret_place(&deriver, &key(tag).public_key()));
    }
    record::start();
    drop(deriver);
    let mut wiped = record::take();
    wiped.sort();
    let mut expected: Vec<_> = places
        .into_iter()
        .map(|place| (place, vec![0u8; 32]))
        .chain(
            secret_places
                .into_iter()
                .map(|place| (place, vec![0u8; 33])),
        )
        .collect();
    expected.sort();
    assert_eq!(
        wiped, expected,
        "the three cached symmetric keys and the three kept secrets, each wiped where it lay \
         in its cache, and nothing else"
    );
}

#[test]
fn a_kept_key_never_moves_while_its_cache_table_grows_and_rehashes_92() {
    let deriver =
        CachedKeyDeriver::new(Some(key(7)), Some(CacheConfig::default().with_max_size(28)));
    let protocol = protocol();
    let bob_key = key(9).public_key();
    let bob = Counterparty::Other(bob_key.clone());
    let public_id = CachedKeyDeriver::cache_key("pub", &protocol, "hot", &bob, Some(true)).unwrap();
    let private_id = CachedKeyDeriver::cache_key("priv", &protocol, "hot", &bob, None).unwrap();
    let symmetric_id = CachedKeyDeriver::cache_key("sym", &protocol, "hot", &bob, None).unwrap();
    let places = || {
        (
            deriver
                .public_key_cache
                .lock()
                .unwrap()
                .place_of(&public_id),
            deriver
                .private_key_cache
                .lock()
                .unwrap()
                .place_of(&private_id),
            deriver
                .symmetric_key_cache
                .lock()
                .unwrap()
                .place_of(&symmetric_id),
            deriver.shared_secrets.place_of(&bob_key),
        )
    };
    deriver
        .derive_public_key(&protocol, "hot", &bob, true)
        .unwrap();
    deriver.derive_private_key(&protocol, "hot", &bob).unwrap();
    deriver
        .derive_symmetric_key(&protocol, "hot", &bob)
        .unwrap();
    let first = places();
    assert!(first.0.is_some() && first.1.is_some() && first.2.is_some() && first.3.is_some());
    // every turn files new entries in each cache and evicts the oldest, so
    // each table fills with removed buckets and rehashes or grows; bob's
    // entries, used again each turn, stay filed
    for turn in 0u8..200 {
        let other = Counterparty::Other(key(turn + 20).public_key());
        let id = format!("turn {turn}");
        deriver
            .derive_public_key(&protocol, &id, &other, true)
            .unwrap();
        deriver.derive_private_key(&protocol, &id, &other).unwrap();
        deriver
            .derive_symmetric_key(&protocol, &id, &other)
            .unwrap();
        deriver
            .derive_public_key(&protocol, "hot", &bob, true)
            .unwrap();
        deriver.derive_private_key(&protocol, "hot", &bob).unwrap();
        deriver
            .derive_symmetric_key(&protocol, "hot", &bob)
            .unwrap();
        deriver.derive_private_key(&protocol, &id, &bob).unwrap();
        assert_eq!(places(), first, "turn {turn}: a kept value moved");
    }
}

#[test]
fn an_evicted_symmetric_key_is_wiped_where_it_lies_in_its_cache_92() {
    let deriver =
        CachedKeyDeriver::new(Some(key(7)), Some(CacheConfig::default().with_max_size(1)));
    let protocol = protocol();
    let bob = Counterparty::Other(key(9).public_key());
    let first = deriver.derive_symmetric_key(&protocol, "1", &bob).unwrap();
    let place = symmetric_place(&deriver, &symmetric_id(&protocol, "1", &bob));
    record::start();
    let second = deriver.derive_symmetric_key(&protocol, "2", &bob).unwrap();
    let wiped = record::take();
    assert_eq!(
        wiped,
        [(place, vec![0u8; 32])],
        "the first key's cache entry, evicted, is the one value dropped, wiped where it lay"
    );
    assert_ne!(first.as_bytes(), second.as_bytes());
}

#[test]
fn a_second_key_id_for_one_counterparty_computes_no_second_ecdh_92() {
    let deriver = CachedKeyDeriver::new(Some(key(7)), None);
    let bob = Counterparty::Other(key(9).public_key());
    let protocol = protocol();
    assert_eq!(
        exchanges(|| {
            deriver.derive_private_key(&protocol, "k1", &bob).unwrap();
        }),
        1,
        "the first key ID for a counterparty makes its one key exchange"
    );
    assert_eq!(
        exchanges(|| {
            deriver.derive_private_key(&protocol, "k2", &bob).unwrap();
            deriver.derive_private_key_raw("2-raw-k3", &bob).unwrap();
            deriver
                .derive_public_key(&protocol, "k4", &bob, true)
                .unwrap();
            deriver
                .derive_public_key(&protocol, "k5", &bob, false)
                .unwrap();
        }),
        0,
        "a new key ID for a counterparty met before makes no key exchange"
    );
    assert_eq!(
        exchanges(|| {
            deriver.derive_symmetric_key(&protocol, "k6", &bob).unwrap();
        }),
        1,
        "a symmetric key makes only the exchange of its two derived keys"
    );
    assert_eq!(
        exchanges(|| {
            deriver
                .derive_private_key(&protocol, "k1", &Counterparty::Self_)
                .unwrap();
            deriver
                .derive_private_key(&protocol, "k1", &Counterparty::Anyone)
                .unwrap();
        }),
        2,
        "each new counterparty makes its own exchange"
    );
}

#[test]
fn the_least_recently_used_secret_is_evicted_at_max_size_92() {
    let deriver =
        CachedKeyDeriver::new(Some(key(7)), Some(CacheConfig::default().with_max_size(2)));
    let protocol = protocol();
    let [a, b, c] = [11u8, 12, 13].map(|tag| key(tag).public_key());
    for (id, other) in [("1", &a), ("2", &b), ("3", &a)] {
        deriver
            .derive_private_key(&protocol, id, &Counterparty::Other(other.clone()))
            .unwrap();
    }
    assert_eq!(
        deriver.shared_secrets.counterparties(),
        [b.to_compressed(), a.to_compressed()]
    );
    let made = exchanges(|| {
        deriver
            .derive_private_key(&protocol, "4", &Counterparty::Other(c.clone()))
            .unwrap();
    });
    assert_eq!(made, 1);
    assert_eq!(
        deriver.shared_secrets.counterparties(),
        [a.to_compressed(), c.to_compressed()],
        "b, the least recently used, is evicted; a, used again, stays"
    );
    assert_eq!(
        exchanges(|| {
            deriver
                .derive_private_key(&protocol, "5", &Counterparty::Other(b.clone()))
                .unwrap();
        }),
        1,
        "an evicted counterparty's secret is derived again"
    );
}

#[test]
fn a_refused_child_leaves_the_counterpartys_secret_kept_92() {
    let deriver = CachedKeyDeriver::new(Some(key(7)), None);
    let protocol = protocol();
    let bob_key = key(9).public_key();
    let bob = Counterparty::Other(bob_key.clone());
    // A root whose child is zero for bob's secret S and an invoice text is
    // the negation of the reduced HMAC of S and that text; the deriver's own
    // root reaches a zero child only by a preimage search, as S is made from
    // it. So the refusal is made in the deriver's own borrow of the secret,
    // by the derivation's own arithmetic over the secret it lends, and it is
    // a refusal only when the secret lent is bob's.
    let bobs_secret = key(7)
        .derive_shared_secret(&bob_key)
        .unwrap()
        .to_compressed();
    let invoice = "2-secret cache tests-refused";
    let offset = crate::primitives::ec::private_key::brc42_offset(&bobs_secret, invoice);
    let refusing_root = PrivateKey::from_bytes(&(-*offset).to_bytes()).unwrap();
    let made = exchanges(|| {
        let refused = deriver.with_met_counterparty(&bob, |_, secret| {
            refusing_root.derive_child_from_secret(secret, invoice)
        });
        assert_eq!(
            refused.unwrap_err(),
            crate::error::Error::CryptoError("Derived key would be zero".to_string())
        );
    });
    assert_eq!(made, 1, "the refused request made bob's one key exchange");
    assert_eq!(
        deriver.shared_secrets.counterparties(),
        [bob_key.to_compressed()],
        "the secret is kept after the refusal"
    );
    let uncached = KeyDeriver::new(Some(key(7)));
    let mut answers = Vec::new();
    assert_eq!(
        exchanges(|| {
            answers.push(
                deriver
                    .derive_private_key(&protocol, "after", &bob)
                    .unwrap(),
            );
        }),
        0,
        "the next key ID for bob makes no key exchange"
    );
    assert_eq!(
        answers[0],
        uncached
            .derive_private_key(&protocol, "after", &bob)
            .unwrap(),
        "and derives the key an uncached deriver derives"
    );
}

#[test]
fn an_evicted_secret_is_wiped_where_it_lies_92() {
    let deriver =
        CachedKeyDeriver::new(Some(key(7)), Some(CacheConfig::default().with_max_size(1)));
    let protocol = protocol();
    let bob = key(9).public_key();
    let carol = key(10).public_key();
    deriver
        .derive_private_key(&protocol, "1", &Counterparty::Other(bob.clone()))
        .unwrap();
    let place = secret_place(&deriver, &bob);
    record::start();
    deriver
        .derive_private_key(&protocol, "2", &Counterparty::Other(carol.clone()))
        .unwrap();
    let wiped = record::take();
    assert_eq!(
        wiped,
        [(place, vec![0u8; 33])],
        "bob's secret, evicted, is the one value wiped, where it lay"
    );
    assert_eq!(
        deriver.shared_secrets.counterparties(),
        [carol.to_compressed()]
    );
}

#[test]
fn a_secret_evicted_while_a_derivation_reads_it_is_wiped_where_it_lies_when_that_ends_92() {
    let deriver =
        CachedKeyDeriver::new(Some(key(7)), Some(CacheConfig::default().with_max_size(1)));
    let protocol = protocol();
    let bob = Counterparty::Other(key(9).public_key());
    let carol = Counterparty::Other(key(10).public_key());
    let mut place = 0;
    deriver
        .with_met_counterparty(&bob, |_, secret| {
            place = secret.as_ptr().addr();
            record::start();
            // carol's secret takes the one slot: bob's leaves the table
            // while this derivation still reads it
            deriver.derive_private_key(&protocol, "1", &carol)?;
            assert_eq!(
                record::take(),
                [],
                "a secret a derivation still reads is not wiped under it"
            );
            assert_ne!(secret, &[0u8; 33]);
            Ok(())
        })
        .unwrap();
    assert_eq!(
        record::take(),
        [(place, vec![0u8; 33])],
        "bob's secret is wiped where it lay when the derivation that read it ends"
    );
}

#[test]
fn a_secret_whose_key_exchange_is_refused_is_wiped_where_it_was_written_and_not_kept_92() {
    let deriver = CachedKeyDeriver::new(Some(key(7)), None);
    let bob = key(9).public_key();
    let refusal = crate::error::Error::PointAtInfinity;
    let mut place = 0;
    record::start();
    let refused = deriver.shared_secrets.with_secret(
        &bob,
        |out| {
            // a key exchange that wrote part of its answer before it refused
            out.fill(0xA5);
            place = out.as_ptr().addr();
            Err(refusal.clone())
        },
        |_| Ok(()),
    );
    assert_eq!(refused.unwrap_err(), refusal);
    assert_eq!(
        record::take(),
        [(place, vec![0u8; 33])],
        "the place the refused secret was written at is wiped"
    );
    assert_eq!(
        deriver.shared_secrets.counterparties(),
        [[0u8; 33]; 0],
        "nothing is kept"
    );
}
