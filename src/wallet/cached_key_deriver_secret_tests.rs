//! The cached deriver's kept keys (#92): each lies in an allocation of its
//! own that a cache's table never moves, and a symmetric key is wiped where
//! it lies when it is evicted and when the deriver is dropped: the address
//! each wipe wrote at (`crate::primitives::wipe::record`) is the address the
//! key lay at in its cache, read before. That the writes stay is the
//! `zeroize` crate's: no test sees a write the compiler removed.
#![cfg(test)]

use super::*;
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
    for tag in [9u8, 10, 11] {
        let counterparty = Counterparty::Other(key(tag).public_key());
        deriver
            .derive_symmetric_key(&protocol, "1", &counterparty)
            .unwrap();
        places.push(symmetric_place(
            &deriver,
            &symmetric_id(&protocol, "1", &counterparty),
        ));
    }
    record::start();
    drop(deriver);
    let mut wiped = record::take();
    wiped.sort();
    places.sort_unstable();
    assert_eq!(
        wiped,
        places
            .into_iter()
            .map(|place| (place, vec![0u8; 32]))
            .collect::<Vec<_>>(),
        "the three cached symmetric keys, each wiped where it lay in its cache"
    );
}

#[test]
fn a_kept_key_never_moves_while_its_cache_table_grows_and_rehashes_92() {
    let deriver =
        CachedKeyDeriver::new(Some(key(7)), Some(CacheConfig::default().with_max_size(28)));
    let protocol = protocol();
    let bob = Counterparty::Other(key(9).public_key());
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
    assert!(first.0.is_some() && first.1.is_some() && first.2.is_some());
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
