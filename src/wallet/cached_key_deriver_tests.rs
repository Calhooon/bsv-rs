//! `cached_key_deriver.rs`'s unit tests, moved beside it for the file's line ceiling (#92); the module is still `tests`.
#![cfg(test)]

use super::*;
use crate::wallet::SecurityLevel;

#[test]
fn test_cached_key_deriver_creation() {
    let key = PrivateKey::random();
    let deriver = CachedKeyDeriver::new(Some(key.clone()), None);
    assert_eq!(deriver.identity_key(), key.public_key());
}

#[test]
fn test_cached_key_deriver_with_config() {
    let config = CacheConfig { max_size: 100 };
    let deriver = CachedKeyDeriver::new(Some(PrivateKey::random()), Some(config));
    assert_ne!(deriver.identity_key().to_hex(), "");
}

#[test]
fn test_public_key_caching() {
    let deriver = CachedKeyDeriver::new(Some(PrivateKey::random()), None);
    let protocol = Protocol::new(SecurityLevel::App, "test application");
    let key_id = "test-key";

    // First call should derive
    let key1 = deriver
        .derive_public_key(&protocol, key_id, &Counterparty::Self_, true)
        .unwrap();

    // Second call should hit cache and return same value
    let key2 = deriver
        .derive_public_key(&protocol, key_id, &Counterparty::Self_, true)
        .unwrap();

    assert_eq!(key1.to_compressed(), key2.to_compressed());
}

#[test]
fn test_private_key_caching() {
    let deriver = CachedKeyDeriver::new(Some(PrivateKey::random()), None);
    let protocol = Protocol::new(SecurityLevel::App, "test application");
    let key_id = "test-key";

    let key1 = deriver
        .derive_private_key(&protocol, key_id, &Counterparty::Self_)
        .unwrap();
    let key2 = deriver
        .derive_private_key(&protocol, key_id, &Counterparty::Self_)
        .unwrap();

    assert_eq!(key1.to_bytes(), key2.to_bytes());
}

#[test]
fn test_symmetric_key_caching() {
    let deriver = CachedKeyDeriver::new(Some(PrivateKey::random()), None);
    let protocol = Protocol::new(SecurityLevel::App, "test application");
    let key_id = "test-key";

    let key1 = deriver
        .derive_symmetric_key(&protocol, key_id, &Counterparty::Self_)
        .unwrap();
    let key2 = deriver
        .derive_symmetric_key(&protocol, key_id, &Counterparty::Self_)
        .unwrap();

    assert_eq!(key1.as_bytes(), key2.as_bytes());
}

#[test]
fn test_different_parameters_produce_different_cache_entries() {
    let deriver = CachedKeyDeriver::new(Some(PrivateKey::random()), None);
    let protocol = Protocol::new(SecurityLevel::App, "test application");

    let key1 = deriver
        .derive_public_key(&protocol, "key-1", &Counterparty::Self_, true)
        .unwrap();
    let key2 = deriver
        .derive_public_key(&protocol, "key-2", &Counterparty::Self_, true)
        .unwrap();

    assert_ne!(key1.to_compressed(), key2.to_compressed());
}

#[test]
fn test_for_self_flag_produces_different_cache_entries() {
    let alice = CachedKeyDeriver::new(Some(PrivateKey::random()), None);
    let bob = PrivateKey::random();
    let protocol = Protocol::new(SecurityLevel::App, "test application");
    let key_id = "test-key";
    let bob_counterparty = Counterparty::Other(bob.public_key());

    let key_for_self = alice
        .derive_public_key(&protocol, key_id, &bob_counterparty, true)
        .unwrap();
    let key_for_other = alice
        .derive_public_key(&protocol, key_id, &bob_counterparty, false)
        .unwrap();

    assert_ne!(key_for_self.to_compressed(), key_for_other.to_compressed());
}

#[test]
fn test_lru_cache_eviction() {
    // Create a cache with very small size
    let config = CacheConfig { max_size: 2 };
    let deriver = CachedKeyDeriver::new(Some(PrivateKey::random()), Some(config));
    let protocol = Protocol::new(SecurityLevel::App, "test application");

    // Fill the cache
    let _key1 = deriver
        .derive_public_key(&protocol, "key-1", &Counterparty::Self_, true)
        .unwrap();
    let _key2 = deriver
        .derive_public_key(&protocol, "key-2", &Counterparty::Self_, true)
        .unwrap();

    // This should evict key-1 (LRU)
    let _key3 = deriver
        .derive_public_key(&protocol, "key-3", &Counterparty::Self_, true)
        .unwrap();

    // All keys should still derive correctly (just not from cache for key-1)
    let key1_again = deriver
        .derive_public_key(&protocol, "key-1", &Counterparty::Self_, true)
        .unwrap();
    assert_ne!(key1_again.to_hex(), "");
}

#[test]
fn test_cached_deriver_implements_api_trait() {
    fn use_deriver<D: KeyDeriverApi>(deriver: &D) -> PublicKey {
        let protocol = Protocol::new(SecurityLevel::App, "trait test");
        deriver
            .derive_public_key(&protocol, "key-1", &Counterparty::Self_, true)
            .unwrap()
    }

    let cached = CachedKeyDeriver::new(Some(PrivateKey::random()), None);
    let key = use_deriver(&cached);
    assert_ne!(key.to_hex(), "");
}

/// #1328: each of the four derivations answers what the inner deriver
/// answers, the first time and from its cache, and files its answer
/// under the key text that names its method, its protocol, its key ID,
/// its counterparty (`self`, `anyone` or the key's hex) and `for_self`.
#[test]
fn each_derivation_answers_as_the_inner_deriver_and_files_under_its_key_1328() {
    let deriver = CachedKeyDeriver::new(Some(PrivateKey::from_bytes(&[7; 32]).unwrap()), None);
    let inner = deriver.inner();
    let protocol = Protocol::new(SecurityLevel::Counterparty, "cache tests");
    let other = PrivateKey::from_bytes(&[9; 32]).unwrap().public_key();
    for counterparty in [
        Counterparty::Self_,
        Counterparty::Anyone,
        Counterparty::Other(other),
    ] {
        let name = match &counterparty {
            Counterparty::Self_ => "self".to_string(),
            Counterparty::Anyone => "anyone".to_string(),
            Counterparty::Other(key) => key.to_hex(),
        };
        for _ in 0..2 {
            let public = deriver
                .derive_public_key(&protocol, "k1", &counterparty, false)
                .unwrap();
            assert_eq!(
                public,
                inner
                    .derive_public_key(&protocol, "k1", &counterparty, false)
                    .unwrap()
            );
            let private = deriver
                .derive_private_key(&protocol, "k1", &counterparty)
                .unwrap();
            assert_eq!(
                private.to_bytes(),
                inner
                    .derive_private_key(&protocol, "k1", &counterparty)
                    .unwrap()
                    .to_bytes()
            );
            let raw = deriver
                .derive_private_key_raw("2-cache tests-k1", &counterparty)
                .unwrap();
            assert_eq!(
                raw.to_bytes(),
                inner
                    .derive_private_key_raw("2-cache tests-k1", &counterparty)
                    .unwrap()
                    .to_bytes()
            );
            let symmetric = deriver
                .derive_symmetric_key(&protocol, "k1", &counterparty)
                .unwrap();
            assert_eq!(
                symmetric.as_bytes(),
                inner
                    .derive_symmetric_key(&protocol, "k1", &counterparty)
                    .unwrap()
                    .as_bytes()
            );
        }
        let mut public = deriver.public_key_cache.lock().unwrap();
        assert!(
            public
                .get(&format!("pub:2-cache tests-k1:{name}:false"))
                .is_some(),
            "{name}"
        );
        let mut private = deriver.private_key_cache.lock().unwrap();
        assert!(
            private
                .get(&format!("priv:2-cache tests-k1:{name}:"))
                .is_some(),
            "{name}"
        );
        assert!(
            private
                .get(&format!("priv_raw:2-cache tests-k1:{name}"))
                .is_some(),
            "{name}"
        );
        let mut symmetric = deriver.symmetric_key_cache.lock().unwrap();
        assert!(
            symmetric
                .get(&format!("sym:2-cache tests-k1:{name}:"))
                .is_some(),
            "{name}"
        );
    }
    assert_eq!(deriver.public_key_cache.lock().unwrap().len(), 3);
    assert_eq!(deriver.private_key_cache.lock().unwrap().len(), 6);
    assert_eq!(deriver.symmetric_key_cache.lock().unwrap().len(), 3);
}

/// A derivation request whose protocol name, level or key ID the inner
/// deriver would refuse is refused here too, before the cache is read, and
/// is never answered from a valid entry whose derivation happens to name
/// the same text once the fields are joined.
#[test]
fn a_malformed_request_is_refused_before_the_cache_is_read_1636() {
    let deriver = CachedKeyDeriver::new(Some(PrivateKey::from_bytes(&[7; 32]).unwrap()), None);
    // A valid request caches a symmetric key; its derivation names the
    // protocol "payments" and the key ID "a:b".
    let valid = Protocol::new(SecurityLevel::App, "payments");
    deriver
        .derive_symmetric_key(&valid, "a:b", &Counterparty::Self_)
        .unwrap();
    // A request whose protocol name carries a ':' is malformed: the inner
    // deriver refuses it.
    let malformed = Protocol::new(SecurityLevel::App, "payments:a");
    let inner = KeyDeriver::new(Some(PrivateKey::from_bytes(&[7; 32]).unwrap()));
    assert!(inner
        .derive_symmetric_key(&malformed, "b", &Counterparty::Self_)
        .is_err());
    // So the cached deriver must refuse it too, rather than answer from the
    // valid entry above.
    assert!(
        deriver
            .derive_symmetric_key(&malformed, "b", &Counterparty::Self_)
            .is_err(),
        "a malformed protocol must be refused, not read from a valid cache entry"
    );
    // The private-key and public-key caches refuse it the same way, each
    // after a valid request of its own has filled that cache.
    deriver
        .derive_private_key(&valid, "a:b", &Counterparty::Self_)
        .unwrap();
    assert!(deriver
        .derive_private_key(&malformed, "b", &Counterparty::Self_)
        .is_err());
    deriver
        .derive_public_key(&valid, "a:b", &Counterparty::Self_, true)
        .unwrap();
    assert!(deriver
        .derive_public_key(&malformed, "b", &Counterparty::Self_, true)
        .is_err());
}

#[test]
fn test_inner_access() {
    let root_key = PrivateKey::random();
    let deriver = CachedKeyDeriver::new(Some(root_key.clone()), None);

    // Can access inner deriver
    assert_eq!(
        deriver.inner().identity_key().to_compressed(),
        root_key.public_key().to_compressed()
    );
}
