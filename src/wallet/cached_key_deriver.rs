//! Cached Key Derivation.
//!
//! This module provides the [`CachedKeyDeriver`] struct, which wraps [`KeyDeriver`]
//! with an LRU cache to optimize performance when the same keys are derived repeatedly.
//!
//! # Overview
//!
//! Key derivation involves computationally expensive elliptic curve operations.
//! When an application repeatedly derives the same keys (e.g., for a specific
//! counterparty and protocol), caching can significantly improve performance.
//!
//! The [`CachedKeyDeriver`] maintains separate caches for:
//! - Public keys
//! - Private keys
//! - Symmetric keys
//!
//! Each cache uses an LRU (Least Recently Used) eviction policy with a configurable
//! maximum size (default: 1000 entries).
//!
//! # Example
//!
//! ```rust
//! use bsv_rs::wallet::{CachedKeyDeriver, Protocol, SecurityLevel, Counterparty, CacheConfig, KeyDeriverApi};
//! use bsv_rs::primitives::PrivateKey;
//!
//! // Create with default cache size (1000)
//! let deriver = CachedKeyDeriver::new(Some(PrivateKey::random()), None);
//!
//! // Or with custom cache size
//! let config = CacheConfig::default().with_max_size(500);
//! let deriver = CachedKeyDeriver::new(Some(PrivateKey::random()), Some(config));
//!
//! // Use like KeyDeriver - results are cached automatically
//! let protocol = Protocol::new(SecurityLevel::App, "my application");
//! let key1 = deriver.derive_public_key(&protocol, "key-1", &Counterparty::Self_, true).unwrap();
//! let key2 = deriver.derive_public_key(&protocol, "key-1", &Counterparty::Self_, true).unwrap(); // Cached!
//! ```
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use crate::primitives::{SeededHashMap, SeededState};
// a cache lock poisoned by a panic elsewhere still holds whole entries (#134): read on, never panic again
use std::sync::{Mutex, PoisonError};

use crate::error::Result;
use crate::primitives::{PrivateKey, PublicKey, SharedSecret, SymmetricKey};

use super::key_deriver::{KeyDeriver, KeyDeriverApi};
use super::types::{Counterparty, Protocol};

/// Configuration for the cached key deriver.
///
/// `#[non_exhaustive]` (#843d8c): no struct expression builds one outside the
/// crate, a functional update that names no field included:
///
/// ```compile_fail,E0639
/// fn rebuilt(value: bsv_rs::wallet::CacheConfig) -> bsv_rs::wallet::CacheConfig {
///     bsv_rs::wallet::CacheConfig { ..value }
/// }
/// ```
///
/// ```
/// fn kept(value: bsv_rs::wallet::CacheConfig) -> bsv_rs::wallet::CacheConfig {
///     value
/// }
/// ```
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct CacheConfig {
    /// Maximum number of entries in each cache.
    pub max_size: usize,
}

crate::util::non_exhaustive::assert_no_drop!(CacheConfig, bsv_rs::wallet::CacheConfig);

impl Default for CacheConfig {
    fn default() -> Self {
        Self { max_size: 1000 }
    }
}

impl CacheConfig {
    /// Sets `max_size`.
    #[must_use]
    pub fn with_max_size(mut self, max_size: usize) -> Self {
        self.max_size = max_size;
        self
    }
}

/// Entry in the LRU cache with a timestamp for LRU eviction.
#[derive(Clone)]
struct CacheEntry<T: Clone> {
    value: T,
    access_order: u64,
}

/// A simple LRU cache implementation.
struct LruCache<T: Clone> {
    entries: SeededHashMap<String, CacheEntry<T>>,
    max_size: usize,
    access_counter: u64,
}

impl<T: Clone> LruCache<T> {
    fn new(max_size: usize) -> Self {
        Self {
            entries: SeededHashMap::with_capacity_and_hasher(max_size, SeededState::default()),
            max_size: if max_size == 0 { 1 } else { max_size },
            access_counter: 0,
        }
    }

    fn get(&mut self, key: &str) -> Option<T> {
        if let Some(entry) = self.entries.get_mut(key) {
            // Update access order for LRU
            self.access_counter += 1;
            entry.access_order = self.access_counter;
            Some(entry.value.clone())
        } else {
            None
        }
    }

    fn put(&mut self, key: String, value: T) {
        // If at capacity, evict the least recently used entry
        if self.entries.len() >= self.max_size && !self.entries.contains_key(&key) {
            self.evict_lru();
        }

        self.access_counter += 1;
        self.entries.insert(
            key,
            CacheEntry {
                value,
                access_order: self.access_counter,
            },
        );
    }

    /// The value filed under `key`, else the one `derive` gives, filed under
    /// it. The lock is held for the look and for the filing, never while
    /// deriving; a refusal of `derive` is returned and nothing is filed.
    fn get_or_derive(
        cache: &Mutex<Self>,
        key: String,
        derive: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        // Check cache first
        {
            let mut cache = cache.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(cached) = cache.get(&key) {
                return Ok(cached);
            }
        }

        // Derive and cache
        let derived = derive()?;
        {
            let mut cache = cache.lock().unwrap_or_else(PoisonError::into_inner);
            cache.put(key, derived.clone());
        }

        Ok(derived)
    }

    fn evict_lru(&mut self) {
        if self.entries.is_empty() {
            return;
        }

        // Find the entry with the lowest access order
        let lru_key = self
            .entries
            .iter()
            .min_by_key(|(_, entry)| entry.access_order)
            .map(|(k, _)| k.clone());

        if let Some(key) = lru_key {
            self.entries.remove(&key);
        }
    }

    #[allow(dead_code, reason = "called by the unit tests alone")]
    fn len(&self) -> usize {
        self.entries.len()
    }
}

/// Cached wrapper around `KeyDeriver` using LRU caching.
///
/// This implementation caches derived keys to improve performance when the
/// same keys are requested multiple times. It maintains separate LRU caches
/// for public keys, private keys, and symmetric keys.
///
/// The cache is thread-safe using interior mutability with `Mutex`.
pub struct CachedKeyDeriver {
    inner: KeyDeriver,
    public_key_cache: Mutex<LruCache<PublicKey>>,
    private_key_cache: Mutex<LruCache<PrivateKey>>,
    symmetric_key_cache: Mutex<LruCache<SymmetricKey>>,
}

impl CachedKeyDeriver {
    /// Creates a new `CachedKeyDeriver` with optional root key and cache configuration.
    ///
    /// # Arguments
    ///
    /// * `root_key` - The root private key, or None to use the "anyone" key
    /// * `config` - Optional cache configuration; defaults to 1000 max entries
    ///
    /// # Example
    ///
    /// ```rust
    /// use bsv_rs::wallet::{CachedKeyDeriver, CacheConfig};
    /// use bsv_rs::primitives::PrivateKey;
    ///
    /// // Default cache size
    /// let deriver = CachedKeyDeriver::new(Some(PrivateKey::random()), None);
    ///
    /// // Custom cache size
    /// let config = CacheConfig::default().with_max_size(2000);
    /// let deriver = CachedKeyDeriver::new(Some(PrivateKey::random()), Some(config));
    /// ```
    #[must_use]
    pub fn new(root_key: Option<PrivateKey>, config: Option<CacheConfig>) -> Self {
        let config = config.unwrap_or_default();
        let max_size = if config.max_size == 0 {
            1000
        } else {
            config.max_size
        };

        Self {
            inner: KeyDeriver::new(root_key),
            public_key_cache: Mutex::new(LruCache::new(max_size)),
            private_key_cache: Mutex::new(LruCache::new(max_size)),
            symmetric_key_cache: Mutex::new(LruCache::new(max_size)),
        }
    }

    /// Generates a cache key for lookups.
    ///
    /// The key names the derivation by its validated invoice number: the
    /// level, the normalised protocol name and the key ID that
    /// [`KeyDeriver::compute_invoice_number`] checks and the derivation uses,
    /// followed by the counterparty and `for_self`. Two requests share a key
    /// only when they name the same derivation, and a request whose protocol,
    /// level or key ID the derivation would refuse is refused here, before the
    /// lookup, in the same words. The counterparty text (`self`, `anyone` or
    /// the key's hex) and `for_self` (`true`, `false` or empty) hold no `:`,
    /// so the invoice number's own `:` cannot shift the field boundaries.
    fn cache_key(
        method: &str,
        protocol: &Protocol,
        key_id: &str,
        counterparty: &Counterparty,
        for_self: Option<bool>,
    ) -> Result<String> {
        let invoice_number = KeyDeriver::compute_invoice_number(protocol, key_id)?;
        let cp_str = Self::counterparty_key(counterparty);
        let for_self_str = for_self.map(|b| b.to_string()).unwrap_or_default();
        Ok(format!("{method}:{invoice_number}:{cp_str}:{for_self_str}"))
    }

    /// The counterparty's part of a cache key: `self`, `anyone` or the key's hex.
    fn counterparty_key(counterparty: &Counterparty) -> String {
        match counterparty {
            Counterparty::Self_ => "self".to_string(),
            Counterparty::Anyone => "anyone".to_string(),
            Counterparty::Other(pk) => pk.to_hex(),
        }
    }

    /// Returns the inner `KeyDeriver` for operations that don't benefit from caching.
    pub fn inner(&self) -> &KeyDeriver {
        &self.inner
    }

    /// Returns the root key.
    pub fn root_key(&self) -> &PrivateKey {
        self.inner.root_key()
    }
}

impl KeyDeriverApi for CachedKeyDeriver {
    fn identity_key(&self) -> PublicKey {
        self.inner.identity_key()
    }

    fn derive_public_key(
        &self,
        protocol: &Protocol,
        key_id: &str,
        counterparty: &Counterparty,
        for_self: bool,
    ) -> Result<PublicKey> {
        let cache_key = Self::cache_key("pub", protocol, key_id, counterparty, Some(for_self))?;
        LruCache::get_or_derive(&self.public_key_cache, cache_key, || {
            self.inner
                .derive_public_key(protocol, key_id, counterparty, for_self)
        })
    }

    fn derive_private_key(
        &self,
        protocol: &Protocol,
        key_id: &str,
        counterparty: &Counterparty,
    ) -> Result<PrivateKey> {
        let cache_key = Self::cache_key("priv", protocol, key_id, counterparty, None)?;
        LruCache::get_or_derive(&self.private_key_cache, cache_key, || {
            self.inner
                .derive_private_key(protocol, key_id, counterparty)
        })
    }

    fn derive_private_key_raw(
        &self,
        invoice_number: &str,
        counterparty: &Counterparty,
    ) -> Result<PrivateKey> {
        // For raw derivation, we use invoice_number as the cache key component
        // We create a synthetic protocol just for caching purposes
        let cache_key = format!(
            "priv_raw:{}:{}",
            invoice_number,
            Self::counterparty_key(counterparty)
        );
        LruCache::get_or_derive(&self.private_key_cache, cache_key, || {
            self.inner
                .derive_private_key_raw(invoice_number, counterparty)
        })
    }

    fn derive_symmetric_key(
        &self,
        protocol: &Protocol,
        key_id: &str,
        counterparty: &Counterparty,
    ) -> Result<SymmetricKey> {
        let cache_key = Self::cache_key("sym", protocol, key_id, counterparty, None)?;
        LruCache::get_or_derive(&self.symmetric_key_cache, cache_key, || {
            self.inner
                .derive_symmetric_key(protocol, key_id, counterparty)
        })
    }

    fn reveal_specific_secret(
        &self,
        counterparty: &Counterparty,
        protocol: &Protocol,
        key_id: &str,
    ) -> Result<Vec<u8>> {
        // Secrets are not cached for security reasons
        self.inner
            .reveal_specific_secret(counterparty, protocol, key_id)
    }

    fn reveal_counterparty_secret(&self, counterparty: &Counterparty) -> Result<SharedSecret> {
        // Secrets are not cached for security reasons
        self.inner.reveal_counterparty_secret(counterparty)
    }
}

impl std::fmt::Debug for CachedKeyDeriver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CachedKeyDeriver")
            .field("identity_key", &self.identity_key_hex())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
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
}
