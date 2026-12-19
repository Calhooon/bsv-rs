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
//! - Each counterparty's shared secret with the root key, so a new key ID
//!   for a counterparty met before costs no second ECDH (#92)
//!
//! Each cache uses an LRU (Least Recently Used) eviction policy with a configurable
//! maximum size (default: 1000 entries).
//!
//! A derivation for a counterparty the deriver has met before (and not yet
//! evicted) answers faster than one for a new counterparty, so the time of a
//! derivation shows whether the deriver met that counterparty lately. A
//! caller that must not show which counterparties it derived for before uses
//! a deriver of its own, or [`KeyDeriver`], which keeps nothing.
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
use super::types::{check_protocol_name, Counterparty, Protocol};

mod secret_cache;
use secret_cache::SecretCache;

#[cfg(test)]
#[path = "cached_key_deriver_key_tests.rs"]
mod key_tests;

/// Room for any cache key a request validation admits: each part at its
/// longest, with the separators: the longest method (`priv`), a level and its
/// `-`, a 430-byte protocol name (one that opens with
/// `specific linkage revelation `), an 800-byte key ID, a key's 66 hex digits
/// and `false` (#92). That is 1,311 bytes, one more than the longest key
/// admitted (1,310, `pub` with `false`): `priv` is written with no `for_self`,
/// so no request joins the two.
const KEY_ROOM: usize =
    "priv:".len() + "0-".len() + 430 + "-".len() + 800 + ":".len() + 66 + ":".len() + "false".len();

/// A cache key written on the stack, so a hit asks nothing of the heap (#92):
/// [`KEY_ROOM`] bytes and how many of them are written.
struct KeyText {
    bytes: [u8; KEY_ROOM],
    len: usize,
}

impl KeyText {
    fn new() -> Self {
        Self {
            bytes: [0; KEY_ROOM],
            len: 0,
        }
    }

    /// Appends `part`; `None`, and nothing written, when it does not fit.
    fn push(&mut self, part: &[u8]) -> Option<()> {
        let end = self.len.checked_add(part.len())?;
        self.bytes.get_mut(self.len..end)?.copy_from_slice(part);
        self.len = end;
        Some(())
    }

    /// Appends the counterparty's part: `self`, `anyone` or the key's
    /// compressed form in lowercase hex, the text `to_hex` writes.
    fn push_counterparty(&mut self, counterparty: &Counterparty) -> Option<()> {
        match counterparty {
            Counterparty::Self_ => self.push(b"self"),
            Counterparty::Anyone => self.push(b"anyone"),
            Counterparty::Other(pk) => {
                for byte in pk.to_compressed() {
                    self.push(&crate::primitives::encoding::hex_pair(byte))?;
                }
                Some(())
            }
        }
    }

    /// The text written; `None` were it not UTF-8, which every part pushed is.
    fn as_str(&self) -> Option<&str> {
        std::str::from_utf8(self.bytes.get(..self.len)?).ok()
    }
}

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

/// Entry in the LRU cache with a timestamp for LRU eviction. The value lies
/// in an allocation of its own for its whole life in the cache, so a table
/// that grows or rehashes moves the pointer and never the value: a private
/// or symmetric key is wiped by its own drop where it lies, never left
/// behind by a move (#92).
struct CacheEntry<T: Clone> {
    value: Box<T>,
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
            Some(T::clone(&entry.value))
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
                value: Box::new(value),
                access_order: self.access_counter,
            },
        );
    }

    /// The value filed under `key`, else the one `derive` gives, filed under
    /// it. The lock is held for the look and for the filing, never while
    /// deriving; a refusal of `derive` is returned and nothing is filed.
    /// The key is borrowed and copied only to file a miss: a hit allocates
    /// nothing (#92).
    fn get_or_derive(
        cache: &Mutex<Self>,
        key: &str,
        derive: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        // Check cache first
        {
            let mut cache = cache.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(cached) = cache.get(key) {
                return Ok(cached);
            }
        }

        // Derive and cache
        let derived = derive()?;
        {
            let mut cache = cache.lock().unwrap_or_else(PoisonError::into_inner);
            cache.put(key.to_owned(), derived.clone());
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

        // the value is dropped in its own allocation, so its own wipe on
        // drop (a private key's, a symmetric key's) clears it where it lies
        if let Some(key) = lru_key {
            self.entries.remove(&key);
        }
    }

    #[allow(dead_code, reason = "called by the unit tests alone")]
    fn len(&self) -> usize {
        self.entries.len()
    }

    /// The address of the value filed under `key`, so a test shows a value
    /// never moves while it is filed.
    #[cfg(test)]
    fn place_of(&self, key: &str) -> Option<usize> {
        Some(std::ptr::from_ref::<T>(&self.entries.get(key)?.value).addr())
    }
}

/// Cached wrapper around `KeyDeriver` using LRU caching.
///
/// This implementation caches derived keys to improve performance when the
/// same keys are requested multiple times. It maintains separate LRU caches
/// for public keys, private keys, and symmetric keys; every cached key lies
/// in an allocation of its own while it is held, so no growth of a cache's
/// table leaves a copy behind. A cached private or symmetric key is wiped
/// there by its own drop, on eviction and with the deriver; a public key is
/// no secret and is not wiped.
///
/// It also keeps each counterparty's shared secret with the root key, so a
/// new key ID for a counterparty met before costs no second ECDH (#92). A
/// kept secret lies in an allocation of its own, as a cached key does, is
/// lent where it lies and never returned or printed, and is wiped there on
/// eviction, with the deriver, and when the key exchange that would have
/// written it is refused. A derivation for a counterparty met before answers
/// faster than one for a new counterparty. A request whose child is refused
/// (a zero or infinite child, reached only by chance) leaves the
/// counterparty's shared secret kept: it is filed before the child is
/// derived, and it is that counterparty's, so a later request is answered by
/// it.
///
/// What is not wiped here: a key a caller is handed is the caller's; the
/// temporaries the hash and curve crates make inside their own functions are
/// theirs; and the bytes a key leaves on the stack when it is moved into its
/// allocation as it is filed. A derivation's own temporaries (the shared
/// secret, the HMAC and its scalar, the new scalar and its bytes, the x bytes
/// a symmetric key is made from) are each held in `Zeroizing` and cleared
/// when dropped.
///
/// The cache is thread-safe using interior mutability with `Mutex`.
pub struct CachedKeyDeriver {
    inner: KeyDeriver,
    public_key_cache: Mutex<LruCache<PublicKey>>,
    private_key_cache: Mutex<LruCache<PrivateKey>>,
    symmetric_key_cache: Mutex<LruCache<SymmetricKey>>,
    shared_secrets: SecretCache,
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
            shared_secrets: SecretCache::new(max_size),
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

    /// Answers `use_key` on the cache key of a request: the text
    /// [`Self::cache_key`] writes, byte for byte, and the refusal it gives,
    /// as the same `Error`. A request whose protocol name is ASCII is judged
    /// and written on the stack with no heap block ([`Self::stack_cache_key`]);
    /// one whose name holds a byte past ASCII (Unicode trimming and case
    /// folding, the Kelvin sign that folds to `k`), or whose key would pass
    /// [`KEY_ROOM`] bytes, takes [`Self::cache_key`] whole (#92).
    fn with_cache_key<R>(
        method: &str,
        protocol: &Protocol,
        key_id: &str,
        counterparty: &Counterparty,
        for_self: Option<bool>,
        use_key: impl FnOnce(&str) -> Result<R>,
    ) -> Result<R> {
        let stack = Self::stack_cache_key(method, protocol, key_id, counterparty, for_self)?;
        if let Some(text) = stack.as_ref().and_then(KeyText::as_str) {
            return use_key(text);
        }
        use_key(&Self::cache_key(
            method,
            protocol,
            key_id,
            counterparty,
            for_self,
        )?)
    }

    /// [`Self::cache_key`]'s text written on the stack, its checks run in its
    /// order with its refusals: the level, the key ID (both by
    /// [`KeyDeriver::check_level_and_key_id`]), then the protocol name,
    /// trimmed and lower-cased in place as `validate_protocol_name` does an
    /// ASCII name and judged by its own checks. `Ok(None)`, before any check,
    /// for a name holding a byte past ASCII, and for a key that would pass
    /// [`KEY_ROOM`] (only a name longer than any admitted is that long, and
    /// [`Self::cache_key`] then refuses it with the same checks).
    fn stack_cache_key(
        method: &str,
        protocol: &Protocol,
        key_id: &str,
        counterparty: &Counterparty,
        for_self: Option<bool>,
    ) -> Result<Option<KeyText>> {
        if !protocol.protocol_name.is_ascii() {
            return Ok(None);
        }
        let level = KeyDeriver::check_level_and_key_id(protocol, key_id)?;
        let mut key = KeyText::new();
        let written = (|| {
            key.push(method.as_bytes())?;
            key.push(b":")?;
            key.push(&[*b"012".get(usize::from(level))?, b'-'])?;
            let name_at = key.len;
            key.push(protocol.protocol_name.trim().as_bytes())?;
            let name = key.bytes.get_mut(name_at..key.len)?;
            name.make_ascii_lowercase();
            Some(name_at)
        })();
        let Some(name_at) = written else {
            return Ok(None);
        };
        let name = key
            .bytes
            .get(name_at..key.len)
            .and_then(|name| std::str::from_utf8(name).ok());
        let Some(name) = name else {
            return Ok(None);
        };
        check_protocol_name(name)?;
        let written = (|| {
            key.push(b"-")?;
            key.push(key_id.as_bytes())?;
            key.push(b":")?;
            key.push_counterparty(counterparty)?;
            key.push(b":")?;
            match for_self {
                Some(true) => key.push(b"true"),
                Some(false) => key.push(b"false"),
                None => Some(()),
            }
        })();
        Ok(written.map(|()| key))
    }

    /// The counterparty's part of a cache key: `self`, `anyone` or the key's hex.
    fn counterparty_key(counterparty: &Counterparty) -> String {
        match counterparty {
            Counterparty::Self_ => "self".to_string(),
            Counterparty::Anyone => "anyone".to_string(),
            Counterparty::Other(pk) => pk.to_hex(),
        }
    }

    /// Answers `use_key` on the raw derivation's cache key, the text
    /// [`Self::raw_cache_key`] writes: on the stack when it fits in
    /// [`KEY_ROOM`] bytes (an invoice number of up to 1,235), else that
    /// function's text on the heap (#92).
    fn with_raw_cache_key<R>(
        invoice_number: &str,
        counterparty: &Counterparty,
        use_key: impl FnOnce(&str) -> Result<R>,
    ) -> Result<R> {
        let mut key = KeyText::new();
        let written = (|| {
            key.push(b"priv_raw:")?;
            key.push(invoice_number.as_bytes())?;
            key.push(b":")?;
            key.push_counterparty(counterparty)
        })();
        if let Some(text) = written.and_then(|()| key.as_str()) {
            return use_key(text);
        }
        use_key(&Self::raw_cache_key(invoice_number, counterparty))
    }

    /// The raw derivation's cache key on the heap: `priv_raw:`, the invoice
    /// number, `:` and the counterparty's part.
    fn raw_cache_key(invoice_number: &str, counterparty: &Counterparty) -> String {
        format!(
            "priv_raw:{}:{}",
            invoice_number,
            Self::counterparty_key(counterparty)
        )
    }

    /// Lends `derive` the counterparty normalised to its public key and the
    /// shared secret of the root key and it, where the secret lies: the one
    /// kept for it, else one key exchange, kept before it is lent, so a
    /// refusal of `derive` (a zero or infinite child) leaves it kept.
    fn with_met_counterparty<R>(
        &self,
        counterparty: &Counterparty,
        derive: impl FnOnce(&PublicKey, &[u8; 33]) -> Result<R>,
    ) -> Result<R> {
        let counterparty_key = self.inner.normalize_counterparty(counterparty)?;
        self.shared_secrets.with_secret(
            &counterparty_key,
            |place| self.inner.write_shared_secret(&counterparty_key, place),
            |secret| derive(&counterparty_key, secret),
        )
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
        Self::with_cache_key(
            "pub",
            protocol,
            key_id,
            counterparty,
            Some(for_self),
            |cache_key| {
                LruCache::get_or_derive(&self.public_key_cache, cache_key, || {
                    let invoice_number = KeyDeriver::compute_invoice_number(protocol, key_id)?;
                    self.with_met_counterparty(counterparty, |counterparty_key, secret| {
                        self.inner.public_key_from_secret(
                            counterparty_key,
                            secret,
                            &invoice_number,
                            for_self,
                        )
                    })
                })
            },
        )
    }

    fn derive_private_key(
        &self,
        protocol: &Protocol,
        key_id: &str,
        counterparty: &Counterparty,
    ) -> Result<PrivateKey> {
        Self::with_cache_key("priv", protocol, key_id, counterparty, None, |cache_key| {
            LruCache::get_or_derive(&self.private_key_cache, cache_key, || {
                let invoice_number = KeyDeriver::compute_invoice_number(protocol, key_id)?;
                self.with_met_counterparty(counterparty, |_, secret| {
                    self.inner.private_key_from_secret(secret, &invoice_number)
                })
            })
        })
    }

    fn derive_private_key_raw(
        &self,
        invoice_number: &str,
        counterparty: &Counterparty,
    ) -> Result<PrivateKey> {
        // For raw derivation, we use invoice_number as the cache key component
        Self::with_raw_cache_key(invoice_number, counterparty, |cache_key| {
            LruCache::get_or_derive(&self.private_key_cache, cache_key, || {
                self.with_met_counterparty(counterparty, |_, secret| {
                    self.inner.private_key_from_secret(secret, invoice_number)
                })
            })
        })
    }

    fn derive_symmetric_key(
        &self,
        protocol: &Protocol,
        key_id: &str,
        counterparty: &Counterparty,
    ) -> Result<SymmetricKey> {
        Self::with_cache_key("sym", protocol, key_id, counterparty, None, |cache_key| {
            LruCache::get_or_derive(&self.symmetric_key_cache, cache_key, || {
                let invoice_number = KeyDeriver::compute_invoice_number(protocol, key_id)?;
                self.with_met_counterparty(counterparty, |counterparty_key, secret| {
                    self.inner
                        .symmetric_key_from_secret(counterparty_key, secret, &invoice_number)
                })
            })
        })
    }

    fn reveal_specific_secret(
        &self,
        counterparty: &Counterparty,
        protocol: &Protocol,
        key_id: &str,
    ) -> Result<Vec<u8>> {
        // Revealed from the inner deriver: a kept secret is never returned
        self.inner
            .reveal_specific_secret(counterparty, protocol, key_id)
    }

    fn reveal_counterparty_secret(&self, counterparty: &Counterparty) -> Result<SharedSecret> {
        // Revealed from the inner deriver: a kept secret is never returned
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
#[path = "cached_key_deriver_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "cached_key_deriver_secret_tests.rs"]
mod secret_tests;
