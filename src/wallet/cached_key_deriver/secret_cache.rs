//! The cached deriver's fourth cache: each counterparty's ECDH shared secret
//! with the root key (#92), so a new key ID for a counterparty met before
//! costs no second key exchange.
//!
//! A secret is written once into an allocation of its own, a [`Secret`],
//! and read there for its whole life in the cache: the table, filed under
//! the counterparty's 33 compressed bytes (a public key, never a private
//! one), holds a pointer to it, so a table that grows or rehashes moves the
//! pointer and never the secret. At most `max_size` are held, the least
//! recently used evicted first. A secret is lent to the derivation that
//! uses it, never copied out; the derivation runs outside the lock, holding
//! the pointer, so an eviction meanwhile leaves the secret to it. A
//! `Secret`'s drop wipes it where it lies by the crate's one wipe, when the
//! last holder lets it go: on its eviction, or with the deriver. The secret
//! is never returned to a caller of the deriver, and nothing here has a
//! `Debug`.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

// a cache lock poisoned by a panic elsewhere still holds whole entries (#134): read on, never panic again
use std::sync::{Arc, Mutex, PoisonError};

use crate::error::{Error, Result};
use crate::primitives::wipe::wipe;
use crate::primitives::{PublicKey, SeededHashMap, SeededState};

/// One counterparty's shared secret, in the one place it is written, wiped
/// there when dropped.
struct Secret {
    bytes: [u8; 33],
}

impl Drop for Secret {
    fn drop(&mut self) {
        wipe(&mut self.bytes);
    }
}

/// A filed secret and the clock reading of its last use.
struct Held {
    secret: Arc<Secret>,
    used: u64,
}

/// The secrets filed and the clock their last use is read on.
struct Slots {
    held: SeededHashMap<[u8; 33], Held>,
    max_size: usize,
    clock: u64,
}

impl Slots {
    /// The secret filed for `counterparty`, its use noted.
    fn get(&mut self, counterparty: &[u8; 33]) -> Option<Arc<Secret>> {
        let held = self.held.get_mut(counterparty)?;
        self.clock += 1;
        held.used = self.clock;
        Some(Arc::clone(&held.secret))
    }

    /// Files `fresh` for `counterparty`, unless a secret is filed for it
    /// already (a derivation of another thread that filed first), and
    /// returns the one filed; at `max_size` the least recently used is
    /// evicted first.
    fn put(&mut self, counterparty: [u8; 33], fresh: Arc<Secret>) -> Arc<Secret> {
        if let Some(filed) = self.get(&counterparty) {
            return filed;
        }
        if self.held.len() >= self.max_size {
            let oldest = self
                .held
                .iter()
                .min_by_key(|(_, held)| held.used)
                .map(|(counterparty, _)| *counterparty);
            if let Some(oldest) = oldest {
                // its drop wipes the secret where it lies, unless a
                // derivation still holds it, whose end then wipes it
                self.held.remove(&oldest);
            }
        }
        self.clock += 1;
        self.held.insert(
            counterparty,
            Held {
                secret: Arc::clone(&fresh),
                used: self.clock,
            },
        );
        fresh
    }
}

/// Each counterparty's shared secret with the root key, at most `max_size`.
pub(super) struct SecretCache {
    slots: Mutex<Slots>,
}

impl SecretCache {
    /// An empty cache of `max_size` secrets (at least one); it allocates
    /// nothing until a secret is filed.
    pub(super) fn new(max_size: usize) -> Self {
        Self {
            slots: Mutex::new(Slots {
                held: SeededHashMap::with_hasher(SeededState::default()),
                max_size: max_size.max(1),
                clock: 0,
            }),
        }
    }

    /// Lends `use_secret` the secret filed for `counterparty`, else the one
    /// `derive` writes into a new allocation, filed for it before it is
    /// lent. The lock is held for the look and for the filing, never while
    /// deriving or using; a refusal of `derive` is returned and nothing is
    /// filed, and a refusal of `use_secret` leaves the secret filed: it is
    /// that counterparty's, and a later request is answered by it.
    pub(super) fn with_secret<R>(
        &self,
        counterparty: &PublicKey,
        derive: impl FnOnce(&mut [u8; 33]) -> Result<()>,
        use_secret: impl FnOnce(&[u8; 33]) -> Result<R>,
    ) -> Result<R> {
        let id = counterparty.to_compressed();
        let kept = self.lock().get(&id);
        let secret = if let Some(secret) = kept {
            secret
        } else {
            let mut fresh = Arc::new(Secret { bytes: [0; 33] });
            let place = Arc::get_mut(&mut fresh).ok_or_else(|| {
                Error::CryptoError("a new shared secret's place is not its own".to_string())
            })?;
            derive(&mut place.bytes)?;
            self.lock().put(id, fresh)
        };
        use_secret(&secret.bytes)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Slots> {
        self.slots.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The counterparties filed, least recently used first.
    #[cfg(test)]
    pub(super) fn counterparties(&self) -> Vec<[u8; 33]> {
        let slots = self.lock();
        let mut held: Vec<_> = slots
            .held
            .iter()
            .map(|(counterparty, held)| (held.used, *counterparty))
            .collect();
        held.sort_unstable();
        held.into_iter()
            .map(|(_, counterparty)| counterparty)
            .collect()
    }

    /// The address of the bytes of the secret filed for `counterparty`, so a
    /// test shows a secret never moves while it is filed.
    #[cfg(test)]
    pub(super) fn place_of(&self, counterparty: &PublicKey) -> Option<usize> {
        let slots = self.lock();
        let held = slots.held.get(&counterparty.to_compressed())?;
        Some(std::ptr::from_ref(&held.secret.bytes).addr())
    }
}
