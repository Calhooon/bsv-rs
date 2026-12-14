//! Per-key operation lock shared by both key-value stores.
//!
//! A `set` or `remove` on a key must not run while another operation on the
//! same key is in flight, so each store serialises operations per key. The
//! lock is held for the whole operation and released when the hold is dropped,
//! so an operation whose future is cancelled frees its key by construction:
//! the next operation on that key proceeds instead of waiting on a hold that
//! will never complete.
//!
//! Each key maps to its own [`tokio::sync::Mutex`]; an operation holds that
//! mutex as an [`OwnedMutexGuard`] for its whole run. A key's entry is dropped
//! when the hold that releases it was the last reference, so the map does not
//! grow with keys no longer in use. The one entry this leaves behind (a key
//! whose holder and its sole waiter are both cancelled in the window between
//! the release and the waiter's wake, so no hold remains to reap it) is a
//! bounded, empty entry reclaimed by the next [`acquire`](KeyLock::acquire) of
//! that key; the map stays bounded by the keys in use, and no operation ever
//! waits on a hold that will not complete.

use crate::primitives::SeededHashMap;
use std::sync::{Arc, Mutex, PoisonError};
use tokio::sync::{Mutex as AsyncMutex, OwnedMutexGuard};

/// Serialises operations that share a key.
///
/// [`acquire`](Self::acquire) returns a [`KeyLockGuard`] that releases the key
/// when dropped, whether the operation completed or its future was cancelled.
#[derive(Default)]
pub(super) struct KeyLock {
    keys: Mutex<SeededHashMap<String, Arc<AsyncMutex<()>>>>,
}

impl KeyLock {
    /// Acquire the lock for `key`, awaiting any operation already holding it.
    ///
    /// The returned guard releases the key when it is dropped; dropping the
    /// awaiting future before the guard is acquired leaves the key free.
    pub(super) async fn acquire(self: &Arc<Self>, key: &str) -> KeyLockGuard {
        let mutex = {
            let mut keys = self.keys.lock().unwrap_or_else(PoisonError::into_inner);
            Arc::clone(keys.entry(key.to_string()).or_default())
        };
        let guard = mutex.lock_owned().await;
        KeyLockGuard {
            owner: Arc::clone(self),
            key: key.to_string(),
            guard: Some(guard),
        }
    }
}

/// The hold returned by [`KeyLock::acquire`]. Releasing it (on completion or on
/// a cancelled future's drop) frees the key and drops the key's entry once no
/// operation holds or awaits it.
pub(super) struct KeyLockGuard {
    owner: Arc<KeyLock>,
    key: String,
    guard: Option<OwnedMutexGuard<()>>,
}

impl Drop for KeyLockGuard {
    fn drop(&mut self) {
        // Release the key's mutex first, then reap its entry under the map lock
        // when this hold was the last reference (no other operation holds or
        // awaits the key). The clone in `acquire` runs under the same map lock,
        // so the reference count read here is not racing a new acquirer.
        self.guard = None;
        let mut keys = self
            .owner
            .keys
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(mutex) = keys.get(&self.key) {
            if Arc::strong_count(mutex) == 1 {
                keys.remove(&self.key);
            }
        }
    }
}

#[cfg(test)]
#[path = "key_lock_tests.rs"]
mod tests;
