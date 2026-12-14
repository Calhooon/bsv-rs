#![cfg(test)]
//! `KeyLock` mechanism tests: the hold releases on drop (completed or
//! cancelled) and the key's entry is reaped once idle.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;
use std::time::Duration;

#[tokio::test]
async fn the_key_entry_is_reaped_once_no_operation_holds_it() {
    let lock: Arc<KeyLock> = Arc::default();
    {
        let _hold = lock.acquire("alpha").await;
        assert_eq!(
            lock.keys.lock().unwrap().len(),
            1,
            "the key is resident while held"
        );
    }
    assert!(
        lock.keys.lock().unwrap().is_empty(),
        "the key entry is reaped once the hold is dropped"
    );
}

#[tokio::test]
async fn a_second_operation_waits_for_the_first_to_release() {
    let lock: Arc<KeyLock> = Arc::default();
    let first = lock.acquire("alpha").await;
    let second = tokio::time::timeout(Duration::from_millis(100), lock.acquire("alpha")).await;
    assert!(
        second.is_err(),
        "a second operation on the same key cannot acquire while the first holds it"
    );
    drop(first);
    let second = tokio::time::timeout(Duration::from_millis(500), lock.acquire("alpha")).await;
    assert!(
        second.is_ok(),
        "the second operation proceeds once the first releases"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cancelled_hold_frees_the_key() {
    let lock: Arc<KeyLock> = Arc::default();
    let holder = {
        let lock = Arc::clone(&lock);
        tokio::spawn(async move {
            let _hold = lock.acquire("alpha").await;
            std::future::pending::<()>().await;
        })
    };
    tokio::time::sleep(Duration::from_millis(50)).await;
    holder.abort();
    tokio::time::sleep(Duration::from_millis(20)).await;
    let next = tokio::time::timeout(Duration::from_millis(500), lock.acquire("alpha")).await;
    assert!(
        next.is_ok(),
        "a cancelled hold leaves the key free for the next operation"
    );
}
