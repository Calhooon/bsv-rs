//! The per-key lock of both key-value stores releases on drop, so a cancelled
//! `set`/`remove` frees its key (#1669, root rule 11). The primary machine is
//! the type itself: [`kvstore::key_lock::KeyLock::acquire`] hands back a
//! `KeyLockGuard` whose `Drop` releases the key, and there is no other way to
//! take the lock and no method to release it by hand, so a future dropped at
//! any await releases by construction. Before #1669 each store kept a
//! `HashMap` of `oneshot` waiters taken before the work and released by a
//! statement after it, skipped on cancellation, and the key stayed wedged.
//!
//! This test is the regression guard around that type. Over `src/kvstore`'s
//! non-test source, read with line comments and whitespace removed: the guard
//! type and its `Drop` are present; neither the old mechanism (`oneshot`) nor a
//! hand-written lock method (`acquire_key_lock`, `release_key_lock`, any
//! `fn release`) returns; and every `key_lock.acquire(` call in the two stores
//! is bound to a held `let lock` guard then released by `drop(lock)` after the
//! work (an unbound temporary would drop at once and serialise nothing), at
//! least two per store (`set` and `remove`).
//!
//! What a lexical reading cannot see: a guard dropped early (`drop(lock)`
//! before the work, not after it), a store reaching the lock through a helper
//! in another file, a new store type. The runs that hold
//! the release-on-cancel behaviour at the doors are
//! `tests/kvstore_key_lock_cancel_1669.rs` (both stores, holder- and
//! waiter-drop) and the type's own unit tests (`src/kvstore/key_lock_tests.rs`).
#![cfg(feature = "kvstore")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use std::path::{Path, PathBuf};

/// Every `.rs` under `dir` whose name does not end `_tests.rs`.
fn non_test_rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            non_test_rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs")
            && !path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.ends_with("_tests.rs"))
        {
            out.push(path);
        }
    }
}

/// `text` with line comments dropped and all whitespace removed.
fn squeezed(text: &str) -> String {
    text.lines()
        .map(|line| match line.find("//") {
            Some(at) => &line[..at],
            None => line,
        })
        .collect::<String>()
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect()
}

fn kvstore_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src/kvstore")
}

#[test]
fn the_guard_type_and_its_drop_are_present() {
    let text = squeezed(&std::fs::read_to_string(kvstore_dir().join("key_lock.rs")).unwrap());
    assert!(
        text.contains("pub(super)asyncfnacquire("),
        "KeyLock::acquire must be the only way to take the per-key lock"
    );
    assert!(
        text.contains("->KeyLockGuard"),
        "acquire must hand back a guard that releases on drop"
    );
    assert!(
        text.contains("implDropforKeyLockGuard"),
        "the guard must release the key in Drop (the release-on-cancel machine)"
    );
}

#[test]
fn no_kvstore_source_reintroduces_the_old_hand_released_mechanism() {
    let mut files = Vec::new();
    non_test_rust_files(&kvstore_dir(), &mut files);
    files.sort();
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    for path in &files {
        let text = squeezed(&std::fs::read_to_string(path).unwrap());
        let rel = path.strip_prefix(root).unwrap().to_string_lossy();
        for needle in [
            "oneshot",
            "acquire_key_lock",
            "release_key_lock",
            "fnrelease",
        ] {
            assert!(
                !text.contains(needle),
                "{rel}: `{needle}` is the hand-released per-key lock #1669 removed; \
                 the lock is `KeyLock`, released on drop"
            );
        }
    }
}

#[test]
fn both_stores_bind_every_key_lock_acquire_to_a_held_guard() {
    for store in ["local.rs", "global.rs"] {
        let text = squeezed(&std::fs::read_to_string(kvstore_dir().join(store)).unwrap());
        let acquires = text.matches(".key_lock.acquire(").count();
        let bound = text.matches("letlock=self.key_lock.acquire(").count();
        assert!(
            acquires >= 2,
            "{store}: set and remove must each take the key lock (found {acquires})"
        );
        assert_eq!(
            acquires, bound,
            "{store}: every key_lock.acquire( must be bound to a held `let lock` guard \
             (an unbound temporary drops at once and serialises nothing)"
        );
    }
}
