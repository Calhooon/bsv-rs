//! One door orders a wallet PushDrop lock's two calls (#816): the public
//! `PushDrop::lock_with_wallet` (`src/script/templates/pushdrop_wallet.rs`,
//! #782) asks the wallet's key, reads its text and only then asks the
//! signature, as the reference's `PushDrop.lock` does (`ts-stack@edf6e03`
//! `PushDrop.ts:155-163`, `:166-172`, `:173-185`). The five wallet sites (the
//! identity reveal, the contacts manager, the registry, the local and the
//! global key-value store) lock through it; the global store was the last
//! to move (`GlobalKVStore.ts:298-304`), and the crate-visible helper it
//! kept alive, `wallet_key_lock`, is gone.
//!
//! This test refuses three things under `src/`: the name `wallet_key_lock`
//! anywhere; `read_wallet_key`, the read the door is built on, anywhere but
//! its definition's file and the door's; and `create_signature` named in
//! `src/identity/`, `src/registry/` or `src/kvstore/`, the modules whose
//! sites lock, so a site that makes the lock's two wallet calls itself
//! (with whatever key parser) fails here by its `file:line`. Those modules
//! ask no other signature of their wallet: their spends sign through
//! `wallet::pushdrop::sign` (`src/wallet/pushdrop.rs`).
//!
//! What it cannot see: a lock built outside those three modules, and a
//! signature asked through another name (a wrapper defined elsewhere). The
//! scan is lexical (`arch_support`): comments and string literals supply no
//! site, a `#[cfg(test)]` item is skipped.
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

mod arch_support;

/// Where `wallet_key_lock` and `read_wallet_key` are defined.
const DEFINITION: &str = "src/script/templates/pushdrop_key_bytes.rs";
/// The public door, the one caller of `read_wallet_key`.
const DOOR: &str = "src/script/templates/pushdrop_wallet.rs";
/// The modules whose sites lock a PushDrop with a wallet's key.
const LOCKING_MODULES: [&str; 3] = ["src/identity/", "src/registry/", "src/kvstore/"];

/// Every non-literal naming of `name` under `src/`, as `(path, line)`.
fn named(name: &str) -> Vec<(String, usize)> {
    let mut out = Vec::new();
    for source in arch_support::sources() {
        for token in source.tokens() {
            if !token.literal && token.text == name {
                out.push((source.path.clone(), token.line));
            }
        }
    }
    out
}

fn count(sites: &[(String, usize)], path: &str) -> usize {
    sites.iter().filter(|(at, _)| at == path).count()
}

fn listed(sites: &[(String, usize)]) -> String {
    let lines: Vec<String> = sites
        .iter()
        .map(|(path, line)| format!("{path}:{line}"))
        .collect();
    lines.join("\n")
}

#[test]
fn no_wallet_site_orders_a_locks_two_calls_itself_816() {
    let helper = named("wallet_key_lock");
    assert!(
        helper.is_empty(),
        "`wallet_key_lock` is named under `src/`: lock through `PushDrop::lock_with_wallet`, \
         which reads the key text before any signature is asked (#816):\n{}",
        listed(&helper)
    );

    let reads = named("read_wallet_key");
    let stray: Vec<(String, usize)> = reads
        .iter()
        .filter(|(path, _)| path != DEFINITION && path != DOOR)
        .cloned()
        .collect();
    assert!(
        stray.is_empty(),
        "`read_wallet_key` is named outside {DEFINITION} and {DOOR}: the door alone \
         orders the read before the signature (#816):\n{}",
        listed(&stray)
    );
    // The rule names the right files: the definition once, the door's import
    // and its one read.
    assert_eq!(count(&reads, DEFINITION), 1, "{DEFINITION}: {reads:?}");
    assert_eq!(count(&reads, DOOR), 2, "{DOOR}: {reads:?}");

    let signatures = named("create_signature");
    let own: Vec<(String, usize)> = signatures
        .iter()
        .filter(|(path, _)| {
            LOCKING_MODULES
                .iter()
                .any(|module| path.starts_with(module))
        })
        .cloned()
        .collect();
    assert!(
        own.is_empty(),
        "`create_signature` is named in a module whose sites lock a PushDrop: a lock's \
         signature is asked by `PushDrop::lock_with_wallet` alone, after the key text is \
         read, and a spend's by `wallet::pushdrop::sign` (#816):\n{}",
        listed(&own)
    );
    // The scan reads the name where it stands: the door asks it once, the
    // spends' signer once.
    assert_eq!(count(&signatures, DOOR), 1, "{DOOR}: {signatures:?}");
    assert_eq!(
        count(&signatures, "src/wallet/pushdrop.rs"),
        1,
        "{signatures:?}"
    );
}
