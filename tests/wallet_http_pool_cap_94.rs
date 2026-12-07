//! More alive runtimes than the process keeps a pooled client for (#94): the
//! store of `src/wallet/substrates/origin.rs` holds eight, the one
//! used longest ago leaving for a new runtime's. A runtime whose client has
//! left is given a new one and opens a connection: the cost of the cap is a
//! connection, never a wait and never another runtime's connection. In a
//! binary of its own, so the runtimes it keeps alive leave the counts of
//! `tests/wallet_http_pool_94.rs` alone.
//!
//! Run with: `cargo test --features "wallet,http" --test wallet_http_pool_cap_94`
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code: a failed unwrap is the test failing
#![cfg(all(feature = "wallet", feature = "http"))]

use bsv_rs::wallet::substrates::HttpWalletJson;
use std::time::Duration;

#[path = "support/wallet_stub_94.rs"]
mod wallet_stub;
use wallet_stub::{WalletStub, HEIGHT};

/// The runtimes alive at once: two more than the store keeps.
const RUNTIMES: usize = 10;

/// The store's cap, `MAX_RUNTIME_CLIENTS`.
const KEPT: usize = 8;

/// The times each runtime is driven, in turn.
const ROUNDS: usize = 3;

async fn answered(url: &str) {
    let json = HttpWalletJson::new(Some("app.example.com".into()), Some(url.to_string()))
        .expect("the substrate is configured");
    let height = tokio::time::timeout(Duration::from_secs(20), json.get_height(None))
        .await
        .expect("the call is answered")
        .expect("the height");
    assert_eq!(height, HEIGHT);
}

/// Ten runtimes alive on one thread, each driven in turn three times: every
/// call is answered. Driven in that order, each call finds its runtime's
/// client gone (eight others were used since) and opens a connection, so the
/// count is a connection a call, 30, asserted exactly: a store with no cap
/// would keep every runtime's client and open ten. Then the eight used last
/// are driven again and reuse what they hold: fewer than eight connections
/// more, so at least one of them reuses its own.
#[test]
fn more_alive_runtimes_than_the_store_keeps_are_all_answered_94() {
    let stub = WalletStub::height();
    let runtimes: Vec<_> = (0..RUNTIMES)
        .map(|_| {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
        })
        .collect();
    for _ in 0..ROUNDS {
        for runtime in &runtimes {
            runtime.block_on(answered(&stub.url));
        }
    }
    let opened = stub.connections();
    println!("{RUNTIMES} alive runtimes, {ROUNDS} rounds: {opened} connection(s)");
    assert_eq!(opened, RUNTIMES * ROUNDS, "{opened} connections");
    // The eight driven last are the eight kept: a second call of each opens
    // nothing, with a margin for a connection not yet taken back, short of
    // one each, so a client that kept no connection fails it.
    for runtime in &runtimes[RUNTIMES - KEPT..] {
        runtime.block_on(answered(&stub.url));
    }
    let reused = stub.connections() - opened;
    println!("the {KEPT} kept, driven again: {reused} connection(s) more");
    assert!(
        reused < KEPT,
        "{reused} connections more: the kept runtimes reused none"
    );
}
