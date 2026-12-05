//! The wallet HTTP substrates' connections, counted (#94): 1,000 calls open a
//! bounded number of connections, whether one substrate makes them or each
//! call builds its own with `new`, because every substrate `new` builds on a
//! thread stands on that thread's one pooled client. A thread, not the
//! process: a pooled connection is driven by the runtime that opened it, so
//! two runtimes share none. The count is of connections the stub accepted,
//! which the load of the host cannot move.
//!
//! Run with: `cargo test --features "wallet,http" --test wallet_http_pool_94`
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code: a failed unwrap is the test failing
#![cfg(all(feature = "wallet", feature = "http"))]

use bsv_rs::wallet::substrates::{HttpWalletJson, HttpWalletWire};
use bsv_rs::wallet::wire::{WalletCall, WalletWire};
use futures::stream::{self, StreamExt};

#[path = "support/wallet_stub_94.rs"]
mod wallet_stub;
use wallet_stub::{WalletStub, HEIGHT, HEIGHT_BODY};

/// The calls of the issue's exit test.
const CALLS: usize = 1_000;

/// The connections 1,000 calls made one after another may open. One serves
/// them all; the margin is for a call that starts before the pool has taken
/// the connection of the call before it back.
const BOUND: usize = 8;

/// The calls in flight at once in the concurrent count.
const CONCURRENCY: usize = 8;

const ORIGINATOR: &str = "app.example.com";

fn json_at(url: &str) -> HttpWalletJson {
    HttpWalletJson::new(Some(ORIGINATOR.into()), Some(url.to_string()))
        .expect("the substrate is configured")
}

async fn height(json: &HttpWalletJson) {
    assert_eq!(json.get_height(None).await.expect("the height"), HEIGHT);
}

/// The control: one substrate has always pooled.
#[tokio::test]
async fn a_thousand_calls_on_one_substrate_open_a_bounded_number_of_connections_94() {
    let stub = WalletStub::height();
    let json = json_at(&stub.url);
    for _ in 0..CALLS {
        height(&json).await;
    }
    let opened = stub.connections();
    println!("one substrate, {CALLS} calls: {opened} connection(s)");
    assert!((1..=BOUND).contains(&opened), "{opened} connections");
}

/// The count of the issue: a substrate built by `new` for each call. Each
/// stood on a client of its own, so 1,000 calls opened 1,000 connections.
#[tokio::test]
async fn a_thousand_calls_each_on_a_substrate_built_by_new_open_a_bounded_number_of_connections_94()
{
    let stub = WalletStub::height();
    for _ in 0..CALLS {
        height(&json_at(&stub.url)).await;
    }
    let opened = stub.connections();
    println!("a substrate a call, {CALLS} calls: {opened} connection(s)");
    assert!((1..=BOUND).contains(&opened), "{opened} connections");
}

/// The same count with eight calls in flight: at most a connection a call in
/// flight, with the sequential margin.
#[tokio::test]
async fn a_thousand_concurrent_calls_on_substrates_built_by_new_open_a_bounded_number_of_connections_94(
) {
    let stub = WalletStub::height();
    let url = stub.url.clone();
    stream::iter(0..CALLS)
        .for_each_concurrent(CONCURRENCY, |_| {
            let url = url.clone();
            async move { height(&json_at(&url)).await }
        })
        .await;
    let opened = stub.connections();
    println!("a substrate a call, {CALLS} calls, {CONCURRENCY} in flight: {opened} connection(s)");
    assert!(
        (1..=CONCURRENCY + BOUND).contains(&opened),
        "{opened} connections"
    );
}

/// The wire substrate's `new` stands on the same client, and the two
/// substrates share its pool to one origin.
#[tokio::test]
async fn the_wire_substrate_built_by_new_shares_the_pool_94() {
    let stub = WalletStub::height();
    for _ in 0..CALLS {
        let wire = HttpWalletWire::new(None, Some(stub.url.clone())).expect("the wire substrate");
        let answer = wire
            .transmit_to_wallet(&[WalletCall::GetHeight as u8, 0])
            .await
            .expect("the answer's bytes");
        assert_eq!(answer, HEIGHT_BODY.as_bytes());
    }
    height(&json_at(&stub.url)).await;
    let opened = stub.connections();
    println!("a wire substrate a call, {CALLS} calls, then a JSON call: {opened} connection(s)");
    assert!((1..=BOUND).contains(&opened), "{opened} connections");
}

/// A client handed to `with_client` is used as given, never replaced by the
/// shared one: a client that keeps no idle connection opens one a call. The
/// difference from the counts above is the pool's effect.
#[tokio::test]
async fn a_client_given_to_with_client_is_used_as_given_94() {
    const UNPOOLED_CALLS: usize = 50;
    let stub = WalletStub::height();
    let unpooled = reqwest::Client::builder()
        .pool_max_idle_per_host(0)
        .build()
        .unwrap();
    let json =
        HttpWalletJson::with_client(unpooled, Some(ORIGINATOR.into()), Some(stub.url.clone()))
            .expect("the substrate is configured");
    for _ in 0..UNPOOLED_CALLS {
        height(&json).await;
    }
    assert_eq!(stub.connections(), UNPOOLED_CALLS);
}

/// A far side that closes after each answer gets a connection a call
/// whatever the client pools, and every call is still answered.
#[tokio::test]
async fn a_wallet_that_closes_each_connection_is_still_answered_94() {
    const CLOSED_CALLS: usize = 50;
    let stub = WalletStub::height_closing();
    for _ in 0..CLOSED_CALLS {
        height(&json_at(&stub.url)).await;
    }
    assert_eq!(stub.connections(), CLOSED_CALLS);
}

/// A thread's client outlives the runtime that made its connections: a
/// connection pooled under a runtime that has ended is not handed to a call
/// of the thread's next runtime, which is answered on a connection of its
/// own.
#[test]
fn a_threads_client_serves_a_runtime_after_the_one_that_pooled_its_connections_ended_94() {
    const RUNTIMES: usize = 3;
    let stub = WalletStub::height();
    for _ in 0..RUNTIMES {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            for _ in 0..10 {
                height(&json_at(&stub.url)).await;
            }
        });
    }
    let opened = stub.connections();
    assert!(
        (RUNTIMES..=RUNTIMES * BOUND).contains(&opened),
        "{opened} connections over {RUNTIMES} runtimes"
    );
}

/// Two runtimes on two threads share no connection. The one that called
/// before stays alive and is not running: a call of the other runtime handed
/// its pooled connection would wait on a runtime nobody drives. Each is
/// answered on a connection of its own.
#[test]
fn a_runtime_is_not_handed_a_connection_of_a_runtime_on_another_thread_94() {
    use std::sync::mpsc::channel;
    use std::time::Duration;

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    }
    let stub = WalletStub::height();
    let url = stub.url.clone();
    let (called, has_called) = channel::<()>();
    let (release, released) = channel::<()>();
    let earlier = std::thread::spawn(move || {
        let runtime = runtime();
        runtime.block_on(async {
            for _ in 0..10 {
                height(&json_at(&url)).await;
            }
        });
        called.send(()).unwrap();
        // Alive, holding its pooled connection, and not running.
        released.recv().unwrap();
        drop(runtime);
    });
    has_called.recv().unwrap();
    assert_eq!(stub.connections(), 1);
    runtime().block_on(async {
        for _ in 0..10 {
            tokio::time::timeout(Duration::from_secs(20), height(&json_at(&stub.url)))
                .await
                .expect("the call is answered on its own thread's connection");
        }
    });
    assert_eq!(stub.connections(), 2);
    release.send(()).unwrap();
    earlier.join().unwrap();
}
