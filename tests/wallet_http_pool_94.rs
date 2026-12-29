//! The wallet HTTP substrates' connections, counted (#94): 1,000 calls open a
//! bounded number of connections, whether one substrate makes them or each
//! call builds its own with `new`, because a call of a substrate built by
//! `new` takes the pooled client of the tokio runtime it runs on. A runtime,
//! not the process or a thread: a pooled connection is driven by the runtime
//! that opened it, so two runtimes share none, on one thread or on two, and
//! every call below that could be handed another runtime's connection runs
//! under a time bound, so a wait is a failed test and never a hung one. The
//! count is of connections the stub accepted; an assertion on it is a bound
//! with a margin, since a call may start before the pool has taken the last
//! connection back, or exact where the test waits until it has. The store
//! of runtimes is the process's and keeps eight, so the tests here run one
//! at a time ([`alone`]): side by side they would be more alive runtimes
//! than the store keeps, each losing its client to the others and opening a
//! connection for it (`tests/wallet_http_pool_cap_94.rs` counts that case,
//! in a process of its own).
//!
//! Run with: `cargo test --features "wallet,http" --test wallet_http_pool_94`
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code: a failed unwrap is the test failing
#![cfg(all(feature = "wallet", feature = "http"))]

use bsv_rs::wallet::substrates::{HttpWalletJson, HttpWalletWire};
use bsv_rs::wallet::wire::{WalletCall, WalletWire};
use futures::stream::{self, StreamExt};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[path = "support/wallet_stub_94.rs"]
mod wallet_stub;
use wallet_stub::{Gate, WalletStub, HEIGHT, HEIGHT_BODY};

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

/// The bound a call that may meet another runtime's connection runs under.
const ANSWERED_WITHIN: Duration = Duration::from_secs(20);

/// A call that fails the test when it is not answered within the bound.
async fn answered(json: &HttpWalletJson) {
    tokio::time::timeout(ANSWERED_WITHIN, height(json))
        .await
        .expect("the call is answered");
}

/// Held by each test for its length: one test's runtimes in the process's
/// store at a time (the file's doc says why).
fn alone() -> std::sync::MutexGuard<'static, ()> {
    static ONE_AT_A_TIME: std::sync::Mutex<()> = std::sync::Mutex::new(());
    ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// A runtime of one thread, driven only while a `block_on` of it runs.
fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

/// The control: one substrate has always pooled.
#[test]
fn a_thousand_calls_on_one_substrate_open_a_bounded_number_of_connections_94() {
    let _alone = alone();
    runtime().block_on(async {
        let stub = WalletStub::height();
        let json = json_at(&stub.url);
        for _ in 0..CALLS {
            height(&json).await;
        }
        let opened = stub.connections();
        println!("one substrate, {CALLS} calls: {opened} connection(s)");
        assert!((1..=BOUND).contains(&opened), "{opened} connections");
    });
}

/// The count of the issue: a substrate built by `new` for each call. Each
/// stood on a client of its own, so 1,000 calls opened 1,000 connections.
#[test]
fn a_thousand_calls_each_on_a_substrate_built_by_new_open_a_bounded_number_of_connections_94() {
    let _alone = alone();
    runtime().block_on(async {
        let stub = WalletStub::height();
        for _ in 0..CALLS {
            height(&json_at(&stub.url)).await;
        }
        let opened = stub.connections();
        println!("a substrate a call, {CALLS} calls: {opened} connection(s)");
        assert!((1..=BOUND).contains(&opened), "{opened} connections");
    });
}

/// The same count with eight calls in flight: at most a connection a call in
/// flight, with the sequential margin.
#[test]
fn a_thousand_concurrent_calls_on_substrates_built_by_new_open_a_bounded_number_of_connections_94()
{
    let _alone = alone();
    runtime().block_on(async {
        let stub = WalletStub::height();
        let url = stub.url.clone();
        stream::iter(0..CALLS)
            .for_each_concurrent(CONCURRENCY, |_| {
                let url = url.clone();
                async move { height(&json_at(&url)).await }
            })
            .await;
        let opened = stub.connections();
        println!(
            "a substrate a call, {CALLS} calls, {CONCURRENCY} in flight: {opened} connection(s)"
        );
        assert!(
            (1..=CONCURRENCY + BOUND).contains(&opened),
            "{opened} connections"
        );
    });
}

/// The wire substrate's calls take the same runtime's client, and the two
/// substrates share its pool to one origin.
#[test]
fn the_wire_substrate_built_by_new_shares_the_pool_94() {
    let _alone = alone();
    runtime().block_on(async {
        let stub = WalletStub::height();
        for _ in 0..CALLS {
            let wire =
                HttpWalletWire::new(None, Some(stub.url.clone())).expect("the wire substrate");
            let answer = wire
                .transmit_to_wallet(&[WalletCall::GetHeight as u8, 0])
                .await
                .expect("the answer's bytes");
            assert_eq!(answer, HEIGHT_BODY.as_bytes());
        }
        height(&json_at(&stub.url)).await;
        let opened = stub.connections();
        println!(
            "a wire substrate a call, {CALLS} calls, then a JSON call: {opened} connection(s)"
        );
        assert!((1..=BOUND).contains(&opened), "{opened} connections");
    });
}

/// A client handed to `with_client` is used as given, never replaced by the
/// runtime's: a client that keeps no idle connection opens one a call. The
/// difference from the counts above is the pool's effect.
#[test]
fn a_client_given_to_with_client_is_used_as_given_94() {
    let _alone = alone();
    runtime().block_on(async {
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
    });
}

/// A far side that closes after each answer gets a connection a call
/// whatever the client pools, and every call is still answered.
#[test]
fn a_wallet_that_closes_each_connection_is_still_answered_94() {
    let _alone = alone();
    runtime().block_on(async {
        const CLOSED_CALLS: usize = 50;
        let stub = WalletStub::height_closing();
        for _ in 0..CLOSED_CALLS {
            height(&json_at(&stub.url)).await;
        }
        assert_eq!(stub.connections(), CLOSED_CALLS);
    });
}

/// Waits until `runtime` holds only the tasks of a pool at rest: one a
/// connection, the store's witness and the pool's idle timer. A connection
/// not yet handed back is one task more, so at this count each of the
/// `connections` is idle in the pool.
async fn pool_at_rest(runtime: &tokio::runtime::Handle, stub: &WalletStub, connections: usize) {
    let want = connections + 2;
    let until = Instant::now() + Duration::from_secs(30);
    while runtime.metrics().num_alive_tasks() != want {
        assert!(
            Instant::now() < until,
            "{} tasks alive, {want} with {connections} connections at rest; {} connections opened",
            runtime.metrics().num_alive_tasks(),
            stub.connections()
        );
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}

/// A runtime of several workers has one pool, whichever worker a call runs
/// on, and not a pool a worker: eight connections opened by calls of one
/// worker serve eight calls at once from all four, 1,000 calls in all, and
/// not one more is opened.
///
/// The count is exact because every eight calls start with the pool at rest.
/// It is not a bound on eight tasks calling freely, for the pool promises
/// none (#1912): a call that finds no idle connection starts one, and when it
/// is handed another call's first, the one it started is finished in the
/// background and pooled (hyper-util 0.1.22 `src/client/legacy/client.rs`,
/// `one_connection_for`). While those are being finished the next call finds
/// none idle and starts another, so on a loaded host eight tasks open as many
/// as the scheduler lets them: 17 on a hosted runner, against a bound of 16.
#[test]
fn a_runtime_of_several_workers_has_one_pool_94() {
    const WORKERS: usize = 4;
    const EACH: usize = CONCURRENCY / WORKERS;
    let _alone = alone();
    let workers = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(WORKERS)
        .enable_all()
        .build()
        .unwrap();
    let runtime = workers.handle().clone();
    workers.block_on(async {
        let stub = WalletStub::height_once_in_hand(CONCURRENCY);
        let calls = |n: usize| {
            let url = stub.url.clone();
            async move {
                let calls = (0..n).map(|_| async { answered(&json_at(&url)).await });
                futures::future::join_all(calls).await;
            }
        };
        tokio::spawn(calls(CONCURRENCY)).await.unwrap();
        for _ in 0..CALLS / CONCURRENCY {
            pool_at_rest(&runtime, &stub, CONCURRENCY).await;
            // Each task holds its worker until all four are held, so the
            // calls of each start on a worker of their own.
            let held = Gate::of(WORKERS);
            let tasks: Vec<_> = (0..WORKERS)
                .map(|_| {
                    let (held, calls) = (Arc::clone(&held), calls(EACH));
                    tokio::spawn(async move {
                        held.arrive();
                        calls.await;
                    })
                })
                .collect();
            for task in tasks {
                task.await.unwrap();
            }
        }
        pool_at_rest(&runtime, &stub, CONCURRENCY).await;
        let opened = stub.connections();
        println!("four workers, {CALLS} calls, {CONCURRENCY} in flight: {opened} connection(s)");
        assert_eq!(opened, CONCURRENCY);
    });
}

/// A connection pooled under a runtime that has ended is not handed to a
/// call of the thread's next runtime, which is answered on a connection of
/// its own.
#[test]
fn a_runtime_after_the_one_that_pooled_the_connections_ended_is_answered_94() {
    const RUNTIMES: usize = 3;
    let _alone = alone();
    let stub = WalletStub::height();
    for _ in 0..RUNTIMES {
        runtime().block_on(async {
            for _ in 0..10 {
                answered(&json_at(&stub.url)).await;
            }
        });
    }
    let opened = stub.connections();
    assert!(
        (RUNTIMES..=RUNTIMES * BOUND).contains(&opened),
        "{opened} connections over {RUNTIMES} runtimes"
    );
}

/// Two runtimes alive on one thread, driven in turn: while one is driven the
/// other holds its pooled connection and is not running, so a call handed
/// that connection would wait for a runtime nobody drives. Every call of
/// both is answered, each runtime on connections of its own.
#[test]
fn two_alive_runtimes_on_one_thread_driven_in_turn_are_both_answered_94() {
    const TURNS: usize = 10;
    let _alone = alone();
    let stub = WalletStub::height();
    let (earlier, later) = (runtime(), runtime());
    for _ in 0..TURNS {
        earlier.block_on(answered(&json_at(&stub.url)));
        later.block_on(answered(&json_at(&stub.url)));
    }
    let opened = stub.connections();
    println!("two alive runtimes in turn, {TURNS} calls each: {opened} connection(s)");
    assert!((2..=2 * BOUND).contains(&opened), "{opened} connections");
}

/// The runtime is read where the call runs, never where the substrate was
/// built: a substrate built under a runtime that is alive, holds a pooled
/// connection and is not running is answered under another runtime, and
/// under its own again.
#[test]
fn a_substrate_built_under_one_runtime_is_answered_under_another_94() {
    let _alone = alone();
    let stub = WalletStub::height();
    let (builder, caller) = (runtime(), runtime());
    let json = builder.block_on(async {
        answered(&json_at(&stub.url)).await;
        json_at(&stub.url)
    });
    let wire = builder
        .block_on(async { HttpWalletWire::new(None, Some(stub.url.clone())) })
        .expect("the wire substrate");
    caller.block_on(async {
        answered(&json).await;
        let answer = tokio::time::timeout(
            ANSWERED_WITHIN,
            wire.transmit_to_wallet(&[WalletCall::GetHeight as u8, 0]),
        )
        .await
        .expect("the wire call is answered")
        .expect("the answer's bytes");
        assert_eq!(answer, HEIGHT_BODY.as_bytes());
    });
    builder.block_on(answered(&json));
    let opened = stub.connections();
    assert!((2..=2 * BOUND).contains(&opened), "{opened} connections");
}

/// A substrate built with no runtime current is built, and its later calls
/// take the client of the runtime they run on, as any other's do.
#[test]
fn a_substrate_built_with_no_runtime_is_answered_and_shares_its_callers_pool_94() {
    const BUILT: usize = 20;
    let _alone = alone();
    assert!(tokio::runtime::Handle::try_current().is_err());
    let stub = WalletStub::height();
    let built: Vec<HttpWalletJson> = (0..BUILT).map(|_| json_at(&stub.url)).collect();
    runtime().block_on(async {
        for json in &built {
            answered(json).await;
        }
    });
    let opened = stub.connections();
    assert!((1..=BOUND).contains(&opened), "{opened} connections");
}

/// Two runtimes on two threads share no connection. The one that called
/// before stays alive and is not running: a call of the other runtime handed
/// its pooled connection would wait on a runtime nobody drives. Each is
/// answered on connections of its own.
#[test]
fn a_runtime_is_not_handed_a_connection_of_a_runtime_on_another_thread_94() {
    use std::sync::mpsc::channel;
    let _alone = alone();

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
    let earlier_opened = stub.connections();
    assert!(
        (1..=BOUND).contains(&earlier_opened),
        "{earlier_opened} connections"
    );
    runtime().block_on(async {
        for _ in 0..10 {
            answered(&json_at(&stub.url)).await;
        }
    });
    let opened = stub.connections() - earlier_opened;
    assert!(
        (1..=BOUND).contains(&opened),
        "{opened} connections of the later runtime"
    );
    release.send(()).unwrap();
    earlier.join().unwrap();
}
