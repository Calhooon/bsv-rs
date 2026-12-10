//! The store of runtimes' clients (`origin.rs`) on keys and values of its own (#1388): the
//! process's store is shared by every test of the binary, so its rules are
//! held here on a store no other test reads.
#![cfg(test)]
#![allow(clippy::unwrap_used, clippy::expect_used)] // test code

use super::{keep_built, of_the_runtime, runtime_witness, CallClient, Kept, MAX_RUNTIME_CLIENTS};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};
use tokio::runtime::{Id, Runtime};

fn keys(kept: &Kept<u8, u32>) -> Vec<u8> {
    kept.0.iter().map(|(key, _, _, _)| *key).collect()
}

/// `Kept::take` with no task, answering the value alone.
fn take(
    kept: &mut Kept<u8, u32>,
    key: u8,
    alive: &Weak<()>,
    new: Option<&u32>,
    cap: usize,
) -> Option<u32> {
    kept.take(key, alive, new, None, cap)
        .map(|(value, _)| value)
}

/// A witness that stays "running" while the returned `Arc` is held, and stops
/// when it is dropped. The store hands a value out only while its witness
/// upgrades, so a test holds the `Arc` for as long as its runtime should seem
/// to run.
fn running() -> (Arc<()>, Weak<()>) {
    let token = Arc::new(());
    let alive = Arc::downgrade(&token);
    (token, alive)
}

#[test]
fn a_key_with_no_value_kept_and_none_given_is_answered_none_1388() {
    let mut kept = Kept::<u8, u32>(Vec::new());
    assert_eq!(take(&mut kept, 1, &Weak::new(), None, 2), None);
    assert!(kept.0.is_empty());
}

#[test]
fn a_kept_value_is_answered_over_a_new_one_1388() {
    let (_a, a) = running();
    let mut kept = Kept::<u8, u32>(Vec::new());
    assert_eq!(take(&mut kept, 1, &a, Some(&10), 2), Some(10));
    assert_eq!(take(&mut kept, 1, &a, Some(&11), 2), Some(10));
    assert_eq!(take(&mut kept, 1, &Weak::new(), None, 2), Some(10));
    assert_eq!(keys(&kept), [1]);
}

#[test]
fn a_full_store_lets_go_of_the_value_taken_longest_ago_1388() {
    let (_a, a) = running();
    let (_b, b) = running();
    let (_c, c) = running();
    let mut kept = Kept::<u8, u32>(Vec::new());
    assert_eq!(take(&mut kept, 1, &a, Some(&10), 2), Some(10));
    assert_eq!(take(&mut kept, 2, &b, Some(&20), 2), Some(20));
    assert_eq!(keys(&kept), [1, 2]);
    // Taking 1 again makes 2 the one taken longest ago.
    assert_eq!(take(&mut kept, 1, &Weak::new(), None, 2), Some(10));
    assert_eq!(keys(&kept), [2, 1]);
    assert_eq!(take(&mut kept, 3, &c, Some(&30), 2), Some(30));
    assert_eq!(keys(&kept), [1, 3]);
    assert_eq!(take(&mut kept, 2, &Weak::new(), None, 2), None);
    // A store one under its cap lets nothing go.
    let (_d, d) = running();
    let (_e, e) = running();
    let mut kept = Kept::<u8, u32>(vec![(1, d, 10, None)]);
    assert_eq!(take(&mut kept, 2, &e, Some(&20), 2), Some(20));
    assert_eq!(keys(&kept), [1, 2]);
}

/// A key a later runtime reuses never takes a stopped runtime's value: the
/// stopped runtime's witness no longer shows it running, so the store drops
/// that entry and keeps the later runtime's own (#1388).
#[test]
fn a_reused_key_does_not_hand_out_a_stopped_runtimes_value_1388() {
    let mut kept = Kept::<u8, u32>(Vec::new());
    // Runtime A keeps a value under key 1 while it runs.
    let (a, a_alive) = running();
    assert_eq!(take(&mut kept, 1, &a_alive, Some(&10), 2), Some(10));
    // Runtime A stops: its witness can no longer be shown running.
    drop(a);
    // Runtime B reuses key 1. It is given its own value, never A's.
    let (_b, b_alive) = running();
    assert_eq!(take(&mut kept, 1, &b_alive, Some(&20), 2), Some(20));
    assert_eq!(take(&mut kept, 1, &Weak::new(), None, 2), Some(20));
    assert_eq!(keys(&kept), [1]);
}

#[test]
fn the_process_keeps_eight_runtimes_clients_1388() {
    assert_eq!(MAX_RUNTIME_CLIENTS, 8);
}

/// A call with no runtime current is given a client, built for it.
#[test]
fn a_call_with_no_runtime_is_given_a_client_of_its_own_1388() {
    assert!(tokio::runtime::Handle::try_current().is_err());
    assert!(CallClient::OfTheRuntime.for_call().is_ok());
}

/// The runtime an `OfTheRuntime` call keys on is read where the call runs,
/// never where the substrate was built: the same value, driven under one
/// runtime and then another, keys on each in turn (#1388).
#[test]
fn the_runtime_is_read_where_the_call_runs_1388() {
    let a = tokio::runtime::Runtime::new().expect("runtime a");
    let b = tokio::runtime::Runtime::new().expect("runtime b");
    let id_a = a.handle().id();
    let id_b = b.handle().id();
    assert_ne!(id_a, id_b);
    let client = CallClient::OfTheRuntime;
    assert_eq!(a.block_on(async { client.keyed_runtime() }), Some(id_a));
    assert_eq!(b.block_on(async { client.keyed_runtime() }), Some(id_b));
    assert_eq!(client.keyed_runtime(), None);
    assert_eq!(
        CallClient::Given(super::default_client().unwrap()).keyed_runtime(),
        None
    );
}

/// A runtime of one worker, so a task it holds is counted by its metrics and
/// an aborted one is dropped by that worker.
fn one_worker() -> Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .expect("runtime")
}

/// The tasks alive on `runtime` once they settle at `want`, or the count
/// still seen after thirty seconds: an aborted task is dropped by a worker
/// soon after its abort, not at it, and a slow host only lengthens the wait.
fn settled_tasks(runtime: &Runtime, want: usize) -> usize {
    let until = Instant::now() + Duration::from_secs(30);
    loop {
        let alive = runtime.metrics().num_alive_tasks();
        if alive == want || Instant::now() >= until {
            return alive;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// A real runtime's witness stops upgrading once that runtime stops: tokio
/// drops the task that holds the token (#1388).
#[test]
fn a_stopped_runtimes_witness_no_longer_upgrades_1388() {
    let runtime = Runtime::new().expect("runtime");
    let (alive, _task) = runtime_witness(runtime.handle());
    assert!(alive.upgrade().is_some());
    drop(runtime);
    assert!(alive.upgrade().is_none());
}

/// An entry the store lets go of ends its witness's task: with three running
/// runtimes and room for two, the runtime whose entry left holds no task of
/// the store's, while the two kept hold one each (#1388).
#[test]
fn an_entry_let_go_of_leaves_no_witness_task_behind_1388() {
    let store = Mutex::new(Kept::<Id, u32>(Vec::new()));
    let runtimes = [one_worker(), one_worker(), one_worker()];
    for (value, runtime) in (0u32..).zip(runtimes.iter()) {
        let kept = of_the_runtime(&store, runtime.handle(), 2, || Ok(value));
        assert_eq!(kept, Ok(value));
    }
    assert_eq!(store.lock().unwrap().0.len(), 2);
    assert_eq!(
        settled_tasks(&runtimes[0], 0),
        0,
        "the evicted entry's task ended"
    );
    assert_eq!(settled_tasks(&runtimes[1], 1), 1);
    assert_eq!(settled_tasks(&runtimes[2], 1), 1);
    // The evicted runtime, asking again, is kept anew under one task.
    assert_eq!(
        of_the_runtime(&store, runtimes[0].handle(), 2, || Ok(9)),
        Ok(9)
    );
    assert_eq!(settled_tasks(&runtimes[0], 1), 1);
    assert_eq!(
        settled_tasks(&runtimes[1], 0),
        0,
        "the next one taken longest ago left"
    );
}

/// A call that built a value while another call kept one for the same
/// runtime earlier is answered the kept value, and the witness it spawned for
/// its own is ended: one task for the one entry (#1388).
#[test]
fn a_racing_keep_that_loses_ends_its_witness_task_1388() {
    let store = Mutex::new(Kept::<Id, u32>(Vec::new()));
    let runtime = one_worker();
    assert_eq!(keep_built(&store, runtime.handle(), 2, 1), 1);
    assert_eq!(
        keep_built(&store, runtime.handle(), 2, 2),
        1,
        "the value kept earlier"
    );
    assert_eq!(store.lock().unwrap().0.len(), 1);
    assert_eq!(
        settled_tasks(&runtime, 1),
        1,
        "the losing witness's task ended"
    );
}
