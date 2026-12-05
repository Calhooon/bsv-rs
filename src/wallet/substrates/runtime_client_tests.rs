//! The store of runtimes' clients (`origin.rs`) on keys and values of its own (#94): the
//! process's store is shared by every test of the binary, so its rules are
//! held here on a store no other test reads.
#![cfg(test)]

use super::{CallClient, Kept, MAX_RUNTIME_CLIENTS};

fn keys(kept: &Kept<u8, u32>) -> Vec<u8> {
    kept.0.iter().map(|(key, _)| *key).collect()
}

#[test]
fn a_key_with_no_value_kept_and_none_given_is_answered_none_94() {
    let mut kept = Kept::<u8, u32>(Vec::new());
    assert_eq!(kept.take(1, None, 2), None);
    assert!(kept.0.is_empty());
}

#[test]
fn a_kept_value_is_answered_over_a_new_one_94() {
    let mut kept = Kept::<u8, u32>(Vec::new());
    assert_eq!(kept.take(1, Some(&10), 2), Some(10));
    assert_eq!(kept.take(1, Some(&11), 2), Some(10));
    assert_eq!(kept.take(1, None, 2), Some(10));
    assert_eq!(kept.0, vec![(1, 10)]);
}

#[test]
fn a_full_store_lets_go_of_the_value_taken_longest_ago_94() {
    let mut kept = Kept::<u8, u32>(Vec::new());
    assert_eq!(kept.take(1, Some(&10), 2), Some(10));
    assert_eq!(kept.take(2, Some(&20), 2), Some(20));
    assert_eq!(keys(&kept), [1, 2]);
    // Taking 1 again makes 2 the one taken longest ago.
    assert_eq!(kept.take(1, None, 2), Some(10));
    assert_eq!(keys(&kept), [2, 1]);
    assert_eq!(kept.take(3, Some(&30), 2), Some(30));
    assert_eq!(keys(&kept), [1, 3]);
    assert_eq!(kept.take(2, None, 2), None);
    // A store one under its cap lets nothing go.
    let mut kept = Kept::<u8, u32>(vec![(1, 10)]);
    assert_eq!(kept.take(2, Some(&20), 2), Some(20));
    assert_eq!(keys(&kept), [1, 2]);
}

#[test]
fn the_process_keeps_eight_runtimes_clients_94() {
    assert_eq!(MAX_RUNTIME_CLIENTS, 8);
}

/// A call with no runtime current is given a client, built for it.
#[test]
fn a_call_with_no_runtime_is_given_a_client_of_its_own_94() {
    assert!(tokio::runtime::Handle::try_current().is_err());
    assert!(CallClient::OfTheRuntime.for_call().is_ok());
}
