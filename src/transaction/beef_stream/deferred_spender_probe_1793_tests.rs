#![cfg(test)]
//! The earliest-spender probe reads one maintained offset, not the whole list
//! of transactions waiting on a parent (bsv-rs#1793): a parent many held
//! transactions name is answered in a bounded number of offset consults, so a
//! stream's probe work stays linear in its elements. The count the probe keeps
//! ([`spender_probe`]) pins the tree's form; no clock is read.

use super::{
    read_held, reset_spender_probe, spender_probe, write_held, Deferred, HeldInput, HeldTx,
};
use crate::primitives::{Reader, SeededHashSet, Writer};

/// A parent txid no held transaction supplies.
const PARENT: [u8; 32] = [0x11; 32];

/// A distinct txid for the held transaction at index `i`.
fn child_txid(i: u64) -> [u8; 32] {
    let mut h = [0u8; 32];
    h[..8].copy_from_slice(&i.to_le_bytes());
    h[8] = 0xcc;
    h
}

/// A held transaction at `offset` whose one input names `PARENT`.
fn child(offset: u64, i: u64) -> HeldTx {
    HeldTx {
        offset,
        txid: child_txid(i),
        wire_len: 60,
        inputs: vec![HeldInput {
            at: offset,
            prev: PARENT,
            vout: 0,
            sequence: 0xffff_ffff,
        }]
        .into(),
        spends: None,
    }
}

/// `{PARENT}`.
fn on_parent() -> SeededHashSet<[u8; 32]> {
    let mut s = SeededHashSet::default();
    s.insert(PARENT);
    s
}

/// Holds `n` children on `PARENT` (offsets `0, 100, ..`) and probes `PARENT`
/// `m` times; returns the probe consults the `m` probes cost.
fn probe_cost(n: u64, m: u64) -> u64 {
    let mut d = Deferred::default();
    for i in 0..n {
        d.hold(child(i * 100, i), &on_parent());
    }
    reset_spender_probe();
    for _ in 0..m {
        let _ = d.earliest_spender_of(&PARENT);
    }
    spender_probe()
}

#[test]
fn the_earliest_spender_probe_is_linear_in_the_held_set_1793() {
    // `n` held transactions name one parent, then it is probed `m` times, as a
    // reader does once per element. The probe consults a bounded number of
    // offsets per call, so the whole cost is linear in `n + m`.
    let (n, m) = (192, 192);
    let cost = probe_cost(n, m);
    assert!(
        cost <= 4 * (n + m),
        "{m} probes of a parent {n} held transactions name cost {cost} consults, \
         past the linear ceiling {}: the probe consulted more than a bounded number per call",
        4 * (n + m),
    );
}

#[test]
fn the_probe_cost_stays_linear_as_the_held_set_and_probes_grow_1793() {
    // Double both the held set and the probes: a bounded per-call read grows
    // the cost about twofold, so the whole cost stays linear in the held set
    // and the probes.
    let small = probe_cost(96, 96);
    let large = probe_cost(192, 192);
    assert!(
        large <= 3 * small,
        "doubling the waiters and the probes grew the probe cost from {small} to {large}, \
         past a linear step",
    );
}

#[test]
fn the_probe_answers_the_least_offset_whatever_the_arrival_order_1793() {
    // The maintained least offset equals the true minimum even when the
    // children are held out of offset order, so the answer matches the earlier
    // `min()` scan exactly.
    let mut d = Deferred::default();
    for (offset, i) in [(300u64, 3u64), (100, 1), (200, 2)] {
        d.hold(child(offset, i), &on_parent());
    }
    assert_eq!(
        d.earliest_spender_of(&PARENT),
        Some(child_txid(1)),
        "the probe did not answer the child at the least offset",
    );
}

#[test]
fn a_waiter_woken_leaves_the_probe_with_nothing_1793() {
    // When the parent is read, its whole waiting list is drained, so the probe
    // then answers nothing: the maintained offset is removed in step with it.
    let mut d = Deferred::default();
    for i in 0..4u64 {
        d.hold(child(i * 100, i), &on_parent());
    }
    assert!(d.earliest_spender_of(&PARENT).is_some());
    d.wake(&PARENT);
    assert_eq!(
        d.earliest_spender_of(&PARENT),
        None,
        "the probe answered a parent whose waiters were all woken",
    );
}

#[test]
fn a_cursor_resume_rebuilds_the_probe_and_keeps_it_bounded_1793() {
    // The held set written to a cursor and read back rebuilds the waiting
    // bookkeeping through `hold`, so the maintained offset is restored and the
    // probe stays a bounded read after a pause and a resume.
    let (n, m) = (160u64, 160u64);
    let mut before = Deferred::default();
    for i in 0..n {
        before.hold(child(i * 100, i), &on_parent());
    }
    let mut w = Writer::new();
    write_held(&mut w, &before);
    let bytes = w.into_bytes();

    let pos = n * 100 + 100;
    let mut after = Deferred::default();
    read_held(&mut Reader::new(&bytes), &mut after, false, pos, |h| {
        *h != PARENT
    })
    .expect("the held set reads back");

    reset_spender_probe();
    for _ in 0..m {
        let _ = after.earliest_spender_of(&PARENT);
    }
    let cost = spender_probe();
    assert!(
        cost <= 4 * (n + m),
        "after a resume, {m} probes cost {cost} consults, past the linear ceiling {}",
        4 * (n + m),
    );
    assert_eq!(
        after.earliest_spender_of(&PARENT),
        Some(child_txid(0)),
        "the resumed probe did not answer the child at the least offset",
    );
}

/// A second parent txid no held transaction supplies.
const OTHER: [u8; 32] = [0x22; 32];

/// `{PARENT, OTHER}`: the parents a two-parent waiter names.
fn on_two_parents() -> SeededHashSet<[u8; 32]> {
    let mut s = SeededHashSet::default();
    s.insert(PARENT);
    s.insert(OTHER);
    s
}

/// A held transaction at `offset` whose two inputs name `PARENT` and `OTHER`.
fn child_on_two(offset: u64, i: u64) -> HeldTx {
    HeldTx {
        offset,
        txid: child_txid(i),
        wire_len: 60,
        inputs: vec![
            HeldInput {
                at: offset,
                prev: PARENT,
                vout: 0,
                sequence: 0xffff_ffff,
            },
            HeldInput {
                at: offset + 48,
                prev: OTHER,
                vout: 1,
                sequence: 0xffff_ffff,
            },
        ]
        .into(),
        spends: None,
    }
}

#[test]
fn the_probe_answers_a_waiter_after_a_second_parent_it_names_is_read_1793() {
    // The least-offset waiter on one parent also names a second parent. When
    // the second parent is read, that waiter still names the earlier one, so it stays
    // held, and the earlier parent's probe still answers it: the maintained least
    // offset keeps step with the held set across a wake of another parent.
    let mut d = Deferred::default();
    // The least-offset child names both parents.
    d.hold(child_on_two(100, 1), &on_two_parents());
    // Later children name the earlier parent alone, at higher offsets.
    for i in 2..5u64 {
        d.hold(child(i * 100, i), &on_parent());
    }
    assert_eq!(
        d.earliest_spender_of(&PARENT),
        Some(child_txid(1)),
        "the probe did not answer the least-offset waiter before any parent was read",
    );
    // The second parent is read: its one waiter still names the earlier parent,
    // so it is not ready and stays held.
    d.wake(&OTHER);
    assert_eq!(
        d.earliest_spender_of(&PARENT),
        Some(child_txid(1)),
        "the probe stopped answering the least-offset waiter after another parent was read",
    );
}
