//! The two payment shapes the `beef_payment` bench reads (#1183) hold their
//! bytes and counts, so the rows cannot drift: each fixture, built by this
//! crate's writers from the bench's fixed keys and seed, has the exact byte
//! length, transactions and inputs pinned here, stays under its bound, and
//! reads valid as the bench reads it.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../benches/support/payment_fixture.rs"]
mod payment_fixture;

use payment_fixture::{check, common_payment, large_payment, Payment, Roots, BOUND};

/// What a fixture holds: bytes, proven and unproven transactions, every input,
/// the inputs whose scripts run.
fn shape(payment: &Payment) -> [usize; 5] {
    [
        payment.bytes.len(),
        payment.proven,
        payment.unproven,
        payment.inputs,
        payment.inputs_run,
    ]
}

/// The bench's reading, its one definition (`check`, with its work limit and
/// stack memory budget, in the fixture's file).
fn reads_valid(payment: &Payment) -> bool {
    check(&payment.bytes, &Roots(payment.roots.clone())).is_valid()
}

#[test]
fn the_payment_sized_atomic_beef_holds_its_bytes_and_counts() {
    let payment = common_payment();
    assert_eq!(shape(&payment), [1_810, 2, 1, 4, 2]);
    assert_eq!(payment.roots.len(), 2, "one BUMP a parent");
    assert!(reads_valid(&payment));
}

#[test]
fn the_large_payment_holds_its_bytes_and_counts_under_its_bound() {
    let payment = large_payment();
    assert_eq!(shape(&payment), [599_212, 4, 301, 3_104, 3_100]);
    assert!(payment.bytes.len() <= BOUND, "over the 600 KiB bound");
    assert!(reads_valid(&payment));
}
