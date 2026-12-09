//! The proportional parse budget's law (bsv-rs #1293) as a fuzz invariant:
//! at every door that takes a `BeefParseBudget`, the answer under
//! `per_element_overhead_multiple(k)` is the plain reader's answer or the
//! proportional refusal (`Error::BeefElementResourceLimit`), never another
//! error and never an `Ok` the plain reader refuses; and under the largest
//! multiple it is always the plain reader's answer. The multiple is read from
//! the input's last byte, so it reaches the figures of the element kinds
//! (`ratio_tests.rs` of the parse budget). Shared by `fuzz_beef_parser`,
//! `fuzz_merkle_path` and `fuzz_transaction_parser` (`#[path]`), each over
//! its own seeds.
#![allow(dead_code)] // each target calls its own door; the module is shared.

use bsv_rs::transaction::{Beef, BeefParseBudget, MerklePath, Transaction};
use bsv_rs::{Error, Result};

/// The multiple an input names: its last byte, below 128, so the edge of
/// every kind's figure is reached.
pub fn multiple(data: &[u8]) -> u64 {
    data.last().map_or(0, |b| u64::from(*b % 128))
}

/// The plain answer and the budgeted answer, compared: equal, or the budgeted
/// one the proportional refusal; and with `whole` (the largest multiple) equal
/// always. A success is compared by the bytes it writes back.
fn agree<T>(plain: &Result<T>, budgeted: &Result<T>, whole: bool, bytes: impl Fn(&T) -> Vec<u8>) {
    match (plain, budgeted) {
        (Ok(a), Ok(b)) => assert_eq!(bytes(a), bytes(b), "the same value"),
        (Err(a), Err(b)) if a == b => {}
        (_, Err(Error::BeefElementResourceLimit(_))) if !whole => {}
        (a, b) => panic!(
            "the budgeted door answered other than the plain one: {:?} against {:?}",
            a.as_ref().err(),
            b.as_ref().err()
        ),
    }
}

/// The law at the whole-BEEF door.
pub fn beef(data: &[u8]) {
    let plain = Beef::from_binary(data);
    let bytes = |b: &Beef| b.clone().to_binary().unwrap_or_default();
    for (k, whole) in [(multiple(data), false), (u64::MAX, true)] {
        let budget = BeefParseBudget::per_element_overhead_multiple(k);
        agree(
            &plain,
            &Beef::from_binary_with_parse_budget(data, &budget),
            whole,
            bytes,
        );
    }
}

/// The law at the standalone BUMP door.
pub fn merkle_path(data: &[u8]) {
    let plain = MerklePath::from_binary(data);
    let bytes = |p: &MerklePath| p.to_binary().unwrap_or_default();
    for (k, whole) in [(multiple(data), false), (u64::MAX, true)] {
        let budget = BeefParseBudget::per_element_overhead_multiple(k);
        agree(
            &plain,
            &MerklePath::from_binary_with_parse_budget(data, &budget),
            whole,
            bytes,
        );
    }
}

/// The law at the raw transaction door.
pub fn transaction(data: &[u8]) {
    let plain = Transaction::from_binary(data);
    let bytes = |t: &Transaction| t.to_binary();
    for (k, whole) in [(multiple(data), false), (u64::MAX, true)] {
        let budget = BeefParseBudget::per_element_overhead_multiple(k);
        agree(
            &plain,
            &Transaction::from_binary_with_parse_budget(data, &budget),
            whole,
            bytes,
        );
    }
}
