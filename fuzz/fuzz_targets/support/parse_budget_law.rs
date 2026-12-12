//! The parse budget's law as a fuzz invariant, at every door that takes a
//! `BeefParseBudget`, over three forms:
//!
//! - proportional (`per_element_overhead_multiple(k)`, bsv-rs #1293): the answer
//!   is the plain reader's or the proportional refusal
//!   (`Error::BeefElementResourceLimit`), never another error and never an `Ok`
//!   the plain reader refuses; under the largest multiple it is always the plain
//!   reader's answer;
//! - fixed (`per_parse_bytes(Some(k * 4096))`, bsv-rs #1609): the answer is the
//!   plain reader's or the fixed-and-shared refusal (`Error::BeefResourceLimit`),
//!   on the same terms;
//! - unbounded (`per_parse_bytes(None)`): always the plain reader's answer
//!   exactly, so the off path is never changed.
//!
//! The multiple is read from the input's last byte, so it reaches the figures of
//! the element kinds (`ratio_tests.rs` of the parse budget) and a span of fixed
//! caps. Shared by `fuzz_beef_parser`, `fuzz_merkle_path` and
//! `fuzz_transaction_parser` (`#[path]`), each over its own seeds.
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

/// The plain answer and the fixed-or-shared budgeted answer, compared: equal, or
/// the budgeted one the fixed-and-shared refusal (`BeefResourceLimit`) when
/// `may_decline` (a finite cap); an unbounded fixed budget (`may_decline` false)
/// is equal always. A success is compared by the bytes it writes back.
fn agree_fixed<T>(
    plain: &Result<T>,
    budgeted: &Result<T>,
    may_decline: bool,
    bytes: impl Fn(&T) -> Vec<u8>,
) {
    match (plain, budgeted) {
        (Ok(a), Ok(b)) => assert_eq!(bytes(a), bytes(b), "the same value"),
        (Err(a), Err(b)) if a == b => {}
        (_, Err(Error::BeefResourceLimit(_))) if may_decline => {}
        (a, b) => panic!(
            "the fixed-budget door answered other than the plain one: {:?} against {:?}",
            a.as_ref().err(),
            b.as_ref().err()
        ),
    }
}

/// A finite fixed cap an input names: the multiple scaled to a span of byte
/// budgets, so the fixed form's refusal and admission are both reached.
fn fixed_cap(data: &[u8]) -> u64 {
    multiple(data).saturating_mul(4096)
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
    let capped = BeefParseBudget::per_parse_bytes(Some(fixed_cap(data)));
    agree_fixed(
        &plain,
        &Beef::from_binary_with_parse_budget(data, &capped),
        true,
        bytes,
    );
    let off = BeefParseBudget::per_parse_bytes(None);
    agree_fixed(
        &plain,
        &Beef::from_binary_with_parse_budget(data, &off),
        false,
        bytes,
    );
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
    let capped = BeefParseBudget::per_parse_bytes(Some(fixed_cap(data)));
    agree_fixed(
        &plain,
        &MerklePath::from_binary_with_parse_budget(data, &capped),
        true,
        bytes,
    );
    let off = BeefParseBudget::per_parse_bytes(None);
    agree_fixed(
        &plain,
        &MerklePath::from_binary_with_parse_budget(data, &off),
        false,
        bytes,
    );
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
    let capped = BeefParseBudget::per_parse_bytes(Some(fixed_cap(data)));
    agree_fixed(
        &plain,
        &Transaction::from_binary_with_parse_budget(data, &capped),
        true,
        bytes,
    );
    let off = BeefParseBudget::per_parse_bytes(None);
    agree_fixed(
        &plain,
        &Transaction::from_binary_with_parse_budget(data, &off),
        false,
        bytes,
    );
}
