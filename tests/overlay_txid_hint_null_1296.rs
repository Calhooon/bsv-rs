//! A JSON `null` on the optional `txid` hint of `OutputListItem` reads as
//! absent (`None`), indistinguishable from an absent member (bsv-rs#1296).
//!
//! This pins the facet stated in the #735/#796 txid-hint divergence row: the
//! reference reads a present non-string hint as invalid evidence and drops the
//! output (`ts-stack@edf6e03` `TransactionEvidence.ts:123`, `txid?: string`), where
//! this crate's serde type keeps the output with no hint and counts no
//! contradiction. The HTTPS-JSON facilitator's own refusal of a null or
//! non-64-hex hint (`normalizeLookupOutput`, `LookupResolver.ts:347-350`) is
//! the shield, its `null` case pinned by
//! `a_null_txid_hint_is_refused_by_the_json_reader_1296` in
//! `src/overlay/facilitators/answer_body_tests.rs`; this file pins the serde
//! reading alone. Both pin behaviour older than this change (green on its
//! base): the change states the facet (the divergence list, the
//! `OutputListItem::txid` doc comment and the overlay module guide) and
//! changes no behaviour here.
#![cfg(feature = "overlay")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code

use bsv_rs::overlay::OutputListItem;

/// A JSON `null` on the optional `txid` member reads as absent (`None`).
#[test]
fn a_json_null_txid_hint_reads_as_absent_1296() {
    let with_null: OutputListItem =
        serde_json::from_str(r#"{"beef":[1,2,3],"outputIndex":0,"txid":null}"#).unwrap();
    assert_eq!(with_null.txid, None);
}

/// The control: an absent `txid` member also reads as `None`, so a null and an
/// absent hint are indistinguishable on the serde type (the stated facet).
#[test]
fn an_absent_txid_hint_also_reads_as_none_1296() {
    let absent: OutputListItem =
        serde_json::from_str(r#"{"beef":[1,2,3],"outputIndex":0}"#).unwrap();
    assert_eq!(absent.txid, None);

    let with_null: OutputListItem =
        serde_json::from_str(r#"{"beef":[1,2,3],"outputIndex":0,"txid":null}"#).unwrap();
    assert_eq!(with_null.txid, absent.txid);
}

/// A present string hint is kept as given (the member reads normally).
#[test]
fn a_present_string_txid_hint_is_kept_1296() {
    let hint = "a".repeat(64);
    let item: OutputListItem = serde_json::from_str(&format!(
        r#"{{"beef":[1,2,3],"outputIndex":0,"txid":"{hint}"}}"#
    ))
    .unwrap();
    assert_eq!(item.txid.as_deref(), Some(hint.as_str()));
}
