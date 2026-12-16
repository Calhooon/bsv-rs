//! Transaction broadcaster implementations.
//!
//! This module provides concrete implementations of the [`Broadcaster`](super::Broadcaster) trait
//! for broadcasting transactions to the BSV network.
//!
//! # Available Broadcasters
//!
//! - [`TeranodeBroadcaster`] - Broadcasts Extended Format bytes to a Teranode `POST /v1/tx`
//! - [`WhatsOnChainBroadcaster`] - Broadcasts via the WhatsOnChain API
//! - [`ArcBroadcaster`] - an ARC broadcast service: deprecated since 0.9.0,
//!   ARC is deprecated and ARCade is the standard (bsv-rs#350); never a default
//!
//! # Feature Requirements
//!
//! These implementations require the `http` feature to be enabled:
//!
//! ```toml
//! [dependencies]
//! bsv-rs = { version = "0.3", features = ["transaction", "http"] }
//! ```
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

// The one rule of the id a success answers; ARC's verdict (built without
// `http` for its tests) and WhatsOnChain (`http` only) ask it.
#[cfg_attr(
    not(feature = "http"),
    allow(dead_code, reason = "used with `http` alone")
)]
mod acknowledged;
mod arc;
// The one request a broadcaster makes, and the bearer header and response
// cap the fee policy shares with them (#1328).
#[cfg(feature = "http")]
pub(crate) mod request;
// The status word of an ARC-style success body, ARC's and Teranode's (#1065).
#[cfg_attr(
    not(feature = "http"),
    allow(dead_code, reason = "used with `http` alone")
)]
mod status_word;
mod teranode;
mod whatsonchain;
#[cfg(test)]
mod without_http_tests;

// The one transport-fault classifier of every HTTP transport (#87): here
// because a network client lives in a transport home and `transaction` is
// the lowest feature gate the four homes share.
#[cfg(feature = "http")]
pub(crate) mod transport_fault;
// Its status half, with no HTTP client, which the WebSocket transport's
// upgrade reads too (#98).
#[cfg(any(feature = "http", feature = "websocket"))]
pub(crate) mod fault_class;

// One bounded reader for a configured party's HTTP response body (#1179),
// beside `transport_fault`: a transport home, so the broadcasters, trackers,
// fee reader and uploader read their answers through it under the arch rule.
#[cfg(feature = "http")]
pub(crate) mod http_response;

#[allow(deprecated, reason = "re-exported for their callers")]
pub use arc::{ArcBroadcaster, ArcConfig};
pub use teranode::{TeranodeBroadcaster, TeranodeConfig};
pub use whatsonchain::{WhatsOnChainBroadcaster, WocBroadcastConfig, WocBroadcastNetwork};

/// A broadcaster's answer to a broadcast asked in a build without the `http`
/// feature: it has no way to reach its service.
#[cfg(not(feature = "http"))]
fn http_not_enabled(tx: &crate::transaction::Transaction) -> crate::transaction::BroadcastFailure {
    crate::transaction::BroadcastFailure {
        status: crate::transaction::BroadcastStatus::Error,
        code: "NO_HTTP".to_string(),
        txid: Some(tx.txid()),
        description: "HTTP feature not enabled. Add 'http' feature to Cargo.toml".to_string(),
        more: None,
    }
}

/// A failure built from an answer, what is written of it decided by
/// `shown` (`debug_redact::AnswerText`, #1671). Where the answer's text is
/// withheld, what is written is what this crate knows, never what it
/// received: the description, and every text of `more`, as the fixed words
/// with its length, save each id of `more`'s `competingTxs` that parsed as
/// a transaction id (`Txid::from_hex`); a number of `more`, taken from the
/// service's body, is left out (no number this crate makes is put there);
/// the `code` and `more`'s `txStatus`
/// where the service sent them (`words` is `Some`) are written only where
/// they are, byte for byte, one of the fixed status words the broadcaster's
/// own table holds (`words` says which), and as the fixed words with their
/// length otherwise. A `code` this crate made (an HTTP status's number;
/// `words` is `None`) is written as made. Where the text is not withheld,
/// the failure is returned as built. Called where a broadcaster builds a
/// failure from an answer's words.
#[cfg_attr(
    not(feature = "http"),
    allow(dead_code, reason = "used with `http` alone")
)]
pub(crate) fn answer_redacted(
    mut failure: crate::transaction::BroadcastFailure,
    shown: crate::util::debug_redact::AnswerText,
    words: Option<fn(&str) -> bool>,
) -> crate::transaction::BroadcastFailure {
    use serde_json::Value;
    if !shown.withheld() {
        return failure;
    }
    let known = |text: &str| words.is_some_and(|word| word(text));
    if matches!(failure.more, Some(Value::Number(_))) {
        failure.more = None;
    }
    if words.is_some() && !known(&failure.code) {
        failure.code = shown.of(&failure.code).into_owned();
    }
    failure.description = shown.of(&failure.description).into_owned();
    // Each value with the name of the top-level member of `more` it stands
    // under (none for a `more` that is no object).
    let mut pending: Vec<(&str, &mut Value)> = match failure.more.as_mut() {
        Some(Value::Object(members)) => {
            members.retain(|_, value| !value.is_number());
            members
                .iter_mut()
                .map(|(name, value)| (name.as_str(), value))
                .collect()
        }
        Some(other) => vec![("", other)],
        None => Vec::new(),
    };
    while let Some((member, value)) = pending.pop() {
        match value {
            Value::String(text) if parsed_or_known(member, text, &known) => {}
            Value::String(text) => *text = shown.of(text).into_owned(),
            Value::Array(items) => {
                items.retain(|item| !item.is_number());
                pending.extend(items.iter_mut().map(|item| (member, item)));
            }
            Value::Object(members) => {
                members.retain(|_, item| !item.is_number());
                pending.extend(members.values_mut().map(|item| ("", item)));
            }
            _ => {}
        }
    }
    failure
}

/// Whether `text`, under `more`'s member `member`, is written where an
/// answer's text is withheld: a transaction id of `competingTxs` that
/// parses as one (`Txid::from_hex`), or a `txStatus` that is one of the
/// broadcaster's fixed status words (`known`).
#[cfg_attr(
    not(feature = "http"),
    allow(dead_code, reason = "used with `http` alone")
)]
fn parsed_or_known(member: &str, text: &str, known: &dyn Fn(&str) -> bool) -> bool {
    match member {
        "competingTxs" => crate::transaction::Txid::from_hex(text).is_ok(),
        "txStatus" => known(text),
        _ => false,
    }
}
