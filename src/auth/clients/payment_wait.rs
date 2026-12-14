//! What a paid request reads from an answer to its payment (#1060): the wait
//! a signed 503 names, and the id of the payment it hands back.

use super::Response;
use crate::transaction::Txid;
use crate::util::json;
use serde::Deserialize;

/// The longest delay every target's timer holds (the crate's one timer
/// bound): past it a wasm32 host's timer is no bound, so a longer wait is
/// never started.
pub(super) const LONGEST_TIMER_MS: u64 = crate::util::time::PLATFORM_TIMER_MAX_MS;

/// What an answer to a presented payment says about waiting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum NamedWait {
    /// No wait to act on: the answer is the caller's.
    None,
    /// A wait inside the caller's ceiling, in milliseconds.
    Within(u64),
    /// A wait above the caller's ceiling, in seconds as named.
    Above(u64),
}

/// The body of a 503 that names a wait, as this crate reads it: no reference
/// client reads one.
#[derive(Deserialize)]
struct Busy {
    #[serde(rename = "retryAfterSeconds")]
    retry_after_seconds: u64,
    retryable: Option<bool>,
}

/// The wait `response` names, for a caller accepting single waits up to
/// `ceiling_ms`. Only a signed answer of status 503 is read, and only its
/// body: a JSON object whose `retryAfterSeconds` is a non-negative integer
/// and whose `retryable`, when present and not `null`, is `true`. With no
/// ceiling, on an unsigned answer, another status or another body (an array,
/// a number, a string or `null` among them), there is no wait.
pub(super) fn named_wait(response: &Response, signed: bool, ceiling_ms: Option<u64>) -> NamedWait {
    let Some(ceiling_ms) = ceiling_ms else {
        return NamedWait::None;
    };
    if !signed || response.status != 503 {
        return NamedWait::None;
    }
    // A JSON object alone names a wait: serde reads a struct from an array
    // too, so a body that does not open an object is no wait.
    if response
        .body
        .iter()
        .find(|byte| !byte.is_ascii_whitespace())
        != Some(&b'{')
    {
        return NamedWait::None;
    }
    let Ok(busy) = json::from_slice::<Busy>(&response.body) else {
        return NamedWait::None;
    };
    if busy.retryable == Some(false) {
        return NamedWait::None;
    }
    let seconds = busy.retry_after_seconds;
    match seconds.checked_mul(1000) {
        Some(ms) if ms <= ceiling_ms.min(LONGEST_TIMER_MS) => NamedWait::Within(ms),
        _ => NamedWait::Above(seconds),
    }
}

/// The payment transaction's id: the one the wallet reported for the action,
/// else the subject an Atomic BEEF (`01010101`, then 32 bytes) names.
pub(super) fn payment_txid(reported: Option<Txid>, transaction: &[u8]) -> Option<Txid> {
    reported.or_else(|| crate::transaction::beef_tx::atomic_prefix_subject(transaction))
}

#[cfg(test)]
#[path = "payment_wait_1060_tests.rs"]
mod wait_1060_tests;
