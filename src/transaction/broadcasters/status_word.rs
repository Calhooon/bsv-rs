//! The status word of an ARC-style success body (#1065).
//!
//! The reference's `BroadcastResponse` carries `txStatus` and `arcStatus`
//! (`ts-stack@57c5f13` `packages/sdk/src/transaction/Broadcaster.ts:118-131`).
//! Its ARC success sets them from the body it has already judged
//! (`broadcasters/ARC.ts:118-125`, `arc.rs`'s verdict here), and its Teranode
//! success sets them from a 2xx body that is ARC-style JSON
//! (`broadcasters/Teranode.ts:100-121`): [`teranode_fields_of`] reads
//! the word, the number and the competing list by the reference's rule for
//! them. The bounds and the text rule are the reference's
//! (`broadcasters/BroadcasterValidation.ts:14-46`, `primitives/UTF8.ts:11-17`).
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use crate::util::json;
use serde_json::{Map, Value};

use crate::transaction::broadcasters::acknowledged::is_txid;

/// The reference's bound on a status word (`BroadcasterValidation.ts:14`).
pub(crate) const MAX_ARC_STATUS_BYTES: usize = 128;

/// The most own properties an ARC-style body may carry
/// (`MAX_ARC_RESPONSE_PROPERTIES`, `BroadcasterValidation.ts:16`, `:40`).
const MAX_ARC_RESPONSE_PROPERTIES: usize = 32;

/// The reference's bound on a competing list (`BroadcasterValidation.ts:17`).
const MAX_COMPETING_TXS: usize = 256;

/// The reference client's default bound on a response body
/// (`transaction/http/HttpClientResponseUtils.ts:3`): a longer Teranode body
/// is not read for the fields.
pub(crate) const MAX_STATUS_BODY_BYTES: usize = 8 * 1024 * 1024;

/// The largest safe integer of a JavaScript number, `2^53 - 1`.
const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;

/// [`MAX_SAFE_INTEGER`] as a double, which holds it exactly.
const MAX_SAFE_INTEGER_F64: f64 = 9_007_199_254_740_991.0;

/// The reference's `boundedText` (`BroadcasterValidation.ts:19-30`,
/// `primitives/UTF8.ts:11-17`): within the byte bound, no control character,
/// and non-empty unless allowed.
pub(crate) fn bounded_text(value: &str, max_bytes: usize, allow_empty: bool) -> bool {
    (allow_empty || !value.is_empty())
        && value.len() <= max_bytes
        && !value
            .chars()
            .any(|c| matches!(c as u32, 0x00..=0x1f | 0x7f..=0x9f))
}

/// A JSON number the reference's `Number.isSafeInteger` accepts, as an `i64`
/// (`200`, `200.0`, `2e2` and `-0` among them; `2^53` and a fraction not).
#[allow(
    clippy::cast_possible_truncation,
    reason = "range checked before this cast"
)]
pub(crate) fn safe_integer(value: &Value) -> Option<i64> {
    if let Some(n) = value.as_i64() {
        return (n.unsigned_abs() <= MAX_SAFE_INTEGER).then_some(n);
    }
    let n = value.as_f64()?;
    (n.fract() == 0.0 && n.abs() <= MAX_SAFE_INTEGER_F64).then_some(n as i64)
}

/// The reference's `snapshotCompetingTxs` (`BroadcasterValidation.ts:47-78`;
/// `ARC.ts:64-93` at the older `ts-stack@edf6e03`): a list of at most
/// [`MAX_COMPETING_TXS`] distinct transaction ids, normalized to lower case;
/// `None` for anything else.
pub(crate) fn snapshot_competing_txs(value: &Value) -> Option<Vec<String>> {
    let list = value.as_array()?;
    if list.len() > MAX_COMPETING_TXS {
        return None;
    }
    let mut result: Vec<String> = Vec::with_capacity(list.len());
    for entry in list {
        let candidate = entry.as_str()?;
        if !is_txid(candidate) {
            return None;
        }
        let normalized = candidate.to_ascii_lowercase();
        if result.contains(&normalized) {
            return None;
        }
        result.push(normalized);
    }
    Some(result)
}

/// The fields a Teranode success reads from its 2xx body.
pub(crate) type TeranodeStatusFields = (Option<String>, Option<i64>, Option<Vec<String>>);

/// The members of a Teranode 2xx body that is ARC-style JSON, read once for
/// both the fields and the rejection (`Teranode.ts:100-135`): a JSON object of
/// at most 32 members within [`MAX_STATUS_BODY_BYTES`]; `None` for any other
/// body (a bare `OK`, nothing, an array, a body past the bound).
pub(crate) fn teranode_status_members(body: &str) -> Option<Map<String, Value>> {
    if body.len() > MAX_STATUS_BODY_BYTES {
        return None;
    }
    match json::from_str::<Value>(body) {
        Ok(Value::Object(members)) if members.len() <= MAX_ARC_RESPONSE_PROPERTIES => Some(members),
        _ => None,
    }
}

/// The `tx_status`, `arc_status` and `competing_txs` of a Teranode 2xx whose
/// body's members are `members` ([`teranode_status_members`]), by the
/// reference's rule for the word and the number (`Teranode.ts:100-121`): a
/// `txStatus` that is a bounded word gives that word as written, its `status`
/// when that is a safe integer, and its `competingTxs` when that is a
/// well-formed list (a malformed one ignored, `Teranode.ts:122,133`); a word
/// out of bounds gives none of them.
pub(crate) fn teranode_fields_of(members: &Map<String, Value>) -> TeranodeStatusFields {
    match members.get("txStatus") {
        Some(Value::String(word)) if bounded_text(word, MAX_ARC_STATUS_BYTES, false) => (
            Some(word.clone()),
            members.get("status").and_then(safe_integer),
            members.get("competingTxs").and_then(snapshot_competing_txs),
        ),
        _ => (None, None, None),
    }
}

/// The fields of a Teranode 2xx whose body is `body`: none for a body that is
/// no ARC-style JSON, else [`teranode_fields_of`] its members.
#[cfg(test)]
pub(crate) fn teranode_status_fields(body: &str) -> TeranodeStatusFields {
    teranode_status_members(body)
        .as_ref()
        .map_or((None, None, None), teranode_fields_of)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fmt::Write as _;

    #[test]
    fn a_status_is_kept_as_the_reference_keeps_a_safe_integer() {
        let read = |text: &str| safe_integer(&crate::util::json::from_str::<Value>(text).unwrap());
        assert_eq!(read("200"), Some(200));
        assert_eq!(read("200.0"), Some(200));
        assert_eq!(read("2e2"), Some(200));
        assert_eq!(read("-7"), Some(-7));
        assert_eq!(read("-0"), Some(0));
        assert_eq!(read("9007199254740991"), Some(9_007_199_254_740_991));
        assert_eq!(read("-9007199254740991"), Some(-9_007_199_254_740_991));
        assert_eq!(read("9007199254740992"), None);
        assert_eq!(read("18446744073709551615"), None);
        assert_eq!(read("-9223372036854775808"), None);
        assert_eq!(read("200.5"), None);
        assert_eq!(read("\"200\""), None);
        assert_eq!(read("null"), None);
    }

    /// The double bound's edge (#1367): the largest safe integer written as a
    /// double is kept, as it was when the bound was `MAX_SAFE_INTEGER as f64`,
    /// and `2^53` written as a double is refused, at the reader and through a
    /// Teranode body's `status`.
    #[test]
    fn a_double_status_at_the_safe_integer_edge_is_kept_and_one_past_refused_1367() {
        let read = |text: &str| safe_integer(&crate::util::json::from_str::<Value>(text).unwrap());
        assert_eq!(read("9007199254740991.0"), Some(9_007_199_254_740_991));
        assert_eq!(read("-9007199254740991.0"), Some(-9_007_199_254_740_991));
        assert_eq!(read("9007199254740992.0"), None);
        assert_eq!(read("-9007199254740992.0"), None);
        assert_eq!(read("9.007199254740992e15"), None);
        let status =
            |n: &str| teranode_status_fields(&format!(r#"{{"txStatus":"MINED","status":{n}}}"#)).1;
        assert_eq!(status("9007199254740991.0"), Some(9_007_199_254_740_991));
        assert_eq!(status("9007199254740992.0"), None);
    }

    #[test]
    fn a_body_without_a_bounded_status_word_gives_neither_field() {
        for body in ["", "OK", "[]", "null", "\"SEEN_ON_NETWORK\"", "{}"] {
            assert_eq!(teranode_status_fields(body), (None, None, None), "{body:?}");
        }
        let many = (0..32).fold(String::new(), |mut out, i| {
            let _ = write!(out, ",\"m{i}\":0");
            out
        });
        let over = format!("{{\"txStatus\":\"MINED\"{many}}}");
        assert_eq!(teranode_status_fields(&over), (None, None, None));
        let at = format!(
            "{{\"txStatus\":\"MINED\"{}}}",
            &many[..many.rfind(',').unwrap()]
        );
        assert_eq!(teranode_status_fields(&at).0.as_deref(), Some("MINED"));
    }

    #[test]
    fn a_body_past_the_bound_gives_neither_field() {
        let word = r#"{"txStatus":"MINED","status":200,"pad":""#;
        let pad = "a".repeat(MAX_STATUS_BODY_BYTES - word.len() - 2);
        let at = format!("{word}{pad}\"}}");
        assert_eq!(at.len(), MAX_STATUS_BODY_BYTES);
        assert_eq!(teranode_status_fields(&at).0.as_deref(), Some("MINED"));
        let past = format!("{word}{pad}a\"}}");
        assert_eq!(teranode_status_fields(&past), (None, None, None));
    }
}
