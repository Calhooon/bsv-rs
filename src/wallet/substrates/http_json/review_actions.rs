//! A wallet's code-5 body read as the reference's `HTTPWalletJSON` reads it
//! (#339; `ts-stack@edf6e03` `packages/sdk/src/wallet/substrates/HTTPWalletJSON.ts:117-241`):
//! the envelope, the message, the call, the four action-result members
//! through `validateWalletResult`'s action checks
//! (`WalletResultValidation.ts:1242-1374`, under `returnTXIDOnly: true`),
//! then `reviewActionResults`, each refusal in the reference's words, the
//! five members carried by [`ReviewActionsRefusal`].
//!
//! #432 applies the shared result validator to these four members before the
//! error envelope is decoded, including transaction evidence and request binding.
//!
//! #1058: the same body answered to `internalizeAction`, which the
//! reference's wallet raises when its internalizeAction is held
//! (`wallet-toolbox/src/Wallet.ts:1543-1550`, `new WERR_REVIEW_ACTIONS(ndrs,
//! swrs, r.txid)`) and its client refuses (`HTTPWalletJSON.ts:209-212`), is
//! read here bound to the request: the txid the subject of the request's
//! `tx`, the send and review results for it alone, no `tx`, `noSendChange`
//! or `signableTransaction`. The request's `tx` is parsed only when such a
//! body arrives.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::result_values::projected_bytes;
use crate::primitives::SeededHashSet;
use crate::transaction::{Beef, BeefParseBudget};
use crate::wallet::{
    CreateActionArgs, InternalizeActionArgs, Outpoint, ReviewActionResult,
    ReviewActionResultStatus, ReviewActionsRefusal, SendWithResult, SendWithResultStatus,
    SignActionArgs, Txid,
};
use crate::Error;
use serde_json::{Map, Value};

/// `MAXIMUM_SEND_WITH_TRANSACTIONS` (`validationHelpers.ts:69`).
const MAXIMUM_SEND_WITH_TRANSACTIONS: usize = 1000;
/// `requireErrorString`'s default bound (`HTTPWalletJSON.ts:117`).
const MAX_ERROR_STRING_BYTES: usize = 4096;

/// The call and what binds its review outcomes. Transaction validation of
/// createAction and signAction uses the complete request captured by the
/// common result path.
pub(super) struct ReviewRequest<'a> {
    call: &'static str,
    binding: Binding<'a>,
}

enum Binding<'a> {
    /// createAction, signAction: the reference client's rule, the submitted txids.
    Action { send_with: Vec<Txid> },
    /// internalizeAction (#1058): the request's `tx`, parsed only when a
    /// code-5 body arrives.
    Internalize { tx: &'a [u8] },
}

impl<'a> ReviewRequest<'a> {
    pub(super) fn create_action(args: &CreateActionArgs) -> Self {
        Self {
            call: "createAction",
            binding: Binding::Action {
                send_with: args
                    .options
                    .as_ref()
                    .and_then(|o| o.send_with.clone())
                    .unwrap_or_default(),
            },
        }
    }

    pub(super) fn sign_action(args: &SignActionArgs) -> Self {
        Self {
            call: "signAction",
            binding: Binding::Action {
                send_with: args
                    .options
                    .as_ref()
                    .and_then(|o| o.send_with.clone())
                    .unwrap_or_default(),
            },
        }
    }

    /// internalizeAction (#1058): bound to the subject of the request's `tx`.
    pub(super) fn internalize_action(args: &'a InternalizeActionArgs) -> Self {
        Self {
            call: "internalizeAction",
            binding: Binding::Internalize { tx: &args.tx },
        }
    }
}

/// The reference's plain `Error` with its words.
fn refused(words: impl Into<String>) -> Error {
    Error::WalletError(words.into())
}

/// `invalid(call, field, expectation)` (`WalletResultValidation.ts:510-512`).
fn invalid(call: &str, field: &str, expectation: impl std::fmt::Display) -> Error {
    refused(format!(
        "Invalid {call} result {field}: expected {expectation}"
    ))
}

/// The body this reader answers: a 400's object with an own `isError`, a
/// code of 5 and `reviewActionResults` present. Any other (a refusal of the
/// class without results among them) is the class reading's (#137).
pub(super) fn is_review_body(status: u16, body: &Value) -> bool {
    let Some(data) = body.as_object() else {
        return false;
    };
    status == 400
        && data.contains_key("isError")
        && data.get("code").and_then(Value::as_f64) == Some(5.0)
        && data.contains_key("reviewActionResults")
}

/// `deserializeWalletError` (`HTTPWalletJSON.ts:199-241`) for code 5:
/// `call` the method answered, `request` its binding when it is
/// createAction, signAction or (#1058) internalizeAction.
pub(super) fn read(
    body: &Value,
    call: &str,
    request: Option<&ReviewRequest<'_>>,
    binding: &Value,
    budget: &BeefParseBudget,
) -> Error {
    match read_members(body, call, request, binding, budget) {
        Ok(refusal) => Error::WalletReviewActions(Box::new(refusal)),
        Err(error) => error,
    }
}

fn read_members(
    body: &Value,
    call: &str,
    request: Option<&ReviewRequest<'_>>,
    binding: &Value,
    budget: &BeefParseBudget,
) -> Result<ReviewActionsRefusal, Error> {
    let data = (body.as_object()).ok_or_else(|| refused("Invalid wallet error envelope"))?;
    if data.get("isError") != Some(&Value::Bool(true)) || !safe_integer(data.get("code")) {
        return Err(refused("Invalid wallet error envelope"));
    }
    if let Some(message) = data.get("message") {
        match message.as_str() {
            Some(m) if m.len() <= MAX_ERROR_STRING_BYTES => {}
            _ => return Err(refused("Invalid wallet error message")),
        }
    }
    let Some(request) = request else {
        return Err(refused(format!("Invalid {call} wallet error code")));
    };
    if !matches!(data.get("sendWithResults"), Some(Value::Array(_))) {
        return Err(refused("Invalid wallet error sendWithResults"));
    }
    let send_with = match &request.binding {
        Binding::Action { send_with } => send_with,
        Binding::Internalize { tx } => return internalize_members(data, tx, budget),
    };
    // The projection carries `tx`'s bytes as base64 text (#1457); the result
    // validator and the member reading both read them from that text through
    // `projected_bytes`.
    let tx = data.get("tx").and_then(projected_bytes);
    super::result_values::review(data, call, binding, tx.as_deref())?;
    let action = action_result(data, request)?;
    let mut allowed: SeededHashSet<String> = send_with.iter().map(Txid::to_string).collect();
    allowed.extend(action.txid.map(|t| t.to_string()));
    let results = review_action_results(data.get("reviewActionResults"), &allowed, budget)?;
    Ok(ReviewActionsRefusal::with_members(
        results,
        action.send_with_results,
        action.txid,
        action.tx,
        action.no_send_change,
    ))
}

/// internalizeAction's held answer (#1058): the reference wallet's
/// `WERR_REVIEW_ACTIONS(ndrs, swrs, r.txid)` (`Wallet.ts:1543-1550`), no
/// transaction and no change, the txid the subject of the request's `tx`
/// (its Atomic BEEF's), the send and review results for that txid alone.
fn internalize_members(
    data: &Map<String, Value>,
    tx: &[u8],
    budget: &BeefParseBudget,
) -> Result<ReviewActionsRefusal, Error> {
    // The reference's order and words (`ts-stack@9bb8cd06`
    // `validateInternalizeReview`, `HTTPWalletJSON.ts:271-317`, after its send
    // results are an array, `:332-334`): any of the three members refused in
    // one sentence, the txid, then each send result by its index.
    if ["tx", "noSendChange", "signableTransaction"]
        .iter()
        .any(|member| data.contains_key(*member))
    {
        return Err(refused("Invalid wallet error internalizeAction review"));
    }
    let wrong_txid = || refused("Invalid wallet error txid");
    // The request's `tx` is a counterparty transaction the caller passed to
    // internalize; its parse takes the configured budget and a decline is its
    // own answer, not a txid refusal (bsv-rs#1390).
    let subject = Beef::from_binary_with_parse_budget(tx, budget)
        .map_err(|e| if e.is_decline() { e } else { wrong_txid() })?
        .atomic_txid
        .ok_or_else(wrong_txid)?;
    let txid = data
        .get("txid")
        .and_then(txid_text)
        .ok_or_else(wrong_txid)?;
    if txid != subject {
        return Err(wrong_txid());
    }
    let sends = internalize_sends(data.get("sendWithResults"), subject)?;
    let allowed = SeededHashSet::from_iter([subject.to_string()]);
    let results = review_action_results(data.get("reviewActionResults"), &allowed, budget)?;
    Ok(ReviewActionsRefusal::with_members(
        results,
        sends,
        Some(txid),
        None,
        None,
    ))
}

/// `Number.isSafeInteger`.
fn safe_integer(value: Option<&Value>) -> bool {
    const MAX_SAFE: f64 = 9_007_199_254_740_991.0;
    value
        .and_then(Value::as_f64)
        .is_some_and(|n| n.fract() == 0.0 && n.abs() <= MAX_SAFE)
}

struct ActionMembers {
    txid: Option<Txid>,
    tx: Option<Vec<u8>>,
    no_send_change: Option<Vec<Outpoint>>,
    send_with_results: Vec<SendWithResult>,
}

/// `string(value, call, field)` then `hex(.., 32)` (`WalletResultValidation.ts:908-925`).
fn hex32(value: &Value, call: &str, field: &str) -> Result<Txid, Error> {
    let text = value
        .as_str()
        .ok_or_else(|| invalid(call, field, "a string"))?;
    if text.len() % 2 != 0 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(invalid(call, field, "an even-length hex string"));
    }
    if text.len() != 64 {
        return Err(invalid(call, field, "32 hexadecimal bytes"));
    }
    txid_of(text).ok_or_else(|| invalid(call, field, "32 hexadecimal bytes"))
}

/// A txid as the reference's `/^[0-9a-fA-F]{64}$/` reads it.
fn txid_text(value: &Value) -> Option<Txid> {
    value
        .as_str()
        .filter(|text| text.len() == 64 && text.bytes().all(|b| b.is_ascii_hexdigit()))
        .and_then(txid_of)
}

fn txid_of(text: &str) -> Option<Txid> {
    Txid::from_hex(text).ok()
}

/// `optionalArray` (`WalletResultValidation.ts:971-976`).
fn optional_array<'a>(
    value: Option<&'a Value>,
    call: &str,
    field: &str,
) -> Result<Option<&'a Vec<Value>>, Error> {
    let Some(value) = value else {
        return Ok(None);
    };
    let items = value
        .as_array()
        .ok_or_else(|| invalid(call, field, "an array"))?;
    if items.len() > 100_000 {
        return Err(invalid(call, field, "at most 100000 entries"));
    }
    Ok(Some(items))
}

/// `requireOutpoint` (`WalletResultValidation.ts:1430-1441`).
fn outpoint(value: &Value, call: &str, field: &str) -> Result<Outpoint, Error> {
    let text = value
        .as_str()
        .ok_or_else(|| invalid(call, field, "a string"))?;
    let canonical = || invalid(call, field, "a canonical transaction outpoint");
    let (txid, index) = text.split_once('.').ok_or_else(canonical)?;
    let digits = index.bytes().all(|b| b.is_ascii_digit());
    if txid.len() != 64
        || !txid.bytes().all(|b| b.is_ascii_hexdigit())
        || index.is_empty()
        || !digits
        || (index.len() > 1 && index.starts_with('0'))
    {
        return Err(canonical());
    }
    let vout = index.parse::<u32>().map_err(|_| canonical())?;
    Ok(Outpoint {
        txid: txid_of(txid).ok_or_else(canonical)?,
        vout,
    })
}

/// Decode the four members after the common result validator has checked
/// their structure, transaction framing, source values and request binding.
fn action_result(
    data: &Map<String, Value>,
    request: &ReviewRequest<'_>,
) -> Result<ActionMembers, Error> {
    let call = request.call;
    let txid = data
        .get("txid")
        .map(|v| hex32(v, call, "txid"))
        .transpose()?;
    let tx = data
        .get("tx")
        .map(|value| projected_bytes(value).ok_or_else(|| invalid(call, "tx", "an array of bytes")))
        .transpose()?;
    let no_send_change = match optional_array(data.get("noSendChange"), call, "noSendChange")? {
        None => None,
        Some(items) => Some(
            items
                .iter()
                .enumerate()
                .map(|(i, v)| outpoint(v, call, &format!("noSendChange[{i}]")))
                .collect::<Result<Vec<_>, _>>()?,
        ),
    };
    Ok(ActionMembers {
        txid,
        tx,
        no_send_change,
        send_with_results: send_with_results(data.get("sendWithResults"), call)?,
    })
}

/// `validateSendWithResults` (`WalletResultValidation.ts:1013-1031`).
fn send_with_results(value: Option<&Value>, call: &str) -> Result<Vec<SendWithResult>, Error> {
    let Some(items) = optional_array(value, call, "sendWithResults")? else {
        return Ok(Vec::new());
    };
    if items.len() > MAXIMUM_SEND_WITH_TRANSACTIONS + 1 {
        return Err(invalid(
            call,
            "sendWithResults",
            format!(
                "at most {} transaction results",
                MAXIMUM_SEND_WITH_TRANSACTIONS + 1
            ),
        ));
    }
    let mut results = Vec::with_capacity(items.len());
    for (i, item) in items.iter().enumerate() {
        let field = format!("sendWithResults[{i}]");
        let result = item
            .as_object()
            .ok_or_else(|| invalid(call, &field, "an object"))?;
        let txid = hex32(
            result.get("txid").unwrap_or(&Value::Null),
            call,
            &format!("{field}.txid"),
        )?;
        let status = send_status(result)
            .ok_or_else(|| invalid(call, &format!("{field}.status"), "a supported status"))?;
        results.push(SendWithResult { txid, status });
    }
    Ok(results)
}

/// A send result's status, one of the three a send reports.
fn send_status(result: &Map<String, Value>) -> Option<SendWithResultStatus> {
    match result.get("status").and_then(Value::as_str)? {
        "unproven" => Some(SendWithResultStatus::Unproven),
        "sending" => Some(SendWithResultStatus::Sending),
        "failed" => Some(SendWithResultStatus::Failed),
        _ => None,
    }
}

/// internalizeAction's send results (`HTTPWalletJSON.ts:292-315`): at most
/// the cap and one, each an object whose txid is the subject's, once, and
/// whose status a send's, each refused by its index.
fn internalize_sends(value: Option<&Value>, subject: Txid) -> Result<Vec<SendWithResult>, Error> {
    let items = match value {
        Some(Value::Array(items)) if items.len() <= MAXIMUM_SEND_WITH_TRANSACTIONS + 1 => items,
        _ => return Err(refused("Invalid wallet error sendWithResults")),
    };
    let mut sent = SeededHashSet::default();
    let mut results = Vec::with_capacity(items.len());
    for (i, item) in items.iter().enumerate() {
        let wrong =
            |field: &str| refused(format!("Invalid wallet error sendWithResults[{i}]{field}"));
        let result = item.as_object().ok_or_else(|| wrong(""))?;
        let txid = result
            .get("txid")
            .and_then(txid_text)
            .filter(|txid| *txid == subject && sent.insert(*txid))
            .ok_or_else(|| wrong(".txid"))?;
        let status = send_status(result).ok_or_else(|| wrong(".status"))?;
        results.push(SendWithResult { txid, status });
    }
    Ok(results)
}

/// `validateReviewActionResults` (`HTTPWalletJSON.ts:131-197`).
fn review_action_results(
    value: Option<&Value>,
    allowed: &SeededHashSet<String>,
    budget: &BeefParseBudget,
) -> Result<Vec<ReviewActionResult>, Error> {
    let whole = || refused("Invalid wallet error reviewActionResults");
    let items = value.and_then(Value::as_array).ok_or_else(whole)?;
    if items.len() > MAXIMUM_SEND_WITH_TRANSACTIONS + 1 {
        return Err(whole());
    }
    let mut reviewed = SeededHashSet::default();
    (items.iter().enumerate())
        .map(|(index, item)| review_action_result(index, item, allowed, &mut reviewed, budget))
        .collect()
}

/// `reviewActionResults[index]`'s refusal, `member` named after it.
fn at(index: usize, member: &str) -> Error {
    refused(format!(
        "Invalid wallet error reviewActionResults[{index}]{member}"
    ))
}

/// One result (`HTTPWalletJSON.ts:139-195`): an object, its txid one of the
/// action's and not repeated, its status, and for a double spend alone the
/// competing txids and their BEEF.
fn review_action_result(
    index: usize,
    item: &Value,
    allowed: &SeededHashSet<String>,
    reviewed: &mut SeededHashSet<String>,
    budget: &BeefParseBudget,
) -> Result<ReviewActionResult, Error> {
    let result = item.as_object().ok_or_else(|| at(index, ""))?;
    let txid = (result.get("txid").and_then(Value::as_str))
        .filter(|t| is_txid_hex(t))
        .ok_or_else(|| at(index, ".txid"))?
        .to_ascii_lowercase();
    if !allowed.contains(&txid) || !reviewed.insert(txid.clone()) {
        return Err(at(index, ".txid"));
    }
    let status = match result.get("status").and_then(Value::as_str) {
        Some("success") => ReviewActionResultStatus::Success,
        Some("doubleSpend") => ReviewActionResultStatus::DoubleSpend,
        Some("serviceError") => ReviewActionResultStatus::ServiceError,
        Some("invalidTx") => ReviewActionResultStatus::InvalidTx,
        _ => return Err(at(index, ".status")),
    };
    let (txs, beef) = (result.get("competingTxs"), result.get("competingBeef"));
    if status != ReviewActionResultStatus::DoubleSpend && (txs.is_some() || beef.is_some()) {
        return Err(at(index, ".competingTxs"));
    }
    let competing_txs = txs.map(|v| competing_txs(index, v, &txid)).transpose()?;
    let competing_beef = (beef)
        .map(|v| competing_beef(index, v, competing_txs.as_deref(), budget))
        .transpose()?;
    Ok(ReviewActionResult {
        // Always a transaction's id here: a result whose txid is the empty
        // text (the reference's answer made before construction, `None` in
        // the type since #843) is refused above, as at the pin.
        txid: Some(txid_of(&txid).ok_or_else(|| at(index, ".txid"))?),
        status,
        competing_txs: competing_txs.map(|t| t.iter().filter_map(|t| txid_of(t)).collect()),
        competing_beef,
    })
}

/// `competingTxs` (`HTTPWalletJSON.ts:160-178`): at most 1000 txids, each
/// 64 hex digits, lower-cased, neither the reviewed one nor repeated.
fn competing_txs(index: usize, value: &Value, reviewed: &str) -> Result<Vec<String>, Error> {
    let list = (value.as_array())
        .filter(|l| l.len() <= MAXIMUM_SEND_WITH_TRANSACTIONS)
        .ok_or_else(|| at(index, ".competingTxs"))?;
    let mut unique = SeededHashSet::default();
    let mut txids = Vec::with_capacity(list.len());
    for (j, competing) in list.iter().enumerate() {
        let normalized = (competing.as_str())
            .filter(|t| is_txid_hex(t))
            .ok_or_else(|| at(index, &format!(".competingTxs[{j}]")))?
            .to_ascii_lowercase();
        if normalized == reviewed || !unique.insert(normalized.clone()) {
            return Err(at(index, ".competingTxs"));
        }
        txids.push(normalized);
    }
    Ok(txids)
}

/// `competingBeef` (`HTTPWalletJSON.ts:179-194`): with one competing txid
/// at least, bytes, a BEEF read whole (`Beef.fromBinaryStrict`) holding
/// every competing txid.
fn competing_beef(
    index: usize,
    value: &Value,
    txids: Option<&[String]>,
    budget: &BeefParseBudget,
) -> Result<Vec<u8>, Error> {
    let refused = || at(index, ".competingBeef");
    let txids = txids.filter(|t| !t.is_empty()).ok_or_else(refused)?;
    let bytes = projected_bytes(value).ok_or_else(refused)?;
    // A parse-budget decline is local policy, its own answer: it surfaces as
    // the decline, not as a malformed `competingBeef` member (bsv-rs#1390).
    let beef = Beef::from_binary_with_parse_budget(&bytes, budget).map_err(|e| {
        if e.is_decline() {
            e
        } else {
            refused()
        }
    })?;
    // The BEEF's doors take a `Txid` (#843b); each text here is 64 hex digits.
    let held = |t: &String| t.parse().is_ok_and(|t| beef.find_txid(t).is_some());
    if !txids.iter().all(held) {
        return Err(refused());
    }
    Ok(bytes)
}

/// `/^[0-9a-fA-F]{64}$/`.
fn is_txid_hex(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| b.is_ascii_hexdigit())
}

#[cfg(test)]
#[path = "review_actions_705_tests.rs"]
mod survivors_705_tests;
