#![no_main]
//! A broadcaster's reading of a service's answer: ARC's verdict on a 2xx
//! body, Teranode's success and WhatsOnChain's verdict, the fee policy's
//! reading of a policy body (`LivePolicy::refresh`), and the two chain
//! trackers' reading of their service's answer to each question (#1328), on
//! arbitrary bytes (#1065, #1322). The answer comes from a loopback listener
//! in this process (hermetic: no route leaves the host), so each door's whole
//! decoding runs as it runs against its service, through `reqwest`. The eight
//! doors are built once for the process, so a connection is kept alive and
//! reused from one input to the next (a 204 is answered `Connection: close`:
//! the client reads no body there, and the bytes after the head would be read
//! as the next answer's).
//!
//! The input: byte 0's low three bits pick the door (0 ARC, 1 Teranode,
//! 2 WhatsOnChain, 3 the fee policy; 4 and 5 WhatsOnChain's tracker, 6 and 7
//! the headers service's, the root question and then the height question of
//! each), byte 1 the status (a tracker's door from a table of its own); the
//! rest is the body. The assertions: each call
//! returns; a success's `tx_status` is a status word the reference's
//! `boundedText` admits (1 to 128 bytes, no control character), ARC's
//! `message` that word and the body's `extraInfo` trimmed (#1161), where
//! the body is JSON to the target's own reader too (the typed reader passes
//! over an unread member's bytes that are not UTF-8 or its number past the
//! double range, which a `serde_json::Value` refuses); an `arc_status` is a
//! safe integer and comes only with
//! a `tx_status`; Teranode's `message` is the body as answered (none at a 204),
//! and its `competing_txs` comes only with a `tx_status`, each a lower-case
//! transaction id; a Teranode success never carries a rejection word (#1161:
//! the ARC failure set or an orphan, after ECMAScript's trim and upper-casing),
//! and a Teranode 2xx failure that is no transport fault is a mismatch, a body
//! the client could not read, or a rejection whose `code` is its word and whose
//! `more` carries that word. WhatsOnChain: a 2xx whose body is read is a
//! success exactly when the body, trimmed and out of its quotes, is empty or
//! the submitted id in either case (the target's own reading of the bytes),
//! and names no status word, number or competing list; a 204 is a success;
//! any other failure that is no transport fault carries the status as its
//! `code` and the body as its `description`. The fee policy: an error is a
//! `FeeModelError` or a transport fault and leaves the cached rate as it was;
//! a rate is at most 1,000,000,000, is the cached rate after the call, comes
//! only from a 2xx whose body is read, and where that body is an object whose
//! mining fee (its own, else its `policy`'s) is an object, is that fee's
//! `satoshis` (1 when absent) times 1000 over its `bytes` (1 when absent),
//! rounded up (the least whole rate that pays the ratio, `Rate::whole`),
//! by the target's own arithmetic. A tracker: a `404` is
//! `BlockNotFound` of the height asked on the root question and
//! `InvalidResponse("HTTP 404 Not Found")` on the height question; any other
//! status that is no success is `InvalidResponse` or a transport fault, both
//! `HTTP <status>`; a 2xx body past the trackers' cap is refused in the cap's
//! words; an answer comes only from a 2xx whose body is read, and where that
//! body is JSON to the target's own reader too, a root's verdict is the
//! service's root (WhatsOnChain's `merkleroot`; the headers service's
//! `merkleroot`, else its `merkleRoot`) against the root asked, case aside,
//! and a height the service's (WhatsOnChain's `blocks`; the headers service's
//! `height`, else `blockHeight`, else `blocks`).
use bsv_rs::script::{LockingScript, UnlockingScript};
#[allow(deprecated)] // ARC's wire: the deprecated broadcaster's own reading (#350)
use bsv_rs::transaction::ArcBroadcaster;
use bsv_rs::transaction::{
    BlockHeadersServiceConfig, BlockHeadersServiceTracker, BroadcastResponse, Broadcaster,
    ChainTracker, ChainTrackerError, LivePolicy, LivePolicyConfig, TeranodeBroadcaster,
    Transaction, TransactionInput, TransactionOutput, WhatsOnChainBroadcaster, WhatsOnChainTracker,
    WocBroadcastNetwork, WocNetwork,
};
use libfuzzer_sys::fuzz_target;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Mutex, OnceLock};
use std::thread;
use std::time::Duration;

const STATUSES: [u16; 6] = [200, 200, 201, 202, 204, 400];

/// A tracker's door's statuses: a `404` reads as a missing block on the root
/// question alone, a `503` is a transport fault, a `400` is not.
const TRACKER_STATUSES: [u16; 6] = [200, 200, 404, 204, 400, 503];

/// The trackers' cap on a body, small, so a body past it is reached.
const TRACKER_CAP: usize = 256;

/// The height each tracker is asked about.
const HEIGHT: u32 = 800_000;

/// The words the reference's Teranode reads as a rejection on a 2xx
/// (`BroadcasterValidation.ts:7-13`, `Teranode.ts:123-131` at `ts-stack@57c5f13`).
const FAILURE_SET: [&str; 5] = [
    "DOUBLE_SPEND_ATTEMPTED",
    "REJECTED",
    "INVALID",
    "MALFORMED",
    "MINED_IN_STALE_BLOCK",
];

/// ECMAScript's `trim`: U+FEFF trimmed, U+0085 kept.
fn js_trim(text: &str) -> &str {
    text.trim_matches(|c: char| (c.is_whitespace() && c != '\u{85}') || c == '\u{feff}')
}

/// Whether a status word names a rejection: ECMAScript's `trim`, upper-cased,
/// in the set or naming an orphan.
fn names_a_rejection(word: &str) -> bool {
    let upper = js_trim(word).to_uppercase();
    FAILURE_SET.contains(&upper.as_str()) || upper.contains("ORPHAN")
}

/// The response the listener writes next, whole (status line to body).
static ANSWER: Mutex<Vec<u8>> = Mutex::new(Vec::new());

/// The runtime and the four doors, built once: each door keeps its client,
/// so its connection to the listener is reused across inputs.
struct Harness {
    runtime: tokio::runtime::Runtime,
    #[allow(deprecated)] // ARC's wire (#350)
    arc: ArcBroadcaster,
    teranode: TeranodeBroadcaster,
    whatsonchain: WhatsOnChainBroadcaster,
    policy: LivePolicy,
    woc_tracker: WhatsOnChainTracker,
    headers_tracker: BlockHeadersServiceTracker,
}

fn serve(stream: TcpStream) {
    let mut reader = BufReader::new(stream.try_clone().expect("a clone of the stream"));
    let mut writer = stream;
    loop {
        let mut length = 0usize;
        let mut line = String::new();
        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) | Err(_) => return,
                Ok(_) => {}
            }
            if line == "\r\n" {
                break;
            }
            let lower = line.to_ascii_lowercase();
            if let Some(value) = lower.strip_prefix("content-length:") {
                length = value.trim().parse().unwrap_or(0);
            }
        }
        let mut body = vec![0u8; length];
        if reader.read_exact(&mut body).is_err() {
            return;
        }
        let answer = ANSWER.lock().expect("the answer's lock").clone();
        if writer.write_all(&answer).is_err() {
            return;
        }
    }
}

/// A transaction with its source linked, so each broadcaster's door can write it.
fn transaction() -> Transaction {
    let source_script =
        LockingScript::from_hex("76a914000000000000000000000000000000000000000088ac")
            .expect("a P2PKH script");
    let mut source = Transaction::new();
    source
        .add_output(TransactionOutput::new(1_000, source_script.clone()))
        .expect("an output");
    let mut input = TransactionInput::with_source_transaction(source, 0);
    input.unlocking_script = Some(UnlockingScript::from_hex("51").expect("OP_1"));
    let mut tx = Transaction::new();
    tx.add_input(input).expect("an input");
    tx.add_output(TransactionOutput::new(900, source_script))
        .expect("an output");
    tx
}

fn harness() -> &'static Harness {
    static HARNESS: OnceLock<Harness> = OnceLock::new();
    HARNESS.get_or_init(|| {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a loopback port");
        let port = listener.local_addr().expect("the port").port();
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                thread::spawn(move || serve(stream));
            }
        });
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime");
        let url = format!("http://127.0.0.1:{port}");
        #[allow(deprecated)] // ARC's wire (#350)
        let arc = ArcBroadcaster::new(&url, None).expect("a bounded URL");
        // The cached rate never expires, so no read of the cache below depends on the clock.
        let policy = LivePolicy::with_config(
            LivePolicyConfig::default()
                .with_policy_url(format!("{url}/v1/policy"))
                .with_cache_ttl(Duration::MAX),
        )
        .expect("an http URL");
        Harness {
            runtime,
            arc,
            teranode: TeranodeBroadcaster::new(&url, None).expect("a bounded URL"),
            whatsonchain: WhatsOnChainBroadcaster::with_base_url(
                &url,
                WocBroadcastNetwork::Mainnet,
                None,
            ),
            policy,
            woc_tracker: WhatsOnChainTracker::with_base_url(&url, WocNetwork::Mainnet)
                .with_max_response_bytes(TRACKER_CAP)
                .expect("a cap the setter takes"),
            // A token, so the question carries the bearer header as it does
            // against a service that asks for one.
            headers_tracker: BlockHeadersServiceTracker::with_config(
                BlockHeadersServiceConfig::default()
                    .with_base_url(url)
                    .with_auth_token(Some("fuzz-token".to_string())),
            )
            .expect("a bounded URL")
            .with_max_response_bytes(TRACKER_CAP)
            .expect("a cap the setter takes"),
        }
    })
}

/// The reference's `boundedText(value, 128, false)`.
fn bounded_word(word: &str) -> bool {
    !word.is_empty()
        && word.len() <= 128
        && !word
            .chars()
            .any(|c| matches!(c as u32, 0x00..=0x1f | 0x7f..=0x9f))
}

fn check_fields(response: &BroadcastResponse) {
    match &response.tx_status {
        Some(word) => assert!(bounded_word(word), "an unbounded status word {word:?}"),
        None => assert_eq!(response.arc_status, None, "a number without a word"),
    }
    if let Some(status) = response.arc_status {
        assert!(status.unsigned_abs() < 1 << 53, "an unsafe status {status}");
    }
}

/// WhatsOnChain's door: the verdict on the answer against the target's own
/// reading of the body's bytes.
async fn whatsonchain_door(harness: &Harness, tx: &Transaction, status: u16, body: &[u8]) {
    let text = String::from_utf8_lossy(body);
    let answered = harness.whatsonchain.broadcast(tx).await;
    match answered {
        Ok(response) => {
            assert!((200..300).contains(&status), "a success at {status}");
            assert_eq!(response.txid, tx.txid());
            assert_eq!(response.message, "Transaction broadcast successfully");
            assert_eq!(response.tx_status, None);
            assert_eq!(response.arc_status, None);
            assert_eq!(response.competing_txs, None);
            // A 204 carries no body (RFC 9110 15.3.5): the client reads none.
            if status != 204 {
                assert!(
                    names_the_submitted_id_or_none(&text, tx),
                    "a success over a body naming another id {text:?}"
                );
            }
        }
        Err(failure) => {
            assert!(failure.txid.is_none_or(|id| id == tx.txid()));
            if failure.transport_fault().is_some() || failure.code == "PARSE_ERROR" {
                return;
            }
            if (200..300).contains(&status) {
                assert_eq!(failure.code, "ERR_TXID_MISMATCH");
                assert!(
                    status != 204 && !names_the_submitted_id_or_none(&text, tx),
                    "a mismatch over a body naming the submitted id or none {text:?}"
                );
            } else {
                assert_eq!(failure.code, status.to_string());
                assert_eq!(failure.description, text);
            }
        }
    }
}

/// Whether a WhatsOnChain 2xx body acknowledges the submitted transaction:
/// trimmed and out of its quotes it is empty, or the id in either case.
fn names_the_submitted_id_or_none(text: &str, tx: &Transaction) -> bool {
    let named = text.trim().trim_matches('"');
    named.is_empty() || named.eq_ignore_ascii_case(&tx.txid().to_string())
}

/// A member of a mining fee as the policy reader takes it: absent or `null`
/// is 1.
fn fee_member(fee: &serde_json::Value, name: &str) -> u128 {
    match fee.get(name) {
        None | Some(serde_json::Value::Null) => 1,
        Some(number) => u128::from(number.as_u64().expect("a u64 the reader took")),
    }
}

/// The fee policy's door: `refresh` on the answer, against the cache and the
/// target's own arithmetic on the body.
async fn policy_door(harness: &Harness, status: u16, body: &[u8]) {
    let before = harness.policy.cached_rate();
    let rate = match harness.policy.refresh().await {
        Ok(rate) => rate,
        Err(error) => {
            assert!(
                matches!(
                    error,
                    bsv_rs::Error::FeeModelError(_) | bsv_rs::Error::TransportFault { .. }
                ),
                "another class of error {error:?}"
            );
            assert_eq!(
                harness.policy.cached_rate(),
                before,
                "a refusal moved the cache"
            );
            return;
        }
    };
    assert!(
        (200..300).contains(&status) && status != 204,
        "a rate at {status}"
    );
    assert!(rate <= 1_000_000_000, "a rate past the ceiling {rate}");
    assert_eq!(harness.policy.cached_rate(), Some(rate));
    // A body the reader takes may still be no `Value` (bytes that are not
    // UTF-8, or a number past the double range, under a member the reader
    // does not read): no claim there.
    let Ok(policy) = serde_json::from_slice::<serde_json::Value>(body) else {
        return;
    };
    let own = policy.get("miningFee").filter(|fee| !fee.is_null());
    let nested = policy.get("policy").filter(|inner| inner.is_object());
    let fee = match (policy.is_object(), own, nested) {
        (true, Some(fee), _) => fee,
        (true, None, Some(inner)) => match inner.get("miningFee") {
            Some(fee) => fee,
            None => panic!("a rate from a policy with no mining fee"),
        },
        _ => return,
    };
    if fee.is_object() {
        let (satoshis, bytes) = (fee_member(fee, "satoshis"), fee_member(fee, "bytes"));
        assert!(
            (1..=1_000_000_000).contains(&bytes),
            "a rate over {bytes} bytes"
        );
        // The least whole rate that pays the ratio (`Rate::whole`, #1629):
        // computed in a `u128`, a quotient past a `u64` read as `u64::MAX`.
        let whole = u64::try_from((satoshis * 1000).div_ceil(bytes)).unwrap_or(u64::MAX);
        assert_eq!(rate, whole);
    }
}

/// The member of `names`, read in their order, that the body holds and that
/// is not `null`: the one a tracker reads.
fn held_member<'a>(value: &'a serde_json::Value, names: &[&str]) -> Option<&'a serde_json::Value> {
    names
        .iter()
        .find_map(|name| value.get(*name).filter(|member| !member.is_null()))
}

/// A tracker's refusal of an answer that is no success, read before its body.
fn check_status_refusal(error: &ChainTrackerError, status: u16) {
    let words = format!(
        "HTTP {}",
        reqwest::StatusCode::from_u16(status).expect("a status of the table")
    );
    match error {
        ChainTrackerError::InvalidResponse(detail) => assert_eq!(detail, &words),
        ChainTrackerError::TransportFault {
            status: Some(at),
            detail,
            ..
        } => {
            assert_eq!(*at, status);
            assert_eq!(detail, &words);
        }
        other => panic!("another refusal of a {status} {other:?}"),
    }
}

/// A tracker's refusal of a 2xx: the body past the cap, the body not its
/// answer, or a fault of the way while the body was read.
fn check_success_refusal(error: &ChainTrackerError, status: u16, body: &[u8]) {
    if status != 204 && body.len() > TRACKER_CAP {
        assert_eq!(
            error,
            &ChainTrackerError::InvalidResponse(format!(
                "Response body exceeds the {TRACKER_CAP}-byte response limit"
            ))
        );
        return;
    }
    assert!(
        matches!(
            error,
            ChainTrackerError::InvalidResponse(_) | ChainTrackerError::TransportFault { .. }
        ),
        "another refusal of a 2xx {error:?}"
    );
}

/// An answer comes only from a 2xx whose body is read and within the cap.
fn check_answered(status: u16, body: &[u8]) {
    assert!(
        (200..300).contains(&status) && status != 204,
        "an answer at {status}"
    );
    assert!(body.len() <= TRACKER_CAP, "an answer past the cap");
}

/// A tracker's door: the root question (`root`) or the height question, at
/// WhatsOnChain (`woc`) or the headers service, against the target's own
/// reading of the body.
async fn tracker_door(
    harness: &Harness,
    woc: bool,
    root: bool,
    asked: &str,
    status: u16,
    body: &[u8],
) {
    let tracker: &dyn ChainTracker = if woc {
        &harness.woc_tracker
    } else {
        &harness.headers_tracker
    };
    // A body the reader takes may still be no `Value` (bytes that are not
    // UTF-8 under a member the reader does not read): no claim there.
    let value = serde_json::from_slice::<serde_json::Value>(body).ok();
    if root {
        match tracker.is_valid_root_for_height(asked, HEIGHT).await {
            Ok(valid) => {
                check_answered(status, body);
                let names: &[&str] = if woc {
                    &["merkleroot"]
                } else {
                    &["merkleroot", "merkleRoot"]
                };
                if let Some(value) = value {
                    let held = held_member(&value, names)
                        .and_then(|member| member.as_str())
                        .expect("a verdict from a body with no root");
                    assert_eq!(valid, held.to_lowercase() == asked.to_lowercase());
                }
            }
            Err(error) if status == 404 => {
                assert_eq!(error, ChainTrackerError::BlockNotFound(HEIGHT));
            }
            Err(error) if (200..300).contains(&status) => {
                check_success_refusal(&error, status, body);
            }
            Err(error) => check_status_refusal(&error, status),
        }
    } else {
        match tracker.current_height().await {
            Ok(height) => {
                check_answered(status, body);
                let names: &[&str] = if woc {
                    &["blocks"]
                } else {
                    &["height", "blockHeight", "blocks"]
                };
                if let Some(value) = value {
                    let held = held_member(&value, names)
                        .and_then(|member| member.as_u64())
                        .expect("a height from a body with none");
                    assert_eq!(u64::from(height), held);
                }
            }
            Err(error) if (200..300).contains(&status) => {
                check_success_refusal(&error, status, body);
            }
            Err(error) => check_status_refusal(&error, status),
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let [door, status, body @ ..] = data else {
        return;
    };
    let door = door & 7;
    let status = if door < 4 {
        STATUSES[*status as usize % STATUSES.len()]
    } else {
        TRACKER_STATUSES[*status as usize % TRACKER_STATUSES.len()]
    };
    // A 204's body is never read by a client: the connection is not kept, so
    // the bytes after the head are no part of the next answer.
    let close = if status == 204 {
        "Connection: close\r\n"
    } else {
        ""
    };
    let mut answer = format!(
        "HTTP/1.1 {status} Fuzz\r\nContent-Type: application/json\r\n{close}Content-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    answer.extend_from_slice(body);
    *ANSWER.lock().expect("the answer's lock") = answer;

    let harness = harness();
    // One transaction per input.
    let tx = transaction();
    harness.runtime.block_on(async {
        if door >= 4 {
            // The root asked: the submitted transaction's id, the root of a
            // block that holds it alone.
            let asked = tx.txid().to_string();
            tracker_door(harness, door < 6, door % 2 == 0, &asked, status, body).await;
        } else if door == 2 {
            whatsonchain_door(harness, &tx, status, body).await;
        } else if door == 3 {
            policy_door(harness, status, body).await;
        } else if door == 0 {
            let answered = harness.arc.broadcast(&tx).await;
            // The id an answer carries is the submitted transaction's (#843):
            // whatever the service wrote, never another id, never a zero one.
            if let Err(failure) = &answered {
                assert!(failure.txid.is_none_or(|id| id == tx.txid()));
                // ARC.ts:130-139 (`failedArcResponse`): a non-2xx that is not a
                // transport fault answers the HTTP status as its code.
                if !(200..300).contains(&status) && failure.transport_fault().is_none() {
                    assert_eq!(
                        failure.code,
                        status.to_string(),
                        "a non-2xx ARC code is its status"
                    );
                }
            }
            if let Ok(response) = answered {
                assert_eq!(response.txid, tx.txid());
                check_fields(&response);
                // `ARC.ts:121`: `${txStatus} ${extraInfo ?? ''}` trimmed (#1161).
                let word = response
                    .tx_status
                    .as_deref()
                    .expect("ARC's success has a word");
                // A body the reader takes may still be no `Value` (bytes that
                // are not UTF-8, or a number past the double range, under a
                // member the reader does not read): no claim on the message there.
                if let Ok(value) = serde_json::from_slice::<serde_json::Value>(body) {
                    let extra = value
                        .get("extraInfo")
                        .and_then(|e| e.as_str())
                        .unwrap_or_default();
                    assert_eq!(response.message, js_trim(&format!("{word} {extra}")));
                }
            }
        } else {
            let response = match harness.teranode.broadcast(&tx).await {
                Ok(response) => response,
                Err(failure) => {
                    assert!(failure.txid.is_none_or(|id| id == tx.txid()));
                    if (200..300).contains(&status) && failure.transport_fault().is_none() {
                        let word = failure
                            .more
                            .as_ref()
                            .and_then(|more| more.get("txStatus"))
                            .and_then(|word| word.as_str());
                        assert!(
                            matches!(failure.code.as_str(), "ERR_TXID_MISMATCH" | "PARSE_ERROR")
                                || (word == Some(failure.code.as_str())
                                    && names_a_rejection(&failure.code)),
                            "a 2xx failure naming no rejection {:?}",
                            failure.code
                        );
                    }
                    return;
                }
            };
            assert_eq!(response.txid, tx.txid());
            check_fields(&response);
            if let Some(word) = &response.tx_status {
                assert!(
                    !names_a_rejection(word),
                    "a rejection answered as a success {word:?}"
                );
            }
            if let Some(list) = &response.competing_txs {
                assert!(response.tx_status.is_some(), "a list without a word");
                assert!(list.iter().all(|id| id.len() == 64
                    && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))));
            }
            // A 204 carries no body (RFC 9110 15.3.5): the client reads none.
            // The message is the body as answered: the reader keeps every byte
            // of it, and "Success" stands only for an empty body.
            if let (false, Ok(text)) = (status == 204, std::str::from_utf8(body)) {
                let expected = if text.is_empty() { "Success" } else { text };
                assert_eq!(response.message, expected);
            }
        }
    });
});
