//! #1060: the paid client hands the caller its payment when it gives up, and
//! (when the caller sets `payment_wait_ceiling_ms`) waits the time a signed
//! 503 names in its body and presents the same `x-bsv-payment` header again,
//! inside the attempt limit and with one payment action in all. Every answer
//! is this suite's own: #423's harness signs it, on a wiremock host of its
//! own port.
#![cfg(all(feature = "auth", feature = "http", feature = "wallet"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test assertions.
#[path = "support/auth_fetch_423/mod.rs"]
mod support;
use bsv_rs::auth::transports::HttpRequest;
use bsv_rs::auth::{AuthFetchOptions, MessageType};
use bsv_rs::wallet::Txid;
use bsv_rs::{Error, UnresolvedPayment};
use std::time::{Duration, Instant};
use support::{options, Environment, Reply};

fn busy(seconds: u64) -> Vec<u8> {
    format!(
        r#"{{"status":"error","code":"ERR_PAYMENT_IN_PROGRESS","retryable":true,"retryAfterSeconds":{seconds}}}"#
    )
    .into_bytes()
}

/// A signed 503 whose body names `seconds`; the HTTP `Retry-After` beside it
/// names another time, which nothing reads.
fn signed_busy(seconds: u64, header_seconds: u64) -> Reply {
    Reply::Signed {
        status: 503,
        body: busy(seconds),
        retry_after: Some(header_seconds),
    }
}

/// Every `x-bsv-payment` header the client sent, in order, from the signed
/// request payloads.
fn payment_headers_sent(env: &Environment) -> Vec<String> {
    env.sent
        .lock()
        .unwrap()
        .iter()
        .filter(|m| m.message_type == MessageType::General)
        .filter_map(|m| {
            HttpRequest::from_payload(m.payload.as_ref().unwrap())
                .unwrap()
                .headers
                .into_iter()
                .find(|(name, _)| name == "x-bsv-payment")
                .map(|(_, value)| value)
        })
        .collect()
}

fn handed_back(result: bsv_rs::Result<bsv_rs::auth::Response>) -> UnresolvedPayment {
    match result {
        Err(Error::PaymentUnresolved(payment)) => *payment,
        other => panic!("expected the payment handed back, got {other:?}"),
    }
}

fn ceiling(env: &Environment, milliseconds: u64) -> AuthFetchOptions {
    options(&env.row).with_payment_wait_ceiling_ms(Some(milliseconds))
}

fn txid() -> Txid {
    Txid::from_hex(&"5a".repeat(32)).unwrap()
}

// (a) The attempts spent: the caller reads the txid and the header as sent,
// presents that header through `fetch`, and is answered with no new action.
#[tokio::test]
async fn spent_attempts_hand_back_the_payment_and_presenting_it_makes_no_new_action_1060() {
    let fault = Reply::Unsigned {
        status: 500,
        body: b"no".to_vec(),
        retry_after: None,
    };
    let env = Environment::scripted("payment", vec![fault.clone(), fault.clone(), fault]).await;
    *env.reported_txid.lock().unwrap() = Some(txid());
    let result = env.fetch().await;
    let error = result.as_ref().unwrap_err().clone();
    let payment = handed_back(result);

    let sent = payment_headers_sent(&env);
    assert_eq!(sent.len(), 3, "three presentations of one payment");
    assert!(sent.iter().all(|header| *header == payment.header));
    assert_eq!(payment.txid, Some(txid()));
    assert_eq!(env.actions.lock().unwrap().len(), 1);

    // The display text is the one this give-up always had; the size holds.
    let message = format!(
        "Paid request to {} failed after 3/3 attempts. Sent 7 satoshis to \
         02fe8d1eb1bcb3432b1db5833ff5f2226d9cb5e65cee430558c18ed3a3c86ce1af.",
        env.mock.uri()
    );
    assert_eq!(payment.message, message);
    assert_eq!(
        error.to_string(),
        format!("authentication error: {message}")
    );
    assert_eq!(std::mem::size_of::<Error>(), 56);
    let shown = format!("{error:?}");
    assert!(shown.contains("<redacted>"), "{shown}");
    let header: serde_json::Value = serde_json::from_str(&payment.header).unwrap();
    for secret in [
        payment.header.as_str(),
        header["transaction"].as_str().unwrap(),
        header["derivationSuffix"].as_str().unwrap(),
    ] {
        assert!(!shown.contains(secret), "{shown}");
    }

    // The caller presents the header it was handed.
    let mut again = options(&env.row);
    again
        .headers
        .insert("x-bsv-payment".into(), payment.header.clone());
    let response = env.client.fetch(&env.url(), again).await.unwrap();
    env.assert_response(&response);
    assert_eq!(
        env.actions.lock().unwrap().len(),
        1,
        "no new payment action"
    );
    assert_eq!(
        payment_headers_sent(&env).last(),
        Some(&payment.header),
        "the bytes handed back are the bytes presented"
    );
}

// (b) The option set, a signed 503 naming a wait inside the ceiling: waited,
// the same header presented, one payment action.
#[tokio::test]
async fn a_signed_503_naming_a_wait_inside_the_ceiling_is_waited_for_1060() {
    let env = Environment::scripted("payment", vec![signed_busy(1, 600)]).await;
    let start = Instant::now();
    let response = env
        .client
        .fetch(&env.url(), ceiling(&env, 5_000))
        .await
        .unwrap();
    let elapsed = start.elapsed();
    env.assert_response(&response);
    assert!(elapsed >= Duration::from_secs(1), "{elapsed:?}");
    assert!(elapsed < Duration::from_secs(60), "{elapsed:?}");
    let sent = payment_headers_sent(&env);
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[0], sent[1], "the identical header after the wait");
    assert_eq!(env.actions.lock().unwrap().len(), 1);
}

// The wait is inside the attempt limit: a host that always names one is
// presented the payment `payment_retry_attempts` times and no more, each
// presentation a signed answer and no fault.
#[tokio::test]
async fn waits_end_at_the_attempt_limit_with_the_payment_handed_back_1060() {
    let env = Environment::scripted("payment", vec![signed_busy(1, 600); 5]).await;
    let request = ceiling(&env, 5_000).with_payment_retry_attempts(Some(2));
    let start = Instant::now();
    let payment = handed_back(env.client.fetch(&env.url(), request).await);
    assert!(start.elapsed() >= Duration::from_secs(1), "one wait");
    let sent = payment_headers_sent(&env);
    assert_eq!(sent, [payment.header.clone(), payment.header.clone()]);
    assert!(
        payment.message.contains("failed after 2/2 attempts."),
        "{}",
        payment.message
    );
    assert_eq!(env.actions.lock().unwrap().len(), 1);
    assert_eq!(env.mock.received_requests().await.unwrap().len(), 4);
}

// (c) A signed wait above the ceiling: give up through the arm, unwaited.
#[tokio::test]
async fn a_signed_wait_above_the_ceiling_hands_back_the_payment_1060() {
    let env = Environment::scripted("payment", vec![signed_busy(600, 1)]).await;
    *env.reported_txid.lock().unwrap() = Some(txid());
    let start = Instant::now();
    let payment = handed_back(env.client.fetch(&env.url(), ceiling(&env, 5_000)).await);
    assert!(start.elapsed() < Duration::from_secs(60));
    let sent = payment_headers_sent(&env);
    assert_eq!(sent.len(), 1, "presented once");
    assert_eq!(sent[0], payment.header);
    assert_eq!(payment.txid, Some(txid()));
    assert_eq!(
        payment.message,
        format!(
            "Paid request to {} was asked to wait 600 seconds, above the 5000 milliseconds \
             accepted, after 1/3 attempts. Sent 7 satoshis to \
             02fe8d1eb1bcb3432b1db5833ff5f2226d9cb5e65cee430558c18ed3a3c86ce1af.",
            env.mock.uri()
        )
    );
    assert_eq!(env.actions.lock().unwrap().len(), 1);
}

// (d) The option unset: the signed 503 is the caller's answer, as before.
#[tokio::test]
async fn without_the_option_a_signed_503_is_returned_1060() {
    let env = Environment::scripted("payment", vec![signed_busy(1, 1)]).await;
    let start = Instant::now();
    let response = env.fetch().await.unwrap();
    assert!(start.elapsed() < Duration::from_secs(1), "not waited for");
    assert_eq!(response.status, 503);
    assert_eq!(response.body, busy(1));
    assert_eq!(payment_headers_sent(&env).len(), 1);
    assert_eq!(env.actions.lock().unwrap().len(), 1);
}

// (e) An unsigned 503 with a wait in its header and its body: not waited for.
// It is a fault of the way, retried on the client's own short backoff, and
// the payment is handed back when the attempts are spent.
#[tokio::test]
async fn an_unsigned_503_naming_a_wait_is_not_waited_for_1060() {
    let unsigned = Reply::Unsigned {
        status: 503,
        body: busy(20),
        retry_after: Some(20),
    };
    let env = Environment::scripted("payment", vec![unsigned; 3]).await;
    let start = Instant::now();
    let payment = handed_back(env.client.fetch(&env.url(), ceiling(&env, 600_000)).await);
    let elapsed = start.elapsed();
    assert!(elapsed < Duration::from_secs(20), "{elapsed:?}");
    let sent = payment_headers_sent(&env);
    assert_eq!(sent.len(), 3);
    assert!(sent.iter().all(|header| *header == payment.header));
    assert!(
        payment.message.contains("failed after 3/3 attempts."),
        "{}",
        payment.message
    );
    assert_eq!(env.actions.lock().unwrap().len(), 1);
}

// Changed requirements stop the request with the payment in hand, the words
// unchanged.
#[tokio::test]
async fn changed_requirements_hand_back_the_payment_1060() {
    let env = Environment::new("payment_requirements_changed").await;
    let result = env.fetch().await;
    assert_eq!(
        result.as_ref().unwrap_err().to_string(),
        "authentication error: The server changed payment requirements after a payment was \
         prepared. Reconcile the existing payment before authorizing another."
    );
    let payment = handed_back(result);
    assert_eq!(payment_headers_sent(&env), [payment.header]);
    assert_eq!(env.actions.lock().unwrap().len(), 1);
}
