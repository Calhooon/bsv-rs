//! #1496: every answer that followed a payment this client made carries it
//! in `Response::payment`, success or not, on the default path and on the
//! opt-in payment transport: the transaction id the wallet reported and the
//! `x-bsv-payment` text exactly as the door received it, read back from the
//! signed request (the header) or by the door's multipart reader
//! (`parse_multipart_payment`). The caller presents that text again in its
//! own `x-bsv-payment` header and is served, with one wallet action in all.
//! An unpaid answer, and an answer to a payment the caller presented itself,
//! carry none. Every answer is this suite's own: #423's harness signs it, on
//! a wiremock host of its own port.
#![cfg(all(feature = "auth", feature = "http", feature = "wallet"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test assertions.
#[path = "support/auth_fetch_423/mod.rs"]
mod support;
use bsv_rs::auth::transports::HttpRequest;
use bsv_rs::auth::{
    parse_multipart_payment, AuthFetchOptions, MessageType, PaymentTransportLimits,
    PresentedPayment, Response,
};
use bsv_rs::transaction::{Beef, Transaction};
use bsv_rs::wallet::Txid;
use support::{default_txid, options, Environment, Reply};

fn txid() -> Txid {
    Txid::from_hex(&"5a".repeat(32)).unwrap()
}

fn signed(status: u16) -> Reply {
    Reply::Signed {
        status,
        body: format!("answer {status}").into_bytes(),
        retry_after: None,
    }
}

/// The request of every general message after the first (the paid
/// presentations and what follows them), read back as the door reads it.
fn paid_requests(env: &Environment) -> Vec<HttpRequest> {
    env.sent
        .lock()
        .unwrap()
        .iter()
        .filter(|m| m.message_type == MessageType::General)
        .skip(1)
        .map(|m| HttpRequest::from_payload(m.payload.as_ref().unwrap()).unwrap())
        .collect()
}

fn header<'a>(request: &'a HttpRequest, name: &str) -> Option<&'a str> {
    request
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

/// The `x-bsv-payment` text the door received in a request: its header, or
/// the part its multipart reader reads.
fn received(request: &HttpRequest) -> String {
    if let Some(text) = header(request, "x-bsv-payment") {
        return text.to_owned();
    }
    let content_type = header(request, "content-type").expect("a multipart request");
    parse_multipart_payment(&request.body, content_type, 7 << 20, 4 << 20)
        .unwrap()
        .expect("the payment part")
        .payment_json()
        .to_owned()
}

fn paid(response: &Response) -> &PresentedPayment {
    response
        .payment
        .as_ref()
        .unwrap_or_else(|| panic!("an answer after a payment without it: {response:?}"))
}

/// The caller presents `text`, the bytes the payment's first presentation
/// carried, in its own `x-bsv-payment` header on the same request: served, the door receiving those bytes, no new action, and the
/// answer carrying no payment, since the client made none.
async fn present_again(env: &Environment, text: &str) {
    // The harness's door serves any text, so the text is first held to the
    // bytes the payment's own presentation carried.
    assert_eq!(
        paid_requests(env).first().map(received).as_deref(),
        Some(text),
        "the text is the payment's presentation"
    );
    let mut again = options(&env.row);
    again
        .headers
        .insert("x-bsv-payment".into(), text.to_owned());
    let response = env.client.fetch(&env.url(), again).await.unwrap();
    env.assert_response(&response);
    assert_eq!(response.payment, None, "the caller's own presentation");
    assert_eq!(
        paid_requests(env).last().map(received).as_deref(),
        Some(text),
        "the bytes carried on the answer are the bytes presented again"
    );
    assert_eq!(
        env.actions.lock().unwrap().len(),
        1,
        "no new payment action"
    );
}

/// A signed 200, 400, 401 and 409 after the door received the payment, on
/// the default path: each answer is returned as it came, carrying the
/// reported txid and the text the door received, from one action.
#[tokio::test]
async fn every_signed_answer_after_a_payment_carries_it_on_the_default_path_1496() {
    for status in [200, 400, 401, 409] {
        let env = Environment::scripted("payment", vec![signed(status)]).await;
        *env.reported_txid.lock().unwrap() = Some(txid());
        let response = env.fetch().await.unwrap();
        assert_eq!(response.status, status);
        assert_eq!(response.body, format!("answer {status}").into_bytes());
        let payment = paid(&response);
        let sent = paid_requests(&env);
        assert_eq!(sent.len(), 1, "{status}: one presentation");
        assert_eq!(payment.header, received(&sent[0]), "{status}");
        assert_eq!(payment.txid, Some(txid()), "{status}");
        assert_eq!(env.actions.lock().unwrap().len(), 1, "{status}");
        // The payment is part of what the answer is.
        let bare = response.clone().with_payment(None);
        assert_ne!(bare, response, "{status}");
        assert_eq!(bare.with_payment(Some(payment.clone())), response);
    }
}

/// The issue's case: a signed 400 after the door read the payment; the
/// caller reads the txid and the text from what `fetch` returned, presents
/// the text again in its own header and is served. One action in all.
#[tokio::test]
async fn a_400_after_a_payment_hands_it_to_the_caller_who_presents_it_again_1496() {
    let env = Environment::scripted("payment", vec![signed(400)]).await;
    *env.reported_txid.lock().unwrap() = Some(txid());
    let response = env.fetch().await.unwrap();
    assert_eq!(response.status, 400);
    let payment = paid(&response).clone();
    assert_eq!(payment.txid, Some(txid()));
    present_again(&env, &payment.header).await;
}

/// An answer lost in transit after the door took the payment: the same
/// bytes presented again, a signed 409 answering them carries those bytes.
#[tokio::test]
async fn a_409_after_a_presentation_lost_in_transit_carries_the_payment_1496() {
    let fault = Reply::Unsigned {
        status: 500,
        body: b"lost".to_vec(),
        retry_after: None,
    };
    let env = Environment::scripted("payment", vec![fault, signed(409)]).await;
    *env.reported_txid.lock().unwrap() = Some(txid());
    let response = env.fetch().await.unwrap();
    assert_eq!(response.status, 409);
    let payment = paid(&response);
    let sent = paid_requests(&env);
    assert_eq!(sent.len(), 2, "two presentations of one payment");
    assert!(sent.iter().all(|r| received(r) == payment.header));
    assert_eq!(payment.txid, Some(txid()));
    assert_eq!(env.actions.lock().unwrap().len(), 1);
}

/// A signed 503 naming a wait, with no wait accepted by the caller: the
/// answer is returned, carrying the payment.
#[tokio::test]
async fn a_503_not_waited_for_carries_the_payment_1496() {
    let busy = Reply::Signed {
        status: 503,
        body: br#"{"status":"error","code":"ERR_PAYMENT_IN_PROGRESS","retryable":true,"retryAfterSeconds":1}"#.to_vec(),
        retry_after: None,
    };
    let env = Environment::scripted("payment", vec![busy]).await;
    *env.reported_txid.lock().unwrap() = Some(txid());
    let response = env.fetch().await.unwrap();
    assert_eq!(response.status, 503);
    let sent = paid_requests(&env);
    assert_eq!(sent.len(), 1);
    assert_eq!(paid(&response).header, received(&sent[0]));
    assert_eq!(paid(&response).txid, Some(txid()));
    assert_eq!(env.actions.lock().unwrap().len(), 1);
}

/// The opt-in transport, the payment carried as the multipart part or as
/// the header: a signed 400 and 401 carry the text the door read, the txid
/// the wallet reported, and the text presented again in the caller's own
/// header is served with no new action.
#[tokio::test]
async fn the_opt_in_transport_carries_the_payment_on_every_answer_1496() {
    for (offered, status) in [
        ("multipart", 400),
        ("multipart", 401),
        ("header", 400),
        ("header", 200),
    ] {
        let env = Environment::scripted_with_payment_header(
            "payment",
            ("x-bsv-payment-transports", offered),
            vec![signed(status)],
        )
        .await;
        *env.reported_txid.lock().unwrap() = Some(default_txid());
        let options = AuthFetchOptions::default()
            .with_payment_transport(PaymentTransportLimits::default())
            .with_method(Some("POST".into()))
            .with_headers([("content-type".to_owned(), "text/plain".to_owned())])
            .with_body(Some(b"own".to_vec()));
        let response = env.client.fetch(&env.url(), options).await.unwrap();
        assert_eq!(response.status, status, "{offered}");
        let payment = paid(&response).clone();
        let sent = paid_requests(&env);
        assert_eq!(sent.len(), 1, "{offered} {status}");
        assert_eq!(
            header(&sent[0], "x-bsv-payment").is_none(),
            offered == "multipart",
            "{offered}: carried as offered"
        );
        assert_eq!(payment.header, received(&sent[0]), "{offered} {status}");
        assert_eq!(payment.txid, Some(default_txid()), "{offered} {status}");
        assert_eq!(env.actions.lock().unwrap().len(), 1, "{offered} {status}");
        present_again(&env, &payment.header).await;
    }
}

/// An answer with no payment made carries none.
#[tokio::test]
async fn an_unpaid_answer_carries_no_payment_1496() {
    let env = Environment::new("plain").await;
    let response = env.fetch().await.unwrap();
    env.assert_response(&response);
    assert_eq!(response.payment, None);
    assert!(env.actions.lock().unwrap().is_empty());
}

/// Two paid requests in flight on one client, each answered by a door that
/// echoes the `x-bsv-payment` text its own request carried: each answer
/// carries its own payment, never the other's, from one action each.
#[tokio::test]
async fn two_paid_requests_in_flight_each_carry_their_own_payment_1496() {
    let env = Environment::echoing("payment").await;
    let (first, second) = tokio::join!(env.fetch(), env.fetch());
    let (first, second) = (first.unwrap(), second.unwrap());
    for response in [&first, &second] {
        assert_eq!(response.status, 200);
        let echoed = String::from_utf8(response.body.clone()).unwrap();
        assert_eq!(
            paid(response).header,
            echoed,
            "the payment its request presented"
        );
    }
    assert_ne!(paid(&first).header, paid(&second).header, "two payments");
    assert_eq!(env.actions.lock().unwrap().len(), 2);
    let mut presented: Vec<_> = paid_requests(&env)
        .iter()
        .filter_map(|r| header(r, "x-bsv-payment").map(str::to_owned))
        .collect();
    let mut carried = vec![paid(&first).header.clone(), paid(&second).header.clone()];
    presented.sort();
    carried.sort();
    assert_eq!(presented, carried, "each presented once");
}

/// A second 402 answering the paid presentation, its requirements unchanged:
/// the same payment is presented again, and the signed 400 that follows
/// carries it, from one action.
#[tokio::test]
async fn a_second_402_on_the_same_request_carries_the_one_payment_1496() {
    let env =
        Environment::scripted_with_offers("payment", vec![Reply::Row, signed(400)], &["header"; 2])
            .await;
    *env.reported_txid.lock().unwrap() = Some(txid());
    let response = env.fetch().await.unwrap();
    assert_eq!(response.status, 400);
    let payment = paid(&response);
    let sent = paid_requests(&env);
    assert_eq!(sent.len(), 2, "the payment presented to each 402");
    assert!(sent.iter().all(|r| received(r) == payment.header));
    assert_eq!(payment.txid, Some(txid()));
    assert_eq!(env.actions.lock().unwrap().len(), 1);
}

/// A signed 503 naming a wait inside the caller's ceiling: waited for, the
/// payment presented again, and the signed 400 that follows carries it.
#[tokio::test]
async fn an_answer_after_a_signed_503_waited_for_carries_the_payment_1496() {
    let busy = Reply::Signed {
        status: 503,
        body: br#"{"status":"error","code":"ERR_PAYMENT_IN_PROGRESS","retryable":true,"retryAfterSeconds":1}"#.to_vec(),
        retry_after: None,
    };
    let env = Environment::scripted("payment", vec![busy, signed(400)]).await;
    *env.reported_txid.lock().unwrap() = Some(txid());
    let request = options(&env.row).with_payment_wait_ceiling_ms(Some(5_000));
    let response = env.client.fetch(&env.url(), request).await.unwrap();
    assert_eq!(response.status, 400);
    let payment = paid(&response);
    let sent = paid_requests(&env);
    assert_eq!(sent.len(), 2, "presented again after the wait");
    assert!(sent.iter().all(|r| received(r) == payment.header));
    assert_eq!(payment.txid, Some(txid()));
    assert_eq!(env.actions.lock().unwrap().len(), 1);
}

/// The session gone stale under the paid presentation (an unsigned 401 from
/// a peer whose identity is known): the client authenticates again and sends
/// the same presentation, and the signed 400 that answers it carries the
/// payment, from one action.
#[tokio::test]
async fn an_answer_after_a_stale_session_retry_carries_the_payment_1496() {
    let stale = Reply::Unsigned {
        status: 401,
        body: b"no session".to_vec(),
        retry_after: None,
    };
    let env = Environment::scripted("payment", vec![stale, signed(400)]).await;
    *env.reported_txid.lock().unwrap() = Some(txid());
    let response = env.fetch().await.unwrap();
    assert_eq!(response.status, 400);
    let payment = paid(&response);
    let sent = paid_requests(&env);
    assert_eq!(
        sent.len(),
        2,
        "the presentation sent again on the new session"
    );
    assert!(sent.iter().all(|r| received(r) == payment.header));
    assert_eq!(payment.txid, Some(txid()));
    assert_eq!(env.actions.lock().unwrap().len(), 1);
    let handshakes = env
        .sent
        .lock()
        .unwrap()
        .iter()
        .filter(|m| m.message_type == MessageType::InitialRequest)
        .count();
    assert_eq!(handshakes, 2, "authenticated again");
}

/// The wallet reports no txid: the answer carries the subject the payment's
/// own Atomic BEEF names in its prefix (this crate's writer's), and no id at
/// all when the transaction carries no such prefix; the text either way.
#[tokio::test]
async fn an_unreported_txid_is_read_from_the_payment_or_is_none_1496() {
    let tx = Transaction::from_hex(TX_HEX).unwrap();
    let subject = tx.txid();
    let mut beef = Beef::new();
    beef.merge_transaction(tx);
    let atomic = beef.to_binary_atomic(subject).unwrap();
    for (bytes, expected) in [(atomic, Some(subject)), (vec![1, 2, 3], None)] {
        let env = Environment::scripted("payment", vec![signed(400)]).await;
        *env.action_tx.lock().unwrap() = bytes;
        let response = env.fetch().await.unwrap();
        assert_eq!(response.status, 400);
        let payment = paid(&response);
        assert_eq!(payment.txid, expected);
        assert_eq!(payment.header, received(&paid_requests(&env)[0]));
    }
}

/// A one-input, two-output transaction for the writer-built Atomic BEEF.
const TX_HEX: &str = "0100000001c997a5e56e104102fa209c6a852dd90660a20b2d9c352423edce25857fcd3704000000004847304402204e45e16932b8af514961a1d3a1a25fdf3f4f7732e9d624c6c61548ab5fb8cd410220181522ec8eca07de4860a4acdd12909d831cc56cbbac4622082221a8768d1d0901ffffffff0200ca9a3b00000000434104ae1a62fe09c5f51b13905f07f06b99a2f7159b2225f374cd378d71302fa28414e7aab37397f554a7df5f142c21c1b7303b8a0626f1baded5c72a704f7e6cd84cac00286bee0000000043410411db93e1dcdb8a016b49840f8c53bc1eb68a382e97b1482ecad7b148a6909a5cb2e0eaddfb84ccf9744464f82e160bfa9b8b64f9d4c03f999b8643f656b412a3ac00000000";
