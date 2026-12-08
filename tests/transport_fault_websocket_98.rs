//! The WebSocket transport's transport fault (Calhooon/bsv-rs#98, the design
//! record's step S5, `docs/design/98-chaos-suite.md`): its connect and send
//! failures answer the one class the HTTP doors answer since #87, never
//! `Error::TransportError` text. The auth message is written only after the
//! upgrade, so every failure to connect left no byte of it:
//! [`TransportFault::NeverSent`] (a refused connection, an upgrade stalled
//! past the connect bound, an upgrade answered 502, 503 or 504), save an
//! upgrade answered 429, or 503 with `Retry-After`, which is
//! [`TransportFault::RateLimited`] with its wait. Any other status answered to
//! the upgrade (404, 401, 500) is the host's own refusal and stays
//! `Error::TransportError` in the words it always had. The classes of a
//! failed frame write are the unit tests' (`websocket_transport_tests.rs`).
//!
//! Hermetic: every stub is a loopback listener on a port of the kernel's
//! choosing; nothing leaves the machine.
//!
//! Run with: `cargo test --features "full,http,websocket" --test transport_fault_websocket_98`
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code: a failed unwrap is the test failing
#![cfg(feature = "websocket")]

use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use bsv_rs::auth::transports::Transport;
use bsv_rs::auth::{AuthMessage, MessageType, WebSocketTransport, WebSocketTransportOptions};
use bsv_rs::primitives::PrivateKey;
use bsv_rs::transaction::TransportFault;
use bsv_rs::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// A transport to `url` with a handler registered, so `send` connects.
async fn transport(url: &str, connect_timeout_ms: u64) -> WebSocketTransport {
    let transport = WebSocketTransport::new(WebSocketTransportOptions::new(url))
        .unwrap()
        .with_connect_timeout_ms(connect_timeout_ms);
    transport.set_callback(Box::new(|_message| Box::pin(async { Ok(()) })));
    // `set_callback` registers through a spawned task
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    transport
}

fn message() -> AuthMessage {
    AuthMessage::new(MessageType::General, PrivateKey::random().public_key())
}

/// How long a send is waited for before it fails as one that does not end: it
/// bounds a hang and decides no verdict on a slow host (the one connect bound
/// these tests judge is 300 ms, due long before it).
const NO_ANSWER_GUARD: Duration = Duration::from_secs(600);

/// The connect bound of a test whose verdict is the answer's, not the bound's:
/// a day, so the host's pace does not decide it.
const NO_CONNECT_BOUND_MS: u64 = 24 * 60 * 60 * 1_000;

/// One send's error, bounded so a door that does not end fails here.
async fn send_error(url: &str, connect_timeout_ms: u64) -> Error {
    let transport = transport(url, connect_timeout_ms).await;
    tokio::time::timeout(NO_ANSWER_GUARD, transport.send(&message()))
        .await
        .expect("the send ends")
        .expect_err("the send fails")
}

/// A loopback stub that reads each upgrade request whole, counts it and
/// writes `answer` (an HTTP response head) and closes; `None` answers
/// nothing and holds the connection open.
async fn upgrade_stub(answer: Option<&'static str>) -> (String, Arc<AtomicUsize>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&count);
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let counted = Arc::clone(&counted);
            tokio::spawn(async move {
                let mut request = Vec::new();
                let mut buf = [0u8; 4096];
                while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => request.extend_from_slice(&buf[..n]),
                    }
                }
                counted.fetch_add(1, Ordering::SeqCst);
                match answer {
                    Some(head) => {
                        let _ = stream.write_all(head.as_bytes()).await;
                        let _ = stream.shutdown().await;
                    }
                    None => while matches!(stream.read(&mut buf).await, Ok(n) if n > 0) {},
                }
            });
        }
    });
    (format!("ws://{addr}"), count)
}

fn assert_fault(what: &str, err: &Error, class: TransportFault, status: Option<u16>, words: &str) {
    match err {
        Error::TransportFault {
            fault,
            status: got,
            detail,
        } => {
            assert_eq!((*fault, *got), (class, status), "{what}: {detail}");
            assert!(detail.starts_with(words), "{what}: {detail}");
        }
        other => panic!("{what}: expected TransportFault, got {other:?}"),
    }
    assert_eq!(err.transport_fault(), Some(class), "{what}");
}

#[tokio::test]
async fn a_refused_connection_is_never_sent_98() {
    let port = {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let err = send_error(&format!("ws://127.0.0.1:{port}"), NO_CONNECT_BOUND_MS).await;
    assert_fault(
        "refused",
        &err,
        TransportFault::NeverSent,
        None,
        "failed to connect to WebSocket: ",
    );
}

/// The upgrade never answered inside the connect bound: the message was not
/// written.
#[tokio::test]
async fn an_upgrade_stalled_past_the_connect_bound_is_never_sent_98() {
    let (url, count) = upgrade_stub(None).await;
    let err = send_error(&url, 300).await;
    assert_eq!(
        err,
        Error::TransportFault {
            fault: TransportFault::NeverSent,
            status: None,
            detail: "WebSocket connect timed out after 300 ms".into(),
        }
    );
    assert_eq!(count.load(Ordering::SeqCst), 1, "one upgrade a call");
}

#[tokio::test]
async fn an_upgrade_answered_429_is_rate_limited_with_its_wait_98() {
    let (url, count) = upgrade_stub(Some(
        "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 5\r\nContent-Length: 0\r\n\r\n",
    ))
    .await;
    let err = send_error(&url, NO_CONNECT_BOUND_MS).await;
    let limited = TransportFault::RateLimited {
        retry_after_ms: Some(5000),
    };
    assert_fault(
        "429",
        &err,
        limited,
        Some(429),
        "failed to connect to WebSocket: ",
    );
    assert_eq!(count.load(Ordering::SeqCst), 1, "one upgrade a call");
    let (url, count503) = upgrade_stub(Some(
        "HTTP/1.1 503 Service Unavailable\r\nRetry-After: 2\r\nContent-Length: 0\r\n\r\n",
    ))
    .await;
    let err = send_error(&url, NO_CONNECT_BOUND_MS).await;
    let limited = TransportFault::RateLimited {
        retry_after_ms: Some(2000),
    };
    assert_fault("503 with Retry-After", &err, limited, Some(503), "");
    assert_eq!(count503.load(Ordering::SeqCst), 1, "one upgrade a call");
}

/// An upgrade answered with bytes that are no HTTP answer is a failure of
/// the way before the message left: `NeverSent`, no status, one upgrade;
/// an upgrade answered `200` without switching protocols is the host's own
/// answer and stays `TransportError`.
#[tokio::test]
async fn an_upgrade_answered_with_no_http_is_never_sent_98() {
    let (url, count) = upgrade_stub(Some("garbage\r\n\r\n")).await;
    let err = send_error(&url, NO_CONNECT_BOUND_MS).await;
    assert_fault(
        "garbage",
        &err,
        TransportFault::NeverSent,
        None,
        "failed to connect to WebSocket: ",
    );
    assert_eq!(count.load(Ordering::SeqCst), 1, "one upgrade a call");
    let (url, count) = upgrade_stub(Some("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")).await;
    let err = send_error(&url, NO_CONNECT_BOUND_MS).await;
    assert!(matches!(&err, Error::TransportError(_)), "{err:?}");
    assert_eq!(err.transport_fault(), None);
    assert_eq!(count.load(Ordering::SeqCst), 1, "one upgrade a call");
}

/// A gateway's answer to the upgrade: the message never left.
#[tokio::test]
async fn an_upgrade_answered_502_503_or_504_is_never_sent_with_its_status_98() {
    for (status, head) in [
        (502, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n"),
        (
            503,
            "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n",
        ),
        (
            504,
            "HTTP/1.1 504 Gateway Timeout\r\nContent-Length: 0\r\n\r\n",
        ),
    ] {
        let (url, count) = upgrade_stub(Some(head)).await;
        let err = send_error(&url, NO_CONNECT_BOUND_MS).await;
        assert_fault(
            &status.to_string(),
            &err,
            TransportFault::NeverSent,
            Some(status),
            "failed to connect to WebSocket: ",
        );
        assert_eq!(count.load(Ordering::SeqCst), 1, "one upgrade a call");
    }
}

/// A status the host states to the upgrade is its refusal: the error of
/// before #98, in its words.
#[tokio::test]
async fn an_upgrade_the_host_refuses_stays_a_transport_error_98() {
    for head in [
        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n",
        "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n",
        "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n",
    ] {
        let (url, count) = upgrade_stub(Some(head)).await;
        let err = send_error(&url, NO_CONNECT_BOUND_MS).await;
        match &err {
            Error::TransportError(words) => assert!(
                words.starts_with("failed to connect to WebSocket: HTTP error: "),
                "{words}"
            ),
            other => panic!("{head}: expected TransportError, got {other:?}"),
        }
        assert_eq!(err.transport_fault(), None);
        assert_eq!(count.load(Ordering::SeqCst), 1, "one upgrade a call");
    }
}

/// The transport's own refusals before any connection are not faults of the
/// way: they stay `TransportError` in their words.
#[tokio::test]
async fn a_send_with_no_handler_stays_a_transport_error_98() {
    let port = {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let url = format!("ws://127.0.0.1:{port}");
    let transport = WebSocketTransport::new(WebSocketTransportOptions::new(url)).unwrap();
    let err = transport.send(&message()).await.unwrap_err();
    assert_eq!(err, Error::TransportError("no handler registered".into()));
}

/// An upgrade answered with a status below 100, which the library cannot
/// hold, is a failure of the way before the message left: `NeverSent`, no
/// status, one upgrade (the request is formed before the connect, so an
/// HTTP format error met after it is the answer's).
#[tokio::test]
async fn an_upgrade_answered_with_a_status_below_100_is_never_sent_98() {
    for head in [
        "HTTP/1.1 099 X\r\nContent-Length: 0\r\n\r\n",
        "HTTP/1.1 000 X\r\nContent-Length: 0\r\n\r\n",
    ] {
        let (url, count) = upgrade_stub(Some(head)).await;
        let err = send_error(&url, NO_CONNECT_BOUND_MS).await;
        assert_fault(
            head,
            &err,
            TransportFault::NeverSent,
            None,
            "failed to connect to WebSocket: ",
        );
        assert_eq!(count.load(Ordering::SeqCst), 1, "one upgrade a call");
    }
}
