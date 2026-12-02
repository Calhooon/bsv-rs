//! The overlay facilitators' transport fault (Calhooon/bsv-rs#98, the design
//! record's step S3, `docs/design/98-chaos-suite.md`): the lookup and the
//! broadcast facilitators answer the one class the auth, tracker and wallet
//! doors answer since #87, through the one classifier
//! (`src/transaction/broadcasters/transport_fault.rs`). A connection never
//! made is [`TransportFault::NeverSent`]; a timeout, a body cut and a body
//! that never ends after the request was written, and a 502, 503 or 504, are
//! [`TransportFault::MayHaveBeenReceived`]; a 429, and a 503 with
//! `Retry-After`, is [`TransportFault::RateLimited`] with its wait. A status
//! the host states (404, 500) and a malformed 2xx body stay
//! [`Error::OverlayError`] in the words they always had: the host's own
//! answer, never a fault. Each cell makes one request (`expect(1)`, or the
//! raw stub's count): no retry is added.
//!
//! Until #98 every one of these was `Error::OverlayError` text
//! (`Request failed: ..`, `Lookup failed with HTTP status: ..`, `Broadcast
//! failed with HTTP status: ..`, `Failed to read response: ..`); the detail
//! keeps those words, so the host reputation accounting, which reads the
//! error's text, records the failure with the old words after the class's
//! prefix (`transport fault <class>: `), and its immediate-backoff rule reads
//! the same.
//!
//! Run with: `cargo test --features "overlay,http" --test transport_fault_overlay_98`
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code: a failed unwrap is the test failing
#![cfg(all(feature = "overlay", feature = "http"))]

use std::net::TcpListener;
use std::time::Duration;

use bsv_rs::overlay::{
    HttpsOverlayBroadcastFacilitator, HttpsOverlayLookupFacilitator, LookupAnswer, LookupQuestion,
    LookupResolver, LookupResolverConfig, NetworkPreset, OverlayBroadcastFacilitator,
    OverlayLookupFacilitator, Steak, TaggedBEEF,
};
use bsv_rs::transaction::TransportFault;
use bsv_rs::{Error, Result};
use serde_json::json;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

#[path = "support/body_stub.rs"]
#[allow(dead_code)] // the stub's cut count, read by another file's cells
mod body_stub;

/// The two facilitator doors, each asked once.
#[derive(Clone, Copy, Debug)]
enum Door {
    Lookup,
    Submit,
}

const DOORS: [Door; 2] = [Door::Lookup, Door::Submit];

impl Door {
    fn path(self) -> &'static str {
        match self {
            Door::Lookup => "/lookup",
            Door::Submit => "/submit",
        }
    }

    /// The door's answer from `url`, its timeout `timeout_ms`.
    async fn ask(self, url: &str, timeout_ms: u64) -> Result<()> {
        match self {
            Door::Lookup => HttpsOverlayLookupFacilitator::new(true)
                .lookup(url, &question(), Some(timeout_ms))
                .await
                .map(|_| ()),
            Door::Submit => HttpsOverlayBroadcastFacilitator::new(true)
                .with_timeout_ms(timeout_ms)
                .send(url, &tagged_beef())
                .await
                .map(|_| ()),
        }
    }
}

fn question() -> LookupQuestion {
    LookupQuestion::new("ls_demo", json!({ "name": "alice" }))
}

fn tagged_beef() -> TaggedBEEF {
    TaggedBEEF {
        beef: vec![1, 2, 3, 4],
        topics: vec!["tm_demo".to_string()],
        off_chain_values: None,
    }
}

/// The door's answer to a stub that answers every request with `answer`,
/// which must see exactly one request.
async fn answered(door: Door, answer: ResponseTemplate) -> Error {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(door.path()))
        .respond_with(answer)
        .expect(1)
        .mount(&server)
        .await;
    door.ask(&server.uri(), 30_000)
        .await
        .expect_err("the door fails")
}

/// `err` is the fault `class`, the answer's status `status`, and its detail
/// one of the words the door wrote before #98 (`words`).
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

fn closed_port_url() -> String {
    let port = {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    format!("http://127.0.0.1:{port}")
}

#[tokio::test]
async fn a_refused_connection_is_never_sent_at_both_facilitators_98() {
    let url = closed_port_url();
    for door in DOORS {
        let err = door.ask(&url, 30_000).await.expect_err("nothing listens");
        assert_fault(
            &format!("{door:?}"),
            &err,
            TransportFault::NeverSent,
            None,
            "Request failed: ",
        );
    }
}

/// The answer's head never comes inside the door's timeout: the request was
/// written, so the host may have it.
#[tokio::test]
async fn a_timeout_after_the_request_was_written_may_have_been_received_98() {
    for door in DOORS {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(door.path()))
            .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(5)))
            .mount(&server)
            .await;
        let err = door.ask(&server.uri(), 300).await.expect_err("timed out");
        assert_fault(
            &format!("{door:?}"),
            &err,
            TransportFault::MayHaveBeenReceived,
            None,
            "Request failed: ",
        );
        let received = server.received_requests().await.unwrap();
        assert_eq!(received.len(), 1, "{door:?}: one request");
    }
}

#[tokio::test]
async fn a_429_is_rate_limited_with_its_wait_read_before_the_body_98() {
    for door in DOORS {
        let what = format!("{door:?}");
        let err = answered(
            door,
            ResponseTemplate::new(429)
                .insert_header("Retry-After", "5")
                .set_body_raw("Too Many Requests", "text/plain"),
        )
        .await;
        let limited = TransportFault::RateLimited {
            retry_after_ms: Some(5000),
        };
        assert_fault(&what, &err, limited, Some(429), "");
        let err = answered(door, ResponseTemplate::new(429)).await;
        let limited = TransportFault::RateLimited {
            retry_after_ms: None,
        };
        assert_fault(&what, &err, limited, Some(429), "");
        let err = answered(
            door,
            ResponseTemplate::new(503).insert_header("Retry-After", "2"),
        )
        .await;
        let limited = TransportFault::RateLimited {
            retry_after_ms: Some(2000),
        };
        assert_fault(&what, &err, limited, Some(503), "");
    }
}

#[tokio::test]
async fn a_502_a_503_and_a_504_may_have_been_received_in_the_words_of_before_98() {
    for door in DOORS {
        let words = match door {
            Door::Lookup => "Lookup failed with HTTP status: ",
            Door::Submit => "Broadcast failed with HTTP status: ",
        };
        for (status, line) in [
            (502, "502 Bad Gateway"),
            (503, "503 Service Unavailable"),
            (504, "504 Gateway Timeout"),
        ] {
            let err = answered(
                door,
                ResponseTemplate::new(status).set_body_json(json!({ "status": status })),
            )
            .await;
            let what = format!("{door:?} {status}");
            assert_fault(
                &what,
                &err,
                TransportFault::MayHaveBeenReceived,
                Some(status),
                words,
            );
            let Error::TransportFault { detail, .. } = &err else {
                unreachable!()
            };
            assert_eq!(detail, &format!("{words}{line}"), "{what}");
        }
    }
}

/// A status the host states is its own refusal: the error of before #98, in
/// its words, never a fault, never retried.
#[tokio::test]
async fn a_status_the_host_states_stays_an_overlay_error_98() {
    for door in DOORS {
        let words = match door {
            Door::Lookup => "Lookup failed with HTTP status: ",
            Door::Submit => "Broadcast failed with HTTP status: ",
        };
        for (status, line) in [
            (400, "400 Bad Request"),
            (404, "404 Not Found"),
            (500, "500 Internal Server Error"),
        ] {
            let err = answered(door, ResponseTemplate::new(status)).await;
            assert_eq!(
                err,
                Error::OverlayError(format!("{words}{line}")),
                "{door:?} {status}"
            );
            assert_eq!(err.transport_fault(), None, "{door:?} {status}");
        }
    }
}

/// A 2xx body that is not the door's JSON is the host's answer read whole:
/// the door's malformed-answer refusal, never a fault.
#[tokio::test]
async fn a_malformed_2xx_body_is_the_doors_refusal_never_a_fault_98() {
    for door in DOORS {
        let err = answered(
            door,
            ResponseTemplate::new(200)
                .set_body_raw("{\"type\": \"output-list\"", "application/json"),
        )
        .await;
        assert!(matches!(&err, Error::OverlayError(_)), "{door:?}: {err:?}");
        assert_eq!(err.transport_fault(), None, "{door:?}");
    }
}

/// A body cut after the request was written: reqwest reads it as a decode or
/// body error whose source is not `serde_json`'s.
#[tokio::test]
async fn a_body_cut_after_the_head_may_have_been_received_98() {
    let stub = body_stub::BodyStub::cut().await;
    for door in DOORS {
        let err = door.ask(&stub.url, 30_000).await.expect_err("cut");
        assert_fault(
            &format!("{door:?}"),
            &err,
            TransportFault::MayHaveBeenReceived,
            None,
            "Failed to read response: ",
        );
    }
    assert_eq!(stub.requests(), 2, "one request a call");
}

/// The other stall, after the head: the stub answers `200` and twelve bytes
/// of a longer body and nothing more; the door's own timeout ends the call as
/// the fault the timeout cell answers, one request each.
#[tokio::test]
async fn a_body_that_never_ends_is_bounded_and_may_have_been_received_98() {
    let stub = body_stub::BodyStub::stalled().await;
    let ms = body_stub::DOOR_TIMEOUT.as_millis() as u64;
    for door in DOORS {
        let what = format!("{door:?} stalled body");
        let err = stub
            .stalled_once(&what, || async { door.ask(&stub.url, ms).await })
            .await
            .expect_err("a fault is an error");
        assert_fault(
            &what,
            &err,
            TransportFault::MayHaveBeenReceived,
            None,
            "Failed to read response: ",
        );
    }
}

/// Through the resolver: a host whose answer is a fault is a failed host, as
/// before (the resolver answers the empty list), and it is asked once.
#[tokio::test]
async fn the_resolver_reads_a_host_fault_as_a_failed_host_98() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/lookup"))
        .respond_with(ResponseTemplate::new(503))
        .expect(1)
        .mount(&server)
        .await;
    let resolver = LookupResolver::new(
        LookupResolverConfig::default()
            .with_network_preset(NetworkPreset::Local)
            .with_facilitator(Some(std::sync::Arc::new(
                HttpsOverlayLookupFacilitator::new(true),
            )))
            .with_host_overrides(Some(
                [("ls_demo".to_string(), vec![server.uri()])]
                    .into_iter()
                    .collect(),
            )),
    )
    .unwrap();
    let answer = resolver.query(&question(), Some(5_000)).await.unwrap();
    assert!(
        matches!(&answer, LookupAnswer::OutputList { outputs } if outputs.is_empty()),
        "{answer:?}"
    );
    // The failure is recorded against the host, its reason the error's text:
    // the old words after the class's prefix
    let entry = bsv_rs::overlay::get_overlay_host_reputation_tracker()
        .snapshot(&server.uri())
        .expect("the host's failure is recorded");
    assert_eq!(entry.consecutive_failures, 1, "{entry:?}");
    let reason = entry.last_error.as_deref().expect("a reason");
    assert!(
        reason.starts_with("transport fault MAY_HAVE_BEEN_RECEIVED: "),
        "{reason}"
    );
}

/// The broadcast facilitator's answer type is unchanged for an honest host:
/// an empty STEAK is still an empty map.
#[tokio::test]
async fn an_honest_answer_is_unchanged_98() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/submit"))
        .respond_with(ResponseTemplate::new(200).set_body_raw("{}", "application/json"))
        .expect(1)
        .mount(&server)
        .await;
    let steak: Steak = HttpsOverlayBroadcastFacilitator::new(true)
        .send(&server.uri(), &tagged_beef())
        .await
        .unwrap();
    assert!(steak.is_empty());
}

/// The CHANGELOG's migration arms, compiled: a caller that matched the
/// facilitators' or the WebSocket transport's fault as text matches the
/// class, by the variant or by `Error::transport_fault`.
#[tokio::test]
async fn the_migration_arms_read_the_class_98() {
    let err = Door::Lookup
        .ask(&closed_port_url(), 30_000)
        .await
        .unwrap_err();
    // Before #98: `Err(Error::OverlayError(text)) if text.starts_with("Request failed")`
    let retry_safe = match &err {
        Error::TransportFault {
            fault: TransportFault::NeverSent,
            ..
        } => true,
        Error::TransportFault { .. } => false,
        Error::OverlayError(_) => false,
        _ => false,
    };
    assert!(retry_safe);
    assert_eq!(err.transport_fault(), Some(TransportFault::NeverSent));
    // A 429's wait, which the text never carried
    let err = answered(
        Door::Submit,
        ResponseTemplate::new(429).insert_header("Retry-After", "5"),
    )
    .await;
    let wait = match err.transport_fault() {
        Some(TransportFault::RateLimited { retry_after_ms }) => retry_after_ms,
        _ => None,
    };
    assert_eq!(wait, Some(5000));
}
