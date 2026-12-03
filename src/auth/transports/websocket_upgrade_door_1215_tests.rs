#![cfg(all(test, feature = "websocket"))]
#![allow(clippy::unwrap_used, clippy::expect_used)] // test code (#134), incl. the loopback helper
//! The upgrade door `fuzz_websocket_upgrade` drives (#1215): it answers an
//! upgrade answer as `send` answers it over a socket, and alike each time.
use super::*;

const SEEDS: [&[u8]; 6] = [
    include_bytes!("../../../fuzz/corpus/fuzz_websocket_upgrade/refused-404"),
    include_bytes!("../../../fuzz/corpus/fuzz_websocket_upgrade/gateway-503"),
    include_bytes!("../../../fuzz/corpus/fuzz_websocket_upgrade/limited-429-wait"),
    include_bytes!("../../../fuzz/corpus/fuzz_websocket_upgrade/limited-503-date"),
    include_bytes!("../../../fuzz/corpus/fuzz_websocket_upgrade/switching-without-accept"),
    include_bytes!("../../../fuzz/corpus/fuzz_websocket_upgrade/no-blank-line"),
];

const STATUSES: [&str; 14] = [
    "101", "200", "301", "400", "401", "404", "429", "500", "502", "503", "504", "999", "000",
    "099",
];

/// The answer the fuzz target builds from an input: the status line, a
/// `Retry-After` line when the second byte is odd, the rest raw.
fn answer_of(seed: &[u8]) -> Vec<u8> {
    let (status, rest) = seed.split_first().expect("a seed has a status byte");
    let (flags, mut rest) = rest.split_first().map_or((0, rest), |(f, r)| (*f, r));
    let mut answer = format!(
        "HTTP/1.1 {} Fuzz\r\n",
        STATUSES[*status as usize % STATUSES.len()]
    )
    .into_bytes();
    if flags & 1 == 1 {
        let end = rest.iter().position(|b| *b == b'\n').unwrap_or(rest.len());
        answer.extend_from_slice(b"Retry-After: ");
        answer.extend_from_slice(&rest[..end]);
        answer.extend_from_slice(b"\r\n");
        rest = rest.get(end + 1..).unwrap_or(&[]);
    }
    answer.extend_from_slice(rest);
    answer
}

/// One upgrade answered with `answer` by a loopback listener on a port the
/// OS assigns, then closed; its URL.
fn answering(answer: Vec<u8>) -> String {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    let addr = listener.local_addr().expect("local addr");
    std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut seen = Vec::new();
            let mut buf = [0u8; 1024];
            while !seen.windows(4).any(|w| w == b"\r\n\r\n") {
                match stream.read(&mut buf) {
                    Ok(0) | Err(_) => return,
                    Ok(n) => seen.extend_from_slice(&buf[..n]),
                }
            }
            let _ = stream.write_all(&answer);
            let _ = stream.flush();
        }
    });
    format!("ws://{addr}")
}

fn transport(url: &str) -> WebSocketTransport {
    WebSocketTransport::new(WebSocketTransportOptions::new(url)).unwrap()
}

// The door is the connect's reading: on every seed of the fuzz corpus the
// error `send` answers over a loopback socket is the door's error, the
// class, the status, the wait and the words.
#[tokio::test]
async fn the_upgrade_door_answers_a_seed_as_send_answers_it_over_a_socket_1215() {
    let message = AuthMessage::new(
        crate::auth::types::MessageType::InitialRequest,
        crate::primitives::PrivateKey::from_bytes(&[1u8; 32])
            .unwrap()
            .public_key(),
    );
    for seed in SEEDS {
        let answer = answer_of(seed);
        let over_a_socket = transport(&answering(answer.clone()));
        over_a_socket
            .on_data_callbacks
            .write()
            .await
            .push(Box::new(|_msg| Box::pin(async move { Ok(()) })));
        let sent = over_a_socket.send(&message).await;
        let read = transport("ws://fuzz.invalid")
            .upgrade_answer_for_test(&answer)
            .expect("a stream held in memory never waits");
        assert!(read.is_err(), "no seed completes an upgrade: {read:?}");
        assert_eq!(sent, read, "{:?}", String::from_utf8_lossy(&answer));
    }
}

// The door is deterministic: an answer read a thousand times is answered
// alike each time, with no socket, no task and no runtime (a plain test).
#[test]
fn the_upgrade_door_answers_an_answer_alike_each_time_1215() {
    let transport = transport("ws://fuzz.invalid");
    let mut answers: Vec<Vec<u8>> = SEEDS.iter().map(|seed| answer_of(seed)).collect();
    for (index, _) in STATUSES.iter().enumerate() {
        answers.push(answer_of(&[index as u8, 1, b'7', b'\n', b'\r', b'\n']));
    }
    answers.push(Vec::new());
    answers.push(b"\xff\x00 not an answer".to_vec());
    for answer in answers {
        let once = transport
            .upgrade_answer_for_test(&answer)
            .expect("a stream held in memory never waits");
        assert!(once.is_err(), "no answer here completes an upgrade");
        for _ in 0..1000 {
            assert_eq!(
                transport.upgrade_answer_for_test(&answer),
                Some(once.clone())
            );
        }
    }
}

// The door classes as the connect does: an upgrade answered 404 is the
// host's own refusal, 503 a fault that never claims the message was received,
// 429 a rate limit with its wait.
#[test]
fn the_upgrade_door_classes_an_answer_as_the_connect_does_1215() {
    let transport = transport("ws://fuzz.invalid");
    let read = |seed: &[u8]| {
        transport
            .upgrade_answer_for_test(&answer_of(seed))
            .expect("a stream held in memory never waits")
            .expect_err("no seed completes an upgrade")
    };
    assert_eq!(
        read(SEEDS[0]),
        Error::TransportError("failed to connect to WebSocket: HTTP error: 404 Not Found".into())
    );
    assert!(matches!(
        read(SEEDS[1]),
        Error::TransportFault {
            fault: crate::TransportFault::NeverSent,
            status: Some(503),
            ..
        }
    ));
    assert!(matches!(
        read(SEEDS[2]),
        Error::TransportFault {
            fault: crate::TransportFault::RateLimited {
                retry_after_ms: Some(5000)
            },
            status: Some(429),
            ..
        }
    ));
}
