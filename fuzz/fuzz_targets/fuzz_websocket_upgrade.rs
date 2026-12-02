#![no_main]
//! The WebSocket transport's reading of an upgrade answer (`connect_error`,
//! #98) on any input: a loopback listener answers the upgrade with
//! `HTTP/1.1 <STATUSES[data[0]]> Fuzz`, a `Retry-After` line holding the
//! input's next bytes up to a line feed when `data[1]` is odd, then the rest
//! of the input raw, and closes. The assertion is that the send never
//! panics, ends inside its connect bound, is refused (no upgrade completes:
//! the listener cannot write the accept key the request asks for), and is
//! either the transport's own refusal (`TransportError`) or a fault of the
//! way that never claims the message may have been received: the message is
//! written only after the upgrade, so no answer to the upgrade is ever
//! `MayHaveBeenReceived`.
use bsv_rs::auth::{
    AuthMessage, MessageType, Transport, WebSocketTransport, WebSocketTransportOptions,
};
use bsv_rs::transaction::TransportFault;
use bsv_rs::Error;
use libfuzzer_sys::fuzz_target;
use std::io::{Read, Write};

const STATUSES: [&str; 14] = [
    "101", "200", "301", "400", "401", "404", "429", "500", "502", "503", "504", "999", "000",
    "099",
];

thread_local! {
    static RUNTIME: tokio::runtime::Runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
}

/// One upgrade answered with `answer` by a loopback listener of its own;
/// its URL.
fn answering(answer: Vec<u8>) -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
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

fuzz_target!(|data: &[u8]| {
    let Some((&status, rest)) = data.split_first() else {
        return;
    };
    let (flags, mut rest) = rest.split_first().map_or((0, rest), |(f, r)| (*f, r));
    let mut answer = format!(
        "HTTP/1.1 {} Fuzz\r\n",
        STATUSES[status as usize % STATUSES.len()]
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
    let url = answering(answer);
    let message = AuthMessage::new(
        MessageType::InitialRequest,
        bsv_rs::primitives::PrivateKey::from_bytes(&[1u8; 32])
            .unwrap()
            .public_key(),
    );
    let err = RUNTIME.with(|runtime| {
        runtime.block_on(async {
            let transport = WebSocketTransport::new(WebSocketTransportOptions::new(url))
                .unwrap()
                .with_connect_timeout_ms(2_000);
            transport.set_callback(Box::new(|_msg| Box::pin(async move { Ok(()) })));
            // `set_callback` registers through a spawned task: let it run
            tokio::task::yield_now().await;
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            transport.send(&message).await
        })
    });
    let err = err.expect_err("no upgrade completes");
    assert!(
        !matches!(&err, Error::TransportError(d) if d == "no handler registered"),
        "the upgrade was never asked"
    );
    assert!(
        matches!(err, Error::TransportFault { .. } | Error::TransportError(_))
            && err.transport_fault() != Some(TransportFault::MayHaveBeenReceived),
        "{err:?}"
    );
});
