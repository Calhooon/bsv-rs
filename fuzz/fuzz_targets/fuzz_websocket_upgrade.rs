#![no_main]
//! The WebSocket transport's reading of an upgrade answer (`connect_error`,
//! #98) on any input, with no socket, no thread, no runtime and no clock of
//! this target's own (#1215): the answer is `HTTP/1.1 <STATUSES[data[0]]>
//! Fuzz`, a `Retry-After` line holding the input's next bytes up to a line
//! feed when `data[1]` is odd, then the rest of the input raw, and it is
//! read from memory by the transport's door
//! `WebSocketTransport::upgrade_answer_for_test` (`internal-test-doors`):
//! the handshake the connect runs over its socket, a failure classed as the
//! connect classes it. The assertion is that the reading never panics,
//! never waits (a stream held in memory has every byte), is refused (no
//! upgrade completes: the answer cannot carry the accept key the request
//! asks for), is either the transport's own refusal (`TransportError`) or a
//! fault of the way that never claims the message may have been received
//! (the message is written only after the upgrade, so no answer to the
//! upgrade is ever `MayHaveBeenReceived`), and is the same when the answer
//! is read again (the wait of a rate limit apart: a `Retry-After` date is a
//! wait from the library's clock).
//!
//! Until #1215 a loopback listener of the target's own answered each input
//! on a new port from a new thread: at a few hundred inputs a second the
//! closed connections held every ephemeral loopback port of the host, the
//! next `bind` failed, and the target's `unwrap` of it was reported as a
//! crash of whatever input was running.
use bsv_rs::auth::{WebSocketTransport, WebSocketTransportOptions};
use bsv_rs::transaction::TransportFault;
use bsv_rs::Error;
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

const STATUSES: [&str; 14] = [
    "101", "200", "301", "400", "401", "404", "429", "500", "502", "503", "504", "999", "000",
    "099",
];

/// The one transport of the process: it holds a URL and no connection.
fn transport() -> &'static WebSocketTransport {
    static TRANSPORT: OnceLock<WebSocketTransport> = OnceLock::new();
    TRANSPORT.get_or_init(|| {
        WebSocketTransport::new(WebSocketTransportOptions::new("ws://fuzz.invalid"))
            .expect("a ws:// URL with a host")
    })
}

/// An error less the wait of a rate limit, which a `Retry-After` date makes
/// a function of the second it is read in.
fn less_the_wait(err: &Error) -> Error {
    match err {
        Error::TransportFault {
            fault: TransportFault::RateLimited { .. },
            status,
            detail,
        } => Error::TransportFault {
            fault: TransportFault::RateLimited {
                retry_after_ms: None,
            },
            status: *status,
            detail: detail.clone(),
        },
        other => other.clone(),
    }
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

    let read = || {
        transport()
            .upgrade_answer_for_test(&answer)
            .expect("a stream held in memory never waits")
    };
    let err = read().expect_err("no upgrade completes");
    assert!(
        matches!(err, Error::TransportFault { .. } | Error::TransportError(_))
            && err.transport_fault() != Some(TransportFault::MayHaveBeenReceived),
        "{err:?}"
    );
    let again = read().expect_err("no upgrade completes");
    assert_eq!(
        less_the_wait(&err),
        less_the_wait(&again),
        "one answer, two readings"
    );
});
