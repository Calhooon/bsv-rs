#![cfg(all(test, feature = "websocket"))]
#![allow(clippy::unwrap_used, clippy::expect_used)] // test code (#134), incl. the loopback helpers
use super::*;

#[test]
fn test_new_with_valid_ws_url() {
    let transport = WebSocketTransport::new(WebSocketTransportOptions {
        base_url: "ws://localhost:8080".to_string(),
        read_deadline_secs: None,
    });
    assert!(transport.is_ok());
    let t = transport.unwrap();
    assert_eq!(t.base_url(), "ws://localhost:8080");
}

#[test]
fn test_new_with_valid_wss_url() {
    let transport = WebSocketTransport::new(WebSocketTransportOptions {
        base_url: "wss://example.com/ws".to_string(),
        read_deadline_secs: Some(60),
    });
    assert!(transport.is_ok());
    let t = transport.unwrap();
    assert_eq!(t.base_url(), "wss://example.com/ws");
    assert_eq!(t.read_deadline_secs(), 60);
}

#[test]
fn test_new_with_empty_url_returns_error() {
    let result = WebSocketTransport::new(WebSocketTransportOptions {
        base_url: String::new(),
        read_deadline_secs: None,
    });
    assert!(result.is_err());
    match result.unwrap_err() {
        Error::TransportError(msg) => {
            assert!(msg.contains("base_url is required"));
        }
        other => panic!("expected TransportError, got: {:?}", other),
    }
}

#[test]
fn test_new_with_http_url_returns_error() {
    let result = WebSocketTransport::new(WebSocketTransportOptions {
        base_url: "http://example.com".to_string(),
        read_deadline_secs: None,
    });
    assert!(result.is_err());
    match result.unwrap_err() {
        Error::TransportError(msg) => {
            assert!(msg.contains("ws://") || msg.contains("wss://"));
        }
        other => panic!("expected TransportError, got: {:?}", other),
    }
}

#[test]
fn test_new_with_https_url_returns_error() {
    let result = WebSocketTransport::new(WebSocketTransportOptions {
        base_url: "https://example.com".to_string(),
        read_deadline_secs: None,
    });
    assert!(result.is_err());
}

#[test]
fn test_new_with_invalid_scheme_returns_error() {
    let result = WebSocketTransport::new(WebSocketTransportOptions {
        base_url: "ftp://example.com".to_string(),
        read_deadline_secs: None,
    });
    assert!(result.is_err());
}

#[test]
fn test_default_read_deadline() {
    let transport = WebSocketTransport::new(WebSocketTransportOptions {
        base_url: "ws://localhost:8080".to_string(),
        read_deadline_secs: None,
    })
    .unwrap();
    assert_eq!(transport.read_deadline_secs(), 30);
}

#[test]
fn test_zero_read_deadline_defaults_to_30() {
    let transport = WebSocketTransport::new(WebSocketTransportOptions {
        base_url: "ws://localhost:8080".to_string(),
        read_deadline_secs: Some(0),
    })
    .unwrap();
    assert_eq!(transport.read_deadline_secs(), 30);
}

#[test]
fn test_custom_read_deadline() {
    let transport = WebSocketTransport::new(WebSocketTransportOptions {
        base_url: "ws://localhost:8080".to_string(),
        read_deadline_secs: Some(120),
    })
    .unwrap();
    assert_eq!(transport.read_deadline_secs(), 120);
}

#[test]
fn test_ws_url_without_host_returns_error() {
    let result = WebSocketTransport::new(WebSocketTransportOptions {
        base_url: "ws://".to_string(),
        read_deadline_secs: None,
    });
    assert!(result.is_err());
}

#[tokio::test]
async fn test_on_data_callback_registration() {
    let transport = WebSocketTransport::new(WebSocketTransportOptions {
        base_url: "ws://localhost:9999".to_string(),
        read_deadline_secs: None,
    })
    .unwrap();

    // Register a callback via set_callback
    transport.set_callback(Box::new(|_msg| Box::pin(async move { Ok(()) })));

    // Wait for the spawned task to complete
    tokio::time::sleep(tokio::time::Duration::from_millis(10)).await;

    // Verify callback was registered
    let cbs = transport.on_data_callbacks.read().await;
    assert_eq!(cbs.len(), 1);
}

#[tokio::test]
async fn test_clear_callback() {
    let transport = WebSocketTransport::new(WebSocketTransportOptions {
        base_url: "ws://localhost:9999".to_string(),
        read_deadline_secs: None,
    })
    .unwrap();

    // Register a callback
    transport.set_callback(Box::new(|_msg| Box::pin(async move { Ok(()) })));
    tokio::time::sleep(tokio::time::Duration::from_millis(10)).await;

    // Clear callbacks
    transport.clear_callback();
    tokio::time::sleep(tokio::time::Duration::from_millis(10)).await;

    let cbs = transport.on_data_callbacks.read().await;
    assert_eq!(cbs.len(), 0);
}

#[tokio::test]
async fn test_send_without_callback_returns_error() {
    let transport = WebSocketTransport::new(WebSocketTransportOptions {
        base_url: "ws://localhost:9999".to_string(),
        read_deadline_secs: None,
    })
    .unwrap();

    let msg = AuthMessage::new(
        crate::auth::types::MessageType::InitialRequest,
        crate::primitives::PrivateKey::random().public_key(),
    );

    let result = transport.send(&msg).await;
    assert!(result.is_err());
    match result.unwrap_err() {
        Error::TransportError(msg) => {
            assert!(msg.contains("no handler registered"));
        }
        other => panic!("expected TransportError, got: {:?}", other),
    }
}

#[test]
fn test_debug_format() {
    let transport = WebSocketTransport::new(WebSocketTransportOptions {
        base_url: "ws://localhost:8080".to_string(),
        read_deadline_secs: Some(45),
    })
    .unwrap();

    let debug = format!("{:?}", transport);
    assert!(debug.contains("WebSocketTransport"));
    assert!(debug.contains("ws://localhost:8080"));
    assert!(debug.contains("45"));
}

#[test]
fn test_url_parse_check_valid() {
    assert!(url_parse_check("ws://localhost:8080").is_ok());
    assert!(url_parse_check("wss://example.com/path").is_ok());
    assert!(url_parse_check("ws://192.168.1.1:3000/ws").is_ok());
}

#[test]
fn test_url_parse_check_empty_host() {
    assert!(url_parse_check("ws://").is_err());
    assert!(url_parse_check("wss://").is_err());
}

#[test]
fn test_url_parse_check_invalid_scheme() {
    assert!(url_parse_check("http://example.com").is_err());
}

#[test]
fn test_url_with_trailing_slash() {
    // WebSocket transport should accept URLs with trailing slashes
    let transport = WebSocketTransport::new(WebSocketTransportOptions {
        base_url: "ws://localhost:8080/".to_string(),
        read_deadline_secs: None,
    })
    .unwrap();
    // The URL is stored as-is (no trailing slash stripping for WebSocket)
    assert_eq!(transport.base_url(), "ws://localhost:8080/");
}

#[test]
fn test_url_with_path_and_trailing_slash() {
    let transport = WebSocketTransport::new(WebSocketTransportOptions {
        base_url: "wss://example.com/ws/auth/".to_string(),
        read_deadline_secs: Some(45),
    })
    .unwrap();
    assert_eq!(transport.base_url(), "wss://example.com/ws/auth/");
    assert_eq!(transport.read_deadline_secs(), 45);
}

#[tokio::test]
async fn test_send_with_callback_but_no_connection_triggers_connect_error() {
    // Register a callback so the "no handler" check passes, then send.
    // This should attempt to connect to a non-existent server and fail.
    let transport = WebSocketTransport::new(WebSocketTransportOptions {
        base_url: "ws://127.0.0.1:1".to_string(), // Port 1 is almost certainly not listening
        read_deadline_secs: Some(5),
    })
    .unwrap();

    // Register a callback
    transport.set_callback(Box::new(|_msg| Box::pin(async move { Ok(()) })));

    // Wait for the spawned task to register the callback
    tokio::time::sleep(tokio::time::Duration::from_millis(50)).await;

    let msg = AuthMessage::new(
        crate::auth::types::MessageType::InitialRequest,
        crate::primitives::PrivateKey::random().public_key(),
    );

    // Sending should trigger a connection attempt which fails
    let result = transport.send(&msg).await;
    assert!(result.is_err(), "Sending to unreachable server should fail");
    // A connection never made left no byte of the message (#98)
    match result.unwrap_err() {
        Error::TransportFault {
            fault: crate::TransportFault::NeverSent,
            status: None,
            detail,
        } => {
            assert!(
                detail.contains("failed to connect"),
                "Error should mention connection failure, got: {}",
                detail
            );
        }
        other => panic!("Expected a NeverSent TransportFault, got: {:?}", other),
    }
}

#[test]
fn test_read_deadline_one_second() {
    let transport = WebSocketTransport::new(WebSocketTransportOptions {
        base_url: "ws://localhost:8080".to_string(),
        read_deadline_secs: Some(1),
    })
    .unwrap();
    assert_eq!(transport.read_deadline_secs(), 1);
}

#[test]
fn test_constructor_with_port_and_path() {
    let transport = WebSocketTransport::new(WebSocketTransportOptions {
        base_url: "ws://192.168.1.100:3000/v1/ws".to_string(),
        read_deadline_secs: Some(60),
    })
    .unwrap();
    assert_eq!(transport.base_url(), "ws://192.168.1.100:3000/v1/ws");
    assert_eq!(transport.read_deadline_secs(), 60);
}

#[tokio::test]
async fn test_multiple_callbacks_registered() {
    let transport = WebSocketTransport::new(WebSocketTransportOptions {
        base_url: "ws://localhost:9999".to_string(),
        read_deadline_secs: None,
    })
    .unwrap();

    // Register two callbacks
    transport.set_callback(Box::new(|_msg| Box::pin(async move { Ok(()) })));
    transport.set_callback(Box::new(|_msg| Box::pin(async move { Ok(()) })));

    tokio::time::sleep(tokio::time::Duration::from_millis(50)).await;

    let cbs = transport.on_data_callbacks.read().await;
    assert_eq!(cbs.len(), 2, "Should support multiple concurrent callbacks");
}

// The outward-request class: the connect handshake is bounded (a default and
// a raisable knob), so the connect resolves as a bounded transport error once
// a server is this slow to complete the WebSocket upgrade.

#[test]
fn the_default_websocket_connect_timeout_is_thirty_seconds_1162() {
    assert_eq!(DEFAULT_WEBSOCKET_CONNECT_TIMEOUT_MS, 30_000);
    let t = WebSocketTransport::new(WebSocketTransportOptions::new("ws://localhost:8080"))
        .expect("build");
    assert_eq!(t.connect_timeout_ms(), 30_000);
    assert!(format!("{t:?}").contains("connect_timeout_ms: 30000"));
    let t = t.with_connect_timeout_ms(1234);
    assert_eq!(t.connect_timeout_ms(), 1234);
    // `0` is the timer's next tick (never "no bound"), like the other doors.
    assert_eq!(t.with_connect_timeout_ms(0).connect_timeout_ms(), 0);
}

// A loopback TCP server that accepts the connection, reads the WebSocket
// upgrade request and never answers, holding the handshake far past the
// ceiling (an hour, so a slow host cannot see it answer). Hermetic: an
// OS-assigned ephemeral loopback port, no network.
fn spawn_ws_stall_server() -> String {
    use std::io::Read;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    let addr = listener.local_addr().expect("local addr");
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            match stream {
                Ok(mut s) => {
                    std::thread::spawn(move || {
                        let mut buf = [0u8; 1024];
                        let _ = s.read(&mut buf); // read the upgrade, answer nothing
                        std::thread::sleep(std::time::Duration::from_secs(3_600));
                    });
                }
                Err(_) => break,
            }
        }
    });
    format!("ws://{addr}")
}

// With the bound removed from `connect` the call runs past the ceiling and
// the `tokio::time::timeout` guard trips. The guard polls the connect before
// its own timer and bounds a hang alone, ten minutes against a 300 ms connect
// bound, so a slow host does not decide the verdict.
#[tokio::test]
async fn the_websocket_connect_bounds_a_stalled_handshake_1162() {
    let url = spawn_ws_stall_server();
    let transport = WebSocketTransport::new(WebSocketTransportOptions::new(url))
        .expect("build transport")
        .with_connect_timeout_ms(300);
    let bounded = tokio::time::timeout(NO_ANSWER_GUARD, transport.connect()).await;
    assert!(
            bounded.is_ok(),
            "the WebSocket connect did not bound a stalled handshake within the ceiling (Elapsed): the bound did not fire"
        );
    assert_eq!(
        bounded.unwrap().unwrap_err(),
        Error::TransportFault {
            fault: crate::TransportFault::NeverSent,
            status: None,
            detail: "WebSocket connect timed out after 300 ms".into(),
        },
        "a stalled handshake must be a bounded transport fault in the connect bound's words (#98)"
    );
}

// The inbound read class: the background receive loop honours the documented
// read deadline, so the loop drops the connection once the deadline elapses
// with no inbound frame.

// A loopback server that completes the WebSocket handshake and then holds
// the connection open, sending nothing and never closing. Hermetic: an
// OS-assigned ephemeral loopback port, no network.
fn spawn_ws_silent_after_handshake_server() -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener
        .set_nonblocking(true)
        .expect("nonblocking for tokio adoption");
    let addr = listener.local_addr().expect("local addr");
    tokio::spawn(async move {
        let listener =
            tokio::net::TcpListener::from_std(listener).expect("adopt loopback listener");
        if let Ok((stream, _)) = listener.accept().await {
            if let Ok(ws) = tokio_tungstenite::accept_async(stream).await {
                // Handshake complete: hold the connection and send nothing.
                let _ws = ws;
                futures_util::future::pending::<()>().await;
            }
        }
    });
    format!("ws://{addr}")
}

/// How long a test waits for a connection to be dropped before it fails as
/// an answer that never came: it bounds a hang and decides no verdict.
const NO_ANSWER_GUARD: std::time::Duration = std::time::Duration::from_secs(600);

/// The connect bound of a test whose verdict is the connection's, not the
/// connect's: a day, so the host's pace does not decide it.
const NO_CONNECT_BOUND_MS: u64 = 24 * 60 * 60 * 1_000;

// On a copy of the tree with the read bound removed from `receive_loop`, the
// loop is not released and the ten-minute guard below trips. With the bound
// the loop drops the connection at the read deadline.
#[tokio::test]
async fn a_silent_server_releases_the_receive_task_at_the_read_deadline_1162() {
    let url = spawn_ws_silent_after_handshake_server();
    let transport = WebSocketTransport::new(
        WebSocketTransportOptions::new(url).with_read_deadline_secs(Some(1)),
    )
    .expect("build transport")
    .with_connect_timeout_ms(NO_CONNECT_BOUND_MS);
    // connect() completes the handshake and spawns the background receive
    // loop; the write half (sink) is stored.
    transport
        .connect()
        .await
        .expect("the loopback server completes the handshake");
    // Before: the connection is established and the sink is held.
    assert!(
        transport.sink.lock().await.is_some(),
        "the connection is established and the sink is stored"
    );
    // Poll for the receive loop to drop the connection at the 1 s read
    // deadline (the server sends nothing). The timer never fires early, so a
    // release here is the deadline, not a spurious drop; the guard bounds a
    // hang alone, so a loaded host (a late task wake) cannot fail it.
    let started = std::time::Instant::now();
    loop {
        if transport.sink.lock().await.is_none() {
            break;
        }
        if started.elapsed() >= NO_ANSWER_GUARD {
            panic!("the receive loop did not release the connection at the read deadline");
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert!(
        started.elapsed() >= std::time::Duration::from_millis(950),
        "the bound fired early"
    );
    // After: the deadline elapsed and the sink was cleared (released).
    assert!(
        transport.sink.lock().await.is_none(),
        "the receive loop cleared the sink at the read deadline"
    );
}

/// A loopback server on a thread and a runtime of its own that completes the
/// handshake and sends a Ping every `every_ms` until it is told to stop, then
/// holds the connection open and silent. Its own thread keeps it sending
/// while the test's thread waits for the host; the longest time it went
/// without a Ping is kept, so a test can tell a host that held the server
/// itself silent past a deadline from a connection dropped while frames came.
struct PingingServer {
    url: String,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    longest_gap_us: std::sync::Arc<std::sync::atomic::AtomicU64>,
    started: std::time::Instant,
    last_ping_us: std::sync::Arc<std::sync::atomic::AtomicU64>,
}

impl PingingServer {
    fn spawn(every_ms: u64) -> Self {
        use std::sync::atomic::Ordering;
        use std::sync::Arc;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        listener
            .set_nonblocking(true)
            .expect("nonblocking for tokio adoption");
        let addr = listener.local_addr().expect("local addr");
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let longest_gap_us = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let started = std::time::Instant::now();
        let last_ping_us = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let (stopped, gap, seen) = (stop.clone(), longest_gap_us.clone(), last_ping_us.clone());
        let since_start = move || u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("the server's runtime");
            runtime.block_on(async move {
                use futures_util::SinkExt;
                let listener =
                    tokio::net::TcpListener::from_std(listener).expect("adopt loopback listener");
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await else {
                    return;
                };
                seen.store(since_start(), Ordering::SeqCst);
                let mut last = std::time::Instant::now();
                while !stopped.load(Ordering::SeqCst) {
                    tokio::time::sleep(std::time::Duration::from_millis(every_ms)).await;
                    if stopped.load(Ordering::SeqCst) {
                        break;
                    }
                    if ws.send(Message::Ping(Default::default())).await.is_err() {
                        return;
                    }
                    let now = std::time::Instant::now();
                    let waited =
                        u64::try_from(now.duration_since(last).as_micros()).unwrap_or(u64::MAX);
                    gap.fetch_max(waited, Ordering::SeqCst);
                    seen.store(since_start(), Ordering::SeqCst);
                    last = now;
                }
                futures_util::future::pending::<()>().await;
            });
        });
        Self {
            url: format!("ws://{addr}"),
            stop,
            longest_gap_us,
            started,
            last_ping_us,
        }
    }

    /// The longest time the server went without sending a Ping so far, the
    /// time since its last Ping included.
    fn longest_gap(&self) -> std::time::Duration {
        use std::sync::atomic::Ordering;
        let now = u64::try_from(self.started.elapsed().as_micros()).unwrap_or(u64::MAX);
        let open = now.saturating_sub(self.last_ping_us.load(Ordering::SeqCst));
        std::time::Duration::from_micros(self.longest_gap_us.load(Ordering::SeqCst).max(open))
    }

    /// Stops the Pings; the connection stays open and silent.
    fn fall_silent(&self) {
        self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

/// How many times a test of a connection kept by Pings is run before it
/// fails for a host that never let the server send once a deadline: a run in
/// which the server itself went silent for a whole deadline says nothing of
/// the receive loop and is run again.
const KEPT_ATTEMPTS: u32 = 5;

async fn sink_cleared_within(transport: &WebSocketTransport, window: std::time::Duration) -> bool {
    let started = std::time::Instant::now();
    while started.elapsed() < window {
        if transport.sink.lock().await.is_none() {
            return true;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    false
}

// The read deadline is reset by each inbound message or control frame: a server pinging every
// 100 ms under a 1 s deadline keeps the connection past two deadlines (a timer
// set once would drop it at 1 s), and once it falls silent the connection is
// dropped. The server pings from a thread of its own until it is told to
// stop, so a host that holds the test's thread back does not make it fall
// silent; a run in which the server's own longest gap reached the deadline
// tested nothing and is run again.
#[tokio::test]
async fn a_frame_inside_the_read_deadline_keeps_the_connection_1162() {
    let deadline = std::time::Duration::from_secs(1);
    for _ in 0..KEPT_ATTEMPTS {
        let server = PingingServer::spawn(100);
        let transport = WebSocketTransport::new(
            WebSocketTransportOptions::new(server.url.clone()).with_read_deadline_secs(Some(1)),
        )
        .expect("build transport")
        .with_connect_timeout_ms(NO_CONNECT_BOUND_MS);
        transport.connect().await.expect("handshake");
        tokio::time::sleep(std::time::Duration::from_millis(2_500)).await;
        let kept = transport.sink.lock().await.is_some();
        let gap = server.longest_gap();
        server.fall_silent();
        if !kept && gap >= deadline {
            continue;
        }
        assert!(
            kept,
            "a server sending inside the read deadline was dropped (its longest gap {gap:?})"
        );
        assert!(
            sink_cleared_within(&transport, NO_ANSWER_GUARD).await,
            "a server silent past the read deadline was kept"
        );
        return;
    }
    panic!("the host never let the server ping once a second in {KEPT_ATTEMPTS} runs");
}

// The receive loop of an earlier connection, ending at its deadline, does not
// clear the sink of a later connection: a silent connection is replaced by a
// pinging one, and the silent one's deadline passes with the later sink kept.
// The later server pings from a thread of its own, as above.
#[tokio::test]
async fn an_old_receive_loop_does_not_drop_a_newer_connection_1162() {
    let deadline = std::time::Duration::from_secs(1);
    for _ in 0..KEPT_ATTEMPTS {
        let silent = spawn_ws_silent_after_handshake_server();
        let first = WebSocketTransport::new(
            WebSocketTransportOptions::new(silent).with_read_deadline_secs(Some(1)),
        )
        .expect("build transport")
        .with_connect_timeout_ms(NO_CONNECT_BOUND_MS);
        first.connect().await.expect("first handshake");
        // A second connection on the same transport (as `send` makes after a
        // send error cleared the sink), to a server that keeps pinging, each
        // ping a tenth of the deadline.
        let pinging = PingingServer::spawn(100);
        let mut second = first;
        second.base_url = pinging.url.clone();
        second.connect().await.expect("second handshake");
        // Past the silent connection's deadline: its loop has ended.
        tokio::time::sleep(std::time::Duration::from_millis(2_500)).await;
        let kept = second.sink.lock().await.is_some();
        let gap = pinging.longest_gap();
        pinging.fall_silent();
        if !kept && gap >= deadline {
            continue;
        }
        assert!(
            kept,
            "the earlier connection's receive loop cleared the later connection's sink (the server's longest gap {gap:?})"
        );
        return;
    }
    panic!("the host never let the server ping once a second in {KEPT_ATTEMPTS} runs");
}

// The class of a failed frame write (#98): a write the library refused
// before any byte left wrote nothing (a connection already closed, a write
// after this side closed, a full write buffer, a frame past the size the
// library takes); any other failure may follow part of the frame, as the
// Socket.IO sink's failure is read.
#[test]
fn a_frame_write_on_a_closed_connection_is_never_sent_98() {
    use tokio_tungstenite::tungstenite::error::{CapacityError, ProtocolError};
    use tokio_tungstenite::tungstenite::Error as WsError;
    for e in [
        WsError::AlreadyClosed,
        WsError::ConnectionClosed,
        WsError::Protocol(ProtocolError::SendAfterClosing),
        WsError::WriteBufferFull(Box::new(Message::Text(Default::default()))),
        WsError::Capacity(CapacityError::MessageTooLong {
            size: 2,
            max_size: 1,
        }),
    ] {
        let err = send_error(&e);
        assert_eq!(
            err.transport_fault(),
            Some(crate::TransportFault::NeverSent)
        );
        assert!(
            matches!(&err, Error::TransportFault { status: None, detail, .. }
                if detail.starts_with("failed to send WebSocket message: ")),
            "{err:?}"
        );
    }
}

#[test]
fn a_frame_write_failing_on_the_way_may_have_been_received_98() {
    use tokio_tungstenite::tungstenite::Error as WsError;
    let reset = WsError::Io(std::io::Error::from(std::io::ErrorKind::ConnectionReset));
    let err = send_error(&reset);
    assert_eq!(
        err.transport_fault(),
        Some(crate::TransportFault::MayHaveBeenReceived)
    );
    assert!(
        matches!(&err, Error::TransportFault { status: None, detail, .. }
            if detail.starts_with("failed to send WebSocket message: ")),
        "{err:?}"
    );
}

// A connection that a receive loop dropped between the connect and the write
// left no byte of the message (#98): the send's own tail, `write_frame`, over
// no sink.
#[tokio::test]
async fn a_connection_dropped_before_the_write_is_never_sent_98() {
    let err = write_frame(&mut None, String::new()).await.unwrap_err();
    assert_eq!(
        err,
        Error::TransportFault {
            fault: crate::TransportFault::NeverSent,
            status: None,
            detail: "WebSocket connection not available".into(),
        }
    );
}

// The send door itself answers the frame-write class (#98): a write on a
// sink this side already closed is a transport fault in the send's words,
// no byte of the frame having left, and the connection is dropped, so the
// next send connects again.
#[tokio::test]
async fn a_send_whose_frame_write_fails_answers_the_fault_and_drops_the_connection_98() {
    use futures_util::SinkExt;
    // The verdict is the failed write's, not the connect's: the connect waits
    // under a bound of a day, so the host's pace does not decide it.
    let transport = WebSocketTransport::new(WebSocketTransportOptions::new(
        spawn_ws_silent_after_handshake_server(),
    ))
    .expect("build transport")
    .with_connect_timeout_ms(NO_CONNECT_BOUND_MS);
    transport.set_callback(Box::new(|_msg| Box::pin(async move { Ok(()) })));
    tokio::time::sleep(tokio::time::Duration::from_millis(50)).await;
    transport.connect().await.expect("handshake");
    transport
        .sink
        .lock()
        .await
        .as_mut()
        .expect("a sink after the handshake")
        .close()
        .await
        .expect("close the sink");
    let msg = AuthMessage::new(
        crate::auth::types::MessageType::InitialRequest,
        crate::primitives::PrivateKey::random().public_key(),
    );
    let err = transport.send(&msg).await.unwrap_err();
    assert!(
        matches!(&err, Error::TransportFault { status: None, detail, .. }
            if detail.starts_with("failed to send WebSocket message: ")),
        "{err:?}"
    );
    assert_eq!(
        err.transport_fault(),
        Some(crate::TransportFault::NeverSent),
        "{err:?}"
    );
    assert!(
        transport.sink.lock().await.is_none(),
        "a failed frame write keeps the connection"
    );
}

// A request the transport cannot form is no fault of the way (#98), as a
// request reqwest cannot build is none at the HTTP doors: a URL that passes
// the constructor's scheme check and that the library cannot request stays
// `TransportError` in the connect's words.
#[tokio::test]
async fn a_url_the_library_cannot_request_is_no_fault_98() {
    let transport =
        WebSocketTransport::new(WebSocketTransportOptions::new("ws://exa mple")).expect("build");
    transport.set_callback(Box::new(|_msg| Box::pin(async move { Ok(()) })));
    tokio::time::sleep(tokio::time::Duration::from_millis(50)).await;
    let err = transport.connect().await.unwrap_err();
    assert!(
        matches!(&err, Error::TransportError(detail)
            if detail.starts_with("failed to connect to WebSocket: ")),
        "{err:?}"
    );
    assert_eq!(err.transport_fault(), None);
}

// A URL error the library answers after the request is formed stays the
// transport's own refusal, never a fault of the way (#98): the class of the
// connect's `Url` arm read directly, which the door's test above reaches
// only through the library's request builder.
#[test]
fn a_url_error_at_the_connect_stays_a_transport_error_98() {
    use tokio_tungstenite::tungstenite::error::UrlError;
    use tokio_tungstenite::tungstenite::Error as WsError;
    let err = connect_error(&WsError::Url(UrlError::NoHostName));
    assert!(
        matches!(&err, Error::TransportError(d)
            if d.starts_with("failed to connect to WebSocket: ")),
        "{err:?}"
    );
    assert_eq!(err.transport_fault(), None);
}
