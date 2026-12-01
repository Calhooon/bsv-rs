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
    match result.unwrap_err() {
        Error::TransportError(msg) => {
            assert!(
                msg.contains("failed to connect"),
                "Error should mention connection failure, got: {}",
                msg
            );
        }
        other => panic!("Expected TransportError, got: {:?}", other),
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
// ceiling. Hermetic: an OS-assigned ephemeral loopback port, no network.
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
                        std::thread::sleep(std::time::Duration::from_secs(30));
                    });
                }
                Err(_) => break,
            }
        }
    });
    format!("ws://{addr}")
}

// With the bound removed from `connect` the call runs past the ceiling and
// the `tokio::time::timeout` guard trips.
#[tokio::test]
async fn the_websocket_connect_bounds_a_stalled_handshake_1162() {
    let url = spawn_ws_stall_server();
    let transport = WebSocketTransport::new(WebSocketTransportOptions::new(url))
        .expect("build transport")
        .with_connect_timeout_ms(300);
    let started = std::time::Instant::now();
    let bounded =
        tokio::time::timeout(std::time::Duration::from_secs(5), transport.connect()).await;
    assert!(
            bounded.is_ok(),
            "the WebSocket connect did not bound a stalled handshake within the ceiling (Elapsed): the bound did not fire"
        );
    assert_eq!(
        bounded.unwrap().unwrap_err(),
        Error::TransportError("WebSocket connect timed out after 300 ms".into()),
        "a stalled handshake must be a bounded transport error in the connect bound's words"
    );
    assert!(
        started.elapsed() < std::time::Duration::from_secs(5),
        "the bound did not fire before the ceiling"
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

// On a copy of the tree with the read bound removed from `receive_loop`, the
// loop is not released and the poll window below elapses. With the bound the
// loop drops the connection at the read deadline.
#[tokio::test]
async fn a_silent_server_releases_the_receive_task_at_the_read_deadline_1162() {
    let url = spawn_ws_silent_after_handshake_server();
    let transport = WebSocketTransport::new(
        WebSocketTransportOptions::new(url).with_read_deadline_secs(Some(1)),
    )
    .expect("build transport");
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
    // Poll under two seconds for the receive loop to drop the connection at
    // the 1 s read deadline (the server sends nothing). The timer never
    // fires early, so a release within this window is the deadline, not a
    // spurious drop; the window is the deadline plus a wide margin, so a
    // loaded host (a late task wake) cannot fail it.
    let started = std::time::Instant::now();
    let window = std::time::Duration::from_secs(10);
    loop {
        if transport.sink.lock().await.is_none() {
            break;
        }
        if started.elapsed() >= window {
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

// A loopback server that completes the handshake, sends a Ping every
// `every_ms` for `pings` times, then holds the connection open and silent.
fn spawn_ws_pinging_server(every_ms: u64, pings: u32) -> String {
    use futures_util::SinkExt;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener
        .set_nonblocking(true)
        .expect("nonblocking for tokio adoption");
    let addr = listener.local_addr().expect("local addr");
    tokio::spawn(async move {
        let listener =
            tokio::net::TcpListener::from_std(listener).expect("adopt loopback listener");
        if let Ok((stream, _)) = listener.accept().await {
            if let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await {
                for _ in 0..pings {
                    tokio::time::sleep(std::time::Duration::from_millis(every_ms)).await;
                    if ws.send(Message::Ping(Vec::new())).await.is_err() {
                        return;
                    }
                }
                futures_util::future::pending::<()>().await;
            }
        }
    });
    format!("ws://{addr}")
}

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

// The read deadline is reset by each inbound frame: a server pinging every
// 400 ms under a 1 s deadline keeps the connection for 2.5 s (a timer set once
// would drop it at 1 s), and once it falls silent the connection is dropped.
#[tokio::test]
async fn a_frame_inside_the_read_deadline_keeps_the_connection_1162() {
    let url = spawn_ws_pinging_server(400, 6);
    let transport = WebSocketTransport::new(
        WebSocketTransportOptions::new(url).with_read_deadline_secs(Some(1)),
    )
    .expect("build transport");
    transport.connect().await.expect("handshake");
    tokio::time::sleep(std::time::Duration::from_millis(2_000)).await;
    assert!(
        transport.sink.lock().await.is_some(),
        "a server sending inside the read deadline was dropped"
    );
    assert!(
        sink_cleared_within(&transport, std::time::Duration::from_secs(10)).await,
        "a server silent past the read deadline was kept"
    );
}

// The receive loop of an earlier connection, ending at its deadline, does not
// clear the sink of a later connection: a silent connection is replaced by a
// pinging one, and the silent one's deadline passes with the later sink kept.
#[tokio::test]
async fn an_old_receive_loop_does_not_drop_a_newer_connection_1162() {
    let silent = spawn_ws_silent_after_handshake_server();
    let first = WebSocketTransport::new(
        WebSocketTransportOptions::new(silent).with_read_deadline_secs(Some(1)),
    )
    .expect("build transport");
    first.connect().await.expect("first handshake");
    // A second connection on the same transport (as `send` makes after a send
    // error cleared the sink), to a server that keeps pinging.
    let pinging = spawn_ws_pinging_server(300, 40);
    let mut second = first;
    second.base_url = pinging;
    second.connect().await.expect("second handshake");
    // Past the silent connection's deadline: its loop has ended.
    tokio::time::sleep(std::time::Duration::from_millis(2_500)).await;
    assert!(
        second.sink.lock().await.is_some(),
        "the earlier connection's receive loop cleared the later connection's sink"
    );
}
