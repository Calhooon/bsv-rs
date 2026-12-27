#![cfg(test)]
use super::*;
use crate::auth::types::MessageType;
use crate::primitives::PrivateKey;
use serde_json::json;

// ---------- authMessage EVENT framing (byte-exact) ----------

/// A trivial sink that records the last encoded Engine.IO frame so a
/// test can assert the exact wire bytes produced by `Transport::send`.
#[derive(Clone, Default)]
struct CapturingSink {
    last: Arc<StdMutex<Option<String>>>,
}

impl SocketIoSink for CapturingSink {
    fn send_socketio(&self, pkt: &SocketIoPacket) -> std::result::Result<(), String> {
        let frame = EngineIoPacket::Message(pkt.encode()).encode();
        *self.last.lock().unwrap() = Some(frame);
        Ok(())
    }
}

#[tokio::test]
async fn send_emits_authmessage_event_on_default_namespace() {
    let sink = CapturingSink::default();
    let transport = SocketIoTransport::new(sink.clone());

    // A deterministic identity key so we can pin the wire bytes.
    let key =
        PrivateKey::from_hex("0000000000000000000000000000000000000000000000000000000000000001")
            .unwrap()
            .public_key();
    let msg = AuthMessage::new(MessageType::InitialRequest, key.clone());

    transport.send(&msg).await.unwrap();

    let frame = sink.last.lock().unwrap().clone().unwrap();
    // Engine.IO Message(4) + Socket.IO EVENT(2) on default ns.
    assert!(
        frame.starts_with("42[\"authMessage\","),
        "unexpected frame prefix: {frame}"
    );

    // Decode back through both layers and confirm the round-trip.
    let eio = EngineIoPacket::decode(&frame).unwrap();
    let payload = match eio {
        EngineIoPacket::Message(p) => p,
        other => panic!("expected Message, got {other:?}"),
    };
    let sio = SocketIoPacket::decode(&payload).unwrap();
    match sio {
        SocketIoPacket::Event { nsp, ack_id, data } => {
            assert_eq!(nsp, "/");
            assert_eq!(ack_id, None);
            assert_eq!(data[0], json!("authMessage"));
            let decoded: AuthMessage = serde_json::from_value(data[1].clone()).unwrap();
            assert_eq!(decoded.message_type, MessageType::InitialRequest);
            assert_eq!(decoded.identity_key.to_hex(), key.to_hex());
        }
        other => panic!("expected Event, got {other:?}"),
    }
}

#[tokio::test]
async fn send_authmessage_event_array_head_is_authmessage_literal() {
    // Pin the exact event-name literal the canonical TS emits:
    // `socket.emit('authMessage', message)` → data[0] == "authMessage".
    let sink = CapturingSink::default();
    let transport = SocketIoTransport::new(sink.clone());
    let key = PrivateKey::random().public_key();
    let msg = AuthMessage::new(MessageType::General, key);
    transport.send(&msg).await.unwrap();

    let frame = sink.last.lock().unwrap().clone().unwrap();
    let payload = match EngineIoPacket::decode(&frame).unwrap() {
        EngineIoPacket::Message(p) => p,
        other => panic!("expected Message, got {other:?}"),
    };
    match SocketIoPacket::decode(&payload).unwrap() {
        SocketIoPacket::Event { data, .. } => {
            assert_eq!(data[0].as_str(), Some("authMessage"));
        }
        other => panic!("expected Event, got {other:?}"),
    }
}

// ---------- {eventName, data} envelope (byte-exact vectors) ----------

#[test]
fn parse_app_event_decodes_joinroom_envelope() {
    let payload = br#"{"eventName":"joinRoom","data":"02abc...xyz-payment_inbox"}"#;
    let (event_name, data) = parse_app_event_payload(payload);
    assert_eq!(event_name, "joinRoom");
    assert_eq!(data, json!("02abc...xyz-payment_inbox"));
}

#[test]
fn parse_app_event_decodes_sendmessage_envelope() {
    let payload = br#"{"eventName":"sendMessage","data":{"roomId":"02abc-test","message":{"messageId":"h34","body":"hello"}}}"#;
    let (event_name, data) = parse_app_event_payload(payload);
    assert_eq!(event_name, "sendMessage");
    assert_eq!(
        data,
        json!({"roomId":"02abc-test","message":{"messageId":"h34","body":"hello"}})
    );
}

#[test]
fn parse_app_event_decodes_sendmessageack_with_room_suffix() {
    let payload = br#"{"eventName":"sendMessageAck-02abc-h34-test","data":{"status":"success","messageId":"h34"}}"#;
    let (event_name, data) = parse_app_event_payload(payload);
    assert_eq!(event_name, "sendMessageAck-02abc-h34-test");
    assert_eq!(data["status"], json!("success"));
    assert_eq!(data["messageId"], json!("h34"));
}

#[test]
fn parse_app_event_handles_empty_data() {
    let payload = br#"{"eventName":"authenticated","data":{}}"#;
    let (event_name, data) = parse_app_event_payload(payload);
    assert_eq!(event_name, "authenticated");
    assert_eq!(data, json!({}));
}

#[test]
fn parse_app_event_returns_empty_on_malformed_json() {
    let payload = b"this is not json";
    let (event_name, data) = parse_app_event_payload(payload);
    assert_eq!(event_name, "");
    assert_eq!(data, Value::Null);
}

#[test]
fn parse_app_event_returns_empty_on_missing_fields() {
    let payload = br#"{"foo":"bar"}"#;
    let (event_name, data) = parse_app_event_payload(payload);
    assert_eq!(event_name, "");
    assert_eq!(data, Value::Null);
}

#[test]
fn parse_app_event_handles_event_name_only() {
    let payload = br#"{"eventName":"someEvent"}"#;
    let (event_name, data) = parse_app_event_payload(payload);
    assert_eq!(event_name, "someEvent");
    assert_eq!(data, Value::Null);
}

#[test]
fn parse_app_event_byte_exact_against_ts_emit_vector() {
    let canonical_ts_bytes: &[u8] = b"{\"eventName\":\"sendMessage\",\"data\":{\"roomId\":\"abc-test\",\"message\":{\"messageId\":\"v1\",\"body\":\"hi\"}}}";
    let (event_name, data) = parse_app_event_payload(canonical_ts_bytes);
    assert_eq!(event_name, "sendMessage");
    assert_eq!(data["roomId"], json!("abc-test"));
    assert_eq!(data["message"]["messageId"], json!("v1"));
    assert_eq!(data["message"]["body"], json!("hi"));
}

#[test]
fn build_envelope_payload_joinroom_byte_exact() {
    let bytes = build_envelope_payload("joinRoom", &json!("02abc-test_inbox"));
    assert_eq!(
        bytes.as_slice(),
        b"{\"eventName\":\"joinRoom\",\"data\":\"02abc-test_inbox\"}".as_slice(),
    );
}

#[test]
fn build_envelope_payload_sendmessage_byte_exact() {
    // The wrapper's contract: `{"eventName":"<name>","data":<data verbatim>}`
    // with the OUTER keys in `eventName`-then-`data` declaration order
    // (the canonical JS `JSON.stringify({ eventName, data })` order).
    // The nested `data` object is serialized by `serde_json` verbatim;
    // we compose the expected vector from that serialization so the
    // assertion is independent of whether `serde_json`'s
    // `preserve_order` feature is active in the dependency graph.
    let data = json!({"roomId": "abc-test", "message": {"messageId": "v1", "body": "hi"}});
    let bytes = build_envelope_payload("sendMessage", &data);

    let mut expected = b"{\"eventName\":\"sendMessage\",\"data\":".to_vec();
    expected.extend_from_slice(&serde_json::to_vec(&data).unwrap());
    expected.push(b'}');

    assert_eq!(bytes, expected);
    // And the outer `eventName` key MUST come first (declaration order).
    assert!(bytes.starts_with(b"{\"eventName\":\"sendMessage\",\"data\":"));
}

#[test]
fn build_envelope_payload_leaveroom_byte_exact() {
    let bytes = build_envelope_payload("leaveRoom", &json!("02abc-test_inbox"));
    assert_eq!(
        bytes.as_slice(),
        b"{\"eventName\":\"leaveRoom\",\"data\":\"02abc-test_inbox\"}".as_slice(),
    );
}

#[test]
fn build_envelope_payload_empty_data_object() {
    let bytes = build_envelope_payload("authenticated", &json!({}));
    assert_eq!(
        bytes.as_slice(),
        b"{\"eventName\":\"authenticated\",\"data\":{}}".as_slice(),
    );
}

#[test]
fn build_envelope_payload_round_trips_through_parser() {
    let cases: Vec<(&str, Value)> = vec![
        ("joinRoom", json!("02abc-room")),
        (
            "sendMessage",
            json!({"roomId": "02abc-room", "message": {"messageId": "m1", "body": "hi"}}),
        ),
        ("leaveRoom", json!("02abc-room")),
        ("authenticated", json!({})),
        ("sendMessageAck-02abc-room", json!({"status": "success"})),
    ];
    for (name, data) in cases {
        let bytes = build_envelope_payload(name, &data);
        let (decoded_name, decoded_data) = parse_app_event_payload(&bytes);
        assert_eq!(decoded_name, name, "event_name round-trip for {name}");
        assert_eq!(decoded_data, data, "data round-trip for {name}");
    }
}

// ---------- inbound dispatch ----------

#[tokio::test]
async fn dispatch_routes_authmessage_event_to_callback() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    // A frame source that yields one authMessage EVENT then closes.
    struct OneShotFrames {
        frame: Option<EngineIoPacket>,
    }
    #[async_trait]
    impl SocketIoFrameSource for OneShotFrames {
        async fn recv_engineio(&mut self) -> std::result::Result<EngineIoPacket, String> {
            self.frame.take().ok_or_else(|| "closed".to_string())
        }
    }

    // Build the inbound frame: an authMessage EVENT carrying a General.
    let key = PrivateKey::random().public_key();
    let msg = AuthMessage::new(MessageType::General, key);
    let json = serde_json::to_value(&msg).unwrap();
    let sio = SocketIoPacket::Event {
        nsp: "/".into(),
        ack_id: None,
        data: vec![json!("authMessage"), json],
    };
    let frame = EngineIoPacket::Message(sio.encode());

    let count = Arc::new(AtomicUsize::new(0));
    let count_cb = count.clone();
    let callback: Arc<StdMutex<Option<Box<TransportCallback>>>> =
        Arc::new(StdMutex::new(Some(
            Box::new(
                move |_m: AuthMessage| -> std::pin::Pin<
                    Box<dyn std::future::Future<Output = Result<()>> + Send>,
                > {
                    let count_cb = count_cb.clone();
                    Box::pin(async move {
                        count_cb.fetch_add(1, Ordering::SeqCst);
                        Ok(())
                    })
                },
            ),
        )));

    let sink = CapturingSink::default();
    run_dispatch(OneShotFrames { frame: Some(frame) }, sink, callback).await;

    assert_eq!(count.load(Ordering::SeqCst), 1, "callback should fire once");
}

#[tokio::test]
async fn dispatch_replies_pong_to_ping() {
    // A frame source that yields one Ping then closes.
    struct PingThenClose {
        frame: Option<EngineIoPacket>,
    }
    #[async_trait]
    impl SocketIoFrameSource for PingThenClose {
        async fn recv_engineio(&mut self) -> std::result::Result<EngineIoPacket, String> {
            self.frame.take().ok_or_else(|| "closed".to_string())
        }
    }

    // A sink that records every engineio frame it is asked to send.
    #[derive(Clone, Default)]
    struct PongSink {
        sent: Arc<StdMutex<Vec<String>>>,
    }
    impl SocketIoSink for PongSink {
        fn send_socketio(&self, pkt: &SocketIoPacket) -> std::result::Result<(), String> {
            self.sent
                .lock()
                .unwrap()
                .push(EngineIoPacket::Message(pkt.encode()).encode());
            Ok(())
        }
        fn send_engineio(&self, pkt: &EngineIoPacket) -> std::result::Result<(), String> {
            self.sent.lock().unwrap().push(pkt.encode());
            Ok(())
        }
    }

    let sink = PongSink::default();
    let callback: Arc<StdMutex<Option<Box<TransportCallback>>>> = Arc::new(StdMutex::new(None));
    run_dispatch(
        PingThenClose {
            frame: Some(EngineIoPacket::Ping(String::new())),
        },
        sink.clone(),
        callback,
    )
    .await;

    let sent = sink.sent.lock().unwrap();
    assert_eq!(sent.len(), 1, "exactly one pong should be sent");
    assert_eq!(sent[0], "3", "pong frame for a bare ping is `3`");
}

// The inbound read class: the dispatch loop honours an idle read bound, so it
// drops the dispatch task and its owned read half once a relay sends no frame
// past the bound.

// A frame source that never yields a frame (a silent relay). It owns a guard;
// `run_dispatch` owns the source, so when the loop exits the source and its
// guard are dropped, releasing what was held.
struct SilentForever {
    _held: Arc<()>,
}
#[async_trait]
impl SocketIoFrameSource for SilentForever {
    async fn recv_engineio(&mut self) -> std::result::Result<EngineIoPacket, String> {
        std::future::pending::<()>().await;
        unreachable!("a silent relay never yields a frame")
    }
}

// A sink that does nothing (no frame ever arrives to answer).
#[derive(Clone, Default)]
struct NoopSink;
impl SocketIoSink for NoopSink {
    fn send_socketio(&self, _pkt: &SocketIoPacket) -> std::result::Result<(), String> {
        Ok(())
    }
    fn send_engineio(&self, _pkt: &EngineIoPacket) -> std::result::Result<(), String> {
        Ok(())
    }
}

#[tokio::test]
async fn a_silent_frame_source_releases_the_dispatch_at_the_idle_bound_1162() {
    let held = Arc::new(());
    let weak = Arc::downgrade(&held);
    let frames = SilentForever { _held: held };
    let callback: Arc<StdMutex<Option<Box<TransportCallback>>>> = Arc::new(StdMutex::new(None));

    // Before: the frame source (and its held guard) is alive.
    assert!(
        weak.upgrade().is_some(),
        "the read half is held before the bound"
    );

    // Run with a 1 s idle bound, wrapped in an outer guard so the result is
    // observed, not hung; the inner timer never fires early. On a copy that
    // carries no idle bound the loop is not released and the outer guard
    // elapses. The guard polls the dispatch before its own timer and bounds a
    // hang alone, 30 seconds against a 1 s idle bound, so a slow host does
    // not decide the verdict.
    let outcome = tokio::time::timeout(
        crate::util::TEST_HANG_GUARD,
        run_dispatch_with_idle_timeout_secs(frames, NoopSink, callback, 1),
    )
    .await;
    assert!(
        outcome.is_ok(),
        "the dispatch did not release at the idle bound within the window"
    );
    // After: the dispatch returned, dropping the owned frame source, so the
    // held read half is released.
    assert!(
        weak.upgrade().is_none(),
        "the read half is released once the dispatch exits at the idle bound"
    );
}

// A zero idle bound is a real bound, the timer's next tick, never "no bound": a
// dispatch built with it releases a silent frame source at the next tick.
#[tokio::test]
async fn a_zero_idle_bound_releases_the_dispatch_at_the_next_tick_1162() {
    let held = Arc::new(());
    let weak = Arc::downgrade(&held);
    let frames = SilentForever { _held: held };
    let callback: Arc<StdMutex<Option<Box<TransportCallback>>>> = Arc::new(StdMutex::new(None));

    assert!(
        weak.upgrade().is_some(),
        "the read half is held before the run"
    );

    // idle bound 0: the next tick. The guard polls the dispatch before its
    // own timer and bounds a hang alone, 30 seconds against the next tick,
    // so a slow host does not decide the verdict; on a copy that reads 0 as
    // "no bound" the dispatch is not released and the guard elapses.
    let outcome = tokio::time::timeout(
        crate::util::TEST_HANG_GUARD,
        run_dispatch_with_idle_timeout_secs(frames, NoopSink, callback, 0),
    )
    .await;
    assert!(
        outcome.is_ok(),
        "a zero idle bound did not release the dispatch at the next tick within the window"
    );
    assert!(
        weak.upgrade().is_none(),
        "the read half is released once the dispatch exits at the zero bound"
    );
}

#[test]
fn the_default_socketio_idle_bound_is_forty_five_seconds_1162() {
    assert_eq!(DEFAULT_SOCKETIO_IDLE_TIMEOUT_SECS, 45);
}

// `run_dispatch` (no bound named) holds a silent relay for the default bound
// and releases it there, on Tokio's paused clock: not before 45 s, by 46 s.
#[tokio::test(start_paused = true)]
async fn run_dispatch_releases_a_silent_source_at_the_default_bound_1162() {
    let held = Arc::new(());
    let weak = Arc::downgrade(&held);
    let callback: Arc<StdMutex<Option<Box<TransportCallback>>>> = Arc::new(StdMutex::new(None));
    let task = tokio::spawn(run_dispatch(
        SilentForever { _held: held },
        NoopSink,
        callback,
    ));
    tokio::time::sleep(std::time::Duration::from_secs(44)).await;
    assert!(
        weak.upgrade().is_some(),
        "released before the default bound"
    );
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    // Read before awaiting the task: awaiting it on a paused clock would let
    // the clock run on to whatever bound the dispatch holds.
    assert!(task.is_finished(), "not released at the default bound");
    task.await.unwrap();
    assert!(weak.upgrade().is_none(), "the read half is still held");
}

// A relay that pings every 400 ms (each frame inside a 1 s bound) for six pings
// keeps the dispatch past twice the bound; once it falls silent the dispatch is
// released at the bound. The timer is reset by each frame, not set once.
struct PingsThenSilent {
    left: u32,
    _held: Arc<()>,
}
#[async_trait]
impl SocketIoFrameSource for PingsThenSilent {
    async fn recv_engineio(&mut self) -> std::result::Result<EngineIoPacket, String> {
        if self.left == 0 {
            std::future::pending::<()>().await;
        }
        self.left -= 1;
        tokio::time::sleep(std::time::Duration::from_millis(400)).await;
        Ok(EngineIoPacket::Ping(String::new()))
    }
}

#[tokio::test(start_paused = true)]
async fn a_frame_inside_the_idle_bound_keeps_the_dispatch_1162() {
    let held = Arc::new(());
    let weak = Arc::downgrade(&held);
    let callback: Arc<StdMutex<Option<Box<TransportCallback>>>> = Arc::new(StdMutex::new(None));
    let frames = PingsThenSilent {
        left: 6,
        _held: held,
    };
    let task = tokio::spawn(run_dispatch_with_idle_timeout_secs(
        frames, NoopSink, callback, 1,
    ));
    // Six pings end at 2.4 s; a timer set once would have fired at 1 s.
    tokio::time::sleep(std::time::Duration::from_millis(2_000)).await;
    assert!(
        weak.upgrade().is_some(),
        "a relay sending inside the bound was dropped"
    );
    tokio::time::sleep(std::time::Duration::from_secs(10)).await;
    assert!(task.is_finished(), "a relay silent past the bound was kept");
    task.await.unwrap();
    assert!(weak.upgrade().is_none(), "the read half is still held");
}

// ---------- the event's name and place, as the dispatch reads them (#1335) ----------

// A frame source that gives the frames it was built with, then closes.
struct FramesThenClosed(std::collections::VecDeque<EngineIoPacket>);
#[async_trait]
impl SocketIoFrameSource for FramesThenClosed {
    async fn recv_engineio(&mut self) -> std::result::Result<EngineIoPacket, String> {
        self.0.pop_front().ok_or_else(|| String::from("closed"))
    }
}

// A General auth message as an event's argument.
fn general_message_argument_1335() -> Value {
    let key = PrivateKey::random().public_key();
    serde_json::to_value(AuthMessage::new(MessageType::General, key)).unwrap()
}

// How many times the dispatch hands the auth callback a message when its
// source gives one EVENT of these members on the default namespace and closes.
async fn callback_calls_for_event_1335(data: Vec<Value>) -> usize {
    let event = SocketIoPacket::Event {
        nsp: "/".into(),
        ack_id: None,
        data,
    };
    callback_calls_for_frame(event.encode()).await
}

// The same count for one Socket.IO frame given as its text.
async fn callback_calls_for_frame(frame: String) -> usize {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let frames = FramesThenClosed([EngineIoPacket::Message(frame)].into());
    let calls = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&calls);
    let on_message: Box<TransportCallback> = Box::new(move |_message| {
        counted.fetch_add(1, Ordering::SeqCst);
        Box::pin(std::future::ready(Ok(())))
    });
    run_dispatch(frames, NoopSink, Arc::new(StdMutex::new(Some(on_message)))).await;
    calls.load(Ordering::SeqCst)
}

// An event of any other name is no auth message, whatever it carries: a name
// that `authMessage` opens, a name that opens it, the name in another case,
// the name with a space beside it, the empty name.
#[tokio::test]
async fn an_event_of_another_name_never_reaches_the_auth_callback_1335() {
    let message = general_message_argument_1335();
    assert_eq!(
        callback_calls_for_event_1335(vec![json!("authMessage"), message.clone()]).await,
        1,
        "the argument of this test is no auth message, so it holds nothing"
    );
    for name in [
        "sendMessage",
        "authMessages",
        "authMessage2",
        "authMess",
        "auth",
        "a",
        "",
        "AuthMessage",
        "authmessage",
        "AUTHMESSAGE",
        " authMessage",
        "authMessage ",
        "authMessage\n",
    ] {
        assert_eq!(
            callback_calls_for_event_1335(vec![json!(name), message.clone()]).await,
            0,
            "an event named {name:?} reached the auth callback"
        );
    }
}

// The name is the event's first member and a text: `authMessage` standing
// after another head names nothing, and a head that is a number is no name.
#[tokio::test]
async fn the_name_is_read_at_the_events_head_alone_1335() {
    let message = general_message_argument_1335();
    for data in [
        vec![json!(7), message.clone()],
        vec![json!(7), message.clone(), json!("authMessage")],
        vec![json!("other"), message.clone(), json!("authMessage")],
        vec![json!("other"), json!("authMessage"), message.clone()],
    ] {
        assert_eq!(
            callback_calls_for_event_1335(data.clone()).await,
            0,
            "the event {data:?} reached the auth callback"
        );
    }
}

// The message is the member after the name: an `authMessage` with no argument
// is passed over, and members after the message are not read.
#[tokio::test]
async fn the_message_is_the_member_after_the_name_1335() {
    let message = general_message_argument_1335();
    assert_eq!(
        callback_calls_for_event_1335(vec![json!("authMessage")]).await,
        0,
        "an authMessage with no argument reached the auth callback"
    );
    assert_eq!(
        callback_calls_for_event_1335(vec![json!("authMessage"), json!("x"), message.clone()])
            .await,
        0,
        "a message after the first argument was read as the argument"
    );
    assert_eq!(
        callback_calls_for_event_1335(vec![json!("authMessage"), message, json!("x")]).await,
        1,
        "an authMessage with a member after its message was passed over"
    );
}

// ---------- the frames the decoder reads and the dispatch refuses (#1879) ----------

// An object whose first member name is the JSON reader's private member name
// for a raw value, its member the text `json`.
fn raw_value_object(json: &str) -> String {
    format!(
        r#"{{"$serde_json::private::RawValue":{}}}"#,
        Value::from(json)
    )
}

// The decoder takes an object keyed by the JSON reader's private member name
// for the value inside it, so it reads these frames as an `authMessage` that
// carries a message; the dispatch refuses each of them, wherever the object
// stands. The same frame with the value in the object's place is handed on.
#[tokio::test]
async fn a_frame_keyed_by_the_private_raw_value_name_is_refused_though_the_decoder_reads_it_1879() {
    let message = general_message_argument_1335();
    let text = message.to_string();
    let object = raw_value_object(&text);
    let escaped = object.replace("$serde", "\\u0024serde");
    let name = raw_value_object(r#""authMessage""#);
    let one = raw_value_object("1");

    for (frame, plain) in [
        // the event's name, the argument, the argument with its key escaped
        (
            format!("2[{name},{text}]"),
            format!(r#"2["authMessage",{text}]"#),
        ),
        (
            format!(r#"2["authMessage",{object}]"#),
            format!(r#"2["authMessage",{text}]"#),
        ),
        (
            format!(r#"2["authMessage",{escaped}]"#),
            format!(r#"2["authMessage",{text}]"#),
        ),
        // an argument after the message, and one inside a list there
        (
            format!(r#"2["authMessage",{text},{one}]"#),
            format!(r#"2["authMessage",{text},1]"#),
        ),
        (
            format!(r#"2["authMessage",{text},[{one}]]"#),
            format!(r#"2["authMessage",{text},[1]]"#),
        ),
    ] {
        assert_eq!(
            decoder_routes_authmessage(&frame).as_ref(),
            Some(&message),
            "{frame}: the decoder reads the message"
        );
        assert_eq!(callback_calls_for_frame(frame.clone()).await, 0, "{frame}");
        assert_eq!(decoder_routes_authmessage(&plain).as_ref(), Some(&message));
        assert_eq!(callback_calls_for_frame(plain.clone()).await, 1, "{plain}");
    }
}

// ---------- the dispatch reads the one argument, not a value of the frame ----------

// The dispatch finds the `authMessage` argument from the frame's text. No frame
// of this battery holds the JSON reader's private member name for a raw value
// (the section above has those), and on each the dispatch hands on the argument
// the decoder reads, or nothing where the decoder routes nothing.

// What the decoder routes to the dispatch callback for a Socket.IO frame: the
// second argument of an EVENT whose first argument is the `authMessage` string,
// or nothing (a non-authMessage EVENT, another packet type, or a refused frame).
fn decoder_routes_authmessage(frame: &str) -> Option<Value> {
    match SocketIoPacket::decode(frame) {
        Ok(SocketIoPacket::Event { data, .. })
            if data.len() >= 2 && data[0] == Value::String("authMessage".to_string()) =>
        {
            Some(data[1].clone())
        }
        _ => None,
    }
}

// One frame of the battery through both.
fn assert_dispatch_reads_what_the_decoder_routes(frame: &str) {
    let routed = decoder_routes_authmessage(frame);
    let read = codec::authmessage_event_arg(frame);
    match (&routed, &read) {
        (None, None) => {}
        (Some(argument), Some(raw)) => {
            let read_argument: Value =
                json::from_str(raw.get()).expect("the read argument re-reads as the decoder's value");
            assert_eq!(
                *argument, read_argument,
                "frame {frame:?}: the read argument is not the one the decoder routes"
            );
        }
        _ => panic!(
            "frame {frame:?}: the dispatch disagreed with the decoder (decoder routes {}, dispatch reads {})",
            routed.is_some(),
            read.is_some()
        ),
    }
}

#[test]
fn the_dispatch_reads_the_argument_the_decoder_routes() {
    // A well-formed authMessage EVENT built by this crate's own writer.
    let key = PrivateKey::random().public_key();
    let message = serde_json::to_value(AuthMessage::new(MessageType::General, key)).unwrap();
    let well_formed = SocketIoPacket::Event {
        nsp: "/".into(),
        ack_id: None,
        data: vec![json!("authMessage"), message],
    }
    .encode();

    let mut frames: Vec<String> = vec![
        well_formed,
        // Routed: an authMessage carrying each shape of second argument.
        r#"2["authMessage",null]"#.to_string(),
        r#"2["authMessage",123]"#.to_string(),
        r#"2["authMessage",-0]"#.to_string(),
        r#"2["authMessage","text"]"#.to_string(),
        r#"2["authMessage",{"a":1,"b":[2,3]}]"#.to_string(),
        r#"2["authMessage",[0,0,0,0]]"#.to_string(),
        // Routed with arguments after the message, which the decoder validates.
        r#"2["authMessage",{"x":1},99,"tail"]"#.to_string(),
        // Routed across a namespace and an ack id, as the decoder frames them.
        r#"2/room,["authMessage",5]"#.to_string(),
        r#"2017["authMessage",7]"#.to_string(),
        // Not routed: an authMessage with no second argument.
        r#"2["authMessage"]"#.to_string(),
        // Not routed: the head is not the authMessage string.
        r#"2["notAuthMessage",5]"#.to_string(),
        r#"2["authMessage ",5]"#.to_string(),
        r#"2[123,"authMessage",5]"#.to_string(),
        // Not routed: a reserved event name (the decoder refuses the frame).
        r#"2["connect",5]"#.to_string(),
        // Not routed: another Socket.IO packet type carrying the same bytes.
        r#"3["authMessage",5]"#.to_string(),
        r#"0["authMessage",5]"#.to_string(),
        // Refused by the decoder: a payload that is not an argument array.
        r#"2"authMessage""#.to_string(),
        r#"2{"authMessage":1}"#.to_string(),
        r#"2"#.to_string(),
        r#"2[]"#.to_string(),
        // Refused by the decoder: a number no double holds, in any argument
        // position.
        r#"2["authMessage",1e400]"#.to_string(),
        r#"2["authMessage",{"n":1e400}]"#.to_string(),
        r#"2["authMessage",1,1e400]"#.to_string(),
        // Refused by the decoder: a lone surrogate escape, in any position.
        r#"2["authMessage","\ud834"]"#.to_string(),
        r#"2["authMessage",1,"\ud834"]"#.to_string(),
        // Refused by the decoder: a truncated or non-JSON payload.
        r#"2["authMessage",]"#.to_string(),
        r#"2["authMessage",{]"#.to_string(),
    ];

    // Nesting around the recursion limit, built by this crate's writer, in
    // every argument position: the extractor must refuse a frame the decoder
    // refuses for depth and read one it reads, at the same boundary.
    for depth in [1usize, 50, 120, 125, 126, 127, 128, 129, 130, 200] {
        let nest = format!("{}0{}", "[".repeat(depth), "]".repeat(depth));
        frames.push(format!(r#"2["authMessage",{nest}]"#));
        frames.push(format!(r#"2["authMessage",1,{nest}]"#));
        frames.push(format!(r#"2[{nest},"authMessage",1]"#));
    }

    for frame in &frames {
        assert_dispatch_reads_what_the_decoder_routes(frame);
    }

    // At least one frame of the battery is actually routed, so the agreement is
    // not the empty one of two paths that both always refuse.
    assert!(
        frames
            .iter()
            .any(|f| decoder_routes_authmessage(f).is_some()),
        "the battery exercises at least one routed authMessage"
    );
}
