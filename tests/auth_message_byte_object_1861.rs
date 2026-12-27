//! The two byte members of an authentication message, `payload` and
//! `signature`, read what the reference's transport reads (#1861): an array of
//! byte numbers, or the object `JSON.stringify` writes of a `Uint8Array`,
//! `{"0":1,"1":2}`.
//!
//! The reference passes both members of a handshake reply through its reader of
//! a named byte field (`ts-stack@edf6e03`
//! `packages/sdk/src/auth/transports/SimplifiedFetchTransport.ts:158-162`,
//! `normalizeBRC100ByteFields` over `['payload', 'signature']`,
//! `packages/sdk/src/wallet/BRC100ByteEncoding.ts:126-144`), which reads a
//! member as the wallet wire's byte members are read (`:45-86`) and an object
//! of no key as the empty byte sequence (`:134-141`). Every transport of this
//! crate that reads a message from JSON reads it into `AuthMessage`, whose one
//! reader holds both members: [`PLACES`] lists them, and the last test holds
//! the list against the source.
//!
//! The rows are those recorded for #1859 from the reference's own function
//! (`tests/vectors/wallet_byte_object_1859.json`).
#![cfg(feature = "auth")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // Test assertions.

use bsv_rs::auth::AuthMessage;
use serde::Deserialize;
use serde_json::Value;

#[path = "support/raw_bytes_1859.rs"]
mod raw_bytes;
#[path = "support/wallet_byte_object_1859.rs"]
mod recorded;

const KEY: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
const MEMBERS: [&str; 2] = ["payload", "signature"];

/// Every place this crate reads an authentication message from JSON: the
/// transport, its file and the line that reads. Each reads into `AuthMessage`,
/// so each takes at both members what the type's one reader takes.
const PLACES: [(&str, &str, &str); 3] = [
    (
        "HTTP, the reply to a handshake message",
        "src/auth/transports/http/handshake.rs",
        "let message = json::from_str(&text).map_err(|error| {",
    ),
    (
        "WebSocket, a text or binary frame",
        "src/auth/transports/websocket_transport.rs",
        "let auth_message: AuthMessage = match json::from_str(&text) {",
    ),
    (
        "Socket.IO, the argument of an authMessage event",
        "src/auth/transports/socketio/mod.rs",
        "let Ok(auth_msg) = json::from_str::<AuthMessage>(arg1.get()) else {",
    ),
];

/// Every file under `src/auth` that reads JSON, tests aside, with its count of
/// reads: the three of [`PLACES`], and those that read no message.
const JSON_READS: [(&str, usize, &str); 7] = [
    ("src/auth/clients/payment_wait.rs", 1, "a 503 answer's body"),
    (
        "src/auth/transports/http/handshake.rs",
        3,
        "a message; a header's requested certificates, twice",
    ),
    (
        // count 1 -> 3: `authmessage_event_arg` reads the frame's whole argument
        // array for its verdict (`DispatchHead`, through the one reader) before it
        // slices `data[1]`, beside `decode_event_args_text`'s read of the arguments;
        // `number_name_has_a_meaning` reads a fixed text, never a frame's.
        "src/auth/transports/socketio/codec.rs",
        3,
        "a fixed text; the authMessage frame's verdict, as text; an event's arguments, as text",
    ),
    (
        "src/auth/transports/socketio/mod.rs",
        2,
        "a message; a connect error's data",
    ),
    (
        "src/auth/transports/socketio/packet_rules.rs",
        1,
        "a packet's payload, as a value",
    ),
    ("src/auth/transports/websocket_transport.rs", 1, "a message"),
    (
        "src/auth/types.rs",
        3,
        "the message's own two certificate members, by its reader",
    ),
];

fn message(member: &str, text: &str) -> String {
    format!(
        r#"{{"version":"0.1","messageType":"general","identityKey":"{KEY}","{member}":{text}}}"#
    )
}

fn member_of(message: AuthMessage, member: &str) -> Option<Vec<u8>> {
    match member {
        "payload" => message.payload,
        _ => message.signature,
    }
}

/// A member's bytes read from a message's text, or the words of the refusal.
fn read(member: &str, text: &str) -> Result<Option<Vec<u8>>, String> {
    serde_json::from_str::<AuthMessage>(&message(member, text))
        .map(|read| member_of(read, member))
        .map_err(|e| e.to_string())
}

fn object_form(bytes: &[u8]) -> String {
    let entries: Vec<String> = (bytes.iter().enumerate())
        .map(|(i, byte)| format!(r#""{i}":{byte}"#))
        .collect();
    format!("{{{}}}", entries.join(","))
}

#[test]
fn both_members_read_each_recorded_row_as_the_reference_does() {
    let rows = recorded::rows();
    let (mut read_same, mut refused_by_both, mut stated, mut no_key) = (0, 0, 0, 0);
    for row in &rows {
        for member in MEMBERS {
            let ours = read(member, &row.text);
            let name = format!("{member} of {}", row.name());
            if recorded::STATED.contains(&row.text.as_str()) {
                assert!(ours.is_err() && row.bytes.is_some(), "{name}: {ours:?}");
            } else if row.text == "{}" {
                // The reader of a named field: no key, no byte (`:134-141`).
                assert_eq!(ours, Ok(Some(Vec::new())), "{name}");
            } else {
                // A null member is an absent one; the reference reads no bytes there.
                assert_eq!(ours.clone().ok().flatten(), row.bytes, "{name}: {ours:?}");
            }
        }
        match (&row.bytes, row.text.as_str()) {
            (_, text) if recorded::STATED.contains(&text) => stated += 1,
            (_, "{}") => no_key += 1,
            (Some(_), _) => read_same += 1,
            (None, _) => refused_by_both += 1,
        }
    }
    assert_eq!(
        (rows.len(), read_same, refused_by_both, stated, no_key),
        (85, 29, 50, 5, 1),
        "rows recorded, read to the same bytes, refused by both, stated, the object of no key"
    );
}

/// The three forms, by member: the array, the object, and the bytes themselves
/// from a deserializer that is no text; and what is no byte sequence.
#[test]
fn both_members_read_the_three_forms_and_refuse_a_text() {
    for member in MEMBERS {
        assert_eq!(read(member, "[1,2,255]"), Ok(Some(vec![1, 2, 255])));
        assert_eq!(read(member, "[]"), Ok(Some(vec![])));
        assert_eq!(
            read(member, r#"{"0":1,"1":2,"2":255}"#),
            Ok(Some(vec![1, 2, 255]))
        );
        assert_eq!(
            read(member, r#"{"2":255,"0":1,"1":2}"#),
            Ok(Some(vec![1, 2, 255]))
        );
        assert_eq!(read(member, "null"), Ok(None));
        let absent =
            format!(r#"{{"version":"0.1","messageType":"general","identityKey":"{KEY}"}}"#);
        let absent: AuthMessage = serde_json::from_str(&absent).unwrap();
        assert_eq!(member_of(absent, member), None);
        // Hex text and base64 are no byte member here, before and after.
        for text in [r#""0102""#, r#""AQI=""#, r#""""#, "7", "true"] {
            assert!(read(member, text).is_err(), "{member} of {text}");
        }
        // A missing index, a key that is no index, a value that is no byte.
        for text in [
            r#"{"1":1}"#,
            r#"{"0":1,"2":2}"#,
            r#"{"0":1,"length":1}"#,
            r#"{"0":256}"#,
        ] {
            assert_eq!(
                read(member, text).unwrap_err().split(" at line ").next(),
                Some("invalid type: map, expected a sequence"),
                "{member} of {text}"
            );
        }
        let whole: Value = serde_json::from_str(&message(member, r#""\u0001raw bytes""#)).unwrap();
        for bytes in [&[1, 2, 255][..], &[]] {
            for owned in [false, true] {
                let handed = raw_bytes::Handed {
                    value: &whole,
                    bytes,
                    owned,
                };
                let read = AuthMessage::deserialize(handed).map(|read| member_of(read, member));
                assert_eq!(
                    read.map_err(|e| e.to_string()),
                    Ok(Some(bytes.to_vec())),
                    "{member} handed {bytes:?}, owned {owned}"
                );
            }
        }
    }
}

#[test]
fn a_message_held_as_a_value_reads_as_its_text_does() {
    for row in recorded::rows() {
        // What serde_json cannot hold as a value is refused before a member is asked.
        let Ok(held) = serde_json::from_str::<Value>(&row.text) else {
            continue;
        };
        for member in MEMBERS {
            let mut whole: Value = serde_json::from_str(&message(member, "null")).unwrap();
            whole[member] = held.clone();
            let value = serde_json::from_value::<AuthMessage>(whole).map(|m| member_of(m, member));
            assert_eq!(
                value.ok(),
                read(member, &row.text).ok(),
                "{member} of {}",
                row.name()
            );
        }
    }
}

/// What these members refused before is refused in the same words, save where
/// in an object the refusal stands: serde's own `Vec<u8>` reader is the judge.
#[test]
fn a_refusal_keeps_the_words_of_serdes_own_reader() {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Before {
        #[serde(rename = "version")]
        _version: String,
        #[serde(rename = "messageType")]
        _message_type: String,
        #[serde(rename = "identityKey")]
        _identity_key: String,
        #[serde(default, rename = "payload")]
        _payload: Option<Vec<u8>>,
        #[serde(default, rename = "signature")]
        _signature: Option<Vec<u8>>,
    }
    let words = |error: serde_json::Error| (error.is_eof(), error.is_syntax(), error.to_string());
    let mut refused = 0;
    let truncated = ["{\"0\":", "{\"0\":1", "[1,", "{\"0\" 1}", "\"01"].map(String::from);
    for text in (recorded::rows().into_iter().map(|row| row.text)).chain(truncated) {
        for member in MEMBERS {
            let whole = message(member, &text);
            let Err(now) = serde_json::from_str::<AuthMessage>(&whole) else {
                continue;
            };
            refused += 1;
            let before = serde_json::from_str::<Before>(&whole).err().unwrap();
            if text.trim_start().starts_with('{') {
                let kept = now
                    .to_string()
                    .starts_with("invalid type: map, expected a sequence at line ");
                assert!(kept || now.is_syntax() || now.is_eof(), "{text}: {now}");
            } else {
                assert_eq!(words(now), words(before), "{member} of {text}");
            }
        }
    }
    assert!(refused > 80, "{refused}");
}

#[test]
fn the_writer_writes_an_array_whichever_form_was_read() {
    let array = format!(
        r#"{{"version":"0.1","messageType":"general","identityKey":"{KEY}","payload":[1,2],"signature":[48,2]}}"#
    );
    for (payload, signature) in [
        ("[1,2]", "[48,2]"),
        (r#"{"0":1,"1":2}"#, r#"{"0":48,"1":2}"#),
        (r#"{"1":2,"0":1}"#, r#"{"1":2,"0":48}"#),
    ] {
        let text = array.replace("[1,2]", payload).replace("[48,2]", signature);
        let read: AuthMessage = serde_json::from_str(&text).unwrap();
        assert_eq!(serde_json::to_string(&read).unwrap(), array);
    }
    // No key, no byte: written as the empty array.
    let read: AuthMessage = serde_json::from_str(&message("payload", "{}")).unwrap();
    assert_eq!(
        serde_json::to_string(&read).unwrap(),
        message("payload", "[]")
    );
}

/// A message with both members in the object form, and the bytes of each: what the tests of the
/// three transports send, so built where one of them is.
#[cfg(any(feature = "http", feature = "websocket", feature = "socketio"))]
fn object_message() -> (String, Vec<u8>, Vec<u8>) {
    let payload: Vec<u8> = (0..=255).collect();
    let signature: Vec<u8> = (0..72).map(|i| 255 - i).collect();
    let text = format!(
        r#"{{"version":"0.1","messageType":"initialResponse","identityKey":"{KEY}","payload":{},"signature":{}}}"#,
        object_form(&payload),
        object_form(&signature)
    );
    (text, payload, signature)
}

#[cfg(feature = "http")]
mod http {
    use super::{object_message, AuthMessage, KEY};
    use bsv_rs::auth::{MessageType, SimplifiedFetchTransport, Transport};
    use std::sync::{Arc, Mutex};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    /// Sends an initial request to a host that answers `body`, under `limit`
    /// bytes of handshake reply when one is given.
    async fn exchange(
        body: String,
        limit: Option<usize>,
    ) -> (bsv_rs::Result<()>, Vec<AuthMessage>) {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/.well-known/auth"))
            .respond_with(ResponseTemplate::new(200).set_body_string(body))
            .mount(&server)
            .await;
        let mut transport = SimplifiedFetchTransport::new(&server.uri());
        if let Some(limit) = limit {
            transport = transport.with_max_handshake_response_bytes(limit).unwrap();
        }
        let seen = Arc::new(Mutex::new(Vec::new()));
        let sink = seen.clone();
        transport.set_callback(Box::new(move |message| {
            sink.lock().unwrap().push(message);
            Box::pin(async { Ok(()) })
        }));
        let key = bsv_rs::PublicKey::from_hex(KEY).unwrap();
        let sent = AuthMessage::new(MessageType::InitialRequest, key);
        let result = transport.send(&sent).await;
        let messages = std::mem::take(&mut *seen.lock().unwrap());
        (result, messages)
    }

    #[tokio::test]
    async fn the_http_reply_reads_both_members_in_the_object_form() {
        let (text, payload, signature) = object_message();
        let (result, messages) = exchange(text, None).await;
        assert_eq!(result, Ok(()));
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].payload.as_deref(), Some(&payload[..]));
        assert_eq!(messages[0].signature.as_deref(), Some(&signature[..]));
    }

    /// The reply's bound is on its bytes, whatever they spell: an object form
    /// one byte past it is refused before it is read, in the words an array
    /// form of that length is, and one at the bound is read.
    #[tokio::test]
    async fn the_handshake_replys_bound_holds_for_the_object_form() {
        let (text, payload, _) = object_message();
        let (at, messages) = exchange(text.clone(), Some(text.len())).await;
        assert_eq!(at, Ok(()));
        assert_eq!(messages[0].payload.as_deref(), Some(&payload[..]));

        let (past, messages) = exchange(text.clone(), Some(text.len() - 1)).await;
        assert!(messages.is_empty(), "read past the bound");
        let array = format!(
            r#"{{"version":"0.1","messageType":"initialResponse","identityKey":"{KEY}","payload":[1]}}"#
        );
        let array = format!("{array}{}", " ".repeat(text.len() - array.len()));
        let (array_past, _) = exchange(array, Some(text.len() - 1)).await;
        // The words name the host, whose port is the stub's own.
        let words = |refused: bsv_rs::Result<()>| {
            let text = refused.unwrap_err().to_string();
            let (_, bound) = text.split_once("/.well-known/auth").unwrap();
            bound.to_owned()
        };
        assert_eq!(words(past), words(array_past));

        // The default bound, 1 MiB: an object form of 1 MiB and a byte.
        let entries = 80_000;
        let large: Vec<u8> = (0..entries).map(|i| (i % 251) as u8).collect();
        let mut large = super::message("payload", &super::object_form(&large));
        large.push_str(&" ".repeat(1024 * 1024 + 1 - large.len()));
        let (refused, messages) = exchange(large.clone(), None).await;
        assert!(messages.is_empty(), "read past the default bound");
        assert!(refused.is_err(), "{refused:?}");
        large.pop();
        let (read, messages) = exchange(large, None).await;
        assert_eq!(read, Ok(()));
        assert_eq!(messages[0].payload.as_ref().map(Vec::len), Some(entries));
    }
}

#[cfg(feature = "websocket")]
#[tokio::test]
async fn the_websocket_frame_reads_both_members_in_the_object_form() {
    use bsv_rs::auth::transports::Transport;
    use bsv_rs::auth::{MessageType, WebSocketTransport, WebSocketTransportOptions};
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message;

    let (text, payload, signature) = object_message();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
        drop(ws.next().await);
        ws.send(Message::text(text)).await.unwrap();
        drop(ws.next().await);
    });
    let transport = WebSocketTransport::new(WebSocketTransportOptions::new(&url)).unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    transport.set_callback(Box::new(move |message| {
        drop(tx.send(message));
        Box::pin(async { Ok(()) })
    }));
    // `set_callback` registers through a spawned task: the send is refused
    // with no handler until it has run.
    let sent = AuthMessage::new(
        MessageType::General,
        bsv_rs::PublicKey::from_hex(KEY).unwrap(),
    );
    let mut answer = transport.send(&sent).await;
    for _ in 0..1000 {
        if answer.is_ok() {
            break;
        }
        tokio::task::yield_now().await;
        answer = transport.send(&sent).await;
    }
    answer.unwrap();
    let read = tokio::time::timeout(std::time::Duration::from_secs(30), rx.recv())
        .await
        .expect("a delivery")
        .unwrap();
    assert_eq!(read.payload, Some(payload));
    assert_eq!(read.signature, Some(signature));
    server.abort();
}

#[cfg(feature = "socketio")]
#[tokio::test]
async fn the_socketio_event_reads_both_members_in_the_object_form() {
    use async_trait::async_trait;
    use bsv_rs::auth::transports::socketio::codec::{EngineIoPacket, SocketIoPacket};
    use bsv_rs::auth::transports::socketio::{run_dispatch, SocketIoFrameSource, SocketIoSink};
    use bsv_rs::auth::transports::TransportCallback;
    use std::sync::{Arc, Mutex};

    struct OneShotFrames(Option<EngineIoPacket>);
    #[async_trait]
    impl SocketIoFrameSource for OneShotFrames {
        async fn recv_engineio(&mut self) -> Result<EngineIoPacket, String> {
            self.0.take().ok_or_else(|| "closed".to_string())
        }
    }
    #[derive(Clone)]
    struct NoSink;
    impl SocketIoSink for NoSink {
        fn send_socketio(&self, _: &SocketIoPacket) -> Result<(), String> {
            Ok(())
        }
    }

    let (text, payload, signature) = object_message();
    let frame = EngineIoPacket::Message(format!("2[\"authMessage\",{text}]"));
    let seen = Arc::new(Mutex::new(None));
    let sink = seen.clone();
    let callback: Arc<Mutex<Option<Box<TransportCallback>>>> =
        Arc::new(Mutex::new(Some(Box::new(
            move |m: AuthMessage| -> std::pin::Pin<
                Box<dyn std::future::Future<Output = bsv_rs::Result<()>> + Send>,
            > {
                *sink.lock().unwrap() = Some(m);
                Box::pin(async { Ok(()) })
            },
        ))));
    run_dispatch(OneShotFrames(Some(frame)), NoSink, callback).await;
    let read = seen.lock().unwrap().take().expect("a delivery");
    assert_eq!(read.payload, Some(payload));
    assert_eq!(read.signature, Some(signature));
}

fn source(file: &str) -> String {
    std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(file)).unwrap()
}

fn rust_files(folder: &std::path::Path, found: &mut Vec<std::path::PathBuf>) {
    for entry in std::fs::read_dir(folder).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_files(&path, found);
        } else if path.extension().is_some_and(|e| e == "rs") {
            found.push(path);
        }
    }
}

/// The list holds: each place of [`PLACES`] reads as written; no other file
/// under `src/auth` reads JSON that [`JSON_READS`] does not name; and the
/// message's one reader holds both members, the writer neither.
#[test]
fn every_transport_reads_a_message_through_the_types_one_reader() {
    for (transport, file, line) in PLACES {
        let count = source(file).matches(line).count();
        assert_eq!(
            count, 1,
            "{transport}: {file} reads a message {count} times"
        );
    }
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    rust_files(&root.join("src/auth"), &mut files);
    let mut reads: Vec<(String, usize)> = (files.iter())
        .filter_map(|path| {
            let name = path
                .strip_prefix(root)
                .unwrap()
                .to_str()
                .unwrap()
                .replace('\\', "/");
            let tests = name.ends_with("tests.rs") || name.contains("/tests/");
            let text = std::fs::read_to_string(path).unwrap();
            let count = (text.lines())
                .filter(|line| !line.trim_start().starts_with("//"))
                .map(|line| {
                    line.matches("json::from_").count() + line.matches("from_value(").count()
                })
                .sum::<usize>();
            (!tests && count > 0).then_some((name, count))
        })
        .collect();
    reads.sort();
    let listed: Vec<(String, usize)> = (JSON_READS.iter())
        .map(|(file, count, _)| ((*file).to_owned(), *count))
        .collect();
    assert_eq!(
        reads, listed,
        "a JSON read under src/auth that is not listed"
    );
    let messages = PLACES.len();
    assert_eq!(messages, 3, "the places a message is read from JSON");

    let types = source("src/auth/types.rs");
    let reader = "#[serde(default, deserialize_with = \"byte_array::optional_byte_field\")]\n    ";
    for member in MEMBERS {
        let held = format!("{reader}{member}: Option<Vec<u8>>,");
        assert_eq!(
            types.matches(&held).count(),
            1,
            "{member} on the one reader"
        );
        let written = format!(
            "#[serde(skip_serializing_if = \"Option::is_none\")]\n    {member}: Option<&'a Vec<u8>>,"
        );
        assert_eq!(
            types.matches(&written).count(),
            1,
            "{member} as it is written"
        );
    }
    assert_eq!(
        types
            .matches("impl<'de> Deserialize<'de> for AuthMessage")
            .count(),
        1
    );
}

/// Two peers over a wire of JSON text, each message's `signature` and `payload`
/// respelt on the way: a handshake completes and a general message is delivered
/// with both in the object form as in the array form, and a signature one byte
/// off is refused in the same words in either.
mod handshake {
    use super::object_form;
    use async_trait::async_trait;
    use bsv_rs::auth::transports::{Transport, TransportCallback};
    use bsv_rs::auth::{AuthMessage, Peer, PeerOptions};
    use bsv_rs::primitives::PrivateKey;
    use bsv_rs::wallet::ProtoWallet;
    use serde_json::Value;
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::sync::mpsc;

    #[derive(Clone, Copy, PartialEq, Debug)]
    enum Form {
        Array,
        Object,
        /// The object's keys last to first.
        Reversed,
    }

    /// `member` of `text` respelt in `form`, its last byte one off when `off`.
    fn respell(text: &str, member: &str, form: Form, off: bool) -> String {
        let value: Value = serde_json::from_str(text).unwrap();
        let Some(array) = value.get(member).filter(|held| held.is_array()) else {
            return text.to_owned();
        };
        let was = format!(r#""{member}":{array}"#);
        assert_eq!(text.matches(&was).count(), 1, "{member} as it was written");
        let mut bytes: Vec<u8> = serde_json::from_value(array.clone()).unwrap();
        if let Some(last) = bytes.last_mut().filter(|_| off) {
            *last ^= 1;
        }
        let spelt = match form {
            Form::Array => serde_json::to_string(&bytes).unwrap(),
            Form::Object => object_form(&bytes),
            Form::Reversed => {
                let entries: Vec<String> = (bytes.iter().enumerate().rev())
                    .map(|(i, byte)| format!(r#""{i}":{byte}"#))
                    .collect();
                format!("{{{}}}", entries.join(","))
            }
        };
        text.replace(&was, &format!(r#""{member}":{spelt}"#))
    }

    /// Writes each message as its JSON text, respelt, to the other peer.
    struct TextWire {
        to: mpsc::UnboundedSender<String>,
        form: Form,
        /// A general message's signature is sent one byte off.
        off: bool,
        objects: Arc<std::sync::atomic::AtomicUsize>,
    }

    #[async_trait]
    impl Transport for TextWire {
        async fn send(&self, message: &AuthMessage) -> bsv_rs::Result<()> {
            let text = serde_json::to_string(message).unwrap();
            let general = message.message_type == bsv_rs::auth::MessageType::General;
            let text = respell(&text, "payload", self.form, false);
            let text = respell(&text, "signature", self.form, self.off && general);
            if text.contains(r#""signature":{"#) {
                self.objects
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
            self.to
                .send(text)
                .map_err(|e| bsv_rs::Error::AuthError(e.to_string()))
        }

        fn set_callback(&self, _: Box<TransportCallback>) {}

        fn clear_callback(&self) {}
    }

    /// What Bob's side saw of one exchange.
    #[derive(Debug, PartialEq)]
    enum Seen {
        Delivered(Vec<u8>),
        Refused(String),
    }

    /// Alice shakes hands with Bob and sends one general message; answers what
    /// Bob made of it, and how many signatures crossed in the object form.
    async fn exchange(form: Form, off: bool) -> (Seen, usize) {
        let alice_key = PrivateKey::from_hex(&"0a".repeat(32)).unwrap();
        let bob_key = PrivateKey::from_hex(&"0b".repeat(32)).unwrap();
        let (to_bob, mut bob_reads) = mpsc::unbounded_channel::<String>();
        let (to_alice, mut alice_reads) = mpsc::unbounded_channel::<String>();
        let objects = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let wire = |to| TextWire {
            to,
            form,
            off,
            objects: objects.clone(),
        };
        let peer = |key: PrivateKey, wire| {
            Arc::new(Peer::new(
                PeerOptions::new(ProtoWallet::new(Some(key)), wire)
                    .with_auto_persist_last_session(false),
            ))
        };
        let alice = peer(alice_key, wire(to_bob));
        let bob = peer(bob_key, wire(to_alice));
        let (seen, mut sees) = mpsc::unbounded_channel::<Seen>();

        let delivered = seen.clone();
        bob.listen_for_general_messages(move |_sender, payload| {
            drop(delivered.send(Seen::Delivered(payload)));
            Box::pin(async { Ok(()) })
        })
        .await;
        let reader = alice.clone();
        tokio::spawn(async move {
            while let Some(text) = alice_reads.recv().await {
                let message: AuthMessage = serde_json::from_str(&text).unwrap();
                reader.handle_incoming_message(message).await.unwrap();
            }
        });
        let reader = bob.clone();
        tokio::spawn(async move {
            while let Some(text) = bob_reads.recv().await {
                let message: AuthMessage = serde_json::from_str(&text).unwrap();
                if let Err(refusal) = reader.handle_incoming_message(message).await {
                    drop(seen.send(Seen::Refused(refusal.to_string())));
                }
            }
        });

        let bob_hex = bob.get_identity_key().await.unwrap().to_hex();
        alice
            .to_peer(b"a general message", Some(&bob_hex), Some(30_000))
            .await
            .unwrap();
        let saw = tokio::time::timeout(Duration::from_secs(30), sees.recv())
            .await
            .expect("Bob answers")
            .unwrap();
        let authenticated = (alice.session_manager().read().await)
            .get_session(&bob_hex)
            .is_some_and(|session| session.is_authenticated);
        assert!(authenticated, "{form:?}: the handshake completes");
        (saw, objects.load(std::sync::atomic::Ordering::SeqCst))
    }

    #[tokio::test]
    async fn a_handshake_completes_and_a_message_verifies_in_the_object_form_as_in_the_array() {
        let delivered = Seen::Delivered(b"a general message".to_vec());
        assert_eq!(exchange(Form::Array, false).await, (delivered, 0));
        // The initial response's signature and the general message's.
        let delivered = Seen::Delivered(b"a general message".to_vec());
        assert_eq!(exchange(Form::Object, false).await, (delivered, 2));
        let delivered = Seen::Delivered(b"a general message".to_vec());
        assert_eq!(exchange(Form::Reversed, false).await, (delivered, 2));
    }

    #[tokio::test]
    async fn a_signature_one_byte_off_is_refused_the_same_in_either_form() {
        let (array, _) = exchange(Form::Array, true).await;
        let Seen::Refused(words) = &array else {
            panic!("the array form one byte off is read: {array:?}");
        };
        assert!(!words.is_empty());
        for form in [Form::Object, Form::Reversed] {
            let (object, crossed) = exchange(form, true).await;
            assert_eq!(object, array, "{form:?}");
            assert_eq!(crossed, 2, "{form:?}");
        }
    }
}
