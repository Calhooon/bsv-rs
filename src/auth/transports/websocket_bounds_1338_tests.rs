#![cfg(all(test, feature = "websocket"))]
#![allow(clippy::unwrap_used, clippy::expect_used)] // test code (#134), incl. the loopback helpers
//! The bounds a connection is opened with (#1338): each figure the transport
//! connects with is set by name, so a release of the WebSocket library that
//! moves a default moves no bound. A frame or a message at its bound is read
//! and dispatched; one byte past it is refused by the library and the
//! connection dropped, with nothing dispatched. A binary frame holding an
//! auth message is dispatched as a text frame is, and one that is not UTF-8 is
//! passed over with the next frame read.
//!
//! Each connection here is opened with a long read deadline, so the host's
//! own pace does not decide a test's verdict: the verdict is the bounds'
//! alone.
use super::*;
use tokio_tungstenite::tungstenite::protocol::frame::coding::{Data, OpCode};
use tokio_tungstenite::tungstenite::protocol::frame::Frame;

const FRAME_BOUND: usize = 16 << 20;
const MESSAGE_BOUND: usize = 64 << 20;
/// The read deadline these connections are opened with: a day, so the host's
/// pace does not decide a bound's verdict.
const READ_DEADLINE_SECS: u64 = 24 * 60 * 60;
/// How long a test waits for a dispatch or a dropped connection before it
/// fails as an answer that never came: it bounds a hang and decides no verdict.
/// A message the transport cannot read (an identity key whose hex text does
/// not parse among them) is passed over and the server stays silent, so only
/// this guard ends the wait.
const NO_ANSWER_GUARD: std::time::Duration = crate::util::TEST_HANG_GUARD;

#[test]
fn the_connection_is_opened_with_the_figures_it_always_had_1338() {
    let config = connection_config();
    assert_eq!(config.max_message_size, Some(MESSAGE_BOUND));
    assert_eq!(config.max_frame_size, Some(FRAME_BOUND));
    assert_eq!(config.write_buffer_size, 128 * 1024);
    assert_eq!(config.max_write_buffer_size, usize::MAX);
    assert_eq!(config.read_buffer_size, 4 * 1024);
    assert!(!config.accept_unmasked_frames);
}

/// A text of exactly `len` bytes that reads as one auth message: the
/// message's JSON, then spaces, which the JSON reader takes as trailing
/// white space.
fn auth_message_text_of(len: usize) -> String {
    let message = AuthMessage::new(
        crate::auth::types::MessageType::General,
        crate::primitives::PrivateKey::random().public_key(),
    );
    let mut text = serde_json::to_string(&message).expect("an auth message writes as JSON");
    assert!(text.len() <= len);
    text.push_str(&" ".repeat(len - text.len()));
    text
}

/// A loopback server that completes the handshake, writes `frames` (each a
/// raw data frame) and then holds the connection open, silent.
fn spawn_ws_frames_server(frames: Vec<Frame>) -> String {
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
                for frame in frames {
                    if ws.send(Message::Frame(frame)).await.is_err() {
                        return;
                    }
                }
                futures_util::future::pending::<()>().await;
            }
        }
    });
    format!("ws://{addr}")
}

/// The text cut into frames of at most `frame` bytes, the opening one a text frame
/// and the rest continuations, the last final.
fn frames_of(text: String, frame: usize) -> Vec<Frame> {
    let bytes = text.into_bytes();
    let chunks: Vec<&[u8]> = bytes.chunks(frame).collect();
    let last = chunks.len() - 1;
    chunks
        .into_iter()
        .enumerate()
        .map(|(i, chunk)| {
            let opcode = if i == 0 {
                OpCode::Data(Data::Text)
            } else {
                OpCode::Data(Data::Continue)
            };
            Frame::message(chunk.to_vec(), opcode, i == last)
        })
        .collect()
}

/// Connects to a server writing `frames` and answers whether a message was
/// dispatched (`true`) or the connection was dropped with none (`false`).
async fn dispatched(frames: Vec<Frame>) -> bool {
    let transport = WebSocketTransport::new(
        WebSocketTransportOptions::new(spawn_ws_frames_server(frames))
            .with_read_deadline_secs(Some(READ_DEADLINE_SECS)),
    )
    .expect("build transport")
    .with_connect_timeout_ms(24 * 60 * 60 * 1_000);
    let (seen, mut heard) = tokio::sync::mpsc::unbounded_channel::<()>();
    transport.set_callback(Box::new(move |_msg| {
        let seen = seen.clone();
        Box::pin(async move {
            let _ = seen.send(());
            Ok(())
        })
    }));
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    transport
        .connect()
        .await
        .expect("the loopback server completes the handshake");
    let started = std::time::Instant::now();
    while started.elapsed() < NO_ANSWER_GUARD {
        if heard.try_recv().is_ok() {
            return true;
        }
        if transport.sink.lock().await.is_none() {
            // The loop dropped the connection; a message dispatched just
            // before the drop is still in the channel.
            return heard.try_recv().is_ok();
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    panic!("neither a dispatch nor a dropped connection within {NO_ANSWER_GUARD:?}");
}

#[tokio::test]
async fn a_frame_at_its_bound_is_read_and_one_byte_past_it_is_refused_1338() {
    let at = auth_message_text_of(FRAME_BOUND);
    assert!(
        dispatched(frames_of(at, FRAME_BOUND)).await,
        "a frame of 16 MiB was refused"
    );
    let past = auth_message_text_of(FRAME_BOUND + 1);
    assert!(
        !dispatched(frames_of(past, FRAME_BOUND + 1)).await,
        "a frame past 16 MiB was read"
    );
}

#[tokio::test]
async fn a_message_at_its_bound_is_read_and_one_byte_past_it_is_refused_1338() {
    let at = auth_message_text_of(MESSAGE_BOUND);
    assert!(
        dispatched(frames_of(at, FRAME_BOUND)).await,
        "a message of 64 MiB in frames of 16 MiB was refused"
    );
    let past = auth_message_text_of(MESSAGE_BOUND + 1);
    assert!(
        !dispatched(frames_of(past, FRAME_BOUND)).await,
        "a message past 64 MiB was read"
    );
}

#[tokio::test]
async fn a_binary_frame_holding_an_auth_message_is_dispatched_1338() {
    let text = auth_message_text_of(1024);
    let binary = Frame::message(text.into_bytes(), OpCode::Data(Data::Binary), true);
    assert!(
        dispatched(vec![binary]).await,
        "a binary frame holding an auth message was not dispatched"
    );
}

#[tokio::test]
async fn a_binary_frame_that_is_not_utf8_is_skipped_and_the_next_is_read_1338() {
    let skipped = Frame::message(vec![0xff, 0xfe], OpCode::Data(Data::Binary), true);
    let text = auth_message_text_of(1024);
    let next = Frame::message(text.into_bytes(), OpCode::Data(Data::Text), true);
    assert!(
        dispatched(vec![skipped, next]).await,
        "a frame after a binary frame that is not UTF-8 was not dispatched"
    );
}
