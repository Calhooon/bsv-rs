#![no_main]
//! The Socket.IO dispatch reader of relay frames (`run_dispatch`, #1162) on
//! any input: the input split at line feeds, each line decoded as an
//! Engine.IO frame (`EngineIoPacket::decode`) and handed to the dispatch in
//! order by a frame source that answers `Err` (the relay closed) once they
//! run out, with a sink that takes every answer and a registered callback
//! that answers `Ok`. The assertion is that the dispatch never panics,
//! returns, reads every frame, and hands the callback no more messages than
//! frames it was given. The idle bound is not exercised here (every frame is
//! ready at once); it is pinned by the paused-clock tests in
//! `src/auth/transports/socketio/tests.rs`.
use async_trait::async_trait;
use bsv_rs::auth::transports::socketio::codec::{EngineIoPacket, SocketIoPacket};
use bsv_rs::auth::transports::{
    run_dispatch, SocketIoFrameSource, SocketIoSink, TransportCallback,
};
use libfuzzer_sys::fuzz_target;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

struct Frames(VecDeque<EngineIoPacket>, Arc<AtomicUsize>);

#[async_trait]
impl SocketIoFrameSource for Frames {
    async fn recv_engineio(&mut self) -> Result<EngineIoPacket, String> {
        match self.0.pop_front() {
            Some(frame) => {
                self.1.fetch_add(1, Ordering::SeqCst);
                Ok(frame)
            }
            None => Err("closed".into()),
        }
    }
}

#[derive(Clone)]
struct NoopSink;

impl SocketIoSink for NoopSink {
    fn send_socketio(&self, _pkt: &SocketIoPacket) -> Result<(), String> {
        Ok(())
    }
    fn send_engineio(&self, _pkt: &EngineIoPacket) -> Result<(), String> {
        Ok(())
    }
}

thread_local! {
    static RUNTIME: tokio::runtime::Runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
}

fuzz_target!(|data: &[u8]| {
    let frames: VecDeque<EngineIoPacket> = data
        .split(|b| *b == b'\n')
        .filter_map(|line| std::str::from_utf8(line).ok())
        .filter_map(|text| EngineIoPacket::decode(text).ok())
        .collect();
    let given = frames.len();
    let read = Arc::new(AtomicUsize::new(0));
    let delivered = Arc::new(AtomicUsize::new(0));
    let counted = delivered.clone();
    let on_message: Box<TransportCallback> = Box::new(move |_message| {
        counted.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Ok(()) })
    });
    let callback = Arc::new(Mutex::new(Some(on_message)));
    RUNTIME.with(|rt| {
        rt.block_on(run_dispatch(
            Frames(frames, read.clone()),
            NoopSink,
            callback,
        ))
    });
    assert_eq!(read.load(Ordering::SeqCst), given);
    assert!(delivered.load(Ordering::SeqCst) <= given);
});
