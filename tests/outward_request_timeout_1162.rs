//! Regression (bsv-rs #1162): the overlay broadcast facilitator bounds a
//! stalled response by the bound the reference sets at that door and leaves
//! an honest answer unchanged, and the storage doors' defaults and knobs are
//! the reference's figures.
//!
//! The broadcast facilitator races a 30 s total on each `/submit`, as the
//! reference does (`ts-stack@39c431636`
//! `packages/sdk/src/overlay-tools/SHIPBroadcaster.ts:102,458-490`). The
//! downloader's lookup is asked with 30 s when the caller sets no total, and
//! with the caller's total when one is set.
//!
//! Hermetic: each test stands up its own loopback TCP server on an
//! OS-assigned ephemeral port (no network, no fixed port), or answers its
//! lookup through a facilitator of its own. A stall server accepts the
//! connection and never answers; an immediate server answers at once. Each
//! call is wrapped in a test ceiling.
//!
//! The other doors of the class are covered by unit tests beside their code:
//! the uploader's loopback exchanges in
//! `src/storage/uploader_timeout_1162_tests.rs` (its `new` refuses an `http:`
//! loopback URL since #1066), the downloader's in
//! `src/storage/downloader_tests.rs`, the wallet substrates' shared default
//! client in `src/wallet/substrates/origin.rs`, the auth
//! unauthenticated-fallback client in
//! `src/auth/transports/fetch_client_tests.rs`, the idle gap itself in
//! `src/util/idle_gap_tests.rs`, and the WebSocket connect handshake in
//! `src/auth/transports/websocket_transport_tests.rs`.
#![cfg(all(feature = "storage", feature = "http"))]
#![allow(clippy::unwrap_used, clippy::expect_used)] // test code

use std::io::{Read, Write};
use std::time::Duration;

use bsv_rs::overlay::{HttpsOverlayBroadcastFacilitator, OverlayBroadcastFacilitator, TaggedBEEF};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use bsv_rs::overlay::{
    LookupAnswer, LookupQuestion, LookupResolver, LookupResolverConfig, OverlayLookupFacilitator,
};
use bsv_rs::storage::{
    StorageDownloader, StorageDownloaderConfig, StorageUploader, StorageUploaderConfig,
};

const SMALL_TIMEOUT_MS: u64 = 300;
/// How long a call is waited for before it fails as one that does not end:
/// it bounds a hang and decides no verdict on a slow host.
const CEILING: Duration = Duration::from_secs(600);
/// The bound an honest answer is given: a day, so the host's pace does not
/// decide its verdict.
const HONEST_TIMEOUT_MS: u64 = 24 * 60 * 60 * 1_000;

/// A loopback server that accepts the connection, reads the request and never
/// answers, holding the socket for an hour, past the ceiling. Returns its base
/// URL.
fn spawn_stall_server() -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    let addr = listener.local_addr().expect("local addr");
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            match stream {
                Ok(mut s) => {
                    std::thread::spawn(move || {
                        let mut buf = [0u8; 2048];
                        let _ = s.read(&mut buf); // consume the request, answer nothing
                        std::thread::sleep(Duration::from_secs(3_600));
                    });
                }
                Err(_) => break,
            }
        }
    });
    format!("http://{addr}")
}

/// A loopback server that answers every request at once with the given status
/// line and JSON body. Returns its base URL.
fn spawn_immediate_server(status_line: &'static str, body: &'static str) -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    let addr = listener.local_addr().expect("local addr");
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            match stream {
                Ok(mut s) => {
                    let mut buf = [0u8; 4096];
                    let _ = s.read(&mut buf);
                    let resp = format!(
                        "HTTP/1.1 {status_line}\r\nContent-Length: {}\r\nContent-Type: application/json\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes());
                    let _ = s.flush();
                }
                Err(_) => break,
            }
        }
    });
    format!("http://{addr}")
}

// ---- overlay broadcast facilitator (the /submit send) ----

fn tagged_beef() -> TaggedBEEF {
    TaggedBEEF {
        beef: vec![1, 2, 3, 4],
        topics: vec!["tm_demo".to_string()],
        off_chain_values: None,
    }
}

// The broadcast facilitator's `/submit` request carries a per-request bound
// (default `DEFAULT_OVERLAY_BROADCAST_TIMEOUT_MS`, raised or lowered with
// `with_timeout_ms`). Set small, it bounds a stalled response; on the unbounded
// tree (the send's `.timeout(..)` removed) the call runs past the ceiling and
// the `tokio::time::timeout` guard trips. The guard bounds a hang alone, so a
// slow host does not decide the verdict.
#[tokio::test]
async fn the_overlay_broadcast_facilitator_bounds_a_stalled_response_1162() {
    let url = spawn_stall_server();
    let facilitator = HttpsOverlayBroadcastFacilitator::new(true).with_timeout_ms(SMALL_TIMEOUT_MS);
    let beef = tagged_beef();
    let bounded = tokio::time::timeout(CEILING, facilitator.send(&url, &beef)).await;
    assert!(
        bounded.is_ok(),
        "the overlay broadcast facilitator did not bound a stalled response within the ceiling (Elapsed): the bound did not fire"
    );
    assert!(
        bounded.unwrap().is_err(),
        "a stalled response must be a bounded transport error, not a success"
    );
}

#[tokio::test]
async fn the_overlay_broadcast_facilitator_honest_answer_is_unchanged_1162() {
    // An empty STEAK ({}), delivered at once, parses to an empty map as before
    // (the bound does not touch an immediate answer).
    let url = spawn_immediate_server("200 OK", "{}");
    let facilitator =
        HttpsOverlayBroadcastFacilitator::new(true).with_timeout_ms(HONEST_TIMEOUT_MS);
    let beef = tagged_beef();
    let steak = tokio::time::timeout(CEILING, facilitator.send(&url, &beef))
        .await
        .expect("an immediate answer must not hit the ceiling")
        .expect("the empty STEAK is parsed");
    assert!(steak.is_empty(), "an empty STEAK answer stays an empty map");
}

// The default bound each door carries is the reference's figure at that
// door (30 s), the constructors carry it, and the knobs read back what they
// are set to.
#[test]
fn the_default_timeouts_are_thirty_seconds_1162() {
    assert_eq!(
        bsv_rs::storage::DEFAULT_STORAGE_UPLOADER_IDLE_TIMEOUT_MS,
        30_000
    );
    assert_eq!(
        bsv_rs::overlay::DEFAULT_OVERLAY_BROADCAST_TIMEOUT_MS,
        30_000
    );
    let uploader = StorageUploader::new(StorageUploaderConfig::new("https://storage.example"))
        .expect("an https origin");
    assert_eq!(
        uploader.idle_timeout_ms(),
        bsv_rs::storage::DEFAULT_STORAGE_UPLOADER_IDLE_TIMEOUT_MS
    );
    assert_eq!(uploader.timeout_ms(), None, "no total bound by default");
    let uploader = uploader.with_idle_timeout_ms(1234).with_timeout_ms(5678);
    assert_eq!(uploader.idle_timeout_ms(), 1234);
    assert_eq!(uploader.timeout_ms(), Some(5678));
    assert_eq!(
        HttpsOverlayBroadcastFacilitator::new(true).timeout_ms(),
        bsv_rs::overlay::DEFAULT_OVERLAY_BROADCAST_TIMEOUT_MS
    );
    let facilitator = HttpsOverlayBroadcastFacilitator::new(true).with_timeout_ms(4321);
    assert_eq!(facilitator.timeout_ms(), 4321);
    assert_eq!(
        bsv_rs::storage::DEFAULT_STORAGE_DOWNLOADER_IDLE_TIMEOUT_MS,
        30_000
    );
    let downloader = StorageDownloader::new(StorageDownloaderConfig::default());
    assert_eq!(
        downloader.idle_timeout_ms(),
        bsv_rs::storage::DEFAULT_STORAGE_DOWNLOADER_IDLE_TIMEOUT_MS
    );
    assert_eq!(downloader.timeout_ms(), None, "no total bound by default");
    assert_eq!(
        downloader.with_idle_timeout_ms(2345).idle_timeout_ms(),
        2345
    );
    let timed =
        StorageDownloader::new(StorageDownloaderConfig::default().with_timeout_ms(Some(6789)));
    assert_eq!(timed.timeout_ms(), Some(6789), "the total the caller set");
}

/// A lookup facilitator answering an empty list and recording the bound
/// each question was asked with.
struct RecordingTimeout(Arc<Mutex<Vec<Option<u64>>>>);

#[async_trait::async_trait]
impl OverlayLookupFacilitator for RecordingTimeout {
    async fn lookup(
        &self,
        _url: &str,
        _question: &LookupQuestion,
        timeout_ms: Option<u64>,
    ) -> bsv_rs::Result<LookupAnswer> {
        self.0.lock().unwrap().push(timeout_ms);
        Ok(LookupAnswer::OutputList { outputs: vec![] })
    }
}

/// The bound the downloader's lookup is asked with under `config`.
async fn lookup_bound(config: StorageDownloaderConfig) -> Vec<Option<u64>> {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let resolver = LookupResolver::new(
        LookupResolverConfig::default()
            .with_facilitator(Some(
                Arc::new(RecordingTimeout(seen.clone())) as Arc<dyn OverlayLookupFacilitator>
            ))
            .with_slap_trackers(Some(vec![]))
            .with_host_overrides(Some(HashMap::from([(
                "ls_uhrp".to_string(),
                vec!["https://uhrp-host.example".to_string()],
            )]))),
    )
    .expect("a resolver");
    let downloader = StorageDownloader::new(config.with_resolver(Some(Arc::new(resolver))));
    let url = bsv_rs::storage::get_url_for_file(b"hello").expect("a UHRP URL");
    let hosts = tokio::time::timeout(CEILING, downloader.resolve(&url))
        .await
        .expect("the ceiling")
        .expect("the empty answer resolves");
    assert_eq!(hosts, [] as [std::string::String; 0]);
    let recorded = seen.lock().unwrap().clone();
    recorded
}

// The lookup is asked with 30 s when the caller sets no total, and with the
// caller's total when one is set.
#[tokio::test]
async fn the_downloader_lookup_is_asked_with_thirty_seconds_without_a_total_1162() {
    assert_eq!(
        lookup_bound(StorageDownloaderConfig::default()).await,
        vec![Some(30_000)]
    );
    assert_eq!(
        lookup_bound(StorageDownloaderConfig::default().with_timeout_ms(Some(1234))).await,
        vec![Some(1234)]
    );
}
