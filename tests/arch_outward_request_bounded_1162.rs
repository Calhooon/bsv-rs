//! Architecture (bsv-rs #1162): every network wait door in `src/` is
//! bounded, and a new one must join the enumerated class. Two directions: an
//! outward request (the class the WhatsOnChain tracker row of
//! `docs/DIVERGENCES.md` began, #98) and an inbound background read loop.
//!
//! Outward, two kinds:
//!  - a `reqwest` HTTP request made on a client with no bound (neither a
//!    per-request `.timeout(..)` nor a client-level timeout on the client it
//!    uses); and
//!  - a WebSocket connect handshake with no time bound.
//!
//! Inbound, a background loop that awaits the next frame:
//!  - a stream read (`stream.next()`); and
//!  - a Socket.IO frame read (`recv_engineio()`).
//!
//! This test is the machine that keeps a NEW door from forgetting the bound:
//!  (1) every `src/` file that makes a reqwest request (an empty-parens
//!      `.send()`), opens a WebSocket (`connect_async` in any of its forms, or a
//!      `client_async` handshake over a stream it opened), awaits a stream read
//!      (`.next().await`) or reads a Socket.IO frame (`recv_engineio(`) must be
//!      in the enumerated class below, so a new door forces a human to classify
//!      and bound it. The comment strip respects string literals, so a request
//!      site CANNOT hide behind a `//` written inside a URL on its own line
//!      (`client.get("https://h").send()`);
//!  (2) each door this change bounds is bounded, at one shared place each,
//!      by the bound the reference sets at that door (the rows of
//!      `docs/DIVERGENCES.md` name the lines):
//!        - storage downloader: a connect timeout on its client builder, a
//!          total only when the caller sets one, its file `GET` under the
//!          idle gap;
//!        - storage uploader: a connect timeout on its client builder, every
//!          send through its one exchange under the idle gap
//!          (`crate::util::idle_gap`), every request body through the idle
//!          clock, no total but the caller's;
//!        - wallet substrates' default client: a connect timeout alone, no
//!          total (a wallet call can wait on its user);
//!        - auth unauthenticated-fallback client: a connect timeout alone on
//!          its builder, every exchange under the idle gap;
//!        - overlay broadcast facilitator: a per-request `.timeout(` on its one
//!          send (so #timeouts >= #sends across the file), the reference's
//!          30 s total;
//!        - the WebSocket transport: its connect handshake wrapped in a
//!          `tokio::time::timeout`, and its background receive loop's
//!          `stream.next()` wrapped in one;
//!        - the Socket.IO dispatch: its `recv_engineio()` wrapped in the
//!          crate's cross-platform wait.
//!  (3) the doors bounded before #1162 keep their per-request `.timeout(`
//!      (the broadcasters, the trackers, the fee policy) or their
//!      client-level one (the auth transport's client).
//!  (4) the storage downloader reads a host's file body at one place
//!      (`try_download`), chunk by chunk under its `max_download_bytes` (#1179).
//!
//! The overlay lookup resolver's `.next().await` (a `FuturesUnordered` of
//! per-call-bounded futures) is listed as a known inbound site that is not a
//! background socket read loop.

#![allow(clippy::unwrap_used, clippy::expect_used)] // test code

use std::fs;
use std::path::{Path, PathBuf};

fn src() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src")
}

fn read(rel: &str) -> Option<String> {
    fs::read_to_string(src().join(rel)).ok()
}

/// Drops `//` line and doc comments so a `.send()` / `.timeout(` written in a
/// comment or doc example cannot fool the checks below, though a `//` INSIDE a
/// string literal (a URL like `"https://h"`) is not a comment, so a request
/// site on the same line is still seen. A door cannot hide behind a string's
/// double slash.
fn code_only(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for line in text.lines() {
        let bytes = line.as_bytes();
        let mut in_str = false; // inside a double-quoted string literal
        let mut i = 0;
        let mut cut = line.len();
        while i < bytes.len() {
            let c = bytes[i];
            if in_str {
                if c == b'\\' {
                    i += 2; // skip the escaped character
                    continue;
                }
                if c == b'"' {
                    in_str = false;
                }
            } else if c == b'"' {
                in_str = true;
            } else if c == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                cut = i;
                break;
            }
            i += 1;
        }
        out.push_str(&line[..cut]);
        out.push('\n');
    }
    out
}

/// True iff the file has at least one `reqwest::Client::builder()` (or an alias
/// ending in `Client::builder()`) AND every such builder carries `needle`
/// before its `.build(` (the shared place every request on that client
/// inherits): `.timeout(` a total, `.connect_timeout(` the connect phase.
fn builder_carries(text: &str, needle: &str) -> bool {
    let t = code_only(text);
    let mut from = 0;
    let mut any = false;
    while let Some(bi) = t[from..].find("Client::builder()") {
        any = true;
        let start = from + bi + "Client::builder()".len();
        let rest = &t[start..];
        let end = rest.find(".build(").unwrap_or(rest.len());
        if !rest[..end].contains(needle) {
            return false;
        }
        from = start + end;
    }
    any
}

/// A client-level total request timeout on every builder.
fn has_timed_client_builder(text: &str) -> bool {
    builder_carries(text, ".timeout(")
}

/// Some `Client::builder()` chain of the file carries a total `.timeout(`
/// before its `.build(` (a chain built otherwise, a test's control, is not
/// read).
fn carries_a_total(text: &str) -> bool {
    let t = code_only(text);
    let mut from = 0;
    while let Some(bi) = t[from..].find("Client::builder()") {
        let start = from + bi + "Client::builder()".len();
        let rest = &t[start..];
        let end = rest.find(".build(").unwrap_or(rest.len());
        if rest[..end].contains(".timeout(") {
            return true;
        }
        from = start + end;
    }
    false
}

/// The text of a WebSocket connect door: tokio-tungstenite's `connect_async` and every
/// connect named after it (`connect_async_with_config`, `connect_async_tls_with_config`),
/// so a door that passes a configuration is found and held as the plain one is.
const CONNECT_DOOR: &str = "connect_async";

/// A WebSocket handshake over a stream the caller opened (`client_async`, `client_async_tls`,
/// `client_async_with_config`, `client_async_tls_with_config`): its file is a door as a
/// connect's is.
const HANDSHAKE_DOOR: &str = "client_async";

/// Every `.rs` under `src/` whose code (comments stripped, string-aware)
/// contains a pattern, as a sorted list of paths relative to `src/`.
fn files_containing(pattern: &str) -> Vec<String> {
    files_whose_code(|code| code.contains(pattern))
}

/// As `files_containing`, the code compared in ASCII lower case, so a
/// pattern written in lower case is found in any letter case.
fn files_containing_lowercased(pattern: &str) -> Vec<String> {
    files_whose_code(|code| code.to_ascii_lowercase().contains(pattern))
}

fn files_whose_code(matches: impl Fn(&str) -> bool) -> Vec<String> {
    files_whose_code_under(&src(), matches)
}

/// As `files_whose_code`, under any root (the planted tree of
/// `a_websocket_connect_with_a_configuration_is_a_door_1338` among them).
fn files_whose_code_under(root: &Path, matches: impl Fn(&str) -> bool) -> Vec<String> {
    let mut out = Vec::new();
    let root = root.to_path_buf();
    let mut stack = vec![root.clone()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).expect("read_dir") {
            let path = entry.expect("entry").path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
                let text = fs::read_to_string(&path).expect("read rs");
                if matches(&code_only(&text)) {
                    let rel = path
                        .strip_prefix(&root)
                        .unwrap()
                        .to_string_lossy()
                        .replace('\\', "/");
                    out.push(rel);
                }
            }
        }
    }
    out.sort();
    out
}

/// The enumerated outward-request class: every file under `src/` that makes a
/// `reqwest` request, so a genuinely new door (a file not listed here) is
/// caught. Each note records who bounds it.
const KNOWN_SEND_FILES: &[&str] = &[
    // the shared outward builder (bsv-rs#1244): its production code builds
    // clients and makes no request of its own; its `.send()` are its own
    // loopback tests (a refused redirect, an answer made).
    "outward_client.rs",
    // auth transport (already bounded: client-level builder .timeout(30s)).
    "auth/transports/http/client.rs",
    "auth/transports/http/general.rs",
    "auth/transports/http/handshake.rs",
    // auth unauthenticated-fallback client (#1162): connect bound on its
    // builder, every exchange under the idle gap.
    "auth/transports/fetch_client.rs",
    // transaction (already bounded: per-request .timeout(..)).
    // the broadcasters' one request (the three broadcasters send through it).
    "transaction/broadcasters/request.rs",
    // the chain trackers' one request (both trackers send through it).
    "transaction/chain_trackers/request.rs",
    "transaction/fee_models/live_policy.rs",
    // storage (the downloader, #1162: connect bound and idle gap, a total
    // only when set; the uploader sends through the idle gap's exchange
    // below and makes no send of its own).
    "storage/downloader.rs",
    // overlay facilitators: lookup already bounded; broadcast send #1162.
    "overlay/facilitators.rs",
    // wallet substrates: default client #1162 (connect bound at the shared
    // builder, origin.rs, which also carries its unit tests); http_json and
    // http_wire make the send.
    "wallet/substrates/http_json.rs",
    "wallet/substrates/http_wire.rs",
    "wallet/substrates/origin.rs",
    // the idle gap's exchange (#1162): the uploader's sends, every one under
    // the gap; and its unit tests (loopback servers).
    "util/idle_gap.rs",
    "util/idle_gap_tests.rs",
    // the bounded response reader's unit tests (#1179): loopback servers on an
    // ephemeral port, each request under a client total; the reader sends none.
    "transaction/broadcasters/http_response.rs",
];

/// Files that open a WebSocket (the second kind of outward door).
const KNOWN_CONNECT_FILES: &[&str] = &["auth/transports/websocket_transport.rs"];

/// Files that await an inbound stream read (`.next().await`). The library's
/// one such site is the overlay lookup resolver's discovery, a
/// `FuturesUnordered` of per-call-bounded futures (each future already carries
/// its own bound), not a background socket read loop. The WebSocket receive
/// loop reads through `tokio::time::timeout(.., stream.next())`, so it is not
/// an unwrapped `.next().await` and is covered by its own bound assertion
/// below. The test helper `ping_with_the_clock_held` reads a test server's
/// Pong this way, inside a hold of the test's clock that ends at its own wall
/// bound (#1187).
const KNOWN_INBOUND_NEXT_AWAIT_FILES: &[&str] = &[
    "overlay/lookup_resolver/discovery.rs",
    "util/wall_paced_clock_tests.rs",
];

/// Files that read a Socket.IO frame (`recv_engineio(`): the dispatch itself
/// (bounded by the crate's cross-platform wait), the test frame sources that
/// implement the trait method, and `send_rule`'s compile-time `Send` check of
/// the trait method's future (a function never called, #843).
const KNOWN_RECV_ENGINEIO_FILES: &[&str] = &[
    "auth/transports/socketio/mod.rs",
    "auth/transports/socketio/tests.rs",
    "send_rule/auth.rs",
];

#[test]
fn every_reqwest_send_file_is_in_the_enumerated_class_1162() {
    let found = files_containing(".send()");
    let unlisted: Vec<&String> = found
        .iter()
        .filter(|f| !KNOWN_SEND_FILES.contains(&f.as_str()))
        .collect();
    assert!(
        unlisted.is_empty(),
        "a new reqwest request door is not in the outward-request class (classify and bound it, \
         then add it to KNOWN_SEND_FILES): {unlisted:?}"
    );
}

#[test]
fn every_websocket_connect_file_is_in_the_enumerated_class_1162() {
    let mut found = files_containing(CONNECT_DOOR);
    found.extend(files_containing(HANDSHAKE_DOOR));
    found.sort();
    found.dedup();
    let unlisted: Vec<&String> = found
        .iter()
        .filter(|f| !KNOWN_CONNECT_FILES.contains(&f.as_str()))
        .collect();
    assert!(
        unlisted.is_empty(),
        "a new WebSocket connect door is not in the outward-request class (classify and bound it \
         with a time bound, then add it to KNOWN_CONNECT_FILES): {unlisted:?}"
    );
}

#[test]
fn the_storage_uploader_is_bounded_by_its_connect_and_idle_gap_1162() {
    let text = read("storage/uploader.rs").expect("uploader.rs");
    let code = code_only(&text);
    // The uploader's private HTTP send helpers (exchange/get_upload_info/
    // upload_file/upload_request) were moved to `uploader_send.rs` for the line
    // ceiling (bsv-rs#1244); its sends are read there too.
    let send = code_only(&read("storage/uploader_send.rs").expect("uploader_send.rs"));
    // The uploader builds its client through the shared no-redirect builder
    // (bsv-rs#1244), so the connect bound lives on `build_uploader_client`'s
    // chain, not on a bare `Client::builder()` in this file.
    let bc_at = code
        .find("fn build_uploader_client(")
        .expect("build_uploader_client");
    let bc_body = &code[bc_at..bc_at + code[bc_at..].find("\n}\n").expect("its end")];
    assert!(
        bc_body.contains(".connect_timeout("),
        "the storage uploader must build its client with a connect timeout"
    );
    assert_eq!(
        code.matches(".send()").count() + send.matches(".send()").count(),
        0,
        "every uploader request goes through the idle gap's exchange, none sent here"
    );
    assert!(
        send.contains("exchange(build, Some(idle), self.max_response_bytes)"),
        "the uploader's exchange runs under its idle gap, its answer read under its size bound"
    );
    let gap = code_only(&read("util/idle_gap.rs").expect("idle_gap.rs"));
    let at = gap
        .find("pub(crate) async fn exchange(")
        .expect("idle_gap::exchange");
    assert!(
        gap[at..].contains("within_idle_gap_timed("),
        "idle_gap::exchange runs under the idle gap, a cut answering its time"
    );
    assert!(
        !code.contains(".json(&") && !send.contains(".json(&"),
        "an uploader request body goes through the idle clock, not reqwest's json body"
    );
    // `new` builds the bounded client, not a bare `Client::new()`: through
    // `holding` (since #1066 `new` reads the URL and hands its config there).
    let new_at = code
        .find("pub fn new(config: StorageUploaderConfig)")
        .expect("StorageUploader::new");
    let new_body = &code[new_at..new_at + code[new_at..].find("\n    }\n").unwrap()];
    assert!(
        new_body.contains("Self::holding("),
        "StorageUploader::new must build its uploader through holding"
    );
    let holding_at = code
        .find("fn holding(config: StorageUploaderConfig)")
        .expect("StorageUploader::holding");
    let holding_body =
        &code[holding_at..holding_at + code[holding_at..].find("\n    }\n").unwrap()];
    assert!(
        holding_body.contains("build_uploader_client("),
        "StorageUploader::holding must build its client through build_uploader_client"
    );
    // A changed idle bound rebuilds the client, so its connect bound moves
    // with it.
    let idle_at = code
        .find("pub fn with_idle_timeout_ms(")
        .expect("with_idle_timeout_ms");
    let idle_end = idle_at + code[idle_at..].find("\n    }").expect("its end");
    assert!(
        code[idle_at..idle_end]
            .contains("build_uploader_client(self.allow_http, idle_timeout_ms, self.timeout_ms)"),
        "a changed idle bound rebuilds the uploader's client"
    );
}

#[test]
fn the_storage_downloader_is_bounded_by_its_connect_and_idle_gap_1162() {
    let text = read("storage/downloader.rs").expect("downloader.rs");
    let code = code_only(&text);
    let at = code
        .find("fn build_downloader_client(")
        .expect("build_downloader_client");
    let body = &code[at..at + code[at..].find("\n}\n").expect("its end")];
    // The downloader builds its client through the shared no-redirect builder
    // (bsv-rs#1244), so the connect bound lives on `build_downloader_client`'s
    // chain, not on a bare `Client::builder()` in this file.
    assert!(
        body.contains(".connect_timeout("),
        "the storage downloader must build its client with a connect timeout"
    );
    assert!(
        body.contains("Some(total) => builder.timeout("),
        "the downloader's total is set only when the caller sets one"
    );
    assert_eq!(
        body.matches(".timeout(").count(),
        1,
        "the downloader's client carries no other total"
    );
    let download = &code[code.find("pub async fn download(").expect("download")..];
    assert!(
        download.contains(
            "build_downloader_client(self.allow_http, self.idle_timeout_ms, self.timeout_ms)"
        ),
        "the download builds its client through build_downloader_client"
    );
    let get = &code[code.find("async fn try_download(").expect("try_download")..];
    assert!(
        get.contains("within_idle_gap(&activity, idle,"),
        "the file GET runs under the idle gap"
    );
}

#[test]
fn the_overlay_broadcast_facilitator_send_is_bounded_1162() {
    let text = code_only(&read("overlay/facilitators.rs").expect("facilitators.rs"));
    let sends = text.matches(".send()").count();
    let timeouts = text.matches(".timeout(").count();
    assert!(
        timeouts >= sends,
        "every reqwest send in the overlay facilitators must carry a per-request timeout \
         ({sends} sends, {timeouts} timeouts)"
    );
}

#[test]
fn the_wallet_substrates_default_client_bounds_its_connect_alone_1162() {
    // The default client bounds the connect phase and no total: a wallet call
    // can wait on its user, as the reference's `fetch` does.
    let text = read("wallet/substrates/origin.rs").expect("origin.rs");
    assert!(
        builder_carries(&text, ".connect_timeout("),
        "the wallet substrates' default client must carry a connect timeout"
    );
    assert!(
        !carries_a_total(&text),
        "the wallet substrates' default client must carry no total timeout"
    );
    // The keepalive is written out explicitly (idle, interval and probe
    // count), so a later reqwest default does not silently change it (#1388);
    // RED on a tree whose builder drops a keepalive call.
    for needle in [
        ".tcp_keepalive(",
        ".tcp_keepalive_interval(",
        ".tcp_keepalive_retries(",
    ] {
        assert!(
            builder_carries(&text, needle),
            "the wallet substrates' default client must write out {needle}"
        );
    }
    // And neither substrate builds its default client with a bare Client::new().
    for f in [
        "wallet/substrates/http_json.rs",
        "wallet/substrates/http_wire.rs",
    ] {
        let text = read(f).expect(f);
        assert!(
            !code_only(&text).contains("Client::new()"),
            "{f} must not build its default client with an unbounded Client::new()"
        );
    }
}

#[test]
fn the_auth_fallback_is_bounded_by_its_connect_and_idle_gap_1162() {
    let text = read("auth/transports/fetch_client.rs").expect("fetch_client.rs");
    assert!(
        builder_carries(&text, ".connect_timeout("),
        "the auth fallback client must carry a connect timeout"
    );
    assert!(
        !carries_a_total(&text),
        "the auth fallback client must carry no total timeout by default"
    );
    assert!(
        code_only(&text).contains("within_idle_gap("),
        "every fallback exchange runs under the idle gap"
    );
    let fallback = code_only(&read("auth/clients/fallback.rs").expect("fallback.rs"));
    assert!(
        fallback.contains("self.fallback_idle_gap(),"),
        "the fallback hands fetch the client's idle gap"
    );
}

#[test]
fn every_door_bounded_before_1162_keeps_its_timeout_1162() {
    for f in [
        "transaction/broadcasters/request.rs",
        "transaction/chain_trackers/request.rs",
        "transaction/fee_models/live_policy.rs",
    ] {
        let t = code_only(&read(f).expect(f));
        let (sends, timeouts) = (t.matches(".send()").count(), t.matches(".timeout(").count());
        assert!(
            sends > 0 && timeouts >= sends,
            "{f}: {sends} sends, {timeouts} timeouts"
        );
    }
    let client = read("auth/transports/http/client.rs").expect("client.rs");
    assert!(
        has_timed_client_builder(&client),
        "the auth transport's client must carry its timeout"
    );
}

/// The offset of every WebSocket connect door in `code` (comments already
/// stripped) whose preceding 240 bytes hold no `timeout(`: a connect not
/// wrapped in a time bound.
fn unbounded_connects(code: &str) -> Vec<usize> {
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(ci) = code[from..].find(CONNECT_DOOR) {
        let at = from + ci;
        if !code[at.saturating_sub(240)..at].contains("timeout(") {
            out.push(at);
        }
        from = at + CONNECT_DOOR.len();
    }
    out
}

/// The time-bound walk: every `.rs` under `root` holding a WebSocket connect
/// door, each with the offsets of its connects that carry no time bound.
fn connect_walk(root: &Path) -> Vec<(String, Vec<usize>)> {
    files_whose_code_under(root, |code| code.contains(CONNECT_DOOR))
        .into_iter()
        .map(|rel| {
            let text = fs::read_to_string(root.join(&rel)).expect("a connect file's source");
            let unbounded = unbounded_connects(&code_only(&text));
            (rel, unbounded)
        })
        .collect()
}

#[test]
fn the_websocket_connect_is_time_bounded_1162() {
    // Every WebSocket connect door must wrap its connect in a time bound, so a
    // slow or stalled handshake resolves as a bounded transport error.
    let walked = connect_walk(&src());
    assert!(
        !walked.is_empty(),
        "the walk found no WebSocket connect door under src/"
    );
    for (f, unbounded) in walked {
        assert!(
            unbounded.is_empty(),
            "{f}: a WebSocket connect (`connect_async`, `connect_async_with_config`, ..) must be wrapped in a time bound (tokio::time::timeout), at {unbounded:?}"
        );
    }
}

// A connect that passes a configuration is a WebSocket door as the plain one
// is (#1338): the transport's own connect is found by that form, and the
// time-bound walk, run on a planted tree under a temporary folder, finds a
// planted configured connect without a bound and passes one with a bound.
#[test]
fn a_websocket_connect_with_a_configuration_is_a_door_1338() {
    assert!(
        files_containing(CONNECT_DOOR).contains(&"auth/transports/websocket_transport.rs".into()),
        "the transport's connect is not found as a WebSocket door"
    );
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let root = std::env::temp_dir().join(format!(
        "bsv-rs-connect-plant-1338-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(root.join("auth")).expect("the planted tree");
    let planted = "    let _ = connect_async_with_config(request, Some(config), false);\n";
    let bounded = "    let _ = tokio::time::timeout(limit, connect_async_with_config(request, Some(config), false));\n";
    fs::write(root.join("auth/planted.rs"), planted).expect("the plant");
    fs::write(root.join("auth/bounded.rs"), bounded).expect("the bounded control");
    let walked = connect_walk(&root);
    fs::remove_dir_all(&root).expect("the planted tree removed");
    assert_eq!(
        walked,
        vec![
            ("auth/bounded.rs".to_string(), Vec::new()),
            ("auth/planted.rs".to_string(), vec![12]),
        ],
        "the time-bound walk must find both planted connects and refuse the unbounded one alone"
    );
    let transport = read("auth/transports/websocket_transport.rs").expect("the transport's source");
    assert!(
        unbounded_connects(&code_only(&transport)).is_empty(),
        "the transport's connect carries no time bound"
    );
    assert!(
        code_only(&transport)
            .contains("connect_async_with_config(request, Some(connection_config()), false)"),
        "the transport's connect does not pass its named configuration (`connection_config()`)"
    );
}

// The completeness guard cannot be evaded by writing a request site after a
// `//` that sits inside a string literal on the same line: `code_only` is
// string-aware, so the `.send()` is still seen. (An earlier naive strip cut
// each line at the first `//`, which hid such a site, so a one-line door with
// a `//` URL could evade it.)
#[test]
fn the_comment_strip_does_not_hide_a_send_behind_a_string_with_a_double_slash_1162() {
    let planted = r#"    let r = client.get("https://host/path").send();"#;
    assert!(
        code_only(planted).contains(".send()"),
        "a request site after a `//` inside a string must still be seen (layout cannot evade the \
         completeness guard)"
    );
    // A genuine trailing comment is still stripped.
    let commented = r"    let x = 1; // this .send() is a comment";
    assert!(
        !code_only(commented).contains(".send()"),
        "a `.send()` written in a real trailing comment is stripped"
    );
    // The same for a WebSocket connect behind a string's double slash.
    let planted_ws = r#"    let s = connect("wss://host/path"); let _ = connect_async(url);"#;
    assert!(
        code_only(planted_ws).contains("connect_async("),
        "a connect_async after a `//`-containing string must still be seen"
    );
}

#[test]
fn every_inbound_next_await_file_is_in_the_enumerated_class_1162() {
    let found = files_containing(".next().await");
    let unlisted: Vec<&String> = found
        .iter()
        .filter(|f| !KNOWN_INBOUND_NEXT_AWAIT_FILES.contains(&f.as_str()))
        .collect();
    assert!(
        unlisted.is_empty(),
        "a new inbound stream-read door is not in the enumerated class (classify and bound it, \
         then add it to KNOWN_INBOUND_NEXT_AWAIT_FILES): {unlisted:?}"
    );
}

#[test]
fn every_recv_engineio_file_is_in_the_enumerated_class_1162() {
    let found = files_containing("recv_engineio(");
    let unlisted: Vec<&String> = found
        .iter()
        .filter(|f| !KNOWN_RECV_ENGINEIO_FILES.contains(&f.as_str()))
        .collect();
    assert!(
        unlisted.is_empty(),
        "a new Socket.IO frame-read door is not in the enumerated class (classify and bound it, \
         then add it to KNOWN_RECV_ENGINEIO_FILES): {unlisted:?}"
    );
}

#[test]
fn the_websocket_receive_loop_read_is_time_bounded_1162() {
    // The background receive loop's inbound stream read must be wrapped in a
    // time bound, so each `stream.next()` resolves within the read deadline.
    let text = read("auth/transports/websocket_transport.rs").expect("websocket_transport.rs");
    let t = code_only(&text);
    let mut from = 0;
    let mut any = false;
    while let Some(ni) = t[from..].find("stream.next()") {
        any = true;
        let at = from + ni;
        let before = &t[at.saturating_sub(120)..at];
        assert!(
            before.contains("timeout("),
            "the receive loop's stream.next() must be wrapped in a time bound \
             (tokio::time::timeout)"
        );
        from = at + "stream.next()".len();
    }
    assert!(any, "the receive loop's stream.next() read was not found");
}

#[test]
fn the_socketio_dispatch_read_is_bounded_1162() {
    // The Socket.IO dispatch read must be wrapped in the crate's cross-platform
    // wait, so each inbound frame read resolves within the idle bound.
    let text = read("auth/transports/socketio/mod.rs").expect("socketio/mod.rs");
    let t = code_only(&text);
    assert!(
        t.contains("wait_with_timeout(frames.recv_engineio()"),
        "the dispatch's recv_engineio() must be wrapped in the crate's cross-platform wait"
    );
}

/// #98: every outward door answers a fault of the way through the one
/// classifier (`transaction/broadcasters/transport_fault.rs` and its status
/// half, `fault_class.rs`), so a new door cannot answer a fault as text: each
/// file of the outward class (the files above with a request, the uploader,
/// the WebSocket transport, the fallback's status) names one of its
/// classifier calls, or a stated reason it makes no door of its own.
const FAULT_CLASS: &[(&str, &[&str], &str)] = &[
    (
        "outward_client.rs",
        &[],
        "its production code builds clients and makes no request; its sends are its own loopback tests",
    ),
    (
        "auth/transports/http/client.rs",
        &[],
        "its one send is a unit test's",
    ),
    (
        "auth/transports/http/general.rs",
        &["fault::auth_error"],
        "",
    ),
    (
        "auth/transports/http/handshake.rs",
        &["fault::auth_error"],
        "",
    ),
    (
        "auth/transports/fetch_client.rs",
        &["fault::error_fault"],
        "",
    ),
    (
        "auth/clients/fallback.rs",
        &["fault_class::status_class"],
        "",
    ),
    (
        "auth/transports/websocket_transport.rs",
        &["fault_class::status_class", "send_error("],
        "",
    ),
    (
        "transaction/broadcasters/request.rs",
        &["fault::send_failure", "fault::answered"],
        "",
    ),
    (
        "transaction/broadcasters/http_response.rs",
        &[],
        "reads an answer its caller classified; its sends are its unit tests'",
    ),
    (
        "transaction/chain_trackers/request.rs",
        &["fault::tracker_send_error", "fault::tracker_status_error"],
        "",
    ),
    (
        "transaction/fee_models/live_policy.rs",
        &["fault::error_fault", "fault::status_fault"],
        "",
    ),
    (
        "storage/downloader.rs",
        &["fault::overlay_error", "fault::overlay_status_error"],
        "",
    ),
    (
        "storage/uploader.rs",
        &["fault::overlay_error", "fault_class::status_class"],
        "",
    ),
    (
        "overlay/facilitators.rs",
        &["fault::overlay_error", "fault::overlay_status_error"],
        "",
    ),
    (
        "wallet/substrates/http_json.rs",
        &["fault::wallet_error"],
        "",
    ),
    (
        "wallet/substrates/http_wire.rs",
        &["fault::wallet_error", "fault::status_fault"],
        "",
    ),
    (
        "wallet/substrates/origin.rs",
        &[],
        "its one send is a unit test's",
    ),
    (
        "util/idle_gap.rs",
        &[],
        "hands the uploader its send error and answer unclassified",
    ),
    ("util/idle_gap_tests.rs", &[], "unit tests"),
];

#[test]
fn every_outward_door_names_the_one_classifier_98() {
    let mut doors = files_containing(".send()");
    doors.extend(files_containing(CONNECT_DOOR));
    doors.extend(files_containing(HANDSHAKE_DOOR));
    doors.push("storage/uploader.rs".into());
    doors.push("auth/clients/fallback.rs".into());
    doors.sort();
    doors.dedup();
    let mut errors = Vec::new();
    for door in &doors {
        match FAULT_CLASS.iter().find(|(file, ..)| file == door) {
            None => errors.push(format!("{door}: not in FAULT_CLASS")),
            Some((_, calls, reason)) => {
                let code = code_only(&read(door).expect("a door's source"));
                if calls.is_empty() && reason.is_empty() {
                    errors.push(format!("{door}: neither a classifier call nor a reason"));
                }
                for call in *calls {
                    if !code.contains(call) {
                        errors.push(format!("{door}: does not call {call}"));
                    }
                }
            }
        }
    }
    for (file, ..) in FAULT_CLASS {
        if !doors.iter().any(|door| door == file) {
            errors.push(format!("{file}: a FAULT_CLASS row naming no door"));
        }
    }
    assert!(errors.is_empty(), "{errors:#?}");
}

// A tracker's fault reaches `Transaction::verify`'s caller typed under
// `transaction` alone (#98): the `From` impl names the variant with no
// feature gate on its arm.
#[test]
fn a_tracker_fault_is_typed_without_wallet_98() {
    let src = fs::read_to_string(src().join("transaction/chain_tracker.rs")).expect("read");
    let (before, from) = src
        .split_once("impl From<ChainTrackerError> for crate::Error")
        .expect("the From impl");
    // The impl's own attributes: the lines above it back to the blank line.
    let head = &before[before.rfind("\n\n").map_or(0, |i| i + 2)..];
    assert!(
        !head.contains("cfg("),
        "the impl itself carries no gate (#98): {head}"
    );
    let body = &from[..from.find("\n}\n").expect("its end")];
    assert!(body.contains("ChainTrackerError::TransportFault"), "{body}");
    assert!(
        !body.contains("cfg(feature"),
        "the tracker's fault is typed under transaction alone (#98): {body}"
    );
}

// The answer's `Retry-After` is read by one reader (#98): every door that
// classifies a status asks `fault_class::retry_after_header` (the HTTP doors
// through `transport_fault::retry_after`), so a door cannot read the header
// by a rule of its own. The header's name, as the `http` crate's constant or
// as text, is code in those two files alone (test modules apart).
const RETRY_AFTER_READERS: &[&str] = &[
    "transaction/broadcasters/fault_class.rs",
    "transaction/broadcasters/transport_fault.rs",
];

#[test]
fn the_retry_after_header_has_one_reader_98() {
    let mut found = files_containing("RETRY_AFTER");
    // the header's name as text, in any letter case (`"Retry-after"`, `"RETRY-AFTER"`)
    found.extend(files_containing_lowercased("\"retry-after\""));
    found.sort();
    found.dedup();
    let strays: Vec<_> = found
        .iter()
        .filter(|file| !file.ends_with("_tests.rs") && !file.contains("/tests/"))
        .filter(|file| !RETRY_AFTER_READERS.contains(&file.as_str()))
        .collect();
    assert!(
        strays.is_empty(),
        "the Retry-After header read outside its one reader (#98): {strays:?}"
    );
    for reader in RETRY_AFTER_READERS {
        assert!(found.iter().any(|file| file == reader), "{reader}");
    }
    let class = code_only(&read("transaction/broadcasters/fault_class.rs").expect("read"));
    assert!(
        class.contains("pub(crate) fn retry_after_header("),
        "the reader"
    );
    let fault = code_only(&read("transaction/broadcasters/transport_fault.rs").expect("read"));
    assert!(
        fault.contains("fault_class::retry_after_header(headers)"),
        "transport_fault::retry_after asks the one reader"
    );
}

/// The body of `try_download` (and the impl close after it): from its `fn`
/// header to the nearest column-0 `}` after it (the `impl` block's close; no
/// column-0 `}` lies inside the method).
fn try_download_region(downloader: &str) -> &str {
    let start = downloader
        .find("async fn try_download(")
        .expect("try_download must exist in downloader.rs");
    let rest = &downloader[start..];
    let end = start
        + rest
            .find("\n}\n")
            .expect("the impl block must close after try_download");
    &downloader[start..end]
}

#[test]
fn the_host_body_read_is_cap_guarded_1179() {
    let downloader = read("storage/downloader.rs").expect("downloader.rs");
    let region = try_download_region(&downloader);

    // The declared-length pre-check: an over-declared body is refused before any
    // read.
    assert!(
        region.contains(".content_length()"),
        "try_download must pre-check the declared Content-Length against the cap"
    );

    // The per-chunk guard: a chunk that would carry the payload past the cap is
    // refused BEFORE it is appended.
    assert!(
        region.contains("if chunk.len() > max - data.len()"),
        "try_download must refuse a chunk that passes the cap before extending the buffer"
    );

    // The buffer is only ever extended inside that guarded loop (the one host
    // body read), and only one streamed read exists in the whole file.
    assert_eq!(
        region.matches("data.extend_from_slice(&chunk)").count(),
        1,
        "try_download must extend the buffer exactly once, under the guard"
    );
    assert_eq!(
        downloader.matches(".chunk()").count(),
        1,
        "`.chunk()` must appear exactly once in downloader.rs, inside the guarded try_download loop"
    );

    // ...and never a whole-body buffer that would read before the bound applies.
    for forbidden in ["response.bytes()", "response.text()", "response.json()"] {
        assert!(
            !region.contains(forbidden),
            "try_download must not read the whole body at once (`{forbidden}`); \
             read it chunk by chunk under the cap"
        );
    }

    // The cap is bound to the field (not a hard-coded literal at the read), and
    // nothing a host or its advertisement declares raises it, as the reference
    // reads every download under its flat bound (`StorageDownloader.ts:9`).
    assert!(
        region.contains("let max = self.max_download_bytes;"),
        "the cap applied in try_download must be the configurable max_download_bytes field"
    );
}
