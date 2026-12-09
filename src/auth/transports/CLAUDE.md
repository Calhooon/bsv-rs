# BSV Auth Transports Module
> Transport layer implementations for BRC-31 authentication messages

## Overview

This module provides transport layer implementations for sending and receiving authentication messages in the BRC-31 (Authrite) protocol. It defines the `Transport` trait for pluggable transports and includes three implementations: HTTP-based (`SimplifiedFetchTransport`), WebSocket-based (`WebSocketTransport`), and mock (`MockTransport`). The HTTP transport implements BRC-104 for authenticated HTTP communication.

## Files

| File | Purpose |
|------|---------|
| `mod.rs` | Module root with exports and usage examples |
| `fetch_client.rs` | #423 native fallback I/O adapter (the alias `NativeFetchClient` crate-private since #843dforeign); Content-Length and streamed chunks bounded by the client's response limit before buffering; the default client bounds its connect phase and every exchange runs under a 30 s idle gap (`crate::util::idle_gap`; after a body's last chunk until the answer's first byte, the gap plus `min(body length, 16 MiB) / 8,000 B/s` for the buffered bytes to drain), no total, a caller's client (`AuthFetch::with_client`) under its own bounds alone (#1162); its tests `fetch_client_tests.rs` |
| `http.rs` | Transport trait, HTTP transport, mock transport; re-exports the payload types of `http/payload.rs` |
| `http/payload.rs` | The BRC-104 general payload types `HttpRequest` and `HttpResponse` and their varint codec (`take`, `read_varint`, `write_varint`), moved unchanged from `http.rs` with their unit tests (#1187); the two `from_payload` share `read_request_id` and `take_field`. `HttpResponse::from_payload` reads its status, headers and body through the lenient readers (`read_varint`, `read_headers`, `read_body`), each refusal's words passed in by its caller, as before (#1325); `HttpRequest::from_payload` reads every length strictly (`read_strict_text`, `read_request_headers`, `read_strict_body`) under the reference's request bounds, each refusal in the reference's words (#1489) |
| `http/payload_refusals_tests.rs` | #1325: every refusal of both `from_payload` by its exact words, on payloads `to_payload` builds and then cuts or changes at one place, and of two faults in one payload the one the reader meets earlier |
| `http/signed_headers.rs` | #1490: the signed header list of a BRC-104 general message, public as `signed_request_headers` and `signed_response_headers` (re-exported at `auth::transports`, under `auth` alone, wasm32 included): from a message's headers as the caller holds them, the signed ones (a request: `x-bsv-*` but `x-bsv-auth*`, `authorization`, the name `content-type` alone (a longer name such as `content-type-options` unsigned since #1501), its value as `authenticatedContentType` gives it (`auth::utils::authenticated_content_type`, beside the multipart transport since #1488); a response: the same less the content type), names lower-cased, ordered by `wallet::collation::sort_field_names`, a signed name given twice refused in the request reader's words (`Result`), so every list returned is one `HttpRequest::from_payload` reads back; the one name rule `header_class` (`pub(crate)`) is read by the client's refusals too. The client (`auth::clients::request`) and the transport's response reader (`response_bounds::signed_headers`) build their lists through it; tests `tests/auth_signed_headers_1490.rs` |
| `http/client.rs` | The HTTP transport's client (`http` feature, #320): `default_client` (`new`'s), `with_client`, `refuse_redirect` |
| `http/handshake.rs` | Handshake send/status/JSON words (#410), an empty 2xx answer to a non-initial message `Ok` unparsed (#1071), bounded body and certificate-header text retained before its typed parse (#416) and the Peer's ordered re-serialization (#426) |
| `http/body.rs` | #416: streaming caps, Content-Length check, 1 MiB handshake / 16 MiB application defaults, configurable through positive-safe-integer builders |
| `http/response_bounds.rs` | #416: bounded hex signature, through the one form check `decode_signature_header` of `http.rs` (#1313); optional canonical 32-byte request ID; signed headers: 512, name 1–1,024 bytes, value ≤32,768 bytes, total ≤262,144 bytes; fetch's joined UTF-8 text, the list itself `signed_response_headers` (#1490); its tests `response_bounds_tests.rs` (#1313) |
| `http/general.rs` | General exchange moved from `http.rs`; applies response checks, preserves `certificateRequest`, omits an absent request ID; retains certificate header text for the Peer's JSON.stringify preimage (#426) |
| `http/json_syntax.rs` | Node 22 JSON syntax diagnostics after serde refuses; iterative, input-bounded states, no fixed depth cutoff, 20-unit context (#410) |
| `http/unauthenticated.rs` | A general answer's authentication (`http` feature, #354): `head` (the status, the status line's own reason phrase from hyper's `ext::ReasonPhrase`, the headers), `refuse_unauthenticated`, `sender` (the answer's identity key), the reference's `#validateResponseAuthentication` and `#createUnauthenticatedResponseError` with its body preview, an unsigned 429, 502, 503 or 504 a transport fault by `status_fault` |
| `websocket_transport.rs` | WebSocket transport (requires `websocket` feature); `WebSocketTransportOptions` and `WebSocketTransport` print `base_url` through `crate::util::debug_redact::Url` (since the secret Debug change's second fold); a connection is opened with `connection_config()`, every figure set by name (64 MiB a message, 16 MiB a frame, a 128 KiB write buffer with no cap on what waits, reads of 4 KiB), the figures it connected with on tokio-tungstenite 0.24, so a library default that moves moves no bound (#1338) |
| `websocket_bounds_1338_tests.rs` | #1338: the connection's figures, and a frame and a message at their bounds read and dispatched, one byte past refused with the connection dropped and nothing dispatched; a binary frame holding an auth message dispatched, and one that is not UTF-8 passed over with the next frame read; each test waits on its connect and its read for a day and on a hang for ten minutes, so the host's pace decides no verdict |

## Key Exports

### Transport Trait

The core abstraction for message transport:

```rust
#[async_trait]
pub trait Transport: Send + Sync {
    /// Sends an authentication message.
    async fn send(&self, message: &AuthMessage) -> Result<()>;

    /// Registers a callback for incoming messages.
    fn set_callback(&self, callback: Box<TransportCallback>);

    /// Clears the registered callback.
    fn clear_callback(&self);
}
```

### TransportCallback

Type alias for async callback functions:

```rust
pub type TransportCallback =
    dyn Fn(AuthMessage) -> Pin<Box<dyn Future<Output = Result<()>> + Send>>
        + Send
        + Sync;
```

### SimplifiedFetchTransport

HTTP-based transport for production use:

```rust
pub struct SimplifiedFetchTransport {
    base_url: String,
    #[cfg(feature = "http")]
    client: reqwest::Client,
    // Private response limits behind the http feature (1 MiB / 16 MiB).
    callback: Arc<StdRwLock<Option<Box<TransportCallback>>>>,
}

impl SimplifiedFetchTransport {
    pub fn new(base_url: &str) -> Self
    #[cfg(feature = "http")]
    pub fn with_client(base_url: &str, client: reqwest::Client) -> Self   // #320
    #[cfg(feature = "http")]
    pub fn with_max_response_bytes(self, bytes: usize) -> Result<Self>
    #[cfg(feature = "http")]
    pub fn with_max_handshake_response_bytes(self, bytes: usize) -> Result<Self>
    pub fn base_url(&self) -> &str
    pub fn message_to_headers(&self, message: &AuthMessage) -> Vec<(String, String)>
    pub fn headers_to_message_fields(&self, header_map: &[(String, String)])
        -> Result<(Option<String>, Option<String>, Option<Vec<u8>>)>
}
```

Features:
- Sends handshake messages (InitialRequest, InitialResponse, CertificateRequest, CertificateResponse) as JSON POST to `/.well-known/auth`
- An empty 2xx answer to any handshake message but an InitialRequest completes the send with nothing handed to the callback, as both references complete it; a non-empty body is parsed, a non-2xx answer refused, and an empty answer to an InitialRequest stays `Unexpected end of JSON input` (#1071, `tests/auth_http_empty_reply_1071.rs`)
- Sends General messages via BRC-104: deserializes payload as `HttpRequest`, makes actual HTTP request with auth headers, writes the response payload (the request ID omitted when its header is absent)
- Automatically strips trailing slashes from base URL
- Uses `reqwest` client (requires `http` feature): `new` builds one with a 30 s request timeout (`REQUEST_TIMEOUT` in `http/client.rs`, pinned by its unit tests through `default_client_with`, #676) and a 10 s connect timeout, `pool_max_idle_per_host(0)` and `redirect(Policy::none())`; `with_client` takes the caller's, used as given (its timeouts, proxy, resolution and redirect policy the caller's), the reference's `fetchClient` (`ts-stack@edf6e03` `SimplifiedFetchTransport.ts:64-67`; #320)
- Refuses an answer with a redirect status (301, 302, 303, 307, 308) on both paths before its body, whatever the client, as the reference's `redirect: 'error'` (`:128`, `:212`) does; a client that follows redirects has followed them before the transport sees the answer
- Refuses a general answer missing any of `x-bsv-auth-version`, `x-bsv-auth-identity-key`, `x-bsv-auth-signature` (absent, or white space alone) after its body is read and before a message is built, in the reference's words (`SimplifiedFetchTransport.ts:220-232`, `:464-494`, the body preview `:512-579`; #354), the reason phrase the status line's own (the canonical one when the line carries that one), an unsigned 429, 502, 503 or 504 a `TransportFault` of #87's class with those words its detail; a successful handshake's answer has no header check, as in the reference; a non-2xx handshake uses the same formatter with `response lacked required BSV auth headers` (#410)
- Uses `std::sync::RwLock` for callback storage (synchronous access, no tokio::spawn needed)
- Invokes registered callback with response messages
- Implements `Debug` trait with redacted internal fields

### WebSocketTransport

WebSocket-based transport for full-duplex communication (requires `websocket` feature):

```rust
pub struct WebSocketTransport {
    base_url: String,
    sink: Arc<Mutex<Option<WsSink>>>,
    on_data_callbacks: Arc<RwLock<Vec<Box<TransportCallback>>>>,
    read_deadline_secs: u64,
}

impl WebSocketTransport {
    pub fn new(options: WebSocketTransportOptions) -> Result<Self>
    pub fn base_url(&self) -> &str
    pub fn read_deadline_secs(&self) -> u64
}
```

Configuration:

`#[non_exhaustive]` since #843d8a (`WebSocketTransportOptions::new(base_url)` and `with_read_deadline_secs`; the fields stay readable):

```rust
#[non_exhaustive]
pub struct WebSocketTransportOptions {
    pub base_url: String,           // Must start with ws:// or wss://
    pub read_deadline_secs: Option<u64>,  // Defaults to 30 if None or 0
}
```

The connect handshake (`connect_async_with_config`, with `connection_config()`) is wrapped in a time bound set on the transport (`DEFAULT_WEBSOCKET_CONNECT_TIMEOUT_MS`, 30 s default; raised with `WebSocketTransport::with_connect_timeout_ms` and read with `WebSocketTransport::connect_timeout_ms`), so the connect resolves as a bounded transport error once a server is this slow to complete the upgrade (the outward-request class). The bound lives on the transport, not on the options record.

Features:
- Lazy connection: WebSocket connection established on first `send()` call
- Background receive loop: spawns a tokio task that reads incoming messages and dispatches to all registered callbacks (`receive_loop` reads and decodes each message; `dispatch` hands it to every callback under one read of the list)
- JSON-serialized `AuthMessage` payloads over WebSocket text frames (also accepts binary frames); written with `to_string` and read with `from_str`, so the signed certificate texts pass through as transmitted (#280)
- Connection dropped on send/receive errors (matches Go SDK behavior); a receive loop clears the stored sink only while it is still its own connection's, so an earlier connection's loop, ending at its deadline, its close or its error, leaves a later connection's sink in place (#1162)
- Read deadline (`read_deadline_secs`, 30 s by default, Go's figure): the receive loop drops the connection once no inbound message or control frame arrives for it, the timer reset by each inbound message or control frame, where Go's deadline is set at each send (#1162)
- The Socket.IO dispatch (`socketio/mod.rs`, `run_dispatch`): an idle read bound, `DEFAULT_SOCKETIO_IDLE_TIMEOUT_SECS` (45 s) by default and `run_dispatch_with_idle_timeout_secs` to change it, reset by each frame, through `crate::auth::peer::wait_with_timeout` (a Tokio timer on native, so it runs inside a Tokio runtime with time enabled; `futures_timer` under `wasm`, a bound past 2^31 - 1 ms no bound there) (#1162)
- Requires at least one callback registered before sending (returns `TransportError` otherwise)
- URL validation: rejects non-`ws://`/`wss://` schemes and empty hosts
- Supports multiple callbacks (unlike HTTP transport which stores a single callback)
- Ping/Pong handled automatically by tungstenite
- Malformed incoming JSON messages silently skipped (matches Go SDK behavior)
- Implements `Debug` trait with base_url and read_deadline_secs (the transport's Debug also shows connect_timeout_ms)

### MockTransport

Testing transport for unit tests:

```rust
#[derive(Default)]
pub struct MockTransport {
    sent_messages: Arc<RwLock<Vec<AuthMessage>>>,
    response_queue: Arc<RwLock<Vec<AuthMessage>>>,
    callback: Arc<RwLock<Option<Box<TransportCallback>>>>,
}

impl MockTransport {
    pub fn new() -> Self
    pub async fn queue_response(&self, message: AuthMessage)
    pub async fn get_sent_messages(&self) -> Vec<AuthMessage>
    pub async fn clear_sent(&self)
    pub async fn receive_message(&self, message: AuthMessage) -> Result<()>
}
```

Features:
- Records all sent messages for assertion
- Queues response messages to be returned in order (FIFO)
- Simulates incoming messages via `receive_message()`
- Thread-safe with `Arc<RwLock<...>>` for concurrent access (uses `tokio::sync::RwLock`)
- Uses `tokio::spawn` for `set_callback`/`clear_callback` (async write to tokio RwLock from sync methods)
- Implements `Default` and `Debug` traits

### HttpRequest

Deserialized HTTP request from General message payload (BRC-104):

```rust
pub struct HttpRequest {
    pub request_id: [u8; 32],   // Request correlation ID
    pub method: String,          // HTTP method (GET, POST, etc.)
    pub path: String,            // URL path (e.g., "/api/users")
    pub search: String,          // URL query string (e.g., "?foo=bar")
    pub headers: Vec<(String, String)>,  // HTTP headers
    pub body: Vec<u8>,           // Request body
}

impl HttpRequest {
    pub fn from_payload(payload: &[u8]) -> Result<Self>
    pub fn to_payload(&self) -> Vec<u8>
    pub fn url_postfix(&self) -> String  // Returns path + search
}
```

Payload format: `[request_id: 32][method: varint+str][path: varint+str][search: varint+str][headers: varint+pairs][body: varint+bytes]`

`from_payload` reads the request under the reference's `deserializeRequestPayload` bounds (`ts-stack@edf6e03` `SimplifiedFetchTransport.ts:588-690`), applied there on both the send path (`#prepareGeneralRequest`, `:187`) and the read path as they are here: a canonical CompactSize length at every field (the reference's `readVarIntNumStrict`, the shared `crate::auth::compact_size`), the method capped at 32 bytes, the path and query at 8192, the header count at 512, each header name 1 to 1024 bytes and each value at 32 KiB (256 KiB for `x-bsv-payment`), the running header-byte total at 256 KiB, a repeated header name refused, the body from `-1` to 16 MiB, and the whole payload at 16 MiB, each refusal in the reference's words.

### HttpResponse

HTTP response to be serialized as General message payload (BRC-104):

```rust
pub struct HttpResponse {
    pub request_id: [u8; 32],   // Request ID from response header
    pub status: u16,             // HTTP status code
    pub headers: Vec<(String, String)>,  // x-bsv-* and authorization headers
    pub body: Vec<u8>,           // Response body
}

impl HttpResponse {
    pub fn from_payload(payload: &[u8]) -> Result<Self>
    pub fn to_payload(&self) -> Vec<u8>
}
```

Payload format: `[request_id: 32][status: varint][headers: varint+pairs][body: varint+bytes]`

`from_payload`, the transport payload decoder, reads the status varint into the `u16` status field through a checked conversion, refusing a value past `u16` with an `authenticated response status out of range` `AuthError` rather than folding it to its low 16 bits (#1244). It reads the field width alone; the HTTP status range 200 to 599 is the authenticated-response reader's (`Response::from_authenticated_payload`, `src/auth/clients/response.rs`), which matches the reference's `AuthFetch` bound.

`from_payload` reads every length prefix (the status, the header count, each header name and value length and the body length) as a plain Bitcoin varint (`read_varint`): a non-minimal encoding is read for its value and the all-ones form is read as the empty sentinel. The reference's strict response reader reads each with `readVarIntNumStrict` and refuses a non-canonical length and one past `2^53 - 1`, and this crate's `Response::from_authenticated_payload` reads them that strict way through `crate::auth::compact_size`, as the request reader (`read_strict_len`) and the certificate reader do; the difference is stated in the root `CLAUDE.md` divergence list, pinned by `tests/auth_response_payload_varint_1489.rs` (#1489).

### The signed header lists (#1490)

```rust
pub fn signed_request_headers(
    request_headers: impl IntoIterator<Item = (impl AsRef<str>, impl AsRef<str>)>,
) -> Result<Vec<(String, String)>>
pub fn signed_response_headers(
    response_headers: impl IntoIterator<Item = (impl AsRef<str>, impl AsRef<str>)>,
) -> Result<Vec<(String, String)>>
```

The headers a BRC-104 request's or response's signature covers, from the message's headers as the caller holds them (any case, any order), ready for `HttpRequest::headers` or `HttpResponse::headers`: a request signs `x-bsv-*` but `x-bsv-auth*`, `authorization` and the name `content-type` alone, as the reference's client and server read it (a longer name that begins with it, `Content-Type-Options`, is unsigned since #1501; a `multipart/form-data` value whole, any other its media type trimmed by `util::js_trim`), a response the same less the content type; names lower-cased, other values as given, ordered by the reference's `localeCompare` (`wallet::collation::sort_field_names`). A signed name given twice after lower-casing is refused, `Error::AuthError` in the words `HttpRequest::from_payload` gives a repeated header name (`Authenticated request contains duplicate header: <name>`, `SimplifiedFetchTransport.ts:666` at `ts-stack@edf6e03`), so every list returned is one that reader reads back; no rule selects an empty name. Every other header is left out, as the reference's express middleware leaves it out (`authMiddlewareHelpers.ts:120-140`, `index.ts:2086-2110` at `ts-stack@57c5f130`). `AuthFetch` refuses an `x-bsv-auth*` header or an unsigned one before it builds its list (`AuthFetch.ts:733-752`); the transport builds a received response's list from the headers as `fetch` reads them (`response_bounds::value`: repeated values joined with `, `, each trimmed) and bounds it after. One implementation: no other code of the crate selects, rewrites or orders a signed header (the general request's send filter in `http/general.rs` picks the headers it sends from a payload already built).

### BRC-104 HTTP Headers

The `headers` module defines constants for authenticated HTTP communication:

```rust
pub mod headers {
    pub const VERSION: &str = "x-bsv-auth-version";
    pub const IDENTITY_KEY: &str = "x-bsv-auth-identity-key";
    pub const NONCE: &str = "x-bsv-auth-nonce";
    pub const YOUR_NONCE: &str = "x-bsv-auth-your-nonce";
    pub const SIGNATURE: &str = "x-bsv-auth-signature";
    pub const MESSAGE_TYPE: &str = "x-bsv-auth-message-type";
    pub const REQUEST_ID: &str = "x-bsv-auth-request-id";
    pub const REQUESTED_CERTIFICATES: &str = "x-bsv-auth-requested-certificates";
}
```

| Header | Purpose | Format |
|--------|---------|--------|
| `x-bsv-auth-version` | Protocol version | `"0.1"` |
| `x-bsv-auth-identity-key` | Sender's public key | hex |
| `x-bsv-auth-nonce` | Sender's nonce | base64 |
| `x-bsv-auth-your-nonce` | Peer's previous nonce | base64 |
| `x-bsv-auth-signature` | Response signature | nonempty even-length hex, at most 2,048 characters |
| `x-bsv-auth-message-type` | Message type | string |
| `x-bsv-auth-request-id` | Request correlation ID | base64 |
| `x-bsv-auth-requested-certificates` | Certificate requirements | JSON |

## Usage

### Creating an HTTP Transport

```rust
use bsv_rs::auth::transports::SimplifiedFetchTransport;

let transport = SimplifiedFetchTransport::new("https://example.com");
assert_eq!(transport.base_url(), "https://example.com");
```

### Creating a WebSocket Transport

```rust
use bsv_rs::auth::transports::{WebSocketTransport, WebSocketTransportOptions};

let transport = WebSocketTransport::new(
    WebSocketTransportOptions::new("wss://example.com/ws").with_read_deadline_secs(Some(60)),
)
.unwrap();
assert_eq!(transport.base_url(), "wss://example.com/ws");
assert_eq!(transport.read_deadline_secs(), 60);
```

### Creating HTTP Request Payloads

```rust
use bsv_rs::auth::transports::HttpRequest;

let request = HttpRequest {
    request_id: [42u8; 32],
    method: "POST".to_string(),
    path: "/api/v1/users".to_string(),
    search: String::new(),
    headers: vec![
        ("content-type".to_string(), "application/json".to_string()),
    ],
    body: b"{\"name\":\"Alice\"}".to_vec(),
};

let payload = request.to_payload();
let decoded = HttpRequest::from_payload(&payload).unwrap();
assert_eq!(decoded.url_postfix(), "/api/v1/users");
```

### Using MockTransport in Tests

```rust
use bsv_rs::auth::transports::{MockTransport, Transport};
use bsv_rs::auth::types::{AuthMessage, MessageType};

#[tokio::test]
async fn test_auth_flow() {
    let transport = MockTransport::new();

    // Set up callback to capture received messages
    let received = Arc::new(RwLock::new(Vec::new()));
    let received_clone = received.clone();
    transport.set_callback(Box::new(move |msg| {
        let received = received_clone.clone();
        Box::pin(async move {
            received.write().await.push(msg);
            Ok(())
        })
    }));

    // Wait for callback to be set (tokio::spawn in set_callback)
    tokio::time::sleep(tokio::time::Duration::from_millis(10)).await;

    // Queue a response and send a message
    let response = AuthMessage::new(MessageType::InitialResponse, key);
    transport.queue_response(response).await;
    transport.send(&request).await.unwrap();
    assert_eq!(transport.get_sent_messages().await.len(), 1);
}
```

## Internal Methods

### SimplifiedFetchTransport Internal Methods

| Method | Purpose |
|--------|---------|
| `auth_url()` | Returns `{base_url}/.well-known/auth` |
| `message_to_headers()` | Converts AuthMessage to HTTP header pairs |
| `headers_to_message_fields()` | Parses HTTP headers into nonce, your_nonce, signature |
| `invoke_callback()` | Invokes the registered callback with a message |

### WebSocketTransport Internal Methods

| Method | Purpose |
|--------|---------|
| `connect()` | Establishes WebSocket connection, spawns background receive loop |
| `upgrade_answer_for_test(answer)` | The connect's reading of an upgrade answer held in memory (`#[doc(hidden)]`, `internal-test-doors` and the unit tests alone; #1215): the request `connect()` forms, the same handshake on a stream that swallows the request and reads `answer` to its end, a failure classed by `connect_error`; `Ok` an upgrade completed, `None` a handshake that waited (an in-memory stream makes none); no socket, no task, no time bound. The fuzz target `fuzz_websocket_upgrade` drives it; `websocket_upgrade_door_1215_tests.rs` holds it to `send` over a loopback socket on the fuzz seeds |

### Varint Encoding (Internal)

The module uses Bitcoin-style varint encoding for payload serialization (in `http/payload.rs`):

| Function | Purpose |
|----------|---------|
| `read_varint(bytes)` | Reads a varint, returns `(i64_value, bytes_consumed)` |
| `write_varint(value)` | Writes an i64 value as varint bytes |

Varint sizes (Bitcoin-style):
- `0-252`: 1 byte (value directly)
- `253-65535`: 3 bytes (0xFD prefix + 2 bytes LE)
- `65536-4294967295`: 5 bytes (0xFE prefix + 4 bytes LE)
- Larger values: 9 bytes (0xFF prefix + 8 bytes LE)
- `-1` (empty/missing convention): 9 bytes (0xFF + 8 bytes of 0xFF)

## Message Routing

`SimplifiedFetchTransport` routes messages based on `MessageType`:

| Message Type | Destination |
|--------------|-------------|
| `InitialRequest` | POST to `/.well-known/auth` as JSON |
| `InitialResponse` | POST to `/.well-known/auth` as JSON |
| `CertificateRequest` | POST to `/.well-known/auth` as JSON |
| `CertificateResponse` | POST to `/.well-known/auth` as JSON |
| `General` | BRC-104: Parse payload as `HttpRequest`, make HTTP request with auth headers, wrap response in `HttpResponse` payload |

`WebSocketTransport` sends all message types as JSON text frames over WebSocket.

### General Message Flow (BRC-104, HTTP only)

1. Deserialize `AuthMessage.payload` as `HttpRequest`
2. Build HTTP request to `{base_url}{url_postfix}` with method from payload
3. Add auth headers (version, identity_key, nonce, your_nonce, signature, request_id)
4. Include original headers (`x-bsv-*`, `authorization`, `content-type`) excluding `x-bsv-auth-*`
5. Send request with body from payload
6. Read the bounded body, then refuse the answer unless it carries `x-bsv-auth-version`, `x-bsv-auth-identity-key` and `x-bsv-auth-signature` (#354)
7. Check the signature's hex shape; create the `AuthMessage`, preserving `certificateRequest` and using the answer's identity key as its sender (until 0.9.0-beta.1 the request's own key when the header was absent)
8. Bound and retain the certificate header's text before its typed parse, then the Peer verifies its JSON.stringify form, preserving property order and extra properties (#416, #426)
9. Build the response payload: optional request ID (since #416, absent means no ID bytes, previously the outgoing ID), status, bounded and sorted signed headers (`x-bsv-*` except `x-bsv-auth*`, plus `authorization`), body
10. Extract the nonce and your_nonce from response headers
11. Invoke callback with response message

## Feature Flags

```toml
# HTTP transport requires the http feature
bsv-rs = { version = "0.3", features = ["auth", "http"] }

# WebSocket transport requires the websocket feature (adds tokio-tungstenite, futures-util)
bsv-rs = { version = "0.3", features = ["auth", "websocket"] }
```

Without the `http` feature, `SimplifiedFetchTransport::send()` returns an error:

```rust
Error::AuthError("HTTP transport requires the 'http' feature".into())
```

The `websocket` feature is opt-in and not included in `full`. It gates:
- The `websocket_transport` submodule in `mod.rs`
- The `WebSocketTransport` and `WebSocketTransportOptions` re-exports

## Dependencies

- `async_trait` - Async trait support for `Transport`
- `std::sync::RwLock` - Synchronous callback storage for `SimplifiedFetchTransport`
- `tokio::sync::RwLock` - Async state storage for `MockTransport` and `WebSocketTransport`
- `tokio::sync::Mutex` - Async mutex for WebSocket write half
- `reqwest` - HTTP client (optional, requires `http` feature)
- `tokio-tungstenite` - WebSocket client (optional, requires `websocket` feature)
- `futures-util` - Stream/Sink extensions for WebSocket (optional, requires `websocket` feature)
- `serde_json` - JSON serialization for certificate requests and auth messages

## Error Handling

| Error | Cause |
|-------|-------|
| `AuthError("HTTP transport requires the 'http' feature")` | Sending without `http` feature |
| `TransportFault { fault, status: None, detail: "HTTP request failed: {}" }` | A connection error (`NeverSent`) or a timeout, reset or other send failure (`MayHaveBeenReceived`), both paths (#87); a request that could not be built stays `AuthError` with the same text |
| `TransportFault { fault, status: Some(s), detail: "Received HTTP {status} {reason} from {url} without valid BSV authentication (response lacked required BSV auth headers)" }` | With ` - body preview: {preview}` for a nonempty body (#410). A handshake answered 429, or 503 with `Retry-After` (`RateLimited` with its wait), or 502, 503, 504 (`MayHaveBeenReceived`); the status read before the body (#87) |
| `AuthError("Network error while sending authenticated request to {url}: fetch failed")` | An answer with a redirect status (301, 302, 303, 307, 308) on either path, read before the body; the named host's answer, not a `TransportFault` (#320); Node 22's outer wrapper matched, its `TypeError: fetch failed` → `Error: unexpected redirect` cause chain absent here (#410) |
| `AuthError("Received HTTP {status} {reason} from {url} without valid BSV authentication (response lacked required BSV auth headers)")` | Any other non-2xx handshake HTTP response, with the same optional body preview (#410) |
| `TransportFault`, else `AuthError("Failed to read auth response: {}")` | Failed to read handshake response body |
| `AuthError("Unexpected token ...")`, `AuthError("Unexpected end of JSON input")`, or Node 22's positioned syntax diagnostic | Invalid JSON in a handshake response, with no header wrapper (#410); syntactically valid JSON that Rust's `AuthMessage` cannot represent keeps `Failed to parse auth response: {serde error} - body: {body}` |
| `AuthError("Failed to parse x-bsv-auth-requested-certificates returned by {url}: {value}. {cause}")` | Malformed certificate-request header on any general response; `{cause}` is Node 22's syntax diagnostic (#410); typed shape errors retain serde's words |
| `AuthError("General message must have payload")` | General message missing payload |
| `TransportFault`, else `AuthError("Failed to read response: {}")` | Failed to read General message HTTP response body (a signed General answer of any status but a redirect is passed to the caller as its `HttpResponse`, unchanged) |
| `TransportFault { fault, status: Some(s), detail: "Received HTTP {status} {reason} from {url} without valid BSV authentication (missing headers: {names})" }`, then ` - body preview: {preview}` for a body | A General answer missing any of the three auth headers with status 429, or 503 with `Retry-After` (`RateLimited` with its wait), or 502, 503, 504 (`MayHaveBeenReceived`): a gateway's or a limiter's answer, not the named host's (#354, #87) |
| `AuthError("Received HTTP {status} {reason} from {url} without valid BSV authentication (missing headers: {names})")`, then ` - body preview: {preview}` for a body | The same answer with any other status, the named host's answer; the missing names in the reference's order, `{reason}` the status line's own phrase, the canonical one when the line carries that one, none when it is blank or carries a byte above `0x7e` (#354) |
| `TransportFault { fault: MayHaveBeenReceived, status: None, detail: "SocketIoTransport::send: ws: {e}" }` | The Socket.IO sink failed (it cannot say how much of the frame it wrote; was `AuthError`, #87) |
| `AuthError("Payload too short for ...")` | Malformed payload during deserialization |
| `AuthError("Invalid ... UTF-8: {}")` | Non-UTF8 string in payload |
| `AuthError("Empty varint")` | Empty bytes when reading varint |
| `AuthError("Incomplete varint (fd/fe/ff)")` | Truncated varint encoding |
| `AuthError("Response payload too short for request ID")` | HttpResponse payload < 32 bytes |
| `AuthError("Authenticated response request ID must encode exactly 32 bytes")` | Response request ID has the wrong decoded length or padding bits (#416) |
| `AuthError("Authenticated response request ID must be canonical base64")` | Response request ID has malformed base64 framing (#416) |
| `AuthError("Failed to acquire callback lock")` | Poisoned std::sync::RwLock on callback |
| `TransportError("base_url is required...")` | WebSocket created with empty URL |
| `TransportError("WebSocket URL must start with ws://...")` | Invalid WebSocket URL scheme |
| `TransportFault { fault: NeverSent, status, detail: "failed to connect to WebSocket: {}" }`, or `"WebSocket connect timed out after N ms"` | The WebSocket transport's failed connect (#98): the message is written after the upgrade, so none of it left; a refused connection, a stalled upgrade, an upgrade answered with no HTTP or with a status below 100 (no status), an upgrade answered 502, 503 or 504 (its status kept) |
| `TransportFault { fault: RateLimited { retry_after_ms }, status: Some(s), .. }` | An upgrade answered 429, or 503 with `Retry-After`, read by the one status rule (`transaction/broadcasters/fault_class.rs`, #98) |
| `TransportError("failed to connect to WebSocket: HTTP error: {status}")` | An upgrade a host refuses with any other status (404, 401, 500): its own refusal, never a fault (#98) |
| `TransportFault { fault, status: None, detail: "failed to send WebSocket message: {}" }` | A failed frame write (#98), through `write_frame`, the send's tail: `NeverSent` where the library refused the write before any byte left (a connection already closed, a write after this side closed, a full write buffer, a frame past its size), `MayHaveBeenReceived` otherwise (as the Socket.IO sink's) |
| `TransportError("failed to connect to WebSocket: HTTP format error: ..")` or `TransportError("failed to connect to WebSocket: URL error: ..")` | A URL the library cannot request, or a request it cannot build, refused before the connect: no fault of the way (#98), as a request reqwest cannot build is none at the HTTP doors; an HTTP format error met during the connect (an upgrade answered with a status below 100) is `NeverSent` |
| `TransportError("WebSocket URL must include a host")` | WebSocket URL has no host component |
| `TransportError("no handler registered")` | WebSocket send before setting callback |
| `TransportError("failed to marshal auth message: {}")` | JSON serialization error |
| `TransportFault { fault: NeverSent, status: None, detail: "WebSocket connection not available" }` | Connection dropped after error, before the frame was written (#98) |

The #410 entry names the handshake, malformed JSON, malformed certificate
header and redirect changes. Its 12 tests still replay the original 75
cases per reference; the final three now require #416's conforming header,
signature and certificateRequest outcomes. The new six-test suite and its
66-case-per-reference vector cover the full response bound set; two more
tests cover configured body limits, chunked reads and option validation.

The #416 header wrappers are `Failed to parse {header} returned by {url}: `
followed by `[oversized]. header exceeds its byte limit` or
`[invalid]. signature must be bounded even-length hexadecimal`. Bodies use
`Authenticated response from {url} exceeds {maximum} bytes`; their limits
are configurable even for a caller-supplied client. A response request ID
is optional and omitted when absent; when present it must be canonical
base64 (`Authenticated response request ID must be canonical base64`) of
exactly 32 bytes (`Authenticated response request ID must encode exactly
32 bytes`), without comparison to the outgoing ID. Signed-header limits
use `Authenticated response contains an oversized signed header` for a
name/value and `Authenticated response signed headers exceed their limit`
for count/total. See the changelog's #416 entry for all six old/new pairs.

The syntax scanner has no fixed depth cutoff; its states grow with input
depth. Node 22 accepts arrays and objects at 127, 128, 200, 1,000, 10,000 and
100,000 levels, up to its handshake-body default of 1 MiB and beyond in
`JSON.parse` alone. Rust applies the same configurable body cap since #416. Valid-JSON
typed refusals remain serde's, including out-of-range numbers: nine inputs
in the saved 80,096-case probe, all finite-double overflows (`86e427` reads
as `Infinity` in V8).

## Testing

`transport_handshake_refusal_366` replays 16 responses recorded by #354's
recorder on Node 22.18.0: #410's non-2xx words and #87's fault classes,
successful handshakes without authentication headers, and fetch's redirect
refusal. `transport_header_collation_369` pins #416's existing sort with
three actual reference payloads: lowercased letter/digit/dash names have
the same byte and locale order, but accepted HTTP token punctuation can
differ. Its 1,407-name Node/ICU measurement is in the vector. Both tests use
wiremock ephemeral ports; neither runtime path changed for #366/#369.

Run transport tests:

```bash
# Without HTTP (mock transport only)
cargo test --features auth transports

# With HTTP transport
cargo test --features auth,http transports

# With WebSocket transport
cargo test --features auth,websocket transports
```

## Thread Safety

`SimplifiedFetchTransport` uses `std::sync::RwLock` (not tokio) for callback storage, so `set_callback()` and `clear_callback()` operate synchronously without spawning tasks. The `invoke_callback()` method acquires a read lock briefly to get the future, then drops the lock before awaiting.

`MockTransport` uses `tokio::sync::RwLock` for all internal state. Since `set_callback()` and `clear_callback()` are synchronous trait methods, it uses `tokio::spawn` to write to the async RwLock. When testing, a small delay may be needed after setting callbacks.

`WebSocketTransport` uses `tokio::sync::Mutex` for the write-half sink and `tokio::sync::RwLock` for callbacks. Like `MockTransport`, `set_callback()` and `clear_callback()` use `tokio::spawn`. It supports multiple concurrent callbacks (stored as `Vec<Box<TransportCallback>>`).

## Exports

From `mod.rs`:

```rust
// Always exported
pub use http::{
    headers, signed_request_headers, signed_response_headers, HttpRequest, HttpResponse,
    MockTransport, SimplifiedFetchTransport, Transport, TransportCallback,
};

// Exported with websocket feature
#[cfg(feature = "websocket")]
pub use websocket_transport::{WebSocketTransport, WebSocketTransportOptions};
```

## Related Documentation

- `../CLAUDE.md` - Auth module overview
- `../types.rs` - AuthMessage and MessageType definitions
- `../../wallet/CLAUDE.md` - Wallet module (WalletInterface)
- `../../primitives/CLAUDE.md` - PublicKey, base64/hex encoding
