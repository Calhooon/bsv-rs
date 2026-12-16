# Rules

## HTTP

1. A general answer is refused unless it carries `x-bsv-auth-version`,
   `x-bsv-auth-identity-key` and `x-bsv-auth-signature`; held by
   `tests/transport_unsigned_response_354.rs`.
2. An empty 2xx answer to any handshake message but an InitialRequest completes the send with
   nothing handed to the callback; an empty answer to an InitialRequest stays
   `Unexpected end of JSON input`; held by `tests/auth_http_empty_reply_1071.rs`.
3. The client `new` builds follows no redirect, so a handshake's redirect is not replayed; an
   answer with a redirect status is refused on both paths whatever the client, though a
   caller's client given to `with_client` that follows redirects has followed them first; the
   refusals keep the reference's words and the fault classes; held by
   `tests/transport_handshake_refusal_366.rs` and `tests/transport_client_hook_320.rs`.
4. `from_payload` reads a request under the reference's `deserializeRequestPayload` bounds;
   held by `payload_request_bounds_tests.rs`. The answer's bounds are held by
   `tests/auth_transport_bounds_416.rs`.
5. The signed header list has one implementation, `signed_request_headers` and
   `signed_response_headers`: no other code selects, rewrites or orders a signed header, save
   `http/general.rs`, which picks the signed names to put on the wire, and a signed name
   given twice is refused; the list held by `tests/auth_signed_headers_1490.rs`.
6. `Debug` prints `base_url` through `crate::util::debug_redact::Url`, so its user info, query
   and fragment print `<redacted>`; held by `tests/secret_debug.rs`. An error's sentence names
   the URL it asked through the same `Url`, and an HTTP client error through
   `transport_fault::HttpError`; held by `tests/secret_error_text.rs` and `tests/arch_secret_debug.rs`.

## WebSocket

7. A frame or a message one byte past its bound is refused, the connection dropped and
   nothing dispatched; held by `websocket_bounds_1338_tests.rs`.
8. A receive loop clears the stored sink only while it is still its own connection's; held by
   `websocket_transport_tests.rs`.
9. An upgrade answered 429, or 503 with `Retry-After`, is `RateLimited` with its wait; one
   answered 502, 503 or 504, one stalled past the connect bound and a failed connect are
   `NeverSent`; any other status a host refuses with stays its own `TransportError`, never a
   fault of the way; held by `tests/transport_fault_websocket_98.rs`.

Reference: `~/bsv/ts-stack` at the pin, its sdk's `SimplifiedFetchTransport.ts`; then Go.
