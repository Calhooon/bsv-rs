# Rules

## The peer's verdicts

1. The `your_nonce` of an InitialResponse, a certificate request, a certificate response and a
   General message is verified against this peer's own wallet, a failure a refusal, and the
   error of an InitialResponse reaches the waiting handshake's caller; held by
   `tests/auth_peer_client_verifies_353.rs` and `tests/auth_peer_nonces_362_364.rs`.
2. Every accepted nonce is claimed and a replay refused, the claims bounded per session and
   per identity; held by `tests/auth_peer_nonces_362_364.rs` and `session_nonces_tests.rs`.
3. A wallet error is never turned into a signature verdict: an unavailable wallet keeps its
   own error; held by `tests/auth_peer_general_message_words_407.rs`.
4. An initial response's certificates, an empty array among them, are read as the reference
   reads them; held by `tests/auth_peer_certificate_paths_445.rs`.

## Signed bytes

5. A certificate response is signed over the reference's key order, never through a sorted
   `Value`, and every other body keeps its order; held by `tests/auth_response_order_400.rs`.
6. A signed certificate text passes through the Socket.IO dispatch unchanged; held by
   `tests/socketio_signed_text_280.rs`.
7. A nonce or a request id is drawn from the crate's one random source; held by
   `tests/arch_one_random_source.rs`.
8. `AuthMessage`'s `Debug` prints its payload's and its two carried JSON texts' lengths, and
   `MultipartPayment`'s its payment JSON's and body part's, as `<N bytes>`, as the four HTTP
   shapes print a body, a socket packet or an app event its payload, and a certificate its
   encrypted fields and keyring by name; held by `tests/secret_debug.rs` and
   `tests/secret_debug_content_1671.rs`.

Reference: `~/bsv/ts-stack` at the pin, its sdk's `Peer.ts` and `SessionManager.ts`; then Go.
