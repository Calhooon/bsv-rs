# Rules

Reference: the TypeScript SDK's `HTTPWalletJSON.ts`, `HTTPWalletWire.ts` and `WalletResultValidation.ts` at the pin decide; Go validates nothing here and is not followed.

## Answers

1. A success body is checked by `result_values` as the reference's result validation checks it, before typed
   decoding, and the typed value is returned unchanged; the snapshot refuses unsafe keys and holds the
   object graph to 1,000,000 nodes and 1,000,002 properties, a dense array to 1,000,000 entries and the
   total copied bytes to 256 MiB (`tests/wallet_http_json_result_values_408.rs`,
   `src/wallet/substrates/result_values/raw_tree_tests.rs`).
2. No `Value` tree is built for a body, on the typed reading or on its fallback (`tests/memory_profiling.rs`).
3. The wire transceiver uses the same `result_values` implementation; byte fields never go through JSON
   (`tests/wallet_wire_result_validation_487.rs`).
4. Every body is bounded before it is buffered, and the frame cap is `byte_fields::MAX_BYTES`, one definition
   (`tests/wallet_http_json_boundary_603.rs`, `src/wallet/substrates/result_values/boundary_603_tests.rs`).
5. An error body's class is read by its name, else its code (`tests/wallet_http_json_refusal_class.rs`).
6. `WalletBusy` is read from the body's code, never from the HTTP status; a gateway status with no wallet code
   is `WalletTransport`, a 429 with none `Error::TransportFault`. The wait a `Retry-After` names is read by
   one reader for all three (`fault_class::named_wait_ms`: delta seconds, or an HTTP date from now)
   (`tests/wallet_http_json_busy_tests.rs`, `tests/transport_fault_wallet.rs`); the crate never retries a
   call: each mock of those two files expects one request a call, on a busy, gateway, 429 and timed-out
   answer alike, and fails on a second.
7. A code-5 body is read as the reference reads it (`tests/wallet_http_json_review_actions_339.rs`,
   `tests/wallet_http_json_review_actions_603.rs`).
8. A BEEF read of an answer is under the substrate's parse budget, unbounded unless a caller sets one
   (`tests/beef_parse_budget_forwards_1390.rs`).

## Requests

9. The constructors validate the originator and normalize the base URL to its origin, each refusal in the
   reference's words; `HttpWalletJson` sends the constructor's originator, never a method's, and refuses a call
   with none; `HttpWalletWire` refuses a frame whose originator is not the configured one
   (`tests/wallet_http_originator_323.rs`).
10. A redirect is refused, never followed, and no total bound is set unless the caller sets a deadline
    (`tests/wallet_http_originator_323.rs`, `src/wallet/substrates/deadline_tests.rs`).
11. A call cut by the caller's deadline is `Error::WalletDeadlineExceeded`, its outcome unknown, no decline,
    and is never repeated (`src/wallet/substrates/deadline_tests.rs`).
12. A pooled client is handed out only while its runtime is shown running, at most `MAX_RUNTIME_CLIENTS`
    kept (`src/wallet/substrates/runtime_client_tests.rs`).
