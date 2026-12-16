# Rules

Reference: `~/bsv/ts-stack/packages/sdk/src/transaction/chaintrackers/` (WhatsOnChain.ts, BlockHeadersService.ts), then `~/bsv/go-sdk/transaction/chaintracker/`.

1. A provider's fault is an error, never a verdict: no `Ok(false)` for a fault, its class from the one classifier, carried to `Error::TransportFault`. Held by `tests/transport_fault_trackers.rs`.
2. Every request is bounded by the tracker's timeout; a timeout of 0 is the timer's next tick, not no bound. Held by `tests/transport_fault_trackers.rs`.
3. Both trackers ask through the one request: a 404 on a height is `BlockNotFound`, the status is read before the body, and the body under the tracker's cap. Held by `tests/chain_tracker_request_1328.rs` and `tests/transaction_response_bound_1179.rs`.
4. A constructor refuses an empty, over-long or control-character endpoint text in its own words. Held by `tests/endpoint_url_refusals_1066.rs`.
5. A build without `http` gives one answer to every question. Held by `src/transaction/chain_trackers/without_http_tests.rs`.
6. A tracker's and its configuration's `Debug` print no auth token and no user info, query or fragment of a URL. Held by `tests/secret_debug.rs` and `tests/arch_secret_debug.rs`. A tracker's error names its request URL with its query and fragment `<redacted>`. Held by `tests/secret_error_text.rs` and `tests/arch_secret_debug.rs`.
7. A `HeaderWindow` a host feeds may save a request, never answer `false`: a `WindowedChainTracker` answers `true` with no request only for a root, compared without case, carried by a held header linked by `prev_hash` through held headers with no height missing to the highest held header and at least `min_depth` below it (a header below a gap sends its question on, however deep by height); every other question goes to the tracker it wraps and nothing that tracker answers is held, and `insert` refuses a header that does not link to a held neighbour or differs at a held height as `Error::HeaderRefused`. Nothing is wrapped by default. Held by `tests/header_window_93.rs`.
