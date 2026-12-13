# Rules

Reference: `~/bsv/ts-stack/packages/sdk/src/transaction/chaintrackers/` (WhatsOnChain.ts, BlockHeadersService.ts), then `~/bsv/go-sdk/transaction/chaintracker/`.

1. A provider's fault is an error, never a verdict: no `Ok(false)` for a fault, its class from the one classifier, carried to `Error::TransportFault`. Held by `tests/transport_fault_trackers.rs`.
2. Every request is bounded by the tracker's timeout; a timeout of 0 is the timer's next tick, not no bound. Held by `tests/transport_fault_trackers.rs`.
3. Both trackers ask through the one request: a 404 on a height is `BlockNotFound`, the status is read before the body, and the body under the tracker's cap. Held by `tests/chain_tracker_request_1328.rs` and `tests/transaction_response_bound_1179.rs`.
4. A constructor refuses an empty, over-long or control-character endpoint text in its own words. Held by `tests/endpoint_url_refusals_1066.rs`.
5. A build without `http` gives one answer to every question. Held by `src/transaction/chain_trackers/without_http_tests.rs`.
6. A tracker's and its configuration's `Debug` print no auth token and no user info, query or fragment of a URL. Held by `tests/secret_debug.rs` and `tests/arch_secret_debug.rs`.
