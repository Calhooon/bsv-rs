# Rules

Reference: `~/bsv/ts-stack/packages/sdk/src/transaction/broadcasters/` (ARC.ts, Teranode.ts, WhatsOnChainBroadcaster.ts), then `~/bsv/go-sdk/transaction/broadcaster/`.

## Verdicts

1. A success names the submitted transaction: a 2xx whose body names another transaction is `ERR_TXID_MISMATCH`, never a success. Held by `tests/broadcaster_acknowledged_txid.rs`.
2. The HTTP code never decides an ARC 2xx: its `txStatus` does, by the reference's status words. Held by `src/transaction/broadcasters/arc_tests.rs` and `tests/broadcaster_http_tests.rs`.
3. A Teranode 2xx body that names a rejection is a failure, and an unknown word stays a success: a plain node may answer anything. Held by `tests/broadcast_response_status_1065.rs`.
4. A fault of the way is classed by the one classifier, from the error's kind and the status before the body, never by text: `NEVER_SENT` lets the caller release its inputs, `MAY_HAVE_BEEN_RECEIVED` holds them, and `RATE_LIMITED` is never a verdict on the transaction. Held by `tests/transport_fault_broadcasters.rs` and `tests/transport_fault_surveyed_98.rs`.

## Doors

5. Every answer body is read through the one bounded reader, refused past its cap before it is buffered. Held by `tests/transaction_response_bound_1179.rs`.
6. A constructor reads an endpoint's text through one judgment and refuses an empty, over-long or control-character text in the asking door's words. Held by `tests/endpoint_url_refusals_1066.rs`.
7. ARC is deprecated and is nowhere a default: each ARC item a caller can name carries `#[deprecated]`, and its wire and tests stay. Held by `tests/arch_arc_deprecated.rs`.
8. Each default figure lives once, in the configuration, and every constructor builds through it. Held by `src/transaction/broadcasters/arc_tests.rs` and the `_1044` unit tests of `teranode.rs` and `whatsonchain.rs`.
9. A build without `http` answers a broadcast with the one `NO_HTTP` failure. Held by `src/transaction/broadcasters/without_http_tests.rs`.
10. A configuration's `Debug` prints no API key and no user info, query or fragment of its URL. Held by `tests/secret_debug.rs` and `tests/arch_secret_debug.rs`. An HTTP client error becomes text only through `transport_fault::HttpError`, its request URL through `crate::util::debug_redact::Url`. Held by `tests/secret_error_text.rs` and `tests/arch_secret_debug.rs`.
