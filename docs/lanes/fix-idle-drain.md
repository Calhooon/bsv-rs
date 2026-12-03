# Lane fix-idle-drain: the idle clock allows a request body's buffered bytes to drain before it cuts

Started from beta `c3fd56e4` (0.9.0-beta.13). One file of code changed,
`src/util/idle_gap.rs`, with its tests in `src/util/idle_gap_tests.rs`. No
public item moves.

## What was wrong

The idle clock (#1162, 30 s by default) moved when the connection took each
16 KiB chunk of a request body and when a chunk of the answer arrived. After
the last chunk was taken it saw nothing until the answer's first byte, while
up to a few megabytes still sat in the client's send buffer and the host's
receive buffer. A body slower than the gap to drain, or a host slower than the
gap to answer a large body, was cut. The stable line's uploader has no bound
and answered every such cell.

## The change

From the body's last chunk taken until the answer's first byte, the deadline
is the gap plus `min(body length, DRAIN_WINDOW_BYTES) / FLOOR_RATE_BYTES_PER_SEC`:

- `DRAIN_WINDOW_BYTES` = 16 MiB: above any default pair of kernel send and
  receive buffers (macOS autotunes each to 4 MiB; Linux's `tcp_wmem` reaches
  4 MiB and `tcp_rmem` 6 MiB); on loopback up to 3.8 MB was still buffered
  at the last chunk of a 16 MiB upload.
- `FLOOR_RATE_BYTES_PER_SEC` = 8,000: a 64 kbit/s link.

Any byte of the answer returns the clock to the plain gap, and wakes the watch
so a deadline that moves earlier is seen at once. A request with no body, and
every moment before the body's last chunk, keeps the plain gap. The length is
told to the clock by `request_body`, which every body of the three doors goes
through whole (the uploader's PUT and JSON requests, the AuthFetch fallback;
the downloader's GET has none), so no door hands over a body of unknown length.

## The mends after the reads (one more commit)

- A byte of the answer ends the allowance for good: the clock keeps whether a
  byte of the answer has come, and the body's last chunk taken after one arms
  no allowance (a host that answers early and then stalls is cut at the plain
  gap after the last movement).
- The uploader's refusal names the time that passed with no byte: the gap
  plus the allowance after a body (`File upload failed: no byte sent or
  received for 800 ms` for a 4,000-byte PUT under a 300 ms gap), the
  configured gap elsewhere. The fallback's words are `fetch failed`, as
  before.
- Three more tests on the paused clock (the two early-answer cells and the
  time a cut answers) and two on a real loopback connection through the
  uploader's presigned PUT (`src/storage/uploader_drain_tests.rs`): each RED
  on a scratch copy with its mend removed.
- The public documentation of `StorageUploader::with_idle_timeout_ms`,
  `DEFAULT_STORAGE_UPLOADER_IDLE_TIMEOUT_MS` and `AuthFetch::with_client`
  states the allowance. The downloader's GET carries no body, so its option
  is the plain gap.

## The tests (Tokio's paused clock, `src/util/idle_gap_tests.rs`)

| Test | On `c3fd56e4` | After |
|---|---|---|
| `an_answer_after_a_large_body_drains_is_not_cut_at_the_plain_gap_idle_drain` | RED: `None` (cut at 30 s) | green |
| `a_body_with_no_answer_is_cut_at_the_gap_plus_its_drain_allowance_idle_drain` | RED: cut at 30 s, 161.072 s expected | green: 161.072 s, not at 161.071 s |
| `a_body_past_the_window_takes_the_windows_allowance_idle_drain` | RED: 30 s, 2,127.152 s expected | green |
| `a_request_with_no_body_is_cut_at_the_plain_gap_idle_drain` | green (the control) | green |
| `an_answer_that_stalls_after_its_first_byte_is_cut_at_the_plain_gap_idle_drain` | RED: cut before the answer | green; RED on a draft without the wake (61.072 s after the byte) |
| `a_callers_gap_is_the_base_of_the_allowance_idle_drain` | RED: 5 s, 136.072 s expected | green |
| `the_allowance_saturates_and_never_panics_idle_drain` | names the new private functions | green |

## The measurement's cells, before and after

A loopback host reading the body at a fixed rate, then answering after a
delay; both doors at their defaults. Before: `c3fd56e4`. After: this change.
The stable column: `v0.8.17`'s uploader (the AuthFetch fallback did not exist
there).

| Door | Link | Body | Answer delay | Before | After | 0.8.17 |
|---|---|---|---|---|---|---|
| uploader | 256 kbit/s | 1 MiB | 0 | cut at 30.0 s | answered, 32.8 s | answered, 32.8 s |
| fallback | 256 kbit/s | 1 MiB | 0 | cut at 30.0 s | answered, 32.8 s | |
| uploader | 64 kbit/s | 1 MiB | 0 | cut at 30.0 s (240 KB read) | answered, 131.1 s | answered, 131.1 s |
| fallback | 64 kbit/s | 1 MiB | 0 | cut at 30.0 s (240 KB read) | answered, 131.1 s | |
| uploader | 256 kbit/s | 4 MiB | 0 | cut at 110.4 s | answered, 131.1 s | answered, 131.1 s |
| fallback | 256 kbit/s | 4 MiB | 0 | cut at 110.3 s | answered, 131.1 s | |
| uploader | unthrottled | 16 MiB | 31 s | cut at 30.0 s | answered, 31.2 s | answered, 31.2 s |
| fallback | unthrottled | 16 MiB | 31 s | cut at 30.0 s | answered, 31.0 s | |
| uploader | unthrottled | 16 MiB | 60 s | cut at 30.0 s | answered, 60.1 s | answered, 60.1 s |
| fallback | unthrottled | 16 MiB | 60 s | cut at 30.0 s | answered, 60.0 s | |
| uploader | unthrottled | 1 MiB | never | | cut at 161.1 s | |
| fallback | unthrottled | 1 MiB | never | | cut at 161.1 s | |

## The other time bounds of an outward door (not changed here)

Each is a total bound or a wait that runs whatever moves; each would be a
decision of its own. "A caller's large body" asks whether a body a caller
chooses can meet the bound at the default: a total of 30 s carries at most
about 0.96 MB over 256 kbit/s and 3.75 MB over 1 Mbit/s, less the answer's time.

| Door | Bound (default) | The reference | Large body at the default |
|---|---|---|---|
| Overlay `/submit` (`HttpsOverlayBroadcastFacilitator`) | 30 s total, `with_timeout_ms` | the same: `SHIP_REQUEST_TIMEOUT_MS` (`ts-stack@4d0ea63c8` `packages/sdk/src/overlay-tools/SHIPBroadcaster.ts:101,384`); go-sdk@76540a2 30 s (`overlay/topic/facilitator.go:15,35`) | yes: a BEEF past about 0.96 MB over 256 kbit/s |
| AuthFetch authenticated path (`SimplifiedFetchTransport`) | 30 s total (`http/client.rs` `REQUEST_TIMEOUT`) | the same: `DEFAULT_SIMPLIFIED_FETCH_REQUEST_TIMEOUT_MS` (`SimplifiedFetchTransport.ts:23,424-438`) | yes: a request body past about 0.96 MB over 256 kbit/s |
| ARC, WhatsOnChain broadcasters | 30 s total (`timeout_ms`) | the same: the default HTTP client's 30 s (`transaction/http/HttpClientResponseUtils.ts:4`, `FetchHttpClient.ts:49`) | yes: the transaction sent as hex, twice its bytes: past about 0.48 MB over 256 kbit/s |
| Teranode broadcaster | 30 s total (`timeout_ms`) | the same (the default HTTP client) | yes: the EF bytes past about 0.96 MB over 256 kbit/s |
| WhatsOnChain and headers-service trackers | 30 s total | the same (the default HTTP client) | no: no caller's body |
| Live fee policy | 10 s total | 30 s (`LivePolicy.ts:54`, the default HTTP client): ours alone, stricter | no: a GET |
| Overlay lookup | the query's timeout, total | a 2 s default deadline (`LookupResolver.ts:249,756`) | no: a small JSON question |
| Wallet substrates | connect only | none | no: nothing after the request is sent |
| WebSocket connect | 30 s on the upgrade | none (go-sdk none) | no: the handshake alone |

## Commands

`cargo test --lib --features "full,http" idle_gap` (27 pass, 24 before the mends); the RED run on a
scratch copy of `c3fd56e4` with the new tests (5 RED, the control green); the
measurement's probe adapted to the six cells above, run once and not
committed.
