# fix-fuzz-ws: the fuzz target `fuzz_websocket_upgrade` is hermetic and deterministic (#1215)

From `beta` at `b61afe78`. On `beta` alone: the stable line takes emergency fixes only, and it has no such target.

## What the nightly reported

The nightly of 2026-12-02 (`nightly.yml` run 46886154726, job `fuzz (fuzz_websocket_upgrade)`) ended with `oom/timeout/crash: 0/0/7576` over 7,589 jobs in 600 seconds, each a libFuzzer `deadly signal`, saved 790 inputs as crashes (1 to 53 bytes) and filed issue #1215. Its filing step ran each saved input alone and found no panic to quote.

## The cause, shown

The target answered each input from a loopback listener of its own (`answering`): `TcpListener::bind("127.0.0.1:0").unwrap()`, a thread that accepts one connection, writes the answer and closes, and a client connection through `WebSocketTransport::send` on a runtime with a one-millisecond sleep ahead of it. A closed TCP connection keeps its port pair for a while after it ends, and the target made a few hundred an input-second in each of two processes.

Reproduced on a macOS host with the nightly's toolchain (`nightly-2026-10-19`, cargo-fuzz 0.13.2, `-O -s address --features shipped`), the base's target, the committed seeds and the 790 saved inputs:

| Run | Runs | Jobs | Events |
|---|---|---|---|
| one process, 61 s | 18,340 | 1 | 0 |
| twenty jobs of one second, one after another | | 20 | 0 |
| `-fork=2 -ignore_crashes=1`, 92 s (the nightly's form) | 44,702 | 126 | 116 |
| the same, 75 s, each child's log copied while it lived | | | 98 |

In the fork runs nothing happened for the opening 29 seconds (9 jobs); after that nearly every job ended within a second. All 98 copied logs carry the same two lines: `panicked at fuzz_targets/fuzz_websocket_upgrade.rs:36:63` and ``called `Result::unwrap()` on an `Err` value: Os { code: 49, kind: AddrNotAvailable, message: "Can't assign requested address" }``. Line 36 is the target's `bind`. While the run went on the host held about 16,000 loopback TCP entries, the size of its ephemeral range. So the event is the target's own `unwrap` of a `bind` that failed because the target's earlier inputs held every ephemeral loopback port; the input a process was running at that moment was saved as the crash, which is why no saved input repeats alone.

The library's door on the same bytes: the base's binary ran the 790 saved inputs in one process with no event (the 61 s row); on the tip each is read from memory twice an execution and answered alike (the target's own assertion), 798 runs, none refused outside the stated classes.

## The fix

The transport's connect is `tokio_tungstenite::connect_async`, which opens the socket itself; nothing public or `pub(crate)` took a stream. One test door is added, the form the fuzz crate's other doors use (`steak_answer_for_test`, `merge_beefs_for_fuzz`):

- `src/auth/transports/websocket_transport.rs`: `WebSocketTransport::upgrade_answer_for_test(&self, answer: &[u8]) -> Option<Result<()>>`, under `cfg(any(test, feature = "internal-test-doors"))` and `#[doc(hidden)]`. It forms the request as `connect` forms it, runs `tokio_tungstenite::client_async` (the handshake `connect_async` runs once its socket is open) on `tokio::io::join(Cursor(answer), sink())`, polled once (`now_or_never`: a stream held in memory never waits), and classes a failure by `connect_error`, the connect's classifier. Synchronous, so the target needs no runtime; no non-test line of `src/` moves. The file also gains the `mod` line of its new unit-test file.
- `fuzz/fuzz_targets/fuzz_websocket_upgrade.rs`: the same input layout (so the six generated seeds stand), the answer read through the door. It asserts what it asserted (no panic; refused; `TransportError` or a fault never `MayHaveBeenReceived`) and more: the reading never waits, and a second reading of the answer is the same, the wait of a rate limit apart (a `Retry-After` date is a wait from the library's clock). Two assertions of the old target have no subject left: the two-second connect bound (nothing connects) and `no handler registered` (no callback is asked for).
- `fuzz/fuzz_targets/fuzz_uhrp_advertisement.rs`: its runtime is built once for the process, not for each input.

## The class

Every source under `fuzz/fuzz_targets/` read for a socket, a thread, a sleep, a clock and a runtime built for each input (`tests/arch_fuzz_targets_hermetic_1215.rs` holds the reading):

| Target | State |
|---|---|
| `fuzz_websocket_upgrade` | mended here (a listener, a thread and a sleep an input) |
| `fuzz_uhrp_advertisement` | mended here (a runtime an input; no socket) |
| `fuzz_http_json_responses`, `fuzz_broadcast_answers`, `fuzz_lookup_answer` | left: each reads an answer through `reqwest`, which reaches no reader without a socket; one listener for the life of the process (`OnceLock`), kept-alive connections, so a connection is reused while an answer is read to its end (an answer refused before its end, a declared length past the bound among them, costs one new connection); none reported an event in that nightly. On the guard's list, which only shrinks. Reaching these readers from memory needs a door at each (the HTTP substrate, two broadcasters, the lookup facilitator), a change of its own |
| `fuzz_socketio_dispatch` | hermetic (one runtime a thread, a frame source held in memory, a timer that never waits: the source answers `Err` when its frames run out) |
| `fuzz_wire_decoders`, `fuzz_registry_record`, `fuzz_messages_sign_with_wallet`, `fuzz_pushdrop_lock_with_wallet`, `fuzz_auth_messages`, `support/wire_bounds_473.rs` | hermetic (`futures::executor::block_on` over in-memory wallets; statics are fixed keys and one processor) |
| the other 27 targets and `spend/`, `support/` | hermetic (no socket, thread, runtime, sleep or clock; `spend/mod.rs`' statics are its counting allocator's) |

## RED, then green

- The guard on a scratch copy of the base (`git archive` of `b61afe78` with the test file overlaid, a target dir of its own): 2 of 3 failed, naming `fuzz_websocket_upgrade.rs` for `TcpListener`, `sleep(` and `thread::spawn` and `fuzz_uhrp_advertisement.rs` for its runtime. On the tip: 3 passed.
- The event: the table above on the base. On the tip, the mended target built the same way and run the same way (`-fork=2 -ignore_crashes=1`, the committed seeds and the 790 saved inputs), two runs of five minutes, the second from the first's corpus: 6,516,443 and 6,657,504 runs, 33 jobs each, `oom/timeout/crash: 0/0/0`, no artifact. 13,173,947 runs against the 44,702 that held 116 events.
- The door: `websocket_upgrade_door_1215_tests.rs`, 3 tests: on each of the six seeds the door's error equals the error `send` answers over a loopback socket (an OS-assigned port, one connection a seed); an answer read a thousand times is answered alike; a 404, a 503 and a 429 are classed as the connect classes them.
- `fuzz_uhrp_advertisement` after its edit: 241,810 runs in 61 seconds from its seeds, no event.

No corpus file moves: the seeds are the generator's (`tests/fuzz_corpus_regenerates_802.rs`), the input layout is unchanged, and a night's corpus is not committed (`docs/NIGHTLY.md`).

## Not verified here

- Linux: the reproduction and the proof ran on macOS (the errno there is 49; Linux names the same condition 99). The nightly's next run is the Linux witness.
- The three listed targets were read, not run under load.
