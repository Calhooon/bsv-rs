# fix-matrix-b13: three tests of the full matrix hold on Windows paths and on a slow macOS leg

Base: `origin/beta` at `c3fd56e418e0eb9886ad9af50ecf8ae8023a40e5` (the version commit of `0.9.0-beta.13`, untagged). On `beta` alone: the stable line takes emergency fixes only. Tests alone: no public item, wire byte, verdict or error text moves; under `src/` only two `#[cfg(test)]` files change.

## The three reds (run 46968256619, `ci.yml` in its full matrix)

| Leg | Test | What the log says |
|---|---|---|
| windows-latest, stable and beta | `arch_seeded_collection_hashers::every_allowance_carries_a_listed_reason_and_the_census_holds` | `src\primitives\hash_state.rs:51: the alias reason belongs to the alias definitions alone` (and 59, 68) |
| windows-latest, stable and beta | `front_page::every_marked_sentence_is_worked_out_again_from_its_producer` | `README.md:16: F7 (...): tests/arch_release_supply_chain_99.rs. runs \`cargo publish\`; ...` |
| macos-15-intel, stable | `auth::transports::fetch_client::tests::the_fallback_sends_a_steady_slow_body_past_its_gap_1162` | `a body still moving is sent whole: TransportFault { fault: MayHaveBeenReceived, status: None, detail: "fetch failed" }` after 9.7 s |

## The causes

1. `tests/arch_seeded_collection_hashers.rs`, `judge`: `path.ends_with("primitives/hash_state.rs")` on the text `file.to_string_lossy()` of a walked path. A Windows walk writes `\`, so the alias file's text never ends with the `/` form. The failing input is the text, not the host: fed `src\primitives\hash_state.rs` on macOS the rule refuses it (RED, below).
2. `tests/front_page.rs`, `named_files`: every word of a workflow line holding `/` is joined to the root and kept when `is_file()` answers yes. `release-checks.yml:104` is the comment `# tests/arch_release_supply_chain_99.rs.`; the word ends in a dot, and Windows drops a trailing dot (or space) from a name, so `is_file` opened that test, whose planted lines run `cargo publish`, and F7 refused the tree. The same reading, asked by the file system, opens `TESTS/front_page.rs` as `tests/front_page.rs` on the case-insensitive file systems of macOS and Windows: the failing input on this host (RED, below).
3. `src/auth/transports/fetch_client_tests.rs`, the paced upload: the idle clock moves when the connection takes a 16 KiB chunk of the body and does not see the bytes the client's and the host's socket buffers hold drain after the last chunk is taken (`src/util/idle_gap.rs`, its module doc). The old form read 8 MiB at 64 KiB every 20 ms (3.2 MiB/s nominal) under a 1.5 s gap. One pause sat 75 times inside the gap, so a single slow pause was not the failure; the drain was: with `B` bytes buffered at the last chunk, the drain takes `s * B / 3.2 MiB/s` on a runner `s` times slower, past the gap once `s * B` passes 4.8 MiB (at 1 MiB of buffers, 4.8 times; at the 4 MiB a macOS socket buffer may grow to, 1.2 times). The log's 9.7 s for 8 MiB is a mean of 0.86 MiB/s, about 3.7 times slower than nominal, so the buffers there held at least 1.3 MiB. Measured on an Apple M-series host with the pause raised: 30 ms and 40 ms pass, 60 ms fails, 100 ms (five times nominal) fails in the run's words.

## The mends

- Hashers: one normaliser, `slashed` (the separator written `/`), read by `judge` before any comparison; the alias file and the crate root named by their whole path (`== "src/primitives/hash_state.rs"`, `== "src/lib.rs"`), so a file that only ends in `lib.rs` is not the crate root. A text normaliser and not `Path::ends_with`, because the rule's input is a text (the planted tests hand it text) and a `Path` built from a Windows text on Unix is one component.
- F7: a word names a file only when each component is an entry of its folder by its exact name (`names_a_file_exactly`, `read_dir` compared byte for byte), the last a file; a trailing dot, a trailing space, a case variant, an empty component and `..` name no file on any host.
- The upload: the host reads 32 KiB every 10 ms for 2 s of its own clock, then the rest at once; the body is 32 MiB, past what the paced phase reads (6.25 MiB at nominal pace) and any socket buffers, so the client is still handing over chunks when the fast phase begins. The transfer outlives the gap by the host's own clock; the longest still span inside it is one pause (150 times inside the gap) or a drain the loopback does at once. Margins: gap 1,500 ms, pause 10 ms, step 32 KiB, paced 2,000 ms, body 32 MiB. It passes at five times its pause (50 ms) and fails, in the run's words, when the request body no longer moves the idle clock. Its sibling, `the_fallback_cuts_a_body_the_host_stops_taking_at_its_gap_matrix_b13`, sends the same body to a host that reads its head and then nothing: cut at a 500 ms gap as `MayHaveBeenReceived`. The pair tells a body that moves from one that stops.

## The class

### A walked path compared as a text (the 24 files of `tests/arch_*.rs`, `tests/front_page.rs`, `tests/readme_examples.rs`, `tests/migration_*.rs`, `tests/fixtures_replay.rs` and `tests/arch_support/` that walk with `read_dir`; every line that turns a walked `Path` into text by `to_string_lossy`, `display()` or `to_str()`: 44 at the base)

| Kind | Sites | Verdict |
|---|---:|---|
| The text compared with a `/` literal, not normalised | 1 (`arch_seeded_collection_hashers.rs:248`) | mended here |
| The text normalised by `.replace('\\', "/")` before any comparison | 9 (`arch_one_txid_843w1.rs:330`, `arch_one_wallet_byte_bound.rs:50`, `arch_outward_request_bounded_1162.rs:174`, `arch_support/mod.rs:57`, `arch_ci_sibling_judge_97.rs:1581`, `arch_door_says_what_spend_says_855.rs:177`, `arch_listed_spend_binds_its_input.rs:123`, `arch_text_doors.rs:311`, `arch_proof_doors_classify.rs:155`) | separator-safe (normalised) |
| A file name, stem or extension alone (one component, no separator) | 14 (`arch_advisories_answers_1034.rs:171`, `arch_ci_pr_runs_the_required_set.rs:1583`, `arch_ci_runs_every_test.rs:863`, `arch_ci_sibling_judge_97.rs:75`, `:1309`, `arch_nightly_cap.rs:94`, `arch_one_txid_843w1.rs:317`, `readme_examples.rs:76`, `arch_ci_called_jobs_stay_within_the_grant_909.rs:98`, `arch_proof_doors_classify.rs:119`, `arch_text_doors.rs:306`, `front_page.rs:1418`, `arch_tests_claude_rows_name_modules_706.rs:561`, `arch_outward_request_bounded_1162.rs:168`; beside them, compared as an `OsStr` and so outside the 44: `arch_divergence_filing_form_375.rs:317`, `arch_divergence_rows_once_375.rs:273`, `arch_ci_32_bit_96.rs:80`) | separator-safe (no separator in it) |
| The text in a message alone, or handed on, never compared | 20 (`display()` in panics and failure texts; `arch_narrowing_guard_1197.rs:231`, whose `judge` prints the path and compares none of it; `arch_ci_beta_born_front_pages_tag_909.rs:301-302`, a temporary path handed to `git`) | separator-safe (not compared) |

### A text resolved to a file by the file system

| Site | Verdict |
|---|---|
| `front_page.rs:308` (`named_files`, F7's scripts) | mended here: a found file is then read and judged, so a lenient file system turned a pass into a refusal |
| `front_page.rs:1932` (the first screen's links), `front_page.rs:1993` (four fixed names), `migration_page_910.rs:134`, `readme_examples.rs:86` | left: each asks whether a named file exists; a lenient file system can only find a file Linux would not (a pass the Linux leg refuses), never refuse one Linux finds |
| `arch_advisories_1034.rs:1260`, `arch_tests_claude_rows_name_modules_706.rs:284` | left: a found file is judged (a present deny file is refused; a found module is read), so a lenient file system could refuse here; the names are this file's constants or a module's declared name, none a case or trailing-dot variant of a file of the tree |

Counts: 44 path-to-text lines (1 mended, 43 separator-safe); 7 text-to-file sites (1 mended, 6 left with the reason).

### Line endings

`.gitattributes` holds `* text=auto eol=lf`: every text file is checked out with LF on every host. Exempt from conversion (`-text`, checked out as the index holds them): `tests/vectors/**`, `tests/fixtures/**`, `fuzz/corpus/**`, `src/compat/bip39/wordlists/*.txt`, `src/wallet/collation_latin1.txt`, `tests/data/**`, `tests/chain_vectors/**`. The index holds a carriage return in 27 files, every one under `fuzz/corpus/` (data, read as bytes). No test that reads a file's lines can meet CRLF.

### Wall-clock tests

`git grep -n -E 'from_millis\(|from_secs\(|elapsed\(\)' -- src/auth/transports tests | wc -l` gives 181 lines. The ones whose verdict depends on time, by margin:

| Test | Margin before | Verdict |
|---|---|---|
| `fetch_client_tests.rs` `the_fallback_sends_a_steady_slow_body_past_its_gap_1162` | drain of the buffers, about 2 to 3 times nominal (measured) | mended here (150 times; the drain at loopback speed) |
| `fetch_client_tests.rs` `the_fetch_fallback_reads_a_steady_slow_answer_past_its_gap_1162` | 100 ms pause under a 300 ms gap, 3 times | mended here (1 s gap, 10 times; total 1.5 s still past it) |
| `fetch_client_tests.rs` `the_answers_head_moves_the_idle_clock_1162` | 250 ms waits under 400 ms, 1.6 times | mended here as far as its subject allows (each wait inside the gap and both past it, so no wait can be a fifth of it): 1.1 s waits under 2 s, 900 ms of stall before either reaches the gap (150 ms before) |
| `websocket_transport_tests.rs` `a_frame_inside_the_read_deadline_keeps_the_connection_1162` | a ping every 400 ms under a 1 s deadline, 2.5 times | mended here (100 ms, 10 times) |
| `websocket_transport_tests.rs` `an_old_receive_loop_does_not_drop_a_newer_connection_1162` | 300 ms under 1 s, 3.3 times | mended here (100 ms, 10 times) |
| `tests/auth_fetch_423.rs` `mismatched_request_id_waits_for_the_recorded_timeout_423`, `deadline_covers_a_fetch_that_never_answers_423` | a 100 ms response deadline over the handshake and the general send, both required by the test; about 12 ms of work on an Apple M-series host, about 8 times there and less on a slower leg | mended here (1 s, about 80 times here) |
| `fetch_client_tests.rs` stalled answer (300 ms gap, 30 s stall, 10 s ceiling), no gap (900 ms, no bound), redirect, cut body | a bound that must fire, or no bound | holds at five times |
| `socketio/tests.rs` idle-bound tests | Tokio's paused clock | holds at five times (no real clock) |
| `websocket_transport_tests.rs` stalled connect (300 ms bound, 30 s stall, 5 s ceiling), silent server (1 s deadline, 10 s window, at least 950 ms) | a bound that must fire | holds at five times |
| The cut tests under `tests/` (`broadcaster_http_tests.rs`, `transport_fault_*.rs`, `wallet_http_json_busy_tests.rs`, `outward_request_timeout_1162.rs`, `support/fixtures/http.rs`): a 5 s to 120 s stall under a 100 ms to 1 s bound | 5 to 400 times | holds at five times (those that also count a received request need the request on the wire inside 250 to 300 ms: a stall, not a slowdown) |
| Ratio tests (`beef_deep_chain.rs` 64 over about 16, `beef_stream_deep.rs` 10, `shamir_interpolation_880.rs` 5 over about 73, `wallet_http_json_linear_432.rs` 2.5 over 1, `lookup_limits_775.rs` 1200 ms over 59 ms) | a uniform slowdown cancels in a ratio | holds at five times |
| `live_policy_http_tests.rs` `test_live_policy_cache_expiry` (a 50 ms cache read at once after it is set) | microseconds of work | left: holds at five times; only a stall of 50 ms between two adjacent lines reaches it |
| `auth_fetch_423_certificates.rs` (a 500 ms grace under a 2 s deadline) | about 8 to 10 times over the work beside the fixed wait | holds at five times |
| `kvstore_local_empty_page_479.rs`, `kvstore_local_rounds_483.rs` (1 s over up to three rounds of test-wallet work), `script_script_603_a.rs` (3 s over a child test process) | not measured here | left: estimated over five times; not measured |

## RED

On a scratch copy of the base with the new tests and each mend removed, its own target dir, on an Apple M-series host:

- `a_windows_walked_path_names_the_alias_file_and_the_crate_root_matrix_b13`: `src\primitives\hash_state.rs: ["src\\primitives\\hash_state.rs:1: the alias reason belongs to the alias definitions alone"]`.
- `a_workflow_word_names_a_file_by_its_exact_name_alone_matrix_b13`: `run: bash TESTS/front_page.rs` named `.../TESTS/front_page.rs` (left), none (right). The trailing-dot lines pass there: macOS keeps the dot, and the Windows leg is the witness.
- The old upload test at five times its pause (100 ms): the run's error, after 12 s.
- The new upload test with the request body's `activity.touch()` removed from `src/util/idle_gap.rs`: the run's error, after 1.5 s; at five times its pause with the code as it is: green.

## Gate

On an Apple M-series host:

- The three Rustfmt lines of the `lint` job: clean.
- `cargo +1.100.0 clippy --all-targets --all-features -- -D warnings`: clean. The `lint` job's slice lines build the library alone, which no line of this change reaches.
- The touched unit module `auth::transports` (`--features "full,http,websocket"`): 115 passed, three runs, one with `--test-threads=1`. The three touched test files with `auth_fetch_423`: 4, 7 and 13 passed, three runs, one with `--test-threads=1`.
- Every `arch_*` binary with `fixtures_replay`, `readme_examples`, `front_page` and `auth_fetch_423`: 72 binaries, 408 passed, 1 ignored, 0 failed.
- The unit job (`cargo test --lib --features "full,http,websocket"`): 2,206 passed, 5 ignored, 0 failed.
- `.github/scripts`' tests: 694, OK; `rows_from_sources.py --check` and its tests; `public_surface.py --check`; `mutants_entries.py`; the ratchet against `origin/beta`: pass.
- The two wasm32 builds of rule 6: pass (no line they compile moved).
