# Architecture rules

These source guards implement [#80](https://github.com/Calhooon/bsv-rs/issues/80).
They run in the existing CI test matrix, without contacting a service. They
scan every Rust file under `src/`, independent of the features enabled for the
test binary. `tests/` and doc examples are outside the library scan.

`tests/arch_support/mod.rs` tokenizes comments, strings and character literals
without treating their contents as code. It skips balanced items guarded by
`cfg(test)` and `cfg(all(test, ...))`, including nested modules, and continues
scanning the production code after them. A `cfg(any(test, feature = ...))`
item still has a production path and is scanned. File-level test cfgs are
also recognized. The portability rule additionally evaluates cfgs with
`target_arch = "wasm32"`; an unknown feature cannot hide a possible wasm path.

This is a lexical guard, not a type checker or a macro expander. Known client
names and import sites are checked; a dependency with a new client name must
extend the vocabulary. Arbitrary re-exports, generated code and string
comparisons through indirect helpers still require review. Test code in a
separate file should carry its own test cfg. Each failure names a source file
and its original line number.

**An allowance dies with its line (#347).** An allowlist entry that matches no
site its rule finds is red, and so is a ceiling above the sites it matches:
the failure names the entry, and the fix is to delete it or lower its ceiling
in the same change that removed the line. `arch_support::check_sites` applies
this to every `(file, line text, ceiling)` list (rules 1, 3, 4 and 5);
`arch_no_unwrap.rs` applies it to its `(file, ceiling)` list (rule 2), a file
gone or without a site as red as one under its ceiling. The other lists
already refuse a stale entry: `arch_ci_runs_every_test.rs`'s run-apart list
(a missing file, a file a whole-suite step runs), `arch_arc_deprecated.rs`'s
deprecated items (an item not found) and `arch_one_wallet_byte_bound.rs`'s
other constants (the found set must equal the list).
`arch_ci_pr_runs_the_required_set.rs`'s full-set exceptions
(`NOT_ON_THE_FULL_SET`) refuse an entry naming no job of `ci.yml`, or a job
that runs (or may) on an event the entry covers (#347's review); its jobs beside the set
(`BESIDE_THE_SET`: `tests-32-bit-shards`, `fuzz-corpus-shards`, `tests-windows-plan` and
`tests-windows-shards`, run on a pull request and a group of the merge queue and reporting no
context `main` requires, the required `tests (32-bit, affected)`, `fuzz corpus replay` and
`tests (windows, affected)` reading their results) refuse
an entry whose job is not proven to run on both events, none of the eight jobs that judge what a
change reaches (`REACH_JOBS`) may carry `continue-on-error`, and a job that a job reporting a
required context needs (`scripts-tests` and `checks`, which `checks-verdict` reads, #1773) is
refused where it does not run; `checks-verdict` itself is pinned whole and `scripts-tests`
absorbs no failure (`tests/arch_ci_runs_every_test.rs`). Each of the three sharded required
checks is held by one helper their tests call (`tests/support/sharded_check.rs`,
`sharded_check_refusals`): the shards' strategy is exactly the three cells written out,
fail-fast off, max-parallel three (no `exclude`, no `include`, no expression for the list), the
shards' job runs on exactly the pinned events, and the context's job is pinned whole, green only
when the shards' result is `success`. Each block the helper reads (the job, its `strategy:`, its
`if:`) runs to the next line of content no deeper than its key: a blank line or a comment
inside never ends it. The required `fuzz corpus replay` is held as the 32-bit
run is (`fuzz_corpus_refusals`): beside the helper, its plan's step and its replay's step are pinned whole,
every step after the plan runs on the plan's count and `Nothing to replay` on its negation, so
a replay that cannot run or cannot fail is refused; the Windows shards
(`windows_refusals`) need their plan, absorb no failure and take every step by the plan's
answer. Two stale entries of
rule 3 (`http_json.rs:912`, `http_wire.rs:209` at `953d9c00`) outlived their
lines until #323's fold removed them by hand; that is what this refuses.

## 1. Network clients live at transport boundaries

`tests/arch_network_sites.rs` permits client names only in:

- `src/wallet/substrates/`
- `src/auth/transports/`
- `src/transaction/broadcasters/`
- `src/transaction/chain_trackers/`
- `src/util/idle_gap` (the file and its tests, by that prefix): the idle-gap bound of an HTTP exchange the storage uploader, the storage downloader and the auth fallback share (#1162); it holds no client, it sends the request it is handed
- `src/overlay/facilitators.rs`
- `src/outward_client.rs`: the shared outward-request client builder (bsv-rs#1244), the one place the outward doors are given a client that follows no redirect

The overlay facilitator file is a home of its own: its concrete SHIP and SLAP
adapters own the HTTP clients. The resolver, historian, retry logic and host
reputation tracker are consumers of those adapters; granting all of
`src/overlay/` permission would erase that boundary.

The vocabulary includes `reqwest`, `tokio_tungstenite`, other common HTTP
client crates, `web_sys`, `Fetch`, and TCP, UDP and WebSocket client types.
An import using an alias is caught at its import. Comments and documentation
about transports do not count.

The exceptions at `efe12e6` were 6 sites in 3 files. Each exact source line
has a multiplicity ceiling, so another client in that file is refused. Each
file's sites today, **7 sites in 4 files**, in the order `ALLOWED` names them:

| File | Sites | Reason |
| --- | ---: | --- |
| `src/auth/clients/auth_fetch.rs` | 1 | Since #843dforeign: `AuthFetch::with_client`'s parameter names the caller's own client by its type (the public alias `NativeFetchClient` named it until then); handed to the transport home as given, none built or used here |
| `src/storage/downloader.rs` | 3 | The builder function's return type (#1162) and the client parameter of `try_hosts` and `try_download` (bsv-rs#1244); the client is built by the shared builder |
| `src/storage/uploader.rs` | 2 | Existing UHRP client field and its builder function's return type (#1162); the client is built by the shared builder |
| `src/transaction/fee_models/live_policy.rs` | 1 | Existing policy endpoint client field; the client is built by the shared builder |

`tests/arch_network_sites.rs` holds the homes above, this table and its count
equal to its own lists, row for row.

[#87](https://github.com/Calhooon/bsv-rs/issues/87) audits the substrate and
client boundaries. These exceptions need relocation into a permitted adapter
before their entries can be deleted; changing the public surface is outside
this guard's scope.

## 2. Executable unwrap and expect counts may only fall

`tests/arch_no_unwrap.rs` counts calls to `unwrap` and `expect`, including
qualified calls and calls split across lines. It ignores `unwrap_or`, strings,
comments and test-only items. A file absent from the allowlist has ceiling 0.
When a cleanup reduces a count, reduce its ceiling in the same change; remove
the entry at 0. A ceiling above its file's count, or an entry for a file with
no site, is red (#347). Moving a site to another file requires reviewing both entries.

The executable baseline at `efe12e6` was 40 sites in 8 files; each file's ceiling today, **3 sites in 3 files**:

| File | Ceiling | Cleanup owner |
| --- | ---: | --- |
| `src/overlay/overlay_admin_token_template.rs` | 1 | #78 tracks the remaining cleanup (the one BRC-42 derivation, whose zero child scalar a Result would answer, #1332) |
| `src/primitives/hash.rs` | 1 | #78 tracks the remaining cleanup (the one keyed HMAC helper, #1327) |
| `src/primitives/p256.rs` | 1 | #78 tracks the remaining cleanup (`sign_hash`, its invariant at the site, #1327) |

`Transaction`'s `Clone` (`src/transaction/transaction/fields.rs`) held two sites (#134) until #1321 wrote it with the transaction being copied as a local, so its entry is gone. `src/primitives/symmetric.rs` held one site until #1338 drew its key through the crate's one random source, so its entry is gone. `src/primitives/ec/public_key.rs` held one site until #1327 read the decoded point as an `Option`, so its entry is gone. `src/wallet/key_deriver.rs` held one site until #1328 built the anyone key's scalar 1 with no fallible reading (`PrivateKey::one`), so its entry is gone. `src/transaction/beef_stream/decoder.rs` held 23 sites (24 at `efe12e6`) until #1320 typed the decoder's state, so its entry is gone.

`tests/arch_no_unwrap.rs` holds this table and its count equal to its ceilings, row for row.

The streaming BEEF reader's files (`src/transaction/beef_stream.rs` and every
file under `src/transaction/beef_stream/` outside its tests) are held to their
panic macros: the decoder's two (`beef_stream.rs` and `decoder.rs`) hold none,
since a field read in one shape is typed apart from a field read in another, so
each `match` over the state and its field kinds is exhaustive with no fallback
arm (#1320); `index.rs` and `verifier.rs` hold one each, and every other file
none. `the_streaming_reader_holds_its_panic_macro_ceilings_1320` refuses a `panic!`,
`unreachable!`, `todo!` or `unimplemented!` added to any of them outside its
tests, and a file under its ceiling until the ceiling falls
(`PANIC_MACRO_CEILINGS`).

The historical **276 in 48 files** in #78 is a different census: textual
`.unwrap(`/`.expect(` before an exact `#[cfg(test)]` marker. It includes doc
examples and the WebSocket tests under a compound cfg, and misses the
production call after the test-only import in `wallet/key_deriver.rs`.
It must not become a 40-site executable budget plus 236 spare exceptions.
The #78 token scanner at `8236d1d` independently measures 40 on this tree;
the lane's evidence records its source-counter replay and both censuses.
Keep the per-file ceilings aligned with that ratchet as counts fall.
[#85](https://github.com/Calhooon/bsv-rs/issues/85) owns the
script split, whose executable count is already 0 here; its documentation
examples still contribute to the historical census.

## 3. Transport errors are classified by type

`tests/arch_no_string_errors.rs` scans the four transport directories above
and, since #98, the overlay facilitators (`src/overlay/facilitators.rs` and
its directory), the storage doors (`src/storage/`), their exchange
(`src/util/idle_gap.rs`), AuthFetch's fallback and the live fee policy.
It refuses new `contains` and `starts_with` calls on literal text, string
equality on either side, `Some(literal)` comparisons, and equality involving
`to_string`/`to_owned`. It intentionally checks more than variables named
`error`: renaming an error to `message` must not bypass the guard.

The conservative scan needs **50 protocol comparisons in 23 files** allowed
as whole source lines, with duplicate-count ceilings. An entry that matches no
line, or a ceiling above its line's copies, is red (#347): delete the entry
with its line. Each file's comparisons, in the order `ALLOWED` names them:

| File | Sites | Existing purpose |
| --- | ---: | --- |
| `src/wallet/substrates/result_values.rs` | 1 | The result decoder's ECMAScript array-index key order (#432) |
| `src/wallet/substrates/result_values/actions.rs` | 3 | The requested call, createAction or signAction, selecting its result's members (#432) |
| `src/wallet/substrates/result_values/boundary.rs` | 1 | The requested call is createAction, selecting its request's sources (#432) |
| `src/wallet/substrates/result_values/raw_tree.rs` | 1 | The canonical JSON index spelling of a byte member (#432) |
| `src/wallet/substrates/result_values/certificates.rs` | 4 | The requested certificate or discovery call, and the `certifier` member (#432) |
| `src/wallet/substrates/result_values/identity.rs` | 1 | The `userName` member of an identity search (#432) |
| `src/wallet/substrates/result_values/lists.rs` | 3 | The listOutputs request's `include` and the query's mode (#432) |
| `src/wallet/substrates/result_values/scalars.rs` | 3 | The two linkage calls and the specific linkage's counterparty, selecting the result's shape (#408, #432) |
| `src/wallet/substrates/origin.rs` | 5 | The constructors' base URL path, scheme and loopback hosts (#323) |
| `src/auth/transports/websocket_transport.rs` | 2 | WebSocket URL schemes |
| `src/auth/transports/http/general.rs` | 5 | Auth header names and the certificateRequest message type (#416) |
| `src/auth/transports/http/signed_headers.rs` | 4 | The signed header names of a request and a response (#416, #1081, #1490); the multipart content type read through `auth::utils::authenticated_content_type` since #1488 |
| `src/auth/transports/http/unauthenticated.rs` | 1 | The answer's `Content-Type` `charset=`, for the refusal's body preview (#354) |
| `src/auth/transports/socketio/mod.rs` | 1 | Socket.IO event name |
| `src/transaction/broadcasters/arc.rs` | 2 | Structured ARC status values |
| `src/transaction/broadcasters/teranode.rs` | 1 | The `ORPHAN` word of a Teranode status, read on the status word alone (#1161) |
| `src/overlay/facilitators.rs` | 2 | The caller's own URL scheme at both HTTPS facilitators (`allow_http`, #98) |
| `src/overlay/facilitators/answer_body.rs` | 2 | The answer's `Content-Type` base (#815) and the lookup answer's JSON `type` member (#768) |
| `src/overlay/facilitators/steak_body.rs` | 1 | The STEAK answer's declared `Content-Length` text (#815) |
| `src/auth/clients/fallback.rs` | 1 | The fallback's claimed-authentication header names (#98) |
| `src/storage/types.rs` | 1 | A storage answer's `status` member |
| `src/storage/upload_headers.rs` | 3 | The upload route's required header names and the length text (#1068) |
| `src/storage/uploader_send.rs` | 2 | The upload's `content-type` and `content-length` header names (#1068) |

`tests/arch_no_string_errors.rs` holds this table and its count equal to its
`ALLOWED`, summed by file, row for row.

These are protocol fields, not error-message exceptions. No file is exempt
as a whole. Legitimate protocol comparisons need not be rewritten into
different syntax merely to empty a conservative scanner's list. Overlay retry
and reputation policy are outside this rule's specified four-directory scope.

**#87's review (2026-10-24).** Each of the 17 sites read where it stands, and
each kept as a protocol comparison: the four originator checks compare a
caller's URL scheme (`http://`, `https://`) to build an `Origin` header; the
two WebSocket checks a configured URL's scheme (`ws://`, `wss://`); the six
lines of `auth/transports/http.rs` header names (`x-bsv-`, `x-bsv-auth`,
`authorization`, `content-type`) and one the BRC-104 `x-bsv-auth-message-type`
value `certificateRequest`; the Socket.IO line the `authMessage` event name;
the two ARC lines the `ORPHAN` word of ARC's structured `txStatus` and
`extraInfo` (the reference's rule, `ARC.ts:110-180`). None reads an error's
text: the error-message allowances are empty. Every transport fault is
classified by type, in one place: `src/transaction/broadcasters/transport_fault.rs`
reads `reqwest::Error`'s kind and the answer's status (before the body); the
four directories call it (rule 1 keeps the client in a transport home, and
`transaction` is the lowest gate the four share). It adds no line to the list.

**#323 (2026-10-27).** The four originator checks left `http_json.rs` and
`http_wire.rs` with the reference's `toOriginHeader` (`origin.rs`'s
`has_scheme`, no literal comparison) and their entries with them; five lines
of `origin.rs` took their place, the reference's `normalizeWalletHttpBaseUrl`
(the base URL's path `/`, its scheme `http`) and `isLoopbackHostname`
(`localhost`, `127.0.0.1`, `[::1]`): the caller's own constructor arguments
read once at construction, no answer read. They stay in `substrates/` beside
the client and the redirect refusal they are built with.

**#354 (2026-10-27).** One line of `http/unauthenticated.rs`: the
reference's `#isTextualContent` asks whether the answer's `Content-Type`
carries `charset=` (`SimplifiedFetchTransport.ts:559`) to write the unsigned
answer's body preview as text or hex. A header value read for the refusal's
words, not an error's text, and no class depends on it (the class is the
status's, by `status_fault`). The eight content types beside it are matched
from a constant, as the reference's `textualTokens` are, and are the same
kind of read.

## 4. Environment belongs to the caller

`tests/arch_no_env.rs` forbids `std::env` in production library code, including
direct, grouped and aliased imports of that module. **Allowlist: empty.**
Callers supply configuration. Tests may locate the external corpus with
`BSV_CONFORMANCE_DIR`. No cleanup issue is needed for this empty baseline. The
test holds the allowlist stated here equal to its `ALLOWED`.

## 5. Time and threads must be portable

`tests/arch_no_system_time.rs` forbids `SystemTime` and `std::thread::spawn`
outside `src/util/` and code that cannot compile on wasm32. It also catches
direct aliased imports of the native thread module. **Allowlist: empty.**
The util module is the existing portability boundary. A native cfg applies
only to its item or block, not to the rest of the file. No cleanup issue is
needed for this empty baseline. The test holds the allowlist stated here equal
to its `ALLOWED`.

## 6. CI runs every integration test binary

`tests/arch_ci_runs_every_test.rs` implements step 2 of
[#146](https://github.com/Calhooon/bsv-rs/issues/146). The Test Suite once
enumerated its binaries by hand and drifted to 34 of 73 files; the arch
tests, the wallet wire suites and `readme_examples` never ran on a PR. Unlike
sections 1 to 5, this rule reads no library source. It reads
`.github/workflows/ci.yml`, the `[features]` table of `Cargo.toml`, and every
top-level `tests/*.rs` (each an integration binary; `support/`,
`arch_support/` and the other directories are modules, not binaries).

Each `cargo test` or `cargo nextest run` line of ci.yml is a step (a
`--manifest-path` run tests another crate and is skipped); nextest takes
`cargo test`'s target selectors and features, and the Test Suite runs under it
since speed round 1 (`docs/lanes/ci-speed-1.md`), its doc tests alone under
`cargo test --doc`. A step is a whole-suite step when it carries
`--tests` or `--all-targets`, or `--test '*'` (cargo's glob over the
integration binaries, the lib's unit target not among them; the whole-suite
step's form since speed loop three, #672), or no target selector at all, and
names no other `--test`. Its feature set is its flags closed over the table (`--all-features`
is every feature). A file's gate is its file-level `#![cfg(...)]` attributes,
evaluated on `feature`, `all`, `any` and `not`; any other predicate (a target,
an OS) is a finding, never a pass. The guard refuses, naming the file:

- a file no whole-suite step compiles, unless it is allowlisted below;
- an allowlisted file a whole-suite step already runs, or one no
  `--test <name>` step runs on features that compile it;
- a `--test <name>` anywhere in ci.yml with no `tests/<name>.rs` (a renamed
  file leaves a dead step), or one whose features compile its file to no tests;
- a `[[test]]` or `autotests` in `Cargo.toml` (the file list would no longer
  be the binary list).

**Allowlist: four entries.**

| File | Step | Reason |
| --- | --- | --- |
| `tests/memory_profiling.rs` | `--test memory_profiling --all-features` (nextest, `RUST_TEST_THREADS=1` on the step) | `dhat-profiling` installs a global allocator; its step runs it alone, nextest giving each test a process of its own and `RUST_TEST_THREADS=1` keeping libtest single-threaded |
| `tests/wire_tracing_sink.rs` | `--all-features --test wire_tracing_sink` (since speed loop three, #672: the memory and doc steps' feature set, one library build) | the `tracing` feature is a diagnostics sink outside `full` (#212); its step adds it |
| `tests/script_read_in_place_peak_601.rs` | `--test memory_profiling --test script_read_in_place_peak_601 --all-features` (the memory step) | gated on `a8-read-in-place` and `internal-test-doors`, outside the house features; dhat installs a global allocator, so the memory step runs it |
| `tests/script_read_in_place_differential_601.rs` | `--all-features --test wire_tracing_sink ... --test script_read_in_place_differential_601` (the all-features step) | gated on `a8-read-in-place` and `internal-test-doors`, outside the house features; the all-features step runs it |

To add a test file: nothing. The `cargo nextest run --features
"full,http,websocket" --test '*'` step runs every file that feature set compiles, this guard included.
A file gated on a feature outside that set is refused until a step covers it.
To run a file apart as well (the `vectors` step's `--nocapture` runs, the
`fixtures` step, both of the `checks` job): name it in that step AND leave it covered by the whole suite.
Only a file that cannot run in the whole suite belongs in the allowlist, with
its reason and its step.
`tests/arch_ci_runs_every_test.rs` holds this table (each file and its
`--test` name) and its count equal to `RUN_APART`, row for row.

Since cut 4 (#667, `docs/lanes/ci-speed-4.md`) a pull request runs the
binaries its changed files reach (`.github/scripts/affected_tests.py`, its
tests `test_affected_tests.py`), and the whole suite runs on a push, a
scheduled run, a dispatch, a tag's call, a plan of everything and a pull request labeled
`full-suite` (the landing run; the label read live through the API). The
whole-suite step above stays the coverage, under the plan's `whole` flag. A
step whose words carry a `$VARIABLE` is the reached step, never a whole-suite
one, and `reached_refusals` refuses, in the Test Suite job:

- a test step under a condition other than a plan flag
  (`steps.plan.outputs.<flag> == 'true'`), the whole-suite step under any
  flag but `whole`, the reached step outside `whole != 'true'`;
- a reached step with no whole-suite step;
- a plan whose path for a run that is not a pull request leaves a flag a
  step reads unset (a push would skip that step);
- a plan without the event test, the live label read, the `full-suite`
  match, the subset check (`affected_tests.py check`) or its own tests;
- a `labeled` trigger (a label would start a second run).

## 7. The small gates are steps of `lint` and `checks`

`tests/arch_ci_lines.rs` (`BUNDLES`) pins the bundling of CI speed round 1,
cut 2 (`docs/lanes/ci-speed-2.md`). The gates that were each a runner of
their own, its setup longer than the gate for most of them, are steps of two
jobs, one checkout, one toolchain setup and one `Swatinem/rust-cache` restore
each: `lint` carries Rustfmt, Clippy (`--all-targets --all-features`, then
each published slice alone), deny, ratchet, ruff and mypy over the repository's
Python scripts (#1339), and public text (#1187: the lines a change adds, its commits'
messages and a pull request's body, refused for a long dash or an en dash outside the bytes
recorded from outside the tree, a closing keyword before an issue number, and a dependent named outside
`docs/DEPENDENTS.md` and `docs/dependents.lock`, a bot's body and messages read for a closing
keyword alone, `.github/scripts/public_text.py`); `checks` carries mutants-entries (#663),
front-pages (`.github/scripts/test_front_pages.py` and `test_changelog_breaks.py`), judge-tests (#97: the node oracle's judge and
its harness, `.github/scripts/test_sibling_*.py`), workflows (#1340: actionlint with
shellcheck reading every `run:` block, the same shellcheck over the repository's own
shell scripts, every tracked shell file one of the paths it names, every action
pinned by a full commit id, zizmor installed with its wheel's hash required, and the files
zizmor names as read compared with the files git tracks under `.github/workflows` and
`.github/actions`, one set equal to the other), zizmor (#1340: the scanner over every
workflow, the judge's two among them, in a step whose `run:` is its one command, so a
finding of any audit or a workflow the tool cannot read fails the step by the tool's own
exit status; the whole text of that step and of `workflows` is held equal to a pinned text
by `tests/arch_ci_zizmor_step_1340.rs`, with the shell the step runs under and the form of
every tracked file of the two folders; each suppression is a row of
`tests/arch_ci_lines.rs` with its reason, standing only on the line that reason describes;
a checkout that persists its credentials and what a workflow grants to all its jobs are
also held for every workflow by
`no_workflow_grants_a_write_to_every_job_or_persists_a_checkouts_credentials_1340`), vectors, fixtures, front page
(`tests/front_page.rs`), secrets, landing commit (a group of `main`'s merge
queue held to one commit, `.github/scripts/landing_commit.py`), Documentation,
wasm32 (combined), package size (#1458: the `.crate` file `cargo package`
writes from a clean copy of the commit is at most the ceiling
`.github/scripts/package_size.py` keeps below the registry's upload limit) and msrv
(the library checked as `msrv.yml` checks it, on the compiler whose number the step reads
from `Cargo.toml`'s `rust-version` when it runs, installed beside `stable`, which stays every
other step's default; held by `tests/arch_ci_pr_runs_the_required_set.rs`).
`semver` and the dependents jobs stay jobs of their own, on their own
events. The guard refuses, naming the job and the gate:

- a gate whose step is gone, or a step with an `id:` that no verdict names;
- a gate that does not run after an earlier gate failed (its `if:` is
  `${{ !cancelled() && steps.ready.outcome == 'success' }}`, the setup green;
  `secrets`, in `lint` `public text`, and in `checks` `package size` and `landing commit`,
  also on a docs-only plan:
  `${{ !cancelled() && (steps.ready.outcome == 'success' || steps.plan.outputs.docs_only == 'true') }}`);
- a gate that prints no `PASS <gate>` or `FAIL <gate>` line of its own (its
  exit trap), but `zizmor` in `checks`, whose `run:` is the scanner's one
  command and prints no such line: its exit status is the step's, and its
  whole text is held equal to a pinned text by
  `tests/arch_ci_zizmor_step_1340.rs`, so a trap there would be a text that
  is not the pinned one;
- a last step that is not `Every gate passed` on `!cancelled()`, does not
  judge every gate's outcome, or does not fail naming the gates that did not
  pass;
- a matrix on either job, or a second cache restore;
- a bundled gate back as a job of its own.

The mutants-entries gate (#663) runs `.github/scripts/mutants_entries.py`
(and, before it, the nightly run's own tests, `test_nightly_mutants.py`, so a file
added to a measured surface is recounted on its own pull request):
every equivalence entry of `.cargo/mutants.d/<source-stem>.toml` (one file a
measured source; `.cargo/mutants.toml` holds the tool's other settings and no
entry, and the tool is given the two assembled, `mutants_entries.py --assemble`)
must sit in its own source's file and name exactly one mutant
of `cargo mutants --list --file <file> --no-config` (a listing, nothing
built), at the nightly's `CARGO_MUTANTS_VERSION`. The same file's
`every_mutants_entry_is_checked_in_checks_and_the_pin_job_at_one_version_663`
refuses a `checks` job without it, a `checks` gate that does not run
`test_nightly_mutants.py`, a nightly pin job that does not run it
before its plan, a workflow that passes `--fix`, and two versions of
cargo-mutants between `ci.yml` and `nightly.yml`.

`tests/arch_ci_pr_runs_the_required_set.rs`'s
`every_scripts_test_file_is_run_by_a_job_of_a_pull_request` refuses a
`test_*.py` under `.github/scripts` that no `unittest discover` line of a job
a pull request runs names, so a scripts test that only a scheduled run
runs cannot be added. `tests/arch_ci_runs_every_test.rs`'s
`every_scripts_test_file_is_named_by_checks` refuses one that no line of
`checks` names (four files named where another job runs them, each held to
that job), and `the_suites_plan_step_runs_the_planners_own_tests_alone`
refuses any Python test file in any step of the Test Suite's job but
`test_affected_tests.py`, which its plan step runs, so the scripts' tests
stay off that job's path.

The deny gate (#104) also runs `.github/scripts/duplicate_versions.py` after
its three `cargo-deny` checks: a crate held in two versions in a graph the
crate ships must have its row in `docs/duplicate-versions.txt` (the graphs
that hold it, its semver lines, the reason), and a row must still describe
its graphs. `tests/arch_duplicate_versions_104.rs` pins the list's totals
(`ROWS`, `TOTALS`, `LINES`), the two lines of the step (the script's tests and the
script, each under `|| result=1`, the step ending `exit "$result"`), and
`deny.toml`'s `multiple-versions = "warn"` with no `skip`: cargo-deny keeps
naming every duplicate, the list is the one record of the ones allowed.

The gate's three `cargo-deny` lines run `check bans licenses sources`, and
the step never names `advisories` (#1034): the RustSec database moves by its
own clock, so it is read by `.github/workflows/advisories.yml` (a schedule
and a dispatch alone; `main` and `beta` from the one file; the same three
graphs; one issue a line, `advisories: <line>`; `contents: read` and
`issues: write` alone, stated on its one job with the workflow granting none, no secret, every action pinned by its sha) and by
`release.yml`'s `advisories` job on a tag (all four checks, behind the
version job, `publish` waiting for it). `tests/arch_advisories_1034.rs`
pins the three sites and `deny.toml` whole (byte for byte, and no other
configuration file of cargo-deny beside it), each rule shown to refuse the
edit that would break it; the daily workflow, which gates
nothing, is pinned whole: byte for byte from its `on:` line, and above it
its `name:` line, comments and blank lines alone; the tag's `advisories`
job is pinned byte for byte, and `release.yml`'s top-level keys, what every
job inherits, its job ids and `publish`'s keys by structure (#1034's third
fold); and every workflow file is held to one plain block style in which a
mapping key has one spelling and a block is two spaces past its key, so a
key's whole path is readable from text (`tests/arch_workflow_plain_style_1034.rs`,
the fourth and fifth folds; its reader `key_paths`, `tests/support/workflow_style.rs`).
What another workflow can do to the alarm or the tag's gate (share their
concurrency group, call a reusable workflow, react to or start another
workflow, hold `actions: write` or `issues: write`, name an expression) is
pinned as six sets over those paths, every row of every file today but the judge's two written
down once (`GROUPS`, a group's name folded for case as the platform compares
it; `CALLS`; `TRIGGERS`; `PERMISSIONS`; `EXPRESSIONS`, every expression of
every workflow as written, the whole value of each `if` and each `${{ ... }}`
of every other value; `HOLDERS`, each job holding a grant, or one of the
rows of `EXPRESSIONS` chosen by hand as handing it a secret, by a digest of
its pairs), a row added, removed or changed failing by the set's name
(`tests/arch_workflow_pinned_sets_1034.rs`, the fifth and sixth folds). The
rows are written one file a workflow, `tests/workflow_pins/<stem>.pins` for
`.github/workflows/<stem>.yml`, with no count of rows anywhere, so two
changes of two workflows edit two pin files and each change's rows stand in
its own diff; a workflow with no pin file and a pin file with no workflow
are refused by name. The node oracle's judge's two workflows have no pin
file: the judge's own test pins each whole, read here from that test's code
(the list it asserts empty holds a byte-for-byte comparison of each, against
a constant equal to the workflow's text; a member taken out, replaced by a
looser check or left only in a comment is refused), and their concurrency
groups are read from their text beside the pinned ones.
Nothing about what an expression names is read from its spelling: the set
of expressions is pinned, and a change of it is deliberate and seen; what a
pinned expression may reach at run time (a secret's own rights, the
repository's settings, an action's default use of the token) is judged by
no test. A differential under a real parser (libyaml 0.2.5) respelled
the 195 plants of the earlier folds and 297 changes of the sets' values in
every style its emitter offers: every copy the parser reads as a plant or as
a change of a set is refused, and on every copy the style lets through the
reader's pairs equal the parser's (`docs/lanes/fix-1034-deny-shape.md`, the
fifth fold, with its counts and its stated bounds:
another repository's workflow file, the repository's default token setting,
a run cancelled or a workflow disabled from outside the files, a spelling
GitHub's parser reads and libyaml does not). Its three answers (clean, a
finding, could not judge) are each shown by a run of the pinned cargo-deny:
`tests/arch_advisories_answers_1034.rs` runs the issue step's decision lines,
lifted from the workflow, on the recorded logs of seven states
(`tests/data/advisories_1034/`), a config cargo-deny could not read never
a finding; and the tag's job is bounded at 15 minutes, as a gating job that
hangs would hold the release.

The required contexts become `lint` and `checks` in place of the nine;
`tests/arch_ci_pr_runs_the_required_set.rs`'s `REQUIRED_ON_MAIN` (nine)
carries them, the contexts `ci.yml` reports, with `tests (32-bit, affected)` and
`fuzz corpus replay` since each was green on `main`'s tip, and `tests (feature sets)` and
`tests (windows, affected)` since each was green on the group whose head was `main`'s tip (#1772). The gates above and this count
are held to `BUNDLES` and to the constant by `tests/arch_ci_lines.rs` and
that file.

The same file holds `ci.yml`'s triggers: `main` the one branch of the
`push` and `pull_request` triggers, and no condition reading another
line's ref (#1357, `tests/arch_ci_lines.rs`); a pull request, a group of the
merge queue, a dispatch and a tag's call carry no path filter, so no
required context is skipped by a path test; the `push` trigger's `paths`
are the files the cache steps' keys are made of, derived from each cache
step read whole (its `with:` block included) by the rule of the action the
step pins (`PUSH_PATHS` as ci.yml writes them: the manifest, a lockfile,
each `.cargo/config.toml` and toolchain file at the root or below it, the
node oracle's pin and `ci.yml`; a `Swatinem/rust-cache` step pinned to a
commit other than `RUST_CACHE_PIN`, whose hashing rule is the one read, is
refused, and a step of `actions/cache`, `actions/cache/save` or
`actions/cache/restore` adds the files its `key:` hashes), since every other change ran the required set as a pull request
on the tree that merges; and the `schedule` trigger is `SCHEDULE_CRONS`,
whose run is a push to main's set less `dependents` (`SCHEDULE_ABSENT`),
the seed of the caches main's pull requests restore.

## 8. A heavy run holds the runners of its window

Every matrix that is a heavy run on the account's runners (a job that runs
mutants or fuzzes) carries `max-parallel`: the nightly's three (the mutant
shards of the window's waves, their tail, the fuzz targets) read the mutation
plan's `max_parallel`, `max_parallel_tail` and `max_parallel_fuzz` outputs and
no literal (the tail at the shared figure for the waves projected past the window's end,
#791's fold, the keeper's word of 2026-11-04 18:0xZ), the figure by window (#791, the owner's word of 2026-11-04
17:1xZ through the keeper, at the account's sixty slots since 2026-12-02: forty of the sixty inside the run's own
window, 01:00Z to 09:00Z, when no other heavy run of the account is
scheduled there, twenty otherwise, so twenty are always left to pull requests; the dispatch input `heavy_max_parallel`
over both, 1 to 40 (fourteen, six and 1 to 20 at the account's twenty slots until then); `HEAVY_WINDOWS` and `heavy_max_parallel` in
`.github/scripts/nightly_mutants.py`, owned by #675), any other a literal at
most 6 (`tests/arch_nightly_cap.rs`; until #791 six in every hour, the
keeper's line of 10:0xZ 2026-11-03, 14 from 06:2xZ before it,
`docs/lanes/ci-speed-7.md`). In the nightly no
two heavy jobs (a heavy matrix or a dispatch of `ci.yml`, a whole run of up
to 22 jobs) can hold the runners at once: each pair is ordered by a `needs:`
path; the tail needs the window's shards, fuzz and the score job need both,
the weekly bench needs the shards and the fuzz targets, and `ci-full-main` needs the bench, which waits
for its run (`gh run watch`), the one it dispatched (the runs listed
before the dispatch, the bot's alone), and fails on its `failure`
conclusion (#682's third fold) and on a failed watch other than the
give-up, the step under `set -euo pipefail` (#682's fourth fold); no dispatch of `ci.yml` sits in a matrix,
and none names `beta`, `main` the only line (#1357).
`ci.yml`'s matrices (the Test Suite cells, the dependents) carry
`max-parallel` at most 6, which a dispatch reads (the keeper's word (a),
#682's second fold), as do a tag, a push to main that runs `ci.yml` and a pull request into
main for the dependents. A matrix cap does not bound a run's singleton jobs:
main's dispatched run holds up to 22 for about a minute and a half. The
figures of the account's runners above are held to the constants of
`tests/arch_nightly_cap.rs` by that file.

## 9. Every file under `src/` is compiled

`tests/arch_src_files_declared_1187.rs` walks `src/` from `lib.rs` along every
module declaration as the compiler resolves it (`mod name;`, `#[path]`, a
declaration under any `cfg`, inline modules) and fails, naming the file, when a
Rust file under `src/` is declared by nothing (so it is not compiled and its
tests do not run) or when a unit-test file (`*_tests.rs`, `tests.rs`,
`tests_*.rs`, `*_tests_*.rs`, a file in a folder named `*_tests`) holds no
`#[test]` or `#[tokio::test]`, or when a unit-test file's declaration stands
under no `cfg(test)` (on itself, an inline module around it, a declaration
above it or the file's own `#![cfg(test)]`) or under a `cfg` other than `test`
(`not(test)`, `any()`, a feature alone). A form the walk does not resolve fails
with its file and line, never passes. **Allowlist:** `TEST_CFGS`, the four
forms `all(test, feature = "http")`, `all(test, feature = "websocket")`,
`all(test, feature = "a8-read-in-place")` and `all(test, feature = "script")` (the number
engine's unit tests that read the script number, #1520) the tree uses today, held to
`TEST_CFGS`, in order, by the test. It replaces the one-file
pins each file split added for its own test files (#1187); a split adds no pin
of its own.

## 10. The module graph keeps the root guide's order

`tests/arch_module_graph_1331.rs` reads every path into the crate under
`src/` (a `crate::` path and each head of its `{ .. }` group, `$crate::` in a
macro, a name the crate root re-exports, read as the module it comes from,
and a `super::` chain whose head names another top-level module, unless the
using module declares an inner module of that name (each such name a row of
`SHADOWS`, with its reason; a new one fails until it is a row)) with every
feature on and `cfg(test)` items and unit-test files left out, and fails,
naming the file and the line, on a use of a module the root guide's order
does not put below the using one: `primitives`, then `script` and `block`,
then `transaction`, then `wallet`, then `messages`, `auth` and `overlay`, then
`storage`, `registry`, `kvstore` and `identity`; `compat` and `totp` on
`primitives`; `error` and `util` open to every module. Modules of one tier do
not use each other. The crate-private helpers (`send_rule`, the Send rule's
witnesses, which name every module; `outward_client` and `public_address`,
open to every module and using only `error`, `util` and each other) are
named with their reasons, and a top-level module of
`lib.rs` in neither the order nor the helpers fails. **Allowlist:**
`SHADOWS`, each `(top, name, reason)`: the inner modules
`identity::contacts::auth` and `wallet::substrates::result_values::identity`;
and `ROWS`, each `(file, line text, ceiling, reason)`: the one `Error` enum's typed
payloads of the modules whose refusals it unifies, the block's merkle root
over transactions, the script flag words' chain parameters, the
wallet-aware PushDrop template and the idle-gap exchange's `Retry-After`
reading. A row dies with its line, as `check_sites` holds every list. The
test holds the inner modules named here equal to `SHADOWS`, in order.

## 11. A public method's prefix keeps Rust's convention

`tests/arch_public_method_names_1331.rs` reads every function of an `impl`
or a trait in `docs/public-surface.txt` named `as_`, `to_`, `into_` or `is_`
and holds it to the Rust API guidelines' receiver and return for the prefix:
`as_` borrows and returns a borrow or a primitive scalar; `to_` borrows (or
takes a `Copy` receiver) and returns an owned value; `into_` takes the
receiver by value and returns an owned value; `is_` borrows (or takes a
`Copy` receiver) and returns `bool`. An associated function with no receiver
fails too, since the prefix promises one; a free function is not read, and
a block the surface writes under a `cfg` or an inline module is read as the
block.
Clippy's `wrong_self_convention` reads the receiver alone. **Allowlist:**
`ROWS`, each `(file, name, reason)`: the reference's method names kept
(`Beef`'s writers and `isValid` with `&mut self`, `BeefTx.isValid`,
`ChainTracker.isValidRootForHeight`, BRC-100's `isAuthenticated`), each with
the reference's file, and this crate's older associated functions and
helpers kept so no caller breaks. A row that matches no such function fails.

## 12. A public item is a reviewed line within a budget

`unreachable_pub` is denied in every target of the package by `Cargo.toml`'s
`[lints.rust]` (#1336): the library, its unit tests, the tests, the benches
and the examples, in every Clippy slice and wasm32 slice. An item written
`pub` is one a caller outside its crate can reach, and an item only its crate
uses is written `pub(super)` or `pub(crate)`. The library keeps its own deny
too (`src/lib.rs`, outside `cfg(test)`, #1331), as the crate root's
attributes are a line of the text of `docs/public-surface.txt`.
`tests/arch_public_surface_budget_1331.rs` holds the table's line (once, in
`[lints.rust]`, at `deny`) and the attribute (once, in `lib.rs`, not in a
comment), refuses the lint's name in any other source under `src/`, `tests/`,
`benches/`, `examples/` or `fuzz/` (an `allow` or an `expect` of it) but the
listed allowances, and holds the count of item lines of
`docs/public-surface.txt` to a budget: `PUBLIC_ITEMS_BASE`, the count at the
last fold, plus the signed count of every fragment under
`docs/public-surface.d/` (#1187). A change that adds or removes items adds one
fragment beside its lines, `<YYYYMMDDTHHMMSSZ>-<slug>.txt` holding one line,
its signed count, a space and what it adds or removes, so two such changes
share no line; a count above the budget is refused, and so is one below it (a
fragment that overstates), and a file of the folder that is no fragment but
its `README.md`. The release folds the fragments into `PUBLIC_ITEMS_BASE` and
the folder's `README.md` (`python3 -B .github/scripts/public_surface.py fold
<version>`, `RELEASING.md` step 3), and the base is held to the figure that
`README.md` records before the fragments plus every line folded there, so it
moves by a fold alone; `public_surface.py --check`, run on every pull request,
refuses the folder without its `README.md` and a base no fold wrote. **Allowlist:** `ALLOWED`, each `(file, code, times,
reason)`: the unit tests' oracle of `BigNumber`, which builds `bignum.rs` a
second time in a private module whose items are the public type's and stay
`pub`, and the cursor's three fuzz doors, `pub` for the re-export beside
`a8-read-in-place` and `internal-test-doors` and built by the unit tests
without those features too, each door allowed in the unit-test build alone.
A listed allowance gone from its file, or written there another number of
times than its row says, fails.

Every public type implements `Debug` (#1336): `missing_debug_implementations`
is denied by the same table in every target. A type that holds a secret or a
credential writes its `Debug` by hand, printing neither, and so does a type
that holds a script, a transaction or a frame from outside (`WireReader`,
`WireWriter`, `BeefDecoder`, `BeefStream`, the stream verifiers, `Spend`,
`SpendParams`, `TxSpendParams`), printing where it stands, its indexes and
its counts and none of those bytes (`tests/secret_debug.rs`). The same test
holds that table's line
(once, at `deny`) and refuses the lint's name in any source the package's
targets build, with no allowance. **Allowlist:** none.

## 13. The `Error` enum grows by typed payloads

`tests/arch_error_variants_1331.rs` reads the variants of `Error` in
`src/error.rs` (every `cfg` arm, so the count is the same under every
feature) and holds two caps: `ERROR_VARIANTS`, every variant, and
`STRING_VARIANTS`, the variants whose payload is an untyped `String` (a tuple
of one `String`, or a struct whose one field is one). A module's new errors
arrive as a typed enum of the module carried by one variant; a count above its
cap fails naming the variants, and a cap above its count fails too, so the cap
falls in the commit that types or removes a variant. As a check of the
reading, the variants are as many as the enum's `#[error(` attributes.
**Allowlist:** none; the two caps are the figures.

## 14. One reader and one writer for each wire format

`tests/arch_wire_one_reader_writer_1331.rs` names, for each wire format (the
transaction, the Extended Format, the BEEF, the merkle path, the script and
the certificate), one canonical reader and one canonical writer, each a
function of `src/` by its file, its type and its name. It finds every reader
and writer door of the format's own types by signature in
`docs/public-surface.txt` (a function with no receiver named `from_*`,
`parse_*`, `read_*` or `decode*` that takes bytes, text or a `&mut Reader`; a
method named `to_*` that returns bytes or text, or one that takes a
`&mut Writer`), and fails, naming the door, on a door with no row. A door's
row says it reads or writes through the canonical function: its chain of
calls, `CALLS`, one edge a line, reaches it, and each edge is read from the
source (the function's body, in its own type's `impl`, holds the call), so a
door that reads or writes the frame itself, or a chain that ends short of the
canonical function, fails naming the edge. A door that writes one part of the
frame (a BEEF entry's writer) reaches a function the canonical writer reaches.
**Allowlist:** the rows of `DOORS` classed `doubled` (a second reader or writer
of a format, listed with its reason and changed by no line here: the
transaction's script-offset walk, the BEEF entry reader and the raw-entry
scan) and `other` (a form that is no binary frame: the ASM text, the
transaction's JSON, the BEEF's log text). A row that matches no door and an
edge that no door's chain walks fail, as `check_sites` holds every list.

JSON has one reader: `tests/arch_json_reader.rs` refuses, in every file under
`src/` but `src/util/json.rs` and the files of tests, a call of `serde_json`'s
readers and a response's own `.json()`. The reader reads a struct from a JSON
object alone, by its members' names, at every depth (#1670). Clippy's
`disallowed_methods` (`clippy.toml`) refuses the same readers by the item a
call resolves to, in every build the lint job lints, wasm32 among them,
denied for the library as shipped alone: in a test module inside a library
file, where the lint is off, the guard claims no reader called through a
module of the JSON crate imported by `self` in a list
(`use serde_json::value::{self, RawValue};` then `value::from_value(v)`).
Neither sees a read reached through an indirection (an alias, a trait object
or function pointer, a generic helper handed the JSON crate's deserializer, a
macro, generated or included code), and not every door that reads a struct
has a test that sends it an array. Every hand-written `Deserialize` and every
visitor's `visit_seq` under `src/` is a row of its pinned list (`SEQ_READERS`):
one that appears or goes fails. A type written in a form that
is read from a buffer (`#[serde(untagged)]`, on the enum or on a
variant, a `#[serde(flatten)]` member, `#[serde(tag = ..)]` internally or,
with `content`, adjacently tagged) would read what it buffered outside the
reader's wrapper; every such type under `src/` is a row of a second pinned
list (`BUFFERING`, #1673), and none reads a derived struct from a buffer: a
row names the plain struct the type is read through (`#[serde(try_from =
..)]`, which must derive `Deserialize` and carry no buffering form and no
conversion of its own) with its tests, the field types (pinned, of every
variant, tuple and struct alike) that hold no derived struct, or
serialize-only. A third (`SERDE_HELPERS`) names every `with`,
`deserialize_with`, `from` and `try_from` a `#[serde(..)]` names, with its
tests or the reason it reads no derived struct. What the scanner cannot read
(a `cfg_attr` that carries `serde(` or derives `Deserialize`; a
`macro_rules!` named by a raw identifier or whose body writes `serde(` or
`Deserialize`; a `macro_rules!` whose body holds an attribute, `#[..]` or
`#![..]`, whose brackets hold a metavariable, `$name` or a `$( .. )`
repetition; a
`struct` or `enum` header not read to its body; an impl of `Deserialize` or
of a `Visitor` whose body is not found; an `include!`; a `#[path =
..]` that names a file outside the files read; `Deserialize` or `Serialize`
imported under another name; a type that flattens or tags a type parameter)
fails unless a row of `UNREAD_SITES` with its reason (four today). One with
no row, a test gone or a pin a field no longer matches fails. The contract of
these lists, as the guard's header states it: the guard holds what a
contributor writes by habit or by mistake (a helper a `with` or a
`deserialize_with` names is read to its body, and one that calls
`deserialize` more than once is a row of `SECOND_READS` with its reason, two
today; a file named `*_tests.rs` or `tests.rs` is skipped only when its own
opening inner attributes hold a test-only `cfg`, no `mod` line of another
file deciding it, a `cfg` being test-only when it is `test` or an `all(..)` with
`test` as one of its own terms, never an `any(..)`, a `not(..)` or a
feature; nothing under a `cfg` is skipped, so a member under one is read as
any member and a test inside a library file reads JSON through the one
reader like the code beside it); it refuses what it cannot
read (a `cfg_attr` that carries `path`, a macro that writes any attribute
from a fragment it is handed and `include` imported under another name among
them); and
it is no proof against a spelling written to hide a reader, which the review
of the change that writes it holds.
**Allowlist:** none.

## 15. The guides have a ceiling and a reading order

`.github/scripts/guides_check.py` (`checks`' plan step) holds what a
guide says against the tree: every file and item a `CLAUDE.md`,
`docs/DIVERGENCES.md`, `docs/LAYOUT.md`, `docs/CONTRACTS.md`, `docs/RULES.md` or `docs/GLOSSARY.md` names exists, and no table states a line count.
Every guide below the root opens with the line `# Rules` and is in the rules form (#1330),
and one that does not is refused: its `## ` headings, its numbered rules and one `Reference:`
line alone, no table, fenced block, issue number or line count, each rule naming in a code span
a file of the tree that holds a test, or saying `no test:` and why, and at most 6,144 bytes
(`RULES_CEILING`). An entry of `ELSEWHERE` no guide names is refused.
`tests/arch_guides_1331.rs` holds the guides as a set, read by the script's
rule: the files git lists for the checkout (a host's own ignore file not read,
so every host lists one set), or where git does not list them a walk that
leaves out a folder holding its own `.git` entry, so a second repository a job
checks out inside the tree is no part of it. Every `CLAUDE.md` of the
repository, `docs/ARCHITECTURE.md`, `docs/DIVERGENCES.md`, `docs/LAYOUT.md`,
`docs/CONTRACTS.md`, `docs/RULES.md` and `docs/GLOSSARY.md` is within its ceiling in bytes: `ROOT_CEILING`
(16,384) for the root guide, `RULES_CEILING` (the script's, held equal) for every guide below
the root, and `PAGE_CEILING` or the ceiling of its row in `LARGER` for a page; a commit that
takes a guide past its ceiling cuts it to its rules, and one that takes a page past it moves
history to the changelog or raises the row beside the text that needs it. The pages the script reads as guides
are `PAGES` of the test less `docs/ARCHITECTURE.md`, so one list does not gain
or lose a page the other keeps. The root guide opens with `## Reading
order`, a list numbered from 1 with no gap, each item opening with a code span
that names a file of the tree. Every top-level module of `src/lib.rs` has a
guide at `src/<module>/CLAUDE.md` that stands in the reading order after the
guides of the modules it may use (as `ORDER` of rule 10 gives them), or is a
row of `NO_GUIDE`. Every guide of the tree stands in the reading order exactly
once and every guide the order names is one the tree holds: a guide whose nearest
guide above is the root's or `src/CLAUDE.md` as a numbered item, any other as an
indented `- ` line under the item of its nearest guide above; a deeper guide is
found by its folder, so one added to the tree and to no list fails. The root
guide names `docs/LAYOUT.md` and `docs/CONTRACTS.md` and holds no row of either.
**Allowlist:** `LARGER`, each `(path, ceiling, reason)`: the list of
cross-SDK divergences `docs/DIVERGENCES.md`; a row that names a guide, whose file is within
`PAGE_CEILING`, that names no document, or that stands more than `SLACK` above its file fails.
`NO_GUIDE`, each `(module, reason)`: `error`, `util`,
`send_rule`, `outward_client` and `public_address`, each described by
`src/CLAUDE.md` (the crate root's guide) or, for `util`, by `docs/LAYOUT.md`; a row for a
module with a guide, or one `src/lib.rs` does not declare, fails. The test
holds the two lists named here equal to `LARGER` and `NO_GUIDE`, in order.

## Feature and wasm builds

A dispatch of `features.yml` takes the input `jobs`: empty, every job runs; a list of job
ids (`-f jobs=tests-32-bit,tests-a8-read-in-place`), exactly those; a name that is no job fails
the run at its `select` job before any other starts. A tag's call and the weekly run pass no
input and run every job. Each job restores a build cache of its own key with the action and
pin of `ci.yml`'s Test Suite, saved from `main` alone. `tests/arch_features_jobs_input.rs`
runs the `select` job's script as the file holds it and reads each job's condition against
the list it writes (a named job runs and no other, an empty or blank input runs all, an
unknown name fails with an error line), and holds the text: the input read on a dispatch of
the file alone, `KNOWN` equal to the file's jobs, each job's one condition its selection by
its own id, release.yml's call and weekly.yml's dispatch passing no input, and each job's
cache step after the lockfile is resolved and before its build; each rule is refused on a
planted copy.

The `features` job (`features.yml`, on dispatch, before every tag and on the weekly run) builds cargo-hack **0.6.45** from source using its release
lockfile into `$RUNNER_TEMP/tools`, then runs:

```sh
cargo hack check --each-feature --exclude-features a8-numbers --no-dev-deps --keep-going
```

It checks all 24 declared features but `a8-numbers` (every key of `Cargo.toml`'s
`[features]` table but `default`; `a8-numbers` is a name that does nothing until 0.10 and
builds what `script` builds, #1520), plus cargo-hack's empty and all-feature cases, without
dev-dependency feature unification. Each command of the job's two build steps runs through
`.github/scripts/feature_sets.py run`, which records each feature set's verdict and goes on
after a red one, and each step ends with `feature_sets.py verdict`, which names every red set in
the step's summary with its first error line and fails the step (#1183; held by
`tests/arch_feature_gated_targets.rs` and `.github/scripts/test_feature_sets.py`); `ci.yml`'s
Clippy step runs each of its commands through the same runner and ends with the same verdict. The nine `wasm32` slices
(`wasm32 (combined)`, a step of `ci.yml`'s `checks` on every event, which also builds
`full,wasm` since #96 and the combined slice with the unstable `a8-read-in-place` since #601's
build step 5, and since #1354 holds the combined slice's probe to its ceiling; the other eight
in `features.yml`) use `--target wasm32-unknown-unknown --no-default-features`:

| Consumer | Features |
| --- | --- |
| Combined | `auth,wallet,transaction,overlay,socketio,wasm` |
| Watchtower | `wallet,auth,transaction,wasm` |
| Monitor | `transaction,wasm` |
| Beef-reader | `wallet` |
| Chaintracks | `block` |
| Overlay | `overlay,wasm` |
| Relay | `auth,socketio,wasm` |
| Storage | `auth,wallet,transaction,overlay,wasm` |
| App-layer | `overlay` |

The table is data, `docs/wasm-budgets.json`, which both workflows read through
`.github/scripts/wasm_sizes.py` (`tests/arch_wasm32_consumer_cells.rs` holds the
file, the matrix and this table to one set of names and sets, and the counts of
features and slices above to `Cargo.toml` and its cells). Every wasm32 build a
dependent makes is one of these slices: `tests/arch_wasm_slices.rs` resolves each
row of `docs/dependents.lock` whose `targets` name `wasm32-unknown-unknown`
(its `sdk_features`, its `sdk_default_features`, and `wasm_sdk_features`, the
features of this crate the row's own `wasm_features` turn on, required beside
them) through `Cargo.toml`'s `[features]` and holds it equal to the set of
exactly one slice, built with default features off, no two slices resolving to
one set. The same test holds the Clippy step's slice loop to lint each slice's
set, the `deny` step's wasm32 graph to be a slice whose set holds every
slice's, and this table to name exactly the file's slices with their sets. Every slice runs
`cargo build --lib`, then the script measures the slice's release `cdylib`:

```sh
cargo rustc --release --lib --crate-type cdylib --target wasm32-unknown-unknown \
  --no-default-features --features <slice> -- -C link-dead-code=yes -C opt-level=s
```

It prints the module's raw and `gzip -9` bytes, and in `features.yml` writes
them with the commit and `rustc -V` to `wasm-sizes.json`, uploaded as the
artifact `wasm-sizes-<slice>`. The figure is of this crate alone with no
exported function, so an optimized link drops most of the library: it is not a
deployed Worker size.

The size a Worker can reach is the probe's, written beside it in the same
`wasm-sizes.json` (`probe_raw_bytes`, `probe_gzip_bytes`). `tools/wasm-probe/`
is a crate of its own outside the package, as `tools/ratchet/` is: a `cdylib`
that exports a named list of this crate's public doors (its `EXPORTS`, one row
a door with the feature that brings it), built for wasm32 in release with the
slice's features and a Worker's profile (`opt-level = "s"`, `lto = true`, one
codegen unit), so the link keeps what those doors reach and nothing else:

```sh
python3 -B .github/scripts/wasm_sizes.py probe <slice> \
  --out wasm-sizes/wasm-sizes.json --attribution wasm-sizes/wasm-attribution.json
```

The size counts the module less what a deploy removes (its custom sections,
and the bodies of wasm-bindgen's `__wbindgen_describe` functions, which its
command-line tool runs and drops). `wasm-attribution.json` gives that module's
bytes by crate: each function body to the crate of its path (read from the name
section, v0 or legacy mangling), the data segments and the other sections a
line each, every byte on one line (the probe's own functions on the `[probe]`
line). The script refuses a probe module whose `probe_` exports are not exactly
the slice's rows of `EXPORTS`. Each door's body is a plain function of the
probe's `door` module, which its `extern "C"` export calls. The probe's own
test (`tools/wasm-probe/tests/doors.rs`, natively, with every feature a slice
names) runs every door's export on an input this crate's writers make and holds
its answer, so a door whose body is hollowed to answer its refusal value turns
it red, and runs every door's body under `catch_unwind` on an empty and a junk
input, holding that none panics. The lookup door is built without the library's
`http` feature (no slice names it), so its resolver's facilitator refuses a
question before any host is asked; the test runs it on a question and on an
empty input. A dispatch of `features.yml` uploads both files for each slice:
the eight cells' as `wasm-sizes-<slice>`, and the combined slice's, with the
probe's test, from the job `wasm32 (combined) sizes`. After the upload each of
the two jobs holds the probe's size, raw and gzip, to the slice's ceiling in
`docs/wasm-budgets.json` (#1353):

```sh
python3 -B .github/scripts/wasm_sizes.py check <slice> \
  --sizes wasm-sizes/wasm-sizes.json --attribution wasm-sizes/wasm-attribution.json
```

A ceiling is the recorded figure times 1.05, rounded down, written beside its
record (the commit, the run, `rustc -V` and the record's bytes by crate) by
`wasm_sizes.py ceilings <folder> --run <id>` from a run's downloaded
`wasm-sizes-*` artifacts, never by hand; `check --all --dir <folder>` reads
such a folder whole. Over a ceiling the step is red and prints the slice, the
figure, its size and ceiling, the record with its commit and compiler, the
compiler it was measured under, the crates that grew or entered most since the
record, and the command that records every slice again; a slice with no
ceiling, or a record that does not name its compiler, is refused. A raise is
its own pull request: every slice recorded again, each crate that grew or
entered named. A slice added between two raises enters with its own record alone. The check runs where the size jobs run, before a tag, on the
weekly run and on a dispatch of `features.yml`, every slice there; and the
combined slice's on every event of `ci.yml`, a pull request among them, in the
last lines of `checks`' step `wasm32 (combined)` (#1354): the probe built under
the compiler the job names by number in `PROBE_TOOLCHAIN`, installed before
`stable` so every other gate keeps `stable`, then `check combined` on the
probe's own two records. The pin is the number of `rustc -V` in the combined
ceiling's record, so a new stable compiler leaves an unchanged tree green, and
a pull request that records the ceilings again under a new compiler moves the
pin with them. The script's own tests (`test_wasm_sizes.py`, on planted modules and
planted runs, and the repository's ceilings held equal to the script's own
from their records) run on every pull request, in the plan step of `ci.yml`'s
`checks` job.

The slice `beef-reader` (`wallet` alone) is a consumer that reads a BEEF and
verifies nothing: its probe exports the reading door and no door that runs a
script (the probe's own feature `signer`, which `auth` and `overlay` turn on,
brings the others), so a reader that links the interpreter again is over its
ceiling, where every other slice that names `transaction` links it anyway.

The probe is built by no pull request's run, so two architecture tests hold
it from the Test Suite. `tests/arch_wasm_probe_surface_96.rs` reads the probe's
source for every `bsv_rs::` path and every `Type::function` call on a type it
imports, and refuses one whose item `docs/public-surface.txt` does not list
under the path's top-level module: a pull request that renames or removes such
an item fails on that pull request (a module between the top-level one and the
item renamed, a re-export removed while the item stays public in its own file,
and a method called on a value are read by the probe's build alone, at the
next dispatch, weekly or tag run of `features.yml`). `tests/arch_wasm32_size_steps_96.rs`
holds the workflow: every cell of `wasm32-slices` and the combined job measure,
probe, upload both files and check the slice's ceiling, in that order, with no
condition but the job's selection by its own id, and the matrix does not fail fast: a raise takes every slice's
figure from one run, so a red cell cancels no other. The same file holds what
the scoreboard makes of the sizes (#1352): `bench.yml`'s repository records name
`docs/wasm-budgets.json` under `wasm_sizes`, read from `wasm-sizes.json` of the
`*wasm*` artifacts, and `release.yml`'s `bench` needs `version` and `features`,
with no condition, so a tag's scoreboard reads that run's sizes. On a pull request the
combined slice's probe is built and checked in `checks` (#1354), held by two
tests: `tests/arch_ci_lines.rs` (the probe line under `PROBE_TOOLCHAIN` after
every build of the step and the `http` refusal, then the check of its own two
records, last, with no failure absorbed) and
`tests/arch_ci_pr_runs_the_required_set.rs` (the pin one compiler's number,
equal to the one the combined ceiling's record names, installed before
`stable`, in a job every pull request runs).

Baseline finding at `efe12e6`, fixed before this landed: with the workflow's
`RUSTFLAGS=-Dwarnings`, the native `block`, `compat`, `primitives` and `totp`
checks and the wasm `block` slice failed on `after_last_code_separator` being
unused without `script`; #115 gated it (beta `b8dd6cb`), and the dependents
check (#83) had found the same on chaintracks-cloudflare's `block` slice. Every
feature builds alone since.

## Verification and review

Run the `arch_*` integration tests with `cargo test --test 'arch_*'`, or one
with `cargo test --test <name>`.
Their scanner regression cases cover comments, raw strings, compound cfgs,
production code after test modules, aliases, and native block boundaries.
A source violation planted in a scratch copy must fail the corresponding
guard, including a new site in an already allowlisted file. Never mutate the
working library to demonstrate the negative case.

These choices satisfy T5 (the boundaries and exceptions are visible) and T6
(the rules and feature slices execute). The scan scales with this source tree
rather than the chain (T1), and is local and inexpensive (T3). It makes no new
claim about headers or proofs (T2) or script verdicts (T4); no library behavior
changes in this lane.
