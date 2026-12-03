# Lane p-lkopt70: a whole-BEEF lookup and a public STEAK validator (#1070)

Base: `beta` at `1cff1a8a4b32f81535507176ed2d0436979c8f41`. The issue carries no comment.

## What was missing

Every lookup the HTTPS facilitator sent carried `X-Aggregation: yes`, so a host answered with the aggregated binary form (each output's SPV closure, cut at its earliest proven transaction) and history a lookup service returns beyond a proof was dropped; no option asked for the per-output JSON answer. `LookupRequestOptions` carried three bounds alone and the broadcaster's STEAK validator was private. The reference's head carries both (`ts-stack@57c5f130` `packages/sdk/src/overlay-tools/LookupResolver.ts:147-178`, `:749-758`, `:835-893`, `:1602-1613`; `SHIPBroadcaster.ts:239-276`, read at the head, not run).

## What changed

- `src/overlay/lookup_limits.rs`: `LookupRequestOptions::whole_beef` and `with_whole_beef`; `LookupQueryOptions` (`#[non_exhaustive]`, `default()`, `with_whole_beef`), pinned as every such type is (a `compile_fail` functional update, its compiling twin, `assert_no_drop!`).
- `src/overlay/facilitators.rs`, `facilitators/answer_body.rs`: the request's headers from `request_headers(options)` (no aggregation header under the flag); a binary answer to a whole-BEEF lookup refused before its body is read by `refuse_binary_for_whole_beef`. The helpers live in `answer_body.rs` because `facilitators.rs` sits at the 800-line bound, and they name no `reqwest` type (`tests/arch_network_sites.rs` keeps the client in `facilitators.rs`).
- `src/overlay/lookup_resolver/query.rs`: `LookupResolver::query_with_options`; `query` and the ordered query pass `LookupQueryOptions::default()`; `Error::OverlayLookupRejected` neutral for reputation beside `OverlayResourceLimit`.
- `src/error.rs`: `Error::OverlayLookupRejected(String)` under `overlay`, displayed as its words alone.
- `src/overlay/topic_broadcaster.rs`, `topic_broadcaster/steak.rs`, `src/overlay/mod.rs`: `overlay::validate_steak(&Steak, &[String]) -> Result<()>`, a wrapper over the judge's own function (now `pub(super)`), so the judge's call that `tests/arch_steak_door_815.rs` pins is unchanged byte for byte.

## The tests and their RED

`tests/lookup_whole_beef_1070.rs`, 5 tests, each host a `wiremock` server of its own, every BEEF built by this crate's writer. Compile-RED on `1cff1a8a` with the file overlaid (E0432 for `validate_steak` and `LookupQueryOptions`, E0599 for `query_with_options`, `with_whole_beef` and `OverlayLookupRejected`, E0609 for `whole_beef`). On a scratch copy of the tip, four plants, each RED and reverted:

| Plant | RED |
|---|---|
| the aggregation header always sent | 2 of 5 (`left: [Some("yes"), Some("yes")]`) |
| the binary refusal removed | 2 of 5 (the binary host's Atomic BEEF merged ahead of the whole one) |
| the rejection recorded as a failure | 2 of 5 (the binary host's tracker record present) |
| the query's flag not handed on | 2 of 5 (`left: [false, false, false, false, false, false]`) |

The arch pins moved with the new public struct: `tests/arch_non_exhaustive_843d.rs` (221 all-public structs, 14 attributed) and `tests/arch_non_exhaustive_pins_819.rs` (`DOC_PINS`, 26).

## The gate

Run with toolchains 1.95.0 and 1.100.0: the three Rustfmt lines; clippy `-D warnings` on 1.100.0 for `--all-targets --all-features` and the twelve slices; the wasm32 combined slice and its cdylib; `cargo test --lib --all-features` (1,915); the integration binaries on `full,http,websocket` in three shards (4,423 tests, 0 failed); the four extra binaries of the Test Suite; `cargo test --doc --all-features` (397) and the doc-log reader; `cargo doc` under `-D warnings`; the overlay unit tests and the `lookup_*` and `overlay_*` binaries three times, once single-threaded (119 and 298 each); the arch tests (247); the ratchet against the base; `mutants_entries.py`; both rows commands; the conformance vectors against the corpus at `edf6e03`; `fixtures_replay`, `fuzz_corpus_regenerates_802`, `front_page`; the front-pages and judge script tests; `cargo-deny` 0.19.0 on the three graphs (CI runs 0.20.2); cargo-semver-checks 0.51.0 as a minor change (no update required); gitleaks over the commit.

On `beta` alone: the stable line takes emergency fixes only.

## The reads' fold

- `src/overlay/lookup_resolver/discovery.rs`: a SLAP tracker's `Error::OverlayLookupRejected` records nothing, as the reference's tracked call keeps a semantic rejection out of its tracker (`ts-stack@57c5f130` `LookupResolver.ts:2052`, `:2494`); `a_trackers_rejection_is_neutral_too_1070` RED on the head before the arm (the tracker backed off, the discovery refused).
- `tests/lookup_whole_beef_1070.rs`, 8 tests: the binary answer under a 4-byte response bound is the rejection with no byte charged (RED with the refusal moved after the body read), the SLAP tracker asked with `X-Aggregation: yes` under a whole-BEEF query, the tracker test above, and no hint contradiction on the plain BEEF's subject.
- `fuzz_lookup_answer`: the facilitator's reading of an answer from a loopback listener (the flag, a 64-byte bound, four content types), 32 seeds from `fuzz/corpus-gen`, in the nightly's matrix (the `jobs/fuzz` digest of `tests/arch_workflow_pinned_sets_1034.rs` moved with it); 408,122 runs in 180 s clean; with the refusal moved after the body read it fails on its seeds at the budget assertion.
- Docs: `validate_steak`'s naming of one of several bad topics in a `HashMap`'s order, an empty whole-BEEF answer not a finding of no output, the facilitator bullet of `src/overlay/CLAUDE.md`, the counts of `tests/CLAUDE.md`.
