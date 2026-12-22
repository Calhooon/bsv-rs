# Architecture: the primitives, the transaction model, the wallet interface and the substrates, in one picture

> **The checks were cut to what caught a real fault.** Where a line below names a test that is not
> under `tests/`, or a gate that is no step of a workflow, no check holds it any more. What each
> event runs is [RULES.md](RULES.md), rule 18.

The crate's shape for whoever changes it ([#88](https://github.com/Calhooon/bsv-rs/issues/88)).
[CLAUDE.md](../CLAUDE.md) carries the rules, [README.md](../README.md) the guide, each
module its own `CLAUDE.md`; this page is the map between them. Every invariant
below names the test that fails when it breaks and the BRC or charter line it
rests on. The monorepo at `ts-stack@edf6e03` and the BRCs at `5119a9b`
(read with `git -C ~/bsv/brcs show 5119a9b:<path>`, never a working tree) are
the stack's pins (`~/bsv/bsv-stack-lean/docs/PROVENANCE.md`, the stack's
page). The TypeScript SDK at `ts-sdk@9e3ede6` and the Go SDK at
`go-sdk@2ca481c` (`v1.7.2`) are the commits
[DIVERGENCES.md](DIVERGENCES.md) cites; PROVENANCE names no ts-sdk commit and
names Go as `v1.7.1`.
A BRC citation is `<path>:<line>` at `5119a9b`.

## 1. The picture

```text
  [w] built on wasm32-unknown-unknown by a row of CI's matrix (a Cloudflare consumer's slice)
  <d> a transport directory at the edge: the only homes of a network client (ARCH-RULES rule 1)

                              [w] primitives
                             /      |       \
                  [w] script    [w] block     compat   totp      the two side modules,
                         \        /                              on primitives alone
                       [w] transaction        <src/transaction/broadcasters/>
                              |               <src/transaction/chain_trackers/>
                         [w] wallet           <src/wallet/substrates/>
                         /          \
                 [w] messages    [w] overlay  (src/overlay/facilitators.rs, the fifth home)
                        |         /   |   \
                   [w] auth   storage registry kvstore
                   <src/auth/transports/>
                   (socketio: a feature of auth, no new dependency)
                        \         |
                         \----- identity      (auth and overlay)
```

Fourteen feature-gated modules: twelve in one dependency chain and two at
the side (`compat`, `totp`) that stand on `primitives` alone. `block` sits in
the chain, under `transaction` since 0.6.0 (`Cargo.toml`'s `[features]` table
is the source). The wasm32 line runs
through `primitives`, `script`, `block`, `transaction`, `wallet`, `messages`,
`auth` and `overlay`: the eight consumer slices CI builds on
`wasm32-unknown-unknown` ([ARCH-RULES.md](ARCH-RULES.md), "Feature and wasm
builds") are drawn from those eight. Every module, the four above `overlay`
and `auth` and the two side modules included, is type-checked on wasm32 by
the `msrv` step of `ci.yml`'s `checks` on every pull request, and by the `msrv` job of
`msrv.yml` on dispatch and before every tag (`cargo check --lib --target wasm32-unknown-unknown
--no-default-features --features "full,wasm"` on the compiler `Cargo.toml`'s `rust-version` names); only the eight
marked are built and linked as a consumer's slice. Every network client
lives in one of the four transport directories or the overlay facilitator
file, and nowhere else. Every path from one module into another keeps the
root guide's order, each use against it a row with its reason
(`tests/arch_module_graph_1331.rs`, [ARCH-RULES.md](ARCH-RULES.md) rule 10).

What the crate is: a reference-parity port of `@bsv/sdk`, cross-checked
against the Go SDK, each wire format, verdict, derivation and error text read
from the reference before it is written here, and each divergence a stated
finding (CLAUDE.md rule 1 and [DIVERGENCES.md](DIVERGENCES.md)). What it is
not: it starts no runtime (`tokio` is `sync`, `time`, `rt` only, for `watch`,
`oneshot` and timeouts); it retries nothing (a transport fault is typed and
handed back; the caller's tracker decides the re-ask); it reaches no network
from a test (every HTTP answer is `wiremock`'s, every overlay failure an
injected resolver's); it panics on no input (a parser refuses, a budget
declines, both as `Err`).

## 2. The module map

Each row: the module, its feature, what its public surface promises, the
reference it conforms to at the pins above, and the `CLAUDE.md` that owns it.
Paths under "reference" are `src/` of `ts-sdk@9e3ede6` unless marked
`ts-stack` or `go-sdk`.

| Module | Feature | The promise | Reference at the pin | Guide |
|---|---|---|---|---|
| `primitives` | `primitives` | Hashes, secp256k1 and P-256, AES-256-GCM, `BigNumber`, HMAC-DRBG, the encodings, the sighash digests and `SighashCache`; byte-for-byte the reference's on the shared vectors | `primitives/` (`Hash.ts`, `ECDSA.ts`, `PrivateKey.ts`, `AESGCM.ts`, `DRBG.ts`, `BigNumber.ts`); go-sdk `primitives/` | [`src/primitives/CLAUDE.md`](../src/primitives/CLAUDE.md), [`ec/`](../src/primitives/ec/CLAUDE.md), [`bsv/`](../src/primitives/bsv/CLAUDE.md) |
| `script` | `script` | `Script` and its chunks, the templates, and `Spend`: the reference's default mode without a word, the node's block or standard word with one; a budget is its own error class | `script/Spend.ts`, `Script.ts`, `templates/`; go-sdk `script/`; the node at the pin `docs/CONTRACTS.md` names for the flag words | [`src/script/CLAUDE.md`](../src/script/CLAUDE.md), [`templates/`](../src/script/templates/CLAUDE.md) |
| `block` | `block` | `BlockHeader`, `CompactTarget`, proof of work, `ChainWork`, merkle roots, `next_work_required` as the node computes it | go-sdk `block/`; the node's difficulty rule (`tests/chain_difficulty.rs` names its tables); `@bsv/sdk` has no block module | [`src/block/CLAUDE.md`](../src/block/CLAUDE.md) |
| `transaction` | `transaction` | `Transaction` and its parts, signing through the templates, fee models, BEEF (whole and streaming), `MerklePath`, `verify` by txid, the broadcaster and chain tracker traits with the typed transport fault | `transaction/` (`Transaction.ts`, `Beef.ts`, `MerklePath.ts`, `broadcasters/`, `chaintrackers/`, `fee-models/`); ts-stack `packages/sdk` for BEEF 3.x; go-sdk `transaction/`, `spv/` | [`src/transaction/CLAUDE.md`](../src/transaction/CLAUDE.md), [`broadcasters/`](../src/transaction/broadcasters/CLAUDE.md), [`chain_trackers/`](../src/transaction/chain_trackers/CLAUDE.md), [`fee_models/`](../src/transaction/fee_models/CLAUDE.md) |
| `wallet` | `wallet` | BRC-42/43 derivation (`KeyDeriver`, cached), `ProtoWallet`, the 28-method `WalletInterface`, the BRC-100 binary wire (`wire/`) and the two HTTP substrates (`substrates/`): the frame and the body as BRC-100 reads them at the pin | `wallet/` (`KeyDeriver.ts`, `ProtoWallet.ts`, `WalletClient.ts`, `substrates/`); go-sdk `wallet/` (its `substrates/testdata/` are the 54 wire vectors) | [`src/wallet/CLAUDE.md`](../src/wallet/CLAUDE.md), [`wire/`](../src/wallet/wire/CLAUDE.md), [`substrates/`](../src/wallet/substrates/CLAUDE.md) |
| `messages` | `messages` | BRC-77 signed and BRC-78 encrypted messages over BRC-42 keys | `messages/` (`SignedMessage.ts`, `EncryptedMessage.ts`); go-sdk `message/` | [`src/messages/CLAUDE.md`](../src/messages/CLAUDE.md) |
| `compat` | `compat` | BIP-32, BIP-39 (nine wordlists), BSM, ECIES, base58: the legacy formats, as the reference writes them | `compat/` (`HD.ts`, `Mnemonic.ts`, `BSM.ts`, `ECIES.ts`); go-sdk `compat/` | [`src/compat/CLAUDE.md`](../src/compat/CLAUDE.md), [`bip39/`](../src/compat/bip39/CLAUDE.md) |
| `totp` | `totp` | RFC 6238 codes, constant-time validation; six digits by default where the reference defaults to two (a stated divergence) | `totp/totp.ts`; go-sdk has none | [`src/totp/CLAUDE.md`](../src/totp/CLAUDE.md) |
| `auth` | `auth` (`socketio`, `websocket`) | BRC-103 mutual authentication (`Peer`, sessions, 48-byte nonces), BRC-52/53 certificates, the transports (BRC-104 HTTP, Socket.IO, WebSocket) | `auth/` (`Peer.ts`, `SessionManager.ts`, `certificates/`, `transports/`, `utils/`); ts-stack `packages/sdk/src/auth/`, `packages/messaging/authsocket`; go-sdk `auth/` | [`src/auth/CLAUDE.md`](../src/auth/CLAUDE.md), [`certificates/`](../src/auth/certificates/CLAUDE.md), [`transports/`](../src/auth/transports/CLAUDE.md), [`utils/`](../src/auth/utils/CLAUDE.md) |
| `overlay` | `overlay` | SHIP broadcast and SLAP lookup (`TopicBroadcaster`, `LookupResolver`), the facilitators, admin tokens, the historian, host reputation and request coalescing (the last two this crate's additions, documented) | `overlay-tools/` (`LookupResolver.ts`, `SHIPBroadcaster.ts`, `HostReputationTracker.ts`, `Historian.ts`, `OverlayAdminTokenTemplate.ts`); ts-stack `packages/overlays`; go-sdk `overlay/` | [`src/overlay/CLAUDE.md`](../src/overlay/CLAUDE.md) |
| `storage` | `storage` | UHRP URLs, the uploader and downloader over the overlay's `ls_uhrp` | `storage/`; go-sdk `storage/` | [`src/storage/CLAUDE.md`](../src/storage/CLAUDE.md) |
| `registry` | `registry` | Basket, protocol and certificate definitions as PushDrop tokens, found through SLAP and published through SHIP | `registry/`; go-sdk `registry/` | [`src/registry/CLAUDE.md`](../src/registry/CLAUDE.md) |
| `kvstore` | `kvstore` | `LocalKVStore` (wallet baskets, encrypted by default) and `GlobalKVStore` (overlay tokens); additive `with_accept_delayed_broadcast(bool)` on both, `with_no_send(bool)` on global, defaults false; `KVStoreConfig` literals unchanged (#341/#342) | `kvstore/`; go-sdk `kvstore/` | [`src/kvstore/CLAUDE.md`](../src/kvstore/CLAUDE.md) |
| `identity` | `identity` | Identity resolution by key or attribute, contacts, revelation and its revocation (signing the dispatched digest) | `identity/`; go-sdk `identity/` | [`src/identity/CLAUDE.md`](../src/identity/CLAUDE.md) |

Across every module: one `Error` enum ([`src/error.rs`](../src/error.rs),
`Clone + PartialEq + Eq`, `#[non_exhaustive]`, so tests assert on it and a
variant is additive; its variants, and those whose payload is an untyped
`String`, held to a cap by `tests/arch_error_variants_1331.rs`, so a module's
new errors arrive as a typed enum carried by one variant); `TransportFault` and `WalletRefusalClass` (#137) re-exported at the crate root; the
`http` feature for reqwest (ARC, WhatsOnChain, the headers service, the HTTP
substrates, the overlay hosts), `websocket` opt-in and outside `full`, `wasm`
for the JS RNG and timers; the 51 fuzz targets of `fuzz/Cargo.toml` (their rules:
[`fuzz/fuzz_targets/CLAUDE.md`](../fuzz/fuzz_targets/CLAUDE.md)).

## 3. The invariants

One line each: the rule; where it lives; the test that fails when it breaks
(`tests/<file>.rs` unless a `src/` path is given); the BRC or charter line.
The charter (`docs/charters/`) and Lean (`lean/`) lines are the sibling's,
cited at `bsv-stack-lean@14dfdd9`.
A rule whose test is missing says so: that is a finding, never an invention.

- **A parser refuses before it allocates.** Every reader bounds a pre-allocation by the bytes remaining (`primitives::bounded_capacity`, [`src/primitives/encoding/reader.rs`](../src/primitives/encoding/reader.rs); the ten files that call it, counted on 2026-11-17), indexes with `get`, and answers `Err` on a bad count; `a_claimed_count_is_refused_for_the_bytes_and_reserves_nothing` (`beef_limits`), `a_claimed_count_is_read_and_the_refusal_is_for_the_bytes` (`beef_stream`); the certificate and BRC-104 payload readers refuse a length the check would wrap on (#108): `a_certificate_length_that_wraps_the_bounds_check_is_refused`, `a_certificate_field_length_of_usize_max_minus_k_is_refused`, `an_http_request_length_that_wraps_a_32_bit_bounds_check_is_refused` (`auth_reader_bounds`); BRC-62 `transactions/0062.md:172` (Validation Process) and BRC-52 `peer-to-peer/0052.md:79` (Certificate Binary Format) cite the formats being read, not the bound, which is the crate's own (CLAUDE.md rule 5); the BEEF charter section 3 (`docs/charters/beef-of-any-size.md:26`), `BeefOfAnySize.lean` `takeExact?` (`:266`).
- **A varint above its field's bound is refused, never cast.** `WireReader::read_var_int_u32` and `read_optional_var_int_u32` ([`src/wallet/wire/mod.rs`](../src/wallet/wire/mod.rs), #120 and #122) name the field in the refusal; no `as u32` of a varint remains under `src/wallet/wire/` or `src/auth/`; `an_outpoint_index_above_u32_max_is_refused_not_truncated`, `a_sign_action_spend_index_above_u32_max_is_refused_not_truncated` (`wire_method_roundtrip_tests`), `a_sign_action_spend_sequence_number_above_u32_max_is_refused_not_truncated`, `a_header_height_above_u32_max_is_refused_not_truncated`, `a_list_outputs_total_above_u32_max_is_refused_not_truncated` (`wire_u32_field_bounds_tests`); a non-canonical varint is refused at every reader: `node_noncanonical_encodings_are_refused`, `streaming_noncanonical_refusal_survives_every_chunk_boundary` (`canonical_varint`); BRC-100 `wallet/0100.md:1629` (VarInt Encoding), BRC-52 `peer-to-peer/0052.md:79` (row 6, the outpoint's VarInt index).
- **The wallet interface is BRC-100 at the pin.** The 28 methods of [`src/wallet/interface.rs`](../src/wallet/interface.rs); the frame (call code, originator, parameters; the status byte and the result) in [`src/wallet/wire/`](../src/wallet/wire/); the JSON bodies in [`src/wallet/substrates/http_json.rs`](../src/wallet/substrates/http_json.rs); `fixtures_replay` (`fixtures_replay`: #76's recordings of every call's request and result bytes, two wire and two HTTP cases per call, the census refusing a file added or removed without replay, the twelve disagreements kept visible in [FIXTURES.md](FIXTURES.md)), `test_create_hmac_result_cross_sdk` and its 41 siblings on go-sdk's 54 message files (`wallet_wire_cross_sdk_tests`), the 90 round trips (loopback and reader/writer) of `wire_method_roundtrip_tests`; BRC-100 `wallet/0100.md:364` (The Wallet Interface), `:1533` (ABI Specification), `:1541` (Message Structure), `:1603` (Error Handling); the wallet charter section 1 (`docs/charters/wallet.md:11`), `Wallet.lean` `Action`, `Coin` (`:94`, `:75`).
- **A substrate never decides, it carries.** Busy is the body's word (`STORE_BUSY`, the toolbox's `ERR_SERVER_BUSY`), never the status's; a fault is typed by [`src/transaction/broadcasters/transport_fault.rs`](../src/transaction/broadcasters/transport_fault.rs), the one classifier the four transport directories, the overlay facilitators, the storage doors, AuthFetch's fallback and the live fee policy call (its status half, `fault_class.rs`, read by the WebSocket transport's upgrade too, #98), and never retried (one request per answer: the stub's `expect(1)` in the broadcasters' `answered`, `tests/transport_fault_broadcasters.rs:106`, and the wallet substrate's `create_action_against`, `tests/wallet_http_json_busy_tests.rs:40`); `store_busy_on_a_503_is_wallet_busy_where_the_substrate_reads_one`, `a_503_without_a_busy_code_is_a_wallet_transport_fault` (`transport_fault_wallet`), `the_producers_store_busy_body_is_wallet_busy_with_the_delay`, `a_503_with_a_numeric_code_keeps_the_coded_wallet_error` (`wallet_http_json_busy_tests`), `transport_code_adds_no_text_classification` (`arch_no_string_errors`: no transport reads an error's text); BRC-100 `wallet/0100.md:289` (Error Handling and Validation); the wallet charter sections 2 and 4 (`docs/charters/wallet.md:30`, `:65`: the evidence rule, the re-ask policy).
- **A transport failure before any byte left is `NEVER_SENT`, after the body was written `MAY_HAVE_BEEN_RECEIVED`, a 429 `RATE_LIMITED` with its wait.** The status read before the body; `TransportFault` at the crate root (#87); `a_refused_connection_is_never_sent`, `a_timeout_after_the_body_was_written_may_have_been_received`, `a_429_with_retry_after_and_a_text_body_is_rate_limited_with_its_wait`, `a_500_is_the_services_answer_not_a_fault` (`transport_fault_broadcasters`), `a_refused_connection_is_never_sent_on_both_paths` (`transport_fault_auth`), `a_429_without_a_busy_code_is_rate_limited_with_its_wait` (`transport_fault_wallet`); the broadcaster charter section 1 (`docs/charters/broadcaster.md:11`, B1: a broadcaster's word is a hint), the matrix rows 26 and 30 (the row of [DIVERGENCES.md](DIVERGENCES.md)); `Sdk.lean` `neverSent_unwritten` (`:237`), `timeout_after_write` (`:233`), `rateLimited_carries_wait` (`:263`).
- **A chain tracker's provider error is never a verdict.** `ChainTrackerError::TransportFault` carried to `Error::TransportFault` by `Transaction::verify`, never `Ok(false)`; a 500 stays `InvalidResponse`; `a_trackers_transport_fault_reaches_the_crate_error_typed`, `a_500_stays_the_providers_answer`, `a_refused_connection_is_a_transport_fault_never_sent` (`transport_fault_trackers`); the tracker charter section 2 (`docs/charters/tracker.md:29`: only headers and proofs are evidence); BRC-62 `transactions/0062.md:172` step 3 (the header service answers the roots).
- **BEEF: one reader.** `Beef::from_binary` is the streaming reader's decoder in a collect mode (`BeefDecoder::collecting`, [`src/transaction/beef/collect.rs`](../src/transaction/beef/collect.rs)), and `Beef::verify_structure` judges the entries in the order held by the stream's own rules ([`src/transaction/beef/in_memory.rs`](../src/transaction/beef/in_memory.rs)): both entry points accept the same BEEFs and refuse the rest with the same kind and, where the parse names one, the same offset, a transaction written ahead of its parent accepted by both when the parent is in the BEEF (#240: the whole path sorts before judging, as the reference does; the stream holds the child by its index entry until the parent is in, under no bound), `InputNamesNoElement` at the end for an input that names nothing; `the_whole_path_and_the_stream_agree_on_every_beef_the_tree_holds` (`beef_two_readers_agree`), `fuzz_beef_parser`'s assertion (bsv-rs#86), `a_chain_written_newest_first_is_valid_on_the_three_readers` and `the_three_readers_give_the_references_verdict_on_every_witness` (`beef_order_held`, #240); the BEEF charter's "one reader with one bound".
- **BEEF: one reader's rule for the atomic graph.** `beef_stream::atomic_unreached` serves both readers (0.8.1, decided on 2026-10-22): the subject raw in the BEEF, every other entry reached from it through the inputs of every raw entry, position not judged; `an_atomic_beef_is_accepted_by_both_readers_in_every_order_its_dependencies_allow`, `an_unrelated_entry_is_refused_by_both_readers_in_every_order`, `a_subject_the_beef_does_not_carry_raw_is_missing_in_every_order` (`beef_atomic_graph`); BRC-95 `transactions/0095.md:39` (Transaction Inclusion Rules), `:65` (Error Conditions), BRC-62 `:72` (Ordering); `BeefOfAnySize.lean` `walk` (`:944`), `finish` (`:964`).
- **One reader and one writer for each wire format.** The transaction, the Extended Format, the BEEF, the merkle path, the script and the certificate each name one canonical reader and one canonical writer, and every convenience door of the format found by signature in `docs/public-surface.txt` (hex, a reader, a text form) reaches them through a chain of calls read from the source; a second reader or writer is a row with its reason (`tests/arch_wire_one_reader_writer_1331.rs`, [ARCH-RULES.md](ARCH-RULES.md) rule 14).
- **The guides have a ceiling and a reading order.** Every `CLAUDE.md`, this document and [DIVERGENCES.md](DIVERGENCES.md) stay within a ceiling in bytes, the root guide opens with a numbered reading order in which every module guide follows the guides of the modules it may use and every guide of the tree stands once, a deeper one under the item of the guide above it; `tests/arch_guides_1331.rs` ([`docs/ARCH-RULES.md`](ARCH-RULES.md) rule 15), beside `.github/scripts/guides_check.py`, which holds every file and item a guide or that list names.
- **BEEF: cycles terminate.** The linker memoizes a stub before it descends ([`src/transaction/beef/link.rs`](../src/transaction/beef/link.rs), `keep_stub`'s documentation), so a source graph with a cycle stops instead of walking forever and a diamond links in linear time; `a_deep_diamond_chain_links_and_verifies_in_linear_time` (`src/transaction/beef/reattach_tests.rs`), `a_24_deep_diamond_parses_and_links_in_linear_work_on_a_small_stack` (`beef_deep_chain`); a ring itself (#160): on the wire a ring of raw entries can be written only by its input fields (an entry's txid is its bytes' hash), and every reader refuses it `InputNamesNoElement` in bounded time, `a_ring_written_by_its_txid_fields_is_refused_by_every_reader_in_bounded_time`, `a_pair_with_one_real_link_and_one_named_link_is_refused_in_both_orders`, `the_atomic_form_of_a_ring_is_refused_by_the_readers_and_from_atomic_beef_stops`, `the_v2_form_of_a_ring_is_refused_as_the_v1_form_is`; in memory a ring cannot close either: an entry edited in place (`Beef::edit_tx`) is renamed by its new hash, so pointing an input at a descendant leaves a chain (#171), and an entry's input list is read through an accessor and written by the crate alone from its bytes (#843b: the public `input_txids`, which a hand write could close into a ring, is gone with `BeefTx::tx_mut`), `a_ring_closed_through_an_edit_renames_the_entry_and_is_a_chain`, `the_input_list_of_an_entry_is_its_transactions_after_every_door_843b` (`beef_cycle`); `BeefOfAnySize.lean` `walk` (`:944`), `budget` (`:956`). BRC-62 `transactions/0062.md:172` step 2.4.1 (a parent is read before its child, so a valid BEEF has no cycle).
- **BEEF: a byte after the frame is refused.** `Beef::from_binary` (the decoder's `Step::Done`, [`src/transaction/beef/collect.rs`](../src/transaction/beef/collect.rs)) where TS's `fromBinary` is a prefix parser ([DIVERGENCES.md](DIVERGENCES.md), 0.4.2); `the_whole_path_refuses_a_byte_after_the_frame` (`beef_stream`); BRC-62 `transactions/0062.md:52` (Specification); `BeefOfAnySize.lean` `run` (`:982`).
- **BEEF: the merkle path's lone leaf is refused off offset 0.** A one-level path with one hashed leaf is a one-transaction block; any other offset is `MissingSibling` at parse and at `compute_root`; `lone_at_one_parsers_refuse_missing_sibling`, `lone_compute_root_refuses_every_nonzero_offset_class`, `beef_and_merkle_path_agree_on_both_owned_bodies` (`merkle_path_lone_leaf`); BRC-74 `transactions/0074.md:43` (Binary Encoding), `:263` (Calculating the Merkle Root); `BeefOfAnySize.lean` `Bump.lone?` (`:552`), `Bump.root` (`:563`).
- **The interpreter: a budget is an error of its own class, never a hidden allocation.** `ScriptResourceLimit` (memory, work), the refusal before the allocation it would need ([`src/script/spend/limits.rs`](../src/script/spend/limits.rs), the declines; the bounds before the allocation in `spend/splice.rs` and `spend/stack.rs`); `the_stack_budget_trips_as_a_resource_limit_not_a_script_verdict`, `num2bin_refuses_an_oversized_element_before_allocating_it`, `a_script_verdict_is_never_a_resource_limit` (`resource_limits`), `r404_h1_one_input_declines_inside_its_script` (`script_work_budget`), `the_32000001_byte_read_is_the_default_modes_resource_limit` (`script_stack_memory_witness`, under a caller's 32,000,000 bytes), `a_decline_leaves_verify_as_its_own_class` (`transaction_verify_decline_38`: `Transaction::verify`'s `Error::ScriptEvaluationDeclined`, #38); `verify`'s budget the caller's, uncapped by default as the reference's, an allocation the allocator refuses a decline (`a_stack_past_32_000_000_bytes_verifies_without_a_callers_budget`, `transaction_verify_budget_331`; the default mode's `None` uncapped as the reference's `Spend`, `a_default_mode_stack_past_32_000_000_bytes_is_valid_without_a_budget`, `script_default_mode_uncapped_331`; `an_allocation_the_allocator_refuses_is_a_decline_not_an_abort`, the `spend` unit tests; #331); the node's `-maxstackmemoryusageconsensus` (the contracts in short, `docs/CONTRACTS.md`), a verdict only when given (`Spend::set_stack_memory_consensus`, `a_growth_above_the_consensus_figure_is_a_verdict_on_the_block_path`, `script_stack_memory_consensus_38`); the BEEF charter section 3 (`docs/charters/beef-of-any-size.md:26`, a decline is never a verdict).
- **Consensus and policy are different words.** `ScriptFlags::block(era)` and `ScriptFlags::standard(era)` ([`src/script/flags.rs`](../src/script/flags.rs), every rule at the node's site under its version gate); a rule that is policy is never enforced under the block word; `the_standard_word_refuses_what_the_block_word_accepts_only_by_a_standard_only_rule`, `flags_policy_as_consensus_a_version_1_spend_leaving_two_stack_elements_is_valid_under_the_block_word`, `the_default_mode_changes_exactly_one_recorded_verdict_the_nulldummy_version_gate` (`script_flags_witnesses`); the node at the pin `docs/CONTRACTS.md` names; the sibling's harness is the oracle (`bsv-script-lean/harness/README.md`).
- **The sighash the node dispatches.** `SigningContext::compute_sighash` signs `compute_sighash_dispatched_for_signing`'s digest ([`src/primitives/bsv/sighash/dispatch.rs`](../src/primitives/bsv/sighash/dispatch.rs)): BIP143 for FORKID without CHRONICLE, the original digest otherwise, the SINGLE sentinel `one` kept; `the_default_signing_digest_is_the_dispatchers_for_every_hash_type`, `a_single_beyond_the_outputs_under_the_original_digest_signs_the_constant_one`, `test_sighash_vectors` (`sighash_tests`), `every_row_of_the_class_agrees_with_the_reference_under_the_block_word` (`script_sighash_dispatch_witness`); the node's `SignatureHash` (the contracts in short, `docs/CONTRACTS.md`, 0.7.0).
- **RFC 6979's digest-at-or-above-n pin.** k256 0.14 signs a digest at or above the order with the bytes `@bsv/sdk` and go-sdk produce ([`src/primitives/ec/private_key.rs`](../src/primitives/ec/private_key.rs), #125); `rfc6979_digest_ge_n_der_is_pinned` (`ec_tests`), so a dependency move that changes it is noticed.
- **HMAC issuance uses the minimal-length child-key ECDH X coordinate (amended BRC-56); the 32-byte-key tag is a named, counted legacy acceptance on a miss (#379).** `ProtoWallet::create_hmac`, `verify_hmac_encoding` and `legacy_hmac_acceptances` ([`src/wallet/hmac_tag.rs`](../src/wallet/hmac_tag.rs)); `HmacVerifyPolicy::MinimalLengthOnly` refuses it as `HmacLegacyKey`. BRCs PR 362 at `d4ce8119f`, ts-stack PR 1423 at `9a2787b8c`; the compatibility default is ours, decision 19.5 (a). `wallet_brc56_hmac_tests` pins the six shared vectors and both policies; `wallet_hmac_issuance_379` pins the names and issuance; `auth_hmac_issuance_379` pins the reference's verification of a Rust-issued certificate/HMAC and decryption of its two keyrings. AES-GCM keys retain 32 bytes.
- **A public async door's future is `Send` on every target.** The eight public async traits are plain `#[async_trait]` over `Send` supertraits, with no `cfg` in a public signature (#843, the decision of 2026-11-17 recorded on #843), and so is the future of every `pub async fn`; the witnesses of [`src/send_rule/`](../src/send_rule.rs) are compiled with the library on native and on wasm32 (the `wasm32 (combined)` step), each failing to compile when its door's future stops being `Send`; `every_public_async_door_has_its_send_witness_843`, `no_public_async_trait_is_question_mark_send_843`, `no_cfg_stands_on_a_public_async_signature_843`, `the_eight_async_traits_are_plain_async_trait_under_send_supertraits_843`, `every_future_written_in_a_signature_is_send_843` (`arch_send_rule_843`), `a_lookup_future_runs_on_another_thread_843`, `a_broadcast_future_is_spawned_as_a_verify_future_is_843` (`send_rule_843`); the reference returns a promise at each door (`Broadcaster.ts:148-151`, `LookupResolver.ts:692-707`, `SHIPBroadcaster.ts:88-90` at `ts-stack@edf6e03`), so no BRC line.
- **Tests are hermetic.** No test depends on the network being present or absent (CLAUDE.md rule 4): every HTTP answer is `wiremock`'s, every overlay failure an injected resolver's; `test_global_get_by_tags_overlay_error` (`kvstore_global_tests`, `hermetic_store`: a resolver with no host), `library_never_reads_the_environment` (`arch_no_env`), `network_clients_stay_in_their_homes` (`arch_network_sites`); `docs/charters/messaging-auth.md:37` (The rules).
- **Every public behavior is pinned by a test.** CLAUDE.md rule 2 (a fix lands with a test that was RED before it); `fixtures_replay` (`fixtures_replay`: a wire byte, a body byte or a JSON value that moves fails with the file, case and path), `every_readme_snippet_is_an_example_file_and_every_example_is_in_the_readme` (`readme_examples`); [FIXTURES.md](FIXTURES.md).
- **The whole suite runs in CI; a file CI does not run is refused.** The `test` job's "Run every integration test" step runs `cargo nextest run --features "full,http,websocket" --test '*' --no-fail-fast` (`cargo test` until speed round 1, `docs/lanes/ci-speed-1.md`; `--tests` until speed loop three, which ran the lib's unit tests a second time, `docs/lanes/ci-speed-3.md`), so cargo's own enumeration runs every `tests/*.rs` (an enumerated list had drifted to 34 of 73 files, #146); `memory_profiling` runs alone behind `dhat-profiling`, `wire_tracing_sink` in its own step behind `tracing` (outside `full`, #212). The guard is the step itself ([`.github/workflows/ci.yml`](../.github/workflows/ci.yml)); no test under `tests/` restates it.
- **The census only falls.** `tools/ratchet/run --check --base BASE` measures the change and its base and refuses any total that rises (each of nine counters summed over the modules), a mutation floor of the base lowered or removed and a duplicate window above the recorded ceiling, itself never raised (both limits in `docs/ratchets/tree.json`, the one record kept), and any site of `files_over_800`, `unwrap_expect_no_allowance`, `functions_over_60`, `cognitive_complexity_over_25`, `missing_docs` or `pedantic_no_allowance`, hard limits at 0 with or without a base (a pedantic or `unwrap`/`expect` site under an allowance that states its reason is counted apart, in `pedantic_allowed` and `unwrap_expect_allowed`, which only fall); no file holds a counted number; `a_rise_of_each_counter_in_one_module_fails_against_the_base`, `a_count_moved_between_modules_passes_and_a_higher_total_fails`, `a_site_of_each_hard_limit_fails_whatever_the_base_holds`, `a_61_line_function_fails_whatever_the_base_holds`, `a_window_above_the_ceiling_or_a_ceiling_raised_or_removed_fails_1332` and `a_mutation_floor_lowered_or_removed_fails_and_a_raised_one_passes` (`tools/ratchet/src/run_tests.rs`), `a_pedantic_site_with_no_allowance_fails_1332` (`tools/ratchet/src/compiler.rs`), `an_allowance_with_no_reason_fails_1332` and `a_seventh_kept_expect_rises_against_the_base_1332` (`tools/ratchet/src/allowances.rs`), `unwrap_and_expect_counts_never_rise` (`arch_no_unwrap`), `every_counter_has_an_independent_limit` (`tools/ratchet/src/model.rs`), `conformance_scripts_evaluation` (`conformance_scripts`: the corpus total pinned, every mismatch in an enumerated class with its count); [RATCHETS.md](RATCHETS.md), CLAUDE.md rule 3.
- **The dependents build against every PR into `main`, every push to `main` that runs `ci.yml` (one changing a file the caches are keyed on), every dispatch and every tag; the scheduled run, which seeds main's caches, skips them.** The `dependents-plan`, `dependent-check`, `dependents` (required on `main`, the only line: `ci.yml`'s triggers name no other branch since #1357) and `semver` (every PR) jobs ([`.github/workflows/ci.yml`](../.github/workflows/ci.yml)) build every admitted consumer of [dependents.lock](dependents.lock) against the PR tree and refuse a breaking change against the line's baseline (the last tag; while there were two lines, a pull request into `beta` was held against the commit it was tested on, unless it carried `api-break`: the Semver paragraph below, #886); `test_alias_resolves_to_the_pr_tree`, `test_unused_patch_cannot_report_success` ([`.github/scripts/test_dependents.py`](../.github/scripts/test_dependents.py), Python); [DEPENDENTS.md](DEPENDENTS.md).

The exit test's three gaps are closed: BRC-56's refusal by name is pinned by
`tests/wallet_brc56_hmac_tests.rs` (#148), a BEEF whose source links form a
cycle by `tests/beef_cycle.rs` (#160), and `src/block/` has its `CLAUDE.md`
(#161); every invariant above names its test.

## 4. The lines and the gates

**The lines.** The stable line carries the latest minor and takes its
patches; a next minor, while one is in development, is published as
prereleases before its stable release. Every change reaches a branch through
a PR, the required checks green, rebase-merged, linear history, one concern
each; which branches are open and how a change moves between them is
[RELEASING.md](../RELEASING.md)'s. A tag `vX.Y.Z` is a release of record and
`vX.Y.Z-beta.N` a prerelease; either runs `release.yml`, which re-runs CI, runs the measurement
workflows (`bench.yml`, `msrv.yml`, `features.yml`, `machete.yml`,
`docs.yml` for actionlint, which a step of `checks` also runs on every pull
request since #1340) and publishes through
crates.io trusted publishing, nothing from a laptop: since 2026-11-12 the
crate's setting on crates.io requires it, so no credential in the tree or on a
host can publish this crate (`RELEASING.md` step 7). A prerelease tag is never
admitted to the stack's line. [RELEASING.md](../RELEASING.md), [NORTH-STAR.md](NORTH-STAR.md).
The Test Suite's macOS cell runs on the Intel image; the same suite on a hosted
arm64 macOS runner is `macos-arm64.yml` (#792), started by a dispatch alone
(`weekly.yml`'s, once a week, or by hand). It gates nothing: `release.yml` does
not call it and no required check is one of its jobs
(`tests/arch_ci_macos_arm64_leg_792.rs`).
A speed change's guards run in `speed-guards.yml` (#1344), started by a dispatch
alone with the change's two commits: the conformance corpus and the node oracle on
both (red when the two commits' pins differ) and the nightly's probe of the diff on
the head, a red probe cancelling the jobs still running; it runs no timed fuzz, which
runs on its own (`nightly.yml`'s `fuzz_only`, `docs/NIGHTLY.md`). It gates nothing: no pull request, push
or tag starts it and no required check is one of its jobs
(`tests/arch_speed_guards_1344.rs`).
The counts of every bench row on a speed change's two commits are read by
`speed-stage1.yml` (#1345), started by a dispatch alone: each row's routine once
under callgrind and under valgrind's DHAT, by one recipe on every side (one
codegen unit by default, one environment, address-space randomization off, one
fixed entropy stream), the
instructions, blocks and bytes on both commits compared, A counted a second time
beside them, and the moved rows named; the input `benches` narrows the run to the
bench targets it names, the record naming the targets it did not run and the
claimed rows no counted bench holds; a count that A's two counts disagree on is
unstable, never moved. The run ends by one line, its verdict, printed after
the record is uploaded (`docs/SPEED-LOOP.md`, "The run's verdict"). It gates
nothing: no pull request, push or
tag starts it and no required check is one of its jobs
(`tests/arch_speed_stage1_1345.rs`). Its counts are the judge of a speed
change, of a function cut on a measured path and of a release (#1348): the
rule of `docs/SPEED-LOOP.md` reads a row as slower, faster or level by them,
and `RELEASING.md` step 4 holds a tag on a slower row, the last published
release (`.github/scripts/published_base.py`) against the release's head;
`bench.yml`'s timing comparisons are the record.
CodeQL's analysis of the Rust sources is `codeql-rust.yml` (#1342), a measurement
started by its weekly schedule or a dispatch alone: no pull request runs it and no
required check is one of its jobs; it analyses without a build and keeps its results as
the run's artifact. `.github/dependabot.yml` proposes the pinned actions' updates once a
week in one pull request, and names no other ecosystem. It leaves the node oracle
judge's two workflows out (`exclude-paths`): a pull request changes at most one of the
judge's files, the pin and the crate, so those two move to a new id in a pull request
of their own, with their pin (`tests/arch_ci_sibling_judge_97.rs`). The tests read each
action's id from the workflows (one full commit id with its version,
`tests/support/action_pins.rs`), and the one-pin rule of
`tests/arch_ci_scanning_1342.rs` is held within two sets, the workflows the updates
reach (every workflow but the judge's two) and the judge's two workflows, each set
naming an action by one id. Before an
update is queued to land its commit is given the landing commit's form, as every
landing's is.
Documentation runs in `ci.yml` on every pull request and every push it runs on,
a step of the required `checks` job since the small gates were bundled
(`docs/lanes/ci-speed-2.md`); tag calls run it through CI too.
The node oracle's judge (#97) runs beside `ci.yml` on a pull request into
the judge's line, `main`, read with no witness since #1357 (stage R reads
the tip of `refs/heads/main`, the trampoline checks it out, the script's
line is a constant). `sibling-run.yml` (stage R, no secret) uploads the raw
output and `sibling-judge.yml`, the trampoline on `main`, judges it with the
line's files and posts the App's check `sibling-judge`, a required check of
`main`, reported on a pull request's head and on a group's head (`RELEASING.md`
step 25; `tests/sibling/CLAUDE.md`, "The line"; `tests/arch_ci_sibling_judge_97.rs`).
A group of `main`'s merge queue runs stage R too (`merge_group`), and the judge judges
it by the pull request's rules against the group's base and posts the check on the
group's head (`tests/sibling/CLAUDE.md`, "A group of main's merge queue").
Benchmark regression comparisons skip tag refs and remain on branch dispatches;
the tag still builds the benchmarks and collects the scoreboard.

**The ratchet.** The ratchet step of the `lint` job measures the library (files over 800
lines, `unwrap`/`expect` calls, functions over 60 lines, cognitive complexity,
missing docs, duplicate token windows, pedantic warnings; the `unwrap`/`expect`
calls and the pedantic warnings each counted twice over, under no allowance
with its reason, held at 0, and under one, only falling) at the change and at
its base (a pull request's, a merge group's, a push's previous tip) and
refuses a total that rises; no file holds a counted number, and each fall is
printed in the step and the job's summary. A mutation floor in
`docs/ratchets/tree.json` (#602) can be raised but never lowered or removed, and the
duplicate windows' ceiling there (#1332) can be lowered but never raised or removed.
[RATCHETS.md](RATCHETS.md).

**Deny.** `cargo deny check bans licenses sources` on all features, the
Cloudflare wasm32 slice and the defaults, `--locked` against one audit
lockfile: licenses are allowlisted, sources are crates.io only. Advisories
(RustSec findings and yanked crates) are not read on a pull request (#1034):
`advisories.yml` reads them once a day for `main` and for `beta` on the same
three graphs and keeps one issue a line, and `release.yml`'s `advisories` job
reads all four checks on a tag before the publish; the ignore list stays
empty (`tests/arch_advisories_1034.rs`). [RELEASING.md](../RELEASING.md) step 2.
Duplicate versions warn and are never skipped (`deny.toml`, `[bans]`
`multiple-versions = "warn"`, no `skip` or `skip-tree`); #104 tracks them.
A new one is refused beside cargo-deny, in the same step:
`.github/scripts/duplicate_versions.py` reads the four graphs the crate ships
from the resolved lockfile (the three above and `full,http,websocket`) and
fails on a crate held in two versions that
`duplicate-versions.txt` does not hold, on a row
whose semver lines moved and on a row whose pair ended; the list is one row
a crate with its graphs, lines and reason, or a row a set of graphs where a crate's graphs
hold other lines (no graph in two rows of a crate), its totals (5 rows; 4, 4, 1
and 3 a graph; 11 lines over the rows) pinned by `tests/arch_duplicate_versions_104.rs`, so a row
added or widened is a change of that test in the same diff. The table below is the
census the list was written from, the same eleven on 2026-11-14 at
`80532565`.
Measured 2026-11-09 at `c96f3c7e` (0.9.0-beta.7, a fresh lockfile, cargo-deny
0.20.2; all three graphs pass with eleven duplicate warnings in all, three in
the wasm32 slice, five in the defaults; the census in
[lanes/fix-104.md](lanes/fix-104.md)):

| family | versions | graphs | older side's parents | verdict | what would end it |
|---|---|---|---|---|---|
| base64 | 0.22.1, 0.23.1 | all | bsv-rs, reqwest 0.12.28, wiremock 0.6.2 (dev, pinned `=0.6.2`, `Cargo.toml:149`) against hyper-util 0.1.21 | ecosystem | a wiremock release on base64 0.23 (0.6.5, the newest, is on 0.22) and the dev pin lifted to it, then bsv-rs and reqwest 0.13 with it |
| core-foundation | 0.9.4, 0.10.1 | all | system-configuration 0.7.0 (hyper-util's macOS proxy lookup) against security-framework 3.7.0 | ecosystem | a hyper-util release on system-configuration 0.8 (0.1.21, the newest, asks `^0.7`) |
| getrandom | 0.2.17, 0.4.3 | all | bsv-rs, rand_core 0.6.4 against tempfile 3.27.0 (native-tls, native only) | this crate | rand 0.8 to 0.10 and the `wasm` feature's `getrandom/js` to `wasm_js`: a question open on #104 |
| rand_core | 0.6.4, 0.10.1 | all, wasm32, default | rand 0.8.8, rand_chacha 0.3.1, crypto-common 0.1.7 against the curves' 0.14 line | this crate | rides with getrandom (rand 0.8) |
| syn | 2.0.119, 3.0.10 | all, wasm32, default | zerocopy-derive 0.8.63 (every graph, through rand 0.8's ppv-lite86 and criterion's half), thiserror-impl 1.0.69, openssl-macros 0.1.1 (all) | ecosystem | zerocopy-derive and openssl-macros on syn 3 (both newest on syn 2); thiserror 2 moves no graph |
| windows-sys | 0.52.0, 0.61.2 | all, default | memory-stats 1.2.0 (dev, Windows) | ecosystem | a memory-stats release past 1.2.0 (none since 2024-06-26) |
| crypto-common | 0.1.7, 0.2.2 | all, wasm32, default | aead 0.5, cipher 0.4, universal-hash 0.5 (aes-gcm 0.10, aes 0.8, cbc 0.1), digest 0.10 (all) | in this crate | aes-gcm 0.11 (no default features), aes 0.9, cbc 0.2 clear wasm32 and the defaults; all also needs tokio-tungstenite 0.30 |
| cpufeatures | 0.2.17, 0.3.1 | all, default | aes 0.8.4, polyval 0.6.2, sha1 0.10.7 (all) | in this crate | the same two moves |
| sha1, digest, block-buffer | 0.10, 0.11/0.12 | all | tungstenite 0.24 (the `websocket` feature) | partly | tokio-tungstenite 0.30 clears the three and brings rand and thiserror pairs into all |

Since the census the cipher crates are on aes-gcm 0.11 (no default features), aes 0.9
and cbc 0.2, which share `crypto-common` and `cpufeatures` with the curves and hashes: the
two pairs are left in `all` and `native` alone, through sha1 0.10 under tungstenite 0.24.
The library then draws through `getrandom` 0.4 alone (`wasm_js` on every build, read by the one
crate-private module `primitives::random`), with `rand` 0.10 a development dependency: the
`rand_core` pair leaves the wasm32 slice and the defaults, and the `getrandom`, `rand_core` and
`rand` pairs are left in `all` and `native` alone, through rand 0.8 under tungstenite 0.24.
The `websocket` feature's `tokio-tungstenite` is then on its 0.30 line (tungstenite 0.30, on
sha1 0.11, rand 0.10 and thiserror 2), and this crate's own `thiserror` on 2: the sha1, digest,
block-buffer, crypto-common, cpufeatures, getrandom, rand_core and rand pairs close, and no
thiserror pair opens. hyper-util 0.1.22 then asks system-configuration 0.8, which closes the
core-foundation pair, and takes windows-registry 0.101, which opens a `windows-link` pair (0.2 and
0.101) in `all` and `native`; on 2026-12-20 tokio 1.55.0, on windows-link 0.101, carried
that pair into `default` (tokio under wiremock and this crate's dev-dependencies). On
2026-12-22 rustix 1.1.7, on windows-sys 0.101 and in the graph under native-tls's tempfile alone,
gave `all` and `native` a third `windows-sys` line, which `default` does not hold. What is
left is four crates in the five rows of `docs/duplicate-versions.txt`, each waiting on a release
of another crate:

| crate | lines | graphs |
|---|---|---|
| base64 | 0.22, 0.23 | all, native |
| syn | 2, 3 | all, native, wasm32, default |
| windows-link | 0.2, 0.101 | all, native, default |
| windows-sys | 0.52, 0.61, 0.101 | all, native |
| windows-sys | 0.52, 0.61 | default |

**Semver.** `cargo-semver-checks` on every pull request that changes code,
one step for both lines, its rule chosen by the pull request's base
(`.github/scripts/semver_rule.sh`), so it judges the same before and after a
release commit puts a stable version on `beta`'s tree. Onto a stable base
(`main` outside a breaking line's window): against the newest stable tag
behind the base, a version of that tag's major.minor held to a patch, any
other move read from the version, so a breaking change cannot ride a patch.
Into `beta`, or onto a base whose version is a prerelease (the tool reads any
prerelease step as a major one and would judge nothing): against the commit
the pull request is tested on, as a minor change, so a removal fails unless
the pull request carries the `api-break` label, read live before the check
(#886, `tests/arch_ci_semver_holds_beta_886.rs`). The label excuses a break
only while the base's manifest carries a prerelease of the step's
`BREAKING_LINE` (0.9.0); at the release and after it the label excuses
nothing until that constant is changed in the workflow and its pin. The tool
runs twice, on the host target with every feature and on wasm32 with the
slice a Worker builds. What it has no lint for (a retyped parameter, field
or return) moves a line of `docs/public-surface.txt`, every item the sources
declare `pub` with its whole signature, written by
`.github/scripts/public_surface.py` and held to the sources by `checks`'
plan step and `tests/arch_public_surface_843.rs` (#843). Every target
of the package denies `unreachable_pub` (`Cargo.toml`'s `[lints.rust]`, #1336),
so a `pub` item is one a caller reaches, and the
count of the text's item lines is held to a budget that a commit adding or
removing an item moves by a fragment of its own under `docs/public-surface.d/`
(`tests/arch_public_surface_budget_1331.rs`,
[ARCH-RULES.md](ARCH-RULES.md) rule 12).
[DEPENDENTS.md](DEPENDENTS.md).

**The arch tests.** Five lexical guards over every file under `src/`:
network clients only in the four transport directories, the facilitator
file and the shared client builder (`src/outward_client.rs`), `unwrap`/`expect` ceilings per file, no text classification of a
transport error (the facilitators', the storage doors', the fallback's and the fee policy's homes scanned since #98), no `std::env`, no `SystemTime` or `thread::spawn` outside
`src/util/` or a native cfg; plus `cargo hack check --each-feature` and the eight
wasm32 slices. [ARCH-RULES.md](ARCH-RULES.md).

**The fixtures.** `tests/fixtures/` records what the crate writes and reads
on every public surface (wire, HTTP JSON, BEEF, merkle path, transaction);
replayed on every PR, recorded only by `BSV_FIXTURES_RECORD=1` in a behavior
PR's own commit, the census refusing a silent addition or loss.
[FIXTURES.md](FIXTURES.md).

**The oracles, on demand.** Mutants on six surfaces (script, BEEF, merkle path,
wallet wire, wallet substrates, identity) with a floor per file, and one hour of fuzzing
per target from its checked-in corpus, each failure filed as an issue naming its
target, its kind and each failing input's SHA-256 and length, never the input;
never on a PR, never on a schedule (decided on 2026-10-27):
the complete mutation run dispatched for a release that moves the minor version,
before any public step of it (decided on 2026-12-02), none for a patch and none weekly.
[NIGHTLY.md](NIGHTLY.md), [`fuzz/fuzz_targets/CLAUDE.md`](../fuzz/fuzz_targets/CLAUDE.md).

**The dependents.** Every admitted consumer built against the PR tree with a
`patch.crates-io` override proven to resolve, each failure naming its consumer;
the pin ledger and the re-pin train. [DEPENDENTS.md](DEPENDENTS.md).

## 5. Where the numbers come from

Measured at `4dc505f` (the tip of `beta` at 0.9.0, 2026-10-24) on macOS,
rustc 1.95.0. Re-measure before you write one down.

The suite, compiled then run:

```sh
export CARGO_TARGET_DIR="$HOME/bsv/targets/bsv-rs-suite"
cargo test --features "full,http,websocket" --no-run
cargo test --features "full,http,websocket" --no-fail-fast 2>&1 | grep "^test result" \
  | awk '{p+=$4; f+=$6; i+=$8} END {print "passed="p" failed="f" ignored="i}'
```

| What | Count |
|---|---:|
| Unit tests (`src/`) | 1,560 |
| Integration tests, across 78 files under `tests/` (one binary each) | 1,598 passed, 2 ignored |
| Doc tests | 265 passed, 129 ignored (the `rust,ignore` illustrations) |
| Sum | 3,423 passed, 0 failed, 131 ignored |

The conformance files skipped their external corpus in this run (no
`BSV_CONFORMANCE_DIR`, no `../ts-stack` beside the worktree); their pinned
constants (5,122 evaluation vectors since #1080) hold whenever the corpus is present, and
CI's `checks` job checks it out for its vectors step. The 7 `memory_profiling` tests sit behind
`dhat-profiling` and run alone, outside the sum.

The source, the vectors, the surfaces:

```sh
find src -name '*.rs' | xargs wc -l | tail -1                   # 102,200
for f in tests/vectors/*.json; do python3 -c "import json; d=json.load(open('$f')); \
  print('$f', len(d) if isinstance(d, list) else {k: len(v) for k, v in d.items() if isinstance(v, list)})"; done
ls tests/vectors/wallet_wire | wc -l                            # 54
ls tests/vectors/beef_of_any_size | wc -l                       # 49
find tests/fixtures -name '*.json' | wc -l                      # 65
ls fuzz/fuzz_targets/*.rs | wc -l                               # 19 (20 before #855, 21 from it, 22 from #1077, 26 from #1075)
ls examples | wc -l                                             # 6 (7 from #855)
find src -name CLAUDE.md | wc -l                                # 27 (28 from #161)
```

| Vector file | Entries |
|---|---:|
| `script_valid.json` | 598 |
| `script_invalid.json` | 432 |
| `spend_valid.json` | 458 |
| `sighash.json` | 500 |
| `brc42_private.json`, `brc42_public.json` | 5 and 5 |
| `symmetric_key.json` | 5 |
| `drbg.json` | 15 |
| `auth_certificate.json` | 4 |
| `overlay_admin_token.json` | 4 |
| `overlay_admin_token_ts_parity.json` | 5 cases |
| `arc_tx_status_verdicts.json` | 20 cases |
| `overlay_types.json` | 16 entries in its four list-valued categories |
| `wallet_wire/` | 54 files (go-sdk's) |
| `beef_of_any_size/` | 49 files (the Lean's rows) |
| `wycheproof/` | 2 files (HKDF-SHA256, HKDF-SHA512) |

Lines under `src/`: 102,200. Fixture files under `tests/fixtures/`: 65.
Fuzz targets: 19 (20 before #855, 21 from it, `fuzz_verify_input`; 22 from #1077, 26 from #1075, `fuzz_registry_record`; 27 from #1070, `fuzz_lookup_answer` the last). README examples: 6 (7 from #855, `verify_input`). Module `CLAUDE.md` files under `src/`:
27 at that commit, 28 with `src/block/CLAUDE.md` (#161).

### The root guide's last measurements

Moved from the root `CLAUDE.md`'s section "Where the numbers come from", which the root guide no longer carries since #1330. The measurements as that guide held them, each at the commit and the date it names:

`cargo test --features "full,http,websocket" --no-fail-fast 2>&1 | grep "^test result:"` summed (the colon matters: eight test names in `result_frame_tests` start with "test result"): measured 2026-10-26 at `f64388e`: 3,821 passed / 0 failed / 135 ignored (1,587 unit, 1,961 integration across the 119 files, 273 doc tests; the ignored are 129 `rust,ignore` doc illustrations and 6 integration tests run by hand: four vector recorders and two release-only timings; the 5 `memory_profiling` tests sit behind `dhat-profiling`, run alone, and are outside the count). The two conformance files count the same with or without the ts-stack corpus: they skip loudly without it, and with it the evaluation gate's pins must hold (CI's `vectors` job, required on both lines, runs them on every push and pull request against the corpus at the pin `ts-stack@57c5f130` since #1080 (`edf6e03` until then), the `ref` of its checkout step, asserting `META.json` before the tests; Calhooon/bsv-rs#31). `find src -name '*.rs' | xargs wc -l` for the line count (97,192 on 2026-10-26 at `f64388e`). The vector counts are the JSON arrays' lengths under `tests/vectors/`; the corpus total is the pinned constant in `tests/conformance_scripts.rs`. The #453 run with `BSV_CONFORMANCE_DIR=~/bsv/ts-stack/conformance` keeps that total at 5,116: 4,120 run, 4,109 passed, 959 unsupported, 37 skipped and 11 known failures, with zero unexplained failures or panics; since #816 (the default mode's push-only rule at version 1 or below alone) 4,121 run, 4,110 passed, 958 unsupported, `node.tx-valid.shared.0168` leaving the SIGPUSHONLY class for a pass (measured 2026-11-09). Its 1,244 formerly excluded original-digest vectors all pass (the old census was 2,876 run, 2,865 passed and 2,203 unsupported); all 2,000 sighash vectors now compare both recorded hashes. Since #1080 CI reads the corpus at `ts-stack@57c5f130` (its six splice-operand vectors added): 5,122 total, 4,117 run, 4,116 passed, 968 unsupported, 37 skipped, 1 known failure (measured 2026-12-08; the ten CHECKMULTISIG node fixtures under DERSIG without STRICTENC count unsupported as the strict-encoding gap, the public-key encoding being STRICTENC-gated and always enforced in the default mode as the reference's default enforces it, so only `script-021` remains a known failure). Re-measure before you write a number down.

### The tests' guide's last count

Moved from `tests/CLAUDE.md`. The count as that guide held it, at the commit and the date it names:

**Total: 1,332 integration tests across 47 test files (`cargo test --features "full,http,websocket"` at `1eff2d0`, 2026-10-05: 3,014 passed with the 1,513 unit and 169 doc tests; the 5 `memory_profiling` tests run behind `dhat-profiling`, alone, outside the count) + 2,049 JSON test vectors across the twelve files of that guide's vector table then (README's 2,031 counts the JSON arrays' lengths: `overlay_types.json` is an object of six categories) + 54 wallet-wire message files + Rust constant vectors**
