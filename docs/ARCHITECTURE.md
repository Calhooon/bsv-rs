# Architecture: the primitives, the transaction model, the wallet interface and the substrates, in one picture

The crate's shape for whoever changes it ([#88](https://github.com/Calhooon/bsv-rs/issues/88)).
[CLAUDE.md](../CLAUDE.md) carries the rules, [README.md](../README.md) the guide; this page is the map
of the modules. Every invariant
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
  <d> a transport directory at the edge: the only homes of a network client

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
`wasm32-unknown-unknown` are drawn from those eight. Every module, the four above `overlay`
and `auth` and the two side modules included, is type-checked on wasm32 by
the `msrv` step of `ci.yml`'s `checks` on every pull request (`cargo check --lib --target
wasm32-unknown-unknown --no-default-features --features "full,wasm"` on the compiler
`Cargo.toml`'s `rust-version` names), and by `msrv.yml`, dispatched weekly on `main` and before
every tag, on that compiler as a dependency of a new crate with a fresh lock; only the eight
marked are built and linked as a consumer's slice. Every network client
lives in one of the four transport directories or the overlay facilitator
file, and nowhere else. Every path from one module into another keeps the
picture's order.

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

Each row: the module, its feature, what its public surface promises,
and the reference it conforms to at the pins above.
Paths under "reference" are `src/` of `ts-sdk@9e3ede6` unless marked
`ts-stack` or `go-sdk`.

| Module | Feature | The promise | Reference at the pin |
|---|---|---|---|
| `primitives` | `primitives` | Hashes, secp256k1 and P-256, AES-256-GCM, `BigNumber`, HMAC-DRBG, the encodings, the sighash digests and `SighashCache`; byte-for-byte the reference's on the shared vectors | `primitives/` (`Hash.ts`, `ECDSA.ts`, `PrivateKey.ts`, `AESGCM.ts`, `DRBG.ts`, `BigNumber.ts`); go-sdk `primitives/` |
| `script` | `script` | `Script` and its chunks, the templates, and `Spend`: the reference's default mode without a word, the node's block or standard word with one; a budget is its own error class | `script/Spend.ts`, `Script.ts`, `templates/`; go-sdk `script/`; the node at the pin `docs/CONTRACTS.md` names for the flag words |
| `block` | `block` | `BlockHeader`, `CompactTarget`, proof of work, `ChainWork`, merkle roots, `next_work_required`, `check_header_in_context`, `block_subsidy` and, with `transaction`, `check_block`, `check_block_in_context` and `check_coinbase_value` as the node computes them | go-sdk `block/`; the node's difficulty rule (`tests/chain_difficulty.rs` names its tables); `@bsv/sdk` has no block module |
| `transaction` | `transaction` | `Transaction` and its parts, signing through the templates, fee models, BEEF (whole and streaming), `MerklePath`, `verify` by txid, the broadcaster and chain tracker traits with the typed transport fault | `transaction/` (`Transaction.ts`, `Beef.ts`, `MerklePath.ts`, `broadcasters/`, `chaintrackers/`, `fee-models/`); ts-stack `packages/sdk` for BEEF 3.x; go-sdk `transaction/`, `spv/` |
| `wallet` | `wallet` | BRC-42/43 derivation (`KeyDeriver`, cached), `ProtoWallet`, the 28-method `WalletInterface`, the BRC-100 binary wire (`wire/`) and the two HTTP substrates (`substrates/`): the frame and the body as BRC-100 reads them at the pin | `wallet/` (`KeyDeriver.ts`, `ProtoWallet.ts`, `WalletClient.ts`, `substrates/`); go-sdk `wallet/` (its `substrates/testdata/` are the 54 wire vectors) |
| `messages` | `messages` | BRC-77 signed and BRC-78 encrypted messages over BRC-42 keys | `messages/` (`SignedMessage.ts`, `EncryptedMessage.ts`); go-sdk `message/` |
| `compat` | `compat` | BIP-32, BIP-39 (nine wordlists), BSM, ECIES, base58: the legacy formats, as the reference writes them | `compat/` (`HD.ts`, `Mnemonic.ts`, `BSM.ts`, `ECIES.ts`); go-sdk `compat/` |
| `totp` | `totp` | RFC 6238 codes, constant-time validation; six digits by default where the reference defaults to two (a stated divergence) | `totp/totp.ts`; go-sdk has none |
| `auth` | `auth` (`socketio`, `websocket`) | BRC-103 mutual authentication (`Peer`, sessions, 48-byte nonces), BRC-52/53 certificates, the transports (BRC-104 HTTP, Socket.IO, WebSocket) | `auth/` (`Peer.ts`, `SessionManager.ts`, `certificates/`, `transports/`, `utils/`); ts-stack `packages/sdk/src/auth/`, `packages/messaging/authsocket`; go-sdk `auth/` |
| `overlay` | `overlay` | SHIP broadcast and SLAP lookup (`TopicBroadcaster`, `LookupResolver`), the facilitators, admin tokens, the historian, host reputation and request coalescing (the last two this crate's additions, documented) | `overlay-tools/` (`LookupResolver.ts`, `SHIPBroadcaster.ts`, `HostReputationTracker.ts`, `Historian.ts`, `OverlayAdminTokenTemplate.ts`); ts-stack `packages/overlays`; go-sdk `overlay/` |
| `storage` | `storage` | UHRP URLs, the uploader and downloader over the overlay's `ls_uhrp` | `storage/`; go-sdk `storage/` |
| `registry` | `registry` | Basket, protocol and certificate definitions as PushDrop tokens, found through SLAP and published through SHIP | `registry/`; go-sdk `registry/` |
| `kvstore` | `kvstore` | `LocalKVStore` (wallet baskets, encrypted by default) and `GlobalKVStore` (overlay tokens); additive `with_accept_delayed_broadcast(bool)` on both, `with_no_send(bool)` on global, defaults false; `KVStoreConfig` literals unchanged (#341/#342) | `kvstore/`; go-sdk `kvstore/` |
| `identity` | `identity` | Identity resolution by key or attribute, contacts, revelation and its revocation (signing the dispatched digest) | `identity/`; go-sdk `identity/` |

Across every module: one `Error` enum ([`src/error.rs`](../src/error.rs),
`Clone + PartialEq + Eq`, `#[non_exhaustive]`, so tests assert on it and a
variant is additive; a module's new errors arrive as a typed enum carried by
one variant); `TransportFault` and `WalletRefusalClass` (#137) re-exported at the crate root; the
`http` feature for reqwest (ARC, WhatsOnChain, the headers service, the HTTP
substrates, the overlay hosts), `websocket` opt-in and outside `full`, `wasm`
for the JS RNG and timers; the 54 fuzz targets of `fuzz/Cargo.toml` (their rules at its head).

## 3. The invariants

One line each: the rule; where it lives; the test that fails when it breaks
(`tests/<file>.rs` unless a `src/` path is given); the BRC or charter line.
The charter (`docs/charters/`) and Lean (`lean/`) lines are the sibling's,
cited at `bsv-stack-lean@14dfdd9`.
A rule whose test is missing says so: that is a finding, never an invention.

- **A parser refuses before it allocates.** Every reader bounds a pre-allocation by the bytes remaining (`primitives::bounded_capacity`, [`src/primitives/encoding/reader.rs`](../src/primitives/encoding/reader.rs); the ten files that call it, counted on 2026-11-17), indexes with `get`, and answers `Err` on a bad count; `a_claimed_count_is_refused_for_the_bytes_and_reserves_nothing` (`beef_limits`), `a_claimed_count_is_read_and_the_refusal_is_for_the_bytes` (`beef_stream`); the certificate and BRC-104 payload readers refuse a length the check would wrap on (#108): `a_certificate_length_that_wraps_the_bounds_check_is_refused`, `a_certificate_field_length_of_usize_max_minus_k_is_refused`, `an_http_request_length_that_wraps_a_32_bit_bounds_check_is_refused` (`auth_reader_bounds`); BRC-62 `transactions/0062.md:172` (Validation Process) and BRC-52 `peer-to-peer/0052.md:79` (Certificate Binary Format) cite the formats being read, not the bound, which is the crate's own (CLAUDE.md rule 5); the BEEF charter section 3 (`docs/charters/beef-of-any-size.md:26`), `BeefOfAnySize.lean` `takeExact?` (`:266`).
- **A varint above its field's bound is refused, never cast.** `WireReader::read_var_int_u32` and `read_optional_var_int_u32` ([`src/wallet/wire/mod.rs`](../src/wallet/wire/mod.rs), #120 and #122) name the field in the refusal; no `as u32` of a varint remains under `src/wallet/wire/` or `src/auth/`; `an_outpoint_index_above_u32_max_is_refused_not_truncated`, `a_sign_action_spend_index_above_u32_max_is_refused_not_truncated` (`wire_method_roundtrip_tests`), `a_sign_action_spend_sequence_number_above_u32_max_is_refused_not_truncated`, `a_header_height_above_u32_max_is_refused_not_truncated`, `a_list_outputs_total_above_u32_max_is_refused_not_truncated` (`wire_u32_field_bounds_tests`); a non-canonical varint is refused at every reader: `node_noncanonical_encodings_are_refused`, `streaming_noncanonical_refusal_survives_every_chunk_boundary` (`canonical_varint`); BRC-100 `wallet/0100.md:1629` (VarInt Encoding), BRC-52 `peer-to-peer/0052.md:79` (row 6, the outpoint's VarInt index).
- **The wallet interface is BRC-100 at the pin.** The 28 methods of [`src/wallet/interface.rs`](../src/wallet/interface.rs); the frame (call code, originator, parameters; the status byte and the result) in [`src/wallet/wire/`](../src/wallet/wire/); the JSON bodies in [`src/wallet/substrates/http_json.rs`](../src/wallet/substrates/http_json.rs); `fixtures_replay` (`fixtures_replay`: #76's recordings of every call's request and result bytes, two wire and two HTTP cases per call, the census refusing a file added or removed without replay, the twelve disagreements kept visible in [FIXTURES.md](FIXTURES.md)), `test_create_hmac_result_cross_sdk` and its 41 siblings on go-sdk's 54 message files (`wallet_wire_cross_sdk_tests`), the 90 round trips (loopback and reader/writer) of `wire_method_roundtrip_tests`; BRC-100 `wallet/0100.md:364` (The Wallet Interface), `:1533` (ABI Specification), `:1541` (Message Structure), `:1603` (Error Handling); the wallet charter section 1 (`docs/charters/wallet.md:11`), `Wallet.lean` `Action`, `Coin` (`:94`, `:75`).
- **A substrate never decides, it carries.** Busy is the body's word (`STORE_BUSY`, the toolbox's `ERR_SERVER_BUSY`), never the status's; a fault is typed by [`src/transaction/broadcasters/transport_fault.rs`](../src/transaction/broadcasters/transport_fault.rs), the one classifier the four transport directories, the overlay facilitators, the storage doors, AuthFetch's fallback and the live fee policy call (its status half, `fault_class.rs`, read by the WebSocket transport's upgrade too, #98), and never retried (one request per answer: the stub's `expect(1)` in the broadcasters' `answered`, `tests/transport_fault_broadcasters.rs:106`, and the wallet substrate's `create_action_against`, `tests/wallet_http_json_busy_tests.rs:40`); `store_busy_on_a_503_is_wallet_busy_where_the_substrate_reads_one`, `a_503_without_a_busy_code_is_a_wallet_transport_fault` (`transport_fault_wallet`), `the_producers_store_busy_body_is_wallet_busy_with_the_delay`, `a_503_with_a_numeric_code_keeps_the_coded_wallet_error` (`wallet_http_json_busy_tests`); BRC-100 `wallet/0100.md:289` (Error Handling and Validation); the wallet charter sections 2 and 4 (`docs/charters/wallet.md:30`, `:65`: the evidence rule, the re-ask policy).
- **A transport failure before any byte left is `NEVER_SENT`, after the body was written `MAY_HAVE_BEEN_RECEIVED`, a 429 `RATE_LIMITED` with its wait.** The status read before the body; `TransportFault` at the crate root (#87); `a_refused_connection_is_never_sent`, `a_timeout_after_the_body_was_written_may_have_been_received`, `a_429_with_retry_after_and_a_text_body_is_rate_limited_with_its_wait`, `a_500_is_the_services_answer_not_a_fault` (`transport_fault_broadcasters`), `a_refused_connection_is_never_sent_on_both_paths` (`transport_fault_auth`), `a_429_without_a_busy_code_is_rate_limited_with_its_wait` (`transport_fault_wallet`); the broadcaster charter section 1 (`docs/charters/broadcaster.md:11`, B1: a broadcaster's word is a hint), the matrix rows 26 and 30 (the row of [DIVERGENCES.md](DIVERGENCES.md)); `Sdk.lean` `neverSent_unwritten` (`:237`), `timeout_after_write` (`:233`), `rateLimited_carries_wait` (`:263`).
- **A chain tracker's provider error is never a verdict.** `ChainTrackerError::TransportFault` carried to `Error::TransportFault` by `Transaction::verify`, never `Ok(false)`; a 500 stays `InvalidResponse`; `a_trackers_transport_fault_reaches_the_crate_error_typed`, `a_500_stays_the_providers_answer`, `a_refused_connection_is_a_transport_fault_never_sent` (`transport_fault_trackers`); the tracker charter section 2 (`docs/charters/tracker.md:29`: only headers and proofs are evidence); BRC-62 `transactions/0062.md:172` step 3 (the header service answers the roots).
- **BEEF: one reader.** `Beef::from_binary` is the streaming reader's decoder in a collect mode (`BeefDecoder::collecting`, [`src/transaction/beef/collect.rs`](../src/transaction/beef/collect.rs)), and `Beef::verify_structure` judges the entries in the order held by the stream's own rules ([`src/transaction/beef/in_memory.rs`](../src/transaction/beef/in_memory.rs)): both entry points accept the same BEEFs and refuse the rest with the same kind and, where the parse names one, the same offset, a transaction written ahead of its parent accepted by both when the parent is in the BEEF (#240: the whole path sorts before judging, as the reference does; the stream holds the child by its index entry until the parent is in, under no bound), `InputNamesNoElement` at the end for an input that names nothing; `the_whole_path_and_the_stream_agree_on_every_beef_the_tree_holds` (`beef_two_readers_agree`), `fuzz_beef_parser`'s assertion (bsv-rs#86), `a_chain_written_newest_first_is_valid_on_the_three_readers` and `the_three_readers_give_the_references_verdict_on_every_witness` (`beef_order_held`, #240); the BEEF charter's "one reader with one bound".
- **BEEF: one reader's rule for the atomic graph.** `beef_stream::atomic_unreached` serves both readers (0.8.1, decided on 2026-10-22): the subject raw in the BEEF, every other entry reached from it through the inputs of every raw entry, position not judged; `an_atomic_beef_is_accepted_by_both_readers_in_every_order_its_dependencies_allow`, `an_unrelated_entry_is_refused_by_both_readers_in_every_order`, `a_subject_the_beef_does_not_carry_raw_is_missing_in_every_order` (`beef_atomic_graph`); BRC-95 `transactions/0095.md:39` (Transaction Inclusion Rules), `:65` (Error Conditions), BRC-62 `:72` (Ordering); `BeefOfAnySize.lean` `walk` (`:944`), `finish` (`:964`).
- **One reader and one writer for each wire format.** The transaction, the Extended Format, the BEEF, the merkle path, the script and the certificate each name one canonical reader and one canonical writer, and every convenience door of the format found by signature in `docs/public-surface.txt` (hex, a reader, a text form) reaches them through a chain of calls read from the source; a second reader or writer is a row with its reason (`tests/arch_wire_one_reader_writer_1331.rs`).
- **BEEF: cycles terminate.** The linker memoizes a stub before it descends ([`src/transaction/beef/link.rs`](../src/transaction/beef/link.rs), `keep_stub`'s documentation), so a source graph with a cycle stops instead of walking forever and a diamond links in linear time; `a_deep_diamond_chain_links_and_verifies_in_linear_time` (`src/transaction/beef/reattach_tests.rs`), `a_24_deep_diamond_parses_and_links_in_linear_work_on_a_small_stack` (`beef_deep_chain`); a ring itself (#160): on the wire a ring of raw entries can be written only by its input fields (an entry's txid is its bytes' hash), and every reader refuses it `InputNamesNoElement` in bounded time, `a_ring_written_by_its_txid_fields_is_refused_by_every_reader_in_bounded_time`, `a_pair_with_one_real_link_and_one_named_link_is_refused_in_both_orders`, `the_atomic_form_of_a_ring_is_refused_by_the_readers_and_from_atomic_beef_stops`, `the_v2_form_of_a_ring_is_refused_as_the_v1_form_is`; in memory a ring cannot close either: an entry edited in place (`Beef::edit_tx`) is renamed by its new hash, so pointing an input at a descendant leaves a chain (#171), and an entry's input list is read through an accessor and written by the crate alone from its bytes (#843b: the public `input_txids`, which a hand write could close into a ring, is gone with `BeefTx::tx_mut`), `a_ring_closed_through_an_edit_renames_the_entry_and_is_a_chain`, `the_input_list_of_an_entry_is_its_transactions_after_every_door_843b` (`beef_cycle`); `BeefOfAnySize.lean` `walk` (`:944`), `budget` (`:956`). BRC-62 `transactions/0062.md:172` step 2.4.1 (a parent is read before its child, so a valid BEEF has no cycle).
- **BEEF: a byte after the frame is refused.** `Beef::from_binary` (the decoder's `Step::Done`, [`src/transaction/beef/collect.rs`](../src/transaction/beef/collect.rs)) where TS's `fromBinary` is a prefix parser ([DIVERGENCES.md](DIVERGENCES.md), 0.4.2); `the_whole_path_refuses_a_byte_after_the_frame` (`beef_stream`); BRC-62 `transactions/0062.md:52` (Specification); `BeefOfAnySize.lean` `run` (`:982`).
- **BEEF: the merkle path's lone leaf is refused off offset 0.** A one-level path with one hashed leaf is a one-transaction block; any other offset is `MissingSibling` at parse and at `compute_root`; `lone_at_one_parsers_refuse_missing_sibling`, `lone_compute_root_refuses_every_nonzero_offset_class`, `beef_and_merkle_path_agree_on_both_owned_bodies` (`merkle_path_lone_leaf`); BRC-74 `transactions/0074.md:43` (Binary Encoding), `:263` (Calculating the Merkle Root); `BeefOfAnySize.lean` `Bump.lone?` (`:552`), `Bump.root` (`:563`).
- **The interpreter: a budget is an error of its own class, never a hidden allocation.** `ScriptResourceLimit` (memory, work), the refusal before the allocation it would need ([`src/script/spend/limits.rs`](../src/script/spend/limits.rs), the declines; the bounds before the allocation in `spend/splice.rs` and `spend/stack.rs`); `the_stack_budget_trips_as_a_resource_limit_not_a_script_verdict`, `num2bin_refuses_an_oversized_element_before_allocating_it`, `a_script_verdict_is_never_a_resource_limit` (`resource_limits`), `r404_h1_one_input_declines_inside_its_script` (`script_work_budget`), `the_32000001_byte_read_is_the_default_modes_resource_limit` (`script_stack_memory_witness`, under a caller's 32,000,000 bytes), `a_decline_leaves_verify_as_its_own_class` (`transaction_verify_decline_38`: `Transaction::verify`'s `Error::ScriptEvaluationDeclined`, #38); `verify`'s budget the caller's, 32,000,000 bytes by default in every mode, one budget over both stacks, a step and the chunk headers (`both_stacks_and_a_step_are_under_one_budget_752g`) and `Some(usize::MAX)` none (`a_caller_who_sets_no_budget_is_bounded_before_a_step_allocates_752g`, `script_default_memory_budget_752g`), an allocation the allocator refuses a decline (`a_default_mode_stack_past_32_000_000_bytes_is_valid_uncapped`, `script_default_mode_uncapped_331`; `an_allocation_the_allocator_refuses_is_a_decline_not_an_abort`, the `spend` unit tests; #331); the node's `-maxstackmemoryusageconsensus` (the contracts in short, `docs/CONTRACTS.md`), a verdict only when given (`Spend::set_stack_memory_consensus`, `a_growth_above_the_consensus_figure_is_a_verdict_on_the_block_path`, `script_stack_memory_consensus_38`); the BEEF charter section 3 (`docs/charters/beef-of-any-size.md:26`, a decline is never a verdict).
- **Consensus and policy are different words.** `ScriptFlags::block(era)` and `ScriptFlags::standard(era)` ([`src/script/flags.rs`](../src/script/flags.rs), every rule at the node's site under its version gate); a rule that is policy is never enforced under the block word; `the_standard_word_refuses_what_the_block_word_accepts_only_by_a_standard_only_rule`, `flags_policy_as_consensus_a_version_1_spend_leaving_two_stack_elements_is_valid_under_the_block_word`, `the_default_mode_changes_exactly_one_recorded_verdict_the_nulldummy_version_gate` (`script_flags_witnesses`); the node at the pin `docs/CONTRACTS.md` names; the sibling's harness is the oracle (`bsv-script-lean/harness/README.md`).
- **The sighash the node dispatches.** `SigningContext::compute_sighash` signs `compute_sighash_dispatched_for_signing`'s digest ([`src/primitives/bsv/sighash/dispatch.rs`](../src/primitives/bsv/sighash/dispatch.rs)): BIP143 for FORKID without CHRONICLE, the original digest otherwise, the SINGLE sentinel `one` kept; `the_default_signing_digest_is_the_dispatchers_for_every_hash_type`, `a_single_beyond_the_outputs_under_the_original_digest_signs_the_constant_one`, `test_sighash_vectors` (`sighash_tests`), `every_row_of_the_class_agrees_with_the_reference_under_the_block_word` (`script_sighash_dispatch_witness`); the node's `SignatureHash` (the contracts in short, `docs/CONTRACTS.md`, 0.7.0).
- **RFC 6979's digest-at-or-above-n pin.** k256 0.14 signs a digest at or above the order with the bytes `@bsv/sdk` and go-sdk produce ([`src/primitives/ec/private_key.rs`](../src/primitives/ec/private_key.rs), #125); `rfc6979_digest_ge_n_der_is_pinned` (`ec_tests`), so a dependency move that changes it is noticed.
- **HMAC issuance uses the minimal-length child-key ECDH X coordinate (amended BRC-56); the 32-byte-key tag is a named, counted legacy acceptance on a miss (#379).** `ProtoWallet::create_hmac`, `verify_hmac_encoding` and `legacy_hmac_acceptances` ([`src/wallet/hmac_tag.rs`](../src/wallet/hmac_tag.rs)); `HmacVerifyPolicy::MinimalLengthOnly` refuses it as `HmacLegacyKey`. BRCs PR 362 at `d4ce8119f`, ts-stack PR 1423 at `9a2787b8c`; the compatibility default is ours, decision 19.5 (a). `wallet_brc56_hmac_tests` pins the six shared vectors and both policies; `wallet_hmac_issuance_379` pins the names and issuance; `auth_hmac_issuance_379` pins the reference's verification of a Rust-issued certificate/HMAC and decryption of its two keyrings. AES-GCM keys retain 32 bytes.
- **A public async door's future is `Send` on every target.** The eight public async traits are plain `#[async_trait]` over `Send` supertraits, with no `cfg` in a public signature (#843, the decision of 2026-11-17 recorded on #843), and so is the future of every `pub async fn`; the witnesses of [`src/send_rule/`](../src/send_rule.rs) are compiled with the library on native and on wasm32 (the `wasm32 (combined)` step), each failing to compile when its door's future stops being `Send`; `every_pub_async_trait_has_a_send_rule_witness` (`src/send_rule.rs`), `a_lookup_future_runs_on_another_thread_843`, `a_broadcast_future_is_spawned_as_a_verify_future_is_843` (`send_rule_843`); the reference returns a promise at each door (`Broadcaster.ts:148-151`, `LookupResolver.ts:692-707`, `SHIPBroadcaster.ts:88-90` at `ts-stack@edf6e03`), so no BRC line.
- **Tests are hermetic.** No test depends on the network being present or absent (CLAUDE.md rule 4): every HTTP answer is `wiremock`'s, every overlay failure an injected resolver's; `test_global_get_by_tags_overlay_error` (`kvstore_global_tests`, `hermetic_store`: a resolver with no host), the environment's functions among `clippy.toml`'s disallowed methods, `network_clients_stay_in_their_homes` (`arch_network_sites`); `docs/charters/messaging-auth.md:37` (The rules).
- **Every public behavior is pinned by a test.** CLAUDE.md rule 2 (a fix lands with a test that was RED before it); `fixtures_replay` (`fixtures_replay`: a wire byte, a body byte or a JSON value that moves fails with the file, case and path), `every_readme_snippet_is_an_example_file_and_every_example_is_in_the_readme` (`readme_examples`); [FIXTURES.md](FIXTURES.md).
- **The whole suite runs in CI; a file CI does not run is refused.** The `test-integration` job runs `cargo nextest run --features "full,http,websocket" --no-fail-fast` in four shards, each on its share of the integration targets `cargo metadata` lists (`affected_tests.py shard`, which refuses shares that are not the whole list, each name once; `cargo test` until speed round 1, `docs/lanes/ci-speed-1.md`; `--tests` until speed loop three, which ran the lib's unit tests a second time, `docs/lanes/ci-speed-3.md`), so cargo's own enumeration names every `tests/*.rs` (an enumerated list had drifted to 34 of 73 files, #146); `memory_profiling` runs alone behind `dhat-profiling`, `wire_tracing_sink` in its own step behind `tracing` (outside `full`, #212). The guard is the step itself ([`.github/workflows/ci.yml`](../.github/workflows/ci.yml)); no test under `tests/` restates it.
- **The corpus totals and the mutation floors are recorded.** `conformance_scripts_evaluation` (`conformance_scripts`: the corpus total pinned, every mismatch in an enumerated class with its count), and `docs/ratchets/tree.json`'s floors, read by the mutation run ([NIGHTLY.md](NIGHTLY.md)); CLAUDE.md rule 3.
- **The dependents build against every group of `main`'s merge queue, every dispatch and every tag.** The `dependents-plan`, `dependent-check` and `dependents` jobs ([`.github/workflows/ci.yml`](../.github/workflows/ci.yml)) build every admitted consumer of [dependents.lock](dependents.lock) against the tree that merges, and `semver` refuses a breaking change against the last tag on every pull request; `test_alias_resolves_to_the_pr_tree`, `test_unused_patch_cannot_report_success` ([`.github/scripts/test_dependents.py`](../.github/scripts/test_dependents.py), Python); [DEPENDENTS.md](DEPENDENTS.md).

The exit test's gaps are closed: BRC-56's refusal by name is pinned by
`tests/wallet_brc56_hmac_tests.rs` (#148), a BEEF whose source links form a
cycle by `tests/beef_cycle.rs` (#160); every invariant above names its test.

## 4. The line and the gates

**The line.** `main` is the one line. Every change reaches it through a pull request, the
required checks green, landed by the merge queue, one concern each. A tag
`vX.Y.Z` is a release of record; it runs `release.yml`, which runs CI and the release checks
again and publishes through crates.io trusted publishing, nothing from a laptop
([RELEASING.md](../RELEASING.md), [NORTH-STAR.md](NORTH-STAR.md)).

**What each event runs** is the comment at the head of
[`.github/workflows/ci.yml`](../.github/workflows/ci.yml), and `tools/gates/run --list` names
each gate a contributor's machine can run.

**The node oracle's judge.** `sibling-run.yml` (no secret) uploads the raw output of a pull
request or of a merge group, and `sibling-judge.yml`, on `main`, judges it with `main`'s files
and posts the check `sibling-judge` ([`tests/sibling/CLAUDE.md`](../tests/sibling/CLAUDE.md)).

**Deny.** `cargo deny check bans licenses sources`: licenses are allowlisted, sources are
crates.io only, a duplicate version warns (`deny.toml`; #104 tracks them). Advisories are read
once a day by `advisories.yml` and on a tag before the publish; the ignore list stays empty.

**Semver.** `cargo-semver-checks` on every pull request that changes code, against the newest
stable tag behind the base, so a breaking change cannot ride a patch. What it has no lint for
(a retyped parameter, field or return) moves a line of `docs/public-surface.txt`
(`.github/scripts/public_surface.py --check`, a line of `checks`' plan step that
`tests/arch_ci_runs_every_test.rs` holds there).
[DEPENDENTS.md](DEPENDENTS.md).

**The structure tests.** `tests/arch_*.rs` read the sources: the network clients' homes, the doors that
take text, the parse budget's decline, the clock, owned fields, secret `Debug`, reader doors, bounded
requests and the wasm32 slices, each with its rule in its own header: 41 files, seven of them the
workflow's own (`arch_ci_*`). What Clippy can name is a lint and no structure test: indexing,
`unwrap`, `expect` and the panic macros, the environment, a text cut by `split_at`
(`src/lib.rs`, `Cargo.toml`, `clippy.toml`; #1890).

**The fixtures.** `tests/fixtures/` records what the crate writes and reads
on every public surface (wire, HTTP JSON, BEEF, merkle path, transaction);
replayed on every pull request, recorded only by `BSV_FIXTURES_RECORD=1` in a behavior
change's own commit, the census refusing a silent addition or loss.
[FIXTURES.md](FIXTURES.md).

**The oracles, on demand.** Mutants on six surfaces (script, BEEF, merkle path,
wallet wire, wallet substrates, identity) with a floor per file (`docs/ratchets/tree.json`),
and the fuzz targets from their checked-in corpora, each failure filed as an issue naming its
target, its kind and each failing input's SHA-256 and length, never the input; never on a pull
request. [NIGHTLY.md](NIGHTLY.md).

**The dependents.** Every admitted consumer built against the merge group's tree with a
`patch.crates-io` override proven to resolve, each failure naming its consumer.
[DEPENDENTS.md](DEPENDENTS.md).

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
Fuzz targets: 19 (20 before #855, 21 from it, `fuzz_verify_input`; 22 from #1077, 26 from #1075, `fuzz_registry_record`; 27 from #1070, `fuzz_lookup_answer` the last). README examples: 6 (7 from #855, `verify_input`).

### The root guide's last measurements

Moved from the root `CLAUDE.md`'s section "Where the numbers come from", which the root guide no longer carries since #1330. The measurements as that guide held them, each at the commit and the date it names:

`cargo test --features "full,http,websocket" --no-fail-fast 2>&1 | grep "^test result:"` summed (the colon matters: eight test names in `result_frame_tests` start with "test result"): measured 2026-10-26 at `f64388e`: 3,821 passed / 0 failed / 135 ignored (1,587 unit, 1,961 integration across the 119 files, 273 doc tests; the ignored are 129 `rust,ignore` doc illustrations and 6 integration tests run by hand: four vector recorders and two release-only timings; the 5 `memory_profiling` tests sit behind `dhat-profiling`, run alone, and are outside the count). The two conformance files count the same with or without the ts-stack corpus: they skip loudly without it, and with it the evaluation gate's pins must hold (CI's `vectors` job, required on both lines, runs them on every push and pull request against the corpus at the pin `ts-stack@57c5f130` since #1080 (`edf6e03` until then), the `ref` of its checkout step, asserting `META.json` before the tests; Calhooon/bsv-rs#31). `find src -name '*.rs' | xargs wc -l` for the line count (97,192 on 2026-10-26 at `f64388e`). The vector counts are the JSON arrays' lengths under `tests/vectors/`; the corpus total is the pinned constant in `tests/conformance_scripts.rs`. The #453 run with `BSV_CONFORMANCE_DIR=~/bsv/ts-stack/conformance` keeps that total at 5,116: 4,120 run, 4,109 passed, 959 unsupported, 37 skipped and 11 known failures, with zero unexplained failures or panics; since #816 (the default mode's push-only rule at version 1 or below alone) 4,121 run, 4,110 passed, 958 unsupported, `node.tx-valid.shared.0168` leaving the SIGPUSHONLY class for a pass (measured 2026-11-09). Its 1,244 formerly excluded original-digest vectors all pass (the old census was 2,876 run, 2,865 passed and 2,203 unsupported); all 2,000 sighash vectors now compare both recorded hashes. Since #1080 CI reads the corpus at `ts-stack@57c5f130` (its six splice-operand vectors added): 5,122 total, 4,117 run, 4,116 passed, 968 unsupported, 37 skipped, 1 known failure (measured 2026-12-08; the ten CHECKMULTISIG node fixtures under DERSIG without STRICTENC count unsupported as the strict-encoding gap, the public-key encoding being STRICTENC-gated and always enforced in the default mode as the reference's default enforces it, so only `script-021` remains a known failure). Re-measure before you write a number down.

### The tests' guide's last count

The count as the tests' guide, since removed, held it, at the commit and the date it names:

**Total: 1,332 integration tests across 47 test files (`cargo test --features "full,http,websocket"` at `1eff2d0`, 2026-10-05: 3,014 passed with the 1,513 unit and 169 doc tests; the 5 `memory_profiling` tests run behind `dhat-profiling`, alone, outside the count) + 2,049 JSON test vectors across the twelve files of that guide's vector table then (README's 2,031 counts the JSON arrays' lengths: `overlay_types.json` is an object of six categories) + 54 wallet-wire message files + Rust constant vectors**
