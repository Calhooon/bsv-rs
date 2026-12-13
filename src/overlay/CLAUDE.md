# BSV Overlay Module
> SHIP/SLAP overlay network client for BSV transactions

## Overview

This module provides client-side support for the BSV overlay network, enabling:
- **SLAP** (Service Lookup Availability Protocol): Discover and query lookup services
- **SHIP** (Submit Hierarchical Information Protocol): Broadcast transactions to overlay topics

The module maintains cross-SDK compatibility with the TypeScript and Go BSV SDKs.

## Files

| File | Purpose |
|------|---------|
| `mod.rs` | Module root; re-exports |
| `types.rs` | Core types (Protocol, TaggedBEEF, Steak, LookupQuestion/Answer, etc.) and constants; a JSON `null` on `OutputListItem::txid` reads as absent (`None`), the output kept and no contradiction counted, where the reference drops a present non-string hint (`TransactionEvidence.ts:123`) and the HTTPS-JSON facilitator refuses it (`docs/DIVERGENCES.md`, the #735/#796 hint row; bsv-rs#1296) |
| `host_reputation_tracker.rs` | Host performance tracking with exponential backoff and rank change events; the module's `#[path]` test child follows |
| `host_reputation_tracker_tests.rs` | `host_reputation_tracker.rs`'s unit tests: recording, backoff, ranking, the JSON form, persistence and the rank change events; a `#[path]` test child of `host_reputation_tracker.rs`, moved from it for the file-size ratchet (#1187); compiled only while `host_reputation_tracker.rs` declares it, which `tests/arch_src_files_declared_1187.rs` holds for every file under `src/` |
| `rank_change_receiver.rs` | #843dforeign: `RankChangeReceiver`, the queue `HostReputationTracker::subscribe` hands back (a `tokio::sync::broadcast::Receiver` in the signature until then): `recv`, `try_recv`, `missed` (a lag counted and read past, never an `Err`), `Send`, a `Debug` that prints no event; no `tokio::spawn`, no time driver, so it builds in the wasm32 slice. Pinned by `tests/overlay_rank_change_receiver_843dforeign.rs` |
| `facilitators.rs` | HTTP lookup/broadcast facilitators with binary/JSON response parsing; the binary answer's outpoint count read canonical, a longer form a host failure where the reference reads it as its value (stated, #815, `tests/lookup_slap_binary_answer_815.rs`); #762: a `freeform` answer without a `result` member refused (`Malformed lookup response: ...`), `"result": null` an answer, as the reference's normalizer reads it (`ts-stack@edf6e03` `LookupResolver.ts:430-433`, `Object.hasOwn`); a `formula` answer still parsed (the resolver records it a failure); #775: the body read chunk by chunk under `options.max_response_bytes` (a declared `Content-Length` past it refused before the read, `LookupResponseReader.ts:150-214`; never `.bytes()` or `.json()`), each chunk charged to the request's budget, an output list past `options.max_outputs` refused at the parse on the JSON path (`LookupResolver.ts:859-860`) and on the binary path's outpoint count (`:877-883`), each `Error::OverlayResourceLimit`; the fold: the JSON parse runs the normalizer's constant 4096 after the configured count (`lookup_limits::normalized_output_count`, `:395`, `:865-866`), a longer list `Malformed lookup response` whatever `max_outputs` is, and the binary reader refuses an output index past `0xffffffff` (`:888`, `Overlay output index is out of range.`, where it cut it to 32 bits) and a context past 1 MiB before reading it (`:889-891`, `Overlay output context exceeds the maximum permitted size.`, `MAX_LOOKUP_CONTEXT_BYTES` shared with the JSON reader), plain `OverlayError`s, host failures (`:2408-2419`); #768: the JSON parse is `normalizeLookupAnswer`'s (`LookupResolver.ts:389-406`, thrown at `:865-866`): a non-object body, a missing or non-string `type`, an `output-list` without an `outputs` array and any item that is no object with a 1-to-32-MiB byte `beef`, an integer `outputIndex` 0 to 4294967295, an optional byte `context` of at most 1 MiB and an optional 64-hex `txid` refused as `Malformed lookup response: <what>`, the whole answer with one bad item (a hex or base64 `beef` no byte array; the historical object form and `{}` context read, `byte_fields::byte_array`); a well-formed empty list an answer; #735: a present `txid` kept as given on `OutputListItem::txid` (`LookupResolver.ts:356`), a binary aggregated answer's outputs carrying their outpoint's txid and, since the fold, the Atomic BEEF of that txid (`:905-936`, `binary_answer.rs`); #1070: under `LookupRequestOptions::whole_beef` no `X-Aggregation` header is sent (`answer_body::request_headers`) and an `application/octet-stream` answer is refused before its body is read as `Error::OverlayLookupRejected`, `Failed to facilitate lookup (HTTP <status> aggregated binary answer to a whole-BEEF lookup)` (`answer_body::refuse_binary_for_whole_beef`; `ts-stack@57c5f130` `LookupResolver.ts:835-893`), pinned by `tests/lookup_whole_beef_1070.rs`; #1457: the JSON answer is read from its text with no value per byte (`lookup_answer::parse_answer_streaming`), the whole body validated in one pass as the old whole-value reader validated it (`answer_body::tree_path`'s `Checked`) and then the top-level object and each output's `beef` and `context` read from borrowed `RawValue` text, a byte member streamed through `byte_fields::read_lookup_byte_field`; the verdict is the old whole-value reader's, byte for byte (an inline whole-value oracle, pinned equal by a seeded property test in `facilitators/answer_body_tests.rs`) |
| `reputation_config.rs` | `ReputationConfig`, moved from `host_reputation_tracker.rs` by #843d8c for its line ceiling and re-exported there (`overlay::ReputationConfig` and `overlay::host_reputation_tracker::ReputationConfig` both still name it): `#[non_exhaustive]`, its `Default` unchanged, a `with_<field>` setter for each of its seven fields. `HistorianConfig<T, C>` (`historian.rs`) is `#[non_exhaustive]` since #843d8c too, four setters, its `Default` written out so that it asks nothing of `T` or `C` |
| `facilitators/binary_answer.rs`, `binary_answer_tests.rs` | #735's fold: `atomic_outputs`, the reference's `extractAtomicOutputs` (`ts-stack@edf6e03` `LookupResolver.ts:905-936`): a binary aggregated answer's BEEF parsed once (`Beef::from_binary`), each output given `Beef::to_binary_atomic` of its own outpoint's txid, one per distinct txid (cached), and that txid as its hint, so a consumer reads the outpoint's own subject (the identity evidence check's hint compare counts no honest host) and the resolver's dedup key (the BEEF's txid and the index) tells apart two outpoints of different transactions sharing an index; the generated bytes bounded by `MAX_AGGREGATED_BEEF_BYTES` (64 MiB, `:257`, `:924-927`), refused in the reference's words; a BEEF that does not parse or an outpoint naming a txid it does not hold refuses the whole answer, as the reference throws. Every refusal but one is an `Err` recorded against the host, as the reference records each of these (plain `Error`s, `throwTrackedLookupFailure`, `:2408-2419`); the one reputation-neutral refusal here is #775's extracted-bytes response bound (`:929-932`): each outpoint's Atomic BEEF and context summed over the outputs, past `max_response_bytes` `Error::OverlayResourceLimit("maxResponseBytes")`, checked after the 64 MiB bound at the outpoint that crosses it (kept as the reference's, #815: each closure carries the block's whole compound BUMP, so an honest one-block answer grows with the square of its count; of transactions of one input and one 100-byte output, 1,024 outputs sum 37,455,872 bytes, crossing 32 MiB at the 918th outpoint, the answer's own bytes 202,270, and a one-block answer crosses near 970 outputs, measured by a scratch test summing `Beef::to_binary_atomic` over every txid at 64 to 2,048 outputs) (the outpoint count's `maxOutputs`, `:877-883`, the other neutral refusal, is the caller's); the 64 MiB refusal is not neutral. Until the fold every output carried the whole BEEF. Since #817 the closures are cut from one `Beef::atomic_batch` (one refresh, one amount check and one position map for the whole answer, prepared where the leading outpoint's closure began, an answer of no outpoint preparing nothing; the bytes and refusals unchanged), where `Beef::to_binary_atomic` ran the three a distinct txid; pinned as counts of the entries each loop visits by `the_answers_closures_share_one_preparation_of_its_beef_817` (RED with the per-call door put back, and with either closure loop put back over every entry). Units: the bound at and past its edge through a seam, a txid named three times generated and counted once, the extracted bytes counted per outpoint (a repeated txid again) at and past the response bound (`_775`); the door test `tests/identity_evidence_hint_735.rs` against the reference's recorded bytes |
| `overlay_admin_token_template.rs` | SHIP/SLAP advertisement token encoding/decoding via PushDrop; `decode_overlay_admin_token` decodes lock-before alone, as `OverlayAdminTokenTemplate.ts:164` does, a lock-after token refused in that site's `decodeCanonicalPushDrop` words (#537, `tests/overlay_admin_token_lock_position_537.rs`); since #544 it is the reference's static decode and `decode_and_verify_overlay_admin_token` the reference's author check, both through `admin_token_validation.rs` |
| `admin_token_validation.rs` | #544: `decodeAdvertisement` (`ts-stack@edf6e03` `OverlayAdminTokenTemplate.ts:159-197`; the static decode `:237-239`): the canonical five-field envelope and bounds, SHIP or SLAP, a canonical identity key, an advertisement URI (the https family with path `/`, `wss`, `js8c+bsvauth+smf`; no localhost, no punycode label, no credentials or fragment), a `tm_`/`ls_` name, a canonical DER signature of 8 to 80 bytes; `decodeAndVerifyOverlayAdvertisement` (`:199-222`): the expected protocol, the identity's linked key's signature over the four data fields, the locking key; each refusal in the reference's words. The SLAP discovery (`lookup_resolver.rs`, `LookupResolver.ts:2206`) and the SHIP discovery (`topic_broadcaster.rs`, `SHIPBroadcaster.ts:775`) read through the verifying form. Pinned by `tests/overlay_admin_token_envelope_544.rs` |
| `canonical_pushdrop.rs` | #1328: `CanonicalPushDrop`, the reference's `decodeCanonicalPushDrop` (`ts-stack@edf6e03` `PushDropValidation.ts:54-79`) and `toUTF8Strict` written once for the five signed-token readers (`admin_token_validation.rs`, `kvstore/token_validation.rs`, `storage/advertisement.rs`, `registry/token.rs`, `kvstore/local_lookup.rs`): `read` (the lock-before decode, its refusal in the reference's words or a resource decline in its own class, then `check`), `check` (the field count, each field's bound and the payload's, the canonical envelope, after a decode that succeeds; the local store calls it after its own decode, whose words for a key the reference reads are the decoder's text in its variant), `utf8`, and `wallet_words` (a wallet's signature refusal in the reader's variant); each reader passes its counts, bounds, error variant and its words for a decode refusal the reference does not word (`unworded`). No locking key is read again after the decode: the decode takes only a key `PublicKey::from_bytes` reads, and `Point.fromDER` reads every such key. Its test child `cases` builds the tokens at and past each bound with this crate's PushDrop writer, and each reader's `the_envelope_answers_are_kept_in_their_words_1328` pins every answer, written on the readers before the lift |
| `historian.rs` | Transaction ancestry traversal for building chronological history |
| `lookup_resolver.rs` | SLAP query resolution with host discovery, caching, and request coalescing; #762: `find_competent_hosts` accounts a tracker as the host path accounts a host (`ts-stack@edf6e03` `LookupResolver.ts:1974`, `:2379-2406`): an output list a success, a freeform answer nothing, an error or a formula answer a failure (`Invalid lookup response`), a backed-off tracker skipped. Pinned by `tests/lookup_tracker_accounting_762.rs`; #769: every tracker backing off refuses the discovery (`query` with it) in the reference's words, `All SLAP trackers hosts are backing off for approximately <N>ms due to repeated failures.`, N the soonest end of a backoff (`LookupResolver.ts:2306-2314`, thrown at `:1671`), where it answered no hosts and `query` refused `No competent ...` for the 5-minute TTL; that text stays for trackers asked that named no host; a cached host list reused only while some host in it is not backing off, an empty one never (`:1898-1918`); the service's `additional_hosts` admitted beside a refused discovery, the refusal only with none (`:2063-2071`, `:1669-1671`), and a waiter on the in-flight discovery handed the leader's `Error` itself (the fold). Pinned by `tests/lookup_tracker_backoff_769.rs`; #786: `parse_slap_token` admits a host only from an output of exactly 1 satoshi whose `txid` hint, when present, lower-cased, is the BEEF subject's (`LookupResolver.ts:2201`, `:2203`), any other output skipped, the tracker still a success. Pinned by `tests/lookup_slap_admission_786.rs`; #843d8b (the record itself in `lookup_resolver/config.rs` since #1187): `LookupResolverConfig` is `#[non_exhaustive]` (a record that grows: the reference's `LookupResolverConfig`, `LookupResolver.ts:658-690` at `ts-stack@edf6e03`, nine optional members, its constructor taking `config = {}`): outside the crate it is built from `default()` and a `with_<field>` setter per field (`#[must_use]`, the field's own type), no struct expression; the fields stay `pub`, `Default` unchanged; pinned by its doc's `compile_fail,E0639` block, `assert_no_drop!`, `tests/arch_non_exhaustive_pins_819.rs`, `tests/arch_non_exhaustive_843d.rs` and `tests/overlay_config_setters_843d8b.rs`; #1325: `get_competent_hosts` is cut by extraction in place into two private functions of the file, each called once as the tail of the one before it: `lead_discovery` (the request registered in flight, or the request already in flight awaited) and `discover_and_cache` (the leader's discovery handed to its waiters, then cached); every `.await` keeps its order and every lock guard stays inside its own block |
| `lookup_limits.rs` | #775, #785: `LookupLimits` (the reference's `maxHosts` 256, `maxHostsPerTracker` 64, `maxResponseBytes` 32 MiB, `maxTotalBytes` 64 MiB, `maxOutputs` 4096; `ts-stack@edf6e03` `LookupResources.ts:16-27`; `#[non_exhaustive]`, built from `default()`), `LookupRequestOptions` (one request's bounds and budget, the reference's, `LookupResolver.ts:711-715`), `LookupByteBudget` (`consumeBytes`, `:1624-1631`; its charge a compare-exchange loop, `fetch_update` deprecated by rustc 1.99 and `try_update` past the MSRV, the reads' fold of PR #801), the resolver's check of a returned answer in the reference's two steps (the normalizer's constant count, `MAX_LOOKUP_OUTPUTS` 4096, `:254`, `:395`, a longer list `Malformed lookup response` and a host failure, then `assertTrackedLookupAnswer`, `:2351-2375`, neutral; `:2385-2392`; #775's fold), `tracker_share` (`LookupDiscovery.ts:105-108`) and `earliest_distinct` (the insertion-ordered set, a `Vec` and a seen set); a limit reached is `Error::OverlayResourceLimit(<limit>)`, `Lookup resource limit reached: <limit>`; #1070: `LookupRequestOptions::whole_beef` (and `with_whole_beef`), the reference head's `wholeBeef` (`ts-stack@57c5f130` `LookupResolver.ts:749-758`), and `LookupQueryOptions` (`#[non_exhaustive]`, `default()`, `with_whole_beef`), the query's options as far as this crate carries them (`:132-179`) |
| `lookup_resolver/config.rs` | #1187: `LookupResolverConfig`, its `Default`, its `assert_no_drop!` and its ten `with_<field>` setters, moved from `lookup_resolver.rs` by moves alone and re-exported there (`overlay::LookupResolverConfig` and `overlay::lookup_resolver::LookupResolverConfig` both still name it); its doc tests are named `overlay::lookup_resolver::config::LookupResolverConfig` (`tests/arch_non_exhaustive_pins_819.rs`), and `tests/overlay_config_setters_843d8b.rs` reads its setters from this file. |
| `lookup_resolver/discovery.rs` | `find_competent_hosts` (moved from the parent, which sits near the ratchet's 800-line bound): the trackers taken as they answer (`FuturesUnordered`), each answer's hosts in its own order cut to the tracker's share, the whole deduplicated by earliest occurrence and cut to `limits.max_hosts` (#785; `LookupDiscovery.ts:62-78`, `LookupResolver.ts:2006-2009`); a tracker's answer past a limit names no host and records nothing (#775, `:2415`), and a tracker's `Error::OverlayLookupRejected` records nothing either (#1070, `ts-stack@57c5f130` `LookupResolver.ts:2052`, `:2494`); the arrival order pinned since the reads' fold (`the_discovered_hosts_follow_the_trackers_arrival_order_785`). Pinned by `tests/lookup_limits_775.rs` and `tests/lookup_limits_configured_775.rs`; #1325: one tracker's answer is taken by `take_tracker_answer`, a private function of the file cut from `find_competent_hosts` by extraction in place, called once in the arrival loop |
| `lookup_resolver/backoff.rs` | #769: `available_slap_trackers` (the trackers not backing off, or the reference's refusal), `beside_additional_hosts` (a refused discovery an empty one when the service has additional hosts) and `has_available_host` (the cache's reuse rule), beside the parent file under the ratchet's 800-line bound; `waiter_tests_769` pins a waiter's error as the leader's |
| `lookup_resolver/query.rs` | `LookupResolver::query` (moved as is, #394) and the crate's `query_ordered`, which serializes a query once and hands the text to `lookup_ordered` (`resolve_by_attributes`' attributes in insertion order); #760: the host accounting is the reference's (`ts-stack@edf6e03` `LookupResolver.ts:2395-2405`, `ts-sdk@9e3ede6` `:518-528`): any output list, the empty one included, a success; a freeform answer recorded nothing (no backoff cleared); an error or a formula answer a failure (`Invalid lookup response`); a residue: every error a failure here, where `edf6e03` keeps a semantic 4xx rejection neutral (`:816-827`, `:2416`); #775: a resource limit neutral (`:2415`), each host asked through `lookup_bounded` under the resolver's limits and one byte budget, an answer past what the query may retain dropped (`:1734-1743`); #785: the hosts admitted at their earliest occurrence, at most `limits.max_hosts` (`:1842-1849`). Pinned by `tests/lookup_host_accounting_760.rs`; #769's fold: every host backing off refused in the reference's words, `All lookup service <service> hosts are backing off for approximately <N>ms due to repeated failures.` (`:1860`, `:2313`); #796: the merge reads each output's `txid` hint against its BEEF subject's txid, ASCII lower-cased (`resolveTxIdForOutput`, `:2229`, `:2235`), counts every disagreeing output (`txid_hint_contradictions`, an `AtomicU64`) and keeps it by the decision on #735, where the reference drops it; an agreeing or hintless copy of a held disagreeing key displaces it and stands where it arrived (the reference keys it on arrival, `:1104-1112`), so the answer less its kept lying outputs is the reference's copies, and its order while the hosts answer in rank order (this crate merges in rank order after `join_all`, the reference in completion order, `:1501-1502`; older than #796); reputation untouched. Pinned by `tests/lookup_hint_merge_796.rs`; #815: the answer the merged output list in every case, a freeform answer contributing nothing (the reference's `recordFreeformAnswer`, `:1085-1087`, `:1512`, and `queryDetailed`'s answer, `:1445-1450`), where the earliest freeform answer was returned over the aggregate. Pinned by `tests/lookup_freeform_precedence_815.rs`; #1070: `query_with_options(question, timeout_ms, &LookupQueryOptions)`, `query` its default; under `whole_beef` each host asked with the request flag, an `Error::OverlayLookupRejected` neutral as a resource limit is (nothing recorded, the host's outputs left out, `:1602-1613`). Pinned by `tests/lookup_whole_beef_1070.rs`; #1325: `query_with_text` is cut by extraction in place into three private functions of the file: `available_hosts` (the admitted, ranked hosts, or the two refusals), `merge_answers` (the hosts' answers accounted and merged, called as the tail) and `merge_list` (one host's list merged by outpoint); every `.await` keeps its order |
| `topic_broadcaster.rs` | SHIP topic broadcasting with acknowledgment requirements; #804: `new` takes `require_ack_from_specific_hosts` as the reference's snapshot does (`ts-stack@edf6e03` `SHIPBroadcaster.ts:195-219`): more than 32 refused, each key held as its endpoint's origin under the preset's `allow_http`, a second key of one origin refused, in the reference's words; `find_interested_hosts` reads the `ls_ship` answer through `topic_broadcaster/discovery.rs`, kept five minutes through `topic_broadcaster/cache.rs` (#815). Pinned by `tests/overlay_ship_discovery_804.rs`; #815: `new` reads the broadcast topics through `requirements::canonical_topics` (the reference's `canonicalTopics(topics, 'Broadcast topics')`, `:420`), ahead of the requirements, and each host's STEAK through `topic_broadcaster/steak.rs`; #843d8b: `TopicBroadcasterConfig` is `#[non_exhaustive]` (a record that grows: the reference's `SHIPBroadcasterConfig`, `SHIPBroadcaster.ts:62-85` at `ts-stack@edf6e03`, six optional members, its constructor taking `config = {}`): outside the crate it is built from `default()` and a `with_<field>` setter per field (`#[must_use]`, the field's own type), no struct expression; the fields stay `pub`, `Default` unchanged; pinned by its doc's `compile_fail,E0639` block, `assert_no_drop!`, `tests/arch_non_exhaustive_pins_819.rs`, `tests/arch_non_exhaustive_843d.rs` and `tests/overlay_config_setters_843d8b.rs` |
| `names.rs` | #1077: the overlay name grammar, one rule for both doors that read a topic manager or lookup service name: the prefix then `[a-z0-9]+` segments joined by `_`, at most 256 bytes (`ts-stack@57c5f13` `OverlayNames.ts:13-19`, the head; the pin's 50-byte `[a-z]` pattern until #1077, `ts-stack@edf6e03` `SHIPBroadcaster.ts:171`, `OverlayAdminTokenTemplate.ts:32-33`), read by `topic_broadcaster/requirements.rs`' `canonical_topic` and `admin_token_validation.rs`' `canonical_name`, so a BRC-207 per-asset name (`tm_color_<txid>_<vout>`) is a broadcast topic and an advertisement's name. Pinned by `tests/overlay_topic_names_1077.rs` |
| `topic_broadcaster/requirements.rs` | Lane fix-tb-acks: the acknowledgment requirements as the reference has them (`ts-stack@edf6e03` `SHIPBroadcaster.ts`): `canonical_topics` (`canonicalTopics`, `:156-180`, since #815 the broadcast topics' reader too, `:420`); `snapshot` (`snapshotAcknowledgmentRequirement`, `:182-193`: a list of at most 64 unique canonical `tm_` names, each among the broadcast's topics, else `<label> may only reference topics included in this broadcast.`), read by `new` for the all-host and any-host requirements (`:430-439`) and per specific host after its key (`:212-216`, `<label>` `Acknowledgment requirement for <origin>`); `seeded` (every interested host an empty set before the answers, `:511-512`); the three checks in the reference's order with its codes and descriptions (`AckFailure`, `:536-622`), an any-host list read `require: 'all'` (`:584`) and an empty list no check. Pinned by `tests/overlay_ship_requirements_tb.rs` |
| `topic_broadcaster/discovery.rs` | #804: `ship_origin` (`shipEndpoint(base, allowHTTP).origin`, `SHIPBroadcaster.ts:103-127`: `https:` or an allowed `http:`, no credentials, query, fragment or path, the WHATWG origin, each refusal in the reference's words), `interested_hosts` (`#fetchInterestedHosts`, `:737-786`: a non-output-list answer or over 256 outputs refused `SHIP answer is not a bounded output list.`, the non-list arm reached since #815 by no resolver of this crate, pinned at the reader by `a_freeform_answer_handed_to_the_reader_is_refused_815`; per output an empty BEEF, one over 16 MiB or a hint not 64 hex digits skipped before it counts; the BEEF's length added to the total, over 64 MiB this output and every later one skipped, the reference's throw swallowed by its loop's `catch`; then the BEEF's subject, the hint lower-cased, exactly 1 satoshi, the SHIP token authenticated (#544), the topic, the domain's origin under `https:` alone; 32 hosts and the loop stops), `specific_hosts` (the constructor's snapshot); the reference's four bounds crate-private constants |
| `topic_broadcaster/steak.rs` | #815: `validate_steak`, the reference's `validateSTEAK` (`ts-stack@edf6e03` `SHIPBroadcaster.ts:240-269`) over the topics sent to a host (`:492`), each index list by `validateInstructionIndexes` (`:222-238`): more than 64 topics `SHIP response contains too many topics.`, an unsent topic `SHIP response acknowledged an unexpected topic.`, a list over 4096 or repeating an index `SHIP <list> is invalid.`; a refusal fails the host (`:494-496`). The typed `Steak` cannot hold a non-record, a fourth instruction field or a non-`u32` index: the HTTPS facilitator judges those on the JSON (`facilitators/steak_body.rs`, the fold). `judge` (the empty STEAK `Steak has no topics.`, then `validate_steak`) is the one constructor of `TakenSteak`, from which alone the broadcaster reads a host's acknowledgments and its success. Pinned by `tests/overlay_ship_steak_815.rs`, its unit tests and `tests/arch_steak_door_815.rs`; #1070: public as `overlay::validate_steak(&Steak, &[String]) -> Result<()>` (a wrapper in `topic_broadcaster.rs`, the reference head's exported `validateSTEAK`, `SHIPBroadcaster.ts:239-276`), each refusal `Error::OverlayError` in the same words, the judge's own call unchanged. Pinned by `tests/lookup_whole_beef_1070.rs` |
| `facilitators/steak_body.rs` | #815's fold: a host's answer to `/submit` read as the reference reads it (`SHIPBroadcaster.ts:271-320`, `:486-496`, `:240-269`, `:222-238`): `Answer`, fed by `send`: `declared` (a `Content-Length` that is not canonical digits or passes 1 MiB), `push` (the 1 MiB bound per chunk), `steak`, which is `read_steak` (strict UTF-8 behind one optional BOM, JSON, the empty check, then `validateSTEAK` on the JSON over the topics sent: a non-record, more than 64 topics, an unsent topic or instructions that are no record, an instruction field other than the three, a list absent, `null`, no array, past 4096, or holding a repeated index or one that is no integer from 0 to `0xffffffff` however written), each refusal `Error::OverlayError` in the reference's words; until the fold `response.json::<Steak>()` took a fourth field, a `coinsRemoved` of `null` and a body of any size and refused `1.0`. Stated in its header: `{}` handed back empty (the broadcaster's refusal), the entries walked in sorted order, three bodies no JSON to `serde_json` that the reference parses then refuses. Pinned by `tests/overlay_ship_steak_door_815.rs` (79 recorded shapes through `wiremock`) and its unit tests |
| `topic_broadcaster/off_chain.rs` | #815: a transaction's off-chain values read from `metadata["OffChainValues"]` as the reference's `broadcast` reads them (`ts-stack@edf6e03` `SHIPBroadcaster.ts:456-463`, `isExactByteArray`, `:129-144`): `read` answers `Ok(None)` when the member is absent, the bytes for an array whose every element is an integer from 0 to 255 (a JSON number judged as `Number.isInteger` judges it: `7.0`, `2e0`, `-0.0`), and `Err(())` for any other value, `null` included; `broadcast_tx` turns that into a `BroadcastFailure` (`CODE`, this crate's `ERR_OFF_CHAIN_VALUES`; `REFUSAL`, the reference's sentence) ahead of the BEEF and of any host, where such a value was dropped and the transaction sent without off-chain values. Pinned by `tests/overlay_broadcast_off_chain_815.rs` |
| `topic_broadcaster/cache.rs` | #815: `InterestedHostsCache`, the reference's `#interestedHostsCache` and `#interestedHostsInFlight` (`:409-411`, `:445`, `:700-718`): a discovery's answer kept five minutes (expired when `expiresAt > now` stops holding), an empty one kept, a failed one not, behind a `futures::lock::Mutex` held across the fetch (a waiter reads the leader's answer; after a failure it asks for itself, stated); the clock `crate::util::time`'s behind a crate-private seam. Pinned by `tests/overlay_ship_interested_hosts_cache_815.rs` and `the_interested_hosts_are_asked_again_after_five_minutes_815` |
| `facilitators/answer_body.rs`, `answer_body_tests.rs` | #815: the lookup answer's body as the reference reads it: `is_octet_stream` (`LookupResolver.ts:512-516`, the base type trimmed by ECMAScript's set through `wallet::validation::trim_js` and lower-cased; #815's second fold, `tests/vectors/lookup_header_trim_815.json`), `assert_declared_length` (`LookupResponseReader.ts:27-35`, the digits alone after the same trim, past `2^53 - 1` or the bound `maxResponseBytes`), `read_json_answer` (`:847-854`: strict UTF-8, `Overlay response is not valid UTF-8.`, one leading BOM dropped), and before the tree a counting pass (hardening) refusing only where the tree path refuses for the count, in its order and words, every value read as `Value` reads it; header bytes one character each. Pinned by its unit tests and `tests/lookup_answer_content_type_815.rs` |
| `retry.rs` | Public error-text retry for overlay broadcasts: three retries by default, no synchronization; unchanged by #340 |
| `wallet_retry.rs`, `wallet_retry_tests.rs` | #340: the reference wallet-evidence rule moved from identity, shared by revocation and the global store; five attempts, competing BEEF synchronization, original wallet error and caller error category preserved; five classification/boundary tests |

## Key Exports

```rust
// Core types
pub use types::{
    Protocol, NetworkPreset, LookupQuestion, LookupAnswer, LookupAnswerType,
    OutputListItem, LookupFormula, TaggedBEEF, AdmittanceInstructions, Steak,
    HostResponse, ServiceMetadata,
    DEFAULT_HOSTS_CACHE_MAX_ENTRIES, DEFAULT_HOSTS_CACHE_TTL_MS,
    DEFAULT_TX_MEMO_MAX_ENTRIES, DEFAULT_TX_MEMO_TTL_MS,
    MAX_SHIP_QUERY_TIMEOUT_MS, MAX_TRACKER_WAIT_TIME_MS,
};

// Lookup resolver
pub use lookup_resolver::{LookupResolver, LookupResolverConfig};

// Lookup limits (#775, #785)
pub use lookup_limits::{
    LookupByteBudget, LookupLimits, LookupQueryOptions, LookupRequestOptions, DEFAULT_LOOKUP_MAX_HOSTS,
    DEFAULT_LOOKUP_MAX_HOSTS_PER_TRACKER, DEFAULT_LOOKUP_MAX_OUTPUTS,
    DEFAULT_LOOKUP_MAX_RESPONSE_BYTES, DEFAULT_LOOKUP_MAX_TOTAL_BYTES,
};

// Topic broadcaster
pub use topic_broadcaster::{
    TopicBroadcaster, TopicBroadcasterConfig, RequireAck,
    SHIPBroadcaster, SHIPCast,
    validate_steak, // the broadcaster's STEAK judge, public (#1070)
};

// Admin token functions
pub use overlay_admin_token_template::{
    create_signed_overlay_admin_token, decode_overlay_admin_token,
    decode_and_verify_overlay_admin_token, is_overlay_admin_token, is_ship_token, is_slap_token,
    OverlayAdminTokenData,
};

// Host reputation
pub use host_reputation_tracker::{
    HostReputationTracker, HostReputationEntry, RankedHost, RankChangeEvent,
    ReputationConfig, ReputationStorage, get_overlay_host_reputation_tracker,
};

// Retry helper
pub use retry::{with_double_spend_retry, DEFAULT_MAX_RETRIES};

// Historian
pub use historian::{Historian, HistorianConfig, InterpreterFn, SyncHistorian};

// Facilitators
pub use facilitators::{
    OverlayLookupFacilitator, OverlayBroadcastFacilitator,
    HttpsOverlayLookupFacilitator, HttpsOverlayBroadcastFacilitator,
};
```

## Core Types

- **`Protocol`** - `Ship` or `Slap` enum with `as_str()`, `parse()`, and `Display` impl; serde renames to `"SHIP"`/`"SLAP"`
- **`NetworkPreset`** - `Mainnet` (default), `Testnet`, or `Local` with `slap_trackers()` and `allow_http()` methods
- **`LookupQuestion`** - Service identifier + JSON query payload; `new(service, query)`
- **`LookupAnswer`** - Tagged enum: `OutputList`, `Freeform`, or `Formula` variants; serde tag `"type"` with kebab-case; `answer_type()` and `empty_output_list()` helpers
- **`OutputListItem`** - BEEF bytes + output index + optional context bytes + optional `txid` hint (#735: the host's, untrusted; a literal adds `txid: None`)
- **`LookupFormula`** - Outpoint string + history function name (`historyFn`)
- **`TaggedBEEF`** - BEEF bytes + topic list + optional off-chain values; `new()` and `with_off_chain_values()` constructors
- **`AdmittanceInstructions`** - Outputs admitted, coins retained, coins removed; `has_activity()`
- **`Steak`** - `SeededHashMap<String, AdmittanceInstructions>` (Submitted Transaction Execution AcKnowledgment)
- **`HostResponse`** - Host URL + success/failure + optional Steak or error; `success()` and `failure()` constructors
- **`ServiceMetadata`** - Name, description, icon URL, version, info URL (all optional except name)

### Network Presets

| Preset | SLAP Trackers | Allow HTTP |
|--------|---------------|------------|
| `Mainnet` | `overlay-us-1.bsvb.tech`, `overlay-eu-1.bsvb.tech`, `overlay-ap-1.bsvb.tech`, `users.bapp.dev` | No |
| `Testnet` | `testnet-users.bapp.dev` | No |
| `Local` | `localhost:8080` | Yes |

## Facilitators

Traits and HTTPS implementations for overlay communication. Require the `http` feature for actual HTTP calls. Both traits are plain `#[async_trait]` over `Send + Sync` implementors since #843 (the decision of 2026-11-17 recorded on #843: every public async trait is `Send` on every target, no `cfg` in a public signature): the future of each method is `Send` on native and on wasm32, so `LookupResolver::query`, `TopicBroadcaster::broadcast_tx` and every client over them (the identity, registry, kvstore and storage doors) return futures a multi-threaded runtime spawns and another `Send` trait's method awaits; until then both carried `#[async_trait(?Send)]` and none of those futures could be spawned. An implementation is written under plain `#[async_trait]` and holds nothing that is not `Send` across an `.await`; one over a host's JS handles wraps the handle and the call in its platform's bridge (`worker::send::SendWrapper`, `worker::send::SendFuture`; compiled against this crate for native and wasm32, `docs/lanes/fix-843-send-rule.md`). Held by the compiler in `src/send_rule/overlay.rs` (a witness per door, built with the library on both targets) and lexically by `tests/arch_send_rule_843.rs` (no `?Send` under `src/`, the census of the witnesses); seen from outside by `tests/send_rule_843.rs`.

- **`OverlayLookupFacilitator`** trait: `async fn lookup(&self, url, question, timeout_ms) -> Result<LookupAnswer>`; provided `lookup_ordered(url, question, query_text, timeout_ms)` (#394): the query sent as `query_text` when given, its keys in the order built where the `Value` sorts them, the default ignoring it and calling `lookup`; provided `lookup_bounded(url, question, query_text, timeout_ms, options)` (#775): the resolver's call, under `LookupRequestOptions`; the default ignores the options and calls `lookup_ordered`, so a custom facilitator is bounded by the resolver's check of its answer alone
- **`OverlayBroadcastFacilitator`** trait: `async fn send(&self, url, tagged_beef) -> Result<Steak>`
- **`HttpsOverlayLookupFacilitator`** - POST to `/lookup` with JSON body and `X-Aggregation: yes` header, the header left out under `LookupRequestOptions::whole_beef` and a binary answer then refused as `Error::OverlayLookupRejected` (#1070); handles both JSON and binary responses, the binary path for a base type of `application/octet-stream` in any case (#815, `LookupResolver.ts:512-516`), a JSON body read as strict UTF-8 behind one optional BOM. JSON `beef` (and `context`) is a byte array, the historical object form (`{"0": 7, ..}`) read as its bytes and `{}` as empty; a hex or base64 text is refused, as the reference's normalizer refuses it (#768). Default timeout: 5000ms
- **`HttpsOverlayBroadcastFacilitator`** - POST to `/submit` with binary BEEF body, `X-Topics` header (JSON array), and `Content-Type: application/octet-stream`. Supports off-chain values via varint-prefixed BEEF length + `x-includes-off-chain-values: true` header. The answer is read under 1 MiB and judged as the reference's `validateSTEAK` judges it over the topics sent, before the typed `Steak` is built (#815's fold, `facilitators/steak_body.rs`); never `.json()`. Each `/submit` carries a per-request total timeout, `DEFAULT_OVERLAY_BROADCAST_TIMEOUT_MS` (30 s; `with_timeout_ms`/`timeout_ms`), the reference's figure (`SHIPBroadcaster.ts:102,458-490` at `ts-stack@39c431636`) and go-sdk's (`overlay/topic/facilitator.go:15,25-38` at `2a6559f`), a timed-out `/submit` answered as `Error::TransportFault` of class `MayHaveBeenReceived` in the request's words (#1162; `Error::OverlayError` until #98)

Both facilitators reject `http://` URLs unless `allow_http` is set (only `NetworkPreset::Local` enables this). Without the `http` feature, both return `Error::OverlayError`.

## LookupResolver

Resolves lookup queries by discovering competent hosts via SLAP trackers. Includes TX memoization cache for deduplication. Implements `Default`.

```rust
#[non_exhaustive]                        // #843d8b: built from default() and with_<field> setters
pub struct LookupResolverConfig {
    pub network_preset: NetworkPreset,
    pub facilitator: Option<Arc<dyn OverlayLookupFacilitator>>,
    pub slap_trackers: Option<Vec<String>>,
    pub host_overrides: Option<SeededHashMap<String, Vec<String>>>,
    pub additional_hosts: Option<SeededHashMap<String, Vec<String>>>,
    pub hosts_cache_ttl_ms: u64,
    pub hosts_cache_max_entries: usize,
    pub tx_memo_ttl_ms: u64,            // Default 10 min
    pub tx_memo_max_entries: usize,      // Default 4096
    pub limits: LookupLimits,            // The reference's defaults (#775, #785)
    pub beef_parse_budget: BeefParseBudget, // #1390: forwarded to the output's BEEF read; unbounded by default
}

impl LookupResolverConfig {
    // One per field, each taking the field's own type (#843d8b):
    pub fn with_network_preset(self, value: NetworkPreset) -> Self
    pub fn with_facilitator(self, value: Option<Arc<dyn OverlayLookupFacilitator>>) -> Self
    pub fn with_slap_trackers(self, value: Option<Vec<String>>) -> Self
    pub fn with_host_overrides(self, value: Option<HashMap<String, Vec<String>>>) -> Self
    pub fn with_additional_hosts(self, value: Option<HashMap<String, Vec<String>>>) -> Self
    pub fn with_hosts_cache_ttl_ms(self, value: u64) -> Self
    pub fn with_hosts_cache_max_entries(self, value: usize) -> Self
    pub fn with_tx_memo_ttl_ms(self, value: u64) -> Self
    pub fn with_tx_memo_max_entries(self, value: usize) -> Self
    pub fn with_limits(self, value: LookupLimits) -> Self
    pub fn with_beef_parse_budget(self, value: BeefParseBudget) -> Self // #1390
}

impl LookupResolver {
    pub fn new(config: LookupResolverConfig) -> Result<Self>   // the configured hosts read as the reference reads them (#1066)
    pub async fn query(&self, question: &LookupQuestion, timeout_ms: Option<u64>) -> Result<LookupAnswer>
    pub async fn query_with_options(&self, question: &LookupQuestion, timeout_ms: Option<u64>, options: &LookupQueryOptions) -> Result<LookupAnswer> // #1070
    pub async fn find_competent_hosts(&self, service: &str) -> Result<Vec<String>>
    pub async fn prune_tx_memo_cache(&self) -> usize
    pub async fn tx_memo_cache_size(&self) -> usize
    pub fn txid_hint_contradictions(&self) -> u64   // #796: outputs merged whose hint disagreed; one cumulative number for the resolver's life, with no host, outpoint or reset, as the reference records none (#815: a caller that must name the host asks one host at a time and reads the difference, with no other query of that resolver in flight; a key-value store's caller reads it from the resolver it shares, `GlobalKVStore::with_shared_resolver`, the store's lookups and its own broadcaster's `ls_ship` discovery in it)
}
```

### Query Flow

1. `get_competent_hosts()` (internal) finds hosts with caching and request coalescing
2. Hosts are ranked by reputation and filtered for backoff status
3. All available hosts are queried in parallel
4. `OutputList` responses are deduplicated via TX memoization (`txId.outputIndex` as key); a copy whose `txid` hint disagrees with the subject is counted, kept, and displaced by an agreeing copy of the same key (#796)
5. The answer is always the merged output list, empty when no host answered one (#815, as the reference's `query` answers, `LookupResolver.ts:1374`, `:1445-1450`): a `Freeform` answer is counted by the reference's session and contributes nothing here, a `Formula` answer is a recorded failure that contributes nothing; until #815 the earliest freeform answer was returned over the aggregate
6. Success/failure is recorded in the reputation tracker for each host (any output list a success, a freeform answer nothing, an error or other answer a failure; #760), and for each SLAP tracker the same way (#762)

### Key Behaviors

- **`find_competent_hosts(service)`**: Public low-level SLAP discovery method. Queries all SLAP trackers in parallel to find hosts advertising a service, returned in the trackers' answer order, each at its earliest occurrence, within `limits` (#785). Does **not** use the hosts cache or request coalescing (those are in the internal `get_competent_hosts` called by `query`). Each tracker is accounted as a host (#762): a formula answer or an error a failure, a freeform answer nothing, a tracker in backoff skipped; every tracker in backoff an `Err` in the reference's words (#769); its tests are `tests/lookup_discovery_779.rs` on a scripted facilitator (#779; the four unit tests that asked the live trackers removed); an output is admitted only at exactly 1 satoshi under an agreeing or absent `txid` hint, any other skipped (#786, `tests/lookup_slap_admission_786.rs`); the default config's four Mainnet trackers and the 5000 ms wait pinned by #787
- **TX Memoization**: Caches parsed transaction IDs from BEEF, deduplicating outputs using `txId.outputIndex` as the unique key (matches TS SDK behavior). Cache key is comma-separated byte values
- **Request Coalescing**: Concurrent requests for the same service share a single SLAP tracker query via `tokio::sync::watch` channels
- **Validation** (#1066): `new` returns `Result` and reads the SLAP trackers, the host overrides and the additional hosts as the reference's constructor does (`configured_hosts.rs`): at most 32 hosts a list, each an `https:` origin (`http:` under the local preset) without credentials, query, fragment or path, held as its origin, no two of one origin, at most 256 services named `ls_` and 1 to 124 of `A-Za-z0-9_-`, each refusal `Error::OverlayError` in the reference's words; until then a service name not starting with `ls_` panicked and every host was held as given
- **Local Preset**: Returns `http://localhost:8080` directly without SLAP discovery
- **`ls_slap` Service**: Returns the configured SLAP trackers directly without discovery

## TopicBroadcaster

Broadcasts transactions to SHIP overlay topics. Implements the `Broadcaster` trait (`broadcast` delegates to `broadcast_tx`, `broadcast_many` calls `broadcast_tx` sequentially).

```rust
#[non_exhaustive]                        // #843d8b: built from default() and with_<field> setters
pub struct TopicBroadcasterConfig {
    pub network_preset: NetworkPreset,
    pub facilitator: Option<Arc<dyn OverlayBroadcastFacilitator>>,
    pub resolver: Option<Arc<LookupResolver>>,
    pub require_ack_from_all_hosts: RequireAck,       // Default: None
    pub require_ack_from_any_host: RequireAck,         // Default: All
    pub require_ack_from_specific_hosts: SeededHashMap<String, RequireAck>,
    pub beef_parse_budget: BeefParseBudget, // #1390: forwarded to a discovered output's BEEF read; unbounded by default
}

impl TopicBroadcasterConfig {
    // One per field, each taking the field's own type (#843d8b):
    pub fn with_network_preset(self, value: NetworkPreset) -> Self
    pub fn with_facilitator(self, value: Option<Arc<dyn OverlayBroadcastFacilitator>>) -> Self
    pub fn with_resolver(self, value: Option<Arc<LookupResolver>>) -> Self
    pub fn with_require_ack_from_all_hosts(self, value: RequireAck) -> Self
    pub fn with_require_ack_from_any_host(self, value: RequireAck) -> Self
    pub fn with_require_ack_from_specific_hosts(self, value: impl IntoIterator<Item = (String, RequireAck)>) -> Self
    pub fn with_beef_parse_budget(self, value: BeefParseBudget) -> Self // #1390
}

pub enum RequireAck { None, Any, Some(Vec<String>), All }

impl TopicBroadcaster {
    pub fn new(topics: Vec<String>, config: TopicBroadcasterConfig) -> Result<Self>
    pub async fn broadcast_tx(&self, tx: &Transaction) -> BroadcastResult
    pub async fn find_interested_hosts(&self) -> Result<SeededHashMap<String, SeededHashSet<String>>>
}

// Type aliases: SHIPBroadcaster, SHIPCast
```

### Broadcast Flow

1. Off-chain values are read from `tx.metadata["OffChainValues"]` if present: an array of integers from 0 to 255, any other value failing the broadcast here (`ERR_OFF_CHAIN_VALUES`, #815)
2. Transaction is serialized to BEEF format (with `allow_partial=true`)
3. Interested hosts are discovered via SHIP lookup (`ls_ship` service with topics query), the answer kept five minutes and one discovery in flight (#815)
4. BEEF is sent to all interested hosts in parallel, each receiving only their relevant topics
5. Responses are collected; a STEAK the reference's `validateSTEAK` refuses fails its host (#815: the HTTPS facilitator refuses it on the JSON, the broadcaster on the typed value of any facilitator); STEAK with activity counts as acknowledgment
6. Acknowledgment requirements are validated
7. `broadcast_many` calls `broadcast_tx` sequentially for each transaction

**Validation**: one to 64 unique topics, each matching the reference's `^(?=.{1,256}$)tm_[a-z0-9]+(?:_[a-z0-9]+)*$` (`SHIPBroadcaster.ts:156-179`, `:420`, #815; the head's `OverlayNames.ts:16` at `ts-stack@57c5f13` since #1077, the pin's 50-byte `[a-z]` pattern until then; one rule with the advertisement's name, `names.rs`), refused in its words (`Broadcast topics must be a bounded array of canonical topic names.`, `Broadcast topics must contain unique canonical tm_ topic names.`); a host's STEAK validated over the topics sent to it (#815).

## HostReputationTracker

Tracks host performance for intelligent selection. Thread-safe with `std::sync::RwLock`. Emits `RankChangeEvent` notifications, read through this crate's `RankChangeReceiver` (#843dforeign; a `tokio` receiver in the signature until then).

```rust
impl HostReputationTracker {
    pub fn new() -> Self
    pub fn with_config(config: ReputationConfig) -> Self
    pub fn with_storage(storage: Box<dyn ReputationStorage>) -> Self
    pub fn with_config_and_storage(config: ReputationConfig, storage: Box<dyn ReputationStorage>) -> Self
    pub fn record_success(&self, host: &str, latency_ms: u64)
    pub fn record_failure(&self, host: &str, reason: Option<&str>)
    pub fn rank_hosts(&self, hosts: &[String]) -> Vec<RankedHost>
    pub fn rank_hosts_at(&self, hosts: &[String], now: u64) -> Vec<RankedHost>
    pub fn snapshot(&self, host: &str) -> Option<HostReputationEntry>
    pub fn reset(&self)
    pub fn has_storage(&self) -> bool
    pub fn flush(&self)
    pub fn to_json(&self) -> String
    pub fn from_json(&self, json: &str) -> bool
    pub fn subscribe(&self) -> RankChangeReceiver
}

// Global singleton (OnceLock)
pub fn get_overlay_host_reputation_tracker() -> &'static HostReputationTracker
```

- **ReputationConfig** defaults: latency_smoothing=0.25, grace_failures=2, backoff_base_ms=1000, backoff_max_ms=60000, default_latency_ms=1500, failure_penalty_ms=400, success_bonus_ms=30
- **ReputationStorage** trait: `get/set/remove` (all `&self`) for custom persistence backends; auto-saves after each update; loads from storage on creation
- **HostReputationEntry** serializes with `serde(rename_all = "camelCase")` — JSON fields are `totalSuccesses`, `avgLatencyMs`, etc.
- **Immediate backoff** for DNS errors (ERR_NAME_NOT_RESOLVED, ENOTFOUND, getaddrinfo, Failed to fetch)
- **Scoring**: `latency + failure_penalty + backoff_penalty - success_bonus` (lower = better)
- **`rank_hosts`**: Deduplicates input hosts, filters empty strings, ties broken by original order (0.001 per position), sorts not-in-backoff first then by score then by total successes

### Rank Change Events

The tracker emits `RankChangeEvent` (over a private `tokio::sync::broadcast` channel) whenever `record_success()` or `record_failure()` causes a change in a host's computed reputation score.

```rust
pub struct RankChangeEvent {
    pub host: String,      // The host whose rank changed
    pub old_rank: f64,     // Previous score (lower = better)
    pub new_rank: f64,     // New score (lower = better)
    pub reason: String,    // Human-readable reason (e.g. "success (latency: 100ms)")
}
```

- **`subscribe()`** returns `RankChangeReceiver` (`rank_change_receiver.rs`, re-exported at `overlay::`; #843dforeign), this crate's type in the shape of `auth`'s `AppEventReceiver`: `recv().await` (`None` once the tracker is gone and the queue is empty), `try_recv()`, `missed()`, `Send`, a `Debug` printing the count alone; any executor drives `recv` (no tokio runtime needed)
- **The lag**: the channel keeps the newest 64 events; a receiver further behind reads on from the oldest kept and `missed()` counts what it passed over, the same events in the same order as tokio's `Err(RecvError::Lagged(n))` then the next read (tokio 1.54.1 `src/sync/broadcast.rs:41-52`)
- **`on_rank_change(callback)`** was removed with #843dforeign (it returned a `tokio::task::JoinHandle`, called `tokio::spawn` in a module of the wasm32 slice, and its loop ended at one lag): read the receiver on the caller's own executor. If a callback form returns, it names no foreign type (a callback and an id, the reference's listener shape, `Peer.ts:538-540`)
- Dropping all receivers is safe — send errors are silently ignored
- The reference's tracker has no subscription (`HostReputationTracker.ts:87-205` at `ts-stack@edf6e03`): the events are this crate's addition (a row of `docs/DIVERGENCES.md`)
- Pinned by `tests/overlay_rank_change_receiver_843dforeign.rs` and the tracker's four unit tests (in `host_reputation_tracker_tests.rs`); the receiver lives in its own file, put there by #843dforeign while the tracker's file was past the ratchet's 800 lines

## Historian

Traverses transaction ancestry to build chronological history. Follows `input.source_transaction` references depth first on an explicit stack (0.3.35: the recursive walk overflowed a 1 MiB stack at a few thousand links).

- **`Historian<T, C>`** - Async version with `InterpreterFn<T, C>` callback, optional caching via `tokio::sync::RwLock`, and `interpreter_version` for cache invalidation. Cache key format: `"{version}|{txid}|{ctx_key}"`. The interpreter's future is `Send` since #843 (`Pin<Box<dyn Future<Output = Option<T>> + Send>>`; the alias named no bound until then, so `build_history`'s future could not be spawned): `Box::pin(async move { .. })` over `Send` captures is written as before
- **`SyncHistorian<T, C>`** - Synchronous version with builder methods `with_debug()`, `with_version()` and `with_link_limits()`; `build_history_from_beef(beef, txid, context)` links the BEEF under those limits then walks it. Both Historians gain `with_link_limits(BeefLinkLimits)` and `build_history_from_beef`, which links an untrusted BEEF under a caller's whole-form ceiling before walking its ancestry (bsv-rs #749)

```rust
pub struct HistorianConfig<T, C> {
    pub debug: bool,
    pub history_cache: Option<SeededHashMap<String, Vec<T>>>,
    pub interpreter_version: Option<String>,       // Default: "v1"
    pub ctx_key_fn: Option<Box<dyn Fn(Option<&C>) -> String + Send + Sync>>,
}
```

Both return values in **chronological order** (oldest first) and prevent cycles via visited set. The interpreter receives `(tx, output_index, context)` and returns `Option<T>` — returning `None` skips that output.

## Admin Token Template

Create and decode SHIP/SLAP advertisement tokens using PushDrop format: since #544 the reference's five fields (protocol, identity key, domain, topic/service, signature), the decode the reference's static decode (structure, not author) and `decode_and_verify_overlay_admin_token` its author check; the legacy 4-field unsigned token is refused (`Unexpected PushDrop token field count`), as the reference refuses it, and its writer `create_overlay_admin_token`, deprecated since 0.3.7, is removed in 0.9.0 (#843).

```rust
pub fn create_signed_overlay_admin_token(private_key, protocol, domain, topic_or_service) -> LockingScript
pub fn decode_overlay_admin_token(script: &LockingScript) -> Result<OverlayAdminTokenData>
pub fn decode_and_verify_overlay_admin_token(script, expected: Option<Protocol>) -> Result<OverlayAdminTokenData>
pub fn is_overlay_admin_token(script) -> bool
pub fn is_ship_token(script) -> bool
pub fn is_slap_token(script) -> bool

pub struct OverlayAdminTokenData {
    pub protocol: Protocol,
    pub identity_key: PublicKey,
    pub domain: String,
    pub topic_or_service: String,
}
impl OverlayAdminTokenData {
    pub fn identity_key_hex(&self) -> String   // 66-char hex of compressed pubkey
}
```

## Double-Spend Retry

There are two distinct rules. The private `wallet_retry` module ports
`ts-stack@edf6e03` `overlay-tools/withDoubleSpendRetry.ts:8-165`: only structured
`WalletReviewActions` evidence qualifies; at most five attempts, with every
competing transaction read by txid from bounded BEEF and acknowledged before
another attempt. Revocation and global/local set/remove all use it. The caller
owns fresh lookup and action abort; synchronization errors keep its error
category. The five unit tests now live beside the shared rule, and the
recording-wallet integration regressions pin recovery and exhaustion.
No public item moved; `identity::double_spend` was private.

The public helper below remains the older error-text rule, with four attempts
by default and no synchronization. Its API and tests are unchanged.

Generic async retry wrapper for operations that fail due to double-spend conflicts.

```rust
pub const DEFAULT_MAX_RETRIES: u32 = 3;

pub async fn with_double_spend_retry<T, F, Fut>(
    max_retries: Option<u32>,  // None = DEFAULT_MAX_RETRIES
    operation: F,
) -> Result<T>
```

Detects double-spend errors by matching: `double spend`, `double-spend`, `txn-mempool-conflict`, `already spent`, `missing inputs`. Non-double-spend errors are returned immediately without retry.

This is not the reference's `withDoubleSpendRetry` (`ts-stack@edf6e03` `overlay-tools/withDoubleSpendRetry.ts`), which retries only a wallet's `WERR_REVIEW_ACTIONS` carrying double-spend evidence, broadcasts each competing transaction before the next attempt and makes five attempts; the identity revocation and global store now share that rule in `src/overlay/wallet_retry.rs` (#327/#340).

The local store does not retry, as the reference's does not (#340). At the
reference pin, local calls to `completeBoundAction` contain no retry, and the
Rust local store has no broadcaster. Go's `kvstore/local_kv_store.go` at
`2ca481c` also has no double-spend retry.

## Implementation Notes

### Host Discovery
1. `LookupResolver` queries SLAP trackers to find hosts advertising a service
2. Responses are admin tokens decoded and authenticated via `decode_and_verify_overlay_admin_token` (expected `SLAP`, #544), one that fails skipped
3. Results are cached with configurable TTL (default 5 minutes), an entry reused only while some host in it is not backing off (#769)
4. Additional hosts can be specified via `additional_hosts` config, admitted beside a discovery that refused with every tracker backing off (#769)

### Acknowledgment Requirements
- `require_ack_from_all_hosts`: Every interested host must acknowledge the specified topics (a host that failed acknowledged nothing)
- `require_ack_from_any_host`: One host must acknowledge (default: `All` topics; a list asks one host for every listed topic; an empty list no check)
- `require_ack_from_specific_hosts`: Per-host requirements
- A list naming a topic outside the broadcast's refuses `new`, nothing sent (lane fix-tb-acks)

### Naming Conventions
- Topics are canonical `tm_` names (Topic Manager prefix; lower-case words joined by `_`, at most 50 characters, #815)
- Services must start with `ls_` (Lookup Service prefix)

### HTTP Feature
The `http` feature enables HTTP communication via `reqwest`. Without it, facilitators return errors. Binary lookup responses use a compact format: varint outpoint count, then per-outpoint (32-byte txid + varint output index + varint context length + context bytes), followed by shared BEEF data; each output read from it carries the Atomic BEEF of its own outpoint's txid (#735's fold).

## Error Handling

Overlay operations use `Error::OverlayError(String)`, save the two HTTPS facilitators' faults of the way, which answer `Error::TransportFault { fault, status, detail }` by the one classifier since #98 (a refused connection `NeverSent`; a timeout, a body cut or never ending, a 502, 503 or 504 `MayHaveBeenReceived`; a 429, or a 503 with `Retry-After`, `RateLimited`), the detail the words the `OverlayError` carried; a status the host states (a 400, 404 or 500) and a malformed 2xx body stay `OverlayError`, and the resolver records a fault as a failed host as before (`tests/transport_fault_overlay_98.rs`); a lookup client limit reached is `Error::OverlayResourceLimit(String)`, the limit named (#775), and a host's refusal of a whole-BEEF request's form `Error::OverlayLookupRejected(String)` (#1070), both of which the resolver records for no host. The `TopicBroadcaster` returns `BroadcastResult` with error codes:

| Error Code | Description |
|------------|-------------|
| `ERR_OFF_CHAIN_VALUES` | `Transaction off-chain values must be a dense byte array.` (the reference's sentence, `SHIPBroadcaster.ts:461`, a thrown `TypeError` there; the code this crate's, #815): the transaction's `OffChainValues` metadata is present and no array of integers from 0 to 255; judged before the BEEF, nothing asked or sent |
| `ERR_BEEF_SERIALIZATION` | Transaction cannot be serialized to BEEF: the reference's sentence less its full stop, then `: ` and the writer's error (stated, #815: the reference's is the sentence alone, `:467-469`) |
| `ERR_HOST_DISCOVERY` | Failed to discover interested hosts |
| `ERR_NO_HOSTS_INTERESTED` | No hosts want the transaction |
| `ERR_ALL_HOSTS_REJECTED` | All hosts rejected the broadcast |
| `ERR_REQUIRE_ACK_FROM_ALL_HOSTS_FAILED` | `Not all hosts acknowledged the required topics.` (the reference's, `SHIPBroadcaster.ts:572`; lane fix-tb-acks) |
| `ERR_REQUIRE_ACK_FROM_ANY_HOST_FAILED` | `No host acknowledged the required topics.` (`:596`) |
| `ERR_REQUIRE_ACK_FROM_SPECIFIC_HOSTS_FAILED` | `Specific hosts did not acknowledge the required topics.` (`:615`); until lane fix-tb-acks one code, `ERR_REQUIRE_ACK_FAILED`, for all three |

## Constants

| Constant | Value | Source | Description |
|----------|-------|--------|-------------|
| `MAX_TRACKER_WAIT_TIME_MS` | 5000 | `types.rs` | SLAP tracker query timeout (ms) |
| `MAX_SHIP_QUERY_TIMEOUT_MS` | 5000 | `types.rs` | SHIP host discovery timeout (ms) |
| `DEFAULT_HOSTS_CACHE_TTL_MS` | 300000 | `types.rs` | Hosts cache TTL (5 minutes) |
| `DEFAULT_HOSTS_CACHE_MAX_ENTRIES` | 128 | `types.rs` | Max cached service entries |
| `DEFAULT_TX_MEMO_TTL_MS` | 600000 | `types.rs` | TX memoization cache TTL (10 minutes) |
| `DEFAULT_TX_MEMO_MAX_ENTRIES` | 4096 | `types.rs` | Max TX memoization cache entries |
| `DEFAULT_LOOKUP_MAX_HOSTS` | 256 | `lookup_limits.rs` | Hosts one discovery keeps and one query asks |
| `DEFAULT_LOOKUP_MAX_HOSTS_PER_TRACKER` | 64 | `lookup_limits.rs` | Hosts kept from one tracker's answer |
| `DEFAULT_LOOKUP_MAX_RESPONSE_BYTES` | 33554432 | `lookup_limits.rs` | One lookup response (32 MiB) |
| `DEFAULT_LOOKUP_MAX_TOTAL_BYTES` | 67108864 | `lookup_limits.rs` | One query's hosts, or one discovery's trackers (64 MiB) |
| `DEFAULT_LOOKUP_MAX_OUTPUTS` | 4096 | `lookup_limits.rs` | Outputs of one answer |
| `DEFAULT_MAX_RETRIES` | 3 | `retry.rs` | Double-spend retry attempts |
| `DEFAULT_OVERLAY_BROADCAST_TIMEOUT_MS` | 30000 | `mod.rs` | Broadcast facilitator `/submit` total timeout (ms, #1162) |
| `DEFAULT_BROADCAST_CHANNEL_CAPACITY` | 64 | `host_reputation_tracker.rs` | Rank change broadcast channel size |

## Related Documentation

- `../transaction/CLAUDE.md` - Transaction module (BEEF, broadcasting, `Broadcaster` trait)
- `../script/templates/CLAUDE.md` - PushDrop template (admin tokens)
- `../CLAUDE.md` - Root SDK documentation

## Open enums (#843d9)

`RequireAck`, `NetworkPreset`, `LookupAnswerType`, `LookupAnswer`: `#[non_exhaustive]` since #843d9 (#843's row 9), each defined inside `crate::util::non_exhaustive::non_exhaustive_enum!` under its public path, which writes into its doc the every-variant `compile_fail` match and its wildcard twin from the definition (`tests/arch_non_exhaustive_pins_819.rs` holds the pin, `tests/arch_non_exhaustive_843d.rs` that every `pub enum` is open or a row of `CLOSED_ENUMS`). A later variant is additive: a `match` outside the crate ends in a wildcard arm, and at a door that arm refuses, it never skips. Inside the crate the attribute binds nothing: every match under `src/` stays exhaustive, and no wildcard arm is added for it. Building a variant and serde are unchanged. `Protocol` is closed since #843's wallet shapes change (`'SHIP' | 'SLAP'`, BRC-88's two advertisements; its row of `CLOSED_ENUMS` carries the reference's lines).

## Open structs (#843's structs change)

`OutputListItem` (`OutputListItem::new(beef, output_index)`, `with_context`, `with_txid`; it gained `txid` with #735), `HostResponse` (`success`, `failure`, and a `with_` setter per field since #843's wallet shapes change, as `LookupLimits` and `LookupRequestOptions` have: the census's list of structs excused a setter is gone) and `RankChangeEvent` (`RankChangeEvent::new(host, old_rank, new_rank, reason)`; declared in `rank_change_receiver.rs` since, the tracker's file only shrinking; `overlay::RankChangeEvent` and `overlay::host_reputation_tracker::RankChangeEvent` as before) are `#[non_exhaustive]` since #843's structs change (the decisions of 2026-11-17 recorded on #843), each pinned by its `compile_fail` doc test and `assert_no_drop!`; their JSON and wire bytes are unchanged. Literal on purpose (rows of the census's `Literal` class): `ServiceMetadata` (a consumer builds 62 by literal) and `OverlayAdminTokenData` (the advertisement token's four data fields). `Protocol` stands beside `wallet::Protocol` on purpose (its rustdoc, its census row and its row of `KEPT` in `tests/arch_one_public_name_843.rs` say why); it is closed.

## Parse budget at the facilitator, historian and competing-evidence read (#1390)

The default `HttpsOverlayLookupFacilitator` carries a `beef_parse_budget` (bsv-rs#1244) the resolver sets from `LookupResolverConfig` when it builds the default facilitator; it is forwarded through `parse_binary_lookup_response` (now in `facilitators/binary_answer.rs` beside `atomic_outputs`) to `Beef::from_binary_with_parse_budget`. `Historian` and `SyncHistorian` each take `with_beef_parse_budget`, and `wallet_retry::with_wallet_double_spend_retry` carries one for the competing double-spend evidence read; all three read through the new `Transaction::from_beef_with_limits_and_parse_budget`, which carries the `BeefLinkLimits` link bound and the parse budget together. Unbounded by default.
