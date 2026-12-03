# #843: the 57 all-public structs no decision covered, each given a class

Built on `c9c74c7d` (pull request #1014 carried onto beta `4c5454be`), then restacked onto beta `268a38f3` once #1014 had landed. One commit. A break of the 0.9.0 cut.

## What was decided

`tests/arch_non_exhaustive_843d.rs` held 57 all-public structs as `Unruled` (`UNRULED_LEN`): no class held them and no decision named them. The decisions of 2026-11-17 recorded on #843 (on three design reads and three audits of the whole public surface; issue #843's comment of that day) decide them:

- (a) a struct is OPEN (`#[non_exhaustive]`, a `new(<required>)` and a `with_<field>` per optional field, pinned as #819's pins are) when it is a context or parameter block, a configuration, or a result this crate produces; it is LITERAL ON PURPOSE when its fields are a wire or byte format, when it is a value type, or when a caller must build it to call a public door;
- (b) twenty named OPEN, (c) the named LITERAL ones, (d) rule (a) for a struct the three reads class differently and (b) and (c) do not name;
- (e) `wallet::Certificate` removed, (f) the identity module's `IdentityCertificate` and `CertifierInfo` unified into the wallet's, (g) `Network` and `Protocol` declared twice on purpose and said so, (h) six structs the decisions did not name, classed by THIS change by rule (a), the method the decisions use for their siblings (the section "Rule (a), the six this change classes" says each in one line, and `CLASSED_HERE` in `tests/arch_non_exhaustive_843d.rs` holds them): the registry's three results open, both `BroadcastSuccess` and `Utxo` literal; and `SimpleUtxo`, documented for testing yet a public `TransactionOutputContext` value, which the open-or-literal method did not settle, LITERAL by the decision of 2026-11-30 (an output's amount and locking script, which a caller builds as its own `TransactionOutputContext`).

A consumer that imports the crate under a Cargo rename rather than `bsv_rs` is not reached by this `git grep`, so its usage counts read as 0 here; the consumer figures are an undercount by that much.

## The table

Literal sites are `git grep` counts of `Name {` (a tuple struct's `Name(`) at the base, declarations and comments set aside: an upper bound, since a same-named type of another module or of a consumer's own counts too. "This crate" is `tests/`, `benches/`, `examples/`, `fuzz/` and `README.md`; the consumers are the eight trees read on 2026-11-17, read only in files that name `bsv_rs` (each pins a release of its own; two hold no `.rs` file naming `bsv_rs`). A consumer cell gives the sites and the number of consumers holding them.

| # | Struct | Class | What decides it; its door | This crate | Consumers |
|---|---|---|---|---:|---|
| 1 | `Response` (`auth/clients/response.rs`) | OPEN | (b), named: a result this crate produces; `Response::new(status, headers, body)` | 1 | 1 (one consumer) |
| 2 | `HttpRequest` (`auth/transports/http.rs`) | LITERAL | (c), named: the BRC-104 request frame, a caller builds it | 19 | 7 (two consumers) |
| 3 | `HttpResponse` (`auth/transports/http.rs`) | LITERAL | (c), named: the BRC-104 response frame, a caller builds it | 10 | 2 (one consumer) |
| 4 | `AppEvent` (`auth/transports/socketio/mod.rs`) | OPEN | (b), named: a result this crate produces; `AppEvent::new(sender, event_name, data)`; declared in `socketio/app_event.rs` since | 1 | 0 |
| 5 | `HeaderLink` (`block/difficulty.rs`) | LITERAL | (c), named: a block value | 1 | 0 |
| 6 | `BlockHeader` (`block/header.rs`) | LITERAL | (c), named: a block value (the 80-byte header) | 0 | 37 (two consumers) |
| 7 | `MerkleRoot` (`block/merkle.rs`) | LITERAL | (c), named: a block value | 4 | 0 |
| 8 | `CompactTarget` (`block/target.rs`) | LITERAL | (c), named: a block value | 1 | 0 |
| 9 | `IdentityResolutionResult` (`identity/types.rs`) | OPEN | (b), named: a result this crate produces; `IdentityResolutionResult::new(identity, certificates)` | 0 | 0 |
| 10 | `CertifierInfo` (`identity/types.rs`) | UNIFIED | (f): gone, `identity::IdentityCertifier` is the wallet's type re-exported | 2 | 0 |
| 11 | `BroadcastSuccess` (`identity/types.rs`) | LITERAL | (h), this change by rule (a): a value, a broadcast's txid and its node message, carried in a definition result | 6 | 0 |
| 12 | `KVStoreContext` (`kvstore/interpreter.rs`) | OPEN | (b), named: a context block; gains `controller`; `KVStoreContext::new(key, protocol_id, controller)` | 0 | 0 |
| 13 | `KVStoreFields` (`kvstore/interpreter.rs`) | LITERAL | (d) by rule (a): its fields are the token's fields by position (a wire format) | 8 | 0 |
| 14 | `RankChangeEvent` (`overlay/host_reputation_tracker.rs`) | OPEN | (b), named: a result this crate produces; `RankChangeEvent::new(host, old_rank, new_rank, reason)`; declared in `rank_change_receiver.rs` since | 0 | 0 |
| 15 | `OverlayAdminTokenData` (`overlay/overlay_admin_token_template.rs`) | LITERAL | (d) by rule (a): its fields are the advertisement token's four data fields (a wire format) | 0 | 0 |
| 16 | `OutputListItem` (`overlay/types.rs`) | OPEN | (b), named: a record that grew (`txid`, #735); `OutputListItem::new(beef, output_index)`, `with_context`, `with_txid` | 49 | 10 (two consumers) |
| 17 | `HostResponse` (`overlay/types.rs`) | OPEN | (b), named: a result this crate produces; `HostResponse::success(host, steak)`, `failure(host, error)` (an `ASSIGNED` row) | 0 | 0 |
| 18 | `ServiceMetadata` (`overlay/types.rs`) | LITERAL | (c), named: a consumer builds 62 by literal | 1 | 62 (one consumer) |
| 19 | `SchnorrProof` (`primitives/bsv/schnorr.rs`) | LITERAL | (d) by rule (a): a value type (R, S', z); a verifier builds it for `verify_proof` | 0 | 0 |
| 20 | `TxInput` (`primitives/bsv/sighash.rs`) | LITERAL | (c), named: a serialized input; callers build it for `SighashParams` | 20 | 11 (four consumers) |
| 21 | `TxOutput` (`primitives/bsv/sighash.rs`) | LITERAL | (c), named: a serialized output; callers build it for `SighashParams` | 40 | 11 (four consumers) |
| 22 | `RawTransaction` (`primitives/bsv/sighash.rs`) | LITERAL | (c), named: a serialized transaction | 0 | 0 |
| 23 | `RegisterDefinitionResult` (`registry/types.rs`) | OPEN | (h), this change by rule (a): a result this crate produces; `RegisterDefinitionResult::new()`, `with_success`, `with_failure` | 2 | 0 |
| 24 | `BroadcastSuccess` (`registry/types.rs`) | LITERAL | (h), this change by rule (a): a value, a broadcast's txid and its node message, carried in a definition result | 6 | 0 |
| 25 | `RevokeDefinitionResult` (`registry/types.rs`) | OPEN | (h), this change by rule (a): a result this crate produces; `RevokeDefinitionResult::new()`, `with_success`, `with_failure` | 2 | 0 |
| 26 | `UpdateDefinitionResult` (`registry/types.rs`) | OPEN | (h), this change by rule (a): a result this crate produces; `UpdateDefinitionResult::new()`, `with_success`, `with_failure` | 2 | 0 |
| 27 | `ScriptResourceLimit` (`script/evaluation_error.rs`) | OPEN | (b), named: a record that grew (`work_spent`); `ScriptResourceLimit::new(resource, limit, attempted)`, `with_work_spent` (both `const`) | 18 | 1 (one consumer) |
| 28 | `SigningContext` (`script/template.rs`) | OPEN | (b), named: a context block that grew (`script_code`); `SigningContext::new(..)`, `with_script_code` (as before) | 0 | 0 |
| 29 | `Multisig` (`script/templates/multisig.rs`) | LITERAL | (d) by rule (a): a value type, the template is its threshold | 0 | 0 |
| 30 | `SimpleUtxo` (`script/transaction.rs`) | LITERAL | (h), the decision of 2026-11-30: a value, an output's amount and locking script, which a caller builds as its own `TransactionOutputContext` | 1 | 0 |
| 31 | `UploadMetadata` (`storage/types.rs`) | OPEN | (d) by rule (a): a result this crate produces from a server's JSON, no reference record, no literal site; `UploadMetadata::new(uhrp_url, expiry_time)` | 0 | 0 |
| 32 | `SortResult` (`transaction/beef.rs`) | OPEN | (b), named: a result this crate produces; `SortResult::new()` and five `with_` setters | 0 | 0 |
| 33 | `BeefValidationResult` (`transaction/beef.rs`) | OPEN | (b), named: a result this crate produces; `BeefValidationResult::new(valid, roots)` | 0 | 0 |
| 34 | `Refusal` (`transaction/beef_stream.rs`) | OPEN | (b), named; `Refusal::new(offset, reason)` (public since) | 0 | 1 (one consumer) |
| 35 | `Leaf` (`transaction/beef_stream.rs`) | LITERAL | (c), named: a caller builds it for the public `fold_bump` | 0 | 0 |
| 36 | `Bump` (`transaction/beef_stream.rs`) | LITERAL | (c), named: a caller builds it for the public `fold_bump` | 0 | 0 |
| 37 | `InputRef` (`transaction/beef_stream.rs`) | LITERAL | (c), named: a caller builds it for the public `fold` | 0 | 0 |
| 38 | `OutputRef` (`transaction/beef_stream.rs`) | LITERAL | (c), named: a caller builds it for the public `fold` | 0 | 0 |
| 39 | `TxBody` (`transaction/beef_stream.rs`) | LITERAL | (c), named: a caller builds it for the public `fold` | 0 | 0 |
| 40 | `ChainTip` (`transaction/beef_stream.rs`) | OPEN | (b), named: a context block; keeps `genesis_height` (read by the default doors); `ChainTip::new(height, median_time_past)`, `with_genesis_height`, `with_csv_height`, `with_next_block_time` (all `const`); declared in `beef_stream/tip.rs` since | 9 | 5 (one consumer) |
| 41 | `HeadersFn` (`transaction/beef_stream.rs`) | LITERAL | (c), named: a callback newtype | 7 | 0 |
| 42 | `AlwaysValidChainTracker` (`transaction/chain_tracker.rs`) | OPEN | (d) by rule (a): a configuration (a configured double; its sibling mock grew a field, #218); `AlwaysValidChainTracker::new(height)` (as before) | 0 | 0 |
| 43 | `Utxo` (`transaction/input.rs`) | LITERAL | (h), this change by rule (a): a value a caller builds for `add_inputs_from_utxos` (a txid, output index, amount and locking script) | 2 | 0 |
| 44 | `ScriptOffsets` (`transaction/transaction.rs`) | LITERAL | (d) by rule (a): a value type, the reference's `parseScriptOffsets` answer | 0 | 0 |
| 45 | `ScriptOffset` (`transaction/transaction.rs`) | LITERAL | (d) by rule (a): a value type (index, offset, length) | 0 | 0 |
| 46 | `TransactionParts` (`transaction/transaction/fields.rs`) | LITERAL | (d) by rule (a): a caller builds it to call `Transaction::from_parts` | 6 | 0 |
| 47 | `TransactionPartsMut` (`transaction/transaction/fields.rs`) | LITERAL | (d) by rule (a): a transaction's six fields lent at once, the same six as `TransactionParts` | 0 | 0 |
| 48 | `ReviewActionsRefusal` (`wallet/review_actions.rs`) | OPEN | (b), named: a record that grew (four members, #339); `new`, `with_members` (as before) and five `with_` setters | 0 | 0 |
| 49 | `Protocol` (`wallet/types.rs`) | LITERAL | (g): a value type (the `WalletProtocol` pair); declared beside `overlay::Protocol` on purpose | 1 | 12 (two consumers) |
| 50 | `Outpoint` (`wallet/types.rs`) | LITERAL | (c), named: a value type | 2 | 62 (two consumers) |
| 51 | `Certificate` (`wallet/types.rs`) | REMOVED | (e): no user; `auth::Certificate::to_wallet_certificate` returns `WalletCertificate` | 1 | 6 (one consumer) |
| 52 | `CreateActionInputRaw` (`wallet/validation.rs`) | OPEN | (b), named: a validation input; `new(outpoint, input_description)` and three `with_` setters; declared in `validation/raw.rs` since | 1 | 0 |
| 53 | `CreateActionOutputRaw` (`wallet/validation.rs`) | OPEN | (b), named: a validation input; `new(locking_script, satoshis, output_description)` and three `with_` setters | 1 | 0 |
| 54 | `CreateActionOptionsRaw` (`wallet/validation.rs`) | OPEN | (b), named: a validation input; gains `trust_self`; `new()` and nine `with_` setters | 0 | 0 |
| 55 | `CreateActionArgsRaw` (`wallet/validation.rs`) | OPEN | (b), named: a validation input; `new(description)` and seven `with_` setters | 1 | 0 |
| 56 | `SignActionSpendRaw` (`wallet/validation.rs`) | OPEN | (b), named: a validation input; `new(unlocking_script)`, `with_sequence_number` | 0 | 0 |
| 57 | `ValidSignActionSpend` (`wallet/validation.rs`) | LITERAL | (d) by rule (a): a value type, the validated form of the reference's `SignActionSpend` | 0 | 0 |

Not one of the 57, opened by the same decision (b):

| | Struct | Class | What decides it; its door | This crate | Consumers |
|---|---|---|---|---:|---|
| + | `ScriptEvaluationError` (`script/evaluation_error.rs`) | OPEN | (b), named (a `Record` row until now, not one of the 57): a record that grew (`resource_limit`, 0.3.23); `ScriptEvaluationError::new(..)`, `with_resource_limit` (as before) | 3 | 0 |

Totals over the 57: 24 OPEN, 31 LITERAL, 1 REMOVED, 1 UNIFIED. With `ScriptEvaluationError`, 25 structs take `#[non_exhaustive]` in this commit (34 to 59 attributed on beta `268a38f3`, 16 to 41 where the change was built; 221 to 218 all-public structs under `src/`, the removed `wallet::Certificate`, the unified `CertifierInfo` and the identity module's own `IdentityCertificate`, now crate-private, leaving the scan).

## Rule (d), one line each

The three reads agree on none of these eleven by name in the reports read (the api and parity reads class every one literal but `ValidSignActionSpend`, which the api read left to an additive door; the callers read opens the configurations and the results among them), so rule (a) decides:

- `KVStoreFields`: LITERAL. Its fields are the token's fields by position (protocol 0, key 1, value 2, controller 3, tags 4, the signature last) and its locking key: a wire format.
- `OverlayAdminTokenData`: LITERAL. Its fields are the advertisement token's four data fields, as the reference's `decodeAdvertisement` returns them: a wire format.
- `SchnorrProof`: LITERAL. A value: the proof's three members, which a verifier builds from received bytes to call `verify_proof`.
- `Multisig`: LITERAL. A value: the template is its threshold, as the `Record` rows `RPuzzle` and `PushDrop` are their members.
- `ScriptOffsets`, `ScriptOffset`: LITERAL. Values: the reference's `parseScriptOffsets` answer is its two lists of (index, offset, length).
- `TransactionParts`: LITERAL. A caller builds it to call `Transaction::from_parts`. `TransactionPartsMut`: LITERAL, the same six fields lent at once.
- `ValidSignActionSpend`: LITERAL. A value: the validated form of the reference's `SignActionSpend`, beside the `ValidCreateAction*` `Record` rows.
- `UploadMetadata`: OPEN. A result this crate produces from a storage server's JSON answer; the reference types that answer nowhere (`listUploads` returns its server's objects), no caller builds one (0 literal sites), and a JSON record gains members as `OutputListItem` did.
- `AlwaysValidChainTracker`: OPEN. A configuration: a double configured by its height (its sibling `MockChainTracker` gained its tip field with #218); `new(height)` stood already.

## Rule (a), the six this change classes

The decisions of 2026-11-17 name none of these six; this change classes each by their rule (a), one line each (the same lines are `CLASSED_HERE`, held by `the_six_this_change_classed_hold_their_class_843`):

- `RegisterDefinitionResult`: OPEN. A result this crate produces (`register_definition`'s answer).
- `RevokeDefinitionResult`: OPEN. A result this crate produces (`revoke_own_registry_entry`'s answer).
- `UpdateDefinitionResult`: OPEN. A result this crate produces (`update_definition`'s answer).
- `BroadcastSuccess` (`identity/types.rs`): LITERAL. A value type: a broadcast's txid and its node message.
- `BroadcastSuccess` (`registry/types.rs`): LITERAL. A value type: a broadcast's txid and its node message.
- `Utxo` (`transaction/input.rs`): LITERAL. A caller builds it to call a public door, `add_inputs_from_utxos`.

## Read before you rely on it: what moved besides shapes

1. **`ChainTip` keeps its network's Genesis height, read by the default doors, now behind a constructor.** The field was deprecated by #451 (`0.9.0-beta.4`); this change keeps it, because the default doors that prove a coin's height read it to judge a coin proven below it by the rules of its era (GHSA-h4m7-c6p8-725m), so a chain whose Genesis height is not mainnet's is judged by its own. Three doors read it: the streaming fold's P2SH-output refusal (`beef_stream.rs`), the reader's `before_genesis` (`beef_stream/spends.rs`) and the whole-transaction verifier's `genesis_height` (`verify.rs`, which asks the tracker's `mining_tip` once for it). Each reads the tip's `genesis_height`, mainnet's 620,538 with no tip, as before. `ChainTip::new(height, median_time_past)` sets mainnet's; `with_genesis_height(h)` names another chain's. On mainnet nothing moves. A caller on another chain names its Genesis height in its tip through `with_genesis_height`, or supplies its `ChainParams` at a door that takes them (`verify_with_chain_params*`, `StreamVerifier::with_chain_params`, `AsyncStreamVerifier::with_chain_params`, `verify_stream_two_pass_with_chain_params`), which judge under the chain's word and decline a coin from before the chain's own Genesis.
2. **`KVStoreContext` carries the controller and the interpreter matches it**, as the reference's does (`kvStoreInterpreter.ts:6-10,39-46`): `new(key, protocol_id, controller)`; a context of another controller reads no value; `cache_key()` holds all three members. The global store's history walk hands the entry's controller, as the reference hands its historian. A `None` context still reads any token (this crate's own door; stated).
3. **`IdentityClient::parse_identity` takes the wallet's record**, and `auth::Certificate::to_wallet_certificate` returns `WalletCertificate` (text members), `wallet::Certificate` being gone.
4. **`CreateActionOptionsRaw` gains `trust_self`** (text, absent or `known`, refused otherwise in the reference's words) and `ValidCreateActionOptions` carries it as `Option<TrustSelf>`: a field added to a `Record` row built by literal (one migration line).
5. **`assert_no_drop!` reads its name as a type** (`$name:ty`), so a struct generic over a lifetime is pinned at `'static` (`SigningContext<'static>`): an identifier with type arguments could name no lifetime. One arm still; `MACRO_FILE_DIGEST` moved with it.

## RED before the change (root rule 2)

Scratch copies with their own target dir, never a checkout of a dirty tree; removed after.

| What | On | Result |
|---|---|---|
| `tests/arch_non_exhaustive_843d.rs` overlaid | a copy of `c9c74c7d` | 2 of 9 failed: `every_all_public_struct_is_attributed_or_listed_843d8a` naming, on the earlier head (before the registry's three results were classed), exactly the 22 structs to open and the three that go (`CertifierInfo`, the identity module's `IdentityCertificate`, `wallet::Certificate`); `the_scan_reads_every_form_by_name_843d8a`, 220 where 217 (on that earlier head; 25 to open and 221 where 218 at this head, as `tests/CLAUDE.md`'s row states) |
| the 22 `compile_fail` pins and `assert_no_drop!` | a copy of the tip less the 22 `#[non_exhaustive]` lines | `cargo test --doc --all-features`: 477 passed, 22 failed, the 22 pinned blocks by name (each literal builds without the attribute) |
| `tests/open_structs_843.rs` | a copy of `c9c74c7d` | does not compile (E0599: no `new` on `ChainTip`, `SortResult`, `ScriptResourceLimit`, `OutputListItem`, `CreateActionOptionsRaw`, no `with_message`; E0609: no `trust_self`; E0308) |
| `tests/kvstore_context_controller_843.rs` | a copy of `c9c74c7d` | does not compile (E0061, `new` takes two arguments; E0609, no `controller`) |
| the same file | a copy of the tip with the controller taken out of the interpreter's match | 2 of 2 failed, `left: Some("one")`, `right: None` |
| `the_history_walk_keeps_to_the_entrys_controller_843` (unit) | the same copy, the controller taken out of the walk | failed, `left: ["theirs", "old", "new"]`, `right: ["old", "new"]` |
| `tests/identity_parse_identity_843.rs` | a copy of `c9c74c7d` | does not compile (E0308, the door took the identity module's record; E0425, no `identity::IdentityCertifier`) |
| `ChainTip`'s existing tests | carried to `ChainTip::new` | eight integration files and two unit modules; the same values through the constructor and its setters, a Genesis height other than mainnet's through `with_genesis_height` (the next section) |

## Tests restated

Said here because "no assertion changed" cannot hold for all of them:

- `tests/pre_genesis_coin_rules.rs`: `a_test_chain_names_its_genesis_height_by_its_tip_h4m7` keeps its cells, the tip built by `ChainTip::new` and `with_genesis_height`; beside it `a_test_chain_names_its_genesis_height_by_its_chain_parameters_h4m7` (refused at the seven default doors with mainnet's tip and with none; at the six doors that take chain parameters valid with Genesis at 1 or 800, not judged with Genesis at 801) and the per-door `a_band_coin_is_judged_before_genesis_under_a_higher_tip_*_h4m7` (a coin above mainnet's Genesis and below a tip's higher one judged before Genesis at every default door, kept after Genesis under a mainnet tip). `a_child_held_for_its_parent_is_judged_by_its_coins_era_h4m7` keeps its three tip cells and adds the held 521-byte push under parameters naming Genesis at 1, valid at the three readers that take them.
- `tests/beef_not_judged_452.rs`, `tests/beef_stream.rs`, `tests/beef_stream_603_s2.rs`, `tests/script_word_for_input_520.rs` and the stream's unit tests: each tip literal becomes `ChainTip::new` and the setters with the same values, its Genesis height through `with_genesis_height` where it was not mainnet's.
- Removed with their types: `a_wallet_certificate_subject_or_certifier_in_a_lenient_form_is_refused_498`; the `wallet::Certificate` cell of `tests/wallet_certificate_field_order_385.rs`; `test_certifier_info_default` three times (`tests/identity_tests.rs`, `src/identity/types_tests.rs`, `src/identity/client.rs`).
- `tests/auth_integration_tests.rs`: four conversion tests assert text where they asserted keys, bytes and options.
- `tests/verify_input_door_fold_855.rs`: its two exhaustive destructures (one row per field, held by the build) cannot be written outside the crate any more; the rows are held by `same_evaluation`'s destructure in the source and by `declared_resource_fields`, a read of `ScriptResourceLimit`'s declaration.

## What the reads said that this change did not follow

- The parity read's `ChainTip::new(height, median_time_past, csv_height)`: the decision is `new(height, median_time_past)` plus setters; `new` takes mainnet's CSV height, as the default path takes mainnet's Genesis.
- The parity read's "a produced-only result gets an `ASSIGNED` row": rule (a) asks a constructor, so each result has one (a test double builds it); `HostResponse` alone is an `ASSIGNED` row, its `success` and `failure` being its two valid states.
- The parity read's opening of both `BroadcastSuccess` and `ServiceMetadata`, and its literal `Refusal`: (h), (c) and (b) decide otherwise (its opening of the registry's three results is followed, (h)). Its `wallet::Certificate` deprecated after the cut: (e) removes it.
- The api read's "the `*Raw` family additive after the cut" and its literal `SortResult`, `BeefValidationResult`, `ReviewActionsRefusal`, `OutputListItem`, `ScriptResourceLimit`: (b) opens them.
- The callers read's open `Multisig`, `Utxo` and `SimpleUtxo` and its literal raw arguments: (d), (h) and (b).
- The audits' open stream element records (`Bump`, `TxBody`, `Leaf`, `InputRef`, `OutputRef`; item 4 of the decisions as posted on #843 lists them too): (c) and the posted item 3 (#1033) keep them literal, and this change follows those.
- The skeptic audit's additive controller door for `KVStoreContext`: (b) puts the controller in the cut.

## The consumers, counted, not changed

By `git grep` on the trees read (none compiled: each pins a release whose tree differs from this base for other reasons too):

| Consumer | Lines that stop compiling | The fix per kind of site |
|---|---|---|
| one | `ChainTip` literals, 10 at most; `OutputListItem` literals, 5; `ScriptResourceLimit` literal, 1; `to_wallet_certificate`, 1 (whose readers take text now) | `ChainTip::new(height, median_time_past)` with `.with_csv_height(..)`, `.with_next_block_time(..)`, and `.with_genesis_height(..)` where a tip named a chain's own, or the chain's `ChainParams` at a door that takes them; `OutputListItem::new(beef, output_index)`; `ScriptResourceLimit::new(resource, limit, attempted)`; the wallet record's text members |
| another | `OutputListItem` literals, 4; `Refusal` literal, 1 | `OutputListItem::new(beef, output_index)` with `.with_context(..)`, `.with_txid(..)`; `Refusal::new(offset, reason)` |
| the other six | 0 | none (no site of an opened or removed item; two hold no `.rs` file naming `bsv_rs`) |

No consumer names `KVStoreContext`, `KVStoreInterpreter`, `identity::CertifierInfo`, `identity::IdentityCertificate`, `wallet::Certificate`, `parse_identity` or a raw action record.

## Found on the way, outside this change

- `GlobalKVStore`'s query reads its subject with `Transaction::from_beef_subject` (no ancestry linked, #749's fold2), and its history walk follows `source_transaction` links, so with `with_history(true)` the walk reaches the subject alone at that door. Read in the code, not run. The controller match of the walk is pinned at the function for that reason.
- `IdentityClient::parse_identity` reads the wallet's record as it came and shows a short subject whole: stated in the root list with this change, older than it.

## The gate

On the commit's tree over beta `49e2e4d1` (rustc 1.100.1; the ratchet and the semver tool on their pinned 1.95.0):

| Gate | Result |
|---|---|
| Rustfmt, the lint job's three lines | pass, pass, pass |
| Clippy `--all-targets --all-features -- -D warnings`, then the twelve slices | pass; 12 of 12 pass |
| `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features` | pass |
| Unit (`cargo test --lib --features "full,http"`) | 2,029 passed, 0 failed, 4 ignored |
| Integration (`--features "full,http,websocket"`, the 513 files in six shards) | 4,857 passed, 1 failed, 36 ignored: the one failure `conformance_scripts_evaluation`, which read a sibling corpus at `ts-stack@edf6e03` (5,116 vectors) where CI reads `57c5f130` (5,122); with no corpus the file passes 4 of 4 |
| `memory_profiling` (`--all-features`, one process per test) | 16 passed |
| `wire_tracing_sink`, `wire_error_frames`, `fixtures_replay` (`--all-features`) | 20 passed |
| Doc tests (`cargo test --doc --all-features`) and the doc pins' reader | 582 passed, 124 ignored; 1 passed (102 pinned types, each block ran) |
| `arch_*`, `fixtures_replay`, `readme_examples` (`--features "full,http"`) | 298 passed, 1 ignored |
| `cargo build --examples --all-features`; the wasm32 slice | builds; builds |
| `cargo semver-checks` 0.51.0, `check-release --baseline-rev 49e2e4d1 --all-features --release-type minor` | 202 checks, 197 pass, 5 fail, each the break meant: `struct_marked_non_exhaustive` (the 25), `method_parameter_count_changed` (`KVStoreContext::new`), `struct_missing` (`identity::CertifierInfo`, `wallet::Certificate`), `inherent_method_missing` (the identity record's four helpers), `constructible_struct_adds_field` (`ValidCreateActionOptions::trust_self`) |
| Ratchet (`tools/ratchet/run --check --against origin/beta`) | all 7 counters, oversized-file limits and mutation floors pass: pedantic warnings 2,627, duplicate windows 7,175, 29 files over 800 lines |
| Rows: `rows_from_sources.py --check`; `test_rows_from_sources.py` | 0 refusals; OK |
| `mutants_entries.py` and its tests | 28 entries, each one listed mutant (two re-pointed by `--fix` for the lines this change moves); OK |
| The fuzz crate (`cargo +nightly check --manifest-path fuzz/Cargo.toml --bins`) and `fuzz/corpus-gen` | compile |

Not run here: a Linux or Windows cell, `cargo fuzz run` (no parser changed), the nightly's mutants.

## Restacked onto beta

After #1014 landed (its landed form changed words alone against the carry this change stood on), this commit was moved onto beta `49e2e4d1`. Beta's newer uses of what it changes, converted as their siblings are: `SortResult`'s setters take `Vec<Txid>` (beta's `Txid` lists), `ReviewActionsRefusal::with_txid` a `Txid`, `tests/open_structs_843.rs` builds its txids as `Txid`s, an `OutputListItem` literal in `tests/send_rule_843.rs`, two `CreateActionOptionsRaw` literals in `tests/support/wallet_txid_843w1.rs`; the W1 vector's `wallet Certificate.revocationOutpoint` cells, a type this change removes, are set aside by `tests/wallet_txid_wires_843w1.rs` (`DOORS_GONE`, each required present, the vector unchanged) and their two tests in `tests/wallet_txid_json_843w1.rs` go with the type.
