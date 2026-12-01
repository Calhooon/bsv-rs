# #843: the removals of the 0.9.0 cut

The record of the 0.9.0 cut's removals: what left, what is hidden, what stays, the tests that pin it, and the machines that hold the KVStore token reader's refusals at their edges. The decisions it rests on are recorded on #843: of 2026-11-17 (the cut makes every break that should happen; a public item that stays through the freeze stays for the whole 0.9 line; the long-deprecated doors and the public items nothing uses leave) and of 2026-11-15 (the mode helpers no wire call carries leave). Measured first on `4c5454be`, then carried onto the tree this commit stands on (the last section).

## What left, what is hidden, what stays

| Item | State | What to call instead |
|---|---|---|
| `Beef::from_binary_with_limits`, `transaction::BeefLimits` (deprecated since 0.4.0) | removed | `Beef::from_binary`; `beef_stream::verify_stream` for a stranger's BEEF |
| `overlay::create_overlay_admin_token` (deprecated since 0.3.7) | removed | `create_signed_overlay_admin_token` |
| `KVStoreInterpreter::verify_signature_legacy` (deprecated), `src/kvstore/legacy_signature.rs` | removed | `extract_fields` then `verify_signature` |
| `Error::HmacMinimalLengthKey` (never emitted since 0.9.0-beta.4, in no stable release) | removed | `Error::HmacLegacyKey` |
| `script::transaction`: `TransactionInputContext`, `TransactionOutputContext`, `TransactionContext`, `SpendValidation`, `UtxoProvider`, `SimpleUtxo` | removed | `Transaction`'s accessors, `Transaction::verify`, `transaction::verify_input` |
| `wallet::wire::status_codes`, `wallet::wire::counterparty_codes` | `pub(crate)`, read by the codec and `flags.rs` | the bytes |
| `WireWriter::write_query_mode`, `write_output_include`, `write_optional_output_include`; `WireReader::read_query_mode`, `read_output_include`, `read_optional_output_include` | removed | `write_optional_query_mode` / `read_optional_query_mode` for listActions; listOutputs' `include` is the transceiver's |
| `wallet::wire::{WireReader, WireWriter}` | `#[doc(hidden)]`, no part of the public contract | `WalletWireTransceiver`, `WalletWireProcessor` |

Every `#[deprecated]` item of the base was read (`git grep '#\[deprecated' -- src`, eleven attributes):

| Deprecated item | Note | Verdict |
|---|---|---|
| `Beef::from_binary_with_limits` | since 0.4.0, "the limits no longer refuse anything" | removed |
| `create_overlay_admin_token` | since 0.3.7, "Use `create_signed_overlay_admin_token` instead" | removed |
| `KVStoreInterpreter::verify_signature_legacy` | "A signature verdict alone, for a token in the key-bound form only" | removed |
| `ChainTip::genesis_height` | since 0.9.0-beta.4, "until its removal at the next api-break" | settled before this cut by #843's structs change: it keeps its network's Genesis height behind `ChainTip::new` and `with_genesis_height`, no longer deprecated |
| `BeefTx::tx_mut` | "use Beef::edit_tx" | removed before this cut by #843b (the rows change) |
| `ArcConfig`, `ArcBroadcaster`, `ArcBroadcaster::new`, `ArcBroadcaster::with_config` | since 0.9.0, "ARC is deprecated; ARCade is the standard" | kept: deprecated on this prerelease line alone, undeprecated on the stable line; no removal promised |
| `DEFAULT_POLICY_URL`, `LivePolicy::new` | since 0.9.0, the same | kept, as above |

The stable line's 0.8.10 and 0.8.11 entries were read for each removed name (`origin/main`'s `CHANGELOG.md`): 0.8.10 names `verify_signature_legacy` as "the deprecated" door among those it fixed and tells no caller to use it; it tells a caller of `create_overlay_admin_token` to write with `create_signed_overlay_admin_token`; 0.8.11's doors `from_beef_with_limits` and `BeefLinkLimits` are other items than `from_binary_with_limits` and `BeefLimits`, and stay.


Not this change's, met and left: the four public serde helper modules of `wallet::types` (`hex_bytes`, `hex_bytes_option`, `hex_txid`, `hex_txid_vec_option`), the linkage types of row 4, the one broadcast answer type.

## The pin

`tests/arch_removed_names_843.rs`, two tests; RED on a scratch copy of `4c5454be` with the file overlaid (`cargo test --test arch_removed_names_843`: 1 passed, 1 failed, the failure naming every removed name at its line, `src/script/mod.rs:83`, `src/script/transaction.rs`, `src/wallet/wire/mod.rs:94` unhidden, `:660` and `:670` not `pub(crate)`, the module docs without the sentence); green on the tip.

## The dependents, counted, not changed

A search (`git grep -nE` over `*.rs`) of every removed and hidden name in the repositories `docs/DEPENDENTS.md` lists, at their checked-out heads: no use of a removed name (seventeen, and the two code modules); `WireReader` no use; `WireWriter` one site in one test of one dependent, which calls none of the six removed methods and compiles unchanged. The other hits are each dependent's own items of the same names (a `BeefLimits` of its own, a `status_codes` module of its own, test names, a string in a list of names its own source must not hold).

## The break, as the tool prints it

`cargo semver-checks check-release --baseline-rev <base> --all-features --release-type minor` (0.51.0), against the base this commit is tested on: 202 checks, 194 pass, 8 fail, 58 skip: `enum_variant_missing`, `function_missing`, `inherent_method_missing`, `module_missing`, `pub_module_level_const_missing`, `struct_missing`, `struct_now_doc_hidden`, `trait_missing`, each naming an item of the table above and nothing else (the same eight against `4c5454be`). The six codec methods are named by no lint (the tool does not read the methods of a type that is now hidden). The pull request needs the `api-break` label (`tests/arch_ci_semver_holds_beta_886.rs`).

## What the removed tests pinned, kept pinned

Every test that left with a removed or hidden item was read for the door it judged.

| Removed item | Tests that went | What each pinned | At a door that stays |
|---|---:|---|---|
| `verify_signature_legacy` | 13 | the shared derivation (`token_derivation.rs`) and the signature | ported now (5, as 4 tests in `tests/kvstore_key_bound_signature.rs`): the noncanonical protocol field, a token changed in one respect (and the four- and seven-field counts with it), the controller field naming another key, the recorded tokens; pinned elsewhere (5): a forged signature and no signature (`test_verify_signature_invalid`, `_missing`, `_empty` in `src/kvstore/interpreter.rs`), an empty value (`tests/kvstore_empty_value.rs`), the generated one-byte changes (`a_key_bound_token_is_read_at_every_door_and_no_division_of_it_is` and the ported one-respect test), the earlier form whatever its lock (`a_token_whose_signature_does_not_bind_its_key_authenticates_at_no_door`); nothing to pin (3): the verdict against an outside key (the door that stays reads the controller field, no argument), and the legacy answers on repeated or empty tags, which `extract_fields` refuses (`malformed_reference_tags_are_refused_by_both_reader_paths`, `an_explicit_empty_tag_field_is_kept_and_signed`) |
| `script::transaction` | 5 (4 in `script_transaction_context_603.rs`, `test_simple_utxo`) | the traits' default methods and `SimpleUtxo` | nothing to pin: no door of the crate read them |
| `from_binary_with_limits`, `BeefLimits` | 3 | the hints changing nothing read | nothing to pin: the claimed-count refusal stays on `Beef::from_binary` in the same file |
| the six 0/1 mode methods | 6 (3 in `encoding.rs`, one each in `wallet_tests.rs`, `wire_method_roundtrip_tests.rs`, `wallet_wire_flags_1002.rs`) | the methods' own bytes | nothing to pin: no wire call carried them; the methods' flag bytes are `wallet_wire_flags_1002.rs`'s |
| `create_overlay_admin_token` | 0 (rewritten) | the decode's refusal of the 4-field token | pinned elsewhere: `test_admin_token_creation_and_decoding` builds it with `PushDrop` |
| `HmacMinimalLengthKey` | 0 (one entry of `wire_error_frames.rs`) | the variant's frame | nothing to pin: never emitted |
| `status_codes`, `counterparty_codes`, the hidden codec | 0 | | the frames of `wallet_wire_flags_1002.rs` |
| the two fuzz targets | 2 invariants | the legacy door's bound, the hinted parse's agreement | nothing to pin |

The RED of each ported check, on a scratch copy (`cargo test --no-fail-fast --features "full,http" --lib` and the 20 `kvstore_*` targets): `namespace`'s canonical comparison removed, `a_namespace_token_signed_in_noncanonical_json_is_refused` alone fails; the derived-lock comparison of `derivation` made `is_ok()`, `a_signed_token_changed_in_one_respect_is_refused` and `the_recorded_kvstore_tokens_take_the_checks_verdict` alone fail. `a_signed_token_whose_controller_field_is_another_key_is_refused` is held twice there (the lock and the signature), no one-line mutation of either found failing it alone.



## The canonical-JSON refusal and the other refusals ahead of the lock



**The interpreter's canonical-JSON refusal.** On a scratch copy of `30333c49` with `if false &&` put before the comparison at `src/kvstore/token_validation.rs:87`, `cargo test --no-fail-fast --features "full,http" --lib` and the 20 `kvstore_*` targets: 21 binaries, 2,153 passed, 0 failed. No test named it. With `a_token_whose_protocol_text_is_not_canonical_json_is_refused_in_the_reference_words` added (`src/kvstore/token_validation_tests.rs`: five texts, `[1, "kvstore"]`, `[ 1,"kvstore"]`, a trailing space, a trailing line feed and an escaped `o`, each tagged and not, written by this crate's `ProtoWallet`, `KeyDeriver` and `PushDrop`, signed and locked for `[1,"kvstore"]`; the error asserted as `Error::KvStoreError` in the reference's words, `kvStoreTokenValidation.ts:97-98` at `ts-stack@edf6e03`; the canonical control read), the library under the plant: 1,862 passed, 1 failed, that test alone.

**The class: every refusal on the reader's path.** `decode_and_verify` and the helpers it calls, and `writable`, the set path's check of the same bounds. Named already 10 (the table's eight rows so marked, the set path's row three), pinned now 10 (`each_refusal_ahead_of_the_lock_is_made_in_its_words`, one cell or more each, by variant and words; the reference's words where it makes the same refusal, `kvStoreTokenValidation.ts:28-74`), not pinned 4. Each pinned-now row was planted alone on the scratch copy (`cargo test --lib kvstore::`) and failed the class test (the field count past six also `_544`).

| Line | Refusal | Test |
|---|---|---|
| 47-50 | `decode_before`'s refusal, the canonical words where they apply | named: `the_reader_gives_the_reference_verdict_in_its_words_544` (`noncanonical_envelope`) |
| 52 | field count | named: `_544` (`unsigned`, four fields); seven fields pinned now |
| 57 | a field past 1 MiB | pinned now |
| 61 | the data past 1 MiB and 64 KiB | pinned now |
| 65 | the envelope | named: `_544` |
| 41 | a text field not UTF-8 (protocol, key, value, tags) | pinned now |
| 76 | protocol not JSON | named: `_544` (`raw_protocol`, the variant; serde's words) |
| 80 | protocol not two members | pinned now |
| 82 | protocol level or name type | pinned now (`[1,7]`; the level bound is held twice, see 91) |
| 85 | protocol name length | pinned now |
| 88 | canonical JSON | pinned now |
| 91 | `Protocol::from_tuple` | not pinned: line 82 admits levels 0 to 2 alone, so it refuses nothing; with line 82's range widened to 3 it refuses level 3 in the same words, so the plant on line 82 is green (an equivalent pair) |
| 117 | key length | pinned now (801 bytes) |
| 121 | value length | not pinned: no canonical token carries an empty value (the writer writes an empty field as `OP_0`, read back as `[0]`; a zero-length push fails the envelope) and a value past 1 MiB is refused at line 57 first |
| 124 | controller length | pinned now |
| 129 | controller point | named: `a_tag_05_key_is_refused_in_the_reference_words_550` |
| 133 | tags not JSON, and `validate_tags`' three rules | pinned now (not JSON, by variant; the three rules also named by `interpreter.rs`'s `malformed_reference_token_tags_use_the_reference_words_and_order`) |
| 140 | `derive_public_key`'s refusal of a protocol name the wallet's validator refuses | not pinned: the wallet validator's variant and words, pinned at its own doors; whether a name this reader admits reaches it here is not measured by this change |
| 142 | lock not linked | named: `_544` (`wrong_lock_key`) |
| 155 | `verify_signature`'s error, mapped | named: `_544` (`bad_signature`) |
| 162 | `!verified.valid` | not pinned: unreachable, `ProtoWallet::verify_signature` answers `Err` for a bad signature |
| 97, 100, 104 | `writable`: key and value bounds, tags | named: `tests/kvstore_key_bound_signature.rs` (`set` at 801 bytes and 1 MiB + 1, a repeated and an empty tag) |

**The codec's sentence.** `src/wallet/wire/mod.rs` and the CHANGELOG entry now say the same: the codec is hidden from the documentation, no part of the public contract and may change or vanish in any release; it stays reachable so that this repository's tests, benches and `fuzz_wire_protocol` keep compiling, and at this writing one dependent's test reaches the writer there too, on no promise. (`fuzz_wire_protocol` is the one fuzz target that names it; `benches/wire_codec.rs` the one bench.)

**The stale comment.** `.github/scripts/nightly_mutants.py:57-60` names `error::` and `script::evaluation_error::` as the collision the rule guards today, and `script::transaction::tests` as the one it guarded until #843; the script's behaviour is unchanged (a comment alone), its 122 tests pass.

## Every refusal at its edge

A point of each refusal is not its edge: three faults planted at the edges of refusals pinned by one cell each (the canonical-JSON check skipped at levels 0 and 2, the payload bound moved by up to 53 bytes, the controller's length a lower bound alone) each passed every kvstore test. The class is closed by two machines.

**Machine 1: the edges, recorded.** `tests/vectors/kvstore_token_edges.json`, 215 cells over the 19 checks of the table below, each a token this crate's writer builds (`src/kvstore/token_edges_tests.rs`, the cells in `token_edges_cells.rs`: `PushDrop`'s script, `KeyDeriver`'s lock, `ProtoWallet`'s signature; the bounds written as the reference's literals, never this crate's constants, so a moved bound is a verdict the replay reads), named in the vector by its script's SHA-256, judged by `decodeAndVerifyKVStoreToken` run under Node v22.18.0 at the pin `ts-stack@edf6e03` and at the head `ts-stack@11faa7d1` (`tests/support/kvstore_token_edges.mjs`; two runs byte-identical). One test, `every_refusal_edge_is_the_reference_answer`, rebuilds every script, checks its hash and replays this crate's `decode_and_verify` against the pin's verdict and words: 44 cells accepted on both sides, the rest refused. Each check has cells on both sides of its edge (a length one under, at and one past; a text canonical and each spelling a peer can send), at every value of each parameter the table names.

| Row | Check, as the code writes it | Edge | Parameters | Reference (`kvStoreTokenValidation.ts` at `11faa7d1`; at the pin `edf6e03` every line after `:11` is one later, its `MAX_TAGS` at `:12`, so the pin's are `:N+1` and its tags' `:58-74`) | Cells (accepted) |
|---|---|---|---|---|---|
| R01 | `decode_before`: the lock key a point (`canonical_refusal`'s words) | tag 02/03/04, 05, 06/07 parity, x past p | the key's form | `PushDrop.ts:73-77`, `Point.fromDER` | 7 (0) |
| R02 | `matches!(fields.len(), 5 \| 6)` | 4, 5, 6, 7 | | `PushDropValidation.ts:59-61` | 4 (2) |
| R03 | `field.len() > MAX_VALUE_BYTES` | 1 MiB - 1, 1 MiB, 1 MiB + 1 | the field | `PushDropValidation.ts:63-66` | 4 (2) |
| R04 | `payload > MAX_PAYLOAD_BYTES`, running | 1,114,112 - 1, exact, + 1 | 5 and 6 fields | `PushDropValidation.ts:67-71`, `:89-90` | 6 (0) |
| R05 | `token.lock() != script` | each drop form, a trailing opcode, a non-minimal push, `0x81`, `0x05`, `0x00`, `0x01` | | `PushDropValidation.ts:40-52,72-74` | 12 (3) |
| R06 | `strict_utf8`: fatal UTF-8, one BOM dropped | `ff`, overlong, surrogate bytes, one BOM, two | | `toUTF8Strict`, `:94` | 5 (1) |
| R07 | `serde_json::from_str` | no JSON, cut, a trailing comma, `1e400` | | `JSON.parse`, `:95` | 4 (0) |
| R08 | an array of exactly two | `[]`, one, three, object, string, `null`, number | | `:28-30` | 7 (0) |
| R09 | the level a number equal to 0, 1 or 2, the name a string | -1, 3, 1.5, `"1"`, `true`, `null`, `0.0`, `1.0`, `2.0`, `-0`, `-0.0`, `1e0`, `1E0`, `10e-1`, `1.0000000000000001`, 2^64 + 1; the name a number, `null`, an array, an object | | `:31-35` | 20 (0) |
| R10 | `(5..=400).contains(&name.len())` | 4, 5, 400, 401 bytes; 4 bytes of two characters | level 0, 1, 2 | `:36-37` | 15 (6) |
| R11 | `serde_json::to_string(&(level, name)) != text` | canonical and twelve spellings (spaces, line ends, a tab, escapes, `L.0`, `Le0`), `-0` | level 0, 1, 2 | `:96-98` | 41 (3) |
| R12 | the key strict UTF-8, `(1..=800).contains(&key.len())` | a BOM alone, a BOM then `k`, 1, 800, 801, a BOM then 800, 800 bytes of 400 characters, 802 of 401 | | `:41-46`, `:99` | 8 (5) |
| R13 | the value strict UTF-8, 1 byte to 1 MiB | a BOM alone, a BOM then `v`, a BOM then 1 MiB - 3 | | `:48-55`, `:100` | 3 (2) |
| R14 | `data[3].len() != 33` | 32, 34 (33 in every other cell) | | `:101` | 2 (0) |
| R15 | `PublicKey::from_bytes` of the controller | the other parity, tags 00 01 04 05 06 07 08, x of no point, 0, p, p + 1, p + 2, `ff`x32 | the key's form | `:75-81`, `:102` | 14 (0) |
| R16 | the tags: JSON, an array of at most 32, each a string of 1 to 256 bytes, unique | `[]`, `null`, `{}`, a string, a number, 32, 33, 0/1/256/257 bytes, 256 and 257 bytes of four-byte characters, a number, `null`, an array, twice, case, a BOM, not UTF-8, no JSON, spaced | | `:57-73` (the pin `:58-74`, `MAX_TAGS` at `:12`), `:103` | 22 (8) |
| R17 | the derivation's rules on the name (`validate_protocol_name`) | a hyphen, two spaces, ` protocol` at the end, three characters of six bytes, short after the trim; upper case, a leading and a trailing space, the Kelvin sign | | `KeyDeriver.ts:470-511`, through `:105` | 9 (4) |
| R18 | `expected != token.locking_public_key` | another key ID, another level, `for_self` false, another controller | level 0, 1, 2; 5 and 6 fields | `:105-108` | 18 (6) |
| R19 | the signature (`verify_signature`, `!verified.valid`) | another signer, other data, high S, a trailing byte, 8 bytes, 1 byte, text | 5 and 6 fields | `:109-116` | 14 (2) |

Of the 215 cells, 199 agree with the pin in verdict and words. One class differed and is **fixed** here, RED first: a level spelled as a non-integer JSON number equal to 0, 1 or 2 (`1.0`, `-0`, `1e0`, `10e-1`, `1.0000000000000001`; 17 cells, R09 and R11) was refused `KVStore protocol ID is invalid` here, where the reference's `JSON.parse` reads the number, admits it at `:34` and refuses the text after as `KVStore protocol ID must use canonical JSON` (`:97-98`; the pin's lines, the head's `:33` and `:96-97`); `protocol` now reads the level as the number and compares it as the reference does. The RED: `every_refusal_edge_is_the_reference_answer` failed at `level_0_0` (`left: "KVStore protocol ID is invalid"`). Both sides refused every such text before and after: words alone.

Sixteen cells are **stated** (`STATED`, each with its reason; both sides refuse every one): five a key the reference reads and this crate's byte path refuses at its parse (a hybrid lock key whose prefix names y's parity, a lock key or a controller with x past p that reduces to a point), the reference refusing the token later at the envelope or the lock (#498's row: the byte path stays strict); six a text no JSON (and `1e400`, `Infinity` to `JSON.parse`), refused in `serde_json`'s words where the reference's are V8's; five a protocol name the derivation refuses, refused in the shared deriver's words (`validate_protocol_name`, the words of every door that derives, so conforming here alone would split them; a name of three two-byte characters is refused for its length there, counted in UTF-16 units, and for its characters here). One cell moved at the head (`HEAD_MOVED`, the vector's `head`): 33 tags, refused at the pin, read at `11faa7d1` (`c0453b58`, "Remove fixed GlobalKVStore tag-count caps from client and overlay"); this crate keeps the pin's cap, a move of the pin being its own change.

The bound, in plain words: the cells hold each check's edge as the reference answers it, for the tokens this crate's writer can build; they do not hold a check this path does not make, the reference's behaviour on a token no writer of this crate produces (a script that is no PushDrop at all is #544's and #618's), nor the derivation's rules beyond the names listed.

**Machine 2: the mutation sweep.** `cargo mutants` 27.1.0 (the nightly's `CARGO_MUTANTS_VERSION`), `--jobs 1`, `--features "full,http"`, in shards each under ten minutes, over the functions this pull request's diff touches under `src/` (`git diff origin/beta...HEAD --stat -- src`; the deletions leave nothing to mutate): `src/kvstore/token_validation.rs` whole (the path of machine 1; `protocol` changed by this change), `src/wallet/wire/encoding.rs`'s `read_counterparty`, `read_action_status`, `write_counterparty`, `write_action_status` and `src/wallet/wire/flags.rs`'s `action_status` and `read_listed_action_status` (the code modules' constants, `--test wallet_wire_flags_1002 --test wallet_wire_cross_sdk_tests`), `src/transaction/beef.rs`'s `from_binary` and `from_reader` and `src/transaction/beef/collect.rs`'s `collect` (the regex took `bumps_as_read` and `collect_element` with it; `--lib transaction::beef`); the kvstore shards under `--lib kvstore::`. The hunk of `src/overlay/overlay_admin_token_template.rs` that stays is a doc comment.

| Surface | Made | Caught | Missed | Unviable | Timeout |
|---|---:|---:|---:|---:|---:|
| `token_validation.rs` | 42 | 34 | 4 | 4 | 0 |
| the wire's five functions | 12 | 7 | 1 | 4 | 0 |
| the BEEF reader's | 18 | 17 | 1 | 0 | 0 |
| total | 72 | 58 | 6 | 8 | 0 |

Each missed mutant's fate:

| Mutant | Fate |
|---|---|
| `token_validation.rs:103:5` `writable` → `Ok(())` | caught by `tests/kvstore_key_bound_signature.rs` (the set path's door, outside `--lib`; 9 of 9 `writable` mutants caught there) |
| `token_validation.rs:103:8` delete `!` in `writable` | caught there |
| `token_validation.rs:106:8` delete `!` in `writable` | caught there |
| `token_validation.rs:109:30` delete `!` in `writable` | caught there |
| `encoding.rs:163:13` delete the `ANYONE` arm of `read_counterparty` | caught by `wallet::wire::encoding::tests::test_counterparty_roundtrip` (`--lib wallet::wire`) |
| `collect.rs:194:25` `+=` → `*=` in `bumps_as_read` (`leaf.at`) | stated: outside the functions this pull request changes (the regex took it); a leaf's offset there is read only by a refusal `Bump::read_alone` has already made, so it is likely equivalent, not shown; left to the nightly's BEEF surface |

**The three earlier plants, planted again on this tree** (`cargo test --features "full,http" --lib kvstore::`, each alone): the canonical comparison under `level == 1 &&`, `MAX_PAYLOAD_BYTES` raised by 32, the controller's check `< 33`: each fails `every_refusal_edge_is_the_reference_answer` alone (at `level_0_0`, `payload_plus_1_5_fields`, `controller_34_bytes`), 75 others passing. Raised or lowered by one byte, the payload bound fails it too (`payload_plus_1_5_fields`, `payload_exact_5_fields`); the builder reads the reference's literal bounds, so the failure is the verdict's and never a drifted script.

The counts above replace the earlier table's: that table named 10 refusals and pinned 10 more by one cell each; every row here has cells on both sides of its edge.

## The table rebuilt by its rule

A later check planted six faults and two passed the replay: the level compared in `f32` or within 0.1 (no cell one representable step past a level: `1.0000000000000001` reads as exactly 1.0), and every leading byte-order mark trimmed from the key (two marks were tried on the protocol field alone). The table's rule was "both sides of each check's edge"; one field stood for every field a shared helper serves, and a float compare had no neighbour cells. The rule is widened, and the table is derived from it:

- **(a) A helper serves every field it is applied to.** For every helper the path calls, each field it reads has its own cells on both sides of each of the helper's edges: zero, one and two of what it strips, one not leading; the shortest and longest it accepts and one past each.
- **(b) A numeric compare has its neighbours.** For each constant, the nearest representable value on each side in the type the reference compares in (a double: `JSON.parse`'s number and `!==`), the same in the next narrower float (`f32`), and the spellings that read as exactly the constant.
- **(c) A count or a length has its bound, one under and one over.**

The helpers, enumerated by `grep -nE 'strict_utf8\(|serde_json::from_str|\.len\(\)|contains\(|from_bytes|validate_tags|canonical_refusal|point_message|decode_before|derive_public_key|verify_signature|position\(' src/kvstore/token_validation.rs` and, for the two it calls in other files, `grep -n 'fn validate_tags' src/kvstore/interpreter.rs` and `grep -nE 'fn (decode_before|point_message|canonical_refusal)' src/script/templates/pushdrop_position.rs`:

| Helper or check (row) | Fields it serves | Cells the rule demands | Had | Added |
|---|---|---|---:|---:|
| `strict_utf8` (R06, R12, R13, R16): fatal UTF-8, one leading mark dropped | protocol, key, value, tags | each field: `ff`, an overlong `c0 80`, surrogate bytes, a cut sequence, a code point past U+10FFFF, U+10FFFF read, one mark, two marks, a mark not leading | 13 | 25 |
| the field bound (R03), 1 MiB a field | protocol, key, value, controller, tags, signature | each field at 1 MiB and at 1 MiB + 1 (the value at 1 MiB - 1 too) | 4 | 9 |
| the running payload (R04) | the fields' sum | 1,114,112 - 1, exact, + 1 at five and six fields | 6 | 0 |
| `serde_json::from_str` (R07, R11, R16) | protocol, tags | each field: no JSON, white space, an escape in its long form, a surrogate pair and a lone surrogate escape, a number past the double range, nesting 127, 128 and 129 deep | 36 (R07's 4, R11's 30 white-space and escape spellings, R16's 2) | 13 |
| the byte length (`str::len`, the reference's `utf8ByteLength`; R10, R12, R13, R16) | name, key, value, each tag | each field at its bound in two-byte and in four-byte characters, and one character past | 5 | 5 |
| the level compare (R09, R11), `== 0.0, 1.0, 2.0` | the level | for 0, 1 and 2 the nearest double on each side (6), the nearest `f32` on each side (6), the spellings that read as exactly a level (17; `1.05` beside them for a tolerance) | 9 | 21 |
| the name 5 to 400 bytes (R10) | the name, at levels 0, 1, 2 | 4, 5, 6, 399, 400, 401 | 12 | 6 |
| the key 1 to 800 bytes (R12) | the key | 0, 1, 2, 799, 800, 801 | 4 | 2 |
| the value 1 byte to 1 MiB (R13) | the value | 0, 1, 2 (1 MiB - 1, 1 MiB at R03; 1 MiB + 1 is R03's refusal) | 2 | 1 |
| the controller 33 bytes (R14) | the controller | 32, 33 (every cell), 34 | 2 | 0 |
| `validate_tags`' count, at most 32 (R16) | the tags | 31, 32, 33 | 2 | 1 |
| `validate_tags`' tag 1 to 256 bytes (R16) | each tag | 0, 1, 2, 255, 256, 257 | 4 | 2 |
| the field count 5 or 6 (R02) | the fields | 4, 5, 6, 7 | 4 | 0 |
| `PublicKey::from_bytes`, `decode_before`, `point_message` (R01, R15) | the lock key, the controller | the key's forms, as in the edge table | 21 | 0 |
| the derivation (R17, R18) | the name, the key ID | as in the edge table (the key ID's bound in UTF-16 units is never under the byte bound) | 27 | 0 |
| the signature (R19) | the signature | as in the edge table (1 MiB at R03) | 14 | 0 |

The protocol field's U+10FFFF and a mark not leading are not built: a code point outside `[a-z0-9 ]` is the derivation's refusal (R17's stated class) and a mark not leading is no JSON (R07's). 85 cells added; the vector holds 300, 71 accepted on both sides.

**The recording.** `record_the_edge_tokens` wrote the 300 tokens, and `tests/support/kvstore_token_edges.mjs` judged them at the pin `ts-stack@edf6e03` and at the head `11faa7d1` under Node v22.18.0, each SDK bundled with bun from an archive of its sha; two runs byte-identical, the edge table's 215 cells unchanged byte for byte. The recorder writes a tag no `serde_json` text can hold (a lone surrogate) as its UTF-16 code units, `{"utf16": [55296]}`; no other cell's bytes moved. No added cell answers otherwise at the head than at the pin: `tags_33` stays the one moved cell.

**What the cells answered.** 77 of the 85 are the pin's verdict and words, with no change of code: the reader of the edge table already compared the level as a double, read each field through one fatal decoder that drops one mark, and bounded each field and each length where the reference does. Eight are stated, none fixed:

- seven both sides refuse in other words, the JSON reader's: `lone_surrogate_escape` (a protocol name with `\ud800`: the reference parses it, stringifies it to the same text and refuses the name at its derivation, `Protocol names can only contain letters, numbers and spaces`; `serde_json` refuses the escape), `tags_bom_twice` and `tag_number_1e400` (`JSON_WORDS`), and `protocol_depth_128`, `protocol_depth_129`, `tags_depth_128`, `tags_depth_129` (`JSON_DEPTH`: `serde_json`'s recursion bound of 128, kept so that no text can exhaust the stack, root rule 5; `JSON.parse` reads the text and the reference refuses the value after, `KVStore protocol ID must contain exactly two fields` and `KVStore tag has an invalid length`); depth 127 agrees on both;
- one the reference reads and this crate refuses (`STATED_READ_THERE`): `tag_lone_surrogate_escape`, a tag `["\ud800"]`, a string `JSON.parse` holds and no Rust `String` can (the #566 residue), refused here in `serde_json`'s words. Read as a representation residue, not a defect of the other side: the signature is over the bytes on both sides and no identity or verdict turns on the held text.

The replay asserts that a stated cell's words differ, so a stated row that comes to agree is seen.

**The plants**, each planted alone in a scratch copy of the tip and run under `cargo test --features "full,http" --lib kvstore::` (82 others passing each time): the level compared as `f32` fails at `level_f64_after_0`; compared within 0.1 at `level_f64_after_0`; within `f64::EPSILON` (an added plant) at `level_f64_after_0`; every leading mark trimmed from the key at `key_bom_twice_then_k` (`protocol_id_text`: the lock no longer the controller's for the key read); the same for the value at `value_bom_twice_then_v` (`value_sha256`).

**The sweep.** `cargo mutants` 27.1.0 with `--in-place` (one job; `--jobs` cannot be given with it), `--features "full,http"`, in shards of two to five mutants, each under six minutes, the shard logs under the run's own folder:

| Surface | Tests | Made | Caught | Missed | Unviable | Timeout |
|---|---|---:|---:|---:|---:|---:|
| `src/kvstore/token_validation.rs` whole | `--lib kvstore::` | 42 | 34 | 4 | 4 | 0 |
| `validate_tags`, `decode_before`, `point_message`, `canonical_refusal` (the filter took `KVStoreInterpreter::verify_signature`'s ten with them) | `--lib kvstore::` | 44 | 18 | 25 | 1 | 0 |

Each missed mutant's fate:

- the four of `writable` (`token_validation.rs:103:5`, `103:8`, `106:8`, `109:30`): caught by `tests/kvstore_key_bound_signature.rs` (9 of 9 `writable` mutants there, run again);
- the eighteen of `pushdrop_position.rs` (`decode_before`'s length check, `point_message`'s parity guard, `canonical_refusal`'s count, bounds and payload): each caught by the helpers' own tests (`--lib --test script_pushdrop_canonical_bounds_616 --test primitives_sec1_tag_05_550 --test kvstore_local_parser_words_489`: 22 of 22 of the three functions caught). No kvstore cell reaches them: the writer's tokens are canonical, and `canonical_refusal` speaks only for a script `decode_before` refuses;
- `KVStoreInterpreter::verify_signature`'s seven, outside the rule's helpers, run against `tests/kvstore_key_bound_signature.rs` and `tests/kvstore_interpreter_envelope_544.rs`: four caught; three equivalent, each in eight words: `hash_to_directly_verify` deleted (`None` is the field's default value already), `for_self` deleted (`None` is read as false, the value given), the empty-signature guard made `true` (an empty signature never verifies, the guard only shortens).

**The bound, once, in plain words.** (This sentence proved untrue as written: the cells lacked some the rule demands. Which cells the rule demands is now a test, `the_vector_holds_every_cell_the_rule_demands`; see "The rule is data the test reads".) The cells hold the edges this table names for each helper of this path, both neighbours of the level in a double and in a float, and every bound with its two neighbours, as the reference answers them, for the tokens this crate's writer can build. They do not hold: a helper's edge the rule does not name (a JSON reader's every grammar case, every invalid UTF-8 sequence, every malformed DER), a field's value combined with another field's at its edge (the cells move one thing at a time, save R04's sum), the reference's answer to a script that is no PushDrop token (#544's and #618's), or a comparison written in a type narrower than `f32`; the grammar's cases and the narrower type are why the sweep stands beside the cells.

**The citations** (every citation of the reference's lines in the lines this pull request adds, 42 lines, read at the sha each names, or the pin where none is named; the five false ones corrected):

| File and line | Sha claimed | True at it | Corrected |
|---|---|---|---|
| `src/kvstore/token_validation.rs:82` (`:33`, the level compare) | the pin (the file's header) | no: the pin's `:34`, the head's `:33` | `:34` at the pin, the head's `:33` |
| `tests/support/kvstore_token_edges.mjs:3` (`:84-118`) | the pin | no: the head's lines; the pin's `:85-119` | both named, each with its sha |
| `docs/lanes/fix-843-removals.md` R16 (the pin `:57-74`) | the pin | no: `:58-74` | `:58-74`, `MAX_TAGS` at `:12` |
| `CHANGELOG.md:18` (`kvStoreTokenValidation.ts:33`) | the pin | no: `:34` | `:34`, `:96-98` at the pin |
| `CHANGELOG.md:40` (refuses at `:33`) | the pin | no: `:34` | `:34` |
| `docs/lanes/fix-843-removals.md`, the edge table's paragraph after its table (`:33`, `:96-98`) | the head (the table's convention) | yes at the head, read as the pin's elsewhere | the pin's `:34` and `:97-98`, the head's named |
| the edge table's table rows R03 to R19 (`:94` to `:116`, `PushDropValidation.ts`, `KeyDeriver.ts:470-511`) | the head; the derivation and `PushDropValidation.ts` the pin (unchanged at the head) | yes | none |
| `src/kvstore/token_validation.rs:2,19,73,83,115`, `src/kvstore/token_edges_tests.rs:19-20`, `src/kvstore/token_validation_tests.rs:95-99,143`, `tests/kvstore_key_bound_signature.rs:459`, `tests/CLAUDE.md:273`, `src/kvstore/CLAUDE.md:29`, `docs/lanes/fix-843-removals.md:99,101` | the pin | yes | none |
| `CHANGELOG.md:40` (`PushDropValidation.ts:72-74`, `kvStoreTokenValidation.ts:106-108`, `KeyDeriver.ts:470-511`) | the pin | yes (`:72-74` holds the envelope's compare at `:73-74`) | none |
| `CHANGELOG.md:38`, `CLAUDE.md:237,244`, `tests/CLAUDE.md:88`, `src/wallet/wire/CLAUDE.md:12` (the wallet wire, `OverlayAdminTokenTemplate.ts:164-165`, `Beef.ts:1286`, `ProtoWallet.ts:315`, `ContactsManager.ts:813-834,981-1001`, `completeBoundAction.ts:1044-1151,1111-1120`), carried lines this pull request edited for other words | the pin | yes, each read | none |

## The rule is data the test reads

A later check found cells the table's own rule (above) demands and the vector lacked (a protocol name at its 400-byte bound in two- and four-byte characters, a surrogate-pair escape and a non-ASCII escape in the protocol text, a value of 1 MiB in four-byte characters: seven cells), and two plants at those places passing every test (the name's length counted in characters; a protocol text accepted with its non-ASCII written as `\u` escapes). A table in prose beside a vector kept by hand drifts; the rule is now data.

**The data.** `src/kvstore/token_edges_rule.rs`, a Rust table in the form the replay's stated lists already take: `CHECKS`, 25 checks, each with its site, the fields it serves (the protocol text, at a level where it is a parameter; the name at levels 0, 1 and 2; the level; the key; the value; the controller; the tags; one tag; the signature; the lock key; the field count; the payload at five and six fields; the script), and its kinds of edge:

| Kind | Cells it generates |
|---|---|
| `Bound { min, max, widths }` | one under, at and one over each bound; for each width past one byte, the bound in characters of that width, one fewer and one more (padded with one-byte characters where it does not divide); `len_<bytes>` or `len_<bytes>_w<width>` |
| `Numeric { constants }` | for each constant, the nearest double and the nearest `f32` on each side, the nearest integers that are no constant, a half and a twentieth on each side, and fifteen or eleven spellings that read as exactly it (the test checks each spelling reads as the constant and each neighbour does not) |
| `Strip` | zero, one and two leading marks, a mark alone, a mark not leading |
| `Whitespace` | each of JSON's white space characters and two spaces before each token of the field's JSON text and after the last |
| `Encoding` | strict UTF-8's five refusals and its last code point, in the field's text |
| `Escapes` | every spelling JSON allows of a letter, a solidus, a control character, a BMP character and an astral one (raw, short, `\u` lower and upper, a surrogate pair), and a lone surrogate |
| `Forms` | the forms a check reads that no order ranks (the envelope's twelve shapes, seventeen point forms, the derivation's nine names, the lock's and the signature's forms, the JSON types) |

The 25 checks re-derive the rule's table's sixteen rows by its `grep` commands (the same lines): the shared helpers split by what they read (`serde_json::from_str` into `json`, `json_depth`, `escape`; `validate_tags` into `tags_array`, `tag_count`, `tag_type`, `tag_len`, `tag_unique`; the protocol's reads into `pair`, `level`, `name_type`, `name_len`, `canonical`); `field_bound` keeps widths of one byte alone, its bound being on a push's bytes, not a text's.

**The demand and the test.** `demanded` computes 552 cells, each named `check.field.edge`; `token_edges_cells.rs` builds each from its triple, so a cell's script is what its name says. `the_vector_holds_every_cell_the_rule_demands` fails, printing each name, for a demanded cell the recorded vector lacks, and for a recorded cell the data does not demand unless it is one of `EXTRAS` (three, each with its reason: a mark then the key's 800 bytes, a mark then the value's 1 MiB less 3, a mark inside a tag); it pins the two counts, 552 demanded and 555 held. Run first on `67d17ac5`'s vector (the rule's table's, 300 cells): 552 missing by name (every name is new), 299 by bytes (the scripts the rule's table never built); of the seven missing cells, six are built byte for byte (`name_len.name@1.len_400_w2`, `len_402_w2`, `len_400_w4`, `len_404_w4`, `escape.protocol.astral_pair`, `value_len.value.len_1048576_w4`) and the seventh by its class (`escape.protocol.bmp_long`, `[1,"kvst\u212are"]` where a later check wrote `[1,"\u212avstore"]`). 64 cells of the rule's table's bytes are not rebuilt: their edges are rebuilt at other bytes (a level spelling now signed for the level it reads as, an escape inside the name rather than for one letter, the name's ASCII bounds in `n`), or no longer demanded (`\r\n`, nesting 129, an empty array for the pair).

**The recording.** `record_the_edge_tokens` wrote the 555 tokens; `tests/support/kvstore_token_edges.mjs` judged them at the pin `ts-stack@edf6e03` and the head `11faa7d1` under Node v22.18.0 (each SDK bundled with bun from an archive of its sha); two runs byte-identical (sha256 `9d17d2a7...`). The 256 cells whose bytes the rule's table recorded answer as recorded. 134 are accepted at the pin; `tag_count.tags.len_33` is the one cell the head answers otherwise.

**What the cells answered.** 495 the pin's verdict and words (494 since #1076: `tag_count.tags.len_33` is judged by the head's answer, 33 tags read, as the head reads them); 59 refused on both sides in other words, all in the four classes already stated (the byte path's key parse 5, a JSON reader's words 19, its recursion bound 2, the deriver's words 33, among them 24 names in two- and four-byte characters inside the byte bound); one read there and refused here (`escape.tags.lone_surrogate`, #566's residue). No change of code: the seven missing cells confirmed by the run (the 400-byte names in the deriver class, the 402- and 404-byte names, the two escapes and the 1 MiB value the pin's verdict and words).

**The plants**, each alone on a scratch copy of the tip, `cargo test --features "full,http" --lib kvstore::` (83 others passing each time): the name's length counted in characters fails at `name_len.name@0.len_402_w2`; the canonical text accepted with its non-ASCII as `\u` escapes at `escape.protocol.bmp_long`; and the rule's table's five again: the level compared as `f32`, within 0.1 and within `f64::EPSILON` at `level.level.0_f64_before`, every leading mark trimmed from the key at `utf8.key.strip_2`, from the value at `utf8.value.strip_2`.

**What the rule does not cover**, said once, in the header of `token_edges_rule.rs`: an edge of a kind it does not name (a JSON reader's every grammar case, every invalid UTF-8 sequence, every malformed DER), two fields' edges at once (save the payload's sum and the level's signing), a push's byte bound in other characters (`field_bound`), a float narrower than `f32`, and the reference's answer to a script no writer of this crate builds.

## Carried onto the tree this commit stands on

The change was carried as one commit onto a later base, on which beta had gained code beside it. Each place converted, as the change converts its siblings:

- `src/script/mod.rs`: the `Sync` proof `shareable::<SimpleUtxo>()` (#843d1) removed with the struct.
- `tests/script_sync_843d1.rs`: `assert::<bsv_rs::script::SimpleUtxo>()` removed; seven types gained `Sync` with #843d1 beyond the ten.
- `tests/arch_one_txid_843w1.rs`: the `[u8; 32]` holder of `UtxoProvider::get_utxo` (`src/script/transaction.rs`) removed from `BYTE_HOLDERS` (3 to 2, the list only shrinks).
- `tests/arch_non_exhaustive_843d.rs`: `SimpleUtxo`'s `Literal` row (decided on #843 on 2026-11-30) removed with the struct; the census reads 216 all-public structs (218 on the base), 30 literal (31).
- `fuzz/fuzz_targets/fuzz_script_parser.rs`: the legacy verdict's loop removed, the KVStore readers' calls beta added beside it (#1076, #1096) kept.
- `fuzz/fuzz_targets/fuzz_beef_parser.rs`, `tests/beef_limits.rs`, `src/transaction/beef/collect.rs`: the hinted parse removed against beta's row-based collection (#843b) and accessors.
- `src/transaction/beef.rs`: `BeefLimits` removed beside beta's `BeefValidationResult::new` (#843's structs change).
- `src/kvstore/token_edges_tests.rs`: a script's chunks are lent since #843d1, so the cell builder takes `chunks().to_vec()`; the one cell the head answers otherwise (`tag_count.tags.len_33`) is judged by the head's answer, as this crate reads 33 tags since #1076.
- `src/kvstore/token_validation_tests.rs`: the 33-tag refusal leaves `each_refusal_ahead_of_the_lock_is_made_in_its_words` (no count cap since #1076); its other refusals stand.
- `.cargo/mutants.toml`: the `dependency_order` exclusion re-pointed to `beef.rs:948:29` by `mutants_entries.py`.

The two faults the rule's data was made to catch were planted again on this tree, each alone on a scratch copy: the protocol name's length counted in characters fails `every_refusal_edge_is_the_reference_answer` at `name_len.name@0.len_402_w2`; a protocol text accepted with its non-ASCII written as `\u` escapes fails it at `escape.protocol.bmp_long`. With the 300-cell vector of the earlier table in place, `the_vector_holds_every_cell_the_rule_demands` fails, naming the missing cells (`name_len.name@0.len_402_w2` among them).

