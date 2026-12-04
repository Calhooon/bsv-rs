# Lane b-wal819: the bucket issue #819 (wallet), every line answered

Opened from `beta` at `1cff1a8a`. The bucket holds three lines from the reads
of 2026-11-09 and three rows from the reads of #1006 (one `QueryMode`), filed
as a comment. Each is answered below against `beta` at `1cff1a8a`; the
reference lines re-read at `ts-stack@edf6e03`, go-sdk at `2ca481c`.

| Line | Fate | Evidence |
|---|---|---|
| 1: an on-chain abort refusal framed as code 1 where the reference answers `aborted: false` (code 8) | BUILT, way (b) | `on_chain_is_not_aborted` (`src/wallet/wire/results.rs`), around the processor's call, reads a wallet's `AbortAccepted` of kind `OnChain` as `aborted: false`, so the frame is the reference's code 8 in its words whatever the record's class (`WalletWireProcessor.ts:812-820`, the storage's answer `StorageProvider.ts:1090,1149`, both at `ts-stack@57c5f1305`); every other kind keeps its class's frame. RED: `tests/wallet_abort_on_chain_819.rs`, 2 of 3 on `860f58e8` (the processor's bytes, the client's reading) |
| 2: the abort kind is unreachable behind a substrate | BUILT with line 1 (no carrier) | The one kind the reference distinguishes reaches a wire client as the reference's own answer, `aborted: false` (`WalletWireTransceiver.ts:411-413`); no field of the record travels and no public shape changes. Stated at `src/wallet/wire/CLAUDE.md`; `the_kind_moves_no_wire_byte_604` holds every other kind |
| 3: `AbortKind`'s `Hash` and `#[non_exhaustive]` are unpinned | ALREADY TRUE | `tests/wallet_fault_shapes_819.rs:45` (`the_abort_kind_hashes_as_it_compares_819`); the enum defined inside `non_exhaustive_enum!`, `src/error/wallet_fault.rs:78-79`; `tests/arch_non_exhaustive_pins_819.rs` |
| #1006 a: `validate_query_mode`'s words differ from the reference's, in no row | BUILT (stated) | A row of the root `CLAUDE.md` divergence list and the CHANGELOG's parity note; pinned by `the_query_mode_refusals_keep_this_crates_words_stated_819`. The reference: `WERR_INVALID_PARAMETER`, `The <name> parameter must be undefined, 'any', or 'all'`, code 6 (`validationHelpers.ts:1625,1688`, `WERR_INVALID_PARAMETER.ts:14`). The words are kept: conforming them changes an error text a caller may match |
| #1006 b: `QueryMode::from_str` accepts any case; the reference and Go are case-exact | BUILT | `src/wallet/types.rs`: `from_str` matches the text as given. RED: `tests/wallet_validation_residue_819.rs`, 2 of 4 on `1cff1a8a` with the file alone (`left: Ok(Any)` for `"ANY"`). No caller in `src/`; none in the dependents `docs/DEPENDENTS.md` names (a grep of each). The same fault in `OutputInclude::from_str`, the class's second door, fixed here too, RED 2 of 6 on `860f58e8` (`left: Ok(LockingScripts)`) |
| #1006 c: two `validate_satoshis` | BUILT | `wallet::types::validate_satoshis(value, name)` calls `wallet::validation::validate_satoshis(value, name, None)`; both kept public, no signature moves. A refactor: its agreement pin (`the_two_validate_satoshis_answer_alike_819`, seven values from 0 to `u64::MAX` and the words) green before and after, as no answer moves |

Counts: built 5, already true 1, needs a decision 0, not a defect 0.

The class's third door, fixed by the fix-up (lane fu-1140c, on the rule read's should and the captain's ruling that this pull request closes the class): `DefinitionType::from_str` and `try_from_str` (`src/registry/types.rs`) lower-cased their text where serde reads it case for case and the reference compares it with `===` (`RegistryClient.ts:153-160,168,175,189` at `ts-stack@edf6e03`); both now match the text as given. RED: `tests/registry_integration_tests.rs`' `a_definition_type_parses_case_for_case_819` on `dc5f0e58` (`left: Some(Basket)` for `"Basket"`). The grep for siblings (`to_lowercase`, `to_ascii_lowercase` and `eq_ignore_ascii_case` under `src/wallet` and `src/registry`, and every `FromStr`, `try_from_str` and text-to-enum `match` there) found no other enum parse: the rest lower-case a hex text, a hostname, an identifier the reference also lower-cases, or compare a txid; `getNetwork`'s answer is already matched as given. No dependent `docs/DEPENDENTS.md` names, in the clones on this host, names `DefinitionType`.

## Lines 1 and 2: way (b)

Three ways were weighed: (a) leave the class's frame and state it; (b) the
on-chain kind on abortAction framed as the reference frames `aborted: false`,
code 8, and no carrier of this crate's for the kind; (c) every
`AbortAccepted` as code 8, wider than the reference's predicate (a
stored-acceptance refusal would read `already been broadcast`). Way (b) is
built: a wire client reads the reference's answer to the same fact, and no
public shape changes.

Decider: the lane weighed the three ways alone. No design reads ran (rule
13) and no word of the owner on the choice is recorded here; the rule read
of pull request #1140 noted it, and its fix-up records it as open for the
captain.

## The gate

Recorded in the pull request's body.
