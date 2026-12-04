# Lane p-reg75: the registry client re-derives a record from its BEEF before a spend (#1075)

Base: `beta` at `1cff1a8a4b32f81535507176ed2d0436979c8f41`. On `beta` alone: the stable line takes emergency fixes only.

## What was wrong

`RegistryClient::revoke_own_registry_entry` and `update_definition` (`src/registry/client.rs`) spent the record the caller handed them without reading it back from the transaction its BEEF carries: the txid, output index, satoshis and locking script went to createAction and the signer as given, and the ownership check and the action's description read the record's own definition fields. The reference re-derives the record before either spend (`authenticateRegistryRecord`, `ts-stack@edf6e03` `packages/sdk/src/registry/RegistryClient.ts:453-513`, called at `:524` and `:594`; the same at the head `57c5f130`). The #548 row stated it as not ported.

## What changed

- `src/registry/authenticate.rs` (new, crate-private): `authenticate_record(record)` and `owned_by(record, identity_key)`, the reference's checks in its order and words (the wallet's identity key asked after the parse, since the fix-up): the txid (64 hex digits, held lower case), the BEEF (present, non-empty, at most 256 MiB), the transaction of that txid in it (its subject alone, read through `Beef::from_binary` and `find_txid`, no ancestry linked), the output at the index (present, 1 satoshi), the record's satoshis and locking script (any case) against that output, the definition parsed from that output's script through `token::data_fields` (the token's decoder and signature check) and `from_pushdrop_fields`, and, by `owned_by`, its operator against the wallet's identity key. Returns the re-derived record.
- `src/registry/client.rs`: both doors call it after the empty-field check and before any wallet action, then read the re-derived record alone (description, signer, input). In `update_definition` the type check moved after it, the reference's order.
- `src/registry/mod.rs`: the module declared.
- `tests/registry_token_fields_543.rs`: its listing wallet answers the entire transaction's BEEF, as a wallet answering `include: 'entire transactions'` does, so its update reaches createAction.

## Tests and RED

`tests/registry_authenticate_record_1075.rs`, two tests, on the six recorded tokens of `tests/vectors/registry_unlocking_548.json` (the vector unchanged), each record's BEEF built by this crate's writer:

- `a_record_that_disagrees_with_its_beef_is_refused_before_any_action_1075`: seven disagreements per token (another token's script, two satoshis, another transaction's BEEF, no BEEF, an empty BEEF, output 7, a txid that is not hex), each refused in the reference's words with no createAction; the honest record reaches signAction.
- `the_spend_reads_the_definition_from_the_beef_not_the_record_1075`: a record whose definition names another item and another operator spends as its token says.

RED on a scratch copy of the base with the file overlaid: the disagreement test `left: "Failed to get signed transaction"` (the planted script reached createAction), the definition test `left: 0, right: 1` (the record's own operator refused). Green on the fix.

## Stated

The empty-field refusal and the ownership refusal keep this crate's words; a BEEF that does not parse is refused in this crate's reader's words; the re-derived definition is not judged by `definition_checks.rs`, as the listing does not judge the caller's own records; `updateDefinition`'s check of the updated data and `completeBoundAction`'s bindings stay unported.

BREAKING: a record handed to either door must carry its transaction's BEEF, as `list_own_registry_entries` returns it from a wallet that answers one.

## Gate

Rustfmt (the three lines of the lint step), clippy `+1.100.0 --all-targets --all-features` and `--no-default-features --features registry`, the wasm32 slice build, `cargo check --all-targets --all-features`, the registry unit tests and thirteen registry-reaching test files three times (once `--test-threads=1`), `--test 'arch_*'`, `fixtures_replay`, `readme_examples`, the ratchet against the base, `mutants_entries.py`, both rows commands, gitleaks over the lane's commits.

## Fix-up

The mends of the pull request's reads, in one more commit: the wallet's identity key asked after the record is judged (`owned_by`), as the reference does; `list_own_registry_entries` re-derives each listed output from the listing's BEEF, read once (`ListedBeef`), as `listOwnRegistryEntries` does (`RegistryClient.ts:407-450`); five more tests (the ownership refusal by another wallet, the key order, a 2-satoshi source output, upper-case hex, the listing) and two more cells (a BEEF of no transaction, one a byte past 256 MiB); the fuzz target `fuzz_registry_record` and its 36 generated seeds; the rustdoc of the three doors; the #548 row's residue list.
