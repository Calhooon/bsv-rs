# Rules

Reference: the TypeScript SDK's `RegistryClient.ts` and `registryTokenValidation.ts` at the pin decide, and the lookup services' `*LookupService.ts` decide how a query is applied; the JSON field names are the Go SDK's.

## Reading a definition

1. Every reader takes a definition token through `token::data_fields`: lock-before alone, signed and verified,
   a refused token skipped, then the registry reader's checks, a definition that fails them skipped
   (`tests/registry_lock_position_537.rs`, `tests/registry_token_fields_543.rs`,
   `tests/registry_definition_checks.rs`).
2. `decode_and_verify_registry_token` refuses as `Error::RegistryError` in the reference's words
   (`tests/registry_token_words_543.rs`).
3. The definition checks judge a URL by its scheme, user name, password, fragment and length alone, admit what
   they cannot judge, and rewrite no field (`tests/registry_definition_checks.rs`).
4. `CertificateDefinitionData::from_pushdrop_fields` refuses a fields JSON that does not read as a JSON
   object of descriptors, on every path that reads a certificate token
   (`tests/registry_certificate_fields_parse_1600.rs`).
5. The JSON field names are the Go SDK's exact names (`basketID`, `iconURL`, `documentationURL`,
   `protocolID`, `definitionType`, `registryOperator`) (`src/registry/types_tests.rs`).

## Revoke and update

6. A held record is re-derived from its own BEEF before revoke or update spends it; a disagreement is
   `Error::RegistryError` before the action is created, and both doors read the re-derived record alone
   (`tests/registry_authenticate_record_1075.rs`).
7. A parse-budget decline reading a listing's BEEF is `list_own_registry_entries`' error, never an empty
   listing; the budget is unbounded unless a caller sets one (`src/registry/authenticate_tests.rs`,
   `src/registry/client_tests.rs`).
8. The token's input is signed over the re-derived record's satoshis and locking script
   (`tests/registry_unlocking_548.rs`).
9. `register_definition`, `revoke_own_registry_entry` and `update_definition` return the overlay broadcaster's
   own answer; bytes that are no transaction are an `Err`, never a success
   (`tests/broadcast_answer_one_type_843.rs`).

## Open enums

10. A later variant of `DefinitionType` or `DefinitionData` is additive: outside the crate a door's wildcard
    arm refuses, it never skips; every match under `src/` stays exhaustive
    (`tests/arch_non_exhaustive_843d.rs`, `tests/arch_non_exhaustive_pins_819.rs`).
