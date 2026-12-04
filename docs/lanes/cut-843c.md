# Lane cut-843c: the public shape carries the reference at its head (#843): the certificate type and the review txid

Part of #843. Built on `beta` `cbff0363`. On `beta` alone: the stable line takes emergency fixes only.

## What was decided

#843's second comment of 2026-11-17 records the decision this lane builds: wherever following the reference later would be a break, 0.9.0 follows it at its head now (`@bsv/sdk` 4.1.1, `ts-stack@11faa7d1`), not at the commit this crate otherwise follows (`ts-stack@edf6e03`, 3.2.0). Three shapes need a break. The 64-bit `listOutputs` total is built (`docs/lanes/fix-843-total64.md`). The other two are this lane's:

- `auth::Certificate.cert_type: CertificateType`, a value of 1 to 128 bytes: new signing and issuing require 32, verification accepts what the reference verifies. If a historical certificate cannot be verified here byte for byte on the reference's own vectors, the type still changes and other lengths stay refused until proven.
- `wallet::ReviewActionResult.txid: Option<Txid>`, `None` only for the answer the reference sends, with an empty txid, before a transaction is constructed.

Everything else in the drift between the two commits is additive and follows in later patches.

## The reference, as read

Read by `git show <ref>:<path>` in the clone of `bsv-blockchain/ts-stack`, at `11faa7d16dd2b9567006e7d82d125d634dee128e` (`packages/sdk/package.json` there: 4.1.1). The repository's `main` on 2026-12-01 was `17269a94` (4.2.1); the files below that this lane rests on were compared there where it says so.

| What | File and lines at `11faa7d1` |
|---|---|
| The bound: 1 to 128 bytes, the text at most 172 characters of canonical base64 | `packages/sdk/src/wallet/CertificateType.ts:3-15`; the decoder `wallet/WalletByteEncoding.ts:39-64` |
| The type's field, "New signing requires 32 bytes; existing verification accepts 1-128 bytes" | `packages/sdk/src/auth/certificates/Certificate.ts:152-155` |
| `toBinary`: 32 bytes of type or refused, the type read ahead of every other member | `Certificate.ts:230-242`, the words at `:129-135` |
| `fromBinary`: 32 bytes of type | `Certificate.ts:341` |
| `verify`: the existing type's preimage (the type's own bytes, no length, then the same members), the key ID from the type's text | `Certificate.ts:437-456`, `:235-242` |
| `sign`: through `toBinary(false)` | `Certificate.ts:464-485` |
| The reference's own vectors: seven certificates signed by `@bsv/sdk` 2.7.1 with their preimages | `specs/wallet/fixtures/legacy-certificates.json` (SHA-256 `be7ee47c...6bad8`, the same at `17269a94`); described in `specs/wallet/legacy-certificate-wire.md:135-143` |
| The doors the head widens beside `verify` | `auth/AuthMessageValidation.ts:158-160`; `wallet/validationHelpers.ts:480-489,1171,1211,1499`; `wallet/WalletResultValidation.ts:1487`; `wallet/substrates/CertificateWireCompatibility.ts` (call 29) |
| The review result's type: "Empty only when storage detects an explicit-input double spend before construction" | `packages/sdk/src/wallet/Wallet.interfaces.ts:344-349` |
| The wallet's answer, `txid: ''` | `packages/wallet/wallet-toolbox/src/storage/methods/createAction.ts:588` (`:504-510` at `edf6e03`) |
| The client's reading of that answer | `packages/sdk/src/wallet/substrates/HTTPWalletJSON.ts:126-142,235-260,289-309` |

go-sdk at `2ca481c`: `wallet/interfaces.go:74` (`CertificateType [32]byte`), `auth/certificates/certificate.go:34,256`.

## The condition, met

The decision's condition is a fact to establish, not a choice: can a historical certificate be verified here, byte for byte, on the reference's own vectors? The reference ships them. `tests/vectors/legacy_certificates_843.json` is its `specs/wallet/fixtures/legacy-certificates.json`, byte for byte (the test pins its SHA-256). Seven certificates, types of 1, 16, 31, 32, 33, 39 and 128 bytes, each signed by `@bsv/sdk` 2.7.1, each with its unsigned preimage in hex.

`the_reference_vectors_of_existing_certificates_verify_byte_for_byte_843` reads each from its JSON, checks that the recorded preimage is the type's bytes followed by what this crate's writer writes for the other members, verifies the signature, and writes the object back equal to the reference's. All seven pass. So `Certificate::verify` reads 1 to 128 bytes, and nothing is left refused "until proven" at that door.

On the base (`cbff0363`) a probe through the base's own items read one of the seven (the 32-byte one): the other six were `expected 32 bytes, got N` at the JSON.

## The class table

Every place the two shapes reach, found by `git grep` on the base for `cert_type`, `certificate_type`, `type_base64`, `Certificate::new`, `add_type`, `ReviewActionResult` and `review_action_results` under `src/`, `tests/`, `examples/`, `fuzz/`, `benches/` and `README.md` (the last four name neither).

### The certificate type

| Place | Class | What |
|---|---|---|
| `auth::Certificate.cert_type` (`certificates/certificate.rs`) | built here | `CertificateType` |
| `auth::CertificateType` (`certificates/certificate_type.rs`) | built here | the new type; exported at `auth::` and `auth::certificates::` |
| `Certificate::new` | built here | takes `impl Into<CertificateType>`; `[u8; 32]` converts |
| `Certificate::to_binary`, `signing_hash`, `sign` | built here | a type that is not 32 bytes refused ahead of every other check, in the reference's words |
| `Certificate::verify` | built here | an existing type's preimage, as the head's `verify` |
| `Certificate::from_binary` (`certificates/certificate_binary.rs`) | built here, at its edge | reads 32 bytes, converts; the head has no binary form for another length |
| `Certificate`'s JSON (`certificates/certificate_json.rs`) | built here | 32 bytes read as before; another length by `existingCertificateTypeBytes`' rule |
| `VerifiableCertificate::cert_type()` | built here | returns `&CertificateType` |
| `auth::utils::validate_certificate_encoding` | built here | the 32 bytes its documentation states are now a check |
| `Certificate::type_base64`, `signature_key_id`, `to_wallet_certificate` | already so | the type's text, at any length |
| `MasterCertificate::issue_for_subject(cert_type: [u8; 32], ..)` | already so | issuing takes 32 bytes, by its parameter's type |
| `MasterCertificate`, `VerifiableCertificate` (their JSON, `Deref`) | already so | they hold a `Certificate` |
| `auth::utils::validate_certificates`, `validate_certificate`, `certificates_match_request`, `peer_certificates.rs` | already so | compare `type_base64()` with a requested type's text |
| `auth::utils::get_verifiable_certificates` (`base_certificate`) | converts at its edge | a listed certificate whose type is not 32 bytes is skipped, as before |
| The identity parsers (`identity/client_record.rs`, `client.rs`) | converts at its edge | the record's `type` stays canonical base64 of 32 bytes; `Certificate::new` takes the array |
| `RequestedCertificateSet.types`, `assert_requested_certificate_set`, `validate_requested_certificate_set` | not of this class | the type as a map's text key; 32 bytes kept, the head's 1 to 128 additive |
| `WalletCertificate.certificate_type`, `AcquireCertificateArgs`, `RelinquishCertificateArgs`, `ListCertificatesArgs.types`, their validators and result checks | not of this class | the wallet's text (the reference's `Base64String`); 32 bytes kept, additive |
| The binary wire's certificate reader, writer and transceiver calls (`wallet/wire/`) | not of this class | the plain wire's 32-byte type slot, the head's too; another length rides call 29, not served |
| `identity::IdentityQuery.certificate_type`, `discover_certificates_by_type`, `query_bounds.rs`, `KnownCertificateType` | not of this class | the overlay question's text and its bound; text constants |
| `identity/reveal.rs`'s published record | not of this class | the wallet record's text |
| `registry::CertificateDefinitionData.cert_type`, `CertificateQuery.cert_type` | not of this class | a registry definition's `type` is its operator's signed text |

Counts: 9 built here, 4 already so, 2 converting at their edge unchanged, 6 not of this class.

### The review txid

| Place | Class | What |
|---|---|---|
| `wallet::ReviewActionResult.txid` (`wallet/types.rs`) | built here | `Option<Txid>` |
| Its JSON (`wallet/types/json_forms.rs`, `review_txid`) | built here | the empty text for `None`, both ways; the member required |
| `HttpWalletJson`'s code-5 reader (`substrates/http_json/review_actions.rs`) | built here, at its edge | every result it answers is `Some`; its refusal of the empty text is unchanged |
| `ReviewActionsRefusal.review_action_results` | already so | holds the type |
| `overlay::wallet_retry` | already so | reads a result's status, competing txids and BEEF, never its txid |
| `ReviewActionsRefusal.txid`, `SendWithResult.txid`, `ReviewActionResult.competing_txs` | not of this class | the head's `txid?`, `TXIDHexString` and `string[]`: unchanged there |
| The binary wire | not of this class | carries a review's class and words alone |

Counts: 3 built here, 2 already so, 2 not of this class.

## Public items

| Item | Kind | Before | After |
|---|---|---|---|
| `auth::CertificateType` (also `auth::certificates::CertificateType`) | struct, added | none | `Clone`, `PartialEq`, `Eq`, `Hash`, `PartialOrd`, `Ord`, `Debug`; `LEN` (32), `MAX_EXISTING_LEN` (128); `from_bytes(&[u8]) -> Result<Self>`, `from_base64(&str) -> Result<Self>`, `as_bytes() -> &[u8]`, `as_array() -> Option<&[u8; 32]>`, `to_base64() -> String`; `From<[u8; 32]>`, `AsRef<[u8]>`, `PartialEq<[u8; 32]>` both ways |
| `auth::Certificate::cert_type` | field, changed | `[u8; 32]` | `CertificateType` |
| `auth::Certificate::new` | function, changed | `cert_type: [u8; 32]` | `cert_type: impl Into<CertificateType>` |
| `auth::VerifiableCertificate::cert_type` | method, changed | `-> &[u8; 32]` | `-> &CertificateType` |
| `auth::Certificate::to_binary`, `signing_hash`, `sign` | behaviour | every certificate had 32 bytes of type | a type that is not 32 bytes: `CertificateValidationError("Invalid certificate type length: expected 32 bytes, received N")` |
| `auth::Certificate::verify` | behaviour | every certificate had 32 bytes of type | a type of another length verified as the head's `verify` does |
| `auth::Certificate`'s JSON, `type` | behaviour | base64 of 32 bytes, else `expected 32 bytes, got N` | another length read as canonical base64 of 1 to 128 bytes, else the reference's words |
| `auth::utils::validate_certificate_encoding` | behaviour | no type check | a type that is not 32 bytes: `CertificateValidationError("Certificate type must be 32 bytes, got N")` |
| `wallet::ReviewActionResult::txid` | field, changed | `Txid` | `Option<Txid>` |
| `wallet::ReviewActionResult`'s JSON, `txid` | behaviour | the empty text refused (`expected 32 bytes for txid, got 0`) | the empty text is `None`, and `None` is written as the empty text |

No item is removed.

## RED

On a scratch copy of the base `cbff0363` with the test files laid over it (its own target directory):

| Test file | On the base |
|---|---|
| `tests/auth_certificate_type_843.rs` | does not compile: 7 errors (E0432, `auth::CertificateType`; E0599, `as_bytes` on an array) |
| `tests/wallet_review_txid_843.rs` | does not compile: 8 errors (E0277, E0308, E0599: an `Option` where the field is a `Txid`) |
| `tests/wallet_txid_json_843w1.rs` (the stated cell) | 1 of 42 RED: `left: {"err":"expected 32 bytes for txid, got 0"}` |
| a probe through the base's own items (not committed) | 2 of 2 RED: six of seven reference certificates unreadable (`expected 32 bytes, got 1`, `16`, `31`, `33`, `39`, `128`); the review's empty text `expected 32 bytes for txid, got 0` |

On a scratch copy of the tip, one fault planted at a time and the file restored after each:

| Plant | RED |
|---|---|
| `verify` over the 32-byte path for every type | 3 of 9 in `auth_certificate_type_843.rs` (the vectors, the 1 and 128 byte certificates, the doors) |
| the writer writes a type of any length | 2 of 9 (the binary form, the 1 and 128 byte certificates) |
| a length written before an existing type's bytes | 3 of 9 |
| the bounds moved (no byte and 129 bytes held) | 1 of 9 |
| another length read from JSON without the canonical rule | 1 of 9 |
| `validate_certificate_encoding` taking any length | 1 of 9 |
| the review's empty text refused, as before | 1 of 6 in `wallet_review_txid_843.rs`; the stated cell in `wallet_txid_json_843w1.rs` |
| `None` written as `null` | 1 of 6; the stated cell |
| the `txid` member optional | 1 of 6 |

## The bytes that do not move

A 32-byte certificate's binary, JSON, signature and key ID are as before: the tests that held them hold them, green on the base and on the tip, none edited beyond the call sites the type change reached (`auth_cross_sdk_tests.rs`, `auth_certificate_field_order_249.rs`, `auth_certificate_json_268.rs`, `auth_certificate_preimage_375.rs`, `auth_identity_certificate_field_order_394.rs`, `wire_certificate_field_order_246.rs`, `wallet_txid_wires_843w1.rs` and the other certificate files). No file under `tests/vectors/` is edited; one is added.

One recorded answer moves, by the decision itself: `tests/vectors/wallet_txid_wires_843w1.json` records the empty text at `ReviewActionResult.txid` as refused. The vector stays as recorded; `tests/wallet_txid_json_843w1.rs` (`MOVED`) and `tests/wallet_txid_wires_843w1.rs` (`CELLS_MOVED`) state the cell by name and hold both the recording's answer and the answer since.

## Stated, not built

- The doors that hold a certificate's type as text keep the 32 bytes of the commit this crate follows, where the head takes 1 to 128 for an existing certificate: the requested set, the wallet's certificate validators and result checks, the binary wire (call 29), `get_verifiable_certificates`, the identity parsers. Each widening is additive. The root `CLAUDE.md` carries the row.
- `HttpWalletJson` keeps its reading of a code-5 body, so a result whose txid is the empty text is refused and no reader of this crate answers `None`. The head's client reads that answer bound to the request's inputs (`HTTPWalletJSON.ts:235-260,289-309`); that reading is additive and would need the reference's recorded cells. The row of #390 in the root `CLAUDE.md` says so.
- The reference reads a review result's `txid` member as required and recognises the answer made before construction by the empty text (`HTTPWalletJSON.ts:133-135,249`), so the type's JSON here reads the empty text as `None` and a result without the member is not read.

## Files

`src/`: `auth/certificates/certificate.rs`, `certificate_binary.rs` (new: the binary reader, moved unchanged for the file-size ratchet), `certificate_json.rs`, `certificate_type.rs` (new), `mod.rs`, `verifiable.rs`; `auth/mod.rs`; `auth/utils/validation.rs`, `verifiable.rs`; `overlay/wallet_retry_tests.rs`; `wallet/types.rs`, `wallet/types/json_forms.rs`; `wallet/substrates/http_json/review_actions.rs`.

Tests added: `tests/auth_certificate_type_843.rs`, `tests/wallet_review_txid_843.rs`, `tests/vectors/legacy_certificates_843.json`. Tests whose call sites moved with the shape: fifteen files under `tests/` and one under `tests/support/`; `tests/text_doors_any_string.rs` gained the row of `CertificateType::from_base64` (110 doors on the landing tree); `tests/arch_non_exhaustive_843d.rs`' row of `ReviewActionResult` names the head's lines.
