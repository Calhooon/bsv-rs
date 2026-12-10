# WalletWire Protocol Module
> Binary protocol for efficient wallet communication

## Overview

The WalletWire protocol provides efficient binary serialization for wallet operations. It enables remote wallet communication over any transport (HTTP, WebSocket, IPC) with minimal overhead. The protocol is binary-compatible with the TypeScript and Go BSV SDK implementations.

## Files

| File | Purpose |
|------|---------|
| `mod.rs` | Module root, WalletWire trait, the status and counterparty codes (`pub(crate)` since the 0.9.0 cut, #843, read by the codec and `flags.rs`: one definition), the `#[doc(hidden)]` re-export of the codec, the u32 field readers, the reference's strict certificate and record readers (#183) and its unique-key rule for both discovery readers (`set_unique_record_entry`, #192), the signature calls' data-type flag writer (#199), the key-related parameters' and privileged pair's writers (#193), the certificate pages' limit and total checks (`require_page_capacity`, `assert_page_count`, #190), the discovery maps' one reading for both readers (`read_discovery_maps`, `read_counted_wire_record`: strict count, key 1 to 50 bytes and safe, unique) and listActions' satoshis in the reference's bound (`read_action_satoshis`, #236), the certificate checks the readers and the writer share (`require_compressed_key`, the field-name and DER checks, #189); the u32 field readers and `integer_refusal` (`#requireInteger`'s words, `WalletWireTransceiver.ts:2018-2025`, every integer bound's; #255) |
| `result_validation.rs` | #487/#495 metadata snapshots and borrowed typed byte fields into the shared result rows; request (#496), response and whole-certificate bounds |
| `bounds.rs` | #473 pre-entry collection checks (maximum before available bytes), unsigned satoshi range/precision, getHeight precision/trailing/range, and listActions/listOutputs page readers; `read_optional_response_strings`, a result's optional list with an empty list kept apart from an absent one (#1002); generic string-array/map codecs keep their existing behavior |
| `calls.rs` | WalletCall enum (28 call codes), TryFrom/Display/method_name impls; a byte outside 1 to 28 refused as `WalletError("Invalid call code: N")`, the reference's sentence (`WalletWireProcessor.ts:276-283`, `HTTPWalletWire.ts:33-40` at `ts-stack@edf6e03`), framed code 1 by the processor and refused unsent by `HttpWalletWire` (#914; call 29, the head's certificate profile, not served) |
| `encoding.rs` | WireReader/WireWriter (`#[doc(hidden)]` since the 0.9.0 cut, #843: no part of the public contract, reachable for this repository's tests, benches and fuzz target) with Go-compatible nil sentinel and complex type support: both types, the sentinel and `WireReader`'s scalar, map and send-with reads; its record reads in `encoding_records.rs`; basic reads and `wire_length` in `reader.rs` (#458), every byte length through `wire_length`/`read_length`, compared with the bytes remaining before it is narrowed to `usize` (#192); `WireWriter`'s methods in `writer.rs`; `read_optional_query_mode` is listActions' `labelQueryMode`, 1 `any` and 2 `all` (#1002); its tests in `encoding_scalar_tests.rs` and `encoding_record_tests.rs` |
| `writer.rs` | `WireWriter`'s methods (the type is declared in `encoding.rs`; moved here whole, #1187); `certificate_bytes`, the certificate writers' one body: the reference's checks and three bounds, the fields in the signed order (#189, #246); `write_optional_query_mode` is listActions' `labelQueryMode`, 1 `any` and 2 `all` (#1002) |
| `encoding_records.rs` | `WireReader`'s record reads (the type is declared in `encoding.rs`; moved here whole, #1187): the wallet certificate, the discovery entry and its certifier, the payment and the basket insertion, the internalize output, the listed action with its inputs and outputs, the listed output |
| `encoding_scalar_tests.rs`, `encoding_record_tests.rs` | The codec's round-trip unit tests (`#![cfg(test)]`, children of `encoding`): scalars, strings, maps, send-with results and signAction spends in the one; certificates, payments, insertions, actions and outputs in the other |
| `flags.rs` | The flag bytes read as the reference reads them (#1002): a request's optional boolean and one-byte optional length by the reference's field names (`#readOptionalBooleanFlag`, `#readOptionalInt8Length`, `WalletWireProcessor.ts:46-61` at `ts-stack@edf6e03`), listActions' `labelQueryMode` (-1, 1 `any`, 2 `all`, `:831-842`), an action result's `txid` and `tx` behind their presence flags (0 or 1, `WalletWireTransceiver.ts:238-244,310-315`), a listed action's status (1 to 8, `Unknown status code: N`, `:395-399`), and the single-byte result of isAuthenticated and getNetwork (exactly one byte, 0 or 1, `:1855-1858,1915-1916`); every refusal the reference's sentence, pinned by `tests/wallet_wire_flags_1002.rs` |
| `processor.rs` | Generic server-side processor over WalletInterface; complete requests above 256 MiB refused before reader construction or allocation via #496's shared `wire_request_length`: `process_message` returns `Err(WalletError("Wallet Wire request exceeds the maximum permitted size"))`, no frame, as the reference's `transmitToWallet` throws outside `#processMessage`'s catch; exactly-at-cap accepted (`WalletWireProcessor.ts:248-274`, #505); every call it reads ends in `assert_request_consumed` (#193), then the reference's argument validation, the wallet, the result check (#216); a wallet's `WalletRefusal` or boxed `AbortAccepted` framed with its class's SDK code and words, a class with none as `Wallet operation failed` (#137, #439); the acceptance record stays in Rust; optional event formatting lives in `diagnostics.rs`; the originator read and normalization live in `originator.rs` (#338); the dispatch over the 28 calls (`process_message_inner`) and the call handlers stand in the child `processor/handlers.rs`, moved unchanged (#1187), and `process_message`, `invoke_wallet`, `encode_response` and the unit tests here |
| `processor/handlers.rs` | The processor's dispatch over the 28 calls (`process_message_inner`, `pub(super)`) and the 28 call handlers, an `impl WalletWireProcessor` block of its own, moved unchanged from `processor.rs` (#1187); the dispatch is two levels since #1324: `process_message_inner` reads the call and the originator, refuses a byte after a parameterless call's originator (`assert_parameterless_call_consumed`), and routes by the call patterns, in their order, to one private function per call family (`dispatch_key_and_status_call`, `dispatch_action_and_output_call`, `dispatch_certificate_and_discovery_call`) whose `match` holds the call arms as they stood, a call outside its family answered by `undispatched` as an unknown code (`Invalid call code: N`, code 1), never a panic (each of the 28 codes reaching its own call, the wallet's recorded method or the refusal's named call, and the three family functions, the outer dispatch and its two free functions holding no panic site, are pinned by `tests/wallet_wire_call_code_callcode.rs`); each read call ends in `assert_request_consumed`, then the argument validation, `invoke_wallet`, the result check; the twelve full-wallet stubs |
| `txid_codec.rs` | The one codec pair for a transaction id (#843, W1): `write_txid(&Txid) -> [u8; 32]` and `read_txid(&[u8]) -> Option<Txid>`, the 32 bytes as the wallet wire and the certificate binary carry them (display order), and the reader's and writer's `read_txid`/`write_txid` methods over them; the only code under `src/` outside `src/transaction/` that names `to_display_bytes` or `from_display_bytes` (`tests/arch_one_txid_843w1.rs`). The fifteen sites: reads `read_outpoint`, `read_txid_hex`, `read_send_with_result`, `read_wallet_action`, the createAction and signAction results' flagged txid (`flags.rs`, `read_flagged_txid_and_tx`), `auth::Certificate::from_binary`, the overlay lookup's binary answer's outpoint txid (`overlay` with `http`, `read_txid` compiled for it there); writes `write_outpoint`, `write_txid_hex`, `write_send_with_result`, `write_wallet_action`, the transceiver's knownTxids and its two sendWith lists, `auth::Certificate::to_binary`. A slice that is not 32 bytes is `None`, answered by each reader in its own words. No byte moved: `tests/wallet_txid_wires_843w1.rs` replays the base's recording |
| `reader.rs` | The basic `WireReader` methods, precision check and `wire_length` (#458): short reads return `WalletError("ReaderUint8Array read exceeds available data")`; byte and collection lengths from `2^53` use `number too large to retain precision - use readVarIntBn` before a read, with signed `u64::MAX` retained as absence. Migration: match `WalletError(message)` instead of `ReaderUnderflow { .. }` for `WireReader` short reads; primitives `Reader` unchanged |
| `originator.rs` | The header originator (#338, #458, #471): processor refuses a declared length above 250 before reading, code 1 in the reference's words; after strict UTF-8, strips exactly one leading BOM before the empty check (`None` for BOM-only) and `validate_originator`. A second or nonleading BOM survives decoding, then edge BOMs are trimmed by validation. Transceiver validates and encodes without decoding, code 6 on an invalid name or length, with a checked `u8` conversion; bad UTF-8 is code 1 in Node 22's `toUTF8Strict` words |
| `diagnostics.rs` | Optional tracing event formatting shared by ordinary refusals and accepted-abort records (#439); preserves the processor target, message, call, class and error fields while keeping the processor below its line ceiling; built only under `tracing`, so the nightly's wire surface measures under `full,http,tracing` with `tests/wire_tracing_sink.rs` beside its selection (#603) |
| `validation.rs` | The processor's `validateWalletArgs` and `validateWalletResult` (`ts-stack@edf6e03` `validationHelpers.ts`, `WalletResultValidation.ts`) for the wired calls, in the reference's words: an argument refused code 6 (`WERR_INVALID_PARAMETER`), a result refused code 1; `Refusal` (the code and the words a frame carries); getHeaderForHeight's height in `#requireInteger`'s words (#216); the 256 MiB byte bound `substrates::byte_fields::MAX_BYTES`, the one definition (#532); the two linkage calls' raw keys judged as points and their args built, revealSpecificKeyLinkage's absent counterparty refused (#226); the error-to-frame conversion (`From<Error> for Refusal`, `explicit_wallet_code`: a `WalletRefusal`'s or `AbortAccepted`'s class's `wire_code`; `wire_message` keeps its message, #137, #439); all nine cryptographic argument validators and canonical DER predicate shared with `../validation/crypto.rs` (#415, #420); the five remaining validators moved there, the wire wrappers preserving their existing refusal texts; specific linkage takes its required counterparty from the shared validator, removing the unreachable second refusal (#427); getPublicKey's result key read through `wallet::validate_result_public_key`, the one reading of the result rule (#588; pinned by `public_key_result_588_tests.rs`) |
| `requests.rs` | The processor's request readers for the two linkage calls, the privileged flag and reason ahead of the keys as the reference reads them (#191), the keys 33 raw bytes in a private request type for validation to judge (#226); for verifyHmac, the 32 raw HMAC bytes ahead of the data, and for createSignature and verifySignature, the data-type flag (`1` the data, `2` the hash, another refused), verifySignature's signature ahead of it (#199); the seven key-related calls' requests whole, the privileged pair inside the key-related parameters and seekPermission last, getPublicKey's identityKey byte ahead, and `assert_request_consumed`, a byte after the last field refused (#193); a flag or a reason length outside its range refused in the reference's words (`flags.rs`, #1002) |
| `results.rs` | The processor's result writers for the two linkage calls, the three keys ahead of everything as the reference writes them (#194); for encrypt, decrypt, createHmac and createSignature, the bytes alone, and for verifyHmac, verifySignature and waitForAuthentication, nothing after the error byte, a false verdict an error frame (#197); abortAction's, the error byte alone or a refusal framed code 8 (#206); `on_chain_is_not_aborted`, a wallet's on-chain `AbortAccepted` read as `aborted: false` (#819) |
| `transceiver.rs` | Client-side message serialization: the complete request frame above 256 MiB refused after building and before any transport allocation or send, uncoded `WalletError("Wallet Wire request exceeds the maximum permitted size")`, at-cap sent (`WalletWireTransceiver.ts:95-133`, `WalletWire.ts:9` at `ts-stack@edf6e03`; #496); getHeight delegates to `bounds.rs` (#473); the struct, the frame exchange and the key and status calls; the action and output calls in `transceiver_actions.rs`, the certificate calls, getHeaderForHeight and waitForAuthentication in `transceiver_certificates.rs` (#1187, moved unchanged), linkage in `linkage.rs`, discovery in `discovery.rs`; an error frame coded 2 to 8 read as `WalletRefusal` with its class (`frame_error`, #137); originator validated before constructing a frame, normalized length checked without a truncating cast (#338); isAuthenticated's verdict and getNetwork's network read as the reference reads them (`flags.rs`, #1002) |
| `transceiver_actions.rs` | The transceiver's createAction, signAction, abortAction, listActions, internalizeAction, listOutputs and relinquishOutput, an `impl WalletWireTransceiver` block of its own beside the struct's file, moved unchanged from `transceiver.rs` (#1187); the two action/output pages delegate to `bounds.rs` (#473); noSendChange checked before its entries; internalizeAction always validates before encoding, so the unreachable missing-payment refusal and empty-insertion fallback are removed (#393; the two `*_guard_precedes_encoding_and_sending` tests); an action result's presence flags read as the reference reads them (`flags.rs`, #1002); listOutputs' balance query told by its basket (#843); createAction's request is written by `write_create_action_inputs`, `write_create_action_outputs` and `write_create_action_options`, and its result's `noSendChange` and `signableTransaction` read by `read_no_send_change` and `read_signable_transaction`, private functions of the file called in the order the statements stood (#1324) |
| `transceiver_certificates.rs` | The transceiver's acquireCertificate, listCertificates, proveCertificate, relinquishCertificate, getHeaderForHeight and waitForAuthentication and `parse_certificate_from_binary`, moved unchanged from `transceiver.rs` (#1187); proveCertificate's keyring checked before its entries; acquireCertificate's members after the protocol byte are written by `write_acquisition_members` (the revocation outpoint, signature and keyring revealer by `write_revocation_signature_and_revealer`), the list and proof requests by `list_certificates_request` and `prove_certificate_request`, and a listed certificate's keyring and verifier read by `read_listed_keyring` and `read_listed_verifier`, private functions of the file called in the order the statements stood (#1324) |
| `discovery.rs` | Both discovery calls, the existing typed/page reader, and the #495 shared result pass at reference :1796/:1842, enabled by `wallet` on native and wasm without `http`; no byte-field JSON round trip or BEEF parse |
| `linkage.rs` | The transceiver's revealCounterpartyKeyLinkage and revealSpecificKeyLinkage (#406), the reference's request and answer (`ts-stack@edf6e03` `WalletWireTransceiver.ts:790-924`): the arguments judged before a byte is sent and the answer after it is read (each key a point, the level 0 to 2, no trailing byte, then the result bound to the request), the processor's `validation.rs` checks reused |

## Architecture

```
┌───────────────────────────┐         ┌───────────────────────────┐
│  WalletWireTransceiver    │         │  WalletWireProcessor      │
│        (Client)           │         │        (Server)           │
└───────────┬───────────────┘         └───────────┬───────────────┘
            │                                     │
            │       Binary Message                │
            │ ───────────────────────────────────>│
            │                                     │
            │       Binary Response               │
            │ <───────────────────────────────────│
            │                                     │
            └─────────────────────────────────────┘
                        WalletWire
                       (Transport)
```

## Wire Protocol Format

### Request Frame

```
┌─────────┬──────────────┬────────────┬────────────────┐
│ Call    │ Originator   │ Originator │ Serialized     │
│ Code    │ Length       │ String     │ Parameters     │
│ (1 byte)│ (1 byte)     │ (N bytes)  │ (variable)     │
└─────────┴──────────────┴────────────┴────────────────┘
```

The transceiver's methods take `originator: Option<&str>` as `WalletInterface` does (#329): `None` and `Some("")` are written as the length-0 originator, and the processor reads length 0 back as `None` (a named originator validated, trimmed, lower-cased and its port dropped, #338). The reference's processor reads length 0 as `''` (`WalletWireProcessor.ts:292-294` at `ts-stack@edf6e03`): the divergence is a row of `docs/DIVERGENCES.md`.

The reader also maps a BOM-only header to `None` (#471): strict UTF-8 decoding removes one leading U+FEFF before that empty check, matching Node 22's `toUTF8Strict` (`utils.ts:224-228`). A second or nonleading BOM survives decoding; `validateOriginator` then trims edge BOMs (`validationHelpers.ts:1005`), so `BOM + a.b`, `BOM + BOM + a.b` and `a.b + BOM` all dispatch `a.b`. Go's `wallet/serializer/frame.go:54-58` at `2ca481c` preserves the bytes without BOM removal. The transceiver's validation and encoding do not decode or apply this reader rule.

A declared originator length above 250 is refused before reading it: code 1, `Invalid originator length: expected at most 250 bytes, received N` (`WalletWireProcessor.ts:286-294`, outer catch `:2379-2396`). A named originator is normalized by `validate_originator`; an invalid one is code 6 in its words. The transceiver validates before constructing a frame (`WalletWireTransceiver.ts:95-100`), so a 256-byte name is `InvalidParameter`, `The originator parameter must be no more than 250 length.`, with no frame written. Its normalized length uses a checked conversion. The conversion's error arm is unreachable after the validator's 250-byte cap and is retained with that reason (#458).

A bad-UTF-8 originator is code 1, `The encoded data was not valid for encoding utf-8` (`WalletWireProcessor.ts:292-293`, `utils.ts:224-228`, Node v22.18.0). A short originator at a declared length of at most 250 is code 1, `ReaderUint8Array read exceeds available data` (`ReaderUint8Array.ts:38-59`). Throughout request and response reads, short bytes, integers and varints and byte lengths below `2^53` use those reader words. Before a byte read, lengths from `2^53` through `u64::MAX - 1` (also `u64::MAX` at unsigned sites) use `number too large to retain precision - use readVarIntBn` (`readVarIntNumStrict.ts:30-36`), code 1 when framed by the processor. Signed `u64::MAX` is `-1`: optional fields skip the read as absence, while `read(-1)` uses the reader words. The primitives reader keeps its own typed `ReaderUnderflow`.

### Response Frame (Success)

```
┌─────────┬────────────────────────────────────────────┐
│ Error=0 │ Serialized Result                          │
│ (1 byte)│ (variable length)                          │
└─────────┴────────────────────────────────────────────┘
```

### Response Frame (Error)

```
┌─────────┬────────────────┬────────────────┬──────────┐
│ Error≠0 │ Message Length │ Error Message  │ Stack    │
│ (1 byte)│ (varint)       │ (UTF-8)        │ (varint) │
└─────────┴────────────────┴────────────────┴──────────┘
```

The processor writes the reference's error frame (`WalletWireProcessor.ts:2370-2418` at `ts-stack@edf6e03`, #202). Every wallet call goes through `invoke_wallet`, the reference's `#invokeWallet` (`:2402-2418`): a wallet error with a code 2 to 8 (`explicit_wallet_code`: an `Error::WalletRefusal` or `Error::AbortAccepted` whose `WalletRefusalClass` has a `wire_code`, the SDK's seven, #137, #439) keeps its words and code; a refusal of a class with none (the toolbox's `WERR_*` classes, whose `code` is their name, and `WERR_INVALID_MERKLE_ROOT`, whose 8 is the toolbox's JSON alone) is framed as an un-coded error; every other is replaced by `Wallet operation failed`, code 1 (`:2417`), so a wallet's words never reach the wire. The processor's own errors (its reading of the request, the three false verdicts and a refused abort raised after the wallet answers, the twelve full-wallet stubs) keep their words: a `WalletError` its words, any other variant its `Display` sentence, never the crate's `Display` prefix. The message is cut at 4096 bytes at the byte; the stack an empty string, a varint 0. The wallet's words are not on the wire; with the `tracing` feature (off by default, not in `full`, #212) `invoke_wallet` emits one `warn` event where it chooses the constant: `call` (`WalletCall::method_name`), `error` (the wallet error's `Display`; a refusal's or accepted-abort record's words, with `class` its name beside them, #137, #439), the message `wallet error framed as Wallet operation failed`, and for a `WalletRefusal` or `AbortAccepted` one `warn` event with `call` and `class` (the reference's name), the message `wallet refusal framed with its code` (#137), save a wallet's `AbortAccepted` of kind `OnChain` answered to abortAction, which `on_chain_is_not_aborted` reads as `aborted: false` before `invoke_wallet` sees an error, so no event is emitted for it (#819); nothing else is instrumented and the frame is the same bytes either way (`tests/wire_tracing_sink.rs`). The transceiver reads a frame coded 2 to 8 as `WalletRefusal { class, message }`, the class of the code, as the reference's client throws `new WalletError(message, code)` (`WalletWireTransceiver.ts:153`, #137), save code 8 on abortAction, read as `aborted: false` (#206); code 1 and a code above 8 as `WalletError("wallet error (code N): <message>")`.

An `AbortAccepted` record is a Rust-side reading of an abort guard's refusal (#439; its `kind`, #604). Of kind `OnChain`, answered to abortAction, it is the reference's `aborted: false` for that fact (`StorageProvider.ts:1090,1149` at `ts-stack@57c5f1305`): `results::on_chain_is_not_aborted`, which `handle_abort_action` wraps the wallet's call in, reads it as such, so the frame is code 8 in the reference's words (`WalletWireProcessor.ts:812-820`), whatever its class, and this crate's transceiver reads it as `aborted: false` (#819; `tests/wallet_abort_on_chain_819.rs`). Of every other kind its wire frame is byte for byte the corresponding `WalletRefusal`: the status guard's `InvalidParameter` travels as code 6 with its full message; the shared guard's `InvalidOperation` has no SDK wire code and travels as code 1, `Wallet operation failed`. No acceptance field is encoded; the kind decides the frame on abortAction alone. `WalletFault` follows `WalletError` on the wire.

## Call Codes

| Code | Method | Code | Method |
|------|--------|------|--------|
| 1 | createAction | 15 | createSignature |
| 2 | signAction | 16 | verifySignature |
| 3 | abortAction | 17 | acquireCertificate |
| 4 | listActions | 18 | listCertificates |
| 5 | internalizeAction | 19 | proveCertificate |
| 6 | listOutputs | 20 | relinquishCertificate |
| 7 | relinquishOutput | 21 | discoverByIdentityKey |
| 8 | getPublicKey | 22 | discoverByAttributes |
| 9 | revealCounterpartyKeyLinkage | 23 | isAuthenticated |
| 10 | revealSpecificKeyLinkage | 24 | waitForAuthentication |
| 11 | encrypt | 25 | getHeight |
| 12 | decrypt | 26 | getHeaderForHeight |
| 13 | createHmac | 27 | getNetwork |
| 14 | verifyHmac | 28 | getVersion |

`WalletCall` provides: `as_u8()`, `method_name()` (returns camelCase name), `TryFrom<u8>`, and `Display`. `TryFrom<u8>` refuses every other byte as `Invalid call code: N` (#914; `tests/wallet_wire_call_code_callcode.rs`).

## Serialization Rules

### Go-Compatible Nil Sentinel

Optional strings, bytes, string arrays, and string maps use `VarInt(u64::MAX)` (9 bytes: `FF FF FF FF FF FF FF FF FF`) as a nil/absent sentinel, matching the Go SDK's `VarInt(math.MaxUint64)` encoding. This is used in `read/write_optional_string`, `read/write_optional_bytes`, `read/write_string_array`, `read/write_string_map`, and `read_optional_string_map` (its writer removed in 0.9.0, bsv-rs#184). No frame the reference reads strictly is read through a sentinel reader (#183): a certificate's fields, the listCertificates keyring and the discovery maps are `readVarIntNumStrict` counts, nine 0xFF refused; `read_string_map` has no caller in the crate, `read_optional_string_map` has no caller in the crate; its writer was removed (bsv-rs#184).

Empty optional strings and empty optional bytes are treated the same as `None`: both write the nil sentinel. This matches Go SDK behavior. String-array entries instead use plain lengths on read and write, including `00` for `""` (#458; `WalletWireProcessor.ts:926-929,1033-1036`). Go's `WriteStringSlice` writes that entry as nine `0xFF` (`util/writer.go:212-221` at `2ca481c`) and reads it as `""` (`util/reader.go:152`); this crate refuses that sentinel entry with the reference's precision words.

### Optional and Signed VarInt (#149)

Optional numeric fields (sequence numbers, lockTime, version, every `limit` and `offset`) are the plain varint when present and `VarInt(u64::MAX)` (nine `0xFF`, BRC-100's `-1`) when absent, as TS `writeVarIntNum` and Go `WriteOptionalUint32` write them; `10` is `0x0A`. `write_signed_var_int(field, v)` writes `-1` as nine `0xFF` and refuses any other negative naming the field; `read_signed_var_int` reads nine `0xFF` as `-1` and refuses a value above `i64::MAX`. listOutputs' `offset` is an `i32`: `-1` (the newest output) leaves as absence's bytes, as TS's does, and below `-1` the transceiver refuses. A `u32` field's reader refuses above `u32::MAX` (`read_var_int_u32`, `read_optional_var_int_u32`, `mod.rs`) in `#requireInteger`'s words, `Invalid <fieldName>: expected an integer from 0 to 4294967295, received <value>`, with the reference's name for the site (`listActions totalActions`, `listActions version`, `listActions lockTime`, `listActions input sequenceNumber`, `listActions output outputIndex`, `listOutputs totalOutputs`, `listCertificates totalCertificates`, `discovery totalCertificates`, `outpoint index`; `WalletWireTransceiver.ts:380-738`, `:1501-1506`, `:1676-1681`; #255); the three readers the reference bounds only in its validators keep this crate's names (`signAction spend sequenceNumber`, `sign action spend input index`, `internalize output index`; the changelog's #255 parity note). Until 0.8.x this was ZigZag (`10` as `0x14`, absence as `0x01`).

**listOutputs' total (#843).** `ListOutputsResult::total_outputs` is a `u64`, the reference's `PositiveInteger64OrZero` at its head (`ts-stack@11faa7d16` `Wallet.interfaces.ts:36-44,662-673`). `read_outputs_page(limit, balance)` (`bounds.rs`) reads a BRC-112 balance query's total (`crate::wallet::balance_query::is_balance_query` on the request's basket: `balance <basket>` or `p <module> balance <basket>`, `moduleBalanceQuery.ts:1,19-21`) as the whole canonical varint, to 2^64 - 1 (`read_var_int`; `readVarIntBnStrict`, `WalletWireTransceiver.ts:725-733`), and every other query's through `read_var_int_u32("listOutputs totalOutputs")` as before; `assert_page_count` takes the total as a `u64` (the other three calls widen theirs) and compares the page's length by a checked widening; the result check then refuses a balance answer carrying an output or a BEEF (`substrates/result_values/lists.rs`, `balance`). The head's optional request extension for a per-output `spendable` byte is not ported (the changelog's #843 parity note). Pinned by `tests/wallet_list_outputs_total64_843.rs`.

The eleven `read_var_int_u32` callers check `readVarIntNumStrict(false)` precision before the integer bound (#458): the four page totals (`WalletWireTransceiver.ts:381,652,1502,1677`), action version and lockTime (`:438,444`), input sequenceNumber (`:492`), output outputIndex (`:518`), outpoints (`:734`, `Certificate.ts:353`), signAction spend index and internalize output index (`WalletWireProcessor.ts:662,1082`). None is a raw reference read. Above `2^53 - 1` the precision words take precedence; below it the field-specific `u32` refusal is unchanged.

### Type Encoding

| Type | Encoding |
|------|----------|
| `u8`, `i8` | 1 byte |
| `u16`, `u32`, `u64` | Little-endian |
| `varint` | Variable (1-9 bytes) |
| `signed_var_int` | Plain varint; `-1` as `u64::MAX` (nine `0xFF`) |
| UTF-8 string | `varint(len) + bytes` |
| Optional string | `varint(len or MaxUint64) + bytes` (Go-compat nil sentinel) |
| Optional bytes | `varint(len or MaxUint64) + bytes` (Go-compat nil sentinel) |
| Optional bool | `i8(-1=None, 0=false, 1=true)`; a request's, read by the processor, refuses another byte naming the field (`Invalid seekPermission flag: expected -1, 0, or 1, received N`, #1002) |
| String array | `varint(count or MaxUint64) + strings...` (Go-compat nil sentinel) |
| String map | `varint(count or MaxUint64) + (key, value)...` in the map's order (#385; Go sorts), the reader the order received (Go-compat nil sentinel) |
| Optional string map | `varint(count or MaxUint64) + (key, value)...` in the order received (Go-compat nil sentinel) |
| Outpoint | `32 bytes (txid) + varint(vout)`; the txid in display order (the decoded hex text, unreversed, as the reference writes it, `WalletWireTransceiver.ts:724-726,732` at `ts-stack@edf6e03`): a `Txid` holds wire order and is converted through `txid_codec.rs`' pair alone (#843, W1) |
| Public key | 33 bytes (compressed) |
| Counterparty | `0=None, 11=Self, 12=Anyone, else=33-byte pubkey` |
| Protocol ID | `u8(security_level) + string(name)` |
| Optional Protocol ID | `u8(255) + empty string` for None (no request uses it since #193: getPublicKey writes the reference's `[0, "default"]` for an absent protocol) |
| Privileged pair | `i8` flag (-1 absent) + `i8` reason length (-1 absent) + UTF-8 bytes, a reason past 127 bytes refused before writing (#193) |
| Action status | `i8` 1 to 8; listActions' reader refuses another byte (`Unknown status code: N`, #1002). `write_action_status(None)` and `read_action_status`'s `None` are -1, a byte no method of the wire carries |
| listActions `labelQueryMode` | `i8` -1 absent, 1 `any`, 2 `all` (`write_optional_query_mode`, `read_optional_query_mode`; #1002, 0 and 1 until then) |
| listOutputs `tagQueryMode` | `i8` -1 absent, 1 `all`, 2 `any` (the other assignment; written inline by `list_outputs`) |
| listOutputs `include` | `i8` -1 absent, 1 `locking scripts`, 2 `entire transactions` (written inline by `list_outputs`) |
| Presence flag of a result (createAction and signAction `txid` and `tx`, createAction `signableTransaction`, listCertificates `keyring`; a listed action's `isOutgoing`, an output's `spendable`) | `i8` 0 or 1, another byte refused in the reference's words (`Invalid createAction txid present flag: expected 0 or 1, received N`; #1002, #183) |
| isAuthenticated, getNetwork result | exactly one byte, 0 or 1 (`Wallet Wire <call> response has an invalid length`, `Wallet returned an invalid authentication verdict`, `Wallet returned an invalid network`; #1002) |
| SendWithResultStatus | `1=unproven, 2=sending, 3=failed`, another byte refused `Unknown sendWith result status code: N` (N signed, the reference's `readInt8`; BRC-100 `wallet/0100.md:1726`, #590) |

### Flag bytes against the reference (#1002)

Every flag byte and optional scalar of the 28 methods is set beside the reference's transceiver and processor (`ts-stack@edf6e03`) in one table, `docs/lanes/fix-1002-wire-flags.md`, and held by `tests/wallet_wire_flags_1002.rs` against the reference's recorded frames (`tests/vectors/wallet_wire/flags_1002.json`: 61 request frames, 33 result frames, 26 requests and 28 results with a flag out of range). Two rules a change here must keep: a mode's assignment is the method's (listActions 1 `any`, 2 `all`; listOutputs 1 `all`, 2 `any`), so one helper serves one field; and a result's flag is read strictly (0 or 1, a status 1 to 8, a single byte exactly one byte long), in the reference's words. Stated, not conformed: `WalletActionOutput`'s `tags` and `basket` are not optional (an absent `tags` is written as a count of 0), and `write_optional_bytes` / `write_optional_string` write a present empty value as absent (the reference's transceiver does for a request's optional string; its processor writes a result's present empty script as a length of 0).

### Counterparty Encoding

```rust
pub(crate) mod counterparty_codes {
    pub(super) const UNDEFINED: u8 = 0;   // None
    pub(super) const SELF: u8 = 11;       // Counterparty::Self_
    pub(super) const ANYONE: u8 = 12;     // Counterparty::Anyone
    // Other values: first byte of 33-byte compressed public key
}
```

### Action Status Codes

```rust
pub(crate) mod status_codes {
    pub(super) const COMPLETED: i8 = 1;
    pub(super) const UNPROCESSED: i8 = 2;
    pub(super) const SENDING: i8 = 3;
    pub(super) const UNPROVEN: i8 = 4;
    pub(super) const UNSIGNED: i8 = 5;
    pub(super) const NOSEND: i8 = 6;
    pub(super) const NONFINAL: i8 = 7;
    pub(super) const FAILED: i8 = 8;
    pub(super) const UNKNOWN: i8 = -1;
}
```

## WireReader / WireWriter

`WireReader<'a>` and `WireWriter` are no part of the public contract (the 0.9.0 cut, #843, the decision of 2026-11-17 recorded there): `#[doc(hidden)]` at their one re-export, the module docs saying so, they may change or vanish in any release; the tests, the benches, `fuzz_wire_protocol` and one dependent's test keep compiling. The six methods that wrote or read a 0/1 mode byte no wire call carries (`write_query_mode`, `read_query_mode`, `write_output_include`, `read_output_include`, `write_optional_output_include`, `read_optional_output_include`) are removed (the decision of 2026-11-15 recorded on #843); `tests/arch_removed_names_843.rs` holds both. They wrap the primitives `Reader`/`Writer` with Go-compatible nil sentinel support and wallet-specific type methods.

**Basic types:** `read/write_u8`, `i8`, `u16_le`, `u32_le`, `u64_le`, `var_int`, `signed_var_int`, `optional_var_int`, `bytes`, plus `read_remaining`/`remaining`/`is_empty`/`position` on reader and `len`/`is_empty`/`as_bytes`/`into_bytes`/`with_capacity` on writer.

**Wire protocol types (both reader and writer):**
- `string`, `optional_string`, `optional_bytes`, `string_array`
- `optional_bool`, `outpoint`, `outpoint_string`, `counterparty`
- `protocol_id`, `optional_protocol_id`, `action_status`
- `txid_hex`, `pubkey_hex` (reader only), `optional_query_mode` (listActions' `labelQueryMode`)
- `string_map`, `optional_string_map`
- `send_with_result_status`, `send_with_result`, `send_with_result_array`
- `sign_action_spend`, `sign_action_spends`
- `wallet_certificate`, `optional_wallet_certificate`
- `identity_certifier`, `optional_identity_certifier`, `identity_certificate`
- `wallet_payment`, `optional_wallet_payment`
- `basket_insertion`, `optional_basket_insertion`
- `internalize_output`
- `wallet_action_input`, `wallet_action_output`, `wallet_action`
- `wallet_output`

**Writer-only:** `optional_string_array` (writes `None` as nil sentinel, `Some` as count + elements).

`WireWriter` implements `Default`.

**WalletCertificate wire format (Go-compatible):** `type(32 raw bytes, base64) -> serial(32 raw bytes, base64) -> subject(33 pubkey) -> certifier(33 pubkey) -> revocation outpoint -> fields(map, in the signed order, bsv-rs#246) -> signature(remaining bytes, no length prefix)`. `read_wallet_certificate` reads it as `Certificate.fromBinary` does (`ts-stack@edf6e03` `Certificate.ts:329-408`, #183): the keys 33 bytes that decompress to a point (`:342`, `:347`), the field count strict, at most 100,000 and a third of the bytes remaining (`:357-363`), each name 1 to 50 bytes, safe, unique (`:367-374`), each value at most 1 MiB, the signature at most 72 bytes through `Signature.fromDER`'s checks and kept as `toDER` re-encodes it (`:390-397`); the checks are `mod.rs`'s (`read_compressed_key`, `read_certificate_fields`, `read_certificate_signature`).

**IdentityCertificate wire format (the writer's, the reference's `#serializeDiscoveryResult` and Go's `SerializeIdentityCertificate`, bsv-rs#182):** `VarInt(cert_len) + cert_bytes (WalletCertificate format) -> name, iconUrl, description (plain varint-length strings, an absent one empty) -> trust (u8) -> keyring (varint count + (varint-length key, varint-length raw bytes of the base64 value) in the map's order, the reference's `#recordEntries`, where Go sorts; #385) -> decrypted fields (string map)`; no present-flag byte, no NIL sentinel, an absent map a count of 0; a trust outside 1 to 10 refused before a byte is written (the reference's reader refuses the frame, `WalletWireTransceiver.ts:1710`; bsv-rs#183). `read_identity_certificate` and `read_optional_identity_certifier` read the same bytes as the transceiver's discovery reader does (bsv-rs#184): an empty iconUrl or description reads as the empty string, an empty map as an empty map (the five members are required on the wallet type since bsv-rs#105 item 4, 2026-10-26; before it the readers gave `Some("")` and `None`, and the writer refused an absent certifier info before a byte was written until #105 item 4 made `certifier_info` required, #183); the old layout's bytes are refused; a repeated key in either map is refused in the transceiver's words, `Duplicate discovery public keyring key: <k>` (`#setUniqueWireRecordEntry`, `WalletWireTransceiver.ts:1992-2002`; bsv-rs#192), where it kept the later value. Since bsv-rs#236 the maps are the transceiver's own reading (`read_discovery_maps`): a strict count (at most 100,000, no more than the bytes left, `WalletWireTransceiver.ts:1711-1716`, `:1955-1969`), each key 1 to 50 bytes and not `__proto__`, `constructor` or `prototype` (`#readRecordKey`, `:1979-1990`), in the reference's words. Since bsv-rs#247 the trust byte is the transceiver's reading too: `read_identity_certifier`, which the transceiver's discovery reader reads its certifier info through, refuses one outside 1 to 10 in `#requireInteger`'s words (`WalletWireTransceiver.ts:1710`, `:2018-2025`), `Invalid discovery trust: expected an integer from 1 to 10, received <n>`, so Go's zero value (trust 0, which #184 read as `Some` with empty strings and trust 0) is refused. The three writer helpers of the old layout, `write_identity_certifier`, `write_optional_identity_certifier` and `write_optional_string_map`, deprecated by bsv-rs#184, are removed in 0.9.0 (the owner's word of 2026-10-25): no reference frame carries a present flag or a NIL-sentinel map; a test that needs the old bytes assembles them by hand (`the_layout_before_182_is_refused`).

**WalletAction wire format (Go-compatible):** `txid(32) -> satoshis(unsigned VarInt) -> status(i8) -> isOutgoing(optional bool) -> description(string) -> labels(VarInt count or MaxUint64 when absent, #1002) -> version(VarInt) -> lockTime(VarInt) -> inputs(VarInt count or MaxUint64) -> outputs(VarInt count or MaxUint64)`.

**WalletActionOutput field order:** `OutputIndex -> Satoshis -> LockingScript -> Spendable -> OutputDescription -> Basket -> Tags -> CustomInstructions`.

**WalletOutput field order:** `Outpoint -> Satoshis -> LockingScript -> CustomInstructions -> Tags -> Labels` (no `spendable` field on wire, defaults to `true`); `tags` and `labels` each a count, or MaxUint64 when `None`, an empty list read back as `Some(vec![])` (#1002).

**WalletActionInput:** `sequence_number` is VarInt (not u32_le), matching Go.

**String maps:** written in the map's order and read in the order received, as the reference's `Object.entries` and record readers (`WalletWireTransceiver.ts:1389`, `:1416`, `:1583`, `:1815`, `WalletWireProcessor.ts:2523`, `:2542`); the wallet types' certificate maps are `IndexMap`s (#385). Go sorts the keys (`util/writer.go:247-258` at `go-sdk@2ca481c`); a certificate's own fields stay in the signed order, `localeCompare`'s.

**Tests:** Comprehensive roundtrip tests for every type including edge cases (empty collections, unicode strings, large data, all security levels, all action statuses, negative satoshis).

## Processor (Server-Side)

`WalletWireProcessor<W: WalletInterface>` handles incoming binary messages, dispatches to wallet methods, and returns serialized responses.

**Configuration:**
- `new(wallet)` - the processor over its wallet
- `wallet()` - accessor; getNetwork and getVersion answer the wallet's `get_network` and `get_version` (`with_config`, `network()` and `version()`, deprecated in #222, removed in 0.9.0)

**Fully implemented handlers (delegated to wallet):**
- getPublicKey, encrypt, decrypt, createHmac, verifyHmac
- verifyHmac, createSignature, verifySignature: the requests in the reference's order (`requests.rs`, #199): verifyHmac the key-related parameters, the HMAC's 32 raw bytes, then the data behind its length (`WalletWireProcessor.ts:1502-1509`); the signature calls a data-type flag, `1` then the data behind its length or `2` then the 32-byte hash, another value refused as `Invalid <call> data type flag: expected 1 or 2, received N` (`:1533-1543`, `:1576-1586`), verifySignature's forSelf and signature ahead of it (`:1569-1573`)
- the seven key-related calls (#193): the key-related parameters are the protocol, key ID, counterparty, then the privileged flag and reason (`#decodeKeyRelatedParams`, `WalletWireProcessor.ts:2564-2583`), each call's own fields after them and seekPermission last; getPublicKey's identityKey a byte 0 or 1, then the privileged pair alone, or the key-related parameters and forSelf (`:1386-1403`). The three fields pass through to the wallet. A request with a byte after its last field is refused, `Wallet Wire <call> request contains trailing data` (`#assertRequestConsumed`, `:2433-2437`), for every call the processor reads (the seven, the two linkage calls, getHeaderForHeight, the five with no parameters; abortAction reads the rest of the request as the reference's bytes, #206); the twelve stubs read nothing
- createSignature, verifySignature: the results as the reference writes them (`results.rs`, #197): encrypt, decrypt, createHmac and createSignature the error byte then the ciphertext, plaintext, 32 HMAC bytes or DER alone, no length (`WalletWireProcessor.ts:1443-1444`, `:1470-1471`, `:1495-1496`, `:1559-1560`); verifyHmac and verifySignature the error byte alone, a false verdict the reference's error frame (`HMAC is not valid`, `Signature is not valid`; `:1520-1525`, `:1597-1602`)
- revealCounterpartyKeyLinkage, revealSpecificKeyLinkage: the request in the reference's order (`requests.rs`, #191): counterparty linkage the privileged flag (`i8`) and reason (`i8` length, -1 absent) then the two keys (`WalletWireProcessor.ts:1739-1747`); specific linkage the protocol, key ID, counterparty, privileged flag and reason, then the verifier (`:1790-1797`, `:2564-2583`); the three keys read as 33 raw bytes, as the reference reads them, and judged by validation (#226). The responses in the reference's order (`results.rs`, #194): the prover, verifier and counterparty, then revelationTime, encryptedLinkage, encryptedLinkageProof (`WalletWireProcessor.ts:1761-1781`); or the protocol, keyID, encryptedLinkage, encryptedLinkageProof, proofType (`:1811-1841`)
- isAuthenticated, waitForAuthentication, getHeight, getHeaderForHeight: waitForAuthentication's result the error byte alone, a false verdict an error frame (`Wallet did not affirmatively authenticate`, `:1636-1643`, #197); isAuthenticated keeps its verdict byte (`:1618-1622`)
- abortAction (#206): the rest of the request is the reference's bytes, handed to the wallet's `abort_action` as base64 (`WalletWireProcessor.ts:785-796` at `ts-stack@edf6e03`), an empty one refused code 6, `The reference parameter must be valid base64 string` (`validationHelpers.ts:488-498`, `:893-899`); `aborted: true` is the error byte alone (`:806-809`), `aborted: false` the reference's error frame, code 8 (`abortRefused`, `WalletError.ts:79`), `The wallet refused to abort this action because it has already been broadcast` (`:797-804`), raised after the wallet answers and so in its own words; a wallet's `AbortAccepted` of kind `OnChain` is read as `aborted: false` (#819)
- getNetwork, getVersion: the wallet's `get_network` and `get_version` forwarded through `invoke_wallet`, never the processor's own (`WalletWireProcessor.ts:1701-1705`, `:1721-1725` at `ts-stack@edf6e03`, #222); the network one byte, 0 mainnet, 1 testnet (`:1710`), its rule (`mainnet or testnet`, `WalletResultValidation.ts:2299-2303`) the `Network` type's; the version its UTF-8 bytes with no length prefix (`:1730`), refused outside 7 to 30 bytes, code 1, `Invalid getVersion result version: expected 7–30 UTF-8 bytes` (`:2304-2306`). `ProtoWallet` answers mainnet and `bsv-rs-<CARGO_PKG_VERSION>`

**Stub handlers (return error, require full wallet implementation):**
- createAction, signAction, listActions, internalizeAction
- listOutputs, relinquishOutput
- acquireCertificate, listCertificates, proveCertificate, relinquishCertificate
- discoverByIdentityKey, discoverByAttributes

All 28 call codes are dispatched in the match statement. The twelve stub handlers return descriptive errors indicating a full wallet implementation is required.

**Error codes:** 0=success; 6 (invalidParameter) for an argument the reference's `validateWalletArgs` refuses, `The <parameter> parameter must be <mustBe>`, the wallet never called (#216); 8 (abortRefused) for a wallet's `aborted: false` on abortAction, the reference's words (`WalletWireProcessor.ts:797-804`, #206); 2 to 8 for a wallet's `Error::WalletRefusal` of a class with an SDK code, that code and its words, as the reference takes them from an explicit wallet error's `code` (`WalletRefusalClass::wire_code`, `WalletError.ts:71-80`, #137); 1 (unknownError) for every other frame: a result the reference's `validateWalletResult` refuses (`Invalid <call> result <field>: expected <expectation>`, #216), the processor's own reading, and a wallet's un-coded error or refusal of a class with no SDK code, `Wallet operation failed` (#202, #137).

**Validation (#216, `validation.rs`):** ahead of the wallet, the protocol name 5 to 400 bytes and the key ID 1 to 800 (the eight calls that carry them), the privileged reason 5 to 50 bytes and required when `privileged` (those eight, getPublicKey for the identity key, revealCounterpartyKeyLinkage), verifySignature's signature at most 72 bytes and canonical DER, the byte arrays at most 256 MiB, getHeaderForHeight's height 1 to 2^32-1; after it, getPublicKey's key, createSignature's signature, getHeight's height, getVersion's version (#222), the byte results' bound, both linkages' bytes, revelation time, key ID and protocol name, and the requested verifier, counterparty, protocol and key ID. A rule the reader already enforces (the security level, in `#decodeProtocolID`'s words `Invalid security level: expected 0, 1, or 2, received N`; a key-related counterparty that is no point; the data-type flag; a 32-byte field) or a type carries is not repeated, and keeps the reader's words. The two linkage calls' keys (revealCounterpartyKeyLinkage's counterparty and verifier, revealSpecificKeyLinkage's verifier) are judged here as `validatePublicKey` judges them, `The <counterparty|verifier> parameter must be a valid compressed secp256k1 public key`, and revealSpecificKeyLinkage's absent counterparty as `The counterparty parameter must be a hexadecimal string`, code 6, in the reference's order (`validationHelpers.ts:1734-1750`; #226).

## Transceiver (Client-Side)

`WalletWireTransceiver<T: WalletWire>` serializes all 28 wallet methods into binary messages and deserializes responses; the two linkage calls since #406 (`linkage.rs`; until then docs/FIXTURES.md F2).

- `new(wire)` - creates transceiver with wire transport
- `wire()` - access underlying transport

**The 28 methods:**
- **Key ops:** get_public_key, encrypt, decrypt, create_hmac, verify_hmac, create_signature, verify_signature, reveal_counterparty_key_linkage, reveal_specific_key_linkage (#406: the privileged pair then the counterparty and verifier, or the key-related parameters then the verifier; the answer read as the reference's `ts-stack@edf6e03` transceiver reads it, `Wallet Wire <call> response contains trailing data` for a byte after it, `Invalid revealSpecificKeyLinkage security level: N`, the processor's result checks bound to the request in their words, an argument refused before sending as `WalletRefusal` of class `InvalidParameter`; `tests/wire_linkage_calls_406.rs`)
- **Action ops:** create_action (with full options: sign_and_process, trust_self, known_txids, no_send, no_send_change, send_with, randomize_outputs), sign_action, abort_action (code 8 read as `aborted: false`, a byte after a success frame's error byte refused; `WalletWireTransceiver.ts:334-339`, #206), list_actions, internalize_action
- **Output ops:** list_outputs, relinquish_output
- **Certificate ops:** acquire_certificate (both Direct and Issuance protocols), list_certificates, prove_certificate, relinquish_certificate
- **Discovery ops:** discover_by_identity_key, discover_by_attributes
- **Chain ops:** get_height, get_network, get_version, get_header, wait_for_authentication, is_authenticated

**Helper methods:** `parse_certificate_from_binary`, `write_acquisition_members`, `parse_discovery_result` (internal).

**The three requests of #199:** verify_hmac writes the HMAC's 32 raw bytes then the data behind its length (`WalletWireTransceiver.ts:1048-1050`); create_signature and verify_signature the data-type flag, `1` and the data or `2` and the hash (`:1082-1090`, `:1137-1144`, `write_data_or_hash` in `mod.rs`), verify_signature's signature ahead of it (`:1135-1136`); both or neither of the data and the hash refused before a byte is written (`The data, hashToDirectlySign parameter must be exactly one value`, `validationHelpers.ts:1777-1787`).

**The seven key-related requests (#193):** the privileged pair inside the key-related parameters (`write_key_related_params`, `#encodeKeyRelatedParams`, `WalletWireTransceiver.ts:1351-1376`) and seekPermission last; getPublicKey's identityKey byte, then the pair alone or the key-related parameters (an absent protocol and key ID as the reference's `[0, "default"]` and `""`, `:761-762`) and forSelf, then seekPermission (`:756-779`). Each Go args vector of the seven is the transceiver's request over its json, byte for byte.

**The seven results of #197:** encrypt, decrypt and createSignature read the rest of the frame as the bytes, createHmac exactly 32 bytes; verifyHmac, verifySignature and waitForAuthentication read an empty result as true and refuse a byte after the error byte (`Wallet Wire <call> response has an invalid length`, the reference's `#requireEmptyResponse`, `WalletWireTransceiver.ts:953-957`, `:988`, `:1019-1021`, `:1093-1101`, `:1053-1055`, `:1147-1149`, `:1870-1872`), so a bsv-rs 0.9.0 processor's `00 00` (its false verdict) is never read as true.

**Certificate binary format in transceiver response parsing:** the reference's `Certificate.toBinary` (`ts-stack@edf6e03` `Certificate.ts:229-321`), Go's and `WireWriter::write_wallet_certificate`'s: `type(32) -> serial(32) -> subject(33) -> certifier(33) -> outpoint (txid 32 + varint index) -> fields map (in the signed order: `localeCompare`'s, `Certificate.ts:282`, bsv-rs#246) -> signature (the bytes remaining, no length prefix)` (bsv-rs#177; BRC-100 section 19's table, subject before serial and a length-prefixed signature before the fields, departs from these bytes). listCertificates' verifier is `varint(0)` or `varint(33)` + 33 bytes that decompress to a point, read as hex, any other length refused; its keyring flag 0 or 1; discovery's certifierInfo is three plain varint-length strings (an empty one length 0) and the trust byte (1 to 10, `:1710`), no present flag. Every record (the listCertificates keyring, the discovery keyring and decrypted fields) is a strict collection count bounded by the bytes remaining, keys 1 to 50 bytes, safe and unique (`#readRecordKey`, `#setUniqueWireRecordEntry`, `:1955-2002`; #183). A listCertificates or discovery result is the total of every page (`read_var_int_u32`, 0 to `u32::MAX`) then the page's entries read to the end of the frame, as the reference reads them (`while (!resultReader.eof())`, `WalletWireTransceiver.ts:1508`, `:1699`; #190): a byte after the last entry is the start of another, refused by the entry's reader; an entry past the requested limit, 10 when none, is `Wallet Wire <call> response exceeds the requested page limit of <m>` (`#requirePageCapacity`, `:1948-1953`), more entries than the total `Wallet Wire <call> response returned <n> records but declared a total of <t>` (`#assertPageCount`, `:1940-1946`), `<call>` `listCertificates` or `discover`; a total above the page is read as given. `write_wallet_certificate` refuses, before a byte is written and in the readers' words, what `Certificate.toBinary` refuses (`Certificate.ts:241-253`, `:289`, `:300-312`): a subject or certifier that is not a compressed point, a field name outside 1 to 50 bytes or unsafe, a signature past 72 bytes or not DER; the DER it accepts is written as given; `write_optional_wallet_certificate` writes no present flag for a refused one, and `write_identity_certificate` inherits the checks (#189). Since bsv-rs#246 the writer refuses the reference's three bounds too (`Certificate.ts:57-58`, `:76-79`, `:315-319`): more than 100,000 fields (`Certificate field count exceeds the maximum of 100000`) and a value over 1 MiB (`Certificate field <name> exceeds the maximum of 1048576 bytes`) in the reader's words, a frame over 16 MiB in the reference writer's (`Certificate binary exceeds the maximum of 16777216 bytes`); and it writes the fields in the order `Certificate::sign` signs over (`crate::wallet::collation::sort_field_names`, the one table), not by bytes, so a certificate signed here is the reference's `toBinary` bytes on the wire and verifies when read back over the bytes received (#249). The frame's two texts and the signature's DER-limit text are one function's with `Certificate::to_binary` and `from_binary` since bsv-rs#301 (`certificate_binary_written_refusal`, `certificate_binary_read_refusal`, `CERTIFICATE_SIGNATURE_DER_LIMIT_REFUSAL`), each side in its own error class; the signature's DER since bsv-rs#305 too: `certificate_signature_der` and `Certificate`'s `bounds::der_signature` both read through `reference_der` (`Signature.fromDER` then `toDER`, `Signature.ts:44-97`, `:201-256`), which returns the reference's words for each caller to frame. The reference's and Go's readers require no order (a map insert); Go's writer sorts by bytes.

**getHeaderForHeight result:** the error byte, then the header's 80 raw bytes with no length prefix, on both sides (`WalletWireProcessor.ts:1687-1690`, `WalletWireTransceiver.ts:1903`; BRC-100 `0100.md:2478` at `5119a9b`; bsv-rs#178); another length refused by the transceiver (`#requireResponseLength`) and by the processor for a wallet's header (`WalletResultValidation.ts:2297`; #183).

## Public Exports

```rust
pub use calls::WalletCall;
#[doc(hidden)] // no part of the public contract (#843)
pub use encoding::{WireReader, WireWriter};
pub use processor::WalletWireProcessor;
pub use transceiver::WalletWireTransceiver;

#[async_trait]
pub trait WalletWire: Send + Sync {
    async fn transmit_to_wallet(&self, message: &[u8]) -> Result<Vec<u8>, Error>;
}

pub(crate) mod counterparty_codes { /* UNDEFINED=0, SELF=11, ANYONE=12 */ }
pub(crate) mod status_codes { /* COMPLETED=1 .. FAILED=8, UNKNOWN=-1 */ }
```

## Testing

Tests use a loopback wire pattern connecting transceiver directly to processor:

```rust
struct LoopbackWire {
    processor: Arc<WalletWireProcessor<ProtoWallet>>,
}

impl WalletWire for LoopbackWire {
    async fn transmit_to_wallet(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        self.processor.process_message(message).await
    }
}
```

**Test coverage:**
- `encoding_scalar_tests.rs` and `encoding_record_tests.rs` (the unit tests of `encoding.rs`, `encoding_records.rs` and `writer.rs`): Roundtrip tests for all primitive and complex types (signed varint, strings, optional values, outpoints, counterparty, protocol IDs, action status, the optional query mode, string maps, optional string arrays, send-with-results, sign-action-spends, wallet certificates, wallet payments, basket insertions, internalize outputs, wallet action inputs/outputs/actions, wallet outputs). Edge cases include unicode strings, large data, empty collections, negative satoshis, and all enum variants.
- `tests/wire_identity_certificate_writer.rs` and `tests/wire_identity_certificate_roundtrip.rs`: the identity certificate's writer and readers against the reference's bytes and the shared discovery vector (#182, #184), the trust byte bounded on both (#183, #247).
- processor.rs: Tests for getPublicKey, getNetwork and getVersion (ProtoWallet's answers forwarded, #222), isAuthenticated, invalid call codes, and createAction error.
- transceiver.rs (its unit tests, which drive the calls of all three transceiver files): End-to-end loopback tests for get_public_key, encrypt/decrypt roundtrip, create/verify HMAC, create/verify signature, is_authenticated, get_network, get_version.

Run tests:

```bash
cargo test wallet::wire --features wallet
```

### Numeric and collection reads (#473)

`bounds.rs` follows `ts-stack@edf6e03` `WalletWireTransceiver.ts:1882-1888`
for getHeight: unsigned strict number, consumed response, then 1..=4294967295.
The result validator repeats the range at `WalletResultValidation.ts:2293-2294`.
`readVarIntNumStrict.ts:33-35` keeps the signed -1 sentinel only at optional
sites; all four unsigned numeric reads reject it with the precision words.
The three satoshi result reads (`T:480-485,523-528,670-675`) check 0..=21e14
before the next field. Their validators are `R:2010,2053,2105`, not the request
helper `validationHelpers.ts:266-270` (`a valid number of satoshis`).

The size check precedes the remaining-data check and all collection allocation
(`T:1955-1969`, `WalletWireProcessor.ts:109-126`). Newly covered: createAction
noSendChange; createAction/signAction sendWithResults (1001, 33 bytes per entry);
listActions labels/inputs/outputs/output tags; listOutputs tags/labels;
proveCertificate keyring (100000, at least one byte per entry); the existing
signAction spend-map and basket-insertion tag readers (request words).
`listActions` and `listOutputs` now read until EOF, checking the requested
limit (default 10) before each entry, and returned count against total after
it (`T:386-391,660-665,1940-1952`). The total (a u32, listOutputs' a u64 since #843) may exceed the
returned page length. The certificate/discovery collections already had their
bounds. See the #473 CHANGELOG inventory for every reference request/result
site, its validator, and whether Rust has a reader or a full-wallet stub.

Generic standalone `read_string_array`, `read_string_map`, and
`read_optional_string_map` gain no arbitrary bound. Binary byte payloads keep
their separate checks. No logical reference entry array is uncapped; counts
for unimplemented request handlers are documented, not claimed implemented.
Go `2ca481c` reads the three satoshis as raw varints and height via a narrowing
u32 cast (`serializer/list_actions.go:255,282`, `list_outputs.go:149`,
`get_height.go:18`; `util/reader.go:123-125`). Its string-slice guard is
`math.MaxInt`, not these collection limits (`util/reader.go:263-275`).

### Shared client result validation (#487, #495)

At the eleven `ts-stack@edf6e03 WalletWireTransceiver.ts` sites,
`result_validation.rs` snapshots request bindings before the await and calls
`substrates::result_values` on the typed answer: the byte fields as slices
(`result_values/wire.rs`), the metadata alone serialized for the shared JSON
predicates. It returns the original typed result. Refusals are `Error::WalletError`, no SDK
code, with the reference's `Invalid <call> result <field>: expected …` text.
The existing wire frame/reader refusals retain their own reference words.

| Call / reference line | Before | After / incremental cost |
|---|---|---|
| createAction :227 | Typed fields and #473 collection bounds | Shared action rows, request inputBEEF once when needed, each returned tx/signable BEEF once |
| signAction :320 | Typed fields and #473 collection bounds | Shared action rows, one optional returned BEEF parse |
| listOutputs :665 | Typed fields, #473 values/page/count bounds | Shared output bindings and filters, one optional BEEF parse reused for every output |
| revealCounterpartyKeyLinkage :837 | #406 key/time/byte/request checks | Same checks now shared; no BEEF; three point checks plus ISO predicate |
| revealSpecificKeyLinkage :910 | #406 key/scalar/byte/request checks | Same checks now shared; no BEEF; three point checks and scalar/binding checks |
| createSignature :1093 | Raw bytes | Shared ≤72/canonical-DER/scalar checks; no BEEF |
| acquireCertificate :1438 | Certificate reader | Shared signed-certificate and partial-request rows; no BEEF |
| listCertificates :1551 | Certificate/page/keyring readers | Shared certificate/filter/keyring rows per entry; no BEEF |
| proveCertificate :1618 | Counted map, no key/value/set checks | Shared keyring/field-set rows; reference safe unique key reader; no BEEF |
| discoverByIdentityKey :1796 | Typed certificate/metadata/maps, trust and page bounds | #495 shared signed certificate, subject binding, certifier metadata, public keyring and graph rows; no BEEF |
| discoverByAttributes :1842 | Same typed readers | #495 shared certificate/metadata/map/graph rows, then any/named attribute binding; no BEEF |

Every site serializes the metadata alone (byte fields as `[]` stand-ins) for
the shared predicates and reads the byte fields on the slice; the request's
inputBEEF is parsed once before sending and each returned BEEF once; no
result is decoded or re-encoded after validation (a 64 MiB createAction
answer costs about 2.2 times the base's call time at the same peak memory). The
whole-response limit is checked before decoding (`T:110–123`); the 16 MiB
certificate limit now includes the prefix (`Certificate.ts:86–92,329–330`).
`tests/wallet_wire_result_validation_487.rs` embeds only recorder-produced
frames and expansion recipes: 43 tests (the 36 new-row tests, group 0's 48
accepting frames, the four argument refusals before sending, the two #183
pins); the heap pin is in `tests/memory_profiling.rs`. The complete R01–R88 census,
including the typed / #473 / newly enforced distinctions and gaps outside
these eleven calls, is the Wire column of `../substrates/CLAUDE.md`.

The two discovery result calls at :1796/:1842 now share that pass (#495),
with nine tests in `tests/wallet_wire_discovery_validation_495.rs`: seven
new-row regressions RED on the base, and accepting frames for each call green
on both base and tip (14 identity and 28 attribute accepting frames). The #487 recorder has a `--wire-495` mode; two runs
produce identical bytes, hashes, values and refusal words. The shared
certificate rows run before identity binding, metadata, maps and attribute
matching, as at `WalletResultValidation.ts:1844-1916`. Existing reader
refusals retain their order and words. The source metadata has no byte-array
fields to round-trip and the returned object is unchanged. Three totals remain `u32` by the #467 decision; `totalOutputs` is a `u64` since #843
(the reference's head; the paragraph "listOutputs' total" above). The Go client at `2ca481c` calls result deserializers directly
(`wallet/substrates/wallet_wire_transceiver.go:49,63,119,155,167,227,251,263,275,299,311`),
without this request-bound result pass, and sends the R35, R49 and R88
arguments without checking them (`wallet_wire_transceiver.go:38-50`), where
this crate refuses them before sending as the TypeScript client does. Its
signature deserializer does parse DER (`wallet/serializer/create_signature.go:90–107`).

## Cross-SDK Compatibility

The wire format is binary-compatible with:
- [TypeScript SDK](https://github.com/bitcoin-sv/ts-sdk) - `WalletWireProcessor`, `WalletWireTransceiver`
- [Go SDK](https://github.com/bitcoin-sv/go-sdk) - `wallet/serializer`

Messages serialized by one SDK can be deserialized by another. Key compatibility details:
- **Nil sentinel**: `VarInt(u64::MAX)` (9 bytes) matches Go's `VarInt(math.MaxUint64)`
- **getNetwork**: Single byte (0x00=mainnet, 0x01=testnet), not a length-prefixed string
- **getVersion**: Raw UTF-8 bytes with no length prefix
- **WalletAction satoshis**: a VarInt, a negative net amount its int64 behind `0xff`; read as `#readActionSatoshis` reads it (`WalletWireTransceiver.ts:400-416`): past `2^53 - 1` without the sign bit or outside -21e14 to 21e14 refused in the reference's words (`read_action_satoshis`, #236)
- **WalletAction version/lockTime**: VarInt (not u32 little-endian)
- **WalletActionInput sequence_number**: VarInt (not u32 little-endian)
- **WalletOutput**: No `spendable` field on wire (defaults to `true`)
- **String maps**: in the map's order, the reference's; Go sorts the keys, so a frame with unsorted maps differs from Go's bytes (#385)
- **Empty optional strings/bytes**: Treated same as None (both write nil sentinel)

54 Go wire test vectors in `tests/vectors/wallet_wire/` validate cross-SDK compatibility. See `tests/wallet_wire_cross_sdk_tests.rs` for the 55 cross-SDK tests, among them every args vector decoded through the processor to its json (#191), every result vector written through it to its wire (#194), the verifyHmac and signature requests read and written as Go's vectors (#199), the seven key-related requests read and written whole, and a trailing byte refused on 15 calls (#193).

## Dependencies

- `async-trait` - For async trait methods in `WalletWire`
- Internal: `primitives::encoding::{Reader, Writer}` for base serialization
- Internal: `primitives::{from_hex, to_hex, PublicKey, from_base64, to_base64}` for type conversions
- Internal: `wallet::types` for all wallet type definitions
- Internal: `wallet::interface::WalletInterface` for processor generics

## Related Documentation

- `../CLAUDE.md` - Wallet module documentation
- `../interface.rs` - WalletInterface trait definition
- `../types.rs` and `../types/` - Core wallet type definitions
- `../proto_wallet.rs` - ProtoWallet implementation
- `../../primitives/encoding/` - Base Reader/Writer
