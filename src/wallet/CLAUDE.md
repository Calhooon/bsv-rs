# BSV Wallet Module
> BRC-42 Key Derivation, ProtoWallet, WalletClient, WalletInterface, and Validation for the BSV Rust SDK

## Overview

This module provides the wallet interface, key derivation, and cryptographic operations for interacting with BSV wallets. It implements the BRC-42 key derivation standard and provides types compatible with the TypeScript and Go BSV SDKs.

## Files

| File | Purpose |
|------|---------|
| `../error/wallet_fault.rs` | `WalletFaultFamily`, `WalletFault`, `AbortAcceptance` (#439), `AbortKind` (#604): port extensions beyond the reference, re-exported from `error` and the crate root; unchanged strings, original abort refusal class, typed abort-guard refusal and optional context; `AbortAccepted` boxes the record to keep `Error` compact and frames as the corresponding refusal; no existing emissions changed; each type's `#[non_exhaustive]` pinned so that an addition cannot make the pin stale (#819's fold): the two enums defined in `non_exhaustive_enum!` (`src/util/non_exhaustive.rs`), which writes the every-variant `compile_fail` match and its twin from the definition, the two structs by a `compile_fail` functional update naming no field; the enums' `Hash` and value derives and the structs' `Error + Clone + Eq + Debug` by `tests/wallet_fault_shapes_819.rs`; the class by `tests/arch_non_exhaustive_pins_819.rs` |
| `mod.rs` | Module root with feature-gated exports and re-exports |
| `url_debug.rs` | `AcquireCertificateArgs`' hand-written `Debug`, `certifier_url` through `crate::util::debug_redact::OptionUrl` (the secret Debug lane's second fold; beside `types.rs` at its ratchet line) |
| `types.rs` | The wallet types' module: its docs, the four hex serde helper modules, `Outpoint`, the crate-private `SpendsByInput`, the internalizeAction records (`WalletPayment`, `BasketInsertion`, `InternalizeActionArgs`, `InternalizeActionResult`, beside their reader module `internalize_output`), and the `mod` and `pub use` lines of the files under `types/`, which hold the other types since #1187 (every public path as before: `wallet::types::<Name>`); `InternalizeOutput` re-exported from its JSON reader module (#393); `ListOutputsResult::total_outputs` a `u64`, the reference's `PositiveInteger64OrZero` at its head (`ts-stack@11faa7d16`): a count, or a BRC-112 balance query's balance (#843; `tests/wallet_list_outputs_total64_843.rs`); every transaction id a `Txid` since #843's W1 (the `TxId` alias removed); its unit tests in `types_tests.rs` since #843d9 |
| `types/basic.rs` | `SatoshiValue`, `MAX_SATOSHIS`, `Network`, `SecurityLevel`, `Protocol` and `Counterparty` with their impls, moved unchanged from `types.rs` (#1187) |
| `types/actions.rs` | `ActionStatus`, the createAction records (`CreateActionInput`, `CreateActionOutput`, `CreateActionOptions`, `TrustSelf`), the action results (`SendWithResult`, `ReviewActionResult`, `SignableTransaction`, `CreateActionResult`) and the listed action records (`WalletAction`, `WalletActionInput`, `WalletActionOutput`), moved unchanged from `types.rs` (#1187) |
| `types/outputs.rs` | `WalletOutput` and the listOutputs and relinquishOutput records, moved unchanged from `types.rs` (#1187) |
| `types/certificates.rs` | `AcquisitionProtocol`, `KeyringRevealer`, `WalletCertificate`, the certificate calls' records and the discovery records, moved unchanged from `types.rs` (#1187) |
| `types/modes.rs` | `QueryMode` and `OutputInclude` with their `FromStr`, moved unchanged from `types.rs` (#1187) |
| `types/action_args.rs` | `CreateActionArgs` and the signAction, abortAction and listActions records, moved unchanged from `types.rs` (#1187) |
| `types/chain.rs` | `AuthenticatedResult` and the chain results (`GetHeightResult`, `GetHeaderArgs`, `GetHeaderResult`, `GetNetworkResult`, `GetVersionResult`), moved unchanged from `types.rs` (#1187) |
| `types/validate.rs` | `validate_satoshis`, `validate_description`, `validate_key_id`, `validate_protocol_name`, moved unchanged from `types.rs` (#1187) |
| `balance_query.rs` | `is_balance_query`, the reference's `isBalanceQuery` (`moduleBalanceQuery.ts:1,19-21` at `ts-stack@11faa7d16`): a basket of `balance <basket>` or `p <module> balance <basket>`; read by the wire's listOutputs reader and the shared result check (#843); crate-private |
| `types/internalize_output.rs` | `InternalizeOutput` and its JSON reader (#393): missing and null remittances distinguished during intake, null refused in the reference's protocol/presence/object-check order; public fields and serialized shape unchanged |
| `types/json_forms.rs` | The JSON forms of #105 that are neither serde's default nor the hex helpers: `hex_txid_option` (over `Option<Txid>` since #843's W1), `review_txid` (#843: `ReviewActionResult.txid`, the id's hex or the empty text for `None`, the member required), `base64_bytes` (the signable reference), `byte_array_option` (a review result's `competingBeef` and `CreateActionResult.beef`: written as an array of byte numbers, read through a streaming visitor from the array or the older hex text; its unit tests `types/json_forms_tests.rs`) and `KeyringRevealer`'s serde (`"certifier"` or the key's hex) |
| `types/one_txid_843w1.md` | `Outpoint`'s rustdoc section (#843, W1), included by `#[doc = include_str!(..)]` to keep `types.rs` under its ratchet line: four `compile_fail` doc tests (`Outpoint::new(tx.hash(), 0)`, a literal with `as_wire_bytes()`, `SendWithResult { txid: tx.hash(), .. }`, `known_txids: Some(vec![tx.hash()])`), each beside the same lines with `tx.txid()`, which compile |
| `types/linkage.rs` | The two key-linkage results and `KeyLinkageResult`, re-exported from `types`; their JSON flat with byte arrays, `protocolID` through the private `protocol_tuple` helper, `keyID` (#105) |
| `interface.rs` | WalletInterface async trait (28 methods, `originator: Option<&str>`, #329) + marker traits; the two key-linkage argument records, `RevealCounterpartyKeyLinkageArgs` and `RevealSpecificKeyLinkageArgs`, each declared here alone since #843 (the reference's `Wallet.interfaces.ts:693-714` at `ts-stack@edf6e03`), with `new` for the required members |
| `key_deriver.rs` | BRC-42 key derivation with KeyDeriverApi trait |
| `hmac_tag.rs` | Amended BRC-56 serialization and verification (#379): minimal-length issuance, standard `HmacKeyEncoding::MinimalLength`; `Legacy { leading_zero_bytes }` on a miss, named and counted by `legacy_hmac_acceptances`; both tags computed and compared in constant time; `HmacVerifyPolicy::MinimalLengthOnly` refuses legacy, `BothEncodings` default. Both enums are non-exhaustive since 0.9.0-beta.4 (#443); external matches need a wildcard arm |
| `cached_key_deriver.rs` | Thread-safe LRU-cached key deriver (Mutex-based) |
| `key_args.rs` | The seven key-related args and results; each args type ends with `privileged`, `privileged_reason`, `seek_permission` (the reference's names and defaults) and has `Default` (bsv-rs#193) |
| `pushdrop.rs` | Private shared wallet PushDrop signer (#454): data is SHA256(preimage), producing the existing double-hash signature; compiled under `wallet` since #803 (the public `PushDrop::unlock_with_wallet` and, since #816, `PushDrop::unlock_with_owned_wallet` call it; under `kvstore`, `identity` and `registry` alone until then), every caller listed in `tests/arch_listed_spend_binds_its_input.rs` |
| `proto_wallet.rs` | ProtoWallet core; all nine methods validate before cryptography (#415, #420); specific linkage returns compressed counterparty keys for self, anyone and other (#427); one keyring, no permission prompts |
| `proto_wallet/interface.rs` | WalletInterface forwarding (the two linkage calls handed on to the inherent methods, which take the same argument records and answer the same result records since #843), unsupported operations: the fourteen calls a `ProtoWallet` does not serve answer `WalletRefusal` of class `NotImplemented` through the one private `not_implemented`, each in the words it always answered (#843; `WalletError(String)` until then; `tests/proto_wallet_stub_refusals_843.rs`) |
| `proto_wallet/tests.rs` | Crypto and linkage unit tests, the proof test split without changing its assertions; specific linkage expects the identity key for self (#427) |
| `validation/crypto.rs` | All nine shared argument validators; encoded counterparty bounds before parsing; protocol, key ID, privilege, byte bounds (256 MiB, `substrates::byte_fields::MAX_BYTES`, the one definition, #532), data/hash exclusivity, canonical DER (#415, #420); `validate_public_key`, the reference's `validatePublicKey`, public and re-exported at `wallet::` (#579); `validate_result_public_key`, the result validator's `publicKey` (`WalletResultValidation.ts:928-933`, no trim), public beside it, read at `get_verifiable_certificates`' subject (#582); the seven key calls' validators public since #609 under their reference names (`validate_get_public_key_args`, `validate_wallet_encrypt_args`, `validate_wallet_decrypt_args`, `validate_create_hmac_args`, `validate_verify_hmac_args`, `validate_create_signature_args`, `validate_verify_signature_args`, `validationHelpers.ts:1717-1804`), re-exported at `wallet::`, the definitions `ProtoWallet` and the wire processor call, for a host that judges before it routes a privileged request (`tests/wallet_key_args_validators_609.rs`); specific linkage returns the required counterparty and checked verifier, eliminating the wire's dead second missing-key check (#427) |
| `validation/crypto_der_tests.rs` | `crypto.rs`'s unit test of the DER check (#1335): `is_canonical_der_signature` against the check as it was written by direct indexing, kept in the test as its oracle with its own copy of the group order, on generated shapes (every length of raw bytes to 80, this crate's signer's frames cut at every byte, frames of minimal, padded, negative, zero, order-adjacent and raw scalars with one edit or none), each answer's reach held to a floor |
| `validation.rs` | 40+ input validation helpers (the basic, hex, base64, outpoint, identifier and description validators, the unit tests); the validated structs and the action, list, certificate and protocol validators in `validation/action_args.rs` (moved from it whole, #1187), re-exported at the same paths; `validation/create_action_input.rs` (`validate_create_action_input`, #282), `validation/client.rs` (#487 argument-side BEEF/limit/field-key refusals; since #818b the two discovery calls' validators, `validate_discover_by_identity_key_args` (the key by `validate_public_key`, then `limit`; returns the key) and `validate_discover_by_attributes_args` (at most 100000 names, none of `__proto__`, `constructor`, `prototype`, 1 to 32, each name 1 to 50 bytes and value 1 to 500 in `Object.keys` order, then `limit`), the reference's `validationHelpers.ts:1535-1587` at `ts-stack@edf6e03`, public and re-exported at `wallet::`, called by the identity client's doors (`identity/client_door_args.rs`) and by none of this module's sending doors yet (`wire/discovery.rs`, `substrates/http_json/wallet_calls.rs`, `client.rs`: a row with the captain); and `js_order`, the order `Object.keys` walks a map, moved from `identity::client_attributes` unchanged; `tests/wallet_discovery_args_818b.rs`), `validation/internalize.rs` (#117) and `validation/originator.rs` (`validate_originator`, #323) re-exported from it A JSON `null` remittance is refused at JSON intake as present (#393: the one-remittance refusal when crossed, `must be a plain object` when alone), as the reference reads it. |
| `collation.rs` | A certificate's field-name order, the reference's `localeCompare` under ICU root for U+0000..U+00FF (#249): `sort_field_names` and `sort_fields` (each name with its value), `pub(crate)`, one sort under them, the one order `auth::Certificate` signs over and `WireWriter::write_wallet_certificate` writes from the certificate's own entries (here since #246: `wallet` builds the wire without `auth`); the table parsed at compile time |
| `collation_latin1.txt` | The DUCET 13.0.0 rows of U+0000..U+00FF and the two `l·` contractions, ranked; written by `tests/support/certificate_collation_table_249.mjs`, never edited by hand (#249) |
| `client.rs` | Substrate-agnostic `WalletClient` under `wallet`; one forwarding macro for the inherent and trait calls, a shared lazy connection |
| `client/interface.rs` | All 28 `WalletInterface` methods on `WalletClient`, the trait's status records and header name over the same forwarding macro (#404) |
| `client/http.rs` | HTTP-only construction, default URLs and probe order; the fixture-backed wire linkage test (#406), the HTTP dispatch arms gated in `client.rs` |
| `client_instance.rs` | The instance substrate of `WalletClient::with_substrate` (#335): `Instance`, dereferencing to the `WalletInterface` and adapting the six status and header answers to the client's shapes |
| `substrates/` | Transport substrate implementations |
| `wire/` | Wire protocol encoding/decoding |

## Submodules

### substrates/
Transport layer implementations for wallet communication (requires `http` feature):
- `mod.rs` - Module definitions, re-exports, `SECURE_JSON_URL` constant
- `http_json.rs` - JSON over HTTP substrate (`HttpWalletJson`); its 28 calls in `http_json/wallet_calls.rs`, its `WalletInterface` impl in `http_json/interface.rs` (#1319)
- `http_wire.rs` - Binary wire protocol over HTTP substrate (`HttpWalletWire`)
- `origin.rs` - The base-URL and origin-header rules both share, the client that follows no redirect (#323); the constructors return `Result`, the originator validated and required at a JSON call
- See `substrates/CLAUDE.md` for details

### wire/
Wire protocol implementation for binary wallet communication:
- `mod.rs` - Module definitions and re-exports
- `encoding.rs` - Binary encoding/decoding for all wallet types: `WireReader`, the `WireWriter` type; `encoding_records.rs` the reader's record reads; `writer.rs` the writer's methods; the unit tests in `encoding_scalar_tests.rs` and `encoding_record_tests.rs`
- `txid_codec.rs` - `read_txid`/`write_txid`, the one pair that converts a `Txid` to and from the 32 display-order bytes the wallet wire and the certificate binary carry, `read_txid` read by the overlay lookup's binary answer too (#843, W1)
- `calls.rs` - Call frame definitions for all 28 wallet operations; an unknown code refused as `Invalid call code: N`, the reference's words (#914)
- `transceiver.rs` - Protocol transceiver (`WalletWireTransceiver`), its key and status calls; `transceiver_actions.rs` its action and output calls, `transceiver_certificates.rs` its certificate and header calls (#1187); `linkage.rs` its two linkage calls (#406)
- `processor.rs` - Request/response processing (`WalletWireProcessor`); its dispatch and call handlers in `processor/handlers.rs` (#1187)
- `flags.rs` - The flag bytes read as the reference reads them (#1002; the table is `docs/lanes/fix-1002-wire-flags.md`)
- See `wire/CLAUDE.md` for details

## Key Exports

### WalletInterface Trait

The `WalletInterface` trait defines all 28 wallet operations (async with `originator: Option<&str>`, the reference's optional `originator?`: `None` absent, `Some("")` empty, two values a wallet can give two verdicts on; #329):

| Category | Methods |
|----------|---------|
| Key (9) | `get_public_key`, `encrypt`, `decrypt`, `create_hmac`, `verify_hmac`, `create_signature`, `verify_signature`, `reveal_counterparty_key_linkage`, `reveal_specific_key_linkage` |
| Action (5) | `create_action`, `sign_action`, `abort_action`, `list_actions`, `internalize_action` |
| Output (2) | `list_outputs`, `relinquish_output` |
| Certificate (4) | `acquire_certificate`, `list_certificates`, `prove_certificate`, `relinquish_certificate` |
| Discovery (2) | `discover_by_identity_key`, `discover_by_attributes` |
| Status (6) | `is_authenticated`, `wait_for_authentication`, `get_height`, `get_header_for_height`, `get_network`, `get_version` |

Marker traits: `CryptoWallet` (crypto-only), `FullWallet` (all methods supported).

The trait requires `Send + Sync` and uses `#[async_trait]`. A method an implementation does not serve returns `Err(Error::WalletRefusal { class: WalletRefusalClass::NotImplemented, message })`, the reference's `WERR_NOT_IMPLEMENTED` (`WERR_errors.ts:8`), its words naming the call (#843; the trait's rustdoc carries the compiled example); a caller reads the class, never the text.

### WalletClient (`wallet`; named HTTP substrates require `http`)

```rust
pub enum SubstrateType {
    Auto,           // Auto-detect (SecureJsonApi -> JsonApi -> Cicada)
    #[cfg(feature = "http")]
    JsonApi,        // HTTP JSON API (port 3321)
    #[cfg(feature = "http")]
    Cicada,         // Wire protocol over HTTP (port 3301)
    #[cfg(feature = "http")]
    SecureJsonApi,  // Secure local JSON API (port 2121)
}

pub struct WalletClient {
    pub fn new(substrate_type: SubstrateType, originator: Option<String>) -> Self
    // The reference's `substrate: WalletInterface` alternative (#335): the instance is the
    // connected substrate, nothing probed; substrate_type() answers Auto
    pub fn with_substrate(substrate: Arc<dyn WalletInterface>, originator: Option<String>) -> Self
    pub fn substrate_type(&self) -> SubstrateType
    pub fn originator(&self) -> Option<&str>   // passed to every call as given; None when none is set (#329)
    // All 28 wallet operations as async methods (connect lazily on first call); both
    // linkage calls go through the transceiver on the wire substrate since #406
}
```

**Substrate Selection:**

| Type | Protocol | Default Port | Use Case |
|------|----------|--------------|----------|
| `Auto` | Various | - | Production apps (probes in order: Secure -> JSON -> Wire) |
| `JsonApi` | JSON | 3321 | Debugging, simple integration |
| `Cicada` | Binary | 3301 | High performance |
| `SecureJsonApi` | JSON/TLS | 2121 | Secure local communication |

Implements `WalletInterface` (#404), so a client can be passed to `Peer` or another client's `with_substrate`. Both surfaces use `forward!` with this client's configured originator (or `None`, including on a trait call with a different originator); an instance can itself be a client. The inherent methods keep their names and return values and borrow `&self`, matching the trait and the reference's operations. Calls through `&WalletClient` and `Arc<WalletClient>` work. A method-path reference such as `.map(WalletClient::get_version)` becomes `.map(|client| client.get_version())`; a `let mut client` binding may drop `mut`. Cargo-semver-checks 0.51.0 does not lint this receiver change. The trait wraps the bare status values in its result records and spells `get_header` as `get_header_for_height`; its `u32` height refuses overflow.

`ConnectedSubstrate` dispatches to the caller's instance (`client_instance::Instance`, #335) under `wallet`; the HTTP JSON and wire variants, imports, construction and probes require `http`. A `OnceLock` holds the resolved substrate through interior mutability, with a runtime-independent `futures::lock::Mutex` serializing HTTP discovery only; no lock is held across subsequent wallet calls. At `ts-stack@edf6e03`, `WalletClient.ts:121-198` only assigns `this.substrate` during `connectToSubstrate`; all wallet operations read it and the originator. `SubstrateType` stays `Copy + Eq`: the three HTTP names are absent without `http`, while `Auto` remains available and reports no available substrate on a call without `http`. `with_substrate` is always available and probes nothing, including in wasm Workers.

### ProtoWallet

```rust
pub struct ProtoWallet {
    // Construction
    pub fn new(root_key: Option<PrivateKey>) -> Self
    pub fn anyone() -> Self

    // Identity
    pub fn key_deriver(&self) -> &CachedKeyDeriver
    pub fn identity_key(&self) -> PublicKey
    pub fn identity_key_hex(&self) -> String

    // Public Key
    pub fn get_public_key(&self, args: GetPublicKeyArgs) -> Result<GetPublicKeyResult>

    // Encryption (AES-256-GCM)
    pub fn encrypt(&self, args: EncryptArgs) -> Result<EncryptResult>
    pub fn decrypt(&self, args: DecryptArgs) -> Result<DecryptResult>

    // HMAC (SHA-256)
    pub fn create_hmac(&self, args: CreateHmacArgs) -> Result<CreateHmacResult>
    pub fn verify_hmac(&self, args: VerifyHmacArgs) -> Result<VerifyHmacResult>
    pub fn verify_hmac_encoding(&self, args: VerifyHmacArgs) -> Result<HmacKeyEncoding> // #379: names the key the tag was made under
    pub fn legacy_hmac_acceptances(&self) -> u64                                // shared by clones
    pub fn with_hmac_verify_policy(self, policy: HmacVerifyPolicy) -> Self              // MinimalLengthOnly: the refusal by name
    pub fn hmac_verify_policy(&self) -> HmacVerifyPolicy

    // Signatures (ECDSA)
    pub fn create_signature(&self, args: CreateSignatureArgs) -> Result<CreateSignatureResult>
    pub fn verify_signature(&self, args: VerifySignatureArgs) -> Result<VerifySignatureResult>

    // Key Linkage Revelation
    pub fn reveal_counterparty_key_linkage(&self, args: RevealCounterpartyKeyLinkageArgs) -> Result<RevealCounterpartyKeyLinkageResult>
    pub fn reveal_specific_key_linkage(&self, args: RevealSpecificKeyLinkageArgs) -> Result<RevealSpecificKeyLinkageResult>
}

// ProtoWallet implements WalletInterface (async trait)
impl WalletInterface for ProtoWallet { ... }
```

#### ProtoWallet Capabilities

ProtoWallet can:
- Derive keys using BRC-42 (via internal CachedKeyDeriver wrapped in Arc)
- Create and verify ECDSA signatures
- Encrypt and decrypt data (AES-256-GCM via derived symmetric keys)
- Create and verify HMACs (SHA-256 with constant-time comparison)
- Reveal key linkages for verification (with Schnorr ZK proofs for counterparty linkage)
- Implement all `WalletInterface` methods (the fourteen it does not serve return the typed refusal `WalletRefusal { class: NotImplemented, .. }`, #843)

ProtoWallet does NOT:
- Create transactions (returns error)
- Manage UTXOs (returns error)
- Interact with the blockchain
- Manage certificates (returns error)
- Store any persistent data

#### Default Counterparty Behavior

- `create_signature`: Defaults counterparty to `Anyone` (publicly derivable), matching Go/TS SDK behavior
- All other operations (`encrypt`, `decrypt`, `create_hmac`, `verify_hmac`, `verify_signature`, `get_public_key`): Default counterparty to `Self_`

#### WalletInterface Implementation

ProtoWallet implements `WalletInterface` (via `#[async_trait]`) with full support for cryptographic operations:
- Key operations: All 9 methods fully implemented (synchronous internally, wrapped as async)
- Action/Output/Certificate/Discovery operations (thirteen calls): return `Error::WalletRefusal { class: WalletRefusalClass::NotImplemented, message }`, the message `<call> requires a full wallet implementation with <what>` as before #843 (then `Error::WalletError` of the same words); `internalize_action` judges its arguments ahead of it, as before. Over a `WalletWireProcessor` the class, which has no SDK code, is framed code 1, `Wallet operation failed`, the bytes of before (twelve of the calls are refused by the processor itself and never reach the wallet; `abortAction` does)
- Status operations: `is_authenticated` returns true, `wait_for_authentication` returns true, `get_network` returns `Network::Mainnet`, `get_version` returns `bsv-rs-<CARGO_PKG_VERSION>` (`bsv-rs-0.9.0`; BRC-100's vendor-1.0.0 shape, 7 to 30 bytes as the wire processor checks it, #222), `get_height` returns 0, `get_header_for_height` returns the same `NotImplemented` refusal (`getHeaderForHeight requires a full wallet implementation with block header storage`)

Specific linkage returns the counterparty's key as a `PublicKey` at both
entry points, one result record since #843 (its compressed hex in JSON, #427).
`Self_` resolves to the prover's identity key, `Anyone` to private scalar 1's
public key, and `Other` to the supplied key. This follows
`ts-stack@edf6e03` `ProtoWallet.ts:235-250` and Go `2ca481c`; the older
`ts-sdk@9e3ede6b` returns the request's `self`/`anyone` aliases. The Node 22
recording and both-entry-point tests are `wallet_specific_linkage_427.json`
and `wallet_specific_linkage_427.rs`. The #420 replay helper reads the actual
returned keys, so it no longer hides a result mismatch by reconstructing them.

#### Schnorr Proof for Counterparty Key Linkage

`reveal_counterparty_key_linkage` generates a real 98-byte Schnorr ZK proof demonstrating knowledge of the private key and correct ECDH computation. The proof is encoded as:
- `R` (33 bytes, compressed point)
- `S'` (33 bytes, compressed point)
- `z` (32 bytes, scalar)

Both the linkage and proof are encrypted for the verifier using the "counterparty linkage revelation" protocol with the revelation timestamp as key_id.

### ProtoWallet argument-validator inventory (#415, closed by #420)

Read at `ts-stack@edf6e03`, `packages/sdk/src/wallet/ProtoWallet.ts:159-396`
and `validationHelpers.ts:1717-1804`. These are all nine methods; the
constructor has no argument validator. `ts-sdk@9e3ede6b` has none of these
validator calls. Go at `2ca481c` has required-key checks in linkage methods,
not this validation layer.

| Method | Reference validator, in order | Rust after #420 |
|---|---|---|
| `get_public_key` | `validateGetPublicKeyArgs`: identityKey true/absent, forSelf boolean; identity branch validates any supplied protocol/key/counterparty, then privilege; otherwise common encryption checks | Shared validator before the identity return or derivation; missing protocol/key in the reference's words |
| `reveal_counterparty_key_linkage` | `validateRevealCounterpartyKeyLinkageArgs`: counterparty public key, verifier public key, privilege without seekPermission | Shared validator on the raw wire keys and the typed keys; the inherent method checks privilege, the trait adapter hands its arguments on (#843) |
| `reveal_specific_key_linkage` | `validateRevealSpecificKeyLinkageArgs`: required counterparty, verifier, protocol, key ID, privilege without seekPermission | Shared validator before secret derivation; the inherent method checks privilege (#843); internal revelation protocol still permits 430 bytes; the validator returns the present counterparty so the wire needs no second missing-key check (#427) |
| `encrypt` | `validateWalletEncryptArgs`: common encryption checks, plaintext byte array <=268435456 bytes | Shared validator before derivation and encryption |
| `decrypt` | `validateWalletDecryptArgs`: common encryption checks, ciphertext byte array <=268435456 bytes | Shared validator before derivation and decryption |
| `create_hmac` | `validateCreateHmacArgs`: common encryption checks, data <=268435456 bytes | Shared validator before cryptography (#415) |
| `verify_hmac` | `validateVerifyHmacArgs`: common encryption checks, data <=268435456 bytes, HMAC exactly 32 bytes | Shared validator before cryptography; HMAC length carried by its type (#415) |
| `create_signature` | `validateCreateSignatureArgs`: common encryption checks, exactly one data/hash, selected bytes (data <=268435456, hash exactly 32) | Shared validator before cryptography; hash length carried by its type (#415) |
| `verify_signature` | `validateVerifySignatureArgs`: common encryption checks, exclusive data/hash and their bytes, signature <=72 bytes, canonical DER with scalars in 1..n-1, forSelf boolean | Shared validator before cryptography; hash/forSelf types enforced (#415) |

Common encryption checks run in this order: raw protocol name 5..400 UTF-8
bytes, key ID 1..800 bytes, optional counterparty, privilege. A counterparty given as hex that is not a key is refused when the `Counterparty` is built (`src/wallet/types/basic.rs:182`), before any call exists, so a call with both a bad protocol and a bad hex counterparty is refused for the counterparty here where the reference names the protocol. A present
privileged reason needs 5..50 UTF-8 bytes even without privilege; true
privilege requires a reason. All argument refusals are `WalletRefusal` of
class `InvalidParameter`, code 6, with the reference's words. The five wire
validators moved into `validation/crypto.rs`; wire wrappers only adapt the
error class and construct typed linkage arguments. Their existing serialized
refusal texts are unchanged. Since #609 the seven key calls' validators are public
(`wallet::validate_<site>_args`, each named for its reference function), so a
host routing a privileged request elsewhere judges it by the same definition. Canonical DER is shared with wire result checks.

`Counterparty::from_hex` uses `crypto::validate_public_key` (public since
#579 as `wallet::validate_public_key`, the reference's `validatePublicKey`,
`validationHelpers.ts:185-191`; the registry's operator check uses it too): JavaScript trim,
even length, hex syntax, exactly 66 characters, then compressed-curve parsing.
Thus a valid 130-character uncompressed key fails with
`The counterparty parameter must be no more than 66 length.` before its
encoding is discarded. The seven optional counterparties and specific
linkage's counterparty use this intake. Linkage's mandatory public-key
counterparty and both verifier fields are already `PublicKey` points;
they have no encoded argument, and the wire supplies exactly 33 raw bytes
checked by the same shared point predicate. Constructing a generic
`PublicKey` from an uncompressed encoding still produces a point, whose
wallet encoding is compressed; source encoding cannot be recovered from it.

The remaining JS-only states are explicitly accounted for, not unchecked:
plain-object shape, safe keys/data properties, tuples/security-level numbers,
non-string fields, booleans, byte element types and fixed-size hashes/HMACs.
The boolean `identity_key: false` represents an omitted JS flag; it cannot
separately represent JS's explicitly false flag (which the reference refuses).
The linkage calls take one argument record each since #843 (the interface's,
with `privileged` and `privileged_reason`); the inherent methods validate them. The key deriver's later normalization and syntax checks
still apply. Internal specific-linkage encryption calls the derived key
without reapplying the public encryption argument limit, as the reference does.

The #415 corpus remains 202 cases, 117 replayable and 85 type-enforced.
`tests/support/wallet_proto_args_415.mjs --remaining` extends that recorder
through `wallet_proto_args_420.mjs`: 257 more actual ProtoWallet calls under
Node v22.18.0, 148 replayable (including encoded-counterparty intake), 109
excluded by the types with a reason per row. `tests/wallet_proto_args_420.rs`
pins the split, all sixteen reachable refusal texts, first-error order,
identity validation, both linkage entry points, encryption round trips and
reference ciphertexts, and the 400-byte public / 430-byte internal protocol
boundary. No remaining validator is deferred. Empty or wrong-key ciphertext
passes argument checks and reaches the cipher; its later error text is outside
this argument-validation change.

### Validation Module

The `validation` module (`validation.rs` and its children under `validation/`, `action_args.rs` holding the Actions, Certificates and Protocol rows below) provides 40+ validation functions for wallet API inputs:

| Category | Functions |
|----------|-----------|
| Satoshis | `validate_satoshis` (with optional min); `types::validate_satoshis(value, name)` is it with no minimum, one body (#819) |
| Integers | `validate_integer`, `validate_integer_u32`, `validate_positive_integer_or_zero` |
| Strings | `validate_string_length`, `validate_optional_string_length`, `validate_hex_string`, `validate_optional_hex_string`, `validate_base64_string`, `validate_optional_base64_string`, `is_hex_string` |
| Identifiers | `validate_basket`, `validate_optional_basket`, `validate_label`, `validate_tag` (all normalize to lowercase, trim whitespace) |
| Originator | `validate_originator` (`validation/originator.rs`, #323): the reference's `validateOriginator` (`validationHelpers.ts:996-1037` at `ts-stack@edf6e03`): trimmed, lower-cased, 1 to 250 bytes, a canonical DNS hostname (parts 1 to 63 bytes of `[a-z0-9]`, inner hyphens) with an optional port (1 to 5 digits, at most 65535) dropped from the answer; each refusal `WalletRefusal` of class `InvalidParameter` in the reference's words (`The originator parameter must be a canonical DNS hostname with an optional port`); both HTTP substrates call it at construction |
| Outpoints | `parse_wallet_outpoint`, `validate_outpoint_string`, `validate_optional_outpoint_string` |
| Descriptions | `validate_description_5_2000`, `validate_description_5_50` |
| Actions | `validate_create_action_args`, `validate_create_action_input` (`validation/create_action_input.rs`), `validate_create_action_output`, `validate_create_action_options`, `validate_sign_action_spend`; an input's empty `unlockingScript` refused in the reference's words (`The unlockingScript parameter must be hexadecimal string.`, `validationHelpers.ts:595` at `ts-stack@edf6e03`) and an `unlockingScriptLength` of 0 as BRC-100's positive integer (`0100.md:649`; the reference permits it, `:598`), both `WalletRefusal` of class `InvalidParameter` (#282) |
| Internalize | `validate_internalize_action_args` (`validation/internalize.rs`): per output in the reference's `validateInternalizeOutput` order (`validationHelpers.ts:966-984`, #384), the protocol `wallet payment` or `basket insertion`, then its one remittance and no other (`WERR_INVALID_PARAMETER` in the reference's words, `The output remittance parameter must be only paymentRemittance for wallet payment` and the twin), then the insertion's `customInstructions` at most 1,000 UTF-8 bytes (BRC-100 at `5119a9b`, TS's `validateBasketInsertion`; #117), called by `ProtoWallet`, `WalletClient`, `HttpWalletJson` and `WalletWireTransceiver` before they act or send; the createAction output's copy stays unbounded |
| Certificates | `validate_certificate_fields` (1-50 byte field names, walked in the map's order: the first bad name given refused, #385), `validate_keyring_revealer` ("certifier" or 66-char hex pubkey) |
| Protocol | `validate_protocol_tuple`, `validate_query_mode` (answers the wallet's one `QueryMode`, the type of `types/modes.rs` re-exported at `validation::QueryMode` since #843, so the answer goes into `ListOutputsArgs`/`ListActionsArgs` as it is; `tests/wallet_query_mode_one_type_843.rs`) |

Validated structs (used after validation):
- `ValidCreateActionInput`, `ValidCreateActionOutput`, `ValidCreateActionOptions`, `ValidCreateActionArgs`
- `ValidSignActionSpend`, `ValidListOutputsArgs` (its `known_txids` a `Vec<Txid>` since #843), `ValidListActionsArgs`
- The `Valid*` family stays literal records, each mirroring a reference record (`validationHelpers.ts` at `ts-stack@edf6e03`; rows of class `Record` in `tests/arch_non_exhaustive_843d.rs`): `ValidCreateActionOptions` among them (`:676-689`, `ValidProcessActionOptions` and its extension; nine members there, nine here since #843's structs change (`trust_self` added, `Option<TrustSelf>`)), no `#[non_exhaustive]` (#843d8c)
- Raw counterparts (`CreateActionInputRaw`, `CreateActionOutputRaw`, `CreateActionOptionsRaw`, `CreateActionArgsRaw`, `SignActionSpendRaw`) for unvalidated input (`validation/raw.rs` since #843's structs change: each `#[non_exhaustive]`, built by `new` with the reference's required members and a `with_` setter per optional one; `CreateActionOptionsRaw` carries `trust_self`, text, absent or `known`, any other refused in the reference's words, `validationHelpers.ts:655-657`, and `ValidCreateActionOptions::trust_self` holds it as `Option<TrustSelf>`)

### Hex Serialization Helpers (in `types.rs`, crate-private since #843)

The `types.rs` module includes serde helper modules for cross-SDK JSON compatibility. They are `pub(crate)` since #843's wallet shapes change (no part of the public contract: a caller's own record carries its own helper, as `tests/wallet_txid_migration_843w1.rs` writes one; `tests/arch_one_public_name_843.rs` and four `compile_fail` doc tests of the module docs hold it):
- `hex_bytes` - Serializes `Vec<u8>` as hex strings (use with `#[serde(with = "hex_bytes")]`)
- `hex_bytes_option` - Serializes `Option<Vec<u8>>` as optional hex strings (use with `skip_serializing_if`)
- `hex_txid` - Serializes a `Txid` as its hex text (64 lower-case digits); read with the same decode and length check, in the same words, as before the type (#843, W1)
- `hex_txid_vec_option` - Serializes `Option<Vec<Txid>>` as an optional array of hex strings, read as `hex_txid` reads each

These serialize the byte fields that carry them as hex strings (e.g., `"76a914"`) rather than JSON arrays (e.g., `[118, 169, 20]`): scripts and txids, as BRC-100's `HexString` and `TXIDHexString`. BRC-100's `Byte[]`, `BEEF` and `AtomicBEEF` (`inputBEEF`, the action results' `tx`, internalizeAction's `tx`, listOutputs' `BEEF`) are serde's default arrays; `types/json_forms.rs` holds `hex_txid_option` (an optional txid), `base64_bytes` (the signable reference, a `Base64String`) and `byte_array_option` (a review result's `competingBeef` and `CreateActionResult.beef`: written as an array, read from an array or the hex text this crate wrote through 0.9.1). Every byte member of a serde struct under `src/wallet` is a row of `MEMBERS` in `tests/wallet_json_byte_members.rs`, with its helper and the reference's form. All types use `#[serde(rename_all = "camelCase")]` for JSON field naming consistency, with the BRC-100 names where camelCase is not it.

The certificate and key-linkage shapes are BRC-100's and the reference's `HTTPWalletJSON`'s (#105; `wallet/0100.md` at `5119a9b`, `Wallet.interfaces.ts` at `ts-stack@edf6e03`): `WalletCertificate`, `AcquireCertificateArgs` and `RelinquishCertificateArgs` write and read the Rust `certificate_type` as `type`; `RevealCounterpartyKeyLinkageResult` and `RevealSpecificKeyLinkageResult` flatten their `linkage` (`KeyLinkageResult`'s `encryptedLinkage` and `encryptedLinkageProof` as arrays of byte numbers, the reference's `Byte[]`), and the specific result writes `protocol` as `protocolID`, the `[level, name]` pair (the private `protocol_tuple` helper in `types/linkage.rs`; a level other than 0, 1 or 2 refused), and `key_id` as `keyID`. Since #105's second part the rest are too: `CertificateResult` and `IdentityCertificate` flatten their `certificate`; `KeyringRevealer` is `"certifier"` or the key's hex; `CreateActionArgs.input_beef` is `inputBEEF`, an array; the action results' `txid` hex and `tx` arrays; `SignableTransaction`'s `tx` an array and `reference` base64; the options' `knownTxids` and `sendWith` hex and `return_txid_only` `returnTXIDOnly`; `InternalizeActionArgs.tx` an array; `ListOutputsResult.beef` `BEEF`, an array (the substrate's key-related requests are `substrates/`'s). The discovery entry's `certifier_info`, `publicly_revealed_keyring` and `decrypted_fields`, and `IdentityCertifier`'s `icon_url` and `description`, are required, no `Option`, as BRC-100 (`0100.md:1401-1411`) and the reference have them (#105 item 4, 0.9.0): an entry without one is refused on intake naming it, an empty map is written `{}`, and the binary wire's reader and writer carry the same shape (`read_identity_certificate`, `write_identity_certificate`). Pinned against the reference's bodies in both directions by `tests/wallet_http_json_shapes_105.rs`. `wallet::Certificate`, a third certificate shape the JSON substrate never carried, is removed since #843's structs change (`auth::Certificate::to_wallet_certificate` answers `WalletCertificate`). The eight certificate field and keyring maps (the two `fields`, `keyring_for_subject`, `keyring`, `keyring_for_verifier`, `publicly_revealed_keyring`, `decrypted_fields`, `attributes`) are `indexmap::IndexMap<String, String>`, the reference's `Record`s in insertion order, read and written in the text's order (#385); pinned by `tests/wallet_certificate_field_order_385.rs`.

### Core Types

**SecurityLevel** - User interaction level for key derivation:
- `Silent` (0): No user interaction required
- `App` (1): Requires user approval per application
- `Counterparty` (2): Requires user approval per counterparty per application

**Protocol** - Combines `SecurityLevel` and `protocol_name` (5-400 chars, or 430 for "specific linkage revelation" protocols; lowercase, no consecutive spaces, cannot end with " protocol").

**Counterparty** - Key derivation target: `Self_`, `Anyone` (publicly derivable), or `Other(PublicKey)`.

**Network** - Bitcoin network: `Mainnet` (default) or `Testnet`.

**ActionStatus** - Transaction status: `Completed`, `Unprocessed`, `Sending`, `Unproven`, `Unsigned`, `NoSend`, `NonFinal`, `Failed`.

**QueryMode** - Filter mode for lists: `Any` (default) or `All`. Declared once, in `types/modes.rs`; `validation::QueryMode` is a re-export of it (#843), never a second enum.

**OutputInclude** - What to include in output listings: `LockingScripts` or `EntireTransactions`.

**Outpoint** - Transaction outpoint with `txid: Txid` and `vout: u32`, `Outpoint::new(Txid, u32)` (#843, W1). Parses from "txid.vout" string format (exactly 64 hex digits of either case, nothing trimmed, its words unchanged). Supports both string and object serialization for cross-SDK compatibility. Its rustdoc carries four `compile_fail` doc tests beside their compiling twins (`types/one_txid_843w1.md`): a transaction's `hash()` or `as_wire_bytes()` handed over as the id does not compile.

**Txid** - `wallet::Txid` is a re-export of the crate's one `Txid` (`transaction::Txid`, 32 bytes in wire order; `src/transaction/txid.rs`). The alias `TxId = [u8; 32]` (display order) is removed since #843's W1: a display-order array is `Txid::from_display_bytes(bytes)`, hex text `Txid::from_hex(&text)?`, a transaction's id `tx.txid()`. Every wallet type holds it (`Outpoint.txid`, `SendWithResult.txid`, `ReviewActionResult.txid` (an `Option<Txid>` since #843's review-txid change, the reference's shape at its head, `Wallet.interfaces.ts:344-349` at `ts-stack@11faa7d1`: `None` only for the answer made before a transaction exists, the empty text in JSON by `types/json_forms.rs`' `review_txid`, the member required; `tests/wallet_review_txid_843.rs`) and `.competing_txs`, `CreateActionResult.txid`, `SignActionResult.txid`, `WalletAction.txid`, `CreateActionOptions.known_txids` and `.send_with`, `SignActionOptions.send_with`, `ReviewActionsRefusal.txid`, `ValidCreateActionOptions.known_txids` and `.send_with`). `Txid` has no serde: the JSON forms are the field-level adapters above, `Outpoint`'s own serde and `types/json_forms.rs`' `hex_txid_option`, their text and refusal sentences unchanged. The wallet wire carries the 32 bytes in display order, converted at `wire/txid_codec.rs` alone. No code under `src/wallet/` names a byte door of `Txid` but that file and `substrates/result_values/beef.rs` (a serialized transaction's own bytes, `from_wire_bytes`), held by `tests/arch_one_txid_843w1.rs`.

**SatoshiValue** - Type alias for `u64`. Max: `MAX_SATOSHIS` (2.1 quadrillion).

### Key Derivation

**KeyDeriver** - BRC-42 key derivation from root private key:
- `new(root_key: Option<PrivateKey>)` - Creates deriver; None uses "anyone" key
- `anyone_key() -> (PrivateKey, PublicKey)` - Returns the special "anyone" key pair (scalar value 1)
- `root_key() -> &PrivateKey` - Returns the root private key
- `identity_key() -> PublicKey` - Returns the identity public key (root key's public key)
- `identity_key_hex() -> String` - Returns identity key as hex string
- `derive_public_key(protocol, key_id, counterparty, for_self)` - Derive public key
- `derive_private_key(protocol, key_id, counterparty)` - Derive private key
- `derive_private_key_raw(invoice_number, counterparty)` - Derive private key with raw invoice number (bypasses BRC-43 protocol name validation)
- `derive_symmetric_key(protocol, key_id, counterparty)` - Derive symmetric key for encryption
- `reveal_specific_secret()`, `reveal_counterparty_secret()` - For linkage revelation; `reveal_counterparty_secret` returns `Result<SharedSecret>` since #843d6 (the ECDH point, its `Debug` `SharedSecret { .. }`; read through `to_compressed()`, the reference's 33 bytes, `x()` or `to_point()`; `ProtoWallet`'s counterparty linkage passes `to_point()` to `Schnorr`)

**CachedKeyDeriver** - Thread-safe LRU-cached wrapper (default 1000 entries per cache):
- `new(root_key: Option<PrivateKey>, config: Option<CacheConfig>)`
- `inner() -> &KeyDeriver` - Access underlying deriver
- `root_key() -> &PrivateKey` - Returns the root private key
- Implements same `KeyDeriverApi` trait as `KeyDeriver`
- Maintains 3 separate `Mutex<LruCache<T>>` caches: public keys, private keys, symmetric keys
- Cache keys are formatted as `"{method}:{level}:{protocol}:{key_id}:{counterparty}:{for_self}"`
- Secrets (`reveal_specific_secret`, `reveal_counterparty_secret`) are NOT cached for security reasons

**KeyDeriverApi** - Trait implemented by both `KeyDeriver` and `CachedKeyDeriver`:
- `identity_key()`, `identity_key_hex()`
- `derive_public_key()`, `derive_private_key()`, `derive_private_key_raw()`, `derive_symmetric_key()`
- `reveal_specific_secret()`, `reveal_counterparty_secret() -> Result<SharedSecret>` (an implementor returns what `derive_shared_secret` gave it; no public constructor, #843d6)

**CacheConfig** - Configuration for CachedKeyDeriver (`#[non_exhaustive]` since #843d8c: `CacheConfig::default().with_max_size(n)`, or assign the public field on a `default()`; a struct literal outside the crate does not compile):
- `max_size: usize` - Maximum entries per cache (default 1000)

## Usage Examples

### ProtoWallet - Signing

```rust
let wallet = ProtoWallet::new(Some(PrivateKey::random()));
let signed = wallet.create_signature(CreateSignatureArgs {
    data: Some(b"Hello, BSV!".to_vec()),
    hash_to_directly_sign: None,
    protocol_id: Protocol::new(SecurityLevel::App, "signing app"),
    key_id: "sig-1".to_string(),
    counterparty: None, // defaults to Anyone
    ..Default::default() // privileged, privileged_reason, seek_permission (#193)
}).unwrap();
```

### Two-Party Encryption

```rust
let alice = ProtoWallet::new(Some(PrivateKey::random()));
let bob = ProtoWallet::new(Some(PrivateKey::random()));
let protocol = Protocol::new(SecurityLevel::App, "secure messaging");

let encrypted = alice.encrypt(EncryptArgs {
    plaintext: b"Secret message".to_vec(),
    protocol_id: protocol.clone(),
    key_id: "msg-1".to_string(),
    counterparty: Some(Counterparty::Other(bob.identity_key())),
    ..Default::default()
}).unwrap();

let decrypted = bob.decrypt(DecryptArgs {
    ciphertext: encrypted.ciphertext,
    protocol_id: protocol,
    key_id: "msg-1".to_string(),
    counterparty: Some(Counterparty::Other(alice.identity_key())),
    ..Default::default()
}).unwrap();
```

### WalletClient and Key Derivation

```rust
// Remote wallet via auto-detected substrate
let client = WalletClient::new(SubstrateType::Auto, Some("myapp.com".into()));
let version = client.get_version().await?;

// Direct key derivation
let deriver = KeyDeriver::new(Some(PrivateKey::random()));
let protocol = Protocol::new(SecurityLevel::App, "my application");
let pub_key = deriver.derive_public_key(&protocol, "key-1", &Counterparty::Self_, true).unwrap();

// Cached key derivation
let cached = CachedKeyDeriver::new(Some(PrivateKey::random()), None);
let pub_key = cached.derive_public_key(&protocol, "key-1", &Counterparty::Self_, true).unwrap();
```

## BRC-42 Key Derivation Algorithm

**Private key**: `new_key = (self + HMAC-SHA256(ECDH(self, counterparty), invoice_number)) mod n`
**Public key**: `new_pubkey = counterparty + G * HMAC-SHA256(ECDH(self_priv, counterparty), invoice_number)`
**Invoice number format**: `{security_level}-{protocol_name}-{key_id}` (e.g., `1-my application-invoice-12345`)

## Feature Flags

```toml
[dependencies]
# Core wallet functionality (key derivation, ProtoWallet, validation, WalletClient instances)
bsv-rs = { version = "0.3", features = ["wallet"] }

# With HTTP wallet communication (WalletClient named substrates and discovery)
bsv-rs = { version = "0.3", features = ["wallet", "http"] }
```

## Argument and Result Types

ProtoWallet operations use dedicated argument/result structs:

| Operation | Args Type | Result Type |
|-----------|-----------|-------------|
| `get_public_key` | `GetPublicKeyArgs` | `GetPublicKeyResult` |
| `encrypt` | `EncryptArgs` | `EncryptResult` |
| `decrypt` | `DecryptArgs` | `DecryptResult` |
| `create_hmac` | `CreateHmacArgs` | `CreateHmacResult` |
| `verify_hmac` | `VerifyHmacArgs` | `VerifyHmacResult` |
| `create_signature` | `CreateSignatureArgs` | `CreateSignatureResult` |
| `verify_signature` | `VerifySignatureArgs` | `VerifySignatureResult` |
| `reveal_counterparty_key_linkage` | `RevealCounterpartyKeyLinkageArgs` | `RevealCounterpartyKeyLinkageResult` |
| `reveal_specific_key_linkage` | `RevealSpecificKeyLinkageArgs` | `RevealSpecificKeyLinkageResult` |

Additional types in `types.rs` and the files under `types/` cover all wallet operations (actions, outputs, certificates, discovery).

## Error Types

| Error | Description |
|-------|-------------|
| `WalletError(String)` | General wallet error (includes validation failures); not the answer for a call a `WalletInterface` implementation does not serve since #843 (`WalletRefusal` of class `NotImplemented`); the wire processor's own twelve stubs stay `WalletError` |
| `WalletFault(WalletFault)` | Port extension beyond the reference (#439): `family` is `Transport`, `Service`, `Storage` or `Internal`; its display equals `WalletError` for the same message byte for byte. No existing producer changes |
| `AbortAccepted(Box<AbortAcceptance>)` | Port extension beyond the reference (#439): an abort guard refused the abort; `reference`, optional `txid` (an `Option<Txid>` since #843, text until then), `status`, the typed `kind` (`AbortKind`: `OnChain`, `AcceptedInStore`, `Other` by default; #604), `accepting_word`, the guard's original `class` and complete `message`. The record's presence affirms an abort guard's refusal (`kind` names which fact, #604); its display is the guard's string unchanged. The wire carries the class's SDK code and words, or code 1 and `Wallet operation failed` without a wire code, exactly as `WalletRefusal`, save kind `OnChain` answered to abortAction, the reference's `aborted: false` frame, code 8 (#819); the typed record stays in Rust. Construct with `Error::AbortAccepted(Box::new(record))`; no abort success or chain-proof claim |
| `WalletRefusal { class, message }` | A wallet's refusal with its class (#137): `WalletRefusalClass`, the reference's table by name (`ts-stack@edf6e03`: the SDK's codes 2 to 8, `WalletError.ts:71-80`, and the toolbox's `WERR_*` classes, `WERR_errors.ts`; twenty, `ALL`, a `&'static [Self]` since #843dall, so a class added changes no public type), `name()` the reference's name, `code()` its number where assigned, `wire_code()` the binary frame's byte (the SDK's 2 to 8; the toolbox's merkle-root 8 none), `from_name`, `from_code`. The wire processor frames a class with a wire code with it and its words, every other as `Wallet operation failed`, code 1; the transceiver reads 2 to 8 back as the class; `HttpWalletJson` reads an error body's class by `name` or `code`. `Display` is the message alone |
| `WalletReviewActions(Box<ReviewActionsRefusal>)` | A wallet's `WERR_REVIEW_ACTIONS` with the reference's five members (#327, #339; `review_actions.rs`): `review_action_results`, `send_with_results`, `txid`, `tx`, `no_send_change` (`WERR_REVIEW_ACTIONS.ts:17-27` at `ts-stack@edf6e03`), beside `message`; the evidence the identity revocation's double-spend retry reads (`overlay/wallet_retry.rs`, the reference's `withDoubleSpendRetry`). `ReviewActionsRefusal::new` (the results alone) and `with_members` (the reference's constructor) carry the reference's words (`Undelayed createAction or signAction results require review.`). `HttpWalletJson` reads all five from a 400 code-5 body with `reviewActionResults` answered to createAction or signAction, each validated in the reference's words (`substrates/http_json/review_actions.rs`, #339), and since #1058 answered to internalizeAction, the txid bound to the subject of the request's `tx`, the send and review results for it alone, no `tx` or `noSendChange`; the wire processor frames it with code 5 and its words, the members not on the wire (the reference's frame carries none), so it is read back as `WalletRefusal` of the `ReviewActions` class, which no retry repeats. `Display` is the message alone |
| `WalletBusy { detail, retry_after_ms }` | The wallet answered that it refused the call before acting (a contended store, a lock not acquired) and promised that nothing was written, built or locked, so the caller may repeat the same call unchanged after `retry_after_ms`, or after a moment when it is `None`. The SDK reports the server's promise; it cannot check it. `HttpWalletJson` reads it from the body's code (`STORE_BUSY`, `ERR_SERVER_BUSY`), never from the HTTP status; a 503 without that code is `WalletTransport` |
| `WalletTransport { status, detail }` | The way to the wallet failed, with no answer in the wallet's word: a caller may retry it; it carries no promise about what the wallet did (the request may or may not have reached it), which is the one way it differs from `WalletBusy`. `HttpWalletJson` answers it for a 502, 503 or 504 (`status` set) whose body carries no busy code and no numeric wallet code, and for a connection error (refused, reset, DNS) or a timeout (`status` `None`). Every refusal stays `WalletError`; the crate never retries |
| `HmacLegacyKey { leading_zero_bytes }` | The strict `MinimalLengthOnly` policy's refusal of a pre-amendment 32-byte-key tag. The default accepts it as `HmacKeyEncoding::Legacy`, counted by `legacy_hmac_acceptances`. Issuance always uses minimal-length X bytes (BRCs PR 362 at `d4ce8119f`, ts-stack PR 1423 at `9a2787b8c`, the decision 19.5 (a) of 2026-10-28). A tag matching neither key is `WalletError("HMAC is not valid")`. `HmacMinimalLengthKey`, never emitted since #379, is removed in 0.9.0 (#843) |
| `KeyDerivationError(String)` | Key derivation failed |
| `ProtocolValidationError(String)` | Invalid protocol name or parameters |
| `InvalidCounterparty(String)` | Invalid counterparty specification |

## Cross-SDK Compatibility

This module maintains API compatibility with:
- [TypeScript SDK](https://github.com/bitcoin-sv/ts-sdk) - `KeyDeriver`, `CachedKeyDeriver`, `ProtoWallet`, `WalletClient`, all wallet methods
- [Go SDK](https://github.com/bitcoin-sv/go-sdk) - `KeyDeriver`, `ProtoWallet`

Key derivation uses the same algorithm (BRC-42) and produces identical keys across all SDK implementations.

**Notable difference:** Go SDK's `create_signature` defaults counterparty to `Anyone`; Rust and TS SDKs also default to `Anyone`.

### Type Mapping

| TypeScript | Rust |
|------------|------|
| `WalletProtocol` (tuple) | `Protocol` (struct with `from_tuple`/`to_tuple`) |
| `SecurityLevel` (0\|1\|2) | `SecurityLevel` (enum with `from_u8`/`as_u8`) |
| `Counterparty` (string\|PublicKey) | `Counterparty` (enum: `Self_`, `Anyone`, `Other(PublicKey)`) |
| `KeyDeriverApi` (interface) | `KeyDeriverApi` (trait) |
| `WalletInterface` (interface) | `WalletInterface` (async trait) |
| `ProtoWallet` (class) | `ProtoWallet` (struct, implements `WalletInterface`) |
| `WalletClient` (class, implements `WalletInterface`) | `WalletClient` (struct, implements `WalletInterface`; core under `wallet`) |
| `validationHelpers.ts` functions | `validation` module functions |
| No reference fault family or acceptance record | `WalletFaultFamily`, `WalletFault`, `AbortAcceptance`, `AbortKind` (#604): this port's extensions; the string remains the reference's byte for byte |

## Internal Dependencies

The wallet module uses:
- `PrivateKey`, `PublicKey`, `SymmetricKey`, `Signature` from primitives module
- `sha256`, `sha256_hmac` from `primitives::hash`
- `Schnorr`, `SchnorrProof` from `primitives::bsv::schnorr` for counterparty linkage ZK proofs
- `derive_child`, `derive_shared_secret` methods on `PrivateKey`/`PublicKey` for BRC-42 derivation
- `subtle` crate for constant-time comparison (HMAC verification, `hmac_tag::HmacVerifier::verify`)
- `async_trait` crate for async trait methods (`WalletInterface`)
- `serde` / `serde_json` for serialization of types (JSON API compatibility)
- `hex` crate for hex encoding/decoding in serde helpers
- `reqwest` (optional, with `http` feature) for HTTP substrate communication

## Testing

Run wallet module tests:

```bash
cargo test wallet --features wallet         # Core wallet tests
cargo test wallet --features wallet,http    # Including HTTP client tests
cargo test --features full -- wallet        # As part of full suite
```

Each source file includes inline `#[cfg(test)]` modules covering type conversions, hex serde roundtrips, key derivation determinism, two-party agreement, LRU cache eviction, ProtoWallet crypto operations, Schnorr proof generation/verification, and all validation boundary cases.

## Implementation Notes

- **Timestamp generation**: `proto_wallet.rs` implements ISO 8601 timestamps without external crate dependencies (uses `std::time::SystemTime` with manual date calculation)
- **Thread safety**: `CachedKeyDeriver` uses `std::sync::Mutex` (not `tokio::sync::Mutex`) since lock hold times are very short
- **Clone**: `ProtoWallet` wraps `CachedKeyDeriver` in `Arc` for cheap cloning
- **Debug**: Both `ProtoWallet` and `KeyDeriver` implement custom `Debug` that shows only the identity key hex (never the private key)
- **Serde**: `Counterparty` does not implement `Serialize`/`Deserialize` directly - it's converted to/from strings and `PublicKey` at API boundaries
- **Outpoint serde**: Custom `Serialize`/`Deserialize` impl accepts both string format (`"txid.vout"`) and object format (`{"txid":"...","vout":N}`)

## Related Documentation

- `substrates/CLAUDE.md` - Transport substrate implementations
- `wire/CLAUDE.md` - Wire protocol encoding/decoding
- `../primitives/CLAUDE.md` - Cryptographic primitives
- `../primitives/ec/CLAUDE.md` - EC operations and BRC-42 derivation

## Open enums (#843d9)

`ActionStatus`, `TrustSelf`, `SendWithResultStatus`, `ReviewActionResultStatus`, `AcquisitionProtocol`, `OutputInclude`, `WalletCall`: `#[non_exhaustive]` since #843d9 (#843's row 9), each defined inside `crate::util::non_exhaustive::non_exhaustive_enum!` under its public path, which writes into its doc the every-variant `compile_fail` match and its wildcard twin from the definition (`tests/arch_non_exhaustive_pins_819.rs` holds the pin, `tests/arch_non_exhaustive_843d.rs` that every `pub enum` is open or a row of `CLOSED_ENUMS`). A later variant is additive: a `match` outside the crate ends in a wildcard arm, and at a door that arm refuses, it never skips. Inside the crate the attribute binds nothing: every match under `src/` stays exhaustive, and no wildcard arm is added for it. Building a variant and serde are unchanged. `WalletCall` keeps its `#[repr(u8)]` codes (`as u8` unchanged; the macro passes a variant's discriminant through), and its `TryFrom<u8>` is held against the definition by `every_call_of_the_definition_reads_back_from_its_code_843d9` (`wire/calls.rs`), `OutputInclude`'s `FromStr` by `every_output_include_of_the_definition_reads_back_from_its_text_843d9`. `SubstrateType` carries the attribute with no generated pin (three of its four variants stand under `cfg(feature = "http")`, which a doc test outside the crate cannot gate: a `LISTED` row). Closed: `SecurityLevel` (`0 | 1 | 2`, `wallet/Wallet.interfaces.ts:225` at `ts-stack@edf6e03`) and `Counterparty` (permission code matches them, and a wildcard arm would choose), `KeyringRevealer` (the certifier or a key). `Network` (`'mainnet' | 'testnet'`, getNetwork's one byte) and `QueryMode` (any or all, the two quantifiers) are closed since #843's wallet shapes change, each a row of `CLOSED_ENUMS` with the reference's lines. `types.rs`'s unit tests live in `types_tests.rs` since #843d9 (the module is still `tests`), the room under the file's ratchet line.

## Open structs (#843's structs change)

`ReviewActionsRefusal` (its five `with_` setters beside `new` and `with_members`) and the five raw action records of `validation/raw.rs` are `#[non_exhaustive]` since #843's structs change (the decisions of 2026-11-17 recorded on #843), each pinned by its `compile_fail` doc test and `assert_no_drop!`. Literal on purpose (rows of the census's `Literal` class): `Protocol` (the reference's `WalletProtocol` pair; declared beside `overlay::Protocol` on purpose, as its rustdoc says), `Outpoint` and `ValidSignActionSpend`. `Network` stands beside `compat::bip32::Network` on purpose (its rustdoc, its census row and its row of `KEPT` in `tests/arch_one_public_name_843.rs` say why); it is closed. `wallet::Certificate` is removed.
