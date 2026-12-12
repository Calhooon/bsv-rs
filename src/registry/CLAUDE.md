# BSV Registry Module
> On-chain protocol and certificate type registration for BSV

## Overview

The registry module provides client-side support for managing on-chain definitions of baskets, protocols, and certificate types. It uses the overlay network for discovery (SLAP) and broadcasting (SHIP) of registry entries.

Registry entries are stored as PushDrop tokens on-chain, allowing decentralized discovery and verification of definitions without requiring a centralized database.

**Cross-SDK Compatibility**: This module is 1:1 API compatible with the Go SDK `registry` package.

## Files

| File | Purpose |
|------|---------|
| `mod.rs` | Module root; re-exports and constants |
| `types.rs` | The definition type, the definition union, the token data and the registry record, with every public path of the module's types (the items of its two child files re-exported); its unit tests in `types_tests.rs` since #843d9 |
| `types/definitions.rs` | The three definition records (`BasketDefinitionData`, `ProtocolDefinitionData` with `deserialize_wallet_protocol`, `CertificateFieldDescriptor`, `CertificateDefinitionData`), moved out of `types.rs` as they stood (#1187); `CertificateDefinitionData::from_pushdrop_fields` refuses a fields JSON that does not read as a JSON object of descriptors (`Error::InvalidDefinitionData`, #1600), on every path that reads a certificate token: the resolves, the listing, revoke and update |
| `types/queries.rs` | The three lookup queries (`BasketQuery`, `ProtocolQuery`, `CertificateQuery`), moved out of `types.rs` as they stood (#1187) |
| `client.rs` | RegistryClient implementation; the three resolvers read the lookup's answer through one reader (`read_definitions`): each output's definition token through `token::data_fields` (lock-before alone since #537, `tests/registry_lock_position_537.rs`; signed and verified since #543), a refused token skipped as `RegistryClient.ts:392,445` skip it, then the registry reader's checks (`definition_checks.rs`), a definition that fails them skipped; `register_definition` writes it through `token::lock_definition`; the management phase is its child file `client/manage.rs` |
| `client/manage.rs` | The registry client's management of its own entries, moved out of `client.rs` by moves alone (#1187), an `impl RegistryClient` block of its own: `list_own_registry_entries` re-derives each listed output from the listing's BEEF (`authenticate::ListedBeef`, #1075), its definition through `token::data_fields` alone, no definition check; `revoke_own_registry_entry` and `update_definition` spend the re-derived record (`authenticate.rs`, `unlock.rs`) through one shared step (`spend_token`, which creates the action, then `sign_and_broadcast`, which signs the token's input and broadcasts to the type's topic; the words each door's action carries are a `SpendWords` of its own; #1326), `update_definition` writing the new definition through `token::lock_definition` |
| `definition_checks.rs` | The registry reader's checks on a resolved definition (crate-private): its fields as the reference's client checks a definition (`ts-stack@edf6e03` `RegistryClient.ts:36-198`, `validateDefinitionData`, applied on read at `:737-776`; text lengths in UTF-8 bytes without control bytes, a URL with a scheme `http` or `https` and no credentials or fragment, a canonical protocol ID, a certificate's fields a JSON object of at most 64 descriptors), and the query re-applied to each answered definition as the lookup services apply it (`overlays/topics/src/{basketmap,protomap,certmap}/*LookupService.ts`, `*StorageManager.ts`: the operators, then the ID, else the name; a protocol's name before its ID, exactly; a basket's or certificate's name as the services' fuzzy expression, case-insensitive). It judges a URL naming `http` or `https` by its scheme, user name, password, fragment and length alone, and admits what it cannot judge; it rewrites no field, a URL among them. Witness `tests/registry_definition_checks.rs`; vector `tests/vectors/registry_definition_checks.json` (recorder `tests/support/registry_definition_checks.mjs`) |
| `token.rs` | The reference's definition token (#543; `ts-stack@edf6e03` `registryTokenValidation.ts:13-64`, `RegistryClient.ts:308-342,688-722`, `PushDrop.ts:146-202`): `decode_and_verify_registry_token` (public, re-exported at `registry::`): the canonical lock-before envelope of 7/7/8 fields, 16 KiB a field and 64 KiB in all, strict UTF-8, a `05` locking key refused in `Point.fromDER`'s words, the operator text read as a key by `PublicKey::from_hex` (the reference's `PublicKey.fromString`, lenient since #498) for the linkage, the locking key `anyone` derives for the operator, the operator text then judged as `verifySignature`'s counterparty (`wallet::validation::crypto::public_key_hex`, `validatePublicKey` at `validationHelpers.ts:185-196,522-534`: 66 hex characters, either case, a compressed valid point; an uncompressed, odd-length, hybrid or `02 || (p+1)` operator refused), the signature verified by `ProtoWallet::anyone()`, refused as `Error::RegistryError` in the reference's words; `lock_definition`: the wallet's key for `anyone` with `for_self`, its signature over the data fields for `anyone`, appended last (through `PushDrop::lock_with_wallet` since #816: the key text judged before the signature is asked, `tests/pushdrop_lock_key_order_816.rs`). Witnesses `tests/registry_token_fields_543.rs`, `tests/registry_token_words_543.rs`; vector `tests/vectors/registry_token_fields_543.json` (recorder `tests/support/registry_token_fields_543.mjs`); #544 states it complete against `registryTokenValidation.ts:19-64` (nothing missing; `tests/registry_envelope_544.rs`, green on the base) |
| `authenticate.rs` | A held record re-derived from its own BEEF before revoke and update spend it (#1075; `ts-stack@edf6e03` `RegistryClient.ts:453-513`, `authenticateRegistryRecord`, called at `:524` and `:594`): `authenticate_record` (crate-private) checks the txid (64 hex digits, held lower case), the BEEF (present, non-empty, at most 256 MiB), the transaction of that txid in it (its subject alone, no ancestry linked), the output at the index (present, 1 satoshi), the record's satoshis and locking script against it, and parses the definition from that output's script through `token::data_fields`; then the wallet is asked for its identity key and `owned_by` judges the operator by it (the reference's order, `:496-499`); a disagreement is `Error::RegistryError` in the reference's words before createAction, and both doors then read the re-derived record alone. `ListedBeef` reads a listing's BEEF once into one immutable buffer (`Arc<[u8]>`) and gives every record it re-derives a handle to that one buffer, as `go-sdk@2ca481c` gives every record the one `listResult.BEEF` slice (`registry/methods.go:333`); the reference's `listOwnRegistryEntries` copies the BEEF into each record (`:443`, a fresh `Array.from(beef)` per output), the records' serialized form unchanged; an output that fails is skipped, the listing's first 1000 outputs alone read (`MAX_REGISTRY_RESULTS`, `:31,415`). `ListedBeef::read` answers `Result<Option<Self>>` (#1606): a parse-budget decline reading that one shared BEEF is surfaced through `Error::surface_decline` and answered by `list_own_registry_entries`, never an empty listing, since the BEEF carries every record's token and an empty listing would read the decline as absent, the whole-answer class the key-value store listing shares; the bytes absent or the BEEF unreadable for another reason stays `Ok(None)`, every record skipped as before. Stated: the definition checks (`definition_checks.rs`) are not applied to it, where the reference's `#parseLockingScript` applies `validateDefinitionData` (`RegistryClient.ts:728-776`) at both doors and in its listing, as this crate's `list_own_registry_entries` does not apply them either; the empty-field and ownership refusals keep this crate's words. Witness `tests/registry_authenticate_record_1075.rs` |
| `unlock.rs` | The token's spend on revoke and update (#548; `ts-stack@edf6e03` `RegistryClient.ts:540-548`, `:630-639`, `PushDrop.ts:217-262`): `token_spends` finds the token's input in the wallet's signable transaction by its outpoint and signs it through `wallet::pushdrop::sign` (the type's protocol, key ID `1`, counterparty `anyone`, SIGHASH_ALL \| FORKID over the record's satoshis and locking script), the spend keyed by that input index; an empty script at the output index before #548; the client's signAction carries the signable reference as base64 (`to_base64`, the UTF-8 reading of its bytes until #548's review). `completeBoundAction`'s bindings, abort and signAction options are not ported here (stated); the record it signs is the one `authenticate.rs` re-derived (#1075). Witness `tests/registry_unlocking_548.rs`; vector `tests/vectors/registry_unlocking_548.json` (recorder `tests/support/registry_unlocking_548.mjs`) |

## Key Exports

```rust
// Definition types
pub use types::{
    DefinitionType,              // Basket, Protocol, Certificate
    DefinitionData,              // Enum wrapping all definition types (Go SDK compatible)
    BasketDefinitionData,        // Basket definition
    ProtocolDefinitionData,      // Protocol definition
    CertificateDefinitionData,   // Certificate type definition
    CertificateFieldDescriptor,  // Certificate field schema
    TokenData,                   // On-chain UTXO reference
    RegistryRecord,              // Definition + token combined
};

// No result type of this module since #843: the three doors return
// `Result<transaction::BroadcastResult>` (the section "The broadcast answer")

// Query types
pub use types::{
    BasketQuery,                 // Basket lookup filters
    ProtocolQuery,               // Protocol lookup filters
    CertificateQuery,            // Certificate lookup filters
};

// Client
pub use client::{
    RegistryClient,              // Main client for registry operations
    RegistryClientConfig,        // Client configuration
};

// Constants
pub const LS_BASKETMAP: &str = "ls_basketmap";   // Basket lookup service
pub const LS_PROTOMAP: &str = "ls_protomap";     // Protocol lookup service
pub const LS_CERTMAP: &str = "ls_certmap";       // Certificate lookup service
pub const TM_BASKETMAP: &str = "tm_basketmap";   // Basket broadcast topic
pub const TM_PROTOMAP: &str = "tm_protomap";     // Protocol broadcast topic
pub const TM_CERTMAP: &str = "tm_certmap";       // Certificate broadcast topic
pub const REGISTRANT_TOKEN_AMOUNT: u64 = 1;      // Token satoshi value
pub const REGISTRANT_KEY_ID: &str = "1";         // PushDrop key ID
```

## Core Types

### DefinitionType

Enumeration of registry definition types:

```rust
pub enum DefinitionType {
    Basket,      // Output categorization
    Protocol,    // Application protocol
    Certificate, // Identity certificate type
}

impl DefinitionType {
    pub fn as_str(&self) -> &'static str
    pub fn try_from_str(s: &str) -> Option<Self>  // "basket", "protocol", "certificate" case for case, as serde (#819)
    pub fn lookup_service(&self) -> &'static str    // ls_basketmap, etc.
    pub fn broadcast_topic(&self) -> &'static str   // tm_basketmap, etc.
    pub fn wallet_basket(&self) -> &'static str     // basketmap, etc.
    pub fn wallet_protocol(&self) -> (u8, &'static str)
    pub fn expected_field_count(&self) -> usize     // the script's: 7 for basket/protocol, 8 for cert (the signature last; 6/6/7 before #543)
}

// Also implements Display and FromStr traits
impl std::fmt::Display for DefinitionType { ... }
impl std::str::FromStr for DefinitionType { ... }  // Returns crate::Error on failure; another case is a failure (#819)
```

### DefinitionData (Go SDK Compatible)

Enum wrapping all definition types - used as parameter to `register_definition()`:

```rust
pub enum DefinitionData {
    Basket(BasketDefinitionData),
    Protocol(ProtocolDefinitionData),
    Certificate(CertificateDefinitionData),
}

impl DefinitionData {
    pub fn get_definition_type(&self) -> DefinitionType
    pub fn get_registry_operator(&self) -> &str
    pub fn set_registry_operator(&mut self, operator: String)
    pub fn identifier(&self) -> String
    pub fn name(&self) -> &str
    pub fn to_pushdrop_fields(&self, registry_operator: &str) -> Result<Vec<Vec<u8>>>
    pub fn as_basket(&self) -> Option<&BasketDefinitionData>
    pub fn as_protocol(&self) -> Option<&ProtocolDefinitionData>
    pub fn as_certificate(&self) -> Option<&CertificateDefinitionData>
}

// From implementations for easy conversion
impl From<BasketDefinitionData> for DefinitionData
impl From<ProtocolDefinitionData> for DefinitionData
impl From<CertificateDefinitionData> for DefinitionData
```

### BasketDefinitionData

Definition data for output baskets. **Fields are `String` not `Option<String>`** (empty string = not set):

```rust
pub struct BasketDefinitionData {
    #[serde(rename = "definitionType")]
    pub definition_type: DefinitionType,  // Always Basket
    #[serde(rename = "basketID")]
    pub basket_id: String,           // Unique identifier (e.g., "my_basket")
    pub name: String,                // Human-readable name
    #[serde(rename = "iconURL")]
    pub icon_url: String,            // Icon URL (empty string if not set)
    pub description: String,         // Description (empty string if not set)
    #[serde(rename = "documentationURL")]
    pub documentation_url: String,   // Documentation URL (empty string if not set)
    #[serde(rename = "registryOperator")]
    pub registry_operator: String,   // Operator pubkey (auto-set)
}

impl BasketDefinitionData {
    pub fn new(basket_id: impl Into<String>, name: impl Into<String>) -> Self
    pub fn with_icon_url(self, url: impl Into<String>) -> Self
    pub fn with_description(self, desc: impl Into<String>) -> Self
    pub fn with_documentation_url(self, url: impl Into<String>) -> Self
    pub fn identifier(&self) -> &str  // Returns basket_id
    pub fn get_definition_type(&self) -> DefinitionType
    pub fn get_registry_operator(&self) -> &str
    pub fn to_pushdrop_fields(&self, registry_operator: &str) -> Vec<Vec<u8>>
    pub fn from_pushdrop_fields(fields: &[Vec<u8>]) -> Result<Self>
}
```

### ProtocolDefinitionData

Definition data for wallet protocols:

```rust
pub struct ProtocolDefinitionData {
    #[serde(rename = "definitionType")]
    pub definition_type: DefinitionType,  // Always Protocol
    #[serde(rename = "protocolID")]
    pub protocol_id: WalletProtocol, // Security level + protocol name
    pub name: String,                // Human-readable name
    #[serde(rename = "iconURL")]
    pub icon_url: String,
    pub description: String,
    #[serde(rename = "documentationURL")]
    pub documentation_url: String,
    #[serde(rename = "registryOperator")]
    pub registry_operator: String,   // Operator pubkey (auto-set)
}

impl ProtocolDefinitionData {
    pub fn new(protocol_id: WalletProtocol, name: impl Into<String>) -> Self
    pub fn with_icon_url(self, url: impl Into<String>) -> Self
    pub fn with_description(self, desc: impl Into<String>) -> Self
    pub fn with_documentation_url(self, url: impl Into<String>) -> Self
    pub fn identifier(&self) -> String  // "[secLevel, \"protocolName\"]"
    pub fn get_definition_type(&self) -> DefinitionType
    pub fn get_registry_operator(&self) -> &str
    pub fn to_pushdrop_fields(&self, registry_operator: &str) -> Result<Vec<Vec<u8>>>
    pub fn from_pushdrop_fields(fields: &[Vec<u8>]) -> Result<Self>
}
```

### CertificateDefinitionData

Definition data for certificate types:

```rust
pub struct CertificateDefinitionData {
    #[serde(rename = "definitionType")]
    pub definition_type: DefinitionType,  // Always Certificate
    #[serde(rename = "type")]
    pub cert_type: String,           // Base64 of 32-byte type ID
    pub name: String,                // Human-readable name
    #[serde(rename = "iconURL")]
    pub icon_url: String,
    pub description: String,
    #[serde(rename = "documentationURL")]
    pub documentation_url: String,
    pub fields: SeededHashMap<String, CertificateFieldDescriptor>,
    #[serde(rename = "registryOperator")]
    pub registry_operator: String,   // Operator pubkey (auto-set)
}

impl CertificateDefinitionData {
    pub fn new(cert_type: impl Into<String>, name: impl Into<String>) -> Self
    pub fn with_icon_url(self, url: impl Into<String>) -> Self
    pub fn with_description(self, desc: impl Into<String>) -> Self
    pub fn with_documentation_url(self, url: impl Into<String>) -> Self
    pub fn with_field(self, name: impl Into<String>, descriptor: CertificateFieldDescriptor) -> Self
    pub fn identifier(&self) -> &str  // Returns cert_type
    pub fn get_definition_type(&self) -> DefinitionType
    pub fn get_registry_operator(&self) -> &str
    pub fn to_pushdrop_fields(&self, registry_operator: &str) -> Result<Vec<Vec<u8>>>
    pub fn from_pushdrop_fields(fields: &[Vec<u8>]) -> Result<Self>
}
```

### CertificateFieldDescriptor

Schema descriptor for certificate fields with `friendly_name`, `description`, `field_type` ("text", "imageURL", "other"), and `field_icon`. Builder methods: `text()`, `image_url()`, `new()`, `with_description()`, `with_icon()`.

### The broadcast answer (#843)

`register_definition`, `revoke_own_registry_entry` and `update_definition` return `Result<transaction::BroadcastResult>`: the overlay broadcaster's own answer, as the reference's three doors return `await broadcaster.broadcast(transaction)` (`RegistryClient.ts:308,343-352`, `:521-523,570-579`, `:589-592,669-677` at `ts-stack@edf6e03`) and go-sdk@2ca481c answers the transaction package's success and failure (`registry/interfaces.go:147-157`, `registry/methods.go:118-122,486`). `Ok(Ok(response))` is a broadcast the overlay took (`response.txid` the transaction's `Txid`), `Ok(Err(failure))` one it refused, a returned value carrying the broadcaster's own `code` and `description` (until #843 the code was `BROADCAST_ERROR` and the broadcaster's words were dropped), `Err` a call that did not reach its broadcast. The three share one private tail, `broadcast_definition`: the wallet's transaction read from its BEEF (bytes that are no transaction an `Err(RegistryError)`, as the reference's `Transaction.fromAtomicBEEF` throws; until #843 answered as a success naming the txid `signed`, a text no `Txid` holds), a `TopicBroadcaster` of the type's topic over this client's resolver (as the reference passes `resolver: this.resolver`, `:346-349`; a default resolver of the preset until #843), its answer returned. `RegisterDefinitionResult`, `RevokeDefinitionResult`, `UpdateDefinitionResult` and this module's `BroadcastSuccess` and `BroadcastFailure` are removed, not re-pointed: `result.is_success()` is `result.is_ok()`, `result.success` is `result.ok()`, `result.failure` is `result.err()`. Pinned by `tests/broadcast_answer_one_type_843.rs`, the unit module `broadcast_843` of `client_tests.rs` and `tests/arch_txid_text_holders_843.rs`.

### TokenData

On-chain UTXO reference with `txid` (a `Txid` since #843, text until then; its JSON the same 64 lower-case hex digits through `wallet::types::hex_txid`, either case read and any other text refused at the read, so the reference's refusal of a record whose txid is not 64 hex digits is the type's), `output_index`, `satoshis`, `locking_script`, and optional `beef` for SPV. `beef` is an `Option<Arc<[u8]>>` (a shared, immutable buffer): a listing's records hold handles to one buffer rather than a copy each, and the field serializes byte for byte as the former `Option<Vec<u8>>` did. Constructors: `new()`, `with_beef()` (its `beef` is `Arc<[u8]>`; a caller with a `Vec<u8>` passes `bytes.into()`). Method: `outpoint()` returns "txid.outputIndex".

### RegistryRecord

Combined definition and token:

```rust
pub struct RegistryRecord {
    #[serde(flatten)]
    pub definition: DefinitionData,
    #[serde(flatten)]
    pub token: TokenData,
}

impl RegistryRecord {
    pub fn new(definition: DefinitionData, token: TokenData) -> Self
    pub fn basket(definition: BasketDefinitionData, token: TokenData) -> Self
    pub fn protocol(definition: ProtocolDefinitionData, token: TokenData) -> Self
    pub fn certificate(definition: CertificateDefinitionData, token: TokenData) -> Self
    pub fn token(&self) -> &TokenData
    pub fn get_definition_type(&self) -> DefinitionType
    pub fn get_registry_operator(&self) -> &str
    pub fn identifier(&self) -> String
    pub fn txid(&self) -> Txid                 // `&str` until #843
    pub fn output_index(&self) -> u32
    pub fn outpoint(&self) -> String

    // Type-specific accessors
    pub fn as_basket(&self) -> Option<&BasketDefinitionData>
    pub fn as_protocol(&self) -> Option<&ProtocolDefinitionData>
    pub fn as_certificate(&self) -> Option<&CertificateDefinitionData>
}
```

## RegistryClient (Go SDK Compatible API)

Main client for registry operations. **Method signatures match the Go SDK exactly**:

```rust
pub struct RegistryClient<W: WalletInterface> {
    wallet: W,
    config: RegistryClientConfig,
    resolver: Arc<LookupResolver>,
}

impl<W: WalletInterface> RegistryClient<W> {
    // Construction
    pub fn new(wallet: W, config: RegistryClientConfig) -> Self

    // Single registration method (Go SDK: RegisterDefinition)
    pub async fn register_definition(&self, data: DefinitionData) -> Result<BroadcastResult>   // transaction::BroadcastResult (#843)

    // Resolution methods (typed returns)
    pub async fn resolve_basket(&self, query: BasketQuery) -> Result<Vec<BasketDefinitionData>>
    pub async fn resolve_protocol(&self, query: ProtocolQuery) -> Result<Vec<ProtocolDefinitionData>>
    pub async fn resolve_certificate(&self, query: CertificateQuery) -> Result<Vec<CertificateDefinitionData>>

    // Management methods (Go SDK compatible signatures)
    pub async fn list_own_registry_entries(&self, definition_type: DefinitionType) -> Result<Vec<RegistryRecord>>
    pub async fn revoke_own_registry_entry(&self, record: &RegistryRecord) -> Result<BroadcastResult>

    // Update method (TypeScript SDK compatible)
    pub async fn update_definition(&self, record: &RegistryRecord, updated_data: DefinitionData) -> Result<BroadcastResult>

    // Network configuration
    pub fn set_network(&mut self, network: NetworkPreset)
}
```

### RegistryClientConfig

```rust
#[non_exhaustive] // #843d8c
pub struct RegistryClientConfig {
    pub network_preset: NetworkPreset,    // Mainnet, Testnet, Local
    pub resolver: Option<Arc<LookupResolver>>,
    pub originator: Option<String>,       // None: no originator to the wallet ("registry-client" until #329)
    pub accept_delayed_broadcast: bool,
}

impl RegistryClientConfig {
    pub fn new() -> Self
    pub fn with_network(self, preset: NetworkPreset) -> Self
    pub fn with_resolver(self, resolver: Arc<LookupResolver>) -> Self
    pub fn with_originator(self, originator: impl Into<String>) -> Self
    pub fn with_delayed_broadcast(self, accept: bool) -> Self
}
```

## Usage Examples

### Register a Definition

```rust
use bsv_rs::registry::{RegistryClient, RegistryClientConfig, BasketDefinitionData};
use bsv_rs::wallet::ProtoWallet;

let wallet = ProtoWallet::new(Some(PrivateKey::random()));
let client = RegistryClient::new(wallet, RegistryClientConfig::default());

// Register basket (use .into() to convert to DefinitionData)
let data = BasketDefinitionData::new("my_basket", "My Basket")
    .with_description("Basket description");
let result = client.register_definition(data.into()).await?;

// Register protocol
let protocol = Protocol::new(SecurityLevel::App, "my_protocol");
let data = ProtocolDefinitionData::new(protocol, "My Protocol");
let result = client.register_definition(data.into()).await?;
```

### List, Revoke, and Update Entries

```rust
// List entries by type
let entries = client.list_own_registry_entries(DefinitionType::Basket).await?;

// Revoke an entry
if let Some(entry) = entries.first() {
    client.revoke_own_registry_entry(entry).await?;
}

// Update an entry
if let Some(entry) = entries.first() {
    let updated = BasketDefinitionData::new("my_basket", "New Name");
    client.update_definition(entry, updated.into()).await?;
}
```

## PushDrop Token Format

Registry entries use PushDrop tokens with individual fields (not JSON blobs), the reference's since #543: the data fields, then the operator's signature over their bytes concatenated (`createSignature`, the type's protocol, key ID `1`, counterparty `anyone`), locked lock-before with the wallet's key for the same protocol and key ID, counterparty `anyone`, `for_self` true (the key `KeyDeriver::new(None)` derives for the operator):

- **Basket (7 fields)**: basketID, name, iconURL, description, documentationURL, registryOperator, signature
- **Protocol (7 fields)**: protocolID (JSON: `[level,"name"]`, `JSON.stringify`'s, compact since #543), name, iconURL, description, documentationURL, registryOperator, signature
- **Certificate (8 fields)**: type, name, iconURL, description, documentationURL, fields (JSON), registryOperator, signature

`to_pushdrop_fields`/`from_pushdrop_fields` carry the data fields alone (6/6/7), as the reference's `#buildPushDropFields` does. A token written before #543 (6/6/7, unsigned, the identity key) is skipped by every reader. Residues (stated in the #543 changelog entry): the certificate `fields` JSON written in `HashMap` order, and no URL normalization at the writer.

## JSON Serialization

All types use **exact Go SDK field names** with specific capitalization: `basketID`, `iconURL`, `documentationURL`, `protocolID`, `definitionType`, `registryOperator` (not generic camelCase like `basketId`).

## Overlay Integration

- **Lookup Services**: `ls_basketmap`, `ls_protomap`, `ls_certmap`
- **Broadcast Topics**: `tm_basketmap`, `tm_protomap`, `tm_certmap`

## Error Types

| Error | Description |
|-------|-------------|
| `RegistryError(String)` | General registry operation error |
| `InvalidDefinitionData(String)` | Invalid or malformed definition data |

## Cross-SDK Compatibility

This module maintains **1:1 API compatibility** with the Go SDK `registry` package and TypeScript SDK `registry` module. Type and method names map directly between SDKs.

## Feature Flag

This module requires the `registry` feature:

```toml
[dependencies]
bsv-rs = { version = "0.3", features = ["registry"] }

# Or with all features
bsv-rs = { version = "0.3", features = ["full"] }
```

The `registry` feature automatically enables the `overlay` feature.

## Constants

`REGISTRANT_TOKEN_AMOUNT = 1` (satoshi value), `REGISTRANT_KEY_ID = "1"`, and wallet protocols: `BASKETMAP_PROTOCOL`, `PROTOMAP_PROTOCOL`, `CERTMAP_PROTOCOL` (all security level 1).

## Related Documentation

- `../overlay/CLAUDE.md` - Overlay module (lookup, broadcasting)
- `../wallet/CLAUDE.md` - Wallet module (WalletInterface)
- `../script/templates/CLAUDE.md` - PushDrop template
- `../CLAUDE.md` - Root SDK documentation

## Open enums (#843d9)

`DefinitionType`, `DefinitionData`: `#[non_exhaustive]` since #843d9 (#843's row 9), each defined inside `crate::util::non_exhaustive::non_exhaustive_enum!` under its public path, which writes into its doc the every-variant `compile_fail` match and its wildcard twin from the definition (`tests/arch_non_exhaustive_pins_819.rs` holds the pin, `tests/arch_non_exhaustive_843d.rs` that every `pub enum` is open or a row of `CLOSED_ENUMS`). A later variant is additive: a `match` outside the crate ends in a wildcard arm, and at a door that arm refuses, it never skips. Inside the crate the attribute binds nothing: every match under `src/` stays exhaustive, and no wildcard arm is added for it. Building a variant and serde are unchanged. `DefinitionType::try_from_str` is held against the definition by `every_definition_type_of_the_definition_reads_back_from_its_text_843d9`. `types.rs`'s unit tests live in `types_tests.rs` since #843d9 (the module is still `tests`), which made the room under the file's ratchet line.

## Parse budget (#1390)

`RegistryClientConfig` carries `beef_parse_budget: BeefParseBudget` (bsv-rs#1244), `unbounded` by default, with a `with_beef_parse_budget` setter; the client forwards it to the resolve read (`read_definitions`) and to the listed-record authentication (`authenticate::authenticate_record`, `ListedBeef::read`), the two reads of an outside answer. `authenticated_owned` is the one door `revoke_own_registry_entry` and `update_definition` both authenticate through. A read is unchanged unless a caller sets a budget; with one set, the listed-record read surfaces a parse-budget decline (`Error::BeefResourceLimit` or `Error::BeefElementResourceLimit`) as `list_own_registry_entries`' error, never an empty listing (#1606).
