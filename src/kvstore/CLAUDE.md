# BSV KVStore Module
> Blockchain-backed key-value storage for BSV applications

## Overview

This module provides persistent key-value storage backed by blockchain transactions. It offers two implementations:

- **LocalKVStore**: Private storage using wallet transactions and baskets. Values are encrypted by default using wallet-derived keys.
- **GlobalKVStore**: Public storage using the overlay network. Values are stored as PushDrop tokens discoverable via lookup services.

Both implementations maintain cross-SDK compatibility with the TypeScript and Go BSV SDKs.

## Files

| File | Purpose |
|------|---------|
| `mod.rs` | Module root with re-exports and documentation |
| `types.rs` | Core types (Config, Entry, Token, Query, KvProtocolFields, TTL encoding); `KVStoreConfig` `#[non_exhaustive]` since #843d8c (built by `new()`/`default()` and its six setters, as before) |
| `options.rs` | `KVStoreGetOptions`, `KVStoreSetOptions`, `KVStoreRemoveOptions`, moved from `types.rs` by #843d8c for its line ceiling and re-exported there; each `#[non_exhaustive]`, built by `new()`/`default()` and the setters it had |
| `local.rs` | LocalKVStore with single-attempt mutations; tests in local_tests.rs |
| `global.rs` | GlobalKVStore implementation with SyncHistorian history building; `set` refuses an empty value (`KvStoreInvalidValue`), and a key, value or tags its reader would refuse (`token_validation::writable`), before the wallet is asked; the broadcaster it builds for itself is handed the store's resolver (#815) |
| `global_query.rs` | The store's overlay read, moved whole from `global.rs` for its line ceiling: `query_overlay` (the `ls_kvstore` lookup, each output's subject read under the configured parse budget, its signature verified, interpreted and filtered) and `build_entry_history` (the `SyncHistorian` walk of an entry's ancestry, each ancestor read through the full token check `interpret_script` so its value is held to the read rule); each `pub(super)`, the one change the move makes; the walk over a lookup's outputs is the private `push_entries`, with `entry_context` and `entry_token` beside it (#1326) |
| `bound.rs`, `bound/action.rs`, `bound/checks.rs` | Shared owned create/sign boundary: request and signer binding, result validation, carried options and abort (#341/#342) |
| `global_actions.rs` | #343: exact authenticated namespace, merged token BEEF, reference writer; #340: one replacement script and fresh selection on each shared-rule retry; #816: the token locked through `PushDrop::lock_with_wallet`, the key asked and read before the signature (`GlobalKVStore.ts:298-304`) |
| `local_actions.rs` | #343: replace/remove every listed token; #340: one attempt per removal batch; #478: reference descriptions and unique-token result; #479: refuse an empty page under a positive total; #483: cap at two rounds (at most three listings and two spends for any wallet), with the shrinking guard beneath (one current token per key plus one written during the first round); #479 and #483 both stated reference divergences |
| `token_spends.rs` | #343: unique outpoint inputs and BEEF merge; source-specific wallet PushDrop signatures after binding; since #1165 the merge is `Beef::merge_beefs` over the sources read before the first that does not read, the answer of the loop of `merge_beef` it replaced |
| `action_options.rs` | Private broadcast configuration, set by additive store builders; the reference's per-store createAction options (#342) |
| `local_tests.rs` | Local store unit tests, separated from production code; writer-built wallet transactions |
| `interpreter.rs` | PushDrop token interpreter, KVStoreFields; #344 separates the five/six-field forms, validates tags in reference order (no count cap since #1076), and authenticates the reference writer's JSON protocol/key-ID form; since #544 `interpret`/`interpret_script` read through `token_validation.rs` alone, the raw-protocol form no value there (`tests/kvstore_interpreter_envelope_544.rs`); `verify_signature` reads only the key-bound form through `token_derivation.rs`, the protocol field naming the protocol asked (GHSA-4mcm-g5xq-jv3r) |
| `token_derivation.rs` | The one derivation a token's signature is judged under at every door (`verify_signature`; the store's reads and history walk through them): the protocol field canonical JSON `[level, name]`, the key as key ID, the lock the controller's key linked to `anyone`; with a protocol asked, the field must name it (trimmed, lowercase; a plain name is level 1); any other form, the earlier plain-name one among them, authenticates nowhere (GHSA-4mcm-g5xq-jv3r) |
| `token_validation.rs` | #544: `decode_and_verify`, the reference's `decodeAndVerifyKVStoreToken` (`ts-stack@edf6e03` `kvStoreTokenValidation.ts:85-119`): the canonical five- or six-field envelope and bounds, the protocol canonical JSON `[level, name]`, key, value, a 33-byte controller, the tags, the controller-linked locking key, the controller's signature; crate-internal, read by `interpret_script`; its unit tests (`token_validation_tests.rs`) replay the recorded words and, since #843, pin the canonical-JSON refusal and the other refusals ahead of the lock no test named, by variant and words; `token_edges_tests.rs` (its cells in `token_edges_cells.rs`) replays every refusal at its edge (555 cells: the 552 that the rule's data in `token_edges_rule.rs` demands, 25 checks, the fields each serves and seven kinds of edge, each cell named `check.field.edge` and built from its name, and three extras kept with their reasons; which cells the rule demands is a test, `the_vector_holds_every_cell_the_rule_demands`, failing by name for a demanded cell the vector lacks, the rule's limits in that file's header) against `tests/vectors/kvstore_token_edges.json`, the reference's recorded answers at the pin and its head (a level spelled `1.0`, `-0` or `1e0` refused as not canonical JSON, as the reference refuses it, since #843; 33 tags judged by the head's answer since #1076); `writable`, what `set` may write: the reader's key and value bounds and tag rule, and (since #1076 dropped the tag count cap) its field bound on the tags field and its payload bound over the fields `set` writes, the longest signature counted, in its words |
| `local_lookup.rs` | Local output checks and token authentication (#454); shared original-error extraction (#477); local parser catches (#489); the token decode lock-before alone, as the reference's (#499), its checks after the decode and its strict UTF-8 read the shared `overlay::canonical_pushdrop` ones (`ENVELOPE`, #1328; pinned by `local_lookup_1328_tests.rs`); a parse-budget decline at the listed BEEF's read kept as it came (`BeefResourceLimit` or the per-element `BeefElementResourceLimit`), beside the corruption wrapper every other lookup failure carries (#1390, `Error::decline_or`, keyed on `Error::is_decline` since #1606) |
| `local_parser_words.rs` | Uses reference words only when the reference also refuses the input; accepted-reference keys keep native parser words (#489); the point and envelope words come from `script::templates::pushdrop_position` since #537, its point check `PublicKey::from_reference_der` (#498) |
| `local_token.rs` | Signed local value envelopes, matching PushDrop.lock (#454); its `forSelf: false` request (#478); since #816 through `PushDrop::lock_with_wallet` (the same two requests, the key text judged before createSignature, as `PushDrop.ts:155-185` orders them; `tests/pushdrop_lock_key_order_816.rs`) |
| `local_outpoint.rs` | Exactly one validated completed output with the requested amount and new script; reference refusal words; amount option is this crate's addition (#478) |
| `token_merge_1165_tests.rs` | The token merge linear in the token count at 512 and 2,048 one-block tokens, by the merkle pairs hashed (`transaction::pairs_hashed`), a count and no clock (#1165; red on the loop of `merge_beef`) |
| `tag_rule_1076_tests.rs` | The tag rule's refusal words past 32 tags: a repeat, an empty, a 257-byte (`é` written 128 times and one `a`) and a non-string tag after 33 good ones (#1076) |
| `local_outpoint_tests.rs` | Recorded one-satoshi search: nonzero index, no match and two matches (#478) |
| `local_lookup_1328_tests.rs` | The local token decode's answer to each of `overlay::canonical_pushdrop::cases`' twelve tokens, in its words and class, recorded on the decode before it shared the checks after it (#1328); a `#[path]` test child of `local_lookup.rs` |
| `bound/checks_held_output_1180_tests.rs` | An input holding its spent output aside is valued by it at the bound action's input value (#1180) |
| `token_spends_held_output_1180_tests.rs` | A token spend over an input holding its spent output aside signs as the input linked to its source (#1180) |
| `local_list.rs` | Convenience listing, separated to keep functions below the size limit; it reads the store's own two-field token (the value then the signature, the key the output's one tag, the shape `create_locking_script` writes and the single-key read reads), taking the token's script from the listed output when the wallet sends one and otherwise from the one aggregated entire-transactions BEEF (`lookup::source_output`), as the single-key read reads it, so a wallet answering entire transactions is listed; and holds each listed value to the same validity rule the single-key read holds (`lookup::validated_value`: strict UTF-8 text of 1 byte to 1 MiB, one leading byte-order mark dropped, the reference's `validateKVStoreValue(toUTF8Strict(..))`), skipping an output whose value it refuses as it already skips one whose script, fields or key it cannot read. A parse-budget decline reading that aggregated BEEF is the listing's error, surfaced through the shared `Error::surface_decline` (`Error::is_decline`, #1606; an inline match of the same shape until then), as the single-key read answers it; the BEEF is read once, only when a listed output carries no script of its own, so a decline there would leave every script-less output out, and answering with them missing would read the decline as absent. The global store's listing reads a separate BEEF per output and skips one output on its own decline (`global_query.rs`, the per-output form of `Error::read_or_skip`) |

## Key Exports

```rust
// Types
pub use types::{
    KVStoreConfig, KVStoreEntry, KVStoreGetOptions, KVStoreLookupResult,
    KVStoreQuery, KVStoreRemoveOptions, KVStoreSetOptions, KVStoreToken,
};

// Stores
pub use local::LocalKVStore;
pub use global::GlobalKVStore;

// Interpreter
pub use interpreter::{KVStoreContext, KVStoreFields, KVStoreInterpreter};
```

## LocalKVStore

Private key-value store using wallet transactions and baskets.

### Features
- **Encrypted storage**: Values encrypted using wallet-derived keys (AES-256-GCM)
- **Wallet basket**: Entries stored in a namespaced basket (protocol_id)
- **Tag-based lookup**: Keys stored as tags for efficient retrieval
- **Atomic operations**: Per-key locking prevents concurrent conflicts
- **Validation**: Empty keys, values, and protocol_id are rejected
- **TTL support**: Optional time-to-live with client-side expiration
- **Batch operations**: `batch_get`, `batch_set`, `batch_remove` for multi-key operations

### Methods

```rust
impl<W: WalletInterface + std::fmt::Debug> LocalKVStore<W> {
    /// Create a new LocalKVStore (returns error if protocol_id is empty)
    pub fn new(wallet: W, config: KVStoreConfig) -> Result<Self>;

    /// Set acceptDelayedBroadcast (default: false)
    pub fn with_accept_delayed_broadcast(self, accept: bool) -> Self;

    /// Get a value by key (returns default_value if not found or TTL-expired)
    /// Matches Go SDK signature: Get(ctx, key, defaultValue string) (string, error)
    pub async fn get(&self, key: &str, default_value: &str) -> Result<String>;

    /// Get full entry with metadata (returns None if not found or TTL-expired)
    pub async fn get_entry(
        &self,
        key: &str,
        options: Option<KVStoreGetOptions>,
    ) -> Result<Option<KVStoreEntry>>;

    /// Set a key-value pair (creates or updates)
    pub async fn set(&self, key: &str, value: &str, options: Option<KVStoreSetOptions>) -> Result<String>;

    /// Remove a key-value pair
    pub async fn remove(&self, key: &str, options: Option<KVStoreRemoveOptions>) -> Result<Vec<Txid>>;   // the removals' ids, `Vec<String>` until #843

    /// List all keys
    pub async fn keys(&self) -> Result<Vec<String>>;

    /// List entries matching a query
    pub async fn list(&self, query: Option<KVStoreQuery>) -> Result<Vec<KVStoreEntry>>;

    /// Check if a key exists
    pub async fn has(&self, key: &str) -> Result<bool>;

    /// Get the entry count
    pub async fn count(&self) -> Result<usize>;

    /// Get multiple values by key (None for missing keys)
    pub async fn batch_get(&self, keys: &[&str]) -> Result<Vec<Option<String>>>;

    /// Set multiple key-value pairs sequentially
    pub async fn batch_set(&self, entries: &[(&str, &str)]) -> Result<()>;

    /// Remove multiple key-value pairs sequentially
    pub async fn batch_remove(&self, keys: &[&str]) -> Result<()>;

    /// Clear all entries
    pub async fn clear(&self) -> Result<()>;
}
```

### Encryption

LocalKVStore encrypts values using the wallet's key derivation:

```rust
// Key derivation for encryption
let protocol = Protocol::new(SecurityLevel::Counterparty, &config.protocol_id);
// keyID = the key being stored
// counterparty = Self_ (encrypt for self)
```

The encryption uses AES-256-GCM with keys derived via BRC-42.

## GlobalKVStore

Public key-value store using the overlay network.

### Features
- **Public discovery**: Entries discoverable via lookup services
- **PushDrop tokens**: Entries stored as on-chain tokens with field layout
- **Signature verification**: Entries signed by controller, verified on retrieval
- **Tag filtering**: Query by tags with "all" or "any" mode
- **Network presets**: Supports Mainnet and Testnet configurations
- **Cached identity key**: Controller pubkey cached via `Arc<Mutex<Option<String>>>`
- **History building**: Uses `SyncHistorian` to traverse transaction ancestry for entry history
- **Overlay broadcast**: Broadcasts tokens via `TopicBroadcaster`
- **Batch operations**: `batch_get`, `batch_set`, `batch_remove` for multi-key operations
- **Empty value refused**: `set` and `batch_set` answer `Error::KvStoreInvalidValue` for an empty value before the wallet is asked, as `LocalKVStore` and the reference do (an empty value's token is no entry; `tests/kvstore_empty_value.rs`)

### Methods

```rust
impl<W: WalletInterface> GlobalKVStore<W> {
    /// Create a new GlobalKVStore (uses default Mainnet network)
    pub fn new(wallet: W, config: KVStoreConfig) -> Self;

    /// Create with custom network preset
    pub fn with_network(wallet: W, config: KVStoreConfig, network: NetworkPreset) -> Self;

    /// Create with a caller-built resolver, which the store then owns; the store's
    /// lookups and its own broadcaster's host discovery ask it
    pub fn with_resolver(wallet: W, config: KVStoreConfig, network: NetworkPreset, resolver: LookupResolver) -> Self;

    /// Create over a resolver the caller keeps a handle to (#815): the caller reads
    /// `LookupResolver::txid_hint_contradictions` from the kept `Arc` after the store's
    /// lookups (`get`, `query`, the read of the current tokens of `set` and `remove`,
    /// and the `ls_ship` discovery of the store's own broadcaster); the number is the
    /// resolver's, every other query through the same `Arc` in it, and 0 is no finding
    /// that a host was honest; the store has no accessor to its resolver and no count
    /// of its own (`tests/kvstore_shared_resolver_815.rs`)
    pub fn with_shared_resolver(wallet: W, config: KVStoreConfig, network: NetworkPreset, resolver: Arc<LookupResolver>) -> Self;

    /// Set acceptDelayedBroadcast (default: false)
    pub fn with_accept_delayed_broadcast(self, accept: bool) -> Self;

    /// Set noSend, the reference's overlayBroadcast setting (default: false)
    pub fn with_no_send(self, no_send: bool) -> Self;

    /// Get a value by key
    pub async fn get(&self, key: &str, options: Option<KVStoreGetOptions>) -> Result<Option<KVStoreEntry>>;

    /// Set a key-value pair
    pub async fn set(&self, key: &str, value: &str, options: Option<KVStoreSetOptions>) -> Result<String>;

    /// Remove a key-value pair
    pub async fn remove(&self, key: &str, options: Option<KVStoreRemoveOptions>) -> Result<Txid>;   // the removal's id, `String` until #843

    /// Query entries
    pub async fn query(&self, query: KVStoreQuery) -> Result<Vec<KVStoreEntry>>;

    /// Get entries by controller
    pub async fn get_by_controller(&self, controller: &str) -> Result<Vec<KVStoreEntry>>;

    /// Get entries by tags
    pub async fn get_by_tags(&self, tags: &[String], mode: Option<&str>) -> Result<Vec<KVStoreEntry>>;

    /// Get multiple values by key (None for missing keys)
    pub async fn batch_get(&self, keys: &[&str]) -> Result<Vec<Option<KVStoreEntry>>>;

    /// Set multiple key-value pairs sequentially
    pub async fn batch_set(&self, entries: &[(&str, &str)]) -> Result<()>;

    /// Remove multiple key-value pairs sequentially
    pub async fn batch_remove(&self, keys: &[&str]) -> Result<()>;
}
```

## PushDrop Token Format

Global entries use PushDrop tokens with the following field layout:

| Index | Constant | Field | Description |
|-------|----------|-------|-------------|
| 0 | `PROTOCOL_ID` | Protocol ID | Reference: JSON wallet protocol (e.g., `[1,"kvstore"]`); older crate tokens: raw name |
| 1 | `KEY` | Key | The key string |
| 2 | `VALUE` | Value | The value (plaintext for global, encrypted for local) |
| 3 | `CONTROLLER` | Controller | 33-byte compressed public key |
| 4 | `TAGS` | Tags | JSON array of tag strings (optional, new format) |
| 5 | `SIGNATURE` | Signature | Controller's signature over fields 0-4 |

### Field Constants (KvProtocolFields)

```rust
pub struct KvProtocolFields;

impl KvProtocolFields {
    pub const PROTOCOL_ID: usize = 0;
    pub const KEY: usize = 1;
    pub const VALUE: usize = 2;
    pub const CONTROLLER: usize = 3;
    pub const TAGS: usize = 4;
    pub const SIGNATURE: usize = 5;
    pub const MIN_FIELDS_OLD: usize = 5;  // Old format without tags
    pub const MIN_FIELDS_NEW: usize = 6;  // New format with tags
}
```

### Old vs New Format

- **Old format**: 5 fields (no tags), signature at index 4
- **New format**: 6 fields (with tags), signature at index 5

Both formats are supported. With five fields, field 4 is only the signature;
with six, field 4 is a JSON array of tags and field 5 the signature (#344).
A present tag array has any number of strings, each 1 to 256 UTF-8 bytes and
unique (the 32-entry cap of the pin `ts-stack@edf6e03` dropped by #1076, as the
reference's head `57c5f13` drops it, `kvStoreTokenValidation.ts:57-72`). The
array is checked ahead of each element's type/length, and that ahead of its uniqueness
(judged by an ordered set, as the reference's `seen` judges it; `:63,68-69` at `57c5f13`).
`tests/kvstore_tag_count_1076.rs` pins 33 to 1024 tags read, `set` writing 60
(the created token carrying all sixty in order), 120,000 tags judged at once,
the per-tag refusals past the former count, and `set` refusing, before any
wallet call, tags past the reader's field bound or its payload bound (the
reader's words: with no count cap the tags field can reach either); the unit
`tag_refusals_past_32_keep_the_reference_words_1076` pins their words.
The refusal words are `KVStore tags must be a bounded array` (a value that is
no array), `KVStore tag has an invalid length`, and `KVStore tags must be unique`.
The store and interpreter skip refused tokens. No tags means an absent
field, distinct from a present, signed `[]`; both read successfully.
`tests/kvstore_untagged_token_344.rs` and the interpreter unit
`malformed_reference_token_tags_use_the_reference_words_and_order` replay
`kvstore_tags_344.json`, recorded by the extended #326 reference writer (its
`33_tags_before_bad_element`, recorded under the pin's cap, now refused at its
leading `null` in `KVStore tag has an invalid length`, the head's reading).

Since #454 the local store writes the reference's two-field layout: value
and its signature, in a canonical PushDrop under `Protocol(Counterparty, name)`
with key ID equal to the key and counterparty self. Wallet metadata carries
`[key]` for lookup. The convenience `list` reads these local tokens, the key
the output's one tag, each value held to the single-key read's rule (#1601).
Payload tags belong to the public five/six-field token, not wallet metadata.

## Configuration

```rust
pub struct KVStoreConfig {
    /// Protocol ID for key derivation (default: "kvstore")
    pub protocol_id: String,
    /// Service name for overlay lookup (default: "ls_kvstore")
    pub service_name: String,
    /// Token amount in satoshis (default: 1)
    pub token_amount: u64,
    /// Topics for broadcasting (default: ["tm_kvstore"])
    pub topics: Vec<String>,
    /// Originator for wallet operations; `None` passes no originator to the
    /// wallet (`"kvstore"` until #329), as the reference's `originator?`
    pub originator: Option<String>,
    /// Whether to encrypt values (LocalKVStore only, default: true)
    pub encrypt: bool,
    /// Parse budget forwarded to a store output's BEEF read; unbounded by default (#1390)
    pub beef_parse_budget: BeefParseBudget,
}

impl KVStoreConfig {
    pub fn new() -> Self;
    pub fn with_protocol_id(self, id: impl Into<String>) -> Self;
    pub fn with_service_name(self, name: impl Into<String>) -> Self;
    pub fn with_token_amount(self, amount: u64) -> Self;
    pub fn with_beef_parse_budget(self, value: BeefParseBudget) -> Self; // #1390
    pub fn with_topics(self, topics: Vec<String>) -> Self;
    pub fn with_originator(self, originator: impl Into<String>) -> Self;
    pub fn with_encrypt(self, encrypt: bool) -> Self;
}
```

Broadcast settings are private store configuration, exposed through
`LocalKVStore::with_accept_delayed_broadcast`,
`GlobalKVStore::with_accept_delayed_broadcast` and `GlobalKVStore::with_no_send`.
Each takes a `bool` and returns `Self`; both options default to `false`.
`KVStoreConfig` keeps its existing public shape, including exhaustive literals.
Migration: none; additive.

## Query Parameters

```rust
pub struct KVStoreQuery {
    pub key: Option<String>,           // Exact key match
    pub controller: Option<String>,    // Controller pubkey (hex)
    pub protocol_id: Option<String>,   // Protocol ID filter
    pub tags: Option<Vec<String>>,     // Tag filter
    pub tag_query_mode: Option<String>, // "all" (default) or "any"
    pub limit: Option<u32>,            // Max results
    pub skip: Option<u32>,             // Pagination offset
    pub sort_order: Option<String>,    // "asc" or "desc"
}

impl KVStoreQuery {
    pub fn new() -> Self;
    pub fn with_key(self, key: impl Into<String>) -> Self;
    pub fn with_controller(self, controller: impl Into<String>) -> Self;
    pub fn with_protocol_id(self, protocol_id: impl Into<String>) -> Self;
    pub fn with_tags(self, tags: Vec<String>) -> Self;
    pub fn with_tag_query_mode(self, mode: impl Into<String>) -> Self;
    pub fn with_limit(self, limit: u32) -> Self;
    pub fn with_skip(self, skip: u32) -> Self;
    pub fn with_sort_order(self, order: impl Into<String>) -> Self;
    // `to_json` is crate-private since #843dforeign: `serde_json::to_value(&query)`
}
```

## TTL (Time-to-Live) Support

LocalKVStore supports optional TTL on entries via `KVStoreSetOptions::with_ttl()`. TTL is enforced client-side; on-chain data remains immutable.

### How It Works

1. When `ttl` is set, the value is wrapped in a JSON envelope: `{"v":"<value>","e":<unix_ts>}`
2. On `get()` / `get_entry()`, the envelope is decoded and the expiration timestamp is checked
3. Expired entries return the default value (for `get()`) or `None` (for `get_entry()`)

### Internal Functions

```rust
// Encode a value with expiration timestamp
pub(crate) fn encode_value_with_ttl(value: &str, ttl: Duration) -> String;

// Decode a potentially TTL-wrapped value, returns (value, is_expired)
pub(crate) fn decode_value_with_ttl(stored: &str) -> (String, bool);
```

### Usage

```rust
use std::time::Duration;
use bsv_rs::kvstore::{LocalKVStore, KVStoreConfig, KVStoreSetOptions};

let opts = KVStoreSetOptions::new()
    .with_ttl(Duration::from_secs(3600)); // Expires in 1 hour
store.set("session", "token_abc", Some(opts)).await?;

// After 1 hour, get() returns default_value
let val = store.get("session", "expired").await?;
```

## Operation Options

```rust
pub struct KVStoreSetOptions {
    pub protocol_id: Option<String>,     // Override protocol ID
    pub description: Option<String>,     // Operation description
    pub token_amount: Option<u64>,       // Token amount override
    pub tags: Option<Vec<String>>,       // Tags to attach
    pub ttl: Option<std::time::Duration>, // Time-to-live (client-side expiration)
}

pub struct KVStoreGetOptions {
    pub history: bool,                   // Include full history chain
    pub include_token: bool,             // Include token data in result
    pub service_name: Option<String>,    // Override service name
}

pub struct KVStoreRemoveOptions {
    pub protocol_id: Option<String>,     // Override protocol ID
    pub description: Option<String>,     // Operation description
}
```

## Interpreter

The `KVStoreInterpreter` extracts entries from PushDrop scripts. Signature verification
uses a cached `ProtoWallet::anyone()` via `OnceLock` for efficient repeated verification.

```rust
impl KVStoreInterpreter {
    /// Interpret a transaction output
    pub fn interpret(
        tx: &Transaction,
        output_index: u32,
        ctx: Option<&KVStoreContext>,  // key, protocol and controller matched (#843); None reads any token
    ) -> Option<KVStoreEntry>;

    /// Interpret a locking script directly
    pub fn interpret_script(
        script: &LockingScript,
        ctx: Option<&KVStoreContext>,
    ) -> Option<KVStoreEntry>;

    /// Verify signature of a KVStore token
    /// Uses ProtoWallet::anyone() with SecurityLevel::App protocol
    /// Returns true if signature is valid, false if invalid/missing
    pub fn verify_signature(fields: &KVStoreFields, protocol_id: &str) -> bool;

    // `verify_signature_legacy(&PushDrop, &PublicKey)`, deprecated, is removed in 0.9.0 (#843):
    // `extract_fields(&script)` then `verify_signature(&fields, protocol_id)`

    /// Extract just the value
    pub fn extract_value(script: &LockingScript) -> Option<String>;

    /// Check if script is a KVStore token
    pub fn is_kvstore_token(script: &LockingScript) -> bool;

    /// Extract all raw fields
    pub fn extract_fields(script: &LockingScript) -> Option<KVStoreFields>;
}
```

### KVStoreFields

Raw field data extracted from a KVStore token:

```rust
pub struct KVStoreFields {
    pub protocol_id: Vec<u8>,
    pub key: Vec<u8>,
    pub value: Vec<u8>,
    pub controller: Vec<u8>,
    pub tags: Option<Vec<u8>>,
    pub signature: Option<Vec<u8>>,
    pub locking_public_key: PublicKey,
}

impl KVStoreFields {
    pub fn protocol_id_string(&self) -> Option<String>;
    pub fn key_string(&self) -> Option<String>;
    pub fn value_string(&self) -> Option<String>;
    pub fn value_bytes(&self) -> &[u8];
    pub fn controller_hex(&self) -> String;
    pub fn tags_vec(&self) -> Vec<String>;
    pub fn has_tags(&self) -> bool;
}
```

## Usage Examples

### LocalKVStore Basic Usage

```rust
use bsv_rs::kvstore::{LocalKVStore, KVStoreConfig};
use bsv_rs::wallet::ProtoWallet;
use bsv_rs::primitives::PrivateKey;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Create wallet and store
    let wallet = ProtoWallet::new(Some(PrivateKey::random()));
    let config = KVStoreConfig::default();
    let store = LocalKVStore::new(wallet, config)?;  // Note: returns Result

    // Set a value
    let outpoint = store.set("user:name", "Alice", None).await?;
    println!("Stored at: {}", outpoint);

    // Get a value with default
    let name = store.get("user:name", "Unknown").await?;
    println!("Name: {}", name);

    // Get full entry with metadata
    if let Some(entry) = store.get_entry("user:name", None).await? {
        println!("Entry: {} = {}", entry.key, entry.value);
    }

    // List all keys
    let keys = store.keys().await?;
    println!("Keys: {:?}", keys);

    // Remove a value
    store.remove("user:name", None).await?;

    Ok(())
}
```

### Batch Operations

```rust
use bsv_rs::kvstore::{LocalKVStore, KVStoreConfig};

// Batch set multiple values
let entries = vec![("key1", "value1"), ("key2", "value2"), ("key3", "value3")];
store.batch_set(&entries).await?;

// Batch get (returns Vec<Option<String>>)
let values = store.batch_get(&["key1", "key2", "missing"]).await?;
// values[0] = Some("value1"), values[2] = None

// Batch remove
store.batch_remove(&["key1", "key2"]).await?;
```

### TTL (Time-to-Live)

```rust
use std::time::Duration;
use bsv_rs::kvstore::KVStoreSetOptions;

// Set with 5-minute TTL
let opts = KVStoreSetOptions::new()
    .with_ttl(Duration::from_secs(300));
store.set("session:token", "abc123", Some(opts)).await?;

// Value is available immediately
let val = store.get("session:token", "").await?;
assert_eq!(val, "abc123");

// After 5 minutes, get() returns the default value
// let val = store.get("session:token", "expired").await?;
// assert_eq!(val, "expired");
```

### GlobalKVStore with Tags

```rust
use bsv_rs::kvstore::{GlobalKVStore, KVStoreConfig, KVStoreSetOptions, KVStoreQuery};
use bsv_rs::wallet::ProtoWallet;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let wallet = ProtoWallet::new(None);
    let config = KVStoreConfig::default();
    let store = GlobalKVStore::new(wallet, config);

    // Set with tags
    let opts = KVStoreSetOptions::new()
        .with_tags(vec!["important".to_string(), "user-data".to_string()]);
    store.set("profile:123", r#"{"name": "Bob"}"#, Some(opts)).await?;

    // Query by tags
    let query = KVStoreQuery::new()
        .with_tags(vec!["important".to_string()])
        .with_tag_query_mode("any")
        .with_limit(10);
    let entries = store.query(query).await?;

    for entry in entries {
        println!("{}: {} (tags: {:?})", entry.key, entry.value, entry.tags);
    }

    Ok(())
}
```

### Custom Configuration

```rust
use bsv_rs::kvstore::KVStoreConfig;

let config = KVStoreConfig::new()
    .with_protocol_id("my-app-storage")
    .with_service_name("ls_myapp")
    .with_topics(vec!["tm_myapp".to_string()])
    .with_token_amount(100)
    .with_originator("myapp.example.com")
    .with_encrypt(false);  // Disable encryption for local store
```

## Error Handling

The module uses specific error types:

```rust
use bsv_rs::Error;

// LocalKVStore creation can fail
match LocalKVStore::new(wallet, config) {
    Ok(store) => { /* use store */ }
    Err(Error::KvStoreEmptyContext) => println!("Protocol ID cannot be empty"),
    Err(e) => println!("Failed to create store: {}", e),
}

// Operations validate keys and values
match store.set("", "value", None).await {
    Err(Error::KvStoreInvalidKey) => println!("Key cannot be empty"),
    _ => {}
}

match store.set("key", "", None).await {
    Err(Error::KvStoreInvalidValue) => println!("Value cannot be empty"),
    _ => {}
}

// General error handling
match store.get("key", "default").await {
    Ok(value) => println!("Value: {}", value),
    Err(Error::KvStoreError(msg)) => println!("Store error: {}", msg),
    Err(Error::KvStoreKeyNotFound(key)) => println!("Key not found: {}", key),
    Err(Error::KvStoreCorruptedState(msg)) => println!("Corrupted: {}", msg),
    Err(e) => println!("Other error: {}", e),
}
```

## Internal Design

### Bound actions (#326, #341, #342)

Both stores call `bound::complete_with_signers` through `token_spends::complete_token_action` for set and removal. It owns the
request before createAction, validates the signable reference and atomic BEEF,
binds version, lock time, requested input outpoints/sequences/scripts, requested
outputs and values, then maps token signers onto those input indexes. Wallet
funding inputs receive no token signer. The signed transaction must preserve
the template and authorized scripts and agree with any returned txid. The
validated signed result supplies the stores' result; failures after accepting
a reference abort best-effort. Rust ownership replaces the reference's dynamic
property snapshots and shared-JavaScript-intrinsics checks.

`action_options` keeps broadcast settings private on each store and sends the
reference's false defaults for `acceptDelayedBroadcast` (set through
`with_accept_delayed_broadcast`) and global `noSend` (the reference's
`overlayBroadcast`, set through `with_no_send`), with
`randomizeOutputs: false` except on local removal. The boundary forces
`signAndProcess: false` and `returnTXIDOnly: false`; `bound_sign_options` carries
the same create options into signAction, including `sendWith` if present.
The reference text is re-encoded as canonical base64 (#326).

Since #343 the stores sign each token's source script and satoshis through its
wallet protocol, binding signers by outpoint even when the wallet reorders
inputs. Global set and remove collect every authenticated token for the exact
key/controller/JSON protocol namespace and merge their BEEFs. The global
writer uses that protocol and key for its locking key and field signature.
Raw-protocol tokens remain readable but are outside that mutation namespace.
Local set/remove authenticate every listed output against its exact BEEF and wallet key;
the same-value shortcut requires one output. Since #454 mutation listings request
10,000 outputs, set rejects incomplete totals and remove follows the reported total.
Reads reject multiple outputs, including a second output hidden beyond the returned page. The untagged-token reader is
fixed by #344. Pinned by `tests/kvstore_tokens_343.rs` (eleven tests),
`tests/kvstore_signaction_326.rs`,
`tests/kvstore_bound_action_341_342.rs`, `tests/kvstore_options_342.rs` and the
unused-signer unit test; the reference's calls and refusals are recorded by
`tests/support/signaction_reference_326.mjs --bound-actions` under Node 22.

### Wallet double-spend retry (#340)

`overlay::wallet_retry::with_wallet_double_spend_retry` is the single internal
rule used by revocation and the global store: five attempts at most for
structured wallet double-spend evidence, each retry after acknowledgment of
the competing transactions. Global set and remove repeat lookup and input
selection inside the key lock, aborting the failed reference before obtaining
another. `GlobalKVStore::with_broadcaster` supplies an injectable broadcaster
for synchronization and completed broadcasts; its default uses the configured
topics and network and, since #815, the store's own resolver for its `ls_ship`
host discovery, as the reference hands its one resolver to its broadcaster
(`ts-stack@85a1a4a6d` `kvstore/GlobalKVStore.ts:137-147`; a resolver built for
the network preset until then).

The local store does not retry, as the reference's does not. Local set makes
one bound action; local removal makes one bound action per batch and stops on
failure. Neither has a broadcaster. Both retain the per-key lock and the bound
action's abort on failure.

The helper's TypeScript home is `overlay-tools/withDoubleSpendRetry.ts`, not
`wallet/completeBoundAction.ts`. At `edf6e03`, global set/remove wrap their
lookup and bound action; local set/remove call the boundary without retry.
Go's `kvstore/local_kv_store.go` at `2ca481c` also does not retry a double spend.
`tests/kvstore_double_spend_retry_340.rs` has eleven cases using the #326
recording wallet: four local single-attempt cases fail on the retrying
`dd0a4a59` tree, and the global retry and non-retry controls remain pinned.
The #340 Node 22 recording retains its eight cases and adds three #470 count/key
witnesses. Local bound-action failures now return `KvStoreLocalError` with the
reference wrapper: set uses the authenticated count, remove the reported total.
The wrapper tests and abort checks are in `kvstore_local_error_470.rs`. Migration:
no published public item moved; the removed local `with_broadcaster` was
unreleased, the global builder remains additive, and config literals are
unchanged.

### Per-Key Locking

Both `LocalKVStore` and `GlobalKVStore` implement per-key atomic locking using `tokio::sync::oneshot` channels
to prevent concurrent modifications to the same key. Operations acquire a lock before mutating and release
it after completion.

### Local lookup and wallet signing (#454, #470)

`LocalKVStore.ts:173-370,455,574-590` at edf6e03 is the local lookup rule:
10,000 outputs for mutations, read ambiguity by both length and total, every
listed output authenticated against the exact BEEF transaction and index,
metadata, canonical two-field envelope, the wallet's `[2, context]` key and
signature over the value. Duplicate outpoints fail. An optional listed script
may be absent; the authenticated script comes from BEEF. Lookup failures are
wrapped for get/set, direct for remove. Bound-action failures carry the count/key
wrapper in `LocalKVStore.ts:427-431,547-551`, distinct from lookup failures.

All wallet PushDrop unlockers call `wallet::pushdrop::sign`, which sends
`data: SHA256(preimage)` (`PushDrop.ts:234-258`); the wallet hashes once more.
`kvstore_two_token_454.rs` compares four recorded local/global actions: input
text, merged BEEF, every unlocking script and each signature request.
`kvstore_local_454.rs` pins pagination and authentication. Go at `2ca481c`,
`kvstore/local_kv_store.go:66-171,228,436,518`, keeps last-output decoding,
10/100 limits and different error wrappers; TypeScript decides this behavior.
Migration: additive `Error::KvStoreLocalError`; callers matching bare wallet
errors must handle the wrapped text. Public store/config paths are unchanged.

Since #477, all four catches use `original_error_message`: `WalletFault`'s
message, BEEF/transaction payloads and the three existing wallet/kvstore string
payloads are kept without their outer categories; every other variant uses its
Display text. Payload text is never stripped by matching a prefix. The nine
tests in `kvstore_local_original_error_477.rs` compare whole wrapped strings,
including four fault families and real malformed BEEF/action replies. The
#326 `--kvstore-local-454` recorder adds 60 injected and six malformed cases;
the original four action records are unchanged. The parsers' pre-existing word
differences are stated in the #477 changelog parity note.

Since #489, the local hex/public-key and PushDrop parser catches select the
reference's `Invalid hex string`, `Unknown point format`, `Invalid point`,
hybrid-key parity and token-decode messages by variant, input shape and
reference point acceptance, without matching error text or changing acceptance
or the primitives' own diagnostics. The reference is
`LocalKVStore.ts:239-246,278-282,340-345`, `PublicKey.ts:49-51`,
`Point.ts:303-325,345-347,365-384`, `hex.ts:6-15,28-30`,
`PushDrop.ts:73-77,96-115` and `PushDropValidation.ts:54-74` at edf6e03.
The key parse is `:246`, not `:248`. `kvstore_local_parser_words_489.rs`
compares the full wrapper for 52 recorded get/set cases in 13 tests. The
original five tests were RED on `bcea54a1`; six new accepted-key/token tests
are RED on `9bcbe433`, while the two lock-after pins are green there. All
13 pass after the fold; the extended #326 mode writes the vectors twice
byte-identically under Node 22, preserving the original 36 cases.
The stated #489 parity differences are also in the root and changelog:
since #498 a wallet key in an odd-length, on-curve hybrid or reduced-x form is
accepted by `PublicKey::from_hex` as by the reference, so the lookup reaches
the reference's `KVStore token locking key does not belong to the wallet`
(four `*_489_498` pins, marked for return); a token whose key push is one of
those keeps the native parser's words (the byte path is strict). Lock-after
tokens reached later field-count/envelope checks here until #499; since #499 the
local decode is lock-before alone (`local_parser_words.rs::decode_pushdrop`)
and refuses them in the reference's first-chunk words (six recorded shapes,
kind `token_lock_after`). The general `PushDrop::decode` is unchanged; since
#537 the interpreter's readers decode lock-before alone too, and the words
helpers live in `script::templates::pushdrop_position`.
An error injected by the wallet still uses #477's original extraction rule.
The BEEF/transaction diagnostic differences in its parity note remain.

### Local request words and token index (#478)

At `ts-stack@edf6e03`, `LocalKVStore.ts:487-492` uses the `PushDrop.ts:151-163`
default `forSelf: false`. Removal says `Remove {key} in {context}` (`:416`)
and the output says `Key-value token` (`:527`). After the bound action, set
searches the completed outputs for exactly one with 1 satoshi and the new
locking script, returning its actual index (`:538-546`). Zero or multiple
matches fail with `Final transaction does not contain one unique KVStore token`
inside the existing authenticated-count/key wrapper (`:547-551`). Basket
metadata does not participate in this transaction search. The reference's
`set(key, value)` takes no options and always writes one satoshi (`:448,526`).
This crate's amount option is an addition: the search uses
`options.token_amount.unwrap_or(config.token_amount)`, the same amount written,
so a completed set with another amount returns its outpoint. The bound action
passes its already validated transaction into the search.
`tests/kvstore_local_divergences_478.rs` pins all four behaviors using a
one-satoshi request at zero, a duplicate at a later index and a missing token
refused before signing. `local_outpoint_tests.rs` directly replays the recorded
nonzero/zero/two one-satoshi search cases, independently of the ordered boundary.
The #326 recorder's `--kvstore-local-454 --local-source <archived LocalKVStore.ts>`
mode adds the previously unrecorded requests/descriptions and isolates the
reference's verbatim search/wrapper on SDK-written transactions. No earlier
recorded request or script changes. No public shape changes; at one satoshi
these four items match the reference. Callers update text matches and use the
returned index, handling the existing wrapped search refusal.

### Empty removal page (#479)

By the keeper's word (00:1xZ), removal ends on the first empty page under a
positive total, where `ts-stack@edf6e03` `LocalKVStore.ts:574-590` loops. It uses
the local store's `Error::KvStoreLocalError` with its own words:
`Wallet returned an inconsistent KVStore output list: totalOutputs is 7, but
page at offset 0 is empty for key alpha`. The total and key vary; the offset is
the requested page's zero (omitted on every request), not a consumed count.
Earlier spends remain spent, but the operation returns an error, not partial
success. The Node 22 witness is `{ totalOutputs: 7, outputs: [] }`.
Local set (`:173-203,329-339,455`) reads once and cannot loop this way; global
lookup (`GlobalKVStore.ts:583-604`) reads no total and makes one query. Both stay
unchanged, as do consistent-wallet requests and #454 vectors. The four tests in
`tests/kvstore_local_empty_page_479.rs` pin first-empty and post-spend refusals
(one-second timeouts on the base), two-page removal and zero-total success.
Migration: handle the new refusal in the existing variant; no API additions.

### The wallet's 64-bit total (#843)

`ListOutputsResult::total_outputs` is a `u64` since #843. The private
`LookupValueResult::total_outputs` follows it (the wallet's total is assigned
to it unconverted), page lengths are compared with it through
`local_lookup::count_of` (a checked widening), `remove`'s round totals are
`u64`, and `count` converts with `usize::try_from`: a total the target's
`usize` cannot hold (wasm32 past 2^32 - 1) is `Error::KvStoreLocalError`
(`Wallet totalOutputs N exceeds the platform`), never a truncation. No `as`
cast of the total is left. `tests/kvstore_local_total64_843.rs`.

### Removal round policy (#483)

| Policy | Reason and reference | Refusal |
| --- | --- | --- |
| `MAX_LOCAL_REMOVE_ROUNDS`: cap at two completed page spends; beneath it, the second listing's total must fall below the first | At most three listings and two spends for any wallet. One current token per key; a second round covers one written during the first. `set` spends previous tokens and writes one (`ts-stack@edf6e03` `LocalKVStore.ts:373-382,455,496,515-528`). One token per page under a larger total is inconsistent and must not expose a key to 10,000 spends. The reference has no bound (`:574-590`). Change this policy by a measurement, never silently. | `Error::KvStoreLocalError`: the cap says `Wallet returned an inconsistent KVStore output list: after 2 removal rounds, first totalOutputs was 7, previous totalOutputs was 6 and current totalOutputs is 5 for key alpha`; the shrinking guard says `Wallet returned an inconsistent KVStore output list: after 1 removal round, previous totalOutputs was 7 and current totalOutputs is 7 for key alpha`. The actual completed count, totals and key are included. |

Both guards follow #479's unchanged empty-page refusal and precede the next
authentication or spend. The cap comes first; even a nonempty third page equal
to its total cannot start another spend. An empty page with total zero still
completes. Earlier rounds remain spent, never reported as whole success.
One- and two-round removals keep their wallet bytes.
`tests/kvstore_local_rounds_483.rs` has eight tests. On archived `33fd45b5`,
7, 6, 5, ... incorrectly completes with seven spends; 7, 7 and 7, 8 defer their
refusal until the third listing. The 7, 6, 6 plateau now asserts the cap's
words. All eight pass with both guards; one-round, two-round and third-listing
zero-total controls pass on both trees. The #454 vectors and all four #479
tests remain unchanged. This is the keeper's policy (02:1xZ on #483), not a
limit present in the reference.

### Signature Verification

`GlobalKVStore` verifies token signatures on retrieval. The verification:
1. Concatenates fields 0-4 (protocol_id + key + value + controller + optional tags)
2. Reads the protocol field as canonical JSON `[level, name]` and uses that
   wallet protocol and the token's key as key ID, checking the derived
   locking key first (#344), through `token_derivation.rs`, the one
   derivation every judging door uses; `verify_signature`'s protocol argument
   must be the protocol the field names (trimmed, lowercase; a plain name is
   level 1). The older raw protocol form written by this crate (key ID
   `"kvstore-token"`, the controller's own lock) authenticates nowhere since
   GHSA-4mcm-g5xq-jv3r: its signature does not bind the key.
   The asked protocol is compared trimmed and lowercase at
   `verify_signature`; `interpret_script`'s context compares the field's
   text exactly. The store asks both, so a token whose protocol field is a
   case or space variant of the configured name is refused there (it fails
   safe; no cell exposes the difference: the strength read's S4, a note).
   The store's own `verify_signature` gate before `interpret` refuses no
   token the interpreter's authentication accepts (removing it is an
   equivalent mutation; `tests/kvstore_key_bound_signature.rs` pins the
   store's answer instead).
3. Verifies via `ProtoWallet::anyone()` with `Counterparty::Other(controller_pubkey)`.
   All present fields preceding the signature are signed, including `[]`.
   PushDrop writes an empty field as `OP_0`, read back as one zero byte, so a
   token written for an empty value never verifies and is no entry (since
   `0.9.0-beta.4`, as the reference reads none; `tests/kvstore_empty_value.rs`).

Since #544 `interpret_script` reads a token through `token_validation.rs`,
the reference's `decodeAndVerifyKVStoreToken` whole (the canonical envelope,
the bounds, the canonical JSON protocol, the controller-linked key, the
signature), a refused token no value, as `kvStoreInterpreter.ts:48` answers;
the raw-protocol form is no value there, and so in the global store's reads.
A string context names an App protocol, matching the reference's `[1, name]`;
the default `kvstore` configuration reads the reference's `[1,"kvstore"]`.
Since #843's structs change `KVStoreContext` is the reference's `KVContext`
(`kvStoreInterpreter.ts:6-10`): `#[non_exhaustive]`, built by
`KVStoreContext::new(key, protocol_id, controller)`, the controller the hex
of the token's controller key. `interpret` and `interpret_script` answer a
value only for a token whose key, protocol and controller are the context's,
the controller compared without regard to case (`:39-46`), and the store's
history walk hands the entry's own `{ key, protocol, controller }`, as the
reference hands its historian (`GlobalKVStore.ts:648-656`); `cache_key()`
holds all three (`protocol:key:controller`, the controller in lower case).
A `None` context still reads any key, where the reference answers nothing:
this crate's own door, the one residue of the #544 row. Pinned by
`tests/kvstore_context_controller_843.rs` (the recorded `kvstore` group of
`vectors/token_envelope_544.json`, whose context names the controller) and
the unit tests `the_history_walk_keeps_to_the_entry_controller_843` and
`the_history_walk_keeps_to_the_key_of_the_entry`. The store's query reads its
subject unlinked (`from_beef_subject`, #749's fold2), so at that door the walk
reaches the subject alone today (run by
`the_kvstore_query_door_links_nothing_behaviourally`, `tests/beef_link_doors.rs`).

### History Building

`GlobalKVStore` uses the overlay module's `SyncHistorian` to traverse transaction input ancestry
and extract all previous values for a key/protocol combination, returned in chronological order (oldest first).

### TTL Encoding

TTL values are stored as JSON envelopes wrapping the original value: `{"v":"<value>","e":<expiry_unix_ts>}`.
On read, `decode_value_with_ttl()` transparently checks expiration. Plain (non-TTL) values pass through unchanged.
Expiration is client-side only; on-chain data remains immutable.

## Feature Flag

Enable the kvstore feature in `Cargo.toml`:

```toml
[dependencies]
bsv-rs = { version = "0.3", features = ["kvstore"] }
```

The kvstore feature requires the `overlay` feature (which enables `wallet` and `tokio`).

## Cross-SDK Compatibility

This module maintains API compatibility with:
- [TypeScript SDK](https://github.com/bitcoin-sv/ts-sdk) - `LocalKVStore`, `GlobalKVStore`, query types
- [Go SDK](https://github.com/bitcoin-sv/go-sdk) - `LocalKVStore`, `KVStoreInterface`

### Type Mapping

| TypeScript | Rust |
|------------|------|
| `KVStoreConfig` | `KVStoreConfig` |
| `KVStoreEntry` | `KVStoreEntry` |
| `KVStoreToken` | `KVStoreToken` (its `txid` a `Txid` since #843, as `KVStoreLookupResult`'s; the JSON the same 64 lower-case hex digits, either case read, any other text refused; `tests/txid_json_bytes_843.rs`, `tests/txid_typed_holders_843.rs`) |
| `KVStoreQuery` | `KVStoreQuery` |
| `LocalKVStore` | `LocalKVStore<W>` |
| `GlobalKVStore` | `GlobalKVStore<W>` |
| `kvStoreInterpreter` | `KVStoreInterpreter` |

### Go SDK Method Compatibility

The `LocalKVStore::get()` method signature matches the Go SDK:
```go
// Go SDK
func (l *LocalKVStore) Get(ctx context.Context, key, defaultValue string) (string, error)
```
```rust
// Rust SDK
pub async fn get(&self, key: &str, default_value: &str) -> Result<String>
```

## Related Documentation

- `../wallet/CLAUDE.md` - Wallet module (WalletInterface, encryption)
- `../overlay/CLAUDE.md` - Overlay module (LookupResolver, TopicBroadcaster)
- `../script/templates/CLAUDE.md` - PushDrop template
- `../CLAUDE.md` - Root SDK documentation
