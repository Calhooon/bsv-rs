# BSV Transaction Broadcasters
> Concrete implementations of the Broadcaster trait for broadcasting transactions to the BSV network

## Overview

This module provides production-ready implementations of the [`Broadcaster`](../broadcaster.rs) trait:

- **`TeranodeBroadcaster`** - Teranode transaction processing using Extended Format (EF/BRC-30) binary
- **`WhatsOnChainBroadcaster`** - WhatsOnChain API, free tier available
- **`ArcBroadcaster`** - an ARC (Avalanche Relay Client) service: **deprecated since 0.9.0** and nowhere a default

## ARC is deprecated (#350)

Decided on 2026-10-27: ARC is deprecated, ARCade is the standard. `ArcBroadcaster`, `ArcConfig`, `ArcBroadcaster::new` and `ArcBroadcaster::with_config` carry `#[deprecated(since = "0.9.0")]`; `ArcBroadcaster::default()` and `ArcConfig::default()` (`https://arc.gorillapool.io`, the reference's default host, `ts-stack@57c5f130` `DefaultBroadcaster.ts:9`, since #1506; `https://arc.taal.com` until then, a host whose service is shut down, which answered `410 Gone` on its `/v1/policy` and `/v1/health` paths when read on 2026-12-09) are deprecated with their types (rustc refuses `#[deprecated]` on a trait impl block; naming the type warns). The type and its verdict below stay for a caller who names them, and their tests stay (`#[allow(deprecated)]`, ARC's wire). The reference keeps ARC undeprecated and as its default broadcaster (`ts-stack@edf6e03` `DefaultBroadcaster.ts:1-12`); this crate diverges by that decision (`docs/DIVERGENCES.md`). This crate adds no ARCade client: ARCade is a service of the wallet toolbox and the overlay layer, not an SDK broadcaster at `edf6e03`. `tests/arch_arc_deprecated.rs` pins the attributes.

These implementations require the `http` feature flag to enable actual network requests.

## Files

| File | Purpose |
|------|---------|
| `mod.rs` | Module root; re-exports all broadcasters; `http_not_enabled`, the broadcasters' one answer to a broadcast asked in a build without `http` (`NO_HTTP`), held by `without_http_tests.rs` |
| `request.rs` | The broadcasters' one request (`http` only, #1328): `Outward`, the client each broadcaster holds (built by the shared no-redirect builder) with the cap on its service's response body, whose `submit` sends the request a broadcaster hands it under the broadcaster's timeout (a send failure through `transport_fault.rs`'s `send_failure`), asks the status for a fault before the body (`answered`), and reads the body under the cap (`bounded_body`), a body that could not be read described in the broadcaster's own words; `set_cap` judges a caller's cap for each `with_max_response_bytes`. Beside it, shared with the fee policy (`../fee_models/live_policy.rs`): `with_bearer`, the `Authorization: Bearer <key>` header when a key is configured (ARC, Teranode and the fee policy; WhatsOnChain sends its key alone), and `response_cap`, the judgment of a cap in the caller's error. The verdict on the status and the bytes stays each broadcaster's |
| `without_http_tests.rs` | The broadcasters' unit tests in a build without `http` (#1328): a broadcast at each answers `NO_HTTP` in `http_not_enabled`'s words; built by the 32-bit job's `--lib` run under `full` |
| `arc.rs` | ARC broadcaster implementation (deprecated, #350; its default the reference's host since #1506) |
| `arc_tests.rs` | The unit tests of `arc.rs` (its `#[cfg(test)]` child `unit_tests`): the configuration's defaults, the constructors, and the 2xx verdict, the recorded ARC bodies of `tests/vectors/arc_tx_status_verdicts.json` replayed through it |
| `teranode.rs` | Teranode broadcaster using Extended Format binary data |
| `whatsonchain.rs` | WhatsOnChain API broadcaster implementation |
| `status_word.rs` | The status word of an ARC-style success body (#1065): the reference's `boundedText` and bound, shared by ARC's verdict, `snapshot_competing_txs`, shared too, `teranode_status_members` (the body read once, a bounded JSON object) and `teranode_fields_of`, the Teranode success's `tx_status`, `arc_status` and `competing_txs`; the same members read by `teranode_rejection` (#1161) |
| `../endpoint_text.rs` | (in `transaction`) The constructors' one reading of an endpoint's text (#1066): `bounded_endpoint_text` (empty, past 2048 UTF-8 bytes or a control character refused in the asking door's words: `Teranode URL must be nonempty bounded text without control characters.`, `ARC URL must be ...`, the reference's `normalizeBroadcasterUrl` and `normalizeArcUrl` at `ts-stack@57c5f13`), `is_http_url` (`LivePolicy`'s); pinned by `tests/endpoint_url_refusals_1066.rs` |
| `acknowledged.rs` | The id a success answers: the submitted transaction's (`acknowledged_txid`, asked by WhatsOnChain and ARC's verdict), a `Txid` since #843: a name that parses to the submitted id answers it, any other text is `ERR_TXID_MISMATCH` |
| `fault_class.rs` | The status half of the one transport-fault classifier, with no HTTP client (#98): `status_class` (a 429, and a 503 with `Retry-After`, `RateLimited` with its wait; a 502, 503 or 504 `MayHaveBeenReceived`; any other status the far side's answer) and the `Retry-After` reader (`retry_after_ms`, `delta_seconds_ms`, the HTTP date), moved unchanged from `transport_fault.rs`, which calls them; built under `http` or `websocket`, so the WebSocket transport's upgrade reads a status by the same rule |
| `http_response.rs` | One bounded reader for a configured party's HTTP response body (#1179), beside `transport_fault.rs` in this transport home: `bounded_body` refuses a body past a cap before it is buffered (an over-declared `Content-Length` before any read, a streamed body at the crossing chunk), the default `DEFAULT_MAX_RESPONSE_BYTES` 8 MiB (the reference's `DEFAULT_HTTP_CLIENT_MAX_RESPONSE_BYTES`, `ts-stack@4d0ea63` `HttpClientResponseUtils.ts:3`, read by `readFetchResponseText`) and `validate_max` (the per-client `with_max_response_bytes` setter's check); the broadcasters, chain trackers, the fee-policy reader and the storage uploader read their answers through it (`tests/transaction_response_bound_1179.rs`, `src/storage/uploader_response_bound_1179_tests.rs`); the reader's own branches (the inclusive boundary, the streaming decline without a declared length, `validate_max`) pinned by the unit `bounded_body_tests` beside it |

## Feature Requirements

The broadcasters require HTTP functionality. Enable via Cargo.toml:

```toml
[dependencies]
bsv-rs = { version = "0.3", features = ["transaction", "http"] }
```

Without the `http` feature, calling `broadcast()` returns an error with code `NO_HTTP`.

## The ARC verdict on a 2xx

ARC answers `POST /v1/tx` with an HTTP 2xx whenever it processed the request and puts the transaction's fate in the body's `txStatus` (`arc@e7efc5b internal/api/handler/default.go:489-500`). `ArcBroadcaster` reads `txStatus` by the reference's status words (`ts-stack@edf6e03 packages/sdk/src/transaction/broadcasters/ARC.ts:110-180`), in `arc_success_verdict`:

| the body says | the verdict |
|---|---|
| `DOUBLE_SPEND_ATTEMPTED`, `REJECTED`, `INVALID`, `MALFORMED`, `MINED_IN_STALE_BLOCK`, or `ORPHAN` anywhere in the status or `extraInfo` | `Err(BroadcastFailure)`: `code` the status word, `description` the word and the `extraInfo`, `more` = `{extraInfo, competingTxs}` when sent |
| the failure names another transaction's `txid` | `Err`, `ERR_TXID_MISMATCH` |
| an accepted word whose `txid` is not the submitted transaction's id (another id, text that is no id) | `Err`, `ERR_TXID_MISMATCH`, the submitted id in `txid` (`acknowledged.rs`) |
| no `txStatus`, or one outside the reference's accepted set, or a `competingTxs` that is not a list of distinct txids | `Err`, `ERR_INVALID_RESPONSE` |
| `SUCCESS`, `RECEIVED`, `SENT_TO_NETWORK`, `ANNOUNCED_TO_NETWORK`, `ACCEPTED_BY_NETWORK`, `SEEN_ON_NETWORK`, `STORED`, `MINED`, `IMMUTABLE` | `Ok(BroadcastResponse)`: `txid` the submitted transaction's id, a `Txid` (#843; the text as ARC wrote it until then, so an id named in upper case is answered as the id, no case kept), `message` the status word and its `extraInfo`, trimmed by ECMAScript's `trim` (`ARC.ts:121`; the word alone until #1161), `competing_txs` ARC's, lower-cased, `tx_status` the status word as written, `arc_status` the body's numeric `status` when sent (#1065; the reference head's `txStatus`, `arcStatus`) |

The HTTP code never decides a 2xx. The vector is `tests/vectors/arc_tx_status_verdicts.json`; the parity notes are in `CHANGELOG.md` (0.3.34). Before 0.3.34 every 2xx was a success (bsv-stack-lean #35, P0-2).

Teranode's success carries `tx_status`, `arc_status` and `competing_txs` when its 2xx body is ARC-style JSON (`status_word.rs`, by the reference's rule at `Teranode.ts:100-122` at `ts-stack@57c5f13`): a JSON object of at most 32 members, within 8 MiB, whose `txStatus` is a string of 1 to 128 bytes with no control character gives that word as written, its `status` when that is a safe integer (`200.0` and `2e2` read as 200), and its `competingTxs` when that is a list of distinct txids (lower-cased; a malformed one ignored); any other body, a bare `OK` or nothing, gives none of them; `message` stays the body, where the reference's is `broadcast successful` or `<txStatus> <extraInfo>` (#1065). ARC's `arc_status` is the body's `status` when a safe integer (`ARC.ts:124-125`), and a non-2xx's `code` is the HTTP status, as `failedArcResponse(response.status, ...)` reads it (`ARC.ts:271`, `code = status.toString()` at `:130-139`), as WhatsOnChain and Teranode already answer it.

Since #1161 a Teranode 2xx body that names a rejection is a `BroadcastFailure`, as the reference's head reads it (`Teranode.ts:100-135` at `ts-stack@57c5f13`; `teranode_rejection` in `teranode.rs`):

| the body says | the verdict |
|---|---|
| `txStatus` in the ARC failure set (`DOUBLE_SPEND_ATTEMPTED`, `REJECTED`, `INVALID`, `MALFORMED`, `MINED_IN_STALE_BLOCK`) after ECMAScript's `trim` (U+FEFF included, `crate::util::js_trim`) and upper-casing, or a word naming an orphan (read on the status word alone, where ARC reads `extraInfo` too) | `Err`: `code` the word as written, `description` the word and its `extraInfo` trimmed by the same rule, `more` the word, the numeric `status` and the competing list as they were read |
| a well-formed echoed `txid` naming another transaction | `Err`, `ERR_TXID_MISMATCH`, read before the failure set |
| an unknown or accepted word, a missing, empty or unreadable `txStatus`, a malformed `extraInfo`, `competingTxs` or echoed `txid` | the success is kept (`message` the body, the fields as #1065 read them) |

Unlike ARC's verdict, an unknown word stays a success: a plain node may answer anything. The vector is `tests/broadcast_response_status_1065.rs` (the #1161 tests); the parity note is in `CHANGELOG.md` (#1161).

## Key Exports

### ArcConfig (deprecated since 0.9.0)

Configuration for the ARC broadcaster:

```rust
pub struct ArcConfig {
    pub url: String,           // ARC API URL (default: "https://arc.gorillapool.io", #1506)
    pub api_key: Option<String>, // Optional Bearer token for authentication
    pub timeout_ms: u64,       // Request timeout (default: 30,000 ms)
}
```

### ArcBroadcaster (deprecated since 0.9.0)

The ARC service broadcaster (its default the reference's host since #1506):

```rust
pub struct ArcBroadcaster {
    config: ArcConfig,
    http: request::Outward,  // Only with "http" feature: the client and the response cap
}

impl ArcBroadcaster {
    pub fn new(url: &str, api_key: Option<String>) -> Result<Self>   // URL text bounded as the reference's (#1066)
    pub fn with_config(config: ArcConfig) -> Result<Self>   // then an api_key past 16 KiB or with a control character refused (#1066)
    // impl Default: https://arc.gorillapool.io (#1506), deprecated with the type
    pub fn url(&self) -> &str
    pub fn api_key(&self) -> Option<&str>
}

#[async_trait]
impl Broadcaster for ArcBroadcaster {
    async fn broadcast(&self, tx: &Transaction) -> BroadcastResult
    // broadcast_many() inherited from Broadcaster default (sequential)
}
```

### TeranodeConfig

Configuration for the Teranode broadcaster:

```rust
pub struct TeranodeConfig {
    pub url: String,           // Teranode API URL (no default - must be provided)
    pub api_key: Option<String>, // Optional Bearer token for authentication
    pub timeout_ms: u64,       // Request timeout (default: 30,000 ms)
}
```

### TeranodeBroadcaster

Teranode transaction processing broadcaster. Unlike ARC, Teranode accepts Extended Format (EF/BRC-30)
binary data rather than JSON hex. No default URL — must be provided.

```rust
pub struct TeranodeBroadcaster {
    config: TeranodeConfig,
    http: request::Outward,  // Only with "http" feature: the client and the response cap
}

impl TeranodeBroadcaster {
    pub fn new(url: &str, api_key: Option<String>) -> Result<Self>   // URL text bounded as the reference's (#1066)
    pub fn with_config(config: TeranodeConfig) -> Result<Self>
    pub fn url(&self) -> &str
    pub fn api_key(&self) -> Option<&str>
    // Note: no Default impl — URL is required
}

#[async_trait]
impl Broadcaster for TeranodeBroadcaster {
    async fn broadcast(&self, tx: &Transaction) -> BroadcastResult
    // broadcast_many() inherited from Broadcaster default (sequential)
}
```

### WocBroadcastNetwork

Network selection for WhatsOnChain broadcaster:

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum WocBroadcastNetwork {
    #[default]
    Mainnet,   // https://api.whatsonchain.com/v1/bsv/main/tx/raw
    Testnet,   // https://api.whatsonchain.com/v1/bsv/test/tx/raw
    Stn,       // https://api.whatsonchain.com/v1/bsv/stn/tx/raw
}

impl WocBroadcastNetwork {
    pub fn broadcast_url(&self) -> String  // Full URL for this network
}
```

### WocBroadcastConfig

Configuration for WhatsOnChain broadcaster:

```rust
pub struct WocBroadcastConfig {
    pub network: WocBroadcastNetwork,  // Network to broadcast to
    pub api_key: Option<String>,       // Optional API key for higher rate limits
    pub timeout_ms: u64,               // Request timeout (default: 30,000 ms)
    pub base_url: Option<String>,      // Optional URL override (for testing with mock servers)
}
```

### WhatsOnChainBroadcaster

WhatsOnChain API broadcaster:

```rust
pub struct WhatsOnChainBroadcaster {
    config: WocBroadcastConfig,
    http: request::Outward,  // Only with "http" feature: the client and the response cap
}

impl WhatsOnChainBroadcaster {
    pub fn mainnet() -> Self          // Create mainnet broadcaster
    pub fn testnet() -> Self          // Create testnet broadcaster
    pub fn stn() -> Self              // Create STN broadcaster
    pub fn new(network: WocBroadcastNetwork, api_key: Option<String>) -> Self
    pub fn with_config(config: WocBroadcastConfig) -> Self
    pub fn with_base_url(base_url: &str, network: WocBroadcastNetwork, api_key: Option<String>) -> Self
    pub fn network(&self) -> WocBroadcastNetwork
    pub fn api_key(&self) -> Option<&str>
}

#[async_trait]
impl Broadcaster for WhatsOnChainBroadcaster {
    async fn broadcast(&self, tx: &Transaction) -> BroadcastResult
    // broadcast_many() inherited from Broadcaster default (sequential)
}
```

## API Details

### ARC API

**Endpoint**: `POST {url}/v1/tx`

**Request**:
```json
{ "rawTx": "<hex-encoded-transaction>" }
```

**Headers**:
- `Content-Type: application/json`
- `Authorization: Bearer {api_key}` (if configured)

**Success Response** (HTTP 2xx):
```json
{
  "txid": "...",
  "txStatus": "SEEN_ON_NETWORK",
  "extraInfo": "..."
}
```

**Error Response** (HTTP 4xx/5xx):
```json
{
  "status": 400,
  "title": "Bad Request",
  "detail": "Transaction validation failed"
}
```

### Teranode API

**Endpoint**: `POST {url}/v1/tx`

**Request**: Raw Extended Format (EF/BRC-30) binary body

**Headers**:
- `Content-Type: application/octet-stream`
- `Authorization: Bearer {api_key}` (if configured)

**Success Response** (HTTP 2xx): Body text (or "Success" if empty) as `message`; an ARC-style JSON body's `txStatus`, `status` and `competingTxs` as `tx_status`, `arc_status` and `competing_txs` (#1065, `status_word.rs`); a body naming a rejection or another transaction is a `BroadcastFailure` (#1161, the table above)

**Error Response** (HTTP 4xx/5xx): Body text with error description

**Key difference from ARC**: Uses `tx.to_ef()` to serialize the transaction as EF binary instead of
hex-encoded JSON. This is more efficient for large transactions. An `EF_SERIALIZATION_ERROR` is
returned if the transaction cannot be serialized to EF format (e.g., missing source outputs; since
#843d7 an output amount, or a linked source output's, of 2^53 satoshis or more, which `to_ef` refuses
in the reference writer's words, `The number is larger than 2 ^ 53 (unsafe)`), before any request.

### WhatsOnChain API

**Endpoint**: `POST https://api.whatsonchain.com/v1/bsv/{network}/tx/raw` (or `{base_url}/v1/bsv/{network}/tx/raw` if `base_url` is set)

**Request**: Raw transaction hex as body (Content-Type: application/json)

**Headers**:
- `Content-Type: application/json`
- `Authorization: {api_key}` (if configured, no "Bearer" prefix)

**Success Response** (HTTP 2xx): Returns TXID as plain text. The success's `txid` is the submitted transaction's id: the body, trimmed and unquoted, must be that id (either case) or empty; the success's `txid` is the submitted transaction's `Txid` (#843; the body's text as written until then); any other body is `ERR_TXID_MISMATCH` with the submitted id in `txid` (`acknowledged.rs`, the one rule ARC's verdict asks too; `tests/broadcaster_acknowledged_txid.rs`)

**Error Response** (HTTP 4xx/5xx): Returns error description

## Error Codes

| Code | Description |
|------|-------------|
| `NEVER_SENT` | No byte of the request left (a connection refused, a request that could not be built): the caller may release its inputs |
| `MAY_HAVE_BEEN_RECEIVED` | A timeout, a connection lost or a body cut (a decode error whose source is not `serde_json`'s) after the request was written, or a 502, 503 or 504 (`more` `{"status"}`): the caller holds its inputs |
| `RATE_LIMITED` | A 429, or a 503 with `Retry-After`, whatever the body (`more` `{"status", "retry_after_ms"}`, the wait `null` when absent or unreadable): never a verdict on the transaction |
| `PARSE_ERROR` | The body of an answer that is not a fault, read whole, is not the expected JSON (a decode error whose source is `serde_json`'s) |
| `NO_HTTP` | HTTP feature not enabled |
| `EF_SERIALIZATION_ERROR` | Failed to serialize to EF format (Teranode only): `to_ef`'s refusal, an amount of 2^53 or more among them since #843d7; no request is made |
| `ERR_TXID_MISMATCH` | A 2xx that names a transaction other than the submitted one (WhatsOnChain's body, ARC's `txid`, since #1161 Teranode's ARC-style `txid`): never a success; `txid` the submitted id (Teranode's `None`, as the reference's) |
| `{txStatus}` | A 2xx body's status word in ARC's failure set or naming an orphan, as written (ARC; Teranode since #1161, on the word alone) |
| `{status}` | HTTP status code from service (e.g., "400", "500") |

The three fault words come from the one classifier, `transport_fault.rs`
(Calhooon/bsv-rs#87; `pub(crate)`, here because a network client lives in a
transport home and `transaction` is the lowest gate the four homes share):
it reads the error's kind and the answer's status before the body; every HTTP
site of the four transport directories and the overlay facilitators (#98) asks
it, none classifies by text; its status half, `fault_class.rs` (no HTTP client,
built under `http` or `websocket`), is the WebSocket transport's upgrade's rule
too (#98).
`BroadcastFailure::transport_fault()` reads the class back as a
`TransportFault`. Until #87 every send error was `NETWORK_ERROR` and the body
was decoded before the status (a 429 read `PARSE_ERROR`; witnesses #65, #66).

## Usage Examples

### Basic Broadcasting

```rust
use bsv_rs::transaction::{Broadcaster, Transaction, WhatsOnChainBroadcaster};

#[tokio::main]
async fn main() {
    let broadcaster = WhatsOnChainBroadcaster::mainnet();

    let tx = Transaction::from_hex("0100000001...").unwrap();

    match broadcaster.broadcast(&tx).await {
        Ok(response) => {
            println!("Broadcast success!");
            println!("TXID: {}", response.txid);
            println!("Status: {:?}", response.status);
        }
        Err(failure) => {
            println!("Broadcast failed: {}", failure.description);
            println!("Error code: {}", failure.code);
        }
    }
}
```

### Teranode Broadcasting

```rust
use bsv_rs::transaction::{TeranodeBroadcaster, Broadcaster, Transaction};

// No default URL - must be provided
let broadcaster = TeranodeBroadcaster::new(
    "https://teranode.example.com",
    Some("your-api-key".to_string())
)?;

match broadcaster.broadcast(&tx).await {
    Ok(response) => println!("Success: {}", response.txid),
    Err(failure) => println!("Failed: {}", failure.description),
}
```

### Custom Configuration

```rust
use bsv_rs::transaction::{TeranodeBroadcaster, TeranodeConfig};

// `#[non_exhaustive]` since #843d8c: `new(url)` carries no key and 30,000 ms
let config = TeranodeConfig::new("https://teranode.example.com")
    .with_api_key(Some("my-api-key".to_string()))
    .with_timeout_ms(60_000); // 60 second timeout

let broadcaster = TeranodeBroadcaster::with_config(config)?;
```

### WhatsOnChain Broadcasting

```rust
use bsv_rs::transaction::{WhatsOnChainBroadcaster, Broadcaster, WocBroadcastNetwork};

// Create mainnet broadcaster
let broadcaster = WhatsOnChainBroadcaster::mainnet();

// Or testnet
let broadcaster = WhatsOnChainBroadcaster::testnet();

// Or with API key
let broadcaster = WhatsOnChainBroadcaster::new(
    WocBroadcastNetwork::Mainnet,
    Some("your-api-key".to_string())
);

// Broadcast
match broadcaster.broadcast(&tx).await {
    Ok(response) => println!("Success: {}", response.txid),
    Err(failure) => println!("Failed: {}", failure.description),
}
```

### WhatsOnChain with Custom Base URL (Testing)

```rust
use bsv_rs::transaction::{WhatsOnChainBroadcaster, WocBroadcastNetwork};

// Use a mock server for testing
let broadcaster = WhatsOnChainBroadcaster::with_base_url(
    "http://localhost:3000",
    WocBroadcastNetwork::Mainnet,
    None,
);
// Broadcasts to: http://localhost:3000/v1/bsv/main/tx/raw
```

### Broadcasting Multiple Transactions

```rust
use bsv_rs::transaction::{Broadcaster, Transaction, WhatsOnChainBroadcaster};

let broadcaster = WhatsOnChainBroadcaster::mainnet();
let transactions = vec![tx1, tx2, tx3];

let results = broadcaster.broadcast_many(transactions).await;

for (i, result) in results.iter().enumerate() {
    match result {
        Ok(r) => println!("TX {}: Success - {}", i, r.txid),
        Err(f) => println!("TX {}: Failed - {}", i, f.description),
    }
}
```

## Implementation Notes

- **Async Trait**: plain `#[async_trait]` since #843 (the decision of 2026-11-17 recorded on #843): the future of `broadcast` and `broadcast_many` is `Send` on every target, as every public async trait's is, so each of the three broadcasters is spawned on a multi-threaded runtime (`src/send_rule/transaction.rs`, `tests/arch_send_rule_843.rs`). Until then the trait and the three implementations carried `#[async_trait(?Send)]`, written when `Transaction` held `RefCell`s (in `Script`) and was not `Sync` (#843d1 mended that). The three hold `reqwest`'s client and futures, which are `Send` on native, the only target `http` builds for (`build.rs`, #152)
- **Sequential Batching**: `broadcast_many()` is a default trait method that broadcasts sequentially; none of the three implementations override it
- **Timeout Handling**: Default 30-second timeout on all broadcasters; increase for slow networks or large transactions. Each default figure lives once, in the configuration: `WhatsOnChainBroadcaster::new` and `with_base_url` build through `with_config` over `WocBroadcastConfig::default()`, `TeranodeBroadcaster::new` through `with_config(TeranodeConfig::new(url).with_api_key(api_key))` (#1044), and `ArcBroadcaster::new` and `default` from `ArcConfig` (#1066); pinned by the `_1044` unit tests in `whatsonchain.rs`, `teranode.rs` and `arc_tests.rs`
- **TXID Computation**: All broadcasters compute the TXID locally via `tx.id()` before sending
- **Response Parsing**: ARC parses structured JSON; Teranode reads an ARC-style JSON 2xx body when it carries one (#1065, #1161), else plain text; WoC uses plain text responses
- **EF Format**: Teranode uses `tx.to_ef()` for binary serialization; ARC and WoC use `tx.to_hex()` for hex encoding
- **Auth Header**: ARC and Teranode use `Authorization: Bearer {key}`; WoC uses `Authorization: {key}` (no prefix)

## Testing

The module includes unit tests for configuration and construction; the HTTP tests are wiremock's (`tests/broadcaster_http_tests.rs`, `tests/transport_fault_broadcasters.rs`), the ARC ones under `#[allow(deprecated)]`:

```bash
cargo test broadcasters
```


## Related Documentation

- `../CLAUDE.md` - Transaction module overview
- `../broadcaster.rs` - `Broadcaster` trait definition and types
- [ARC Documentation](https://github.com/bitcoin-sv/arc) - Official ARC service documentation
- [WhatsOnChain API](https://developers.whatsonchain.com/) - WhatsOnChain API documentation
