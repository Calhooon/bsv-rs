//! # bsv-rs
//!
//! A zero-`unsafe` Rust SDK for BSV whose Script interpreter is checked against
//! a Lean specification of the node before every release: keys and cryptography,
//! Script, transactions, streaming BEEF and SPV, BRC-100 wallets, BRC-103
//! authentication and overlay clients (SHIP, SLAP), with storage, registry,
//! key-value and identity clients on top, on native targets and `wasm32`
//! (`wasm32-unknown-unknown`: Cloudflare Workers, browsers). It reads and writes
//! what the TypeScript and Go SDKs do, held to shared test vectors and the
//! `ts-stack` conformance corpus, and states each difference.
//!
//! The README (`README.md`) is the guide: every Rust block in it is a file
//! under `examples/` that CI compiles. Each module carries its own docs.
//!
//! ## Feature flags
//!
//! `default = ["primitives", "script"]`. Opt in per module: `transaction`,
//! `wallet`, `messages`, `compat`, `totp`, `auth`, `overlay`, `storage`,
//! `registry`, `kvstore`, `identity`, `socketio`; `full` turns every module
//! on. Transports and platforms: `http` (reqwest: ARC, WhatsOnChain, the
//! HTTP wallet substrate, overlay hosts; native-only, refused on wasm32 by
//! the build script, #152), `websocket` (a tokio-tungstenite
//! auth transport, opt-in), `wasm` (the JS RNG, runtime-agnostic timers,
//! `js_sys::Date` for wall-clock reads).
//!
//! ## Quick start
//!
//! ```rust
//! use bsv_rs::primitives::{sha256, PrivateKey};
//!
//! let private_key = PrivateKey::random();
//! let public_key = private_key.public_key();
//! let digest = sha256(b"Hello, BSV!");
//! let signature = private_key.sign(&digest).unwrap();
//! assert!(public_key.verify(&digest, &signature));
//! ```
#![cfg_attr(docsrs, feature(doc_cfg))]
// docs.rs labels each item with the feature that enables it (Cargo.toml's [package.metadata.docs.rs])
// A hashed map or set the library holds keys through `SeededState` or carries an allowance with
// its reason (`clippy.toml`, `tests/arch_seeded_collection_hashers.rs`; #1166). The unit tests'
// own collections (`cfg(test)`) are not the library's and keep the standard ones.
#![cfg_attr(not(test), deny(clippy::disallowed_types))]
// Every JSON the library reads goes through `util::json`, which reads a struct
// from a JSON object alone; `serde_json`'s readers and a response's own JSON
// reader are called there and nowhere else (`clippy.toml`; #1670).
#![cfg_attr(not(test), deny(clippy::disallowed_methods))]
// A value read from outside bytes at 64 bits is judged at full width and
// narrowed through `primitives::saturating_usize`, never cast down (#1197); a
// remaining narrowing is a conscious, bounded one carrying its own allowance
// with a reason, guarded by `tests/arch_narrowing_guard_1197.rs`. The unit
// tests' own casts (`cfg(test)`) are outside the guard.
#![cfg_attr(not(test), deny(clippy::cast_possible_truncation))]
// Every allowance in the library states its reason (`reason = "..."`), so what
// a lint was lowered for is read beside it (#1332); held by
// `tests/arch_allow_reason_denied_1332.rs`. The unit tests (`cfg(test)`) are
// outside the denial.
#![cfg_attr(not(test), deny(clippy::allow_attributes_without_reason))]
// The pedantic lints are denied as a group by `Cargo.toml`'s `[lints.clippy]` in every target,
// the library among them (#1369). Four of the lints that table allows for the tests, the benches
// and the examples hold the library: a cast that changes a sign, wraps or loses precision, and a
// function longer than `clippy.toml`'s `too-many-lines-threshold`; the narrowing cast is the one
// above (#1197). The unit tests' own code (`cfg(test)`) is outside this denial. Each allowance of
// a pedantic lint the table does not decline, and each under `src/` of the four above, is a site
// `tests/arch_pedantic_style_denied_1359.rs` lists, with its reason beside it.
#![cfg_attr(
    not(test),
    deny(
        clippy::cast_sign_loss,
        clippy::cast_possible_wrap,
        clippy::cast_precision_loss,
        clippy::too_many_lines
    )
)]
// A `pub` item of the library is one a caller outside the crate can reach:
// an item only the crate uses is written `pub(super)` or `pub(crate)`, so
// every `pub` item is a line of `docs/public-surface.txt` a caller sees, held
// to its budget by `tests/arch_public_surface_budget_1331.rs` (#1331). The
// lint is denied in every target by `Cargo.toml`'s `[lints.rust]` (#1336);
// this attribute stays, as the crate root's attributes are a line of the
// surface's text, which the lint's adoption leaves as it was.
#![cfg_attr(not(test), deny(unreachable_pub))]

// Error types (shared across modules)
pub mod error;
// The crate's own name inside it: the lib's own tests read the integration
// tests' shared builders, written against `bsv_rs::` paths, through this alias
// (#621's pre-pass differential, `transaction/beef/prepass_621_tests.rs`), and
// the `#[non_exhaustive]` pins name their types' public paths through it, the
// compiler holding that each names the type it follows (#819's third fold,
// `util/non_exhaustive.rs`). A private item: no public path moves.
extern crate self as bsv_rs;
#[cfg(feature = "transaction")]
pub use error::TransportFault;
#[cfg(feature = "auth")]
pub use error::UnresolvedPayment;
#[cfg(feature = "wallet")]
pub use error::{AbortAcceptance, AbortKind, WalletFault, WalletFaultFamily, WalletRefusalClass};
pub use error::{Error, Result};

// Internal utilities (wasm32-safe time helpers, etc.). Not part of the
// public API — see `src/util/mod.rs`.
pub(crate) mod util;

// Feature-gated modules
#[cfg(feature = "primitives")]
pub mod primitives;

#[cfg(feature = "script")]
pub mod script;

#[cfg(feature = "block")]
pub mod block;

#[cfg(feature = "transaction")]
pub mod transaction;

#[cfg(feature = "wallet")]
pub mod wallet;

#[cfg(feature = "messages")]
pub mod messages;

#[cfg(feature = "compat")]
pub mod compat;

#[cfg(feature = "totp")]
pub mod totp;

#[cfg(feature = "auth")]
pub mod auth;

#[cfg(feature = "overlay")]
pub mod overlay;

#[cfg(feature = "storage")]
pub mod storage;

#[cfg(feature = "registry")]
pub mod registry;

#[cfg(feature = "kvstore")]
pub mod kvstore;

#[cfg(feature = "identity")]
pub mod identity;

// The `Send` rule's compile-time witnesses (#843): private, never called,
// built on every target the library is built for.
#[cfg(feature = "transaction")]
mod send_rule;

// The outward-request redirect rule (native, `http`-only; bsv-rs#152 forbids
// `http` on wasm32): the shared client builder that follows no redirect, as
// the reference's `redirect: 'error'` refuses every hop, and the overlay
// doors' fetch-time public-address check (bsv-rs#1244).
#[cfg(feature = "http")]
mod outward_client;

// The reference's public-address table (`isPublicNetworkAddress`), shared by
// the storage provider URL check (#1066) and the overlay doors' fetch-time
// address check (bsv-rs#1244). `overlay` covers both (`storage` requires it).
#[cfg(feature = "overlay")]
mod public_address;

// Convenience re-exports from primitives (most common items)
#[cfg(feature = "wallet")]
pub use primitives::SeededIndexMap;
#[cfg(feature = "primitives")]
pub use primitives::{
    from_hex, hash160, sha256, sha256d, to_hex, BigNumber, PrivateKey, PublicKey, SeededHashMap,
    SeededHashSet, SeededHasher, SeededState, Signature, SymmetricKey,
};

// Convenience re-exports from script
#[cfg(feature = "script")]
pub use script::{Address, LockingScript, Script, ScriptChunk, UnlockingScript};

// Convenience re-exports from transaction
#[cfg(feature = "transaction")]
pub use transaction::{
    transaction_input_size, transaction_output_size, transaction_size, var_uint_size,
    ChangeDistribution, Transaction, TransactionInput, TransactionOutput, TransactionParts,
    TransactionPartsMut, Txid,
};

// Convenience re-exports from wallet
#[cfg(feature = "wallet")]
pub use wallet::{
    CacheConfig, CachedKeyDeriver, Counterparty, KeyDeriver, KeyDeriverApi, ProtoWallet, Protocol,
    SecurityLevel,
};

// Convenience re-exports from messages
#[cfg(feature = "messages")]
pub use messages::{decrypt, encrypt, sign, verify};

// Convenience re-exports from compat
#[cfg(feature = "compat")]
pub use compat::{Language, Mnemonic, WordCount};

// Convenience re-exports from totp
#[cfg(feature = "totp")]
pub use totp::{Algorithm as TotpAlgorithm, Totp, TotpOptions, TotpValidateOptions};

// Convenience re-exports from auth
#[cfg(feature = "socketio")]
pub use auth::{
    install_app_event_listener, run_dispatch, AppEvent, AppEventReceiver, SocketIoFrameSource,
    SocketIoSink, SocketIoTransport,
};
#[cfg(feature = "auth")]
pub use auth::{
    AuthMessage, Certificate, MasterCertificate, MessageType, Peer, PeerOptions, PeerSession,
    RequestedCertificateSet, RequestedCertificateTypes, SessionManager, SessionManagerHandle,
    SimplifiedFetchTransport, Transport, VerifiableCertificate,
};
#[cfg(feature = "websocket")]
pub use auth::{WebSocketTransport, WebSocketTransportOptions};

// Convenience re-exports from overlay
#[cfg(feature = "overlay")]
pub use overlay::{
    LookupAnswer, LookupQuestion, LookupResolver, NetworkPreset, Steak, TaggedBEEF,
    TopicBroadcaster,
};
// Note: overlay::Protocol is separate from wallet::Protocol

// Convenience re-exports from storage
#[cfg(feature = "storage")]
pub use storage::{
    get_hash_from_url, get_url_for_file, is_valid_url, DownloadResult, StorageDownloader,
    StorageUploader, UploadFileResult, UploadableFile,
};

// Convenience re-exports from registry
#[cfg(feature = "registry")]
pub use registry::{
    BasketDefinitionData, BasketQuery, CertificateDefinitionData, CertificateFieldDescriptor,
    CertificateQuery, DefinitionData, DefinitionType, ProtocolDefinitionData, ProtocolQuery,
    RegistryClient, RegistryClientConfig, RegistryRecord, TokenData,
};

// Convenience re-exports from kvstore
#[cfg(feature = "kvstore")]
pub use kvstore::{
    GlobalKVStore, KVStoreConfig, KVStoreEntry, KVStoreGetOptions, KVStoreQuery,
    KVStoreRemoveOptions, KVStoreSetOptions, KVStoreToken, LocalKVStore,
};

// Convenience re-exports from identity
#[cfg(feature = "identity")]
pub use identity::{
    Contact, ContactsManager, ContactsManagerConfig, DisplayableIdentity, IdentityClient,
    IdentityClientConfig, IdentityQuery, KnownCertificateType,
};

/// The doc tests of the test double's call-name macro (#904's third fold),
/// compiled by `cargo test --doc` alone (`cfg(doctest)`: no item of the
/// crate's API). The macro is `tests/support/wallet_call.rs`, included as
/// the counting wallet includes it. A wallet method's name compiles:
///
/// ```
/// include!("../tests/support/wallet_call.rs");
/// fn main() {
///     assert_eq!(wallet_call!(sign_action), "sign_action");
///     assert_eq!(wallet_call!(create_signature), "create_signature");
/// }
/// ```
///
/// A name another trait in scope could resolve (`From::from`) does not:
///
/// ```compile_fail,E0576
/// include!("../tests/support/wallet_call.rs");
/// fn main() {
///     let _ = wallet_call!(from);
/// }
/// ```
///
/// Nor does the reference's camelCase name of a wallet method:
///
/// ```compile_fail,E0576
/// include!("../tests/support/wallet_call.rs");
/// fn main() {
///     let _ = wallet_call!(signAction);
/// }
/// ```
#[cfg(all(doctest, feature = "wallet"))]
pub struct WalletCallMacroDocTests;
