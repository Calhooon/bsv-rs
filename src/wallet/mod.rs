//! Wallet module for BSV SDK.
//!
//! This module provides the wallet interface, key derivation, and cryptographic
//! operations for interacting with BSV wallets. It implements the BRC-42 key
//! derivation standard and provides types compatible with the TypeScript and Go SDKs.
//!
//! # Overview
//!
//! The wallet module is organized into the following components:
//!
//! - **Types**: Core wallet type definitions including security levels, protocols,
//!   counterparty identifiers, transaction types, and certificate structures.
//!
//! - **Key Derivation**: BRC-42 compliant key derivation using [`KeyDeriver`] and
//!   the cached variant [`CachedKeyDeriver`] for optimized performance.
//!
//! - **`ProtoWallet`**: Foundational cryptographic operations using [`ProtoWallet`],
//!   which provides signing, encryption, HMAC, and key linkage revelation.
//!
//! - **Validation**: Comprehensive input validation helpers in the [`validation`] module.
//!
//! # Key Derivation
//!
//! BRC-42 key derivation allows two parties to independently derive corresponding
//! key pairs. This enables secure, deterministic key generation for various protocols
//! without requiring a shared secret to be transmitted.
//!
//! ```rust
//! use bsv_rs::wallet::{KeyDeriver, Protocol, SecurityLevel, Counterparty};
//! use bsv_rs::primitives::PrivateKey;
//!
//! // Create derivers for Alice and Bob
//! let alice_deriver = KeyDeriver::new(Some(PrivateKey::random()));
//! let bob_deriver = KeyDeriver::new(Some(PrivateKey::random()));
//!
//! // Define a protocol
//! let protocol = Protocol::new(SecurityLevel::App, "payment system");
//! let key_id = "invoice-12345";
//!
//! // Bob creates a counterparty reference to Alice
//! let alice_counterparty = Counterparty::Other(alice_deriver.identity_key());
//!
//! // Bob derives his private key
//! let bob_priv = bob_deriver.derive_private_key(&protocol, key_id, &alice_counterparty).unwrap();
//!
//! // Bob's public key can be derived by either party
//! let bob_pub_self = bob_deriver.derive_public_key(&protocol, key_id, &alice_counterparty, true).unwrap();
//!
//! // They match
//! assert_eq!(bob_priv.public_key().to_compressed(), bob_pub_self.to_compressed());
//! ```
//!
//! # `ProtoWallet`
//!
//! [`ProtoWallet`] provides foundational cryptographic operations without blockchain interaction:
//!
//! ```rust
//! use bsv_rs::wallet::{ProtoWallet, Protocol, SecurityLevel, CreateSignatureArgs};
//! use bsv_rs::primitives::PrivateKey;
//!
//! // Create a ProtoWallet
//! let wallet = ProtoWallet::new(Some(PrivateKey::random()));
//!
//! // Sign data
//! let signature = wallet.create_signature(CreateSignatureArgs {
//!     data: Some(b"Hello, BSV!".to_vec()),
//!     hash_to_directly_sign: None,
//!     protocol_id: Protocol::new(SecurityLevel::App, "signing app"),
//!     key_id: "sig-1".to_string(),
//!     counterparty: None,
//!     ..Default::default()
//! }).unwrap();
//! ```
//!
//! # Caching
//!
//! For performance-critical applications, use [`CachedKeyDeriver`]:
//!
//! ```rust
//! use bsv_rs::wallet::{CachedKeyDeriver, CacheConfig, Protocol, SecurityLevel, Counterparty, KeyDeriverApi};
//! use bsv_rs::primitives::PrivateKey;
//!
//! // Create with custom cache size
//! let config = CacheConfig::default().with_max_size(500);
//! let deriver = CachedKeyDeriver::new(Some(PrivateKey::random()), Some(config));
//!
//! // Use like KeyDeriver - results are cached automatically
//! let protocol = Protocol::new(SecurityLevel::App, "my application");
//! let key1 = deriver.derive_public_key(&protocol, "key-1", &Counterparty::Self_, true).unwrap();
//! let key2 = deriver.derive_public_key(&protocol, "key-1", &Counterparty::Self_, true).unwrap(); // From cache
//! ```
//!
//! # One name, one type
//!
//! Each key-linkage record is declared once (#843): the arguments in
//! [`interface`], as the reference's `Wallet.interfaces.ts` names them, and
//! the results in [`types`]. [`ProtoWallet`]'s own two methods and
//! [`WalletInterface`]'s take the same arguments and answer the same
//! results:
//!
//! ```rust
//! use bsv_rs::primitives::PrivateKey;
//! use bsv_rs::wallet::{ProtoWallet, RevealCounterpartyKeyLinkageArgs, WalletInterface};
//!
//! let wallet = ProtoWallet::new(Some(PrivateKey::random()));
//! let counterparty = PrivateKey::random().public_key();
//! let verifier = PrivateKey::random().public_key();
//! let args = RevealCounterpartyKeyLinkageArgs::new(counterparty, verifier.clone());
//! let own = wallet.reveal_counterparty_key_linkage(args.clone()).unwrap();
//! let by_trait =
//!     futures::executor::block_on(WalletInterface::reveal_counterparty_key_linkage(&wallet, args, None))
//!         .unwrap();
//! assert_eq!(own.linkage.prover, by_trait.linkage.prover);
//! assert_eq!(own.linkage.verifier, verifier);
//! ```
//!
//! The second result records left with their two aliases, so this does not
//! compile:
//!
//! ```compile_fail,E0432
//! use bsv_rs::wallet::ProtoWalletRevealCounterpartyResult;
//! ```
//!
//! The serde helper modules of [`types`] are how this module's own records
//! write a script or a transaction id as hex text, and are crate-private
//! (#843): a caller's own record carries its own helper, as
//! `tests/wallet_txid_migration_843w1.rs` writes one. This compiles:
//!
//! ```rust
//! use bsv_rs::wallet::types::SendWithResult;
//! # let _ = std::mem::size_of::<SendWithResult>();
//! ```
//!
//! and each of these does not:
//!
//! ```compile_fail,E0603
//! use bsv_rs::wallet::types::hex_txid;
//! ```
//!
//! ```compile_fail,E0603
//! use bsv_rs::wallet::types::hex_bytes;
//! ```
//!
//! ```compile_fail,E0603
//! use bsv_rs::wallet::types::hex_bytes_option;
//! ```
//!
//! ```compile_fail,E0603
//! use bsv_rs::wallet::types::hex_txid_vec_option;
//! ```
//!
//! # Security Levels
//!
//! The [`SecurityLevel`] enum defines the level of user interaction required:
//!
//! - **Level 0 (Silent)**: No user interaction; keys derived silently
//! - **Level 1 (App)**: User approval required per application
//! - **Level 2 (Counterparty)**: User approval required per counterparty per application
//!
//! # Feature Flag
//!
//! This module requires the `wallet` feature flag:
//!
//! ```toml
//! [dependencies]
//! bsv-rs = { version = "0.3", features = ["wallet"] }
//! ```
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

mod balance_query;
mod cached_key_deriver;
mod client;
mod client_instance;
pub(crate) mod collation;
mod hmac_tag;
pub mod interface;
mod key_args;
mod key_deriver;
#[cfg(test)]
mod outpoint_old_readers_tests;
mod output_debug;
mod proto_wallet;
pub(crate) mod pushdrop;
mod review_actions;
pub mod substrates;
pub mod types;
mod url_debug;
pub mod validation;
pub mod wire;

// Re-export all public types
pub use cached_key_deriver::{CacheConfig, CachedKeyDeriver};
// Read by the nonce path's legacy opt-in (#1503); its only consumer is `auth`.
#[cfg(feature = "auth")]
pub(crate) use hmac_tag::HMAC_NOT_VALID_MESSAGE;
pub use hmac_tag::{HmacKeyEncoding, HmacVerifyPolicy};
pub use interface::{
    CryptoWallet, FullWallet, RevealCounterpartyKeyLinkageArgs,
    RevealCounterpartyKeyLinkageArgs as WalletRevealCounterpartyArgs, RevealSpecificKeyLinkageArgs,
    RevealSpecificKeyLinkageArgs as WalletRevealSpecificArgs, WalletInterface,
};
pub use key_args::{
    CreateHmacArgs, CreateHmacResult, CreateSignatureArgs, CreateSignatureResult, DecryptArgs,
    DecryptResult, EncryptArgs, EncryptResult, GetPublicKeyArgs, GetPublicKeyResult,
    VerifyHmacArgs, VerifyHmacResult, VerifySignatureArgs, VerifySignatureResult,
};
pub use key_deriver::{KeyDeriver, KeyDeriverApi};
pub use proto_wallet::ProtoWallet;
pub use review_actions::ReviewActionsRefusal;
pub use types::{
    // Validation helpers
    validate_description,
    validate_key_id,
    validate_protocol_name,
    validate_satoshis,
    // Abort action types
    AbortActionArgs,
    AbortActionResult,
    AcquireCertificateArgs,
    // Certificate types
    AcquisitionProtocol,
    // Action status
    ActionStatus,
    // Auth types
    AuthenticatedResult,
    // Basket types
    BasketInsertion,
    CertificateResult,
    // Security and protocols
    Counterparty,
    // Create action types
    CreateActionArgs,
    CreateActionInput,
    CreateActionOptions,
    CreateActionOutput,
    CreateActionResult,
    // Discovery types
    DiscoverByAttributesArgs,
    DiscoverByIdentityKeyArgs,
    DiscoverCertificatesResult,
    // Header types
    GetHeaderArgs,
    GetHeaderResult,
    GetHeightResult,
    GetNetworkResult,
    GetVersionResult,
    // Identity types
    IdentityCertificate,
    IdentityCertifier,
    // Internalize types
    InternalizeActionArgs,
    InternalizeActionResult,
    InternalizeOutput,
    // Key linkage
    KeyLinkageResult,
    KeyringRevealer,
    // List types
    ListActionsArgs,
    ListActionsResult,
    ListCertificatesArgs,
    ListCertificatesResult,
    ListOutputsArgs,
    ListOutputsResult,
    // Primitive types
    Network,
    // Outpoint
    Outpoint,
    // Output include mode
    OutputInclude,
    Protocol,
    // Prove certificate types
    ProveCertificateArgs,
    ProveCertificateResult,
    // Query mode
    QueryMode,
    // Relinquish types
    RelinquishCertificateArgs,
    RelinquishCertificateResult,
    RelinquishOutputArgs,
    RelinquishOutputResult,
    RevealCounterpartyKeyLinkageResult,
    RevealSpecificKeyLinkageResult,
    // Action results
    ReviewActionResult,
    ReviewActionResultStatus,
    SatoshiValue,
    SecurityLevel,
    SendWithResult,
    SendWithResultStatus,
    // Sign action types
    SignActionArgs,
    SignActionOptions,
    SignActionResult,
    SignActionSpend,
    SignableTransaction,
    TrustSelf,
    // Wallet action types
    WalletAction,
    WalletActionInput,
    WalletActionOutput,
    // Wallet certificate type
    WalletCertificate,
    WalletOutput,
    // Wallet payment type
    WalletPayment,
    MAX_SATOSHIS,
};
// The crate's one transaction id (#843, W1): `wallet::TxId`, a display-order
// array, is gone.
pub use crate::transaction::Txid;
pub use validation::{crypto::validate_result_public_key, validate_public_key};
// The seven key calls' argument validators, each named for its reference site (#609).
pub use validation::crypto::{
    validate_create_hmac_args, validate_create_signature_args, validate_get_public_key_args,
    validate_verify_hmac_args, validate_verify_signature_args, validate_wallet_decrypt_args,
    validate_wallet_encrypt_args,
};

// The two discovery calls' argument validators, named for their reference sites (#818b).
pub use validation::client::{
    validate_discover_by_attributes_args, validate_discover_by_identity_key_args,
};

// Re-export the substrate-agnostic client core (wallet feature).
pub use client::{SubstrateType, WalletClient};
