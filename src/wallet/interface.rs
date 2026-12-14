//! `WalletInterface` trait definition.
//!
//! This module defines the `WalletInterface` trait which mirrors the TypeScript SDK's
//! Wallet interface. It provides a standard interface for all 28 wallet operations.
//!
//! # Architecture
//!
//! The trait enables different wallet implementations:
//! - `ProtoWallet`: Crypto-only operations (key derivation, signing, encryption)
//! - Future full wallet: UTXO management, transaction history, certificates, etc.
//!
//! The `WalletWireProcessor` is generic over `WalletInterface`, allowing it to work
//! with any compliant wallet implementation.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use crate::primitives::PublicKey;
use crate::wallet::types::{
    Counterparty, RevealCounterpartyKeyLinkageResult, RevealSpecificKeyLinkageResult,
};
use crate::wallet::{
    AbortActionArgs, AbortActionResult, AcquireCertificateArgs, AuthenticatedResult,
    CreateActionArgs, CreateActionResult, CreateHmacArgs, CreateHmacResult, CreateSignatureArgs,
    CreateSignatureResult, DecryptArgs, DecryptResult, DiscoverByAttributesArgs,
    DiscoverByIdentityKeyArgs, DiscoverCertificatesResult, EncryptArgs, EncryptResult,
    GetHeaderArgs, GetHeaderResult, GetHeightResult, GetNetworkResult, GetPublicKeyArgs,
    GetPublicKeyResult, GetVersionResult, InternalizeActionArgs, InternalizeActionResult,
    ListActionsArgs, ListActionsResult, ListCertificatesArgs, ListCertificatesResult,
    ListOutputsArgs, ListOutputsResult, Protocol, ProveCertificateArgs, ProveCertificateResult,
    RelinquishCertificateArgs, RelinquishCertificateResult, RelinquishOutputArgs,
    RelinquishOutputResult, SignActionArgs, SignActionResult, VerifyHmacArgs, VerifyHmacResult,
    VerifySignatureArgs, VerifySignatureResult, WalletCertificate,
};
use crate::Result;
use async_trait::async_trait;

/// Arguments for revealing counterparty key linkage: the reference's
/// `RevealCounterpartyKeyLinkageArgs` (`Wallet.interfaces.ts:693-698` at
/// `ts-stack@edf6e03`, `:720-725` at `57c5f130`).
///
/// The one declaration of the name (#843): [`WalletInterface`] and
/// [`ProtoWallet`](crate::wallet::ProtoWallet)'s own method take it.
#[derive(Debug, Clone)]
pub struct RevealCounterpartyKeyLinkageArgs {
    /// The public key of the counterparty.
    pub counterparty: PublicKey,
    /// The public key of the verifier.
    pub verifier: PublicKey,
    /// Whether this is a privileged request.
    pub privileged: Option<bool>,
    /// Reason for privileged access.
    pub privileged_reason: Option<String>,
}

/// Arguments for revealing specific key linkage: the reference's
/// `RevealSpecificKeyLinkageArgs` (`Wallet.interfaces.ts:708-714` at
/// `ts-stack@edf6e03`, `:735-741` at `57c5f130`).
///
/// The one declaration of the name (#843): [`WalletInterface`] and
/// [`ProtoWallet`](crate::wallet::ProtoWallet)'s own method take it.
#[derive(Debug, Clone)]
pub struct RevealSpecificKeyLinkageArgs {
    /// The counterparty involved in the linkage.
    pub counterparty: Counterparty,
    /// The public key of the verifier.
    pub verifier: PublicKey,
    /// The protocol ID for the linkage.
    pub protocol_id: Protocol,
    /// The key ID for the linkage.
    pub key_id: String,
    /// Whether this is a privileged request.
    pub privileged: Option<bool>,
    /// Reason for privileged access.
    pub privileged_reason: Option<String>,
}

impl RevealCounterpartyKeyLinkageArgs {
    /// The arguments for a counterparty and a verifier, not privileged.
    #[must_use]
    pub fn new(counterparty: PublicKey, verifier: PublicKey) -> Self {
        Self {
            counterparty,
            verifier,
            privileged: None,
            privileged_reason: None,
        }
    }
}

impl RevealSpecificKeyLinkageArgs {
    /// The arguments for a counterparty, a verifier, a protocol and a key
    /// ID, not privileged.
    pub fn new(
        counterparty: Counterparty,
        verifier: PublicKey,
        protocol_id: Protocol,
        key_id: impl Into<String>,
    ) -> Self {
        Self {
            counterparty,
            verifier,
            protocol_id,
            key_id: key_id.into(),
            privileged: None,
            privileged_reason: None,
        }
    }
}

/// The `WalletInterface` trait defines all 28 wallet operations.
///
/// This trait is designed to be API-compatible with the TypeScript SDK's `WalletInterface`.
/// Implementations can support all methods (full wallet) or a subset (crypto-only wallet).
///
/// # Method Categories
///
/// **Key Operations (8 methods):**
/// - `get_public_key`, `encrypt`, `decrypt`, `create_hmac`, `verify_hmac`
/// - `create_signature`, `verify_signature`
/// - `reveal_counterparty_key_linkage`, `reveal_specific_key_linkage`
///
/// **Action Operations (5 methods):**
/// - `create_action`, `sign_action`, `abort_action`, `list_actions`, `internalize_action`
///
/// **Output Operations (2 methods):**
/// - `list_outputs`, `relinquish_output`
///
/// **Certificate Operations (4 methods):**
/// - `acquire_certificate`, `list_certificates`, `prove_certificate`, `relinquish_certificate`
///
/// **Discovery Operations (2 methods):**
/// - `discover_by_identity_key`, `discover_by_attributes`
///
/// **Chain/Status Operations (5 methods):**
/// - `is_authenticated`, `wait_for_authentication`, `get_height`, `get_header_for_height`
/// - `get_network`, `get_version`
///
/// # The originator
///
/// Every method takes `originator: Option<&str>`, the reference's optional
/// `originator?` (`Wallet.interfaces.ts`, 28 sites; bsv-rs#329): `None` is an
/// absent originator, which the reference's `validateOriginator` accepts, and
/// `Some("")` an empty one, which it refuses; a caller passes `None` when it
/// has no originator configured, and nothing in process maps one to the
/// other. The binary wire has one form for both, the length-0 originator,
/// read back as `None`.
///
/// # A call a wallet does not serve
///
/// An implementation that does not serve a call answers the typed refusal
/// of the reference's class for it, `WERR_NOT_IMPLEMENTED`
/// (`packages/wallet/wallet-toolbox/src/sdk/WERR_errors.ts:8` at
/// `ts-stack@11faa7d1`), with words of its own that name the call:
///
/// ```
/// use bsv_rs::{Error, WalletRefusalClass};
///
/// fn list_outputs_is_not_served<T>() -> bsv_rs::Result<T> {
///     Err(Error::WalletRefusal {
///         class: WalletRefusalClass::NotImplemented,
///         message: "listOutputs is not served by this wallet".to_string(),
///     })
/// }
///
/// // A caller tells "not served" from a fault by the class, never the text:
/// let answer = list_outputs_is_not_served::<()>();
/// assert!(matches!(
///     answer,
///     Err(Error::WalletRefusal { class: WalletRefusalClass::NotImplemented, .. })
/// ));
/// ```
///
/// [`ProtoWallet`](crate::wallet::ProtoWallet) answers so for the fourteen
/// calls it does not serve (#843; `Error::WalletError(String)` until then,
/// which a caller could only tell from a fault by comparing its text). The
/// class has no SDK code, so [`WalletWireProcessor`](crate::wallet::wire::WalletWireProcessor)
/// frames it as it frames any error without one: code 1, `Wallet operation
/// failed`, the words kept off the wire, and a
/// [`WalletWireTransceiver`](crate::wallet::wire::WalletWireTransceiver) reads
/// that frame as `Error::WalletError`: the class is read in process, or from
/// an HTTP JSON body naming it, never across the binary wire. `Error::WalletError`
/// stays the answer for a failure that has no class.
///
/// # Errors
///
/// Each method returns its implementor's own refusals, and a call the
/// implementor does not serve answers
/// [`Error::WalletRefusal`](crate::Error::WalletRefusal) of class
/// `NotImplemented`, as said above. This crate's implementors,
/// [`ProtoWallet`](crate::wallet::ProtoWallet),
/// [`WalletClient`](crate::wallet::WalletClient), the HTTP JSON substrate
/// and [`WalletWireTransceiver`](crate::wallet::wire::WalletWireTransceiver),
/// return what their own docs state for the call.
#[async_trait]
pub trait WalletInterface: Send + Sync {
    // =========================================================================
    // Key Operations
    // =========================================================================

    /// Retrieves a derived or identity public key.
    ///
    /// # Errors
    ///
    /// The implementor's refusal of the call, as the trait's `# Errors` says.
    /// [`ProtoWallet`](crate::wallet::ProtoWallet) returns what
    /// [`ProtoWallet::get_public_key`](crate::wallet::ProtoWallet::get_public_key) states;
    /// [`WalletClient`](crate::wallet::WalletClient) returns the errors every call
    /// of it shares, listed on the type.
    async fn get_public_key(
        &self,
        args: GetPublicKeyArgs,
        originator: Option<&str>,
    ) -> Result<GetPublicKeyResult>;

    /// Encrypts plaintext data using derived keys.
    ///
    /// # Errors
    ///
    /// The implementor's refusal of the call, as the trait's `# Errors` says.
    /// [`ProtoWallet`](crate::wallet::ProtoWallet) returns what
    /// [`ProtoWallet::encrypt`](crate::wallet::ProtoWallet::encrypt) states;
    /// [`WalletClient`](crate::wallet::WalletClient) returns the errors every call
    /// of it shares, listed on the type.
    async fn encrypt(&self, args: EncryptArgs, originator: Option<&str>) -> Result<EncryptResult>;

    /// Decrypts ciphertext using derived keys.
    ///
    /// # Errors
    ///
    /// The implementor's refusal of the call, as the trait's `# Errors` says.
    /// [`ProtoWallet`](crate::wallet::ProtoWallet) returns what
    /// [`ProtoWallet::decrypt`](crate::wallet::ProtoWallet::decrypt) states;
    /// [`WalletClient`](crate::wallet::WalletClient) returns the errors every call
    /// of it shares, listed on the type.
    async fn decrypt(&self, args: DecryptArgs, originator: Option<&str>) -> Result<DecryptResult>;

    /// Creates an HMAC for the provided data.
    ///
    /// # Errors
    ///
    /// The implementor's refusal of the call, as the trait's `# Errors` says.
    /// [`ProtoWallet`](crate::wallet::ProtoWallet) returns what
    /// [`ProtoWallet::create_hmac`](crate::wallet::ProtoWallet::create_hmac) states;
    /// [`WalletClient`](crate::wallet::WalletClient) returns the errors every call
    /// of it shares, listed on the type.
    async fn create_hmac(
        &self,
        args: CreateHmacArgs,
        originator: Option<&str>,
    ) -> Result<CreateHmacResult>;

    /// Verifies an HMAC for the provided data.
    ///
    /// # Errors
    ///
    /// The implementor's refusal of the call, as the trait's `# Errors` says.
    /// [`ProtoWallet`](crate::wallet::ProtoWallet) returns what
    /// [`ProtoWallet::verify_hmac`](crate::wallet::ProtoWallet::verify_hmac) states;
    /// [`WalletClient`](crate::wallet::WalletClient) returns the errors every call
    /// of it shares, listed on the type.
    async fn verify_hmac(
        &self,
        args: VerifyHmacArgs,
        originator: Option<&str>,
    ) -> Result<VerifyHmacResult>;

    /// Creates a digital signature.
    ///
    /// # Errors
    ///
    /// The implementor's refusal of the call, as the trait's `# Errors` says.
    /// [`ProtoWallet`](crate::wallet::ProtoWallet) returns what
    /// [`ProtoWallet::create_signature`](crate::wallet::ProtoWallet::create_signature) states;
    /// [`WalletClient`](crate::wallet::WalletClient) returns the errors every call
    /// of it shares, listed on the type.
    async fn create_signature(
        &self,
        args: CreateSignatureArgs,
        originator: Option<&str>,
    ) -> Result<CreateSignatureResult>;

    /// Verifies a digital signature.
    ///
    /// # Errors
    ///
    /// The implementor's refusal of the call, as the trait's `# Errors` says.
    /// [`ProtoWallet`](crate::wallet::ProtoWallet) returns what
    /// [`ProtoWallet::verify_signature`](crate::wallet::ProtoWallet::verify_signature) states;
    /// [`WalletClient`](crate::wallet::WalletClient) returns the errors every call
    /// of it shares, listed on the type.
    async fn verify_signature(
        &self,
        args: VerifySignatureArgs,
        originator: Option<&str>,
    ) -> Result<VerifySignatureResult>;

    /// Reveals the key linkage between self and a counterparty to a verifier.
    ///
    /// # Errors
    ///
    /// The implementor's refusal of the call, as the trait's `# Errors` says.
    /// [`ProtoWallet`](crate::wallet::ProtoWallet) returns what
    /// [`ProtoWallet::reveal_counterparty_key_linkage`](crate::wallet::ProtoWallet::reveal_counterparty_key_linkage) states;
    /// [`WalletClient`](crate::wallet::WalletClient) returns the errors every call
    /// of it shares, listed on the type.
    async fn reveal_counterparty_key_linkage(
        &self,
        args: RevealCounterpartyKeyLinkageArgs,
        originator: Option<&str>,
    ) -> Result<RevealCounterpartyKeyLinkageResult>;

    /// Reveals a specific key linkage to a verifier.
    ///
    /// # Errors
    ///
    /// The implementor's refusal of the call, as the trait's `# Errors` says.
    /// [`ProtoWallet`](crate::wallet::ProtoWallet) returns what
    /// [`ProtoWallet::reveal_specific_key_linkage`](crate::wallet::ProtoWallet::reveal_specific_key_linkage) states;
    /// [`WalletClient`](crate::wallet::WalletClient) returns the errors every call
    /// of it shares, listed on the type.
    async fn reveal_specific_key_linkage(
        &self,
        args: RevealSpecificKeyLinkageArgs,
        originator: Option<&str>,
    ) -> Result<RevealSpecificKeyLinkageResult>;

    // =========================================================================
    // Action Operations
    // =========================================================================

    /// Creates a new Bitcoin transaction.
    ///
    /// # Errors
    ///
    /// [`Error::WalletRefusal`](crate::Error::WalletRefusal) of class
    /// `NotImplemented` from an implementor that does not serve the call, as
    /// [`ProtoWallet`](crate::wallet::ProtoWallet) answers it; otherwise the
    /// implementor's own refusal, as the trait's `# Errors` says.
    /// [`WalletClient`](crate::wallet::WalletClient) returns the errors every call
    /// of it shares, listed on the type.
    async fn create_action(
        &self,
        args: CreateActionArgs,
        originator: Option<&str>,
    ) -> Result<CreateActionResult>;

    /// Signs a transaction previously created using `create_action`.
    ///
    /// # Errors
    ///
    /// [`Error::WalletRefusal`](crate::Error::WalletRefusal) of class
    /// `NotImplemented` from an implementor that does not serve the call, as
    /// [`ProtoWallet`](crate::wallet::ProtoWallet) answers it; otherwise the
    /// implementor's own refusal, as the trait's `# Errors` says.
    /// [`WalletClient`](crate::wallet::WalletClient) returns the errors every call
    /// of it shares, listed on the type.
    async fn sign_action(
        &self,
        args: SignActionArgs,
        originator: Option<&str>,
    ) -> Result<SignActionResult>;

    /// Aborts a transaction that is in progress.
    ///
    /// # Errors
    ///
    /// [`Error::WalletRefusal`](crate::Error::WalletRefusal) of class
    /// `NotImplemented` from an implementor that does not serve the call, as
    /// [`ProtoWallet`](crate::wallet::ProtoWallet) answers it; otherwise the
    /// implementor's own refusal, as the trait's `# Errors` says.
    /// [`WalletClient`](crate::wallet::WalletClient) returns the errors every call
    /// of it shares, listed on the type.
    async fn abort_action(
        &self,
        args: AbortActionArgs,
        originator: Option<&str>,
    ) -> Result<AbortActionResult>;

    /// Lists all transactions matching the specified labels.
    ///
    /// # Errors
    ///
    /// [`Error::WalletRefusal`](crate::Error::WalletRefusal) of class
    /// `NotImplemented` from an implementor that does not serve the call, as
    /// [`ProtoWallet`](crate::wallet::ProtoWallet) answers it; otherwise the
    /// implementor's own refusal, as the trait's `# Errors` says.
    /// [`WalletClient`](crate::wallet::WalletClient) returns the errors every call
    /// of it shares, listed on the type.
    async fn list_actions(
        &self,
        args: ListActionsArgs,
        originator: Option<&str>,
    ) -> Result<ListActionsResult>;

    /// Submits a transaction to be internalized.
    ///
    /// # Errors
    ///
    /// [`Error::WalletRefusal`](crate::Error::WalletRefusal) of class
    /// `NotImplemented` from an implementor that does not serve the call, as
    /// [`ProtoWallet`](crate::wallet::ProtoWallet) answers it; otherwise the
    /// implementor's own refusal, as the trait's `# Errors` says.
    /// [`WalletClient`](crate::wallet::WalletClient) returns the errors every call
    /// of it shares, listed on the type.
    async fn internalize_action(
        &self,
        args: InternalizeActionArgs,
        originator: Option<&str>,
    ) -> Result<InternalizeActionResult>;

    // =========================================================================
    // Output Operations
    // =========================================================================

    /// Lists spendable outputs in a basket.
    ///
    /// # Errors
    ///
    /// [`Error::WalletRefusal`](crate::Error::WalletRefusal) of class
    /// `NotImplemented` from an implementor that does not serve the call, as
    /// [`ProtoWallet`](crate::wallet::ProtoWallet) answers it; otherwise the
    /// implementor's own refusal, as the trait's `# Errors` says.
    /// [`WalletClient`](crate::wallet::WalletClient) returns the errors every call
    /// of it shares, listed on the type.
    async fn list_outputs(
        &self,
        args: ListOutputsArgs,
        originator: Option<&str>,
    ) -> Result<ListOutputsResult>;

    /// Relinquishes an output from a basket.
    ///
    /// # Errors
    ///
    /// [`Error::WalletRefusal`](crate::Error::WalletRefusal) of class
    /// `NotImplemented` from an implementor that does not serve the call, as
    /// [`ProtoWallet`](crate::wallet::ProtoWallet) answers it; otherwise the
    /// implementor's own refusal, as the trait's `# Errors` says.
    /// [`WalletClient`](crate::wallet::WalletClient) returns the errors every call
    /// of it shares, listed on the type.
    async fn relinquish_output(
        &self,
        args: RelinquishOutputArgs,
        originator: Option<&str>,
    ) -> Result<RelinquishOutputResult>;

    // =========================================================================
    // Certificate Operations
    // =========================================================================

    /// Acquires an identity certificate.
    ///
    /// # Errors
    ///
    /// [`Error::WalletRefusal`](crate::Error::WalletRefusal) of class
    /// `NotImplemented` from an implementor that does not serve the call, as
    /// [`ProtoWallet`](crate::wallet::ProtoWallet) answers it; otherwise the
    /// implementor's own refusal, as the trait's `# Errors` says.
    /// [`WalletClient`](crate::wallet::WalletClient) returns the errors every call
    /// of it shares, listed on the type.
    async fn acquire_certificate(
        &self,
        args: AcquireCertificateArgs,
        originator: Option<&str>,
    ) -> Result<WalletCertificate>;

    /// Lists identity certificates.
    ///
    /// # Errors
    ///
    /// [`Error::WalletRefusal`](crate::Error::WalletRefusal) of class
    /// `NotImplemented` from an implementor that does not serve the call, as
    /// [`ProtoWallet`](crate::wallet::ProtoWallet) answers it; otherwise the
    /// implementor's own refusal, as the trait's `# Errors` says.
    /// [`WalletClient`](crate::wallet::WalletClient) returns the errors every call
    /// of it shares, listed on the type.
    async fn list_certificates(
        &self,
        args: ListCertificatesArgs,
        originator: Option<&str>,
    ) -> Result<ListCertificatesResult>;

    /// Proves select fields of an identity certificate.
    ///
    /// # Errors
    ///
    /// [`Error::WalletRefusal`](crate::Error::WalletRefusal) of class
    /// `NotImplemented` from an implementor that does not serve the call, as
    /// [`ProtoWallet`](crate::wallet::ProtoWallet) answers it; otherwise the
    /// implementor's own refusal, as the trait's `# Errors` says.
    /// [`WalletClient`](crate::wallet::WalletClient) returns the errors every call
    /// of it shares, listed on the type.
    async fn prove_certificate(
        &self,
        args: ProveCertificateArgs,
        originator: Option<&str>,
    ) -> Result<ProveCertificateResult>;

    /// Relinquishes an identity certificate.
    ///
    /// # Errors
    ///
    /// [`Error::WalletRefusal`](crate::Error::WalletRefusal) of class
    /// `NotImplemented` from an implementor that does not serve the call, as
    /// [`ProtoWallet`](crate::wallet::ProtoWallet) answers it; otherwise the
    /// implementor's own refusal, as the trait's `# Errors` says.
    /// [`WalletClient`](crate::wallet::WalletClient) returns the errors every call
    /// of it shares, listed on the type.
    async fn relinquish_certificate(
        &self,
        args: RelinquishCertificateArgs,
        originator: Option<&str>,
    ) -> Result<RelinquishCertificateResult>;

    // =========================================================================
    // Discovery Operations
    // =========================================================================

    /// Discovers certificates by identity key.
    ///
    /// # Errors
    ///
    /// [`Error::WalletRefusal`](crate::Error::WalletRefusal) of class
    /// `NotImplemented` from an implementor that does not serve the call, as
    /// [`ProtoWallet`](crate::wallet::ProtoWallet) answers it; otherwise the
    /// implementor's own refusal, as the trait's `# Errors` says.
    /// [`WalletClient`](crate::wallet::WalletClient) returns the errors every call
    /// of it shares, listed on the type.
    async fn discover_by_identity_key(
        &self,
        args: DiscoverByIdentityKeyArgs,
        originator: Option<&str>,
    ) -> Result<DiscoverCertificatesResult>;

    /// Discovers certificates by attributes.
    ///
    /// # Errors
    ///
    /// [`Error::WalletRefusal`](crate::Error::WalletRefusal) of class
    /// `NotImplemented` from an implementor that does not serve the call, as
    /// [`ProtoWallet`](crate::wallet::ProtoWallet) answers it; otherwise the
    /// implementor's own refusal, as the trait's `# Errors` says.
    /// [`WalletClient`](crate::wallet::WalletClient) returns the errors every call
    /// of it shares, listed on the type.
    async fn discover_by_attributes(
        &self,
        args: DiscoverByAttributesArgs,
        originator: Option<&str>,
    ) -> Result<DiscoverCertificatesResult>;

    // =========================================================================
    // Chain/Status Operations
    // =========================================================================

    /// Checks if the user is authenticated.
    ///
    /// # Errors
    ///
    /// The implementor's own refusal, as the trait's `# Errors` says;
    /// [`ProtoWallet`](crate::wallet::ProtoWallet) answers this call without one.
    /// [`WalletClient`](crate::wallet::WalletClient) returns the errors every call
    /// of it shares, listed on the type.
    async fn is_authenticated(&self, originator: Option<&str>) -> Result<AuthenticatedResult>;

    /// Waits until the user is authenticated.
    ///
    /// # Errors
    ///
    /// The implementor's own refusal, as the trait's `# Errors` says;
    /// [`ProtoWallet`](crate::wallet::ProtoWallet) answers this call without one.
    /// [`WalletClient`](crate::wallet::WalletClient) returns the errors every call
    /// of it shares, listed on the type.
    async fn wait_for_authentication(
        &self,
        originator: Option<&str>,
    ) -> Result<AuthenticatedResult>;

    /// Gets the current blockchain height.
    ///
    /// # Errors
    ///
    /// The implementor's own refusal, as the trait's `# Errors` says;
    /// [`ProtoWallet`](crate::wallet::ProtoWallet) answers this call without one.
    /// [`WalletClient`](crate::wallet::WalletClient) returns the errors every call
    /// of it shares, listed on the type.
    async fn get_height(&self, originator: Option<&str>) -> Result<GetHeightResult>;

    /// Gets the block header at a specific height.
    ///
    /// # Errors
    ///
    /// [`Error::WalletRefusal`](crate::Error::WalletRefusal) of class
    /// `NotImplemented` from an implementor that does not serve the call, as
    /// [`ProtoWallet`](crate::wallet::ProtoWallet) answers it; otherwise the
    /// implementor's own refusal, as the trait's `# Errors` says.
    /// [`WalletClient`](crate::wallet::WalletClient) returns the errors every call
    /// of it shares, listed on the type.
    async fn get_header_for_height(
        &self,
        args: GetHeaderArgs,
        originator: Option<&str>,
    ) -> Result<GetHeaderResult>;

    /// Gets the Bitcoin network (mainnet or testnet).
    ///
    /// # Errors
    ///
    /// The implementor's own refusal, as the trait's `# Errors` says;
    /// [`ProtoWallet`](crate::wallet::ProtoWallet) answers this call without one.
    /// [`WalletClient`](crate::wallet::WalletClient) returns the errors every call
    /// of it shares, listed on the type.
    async fn get_network(&self, originator: Option<&str>) -> Result<GetNetworkResult>;

    /// Gets the wallet version string.
    ///
    /// # Errors
    ///
    /// The implementor's own refusal, as the trait's `# Errors` says;
    /// [`ProtoWallet`](crate::wallet::ProtoWallet) answers this call without one.
    /// [`WalletClient`](crate::wallet::WalletClient) returns the errors every call
    /// of it shares, listed on the type.
    async fn get_version(&self, originator: Option<&str>) -> Result<GetVersionResult>;
}

/// Marker trait for wallets that support crypto-only operations.
///
/// Crypto-only wallets implement key derivation, signing, encryption, and HMAC
/// operations but do not support transaction creation, UTXO management, or
/// certificate storage.
pub trait CryptoWallet: WalletInterface {}

/// Marker trait for full wallet implementations.
///
/// Full wallets support all 28 `WalletInterface` methods including:
/// - UTXO storage and management
/// - Transaction history tracking
/// - Certificate storage
/// - Block header storage/fetching
pub trait FullWallet: WalletInterface {}
