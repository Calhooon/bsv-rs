//! Identity client for discovering and revealing user identities.
//!
//! The [`IdentityClient`] provides methods for:
//! - Publicly revealing certificate attributes on-chain
//! - Resolving identities by key or attributes
//! - Discovering certificates for an identity
//! - Managing personal contacts

use crate::auth::certificates::Certificate;
use crate::auth::VerifiableCertificate;
use crate::overlay::{
    LookupAnswer, LookupQuestion, LookupResolver, OutputListItem, OverlayBroadcastFacilitator,
    TopicBroadcaster, TopicBroadcasterConfig,
};
use crate::primitives::PrivateKey;
use crate::script::templates::PushDrop;
use crate::transaction::{Broadcaster, Transaction};
use crate::wallet::{
    CreateActionArgs, CreateActionOptions, CreateActionOutput, ProtoWallet, ProveCertificateArgs,
    WalletCertificate, WalletInterface,
};
use crate::{Error, Result};
use std::fmt;

use super::badge;
use super::contacts::ContactsManager;
use super::types::{
    CertificateFieldNameUnder50Bytes, Contact, ContactsManagerConfig, DefaultIdentityValues,
    DisplayableIdentity, IdentityClientConfig, IdentityQuery, IdentityResolutionResult,
    KnownCertificateType, RevealedCertificate, StaticAvatarUrls, DEFAULT_SOCIALCERT_CERTIFIER,
};
use crate::wallet::{IdentityCertificate, IdentityCertifier};

use super::{client_attributes, display_validation, evidence, query_bounds};
use crate::primitives::{SeededHashMap, SeededIndexMap};
use std::iter::once;
use std::sync::Arc;

/// Client for identity discovery and management.
///
/// The `IdentityClient` enables users to:
/// - Publicly reveal certificate attributes on the overlay network
/// - Resolve identities by identity key
/// - Resolve identities by attribute values (email, phone, etc.)
/// - Discover certificates associated with an identity
/// - Manage personal contacts
///
/// # Example
///
/// ```rust,ignore
/// use bsv_rs::identity::{IdentityClient, IdentityClientConfig};
/// use bsv_rs::wallet::ProtoWallet;
///
/// let wallet = ProtoWallet::new(None);
/// let client = IdentityClient::new(wallet, IdentityClientConfig::default());
///
/// // Resolve the identities of a key
/// let identities = client.resolve_by_identity_key("02abc123...", true).await?;
/// ```
pub struct IdentityClient<W: WalletInterface> {
    wallet: W,
    config: IdentityClientConfig,
    resolver: Arc<LookupResolver>,
    contacts_manager: ContactsManager<W>,
    broadcast_facilitator: Option<Arc<dyn OverlayBroadcastFacilitator>>,
    pub(super) hint_contradictions: super::evidence::HintContradictions,
}

// The configuration; the wallet, the resolver and the contacts are not printed.
impl<W: WalletInterface> fmt::Debug for IdentityClient<W> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentityClient")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl<W: WalletInterface + Clone> IdentityClient<W> {
    /// Create a new `IdentityClient` with the given wallet and configuration.
    ///
    /// The client builds its own resolver. A caller that reads the
    /// resolver's count of lookup outputs whose `txid` hint disagrees with
    /// their transaction (`LookupResolver::txid_hint_contradictions`) builds
    /// the resolver itself and hands it to [`Self::with_resolver`], keeping
    /// its `Arc` (#907).
    pub fn new(wallet: W, config: IdentityClientConfig) -> Self {
        let resolver = Arc::new(LookupResolver::for_preset(
            config.network_preset,
            config.beef_parse_budget.clone(),
        ));
        Self::with_resolver(wallet, config, resolver)
    }

    /// Create an `IdentityClient` with a custom resolver.
    pub fn with_resolver(
        wallet: W,
        config: IdentityClientConfig,
        resolver: Arc<LookupResolver>,
    ) -> Self {
        let contacts_config = ContactsManagerConfig {
            originator: config.originator.clone(),
            ..Default::default()
        };
        let contacts_manager = ContactsManager::new(wallet.clone(), contacts_config);

        Self {
            wallet,
            config,
            resolver,
            contacts_manager,
            broadcast_facilitator: None,
            hint_contradictions: super::evidence::HintContradictions::default(),
        }
    }

    /// The facilitator the client's `tm_identity` broadcasts go through, in
    /// place of the HTTP one: the [`TopicBroadcasterConfig::facilitator`] of
    /// the revocation's broadcaster (#327) and, since #843, of the
    /// revelation's.
    #[must_use]
    pub fn with_broadcast_facilitator(
        mut self,
        facilitator: Arc<dyn OverlayBroadcastFacilitator>,
    ) -> Self {
        self.broadcast_facilitator = Some(facilitator);
        self
    }

    /// The originator every wallet call carries: the configured one, or none
    /// (`None`), as the reference passes its constructor's (#318, #329;
    /// `IdentityClient.ts:369-377`).
    fn originator(&self) -> Option<&str> {
        self.config.originator.as_deref()
    }

    /// Get the wallet's identity key.
    ///
    /// # Errors
    ///
    /// A wallet error from `get_public_key` is returned as it came.
    pub async fn get_identity_key(&self) -> Result<String> {
        let originator = self.originator();
        let result = self
            .wallet
            .get_public_key(
                crate::wallet::GetPublicKeyArgs {
                    identity_key: true,
                    protocol_id: None,
                    key_id: None,
                    counterparty: None,
                    ..Default::default()
                },
                originator,
            )
            .await?;
        Ok(result.public_key)
    }

    // =========================================================================
    // Public Revelation Methods
    // =========================================================================

    /// Publicly reveals selected fields from a certificate.
    ///
    /// Creates a publicly verifiable certificate with the selected fields revealed,
    /// wraps it in a PushDrop token, and broadcasts it to the overlay network.
    ///
    /// # Arguments
    /// * `certificate` - The certificate to selectively reveal
    /// * `fields_to_reveal` - Field names to include in the public revelation
    ///
    /// # Returns
    /// The overlay broadcaster's own answer, the transaction module's
    /// [`BroadcastResult`](crate::transaction::BroadcastResult) (#843): `Ok(Ok(response))`
    /// a broadcast the overlay took, `Ok(Err(failure))` one it refused, the
    /// failure a returned value with the broadcaster's code and description,
    /// as the reference returns `BroadcastResponse | BroadcastFailure`
    /// (`ts-stack@edf6e03` `IdentityClient.ts:416-419,532-535`). Until #843
    /// this door returned this module's own enum of two records.
    ///
    /// # Errors
    /// - Returns error if certificate has no fields, a name to reveal is
    ///   not one of them, or its signature does not verify, before any
    ///   wallet call (the reference's checks, #307)
    /// - Returns error if transaction creation fails, or createAction
    ///   answers no transaction (`Public reveal failed: failed to create
    ///   action!`, the reference's, #310); a broadcast the overlay refuses
    ///   is `Ok(Err(BroadcastFailure))`, as the reference returns it
    ///
    /// # Example
    /// ```rust,ignore
    /// let result = client.publicly_reveal_attributes(
    ///     certificate,
    ///     vec!["userName".to_string(), "profilePhoto".to_string()]
    /// ).await?;
    /// ```
    pub async fn publicly_reveal_attributes(
        &self,
        certificate: WalletCertificate,
        fields_to_reveal: Vec<CertificateFieldNameUnder50Bytes>,
    ) -> Result<crate::transaction::BroadcastResult> {
        // The reference's checks, the signature last, before any wallet call (#307)
        super::reveal::check_master_certificate(&certificate, &fields_to_reveal)?;

        let originator = self.originator();

        let anyone_verifier = Self::anyone_verifier_key()?;

        // Get keyring for verifier through certificate proving
        let prove_result = self
            .wallet
            .prove_certificate(
                ProveCertificateArgs {
                    certificate: certificate.clone(),
                    fields_to_reveal: fields_to_reveal.clone(),
                    verifier: anyone_verifier.clone(),
                    privileged: None,
                    privileged_reason: None,
                },
                originator,
            )
            .await?;
        let keyring =
            super::reveal::check_keyring(&prove_result.keyring_for_verifier, &fields_to_reveal)?;

        // The PushDrop the subject signs, as the reference's (#310)
        let (level, ref name) = self.config.protocol_id;
        let locking_script = super::reveal::identity_token(
            &self.wallet,
            originator,
            (level, name),
            &self.config.key_id,
            &certificate,
            &keyring,
        )
        .await?;

        // The reference's arguments and no others (`IdentityClient.ts:513-528`,
        // #315): no label, tag, signAndProcess or acceptDelayedBroadcast, so
        // the wallet applies its own defaults
        let create_result = self
            .wallet
            .create_action(self.reveal_action_args(&locking_script), originator)
            .await?;

        let tx = Self::created_transaction(create_result)?;

        // Create the broadcaster for tm_identity topic (its facilitator the
        // client's own when one was set, as the revocation's is)
        let broadcaster =
            TopicBroadcaster::new(vec!["tm_identity".to_string()], self.reveal_broadcaster())?;

        // The broadcaster's answer as it came: a failure the overlay answers
        // is a returned value (`IdentityClient.ts:535`)
        Ok(broadcaster.broadcast(&tx).await)
    }

    /// The "anyone" verifier's public key, the key of the scalar 1.
    fn anyone_verifier_key() -> Result<String> {
        // Create the "anyone" verifier public key (using scalar 1)
        // This allows anyone to decrypt the revealed fields
        let mut scalar = [0u8; 32];
        scalar[31] = 1;
        let anyone_verifier = PrivateKey::from_bytes(&scalar)?.public_key().to_hex();
        Ok(anyone_verifier)
    }

    /// The revelation's createAction arguments: one output of the token's
    /// locking script and amount, outputs kept in order.
    fn reveal_action_args(
        &self,
        locking_script: &crate::script::LockingScript,
    ) -> CreateActionArgs {
        CreateActionArgs {
            description: "Create a new Identity Token".to_string(),
            input_beef: None,
            inputs: None,
            outputs: Some(vec![CreateActionOutput {
                locking_script: locking_script.to_binary(),
                satoshis: self.config.token_amount,
                output_description: "Identity Token".to_string(),
                basket: None,
                custom_instructions: None,
                tags: None,
            }]),
            lock_time: None,
            version: None,
            labels: None,
            options: Some(CreateActionOptions {
                randomize_outputs: Some(false),
                ..Default::default()
            }),
        }
    }

    /// The transaction createAction answered, read from its Atomic BEEF.
    fn created_transaction(
        create_result: crate::wallet::CreateActionResult,
    ) -> Result<Transaction> {
        // The reference throws when createAction answers no transaction
        // (`IdentityClient.ts:537`, #310)
        let tx_bytes = create_result.tx.ok_or_else(|| {
            Error::IdentityError("Public reveal failed: failed to create action!".to_string())
        })?;

        // Parse the transaction from atomic BEEF
        let tx = Transaction::from_atomic_beef(&tx_bytes).map_err(|e| {
            Error::IdentityError(format!("Failed to parse transaction from BEEF: {e}"))
        })?;
        Ok(tx)
    }

    /// The revelation's broadcaster configuration: the client's network,
    /// its broadcast facilitator and its parse budget (bsv-rs#1390).
    fn reveal_broadcaster(&self) -> TopicBroadcasterConfig {
        TopicBroadcasterConfig {
            network_preset: self.config.network_preset,
            facilitator: self.broadcast_facilitator.clone(),
            beef_parse_budget: self.config.beef_parse_budget.clone(),
            ..Default::default()
        }
    }

    /// Simplified version of `publicly_reveal_attributes` that returns only the transaction ID.
    ///
    /// go-sdk's `PubliclyRevealAttributesSimple` (`identity/client.go:218` at
    /// `2ca481c`); the reference has no such door.
    ///
    /// # Returns
    /// The broadcast transaction's id on success (a [`Txid`](crate::transaction::Txid)
    /// since #843, its text until then), or error on failure
    ///
    /// # Errors
    ///
    /// Every error of `publicly_reveal_attributes` is returned as it came; a
    /// broadcast the overlay refuses is `Error::IdentityError`, `Broadcast
    /// failed: <description>`, the failure's description.
    pub async fn publicly_reveal_attributes_simple(
        &self,
        certificate: WalletCertificate,
        fields_to_reveal: Vec<CertificateFieldNameUnder50Bytes>,
    ) -> Result<crate::transaction::Txid> {
        let result = self
            .publicly_reveal_attributes(certificate, fields_to_reveal)
            .await?;

        match result {
            Ok(success) => Ok(success.txid),
            Err(failure) => Err(Error::IdentityError(format!(
                "Broadcast failed: {}",
                failure.description
            ))),
        }
    }

    /// Revokes a previously published certificate revelation, as the
    /// reference's `revokeCertificateRevelation` does (`ts-stack@edf6e03`
    /// `IdentityClient.ts:705-950`; #327, the steps in `revoke.rs`): the
    /// serial number read as base64 of 32 bytes; the identity key and the
    /// revelation key; the `ls_identity` lookup (`Failed to get lookup
    /// result` for no output, at most 10000 outputs and 16 MiB of BEEF);
    /// each output's token authenticated (the subject, the serial number,
    /// the certificate's and the token's signatures), none: `No
    /// authenticated revelation output matches the requested
    /// certificate.`; every authenticated output spent at its own index on
    /// `tm_identity`, the action aborted when signing or broadcasting fails,
    /// and the spend retried on a wallet's double-spend evidence
    /// ([`Error::WalletReviewActions`]) after the competing transactions are
    /// broadcast, at most five attempts.
    ///
    /// # Errors
    ///
    /// `Error::WalletRefusal` of class `InvalidParameter` when `serial_number`
    /// is not base64 of 32 bytes, before any wallet call. The lookup's own
    /// errors (`Error::OverlayError` when no host can be asked) and the
    /// wallet's `get_public_key`, `create_action`, `create_signature` and
    /// `sign_action` errors are returned as they came, a double-spend failure
    /// after the last attempt among them; a transaction the wallet answers that
    /// does not read as Atomic BEEF fails with the BEEF reader's error.
    /// `Error::IdentityError` in the reference's words for no
    /// output list or one past its bounds, no authenticated output, a signed
    /// transaction that does not match the signable one, or a refused
    /// broadcast.
    ///
    /// # Example
    /// ```rust,ignore
    /// client.revoke_certificate_revelation("abc123...").await?;
    /// ```
    pub async fn revoke_certificate_revelation(&self, serial_number: &str) -> Result<()> {
        super::revoke::Revocation {
            wallet: &self.wallet,
            originator: self.originator(),
            config: &self.config,
            resolver: &self.resolver,
            facilitator: self.broadcast_facilitator.clone(),
        }
        .run(serial_number)
        .await
    }

    // =========================================================================
    // Contact Management Methods
    // =========================================================================

    /// Get all contacts.
    ///
    /// # Arguments
    /// * `force_refresh` - Whether to bypass cache and reload from storage
    ///
    /// # Errors
    ///
    /// When the basket is listed (a cold cache or `force_refresh`), a wallet
    /// error from `list_outputs` is returned as it came, and a listing of
    /// more than 1000 outputs is `Error::IdentityError`.
    pub async fn get_contacts(&self, force_refresh: bool) -> Result<Vec<Contact>> {
        self.contacts_manager
            .list_contacts_with_refresh(force_refresh)
            .await
    }

    /// Get a contact by identity key; a text that is no canonical
    /// compressed key is refused, as `ContactsManager::get_contact` refuses
    /// it (#959).
    ///
    /// # Errors
    /// `IdentityError` in `validateIdentityKey`'s words for a text that is
    /// no canonical compressed key; a failed cold listing as it came.
    pub async fn get_contact(&self, identity_key: &str) -> Result<Option<Contact>> {
        self.contacts_manager.get_contact(identity_key).await
    }

    /// Save or update a contact.
    ///
    /// # Arguments
    /// * `identity` - The displayable identity to save
    /// * `metadata` - Optional metadata to store with the contact
    ///
    /// # Errors
    ///
    /// The errors of `ContactsManager::add_contact`: `Error::IdentityError`
    /// for a record the reference's `validateContact` refuses, before any
    /// wallet call, or a listed output that does not authenticate
    /// (`Error::BeefResourceLimit` where its read passes the configured parse
    /// budget); `Error::CryptoError` when the random source fails for a new
    /// key ID; every wallet failure (the cold listing, the tag's HMAC, the
    /// tagged listing, the encryption and lock, the create or the update) as
    /// it came.
    pub async fn save_contact(
        &self,
        identity: DisplayableIdentity,
        metadata: Option<serde_json::Value>,
    ) -> Result<()> {
        let mut contact = Contact::from_identity(identity);
        contact.metadata = metadata;
        self.contacts_manager.add_contact(contact).await
    }

    /// Remove a contact.
    ///
    /// # Errors
    ///
    /// The errors of `ContactsManager::remove_contact`: `Error::IdentityError`
    /// for a key that is no canonical compressed key, or `Unable to
    /// authenticate or remove a contact output` when a listed output does not
    /// authenticate or its spend fails (`Error::BeefResourceLimit` where its
    /// read passes the configured parse budget); the wallet's HMAC or listing
    /// error as it came.
    pub async fn remove_contact(&self, identity_key: &str) -> Result<()> {
        self.contacts_manager.remove_contact(identity_key).await
    }
}

/// Whether `subject` is the asked key, both lower-cased as the reference's
/// `filterCertificatesByIdentityKey` compares (`identityUtils.ts:247-255`,
/// `Wallet.ts:1012`): the one rule of the three by-key doors (#737, #739).
pub(super) fn is_asked_subject(subject: &crate::primitives::PublicKey, identity_key: &str) -> bool {
    subject.to_hex() == identity_key.to_lowercase()
}

/// The two `ls_identity` parsers' decode site: lock-before alone, as the
/// reference's `PushDrop.decode` at its default position reads a revelation
/// token (`ts-stack@edf6e03` `IdentityClient.ts:773`, #537). The token check
/// after it (#544, `is_canonical_signed_pushdrop`) also refuses every
/// lock-after layout, so the position is pinned here, at the call (#744).
fn decode_token(script: &crate::script::LockingScript) -> Option<PushDrop> {
    PushDrop::decode_before(script).ok()
}

#[path = "client_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "client_field_value_261_tests.rs"]
mod field_value_261_tests;

#[path = "client_token.rs"]
mod token;

#[cfg(test)]
#[path = "client_decode_token_744_tests.rs"]
mod decode_token_744_tests;

#[path = "client_record.rs"]
pub(super) mod record;

#[path = "client_trust.rs"]
mod trust;

#[path = "client_door_args.rs"]
mod door_args;

#[path = "client_display.rs"]
mod display;

#[path = "client_lookup.rs"]
mod lookup;

#[cfg(any(test, feature = "internal-test-doors"))]
#[path = "client_lookup_door.rs"]
pub(super) mod lookup_door;
