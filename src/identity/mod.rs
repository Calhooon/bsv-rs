//! # Identity Module
//!
//! Certificate-based identity resolution and discovery for BSV.
//!
//! ## Overview
//!
//! This module provides identity discovery and management via certificates.
//! Users can:
//! - **Reveal attributes**: Publicly reveal certificate fields on-chain
//! - **Resolve identities**: Find identities by key or attributes
//! - **Manage contacts**: Store and search personal contacts
//!
//! ## Components
//!
//! - [`IdentityClient`] - Main client for identity operations
//! - [`ContactsManager`] - Encrypted contact storage
//! - [`DisplayableIdentity`] - User-displayable identity representation
//! - [`KnownCertificateType`] - Predefined certificate types
//!
//! ## Known Certificate Types
//!
//! | Type | Description | Key Fields |
//! |------|-------------|------------|
//! | IdentiCert | Government ID | firstName, lastName, profilePhoto |
//! | DiscordCert | Discord account | userName, profilePhoto |
//! | PhoneCert | Phone number | phoneNumber |
//! | XCert | X/Twitter account | userName, profilePhoto |
//! | Registrant | Entity registration | name, icon |
//! | EmailCert | Email address | email |
//! | Anyone | Permissionless | (none) |
//! | Self | Self-issued | (none) |
//! | CoolCert | Demo certificate | cool |
//!
//! ## Example
//!
//! ```rust,ignore
//! use bsv_rs::identity::{IdentityClient, IdentityClientConfig};
//! use bsv_rs::wallet::ProtoWallet;
//!
//! // Create client
//! let wallet = ProtoWallet::new(None);
//! let config = IdentityClientConfig::default().with_originator("myapp.com");
//! let client = IdentityClient::new(wallet, config);
//!
//! // Resolve an identity: every admitted one, in the answer's order at the parser's one trust (#737)
//! if let Some(identity) = client.resolve_by_identity_key("02abc123...", false).await?.first() {
//!     println!("Found: {} ({})", identity.name, identity.abbreviated_key);
//! }
//!
//! // Search by attribute
//! let mut attrs = indexmap::IndexMap::new();
//! attrs.insert("email".to_string(), "user@example.com".to_string());
//! let identities = client.resolve_by_attributes(attrs).await?;
//!
//! // Manage contacts
//! let contacts = client.get_contacts(false).await?;
//! client.save_contact(identity, None).await?;
//! ```
//!
//! ## Integration with Auth Module
//!
//! The identity module uses [`VerifiableCertificate`](crate::auth::VerifiableCertificate)
//! from the auth module for certificate handling. Certificates are created and
//! signed using the auth module's certificate infrastructure.
//!
//! ## Integration with Overlay Module
//!
//! Identity resolution uses the overlay network:
//! - **`ls_identity`** - Lookup service for identity queries
//! - **`tm_identity`** - Topic for broadcasting identity revelations
//!
//! ## Cross-SDK Compatibility
//!
//! This module maintains API compatibility with:
//! - [TypeScript SDK](https://github.com/bitcoin-sv/ts-sdk) - `IdentityClient`, `ContactsManager`
//! - [Go SDK](https://github.com/bitcoin-sv/go-sdk) - `identity.Client`
//!
//! Certificate type IDs are consistent across all SDK implementations.

mod badge;
pub mod client;
mod client_attributes;
mod config;
pub mod contacts;
mod display_validation;
mod evidence;
mod query_bounds;
mod reveal;
mod revoke;
mod token_envelope;
mod token_maps;
pub mod types;

// Re-exports
pub use client::IdentityClient;
pub use contacts::ContactsManager;
pub use types::{
    // Type aliases
    Base64String,
    CertificateFieldNameUnder50Bytes,
    // Core types
    Contact,
    ContactsManagerConfig,
    DefaultIdentityValues,
    DisplayableIdentity,
    // The wallet's discovery record and its certifier, re-exported (#843)
    IdentityCertificate,
    IdentityCertifier,
    IdentityClientConfig,
    IdentityQuery,
    IdentityResolutionResult,
    KnownCertificateType,
    OriginatorDomainNameStringUnder250Bytes,
    PubKeyHex,
    StaticAvatarUrls,
    // Constants
    DEFAULT_SOCIALCERT_CERTIFIER,
};

/// Whether a revelation token's two fields (the certificate record's text and
/// the signature) pass the identity parsers' record checks, the lenient
/// reading of a lone surrogate escape included (#553, #566): for this
/// repository's fuzz crate alone, no part of the API (`internal-test-doors`,
/// `tests/arch_test_doors_869.rs`; #1166's fuzz target, `fuzz_host_answer_maps`).
#[cfg(any(test, feature = "internal-test-doors"))]
#[doc(hidden)]
#[must_use]
pub fn certificate_record_for_test(fields: &[Vec<u8>]) -> bool {
    client::record::read(fields).is_some()
}

/// What the two `ls_identity` parsers answer for the output at
/// `output_index` of `beef`: `parse_output_to_certificate`'s certificate and
/// `parse_output_to_verifiable_certificate`'s, read by a client over the
/// anyone wallet with the default configuration: for this repository's fuzz
/// crate alone, no part of the API (`internal-test-doors`,
/// `tests/arch_test_doors_869.rs`; the fuzz target
/// `fuzz_identity_lookup_output`, #1328).
#[cfg(any(test, feature = "internal-test-doors"))]
#[doc(hidden)]
pub fn lookup_output_parsers_for_test(
    beef: &[u8],
    output_index: u32,
) -> (
    crate::Result<Option<crate::auth::VerifiableCertificate>>,
    crate::Result<Option<crate::auth::VerifiableCertificate>>,
) {
    client::lookup_door::both_parsers(beef, output_index)
}

#[cfg(test)]
mod certificate_record_door_1166_tests {
    use super::certificate_record_for_test;

    const RECORD: &[u8] = include_bytes!("../../fuzz/corpus/fuzz_host_answer_maps/record");

    // The door answers what the identity parsers' record check answers: a
    // corpus seed's record with a signature of a legal length is read, a
    // text that is no record is not, and neither is a missing signature.
    #[test]
    fn the_certificate_record_door_reads_a_seed_record_1166() {
        let signature = vec![0x30; 72];
        assert!(certificate_record_for_test(&[
            RECORD.to_vec(),
            signature.clone()
        ]));
        assert!(!certificate_record_for_test(&[b"[]".to_vec(), signature]));
        assert!(!certificate_record_for_test(&[RECORD.to_vec()]));
    }
}
