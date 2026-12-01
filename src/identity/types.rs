//! Core types for identity resolution and certificate-based discovery.
//!
//! This module defines types for representing displayable identities,
//! known certificate types, contacts, and query structures.

use crate::auth::VerifiableCertificate;
use crate::overlay::NetworkPreset;
use crate::primitives::SeededIndexMap;

/// The wallet's discovery record and its certifier, re-exported (#843; this
/// module's own `IdentityCertificate` and `CertifierInfo` until then).
pub use crate::wallet::{IdentityCertificate, IdentityCertifier};
use serde::{Deserialize, Serialize};

// ============================================================================
// Type Aliases (matching Go SDK)
// ============================================================================

/// Certificate field name with constraint of under 50 bytes.
/// Used when specifying which fields to reveal from a certificate.
pub type CertificateFieldNameUnder50Bytes = String;

/// Originator domain name string with constraint of under 250 bytes.
/// Used for audit trails and identifying the application.
pub type OriginatorDomainNameStringUnder250Bytes = String;

/// Public key in hex format (compressed, 33 bytes = 66 hex chars).
pub type PubKeyHex = String;

/// Base64-encoded string.
pub type Base64String = String;

// ============================================================================
// Known Certificate Types
// ============================================================================

crate::util::non_exhaustive::non_exhaustive_enum! {
    path = bsv_rs::identity::KnownCertificateType;
/// Known certificate types for identity verification.
///
/// Each certificate type has a unique 32-byte type ID (base64-encoded)
/// that identifies the certificate schema and field structure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum KnownCertificateType {
    /// IdentiCert - Government ID verification.
    /// Fields: firstName, lastName, profilePhoto
    IdentiCert,
    /// DiscordCert - Discord account verification.
    /// Fields: userName, profilePhoto
    DiscordCert,
    /// PhoneCert - Phone number verification.
    /// Fields: phoneNumber
    PhoneCert,
    /// XCert - X (Twitter) account verification.
    /// Fields: userName, profilePhoto
    XCert,
    /// Registrant - Domain/entity registration.
    /// Fields: name, icon
    Registrant,
    /// EmailCert - Email address verification.
    /// Fields: email
    EmailCert,
    /// Anyone - Permissionless certificate (anyone can access).
    Anyone,
    /// Self - Self-issued certificate (only owner can access).
    SelfCert,
    /// CoolCert - Example/demo certificate type.
    /// Fields: cool (boolean)
    CoolCert,
}
}

impl KnownCertificateType {
    /// Get the certificate type ID as a base64-encoded string.
    ///
    /// These IDs are SHA-256 hashes of the type name, matching the
    /// TypeScript and Go SDK implementations.
    pub fn type_id(&self) -> &'static str {
        match self {
            Self::IdentiCert => "z40BOInXkI8m7f/wBrv4MJ09bZfzZbTj2fJqCtONqCY=",
            Self::DiscordCert => "2TgqRC35B1zehGmB21xveZNc7i5iqHc0uxMb+1NMPW4=",
            Self::PhoneCert => "mffUklUzxbHr65xLohn0hRL0Tq2GjW1GYF/OPfzqJ6A=",
            Self::XCert => "vdDWvftf1H+5+ZprUw123kjHlywH+v20aPQTuXgMpNc=",
            Self::Registrant => "YoPsbfR6YQczjzPdHCoGC7nJsOdPQR50+SYqcWpJ0y0=",
            Self::EmailCert => "exOl3KM0dIJ04EW5pZgbZmPag6MdJXd3/a1enmUU/BA=",
            Self::Anyone => "mfkOMfLDQmrr3SBxBQ5WeE+6Hy3VJRFq6w4A5Ljtlis=",
            Self::SelfCert => "Hkge6X5JRxt1cWXtHLCrSTg6dCVTxjQJJ48iOYd7n3g=",
            Self::CoolCert => "AGfk/WrT1eBDXpz3mcw386Zww2HmqcIn3uY6x4Af1eo=",
        }
    }

    /// Get the human-readable name of this certificate type.
    pub fn name(&self) -> &'static str {
        match self {
            Self::IdentiCert => "IdentiCert",
            Self::DiscordCert => "DiscordCert",
            Self::PhoneCert => "PhoneCert",
            Self::XCert => "XCert",
            Self::Registrant => "Registrant",
            Self::EmailCert => "EmailCert",
            Self::Anyone => "Anyone",
            Self::SelfCert => "Self",
            Self::CoolCert => "CoolCert",
        }
    }

    /// Try to identify a certificate type from its base64 type ID.
    ///
    /// Returns `None` if the type ID doesn't match any known certificate type.
    pub fn from_type_id(type_id: &str) -> Option<Self> {
        match type_id {
            "z40BOInXkI8m7f/wBrv4MJ09bZfzZbTj2fJqCtONqCY=" => Some(Self::IdentiCert),
            "2TgqRC35B1zehGmB21xveZNc7i5iqHc0uxMb+1NMPW4=" => Some(Self::DiscordCert),
            "mffUklUzxbHr65xLohn0hRL0Tq2GjW1GYF/OPfzqJ6A=" => Some(Self::PhoneCert),
            "vdDWvftf1H+5+ZprUw123kjHlywH+v20aPQTuXgMpNc=" => Some(Self::XCert),
            "YoPsbfR6YQczjzPdHCoGC7nJsOdPQR50+SYqcWpJ0y0=" => Some(Self::Registrant),
            "exOl3KM0dIJ04EW5pZgbZmPag6MdJXd3/a1enmUU/BA=" => Some(Self::EmailCert),
            "mfkOMfLDQmrr3SBxBQ5WeE+6Hy3VJRFq6w4A5Ljtlis=" => Some(Self::Anyone),
            "Hkge6X5JRxt1cWXtHLCrSTg6dCVTxjQJJ48iOYd7n3g=" => Some(Self::SelfCert),
            "AGfk/WrT1eBDXpz3mcw386Zww2HmqcIn3uY6x4Af1eo=" => Some(Self::CoolCert),
            _ => None,
        }
    }

    /// Returns all known certificate types.
    pub fn all() -> &'static [Self] {
        &[
            Self::IdentiCert,
            Self::DiscordCert,
            Self::PhoneCert,
            Self::XCert,
            Self::Registrant,
            Self::EmailCert,
            Self::Anyone,
            Self::SelfCert,
            Self::CoolCert,
        ]
    }
}

// ============================================================================
// Displayable Identity
// ============================================================================

/// Default identity values for unverified or unknown identities.
pub struct DefaultIdentityValues;

impl DefaultIdentityValues {
    /// Default name for unknown identities.
    pub const NAME: &'static str = "Unknown Identity";
    /// Default avatar URL (UHRP hash).
    pub const AVATAR_URL: &'static str = "XUUB8bbn9fEthk15Ge3zTQXypUShfC94vFjp65v7u5CQ8qkpxzst";
    /// Default badge icon URL (UHRP hash).
    pub const BADGE_ICON_URL: &'static str = "XUUV39HVPkpmMzYNTx7rpKzJvXfeiVyQWg2vfSpjBAuhunTCA9uG";
    /// Default badge label for unverified identities.
    pub const BADGE_LABEL: &'static str = "Not verified by anyone you trust.";
    /// Default badge click URL for documentation.
    pub const BADGE_CLICK_URL: &'static str = "https://projectbabbage.com/docs/unknown-identity";
}

/// A user-displayable identity representation.
///
/// This struct contains all the information needed to display an identity
/// in a user interface, including name, avatar, and verification badges.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DisplayableIdentity {
    /// User's display name.
    pub name: String,
    /// Avatar URL (can be UHRP hash or full URL).
    pub avatar_url: String,
    /// Identity public key (hex-encoded compressed public key).
    pub identity_key: String,
    /// Abbreviation of identity key for display (e.g., "02abc1...f890").
    pub abbreviated_key: String,
    /// Badge icon URL for the certifier.
    pub badge_icon_url: String,
    /// Badge label: the recognized certifier's, or that the identity is not
    /// verified by a certifier this crate anchors on (bsv-rs#1118s).
    pub badge_label: String,
    /// Badge link URL for more information.
    pub badge_click_url: String,
}

/// A key's first 6 bytes, `...`, its last 4 (the key itself up to 10 bytes);
/// a cut inside a character (a key not ASCII) moves out to the character's edge.
fn abbreviate_key(key: &str) -> String {
    let edge = |i: &usize| key.is_char_boundary(*i);
    match (
        (0..=6).rev().find(edge),
        (key.len().saturating_sub(4)..).find(edge),
    ) {
        (Some(head), Some(tail)) if key.len() > 10 => {
            format!("{}...{}", &key[..head], &key[tail..])
        }
        _ => key.to_string(),
    }
}

impl DisplayableIdentity {
    /// Create a minimal identity from just an identity key.
    ///
    /// Uses default values for all display fields.
    pub fn from_key(identity_key: &str) -> Self {
        let abbreviated = abbreviate_key(identity_key);

        Self {
            name: abbreviated.clone(),
            avatar_url: DefaultIdentityValues::AVATAR_URL.to_string(),
            identity_key: identity_key.to_string(),
            abbreviated_key: abbreviated,
            badge_icon_url: DefaultIdentityValues::BADGE_ICON_URL.to_string(),
            badge_label: DefaultIdentityValues::BADGE_LABEL.to_string(),
            badge_click_url: DefaultIdentityValues::BADGE_CLICK_URL.to_string(),
        }
    }

    /// Create a default unknown identity.
    pub fn unknown() -> Self {
        Self {
            name: DefaultIdentityValues::NAME.to_string(),
            avatar_url: DefaultIdentityValues::AVATAR_URL.to_string(),
            identity_key: String::new(),
            abbreviated_key: String::new(),
            badge_icon_url: DefaultIdentityValues::BADGE_ICON_URL.to_string(),
            badge_label: DefaultIdentityValues::BADGE_LABEL.to_string(),
            badge_click_url: DefaultIdentityValues::BADGE_CLICK_URL.to_string(),
        }
    }
}

impl Default for DisplayableIdentity {
    fn default() -> Self {
        Self::unknown()
    }
}

// ============================================================================
// Contact
// ============================================================================

/// Contact entry for the contacts manager.
///
/// A contact is a displayable identity with optional metadata and tracking
/// information for when it was added.
///
/// The reference's contact record has grown and will grow again, so the type
/// is closed (#552, the keeper's word of 2026-10-31 13:1xZ): build one with
/// [`Contact::new`], the two members `validateContact` requires non-empty
/// (`ts-stack@edf6e03` `ContactsManager.ts:183`, `:186`), and a `with_`
/// setter for each optional member; the fields stay `pub` to read and to
/// assign. `new` holds its values as given: the record is validated where
/// the reference validates it, at the save (`add_contact`) and the read.
///
/// ```
/// use bsv_rs::identity::Contact;
///
/// let contact = Contact::new("Alice", "02abc123")
///     .with_avatar_url("https://example.com/alice.png")
///     .with_badge_label("Met in person");
/// assert_eq!(contact.name, "Alice");
/// assert_eq!(contact.badge_label, "Met in person");
/// ```
///
/// No struct expression builds one outside the crate, a functional update
/// that names no field included:
///
/// ```compile_fail,E0639
/// fn rebuilt(value: bsv_rs::identity::Contact) -> bsv_rs::identity::Contact {
///     bsv_rs::identity::Contact { ..value }
/// }
/// ```
///
/// ```
/// fn kept(value: bsv_rs::identity::Contact) -> bsv_rs::identity::Contact {
///     value
/// }
/// ```
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct Contact {
    /// Contact's identity key (hex-encoded compressed public key).
    pub identity_key: String,
    /// Display name.
    pub name: String,
    /// Avatar URL (optional).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub avatar_url: Option<String>,
    /// When the contact was added (Unix timestamp in milliseconds).
    #[serde(default)]
    pub added_at: u64,
    /// Custom notes about the contact (optional).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    /// Custom tags for categorization.
    #[serde(default)]
    pub tags: Vec<String>,
    /// Additional metadata.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<serde_json::Value>,
    /// Badge icon URL, the reference record's `badgeIconURL`, empty where
    /// unset (#552).
    #[serde(default)]
    pub badge_icon_url: String,
    /// Badge label, the reference record's `badgeLabel`, empty where unset
    /// (#552).
    #[serde(default)]
    pub badge_label: String,
    /// Badge click URL, the reference record's `badgeClickURL`, empty where
    /// unset (#552).
    #[serde(default)]
    pub badge_click_url: String,
    /// The record's `abbreviatedKey` as stored (#559): `Some` for a contact
    /// read from a token, written back unchanged on an update, as the
    /// reference's `saveContact` writes the value it is given
    /// (`ContactsManager.ts:185,527-528,748`); `None` for a contact built
    /// here, whose record carries `to_displayable_identity`'s form.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub abbreviated_key: Option<String>,
}

crate::util::non_exhaustive::assert_no_drop!(Contact, bsv_rs::identity::Contact);

impl Contact {
    /// A contact of `name` and `identity_key`, the two members the
    /// reference's `validateContact` requires non-empty; every other display
    /// member empty, no metadata, `added_at` 0. Neither value is judged here:
    /// `add_contact` refuses an empty name or a key that is not a canonical
    /// compressed key, in the reference's words, before any wallet call.
    #[must_use]
    pub fn new(name: impl Into<String>, identity_key: impl Into<String>) -> Self {
        Self {
            identity_key: identity_key.into(),
            name: name.into(),
            avatar_url: None,
            added_at: 0,
            notes: None,
            tags: Vec::new(),
            metadata: None,
            badge_icon_url: String::new(),
            badge_label: String::new(),
            badge_click_url: String::new(),
            abbreviated_key: None,
        }
    }

    /// The avatar URL, the record's `avatarURL`.
    #[must_use]
    pub fn with_avatar_url(mut self, avatar_url: impl Into<String>) -> Self {
        self.avatar_url = Some(avatar_url.into());
        self
    }

    /// When the contact was added (Unix milliseconds), kept beside the token.
    #[must_use]
    pub fn with_added_at(mut self, added_at: u64) -> Self {
        self.added_at = added_at;
        self
    }

    /// Notes, carried in the record's `metadata`.
    #[must_use]
    pub fn with_notes(mut self, notes: impl Into<String>) -> Self {
        self.notes = Some(notes.into());
        self
    }

    /// Tags, carried in the record's `metadata`.
    #[must_use]
    pub fn with_tags<T: Into<String>>(mut self, tags: impl IntoIterator<Item = T>) -> Self {
        self.tags = tags.into_iter().map(Into::into).collect();
        self
    }

    /// The record's `metadata`, an object.
    #[must_use]
    pub fn with_metadata(mut self, metadata: serde_json::Value) -> Self {
        self.metadata = Some(metadata);
        self
    }

    /// The badge icon URL, the record's `badgeIconURL`.
    #[must_use]
    pub fn with_badge_icon_url(mut self, badge_icon_url: impl Into<String>) -> Self {
        self.badge_icon_url = badge_icon_url.into();
        self
    }

    /// The badge label, the record's `badgeLabel`.
    #[must_use]
    pub fn with_badge_label(mut self, badge_label: impl Into<String>) -> Self {
        self.badge_label = badge_label.into();
        self
    }

    /// The badge click URL, the record's `badgeClickURL`.
    #[must_use]
    pub fn with_badge_click_url(mut self, badge_click_url: impl Into<String>) -> Self {
        self.badge_click_url = badge_click_url.into();
        self
    }

    /// The record's `abbreviatedKey`, written as given (#559).
    #[must_use]
    pub fn with_abbreviated_key(mut self, abbreviated_key: impl Into<String>) -> Self {
        self.abbreviated_key = Some(abbreviated_key.into());
        self
    }

    /// Create a new contact from a displayable identity, its badges and its
    /// `abbreviated_key` carried as given: the reference's contact is the
    /// identity (`ContactsManager.ts:28`), its `saveContact` keeping every
    /// display field (`:171-198`; #558, #568).
    pub fn from_identity(identity: DisplayableIdentity) -> Self {
        Self::new(identity.name, identity.identity_key)
            .with_avatar_url(identity.avatar_url)
            .with_added_at(crate::auth::current_time_ms())
            .with_badge_icon_url(identity.badge_icon_url)
            .with_badge_label(identity.badge_label)
            .with_badge_click_url(identity.badge_click_url)
            .with_abbreviated_key(identity.abbreviated_key)
    }

    /// Convert this contact to a displayable identity, its badges the ones
    /// stored (`""` where unset), as the reference's `resolveByIdentityKey`
    /// returns a contact read (`IdentityClient.ts:575-576`; #558), and its
    /// `abbreviated_key` the stored one (#568); a contact built here with
    /// none takes this crate's form, the one its saved record carries.
    pub fn to_displayable_identity(&self) -> DisplayableIdentity {
        let abbreviated = self
            .abbreviated_key
            .clone()
            .unwrap_or_else(|| abbreviate_key(&self.identity_key));

        DisplayableIdentity {
            name: self.name.clone(),
            avatar_url: self
                .avatar_url
                .clone()
                .unwrap_or_else(|| DefaultIdentityValues::AVATAR_URL.to_string()),
            identity_key: self.identity_key.clone(),
            abbreviated_key: abbreviated,
            badge_icon_url: self.badge_icon_url.clone(),
            badge_label: self.badge_label.clone(),
            badge_click_url: self.badge_click_url.clone(),
        }
    }
}

// ============================================================================
// Identity Query
// ============================================================================

/// Query parameters for discovering identities.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IdentityQuery {
    /// Filter by identity key: `02`/`03` and 64 hex digits, a point (#756).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identity_key: Option<String>,
    /// Filter by attribute: 1 to 32, names of 1 to 50 bytes without `.`, `$`,
    /// NUL or `__proto__`, `constructor`, `prototype`, values at most 500 bytes
    /// (#756); matched on the answer as the reference wallet matches (#751).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attributes: Option<SeededIndexMap<String, String>>,
    /// Filter by certificate type: base64 of 32 bytes, padded, at most 44
    /// bytes of text; `query` refuses another before the network (#756).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certificate_type: Option<String>,
    /// Filter by certifier: `02`/`03` and 64 hex digits, a point (#756).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certifier: Option<String>,
    /// Maximum results to return: 1 to 100 (#756).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
    /// Offset for pagination: at most 100000 (#756).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offset: Option<u32>,
}

impl IdentityQuery {
    /// Create a query to find identity by key.
    pub fn by_identity_key(identity_key: impl Into<String>) -> Self {
        Self {
            identity_key: Some(identity_key.into()),
            ..Default::default()
        }
    }

    /// Create a query to find identities by attributes.
    pub fn by_attributes(attributes: impl IntoIterator<Item = (String, String)>) -> Self {
        Self {
            attributes: Some(attributes.into_iter().collect()),
            ..Default::default()
        }
    }

    /// Create a query to find identities by a single attribute.
    pub fn by_attribute(key: impl Into<String>, value: impl Into<String>) -> Self {
        let mut attributes = SeededIndexMap::default();
        attributes.insert(key.into(), value.into());
        Self {
            attributes: Some(attributes),
            ..Default::default()
        }
    }

    /// Set the maximum number of results; `query` refuses one outside 1 to 100 (#756).
    pub fn with_limit(mut self, limit: u32) -> Self {
        self.limit = Some(limit);
        self
    }

    /// Set the offset for pagination; `query` refuses one above 100000 (#756).
    pub fn with_offset(mut self, offset: u32) -> Self {
        self.offset = Some(offset);
        self
    }

    /// Filter by certifier.
    pub fn with_certifier(mut self, certifier: impl Into<String>) -> Self {
        self.certifier = Some(certifier.into());
        self
    }
}

// ============================================================================
// Identity Resolution Result
// ============================================================================

/// Result of identity resolution containing the identity and associated certificates.
///
/// A record this crate produces, so it is `#[non_exhaustive]` (#843): read
/// the fields, end a pattern over it in `..`, and build one (a test
/// double's) with [`IdentityResolutionResult::new`].
///
/// ```compile_fail,E0639
/// fn rebuilt(value: bsv_rs::identity::IdentityResolutionResult) -> bsv_rs::identity::IdentityResolutionResult {
///     bsv_rs::identity::IdentityResolutionResult { ..value }
/// }
/// ```
///
/// ```
/// fn kept(value: bsv_rs::identity::IdentityResolutionResult) -> bsv_rs::identity::IdentityResolutionResult {
///     value
/// }
/// ```
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct IdentityResolutionResult {
    /// The resolved displayable identity.
    pub identity: DisplayableIdentity,
    /// Associated certificates that contributed to this identity.
    pub certificates: Vec<VerifiableCertificate>,
}

crate::util::non_exhaustive::assert_no_drop!(
    IdentityResolutionResult,
    bsv_rs::identity::IdentityResolutionResult
);

impl IdentityResolutionResult {
    /// The identity and the certificates it was read from.
    #[must_use]
    pub fn new(identity: DisplayableIdentity, certificates: Vec<VerifiableCertificate>) -> Self {
        Self {
            identity,
            certificates,
        }
    }
}

// ============================================================================
// A revealed certificate, as the lookup parsers hold it
// ============================================================================

/// The certifier a lookup parser could name nothing about: the display
/// defaults the reference's `parseIdentity` falls back on, and the neutral
/// certifier the badge path attaches to a record whose certifier is not the
/// anchored key (bsv-rs#1118s).
pub(crate) fn unknown_certifier() -> IdentityCertifier {
    IdentityCertifier {
        name: "Unknown Certifier".to_string(),
        icon_url: DefaultIdentityValues::BADGE_ICON_URL.to_string(),
        description: "No information available".to_string(),
        trust: 0,
    }
}

/// A revealed certificate as the `ls_identity` parsers hold it: the
/// verifiable certificate read from the token (its keyring with it), its
/// certifier's display record and the decrypted fields. Crate-private since
/// #843: the public record is the wallet's `IdentityCertificate`
/// (`Wallet.interfaces.ts:877`), which `parse_identity` takes.
#[derive(Debug, Clone)]
pub(crate) struct RevealedCertificate {
    /// The base verifiable certificate.
    pub certificate: VerifiableCertificate,
    /// Information about the certifier.
    pub certifier_info: IdentityCertifier,
    /// Decrypted field values.
    pub decrypted_fields: SeededIndexMap<String, String>,
}

impl RevealedCertificate {
    /// Get the certificate type as a base64 string.
    pub fn type_base64(&self) -> String {
        self.certificate.certificate.type_base64()
    }

    /// Get the subject's public key as hex.
    pub fn subject_hex(&self) -> String {
        self.certificate.subject().to_hex()
    }

    /// Get the certifier's public key as hex.
    pub fn certifier_hex(&self) -> String {
        self.certificate.certifier().to_hex()
    }
}

// ============================================================================
// Client Configuration
// ============================================================================

/// Configuration for the IdentityClient.
///
/// `#[non_exhaustive]` (#843d8c): no struct expression builds one outside the
/// crate, a functional update that names no field included:
///
/// ```compile_fail,E0639
/// fn rebuilt(value: bsv_rs::identity::IdentityClientConfig) -> bsv_rs::identity::IdentityClientConfig {
///     bsv_rs::identity::IdentityClientConfig { ..value }
/// }
/// ```
///
/// ```
/// fn kept(value: bsv_rs::identity::IdentityClientConfig) -> bsv_rs::identity::IdentityClientConfig {
///     value
/// }
/// ```
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct IdentityClientConfig {
    /// Network preset for overlay operations.
    pub network_preset: NetworkPreset,
    /// Protocol ID for identity operations.
    pub protocol_id: (u8, String),
    /// Key ID for derivation.
    pub key_id: String,
    /// Token amount for revelation outputs (satoshis).
    pub token_amount: u64,
    /// Output index for the identity token; unread since #327 (the revocation spends the lookup's index).
    pub output_index: u32,
    /// Originator domain for audit trails.
    pub originator: Option<String>,
}

crate::util::non_exhaustive::assert_no_drop!(
    IdentityClientConfig,
    bsv_rs::identity::IdentityClientConfig
);

impl Default for IdentityClientConfig {
    fn default() -> Self {
        Self {
            network_preset: NetworkPreset::Mainnet,
            protocol_id: (1, "identity".to_string()),
            key_id: "1".to_string(),
            token_amount: 1,
            output_index: 0,
            originator: None,
        }
    }
}

impl IdentityClientConfig {
    /// Sets `protocol_id`.
    #[must_use]
    pub fn with_protocol_id(mut self, protocol_id: (u8, String)) -> Self {
        self.protocol_id = protocol_id;
        self
    }

    /// Sets `key_id`.
    #[must_use]
    pub fn with_key_id(mut self, key_id: String) -> Self {
        self.key_id = key_id;
        self
    }

    /// Sets `output_index`.
    #[must_use]
    pub fn with_output_index(mut self, output_index: u32) -> Self {
        self.output_index = output_index;
        self
    }
}

impl IdentityClientConfig {
    /// Sets `originator` (`IdentityClientConfig::default().with_originator(..)`
    /// for the construction this function gave before 0.9.0).
    #[must_use]
    pub fn with_originator(mut self, originator: impl Into<String>) -> Self {
        self.originator = Some(originator.into());
        self
    }

    /// Set the network preset.
    pub fn with_network(mut self, network: NetworkPreset) -> Self {
        self.network_preset = network;
        self
    }

    /// Set the token amount for revelations.
    pub fn with_token_amount(mut self, amount: u64) -> Self {
        self.token_amount = amount;
        self
    }
}

// ============================================================================
// Contacts Manager Configuration
// ============================================================================

/// Configuration for the ContactsManager.
///
/// `#[non_exhaustive]` (#843d8c): no struct expression builds one outside the
/// crate, a functional update that names no field included:
///
/// ```compile_fail,E0639
/// fn rebuilt(value: bsv_rs::identity::ContactsManagerConfig) -> bsv_rs::identity::ContactsManagerConfig {
///     bsv_rs::identity::ContactsManagerConfig { ..value }
/// }
/// ```
///
/// ```
/// fn kept(value: bsv_rs::identity::ContactsManagerConfig) -> bsv_rs::identity::ContactsManagerConfig {
///     value
/// }
/// ```
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ContactsManagerConfig {
    /// Protocol ID for contacts encryption.
    pub protocol_id: (u8, String),
    /// Basket name for contacts storage.
    pub basket: String,
    /// Originator domain for audit trails.
    pub originator: Option<String>,
}

crate::util::non_exhaustive::assert_no_drop!(
    ContactsManagerConfig,
    bsv_rs::identity::ContactsManagerConfig
);

impl Default for ContactsManagerConfig {
    fn default() -> Self {
        Self {
            protocol_id: (2, "contact".to_string()),
            basket: "contacts".to_string(),
            originator: None,
        }
    }
}

impl ContactsManagerConfig {
    /// Sets `protocol_id`.
    #[must_use]
    pub fn with_protocol_id(mut self, protocol_id: (u8, String)) -> Self {
        self.protocol_id = protocol_id;
        self
    }

    /// Sets `basket`.
    #[must_use]
    pub fn with_basket(mut self, basket: String) -> Self {
        self.basket = basket;
        self
    }
}

impl ContactsManagerConfig {
    /// Sets `originator` (`ContactsManagerConfig::default().with_originator(..)`
    /// for the construction this function gave before 0.9.0).
    #[must_use]
    pub fn with_originator(mut self, originator: impl Into<String>) -> Self {
        self.originator = Some(originator.into());
        self
    }
}

// ============================================================================
// Static Avatar URLs for specific certificate types
// ============================================================================

/// Static avatar URLs for certificate types without user avatars.
pub struct StaticAvatarUrls;

impl StaticAvatarUrls {
    /// Email certificate avatar (envelope icon).
    pub const EMAIL: &'static str = "XUTZxep7BBghAJbSBwTjNfmcsDdRFs5EaGEgkESGSgjJVYgMEizu";
    /// Phone certificate avatar (phone icon).
    pub const PHONE: &'static str = "XUTLxtX3ELNUwRhLwL7kWNGbdnFM8WG2eSLv84J7654oH8HaJWrU";
    /// Anyone certificate avatar.
    pub const ANYONE: &'static str = "XUT4bpQ6cpBaXi1oMzZsXfpkWGbtp2JTUYAoN7PzhStFJ6wLfoeR";
    /// Self certificate avatar.
    pub const SELF: &'static str = "XUT9jHGk2qace148jeCX5rDsMftkSGYKmigLwU2PLLBc7Hm63VYR";
}

// ============================================================================
// Default Certifier
// ============================================================================

/// The one certifier this crate anchors on: the default certifier a resolve
/// asks the overlay for when a caller names none, and the only certifier
/// whose verified records are shown with its vouching badge; a record of any
/// other certifier carries the neutral badge (bsv-rs#1118s).
pub const DEFAULT_SOCIALCERT_CERTIFIER: &str =
    "02cf6cdf466951d8dfc9e7c9367511d0007ed6fba35ed42d425cc412fd6cfd4a17";

// ============================================================================
// Broadcast Result Types
// ============================================================================

/// Result of a successful broadcast to the overlay network.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BroadcastSuccess {
    /// Transaction ID of the broadcast transaction.
    pub txid: String,
    /// Optional message from the overlay node.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// Result of a failed broadcast to the overlay network.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BroadcastFailure {
    /// Error code.
    pub code: String,
    /// Human-readable description of the failure.
    pub description: String,
}

/// Result of a broadcast operation - either success or failure.
#[derive(Debug, Clone)]
pub enum BroadcastResult {
    /// Successful broadcast.
    Success(BroadcastSuccess),
    /// Failed broadcast.
    Failure(BroadcastFailure),
}

impl BroadcastResult {
    /// Returns true if the broadcast was successful.
    pub fn is_success(&self) -> bool {
        matches!(self, Self::Success(_))
    }

    /// Returns the transaction ID if successful.
    pub fn txid(&self) -> Option<&str> {
        match self {
            Self::Success(s) => Some(&s.txid),
            Self::Failure(_) => None,
        }
    }

    /// Converts to Result, returning an error for broadcast failures.
    pub fn into_result(self) -> Result<BroadcastSuccess, BroadcastFailure> {
        match self {
            Self::Success(s) => Ok(s),
            Self::Failure(f) => Err(f),
        }
    }
}

#[cfg(test)]
#[path = "types_tests.rs"]
mod tests;
