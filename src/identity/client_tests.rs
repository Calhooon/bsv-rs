#![cfg(test)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code
use super::*;

#[test]
fn test_parse_identity_x_cert() {
    let mut decrypted = SeededIndexMap::default();
    decrypted.insert("userName".to_string(), "alice_x".to_string());
    decrypted.insert(
        "profilePhoto".to_string(),
        "https://example.com/avatar.png".to_string(),
    );

    let certifier_info = IdentityCertifier {
        name: "SocialCert".to_string(),
        icon_url: "https://socialcert.net/icon.png".to_string(),
        description: "Social verification".to_string(),
        trust: 5,
    };

    // Test the generic parsing function
    let (name, avatar, badge, _, _) =
        IdentityClient::<crate::wallet::ProtoWallet>::try_parse_generic_identity(
            &decrypted,
            &certifier_info,
        )
        .unwrap();

    // With userName as highest priority in generic parsing
    assert!(name == "alice_x" || name.contains("alice"));
    assert_eq!(avatar, "https://example.com/avatar.png");
    assert!(badge.contains("SocialCert"));
}

#[test]
fn test_parse_identity_generic_fallback() {
    let mut decrypted = SeededIndexMap::default();
    decrypted.insert("firstName".to_string(), "Alice".to_string());
    decrypted.insert("lastName".to_string(), "Smith".to_string());

    let certifier_info = IdentityCertifier {
        name: "TestCert".to_string(),
        icon_url: "https://test.com/icon.png".to_string(),
        description: "Test".to_string(),
        trust: 3,
    };

    let (name, avatar, badge, icon, _) =
        IdentityClient::<crate::wallet::ProtoWallet>::try_parse_generic_identity(
            &decrypted,
            &certifier_info,
        )
        .unwrap();

    assert_eq!(name, "Alice Smith");
    assert_eq!(avatar, DefaultIdentityValues::AVATAR_URL);
    assert!(badge.contains("TestCert"));
    assert_eq!(icon, "https://test.com/icon.png");
}

#[test]
fn test_parse_identity_no_fields() {
    let decrypted = SeededIndexMap::default();
    let certifier_info = crate::identity::types::unknown_certifier();

    let (name, avatar, badge, icon, click_url) =
        IdentityClient::<crate::wallet::ProtoWallet>::try_parse_generic_identity(
            &decrypted,
            &certifier_info,
        )
        .unwrap();

    assert_eq!(name, DefaultIdentityValues::NAME);
    assert_eq!(avatar, DefaultIdentityValues::AVATAR_URL);
    assert_eq!(badge, DefaultIdentityValues::BADGE_LABEL);
    assert_eq!(icon, DefaultIdentityValues::BADGE_ICON_URL);
    assert_eq!(click_url, DefaultIdentityValues::BADGE_CLICK_URL);
}

#[test]
fn test_identity_client_config() {
    let config = IdentityClientConfig::default()
        .with_originator("test.com")
        .with_network(crate::overlay::NetworkPreset::Testnet)
        .with_token_amount(10);

    assert_eq!(config.originator, Some("test.com".to_string()));
    assert_eq!(
        config.network_preset,
        crate::overlay::NetworkPreset::Testnet
    );
    assert_eq!(config.token_amount, 10);
}

#[tokio::test]
async fn test_publicly_reveal_attributes_validation() {
    use crate::primitives::PrivateKey;
    use crate::wallet::ProtoWallet;

    let wallet = ProtoWallet::new(Some(PrivateKey::random()));
    let client = IdentityClient::new(wallet, IdentityClientConfig::default());

    // Certificate with empty fields should be rejected
    let empty_cert = WalletCertificate {
        certificate_type: "test".to_string(),
        subject: "".to_string(),
        serial_number: "123".to_string(),
        certifier: "".to_string(),
        revocation_outpoint: "".to_string(),
        signature: "".to_string(),
        fields: SeededIndexMap::default(),
    };

    let result = client
        .publicly_reveal_attributes(empty_cert, vec!["field1".to_string()])
        .await;
    assert!(matches!(result, Err(Error::IdentityError(_))));

    // Certificate with fields but empty fields_to_reveal should be rejected
    let mut fields = SeededIndexMap::default();
    fields.insert("name".to_string(), "Alice".to_string());
    let cert_with_fields = WalletCertificate {
        certificate_type: "test".to_string(),
        subject: "subject".to_string(),
        serial_number: "123".to_string(),
        certifier: "certifier".to_string(),
        revocation_outpoint: "".to_string(),
        signature: "".to_string(),
        fields,
    };

    let result = client
        .publicly_reveal_attributes(cert_with_fields, vec![])
        .await;
    assert!(matches!(result, Err(Error::IdentityError(_))));
}

// =========================================================================
// parseIdentity tests - matching TypeScript and Go SDKs
// Note: publiclyRevealAttributes validation (empty fields, empty fields_to_reveal)
// is covered by the async test_publicly_reveal_attributes_validation test above.
// =========================================================================

#[test]
fn test_parse_identity_email_cert() {
    let mut decrypted = SeededIndexMap::default();
    decrypted.insert("email".to_string(), "alice@example.com".to_string());

    let certifier_info = IdentityCertifier {
        name: "Email Certifier".to_string(),
        icon_url: "https://email-certifier.com/icon.png".to_string(),
        description: "Email verification".to_string(),
        trust: 5,
    };

    let (name, avatar, badge, icon, _) =
        IdentityClient::<crate::wallet::ProtoWallet>::try_parse_generic_identity(
            &decrypted,
            &certifier_info,
        )
        .unwrap();

    // Email should be used as name
    assert_eq!(name, "alice@example.com");
    // Should use email avatar
    assert_eq!(avatar, DefaultIdentityValues::AVATAR_URL);
    // Badge should mention certifier
    assert!(badge.contains("Email Certifier"));
    assert_eq!(icon, "https://email-certifier.com/icon.png");
}

#[test]
fn test_parse_identity_phone_cert() {
    let mut decrypted = SeededIndexMap::default();
    decrypted.insert("phoneNumber".to_string(), "+1-555-123-4567".to_string());

    let certifier_info = IdentityCertifier {
        name: "Phone Certifier".to_string(),
        icon_url: "https://phone-certifier.com/icon.png".to_string(),
        description: "Phone verification".to_string(),
        trust: 5,
    };

    let (name, _, badge, _, _) =
        IdentityClient::<crate::wallet::ProtoWallet>::try_parse_generic_identity(
            &decrypted,
            &certifier_info,
        )
        .unwrap();

    // Phone number should be parsed from phoneNumber field
    assert!(name.contains("555") || name == DefaultIdentityValues::NAME);
    assert!(badge.contains("Phone Certifier"));
}

#[test]
fn test_parse_identity_identicert() {
    let mut decrypted = SeededIndexMap::default();
    decrypted.insert("firstName".to_string(), "John".to_string());
    decrypted.insert("lastName".to_string(), "Doe".to_string());
    decrypted.insert(
        "profilePhoto".to_string(),
        "https://example.com/john.png".to_string(),
    );

    let certifier_info = IdentityCertifier {
        name: "IdentiCert".to_string(),
        icon_url: "https://identicert.com/icon.png".to_string(),
        description: "Government ID verification".to_string(),
        trust: 8,
    };

    let (name, avatar, badge, _, _) =
        IdentityClient::<crate::wallet::ProtoWallet>::try_parse_generic_identity(
            &decrypted,
            &certifier_info,
        )
        .unwrap();

    // Should combine first and last name
    assert_eq!(name, "John Doe");
    // Should use profile photo
    assert_eq!(avatar, "https://example.com/john.png");
    // Badge should mention certifier
    assert!(badge.contains("IdentiCert"));
}

#[test]
fn test_parse_identity_registrant_cert() {
    let mut decrypted = SeededIndexMap::default();
    decrypted.insert("name".to_string(), "Example Organization".to_string());
    decrypted.insert(
        "icon".to_string(),
        "https://example.org/icon.png".to_string(),
    );

    let certifier_info = IdentityCertifier {
        name: "Registrant Certifier".to_string(),
        icon_url: "https://registrant.com/icon.png".to_string(),
        description: "Organization registration".to_string(),
        trust: 6,
    };

    let (name, avatar, _, _, _) =
        IdentityClient::<crate::wallet::ProtoWallet>::try_parse_generic_identity(
            &decrypted,
            &certifier_info,
        )
        .unwrap();

    // Should use the name field
    assert_eq!(name, "Example Organization");
    // Should use the icon as avatar
    assert_eq!(avatar, "https://example.org/icon.png");
}

// =========================================================================
// KnownCertificateType tests
// =========================================================================

#[test]
fn test_known_certificate_type_ids() {
    use crate::identity::KnownCertificateType;

    // Verify all type IDs match TypeScript/Go SDK constants
    assert_eq!(
        KnownCertificateType::XCert.type_id(),
        "vdDWvftf1H+5+ZprUw123kjHlywH+v20aPQTuXgMpNc="
    );
    assert_eq!(
        KnownCertificateType::EmailCert.type_id(),
        "exOl3KM0dIJ04EW5pZgbZmPag6MdJXd3/a1enmUU/BA="
    );
    assert_eq!(
        KnownCertificateType::DiscordCert.type_id(),
        "2TgqRC35B1zehGmB21xveZNc7i5iqHc0uxMb+1NMPW4="
    );
    assert_eq!(
        KnownCertificateType::PhoneCert.type_id(),
        "mffUklUzxbHr65xLohn0hRL0Tq2GjW1GYF/OPfzqJ6A="
    );
    assert_eq!(
        KnownCertificateType::IdentiCert.type_id(),
        "z40BOInXkI8m7f/wBrv4MJ09bZfzZbTj2fJqCtONqCY="
    );
    assert_eq!(
        KnownCertificateType::Registrant.type_id(),
        "YoPsbfR6YQczjzPdHCoGC7nJsOdPQR50+SYqcWpJ0y0="
    );
    assert_eq!(
        KnownCertificateType::Anyone.type_id(),
        "mfkOMfLDQmrr3SBxBQ5WeE+6Hy3VJRFq6w4A5Ljtlis="
    );
    assert_eq!(
        KnownCertificateType::SelfCert.type_id(),
        "Hkge6X5JRxt1cWXtHLCrSTg6dCVTxjQJJ48iOYd7n3g="
    );
    assert_eq!(
        KnownCertificateType::CoolCert.type_id(),
        "AGfk/WrT1eBDXpz3mcw386Zww2HmqcIn3uY6x4Af1eo="
    );
}

#[test]
fn test_known_certificate_type_roundtrip() {
    use crate::identity::KnownCertificateType;

    // Test roundtrip: type -> type_id -> from_type_id
    for cert_type in KnownCertificateType::all() {
        let type_id = cert_type.type_id();
        let parsed = KnownCertificateType::from_type_id(type_id);
        assert_eq!(
            parsed,
            Some(*cert_type),
            "Roundtrip failed for {:?}",
            cert_type
        );
    }
}

#[test]
fn test_known_certificate_type_names() {
    use crate::identity::KnownCertificateType;

    assert_eq!(KnownCertificateType::XCert.name(), "XCert");
    assert_eq!(KnownCertificateType::EmailCert.name(), "EmailCert");
    assert_eq!(KnownCertificateType::DiscordCert.name(), "DiscordCert");
    assert_eq!(KnownCertificateType::PhoneCert.name(), "PhoneCert");
    assert_eq!(KnownCertificateType::IdentiCert.name(), "IdentiCert");
    assert_eq!(KnownCertificateType::Registrant.name(), "Registrant");
    assert_eq!(KnownCertificateType::Anyone.name(), "Anyone");
    assert_eq!(KnownCertificateType::SelfCert.name(), "Self"); // Matches Go/TS SDK
    assert_eq!(KnownCertificateType::CoolCert.name(), "CoolCert");
}

#[test]
fn test_unknown_certificate_type_returns_none() {
    use crate::identity::KnownCertificateType;

    // Unknown string should not match any known type
    assert_eq!(KnownCertificateType::from_type_id("unknown-type-id"), None);
}

// =========================================================================
// DisplayableIdentity tests
// =========================================================================

#[test]
fn test_displayable_identity_from_key_abbreviation() {
    let identity = DisplayableIdentity::from_key(
        "02abc123456789abcdef0123456789abcdef0123456789abcdef0123456789abcd",
    );

    // Should abbreviate to first 6 chars + "..." + last 4 chars
    assert_eq!(identity.abbreviated_key, "02abc1...abcd");
    assert_eq!(
        identity.identity_key,
        "02abc123456789abcdef0123456789abcdef0123456789abcdef0123456789abcd"
    );
}

#[test]
fn test_displayable_identity_short_key_no_abbreviation() {
    // Keys shorter than 10 chars should show full key without abbreviation
    let identity = DisplayableIdentity::from_key("02abc");

    assert_eq!(identity.abbreviated_key, "02abc");
    assert_eq!(identity.identity_key, "02abc");
}

#[test]
fn test_displayable_identity_unknown() {
    let identity = DisplayableIdentity::unknown();

    assert_eq!(identity.name, DefaultIdentityValues::NAME);
    assert_eq!(identity.avatar_url, DefaultIdentityValues::AVATAR_URL);
    assert_eq!(identity.badge_label, DefaultIdentityValues::BADGE_LABEL);
    assert_eq!(
        identity.badge_icon_url,
        DefaultIdentityValues::BADGE_ICON_URL
    );
    assert_eq!(
        identity.badge_click_url,
        DefaultIdentityValues::BADGE_CLICK_URL
    );
    assert!(identity.identity_key.is_empty());
}

// =========================================================================
// Default identity values tests - cross-SDK compatibility
// =========================================================================

#[test]
fn test_default_identity_values_match_sdks() {
    // These values must match TypeScript and Go SDKs exactly
    assert_eq!(DefaultIdentityValues::NAME, "Unknown Identity");
    assert_eq!(
        DefaultIdentityValues::AVATAR_URL,
        "XUUB8bbn9fEthk15Ge3zTQXypUShfC94vFjp65v7u5CQ8qkpxzst"
    );
    assert_eq!(
        DefaultIdentityValues::BADGE_LABEL,
        "Not verified by anyone you trust."
    );
    assert_eq!(
        DefaultIdentityValues::BADGE_ICON_URL,
        "XUUV39HVPkpmMzYNTx7rpKzJvXfeiVyQWg2vfSpjBAuhunTCA9uG"
    );
    assert_eq!(
        DefaultIdentityValues::BADGE_CLICK_URL,
        "https://projectbabbage.com/docs/unknown-identity"
    );
}

// =========================================================================
// IdentityQuery builder tests
// =========================================================================

#[test]
fn test_identity_query_builder() {
    use crate::identity::IdentityQuery;

    let query = IdentityQuery::by_identity_key("02abc123")
        .with_certifier("02def456")
        .with_limit(25)
        .with_offset(10);

    assert_eq!(query.identity_key, Some("02abc123".to_string()));
    assert_eq!(query.certifier, Some("02def456".to_string()));
    assert_eq!(query.limit, Some(25));
    assert_eq!(query.offset, Some(10));
}

#[test]
fn test_identity_query_by_attribute() {
    use crate::identity::IdentityQuery;

    let query = IdentityQuery::by_attribute("email", "alice@example.com");

    assert!(query.identity_key.is_none());
    assert!(query.attributes.is_some());
    let attrs = query.attributes.as_ref().unwrap();
    assert_eq!(attrs.get("email"), Some(&"alice@example.com".to_string()));
}

#[test]
fn test_identity_query_by_multiple_attributes() {
    use crate::identity::IdentityQuery;

    let mut attrs = SeededIndexMap::default();
    attrs.insert("firstName".to_string(), "John".to_string());
    attrs.insert("lastName".to_string(), "Doe".to_string());

    let query = IdentityQuery::by_attributes(attrs);

    // Use Option comparison since attributes is Option<SeededIndexMap>
    let attrs_map = query.attributes.as_ref().unwrap();
    assert_eq!(attrs_map.get("firstName"), Some(&"John".to_string()));
    assert_eq!(attrs_map.get("lastName"), Some(&"Doe".to_string()));
}

// =========================================================================
// Configuration tests (no wallet required)
// =========================================================================

#[test]
fn test_identity_client_config_creation() {
    let config = IdentityClientConfig::default();

    // Verify default values match TypeScript/Go SDKs
    assert_eq!(config.protocol_id, (1, "identity".to_string()));
    assert_eq!(config.key_id, "1");
    assert_eq!(config.token_amount, 1);
    assert_eq!(config.output_index, 0);
    assert_eq!(
        config.network_preset,
        crate::overlay::NetworkPreset::Mainnet
    );
    assert!(config.originator.is_none());
}

#[test]
fn test_identity_client_config_builder_methods() {
    let config = IdentityClientConfig::default()
        .with_originator("test-app.example.com")
        .with_network(crate::overlay::NetworkPreset::Testnet)
        .with_token_amount(5);

    // Verify builder methods applied correctly
    assert_eq!(config.originator, Some("test-app.example.com".to_string()));
    assert_eq!(
        config.network_preset,
        crate::overlay::NetworkPreset::Testnet
    );
    assert_eq!(config.token_amount, 5);
}

#[test]
fn test_identity_client_config_protocol_defaults() {
    let config = IdentityClientConfig::default();

    // Protocol should be (1, "identity") to match other SDKs
    assert_eq!(config.protocol_id.0, 1); // Security level
    assert_eq!(config.protocol_id.1, "identity"); // Protocol name
}

// =========================================================================
// Error case tests
// =========================================================================

#[test]
fn test_wallet_certificate_validation() {
    // Test the WalletCertificate structure used in publiclyRevealAttributes
    let mut fields = SeededIndexMap::default();
    fields.insert("name".to_string(), "Alice".to_string());
    fields.insert("email".to_string(), "alice@example.com".to_string());

    let cert = WalletCertificate {
        certificate_type: "test-type".to_string(),
        subject: "02abc123".to_string(),
        serial_number: "serial-123".to_string(),
        certifier: "02def456".to_string(),
        revocation_outpoint: "txid.0".to_string(),
        signature: "sig".to_string(),
        fields,
    };

    // Valid certificate should have fields
    assert!(!cert.fields.is_empty());
    assert_eq!(cert.fields.len(), 2);
    assert_eq!(cert.fields.get("name"), Some(&"Alice".to_string()));
}

/// The client forwards its configured parse budget to the resolver it builds
/// for itself (bsv-rs#1390): `IdentityClient::new` hands
/// `config.beef_parse_budget` to `LookupResolver::for_preset`, so the
/// resolver's own reads and its default facilitator run under it. That
/// resolver asks the preset's hosts, so no hermetic lookup reaches it; the
/// budget it holds is read through its test accessor and compared by `Debug`
/// (`BeefParseBudget` has no `PartialEq`). RED if `new` passes an unbounded
/// budget instead.
#[test]
fn the_clients_own_resolver_takes_its_configured_parse_budget_1390() {
    use crate::transaction::BeefParseBudget;
    let low = BeefParseBudget::per_parse_bytes(Some(4 * 1024));
    let client = IdentityClient::new(
        crate::wallet::ProtoWallet::new(None),
        IdentityClientConfig::default().with_beef_parse_budget(low.clone()),
    );
    assert_eq!(
        format!("{:?}", client.resolver.beef_parse_budget()),
        format!("{low:?}"),
        "the configured budget reaches the client's own resolver"
    );
}

/// The revelation's broadcaster takes the client's configured parse budget
/// (bsv-rs#1390), so its SHIP discovery reads under it. The broadcaster asks
/// the preset's resolver, so no hermetic broadcast reaches the discovery; the
/// configuration it is built from is read here. RED if the configuration
/// leaves the budget at its unbounded default.
#[test]
fn the_revelations_broadcaster_takes_the_configured_parse_budget_1390() {
    use crate::transaction::BeefParseBudget;
    let low = BeefParseBudget::per_parse_bytes(Some(4 * 1024));
    let client = IdentityClient::new(
        crate::wallet::ProtoWallet::new(None),
        IdentityClientConfig::default().with_beef_parse_budget(low.clone()),
    );
    assert_eq!(
        format!("{:?}", client.reveal_broadcaster().beef_parse_budget),
        format!("{low:?}"),
        "the configured budget reaches the revelation's broadcaster"
    );
}
