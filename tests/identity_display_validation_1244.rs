//! A display record is built as the reference's `parseIdentity` builds it
//! (bsv-rs#1244).
//!
//! The reference refuses a record with an unsafe URL scheme, embedded
//! credentials, a control character, an oversized member or more than 100
//! decrypted fields, and does so before it builds the `DisplayableIdentity`
//! (`ts-stack@edf6e03` `packages/sdk/src/identity/IdentityClient.ts:42-118`,
//! `:1044-1232`, byte-identical at the head `11faa7d16`:
//! `identityString`, `identityResource`, `hasUnsafeDisplayControl`,
//! `isUnsafeRecordKey`). `IdentityClient::parse_identity` answers `Result`
//! and refuses each in the reference's sentence; a record the reference
//! builds is built here unchanged.
//!
//! The values here are typed from the reference's rules, never computed from
//! the code under test; the fixtures are built by this crate's own types.
#![cfg(feature = "identity")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use bsv_rs::identity::{IdentityClient, KnownCertificateType};
use bsv_rs::wallet::{IdentityCertificate, IdentityCertifier, ProtoWallet, WalletCertificate};
use bsv_rs::Error;
use bsv_rs::SeededIndexMap;

const SUBJECT: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

fn certifier(name: &str, icon: &str) -> IdentityCertifier {
    IdentityCertifier {
        name: name.to_string(),
        icon_url: icon.to_string(),
        description: String::new(),
        trust: 5,
    }
}

fn fields(pairs: &[(&str, &str)]) -> SeededIndexMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect()
}

fn x_cert(
    decrypted: SeededIndexMap<String, String>,
    certifier_info: IdentityCertifier,
) -> IdentityCertificate {
    record(
        KnownCertificateType::XCert.type_id(),
        SUBJECT,
        decrypted,
        certifier_info,
    )
}

fn record(
    type_id: &str,
    subject: &str,
    decrypted: SeededIndexMap<String, String>,
    certifier_info: IdentityCertifier,
) -> IdentityCertificate {
    IdentityCertificate {
        certificate: WalletCertificate {
            certificate_type: type_id.to_string(),
            subject: subject.to_string(),
            serial_number: String::new(),
            certifier: String::new(),
            revocation_outpoint: String::new(),
            signature: String::new(),
            fields: SeededIndexMap::default(),
        },
        certifier_info,
        publicly_revealed_keyring: SeededIndexMap::default(),
        decrypted_fields: decrypted,
    }
}

fn refusal(cert: &IdentityCertificate) -> String {
    match IdentityClient::<ProtoWallet>::parse_identity(cert) {
        Err(Error::IdentityError(message)) => message,
        other => panic!("expected an IdentityError refusal, got {other:?}"),
    }
}

/// A record whose shown values are safe is built, byte for byte.
#[test]
fn a_safe_record_is_built() {
    let cert = x_cert(
        fields(&[
            ("userName", "alice"),
            ("profilePhoto", "https://example.com/alice.png"),
        ]),
        certifier("SocialCert", "https://socialcert.net/favicon.ico"),
    );
    let shown = IdentityClient::<ProtoWallet>::parse_identity(&cert).unwrap();
    assert_eq!(shown.name, "alice");
    assert_eq!(shown.avatar_url, "https://example.com/alice.png");
    assert_eq!(shown.badge_icon_url, "https://socialcert.net/favicon.ico");
    assert_eq!(shown.identity_key, SUBJECT);
}

/// A scheme-less avatar (a UHRP token) and a tab in a field are built, as the
/// reference admits them (`hasUnsafeDisplayControl` allows 9, 10, 13;
/// `identityResource` returns a scheme-less value).
#[test]
fn a_scheme_less_resource_and_an_allowed_control_are_built() {
    let cert = x_cert(
        fields(&[
            ("userName", "a\tb"),
            (
                "profilePhoto",
                "XUTZxep7BBghAJbSBwTjNfmcsDdRFs5EaGEgkESGSgjJVYgMEizu",
            ),
        ]),
        certifier("SocialCert", "https://socialcert.net/favicon.ico"),
    );
    let shown = IdentityClient::<ProtoWallet>::parse_identity(&cert).unwrap();
    assert_eq!(shown.name, "a\tb");
    assert_eq!(
        shown.avatar_url,
        "XUTZxep7BBghAJbSBwTjNfmcsDdRFs5EaGEgkESGSgjJVYgMEizu"
    );
}

/// An avatar whose scheme is not http(s) refuses in the reference's words.
#[test]
fn an_unsafe_avatar_scheme_is_refused() {
    let cert = x_cert(
        fields(&[
            ("userName", "alice"),
            ("profilePhoto", "ftp://example.com/a.png"),
        ]),
        certifier("SocialCert", "https://socialcert.net/favicon.ico"),
    );
    assert_eq!(
        refusal(&cert),
        "Invalid display identity: avatarURL uses an unsafe URL scheme"
    );
}

/// An avatar carrying credentials refuses in the reference's words.
#[test]
fn an_avatar_with_credentials_is_refused() {
    let cert = x_cert(
        fields(&[
            ("userName", "alice"),
            ("profilePhoto", "https://user:pass@example.com/a.png"),
        ]),
        certifier("SocialCert", "https://socialcert.net/favicon.ico"),
    );
    assert_eq!(
        refusal(&cert),
        "Invalid display identity: avatarURL must not contain credentials"
    );
}

/// An avatar with an http(s) scheme that does not parse as a URL refuses in
/// the reference's words.
#[test]
fn an_unparseable_avatar_url_is_refused() {
    let cert = x_cert(
        fields(&[("userName", "alice"), ("profilePhoto", "https://")]),
        certifier("SocialCert", "https://socialcert.net/favicon.ico"),
    );
    assert_eq!(
        refusal(&cert),
        "Invalid display identity: avatarURL must be a valid resource URL"
    );
}

/// A certifier icon whose scheme is not http(s) refuses in the reference's
/// words, before any field is shown.
#[test]
fn an_unsafe_certifier_icon_scheme_is_refused() {
    let cert = x_cert(
        fields(&[("userName", "alice")]),
        certifier("SocialCert", "data:image/png;base64,AAAA"),
    );
    assert_eq!(
        refusal(&cert),
        "Invalid display identity: certifierInfo.iconUrl uses an unsafe URL scheme"
    );
}

/// A read field carrying a control character refuses in the reference's words.
#[test]
fn a_field_control_character_is_refused() {
    let cert = x_cert(
        fields(&[("userName", "al\u{202e}ice")]),
        certifier("SocialCert", "https://socialcert.net/favicon.ico"),
    );
    assert_eq!(
        refusal(&cert),
        "Invalid display identity: decryptedFields.userName is oversized or contains unsafe controls"
    );
}

/// A read field over 4096 UTF-8 bytes refuses in the reference's words.
#[test]
fn an_oversized_field_is_refused() {
    let cert = x_cert(
        fields(&[("userName", &"a".repeat(4097))]),
        certifier("SocialCert", "https://socialcert.net/favicon.ico"),
    );
    assert_eq!(
        refusal(&cert),
        "Invalid display identity: decryptedFields.userName is oversized or contains unsafe controls"
    );
}

/// A `type` over 256 UTF-8 bytes refuses in the reference's words, before the
/// type switch.
#[test]
fn an_oversized_type_is_refused() {
    let cert = record(
        &"t".repeat(257),
        SUBJECT,
        fields(&[("name", "x")]),
        certifier("SocialCert", "https://socialcert.net/favicon.ico"),
    );
    assert_eq!(
        refusal(&cert),
        "Invalid display identity: type is oversized or contains unsafe controls"
    );
}

/// A `subject` over 256 UTF-8 bytes refuses in the reference's words.
#[test]
fn an_oversized_subject_is_refused() {
    let cert = x_cert(
        fields(&[("userName", "alice")]),
        certifier("SocialCert", "https://socialcert.net/favicon.ico"),
    );
    let cert = record(
        KnownCertificateType::XCert.type_id(),
        &"0".repeat(257),
        cert.decrypted_fields,
        cert.certifier_info,
    );
    assert_eq!(
        refusal(&cert),
        "Invalid display identity: subject is oversized or contains unsafe controls"
    );
}

/// A certifier name over 500 UTF-8 bytes refuses in the reference's words.
#[test]
fn an_oversized_certifier_name_is_refused() {
    let cert = x_cert(
        fields(&[("userName", "alice")]),
        certifier(&"c".repeat(501), "https://socialcert.net/favicon.ico"),
    );
    assert_eq!(
        refusal(&cert),
        "Invalid display identity: certifierInfo.name is oversized or contains unsafe controls"
    );
}

/// More than 100 decrypted fields refuses in the reference's words.
#[test]
fn too_many_decrypted_fields_is_refused() {
    let many: Vec<(String, String)> = (0..101)
        .map(|i| (format!("f{i}"), "v".to_string()))
        .collect();
    let decrypted: SeededIndexMap<String, String> = many.into_iter().collect();
    let cert = x_cert(
        decrypted,
        certifier("SocialCert", "https://socialcert.net/favicon.ico"),
    );
    assert_eq!(
        refusal(&cert),
        "Invalid display identity: decryptedFields has too many fields"
    );
}

/// A decrypted field key the reference refuses as unsafe refuses here too.
#[test]
fn an_unsafe_decrypted_field_key_is_refused() {
    let cert = x_cert(
        fields(&[("__proto__", "x"), ("userName", "alice")]),
        certifier("SocialCert", "https://socialcert.net/favicon.ico"),
    );
    assert_eq!(
        refusal(&cert),
        "Invalid display identity: decryptedFields contains an unsafe field"
    );
}

/// A subject carrying a control character refuses in the reference's words.
#[test]
fn a_subject_control_character_is_refused() {
    let cert = record(
        KnownCertificateType::XCert.type_id(),
        "02\u{7f}ab",
        fields(&[("userName", "alice")]),
        certifier("SocialCert", "https://socialcert.net/favicon.ico"),
    );
    assert_eq!(
        refusal(&cert),
        "Invalid display identity: subject is oversized or contains unsafe controls"
    );
}

/// A resource at the 2048 UTF-8 byte bound is built, as the reference admits
/// it (`MAX_IDENTITY_RESOURCE_BYTES`, `IdentityClient.ts:43,:107`).
#[test]
fn a_resource_at_the_byte_bound_is_built() {
    let avatar = "a".repeat(2048);
    let cert = x_cert(
        fields(&[("userName", "alice"), ("profilePhoto", &avatar)]),
        certifier("SocialCert", "https://socialcert.net/favicon.ico"),
    );
    let shown = IdentityClient::<ProtoWallet>::parse_identity(&cert).unwrap();
    assert_eq!(shown.avatar_url, avatar);
}

/// A resource over the 2048 UTF-8 byte bound refuses in the reference's words.
#[test]
fn a_resource_over_the_byte_bound_is_refused() {
    let cert = x_cert(
        fields(&[("userName", "alice"), ("profilePhoto", &"a".repeat(2049))]),
        certifier("SocialCert", "https://socialcert.net/favicon.ico"),
    );
    assert_eq!(
        refusal(&cert),
        "Invalid display identity: avatarURL is oversized or contains unsafe controls"
    );
}

/// A `type` at the 256 UTF-8 byte bound is built, as the reference admits it
/// (`IdentityClient.ts:1046`).
#[test]
fn a_type_at_the_byte_bound_is_built() {
    let cert = record(
        &"t".repeat(256),
        SUBJECT,
        fields(&[("name", "x")]),
        certifier("SocialCert", "https://socialcert.net/favicon.ico"),
    );
    let shown = IdentityClient::<ProtoWallet>::parse_identity(&cert).unwrap();
    assert_eq!(shown.name, "x");
}

/// A certifier name at the 500 UTF-8 byte bound is built, as the reference
/// admits it (`IdentityClient.ts:1060-1065`).
#[test]
fn a_certifier_name_at_the_byte_bound_is_built() {
    let cert = x_cert(
        fields(&[("userName", "alice")]),
        certifier(&"c".repeat(500), "https://socialcert.net/favicon.ico"),
    );
    let shown = IdentityClient::<ProtoWallet>::parse_identity(&cert).unwrap();
    assert_eq!(shown.name, "alice");
}

/// A read field at the 4096 UTF-8 byte bound is built, as the reference
/// admits it (`MAX_IDENTITY_TEXT_BYTES`, `IdentityClient.ts:42`).
#[test]
fn a_field_at_the_byte_bound_is_built() {
    let name = "a".repeat(4096);
    let cert = x_cert(
        fields(&[("userName", &name)]),
        certifier("SocialCert", "https://socialcert.net/favicon.ico"),
    );
    let shown = IdentityClient::<ProtoWallet>::parse_identity(&cert).unwrap();
    assert_eq!(shown.name, name);
}

/// Exactly 100 decrypted fields are built, as the reference admits them
/// (`IdentityClient.ts:1052`).
#[test]
fn exactly_one_hundred_decrypted_fields_are_built() {
    let many: Vec<(String, String)> = (0..100)
        .map(|i| (format!("f{i}"), "v".to_string()))
        .collect();
    let decrypted: SeededIndexMap<String, String> = many.into_iter().collect();
    let cert = x_cert(
        decrypted,
        certifier("SocialCert", "https://socialcert.net/favicon.ico"),
    );
    assert!(IdentityClient::<ProtoWallet>::parse_identity(&cert).is_ok());
}

/// A resource whose only leading white space is a U+0085 names no scheme and
/// is built as it came, as the reference reads it: the reference's
/// `String.prototype.trim` keeps U+0085 before its scheme regex
/// (`IdentityClient.ts:106`), so the value is scheme-less and returned.
#[test]
fn a_leading_next_line_before_a_scheme_is_built_scheme_less() {
    let avatar = "\u{0085}ftp://example.com/a.png";
    let cert = x_cert(
        fields(&[("userName", "alice"), ("profilePhoto", avatar)]),
        certifier("SocialCert", "https://socialcert.net/favicon.ico"),
    );
    let shown = IdentityClient::<ProtoWallet>::parse_identity(&cert).unwrap();
    assert_eq!(shown.avatar_url, avatar);
}
