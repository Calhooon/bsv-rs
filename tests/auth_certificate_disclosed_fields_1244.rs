//! `validate_certificate` applies the reference's per-certificate check
//! (`ts-stack@edf6e03`
//! `packages/sdk/src/auth/utils/validateCertificates.ts:11-43,107-134`): under
//! a requested set the certifier and type are requested, the verifier's wallet
//! decrypts the disclosed fields, and the disclosed set is a non-empty subset
//! of the requested fields; an empty keyring is refused by the decrypt step in
//! the reference's words. The standalone helper runs the same check the Peer
//! path runs (#445), the one validator both certificate paths share.
//! `validate_certificates` bounds the batch at the reference's figure
//! (`:9,76-77`): a message carrying more than 100 certificates is refused in
//! the reference's words, before any per-certificate work.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code
#![cfg(feature = "auth")]

use bsv_rs::auth::certificates::{Certificate, MasterCertificate, VerifiableCertificate};
use bsv_rs::auth::utils::{validate_certificate, validate_certificates};
use bsv_rs::auth::{AuthMessage, MessageType, RequestedCertificateSet};
use bsv_rs::primitives::{to_base64, PrivateKey, PublicKey};
use bsv_rs::wallet::ProtoWallet;
use bsv_rs::Error;
use indexmap::IndexMap;

const CERTIFIER: u8 = 42;
const SUBJECT: u8 = 9;
const VERIFIER: u8 = 41;
const CERT_TYPE: u8 = 1;
const SERIAL: u8 = 2;

fn key(n: u8) -> PrivateKey {
    PrivateKey::from_hex(&format!("{n:064x}")).unwrap()
}

fn subject_key() -> PublicKey {
    key(SUBJECT).public_key()
}

fn verifier() -> ProtoWallet {
    ProtoWallet::new(Some(key(VERIFIER)))
}

fn serial_b64() -> String {
    to_base64(&[SERIAL; 32])
}

/// A signed certificate of the subject with an empty verifier keyring.
fn empty_keyring_cert() -> VerifiableCertificate {
    let mut cert = Certificate::new(
        [CERT_TYPE; 32],
        [SERIAL; 32],
        subject_key(),
        key(CERTIFIER).public_key(),
    );
    cert.sign(&key(CERTIFIER)).unwrap();
    VerifiableCertificate::from_certificate(cert)
}

/// A signed certificate carrying `fields`, revealing only `reveal` to the
/// verifier (built by the crate's own master-certificate writer).
async fn revealed_cert(fields: &[(&str, &str)], reveal: &[&str]) -> VerifiableCertificate {
    let field_map: IndexMap<String, String> = fields
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect();
    let master = MasterCertificate::issue_for_subject(
        &ProtoWallet::new(Some(key(CERTIFIER))),
        &key(CERTIFIER),
        subject_key(),
        field_map,
        [CERT_TYPE; 32],
        Some([SERIAL; 32]),
        Some("test"),
    )
    .await
    .unwrap();
    let reveal: Vec<String> = reveal.iter().map(|s| (*s).to_string()).collect();
    let keyring = MasterCertificate::create_keyring_for_verifier(
        &ProtoWallet::new(Some(key(SUBJECT))),
        &key(CERTIFIER).public_key(),
        &key(VERIFIER).public_key(),
        &master.certificate.fields,
        &reveal,
        &master.master_keyring,
        &master.certificate.serial_number,
        None,
        None,
        Some("test"),
    )
    .await
    .unwrap();
    VerifiableCertificate::new(master.certificate, keyring)
}

fn policy(certifiers: &[u8], ty: u8, fields: &[&str]) -> RequestedCertificateSet {
    let mut req = RequestedCertificateSet::new();
    for c in certifiers {
        req.add_certifier(key(*c).public_key().to_hex());
    }
    req.add_type(
        to_base64(&[ty; 32]),
        fields.iter().map(|s| (*s).to_string()).collect(),
    );
    req
}

#[tokio::test]
async fn a_field_request_requires_a_decryptable_disclosed_set() {
    let req = policy(&[CERTIFIER], CERT_TYPE, &["email"]);
    let result = validate_certificate(
        &verifier(),
        &empty_keyring_cert(),
        &subject_key(),
        Some(&req),
        Some("test"),
    )
    .await;
    assert_eq!(
        result,
        Err(Error::CertificateValidationError(
            "A keyring is required to decrypt certificate fields for the verifier.".into()
        ))
    );
}

#[tokio::test]
async fn every_certificate_is_decrypted_even_without_a_requested_set() {
    let result = validate_certificate(
        &verifier(),
        &empty_keyring_cert(),
        &subject_key(),
        None,
        Some("test"),
    )
    .await;
    assert_eq!(
        result,
        Err(Error::CertificateValidationError(
            "A keyring is required to decrypt certificate fields for the verifier.".into()
        ))
    );
}

#[tokio::test]
async fn a_certificate_revealing_an_unrequested_field_is_refused() {
    let cert = revealed_cert(&[("name", "Alice"), ("email", "a@e.invalid")], &["name"]).await;
    let req = policy(&[CERTIFIER], CERT_TYPE, &["email"]);
    let result =
        validate_certificate(&verifier(), &cert, &subject_key(), Some(&req), Some("test")).await;
    assert_eq!(
        result,
        Err(Error::AuthError(format!(
            "Certificate {} did not reveal a non-empty requested field set",
            serial_b64()
        )))
    );
}

#[tokio::test]
async fn a_certificate_revealing_a_requested_subset_is_accepted() {
    let cert = revealed_cert(&[("name", "Alice"), ("email", "a@e.invalid")], &["name"]).await;
    let req = policy(&[CERTIFIER], CERT_TYPE, &["name", "email"]);
    let result =
        validate_certificate(&verifier(), &cert, &subject_key(), Some(&req), Some("test")).await;
    assert_eq!(result, Ok(()));
}

#[tokio::test]
async fn a_policy_with_no_certifiers_refuses_every_certificate() {
    let req = policy(&[], CERT_TYPE, &["email"]);
    let result = validate_certificate(
        &verifier(),
        &empty_keyring_cert(),
        &subject_key(),
        Some(&req),
        Some("test"),
    )
    .await;
    assert_eq!(
        result,
        Err(Error::AuthError(format!(
            "Certificate with serial number {} has an unrequested certifier: {}",
            serial_b64(),
            key(CERTIFIER).public_key().to_hex()
        )))
    );
}

#[tokio::test]
async fn a_policy_that_does_not_request_the_type_refuses_it() {
    // The policy trusts the certifier but requests a different type.
    let req = policy(&[CERTIFIER], CERT_TYPE + 1, &["email"]);
    let result = validate_certificate(
        &verifier(),
        &empty_keyring_cert(),
        &subject_key(),
        Some(&req),
        Some("test"),
    )
    .await;
    assert_eq!(
        result,
        Err(Error::AuthError(format!(
            "Certificate with type {} was not requested",
            to_base64(&[CERT_TYPE; 32])
        )))
    );
}

#[tokio::test]
async fn a_decryptable_certificate_is_accepted_without_a_requested_set() {
    // With no requested set, the verifier's wallet still decrypts the
    // disclosed fields; a keyring it can read is accepted.
    let cert = revealed_cert(&[("name", "Alice")], &["name"]).await;
    let result = validate_certificate(&verifier(), &cert, &subject_key(), None, Some("test")).await;
    assert_eq!(result, Ok(()));
}

#[tokio::test]
async fn a_full_reveal_of_the_requested_fields_is_accepted() {
    // The disclosed set equal to the requested set is a non-empty subset.
    let cert = revealed_cert(&[("name", "Alice")], &["name"]).await;
    let req = policy(&[CERTIFIER], CERT_TYPE, &["name"]);
    let result =
        validate_certificate(&verifier(), &cert, &subject_key(), Some(&req), Some("test")).await;
    assert_eq!(result, Ok(()));
}

/// A message carrying `n` clones of one valid, decryptable certificate of the
/// subject.
async fn message_of(n: usize) -> AuthMessage {
    let cert = revealed_cert(&[("name", "Alice")], &["name"]).await;
    let mut msg = AuthMessage::new(MessageType::CertificateResponse, subject_key());
    msg.certificates = Some(vec![cert; n]);
    msg
}

#[tokio::test]
async fn a_batch_over_the_reference_limit_is_refused() {
    // The batch helper bounds the count at the reference's figure, before any
    // per-certificate work; otherwise every one of these would be accepted.
    let msg = message_of(101).await;
    let result = validate_certificates(&verifier(), &msg, None, Some("test")).await;
    assert_eq!(
        result,
        Err(Error::AuthError(
            "AuthMessage cannot contain more than 100 certificates.".into()
        ))
    );
}

#[tokio::test]
async fn a_batch_at_the_reference_limit_is_accepted() {
    let msg = message_of(100).await;
    let result = validate_certificates(&verifier(), &msg, None, Some("test")).await;
    assert_eq!(result, Ok(()));
}

#[tokio::test]
async fn a_certificate_whose_subject_is_not_the_sender_is_refused_in_the_reference_words() {
    let sender = key(VERIFIER).public_key();
    let result = validate_certificate(
        &verifier(),
        &empty_keyring_cert(),
        &sender,
        None,
        Some("test"),
    )
    .await;
    assert_eq!(
        result,
        Err(Error::AuthError(format!(
            "The subject of one of your certificates (\"{}\") is not the same as the request sender (\"{}\").",
            subject_key().to_hex(),
            sender.to_hex()
        )))
    );
}
