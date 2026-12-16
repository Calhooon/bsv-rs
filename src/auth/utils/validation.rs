//! Certificate validation utilities.
//!
//! This module provides utilities for validating certificates in
//! authentication messages.

use crate::auth::certificates::VerifiableCertificate;
use crate::auth::types::{AuthMessage, RequestedCertificateSet};
use crate::primitives::PublicKey;
use crate::wallet::WalletInterface;
use crate::{Error, Result};

/// The reference's bound on the number of certificates in one message
/// (`ts-stack@edf6e03`
/// `packages/sdk/src/auth/utils/validateCertificates.ts:9`).
const MAX_CERTIFICATES: usize = 100;

/// Validates certificates in an authentication message.
///
/// Performs, for each certificate, the reference's per-certificate checks
/// (`ts-stack@edf6e03`
/// `packages/sdk/src/auth/utils/validateCertificates.ts:82-134`):
/// 1. Certificate subject matches message sender
/// 2. Certificate signature is valid
/// 3. Under a requested set, the certifier and the type are requested
/// 4. The verifier's wallet decrypts the disclosed fields
/// 5. Under a requested set, the disclosed fields are a non-empty subset of
///    the requested fields
///
/// The batch is bounded at the reference's figure: a message carrying more
/// than 100 certificates is refused in the reference's words
/// (`AuthMessage cannot contain more than 100 certificates.`,
/// `ts-stack@edf6e03`
/// `packages/sdk/src/auth/utils/validateCertificates.ts:9,76-77`), before any
/// per-certificate work.
///
/// When the message carries no certificates and no requested set requires
/// them, this returns `Ok(())`: nothing is required. The reference instead
/// returns an error for a message that carries no certificates
/// (`validateCertificates.ts:73-75`).
///
/// # Arguments
/// * `verifier_wallet` - Wallet for field decryption
/// * `message` - The authentication message containing certificates
/// * `certificates_requested` - Optional certificate requirements
/// * `originator` - Application originator
///
/// # Errors
/// Returns an error if any certificate fails validation.
pub async fn validate_certificates<W: WalletInterface>(
    verifier_wallet: &W,
    message: &AuthMessage,
    certificates_requested: Option<&RequestedCertificateSet>,
    originator: Option<&str>,
) -> Result<()> {
    let certs = match &message.certificates {
        Some(c) if !c.is_empty() => c,
        _ => {
            // If certificates were requested but none provided
            if let Some(req) = certificates_requested {
                if !req.is_empty() {
                    return Err(Error::AuthError(
                        "Required certificates not provided".into(),
                    ));
                }
            }
            // No certificates and no non-empty requested set: nothing is
            // required, so this is accepted. The reference instead returns an
            // error for any message that carries no certificates
            // (`validateCertificates.ts:73-75`).
            return Ok(());
        }
    };

    // The reference bounds the batch at MAX_CERTIFICATES before any
    // per-certificate work (`validateCertificates.ts:76-77`).
    if certs.len() > MAX_CERTIFICATES {
        return Err(Error::AuthError(format!(
            "AuthMessage cannot contain more than {MAX_CERTIFICATES} certificates."
        )));
    }

    let sender_key = &message.identity_key;

    for cert in certs {
        validate_certificate(
            verifier_wallet,
            cert,
            sender_key,
            certificates_requested,
            originator,
        )
        .await?;
    }

    Ok(())
}

/// Validates a single certificate.
///
/// # Arguments
/// * `verifier_wallet` - Wallet for field decryption
/// * `cert` - The certificate to validate
/// * `sender_key` - Expected subject public key
/// * `certificates_requested` - Optional certificate requirements
/// * `originator` - Application originator
///
/// # Errors
///
/// `Error::AuthError` for a subject other than `sender_key`, a signature `verify`
/// does not accept, and under `certificates_requested` an unrequested certifier or
/// type or disclosed fields that are empty or not a subset of the requested ones;
/// `Error::CertificateValidationError` from `decrypt_fields` for an empty keyring,
/// one of more than 100 entries, or a field that does not decrypt (a wallet error from
/// `decrypt` included).
pub async fn validate_certificate<W: WalletInterface>(
    verifier_wallet: &W,
    cert: &VerifiableCertificate,
    sender_key: &PublicKey,
    certificates_requested: Option<&RequestedCertificateSet>,
    originator: Option<&str>,
) -> Result<()> {
    // 1. Verify subject matches sender, in the reference's words
    // (`validateCertificates.ts:82-86`), as the Peer path emits them (#445).
    check_subject_is_sender(cert, sender_key)?;

    let serial = cert.certificate.serial_number_base64();

    // 2. Verify certificate signature: `false` for every failure under it,
    // refused in the reference's words (`validateCertificates.ts:99-104`; #299)
    if !cert.verify()? {
        return Err(Error::AuthError(format!(
            "The signature for the certificate with serial number {serial} is invalid!"
        )));
    }

    // 3. Under a requested set, the certifier and the type are matched as the
    // reference's `validateCertificates` matches them, each refused in its
    // words (`ts-stack@edf6e03`
    // `packages/sdk/src/auth/utils/validateCertificates.ts:107-123`); the same
    // check the Peer path runs (#445).
    let requested_fields = match certificates_requested {
        Some(req) => {
            let certifier_hex = cert.certificate.certifier.to_hex();
            if !req.certifiers.contains(&certifier_hex) {
                return Err(Error::AuthError(format!(
                    "Certificate with serial number {serial} has an unrequested certifier: {certifier_hex}"
                )));
            }
            let type_b64 = cert.certificate.type_base64();
            Some(req.types.get(&type_b64).ok_or_else(|| {
                Error::AuthError(format!(
                    "Certificate with type {type_b64} was not requested"
                ))
            })?)
        }
        None => None,
    };

    // 4. Decrypt the disclosed fields with the verifier's wallet, as the
    // reference does for every certificate (`:126-131`); an empty keyring is
    // refused by `decrypt_fields` in the reference's words.
    let disclosed = cert
        .clone()
        .decrypt_fields(verifier_wallet, None, None, originator)
        .await?;

    // 5. Under a requested set, the disclosed fields are a non-empty subset of
    // the requested set, the reference's `assertRequestedDisclosedFields`
    // (`:11-43`, `:132-134`).
    if let Some(requested) = requested_fields {
        if disclosed.is_empty() || disclosed.keys().any(|field| !requested.contains(field)) {
            return Err(Error::AuthError(format!(
                "Certificate {serial} did not reveal a non-empty requested field set"
            )));
        }
    }

    Ok(())
}

/// The certificate's subject is the message's sender, refused in the
/// reference's words otherwise (`validateCertificates.ts:82-86`).
fn check_subject_is_sender(cert: &VerifiableCertificate, sender_key: &PublicKey) -> Result<()> {
    if &cert.certificate.subject != sender_key {
        return Err(Error::AuthError(format!(
            "The subject of one of your certificates (\"{}\") is not the same as the request sender (\"{}\").",
            cert.certificate.subject.to_hex(),
            sender_key.to_hex()
        )));
    }
    Ok(())
}

/// Checks if certificates match the requested requirements.
///
/// Does not perform cryptographic verification, just checks types
/// and certifiers against requirements.
pub fn certificates_match_request(
    certs: &[VerifiableCertificate],
    requested: &RequestedCertificateSet,
) -> bool {
    if requested.is_empty() {
        return true;
    }

    // Check each requested type is satisfied
    for (type_id, required_fields) in &requested.types {
        let matching_cert = certs.iter().find(|c| {
            let cert_type_b64 = c.certificate.type_base64();
            cert_type_b64 == *type_id
        });

        let Some(cert) = matching_cert else {
            return false;
        };

        // Check certifier is trusted
        if !requested.certifiers.is_empty() {
            let certifier_hex = cert.certificate.certifier.to_hex();
            if !requested.certifiers.contains(&certifier_hex) {
                return false;
            }
        }

        // Check required fields are in keyring
        for field in required_fields {
            if !cert.keyring.contains_key(field) {
                return false;
            }
        }
    }

    true
}

/// Validates the encoding of a certificate's fields.
///
/// This function checks that a certificate's structural encoding is well-formed:
///
/// - Certificate type is exactly 32 bytes
/// - Serial number is exactly 32 bytes
/// - Subject and certifier are valid compressed public keys
/// - All field names are non-empty and at most 50 bytes (UTF-8)
/// - If a signature is present, it is a valid DER encoding
///
/// This is analogous to the TypeScript SDK's certificate field validation
/// in `validationHelpers.ts`.
///
/// # Arguments
///
/// * `cert` - The certificate to validate
///
/// # Returns
///
/// `Ok(())` if the certificate encoding is valid, or an error describing
/// the first validation failure found.
///
/// # Errors
///
/// `Error::CertificateValidationError` for a type that is not 32 bytes, a field name
/// that is empty or over 50 bytes, a signature that is empty or not DER, and a
/// revocation outpoint that is the null sentinel.
///
/// # Example
///
/// ```rust,ignore
/// use bsv_rs::auth::utils::validate_certificate_encoding;
/// use bsv_rs::auth::Certificate;
///
/// let cert = Certificate::new(
///     [1u8; 32], [2u8; 32],
///     subject_pubkey, certifier_pubkey,
/// );
/// validate_certificate_encoding(&cert)?;
/// ```
pub fn validate_certificate_encoding(cert: &crate::auth::certificates::Certificate) -> Result<()> {
    // The type is 32 bytes: by construction until #843, a check since (a
    // `CertificateType` holds an existing certificate's 1 to 128, which can
    // verify: this refuses its encoding as a new certificate, not its
    // signature).
    if cert.cert_type.as_array().is_none() {
        return Err(Error::CertificateValidationError(format!(
            "Certificate type must be 32 bytes, got {}",
            cert.cert_type.as_bytes().len()
        )));
    }
    // serial_number is always [u8; 32], so it's always valid by construction.

    check_party_keys(cert)?;

    // Validate field names: non-empty, max 50 bytes UTF-8.
    for field_name in cert.fields.keys() {
        if field_name.is_empty() {
            return Err(Error::CertificateValidationError(
                "Field name cannot be empty".into(),
            ));
        }
        if field_name.len() > 50 {
            return Err(Error::CertificateValidationError(format!(
                "Field name of {} bytes exceeds 50 bytes",
                field_name.len()
            )));
        }
    }

    // Validate signature DER encoding if present.
    if let Some(ref sig_bytes) = cert.signature {
        if sig_bytes.is_empty() {
            return Err(Error::CertificateValidationError(
                "Signature present but empty".into(),
            ));
        }
        crate::primitives::ec::Signature::from_der(sig_bytes).map_err(|_| {
            Error::CertificateValidationError("Signature is not valid DER encoding".into())
        })?;
    }

    // Validate revocation outpoint if present.
    if let Some(ref outpoint) = cert.revocation_outpoint {
        // Outpoint txid should be 32 bytes (always is by type) and vout should be reasonable
        if outpoint.txid.is_null() && outpoint.vout == 0 {
            return Err(Error::CertificateValidationError(
                "Revocation outpoint is the null sentinel (all-zero txid, vout 0)".into(),
            ));
        }
    }

    Ok(())
}

/// The subject and the certifier are valid compressed public keys.
fn check_party_keys(cert: &crate::auth::certificates::Certificate) -> Result<()> {
    // Validate subject is a valid public key by checking it round-trips.
    let subject_bytes = cert.subject.to_compressed();
    if subject_bytes.len() != 33 {
        return Err(Error::CertificateValidationError(
            "Subject public key must be 33 bytes compressed".into(),
        ));
    }
    PublicKey::from_bytes(&subject_bytes).map_err(|_| {
        Error::CertificateValidationError("Subject is not a valid public key".into())
    })?;

    // Validate certifier is a valid public key.
    let certifier_bytes = cert.certifier.to_compressed();
    if certifier_bytes.len() != 33 {
        return Err(Error::CertificateValidationError(
            "Certifier public key must be 33 bytes compressed".into(),
        ));
    }
    PublicKey::from_bytes(&certifier_bytes).map_err(|_| {
        Error::CertificateValidationError("Certifier is not a valid public key".into())
    })?;
    Ok(())
}

/// Validates that a [`RequestedCertificateSet`] is well-formed.
///
/// This function checks the structural validity of a certificate request:
///
/// - All certifier entries are valid hex-encoded compressed public keys (66 hex chars)
/// - All type IDs are valid base64 strings that decode to exactly 32 bytes
/// - All field names within each type are non-empty and at most 50 bytes (UTF-8)
/// - The set is not empty (at least one type must be specified)
///
/// This is analogous to the TypeScript SDK's validation of certificate-related
/// arguments in `validationHelpers.ts`.
///
/// # Arguments
///
/// * `requested` - The certificate request set to validate
///
/// # Returns
///
/// `Ok(())` if the request set is valid, or an error describing the first
/// validation failure found.
///
/// # Errors
///
/// `Error::CertificateValidationError` for a set with no type, a certifier that is
/// empty, not 66 characters, not hex or no public key, a type ID that is empty, not
/// base64 or not 32 bytes, and a field name that is empty or over 50 bytes.
///
/// # Example
///
/// ```rust,ignore
/// use bsv_rs::auth::{RequestedCertificateSet, utils::validate_requested_certificate_set};
///
/// let mut req = RequestedCertificateSet::new();
/// req.add_certifier("02abc...".to_string());
/// req.add_type("base64_type_id".to_string(), vec!["name".into(), "email".into()]);
///
/// validate_requested_certificate_set(&req)?;
/// ```
///
/// The reference's `Peer` calls [`assert_requested_certificate_set`](super::assert_requested_certificate_set) (its
/// `assertRequestedCertificateSet`, in its words) on its own policy and on
/// a received certificateRequest (#294); this checker is the stricter one
/// kept for callers that want it, and `Peer` does not call it.
pub fn validate_requested_certificate_set(requested: &RequestedCertificateSet) -> Result<()> {
    // Must have at least one type specified to be useful.
    if requested.types.is_empty() {
        return Err(Error::CertificateValidationError(
            "Requested certificate set must specify at least one type".into(),
        ));
    }

    check_requested_certifiers(requested)?;

    // Validate type IDs and field names.
    for (type_id, fields) in &requested.types {
        let trimmed = type_id.trim();
        if trimmed.is_empty() {
            return Err(Error::CertificateValidationError(
                "Certificate type ID cannot be empty".into(),
            ));
        }

        // Type ID should be valid base64 decoding to 32 bytes.
        let decoded = crate::primitives::from_base64(trimmed).map_err(|_| {
            Error::CertificateValidationError(format!(
                "Certificate type of {} characters is not valid base64",
                trimmed.chars().count()
            ))
        })?;

        if decoded.len() != 32 {
            return Err(Error::CertificateValidationError(format!(
                "Certificate type of {} characters decodes to {} bytes, expected 32",
                trimmed.chars().count(),
                decoded.len()
            )));
        }

        // Validate field names.
        for field_name in fields {
            if field_name.is_empty() {
                return Err(Error::CertificateValidationError(format!(
                    "Field name in type '{trimmed}' cannot be empty"
                )));
            }
            if field_name.len() > 50 {
                return Err(Error::CertificateValidationError(format!(
                    "Field name of {} bytes in type '{trimmed}' exceeds 50 bytes",
                    field_name.len()
                )));
            }
        }
    }

    Ok(())
}

/// Each requested certifier is the hex of a 33-byte compressed public key.
fn check_requested_certifiers(requested: &RequestedCertificateSet) -> Result<()> {
    // Validate certifier hex strings.
    for (i, certifier_hex) in requested.certifiers.iter().enumerate() {
        let trimmed = certifier_hex.trim();
        if trimmed.is_empty() {
            return Err(Error::CertificateValidationError(format!(
                "Certifier at index {i} is empty"
            )));
        }

        // Should be valid hex, 66 chars (33 bytes compressed pubkey).
        if trimmed.len() != 66 {
            return Err(Error::CertificateValidationError(format!(
                "Certifier of {} characters is not a 33-byte compressed public key (expected 66 hex chars, got {})",
                trimmed.chars().count(),
                trimmed.len()
            )));
        }

        // Try to parse as a public key.
        let bytes = crate::primitives::from_hex(trimmed).map_err(|_| {
            Error::CertificateValidationError(format!(
                "Certifier of {} characters is not valid hex",
                trimmed.chars().count()
            ))
        })?;

        PublicKey::from_bytes(&bytes).map_err(|_| {
            Error::CertificateValidationError(format!(
                "Certifier of {} characters is not a valid public key",
                trimmed.chars().count()
            ))
        })?;
    }
    Ok(())
}

#[cfg(test)]
#[path = "validation_tests.rs"]
mod unit_tests;
