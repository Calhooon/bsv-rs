//! The unit tests of `validation.rs`: matching a requested set, the certificate encoding checks and the requested set checks.

use super::*;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::certificates::Certificate;
    use crate::primitives::PrivateKey;
    use indexmap::IndexMap;

    fn make_test_cert(certifier_key: &PrivateKey, subject: &PublicKey) -> VerifiableCertificate {
        let mut cert = Certificate::new(
            [1u8; 32],
            [2u8; 32],
            subject.clone(),
            certifier_key.public_key(),
        );
        cert.sign(certifier_key).unwrap();
        VerifiableCertificate::from_certificate(cert)
    }

    #[test]
    fn test_certificates_match_empty_request() {
        let certifier = PrivateKey::random();
        let subject = PrivateKey::random().public_key();

        let cert = make_test_cert(&certifier, &subject);
        let requested = RequestedCertificateSet::new();

        assert!(certificates_match_request(&[cert], &requested));
    }

    #[test]
    fn test_certificates_match_certifier() {
        let certifier = PrivateKey::random();
        let subject = PrivateKey::random().public_key();

        let cert = make_test_cert(&certifier, &subject);

        let mut requested = RequestedCertificateSet::new();
        requested.add_certifier(certifier.public_key().to_hex());
        requested.add_type(cert.certificate.type_base64(), vec![]);

        assert!(certificates_match_request(&[cert], &requested));
    }

    #[test]
    fn test_certificates_dont_match_wrong_certifier() {
        let certifier = PrivateKey::random();
        let other_certifier = PrivateKey::random();
        let subject = PrivateKey::random().public_key();

        let cert = make_test_cert(&certifier, &subject);

        let mut requested = RequestedCertificateSet::new();
        requested.add_certifier(other_certifier.public_key().to_hex());
        requested.add_type(cert.certificate.type_base64(), vec![]);

        assert!(!certificates_match_request(&[cert], &requested));
    }

    #[test]
    fn test_certificates_dont_match_missing_fields() {
        let certifier = PrivateKey::random();
        let subject = PrivateKey::random().public_key();

        let cert = make_test_cert(&certifier, &subject);

        let mut requested = RequestedCertificateSet::new();
        requested.add_type(
            cert.certificate.type_base64(),
            vec!["name".to_string(), "email".to_string()],
        );

        // Certificate has no keyring entries for required fields
        assert!(!certificates_match_request(&[cert], &requested));
    }

    #[test]
    fn test_certificates_match_with_keyring() {
        let certifier = PrivateKey::random();
        let subject = PrivateKey::random().public_key();

        let mut cert_inner = Certificate::new(
            [1u8; 32],
            [2u8; 32],
            subject.clone(),
            certifier.public_key(),
        );
        cert_inner.sign(&certifier).unwrap();

        let mut keyring = IndexMap::new();
        keyring.insert("name".to_string(), "AQID".to_string());
        keyring.insert("email".to_string(), "BAUG".to_string());

        let cert = VerifiableCertificate::new(cert_inner, keyring);

        let mut requested = RequestedCertificateSet::new();
        requested.add_type(
            cert.certificate.type_base64(),
            vec!["name".to_string(), "email".to_string()],
        );

        assert!(certificates_match_request(&[cert], &requested));
    }

    // =======================================
    // Tests for validate_certificate_encoding
    // =======================================

    #[test]
    fn test_validate_certificate_encoding_valid() {
        let certifier = PrivateKey::random();
        let subject = PrivateKey::random().public_key();

        let mut cert = Certificate::new([1u8; 32], [2u8; 32], subject, certifier.public_key());
        cert.set_field("name", "encrypted_value");
        cert.sign(&certifier).unwrap();

        validate_certificate_encoding(&cert).unwrap();
    }

    #[test]
    fn test_validate_certificate_encoding_no_signature() {
        let certifier = PrivateKey::random();
        let subject = PrivateKey::random().public_key();

        let cert = Certificate::new([1u8; 32], [2u8; 32], subject, certifier.public_key());

        // No signature is valid (unsigned certificate)
        validate_certificate_encoding(&cert).unwrap();
    }

    #[test]
    fn test_validate_certificate_encoding_empty_field_name() {
        let certifier = PrivateKey::random();
        let subject = PrivateKey::random().public_key();

        let mut cert = Certificate::new([1u8; 32], [2u8; 32], subject, certifier.public_key());
        cert.fields.insert("".to_string(), "AQID".to_string());

        let result = validate_certificate_encoding(&cert);
        assert!(matches!(result, Err(Error::CertificateValidationError(_))));
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("Field name cannot be empty"));
    }

    #[test]
    fn test_validate_certificate_encoding_long_field_name() {
        let certifier = PrivateKey::random();
        let subject = PrivateKey::random().public_key();

        let mut cert = Certificate::new([1u8; 32], [2u8; 32], subject, certifier.public_key());
        let long_name = "a".repeat(51);
        cert.fields.insert(long_name, "AQID".to_string());

        let result = validate_certificate_encoding(&cert);
        assert!(matches!(result, Err(Error::CertificateValidationError(_))));
        assert!(result.unwrap_err().to_string().contains("exceeds 50 bytes"));
    }

    #[test]
    fn test_validate_certificate_encoding_invalid_der_signature() {
        let certifier = PrivateKey::random();
        let subject = PrivateKey::random().public_key();

        let mut cert = Certificate::new([1u8; 32], [2u8; 32], subject, certifier.public_key());
        cert.signature = Some(vec![0xFF, 0xFF, 0xFF]); // Invalid DER

        let result = validate_certificate_encoding(&cert);
        assert!(matches!(result, Err(Error::CertificateValidationError(_))));
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("not valid DER encoding"));
    }

    #[test]
    fn test_validate_certificate_encoding_empty_signature() {
        let certifier = PrivateKey::random();
        let subject = PrivateKey::random().public_key();

        let mut cert = Certificate::new([1u8; 32], [2u8; 32], subject, certifier.public_key());
        cert.signature = Some(vec![]); // Empty signature bytes

        let result = validate_certificate_encoding(&cert);
        assert!(matches!(result, Err(Error::CertificateValidationError(_))));
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("Signature present but empty"));
    }

    #[test]
    fn test_validate_certificate_encoding_with_revocation() {
        let certifier = PrivateKey::random();
        let subject = PrivateKey::random().public_key();

        let mut cert = Certificate::new([1u8; 32], [2u8; 32], subject, certifier.public_key());
        cert.revocation_outpoint = Some(crate::wallet::types::Outpoint::new(
            crate::transaction::Txid::from_display_bytes([3u8; 32]),
            5,
        ));
        cert.sign(&certifier).unwrap();

        validate_certificate_encoding(&cert).unwrap();
    }

    #[test]
    fn test_validate_certificate_encoding_null_revocation_outpoint() {
        let certifier = PrivateKey::random();
        let subject = PrivateKey::random().public_key();

        let mut cert = Certificate::new([1u8; 32], [2u8; 32], subject, certifier.public_key());
        // Set the null sentinel outpoint explicitly
        cert.revocation_outpoint = Some(crate::wallet::types::Outpoint::new(
            crate::transaction::Txid::from_display_bytes([0u8; 32]),
            0,
        ));

        let result = validate_certificate_encoding(&cert);
        assert!(matches!(result, Err(Error::CertificateValidationError(_))));
        assert!(result.unwrap_err().to_string().contains("null sentinel"));
    }

    #[test]
    fn test_validate_certificate_encoding_50_byte_field_name() {
        let certifier = PrivateKey::random();
        let subject = PrivateKey::random().public_key();

        let mut cert = Certificate::new([1u8; 32], [2u8; 32], subject, certifier.public_key());
        let exactly_50 = "a".repeat(50);
        cert.fields.insert(exactly_50, "AQID".to_string());

        // Exactly 50 bytes should be valid
        validate_certificate_encoding(&cert).unwrap();
    }

    #[test]
    fn test_validate_certificate_encoding_multiple_fields() {
        let certifier = PrivateKey::random();
        let subject = PrivateKey::random().public_key();

        let mut cert = Certificate::new([1u8; 32], [2u8; 32], subject, certifier.public_key());
        cert.set_field("name", "alice");
        cert.set_field("email", "alice@example.com");
        cert.set_field("phone", "+1234567890");
        cert.sign(&certifier).unwrap();

        validate_certificate_encoding(&cert).unwrap();
    }

    // =======================================
    // Tests for validate_requested_certificate_set
    // =======================================

    #[test]
    fn test_validate_requested_certificate_set_valid() {
        let certifier = PrivateKey::random();
        let type_bytes = [1u8; 32];
        let type_b64 = crate::primitives::to_base64(&type_bytes);

        let mut req = RequestedCertificateSet::new();
        req.add_certifier(certifier.public_key().to_hex());
        req.add_type(type_b64, vec!["name".to_string(), "email".to_string()]);

        validate_requested_certificate_set(&req).unwrap();
    }

    #[test]
    fn test_validate_requested_certificate_set_empty_types() {
        let certifier = PrivateKey::random();

        let mut req = RequestedCertificateSet::new();
        req.add_certifier(certifier.public_key().to_hex());
        // No types specified

        let result = validate_requested_certificate_set(&req);
        assert!(matches!(result, Err(Error::CertificateValidationError(_))));
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("at least one type"));
    }

    #[test]
    fn test_validate_requested_certificate_set_invalid_certifier_hex() {
        let type_bytes = [1u8; 32];
        let type_b64 = crate::primitives::to_base64(&type_bytes);

        let mut req = RequestedCertificateSet::new();
        req.add_certifier("not_valid_hex");
        req.add_type(type_b64, vec!["name".to_string()]);

        let result = validate_requested_certificate_set(&req);
        assert!(matches!(result, Err(Error::CertificateValidationError(_))));
    }

    #[test]
    fn test_validate_requested_certificate_set_wrong_length_certifier() {
        let type_bytes = [1u8; 32];
        let type_b64 = crate::primitives::to_base64(&type_bytes);

        let mut req = RequestedCertificateSet::new();
        req.add_certifier("02abcdef"); // Too short (8 chars, need 66)
        req.add_type(type_b64, vec!["name".to_string()]);

        let result = validate_requested_certificate_set(&req);
        assert!(matches!(result, Err(Error::CertificateValidationError(_))));
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("33-byte compressed public key"));
    }

    #[test]
    fn test_validate_requested_certificate_set_empty_certifier() {
        let type_bytes = [1u8; 32];
        let type_b64 = crate::primitives::to_base64(&type_bytes);

        let mut req = RequestedCertificateSet::new();
        req.add_certifier("");
        req.add_type(type_b64, vec!["name".to_string()]);

        let result = validate_requested_certificate_set(&req);
        assert!(matches!(result, Err(Error::CertificateValidationError(_))));
        assert!(result.unwrap_err().to_string().contains("empty"));
    }

    #[test]
    fn test_validate_requested_certificate_set_invalid_type_base64() {
        let certifier = PrivateKey::random();

        let mut req = RequestedCertificateSet::new();
        req.add_certifier(certifier.public_key().to_hex());
        req.add_type("not valid base64!!!".to_string(), vec!["name".to_string()]);

        let result = validate_requested_certificate_set(&req);
        assert!(matches!(result, Err(Error::CertificateValidationError(_))));
        assert!(result.unwrap_err().to_string().contains("not valid base64"));
    }

    #[test]
    fn test_validate_requested_certificate_set_wrong_length_type() {
        let certifier = PrivateKey::random();
        // Valid base64, but decodes to 16 bytes instead of 32
        let short_type = crate::primitives::to_base64(&[1u8; 16]);

        let mut req = RequestedCertificateSet::new();
        req.add_certifier(certifier.public_key().to_hex());
        req.add_type(short_type, vec!["name".to_string()]);

        let result = validate_requested_certificate_set(&req);
        assert!(matches!(result, Err(Error::CertificateValidationError(_))));
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("decodes to 16 bytes, expected 32"));
    }

    #[test]
    fn test_validate_requested_certificate_set_empty_field_name() {
        let certifier = PrivateKey::random();
        let type_b64 = crate::primitives::to_base64(&[1u8; 32]);

        let mut req = RequestedCertificateSet::new();
        req.add_certifier(certifier.public_key().to_hex());
        req.add_type(type_b64, vec!["".to_string()]);

        let result = validate_requested_certificate_set(&req);
        assert!(matches!(result, Err(Error::CertificateValidationError(_))));
        assert!(result.unwrap_err().to_string().contains("cannot be empty"));
    }

    #[test]
    fn test_validate_requested_certificate_set_long_field_name() {
        let certifier = PrivateKey::random();
        let type_b64 = crate::primitives::to_base64(&[1u8; 32]);

        let mut req = RequestedCertificateSet::new();
        req.add_certifier(certifier.public_key().to_hex());
        req.add_type(type_b64, vec!["a".repeat(51)]);

        let result = validate_requested_certificate_set(&req);
        assert!(matches!(result, Err(Error::CertificateValidationError(_))));
        assert!(result.unwrap_err().to_string().contains("exceeds 50 bytes"));
    }

    #[test]
    fn test_validate_requested_certificate_set_empty_type_id() {
        let certifier = PrivateKey::random();

        let mut req = RequestedCertificateSet::new();
        req.add_certifier(certifier.public_key().to_hex());
        req.add_type("".to_string(), vec!["name".to_string()]);

        let result = validate_requested_certificate_set(&req);
        assert!(matches!(result, Err(Error::CertificateValidationError(_))));
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("type ID cannot be empty"));
    }

    #[test]
    fn test_validate_requested_certificate_set_no_certifiers_valid() {
        // A set with types but no certifiers is valid (any certifier accepted)
        let type_b64 = crate::primitives::to_base64(&[1u8; 32]);

        let mut req = RequestedCertificateSet::new();
        req.add_type(type_b64, vec!["name".to_string()]);

        validate_requested_certificate_set(&req).unwrap();
    }

    #[test]
    fn test_validate_requested_certificate_set_no_fields_valid() {
        // A type with no fields required is valid (just checking type exists)
        let certifier = PrivateKey::random();
        let type_b64 = crate::primitives::to_base64(&[1u8; 32]);

        let mut req = RequestedCertificateSet::new();
        req.add_certifier(certifier.public_key().to_hex());
        req.add_type(type_b64, vec![]);

        validate_requested_certificate_set(&req).unwrap();
    }

    #[test]
    fn test_validate_requested_certificate_set_multiple_types() {
        let certifier = PrivateKey::random();
        let type_b64_1 = crate::primitives::to_base64(&[1u8; 32]);
        let type_b64_2 = crate::primitives::to_base64(&[2u8; 32]);

        let mut req = RequestedCertificateSet::new();
        req.add_certifier(certifier.public_key().to_hex());
        req.add_type(type_b64_1, vec!["name".to_string()]);
        req.add_type(type_b64_2, vec!["email".to_string(), "phone".to_string()]);

        validate_requested_certificate_set(&req).unwrap();
    }
}
