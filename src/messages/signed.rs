//! BRC-77 Signed Messages
//!
//! This module implements message signing and verification per BRC-77.
//! Messages can be signed for a specific recipient or for "anyone" to verify.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use crate::primitives::{sha256, to_base64, PrivateKey, PublicKey};
use crate::wallet::KeyDeriver;
use crate::{Error, Result};

use super::SIGNED_VERSION;

/// Signs a message using BRC-77 protocol.
///
/// # Arguments
///
/// * `message` - The message bytes to sign
/// * `signer` - The sender's private key
/// * `verifier` - Optional recipient public key. If None, anyone can verify.
///
/// # Returns
///
/// The signature bytes in wire format:
/// `[version: 4] [sender_pubkey: 33] [recipient: 1 or 33] [keyID: 32] [signature: DER]`
///
/// # Errors
///
/// `CryptoError` where the platform's random source refuses the key ID's
/// draw (`the platform random source failed: ...`).
///
/// # Example
///
/// ```rust
/// use bsv_rs::primitives::PrivateKey;
/// use bsv_rs::messages::sign;
///
/// let sender = PrivateKey::random();
/// let recipient = PrivateKey::random();
///
/// // Sign for specific recipient
/// let sig = sign(b"Hello", &sender, Some(&recipient.public_key())).unwrap();
///
/// // Sign for anyone
/// let sig_anyone = sign(b"Hello", &sender, None).unwrap();
/// ```
pub fn sign(message: &[u8], signer: &PrivateKey, verifier: Option<&PublicKey>) -> Result<Vec<u8>> {
    // Generate random 32-byte key ID
    let key_id: [u8; 32] = crate::primitives::random::try_bytes32()?;
    sign_with(message, signer, verifier, key_id)
}

/// Signs a message using BRC-77 protocol with a caller-supplied key ID.
///
/// [`sign`] draws the 32-byte key ID at random and calls this; given the same
/// key ID the two write the same bytes (the signature is RFC 6979). The key
/// ID is the only value `sign` draws, so a fixed one makes the output
/// reproducible (a seed corpus, a pinned vector). This form is this crate's
/// addition: the TypeScript SDK draws the key ID inside `sign`
/// (`SignedMessage.ts:31`). Production code uses [`sign`]: a key ID reused
/// for the same signer and verifier reuses the derived signing key.
///
/// # Example
///
/// ```rust
/// use bsv_rs::primitives::PrivateKey;
/// use bsv_rs::messages::{sign_with, verify};
///
/// let sender = PrivateKey::from_bytes(&[6; 32]).unwrap();
/// let sig = sign_with(b"Hello", &sender, None, [1; 32]).unwrap();
/// assert_eq!(sig, sign_with(b"Hello", &sender, None, [1; 32]).unwrap());
/// assert!(verify(b"Hello", &sig, None).unwrap());
/// ```
///
/// # Errors
///
/// `Error::CryptoError` when the derived signing key would be zero or the
/// signature cannot be made, and `Error::PointAtInfinity` when the shared
/// point of the derivation is the point at infinity: none is reached by
/// valid keys outside a negligible chance.
pub fn sign_with(
    message: &[u8],
    signer: &PrivateKey,
    verifier: Option<&PublicKey>,
    key_id: [u8; 32],
) -> Result<Vec<u8>> {
    // Create invoice number for BRC-42 key derivation
    let key_id_base64 = to_base64(&key_id);
    let invoice_number = format!("2-message signing-{key_id_base64}");

    // Determine the verifier public key (anyone key if not specified)
    let (_, anyone_pubkey) = KeyDeriver::anyone_key();
    let verifier_pubkey = verifier.unwrap_or(&anyone_pubkey);

    // Derive signing key using BRC-42
    let signing_key = signer.derive_child(verifier_pubkey, &invoice_number)?;

    // Hash the message and sign
    let message_hash = sha256(message);
    let signature = signing_key.sign(&message_hash)?;
    let signature_der = signature.to_der();

    // Build wire format
    let mut result = Vec::with_capacity(4 + 33 + 33 + 32 + signature_der.len());

    // Version (4 bytes)
    result.extend_from_slice(&SIGNED_VERSION);

    // Sender public key (33 bytes)
    result.extend_from_slice(&signer.public_key().to_compressed());

    // Recipient (1 byte for anyone, 33 bytes for specific recipient)
    if verifier.is_none() {
        result.push(0x00); // Anyone marker
    } else {
        result.extend_from_slice(&verifier_pubkey.to_compressed());
    }

    // Key ID (32 bytes)
    result.extend_from_slice(&key_id);

    // Signature (DER encoded, variable length)
    result.extend_from_slice(&signature_der);

    Ok(result)
}

/// Verifies a signed message using BRC-77 protocol.
///
/// # Arguments
///
/// * `message` - The original message bytes
/// * `sig` - The signature bytes in wire format
/// * `recipient` - Optional recipient private key. Required if the message was signed
///   for a specific recipient. For "anyone" messages, pass None.
///
/// # Returns
///
/// `Ok(true)` if the signature is valid, `Ok(false)` if the signature doesn't match
/// (but the format is valid), or `Err` for format errors.
///
/// # Errors
///
/// - `MessageVersionMismatch` - Wrong version bytes
/// - `MessageError` - Missing required recipient key
/// - `MessageRecipientMismatch` - Wrong recipient key provided
///
/// # Example
///
/// ```rust
/// use bsv_rs::primitives::PrivateKey;
/// use bsv_rs::messages::{sign, verify};
///
/// let sender = PrivateKey::random();
/// let recipient = PrivateKey::random();
///
/// let sig = sign(b"Hello", &sender, Some(&recipient.public_key())).unwrap();
/// let valid = verify(b"Hello", &sig, Some(&recipient)).unwrap();
/// assert!(valid);
/// ```
pub fn verify(message: &[u8], sig: &[u8], recipient: Option<&PrivateKey>) -> Result<bool> {
    // Version (4 bytes), sender public key (33), the recipient indicator (1),
    // then the rest
    let (version, sender_bytes, recipient_first_byte, mut rest) = split_signature(sig)?;

    check_signed_version(version)?;

    let sender_pubkey = PublicKey::from_bytes(sender_bytes)?;

    let verifier_privkey: PrivateKey;

    if recipient_first_byte == 0x00 {
        // Anyone can verify - use anyone key
        let (anyone_priv, _anyone_pub) = KeyDeriver::anyone_key();
        verifier_privkey = anyone_priv;
    } else {
        // Specific recipient: the expected recipient public key's remaining
        // 32 bytes follow the indicator (always there past the length check;
        // were they not, the named form's least length is the refusal)
        let Some((expected_pubkey_rest, after_key)) = rest.split_first_chunk::<32>() else {
            return Err(form_too_short(sig, rest));
        };
        // Specific recipient - need recipient's private key
        let Some(recipient_key) = recipient else {
            // Reconstruct the expected public key from bytes we've seen
            return Err(Error::MessageError(format!(
                "this signature can only be verified with knowledge of a specific private key. The associated public key is: {}{}",
                hex::encode([recipient_first_byte]),
                hex::encode(expected_pubkey_rest)
            )));
        };
        verifier_privkey = recipient_key.clone();
        let verifier_pubkey = recipient_key.public_key();
        rest = after_key;

        check_recipient(recipient_first_byte, expected_pubkey_rest, &verifier_pubkey)?;
    }

    // Key ID (32 bytes), then the DER signature (the remaining bytes)
    let Some((key_id, signature_der)) = rest
        .split_first_chunk::<32>()
        .filter(|(_, der)| der.len() >= 8)
    else {
        return Err(form_too_short(sig, rest));
    };

    // Parse the signature and the invoice number, derive the expected signing
    // public key, then hash the message and verify
    let (signature, invoice_number) = read_signature_part(signature_der, key_id)?;
    let signing_pubkey = sender_pubkey.derive_child(&verifier_privkey, &invoice_number)?;
    let message_hash = sha256(message);
    Ok(signing_pubkey.verify(&message_hash, &signature))
}

/// A signature's head in its order (the version, the sender's key and the
/// recipient indicator) and the bytes after it.
type SignatureHead<'a> = (&'a [u8; 4], &'a [u8; 33], u8, &'a [u8]);

/// Splits a signature's head from the bytes after it, refusing a signature
/// shorter than the shortest wire form: version(4) + sender(33) + recipient
/// marker(1) + key ID(32) + a DER of 8 bytes.
fn split_signature(sig: &[u8]) -> Result<SignatureHead<'_>> {
    // Minimum length check: version(4) + sender(33) + recipient_marker(1) + keyID(32) + min_sig(8)
    let split = || {
        let (version, rest) = sig.split_first_chunk()?;
        let (sender, rest) = rest.split_first_chunk()?;
        let (&marker, rest) = rest.split_first()?;
        Some((version, sender, marker, rest))
    };
    split().filter(|_| sig.len() >= 78).ok_or_else(|| {
        Error::MessageError(format!(
            "signature too short: expected at least 78 bytes, got {}",
            sig.len()
        ))
    })
}

/// Refuses a signature whose version bytes are not BRC-77's.
fn check_signed_version(version: &[u8]) -> Result<()> {
    if version != SIGNED_VERSION {
        return Err(Error::MessageVersionMismatch {
            expected: hex::encode(SIGNED_VERSION),
            actual: hex::encode(version),
        });
    }
    Ok(())
}

/// Rebuilds the recipient key a signature names from its prefix byte and the
/// 32 bytes after it, and refuses one that is not the verifier's.
fn check_recipient(
    recipient_first_byte: u8,
    expected_pubkey_rest: &[u8],
    verifier_pubkey: &PublicKey,
) -> Result<()> {
    // Reconstruct full expected public key
    let mut expected_pubkey_bytes = [0u8; 33];
    expected_pubkey_bytes[0] = recipient_first_byte;
    expected_pubkey_bytes[1..].copy_from_slice(expected_pubkey_rest);

    // Verify the recipient matches: the bytes against the verifier's
    // compressed key, as the reference compares their hex
    // (`SignedMessage.ts:85-97`), so bytes that are no key are a mismatch
    // there and here (#550)
    if verifier_pubkey.to_compressed() != expected_pubkey_bytes {
        return Err(Error::MessageRecipientMismatch {
            expected: hex::encode(expected_pubkey_bytes),
            actual: hex::encode(verifier_pubkey.to_compressed()),
        });
    }
    Ok(())
}

/// The refusal of a signature too short to hold the key ID and a DER of at
/// least 8 bytes after the recipient form, `rest` the bytes after that form.
fn form_too_short(sig: &[u8], rest: &[u8]) -> Error {
    // The recipient form is read: the key ID and a DER of at least 8 bytes
    // must follow (78 bytes for the anyone form, 110 for a named recipient)
    let offset = sig.len().saturating_sub(rest.len());
    let min_len = offset + 32 + 8;
    Error::MessageError(format!(
        "signature too short: expected at least {} bytes, got {}",
        min_len,
        sig.len()
    ))
}

/// Reads the DER signature and the invoice number of the key ID that derives
/// the signing key.
fn read_signature_part(
    signature_der: &[u8],
    key_id: &[u8],
) -> Result<(crate::primitives::Signature, String)> {
    let signature = crate::primitives::Signature::from_der(signature_der)?;

    // Recreate invoice number and derive signing key
    let key_id_base64 = to_base64(key_id);
    let invoice_number = format!("2-message signing-{key_id_base64}");
    Ok((signature, invoice_number))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::primitives::PrivateKey;

    #[test]
    fn test_sign_for_specific_recipient() {
        let sender = PrivateKey::random();
        let recipient = PrivateKey::random();
        let message = b"Test message for specific recipient";

        let sig = sign(message, &sender, Some(&recipient.public_key())).unwrap();

        // Should have version + sender + recipient(33) + keyID + signature
        assert!(sig.len() > 4 + 33 + 33 + 32);

        // Version should be correct
        assert_eq!(&sig[0..4], &SIGNED_VERSION);

        // Verify with correct recipient
        let valid = verify(message, &sig, Some(&recipient)).unwrap();
        assert!(valid);
    }

    #[test]
    fn test_sign_for_anyone() {
        let sender = PrivateKey::random();
        let message = b"Test message for anyone";

        let sig = sign(message, &sender, None).unwrap();

        // Should have version + sender + recipient(1) + keyID + signature
        assert!(sig.len() > 4 + 33 + 1 + 32);

        // Version should be correct
        assert_eq!(&sig[0..4], &SIGNED_VERSION);

        // Recipient marker should be 0x00
        assert_eq!(sig[4 + 33], 0x00);

        // Verify without recipient
        let valid = verify(message, &sig, None).unwrap();
        assert!(valid);
    }

    #[test]
    fn test_wrong_version() {
        let sender = PrivateKey::random();
        let message = b"Test message";

        let mut sig = sign(message, &sender, None).unwrap();

        // Tamper with version
        sig[0] = 0xFF;

        let result = verify(message, &sig, None);
        assert!(result.is_err());
        match result {
            Err(Error::MessageVersionMismatch { expected, actual }) => {
                assert_eq!(expected, hex::encode(SIGNED_VERSION));
                assert!(actual.starts_with("ff"));
            }
            _ => panic!("Expected MessageVersionMismatch error"),
        }
    }

    #[test]
    fn test_missing_recipient_when_required() {
        let sender = PrivateKey::random();
        let recipient = PrivateKey::random();
        let message = b"Test message";

        let sig = sign(message, &sender, Some(&recipient.public_key())).unwrap();

        // Try to verify without providing recipient
        let result = verify(message, &sig, None);
        assert!(result.is_err());
        match result {
            Err(Error::MessageError(msg)) => {
                assert!(msg.contains("specific private key"));
            }
            _ => panic!("Expected MessageError"),
        }
    }

    #[test]
    fn test_wrong_recipient() {
        let sender = PrivateKey::random();
        let recipient = PrivateKey::random();
        let wrong_recipient = PrivateKey::random();
        let message = b"Test message";

        let sig = sign(message, &sender, Some(&recipient.public_key())).unwrap();

        // Try to verify with wrong recipient
        let result = verify(message, &sig, Some(&wrong_recipient));
        assert!(result.is_err());
        match result {
            Err(Error::MessageRecipientMismatch { expected, actual }) => {
                assert_eq!(
                    expected,
                    hex::encode(recipient.public_key().to_compressed())
                );
                assert_eq!(
                    actual,
                    hex::encode(wrong_recipient.public_key().to_compressed())
                );
            }
            _ => panic!("Expected MessageRecipientMismatch error"),
        }
    }

    #[test]
    fn test_tampered_message_specific_recipient() {
        let sender = PrivateKey::random();
        let recipient = PrivateKey::random();
        let message = b"Original message";
        let tampered = b"Tampered message";

        let sig = sign(message, &sender, Some(&recipient.public_key())).unwrap();

        // Verify with tampered message should return false (not error)
        let valid = verify(tampered, &sig, Some(&recipient)).unwrap();
        assert!(!valid);
    }

    #[test]
    fn test_tampered_message_anyone() {
        let sender = PrivateKey::random();
        let message = b"Original message";
        let tampered = b"Tampered message";

        let sig = sign(message, &sender, None).unwrap();

        // Verify with tampered message should return false (not error)
        let valid = verify(tampered, &sig, None).unwrap();
        assert!(!valid);
    }

    #[test]
    fn test_empty_message() {
        let sender = PrivateKey::random();
        let message = b"";

        let sig = sign(message, &sender, None).unwrap();
        let valid = verify(message, &sig, None).unwrap();
        assert!(valid);
    }

    #[test]
    fn test_large_message() {
        let sender = PrivateKey::random();
        let message = vec![0xAB; 10000]; // 10KB message

        let sig = sign(&message, &sender, None).unwrap();
        let valid = verify(&message, &sig, None).unwrap();
        assert!(valid);
    }

    /// Helper to create a private key from a small scalar (like Go/TS SDKs)
    fn key_from_scalar(scalar: u8) -> PrivateKey {
        let mut bytes = [0u8; 32];
        bytes[31] = scalar;
        PrivateKey::from_bytes(&bytes).unwrap()
    }

    #[test]
    fn test_deterministic_keys_specific_recipient() {
        // Same test as Go/TS SDKs: sender=15, recipient=21
        let sender = key_from_scalar(15);
        let recipient = key_from_scalar(21);
        let message = [1u8, 2, 4, 8, 16, 32];

        let signature = sign(&message, &sender, Some(&recipient.public_key())).unwrap();
        let valid = verify(&message, &signature, Some(&recipient)).unwrap();
        assert!(valid);
    }

    #[test]
    fn test_deterministic_keys_anyone() {
        // Same test as Go/TS SDKs: sender=15, no recipient
        let sender = key_from_scalar(15);
        let message = [1u8, 2, 4, 8, 16, 32];

        let signature = sign(&message, &sender, None).unwrap();
        let valid = verify(&message, &signature, None).unwrap();
        assert!(valid);
    }

    #[test]
    fn test_deterministic_keys_wrong_version_error_format() {
        // Match Go/TS error format: "Expected 42423301, received 01423301"
        let sender = key_from_scalar(15);
        let recipient = key_from_scalar(21);
        let message = [1u8, 2, 4, 8, 16, 32];

        let mut signature = sign(&message, &sender, Some(&recipient.public_key())).unwrap();
        signature[0] = 1; // Tamper version

        let result = verify(&message, &signature, Some(&recipient));
        match result {
            Err(Error::MessageVersionMismatch { expected, actual }) => {
                assert_eq!(expected, "42423301");
                assert_eq!(actual, "01423301");
            }
            _ => panic!("Expected MessageVersionMismatch error"),
        }
    }

    #[test]
    fn test_deterministic_keys_no_verifier_error_format() {
        // Match Go/TS error: shows recipient public key hex
        let sender = key_from_scalar(15);
        let recipient = key_from_scalar(21);
        let message = [1u8, 2, 4, 8, 16, 32];

        let signature = sign(&message, &sender, Some(&recipient.public_key())).unwrap();
        let result = verify(&message, &signature, None);

        match result {
            Err(Error::MessageError(msg)) => {
                // Should contain the recipient's public key
                let recipient_pubkey_hex = hex::encode(recipient.public_key().to_compressed());
                assert!(
                    msg.contains(&recipient_pubkey_hex),
                    "Error should contain recipient pubkey: {}",
                    msg
                );
            }
            _ => panic!("Expected MessageError"),
        }
    }

    #[test]
    fn test_deterministic_keys_wrong_verifier_error_format() {
        // Match Go/TS error: shows both expected and actual public keys
        let sender = key_from_scalar(15);
        let recipient = key_from_scalar(21);
        let wrong_recipient = key_from_scalar(22);
        let message = [1u8, 2, 4, 8, 16, 32];

        let signature = sign(&message, &sender, Some(&recipient.public_key())).unwrap();
        let result = verify(&message, &signature, Some(&wrong_recipient));

        match result {
            Err(Error::MessageRecipientMismatch { expected, actual }) => {
                let expected_hex = hex::encode(recipient.public_key().to_compressed());
                let actual_hex = hex::encode(wrong_recipient.public_key().to_compressed());
                assert_eq!(expected, expected_hex);
                assert_eq!(actual, actual_hex);
            }
            _ => panic!("Expected MessageRecipientMismatch error"),
        }
    }
}
