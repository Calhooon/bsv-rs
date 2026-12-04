//! A certificate's type identifier as a value (#843).
//!
//! [`CertificateType`] holds the 1 to 128 bytes a certificate's type may be,
//! the reference's bound for an existing certificate
//! (`ts-stack@11faa7d1`, `@bsv/sdk` 4.1.1,
//! `packages/sdk/src/wallet/CertificateType.ts:3-15`; the same at
//! `ts-stack@17269a94`, `@bsv/sdk` 4.2.1). BRC-52 gives a type 32
//! bytes, and every door that signs or issues a certificate, or writes its
//! binary form, takes 32 alone (`Certificate.ts:230-242`, `:464-473`);
//! verification reads the other lengths, for a certificate that exists
//! (`:437-456`). Until #843 the field was a `[u8; 32]`, so a certificate
//! whose type is another length could not be held, read from its JSON or
//! verified.

use std::fmt;

use crate::primitives::to_base64;
use crate::{Error, Result};

/// `existingCertificateTypeBytes`' refusal of a length outside 1 to 128
/// (`CertificateType.ts:11-13`).
const LENGTH_WORDS: &str = "Existing certificate type must encode 1 to 128 bytes";
/// Its refusal of a text past its bound (`CertificateType.ts:7-9`).
const TEXT_BOUND_WORDS: &str = "Certificate type must be bounded canonical base64";
/// `base64ToBytes`' refusal of a text that is not canonical base64
/// (`WalletByteEncoding.ts:39-52`).
const NOT_CANONICAL_WORDS: &str = "Invalid canonical base64 string";

/// A certificate's type identifier: 1 to 128 bytes.
///
/// A type of [`CertificateType::LEN`] bytes (32, BRC-52's) is the only one a
/// certificate is signed, issued or written in binary with; any other length
/// is carried for an existing certificate alone, which
/// [`Certificate::verify`](super::Certificate::verify) judges as the
/// reference's `verify` does.
///
/// # Example
///
/// ```
/// use bsv_rs::auth::CertificateType;
///
/// // A BRC-52 type is 32 bytes: the conversion cannot fail.
/// let issued = CertificateType::from([7u8; 32]);
/// assert_eq!(issued.as_array(), Some(&[7u8; 32]));
/// assert_eq!(issued, [7u8; 32]);
///
/// // An existing certificate's type is 1 to 128 bytes.
/// let existing = CertificateType::from_bytes(&[3u8; 16]).unwrap();
/// assert_eq!(existing.as_bytes(), &[3u8; 16]);
/// assert_eq!(existing.as_array(), None);
/// assert_eq!(existing.to_base64(), "AwMDAwMDAwMDAwMDAwMDAw==");
/// assert_eq!(CertificateType::from_base64("AwMDAwMDAwMDAwMDAwMDAw==").unwrap(), existing);
///
/// // No type is empty, and none is longer than 128 bytes.
/// assert!(CertificateType::from_bytes(&[]).is_err());
/// assert!(CertificateType::from_bytes(&[0u8; 129]).is_err());
/// ```
///
/// A type is no longer an array, so it is not read as one:
///
/// ```compile_fail,E0308
/// fn type_of(certificate: &bsv_rs::auth::Certificate) -> [u8; 32] {
///     certificate.cert_type
/// }
/// ```
///
/// ```
/// fn type_of(certificate: &bsv_rs::auth::Certificate) -> Option<[u8; 32]> {
///     certificate.cert_type.as_array().copied()
/// }
/// ```
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CertificateType(Vec<u8>);

impl CertificateType {
    /// The length BRC-52 gives a type, in bytes: the one a certificate is
    /// signed, issued and written in binary with.
    pub const LEN: usize = 32;

    /// The longest type an existing certificate may carry, in bytes (the
    /// reference's `MAX_EXISTING_CERTIFICATE_TYPE_BYTES`).
    pub const MAX_EXISTING_LEN: usize = 128;

    /// The type whose bytes are `bytes`: 1 to 128 of them.
    ///
    /// # Errors
    ///
    /// `Error::CertificateValidationError("Existing certificate type must
    /// encode 1 to 128 bytes")`, the reference's words, for no byte or more
    /// than 128.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.is_empty() || bytes.len() > Self::MAX_EXISTING_LEN {
            return Err(Error::CertificateValidationError(LENGTH_WORDS.to_string()));
        }
        Ok(Self(bytes.to_vec()))
    }

    /// Reads a type from its text as the reference's
    /// `existingCertificateTypeBytes` reads it (`CertificateType.ts:6-15`):
    /// at most 172 characters of canonical base64 (padded, no whitespace, no
    /// URL alphabet, the unused bits zero), decoding to 1 to 128 bytes.
    /// Nothing is trimmed.
    ///
    /// # Errors
    ///
    /// `Error::CertificateValidationError` in the reference's words:
    /// `Certificate type must be bounded canonical base64` for a text past
    /// 172 characters, `Invalid canonical base64 string` for one that is not
    /// canonical base64, `Existing certificate type must encode 1 to 128
    /// bytes` for a length outside the range. The text is not echoed.
    pub fn from_base64(text: &str) -> Result<Self> {
        use base64::engine::general_purpose::STANDARD;
        use base64::Engine;

        // The reference counts UTF-16 units (`value.length > 172`).
        if text.encode_utf16().count() > 172 {
            return Err(Error::CertificateValidationError(
                TEXT_BOUND_WORDS.to_string(),
            ));
        }
        // STANDARD requires canonical padding and refuses nonzero unused
        // bits (base64 0.22, `GeneralPurposeConfig::new()`): its decode is
        // canonical, as `base64ToBytes` is.
        match STANDARD.decode(text) {
            Ok(bytes) => Self::from_bytes(&bytes),
            Err(_) => Err(Error::CertificateValidationError(
                NOT_CANONICAL_WORDS.to_string(),
            )),
        }
    }

    /// The type's bytes, 1 to 128 of them.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The 32 bytes of a BRC-52 type; `None` for an existing certificate's
    /// type of another length.
    #[must_use]
    pub fn as_array(&self) -> Option<&[u8; Self::LEN]> {
        self.0.as_slice().try_into().ok()
    }

    /// The type as the certificate's JSON and its signature's key ID carry
    /// it: the canonical base64 of its bytes.
    #[must_use]
    pub fn to_base64(&self) -> String {
        to_base64(&self.0)
    }
}

/// A BRC-52 type: 32 bytes are always a type.
impl From<[u8; CertificateType::LEN]> for CertificateType {
    fn from(bytes: [u8; CertificateType::LEN]) -> Self {
        Self(bytes.to_vec())
    }
}

impl AsRef<[u8]> for CertificateType {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

/// A type against 32 bytes: equal when it is a BRC-52 type of those bytes.
impl PartialEq<[u8; CertificateType::LEN]> for CertificateType {
    fn eq(&self, bytes: &[u8; CertificateType::LEN]) -> bool {
        self.0 == bytes
    }
}

impl PartialEq<CertificateType> for [u8; CertificateType::LEN] {
    fn eq(&self, certificate_type: &CertificateType) -> bool {
        certificate_type == self
    }
}

/// `CertificateType(<base64>)`, the text the certificate's JSON carries.
impl fmt::Debug for CertificateType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CertificateType({})", self.to_base64())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refused(words: &str) -> Error {
        Error::CertificateValidationError(words.to_string())
    }

    #[test]
    fn a_type_is_one_to_128_bytes_and_no_other_length_843() {
        for length in [1usize, 16, 31, 32, 33, 127, 128] {
            let bytes = vec![3u8; length];
            let held = CertificateType::from_bytes(&bytes).unwrap();
            assert_eq!(held.as_bytes(), bytes.as_slice(), "{length}");
            assert_eq!(held.as_array().is_some(), length == 32, "{length}");
        }
        for length in [0usize, 129, 130, 4096] {
            assert_eq!(
                CertificateType::from_bytes(&vec![3u8; length]),
                Err(refused(LENGTH_WORDS)),
                "{length}"
            );
        }
    }

    #[test]
    fn a_type_text_is_read_by_the_reference_rule_843() {
        // Canonical texts of 1, 16, 32, 33 and 128 bytes.
        for length in [1usize, 16, 32, 33, 128] {
            let bytes = vec![3u8; length];
            let text = to_base64(&bytes);
            let held = CertificateType::from_base64(&text).unwrap();
            assert_eq!(held.as_bytes(), bytes.as_slice(), "{length}");
            assert_eq!(held.to_base64(), text, "{length}");
        }
        // 0 bytes and 129 bytes are canonical base64 of a refused length.
        assert_eq!(CertificateType::from_base64(""), Err(refused(LENGTH_WORDS)));
        let text_129 = to_base64(&[3u8; 129]);
        assert_eq!(text_129.len(), 172);
        assert_eq!(
            CertificateType::from_base64(&text_129),
            Err(refused(LENGTH_WORDS))
        );
        // Past 172 characters the text is refused before it is decoded.
        assert_eq!(
            CertificateType::from_base64(&to_base64(&[3u8; 130])),
            Err(refused(TEXT_BOUND_WORDS))
        );
        // Not canonical: unpadded, padded with space, the URL alphabet,
        // nonzero unused bits, a character outside the alphabet.
        for text in [
            "Aw", " Aw==", "Aw== ", "-_8=", "Ax==", "A/9=", "Aw=", "****",
        ] {
            assert_eq!(
                CertificateType::from_base64(text),
                Err(refused(NOT_CANONICAL_WORDS)),
                "{text:?}"
            );
        }
    }

    #[test]
    fn a_type_prints_its_base64_and_compares_with_32_bytes_843() {
        let issued = CertificateType::from([1u8; 32]);
        assert_eq!(
            format!("{issued:?}"),
            format!("CertificateType({})", to_base64(&[1u8; 32]))
        );
        assert_eq!(issued, [1u8; 32]);
        assert_eq!([1u8; 32], issued);
        assert_ne!(issued, [2u8; 32]);
        assert_ne!([2u8; 32], issued);
        // A type of another length equals no array of 32 bytes.
        let existing = CertificateType::from_bytes(&[1u8; 31]).unwrap();
        assert_ne!(existing, [1u8; 32]);
        assert_ne!([1u8; 32], existing);
        assert_eq!(existing.as_ref(), &[1u8; 31]);
    }

    #[test]
    fn a_type_hashes_and_orders_by_its_bytes_843() {
        use std::collections::HashSet;
        let built = CertificateType::from([7u8; 32]);
        let read = CertificateType::from_bytes(&[7u8; 32]).unwrap();
        assert_eq!(HashSet::from([built.clone(), read]).len(), 1);
        let (low, high) = (
            CertificateType::from([1u8; 32]),
            CertificateType::from([2u8; 32]),
        );
        assert!(low < high);
        // Types of two lengths: the bytes decide, a prefix ahead of the
        // longer type it opens.
        let prefix = CertificateType::from_bytes(&[1u8]).unwrap();
        let above = CertificateType::from_bytes(&[2u8]).unwrap();
        assert!(prefix < low);
        assert!(low < above);
        assert_eq!(
            built.cmp(&CertificateType::from([7u8; 32])),
            std::cmp::Ordering::Equal
        );
    }
}
