//! Cryptographic nonce creation and verification.
//!
//! Nonces are used in the authentication protocol to prevent replay attacks
//! and establish session identity.
//!
//! ## Nonce Format
//!
//! A nonce is 48 bytes encoded as base64 (64 chars):
//! - First 16 bytes: Random data
//! - Last 32 bytes: Full HMAC-SHA256 of the random data
//!
//! ## HMAC inputs (#1098)
//!
//! `create_nonce` computes the tag as the TypeScript reference's `createNonce`
//! does (`ts-stack@57c5f13` `packages/sdk/src/auth/utils/createNonce.ts:29-37`):
//! the protocol `[2, "server hmac"]` and the key id the 16 random bytes read as
//! text by `TextDecoder` (a leading byte-order mark dropped, an ill-formed
//! sequence one U+FFFD), so a nonce issued here verifies there and the reverse.
//! Until #1098 the tag was computed under `[1, "server hmac"]` with the key id
//! the bytes' base64. `verify_nonce` accepts both forms: the reference's, then
//! the older one, so a nonce an earlier release issued (stored, or issued by a
//! host on that release sharing the key) still verifies, save about 1 in 256
//! issued by a release without #379 (the 0.8 line, and the 0.9 line before
//! 0.9.0-beta.4), whose tag the wallet's minimal-length HMAC key (#379) does
//! not reproduce. The older form is accepted through the whole 0.9 line; its
//! removal is a later minor's, with its own changelog line.
//!
//! ## Length (#1244)
//!
//! `verify_nonce` and `validate_nonce_format` read the canonical 48-byte form
//! alone, as the reference's `verifyNonce` does (`ts-stack@57c5f13`
//! `packages/sdk/src/auth/utils/verifyNonce.ts:58`, `buffer.length !== 48`); a
//! nonce of any other length is the door's `InvalidNonce` verdict. The tag is
//! compared with `subtle::ConstantTimeEq`, as the crate's other secret-value
//! compares are.
//!
//! ## Spelling (#1288)
//!
//! The three standalone doors read the one canonical base64 spelling, the one
//! `to_base64` writes, as `verifyNonce` does (`verifyNonce.ts:45-58`,
//! `toBase64(buffer) !== nonce`): a text with whitespace, the URL-safe
//! alphabet or missing padding is the door's `InvalidNonce` verdict.

use crate::primitives::{from_base64, to_base64};
use crate::wallet::{Counterparty, CreateHmacArgs, Protocol, SecurityLevel, WalletInterface};
use crate::{Error, Result};

/// Protocol for nonce HMAC computation.
pub const NONCE_PROTOCOL: &str = "server hmac";

/// Size of the random portion of the nonce.
const NONCE_RANDOM_SIZE: usize = 16;

/// Size of the HMAC portion in the canonical (post-v0.3.6) format.
const NONCE_HMAC_SIZE: usize = 32;

/// Total size of a canonical nonce (random + full HMAC).
const NONCE_TOTAL_SIZE: usize = NONCE_RANDOM_SIZE + NONCE_HMAC_SIZE;

/// The two sets of HMAC inputs a nonce's tag is computed under (#1098).
#[derive(Clone, Copy)]
enum NonceInputs {
    /// The TypeScript reference's: level 2, the key id the bytes as text.
    Reference,
    /// This crate's before #1098: level 1, the key id the bytes' base64.
    Older,
}

impl NonceInputs {
    fn protocol_and_key_id(self, random: &[u8]) -> (Protocol, String) {
        match self {
            NonceInputs::Reference => (
                Protocol::new(SecurityLevel::Counterparty, NONCE_PROTOCOL),
                reference_key_id(random),
            ),
            NonceInputs::Older => (
                Protocol::new(SecurityLevel::App, NONCE_PROTOCOL),
                to_base64(random),
            ),
        }
    }
}

/// The reference's key id: `toUTF8(bytes)`, a default `TextDecoder`'s
/// reading (`primitives/utils.ts:224-226`): a leading UTF-8 byte-order mark
/// dropped, every ill-formed sequence one U+FFFD by the maximal-subpart rule,
/// which `String::from_utf8_lossy` applies too.
fn reference_key_id(random: &[u8]) -> String {
    let body = random.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(random);
    String::from_utf8_lossy(body).into_owned()
}

/// The tag of `random` under `inputs`, asked of the wallet.
async fn nonce_tag<W: WalletInterface>(
    wallet: &W,
    random: &[u8],
    inputs: NonceInputs,
    counterparty: Option<&crate::primitives::PublicKey>,
    originator: Option<&str>,
) -> Result<[u8; NONCE_HMAC_SIZE]> {
    let (protocol_id, key_id) = inputs.protocol_and_key_id(random);
    let result = wallet
        .create_hmac(
            CreateHmacArgs {
                data: random.to_vec(),
                protocol_id,
                key_id,
                counterparty: counterparty.map(|pk| Counterparty::Other(pk.clone())),
                ..Default::default()
            },
            originator,
        )
        .await?;
    Ok(result.hmac)
}

/// Creates a cryptographic nonce.
///
/// The nonce format is: `base64(random_16_bytes || hmac_32_bytes)` = 48 bytes total.
///
/// The HMAC is computed using BRC-42 key derivation under the TypeScript
/// reference's inputs (since #1098): the `"server hmac"` protocol at security
/// level 2, the key id the random bytes read as text, making the nonce
/// verifiable by the wallet here and by the reference's `verifyNonce`.
///
/// # Arguments
/// * `wallet` - Wallet for HMAC computation
/// * `counterparty` - Optional counterparty for HMAC (None = self)
/// * `originator` - Application originator
///
/// # Errors
/// `CryptoError` where the platform's random source refuses the draw
/// (`the platform random source failed: ...`), before any wallet call.
///
/// # Returns
/// Base64-encoded nonce string
pub async fn create_nonce<W: WalletInterface>(
    wallet: &W,
    counterparty: Option<&crate::primitives::PublicKey>,
    originator: Option<&str>,
) -> Result<String> {
    // Generate 16 random bytes
    let mut random_bytes = [0u8; NONCE_RANDOM_SIZE];
    crate::primitives::random::try_fill(&mut random_bytes)?;

    // The tag under the reference's inputs (#1098).
    let hmac = nonce_tag(
        wallet,
        &random_bytes,
        NonceInputs::Reference,
        counterparty,
        originator,
    )
    .await?;

    // Combine random bytes and the full 32-byte HMAC, the reference's shape.
    let mut nonce = Vec::with_capacity(NONCE_TOTAL_SIZE);
    nonce.extend_from_slice(&random_bytes);
    nonce.extend_from_slice(&hmac);

    Ok(to_base64(&nonce))
}

/// Decodes `nonce` and reads its canonical base64 spelling alone: the decode
/// re-encodes to `nonce`, the one spelling `to_base64` writes, as the
/// reference's `verifyNonce` reads it (`ts-stack@57c5f13`
/// `packages/sdk/src/auth/utils/verifyNonce.ts:45-58`: a character-set gate and
/// `toBase64(buffer) !== nonce`; go-sdk `auth/utils/verify_nonce.go:48`,
/// `EncodeToString(bytes) != nonce`). `from_base64` strips whitespace, maps
/// the URL-safe alphabet and reads an unpadded text, so many spellings of one buffer decode alike; the
/// re-encode keeps the one canonical spelling. A spelling other than that one
/// is the door's `InvalidNonce` verdict, as a wrong length is (#1244, the other
/// half of `verifyNonce.ts:58`). The three standalone nonce doors read through
/// this; `from_base64` stays the crate's general-purpose decoder.
fn decode_canonical_nonce(nonce: &str) -> Result<Vec<u8>> {
    let bytes = from_base64(nonce)?;
    if to_base64(&bytes) != nonce {
        return Err(Error::InvalidNonce(
            "Nonce is not the canonical base64 spelling".to_string(),
        ));
    }
    Ok(bytes)
}

/// Verifies a nonce.
///
/// Checks that the HMAC portion of the nonce matches the expected value
/// computed from the random portion, under the TypeScript reference's inputs
/// or, failing them, under the older inputs this crate issued before #1098
/// (level 1, the key id the bytes' base64), accepted through the 0.9 line.
/// A miss under the reference's inputs asks the wallet a second HMAC. A wallet
/// error under the reference's inputs is returned as it came; the older inputs
/// are not then asked.
///
/// # Arguments
/// * `nonce` - Base64-encoded nonce to verify
/// * `wallet` - Wallet for HMAC verification
/// * `counterparty` - Optional counterparty for HMAC (None = self)
/// * `originator` - Application originator
///
/// # Returns
/// `true` if the nonce is valid, `false` otherwise
pub async fn verify_nonce<W: WalletInterface>(
    nonce: &str,
    wallet: &W,
    counterparty: Option<&crate::primitives::PublicKey>,
    originator: Option<&str>,
) -> Result<bool> {
    use subtle::ConstantTimeEq;

    // Decode the nonce and read its canonical base64 spelling alone (#1288).
    let nonce_bytes = decode_canonical_nonce(nonce)?;

    // The canonical 48-byte form alone, as the reference's verifyNonce reads it
    // (`buffer.length !== 48`); any other length is the door's InvalidNonce
    // verdict (#1244).
    if nonce_bytes.len() != NONCE_TOTAL_SIZE {
        return Err(Error::InvalidNonce(format!(
            "Nonce size invalid: expected {} bytes, got {}",
            NONCE_TOTAL_SIZE,
            nonce_bytes.len()
        )));
    }
    let random_bytes = &nonce_bytes[..NONCE_RANDOM_SIZE];
    let hmac_bytes = &nonce_bytes[NONCE_RANDOM_SIZE..NONCE_TOTAL_SIZE];

    // Recompute the HMAC under each form, the reference's first (#1098), and
    // compare the full tag in constant time (`subtle::ConstantTimeEq`).
    for inputs in [NonceInputs::Reference, NonceInputs::Older] {
        let tag = nonce_tag(wallet, random_bytes, inputs, counterparty, originator).await?;
        if bool::from(tag.as_slice().ct_eq(hmac_bytes)) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Validates that a nonce has the correct format.
///
/// This is a quick check without cryptographic verification.
pub fn validate_nonce_format(nonce: &str) -> Result<()> {
    let bytes = decode_canonical_nonce(nonce)?;

    // The canonical 48-byte form is the shortest a nonce may be (#1244); a
    // larger value is allowed for any future extension.
    if bytes.len() < NONCE_TOTAL_SIZE {
        return Err(Error::InvalidNonce(format!(
            "Nonce too short: expected at least {} bytes, got {}",
            NONCE_TOTAL_SIZE,
            bytes.len()
        )));
    }

    Ok(())
}

/// Extracts the random portion of a nonce.
///
/// Useful for using the nonce as an identifier.
pub fn get_nonce_random(nonce: &str) -> Result<Vec<u8>> {
    let bytes = decode_canonical_nonce(nonce)?;

    if bytes.len() < NONCE_RANDOM_SIZE {
        return Err(Error::InvalidNonce(format!(
            "Nonce too short: expected at least {} bytes, got {}",
            NONCE_RANDOM_SIZE,
            bytes.len()
        )));
    }

    Ok(bytes[..NONCE_RANDOM_SIZE].to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validate_nonce_format_canonical() {
        let canonical = to_base64(&[0u8; 48]);
        assert!(validate_nonce_format(&canonical).is_ok());
    }

    #[test]
    fn test_validate_nonce_format_legacy_32_byte_refused_1244() {
        // The 32-byte form is no longer a valid length (#1244).
        let legacy = to_base64(&[0u8; 2 * NONCE_RANDOM_SIZE]);
        assert!(validate_nonce_format(&legacy).is_err());
    }

    #[test]
    fn test_validate_nonce_format_too_short() {
        let short = to_base64(&[0u8; 16]);
        assert!(validate_nonce_format(&short).is_err());
        assert!(validate_nonce_format("not-valid-base64!!!").is_err());
    }

    #[test]
    fn test_get_nonce_random() {
        let mut full_nonce = [0u8; 48];
        full_nonce[..16].copy_from_slice(&[1u8; 16]);
        full_nonce[16..].copy_from_slice(&[2u8; 32]);
        let nonce_str = to_base64(&full_nonce);
        let random = get_nonce_random(&nonce_str).unwrap();
        assert_eq!(random.len(), 16);
        assert_eq!(random, vec![1u8; 16]);
    }

    // Cross-SDK roundtrip: canonical 48-byte nonce created by bsv-rs verifies
    // back through bsv-rs. Matches TS `createNonce` / go-sdk `CreateNonce`
    // wire format (16 random || 32 HMAC).
    use crate::primitives::PrivateKey;
    use crate::wallet::ProtoWallet;

    #[tokio::test]
    async fn test_create_verify_roundtrip_canonical_48_bytes() {
        let wallet = ProtoWallet::new(Some(
            PrivateKey::from_hex(
                "0000000000000000000000000000000000000000000000000000000000000001",
            )
            .unwrap(),
        ));
        let nonce = create_nonce(&wallet, None, Some("test.app")).await.unwrap();
        let decoded = from_base64(&nonce).unwrap();
        assert_eq!(
            decoded.len(),
            NONCE_TOTAL_SIZE,
            "canonical nonce must be 48 bytes"
        );
        assert!(verify_nonce(&nonce, &wallet, None, Some("test.app"))
            .await
            .unwrap());
    }

    // The 32-byte form bsv-rs emitted before 0.3.6 (16 random and the HMAC's
    // leading 16) is no longer read: verify_nonce returns the door's
    // InvalidNonce verdict (#1244).
    #[tokio::test]
    async fn verify_nonce_refuses_a_legacy_32_byte_nonce_1244() {
        let wallet = ProtoWallet::new(Some(
            PrivateKey::from_hex(
                "0000000000000000000000000000000000000000000000000000000000000002",
            )
            .unwrap(),
        ));
        let mut random = [0u8; NONCE_RANDOM_SIZE];
        crate::primitives::random::try_fill(&mut random).unwrap();
        let hmac = wallet
            .create_hmac(CreateHmacArgs {
                data: random.to_vec(),
                protocol_id: Protocol::new(SecurityLevel::App, NONCE_PROTOCOL),
                key_id: to_base64(&random),
                counterparty: None,
                ..Default::default()
            })
            .unwrap();
        let mut legacy = Vec::with_capacity(2 * NONCE_RANDOM_SIZE);
        legacy.extend_from_slice(&random);
        legacy.extend_from_slice(&hmac.hmac[..NONCE_RANDOM_SIZE]);
        let nonce = to_base64(&legacy);
        assert_eq!(from_base64(&nonce).unwrap().len(), 2 * NONCE_RANDOM_SIZE);
        assert!(matches!(
            verify_nonce(&nonce, &wallet, None, Some("test.app")).await,
            Err(Error::InvalidNonce(_))
        ));
    }

    // #139: a wallet whose `createHmac` answers fewer bytes than the nonce's
    // stored tail cannot reach the comparison. `CreateHmacResult.hmac` is a
    // `[u8; 32]` and the stored tail is 32 bytes, so the slice is in bounds; a
    // substrate decoding a short body refuses it before `verify_nonce` sees it.
    // The pin: 0, 1, 15 and 31 bytes over HTTP, for a canonical nonce, are the
    // substrate's error and no panic.
    #[cfg(feature = "http")]
    #[tokio::test]
    async fn a_wallet_answering_a_short_hmac_is_refused_and_verify_nonce_never_panics() {
        use crate::wallet::substrates::HttpWalletJson;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let canonical = to_base64(
            &[
                [7u8; NONCE_RANDOM_SIZE],
                [9u8; NONCE_RANDOM_SIZE],
                [9u8; NONCE_RANDOM_SIZE],
            ]
            .concat(),
        );

        for short in [0usize, 1, NONCE_RANDOM_SIZE - 1, NONCE_HMAC_SIZE - 1] {
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .and(path("/createHmac"))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_body_json(serde_json::json!({ "hmac": vec![9u8; short] })),
                )
                .mount(&server)
                .await;

            let wallet = HttpWalletJson::new(Some("app.example.com".into()), Some(server.uri()))
                .expect("the substrate is configured");
            let nonce = canonical.clone();
            let answer =
                tokio::spawn(
                    async move { verify_nonce(&nonce, &wallet, None, Some("test.app")).await },
                )
                .await;
            let answer = answer
                .unwrap_or_else(|e| panic!("verify_nonce panicked on a {short}-byte HMAC: {e}"));
            assert_eq!(
                answer,
                Err(Error::WalletError(
                    "Invalid createHmac result hmac: expected 32 bytes".into()
                ))
            );
        }
    }
}
