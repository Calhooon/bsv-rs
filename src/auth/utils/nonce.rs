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
//! ### Legacy format (pre-v0.3.6)
//!
//! Older bsv-rs releases emitted a 32-byte nonce (16 random + 16 truncated
//! HMAC, under the older inputs). `verify_nonce` still accepts these so
//! in-flight sessions and derivation prefixes can still be checked by direct
//! callers. Peer intake deliberately closes its 0.3.6 legacy acceptance window
//! in #445 and requires canonical 48-byte session nonces before calling these
//! helpers.

use crate::primitives::{from_base64, to_base64};
use crate::wallet::{Counterparty, CreateHmacArgs, Protocol, SecurityLevel, WalletInterface};
use crate::{Error, Result};
use rand::RngCore;

/// Protocol for nonce HMAC computation.
pub const NONCE_PROTOCOL: &str = "server hmac";

/// Size of the random portion of the nonce.
const NONCE_RANDOM_SIZE: usize = 16;

/// Size of the HMAC portion in the canonical (post-v0.3.6) format.
const NONCE_HMAC_SIZE: usize = 32;

/// Total size of a canonical nonce (random + full HMAC).
const NONCE_TOTAL_SIZE: usize = NONCE_RANDOM_SIZE + NONCE_HMAC_SIZE;

/// Legacy nonce size from bsv-rs ≤ 0.3.5 (16 random + 16 truncated HMAC).
/// The standalone `verify_nonce` accepts both; Peer intake requires 48 bytes.
const NONCE_LEGACY_SIZE: usize = NONCE_RANDOM_SIZE + NONCE_RANDOM_SIZE;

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
/// The nonce format is: base64(random_16_bytes || hmac_32_bytes) = 48 bytes total.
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
/// # Returns
/// Base64-encoded nonce string
pub async fn create_nonce<W: WalletInterface>(
    wallet: &W,
    counterparty: Option<&crate::primitives::PublicKey>,
    originator: Option<&str>,
) -> Result<String> {
    // Generate 16 random bytes
    let mut random_bytes = [0u8; NONCE_RANDOM_SIZE];
    rand::thread_rng().fill_bytes(&mut random_bytes);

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
    // Decode nonce
    let nonce_bytes = from_base64(nonce)?;

    // Accept canonical (48-byte) and legacy (32-byte) formats. Legacy support
    // remains for direct callers; Peer intake closes the v0.3.6 window (#445).
    let (random_bytes, hmac_bytes) = match nonce_bytes.len() {
        NONCE_TOTAL_SIZE => (
            &nonce_bytes[..NONCE_RANDOM_SIZE],
            &nonce_bytes[NONCE_RANDOM_SIZE..NONCE_TOTAL_SIZE],
        ),
        NONCE_LEGACY_SIZE => (
            &nonce_bytes[..NONCE_RANDOM_SIZE],
            &nonce_bytes[NONCE_RANDOM_SIZE..NONCE_LEGACY_SIZE],
        ),
        n => {
            return Err(Error::InvalidNonce(format!(
                "Nonce size invalid: expected {} or {} bytes, got {}",
                NONCE_TOTAL_SIZE, NONCE_LEGACY_SIZE, n
            )))
        }
    };

    // Recompute the HMAC under each form, the reference's first (#1098).
    // Compare as many bytes as the stored portion has: canonical nonces carry
    // all 32 HMAC bytes; legacy nonces only kept the leading 16.
    let stored_len = hmac_bytes.len();
    for inputs in [NonceInputs::Reference, NonceInputs::Older] {
        let tag = nonce_tag(wallet, random_bytes, inputs, counterparty, originator).await?;
        if tag[..stored_len] == *hmac_bytes {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Validates that a nonce has the correct format.
///
/// This is a quick check without cryptographic verification.
pub fn validate_nonce_format(nonce: &str) -> Result<()> {
    let bytes = from_base64(nonce)?;

    // Accept canonical 48-byte or legacy 32-byte formats; anything shorter is
    // definitely malformed. Size bigger than canonical is allowed (forward-
    // compatible with any future extension).
    if bytes.len() < NONCE_LEGACY_SIZE {
        return Err(Error::InvalidNonce(format!(
            "Nonce too short: expected at least {} bytes, got {}",
            NONCE_LEGACY_SIZE,
            bytes.len()
        )));
    }

    Ok(())
}

/// Extracts the random portion of a nonce.
///
/// Useful for using the nonce as an identifier.
pub fn get_nonce_random(nonce: &str) -> Result<Vec<u8>> {
    let bytes = from_base64(nonce)?;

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
    fn test_validate_nonce_format_legacy_still_ok() {
        // Legacy 32-byte format stays valid through v0.3.6 for migration.
        let legacy = to_base64(&[0u8; 32]);
        assert!(validate_nonce_format(&legacy).is_ok());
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

    // Upgrade-window coverage: nonces produced by bsv-rs ≤ 0.3.5 (16 random ||
    // first 16 bytes of HMAC, 32 bytes total) must still verify against the
    // standalone verify_nonce path. Peer intake rejects this length (#445).
    #[tokio::test]
    async fn test_verify_legacy_32_byte_nonce_still_passes() {
        let wallet = ProtoWallet::new(Some(
            PrivateKey::from_hex(
                "0000000000000000000000000000000000000000000000000000000000000002",
            )
            .unwrap(),
        ));
        let mut random = [0u8; NONCE_RANDOM_SIZE];
        rand::thread_rng().fill_bytes(&mut random);
        let hmac = wallet
            .create_hmac(CreateHmacArgs {
                data: random.to_vec(),
                protocol_id: Protocol::new(SecurityLevel::App, NONCE_PROTOCOL),
                key_id: to_base64(&random),
                counterparty: None,
                ..Default::default()
            })
            .unwrap();
        let mut legacy = Vec::with_capacity(NONCE_LEGACY_SIZE);
        legacy.extend_from_slice(&random);
        legacy.extend_from_slice(&hmac.hmac[..NONCE_RANDOM_SIZE]);
        let nonce = to_base64(&legacy);
        assert_eq!(from_base64(&nonce).unwrap().len(), NONCE_LEGACY_SIZE);
        assert!(verify_nonce(&nonce, &wallet, None, Some("test.app"))
            .await
            .unwrap());
    }

    // #139: a wallet whose `createHmac` answers fewer bytes than the nonce's
    // stored tail cannot reach the comparison. `CreateHmacResult.hmac` is a
    // `[u8; 32]` and the stored tail is 32 or 16 bytes, so the slice is in
    // bounds; a substrate decoding a short body refuses it before
    // `verify_nonce` sees it. The pin: 0, 1, 15 and 31 bytes over HTTP, for a
    // canonical and a legacy nonce, are the substrate's error and no panic.
    #[cfg(feature = "http")]
    #[tokio::test]
    async fn a_wallet_answering_a_short_hmac_is_refused_and_verify_nonce_never_panics() {
        use crate::wallet::substrates::HttpWalletJson;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let random = [7u8; NONCE_RANDOM_SIZE];
        let canonical = to_base64(
            &[
                [7u8; NONCE_RANDOM_SIZE],
                [9u8; NONCE_RANDOM_SIZE],
                [9u8; NONCE_RANDOM_SIZE],
            ]
            .concat(),
        );
        let legacy = to_base64(&[random, [9u8; NONCE_RANDOM_SIZE]].concat());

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

            for nonce in [canonical.clone(), legacy.clone()] {
                let wallet =
                    HttpWalletJson::new(Some("app.example.com".into()), Some(server.uri()))
                        .expect("the substrate is configured");
                let answer = tokio::spawn(async move {
                    verify_nonce(&nonce, &wallet, None, Some("test.app")).await
                })
                .await;
                let answer = answer.unwrap_or_else(|e| {
                    panic!("verify_nonce panicked on a {short}-byte HMAC: {e}")
                });
                assert_eq!(
                    answer,
                    Err(Error::WalletError(
                        "Invalid createHmac result hmac: expected 32 bytes".into()
                    ))
                );
            }
        }
    }
}
