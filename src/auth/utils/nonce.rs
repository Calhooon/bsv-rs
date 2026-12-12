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
//!
//! ## The pre-#379 HMAC key encoding opt-in (#1503)
//!
//! By default `verify_nonce` recomputes the tag under the current
//! minimal-length BRC-56 HMAC key encoding alone (it tries the two input forms
//! above, not two key encodings), so a nonce whose tag a host issued under the
//! superseded 32-byte key encoding (the pre-#379 form) is refused when the
//! encodings differ (a leading-zero key, about 1 in 256).
//! [`verify_nonce_with_options`] with
//! [`NonceVerifyOptions::accepting_legacy_hmac_key_encoding`] accepts that
//! nonce too, for a host verifying its own self-issued values during a one-way
//! 0.8 to 0.9 move. It is off by default; see [`NonceVerifyOptions`] for whose
//! values, what it counts, and when it is removed.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use crate::primitives::{from_base64, to_base64};
use crate::wallet::{
    Counterparty, CreateHmacArgs, Protocol, SecurityLevel, VerifyHmacArgs, WalletInterface,
};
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

/// Options for [`verify_nonce_with_options`]: a caller's migration window for
/// a host's own self-issued nonces made before #379.
///
/// The default ([`NonceVerifyOptions::new`]) accepts the current key encoding
/// alone, exactly as [`verify_nonce`]. The opt-in, turned on with
/// [`NonceVerifyOptions::accepting_legacy_hmac_key_encoding`], ALSO accepts a
/// nonce whose tag was made under the superseded 32-byte BRC-56 HMAC key
/// encoding (the pre-#379 form), which the amended BRC and the TypeScript SDK
/// no longer produce, in addition to the current minimal-length encoding, and
/// only where the two encodings differ (a leading-zero key, about 1 in 256).
///
/// It is for a host verifying its OWN values that it issued under an earlier
/// release during a one-way 0.8 to 0.9 move, not a peer's tags; turn it off
/// once the host's earlier-issued values are drained. The legacy second chance
/// is granted and counted by the wallet's constant-time HMAC verifier under its
/// default policy; each acceptance by an in-process `ProtoWallet` is read
/// through [`ProtoWallet::legacy_hmac_acceptances`](crate::wallet::ProtoWallet::legacy_hmac_acceptances),
/// and a wallet reached through a substrate counts on its own side, if at all.
/// A wallet under [`HmacVerifyPolicy::MinimalLengthOnly`](crate::wallet::HmacVerifyPolicy::MinimalLengthOnly)
/// refuses the legacy encoding whatever this opt-in is.
///
/// With the opt-in on, a wallet whose HMAC miss reaches this crate as a plain
/// failure (a wire processor frames the reference wallet's `HMAC is not valid`
/// as code 1, `Wallet operation failed`) answers that error, where the default
/// answers `false`; see [`verify_nonce_with_options`]' `# Errors`.
///
/// The opt-in is scheduled for removal in a later minor release.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NonceVerifyOptions {
    accept_legacy_hmac_key_encoding: bool,
}

impl NonceVerifyOptions {
    /// The default options: the current key encoding alone, as [`verify_nonce`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Accept a nonce whose tag was made under the superseded 32-byte BRC-56
    /// HMAC key encoding (the pre-#379 form), for a host's own self-issued
    /// values during a migration. See the type's documentation.
    #[must_use]
    pub fn accepting_legacy_hmac_key_encoding(mut self) -> Self {
        self.accept_legacy_hmac_key_encoding = true;
        self
    }

    /// Whether the legacy 32-byte key encoding is accepted.
    #[must_use]
    pub fn accepts_legacy_hmac_key_encoding(&self) -> bool {
        self.accept_legacy_hmac_key_encoding
    }
}

/// Whether `error` from the wallet's dual-encoding verifier is a clean
/// non-match, as opposed to a key-derivation or transport error
/// (`verify_nonce_with_options`'s legacy opt-in). A clean non-match is the
/// in-process verifier's "not valid", a legacy tag refused by a wallet under
/// the strict policy, or a [`WalletRefusal`](Error::WalletRefusal) of the
/// [`InvalidHmac`](crate::WalletRefusalClass::InvalidHmac) class (an HTTP JSON
/// substrate's framing of the reference's rejected HMAC, code 3, `invalidHmac`).
/// A wire processor frames that rejection as a code-1 `Wallet operation failed`
/// instead, which is NOT a clean miss and is returned as it came.
fn is_clean_hmac_miss(error: &Error) -> bool {
    match error {
        Error::HmacLegacyKey { .. }
        | Error::WalletRefusal {
            class: crate::WalletRefusalClass::InvalidHmac,
            ..
        } => true,
        Error::WalletError(message) => message.as_str() == crate::wallet::HMAC_NOT_VALID_MESSAGE,
        _ => false,
    }
}

/// Verifies a nonce.
///
/// Checks that the HMAC portion of the nonce matches the expected value
/// computed from the random portion, under the TypeScript reference's inputs
/// or, failing them, under the older inputs this crate issued before #1098
/// (level 1, the key id the bytes' base64), accepted through the 0.9 line.
/// A miss under the reference's inputs asks the wallet a second HMAC. A wallet
/// error under the reference's inputs is returned as it came; the older inputs
/// are not then asked. The tag is compared under the current minimal-length
/// HMAC key encoding alone; see [`verify_nonce_with_options`] for a host's own
/// pre-#379 values during a migration.
///
/// # Arguments
/// * `nonce` - Base64-encoded nonce to verify
/// * `wallet` - Wallet for HMAC verification
/// * `counterparty` - Optional counterparty for HMAC (None = self)
/// * `originator` - Application originator
///
/// # Returns
/// `true` if the nonce is valid, `false` otherwise
///
/// # Errors
///
/// `Error::InvalidBase64` for a text that is not base64; `Error::InvalidNonce` for one
/// that is not the canonical spelling or does not decode to 48 bytes; a wallet error
/// from `create_hmac` is returned as it came.
pub async fn verify_nonce<W: WalletInterface>(
    nonce: &str,
    wallet: &W,
    counterparty: Option<&crate::primitives::PublicKey>,
    originator: Option<&str>,
) -> Result<bool> {
    verify_nonce_with_options(
        nonce,
        wallet,
        counterparty,
        originator,
        NonceVerifyOptions::new(),
    )
    .await
}

/// Verifies a nonce as [`verify_nonce`] does, with [`NonceVerifyOptions`].
///
/// With the default options this is exactly [`verify_nonce`]: the tag is
/// recomputed under the current minimal-length HMAC key encoding (over the two
/// #1098 input forms) and compared in constant time. With
/// [`NonceVerifyOptions::accepting_legacy_hmac_key_encoding`] a nonce whose tag
/// was made under the superseded 32-byte key encoding (the pre-#379 form) is
/// also accepted: on a miss of the current encoding the same data and tag are
/// routed through the wallet's constant-time dual-encoding HMAC verifier
/// (`verify_hmac`), which grants and counts the legacy encoding under its
/// default policy. The opt-in is for a host's own self-issued values during a
/// one-way 0.8 to 0.9 move; see [`NonceVerifyOptions`].
///
/// # Arguments
/// * `nonce` - Base64-encoded nonce to verify
/// * `wallet` - Wallet for HMAC verification
/// * `counterparty` - Optional counterparty for HMAC (None = self)
/// * `originator` - Application originator
/// * `options` - The verification options
///
/// # Errors
/// `Error::InvalidBase64` for a text that is not base64; `Error::InvalidNonce` for a non-canonical
/// or wrong-length nonce; a wallet error from HMAC computation or verification is returned as it
/// came. With the opt-in on, a wallet's HMAC miss is read as `false` only when it reaches this
/// crate as an in-process `ProtoWallet`'s `HMAC is not valid`, as `HmacLegacyKey` under the strict
/// policy, or as a `WalletRefusal` of the `InvalidHmac` class (an HTTP JSON substrate's framing of
/// the reference's rejected HMAC); a wallet whose miss reaches the caller as any other plain
/// failure (a wire processor frames the reference wallet's `HMAC is not valid` as `wallet error
/// (code 1): Wallet operation failed`) returns that error with the opt-in on, where the default
/// answers `false`: read any `Err` from this door as a refusal.
///
/// # Returns
/// `true` if the nonce is valid, `false` otherwise
pub async fn verify_nonce_with_options<W: WalletInterface>(
    nonce: &str,
    wallet: &W,
    counterparty: Option<&crate::primitives::PublicKey>,
    originator: Option<&str>,
    options: NonceVerifyOptions,
) -> Result<bool> {
    use subtle::ConstantTimeEq;

    // Decode the nonce and read its canonical base64 spelling alone (#1288).
    let nonce_bytes = decode_canonical_nonce(nonce)?;

    // The canonical 48-byte form alone, as the reference's verifyNonce reads it
    // (`buffer.length !== 48`); any other length is the door's InvalidNonce
    // verdict (#1244).
    let Some((random_bytes, hmac_bytes)) = nonce_bytes
        .split_at_checked(NONCE_RANDOM_SIZE)
        .filter(|_| nonce_bytes.len() == NONCE_TOTAL_SIZE)
    else {
        return Err(Error::InvalidNonce(format!(
            "Nonce size invalid: expected {} bytes, got {}",
            NONCE_TOTAL_SIZE,
            nonce_bytes.len()
        )));
    };

    // Recompute the HMAC under each form, the reference's first (#1098), and
    // compare the full tag in constant time (`subtle::ConstantTimeEq`).
    for inputs in [NonceInputs::Reference, NonceInputs::Older] {
        let tag = nonce_tag(wallet, random_bytes, inputs, counterparty, originator).await?;
        if bool::from(tag.as_slice().ct_eq(hmac_bytes)) {
            return Ok(true);
        }
    }

    // The opt-in's legacy second chance (#1503), asked only after every form
    // the default reads has missed, so the opt-in never refuses a nonce the
    // default accepts. A nonce issued before #379 carries the older inputs
    // (#1098 came after #379), so those are asked before the reference's.
    if options.accept_legacy_hmac_key_encoding {
        for inputs in [NonceInputs::Older, NonceInputs::Reference] {
            let (protocol_id, key_id) = inputs.protocol_and_key_id(random_bytes);
            let mut hmac = [0u8; NONCE_HMAC_SIZE];
            hmac.copy_from_slice(hmac_bytes);
            let args = VerifyHmacArgs {
                data: random_bytes.to_vec(),
                hmac,
                protocol_id,
                key_id,
                counterparty: counterparty.map(|pk| Counterparty::Other(pk.clone())),
                ..Default::default()
            };
            let accepted = match wallet.verify_hmac(args, originator).await {
                Ok(result) => result.valid,
                Err(error) if is_clean_hmac_miss(&error) => false,
                Err(error) => return Err(error),
            };
            if accepted {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// Validates that a nonce has the correct format.
///
/// This is a quick check without cryptographic verification.
///
/// # Errors
///
/// `Error::InvalidBase64` for a text that is not base64; `Error::InvalidNonce` for one
/// that is not the canonical spelling or decodes to fewer than 48 bytes.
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
///
/// # Errors
///
/// `Error::InvalidBase64` for a text that is not base64; `Error::InvalidNonce` for one
/// that is not the canonical spelling or decodes to fewer than 16 bytes.
pub fn get_nonce_random(nonce: &str) -> Result<Vec<u8>> {
    let bytes = decode_canonical_nonce(nonce)?;

    let Some(random) = bytes.get(..NONCE_RANDOM_SIZE) else {
        return Err(Error::InvalidNonce(format!(
            "Nonce too short: expected at least {} bytes, got {}",
            NONCE_RANDOM_SIZE,
            bytes.len()
        )));
    };

    Ok(random.to_vec())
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
