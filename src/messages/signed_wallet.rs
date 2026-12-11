//! BRC-77 signing through a wallet (#1069).
//!
//! [`sign_with_wallet`] is the reference's `signWithWallet`
//! (`ts-stack@57c5f13` `packages/sdk/src/messages/SignedMessage.ts:74-121`):
//! the wallet's identity key is the signer, the wallet is
//! asked for that key and then for the signature over the protocol
//! `[2, 'message signing']` with the random key ID's base64 as the key ID, and
//! an anyone-verifiable result is verified before it is returned.

use crate::error::{Error, Result};
use crate::primitives::{to_base64, PublicKey};
use crate::wallet::{
    Counterparty, CreateSignatureArgs, GetPublicKeyArgs, Protocol, SecurityLevel, WalletInterface,
};

use super::signed::verify;
use super::SIGNED_VERSION;

/// The longest message the reference signs, 16 MiB (`MAX_MESSAGE_PAYLOAD_BYTES`,
/// `ts-stack@57c5f13` `packages/sdk/src/messages/MessageValidation.ts:7,19-20`),
/// refused before the wallet is asked.
const MAX_MESSAGE_BYTES: usize = 16 * 1024 * 1024;

/// Signs a message with BRC-77 through a wallet that holds the signer's key.
///
/// The wallet's identity key is the signer: the wallet is asked for it
/// (`getPublicKey` with `identityKey: true`) and then, once it has answered,
/// for the signature (`createSignature` over the message under the protocol
/// `[2, "message signing"]`, the key ID the base64 of a random 32 bytes, the
/// counterparty the verifier or `anyone`), each call carrying `originator`.
/// The wallet derives the key [`sign`](super::sign) derives, so the result
/// reads with [`verify`] as a key-signed message does.
///
/// A message past 16 MiB is refused before the wallet is asked. A wallet error
/// is returned as it came, and a refused identity key leaves no signature
/// asked. An anyone-verifiable result (`verifier` of `None`) is verified
/// before it is returned and refused, as `Error::MessageError`, when it does
/// not verify against the identity key the wallet named. A result for a named
/// verifier cannot be checked without that verifier's private key, so it is
/// returned as signed.
///
/// A failed draw of the key ID from the platform's random source is
/// `CryptoError` (`the platform random source failed: ...`), before any
/// wallet call.
///
/// # Example
///
/// ```rust
/// use bsv_rs::messages::{sign_with_wallet, verify};
/// use bsv_rs::primitives::PrivateKey;
/// use bsv_rs::wallet::ProtoWallet;
///
/// # futures::executor::block_on(async {
/// let wallet = ProtoWallet::new(Some(PrivateKey::random()));
/// let sig = sign_with_wallet(b"Hello", &wallet, None, Some("app.example"))
///     .await
///     .unwrap();
/// assert!(verify(b"Hello", &sig, None).unwrap());
/// # });
/// ```
///
/// # Errors
///
/// `Error::CryptoError` when the platform's random source refuses the key
/// ID's draw, and `Error::MessageError` for a message past 16 MiB, each
/// before any wallet call. The wallet's error as it came, and the error of
/// [`PublicKey::from_hex`] when the identity key it answers is no public key.
/// `Error::MessageError` when an anyone-verifiable result does not verify
/// against that identity key.
pub async fn sign_with_wallet<W: WalletInterface + ?Sized>(
    message: &[u8],
    wallet: &W,
    verifier: Option<&PublicKey>,
    originator: Option<&str>,
) -> Result<Vec<u8>> {
    let key_id: [u8; 32] = crate::primitives::random::try_bytes32()?;
    sign_with_wallet_key_id(message, wallet, verifier, originator, key_id).await
}

/// [`sign_with_wallet`] with the key ID given: the reference's body after its
/// draw, for the recorded vector alone.
pub(crate) async fn sign_with_wallet_key_id<W: WalletInterface + ?Sized>(
    message: &[u8],
    wallet: &W,
    verifier: Option<&PublicKey>,
    originator: Option<&str>,
    key_id: [u8; 32],
) -> Result<Vec<u8>> {
    if message.len() > MAX_MESSAGE_BYTES {
        return Err(Error::MessageError(
            "Message length is outside the permitted range.".to_string(),
        ));
    }

    // One call at a time, the identity key ahead of the signature
    // (`SignedMessage.ts`, the comment above `getPublicKey`): a refused read
    // leaves no signing request.
    let identity = wallet
        .get_public_key(
            GetPublicKeyArgs {
                identity_key: true,
                ..Default::default()
            },
            originator,
        )
        .await?;
    // `PublicKey.fromString`, the reference's lenient hex reader.
    let signer = PublicKey::from_hex(&identity.public_key)?;

    let signature = wallet
        .create_signature(
            CreateSignatureArgs {
                data: Some(message.to_vec()),
                protocol_id: Protocol::new(SecurityLevel::Counterparty, "message signing"),
                key_id: to_base64(&key_id),
                counterparty: Some(match verifier {
                    Some(key) => Counterparty::Other(key.clone()),
                    None => Counterparty::Anyone,
                }),
                ..Default::default()
            },
            originator,
        )
        .await?
        .signature;

    let mut frame = Vec::with_capacity(4 + 33 + 33 + 32 + signature.len());
    frame.extend_from_slice(&SIGNED_VERSION);
    frame.extend_from_slice(&signer.to_compressed());
    match verifier {
        Some(key) => frame.extend_from_slice(&key.to_compressed()),
        None => frame.push(0x00),
    }
    frame.extend_from_slice(&key_id);
    frame.extend_from_slice(&signature);

    if verifier.is_none() && !matches!(verify(message, &frame, None), Ok(true)) {
        return Err(Error::MessageError(format!(
            "The wallet's signature does not verify against its identity key {}",
            signer.to_hex()
        )));
    }
    Ok(frame)
}

#[cfg(test)]
#[path = "signed_wallet_1069_tests.rs"]
mod signed_wallet_1069_tests;
