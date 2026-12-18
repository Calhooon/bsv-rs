//! Client-side `WalletWire` message transceiver.
//!
//! The [`WalletWireTransceiver`] serializes wallet method calls into binary messages
//! and deserializes the responses.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::encoding::{WireReader, WireWriter};
use super::{WalletCall, WalletWire};
use crate::wallet::key_args::default_protocol;
use crate::wallet::types::Network;
use crate::wallet::{
    CreateHmacArgs, CreateHmacResult, CreateSignatureArgs, CreateSignatureResult, DecryptArgs,
    DecryptResult, EncryptArgs, EncryptResult, GetPublicKeyArgs, GetPublicKeyResult,
    VerifyHmacArgs, VerifyHmacResult, VerifySignatureArgs, VerifySignatureResult,
};
use crate::{Error, WalletRefusalClass};
use std::fmt;

/// The key-related parameters of an args value with a protocol and a key ID
/// (`super::write_key_related_params`, #193).
macro_rules! write_key_related {
    ($writer:ident, $args:ident) => {
        super::write_key_related_params(
            &mut $writer,
            &$args.protocol_id,
            &$args.key_id,
            $args.counterparty.as_ref(),
            $args.privileged,
            $args.privileged_reason.as_deref(),
        )
    };
}

/// The error an error frame carries: a code 2 to 8 the reference's class and
/// the words, as its client throws `new WalletError(message, code)`
/// (`WalletWireTransceiver.ts:153` at `ts-stack@edf6e03`; #137); code 1
/// (`unknownError`) and a code no class names the un-coded error, its code in
/// the words.
pub(super) fn frame_error(code: u8, message: String) -> Error {
    match WalletRefusalClass::from_code(code) {
        Some(class) => Error::WalletRefusal { class, message },
        None => Error::WalletError(format!("wallet error (code {code}): {message}")),
    }
}

/// Client-side wallet wire protocol implementation.
///
/// The transceiver serializes wallet method calls into binary messages,
/// transmits them over the wire, and deserializes the responses.
///
/// # Errors
///
/// Every call takes one path, whose errors each method's section names as
/// the call path's errors: an originator the reference's validator refuses,
/// [`Error::WalletRefusal`] of class `InvalidParameter`; for the calls that
/// check their answer against the request, a request whose `tags`,
/// `certifiers`, `types`, `fieldsToReveal` or options' `sendWith` or
/// `knownTxids` hold more than 1,000,000 entries, [`Error::WalletError`]
/// before a byte is sent; a request frame over
/// 256 MiB or an answer over 256 MiB, [`Error::WalletError`]; the transport's
/// own error, as [`WalletWire::transmit_to_wallet`] returns it; an answer
/// that is empty, ends inside its error frame, carries a length above
/// `2^53 - 1` or an error message that is not UTF-8, [`Error::WalletError`] (and
/// [`Error::NonCanonicalVarInt`] for a length not written in its shortest
/// form); and an error frame, [`Error::WalletRefusal`] of the class its code,
/// 2 to 8, names, with its words, or [`Error::WalletError`] naming the code
/// for code 1 or a code no class names.
///
/// # Example
///
/// ```rust,ignore
/// use bsv_rs::wallet::wire::{WalletWire, WalletWireTransceiver};
/// use bsv_rs::wallet::{GetPublicKeyArgs, Protocol, SecurityLevel};
///
/// // Create transceiver with some wire transport
/// let wire = MyWireTransport::new();
/// let transceiver = WalletWireTransceiver::new(wire);
///
/// // Make wallet calls
/// let result = transceiver.get_public_key(GetPublicKeyArgs {
///     protocol_id: Some(Protocol::new(SecurityLevel::App, "my app")),
///     key_id: Some("key-1".to_string()),
///     for_self: Some(true),
///     ..Default::default()
/// }, Some("example.com")).await?;
/// ```
pub struct WalletWireTransceiver<T: WalletWire> {
    wire: T,
}

// The wire is not bound by `Debug`: the name alone.
impl<T: WalletWire> fmt::Debug for WalletWireTransceiver<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WalletWireTransceiver")
            .finish_non_exhaustive()
    }
}

impl<T: WalletWire> WalletWireTransceiver<T> {
    /// Creates a new transceiver with the given wire transport.
    pub fn new(wire: T) -> Self {
        Self { wire }
    }

    /// Returns a reference to the underlying wire transport.
    pub fn wire(&self) -> &T {
        &self.wire
    }

    /// Transmits a message and handles the response.
    pub(super) async fn transmit(
        &self,
        call: WalletCall,
        originator: Option<&str>,
        params: &[u8],
    ) -> Result<Vec<u8>, Error> {
        self.exchange(call, originator, params)
            .await?
            .map_err(|(code, message)| frame_error(code, message))
    }

    /// Transmits a message and reads the response frame: the result's bytes,
    /// or an error frame's code and message.
    pub(super) async fn exchange(
        &self,
        call: WalletCall,
        originator: Option<&str>,
        params: &[u8],
    ) -> Result<Result<Vec<u8>, (u8, String)>, Error> {
        let (originator_len, originator) = super::originator::encode(originator)?;
        let mut writer = WireWriter::new();

        // Write call code
        writer.write_u8(call.as_u8());

        // Write originator: `None` is the length-0 originator (#329)
        writer.write_u8(originator_len);
        writer.write_bytes(originator.as_bytes());

        // Write parameters
        writer.write_bytes(params);

        // Refuse the complete frame before even allocating the transport future.
        super::result_validation::request_length(writer.as_bytes().len())?;

        // Transmit
        let response = self.wire.transmit_to_wallet(writer.as_bytes()).await?;
        super::result_validation::response_length(response.len())?;

        // Parse response
        let mut reader = WireReader::new(&response);
        let error_byte = reader.read_u8()?;

        if error_byte == 0 {
            // Success - return remaining bytes
            Ok(Ok(reader.read_remaining().to_vec()))
        } else {
            // Error
            let message = reader.read_string()?;
            // Stack lengths are unsigned, including the precision check.
            let stack_len = reader.read_length()?;
            let _stack = reader.read_bytes(stack_len)?;

            Ok(Err((error_byte, message)))
        }
    }

    // =========================================================================
    // Wallet interface methods
    // =========================================================================

    /// Gets a public key from the wallet.
    ///
    /// # Errors
    ///
    /// [`Error::WalletError`] for a `privileged_reason` over 127 bytes, before
    /// a byte is sent, and for an answer shorter than the key's 33 bytes; and
    /// the call path's errors (the type's doc).
    pub async fn get_public_key(
        &self,
        args: GetPublicKeyArgs,
        originator: Option<&str>,
    ) -> Result<GetPublicKeyResult, Error> {
        let mut writer = WireWriter::new();

        // The identityKey flag; for the identity key the privileged pair, else
        // the key-related parameters (the reference's defaults for an absent
        // protocol and key ID) and forSelf; then seekPermission
        // (`WalletWireTransceiver.ts:756-779`; #193)
        writer.write_u8(u8::from(args.identity_key));
        if args.identity_key {
            super::write_privileged_params(
                &mut writer,
                args.privileged,
                args.privileged_reason.as_deref(),
            )?;
        } else {
            let protocol = args.protocol_id.unwrap_or_else(default_protocol);
            super::write_key_related_params(
                &mut writer,
                &protocol,
                args.key_id.as_deref().unwrap_or_default(),
                args.counterparty.as_ref(),
                args.privileged,
                args.privileged_reason.as_deref(),
            )?;
            writer.write_optional_bool(args.for_self);
        }
        writer.write_optional_bool(args.seek_permission);

        let response = self
            .transmit(WalletCall::GetPublicKey, originator, writer.as_bytes())
            .await?;

        // Parse response - 33 bytes compressed public key
        let mut reader = WireReader::new(&response);
        let pubkey_bytes = reader.read_bytes(33)?;
        let public_key = crate::primitives::to_hex(pubkey_bytes);

        Ok(GetPublicKeyResult { public_key })
    }

    /// Encrypts data using the wallet's derived key.
    ///
    /// # Errors
    ///
    /// [`Error::WalletError`] for a `privileged_reason` over 127 bytes, before
    /// a byte is sent; and the call path's errors (the type's doc).
    pub async fn encrypt(
        &self,
        args: EncryptArgs,
        originator: Option<&str>,
    ) -> Result<EncryptResult, Error> {
        let mut writer = WireWriter::new();

        // The key-related parameters, the privileged pair last
        // (`#encodeKeyRelatedParams`; #193)
        write_key_related!(writer, args)?;

        // Plaintext
        writer.write_var_int(args.plaintext.len() as u64);
        writer.write_bytes(&args.plaintext);

        // seekPermission last (#193)
        writer.write_optional_bool(args.seek_permission);

        let response = self
            .transmit(WalletCall::Encrypt, originator, writer.as_bytes())
            .await?;

        // The rest of the frame (`WalletWireTransceiver.ts:953-957`; #197)
        Ok(EncryptResult {
            ciphertext: response,
        })
    }

    /// Decrypts data using the wallet's derived key.
    ///
    /// # Errors
    ///
    /// [`Error::WalletError`] for a `privileged_reason` over 127 bytes, before
    /// a byte is sent; and the call path's errors (the type's doc).
    pub async fn decrypt(
        &self,
        args: DecryptArgs,
        originator: Option<&str>,
    ) -> Result<DecryptResult, Error> {
        let mut writer = WireWriter::new();

        // The key-related parameters, the privileged pair last
        // (`#encodeKeyRelatedParams`; #193)
        write_key_related!(writer, args)?;

        // Ciphertext
        writer.write_var_int(args.ciphertext.len() as u64);
        writer.write_bytes(&args.ciphertext);

        // seekPermission last (#193)
        writer.write_optional_bool(args.seek_permission);

        let response = self
            .transmit(WalletCall::Decrypt, originator, writer.as_bytes())
            .await?;

        // The rest of the frame (`WalletWireTransceiver.ts:988`; #197)
        Ok(DecryptResult {
            plaintext: response,
        })
    }

    /// Creates an HMAC using the wallet's derived key.
    ///
    /// # Errors
    ///
    /// [`Error::WalletError`] for a `privileged_reason` over 127 bytes, before
    /// a byte is sent, and, in the reference's words, for an answer that is not
    /// 32 bytes; and the call path's errors (the type's doc).
    pub async fn create_hmac(
        &self,
        args: CreateHmacArgs,
        originator: Option<&str>,
    ) -> Result<CreateHmacResult, Error> {
        let mut writer = WireWriter::new();

        // The key-related parameters, the privileged pair last
        // (`#encodeKeyRelatedParams`; #193)
        write_key_related!(writer, args)?;

        // Data
        writer.write_var_int(args.data.len() as u64);
        writer.write_bytes(&args.data);

        // seekPermission last (#193)
        writer.write_optional_bool(args.seek_permission);

        let response = self
            .transmit(WalletCall::CreateHmac, originator, writer.as_bytes())
            .await?;

        // The rest of the frame, 32 bytes (`WalletWireTransceiver.ts:1019-1021`; #197)
        super::require_response_length(&response, 32, "createHmac")?;
        let mut hmac = [0u8; 32];
        hmac.copy_from_slice(&response);

        Ok(CreateHmacResult { hmac })
    }

    /// Verifies an HMAC using the wallet's derived key.
    ///
    /// # Errors
    ///
    /// [`Error::WalletError`] for a `privileged_reason` over 127 bytes, before
    /// a byte is sent, and, in the reference's words, for an answer that is not
    /// empty; and the call path's errors (the type's doc). A tag the wallet
    /// does not verify comes back as an error frame, not as `valid: false`.
    pub async fn verify_hmac(
        &self,
        args: VerifyHmacArgs,
        originator: Option<&str>,
    ) -> Result<VerifyHmacResult, Error> {
        let mut writer = WireWriter::new();

        // The key-related parameters, the privileged pair last
        // (`#encodeKeyRelatedParams`; #193)
        write_key_related!(writer, args)?;

        // The 32 bytes of the HMAC, then the data behind its length
        // (`WalletWireTransceiver.ts:1048-1050`; BRC-100 `wallet/0100.md:2172-2174`
        // at `5119a9b`; #199). `VerifyHmacArgs::hmac` is 32 bytes by its type,
        // the length `validateVerifyHmacArgs` asks (`validationHelpers.ts:1774`).
        writer.write_bytes(&args.hmac);
        writer.write_var_int(args.data.len() as u64);
        writer.write_bytes(&args.data);

        // seekPermission last (#193)
        writer.write_optional_bool(args.seek_permission);

        let response = self
            .transmit(WalletCall::VerifyHmac, originator, writer.as_bytes())
            .await?;

        // Nothing after the error byte: a false verdict is an error frame
        // (`WalletWireTransceiver.ts:1053-1055`; #197)
        super::require_response_length(&response, 0, "verifyHmac")?;
        Ok(VerifyHmacResult { valid: true })
    }

    /// Creates a signature using the wallet's derived key.
    ///
    /// # Errors
    ///
    /// [`Error::WalletError`] for a `privileged_reason` over 127 bytes, before
    /// a byte is sent, and in the reference's words for `data` and
    /// `hash_to_directly_sign` both given or both absent;
    /// [`Error::WalletError`] for an answer the reference's result rules refuse
    /// as a signature; and the call path's errors (the type's doc).
    pub async fn create_signature(
        &self,
        args: CreateSignatureArgs,
        originator: Option<&str>,
    ) -> Result<CreateSignatureResult, Error> {
        let mut writer = WireWriter::new();

        // The key-related parameters, the privileged pair last
        // (`#encodeKeyRelatedParams`; #193)
        write_key_related!(writer, args)?;

        // The data-type flag and the data or the hash (#199)
        super::write_data_or_hash(
            &mut writer,
            "hashToDirectlySign",
            args.data.as_deref(),
            args.hash_to_directly_sign.as_ref(),
        )?;

        // seekPermission last (#193)
        writer.write_optional_bool(args.seek_permission);

        let response = self
            .transmit(WalletCall::CreateSignature, originator, writer.as_bytes())
            .await?;

        // The rest of the frame, the DER signature (`WalletWireTransceiver.ts:1093-1101`; #197)
        super::result_validation::signature(&response)?;
        Ok(CreateSignatureResult {
            signature: response,
        })
    }

    /// Verifies a signature using the wallet's derived key.
    ///
    /// # Errors
    ///
    /// [`Error::WalletError`] for a `privileged_reason` over 127 bytes, before
    /// a byte is sent, and in the reference's words for `data` and
    /// `hash_to_directly_verify` both given or both absent;
    /// [`Error::WalletError`], in the reference's words, for an answer that is
    /// not empty; and the call path's errors (the type's doc). A signature the
    /// wallet does not verify comes back as an error frame, not as
    /// `valid: false`.
    pub async fn verify_signature(
        &self,
        args: VerifySignatureArgs,
        originator: Option<&str>,
    ) -> Result<VerifySignatureResult, Error> {
        let mut writer = WireWriter::new();

        // The key-related parameters, the privileged pair last
        // (`#encodeKeyRelatedParams`; #193)
        write_key_related!(writer, args)?;

        // for_self
        writer.write_optional_bool(args.for_self);

        // Signature (already DER-encoded), ahead of the data
        // (`WalletWireTransceiver.ts:1135-1136`; #199)
        writer.write_var_int(args.signature.len() as u64);
        writer.write_bytes(&args.signature);

        // The data-type flag and the data or the hash (#199)
        super::write_data_or_hash(
            &mut writer,
            "hashToDirectlyVerify",
            args.data.as_deref(),
            args.hash_to_directly_verify.as_ref(),
        )?;

        // seekPermission last (#193)
        writer.write_optional_bool(args.seek_permission);

        let response = self
            .transmit(WalletCall::VerifySignature, originator, writer.as_bytes())
            .await?;

        // Nothing after the error byte: a false verdict is an error frame
        // (`WalletWireTransceiver.ts:1147-1149`; #197)
        super::require_response_length(&response, 0, "verifySignature")?;
        Ok(VerifySignatureResult { valid: true })
    }

    /// Checks if the wallet is authenticated.
    ///
    /// # Errors
    ///
    /// [`Error::WalletError`], in the reference's words, for an answer that is
    /// not exactly one byte, 0 or 1; and the call path's errors (the type's
    /// doc).
    pub async fn is_authenticated(&self, originator: Option<&str>) -> Result<bool, Error> {
        let response = self
            .transmit(WalletCall::IsAuthenticated, originator, &[])
            .await?;

        // Exactly one byte, 0 or 1 (`WalletWireTransceiver.ts:1855-1858`; #1002)
        super::flags::single_flag(
            &response,
            "isAuthenticated",
            "Wallet returned an invalid authentication verdict",
        )
    }

    /// Gets the current block height.
    ///
    /// # Errors
    ///
    /// [`Error::WalletError`], in the reference's words, for an answer whose
    /// varint is short, above `2^53 - 1`, followed by more bytes, or a height
    /// outside 1 to `u32::MAX`; [`Error::NonCanonicalVarInt`] for a varint not
    /// written in its shortest form; and the call path's errors (the type's
    /// doc).
    pub async fn get_height(&self, originator: Option<&str>) -> Result<u64, Error> {
        let response = self
            .transmit(WalletCall::GetHeight, originator, &[])
            .await?;

        let mut reader = WireReader::new(&response);
        reader.read_height_result()
    }

    /// Gets the network the wallet is connected to.
    ///
    /// Go uses single byte: 0x00=mainnet, 0x01=testnet.
    ///
    /// # Errors
    ///
    /// [`Error::WalletError`], in the reference's words, for an answer that is
    /// not exactly one byte, 0 or 1; and the call path's errors (the type's
    /// doc).
    pub async fn get_network(&self, originator: Option<&str>) -> Result<Network, Error> {
        let response = self
            .transmit(WalletCall::GetNetwork, originator, &[])
            .await?;

        // Exactly one byte, 0 mainnet or 1 testnet
        // (`WalletWireTransceiver.ts:1915-1919`; #1002)
        let invalid = "Wallet returned an invalid network";
        let testnet = super::flags::single_flag(&response, "getNetwork", invalid)?;
        Ok(if testnet {
            Network::Testnet
        } else {
            Network::Mainnet
        })
    }

    /// Gets the wallet version.
    ///
    /// Go writes raw UTF-8 bytes with NO length prefix.
    ///
    /// # Errors
    ///
    /// [`Error::WalletError`] for an answer shorter than 7 or longer than 30
    /// bytes, in the reference's words, or not UTF-8; and the call path's
    /// errors (the type's doc).
    pub async fn get_version(&self, originator: Option<&str>) -> Result<String, Error> {
        let response = self
            .transmit(WalletCall::GetVersion, originator, &[])
            .await?;

        // Go returns raw bytes, no length prefix; the length is judged first
        super::result_validation::version_length(response.len())?;
        String::from_utf8(response)
            .map_err(|e| Error::WalletError(format!("invalid version UTF-8: {e}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::primitives::PrivateKey;
    use crate::wallet::types::{Counterparty, Protocol};
    use crate::wallet::wire::WalletWireProcessor;
    use crate::wallet::{ProtoWallet, SecurityLevel};
    use std::sync::Arc;

    /// Test wire that loops back through the processor.
    struct LoopbackWire {
        processor: Arc<WalletWireProcessor<ProtoWallet>>,
    }

    #[async_trait::async_trait]
    impl WalletWire for LoopbackWire {
        async fn transmit_to_wallet(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
            self.processor.process_message(message).await
        }
    }

    fn create_loopback() -> WalletWireTransceiver<LoopbackWire> {
        let wallet = ProtoWallet::new(Some(PrivateKey::random()));
        let processor = Arc::new(WalletWireProcessor::new(wallet));
        let wire = LoopbackWire { processor };
        WalletWireTransceiver::new(wire)
    }

    #[tokio::test]
    async fn test_roundtrip_get_public_key() {
        let transceiver = create_loopback();

        let result = transceiver
            .get_public_key(
                GetPublicKeyArgs {
                    identity_key: false,
                    protocol_id: Some(Protocol::new(SecurityLevel::App, "my test app")),
                    key_id: Some("test-key".to_string()),
                    counterparty: Some(Counterparty::Self_),
                    for_self: Some(true),
                    ..Default::default()
                },
                Some("test.example.com"),
            )
            .await
            .unwrap();

        // Verify we got a valid hex-encoded public key
        assert_eq!(result.public_key.len(), 66); // 33 bytes = 66 hex chars
        assert!(result.public_key.starts_with("02") || result.public_key.starts_with("03"));
    }

    #[tokio::test]
    async fn test_roundtrip_encrypt_decrypt() {
        let transceiver = create_loopback();
        let plaintext = b"Hello, BSV!".to_vec();

        // Encrypt
        let encrypt_result = transceiver
            .encrypt(
                EncryptArgs {
                    plaintext: plaintext.clone(),
                    protocol_id: Protocol::new(SecurityLevel::App, "encryption test"),
                    key_id: "enc-key".to_string(),
                    counterparty: None,
                    ..Default::default()
                },
                Some("test"),
            )
            .await
            .unwrap();

        // Decrypt
        let decrypt_result = transceiver
            .decrypt(
                DecryptArgs {
                    ciphertext: encrypt_result.ciphertext,
                    protocol_id: Protocol::new(SecurityLevel::App, "encryption test"),
                    key_id: "enc-key".to_string(),
                    counterparty: None,
                    ..Default::default()
                },
                Some("test"),
            )
            .await
            .unwrap();

        assert_eq!(decrypt_result.plaintext, plaintext);
    }

    #[tokio::test]
    async fn test_roundtrip_hmac() {
        let transceiver = create_loopback();
        let data = b"data to authenticate".to_vec();

        // Create HMAC
        let hmac_result = transceiver
            .create_hmac(
                CreateHmacArgs {
                    data: data.clone(),
                    protocol_id: Protocol::new(SecurityLevel::App, "hmac test"),
                    key_id: "hmac-key".to_string(),
                    counterparty: None,
                    ..Default::default()
                },
                Some("test"),
            )
            .await
            .unwrap();

        // Verify HMAC
        let verify_result = transceiver
            .verify_hmac(
                VerifyHmacArgs {
                    data,
                    hmac: hmac_result.hmac,
                    protocol_id: Protocol::new(SecurityLevel::App, "hmac test"),
                    key_id: "hmac-key".to_string(),
                    counterparty: None,
                    ..Default::default()
                },
                Some("test"),
            )
            .await
            .unwrap();

        assert!(verify_result.valid);
    }

    #[tokio::test]
    async fn test_roundtrip_signature() {
        let transceiver = create_loopback();
        let data = b"data to sign".to_vec();

        // Create signature
        let sig_result = transceiver
            .create_signature(
                CreateSignatureArgs {
                    data: Some(data.clone()),
                    hash_to_directly_sign: None,
                    protocol_id: Protocol::new(SecurityLevel::App, "signature test"),
                    key_id: "sig-key".to_string(),
                    counterparty: None,
                    ..Default::default()
                },
                Some("test"),
            )
            .await
            .unwrap();

        // Verify signature
        let verify_result = transceiver
            .verify_signature(
                VerifySignatureArgs {
                    data: Some(data),
                    hash_to_directly_verify: None,
                    signature: sig_result.signature,
                    protocol_id: Protocol::new(SecurityLevel::App, "signature test"),
                    key_id: "sig-key".to_string(),
                    counterparty: Some(Counterparty::Anyone),
                    for_self: Some(true),
                    ..Default::default()
                },
                Some("test"),
            )
            .await
            .unwrap();

        assert!(verify_result.valid);
    }

    #[tokio::test]
    async fn test_roundtrip_is_authenticated() {
        let transceiver = create_loopback();
        let result = transceiver.is_authenticated(Some("test")).await.unwrap();
        assert!(result);
    }

    #[tokio::test]
    async fn test_roundtrip_get_network() {
        let transceiver = create_loopback();
        let result = transceiver.get_network(Some("test")).await.unwrap();
        assert_eq!(result, Network::Mainnet);
    }

    #[tokio::test]
    async fn test_roundtrip_get_version() {
        let transceiver = create_loopback();
        let result = transceiver.get_version(Some("test")).await.unwrap();
        assert_ne!(result, "");
    }

    /// A wire answering every call with a success frame of one version text.
    struct VersionWire(Vec<u8>);

    #[async_trait::async_trait]
    impl WalletWire for VersionWire {
        async fn transmit_to_wallet(&self, _: &[u8]) -> Result<Vec<u8>, Error> {
            Ok([&[0u8][..], &self.0].concat())
        }
    }

    /// The reference refuses a version answer outside 7 to 30 bytes, before
    /// it reads the text (`ts-stack@9bb8cd06`
    /// `packages/sdk/src/wallet/substrates/WalletWireTransceiver.ts:2077-2078`):
    /// `if (version.length < 7 || version.length > 30) {`
    /// `throw new Error('Wallet returned an invalid version')`.
    #[tokio::test]
    async fn a_version_answer_outside_7_to_30_bytes_is_refused_as_the_reference_refuses_it() {
        for length in [0, 3, 6, 31, 64] {
            let wire = WalletWireTransceiver::new(VersionWire(vec![b'v'; length]));
            let answer = wire.get_version(None).await;
            assert_eq!(
                answer,
                Err(Error::WalletError(
                    "Wallet returned an invalid version".into()
                )),
                "{length} bytes"
            );
        }
        for length in [7, 30] {
            let wire = WalletWireTransceiver::new(VersionWire(vec![b'v'; length]));
            assert_eq!(wire.get_version(None).await, Ok("v".repeat(length)));
        }
        // the bound is of bytes, before UTF-8: 31 bytes of invalid UTF-8
        let wire = WalletWireTransceiver::new(VersionWire(vec![0xff; 31]));
        assert_eq!(
            wire.get_version(None).await,
            Err(Error::WalletError(
                "Wallet returned an invalid version".into()
            ))
        );
    }
}
