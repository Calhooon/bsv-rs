//! Server-side `WalletWire` message processor.
//!
//! The [`WalletWireProcessor`] deserializes incoming binary messages, dispatches
//! them to the appropriate wallet methods, and serializes the responses.
//!
//! # Generic Over `WalletInterface`
//!
//! The processor is generic over any type implementing [`WalletInterface`],
//! allowing it to work with different wallet implementations:
//! - `ProtoWallet`: Crypto-only operations
//! - Custom full wallet: All 28 methods
//!
//! # Example
//!
//! ```rust,ignore
//! use bsv_rs::wallet::wire::WalletWireProcessor;
//! use bsv_rs::wallet::ProtoWallet;
//!
//! let wallet = ProtoWallet::new(None);
//! let processor = WalletWireProcessor::new(wallet);
//!
//! // Process incoming message
//! let response = processor.process_message(&request_bytes).await?;
//! ```
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

#[cfg(feature = "tracing")]
use super::diagnostics;
use super::encoding::WireWriter;
use super::validation::{explicit_wallet_code, Refusal};
use super::WalletCall;
use super::{header_result, originator};
use crate::wallet::interface::WalletInterface;
use crate::wallet::substrates::result_values::wire_request_length;
use crate::Error;
use std::fmt;
use std::marker::PhantomData;

mod handlers;

/// `MAX_WIRE_ERROR_MESSAGE_BYTES` (`WalletWireProcessor.ts:25`).
const MAX_WIRE_ERROR_MESSAGE_BYTES: usize = 4096;

/// The words of the reference's replacement (`WalletWireProcessor.ts:2417`
/// at `ts-stack@edf6e03`): every wallet error that is not an explicit one is
/// framed as `new WalletError('Wallet operation failed', unknownError)`.
const WALLET_OPERATION_FAILED: &str = "Wallet operation failed";

/// A call's answer: its result's bytes, or the processor's refusal.
type Answer = Result<Vec<u8>, Refusal>;

/// Server-side processor for `WalletWire` messages.
///
/// This processor handles incoming binary messages from clients, deserializes the
/// parameters, invokes the appropriate wallet method, and serializes the response.
///
/// The processor is generic over `W: WalletInterface`, allowing it to work with
/// any wallet implementation. When using `ProtoWallet`, only crypto operations
/// are supported. A full wallet implementation would support all 28 methods.
///
/// # Example
///
/// ```rust,ignore
/// use bsv_rs::wallet::wire::WalletWireProcessor;
/// use bsv_rs::wallet::ProtoWallet;
///
/// let wallet = ProtoWallet::new(None);
/// let processor = WalletWireProcessor::new(wallet);
///
/// // Process incoming message
/// let response = processor.process_message(&request_bytes).await?;
/// ```
pub struct WalletWireProcessor<W: WalletInterface> {
    wallet: W,
    _marker: PhantomData<W>,
}

// The wallet is not bound by `Debug`: the name alone.
impl<W: WalletInterface> fmt::Debug for WalletWireProcessor<W> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WalletWireProcessor")
            .finish_non_exhaustive()
    }
}

impl<W: WalletInterface> WalletWireProcessor<W> {
    /// Creates a new processor with the given wallet.
    pub fn new(wallet: W) -> Self {
        Self {
            wallet,
            _marker: PhantomData,
        }
    }

    /// Returns a reference to the underlying wallet.
    pub fn wallet(&self) -> &W {
        &self.wallet
    }

    /// Processes an incoming binary message and returns the response.
    ///
    /// The message format is:
    /// - Call code (1 byte)
    /// - Originator length (1 byte)
    /// - Originator string (N bytes)
    /// - Serialized parameters (variable)
    ///
    /// The response format is:
    /// - Error byte (0 = success, non-zero = error code)
    /// - Result data or error message
    ///
    /// Above 256 MiB, returns `Err(Error::WalletError(..))` before decoding.
    /// The reference throws outside its catch (`WalletWireProcessor.ts:248-274`, `ts-stack@edf6e03`, #505).
    ///
    /// # Errors
    ///
    /// [`Error::WalletError`],
    /// `Wallet Wire request exceeds the maximum permitted size`, for a message
    /// over 256 MiB, as said above. Every other refusal, of the request or of
    /// the wallet, is an error frame in the `Ok` answer.
    pub async fn process_message(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        wire_request_length(message.len())?;
        let result = self.process_message_inner(message).await;
        Self::encode_response(result)
    }

    /// The reference's `#invokeWallet` (`WalletWireProcessor.ts:2402-2418` at
    /// `ts-stack@edf6e03`, bsv-rs#202): a wallet's explicit error keeps its
    /// words and code; every other error the wallet returns is replaced by
    /// `Wallet operation failed`, so a wallet's words (which can carry paths
    /// or internal state) never reach the wire. The processor's own errors
    /// (its reading of the request, a false verdict, a stub) are raised
    /// outside this call and framed in their own words, as the reference's
    /// throws outside the wrapper are. With the `tracing` feature the words
    /// the frame drops go to one `warn` event here, with the call's name
    /// (bsv-rs#212), with the class too for a refusal whose class has no SDK
    /// code, and a refusal kept with its code to one `warn` event with the
    /// call's name and its class (#137); the wire is the same with the
    /// feature on or off.
    async fn invoke_wallet<T>(
        &self,
        call: WalletCall,
        operation: impl std::future::Future<Output = Result<T, Error>>,
    ) -> Result<T, Error> {
        #[cfg(not(feature = "tracing"))]
        let _ = call;
        operation.await.map_err(|error| {
            if explicit_wallet_code(&error).is_some() {
                #[cfg(feature = "tracing")]
                if let Some(class) = match &error {
                    Error::WalletRefusal { class, .. } => Some(class),
                    Error::AbortAccepted(a) => Some(&a.class),
                    _ => None,
                } {
                    diagnostics::kept(call, *class);
                }
                error
            } else {
                #[cfg(feature = "tracing")]
                match &error {
                    Error::WalletRefusal { class, message } => {
                        diagnostics::replaced(call, Some(class), message);
                    }
                    Error::AbortAccepted(a) => {
                        diagnostics::replaced(call, Some(&a.class), &a.message);
                    }
                    _ => diagnostics::replaced(call, None, &error),
                }
                Error::WalletError(WALLET_OPERATION_FAILED.to_string())
            }
        })
    }

    /// Encodes a response (success or error) into wire format.
    #[allow(
        clippy::unnecessary_wraps,
        reason = "the return type is kept: this lint's rewrite changes the function's mutants (#1363)"
    )]
    fn encode_response(result: Answer) -> Result<Vec<u8>, Error> {
        let mut writer = WireWriter::new();

        match result {
            Ok(response_bytes) => {
                writer.write_u8(0); // Success
                writer.write_bytes(&response_bytes);
            }
            Err(e) => {
                // The reference's outer catch (`WalletWireProcessor.ts:2370-2396`
                // at `ts-stack@edf6e03`, bsv-rs#202): the refusal's code (6 for
                // an argument the reference's validator refuses, #216; a
                // wallet refusal's class, #137; else 1) and its words,
                // cut at 4096 bytes; the stack an empty string.
                writer.write_u8(e.code);
                let bytes = e.words.as_bytes();
                let bytes = bytes.get(..MAX_WIRE_ERROR_MESSAGE_BYTES).unwrap_or(bytes);
                writer.write_var_int(bytes.len() as u64);
                writer.write_bytes(bytes);
                writer.write_var_int(0);
            }
        }

        Ok(writer.into_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::primitives::PrivateKey;
    use crate::wallet::wire::encoding::WireReader;
    use crate::wallet::{ProtoWallet, SecurityLevel};

    /// The frame `encode_response` writes for an error: since #202's division
    /// a wallet's words never reach it, so the cut is pinned on the writer.
    fn error_frame(error: Error) -> Vec<u8> {
        WalletWireProcessor::<ProtoWallet>::encode_response(Err(error.into())).unwrap()
    }

    /// #202: a message past 4096 bytes is cut at 4096 (`:2388-2391`), its
    /// length `fd 00 10`.
    #[test]
    fn a_message_past_4096_bytes_is_cut_at_4096() {
        let long = "a".repeat(5000);
        let frame = error_frame(Error::WalletError(long.clone()));
        let mut expected = vec![1, 0xfd, 0x00, 0x10];
        expected.extend(&long.as_bytes()[..4096]);
        expected.push(0);
        assert_eq!(frame, expected);
    }

    /// #202: the cut is at the byte, as the reference's `subarray` cuts it,
    /// even inside a character: `é` at bytes 4095-4096 leaves `c3` last.
    #[test]
    fn the_cut_is_at_the_byte_inside_a_character() {
        let long = format!("{}é", "a".repeat(4095));
        let frame = error_frame(Error::WalletError(long.clone()));
        assert_eq!(frame.len(), 4 + 4096 + 1);
        assert_eq!(&frame[4..frame.len() - 1], &long.as_bytes()[..4096]);
        assert_eq!(frame[frame.len() - 2..], [0xc3, 0]);
    }

    /// #202: the stack field is an empty string, a varint 0 and nothing after
    /// it (`:2395-2396`): an empty message is framed `01 00 00`.
    #[test]
    fn the_stack_field_is_a_varint_zero() {
        assert_eq!(error_frame(Error::WalletError(String::new())), [1, 0, 0]);
    }

    /// #202: the processor's own error that is not a `WalletError` is its
    /// `Display`, with no wallet replacement (`:2387`).
    #[test]
    fn a_processor_error_is_framed_as_its_display() {
        let frame = error_frame(Error::InvalidHex("zz".into()));
        let words = b"invalid hex string: zz";
        let mut expected = vec![1, words.len() as u8];
        expected.extend(words);
        expected.push(0);
        assert_eq!(frame, expected);
    }

    fn create_test_processor() -> WalletWireProcessor<ProtoWallet> {
        let wallet = ProtoWallet::new(Some(PrivateKey::random()));
        WalletWireProcessor::new(wallet)
    }

    fn create_get_public_key_request(originator: &str) -> Vec<u8> {
        let mut writer = WireWriter::new();

        // Call code
        writer.write_u8(WalletCall::GetPublicKey.as_u8());

        // Originator
        let orig_bytes = originator.as_bytes();
        writer.write_u8(orig_bytes.len() as u8);
        writer.write_bytes(orig_bytes);

        // identity_key (false - derive from protocol/key_id)
        writer.write_i8(0);

        // Protocol ID
        writer.write_u8(SecurityLevel::App.as_u8());
        writer.write_string("my test app");

        // Key ID
        writer.write_optional_string(Some("test-key-1"));

        // Counterparty (self)
        writer.write_u8(11);

        // The privileged flag and reason, absent (#193)
        writer.write_i8(-1);
        writer.write_i8(-1);

        // for_self
        writer.write_i8(1);

        // seekPermission, absent (#193)
        writer.write_i8(-1);

        writer.into_bytes()
    }

    #[tokio::test]
    async fn test_process_get_public_key() {
        let processor = create_test_processor();
        let request = create_get_public_key_request("test.example.com");

        let response = processor.process_message(&request).await.unwrap();

        // Check response
        let mut reader = WireReader::new(&response);
        let error_byte = reader.read_u8().unwrap();
        assert_eq!(error_byte, 0, "expected success");

        // Read public key (33 bytes compressed)
        let pubkey_bytes = reader.read_bytes(33).unwrap();
        assert_eq!(pubkey_bytes.len(), 33);
        assert!(pubkey_bytes[0] == 0x02 || pubkey_bytes[0] == 0x03);
    }

    #[tokio::test]
    async fn test_process_get_network() {
        // The wallet's answer, ProtoWallet's mainnet (#222)
        let processor = create_test_processor();

        let mut writer = WireWriter::new();
        writer.write_u8(WalletCall::GetNetwork.as_u8());
        writer.write_u8(0); // Empty originator
        let request = writer.into_bytes();

        let response = processor.process_message(&request).await.unwrap();

        let mut reader = WireReader::new(&response);
        let error_byte = reader.read_u8().unwrap();
        assert_eq!(error_byte, 0);

        // Go wire format: single byte (0x00=mainnet, 0x01=testnet)
        let network_byte = reader.read_u8().unwrap();
        assert_eq!(network_byte, 0x00); // mainnet
    }

    #[tokio::test]
    async fn test_process_get_version() {
        // The wallet's answer, ProtoWallet's bsv-rs-<version> (#222)
        let processor = create_test_processor();

        let mut writer = WireWriter::new();
        writer.write_u8(WalletCall::GetVersion.as_u8());
        writer.write_u8(0);
        let request = writer.into_bytes();

        let response = processor.process_message(&request).await.unwrap();

        let mut reader = WireReader::new(&response);
        let error_byte = reader.read_u8().unwrap();
        assert_eq!(error_byte, 0);

        // Go wire format: raw UTF-8 bytes (no length prefix)
        let version = std::str::from_utf8(reader.read_remaining()).unwrap();
        assert_eq!(version, concat!("bsv-rs-", env!("CARGO_PKG_VERSION")));
    }

    #[tokio::test]
    async fn test_process_invalid_call_code() {
        let processor = create_test_processor();

        let mut writer = WireWriter::new();
        writer.write_u8(99); // Invalid call code
        writer.write_u8(0);
        let request = writer.into_bytes();

        let response = processor.process_message(&request).await.unwrap();

        let mut reader = WireReader::new(&response);
        let error_byte = reader.read_u8().unwrap();
        assert_ne!(error_byte, 0, "expected error");
    }

    #[tokio::test]
    async fn test_process_is_authenticated() {
        let processor = create_test_processor();

        let mut writer = WireWriter::new();
        writer.write_u8(WalletCall::IsAuthenticated.as_u8());
        writer.write_u8(0);
        let request = writer.into_bytes();

        let response = processor.process_message(&request).await.unwrap();

        let mut reader = WireReader::new(&response);
        let error_byte = reader.read_u8().unwrap();
        assert_eq!(error_byte, 0);

        let authenticated = reader.read_optional_bool().unwrap();
        assert_eq!(authenticated, Some(true));
    }

    #[tokio::test]
    async fn test_process_create_action_not_supported() {
        let processor = create_test_processor();

        let mut writer = WireWriter::new();
        writer.write_u8(WalletCall::CreateAction.as_u8());
        writer.write_u8(0);
        // Write minimal args (will fail at wallet level)
        writer.write_string("test description"); // description
        writer.write_var_int(u64::MAX); // no inputBEEF
        writer.write_var_int(u64::MAX); // no inputs
        writer.write_var_int(u64::MAX); // no outputs
        writer.write_var_int(u64::MAX); // no lockTime
        writer.write_var_int(u64::MAX); // no version
        writer.write_var_int(u64::MAX); // no labels
        writer.write_i8(-1); // no options
        let request = writer.into_bytes();

        let response = processor.process_message(&request).await.unwrap();

        let mut reader = WireReader::new(&response);
        let error_byte = reader.read_u8().unwrap();
        // Should return error because ProtoWallet doesn't support createAction
        assert_ne!(error_byte, 0, "expected error from ProtoWallet");
    }
}
