//! The processor's call handlers: the call read from the frame, then each of the 28 calls run.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::{Answer, WalletWireProcessor};
use crate::primitives::to_base64;
use crate::wallet::interface::WalletInterface;
use crate::wallet::types::Network;
use crate::wallet::wire::encoding::{WireReader, WireWriter};
use crate::wallet::wire::requests::{
    assert_request_consumed, read_create_hmac_args, read_create_signature_args, read_decrypt_args,
    read_encrypt_args, read_get_public_key_args, read_reveal_counterparty_key_linkage_args,
    read_reveal_specific_key_linkage_args, read_verify_hmac_args, read_verify_signature_args,
};
use crate::wallet::wire::results::{
    on_chain_is_not_aborted, write_abort_action_result, write_create_hmac_result,
    write_create_signature_result, write_decrypt_result, write_encrypt_result,
    write_reveal_counterparty_key_linkage_result, write_reveal_specific_key_linkage_result,
    write_verify_hmac_result, write_verify_signature_result, write_wait_for_authentication_result,
};
use crate::wallet::wire::validation;
use crate::wallet::wire::WalletCall;
use crate::wallet::AbortActionArgs;
use crate::Error;

impl<W: WalletInterface> WalletWireProcessor<W> {
    /// Internal message processing that can return errors.
    pub(super) async fn process_message_inner(&self, message: &[u8]) -> Answer {
        let mut reader = WireReader::new(message);

        // Read call code
        let call_code = reader.read_u8()?;
        let call = WalletCall::try_from(call_code)?;

        let originator = super::originator::read(&mut reader)?;
        let originator = originator.as_deref();

        assert_parameterless_call_consumed(call, &reader)?;

        // Dispatch based on call type
        match call {
            WalletCall::GetPublicKey
            | WalletCall::Encrypt
            | WalletCall::Decrypt
            | WalletCall::CreateHmac
            | WalletCall::VerifyHmac
            | WalletCall::CreateSignature
            | WalletCall::VerifySignature
            | WalletCall::RevealCounterpartyKeyLinkage
            | WalletCall::RevealSpecificKeyLinkage
            | WalletCall::IsAuthenticated
            | WalletCall::GetHeight
            | WalletCall::GetNetwork
            | WalletCall::GetVersion
            | WalletCall::WaitForAuthentication
            | WalletCall::GetHeaderForHeight => {
                self.dispatch_key_and_status_call(call, reader, originator)
                    .await
            }
            WalletCall::CreateAction
            | WalletCall::SignAction
            | WalletCall::AbortAction
            | WalletCall::ListActions
            | WalletCall::InternalizeAction
            | WalletCall::ListOutputs
            | WalletCall::RelinquishOutput => {
                self.dispatch_action_and_output_call(call, reader, originator)
                    .await
            }
            WalletCall::AcquireCertificate
            | WalletCall::ListCertificates
            | WalletCall::ProveCertificate
            | WalletCall::RelinquishCertificate
            | WalletCall::DiscoverByIdentityKey
            | WalletCall::DiscoverByAttributes => {
                self.dispatch_certificate_and_discovery_call(call, reader, originator)
                    .await
            }
        }
    }

    /// The key, cryptography, chain and status calls, routed here by `process_message_inner`.
    async fn dispatch_key_and_status_call(
        &self,
        call: WalletCall,
        mut reader: WireReader<'_>,
        originator: Option<&str>,
    ) -> Answer {
        match call {
            // Key Operations
            WalletCall::GetPublicKey => self.handle_get_public_key(&mut reader, originator).await,
            WalletCall::Encrypt => self.handle_encrypt(&mut reader, originator).await,
            WalletCall::Decrypt => self.handle_decrypt(&mut reader, originator).await,
            WalletCall::CreateHmac => self.handle_create_hmac(&mut reader, originator).await,
            WalletCall::VerifyHmac => self.handle_verify_hmac(&mut reader, originator).await,
            WalletCall::CreateSignature => {
                self.handle_create_signature(&mut reader, originator).await
            }
            WalletCall::VerifySignature => {
                self.handle_verify_signature(&mut reader, originator).await
            }
            WalletCall::RevealCounterpartyKeyLinkage => {
                self.handle_reveal_counterparty_key_linkage(&mut reader, originator)
                    .await
            }
            WalletCall::RevealSpecificKeyLinkage => {
                self.handle_reveal_specific_key_linkage(&mut reader, originator)
                    .await
            }

            // Chain/Status Operations
            WalletCall::IsAuthenticated => self.handle_is_authenticated(originator).await,
            WalletCall::GetHeight => self.handle_get_height(originator).await,
            WalletCall::GetNetwork => self.handle_get_network(originator).await,
            WalletCall::GetVersion => self.handle_get_version(originator).await,
            WalletCall::WaitForAuthentication => {
                self.handle_wait_for_authentication(originator).await
            }
            WalletCall::GetHeaderForHeight => {
                self.handle_get_header_for_height(&mut reader, originator)
                    .await
            }
            _ => undispatched(call),
        }
    }

    /// The action and output calls, routed here by `process_message_inner`.
    async fn dispatch_action_and_output_call(
        &self,
        call: WalletCall,
        mut reader: WireReader<'_>,
        originator: Option<&str>,
    ) -> Answer {
        match call {
            // Action Operations - delegated to wallet
            WalletCall::CreateAction => self.handle_create_action(&mut reader, originator).await,
            WalletCall::SignAction => self.handle_sign_action(&mut reader, originator).await,
            WalletCall::AbortAction => self.handle_abort_action(&mut reader, originator).await,
            WalletCall::ListActions => self.handle_list_actions(&mut reader, originator).await,
            WalletCall::InternalizeAction => {
                self.handle_internalize_action(&mut reader, originator)
                    .await
            }

            // Output Operations - delegated to wallet
            WalletCall::ListOutputs => self.handle_list_outputs(&mut reader, originator).await,
            WalletCall::RelinquishOutput => {
                self.handle_relinquish_output(&mut reader, originator).await
            }
            _ => undispatched(call),
        }
    }

    /// The certificate and discovery calls, routed here by `process_message_inner`.
    async fn dispatch_certificate_and_discovery_call(
        &self,
        call: WalletCall,
        mut reader: WireReader<'_>,
        originator: Option<&str>,
    ) -> Answer {
        match call {
            // Certificate Operations - delegated to wallet
            WalletCall::AcquireCertificate => {
                self.handle_acquire_certificate(&mut reader, originator)
                    .await
            }
            WalletCall::ListCertificates => {
                self.handle_list_certificates(&mut reader, originator).await
            }
            WalletCall::ProveCertificate => {
                self.handle_prove_certificate(&mut reader, originator).await
            }
            WalletCall::RelinquishCertificate => {
                self.handle_relinquish_certificate(&mut reader, originator)
                    .await
            }

            // Discovery Operations - delegated to wallet
            WalletCall::DiscoverByIdentityKey => {
                self.handle_discover_by_identity_key(&mut reader, originator)
                    .await
            }
            WalletCall::DiscoverByAttributes => {
                self.handle_discover_by_attributes(&mut reader, originator)
                    .await
            }
            _ => undispatched(call),
        }
    }

    // =========================================================================
    // Key Operation Handlers
    // =========================================================================

    async fn handle_get_public_key(
        &self,
        reader: &mut WireReader<'_>,
        originator: Option<&str>,
    ) -> Answer {
        let args = read_get_public_key_args(reader)?;
        assert_request_consumed(reader, "getPublicKey")?;
        validation::get_public_key_args(&args)?;
        let result = self
            .invoke_wallet(
                WalletCall::GetPublicKey,
                self.wallet.get_public_key(args, originator),
            )
            .await?;

        // The key's 33 bytes, a result the reference refuses refused (#216)
        validation::public_key_result(&result.public_key)
    }

    async fn handle_encrypt(
        &self,
        reader: &mut WireReader<'_>,
        originator: Option<&str>,
    ) -> Answer {
        let args = read_encrypt_args(reader)?;
        assert_request_consumed(reader, "encrypt")?;
        validation::encrypt_args(&args)?;
        let result = self
            .invoke_wallet(WalletCall::Encrypt, self.wallet.encrypt(args, originator))
            .await?;

        validation::bytes_result(&result.ciphertext, "encrypt", "ciphertext")?;
        Ok(write_encrypt_result(&result))
    }

    async fn handle_decrypt(
        &self,
        reader: &mut WireReader<'_>,
        originator: Option<&str>,
    ) -> Answer {
        let args = read_decrypt_args(reader)?;
        assert_request_consumed(reader, "decrypt")?;
        validation::decrypt_args(&args)?;
        let result = self
            .invoke_wallet(WalletCall::Decrypt, self.wallet.decrypt(args, originator))
            .await?;

        validation::bytes_result(&result.plaintext, "decrypt", "plaintext")?;
        Ok(write_decrypt_result(&result))
    }

    async fn handle_create_hmac(
        &self,
        reader: &mut WireReader<'_>,
        originator: Option<&str>,
    ) -> Answer {
        let args = read_create_hmac_args(reader)?;
        assert_request_consumed(reader, "createHmac")?;
        validation::create_hmac_args(&args)?;
        let result = self
            .invoke_wallet(
                WalletCall::CreateHmac,
                self.wallet.create_hmac(args, originator),
            )
            .await?;

        Ok(write_create_hmac_result(&result))
    }

    async fn handle_verify_hmac(
        &self,
        reader: &mut WireReader<'_>,
        originator: Option<&str>,
    ) -> Answer {
        let args = read_verify_hmac_args(reader)?;
        assert_request_consumed(reader, "verifyHmac")?;
        validation::verify_hmac_args(&args)?;
        let result = self
            .invoke_wallet(
                WalletCall::VerifyHmac,
                self.wallet.verify_hmac(args, originator),
            )
            .await?;

        Ok(write_verify_hmac_result(&result)?)
    }

    async fn handle_create_signature(
        &self,
        reader: &mut WireReader<'_>,
        originator: Option<&str>,
    ) -> Answer {
        let args = read_create_signature_args(reader)?;
        assert_request_consumed(reader, "createSignature")?;
        validation::create_signature_args(&args)?;
        let result = self
            .invoke_wallet(
                WalletCall::CreateSignature,
                self.wallet.create_signature(args, originator),
            )
            .await?;
        validation::signature_result(&result.signature)?;

        Ok(write_create_signature_result(&result))
    }

    async fn handle_verify_signature(
        &self,
        reader: &mut WireReader<'_>,
        originator: Option<&str>,
    ) -> Answer {
        let args = read_verify_signature_args(reader)?;
        assert_request_consumed(reader, "verifySignature")?;
        validation::verify_signature_args(&args)?;
        let result = self
            .invoke_wallet(
                WalletCall::VerifySignature,
                self.wallet.verify_signature(args, originator),
            )
            .await?;

        Ok(write_verify_signature_result(&result)?)
    }

    async fn handle_reveal_counterparty_key_linkage(
        &self,
        reader: &mut WireReader<'_>,
        originator: Option<&str>,
    ) -> Answer {
        let request = read_reveal_counterparty_key_linkage_args(reader)?;
        assert_request_consumed(reader, "revealCounterpartyKeyLinkage")?;
        let args = validation::reveal_counterparty_args(request)?;
        let request = args.clone();
        let result = self
            .invoke_wallet(
                WalletCall::RevealCounterpartyKeyLinkage,
                self.wallet
                    .reveal_counterparty_key_linkage(args, originator),
            )
            .await?;
        validation::reveal_counterparty_result(&request, &result)?;

        Ok(write_reveal_counterparty_key_linkage_result(&result))
    }

    async fn handle_reveal_specific_key_linkage(
        &self,
        reader: &mut WireReader<'_>,
        originator: Option<&str>,
    ) -> Answer {
        let request = read_reveal_specific_key_linkage_args(reader)?;
        assert_request_consumed(reader, "revealSpecificKeyLinkage")?;
        let args = validation::reveal_specific_args(request)?;
        let request = args.clone();
        let result = self
            .invoke_wallet(
                WalletCall::RevealSpecificKeyLinkage,
                self.wallet.reveal_specific_key_linkage(args, originator),
            )
            .await?;
        validation::reveal_specific_result(&request, &result)?;

        Ok(write_reveal_specific_key_linkage_result(&result))
    }

    // =========================================================================
    // Chain/Status Operation Handlers
    // =========================================================================

    async fn handle_is_authenticated(&self, originator: Option<&str>) -> Answer {
        let result = self
            .invoke_wallet(
                WalletCall::IsAuthenticated,
                self.wallet.is_authenticated(originator),
            )
            .await?;
        let mut writer = WireWriter::new();
        writer.write_optional_bool(Some(result.authenticated));
        Ok(writer.into_bytes())
    }

    async fn handle_wait_for_authentication(&self, originator: Option<&str>) -> Answer {
        let result = self
            .invoke_wallet(
                WalletCall::WaitForAuthentication,
                self.wallet.wait_for_authentication(originator),
            )
            .await?;
        Ok(write_wait_for_authentication_result(&result)?)
    }

    async fn handle_get_height(&self, originator: Option<&str>) -> Answer {
        let result = self
            .invoke_wallet(WalletCall::GetHeight, self.wallet.get_height(originator))
            .await?;
        let mut writer = WireWriter::new();
        writer.write_var_int(validation::height_result(result.height)?.into());
        Ok(writer.into_bytes())
    }

    async fn handle_get_header_for_height(
        &self,
        reader: &mut WireReader<'_>,
        originator: Option<&str>,
    ) -> Answer {
        let height = validation::read_header_height(reader)?;
        assert_request_consumed(reader, "getHeaderForHeight")?;

        let args = crate::wallet::GetHeaderArgs { height };
        let result = self
            .invoke_wallet(
                WalletCall::GetHeaderForHeight,
                self.wallet.get_header_for_height(args, originator),
            )
            .await?;

        // The 80 bytes raw, no length prefix (`WalletWireProcessor.ts:1687-1690`
        // at `ts-stack@edf6e03`; BRC-100 `0100.md:2478` at `5119a9b`), another
        // length refused (`WalletResultValidation.ts:2297`, bsv-rs#183)
        Ok(super::header_result(&result.header)?)
    }

    async fn handle_get_network(&self, originator: Option<&str>) -> Answer {
        // The wallet's answer forwarded (`WalletWireProcessor.ts:1701-1705` at
        // `ts-stack@edf6e03`, bsv-rs#222), one byte: 0 mainnet, 1 testnet
        // (`:1710`); the result's rule is the `Network` type's
        let result = self
            .invoke_wallet(WalletCall::GetNetwork, self.wallet.get_network(originator))
            .await?;
        Ok(vec![u8::from(result.network == Network::Testnet)])
    }

    async fn handle_get_version(&self, originator: Option<&str>) -> Answer {
        // The wallet's answer forwarded (`:1721-1725`), 7 to 30 UTF-8 bytes
        // (`WalletResultValidation.ts:2304-2306`), written with no length
        // prefix (`:1730`)
        let result = self
            .invoke_wallet(WalletCall::GetVersion, self.wallet.get_version(originator))
            .await?;
        validation::version_result(&result.version)?;
        Ok(result.version.into_bytes())
    }

    // =========================================================================
    // Action Operation Handlers
    // NOTE: These require a full wallet implementation. When args parsing
    // is implemented in encoding.rs, these can be updated to call the wallet.
    // For now, they return early errors since ProtoWallet doesn't support them.
    // =========================================================================

    async fn handle_create_action(
        &self,
        _reader: &mut WireReader<'_>,
        _originator: Option<&str>,
    ) -> Answer {
        Err(
            Error::WalletError("createAction requires a full wallet implementation".to_string())
                .into(),
        )
    }

    async fn handle_sign_action(
        &self,
        _reader: &mut WireReader<'_>,
        _originator: Option<&str>,
    ) -> Answer {
        Err(
            Error::WalletError("signAction requires a full wallet implementation".to_string())
                .into(),
        )
    }

    async fn handle_abort_action(
        &self,
        reader: &mut WireReader<'_>,
        originator: Option<&str>,
    ) -> Answer {
        // The rest of the request as base64 (`WalletWireProcessor.ts:785-790`; #206)
        let reference = to_base64(reader.read_remaining());
        validation::abort_action_args(&reference)?;
        let args = AbortActionArgs { reference };
        let call = on_chain_is_not_aborted(self.wallet.abort_action(args, originator));
        let result = self.invoke_wallet(WalletCall::AbortAction, call).await?;
        write_abort_action_result(&result)
    }

    async fn handle_list_actions(
        &self,
        _reader: &mut WireReader<'_>,
        _originator: Option<&str>,
    ) -> Answer {
        Err(
            Error::WalletError("listActions requires a full wallet implementation".to_string())
                .into(),
        )
    }

    async fn handle_internalize_action(
        &self,
        _reader: &mut WireReader<'_>,
        _originator: Option<&str>,
    ) -> Answer {
        Err(Error::WalletError(
            "internalizeAction requires a full wallet implementation".to_string(),
        )
        .into())
    }

    // =========================================================================
    // Output Operation Handlers
    // =========================================================================

    async fn handle_list_outputs(
        &self,
        _reader: &mut WireReader<'_>,
        _originator: Option<&str>,
    ) -> Answer {
        Err(
            Error::WalletError("listOutputs requires a full wallet implementation".to_string())
                .into(),
        )
    }

    async fn handle_relinquish_output(
        &self,
        _reader: &mut WireReader<'_>,
        _originator: Option<&str>,
    ) -> Answer {
        Err(Error::WalletError(
            "relinquishOutput requires a full wallet implementation".to_string(),
        )
        .into())
    }

    // =========================================================================
    // Certificate Operation Handlers
    // =========================================================================

    async fn handle_acquire_certificate(
        &self,
        _reader: &mut WireReader<'_>,
        _originator: Option<&str>,
    ) -> Answer {
        Err(Error::WalletError(
            "acquireCertificate requires a full wallet implementation".to_string(),
        )
        .into())
    }

    async fn handle_list_certificates(
        &self,
        _reader: &mut WireReader<'_>,
        _originator: Option<&str>,
    ) -> Answer {
        Err(Error::WalletError(
            "listCertificates requires a full wallet implementation".to_string(),
        )
        .into())
    }

    async fn handle_prove_certificate(
        &self,
        _reader: &mut WireReader<'_>,
        _originator: Option<&str>,
    ) -> Answer {
        Err(Error::WalletError(
            "proveCertificate requires a full wallet implementation".to_string(),
        )
        .into())
    }

    async fn handle_relinquish_certificate(
        &self,
        _reader: &mut WireReader<'_>,
        _originator: Option<&str>,
    ) -> Answer {
        Err(Error::WalletError(
            "relinquishCertificate requires a full wallet implementation".to_string(),
        )
        .into())
    }

    // =========================================================================
    // Discovery Operation Handlers
    // =========================================================================

    async fn handle_discover_by_identity_key(
        &self,
        _reader: &mut WireReader<'_>,
        _originator: Option<&str>,
    ) -> Answer {
        Err(Error::WalletError(
            "discoverByIdentityKey requires a full wallet implementation".to_string(),
        )
        .into())
    }

    async fn handle_discover_by_attributes(
        &self,
        _reader: &mut WireReader<'_>,
        _originator: Option<&str>,
    ) -> Answer {
        Err(Error::WalletError(
            "discoverByAttributes requires a full wallet implementation".to_string(),
        )
        .into())
    }
}

/// The calls with no parameters, refused when a byte follows the originator.
fn assert_parameterless_call_consumed(
    call: WalletCall,
    reader: &WireReader<'_>,
) -> Result<(), validation::Refusal> {
    // The calls with no parameters read none (`#assertRequestConsumed`,
    // `WalletWireProcessor.ts:1610-1719` at `ts-stack@edf6e03`); every other call this
    // processor reads asserts after its last field (#193)
    if matches!(
        call,
        WalletCall::IsAuthenticated
            | WalletCall::WaitForAuthentication
            | WalletCall::GetHeight
            | WalletCall::GetNetwork
            | WalletCall::GetVersion
    ) {
        assert_request_consumed(reader, call.method_name())?;
    }
    Ok(())
}

/// A call that reaches a family that does not hold it: refused as a call the
/// processor cannot dispatch, in the words of an unknown call code
/// (`WalletCall::try_from`), framed code 1. The outer `match` of
/// `process_message_inner` routes each call to the family that holds it, so
/// this answer is never given; it stands in place of a panic.
fn undispatched(call: WalletCall) -> Answer {
    Err(Error::WalletError(format!("Invalid call code: {}", call.as_u8())).into())
}
