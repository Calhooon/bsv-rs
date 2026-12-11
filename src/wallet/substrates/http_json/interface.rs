//! `WalletInterface` for `HttpWalletJson`: each method hands its call to the inherent one.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::HttpWalletJson;
use crate::wallet::interface::{RevealCounterpartyKeyLinkageArgs, RevealSpecificKeyLinkageArgs};
use crate::wallet::types::RevealCounterpartyKeyLinkageResult;
use crate::wallet::types::RevealSpecificKeyLinkageResult;
use crate::wallet::{
    AbortActionArgs, AbortActionResult, AcquireCertificateArgs, AuthenticatedResult,
    CreateActionArgs, CreateActionResult, CreateHmacArgs, CreateHmacResult, CreateSignatureArgs,
    CreateSignatureResult, DecryptArgs, DecryptResult, DiscoverByAttributesArgs,
    DiscoverByIdentityKeyArgs, DiscoverCertificatesResult, EncryptArgs, EncryptResult,
    GetHeaderArgs, GetHeaderResult, GetHeightResult, GetNetworkResult, GetPublicKeyArgs,
    GetPublicKeyResult, GetVersionResult, InternalizeActionArgs, InternalizeActionResult,
    ListActionsArgs, ListActionsResult, ListCertificatesArgs, ListCertificatesResult,
    ListOutputsArgs, ListOutputsResult, ProveCertificateArgs, ProveCertificateResult,
    RelinquishCertificateArgs, RelinquishCertificateResult, RelinquishOutputArgs,
    RelinquishOutputResult, SignActionArgs, SignActionResult, VerifyHmacArgs, VerifyHmacResult,
    VerifySignatureArgs, VerifySignatureResult, WalletCertificate, WalletInterface,
};
use crate::Error;
use async_trait::async_trait;

// =============================================================================
// WalletInterface Implementation
// =============================================================================

#[async_trait]
impl WalletInterface for HttpWalletJson {
    async fn get_public_key(
        &self,
        args: GetPublicKeyArgs,
        originator: Option<&str>,
    ) -> crate::Result<GetPublicKeyResult> {
        self.get_public_key(args, originator).await
    }

    async fn encrypt(
        &self,
        args: EncryptArgs,
        originator: Option<&str>,
    ) -> crate::Result<EncryptResult> {
        self.encrypt(args, originator).await
    }

    async fn decrypt(
        &self,
        args: DecryptArgs,
        originator: Option<&str>,
    ) -> crate::Result<DecryptResult> {
        self.decrypt(args, originator).await
    }

    async fn create_hmac(
        &self,
        args: CreateHmacArgs,
        originator: Option<&str>,
    ) -> crate::Result<CreateHmacResult> {
        self.create_hmac(args, originator).await
    }

    async fn verify_hmac(
        &self,
        args: VerifyHmacArgs,
        originator: Option<&str>,
    ) -> crate::Result<VerifyHmacResult> {
        self.verify_hmac(args, originator).await
    }

    async fn create_signature(
        &self,
        args: CreateSignatureArgs,
        originator: Option<&str>,
    ) -> crate::Result<CreateSignatureResult> {
        self.create_signature(args, originator).await
    }

    async fn verify_signature(
        &self,
        args: VerifySignatureArgs,
        originator: Option<&str>,
    ) -> crate::Result<VerifySignatureResult> {
        self.verify_signature(args, originator).await
    }

    async fn reveal_counterparty_key_linkage(
        &self,
        args: RevealCounterpartyKeyLinkageArgs,
        originator: Option<&str>,
    ) -> crate::Result<RevealCounterpartyKeyLinkageResult> {
        self.reveal_counterparty_key_linkage(args, originator).await
    }

    async fn reveal_specific_key_linkage(
        &self,
        args: RevealSpecificKeyLinkageArgs,
        originator: Option<&str>,
    ) -> crate::Result<RevealSpecificKeyLinkageResult> {
        self.reveal_specific_key_linkage(args, originator).await
    }

    async fn create_action(
        &self,
        args: CreateActionArgs,
        originator: Option<&str>,
    ) -> crate::Result<CreateActionResult> {
        self.create_action(args, originator).await
    }

    async fn sign_action(
        &self,
        args: SignActionArgs,
        originator: Option<&str>,
    ) -> crate::Result<SignActionResult> {
        self.sign_action(args, originator).await
    }

    async fn abort_action(
        &self,
        args: AbortActionArgs,
        originator: Option<&str>,
    ) -> crate::Result<AbortActionResult> {
        self.abort_action(args, originator).await
    }

    async fn list_actions(
        &self,
        args: ListActionsArgs,
        originator: Option<&str>,
    ) -> crate::Result<ListActionsResult> {
        self.list_actions(args, originator).await
    }

    async fn internalize_action(
        &self,
        args: InternalizeActionArgs,
        originator: Option<&str>,
    ) -> crate::Result<InternalizeActionResult> {
        self.internalize_action(args, originator).await
    }

    async fn list_outputs(
        &self,
        args: ListOutputsArgs,
        originator: Option<&str>,
    ) -> crate::Result<ListOutputsResult> {
        self.list_outputs(args, originator).await
    }

    async fn relinquish_output(
        &self,
        args: RelinquishOutputArgs,
        originator: Option<&str>,
    ) -> crate::Result<RelinquishOutputResult> {
        self.relinquish_output(args, originator).await
    }

    async fn acquire_certificate(
        &self,
        args: AcquireCertificateArgs,
        originator: Option<&str>,
    ) -> crate::Result<WalletCertificate> {
        self.acquire_certificate(args, originator).await
    }

    async fn list_certificates(
        &self,
        args: ListCertificatesArgs,
        originator: Option<&str>,
    ) -> crate::Result<ListCertificatesResult> {
        self.list_certificates(args, originator).await
    }

    async fn prove_certificate(
        &self,
        args: ProveCertificateArgs,
        originator: Option<&str>,
    ) -> crate::Result<ProveCertificateResult> {
        self.prove_certificate(args, originator).await
    }

    async fn relinquish_certificate(
        &self,
        args: RelinquishCertificateArgs,
        originator: Option<&str>,
    ) -> crate::Result<RelinquishCertificateResult> {
        self.relinquish_certificate(args, originator).await
    }

    async fn discover_by_identity_key(
        &self,
        args: DiscoverByIdentityKeyArgs,
        originator: Option<&str>,
    ) -> crate::Result<DiscoverCertificatesResult> {
        self.discover_by_identity_key(args, originator).await
    }

    async fn discover_by_attributes(
        &self,
        args: DiscoverByAttributesArgs,
        originator: Option<&str>,
    ) -> crate::Result<DiscoverCertificatesResult> {
        self.discover_by_attributes(args, originator).await
    }

    async fn is_authenticated(
        &self,
        originator: Option<&str>,
    ) -> crate::Result<AuthenticatedResult> {
        Ok(AuthenticatedResult {
            authenticated: self.is_authenticated(originator).await?,
        })
    }

    async fn wait_for_authentication(
        &self,
        originator: Option<&str>,
    ) -> crate::Result<AuthenticatedResult> {
        Ok(AuthenticatedResult {
            authenticated: self.wait_for_authentication(originator).await?,
        })
    }

    async fn get_height(&self, originator: Option<&str>) -> crate::Result<GetHeightResult> {
        let height = u32::try_from(self.get_height(originator).await?)
            .map_err(|_| Error::WalletError("wallet height exceeds u32".to_string()))?;
        Ok(GetHeightResult { height })
    }

    async fn get_header_for_height(
        &self,
        args: GetHeaderArgs,
        originator: Option<&str>,
    ) -> crate::Result<GetHeaderResult> {
        self.get_header(args, originator).await
    }

    async fn get_network(&self, originator: Option<&str>) -> crate::Result<GetNetworkResult> {
        Ok(GetNetworkResult {
            network: self.get_network(originator).await?,
        })
    }

    async fn get_version(&self, originator: Option<&str>) -> crate::Result<GetVersionResult> {
        Ok(GetVersionResult {
            version: self.get_version(originator).await?,
        })
    }
}
