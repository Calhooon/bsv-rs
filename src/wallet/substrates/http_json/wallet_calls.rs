//! The wallet calls of `HttpWalletJson`, each one JSON request through the parent's `request`.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::key_requests::{
    key_params, permission, JsonCreateHmacRequest, JsonCreateHmacResponse,
    JsonCreateSignatureRequest, JsonCreateSignatureResponse, JsonDecryptRequest,
    JsonDecryptResponse, JsonEncryptRequest, JsonEncryptResponse, JsonGetPublicKeyRequest,
    JsonGetPublicKeyResponse, JsonKeyParams, JsonPermission, JsonRevealCounterpartyRequest,
    JsonRevealSpecificRequest, JsonVerifyHmacRequest, JsonVerifyHmacResponse,
    JsonVerifySignatureRequest, JsonVerifySignatureResponse,
};
use super::review_actions::ReviewRequest;
use super::{counterparty_to_string, protocol_to_json, HttpWalletJson};
use crate::wallet::interface::{RevealCounterpartyKeyLinkageArgs, RevealSpecificKeyLinkageArgs};
use crate::wallet::key_args::{
    CreateHmacArgs, CreateHmacResult, CreateSignatureArgs, CreateSignatureResult, DecryptArgs,
    DecryptResult, EncryptArgs, EncryptResult, GetPublicKeyArgs, GetPublicKeyResult,
    VerifyHmacArgs, VerifyHmacResult, VerifySignatureArgs, VerifySignatureResult,
};
use crate::wallet::types::{
    Network, RevealCounterpartyKeyLinkageResult, RevealSpecificKeyLinkageResult,
};

use crate::wallet::{
    AbortActionArgs, AbortActionResult, CreateActionArgs, CreateActionResult,
    InternalizeActionArgs, InternalizeActionResult, ListActionsArgs, ListActionsResult,
    ListOutputsArgs, ListOutputsResult, RelinquishOutputArgs, RelinquishOutputResult,
    SignActionArgs, SignActionResult,
};

use crate::wallet::{
    AcquireCertificateArgs, DiscoverByAttributesArgs, DiscoverByIdentityKeyArgs,
    DiscoverCertificatesResult, GetHeaderArgs, GetHeaderResult, ListCertificatesArgs,
    ListCertificatesResult, ProveCertificateArgs, ProveCertificateResult,
    RelinquishCertificateArgs, RelinquishCertificateResult, WalletCertificate,
};

use crate::Error;
use serde::{Deserialize, Serialize};

impl HttpWalletJson {
    // =========================================================================
    // Wallet Interface Methods
    // =========================================================================

    /// Gets a public key from the wallet.
    ///
    /// # Errors
    ///
    /// The errors every call of [`HttpWalletJson`] shares, listed on the type.
    pub async fn get_public_key(
        &self,
        args: GetPublicKeyArgs,
        originator: Option<&str>,
    ) -> Result<GetPublicKeyResult, Error> {
        let request = JsonGetPublicKeyRequest {
            identity_key: args.identity_key,
            protocol_id: args.protocol_id.as_ref().map(protocol_to_json),
            key_id: args.key_id,
            counterparty: args.counterparty.as_ref().map(counterparty_to_string),
            for_self: args.for_self,
            permission: permission!(args),
        };

        let response: JsonGetPublicKeyResponse =
            self.request("getPublicKey", &request, originator).await?;

        Ok(GetPublicKeyResult {
            public_key: response.public_key,
        })
    }

    /// Encrypts data using the wallet's derived key.
    ///
    /// # Errors
    ///
    /// The errors every call of [`HttpWalletJson`] shares, listed on the type.
    pub async fn encrypt(
        &self,
        args: EncryptArgs,
        originator: Option<&str>,
    ) -> Result<EncryptResult, Error> {
        let request = JsonEncryptRequest {
            key: key_params!(args),
            plaintext: args.plaintext,
            permission: permission!(args),
        };

        let response: JsonEncryptResponse = self.request("encrypt", &request, originator).await?;

        Ok(EncryptResult {
            ciphertext: response.ciphertext,
        })
    }

    /// Decrypts data using the wallet's derived key.
    ///
    /// # Errors
    ///
    /// The errors every call of [`HttpWalletJson`] shares, listed on the type.
    pub async fn decrypt(
        &self,
        args: DecryptArgs,
        originator: Option<&str>,
    ) -> Result<DecryptResult, Error> {
        let request = JsonDecryptRequest {
            key: key_params!(args),
            ciphertext: args.ciphertext,
            permission: permission!(args),
        };

        let response: JsonDecryptResponse = self.request("decrypt", &request, originator).await?;

        Ok(DecryptResult {
            plaintext: response.plaintext,
        })
    }

    /// Creates an HMAC using the wallet's derived key.
    ///
    /// # Errors
    ///
    /// The errors every call of [`HttpWalletJson`] shares, listed on the type;
    /// and [`Error::WalletError`] for an answer whose `hmac` is not 32 bytes.
    pub async fn create_hmac(
        &self,
        args: CreateHmacArgs,
        originator: Option<&str>,
    ) -> Result<CreateHmacResult, Error> {
        let request = JsonCreateHmacRequest {
            key: key_params!(args),
            data: args.data,
            permission: permission!(args),
        };

        let response: JsonCreateHmacResponse =
            self.request("createHmac", &request, originator).await?;

        let hmac = response.hmac.try_into().map_err(|_| {
            Error::WalletError("Invalid createHmac result hmac: expected 32 bytes".into())
        })?;
        Ok(CreateHmacResult { hmac })
    }

    /// Verifies an HMAC using the wallet's derived key.
    ///
    /// # Errors
    ///
    /// The errors every call of [`HttpWalletJson`] shares, listed on the type.
    pub async fn verify_hmac(
        &self,
        args: VerifyHmacArgs,
        originator: Option<&str>,
    ) -> Result<VerifyHmacResult, Error> {
        let request = JsonVerifyHmacRequest {
            key: key_params!(args),
            data: args.data,
            hmac: args.hmac.to_vec(),
            permission: permission!(args),
        };

        let response: JsonVerifyHmacResponse =
            self.request("verifyHmac", &request, originator).await?;

        Ok(VerifyHmacResult {
            valid: response.valid,
        })
    }

    /// Creates a signature using the wallet's derived key.
    ///
    /// # Errors
    ///
    /// The errors every call of [`HttpWalletJson`] shares, listed on the type.
    pub async fn create_signature(
        &self,
        args: CreateSignatureArgs,
        originator: Option<&str>,
    ) -> Result<CreateSignatureResult, Error> {
        let request = JsonCreateSignatureRequest {
            key: key_params!(args),
            data: args.data,
            hash_to_directly_sign: args.hash_to_directly_sign.map(|h| h.to_vec()),
            permission: permission!(args),
        };

        let response: JsonCreateSignatureResponse = self
            .request("createSignature", &request, originator)
            .await?;

        Ok(CreateSignatureResult {
            signature: response.signature,
        })
    }

    /// Verifies a signature using the wallet's derived key.
    ///
    /// # Errors
    ///
    /// The errors every call of [`HttpWalletJson`] shares, listed on the type.
    pub async fn verify_signature(
        &self,
        args: VerifySignatureArgs,
        originator: Option<&str>,
    ) -> Result<VerifySignatureResult, Error> {
        let request = JsonVerifySignatureRequest {
            key: key_params!(args),
            for_self: args.for_self,
            data: args.data,
            hash_to_directly_verify: args.hash_to_directly_verify.map(|h| h.to_vec()),
            signature: args.signature,
            permission: permission!(args),
        };

        let response: JsonVerifySignatureResponse = self
            .request("verifySignature", &request, originator)
            .await?;

        Ok(VerifySignatureResult {
            valid: response.valid,
        })
    }

    /// Checks if the wallet is authenticated.
    ///
    /// # Errors
    ///
    /// The errors every call of [`HttpWalletJson`] shares, listed on the type.
    pub async fn is_authenticated(&self, originator: Option<&str>) -> Result<bool, Error> {
        #[derive(Serialize)]
        struct EmptyRequest {}

        #[derive(Deserialize)]
        struct AuthResponse {
            authenticated: bool,
        }

        let response: AuthResponse = self
            .request("isAuthenticated", &EmptyRequest {}, originator)
            .await?;

        Ok(response.authenticated)
    }

    /// Gets the current block height.
    ///
    /// # Errors
    ///
    /// The errors every call of [`HttpWalletJson`] shares, listed on the type.
    pub async fn get_height(&self, originator: Option<&str>) -> Result<u64, Error> {
        #[derive(Serialize)]
        struct EmptyRequest {}

        #[derive(Deserialize)]
        struct HeightResponse {
            height: u64,
        }

        let response: HeightResponse = self
            .request("getHeight", &EmptyRequest {}, originator)
            .await?;

        Ok(response.height)
    }

    /// Gets the network the wallet is connected to.
    ///
    /// # Errors
    ///
    /// The errors every call of [`HttpWalletJson`] shares, listed on the type;
    /// and [`Error::WalletError`] for a network other than `mainnet` or
    /// `testnet`.
    pub async fn get_network(&self, originator: Option<&str>) -> Result<Network, Error> {
        #[derive(Serialize)]
        struct EmptyRequest {}

        #[derive(Deserialize)]
        struct NetworkResponse {
            network: String,
        }

        let response: NetworkResponse = self
            .request("getNetwork", &EmptyRequest {}, originator)
            .await?;

        match response.network.as_str() {
            "mainnet" => Ok(Network::Mainnet),
            "testnet" => Ok(Network::Testnet),
            _ => Err(Error::WalletError(format!(
                "unknown network: a network name of {} characters",
                response.network.chars().count()
            ))),
        }
    }

    /// Gets the wallet version.
    ///
    /// # Errors
    ///
    /// The errors every call of [`HttpWalletJson`] shares, listed on the type.
    pub async fn get_version(&self, originator: Option<&str>) -> Result<String, Error> {
        #[derive(Serialize)]
        struct EmptyRequest {}

        #[derive(Deserialize)]
        struct VersionResponse {
            version: String,
        }

        let response: VersionResponse = self
            .request("getVersion", &EmptyRequest {}, originator)
            .await?;

        Ok(response.version)
    }

    // =========================================================================
    // Action Methods
    // =========================================================================

    /// Creates a new transaction action.
    ///
    /// # Errors
    ///
    /// The errors every call of [`HttpWalletJson`] shares, listed on the type;
    /// and, for a 400 answer of code 5 that carries review results,
    /// [`Error::WalletReviewActions`] with them, each member read against this
    /// request in the reference's words.
    pub async fn create_action(
        &self,
        args: CreateActionArgs,
        originator: Option<&str>,
    ) -> Result<CreateActionResult, Error> {
        let review = ReviewRequest::create_action(&args);
        (self.request_bound("createAction", &args, originator, Some(&review))).await
    }

    /// Signs a previously created action.
    ///
    /// # Errors
    ///
    /// The errors every call of [`HttpWalletJson`] shares, listed on the type;
    /// and, for a 400 answer of code 5 that carries review results,
    /// [`Error::WalletReviewActions`] with them, each member read against this
    /// request in the reference's words.
    pub async fn sign_action(
        &self,
        args: SignActionArgs,
        originator: Option<&str>,
    ) -> Result<SignActionResult, Error> {
        let review = ReviewRequest::sign_action(&args);
        (self.request_bound("signAction", &args, originator, Some(&review))).await
    }

    /// Aborts an in-progress action.
    ///
    /// # Errors
    ///
    /// The errors every call of [`HttpWalletJson`] shares, listed on the type.
    pub async fn abort_action(
        &self,
        args: AbortActionArgs,
        originator: Option<&str>,
    ) -> Result<AbortActionResult, Error> {
        self.request("abortAction", &args, originator).await
    }

    /// Lists wallet actions (transactions).
    ///
    /// # Errors
    ///
    /// The errors every call of [`HttpWalletJson`] shares, listed on the type.
    pub async fn list_actions(
        &self,
        args: ListActionsArgs,
        originator: Option<&str>,
    ) -> Result<ListActionsResult, Error> {
        self.request("listActions", &args, originator).await
    }

    /// Internalizes an external transaction.
    ///
    /// # Errors
    ///
    /// The refusals of
    /// [`validate_internalize_action_args`](crate::wallet::validation::validate_internalize_action_args),
    /// before a request is made; then the errors every call of
    /// [`HttpWalletJson`] shares, listed on the type; and, for a 400 answer of
    /// code 5 that carries review results, [`Error::WalletReviewActions`] with
    /// them, each member read against this request in the reference's words.
    pub async fn internalize_action(
        &self,
        args: InternalizeActionArgs,
        originator: Option<&str>,
    ) -> Result<InternalizeActionResult, Error> {
        crate::wallet::validation::validate_internalize_action_args(&args)?;
        // a held payment's code-5 body is bound to the subject of `tx` (#1058)
        let review = ReviewRequest::internalize_action(&args);
        (self.request_bound("internalizeAction", &args, originator, Some(&review))).await
    }

    // =========================================================================
    // Output Methods
    // =========================================================================

    /// Lists wallet outputs.
    ///
    /// # Errors
    ///
    /// The errors every call of [`HttpWalletJson`] shares, listed on the type.
    pub async fn list_outputs(
        &self,
        args: ListOutputsArgs,
        originator: Option<&str>,
    ) -> Result<ListOutputsResult, Error> {
        self.request("listOutputs", &args, originator).await
    }

    /// Relinquishes an output from a basket.
    ///
    /// # Errors
    ///
    /// The errors every call of [`HttpWalletJson`] shares, listed on the type.
    pub async fn relinquish_output(
        &self,
        args: RelinquishOutputArgs,
        originator: Option<&str>,
    ) -> Result<RelinquishOutputResult, Error> {
        self.request("relinquishOutput", &args, originator).await
    }

    // =========================================================================
    // Certificate Methods
    // =========================================================================

    /// Acquires a certificate.
    ///
    /// # Errors
    ///
    /// The errors every call of [`HttpWalletJson`] shares, listed on the type.
    pub async fn acquire_certificate(
        &self,
        args: AcquireCertificateArgs,
        originator: Option<&str>,
    ) -> Result<WalletCertificate, Error> {
        self.request("acquireCertificate", &args, originator).await
    }

    /// Lists certificates.
    ///
    /// # Errors
    ///
    /// The errors every call of [`HttpWalletJson`] shares, listed on the type.
    pub async fn list_certificates(
        &self,
        args: ListCertificatesArgs,
        originator: Option<&str>,
    ) -> Result<ListCertificatesResult, Error> {
        self.request("listCertificates", &args, originator).await
    }

    /// Proves a certificate.
    ///
    /// # Errors
    ///
    /// The errors every call of [`HttpWalletJson`] shares, listed on the type.
    pub async fn prove_certificate(
        &self,
        args: ProveCertificateArgs,
        originator: Option<&str>,
    ) -> Result<ProveCertificateResult, Error> {
        self.request("proveCertificate", &args, originator).await
    }

    /// Relinquishes a certificate.
    ///
    /// # Errors
    ///
    /// The errors every call of [`HttpWalletJson`] shares, listed on the type.
    pub async fn relinquish_certificate(
        &self,
        args: RelinquishCertificateArgs,
        originator: Option<&str>,
    ) -> Result<RelinquishCertificateResult, Error> {
        self.request("relinquishCertificate", &args, originator)
            .await
    }

    // =========================================================================
    // Discovery Methods
    // =========================================================================

    /// Discovers certificates by identity key.
    ///
    /// # Errors
    ///
    /// The errors every call of [`HttpWalletJson`] shares, listed on the type.
    pub async fn discover_by_identity_key(
        &self,
        args: DiscoverByIdentityKeyArgs,
        originator: Option<&str>,
    ) -> Result<DiscoverCertificatesResult, Error> {
        self.request("discoverByIdentityKey", &args, originator)
            .await
    }

    /// Discovers certificates by attributes.
    ///
    /// # Errors
    ///
    /// The errors every call of [`HttpWalletJson`] shares, listed on the type.
    pub async fn discover_by_attributes(
        &self,
        args: DiscoverByAttributesArgs,
        originator: Option<&str>,
    ) -> Result<DiscoverCertificatesResult, Error> {
        self.request("discoverByAttributes", &args, originator)
            .await
    }

    // =========================================================================
    // Chain Methods
    // =========================================================================

    /// Gets a block header for a given height.
    ///
    /// # Errors
    ///
    /// The errors every call of [`HttpWalletJson`] shares, listed on the type.
    pub async fn get_header(
        &self,
        args: GetHeaderArgs,
        originator: Option<&str>,
    ) -> Result<GetHeaderResult, Error> {
        self.request("getHeaderForHeight", &args, originator).await
    }

    /// Waits for authentication.
    ///
    /// # Errors
    ///
    /// The errors every call of [`HttpWalletJson`] shares, listed on the type.
    pub async fn wait_for_authentication(&self, originator: Option<&str>) -> Result<bool, Error> {
        #[derive(Serialize)]
        struct EmptyRequest {}

        #[derive(Deserialize)]
        struct AuthResponse {
            authenticated: bool,
        }

        let response: AuthResponse = self
            .request("waitForAuthentication", &EmptyRequest {}, originator)
            .await?;

        Ok(response.authenticated)
    }

    // =========================================================================
    // Key Linkage Methods
    // =========================================================================

    /// Reveals counterparty key linkage.
    ///
    /// # Errors
    ///
    /// The errors every call of [`HttpWalletJson`] shares, listed on the type.
    pub async fn reveal_counterparty_key_linkage(
        &self,
        args: RevealCounterpartyKeyLinkageArgs,
        originator: Option<&str>,
    ) -> Result<RevealCounterpartyKeyLinkageResult, Error> {
        let request = JsonRevealCounterpartyRequest {
            counterparty: crate::primitives::to_hex(&args.counterparty.to_compressed()),
            verifier: crate::primitives::to_hex(&args.verifier.to_compressed()),
            privileged: args.privileged,
            privileged_reason: args.privileged_reason,
        };

        self.request("revealCounterpartyKeyLinkage", &request, originator)
            .await
    }

    /// Reveals specific key linkage.
    ///
    /// # Errors
    ///
    /// The errors every call of [`HttpWalletJson`] shares, listed on the type.
    pub async fn reveal_specific_key_linkage(
        &self,
        args: RevealSpecificKeyLinkageArgs,
        originator: Option<&str>,
    ) -> Result<RevealSpecificKeyLinkageResult, Error> {
        let request = JsonRevealSpecificRequest {
            counterparty: counterparty_to_string(&args.counterparty),
            verifier: crate::primitives::to_hex(&args.verifier.to_compressed()),
            protocol_id: protocol_to_json(&args.protocol_id),
            key_id: args.key_id,
            privileged: args.privileged,
            privileged_reason: args.privileged_reason,
        };

        self.request("revealSpecificKeyLinkage", &request, originator)
            .await
    }
}
