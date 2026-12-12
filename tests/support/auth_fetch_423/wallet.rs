//! Recording wallet used only by the #423 HTTP witnesses.

use bsv_rs::wallet::interface::{RevealCounterpartyKeyLinkageArgs, RevealSpecificKeyLinkageArgs};
use bsv_rs::wallet::*;
use bsv_rs::Result;
use serde_json::Value;
use std::sync::Arc;
use std::sync::Mutex;

pub(crate) struct TestWallet {
    inner: ProtoWallet,
    row: Value,
    pub actions: Arc<Mutex<Vec<Value>>>,
    pub payment_keys: Arc<Mutex<Vec<String>>>,
    /// The `server hmac` HMACs asked for: the handshake's nonces and a
    /// payment's derivation suffix (#1084).
    pub nonces: Arc<Mutex<usize>>,
    /// The txid `create_action` reports beside its bytes (#1060); none by
    /// default (the opt-in transport's tests set [`default_txid`], #1488).
    pub reported_txid: Arc<Mutex<Option<Txid>>>,
    /// The bytes `create_action` answers as its transaction (#1060); `01 02 03` by default.
    pub action_tx: Arc<Mutex<Vec<u8>>>,
    /// Refuse the identity key once an action is made (#1060); off by default.
    pub identity_fails_after_action: Arc<Mutex<bool>>,
    /// The submissions: each `create_action` naming `sendWith`, kept apart
    /// from `actions`, which holds the prepared payments alone (#1488).
    pub sends: Arc<Mutex<Vec<Value>>>,
    /// The references `abort_action` was asked to abort (#1488).
    pub aborts: Arc<Mutex<Vec<String>>>,
    /// Answer a submission `failed` rather than `unproven` (#1488); off by default.
    pub submit_fails: Arc<Mutex<bool>>,
    /// The other answers a test sets for the prepared payment's calls (#1488).
    pub answers: Arc<Mutex<Answers>>,
}

/// How the wallet answers the prepared payment's calls, where a test asks
/// for other than the default (#1488).
#[derive(Default)]
pub(crate) struct Answers {
    /// The identity-key requests seen so far.
    pub identity_calls: usize,
    /// Refuse the identity-key request of this index (counted from 0).
    pub identity_fails_at: Option<usize>,
    /// The submission's answer; `None` is one `unproven` result per txid
    /// sent (or `failed` under `submit_fails`).
    pub submit: Option<Submit>,
    /// The abort's answer; `None` is `aborted: true`.
    pub abort: Option<Abort>,
    /// Answer the action with no transaction and a signable transaction of
    /// this reference.
    pub signable_reference: Option<Vec<u8>>,
}

/// A submission's answer other than the default.
#[derive(Clone, Copy)]
pub(crate) enum Submit {
    /// One result naming the payment, of this status.
    Status(SendWithResultStatus),
    /// One `unproven` result naming another txid.
    OtherTxid,
    /// Two `unproven` results, the payment's first.
    TwoResults,
    /// No result.
    NoResults,
    /// The call fails.
    Fails,
}

/// An abort's answer other than `aborted: true`.
#[derive(Clone, Copy)]
pub(crate) enum Abort {
    /// `aborted: false`.
    NotAborted,
    /// The call fails.
    Fails,
}

/// The txid the opt-in transport's tests have the wallet report for its
/// prepared payment, unless a test sets another (#1488).
pub(crate) fn default_txid() -> Txid {
    Txid::from_hex(&"ab".repeat(32)).unwrap()
}
impl TestWallet {
    pub(crate) fn new(row: Value) -> Self {
        Self {
            inner: ProtoWallet::new(Some(super::key(41))),
            row,
            actions: Arc::default(),
            payment_keys: Arc::default(),
            nonces: Arc::default(),
            reported_txid: Arc::default(),
            action_tx: Arc::new(Mutex::new(vec![1, 2, 3])),
            identity_fails_after_action: Arc::default(),
            sends: Arc::default(),
            aborts: Arc::default(),
            submit_fails: Arc::default(),
            answers: Arc::default(),
        }
    }
}

#[async_trait::async_trait]
impl WalletInterface for TestWallet {
    async fn get_public_key(
        &self,
        args: GetPublicKeyArgs,
        originator: Option<&str>,
    ) -> Result<GetPublicKeyResult> {
        if args.identity_key {
            let mut answers = self.answers.lock().unwrap();
            let index = answers.identity_calls;
            answers.identity_calls += 1;
            if answers.identity_fails_at == Some(index) {
                return Err(bsv_rs::Error::WalletError("identity key refused".into()));
            }
        }
        if args
            .protocol_id
            .as_ref()
            .is_some_and(|p| p.protocol_name == "3241645161d8")
        {
            assert_eq!(
                args.protocol_id.as_ref().unwrap().security_level,
                SecurityLevel::Counterparty
            );
            assert_eq!(
                args.counterparty,
                Some(Counterparty::Other(super::key(42).public_key()))
            );
            self.payment_keys.lock().unwrap().push(args.key_id.unwrap());
            let call = self.row["public_key_calls"]
                .as_array()
                .unwrap()
                .iter()
                .find(|call| call["args"]["protocolID"][1] == "3241645161d8")
                .unwrap();
            return Ok(GetPublicKeyResult {
                public_key: call["result"]["publicKey"].as_str().unwrap().into(),
            });
        }
        if args.identity_key
            && *self.identity_fails_after_action.lock().unwrap()
            && !self.actions.lock().unwrap().is_empty()
        {
            return Err(bsv_rs::Error::WalletError("identity key refused".into()));
        }
        WalletInterface::get_public_key(&self.inner, args, originator).await
    }
    async fn encrypt(&self, args: EncryptArgs, originator: Option<&str>) -> Result<EncryptResult> {
        WalletInterface::encrypt(&self.inner, args, originator).await
    }
    async fn decrypt(&self, args: DecryptArgs, originator: Option<&str>) -> Result<DecryptResult> {
        WalletInterface::decrypt(&self.inner, args, originator).await
    }
    async fn create_hmac(
        &self,
        args: CreateHmacArgs,
        originator: Option<&str>,
    ) -> Result<CreateHmacResult> {
        if args.protocol_id.protocol_name == bsv_rs::auth::utils::NONCE_PROTOCOL {
            *self.nonces.lock().unwrap() += 1;
        }
        WalletInterface::create_hmac(&self.inner, args, originator).await
    }
    async fn verify_hmac(
        &self,
        args: VerifyHmacArgs,
        originator: Option<&str>,
    ) -> Result<VerifyHmacResult> {
        WalletInterface::verify_hmac(&self.inner, args, originator).await
    }
    async fn create_signature(
        &self,
        args: CreateSignatureArgs,
        originator: Option<&str>,
    ) -> Result<CreateSignatureResult> {
        WalletInterface::create_signature(&self.inner, args, originator).await
    }
    async fn verify_signature(
        &self,
        args: VerifySignatureArgs,
        originator: Option<&str>,
    ) -> Result<VerifySignatureResult> {
        WalletInterface::verify_signature(&self.inner, args, originator).await
    }
    async fn reveal_counterparty_key_linkage(
        &self,
        args: RevealCounterpartyKeyLinkageArgs,
        originator: Option<&str>,
    ) -> Result<RevealCounterpartyKeyLinkageResult> {
        WalletInterface::reveal_counterparty_key_linkage(&self.inner, args, originator).await
    }
    async fn reveal_specific_key_linkage(
        &self,
        args: RevealSpecificKeyLinkageArgs,
        originator: Option<&str>,
    ) -> Result<RevealSpecificKeyLinkageResult> {
        WalletInterface::reveal_specific_key_linkage(&self.inner, args, originator).await
    }
    async fn create_action(
        &self,
        args: CreateActionArgs,
        originator: Option<&str>,
    ) -> Result<CreateActionResult> {
        {
            let _ = originator;
            let send_with = args.options.as_ref().and_then(|o| o.send_with.clone());
            if let Some(send_with) = send_with {
                self.sends
                    .lock()
                    .unwrap()
                    .push(serde_json::to_value(args).unwrap());
                let status = if *self.submit_fails.lock().unwrap() {
                    SendWithResultStatus::Failed
                } else {
                    SendWithResultStatus::Unproven
                };
                let unproven = SendWithResultStatus::Unproven;
                let held = self.answers.lock().unwrap().submit;
                let results = match held {
                    None => send_with
                        .into_iter()
                        .map(|txid| SendWithResult { txid, status })
                        .collect(),
                    Some(Submit::Status(status)) => vec![SendWithResult {
                        txid: send_with[0],
                        status,
                    }],
                    Some(Submit::OtherTxid) => vec![SendWithResult {
                        txid: Txid::from_hex(&"33".repeat(32)).unwrap(),
                        status: unproven,
                    }],
                    Some(Submit::TwoResults) => vec![
                        SendWithResult {
                            txid: send_with[0],
                            status: unproven,
                        },
                        SendWithResult {
                            txid: Txid::from_hex(&"33".repeat(32)).unwrap(),
                            status: unproven,
                        },
                    ],
                    Some(Submit::NoResults) => Vec::new(),
                    Some(Submit::Fails) => {
                        return Err(bsv_rs::Error::WalletError("submission refused".into()))
                    }
                };
                return Ok(CreateActionResult {
                    send_with_results: Some(results),
                    ..Default::default()
                });
            }
            self.actions
                .lock()
                .unwrap()
                .push(serde_json::to_value(args).unwrap());
            let txid = *self.reported_txid.lock().unwrap();
            let held = self.answers.lock().unwrap().signable_reference.clone();
            if let Some(reference) = held {
                return Ok(CreateActionResult {
                    txid,
                    signable_transaction: Some(SignableTransaction {
                        tx: vec![1, 2, 3],
                        reference,
                    }),
                    ..Default::default()
                });
            }
            Ok(CreateActionResult {
                tx: Some(self.action_tx.lock().unwrap().clone()),
                txid,
                ..Default::default()
            })
        }
    }
    async fn sign_action(
        &self,
        args: SignActionArgs,
        originator: Option<&str>,
    ) -> Result<SignActionResult> {
        WalletInterface::sign_action(&self.inner, args, originator).await
    }
    async fn abort_action(
        &self,
        args: AbortActionArgs,
        originator: Option<&str>,
    ) -> Result<AbortActionResult> {
        let _ = originator;
        self.aborts.lock().unwrap().push(args.reference);
        let held = self.answers.lock().unwrap().abort;
        match held {
            None => Ok(AbortActionResult { aborted: true }),
            Some(Abort::NotAborted) => Ok(AbortActionResult { aborted: false }),
            Some(Abort::Fails) => Err(bsv_rs::Error::WalletError("abort refused".into())),
        }
    }
    async fn list_actions(
        &self,
        args: ListActionsArgs,
        originator: Option<&str>,
    ) -> Result<ListActionsResult> {
        WalletInterface::list_actions(&self.inner, args, originator).await
    }
    async fn internalize_action(
        &self,
        args: InternalizeActionArgs,
        originator: Option<&str>,
    ) -> Result<InternalizeActionResult> {
        WalletInterface::internalize_action(&self.inner, args, originator).await
    }
    async fn list_outputs(
        &self,
        args: ListOutputsArgs,
        originator: Option<&str>,
    ) -> Result<ListOutputsResult> {
        WalletInterface::list_outputs(&self.inner, args, originator).await
    }
    async fn relinquish_output(
        &self,
        args: RelinquishOutputArgs,
        originator: Option<&str>,
    ) -> Result<RelinquishOutputResult> {
        WalletInterface::relinquish_output(&self.inner, args, originator).await
    }
    async fn acquire_certificate(
        &self,
        args: AcquireCertificateArgs,
        originator: Option<&str>,
    ) -> Result<WalletCertificate> {
        WalletInterface::acquire_certificate(&self.inner, args, originator).await
    }
    async fn list_certificates(
        &self,
        args: ListCertificatesArgs,
        originator: Option<&str>,
    ) -> Result<ListCertificatesResult> {
        {
            let _ = (args, originator);
            Ok(ListCertificatesResult {
                total_certificates: 1,
                certificates: vec![
                    serde_json::from_value(self.row["held"]["certificate"].clone()).unwrap(),
                ],
            })
        }
    }
    async fn prove_certificate(
        &self,
        args: ProveCertificateArgs,
        originator: Option<&str>,
    ) -> Result<ProveCertificateResult> {
        {
            let _ = (args, originator);
            Ok(ProveCertificateResult {
                keyring_for_verifier: serde_json::from_value(self.row["held"]["keyring"].clone())
                    .unwrap(),
                certificate: None,
                verifier: None,
            })
        }
    }
    async fn relinquish_certificate(
        &self,
        args: RelinquishCertificateArgs,
        originator: Option<&str>,
    ) -> Result<RelinquishCertificateResult> {
        WalletInterface::relinquish_certificate(&self.inner, args, originator).await
    }
    async fn discover_by_identity_key(
        &self,
        args: DiscoverByIdentityKeyArgs,
        originator: Option<&str>,
    ) -> Result<DiscoverCertificatesResult> {
        WalletInterface::discover_by_identity_key(&self.inner, args, originator).await
    }
    async fn discover_by_attributes(
        &self,
        args: DiscoverByAttributesArgs,
        originator: Option<&str>,
    ) -> Result<DiscoverCertificatesResult> {
        WalletInterface::discover_by_attributes(&self.inner, args, originator).await
    }
    async fn is_authenticated(&self, originator: Option<&str>) -> Result<AuthenticatedResult> {
        WalletInterface::is_authenticated(&self.inner, originator).await
    }
    async fn wait_for_authentication(
        &self,
        originator: Option<&str>,
    ) -> Result<AuthenticatedResult> {
        WalletInterface::wait_for_authentication(&self.inner, originator).await
    }
    async fn get_height(&self, originator: Option<&str>) -> Result<GetHeightResult> {
        WalletInterface::get_height(&self.inner, originator).await
    }
    async fn get_header_for_height(
        &self,
        args: GetHeaderArgs,
        originator: Option<&str>,
    ) -> Result<GetHeaderResult> {
        WalletInterface::get_header_for_height(&self.inner, args, originator).await
    }
    async fn get_network(&self, originator: Option<&str>) -> Result<GetNetworkResult> {
        WalletInterface::get_network(&self.inner, originator).await
    }
    async fn get_version(&self, originator: Option<&str>) -> Result<GetVersionResult> {
        WalletInterface::get_version(&self.inner, originator).await
    }
}
