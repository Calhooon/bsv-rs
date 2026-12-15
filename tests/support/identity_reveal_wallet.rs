//! The counting wallet of the identity reveal's tests (#307, #310): a
//! `ProtoWallet` under a client that records each call, answers
//! proveCertificate with a keyring it is given and createAction with no
//! transaction, so nothing is broadcast; createAction's arguments and
//! originator kept (#315); every call's originator kept, and with a
//! signable transaction set createAction answers it and signAction's
//! arguments are kept, signAction answering no transaction (#318); every
//! createAction, signAction and abortAction's arguments kept in order,
//! signAction answering from a queue when one is set, abortAction
//! answering `aborted: true` (#327); with a listing set listOutputs answers
//! it, and with a source set createAction answers a signable transaction
//! spending its output 0, so the contacts manager and the key-value stores
//! reach signAction (#326); signAction answered by another wallet when one
//! is set, the JSON substrate under wiremock (#339); getPublicKey's answer
//! for a derived key rewritten into another form when one is set (#545);
//! createSignature answering a set error (#782's fold); a call named in
//! `fail` answering `<name> failed`, and createAction without inputs
//! answering a finished transaction when `create_finished` is set, as the
//! #326 recorder's wallet does (`signaction_reference_326.mjs:110-114`;
//! #904).
#![allow(dead_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code: a failed unwrap is the test failing

use bsv_rs::primitives::{from_base64, PrivateKey};
use bsv_rs::script::LockingScript;
use bsv_rs::transaction::{Transaction, TransactionInput, TransactionOutput};
use bsv_rs::wallet::*;
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

// The call-name macro (#904's fold), in its own file so the crate's doc
// tests can include it and hold its refusals.
include!("wallet_call.rs");
#[allow(unused_imports)]
pub(crate) use wallet_call;

/// The reference text the #326 wallet answers createAction with: the
/// recorder's, the base64 of eight bytes of 0x52.
pub(crate) const SIGNABLE_REFERENCE: &str = "UlJSUlJSUlI=";

/// A signable transaction spending output 0 of `source` to `outputs`.
fn spending_signable(source: &Transaction, outputs: &[CreateActionOutput]) -> SignableTransaction {
    spending_many(&[(source.clone(), 0)], outputs)
}

fn spending_many(
    sources: &[(Transaction, u32)],
    outputs: &[CreateActionOutput],
) -> SignableTransaction {
    let mut partial = Transaction::new();
    for (source, index) in sources.iter().rev() {
        partial
            .add_input(TransactionInput::with_source_transaction(
                source.clone(),
                *index,
            ))
            .unwrap();
    }
    if outputs.is_empty() {
        let data = LockingScript::from_binary(&[0x00, 0x6a]).unwrap();
        partial.add_output(TransactionOutput::new(0, data)).unwrap();
    }
    for output in outputs {
        let lock = LockingScript::from_binary(&output.locking_script).unwrap();
        partial
            .add_output(TransactionOutput::new(output.satoshis, lock))
            .unwrap();
    }
    SignableTransaction {
        tx: partial.to_atomic_beef(true).unwrap(),
        reference: from_base64(SIGNABLE_REFERENCE).unwrap(),
    }
}

/// #904: the finished transaction createAction answers without inputs:
/// one made-up input, the outputs asked, as the #326 recorder's `sourceOf`.
fn finished_transaction(outputs: &[CreateActionOutput]) -> Transaction {
    let mut tx = Transaction::new();
    let mut input = TransactionInput::new("11".repeat(32).parse().unwrap(), 0);
    input.unlocking_script = Some(bsv_rs::script::UnlockingScript::from_binary(&[0x51]).unwrap());
    tx.add_input(input).unwrap();
    for output in outputs {
        let lock = LockingScript::from_binary(&output.locking_script).unwrap();
        tx.add_output(TransactionOutput::new(output.satoshis, lock))
            .unwrap();
    }
    tx
}

/// #545: a rewrite of getPublicKey's compressed answer into another form.
pub(crate) type KeyForm = fn(&str) -> String;

/// #803: a rewrite of createSignature's answer (the DER bytes).
pub(crate) type SignatureForm = fn(Vec<u8>) -> Vec<u8>;

/// A `ProtoWallet` that records each call by name; proveCertificate answers
/// a keyring of the names asked (or of `keyring` when set), createAction
/// no transaction; getPublicKey's and createSignature's arguments kept.
#[derive(Clone)]
pub(crate) struct Counting {
    inner: Arc<ProtoWallet>,
    calls: Arc<Mutex<Vec<&'static str>>>,
    originators: Arc<Mutex<Vec<Option<String>>>>,
    /// The signable transaction createAction answers (its atomic BEEF and
    /// reference), none by default (#318).
    pub signable: Option<SignableTransaction>,
    /// #340: build the answer from each attempt's requested input BEEF.
    pub create_from_request: bool,
    /// #340: distinct references expose an abort/sign using a stale action.
    pub create_references: Arc<Mutex<VecDeque<Vec<u8>>>>,
    /// #340: each local lookup can answer a new token generation.
    pub list_answers: Arc<Mutex<VecDeque<ListOutputsResult>>>,
    pub list_args: Arc<Mutex<Vec<ListOutputsArgs>>>,
    pub paginate: Arc<Mutex<bool>>,
    pub signed: Arc<Mutex<Option<SignActionArgs>>>,
    /// What listOutputs answers when set; the `ProtoWallet`'s answer otherwise
    /// (#326).
    pub listed: Arc<Mutex<Option<ListOutputsResult>>>,
    /// A source transaction: when set, createAction answers a signable
    /// transaction spending its output 0 to the outputs asked (one
    /// `OP_FALSE OP_RETURN` when none), its reference `SIGNABLE_REFERENCE`
    /// decoded, as a substrate hands the wallet's text over (#326).
    pub spending: Arc<Mutex<Option<Transaction>>>,
    /// #343: explicit token sources, returned in reverse order to exercise outpoint binding.
    pub spending_many: Arc<Mutex<Vec<(Transaction, u32)>>>,
    pub keyring: Option<bsv_rs::SeededIndexMap<String, String>>,
    pub created: Arc<Mutex<Option<CreateActionArgs>>>,
    pub created_originator: Arc<Mutex<Option<String>>>,
    pub public_key_args: Arc<Mutex<Vec<GetPublicKeyArgs>>>,
    pub signature_args: Arc<Mutex<Vec<CreateSignatureArgs>>>,
    /// signAction's answers in turn, no transaction once empty (#327).
    pub sign_answers: Arc<Mutex<VecDeque<bsv_rs::Result<SignActionResult>>>>,
    pub creates: Arc<Mutex<Vec<CreateActionArgs>>>,
    pub signs: Arc<Mutex<Vec<SignActionArgs>>>,
    pub aborts: Arc<Mutex<Vec<AbortActionArgs>>>,
    /// The wallet that answers signAction in place of the queue (#339).
    pub sign_via: Option<Arc<dyn WalletInterface>>,
    /// #341: mutation applied to the owned createAction answer.
    pub create_mode: Arc<Mutex<&'static str>>,
    pub sign_mode: Arc<Mutex<&'static str>>,
    /// #545: the form getPublicKey answers a derived key in (its compressed
    /// text rewritten), the identity key unchanged.
    pub key_form: Arc<Mutex<Option<KeyForm>>>,
    /// #782's fold: the error createSignature answers when set, after the
    /// call is recorded.
    pub signature_error: Arc<Mutex<Option<bsv_rs::Error>>>,
    /// #803: the form createSignature answers its signature in (the DER
    /// bytes rewritten), after the call is recorded.
    pub signature_form: Arc<Mutex<Option<SignatureForm>>>,
    /// #705: the form encrypt answers its ciphertext in (the bytes
    /// rewritten), after the call is recorded.
    pub ciphertext_form: Arc<Mutex<Option<SignatureForm>>>,
    /// #904: the calls, by name, that answer `<name> failed` after being
    /// recorded.
    pub fail: Arc<Mutex<Vec<&'static str>>>,
    /// #904: createAction without inputs and without a source answers the
    /// finished transaction paying the outputs asked from one made-up input.
    pub create_finished: Arc<Mutex<bool>>,
    pending: Arc<Mutex<Option<SignableTransaction>>>,
}

// The key-value stores ask their wallet for `Debug` (#326).
impl std::fmt::Debug for Counting {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Counting")
    }
}

impl Counting {
    /// The #307 wallet: the key of 32 bytes of 5.
    pub(crate) fn new() -> Self {
        Self::of_key(PrivateKey::from_bytes(&[5u8; 32]).unwrap())
    }

    /// A wallet of the scalar `n`, the reference's `new PrivateKey(n)`.
    pub(crate) fn of_scalar(n: u8) -> Self {
        let mut scalar = [0u8; 32];
        scalar[31] = n;
        Self::of_key(PrivateKey::from_bytes(&scalar).unwrap())
    }

    /// #904: the wallet of the scalar `n` answering the contacts manager as
    /// a full wallet does: an empty listing until one is set, a finished
    /// transaction for a create, the signed transaction for a spend. Since
    /// #904 the manager returns the wallet's failure where it swallowed it.
    pub(crate) fn answering_contacts(n: u8) -> Self {
        let wallet = Self::of_scalar(n);
        *wallet.listed.lock().unwrap() = Some(ListOutputsResult {
            outputs: vec![],
            total_outputs: 0,
            beef: None,
        });
        *wallet.create_finished.lock().unwrap() = true;
        *wallet.sign_mode.lock().unwrap() = "signed";
        wallet
    }

    fn of_key(key: PrivateKey) -> Self {
        Self {
            inner: Arc::new(ProtoWallet::new(Some(key))),
            calls: Arc::default(),
            originators: Arc::default(),
            signable: None,
            create_from_request: false,
            create_references: Arc::default(),
            list_answers: Arc::default(),
            list_args: Arc::default(),
            paginate: Arc::default(),
            signed: Arc::default(),
            listed: Arc::default(),
            spending: Arc::default(),
            spending_many: Arc::default(),
            keyring: None,
            created: Arc::default(),
            created_originator: Arc::default(),
            public_key_args: Arc::default(),
            signature_args: Arc::default(),
            sign_answers: Arc::default(),
            creates: Arc::default(),
            signs: Arc::default(),
            aborts: Arc::default(),
            sign_via: None,
            create_mode: Arc::new(Mutex::new("")),
            sign_mode: Arc::new(Mutex::new("")),
            key_form: Arc::default(),
            signature_error: Arc::default(),
            signature_form: Arc::default(),
            ciphertext_form: Arc::default(),
            fail: Arc::default(),
            create_finished: Arc::default(),
            pending: Arc::default(),
        }
    }

    pub(crate) fn calls(&self) -> Vec<&'static str> {
        self.calls.lock().unwrap().clone()
    }

    /// The originator each call received, in the order of `calls` (#318;
    /// `None` an absent one, #329).
    pub(crate) fn originators(&self) -> Vec<Option<String>> {
        self.originators.lock().unwrap().clone()
    }

    fn note(&self, name: &'static str, originator: Option<&str>) {
        self.calls.lock().unwrap().push(name);
        self.originators
            .lock()
            .unwrap()
            .push(originator.map(str::to_string));
    }

    /// #904: the signable transaction createAction last answered.
    pub(crate) fn pending(&self) -> Option<SignableTransaction> {
        self.pending.lock().unwrap().clone()
    }

    /// #904: the refusal of a call named in `fail`.
    fn failing(&self, name: &'static str) -> bsv_rs::Result<()> {
        if self.fail.lock().unwrap().contains(&name) {
            return Err(bsv_rs::Error::WalletError(format!("{name} failed")));
        }
        Ok(())
    }
}

// async_trait rewrites the impl it is applied to, so the macro writes the
// whole impl rather than methods inside one.
macro_rules! counting {
    ($(($method:ident, $args:ty, $result:ty)),* $(,)?) => {
        #[async_trait::async_trait]
        impl WalletInterface for Counting {
            $(async fn $method(&self, args: $args, o: Option<&str>) -> bsv_rs::Result<$result> {
                self.note(wallet_call!($method), o);
                self.failing(wallet_call!($method))?;
                WalletInterface::$method(&*self.inner, args, o).await
            })*

            async fn prove_certificate(
                &self,
                args: ProveCertificateArgs,
                o: Option<&str>,
            ) -> bsv_rs::Result<ProveCertificateResult> {
                self.note(wallet_call!(prove_certificate), o);
                let asked = args.fields_to_reveal.iter().map(|f| (f.clone(), "AAAA".to_string()));
                Ok(ProveCertificateResult {
                    keyring_for_verifier: self.keyring.clone().unwrap_or_else(|| asked.collect()),
                    certificate: None,
                    verifier: None,
                })
            }
            async fn create_action(
                &self,
                args: CreateActionArgs,
                o: Option<&str>,
            ) -> bsv_rs::Result<CreateActionResult> {
                self.note(wallet_call!(create_action), o);
                self.failing(wallet_call!(create_action))?;
                self.creates.lock().unwrap().push(args.clone());
                let spent = self.spending.lock().unwrap().clone();
                let mut signable = match spent {
                    Some(source) => {
                        Some(spending_signable(&source, args.outputs.as_deref().unwrap_or(&[])))
                    }
                    None => self.signable.clone(),
                };
                let sources = self.spending_many.lock().unwrap();
                if !sources.is_empty() {
                    signable = Some(spending_many(&sources, args.outputs.as_deref().unwrap_or(&[])));
                }
                if self.create_from_request && args.inputs.is_some() {
                    let beef = args.input_beef.as_deref().unwrap();
                    let sources: Vec<_> = args.inputs.iter().flatten().map(|input| {
                        (Transaction::from_beef(beef, Some(input.outpoint.txid)).unwrap(), input.outpoint.vout)
                    }).collect();
                    signable = Some(spending_many(&sources, args.outputs.as_deref().unwrap_or(&[])));
                }
                if let Some(answer) = &mut signable {
                    let held = self.create_references.lock().unwrap().pop_front();
                    if let Some(reference) = held {
                        answer.reference = reference;
                    }
                    mutate_bound_answer(answer, &self.create_mode.lock().unwrap());
                }
                *self.pending.lock().unwrap() = signable.clone();
                let finished = (signable.is_none()
                    && args.inputs.is_none()
                    && *self.create_finished.lock().unwrap())
                .then(|| finished_transaction(args.outputs.as_deref().unwrap_or(&[])));
                *self.created.lock().unwrap() = Some(args);
                *self.created_originator.lock().unwrap() = o.map(str::to_string);
                Ok(CreateActionResult {
                    txid: finished.as_ref().map(|tx| {
                        Outpoint::from_string(&format!("{}.0", tx.id())).unwrap().txid
                    }),
                    tx: finished.map(|tx| tx.to_atomic_beef(true).unwrap()),
                    signable_transaction: signable,
                    ..Default::default()
                })
            }
            async fn sign_action(
                &self,
                args: SignActionArgs,
                o: Option<&str>,
            ) -> bsv_rs::Result<SignActionResult> {
                self.note(wallet_call!(sign_action), o);
                self.failing(wallet_call!(sign_action))?;
                self.signs.lock().unwrap().push(args.clone());
                *self.signed.lock().unwrap() = Some(args.clone());
                let held = self.sign_answers.lock().unwrap().pop_front();
                if let Some(answer) = held {
                    return answer;
                }
                let mode = *self.sign_mode.lock().unwrap();
                if !mode.is_empty() {
                    return Ok(bound_sign_answer(self.pending.lock().unwrap().as_ref().unwrap(), &args, mode));
                }
                if let Some(via) = &self.sign_via {
                    return via.sign_action(args, o).await;
                }
                Ok(SignActionResult {
                    txid: None,
                    tx: None,
                    send_with_results: None,
                })
            }
            async fn abort_action(
                &self,
                args: AbortActionArgs,
                o: Option<&str>,
            ) -> bsv_rs::Result<AbortActionResult> {
                self.note(wallet_call!(abort_action), o);
                self.failing(wallet_call!(abort_action))?;
                self.aborts.lock().unwrap().push(args);
                Ok(AbortActionResult { aborted: true })
            }
            async fn list_outputs(
                &self,
                args: ListOutputsArgs,
                o: Option<&str>,
            ) -> bsv_rs::Result<ListOutputsResult> {
                self.note(wallet_call!(list_outputs), o);
                self.failing(wallet_call!(list_outputs))?;
                self.list_args.lock().unwrap().push(args.clone());
                let held = self.list_answers.lock().unwrap().pop_front();
                if let Some(listed) = held {
                    return Ok(listed);
                }
                let held = self.listed.lock().unwrap().clone();
                if let Some(mut listed) = held {
                    if *self.paginate.lock().unwrap() {
                        listed.outputs.truncate(args.limit.unwrap_or(10) as usize);
                    }
                    return Ok(listed);
                }
                WalletInterface::list_outputs(&*self.inner, args, o).await
            }
            async fn get_public_key(
                &self,
                args: GetPublicKeyArgs,
                o: Option<&str>,
            ) -> bsv_rs::Result<GetPublicKeyResult> {
                self.note(wallet_call!(get_public_key), o);
                self.failing(wallet_call!(get_public_key))?;
                self.public_key_args.lock().unwrap().push(args.clone());
                let identity = args.identity_key;
                let mut answer = WalletInterface::get_public_key(&*self.inner, args, o).await?;
                let held = (identity, *self.key_form.lock().unwrap());
                if let (false, Some(form)) = held {
                    answer.public_key = form(&answer.public_key);
                }
                Ok(answer)
            }
            async fn create_signature(
                &self,
                args: CreateSignatureArgs,
                o: Option<&str>,
            ) -> bsv_rs::Result<CreateSignatureResult> {
                self.note(wallet_call!(create_signature), o);
                self.failing(wallet_call!(create_signature))?;
                self.signature_args.lock().unwrap().push(args.clone());
                let held = self.signature_error.lock().unwrap().clone();
                if let Some(error) = held {
                    return Err(error);
                }
                let mut answer = WalletInterface::create_signature(&*self.inner, args, o).await?;
                let held = *self.signature_form.lock().unwrap();
                if let Some(form) = held {
                    answer.signature = form(answer.signature);
                }
                Ok(answer)
            }
            async fn encrypt(
                &self,
                args: EncryptArgs,
                o: Option<&str>,
            ) -> bsv_rs::Result<EncryptResult> {
                self.note(wallet_call!(encrypt), o);
                self.failing(wallet_call!(encrypt))?;
                let mut answer = WalletInterface::encrypt(&*self.inner, args, o).await?;
                let held = *self.ciphertext_form.lock().unwrap();
                if let Some(form) = held {
                    answer.ciphertext = form(answer.ciphertext);
                }
                Ok(answer)
            }
            async fn is_authenticated(&self, o: Option<&str>) -> bsv_rs::Result<AuthenticatedResult> {
                self.note(wallet_call!(is_authenticated), o);
                WalletInterface::is_authenticated(&*self.inner, o).await
            }
            async fn wait_for_authentication(
                &self,
                o: Option<&str>,
            ) -> bsv_rs::Result<AuthenticatedResult> {
                self.note(wallet_call!(wait_for_authentication), o);
                WalletInterface::wait_for_authentication(&*self.inner, o).await
            }
            async fn get_height(&self, o: Option<&str>) -> bsv_rs::Result<GetHeightResult> {
                self.note(wallet_call!(get_height), o);
                WalletInterface::get_height(&*self.inner, o).await
            }
            async fn get_network(&self, o: Option<&str>) -> bsv_rs::Result<GetNetworkResult> {
                self.note(wallet_call!(get_network), o);
                WalletInterface::get_network(&*self.inner, o).await
            }
            async fn get_version(&self, o: Option<&str>) -> bsv_rs::Result<GetVersionResult> {
                self.note(wallet_call!(get_version), o);
                WalletInterface::get_version(&*self.inner, o).await
            }
        }
    };
}

counting! {
    (decrypt, DecryptArgs, DecryptResult),
    (create_hmac, CreateHmacArgs, CreateHmacResult),
    (verify_hmac, VerifyHmacArgs, VerifyHmacResult),
    (verify_signature, VerifySignatureArgs, VerifySignatureResult),
    (reveal_counterparty_key_linkage, WalletRevealCounterpartyArgs, RevealCounterpartyKeyLinkageResult),
    (reveal_specific_key_linkage, WalletRevealSpecificArgs, RevealSpecificKeyLinkageResult),
    (list_actions, ListActionsArgs, ListActionsResult),
    (internalize_action, InternalizeActionArgs, InternalizeActionResult),
    (relinquish_output, RelinquishOutputArgs, RelinquishOutputResult),
    (acquire_certificate, AcquireCertificateArgs, WalletCertificate),
    (list_certificates, ListCertificatesArgs, ListCertificatesResult),
    (relinquish_certificate, RelinquishCertificateArgs, RelinquishCertificateResult),
    (discover_by_identity_key, DiscoverByIdentityKeyArgs, DiscoverCertificatesResult),
    (discover_by_attributes, DiscoverByAttributesArgs, DiscoverCertificatesResult),
    (get_header_for_height, GetHeaderArgs, GetHeaderResult),
}

/// Mutations whose refusals were recorded by the #326 Node recorder's extension.
fn mutate_bound_answer(answer: &mut SignableTransaction, mode: &str) {
    if mode.is_empty() {
        return;
    }
    if mode == "empty_reference" {
        answer.reference.clear();
        return;
    }
    let mut tx = Transaction::from_atomic_beef(&answer.tx).unwrap();
    // A mode may name two faults joined by `+` (#904's fourth fold).
    let parts: Vec<&str> = mode.split('+').collect();
    for part in &parts {
        match *part {
            "version" | "version_before_input" => tx.set_version(2),
            "lock_time" => tx.set_lock_time(1),
            "sequence" => tx.inputs_mut()[0].sequence = 0,
            "duplicate_input" => {
                let first = tx.inputs()[0].clone();
                tx.inputs_mut().push(first);
            }
            "output" => tx.outputs_mut()[0].satoshis = Some(0),
            "inflation" | "unrequested_output" => {
                let value = if *part == "inflation" { 2 } else { 1 };
                tx.add_output(TransactionOutput::new(
                    value,
                    LockingScript::from_binary(&[0x51]).unwrap(),
                ))
                .unwrap();
            }
            _ => {}
        }
    }
    if parts
        .iter()
        .any(|p| *p == "missing_input" || *p == "version_before_input")
    {
        tx.inputs_mut()[0].source_output_index = 1;
    }
    answer.tx = tx.to_atomic_beef(true).unwrap();
}

fn bound_sign_answer(
    pending: &SignableTransaction,
    args: &SignActionArgs,
    mode: &str,
) -> SignActionResult {
    let mut tx = Transaction::from_atomic_beef(&pending.tx).unwrap();
    for (index, spend) in &args.spends {
        tx.inputs_mut()[*index as usize].unlocking_script =
            Some(bsv_rs::script::UnlockingScript::from_binary(&spend.unlocking_script).unwrap());
    }
    // A mode may name two faults joined by `+` (#904's fourth fold).
    for part in mode.split('+') {
        match part {
            "signed_version" => tx.set_version(2),
            // #705: the lock time, the input count and a sequence, each moved alone.
            "signed_lock_time" => tx.set_lock_time(tx.lock_time() + 1),
            "signed_sequence" => tx.inputs_mut()[0].sequence = 0,
            "signed_extra_input" => {
                let mut other = tx.inputs()[0].clone();
                other.source_output_index += 7;
                tx.inputs_mut().push(other);
            }
            "signed_output" => tx.outputs_mut()[0].satoshis = Some(0),
            "signed_script" => {
                tx.inputs_mut()[0].unlocking_script =
                    Some(bsv_rs::script::UnlockingScript::from_binary(&[0]).unwrap());
            }
            _ => {}
        }
    }
    let id = if mode == "txid_mismatch" {
        let mut other = tx.clone();
        other.set_lock_time(other.lock_time() + 1);
        other.id()
    } else {
        tx.id()
    };
    let id = Outpoint::from_string(&format!("{id}.0")).unwrap().txid;
    SignActionResult {
        tx: Some(tx.to_atomic_beef(true).unwrap()),
        txid: Some(id),
        send_with_results: None,
    }
}
