//! bsv-rs#1606: under the DEFAULT config (no opt-in `BeefParseBudget`), a
//! listed contact token whose source script passes the script parser's
//! chunk-header budget (32 MB, in force on every read) answers the resource
//! decline (`Error::ScriptResourceLimit`), its own class, at the contacts
//! manager's lookup door, where it answered `Error::IdentityError` ("Unable to
//! authenticate ..."). The lookup maps that read through `Error::decline_or`,
//! which before the change kept only `Error::BeefResourceLimit`, so a
//! chunk-budget decline became the door's refusal; now it keys on
//! `Error::is_decline` and keeps every decline class. A decline is not a
//! failure to authenticate. No network.
#![cfg(feature = "identity")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use bsv_rs::identity::{Contact, ContactsManager, ContactsManagerConfig};
use bsv_rs::primitives::{to_base64, PrivateKey, PublicKey};
use bsv_rs::script::LockingScript;
use bsv_rs::transaction::{Transaction, TransactionOutput};
use bsv_rs::wallet::*;
use bsv_rs::{Error, Result};

/// A contact token script of more than a million chunks: a 33-byte key push
/// then 2,100,000 single-byte opcodes, so the script parser's chunk-header
/// budget (32 MB) is reached at the decode. A real token's script is a
/// handful of chunks.
fn chunk_budget_token_script(pubkey: &PublicKey) -> Vec<u8> {
    let mut script = vec![0x21];
    script.extend_from_slice(&pubkey.to_compressed());
    script.extend(std::iter::repeat_n(0x61, 2_100_000));
    script
}

/// A wallet that answers the contacts manager's cold-cache load with an empty
/// basket (`list_outputs` with no tags) and the tagged lookup for the contact
/// being added with ONE crafted output whose source BEEF carries the oversized
/// token script. `create_hmac` answers the identity tag; no other call is
/// reached before the decode declines.
struct ContactWallet {
    beef: Vec<u8>,
    outpoint: Outpoint,
}

impl std::fmt::Debug for ContactWallet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ContactWallet").finish()
    }
}

impl ContactWallet {
    fn new() -> Self {
        let pubkey = PrivateKey::from_bytes(&[9u8; 32]).unwrap().public_key();
        let mut tx = Transaction::new();
        tx.add_output(TransactionOutput::new(
            1,
            LockingScript::from_binary(&chunk_budget_token_script(&pubkey)).unwrap(),
        ))
        .unwrap();
        let txid = tx.txid();
        Self {
            beef: tx.to_beef(true).unwrap(),
            outpoint: Outpoint::new(txid, 0),
        }
    }

    /// The crafted lookup result: one output tagged as the contact, no
    /// per-output script (the script is carried in the aggregated BEEF), a key
    /// ID in its custom instructions.
    fn tagged(&self, tag: Vec<String>) -> ListOutputsResult {
        ListOutputsResult {
            total_outputs: 1,
            beef: Some(self.beef.clone()),
            outputs: vec![WalletOutput {
                satoshis: 1,
                locking_script: None,
                spendable: true,
                custom_instructions: Some(
                    serde_json::json!({ "keyID": to_base64(&[0u8; 32]) }).to_string(),
                ),
                tags: Some(tag),
                outpoint: self.outpoint.clone(),
                labels: None,
            }],
        }
    }
}

fn unused<T>() -> Result<T> {
    Err(Error::WalletError(
        "the contacts lookup reads no such wallet call".to_string(),
    ))
}

#[async_trait::async_trait]
impl WalletInterface for ContactWallet {
    async fn create_hmac(&self, _a: CreateHmacArgs, _o: Option<&str>) -> Result<CreateHmacResult> {
        Ok(CreateHmacResult { hmac: [1u8; 32] })
    }

    async fn list_outputs(
        &self,
        args: ListOutputsArgs,
        _originator: Option<&str>,
    ) -> Result<ListOutputsResult> {
        // The cold-cache load lists the whole basket (no tags); answer it empty
        // so the load succeeds and the decline arises at the tagged lookup for
        // the contact being added.
        match args.tags {
            Some(tags) if !tags.is_empty() => Ok(self.tagged(tags)),
            _ => Ok(ListOutputsResult {
                total_outputs: 0,
                beef: None,
                outputs: Vec::new(),
            }),
        }
    }

    async fn get_public_key(
        &self,
        _a: GetPublicKeyArgs,
        _o: Option<&str>,
    ) -> Result<GetPublicKeyResult> {
        unused()
    }
    async fn encrypt(&self, _a: EncryptArgs, _o: Option<&str>) -> Result<EncryptResult> {
        unused()
    }
    async fn decrypt(&self, _a: DecryptArgs, _o: Option<&str>) -> Result<DecryptResult> {
        unused()
    }
    async fn verify_hmac(&self, _a: VerifyHmacArgs, _o: Option<&str>) -> Result<VerifyHmacResult> {
        unused()
    }
    async fn create_signature(
        &self,
        _a: CreateSignatureArgs,
        _o: Option<&str>,
    ) -> Result<CreateSignatureResult> {
        unused()
    }
    async fn verify_signature(
        &self,
        _a: VerifySignatureArgs,
        _o: Option<&str>,
    ) -> Result<VerifySignatureResult> {
        unused()
    }
    async fn reveal_counterparty_key_linkage(
        &self,
        _a: RevealCounterpartyKeyLinkageArgs,
        _o: Option<&str>,
    ) -> Result<RevealCounterpartyKeyLinkageResult> {
        unused()
    }
    async fn reveal_specific_key_linkage(
        &self,
        _a: RevealSpecificKeyLinkageArgs,
        _o: Option<&str>,
    ) -> Result<RevealSpecificKeyLinkageResult> {
        unused()
    }
    async fn create_action(
        &self,
        _a: CreateActionArgs,
        _o: Option<&str>,
    ) -> Result<CreateActionResult> {
        unused()
    }
    async fn sign_action(&self, _a: SignActionArgs, _o: Option<&str>) -> Result<SignActionResult> {
        unused()
    }
    async fn abort_action(
        &self,
        _a: AbortActionArgs,
        _o: Option<&str>,
    ) -> Result<AbortActionResult> {
        unused()
    }
    async fn list_actions(
        &self,
        _a: ListActionsArgs,
        _o: Option<&str>,
    ) -> Result<ListActionsResult> {
        unused()
    }
    async fn internalize_action(
        &self,
        _a: InternalizeActionArgs,
        _o: Option<&str>,
    ) -> Result<InternalizeActionResult> {
        unused()
    }
    async fn relinquish_output(
        &self,
        _a: RelinquishOutputArgs,
        _o: Option<&str>,
    ) -> Result<RelinquishOutputResult> {
        unused()
    }
    async fn acquire_certificate(
        &self,
        _a: AcquireCertificateArgs,
        _o: Option<&str>,
    ) -> Result<WalletCertificate> {
        unused()
    }
    async fn list_certificates(
        &self,
        _a: ListCertificatesArgs,
        _o: Option<&str>,
    ) -> Result<ListCertificatesResult> {
        unused()
    }
    async fn prove_certificate(
        &self,
        _a: ProveCertificateArgs,
        _o: Option<&str>,
    ) -> Result<ProveCertificateResult> {
        unused()
    }
    async fn relinquish_certificate(
        &self,
        _a: RelinquishCertificateArgs,
        _o: Option<&str>,
    ) -> Result<RelinquishCertificateResult> {
        unused()
    }
    async fn discover_by_identity_key(
        &self,
        _a: DiscoverByIdentityKeyArgs,
        _o: Option<&str>,
    ) -> Result<DiscoverCertificatesResult> {
        unused()
    }
    async fn discover_by_attributes(
        &self,
        _a: DiscoverByAttributesArgs,
        _o: Option<&str>,
    ) -> Result<DiscoverCertificatesResult> {
        unused()
    }
    async fn is_authenticated(&self, _o: Option<&str>) -> Result<AuthenticatedResult> {
        unused()
    }
    async fn wait_for_authentication(&self, _o: Option<&str>) -> Result<AuthenticatedResult> {
        unused()
    }
    async fn get_height(&self, _o: Option<&str>) -> Result<GetHeightResult> {
        unused()
    }
    async fn get_header_for_height(
        &self,
        _a: GetHeaderArgs,
        _o: Option<&str>,
    ) -> Result<GetHeaderResult> {
        unused()
    }
    async fn get_network(&self, _o: Option<&str>) -> Result<GetNetworkResult> {
        unused()
    }
    async fn get_version(&self, _o: Option<&str>) -> Result<GetVersionResult> {
        unused()
    }
}

/// The contacts manager's lookup of a held contact (`add_contact` over a
/// listed output) answers the chunk-budget decline as the decline, its own
/// class, under the DEFAULT config, where it answered the lookup's
/// authenticate refusal. The code before this change mapped the decline
/// through `decline_or`'s refusal, so this is red before it and green after.
#[tokio::test]
async fn a_listed_contact_past_the_chunk_budget_is_a_decline_1606() {
    let identity_key = PrivateKey::from_bytes(&[3u8; 32])
        .unwrap()
        .public_key()
        .to_hex();
    let manager = ContactsManager::new(ContactWallet::new(), ContactsManagerConfig::default());

    let got = manager
        .add_contact(Contact::new("Alice", identity_key))
        .await;
    assert!(
        matches!(got, Err(Error::ScriptResourceLimit(_))),
        "a contact token script past the chunk budget is a decline, not an \
         authenticate refusal: {got:?}"
    );
}
