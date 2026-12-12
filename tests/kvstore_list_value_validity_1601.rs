//! The local convenience listing holds each value to the validity rule the
//! single-key read holds (`ts-stack@edf6e03` `LocalKVStore.ts:366,368`,
//! `kvStoreTokenValidation.ts:49-54`: `validateKVStoreValue(toUTF8Strict(..))`,
//! strict UTF-8 text of 1 byte to 1 MiB). The reference has no listing door;
//! its only read door (`get`) refuses such a value, and so does this crate's
//! single-key read. The listing skips an output whose value it refuses, as it
//! already skips one whose script, fields or key it cannot read.
#![cfg(feature = "kvstore")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use bsv_rs::kvstore::{KVStoreConfig, LocalKVStore};
use bsv_rs::primitives::{PrivateKey, PublicKey};
use bsv_rs::script::templates::{LockPosition, PushDrop};
use bsv_rs::script::LockingScript;
use bsv_rs::transaction::{BeefParseBudget, Transaction, TransactionOutput, Txid};
use bsv_rs::wallet::*;
use bsv_rs::{Error, Result};

/// The store's own token: a two-field lock-before PushDrop carrying the value
/// then the signature, the shape `create_locking_script` writes (one value
/// field with the signature appended) and the single-key read reads. The key
/// is the output's tag, not a token field; the listing does not verify the
/// signature, so a fixed placeholder stands for it. Built by this crate's own
/// `PushDrop` writer so it reads back as the listing reads a stored token.
fn token_script(value: Vec<u8>, pubkey: &PublicKey) -> Vec<u8> {
    let fields = vec![value, vec![0x30, 0x06]];
    PushDrop::new(pubkey.clone(), fields)
        .with_position(LockPosition::Before)
        .lock()
        .to_binary()
}

/// A wallet that answers `list_outputs` with a fixed set of crafted token
/// outputs and `get_public_key` with one identity key; no listing door reads
/// anything else from it.
struct ListingWallet {
    pubkey: PublicKey,
    outputs: Vec<WalletOutput>,
    beef: Option<Vec<u8>>,
}

impl std::fmt::Debug for ListingWallet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ListingWallet").finish()
    }
}

impl ListingWallet {
    /// One token output per `(key, value)`, each a distinct outpoint.
    fn new(entries: &[(&str, Vec<u8>)]) -> Self {
        let pubkey = PrivateKey::from_bytes(&[7u8; 32]).unwrap().public_key();
        let outputs = entries
            .iter()
            .enumerate()
            .map(|(index, (key, value))| WalletOutput {
                satoshis: 1,
                locking_script: Some(token_script(value.clone(), &pubkey)),
                spendable: true,
                custom_instructions: None,
                tags: Some(vec![(*key).to_string()]),
                outpoint: Outpoint::new(Txid::from_wire_bytes([index as u8 + 1; 32]), 0),
                labels: None,
            })
            .collect();
        Self {
            pubkey,
            outputs,
            beef: None,
        }
    }

    /// A wallet answering a crafted output set and a BEEF, as a wallet answering
    /// `include: entire transactions` answers: no per-output locking script, the
    /// script carried in the aggregated BEEF.
    fn with_beef(pubkey: PublicKey, outputs: Vec<WalletOutput>, beef: Option<Vec<u8>>) -> Self {
        Self {
            pubkey,
            outputs,
            beef,
        }
    }
}

fn unused<T>() -> Result<T> {
    Err(Error::WalletError(
        "the listing reads no such wallet call".to_string(),
    ))
}

#[async_trait::async_trait]
impl WalletInterface for ListingWallet {
    async fn get_public_key(
        &self,
        _args: GetPublicKeyArgs,
        _originator: Option<&str>,
    ) -> Result<GetPublicKeyResult> {
        Ok(GetPublicKeyResult {
            public_key: bsv_rs::primitives::to_hex(&self.pubkey.to_compressed()),
        })
    }

    async fn list_outputs(
        &self,
        _args: ListOutputsArgs,
        _originator: Option<&str>,
    ) -> Result<ListOutputsResult> {
        Ok(ListOutputsResult {
            total_outputs: self.outputs.len() as u64,
            beef: self.beef.clone(),
            outputs: self.outputs.clone(),
        })
    }

    async fn encrypt(&self, _a: EncryptArgs, _o: Option<&str>) -> Result<EncryptResult> {
        unused()
    }
    async fn decrypt(&self, _a: DecryptArgs, _o: Option<&str>) -> Result<DecryptResult> {
        unused()
    }
    async fn create_hmac(&self, _a: CreateHmacArgs, _o: Option<&str>) -> Result<CreateHmacResult> {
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

/// `list`/`keys` return only the output whose value is valid UTF-8 text in
/// bounds; a value empty once its leading byte-order mark is dropped, a value
/// that is not UTF-8 and one over 1 MiB are skipped, as the single-key read
/// refuses them. The code before this change read a five- or six-field token
/// the store never writes, so it listed none of these store-shaped tokens;
/// where it could read a value it kept an empty or over-long one.
#[tokio::test]
async fn a_list_value_that_is_not_valid_text_in_bounds_is_skipped_1601() {
    let entries: Vec<(&str, Vec<u8>)> = vec![
        ("ok", b"hello".to_vec()),
        ("bad_utf8", vec![0xff, 0xfe]),
        ("big", vec![b'a'; 1024 * 1024 + 1]),
        // Empty once the one leading byte-order mark is dropped: refused for an
        // invalid length, as the single-key read refuses it.
        ("mark_only", b"\xef\xbb\xbf".to_vec()),
    ];
    let wallet = ListingWallet::new(&entries);
    let store = LocalKVStore::new(wallet, KVStoreConfig::default().with_encrypt(false)).unwrap();

    let listed = store.list(None).await.unwrap();
    assert_eq!(listed.len(), 1, "only the valid value lists");
    assert_eq!(listed[0].key, "ok");
    assert_eq!(listed[0].value, "hello");

    let keys = store.keys().await.unwrap();
    assert_eq!(keys, vec!["ok".to_string()]);
}

/// A value stored in the store's own two-field token (the value then the
/// signature, the key the output's one tag) is listed, with its key and
/// value. The code before this change read a five- or six-field token the
/// store never writes, so `list` and `keys` returned nothing for a stored
/// value.
#[tokio::test]
async fn a_value_set_through_the_store_is_listed_1601() {
    let entries: Vec<(&str, Vec<u8>)> = vec![("k", b"v".to_vec())];
    let wallet = ListingWallet::new(&entries);
    let store = LocalKVStore::new(wallet, KVStoreConfig::default().with_encrypt(false)).unwrap();

    let keys = store.keys().await.unwrap();
    assert_eq!(keys, vec!["k".to_string()]);

    let listed = store.list(None).await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].key, "k");
    assert_eq!(listed[0].value, "v");
}

/// The listing asks for entire transactions, so a wallet answering that form
/// sends no per-output locking script: the script is carried in the aggregated
/// BEEF, where the single-key read already reads it. The listing reads it from
/// the BEEF when the per-output script is absent and lists the value. The code
/// before this change required the per-output script, so it listed nothing from
/// such a wallet.
#[tokio::test]
async fn a_value_listed_without_a_locking_script_is_read_from_the_beef_1601() {
    let pubkey = PrivateKey::from_bytes(&[7u8; 32]).unwrap().public_key();
    // A transaction whose output 0 is the store's own token, and a BEEF holding
    // it, built by this crate's own writer.
    let mut tx = Transaction::new();
    tx.add_output(TransactionOutput::new(
        1,
        LockingScript::from_binary(&token_script(b"v".to_vec(), &pubkey)).unwrap(),
    ))
    .unwrap();
    let txid = tx.txid();
    let beef = tx.to_beef(true).unwrap();

    let output = WalletOutput {
        satoshis: 1,
        locking_script: None,
        spendable: true,
        custom_instructions: None,
        tags: Some(vec!["k".to_string()]),
        outpoint: Outpoint::new(txid, 0),
        labels: None,
    };
    let wallet = ListingWallet::with_beef(pubkey, vec![output], Some(beef));
    let store = LocalKVStore::new(wallet, KVStoreConfig::default().with_encrypt(false)).unwrap();

    let keys = store.keys().await.unwrap();
    assert_eq!(keys, vec!["k".to_string()]);

    let listed = store.list(None).await.unwrap();
    assert_eq!(
        listed.len(),
        1,
        "the value lists, its script read from the BEEF"
    );
    assert_eq!(listed[0].key, "k");
    assert_eq!(listed[0].value, "v");
}

/// The listing's accept/reject over a family of values equals an independent
/// restatement of the reference's read-door rule (non-empty valid UTF-8 of at
/// most 1 MiB), proving the convenience door now holds the rule the single-key
/// read holds. The oracle shares no code with the listing path.
#[tokio::test]
async fn the_listing_accepts_a_value_iff_the_read_rule_accepts_it_1601() {
    let shapes: Vec<(&str, Vec<u8>)> = vec![
        ("one", b"x".to_vec()),
        ("ascii", b"plain text".to_vec()),
        ("utf8", "\u{00e9}\u{6c49}\u{1f600}".to_string().into_bytes()),
        ("lone", vec![0xff]),
        ("bad_seq", vec![0xc3, 0x28]),
        ("surrogate", vec![0xed, 0xa0, 0x80]),
        // A leading byte-order mark alone (dropped, then refused as empty), one
        // before a byte (read without it) and two before a byte (one dropped).
        ("mark_alone", b"\xef\xbb\xbf".to_vec()),
        ("mark_then_a", b"\xef\xbb\xbfa".to_vec()),
        ("two_marks_then_a", b"\xef\xbb\xbf\xef\xbb\xbfa".to_vec()),
        ("at_bound", vec![b'b'; 1024 * 1024]),
        ("over_bound", vec![b'b'; 1024 * 1024 + 1]),
    ];
    // Independent oracle: no kvstore code, just std. One leading byte-order
    // mark is dropped before the length is measured, as the decoder drops it.
    let oracle = |bytes: &[u8]| -> Option<String> {
        let text = std::str::from_utf8(bytes).ok()?;
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        (!text.is_empty() && text.len() <= 1024 * 1024).then(|| text.to_owned())
    };

    let wallet = ListingWallet::new(&shapes);
    let store = LocalKVStore::new(wallet, KVStoreConfig::default().with_encrypt(false)).unwrap();
    let listed = store.list(None).await.unwrap();

    let expected: Vec<(String, String)> = shapes
        .iter()
        .filter_map(|(key, bytes)| oracle(bytes).map(|text| ((*key).to_string(), text)))
        .collect();
    let got: Vec<(String, String)> = listed
        .iter()
        .map(|entry| (entry.key.clone(), entry.value.clone()))
        .collect();
    assert_eq!(got, expected);
}

/// A parse-budget decline of the listing's aggregated BEEF is the listing's
/// error, not a missing entry. The listing reads one aggregated BEEF for the
/// whole answer; a wallet answering entire transactions carries every
/// script-less output's script there, so a decline reading that BEEF leaves no
/// script-less output readable. The single-key read answers such a decline
/// (it keeps it, never a missing or corrupted value), and the listing answers
/// it too. Both decline forms the configured budget can reach are pinned:
/// `BeefResourceLimit` (an absolute per-parse budget) and
/// `BeefElementResourceLimit` (a proportional per-element budget). The code
/// before this change skipped the BEEF on either decline and answered
/// `Ok` with the value missing.
#[tokio::test]
async fn a_listing_whose_beef_exceeds_the_parse_budget_answers_the_decline_1601() {
    let pubkey = PrivateKey::from_bytes(&[7u8; 32]).unwrap().public_key();
    // A transaction whose output 0 is the store's own token, and a BEEF holding
    // it, built by this crate's own writer. The listed output carries no script
    // of its own, so the listing must read the BEEF to read the token.
    let mut tx = Transaction::new();
    tx.add_output(TransactionOutput::new(
        1,
        LockingScript::from_binary(&token_script(b"v".to_vec(), &pubkey)).unwrap(),
    ))
    .unwrap();
    let txid = tx.txid();
    let beef = tx.to_beef(true).unwrap();

    // A budget of each form, each small enough to decline any non-empty BEEF,
    // and the decline each reaches.
    let budgets = [
        BeefParseBudget::per_parse_bytes(Some(1)),
        BeefParseBudget::per_element_overhead_multiple(0),
    ];
    for budget in budgets {
        let output = WalletOutput {
            satoshis: 1,
            locking_script: None,
            spendable: true,
            custom_instructions: None,
            tags: Some(vec!["k".to_string()]),
            outpoint: Outpoint::new(txid, 0),
            labels: None,
        };
        let wallet = ListingWallet::with_beef(pubkey.clone(), vec![output], Some(beef.clone()));
        let store = LocalKVStore::new(
            wallet,
            KVStoreConfig::default()
                .with_encrypt(false)
                .with_beef_parse_budget(budget),
        )
        .unwrap();

        let err = store.list(None).await.unwrap_err();
        assert!(
            err.is_decline(),
            "a parse-budget decline is the listing's error, got {err:?}"
        );
    }
}

/// A token script of more than a million chunks: a 33-byte key push then
/// 2,100,000 single-byte opcodes, so the script parser's chunk-header budget
/// (32 MB, in force on every read, no opt-in budget set) is reached at the
/// decode. A real token's script is a handful of chunks.
fn chunk_budget_token_script(pubkey: &PublicKey) -> Vec<u8> {
    let mut script = vec![0x21];
    script.extend_from_slice(&pubkey.to_compressed());
    script.extend(std::iter::repeat_n(0x61, 2_100_000));
    script
}

/// The single-key read of a listed token whose source script passes the script
/// parser's chunk budget answers the resource decline (`ScriptResourceLimit`),
/// its own class, under the DEFAULT config, where it answered
/// `KvStoreLocalError` asking for the output to be relinquished: a decline is
/// not a corrupt output. No opt-in `BeefParseBudget` is set. The code before
/// this change mapped the decline through the door's refusal
/// (`decline_or` kept only `BeefResourceLimit`), so this is red before it
/// and green after.
#[tokio::test]
async fn a_listed_token_past_the_chunk_budget_is_a_decline_at_get_1606() {
    let pubkey = PrivateKey::from_bytes(&[7u8; 32]).unwrap().public_key();
    // A transaction whose output 0 is the oversized token, and a BEEF holding
    // it, built by this crate's own writer. The listed output carries no
    // script of its own, so the read reads the BEEF to read the token.
    let mut tx = Transaction::new();
    tx.add_output(TransactionOutput::new(
        1,
        LockingScript::from_binary(&chunk_budget_token_script(&pubkey)).unwrap(),
    ))
    .unwrap();
    let txid = tx.txid();
    let beef = tx.to_beef(true).unwrap();

    let output = WalletOutput {
        satoshis: 1,
        locking_script: None,
        spendable: true,
        custom_instructions: None,
        tags: Some(vec!["k".to_string()]),
        outpoint: Outpoint::new(txid, 0),
        labels: None,
    };
    let wallet = ListingWallet::with_beef(pubkey, vec![output], Some(beef));
    let store = LocalKVStore::new(wallet, KVStoreConfig::default()).unwrap();

    let got = store.get_entry("k", None).await;
    assert!(
        matches!(got, Err(Error::ScriptResourceLimit(_))),
        "a token script past the chunk budget is a decline at get, not a \
         corrupt-output refusal: {got:?}"
    );
}
