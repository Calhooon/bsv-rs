//! #544, site 1: the contacts manager's token and record are the reference's
//! (`ts-stack@edf6e03` `packages/sdk/src/identity/ContactsManager.ts`; the
//! keeper's words of 2026-10-31 09:1xZ): the token the signed two-field
//! PushDrop `#encryptAndLock` writes (`:748-772`), read through
//! `#authenticateContactScript` (`:431-466`: exactly two fields, the bounds,
//! the canonical five chunks, the lock the wallet's key for the key ID, the
//! signature over the ciphertext), the plaintext `validateContact`'s record
//! (`:171-198`: the seven display fields and an optional `metadata`, any other
//! member refused). Against `tests/vectors/token_envelope_544.json`, recorded
//! by `tests/support/token_envelope_544.mjs` under Node v22.18.0: the
//! reference's own token read here, nine one-change tokens dropped as the
//! reference drops them, the reference's verdicts on this crate's base and tip
//! tokens, and `saveContact`'s refusals before any wallet call.
//!
//! Hermetic: the counting wallet of #318 (`tests/support/identity_reveal_wallet.rs`),
//! a `ProtoWallet` of the scalar 9 in process; no network, no port.
#![cfg(feature = "identity")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code: a failed unwrap is the test failing

#[path = "support/identity_reveal_wallet.rs"]
mod identity_reveal_wallet;

use bsv_rs::identity::{Contact, ContactsManager, ContactsManagerConfig};
use bsv_rs::primitives::{from_hex, to_hex};
use bsv_rs::script::templates::PushDrop;
use bsv_rs::script::LockingScript;
use bsv_rs::wallet::{
    Counterparty, DecryptArgs, ListOutputsResult, Outpoint, Protocol, SecurityLevel,
    VerifySignatureArgs, WalletInterface, WalletOutput,
};
use bsv_rs::wallet::{DecryptResult, GetPublicKeyArgs, GetPublicKeyResult, ListOutputsArgs};
use bsv_rs::wallet::{ProtoWallet, VerifySignatureResult};
use bsv_rs::Error;
use identity_reveal_wallet::Counting;
use serde_json::Value;

fn vector() -> Value {
    let text = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/vectors/token_envelope_544.json"
    ))
    .unwrap();
    serde_json::from_str(&text).unwrap()
}

/// The contacts manager over the `ProtoWallet` of 9, listing `script` with
/// `instructions`, its contacts loaded.
async fn loaded(script: &str, instructions: &str) -> Vec<Contact> {
    let wallet = Counting::answering_contacts(9);
    *wallet.listed.lock().unwrap() = Some(ListOutputsResult {
        total_outputs: 1,
        beef: None,
        outputs: vec![WalletOutput {
            outpoint: Outpoint::from_string(&format!("{}.0", "22".repeat(32))).unwrap(),
            satoshis: 1,
            locking_script: Some(from_hex(script).unwrap()),
            spendable: true,
            tags: None,
            labels: None,
            custom_instructions: Some(instructions.into()),
        }],
    });
    let manager = ContactsManager::new(wallet, ContactsManagerConfig::default());
    manager.list_contacts_with_refresh(true).await.unwrap()
}

/// The vector's contact and metadata as this crate's `Contact`.
fn contact(v: &Value) -> Contact {
    let plaintext: Value =
        serde_json::from_str(v["contacts"]["write"]["plaintext"].as_str().unwrap()).unwrap();
    Contact::new(
        plaintext["name"].as_str().unwrap(),
        plaintext["identityKey"].as_str().unwrap(),
    )
    .with_avatar_url(plaintext["avatarURL"].as_str().unwrap())
    .with_added_at(1_700_000_000_000)
    .with_notes(plaintext["metadata"]["notes"].as_str().unwrap())
    .with_tags([plaintext["metadata"]["tags"][0].as_str().unwrap()])
}

/// The token this crate writes for the vector's contact, nothing listed.
async fn written(v: &Value) -> (String, Vec<u8>) {
    let wallet = Counting::answering_contacts(9);
    let manager = ContactsManager::new(wallet.clone(), ContactsManagerConfig::default());
    manager.add_contact(contact(v)).await.unwrap();
    let created = wallet.created.lock().unwrap().clone().unwrap();
    let output = created.outputs.unwrap().remove(0);
    let instructions: Value =
        serde_json::from_str(output.custom_instructions.as_deref().unwrap()).unwrap();
    (
        instructions["keyID"].as_str().unwrap().into(),
        output.locking_script,
    )
}

#[tokio::test]
async fn the_reference_contact_token_is_authenticated_and_read_here_544() {
    let v = vector();
    let write = &v["contacts"]["write"];
    assert_eq!(
        write["fields"], 2,
        "the reference's token carries its signature"
    );
    let read = loaded(
        write["locking_script"].as_str().unwrap(),
        write["custom_instructions"].as_str().unwrap(),
    )
    .await;
    assert_eq!(read.len(), 1);
    let expected = contact(&v);
    assert_eq!(read[0].identity_key, expected.identity_key);
    assert_eq!(read[0].name, expected.name);
    // The reference's spellings: `avatarURL`, and `notes` and `tags` in
    // `metadata`; the saved-at time is not in the token.
    assert_eq!(read[0].avatar_url, expected.avatar_url);
    assert_eq!(read[0].notes, expected.notes);
    assert_eq!(read[0].tags, expected.tags);
    assert_eq!(read[0].metadata, None);
    assert_eq!(read[0].added_at, 0);
}

#[tokio::test]
async fn a_changed_contact_token_is_dropped_as_the_reference_drops_it_544() {
    let v = vector();
    let instructions = v["contacts"]["write"]["custom_instructions"]
        .as_str()
        .unwrap();
    let changed = v["contacts"]["changed"].as_array().unwrap();
    assert_eq!(changed.len(), 9);
    for case in changed {
        assert_eq!(
            case["read_back"]["contacts"],
            serde_json::json!([]),
            "{}",
            case["name"]
        );
        assert_eq!(
            loaded(case["locking_script"].as_str().unwrap(), instructions)
                .await
                .len(),
            0,
            "{}: dropped by the reference with {}",
            case["name"],
            case["read_back"]["dropped"][0]
        );
    }
    // A key ID that is not base64 of 32 bytes (`#readKeyID`, `:414-429`).
    let bad = &v["contacts"]["bad_key_id"];
    assert_eq!(bad["contacts"], serde_json::json!([]));
    let script = v["contacts"]["write"]["locking_script"].as_str().unwrap();
    let instructions = serde_json::json!({ "keyID": "not base64" }).to_string();
    assert!(loaded(script, &instructions).await.is_empty());
}

#[tokio::test]
async fn this_crates_contact_token_is_read_by_the_reference_544() {
    let v = vector();
    let crate_tokens = &v["contacts"]["crate"];
    // Base: one field, dropped by the reference before it decrypts.
    assert_eq!(crate_tokens["base"]["fields"], 1);
    assert_eq!(
        crate_tokens["base"]["read_back"]["dropped"][0],
        "Invalid contact PushDrop field count"
    );
    // Tip: the reference authenticates, decrypts and validates it.
    let tip = &crate_tokens["tip"];
    assert_eq!(tip["fields"], 2);
    assert_eq!(tip["read_back"]["dropped"], serde_json::json!([]));
    let read = &tip["read_back"]["contacts"][0];
    let expected = contact(&v);
    assert_eq!(read["identityKey"], expected.identity_key.as_str());
    assert_eq!(read["avatarURL"], expected.avatar_url.as_deref().unwrap());
    assert_eq!(
        read["metadata"]["notes"],
        expected.notes.as_deref().unwrap()
    );
    assert_eq!(read["metadata"]["tags"][0], expected.tags[0].as_str());
    assert!(read.get("addedAt").is_none());

    // And the token this crate writes now is that shape: two fields, the
    // signature the wallet's over the ciphertext, the plaintext the record.
    let (key_id, script) = written(&v).await;
    let token = PushDrop::decode(&LockingScript::from_binary(&script).unwrap()).unwrap();
    assert_eq!(token.fields.len(), 2, "{}", to_hex(&script));
    let protocol = Protocol::new(SecurityLevel::Counterparty, "contact");
    let wallet = Counting::answering_contacts(9);
    let verified = WalletInterface::verify_signature(
        &wallet,
        VerifySignatureArgs {
            data: Some(token.fields[0].clone()),
            signature: token.fields[1].clone(),
            protocol_id: protocol.clone(),
            key_id: key_id.clone(),
            counterparty: Some(Counterparty::Self_),
            ..Default::default()
        },
        None,
    )
    .await
    .unwrap();
    assert!(verified.valid);
    let plaintext = WalletInterface::decrypt(
        &wallet,
        DecryptArgs {
            ciphertext: token.fields[0].clone(),
            protocol_id: protocol,
            key_id,
            counterparty: Some(Counterparty::Self_),
            ..Default::default()
        },
        None,
    )
    .await
    .unwrap()
    .plaintext;
    let record: Value = serde_json::from_slice(&plaintext).unwrap();
    let mut members: Vec<&str> = record
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    members.sort_unstable();
    assert_eq!(
        members,
        [
            "abbreviatedKey",
            "avatarURL",
            "badgeClickURL",
            "badgeIconURL",
            "badgeLabel",
            "identityKey",
            "metadata",
            "name"
        ]
    );
}

#[tokio::test]
async fn the_writer_refuses_a_record_the_reference_refuses_544() {
    let v = vector();
    let refusals = v["contacts"]["save_refusals"].as_array().unwrap();
    assert_eq!(refusals.len(), 5);
    for case in refusals {
        assert_eq!(case["wallet_called"], false, "{}", case["name"]);
        let mut record = contact(&v);
        record.notes = None;
        record.tags = Vec::new();
        let given = &case["contact"];
        record.name = given["name"].as_str().unwrap().into();
        record.identity_key = given["identityKey"].as_str().unwrap().into();
        record.avatar_url = Some(given["avatarURL"].as_str().unwrap().into());
        record.metadata = (!case["metadata"].is_null()).then(|| case["metadata"].clone());
        let wallet = Counting::answering_contacts(9);
        let manager = ContactsManager::new(wallet.clone(), ContactsManagerConfig::default());
        let refused = manager.add_contact(record).await.unwrap_err();
        assert_eq!(
            refused,
            Error::IdentityError(case["words"].as_str().unwrap().into()),
            "{}",
            case["name"]
        );
        assert!(
            wallet.calls().is_empty(),
            "{}: {:?}",
            case["name"],
            wallet.calls()
        );
    }
}

/// The recorder's input: this crate's contact token for the vector's
/// contact and its SHIP and SLAP advertisements, written to `$TOKENS_544_OUT`.
#[tokio::test]
#[ignore = "recorder: writes this crate's tokens for token_envelope_544.mjs"]
async fn record_this_crates_tokens_544() {
    let v = vector();
    let (key_id, script) = written(&v).await;
    let mut scalar = [0u8; 32];
    scalar[31] = 9;
    let root = bsv_rs::primitives::PrivateKey::from_bytes(&scalar).unwrap();
    let advert = |protocol, domain, name| {
        to_hex(
            &bsv_rs::overlay::create_signed_overlay_admin_token(&root, protocol, domain, name)
                .to_binary(),
        )
    };
    let record = serde_json::json!({
        "contacts": { "key_id": key_id, "locking_script": to_hex(&script) },
        "overlay_ship": advert(bsv_rs::overlay::Protocol::Ship, "https://ship.example", "tm_test"),
        "overlay_slap": advert(bsv_rs::overlay::Protocol::Slap, "https://slap.example", "ls_test"),
    });
    std::fs::write(
        std::env::var("TOKENS_544_OUT").unwrap(),
        serde_json::to_string_pretty(&record).unwrap(),
    )
    .unwrap();
}

// ---------------------------------------------------------------------------
// #705: the bounds and the wallet requests of the listed token's read
// (`#authenticateContactScript`, `ContactsManager.ts:431-466`; `bytes`,
// `:200-216`; `#parseContactPlaintext`, `:468-472`) and of the record's
// validator (`validateContact`, `:171-198`; `sanitizeJsonValue`, `:129-159`),
// each at its edge. The reads go through a wallet that answers every
// signature valid and every decryption with one plaintext, so a token is
// kept or dropped by the manager's own checks alone.
// ---------------------------------------------------------------------------

/// The generator, a canonical compressed key for a record's `identityKey`.
const G: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

/// The wallet requests of one read: each call's name and the counterparty it
/// named.
type Asked = Vec<(&'static str, Option<Counterparty>)>;

/// A wallet of the scalar 9 under the manager's read: listOutputs answers
/// `listed`, verifySignature answers valid without looking, decrypt answers
/// `plaintext`, getPublicKey is the `ProtoWallet`'s; the counterparty of each
/// of the three requests is kept by the call's name.
#[derive(Clone)]
struct Scripted {
    inner: std::sync::Arc<ProtoWallet>,
    listed: ListOutputsResult,
    plaintext: Vec<u8>,
    asked: std::sync::Arc<std::sync::Mutex<Asked>>,
}

impl Scripted {
    fn note(&self, call: &'static str, counterparty: Option<&Counterparty>) {
        self.asked
            .lock()
            .unwrap()
            .push((call, counterparty.cloned()));
    }
}

macro_rules! scripted {
    ($(($method:ident, $args:ty, $result:ty)),* $(,)?; $(($bare:ident, $answer:ty)),* $(,)?) => {
        #[async_trait::async_trait]
        impl WalletInterface for Scripted {
            $(async fn $method(&self, args: $args, o: Option<&str>) -> bsv_rs::Result<$result> {
                WalletInterface::$method(&*self.inner, args, o).await
            })*
            $(async fn $bare(&self, o: Option<&str>) -> bsv_rs::Result<$answer> {
                WalletInterface::$bare(&*self.inner, o).await
            })*
            async fn list_outputs(
                &self,
                _: ListOutputsArgs,
                _: Option<&str>,
            ) -> bsv_rs::Result<ListOutputsResult> {
                Ok(self.listed.clone())
            }
            async fn get_public_key(
                &self,
                args: GetPublicKeyArgs,
                o: Option<&str>,
            ) -> bsv_rs::Result<GetPublicKeyResult> {
                self.note("get_public_key", args.counterparty.as_ref());
                WalletInterface::get_public_key(&*self.inner, args, o).await
            }
            async fn verify_signature(
                &self,
                args: VerifySignatureArgs,
                _: Option<&str>,
            ) -> bsv_rs::Result<VerifySignatureResult> {
                self.note("verify_signature", args.counterparty.as_ref());
                Ok(VerifySignatureResult { valid: true })
            }
            async fn decrypt(
                &self,
                args: DecryptArgs,
                _: Option<&str>,
            ) -> bsv_rs::Result<DecryptResult> {
                self.note("decrypt", args.counterparty.as_ref());
                Ok(DecryptResult {
                    plaintext: self.plaintext.clone(),
                })
            }
        }
    };
}

scripted! {
    (encrypt, bsv_rs::wallet::EncryptArgs, bsv_rs::wallet::EncryptResult),
    (create_hmac, bsv_rs::wallet::CreateHmacArgs, bsv_rs::wallet::CreateHmacResult),
    (verify_hmac, bsv_rs::wallet::VerifyHmacArgs, bsv_rs::wallet::VerifyHmacResult),
    (create_signature, bsv_rs::wallet::CreateSignatureArgs, bsv_rs::wallet::CreateSignatureResult),
    (reveal_counterparty_key_linkage, bsv_rs::wallet::WalletRevealCounterpartyArgs, bsv_rs::wallet::RevealCounterpartyKeyLinkageResult),
    (reveal_specific_key_linkage, bsv_rs::wallet::WalletRevealSpecificArgs, bsv_rs::wallet::RevealSpecificKeyLinkageResult),
    (create_action, bsv_rs::wallet::CreateActionArgs, bsv_rs::wallet::CreateActionResult),
    (sign_action, bsv_rs::wallet::SignActionArgs, bsv_rs::wallet::SignActionResult),
    (abort_action, bsv_rs::wallet::AbortActionArgs, bsv_rs::wallet::AbortActionResult),
    (list_actions, bsv_rs::wallet::ListActionsArgs, bsv_rs::wallet::ListActionsResult),
    (internalize_action, bsv_rs::wallet::InternalizeActionArgs, bsv_rs::wallet::InternalizeActionResult),
    (relinquish_output, bsv_rs::wallet::RelinquishOutputArgs, bsv_rs::wallet::RelinquishOutputResult),
    (acquire_certificate, bsv_rs::wallet::AcquireCertificateArgs, bsv_rs::wallet::WalletCertificate),
    (list_certificates, bsv_rs::wallet::ListCertificatesArgs, bsv_rs::wallet::ListCertificatesResult),
    (prove_certificate, bsv_rs::wallet::ProveCertificateArgs, bsv_rs::wallet::ProveCertificateResult),
    (relinquish_certificate, bsv_rs::wallet::RelinquishCertificateArgs, bsv_rs::wallet::RelinquishCertificateResult),
    (discover_by_identity_key, bsv_rs::wallet::DiscoverByIdentityKeyArgs, bsv_rs::wallet::DiscoverCertificatesResult),
    (discover_by_attributes, bsv_rs::wallet::DiscoverByAttributesArgs, bsv_rs::wallet::DiscoverCertificatesResult),
    (get_header_for_height, bsv_rs::wallet::GetHeaderArgs, bsv_rs::wallet::GetHeaderResult);
    (is_authenticated, bsv_rs::wallet::AuthenticatedResult),
    (wait_for_authentication, bsv_rs::wallet::AuthenticatedResult),
    (get_height, bsv_rs::wallet::GetHeightResult),
    (get_network, bsv_rs::wallet::GetNetworkResult),
    (get_version, bsv_rs::wallet::GetVersionResult),
}

/// A push of `data` under `opcode`, with the length bytes that opcode takes.
fn push_under(opcode: u8, data: &[u8]) -> Vec<u8> {
    let mut out = vec![opcode];
    match opcode {
        0x4c => out.push(u8::try_from(data.len()).unwrap()),
        0x4d => out.extend(u16::try_from(data.len()).unwrap().to_le_bytes()),
        0x4e => out.extend(u32::try_from(data.len()).unwrap().to_le_bytes()),
        _ => assert_eq!(usize::from(opcode), data.len()),
    }
    out.extend(data);
    out
}

/// The minimal push of `data`, the one the canonical script carries.
fn push(data: &[u8]) -> Vec<u8> {
    let opcode = match data.len() {
        0..=75 => u8::try_from(data.len()).unwrap(),
        76..=0xff => 0x4c,
        0x100..=0xffff => 0x4d,
        _ => 0x4e,
    };
    push_under(opcode, data)
}

/// The record `validateContact` takes with every optional text empty.
fn plain_record() -> String {
    serde_json::json!({
        "name": "Ada", "avatarURL": "", "abbreviatedKey": "", "identityKey": G,
        "badgeIconURL": "", "badgeLabel": "", "badgeClickURL": "",
    })
    .to_string()
}

/// The contacts read from one listed token: the wallet's key for the key ID,
/// `OP_CHECKSIG`, the two pushes as given, `OP_2DROP`; every signature
/// answered valid and the decryption answered with `plaintext`. With them,
/// the counterparty of each wallet request the read made.
async fn read_token(
    ciphertext_push: Vec<u8>,
    signature_push: Vec<u8>,
    plaintext: &[u8],
) -> (Vec<Contact>, Asked) {
    let mut scalar = [0u8; 32];
    scalar[31] = 9;
    let root = bsv_rs::primitives::PrivateKey::from_bytes(&scalar).unwrap();
    let inner = ProtoWallet::new(Some(root));
    let key_id = bsv_rs::primitives::to_base64(&[7u8; 32]);
    let key = WalletInterface::get_public_key(
        &inner,
        GetPublicKeyArgs {
            protocol_id: Some(Protocol::new(SecurityLevel::Counterparty, "contact")),
            key_id: Some(key_id.clone()),
            counterparty: Some(Counterparty::Self_),
            ..Default::default()
        },
        None,
    )
    .await
    .unwrap();
    let mut script = push(&from_hex(&key.public_key).unwrap());
    script.push(0xac);
    script.extend(ciphertext_push);
    script.extend(signature_push);
    script.push(0x6d);
    let wallet = Scripted {
        inner: std::sync::Arc::new(inner),
        listed: ListOutputsResult {
            total_outputs: 1,
            beef: None,
            outputs: vec![WalletOutput {
                outpoint: Outpoint::from_string(&format!("{}.0", "22".repeat(32))).unwrap(),
                satoshis: 1,
                locking_script: Some(script),
                spendable: true,
                tags: None,
                labels: None,
                custom_instructions: Some(serde_json::json!({ "keyID": key_id }).to_string()),
            }],
        },
        plaintext: plaintext.to_vec(),
        asked: std::sync::Arc::default(),
    };
    let manager = ContactsManager::new(wallet.clone(), ContactsManagerConfig::default());
    let contacts = manager.list_contacts_with_refresh(true).await.unwrap();
    let asked = wallet.asked.lock().unwrap().clone();
    (contacts, asked)
}

#[tokio::test]
async fn a_listed_token_is_read_by_three_wallet_requests_each_naming_self_705() {
    // `counterparty: 'self'` at the key, the signature and the decryption
    // (`ContactsManager.ts:447-463`, `:494-501`).
    let (contacts, asked) = read_token(
        push(&[0x61; 40]),
        push(&[0x30; 72]),
        plain_record().as_bytes(),
    )
    .await;
    assert_eq!(contacts.len(), 1);
    assert_eq!(contacts[0].name, "Ada");
    let own = Some(Counterparty::Self_);
    assert_eq!(
        asked,
        [
            ("get_public_key", own.clone()),
            ("verify_signature", own.clone()),
            ("decrypt", own)
        ]
    );
}

#[tokio::test]
async fn a_contact_token_field_is_held_to_its_byte_bounds_at_each_edge_705() {
    // `bytes(fields[1], 'contact signature', 8, 80)` (`:440`): 7 and 81 are
    // dropped, 8 and 80 read; the ciphertext is one byte, its lower edge
    // (`bytes(fields[0], 'contact ciphertext', 1, ..)`, `:439`).
    let record = plain_record();
    for (length, kept) in [(7, 0), (8, 1), (80, 1), (81, 0)] {
        let signature = vec![0x30; length];
        let (contacts, _) = read_token(push(&[0x61]), push(&signature), record.as_bytes()).await;
        assert_eq!(contacts.len(), kept, "a signature of {length} bytes");
    }
    // A ciphertext of no bytes (an empty `OP_PUSHDATA1`; `OP_0` reads as the
    // one byte `00`, `PushDrop.ts:99-109`) is below the lower edge, and no
    // canonical push either: dropped.
    let empty = push_under(0x4c, &[]);
    let (contacts, _) = read_token(empty, push(&[0x30; 72]), record.as_bytes()).await;
    assert_eq!(contacts.len(), 0, "an empty ciphertext");
}

#[tokio::test]
async fn a_contact_token_with_a_field_pushed_past_its_minimal_opcode_is_dropped_705() {
    // `assertCanonicalSignedPushDrop` (`:225-241`): each field under
    // `pushOpcode` of its length. A ten-byte field under `OP_PUSHDATA1` is
    // five chunks, the key, `OP_CHECKSIG` and `OP_2DROP` in place, and no
    // canonical script.
    let record = plain_record();
    let (ciphertext, signature) = ([0x61; 10], [0x30; 10]);
    let (kept, _) = read_token(push(&ciphertext), push(&signature), record.as_bytes()).await;
    assert_eq!(kept.len(), 1, "both fields under their minimal opcode");
    let (dropped, asked) = read_token(
        push(&ciphertext),
        push_under(0x4c, &signature),
        record.as_bytes(),
    )
    .await;
    assert_eq!(dropped.len(), 0, "the signature under OP_PUSHDATA1");
    assert_eq!(asked, [], "dropped before any wallet request");
    let (dropped, asked) = read_token(
        push_under(0x4c, &ciphertext),
        push(&signature),
        record.as_bytes(),
    )
    .await;
    assert_eq!(dropped.len(), 0, "the ciphertext under OP_PUSHDATA1");
    assert_eq!(asked, [], "dropped before any wallet request");
}

#[tokio::test]
async fn a_contact_plaintext_is_held_to_64_kib_at_the_edge_705() {
    // `#parseContactPlaintext` (`:468-472`): 1 to 65,536 bytes. JSON takes
    // white space after its value, so a record padded to the edge is read
    // and one byte more is dropped.
    let padded = |length: usize| {
        let mut text = plain_record().into_bytes();
        text.resize(length, b' ');
        text
    };
    let token = || (push(&[0x61; 40]), push(&[0x30; 72]));
    for (length, kept) in [(65_535, 1), (65_536, 1), (65_537, 0), (70_000, 0)] {
        let (ciphertext, signature) = token();
        let (contacts, _) = read_token(ciphertext, signature, &padded(length)).await;
        assert_eq!(contacts.len(), kept, "a plaintext of {length} bytes");
    }
    let (ciphertext, signature) = token();
    let (contacts, _) = read_token(ciphertext, signature, &[]).await;
    assert_eq!(contacts.len(), 0, "an empty plaintext");
}

/// `add_contact`'s answer for the base contact with `change` applied: the
/// validator's verdict before any wallet call (`saveContact`, `:527-528`).
async fn saved(change: impl FnOnce(Contact) -> Contact) -> Result<(), Error> {
    let wallet = Counting::answering_contacts(9);
    let manager = ContactsManager::new(wallet, ContactsManagerConfig::default());
    manager.add_contact(change(Contact::new("Ada", G))).await
}

fn refusal(words: &str) -> Result<(), Error> {
    Err(Error::IdentityError(words.into()))
}

#[tokio::test]
async fn the_writer_refuses_a_control_character_in_a_text_705() {
    // `containsDisallowedControl` (`:58-66`): C0 but tab, LF and CR, and DEL.
    let words = "Invalid contact: name is empty, oversized, or contains control characters";
    for control in [
        '\u{0}', '\u{1}', '\u{8}', '\u{b}', '\u{c}', '\u{e}', '\u{1f}', '\u{7f}',
    ] {
        let name = format!("A{control}da");
        let answer = saved(|contact| Contact::new(name, contact.identity_key)).await;
        assert_eq!(answer, refusal(words), "U+{:04X}", control as u32);
    }
    for allowed in ['\t', '\n', '\r', ' ', '\u{80}'] {
        let name = format!("A{allowed}da");
        let answer = saved(|contact| Contact::new(name, contact.identity_key)).await;
        assert_eq!(answer, Ok(()), "U+{:04X}", allowed as u32);
    }
}

#[tokio::test]
async fn the_writer_takes_a_key_in_the_canonical_compressed_text_alone_705() {
    // `validateIdentityKey` (`:83-94`): the shape, then the key read and
    // written back as the same text. Every other text a key can be read
    // from within 66 bytes is refused in the one sentence.
    let words = "Invalid contact: identityKey must be a canonical compressed public key";
    let x = &G[2..];
    for key in [
        G.to_uppercase(),
        format!("02{}", x.to_uppercase()),
        // An odd length, read elsewhere with a leading zero.
        format!("2{x}"),
        // The x coordinate alone, and with a tag that is no compressed key's.
        x.to_string(),
        format!("04{x}"),
        format!("06{x}"),
        // An x past the field prime, read elsewhere as the point it reduces to.
        "02fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc30".to_string(),
        // The shape, and no point of the curve (x = 5).
        format!("02{:0>64}", "5"),
        format!("02{}", "zz".repeat(32)),
        format!("02{} ", &x[1..]),
    ] {
        let answer = saved(|contact| Contact::new(contact.name, key.as_str())).await;
        assert_eq!(answer, refusal(words), "{key}");
    }
    let odd_parity = format!("03{x}");
    for key in [G, odd_parity.as_str()] {
        let answer = saved(|contact| Contact::new(contact.name, key)).await;
        assert_eq!(answer, Ok(()), "{key}");
    }
}

#[tokio::test]
async fn the_writer_holds_a_badge_click_url_to_credential_free_https_705() {
    // `safeNavigation` (`:104-127`): HTTPS, or HTTP to this machine alone,
    // and no user name or password.
    let words = "Invalid contact: badgeClickURL must be a credential-free HTTPS URL";
    for url in [
        "http://example.com/",
        "ftp://localhost/",
        "ftp://example.com/",
        "https://user@example.com/",
        "https://user:secret@example.com/",
        "http://user@localhost/",
    ] {
        let answer = saved(|contact| contact.with_badge_click_url(url)).await;
        assert_eq!(answer, refusal(words), "{url}");
    }
    for url in [
        "https://example.com/",
        "http://localhost:8080/badge",
        "http://127.0.0.1/",
        "http://[::1]/",
    ] {
        let answer = saved(|contact| contact.with_badge_click_url(url)).await;
        assert_eq!(answer, Ok(()), "{url}");
    }
}

/// `levels` objects, each the one member of the one above, around a number:
/// as a contact's metadata the number sits at depth `levels`.
fn objects(levels: usize) -> Value {
    (0..levels).fold(
        serde_json::json!(0),
        |inner, _| serde_json::json!({ "a": inner }),
    )
}

/// The metadata object holding `levels - 1` arrays, each the one item of the
/// one above, around a number: the number sits at depth `levels`.
fn arrays(levels: usize) -> Value {
    let inner = (1..levels).fold(serde_json::json!(0), |inner, _| serde_json::json!([inner]));
    serde_json::json!({ "a": inner })
}

#[tokio::test]
async fn the_writer_holds_metadata_to_the_reference_structure_bounds_at_each_edge_705() {
    // `sanitizeJsonValue` (`:129-159`): depth past 10 or more than 2,000
    // nodes, an array past 1,000 items, an object past 200 members, a member
    // name past 200 bytes; `sanitizeMetadata` (`:161-169`): the encoded
    // value past 32,768 bytes.
    let complex = "Invalid contact metadata: structure is too complex";
    let zeros = |count: usize| Value::Array(vec![serde_json::json!(0); count]);
    let members =
        |count: usize| Value::Object((0..count).map(|n| (format!("m{n}"), Value::Null)).collect());
    let named = |length: usize| serde_json::json!({ "n".repeat(length): 0 });
    let text = |length: usize| serde_json::json!({ "k": "a".repeat(length) });
    let cases: Vec<(&str, Value, Result<(), Error>)> = vec![
        ("objects to depth 10", objects(10), Ok(())),
        ("objects to depth 11", objects(11), refusal(complex)),
        ("arrays to depth 10", arrays(10), Ok(())),
        ("arrays to depth 11", arrays(11), refusal(complex)),
        // The metadata object, two arrays and their items: 1 + 1000 + 999.
        (
            "2,000 nodes",
            serde_json::json!({ "a": zeros(999), "b": zeros(998) }),
            Ok(()),
        ),
        (
            "2,001 nodes",
            serde_json::json!({ "a": zeros(999), "b": zeros(999) }),
            refusal(complex),
        ),
        (
            "an array of 1,000",
            serde_json::json!({ "a": zeros(1000) }),
            Ok(()),
        ),
        (
            "an array of 1,001",
            serde_json::json!({ "a": zeros(1001) }),
            refusal("Invalid contact metadata: arrays are too large"),
        ),
        ("an object of 200", members(200), Ok(())),
        (
            "an object of 201",
            members(201),
            refusal("Invalid contact metadata: objects have too many fields"),
        ),
        ("a name of 200 bytes", named(200), Ok(())),
        (
            "a name of 201 bytes",
            named(201),
            refusal("Invalid contact metadata: unsafe or oversized field name"),
        ),
        (
            "an unsafe name inside an array",
            serde_json::json!({ "a": [{ "__proto__": 0 }] }),
            refusal("Invalid contact metadata: unsafe or oversized field name"),
        ),
        // `{"k":"..."}` is the text and eight bytes.
        ("32,768 bytes encoded", text(32_760), Ok(())),
        (
            "32,769 bytes encoded",
            text(32_761),
            refusal("Invalid contact metadata: encoded value is too large"),
        ),
    ];
    for (name, metadata, expected) in cases {
        let answer = saved(|contact| contact.with_metadata(metadata)).await;
        assert_eq!(answer, expected, "{name}");
    }
}
