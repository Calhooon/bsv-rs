//! The 0.8 line's contact writer, kept for #1096's test: the token, tag,
//! custom instructions and action `ContactsManager::add_contact` wrote on the
//! stable line (`src/identity/contacts.rs` on `main`, `add_contact` and
//! `create_identity_tag`): the 0.8 `Contact`'s JSON encrypted under
//! `[1, 'contact']`, the key ID and self; one field locked by
//! `PushDrop::new(key, [ciphertext]).lock()` with the wallet's key for the same
//! derivation (`forSelf` true); the tag the HMAC of the identity key under
//! `[1, 'contact']`; one output of 1 satoshi in the `contacts` basket.
#![allow(dead_code)]
#![allow(clippy::unwrap_used, clippy::expect_used)] // #134: test code: a failed unwrap is the test failing

use bsv_rs::primitives::{to_base64, to_hex, PublicKey};
use bsv_rs::script::templates::PushDrop;
use bsv_rs::wallet::*;

/// The 0.8 `Contact` as its serde derive wrote it.
#[derive(serde::Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub(crate) struct OldContact {
    pub identity_key: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub avatar_url: Option<String>,
    pub added_at: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    pub tags: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<serde_json::Value>,
}

/// The 0.8 derivation: security level 1 and the configured name.
pub(crate) fn old_protocol() -> Protocol {
    Protocol::new(SecurityLevel::App, "contact")
}

/// The 0.8 tag: the wallet's HMAC of the identity key under `[1, 'contact']`.
pub(crate) async fn old_tag<W: WalletInterface>(wallet: &W, identity_key: &str) -> String {
    let hmac = wallet
        .create_hmac(
            CreateHmacArgs {
                data: identity_key.as_bytes().to_vec(),
                protocol_id: old_protocol(),
                key_id: identity_key.to_string(),
                counterparty: Some(Counterparty::Self_),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap()
        .hmac;
    format!("identityKey {}", to_hex(&hmac))
}

/// The 0.8 token's locking script for `contact` under `key_id`.
pub(crate) async fn old_lock<W: WalletInterface>(
    wallet: &W,
    contact: &OldContact,
    key_id: &str,
) -> Vec<u8> {
    old_lock_of(wallet, serde_json::to_vec(contact).unwrap(), key_id).await
}

/// The 0.8 token's locking script for the contact text `plaintext` under
/// `key_id`.
pub(crate) async fn old_lock_of<W: WalletInterface>(
    wallet: &W,
    plaintext: Vec<u8>,
    key_id: &str,
) -> Vec<u8> {
    let ciphertext = wallet
        .encrypt(
            EncryptArgs {
                plaintext,
                protocol_id: old_protocol(),
                key_id: key_id.to_string(),
                counterparty: Some(Counterparty::Self_),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap()
        .ciphertext;
    let key = wallet
        .get_public_key(
            GetPublicKeyArgs {
                identity_key: false,
                protocol_id: Some(old_protocol()),
                key_id: Some(key_id.to_string()),
                counterparty: Some(Counterparty::Self_),
                for_self: Some(true),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap()
        .public_key;
    PushDrop::new(PublicKey::from_hex(&key).unwrap(), vec![ciphertext])
        .lock()
        .to_binary()
}

/// A fresh key ID as the 0.8 writer drew one: base64 of 32 random bytes.
pub(crate) fn old_key_id() -> String {
    to_base64(&rand::random::<[u8; 32]>())
}

/// The 0.8 `add_contact`'s createAction for a new contact, `tag` its tag
/// (the 0.8 tag unless a test names another).
pub(crate) async fn write_old_contact_with_tag<W: WalletInterface>(
    wallet: &W,
    contact: &OldContact,
    tag: String,
) {
    let plaintext = serde_json::to_vec(contact).unwrap();
    write_old_text_with_tag(wallet, contact, plaintext, tag).await;
}

/// `write_old_contact_with_tag` with `plaintext` the text the token's field
/// encrypts in place of `contact`'s JSON.
pub(crate) async fn write_old_text_with_tag<W: WalletInterface>(
    wallet: &W,
    contact: &OldContact,
    plaintext: Vec<u8>,
    tag: String,
) {
    let key_id = old_key_id();
    let locking_script = old_lock_of(wallet, plaintext, &key_id).await;
    let custom_instructions = serde_json::json!({ "keyID": key_id }).to_string();
    wallet
        .create_action(
            CreateActionArgs {
                description: format!(
                    "Add Contact: {}",
                    contact.name.chars().take(20).collect::<String>()
                ),
                input_beef: None,
                inputs: None,
                outputs: Some(vec![CreateActionOutput {
                    locking_script,
                    satoshis: 1,
                    output_description: format!(
                        "Contact: {}",
                        contact.identity_key.chars().take(10).collect::<String>()
                    ),
                    basket: Some("contacts".to_string()),
                    custom_instructions: Some(custom_instructions),
                    tags: Some(vec![tag]),
                }]),
                lock_time: None,
                version: None,
                labels: Some(vec!["contacts".to_string()]),
                options: Some(CreateActionOptions {
                    sign_and_process: Some(true),
                    accept_delayed_broadcast: Some(false),
                    randomize_outputs: Some(false),
                    ..Default::default()
                }),
            },
            None,
        )
        .await
        .unwrap();
}

/// The 0.8 `add_contact` for a new contact, under the 0.8 tag.
pub(crate) async fn write_old_contact<W: WalletInterface>(wallet: &W, contact: &OldContact) {
    let tag = old_tag(wallet, &contact.identity_key).await;
    write_old_contact_with_tag(wallet, contact, tag).await;
}
