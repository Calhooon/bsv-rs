//! The one-time reader of the 0.8 contact form (#1096).
//!
//! The 0.8 line stored a contact as a one-field `PushDrop` token under the
//! protocol `[1, <configured name>]`: no signature, the lock the wallet's key
//! for that protocol, the key ID and self (`forSelf` true), the field the
//! wallet's encryption of the 0.8 `Contact`'s JSON under the same derivation.
//! The 0.9 load reads the reference's form alone (`[2, 'contact']`, #542,
//! #544), so it dropped every such token. This reader runs inside the load of
//! the whole basket, on the outputs the 0.9 read drops: it makes no wallet call
//! unless an output's script is exactly a 0.8 token, takes it only when its key
//! is this wallet's own and its field decrypts to a contact whose record
//! validates, and re-writes each such contact once, spending the old token into
//! its 0.9 replacement in one action. Nothing else is spent, and nothing is
//! spent except into its replacement. The reference never wrote this form (its
//! `ContactsManager.ts:30` at `ts-stack@57c5f130` names `[2, 'contact']` alone).
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]
use super::record;
use super::{Contact, ContactsManager};
use crate::primitives::PublicKey;
use crate::script::templates::PushDrop;
use crate::script::LockingScript;
use crate::util::json;
use crate::wallet::{
    Counterparty, DecryptArgs, GetPublicKeyArgs, ListOutputsResult, Outpoint, OutputInclude,
    Protocol, SecurityLevel, WalletInterface, WalletOutput,
};
use crate::{Error, Result};

/// The 0.8 `Contact`'s JSON, as its serde derive wrote it.
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct OldContact {
    identity_key: String,
    name: String,
    #[serde(default)]
    avatar_url: Option<String>,
    #[serde(default)]
    added_at: u64,
    #[serde(default)]
    notes: Option<String>,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    metadata: Option<serde_json::Value>,
}

/// A 0.8 token of this wallet, read: where it is, its key ID and its contact.
pub(super) struct OldToken {
    outpoint: Outpoint,
    key_id: String,
    contact: Contact,
}

impl OldToken {
    /// The identity key of the contact the token stores.
    pub(super) fn identity_key(&self) -> &str {
        &self.contact.identity_key
    }
}

impl<W: WalletInterface> ContactsManager<W> {
    /// The 0.8 derivation: the configured name at security level 1, as the
    /// 0.8 line derived every contact key whatever the configured level.
    fn old_protocol(&self) -> Protocol {
        Protocol::new(SecurityLevel::App, &self.config.protocol_id.1)
    }

    /// One output the 0.9 read dropped, read as a 0.8 token of this wallet;
    /// `None` for any other output, with no wallet call unless its script is
    /// a 0.8 token byte for byte, bounded as the 0.9 read bounds it. A wallet
    /// call that fails (a refused permission, a locked wallet) leaves the
    /// output for the next load, as a token that is not this wallet's is left.
    pub(super) async fn read_old_token(&self, output: &WalletOutput) -> Option<OldToken> {
        let bytes = output.locking_script.as_ref()?;
        // The 0.9 read's size rule, before any decode: one rule for both.
        if !record::script_within_bound(bytes) {
            return None;
        }
        let key_id = record::read_key_id(output.custom_instructions.as_deref()).ok()?;
        let token = Self::old_token_of(bytes)?;
        let protocol = self.old_protocol();
        let own = self
            .wallet
            .get_public_key(
                GetPublicKeyArgs {
                    protocol_id: Some(protocol.clone()),
                    key_id: Some(key_id.clone()),
                    counterparty: Some(Counterparty::Self_),
                    for_self: Some(true),
                    ..Default::default()
                },
                self.originator(),
            )
            .await
            .ok()?;
        if PublicKey::from_hex(&own.public_key).ok()? != token.locking_public_key {
            return None;
        }
        let plaintext = self
            .wallet
            .decrypt(
                DecryptArgs {
                    ciphertext: token.fields.first()?.clone(),
                    protocol_id: protocol,
                    key_id: key_id.clone(),
                    counterparty: Some(Counterparty::Self_),
                    ..Default::default()
                },
                self.originator(),
            )
            .await
            .ok()?
            .plaintext;
        let old: OldContact = json::from_slice(&plaintext).ok()?;
        // The 0.8 save validated no key: an upper-case text of a key is the
        // same key, read in the lower case the 0.9 record requires.
        let mut contact = Contact::new(old.name, old.identity_key.to_ascii_lowercase())
            .with_added_at(old.added_at);
        contact.avatar_url = old.avatar_url;
        contact.notes = old.notes;
        contact.tags = old.tags;
        contact.metadata = old.metadata;
        // The record the 0.9 form writes, validated as a save validates it;
        // a contact it refuses is left where it is.
        let record = record::record_of(&contact).ok()?;
        Some(OldToken {
            outpoint: output.outpoint.clone(),
            key_id,
            contact: record::contact_of(record, old.added_at),
        })
    }

    /// The script read as a 0.8 token, with no wallet call: `None` unless it
    /// is a one-field `PushDrop` token byte for byte.
    fn old_token_of(bytes: &[u8]) -> Option<PushDrop> {
        let script = LockingScript::from_binary(bytes).ok()?;
        let token = PushDrop::decode_before(&script).ok()?;
        if token.fields.len() != 1
            || PushDrop::new(token.locking_public_key.clone(), token.fields.clone())
                .lock()
                .to_binary()
                != *bytes
        {
            return None;
        }
        Some(token)
    }

    /// The old tokens of one load re-written in the 0.9 form, in the listing's
    /// order, each the contact the load shows: a token of an identity the
    /// basket already holds in the 0.9 form (`held`), or a second token of an
    /// identity this load re-writes, is left as it is and not shown; every
    /// other is spent into its replacement, and shown whether its re-write
    /// succeeded or not (a failed one aborted, its token unspent, tried again
    /// at the next load). The second list answered names every identity
    /// whose 0.8 token the load left unspent (beside its 0.9 form, a second
    /// token, a refused or unattempted re-write), for a removal to spend it.
    pub(super) async fn rewrite_old_tokens(
        &self,
        old: Vec<OldToken>,
        held: &[String],
    ) -> (Vec<OldToken>, Vec<String>) {
        let mut seen: Vec<String> = held.to_vec();
        let mut pending = Vec::new();
        let mut beside = Vec::new();
        for token in old {
            if seen.iter().any(|key| key == token.identity_key()) {
                beside.push(token.identity_key().to_string());
                continue;
            }
            seen.push(token.identity_key().to_string());
            pending.push(token);
        }
        if pending.is_empty() {
            return (Vec::new(), beside);
        }
        // One listing with the transactions, made only when a token is to be
        // re-written: the spend reads its source from the BEEF.
        let listed = self
            .contact_outputs(None, OutputInclude::EntireTransactions, 1000)
            .await;
        match &listed {
            Ok(listed) => {
                for token in &pending {
                    // A refused re-write is aborted inside; the contact is
                    // shown from its token, tried again at the next load,
                    // and noted for a removal to spend it.
                    if self.rewrite_one(listed, token).await.is_err() {
                        beside.push(token.identity_key().to_string());
                    }
                }
            }
            Err(_) => beside.extend(pending.iter().map(|t| t.identity_key().to_string())),
        }
        (pending, beside)
    }

    /// A removal's spend of each 0.8 token of this wallet storing
    /// `identity_key`, with no replacement, signed under the 0.8 derivation,
    /// nothing re-written; `Ok(true)` when one was spent. Asked where such a
    /// token can still stand (see `remove_contact`); a removal of a contact
    /// a loaded cache holds in the 0.9 form alone makes the reference's
    /// calls alone.
    pub(super) async fn remove_old_tokens(&self, identity_key: &str) -> Result<bool> {
        let scripts = self
            .contact_outputs(None, OutputInclude::LockingScripts, 1000)
            .await?;
        let mut found = Vec::new();
        for output in &scripts.outputs {
            if let Some(token) = self.read_old_token(output).await {
                if token.identity_key() == identity_key {
                    found.push(token);
                }
            }
        }
        if found.is_empty() {
            return Ok(false);
        }
        // One listing with the transactions, made only when a token is to be
        // spent: the spend reads its source from the BEEF.
        let listed = self
            .contact_outputs(None, OutputInclude::EntireTransactions, 1000)
            .await?;
        let refused =
            || Error::IdentityError("Unable to authenticate or remove a contact output".into());
        for token in found {
            let output = listed
                .outputs
                .iter()
                .find(|output| output.outpoint == token.outpoint)
                .ok_or_else(refused)?;
            self.delete_listed(&listed, output, token.key_id, self.old_protocol())
                .await
                .map_err(Error::decline_or(|_| refused()))?;
        }
        Ok(true)
    }

    /// One old token spent into its 0.9 replacement: the reference's token
    /// and tag under the configured protocol, the same key ID, the old token
    /// signed under the 0.8 derivation.
    async fn rewrite_one(&self, listed: &ListOutputsResult, token: &OldToken) -> Result<()> {
        let index = listed
            .outputs
            .iter()
            .position(|output| output.outpoint == token.outpoint)
            .ok_or_else(|| Error::IdentityError("Contact output is no longer listed".into()))?;
        let record = record::record_of(&token.contact)?;
        let lock = self.contact_lock(&record, &token.key_id).await?;
        let tag = self.create_identity_tag(&record.identity_key).await?;
        self.update_contact_on_chain(
            listed,
            (index, token.key_id.clone()),
            &token.contact,
            &lock,
            &tag,
            self.old_protocol(),
        )
        .await
    }
}

/// The contact an old token stores, for the load to show.
pub(super) fn shown(token: OldToken) -> Contact {
    token.contact
}
