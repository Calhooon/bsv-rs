//! `KVStore` token interpreter.
//!
//! Extracts key-value data from transaction outputs to build
//! the history of an entry. Supports five fields without tags and six with
//! tags, including the final signature in either format.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use crate::primitives::{to_hex, PublicKey};
use crate::script::templates::PushDrop;
use crate::script::LockingScript;
use crate::transaction::Transaction;
use crate::util::json;
use crate::wallet::{Counterparty, ProtoWallet, SecurityLevel, VerifySignatureArgs};
use std::sync::OnceLock;

use super::types::{KVStoreEntry, KVStoreQuery, KvProtocolFields};
use crate::{Error, Result};

/// Cached "anyone" wallet for signature verification.
static ANYONE_WALLET: OnceLock<ProtoWallet> = OnceLock::new();

/// Returns a cached "anyone" wallet for signature verification.
fn get_anyone_wallet() -> &'static ProtoWallet {
    ANYONE_WALLET.get_or_init(ProtoWallet::anyone)
}

/// The reference head's tag checks, in its order (`kvStoreTokenValidation.ts:57-72`
/// at `57c5f13`): any count (#1076), each tag 1 to 256 bytes, then unique (an ordered set).
/// Absence is handled by the field count, before parsing any tag JSON.
pub(super) fn validate_tags(value: &serde_json::Value) -> Result<Vec<String>> {
    let tags = value
        .as_array()
        .ok_or_else(|| Error::KvStoreError("KVStore tags must be a bounded array".into()))?;
    let mut result = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for tag in tags {
        let tag = tag
            .as_str()
            .filter(|tag| !tag.is_empty() && tag.len() <= 256)
            .ok_or_else(|| Error::KvStoreError("KVStore tag has an invalid length".into()))?;
        if !seen.insert(tag) {
            return Err(Error::KvStoreError("KVStore tags must be unique".into()));
        }
        result.push(tag.to_owned());
    }
    Ok(result)
}

fn parse_tags(bytes: &[u8]) -> Option<Vec<String>> {
    validate_tags(&json::from_slice::<serde_json::Value>(bytes).ok()?).ok()
}

/// Context for `KVStore` interpreter operations: the key, the protocol and the
/// controller a token must match.
///
/// It is the reference's `KVContext` (`kvStoreInterpreter.ts:6-10` at
/// `ts-stack@edf6e03` and at its head `11faa7d16`).
///
/// A context block that grows, so it is `#[non_exhaustive]` (#843): build it
/// with [`KVStoreContext::new`]; the fields stay readable, and a pattern over
/// it ends in `..`.
///
/// ```compile_fail,E0639
/// fn rebuilt(value: bsv_rs::kvstore::KVStoreContext) -> bsv_rs::kvstore::KVStoreContext {
///     bsv_rs::kvstore::KVStoreContext { ..value }
/// }
/// ```
///
/// ```
/// fn kept(value: bsv_rs::kvstore::KVStoreContext) -> bsv_rs::kvstore::KVStoreContext {
///     value
/// }
/// ```
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct KVStoreContext {
    /// The key to match.
    pub key: String,
    /// The protocol ID to match.
    pub protocol_id: String,
    /// The controller to match: the hex of the token's controller key,
    /// compared without regard to case, as the reference compares it
    /// (`kvStoreInterpreter.ts:43`).
    pub controller: String,
}

crate::util::non_exhaustive::assert_no_drop!(KVStoreContext, bsv_rs::kvstore::KVStoreContext);

impl KVStoreContext {
    /// Creates a new context: the key, the protocol and the controller's key
    /// in hex.
    #[must_use]
    pub fn new(
        key: impl Into<String>,
        protocol_id: impl Into<String>,
        controller: impl Into<String>,
    ) -> Self {
        Self {
            key: key.into(),
            protocol_id: protocol_id.into(),
            controller: controller.into(),
        }
    }

    /// Creates a cache key for history lookups: the protocol, the key and the
    /// controller in lower case, every member the interpreter matches on.
    ///
    /// Each member is written whole, as the reference composes its history
    /// cache key (`Historian.ts:239` and the string branch of
    /// `stableContextKey`, `:76`, at `ts-stack@edf6e03`): the member's byte
    /// length, a colon, then the member's bytes. So two contexts whose members
    /// differ produce two keys even when a member carries the colon, and one
    /// entry's history cannot be read under another's key.
    #[must_use]
    pub fn cache_key(&self) -> String {
        let controller = self.controller.to_ascii_lowercase();
        composite_cache_key(&[
            self.protocol_id.as_str(),
            self.key.as_str(),
            controller.as_str(),
        ])
    }
}

/// Composes an injective key from ordered parts, as the reference composes its
/// history cache key (`Historian.ts:239` and the string branch of
/// `stableContextKey`, `:76`, at `ts-stack@edf6e03`): each part is written as
/// its byte length, a colon, then the part's bytes. A part may carry any byte,
/// the colon included, and two distinct part lists still produce distinct
/// strings, so no part can borrow a neighbour's bytes across the separator.
fn composite_cache_key(parts: &[&str]) -> String {
    let mut out = String::new();
    for part in parts {
        out.push_str(&part.len().to_string());
        out.push(':');
        out.push_str(part);
    }
    out
}

/// Interpreter for `KVStore` token history.
///
/// Extracts key-value data from transaction outputs to build
/// the history of an entry.
#[derive(Debug)]
pub struct KVStoreInterpreter;

impl KVStoreInterpreter {
    /// Interpret a single output.
    ///
    /// Extracts `KVStoreEntry` from a PushDrop token if valid.
    ///
    /// # Arguments
    ///
    /// * `tx` - The transaction containing the output
    /// * `output_index` - The index of the output to interpret
    /// * `ctx` - Optional context for filtering (the key, the protocol and
    ///   the controller to match, as the reference's interpreter matches all
    ///   three, `kvStoreInterpreter.ts:39-46`); `None` reads any token (this
    ///   crate's own: the reference answers nothing without a context)
    ///
    /// # Returns
    ///
    /// Some(KVStoreEntry) if the output is a valid `KVStore` token (optionally matching context),
    /// None otherwise.
    pub fn interpret(
        tx: &Transaction,
        output_index: u32,
        ctx: Option<&KVStoreContext>,
    ) -> Option<KVStoreEntry> {
        let output = tx.outputs().get(output_index as usize)?;
        Self::interpret_script(&output.locking_script, ctx)
    }

    /// Interpret a locking script directly.
    ///
    /// Extracts `KVStoreEntry` from a PushDrop locking script if valid.
    pub fn interpret_script(
        script: &LockingScript,
        ctx: Option<&KVStoreContext>,
    ) -> Option<KVStoreEntry> {
        // The reference interpreter's reader (#544): the canonical envelope,
        // the protocol, key, value, controller and tags in their bounds, the
        // controller-linked key and the controller's signature
        // (`kvStoreTokenValidation.ts:85-119`); a token it refuses is no value
        // (`kvStoreInterpreter.ts:48`).
        let token = super::token_validation::decode_and_verify(script).ok()?;

        // If context provided, check for match
        if let Some(ctx) = ctx {
            // The store's string configuration denotes an App protocol;
            // the reference writes that same namespace as [1, name].
            let protocol_matches = ctx.protocol_id == token.protocol_id_text
                || json::from_str::<(u8, String)>(&token.protocol_id_text).is_ok_and(
                    |(level, name)| level == SecurityLevel::App.as_u8() && name == ctx.protocol_id,
                );
            let controller_matches = token.controller.eq_ignore_ascii_case(&ctx.controller);
            if ctx.key != token.key || !protocol_matches || !controller_matches {
                return None;
            }
        }

        Some(
            KVStoreEntry::new(
                token.key,
                token.value,
                token.controller,
                token.protocol_id_text,
            )
            .with_tags(token.tags.unwrap_or_default()),
        )
    }

    /// Verify that a signature field is valid.
    ///
    /// Verifies that the signature was created by the controller public key
    /// signing the concatenated fields (`protocol_id` + key + value + controller [+ tags]).
    ///
    /// # Arguments
    ///
    /// * `fields` - The extracted `KVStore` fields
    /// * `protocol_id` - The protocol ID string for key derivation
    ///
    /// # Returns
    ///
    /// `true` if the signature is valid, `false` if invalid or missing.
    /// Errors are converted to `false` for graceful degradation.
    #[must_use]
    pub fn verify_signature(fields: &KVStoreFields, protocol_id: &str) -> bool {
        // Get signature - if missing, verification fails
        let signature = match &fields.signature {
            Some(sig) if !sig.is_empty() => sig.clone(),
            _ => return false,
        };

        // Parse controller public key (expects 33-byte compressed format)
        let Ok(controller_pubkey) = PublicKey::from_bytes(&fields.controller) else {
            return false;
        };

        // Concatenate fields for verification: protocol_id + key + value + controller [+ tags]
        let mut data = Vec::new();
        data.extend_from_slice(&fields.protocol_id);
        data.extend_from_slice(&fields.key);
        data.extend_from_slice(&fields.value);
        data.extend_from_slice(&fields.controller);
        if let Some(tags) = &fields.tags {
            if parse_tags(tags).is_none() {
                return false;
            }
            data.extend_from_slice(tags);
        }

        // The reference's derivation alone (BRC-35; `validation.ts:106-117`),
        // and the protocol field naming the protocol asked: a token in this
        // crate's earlier form (a constant key ID) authenticates nowhere.
        let Some((protocol, key_id)) = super::token_derivation::derivation(
            &fields.protocol_id,
            &fields.key,
            &controller_pubkey,
            &fields.locking_public_key,
            Some(protocol_id),
        ) else {
            return false;
        };
        let args = VerifySignatureArgs {
            data: Some(data),
            hash_to_directly_verify: None,
            signature,
            protocol_id: protocol,
            key_id,
            counterparty: Some(Counterparty::Other(controller_pubkey)),
            for_self: Some(false), // Verify counterparty's signature
            ..Default::default()
        };

        // Use the "anyone" wallet for verification
        let wallet = get_anyone_wallet();
        wallet.verify_signature(args).is_ok_and(|r| r.valid)
    }

    /// Extract value from a PushDrop token without validation.
    ///
    /// This is a convenience method for extracting just the value field.
    /// The three readers decode lock-before alone, as the reference's
    /// interpreter does (`kvStoreTokenValidation.ts:88`; #537).
    pub fn extract_value(script: &LockingScript) -> Option<String> {
        let pushdrop = PushDrop::decode_before(script).ok()?;
        if pushdrop.fields.len() < KvProtocolFields::MIN_FIELDS_OLD {
            return None;
        }
        let value_bytes = pushdrop.fields.get(KvProtocolFields::VALUE)?;
        String::from_utf8(value_bytes.clone()).ok()
    }

    /// Check if a script is a `KVStore` token.
    ///
    /// Returns true if the script appears to be a valid `KVStore` PushDrop token.
    pub fn is_kvstore_token(script: &LockingScript) -> bool {
        match PushDrop::decode_before(script) {
            Ok(pushdrop) => pushdrop.fields.len() >= KvProtocolFields::MIN_FIELDS_OLD,
            Err(_) => false,
        }
    }

    /// Extract all fields from a `KVStore` token.
    ///
    /// Returns the raw field data for custom processing.
    pub fn extract_fields(script: &LockingScript) -> Option<KVStoreFields> {
        let pushdrop = PushDrop::decode_before(script).ok()?;

        let has_tags = match pushdrop.fields.len() {
            KvProtocolFields::MIN_FIELDS_OLD => false,
            KvProtocolFields::MIN_FIELDS_NEW => true,
            _ => return None,
        };
        let tags = has_tags
            .then(|| pushdrop.fields.get(KvProtocolFields::TAGS).cloned())
            .flatten();
        if tags
            .as_deref()
            .is_some_and(|bytes| parse_tags(bytes).is_none())
        {
            return None;
        }

        Some(KVStoreFields {
            protocol_id: pushdrop
                .fields
                .get(KvProtocolFields::PROTOCOL_ID)
                .cloned()?,
            key: pushdrop.fields.get(KvProtocolFields::KEY).cloned()?,
            value: pushdrop.fields.get(KvProtocolFields::VALUE).cloned()?,
            controller: pushdrop.fields.get(KvProtocolFields::CONTROLLER).cloned()?,
            tags,
            signature: pushdrop.fields.last().cloned(),
            locking_public_key: pushdrop.locking_public_key,
        })
    }

    /// The reference's `#entryMatchesQuery` (`ts-stack@edf6e03`
    /// `packages/sdk/src/kvstore/GlobalKVStore.ts:663-685`): the query's key,
    /// controller (case-insensitive), protocol and tags (all/any mode) must all
    /// be satisfied by a decoded entry, else it is dropped. The overlay
    /// resolver's answer is the untrusted host's, so a selector query is
    /// re-checked here before an entry is returned.
    pub(crate) fn entry_matches_query(entry: &KVStoreEntry, query: &KVStoreQuery) -> bool {
        if let Some(key) = &query.key {
            if &entry.key != key {
                return false;
            }
        }
        if let Some(controller) = &query.controller {
            if !entry.controller.eq_ignore_ascii_case(controller) {
                return false;
            }
        }
        if let Some(protocol) = &query.protocol_id {
            // The entry's protocol is the token's raw `[level, name]` text; the
            // query names the App-namespace name (or the same raw text), as the
            // context match above reads it.
            let matches = &entry.protocol_id == protocol
                || json::from_str::<(u8, String)>(&entry.protocol_id).is_ok_and(|(level, name)| {
                    level == SecurityLevel::App.as_u8() && &name == protocol
                });
            if !matches {
                return false;
            }
        }
        if let Some(tags) = &query.tags {
            let present: crate::primitives::SeededHashSet<&String> = entry.tags.iter().collect();
            let all_mode = query.tag_query_mode.as_deref().unwrap_or("all") == "all";
            // `all`: drop if any queried tag is absent; `any`: drop if all are
            // absent (the reference's `some`/`every` over the presence flags).
            let fails = if all_mode {
                tags.iter().any(|tag| !present.contains(tag))
            } else {
                tags.iter().all(|tag| !present.contains(tag))
            };
            if fails {
                return false;
            }
        }
        true
    }
}

/// Raw field data extracted from a `KVStore` token.
// Debug prints its content as a length or `<redacted>` (#1671).
#[derive(Clone)]
pub struct KVStoreFields {
    /// Protocol ID (field 0).
    pub protocol_id: Vec<u8>,
    /// Key (field 1).
    pub key: Vec<u8>,
    /// Value (field 2).
    pub value: Vec<u8>,
    /// Controller pubkey (field 3).
    pub controller: Vec<u8>,
    /// Tags JSON (field 4, optional).
    pub tags: Option<Vec<u8>>,
    /// Signature (last field).
    pub signature: Option<Vec<u8>>,
    /// The locking public key from PushDrop.
    pub locking_public_key: PublicKey,
}

impl std::fmt::Debug for KVStoreFields {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KVStoreFields")
            .field("protocol_id", &self.protocol_id)
            .field("key", &self.key)
            .field("value", &crate::util::debug_redact::Bytes(&self.value))
            .field("controller", &self.controller)
            .field("tags", &self.tags)
            .field("signature", &self.signature)
            .field("locking_public_key", &self.locking_public_key)
            .finish()
    }
}

impl KVStoreFields {
    /// Get protocol ID as string.
    #[must_use]
    pub fn protocol_id_string(&self) -> Option<String> {
        String::from_utf8(self.protocol_id.clone()).ok()
    }

    /// Get key as string.
    #[must_use]
    pub fn key_string(&self) -> Option<String> {
        String::from_utf8(self.key.clone()).ok()
    }

    /// Get value as string (raw, not decrypted).
    #[must_use]
    pub fn value_string(&self) -> Option<String> {
        String::from_utf8(self.value.clone()).ok()
    }

    /// Get value as raw bytes.
    #[must_use]
    pub fn value_bytes(&self) -> &[u8] {
        &self.value
    }

    /// Get controller as hex string.
    #[must_use]
    pub fn controller_hex(&self) -> String {
        if self.controller.len() == 33 {
            to_hex(&self.controller)
        } else {
            String::from_utf8(self.controller.clone()).unwrap_or_else(|_| to_hex(&self.controller))
        }
    }

    /// Get tags as string vector.
    pub fn tags_vec(&self) -> Vec<String> {
        self.tags
            .as_deref()
            .and_then(parse_tags)
            .unwrap_or_default()
    }

    /// Check if this token has tags (new format).
    #[must_use]
    pub fn has_tags(&self) -> bool {
        self.tags.is_some()
    }
}

// =============================================================================
// Tests
// =============================================================================

#[cfg(test)]
#[path = "interpreter_tests.rs"]
pub(super) mod tests;
