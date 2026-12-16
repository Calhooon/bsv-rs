//! `decodeAndVerifyKVStoreToken` (`ts-stack@edf6e03`
//! `kvStoreTokenValidation.ts:85-119`), the reference interpreter's reader
//! (`kvStoreInterpreter.ts:37`; #544): the canonical lock-before envelope of
//! five or six fields (`decodeCanonicalPushDrop`, `PushDropValidation.ts:54-79`),
//! the protocol ID canonical JSON, the key, the value, the 33-byte
//! controller and the optional tags in their bounds, the locking key the
//! controller's linked to `anyone`, the controller's signature over the data
//! fields; refused otherwise in the reference's words, as
//! `Error::KvStoreError`.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::interpreter::validate_tags;
use crate::overlay::canonical_pushdrop::{wallet_words, CanonicalPushDrop};
use crate::primitives::{to_hex, PublicKey};
use crate::script::templates::pushdrop_position::point_message;
use crate::script::LockingScript;
use crate::util::json;
use crate::wallet::{
    Counterparty, KeyDeriver, ProtoWallet, Protocol, SecurityLevel, VerifySignatureArgs,
};
use crate::{Error, Result};

/// `MAX_VALUE_BYTES` (`kvStoreTokenValidation.ts:11`) and the payload bound
/// the reader passes (`:89-91`).
const MAX_VALUE_BYTES: usize = 1024 * 1024;
const MAX_PAYLOAD_BYTES: usize = MAX_VALUE_BYTES + 64 * 1024;

/// The reader's canonical envelope (`decodeCanonicalPushDrop`).
const ENVELOPE: CanonicalPushDrop<'static> = CanonicalPushDrop {
    counts: &[5, 6],
    field_bytes: MAX_VALUE_BYTES,
    payload_bytes: MAX_PAYLOAD_BYTES,
    refused: Error::KvStoreError,
    unworded: None,
};

fn refused(words: impl Into<String>) -> Error {
    Error::KvStoreError(words.into())
}

/// A token `decode_and_verify` authenticated.
// Debug prints its content as a length or `<redacted>` (#1671).
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct AuthenticatedToken {
    pub protocol_id_text: String,
    pub key: String,
    pub value: String,
    pub controller: String,
    pub tags: Option<Vec<String>>,
}

impl std::fmt::Debug for AuthenticatedToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthenticatedToken")
            .field("protocol_id_text", &self.protocol_id_text)
            .field("key", &self.key)
            .field(
                "value",
                &crate::util::debug_redact::Bytes(self.value.as_bytes()),
            )
            .field("controller", &self.controller)
            .field("tags", &self.tags)
            .finish()
    }
}

/// The numbers a protocol's security level may be, each with the level it is:
/// those `security !== 0 && security !== 1 && security !== 2` lets through,
/// negative zero (the sign bit alone) among them.
const LEVELS: [(f64, usize); 4] = [
    (0.0, 0),
    (f64::from_bits(0x8000_0000_0000_0000), 0),
    (1.0, 1),
    (2.0, 2),
];

/// `validateKVStoreProtocol` and the canonical-text check
/// (`kvStoreTokenValidation.ts:28-40`, `:95-98`).
#[allow(
    clippy::cast_possible_truncation,
    reason = "security level fits one byte"
)]
fn protocol(text: &str) -> Result<Protocol> {
    let parsed: serde_json::Value = json::from_str(text).map_err(|e| refused(e.to_string()))?;
    let Some([level, name]) = parsed.as_array().map(Vec::as_slice) else {
        return Err(refused(
            "KVStore protocol ID must contain exactly two fields",
        ));
    };
    // `security !== 0 && security !== 1 && security !== 2` on the number
    // `JSON.parse` read (`:34` at the pin, the head's `:33`): `1.0`, `1e0`
    // and `-0` are the level there, refused after as not canonical JSON
    // (`:96-98`), not as invalid. The numbers compared by their bits, so
    // `-0.0`, which `!==` reads as 0, is listed beside `0.0`.
    let level = level.as_f64().and_then(|level| {
        LEVELS
            .iter()
            .find(|(number, _)| number.to_bits() == level.to_bits())
            .map(|&(_, level)| level)
    });
    let (Some(level), Some(name)) = (level, name.as_str()) else {
        return Err(refused("KVStore protocol ID is invalid"));
    };
    if !(5..=400).contains(&name.len()) {
        return Err(refused("KVStore protocol name is invalid"));
    }
    if serde_json::to_string(&(level, name)).ok().as_deref() != Some(text) {
        return Err(refused("KVStore protocol ID must use canonical JSON"));
    }
    Protocol::from_tuple((level as u8, name))
        .ok_or_else(|| refused("KVStore protocol ID is invalid"))
}

/// The longest DER signature over secp256k1 (two 33-byte integers), the
/// most the token's last field can hold.
const MAX_SIGNATURE_BYTES: usize = 72;

/// The 33-byte controller field.
const CONTROLLER_BYTES: usize = 33;

/// What `GlobalKVStore::set` may write: a key, value and tags this reader
/// reads back, refused in its words otherwise, before any wallet call. With
/// no count cap on the tags (#1076) their field can pass the reader's field
/// bound, or the payload bound beside a long value, so both are judged here
/// over the fields `set` writes: the protocol text `[1,"<protocol_id>"]`
/// (`global_actions.rs`' `token_lock`),
/// the key, the value, the controller, the tags as `serde_json::to_vec`
/// writes them, and the longest signature (a payload within 72 bytes of the
/// bound may be refused here for a shorter signature the wallet would give).
pub(crate) fn writable(
    protocol_id: &str,
    key: &str,
    value: &str,
    tags: Option<&[String]>,
) -> Result<()> {
    if !(1..=800).contains(&key.len()) {
        return Err(refused("KVStore key has an invalid length"));
    }
    if !(1..=MAX_VALUE_BYTES).contains(&value.len()) {
        return Err(refused("KVStore value has an invalid length"));
    }
    let tags_field = match tags.filter(|tags| !tags.is_empty()) {
        Some(tags) => {
            validate_tags(&serde_json::json!(tags))?;
            let field = serde_json::to_vec(tags)
                .map_err(|e| refused(e.to_string()))?
                .len();
            if field > MAX_VALUE_BYTES {
                return Err(refused("PushDrop token contains an oversized field"));
            }
            field
        }
        None => 0,
    };
    let protocol_field = serde_json::to_vec(&(SecurityLevel::App.as_u8(), protocol_id))
        .map_err(|e| refused(e.to_string()))?
        .len();
    let payload = protocol_field
        + key.len()
        + value.len()
        + CONTROLLER_BYTES
        + tags_field
        + MAX_SIGNATURE_BYTES;
    if payload > MAX_PAYLOAD_BYTES {
        return Err(refused("PushDrop token payload is too large"));
    }
    Ok(())
}

/// `decodeAndVerifyKVStoreToken` (`kvStoreTokenValidation.ts:85-119`).
pub(crate) fn decode_and_verify(script: &LockingScript) -> Result<AuthenticatedToken> {
    let token = ENVELOPE.read(script)?;
    let Some((signature, data)) = token.fields.split_last() else {
        return Err(refused("Unexpected PushDrop token field count"));
    };
    let [protocol_field, key_field, value_field, controller, ..] = data else {
        return Err(refused("Unexpected PushDrop token field count"));
    };
    let protocol_id_text = ENVELOPE.utf8(protocol_field)?;
    let protocol = protocol(&protocol_id_text)?;
    let key = ENVELOPE.utf8(key_field)?;
    if !(1..=800).contains(&key.len()) {
        return Err(refused("KVStore key has an invalid length"));
    }
    let value = ENVELOPE.utf8(value_field)?;
    if !(1..=MAX_VALUE_BYTES).contains(&value.len()) {
        return Err(refused("KVStore value has an invalid length"));
    }
    if controller.len() != 33 {
        return Err(refused("KVStore controller is invalid"));
    }
    // `validateKVStoreController`'s `PublicKey.fromString` (`:76-81`), in
    // `Point.fromDER`'s words where it refuses (a `05` tag among them, #550).
    let controller_key = PublicKey::from_bytes(controller)
        .map_err(|error| point_message(controller).map_or(error, refused))?;
    let tags = read_tags(data)?;
    let counterparty = Counterparty::Other(controller_key);
    let expected =
        KeyDeriver::new(None).derive_public_key(&protocol, &key, &counterparty, false)?;
    if expected != token.locking_public_key {
        return Err(refused(
            "KVStore token locking key is not linked to its controller",
        ));
    }
    let verified = ProtoWallet::anyone()
        .verify_signature(VerifySignatureArgs {
            data: Some(data.concat()),
            signature: signature.clone(),
            protocol_id: protocol,
            key_id: key.clone(),
            counterparty: Some(counterparty),
            ..Default::default()
        })
        .map_err(|error| wallet_words(error, Error::KvStoreError))?;
    if !verified.valid {
        return Err(refused("KVStore token signature is invalid"));
    }
    Ok(AuthenticatedToken {
        protocol_id_text,
        key,
        value,
        controller: to_hex(controller),
        tags,
    })
}

/// The optional tags field: strict UTF-8 holding a JSON array the tag rules
/// accept, or no tags when the token carries no fifth field.
fn read_tags(data: &[Vec<u8>]) -> Result<Option<Vec<String>>> {
    let tags = match data.get(4) {
        Some(field) => {
            let parsed: serde_json::Value =
                json::from_str(&ENVELOPE.utf8(field)?).map_err(|e| refused(e.to_string()))?;
            Some(validate_tags(&parsed)?)
        }
        None => None,
    };
    Ok(tags)
}

#[cfg(test)]
#[path = "token_validation_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "token_edges_tests.rs"]
mod edges;
