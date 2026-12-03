//! The JSON forms of the action and certificate shapes that are neither
//! serde's default nor the crate's hex helpers (#105): a transaction id as a
//! hex string where it may be absent, the signable transaction's reference as
//! base64, and `keyringRevealer` as `'certifier'` or the public key's hex, as
//! BRC-100 has them (`wallet/0100.md` at `5119a9b`, `:709`, `:716-719`,
//! `:1255`) and the reference's `HTTPWalletJSON` sends them
//! (`ts-stack@edf6e03` `Wallet.interfaces.ts:233`, `:340-356`, `:439`).

use super::KeyringRevealer;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Serde helper for an optional transaction id as BRC-100's `TXIDHexString`.
/// Use with `#[serde(with = "hex_txid_option", skip_serializing_if = "Option::is_none", default)]`.
pub(crate) mod hex_txid_option {
    use super::super::hex_txid;
    use crate::transaction::Txid;
    use serde::{Deserialize, Deserializer, Serializer};

    /// Serializes the id as one hex string, or none.
    pub fn serialize<S>(txid: &Option<Txid>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match txid {
            Some(txid) => hex_txid::serialize(txid, serializer),
            None => serializer.serialize_none(),
        }
    }

    /// Deserializes one hex string of 32 bytes, or none, into the id.
    pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<Txid>, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct Hex(#[serde(with = "hex_txid")] Txid);
        Ok(Option::<Hex>::deserialize(deserializer)?.map(|Hex(txid)| txid))
    }
}

/// Serde helper for a review result's transaction id (#843): the id's hex
/// text, or the empty text where the wallet reviewed no transaction, the
/// form the reference's wallet writes for the answer it gives before it
/// constructs one (`ts-stack@11faa7d1` `Wallet.interfaces.ts:344-349`,
/// `wallet-toolbox/src/storage/methods/createAction.ts:588`).
/// Use with `#[serde(with = "review_txid")]`: the member is required.
pub(crate) mod review_txid {
    use super::super::hex_txid;
    use crate::transaction::Txid;
    use serde::{Deserialize, Deserializer, Serializer};

    /// Serializes the id as one hex string, or the empty text for none.
    pub fn serialize<S>(txid: &Option<Txid>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match txid {
            Some(txid) => hex_txid::serialize(txid, serializer),
            None => serializer.serialize_str(""),
        }
    }

    /// Deserializes one hex string of 32 bytes into the id, the empty text
    /// into none; any other text is refused as `hex_txid` refuses it.
    pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<Txid>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let text = String::deserialize(deserializer)?;
        if text.is_empty() {
            return Ok(None);
        }
        hex_txid::checked(&text).map(Some)
    }
}

/// Serde helper for bytes as BRC-100's `Base64String`.
/// Use with `#[serde(with = "base64_bytes")]` on `Vec<u8>` fields.
pub(crate) mod base64_bytes {
    use serde::{Deserialize, Deserializer, Serializer};

    /// Serializes the bytes as one base64 string.
    pub fn serialize<S>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&crate::primitives::to_base64(bytes))
    }

    /// Deserializes one base64 string into the bytes.
    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
    where
        D: Deserializer<'de>,
    {
        crate::primitives::from_base64(&String::deserialize(deserializer)?)
            .map_err(serde::de::Error::custom)
    }
}

/// `'certifier'`, or the revealer's public key as a hex string.
impl Serialize for KeyringRevealer {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self {
            KeyringRevealer::Certifier => serializer.serialize_str("certifier"),
            KeyringRevealer::PublicKey(key) => serializer.serialize_str(&key.to_hex()),
        }
    }
}

impl<'de> Deserialize<'de> for KeyringRevealer {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        match String::deserialize(deserializer)?.as_str() {
            "certifier" => Ok(KeyringRevealer::Certifier),
            // `validateKeyringRevealer` -> `validatePublicKey` (`ts-stack@edf6e03`
            // `validationHelpers.ts:1243-1246,185-191`), in its words (#582)
            key => crate::wallet::validate_public_key(key, "keyringRevealer")
                .map(KeyringRevealer::PublicKey)
                .map_err(serde::de::Error::custom),
        }
    }
}
