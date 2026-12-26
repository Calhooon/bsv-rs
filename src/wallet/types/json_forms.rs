//! The JSON forms of the action and certificate shapes that are neither
//! serde's default nor the crate's hex helpers (#105): a transaction id as a
//! hex string where it may be absent, the signable transaction's reference as
//! base64, and `keyringRevealer` as `'certifier'` or the public key's hex, as
//! BRC-100 has them (`wallet/0100.md` at `5119a9b`, `:709`, `:716-719`,
//! `:1255`) and the reference's `HTTPWalletJSON` sends them
//! (`ts-stack@edf6e03` `Wallet.interfaces.ts:233`, `:340-356`, `:439`).
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::KeyringRevealer;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// An optional transaction id as its hex string, or as `none` writes the
/// absence: `hex_txid_option`'s and `review_txid`'s one `serialize`.
fn serialize_txid_or<S: Serializer>(
    txid: Option<&crate::transaction::Txid>,
    serializer: S,
    none: impl FnOnce(S) -> Result<S::Ok, S::Error>,
) -> Result<S::Ok, S::Error> {
    match txid {
        Some(txid) => super::hex_txid::serialize(txid, serializer),
        None => none(serializer),
    }
}

/// Serde helper for an optional transaction id as BRC-100's `TXIDHexString`.
/// Use with `#[serde(with = "hex_txid_option", skip_serializing_if = "Option::is_none", default)]`.
pub(crate) mod hex_txid_option {
    use super::super::hex_txid;
    use crate::transaction::Txid;
    use serde::{Deserialize, Deserializer, Serializer};

    /// Serializes the id as one hex string, or none.
    #[allow(
        clippy::ref_option,
        reason = "serde's `with` fixes the signature of `hex_txid_option::serialize`, `fn(&Option<T>, S)` (#1368)"
    )]
    pub(crate) fn serialize<S>(txid: &Option<Txid>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        super::serialize_txid_or(txid.as_ref(), serializer, S::serialize_none)
    }

    /// Deserializes one hex string of 32 bytes, or none, into the id.
    pub(crate) fn deserialize<'de, D>(deserializer: D) -> Result<Option<Txid>, D::Error>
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
    #[allow(
        clippy::ref_option,
        reason = "serde's `with` fixes the signature of `review_txid::serialize`, `fn(&Option<T>, S)` (#1368)"
    )]
    pub(crate) fn serialize<S>(txid: &Option<Txid>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        super::serialize_txid_or(txid.as_ref(), serializer, |none| none.serialize_str(""))
    }

    /// Deserializes one hex string of 32 bytes into the id, the empty text
    /// into none; any other text is refused as `hex_txid` refuses it.
    pub(crate) fn deserialize<'de, D>(deserializer: D) -> Result<Option<Txid>, D::Error>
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
    pub(crate) fn serialize<S>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&crate::primitives::to_base64(bytes))
    }

    /// Deserializes one base64 string into the bytes.
    pub(crate) fn deserialize<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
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
            Self::Certifier => serializer.serialize_str("certifier"),
            Self::PublicKey(key) => serializer.serialize_str(&key.to_hex()),
        }
    }
}

impl<'de> Deserialize<'de> for KeyringRevealer {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        match String::deserialize(deserializer)?.as_str() {
            "certifier" => Ok(Self::Certifier),
            // `validateKeyringRevealer` -> `validatePublicKey` (`ts-stack@edf6e03`
            // `validationHelpers.ts:1243-1246,185-191`), in its words (#582)
            key => crate::wallet::validate_public_key(key, "keyringRevealer")
                .map(KeyringRevealer::PublicKey)
                .map_err(serde::de::Error::custom),
        }
    }
}

/// Serde helpers that read a `Byte[]` member as the reference's wallet does
/// (`normalizeBRC100ByteArray`, `ts-stack@edf6e03` `BRC100ByteEncoding.ts:45-86`;
/// #1859): the array of byte numbers, or the object `JSON.stringify` writes of a
/// `Uint8Array`, `{"0":1,"1":2}`; and the bytes themselves from a deserializer
/// that hands them (`visit_bytes`). The member is written as serde's own array.
/// Use with `#[serde(deserialize_with = "byte_array::byte_member")]`, or
/// `#[serde(deserialize_with = "byte_array::optional_byte_member", default)]` on an `Option`.
pub(crate) mod byte_array {
    use crate::wallet::substrates::byte_fields::typed_object_bytes;
    use serde::de::value::SeqAccessDeserializer;
    use serde::de::{Error, MapAccess, SeqAccess, Unexpected, Visitor};
    use serde::{Deserialize, Deserializer};
    use std::fmt;

    /// Reads a member that must be there.
    pub(crate) fn byte_member<'de, D: Deserializer<'de>>(from: D) -> Result<Vec<u8>, D::Error> {
        Bytes::<false>::deserialize(from).map(|bytes| bytes.0)
    }

    /// Reads a member that may be absent or null.
    pub(crate) fn optional_byte_member<'de, D: Deserializer<'de>>(
        from: D,
    ) -> Result<Option<Vec<u8>>, D::Error> {
        Ok(Option::<Bytes<false>>::deserialize(from)?.map(|bytes| bytes.0))
    }

    /// Reads a named byte field of a protocol message that may be absent or
    /// null: as [`optional_byte_member`], and an object of no key is the empty
    /// byte array, as the reference's field reader takes it
    /// (`normalizeBRC100ByteFields`, `BRC100ByteEncoding.ts:126-144`; #1861).
    /// The authentication message's two byte members are its callers, so it is
    /// read under `auth` (and in this file's tests).
    #[cfg(any(feature = "auth", test))]
    pub(crate) fn optional_byte_field<'de, D: Deserializer<'de>>(
        from: D,
    ) -> Result<Option<Vec<u8>>, D::Error> {
        Ok(Option::<Bytes<true>>::deserialize(from)?.map(|bytes| bytes.0))
    }

    /// The bytes of the object form, or the refusal of a map in the visitor's
    /// own words, whatever kept the object from being one; `empty_object_bytes`
    /// reads an object of no key as no bytes.
    pub(super) fn from_object<'de, A: MapAccess<'de>>(
        fields: A,
        empty_object_bytes: bool,
        expected: &dyn serde::de::Expected,
    ) -> Result<Vec<u8>, A::Error> {
        typed_object_bytes(fields, empty_object_bytes)?
            .ok_or_else(|| Error::invalid_type(Unexpected::Map, expected))
    }

    /// `FIELD`: a named field of a protocol message, where an object of no key
    /// is the empty byte array.
    struct Bytes<const FIELD: bool>(Vec<u8>);

    impl<'de, const FIELD: bool> Deserialize<'de> for Bytes<FIELD> {
        /// A binary format names no kinds to choose by: it holds serde's
        /// sequence, as this crate writes one.
        fn deserialize<D: Deserializer<'de>>(from: D) -> Result<Self, D::Error> {
            if from.is_human_readable() {
                from.deserialize_any(BytesVisitor::<FIELD>)
            } else {
                from.deserialize_seq(BytesVisitor::<FIELD>)
            }
            .map(Self)
        }
    }

    /// Reads the one value of [`Bytes`].
    struct BytesVisitor<const FIELD: bool>;

    impl<'de, const FIELD: bool> Visitor<'de> for BytesVisitor<FIELD> {
        type Value = Vec<u8>;

        // The words of serde's own `Vec` reader, which read these members before.
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a sequence")
        }

        fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<Self::Value, A::Error> {
            Vec::deserialize(SeqAccessDeserializer::new(seq))
        }

        fn visit_map<A: MapAccess<'de>>(self, fields: A) -> Result<Self::Value, A::Error> {
            from_object(fields, FIELD, &self)
        }

        // A deserializer that is no text hands a byte buffer as bytes; the
        // reference takes a `Uint8Array` as it stands (`:82`).
        fn visit_bytes<E: Error>(self, bytes: &[u8]) -> Result<Self::Value, E> {
            Ok(bytes.to_vec())
        }

        fn visit_byte_buf<E: Error>(self, bytes: Vec<u8>) -> Result<Self::Value, E> {
            Ok(bytes)
        }
    }
}

/// Serde helper for optional bytes as BRC-100's `BEEF`, an array of byte
/// numbers (`ts-stack@a970d46b` `Wallet.interfaces.ts:357`, read by
/// `byteArray` in the toolbox's `WalletErrorFromJson.ts:62-81` and by name
/// through `walletByteFieldNames`, `BRC100ByteEncoding.ts:5-23`): written as
/// the array; read from the array, from the object form [`byte_array`] reads, or
/// from the hex text this crate wrote through 0.9.1, so nothing it wrote becomes
/// unreadable by it.
/// Use with `#[serde(with = "byte_array_option", skip_serializing_if = "Option::is_none", default)]`.
pub(crate) mod byte_array_option {
    use serde::de::{Error, MapAccess, SeqAccess, Visitor};
    use serde::{Deserializer, Serialize, Serializer};
    use std::fmt;

    /// Serializes the bytes as one array of byte numbers, or none.
    #[allow(
        clippy::ref_option,
        reason = "serde's `with` fixes the signature of `byte_array_option::serialize`, `fn(&Option<T>, S)` (#1368)"
    )]
    pub(crate) fn serialize<S: Serializer>(
        value: &Option<Vec<u8>>,
        to: S,
    ) -> Result<S::Ok, S::Error> {
        value.serialize(to)
    }

    /// Deserializes an array of byte numbers, or the older hex text, or
    /// none, into the bytes.
    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        from: D,
    ) -> Result<Option<Vec<u8>>, D::Error> {
        from.deserialize_option(OptionalBytes)
    }

    /// Reads none, or one value through [`Bytes`].
    struct OptionalBytes;

    impl<'de> Visitor<'de> for OptionalBytes {
        type Value = Option<Vec<u8>>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("an array of byte numbers, a hex text or null")
        }

        fn visit_none<E: Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_unit<E: Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_some<D: Deserializer<'de>>(self, from: D) -> Result<Self::Value, D::Error> {
            from.deserialize_any(Bytes).map(Some)
        }
    }

    /// Reads the array of byte numbers through `visit_seq`, the object form
    /// through `visit_map`, the hex text through `visit_str` and raw bytes as
    /// [`byte_array`](super::byte_array) reads them, with no intermediate value.
    struct Bytes;

    impl<'de> Visitor<'de> for Bytes {
        type Value = Vec<u8>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("an array of byte numbers or a hex text")
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let mut bytes = Vec::new();
            while let Some(byte) = seq.next_element::<u8>()? {
                bytes.push(byte);
            }
            Ok(bytes)
        }

        fn visit_map<A: MapAccess<'de>>(self, fields: A) -> Result<Self::Value, A::Error> {
            super::byte_array::from_object(fields, false, &self)
        }

        fn visit_bytes<E: Error>(self, bytes: &[u8]) -> Result<Self::Value, E> {
            Ok(bytes.to_vec())
        }

        fn visit_byte_buf<E: Error>(self, bytes: Vec<u8>) -> Result<Self::Value, E> {
            Ok(bytes)
        }

        fn visit_str<E: Error>(self, text: &str) -> Result<Self::Value, E> {
            hex::decode(text).map_err(E::custom)
        }
    }
}

#[cfg(test)]
#[path = "json_forms_tests.rs"]
mod tests;
