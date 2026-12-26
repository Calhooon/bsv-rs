//! Core wallet type definitions.
//!
//! This module provides the foundational types used throughout the wallet module,
//! including security levels, protocols, counterparty identifiers, transaction-related
//! types, and certificate structures. These types are designed to be API-compatible
//! with the TypeScript and Go BSV SDKs.
//!
//! # Type Categories
//!
//! - **Action Types**: `CreateAction`, `SignAction`, `AbortAction`, `ListActions`, `InternalizeAction`
//! - **Output Types**: `ListOutputs`, `RelinquishOutput`, `WalletOutput`
//! - **Certificate Types**: `WalletCertificate`, `AcquireCertificate`, `ListCertificates`, `ProveCertificate`
//! - **Discovery Types**: `DiscoverByIdentityKey`, `DiscoverByAttributes`
//! - **Auth/Chain Types**: Authentication, `GetHeader`, `GetHeight`, `GetNetwork`, `GetVersion`
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::validation;
use crate::transaction::Txid;
use serde::{Deserialize, Serialize};

// =============================================================================
// Hex Serialization Helpers (crate-private since #843: no public contract)
// =============================================================================

/// Serde helper module for serializing `Vec<u8>` as hex strings.
/// Use with `#[serde(with = "hex_bytes")]` on `Vec<u8>` fields.
pub(crate) mod hex_bytes {
    use serde::{Deserialize, Deserializer, Serializer};

    /// Serializes the bytes as one hex string.
    pub(super) fn serialize<S>(bytes: &Vec<u8>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&hex::encode(bytes))
    }

    /// Deserializes one hex string into the bytes.
    pub(super) fn deserialize<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        hex::decode(&s).map_err(serde::de::Error::custom)
    }
}

/// Serde helper module for serializing `Option<Vec<u8>>` as optional hex strings.
/// Use with `#[serde(with = "hex_bytes_option", skip_serializing_if = "Option::is_none")]`
/// on `Option<Vec<u8>>` fields.
pub(crate) mod hex_bytes_option {
    use serde::{Deserialize, Deserializer, Serializer};

    /// Serializes the bytes as one hex string, or none.
    #[allow(
        clippy::ref_option,
        reason = "serde's `with` fixes the signature of `hex_bytes_option::serialize`, `fn(&Option<T>, S)` (#1368)"
    )]
    pub(super) fn serialize<S>(bytes: &Option<Vec<u8>>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match bytes {
            Some(b) => serializer.serialize_str(&hex::encode(b)),
            None => serializer.serialize_none(),
        }
    }

    /// Deserializes one hex string, or none, into the bytes.
    pub(super) fn deserialize<'de, D>(deserializer: D) -> Result<Option<Vec<u8>>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let opt: Option<String> = Option::deserialize(deserializer)?;
        match opt {
            Some(s) => hex::decode(&s).map(Some).map_err(serde::de::Error::custom),
            None => Ok(None),
        }
    }
}

/// Serde helper module for a [`Txid`] as its hex text.
/// Use with `#[serde(with = "hex_txid")]` on `Txid` fields.
pub(crate) mod hex_txid {
    use crate::transaction::Txid;
    use serde::{Deserialize, Deserializer, Serializer};

    /// The id of a text the helpers' checks have passed: the same decode and
    /// the same length check, in the same words, as before the type (#843).
    pub(super) fn checked<E: serde::de::Error>(text: &str) -> Result<Txid, E> {
        let bytes = hex::decode(text).map_err(E::custom)?;
        if bytes.len() != 32 {
            return Err(E::custom(format!(
                "expected 32 bytes for txid, got {}",
                bytes.len()
            )));
        }
        Txid::from_hex(text).map_err(E::custom)
    }

    /// Serializes the id as one hex string.
    pub(crate) fn serialize<S>(txid: &Txid, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&txid.to_string())
    }

    /// Deserializes one hex string of 32 bytes into the id.
    pub(crate) fn deserialize<'de, D>(deserializer: D) -> Result<Txid, D::Error>
    where
        D: Deserializer<'de>,
    {
        checked(&String::deserialize(deserializer)?)
    }
}

/// Serde helper module for serializing `Option<Vec<Txid>>` as optional array of hex strings.
/// Use with `#[serde(with = "hex_txid_vec_option", skip_serializing_if = "Option::is_none", default)]`
pub(crate) mod hex_txid_vec_option {
    use crate::transaction::Txid;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    /// Serializes each id as a hex string, or none.
    #[allow(
        clippy::ref_option,
        reason = "serde's `with` fixes the signature of `hex_txid_vec_option::serialize`, `fn(&Option<T>, S)` (#1368)"
    )]
    pub(super) fn serialize<S>(txids: &Option<Vec<Txid>>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match txids {
            Some(vec) => {
                let hex_strings: Vec<String> = vec.iter().map(Txid::to_string).collect();
                hex_strings.serialize(serializer)
            }
            None => serializer.serialize_none(),
        }
    }

    /// Deserializes an array of hex strings of 32 bytes each, or none, into the ids.
    pub(super) fn deserialize<'de, D>(deserializer: D) -> Result<Option<Vec<Txid>>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let opt: Option<Vec<String>> = Option::deserialize(deserializer)?;
        opt.map(|texts| texts.iter().map(|s| super::hex_txid::checked(s)).collect())
            .transpose()
    }
}

mod basic;
pub use basic::{Counterparty, Network, Protocol, SatoshiValue, SecurityLevel, MAX_SATOSHIS};

// =============================================================================
// Outpoint
// =============================================================================

/// A transaction outpoint (txid + output index).
///
/// Serializes to/from string format "txid.vout" (e.g., "abc123...def.0") for cross-SDK compatibility.
/// Deserialization also accepts object format { "txid": "hex...", "vout": N } for flexibility.
#[doc = include_str!("types/one_txid_843w1.md")]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Outpoint {
    /// The transaction ID.
    pub txid: Txid,
    /// The output index within the transaction.
    pub vout: u32,
}

impl Serialize for Outpoint {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        // Serialize as string format "txid.vout" for cross-SDK compatibility
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for Outpoint {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        use serde::de::{self, MapAccess, Visitor};

        struct OutpointVisitor;

        impl<'de> Visitor<'de> for OutpointVisitor {
            type Value = Outpoint;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter
                    .write_str("a string like 'txid.vout' or an object with txid and vout fields")
            }

            fn visit_str<E>(self, s: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Outpoint::from_string(s).map_err(de::Error::custom)
            }

            fn visit_map<M>(self, mut map: M) -> Result<Self::Value, M::Error>
            where
                M: MapAccess<'de>,
            {
                let mut txid: Option<Txid> = None;
                let mut vout: Option<u32> = None;

                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "txid" => {
                            let hex: String = map.next_value()?;
                            let bytes =
                                crate::primitives::from_hex(&hex).map_err(de::Error::custom)?;
                            if bytes.len() != 32 {
                                return Err(de::Error::custom("txid must be 32 bytes"));
                            }
                            txid = Some(Txid::from_hex(&hex).map_err(de::Error::custom)?);
                        }
                        "vout" => {
                            vout = Some(map.next_value()?);
                        }
                        _ => {
                            let _: de::IgnoredAny = map.next_value()?;
                        }
                    }
                }

                let txid = txid.ok_or_else(|| de::Error::missing_field("txid"))?;
                let vout = vout.ok_or_else(|| de::Error::missing_field("vout"))?;
                Ok(Outpoint { txid, vout })
            }
        }

        deserializer.deserialize_any(OutpointVisitor)
    }
}

impl Outpoint {
    /// Creates a new outpoint.
    #[must_use]
    pub fn new(txid: Txid, vout: u32) -> Self {
        Self { txid, vout }
    }

    /// Parses an outpoint from the string format "txid.vout".
    ///
    /// # Errors
    ///
    /// [`Error::WalletError`](crate::Error::WalletError) for a text that is not
    /// two parts joined by one `.`, for a txid part that is not 64 bytes long,
    /// and for a vout that is not a decimal `u32`;
    /// [`Error::InvalidHex`](crate::Error::InvalidHex) for a txid part of 64
    /// bytes that are not all hex digits. A refusal names the length of the
    /// text it refused in characters, never the text.
    pub fn from_string(s: &str) -> crate::Result<Self> {
        let parts = s.split_once('.').filter(|(_, vout)| !vout.contains('.'));
        let Some((txid_hex, vout)) = parts else {
            return Err(crate::Error::WalletError(format!(
                "Invalid outpoint format: expected 'txid.vout', got an outpoint text of {} characters",
                s.chars().count()
            )));
        };

        if txid_hex.len() != 64 {
            return Err(crate::Error::WalletError(format!(
                "Invalid txid length: expected 64 hex chars, got {}",
                txid_hex.len()
            )));
        }

        crate::primitives::from_hex(txid_hex)?;
        let txid = Txid::from_hex(txid_hex)?;

        let vout: u32 = vout.parse().map_err(|_| {
            crate::Error::WalletError(format!(
                "Invalid vout: a vout text of {} characters",
                vout.chars().count()
            ))
        })?;

        Ok(Self { txid, vout })
    }
}

impl std::fmt::Display for Outpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}", self.txid, self.vout)
    }
}

mod actions;
pub use actions::{
    ActionStatus, CreateActionInput, CreateActionOptions, CreateActionOutput, CreateActionResult,
    ReviewActionResult, ReviewActionResultStatus, SendWithResult, SendWithResultStatus,
    SignableTransaction, TrustSelf, WalletAction, WalletActionInput, WalletActionOutput,
};
mod outputs;
pub use outputs::{
    ListOutputsArgs, ListOutputsResult, RelinquishOutputArgs, RelinquishOutputResult, WalletOutput,
};
mod certificates;
pub use certificates::{
    AcquireCertificateArgs, AcquisitionProtocol, CertificateResult, DiscoverByAttributesArgs,
    DiscoverByIdentityKeyArgs, DiscoverCertificatesResult, IdentityCertificate, IdentityCertifier,
    KeyringRevealer, ListCertificatesArgs, ListCertificatesResult, ProveCertificateArgs,
    ProveCertificateResult, RelinquishCertificateArgs, RelinquishCertificateResult,
    WalletCertificate,
};

// =============================================================================
// Key Linkage Types
// =============================================================================

mod json_forms;
pub(crate) use json_forms::byte_array;
use json_forms::{base64_bytes, byte_array_option, hex_txid_option, review_txid};
mod linkage;
pub use linkage::{
    KeyLinkageResult, RevealCounterpartyKeyLinkageResult, RevealSpecificKeyLinkageResult,
};

mod modes;
pub use modes::{OutputInclude, QueryMode};
mod action_args;
pub use action_args::{
    AbortActionArgs, AbortActionResult, CreateActionArgs, ListActionsArgs, ListActionsResult,
    SignActionArgs, SignActionOptions, SignActionResult, SignActionSpend,
};

/// The released shape of [`SignActionArgs::spends`], named once so the serde
/// derive's expansion names it too (#1166).
#[allow(
    clippy::disallowed_types,
    reason = "a public shape released on the standard hasher"
)]
pub(crate) type SpendsByInput = std::collections::HashMap<u32, SignActionSpend>;

// =============================================================================
// Internalize Action Types
// =============================================================================

/// Payment remittance information for wallet payments.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WalletPayment {
    /// Payment-level derivation prefix used by the sender.
    pub derivation_prefix: String,
    /// Output-level derivation suffix used by the sender.
    pub derivation_suffix: String,
    /// Public identity key of the sender.
    pub sender_identity_key: String,
}

/// Basket insertion remittance information.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BasketInsertion {
    /// Basket to place the output in.
    pub basket: String,
    /// Optional custom instructions for the output.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub custom_instructions: Option<String>,
    /// Optional tags for the output.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tags: Option<Vec<String>>,
}

mod internalize_output;
pub use internalize_output::InternalizeOutput;

/// Arguments for internalizing a transaction.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InternalizeActionArgs {
    /// Transaction in atomic BEEF format (an array of byte numbers in JSON, #105).
    #[serde(deserialize_with = "byte_array::byte_member")]
    pub tx: Vec<u8>,
    /// Metadata about outputs to internalize.
    pub outputs: Vec<InternalizeOutput>,
    /// Human-readable description of the transaction.
    pub description: String,
    /// Optional labels for the transaction.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub labels: Option<Vec<String>>,
    /// Whether to seek user permission if required.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seek_permission: Option<bool>,
}

/// Result of internalizing a transaction.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InternalizeActionResult {
    /// True if the transaction was accepted.
    pub accepted: bool,
}

mod chain;
pub use chain::{
    AuthenticatedResult, GetHeaderArgs, GetHeaderResult, GetHeightResult, GetNetworkResult,
    GetVersionResult,
};
mod validate;
pub(crate) use validate::check_protocol_name;
pub use validate::{
    validate_description, validate_key_id, validate_protocol_name, validate_satoshis,
};

#[cfg(test)]
#[path = "types_tests.rs"]
mod tests;
