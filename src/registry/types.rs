//! Registry type definitions.
//!
//! This module provides all the type definitions for the registry module,
//! including definition types for baskets, protocols, and certificates,
//! as well as query types and token data structures.
//!
//! ## Cross-SDK Compatibility
//!
//! All types use specific JSON field names to match Go/TypeScript SDKs:
//! - `basketID` (not `basketId`)
//! - `iconURL` (not `iconUrl`)
//! - `documentationURL` (not `documentationUrl`)
//! - `protocolID` (not `protocolId`)

use crate::transaction::Txid;
#[cfg(test)]
use crate::wallet::{Protocol as WalletProtocol, SecurityLevel};
use serde::{Deserialize, Serialize};

mod definitions;
mod queries;
mod wire;

pub use definitions::{
    deserialize_wallet_protocol, BasketDefinitionData, CertificateDefinitionData,
    CertificateFieldDescriptor, ProtocolDefinitionData,
};
pub use queries::{BasketQuery, CertificateQuery, ProtocolQuery};

// =============================================================================
// Definition Type
// =============================================================================

crate::util::non_exhaustive::non_exhaustive_enum! {
    path = bsv_rs::registry::DefinitionType;
/// Type of registry definition.
///
/// Determines which registry service and topic are used for registration
/// and resolution of definitions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum DefinitionType {
    /// Basket definition (output categorization).
    Basket,
    /// Protocol definition (application protocol registration).
    Protocol,
    /// Certificate type definition (identity certificate schema).
    Certificate,
}
}

impl DefinitionType {
    /// Returns the definition type as a string.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Basket => "basket",
            Self::Protocol => "protocol",
            Self::Certificate => "certificate",
        }
    }

    /// Parses a definition type from a string.
    ///
    /// Reads `"basket"`, `"protocol"` and `"certificate"` case for case, as
    /// serde reads this type and the reference compares its definition type
    /// (`RegistryClient.ts:168,175,189` at `ts-stack@edf6e03`); any other
    /// text, another case included, is `None` (#819).
    ///
    /// Note: Prefer using `str::parse()` via the `FromStr` trait for a more
    /// idiomatic interface.
    #[must_use]
    pub fn try_from_str(s: &str) -> Option<Self> {
        match s {
            "basket" => Some(Self::Basket),
            "protocol" => Some(Self::Protocol),
            "certificate" => Some(Self::Certificate),
            _ => None,
        }
    }

    /// Returns the lookup service name for this definition type.
    #[must_use]
    pub fn lookup_service(&self) -> &'static str {
        match self {
            Self::Basket => super::LS_BASKETMAP,
            Self::Protocol => super::LS_PROTOMAP,
            Self::Certificate => super::LS_CERTMAP,
        }
    }

    /// Returns the broadcast topic for this definition type.
    #[must_use]
    pub fn broadcast_topic(&self) -> &'static str {
        match self {
            Self::Basket => super::TM_BASKETMAP,
            Self::Protocol => super::TM_PROTOMAP,
            Self::Certificate => super::TM_CERTMAP,
        }
    }

    /// Returns the wallet basket name for this definition type.
    #[must_use]
    pub fn wallet_basket(&self) -> &'static str {
        match self {
            Self::Basket => "basketmap",
            Self::Protocol => "protomap",
            Self::Certificate => "certmap",
        }
    }

    /// Returns the wallet protocol tuple for this definition type.
    #[must_use]
    pub fn wallet_protocol(&self) -> (u8, &'static str) {
        match self {
            Self::Basket => super::BASKETMAP_PROTOCOL,
            Self::Protocol => super::PROTOMAP_PROTOCOL,
            Self::Certificate => super::CERTMAP_PROTOCOL,
        }
    }

    /// The PushDrop script's field count, the operator's signature last
    /// (`registryTokenValidation.ts:13-17,29`; 6/6/7 before #543).
    #[must_use]
    pub fn expected_field_count(&self) -> usize {
        match self {
            Self::Basket => 7, // basketID, name, iconURL, description, documentationURL, registryOperator, signature
            Self::Protocol => 7, // protocolID(JSON), name, iconURL, description, documentationURL, registryOperator, signature
            Self::Certificate => 8, // type, name, iconURL, description, documentationURL, fields(JSON), registryOperator, signature
        }
    }
}

impl std::fmt::Display for DefinitionType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

impl std::str::FromStr for DefinitionType {
    type Err = crate::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::try_from_str(s).ok_or_else(|| {
            crate::Error::InvalidDefinitionData(format!(
                "Unknown definition type: a text of {} characters",
                s.chars().count()
            ))
        })
    }
}

// =============================================================================
// Token Data
// =============================================================================

/// Token data representing an on-chain UTXO.
///
/// Contains the transaction reference and locking script for a registry entry,
/// along with optional BEEF data for SPV verification.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TokenData {
    /// The transaction's id: a [`Txid`] since #843 (text until then), written
    /// and read in JSON as the same 64 hex digits (lower case; either case
    /// read, any other text refused).
    #[serde(with = "crate::wallet::types::hex_txid")]
    pub txid: Txid,
    /// Output index in the transaction.
    pub output_index: u32,
    /// Satoshi value of the output.
    pub satoshis: u64,
    /// Locking script (hex string).
    pub locking_script: String,
    /// BEEF for SPV (optional): one immutable buffer the records of one listing
    /// share; serialized as a sequence of bytes, as a `Vec<u8>` is.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub beef: Option<std::sync::Arc<[u8]>>,
}

impl TokenData {
    /// Creates a new `TokenData` instance.
    #[must_use]
    pub fn new(txid: Txid, output_index: u32, satoshis: u64, locking_script: String) -> Self {
        Self {
            txid,
            output_index,
            satoshis,
            locking_script,
            beef: None,
        }
    }

    /// Creates a new `TokenData` instance with BEEF data (a caller with an owned `Vec<u8>` passes `bytes.into()`).
    #[must_use]
    pub fn with_beef(
        txid: Txid,
        output_index: u32,
        satoshis: u64,
        locking_script: String,
        beef: std::sync::Arc<[u8]>,
    ) -> Self {
        Self {
            txid,
            output_index,
            satoshis,
            locking_script,
            beef: Some(beef),
        }
    }

    /// Returns the outpoint string (txid.outputIndex format).
    #[must_use]
    pub fn outpoint(&self) -> String {
        format!("{}.{}", self.txid, self.output_index)
    }
}

// =============================================================================
// Definition Data Enum
// =============================================================================

crate::util::non_exhaustive::non_exhaustive_enum! {
    path = bsv_rs::registry::DefinitionData;
/// Union type for all definition data types.
///
/// This enum allows treating all definition types uniformly in the client.
/// Written as the variant's own object. Read through a plain struct that
/// names every member (`types/wire.rs`): the first variant, in declaration
/// order, whose own members are written. This crate's own JSON reader reads
/// that struct from an object alone; a reader a caller brings reads it by
/// that reader's own rule for a plain struct.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged, try_from = "wire::DefinitionWire")]
#[non_exhaustive]
pub enum DefinitionData {
    /// Basket definition.
    Basket(BasketDefinitionData),
    /// Protocol definition.
    Protocol(ProtocolDefinitionData),
    /// Certificate definition.
    Certificate(CertificateDefinitionData),
}
}

impl DefinitionData {
    /// Returns the definition type.
    pub fn get_definition_type(&self) -> DefinitionType {
        match self {
            Self::Basket(_) => DefinitionType::Basket,
            Self::Protocol(_) => DefinitionType::Protocol,
            Self::Certificate(_) => DefinitionType::Certificate,
        }
    }

    /// Returns the registry operator.
    pub fn get_registry_operator(&self) -> &str {
        match self {
            Self::Basket(d) => &d.registry_operator,
            Self::Protocol(d) => &d.registry_operator,
            Self::Certificate(d) => &d.registry_operator,
        }
    }

    /// Sets the registry operator.
    pub fn set_registry_operator(&mut self, operator: String) {
        match self {
            Self::Basket(d) => d.registry_operator = operator,
            Self::Protocol(d) => d.registry_operator = operator,
            Self::Certificate(d) => d.registry_operator = operator,
        }
    }

    /// Returns the identifier for this definition.
    pub fn identifier(&self) -> String {
        match self {
            Self::Basket(d) => d.basket_id.clone(),
            Self::Protocol(d) => d.identifier(),
            Self::Certificate(d) => d.cert_type.clone(),
        }
    }

    /// Returns the name.
    pub fn name(&self) -> &str {
        match self {
            Self::Basket(d) => &d.name,
            Self::Protocol(d) => &d.name,
            Self::Certificate(d) => &d.name,
        }
    }

    /// Builds PushDrop fields for this definition.
    ///
    /// # Errors
    ///
    /// None is reached: a basket's and a protocol's fields are never refused,
    /// and a certificate's field descriptors always serialize (the
    /// `Error::RegistryError` of
    /// [`CertificateDefinitionData::to_pushdrop_fields`](crate::registry::CertificateDefinitionData::to_pushdrop_fields)).
    pub fn to_pushdrop_fields(&self, registry_operator: &str) -> crate::Result<Vec<Vec<u8>>> {
        match self {
            Self::Basket(d) => Ok(d.to_pushdrop_fields(registry_operator)),
            Self::Protocol(d) => d.to_pushdrop_fields(registry_operator),
            Self::Certificate(d) => d.to_pushdrop_fields(registry_operator),
        }
    }

    /// Returns as basket data if this is a basket definition.
    pub fn as_basket(&self) -> Option<&BasketDefinitionData> {
        match self {
            Self::Basket(d) => Some(d),
            _ => None,
        }
    }

    /// Returns as protocol data if this is a protocol definition.
    pub fn as_protocol(&self) -> Option<&ProtocolDefinitionData> {
        match self {
            Self::Protocol(d) => Some(d),
            _ => None,
        }
    }

    /// Returns as certificate data if this is a certificate definition.
    pub fn as_certificate(&self) -> Option<&CertificateDefinitionData> {
        match self {
            Self::Certificate(d) => Some(d),
            _ => None,
        }
    }
}

impl From<BasketDefinitionData> for DefinitionData {
    fn from(d: BasketDefinitionData) -> Self {
        Self::Basket(d)
    }
}

impl From<ProtocolDefinitionData> for DefinitionData {
    fn from(d: ProtocolDefinitionData) -> Self {
        Self::Protocol(d)
    }
}

impl From<CertificateDefinitionData> for DefinitionData {
    fn from(d: CertificateDefinitionData) -> Self {
        Self::Certificate(d)
    }
}

// =============================================================================
// Registry Record
// =============================================================================

/// A registry record combining definition data with on-chain token data.
///
/// This represents a complete registry entry including both the definition
/// information and the UTXO details. Written as one object, the definition's
/// members beside the token's, and read through a plain struct that names
/// every member of both (`types/wire.rs`). This crate's own JSON reader
/// reads that struct from an object alone; a reader a caller brings reads it
/// by that reader's own rule for a plain struct.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(try_from = "wire::RecordWire")]
pub struct RegistryRecord {
    /// The definition data.
    #[serde(flatten)]
    pub definition: DefinitionData,
    /// The token data.
    #[serde(flatten)]
    pub token: TokenData,
}

impl RegistryRecord {
    /// Creates a new registry record.
    pub fn new(definition: DefinitionData, token: TokenData) -> Self {
        Self { definition, token }
    }

    /// Creates a basket registry record.
    #[must_use]
    pub fn basket(definition: BasketDefinitionData, token: TokenData) -> Self {
        Self {
            definition: DefinitionData::Basket(definition),
            token,
        }
    }

    /// Creates a protocol registry record.
    #[must_use]
    pub fn protocol(definition: ProtocolDefinitionData, token: TokenData) -> Self {
        Self {
            definition: DefinitionData::Protocol(definition),
            token,
        }
    }

    /// Creates a certificate registry record.
    pub fn certificate(definition: CertificateDefinitionData, token: TokenData) -> Self {
        Self {
            definition: DefinitionData::Certificate(definition),
            token,
        }
    }

    /// Returns the token data.
    pub fn token(&self) -> &TokenData {
        &self.token
    }

    /// Returns the definition type.
    pub fn get_definition_type(&self) -> DefinitionType {
        self.definition.get_definition_type()
    }

    /// Returns the registry operator.
    pub fn get_registry_operator(&self) -> &str {
        self.definition.get_registry_operator()
    }

    /// Returns the identifier.
    pub fn identifier(&self) -> String {
        self.definition.identifier()
    }

    /// Returns the transaction ID (a [`Txid`] since #843).
    pub fn txid(&self) -> Txid {
        self.token.txid
    }

    /// Returns the output index.
    pub fn output_index(&self) -> u32 {
        self.token.output_index
    }

    /// Returns the outpoint string.
    pub fn outpoint(&self) -> String {
        self.token.outpoint()
    }

    /// Returns as basket definition if this is a basket record.
    pub fn as_basket(&self) -> Option<&BasketDefinitionData> {
        self.definition.as_basket()
    }

    /// Returns as protocol definition if this is a protocol record.
    pub fn as_protocol(&self) -> Option<&ProtocolDefinitionData> {
        self.definition.as_protocol()
    }

    /// Returns as certificate definition if this is a certificate record.
    pub fn as_certificate(&self) -> Option<&CertificateDefinitionData> {
        self.definition.as_certificate()
    }
}

// =============================================================================
// Tests
// =============================================================================

#[cfg(test)]
#[path = "types_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "wire_read_tests.rs"]
mod wire_read_tests;

#[cfg(test)]
#[path = "wire_differential_tests.rs"]
mod wire_differential_tests;
