//! What a definition and a record are read from (#1673).
//!
//! Each is read through one plain struct that names every member of both
//! (`#[serde(try_from = ..)]`), which the crate's one JSON reader holds as it
//! holds every other struct: read from an object alone, by its members'
//! names, at every depth, a member written twice refused. The conversion then
//! chooses the definition's variant: the first, in declaration order, whose
//! own members are written.
//!
//! The rule: every member that belongs to one of the type's own variants is
//! read as its type, whichever variant the document is read as, so a known
//! member in a shape this crate does not read refuses the document (a basket
//! definition whose `fields` is an array). `null` stands for a member not
//! written. A member that belongs to none of the type's variants is passed
//! over in any shape: a record's token members in a definition read alone
//! among them, each held as written and, being named here, refused when
//! written twice.

use super::definitions::{
    BasketDefinitionData, CertificateDefinitionData, CertificateFieldDescriptor,
    ProtocolDefinitionData,
};
use super::{DefinitionData, DefinitionType, RegistryRecord, TokenData};
use crate::primitives::SeededHashMap;
use crate::util::json;
use crate::wallet::Protocol as WalletProtocol;
use serde::de::Error as _;
use serde::Deserialize;

/// The words a document is refused in that no variant reads.
const NO_VARIANT: &str = "data did not match any variant of untagged enum DefinitionData";

/// Every member a definition of any variant, or a record, is written with:
/// the members the three variants share as each has them, a variant's own
/// optional, and a record's token members.
#[derive(Deserialize)]
pub(super) struct DefinitionWire {
    #[serde(rename = "definitionType")]
    definition_type: DefinitionType,
    #[serde(rename = "basketID")]
    basket_id: Option<String>,
    #[serde(rename = "protocolID")]
    protocol_id: Option<WalletProtocol>,
    #[serde(rename = "type")]
    cert_type: Option<String>,
    fields: Option<SeededHashMap<String, CertificateFieldDescriptor>>,
    name: String,
    #[serde(rename = "iconURL")]
    icon_url: String,
    description: String,
    #[serde(rename = "documentationURL")]
    documentation_url: String,
    #[serde(rename = "registryOperator", default)]
    registry_operator: String,
    /// A record's token members, each held as written: a definition read
    /// alone passes over them in any shape, and a record reads them as a
    /// `TokenData` once it is the record that is read.
    txid: Option<serde_json::Value>,
    #[serde(rename = "outputIndex")]
    output_index: Option<serde_json::Value>,
    satoshis: Option<serde_json::Value>,
    #[serde(rename = "lockingScript")]
    locking_script: Option<serde_json::Value>,
    beef: Option<serde_json::Value>,
}

impl TryFrom<DefinitionWire> for DefinitionData {
    type Error = serde_json::Error;

    /// The first variant, in declaration order, whose own members are
    /// written: a basket by its `basketID`, a protocol by its `protocolID`, a
    /// certificate by its `type` and its `fields`. `definitionType` is kept
    /// as written and chooses nothing.
    fn try_from(wire: DefinitionWire) -> Result<Self, Self::Error> {
        let DefinitionWire {
            definition_type,
            basket_id,
            protocol_id,
            cert_type,
            fields,
            name,
            icon_url,
            description,
            documentation_url,
            registry_operator,
            ..
        } = wire;
        if let Some(basket_id) = basket_id {
            return Ok(Self::Basket(BasketDefinitionData {
                definition_type,
                basket_id,
                name,
                icon_url,
                description,
                documentation_url,
                registry_operator,
            }));
        }
        if let Some(protocol_id) = protocol_id {
            return Ok(Self::Protocol(ProtocolDefinitionData {
                definition_type,
                protocol_id,
                name,
                icon_url,
                description,
                documentation_url,
                registry_operator,
            }));
        }
        let (Some(cert_type), Some(fields)) = (cert_type, fields) else {
            return Err(serde_json::Error::custom(NO_VARIANT));
        };
        Ok(Self::Certificate(CertificateDefinitionData {
            definition_type,
            cert_type,
            name,
            icon_url,
            description,
            documentation_url,
            fields,
            registry_operator,
        }))
    }
}

/// What a record is read from: one object, its definition's members beside
/// its token's, as [`DefinitionWire`] names them all.
#[derive(Deserialize)]
pub(super) struct RecordWire(DefinitionWire);

impl TryFrom<RecordWire> for RegistryRecord {
    type Error = serde_json::Error;

    /// The definition's members read as a definition is, and the token's
    /// read as a `TokenData` is, each through the one reader.
    fn try_from(RecordWire(mut wire): RecordWire) -> Result<Self, Self::Error> {
        let written = [
            ("txid", wire.txid.take()),
            ("outputIndex", wire.output_index.take()),
            ("satoshis", wire.satoshis.take()),
            ("lockingScript", wire.locking_script.take()),
            ("beef", wire.beef.take()),
        ];
        let token = written
            .into_iter()
            .filter_map(|(name, value)| Some((name.to_owned(), value?)))
            .collect();
        Ok(Self {
            definition: wire.try_into()?,
            token: json::from_value::<TokenData>(serde_json::Value::Object(token))?,
        })
    }
}
