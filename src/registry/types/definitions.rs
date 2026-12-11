//! The three definition records: a basket, a protocol and a certificate type.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::DefinitionType;
use crate::primitives::SeededHashMap;
use crate::wallet::{Protocol as WalletProtocol, SecurityLevel};
use serde::{Deserialize, Serialize};

// =============================================================================
// Basket Definition
// =============================================================================

/// Basket definition data.
///
/// Defines a basket for categorizing transaction outputs. Baskets are used
/// by wallets to organize and filter outputs.
///
/// # PushDrop Fields (6 total)
/// 0: basketID
/// 1: name
/// 2: iconURL
/// 3: description
/// 4: documentationURL
/// 5: registryOperator
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BasketDefinitionData {
    /// Definition type (always "basket").
    #[serde(rename = "definitionType")]
    pub definition_type: DefinitionType,
    /// Unique basket identifier (e.g., `"my_basket"`).
    #[serde(rename = "basketID")]
    pub basket_id: String,
    /// Human-readable name.
    pub name: String,
    /// Icon URL.
    #[serde(rename = "iconURL")]
    pub icon_url: String,
    /// Description.
    pub description: String,
    /// Documentation URL.
    #[serde(rename = "documentationURL")]
    pub documentation_url: String,
    /// Registry operator public key (hex string).
    /// This is automatically set during registration.
    #[serde(
        rename = "registryOperator",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub registry_operator: String,
}

impl BasketDefinitionData {
    /// Creates a new `BasketDefinitionData` with required fields.
    pub fn new(basket_id: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            definition_type: DefinitionType::Basket,
            basket_id: basket_id.into(),
            name: name.into(),
            icon_url: String::new(),
            description: String::new(),
            documentation_url: String::new(),
            registry_operator: String::new(),
        }
    }

    /// Sets the icon URL.
    #[must_use]
    pub fn with_icon_url(mut self, url: impl Into<String>) -> Self {
        self.icon_url = url.into();
        self
    }

    /// Sets the description.
    #[must_use]
    pub fn with_description(mut self, desc: impl Into<String>) -> Self {
        self.description = desc.into();
        self
    }

    /// Sets the documentation URL.
    #[must_use]
    pub fn with_documentation_url(mut self, url: impl Into<String>) -> Self {
        self.documentation_url = url.into();
        self
    }

    /// Returns the identifier for this definition.
    #[must_use]
    pub fn identifier(&self) -> &str {
        &self.basket_id
    }

    /// Returns the definition type.
    #[must_use]
    pub fn get_definition_type(&self) -> DefinitionType {
        DefinitionType::Basket
    }

    /// Returns the registry operator.
    #[must_use]
    pub fn get_registry_operator(&self) -> &str {
        &self.registry_operator
    }

    /// Builds PushDrop fields for this definition.
    #[must_use]
    pub fn to_pushdrop_fields(&self, registry_operator: &str) -> Vec<Vec<u8>> {
        texts_as_fields(&[
            &self.basket_id,
            &self.name,
            &self.icon_url,
            &self.description,
            &self.documentation_url,
            registry_operator,
        ])
    }

    /// Creates from PushDrop fields.
    ///
    /// # Errors
    ///
    /// `Error::InvalidDefinitionData` when there are not exactly six fields, or
    /// when a field is not UTF-8 (naming the field).
    pub fn from_pushdrop_fields(fields: &[Vec<u8>]) -> crate::Result<Self> {
        let [basket_id, name, icon_url, description, documentation_url, registry_operator] = fields
        else {
            return Err(field_count_refusal(6, "basket", fields));
        };
        let basket_id = field_text(basket_id, "basketID")?;
        let texts = DescriptiveTexts::read(name, icon_url, description, documentation_url)?;
        let registry_operator = field_text(registry_operator, "registryOperator")?;

        Ok(Self {
            definition_type: DefinitionType::Basket,
            basket_id,
            name: texts.name,
            icon_url: texts.icon_url,
            description: texts.description,
            documentation_url: texts.documentation_url,
            registry_operator,
        })
    }
}

// =============================================================================
// Protocol Definition
// =============================================================================

/// Protocol definition data.
///
/// Defines a wallet protocol with its security level and metadata.
/// Protocols are used for key derivation and data signing operations.
///
/// # PushDrop Fields (6 total)
/// 0: protocolID (JSON: [securityLevel, "protocolName"])
/// 1: name
/// 2: iconURL
/// 3: description
/// 4: documentationURL
/// 5: registryOperator
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtocolDefinitionData {
    /// Definition type (always "protocol").
    #[serde(rename = "definitionType")]
    pub definition_type: DefinitionType,
    /// Wallet protocol identifier (security level and protocol name).
    #[serde(rename = "protocolID")]
    pub protocol_id: WalletProtocol,
    /// Human-readable name.
    pub name: String,
    /// Icon URL.
    #[serde(rename = "iconURL")]
    pub icon_url: String,
    /// Description.
    pub description: String,
    /// Documentation URL.
    #[serde(rename = "documentationURL")]
    pub documentation_url: String,
    /// Registry operator public key (hex string).
    /// This is automatically set during registration.
    #[serde(
        rename = "registryOperator",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub registry_operator: String,
}

impl ProtocolDefinitionData {
    /// Creates a new `ProtocolDefinitionData` with required fields.
    pub fn new(protocol_id: WalletProtocol, name: impl Into<String>) -> Self {
        Self {
            definition_type: DefinitionType::Protocol,
            protocol_id,
            name: name.into(),
            icon_url: String::new(),
            description: String::new(),
            documentation_url: String::new(),
            registry_operator: String::new(),
        }
    }

    /// Sets the icon URL.
    #[must_use]
    pub fn with_icon_url(mut self, url: impl Into<String>) -> Self {
        self.icon_url = url.into();
        self
    }

    /// Sets the description.
    #[must_use]
    pub fn with_description(mut self, desc: impl Into<String>) -> Self {
        self.description = desc.into();
        self
    }

    /// Sets the documentation URL.
    #[must_use]
    pub fn with_documentation_url(mut self, url: impl Into<String>) -> Self {
        self.documentation_url = url.into();
        self
    }

    /// Returns the identifier for this definition.
    /// Format: `[securityLevel, "protocolName"]`
    #[must_use]
    pub fn identifier(&self) -> String {
        format!(
            "[{}, \"{}\"]",
            self.protocol_id.security_level as u8, self.protocol_id.protocol_name
        )
    }

    /// Returns the definition type.
    #[must_use]
    pub fn get_definition_type(&self) -> DefinitionType {
        DefinitionType::Protocol
    }

    /// Returns the registry operator.
    #[must_use]
    pub fn get_registry_operator(&self) -> &str {
        &self.registry_operator
    }

    /// Builds PushDrop fields for this definition.
    ///
    /// # Errors
    ///
    /// None is reached: every text is written as given. The `Result` is the
    /// shape the three definitions' doors share.
    pub fn to_pushdrop_fields(&self, registry_operator: &str) -> crate::Result<Vec<Vec<u8>>> {
        // JSON.stringify(data.protocolID), `[1,"name"]` (RegistryClient.ts:697; #543)
        let protocol = &self.protocol_id;
        let protocol_json =
            serde_json::json!([protocol.security_level as u8, protocol.protocol_name]).to_string();

        Ok(texts_as_fields(&[
            &protocol_json,
            &self.name,
            &self.icon_url,
            &self.description,
            &self.documentation_url,
            registry_operator,
        ]))
    }

    /// Creates from PushDrop fields.
    ///
    /// # Errors
    ///
    /// `Error::InvalidDefinitionData` when there are not exactly six fields, or
    /// when a field is not UTF-8 (naming the field); then the errors of
    /// [`deserialize_wallet_protocol`] for the protocol ID field.
    pub fn from_pushdrop_fields(fields: &[Vec<u8>]) -> crate::Result<Self> {
        let [protocol_id, name, icon_url, description, documentation_url, registry_operator] =
            fields
        else {
            return Err(field_count_refusal(6, "protocol", fields));
        };
        let protocol_json = field_text(protocol_id, "protocolID JSON")?;
        let protocol_id = deserialize_wallet_protocol(&protocol_json)?;
        let texts = DescriptiveTexts::read(name, icon_url, description, documentation_url)?;
        let registry_operator = field_text(registry_operator, "registryOperator")?;

        Ok(Self {
            definition_type: DefinitionType::Protocol,
            protocol_id,
            name: texts.name,
            icon_url: texts.icon_url,
            description: texts.description,
            documentation_url: texts.documentation_url,
            registry_operator,
        })
    }
}

/// Deserializes a wallet protocol from JSON string.
/// Format: [securityLevel, "protocolName"]
///
/// # Errors
///
/// `Error::InvalidDefinitionData` when `s` is not a JSON array of two
/// members, its first member not a whole number from 0 to 2, or its second
/// not a string.
pub fn deserialize_wallet_protocol(s: &str) -> crate::Result<WalletProtocol> {
    let arr: Vec<serde_json::Value> = serde_json::from_str(s).map_err(|e| {
        crate::Error::InvalidDefinitionData(format!("Invalid wallet protocol format: {e}"))
    })?;

    let [security_level, protocol] = arr.as_slice() else {
        return Err(crate::Error::InvalidDefinitionData(
            "Invalid wallet protocol format, expected array of length 2".to_string(),
        ));
    };

    let security_level = security_level
        .as_u64()
        .ok_or_else(|| crate::Error::InvalidDefinitionData("Invalid security level".to_string()))?;

    if security_level > 2 {
        return Err(crate::Error::InvalidDefinitionData(
            "Security level must be 0, 1, or 2".to_string(),
        ));
    }

    let protocol = protocol
        .as_str()
        .ok_or_else(|| crate::Error::InvalidDefinitionData("Invalid protocol ID".to_string()))?;

    let sec_level = match security_level {
        0 => SecurityLevel::Silent,
        1 => SecurityLevel::App,
        2 => SecurityLevel::Counterparty,
        _ => unreachable!(),
    };

    Ok(WalletProtocol::new(sec_level, protocol))
}

// =============================================================================
// Certificate Field Descriptor
// =============================================================================

/// Describes a field in a certificate definition.
///
/// Used to define the schema for certificate fields with metadata
/// for UI display and validation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertificateFieldDescriptor {
    /// User-friendly name for the field.
    #[serde(rename = "friendlyName")]
    pub friendly_name: String,
    /// Description of the field.
    pub description: String,
    /// Field type: "text", "imageURL", or "other".
    #[serde(rename = "type")]
    pub field_type: String,
    /// Icon identifier for the field.
    #[serde(rename = "fieldIcon")]
    pub field_icon: String,
}

impl CertificateFieldDescriptor {
    /// Creates a new text field descriptor.
    pub fn text(friendly_name: impl Into<String>) -> Self {
        Self {
            friendly_name: friendly_name.into(),
            description: String::new(),
            field_type: "text".to_string(),
            field_icon: String::new(),
        }
    }

    /// Creates a new imageURL field descriptor.
    pub fn image_url(friendly_name: impl Into<String>) -> Self {
        Self {
            friendly_name: friendly_name.into(),
            description: String::new(),
            field_type: "imageURL".to_string(),
            field_icon: String::new(),
        }
    }

    /// Creates a new field descriptor with custom type.
    pub fn new(friendly_name: impl Into<String>, field_type: impl Into<String>) -> Self {
        Self {
            friendly_name: friendly_name.into(),
            description: String::new(),
            field_type: field_type.into(),
            field_icon: String::new(),
        }
    }

    /// Sets the description.
    #[must_use]
    pub fn with_description(mut self, desc: impl Into<String>) -> Self {
        self.description = desc.into();
        self
    }

    /// Sets the field icon.
    #[must_use]
    pub fn with_icon(mut self, icon: impl Into<String>) -> Self {
        self.field_icon = icon.into();
        self
    }
}

// =============================================================================
// Certificate Definition
// =============================================================================

/// Certificate type definition data.
///
/// Defines a certificate type with its fields and metadata.
/// Certificate types are used for identity verification and attestation.
///
/// # PushDrop Fields (7 total)
/// 0: type (certificate type identifier)
/// 1: name
/// 2: iconURL
/// 3: description
/// 4: documentationURL
/// 5: fields (JSON map of field descriptors)
/// 6: registryOperator
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertificateDefinitionData {
    /// Definition type (always "certificate").
    #[serde(rename = "definitionType")]
    pub definition_type: DefinitionType,
    /// Certificate type identifier (typically base64 of 32-byte type ID).
    #[serde(rename = "type")]
    pub cert_type: String,
    /// Human-readable name.
    pub name: String,
    /// Icon URL.
    #[serde(rename = "iconURL")]
    pub icon_url: String,
    /// Description.
    pub description: String,
    /// Documentation URL.
    #[serde(rename = "documentationURL")]
    pub documentation_url: String,
    /// Certificate field definitions.
    pub fields: SeededHashMap<String, CertificateFieldDescriptor>,
    /// Registry operator public key (hex string).
    /// This is automatically set during registration.
    #[serde(
        rename = "registryOperator",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub registry_operator: String,
}

impl CertificateDefinitionData {
    /// Creates a new `CertificateDefinitionData` with required fields.
    pub fn new(cert_type: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            definition_type: DefinitionType::Certificate,
            cert_type: cert_type.into(),
            name: name.into(),
            icon_url: String::new(),
            description: String::new(),
            documentation_url: String::new(),
            fields: SeededHashMap::default(),
            registry_operator: String::new(),
        }
    }

    /// Sets the icon URL.
    #[must_use]
    pub fn with_icon_url(mut self, url: impl Into<String>) -> Self {
        self.icon_url = url.into();
        self
    }

    /// Sets the description.
    #[must_use]
    pub fn with_description(mut self, desc: impl Into<String>) -> Self {
        self.description = desc.into();
        self
    }

    /// Sets the documentation URL.
    #[must_use]
    pub fn with_documentation_url(mut self, url: impl Into<String>) -> Self {
        self.documentation_url = url.into();
        self
    }

    /// Adds a field descriptor.
    #[must_use]
    pub fn with_field(
        mut self,
        name: impl Into<String>,
        descriptor: CertificateFieldDescriptor,
    ) -> Self {
        self.fields.insert(name.into(), descriptor);
        self
    }

    /// Returns the identifier for this definition.
    pub fn identifier(&self) -> &str {
        &self.cert_type
    }

    /// Returns the definition type.
    pub fn get_definition_type(&self) -> DefinitionType {
        DefinitionType::Certificate
    }

    /// Returns the registry operator.
    pub fn get_registry_operator(&self) -> &str {
        &self.registry_operator
    }

    /// Builds PushDrop fields for this definition.
    ///
    /// # Errors
    ///
    /// `Error::RegistryError` when the field descriptors do not serialize to
    /// JSON, which a map of text to descriptors does not do.
    pub fn to_pushdrop_fields(&self, registry_operator: &str) -> crate::Result<Vec<Vec<u8>>> {
        // Serialize fields map as JSON
        let fields_json = serde_json::to_string(&self.fields)
            .map_err(|e| crate::Error::RegistryError(format!("Failed to serialize fields: {e}")))?;

        Ok(texts_as_fields(&[
            &self.cert_type,
            &self.name,
            &self.icon_url,
            &self.description,
            &self.documentation_url,
            &fields_json,
            registry_operator,
        ]))
    }

    /// Creates from PushDrop fields.
    ///
    /// # Errors
    ///
    /// `Error::InvalidDefinitionData` when there are not exactly seven fields,
    /// when a field is not UTF-8 (naming the field), or when the fields JSON
    /// does not deserialize into the descriptor map.
    pub fn from_pushdrop_fields(fields: &[Vec<u8>]) -> crate::Result<Self> {
        let [cert_type, name, icon_url, description, documentation_url, cert_fields, registry_operator] =
            fields
        else {
            return Err(field_count_refusal(7, "certificate", fields));
        };
        let cert_type = field_text(cert_type, "type")?;
        let texts = DescriptiveTexts::read(name, icon_url, description, documentation_url)?;

        let fields_json = field_text(cert_fields, "fields JSON")?;
        let refusal = |e: serde_json::Error| {
            crate::Error::InvalidDefinitionData(format!("Invalid fields JSON: {e}"))
        };
        // Read as a JSON value before the typed map, so a member name written
        // twice reads as its last value, as `JSON.parse` reads it
        // (`RegistryClient.ts:765`) and as `definition_checks` judges it: the
        // reader then reads every fields JSON those checks admit. Each
        // descriptor is read into a JSON object first, so a descriptor written
        // as an array, which the typed struct would otherwise read member by
        // member in order, is refused.
        let objects: SeededHashMap<String, serde_json::Map<String, serde_json::Value>> =
            serde_json::from_str::<serde_json::Value>(&fields_json)
                .and_then(serde_json::from_value)
                .map_err(refusal)?;
        let cert_fields: SeededHashMap<String, CertificateFieldDescriptor> = objects
            .into_iter()
            .map(|(name, descriptor)| {
                serde_json::from_value(serde_json::Value::Object(descriptor)).map(|d| (name, d))
            })
            .collect::<std::result::Result<_, _>>()
            .map_err(refusal)?;

        let registry_operator = field_text(registry_operator, "registryOperator")?;

        Ok(Self {
            definition_type: DefinitionType::Certificate,
            cert_type,
            name: texts.name,
            icon_url: texts.icon_url,
            description: texts.description,
            documentation_url: texts.documentation_url,
            fields: cert_fields,
            registry_operator,
        })
    }
}

// =============================================================================
// The PushDrop fields the three definitions share
// =============================================================================

/// The texts of a definition's PushDrop fields as the fields' bytes, in the
/// order given.
fn texts_as_fields(texts: &[&str]) -> Vec<Vec<u8>> {
    texts.iter().map(|text| text.as_bytes().to_vec()).collect()
}

/// A definition's refusal of a field count other than its layout's
/// `expected`, naming the definition's `kind`.
fn field_count_refusal(expected: usize, kind: &str, fields: &[Vec<u8>]) -> crate::Error {
    crate::Error::InvalidDefinitionData(format!(
        "Expected {expected} fields for {kind}, got {}",
        fields.len()
    ))
}

/// One PushDrop field read as text, refused naming the field when its bytes
/// are not UTF-8.
fn field_text(field: &[u8], name: &str) -> crate::Result<String> {
    String::from_utf8(field.to_vec())
        .map_err(|e| crate::Error::InvalidDefinitionData(format!("Invalid {name}: {e}")))
}

/// Fields 1 to 4 of every definition's layout: the name, the icon URL, the
/// description and the documentation URL, read in that order.
struct DescriptiveTexts {
    name: String,
    icon_url: String,
    description: String,
    documentation_url: String,
}

impl DescriptiveTexts {
    /// The four fields as text, each refused in turn as `field_text` refuses.
    fn read(
        name: &[u8],
        icon_url: &[u8],
        description: &[u8],
        documentation_url: &[u8],
    ) -> crate::Result<Self> {
        Ok(Self {
            name: field_text(name, "name")?,
            icon_url: field_text(icon_url, "iconURL")?,
            description: field_text(description, "description")?,
            documentation_url: field_text(documentation_url, "documentationURL")?,
        })
    }
}
