//! The three definition records: a basket, a protocol and a certificate type.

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
        vec![
            self.basket_id.as_bytes().to_vec(),
            self.name.as_bytes().to_vec(),
            self.icon_url.as_bytes().to_vec(),
            self.description.as_bytes().to_vec(),
            self.documentation_url.as_bytes().to_vec(),
            registry_operator.as_bytes().to_vec(),
        ]
    }

    /// Creates from PushDrop fields.
    pub fn from_pushdrop_fields(fields: &[Vec<u8>]) -> crate::Result<Self> {
        if fields.len() != 6 {
            return Err(crate::Error::InvalidDefinitionData(format!(
                "Expected 6 fields for basket, got {}",
                fields.len()
            )));
        }

        let basket_id = String::from_utf8(fields[0].clone())
            .map_err(|e| crate::Error::InvalidDefinitionData(format!("Invalid basketID: {e}")))?;
        let name = String::from_utf8(fields[1].clone())
            .map_err(|e| crate::Error::InvalidDefinitionData(format!("Invalid name: {e}")))?;
        let icon_url = String::from_utf8(fields[2].clone())
            .map_err(|e| crate::Error::InvalidDefinitionData(format!("Invalid iconURL: {e}")))?;
        let description = String::from_utf8(fields[3].clone()).map_err(|e| {
            crate::Error::InvalidDefinitionData(format!("Invalid description: {e}"))
        })?;
        let documentation_url = String::from_utf8(fields[4].clone()).map_err(|e| {
            crate::Error::InvalidDefinitionData(format!("Invalid documentationURL: {e}"))
        })?;
        let registry_operator = String::from_utf8(fields[5].clone()).map_err(|e| {
            crate::Error::InvalidDefinitionData(format!("Invalid registryOperator: {e}"))
        })?;

        Ok(Self {
            definition_type: DefinitionType::Basket,
            basket_id,
            name,
            icon_url,
            description,
            documentation_url,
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
    /// Format: "[securityLevel, \"protocolName\"]"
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
    pub fn to_pushdrop_fields(&self, registry_operator: &str) -> crate::Result<Vec<Vec<u8>>> {
        // JSON.stringify(data.protocolID), `[1,"name"]` (RegistryClient.ts:697; #543)
        let protocol = &self.protocol_id;
        let protocol_json =
            serde_json::json!([protocol.security_level as u8, protocol.protocol_name]).to_string();

        Ok(vec![
            protocol_json.as_bytes().to_vec(),
            self.name.as_bytes().to_vec(),
            self.icon_url.as_bytes().to_vec(),
            self.description.as_bytes().to_vec(),
            self.documentation_url.as_bytes().to_vec(),
            registry_operator.as_bytes().to_vec(),
        ])
    }

    /// Creates from PushDrop fields.
    pub fn from_pushdrop_fields(fields: &[Vec<u8>]) -> crate::Result<Self> {
        if fields.len() != 6 {
            return Err(crate::Error::InvalidDefinitionData(format!(
                "Expected 6 fields for protocol, got {}",
                fields.len()
            )));
        }

        let protocol_json = String::from_utf8(fields[0].clone()).map_err(|e| {
            crate::Error::InvalidDefinitionData(format!("Invalid protocolID JSON: {e}"))
        })?;
        let protocol_id = deserialize_wallet_protocol(&protocol_json)?;

        let name = String::from_utf8(fields[1].clone())
            .map_err(|e| crate::Error::InvalidDefinitionData(format!("Invalid name: {e}")))?;
        let icon_url = String::from_utf8(fields[2].clone())
            .map_err(|e| crate::Error::InvalidDefinitionData(format!("Invalid iconURL: {e}")))?;
        let description = String::from_utf8(fields[3].clone()).map_err(|e| {
            crate::Error::InvalidDefinitionData(format!("Invalid description: {e}"))
        })?;
        let documentation_url = String::from_utf8(fields[4].clone()).map_err(|e| {
            crate::Error::InvalidDefinitionData(format!("Invalid documentationURL: {e}"))
        })?;
        let registry_operator = String::from_utf8(fields[5].clone()).map_err(|e| {
            crate::Error::InvalidDefinitionData(format!("Invalid registryOperator: {e}"))
        })?;

        Ok(Self {
            definition_type: DefinitionType::Protocol,
            protocol_id,
            name,
            icon_url,
            description,
            documentation_url,
            registry_operator,
        })
    }
}

/// Deserializes a wallet protocol from JSON string.
/// Format: [securityLevel, "protocolName"]
pub fn deserialize_wallet_protocol(s: &str) -> crate::Result<WalletProtocol> {
    let arr: Vec<serde_json::Value> = serde_json::from_str(s).map_err(|e| {
        crate::Error::InvalidDefinitionData(format!("Invalid wallet protocol format: {e}"))
    })?;

    if arr.len() != 2 {
        return Err(crate::Error::InvalidDefinitionData(
            "Invalid wallet protocol format, expected array of length 2".to_string(),
        ));
    }

    let security_level = arr[0]
        .as_u64()
        .ok_or_else(|| crate::Error::InvalidDefinitionData("Invalid security level".to_string()))?;

    if security_level > 2 {
        return Err(crate::Error::InvalidDefinitionData(
            "Security level must be 0, 1, or 2".to_string(),
        ));
    }

    let protocol = arr[1]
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
    pub fn to_pushdrop_fields(&self, registry_operator: &str) -> crate::Result<Vec<Vec<u8>>> {
        // Serialize fields map as JSON
        let fields_json = serde_json::to_string(&self.fields)
            .map_err(|e| crate::Error::RegistryError(format!("Failed to serialize fields: {e}")))?;

        Ok(vec![
            self.cert_type.as_bytes().to_vec(),
            self.name.as_bytes().to_vec(),
            self.icon_url.as_bytes().to_vec(),
            self.description.as_bytes().to_vec(),
            self.documentation_url.as_bytes().to_vec(),
            fields_json.as_bytes().to_vec(),
            registry_operator.as_bytes().to_vec(),
        ])
    }

    /// Creates from PushDrop fields.
    pub fn from_pushdrop_fields(fields: &[Vec<u8>]) -> crate::Result<Self> {
        if fields.len() != 7 {
            return Err(crate::Error::InvalidDefinitionData(format!(
                "Expected 7 fields for certificate, got {}",
                fields.len()
            )));
        }

        let cert_type = String::from_utf8(fields[0].clone())
            .map_err(|e| crate::Error::InvalidDefinitionData(format!("Invalid type: {e}")))?;
        let name = String::from_utf8(fields[1].clone())
            .map_err(|e| crate::Error::InvalidDefinitionData(format!("Invalid name: {e}")))?;
        let icon_url = String::from_utf8(fields[2].clone())
            .map_err(|e| crate::Error::InvalidDefinitionData(format!("Invalid iconURL: {e}")))?;
        let description = String::from_utf8(fields[3].clone()).map_err(|e| {
            crate::Error::InvalidDefinitionData(format!("Invalid description: {e}"))
        })?;
        let documentation_url = String::from_utf8(fields[4].clone()).map_err(|e| {
            crate::Error::InvalidDefinitionData(format!("Invalid documentationURL: {e}"))
        })?;

        let fields_json = String::from_utf8(fields[5].clone()).map_err(|e| {
            crate::Error::InvalidDefinitionData(format!("Invalid fields JSON: {e}"))
        })?;
        let cert_fields: SeededHashMap<String, CertificateFieldDescriptor> =
            serde_json::from_str(&fields_json).unwrap_or_default();

        let registry_operator = String::from_utf8(fields[6].clone()).map_err(|e| {
            crate::Error::InvalidDefinitionData(format!("Invalid registryOperator: {e}"))
        })?;

        Ok(Self {
            definition_type: DefinitionType::Certificate,
            cert_type,
            name,
            icon_url,
            description,
            documentation_url,
            fields: cert_fields,
            registry_operator,
        })
    }
}
