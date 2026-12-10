//! The lookup queries for the three definition types.

use crate::wallet::Protocol as WalletProtocol;
use serde::{Deserialize, Serialize};

// =============================================================================
// Query Types
// =============================================================================

/// Query for basket definitions.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BasketQuery {
    /// Filter by basket ID.
    #[serde(rename = "basketID", skip_serializing_if = "Option::is_none")]
    pub basket_id: Option<String>,
    /// Filter by registry operators.
    #[serde(rename = "registryOperators", skip_serializing_if = "Option::is_none")]
    pub registry_operators: Option<Vec<String>>,
    /// Filter by name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

impl BasketQuery {
    /// Creates an empty query.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a basket ID filter.
    #[must_use]
    pub fn with_basket_id(mut self, id: impl Into<String>) -> Self {
        self.basket_id = Some(id.into());
        self
    }

    /// Adds a registry operator filter.
    #[must_use]
    pub fn with_registry_operator(mut self, operator: impl Into<String>) -> Self {
        self.registry_operators = Some(vec![operator.into()]);
        self
    }

    /// Adds multiple registry operator filters.
    #[must_use]
    pub fn with_registry_operators(mut self, operators: Vec<String>) -> Self {
        self.registry_operators = Some(operators);
        self
    }

    /// Adds a name filter.
    #[must_use]
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());
        self
    }
}

/// Query for protocol definitions.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProtocolQuery {
    /// Filter by name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Filter by registry operators.
    #[serde(rename = "registryOperators", skip_serializing_if = "Option::is_none")]
    pub registry_operators: Option<Vec<String>>,
    /// Filter by protocol ID.
    #[serde(rename = "protocolID", skip_serializing_if = "Option::is_none")]
    pub protocol_id: Option<WalletProtocol>,
}

impl ProtocolQuery {
    /// Creates an empty query.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a name filter.
    #[must_use]
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());
        self
    }

    /// Adds a registry operator filter.
    #[must_use]
    pub fn with_registry_operator(mut self, operator: impl Into<String>) -> Self {
        self.registry_operators = Some(vec![operator.into()]);
        self
    }

    /// Adds multiple registry operator filters.
    #[must_use]
    pub fn with_registry_operators(mut self, operators: Vec<String>) -> Self {
        self.registry_operators = Some(operators);
        self
    }

    /// Adds a protocol ID filter.
    #[must_use]
    pub fn with_protocol_id(mut self, protocol_id: WalletProtocol) -> Self {
        self.protocol_id = Some(protocol_id);
        self
    }
}

/// Query for certificate definitions.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CertificateQuery {
    /// Filter by certificate type.
    #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
    pub cert_type: Option<String>,
    /// Filter by name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Filter by registry operators.
    #[serde(rename = "registryOperators", skip_serializing_if = "Option::is_none")]
    pub registry_operators: Option<Vec<String>>,
}

impl CertificateQuery {
    /// Creates an empty query.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a certificate type filter.
    #[must_use]
    pub fn with_cert_type(mut self, cert_type: impl Into<String>) -> Self {
        self.cert_type = Some(cert_type.into());
        self
    }

    /// Adds a name filter.
    #[must_use]
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());
        self
    }

    /// Adds a registry operator filter.
    #[must_use]
    pub fn with_registry_operator(mut self, operator: impl Into<String>) -> Self {
        self.registry_operators = Some(vec![operator.into()]);
        self
    }

    /// Adds multiple registry operator filters.
    #[must_use]
    pub fn with_registry_operators(mut self, operators: Vec<String>) -> Self {
        self.registry_operators = Some(operators);
        self
    }
}
