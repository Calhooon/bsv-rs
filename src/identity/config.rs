//! The identity client's and the contacts manager's configuration types.

use crate::overlay::NetworkPreset;
use crate::transaction::BeefParseBudget;

// ============================================================================
// Client Configuration
// ============================================================================

/// Configuration for the `IdentityClient`.
///
/// `#[non_exhaustive]` (#843d8c): no struct expression builds one outside the
/// crate, a functional update that names no field included:
///
/// ```compile_fail,E0639
/// fn rebuilt(value: bsv_rs::identity::IdentityClientConfig) -> bsv_rs::identity::IdentityClientConfig {
///     bsv_rs::identity::IdentityClientConfig { ..value }
/// }
/// ```
///
/// ```
/// fn kept(value: bsv_rs::identity::IdentityClientConfig) -> bsv_rs::identity::IdentityClientConfig {
///     value
/// }
/// ```
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct IdentityClientConfig {
    /// Network preset for overlay operations.
    pub network_preset: NetworkPreset,
    /// Protocol ID for identity operations.
    pub protocol_id: (u8, String),
    /// Key ID for derivation.
    pub key_id: String,
    /// Token amount for revelation outputs (satoshis).
    pub token_amount: u64,
    /// Output index for the identity token; unread since #327 (the revocation spends the lookup's index).
    pub output_index: u32,
    /// Originator domain for audit trails.
    pub originator: Option<String>,
    /// The in-memory parse budget applied when a lookup output's BEEF is
    /// read (bsv-rs#1244): [`BeefParseBudget::unbounded`] by default, so a
    /// read is unchanged unless a caller sets a budget.
    pub beef_parse_budget: BeefParseBudget,
}

crate::util::non_exhaustive::assert_no_drop!(
    IdentityClientConfig,
    bsv_rs::identity::IdentityClientConfig
);

impl Default for IdentityClientConfig {
    fn default() -> Self {
        Self {
            network_preset: NetworkPreset::Mainnet,
            protocol_id: (1, "identity".to_string()),
            key_id: "1".to_string(),
            token_amount: 1,
            output_index: 0,
            originator: None,
            beef_parse_budget: BeefParseBudget::unbounded(),
        }
    }
}

impl IdentityClientConfig {
    /// Sets `protocol_id`.
    #[must_use]
    pub fn with_protocol_id(mut self, protocol_id: (u8, String)) -> Self {
        self.protocol_id = protocol_id;
        self
    }

    /// Sets `key_id`.
    #[must_use]
    pub fn with_key_id(mut self, key_id: String) -> Self {
        self.key_id = key_id;
        self
    }

    /// Sets `output_index`.
    #[must_use]
    pub fn with_output_index(mut self, output_index: u32) -> Self {
        self.output_index = output_index;
        self
    }
}

impl IdentityClientConfig {
    /// Sets `originator` (`IdentityClientConfig::default().with_originator(..)`
    /// for the construction this function gave before 0.9.0).
    #[must_use]
    pub fn with_originator(mut self, originator: impl Into<String>) -> Self {
        self.originator = Some(originator.into());
        self
    }

    /// Set the network preset.
    #[must_use]
    pub fn with_network(mut self, network: NetworkPreset) -> Self {
        self.network_preset = network;
        self
    }

    /// Set the token amount for revelations.
    #[must_use]
    pub fn with_token_amount(mut self, amount: u64) -> Self {
        self.token_amount = amount;
        self
    }

    /// Sets the in-memory parse budget for a lookup output's BEEF.
    #[must_use]
    pub fn with_beef_parse_budget(mut self, value: BeefParseBudget) -> Self {
        self.beef_parse_budget = value;
        self
    }
}

// ============================================================================
// Contacts Manager Configuration
// ============================================================================

/// Configuration for the `ContactsManager`.
///
/// `#[non_exhaustive]` (#843d8c): no struct expression builds one outside the
/// crate, a functional update that names no field included:
///
/// ```compile_fail,E0639
/// fn rebuilt(value: bsv_rs::identity::ContactsManagerConfig) -> bsv_rs::identity::ContactsManagerConfig {
///     bsv_rs::identity::ContactsManagerConfig { ..value }
/// }
/// ```
///
/// ```
/// fn kept(value: bsv_rs::identity::ContactsManagerConfig) -> bsv_rs::identity::ContactsManagerConfig {
///     value
/// }
/// ```
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ContactsManagerConfig {
    /// Protocol ID for contacts encryption.
    pub protocol_id: (u8, String),
    /// Basket name for contacts storage.
    pub basket: String,
    /// Originator domain for audit trails.
    pub originator: Option<String>,
    /// The in-memory parse budget applied when a contact's BEEF is read
    /// (bsv-rs#1244): [`BeefParseBudget::unbounded`] by default, so a read
    /// is unchanged unless a caller sets a budget.
    pub beef_parse_budget: BeefParseBudget,
}

crate::util::non_exhaustive::assert_no_drop!(
    ContactsManagerConfig,
    bsv_rs::identity::ContactsManagerConfig
);

impl Default for ContactsManagerConfig {
    fn default() -> Self {
        Self {
            protocol_id: (2, "contact".to_string()),
            basket: "contacts".to_string(),
            originator: None,
            beef_parse_budget: BeefParseBudget::unbounded(),
        }
    }
}

impl ContactsManagerConfig {
    /// Sets `protocol_id`.
    #[must_use]
    pub fn with_protocol_id(mut self, protocol_id: (u8, String)) -> Self {
        self.protocol_id = protocol_id;
        self
    }

    /// Sets `basket`.
    #[must_use]
    pub fn with_basket(mut self, basket: String) -> Self {
        self.basket = basket;
        self
    }

    /// Sets the in-memory parse budget for a contact's BEEF.
    #[must_use]
    pub fn with_beef_parse_budget(mut self, value: BeefParseBudget) -> Self {
        self.beef_parse_budget = value;
        self
    }
}

impl ContactsManagerConfig {
    /// Sets `originator` (`ContactsManagerConfig::default().with_originator(..)`
    /// for the construction this function gave before 0.9.0).
    #[must_use]
    pub fn with_originator(mut self, originator: impl Into<String>) -> Self {
        self.originator = Some(originator.into());
        self
    }
}
