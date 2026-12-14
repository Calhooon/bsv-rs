//! Registry client implementation.
//!
//! Provides the `RegistryClient` for managing on-chain definitions
//! of baskets, protocols, and certificate types.
//!
//! ## Cross-SDK Compatibility
//!
//! This client matches the Go SDK's `RegistryClient` API:
//! - `register_definition(data)` - single method for all types
//! - `resolve_basket/protocol/certificate(query)` - separate resolve methods
//! - `list_own_registry_entries(definition_type)` - takes definition type
//! - `revoke_own_registry_entry(record)` - takes `RegistryRecord`

use crate::overlay::{
    LookupAnswer, LookupQuestion, LookupResolver, NetworkPreset, OutputListItem, TopicBroadcaster,
    TopicBroadcasterConfig,
};
use crate::registry::types::{
    BasketDefinitionData, BasketQuery, CertificateDefinitionData, CertificateQuery, DefinitionData,
    DefinitionType, ProtocolDefinitionData, ProtocolQuery,
};
use crate::registry::{definition_checks, token, REGISTRANT_TOKEN_AMOUNT};
use crate::transaction::{BeefParseBudget, BroadcastResult, Transaction};
use crate::wallet::interface::WalletInterface;
use crate::wallet::{CreateActionArgs, CreateActionOutput, GetPublicKeyArgs};
use crate::{Error, Result};
use std::fmt;
use std::sync::Arc;

mod manage;

// =============================================================================
// Configuration
// =============================================================================

/// Configuration for `RegistryClient`.
///
/// `#[non_exhaustive]` (#843d8c): no struct expression builds one outside the
/// crate, a functional update that names no field included:
///
/// ```compile_fail,E0639
/// fn rebuilt(value: bsv_rs::registry::RegistryClientConfig) -> bsv_rs::registry::RegistryClientConfig {
///     bsv_rs::registry::RegistryClientConfig { ..value }
/// }
/// ```
///
/// ```
/// fn kept(value: bsv_rs::registry::RegistryClientConfig) -> bsv_rs::registry::RegistryClientConfig {
///     value
/// }
/// ```
#[derive(Clone)]
#[non_exhaustive]
pub struct RegistryClientConfig {
    /// Network preset (Mainnet, Testnet, Local).
    pub network_preset: NetworkPreset,
    /// Custom lookup resolver.
    pub resolver: Option<Arc<LookupResolver>>,
    /// Originator for wallet operations.
    pub originator: Option<String>,
    /// Whether to accept delayed broadcast.
    pub accept_delayed_broadcast: bool,
    /// The in-memory parse budget applied when a resolved or listed output's
    /// BEEF is read (bsv-rs#1244): [`BeefParseBudget::unbounded`] by default,
    /// so a read is unchanged unless a caller sets a budget.
    pub beef_parse_budget: BeefParseBudget,
}

crate::util::non_exhaustive::assert_no_drop!(
    RegistryClientConfig,
    bsv_rs::registry::RegistryClientConfig
);

// The settings; the resolver is not printed.
impl fmt::Debug for RegistryClientConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegistryClientConfig")
            .field("network_preset", &self.network_preset)
            .field("originator", &self.originator)
            .field("accept_delayed_broadcast", &self.accept_delayed_broadcast)
            .field("beef_parse_budget", &self.beef_parse_budget)
            .finish_non_exhaustive()
    }
}

impl Default for RegistryClientConfig {
    fn default() -> Self {
        Self {
            network_preset: NetworkPreset::Mainnet,
            resolver: None,
            originator: None,
            accept_delayed_broadcast: false,
            beef_parse_budget: BeefParseBudget::unbounded(),
        }
    }
}

impl RegistryClientConfig {
    /// Creates a new configuration with defaults.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the network preset.
    #[must_use]
    pub fn with_network(mut self, preset: NetworkPreset) -> Self {
        self.network_preset = preset;
        self
    }

    /// Sets a custom resolver.
    #[must_use]
    pub fn with_resolver(mut self, resolver: Arc<LookupResolver>) -> Self {
        self.resolver = Some(resolver);
        self
    }

    /// Sets the originator.
    #[must_use]
    pub fn with_originator(mut self, originator: impl Into<String>) -> Self {
        self.originator = Some(originator.into());
        self
    }

    /// Sets whether to accept delayed broadcast.
    #[must_use]
    pub fn with_delayed_broadcast(mut self, accept: bool) -> Self {
        self.accept_delayed_broadcast = accept;
        self
    }

    /// Sets the in-memory parse budget for a resolved or listed output's BEEF.
    #[must_use]
    pub fn with_beef_parse_budget(mut self, value: BeefParseBudget) -> Self {
        self.beef_parse_budget = value;
        self
    }
}

// =============================================================================
// Registry Client
// =============================================================================

/// Client for interacting with the BSV registry.
///
/// The registry client provides methods for:
/// - Registering new basket, protocol, and certificate definitions
/// - Resolving existing definitions by query
/// - Managing (listing, revoking) owned definitions
///
/// ## API Compatibility
///
/// This client matches the Go SDK's `RegistryClient` interface:
/// - `register_definition(data)` - single method for all definition types
/// - `resolve_basket/protocol/certificate(query)` - separate resolve methods
/// - `list_own_registry_entries(definition_type)` - takes definition type parameter
/// - `revoke_own_registry_entry(record)` - takes `RegistryRecord`
///
/// # Example
///
/// ```rust,ignore
/// use bsv_rs::registry::{RegistryClient, RegistryClientConfig, BasketDefinitionData, DefinitionData};
/// use bsv_rs::wallet::ProtoWallet;
///
/// let wallet = ProtoWallet::new(Some(PrivateKey::random()));
/// let client = RegistryClient::new(wallet, RegistryClientConfig::default());
///
/// // Register a basket
/// let data = BasketDefinitionData::new("my_basket", "My Basket");
/// let result = client.register_definition(data.into()).await?;
/// ```
pub struct RegistryClient<W: WalletInterface> {
    wallet: W,
    config: RegistryClientConfig,
    resolver: Arc<LookupResolver>,
    /// `None` outside this crate's tests: the HTTP facilitator.
    broadcast_facilitator: Option<Arc<dyn crate::overlay::OverlayBroadcastFacilitator>>,
}

// The configuration; the wallet and the resolver are not printed.
impl<W: WalletInterface> fmt::Debug for RegistryClient<W> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegistryClient")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl<W: WalletInterface> RegistryClient<W> {
    /// Creates a new `RegistryClient`.
    pub fn new(wallet: W, config: RegistryClientConfig) -> Self {
        let resolver = config.resolver.clone().unwrap_or_else(|| {
            Arc::new(LookupResolver::for_preset(
                config.network_preset,
                config.beef_parse_budget.clone(),
            ))
        });

        Self {
            wallet,
            config,
            resolver,
            broadcast_facilitator: None,
        }
    }

    /// Returns the configured originator for wallet operations, `None` when
    /// none is configured, as the reference's `#originator` (#329).
    fn originator(&self) -> Option<&str> {
        self.config.originator.as_deref()
    }

    /// Gets the identity key for the wallet as hex string.
    async fn get_identity_key_hex(&self) -> Result<String> {
        let result = self
            .wallet
            .get_public_key(
                GetPublicKeyArgs {
                    identity_key: true,
                    protocol_id: None,
                    key_id: None,
                    counterparty: None,
                    ..Default::default()
                },
                self.originator(),
            )
            .await?;

        Ok(result.public_key)
    }

    // =========================================================================
    // Registration Methods
    // =========================================================================

    /// Registers a new definition (basket, protocol, or certificate).
    ///
    /// Creates an on-chain PushDrop token containing the definition data.
    /// This matches the Go SDK's `RegisterDefinition` method.
    ///
    /// # Arguments
    ///
    /// * `data` - The definition data (`registry_operator` will be set automatically)
    ///
    /// # Returns
    ///
    /// The overlay broadcaster's own answer, the transaction module's
    /// [`BroadcastResult`] (#843): `Ok(Ok(response))` a broadcast the overlay
    /// took, `Ok(Err(failure))` one it refused, a returned value with the
    /// broadcaster's code and description, as the reference returns
    /// `BroadcastResponse | BroadcastFailure` (`RegistryClient.ts:308,343-352`
    /// at `ts-stack@edf6e03`). Until #843 this door returned this module's
    /// own `RegisterDefinitionResult`.
    ///
    /// # Example
    ///
    /// ```rust,ignore
    /// let basket_data = BasketDefinitionData::new("my_basket", "My Basket");
    /// let result = client.register_definition(basket_data.into()).await?;
    /// match result {
    ///     Ok(response) => println!("Registered at txid: {}", response.txid),
    ///     Err(failure) => println!("Refused: {} ({})", failure.description, failure.code),
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// The wallet's error when it cannot give its identity key, lock the token
    /// or create the action. `Error::RegistryError` when the wallet's answer
    /// holds no transaction or no transaction ID, when its transaction does not
    /// read as BEEF, or when the definition's fields do not serialize; and the
    /// errors of [`TopicBroadcaster::new`] for the type's topic. A broadcast the
    /// overlay refuses is `Ok(Err(failure))`, never an `Err`.
    pub async fn register_definition(&self, mut data: DefinitionData) -> Result<BroadcastResult> {
        // Get identity key and set as registry operator
        let registry_operator = self.get_identity_key_hex().await?;
        data.set_registry_operator(registry_operator.clone());

        let def_type = data.get_definition_type();

        // The data fields, signed and locked as RegistryClient.ts:314-320 does (#543)
        let fields = data.to_pushdrop_fields(&registry_operator)?;
        let locking_script =
            token::lock_definition(&self.wallet, def_type, fields, self.originator()).await?;

        // Create the registration transaction
        let create_result = self
            .wallet
            .create_action(
                CreateActionArgs {
                    description: format!("Register a new {} item", def_type.as_str()),
                    inputs: None,
                    input_beef: None,
                    outputs: Some(vec![CreateActionOutput {
                        locking_script: locking_script.to_binary(),
                        satoshis: REGISTRANT_TOKEN_AMOUNT,
                        output_description: format!("New {} registration token", def_type.as_str()),
                        basket: Some(def_type.wallet_basket().to_string()),
                        custom_instructions: None,
                        tags: None,
                    }]),
                    lock_time: None,
                    version: None,
                    labels: Some(vec!["registry".to_string(), def_type.as_str().to_string()]),
                    options: None,
                },
                self.originator(),
            )
            .await?;

        // Check for transaction creation failure
        let Some(tx_bytes) = create_result.tx else {
            return Err(Error::RegistryError(format!(
                "Failed to create {} registration transaction",
                def_type.as_str()
            )));
        };

        // The wallet's answer names its transaction (as before #843)
        create_result.txid.ok_or_else(|| {
            Error::RegistryError("No transaction ID in create result".to_string())
        })?;

        // Broadcast to the type's topic; the broadcaster's answer is returned
        self.broadcast_definition(def_type, &tx_bytes).await
    }

    /// Broadcasts a definition's transaction (the wallet's Atomic BEEF) to
    /// the type's topic and answers the broadcaster's own answer, as the
    /// reference's three doors return `await broadcaster.broadcast(tx)`
    /// (`ts-stack@edf6e03` `RegistryClient.ts:343-352`, `:570-579`,
    /// `:669-677`): a failure the overlay answers is `Ok(Err(failure))`, a
    /// returned value with the broadcaster's code and description. The
    /// broadcaster asks this client's resolver for the topic's hosts, as the
    /// reference passes `resolver: this.resolver` (`:346-349`). Bytes that
    /// are no transaction and a broadcaster that cannot be built are `Err`,
    /// as the reference's `Transaction.fromAtomicBEEF` and constructor throw
    /// and go-sdk@2ca481c returns its error (`registry/methods.go:103-116`).
    async fn broadcast_definition(
        &self,
        def_type: DefinitionType,
        tx_bytes: &[u8],
    ) -> Result<BroadcastResult> {
        let tx = Transaction::from_beef(tx_bytes, None).map_err(|e| {
            Error::RegistryError(format!(
                "Failed to read the {} transaction from BEEF: {}",
                def_type.as_str(),
                e
            ))
        })?;
        let broadcaster = TopicBroadcaster::new(
            vec![def_type.broadcast_topic().to_string()],
            TopicBroadcasterConfig {
                network_preset: self.config.network_preset,
                resolver: Some(Arc::clone(&self.resolver)),
                facilitator: self.broadcast_facilitator.clone(),
                beef_parse_budget: self.config.beef_parse_budget.clone(),
                ..Default::default()
            },
        )?;
        Ok(broadcaster.broadcast_tx(&tx).await)
    }

    /// The facilitator the definitions' broadcasts go through, in place of
    /// the HTTP one: this crate's tests alone.
    #[cfg(test)]
    pub(crate) fn with_broadcast_facilitator(
        mut self,
        facilitator: Arc<dyn crate::overlay::OverlayBroadcastFacilitator>,
    ) -> Self {
        self.broadcast_facilitator = Some(facilitator);
        self
    }

    // =========================================================================
    // Resolution Methods
    // =========================================================================

    /// Resolves basket definitions matching the query.
    ///
    /// # Arguments
    ///
    /// * `query` - Filter criteria for basket definitions
    ///
    /// # Returns
    ///
    /// The basket definitions the lookup answered that pass the registry
    /// reader's checks and match the query.
    ///
    /// # Errors
    ///
    /// The errors of [`LookupResolver::query`]. An output that does not read,
    /// verify, pass the registry reader's checks or match the query is left
    /// out, never an error.
    pub async fn resolve_basket(&self, query: BasketQuery) -> Result<Vec<BasketDefinitionData>> {
        let outputs = self.lookup(DefinitionType::Basket, &query).await?;
        Ok(read_definitions(
            &outputs,
            DefinitionType::Basket,
            BasketDefinitionData::from_pushdrop_fields,
            |data| definition_checks::basket_answers(&query, data),
            &self.config.beef_parse_budget,
        ))
    }

    /// Resolves protocol definitions matching the query.
    ///
    /// # Arguments
    ///
    /// * `query` - Filter criteria for protocol definitions
    ///
    /// # Returns
    ///
    /// The protocol definitions the lookup answered that pass the registry
    /// reader's checks and match the query.
    ///
    /// # Errors
    ///
    /// The errors of [`LookupResolver::query`]. An output that does not read,
    /// verify, pass the registry reader's checks or match the query is left
    /// out, never an error.
    pub async fn resolve_protocol(
        &self,
        query: ProtocolQuery,
    ) -> Result<Vec<ProtocolDefinitionData>> {
        let outputs = self.lookup(DefinitionType::Protocol, &query).await?;
        Ok(read_definitions(
            &outputs,
            DefinitionType::Protocol,
            ProtocolDefinitionData::from_pushdrop_fields,
            |data| definition_checks::protocol_answers(&query, data),
            &self.config.beef_parse_budget,
        ))
    }

    /// Resolves certificate definitions matching the query.
    ///
    /// # Arguments
    ///
    /// * `query` - Filter criteria for certificate definitions
    ///
    /// # Returns
    ///
    /// The certificate definitions the lookup answered that pass the registry
    /// reader's checks and match the query.
    ///
    /// # Errors
    ///
    /// The errors of [`LookupResolver::query`]. An output that does not read,
    /// verify, pass the registry reader's checks or match the query is left
    /// out, never an error.
    pub async fn resolve_certificate(
        &self,
        query: CertificateQuery,
    ) -> Result<Vec<CertificateDefinitionData>> {
        let outputs = self.lookup(DefinitionType::Certificate, &query).await?;
        Ok(read_definitions(
            &outputs,
            DefinitionType::Certificate,
            CertificateDefinitionData::from_pushdrop_fields,
            |data| definition_checks::certificate_answers(&query, data),
            &self.config.beef_parse_budget,
        ))
    }

    /// The outputs the definition type's lookup service answers the query
    /// with; an answer of another kind is none.
    async fn lookup(
        &self,
        definition_type: DefinitionType,
        query: &(impl serde::Serialize + Sync),
    ) -> Result<Vec<OutputListItem>> {
        let query_json = serde_json::to_value(query)
            .map_err(|e| Error::RegistryError(format!("Failed to serialize query: {e}")))?;
        let question = LookupQuestion::new(definition_type.lookup_service(), query_json);
        match self.resolver.query(&question, None).await? {
            LookupAnswer::OutputList { outputs } => Ok(outputs),
            _ => Ok(Vec::new()),
        }
    }

    /// Sets the network preset.
    ///
    /// This matches the Go SDK's `SetNetwork` method.
    pub fn set_network(&mut self, network: NetworkPreset) {
        self.config.network_preset = network;
    }
}

/// The definitions a lookup answered, in its order: each output's token read
/// and verified (`token::data_fields`), its fields passing the registry
/// reader's checks (`definition_checks`), parsed, and kept when `answers`
/// says the query asked for it; any other output skipped.
fn read_definitions<T>(
    outputs: &[OutputListItem],
    definition_type: DefinitionType,
    parse: fn(&[Vec<u8>]) -> Result<T>,
    answers: impl Fn(&T) -> bool,
    budget: &BeefParseBudget,
) -> Vec<T> {
    let read = |output: &OutputListItem| {
        // Reads only this output's own locking script below; the input ancestry
        // is never used, so link nothing (#749 fold2 point 1, carried to the
        // release's relocated registry reader, fold3 point 5b). A linking
        // `from_beef` here would drop an honest high-fan registry answer for a
        // byte budget it never had to meet, and re-open the #749 door at this site.
        let tx = Error::read_or_skip(Transaction::from_beef_subject_with_budget(
            &output.beef,
            None,
            budget,
        ))?;
        let tx_output = tx.outputs().get(output.output_index as usize)?;
        let fields = token::data_fields(definition_type, &tx_output.locking_script).ok()?;
        definition_checks::fields_admitted(definition_type, &fields)
            .then(|| parse(&fields).ok())
            .flatten()
            .filter(&answers)
    };
    outputs.iter().filter_map(read).collect()
}

// =============================================================================
// Tests
// =============================================================================

#[cfg(test)]
#[path = "client_tests.rs"]
mod tests;
