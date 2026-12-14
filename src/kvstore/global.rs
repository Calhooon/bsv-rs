//! `GlobalKVStore` - Public key-value store using overlay network.
//!
//! Stores entries on the overlay network where they can be discovered
//! by other users via lookup services.

use crate::overlay::{
    with_wallet_double_spend_retry, LookupResolver, NetworkPreset, TopicBroadcaster,
    TopicBroadcasterConfig,
};
use crate::transaction::Broadcaster;
use crate::transaction::Transaction;
use crate::transaction::Txid;
use crate::wallet::{GetPublicKeyArgs, WalletInterface};
use crate::{Error, Result};
use std::fmt;

use super::action_options::ActionOptions;
#[path = "global_actions.rs"]
mod actions;
#[path = "global_query.rs"]
mod query;
#[cfg(test)]
use super::interpreter::KVStoreInterpreter;
use super::types::{
    KVStoreConfig, KVStoreEntry, KVStoreGetOptions, KVStoreQuery, KVStoreRemoveOptions,
    KVStoreSetOptions,
};
#[cfg(test)]
use query::build_entry_history;

use std::sync::Arc;
use tokio::sync::Mutex;

/// Public key-value store using overlay network.
///
/// `GlobalKVStore` stores entries on the overlay network where they
/// can be discovered by other users via lookup services.
///
/// # Example
///
/// ```rust,ignore
/// use bsv_rs::kvstore::{GlobalKVStore, KVStoreConfig};
/// use bsv_rs::wallet::ProtoWallet;
///
/// let wallet = ProtoWallet::new(None);
/// let config = KVStoreConfig::default();
/// let store = GlobalKVStore::new(wallet, config);
///
/// store.set("key", "value", None).await?;
/// let entry = store.get("key", None).await?;
/// ```
pub struct GlobalKVStore<W: WalletInterface> {
    wallet: W,
    config: KVStoreConfig,
    action_options: ActionOptions,
    broadcaster: Option<Arc<TopicBroadcaster>>,
    resolver: Arc<LookupResolver>,
    network_preset: NetworkPreset,
    /// Cached identity key.
    cached_identity_key: Arc<Mutex<Option<String>>>,
    /// Serialises operations per key; releases on drop (see
    /// [`super::key_lock::KeyLock`]).
    key_lock: Arc<super::key_lock::KeyLock>,
}

// The configuration; the wallet, the resolver and the locks are not printed.
impl<W: WalletInterface> fmt::Debug for GlobalKVStore<W> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GlobalKVStore")
            .field("config", &self.config)
            .field("network_preset", &self.network_preset)
            .finish_non_exhaustive()
    }
}

impl<W: WalletInterface> GlobalKVStore<W> {
    /// Create a new `GlobalKVStore`.
    ///
    /// Uses the default network preset (Mainnet).
    pub fn new(wallet: W, config: KVStoreConfig) -> Self {
        Self::with_network(wallet, config, NetworkPreset::default())
    }

    /// Create with custom network preset.
    pub fn with_network(wallet: W, config: KVStoreConfig, network: NetworkPreset) -> Self {
        let resolver = LookupResolver::for_preset(network, config.beef_parse_budget.clone());
        Self::with_resolver(wallet, config, network, resolver)
    }

    /// Create with a caller-built [`LookupResolver`] (a custom facilitator,
    /// pinned SLAP trackers, host overrides, or a test double). `network` is
    /// what the store reports and broadcasts under; the resolver is used as
    /// given, for the store's lookups and, unless
    /// [`with_broadcaster`](Self::with_broadcaster) supplies a broadcaster,
    /// for the host discovery of the store's broadcasts too.
    pub fn with_resolver(
        wallet: W,
        config: KVStoreConfig,
        network: NetworkPreset,
        resolver: LookupResolver,
    ) -> Self {
        Self::with_shared_resolver(wallet, config, network, Arc::new(resolver))
    }

    /// Create over a [`LookupResolver`] the caller keeps a handle to. Every
    /// lookup of this store asks this resolver and no copy of it: the
    /// lookups of the store's lookup service (a `get`, a `query`, the tag
    /// and controller reads, and the read of the current tokens a `set` or
    /// a `remove` makes before it spends) and the `ls_ship` host discovery
    /// of the broadcast a `set` or a `remove` ends with, the store's
    /// broadcaster being built over the same resolver, as the reference
    /// hands its one resolver to both (`ts-stack@85a1a4a6d`
    /// `kvstore/GlobalKVStore.ts:137-147`). A broadcaster given through
    /// [`with_broadcaster`](Self::with_broadcaster) discovers through its
    /// own resolver instead, and on [`NetworkPreset::Local`] a broadcast
    /// makes no discovery.
    ///
    /// So what the resolver records is read from the kept `Arc`:
    /// [`LookupResolver::txid_hint_contradictions`] counts the outputs
    /// those lookups merged whose host's `txid` hint disagreed with the
    /// BEEF's subject. The number is the resolver's, not the store's: every
    /// other query made through the same `Arc` is in it, and 0 is no
    /// finding that a host was honest. The store has no door to its
    /// resolver and no count of its own; `network` and the resolver are
    /// used as [`with_resolver`](Self::with_resolver) uses them.
    pub fn with_shared_resolver(
        wallet: W,
        config: KVStoreConfig,
        network: NetworkPreset,
        resolver: Arc<LookupResolver>,
    ) -> Self {
        Self {
            wallet,
            config,
            action_options: ActionOptions::default(),
            broadcaster: None,
            resolver,
            network_preset: network,
            cached_identity_key: Arc::new(Mutex::new(None)),
            key_lock: Arc::default(),
        }
    }

    /// Uses a caller-built broadcaster for completed transactions and conflict synchronization.
    ///
    /// Its resolver, facilitator, topics and acknowledgment requirements are used as given.
    /// Without one the store builds a broadcaster over its own resolver for each broadcast.
    #[must_use]
    pub fn with_broadcaster(mut self, broadcaster: TopicBroadcaster) -> Self {
        self.broadcaster = Some(Arc::new(broadcaster));
        self
    }

    /// Sets the wallet's `acceptDelayedBroadcast` option (default: false).
    #[must_use]
    pub fn with_accept_delayed_broadcast(mut self, accept: bool) -> Self {
        self.action_options.accept_delayed_broadcast = accept;
        self
    }

    /// Sets the wallet's `noSend` option (default: false).
    ///
    /// This is the reference global store's `overlayBroadcast` setting.
    #[must_use]
    pub fn with_no_send(mut self, no_send: bool) -> Self {
        self.action_options.no_send = no_send;
        self
    }

    /// Get a value by key.
    ///
    /// Queries the overlay lookup service for entries matching the key and
    /// returns the first matching entry.
    ///
    /// `get` matches the key under the store's configured protocol and takes
    /// no controller. A key may be written by more than one controller, so
    /// read `entry.controller` when the application expects a particular
    /// writer. A returned entry's signature authenticates its controller and
    /// contents, not the lookup service's claim that its token is unspent.
    ///
    /// # Arguments
    ///
    /// * `key` - The key to retrieve
    /// * `options` - Optional retrieval options
    ///
    /// # Returns
    ///
    /// The entry if found, None otherwise.
    ///
    /// # Errors
    ///
    /// `Error::KvStoreError` for an empty key, before any host is asked; then
    /// the errors of [`LookupResolver::query`]. An output a host answers that
    /// does not read, verify or match the key is left out, never an error.
    pub async fn get(
        &self,
        key: &str,
        options: Option<KVStoreGetOptions>,
    ) -> Result<Option<KVStoreEntry>> {
        if key.is_empty() {
            return Err(Error::KvStoreError("Key cannot be empty".to_string()));
        }

        let options = options.unwrap_or_default();
        let service_name = options
            .service_name
            .as_ref()
            .unwrap_or(&self.config.service_name);

        // Query overlay for the key
        let query = KVStoreQuery::new().with_key(key);
        let entries = self.query_overlay(&query, service_name, &options).await?;

        Ok(entries.into_iter().next())
    }

    /// Set a key-value pair.
    ///
    /// Creates a token and broadcasts to the overlay network.
    ///
    /// # Arguments
    ///
    /// * `key` - The key to set
    /// * `value` - The value to store
    /// * `options` - Optional operation options
    ///
    /// # Returns
    ///
    /// The outpoint string of the new token.
    ///
    /// # Errors
    ///
    /// `Error::KvStoreInvalidValue` for an empty value, before the wallet is
    /// asked anything: PushDrop writes an empty field as `OP_0`, which every
    /// reader reads back as one zero byte, so no reader could verify the
    /// token's signature (the reference refuses it at write too,
    /// `validateKVStoreValue`). `Error::KvStoreError`, also before the
    /// wallet is asked, for a key, value or tags the store's reader would
    /// refuse (its bounds, the tags field's and the whole payload's among
    /// them; tags unique), so `set` writes no token it does not read back.
    pub async fn set(
        &self,
        key: &str,
        value: &str,
        options: Option<KVStoreSetOptions>,
    ) -> Result<String> {
        if key.is_empty() {
            return Err(Error::KvStoreError("Key cannot be empty".to_string()));
        }
        if value.is_empty() {
            return Err(Error::KvStoreInvalidValue);
        }

        let options = options.unwrap_or_default();
        let protocol_id = options
            .protocol_id
            .clone()
            .unwrap_or_else(|| self.config.protocol_id.clone());
        super::token_validation::writable(&protocol_id, key, value, options.tags.as_deref())?;
        let controller = self.get_identity_key().await?;

        // Serialise operations on this key. `lock` frees the key when it drops:
        // here after the work, and on an unwind if this future is cancelled --
        // which is the point, a cancelled operation must not wedge the key.
        let lock = self.key_lock.acquire(key).await;
        let result = self
            .set_internal(key, value, &controller, &protocol_id, &options)
            .await;
        drop(lock);
        result
    }

    /// Remove a key-value pair.
    ///
    /// Spends the token, removing it from the overlay.
    ///
    /// # Arguments
    ///
    /// * `key` - The key to remove
    /// * `options` - Optional operation options
    ///
    /// # Returns
    ///
    /// The transaction ID of the removal (a [`Txid`]
    /// since #843, its text until then).
    ///
    /// # Errors
    ///
    /// `Error::KvStoreError` for an empty key, before the wallet is asked
    /// anything, and the wallet's error when it cannot give its identity key.
    /// Each attempt then reads the current tokens (the errors of
    /// [`LookupResolver::query`]), returns `Error::KvStoreKeyNotFound` when this
    /// controller holds no token for `key` under the protocol, passes on the
    /// wallet's error for an action it refuses to create or sign, and returns
    /// `Error::OverlayBroadcastFailed` when the topic broadcast of the spend
    /// fails, and `Error::KvStoreError` when the wallet's answer names no
    /// transaction ID. An attempt the wallet refuses with evidence of a double spend is
    /// tried again, at most five attempts in all, once the competing
    /// transaction is broadcast; evidence that is malformed or whose broadcast
    /// fails is `Error::KvStoreError`, and a decline of the BEEF parse budget is
    /// returned as it came. Any other failure, and the last attempt's, is
    /// returned as it came.
    pub async fn remove(&self, key: &str, options: Option<KVStoreRemoveOptions>) -> Result<Txid> {
        if key.is_empty() {
            return Err(Error::KvStoreError("Key cannot be empty".to_string()));
        }

        let controller = self.get_identity_key().await?;
        let options = options.unwrap_or_default();

        // Serialise operations on this key. `lock` frees the key when it drops:
        // here after the work, and on an unwind if this future is cancelled --
        // which is the point, a cancelled operation must not wedge the key.
        let lock = self.key_lock.acquire(key).await;
        let result = with_wallet_double_spend_retry(
            || self.remove_internal(key, &controller, &options),
            || self.topic_broadcaster(),
            Error::KvStoreError,
            // The default limits reproduce today's link exactly (bsv-rs #749);
            // the configured parse budget bounds the base parse (bsv-rs#1244).
            crate::transaction::BeefLinkLimits::default(),
            self.config.beef_parse_budget.clone(),
        )
        .await;
        drop(lock);
        result
    }

    /// Query entries from the overlay.
    ///
    /// Supports filtering by key, controller, protocol ID, and tags.
    ///
    /// Each member left unset selects nothing: without a `controller`, entries
    /// of every controller are kept; without `tags`, every tag set; without a
    /// `key`, every protocol unless `protocol_id` names one (with a `key`, the
    /// store's configured protocol stands in for an unset `protocol_id`). In the
    /// `any` tag mode an entry carrying one of the tags is kept, and an empty
    /// `tags` list keeps every entry in the `all` mode and none in the `any`
    /// mode. Narrow the `KVStoreQuery`, or filter the returned `Vec`, to obtain
    /// a specific subset.
    ///
    /// # Arguments
    ///
    /// * `query` - Query parameters
    ///
    /// # Returns
    ///
    /// A list of matching entries.
    ///
    /// # Errors
    ///
    /// The errors of [`LookupResolver::query`]. An output a host answers that
    /// does not read, verify or match the query is left out, never an error.
    pub async fn query(&self, query: KVStoreQuery) -> Result<Vec<KVStoreEntry>> {
        self.query_overlay(
            &query,
            &self.config.service_name,
            &KVStoreGetOptions::default(),
        )
        .await
    }

    /// Get entries controlled by a specific key.
    ///
    /// # Arguments
    ///
    /// * `controller` - The controller public key (hex)
    ///
    /// # Returns
    ///
    /// A list of entries controlled by the specified key.
    ///
    /// # Errors
    ///
    /// The errors of [`query`](Self::query).
    pub async fn get_by_controller(&self, controller: &str) -> Result<Vec<KVStoreEntry>> {
        let query = KVStoreQuery::new().with_controller(controller);
        self.query(query).await
    }

    /// Get multiple values by key.
    ///
    /// Returns a vector of optional entries, one per key. Keys that do not exist
    /// will have `None` in their position. This is equivalent to calling `get()`
    /// for each key sequentially.
    ///
    /// # Arguments
    ///
    /// * `keys` - The keys to retrieve
    ///
    /// # Returns
    ///
    /// A vector of `Option<KVStoreEntry>` in the same order as the input keys.
    ///
    /// # Errors
    ///
    /// Returns an error if any key is empty or if overlay operations fail.
    pub async fn batch_get(&self, keys: &[&str]) -> Result<Vec<Option<KVStoreEntry>>> {
        let mut results = Vec::with_capacity(keys.len());
        for key in keys {
            let entry = self.get(key, None).await?;
            results.push(entry);
        }
        Ok(results)
    }

    /// Set multiple key-value pairs.
    ///
    /// Creates or updates each entry on the overlay network. This is equivalent
    /// to calling `set()` for each key-value pair sequentially.
    ///
    /// # Arguments
    ///
    /// * `entries` - Slice of `(key, value)` pairs to set
    ///
    /// # Errors
    ///
    /// Returns an error if any key or value is empty, or if wallet/overlay operations fail.
    /// If an error occurs partway through, earlier entries will already be set.
    pub async fn batch_set(&self, entries: &[(&str, &str)]) -> Result<()> {
        for (key, value) in entries {
            self.set(key, value, None).await?;
        }
        Ok(())
    }

    /// Remove multiple key-value pairs.
    ///
    /// Spends the tokens backing each entry on the overlay network. This is
    /// equivalent to calling `remove()` for each key sequentially.
    ///
    /// # Arguments
    ///
    /// * `keys` - The keys to remove
    ///
    /// # Errors
    ///
    /// Returns an error if any key is empty or if wallet/overlay operations fail.
    /// If an error occurs partway through, earlier entries will already be removed.
    pub async fn batch_remove(&self, keys: &[&str]) -> Result<()> {
        for key in keys {
            self.remove(key, None).await?;
        }
        Ok(())
    }

    /// Get entries with specific tags.
    ///
    /// # Arguments
    ///
    /// * `tags` - Tags to filter by
    /// * `mode` - Tag query mode: "all" (default) or "any"
    ///
    /// # Returns
    ///
    /// A list of entries with matching tags.
    ///
    /// # Errors
    ///
    /// The errors of [`query`](Self::query).
    pub async fn get_by_tags(
        &self,
        tags: &[String],
        mode: Option<&str>,
    ) -> Result<Vec<KVStoreEntry>> {
        let query = KVStoreQuery::new()
            .with_tags(tags.to_vec())
            .with_tag_query_mode(mode.unwrap_or("all"));
        self.query(query).await
    }

    // =========================================================================
    // Internal Helper Methods
    // =========================================================================

    fn topic_broadcaster(&self) -> Result<Arc<TopicBroadcaster>> {
        if let Some(broadcaster) = &self.broadcaster {
            return Ok(broadcaster.clone());
        }
        TopicBroadcaster::new(
            self.config.topics.clone(),
            TopicBroadcasterConfig {
                network_preset: self.network_preset,
                resolver: Some(Arc::clone(&self.resolver)),
                beef_parse_budget: self.config.beef_parse_budget.clone(),
                ..Default::default()
            },
        )
        .map(Arc::new)
    }

    fn originator(&self) -> Option<&str> {
        self.config.originator.as_deref()
    }

    async fn get_identity_key(&self) -> Result<String> {
        let mut cache = self.cached_identity_key.lock().await;
        if let Some(key) = cache.as_ref() {
            return Ok(key.clone());
        }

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

        // public_key is already a hex string from GetPublicKeyResult
        *cache = Some(result.public_key.clone());
        Ok(result.public_key)
    }

    async fn broadcast_to_overlay(&self, beef: &[u8]) -> Result<()> {
        let broadcaster = self.topic_broadcaster()?;

        // Parse transaction from BEEF
        let tx = Transaction::from_beef(beef, None)?;

        // Broadcast
        let result = broadcaster.broadcast(&tx).await;

        match result {
            Ok(_) => Ok(()),
            Err(f) => Err(Error::OverlayBroadcastFailed(f.description)),
        }
    }
}

// =============================================================================
// Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_global_kvstore_config() {
        let config = KVStoreConfig::default();
        assert_eq!(config.service_name, "ls_kvstore");
        assert_eq!(config.topics, vec!["tm_kvstore"]);
    }

    /// The store forwards its configuration's parse budget to the internal
    /// broadcaster it builds for the `ls_ship` discovery a `set` or `remove`
    /// ends with (bsv-rs#1390). `BeefParseBudget` has no `PartialEq`, so the
    /// broadcaster's budget is compared by `Debug`. RED if the internal
    /// `TopicBroadcasterConfig` drops `self.config.beef_parse_budget` (the
    /// broadcaster would discover under an unbounded default).
    #[test]
    fn the_internal_broadcaster_takes_the_stores_parse_budget_1390() {
        use crate::transaction::BeefParseBudget;
        let low = BeefParseBudget::per_parse_bytes(Some(4 * 1024));
        let store = super::GlobalKVStore::with_network(
            crate::wallet::ProtoWallet::new(None),
            KVStoreConfig::default().with_beef_parse_budget(low),
            NetworkPreset::Mainnet,
        );
        let broadcaster = store.topic_broadcaster().expect("a broadcaster");
        assert_ne!(
            format!("{:?}", broadcaster.beef_parse_budget()),
            format!("{:?}", BeefParseBudget::unbounded()),
            "the store's configured budget reaches the internal broadcaster"
        );
    }

    /// The store forwards its configuration's parse budget to the resolver
    /// `with_network` builds for itself (bsv-rs#1390), so the resolver's own
    /// reads and its default facilitator run under it. That resolver asks
    /// the preset's hosts, so no hermetic lookup reaches it; the budget it
    /// holds is compared by `Debug`. RED if `with_network` passes an
    /// unbounded budget instead.
    #[test]
    fn the_stores_own_resolver_takes_its_configured_parse_budget_1390() {
        use crate::transaction::BeefParseBudget;
        let low = BeefParseBudget::per_parse_bytes(Some(4 * 1024));
        let store = super::GlobalKVStore::with_network(
            crate::wallet::ProtoWallet::new(None),
            KVStoreConfig::default().with_beef_parse_budget(low.clone()),
            NetworkPreset::Mainnet,
        );
        assert_eq!(
            format!("{:?}", store.resolver.beef_parse_budget()),
            format!("{low:?}"),
            "the store's configured budget reaches its own resolver"
        );
    }

    #[test]
    fn test_kvstore_query_to_json() {
        let query = KVStoreQuery::new()
            .with_key("test_key")
            .with_controller("02abc...")
            .with_limit(10);

        let json = query.to_json();
        assert_eq!(json["key"], "test_key");
        assert_eq!(json["controller"], "02abc...");
        assert_eq!(json["limit"], 10);
    }

    /// #843: the history walk keeps to the entry's controller, as the
    /// reference hands its historian `{ key, protocolID, controller }`
    /// (`GlobalKVStore.ts:648-656`) and its interpreter matches all three
    /// (`kvStoreInterpreter.ts:39-46`): an ancestor's token of the same key
    /// and protocol under another controller is no part of the history.
    #[test]
    fn the_history_walk_keeps_to_the_entry_controller_843() {
        use crate::kvstore::interpreter::tests::create_test_token;
        use crate::primitives::PrivateKey;
        use crate::transaction::{TransactionInput, TransactionOutput};
        let key = |n: u8| PrivateKey::from_bytes(&[n; 32]).unwrap();
        let (ours, theirs) = (key(7), key(8));
        let holding = |source: Option<Transaction>, controller: &PrivateKey, value: &str| {
            let mut tx = Transaction::new();
            if let Some(source) = source {
                tx.add_input(TransactionInput::with_source_transaction(source, 0))
                    .unwrap();
            }
            let script = create_test_token("kvstore", "k1", value, controller, None);
            tx.add_output(TransactionOutput::new(1, script)).unwrap();
            tx
        };
        let oldest = holding(None, &theirs, "theirs");
        let older = holding(Some(oldest), &ours, "old");
        let tx = holding(Some(older), &ours, "new");
        let entry = KVStoreInterpreter::interpret(&tx, 0, None).unwrap();
        assert_eq!(entry.controller, ours.public_key().to_hex());
        assert_eq!(build_entry_history(&tx, &entry), ["old", "new"]);
        // Under the other controller's context the same chain reads its own.
        let mut other = entry;
        other.controller = theirs.public_key().to_hex().to_uppercase();
        assert_eq!(build_entry_history(&tx, &other), ["theirs"]);
    }

    /// The history reads each ancestor through the full token check, as the
    /// reference's historian does (`decodeAndVerifyKVStoreToken`,
    /// `kvStoreInterpreter.ts:36`): an ancestor whose value the read rule
    /// refuses is no part of the history. A value that is one byte-order mark
    /// alone is empty once the mark is dropped, so the rule refuses it
    /// (non-empty strict UTF-8 of at most 1 MiB). The code before this change
    /// read each value leniently (`fields.value_string()`) and kept it as the
    /// mark.
    #[test]
    fn an_ancestor_whose_value_the_read_rule_refuses_is_left_out_of_the_history_1601() {
        use crate::kvstore::interpreter::tests::create_test_token;
        use crate::transaction::{TransactionInput, TransactionOutput};
        let ours = crate::primitives::PrivateKey::from_bytes(&[7; 32]).unwrap();
        let holding = |source: Option<Transaction>, value: &str| {
            let mut tx = Transaction::new();
            if let Some(source) = source {
                tx.add_input(TransactionInput::with_source_transaction(source, 0))
                    .unwrap();
            }
            let script = create_test_token("kvstore", "k1", value, &ours, None);
            tx.add_output(TransactionOutput::new(1, script)).unwrap();
            tx
        };
        let oldest = holding(None, "\u{feff}");
        let older = holding(Some(oldest), "old");
        let tx = holding(Some(older), "new");
        let entry = KVStoreInterpreter::interpret(&tx, 0, None).unwrap();
        assert_eq!(build_entry_history(&tx, &entry), ["old", "new"]);
    }

    /// The history walk keeps to the entry's key: an ancestor's token of the
    /// same protocol and controller under another key is no part of it.
    #[test]
    fn the_history_walk_keeps_to_the_key_of_the_entry() {
        use crate::kvstore::interpreter::tests::create_test_token;
        use crate::transaction::{TransactionInput, TransactionOutput};
        let ours = crate::primitives::PrivateKey::from_bytes(&[7; 32]).unwrap();
        let holding = |source: Option<Transaction>, key: &str, value: &str| {
            let mut tx = Transaction::new();
            if let Some(source) = source {
                tx.add_input(TransactionInput::with_source_transaction(source, 0))
                    .unwrap();
            }
            let script = create_test_token("kvstore", key, value, &ours, None);
            tx.add_output(TransactionOutput::new(1, script)).unwrap();
            tx
        };
        let older = holding(Some(holding(None, "k0", "another key")), "k1", "old");
        let tx = holding(Some(older), "k1", "new");
        let entry = KVStoreInterpreter::interpret(&tx, 0, None).unwrap();
        assert_eq!(build_entry_history(&tx, &entry), ["old", "new"]);
    }

    #[test]
    fn test_network_preset_default() {
        let preset = NetworkPreset::default();
        assert_eq!(preset, NetworkPreset::Mainnet);
    }
}
