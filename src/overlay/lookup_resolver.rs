//! SLAP lookup resolver.
//!
//! Resolves lookup queries by discovering competent hosts via SLAP trackers
//! and querying them in parallel with aggregation.

use crate::overlay::{
    facilitators::{HttpsOverlayLookupFacilitator, OverlayLookupFacilitator},
    host_reputation_tracker::{get_overlay_host_reputation_tracker, HostReputationTracker},
    lookup_limits::LookupLimits,
    overlay_admin_token_template::decode_and_verify_overlay_admin_token,
    types::{
        NetworkPreset, OutputListItem, Protocol, DEFAULT_HOSTS_CACHE_MAX_ENTRIES,
        DEFAULT_HOSTS_CACHE_TTL_MS, DEFAULT_TX_MEMO_MAX_ENTRIES, DEFAULT_TX_MEMO_TTL_MS,
    },
};
use crate::transaction::Transaction;
use crate::{Error, Result};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::{watch, RwLock};

mod backoff; // the trackers' backoff and the cache's reuse rule (#769)
mod discovery; // `find_competent_hosts`, in the trackers' order within the limits (#785)
mod query; // `query` and the ordered lookup (#394)

/// Configuration for the lookup resolver.
///
/// A record that grows (the reference's has nine optional members,
/// `LookupResolver.ts:658-690` at `ts-stack@edf6e03`, and its constructor
/// takes `config = {}`), so it is `#[non_exhaustive]` (#843d8b): build it
/// with [`Default`] and the `with_` setters, naming only what differs; the
/// fields stay public, so assignment on a `default()` compiles too, and a
/// pattern over it ends in `..`.
///
/// ```
/// use bsv_rs::overlay::{LookupResolverConfig, NetworkPreset};
/// use std::collections::HashMap;
///
/// let mut hosts = HashMap::new();
/// hosts.insert("ls_example".to_string(), vec!["https://overlay.example".to_string()]);
/// let config = LookupResolverConfig::default()
///     .with_network_preset(NetworkPreset::Testnet)
///     .with_host_overrides(Some(hosts));
/// assert_eq!(config.network_preset, NetworkPreset::Testnet);
/// assert!(config.slap_trackers.is_none());
/// ```
///
/// No struct expression builds one outside the crate, a functional update
/// that names no field included:
///
/// ```compile_fail,E0639
/// fn rebuilt(value: bsv_rs::overlay::LookupResolverConfig) -> bsv_rs::overlay::LookupResolverConfig {
///     bsv_rs::overlay::LookupResolverConfig { ..value }
/// }
/// ```
///
/// ```
/// fn kept(value: bsv_rs::overlay::LookupResolverConfig) -> bsv_rs::overlay::LookupResolverConfig {
///     value
/// }
/// ```
#[derive(Clone)]
#[non_exhaustive]
pub struct LookupResolverConfig {
    /// Network preset (mainnet, testnet, local).
    pub network_preset: NetworkPreset,
    /// Custom lookup facilitator.
    pub facilitator: Option<Arc<dyn OverlayLookupFacilitator>>,
    /// Custom SLAP tracker URLs.
    pub slap_trackers: Option<Vec<String>>,
    /// Manual host overrides per service.
    pub host_overrides: Option<HashMap<String, Vec<String>>>,
    /// Additional hosts to query per service.
    pub additional_hosts: Option<HashMap<String, Vec<String>>>,
    /// TTL for hosts cache in milliseconds.
    pub hosts_cache_ttl_ms: u64,
    /// Maximum entries in hosts cache.
    pub hosts_cache_max_entries: usize,
    /// TTL for TX memoization cache in milliseconds (default 10 minutes).
    pub tx_memo_ttl_ms: u64,
    /// Maximum entries in TX memoization cache (default 4096).
    pub tx_memo_max_entries: usize,
    /// The lookup client's limits, the reference's defaults (#775, #785):
    /// a response's bytes and outputs, a query's bytes, the hosts kept.
    pub limits: LookupLimits,
}

crate::util::non_exhaustive::assert_no_drop!(
    LookupResolverConfig,
    bsv_rs::overlay::LookupResolverConfig
);

impl Default for LookupResolverConfig {
    fn default() -> Self {
        Self {
            network_preset: NetworkPreset::Mainnet,
            facilitator: None,
            slap_trackers: None,
            host_overrides: None,
            additional_hosts: None,
            hosts_cache_ttl_ms: DEFAULT_HOSTS_CACHE_TTL_MS,
            hosts_cache_max_entries: DEFAULT_HOSTS_CACHE_MAX_ENTRIES,
            tx_memo_ttl_ms: DEFAULT_TX_MEMO_TTL_MS,
            tx_memo_max_entries: DEFAULT_TX_MEMO_MAX_ENTRIES,
            limits: LookupLimits::default(),
        }
    }
}

impl LookupResolverConfig {
    /// Sets the network preset.
    #[must_use]
    pub fn with_network_preset(mut self, value: NetworkPreset) -> Self {
        self.network_preset = value;
        self
    }

    /// Sets the custom lookup facilitator.
    #[must_use]
    pub fn with_facilitator(mut self, value: Option<Arc<dyn OverlayLookupFacilitator>>) -> Self {
        self.facilitator = value;
        self
    }

    /// Sets the custom SLAP tracker URLs: `None` is the network preset's
    /// trackers, `Some(vec![])` asks no tracker.
    #[must_use]
    pub fn with_slap_trackers(mut self, value: Option<Vec<String>>) -> Self {
        self.slap_trackers = value;
        self
    }

    /// Sets the manual host overrides per service.
    #[must_use]
    pub fn with_host_overrides(mut self, value: Option<HashMap<String, Vec<String>>>) -> Self {
        self.host_overrides = value;
        self
    }

    /// Sets the additional hosts to query per service.
    #[must_use]
    pub fn with_additional_hosts(mut self, value: Option<HashMap<String, Vec<String>>>) -> Self {
        self.additional_hosts = value;
        self
    }

    /// Sets the hosts cache TTL in milliseconds.
    #[must_use]
    pub fn with_hosts_cache_ttl_ms(mut self, value: u64) -> Self {
        self.hosts_cache_ttl_ms = value;
        self
    }

    /// Sets the maximum entries in the hosts cache.
    #[must_use]
    pub fn with_hosts_cache_max_entries(mut self, value: usize) -> Self {
        self.hosts_cache_max_entries = value;
        self
    }

    /// Sets the TX memoization cache TTL in milliseconds.
    #[must_use]
    pub fn with_tx_memo_ttl_ms(mut self, value: u64) -> Self {
        self.tx_memo_ttl_ms = value;
        self
    }

    /// Sets the maximum entries in the TX memoization cache.
    #[must_use]
    pub fn with_tx_memo_max_entries(mut self, value: usize) -> Self {
        self.tx_memo_max_entries = value;
        self
    }

    /// Sets the lookup client's limits.
    #[must_use]
    pub fn with_limits(mut self, value: LookupLimits) -> Self {
        self.limits = value;
        self
    }
}

/// Cache entry for host discovery.
struct HostsCacheEntry {
    hosts: Vec<String>,
    expires_at: u64,
}

/// Cache entry for TX memoization.
/// Stores parsed transaction ID to avoid re-parsing the same BEEF.
struct TxMemoEntry {
    tx_id: String,
    expires_at: u64,
}

/// Result type for in-flight host discovery requests.
/// Carries the `Error` itself (`Clone`), so a waiter's refusal is the
/// leader's (#769).
type InFlightResult = Option<Result<Vec<String>>>;

/// Resolver for SLAP lookup queries.
///
/// Discovers competent hosts via SLAP trackers, caches the results,
/// and queries them in parallel with response aggregation.
///
/// Also provides TX memoization to cache parsed transaction IDs,
/// avoiding repeated BEEF parsing for duplicate outputs.
pub struct LookupResolver {
    facilitator: Arc<dyn OverlayLookupFacilitator>,
    slap_trackers: Vec<String>,
    host_overrides: HashMap<String, Vec<String>>,
    additional_hosts: HashMap<String, Vec<String>>,
    reputation_tracker: &'static HostReputationTracker,
    network_preset: NetworkPreset,
    hosts_cache: RwLock<HashMap<String, HostsCacheEntry>>,
    hosts_cache_ttl_ms: u64,
    hosts_cache_max_entries: usize,
    /// TX memoization cache: BEEF key -> (txId, expiration).
    tx_memo: RwLock<HashMap<String, TxMemoEntry>>,
    tx_memo_ttl_ms: u64,
    tx_memo_max_entries: usize,
    /// The lookup client's limits (#775, #785).
    limits: LookupLimits,
    /// In-flight host discovery requests for request coalescing.
    /// Maps service name to watch sender for the result.
    hosts_in_flight: RwLock<HashMap<String, watch::Sender<InFlightResult>>>,
    /// Outputs merged whose host's `txid` hint disagreed with the BEEF's
    /// subject (#796), read by `txid_hint_contradictions`.
    hint_contradictions: std::sync::atomic::AtomicU64,
}

impl LookupResolver {
    /// Create a new resolver with configuration.
    ///
    /// # Panics
    ///
    /// Panics if a host override's service name does not start with `ls_`.
    #[allow(clippy::panic)] // #134: a bad override name is the caller's bug, as the TypeScript throws; a Result here is a breaking change
    pub fn new(config: LookupResolverConfig) -> Self {
        let facilitator = config.facilitator.unwrap_or_else(|| {
            Arc::new(HttpsOverlayLookupFacilitator::new(
                config.network_preset.allow_http(),
            ))
        });

        let slap_trackers = config.slap_trackers.unwrap_or_else(|| {
            config
                .network_preset
                .slap_trackers()
                .iter()
                .map(|s| s.to_string())
                .collect()
        });

        // Validate host override service names
        if let Some(ref overrides) = config.host_overrides {
            for service in overrides.keys() {
                if !service.starts_with("ls_") {
                    panic!(
                        "Host override service names must start with \"ls_\": {}",
                        service
                    );
                }
            }
        }

        Self {
            facilitator,
            slap_trackers,
            host_overrides: config.host_overrides.unwrap_or_default(),
            additional_hosts: config.additional_hosts.unwrap_or_default(),
            reputation_tracker: get_overlay_host_reputation_tracker(),
            network_preset: config.network_preset,
            hosts_cache: RwLock::new(HashMap::new()),
            hosts_cache_ttl_ms: config.hosts_cache_ttl_ms,
            hosts_cache_max_entries: config.hosts_cache_max_entries,
            tx_memo: RwLock::new(HashMap::new()),
            tx_memo_ttl_ms: config.tx_memo_ttl_ms,
            tx_memo_max_entries: config.tx_memo_max_entries,
            limits: config.limits,
            hosts_in_flight: RwLock::new(HashMap::new()),
            hint_contradictions: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// Get competent hosts for a service with caching and request coalescing.
    ///
    /// Request coalescing ensures that concurrent requests for the same service
    /// share a single SLAP tracker query, reducing network overhead. A cached
    /// list is reused only while some host in it is not backing off, so an
    /// empty one never is (`ts-stack@edf6e03` `LookupResolver.ts:1898-1918`,
    /// #769); a discovery's refusal is not cached, and with additional hosts
    /// configured for the service it is an empty discovery they stand beside
    /// (cached as an empty entry, which is never reused).
    async fn get_competent_hosts(&self, service: &str) -> Result<Vec<String>> {
        // Check for override
        if let Some(hosts) = self.host_overrides.get(service) {
            return Ok(hosts.clone());
        }

        // Handle local preset
        if self.network_preset == NetworkPreset::Local {
            let mut hosts = vec!["http://localhost:8080".to_string()];
            if let Some(additional) = self.additional_hosts.get(service) {
                hosts.extend(additional.clone());
            }
            return Ok(hosts);
        }

        // Handle ls_slap queries directly against trackers
        if service == "ls_slap" {
            return Ok(self.slap_trackers.clone());
        }

        // Check cache first
        let now = now_ms();
        {
            let cache = self.hosts_cache.read().await;
            if let Some(entry) = cache.get(service) {
                if entry.expires_at > now && self.has_available_host(&entry.hosts, now) {
                    return Ok(self.add_additional_hosts(service, entry.hosts.clone()));
                }
            }
        }

        // Check for in-flight request (request coalescing)
        let maybe_receiver = {
            let in_flight = self.hosts_in_flight.read().await;
            in_flight.get(service).map(|tx| tx.subscribe())
        };

        if let Some(mut receiver) = maybe_receiver {
            // Wait for the in-flight request to complete
            loop {
                let result = receiver.borrow_and_update().clone();
                if let Some(res) = result {
                    return match res {
                        Ok(hosts) => Ok(self.add_additional_hosts(service, hosts)),
                        Err(e) => Err(e),
                    };
                }
                // Wait for next update
                if receiver.changed().await.is_err() {
                    // Sender dropped without result - fall through to make our own request
                    break;
                }
            }
        }

        // No cache, no in-flight request - start a new one with coalescing
        let (tx, _rx) = watch::channel(None);

        // Register the in-flight request
        {
            let mut in_flight = self.hosts_in_flight.write().await;
            // Double-check another request didn't start while we were waiting
            if let Some(existing_tx) = in_flight.get(service) {
                let mut receiver = existing_tx.subscribe();
                drop(in_flight); // Release lock before waiting

                // Wait for the existing request
                loop {
                    let result = receiver.borrow_and_update().clone();
                    if let Some(res) = result {
                        return match res {
                            Ok(hosts) => Ok(self.add_additional_hosts(service, hosts)),
                            Err(e) => Err(e),
                        };
                    }
                    if receiver.changed().await.is_err() {
                        break;
                    }
                }
                // Fall through if sender dropped
            } else {
                in_flight.insert(service.to_string(), tx.clone());
            }
        }

        // Discover hosts via SLAP, the additional hosts admitted beside a refusal
        let result =
            self.beside_additional_hosts(service, self.find_competent_hosts(service).await);

        // Broadcast result to any waiters and clean up
        {
            let mut in_flight = self.hosts_in_flight.write().await;
            in_flight.remove(service);
        }

        // Broadcast the result itself, so a waiter's error is the leader's (#769)
        let _ = tx.send(Some(result.clone()));

        // Process result
        let hosts = result?;

        // Update cache
        {
            let mut cache = self.hosts_cache.write().await;

            // Evict oldest if at capacity
            if !cache.contains_key(service) && cache.len() >= self.hosts_cache_max_entries {
                if let Some(oldest_key) = cache.keys().next().cloned() {
                    cache.remove(&oldest_key);
                }
            }

            cache.insert(
                service.to_string(),
                HostsCacheEntry {
                    hosts: hosts.clone(),
                    expires_at: now + self.hosts_cache_ttl_ms,
                },
            );
        }

        Ok(self.add_additional_hosts(service, hosts))
    }

    /// Add additional hosts to a host list, avoiding duplicates.
    fn add_additional_hosts(&self, service: &str, mut hosts: Vec<String>) -> Vec<String> {
        if let Some(additional) = self.additional_hosts.get(service) {
            for h in additional {
                if !hosts.contains(h) {
                    hosts.push(h.clone());
                }
            }
        }
        hosts
    }

    /// Parse a SLAP token from an output and extract the domain.
    fn parse_slap_token(&self, output: &OutputListItem, expected_service: &str) -> Result<String> {
        // The subject alone (its txid and the output read below): a SLAP
        // advertisement's ancestry is not used, so link nothing and do not meet
        // the #749 re-materialization bound on an untrusted answer's ancestry.
        let tx = Transaction::from_beef_subject(&output.beef, None)
            .map_err(|e| Error::OverlayError(format!("Failed to parse BEEF: {}", e)))?;

        // A hint that, lower-cased, is not the subject's txid skips the
        // output before it is read, as the reference's does
        // (`LookupResolver.ts:2201`, #786); an absent hint judges nothing.
        if let Some(hint) = &output.txid {
            let txid = tx.id();
            if hint.to_ascii_lowercase() != txid {
                return Err(Error::OverlayError(format!(
                    "SLAP output txid hint {hint} is not its BEEF's subject {txid}"
                )));
            }
        }

        // The output at the index, admitted only at exactly 1 satoshi
        // (`LookupResolver.ts:2202-2203`, #786): any other value skips it.
        let selected = tx
            .outputs()
            .get(output.output_index as usize)
            .ok_or_else(|| Error::OverlayError("Output index out of bounds".into()))?;
        if selected.satoshis != Some(1) {
            return Err(Error::OverlayError(format!(
                "SLAP advertisement carries {:?} satoshis, not 1",
                selected.satoshis
            )));
        }
        let script = selected.locking_script.clone();

        // Decode and authenticate as the reference's resolver does
        // (`LookupResolver.ts:2206`, #544)
        let token = decode_and_verify_overlay_admin_token(&script, Some(Protocol::Slap))?;

        // Validate protocol and service
        if token.protocol != Protocol::Slap {
            return Err(Error::OverlayError(
                "Token is not a SLAP advertisement".into(),
            ));
        }

        if token.topic_or_service != expected_service {
            return Err(Error::OverlayError(format!(
                "Service mismatch: expected {}, got {}",
                expected_service, token.topic_or_service
            )));
        }

        Ok(token.domain)
    }

    /// Generate a cache key from BEEF bytes.
    ///
    /// Uses a fast, deterministic approach by joining byte values with commas.
    /// This matches the TypeScript SDK's memoization strategy.
    fn beef_key(beef: &[u8]) -> String {
        beef.iter()
            .map(|b| b.to_string())
            .collect::<Vec<_>>()
            .join(",")
    }

    /// Get transaction ID from BEEF, using memoization cache.
    ///
    /// Returns cached txId if available and not expired, otherwise parses
    /// the BEEF and caches the result.
    async fn get_or_cache_tx_id(&self, beef: &[u8]) -> Option<String> {
        let key = Self::beef_key(beef);
        let now = now_ms();

        // Check cache first
        {
            let cache = self.tx_memo.read().await;
            if let Some(entry) = cache.get(&key) {
                if entry.expires_at > now {
                    return Some(entry.tx_id.clone());
                }
            }
        }

        // Parse and cache the subject's txid: the ancestry is not used here, so
        // link nothing and do not meet the #749 re-materialization bound on an
        // untrusted answer's ancestry (the subject's txid is the same linked or
        // not).
        let tx = Transaction::from_beef_subject(beef, None).ok()?;
        let tx_id = tx.id();

        // Update cache
        {
            let mut cache = self.tx_memo.write().await;

            // Evict oldest if at capacity
            if cache.len() >= self.tx_memo_max_entries {
                if let Some(oldest_key) = cache.keys().next().cloned() {
                    cache.remove(&oldest_key);
                }
            }

            cache.insert(
                key,
                TxMemoEntry {
                    tx_id: tx_id.clone(),
                    expires_at: now + self.tx_memo_ttl_ms,
                },
            );
        }

        Some(tx_id)
    }

    /// Clear expired entries from the TX memoization cache.
    ///
    /// Returns the number of entries removed.
    pub async fn prune_tx_memo_cache(&self) -> usize {
        let now = now_ms();
        let mut cache = self.tx_memo.write().await;
        let before = cache.len();
        cache.retain(|_, entry| entry.expires_at > now);
        before - cache.len()
    }

    /// Get the current size of the TX memoization cache.
    pub async fn tx_memo_cache_size(&self) -> usize {
        self.tx_memo.read().await.len()
    }

    /// Get network preset as string.
    fn network_preset_str(&self) -> &'static str {
        match self.network_preset {
            NetworkPreset::Mainnet => "mainnet",
            NetworkPreset::Testnet => "testnet",
            NetworkPreset::Local => "local",
        }
    }
}

impl Default for LookupResolver {
    fn default() -> Self {
        Self::new(LookupResolverConfig::default())
    }
}

/// Get current time in milliseconds since epoch.
fn now_ms() -> u64 {
    crate::util::time::current_time_ms()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_config_defaults() {
        let config = LookupResolverConfig::default();
        assert_eq!(config.network_preset, NetworkPreset::Mainnet);
        assert!(config.facilitator.is_none());
        assert!(config.slap_trackers.is_none());
    }

    #[test]
    fn test_resolver_creation() {
        let resolver = LookupResolver::default();
        assert!(!resolver.slap_trackers.is_empty());
    }

    #[test]
    fn test_resolver_with_custom_trackers() {
        let config = LookupResolverConfig {
            slap_trackers: Some(vec!["https://custom.tracker".to_string()]),
            ..Default::default()
        };
        let resolver = LookupResolver::new(config);
        assert_eq!(resolver.slap_trackers, vec!["https://custom.tracker"]);
    }

    #[test]
    fn test_resolver_with_host_overrides() {
        let mut overrides = HashMap::new();
        overrides.insert(
            "ls_test".to_string(),
            vec!["https://override.host".to_string()],
        );

        let config = LookupResolverConfig {
            host_overrides: Some(overrides),
            ..Default::default()
        };
        let resolver = LookupResolver::new(config);
        assert!(resolver.host_overrides.contains_key("ls_test"));
    }

    #[test]
    #[should_panic(expected = "Host override service names must start with")]
    fn test_resolver_rejects_invalid_override_service() {
        let mut overrides = HashMap::new();
        overrides.insert(
            "invalid_service".to_string(),
            vec!["https://host".to_string()],
        );

        let config = LookupResolverConfig {
            host_overrides: Some(overrides),
            ..Default::default()
        };
        let _ = LookupResolver::new(config);
    }

    #[test]
    fn test_resolver_local_preset() {
        let config = LookupResolverConfig {
            network_preset: NetworkPreset::Local,
            ..Default::default()
        };
        let resolver = LookupResolver::new(config);
        assert_eq!(resolver.network_preset, NetworkPreset::Local);
    }

    #[test]
    fn test_beef_key_generation() {
        let beef1 = vec![1, 2, 3, 4, 5];
        let beef2 = vec![1, 2, 3, 4, 6];
        let beef3 = vec![1, 2, 3, 4, 5];

        let key1 = LookupResolver::beef_key(&beef1);
        let key2 = LookupResolver::beef_key(&beef2);
        let key3 = LookupResolver::beef_key(&beef3);

        // Different BEEF should produce different keys
        assert_ne!(key1, key2);
        // Same BEEF should produce same key
        assert_eq!(key1, key3);

        // Key format should be comma-separated
        assert_eq!(key1, "1,2,3,4,5");
    }

    #[test]
    fn test_config_tx_memo_defaults() {
        let config = LookupResolverConfig::default();
        assert_eq!(config.tx_memo_ttl_ms, DEFAULT_TX_MEMO_TTL_MS);
        assert_eq!(config.tx_memo_max_entries, DEFAULT_TX_MEMO_MAX_ENTRIES);
    }

    #[test]
    fn test_resolver_tx_memo_config() {
        let config = LookupResolverConfig {
            tx_memo_ttl_ms: 5000,
            tx_memo_max_entries: 100,
            ..Default::default()
        };
        let resolver = LookupResolver::new(config);
        assert_eq!(resolver.tx_memo_ttl_ms, 5000);
        assert_eq!(resolver.tx_memo_max_entries, 100);
    }

    #[tokio::test]
    async fn test_tx_memo_cache_size() {
        let resolver = LookupResolver::default();
        // Initially empty
        assert_eq!(resolver.tx_memo_cache_size().await, 0);
    }

    #[tokio::test]
    async fn test_prune_tx_memo_cache_empty() {
        let resolver = LookupResolver::default();
        // Pruning an empty cache should remove 0 entries
        let pruned = resolver.prune_tx_memo_cache().await;
        assert_eq!(pruned, 0);
    }

    #[test]
    fn test_add_additional_hosts() {
        let mut additional = HashMap::new();
        additional.insert(
            "ls_test".to_string(),
            vec![
                "https://extra1.com".to_string(),
                "https://extra2.com".to_string(),
            ],
        );

        let config = LookupResolverConfig {
            additional_hosts: Some(additional),
            ..Default::default()
        };
        let resolver = LookupResolver::new(config);

        // Should add hosts that aren't already present
        let hosts = vec!["https://original.com".to_string()];
        let result = resolver.add_additional_hosts("ls_test", hosts);
        assert_eq!(result.len(), 3);
        assert!(result.contains(&"https://original.com".to_string()));
        assert!(result.contains(&"https://extra1.com".to_string()));
        assert!(result.contains(&"https://extra2.com".to_string()));

        // Should not duplicate existing hosts
        let hosts = vec![
            "https://original.com".to_string(),
            "https://extra1.com".to_string(),
        ];
        let result = resolver.add_additional_hosts("ls_test", hosts);
        assert_eq!(result.len(), 3);
    }

    #[test]
    fn test_add_additional_hosts_no_extras() {
        let resolver = LookupResolver::default();
        let hosts = vec!["https://original.com".to_string()];
        let result = resolver.add_additional_hosts("ls_unknown", hosts.clone());
        assert_eq!(result, hosts);
    }

    #[tokio::test]
    async fn test_hosts_in_flight_initially_empty() {
        let resolver = LookupResolver::default();
        let in_flight = resolver.hosts_in_flight.read().await;
        assert!(in_flight.is_empty());
    }
}
