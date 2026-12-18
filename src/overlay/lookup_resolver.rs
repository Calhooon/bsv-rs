//! SLAP lookup resolver.
//!
//! Resolves lookup queries by discovering competent hosts via SLAP trackers
//! and querying them in parallel with aggregation.

use crate::overlay::topic_broadcaster::discovery::ship_origin;
#[cfg(test)]
use crate::overlay::types::{DEFAULT_TX_MEMO_MAX_ENTRIES, DEFAULT_TX_MEMO_TTL_MS};
use crate::overlay::{
    facilitators::{HttpsOverlayLookupFacilitator, OverlayLookupFacilitator},
    host_reputation_tracker::{get_overlay_host_reputation_tracker, HostReputationTracker},
    lookup_limits::LookupLimits,
    overlay_admin_token_template::decode_and_verify_overlay_admin_token,
    types::{NetworkPreset, OutputListItem, Protocol},
};
use crate::primitives::SeededHashMap;
use crate::transaction::{BeefParseBudget, Transaction};
use crate::{Error, Result};
use std::fmt;
use std::sync::{Arc, Mutex};
use tokio::sync::{watch, RwLock};

mod backoff; // the trackers' backoff and the cache's reuse rule (#769)
mod config; // `LookupResolverConfig`, its `Default` and its setters (#1187)
mod configured_hosts; // the constructor's reading of the configured hosts (#1066)
mod discovery; // `find_competent_hosts`, in the trackers' order within the limits (#785)
mod in_flight; // the leader's registration guard, freed on drop (bsv-rs#1669)
mod query; // `query` and the ordered lookup (#394)
#[cfg(all(test, feature = "http"))]
mod whole_beef_slap_1070_tests; // moved from `tests/` at #1066's landing

pub use config::LookupResolverConfig;
use in_flight::InFlightLead;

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
    host_overrides: SeededHashMap<String, Vec<String>>,
    additional_hosts: SeededHashMap<String, Vec<String>>,
    reputation_tracker: &'static HostReputationTracker,
    network_preset: NetworkPreset,
    hosts_cache: RwLock<SeededHashMap<String, HostsCacheEntry>>,
    hosts_cache_ttl_ms: u64,
    hosts_cache_max_entries: usize,
    /// TX memoization cache: BEEF key -> (txId, expiration).
    tx_memo: RwLock<SeededHashMap<String, TxMemoEntry>>,
    tx_memo_ttl_ms: u64,
    tx_memo_max_entries: usize,
    /// The lookup client's limits (#775, #785).
    limits: LookupLimits,
    /// In-flight host discovery requests for request coalescing.
    /// Maps service name to watch sender for the result. Registered and removed
    /// through [`InFlightLead`] alone, whose `Drop` frees a cancelled leader's
    /// entry; a plain (never-awaited) `Mutex` so that removal can run on drop.
    hosts_in_flight: Mutex<SeededHashMap<String, watch::Sender<InFlightResult>>>,
    /// Outputs merged whose host's `txid` hint disagreed with the BEEF's
    /// subject (#796), read by `txid_hint_contradictions`.
    hint_contradictions: std::sync::atomic::AtomicU64,
    /// The in-memory parse budget applied to a lookup output's BEEF
    /// (bsv-rs#1244), the configuration's; `unbounded` by default.
    beef_parse_budget: BeefParseBudget,
}

// The network and the limits; the hosts (a URL can carry a credential), the caches and
// the facilitator are not printed.
impl fmt::Debug for LookupResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LookupResolver")
            .field("network_preset", &self.network_preset)
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

/// A preset's own SLAP trackers, as text.
fn preset_trackers(preset: NetworkPreset) -> Vec<String> {
    preset
        .slap_trackers()
        .iter()
        .map(std::string::ToString::to_string)
        .collect()
}

impl LookupResolver {
    /// Create a new resolver with configuration.
    ///
    /// # Errors
    ///
    /// Refuses, as `Error::OverlayError` in the reference constructor's words
    /// (`ts-stack@57c5f13` `LookupResolver.ts:550-618,1352-1362`; #1066):
    /// SLAP trackers, then host overrides, then additional hosts, each list
    /// holding more than 32 hosts (`<label> must be an array of at most 32
    /// hosts.`), a host whose text is empty or past 2048 UTF-16 code units
    /// (`Overlay host must be a bounded absolute URL.`), no absolute URL
    /// (`Overlay host must be a valid absolute URL.`), not an `https:` origin
    /// (`http:` too under the local preset) without credentials, query,
    /// fragment or path (`HTTPS facilitator can only use URLs that start with
    /// "https:" and contain a credential-free origin.`, under the local preset
    /// `Overlay host must be a credential-free HTTP(S) origin.`), or two of
    /// one origin (`<label> contains a duplicate host.`); a map naming more
    /// than 256 services (`<label> contains too many services.`) or a service
    /// that is not `ls_` and 1 to 124 of `A-Za-z0-9_-` (`<label> service
    /// names must be bounded ls_ identifiers: <name>`). The labels are `SLAP
    /// trackers`, `Host overrides` and `Additional hosts`, a map's list
    /// `<label> for <service>`; of several refused services the first in byte
    /// order is named. Each host is held as its origin (the host lower-cased,
    /// a default port and a trailing `/` dropped).
    pub fn new(config: LookupResolverConfig) -> Result<Self> {
        let allow_http = config.network_preset.allow_http();
        let slap_trackers = match &config.slap_trackers {
            Some(trackers) => trackers.clone(),
            None => preset_trackers(config.network_preset),
        };
        let slap_trackers =
            configured_hosts::configured_hosts(&slap_trackers, "SLAP trackers", allow_http)?;
        let host_overrides = configured_hosts::configured_host_map(
            &config.host_overrides.clone().unwrap_or_default(),
            "Host overrides",
            allow_http,
        )?;
        let additional_hosts = configured_hosts::configured_host_map(
            &config.additional_hosts.clone().unwrap_or_default(),
            "Additional hosts",
            allow_http,
        )?;
        Ok(Self::holding(
            config,
            slap_trackers,
            host_overrides,
            additional_hosts,
        ))
    }

    /// The resolver of a preset's own trackers and no host of the caller's:
    /// what `new` builds from `LookupResolverConfig { network_preset,
    /// beef_parse_budget, .. Default::default() }`, whose constant trackers
    /// pass its check
    /// (`configured_hosts`' `every_presets_trackers_pass_and_are_held_as_written`).
    ///
    /// The owning door passes its own configuration's parse budget, so the
    /// resolver's subject reads and transaction memoization and the default
    /// facilitator's aggregated-answer parse run under the door's budget, not
    /// an unbounded default (bsv-rs#1390). `BeefParseBudget::unbounded()`
    /// keeps the read exactly as before.
    pub(crate) fn for_preset(
        network_preset: NetworkPreset,
        beef_parse_budget: BeefParseBudget,
    ) -> Self {
        Self::holding(
            LookupResolverConfig {
                network_preset,
                beef_parse_budget,
                ..Default::default()
            },
            preset_trackers(network_preset),
            SeededHashMap::default(),
            SeededHashMap::default(),
        )
    }

    /// The configuration held with its hosts as read.
    fn holding(
        config: LookupResolverConfig,
        slap_trackers: Vec<String>,
        host_overrides: SeededHashMap<String, Vec<String>>,
        additional_hosts: SeededHashMap<String, Vec<String>>,
    ) -> Self {
        let facilitator = config.facilitator.unwrap_or_else(|| {
            // The default facilitator parses the binary aggregated answer's
            // BEEF under the configured parse budget (bsv-rs#1244); a
            // caller-injected facilitator parses under its own.
            Arc::new(
                HttpsOverlayLookupFacilitator::new(config.network_preset.allow_http())
                    .with_beef_parse_budget(config.beef_parse_budget.clone()),
            )
        });
        Self {
            facilitator,
            slap_trackers,
            host_overrides,
            additional_hosts,
            reputation_tracker: get_overlay_host_reputation_tracker(),
            network_preset: config.network_preset,
            hosts_cache: RwLock::new(SeededHashMap::default()),
            hosts_cache_ttl_ms: config.hosts_cache_ttl_ms,
            hosts_cache_max_entries: config.hosts_cache_max_entries,
            tx_memo: RwLock::new(SeededHashMap::default()),
            tx_memo_ttl_ms: config.tx_memo_ttl_ms,
            tx_memo_max_entries: config.tx_memo_max_entries,
            limits: config.limits,
            hosts_in_flight: Mutex::new(SeededHashMap::default()),
            hint_contradictions: std::sync::atomic::AtomicU64::new(0),
            beef_parse_budget: config.beef_parse_budget,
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
    /// The in-flight map, locked. The lock is never held across an await, so a
    /// poisoned lock is recovered into rather than propagated; this is the one
    /// place that policy lives, and the one lock door the map has.
    fn in_flight_map(
        &self,
    ) -> std::sync::MutexGuard<'_, SeededHashMap<String, watch::Sender<InFlightResult>>> {
        self.hosts_in_flight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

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
            let in_flight = self.in_flight_map();
            in_flight
                .get(service)
                .map(tokio::sync::watch::Sender::subscribe)
        };

        if let Some(mut receiver) = maybe_receiver {
            // Wait for the in-flight request to complete; a sender dropped
            // without a result falls through to make our own request.
            if let Some(answer) = self.await_in_flight(service, &mut receiver).await {
                return answer;
            }
        }

        self.lead_discovery(service, now).await
    }

    /// Waits on another caller's discovery of `service`: its hosts with this
    /// resolver's additional hosts, or its error; `None` when its sender
    /// dropped without a result.
    async fn await_in_flight(
        &self,
        service: &str,
        receiver: &mut watch::Receiver<InFlightResult>,
    ) -> Option<Result<Vec<String>>> {
        loop {
            let result = receiver.borrow_and_update().clone();
            if let Some(res) = result {
                return Some(match res {
                    Ok(hosts) => Ok(self.add_additional_hosts(service, hosts)),
                    Err(e) => Err(e),
                });
            }
            // Wait for next update
            if receiver.changed().await.is_err() {
                return None;
            }
        }
    }

    /// The discovery a caller leads when no cached list and no request in
    /// flight answers it: registered as in flight (or, when another request
    /// started meanwhile, that request's result awaited), then discovered.
    async fn lead_discovery(&self, service: &str, now: u64) -> Result<Vec<String>> {
        // No cache, no in-flight request - start a new one with coalescing
        let (tx, _rx) = watch::channel(None);

        // Under the map lock (never held across an await, so a plain `Mutex`):
        // double-check another request didn't start while we were waiting -
        // subscribe to it if so, else register as the leader and hold the guard
        // that frees the registration on the leader's drop.
        let (maybe_wait, lead) = {
            let mut in_flight = self.in_flight_map();
            if let Some(existing_tx) = in_flight.get(service) {
                (Some(existing_tx.subscribe()), None)
            } else {
                in_flight.insert(service.to_string(), tx.clone());
                (
                    None,
                    Some(InFlightLead::holding(
                        &self.hosts_in_flight,
                        service,
                        tx.clone(),
                    )),
                )
            }
        };

        if let Some(mut receiver) = maybe_wait {
            // Wait for the existing request
            if let Some(answer) = self.await_in_flight(service, &mut receiver).await {
                return answer;
            }
            // The leader ended without a result (its future was dropped): lead
            // afresh, unregistered as before.
            return self.discover_and_cache(service, now, tx, None).await;
        }

        self.discover_and_cache(service, now, tx, lead).await
    }

    /// The leader's discovery: its result handed to every waiter, the hosts
    /// cached on success and answered with the additional hosts.
    async fn discover_and_cache(
        &self,
        service: &str,
        now: u64,
        tx: watch::Sender<InFlightResult>,
        lead: Option<InFlightLead<'_>>,
    ) -> Result<Vec<String>> {
        // Discover hosts via SLAP, the additional hosts admitted beside a
        // refusal. A cancel during this await drops `lead`, whose `Drop` frees
        // the registration and closes the channel, so a waiter re-leads instead
        // of waiting on a result that never arrives (bsv-rs#1669).
        let result =
            self.beside_additional_hosts(service, self.find_competent_hosts(service).await);

        // Remove the registration (same-channel checked, a successor untouched),
        // then broadcast the result itself, so a waiter's error is the leader's
        // (#769). The leader's own `tx` is still alive here, so a waiter reads
        // the value before the channel closes.
        drop(lead);
        drop(tx.send(Some(result.clone())));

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

    /// Parse a SLAP token and read its advertised host as a canonical origin.
    fn parse_slap_token(&self, output: &OutputListItem, expected_service: &str) -> Result<String> {
        // The subject alone (its txid and the output read below): a SLAP
        // advertisement's ancestry is not used, so link nothing and do not meet
        // the #749 re-materialization bound on an untrusted answer's ancestry.
        let tx =
            Transaction::from_beef_subject_with_budget(&output.beef, None, &self.beef_parse_budget)
                .map_err(Error::decline_or(|e| {
                    Error::OverlayError(format!("Failed to parse BEEF: {e}"))
                }))?;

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

        // The advertised domain is the outward-request base, so reduce it to a
        // canonical origin as the SHIP discovery and the configured hosts do (#786).
        ship_origin(&token.domain, self.network_preset.allow_http())
    }

    /// Generate a cache key from BEEF bytes.
    ///
    /// Uses a fast, deterministic approach by joining byte values with commas.
    /// This matches the TypeScript SDK's memoization strategy.
    fn beef_key(beef: &[u8]) -> String {
        beef.iter()
            .map(std::string::ToString::to_string)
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
        let tx = Error::read_or_skip(Transaction::from_beef_subject_with_budget(
            beef,
            None,
            &self.beef_parse_budget,
        ))?;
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

    /// The parse budget the resolver's own reads and its default
    /// facilitator run under (bsv-rs#1390), for the in-crate holders that
    /// build a resolver for themselves to observe that their configuration's
    /// budget reached it.
    #[cfg(test)]
    pub(crate) fn beef_parse_budget(&self) -> &BeefParseBudget {
        &self.beef_parse_budget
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
        Self::for_preset(NetworkPreset::Mainnet, BeefParseBudget::unbounded())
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
    fn for_preset_keeps_its_preset() {
        // The internal resolvers of the identity, registry, kvstore, storage
        // and topic doors: a local preset's resolver allows its `http:`
        // trackers at the query only while it keeps that preset.
        for preset in [
            NetworkPreset::Mainnet,
            NetworkPreset::Testnet,
            NetworkPreset::Local,
        ] {
            assert_eq!(
                LookupResolver::for_preset(preset, BeefParseBudget::unbounded()).network_preset,
                preset
            );
        }
    }

    /// `for_preset` carries the owning door's configured parse budget into the
    /// resolver, so its subject reads, transaction memoization and default
    /// facilitator run under the door's budget, not an unbounded default
    /// (bsv-rs#1390). `BeefParseBudget` has no `PartialEq`, so the two are
    /// compared by their `Debug`. RED if `for_preset` drops its argument and
    /// builds the resolver with `Default::default()` (both would read
    /// unbounded).
    #[test]
    fn for_preset_carries_the_configured_parse_budget_1390() {
        let low = BeefParseBudget::per_parse_bytes(Some(4 * 1024));
        let under_low = LookupResolver::for_preset(NetworkPreset::Mainnet, low);
        let under_unbounded =
            LookupResolver::for_preset(NetworkPreset::Mainnet, BeefParseBudget::unbounded());
        assert_ne!(
            format!("{:?}", under_low.beef_parse_budget),
            format!("{:?}", under_unbounded.beef_parse_budget),
            "the configured budget reaches the resolver's own reads"
        );
    }

    #[test]
    fn test_resolver_creation() {
        let resolver = LookupResolver::default();
        assert_ne!(resolver.slap_trackers, <[String; 0]>::default());
    }

    #[test]
    fn test_resolver_with_custom_trackers() {
        let config = LookupResolverConfig {
            slap_trackers: Some(vec!["https://custom.tracker".to_string()]),
            ..Default::default()
        };
        let resolver = LookupResolver::new(config).expect("a resolver");
        assert_eq!(resolver.slap_trackers, vec!["https://custom.tracker"]);
    }

    #[test]
    fn test_resolver_with_host_overrides() {
        let mut overrides = crate::primitives::SeededHashMap::<String, Vec<String>>::default();
        overrides.insert(
            "ls_test".to_string(),
            vec!["https://override.host".to_string()],
        );

        let config = LookupResolverConfig {
            host_overrides: Some(overrides),
            ..Default::default()
        };
        let resolver = LookupResolver::new(config).expect("a resolver");
        assert!(resolver.host_overrides.contains_key("ls_test"));
    }

    #[test]
    fn test_resolver_rejects_invalid_override_service() {
        let mut overrides = crate::primitives::SeededHashMap::<String, Vec<String>>::default();
        overrides.insert(
            "invalid_service".to_string(),
            vec!["https://host".to_string()],
        );

        let config = LookupResolverConfig {
            host_overrides: Some(overrides),
            ..Default::default()
        };
        assert_eq!(
            LookupResolver::new(config).err(),
            Some(Error::OverlayError(
                "Host overrides service names must be bounded ls_ identifiers: invalid_service"
                    .into()
            ))
        );
    }

    #[test]
    fn test_resolver_local_preset() {
        let config = LookupResolverConfig {
            network_preset: NetworkPreset::Local,
            ..Default::default()
        };
        let resolver = LookupResolver::new(config).expect("a resolver");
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
        let resolver = LookupResolver::new(config).expect("a resolver");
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
        let mut additional = crate::primitives::SeededHashMap::<String, Vec<String>>::default();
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
        let resolver = LookupResolver::new(config).expect("a resolver");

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

    #[test]
    fn test_hosts_in_flight_initially_empty() {
        let resolver = LookupResolver::default();
        let in_flight = resolver.in_flight_map();
        assert!(in_flight.is_empty());
    }
}
