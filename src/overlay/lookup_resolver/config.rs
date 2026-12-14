//! `LookupResolverConfig`, the lookup resolver's configuration record (#1187).

use crate::overlay::{
    facilitators::OverlayLookupFacilitator,
    lookup_limits::LookupLimits,
    types::{
        NetworkPreset, DEFAULT_HOSTS_CACHE_MAX_ENTRIES, DEFAULT_HOSTS_CACHE_TTL_MS,
        DEFAULT_TX_MEMO_MAX_ENTRIES, DEFAULT_TX_MEMO_TTL_MS,
    },
};
use crate::primitives::SeededHashMap;
use crate::transaction::BeefParseBudget;
use std::fmt;
use std::sync::Arc;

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
    pub host_overrides: Option<SeededHashMap<String, Vec<String>>>,
    /// Additional hosts to query per service.
    pub additional_hosts: Option<SeededHashMap<String, Vec<String>>>,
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
    /// The in-memory parse budget applied when a lookup output's BEEF is
    /// read (bsv-rs#1244): [`BeefParseBudget::unbounded`] by default, so a
    /// read is unchanged unless a caller sets a budget.
    pub beef_parse_budget: BeefParseBudget,
}

crate::util::non_exhaustive::assert_no_drop!(
    LookupResolverConfig,
    bsv_rs::overlay::LookupResolverConfig
);

// The settings; the hosts (a URL can carry a credential) and the facilitator are not printed.
impl fmt::Debug for LookupResolverConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LookupResolverConfig")
            .field("network_preset", &self.network_preset)
            .field("hosts_cache_ttl_ms", &self.hosts_cache_ttl_ms)
            .field("hosts_cache_max_entries", &self.hosts_cache_max_entries)
            .field("tx_memo_ttl_ms", &self.tx_memo_ttl_ms)
            .field("tx_memo_max_entries", &self.tx_memo_max_entries)
            .field("limits", &self.limits)
            .field("beef_parse_budget", &self.beef_parse_budget)
            .finish_non_exhaustive()
    }
}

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
            beef_parse_budget: BeefParseBudget::unbounded(),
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
    #[allow(clippy::disallowed_types, reason = "a door taking its caller's map")]
    pub fn with_host_overrides(
        mut self,
        value: Option<std::collections::HashMap<String, Vec<String>>>,
    ) -> Self {
        self.host_overrides = value.map(|m| m.into_iter().collect());
        self
    }

    /// Sets the additional hosts to query per service.
    #[must_use]
    #[allow(clippy::disallowed_types, reason = "a door taking its caller's map")]
    pub fn with_additional_hosts(
        mut self,
        value: Option<std::collections::HashMap<String, Vec<String>>>,
    ) -> Self {
        self.additional_hosts = value.map(|m| m.into_iter().collect());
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

    /// Sets the in-memory parse budget for a lookup output's BEEF.
    #[must_use]
    pub fn with_beef_parse_budget(mut self, value: BeefParseBudget) -> Self {
        self.beef_parse_budget = value;
        self
    }
}
