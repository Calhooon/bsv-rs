//! Host reputation tracking for overlay services.
//!
//! Tracks success/failure rates and latency for overlay hosts,
//! enabling intelligent host selection and automatic backoff.
//!
//! ## Persistence
//!
//! The tracker supports optional persistence via the `ReputationStorage` trait.
//! This allows reputation data to survive application restarts.
//!
//! ```rust,ignore
//! use bsv_rs::overlay::host_reputation_tracker::{HostReputationTracker, ReputationStorage};
//!
//! // Custom storage implementation
//! struct MyStorage { /* ... */ }
//!
//! impl ReputationStorage for MyStorage {
//!     fn get(&self, key: &str) -> Option<String> { /* ... */ }
//!     fn set(&self, key: &str, value: &str) { /* ... */ }
//! }
//!
//! let storage = Box::new(MyStorage { /* ... */ });
//! let tracker = HostReputationTracker::with_storage(storage);
//! ```

// a lock poisoned by a panic elsewhere still holds whole entries (#134): read on, never panic again
use super::rank_change_receiver::RankChangeReceiver;
pub use super::reputation_config::ReputationConfig;
use crate::primitives::SeededHashMap;
use crate::util::json;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::sync::{PoisonError, RwLock};
use tokio::sync::broadcast;

pub use super::rank_change_receiver::RankChangeEvent;

/// Default capacity for the rank change broadcast channel.
const DEFAULT_BROADCAST_CHANNEL_CAPACITY: usize = 64;

/// Storage trait for persisting reputation data.
///
/// Implement this trait to provide custom storage backends for reputation data.
/// The default implementation uses in-memory storage only.
pub trait ReputationStorage: Send + Sync {
    /// Get a value by key.
    fn get(&self, key: &str) -> Option<String>;

    /// Set a value by key.
    fn set(&self, key: &str, value: &str);

    /// Remove a value by key.
    fn remove(&self, key: &str);
}

/// Storage key for reputation data.
const REPUTATION_STORAGE_KEY: &str = "bsv_overlay_host_reputation";

/// Reputation entry for a single host.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostReputationEntry {
    /// Host URL.
    pub host: String,
    /// Total successful requests.
    pub total_successes: u64,
    /// Total failed requests.
    pub total_failures: u64,
    /// Consecutive failures (resets on success).
    pub consecutive_failures: u32,
    /// Exponential moving average latency (ms).
    pub avg_latency_ms: Option<f64>,
    /// Most recent latency (ms).
    pub last_latency_ms: Option<u64>,
    /// Don't use this host until this timestamp (ms since epoch).
    pub backoff_until: u64,
    /// Last update timestamp (ms since epoch).
    pub last_updated_at: u64,
    /// Last error message.
    pub last_error: Option<String>,
}

// Hand-written so the host URL prints with its user info, query and fragment
// redacted.
impl std::fmt::Debug for HostReputationEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostReputationEntry")
            .field("host", &crate::util::debug_redact::Url(&self.host))
            .field("total_successes", &self.total_successes)
            .field("total_failures", &self.total_failures)
            .field("consecutive_failures", &self.consecutive_failures)
            .field("avg_latency_ms", &self.avg_latency_ms)
            .field("last_latency_ms", &self.last_latency_ms)
            .field("backoff_until", &self.backoff_until)
            .field("last_updated_at", &self.last_updated_at)
            .field("last_error", &self.last_error)
            .finish()
    }
}

impl HostReputationEntry {
    fn new(host: String) -> Self {
        Self {
            host,
            total_successes: 0,
            total_failures: 0,
            consecutive_failures: 0,
            avg_latency_ms: None,
            last_latency_ms: None,
            backoff_until: 0,
            last_updated_at: now_ms(),
            last_error: None,
        }
    }
}

/// The host's entry, made fresh when the map has none.
fn entry_of<'a>(
    entries: &'a mut SeededHashMap<String, HostReputationEntry>,
    host: &str,
) -> &'a mut HostReputationEntry {
    entries
        .entry(host.to_string())
        .or_insert_with(|| HostReputationEntry::new(host.to_string()))
}

/// Ranked host with computed score.
#[derive(Debug, Clone)]
pub struct RankedHost {
    /// The underlying reputation entry.
    pub entry: HostReputationEntry,
    /// Lower score = better host.
    pub score: f64,
}

/// Tracks reputation of overlay hosts.
///
/// Thread-safe implementation that records success/failure metrics
/// and provides host ranking for optimal selection.
///
/// Supports optional persistence via the `ReputationStorage` trait.
pub struct HostReputationTracker {
    entries: RwLock<SeededHashMap<String, HostReputationEntry>>,
    config: ReputationConfig,
    storage: Option<Box<dyn ReputationStorage>>,
    rank_change_tx: broadcast::Sender<RankChangeEvent>,
}

// The configuration; the entries (behind a lock) and the storage are not printed.
impl fmt::Debug for HostReputationTracker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostReputationTracker")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl Default for HostReputationTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl HostReputationTracker {
    /// Create a new tracker with default config and no persistence.
    #[must_use]
    pub fn new() -> Self {
        let (rank_change_tx, _) = broadcast::channel(DEFAULT_BROADCAST_CHANNEL_CAPACITY);
        Self {
            entries: RwLock::new(SeededHashMap::default()),
            config: ReputationConfig::default(),
            storage: None,
            rank_change_tx,
        }
    }

    /// Create with custom config and no persistence.
    #[must_use]
    pub fn with_config(config: ReputationConfig) -> Self {
        let (rank_change_tx, _) = broadcast::channel(DEFAULT_BROADCAST_CHANNEL_CAPACITY);
        Self {
            entries: RwLock::new(SeededHashMap::default()),
            config,
            storage: None,
            rank_change_tx,
        }
    }

    /// Create with storage backend for persistence.
    ///
    /// On creation, loads existing reputation data from storage if available.
    #[must_use]
    pub fn with_storage(storage: Box<dyn ReputationStorage>) -> Self {
        Self::with_config_and_storage(ReputationConfig::default(), storage)
    }

    /// Create with custom config and storage backend.
    ///
    /// On creation, loads existing reputation data from storage if available.
    #[must_use]
    pub fn with_config_and_storage(
        config: ReputationConfig,
        storage: Box<dyn ReputationStorage>,
    ) -> Self {
        let entries = Self::load_from_storage(&*storage);
        let (rank_change_tx, _) = broadcast::channel(DEFAULT_BROADCAST_CHANNEL_CAPACITY);
        Self {
            entries: RwLock::new(entries),
            config,
            storage: Some(storage),
            rank_change_tx,
        }
    }

    /// Load entries from storage.
    fn load_from_storage(
        storage: &dyn ReputationStorage,
    ) -> SeededHashMap<String, HostReputationEntry> {
        storage
            .get(REPUTATION_STORAGE_KEY)
            .and_then(|json| json::from_str(&json).ok())
            .unwrap_or_default()
    }

    /// Save entries to storage (if storage is configured).
    fn save_to_storage(&self) {
        if let Some(ref storage) = self.storage {
            let entries = self.entries.read().unwrap_or_else(PoisonError::into_inner);
            if let Ok(json) = serde_json::to_string(&*entries) {
                storage.set(REPUTATION_STORAGE_KEY, &json);
            }
        }
    }

    /// Record a successful request.
    ///
    /// Updates the latency average, resets failure counters, and
    /// clears any backoff status. Emits a `RankChangeEvent` if the
    /// host's computed reputation score changes.
    #[allow(
        clippy::cast_precision_loss,
        reason = "a latency in milliseconds, exact below 2^53 and rounded past it as the reference's JavaScript number is"
    )]
    pub fn record_success(&self, host: &str, latency_ms: u64) {
        let now = now_ms();
        let mut entries = self.entries.write().unwrap_or_else(PoisonError::into_inner);
        let entry = entry_of(&mut entries, host);

        // Compute old score before mutation
        let old_rank = self.compute_score(entry, now);

        let safe_latency = if latency_ms > 0 {
            latency_ms as f64
        } else {
            self.config.default_latency_ms
        };

        entry.total_successes += 1;
        entry.consecutive_failures = 0;
        entry.backoff_until = 0;
        entry.last_latency_ms = Some(latency_ms);
        entry.last_updated_at = now;
        entry.last_error = None;

        // Update EMA
        entry.avg_latency_ms = Some(match entry.avg_latency_ms {
            Some(avg) => {
                avg * (1.0 - self.config.latency_smoothing)
                    + safe_latency * self.config.latency_smoothing
            }
            None => safe_latency,
        });

        // Compute new score after mutation
        let new_rank = self.compute_score(entry, now);
        let host_name = host.to_string();

        drop(entries);
        self.save_to_storage();

        self.emit_rank_change(
            host_name,
            old_rank,
            new_rank,
            format_args!("success (latency: {latency_ms}ms)"),
        );
    }

    /// Record a failed request: counts it and backs the host off past the
    /// grace failures, emitting a `RankChangeEvent` on a score change. On the host and the
    /// SLAP tracker paths (#762) the resolver records one for an error or an answer neither an
    /// output list nor freeform; any output list is a success, a freeform answer nothing
    /// (`ts-stack@edf6e03` `LookupResolver.ts:2395-2405`, `ts-sdk@9e3ede6` `:518-528`; #760).
    pub fn record_failure(&self, host: &str, reason: Option<&str>) {
        let now = now_ms();
        let mut entries = self.entries.write().unwrap_or_else(PoisonError::into_inner);
        let entry = entry_of(&mut entries, host);

        // Compute old score before mutation
        let old_rank = self.compute_score(entry, now);

        entry.total_failures += 1;
        entry.consecutive_failures += 1;
        entry.last_updated_at = now;
        entry.last_error = reason.map(String::from);

        // Check for immediate backoff on certain errors (DNS failures, etc.)
        let immediate_backoff = reason.is_some_and(|r| {
            r.contains("ERR_NAME_NOT_RESOLVED")
                || r.contains("ENOTFOUND")
                || r.contains("getaddrinfo")
                || r.contains("Failed to fetch")
        });

        if immediate_backoff && entry.consecutive_failures < self.config.grace_failures + 1 {
            entry.consecutive_failures = self.config.grace_failures + 1;
        }

        // Apply backoff if past grace period
        let penalty_level = entry
            .consecutive_failures
            .saturating_sub(self.config.grace_failures);

        if penalty_level > 0 {
            let backoff_time = std::cmp::min(
                self.config.backoff_base_ms * (1 << (penalty_level - 1).min(10)),
                self.config.backoff_max_ms,
            );
            entry.backoff_until = now + backoff_time;
        } else {
            entry.backoff_until = 0;
        }

        // Compute new score after mutation
        let new_rank = self.compute_score(entry, now);
        let host_name = host.to_string();
        let reason_str = reason.unwrap_or("unknown").to_string();

        drop(entries);
        self.save_to_storage();

        self.emit_rank_change(
            host_name,
            old_rank,
            new_rank,
            format_args!("failure ({reason_str})"),
        );
    }

    /// Emits a [`RankChangeEvent`] when the score moved, its reason written
    /// only then; a send with no receiver is no fault.
    fn emit_rank_change(
        &self,
        host: String,
        old_rank: f64,
        new_rank: f64,
        reason: fmt::Arguments<'_>,
    ) {
        if (old_rank - new_rank).abs() > f64::EPSILON {
            let _ = self.rank_change_tx.send(RankChangeEvent {
                host,
                old_rank,
                new_rank,
                reason: reason.to_string(),
            });
        }
    }

    /// Rank hosts by reputation.
    ///
    /// Returns hosts sorted by score (lower = better).
    /// Hosts currently in backoff are deprioritized but still included.
    pub fn rank_hosts(&self, hosts: &[String]) -> Vec<RankedHost> {
        self.rank_hosts_at(hosts, now_ms())
    }

    /// Rank hosts by reputation at a specific time.
    ///
    /// Useful for testing or when you need to evaluate at a specific timestamp.
    #[allow(
        clippy::cast_precision_loss,
        reason = "a position in the host list, below 2^53 and so exact"
    )]
    pub fn rank_hosts_at(&self, hosts: &[String], now: u64) -> Vec<RankedHost> {
        let entries = self.entries.read().unwrap_or_else(PoisonError::into_inner);

        // Deduplicate hosts while preserving order
        let mut seen = SeededHashSet::default();
        let unique_hosts: Vec<_> = hosts
            .iter()
            .filter(|h| !h.is_empty() && seen.insert(h.as_str()))
            .cloned()
            .collect();

        let mut ranked: Vec<RankedHost> = unique_hosts
            .into_iter()
            .enumerate()
            .map(|(original_order, host)| {
                let entry = entries
                    .get(&host)
                    .cloned()
                    .unwrap_or_else(|| HostReputationEntry::new(host));

                let score = self.compute_score(&entry, now);
                RankedHost {
                    entry,
                    score: score + (original_order as f64 * 0.001), // Tie-break by original order
                }
            })
            .collect();

        // Sort by: not in backoff, then by score, then by successes
        ranked.sort_by(|a, b| {
            let a_backoff = a.entry.backoff_until > now;
            let b_backoff = b.entry.backoff_until > now;

            if a_backoff != b_backoff {
                return a_backoff.cmp(&b_backoff);
            }

            match a.score.partial_cmp(&b.score) {
                Some(std::cmp::Ordering::Equal) | None => {
                    b.entry.total_successes.cmp(&a.entry.total_successes)
                }
                Some(ord) => ord,
            }
        });

        ranked
    }

    /// Get snapshot of a single host's reputation.
    pub fn snapshot(&self, host: &str) -> Option<HostReputationEntry> {
        self.entries
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(host)
            .cloned()
    }

    /// Reset all tracking data.
    ///
    /// If storage is configured, clears stored data as well.
    pub fn reset(&self) {
        self.entries
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        if let Some(ref storage) = self.storage {
            storage.remove(REPUTATION_STORAGE_KEY);
        }
    }

    /// Check if storage is configured.
    pub fn has_storage(&self) -> bool {
        self.storage.is_some()
    }

    /// Force save to storage.
    ///
    /// Normally, the tracker auto-saves after each update. Use this method
    /// if you need to ensure data is persisted immediately.
    pub fn flush(&self) {
        self.save_to_storage();
    }

    /// Subscribe to rank change events.
    ///
    /// Returns this crate's [`RankChangeReceiver`] (#843dforeign; a `tokio`
    /// receiver until then), which reads every `RankChangeEvent` a
    /// `record_success()` or `record_failure()` sends after this call, in
    /// order. Dropping it unsubscribes. A receiver more than 64 events behind
    /// reads on from the oldest event kept and counts what it passed over
    /// (`missed()`).
    ///
    /// ```rust
    /// use bsv_rs::overlay::host_reputation_tracker::HostReputationTracker;
    ///
    /// let tracker = HostReputationTracker::new();
    /// let mut rx = tracker.subscribe();
    /// tracker.record_success("https://host.example", 100);
    /// // In an async context: `while let Some(event) = rx.recv().await { .. }`
    /// let event = rx.try_recv().expect("one rank change");
    /// assert_eq!(event.host, "https://host.example");
    /// ```
    ///
    /// The callback form `on_rank_change`, which spawned a task on the
    /// caller's tokio runtime and returned its `JoinHandle`, left with
    /// #843dforeign: read the receiver on the caller's own executor.
    ///
    /// ```compile_fail,E0599
    /// let tracker = bsv_rs::overlay::HostReputationTracker::new();
    /// let _ = tracker.on_rank_change(|_event| {});
    /// ```
    pub fn subscribe(&self) -> RankChangeReceiver {
        RankChangeReceiver::new(self.rank_change_tx.subscribe())
    }

    /// Export all entries as JSON.
    ///
    /// Useful for debugging or manual persistence.
    pub fn to_json(&self) -> String {
        let entries = self.entries.read().unwrap_or_else(PoisonError::into_inner);
        serde_json::to_string(&*entries).unwrap_or_else(|_| "{}".to_string())
    }

    /// Import entries from JSON.
    ///
    /// Replaces all existing entries with the imported data.
    pub fn from_json(&self, json: &str) -> bool {
        if let Ok(entries) = json::from_str::<SeededHashMap<String, HostReputationEntry>>(json) {
            let mut current = self.entries.write().unwrap_or_else(PoisonError::into_inner);
            *current = entries;
            drop(current);
            self.save_to_storage();
            true
        } else {
            false
        }
    }

    /// Compute reputation score for a host.
    ///
    /// Lower score = better reputation.
    #[allow(
        clippy::cast_precision_loss,
        reason = "a backoff span in milliseconds and a success count, exact below 2^53 and rounded past it as the reference's JavaScript number is"
    )]
    fn compute_score(&self, entry: &HostReputationEntry, now: u64) -> f64 {
        let latency = entry
            .avg_latency_ms
            .unwrap_or(self.config.default_latency_ms);

        let failure_penalty =
            f64::from(entry.consecutive_failures) * self.config.failure_penalty_ms;

        let backoff_penalty = if entry.backoff_until > now {
            ((entry.backoff_until - now) as f64) / 100.0
        } else {
            0.0
        };

        let success_bonus =
            (entry.total_successes as f64 * self.config.success_bonus_ms).min(latency / 2.0);

        latency + failure_penalty + backoff_penalty - success_bonus
    }
}

/// Get current time in milliseconds since epoch.
fn now_ms() -> u64 {
    crate::util::time::current_time_ms()
}

// Global singleton
use crate::primitives::SeededHashSet;
use std::sync::OnceLock;
static GLOBAL_TRACKER: OnceLock<HostReputationTracker> = OnceLock::new();

/// Get the global host reputation tracker.
///
/// This is a singleton instance shared across the entire application.
pub fn get_overlay_host_reputation_tracker() -> &'static HostReputationTracker {
    GLOBAL_TRACKER.get_or_init(HostReputationTracker::new)
}

#[cfg(test)]
#[path = "host_reputation_tracker_tests.rs"]
mod unit_tests;
