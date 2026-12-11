//! Live Policy Fee Model
//!
//! This module provides the [`LivePolicy`] fee model that fetches the current
//! fee rate from a policy endpoint in ARC's schema (`GET /v1/policy`, its
//! `miningFee`), such as ARCade's (`arcade@1dbd889`
//! `services/api_server/routes.go:296-297`).
//!
//! The endpoint is the caller's: [`LivePolicy::with_url`] or
//! [`LivePolicy::with_config`]. The reference reads ARC's GorillaPool policy
//! and takes no URL (`ts-stack@edf6e03` `LivePolicy.ts:10`); ARC is deprecated
//! and nowhere a default here (bsv-rs#350, the owner's word of 2026-10-27), so
//! [`LivePolicy::new`] and [`DEFAULT_POLICY_URL`] are deprecated, and the
//! `Default`s, which cannot carry `#[deprecated]`, take no URL:
//! [`LivePolicy::refresh`] refuses until one is given.
//!
//! The fee rate is cached to avoid excessive API calls, with a configurable TTL.
//!
//! # Example
//!
//! ```rust,ignore
//! use bsv_rs::transaction::{LivePolicy, FeeModel, Transaction};
//!
//! #[tokio::main]
//! async fn main() {
//!     // The policy endpoint is the caller's (ARCade serves ARC's schema)
//!     let fee_model = LivePolicy::with_url("https://arcade.example.com/v1/policy")?;
//!
//!     // Refresh the cached fee rate (fetches from API)
//!     fee_model.refresh().await?;
//!
//!     // Compute fee using the live rate
//!     let tx = Transaction::new();
//!     let fee = fee_model.compute_fee(&tx)?;
//! }
//! ```
//!
//! # Reference
//!
//! - `ts-stack@edf6e03` `packages/sdk/src/transaction/fee-models/LivePolicy.ts`

use std::sync::RwLock;
use std::time::{Duration, Instant};

#[cfg(feature = "http")]
use crate::transaction::broadcasters::transport_fault as fault;
use crate::transaction::endpoint_text::is_http_url;
use crate::transaction::fee_model::FeeModel;
use crate::transaction::fee_models::SatoshisPerKilobyte;
use crate::transaction::transaction::Transaction;
use crate::Result;

/// ARC's GorillaPool policy endpoint, the reference's (`LivePolicy.ts:10`).
/// No default of this crate's since 0.9.0: [`LivePolicy::new`] alone reads it.
#[deprecated(
    since = "0.9.0",
    note = "ARC is deprecated; ARCade is the standard (the owner's word of 2026-10-27): pass the policy URL to LivePolicy::with_url"
)]
pub const DEFAULT_POLICY_URL: &str = "https://arc.gorillapool.io/v1/policy";

/// The refusal of a `refresh` with no policy URL.
#[cfg_attr(not(feature = "http"), allow(dead_code))]
const NO_POLICY_URL: &str =
    "No policy URL: build the LivePolicy with with_url (ARC is deprecated and no default, bsv-rs#350)";

/// The refusal of [`LivePolicy::with_url`] and [`LivePolicy::with_config`]
/// for a policy URL that is not an absolute `http:` or `https:` URL with a
/// host, the reference constructor's words (`ts-stack@57c5f13`
/// `LivePolicy.ts:56-57`, `isHttpUrl` at `:159-166`; #1066).
const NOT_AN_HTTP_URL: &str = "policyUrl must be an http(s) URL";

/// Default cache TTL (5 minutes).
pub const DEFAULT_CACHE_TTL_SECS: u64 = 300;

/// Default fallback fee rate (100 sat/KB) if API is unavailable.
pub const DEFAULT_FALLBACK_RATE: u64 = 100;

/// Live policy fee model configuration.
///
/// `#[non_exhaustive]` (#843d8c): no struct expression builds one outside the
/// crate, a functional update that names no field included:
///
/// ```compile_fail,E0639
/// fn rebuilt(value: bsv_rs::transaction::LivePolicyConfig) -> bsv_rs::transaction::LivePolicyConfig {
///     bsv_rs::transaction::LivePolicyConfig { ..value }
/// }
/// ```
///
/// ```
/// fn kept(value: bsv_rs::transaction::LivePolicyConfig) -> bsv_rs::transaction::LivePolicyConfig {
///     value
/// }
/// ```
// Debug redacts the key (credential_debug.rs)
#[derive(Clone)]
#[non_exhaustive]
pub struct LivePolicyConfig {
    /// URL of the policy endpoint (ARC's schema); empty in the `Default`,
    /// which `refresh` refuses
    pub policy_url: String,
    /// API key for authentication (optional)
    pub api_key: Option<String>,
    /// Cache time-to-live
    pub cache_ttl: Duration,
    /// Fallback fee rate (sat/KB) if API is unavailable
    pub fallback_rate: u64,
    /// Request timeout in milliseconds
    pub timeout_ms: u64,
}

crate::util::non_exhaustive::assert_no_drop!(
    LivePolicyConfig,
    bsv_rs::transaction::LivePolicyConfig
);

impl Default for LivePolicyConfig {
    fn default() -> Self {
        Self {
            policy_url: String::new(),
            api_key: None,
            cache_ttl: Duration::from_secs(DEFAULT_CACHE_TTL_SECS),
            fallback_rate: DEFAULT_FALLBACK_RATE,
            timeout_ms: 10_000,
        }
    }
}

impl LivePolicyConfig {
    /// Sets `policy_url`.
    #[must_use]
    pub fn with_policy_url(mut self, policy_url: String) -> Self {
        self.policy_url = policy_url;
        self
    }

    /// Sets `api_key`.
    #[must_use]
    pub fn with_api_key(mut self, api_key: Option<String>) -> Self {
        self.api_key = api_key;
        self
    }

    /// Sets `cache_ttl`.
    #[must_use]
    pub fn with_cache_ttl(mut self, cache_ttl: Duration) -> Self {
        self.cache_ttl = cache_ttl;
        self
    }

    /// Sets `fallback_rate`.
    #[must_use]
    pub fn with_fallback_rate(mut self, fallback_rate: u64) -> Self {
        self.fallback_rate = fallback_rate;
        self
    }

    /// Sets `timeout_ms`.
    #[must_use]
    pub fn with_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.timeout_ms = timeout_ms;
        self
    }
}

/// Cached fee rate with timestamp.
struct CachedRate {
    rate: u64,
    fetched_at: Instant,
}

/// Live policy fee model.
///
/// Fetches the current fee rate from a policy endpoint and caches it
/// for a configurable duration. Falls back to a default rate if the API
/// is unavailable.
///
/// # Example
///
/// ```rust,ignore
/// use bsv_rs::transaction::{LivePolicy, FeeModel};
///
/// let fee_model = LivePolicy::with_url("https://arcade.example.com/v1/policy")?;
///
/// // Refresh the cached rate
/// fee_model.refresh().await?;
///
/// // Use the cached rate for fee calculation
/// let fee = fee_model.compute_fee(&tx)?;
/// ```
pub struct LivePolicy {
    config: LivePolicyConfig,
    cached_rate: RwLock<Option<CachedRate>>,
    #[cfg(feature = "http")]
    client: reqwest::Client,
    /// The cap on the configured policy service's response body before it is
    /// buffered (default 8 MiB); changed with [`Self::with_max_response_bytes`].
    #[cfg(feature = "http")]
    max_response_bytes: usize,
}

/// No policy URL: [`LivePolicy::refresh`] refuses until one is configured,
/// and [`FeeModel::compute_fee`] uses the fallback rate. Before 0.9.0 this
/// read ARC's GorillaPool policy (bsv-rs#350).
impl Default for LivePolicy {
    fn default() -> Self {
        Self::holding(LivePolicyConfig::default())
    }
}

impl LivePolicy {
    /// Create a live policy fee model reading ARC's GorillaPool policy
    /// ([`DEFAULT_POLICY_URL`]), the reference's endpoint.
    #[deprecated(
        since = "0.9.0",
        note = "ARC is deprecated; ARCade is the standard (the owner's word of 2026-10-27): use LivePolicy::with_url"
    )]
    #[must_use]
    pub fn new() -> Self {
        #[allow(deprecated)] // the deprecated constructor reads the deprecated URL
        Self::holding(LivePolicyConfig {
            policy_url: DEFAULT_POLICY_URL.to_string(),
            ..Default::default()
        })
    }

    /// Create a live policy fee model with a custom policy URL.
    ///
    /// # Errors
    ///
    /// A text that is not an absolute `http:` or `https:` URL with a host,
    /// the empty text included, is refused as
    /// `Error::FeeModelError("policyUrl must be an http(s) URL")`, as the
    /// reference's constructor refuses it (#1066).
    ///
    /// # Arguments
    ///
    /// * `policy_url` - The URL of the policy endpoint (ARC's schema, as
    ///   ARCade's `/v1/policy` serves it)
    pub fn with_url(policy_url: &str) -> Result<Self> {
        Self::with_config(LivePolicyConfig {
            policy_url: policy_url.to_string(),
            ..Default::default()
        })
    }

    /// Create a live policy fee model with full configuration.
    ///
    /// # Errors
    ///
    /// The configuration's `policy_url` is judged as [`LivePolicy::with_url`]
    /// judges it (#1066).
    pub fn with_config(config: LivePolicyConfig) -> Result<Self> {
        if !is_http_url(&config.policy_url) {
            return Err(crate::Error::FeeModelError(NOT_AN_HTTP_URL.to_string()));
        }
        Ok(Self::holding(config))
    }

    /// The configuration held as given: the `Default` (no URL, which
    /// `refresh` refuses) and the deprecated `new` (its constant URL).
    fn holding(config: LivePolicyConfig) -> Self {
        Self {
            config,
            cached_rate: RwLock::new(None),
            #[cfg(feature = "http")]
            client: crate::outward_client::outward_client(),
            #[cfg(feature = "http")]
            max_response_bytes:
                crate::transaction::broadcasters::http_response::DEFAULT_MAX_RESPONSE_BYTES,
        }
    }

    /// Set the cap on the configured policy service's response body before it
    /// is buffered (default 8 MiB, the reference's `maxResponseBytes`).
    ///
    /// The body is read with a `Content-Length` pre-check then chunk by chunk,
    /// and a response past the bound is refused before it is buffered.
    /// Zero, and a value above JavaScript's maximum safe integer (2^53 - 1), are
    /// refused as [`crate::Error::FeeModelError`], as the reference's http
    /// client throws `RangeError`.
    ///
    /// # Errors
    ///
    /// `Error::FeeModelError` for zero or a value above 2^53 - 1.
    #[cfg(feature = "http")]
    pub fn with_max_response_bytes(mut self, max_response_bytes: usize) -> Result<Self> {
        self.max_response_bytes =
            crate::transaction::broadcasters::http_response::validate_max(max_response_bytes)
                .map_err(|m| crate::Error::FeeModelError(m.to_string()))?;
        Ok(self)
    }

    /// Get the configured policy URL.
    pub fn policy_url(&self) -> &str {
        &self.config.policy_url
    }

    /// Get the configured cache TTL.
    pub fn cache_ttl(&self) -> Duration {
        self.config.cache_ttl
    }

    /// Get the current cached rate, if any and not expired.
    pub fn cached_rate(&self) -> Option<u64> {
        let cache = self.cached_rate.read().ok()?;
        let cached = cache.as_ref()?;
        if cached.fetched_at.elapsed() < self.config.cache_ttl {
            Some(cached.rate)
        } else {
            None
        }
    }

    /// Get the effective fee rate (cached or fallback).
    pub fn effective_rate(&self) -> u64 {
        self.cached_rate().unwrap_or(self.config.fallback_rate)
    }

    /// Manually set the cached rate (useful for testing or offline use).
    pub fn set_rate(&self, rate: u64) {
        if let Ok(mut cache) = self.cached_rate.write() {
            *cache = Some(CachedRate {
                rate,
                fetched_at: Instant::now(),
            });
        }
    }

    /// Refresh the cached fee rate from the policy endpoint.
    ///
    /// This method fetches the current fee rate from the configured policy
    /// endpoint and updates the cache. A `LivePolicy` with no policy URL (the
    /// `Default`) is refused before any request; every other URL a
    /// `LivePolicy` holds was judged at its construction (#1066).
    ///
    /// # Returns
    ///
    /// The fetched fee rate in satoshis per kilobyte, or an error if the
    /// request fails.
    ///
    /// # Errors
    ///
    /// A fault of the way (a refused connection, a timeout, a body cut, an
    /// answer 429, 502, 503 or 504) is [`crate::Error::TransportFault`] (#98);
    /// a status the host states, a body that is not the policy and a policy
    /// refused are [`crate::Error::FeeModelError`].
    #[cfg(feature = "http")]
    pub async fn refresh(&self) -> Result<u64> {
        self.require_policy_url()?;

        let mut request = self.client.get(&self.config.policy_url);

        if let Some(ref api_key) = self.config.api_key {
            request = request.header("Authorization", format!("Bearer {api_key}"));
        }

        // A fault of the way is the one classifier's class (#98), in the
        // words of before; a host's own status, a body that is not the
        // policy, and every refusal below stay `FeeModelError`
        let response = request
            .timeout(Duration::from_millis(self.config.timeout_ms))
            .send()
            .await
            .map_err(|e| {
                fault::fault_or(
                    fault::error_fault(&e),
                    None,
                    format!("Policy fetch failed: {e}"),
                    crate::Error::FeeModelError,
                )
            })?;

        let status = response.status();
        if !status.is_success() {
            return Err(fault::fault_or(
                fault::status_fault(status, response.headers()),
                Some(status),
                format!("Policy endpoint returned HTTP {status}"),
                crate::Error::FeeModelError,
            ));
        }

        // Bound the body before buffering it (the configured-party response
        // reader): an over-bound answer is refused before the allocation; a
        // body cut on the way is read by the one classifier (#98).
        let bytes = crate::transaction::broadcasters::http_response::bounded_body(
            response,
            self.max_response_bytes,
            || {
                crate::Error::FeeModelError(format!(
                    "Policy response exceeds the {}-byte response limit",
                    self.max_response_bytes
                ))
            },
            |e| {
                fault::fault_or(
                    fault::error_fault(&e),
                    None,
                    format!("Failed to parse policy: {e}"),
                    crate::Error::FeeModelError,
                )
            },
        )
        .await?;
        self.policy_rate_of(&bytes)
    }

    /// The refusal of a `LivePolicy` with no policy URL, before any request.
    #[cfg(feature = "http")]
    fn require_policy_url(&self) -> Result<()> {
        if self.config.policy_url.is_empty() {
            return Err(crate::Error::FeeModelError(NO_POLICY_URL.to_string()));
        }
        Ok(())
    }

    /// The fee rate a policy body states, kept in the cache: the body read as
    /// the policy, its mining fee found, its rate judged.
    #[cfg(feature = "http")]
    fn policy_rate_of(&self, bytes: &[u8]) -> Result<u64> {
        use serde::Deserialize;

        #[derive(Deserialize)]
        struct Policy {
            #[serde(rename = "miningFee")]
            mining_fee: Option<MiningFee>,
            policy: Option<InnerPolicy>,
        }

        #[derive(Deserialize)]
        struct InnerPolicy {
            #[serde(rename = "miningFee")]
            mining_fee: Option<MiningFee>,
        }

        #[derive(Deserialize)]
        struct MiningFee {
            satoshis: Option<u64>,
            bytes: Option<u64>,
        }

        let policy: Policy = serde_json::from_slice(bytes)
            .map_err(|e| crate::Error::FeeModelError(format!("Failed to parse policy: {e}")))?;

        // Try to extract the fee rate from various possible locations
        let mining_fee = policy
            .mining_fee
            .or_else(|| policy.policy.and_then(|p| p.mining_fee))
            .ok_or_else(|| {
                crate::Error::FeeModelError("No mining fee found in policy response".to_string())
            })?;

        // Convert satoshis/bytes to satoshis/kilobyte; a policy no service
        // could hold is refused and the cache keeps what it held
        let satoshis = mining_fee.satoshis.unwrap_or(1);
        let bytes = mining_fee.bytes.unwrap_or(1);
        let rate_per_kb = policy_rate(satoshis, bytes)?;

        // Update the cache
        if let Ok(mut cache) = self.cached_rate.write() {
            *cache = Some(CachedRate {
                rate: rate_per_kb,
                fetched_at: Instant::now(),
            });
        }

        Ok(rate_per_kb)
    }

    /// Refresh the cached fee rate (no-op without HTTP feature).
    ///
    /// # Errors
    ///
    /// Always `Error::FeeModelError`: a build without the `http` feature has no
    /// client to ask.
    #[cfg(not(feature = "http"))]
    pub async fn refresh(&self) -> Result<u64> {
        Err(crate::Error::FeeModelError(
            "HTTP feature not enabled. Add 'http' feature to Cargo.toml".to_string(),
        ))
    }
}

/// The largest `satoshis` a policy may name: every satoshi there is
/// (21 million BSV).
const MAX_POLICY_SATOSHIS: u64 = 2_100_000_000_000_000;

/// The largest `bytes` a policy may name.
const MAX_POLICY_BYTES: u64 = 1_000_000_000;

/// The highest rate a policy may set, in satoshis per kilobyte.
const MAX_POLICY_RATE: u64 = 1_000_000_000;

/// A policy's `satoshis` per `bytes` as satoshis per kilobyte, floored, or
/// the refusal of a policy no service could hold: `bytes` outside
/// `1..=1_000_000_000`, `satoshis` above 21 million BSV, or a rate above
/// 1,000,000,000 sat/kB, judged before the floor.
#[cfg_attr(not(feature = "http"), allow(dead_code))]
fn policy_rate(satoshis: u64, bytes: u64) -> Result<u64> {
    if bytes == 0 || bytes > MAX_POLICY_BYTES || satoshis > MAX_POLICY_SATOSHIS {
        return Err(crate::Error::FeeModelError(
            "Invalid policy response format".to_string(),
        ));
    }
    // The exact rate against the ceiling, in u128: no product overflows
    if u128::from(satoshis) * 1000 > u128::from(MAX_POLICY_RATE) * u128::from(bytes) {
        return Err(crate::Error::FeeModelError(
            "Invalid policy fee rate".to_string(),
        ));
    }
    // At most 2.1e18 before the division: no overflow
    Ok(satoshis * 1000 / bytes)
}

impl FeeModel for LivePolicy {
    /// Computes the fee for a given transaction using the cached or fallback rate.
    ///
    /// This method uses the currently cached fee rate if available and not expired,
    /// otherwise it falls back to the configured fallback rate (default: 100 sat/KB).
    ///
    /// To ensure you're using an up-to-date rate, call `refresh()` before
    /// computing fees.
    ///
    /// # Arguments
    ///
    /// * `tx` - The transaction for which a fee is to be computed
    ///
    /// # Returns
    ///
    /// The fee in satoshis for the transaction.
    fn compute_fee(&self, tx: &Transaction) -> Result<u64> {
        let rate = self.effective_rate();
        SatoshisPerKilobyte::new(rate).compute_fee(tx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_config() {
        let config = LivePolicyConfig::default();
        assert_eq!(config.policy_url, "", "no default policy URL (bsv-rs#350)");
        assert!(config.api_key.is_none());
        assert_eq!(
            config.cache_ttl,
            Duration::from_secs(DEFAULT_CACHE_TTL_SECS)
        );
        assert_eq!(config.fallback_rate, DEFAULT_FALLBACK_RATE);
    }

    #[test]
    #[allow(deprecated)] // pins the deprecated constructor's ARC URL
    fn test_new() {
        let fee_model = LivePolicy::new();
        assert_eq!(fee_model.policy_url(), DEFAULT_POLICY_URL);
        assert_eq!(
            fee_model.cache_ttl(),
            Duration::from_secs(DEFAULT_CACHE_TTL_SECS)
        );
    }

    #[test]
    fn test_with_url() {
        let fee_model = LivePolicy::with_url("https://custom.arc.com/v1/policy").unwrap();
        assert_eq!(fee_model.policy_url(), "https://custom.arc.com/v1/policy");
    }

    #[test]
    fn test_fallback_rate() {
        let fee_model = LivePolicy::default();
        // Without any cached rate, should use fallback
        assert_eq!(fee_model.effective_rate(), DEFAULT_FALLBACK_RATE);
    }

    #[test]
    fn test_set_rate() {
        let fee_model = LivePolicy::default();
        fee_model.set_rate(200);
        assert_eq!(fee_model.cached_rate(), Some(200));
        assert_eq!(fee_model.effective_rate(), 200);
    }

    #[test]
    fn test_compute_fee_with_fallback() {
        let fee_model = LivePolicy::default();
        let tx = Transaction::new();
        // Empty transaction: 10 bytes * 100 sat/KB / 1000 = 1 sat (ceiling)
        let fee = fee_model.compute_fee(&tx).unwrap();
        assert_eq!(fee, 1);
    }

    #[test]
    fn test_compute_fee_with_cached_rate() {
        let fee_model = LivePolicy::default();
        fee_model.set_rate(1000); // 1 sat/byte
        let tx = Transaction::new();
        // Empty transaction: 10 bytes * 1000 sat/KB / 1000 = 10 sats
        let fee = fee_model.compute_fee(&tx).unwrap();
        assert_eq!(fee, 10);
    }

    #[cfg(feature = "http")]
    #[tokio::test]
    async fn a_live_policy_with_no_policy_url_refuses_to_refresh() {
        let fee_model = LivePolicy::default();
        assert_eq!(fee_model.policy_url(), "");
        let err = fee_model.refresh().await.unwrap_err();
        assert_eq!(err, crate::Error::FeeModelError(NO_POLICY_URL.to_string()));
        assert_eq!(fee_model.effective_rate(), DEFAULT_FALLBACK_RATE);
    }

    #[test]
    fn test_with_config() {
        let config = LivePolicyConfig {
            policy_url: "https://test.arc.com/policy".to_string(),
            api_key: Some("test-key".to_string()),
            cache_ttl: Duration::from_secs(60),
            fallback_rate: 50,
            timeout_ms: 5_000,
        };
        let fee_model = LivePolicy::with_config(config).unwrap();
        assert_eq!(fee_model.policy_url(), "https://test.arc.com/policy");
        assert_eq!(fee_model.cache_ttl(), Duration::from_secs(60));
        assert_eq!(fee_model.effective_rate(), 50); // Using fallback since no cache
    }
}
