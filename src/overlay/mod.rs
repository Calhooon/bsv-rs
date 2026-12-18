//! # Overlay Tools Module
//!
//! SHIP/SLAP overlay network client for BSV.
//!
//! ## Overview
//!
//! This module provides client-side support for the BSV overlay network:
//! - **SLAP** (Service Lookup Availability Protocol): Discover services
//! - **SHIP** (Submit Hierarchical Information Protocol): Broadcast transactions
//!
//! ## Components
//!
//! - **`LookupResolver`**: Query overlay lookup services
//! - **`TopicBroadcaster`**: Broadcast transactions to overlay topics
//! - **`OverlayAdminTokenTemplate`**: Create/decode advertisement tokens
//! - **`HostReputationTracker`**: Track host performance
//! - **Historian**: Traverse transaction ancestry
//!
//! ## Example
//!
//! ```rust,ignore
//! use bsv_rs::overlay::{LookupResolver, TopicBroadcaster, LookupQuestion};
//!
//! // Query a lookup service
//! let resolver = LookupResolver::default();
//! let answer = resolver.query(&LookupQuestion::new("ls_myservice", json!({}))).await?;
//!
//! // Broadcast to a topic
//! let broadcaster = TopicBroadcaster::new(
//!     vec!["tm_mytopic".to_string()],
//!     Default::default()
//! )?;
//! let result = broadcaster.broadcast(&tx).await?;
//! ```
//!
//! ## Network Presets
//!
//! Three network presets are available:
//!
//! - `Mainnet`: Production network with default SLAP trackers
//! - `Testnet`: Testing network with testnet SLAP trackers
//! - `Local`: Development with localhost:8080 (allows HTTP)
//!
//! ## Host Reputation
//!
//! The module automatically tracks host reputation:
//! - Latency measurements (exponential moving average)
//! - Success/failure counts
//! - Automatic backoff after repeated failures
//! - Host ranking for optimal selection
//!
//! A global reputation tracker is shared across all operations.

mod admin_token_validation;
pub(crate) mod canonical_pushdrop;
pub mod facilitators;
pub mod historian;
pub mod host_reputation_tracker;
pub mod lookup_limits;
pub mod lookup_resolver;
mod names;
pub mod overlay_admin_token_template;
mod rank_change_receiver;
mod reputation_config;
pub mod retry;
pub mod topic_broadcaster;
pub mod types;
#[cfg(any(feature = "kvstore", feature = "identity", test))]
mod wallet_retry;
#[cfg(any(feature = "kvstore", feature = "identity"))]
pub(crate) use wallet_retry::with_wallet_double_spend_retry;

// Re-exports from facilitators
pub use facilitators::{
    HttpsOverlayBroadcastFacilitator, HttpsOverlayLookupFacilitator, OverlayBroadcastFacilitator,
    OverlayLookupFacilitator,
};

/// Default total bound on the broadcast facilitator's `/submit` request, in
/// milliseconds (30 s).
///
/// It is the reference's figure, which races
/// `SHIP_REQUEST_TIMEOUT_MS` with an abort (`ts-stack@39c431636`
/// `packages/sdk/src/overlay-tools/SHIPBroadcaster.ts:102,458-490`), and
/// go-sdk's `MAX_SHIP_QUERY_TIMEOUT`. A timed-out `/submit` is
/// `Error::TransportFault` of class `TransportFault::MayHaveBeenReceived`
/// (its body may have been admitted; #98). Change it per
/// facilitator with [`HttpsOverlayBroadcastFacilitator::with_timeout_ms`].
pub const DEFAULT_OVERLAY_BROADCAST_TIMEOUT_MS: u64 = 30_000;

// Re-exports from historian
pub use historian::{Historian, HistorianConfig, InterpreterFn, SyncHistorian};

// Re-exports from host_reputation_tracker
pub use host_reputation_tracker::{
    get_overlay_host_reputation_tracker, HostReputationEntry, HostReputationTracker,
    RankChangeEvent, RankedHost, ReputationConfig, ReputationStorage,
};

pub use rank_change_receiver::RankChangeReceiver;

// Re-exports from lookup_resolver
pub use lookup_resolver::{LookupResolver, LookupResolverConfig};

// Re-exports from lookup_limits (#775)
pub use lookup_limits::{
    LookupByteBudget, LookupLimits, LookupQueryOptions, LookupRequestOptions,
    DEFAULT_LOOKUP_MAX_HOSTS, DEFAULT_LOOKUP_MAX_HOSTS_PER_TRACKER, DEFAULT_LOOKUP_MAX_OUTPUTS,
    DEFAULT_LOOKUP_MAX_RESPONSE_BYTES, DEFAULT_LOOKUP_MAX_TOTAL_BYTES,
};

// Re-exports from overlay_admin_token_template
pub use overlay_admin_token_template::{
    create_signed_overlay_admin_token, decode_and_verify_overlay_admin_token,
    decode_overlay_admin_token, is_overlay_admin_token, is_ship_token, is_slap_token,
    OverlayAdminTokenData,
};

// Re-exports from topic_broadcaster
pub use topic_broadcaster::{
    validate_steak, RequireAck, SHIPBroadcaster, SHIPCast, TopicBroadcaster, TopicBroadcasterConfig,
};

// Re-exports from retry
pub use retry::{with_double_spend_retry, DEFAULT_MAX_RETRIES};

// Re-exports from types
pub use types::{
    AdmittanceInstructions, HostResponse, LookupAnswer, LookupAnswerType, LookupFormula,
    LookupQuestion, NetworkPreset, OutputListItem, Protocol, ServiceMetadata, Steak, TaggedBEEF,
    DEFAULT_HOSTS_CACHE_MAX_ENTRIES, DEFAULT_HOSTS_CACHE_TTL_MS, DEFAULT_TX_MEMO_MAX_ENTRIES,
    DEFAULT_TX_MEMO_TTL_MS, MAX_SHIP_QUERY_TIMEOUT_MS, MAX_TRACKER_WAIT_TIME_MS,
};

/// A `/submit` answer's body read as the HTTPS facilitator reads it, over the
/// topics `sent` (#815's fold): for this repository's fuzz crate alone, no
/// part of the API (`internal-test-doors`, `tests/arch_test_doors_869.rs`;
/// #1166's fuzz target, `fuzz_host_answer_maps`).
#[cfg(all(feature = "http", any(test, feature = "internal-test-doors")))]
#[doc(hidden)]
pub fn steak_answer_for_test(body: &[u8], sent: &[String]) -> crate::Result<crate::overlay::Steak> {
    facilitators::steak_body::read_steak(body, sent)
}

#[cfg(all(test, feature = "http"))]
mod steak_door_1166_tests {
    use super::steak_answer_for_test;

    const STEAK: &[u8] = include_bytes!("../../fuzz/corpus/fuzz_host_answer_maps/steak");
    const UNSENT: &[u8] =
        include_bytes!("../../fuzz/corpus/fuzz_host_answer_maps/steak-unsent-topic");

    // The door answers what the facilitator's reader answers on a corpus
    // seed: the sent topic with its two admitted outputs, and a refusal of a
    // topic that was not sent.
    #[test]
    fn the_steak_door_reads_a_seed_answer_1166() {
        let sent = ["tm_a".to_string()];
        let steak = steak_answer_for_test(STEAK, &sent).unwrap();
        assert_eq!(steak.len(), 1);
        assert_eq!(steak["tm_a"].outputs_to_admit, vec![0, 1]);
        assert!(steak_answer_for_test(UNSENT, &sent).is_err());
    }
}

/// The harness of the differential tests of the types read through a plain
/// wire struct (#1673), the registry's among them.
#[cfg(test)]
pub(crate) mod differential_tests;
