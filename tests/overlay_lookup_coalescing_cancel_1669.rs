//! A cancelled host-discovery leader must free the service for later callers.
//!
//! The resolver coalesces concurrent host discoveries for one service: the
//! first caller leads, registers a sender in a shared map, discovers, and the
//! later callers read the leader's result. When the leader's future is dropped
//! while it is discovering, its registration must be removed so a later caller
//! leads afresh instead of waiting on a result that will never arrive.
//!
//! The leader reaches an outside party (a SLAP tracker) during discovery, so
//! an ordinary caller that wraps the call in a timeout drops the leader when a
//! slow or silent tracker lets the timeout fire. These tests drive that through
//! the public `query` with an injected facilitator whose first discovery never
//! answers; no network and no default port are touched.

#![cfg(feature = "overlay")]

use async_trait::async_trait;
use bsv_rs::overlay::{
    LookupAnswer, LookupQuestion, LookupResolver, LookupResolverConfig, NetworkPreset,
    OverlayLookupFacilitator,
};
use bsv_rs::Result;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// A facilitator whose first discovery never answers (a silent tracker), and
/// whose later discoveries answer an empty host list at once.
struct SilentFirstDiscovery {
    calls: AtomicUsize,
}

impl SilentFirstDiscovery {
    fn new() -> Self {
        Self {
            calls: AtomicUsize::new(0),
        }
    }
}

#[async_trait]
impl OverlayLookupFacilitator for SilentFirstDiscovery {
    async fn lookup(
        &self,
        _url: &str,
        _question: &LookupQuestion,
        _timeout_ms: Option<u64>,
    ) -> Result<LookupAnswer> {
        if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
            // The first tracker never answers; the future resolves only when
            // the caller drops it.
            return std::future::pending::<Result<LookupAnswer>>().await;
        }
        Ok(LookupAnswer::empty_output_list())
    }
}

fn resolver_with(trackers: Vec<String>) -> LookupResolver {
    let mock = Arc::new(SilentFirstDiscovery::new());
    let config = LookupResolverConfig::default()
        .with_network_preset(NetworkPreset::Mainnet)
        .with_facilitator(Some(mock as Arc<dyn OverlayLookupFacilitator>))
        .with_slap_trackers(Some(trackers))
        .with_host_overrides(None)
        .with_additional_hosts(None);
    LookupResolver::new(config).expect("a resolver")
}

#[tokio::test]
async fn a_cancelled_discovery_leader_frees_the_service_for_a_later_query_1669() {
    let resolver = resolver_with(vec!["https://tracker-w2-leader.example".to_string()]);
    let question = LookupQuestion::new("ls_w2_leader", serde_json::json!({}));

    // The ordinary caller wraps the lookup in a timeout; the silent tracker lets
    // it fire, dropping the leader's discovery future mid-await.
    let fired =
        tokio::time::timeout(Duration::from_millis(100), resolver.query(&question, None)).await;
    assert!(
        fired.is_err(),
        "the leader must be cancelled by the timeout"
    );

    // A later caller for the same service must lead afresh, not wait on the
    // dropped leader for ever.
    let later = tokio::time::timeout(Duration::from_secs(2), resolver.query(&question, None)).await;
    assert!(
        later.is_ok(),
        "the later query wedged on the cancelled discovery leader"
    );
}

#[tokio::test]
async fn a_cancelled_leader_for_one_service_leaves_another_free_1669() {
    let resolver = resolver_with(vec!["https://tracker-w2-control.example".to_string()]);
    let wedged = LookupQuestion::new("ls_w2_control_a", serde_json::json!({}));
    let other = LookupQuestion::new("ls_w2_control_b", serde_json::json!({}));

    let fired =
        tokio::time::timeout(Duration::from_millis(100), resolver.query(&wedged, None)).await;
    assert!(
        fired.is_err(),
        "the leader must be cancelled by the timeout"
    );

    // A different service has its own registration and is never wedged by the
    // cancellation of another's leader.
    let other_result =
        tokio::time::timeout(Duration::from_secs(2), resolver.query(&other, None)).await;
    assert!(
        other_result.is_ok(),
        "a different service wedged on an unrelated cancelled leader"
    );
}
