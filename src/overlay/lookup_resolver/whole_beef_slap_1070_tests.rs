#![cfg(test)]
//! Moved from `tests/lookup_whole_beef_1070.rs` when #1066 landed on `beta`:
//! `LookupResolver::new` refuses an `http:` SLAP tracker outside the local
//! preset, as the reference's `configuredHosts` does, and under the local
//! preset `query` asks `http://localhost:8080` and no tracker, so this test
//! builds the resolver through the crate-private `holding`, which takes the
//! server's `http:` loopback URL under the mainnet preset.

use super::LookupResolver;
use crate::overlay::{
    HttpsOverlayLookupFacilitator, LookupQueryOptions, LookupQuestion, LookupResolverConfig,
};
use std::sync::Arc;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

/// SLAP discovery is unaffected by the query's flag: the tracker is asked
/// with `X-Aggregation: yes` under a whole-BEEF query too.
#[tokio::test]
async fn a_whole_beef_query_asks_its_slap_tracker_with_aggregation_1070() {
    let tracker = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/lookup"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(
                    serde_json::to_vec(
                        &serde_json::json!({ "type": "output-list", "outputs": [] }),
                    )
                    .unwrap(),
                )
                .insert_header("Content-Type", "application/json"),
        )
        .mount(&tracker)
        .await;
    let resolver = LookupResolver::holding(
        LookupResolverConfig::default()
            .with_facilitator(Some(Arc::new(HttpsOverlayLookupFacilitator::new(true)))),
        vec![tracker.uri()],
        crate::primitives::SeededHashMap::default(),
        crate::primitives::SeededHashMap::default(),
    );
    let whole = LookupQueryOptions::default().with_whole_beef(true);
    drop(
        resolver
            .query_with_options(
                &LookupQuestion::new("ls_whole_beef_slap_1070", serde_json::json!({})),
                None,
                &whole,
            )
            .await,
    );
    let asked: Vec<Option<String>> = tracker
        .received_requests()
        .await
        .unwrap()
        .iter()
        .map(|request| {
            request
                .headers
                .get("x-aggregation")
                .map(|value| value.to_str().unwrap().to_string())
        })
        .collect();
    assert!(!asked.is_empty(), "the tracker was asked");
    assert!(
        asked.iter().all(|value| value.as_deref() == Some("yes")),
        "{asked:?}"
    );
}
