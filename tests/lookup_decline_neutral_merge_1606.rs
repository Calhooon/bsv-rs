//! The lookup resolver's merge tells a decline apart from a plain failure
//! when it accounts a host's answer (`ts-stack@edf6e03`
//! `LookupResolver.ts:2415`, `:1764-1767`): an error that is a resource
//! decline, or a rejection of the request's form, is neutral for the host,
//! nothing recorded; every other error is a failure recorded against the host,
//! which past the grace count backs the host off. A caller observes both: the
//! query refuses once a host is backed off, and the host's reputation record
//! (`get_overlay_host_reputation_tracker`) carries the failure or stays absent.
//!
//! The classifier is `Error::is_decline` keyed at the merge
//! (`src/overlay/lookup_resolver/query.rs`, `merge_answers`); a guard that read
//! every error as neutral would never back a failing host off, and a guard that
//! dropped the decline test would back a declining host off. The two tests
//! here pin the two arms so neither change passes. Each names its own
//! `.invalid` host, as the reputation tracker is one global keyed by host.
#![cfg(feature = "overlay")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use bsv_rs::overlay::{
    get_overlay_host_reputation_tracker, LookupAnswer, LookupQuestion, LookupResolver,
    LookupResolverConfig, OverlayLookupFacilitator,
};
use bsv_rs::{Error, Result};
use serde_json::json;
use std::collections::HashMap;
use std::sync::Arc;

const SERVICE: &str = "ls_decline_neutral_merge_1606";

/// A facilitator that answers every lookup with one fixed error, so the merge
/// meets that error's class on each query.
struct AlwaysErrs(Error);

impl std::fmt::Debug for AlwaysErrs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AlwaysErrs").finish()
    }
}

#[async_trait::async_trait]
impl OverlayLookupFacilitator for AlwaysErrs {
    async fn lookup(
        &self,
        _url: &str,
        _question: &LookupQuestion,
        _timeout_ms: Option<u64>,
    ) -> Result<LookupAnswer> {
        Err(self.0.clone())
    }
}

/// A resolver whose one host for `SERVICE` is reached through `AlwaysErrs`, no
/// SLAP discovery, so no network is touched.
fn resolver(host: &str, err: Error) -> LookupResolver {
    LookupResolver::new(
        LookupResolverConfig::default()
            .with_facilitator(Some(Arc::new(AlwaysErrs(err))))
            .with_slap_trackers(Some(vec![]))
            .with_host_overrides(Some(HashMap::from([(
                SERVICE.to_string(),
                vec![host.to_string()],
            )]))),
    )
    .expect("a resolver")
}

fn question(n: u32) -> LookupQuestion {
    LookupQuestion::new(SERVICE, json!({ "n": n }))
}

/// A plain overlay error is neither a resource decline nor a request
/// rejection, so the merge records it against the host. Three in a row, past
/// the two of grace, back the host off: a caller sees the resolver refuse the
/// next query, and the host's reputation record carries the failures and a
/// backoff. Red when the merge holds every error neutral.
#[tokio::test]
async fn a_non_decline_error_counts_against_the_host_1606() {
    let host = "https://non-decline-counts-1606.invalid";
    let resolver = resolver(host, Error::OverlayError("scripted host failure".into()));

    // Each of the first three queries answers the merged, empty list; the
    // failure is recorded behind it.
    for n in 1..=3 {
        match resolver.query(&question(n), None).await {
            Ok(LookupAnswer::OutputList { outputs }) => assert!(outputs.is_empty()),
            other => panic!("query {n}: {other:?}"),
        }
    }

    let Err(refused) = resolver.query(&question(4), None).await else {
        panic!("a non-decline error must back the host off: the fourth query was answered");
    };
    assert!(
        refused.to_string().contains(&format!(
            "All lookup service {SERVICE} hosts are backing off"
        )),
        "a non-decline error must back the host off: {refused}"
    );

    let record = get_overlay_host_reputation_tracker()
        .snapshot(host)
        .expect("a failing host has a reputation record");
    assert_eq!(record.total_failures, 3, "every failure is recorded");
    assert!(
        record.backoff_until > 0,
        "the host is backed off after the grace count"
    );
}

/// A resource decline is neutral for the host, nothing recorded, so a host
/// that only ever declines is never backed off however many times it is
/// asked: a caller sees every query answer the merged, empty list, and the
/// host has no reputation record at all. Red when the merge records a decline
/// as a failure.
#[tokio::test]
async fn a_decline_does_not_count_against_the_host_1606() {
    let host = "https://decline-neutral-1606.invalid";
    let resolver = resolver(
        host,
        Error::OverlayResourceLimit("scripted resource decline".into()),
    );

    for n in 1..=5 {
        match resolver.query(&question(n), None).await {
            Ok(LookupAnswer::OutputList { outputs }) => assert!(outputs.is_empty()),
            other => panic!("query {n}: {other:?}"),
        }
    }

    assert!(
        get_overlay_host_reputation_tracker()
            .snapshot(host)
            .is_none(),
        "a declining host must leave no reputation record"
    );
}
