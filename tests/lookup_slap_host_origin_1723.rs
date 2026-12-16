//! #1723: a SLAP-discovered host is read as its canonical origin, as the
//! reference reduces a discovered host before the request to
//! `canonicalOverlayEndpoint(host, 'lookup', allowHTTP).origin`
//! (`ts-stack@4d0ea63` `packages/sdk/src/overlay-tools/LookupResolver.ts:747`,
//! `:2284-2300`), the one rule the SHIP discovery
//! (`ship_origin(&token.domain, false)`, `topic_broadcaster/discovery.rs:138`)
//! and the configured hosts (`configured_hosts`) already use.
//!
//! The advertisement's domain field is admitted by `advertisement_uri`, which
//! admits a query (`OverlayAdminTokenTemplate.ts:80-92` checks the hostname,
//! the credentials, the fragment and a root path, not the query), so the path,
//! query and fragment are dropped here, a default port is dropped and a
//! trailing slash is dropped, and a domain that is not a bare `https` origin
//! (the default `Mainnet` preset) is skipped. The expected origins are the
//! WHATWG origin serializations the reference's `.origin` produces, written by
//! hand so the oracle shares no code with the path.
//!
//! Hermetic: a scripted facilitator answers each tracker from its map and
//! nothing is dialled; every tracker is an `.invalid` name of this file's own.
#![cfg(feature = "overlay")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use bsv_rs::overlay::{
    create_signed_overlay_admin_token, LookupAnswer, LookupQuestion, LookupResolver,
    LookupResolverConfig, OutputListItem, OverlayLookupFacilitator, Protocol,
};
use bsv_rs::primitives::PrivateKey;
use bsv_rs::script::LockingScript;
use bsv_rs::transaction::{
    Beef, MerklePath, MerklePathLeaf, Transaction, TransactionInput, TransactionOutput,
};
use bsv_rs::Error;
use std::collections::HashMap;
use std::sync::Arc;

const SERVICE: &str = "ls_slap_host_origin";

/// A facilitator answering each tracker by URL from its script.
struct Scripted(HashMap<String, Vec<OutputListItem>>);

#[async_trait::async_trait]
impl OverlayLookupFacilitator for Scripted {
    async fn lookup(
        &self,
        url: &str,
        _question: &LookupQuestion,
        _timeout_ms: Option<u64>,
    ) -> bsv_rs::Result<LookupAnswer> {
        self.0
            .get(url)
            .map(|outputs| LookupAnswer::OutputList {
                outputs: outputs.clone(),
            })
            .ok_or_else(|| Error::OverlayError(format!("unscripted: {url}")))
    }
}

/// A SLAP advertisement of `host` at one satoshi, by this crate's writer, in a
/// transaction proven by a block of its own (a lone leaf at offset 0). The
/// lookup output, without a hint.
fn advertisement(host: &str) -> OutputListItem {
    let script: LockingScript =
        create_signed_overlay_admin_token(&PrivateKey::random(), Protocol::Slap, host, SERVICE);
    let mut tx = Transaction::new();
    tx.add_input(TransactionInput::new("11".repeat(32).parse().unwrap(), 0))
        .unwrap();
    tx.add_output(TransactionOutput::new(1, script)).unwrap();
    let txid = tx.id();
    let mut beef = Beef::new();
    let index = beef.merge_bump(
        MerklePath::new(
            900,
            vec![vec![MerklePathLeaf::new_txid(0, txid.parse().unwrap())]],
        )
        .unwrap(),
    );
    beef.merge_raw_tx(tx.to_binary(), Some(index))
        .expect("the bytes are one transaction");
    OutputListItem::new(beef.to_binary().expect("the BEEF is writable"), 0)
}

/// The hosts one tracker's answer admits, sorted, on the default preset.
async fn admitted(tracker: &str, outputs: Vec<OutputListItem>) -> Vec<String> {
    let resolver = LookupResolver::new(
        LookupResolverConfig::default()
            .with_slap_trackers(Some(vec![tracker.to_string()]))
            .with_facilitator(Some(Arc::new(Scripted(HashMap::from([(
                tracker.to_string(),
                outputs,
            )]))))),
    )
    .expect("a resolver");
    let mut hosts = resolver.find_competent_hosts(SERVICE).await.unwrap();
    hosts.sort();
    hosts
}

fn tracker(name: &str) -> String {
    format!("https://tracker-{name}.slap-host-origin-9999-rs.invalid")
}

const BARE: &str = "https://host.slap-host-origin-9999.invalid";

#[tokio::test]
async fn a_bare_host_reads_unchanged_as_its_origin_1723() {
    assert_eq!(
        admitted(&tracker("bare"), vec![advertisement(BARE)]).await,
        [BARE.to_string()]
    );
}

#[tokio::test]
async fn a_trailing_slash_is_dropped_to_the_origin_1723() {
    assert_eq!(
        admitted(&tracker("slash"), vec![advertisement(&format!("{BARE}/"))]).await,
        [BARE.to_string()]
    );
}

#[tokio::test]
async fn a_default_port_is_dropped_to_the_origin_1723() {
    assert_eq!(
        admitted(
            &tracker("port443"),
            vec![advertisement(
                "https://host.slap-host-origin-9999.invalid:443/"
            )]
        )
        .await,
        [BARE.to_string()]
    );
}

#[tokio::test]
async fn a_non_default_port_is_kept_in_the_origin_1723() {
    let host = "https://host.slap-host-origin-9999.invalid:8443";
    assert_eq!(
        admitted(
            &tracker("port8443"),
            vec![advertisement(&format!("{host}/"))]
        )
        .await,
        [host.to_string()]
    );
}

#[tokio::test]
async fn a_query_bearing_host_is_skipped_1723() {
    // `advertisement_uri` admits the query (it checks no query), as the
    // reference's `validateCustomHttpsURI` admits it; the origin step drops it,
    // so the host is not a bare origin and is skipped.
    assert_eq!(
        admitted(
            &tracker("query"),
            vec![advertisement(
                "https://host.slap-host-origin-9999.invalid/?x=1"
            )]
        )
        .await,
        Vec::<String>::new()
    );
}

#[tokio::test]
async fn two_hosts_that_share_an_origin_collapse_to_one_1723() {
    // The advertised text alone differs (a trailing slash); both read as the
    // one origin, so the per-host dedup and backoff key on the origin, not the
    // advertised string.
    let hosts = admitted(
        &tracker("dedup"),
        vec![advertisement(BARE), advertisement(&format!("{BARE}/"))],
    )
    .await;
    assert_eq!(hosts, [BARE.to_string()]);
}
