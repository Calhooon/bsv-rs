//! #1077: the overlay name grammar of the reference at its head
//! (`ts-stack@57c5f13` `packages/sdk/src/overlay-tools/OverlayNames.ts:13-19`:
//! `MAX_OVERLAY_NAME_BYTES = 256`,
//! `/^(?=.{1,256}$)tm_[a-z0-9]+(?:_[a-z0-9]+)*$/` and its `ls_` twin), read
//! at both of its sites: the broadcast topics (`SHIPBroadcaster.ts:172`,
//! `canonicalTopics`) and an advertisement's topic or service name
//! (`OverlayAdminTokenTemplate.ts:32-34`, `canonicalNamePattern`). Until
//! #1077 both read the pin's `/^(?=.{1,50}$)tm_[a-z]+(?:_[a-z]+)*$/`
//! (`ts-stack@edf6e03` `SHIPBroadcaster.ts:171`,
//! `OverlayAdminTokenTemplate.ts:32-33`), so a BRC-207 per-asset name
//! (`tm_color_<txid>_<vout>`, digits in it, 75 bytes or more) was refused.
//! Hermetic: the one discovery here is answered by a scripted facilitator
//! behind an `.invalid` host override; nothing is dialled.
#![cfg(feature = "overlay")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code: a failed unwrap is the test failing

use bsv_rs::overlay::{
    create_signed_overlay_admin_token, decode_and_verify_overlay_admin_token,
    decode_overlay_admin_token, LookupAnswer, LookupQuestion, LookupResolver, LookupResolverConfig,
    OutputListItem, OverlayLookupFacilitator, Protocol, RequireAck, TopicBroadcaster,
    TopicBroadcasterConfig,
};
use bsv_rs::primitives::PrivateKey;
use bsv_rs::transaction::{
    Beef, MerklePath, MerklePathLeaf, Transaction, TransactionInput, TransactionOutput,
};
use bsv_rs::Error;
use std::collections::HashMap;
use std::sync::Arc;

/// A BRC-207 per-asset name: the prefix, `color`, a txid in lower-case hex
/// and an output index.
fn per_asset(prefix: &str) -> String {
    format!(
        "{prefix}color_{}_0",
        "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b"
    )
}

/// A name of `len` bytes: the prefix, then `a`s.
fn of_length(prefix: &str, len: usize) -> String {
    format!("{prefix}{}", "a".repeat(len - prefix.len()))
}

fn broadcaster(topic: &str) -> Result<(), String> {
    TopicBroadcaster::new(vec![topic.to_string()], TopicBroadcasterConfig::default())
        .map(|_| ())
        .map_err(|e| e.to_string())
}

const REFUSED: &str =
    "overlay error: Broadcast topics must contain unique canonical tm_ topic names.";

#[test]
fn a_per_asset_topic_name_with_digits_is_a_broadcast_topic_1077() {
    let name = per_asset("tm_");
    assert_eq!(name.len(), 75);
    assert_eq!(broadcaster(&name), Ok(()));
    assert_eq!(broadcaster("tm_topic1"), Ok(()));
    assert_eq!(broadcaster("tm_1"), Ok(()));
}

#[test]
fn a_broadcast_topic_of_256_bytes_is_taken_and_257_refused_1077() {
    assert_eq!(broadcaster(&of_length("tm_", 51)), Ok(()));
    assert_eq!(broadcaster(&of_length("tm_", 256)), Ok(()));
    assert_eq!(broadcaster(&of_length("tm_", 257)), Err(REFUSED.into()));
}

#[test]
fn the_wider_grammar_keeps_the_references_other_refusals_1077() {
    for name in [
        "tm_",
        "tm_A",
        "tm_color_4A5E_0",
        "tm__a",
        "tm_a_",
        "tm_a-1",
        "ls_a1",
        "tm_\u{e9}",
    ] {
        assert_eq!(broadcaster(name), Err(REFUSED.into()), "{name}");
    }
}

fn root() -> PrivateKey {
    PrivateKey::from_bytes(&[7u8; 32]).unwrap()
}

#[test]
fn an_advertisement_of_a_per_asset_name_decodes_and_verifies_1077() {
    for (protocol, prefix) in [(Protocol::Ship, "tm_"), (Protocol::Slap, "ls_")] {
        for name in [
            per_asset(prefix),
            format!("{prefix}topic1"),
            of_length(prefix, 256),
        ] {
            let lock =
                create_signed_overlay_admin_token(&root(), protocol, "https://ship.example", &name);
            let read = decode_overlay_admin_token(&lock).unwrap();
            assert_eq!(read.topic_or_service, name);
            decode_and_verify_overlay_admin_token(&lock, Some(protocol)).unwrap();
        }
    }
}

#[test]
fn an_advertisement_name_of_257_bytes_or_upper_case_hex_is_refused_1077() {
    for (protocol, prefix) in [(Protocol::Ship, "tm_"), (Protocol::Slap, "ls_")] {
        for name in [
            of_length(prefix, 257),
            format!("{prefix}color_4A5E_0"),
            format!("{prefix}a_"),
        ] {
            let lock =
                create_signed_overlay_admin_token(&root(), protocol, "https://ship.example", &name);
            assert_eq!(
                decode_overlay_admin_token(&lock).unwrap_err(),
                Error::OverlayError(
                    "Discovery advertisement topic or service name is invalid".into()
                ),
                "{name}"
            );
        }
    }
}

/// `TopicBroadcaster::new` over `topics` with both requirement lists naming
/// `listed`.
fn requiring(topics: Vec<String>, listed: &str) -> Result<(), String> {
    let config = TopicBroadcasterConfig::default()
        .with_require_ack_from_all_hosts(RequireAck::Some(vec![listed.to_string()]))
        .with_require_ack_from_any_host(RequireAck::Some(vec![listed.to_string()]));
    TopicBroadcaster::new(topics, config)
        .map(|_| ())
        .map_err(|e| e.to_string())
}

#[test]
fn a_requirement_list_naming_a_per_asset_topic_is_taken_1077() {
    let name = per_asset("tm_");
    assert_eq!(requiring(vec!["tm_a".into(), name.clone()], &name), Ok(()));
    // A name off the grammar in a requirement's list is refused as
    // before, in the broadcast topics' words when it is one of them.
    let upper = "tm_color_4A5E_0";
    assert_eq!(
        requiring(vec!["tm_a".into(), upper.into()], upper),
        Err(REFUSED.into())
    );
}

/// A lookup facilitator answering every question with its one answer.
struct Scripted(LookupAnswer);

#[async_trait::async_trait]
impl OverlayLookupFacilitator for Scripted {
    async fn lookup(
        &self,
        _url: &str,
        _question: &LookupQuestion,
        _timeout_ms: Option<u64>,
    ) -> bsv_rs::Result<LookupAnswer> {
        Ok(self.0.clone())
    }
}

/// A SHIP advertisement of `domain` for `topic` by this crate's writer, in
/// a transaction of one output of 1 satoshi proven by a block of its own
/// (a lone leaf at offset 0), as a lookup output without a hint.
fn ship_advertisement(domain: &str, topic: &str) -> OutputListItem {
    let script = create_signed_overlay_admin_token(&root(), Protocol::Ship, domain, topic);
    let mut tx = Transaction::new();
    tx.add_input(TransactionInput::new("11".repeat(32).parse().unwrap(), 0))
        .unwrap();
    tx.add_output(TransactionOutput::new(1, script)).unwrap();
    let mut beef = Beef::new();
    let index = beef.merge_bump(
        MerklePath::new(900, vec![vec![MerklePathLeaf::new_txid(0, tx.txid())]]).unwrap(),
    );
    beef.merge_raw_tx(tx.to_binary(), Some(index)).unwrap();
    OutputListItem::new(beef.to_binary().unwrap(), 0)
}

#[tokio::test]
async fn a_ship_discovery_admits_a_per_asset_advertisement_1077() {
    let topic = per_asset("tm_");
    let domain = "https://ship.topic-names-1077.invalid";
    let answer = LookupAnswer::OutputList {
        outputs: vec![ship_advertisement(domain, &topic)],
    };
    let resolver = Arc::new(
        LookupResolver::new(
            LookupResolverConfig::default()
                .with_facilitator(Some(Arc::new(Scripted(answer))))
                .with_slap_trackers(Some(vec![]))
                .with_host_overrides(Some(HashMap::from([(
                    "ls_ship".to_string(),
                    vec!["https://ls-ship.topic-names-1077.invalid".to_string()],
                )]))),
        )
        .expect("a resolver"),
    );
    let broadcaster = TopicBroadcaster::new(
        vec![topic.clone()],
        TopicBroadcasterConfig::default().with_resolver(Some(resolver)),
    )
    .unwrap();
    let hosts = broadcaster.find_interested_hosts().await.unwrap();
    let mut expected: bsv_rs::SeededHashMap<String, bsv_rs::SeededHashSet<String>> =
        bsv_rs::SeededHashMap::default();
    expected.insert(domain.to_string(), std::iter::once(topic).collect());
    assert_eq!(hosts, expected);
}
