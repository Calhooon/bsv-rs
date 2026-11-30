//! #1070: a whole-BEEF lookup and a public STEAK validator, as the
//! reference's head carries them (`ts-stack@57c5f130`
//! `packages/sdk/src/overlay-tools/`):
//!
//! ```text
//! LookupResolver.ts
//! 178:  wholeBeef?: boolean                      (LookupQueryOptions)
//! 758:  wholeBeef?: boolean                      (LookupRequestOptions)
//! 835:    const wholeBeef = options?.wholeBeef === true
//! 840:      headers: wholeBeef
//! 841:        ? { 'Content-Type': 'application/json' }
//! 842:        : { 'Content-Type': 'application/json', 'X-Aggregation': 'yes' },
//! 876:      wholeBeef &&
//! 878:      isOctetStream(response.headers.get('content-type'))
//! 889:      throw new LookupHTTPError(
//! 890:        response.status,
//! 891:        'semantic',
//! 892:        'aggregated binary answer to a whole-BEEF lookup'
//! 303:    super(`Failed to facilitate lookup (HTTP ${status}${detail})`)
//! 1602:   const semanticRejection = isSemanticLookupRejection(error)
//! 1613:   if (!semanticRejection) {            (no failure recorded)
//! SHIPBroadcaster.ts
//! 250: export function validateSTEAK(value: unknown, topics: string[]): STEAK {
//! ```
//!
//! Until #1070 `LookupRequestOptions` had no whole-BEEF option, every lookup
//! carried `X-Aggregation: yes`, the resolver had no door to ask otherwise,
//! and the STEAK validator was private to the broadcaster. Each host is a
//! `wiremock` server of its own; every BEEF is built by this crate's writer.
#![cfg(all(feature = "overlay", feature = "http"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use async_trait::async_trait;
use bsv_rs::overlay::{
    get_overlay_host_reputation_tracker, validate_steak, AdmittanceInstructions,
    HttpsOverlayLookupFacilitator, LookupAnswer, LookupByteBudget, LookupQueryOptions,
    LookupQuestion, LookupRequestOptions, LookupResolver, LookupResolverConfig,
    OverlayLookupFacilitator, Steak,
};
use bsv_rs::script::{LockingScript, UnlockingScript};
use bsv_rs::transaction::{
    Beef, MerklePath, MerklePathLeaf, Transaction, TransactionInput, TransactionOutput,
};
use bsv_rs::Error;
use serde_json::value::RawValue;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const REJECTED: &str =
    "Failed to facilitate lookup (HTTP 200 aggregated binary answer to a whole-BEEF lookup)";

/// A transaction spending `txid:0` with one output of `satoshis`.
fn spend(txid: &str, satoshis: u64) -> Transaction {
    let mut input = TransactionInput::new(txid.parse().unwrap(), 0);
    input.set_unlocking_script(UnlockingScript::from_hex("").unwrap());
    let mut tx = Transaction::new();
    tx.add_input(input).unwrap();
    tx.add_output(TransactionOutput::new(
        satoshis,
        LockingScript::from_hex("51").unwrap(),
    ))
    .unwrap();
    tx
}

/// A plain BEEF of a proven parent and an unproven child written last (the
/// whole history a lookup service may return), and the child's txid.
fn whole_beef() -> (Vec<u8>, String) {
    let parent = spend(&"11".repeat(32), 2);
    let child = spend(&parent.id(), 1);
    let mut beef = Beef::new();
    let index = beef.merge_bump(
        MerklePath::new(900, vec![vec![MerklePathLeaf::new_txid(0, parent.id())]]).unwrap(),
    );
    beef.merge_raw_tx(parent.to_binary(), Some(index)).unwrap();
    beef.merge_raw_tx(child.to_binary(), None).unwrap();
    (beef.to_binary().unwrap(), child.id())
}

/// The per-output JSON answer of one output of `beef`.
fn json_answer(beef: &[u8], txid: &str) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "type": "output-list",
        "outputs": [{ "beef": beef, "outputIndex": 0, "txid": txid }],
    }))
    .unwrap()
}

/// The aggregated binary answer of one outpoint (`txid`, index 0, no
/// context), then the BEEF (`LookupResolver.ts:872-936`).
fn binary_answer(txid: &str, beef: &[u8]) -> Vec<u8> {
    let mut body = vec![1];
    body.extend(bsv_rs::primitives::from_hex(txid).unwrap());
    body.extend([0, 0]);
    body.extend_from_slice(beef);
    body
}

/// A host answering every lookup with `body` under `content_type`.
async fn host(body: Vec<u8>, content_type: &str) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/lookup"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(body)
                .insert_header("Content-Type", content_type),
        )
        .mount(&server)
        .await;
    server
}

fn question(service: &str) -> LookupQuestion {
    LookupQuestion::new(service, serde_json::json!({}))
}

fn outputs(answer: bsv_rs::Result<LookupAnswer>) -> Vec<bsv_rs::overlay::OutputListItem> {
    match answer {
        Ok(LookupAnswer::OutputList { outputs }) => outputs,
        other => panic!("not an output list: {other:?}"),
    }
}

/// `performLookupRequest` (`:835-842`): the aggregation header by default,
/// none for a whole-BEEF lookup; the answer read as before either way.
#[tokio::test]
async fn a_whole_beef_lookup_sends_no_aggregation_header_1070() {
    let (beef, txid) = whole_beef();
    let server = host(json_answer(&beef, &txid), "application/json").await;
    let facilitator = HttpsOverlayLookupFacilitator::new(true);
    for whole in [false, true] {
        let options = LookupRequestOptions::default().with_whole_beef(whole);
        let read = outputs(
            facilitator
                .lookup_bounded(&server.uri(), &question("ls_test"), None, None, &options)
                .await,
        );
        assert_eq!(read.len(), 1, "whole_beef {whole}");
        assert_eq!(read[0].beef, beef, "the BEEF as the service produced it");
    }
    let sent: Vec<Option<String>> = server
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
    assert_eq!(sent, vec![Some("yes".to_string()), None]);
}

/// `:875-893`: a binary answer to a whole-BEEF lookup refused, before the
/// body is read, in the reference's words; the same answer read under the
/// default options.
#[tokio::test]
async fn a_binary_answer_to_a_whole_beef_lookup_is_refused_as_a_rejection_1070() {
    let (beef, txid) = whole_beef();
    let facilitator = HttpsOverlayLookupFacilitator::new(true);
    for content_type in ["application/octet-stream", "Application/Octet-Stream; x=1"] {
        let server = host(binary_answer(&txid, &beef), content_type).await;
        let whole = LookupRequestOptions::default().with_whole_beef(true);
        let refused = facilitator
            .lookup_bounded(&server.uri(), &question("ls_test"), None, None, &whole)
            .await
            .unwrap_err();
        assert_eq!(refused, Error::OverlayLookupRejected(REJECTED.into()));
        assert_eq!(refused.to_string(), REJECTED);
        let read = outputs(
            facilitator
                .lookup_bounded(
                    &server.uri(),
                    &question("ls_test"),
                    None,
                    None,
                    &LookupRequestOptions::default(),
                )
                .await,
        );
        assert_eq!(read.len(), 1, "{content_type}");
    }
}

/// `LookupQueryOptions.wholeBeef` (`:147-178`, `:1602-1613`): a host that
/// still answers the aggregated binary form has rejected the query, its
/// outputs left out and nothing recorded for it, so four rejections in a
/// row back it off no more than none (three failures would); the other
/// host's whole BEEF answered, its subject the plain BEEF's last
/// transaction. `query` keeps asking the binary form of both hosts.
#[tokio::test]
async fn a_whole_beef_query_leaves_a_binary_host_out_with_no_penalty_1070() {
    let (beef, txid) = whole_beef();
    let binary = host(binary_answer(&txid, &beef), "application/octet-stream").await;
    let json = host(json_answer(&beef, &txid), "application/json").await;
    let service = "ls_whole_beef_query_1070";
    let resolver = LookupResolver::new(
        LookupResolverConfig::default()
            .with_facilitator(Some(Arc::new(HttpsOverlayLookupFacilitator::new(true))))
            .with_slap_trackers(Some(vec![]))
            .with_host_overrides(Some(HashMap::from([(
                service.to_string(),
                vec![binary.uri(), json.uri()],
            )]))),
    );
    let whole = LookupQueryOptions::default().with_whole_beef(true);
    for n in 1..=4 {
        let read = outputs(
            resolver
                .query_with_options(&question(service), None, &whole)
                .await,
        );
        assert_eq!(read.len(), 1, "query {n}");
        assert_eq!(read[0].beef, beef, "query {n}");
        assert_eq!(read[0].txid.as_deref(), Some(txid.as_str()), "query {n}");
    }
    assert_eq!(
        resolver.txid_hint_contradictions(),
        0,
        "the subject is the plain BEEF's last transaction"
    );
    let tracker = get_overlay_host_reputation_tracker();
    assert!(
        tracker.snapshot(&binary.uri()).is_none(),
        "a rejecting host must leave no record: {:?}",
        tracker.snapshot(&binary.uri())
    );
    assert_eq!(tracker.snapshot(&json.uri()).unwrap().total_successes, 4);

    // Every host rejecting: the empty list, no error
    let alone = "ls_whole_beef_alone_1070";
    let resolver = LookupResolver::new(
        LookupResolverConfig::default()
            .with_facilitator(Some(Arc::new(HttpsOverlayLookupFacilitator::new(true))))
            .with_slap_trackers(Some(vec![]))
            .with_host_overrides(Some(HashMap::from([(
                alone.to_string(),
                vec![binary.uri()],
            )]))),
    );
    let read = outputs(
        resolver
            .query_with_options(&question(alone), None, &whole)
            .await,
    );
    assert!(read.is_empty());
    assert!(tracker.snapshot(&binary.uri()).is_none());

    // `query` is unchanged: the binary form asked and read
    let read = outputs(resolver.query(&question(alone), None).await);
    assert_eq!(read.len(), 1);
    let asked: Vec<bool> = binary
        .received_requests()
        .await
        .unwrap()
        .iter()
        .map(|request| request.headers.contains_key("x-aggregation"))
        .collect();
    assert_eq!(asked, vec![false, false, false, false, false, true]);
}

/// A custom facilitator receives the query's flag in its request options
/// (`:1873`), and its own rejection is neutral too.
#[tokio::test]
async fn a_custom_facilitator_receives_the_whole_beef_flag_1070() {
    struct Recording {
        seen: Mutex<Vec<bool>>,
    }
    #[async_trait(?Send)]
    impl OverlayLookupFacilitator for Recording {
        async fn lookup(
            &self,
            _: &str,
            _: &LookupQuestion,
            _: Option<u64>,
        ) -> bsv_rs::Result<LookupAnswer> {
            panic!("the resolver asks through lookup_bounded")
        }
        async fn lookup_bounded(
            &self,
            _: &str,
            _: &LookupQuestion,
            _: Option<&RawValue>,
            _: Option<u64>,
            options: &LookupRequestOptions,
        ) -> bsv_rs::Result<LookupAnswer> {
            self.seen.lock().unwrap().push(options.whole_beef);
            Err(Error::OverlayLookupRejected(
                "rejected by its own rule".into(),
            ))
        }
    }
    let recording = Arc::new(Recording {
        seen: Mutex::new(Vec::new()),
    });
    let service = "ls_whole_beef_custom_1070";
    let host = "https://whole-beef-custom-1070.invalid";
    let resolver = LookupResolver::new(
        LookupResolverConfig::default()
            .with_facilitator(Some(recording.clone()))
            .with_slap_trackers(Some(vec![]))
            .with_host_overrides(Some(HashMap::from([(
                service.to_string(),
                vec![host.into()],
            )]))),
    );
    let whole = LookupQueryOptions::default().with_whole_beef(true);
    for _ in 0..4 {
        let read = outputs(
            resolver
                .query_with_options(&question(service), None, &whole)
                .await,
        );
        assert!(read.is_empty());
    }
    outputs(resolver.query(&question(service), None).await);
    outputs(
        resolver
            .query_with_options(&question(service), None, &LookupQueryOptions::default())
            .await,
    );
    assert_eq!(
        *recording.seen.lock().unwrap(),
        vec![true, true, true, true, false, false]
    );
    assert!(get_overlay_host_reputation_tracker()
        .snapshot(host)
        .is_none());
}

/// `validateSTEAK(value, topics)` public (`SHIPBroadcaster.ts:239-276`):
/// each refusal in the reference's words, the empty STEAK and the bounds
/// passing.
#[test]
fn validate_steak_is_public_and_judges_as_the_broadcaster_does_1070() {
    let topics = |names: &[&str]| names.iter().map(|n| n.to_string()).collect::<Vec<_>>();
    let steak = |entries: Vec<(&str, AdmittanceInstructions)>| -> Steak {
        entries
            .into_iter()
            .map(|(t, i)| (t.to_string(), i))
            .collect()
    };
    let admit = |indexes: Vec<u32>| AdmittanceInstructions {
        outputs_to_admit: indexes,
        ..Default::default()
    };
    let refused = |s: &Steak, t: &[String]| validate_steak(s, t).unwrap_err().to_string();

    assert_eq!(validate_steak(&Steak::new(), &topics(&["tm_a"])), Ok(()));
    assert_eq!(
        validate_steak(
            &steak(vec![
                ("tm_a", admit((0..4096).collect())),
                ("tm_b", admit(vec![]))
            ]),
            &topics(&["tm_a", "tm_b"])
        ),
        Ok(())
    );
    assert_eq!(
        refused(&steak(vec![("tm_c", admit(vec![0]))]), &topics(&["tm_a"])),
        "overlay error: SHIP response acknowledged an unexpected topic."
    );
    let many: Vec<String> = (0..65).map(|i| format!("tm_{i}")).collect();
    let all: Steak = many
        .iter()
        .map(|t| (t.clone(), AdmittanceInstructions::default()))
        .collect();
    assert_eq!(
        refused(&all, &many),
        "overlay error: SHIP response contains too many topics."
    );
    assert_eq!(
        refused(
            &steak(vec![("tm_a", admit((0..4097).collect()))]),
            &topics(&["tm_a"])
        ),
        "overlay error: SHIP outputsToAdmit is invalid."
    );
    assert_eq!(
        refused(
            &steak(vec![(
                "tm_a",
                AdmittanceInstructions {
                    coins_to_retain: vec![1, 1],
                    ..Default::default()
                }
            )]),
            &topics(&["tm_a"])
        ),
        "overlay error: SHIP coinsToRetain is invalid."
    );
    assert_eq!(
        refused(
            &steak(vec![(
                "tm_a",
                AdmittanceInstructions {
                    coins_removed: Some(vec![2, 2]),
                    ..Default::default()
                }
            )]),
            &topics(&["tm_a"])
        ),
        "overlay error: SHIP coinsRemoved is invalid."
    );
}

/// `:875-893` before the body is read: under a response bound of 4 bytes
/// the binary answer to a whole-BEEF lookup is the rejection, never the
/// bound's limit, and nothing is charged to the request's budget; the
/// same answer under the default options reaches the bound.
#[tokio::test]
async fn a_binary_answer_past_the_response_bound_is_a_rejection_not_a_limit_1070() {
    let (beef, txid) = whole_beef();
    let server = host(binary_answer(&txid, &beef), "application/octet-stream").await;
    let facilitator = HttpsOverlayLookupFacilitator::new(true);
    let budget = LookupByteBudget::new(1 << 20);
    let mut whole = LookupRequestOptions::default().with_whole_beef(true);
    whole.max_response_bytes = 4;
    whole.budget = Some(budget.clone());
    assert_eq!(
        facilitator
            .lookup_bounded(&server.uri(), &question("ls_test"), None, None, &whole)
            .await
            .unwrap_err(),
        Error::OverlayLookupRejected(REJECTED.into())
    );
    assert_eq!(budget.received(), 0, "no byte of the body read");
    let mut plain = LookupRequestOptions::default();
    plain.max_response_bytes = 4;
    assert_eq!(
        facilitator
            .lookup_bounded(&server.uri(), &question("ls_test"), None, None, &plain)
            .await
            .unwrap_err(),
        Error::OverlayResourceLimit("maxResponseBytes".into())
    );
}

/// SLAP discovery is unaffected by the query's flag: the tracker is asked
/// with `X-Aggregation: yes` under a whole-BEEF query too.
#[tokio::test]
async fn a_whole_beef_query_asks_its_slap_tracker_with_aggregation_1070() {
    let tracker = host(
        serde_json::to_vec(&serde_json::json!({ "type": "output-list", "outputs": [] })).unwrap(),
        "application/json",
    )
    .await;
    let resolver = LookupResolver::new(
        LookupResolverConfig::default()
            .with_facilitator(Some(Arc::new(HttpsOverlayLookupFacilitator::new(true))))
            .with_slap_trackers(Some(vec![tracker.uri()])),
    );
    let whole = LookupQueryOptions::default().with_whole_beef(true);
    let _ = resolver
        .query_with_options(&question("ls_whole_beef_slap_1070"), None, &whole)
        .await;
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

/// A tracker's rejection of the request's form is neutral too, as the
/// reference's tracked call keeps a semantic rejection out of the tracker
/// (`throwTrackedLookupFailure`, `:2494`; the SLAP question through
/// `lookupHostWithTracking`, `:2052`): four in a row leave no record.
#[tokio::test]
async fn a_trackers_rejection_is_neutral_too_1070() {
    struct Rejecting;
    #[async_trait(?Send)]
    impl OverlayLookupFacilitator for Rejecting {
        async fn lookup(
            &self,
            _: &str,
            _: &LookupQuestion,
            _: Option<u64>,
        ) -> bsv_rs::Result<LookupAnswer> {
            panic!("the resolver asks through lookup_bounded")
        }
        async fn lookup_bounded(
            &self,
            _: &str,
            question: &LookupQuestion,
            _: Option<&RawValue>,
            _: Option<u64>,
            _: &LookupRequestOptions,
        ) -> bsv_rs::Result<LookupAnswer> {
            assert_eq!(question.service, "ls_slap");
            Err(Error::OverlayLookupRejected(
                "rejected by its own rule".into(),
            ))
        }
    }
    let tracker = "https://whole-beef-tracker-1070.invalid";
    let resolver = LookupResolver::new(
        LookupResolverConfig::default()
            .with_facilitator(Some(Arc::new(Rejecting)))
            .with_slap_trackers(Some(vec![tracker.into()])),
    );
    for _ in 0..4 {
        assert_eq!(
            resolver
                .find_competent_hosts("ls_whole_beef_tracker_1070")
                .await
                .unwrap(),
            Vec::<String>::new()
        );
    }
    assert!(
        get_overlay_host_reputation_tracker()
            .snapshot(tracker)
            .is_none(),
        "a rejecting tracker must leave no record: {:?}",
        get_overlay_host_reputation_tracker().snapshot(tracker)
    );
}
