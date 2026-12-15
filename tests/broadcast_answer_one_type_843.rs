//! The broadcast answer is one type, and its transaction id is a `Txid`
//! (#843: the decisions of 2026-11-15 and 2026-11-17 recorded there).
//!
//! `IdentityClient::publicly_reveal_attributes` and the registry client's
//! three doors (`register_definition`, `revoke_own_registry_entry`,
//! `update_definition`) return `Result<transaction::BroadcastResult>`: the
//! overlay broadcaster's own answer. A failure the overlay answers is a
//! returned value, `Ok(Err(failure))`, carrying the broadcaster's code, as it
//! is at the reference's doors, which return
//! `BroadcastResponse | BroadcastFailure` (`ts-stack@edf6e03`
//! `identity/IdentityClient.ts:416-419,532-535`,
//! `registry/RegistryClient.ts:308,343-352`, `:521-523,570-579`,
//! `:589-592,669-677`; the same lines at `57c5f130`), and at go-sdk@2ca481c's
//! (`identity/client.go:68-72,212-213`, `registry/methods.go:19,118-122`,
//! `:344,486`, `registry/interfaces.go:147-157`). Until #843 the identity
//! door returned an enum of its own and the registry doors three structs of
//! their own, each over a success and a failure record of the module's.
//!
//! `BroadcastResponse.txid` is a `Txid` and `BroadcastFailure.txid` an
//! `Option<Txid>`: both are the submitted transaction's own id. A service's
//! answer whose `txid` is not 64 hex digits is judged as each broadcaster
//! judged it before the type (the reference's lines beside each test):
//! WhatsOnChain and ARC refuse it as `ERR_TXID_MISMATCH`, Teranode keeps its
//! success; no answer carries another id, a zero id or a panic.
//!
//! Nothing is dialled but a `wiremock` server on an ephemeral port; the
//! overlay's hosts are a scripted facilitator's.
#![cfg(all(
    feature = "identity",
    feature = "registry",
    feature = "kvstore",
    feature = "http"
))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

#[path = "support/identity_reveal_wallet.rs"]
mod identity_reveal_wallet;
#[path = "support/registry_token_fields_543.rs"]
mod token_fields;

use bsv_rs::identity::{IdentityClient, IdentityClientConfig};
use bsv_rs::overlay::{
    AdmittanceInstructions, LookupAnswer, LookupQuestion, LookupResolver, LookupResolverConfig,
    NetworkPreset, OverlayBroadcastFacilitator, OverlayLookupFacilitator, Steak, TaggedBEEF,
};
use bsv_rs::primitives::from_hex;
use bsv_rs::registry::{
    BasketDefinitionData, RegistryClient, RegistryClientConfig, RegistryRecord, TokenData,
};
#[allow(deprecated)] // ARC's wire stays pinned while the type is deprecated (#350)
use bsv_rs::transaction::ArcBroadcaster;
use bsv_rs::transaction::{
    Beef, BroadcastFailure, BroadcastResponse, BroadcastResult, Broadcaster, TeranodeBroadcaster,
    Transaction, TransactionOutput, Txid, WhatsOnChainBroadcaster, WocBroadcastNetwork,
};
use bsv_rs::wallet::{SignActionResult, SignableTransaction, WalletCertificate};
use identity_reveal_wallet::Counting;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

// ---------------------------------------------------------------------------
// The overlay's doubles
// ---------------------------------------------------------------------------

/// A broadcast facilitator that admits output 0 on every topic sent, or
/// refuses, and keeps the id of each transaction it was sent.
#[derive(Clone, Default)]
struct Ship {
    refuse: bool,
    sent: Arc<Mutex<Vec<Txid>>>,
}

#[async_trait::async_trait]
impl OverlayBroadcastFacilitator for Ship {
    async fn send(&self, _url: &str, tagged: &TaggedBEEF) -> bsv_rs::Result<Steak> {
        let tx = Transaction::from_beef(&tagged.beef, None).unwrap();
        self.sent.lock().unwrap().push(tx.txid());
        if self.refuse {
            return Err(bsv_rs::Error::OverlayError("the host refuses".into()));
        }
        Ok(tagged
            .topics
            .iter()
            .map(|topic| {
                (
                    topic.clone(),
                    AdmittanceInstructions {
                        outputs_to_admit: vec![0],
                        coins_to_retain: vec![],
                        coins_removed: None,
                    },
                )
            })
            .collect())
    }
}

/// A lookup facilitator answering every question with no output.
struct NoHost;

#[async_trait::async_trait]
impl OverlayLookupFacilitator for NoHost {
    async fn lookup(
        &self,
        _url: &str,
        _question: &LookupQuestion,
        _timeout_ms: Option<u64>,
    ) -> bsv_rs::Result<LookupAnswer> {
        Ok(LookupAnswer::OutputList { outputs: vec![] })
    }
}

/// A resolver whose `ls_ship` is one `.invalid` host of [`NoHost`]: no host
/// is interested in any topic, so a broadcast through it is refused by the
/// broadcaster itself, `ERR_NO_HOSTS_INTERESTED`, with nothing sent.
fn no_interested_host(name: &str) -> Arc<LookupResolver> {
    Arc::new(
        LookupResolver::new(
            LookupResolverConfig::default()
                .with_facilitator(Some(Arc::new(NoHost)))
                .with_slap_trackers(Some(vec![]))
                .with_host_overrides(Some(HashMap::from([(
                    "ls_ship".to_string(),
                    vec![format!("https://{name}.one-type-843.invalid")],
                )]))),
        )
        .expect("a resolver"),
    )
}

// ---------------------------------------------------------------------------
// The identity door
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct RevealVector {
    certificate: WalletCertificate,
    witnesses: Vec<RevealWitness>,
}

#[derive(Deserialize)]
struct RevealWitness {
    fields_to_reveal: Vec<String>,
    keyring: indexmap::IndexMap<String, String>,
}

fn reveal_vector() -> RevealVector {
    serde_json::from_str(include_str!(
        "vectors/identity_reveal_create_action_315.json"
    ))
    .unwrap()
}

/// The subject's wallet (the scalar 9) answering createAction with a
/// finished transaction, under a client of the local preset whose broadcasts
/// go to `ship`: the reveal reaches its broadcast and no host is dialled.
fn revealing(ship: &Ship) -> (IdentityClient<Counting>, RevealVector) {
    let v = reveal_vector();
    let mut wallet = Counting::of_scalar(9);
    wallet.keyring = Some(v.witnesses[0].keyring.clone().into_iter().collect());
    *wallet.create_finished.lock().unwrap() = true;
    let config = IdentityClientConfig::default().with_network(NetworkPreset::Local);
    let client =
        IdentityClient::new(wallet, config).with_broadcast_facilitator(Arc::new(ship.clone()));
    (client, v)
}

#[tokio::test]
async fn the_reveal_door_returns_the_broadcasters_response_843() {
    let ship = Ship::default();
    let (client, v) = revealing(&ship);
    let answer: BroadcastResult = client
        .publicly_reveal_attributes(
            v.certificate.clone(),
            v.witnesses[0].fields_to_reveal.clone(),
        )
        .await
        .expect("the reveal reaches its broadcast");
    let response: BroadcastResponse = answer.expect("the overlay took the broadcast");
    let sent = ship.sent.lock().unwrap().clone();
    assert_eq!(sent.len(), 1);
    // The id is the broadcast transaction's own, as a value.
    let id: Txid = response.txid;
    assert_eq!(id, sent[0]);
    assert_eq!(response.message, "Sent to 1 Overlay Services host.");
}

#[tokio::test]
async fn a_reveal_the_overlay_refuses_is_a_returned_failure_843() {
    let ship = Ship {
        refuse: true,
        ..Default::default()
    };
    let (client, v) = revealing(&ship);
    let answer = client
        .publicly_reveal_attributes(
            v.certificate.clone(),
            v.witnesses[0].fields_to_reveal.clone(),
        )
        .await
        .expect("a refused broadcast is no thrown error");
    let failure: BroadcastFailure = answer.expect_err("the overlay refused the broadcast");
    // The broadcaster's own code and the submitted transaction's id, which
    // the identity module's record did not carry.
    assert_eq!(failure.code, "ERR_ALL_HOSTS_REJECTED");
    let sent = ship.sent.lock().unwrap().clone();
    assert_eq!(failure.txid, Some(sent[0]));
}

#[tokio::test]
async fn the_simple_reveal_door_answers_a_txid_843() {
    let ship = Ship::default();
    let (client, v) = revealing(&ship);
    let id: Txid = client
        .publicly_reveal_attributes_simple(
            v.certificate.clone(),
            v.witnesses[0].fields_to_reveal.clone(),
        )
        .await
        .unwrap();
    assert_eq!(id, ship.sent.lock().unwrap()[0]);

    let refusing = Ship {
        refuse: true,
        ..Default::default()
    };
    let (client, v) = revealing(&refusing);
    let refused = client
        .publicly_reveal_attributes_simple(
            v.certificate.clone(),
            v.witnesses[0].fields_to_reveal.clone(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(&refused, bsv_rs::Error::IdentityError(words) if words.starts_with("Broadcast failed: ")),
        "{refused:?}"
    );
}

// ---------------------------------------------------------------------------
// The registry's three doors
// ---------------------------------------------------------------------------

fn unlocking_vector() -> Value {
    serde_json::from_str(include_str!("vectors/registry_unlocking_548.json")).unwrap()
}

/// The record the reference was given for `case` (#548's vector).
fn record(case: &Value, operator: &str) -> RegistryRecord {
    let mut definition = token_fields::definition(case);
    definition.set_registry_operator(operator.to_string());
    let source = Transaction::from_hex(case["source_tx"].as_str().unwrap()).unwrap();
    let mut beef = Beef::new();
    beef.merge_transaction(source);
    let token = TokenData::with_beef(
        case["txid"].as_str().unwrap().parse().unwrap(),
        0,
        1,
        case["locking_script"].as_str().unwrap().to_string(),
        beef.to_binary().expect("the BEEF is writable").into(),
    );
    RegistryRecord::new(definition, token)
}

/// The broadcaster refused the transaction itself: no host is interested.
fn assert_no_host(answer: bsv_rs::Result<BroadcastResult>, what: &str) -> BroadcastFailure {
    let failure = answer
        .unwrap_or_else(|error| panic!("{what}: a refused broadcast was thrown: {error:?}"))
        .expect_err(what);
    assert_eq!(failure.code, "ERR_NO_HOSTS_INTERESTED", "{what}");
    failure
}

#[tokio::test]
async fn a_registration_the_overlay_refuses_is_a_returned_failure_843() {
    let wallet = Counting::of_scalar(9);
    *wallet.create_finished.lock().unwrap() = true;
    let client = RegistryClient::new(
        wallet,
        RegistryClientConfig::new().with_resolver(no_interested_host("register")),
    );
    let answer: bsv_rs::Result<BroadcastResult> = client
        .register_definition(BasketDefinitionData::new("basket843", "Basket 843").into())
        .await;
    let failure = assert_no_host(answer, "register");
    let _: Option<Txid> = failure.txid;
    assert!(failure.txid.is_some(), "the failure names the transaction");
}

#[tokio::test]
async fn a_revocation_and_an_update_the_overlay_refuses_are_returned_failures_843() {
    let vector = unlocking_vector();
    let operator = vector["operator"].as_str().unwrap();
    for case in vector["cases"].as_array().unwrap() {
        let name = format!("{} {}", case["definition_type"], case["operation"]);
        let signable = from_hex(case["signable_tx"].as_str().unwrap()).unwrap();
        let mut wallet = Counting::of_scalar(9);
        wallet.signable = Some(SignableTransaction {
            tx: signable.clone(),
            reference: vec![0x52; 8],
        });
        // signAction answers the transaction, so the door reaches its broadcast.
        wallet
            .sign_answers
            .lock()
            .unwrap()
            .push_back(Ok(SignActionResult {
                txid: None,
                tx: Some(signable.clone()),
                send_with_results: None,
            }));
        let client = RegistryClient::new(
            wallet,
            RegistryClientConfig::new().with_resolver(no_interested_host("spend")),
        );
        let record = record(case, operator);
        let answer: bsv_rs::Result<BroadcastResult> =
            if case["operation"].as_str().unwrap() == "revoke" {
                client.revoke_own_registry_entry(&record).await
            } else {
                let updated = json!({
                    "definition_type": case["definition_type"],
                    "definition": case["updated"],
                });
                client
                    .update_definition(&record, token_fields::definition(&updated))
                    .await
            };
        let failure = assert_no_host(answer, &name);
        let broadcast = Transaction::from_beef(&signable, None).unwrap();
        assert_eq!(failure.txid, Some(broadcast.txid()), "{name}");
    }
}

/// A signed transaction that is no BEEF is an error, as the reference's
/// `Transaction.fromAtomicBEEF` throws and go-sdk returns its error
/// (`registry/methods.go:480-483`); until #843 it was answered as a success
/// naming the txid `signed`, a text no `Txid` holds.
#[tokio::test]
async fn a_signed_transaction_that_is_no_beef_is_an_error_843() {
    let vector = unlocking_vector();
    let operator = vector["operator"].as_str().unwrap();
    let case = vector["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["operation"] == "revoke")
        .unwrap();
    let mut wallet = Counting::of_scalar(9);
    wallet.signable = Some(SignableTransaction {
        tx: from_hex(case["signable_tx"].as_str().unwrap()).unwrap(),
        reference: vec![0x52; 8],
    });
    wallet
        .sign_answers
        .lock()
        .unwrap()
        .push_back(Ok(SignActionResult {
            txid: None,
            tx: Some(vec![0xde, 0xad]),
            send_with_results: None,
        }));
    let client = RegistryClient::new(
        wallet,
        RegistryClientConfig::new().with_resolver(no_interested_host("no-beef")),
    );
    let answer = client
        .revoke_own_registry_entry(&record(case, operator))
        .await;
    assert!(
        matches!(&answer, Err(bsv_rs::Error::RegistryError(words)) if words.starts_with("Failed to read the ")),
        "{answer:?}"
    );
}

// ---------------------------------------------------------------------------
// A host's answer whose txid is not 64 hex digits, per broadcaster
// ---------------------------------------------------------------------------

/// The Go SDK vector transaction `tests/broadcaster_http_tests.rs` uses.
const TEST_TX_HEX: &str = "0100000001a9b0c5a2437042e5d0c6288fad6abc2ef8725adb6fef5f1bab21b2124cfb7cf6dc9300006a47304402204c3f88aadc90a3f29669bba5c4369a2eebc10439e857a14e169d19626243ffd802205443013b187a5c7f23e2d5dd82bc4ea9a79d138a3dc6cae6e6ef68874bd23a42412103fd290068ae945c23a06775de8422ceb6010aaebab40b78e01a0af3f1322fa861ffffffff010000000000000000b1006a0963657274696861736822314c6d763150594d70387339594a556e374d3948565473446b64626155386b514e4a4032356163343531383766613035616532626436346562323632386666336432666636646338313665383335376364616366343765663862396331656433663531403064383963343363343636303262643865313831376530393137313736343134353938373337623161663865363939343930646364653462343937656338643300000000";

/// The vector transaction with a source on its input, so that Teranode's
/// Extended Format serializes it.
fn transaction() -> Transaction {
    let mut tx = Transaction::from_hex(TEST_TX_HEX).unwrap();
    let mut source = Transaction::new();
    for _ in 0..=tx.inputs()[0].source_output_index {
        source
            .add_output(TransactionOutput::new(
                1_000_000,
                bsv_rs::script::LockingScript::from_hex(
                    "76a914000000000000000000000000000000000000000088ac",
                )
                .unwrap(),
            ))
            .unwrap();
    }
    tx.inputs_mut()[0].source_transaction = Some(Box::new(source));
    tx
}

/// Texts that are no transaction id: not hex, 63 and 65 digits, empty-ish.
fn no_txids() -> Vec<String> {
    let id = transaction().id();
    vec![
        "zz".to_string(),
        id[..63].to_string(),
        format!("{id}0"),
        format!("{}zz", &id[..62]),
        format!(" {id}x"),
    ]
}

async fn served(route: &str, answer: ResponseTemplate) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(route))
        .respond_with(answer)
        .mount(&server)
        .await;
    server
}

async fn whatsonchain(body: &str) -> BroadcastResult {
    let server = served(
        "/v1/bsv/main/tx/raw",
        ResponseTemplate::new(200).set_body_string(body),
    )
    .await;
    WhatsOnChainBroadcaster::with_base_url(&server.uri(), WocBroadcastNetwork::Mainnet, None)
        .broadcast(&transaction())
        .await
}

#[allow(deprecated)] // ARC's wire (#350)
async fn arc(body: Value) -> BroadcastResult {
    let server = served("/v1/tx", ResponseTemplate::new(200).set_body_json(body)).await;
    ArcBroadcaster::new(&server.uri(), None)
        .unwrap()
        .broadcast(&transaction())
        .await
}

async fn teranode(body: Value) -> BroadcastResult {
    let server = served("/v1/tx", ResponseTemplate::new(200).set_body_json(body)).await;
    TeranodeBroadcaster::new(&server.uri(), None)
        .unwrap()
        .broadcast(&transaction())
        .await
}

/// The mismatch each broadcaster answered before the type, the submitted id
/// carried as a value.
fn assert_mismatch(answer: BroadcastResult, what: &str) {
    let failure = answer.expect_err(what);
    assert_eq!(failure.code, "ERR_TXID_MISMATCH", "{what}");
    assert_eq!(failure.txid, Some(transaction().txid()), "{what}");
}

/// WhatsOnChain names the txid it accepted in its body: a body that is not
/// the submitted id is `ERR_TXID_MISMATCH` (`acknowledged.rs`; the
/// reference's, `WhatsOnChainBroadcaster.ts:59-76` at `ts-stack@57c5f130`,
/// whose success carries the submitted id, `:76`); the id in either case, or
/// no body (this crate's reading; the reference refuses an empty body), is the
/// submitted transaction's id.
#[tokio::test]
async fn whatsonchain_refuses_a_body_that_is_no_txid_and_answers_the_submitted_id_843() {
    for text in no_txids() {
        assert_mismatch(whatsonchain(&text).await, &text);
    }
    assert_mismatch(whatsonchain(&"11".repeat(32)).await, "another id");
    let id = transaction().txid();
    for body in [
        id.to_string(),
        id.to_string().to_ascii_uppercase(),
        format!("\"{id}\""),
        String::new(),
    ] {
        let response = whatsonchain(&body).await.expect(&body);
        assert_eq!(response.txid, id, "{body}");
        assert!(!response.txid.is_null());
    }
}

/// ARC's `txid` member under an accepted word: text that is no txid is
/// `ERR_TXID_MISMATCH` (`acknowledged.rs`; `ARC.ts:106-116` at
/// `ts-stack@57c5f130`, its success carrying the submitted id, `:120`), an
/// absent one the submitted id here; `competing_txs`
/// stays text, as the service wrote them.
#[tokio::test]
async fn arc_refuses_a_txid_member_that_is_no_txid_and_keeps_competing_txs_text_843() {
    for text in no_txids() {
        let body = json!({ "txid": text, "txStatus": "SEEN_ON_NETWORK" });
        assert_mismatch(arc(body).await, &text);
    }
    let id = transaction().txid();
    let competing = "22".repeat(32);
    let response = arc(json!({
        "txStatus": "SEEN_ON_NETWORK",
        "competingTxs": [competing],
    }))
    .await
    .expect("no txid named: the submitted id");
    assert_eq!(response.txid, id);
    let texts: &Vec<String> = response.competing_txs.as_ref().unwrap();
    assert_eq!(texts, &vec![competing]);

    let upper = id.to_string().to_ascii_uppercase();
    let response = arc(json!({ "txid": upper, "txStatus": "MINED" }))
        .await
        .expect("the submitted id in upper case");
    assert_eq!(response.txid, id);
}

/// Teranode's ARC-style 2xx body: a malformed echoed `txid` keeps the
/// success, as the reference keeps it (`Teranode.ts:107-115` at
/// `ts-stack@57c5f130` reads a mismatch only from a well-formed id), and the
/// success carries the submitted transaction's id, never the text, a zero id
/// or a panic; a well-formed other id is `ERR_TXID_MISMATCH`, as before.
#[tokio::test]
async fn teranode_keeps_its_success_under_a_txid_member_that_is_no_txid_843() {
    let id = transaction().txid();
    for text in no_txids() {
        let body = json!({ "txid": text, "txStatus": "SEEN_ON_NETWORK" });
        let response = teranode(body).await.expect(&text);
        assert_eq!(response.txid, id, "{text}");
        assert!(!response.txid.is_null(), "{text}");
    }
    let other = teranode(json!({ "txid": "11".repeat(32), "txStatus": "SEEN_ON_NETWORK" }))
        .await
        .expect_err("another transaction's id");
    assert_eq!(other.code, "ERR_TXID_MISMATCH");
    assert_eq!(other.txid, None);

    let rejected = teranode(json!({ "txid": "zz", "txStatus": "REJECTED" }))
        .await
        .expect_err("a rejection");
    assert_eq!(rejected.code, "REJECTED");
    assert_eq!(rejected.txid, Some(id));
}

// ---------------------------------------------------------------------------
// The migration forms, compiled
// ---------------------------------------------------------------------------

/// Each `Migration:` line of the CHANGELOG entry, as code.
#[test]
fn the_migration_forms_compile_843() {
    let tx = transaction();
    let id: Txid = tx.txid();

    // `BroadcastResponse::success(tx.id(), ..)` becomes `tx.txid()`; a text
    // enters through `parse`.
    let response = BroadcastResponse::success(id, "ok".to_string());
    let with_competing =
        BroadcastResponse::success_with_competing(id, "ok".to_string(), vec!["22".repeat(32)]);
    assert_eq!(response.txid, with_competing.txid);
    let parsed: Txid = tx.id().parse().unwrap();
    assert_eq!(parsed, id);
    // The text of an answer's id: `to_string()`; a comparison with text
    // needs none.
    assert_eq!(response.txid.to_string(), tx.id());
    assert_eq!(response.txid, tx.id());
    let failure = BroadcastFailure::with_txid("CODE".to_string(), id, "words".to_string());
    assert_eq!(failure.txid.map(|id| id.to_string()), Some(tx.id()));

    // `match result { Success(s) => .., Failure(f) => .. }` becomes a match
    // on the `Result`; `is_success()` is `is_ok()`, `txid()` is
    // `as_ref().ok().map(|r| r.txid)`, `into_result()` is the value itself.
    let answer: BroadcastResult = Ok(response);
    assert!(answer.is_ok());
    assert_eq!(answer.as_ref().ok().map(|r| r.txid), Some(id));
    match answer {
        Ok(success) => assert_eq!(success.message, "ok"),
        Err(failure) => panic!("{}", failure.description),
    }
    // A registry result's `success` and `failure` are `.ok()` and `.err()`.
    let refused: BroadcastResult = Err(failure);
    assert!(refused.as_ref().ok().is_none());
    assert_eq!(refused.err().map(|f| f.code), Some("CODE".to_string()));
}
