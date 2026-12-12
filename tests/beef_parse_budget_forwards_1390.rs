//! Every forward of a door's configured [`BeefParseBudget`] that no other test
//! held (bsv-rs#1390): each test here drives a public door twice over one
//! disproportionate bundle, built by this crate's own writers, once under an
//! unbounded budget and once under a budget below the bundle's per-element
//! overhead, and asserts the two answers differ as the budget decides. Each
//! is RED with its forward alone reverted to an unbounded budget.
//!
//! The doors: the identity client's two lookup parsers, the double-spend
//! retry of the global key-value store's `set` and `remove` and of the
//! identity revocation, the HTTPS lookup facilitator's binary answer and the
//! resolver's default facilitator, the HTTP JSON wallet's review answer on
//! `createAction` and `internalizeAction`, and the registry client's
//! management doors. Every lookup is answered in process or by a loopback
//! host on a port the kernel picks (`support/parse_budget_forwards_1390.rs`);
//! no test depends on the network being present or absent.
#![cfg(all(feature = "full", feature = "http"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use std::sync::Arc;

use bsv_rs::transaction::{BeefParseBudget, Txid};
use bsv_rs::Error;

#[path = "support/parse_budget_forwards_1390.rs"]
mod harness;
#[path = "support/identity_reveal_wallet.rs"]
mod identity_reveal_wallet;
#[path = "support/kvstore_retry_340.rs"]
mod kvstore_retry_340;

use harness::{disproportionate, is_decline, low, op_true};
use identity_reveal_wallet::Counting;

/// A double-spend review whose competing BEEF is `beef`, naming `named`.
fn review(beef: Vec<u8>, named: Txid) -> Error {
    use bsv_rs::wallet::{ReviewActionResult, ReviewActionResultStatus, ReviewActionsRefusal};
    Error::WalletReviewActions(Box::new(ReviewActionsRefusal::new(vec![
        ReviewActionResult {
            txid: Some(Txid::from_display_bytes([0x22; 32])),
            status: ReviewActionResultStatus::DoubleSpend,
            competing_txs: Some(vec![named]),
            competing_beef: Some(beef),
        },
    ])))
}

// ===========================================================================
// The identity client's two lookup parsers
// ===========================================================================

mod identity_lookup {
    use super::*;
    use bsv_rs::identity::{IdentityClient, IdentityClientConfig, IdentityQuery};
    use bsv_rs::overlay::NetworkPreset;
    use bsv_rs::primitives::PrivateKey;
    use bsv_rs::wallet::ProtoWallet;

    fn subject_key() -> String {
        PrivateKey::from_hex(&"07".repeat(32))
            .unwrap()
            .public_key()
            .to_hex()
    }

    fn client(budget: BeefParseBudget) -> IdentityClient<ProtoWallet> {
        let (_, beef) = disproportionate(op_true());
        IdentityClient::with_resolver(
            ProtoWallet::new(None),
            IdentityClientConfig::default()
                .with_network(NetworkPreset::Mainnet)
                .with_beef_parse_budget(budget),
            Arc::new(harness::resolver_answering(
                "ls_identity",
                harness::one_output(beef, 0),
            )),
        )
    }

    /// `query` reads each output through `parse_output_to_certificate`, which
    /// hands the client's configured budget to the evidence read: under a
    /// budget below the output's overhead the read declines and the call
    /// answers the decline, where under an unbounded budget the output is
    /// read and skipped as no revelation. RED if the parser passes an
    /// unbounded budget.
    #[tokio::test]
    async fn the_certificate_parser_reads_under_the_configured_budget_1390() {
        let question = || IdentityQuery::by_identity_key(subject_key());
        let open = client(BeefParseBudget::unbounded()).query(question()).await;
        assert!(
            matches!(&open, Ok(found) if found.is_empty()),
            "an unbounded budget reads the output and skips it: {open:?}"
        );
        let declined = client(low()).query(question()).await;
        assert!(
            declined.as_ref().is_err_and(is_decline),
            "a budget below the output's overhead declines the read: {declined:?}"
        );
    }

    /// `discover_certificates` reads each output through
    /// `parse_output_to_verifiable_certificate`, as the test above says for
    /// the other parser.
    #[tokio::test]
    async fn the_verifiable_certificate_parser_reads_under_the_configured_budget_1390() {
        let open = client(BeefParseBudget::unbounded())
            .discover_certificates(&subject_key())
            .await;
        assert!(
            matches!(&open, Ok(found) if found.is_empty()),
            "an unbounded budget reads the output and skips it: {open:?}"
        );
        let declined = client(low()).discover_certificates(&subject_key()).await;
        assert!(
            declined.as_ref().is_err_and(is_decline),
            "a budget below the output's overhead declines the read: {declined:?}"
        );
    }
}

// ===========================================================================
// The double-spend retry's competing evidence
// ===========================================================================

mod retry {
    use super::*;
    use bsv_rs::kvstore::KVStoreConfig;

    /// The global store's `name` run (`set` or `remove`) under `budget`, its
    /// wallet answering the first signAction with a double spend whose
    /// competing BEEF is disproportionate: the answer and the transactions
    /// the store sent.
    async fn run(name: &str, budget: BeefParseBudget) -> (bsv_rs::Result<()>, usize) {
        let h = kvstore_retry_340::setup_with(
            name,
            KVStoreConfig::default().with_beef_parse_budget(budget),
        );
        let (competing, beef) = disproportionate(op_true());
        {
            let mut answers = h.wallet.sign_answers.lock().unwrap();
            answers.pop_front();
            answers.push_front(Err(review(beef, competing.id().parse().unwrap())));
        }
        let result = h.run().await;
        let sent = h.sent.lock().unwrap().len();
        (result, sent)
    }

    async fn the_budget_decides(name: &str) {
        let (open, sent) = run(name, BeefParseBudget::unbounded()).await;
        assert!(
            !open.as_ref().is_err_and(is_decline) && sent > 0,
            "an unbounded budget reads the competing BEEF and synchronizes it: {open:?}"
        );
        let (declined, sent) = run(name, low()).await;
        assert!(
            declined.as_ref().is_err_and(is_decline),
            "a budget below the competing BEEF's overhead declines it: {declined:?}"
        );
        assert_eq!(sent, 0, "nothing is synchronized after the decline");
    }

    /// `GlobalKVStore::set` hands its configured budget to the retry's
    /// competing evidence read. RED if `set_internal` passes an unbounded
    /// budget.
    #[tokio::test]
    async fn the_global_set_retry_reads_under_the_configured_budget_1390() {
        the_budget_decides("global_set_once").await;
    }

    /// `GlobalKVStore::remove` hands its configured budget to the retry's
    /// competing evidence read. RED if `remove` passes an unbounded budget.
    #[tokio::test]
    async fn the_global_remove_retry_reads_under_the_configured_budget_1390() {
        the_budget_decides("global_remove_once").await;
    }

    /// The identity revocation hands its configured budget to the retry's
    /// competing evidence read: a double spend whose competing BEEF is
    /// disproportionate is declined under a budget below its overhead, and
    /// read under an unbounded one (then refused, as it names a transaction
    /// the BEEF does not hold, before anything is broadcast). RED if the
    /// revocation passes an unbounded budget.
    #[tokio::test]
    async fn the_identity_revocation_retry_reads_under_the_configured_budget_1390() {
        use bsv_rs::identity::{IdentityClient, IdentityClientConfig};
        use bsv_rs::overlay::NetworkPreset;
        use bsv_rs::primitives::from_hex;
        use bsv_rs::wallet::SignableTransaction;

        let vector: serde_json::Value =
            serde_json::from_str(include_str!("vectors/identity_revocation_checks_327.json"))
                .unwrap();
        let serial = vector["serial_number"].as_str().unwrap().to_string();
        let single = from_hex(vector["lookups"]["single"].as_str().unwrap()).unwrap();
        let run = vector["runs"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["name"] == "double_spend_then_accepted")
            .unwrap();
        let signable = from_hex(run["signable_tx"].as_str().unwrap()).unwrap();
        let (_, competing) = disproportionate(op_true());

        let revoke = |budget: BeefParseBudget| {
            let mut wallet = Counting::of_scalar(9);
            wallet.signable = Some(SignableTransaction {
                tx: signable.clone(),
                reference: vec![0x52; 8],
            });
            wallet.sign_answers.lock().unwrap().push_back(Err(review(
                competing.clone(),
                Txid::from_display_bytes([0x77; 32]),
            )));
            let client = IdentityClient::with_resolver(
                wallet,
                IdentityClientConfig::default()
                    .with_network(NetworkPreset::Mainnet)
                    .with_beef_parse_budget(budget),
                Arc::new(harness::resolver_answering(
                    "ls_identity",
                    harness::one_output(single.clone(), 0),
                )),
            );
            let serial = serial.clone();
            async move { client.revoke_certificate_revelation(&serial).await }
        };
        let open = revoke(BeefParseBudget::unbounded()).await;
        assert!(
            matches!(&open, Err(Error::IdentityError(words)) if words.contains("competing")),
            "an unbounded budget reads the competing BEEF, then refuses its evidence: {open:?}"
        );
        let declined = revoke(low()).await;
        assert!(
            declined.as_ref().is_err_and(is_decline),
            "a budget below the competing BEEF's overhead declines it: {declined:?}"
        );
    }
}

// ===========================================================================
// The lookup facilitator's binary answer and the resolver's default one
// ===========================================================================

mod facilitator {
    use super::*;
    use bsv_rs::overlay::{
        HttpsOverlayLookupFacilitator, LookupAnswer, LookupQuestion, LookupResolver,
        LookupResolverConfig, NetworkPreset, OverlayLookupFacilitator,
    };

    /// A binary aggregated answer naming one small transaction's output 0,
    /// over a BEEF that also holds a disproportionate one: the whole BEEF's
    /// parse passes [`low`], each output's own Atomic BEEF stays within it.
    fn aggregated() -> Vec<u8> {
        let small = harness::transaction(op_true(), 1, 0);
        let (big, _) = disproportionate(op_true());
        let beef = harness::beef_of(&[&small, &big]);
        harness::binary_answer(&[(&small.id(), 0)], &beef)
    }

    fn outputs(answer: &bsv_rs::Result<LookupAnswer>) -> Option<usize> {
        match answer {
            Ok(LookupAnswer::OutputList { outputs }) => Some(outputs.len()),
            _ => None,
        }
    }

    /// `HttpsOverlayLookupFacilitator::with_beef_parse_budget` reaches the
    /// binary answer's parse: under a budget below the aggregated BEEF's
    /// overhead the answer is the reputation-neutral decline, under an
    /// unbounded one its output is read. RED if `lookup` hands the binary
    /// reader an unbounded budget, or the reader hands one to its outputs'
    /// extraction.
    #[tokio::test]
    async fn the_facilitators_binary_answer_reads_under_its_budget_1390() {
        let server = harness::host("lookup", 200, "application/octet-stream", aggregated()).await;
        let question = LookupQuestion::new("ls_budget", serde_json::json!({}));
        let open = HttpsOverlayLookupFacilitator::new(true)
            .with_beef_parse_budget(BeefParseBudget::unbounded())
            .lookup(&server.uri(), &question, Some(5_000))
            .await;
        assert_eq!(
            outputs(&open),
            Some(1),
            "an unbounded budget reads the answer: {open:?}"
        );
        let declined = HttpsOverlayLookupFacilitator::new(true)
            .with_beef_parse_budget(low())
            .lookup(&server.uri(), &question, Some(5_000))
            .await;
        assert!(
            declined.as_ref().is_err_and(is_decline),
            "a budget below the aggregated BEEF's overhead declines it: {declined:?}"
        );
    }

    /// The resolver's default facilitator takes the resolver's configured
    /// budget: a local host answering the aggregated answer is read under an
    /// unbounded budget and declined (neutral, no output) under a budget
    /// below its overhead, where each output's own Atomic BEEF is within it,
    /// so the decline is the facilitator's. RED if `LookupResolver::new`
    /// builds its default facilitator with an unbounded budget.
    #[tokio::test]
    async fn the_resolvers_default_facilitator_reads_under_its_budget_1390() {
        let server = harness::host("lookup", 200, "application/octet-stream", aggregated()).await;
        let answered = |budget: BeefParseBudget| {
            let uri = server.uri();
            async move {
                let mut overrides = std::collections::HashMap::new();
                overrides.insert("ls_budget".to_string(), vec![uri]);
                let resolver = LookupResolver::new(
                    LookupResolverConfig::default()
                        .with_network_preset(NetworkPreset::Local)
                        .with_slap_trackers(Some(vec![]))
                        .with_host_overrides(Some(overrides))
                        .with_beef_parse_budget(budget),
                )
                .expect("a resolver");
                let question = LookupQuestion::new("ls_budget", serde_json::json!({}));
                outputs(&resolver.query(&question, Some(5_000)).await)
            }
        };
        assert_eq!(
            answered(BeefParseBudget::unbounded()).await,
            Some(1),
            "an unbounded budget reads the host's answer"
        );
        assert_eq!(
            answered(low()).await,
            Some(0),
            "a budget below the aggregated BEEF's overhead declines the host's answer"
        );
    }
}

// ===========================================================================
// The HTTP JSON wallet's review answer
// ===========================================================================

mod http_json {
    use super::*;
    use bsv_rs::wallet::substrates::HttpWalletJson;
    use bsv_rs::wallet::{CreateActionArgs, InternalizeActionArgs};
    use serde_json::{json, Value};

    /// The bytes as the wallet's JSON writes them.
    fn bytes(b: &[u8]) -> Value {
        Value::Array(b.iter().map(|&x| json!(x)).collect())
    }

    /// One double-spend result for `txid` whose competing BEEF is
    /// disproportionate.
    fn double_spend(txid: &str) -> Value {
        let (competing, beef) = disproportionate(op_true());
        json!({
            "txid": txid,
            "status": "doubleSpend",
            "competingTxs": [competing.id()],
            "competingBeef": bytes(&beef),
        })
    }

    async fn wallet(
        call: &str,
        body: &Value,
        budget: BeefParseBudget,
    ) -> (wiremock::MockServer, HttpWalletJson) {
        let server = harness::host(
            call,
            400,
            "application/json",
            serde_json::to_vec(body).unwrap(),
        )
        .await;
        let wallet = HttpWalletJson::new(Some("example.com".into()), Some(server.uri()))
            .unwrap()
            .with_beef_parse_budget(budget);
        (server, wallet)
    }

    /// `createAction`'s code-5 answer carries a disproportionate competing
    /// BEEF: under an unbounded budget the review is read, under a budget
    /// below its overhead it is declined. RED if `HttpWalletJson` hands the
    /// refusal reader an unbounded budget, or the reader hands one to the
    /// action's review results.
    #[tokio::test]
    async fn a_create_action_review_reads_under_the_wallets_budget_1390() {
        let txid = "77".repeat(32);
        let body = json!({
            "isError": true,
            "code": 5,
            "name": "WERR_REVIEW_ACTIONS",
            "message": "Undelayed createAction or signAction results require review.",
            "txid": txid,
            "sendWithResults": [],
            "reviewActionResults": [double_spend(&txid)],
        });
        let args: CreateActionArgs = serde_json::from_value(json!({
            "description": "review the action",
            "outputs": [{ "lockingScript": "51", "satoshis": 1, "outputDescription": "an output" }],
            "options": { "noSend": true },
        }))
        .unwrap();
        let (_s, open) = wallet("createAction", &body, BeefParseBudget::unbounded()).await;
        let open = open.create_action(args.clone(), None).await;
        assert!(
            matches!(open, Err(Error::WalletReviewActions(_))),
            "an unbounded budget reads the review: {open:?}"
        );
        let (_s, bounded) = wallet("createAction", &body, low()).await;
        let declined = bounded.create_action(args, None).await;
        assert!(
            declined.as_ref().is_err_and(is_decline),
            "a budget below the competing BEEF's overhead declines it: {declined:?}"
        );
    }

    /// `internalizeAction`'s code-5 answer for a small transaction carries a
    /// disproportionate competing BEEF: under an unbounded budget the review
    /// is read, under a budget below its overhead it is declined. RED if the
    /// reader hands the internalize binding, or its review results, an
    /// unbounded budget.
    #[tokio::test]
    async fn an_internalize_review_reads_under_the_wallets_budget_1390() {
        let small = harness::transaction(op_true(), 1, 0);
        let atomic = {
            let mut beef = bsv_rs::transaction::Beef::new();
            beef.merge_raw_tx(small.to_binary(), None).unwrap();
            beef.to_binary_atomic(small.id().parse().unwrap()).unwrap()
        };
        let subject = small.id();
        let body = json!({
            "name": "WERR_REVIEW_ACTIONS",
            "message": "Undelayed createAction or signAction results require review.",
            "isError": true,
            "reviewActionResults": [double_spend(&subject)],
            "sendWithResults": [{ "txid": subject, "status": "sending" }],
            "txid": subject,
            "code": 5,
        });
        let args: InternalizeActionArgs = serde_json::from_value(json!({
            "tx": atomic,
            "outputs": [{ "outputIndex": 0, "protocol": "basket insertion",
                          "insertionRemittance": { "basket": "held payments" } }],
            "description": "a held payment",
        }))
        .unwrap();
        let (_s, open) = wallet("internalizeAction", &body, BeefParseBudget::unbounded()).await;
        let open = open.internalize_action(args.clone(), None).await;
        assert!(
            matches!(open, Err(Error::WalletReviewActions(_))),
            "an unbounded budget reads the review: {open:?}"
        );
        let (_s, bounded) = wallet("internalizeAction", &body, low()).await;
        let declined = bounded.internalize_action(args, None).await;
        assert!(
            declined.as_ref().is_err_and(is_decline),
            "a budget below the competing BEEF's overhead declines it: {declined:?}"
        );
    }
}

// ===========================================================================
// The registry client's management doors
// ===========================================================================

mod registry {
    use super::*;
    use bsv_rs::registry::{
        BasketDefinitionData, DefinitionType, RegistryClient, RegistryClientConfig, RegistryRecord,
        TokenData,
    };
    use bsv_rs::script::LockingScript;
    use bsv_rs::wallet::{ListOutputsResult, Outpoint, WalletOutput};

    fn client(wallet: Counting, budget: BeefParseBudget) -> RegistryClient<Counting> {
        RegistryClient::new(
            wallet,
            RegistryClientConfig::new()
                .with_resolver(Arc::new(harness::resolver_answering(
                    "ls_basketmap",
                    harness::one_output(Vec::new(), 0),
                )))
                .with_beef_parse_budget(budget),
        )
    }

    /// `revoke_own_registry_entry` authenticates the record against its own
    /// BEEF under the client's configured budget: a record over a
    /// disproportionate BEEF is declined under a budget below its overhead,
    /// and read under an unbounded one (then refused, its script no
    /// definition token). RED if `authenticated_owned` passes an unbounded
    /// budget.
    #[tokio::test]
    async fn the_revoke_door_authenticates_under_the_configured_budget_1390() {
        let (tx, beef) = disproportionate(op_true());
        let record = RegistryRecord::new(
            BasketDefinitionData::new("b", "n").into(),
            TokenData::with_beef(tx.id().parse().unwrap(), 0, 1, "51".into(), beef.into()),
        );
        let open = client(Counting::of_scalar(9), BeefParseBudget::unbounded())
            .revoke_own_registry_entry(&record)
            .await;
        assert!(
            matches!(&open, Err(e) if !is_decline(e)),
            "an unbounded budget reads the record's BEEF: {open:?}"
        );
        let declined = client(Counting::of_scalar(9), low())
            .revoke_own_registry_entry(&record)
            .await;
        assert!(
            declined.as_ref().is_err_and(is_decline),
            "a budget below the BEEF's overhead declines it: {declined:?}"
        );
    }

    /// `list_own_registry_entries` reads the listing's BEEF under the
    /// client's configured budget: a basket token the reference signed
    /// (`vectors/registry_unlocking_548.json`), at output 0 of a
    /// disproportionate BEEF, is listed under an unbounded budget and, under
    /// a budget below the BEEF's overhead, surfaces the parse-budget decline
    /// as the listing's error (never an empty listing), since the one
    /// aggregated BEEF carries every record's token. RED if the door passes
    /// an unbounded budget or reads the decline as an empty answer.
    #[tokio::test]
    async fn the_listing_door_reads_under_the_configured_budget_1390() {
        let vector: serde_json::Value =
            serde_json::from_str(include_str!("vectors/registry_unlocking_548.json")).unwrap();
        let case = vector["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["definition_type"] == "basket")
            .unwrap();
        let token = LockingScript::from_hex(case["locking_script"].as_str().unwrap()).unwrap();
        let (tx, beef) = disproportionate(token.clone());
        let listing = || {
            let wallet = Counting::of_scalar(9);
            *wallet.listed.lock().unwrap() = Some(ListOutputsResult {
                total_outputs: 1,
                beef: Some(beef.clone()),
                outputs: vec![WalletOutput {
                    outpoint: Outpoint::from_string(&format!("{}.0", tx.id())).unwrap(),
                    satoshis: 1,
                    locking_script: Some(token.to_binary()),
                    spendable: true,
                    tags: None,
                    labels: None,
                    custom_instructions: None,
                }],
            });
            wallet
        };
        let open = client(listing(), BeefParseBudget::unbounded())
            .list_own_registry_entries(DefinitionType::Basket)
            .await
            .unwrap();
        assert_eq!(open.len(), 1, "an unbounded budget lists the token");
        let bounded = client(listing(), low())
            .list_own_registry_entries(DefinitionType::Basket)
            .await;
        assert!(
            bounded.as_ref().is_err_and(is_decline),
            "a budget below the BEEF's overhead surfaces the decline, never an empty listing: {:?}",
            bounded.as_ref().err()
        );
    }
}
