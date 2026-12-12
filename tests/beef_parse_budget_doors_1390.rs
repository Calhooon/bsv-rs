//! The crate's own bundle-reader doors take a [`BeefParseBudget`]
//! (bsv-rs#1390): each door's configuration carries one, the reader call
//! passes it, and the budget is [`BeefParseBudget::unbounded`] by default, so
//! a read is unchanged unless a caller sets a budget.
//!
//! Three things are pinned here:
//!
//! 1. A generated property: over bundles this crate's own writers build, the
//!    budgeted reader with an unbounded budget answers exactly as the plain
//!    reader (the oracle), and with any budget set it answers the plain
//!    reader's answer or a resource decline, never a different verdict. This is
//!    the agreement every threaded door rests on, since a door forwards its
//!    configured budget to the budgeted reader.
//! 2. Each door's configuration takes the budget additively (`default()` is
//!    unbounded; `with_beef_parse_budget` sets it), so the lever exists at the
//!    door. RED before this change: the field and setter did not exist.
//! 3. The primary door end to end: the lookup resolver, given a budget through
//!    its configuration, applies it to the output's BEEF, so a disproportionate
//!    output is dropped where an honest host is surfaced; with the default
//!    unbounded budget the same output is read, as before.
//!
//! Every fixture is built by this crate's own writers.
#![cfg(feature = "full")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use std::sync::Arc;

use async_trait::async_trait;

use bsv_rs::identity::{ContactsManagerConfig, IdentityClientConfig};
use bsv_rs::kvstore::KVStoreConfig;
use bsv_rs::overlay::{
    create_signed_overlay_admin_token, LookupAnswer, LookupQuestion, LookupResolver,
    LookupResolverConfig, NetworkPreset, OutputListItem, OverlayLookupFacilitator, Protocol,
    TopicBroadcasterConfig,
};
use bsv_rs::primitives::PrivateKey;
use bsv_rs::script::LockingScript;
use bsv_rs::storage::StorageDownloaderConfig;
use bsv_rs::transaction::{
    Beef, BeefLinkLimits, BeefParseBudget, Transaction, TransactionInput, TransactionOutput,
};
use bsv_rs::{Error, Result};

// The reach tests (section 4) drive doors that read a wallet's listing through
// this crate's `Counting` test wallet.
#[path = "support/identity_reveal_wallet.rs"]
mod identity_reveal_wallet;

// ===========================================================================
// Writer-built bundles (the generator's alphabet)
// ===========================================================================

fn source_input() -> TransactionInput {
    TransactionInput::new("11".repeat(32).parse().unwrap(), 0)
}

/// A one-transaction raw-entry BEEF whose transaction has `inputs` inputs and
/// `outputs` empty-script outputs: its per-element struct overhead grows with
/// the element count while its wire stays small.
fn tx_beef(inputs: u32, outputs: u32) -> Vec<u8> {
    let mut tx = Transaction::new();
    tx.add_input(source_input()).unwrap();
    for i in 1..inputs {
        tx.add_input(TransactionInput::new(
            format!("{:02x}", (i % 250) + 1).repeat(32).parse().unwrap(),
            i,
        ))
        .unwrap();
    }
    for _ in 0..outputs {
        tx.add_output(TransactionOutput::new(1, LockingScript::new()))
            .unwrap();
    }
    let mut beef = Beef::new();
    beef.merge_raw_tx(tx.to_binary(), None).unwrap();
    beef.to_binary().unwrap()
}

/// A two-transaction raw-entry BEEF (two independent transactions merged): the
/// subject door with no txid reads the last entry.
fn two_tx_beef(a_outputs: u32, b_outputs: u32) -> Vec<u8> {
    let mut beef = Beef::new();
    for outputs in [a_outputs, b_outputs] {
        let mut tx = Transaction::new();
        tx.add_input(source_input()).unwrap();
        for n in 0..outputs {
            tx.add_output(TransactionOutput::new(
                u64::from(n) + 1,
                LockingScript::new(),
            ))
            .unwrap();
        }
        beef.merge_raw_tx(tx.to_binary(), None).unwrap();
    }
    beef.to_binary().unwrap()
}

/// The generator: a small alphabet of shapes (input/output counts, a repeat of
/// one shape, a two-entry bundle).
fn generated_bundles() -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for inputs in [1u32, 2] {
        for outputs in [0u32, 1, 3, 8] {
            out.push(tx_beef(inputs, outputs));
        }
    }
    out.push(two_tx_beef(0, 0));
    out.push(two_tx_beef(2, 5));
    out.push(two_tx_beef(5, 2));
    out.push(two_tx_beef(3, 3)); // a repeat of one shape
    out
}

// ===========================================================================
// 1. The generated property: unbounded == plain; bounded == plain or decline
// ===========================================================================

/// The outcome of a parse, reduced to what a verdict can differ by: the parsed
/// transaction's id, a resource decline, or any other error's text.
#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Parsed(String),
    Decline,
    Other(String),
}

fn outcome(r: Result<Transaction>) -> Outcome {
    match r {
        Ok(tx) => Outcome::Parsed(tx.id()),
        Err(Error::BeefResourceLimit(_)) => Outcome::Decline,
        Err(e) => Outcome::Other(format!("{e}")),
    }
}

/// The budgets the property sweeps, each tagged by whether it is the
/// unbounded form: the unbounded form and the fixed per-parse and shared
/// forms.
fn sweep_budgets() -> Vec<(BeefParseBudget, bool)> {
    vec![
        (BeefParseBudget::unbounded(), true),
        (BeefParseBudget::per_parse_bytes(Some(64)), false),
        (
            BeefParseBudget::per_parse_bytes(Some(64 * 1024 * 1024)),
            false,
        ),
        (BeefParseBudget::shared(64), false),
        (BeefParseBudget::shared(64 * 1024 * 1024), false),
    ]
}

#[test]
fn the_subject_reader_agrees_with_the_plain_reader_or_declines_1390() {
    for beef in generated_bundles() {
        // The oracle: the plain subject reader, written in its plainest form.
        let oracle = outcome(Transaction::from_beef_subject(&beef, None));
        assert_ne!(oracle, Outcome::Decline, "the plain reader never declines");
        for (budget, unbounded) in sweep_budgets() {
            let got = outcome(Transaction::from_beef_subject_with_budget(
                &beef, None, &budget,
            ));
            if unbounded {
                assert_eq!(got, oracle, "an unbounded budget reads as the plain reader");
            } else {
                assert!(
                    got == oracle || got == Outcome::Decline,
                    "a bounded budget reads as the plain reader or declines, never otherwise: {got:?} vs {oracle:?}",
                );
            }
        }
    }
}

#[test]
fn the_whole_beef_reader_agrees_with_the_plain_reader_or_declines_1390() {
    for beef in generated_bundles() {
        let oracle = match Beef::from_binary(&beef) {
            Ok(_) => Outcome::Parsed("ok".to_string()),
            Err(Error::BeefResourceLimit(_)) => Outcome::Decline,
            Err(e) => Outcome::Other(format!("{e}")),
        };
        assert_ne!(oracle, Outcome::Decline, "the plain reader never declines");
        for (budget, unbounded) in sweep_budgets() {
            let got = match Beef::from_binary_with_parse_budget(&beef, &budget) {
                Ok(_) => Outcome::Parsed("ok".to_string()),
                Err(Error::BeefResourceLimit(_)) => Outcome::Decline,
                Err(e) => Outcome::Other(format!("{e}")),
            };
            if unbounded {
                assert_eq!(got, oracle, "an unbounded budget reads as the plain reader");
            } else {
                assert!(
                    got == oracle || got == Outcome::Decline,
                    "a bounded budget reads as the plain reader or declines: {got:?} vs {oracle:?}",
                );
            }
        }
    }
}

// ===========================================================================
// 2. Each door's configuration takes the lever (RED before: no field/setter)
// ===========================================================================

// The combined linked door (`from_beef_with_limits_and_parse_budget`, the one
// the historian and the competing-evidence read share): under an unbounded
// parse budget it answers exactly as the plain linked reader
// (`from_beef_with_limits`, the oracle), and under any budget the plain verdict
// or a resource decline, never a different verdict.
#[test]
fn the_linked_reader_with_a_parse_budget_agrees_with_the_plain_linked_reader_or_declines_1390() {
    let limits = BeefLinkLimits::default();
    for beef in generated_bundles() {
        let oracle = outcome(Transaction::from_beef_with_limits(&beef, None, &limits));
        assert_ne!(
            oracle,
            Outcome::Decline,
            "the plain linked reader never declines"
        );
        for (budget, unbounded) in sweep_budgets() {
            let got = outcome(Transaction::from_beef_with_limits_and_parse_budget(
                &beef, None, &limits, &budget,
            ));
            if unbounded {
                assert_eq!(
                    got, oracle,
                    "an unbounded budget reads as the plain linked reader"
                );
            } else {
                assert!(
                    got == oracle || got == Outcome::Decline,
                    "a bounded budget reads as the plain linked reader or declines: {got:?} vs {oracle:?}",
                );
            }
        }
    }
}

#[test]
fn every_door_config_takes_the_lever_1390() {
    // Overlay.
    let _ = LookupResolverConfig::default().with_beef_parse_budget(BeefParseBudget::shared(1));
    let _ = TopicBroadcasterConfig::default().with_beef_parse_budget(BeefParseBudget::shared(1));
    // Key-value store (shared by the global and local stores).
    let _ = KVStoreConfig::default().with_beef_parse_budget(BeefParseBudget::shared(1));
    // Storage.
    let _ = StorageDownloaderConfig::default().with_beef_parse_budget(BeefParseBudget::shared(1));
    // Identity.
    let _ = IdentityClientConfig::default().with_beef_parse_budget(BeefParseBudget::shared(1));
    let _ = ContactsManagerConfig::default().with_beef_parse_budget(BeefParseBudget::shared(1));
    // Registry.
    let _ = bsv_rs::registry::RegistryClientConfig::default()
        .with_beef_parse_budget(BeefParseBudget::shared(1));
    // The overlay history builders (both forms).
    let _ = bsv_rs::overlay::SyncHistorian::<u8, u8>::new(|_, _, _| None)
        .with_beef_parse_budget(BeefParseBudget::shared(1));
    // That the default leaves a read unchanged (unbounded) is shown
    // behaviourally by `the_resolver_reads_an_output_under_a_default_budget_1390`.
}

// The `http`-only doors' levers exist too: the HTTP JSON substrate and the
// default HTTPS facilitator each take `with_beef_parse_budget` additively.
#[cfg(feature = "http")]
#[test]
fn the_http_door_configs_take_the_lever_1390() {
    let _ = bsv_rs::wallet::substrates::HttpWalletJson::new(None, None)
        .unwrap()
        .with_beef_parse_budget(BeefParseBudget::shared(1));
    let _ = bsv_rs::overlay::HttpsOverlayLookupFacilitator::new(false)
        .with_beef_parse_budget(BeefParseBudget::shared(1));
}

// ===========================================================================
// 3. The primary door end to end: the resolver applies its configured budget
// ===========================================================================

struct OneHost {
    answer: LookupAnswer,
}

#[async_trait]
impl OverlayLookupFacilitator for OneHost {
    async fn lookup(
        &self,
        _url: &str,
        _question: &LookupQuestion,
        _timeout_ms: Option<u64>,
    ) -> Result<LookupAnswer> {
        Ok(self.answer.clone())
    }
}

/// A SLAP answer whose only output's subject carries a SLAP token at output 0
/// and `extra` further empty outputs: its per-element struct overhead grows
/// with `extra` while output 0, the token, is unchanged. The host is surfaced
/// when the output's BEEF is read, and read only when the parse budget admits
/// it.
fn slap_answer(root: &PrivateKey, service: &str, host: &str, extra: u32) -> LookupAnswer {
    let token = create_signed_overlay_admin_token(root, Protocol::Slap, host, service);
    let mut tx = Transaction::new();
    tx.add_input(source_input()).unwrap();
    tx.add_output(TransactionOutput::new(1, token)).unwrap();
    for _ in 0..extra {
        tx.add_output(TransactionOutput::new(1, LockingScript::new()))
            .unwrap();
    }
    let mut beef = Beef::new();
    beef.merge_raw_tx(tx.to_binary(), None).unwrap();
    LookupAnswer::OutputList {
        outputs: vec![OutputListItem::new(beef.to_binary().unwrap(), 0)],
    }
}

/// A resolver whose single SLAP tracker answers `answer` (the facilitator
/// returns it for every URL), so `find_competent_hosts` runs the SLAP
/// discovery that reads each output's subject BEEF under the budget. No host
/// override is set, since one would short-circuit the discovery.
fn resolver_with_budget(answer: LookupAnswer, budget: BeefParseBudget) -> LookupResolver {
    LookupResolver::new(
        LookupResolverConfig::default()
            .with_network_preset(NetworkPreset::Mainnet)
            .with_facilitator(Some(
                Arc::new(OneHost { answer }) as Arc<dyn OverlayLookupFacilitator>
            ))
            .with_slap_trackers(Some(vec!["https://slap-1390-tracker:8080".to_string()]))
            .with_beef_parse_budget(budget),
    )
    .expect("a resolver")
}

#[tokio::test]
async fn the_resolver_applies_its_configured_budget_to_an_output_1390() {
    let root = PrivateKey::random();
    let service = "ls_budgetfold";
    let host = "https://host-1390.example";
    // A subject carrying the token at output 0 and many further empty outputs:
    // disproportionate per-element overhead for a small wire.
    let extra = 4000;

    // The default unbounded budget reads the output and surfaces the host.
    let open = resolver_with_budget(
        slap_answer(&root, service, host, extra),
        BeefParseBudget::unbounded(),
    );
    let hosts = open.find_competent_hosts(service).await.unwrap();
    assert!(
        hosts.contains(&host.to_string()),
        "the unbounded budget reads the output, as before: {hosts:?}",
    );

    // A budget below the output's per-element overhead drops it, so the host is
    // not surfaced.
    let bounded = resolver_with_budget(
        slap_answer(&root, service, host, extra),
        BeefParseBudget::per_parse_bytes(Some(4 * 1024)),
    );
    let hosts = bounded.find_competent_hosts(service).await.unwrap();
    assert!(
        !hosts.contains(&host.to_string()),
        "a budget below the output's overhead drops it: {hosts:?}",
    );

    // An honest small subject is read under the same bounded budget: no honest
    // output is dropped for its size.
    let honest = resolver_with_budget(
        slap_answer(&root, service, host, 0),
        BeefParseBudget::per_parse_bytes(Some(4 * 1024)),
    );
    let hosts = honest.find_competent_hosts(service).await.unwrap();
    assert!(
        hosts.contains(&host.to_string()),
        "an honest output is read under the same budget: {hosts:?}",
    );
}

#[tokio::test]
async fn the_resolver_reads_an_output_under_a_default_budget_1390() {
    let root = PrivateKey::random();
    let service = "ls_defaultfold";
    let host = "https://host-1390-default.example";
    let extra = 4000;
    // A default configuration: no budget is set, so the read is unchanged.
    let resolver = LookupResolver::new(
        LookupResolverConfig::default()
            .with_network_preset(NetworkPreset::Mainnet)
            .with_facilitator(Some(Arc::new(OneHost {
                answer: slap_answer(&root, service, host, extra),
            }) as Arc<dyn OverlayLookupFacilitator>))
            .with_slap_trackers(Some(vec!["https://slap-1390-tracker:8080".to_string()])),
    )
    .expect("a resolver");
    let hosts = resolver.find_competent_hosts(service).await.unwrap();
    assert!(
        hosts.contains(&host.to_string()),
        "the default budget reads the disproportionate output, exactly as before: {hosts:?}",
    );
}

/// The resolver's transaction memoization (the `query` merge's per-output txid
/// read) parses each output's BEEF under the resolver's configured parse
/// budget (bsv-rs#1390): a disproportionate output is memoized and answered
/// under an unbounded budget and dropped (the memo declines, the output
/// skipped) under a budget below its per-element overhead. RED without the
/// budget at the memo (the plain `from_beef_subject`, which reads it whatever
/// the budget).
#[tokio::test]
async fn the_resolver_memo_reads_an_output_under_its_configured_budget_1390() {
    use bsv_rs::overlay::LookupQuestion;
    let service = "ls_memo1390";
    fn resolver_for_query(budget: BeefParseBudget) -> LookupResolver {
        let answer = LookupAnswer::OutputList {
            outputs: vec![OutputListItem::new(tx_beef(1, 4000), 0)],
        };
        let overrides: std::collections::HashMap<String, Vec<String>> = std::iter::once((
            "ls_memo1390".to_string(),
            vec!["https://memo-1390-host:8080".to_string()],
        ))
        .collect();
        LookupResolver::new(
            LookupResolverConfig::default()
                .with_network_preset(NetworkPreset::Mainnet)
                .with_facilitator(Some(
                    Arc::new(OneHost { answer }) as Arc<dyn OverlayLookupFacilitator>
                ))
                .with_slap_trackers(Some(vec![]))
                .with_host_overrides(Some(overrides))
                .with_beef_parse_budget(budget),
        )
        .expect("a resolver")
    }
    let answered = |budget| async move {
        let question = LookupQuestion::new(service, serde_json::json!({}));
        match resolver_for_query(budget)
            .query(&question, Some(5000))
            .await
            .unwrap()
        {
            LookupAnswer::OutputList { outputs } => !outputs.is_empty(),
            _ => panic!("an output list"),
        }
    };
    assert!(
        answered(BeefParseBudget::unbounded()).await,
        "an unbounded budget memoizes and answers the output"
    );
    assert!(
        !answered(BeefParseBudget::per_parse_bytes(Some(4 * 1024))).await,
        "a budget below the output's per-element overhead drops it at the memo"
    );
}

// ===========================================================================
// 3b. A parse-budget decline is reputation-neutral at the query and discovery
//     paths (bsv-rs#1390). An injected facilitator that answers a parse-budget
//     decline (the form a caller's own facilitator may return) records no host
//     failure at `query` and no tracker failure at `find_competent_hosts`, as
//     the two sibling resource limits already were. Both budget-decline
//     variants are driven: the fixed `BeefResourceLimit` and the per-element
//     `BeefElementResourceLimit` the proportional budget answers. The host and
//     tracker URLs carry a random suffix so the process-global reputation
//     tracker's entry for them is this test's alone; no test in this binary
//     resets the tracker, so a never-recorded host stays unrecorded. RED if
//     either neutral arm keys on an explicit variant list rather than
//     `Error::is_decline`, so the per-element variant falls through to a
//     recorded failure (its snapshot is `Some`).
// ===========================================================================

/// A facilitator that answers every lookup with a given parse-budget decline,
/// the form a caller's own injected facilitator may return.
struct DeclineHost(Error);

#[async_trait]
impl OverlayLookupFacilitator for DeclineHost {
    async fn lookup(
        &self,
        _url: &str,
        _question: &LookupQuestion,
        _timeout_ms: Option<u64>,
    ) -> Result<LookupAnswer> {
        Err(self.0.clone())
    }
}

#[tokio::test]
async fn a_parse_budget_decline_is_reputation_neutral_at_query_and_discovery_1390() {
    use bsv_rs::overlay::get_overlay_host_reputation_tracker;
    let tracker = get_overlay_host_reputation_tracker();

    for decline in [
        Error::BeefResourceLimit("beefParseBudget".to_string()),
        Error::BeefElementResourceLimit("beefParseBudget".to_string()),
    ] {
        let suffix: String = PrivateKey::random().public_key().to_compressed().to_vec()[..8]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();

        // The query path: a single configured host, the facilitator declines.
        let host = format!("https://arm-q-{suffix}.example:8080");
        let service = "ls_arm_query_1390";
        let overrides: std::collections::HashMap<String, Vec<String>> =
            std::iter::once((service.to_string(), vec![host.clone()])).collect();
        let query_resolver = LookupResolver::new(
            LookupResolverConfig::default()
                .with_network_preset(NetworkPreset::Mainnet)
                .with_facilitator(Some(
                    Arc::new(DeclineHost(decline.clone())) as Arc<dyn OverlayLookupFacilitator>
                ))
                .with_slap_trackers(Some(vec![]))
                .with_host_overrides(Some(overrides)),
        )
        .expect("a resolver");
        let question = LookupQuestion::new(service, serde_json::json!({}));
        let _ = query_resolver.query(&question, Some(5000)).await;
        assert!(
            tracker.snapshot(&host).is_none(),
            "a {decline:?} decline records no host failure at query: {:?}",
            tracker.snapshot(&host),
        );

        // The discovery path: a single SLAP tracker, the facilitator declines.
        let slap = format!("https://arm-d-{suffix}.example:8080");
        let discovery_resolver = LookupResolver::new(
            LookupResolverConfig::default()
                .with_network_preset(NetworkPreset::Mainnet)
                .with_facilitator(Some(
                    Arc::new(DeclineHost(decline.clone())) as Arc<dyn OverlayLookupFacilitator>
                ))
                .with_slap_trackers(Some(vec![slap.clone()])),
        )
        .expect("a resolver");
        let _ = discovery_resolver
            .find_competent_hosts("ls_arm_disc_1390")
            .await;
        assert!(
            tracker.snapshot(&slap).is_none(),
            "a {decline:?} decline records no tracker failure at discovery: {:?}",
            tracker.snapshot(&slap),
        );
    }
}

// ===========================================================================
// 4. The configured budget reaches the reader at each threaded door
//    (bsv-rs#1390). Each door is driven with a per-parse-bytes budget below a
//    disproportionate output's per-element overhead (a token at output 0 and
//    many further empty outputs, a large struct overhead for a small wire),
//    and the output is dropped or declined where an unbounded budget surfaces
//    it; a miswire (passing the wrong budget, or none) would surface the
//    output under the low budget too. Every fixture is this crate's own
//    writer's.
// ===========================================================================

mod reach {
    use std::collections::HashMap;
    use std::sync::Arc;

    use bsv_rs::kvstore::{GlobalKVStore, KVStoreConfig, LocalKVStore};
    use bsv_rs::overlay::{
        create_signed_overlay_admin_token, LookupAnswer, LookupResolver, LookupResolverConfig,
        NetworkPreset, OutputListItem, OverlayLookupFacilitator, Protocol, RequireAck,
        TopicBroadcaster, TopicBroadcasterConfig,
    };
    use bsv_rs::primitives::PrivateKey;
    use bsv_rs::script::templates::PushDrop;
    use bsv_rs::script::LockingScript;
    use bsv_rs::storage::{StorageDownloader, StorageDownloaderConfig};
    use bsv_rs::transaction::{Beef, BeefParseBudget, Transaction, TransactionOutput};
    use bsv_rs::wallet::{
        Counterparty, CreateSignatureArgs, KeyDeriver, ListOutputsResult, Outpoint, ProtoWallet,
        Protocol as WalletProtocol, SecurityLevel, WalletOutput,
    };
    use bsv_rs::Error;

    use super::identity_reveal_wallet::Counting;
    // Reuse the file's own facilitator and source-input writer (section 3).
    use super::{source_input, OneHost};

    /// The further empty outputs that make a small-wire output's per-element
    /// struct overhead disproportionate.
    const EXTRA: u32 = 4000;

    /// A parse budget below the overhead of [`EXTRA`] empty outputs (an honest
    /// token-only output passes it; the generated property and the resolver
    /// door's default test hold the honest-read side).
    fn low() -> BeefParseBudget {
        BeefParseBudget::per_parse_bytes(Some(4 * 1024))
    }

    /// A one-transaction BEEF carrying `token` at output 0, plus `extra`
    /// further empty outputs: `extra` of [`EXTRA`] makes the per-element
    /// struct overhead disproportionate, `extra` of 0 an honest output.
    fn token_beef(token: LockingScript, extra: u32) -> Vec<u8> {
        let mut tx = Transaction::new();
        tx.add_input(source_input()).unwrap();
        tx.add_output(TransactionOutput::new(1, token)).unwrap();
        for _ in 0..extra {
            tx.add_output(TransactionOutput::new(1, LockingScript::new()))
                .unwrap();
        }
        let mut beef = Beef::new();
        beef.merge_raw_tx(tx.to_binary(), None).unwrap();
        beef.to_binary().unwrap()
    }

    fn big_output_beef(token: LockingScript) -> Vec<u8> {
        token_beef(token, EXTRA)
    }

    fn token_only_beef(token: LockingScript) -> Vec<u8> {
        token_beef(token, 0)
    }

    /// A resolver whose `service` resolves to one mock host answering `answer`.
    /// Its own parse budget stays the default (unbounded), so the output
    /// reaches the door and the DOOR's configured budget decides.
    fn resolver_for(service: &str, preset: NetworkPreset, answer: LookupAnswer) -> LookupResolver {
        let mut overrides = HashMap::new();
        overrides.insert(
            service.to_string(),
            vec!["https://mock-1390-host:8080".to_string()],
        );
        LookupResolver::new(
            LookupResolverConfig::default()
                .with_network_preset(preset)
                .with_facilitator(Some(
                    Arc::new(OneHost { answer }) as Arc<dyn OverlayLookupFacilitator>
                ))
                .with_slap_trackers(Some(vec![]))
                .with_host_overrides(Some(overrides)),
        )
        .expect("a resolver")
    }

    fn one_output(beef: Vec<u8>) -> LookupAnswer {
        LookupAnswer::OutputList {
            outputs: vec![OutputListItem::new(beef, 0)],
        }
    }

    fn vector_544() -> serde_json::Value {
        serde_json::from_str(include_str!("vectors/token_envelope_544.json")).unwrap()
    }

    fn vector_script(v: &serde_json::Value, section: &str, index: usize) -> LockingScript {
        LockingScript::from_hex(
            v[section]["cases"][index]["locking_script"]
                .as_str()
                .unwrap(),
        )
        .unwrap()
    }

    /// A validly signed kvstore token the global store's door accepts (the
    /// crate's own wallet signer, counterparty Anyone), as
    /// `tests/beef_link_doors.rs` builds it.
    fn kvstore_token(
        controller: &PrivateKey,
        protocol_id: &str,
        key: &str,
        value: &str,
    ) -> LockingScript {
        let protocol = WalletProtocol::new(SecurityLevel::App, protocol_id);
        let mut fields = vec![
            serde_json::to_vec(&(1, protocol_id)).unwrap(),
            key.as_bytes().to_vec(),
            value.as_bytes().to_vec(),
            controller.public_key().to_compressed().to_vec(),
        ];
        let sig = ProtoWallet::new(Some(controller.clone()))
            .create_signature(CreateSignatureArgs {
                data: Some(fields.concat()),
                protocol_id: protocol.clone(),
                key_id: key.into(),
                counterparty: Some(Counterparty::Anyone),
                ..Default::default()
            })
            .unwrap()
            .signature;
        fields.push(sig);
        let lock = KeyDeriver::new(Some(controller.clone()))
            .derive_public_key(&protocol, key, &Counterparty::Anyone, true)
            .unwrap();
        PushDrop::new(lock, fields).lock()
    }

    fn topic_broadcaster(resolver: LookupResolver, budget: BeefParseBudget) -> TopicBroadcaster {
        TopicBroadcaster::new(
            vec!["tm_topic1390".to_string()],
            TopicBroadcasterConfig::default()
                .with_network_preset(NetworkPreset::Mainnet)
                .with_facilitator(None)
                .with_resolver(Some(Arc::new(resolver)))
                .with_require_ack_from_all_hosts(RequireAck::None)
                .with_require_ack_from_any_host(RequireAck::None)
                .with_require_ack_from_specific_hosts(HashMap::new())
                .with_beef_parse_budget(budget),
        )
        .unwrap()
    }

    /// Drives a door that skips an output it cannot read: with an unbounded
    /// budget the disproportionate output must surface, with [`low`] it must
    /// drop. `surfaced(budget)` builds the door with that budget and answers
    /// whether the output surfaced. A miswire (the wrong budget, or none)
    /// would surface it under the low budget too.
    async fn the_budget_decides_the_surface<F, Fut>(surfaced: F)
    where
        F: Fn(BeefParseBudget) -> Fut,
        Fut: std::future::Future<Output = bool>,
    {
        assert!(
            surfaced(BeefParseBudget::unbounded()).await,
            "an unbounded budget reads the disproportionate output"
        );
        assert!(
            !surfaced(low()).await,
            "a budget below the output's per-element overhead drops it"
        );
    }

    #[tokio::test]
    async fn the_topic_discovery_door_reads_under_its_configured_budget_1390() {
        let root = PrivateKey::random();
        let host = "https://host-1390.example";
        let token = create_signed_overlay_admin_token(&root, Protocol::Ship, host, "tm_topic1390");
        let answer = one_output(big_output_beef(token));
        the_budget_decides_the_surface(|budget| {
            let resolver = resolver_for("ls_ship", NetworkPreset::Mainnet, answer.clone());
            async move {
                topic_broadcaster(resolver, budget)
                    .find_interested_hosts()
                    .await
                    .unwrap()
                    .contains_key(host)
            }
        })
        .await;
    }

    #[tokio::test]
    async fn the_kvstore_global_door_reads_under_its_configured_budget_1390() {
        let controller = PrivateKey::random();
        let (service, protocol_id, key, value) = ("ls_kv1390", "kvstore", "k", "v");
        let answer = one_output(big_output_beef(kvstore_token(
            &controller,
            protocol_id,
            key,
            value,
        )));
        the_budget_decides_the_surface(|budget| {
            let resolver = resolver_for(service, NetworkPreset::Local, answer.clone());
            let config = KVStoreConfig::new()
                .with_service_name(service)
                .with_protocol_id(protocol_id)
                .with_beef_parse_budget(budget);
            async move {
                GlobalKVStore::with_resolver(
                    ProtoWallet::new(None),
                    config,
                    NetworkPreset::Local,
                    resolver,
                )
                .get(key, None)
                .await
                .unwrap()
                .is_some()
            }
        })
        .await;
    }

    #[tokio::test]
    async fn the_storage_downloader_door_reads_under_its_configured_budget_1390() {
        let v = vector_544();
        let uhrp_url = v["storage"]["uhrp_url"].as_str().unwrap().to_string();
        let answer = one_output(big_output_beef(vector_script(&v, "storage", 0)));
        the_budget_decides_the_surface(|budget| {
            let resolver = resolver_for("ls_uhrp", NetworkPreset::Local, answer.clone());
            let uhrp_url = uhrp_url.clone();
            async move {
                !StorageDownloader::new(
                    StorageDownloaderConfig::default()
                        .with_network_preset(NetworkPreset::Local)
                        .with_resolver(Some(Arc::new(resolver)))
                        .with_timeout_ms(Some(5_000))
                        .with_beef_parse_budget(budget),
                )
                .resolve(&uhrp_url)
                .await
                .unwrap()
                .is_empty()
            }
        })
        .await;
    }

    /// A `Counting` wallet answering one listed output over `beef`.
    fn listing_wallet(beef: &[u8]) -> Counting {
        let source = Transaction::from_beef_subject(beef, None).unwrap();
        let wallet = Counting::of_scalar(9);
        *wallet.listed.lock().unwrap() = Some(ListOutputsResult {
            total_outputs: 1,
            beef: Some(beef.to_vec()),
            outputs: vec![WalletOutput {
                outpoint: Outpoint::from_string(&format!("{}.0", source.id())).unwrap(),
                satoshis: source.outputs()[0].satoshis.unwrap(),
                locking_script: Some(source.outputs()[0].locking_script.to_binary()),
                spendable: true,
                tags: Some(vec!["alpha".into()]),
                labels: None,
                custom_instructions: None,
            }],
        });
        wallet
    }

    fn is_resource_decline(error: &Error) -> bool {
        // The local store answers the parse budget's decline as the decline
        // itself; every other lookup failure carries its corruption wrapper.
        matches!(error, Error::BeefResourceLimit(_))
    }

    #[tokio::test]
    async fn the_kvstore_local_door_reads_under_its_configured_budget_1390() {
        let controller = PrivateKey::random();
        let beef = big_output_beef(kvstore_token(&controller, "kvstore", "alpha", "v"));

        let bounded = LocalKVStore::new(
            listing_wallet(&beef),
            KVStoreConfig::default()
                .with_encrypt(false)
                .with_beef_parse_budget(low()),
        )
        .unwrap();
        let declined = bounded.get("alpha", "missing").await;
        assert!(
            declined.as_ref().is_err_and(is_resource_decline),
            "a budget below the overhead declines the listed-output parse: {declined:?}"
        );

        let open = LocalKVStore::new(
            listing_wallet(&beef),
            KVStoreConfig::default()
                .with_encrypt(false)
                .with_beef_parse_budget(BeefParseBudget::unbounded()),
        )
        .unwrap();
        let read = open.get("alpha", "missing").await;
        assert!(
            !read.as_ref().is_err_and(is_resource_decline),
            "an unbounded budget parses the listed output, never a resource decline: {read:?}"
        );
    }

    #[tokio::test]
    async fn the_identity_revoke_door_reads_under_its_configured_budget_1390() {
        use bsv_rs::identity::{IdentityClient, IdentityClientConfig};
        use bsv_rs::primitives::from_hex;

        // The revocation token of the shared #327 vector, transplanted to
        // output 0 of a disproportionate BEEF: its own signature and
        // certificate bind the token's fields, not the containing
        // transaction, so the subject door reads it under an unbounded budget
        // and the revocation authenticates it.
        let vector: serde_json::Value =
            serde_json::from_str(include_str!("vectors/identity_revocation_checks_327.json"))
                .unwrap();
        let serial = vector["serial_number"].as_str().unwrap();
        let single = from_hex(vector["lookups"]["single"].as_str().unwrap()).unwrap();
        let token = Transaction::from_beef_subject(&single, None)
            .unwrap()
            .outputs()[0]
            .locking_script
            .clone();
        let answer = one_output(big_output_beef(token));

        let client = |budget| {
            IdentityClient::with_resolver(
                Counting::of_scalar(9),
                IdentityClientConfig::default()
                    .with_network(NetworkPreset::Local)
                    .with_beef_parse_budget(budget),
                Arc::new(resolver_for(
                    "ls_identity",
                    NetworkPreset::Local,
                    answer.clone(),
                )),
            )
        };

        // A budget below the output's overhead declines the subject parse, so
        // the only output is skipped and no revelation is authenticated.
        let bounded = client(low())
            .revoke_certificate_revelation(serial)
            .await
            .expect_err("a budget below the overhead drops the only output");
        assert!(
            bounded
                .to_string()
                .contains("No authenticated revelation output"),
            "the budget drops the output before it is authenticated: {bounded}"
        );

        // An unbounded budget reads and authenticates the same output, so the
        // flow passes the authentication step: whatever its later verdict, it
        // is not the drop.
        let open_text = client(BeefParseBudget::unbounded())
            .revoke_certificate_revelation(serial)
            .await
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        assert!(
            !open_text.contains("No authenticated revelation output"),
            "an unbounded budget reads and authenticates the same output: {open_text}"
        );
    }

    // =======================================================================
    // A shared parse pool drawn by two doors from one KVStoreConfig: the
    // global and the local store draw the same pool (a clone of a `shared`
    // budget shares its pool), and each door answers the plain verdict or a
    // resource decline, never a different verdict (bsv-rs#1390).
    // =======================================================================

    #[tokio::test]
    async fn a_shared_budget_is_drawn_by_both_store_doors_from_one_config_1390() {
        let controller = PrivateKey::random();
        let (service, protocol_id, key, value) = ("ls_shared1390", "kvstore", "alpha", "v");
        // One pool, sized for an honest token-only output's per-element
        // overhead but below a disproportionate output's.
        let shared = KVStoreConfig::new()
            .with_service_name(service)
            .with_protocol_id(protocol_id)
            .with_encrypt(false)
            .with_beef_parse_budget(BeefParseBudget::shared(4 * 1024));
        let token = || kvstore_token(&controller, protocol_id, key, value);

        // The global door, drawing the shared pool: an honest output is read,
        // a disproportionate one is dropped.
        let honest = GlobalKVStore::with_resolver(
            ProtoWallet::new(None),
            shared.clone(),
            NetworkPreset::Local,
            resolver_for(
                service,
                NetworkPreset::Local,
                one_output(token_only_beef(token())),
            ),
        );
        assert_eq!(
            honest.get(key, None).await.unwrap().map(|e| e.value),
            Some(value.to_string()),
            "the shared pool admits an honest global read"
        );
        let big = GlobalKVStore::with_resolver(
            ProtoWallet::new(None),
            shared.clone(),
            NetworkPreset::Local,
            resolver_for(
                service,
                NetworkPreset::Local,
                one_output(big_output_beef(token())),
            ),
        );
        assert!(
            big.get(key, None).await.unwrap().is_none(),
            "the shared pool drops a disproportionate global read, never a different verdict"
        );

        // The local door, drawing the SAME config's pool (a clone shares it):
        // an honest listing is read without a resource decline, a
        // disproportionate one declines.
        let honest_local =
            LocalKVStore::new(listing_wallet(&token_only_beef(token())), shared.clone()).unwrap();
        assert!(
            !honest_local
                .get(key, "missing")
                .await
                .as_ref()
                .is_err_and(is_resource_decline),
            "the shared pool admits an honest local read"
        );
        let big_local =
            LocalKVStore::new(listing_wallet(&big_output_beef(token())), shared.clone()).unwrap();
        assert!(
            big_local
                .get(key, "missing")
                .await
                .as_ref()
                .is_err_and(is_resource_decline),
            "the shared pool declines a disproportionate local read, never a different verdict"
        );
    }
}

// ===========================================================================
// 5. Reach tests for the linked doors that forward a configured budget
//    (section 4 siblings): the combined linked reader door, and the overlay
//    history builders that read an outside answer through it. Each is RED with
//    the budget effect removed (the door reading through the plain
//    `from_beef_with_limits`).
// ===========================================================================

mod reach_linked {
    use super::{tx_beef, BeefLinkLimits, BeefParseBudget, Transaction};

    const EXTRA_OUTPUTS: u32 = 4000;

    fn low() -> BeefParseBudget {
        BeefParseBudget::per_parse_bytes(Some(4 * 1024))
    }

    fn disproportionate() -> Vec<u8> {
        tx_beef(1, EXTRA_OUTPUTS)
    }

    fn honest() -> Vec<u8> {
        tx_beef(1, 1)
    }

    #[test]
    fn the_combined_linked_door_reads_under_its_budget_1390() {
        let limits = BeefLinkLimits::default();
        let big = disproportionate();
        // An unbounded budget reads the disproportionate bundle, as the plain
        // linked reader does.
        assert!(Transaction::from_beef_with_limits_and_parse_budget(
            &big,
            None,
            &limits,
            &BeefParseBudget::unbounded()
        )
        .is_ok());
        // A budget below its per-element overhead declines it (RED if the door
        // ignored the budget).
        assert!(
            Transaction::from_beef_with_limits_and_parse_budget(&big, None, &limits, &low())
                .is_err()
        );
        // An honest bundle passes the low budget too (no valid input refused
        // for its size).
        assert!(Transaction::from_beef_with_limits_and_parse_budget(
            &honest(),
            None,
            &limits,
            &low()
        )
        .is_ok());
    }

    #[test]
    fn the_sync_historian_reads_a_beef_under_its_configured_budget_1390() {
        use bsv_rs::overlay::SyncHistorian;
        let big = disproportionate();
        let build = |budget: BeefParseBudget| {
            SyncHistorian::<u8, u8>::new(|_, _, _| None)
                .with_beef_parse_budget(budget)
                .build_history_from_beef(&big, None, None)
        };
        assert!(
            build(BeefParseBudget::unbounded()).is_ok(),
            "an unbounded budget reads the answer, as before"
        );
        assert!(
            build(low()).is_err(),
            "a budget below the answer's per-element overhead declines it (RED without the lever)"
        );
        // An honest answer is read under the low budget too.
        assert!(SyncHistorian::<u8, u8>::new(|_, _, _| None)
            .with_beef_parse_budget(low())
            .build_history_from_beef(&honest(), None, None)
            .is_ok());
    }

    #[tokio::test]
    async fn the_async_historian_reads_a_beef_under_its_configured_budget_1390() {
        use bsv_rs::overlay::{Historian, HistorianConfig, InterpreterFn};
        fn interpreter() -> InterpreterFn<u8, u8> {
            Box::new(|_tx, _output_index, _context| Box::pin(async move { None::<u8> }))
        }
        let big = disproportionate();
        assert!(
            Historian::new(interpreter(), HistorianConfig::default())
                .with_beef_parse_budget(BeefParseBudget::unbounded())
                .build_history_from_beef(&big, None, None)
                .await
                .is_ok(),
            "an unbounded budget reads the answer, as before"
        );
        assert!(
            Historian::new(interpreter(), HistorianConfig::default())
                .with_beef_parse_budget(low())
                .build_history_from_beef(&big, None, None)
                .await
                .is_err(),
            "a budget below the answer's per-element overhead declines it (RED without the lever)"
        );
        assert!(
            Historian::new(interpreter(), HistorianConfig::default())
                .with_beef_parse_budget(low())
                .build_history_from_beef(&honest(), None, None)
                .await
                .is_ok(),
            "an honest answer is read under the low budget too"
        );
    }

    #[test]
    fn a_caller_budget_of_zero_declines_even_an_honest_bundle_1390() {
        // A caller-set budget of zero bytes allows no per-element overhead, so
        // even an honest bundle is declined; the default is unbounded, which
        // refuses no valid input for its size.
        let limits = BeefLinkLimits::default();
        assert!(Transaction::from_beef_with_limits_and_parse_budget(
            &honest(),
            None,
            &limits,
            &BeefParseBudget::per_parse_bytes(Some(0))
        )
        .is_err());
        assert!(Transaction::from_beef_with_limits_and_parse_budget(
            &honest(),
            None,
            &limits,
            &BeefParseBudget::unbounded()
        )
        .is_ok());
    }
}
