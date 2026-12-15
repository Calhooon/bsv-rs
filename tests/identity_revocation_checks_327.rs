//! The identity revocation authenticates the lookup output, spends the
//! matching one at its index, aborts a failed action and retries a double
//! spend as the reference does (#327; `ts-stack@edf6e03`
//! `packages/sdk/src/identity/IdentityClient.ts:705-950`,
//! `overlay-tools/withDoubleSpendRetry.ts`). The reference's witnesses
//! (`vectors/identity_revocation_checks_327.json`, Node v22.18.0,
//! `tests/support/identity_wallet_calls_318.mjs revocation-checks`) carry,
//! for each lookup the script answered, the verdict, the wallet calls in
//! order, the createAction, signAction and abortAction arguments and the
//! txids broadcast; here the same lookups are answered by the test, the
//! recording wallet (#318's) answers createAction with the reference's
//! signable transaction and signAction from the run's answers, and the
//! `tm_identity` broadcasts go through a facilitator that records them.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code: a failed unwrap is the test failing
#![cfg(feature = "identity")]

use bsv_rs::identity::{IdentityClient, IdentityClientConfig};
use bsv_rs::overlay::{
    AdmittanceInstructions, LookupAnswer, LookupQuestion, LookupResolver, LookupResolverConfig,
    NetworkPreset, OutputListItem, OverlayBroadcastFacilitator, OverlayLookupFacilitator, Steak,
    TaggedBEEF,
};
use bsv_rs::primitives::from_hex;
use bsv_rs::script::templates::{LockPosition, PushDrop};
use bsv_rs::script::{LockingScript, UnlockingScript};
use bsv_rs::transaction::{Transaction, TransactionInput, TransactionOutput};
use bsv_rs::wallet::*;
use bsv_rs::{Error, WalletRefusalClass};
use serde::{Deserialize, Deserializer};
use serde_json::Value;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

#[path = "support/identity_reveal_wallet.rs"]
mod identity_reveal_wallet;
use identity_reveal_wallet::{wallet_call, Counting};
#[path = "support/signaction_reference_326.rs"]
mod signaction_reference_326;

#[derive(Deserialize)]
struct Vector {
    serial_number: String,
    other_serial_number: String,
    lookups: Lookups,
    competing: Competing,
    runs: Vec<Run>,
}

#[derive(Deserialize)]
struct Lookups {
    #[serde(deserialize_with = "hex")]
    single: Vec<u8>,
    #[serde(deserialize_with = "hex")]
    other_only: Vec<u8>,
    #[serde(deserialize_with = "hex")]
    both: Vec<u8>,
}

#[derive(Deserialize)]
struct Competing {
    txid: String,
    #[serde(deserialize_with = "hex")]
    beef: Vec<u8>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Run {
    #[serde(rename = "createSignature")]
    create_signature_json: Vec<String>,
    name: String,
    verdict: Option<String>,
    calls: Vec<String>,
    create_action: Vec<Value>,
    sign_action: Vec<Value>,
    abort_action: Vec<Value>,
    broadcasts: Vec<String>,
    #[serde(default, rename = "signable_tx", deserialize_with = "hex_opt")]
    signable_tx: Option<Vec<u8>>,
    #[serde(default, rename = "signed_tx", deserialize_with = "hex_opt")]
    signed_tx: Option<Vec<u8>>,
}

fn hex<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
    from_hex(&String::deserialize(d)?).map_err(serde::de::Error::custom)
}

fn hex_opt<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<u8>>, D::Error> {
    hex(d).map(Some)
}

fn vector() -> Vector {
    serde_json::from_str(include_str!("vectors/identity_revocation_checks_327.json")).unwrap()
}

fn run<'a>(v: &'a Vector, name: &str) -> &'a Run {
    v.runs.iter().find(|r| r.name == name).unwrap()
}

/// Answers every lookup with the answer given.
/// Each lookup host's answer, by its URL.
struct Lookup(HashMap<String, LookupAnswer>);

#[async_trait::async_trait]
impl OverlayLookupFacilitator for Lookup {
    async fn lookup(
        &self,
        url: &str,
        _question: &LookupQuestion,
        _timeout_ms: Option<u64>,
    ) -> bsv_rs::Result<LookupAnswer> {
        Ok(self.0[url].clone())
    }
}

/// Records the txid of each transaction broadcast and admits its spend.
#[derive(Clone, Default)]
struct Ship(Arc<Mutex<Vec<String>>>);

#[async_trait::async_trait]
impl OverlayBroadcastFacilitator for Ship {
    async fn send(&self, _url: &str, tagged: &TaggedBEEF) -> bsv_rs::Result<Steak> {
        assert_eq!(tagged.topics, ["tm_identity"]);
        let tx = Transaction::from_beef(&tagged.beef, None).unwrap();
        self.0.lock().unwrap().push(tx.id());
        let mut steak = bsv_rs::overlay::Steak::default();
        steak.insert(
            "tm_identity".to_string(),
            AdmittanceInstructions {
                outputs_to_admit: vec![],
                coins_to_retain: vec![],
                coins_removed: Some(vec![0]),
            },
        );
        Ok(steak)
    }
}

fn outputs(beef: &[u8], indexes: &[u32]) -> LookupAnswer {
    LookupAnswer::OutputList {
        outputs: indexes
            .iter()
            .map(|&output_index| OutputListItem::new(beef.to_vec(), output_index))
            .collect(),
    }
}

/// The subject's wallet (key 9) revoking `serial`: the lookup answered as
/// given, createAction with the run's signable transaction, signAction from
/// `answers`; the verdict and the txids broadcast.
async fn revoke(
    serial: &str,
    answer: LookupAnswer,
    signable: Option<&[u8]>,
    answers: Vec<bsv_rs::Result<SignActionResult>>,
) -> (Counting, bsv_rs::Result<()>, Vec<String>) {
    revoke_across(serial, vec![answer], signable, answers).await
}

/// [`revoke`] with the lookup answered by one host per answer, the
/// resolver aggregating them (`http://identity-lookup-<n>.invalid`).
async fn revoke_across(
    serial: &str,
    lookups: Vec<LookupAnswer>,
    signable: Option<&[u8]>,
    answers: Vec<bsv_rs::Result<SignActionResult>>,
) -> (Counting, bsv_rs::Result<()>, Vec<String>) {
    let mut wallet = Counting::of_scalar(9);
    wallet.signable = signable.map(|tx| SignableTransaction {
        tx: tx.to_vec(),
        reference: vec![0x52; 8],
    });
    wallet.sign_answers.lock().unwrap().extend(answers);
    let hosts: Vec<String> = (0..lookups.len())
        .map(|n| format!("http://identity-lookup-{n}.invalid"))
        .collect();
    let by_host: HashMap<String, LookupAnswer> = hosts.iter().cloned().zip(lookups).collect();
    let mut host_overrides = std::collections::HashMap::<String, Vec<String>>::new();
    host_overrides.insert("ls_identity".to_string(), hosts);
    let resolver = Arc::new(
        LookupResolver::new(
            LookupResolverConfig::default()
                .with_network_preset(NetworkPreset::Local)
                .with_facilitator(Some(
                    Arc::new(Lookup(by_host)) as Arc<dyn OverlayLookupFacilitator>
                ))
                .with_slap_trackers(Some(vec![]))
                .with_host_overrides(Some(host_overrides)),
        )
        .expect("a resolver"),
    );
    let ship = Ship::default();
    let config = IdentityClientConfig::default().with_network(NetworkPreset::Local);
    let client = IdentityClient::with_resolver(wallet.clone(), config, resolver)
        .with_broadcast_facilitator(Arc::new(ship.clone()));
    let verdict = client.revoke_certificate_revelation(serial).await;
    let sent = ship.0.lock().unwrap().clone();
    (wallet, verdict, sent)
}

fn signed(r: &Run) -> bsv_rs::Result<SignActionResult> {
    Ok(SignActionResult {
        txid: None,
        tx: Some(r.signed_tx.clone().unwrap()),
        send_with_results: None,
    })
}

/// The double-spend evidence of the reference's run: one result, the
/// competing transaction's txid and BEEF, or neither.
fn review(competing: Option<&Competing>) -> Error {
    Error::WalletReviewActions(Box::new(ReviewActionsRefusal::new(vec![
        ReviewActionResult {
            txid: Some(bsv_rs::transaction::Txid::from_display_bytes([0x22; 32])),
            status: ReviewActionResultStatus::DoubleSpend,
            competing_txs: competing.map(|c| vec![c.txid.parse().unwrap()]),
            competing_beef: competing.map(|c| c.beef.clone()),
        },
    ])))
}

/// The run's wallet calls, arguments and broadcasts equal to the reference's.
fn same_calls(r: &Run, wallet: &Counting, sent: &[String]) {
    let expected: Vec<Value> = r
        .create_signature_json
        .iter()
        .map(|text| serde_json::from_str(text).unwrap())
        .collect();
    assert_eq!(
        signaction_reference_326::signature_requests(&wallet.signature_args.lock().unwrap()),
        Value::Array(expected),
        "{}: #454 signature request text",
        r.name
    );
    let reference: Vec<String> = r.calls.iter().map(|c| snake(c).to_string()).collect();
    assert_eq!(wallet.calls(), reference, "{}", r.name);
    let creates: Vec<Value> = wallet
        .creates
        .lock()
        .unwrap()
        .iter()
        .map(|a| serde_json::to_value(a).unwrap())
        .collect();
    let reference: Vec<Value> = r
        .create_action
        .iter()
        .map(|a| {
            let mut a = a.clone();
            let beef = from_hex(a["inputBEEF"].as_str().unwrap()).unwrap();
            a["inputBEEF"] = serde_json::to_value(beef).unwrap();
            a
        })
        .collect();
    assert_eq!(creates, reference, "{}: createAction", r.name);
    let signs = serde_json::to_value(wallet.signs.lock().unwrap().clone()).unwrap();
    assert_eq!(
        signs,
        Value::Array(r.sign_action.clone()),
        "{}: signAction",
        r.name
    );
    let aborts = serde_json::to_value(wallet.aborts.lock().unwrap().clone()).unwrap();
    assert_eq!(
        aborts,
        Value::Array(r.abort_action.clone()),
        "{}: abortAction",
        r.name
    );
    assert_eq!(sent, r.broadcasts, "{}: broadcasts", r.name);
}

#[tokio::test]
async fn an_absent_lookup_result_is_refused_in_the_references_words() {
    let v = vector();
    for (name, answer) in [
        ("lookup_empty", LookupAnswer::OutputList { outputs: vec![] }),
        (
            "lookup_freeform",
            LookupAnswer::Freeform {
                result: serde_json::json!({}),
            },
        ),
    ] {
        let r = run(&v, name);
        let (wallet, verdict, sent) = revoke(&v.serial_number, answer, None, vec![]).await;
        let words = r.verdict.clone().unwrap();
        assert_eq!(words, "Failed to get lookup result");
        assert_eq!(verdict, Err(Error::IdentityError(words)), "{name}");
        same_calls(r, &wallet, &sent);
    }
}

/// A BEEF of one transaction whose output carries `size` bytes of
/// `OP_FALSE OP_RETURN` data, this crate's writer's.
fn beef_of(size: usize) -> Vec<u8> {
    let mut tx = Transaction::new();
    tx.add_input(TransactionInput::new("11".repeat(32).parse().unwrap(), 0))
        .unwrap();
    tx.inputs_mut()[0].unlocking_script = Some(UnlockingScript::from_hex("51").unwrap());
    let mut script = vec![0x00, 0x6a, 0x4e];
    script.extend_from_slice(&(size as u32).to_le_bytes());
    script.resize(script.len() + size, 0xcc);
    tx.add_output(TransactionOutput::new(
        0,
        LockingScript::from_binary(&script).unwrap(),
    ))
    .unwrap();
    tx.to_beef(true).unwrap()
}

/// The resolver keeps one output per `<txid>.<index>` and none whose BEEF
/// does not parse, so the answers here are distinct outputs of a real BEEF
/// where the reference's were copies (`LookupResolver.query` replaced). One
/// host's answer past 4096 outputs is the resolver's `Malformed lookup
/// response` (the normalizer's constant, `LookupResolver.ts:254,395`, #775's
/// fold) in either SDK, so the 10,001 come from three hosts of 3,334, 3,334
/// and 3,333, the resolver aggregating them as the reference's does.
#[tokio::test]
async fn a_lookup_past_the_references_bounds_is_refused_before_any_token_is_read() {
    let v = vector();
    let r = run(&v, "too_many_results");
    let lookups = [0..3334u32, 3334..6668, 6668..10001]
        .into_iter()
        .map(|range| outputs(&v.lookups.single, &range.collect::<Vec<_>>()))
        .collect();
    let (wallet, verdict, sent) = revoke_across(&v.serial_number, lookups, None, vec![]).await;
    let words = r.verdict.clone().unwrap();
    assert_eq!(words, "Identity revelation lookup exceeded 10000 results");
    assert_eq!(verdict, Err(Error::IdentityError(words)));
    same_calls(r, &wallet, &sent);

    // 17 outputs of a BEEF over 1 MiB: past the 16 MiB across the answer
    let r = run(&v, "beef_bytes_bound");
    let beef = beef_of(1 << 20);
    let indexes: Vec<u32> = (0..17).collect();
    let (wallet, verdict, sent) =
        revoke(&v.serial_number, outputs(&beef, &indexes), None, vec![]).await;
    let words = r.verdict.clone().unwrap();
    assert_eq!(
        words,
        "Identity revelation lookup exceeded 16777216 BEEF bytes"
    );
    assert_eq!(verdict, Err(Error::IdentityError(words)));
    same_calls(r, &wallet, &sent);
    // 15 of them are within it: the tokens are read (none is one)
    let indexes: Vec<u32> = (0..15).collect();
    let (_, verdict, _) = revoke(&v.serial_number, outputs(&beef, &indexes), None, vec![]).await;
    assert_eq!(
        verdict,
        Err(Error::IdentityError(
            "No authenticated revelation output matches the requested certificate.".to_string()
        ))
    );
}

/// At the bounds themselves the answer is read (`IdentityClient.ts:732-758`
/// at `ts-stack@edf6e03`: more than 10,000 outputs and more than 16 MiB of
/// BEEF refused, not as many): 10,000 outputs, the matching token among
/// them, reach createAction; 16 outputs of a BEEF of exactly 1 MiB, 16 MiB
/// in all, are read and none is a token (#705, the complete run's survivors
/// at `revoke.rs:159` and `:167`).
#[tokio::test]
async fn a_lookup_at_the_references_bounds_is_read_705() {
    let v = vector();
    let lookups = [0..3334u32, 3334..6668, 6668..10000]
        .into_iter()
        .map(|range| outputs(&v.lookups.single, &range.collect::<Vec<_>>()))
        .collect();
    let (wallet, verdict, _) = revoke_across(&v.serial_number, lookups, None, vec![]).await;
    assert_eq!(
        verdict,
        Err(Error::IdentityError(
            "Failed to create signable transaction".to_string()
        ))
    );
    assert_eq!(wallet.calls().last(), Some(&wallet_call!(create_action)));

    let overhead = beef_of(1 << 20).len() - (1 << 20);
    let beef = beef_of((1 << 20) - overhead);
    assert_eq!(beef.len(), 1 << 20);
    let indexes: Vec<u32> = (0..16).collect();
    let (_, verdict, _) = revoke(&v.serial_number, outputs(&beef, &indexes), None, vec![]).await;
    assert_eq!(verdict, Err(Error::IdentityError(NO_MATCH.to_string())));
}

#[tokio::test]
async fn a_serial_number_not_of_32_bytes_is_refused_before_any_wallet_call() {
    let v = vector();
    let r = run(&v, "serial_number_short");
    let answer = outputs(&v.lookups.single, &[0]);
    let (wallet, verdict, sent) = revoke("AAAA", answer, None, vec![]).await;
    let words = r.verdict.clone().unwrap();
    assert_eq!(
        words,
        "The serialNumber parameter must be at least 32 bytes"
    );
    assert_eq!(
        verdict,
        Err(Error::WalletRefusal {
            class: WalletRefusalClass::InvalidParameter,
            message: words
        })
    );
    same_calls(r, &wallet, &sent);
}

#[tokio::test]
async fn a_token_for_another_certificate_is_refused_in_the_references_words() {
    let v = vector();
    assert_ne!(v.other_serial_number, v.serial_number);
    let r = run(&v, "another_certificate");
    let answer = outputs(&v.lookups.other_only, &[0]);
    let (wallet, verdict, sent) = revoke(&v.serial_number, answer, None, vec![]).await;
    let words = r.verdict.clone().unwrap();
    assert_eq!(
        words,
        "No authenticated revelation output matches the requested certificate."
    );
    assert_eq!(verdict, Err(Error::IdentityError(words)));
    same_calls(r, &wallet, &sent);

    // the same token asked for by its own serial number is spent: the
    // refusal is the serial number's, not the token's shape
    let answer = outputs(&v.lookups.other_only, &[0]);
    let (wallet, verdict, _) = revoke(&v.other_serial_number, answer, None, vec![]).await;
    assert_eq!(
        verdict,
        Err(Error::IdentityError(
            "Failed to create signable transaction".to_string()
        ))
    );
    assert_eq!(
        wallet.calls()[2..4],
        [wallet_call!(verify_signature), wallet_call!(create_action)]
    );
}

#[tokio::test]
async fn of_two_outputs_the_matching_second_is_spent_at_its_index() {
    let v = vector();
    let r = run(&v, "second_output_matches");
    assert_eq!(r.verdict, None);
    let outpoint = r.create_action[0]["inputs"][0]["outpoint"]
        .as_str()
        .unwrap();
    assert!(outpoint.ends_with(".1"), "{outpoint}");
    let answer = outputs(&v.lookups.both, &[0, 1]);
    let (wallet, verdict, sent) = revoke(
        &v.serial_number,
        answer,
        r.signable_tx.as_deref(),
        vec![signed(r)],
    )
    .await;
    assert_eq!(verdict, Ok(()));
    same_calls(r, &wallet, &sent);
    // the first output (another certificate's token) is never spent
    assert_eq!(wallet.creates.lock().unwrap().len(), 1);
    assert_eq!(
        sent,
        [Transaction::from_atomic_beef(&r.signed_tx.clone().unwrap())
            .unwrap()
            .id()]
    );
}

/// #815's pin at the revocation door: one host answering freeform ranked
/// ahead of one answering the two outputs. `LookupResolver::query` answers
/// the merged output list in every case, a freeform host contributing
/// nothing (`ts-stack@edf6e03` `LookupResolver.ts:1085-1087`, `:1445-1450`),
/// so the token is found and spent as in the run without the freeform host;
/// with the earliest freeform answer returned over the aggregate (before
/// #821) the revocation found no output.
#[tokio::test]
async fn a_freeform_host_beside_a_list_revokes_the_token_at_the_revocation_door_815() {
    let v = vector();
    let r = run(&v, "second_output_matches");
    assert_eq!(r.verdict, None);
    let freeform = LookupAnswer::Freeform {
        result: serde_json::json!({ "note": "no outputs here" }),
    };
    let (wallet, verdict, sent) = revoke_across(
        &v.serial_number,
        vec![freeform, outputs(&v.lookups.both, &[0, 1])],
        r.signable_tx.as_deref(),
        vec![signed(r)],
    )
    .await;
    assert_eq!(verdict, Ok(()));
    same_calls(r, &wallet, &sent);
    assert_eq!(wallet.creates.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn a_sign_action_failure_aborts_the_action_and_keeps_the_failure() {
    let v = vector();
    let r = run(&v, "sign_action_fails");
    let words = r.verdict.clone().unwrap();
    let refused = Error::WalletError(words.clone());
    let answer = outputs(&v.lookups.single, &[0]);
    let (wallet, verdict, sent) = revoke(
        &v.serial_number,
        answer,
        r.signable_tx.as_deref(),
        vec![Err(refused.clone())],
    )
    .await;
    assert_eq!(verdict, Err(refused));
    same_calls(r, &wallet, &sent);
    assert_eq!(
        r.abort_action,
        [serde_json::json!({ "reference": "UlJSUlJSUlI=" })]
    );
}

#[tokio::test]
async fn a_double_spend_answered_once_is_synchronized_then_retried() {
    let v = vector();
    let r = run(&v, "double_spend_then_accepted");
    assert_eq!(r.verdict, None);
    assert_eq!(r.broadcasts[0], v.competing.txid);
    let answer = outputs(&v.lookups.single, &[0]);
    let (wallet, verdict, sent) = revoke(
        &v.serial_number,
        answer,
        r.signable_tx.as_deref(),
        vec![Err(review(Some(&v.competing))), signed(r)],
    )
    .await;
    assert_eq!(verdict, Ok(()));
    // the action aborted, the competing transaction broadcast, then the
    // spend made again and broadcast
    same_calls(r, &wallet, &sent);
}

#[tokio::test]
async fn a_review_without_double_spend_evidence_is_not_retried() {
    let v = vector();
    let r = run(&v, "review_without_evidence");
    let answer = outputs(&v.lookups.single, &[0]);
    let (wallet, verdict, sent) = revoke(
        &v.serial_number,
        answer,
        r.signable_tx.as_deref(),
        vec![Err(review(None))],
    )
    .await;
    assert_eq!(verdict.unwrap_err().to_string(), r.verdict.clone().unwrap());
    same_calls(r, &wallet, &sent);

    // the reference retries a WERR_REVIEW_ACTIONS with evidence only: a
    // refusal of its class without results, or words naming a double spend
    // (the overlay helper's rule), is one attempt
    for refused in [
        Error::WalletRefusal {
            class: WalletRefusalClass::ReviewActions,
            message: "double spend".to_string(),
        },
        Error::WalletError("txn-mempool-conflict: double spend".to_string()),
    ] {
        let answer = outputs(&v.lookups.single, &[0]);
        let (wallet, verdict, sent) = revoke(
            &v.serial_number,
            answer,
            r.signable_tx.as_deref(),
            vec![Err(refused.clone())],
        )
        .await;
        assert_eq!(verdict, Err(refused));
        assert_eq!(wallet.creates.lock().unwrap().len(), 1);
        assert_eq!(sent, [] as [std::string::String; 0]);
    }
}

#[tokio::test]
async fn a_double_spend_on_every_attempt_ends_after_five() {
    // `MAX_DOUBLE_SPEND_RETRIES` (`withDoubleSpendRetry.ts:8`): the fifth
    // attempt's failure is the answer, unsynchronized (`:157`)
    let v = vector();
    let r = run(&v, "double_spend_then_accepted");
    let answer = outputs(&v.lookups.single, &[0]);
    let answers = (0..6).map(|_| Err(review(Some(&v.competing)))).collect();
    let (wallet, verdict, sent) =
        revoke(&v.serial_number, answer, r.signable_tx.as_deref(), answers).await;
    assert_eq!(verdict, Err(review(Some(&v.competing))));
    assert_eq!(wallet.creates.lock().unwrap().len(), 5);
    assert_eq!(wallet.aborts.lock().unwrap().len(), 5);
    assert_eq!(sent, vec![v.competing.txid.clone(); 4]);
}

/// The revocation reads a lookup answer through the subject door (bsv-rs #749):
/// a valid revelation token whose transaction has a pathological shared-parent
/// input ancestry is read and authenticated from the subject's own output
/// alone. With the former whole-BEEF link door, linking that fan-in ancestry is
/// refused by the #749 heap bound, so the valid revelation was skipped and never
/// reached the wallet's signature check.
#[tokio::test]
async fn a_revelation_with_a_pathological_ancestry_is_read_through_the_subject_door_749() {
    let v = vector();
    // The reference's valid revelation token lives at output 0 of the single
    // lookup's subject; read it through the subject door (links nothing).
    let token_tx = Transaction::from_beef_subject(&v.lookups.single, None).unwrap();
    let token_output = token_tx.outputs()[0].clone();

    // A new subject carrying that exact token output but spending a shared parent
    // of 700 one-byte outputs 700 ways: linking its ancestry re-materialises ~699
    // stubs of the parent, over the default #749 heap bound (the fan-in
    // `tests/beef_link_heap_749c.rs` pins as refused), which the subject door
    // never pays. The token's validity is in the output and its signature, not
    // the spending transaction's inputs, so it authenticates unchanged.
    fn op_true() -> LockingScript {
        LockingScript::from_binary(&[0x51]).unwrap()
    }
    let mut parent = Transaction::new();
    parent
        .add_input(TransactionInput::new("13".repeat(32).parse().unwrap(), 0))
        .unwrap();
    for _ in 0..700 {
        parent
            .add_output(TransactionOutput::new(1, op_true()))
            .unwrap();
    }
    let pid = parent.id();
    let mut subject = Transaction::new();
    for k in 0..700 {
        subject
            .add_input(TransactionInput::new(pid.parse().unwrap(), k))
            .unwrap();
    }
    subject.outputs_mut().push(token_output);
    let mut beef = bsv_rs::transaction::Beef::new();
    beef.merge_raw_tx(parent.to_binary(), None).unwrap();
    beef.merge_raw_tx(subject.to_binary(), None).unwrap();
    let beef = beef.to_binary().unwrap();

    let answer = outputs(&beef, &[0]);
    let (wallet, _verdict, _sent) = revoke(&v.serial_number, answer, None, vec![]).await;

    // The subject door read the token and reached the wallet's signature check.
    // Pre-fold, from_beef refuses the fan-in ancestry, the output is skipped and
    // verify_signature is never called.
    assert!(
        wallet
            .calls()
            .iter()
            .any(|c| *c == wallet_call!(verify_signature)),
        "the subject door authenticated the token past the link: calls {:?}",
        wallet.calls()
    );
}

/// The vector's revelation token's certificate JSON (the single lookup's
/// output 0), as the reference published it.
fn published_json(v: &Vector) -> Vec<u8> {
    let tx = Transaction::from_beef(&v.lookups.single, None).unwrap();
    let script = &tx.outputs()[0].locking_script;
    PushDrop::decode(script).unwrap().fields[0].clone()
}

/// A BEEF of one transaction whose output 0 is the identity token over
/// `json`, locked and signed by the subject's wallet (the scalar 9) as the
/// reveal locks it (`PushDrop::lock_with_wallet` for `anyone`, `forSelf`,
/// the client's `[1, 'identity']` and key `1`); with `two_drops` its closing
/// `OP_2DROP` written as `OP_DROP OP_DROP`, the same two fields under a
/// layout the reference's `assertCanonicalIdentityTokenScript` refuses
/// (`IdentityClient.ts:123-147` at `ts-stack@edf6e03`).
async fn token_beef(json: Vec<u8>, two_drops: bool) -> Vec<u8> {
    let script = PushDrop::lock_with_wallet(
        &Counting::of_scalar(9),
        None,
        vec![json],
        Protocol::from_tuple((1, "identity")).unwrap(),
        "1",
        Counterparty::Anyone,
        true,
        true,
        LockPosition::Before,
    )
    .await
    .unwrap();
    let mut bytes = script.to_binary();
    if two_drops {
        assert_eq!(bytes.pop(), Some(0x6d));
        bytes.extend_from_slice(&[0x75, 0x75]);
    }
    let mut tx = Transaction::new();
    tx.add_input(TransactionInput::new("11".repeat(32).parse().unwrap(), 0))
        .unwrap();
    tx.inputs_mut()[0].unlocking_script = Some(UnlockingScript::from_hex("51").unwrap());
    tx.add_output(TransactionOutput::new(
        1,
        LockingScript::from_binary(&bytes).unwrap(),
    ))
    .unwrap();
    tx.to_beef(true).unwrap()
}

const NO_MATCH: &str = "No authenticated revelation output matches the requested certificate.";

/// The revocation's verdict on a lookup of one output, `beef`'s output 0,
/// with no signable transaction: a token the checks authenticate reaches
/// createAction and is refused there for the signable transaction it lacks.
async fn verdict_on(v: &Vector, beef: &[u8]) -> (Counting, bsv_rs::Result<()>) {
    let (wallet, verdict, sent) = revoke(&v.serial_number, outputs(beef, &[0]), None, vec![]).await;
    assert_eq!(sent, Vec::<String>::new());
    (wallet, verdict)
}

/// The token the reference authenticates (`IdentityClient.ts:768-825`) is
/// two fields in the canonical envelope over a certificate that verifies:
/// the vector's certificate relocked as published reaches createAction; the
/// same two fields under `OP_DROP OP_DROP`, and a certificate whose field
/// was changed under a token the subject signed again, are skipped (#705,
/// the complete run's survivors at `revoke.rs:198` and `:448`).
#[tokio::test]
async fn a_token_off_the_envelope_or_over_a_certificate_that_fails_is_skipped_705() {
    let v = vector();
    let json = published_json(&v);
    let (wallet, verdict) = verdict_on(&v, &token_beef(json.clone(), false).await).await;
    assert_eq!(
        verdict,
        Err(Error::IdentityError(
            "Failed to create signable transaction".to_string()
        ))
    );
    assert_eq!(wallet.calls().last(), Some(&wallet_call!(create_action)));

    let (wallet, verdict) = verdict_on(&v, &token_beef(json.clone(), true).await).await;
    assert_eq!(verdict, Err(Error::IdentityError(NO_MATCH.to_string())));
    assert!(!wallet.calls().contains(&wallet_call!(create_action)));

    let mut certificate: Value = serde_json::from_slice(&json).unwrap();
    let field = certificate["fields"]
        .as_object_mut()
        .unwrap()
        .values_mut()
        .next()
        .unwrap();
    *field = Value::String("AAAA".to_string());
    let changed = serde_json::to_vec(&certificate).unwrap();
    let (wallet, verdict) = verdict_on(&v, &token_beef(changed, false).await).await;
    assert_eq!(verdict, Err(Error::IdentityError(NO_MATCH.to_string())));
    assert!(!wallet.calls().contains(&wallet_call!(create_action)));
}

/// The run's signed transaction with one edit: what the wallet's signAction
/// answers in place of the reference's.
fn signed_with(r: &Run, edit: impl FnOnce(&mut Transaction)) -> bsv_rs::Result<SignActionResult> {
    let mut tx = Transaction::from_atomic_beef(&r.signed_tx.clone().unwrap()).unwrap();
    edit(&mut tx);
    Ok(SignActionResult {
        txid: None,
        tx: Some(tx.to_atomic_beef(true).unwrap()),
        send_with_results: None,
    })
}

/// A signed transaction that departs from the signable one in one part alone
/// (its version, its lock time, its count of outputs or of inputs, an
/// input's sequence, an output's amount) is refused in the reference's words
/// (`assertRevelationTransactionTemplate`, `IdentityClient.ts:174-200,
/// 917-932` at `ts-stack@edf6e03`), nothing broadcast and the action aborted
/// (#705, the complete run's survivors at `revoke.rs:498-517`).
#[tokio::test]
async fn a_signed_transaction_departing_in_one_part_is_refused_705() {
    let v = vector();
    let r = run(&v, "second_output_matches");
    const TEMPLATE: &str = "Signed revelation transaction substituted the authorized template";
    const INPUT: &str = "Signed revelation transaction substituted an authorized input";
    const OUTPUT: &str = "Signed revelation transaction substituted an authorized output";
    let extra_output = || TransactionOutput::new(5, LockingScript::from_hex("51").unwrap());
    let cases: Vec<(&str, bsv_rs::Result<SignActionResult>, &str)> = vec![
        (
            "version",
            signed_with(r, |tx| tx.set_version(tx.version() + 1)),
            TEMPLATE,
        ),
        (
            "lock time",
            signed_with(r, |tx| tx.set_lock_time(tx.lock_time() + 1)),
            TEMPLATE,
        ),
        (
            "an output more",
            signed_with(r, |tx| tx.add_output(extra_output()).unwrap()),
            TEMPLATE,
        ),
        (
            "an input more",
            signed_with(r, |tx| {
                let mut input = TransactionInput::new("33".repeat(32).parse().unwrap(), 7);
                input.unlocking_script = Some(UnlockingScript::from_hex("51").unwrap());
                tx.inputs_mut().push(input);
            }),
            TEMPLATE,
        ),
        (
            "a sequence",
            signed_with(r, |tx| tx.inputs_mut()[0].sequence ^= 1),
            INPUT,
        ),
        (
            "an amount",
            signed_with(r, |tx| {
                let output = &mut tx.outputs_mut()[0];
                output.satoshis = output.satoshis.map(|s| s + 1);
            }),
            OUTPUT,
        ),
    ];
    for (name, answer, words) in cases {
        let (wallet, verdict, sent) = revoke(
            &v.serial_number,
            outputs(&v.lookups.both, &[0, 1]),
            r.signable_tx.as_deref(),
            vec![answer],
        )
        .await;
        assert_eq!(
            verdict,
            Err(Error::IdentityError(words.to_string())),
            "{name}"
        );
        assert_eq!(sent, Vec::<String>::new(), "{name}");
        assert_eq!(
            wallet.calls().last(),
            Some(&wallet_call!(abort_action)),
            "{name}"
        );
    }
}

/// The reference's method name as this crate's.
fn snake(name: &str) -> &'static str {
    match name {
        "getPublicKey" => wallet_call!(get_public_key),
        "createSignature" => wallet_call!(create_signature),
        "verifySignature" => wallet_call!(verify_signature),
        "createAction" => wallet_call!(create_action),
        "signAction" => wallet_call!(sign_action),
        "abortAction" => wallet_call!(abort_action),
        other => panic!("no name for {other}"),
    }
}
