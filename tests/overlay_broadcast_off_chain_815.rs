//! #815: what `TopicBroadcaster::broadcast_tx` does before it asks any
//! host, as the reference's `broadcast` does it (`ts-stack@edf6e03`
//! `packages/sdk/src/overlay-tools/SHIPBroadcaster.ts`):
//!
//! ```text
//! 456:     const rawOffChainValues =
//! 457:       tx.metadata instanceof Map
//! 458:         ? (tx.metadata.get('OffChainValues') as number[] | undefined)
//! 459:         : (tx.metadata?.OffChainValues as number[] | undefined)
//! 460:     if (rawOffChainValues !== undefined && !isExactByteArray(rawOffChainValues)) {
//! 461:       throw new TypeError('Transaction off-chain values must be a dense byte array.')
//! 462:     }
//! 463:     const offChainValues = rawOffChainValues === undefined ? undefined : [...rawOffChainValues]
//! 464:     try {
//! 465:       beef = tx.toBEEF()
//! 466:     } catch {
//! 467:       throw new Error(
//! 468:         'Transactions sent via SHIP to Overlay Services must be serializable to BEEF format.'
//! ```
//!
//! `isExactByteArray` (`:129-144`) takes an array whose every element is an
//! integer (`Number.isInteger`) from 0 to 255. The recorded advertisements
//! of `vectors/ship_requirements_tb_acks.json` travel through a real
//! `LookupResolver` (the `ls_ship` host an `.invalid` override, a scripted
//! lookup facilitator that counts its questions) and the broadcast through
//! a facilitator that keeps what it is sent. Nothing is dialled.
#![cfg(feature = "overlay")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use bsv_rs::overlay::{
    AdmittanceInstructions, LookupAnswer, LookupQuestion, LookupResolver, LookupResolverConfig,
    OutputListItem, OverlayBroadcastFacilitator, OverlayLookupFacilitator, Steak, TaggedBEEF,
    TopicBroadcaster, TopicBroadcasterConfig,
};
use bsv_rs::transaction::Transaction;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

const REFUSAL: &str = "Transaction off-chain values must be a dense byte array.";
const BEEF_SENTENCE: &str =
    "Transactions sent via SHIP to Overlay Services must be serializable to BEEF format";

fn recorded() -> &'static Value {
    static V: OnceLock<Value> = OnceLock::new();
    V.get_or_init(|| {
        serde_json::from_str(include_str!("vectors/ship_requirements_tb_acks.json")).unwrap()
    })
}

/// A lookup facilitator answering the recorded advertisements and counting
/// its questions.
struct Scripted(LookupAnswer, AtomicUsize);

#[async_trait::async_trait]
impl OverlayLookupFacilitator for Scripted {
    async fn lookup(
        &self,
        _url: &str,
        _question: &LookupQuestion,
        _timeout_ms: Option<u64>,
    ) -> bsv_rs::Result<LookupAnswer> {
        self.1.fetch_add(1, Ordering::SeqCst);
        Ok(self.0.clone())
    }
}

/// A broadcast facilitator admitting an output under every topic and
/// keeping the off-chain values of each submission.
#[derive(Default)]
struct Keeping(Mutex<Vec<Option<Vec<u8>>>>);

#[async_trait::async_trait]
impl OverlayBroadcastFacilitator for Keeping {
    async fn send(&self, _url: &str, tagged: &TaggedBEEF) -> bsv_rs::Result<Steak> {
        self.0.lock().unwrap().push(tagged.off_chain_values.clone());
        Ok(tagged
            .topics
            .iter()
            .map(|t| {
                (
                    t.clone(),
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

/// A broadcaster over the recorded topics and advertisements, the lookup
/// facilitator that counts and the broadcast facilitator that keeps.
fn broadcaster() -> (TopicBroadcaster, Arc<Scripted>, Arc<Keeping>) {
    static N: AtomicUsize = AtomicUsize::new(0);
    let n = N.fetch_add(1, Ordering::Relaxed);
    let outputs = recorded()["advertisements"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| OutputListItem::new(hex::decode(a["beef"].as_str().unwrap()).unwrap(), 0))
        .collect();
    let lookup = Arc::new(Scripted(
        LookupAnswer::OutputList { outputs },
        AtomicUsize::new(0),
    ));
    let resolver = Arc::new(
        LookupResolver::new(
            LookupResolverConfig::default()
                .with_facilitator(Some(lookup.clone()))
                .with_slap_trackers(Some(vec![]))
                .with_host_overrides(Some(HashMap::from([(
                    "ls_ship".to_string(),
                    vec![format!(
                        "https://ls-ship-{n}.broadcast-off-chain-815-rs.invalid"
                    )],
                )]))),
        )
        .expect("a resolver"),
    );
    let keeping = Arc::new(Keeping::default());
    let topics = recorded()["topics"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t.as_str().unwrap().to_string())
        .collect();
    let broadcaster = TopicBroadcaster::new(
        topics,
        TopicBroadcasterConfig::default()
            .with_resolver(Some(resolver))
            .with_facilitator(Some(keeping.clone())),
    )
    .unwrap();
    (broadcaster, lookup, keeping)
}

fn subject() -> Transaction {
    Transaction::from_beef(
        &hex::decode(recorded()["advertisements"][0]["beef"].as_str().unwrap()).unwrap(),
        None,
    )
    .unwrap()
}

fn with_off_chain(value: Value) -> Transaction {
    let mut tx = subject();
    tx.metadata.insert("OffChainValues".to_string(), value);
    tx
}

/// Off-chain values that are no array of integers from 0 to 255 fail the
/// broadcast in the reference's words (`:460-462`), before `ls_ship` is
/// asked and with nothing sent; the failure carries the transaction's id
/// and this crate's code (the reference throws and has none). Until #815
/// each of these was dropped and the transaction sent without off-chain
/// values.
#[tokio::test]
async fn off_chain_values_that_are_no_byte_array_fail_the_broadcast_before_any_host_is_asked_815() {
    for value in [
        json!("0102"),
        json!(null),
        json!(true),
        json!(7),
        json!({ "0": 1, "1": 2 }),
        json!([256]),
        json!([-1]),
        json!([1.5]),
        json!([-0.5]),
        json!([1e300]),
        json!([256.0]),
        json!([-1.0]),
        json!([255.5]),
        json!(["1"]),
        json!([1, null, 3]),
        json!([[1]]),
        json!([0, 255, 256]),
    ] {
        let (b, lookup, keeping) = broadcaster();
        let tx = with_off_chain(value.clone());
        let failure = match b.broadcast_tx(&tx).await {
            Err(failure) => failure,
            Ok(sent) => panic!("{value}: sent ({})", sent.message),
        };
        assert_eq!(failure.code, "ERR_OFF_CHAIN_VALUES", "{value}");
        assert_eq!(failure.description, REFUSAL, "{value}");
        assert_eq!(failure.txid, Some(tx.txid()), "{value}");
        assert_eq!(lookup.1.load(Ordering::SeqCst), 0, "{value}");
        assert!(keeping.0.lock().unwrap().is_empty(), "{value}");
    }
}

/// Off-chain values that are bytes travel to every interested host as
/// given; a JSON number that is an integer by `Number.isInteger` is its
/// byte however it is written (`7.0`, `2e0`, `-0.0`), the empty array is
/// the empty values, and a transaction naming none sends none.
#[tokio::test]
async fn off_chain_values_that_are_bytes_are_sent_to_every_interested_host_815() {
    for (value, bytes) in [
        (Some(json!([0, 255, 7])), Some(vec![0u8, 255, 7])),
        (Some(json!([])), Some(vec![])),
        (
            Some(json!([7.0, 2e0, -0.0, 255.0])),
            Some(vec![7, 2, 0, 255]),
        ),
        (None, None),
    ] {
        let (b, lookup, keeping) = broadcaster();
        let tx = match &value {
            Some(v) => with_off_chain(v.clone()),
            None => subject(),
        };
        if let Err(failure) = b.broadcast_tx(&tx).await {
            panic!("{value:?}: {} {}", failure.code, failure.description);
        }
        assert_eq!(lookup.1.load(Ordering::SeqCst), 1, "{value:?}");
        let sent = keeping.0.lock().unwrap().clone();
        assert!(!sent.is_empty(), "{value:?}");
        for submission in sent {
            assert_eq!(submission, bytes, "{value:?}");
        }
    }
}

/// Both faults at once: the off-chain values are judged ahead of the BEEF
/// (`:460-462` before `:464-470`), so a transaction no BEEF writer writes
/// (an output of 2^53 satoshis) whose off-chain values are no bytes is
/// refused for the values.
#[tokio::test]
async fn off_chain_values_are_judged_ahead_of_the_beef_815() {
    let (b, lookup, keeping) = broadcaster();
    let mut tx = with_off_chain(json!("no bytes"));
    tx.outputs_mut()[0].satoshis = Some(1 << 53);
    let failure = b.broadcast_tx(&tx).await.unwrap_err();
    assert_eq!(failure.code, "ERR_OFF_CHAIN_VALUES");
    assert_eq!(failure.description, REFUSAL);
    assert_eq!(lookup.1.load(Ordering::SeqCst), 0);
    assert!(keeping.0.lock().unwrap().is_empty());
}

/// Stated: a transaction no BEEF writer writes fails as
/// `ERR_BEEF_SERIALIZATION` with the reference's sentence less its full
/// stop, then `: ` and the writer's own error, where the reference's
/// description is the sentence alone, ending `format.` (`:467-469`). Kept:
/// the cause is the caller's to read and the text one a caller may match.
/// Byte values beside it change nothing: the values pass, the BEEF fails.
#[tokio::test]
async fn an_unwritable_beef_is_described_by_the_references_sentence_and_its_cause_stated_815() {
    let (b, lookup, keeping) = broadcaster();
    let mut tx = with_off_chain(json!([1, 2, 3]));
    tx.outputs_mut()[0].satoshis = Some(1 << 53);
    let cause = tx.to_beef(true).unwrap_err().to_string();
    assert!(!cause.is_empty());
    let failure = b.broadcast_tx(&tx).await.unwrap_err();
    assert_eq!(failure.code, "ERR_BEEF_SERIALIZATION");
    assert_eq!(failure.description, format!("{BEEF_SENTENCE}: {cause}"));
    assert_ne!(failure.description, format!("{BEEF_SENTENCE}."));
    assert_eq!(failure.txid, Some(tx.txid()));
    assert_eq!(lookup.1.load(Ordering::SeqCst), 0);
    assert!(keeping.0.lock().unwrap().is_empty());
}
