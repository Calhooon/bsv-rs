//! The shared rule's classification tests, independent of an identity client.
#![cfg(test)]
use super::*;
use crate::overlay::{LookupResolver, LookupResolverConfig};
use crate::script::LockingScript;
use crate::transaction::{Beef, MerklePath, TransactionInput, TransactionOutput};
use crate::wallet::{ReviewActionResult, ReviewActionsRefusal};

fn review() -> Error {
    Error::WalletReviewActions(Box::new(ReviewActionsRefusal::new(vec![
        ReviewActionResult {
            txid: Some(crate::transaction::Txid::from_display_bytes([0x22; 32])),
            status: ReviewActionResultStatus::DoubleSpend,
            competing_txs: Some(vec![crate::transaction::Txid::from_display_bytes(
                [0x33; 32],
            )]),
            competing_beef: Some(vec![1]),
        },
    ])))
}

#[test]
fn only_structured_double_spend_evidence_qualifies_for_retry() {
    assert!(evidence(&review()).is_some());
    assert!(evidence(&Error::WalletError("double spend".into())).is_none());
    let Error::WalletReviewActions(mut error) = review() else {
        unreachable!()
    };
    error.review_action_results[0].status = ReviewActionResultStatus::Success;
    assert!(evidence(&Error::WalletReviewActions(error)).is_none());
}

#[test]
fn absent_empty_or_duplicate_competing_evidence_is_not_retried() {
    let Error::WalletReviewActions(error) = review() else {
        unreachable!()
    };
    let id = crate::transaction::Txid::from_display_bytes([0x33; 32]);
    for (txids, beef) in [
        (None, Some(vec![1])),
        (Some(vec![]), Some(vec![1])),
        (Some(vec![id; 2]), Some(vec![1])),
        (Some(vec![id]), None),
        (Some(vec![id]), Some(vec![])),
    ] {
        let mut error = error.clone();
        error.review_action_results[0].competing_txs = txids;
        error.review_action_results[0].competing_beef = beef;
        assert!(evidence(&Error::WalletReviewActions(error)).is_none());
    }
}

#[test]
fn review_result_and_competing_transaction_counts_are_bounded() {
    let Error::WalletReviewActions(mut error) = review() else {
        unreachable!()
    };
    error.review_action_results = vec![error.review_action_results[0].clone(); 257];
    assert!(evidence(&Error::WalletReviewActions(error.clone())).is_none());
    error.review_action_results.truncate(256);
    assert!(evidence(&Error::WalletReviewActions(error.clone())).is_some());
    error.review_action_results.truncate(1);
    error.review_action_results[0].competing_txs = Some(vec![
            crate::transaction::Txid::from_display_bytes([0x33; 32]);
            257
        ]);
    assert!(evidence(&Error::WalletReviewActions(error)).is_none());
}

#[tokio::test]
async fn success_and_unrelated_errors_never_request_a_broadcaster() {
    let result = with_wallet_double_spend_retry(
        || async { Ok(42) },
        || panic!("successful operation must not synchronize"),
        Error::OverlayError,
        BeefLinkLimits::default(),
        BeefParseBudget::unbounded(),
    )
    .await;
    assert_eq!(result, Ok(42));
    let error = Error::WalletError("double spend".into());
    let result = with_wallet_double_spend_retry(
        || async { Err::<(), _>(error.clone()) },
        || panic!("unstructured error must not synchronize"),
        Error::OverlayError,
        BeefLinkLimits::default(),
        BeefParseBudget::unbounded(),
    )
    .await;
    assert_eq!(result, Err(error));
}

#[tokio::test]
async fn malformed_competing_beef_keeps_the_callers_error_category() {
    let result = with_wallet_double_spend_retry(
        || async { Err::<(), _>(review()) },
        || {
            // No host or tracker exists even if malformed evidence reached discovery.
            let resolver = LookupResolver::new(LookupResolverConfig {
                host_overrides: Some(std::iter::once(("ls_ship".into(), vec![])).collect()),
                slap_trackers: Some(vec![]),
                ..Default::default()
            })?;
            TopicBroadcaster::new(
                vec!["tm_test".into()],
                crate::overlay::TopicBroadcasterConfig {
                    resolver: Some(Arc::new(resolver)),
                    ..Default::default()
                },
            )
            .map(Arc::new)
        },
        Error::OverlayError,
        BeefLinkLimits::default(),
        BeefParseBudget::unbounded(),
    )
    .await;
    assert_eq!(
        result,
        Err(Error::OverlayError(
            "Wallet returned malformed competing transaction evidence.".into()
        ))
    );
}

/// A BEEF of a coinbase-proven source and a chain of `n` distinct unproven
/// parents, built by this crate's own writer; returns the bytes and the
/// chain-top `Txid`. The chain links to a form whose heap grows with
/// its length, which the per-link byte and heap bounds leave uncounted.
fn competing_chain(n: u32) -> (Vec<u8>, crate::transaction::Txid) {
    fn op_true() -> LockingScript {
        LockingScript::from_binary(&[0x51]).unwrap()
    }
    let mut source = Transaction::new();
    source
        .add_input(TransactionInput::new("22".repeat(32).parse().unwrap(), 0))
        .unwrap();
    source
        .add_output(TransactionOutput::new(1000, op_true()))
        .unwrap();
    let src_id = source.id();
    let mut beef = Beef::new();
    let bump = beef.merge_bump(MerklePath::from_coinbase_txid(
        src_id.parse().unwrap(),
        800_000,
    ));
    beef.merge_raw_tx(source.to_binary(), Some(bump)).unwrap();
    let mut prev = src_id;
    let mut top = prev.clone();
    for _ in 0..n {
        let mut t = Transaction::new();
        t.add_input(TransactionInput::new(prev.parse().unwrap(), 0))
            .unwrap();
        t.add_output(TransactionOutput::new(1, op_true())).unwrap();
        let id = t.id();
        beef.merge_raw_tx(t.to_binary(), None).unwrap();
        prev = id.clone();
        top = id;
    }
    let txid = crate::transaction::Txid::from_hex(&top).unwrap();
    (beef.to_binary().unwrap(), txid)
}

#[tokio::test]
async fn a_form_ceiling_refuses_a_deep_competing_chain_before_it_is_broadcast() {
    // The competing BEEF is outside bytes the wallet relayed. Under a whole-form
    // ceiling the link is refused before the clone, so the broadcaster is never
    // reached; without a ceiling the link runs under the default byte and heap
    // bounds, exactly as before (bsv-rs #749). The form-ceiling refusal is a
    // resource decline and surfaces as its own answer, not as malformed evidence
    // (bsv-rs #1390: a decline is its own answer at every door).
    let (beef, top) = competing_chain(60);
    // The chain top is the BEEF's own subject, so the refusal below is the
    // ceiling's and not a txid the BEEF does not hold (#843, W1).
    assert_eq!(
        Transaction::from_beef_subject(&beef, Some(top))
            .unwrap()
            .txid(),
        top
    );
    let error = Error::WalletReviewActions(Box::new(ReviewActionsRefusal::new(vec![
        ReviewActionResult {
            txid: Some(crate::transaction::Txid::from_display_bytes([0x22; 32])),
            status: ReviewActionResultStatus::DoubleSpend,
            competing_txs: Some(vec![top]),
            competing_beef: Some(beef),
        },
    ])));
    let limits = BeefLinkLimits::default().with_max_linked_form_heap_bytes(Some(8 * 1024));
    let result = with_wallet_double_spend_retry(
        || async { Err::<(), _>(error.clone()) },
        || {
            // A broadcaster with no host: reached only if the link were NOT
            // refused first (the pre-fold path), where its failure is a different
            // error than the form refusal's.
            let resolver = LookupResolver::new(LookupResolverConfig {
                host_overrides: Some(std::iter::once(("ls_ship".into(), vec![])).collect()),
                slap_trackers: Some(vec![]),
                ..Default::default()
            })?;
            TopicBroadcaster::new(
                vec!["tm_test".into()],
                crate::overlay::TopicBroadcasterConfig {
                    resolver: Some(Arc::new(resolver)),
                    ..Default::default()
                },
            )
            .map(Arc::new)
        },
        Error::OverlayError,
        limits,
        BeefParseBudget::unbounded(),
    )
    .await;
    assert!(
        matches!(result, Err(ref e) if e.is_decline()),
        "the form ceiling refuses the competing chain's link before broadcast, surfacing the decline as its own answer: {result:?}"
    );
    assert_ne!(
        result,
        Err(Error::OverlayError(
            "Wallet returned malformed competing transaction evidence.".into()
        )),
        "a form-ceiling decline is not read as malformed evidence"
    );
}

/// The competing txid names an entry as its 64 lower-case hex digits alone
/// (#843b): the same txid in upper case, its BEEF holding the transaction, is
/// refused as malformed evidence before any broadcast, never read through the
/// typed door and then found to differ from its own text.
#[tokio::test]
async fn an_upper_case_competing_txid_is_malformed_evidence_843b() {
    let (beef, top) = competing_chain(1);
    let upper = top.to_string().to_ascii_uppercase();
    assert_ne!(upper, top.to_string(), "the text is changed by its case");
    let evidence = [Evidence {
        beef: &beef,
        txids: vec![upper],
    }];
    // A broadcaster with no host: a broadcast, if one were asked, fails in
    // other words than the two this test tells apart.
    let resolver = LookupResolver::new(LookupResolverConfig {
        host_overrides: Some(std::iter::once(("ls_ship".into(), vec![])).collect()),
        slap_trackers: Some(vec![]),
        ..Default::default()
    })
    .unwrap();
    let broadcaster = TopicBroadcaster::new(
        vec!["tm_test".into()],
        crate::overlay::TopicBroadcasterConfig {
            resolver: Some(Arc::new(resolver)),
            ..Default::default()
        },
    )
    .unwrap();
    let result = synchronize(
        &evidence,
        &broadcaster,
        Error::OverlayError,
        &BeefLinkLimits::default(),
        &BeefParseBudget::unbounded(),
    )
    .await;
    assert_eq!(
        result,
        Err(Error::OverlayError(
            "Wallet returned malformed competing transaction evidence.".into()
        ))
    );
}

/// A competing BEEF whose one transaction carries `extra` further empty
/// outputs beside a spendable one, so its per-element struct overhead is
/// disproportionate to its wire bytes; its subject is the fat transaction.
fn competing_fat(extra: u32) -> (Vec<u8>, crate::transaction::Txid) {
    let op_true = || LockingScript::from_binary(&[0x51]).unwrap();
    let mut source = Transaction::new();
    source
        .add_input(TransactionInput::new("33".repeat(32).parse().unwrap(), 0))
        .unwrap();
    source
        .add_output(TransactionOutput::new(1000, op_true()))
        .unwrap();
    let src_id = source.id();
    let mut beef = Beef::new();
    let bump = beef.merge_bump(MerklePath::from_coinbase_txid(
        src_id.parse().unwrap(),
        800_000,
    ));
    beef.merge_raw_tx(source.to_binary(), Some(bump)).unwrap();
    let mut tx = Transaction::new();
    tx.add_input(TransactionInput::new(src_id.parse().unwrap(), 0))
        .unwrap();
    tx.add_output(TransactionOutput::new(1, op_true())).unwrap();
    for _ in 0..extra {
        tx.add_output(TransactionOutput::new(1, LockingScript::new()))
            .unwrap();
    }
    let top = tx.id();
    beef.merge_raw_tx(tx.to_binary(), None).unwrap();
    (
        beef.to_binary().unwrap(),
        crate::transaction::Txid::from_hex(&top).unwrap(),
    )
}

/// The competing double-spend evidence read takes the configured parse budget
/// (bsv-rs#1244): a disproportionate competing BEEF is read under an unbounded
/// budget (reaching the hostless broadcaster, a different error) and declined
/// under a budget below its per-element overhead before any broadcast. The
/// decline is its own answer, a [`Error::BeefResourceLimit`], never read as
/// malformed competing evidence (bsv-rs#1390). RED without the budget (the
/// read through the plain `from_beef_with_limits`), and RED without the
/// decline distinction (the decline read as malformed).
#[tokio::test]
async fn a_parse_budget_refuses_a_disproportionate_competing_beef_before_broadcast_1390() {
    let (beef, top) = competing_fat(4000);
    let error = || {
        Error::WalletReviewActions(Box::new(ReviewActionsRefusal::new(vec![
            ReviewActionResult {
                txid: Some(crate::transaction::Txid::from_display_bytes([0x44; 32])),
                status: ReviewActionResultStatus::DoubleSpend,
                competing_txs: Some(vec![top]),
                competing_beef: Some(beef.clone()),
            },
        ])))
    };
    let broadcaster = || {
        let resolver = LookupResolver::new(LookupResolverConfig {
            host_overrides: Some(std::iter::once(("ls_ship".into(), vec![])).collect()),
            slap_trackers: Some(vec![]),
            ..Default::default()
        })?;
        TopicBroadcaster::new(
            vec!["tm_test".into()],
            crate::overlay::TopicBroadcasterConfig {
                resolver: Some(Arc::new(resolver)),
                ..Default::default()
            },
        )
        .map(Arc::new)
    };
    let malformed =
        Error::OverlayError("Wallet returned malformed competing transaction evidence.".into());
    // A budget below the competing BEEF's per-element overhead: the decline
    // surfaces as its own answer before any broadcast, never as malformed
    // evidence (bsv-rs#1390).
    let low = with_wallet_double_spend_retry(
        || async { Err::<(), _>(error()) },
        broadcaster,
        Error::OverlayError,
        BeefLinkLimits::default(),
        BeefParseBudget::per_parse_bytes(Some(4 * 1024)),
    )
    .await;
    assert!(
        matches!(low, Err(ref e) if e.is_decline()),
        "the parse budget declines the competing BEEF before broadcast as its own answer: {low:?}"
    );
    assert_ne!(
        low,
        Err(malformed.clone()),
        "a decline is not read as malformed competing evidence"
    );
    // An unbounded budget reads it and reaches the hostless broadcaster: a
    // different error, so the budget (not another bound) decided above.
    let unbounded = with_wallet_double_spend_retry(
        || async { Err::<(), _>(error()) },
        broadcaster,
        Error::OverlayError,
        BeefLinkLimits::default(),
        BeefParseBudget::unbounded(),
    )
    .await;
    assert!(
        !matches!(unbounded, Err(ref e) if e.is_decline()),
        "an unbounded budget reads the competing BEEF, as before: {unbounded:?}"
    );
}
