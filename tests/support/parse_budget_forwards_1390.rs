//! The harness of `tests/beef_parse_budget_forwards_1390.rs` (bsv-rs#1390):
//! a bundle whose per-element struct overhead is large for a small wire
//! (built by this crate's own writers), the two budgets the tests compare, a
//! lookup facilitator that answers every host with one fixed answer and so
//! reaches no network, a resolver over it, and a loopback host on a port the
//! kernel picks for the HTTP doors. Tests alone.
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use bsv_rs::overlay::{
    LookupAnswer, LookupQuestion, LookupResolver, LookupResolverConfig, NetworkPreset,
    OutputListItem, OverlayLookupFacilitator,
};
use bsv_rs::script::LockingScript;
use bsv_rs::transaction::{
    Beef, BeefParseBudget, Transaction, TransactionInput, TransactionOutput,
};
use bsv_rs::Error;

/// The further empty outputs that make a bundle's per-element struct
/// overhead disproportionate to its wire.
pub(crate) const EXTRA: u32 = 4000;

/// A budget above an honest bundle's per-element overhead (a token, a
/// listing's transaction, a wallet's own small transaction) and below the
/// overhead of [`EXTRA`] empty outputs.
pub(crate) fn low() -> BeefParseBudget {
    BeefParseBudget::per_parse_bytes(Some(64 * 1024))
}

/// A transaction spending a made-up outpoint whose output 0 is `first` of
/// `satoshis`, followed by `extra` empty outputs of one satoshi.
pub(crate) fn transaction(first: LockingScript, satoshis: u64, extra: u32) -> Transaction {
    let mut tx = Transaction::new();
    tx.add_input(TransactionInput::new("11".repeat(32).parse().unwrap(), 0))
        .unwrap();
    tx.add_output(TransactionOutput::new(satoshis, first))
        .unwrap();
    for _ in 0..extra {
        tx.add_output(TransactionOutput::new(1, LockingScript::new()))
            .unwrap();
    }
    tx
}

/// The BEEF holding `txs` as raw entries, in order.
pub(crate) fn beef_of(txs: &[&Transaction]) -> Vec<u8> {
    let mut beef = Beef::new();
    for tx in txs {
        beef.merge_raw_tx(tx.to_binary(), None).unwrap();
    }
    beef.to_binary().unwrap()
}

/// A disproportionate transaction (`first` of one satoshi at output 0,
/// [`EXTRA`] empty outputs after it) and the BEEF holding it alone.
pub(crate) fn disproportionate(first: LockingScript) -> (Transaction, Vec<u8>) {
    let tx = transaction(first, 1, EXTRA);
    let beef = beef_of(&[&tx]);
    (tx, beef)
}

/// `OP_1`.
pub(crate) fn op_true() -> LockingScript {
    LockingScript::from_binary(&[0x51]).unwrap()
}

/// One output of `beef` at `index`, as a lookup answer.
pub(crate) fn one_output(beef: Vec<u8>, index: u32) -> LookupAnswer {
    LookupAnswer::OutputList {
        outputs: vec![OutputListItem::new(beef, index)],
    }
}

/// Answers every host with one fixed answer: no request leaves the process.
pub(crate) struct OneAnswer(pub LookupAnswer);

#[async_trait]
impl OverlayLookupFacilitator for OneAnswer {
    async fn lookup(
        &self,
        _url: &str,
        _question: &LookupQuestion,
        _timeout_ms: Option<u64>,
    ) -> bsv_rs::Result<LookupAnswer> {
        Ok(self.0.clone())
    }
}

/// A resolver whose `service` resolves to one host answered by [`OneAnswer`].
/// Its own budget stays the default (unbounded), so the output reaches the
/// door under test and the door's configured budget decides.
pub(crate) fn resolver_answering(service: &str, answer: LookupAnswer) -> LookupResolver {
    let mut overrides = HashMap::new();
    overrides.insert(
        service.to_string(),
        vec!["https://budget-1390-host.example".to_string()],
    );
    LookupResolver::new(
        LookupResolverConfig::default()
            .with_network_preset(NetworkPreset::Mainnet)
            .with_facilitator(Some(
                Arc::new(OneAnswer(answer)) as Arc<dyn OverlayLookupFacilitator>
            ))
            .with_slap_trackers(Some(vec![]))
            .with_host_overrides(Some(overrides)),
    )
    .expect("a resolver")
}

/// A parse-budget decline, as each door answers it: the decline class, or
/// the default facilitator's reputation-neutral `beefParseBudget` limit.
pub(crate) fn is_decline(error: &Error) -> bool {
    error.is_decline()
}

/// A binary aggregated lookup answer: the outpoints (display-order txid hex,
/// index, no context), then the BEEF.
pub(crate) fn binary_answer(outpoints: &[(&str, u8)], beef: &[u8]) -> Vec<u8> {
    let mut body = vec![u8::try_from(outpoints.len()).unwrap()];
    for (txid, index) in outpoints {
        body.extend(bsv_rs::primitives::from_hex(txid).unwrap());
        body.push(*index);
        body.push(0);
    }
    body.extend_from_slice(beef);
    body
}

/// A loopback host on a port the kernel picks, answering `POST /<route>`
/// with `body` of `content_type` at `status`.
pub(crate) async fn host(
    route: &str,
    status: u16,
    content_type: &str,
    body: Vec<u8>,
) -> wiremock::MockServer {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(format!("/{route}")))
        .respond_with(
            ResponseTemplate::new(status)
                .set_body_bytes(body)
                .append_header("Content-Type", content_type),
        )
        .mount(&server)
        .await;
    server
}
