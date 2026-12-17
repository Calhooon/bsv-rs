#![cfg(test)]

use super::*;
use crate::primitives::PrivateKey;
use crate::wallet::{ProtoWallet, Protocol as WalletProtocol, SecurityLevel};

/// A facilitator answering one host's lookup with a fixed answer (bsv-rs#1390).
struct OneHost1390(crate::overlay::LookupAnswer);
#[async_trait::async_trait]
impl crate::overlay::OverlayLookupFacilitator for OneHost1390 {
    async fn lookup(
        &self,
        _url: &str,
        _q: &crate::overlay::LookupQuestion,
        _t: Option<u64>,
    ) -> Result<crate::overlay::LookupAnswer> {
        Ok(self.0.clone())
    }
}

/// A lookup answer whose subject carries a validly signed basket definition at
/// output 0 and `extra` further empty outputs: `extra` large makes its
/// per-element overhead disproportionate (bsv-rs#1390).
async fn disproportionate_basket_answer_1390(extra: u32) -> crate::overlay::LookupAnswer {
    use crate::script::LockingScript;
    use crate::transaction::{Beef, Transaction, TransactionInput, TransactionOutput};
    let operator = ProtoWallet::new(Some(PrivateKey::from_hex(&"a5".repeat(32)).unwrap()));
    let fields = BasketDefinitionData::new("basket1390", "Basket 1390")
        .with_icon_url("https://icon-1390.example")
        .with_description("the parse-budget basket")
        .with_documentation_url("https://docs-1390.example")
        .to_pushdrop_fields(&operator.identity_key().to_hex());
    let script =
        crate::registry::token::lock_definition(&operator, DefinitionType::Basket, fields, None)
            .await
            .expect("a valid signed basket definition");
    let mut subject = Transaction::new();
    subject
        .add_input(TransactionInput::new("11".repeat(32).parse().unwrap(), 0))
        .unwrap();
    subject
        .add_output(TransactionOutput::new(1, script))
        .unwrap();
    for _ in 0..extra {
        subject
            .add_output(TransactionOutput::new(1, LockingScript::new()))
            .unwrap();
    }
    let mut beef = Beef::new();
    beef.merge_raw_tx(subject.to_binary(), None).unwrap();
    crate::overlay::LookupAnswer::OutputList {
        outputs: vec![crate::overlay::OutputListItem::new(
            beef.to_binary().unwrap(),
            0,
        )],
    }
}

/// Whether `resolve_basket` surfaces the answer's definition when the client's
/// configured parse budget is `budget` and its resolver answers `answer`.
async fn basket_resolve_found_1390(
    answer: crate::overlay::LookupAnswer,
    budget: crate::transaction::BeefParseBudget,
) -> bool {
    use crate::overlay::{LookupResolver, LookupResolverConfig, OverlayLookupFacilitator};
    let service = DefinitionType::Basket.lookup_service().to_string();
    let overrides =
        std::iter::once((service, vec!["https://reg-1390-host:8080".to_string()])).collect();
    let resolver = LookupResolver::new(
        LookupResolverConfig::default()
            .with_facilitator(Some(
                Arc::new(OneHost1390(answer)) as Arc<dyn OverlayLookupFacilitator>
            ))
            .with_slap_trackers(Some(vec![]))
            .with_host_overrides(Some(overrides)),
    )
    .unwrap();
    let client = RegistryClient::new(
        ProtoWallet::new(None),
        RegistryClientConfig::new()
            .with_resolver(Arc::new(resolver))
            .with_beef_parse_budget(budget),
    );
    !client
        .resolve_basket(BasketQuery::default())
        .await
        .unwrap()
        .is_empty()
}

/// The resolve door forwards the client's configured parse budget to the
/// registry reader (bsv-rs#1390): a validly signed basket definition at the
/// subject output of a disproportionate overlay answer is surfaced under an
/// unbounded configured budget and dropped under a budget below the answer's
/// per-element overhead. RED if the door passes an unbounded budget instead of
/// `self.config.beef_parse_budget`.
#[tokio::test]
async fn resolve_basket_forwards_the_configured_parse_budget_1390() {
    use crate::transaction::BeefParseBudget;
    let answer = disproportionate_basket_answer_1390(4000).await;
    assert!(
        basket_resolve_found_1390(answer.clone(), BeefParseBudget::unbounded()).await,
        "an unbounded configured budget surfaces the definition"
    );
    assert!(
        !basket_resolve_found_1390(answer, BeefParseBudget::per_parse_bytes(Some(4 * 1024))).await,
        "a configured budget below the answer's per-element overhead drops the output"
    );
}

/// Fold3 point 5b (carry guard): the release's relocated registry reader
/// (`read_definitions`) reads only one output's own script, so it parses the
/// subject alone via `from_beef_subject` and links NOTHING on an untrusted
/// overlay answer. A validly signed basket definition (built by the
/// production signer `token::lock_definition`) sits at the subject output of
/// an answer whose shared-parent ancestry the linking door refuses; the
/// reader surfaces it. Reverting `read_definitions` to `from_beef` refuses
/// the whole answer before its output is read, dropping the definition — RED.
#[tokio::test]
async fn the_relocated_registry_reader_links_nothing_on_a_hostile_answer() {
    use crate::primitives::PrivateKey;
    use crate::script::{LockingScript, UnlockingScript};
    use crate::transaction::{Beef, MerklePath, Transaction, TransactionInput, TransactionOutput};
    use crate::wallet::ProtoWallet;
    const FAN: usize = 120;

    let operator = ProtoWallet::new(Some(PrivateKey::from_hex(&"a5".repeat(32)).unwrap()));
    let operator_hex = operator.identity_key().to_hex();
    let basket = BasketDefinitionData::new("basket749", "Basket 749")
        .with_icon_url("https://icon-749.example")
        .with_description("the 749 fold3 basket")
        .with_documentation_url("https://docs-749.example");
    let fields = basket.to_pushdrop_fields(&operator_hex);
    let script =
        crate::registry::token::lock_definition(&operator, DefinitionType::Basket, fields, None)
            .await
            .expect("a valid signed basket definition");

    // A hostile amplifying BEEF: a shared parent of 120 x 2 KiB outputs spent
    // by 120 inputs re-materializes ~29 MiB past the 16 MiB default, so a
    // linking parse refuses it; the subject carries the signed definition at
    // output 0 (1 satoshi, the overlay admission value), `FAN` above.
    let filler = LockingScript::from_binary(&vec![0u8; 2 * 1024]).unwrap();
    let mut parent = Transaction::new();
    let mut funding = TransactionInput::new("11".repeat(32).parse().unwrap(), 0);
    funding.unlocking_script = Some(UnlockingScript::new());
    parent.inputs_mut().push(funding);
    for _ in 0..FAN {
        parent
            .outputs_mut()
            .push(TransactionOutput::new(1_000, filler.clone()));
    }
    let ptxid = parent.id();
    let mut beef = Beef::new();
    let bump = beef.merge_bump(MerklePath::from_coinbase_txid(
        ptxid.parse().unwrap(),
        800_000,
    ));
    beef.merge_raw_tx(parent.to_binary(), Some(bump)).unwrap();
    let mut subject = Transaction::new();
    for vout in 0..FAN {
        let mut spend = TransactionInput::new(ptxid.parse().unwrap(), vout as u32);
        spend.unlocking_script = Some(UnlockingScript::new());
        subject.inputs_mut().push(spend);
    }
    subject
        .outputs_mut()
        .push(TransactionOutput::new(1, script));
    beef.merge_raw_tx(subject.to_binary(), None).unwrap();
    let beef = beef.to_binary().unwrap();

    assert!(
        matches!(
            Transaction::from_beef(&beef, None),
            Err(crate::Error::BeefResourceLimit(_))
        ),
        "the fixture must trip the link bound so a linking reader would drop it"
    );
    assert!(
        Transaction::from_beef_subject(&beef, None).is_ok(),
        "the subject reader parses the same answer without linking"
    );

    let output = OutputListItem {
        beef,
        output_index: 0,
        context: None,
        txid: None,
    };
    let defs = read_definitions(
        &[output],
        DefinitionType::Basket,
        BasketDefinitionData::from_pushdrop_fields,
        |_| true,
        &BeefParseBudget::unbounded(),
    );
    assert_eq!(
        defs.len(),
        1,
        "the relocated reader surfaced the signed definition from an answer a linking reader drops"
    );
    assert_eq!(defs[0].basket_id, "basket749");
}

/// `read_definitions` (the resolve path) reads each answered output's subject
/// under the configured parse budget (bsv-rs#1390): a validly signed basket
/// definition at the subject output of a disproportionate answer is surfaced
/// under an unbounded budget and dropped under a budget below the answer's
/// per-element overhead, where an honest answer is surfaced under either. RED
/// without the budget (the parse through the plain `from_beef_subject`, which
/// reads the disproportionate answer whatever the budget).
#[tokio::test]
async fn read_definitions_reads_under_its_parse_budget_1390() {
    use crate::primitives::PrivateKey;
    use crate::script::LockingScript;
    use crate::transaction::{Beef, Transaction, TransactionInput, TransactionOutput};
    use crate::wallet::ProtoWallet;

    // An answer whose subject carries the signed basket definition at output 0
    // and `extra` further empty-script outputs: its per-element struct overhead
    // grows with the output count while a valid definition sits at the subject.
    async fn answer(operator: &ProtoWallet, operator_hex: &str, extra: u32) -> Vec<u8> {
        let fields = BasketDefinitionData::new("basket1390", "Basket 1390")
            .with_icon_url("https://icon-1390.example")
            .with_description("the parse-budget basket")
            .with_documentation_url("https://docs-1390.example")
            .to_pushdrop_fields(operator_hex);
        let script =
            crate::registry::token::lock_definition(operator, DefinitionType::Basket, fields, None)
                .await
                .expect("a valid signed basket definition");
        let mut subject = Transaction::new();
        subject
            .add_input(TransactionInput::new("11".repeat(32).parse().unwrap(), 0))
            .unwrap();
        subject
            .add_output(TransactionOutput::new(1, script))
            .unwrap();
        for _ in 0..extra {
            subject
                .add_output(TransactionOutput::new(1, LockingScript::new()))
                .unwrap();
        }
        let mut beef = Beef::new();
        beef.merge_raw_tx(subject.to_binary(), None).unwrap();
        beef.to_binary().unwrap()
    }

    let operator = ProtoWallet::new(Some(PrivateKey::from_hex(&"a5".repeat(32)).unwrap()));
    let operator_hex = operator.identity_key().to_hex();

    let item = |beef: Vec<u8>| OutputListItem {
        beef,
        output_index: 0,
        context: None,
        txid: None,
    };
    let read = |beef: Vec<u8>, budget: &BeefParseBudget| {
        read_definitions(
            &[item(beef)],
            DefinitionType::Basket,
            BasketDefinitionData::from_pushdrop_fields,
            |_| true,
            budget,
        )
    };
    let low = BeefParseBudget::per_parse_bytes(Some(4 * 1024));

    let big = answer(&operator, &operator_hex, 4000).await;
    assert_eq!(
        read(big.clone(), &BeefParseBudget::unbounded()).len(),
        1,
        "an unbounded budget reads the subject and surfaces the definition"
    );
    assert_eq!(
        read(big, &low).len(),
        0,
        "a budget below the answer's per-element overhead drops the output before it is read"
    );

    let honest = answer(&operator, &operator_hex, 0).await;
    assert_eq!(
        read(honest, &low).len(),
        1,
        "an honest answer is surfaced under the low budget too"
    );
}

#[test]
fn test_config_defaults() {
    let config = RegistryClientConfig::default();
    assert_eq!(config.network_preset, NetworkPreset::Mainnet);
    assert!(config.resolver.is_none());
    assert!(config.originator.is_none());
    assert!(!config.accept_delayed_broadcast);
}

#[test]
fn test_config_builder() {
    let config = RegistryClientConfig::new()
        .with_network(NetworkPreset::Testnet)
        .with_originator("myapp.com")
        .with_delayed_broadcast(true);

    assert_eq!(config.network_preset, NetworkPreset::Testnet);
    assert_eq!(config.originator, Some("myapp.com".to_string()));
    assert!(config.accept_delayed_broadcast);
}

#[test]
fn test_pushdrop_fields_format_basket() {
    // Verify the field format matches Go/TS SDKs
    // Basket: 6 fields (basketID, name, iconURL, description, documentationURL, registryOperator)
    let data = BasketDefinitionData::new("my_basket", "My Basket")
        .with_icon_url("icon.png")
        .with_description("desc")
        .with_documentation_url("docs.html");

    let fields = data.to_pushdrop_fields("02abc123");
    assert_eq!(fields.len(), 6);
    assert_eq!(String::from_utf8(fields[0].clone()).unwrap(), "my_basket");
    assert_eq!(String::from_utf8(fields[1].clone()).unwrap(), "My Basket");
    assert_eq!(String::from_utf8(fields[2].clone()).unwrap(), "icon.png");
    assert_eq!(String::from_utf8(fields[3].clone()).unwrap(), "desc");
    assert_eq!(String::from_utf8(fields[4].clone()).unwrap(), "docs.html");
    assert_eq!(String::from_utf8(fields[5].clone()).unwrap(), "02abc123");
}

#[test]
fn test_pushdrop_fields_format_protocol() {
    // Protocol: 6 fields (protocolID JSON, name, iconURL, description, documentationURL, registryOperator)
    let protocol = WalletProtocol::new(SecurityLevel::App, "my_protocol");
    let data = ProtocolDefinitionData::new(protocol, "My Protocol").with_description("desc");

    let fields = data.to_pushdrop_fields("02abc123").unwrap();
    assert_eq!(fields.len(), 6);

    // First field should be JSON serialized protocol
    let protocol_json = String::from_utf8(fields[0].clone()).unwrap();
    assert!(protocol_json.contains("my_protocol"));

    assert_eq!(String::from_utf8(fields[1].clone()).unwrap(), "My Protocol");
    assert_eq!(String::from_utf8(fields[5].clone()).unwrap(), "02abc123");
}

#[test]
fn test_pushdrop_fields_format_certificate() {
    // Certificate: 7 fields (type, name, iconURL, description, documentationURL, fields JSON, registryOperator)
    use crate::registry::CertificateFieldDescriptor;

    let data = CertificateDefinitionData::new("cert_type", "My Cert")
        .with_description("desc")
        .with_field("email", CertificateFieldDescriptor::text("Email"));

    let fields = data.to_pushdrop_fields("02abc123").unwrap();
    assert_eq!(fields.len(), 7);

    assert_eq!(String::from_utf8(fields[0].clone()).unwrap(), "cert_type");
    assert_eq!(String::from_utf8(fields[1].clone()).unwrap(), "My Cert");

    // Field 5 should be JSON serialized fields map
    let fields_json = String::from_utf8(fields[5].clone()).unwrap();
    assert!(fields_json.contains("email"));

    assert_eq!(String::from_utf8(fields[6].clone()).unwrap(), "02abc123");
}

#[test]
fn test_definition_data_conversion() {
    let basket = BasketDefinitionData::new("b", "Basket");
    let data: DefinitionData = basket.into();
    assert_eq!(data.get_definition_type(), DefinitionType::Basket);

    let protocol =
        ProtocolDefinitionData::new(WalletProtocol::new(SecurityLevel::App, "p"), "Protocol");
    let data: DefinitionData = protocol.into();
    assert_eq!(data.get_definition_type(), DefinitionType::Protocol);
}

/// The three doors' shared tail (#843): the broadcaster's own answer is
/// returned. Under the local preset the one host is never dialled: the
/// facilitator is this test's.
mod broadcast_843 {
    use super::*;
    use crate::overlay::{
        AdmittanceInstructions, NetworkPreset, OverlayBroadcastFacilitator, Steak, TaggedBEEF,
    };
    use crate::primitives::PrivateKey;
    use crate::script::{LockingScript, UnlockingScript};
    use crate::transaction::{Transaction, TransactionInput, TransactionOutput, Txid};
    use crate::wallet::ProtoWallet;
    use std::sync::Mutex;

    /// Admits output 0 on the topics sent, or refuses; keeps the topics and
    /// the id of each transaction sent.
    #[derive(Default)]
    struct Ship {
        refuse: bool,
        sent: Mutex<Vec<(Vec<String>, Txid)>>,
    }

    #[async_trait::async_trait]
    impl OverlayBroadcastFacilitator for Ship {
        async fn send(&self, _url: &str, tagged: &TaggedBEEF) -> Result<Steak> {
            let tx = Transaction::from_beef(&tagged.beef, None).expect("a BEEF");
            self.sent
                .lock()
                .expect("the lock")
                .push((tagged.topics.clone(), tx.txid()));
            if self.refuse {
                return Err(Error::OverlayError("the host refuses".into()));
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

    fn client(ship: &Arc<Ship>) -> RegistryClient<ProtoWallet> {
        RegistryClient::new(
            ProtoWallet::new(Some(PrivateKey::from_hex(&"a5".repeat(32)).expect("a key"))),
            RegistryClientConfig::new().with_network(NetworkPreset::Local),
        )
        .with_broadcast_facilitator(ship.clone())
    }

    /// A finished transaction as a wallet answers it: its Atomic BEEF.
    fn atomic() -> (Vec<u8>, Txid) {
        let mut tx = Transaction::new();
        let mut input = TransactionInput::new("11".repeat(32).parse().expect("a txid"), 0);
        input.unlocking_script = Some(UnlockingScript::from_binary(&[0x51]).expect("a script"));
        tx.add_input(input).expect("an input");
        tx.add_output(TransactionOutput::new(
            1,
            LockingScript::from_binary(&[0x51]).expect("a script"),
        ))
        .expect("an output");
        (tx.to_atomic_beef(true).expect("an Atomic BEEF"), tx.txid())
    }

    #[tokio::test]
    async fn a_broadcast_the_overlay_takes_is_the_broadcasters_response_843() {
        for (definition_type, topic) in [
            (DefinitionType::Basket, "tm_basketmap"),
            (DefinitionType::Protocol, "tm_protomap"),
            (DefinitionType::Certificate, "tm_certmap"),
        ] {
            let ship = Arc::new(Ship::default());
            let (bytes, txid) = atomic();
            let answer: BroadcastResult = client(&ship)
                .broadcast_definition(definition_type, &bytes)
                .await
                .expect("the broadcast is reached");
            let response = answer.expect("the overlay took it");
            assert_eq!(response.txid, txid);
            assert_eq!(response.message, "Sent to 1 Overlay Services host.");
            let sent = ship.sent.lock().expect("the lock").clone();
            assert_eq!(sent, vec![(vec![topic.to_string()], txid)]);
        }
    }

    #[tokio::test]
    async fn a_broadcast_the_overlay_refuses_is_a_returned_failure_843() {
        let ship = Arc::new(Ship {
            refuse: true,
            ..Default::default()
        });
        let (bytes, txid) = atomic();
        let failure = client(&ship)
            .broadcast_definition(DefinitionType::Basket, &bytes)
            .await
            .expect("a refused broadcast is no thrown error")
            .expect_err("the overlay refused it");
        assert_eq!(failure.code, "ERR_ALL_HOSTS_REJECTED");
        assert_eq!(failure.txid, Some(txid));
    }

    /// The definitions' broadcaster takes the client's configured parse
    /// budget (bsv-rs#1390): its SHIP discovery reads the `ls_ship` answer of
    /// the client's own resolver under it. A SHIP advertisement for the
    /// basket topic at output 0 of a disproportionate BEEF is admitted under
    /// an unbounded budget, so the definition is sent to its host, and
    /// dropped under a budget below the answer's per-element overhead, so no
    /// host is interested and nothing is sent. RED if the broadcaster's
    /// configuration leaves the budget at its unbounded default.
    #[tokio::test]
    async fn the_definitions_broadcaster_discovers_under_the_configured_budget_1390() {
        use crate::overlay::{
            create_signed_overlay_admin_token, LookupAnswer, LookupResolver, LookupResolverConfig,
            OutputListItem, OverlayLookupFacilitator, Protocol,
        };
        use crate::transaction::{Beef, BeefParseBudget};
        let host = "https://reg-ship-1390.example";
        let advertisement = create_signed_overlay_admin_token(
            &PrivateKey::from_hex(&"a6".repeat(32)).expect("a key"),
            Protocol::Ship,
            host,
            "tm_basketmap",
        );
        let mut subject = Transaction::new();
        subject
            .add_input(TransactionInput::new(
                "11".repeat(32).parse().expect("a txid"),
                0,
            ))
            .expect("an input");
        subject
            .add_output(TransactionOutput::new(1, advertisement))
            .expect("an output");
        for _ in 0..4000 {
            subject
                .add_output(TransactionOutput::new(1, LockingScript::new()))
                .expect("an output");
        }
        let mut beef = Beef::new();
        beef.merge_raw_tx(subject.to_binary(), None)
            .expect("a raw entry");
        let answer = LookupAnswer::OutputList {
            outputs: vec![OutputListItem::new(beef.to_binary().expect("a BEEF"), 0)],
        };
        let sent_under = |budget: BeefParseBudget| {
            let answer = answer.clone();
            async move {
                let overrides = std::iter::once((
                    "ls_ship".to_string(),
                    vec!["https://reg-ship-lookup-1390.example".to_string()],
                ))
                .collect();
                let resolver = LookupResolver::new(
                    LookupResolverConfig::default()
                        .with_facilitator(Some(Arc::new(super::OneHost1390(answer))
                            as Arc<dyn OverlayLookupFacilitator>))
                        .with_slap_trackers(Some(vec![]))
                        .with_host_overrides(Some(overrides)),
                )
                .expect("a resolver");
                let ship = Arc::new(Ship::default());
                let client = RegistryClient::new(
                    ProtoWallet::new(Some(PrivateKey::from_hex(&"a5".repeat(32)).expect("a key"))),
                    RegistryClientConfig::new()
                        .with_network(NetworkPreset::Mainnet)
                        .with_resolver(Arc::new(resolver))
                        .with_beef_parse_budget(budget),
                )
                .with_broadcast_facilitator(ship.clone());
                let (bytes, _) = atomic();
                drop(
                    client
                        .broadcast_definition(DefinitionType::Basket, &bytes)
                        .await
                        .expect("the broadcast is reached"),
                );
                let sent = ship.sent.lock().expect("the lock").len();
                sent
            }
        };
        assert_eq!(
            sent_under(BeefParseBudget::unbounded()).await,
            1,
            "an unbounded budget admits the advertisement and sends to its host"
        );
        assert_eq!(
            sent_under(BeefParseBudget::per_parse_bytes(Some(4 * 1024))).await,
            0,
            "a budget below the answer's per-element overhead admits no host"
        );
    }

    #[tokio::test]
    async fn bytes_that_are_no_transaction_are_an_error_843() {
        let ship = Arc::new(Ship::default());
        let answer = client(&ship)
            .broadcast_definition(DefinitionType::Basket, &[0xde, 0xad])
            .await;
        assert!(
            matches!(&answer, Err(Error::RegistryError(words)) if words.starts_with("Failed to read the basket transaction from BEEF: ")),
            "{answer:?}"
        );
        assert!(ship.sent.lock().expect("the lock").is_empty());
    }
}

/// The lookup answer of `disproportionate_basket_answer_1390`, for a
/// definition of any type: its signed token at output 0 of the subject and
/// `extra` further empty outputs (bsv-rs#1390).
async fn disproportionate_answer_1390(
    definition_type: DefinitionType,
    fields: impl FnOnce(&str) -> Vec<Vec<u8>>,
    extra: u32,
) -> crate::overlay::LookupAnswer {
    use crate::script::LockingScript;
    use crate::transaction::{Beef, Transaction, TransactionInput, TransactionOutput};
    let operator = ProtoWallet::new(Some(PrivateKey::from_hex(&"a5".repeat(32)).unwrap()));
    let fields = fields(&operator.identity_key().to_hex());
    let script = crate::registry::token::lock_definition(&operator, definition_type, fields, None)
        .await
        .expect("a valid signed definition");
    let mut subject = Transaction::new();
    subject
        .add_input(TransactionInput::new("11".repeat(32).parse().unwrap(), 0))
        .unwrap();
    subject
        .add_output(TransactionOutput::new(1, script))
        .unwrap();
    for _ in 0..extra {
        subject
            .add_output(TransactionOutput::new(1, LockingScript::new()))
            .unwrap();
    }
    let mut beef = Beef::new();
    beef.merge_raw_tx(subject.to_binary(), None).unwrap();
    crate::overlay::LookupAnswer::OutputList {
        outputs: vec![crate::overlay::OutputListItem::new(
            beef.to_binary().unwrap(),
            0,
        )],
    }
}

/// A client whose resolver answers `definition_type`'s lookup service with
/// `answer`, under the configured parse budget `budget` (bsv-rs#1390).
fn client_answering_1390(
    definition_type: DefinitionType,
    answer: crate::overlay::LookupAnswer,
    budget: crate::transaction::BeefParseBudget,
) -> RegistryClient<ProtoWallet> {
    use crate::overlay::{LookupResolver, LookupResolverConfig, OverlayLookupFacilitator};
    let service = definition_type.lookup_service().to_string();
    let overrides =
        std::iter::once((service, vec!["https://reg-1390-host:8080".to_string()])).collect();
    let resolver = LookupResolver::new(
        LookupResolverConfig::default()
            .with_facilitator(Some(
                Arc::new(OneHost1390(answer)) as Arc<dyn OverlayLookupFacilitator>
            ))
            .with_slap_trackers(Some(vec![]))
            .with_host_overrides(Some(overrides)),
    )
    .unwrap();
    RegistryClient::new(
        ProtoWallet::new(None),
        RegistryClientConfig::new()
            .with_resolver(Arc::new(resolver))
            .with_beef_parse_budget(budget),
    )
}

/// `resolve_protocol` forwards the client's configured parse budget to the
/// registry reader (bsv-rs#1390), as `resolve_basket` does: a validly signed
/// protocol definition at the subject output of a disproportionate answer is
/// surfaced under an unbounded configured budget and dropped under a budget
/// below the answer's per-element overhead. RED if the door passes an
/// unbounded budget instead of `self.config.beef_parse_budget`.
#[tokio::test]
async fn resolve_protocol_forwards_the_configured_parse_budget_1390() {
    use crate::transaction::BeefParseBudget;
    let answer = disproportionate_answer_1390(
        DefinitionType::Protocol,
        |operator| {
            ProtocolDefinitionData::new(
                WalletProtocol::new(SecurityLevel::App, "protocol1390"),
                "Protocol 1390",
            )
            .with_icon_url("https://icon-1390.example")
            .with_description("the parse-budget protocol")
            .with_documentation_url("https://docs-1390.example")
            .to_pushdrop_fields(operator)
            .unwrap()
        },
        4000,
    )
    .await;
    let found = |budget| {
        let client = client_answering_1390(DefinitionType::Protocol, answer.clone(), budget);
        async move {
            !client
                .resolve_protocol(ProtocolQuery::default())
                .await
                .unwrap()
                .is_empty()
        }
    };
    assert!(
        found(BeefParseBudget::unbounded()).await,
        "an unbounded configured budget surfaces the definition"
    );
    assert!(
        !found(BeefParseBudget::per_parse_bytes(Some(4 * 1024))).await,
        "a configured budget below the answer's per-element overhead drops the output"
    );
}

/// `resolve_certificate` forwards the client's configured parse budget to the
/// registry reader (bsv-rs#1390), as the RED and green sides of
/// `resolve_protocol_forwards_the_configured_parse_budget_1390` say for its
/// door.
#[tokio::test]
async fn resolve_certificate_forwards_the_configured_parse_budget_1390() {
    use crate::transaction::BeefParseBudget;
    let answer = disproportionate_answer_1390(
        DefinitionType::Certificate,
        |operator| {
            CertificateDefinitionData::new(crate::primitives::to_base64(&[0x13; 32]), "Cert 1390")
                .with_icon_url("https://icon-1390.example")
                .with_description("the parse-budget certificate")
                .with_documentation_url("https://docs-1390.example")
                .with_field(
                    "email",
                    crate::registry::CertificateFieldDescriptor::text("Email"),
                )
                .to_pushdrop_fields(operator)
                .unwrap()
        },
        4000,
    )
    .await;
    let found = |budget| {
        let client = client_answering_1390(DefinitionType::Certificate, answer.clone(), budget);
        async move {
            !client
                .resolve_certificate(CertificateQuery::default())
                .await
                .unwrap()
                .is_empty()
        }
    };
    assert!(
        found(BeefParseBudget::unbounded()).await,
        "an unbounded configured budget surfaces the definition"
    );
    assert!(
        !found(BeefParseBudget::per_parse_bytes(Some(4 * 1024))).await,
        "a configured budget below the answer's per-element overhead drops the output"
    );
}

/// The client forwards its configured parse budget to the resolver it builds
/// when none is given (bsv-rs#1390), so the resolver's own reads and its
/// default facilitator run under it. That resolver asks the preset's hosts,
/// so no hermetic lookup reaches it; the budget it holds is compared by
/// `Debug` (`BeefParseBudget` has no `PartialEq`). RED if `new` passes an
/// unbounded budget instead.
#[test]
fn the_clients_own_resolver_takes_its_configured_parse_budget_1390() {
    use crate::transaction::BeefParseBudget;
    let low = BeefParseBudget::per_parse_bytes(Some(4 * 1024));
    let client = RegistryClient::new(
        ProtoWallet::new(None),
        RegistryClientConfig::new().with_beef_parse_budget(low.clone()),
    );
    assert_eq!(
        format!("{:?}", client.resolver.beef_parse_budget()),
        format!("{low:?}"),
        "the configured budget reaches the client's own resolver"
    );
}
