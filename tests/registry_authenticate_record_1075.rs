//! #1075: the registry client re-derives a held record from its own BEEF
//! before a revoke or an update spends it, as the reference's
//! `authenticateRegistryRecord` does (`ts-stack@edf6e03`
//! `RegistryClient.ts:453-513`, called by `removeDefinition` at `:524` and
//! `updateDefinition` at `:594`): the txid, the output index, the satoshis
//! and the locking script checked against the transaction the BEEF carries,
//! a record that disagrees refused in the reference's words before any
//! action is created, and the definition the spend describes and the
//! operator it is judged by read from that output, not from the record.
//! The records are #548's (`vectors/registry_unlocking_548.json`, the
//! reference's own tokens), their BEEFs this crate's writer's; the wallet in
//! process is the #318 counting wallet of the scalar 9, the operator.
#![cfg(feature = "registry")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#[path = "support/identity_reveal_wallet.rs"]
mod identity_reveal_wallet;
#[path = "support/registry_token_fields_543.rs"]
mod token_fields;

use bsv_rs::primitives::{from_hex, PrivateKey};
use bsv_rs::registry::{
    CertificateDefinitionData, DefinitionData, DefinitionType, RegistryClient,
    RegistryClientConfig, RegistryRecord, TokenData,
};
use bsv_rs::script::templates::{LockPosition, PushDrop};
use bsv_rs::transaction::{Beef, Transaction, TransactionInput, TransactionOutput};
use bsv_rs::wallet::{
    Counterparty, ListOutputsResult, Outpoint, ProtoWallet, Protocol, SecurityLevel,
    SignableTransaction, WalletOutput,
};
use bsv_rs::Error;
use identity_reveal_wallet::Counting;
use serde_json::{json, Value};

fn vector() -> Value {
    serde_json::from_str(include_str!("vectors/registry_unlocking_548.json")).unwrap()
}

fn beef_of(source_hex: &str) -> Vec<u8> {
    let mut beef = Beef::new();
    beef.merge_transaction(Transaction::from_hex(source_hex).unwrap());
    beef.to_binary().expect("the BEEF is writable")
}

/// The record the reference was given for `case`, honest: its token at
/// output 0 of the recorded source, carried by its BEEF.
fn honest(case: &Value, operator: &str) -> RegistryRecord {
    let mut definition = token_fields::definition(case);
    definition.set_registry_operator(operator.to_string());
    let token = TokenData::with_beef(
        case["txid"].as_str().unwrap().parse().unwrap(),
        0,
        1,
        case["locking_script"].as_str().unwrap().to_string(),
        beef_of(case["source_tx"].as_str().unwrap()).into(),
    );
    RegistryRecord::new(definition, token)
}

fn updated(case: &Value) -> DefinitionData {
    token_fields::definition(&json!({
        "definition_type": case["definition_type"],
        "definition": case["definition"],
    }))
}

/// Runs the case's operation over `record`; the wallet answers createAction
/// with the recorded signable transaction and signAction with nothing.
async fn run(case: &Value, record: &RegistryRecord) -> (bsv_rs::Result<()>, Counting) {
    let mut wallet = Counting::of_scalar(9);
    wallet.signable = Some(SignableTransaction {
        tx: from_hex(case["signable_tx"].as_str().unwrap()).unwrap(),
        reference: vec![0x52; 8],
    });
    let client = RegistryClient::new(wallet.clone(), RegistryClientConfig::new());
    let result = match case["operation"].as_str().unwrap() {
        "revoke" => client.revoke_own_registry_entry(record).await.map(|_| ()),
        _ => client
            .update_definition(record, updated(case))
            .await
            .map(|_| ()),
    };
    (result, wallet)
}

fn words(result: &bsv_rs::Result<()>) -> String {
    match result {
        Err(Error::RegistryError(words)) => words.clone(),
        other => panic!("expected a RegistryError, got {other:?}"),
    }
}

/// Every way a record can disagree with its BEEF, for each of the six
/// recorded cases (three types, revoke and update): refused in the
/// reference's words, and no action created.
#[tokio::test]
async fn a_record_that_disagrees_with_its_beef_is_refused_before_any_action_1075() {
    let vector = vector();
    let operator = vector["operator"].as_str().unwrap();
    let cases = vector["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 6);
    for (i, case) in cases.iter().enumerate() {
        let name = format!("{} {}", case["definition_type"], case["operation"]);
        let other = &cases[(i + 2) % cases.len()];
        assert_ne!(other["locking_script"], case["locking_script"], "{name}");
        let txid = case["txid"].as_str().unwrap().to_string();

        let mut planted: Vec<(&str, RegistryRecord, String)> = Vec::new();

        // The locking script another token's.
        let mut record = honest(case, operator);
        record.token.locking_script = other["locking_script"].as_str().unwrap().to_string();
        planted.push((
            "another script",
            record,
            "Registry record metadata does not match its authenticated source output".into(),
        ));

        // The satoshis claimed otherwise.
        let mut record = honest(case, operator);
        record.token.satoshis = 2;
        planted.push((
            "two satoshis",
            record,
            "Registry record metadata does not match its authenticated source output".into(),
        ));

        // The BEEF another transaction's.
        let mut record = honest(case, operator);
        record.token.beef = Some(beef_of(other["source_tx"].as_str().unwrap()).into());
        planted.push((
            "another BEEF",
            record,
            format!("Transaction with TXID {txid} not found in BEEF data."),
        ));

        // No BEEF, and an empty one.
        let mut record = honest(case, operator);
        record.token.beef = None;
        planted.push((
            "no BEEF",
            record,
            "Registry BEEF is empty or oversized".into(),
        ));
        let mut record = honest(case, operator);
        record.token.beef = Some(Vec::<u8>::new().into());
        planted.push((
            "empty BEEF",
            record,
            "Registry BEEF is empty or oversized".into(),
        ));

        // A BEEF of no transaction.
        let mut record = honest(case, operator);
        record.token.beef = Some(Beef::new().to_binary().unwrap().into());
        planted.push((
            "no transaction",
            record,
            "beef must include at least one transaction.".into(),
        ));

        // An output the transaction does not have.
        let mut record = honest(case, operator);
        record.token.output_index = 7;
        planted.push((
            "output 7",
            record,
            "Registry record does not identify a valid registration token output".into(),
        ));

        // A txid that is no txid: a state no record holds since #843 (the
        // record's txid is a `Txid`), so the reference's refusal
        // (`Registry record has an invalid transaction ID`,
        // `RegistryClient.ts:461-463`) is the type's, where the text is
        // parsed, and a record's JSON carrying one is not read.
        let no_txid = format!("{}zz", &txid[..62]);
        assert!(no_txid.parse::<bsv_rs::Txid>().is_err(), "{name}");
        let mut json = serde_json::to_value(honest(case, operator)).unwrap();
        json["txid"] = no_txid.into();
        assert!(
            serde_json::from_value::<RegistryRecord>(json).is_err(),
            "{name}: a record whose txid is no txid was read"
        );

        for (what, record, expected) in &planted {
            let (result, wallet) = run(case, record).await;
            assert_eq!(&words(&result), expected, "{name}: {what}");
            assert!(
                wallet.creates.lock().unwrap().is_empty(),
                "{name}: {what}: an action was created"
            );
        }

        // The honest record reaches the wallet's signAction (the control).
        let (result, wallet) = run(case, &honest(case, operator)).await;
        assert!(result.is_err(), "{name}: signAction answers no transaction");
        assert_eq!(wallet.creates.lock().unwrap().len(), 1, "{name}");
        assert_eq!(wallet.signs.lock().unwrap().len(), 1, "{name}");
    }

    // A BEEF one byte past 256 MiB (the reference's `MAX_REGISTRY_BEEF_BYTES`),
    // once.
    let case = &cases[0];
    let mut record = honest(case, operator);
    record.token.beef = Some(vec![0u8; 256 * 1024 * 1024 + 1].into());
    let (result, wallet) = run(case, &record).await;
    assert_eq!(words(&result), "Registry BEEF is empty or oversized");
    assert!(wallet.creates.lock().unwrap().is_empty());
}

/// The definition the spend describes and the operator it is judged by are
/// the BEEF's output's: a record whose definition fields say another item,
/// or another operator, spends as its token says.
#[tokio::test]
async fn the_spend_reads_the_definition_from_the_beef_not_the_record_1075() {
    let vector = vector();
    let operator = vector["operator"].as_str().unwrap();
    for case in vector["cases"].as_array().unwrap() {
        let name = format!("{} {}", case["definition_type"], case["operation"]);
        let (_, honest_wallet) = run(case, &honest(case, operator)).await;
        let expected = honest_wallet.creates.lock().unwrap()[0].description.clone();

        // The record's definition replaced by a stranger's item and operator.
        let mut record = honest(case, operator);
        let mut stranger = record.definition.clone();
        match &mut stranger {
            DefinitionData::Basket(d) => d.basket_id = "planted_item".into(),
            DefinitionData::Protocol(d) => d.name = "planted item".into(),
            DefinitionData::Certificate(d) => d.name = "planted item".into(),
            other => panic!("unknown variant: {other:?}"),
        }
        stranger.set_registry_operator(
            "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5".into(),
        );
        record.definition = stranger;
        let (result, wallet) = run(case, &record).await;
        assert!(result.is_err(), "{name}: signAction answers no transaction");
        let creates = wallet.creates.lock().unwrap().clone();
        assert_eq!(creates.len(), 1, "{name}");
        assert_eq!(creates[0].description, expected, "{name}");
        assert!(!creates[0].description.contains("planted"), "{name}");
    }
}

/// The operator is judged by the token the BEEF carries: a wallet whose
/// identity key is not that token's operator refuses the honest record,
/// before any action is created.
#[tokio::test]
async fn a_token_of_another_operator_is_refused_before_any_action_1075() {
    let vector = vector();
    let operator = vector["operator"].as_str().unwrap();
    for case in vector["cases"].as_array().unwrap() {
        let name = format!("{} {}", case["definition_type"], case["operation"]);
        let wallet = Counting::of_scalar(7);
        let client = RegistryClient::new(wallet.clone(), RegistryClientConfig::new());
        let record = honest(case, operator);
        let result = match case["operation"].as_str().unwrap() {
            "revoke" => client.revoke_own_registry_entry(&record).await.map(|_| ()),
            _ => client
                .update_definition(&record, updated(case))
                .await
                .map(|_| ()),
        };
        assert_eq!(
            words(&result),
            "This registry token does not belong to the current wallet",
            "{name}"
        );
        assert!(wallet.creates.lock().unwrap().is_empty(), "{name}");
    }
}

/// The record is judged before the wallet is asked for its identity key, as
/// the reference asks `#getIdentityKey` after the parse
/// (`RegistryClient.ts:496-499`): a record that disagrees with its BEEF is
/// refused in its words without a getPublicKey call, even from a wallet
/// whose getPublicKey fails; an honest record reaches that failure.
#[tokio::test]
async fn the_record_is_judged_before_the_identity_key_is_asked_1075() {
    let vector = vector();
    let operator = vector["operator"].as_str().unwrap();
    for case in vector["cases"].as_array().unwrap() {
        let name = format!("{} {}", case["definition_type"], case["operation"]);

        // (Until #843 the disagreement planted here was a txid that is no
        // txid, a state a `Txid` cannot hold.)
        let mut record = honest(case, operator);
        record.token.output_index = 7;
        let (result, wallet) = run_failing_key(case, &record).await;
        assert_eq!(
            words(&result),
            "Registry record does not identify a valid registration token output",
            "{name}"
        );
        assert!(!wallet.calls().contains(&"get_public_key"), "{name}");

        let (result, _) = run_failing_key(case, &honest(case, operator)).await;
        assert_eq!(
            result.unwrap_err(),
            Error::WalletError("get_public_key failed".into()),
            "{name}"
        );
    }
}

/// A record with no locking script is refused by both doors in the words a
/// caller may match, before the wallet is asked anything: the one check
/// `authenticated_owned` makes first for revoke and update alike (#1328).
#[tokio::test]
async fn a_record_with_no_locking_script_is_refused_before_the_wallet_is_asked_1328() {
    let vector = vector();
    let operator = vector["operator"].as_str().unwrap();
    for case in vector["cases"].as_array().unwrap() {
        let name = format!("{} {}", case["definition_type"], case["operation"]);
        let mut record = honest(case, operator);
        record.token.locking_script = String::new();
        let (result, wallet) = run(case, &record).await;
        assert_eq!(
            words(&result),
            "Invalid registry record - missing txid or lockingScript",
            "{name}"
        );
        assert!(wallet.calls().is_empty(), "{name}: {:?}", wallet.calls());
    }
}

async fn run_failing_key(case: &Value, record: &RegistryRecord) -> (bsv_rs::Result<()>, Counting) {
    let wallet = Counting::of_scalar(9);
    wallet.fail.lock().unwrap().push("get_public_key");
    let client = RegistryClient::new(wallet.clone(), RegistryClientConfig::new());
    let result = match case["operation"].as_str().unwrap() {
        "revoke" => client.revoke_own_registry_entry(record).await.map(|_| ()),
        _ => client
            .update_definition(record, updated(case))
            .await
            .map(|_| ()),
    };
    (result, wallet)
}

/// A source output of 2 satoshis carrying the token's script is not a
/// registration token (`RegistryClient.ts:482-484`), whatever the record
/// claims.
#[tokio::test]
async fn a_source_output_of_two_satoshis_is_not_a_registration_token_1075() {
    let vector = vector();
    let operator = vector["operator"].as_str().unwrap();
    for case in vector["cases"].as_array().unwrap() {
        let name = format!("{} {}", case["definition_type"], case["operation"]);
        let mut source = Transaction::from_hex(case["source_tx"].as_str().unwrap()).unwrap();
        source.outputs_mut()[0].satoshis = Some(2);
        let mut beef = Beef::new();
        beef.merge_transaction(source.clone());
        let mut record = honest(case, operator);
        record.token.txid = source.txid();
        record.token.satoshis = 2;
        record.token.beef = Some(beef.to_binary().unwrap().into());
        let (result, wallet) = run(case, &record).await;
        assert_eq!(
            words(&result),
            "Registry record does not identify a valid registration token output",
            "{name}"
        );
        assert!(wallet.creates.lock().unwrap().is_empty(), "{name}");
    }
}

/// A txid and a locking script in upper-case hex are accepted, as the
/// reference compares them case-insensitively (`RegistryClient.ts:467,486-489`),
/// and the outpoint sent to createAction is the txid in lower case.
#[tokio::test]
async fn a_record_in_upper_case_hex_is_accepted_and_sent_in_lower_case_1075() {
    let vector = vector();
    let operator = vector["operator"].as_str().unwrap();
    for case in vector["cases"].as_array().unwrap() {
        let name = format!("{} {}", case["definition_type"], case["operation"]);
        let mut record = honest(case, operator);
        record.token.txid = record
            .token
            .txid
            .to_string()
            .to_ascii_uppercase()
            .parse()
            .unwrap();
        record.token.locking_script = record.token.locking_script.to_ascii_uppercase();
        let (_, wallet) = run(case, &record).await;
        let creates = wallet.creates.lock().unwrap().clone();
        assert_eq!(creates.len(), 1, "{name}");
        assert_eq!(
            creates[0].inputs.as_ref().unwrap()[0]
                .outpoint
                .txid
                .to_string(),
            case["txid"].as_str().unwrap().to_ascii_lowercase(),
            "{name}"
        );
    }
}

/// The wallet of the scalar 9 listing one output of `txid.index`, of
/// `satoshis` and `script` as it reports them, with `beef`.
fn listing(txid: &str, index: u32, satoshis: u64, script: &str, beef: Option<Vec<u8>>) -> Counting {
    let wallet = Counting::of_scalar(9);
    *wallet.listed.lock().unwrap() = Some(ListOutputsResult {
        total_outputs: 1,
        beef,
        outputs: vec![WalletOutput {
            outpoint: Outpoint::from_string(&format!("{txid}.{index}")).unwrap(),
            satoshis,
            locking_script: Some(from_hex(script).unwrap()),
            spendable: true,
            tags: None,
            labels: None,
            custom_instructions: None,
        }],
    });
    wallet
}

/// `list_own_registry_entries` re-derives each listed output from the
/// listing's BEEF, as `listOwnRegistryEntries` does (`RegistryClient.ts:407-450`):
/// an output the BEEF does not carry, of other than 1 satoshi, or of a
/// listing without a BEEF is skipped, and the script and definition listed
/// are the BEEF's output's, not the wallet's report of it.
#[tokio::test]
async fn a_listed_output_is_read_from_the_listings_beef_1075() {
    let vector = vector();
    let cases = vector["cases"].as_array().unwrap();
    for (i, case) in cases.iter().enumerate() {
        let name = format!("{} {}", case["definition_type"], case["operation"]);
        let kind = honest(case, "").get_definition_type();
        let other = &cases[(i + 2) % cases.len()];
        let txid = case["txid"].as_str().unwrap();
        let script = case["locking_script"].as_str().unwrap();
        let beef = || Some(beef_of(case["source_tx"].as_str().unwrap()));
        let listed = |wallet: Counting| async move {
            RegistryClient::new(wallet, RegistryClientConfig::new())
                .list_own_registry_entries(kind)
                .await
                .unwrap()
        };

        // The honest listing: one record, the BEEF's.
        let records = listed(listing(txid, 0, 1, script, beef())).await;
        assert_eq!(records.len(), 1, "{name}");
        assert_eq!(records[0].token.locking_script, script, "{name}");
        assert_eq!(
            records[0].token.beef.as_deref(),
            beef().as_deref(),
            "{name}"
        );

        // The wallet reports another token's script: the BEEF's is listed.
        let other_script = other["locking_script"].as_str().unwrap();
        let records = listed(listing(txid, 0, 1, other_script, beef())).await;
        assert_eq!(records.len(), 1, "{name}: another script");
        assert_eq!(records[0].token.locking_script, script, "{name}");

        // Skipped: no BEEF, an empty one, another transaction's, an output
        // the transaction does not have, 2 satoshis reported.
        let skipped = [
            ("no BEEF", listing(txid, 0, 1, script, None)),
            ("empty BEEF", listing(txid, 0, 1, script, Some(Vec::new()))),
            (
                "another BEEF",
                listing(
                    txid,
                    0,
                    1,
                    script,
                    Some(beef_of(other["source_tx"].as_str().unwrap())),
                ),
            ),
            ("output 7", listing(txid, 7, 1, script, beef())),
            ("two satoshis", listing(txid, 0, 2, script, beef())),
        ];
        for (what, wallet) in skipped {
            assert!(listed(wallet).await.is_empty(), "{name}: {what}");
        }
    }
}

/// The listing's two satoshi checks, each on a cell only it fails
/// (`RegistryClient.ts:428-433`): a source output of 2 satoshis reported as
/// 1 (the BEEF's amount against the wallet's) and reported as 2 (the
/// 1-satoshi rule where both agree) are each skipped.
#[tokio::test]
async fn a_listed_source_output_of_two_satoshis_is_skipped_1075() {
    let vector = vector();
    for case in vector["cases"].as_array().unwrap() {
        let name = format!("{} {}", case["definition_type"], case["operation"]);
        let kind = honest(case, "").get_definition_type();
        let mut source = Transaction::from_hex(case["source_tx"].as_str().unwrap()).unwrap();
        source.outputs_mut()[0].satoshis = Some(2);
        let mut beef = Beef::new();
        beef.merge_transaction(source.clone());
        let beef = beef.to_binary().unwrap();
        let txid = source.id();
        let script = case["locking_script"].as_str().unwrap();
        for (what, reported) in [("reported as 1", 1), ("reported as 2", 2)] {
            let records = RegistryClient::new(
                listing(&txid, 0, reported, script, Some(beef.clone())),
                RegistryClientConfig::new(),
            )
            .list_own_registry_entries(kind)
            .await
            .unwrap();
            assert!(records.is_empty(), "{name}: {what}");
        }
    }
}

/// A listing reads its first 1000 outputs alone, as `listOwnRegistryEntries`
/// reads `outputs.slice(0, MAX_REGISTRY_RESULTS)` (`RegistryClient.ts:31,415`).
#[tokio::test]
async fn a_listing_reads_at_most_its_first_thousand_outputs_1075() {
    let vector = vector();
    let case = &vector["cases"].as_array().unwrap()[0];
    let kind = honest(case, "").get_definition_type();
    let txid = case["txid"].as_str().unwrap();
    let script = case["locking_script"].as_str().unwrap();
    let wallet = listing(
        txid,
        0,
        1,
        script,
        Some(beef_of(case["source_tx"].as_str().unwrap())),
    );
    {
        let mut listed = wallet.listed.lock().unwrap();
        let result = listed.as_mut().unwrap();
        let output = result.outputs[0].clone();
        result.outputs = vec![output; 1001];
        result.total_outputs = 1001;
    }
    let records = RegistryClient::new(wallet, RegistryClientConfig::new())
        .list_own_registry_entries(kind)
        .await
        .unwrap();
    assert_eq!(records.len(), 1000);
}

/// A certificate token whose fields JSON does not read as a JSON object of
/// descriptors is left out of the listing and refused by revoke and update,
/// as the reference skips and refuses it. The token is written by the
/// definition's own writer with a sixth field that is not JSON and signed by
/// the operator, so it authenticates and is refused only where its fields
/// JSON is read (`Error::InvalidDefinitionData`), before any action is
/// created.
#[tokio::test]
async fn a_token_whose_fields_json_does_not_read_is_left_out_and_refused_1600() {
    let key = PrivateKey::from_hex(&format!("{:064x}", 9)).unwrap();
    let mut data: Vec<Vec<u8>> = [
        "dGVzdA==",
        "Test Certificate",
        "https://icon.example/i.png",
        "A test certificate type",
        "https://docs.example/d",
        "{\"name:",
    ]
    .iter()
    .map(|f| f.as_bytes().to_vec())
    .collect();
    data.push(key.public_key().to_hex().into_bytes());
    let script = PushDrop::lock_with_wallet(
        &ProtoWallet::new(Some(key.clone())),
        None,
        data,
        Protocol::new(SecurityLevel::App, "certmap"),
        "1",
        Counterparty::Anyone,
        true,
        true,
        LockPosition::Before,
    )
    .await
    .unwrap();

    let mut source = Transaction::new();
    source
        .add_input(TransactionInput::new("11".repeat(32).parse().unwrap(), 0))
        .unwrap();
    source
        .add_output(TransactionOutput::new(1, script.clone()))
        .unwrap();
    let mut beef = Beef::new();
    beef.merge_transaction(source.clone());
    let beef = beef.to_binary().unwrap();
    let txid = source.id();

    // The listing omits the output: its fields JSON does not read.
    let listed = RegistryClient::new(
        listing(&txid, 0, 1, &script.to_hex(), Some(beef.clone())),
        RegistryClientConfig::new(),
    )
    .list_own_registry_entries(DefinitionType::Certificate)
    .await
    .unwrap();
    assert!(listed.is_empty());

    // A record built by hand for the same output is refused by revoke and by
    // update, before any action is created.
    let record = RegistryRecord::certificate(
        CertificateDefinitionData::new("dGVzdA==", "Test Certificate"),
        TokenData::with_beef(
            txid.parse().unwrap(),
            0,
            1,
            script.to_hex(),
            beef.clone().into(),
        ),
    );
    for operation in ["revoke", "update"] {
        let wallet = Counting::of_scalar(9);
        let client = RegistryClient::new(wallet.clone(), RegistryClientConfig::new());
        let result = match operation {
            "revoke" => client.revoke_own_registry_entry(&record).await.map(|_| ()),
            _ => client
                .update_definition(
                    &record,
                    DefinitionData::Certificate(CertificateDefinitionData::new(
                        "dGVzdA==",
                        "Test Certificate",
                    )),
                )
                .await
                .map(|_| ()),
        };
        match result {
            Err(Error::InvalidDefinitionData(words)) => {
                assert!(
                    words.starts_with("Invalid fields JSON:"),
                    "{operation}: {words}"
                );
            }
            other => panic!("{operation}: expected InvalidDefinitionData, got {other:?}"),
        }
        assert!(
            wallet.creates.lock().unwrap().is_empty(),
            "{operation}: an action was created"
        );
    }
}
