//! #705: the complete mutation run of 2026-12-02 (`nightly.yml` run
//! 46886154726 at `6d0e5577`) left survivors in the HTTP JSON result checks
//! (`src/wallet/substrates/result_values/action_binding.rs`, `scalars.rs`,
//! `identity.rs` and `src/wallet/substrates/result_values.rs`) that a
//! response reaches through `HttpWalletJson`. Each test here asks the wallet
//! once on a wiremock ephemeral port and pins the answer the reference's
//! `validateWalletResult` gives (`ts-stack@edf6e03`
//! `WalletResultValidation.ts`), the words in the reference's form. Every
//! transaction is built by this crate's writer.
#![cfg(all(feature = "wallet", feature = "http"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: tests

#[allow(dead_code)]
#[path = "support/fixtures/wallet_json.rs"]
mod wallet_json;

use bsv_rs::script::{LockingScript, UnlockingScript};
use bsv_rs::transaction::{Beef, MerklePath, Transaction, TransactionInput, TransactionOutput};
use bsv_rs::wallet::substrates::HttpWalletJson;
use bsv_rs::Error;
use serde_json::{json, Value};
use wallet_json::FixtureJson;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

/// A parent of one 1,000-satoshi `OP_1` output proven alone at height
/// 800,000, and its child spending it to `outputs` (satoshis, one-byte
/// script): the child's Atomic BEEF and its txid.
fn atomic(outputs: &[(u64, u8)]) -> (Vec<u8>, String) {
    let mut parent = Transaction::new();
    let mut funding = TransactionInput::new("44".repeat(32).parse().unwrap(), 0);
    funding.unlocking_script = Some(UnlockingScript::from_binary(&[0x51]).unwrap());
    parent.add_input(funding).unwrap();
    let op_1 = LockingScript::from_binary(&[0x51]).unwrap();
    parent
        .add_output(TransactionOutput::new(1000, op_1))
        .unwrap();
    let mut beef = Beef::new();
    beef.merge_bump(MerklePath::from_coinbase_txid(parent.txid(), 800_000));
    beef.merge_transaction(parent.clone());
    let mut child = Transaction::new();
    let mut input = TransactionInput::with_source_transaction(parent, 0);
    input.unlocking_script = Some(UnlockingScript::from_binary(&[0x51]).unwrap());
    child.add_input(input).unwrap();
    for (satoshis, script) in outputs {
        let script = LockingScript::from_binary(&[*script]).unwrap();
        child
            .add_output(TransactionOutput::new(*satoshis, script))
            .unwrap();
    }
    beef.merge_transaction(child.clone());
    (
        beef.to_binary_atomic(child.id().parse().unwrap()).unwrap(),
        child.id(),
    )
}

/// The wallet asked once at `/call`, answering `status` with `body`.
async fn ask(call: &str, status: u16, body: String) -> (MockServer, HttpWalletJson) {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(format!("/{call}")))
        .respond_with(ResponseTemplate::new(status).set_body_raw(body, "application/json"))
        .expect(1)
        .mount(&server)
        .await;
    let wallet = HttpWalletJson::new(Some("fixtures.invalid".into()), Some(server.uri())).unwrap();
    (server, wallet)
}

/// createAction asked for `requested` (satoshis, script hex) outputs under
/// `options`, the wallet answering `body`.
async fn create(requested: &[(u64, &str)], options: Value, body: Value) -> Result<(), Error> {
    let outputs: Vec<Value> = requested
        .iter()
        .map(|(satoshis, script)| {
            json!({ "satoshis": satoshis, "lockingScript": script,
                    "outputDescription": "fixture output" })
        })
        .collect();
    let args = json!({ "description": "fixture action", "outputs": outputs, "options": options });
    let (_server, wallet) = ask("createAction", 200, body.to_string()).await;
    wallet
        .create_action(FixtureJson::from_fixture(args), None)
        .await
        .map(|_| ())
}

fn signable(tx: &[u8], reference: &str) -> Value {
    json!({ "signableTransaction": { "tx": tx, "reference": reference } })
}

fn refused(answer: Result<(), Error>) -> String {
    match answer {
        Err(Error::WalletError(words)) => words,
        other => panic!("expected a WalletError, got {other:?}"),
    }
}

const OUTPUTS_REFUSED: &str = "Invalid createAction result tx.outputs: expected every requested \
                               output with its requested amount and script";

#[tokio::test]
async fn two_requested_outputs_in_any_order_are_found_once_each_705() {
    // `outputs` counts the transaction's (amount, script) pairs when more
    // than one output is requested, and each requested one takes one of them
    // (WalletResultValidation.ts:1122-1153). Both orders are read.
    let (tx, _) = atomic(&[(500, 0x52), (400, 0x51)]);
    let requested = [(400, "51"), (500, "52")];
    create(
        &requested,
        json!({ "signAndProcess": false }),
        signable(&tx, "Zml4dHVyZQ=="),
    )
    .await
    .unwrap();
    let (tx, _) = atomic(&[(400, 0x51), (500, 0x52), (100, 0x53)]);
    create(
        &requested,
        json!({ "signAndProcess": false }),
        signable(&tx, "Zml4dHVyZQ=="),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn a_requested_output_asked_twice_needs_two_outputs_705() {
    // One output of the pair beside another output is no second copy.
    let (tx, _) = atomic(&[(400, 0x51), (500, 0x52)]);
    let answer = create(
        &[(400, "51"), (400, "51")],
        json!({ "signAndProcess": false }),
        signable(&tx, "Zml4dHVyZQ=="),
    )
    .await;
    assert_eq!(refused(answer), OUTPUTS_REFUSED);
}

#[tokio::test]
async fn an_output_at_its_position_differing_in_amount_or_script_alone_is_refused_705() {
    // Under `randomizeOutputs: false` the output at each requested position
    // carries both the amount and the script (WalletResultValidation.ts:
    // 1137-1146); one of the two is not the output.
    let fixed = json!({ "signAndProcess": false, "randomizeOutputs": false });
    let words = "Invalid createAction result tx.outputs[0]: expected the requested output at the \
                 requested position";
    for held in [(400, 0x52), (401, 0x51)] {
        let (tx, _) = atomic(&[held]);
        let answer = create(&[(400, "51")], fixed.clone(), signable(&tx, "Zml4dHVyZQ==")).await;
        assert_eq!(refused(answer), words, "{held:?}");
    }
    let (tx, _) = atomic(&[(400, 0x51)]);
    create(&[(400, "51")], fixed, signable(&tx, "Zml4dHVyZQ=="))
        .await
        .unwrap();
}

#[tokio::test]
async fn a_completed_transaction_paying_its_inputs_whole_is_read_705() {
    // Conservation refuses outputs greater than the inputs, never equal
    // (WalletResultValidation.ts:1203-1205): 1,000 in, 1,000 out, no fee.
    let (tx, txid) = atomic(&[(1000, 0x51)]);
    create(
        &[(1000, "51")],
        json!({}),
        json!({ "txid": txid, "tx": tx }),
    )
    .await
    .unwrap();
    let (tx, txid) = atomic(&[(1001, 0x51)]);
    let answer = create(
        &[(1001, "51")],
        json!({}),
        json!({ "txid": txid, "tx": tx }),
    )
    .await;
    assert_eq!(
        refused(answer),
        "Invalid createAction result tx.outputs: expected a total value no greater than the \
         transaction inputs"
    );
}

#[tokio::test]
async fn a_reference_with_three_padding_characters_is_refused_705() {
    // `base64` (WalletResultValidation.ts:1443-1449): a length that is a multiple of four and at most two
    // `=`. "AAAAA===" carries three.
    let (tx, _) = atomic(&[(400, 0x51)]);
    let answer = create(
        &[(400, "51")],
        json!({ "signAndProcess": false }),
        signable(&tx, "AAAAA==="),
    )
    .await;
    assert_eq!(
        refused(answer),
        "Invalid createAction result signableTransaction.reference: expected a canonical base64 \
         string"
    );
}

#[tokio::test]
async fn a_change_outpoint_with_a_short_or_non_hex_txid_is_refused_705() {
    // `requireOutpoint`: 64 hexadecimal digits, a dot, a canonical index.
    for text in [
        format!("{}.0", "3".repeat(63)),
        format!("{}.0", "g".repeat(64)),
    ] {
        let body = json!({ "noSendChange": [text] }).to_string();
        let (_server, wallet) = ask("createAction", 200, body).await;
        let args = json!({ "description": "fixture action",
                           "options": { "signAndProcess": false } });
        let answer = wallet
            .create_action(FixtureJson::from_fixture(args), None)
            .await
            .map(|_| ());
        assert_eq!(
            refused(answer),
            "Invalid createAction result noSendChange[0]: expected a canonical transaction \
             outpoint",
            "{text}"
        );
    }
}

/// One listed certificate whose `fields` and `keyring` are `fields`.
fn certificate_page(fields: &Value) -> String {
    json!({ "totalCertificates": 1, "certificates": [{
        "type": "ERERERERERERERERERERERERERERERERERERERERERE=",
        "subject": "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
        "serialNumber": "IiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiI=",
        "certifier": "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5",
        "revocationOutpoint":
            "3333333333333333333333333333333333333333333333333333333333333333.1",
        "signature": "3006020101020101",
        "fields": fields, "keyring": fields,
        "verifier": "02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9" }] })
    .to_string()
}

async fn list_certificates(fields: &Value) -> Result<(), Error> {
    let (_server, wallet) = ask("listCertificates", 200, certificate_page(fields)).await;
    let args = json!({
        "certifiers": ["02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"],
        "types": ["ERERERERERERERERERERERERERERERERERERERERERE="], "limit": 10, "offset": 0 });
    wallet
        .list_certificates(FixtureJson::from_fixture(args), None)
        .await
        .map(|_| ())
}

#[tokio::test]
async fn a_field_name_of_fifty_bytes_is_read_705() {
    // `stringRecord`'s names (:1455-1467) are 1 to 50 bytes: the fiftieth is in.
    list_certificates(&json!({ "n".repeat(50): "Zml4dHVyZQ==" }))
        .await
        .unwrap();
    assert!(
        list_certificates(&json!({ "n".repeat(51): "Zml4dHVyZQ==" }))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn a_leading_zero_key_keeps_its_place_among_the_names_705() {
    // A record's members are walked in JavaScript's own-key order: canonical
    // array indexes ascending, then the other names as written. "01" is no
    // index, so "z", written ahead of it, is refused ahead of it (the keyring's
    // values are judged as base64; the fields' are read as plain text).
    let page = r#"{"totalCertificates":1,"certificates":[{"type":"ERERERERERERERERERERERERERERERERERERERERERE=","subject":"0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798","serialNumber":"IiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiI=","certifier":"02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5","revocationOutpoint":"3333333333333333333333333333333333333333333333333333333333333333.1","signature":"3006020101020101","fields":{"z":"!","01":"!"},"keyring":{"z":"!","01":"!"},"verifier":"02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9"}]}"#;
    let (_server, wallet) = ask("listCertificates", 200, page.into()).await;
    let args = json!({
        "certifiers": ["02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"],
        "types": ["ERERERERERERERERERERERERERERERERERERERERERE="], "limit": 10, "offset": 0 });
    let answer = wallet
        .list_certificates(FixtureJson::from_fixture(args), None)
        .await
        .map(|_| ());
    assert_eq!(
        refused(answer),
        "Invalid listCertificates result certificates[0].keyring.z: expected a canonical base64 \
         string"
    );
}

/// discoverByAttributes asked for `attributes`, the one certificate
/// carrying `decrypted` as its decrypted fields.
async fn discover(attributes: Value, decrypted: Value) -> Result<(), Error> {
    let names: serde_json::Map<String, Value> = decrypted
        .as_object()
        .unwrap()
        .keys()
        .map(|k| (k.clone(), json!("Zml4dHVyZQ==")))
        .collect();
    let body = json!({ "totalCertificates": 1, "certificates": [{
        "type": "ERERERERERERERERERERERERERERERERERERERERERE=",
        "subject": "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
        "serialNumber": "IiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiI=",
        "certifier": "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5",
        "revocationOutpoint":
            "3333333333333333333333333333333333333333333333333333333333333333.1",
        "signature": "3006020101020101",
        "fields": names, "publiclyRevealedKeyring": names,
        "certifierInfo": { "name": "Fixture Certifier", "iconUrl": "https://certifier.invalid/icon",
                           "description": "fixture only", "trust": 5 },
        "decryptedFields": decrypted }] });
    let (_server, wallet) = ask("discoverByAttributes", 200, body.to_string()).await;
    wallet
        .discover_by_attributes(
            FixtureJson::from_fixture(json!({ "attributes": attributes })),
            None,
        )
        .await
        .map(|_| ())
}

#[tokio::test]
async fn a_named_attribute_folds_no_case_a_utf16_unit_cannot_hold_705() {
    // The reference matches a named attribute by a RegExp with `i` and no
    // `u`: case is folded one UTF-16 unit at a time, so an astral letter
    // (two units) and a letter whose capital is two letters keep their case.
    // Their capitals are another text.
    let named = "Invalid discoverByAttributes result certificates[0].decryptedFields.name: \
                 expected the requested public attribute";
    for (asked, held) in [("\u{10428}", "\u{10400}"), ("\u{149}", "\u{2bc}N")] {
        let answer = discover(json!({ "name": asked }), json!({ "name": held })).await;
        assert_eq!(refused(answer), named, "{asked:?} against {held:?}");
        discover(json!({ "name": asked }), json!({ "name": asked }))
            .await
            .unwrap();
    }
    discover(json!({ "name": "john" }), json!({ "name": "JOHN" }))
        .await
        .unwrap();
}

#[tokio::test]
async fn an_any_search_reads_the_fields_joined_by_one_space_705() {
    // `any` searches the decrypted values joined by a space, in their order.
    discover(
        json!({ "any": "\"john smith\"" }),
        json!({ "first": "John", "last": "Smith" }),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn an_absent_or_unreadable_byte_member_is_refused_in_the_result_words_705() {
    // `bytes(value, call, field)` (WalletResultValidation.ts:868-906) runs on
    // the member before any typed reading: an absent member, and one whose
    // byte is past the double range (`JSON.parse` reads `1e400` as
    // `Infinity`, no byte), are refused in its words.
    async fn answered(call: &str, args: Value, body: &str) -> String {
        let (_server, wallet) = ask(call, 200, body.into()).await;
        let answer = match call {
            "encrypt" => wallet
                .encrypt(FixtureJson::from_fixture(args), None)
                .await
                .map(|_| ()),
            "decrypt" => wallet
                .decrypt(FixtureJson::from_fixture(args), None)
                .await
                .map(|_| ()),
            _ => wallet
                .create_hmac(FixtureJson::from_fixture(args), None)
                .await
                .map(|_| ()),
        };
        refused(answer)
    }
    let key = json!({ "protocolID": [1, "fixture keys"], "keyID": "fixture",
                      "counterparty": "self" });
    let with = |name: &str| {
        let mut args = key.clone();
        args[name] = json!([1, 2, 3]);
        args
    };
    for (call, args, member) in [
        ("encrypt", with("plaintext"), "ciphertext"),
        ("decrypt", with("ciphertext"), "plaintext"),
        ("createHmac", with("data"), "hmac"),
    ] {
        let words = format!("Invalid {call} result {member}: expected an array of bytes");
        assert_eq!(answered(call, args.clone(), "{}").await, words);
        let past = format!(r#"{{"{member}":[1e400]}}"#);
        assert_eq!(answered(call, args, &past).await, words, "{past}");
    }
}

#[tokio::test]
async fn an_error_body_with_an_unsafe_key_is_refused_ahead_of_its_status_705() {
    // `HTTPWalletJSON` snapshots an error body before reading it
    // (HTTPWalletJSON.ts:318-335): a `__proto__` key is no safe record key.
    let (_server, wallet) = ask("getHeight", 500, r#"{"a":{"__proto__":1}}"#.into()).await;
    let answer = wallet.get_height(None).await.map(|_| ());
    assert_eq!(
        refused(answer),
        "Invalid HTTPWalletJSON getHeight raw response result object key __proto__: expected a \
         safe record key"
    );
}
