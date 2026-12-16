//! A type that carries a caller's or a peer's content prints it in `Debug`
//! as a length, `<N bytes>`, or as each name beside `<redacted>`, never its
//! text (#1671): an HTTP body, a stored value, a file's bytes, a JSON
//! payload, a certificate's encrypted fields and keyrings, an encrypted
//! linkage, an attribute's value, an overlay's off-chain values and context,
//! and a transaction's metadata. Each case writes `MARKER` into the content
//! and reads `{:?}` and `{:#?}`: neither carries it, nor its bytes as a
//! decimal list. Public chain data (a BEEF, a locking script, a raw
//! transaction) prints as it did.
#![cfg(all(feature = "auth", feature = "identity", feature = "storage"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test assertions.

use bsv_rs::primitives::{PrivateKey, SeededIndexMap};

/// `MARKER` as text, as the derive's decimal list of its bytes, and as
/// base64 (a certificate's field value is base64).
const MARKS: [&str; 4] = [
    "MARKER",
    "77, 65, 82, 75, 69, 82",
    "TUFSS0VS",
    // The base64 text's own bytes, as a derive prints a buffer that holds it.
    "84, 85, 70, 83, 83, 48, 86, 83",
];

/// Neither `{:?}` nor `{:#?}` of `value` carries the marker, and `{:?}`
/// carries `shown`.
fn assert_hidden<T: std::fmt::Debug>(what: &str, value: &T, shown: &str) {
    let (plain, pretty) = (format!("{value:?}"), format!("{value:#?}"));
    for out in [&plain, &pretty] {
        for mark in MARKS {
            assert!(!out.contains(mark), "{what} carries {mark}: {out}");
        }
    }
    assert!(plain.contains(shown), "{what}: {shown} not in {plain}");
}

/// One field, `email`, whose value is the marker in base64.
fn marked_map() -> SeededIndexMap<String, String> {
    let mut map = SeededIndexMap::default();
    map.insert("email".to_string(), "TUFSS0VS".to_string());
    map
}

#[test]
fn an_http_shape_prints_its_body_as_a_length_1671() {
    use bsv_rs::auth::transports::http::{HttpRequest, HttpResponse};
    use bsv_rs::auth::{AuthFetchOptions, Response};
    let request = HttpRequest {
        request_id: [0; 32],
        method: "POST".into(),
        path: "/a".into(),
        search: String::new(),
        headers: vec![],
        body: b"MARKER".to_vec(),
    };
    assert_hidden("HttpRequest", &request, "body: <6 bytes>");
    let response = HttpResponse {
        request_id: [0; 32],
        status: 200,
        headers: vec![],
        body: b"MARKER".to_vec(),
    };
    assert_hidden("HttpResponse", &response, "body: <6 bytes>");
    let options = AuthFetchOptions::default().with_body(Some(b"MARKER".to_vec()));
    assert_hidden("AuthFetchOptions", &options, "body: Some(<6 bytes>)");
    let answer = Response::new(200, Vec::new(), b"MARKER".to_vec());
    assert_hidden("Response", &answer, "body: <6 bytes>");
}

#[test]
fn a_socket_packet_prints_its_payload_as_a_length_1671() {
    use bsv_rs::auth::transports::socketio::codec::{EngineIoPacket, SocketIoPacket};
    let frame = "42[\"authMessage\",{\"payload\":\"MARKER\"}]".to_string();
    let n = frame.len();
    assert_hidden(
        "EngineIoPacket",
        &EngineIoPacket::Message(frame),
        &format!("Message(<{n} bytes>)"),
    );
    let data = vec![
        serde_json::json!("authMessage"),
        serde_json::json!({"p": "MARKER"}),
    ];
    let event = SocketIoPacket::Event {
        nsp: "/".into(),
        ack_id: None,
        data,
    };
    assert_hidden("SocketIoPacket", &event, "data: <30 bytes>");
    let connect = SocketIoPacket::Connect {
        nsp: "/".into(),
        ack_id: None,
        data: Some(serde_json::json!({"token": "MARKER"})),
    };
    assert_hidden("SocketIoPacket", &connect, "data: Some(<18 bytes>)");
}

/// A certificate's unsigned prefix as the issuer wrote it holds every field
/// value: `Debug` prints it as a length after `sign` and after
/// `from_binary`, and as absent before either (#1671).
#[test]
fn a_certificate_prints_its_received_prefix_as_a_length_1671() {
    use bsv_rs::auth::certificates::Certificate;
    let certifier = PrivateKey::from_bytes(&[2; 32]).unwrap();
    let key = certifier.public_key();
    let mut certificate = Certificate::new([1u8; 32], [3; 32], key.clone(), key);
    certificate.fields = marked_map();
    assert_hidden("Certificate", &certificate, "received_unsigned: None");
    certificate.sign(&certifier).unwrap();
    let length = certificate.received_unsigned.as_ref().unwrap().len();
    let shown = format!("received_unsigned: Some(<{length} bytes>)");
    assert_hidden("Certificate after sign", &certificate, &shown);
    let read = Certificate::from_binary(&certificate.to_binary(true).unwrap()).unwrap();
    assert_eq!(read.received_unsigned, certificate.received_unsigned);
    assert_hidden("Certificate after from_binary", &read, &shown);
    // The marker the prefix holds is the one the derive would have printed.
    let raw = format!("{:?}", read.received_unsigned);
    assert!(raw.contains("84, 85, 70, 83, 83, 48, 86, 83"), "{raw}");
}

#[test]
fn a_certificate_prints_its_fields_and_keyrings_by_name_1671() {
    use bsv_rs::auth::certificates::{Certificate, MasterCertificate, VerifiableCertificate};
    use bsv_rs::wallet::{CertificateResult, ProveCertificateResult, WalletCertificate};
    let key = PrivateKey::from_bytes(&[2; 32]).unwrap().public_key();
    let mut certificate = Certificate::new([1u8; 32], [3; 32], key.clone(), key);
    certificate.fields = marked_map();
    assert_hidden(
        "Certificate",
        &certificate,
        "fields: {\"email\": <redacted>}",
    );
    let master = MasterCertificate::new(certificate.clone(), marked_map()).unwrap();
    assert_hidden(
        "MasterCertificate",
        &master,
        "master_keyring: {\"email\": <redacted>}",
    );
    let verifiable = VerifiableCertificate::new(certificate, marked_map());
    assert_hidden(
        "VerifiableCertificate",
        &verifiable,
        "keyring: {\"email\": <redacted>}",
    );
    let wallet = WalletCertificate {
        certificate_type: "dHlwZQ==".into(),
        subject: "02aa".into(),
        serial_number: "c2VyaWFs".into(),
        certifier: "02bb".into(),
        revocation_outpoint: "00.0".into(),
        signature: "30".into(),
        fields: marked_map(),
    };
    assert_hidden(
        "WalletCertificate",
        &wallet,
        "fields: {\"email\": <redacted>}",
    );
    let result = CertificateResult {
        certificate: wallet,
        keyring: Some(marked_map()),
        verifier: None,
    };
    assert_hidden(
        "CertificateResult",
        &result,
        "keyring: Some({\"email\": <redacted>})",
    );
    let proof = ProveCertificateResult {
        keyring_for_verifier: marked_map(),
        certificate: None,
        verifier: None,
    };
    assert_hidden(
        "ProveCertificateResult",
        &proof,
        "keyring_for_verifier: {\"email\": <redacted>}",
    );
}

#[test]
fn an_attribute_query_prints_each_attribute_by_name_1671() {
    use bsv_rs::identity::IdentityQuery;
    use bsv_rs::overlay::LookupQuestion;
    use bsv_rs::wallet::DiscoverByAttributesArgs;
    let args = DiscoverByAttributesArgs {
        attributes: marked_map(),
        limit: None,
        offset: None,
        seek_permission: None,
    };
    assert_hidden(
        "DiscoverByAttributesArgs",
        &args,
        "attributes: {\"email\": <redacted>}",
    );
    let query = IdentityQuery {
        attributes: Some(marked_map()),
        ..IdentityQuery::default()
    };
    assert_hidden(
        "IdentityQuery",
        &query,
        "attributes: Some({\"email\": <redacted>})",
    );
    let question = LookupQuestion::new("ls_identity", serde_json::json!({"email": "MARKER"}));
    assert_hidden("LookupQuestion", &question, "query: <18 bytes>");
}

#[test]
fn a_file_an_overlay_payload_and_a_linkage_print_as_lengths_1671() {
    use bsv_rs::overlay::{OutputListItem, TaggedBEEF};
    use bsv_rs::storage::{DownloadResult, UploadableFile};
    use bsv_rs::wallet::KeyLinkageResult;
    assert_hidden(
        "DownloadResult",
        &DownloadResult::new(b"MARKER".to_vec(), "text/plain"),
        "data: <6 bytes>",
    );
    assert_hidden(
        "UploadableFile",
        &UploadableFile::new(b"MARKER".to_vec(), "text/plain"),
        "data: <6 bytes>",
    );
    let mut tagged = TaggedBEEF::new(vec![1, 2, 3], vec!["tm_x".into()]);
    tagged.off_chain_values = Some(b"MARKER".to_vec());
    assert_hidden("TaggedBEEF", &tagged, "off_chain_values: Some(<6 bytes>)");
    // The BEEF is public chain data: printed as it was.
    assert!(format!("{tagged:?}").contains("beef: [1, 2, 3]"));
    let mut item = OutputListItem::new(vec![1, 2, 3], 0);
    item.context = Some(b"MARKER".to_vec());
    assert_hidden("OutputListItem", &item, "context: Some(<6 bytes>)");
    let key = PrivateKey::from_bytes(&[2; 32]).unwrap().public_key();
    let linkage = KeyLinkageResult {
        encrypted_linkage: b"MARKER".to_vec(),
        encrypted_linkage_proof: b"MARKER".to_vec(),
        prover: key.clone(),
        verifier: key.clone(),
        counterparty: key,
    };
    assert_hidden(
        "KeyLinkageResult",
        &linkage,
        "encrypted_linkage: <6 bytes>, encrypted_linkage_proof: <6 bytes>",
    );
}

#[test]
fn a_transaction_prints_its_metadata_by_name_1671() {
    use bsv_rs::transaction::{Transaction, TransactionParts};
    let mut tx = Transaction::new();
    tx.metadata
        .insert("note".to_string(), serde_json::json!("MARKER"));
    assert_hidden("Transaction", &tx, "metadata: {\"note\": <redacted>}");
    let parts = TransactionParts {
        metadata: tx.metadata.clone(),
        ..TransactionParts::default()
    };
    assert_hidden(
        "TransactionParts",
        &parts,
        "metadata: {\"note\": <redacted>}",
    );
}

#[cfg(feature = "kvstore")]
#[test]
fn the_interpreters_fields_print_the_value_as_a_length_1671() {
    use bsv_rs::kvstore::KVStoreFields;
    let fields = KVStoreFields {
        protocol_id: b"kvstore".to_vec(),
        key: b"k".to_vec(),
        value: b"MARKER".to_vec(),
        controller: vec![2; 33],
        tags: None,
        signature: None,
        locking_public_key: PrivateKey::from_bytes(&[2; 32]).unwrap().public_key(),
    };
    assert_hidden("KVStoreFields", &fields, "value: <6 bytes>");
}

/// What an application stores beside an output to spend it later prints as
/// a length: `custom_instructions` of the six records that carry it.
#[test]
fn an_outputs_custom_instructions_print_as_a_length_1671() {
    use bsv_rs::wallet::validation::{CreateActionOutputRaw, ValidCreateActionOutput};
    use bsv_rs::wallet::{BasketInsertion, CreateActionOutput, WalletActionOutput, WalletOutput};
    let shown = "custom_instructions: Some(<6 bytes>)";
    let txid = "11".repeat(32);
    let create: CreateActionOutput = serde_json::from_value(serde_json::json!({
        "lockingScript": "51", "satoshis": 1, "outputDescription": "an output",
        "customInstructions": "MARKER",
    }))
    .unwrap();
    assert_hidden("CreateActionOutput", &create, shown);
    let raw = CreateActionOutputRaw::new("51", 1, "an output").with_custom_instructions("MARKER");
    assert_hidden("CreateActionOutputRaw", &raw, shown);
    let valid = ValidCreateActionOutput {
        locking_script: vec![0x51],
        satoshis: 1,
        output_description: "an output".into(),
        basket: Some("basket".into()),
        custom_instructions: Some("MARKER".into()),
        tags: vec!["tag".into()],
    };
    assert_hidden("ValidCreateActionOutput", &valid, shown);
    let action: WalletActionOutput = serde_json::from_value(serde_json::json!({
        "satoshis": 1, "spendable": true, "customInstructions": "MARKER", "tags": [],
        "outputIndex": 0, "outputDescription": "an output", "basket": "basket",
    }))
    .unwrap();
    assert_hidden("WalletActionOutput", &action, shown);
    let output: WalletOutput = serde_json::from_value(serde_json::json!({
        "satoshis": 1, "spendable": true, "customInstructions": "MARKER",
        "outpoint": format!("{txid}.0"),
    }))
    .unwrap();
    assert_hidden("WalletOutput", &output, shown);
    let insertion: BasketInsertion = serde_json::from_value(serde_json::json!({
        "basket": "basket", "customInstructions": "MARKER",
    }))
    .unwrap();
    assert_hidden("BasketInsertion", &insertion, shown);
    // The other fields print as the derive printed them.
    assert!(format!("{valid:?}").contains("basket: Some(\"basket\")"));
}

/// A contact, the record of a person in the caller's own list, prints its
/// name as a length and its tags as a count; its identity key stays whole.
#[test]
fn a_contact_prints_its_name_as_a_length_and_its_tags_as_a_count_1671() {
    let contact = bsv_rs::identity::Contact::new("MARKER", "02aa").with_tags(["MARKER", "b"]);
    assert_hidden("Contact", &contact, "name: <6 bytes>");
    let out = format!("{contact:?}");
    assert!(out.contains("tags: <2 items>"), "{out}");
    assert!(out.contains("identity_key: \"02aa\""), "{out}");
}

/// A codec's buffer prints as its length beside the position: `Reader` and
/// `Writer` carry whatever their caller reads or writes.
#[test]
fn a_codec_buffer_prints_as_a_length_1671() {
    use bsv_rs::primitives::encoding::{Reader, Writer};
    let mut reader = Reader::new(b"MARKER");
    reader.read_u8().unwrap();
    assert_hidden("Reader", &reader, "Reader { data: <6 bytes>, pos: 1 }");
    let mut writer = Writer::new();
    writer.write_bytes(b"MARKER");
    assert_hidden("Writer", &writer, "Writer { data: <6 bytes> }");
}

/// A host's free-form lookup answer is the host's own content: `Debug`
/// writes the length of its JSON text. A revealed keyring's values are keys
/// that decrypt a field: `Debug` writes its names alone, as every other
/// keyring's (#1671).
#[test]
fn a_freeform_answer_and_a_revealed_keyring_print_no_value_1671() {
    use bsv_rs::overlay::{LookupAnswer, LookupFormula};
    use bsv_rs::wallet::{IdentityCertificate, IdentityCertifier, WalletCertificate};
    let answer = LookupAnswer::Freeform {
        result: serde_json::json!({"note": "MARKER"}),
    };
    assert_hidden("LookupAnswer", &answer, "Freeform { result: <17 bytes> }");
    // The other answers print as the derive printed them.
    assert_eq!(
        format!("{:?}", LookupAnswer::empty_output_list()),
        "OutputList { outputs: [] }"
    );
    let formula = LookupAnswer::Formula {
        formulas: vec![LookupFormula {
            outpoint: "00.0".into(),
            history_fn: "f".into(),
        }],
    };
    assert_eq!(
        format!("{formula:?}"),
        "Formula { formulas: [LookupFormula { outpoint: \"00.0\", history_fn: \"f\" }] }"
    );
    let identity = IdentityCertificate {
        certificate: WalletCertificate {
            certificate_type: "dHlwZQ==".into(),
            subject: "02aa".into(),
            serial_number: "c2VyaWFs".into(),
            certifier: "02bb".into(),
            revocation_outpoint: "00.0".into(),
            signature: "30".into(),
            fields: SeededIndexMap::default(),
        },
        certifier_info: IdentityCertifier {
            name: "certifier".into(),
            icon_url: "https://certifier.example/icon.png".into(),
            description: "a certifier".into(),
            trust: 5,
        },
        publicly_revealed_keyring: marked_map(),
        decrypted_fields: SeededIndexMap::default(),
    };
    assert_hidden(
        "IdentityCertificate",
        &identity,
        "publicly_revealed_keyring: {\"email\": <redacted>}",
    );
}
