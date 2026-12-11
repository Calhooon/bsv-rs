//! The certificate definition reader refuses a `fields` element whose text is
//! not a JSON map of descriptors.
//!
//! `CertificateDefinitionData::from_pushdrop_fields` reads the sixth data
//! field (the fields JSON) and refuses, as `Error::InvalidDefinitionData`, a
//! text that does not deserialize into the descriptor map, as the TypeScript
//! reference does: it parses that field with `JSON.parse` and then
//! `certificateFields` through `validateDefinitionData` on every read path
//! (`ts-stack@edf6e03` `RegistryClient.ts:765`, `:124-151`, `:728-776`). A
//! well-formed definition reads back as its descriptors. Built by the
//! definition's own writer.

#![cfg(feature = "registry")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use bsv_rs::registry::{CertificateDefinitionData, CertificateFieldDescriptor};
use bsv_rs::Error;

/// The seven data fields of a well-formed certificate definition, the sixth
/// (the fields JSON) replaced with `fields_json`. The definition's own writer
/// builds the frame, so the only element that is not canonical is the one
/// under test.
fn certificate_fields_with(fields_json: &[u8]) -> Vec<Vec<u8>> {
    let definition = CertificateDefinitionData::new("dGVzdA==", "Test Certificate")
        .with_icon_url("https://example.com/icon.png")
        .with_description("A test certificate type")
        .with_documentation_url("https://example.com/docs")
        .with_field("name", CertificateFieldDescriptor::text("Full Name"));
    let mut fields = definition
        .to_pushdrop_fields("02abc123")
        .expect("the definition writes its fields");
    fields[5] = fields_json.to_vec();
    fields
}

#[test]
fn a_fields_text_that_is_not_json_is_refused_1600() {
    let fields = certificate_fields_with(b"not json at all");
    let err = CertificateDefinitionData::from_pushdrop_fields(&fields)
        .expect_err("a fields text that is not JSON is refused");
    assert!(matches!(err, Error::InvalidDefinitionData(_)));
}

#[test]
fn a_fields_text_that_is_json_but_not_a_descriptor_map_is_refused_1600() {
    let fields = certificate_fields_with(b"[1, 2, 3]");
    let err = CertificateDefinitionData::from_pushdrop_fields(&fields)
        .expect_err("a fields text that is not a descriptor map is refused");
    assert!(matches!(err, Error::InvalidDefinitionData(_)));
}

#[test]
fn a_well_formed_fields_text_reads_as_its_descriptors_1600() {
    let fields = certificate_fields_with(
        br#"{"name":{"friendlyName":"Full Name","description":"","type":"text","fieldIcon":""}}"#,
    );
    let read = CertificateDefinitionData::from_pushdrop_fields(&fields)
        .expect("a well-formed definition reads back");
    assert_eq!(read.fields.len(), 1);
    assert!(read.fields.contains_key("name"));
}

#[test]
fn a_member_name_written_twice_reads_as_its_last_value_1600() {
    let fields = certificate_fields_with(
        br#"{"name":{"friendlyName":"Earlier","friendlyName":"Later","description":"","type":"text","fieldIcon":""}}"#,
    );
    let read = CertificateDefinitionData::from_pushdrop_fields(&fields)
        .expect("a member name written twice reads");
    assert_eq!(
        read.fields.get("name").map(|d| d.friendly_name.as_str()),
        Some("Later")
    );
}

#[test]
fn a_fields_map_whose_descriptor_is_not_one_is_refused_1600() {
    for fields_json in [
        // a descriptor that is no object
        r#"{"name":"text"}"#,
        // a descriptor written as an array of its members
        r#"{"name":["Full Name","","text",""]}"#,
        // a descriptor without one of its four members
        r#"{"name":{"friendlyName":"Name","description":"d","type":"text"}}"#,
        // a member that is no text
        r#"{"name":{"friendlyName":1,"description":"d","type":"text","fieldIcon":""}}"#,
        // no text at all
        "",
    ] {
        let fields = certificate_fields_with(fields_json.as_bytes());
        let err = CertificateDefinitionData::from_pushdrop_fields(&fields).expect_err(fields_json);
        assert!(
            matches!(err, Error::InvalidDefinitionData(_)),
            "{fields_json}"
        );
    }
}

#[test]
fn an_empty_fields_map_reads_as_no_descriptor_1600() {
    let fields = certificate_fields_with(b"{}");
    let read = CertificateDefinitionData::from_pushdrop_fields(&fields)
        .expect("a definition with no field reads");
    assert!(read.fields.is_empty());
}
