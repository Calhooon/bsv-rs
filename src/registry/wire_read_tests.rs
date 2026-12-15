//! A definition and a record are each read through a plain struct that names
//! every member, so the crate's one JSON reader holds them as it holds every
//! other struct (#1673): a struct whose members stand in an array is refused,
//! at every depth, and a member written twice is refused.
#![cfg(test)]

use super::{
    BasketDefinitionData, CertificateFieldDescriptor, DefinitionData, DefinitionType,
    RegistryRecord,
};
use crate::util::json;

/// The words of a refusal to read `text` as `T`, its place in the text left
/// out.
fn refusal<T: serde::de::DeserializeOwned>(text: &str) -> Result<(), String> {
    json::from_str::<T>(text)
        .map(|_| ())
        .map_err(|e| e.to_string())
        .map_err(|e| e.split(" at line").next().unwrap_or("").to_owned())
}

/// A certificate definition whose one field descriptor is `descriptor`.
fn certificate_definition(descriptor: &str) -> String {
    format!(
        r#""definitionType":"certificate","type":"dGVzdA==","name":"A","iconURL":"","description":"","documentationURL":"","fields":{{"email":{descriptor}}}"#
    )
}

/// The descriptor as an array: a value for every member, in order.
const DESCRIPTOR_ARRAY: &str = r#"["Email","an address","text",""]"#;

/// The same descriptor as an object.
const DESCRIPTOR_OBJECT: &str =
    r#"{"friendlyName":"Email","description":"an address","type":"text","fieldIcon":""}"#;

/// The members of a record's token.
fn token() -> String {
    format!(
        r#""txid":"{}","outputIndex":0,"satoshis":1,"lockingScript":"51""#,
        "11".repeat(32)
    )
}

#[test]
fn a_definitions_field_descriptor_as_an_array_is_refused_1673() {
    let array = format!("{{{}}}", certificate_definition(DESCRIPTOR_ARRAY));
    assert!(serde_json::from_str::<CertificateFieldDescriptor>(DESCRIPTOR_ARRAY).is_ok());
    assert_eq!(
        refusal::<DefinitionData>(&array),
        Err("invalid type: sequence, expected struct CertificateFieldDescriptor".to_owned())
    );
    let object = format!("{{{}}}", certificate_definition(DESCRIPTOR_OBJECT));
    let Ok(DefinitionData::Certificate(read)) = json::from_str::<DefinitionData>(&object) else {
        panic!("the object form is read as a certificate definition");
    };
    assert_eq!(read.fields["email"].friendly_name, "Email");
}

#[test]
fn a_definition_as_an_array_is_refused_1673() {
    let array = r#"["basket","id","a basket","","",""]"#;
    assert!(serde_json::from_str::<BasketDefinitionData>(array).is_ok());
    assert_eq!(
        refusal::<DefinitionData>(array),
        Err("invalid type: sequence, expected struct DefinitionWire".to_owned())
    );
}

#[test]
fn a_records_field_descriptor_as_an_array_is_refused_1673() {
    let array = format!(
        "{{{},{}}}",
        certificate_definition(DESCRIPTOR_ARRAY),
        token()
    );
    assert!(serde_json::from_str::<CertificateFieldDescriptor>(DESCRIPTOR_ARRAY).is_ok());
    assert_eq!(
        refusal::<RegistryRecord>(&array),
        Err("invalid type: sequence, expected struct CertificateFieldDescriptor".to_owned())
    );
    let object = format!(
        "{{{},{}}}",
        certificate_definition(DESCRIPTOR_OBJECT),
        token()
    );
    let read = json::from_str::<RegistryRecord>(&object).expect("the object form is read");
    let DefinitionData::Certificate(definition) = read.definition else {
        panic!("a certificate definition");
    };
    assert_eq!(definition.fields["email"].field_type, "text");
    assert_eq!(read.token.satoshis, 1);
}

/// The members of a basket definition, `basketID` written twice.
const BASKET_TWICE: &str = r#""definitionType":"basket","basketID":"a","basketID":"b","name":"n","iconURL":"","description":"","documentationURL":"","registryOperator":"""#;

#[test]
fn a_definition_with_a_member_written_twice_is_refused_1673() {
    let twice = format!("{{{BASKET_TWICE}}}");
    let words = Err("duplicate field `basketID`".to_owned());
    assert_eq!(refusal::<DefinitionData>(&twice), words);
    assert!(serde_json::from_str::<DefinitionData>(&twice).is_err());
    let record = format!("{{{BASKET_TWICE},{}}}", token());
    assert!(json::from_str::<RegistryRecord>(&record).is_err());
    let once = twice.replace(r#""basketID":"b","#, "");
    let Ok(DefinitionData::Basket(read)) = json::from_str::<DefinitionData>(&once) else {
        panic!("the definition with each member once is read");
    };
    assert_eq!(read.basket_id, "a");
}

#[test]
fn a_field_descriptor_with_a_member_written_twice_is_refused_1673() {
    let descriptor = r#"{"friendlyName":"Email","friendlyName":"Mail","description":"","type":"text","fieldIcon":""}"#;
    let twice = format!("{{{}}}", certificate_definition(descriptor));
    assert_eq!(
        refusal::<DefinitionData>(&twice),
        Err("duplicate field `friendlyName`".to_owned())
    );
    assert!(serde_json::from_str::<DefinitionData>(&twice).is_err());
    let record = format!("{{{},{}}}", certificate_definition(descriptor), token());
    assert!(json::from_str::<RegistryRecord>(&record).is_err());
}

#[test]
fn a_record_as_an_array_is_refused_1673() {
    let array = format!(
        r#"["basket","b",null,null,null,"n","","","","","{}",0,1,"51",null]"#,
        "11".repeat(32)
    );
    assert_eq!(
        refusal::<RegistryRecord>(&array),
        Err("invalid type: sequence, expected struct DefinitionWire".to_owned())
    );
}

#[test]
fn a_definition_is_the_first_variant_whose_members_are_written_1673() {
    let shared = r#""name":"n","iconURL":"","description":"","documentationURL":"""#;
    let read = |members: &str| json::from_str::<DefinitionData>(&format!("{{{members},{shared}}}"));
    let both = r#""definitionType":"certificate","protocolID":{"securityLevel":"1","protocolName":"registry tests"},"basketID":"b","type":"t","fields":{}"#;
    let Ok(DefinitionData::Basket(basket)) = read(both) else {
        panic!("a basket, the first variant whose member is written");
    };
    assert_eq!(basket.definition_type, DefinitionType::Certificate);
    let later = r#""definitionType":"basket","type":"t","protocolID":{"securityLevel":"1","protocolName":"registry tests"},"fields":{},"basketID":null"#;
    assert!(matches!(read(later), Ok(DefinitionData::Protocol(_))));
    let last = r#""definitionType":"basket","type":"t","fields":{}"#;
    assert!(matches!(read(last), Ok(DefinitionData::Certificate(_))));
    for (members, words) in [
        (
            r#""definitionType":"certificate","type":"t""#,
            "data did not match any variant of untagged enum DefinitionData",
        ),
        (
            r#""definitionType":"basket","basketID":"b","fields":[]"#,
            "invalid type: sequence, expected a map",
        ),
        (r#""basketID":"b""#, "missing field `definitionType`"),
    ] {
        let text = format!("{{{members},{shared}}}");
        assert_eq!(
            refusal::<DefinitionData>(&text),
            Err(words.to_owned()),
            "{text}"
        );
    }
}

/// Every form this crate writes reads back to the value written: each
/// variant of a definition, bare and with every member set, and a record of
/// each, with and without its token's `beef`.
#[test]
fn every_form_this_crate_writes_reads_back_1673() {
    use super::{CertificateDefinitionData, ProtocolDefinitionData, TokenData};
    use crate::wallet::{Protocol, SecurityLevel};
    let protocol = || Protocol::new(SecurityLevel::App, "registry tests");
    let descriptor = CertificateFieldDescriptor::new("Email", "text")
        .with_description("an address")
        .with_icon("icon");
    let mut definitions: Vec<DefinitionData> = vec![
        BasketDefinitionData::new("b", "a basket").into(),
        ProtocolDefinitionData::new(protocol(), "a protocol").into(),
        CertificateDefinitionData::new("dGVzdA==", "a certificate").into(),
        BasketDefinitionData::new("b", "a basket")
            .with_icon_url("https://example.com/i")
            .with_description("d")
            .with_documentation_url("https://example.com/d")
            .into(),
        ProtocolDefinitionData::new(protocol(), "a protocol")
            .with_icon_url("https://example.com/i")
            .with_description("d")
            .with_documentation_url("https://example.com/d")
            .into(),
        CertificateDefinitionData::new("dGVzdA==", "a certificate")
            .with_icon_url("https://example.com/i")
            .with_description("d")
            .with_documentation_url("https://example.com/d")
            .with_field("email", descriptor)
            .into(),
    ];
    for definition in &mut definitions[3..] {
        definition.set_registry_operator("02ab".to_owned());
    }
    let txid = crate::transaction::Txid::from_wire_bytes([0x1f; 32]);
    let mut read = 0;
    for definition in definitions {
        let written = serde_json::to_string(&definition).expect("written");
        let back = json::from_str::<DefinitionData>(&written).expect(&written);
        assert_eq!(back.get_definition_type(), definition.get_definition_type());
        assert_eq!(serde_json::to_string(&back).expect("written"), written);
        for token in [
            TokenData::new(txid, 2, 1000, "51".to_owned()),
            TokenData::with_beef(
                txid,
                0,
                u64::MAX,
                String::new(),
                vec![1, 0, 190, 239].into(),
            ),
        ] {
            let record = RegistryRecord::new(definition.clone(), token);
            let written = serde_json::to_string(&record).expect("written");
            let back = json::from_str::<RegistryRecord>(&written).expect(&written);
            assert_eq!(serde_json::to_string(&back).expect("written"), written);
            read += 1;
        }
        read += 1;
    }
    assert_eq!(read, 18);
}
