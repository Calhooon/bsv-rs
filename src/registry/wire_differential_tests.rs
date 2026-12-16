//! A definition and a record read through their plain wire structs against
//! the forms they were derived as, untagged and flattened (#1673), on
//! generated documents: every variant, and mixtures (a document that fits
//! two variants, unknown members, a member not written or `null`, a shared
//! member in a wrong shape, a record with and without its token's members).
//! The same value or the same kind of refusal, except where the change means
//! to refuse: an array in a struct's place (the document, a protocol, a field
//! descriptor), a member written twice, and a member of one variant in a
//! shape it never has; and one class read here that the derived forms
//! refused: a member of no variant holding a value no buffer holds.
#![cfg(test)]

use super::{
    BasketDefinitionData, CertificateDefinitionData, DefinitionData, ProtocolDefinitionData,
    RegistryRecord, TokenData,
};
use crate::overlay::differential_tests::{
    passes_over_what_no_buffer_holds, refuses_a_known_member_no_float_holds, Class, Document, Rng,
    Tally,
};
use serde::{Deserialize, Serialize};

/// `DefinitionData` as it was derived: untagged, read by `serde_json`'s own
/// reader here.
#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum DerivedDefinition {
    Basket(BasketDefinitionData),
    Protocol(ProtocolDefinitionData),
    Certificate(CertificateDefinitionData),
}

/// `RegistryRecord` as it was derived: its two parts flattened.
#[derive(Serialize, Deserialize)]
struct DerivedRecord {
    #[serde(flatten)]
    definition: DerivedDefinition,
    #[serde(flatten)]
    token: TokenData,
}

/// A protocol, as an object.
const PROTOCOL: &str = r#"{"securityLevel":"1","protocolName":"tests name"}"#;

/// A field descriptor, as an object.
const DESCRIPTOR: &str =
    r#"{"friendlyName":"Email","description":"","type":"text","fieldIcon":""}"#;

/// The order a definition's wire struct names its members in.
const DEFINITION_ORDER: &[&str] = &[
    "definitionType",
    "basketID",
    "protocolID",
    "type",
    "fields",
    "name",
    "iconURL",
    "description",
    "documentationURL",
    "registryOperator",
];

/// The order a basket definition names its members in, the first variant.
const BASKET_ORDER: &[&str] = &[
    "definitionType",
    "basketID",
    "name",
    "iconURL",
    "description",
    "documentationURL",
    "registryOperator",
];

/// One generated definition, with a token's members when `record`.
fn document(rng: &mut Rng, unheld: &mut Rng, record: bool) -> (String, Class, Option<String>) {
    let mut document = Document {
        members: Vec::new(),
        class: Class::Plain,
    };
    match rng.below(60) {
        0 => {}
        1 => document.set("definitionType", r#""token""#),
        2 => document.set("definitionType", "7"),
        n => document.set(
            "definitionType",
            [r#""basket""#, r#""protocol""#, r#""certificate""#][n % 3],
        ),
    }
    // A variant's own members: each written or not on its own, so a document
    // fits one variant, two, three or none.
    if rng.chance(35) {
        document.set("basketID", rng.pick(&[r#""b""#, r#""""#, "null"]));
    }
    if rng.chance(35) {
        document.set("protocolID", rng.pick(&[PROTOCOL, PROTOCOL, "null"]));
    }
    if rng.chance(45) {
        document.set("type", rng.pick(&[r#""dGVzdA==""#, "null"]));
    }
    if rng.chance(45) {
        let one = format!(r#"{{"email":{DESCRIPTOR}}}"#);
        let two = format!(r#"{{"a":{DESCRIPTOR},"a":{DESCRIPTOR},"b":{DESCRIPTOR}}}"#);
        document.set("fields", rng.pick(&["{}", &one, &two, "null"]));
    }
    // Most documents hold every member of one variant at least.
    match rng.below(5) {
        0 => document.set("basketID", r#""b""#),
        1 => document.set("protocolID", PROTOCOL),
        2 | 3 => {
            document.set("type", r#""dGVzdA==""#);
            document.set("fields", &format!(r#"{{"email":{DESCRIPTOR}}}"#));
        }
        _ => {}
    }
    for name in ["name", "iconURL", "description", "documentationURL"] {
        match rng.below(120) {
            0 => {}
            1 => document.set(name, "7"),
            2 => document.set(name, "null"),
            _ => document.set(name, r#""text""#),
        }
    }
    match rng.below(60) {
        0 => document.set("registryOperator", "null"),
        1 => document.set("registryOperator", "[]"),
        2..=29 => document.set("registryOperator", r#""02ab""#),
        _ => {}
    }
    if rng.chance(20) {
        document.set("unknown", rng.pick(&["null", "[1]", r#"{"name":1}"#]));
    }
    if record {
        let txid = format!("\"{}\"", "1f".repeat(32));
        for (name, value, wrong) in [
            ("txid", txid.as_str(), r#""1f""#),
            ("outputIndex", "2", "-1"),
            ("satoshis", "1000", r#""1000""#),
            ("lockingScript", r#""51""#, "81"),
        ] {
            match rng.below(120) {
                0 => {}
                1 => document.set(name, wrong),
                _ => document.set(name, value),
            }
        }
        match rng.below(10) {
            0 => document.set("beef", "null"),
            1 => document.set("beef", r#""0100""#),
            2..=4 => document.set("beef", "[1,0,190,239]"),
            _ => {}
        }
    }
    let mut as_array = None;
    match rng.below(20) {
        0 => {
            document.class = Class::Array;
            document.set("protocolID", r#"["1","tests name"]"#);
        }
        1 => {
            document.class = Class::Array;
            document.set("fields", r#"{"email":["Email","","text",""]}"#);
        }
        2 => {
            document.class = Class::Array;
            as_array = Some(rng.pick(&[DEFINITION_ORDER, BASKET_ORDER]));
        }
        3 | 4 => {
            document.class = Class::Repeat;
            document.repeat(rng, "name", r#""again""#);
        }
        5 => {
            document.class = Class::Repeat;
            document.set(
                "protocolID",
                r#"{"securityLevel":"1","protocolName":"tests name","securityLevel":"2"}"#,
            );
        }
        6 => {
            document.class = Class::Repeat;
            document.set(
                "fields",
                r#"{"email":{"friendlyName":"a","friendlyName":"b","description":"","type":"text","fieldIcon":""}}"#,
            );
        }
        7 | 8 => {
            document.class = Class::Shape;
            let (name, shapes) = rng.pick(&[
                ("basketID", &["7", "[]", "{}"][..]),
                (
                    "protocolID",
                    &[
                        r#""name""#,
                        "7",
                        "{}",
                        r#"{"securityLevel":"9","protocolName":"tests name"}"#,
                    ],
                ),
                ("type", &["7", "[]", "false"]),
                (
                    "fields",
                    &[
                        "[]",
                        "7",
                        r#"{"email":7}"#,
                        r#"{"email":{"friendlyName":"a"}}"#,
                    ],
                ),
            ]);
            document.set(name, rng.pick(shapes));
        }
        _ => {}
    }
    document.unheld(unheld);
    document.text(rng, as_array)
}

#[test]
fn a_definition_reads_as_its_derived_form_read_it_1673() {
    let mut rng = Rng::new(0x1673_0002);
    let mut unheld = Rng::new(0x1673_0012);
    let mut tally = Tally::default();
    for _ in 0..20_000 {
        let (text, class, twin) = document(&mut rng, &mut unheld, false);
        let number = text.contains(r#""definitionType":7"#);
        tally.judge::<DefinitionData, DerivedDefinition>(&text, class, twin.as_deref(), number);
    }
    assert_eq!(
        tally,
        Tally {
            documents: 20_000,
            same_value: 7_442,
            same_refusal: 7_508,
            array_refused: 1_599,
            repeat_refused: 1_374,
            shape_refused: 1_133,
            cut_and_wrong: 155,
            number_for_an_enum: 218,
            unheld_and_wrong: 148,
            read_where_refused: 423,
        }
    );
}

#[test]
fn a_record_reads_as_its_derived_form_read_it_1673() {
    let mut rng = Rng::new(0x1673_0003);
    let mut unheld = Rng::new(0x1673_0013);
    let mut tally = Tally::default();
    for _ in 0..20_000 {
        let (text, class, twin) = document(&mut rng, &mut unheld, true);
        let number = text.contains(r#""definitionType":7"#);
        tally.judge::<RegistryRecord, DerivedRecord>(&text, class, twin.as_deref(), number);
    }
    assert_eq!(
        tally,
        Tally {
            documents: 20_000,
            same_value: 6_265,
            same_refusal: 9_427,
            array_refused: 1_338,
            repeat_refused: 1_102,
            shape_refused: 916,
            cut_and_wrong: 145,
            number_for_an_enum: 257,
            unheld_and_wrong: 185,
            read_where_refused: 365,
        }
    );
}

/// The members every definition shares, each once.
const SHARED: &str = r#""name":"n","iconURL":"","description":"","documentationURL":"""#;

/// A token's members, each once.
fn token() -> String {
    format!(
        r#""txid":"{}","outputIndex":2,"satoshis":1000,"lockingScript":"51""#,
        "1f".repeat(32)
    )
}

/// The documents of the class: a member of one variant in a shape that
/// member is not read in, the variant the derived form read each as (the
/// first whose every member it could read), and this side's words.
const NOT_READ: &[(&str, &str, &str)] = &[
    (
        r#""definitionType":"basket","basketID":"b","fields":[]"#,
        "basket",
        "invalid type: sequence, expected a map",
    ),
    (
        r#""definitionType":"basket","basketID":"b","protocolID":"name""#,
        "basket",
        "invalid type: string <4 bytes>, expected struct Protocol",
    ),
    (
        r#""definitionType":"protocol","basketID":7,"protocolID":{"securityLevel":"1","protocolName":"tests name"}"#,
        "protocol",
        "invalid type: an integer, expected a string",
    ),
    (
        r#""definitionType":"certificate","basketID":[],"type":"dGVzdA==","fields":{}"#,
        "certificate",
        "invalid type: sequence, expected a string",
    ),
    (
        r#""definitionType":"certificate","protocolID":7,"type":"dGVzdA==","fields":{}"#,
        "certificate",
        "invalid type: an integer, expected struct Protocol",
    ),
];

/// The variant a derived definition was read as.
fn variant(read: &DerivedDefinition) -> &'static str {
    match read {
        DerivedDefinition::Basket(_) => "basket",
        DerivedDefinition::Protocol(_) => "protocol",
        DerivedDefinition::Certificate(_) => "certificate",
    }
}

/// The words of a refusal as data to read `text` as `T`, its place left out.
fn data_refusal<T: serde::de::DeserializeOwned>(text: &str) -> String {
    let Err(refused) = crate::util::json::from_str::<T>(text) else {
        panic!("{text}: read");
    };
    assert!(refused.is_data(), "{text}: {refused}");
    let said = refused.to_string();
    said.split(" at line").next().unwrap_or("").to_owned()
}

/// The class by hand: the derived form read each document as a variant, the
/// malformed member of another passed over; this side refuses each as data,
/// in the member's own words.
#[test]
fn a_definition_with_another_variants_member_in_a_shape_not_read_is_refused_1673() {
    for (members, read_as, words) in NOT_READ {
        let text = format!("{{{members},{SHARED}}}");
        let derived = serde_json::from_str::<DerivedDefinition>(&text).expect(&text);
        assert_eq!(variant(&derived), *read_as, "{text}");
        assert_eq!(data_refusal::<DefinitionData>(&text), *words, "{text}");
    }
}

/// The same class in a record: the derived form read each as a record whose
/// definition is that variant; this side refuses each in the same words.
#[test]
fn a_record_with_another_variants_member_in_a_shape_not_read_is_refused_1673() {
    for (members, read_as, words) in NOT_READ {
        let text = format!("{{{members},{SHARED},{}}}", token());
        let derived = serde_json::from_str::<DerivedRecord>(&text).expect(&text);
        assert_eq!(variant(&derived.definition), *read_as, "{text}");
        assert_eq!(data_refusal::<RegistryRecord>(&text), *words, "{text}");
    }
}

/// A member of none of a definition's variants is passed over in any shape:
/// a token's member names in a definition read alone give the value the
/// derived form gave. Written twice, such a name is refused here as any
/// member the wire struct names is, where the derived form passed over it.
#[test]
fn a_definition_passes_over_a_tokens_members_in_any_shape_1673() {
    let mut tally = Tally::default();
    for name in ["txid", "outputIndex", "satoshis", "lockingScript", "beef"] {
        for shape in [
            "null",
            "7",
            "-1",
            "1.5",
            "18446744073709551616",
            r#""x""#,
            "[]",
            "{}",
            r#"[1,{"a":[2]}]"#,
            "true",
        ] {
            let once = format!(
                r#"{{"definitionType":"basket","basketID":"b","{name}":{shape},{SHARED}}}"#
            );
            tally.judge::<DefinitionData, DerivedDefinition>(&once, Class::Plain, None, false);
            let twice = format!(
                r#"{{"{name}":1,"definitionType":"basket","basketID":"b",{SHARED},"{name}":{shape}}}"#
            );
            tally.judge::<DefinitionData, DerivedDefinition>(&twice, Class::Repeat, None, false);
            assert_eq!(
                data_refusal::<DefinitionData>(&twice),
                format!("duplicate field <{} bytes>", name.len())
            );
        }
    }
    let expected = Tally {
        documents: 100,
        same_value: 50,
        repeat_refused: 50,
        ..Tally::default()
    };
    assert_eq!(tally, expected);
}

/// A record whose token member is written twice is refused, whichever
/// member, with the same value or another, as the derived form refused it.
#[test]
fn a_record_with_a_token_member_written_twice_is_refused_1673() {
    let txid = format!("\"{}\"", "1f".repeat(32));
    for (name, again) in [
        ("txid", txid.as_str()),
        ("outputIndex", "3"),
        ("satoshis", "1000"),
        ("lockingScript", r#""52""#),
        ("beef", "[1]"),
    ] {
        let text = format!(
            r#"{{"definitionType":"basket","basketID":"b",{SHARED},"beef":[1],{},"{name}":{again}}}"#,
            token()
        );
        assert_eq!(
            data_refusal::<RegistryRecord>(&text),
            format!("duplicate field <{} bytes>", name.len()),
            "{text}"
        );
        assert!(
            serde_json::from_str::<DerivedRecord>(&text).is_err(),
            "{text}"
        );
    }
}

/// A token member holding a number past its width, a negative number, a
/// fraction, or an array or a number where a text or a number stands: the
/// value the derived form gave (the four that fit: the widest `satoshis` and
/// `outputIndex`, a `beef` of bytes and a `beef` of `null`), or a refusal of
/// the same kind (the other twenty-nine).
#[test]
fn a_records_token_member_reads_as_the_derived_form_read_it_1673() {
    let txid = format!("\"{}\"", "1f".repeat(32));
    let mut tally = Tally::default();
    for (name, value) in [
        ("satoshis", "18446744073709551615"),
        ("satoshis", "18446744073709551616"),
        ("satoshis", "-1"),
        ("satoshis", "1.5"),
        ("satoshis", "1e3"),
        ("satoshis", "[1000]"),
        ("satoshis", r#""1000""#),
        ("satoshis", "null"),
        ("outputIndex", "4294967295"),
        ("outputIndex", "4294967296"),
        ("outputIndex", "18446744073709551616"),
        ("outputIndex", "-1"),
        ("outputIndex", "2.0"),
        ("outputIndex", "[2]"),
        ("outputIndex", r#""2""#),
        ("txid", "7"),
        ("txid", "-7"),
        ("txid", "1.5"),
        ("txid", "[31,31]"),
        ("txid", r#""1f""#),
        ("txid", "null"),
        ("lockingScript", "81"),
        ("lockingScript", "-81"),
        ("lockingScript", "8.1"),
        ("lockingScript", "[81]"),
        ("lockingScript", r#"{"hex":"51"}"#),
        ("beef", "[255,0]"),
        ("beef", "[256]"),
        ("beef", "[-1]"),
        ("beef", "[1.5]"),
        ("beef", "7"),
        ("beef", r#""0100""#),
        ("beef", "null"),
    ] {
        let mut document = Document {
            members: Vec::new(),
            class: Class::Plain,
        };
        document.set("definitionType", r#""basket""#);
        document.set("basketID", r#""b""#);
        for shared in ["name", "iconURL", "description", "documentationURL"] {
            document.set(shared, r#""text""#);
        }
        document.set("txid", &txid);
        document.set("outputIndex", "2");
        document.set("satoshis", "1000");
        document.set("lockingScript", r#""51""#);
        document.set(name, value);
        let members: Vec<String> = document
            .members
            .iter()
            .map(|(name, value)| format!("\"{name}\":{value}"))
            .collect();
        let text = format!("{{{}}}", members.join(","));
        tally.judge::<RegistryRecord, DerivedRecord>(&text, Class::Plain, None, false);
    }
    let expected = Tally {
        documents: 33,
        same_value: 4,
        same_refusal: 29,
        ..Tally::default()
    };
    assert_eq!(tally, expected);
}

/// The one class read here that the derived form refused: a member of none
/// of the type's variants holding a value no buffer holds, passed over here
/// as every plain struct passes it over; in a definition of each variant and
/// in a record.
#[test]
fn a_definition_and_a_record_pass_over_an_unknown_member_no_buffer_holds_1673() {
    for own in [
        r#""definitionType":"basket","basketID":"b""#,
        r#""definitionType":"protocol","protocolID":{"securityLevel":"1","protocolName":"tests name"}"#,
        r#""definitionType":"certificate","type":"dGVzdA==","fields":{}"#,
    ] {
        passes_over_what_no_buffer_holds::<DefinitionData, DerivedDefinition>(|value| {
            format!(r#"{{{own},{SHARED},"extra":{value}}}"#)
        });
        passes_over_what_no_buffer_holds::<RegistryRecord, DerivedRecord>(|value| {
            format!(r#"{{{own},{SHARED},{},"extra":{value}}}"#, token())
        });
    }
}

/// A member a definition or a record names, holding a number no float
/// holds, is refused here as the derived form refused it: a member of the
/// variant read, one of another variant, and a token's member, in a record
/// and in a definition read alone, where the wire struct names it.
#[test]
fn a_known_member_holding_a_number_no_float_holds_is_refused_1673() {
    let basket = r#""definitionType":"basket","basketID":"b""#;
    for (name, value) in [
        ("fields", "1e309"),
        ("protocolID", "-1e309"),
        ("type", "1e309"),
        ("registryOperator", "1e309"),
        ("txid", "1e309"),
        ("beef", "[1e309]"),
    ] {
        let definition = format!(r#"{{{basket},{SHARED},"{name}":{value}}}"#);
        refuses_a_known_member_no_float_holds::<DefinitionData, DerivedDefinition>(&definition);
    }
    for (name, value) in [("satoshis", "1e309"), ("outputIndex", "-1e309")] {
        let shared = SHARED;
        let token = token().replace(&format!(r#""{name}":"#), r#""was":"#);
        let record = format!(r#"{{{basket},{shared},{token},"{name}":{value}}}"#);
        refuses_a_known_member_no_float_holds::<RegistryRecord, DerivedRecord>(&record);
    }
}

/// A member written twice, and where its refusal is this side's alone: a
/// member of the variant read, or one every variant shares, was refused by
/// the derived form too; a member of another variant written twice was
/// passed over there and is refused here, since the one struct names it. A
/// member of no variant written twice is read by both.
#[test]
fn a_definition_with_a_member_written_twice_is_refused_where_named_1673() {
    let basket = r#""definitionType":"basket","basketID":"b""#;
    for (members, derived_read) in [
        (r#""name":"again""#, false),
        (r#""basketID":"c""#, false),
        (r#""definitionType":"basket""#, false),
        (r#""fields":{},"fields":{}"#, true),
        (r#""type":"dA==","type":"dA==""#, true),
    ] {
        let text = format!("{{{basket},{SHARED},{members}}}");
        let said = data_refusal::<DefinitionData>(&text);
        assert!(said.starts_with("duplicate field <"), "{text}: {said}");
        let derived = serde_json::from_str::<DerivedDefinition>(&text);
        assert_eq!(derived.is_ok(), derived_read, "{text}");
        let record = format!("{{{basket},{SHARED},{members},{}}}", token());
        let said = data_refusal::<RegistryRecord>(&record);
        assert!(said.starts_with("duplicate field <"), "{record}: {said}");
        let derived = serde_json::from_str::<DerivedRecord>(&record);
        assert_eq!(derived.is_ok(), derived_read, "{record}");
    }
    let unknown = format!(r#"{{{basket},{SHARED},"x":1,"x":2}}"#);
    assert!(crate::util::json::from_str::<DefinitionData>(&unknown).is_ok());
    assert!(serde_json::from_str::<DerivedDefinition>(&unknown).is_ok());
}
