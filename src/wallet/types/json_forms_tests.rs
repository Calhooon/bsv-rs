//! The optional-bytes helper read by deserializers other than JSON's, which
//! reach the visitor's refusal, the none value and, through an untagged reader's buffer, the unit value.
#![cfg(test)]

use super::byte_array_option;
use serde::de::value::{Error, U32Deserializer, UnitDeserializer};

#[test]
fn a_value_of_another_type_is_refused_in_the_optional_readers_words() {
    let read = byte_array_option::deserialize(U32Deserializer::<Error>::new(7));
    assert_eq!(
        read.unwrap_err().to_string(),
        "invalid type: integer `7`, expected an array of byte numbers, a hex text or null"
    );
}

#[test]
fn the_unit_deserializers_none_is_none() {
    assert_eq!(
        byte_array_option::deserialize(UnitDeserializer::<Error>::new()),
        Ok(None)
    );
}

#[test]
fn a_null_buffered_by_an_untagged_reader_is_none() {
    // An untagged enum buffers the member and hands its `null` on as the
    // unit value, the one path that reaches `visit_unit`.
    #[derive(serde::Deserialize)]
    #[serde(untagged)]
    enum Held {
        Member {
            #[serde(with = "byte_array_option", default)]
            beef: Option<Vec<u8>>,
        },
    }
    let read = serde_json::from_str::<Held>(r#"{"beef":null}"#);
    assert!(
        matches!(read, Ok(Held::Member { beef: None })),
        "a null member reads as none"
    );
}
