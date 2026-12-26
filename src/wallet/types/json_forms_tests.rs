//! The optional-bytes helper read by deserializers other than JSON's, which
//! reach the visitor's refusal, the none value and, through an untagged reader's buffer, the unit value.
#![cfg(test)]

use super::{byte_array, byte_array_option};
use serde::de::value::{Error, SeqDeserializer, U32Deserializer, UnitDeserializer};
use serde::de::{Deserializer, Error as _, Visitor};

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

/// A binary format's deserializer of a byte list: it answers a sequence asked
/// for as one, and cannot say what kind of value stands next.
struct Binary;

impl<'de> Deserializer<'de> for Binary {
    type Error = Error;

    fn deserialize_any<V: Visitor<'de>>(self, _: V) -> Result<V::Value, Error> {
        Err(Error::custom("no kinds are written here"))
    }

    fn deserialize_seq<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        visitor.visit_seq(SeqDeserializer::new([1u8, 2].into_iter()))
    }

    fn is_human_readable(&self) -> bool {
        false
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        visitor.visit_some(self)
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
        bytes byte_buf unit unit_struct newtype_struct tuple
        tuple_struct map struct enum identifier ignored_any
    }
}

#[test]
fn a_binary_formats_byte_member_is_asked_for_as_a_sequence_1859() {
    assert_eq!(byte_array::byte_member(Binary), Ok(vec![1, 2]));
}

#[test]
fn a_binary_formats_byte_field_is_asked_for_as_a_sequence_1861() {
    assert_eq!(
        byte_array::optional_byte_field(Binary),
        Ok(Some(vec![1, 2]))
    );
    assert_eq!(
        byte_array::optional_byte_member(Binary),
        Ok(Some(vec![1, 2]))
    );
}

#[test]
fn a_byte_field_reads_none_and_refuses_another_type_in_serdes_words_1861() {
    let unit = UnitDeserializer::<Error>::new();
    assert_eq!(byte_array::optional_byte_field(unit), Ok(None));
    let read = byte_array::optional_byte_field(U32Deserializer::<Error>::new(7));
    assert_eq!(
        read.unwrap_err().to_string(),
        "invalid type: integer `7`, expected option"
    );
    let before =
        <Option<Vec<u8>> as serde::Deserialize>::deserialize(U32Deserializer::<Error>::new(7));
    assert_eq!(
        before.unwrap_err().to_string(),
        "invalid type: integer `7`, expected option"
    );
}
