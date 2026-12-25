//! A body handed to a type by a deserializer that is no text (#1859): the
//! JSON `Value` as it stands, and at the member written as [`RAW`] the bytes
//! themselves, as such a deserializer hands a byte buffer. Asked for anything
//! (`deserialize_any`) the member answers `visit_bytes` or `visit_byte_buf`;
//! asked for a sequence it answers one, a byte an element; asked for an option
//! it is one that is there. Read by `tests/wallet_json_byte_object_1859.rs` and
//! the unit tests of `src/wallet/substrates/http_json/key_requests_1859_tests.rs`.

use serde::de::value::{MapDeserializer, SeqDeserializer};
use serde::de::{Deserializer, IntoDeserializer, Visitor};
use serde_json::{Error, Value};

/// The text that stands in a body where the raw bytes are handed.
pub(crate) const RAW: &str = "\u{1}raw bytes";

/// `value`, with `bytes` handed at [`RAW`]: borrowed (`visit_bytes`) or
/// `owned` (`visit_byte_buf`).
#[derive(Clone, Copy)]
pub(crate) struct Handed<'de> {
    pub value: &'de Value,
    pub bytes: &'de [u8],
    pub owned: bool,
}

impl<'de> Handed<'de> {
    fn at(self, value: &'de Value) -> Self {
        Self { value, ..self }
    }

    fn is_raw(self) -> bool {
        self.value.as_str() == Some(RAW)
    }
}

impl<'de> IntoDeserializer<'de, Error> for Handed<'de> {
    type Deserializer = Self;

    fn into_deserializer(self) -> Self {
        self
    }
}

impl<'de> Deserializer<'de> for Handed<'de> {
    type Error = Error;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        match self.value {
            _ if self.is_raw() && self.owned => visitor.visit_byte_buf(self.bytes.to_vec()),
            _ if self.is_raw() => visitor.visit_bytes(self.bytes),
            Value::Object(fields) => visitor.visit_map(MapDeserializer::new(
                fields
                    .iter()
                    .map(|(name, value)| (name.as_str(), self.at(value))),
            )),
            Value::Array(items) => visitor.visit_seq(SeqDeserializer::new(
                items.iter().map(|value| self.at(value)),
            )),
            scalar => scalar.deserialize_any(visitor),
        }
    }

    fn deserialize_seq<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        if self.is_raw() {
            visitor.visit_seq(SeqDeserializer::new(self.bytes.iter().copied()))
        } else {
            self.deserialize_any(visitor)
        }
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        if self.value.is_null() {
            visitor.visit_none()
        } else {
            visitor.visit_some(self)
        }
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Error> {
        visitor.visit_newtype_struct(self)
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        name: &'static str,
        variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Error> {
        self.value.deserialize_enum(name, variants, visitor)
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
        bytes byte_buf unit unit_struct tuple tuple_struct map struct
        identifier ignored_any
    }
}
