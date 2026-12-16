//! The crate's one JSON reader: a struct is read from a JSON object, by its
//! members' names, at every depth.
//!
//! `serde_json` reads a derived struct from a JSON array too, its elements
//! taken as the fields in declaration order (`[700000]` as `{ "blocks":
//! 700000 }`). No JSON this crate reads carries a struct that way: every
//! answer, message and record it reads is an object whose members are named,
//! as the reference reads each by name (`ts-stack@0eb7779e7`
//! `transaction/chaintrackers/WhatsOnChain.ts:100-112`, `ownDataProperties`).
//! These readers wrap the deserializer so that a struct is asked of it as a
//! map ([`serde::Deserializer::deserialize_map`]), which refuses an array in
//! `serde_json`'s own words (`invalid type: sequence, expected struct ..`);
//! every other request (a sequence, a tuple, a value of any shape) is passed
//! through unchanged, and every nested value is read through the same
//! wrapper. A type that buffers its input first, in any of four forms
//! (`#[serde(untagged)]`, a `#[serde(flatten)]` member, `#[serde(tag =
//! ..)]` internally tagged, `#[serde(tag = .., content = ..)]` adjacently
//! tagged), reads its buffered members outside the wrapper. That limit is
//! closed: no type under `src/` that reads a derived struct buffers its
//! input. The three written in such a form (the registry's `DefinitionData`
//! and `RegistryRecord`, the overlay's `LookupAnswer`) are each read through
//! a plain struct that names every member (`#[serde(try_from = ..)]`), which
//! this reader holds as it holds every other struct; every other such type
//! holds no derived struct an array can stand in, or reads nothing.
//! `tests/arch_json_reader.rs` holds it: every such type is a row of its
//! `BUFFERING`, every helper a `#[serde(..)]` names a row of its
//! `SERDE_HELPERS`, and what it cannot read (a `cfg_attr`, a macro's body,
//! included code, a renamed derive, a generic buffering type) it refuses.
//!
//! A struct variant is asked of the inner access as a struct variant, so a
//! bare name or content of another form is answered in `serde_json`'s own
//! words; its content given as an array is refused as a struct in its place.
//!
//! A refusal never writes a refused text (a string value, a variant's name,
//! a member's name): this reader's `Refusal` makes the five kinds of
//! refusal that name one (`invalid type`, `invalid value`, `unknown
//! variant`, `unknown field`, `duplicate field`) with the text's length as
//! `<N bytes>` in its place, and `quiet` writes so a string refused where
//! another type is read before a visitor of this reader is asked. The
//! category, line and column are kept.
//!
//! No file under `src/` but this one calls `serde_json`'s readers: Clippy's
//! `disallowed_methods` (`clippy.toml`, denied in `src/lib.rs`) and
//! `tests/arch_json_reader.rs` hold it.
#![allow(
    clippy::disallowed_methods,
    reason = "the one reader: it wraps serde_json's own (#1670)"
)]

use serde::de::{
    DeserializeOwned, DeserializeSeed, Deserializer, EnumAccess, Expected, MapAccess, SeqAccess,
    Unexpected, VariantAccess, Visitor,
};
use serde::Deserialize;
use serde_json::Value;
use std::marker::PhantomData;

/// `serde_json::from_slice`, a struct read from an object alone.
#[cfg_attr(
    not(any(feature = "http", feature = "wallet")),
    allow(dead_code, reason = "used with `http` or `wallet`")
)]
pub(crate) fn from_slice<'a, T: Deserialize<'a>>(bytes: &'a [u8]) -> serde_json::Result<T> {
    read(serde_json::Deserializer::from_slice(bytes), |d| {
        PhantomData.deserialize(d)
    })
}

/// `serde_json::from_str`, a struct read from an object alone.
pub(crate) fn from_str<'a, T: Deserialize<'a>>(text: &'a str) -> serde_json::Result<T> {
    read(serde_json::Deserializer::from_str(text), |d| {
        PhantomData.deserialize(d)
    })
}

/// `seed` read from `text` (one JSON value), a struct read from an object
/// alone.
#[cfg_attr(
    not(feature = "wallet"),
    allow(dead_code, reason = "used with `wallet` alone")
)]
pub(crate) fn seed_from_str<'a, S: DeserializeSeed<'a>>(
    seed: S,
    text: &'a str,
) -> serde_json::Result<S::Value> {
    read(serde_json::Deserializer::from_str(text), |d| {
        seed.deserialize(d)
    })
}

/// `visitor` asked for a value of any shape in `text` (one JSON value), a
/// struct inside it read from an object alone.
#[cfg_attr(
    not(feature = "wallet"),
    allow(dead_code, reason = "used with `wallet` alone")
)]
pub(crate) fn any_from_str<'a, V: Visitor<'a>>(
    visitor: V,
    text: &'a str,
) -> serde_json::Result<V::Value> {
    read(serde_json::Deserializer::from_str(text), |d| {
        d.deserialize_any(visitor)
    })
}

/// The JSON deserializer this module reads through.
type Inner<'r, R> = Named<&'r mut serde_json::Deserializer<R>>;

/// One value read by `read_one` through [`Named`], then nothing but white
/// space after it, as `serde_json`'s own readers end.
fn read<'a, R, T>(
    mut de: serde_json::Deserializer<R>,
    read_one: impl FnOnce(Inner<'_, R>) -> Result<T, Refusal<serde_json::Error>>,
) -> serde_json::Result<T>
where
    R: serde_json::de::Read<'a>,
{
    let value = read_one(Named(&mut de)).map_err(|refusal| quiet(refusal.0))?;
    de.end()?;
    Ok(value)
}

/// `serde_json::from_value`, a struct read from an object alone.
#[cfg_attr(
    not(feature = "wallet"),
    allow(dead_code, reason = "used with `wallet` alone")
)]
pub(crate) fn from_value<T: DeserializeOwned>(value: Value) -> serde_json::Result<T> {
    T::deserialize(Named(value)).map_err(|refusal| quiet(refusal.0))
}

/// A conversion's refusal of a variant it does not know (a `try_from`
/// that chooses a variant by a name it read), in this reader's words: the
/// name's length and the names expected, nothing of the name itself.
#[cfg(feature = "overlay")]
pub(crate) fn unknown_variant(
    variant: &str,
    expected: &'static [&'static str],
) -> serde_json::Error {
    <Refusal<serde_json::Error> as serde::de::Error>::unknown_variant(variant, expected).0
}

/// An error of the inner deserializer whose five constructors that name a
/// refused text write its length in its place, and whose two that name a
/// refused number, boolean or character write its kind; every other
/// constructor is the inner type's own.
struct Refusal<E>(E);

/// A refused text's length, `<N bytes>`.
struct Length(usize);

impl std::fmt::Display for Length {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(out, "<{} bytes>", self.0)
    }
}

/// The names a refusal expected: `there are no fields` for none, and for
/// one, two, or three and more, each name between backticks after
/// `expected`, `expected .. or ..` or `expected one of`.
struct Choices(&'static str, &'static [&'static str]);

impl std::fmt::Display for Choices {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.1 {
            [] => write!(out, "there are no {}", self.0),
            [one] => write!(out, "expected `{one}`"),
            [one, two] => write!(out, "expected `{one}` or `{two}`"),
            names => {
                out.write_str("expected one of ")?;
                for (at, name) in names.iter().enumerate() {
                    if at > 0 {
                        out.write_str(", ")?;
                    }
                    write!(out, "`{name}`")?;
                }
                Ok(())
            }
        }
    }
}

impl<E: std::fmt::Display> std::fmt::Display for Refusal<E> {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.0, out)
    }
}

impl<E: std::fmt::Debug> std::fmt::Debug for Refusal<E> {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(out)
    }
}

impl<E: std::error::Error> std::error::Error for Refusal<E> {}

impl<E: serde::de::Error> serde::de::Error for Refusal<E> {
    fn custom<T: std::fmt::Display>(message: T) -> Self {
        Self(E::custom(message))
    }

    fn invalid_type(unexpected: Unexpected<'_>, expected: &dyn Expected) -> Self {
        Self::string_as_length("invalid type", unexpected, expected, E::invalid_type)
    }

    fn invalid_value(unexpected: Unexpected<'_>, expected: &dyn Expected) -> Self {
        Self::string_as_length("invalid value", unexpected, expected, E::invalid_value)
    }

    fn invalid_length(length: usize, expected: &dyn Expected) -> Self {
        Self(E::invalid_length(length, expected))
    }

    fn unknown_variant(variant: &str, expected: &'static [&'static str]) -> Self {
        Self(E::custom(format_args!(
            "unknown variant {}, {}",
            Length(variant.len()),
            Choices("variants", expected)
        )))
    }

    fn unknown_field(field: &str, expected: &'static [&'static str]) -> Self {
        Self(E::custom(format_args!(
            "unknown field {}, {}",
            Length(field.len()),
            Choices("fields", expected)
        )))
    }

    fn missing_field(field: &'static str) -> Self {
        Self(E::missing_field(field))
    }

    fn duplicate_field(field: &'static str) -> Self {
        Self(E::custom(format_args!(
            "duplicate field {}",
            Length(field.len())
        )))
    }
}

impl<E: serde::de::Error> Refusal<E> {
    /// `kind` of a string written with its length, and of a number, a
    /// boolean or a character by what it is and nothing of its value; of
    /// any other value (which carries none), by `inner`, the inner type's
    /// own constructor.
    fn string_as_length(
        kind: &str,
        unexpected: Unexpected<'_>,
        expected: &dyn Expected,
        inner: fn(Unexpected<'_>, &dyn Expected) -> E,
    ) -> Self {
        let named = match unexpected {
            Unexpected::Str(text) => {
                return Self(E::custom(format_args!(
                    "{kind}: string {}, expected {expected}",
                    Length(text.len())
                )));
            }
            Unexpected::Unsigned(_) | Unexpected::Signed(_) => INTEGER,
            Unexpected::Float(_) => NUMBER,
            Unexpected::Bool(_) => BOOLEAN,
            Unexpected::Char(_) => CHARACTER,
            _ => return Self(inner(unexpected, expected)),
        };
        Self(E::custom(format_args!(
            "{kind}: {named}, expected {expected}"
        )))
    }
}

/// What a refused integer, number, boolean or character is written as: its
/// kind, never its value.
const INTEGER: &str = "an integer";
const NUMBER: &str = "a number";
const BOOLEAN: &str = "a boolean";
const CHARACTER: &str = "a character";

/// `serde`'s words for a refused value that carries what was read, each
/// with this reader's words for its kind.
const VALUED: [(&str, &str); 4] = [
    ("integer `", INTEGER),
    ("floating point `", NUMBER),
    ("boolean `", BOOLEAN),
    ("character `", CHARACTER),
];

/// A refusal made below this reader's error type that carries what was read
/// (`invalid type: string "..", expected ..`, or an integer, a floating
/// point number, a boolean or a character between backticks), written with
/// the text's length or the value's kind in its place, its category, line
/// and column kept; every other error as it came.
fn quiet(error: serde_json::Error) -> serde_json::Error {
    use serde::de::Error as _;
    if error.classify() != serde_json::error::Category::Data {
        return error;
    }
    let words = error.to_string();
    for kind in ["invalid type: ", "invalid value: "] {
        let Some(rest) = words.strip_prefix(kind) else {
            continue;
        };
        // `custom` reads ` at line L column C` back from the words' end.
        let literal = rest.strip_prefix("string \"").and_then(debug_literal);
        if let Some((length, after)) = literal {
            return serde_json::Error::custom(format_args!(
                "{kind}string {}{after}",
                Length(length)
            ));
        }
        for (opening, named) in VALUED {
            let value = rest
                .strip_prefix(opening)
                .and_then(|value| value.split_once('`'));
            if let Some((_, after)) = value {
                return serde_json::Error::custom(format_args!("{kind}{named}{after}"));
            }
        }
    }
    error
}

/// The length in bytes of the text a `Debug` string literal writes, read up
/// to its closing quote (which is not counted), and the words after it.
fn debug_literal(literal: &str) -> Option<(usize, &str)> {
    let mut length = 0usize;
    let mut chars = literal.char_indices();
    while let Some((at, c)) = chars.next() {
        match c {
            '"' => return Some((length, literal.get(at + 1..)?)),
            '\\' => match chars.next()?.1 {
                'u' => {
                    if chars.next()?.1 != '{' {
                        return None;
                    }
                    let mut code = 0u32;
                    loop {
                        match chars.next()?.1 {
                            '}' => break,
                            digit => {
                                code = code.checked_mul(16)?.checked_add(digit.to_digit(16)?)?;
                            }
                        }
                    }
                    length += char::from_u32(code)?.len_utf8();
                }
                _ => length += 1,
            },
            c => length += c.len_utf8(),
        }
    }
    None
}

/// Names `serde_json` asks of `deserialize_struct` for its own types (a raw
/// value, a number kept as text); passed through as asked.
const SERDE_JSON_PRIVATE: &str = "$serde_json::private::";

/// A deserializer that asks for a struct as a map.
struct Named<D>(D);

/// A visitor whose deserializers, accesses and seeds are wrapped in turn.
struct Wrap<V>(V);

/// A seed that reads its value through [`Named`].
struct Seed<S>(S);

/// A struct variant's visitor: its content is read from an object alone.
struct Fields<V>(V);

macro_rules! forward {
    ($($method:ident($($arg:ident: $ty:ty),*)),* $(,)?) => {
        $(
            fn $method<V: Visitor<'de>>(
                self,
                $($arg: $ty,)*
                visitor: V,
            ) -> Result<V::Value, Self::Error> {
                self.0.$method($($arg,)* Wrap(visitor)).map_err(Refusal)
            }
        )*
    };
}

impl<'de, D: Deserializer<'de>> Deserializer<'de> for Named<D> {
    type Error = Refusal<D::Error>;

    forward!(
        deserialize_any(),
        deserialize_bool(),
        deserialize_i8(),
        deserialize_i16(),
        deserialize_i32(),
        deserialize_i64(),
        deserialize_i128(),
        deserialize_u8(),
        deserialize_u16(),
        deserialize_u32(),
        deserialize_u64(),
        deserialize_u128(),
        deserialize_f32(),
        deserialize_f64(),
        deserialize_char(),
        deserialize_str(),
        deserialize_string(),
        deserialize_bytes(),
        deserialize_byte_buf(),
        deserialize_option(),
        deserialize_unit(),
        deserialize_seq(),
        deserialize_map(),
        deserialize_identifier(),
        deserialize_ignored_any(),
        deserialize_unit_struct(name: &'static str),
        deserialize_newtype_struct(name: &'static str),
        deserialize_tuple(len: usize),
        deserialize_tuple_struct(name: &'static str, len: usize),
        deserialize_enum(name: &'static str, variants: &'static [&'static str]),
    );

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        if name.starts_with(SERDE_JSON_PRIVATE) {
            return self
                .0
                .deserialize_struct(name, fields, Wrap(visitor))
                .map_err(Refusal);
        }
        self.0.deserialize_map(Wrap(visitor)).map_err(Refusal)
    }

    fn is_human_readable(&self) -> bool {
        self.0.is_human_readable()
    }
}

macro_rules! visit {
    ($($method:ident: $ty:ty),* $(,)?) => {
        $(
            fn $method<E: serde::de::Error>(self, v: $ty) -> Result<Self::Value, E> {
                self.0.$method::<Refusal<E>>(v).map_err(|refusal| refusal.0)
            }
        )*
    };
}

impl<'de, V: Visitor<'de>> Visitor<'de> for Wrap<V> {
    type Value = V::Value;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.expecting(f)
    }

    visit!(
        visit_bool: bool,
        visit_i8: i8,
        visit_i16: i16,
        visit_i32: i32,
        visit_i64: i64,
        visit_i128: i128,
        visit_u8: u8,
        visit_u16: u16,
        visit_u32: u32,
        visit_u64: u64,
        visit_u128: u128,
        visit_f32: f32,
        visit_f64: f64,
        visit_char: char,
        visit_str: &str,
        visit_borrowed_str: &'de str,
        visit_string: String,
        visit_bytes: &[u8],
        visit_borrowed_bytes: &'de [u8],
        visit_byte_buf: Vec<u8>,
    );

    fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
        self.0
            .visit_none::<Refusal<E>>()
            .map_err(|refusal| refusal.0)
    }

    fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
        self.0
            .visit_unit::<Refusal<E>>()
            .map_err(|refusal| refusal.0)
    }

    fn visit_some<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        self.0.visit_some(Named(d)).map_err(|refusal| refusal.0)
    }

    fn visit_newtype_struct<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        self.0
            .visit_newtype_struct(Named(d))
            .map_err(|refusal| refusal.0)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<Self::Value, A::Error> {
        self.0.visit_seq(Wrap(seq)).map_err(|refusal| refusal.0)
    }

    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
        self.0.visit_map(Wrap(map)).map_err(|refusal| refusal.0)
    }

    fn visit_enum<A: EnumAccess<'de>>(self, data: A) -> Result<Self::Value, A::Error> {
        self.0.visit_enum(Wrap(data)).map_err(|refusal| refusal.0)
    }
}

impl<'de, A: SeqAccess<'de>> SeqAccess<'de> for Wrap<A> {
    type Error = Refusal<A::Error>;

    fn next_element_seed<T: DeserializeSeed<'de>>(
        &mut self,
        seed: T,
    ) -> Result<Option<T::Value>, Self::Error> {
        let next = self.0.next_element_seed(Seed(seed));
        next.map_err(Refusal)
    }

    fn size_hint(&self) -> Option<usize> {
        self.0.size_hint()
    }
}

impl<'de, A: MapAccess<'de>> MapAccess<'de> for Wrap<A> {
    type Error = Refusal<A::Error>;

    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, Self::Error> {
        self.0.next_key_seed(Seed(seed)).map_err(Refusal)
    }

    fn next_value_seed<T: DeserializeSeed<'de>>(
        &mut self,
        seed: T,
    ) -> Result<T::Value, Self::Error> {
        self.0.next_value_seed(Seed(seed)).map_err(Refusal)
    }

    fn size_hint(&self) -> Option<usize> {
        self.0.size_hint()
    }
}

impl<'de, A: EnumAccess<'de>> EnumAccess<'de> for Wrap<A> {
    type Error = Refusal<A::Error>;
    type Variant = Wrap<A::Variant>;

    fn variant_seed<T: DeserializeSeed<'de>>(
        self,
        seed: T,
    ) -> Result<(T::Value, Self::Variant), Self::Error> {
        self.0
            .variant_seed(Seed(seed))
            .map(|(value, variant)| (value, Wrap(variant)))
            .map_err(Refusal)
    }
}

impl<'de, A: VariantAccess<'de>> VariantAccess<'de> for Wrap<A> {
    type Error = Refusal<A::Error>;

    fn unit_variant(self) -> Result<(), Self::Error> {
        self.0.unit_variant().map_err(Refusal)
    }

    fn newtype_variant_seed<T: DeserializeSeed<'de>>(
        self,
        seed: T,
    ) -> Result<T::Value, Self::Error> {
        self.0.newtype_variant_seed(Seed(seed)).map_err(Refusal)
    }

    forward!(tuple_variant(len: usize));

    fn struct_variant<V: Visitor<'de>>(
        self,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.0
            .struct_variant(fields, Fields(visitor))
            .map_err(Refusal)
    }
}

impl<'de, S: DeserializeSeed<'de>> DeserializeSeed<'de> for Seed<S> {
    type Value = S::Value;

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        self.0.deserialize(Named(d)).map_err(|refusal| refusal.0)
    }
}

/// The variant is asked of the inner access as a struct variant, so a bare
/// name or content of another form is answered in its own words; content
/// given as an array is refused here, as a struct in its place is.
impl<'de, V: Visitor<'de>> Visitor<'de> for Fields<V> {
    type Value = V::Value;

    fn visit_seq<A: SeqAccess<'de>>(self, _: A) -> Result<V::Value, A::Error> {
        Err(serde::de::Error::invalid_type(
            serde::de::Unexpected::Seq,
            &self,
        ))
    }

    fn expecting(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        Visitor::expecting(&self.0, out)
    }

    fn visit_map<M: MapAccess<'de>>(self, members: M) -> Result<V::Value, M::Error> {
        Wrap(self.0).visit_map(members)
    }
}

#[cfg(test)]
#[path = "json_tests.rs"]
mod tests;
