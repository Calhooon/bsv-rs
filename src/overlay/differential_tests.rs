//! The harness of the differential tests of the types read through a plain
//! wire struct (#1673): each generated document is read through the crate's
//! one JSON reader as the type and through `serde_json`'s own reader as the
//! derived form the type had, and the two are held to the same value or the
//! same kind of refusal, a document of a class the change means to refuse
//! aside, and one of the class read here that the derived form refused: a
//! member of no variant holding a value the derived form's buffer cannot
//! hold, which a plain struct passes over unread, each such document read
//! to the value the derived form gives the same document with that member
//! taken out.
#![cfg(test)]

use crate::util::json;
use serde::de::DeserializeOwned;
use serde::Serialize;

/// A seeded generator (xorshift64*): the same documents on every run.
pub(crate) struct Rng(u64);

impl Rng {
    /// The generator of `seed`, which is not zero.
    pub(crate) fn new(seed: u64) -> Self {
        Self(seed)
    }

    /// A number below `n`.
    pub(crate) fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        let word = self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 33;
        usize::try_from(word).unwrap_or(0) % n.max(1)
    }

    /// One of `items`.
    pub(crate) fn pick<T: Copy>(&mut self, items: &[T]) -> T {
        items[self.below(items.len())]
    }

    /// True `percent` times in a hundred.
    pub(crate) fn chance(&mut self, percent: usize) -> bool {
        self.below(100) < percent
    }
}

/// What a generated document carries that this change means to refuse; a
/// document carries one at most.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Class {
    /// Nothing: the two reads agree.
    Plain,
    /// An array in a struct's place: the document itself, or a struct at any
    /// depth inside it.
    Array,
    /// A member written twice, in the document or in a struct inside it.
    Repeat,
    /// A member that only some variant has, in a shape it never has.
    Shape,
    /// A text cut short, whatever else it carries: refused by both reads.
    Cut,
    /// A member of no variant holding one of [`unheld`]: a plain struct
    /// passes it over unread, and a buffer, which holds every member,
    /// refuses the document.
    Unheld,
}

/// The values a buffer refuses and a plain struct passes over in a member of
/// no variant, each with the words the buffering form refuses it in: a
/// number no float holds (`1e309`, `-1e309`, a whole number of a thousand
/// digits), a text with a lone surrogate escape, and arrays nested past the
/// depth `serde_json` reads to (128).
pub(crate) fn unheld() -> Vec<(String, &'static str)> {
    vec![
        ("1e309".to_owned(), "number out of range"),
        ("-1e309".to_owned(), "number out of range"),
        (format!("1{}", "0".repeat(999)), "number out of range"),
        (r#""\ud800""#.to_owned(), "unexpected end of hex escape"),
        (
            format!("{}{}", "[".repeat(200), "]".repeat(200)),
            "recursion limit exceeded",
        ),
    ]
}

/// The class by hand, for the type `T` and the form `Derived` it had:
/// `with` writes a document that reads, with one more member of no variant
/// holding the value it is handed. Each of [`unheld`] there is passed over
/// here, the document read to the value it has without the member (`null`
/// in its place), and refused by the derived form, as a syntax error in
/// that value's words. An object that writes a key twice, in that member's
/// place, is read by both to the same value.
pub(crate) fn passes_over_what_no_buffer_holds<T, Derived>(with: impl Fn(&str) -> String)
where
    T: DeserializeOwned + Serialize,
    Derived: DeserializeOwned + Serialize,
{
    let plain = json::from_str::<T>(&with("null")).map(|v| serde_json::to_value(v).ok());
    let plain = plain.expect("the document reads");
    for (value, words) in unheld() {
        let text = with(&value);
        let ours = json::from_str::<T>(&text).map(|v| serde_json::to_value(v).ok());
        assert_eq!(ours.ok(), Some(plain.clone()), "{text}");
        let Err(refused) = serde_json::from_str::<Derived>(&text) else {
            panic!("{text}: read by the derived form");
        };
        assert!(refused.is_syntax(), "{text}: {refused}");
        let said = refused.to_string();
        assert_eq!(said.split(" at line").next(), Some(words), "{text}");
    }
    let twice = with(r#"{"a":1,"a":[2]}"#);
    let ours = json::from_str::<T>(&twice).map(|v| serde_json::to_value(v).ok());
    let theirs = serde_json::from_str::<Derived>(&twice).map(|v| serde_json::to_value(v).ok());
    assert_eq!(ours.ok(), Some(plain.clone()), "{twice}");
    assert_eq!(theirs.ok(), Some(plain), "{twice}");
}

/// A member a variant of `T` names, holding a number no float holds, is
/// refused by both reads, each as a syntax error in the number's words.
pub(crate) fn refuses_a_known_member_no_float_holds<T, Derived>(text: &str)
where
    T: DeserializeOwned,
    Derived: DeserializeOwned,
{
    let (Err(ours), Err(theirs)) = (
        json::from_str::<T>(text),
        serde_json::from_str::<Derived>(text),
    ) else {
        panic!("{text}: read");
    };
    for refused in [ours, theirs] {
        assert!(refused.is_syntax(), "{text}: {refused}");
        let said = refused.to_string();
        assert_eq!(
            said.split(" at line").next(),
            Some("number out of range"),
            "{text}"
        );
    }
}

/// A document's members in the order written, and its class.
pub(crate) struct Document {
    /// Each member's name and its value's text.
    pub(crate) members: Vec<(&'static str, String)>,
    /// What it carries.
    pub(crate) class: Class,
}

impl Document {
    /// The value of the member `name` set, the member added when not written.
    pub(crate) fn set(&mut self, name: &'static str, value: &str) {
        match self.members.iter_mut().find(|(n, _)| *n == name) {
            Some((_, v)) => value.clone_into(v),
            None => self.members.push((name, value.to_owned())),
        }
    }

    /// A member written a second time, with its own value or `other`; a
    /// document with no member gains `name` twice.
    pub(crate) fn repeat(&mut self, rng: &mut Rng, name: &'static str, other: &str) {
        if self.members.is_empty() {
            self.members.push((name, other.to_owned()));
        }
        let (name, value) = self.members[rng.below(self.members.len())].clone();
        let value = if rng.chance(50) {
            value
        } else {
            other.to_owned()
        };
        self.members.push((name, value));
    }

    /// A member of no variant added, holding one of [`unheld`], to a document
    /// that carries nothing else; five documents in a hundred of those.
    pub(crate) fn unheld(&mut self, rng: &mut Rng) {
        if self.class == Class::Plain && rng.chance(5) {
            let values = unheld();
            let (value, _) = &values[rng.below(values.len())];
            self.class = Class::Unheld;
            self.members.push(("unheld", value.clone()));
        }
    }

    /// The document's text: its members shuffled and written as an object,
    /// or, `as_array`, their values alone in the order `names` gives (a
    /// member not written as `null`); cut short three times in a hundred,
    /// its class then [`Class::Cut`] whatever it carried. Of a document of
    /// [`Class::Unheld`], also its twin: the same text with the member of
    /// [`Document::unheld`] taken out, and none of any other.
    pub(crate) fn text(
        mut self,
        rng: &mut Rng,
        as_array: Option<&[&str]>,
    ) -> (String, Class, Option<String>) {
        // A member of [`Document::unheld`] is the last written and stays out
        // of the shuffle, so the documents without one are the same whether
        // or not the class is generated; its place is its value's length.
        let unheld = (self.class == Class::Unheld)
            .then(|| self.members.pop())
            .flatten();
        for i in (1..self.members.len()).rev() {
            self.members.swap(i, rng.below(i + 1));
        }
        let twin = unheld.as_ref().map(|_| write(&self.members, as_array));
        if let Some(member) = unheld {
            let at = member.1.len() % (self.members.len() + 1);
            self.members.insert(at, member);
        }
        let text = write(&self.members, as_array);
        if rng.chance(3) {
            (text[..rng.below(text.len())].to_owned(), Class::Cut, None)
        } else {
            (text, self.class, twin)
        }
    }
}

/// `members` written as an object, or, `as_array`, their values alone in the
/// order `names` gives (a member not written as `null`).
fn write(members: &[(&'static str, String)], as_array: Option<&[&str]>) -> String {
    match as_array {
        Some(names) => {
            let values: Vec<&str> = names
                .iter()
                .map(|name| {
                    let written = members.iter().find(|(n, _)| n == name);
                    written.map_or("null", |(_, v)| v.as_str())
                })
                .collect();
            format!("[{}]", values.join(","))
        }
        None => {
            let members: Vec<String> = members
                .iter()
                .map(|(name, value)| format!("\"{name}\":{value}"))
                .collect();
            format!("{{{}}}", members.join(","))
        }
    }
}

/// The count of the documents read, and of each verdict.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Tally {
    /// Every document.
    pub(crate) documents: usize,
    /// Both reads gave the same value.
    pub(crate) same_value: usize,
    /// Both reads refused, in the same kind.
    pub(crate) same_refusal: usize,
    /// The one reader refused an array the derived form read by position.
    pub(crate) array_refused: usize,
    /// The one reader refused a repeated member the derived form passed over.
    pub(crate) repeat_refused: usize,
    /// The one reader refused a member of another variant in a shape it
    /// never has, which the derived form passed over.
    pub(crate) shape_refused: usize,
    /// Both reads refused a text that is cut short and holds a wrong value
    /// before the cut, one as the wrong value and the other as the broken
    /// text: each form judges a member where it reads it, the derived form
    /// its tag at once and the rest from a buffer of the whole text.
    pub(crate) cut_and_wrong: usize,
    /// Both reads refused a document whose enum member is a number, this
    /// side in the class `serde_json`'s reader gives it from text (syntax),
    /// the derived form, reading it from its buffer, as data.
    pub(crate) number_for_an_enum: usize,
    /// Both reads refused a document that holds a wrong value beside a
    /// member of no variant no buffer holds: this side the wrong value, as
    /// data, the derived form that member, as a broken text.
    pub(crate) unheld_and_wrong: usize,
    /// This side read a document the derived form refused: one whose member
    /// of no variant holds a value no buffer holds ([`Class::Unheld`]), and
    /// no other, each read to the value the derived form gives its twin.
    pub(crate) read_where_refused: usize,
}

impl Tally {
    /// `text` read through the one reader as `T` and through `serde_json`'s
    /// own reader as `Derived`, the form `T` had: the same value, or the same
    /// kind of refusal, or a refusal of this side alone, of a document whose
    /// `class` is one this change refuses, as a wrong value and never a
    /// broken text; or, of a text cut short, a refusal of both, one's of a
    /// wrong value before the cut; or, where `number_for_an_enum` says the
    /// document holds one, a refusal of both, this side's a syntax error.
    /// A document read here that the derived form refused is one whose
    /// `class` is [`Class::Unheld`], and is counted; its value is held equal
    /// to the value the derived form reads from `twin`, the same document
    /// with that member taken out ([`Document::text`]), which must be given
    /// and read. Anything else fails.
    pub(crate) fn judge<T, Derived>(
        &mut self,
        text: &str,
        class: Class,
        twin: Option<&str>,
        number_for_an_enum: bool,
    ) where
        T: DeserializeOwned + Serialize,
        Derived: DeserializeOwned + Serialize,
    {
        self.documents += 1;
        match (
            json::from_str::<T>(text),
            serde_json::from_str::<Derived>(text),
        ) {
            (Ok(ours), Ok(theirs)) => {
                let written = (serde_json::to_value(ours), serde_json::to_value(theirs));
                assert_eq!(written.0.ok(), written.1.ok(), "{text}");
                self.same_value += 1;
            }
            (Err(ours), Err(theirs)) if ours.classify() == theirs.classify() => {
                self.same_refusal += 1;
            }
            (Err(ours), Err(theirs)) => {
                if class == Class::Cut {
                    self.cut_and_wrong += 1;
                } else if class == Class::Unheld {
                    assert!(ours.is_data() && theirs.is_syntax(), "{text}: {ours}");
                    self.unheld_and_wrong += 1;
                } else {
                    // `serde_json`'s reader calls a number in an enum's
                    // place a syntax error; a buffer's reader calls it data.
                    assert!(
                        number_for_an_enum && ours.is_syntax(),
                        "{text}: {ours}; {theirs}"
                    );
                    self.number_for_an_enum += 1;
                }
            }
            (Err(ours), Ok(_)) => {
                assert!(ours.is_data(), "{text}: {ours}");
                match class {
                    Class::Array => self.array_refused += 1,
                    Class::Repeat => self.repeat_refused += 1,
                    Class::Shape => self.shape_refused += 1,
                    Class::Plain | Class::Cut | Class::Unheld => {
                        panic!("{text}: refused ({ours}) where the derived form reads")
                    }
                }
            }
            (Ok(ours), Err(theirs)) => {
                assert!(
                    class == Class::Unheld && theirs.is_syntax(),
                    "{text}: read where the derived form refuses ({theirs})"
                );
                let twin = twin.unwrap_or_else(|| panic!("{text}: no twin"));
                let theirs = serde_json::from_str::<Derived>(twin)
                    .unwrap_or_else(|e| panic!("{twin}: the twin refused ({e})"));
                let written = (serde_json::to_value(ours), serde_json::to_value(theirs));
                assert_eq!(written.0.ok(), written.1.ok(), "{text}; {twin}");
                self.read_where_refused += 1;
            }
        }
    }
}

/// The harness on itself: a value both reads take is the same value, an
/// array in a struct's place is this side's refusal alone, and a document's
/// members are written as an object or, by a list of names, as an array.
#[test]
fn the_harness_counts_each_verdict_1673() {
    #[derive(serde::Deserialize, Serialize)]
    struct Pair {
        a: u8,
        b: u8,
    }
    let mut rng = Rng::new(0x1673);
    let mut document = Document {
        members: Vec::new(),
        class: Class::Repeat,
    };
    document.set("a", "1");
    document.set("a", "2");
    document.repeat(&mut rng, "a", "3");
    assert_eq!(document.members.len(), 2);
    assert_eq!(rng.pick(&[7]), 7);
    let written = loop {
        let again = Document {
            members: vec![("b", "4".to_owned())],
            class: Class::Array,
        };
        let (text, class, _) = again.text(&mut rng, Some(&["a", "b"]));
        if class == Class::Array {
            break text;
        }
    };
    assert_eq!(written, "[null,4]");
    let mut tally = Tally::default();
    tally.judge::<Pair, Pair>(r#"{"a":1,"b":2}"#, Class::Plain, None, false);
    tally.judge::<Pair, Pair>("[1,2]", Class::Array, None, false);
    tally.judge::<Pair, Pair>(r#"{"a":1"#, Class::Cut, None, false);
    let expected = Tally {
        documents: 3,
        same_value: 1,
        same_refusal: 1,
        array_refused: 1,
        ..Tally::default()
    };
    assert_eq!(tally, expected);
}
