//! A lookup answer read through its plain wire struct against the internally
//! tagged form it was derived as (#1673), on generated documents: every
//! variant, and mixtures (members of two variants, unknown members, a member
//! not written, `type` not written, unknown, or beside another variant's
//! members). The same value or the same kind of refusal, except where the
//! change means to refuse: an array in a struct's place (the answer, an item,
//! a formula), a member written twice, and a member of another variant in a
//! shape it never has; and one class read here that the derived form
//! refused: a member of no variant holding a value no buffer holds.
#![cfg(test)]

use super::{LookupAnswer, LookupFormula, OutputListItem};
use crate::overlay::differential_tests::{
    passes_over_what_no_buffer_holds, refuses_a_known_member_no_float_holds, Class, Document, Rng,
    Tally,
};
use serde::{Deserialize, Serialize};

/// `LookupAnswer` as it was derived: internally tagged, read by
/// `serde_json`'s own reader here.
#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
enum DerivedAnswer {
    #[serde(rename = "output-list")]
    OutputList { outputs: Vec<OutputListItem> },
    #[serde(rename = "freeform")]
    Freeform { result: serde_json::Value },
    #[serde(rename = "formula")]
    Formula { formulas: Vec<LookupFormula> },
}

/// An item, and one with every member and an unknown one.
const ITEMS: &[&str] = &[
    r#"{"beef":[1,2],"outputIndex":3}"#,
    r#"{"outputIndex":0,"context":[9],"beef":[],"unknown":{"a":[1]}}"#,
];

/// A formula.
const FORMULA: &str = r#"{"outpoint":"ab.0","historyFn":"history"}"#;

/// A freeform answer's results, a whole number past 64 bits among them.
const RESULTS: &[&str] = &[
    "null",
    "1",
    "-2.5",
    "18446744073709551616",
    r#""text""#,
    r#"[1,{"a":2}]"#,
    r#"{"a":{"b":[]},"a":1}"#,
];

/// A list of up to two of `items`.
fn list(rng: &mut Rng, items: &[&str]) -> String {
    let count = rng.below(3);
    let chosen: Vec<&str> = (0..count).map(|_| rng.pick(items)).collect();
    format!("[{}]", chosen.join(","))
}

/// One generated answer and what it carries.
fn document(rng: &mut Rng, unheld: &mut Rng) -> (String, Class, Option<String>) {
    let mut document = Document {
        members: Vec::new(),
        class: Class::Plain,
    };
    match rng.below(20) {
        0 => {}
        1 => document.set("type", r#""list""#),
        2 => document.set("type", "7"),
        3 => document.set("type", "null"),
        n => document.set(
            "type",
            [r#""output-list""#, r#""freeform""#, r#""formula""#][n % 3],
        ),
    }
    for (name, items) in [("outputs", ITEMS), ("formulas", &[FORMULA][..])] {
        match rng.below(10) {
            0 => document.set(name, "null"),
            1..=5 => document.set(name, &list(rng, items)),
            _ => {}
        }
    }
    if rng.chance(50) {
        document.set("result", rng.pick(RESULTS));
    }
    if rng.chance(20) {
        document.set("unknown", rng.pick(RESULTS));
    }
    // Most answers hold the member of the variant their `type` names.
    let named = document.members.first().map(|(_, kind)| kind.clone());
    let own = match named.as_deref() {
        Some(r#""output-list""#) => Some(("outputs", list(rng, ITEMS))),
        Some(r#""freeform""#) => Some(("result", rng.pick(RESULTS).to_owned())),
        Some(r#""formula""#) => Some(("formulas", list(rng, &[FORMULA]))),
        _ => None,
    };
    if let Some((name, value)) = own.filter(|_| rng.chance(70)) {
        document.set(name, &value);
    }
    let mut as_array = None;
    match rng.below(20) {
        0 => {
            document.class = Class::Array;
            document.set(
                "outputs",
                r#"[{"beef":[1],"outputIndex":0},[[1,2],3,null,null]]"#,
            );
        }
        1 => {
            document.class = Class::Array;
            document.set("formulas", r#"[["ab.0","history"]]"#);
        }
        2 => {
            document.class = Class::Array;
            // The tag and then its variant's members, the order the tagged
            // form read; or every member of the wire struct in its order.
            as_array = Some(rng.pick(&[
                &["type", "outputs"][..],
                &["type", "result"],
                &["type", "formulas"],
                &["type", "outputs", "result", "formulas"],
            ]));
        }
        3 | 4 => {
            document.class = Class::Repeat;
            document.repeat(rng, "result", "[]");
        }
        5 => {
            document.class = Class::Repeat;
            document.set(
                "outputs",
                r#"[{"beef":[1],"outputIndex":0,"outputIndex":1}]"#,
            );
        }
        6 => {
            document.class = Class::Repeat;
            document.set(
                "formulas",
                r#"[{"outpoint":"a","historyFn":"h","outpoint":"b"}]"#,
            );
        }
        7 | 8 => {
            document.class = Class::Shape;
            let name = rng.pick(&["outputs", "formulas"]);
            document.set(
                name,
                rng.pick(&["7", "{}", "[7]", r#"[{"beef":"x"}]"#, r#""x""#]),
            );
        }
        _ => {}
    }
    document.unheld(unheld);
    document.text(rng, as_array)
}

#[test]
fn an_answer_reads_as_its_derived_form_read_it_1673() {
    let mut rng = Rng::new(0x1673_0001);
    let mut unheld = Rng::new(0x1673_0011);
    let mut tally = Tally::default();
    for _ in 0..20_000 {
        let (text, class, twin) = document(&mut rng, &mut unheld);
        tally.judge::<LookupAnswer, DerivedAnswer>(&text, class, twin.as_deref(), false);
    }
    assert_eq!(
        tally,
        Tally {
            documents: 20_000,
            same_value: 6_857,
            same_refusal: 8_470,
            array_refused: 1_815,
            repeat_refused: 1_329,
            shape_refused: 932,
            cut_and_wrong: 101,
            number_for_an_enum: 0,
            unheld_and_wrong: 113,
            read_where_refused: 383,
        }
    );
}

/// The class by hand: a member of a variant the answer's `type` does not
/// name, in a shape that member is not read in. The derived form read each
/// document as the variant named, the member passed over; this side refuses
/// each as data, in the member's own words.
#[test]
fn an_answer_with_another_variants_member_in_a_shape_not_read_is_refused_1673() {
    for (text, words) in [
        (
            r#"{"type":"freeform","result":1,"outputs":7}"#,
            "invalid type: an integer, expected a sequence",
        ),
        (
            r#"{"type":"freeform","result":1,"formulas":{}}"#,
            "invalid type: map, expected a sequence",
        ),
        (
            r#"{"type":"output-list","outputs":[],"formulas":[7]}"#,
            "invalid type: an integer, expected struct LookupFormula",
        ),
        (
            r#"{"type":"formula","formulas":[],"outputs":[{"beef":"x"}]}"#,
            "invalid type: string <1 bytes>, expected a sequence",
        ),
    ] {
        let derived = serde_json::from_str::<DerivedAnswer>(text).expect(text);
        let named = match derived {
            DerivedAnswer::OutputList { .. } => "output-list",
            DerivedAnswer::Freeform { .. } => "freeform",
            DerivedAnswer::Formula { .. } => "formula",
        };
        assert!(text.contains(&format!(r#""type":"{named}""#)), "{text}");
        let refused = crate::util::json::from_str::<LookupAnswer>(text).expect_err(text);
        assert!(refused.is_data(), "{text}: {refused}");
        let said = refused.to_string();
        assert_eq!(said.split(" at line").next(), Some(words), "{text}");
    }
}

/// The one class read here that the derived form refused: a member of no
/// variant holding a value no buffer holds, passed over here as every plain
/// struct passes it over.
#[test]
fn an_answer_passes_over_an_unknown_member_no_buffer_holds_1673() {
    for members in [
        r#""type":"freeform","result":1"#,
        r#""type":"output-list","outputs":[]"#,
        r#""type":"formula","formulas":[]"#,
    ] {
        passes_over_what_no_buffer_holds::<LookupAnswer, DerivedAnswer>(|value| {
            format!(r#"{{{members},"extra":{value}}}"#)
        });
    }
}

/// A member the answer names, holding a number no float holds, is refused
/// here as the derived form refused it.
#[test]
fn an_answer_whose_known_member_holds_a_number_no_float_holds_is_refused_1673() {
    for text in [
        r#"{"type":"freeform","result":1e309}"#,
        r#"{"type":"freeform","result":1,"outputs":-1e309}"#,
        r#"{"type":"formula","formulas":1e309}"#,
        r#"{"type":1e309,"result":1}"#,
    ] {
        refuses_a_known_member_no_float_holds::<LookupAnswer, DerivedAnswer>(text);
    }
}

/// A member written twice, and where its refusal is this side's alone: a
/// member of the variant read, or `type`, was refused by the derived form
/// too; a member of another variant written twice was passed over there and
/// is refused here, since the one struct names it. A member of no variant
/// written twice is read by both.
#[test]
fn an_answer_with_a_member_written_twice_is_refused_where_named_1673() {
    for (text, derived_read) in [
        (r#"{"type":"freeform","result":1,"result":2}"#, false),
        (r#"{"type":"freeform","type":"freeform","result":1}"#, false),
        (r#"{"type":"output-list","outputs":[],"outputs":[]}"#, false),
        (
            r#"{"type":"freeform","result":1,"outputs":[],"outputs":[]}"#,
            true,
        ),
        (
            r#"{"type":"output-list","outputs":[],"result":1,"result":2}"#,
            true,
        ),
    ] {
        let refused = crate::util::json::from_str::<LookupAnswer>(text).expect_err(text);
        assert!(refused.is_data(), "{text}: {refused}");
        assert!(
            refused.to_string().starts_with("duplicate field <"),
            "{text}: {refused}"
        );
        let derived = serde_json::from_str::<DerivedAnswer>(text);
        assert_eq!(derived.is_ok(), derived_read, "{text}");
    }
    let unknown = r#"{"type":"freeform","result":1,"x":1,"x":2}"#;
    assert!(crate::util::json::from_str::<LookupAnswer>(unknown).is_ok());
    assert!(serde_json::from_str::<DerivedAnswer>(unknown).is_ok());
}
