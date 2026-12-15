//! A lookup answer is read through a plain struct that names every member,
//! so the crate's one JSON reader holds it as it holds every other struct
//! (#1673): the answer, an item or a formula whose members stand in an array
//! is refused, and a member written twice is refused.
#![cfg(test)]

use super::{LookupAnswer, LookupFormula, OutputListItem};
use crate::util::json;

/// The words of a refusal to read `text` as a lookup answer, its place in
/// the text left out.
fn refusal(text: &str) -> Result<(), String> {
    json::from_str::<LookupAnswer>(text)
        .map(|_| ())
        .map_err(|e| e.to_string())
        .map_err(|e| e.split(" at line").next().unwrap_or("").to_owned())
}

#[test]
fn an_output_list_item_as_an_array_is_refused_1673() {
    let item = r#"[[1,2],3,null,null]"#;
    assert!(serde_json::from_str::<OutputListItem>(item).is_ok());
    let answer = format!(r#"{{"type":"output-list","outputs":[{item}]}}"#);
    assert_eq!(
        refusal(&answer),
        Err("invalid type: sequence, expected struct OutputListItem".to_owned())
    );
    let object = r#"{"type":"output-list","outputs":[{"beef":[1,2],"outputIndex":3,"txid":"ab"}]}"#;
    let Ok(LookupAnswer::OutputList { outputs }) = json::from_str::<LookupAnswer>(object) else {
        panic!("the object form is read as an output list");
    };
    assert_eq!(
        (outputs[0].beef.as_slice(), outputs[0].output_index),
        (&[1u8, 2][..], 3)
    );
    assert_eq!(outputs[0].txid.as_deref(), Some("ab"));
}

#[test]
fn a_formula_as_an_array_is_refused_1673() {
    let formula = r#"["ab.0","history"]"#;
    assert!(serde_json::from_str::<LookupFormula>(formula).is_ok());
    let answer = format!(r#"{{"type":"formula","formulas":[{formula}]}}"#);
    assert_eq!(
        refusal(&answer),
        Err("invalid type: sequence, expected struct LookupFormula".to_owned())
    );
    let object = r#"{"type":"formula","formulas":[{"outpoint":"ab.0","historyFn":"history"}]}"#;
    let Ok(LookupAnswer::Formula { formulas }) = json::from_str::<LookupAnswer>(object) else {
        panic!("the object form is read as a formula answer");
    };
    assert_eq!(
        (
            formulas[0].outpoint.as_str(),
            formulas[0].history_fn.as_str()
        ),
        ("ab.0", "history")
    );
}

#[test]
fn a_member_written_twice_in_an_item_or_a_formula_is_refused_1673() {
    let item = r#"{"type":"output-list","outputs":[{"beef":[1],"outputIndex":0,"outputIndex":1}]}"#;
    assert_eq!(
        refusal(item),
        Err("duplicate field `outputIndex`".to_owned())
    );
    let formula =
        r#"{"type":"formula","formulas":[{"outpoint":"a","outpoint":"b","historyFn":"h"}]}"#;
    assert_eq!(
        refusal(formula),
        Err("duplicate field `outpoint`".to_owned())
    );
}

#[test]
fn an_answer_is_written_and_read_back_as_before_1673() {
    let answer = LookupAnswer::OutputList {
        outputs: vec![OutputListItem::new(vec![7, 8], 2).with_context(vec![9])],
    };
    let text = serde_json::to_string(&answer).expect("written");
    assert_eq!(
        text,
        r#"{"type":"output-list","outputs":[{"beef":[7,8],"outputIndex":2,"context":[9]}]}"#
    );
    let Ok(LookupAnswer::OutputList { outputs }) = json::from_str::<LookupAnswer>(&text) else {
        panic!("read back");
    };
    assert_eq!(outputs[0].context.as_deref(), Some(&[9u8][..]));
    let freeform = r#"{"type":"freeform","result":[1,{"a":2}]}"#;
    let Ok(LookupAnswer::Freeform { result }) = json::from_str::<LookupAnswer>(freeform) else {
        panic!("a freeform answer");
    };
    assert_eq!(result, serde_json::json!([1, { "a": 2 }]));
    let mut item = OutputListItem::new(vec![1], 0).with_context(vec![]);
    item.txid = Some("ab".to_owned());
    for answer in [
        LookupAnswer::OutputList { outputs: vec![] },
        LookupAnswer::OutputList {
            outputs: vec![OutputListItem::new(vec![], u32::MAX), item],
        },
        LookupAnswer::Freeform {
            result: serde_json::Value::Null,
        },
        LookupAnswer::Freeform {
            result: serde_json::json!({"type": "formula", "outputs": 7, "a": [1.5, -2]}),
        },
        LookupAnswer::Formula { formulas: vec![] },
        LookupAnswer::Formula {
            formulas: vec![LookupFormula {
                outpoint: "ab.0".to_owned(),
                history_fn: "history".to_owned(),
            }],
        },
    ] {
        let written = serde_json::to_string(&answer).expect("written");
        let back = json::from_str::<LookupAnswer>(&written).expect(&written);
        assert_eq!(serde_json::to_string(&back).expect("written"), written);
    }
}

#[test]
fn an_answer_as_an_array_is_refused_1673() {
    for answer in [
        r#"["output-list",[{"beef":[1,2],"outputIndex":3}]]"#,
        r#"["freeform",{"a":1}]"#,
        r#"["formula",[{"outpoint":"ab.0","historyFn":"history"}]]"#,
        r#"["output-list",[{"beef":[1,2],"outputIndex":3}],null,null]"#,
        r#"["freeform",null,{"a":1},null]"#,
    ] {
        assert_eq!(
            refusal(answer),
            Err("invalid type: sequence, expected struct AnswerWire".to_owned()),
            "{answer}"
        );
    }
}

#[test]
fn an_answer_chooses_its_variant_by_its_type_alone_1673() {
    let both = r#"{"outputs":[],"result":null,"type":"freeform","formulas":[]}"#;
    let Ok(LookupAnswer::Freeform { result }) = json::from_str::<LookupAnswer>(both) else {
        panic!("a freeform answer whose result is null");
    };
    assert_eq!(result, serde_json::Value::Null);
    for (answer, words) in [
        (r#"{"type":"freeform"}"#, "missing field `result`"),
        (
            r#"{"type":"output-list","outputs":null}"#,
            "missing field `outputs`",
        ),
        (
            r#"{"type":"formula","result":1}"#,
            "missing field `formulas`",
        ),
        (r#"{"outputs":[]}"#, "missing field `type`"),
        (
            r#"{"type":"list","outputs":[]}"#,
            "unknown variant `list`, expected one of `output-list`, `freeform`, `formula`",
        ),
        (
            r#"{"type":"freeform","type":"freeform","result":1}"#,
            "duplicate field `type`",
        ),
        (
            r#"{"type":"freeform","result":1,"outputs":7}"#,
            "invalid type: integer `7`, expected a sequence",
        ),
    ] {
        assert_eq!(refusal(answer), Err(words.to_owned()), "{answer}");
    }
}
