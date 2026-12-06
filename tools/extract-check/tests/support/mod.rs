//! What the test files beside the corpus share: a judgment of two sources and its readings.

#![allow(dead_code)]

use extract_check::{judge_sources, Options, Verdict};

pub fn judge(base: &str, head: &str) -> Vec<Verdict> {
    judge_sources("x.rs", base, head, &Options::default())
}

/// The check refuses the pair with a reason holding `needle`.
pub fn refused(base: &str, head: &str, needle: &str) {
    let v = judge(base, head);
    assert!(
        v.iter()
            .any(|v| matches!(v, Verdict::Refused { reason, .. } if reason.contains(needle))),
        "expected a refusal naming {needle:?}, got {v:#?}"
    );
}

/// The one PASS of the pair, as its four lists: the drops, the borrows, the types, the macros.
pub fn pass_lists(base: &str, head: &str) -> [Vec<String>; 4] {
    let v = judge(base, head);
    assert!(
        v.len() == 1 && v[0].is_pass(),
        "expected one PASS, got {v:#?}"
    );
    match &v[0] {
        Verdict::Pass {
            dropped,
            borrowed,
            fixed,
            macros,
            ..
        } => [
            dropped.clone(),
            borrowed.clone(),
            fixed.clone(),
            macros.clone(),
        ],
        Verdict::Refused { .. } => Default::default(),
    }
}

/// The macros the one PASS of a cut lists, the cut moving `body` (statements of `f` before its
/// tail `Ok(v)`) into an added function `part`; `items` stand in both files before `f`.
pub fn macros_of_cut(items: &str, body: &str) -> Vec<String> {
    let base = format!("{items}\nfn f(a: u8) -> Result<u8, E> {{ {body} Ok(v) }}");
    let head = format!(
        "{items}\nfn f(a: u8) -> Result<u8, E> {{ let v = part(a); Ok(v) }}\n\
         fn part(a: u8) -> u8 {{ {body} v }}"
    );
    let [_, _, _, macros] = pass_lists(&base, &head);
    macros
}
