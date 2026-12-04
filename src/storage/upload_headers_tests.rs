#![cfg(test)]

//! The readings under `validate`: the walk order of a parsed object, the
//! `content-length` forms and the lowercasing of a name.

use super::*;

fn read(text: &str) -> RequiredHeaders {
    serde_json::from_str(text).unwrap()
}

fn names(headers: &RequiredHeaders) -> Vec<String> {
    match headers {
        RequiredHeaders::Entries(entries) => entries.iter().map(|(n, _)| n.clone()).collect(),
        _ => panic!("not an object"),
    }
}

#[test]
fn array_index_names_walk_ahead_in_ascending_order() {
    let headers = read(r#"{"b":"1","10":"2","a":"3","2":"4","0":"5","01":"6","4294967295":"7"}"#);
    assert_eq!(
        names(&headers),
        ["0", "2", "10", "b", "a", "01", "4294967295"]
    );
}

#[test]
fn a_name_written_twice_keeps_its_place_and_its_last_value() {
    let headers = read(r#"{"x-a":"1","x-b":"2","x-a":"3"}"#);
    let kept = validate(&headers, 0).unwrap();
    assert_eq!(
        kept,
        [("x-a".into(), "3".into()), ("x-b".into(), "2".into())]
    );
}

#[test]
fn every_form_that_is_no_object_is_not_an_object() {
    for text in ["null", "[]", "[1,{\"a\":2}]", "\"x\"", "1", "1.5", "true"] {
        assert!(matches!(read(text), RequiredHeaders::NotObject), "{text}");
    }
}

#[test]
fn a_content_length_is_read_as_the_reference_reads_it() {
    for (text, ok) in [
        (r#""4""#, true),
        ("4", true),
        ("4.0", true),
        ("4e0", true),
        (r#""04""#, false),
        (r#""4.0""#, false),
        (r#""+4""#, false),
        (r#"" 4""#, false),
        ("-4", false),
        ("4.5", false),
        ("true", false),
        ("null", false),
        (r#""5""#, false),
    ] {
        let headers = read(&format!(r#"{{"Content-Length":{text}}}"#));
        assert_eq!(validate(&headers, 4).is_ok(), ok, "{text}");
        if ok {
            assert_eq!(
                validate(&headers, 4).unwrap(),
                [("content-length".into(), "4".into())]
            );
        }
    }
    // Zero, written either way.
    for text in ["0", "-0", r#""0""#] {
        let headers = read(&format!(r#"{{"content-length":{text}}}"#));
        assert_eq!(
            validate(&headers, 0).unwrap(),
            [("content-length".into(), "0".into())],
            "{text}"
        );
    }
}

#[test]
fn a_name_is_lowercased_by_unicode_rules_before_it_is_judged() {
    // U+212A KELVIN SIGN lowercases to an ASCII `k`, as `toLowerCase` has it.
    let headers = read("{\"\u{212A}\":\"v\"}");
    assert_eq!(validate(&headers, 0).unwrap(), [("k".into(), "v".into())]);
    // U+0130 lowercases to `i` and a combining dot: no token.
    let headers = read("{\"\u{0130}\":\"v\"}");
    assert!(validate(&headers, 0).is_err());
}

#[test]
fn the_debug_form_prints_no_value_of_a_private_name() {
    let headers = read(r#"{"x-amz-security-token":"tok4567","content-type":"text/plain"}"#);
    let out = format!("{headers:?}");
    assert!(!out.contains("tok4567"), "{out}");
    assert!(out.contains("x-amz-security-token"), "{out}");
    assert!(out.contains("text/plain"), "{out}");
}

/// A header set of `n` names, each written in two cases and then once more in
/// lower case: `3 * n` members, `n` headers kept.
fn names_written_thrice(n: usize) -> String {
    let mut members = Vec::with_capacity(3 * n);
    for i in 0..n {
        members.push(format!(r#""X-H{i}":"a""#));
        members.push(format!(r#""x-h{i}":"b""#));
    }
    for i in 0..n {
        members.push(format!(r#""X-H{i}":"c""#));
    }
    format!("{{{}}}", members.join(","))
}

/// The hashes and comparisons of names the reader and the validator spend on
/// `n` names, and the headers kept.
fn work_for(n: usize) -> (u64, Vec<(String, String)>) {
    let text = names_written_thrice(n);
    work();
    let headers = read(&text);
    let kept = validate(&headers, 0).unwrap();
    (work(), kept)
}

#[test]
fn the_names_are_kept_one_a_name_in_linear_work() {
    let n = 1000;
    let (single, kept) = work_for(n);
    let (double, kept_double) = work_for(2 * n);
    // Every name is worked on (no count of zero passes the pin), and the
    // reader's two names in one case and the validator's one name in two
    // cases are each one header, the later value, where it was written earliest.
    assert_eq!(kept.len(), n);
    assert_eq!(kept_double.len(), 2 * n);
    assert_eq!(kept[0], ("x-h0".to_string(), "b".to_string()));
    assert_eq!(kept[n - 1], (format!("x-h{}", n - 1), "b".to_string()));
    let members = 3 * n as u64;
    assert!(
        single >= members && single <= 3 * members,
        "{single} hashes and comparisons for {members} members"
    );
    // Twice the names, about twice the work: a scan of the names held for
    // each name is four times.
    assert!(
        double * 4 <= single * 9,
        "{double} for twice the names against {single}"
    );
}

#[test]
fn a_member_past_the_answers_bound_keeps_no_name_and_is_refused() {
    // One name written again and again: one header, its text past 1 MiB.
    let member = r#""x-a":"v""#;
    let count = 1024 * 1024 / member.len() + 1;
    let text = format!("{{{}}}", vec![member; count].join(","));
    assert!(text.len() > 1024 * 1024);
    work();
    let headers = read(&text);
    assert!(matches!(headers, RequiredHeaders::Oversized));
    // The bound is applied before a name past it is kept: a member twice as
    // long costs the reader no more work.
    let at_the_bound = work();
    let twice = format!("{{{}}}", vec![member; 2 * count].join(","));
    assert!(matches!(read(&twice), RequiredHeaders::Oversized));
    assert_eq!(work(), at_the_bound);
    assert_eq!(
        validate(&headers, 0),
        Err(refused(
            "Storage provider response exceeds the configured size limit."
        ))
    );
    // Under the bound, the same name written as often is one header.
    let text = format!("{{{}}}", vec![member; count / 2].join(","));
    assert_eq!(
        validate(&read(&text), 0).unwrap(),
        [("x-a".to_string(), "v".to_string())]
    );
}

#[test]
fn the_floor_never_counts_past_the_text_that_wrote_a_member() {
    // Escapes write more bytes than they decode to; a number one byte at least.
    for text in [
        r#"{"x-a":"é\n"}"#,
        r#"{"x":"v"}"#,
        r#"{"x-a":0}"#,
        r#"{"x-a":"v","x-b":"w"}"#,
        r#"{"a":[]}"#,
    ] {
        let value: serde_json::Map<String, Value> = serde_json::from_str(text).unwrap();
        let floor: usize = 1 + value
            .iter()
            .map(|(name, v)| member_text_floor(name, v))
            .sum::<usize>();
        assert!(floor <= text.len(), "{text}: {floor} past {}", text.len());
    }
}
