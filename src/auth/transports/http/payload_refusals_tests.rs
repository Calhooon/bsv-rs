#![cfg(test)]
#![allow(clippy::unwrap_used, clippy::expect_used)] // test code

//! Every refusal of the two payload readers, by its words and in its order (#1325).
//!
//! The shared field readers take each refusal's words from their caller, so no
//! reader of the type pins them by itself. Each payload here is built by this
//! crate's own writer (`to_payload`, `write_varint`) and then cut or changed at
//! one place; a field's bytes are found by its one-letter marker, which no other
//! byte of the payload holds. Each fault alone answers its refusal's exact words,
//! and of two faults in one payload the one the reader meets earlier is named.

use super::{len_field, write_varint, HttpRequest, HttpResponse};
use crate::{Error, Result};

/// The words of the refusal `result` carries.
fn words<T>(result: Result<T>) -> String {
    match result {
        Err(Error::AuthError(words)) => words,
        Err(other) => panic!("another error: {other}"),
        Ok(_) => panic!("the payload was read"),
    }
}

/// The words `String::from_utf8` gives for the one byte `0xff`.
fn not_utf8() -> String {
    String::from_utf8(vec![0xff]).unwrap_err().to_string()
}

/// The offset of the one byte `marker` in `payload`.
fn at(payload: &[u8], marker: u8) -> usize {
    let mut found = payload.iter().enumerate().filter(|(_, b)| **b == marker);
    let (offset, _) = found.next().expect("the marker is in the payload");
    assert!(found.next().is_none(), "the marker is in the payload once");
    offset
}

/// A request whose every text field and body is one marker letter.
fn request_payload() -> Vec<u8> {
    HttpRequest {
        request_id: [0u8; 32],
        method: "M".into(),
        path: "P".into(),
        search: "S".into(),
        headers: vec![("K".into(), "V".into())],
        body: b"B".to_vec(),
    }
    .to_payload()
}

/// A response whose header name, value and body are one marker letter each.
fn response_payload() -> Vec<u8> {
    HttpResponse {
        request_id: [0u8; 32],
        status: 200,
        headers: vec![("K".into(), "V".into())],
        body: b"B".to_vec(),
    }
    .to_payload()
}

/// One change of a payload and the words of the refusal it alone gives.
struct Fault {
    name: &'static str,
    edit: Box<dyn Fn(Vec<u8>) -> Vec<u8>>,
    words: String,
}

impl Fault {
    fn new(name: &'static str, edit: impl Fn(Vec<u8>) -> Vec<u8> + 'static, words: String) -> Self {
        Self {
            name,
            edit: Box::new(edit),
            words,
        }
    }
}

/// The payload cut before its byte `marker`.
fn cut_before(marker: u8) -> impl Fn(Vec<u8>) -> Vec<u8> {
    move |payload| payload[..at(&payload, marker)].to_vec()
}

/// The payload with its byte `marker` changed to `0xff`, which is no UTF-8.
fn not_text(marker: u8) -> impl Fn(Vec<u8>) -> Vec<u8> {
    move |mut payload| {
        let offset = at(&payload, marker);
        payload[offset] = 0xff;
        payload
    }
}

/// The varint at `site`, as the writer wrote it, refused when the payload ends
/// at it, and when it ends after a prefix of a longer form (`fd`, `fe`, `ff`).
fn varint_faults(site: impl Fn(&[u8]) -> usize + Copy + 'static) -> Vec<Fault> {
    let mut faults = vec![Fault::new(
        "the payload ends at a varint",
        move |payload: Vec<u8>| payload[..site(&payload)].to_vec(),
        "Empty varint".into(),
    )];
    for (prefix, words) in [
        (0xfd_u8, "Incomplete varint (fd)"),
        (0xfe, "Incomplete varint (fe)"),
        (0xff, "Incomplete varint (ff)"),
    ] {
        faults.push(Fault::new(
            "a varint's prefix alone",
            move |mut payload: Vec<u8>| {
                let offset = site(&payload);
                payload[offset] = prefix;
                payload.truncate(offset + 1);
                payload
            },
            words.into(),
        ));
    }
    faults
}

/// The faults of a request, each alone, in the order the reader meets them.
fn request_faults() -> Vec<Fault> {
    let mut faults = vec![Fault::new(
        "the request ID cut",
        |payload: Vec<u8>| payload[..31].to_vec(),
        "Payload too short for request ID".into(),
    )];
    // Each text field: its length varint, then a length past the bytes, then no UTF-8.
    for (marker, name) in [
        (b'M', "method"),
        (b'P', "path"),
        (b'S', "search"),
        (b'K', "header key"),
        (b'V', "header value"),
    ] {
        if marker == b'K' {
            // The header count stands before the name's length.
            faults.extend(varint_faults(|payload| at(payload, b'K') - 2));
        }
        faults.extend(varint_faults(move |payload| at(payload, marker) - 1));
        faults.push(Fault::new(
            "a text field past the bytes",
            cut_before(marker),
            format!("Payload too short for {name}"),
        ));
        faults.push(Fault::new(
            "a text field that is no UTF-8",
            not_text(marker),
            format!("Invalid {name} UTF-8: {}", not_utf8()),
        ));
    }
    faults.extend(varint_faults(|payload| at(payload, b'B') - 1));
    faults.push(Fault::new(
        "the body past the bytes",
        cut_before(b'B'),
        "Payload too short for body".into(),
    ));
    faults.push(Fault::new(
        "a byte after the body",
        |mut payload: Vec<u8>| {
            payload.push(0);
            payload
        },
        "Authenticated request contains trailing bytes".into(),
    ));
    faults
}

/// The faults of a response, each alone, in the order the reader meets them.
fn response_faults() -> Vec<Fault> {
    let mut faults = vec![Fault::new(
        "the request ID cut",
        |payload: Vec<u8>| payload[..31].to_vec(),
        "Response payload too short for request ID".into(),
    )];
    faults.extend(varint_faults(|_| 32));
    faults.push(Fault::new(
        "a status past the u16 field",
        |payload: Vec<u8>| {
            let mut changed = payload[..32].to_vec();
            changed.extend(write_varint(65_536));
            changed.extend_from_slice(&payload[33..]);
            changed
        },
        "authenticated response status out of range: 65536".into(),
    ));
    faults.extend(varint_faults(|payload| at(payload, b'K') - 2));
    for (marker, name) in [(b'K', "header key"), (b'V', "header value")] {
        faults.extend(varint_faults(move |payload| at(payload, marker) - 1));
        faults.push(Fault::new(
            "a text field past the bytes",
            cut_before(marker),
            format!("Response payload too short for {name}"),
        ));
        faults.push(Fault::new(
            "a text field that is no UTF-8",
            not_text(marker),
            format!("Invalid {name} UTF-8: {}", not_utf8()),
        ));
    }
    faults.extend(varint_faults(|payload| at(payload, b'B') - 1));
    faults.push(Fault::new(
        "the body past the bytes",
        cut_before(b'B'),
        "Response payload too short for body".into(),
    ));
    faults.push(Fault::new(
        "a byte after the body",
        |mut payload: Vec<u8>| {
            payload.push(0);
            payload
        },
        "Authenticated response contains trailing bytes.".into(),
    ));
    faults
}

/// A fault that keeps the payload's framing: it changes bytes in place, and
/// another fault can be put beside it.
fn keeps_framing(fault: &Fault) -> bool {
    matches!(
        fault.name,
        "a text field that is no UTF-8" | "a status past the u16 field"
    )
}

/// A fault at the payload's end, which a fault that keeps the framing can precede.
fn at_the_end(fault: &Fault) -> bool {
    matches!(
        fault.name,
        "the body past the bytes" | "a byte after the body"
    )
}

/// Each fault alone answers its words; of two faults the earlier is named.
fn check(read: fn(&[u8]) -> Option<String>, payload: &[u8], faults: &[Fault]) {
    assert!(read(payload).is_none(), "the writer's payload is read");
    for fault in faults {
        let changed = (fault.edit)(payload.to_vec());
        assert_eq!(
            read(&changed).as_deref(),
            Some(fault.words.as_str()),
            "{}",
            fault.name
        );
    }
    let mut pairs = 0;
    for (index, earlier) in faults.iter().enumerate() {
        if !keeps_framing(earlier) {
            continue;
        }
        for later in &faults[index + 1..] {
            if !(keeps_framing(later) || at_the_end(later)) {
                continue;
            }
            let changed = (later.edit)((earlier.edit)(payload.to_vec()));
            assert_eq!(
                read(&changed).as_deref(),
                Some(earlier.words.as_str()),
                "{} before {}: {}",
                earlier.name,
                later.name,
                later.words
            );
            pairs += 1;
        }
    }
    assert!(pairs > 0, "no two faults were put together");
}

#[test]
fn each_request_refusal_carries_its_words_in_the_readers_order_1325() {
    let read = |payload: &[u8]| {
        HttpRequest::from_payload(payload)
            .err()
            .map(|e| words::<()>(Err(e)))
    };
    check(read, &request_payload(), &request_faults());
}

#[test]
fn each_response_refusal_carries_its_words_in_the_readers_order_1325() {
    let read = |payload: &[u8]| {
        HttpResponse::from_payload(payload)
            .err()
            .map(|e| words::<()>(Err(e)))
    };
    check(read, &response_payload(), &response_faults());
}

/// The writers' length field is the length itself, and above `i64::MAX` (a
/// `usize` no `str`, `Vec` or header slice reaches) it stays at `i64::MAX`: a
/// length is never written as the negative empty/missing form the readers take
/// for an absent field (#1367).
#[test]
fn a_length_field_is_never_the_empty_form_at_any_usize_1367() {
    assert_eq!(len_field(0), 0);
    assert_eq!(len_field(253), 253);
    #[cfg(target_pointer_width = "64")]
    for (len, field) in [
        (9_223_372_036_854_775_807, i64::MAX),
        (9_223_372_036_854_775_808, i64::MAX),
        (usize::MAX, i64::MAX),
    ] {
        assert_eq!(len_field(len), field, "{len}");
    }
    #[cfg(target_pointer_width = "32")]
    assert_eq!(len_field(usize::MAX), 4_294_967_295);
    assert_ne!(write_varint(len_field(usize::MAX)), write_varint(-1));
}
