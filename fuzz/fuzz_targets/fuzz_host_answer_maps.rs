#![no_main]
//! The three readers of a host's answer whose maps and sets #1166 moved to the
//! per-process hasher: a `/submit` answer's STEAK (`facilitators::steak_body`),
//! an upload answer's `requiredHeaders` (`storage::upload_headers`) and an
//! identity revelation token's certificate record, the lenient reading of a
//! lone surrogate escape included (`identity::client_record`). Never panics;
//! the STEAK reader answers no topic it was not sent; the headers and the
//! record judged twice answer alike (one process holds one key, so this pins
//! determinism within a process, not independence from the seed; the seed's
//! independence is the alias kinds' and `tests/seeded_wire_stable_1166.rs`').
use bsv_rs::identity::certificate_record_for_test;
use bsv_rs::overlay::steak_answer_for_test;
use bsv_rs::storage::upload_headers_for_test;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let sent = vec!["tm_a".to_string(), "tm_b".to_string()];
    if let Ok(steak) = steak_answer_for_test(data, &sent) {
        assert!(steak.keys().all(|topic| sent.contains(topic)));
    }

    let size = data.len();
    let once = upload_headers_for_test(data, size);
    assert_eq!(once.is_ok(), upload_headers_for_test(data, size).is_ok());

    let signature = vec![0x30; 72];
    let fields = vec![data.to_vec(), signature];
    let read = certificate_record_for_test(&fields);
    assert_eq!(read, certificate_record_for_test(&fields));
});
