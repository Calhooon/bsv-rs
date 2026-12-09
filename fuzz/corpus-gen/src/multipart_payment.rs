//! `fuzz_multipart_payment`'s seeds (#1488): byte 0 the content type (0 the
//! bare boundary, 1 the quoted one), then a body this crate's builder writes
//! at the target's boundary: the payment alone, beside a JSON body, beside an
//! octet stream carrying a boundary prefix, beside an empty text, the parts in
//! the other order, and an empty multipart body.
use super::Corpus;
use bsv_rs::auth::build_multipart_payment;
use std::path::Path;

const BOUNDARY: &str = "----BsvPayment0011223344556677";
const PAYMENT: &str =
    r#"{"derivationPrefix":"AQ==","derivationSuffix":"Ag==","transaction":"AQID"}"#;

fn built(payload: Option<(&[u8], &str)>) -> Vec<u8> {
    build_multipart_payment(PAYMENT, payload, 1 << 20, BOUNDARY)
        .unwrap()
        .1
}

fn seed(selector: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![selector];
    out.extend_from_slice(body);
    out
}

pub(crate) fn multipart_payment_corpus(base: &Path) {
    let mut seeds = Corpus::new(base, "fuzz_multipart_payment");
    seeds.add("payment-alone", &seed(0, &built(None)));
    seeds.add("payment-alone-quoted", &seed(1, &built(None)));
    seeds.add(
        "json-body",
        &seed(
            0,
            &built(Some((b"{\"a\":1}", "application/json; charset=utf-8"))),
        ),
    );
    let binary = format!("x\r\n--{}\u{0}\u{7f}y", &BOUNDARY[..20]);
    seeds.add(
        "binary-body",
        &seed(
            0,
            &built(Some((binary.as_bytes(), "application/octet-stream"))),
        ),
    );
    seeds.add("empty-text", &seed(0, &built(Some((b"", "text/plain")))));
    let payment = format!(
        "--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"x-bsv-payment\"\r\nContent-Type: application/json\r\n\r\n{PAYMENT}\r\n"
    );
    let body = format!(
        "--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"body\"\r\nContent-Type: text/plain\r\n\r\npayload\r\n"
    );
    seeds.add(
        "body-then-payment",
        &seed(0, format!("{body}{payment}--{BOUNDARY}--\r\n").as_bytes()),
    );
    seeds.add("empty", &seed(0, format!("--{BOUNDARY}--\r\n").as_bytes()));
    seeds.report("fuzz_multipart_payment");
}
