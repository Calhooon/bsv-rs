#![no_main]
//! The multipart payment transport (#1488): the door's reader
//! `parse_multipart_payment` on any body under one of four content types
//! (byte 0, its value modulo 4: the bare boundary, the quoted one, a content
//! type naming no boundary, and the next byte's text as the boundary), then
//! the round trip: what it reads, written again by `build_multipart_payment`,
//! reads back the same (but for a byte order mark the decoder drops). Never panics; a payment read is at most the payment
//! bound and a body read at most the input; a size refusal only past a bound.
use bsv_rs::auth::{build_multipart_payment, parse_multipart_payment};
use libfuzzer_sys::fuzz_target;

const BOUNDARY: &str = "----BsvPayment0011223344556677";

fuzz_target!(|data: &[u8]| {
    let Some((&selector, rest)) = data.split_first() else {
        return;
    };
    let content_type = match selector % 4 {
        0 => format!("multipart/form-data; boundary={BOUNDARY}"),
        1 => format!("multipart/form-data; boundary=\"{BOUNDARY}\""),
        2 => "multipart/form-data".to_owned(),
        _ => format!(
            "multipart/form-data; boundary={}",
            String::from_utf8_lossy(rest.get(..8).unwrap_or(rest))
        ),
    };
    let (max_body, max_payment) = if selector & 4 == 0 {
        (1 << 20, 1 << 16)
    } else {
        (rest.len().max(1), 64)
    };
    match parse_multipart_payment(rest, &content_type, max_body, max_payment) {
        Ok(Some(payment)) => {
            assert!(payment.payment_json().len() <= max_payment);
            assert!(payment.body().map_or(0, <[u8]>::len) <= rest.len());
            assert_eq!(payment.body().is_some(), payment.content_type().is_some());
            let payload = payment.body().zip(payment.content_type());
            if let Ok((written_type, written)) =
                build_multipart_payment(payment.payment_json(), payload, 1 << 21, BOUNDARY)
            {
                let again = parse_multipart_payment(&written, &written_type, 1 << 21, 1 << 21)
                    .expect("the builder's bytes are read")
                    .expect("the builder writes the payment");
                // The reader drops one leading byte order mark, as the
                // reference's decoder does, so a payment that still opens
                // with one reads back without it.
                let json = payment.payment_json();
                assert_eq!(
                    again.payment_json(),
                    json.strip_prefix('\u{feff}').unwrap_or(json)
                );
                assert_eq!(again.body(), payment.body());
                assert_eq!(again.content_type(), payment.content_type());
            }
        }
        Ok(None) => {}
        Err(error) => {
            if error.is_size() {
                assert!(rest.len() > max_body || max_payment < rest.len());
            }
        }
    }
});
