#![cfg(test)]
//! #1084: a 402's `x-bsv-payment-transports` header, read as the reference's
//! head reads it (`paymentTransports`, `packages/sdk/src/auth/utils/paymentTransport.ts:68-81`;
//! the empty set refused at `AuthFetch.ts:1640-1645`; GET and HEAD without the
//! header transport refused at `:1107-1115`, `ts-stack@57c5f13`). This client
//! sends a payment in the `x-bsv-payment` header alone, so a 402 that offers no
//! header transport is refused before any wallet call.

use super::*;
use crate::auth::transports::MockTransport;
use crate::primitives::PrivateKey;
use crate::primitives::SeededIndexMap;
use crate::wallet::ProtoWallet;

const SERVER: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

/// A complete 402, with the transport header when one is given.
fn payment_required(transports: Option<&str>) -> Response {
    let mut headers = SeededIndexMap::<String, String>::default();
    for (name, value) in [
        ("x-bsv-auth-identity-key", SERVER),
        ("x-bsv-payment-derivation-prefix", "cHJlZml4"),
        ("x-bsv-payment-satoshis-required", "7"),
        ("x-bsv-payment-version", "1.0"),
    ] {
        headers.insert(name.to_owned(), value.to_owned());
    }
    if let Some(value) = transports {
        headers.insert("x-bsv-payment-transports".to_owned(), value.to_owned());
    }
    Response {
        status: 402,
        headers,
        body: Vec::new(),
        payment: None,
    }
}

/// The 402 handed to the payment door with the given method; the answer.
async fn pay(transports: Option<&str>, method: Option<&str>) -> Result<Response> {
    let wallet = ProtoWallet::new(Some(PrivateKey::from_hex(&format!("{:064x}", 41)).unwrap()));
    let fetch = AuthFetch::with_transport_factory(wallet, None, None, |_| MockTransport::new());
    fetch
        .pay_and_retry(
            "https://payment-1084.invalid/resource",
            AuthFetchOptions::default().with_method(method.map(str::to_owned)),
            payment_required(transports),
            None,
            RetryBudget::new(None),
        )
        .await
        .map(|answer| answer.response)
}

fn refusal(text: &str) -> crate::Error {
    crate::Error::AuthError(text.into())
}

#[test]
fn the_transport_header_is_read_as_the_reference_reads_it_1084() {
    let read = |value| PaymentTransports::read(value);
    let both = |header, multipart| Ok(PaymentTransports { header, multipart });
    // An absent header is the header transport alone (`paymentTransport.ts:69`).
    assert_eq!(read(None), both(true, false));
    assert_eq!(read(Some("header")), both(true, false));
    assert_eq!(read(Some("multipart")), both(false, true));
    assert_eq!(read(Some("header,multipart")), both(true, true));
    // Each part trimmed by ECMAScript's set, unknown parts dropped, the match exact.
    // U+FEFF reaches this reader only by hand: the wire's header values are
    // Latin-1 (`response.rs`).
    assert_eq!(read(Some(" multipart ,\u{feff}header\t")), both(true, true));
    assert_eq!(read(Some("chunked, header, ")), both(true, false));
    assert_eq!(read(Some("multipart,Header")), both(false, true));
    // U+0085 is no ECMAScript white space: the part is not `header`.
    assert_eq!(read(Some("\u{0085}header,multipart")), both(false, true));
    let none = Err(refusal(
        "The server advertised no supported payment transport.",
    ));
    for value in [
        "",
        ",",
        " ",
        "HEADER",
        "header;q=1",
        "chunked",
        "\u{0085}header",
    ] {
        assert_eq!(read(Some(value)), none, "{value:?}");
    }
    // 256 UTF-16 units read, 257 refused (`paymentTransport.ts:70-74`).
    let at_bound = format!("header{}", ",".repeat(250));
    assert_eq!(at_bound.encode_utf16().count(), 256);
    assert_eq!(read(Some(&at_bound)), both(true, false));
    let past = format!("{at_bound},");
    assert_eq!(
        read(Some(&past)),
        Err(refusal("Payment transport advertisement is too large."))
    );
    // Counted in UTF-16 units, not bytes: 249 two-byte characters are 249 units.
    let wide = format!("header,{}", "\u{00e9}".repeat(249));
    assert_eq!(wide.encode_utf16().count(), 256);
    assert_eq!(read(Some(&wide)), both(true, false));
    // A character outside the BMP is two UTF-16 units: 125 of them past the bound.
    let astral = format!("header,{}", "\u{1f600}".repeat(125));
    assert_eq!(astral.chars().count(), 132);
    assert_eq!(astral.encode_utf16().count(), 257);
    assert_eq!(
        read(Some(&astral)),
        Err(refusal("Payment transport advertisement is too large."))
    );
    // The public door answers the same reading.
    assert_eq!(payment_transports_header(None), Ok((true, false)));
    assert_eq!(
        payment_transports_header(Some(" multipart ,header")),
        Ok((true, true))
    );
    assert_eq!(
        payment_transports_header(Some(&astral)),
        Err(refusal("Payment transport advertisement is too large."))
    );
}

#[tokio::test]
async fn a_402_naming_no_known_transport_is_refused_before_the_wallet_1084() {
    for value in ["", "chunked", "HEADER, Multipart"] {
        assert_eq!(
            pay(Some(value), None).await.unwrap_err(),
            refusal("The server advertised no supported payment transport."),
            "{value:?}"
        );
    }
    assert_eq!(
        pay(Some(&"x".repeat(257)), Some("POST")).await.unwrap_err(),
        refusal("Payment transport advertisement is too large.")
    );
}

#[tokio::test]
async fn a_multipart_only_402_is_refused_before_the_wallet_1084() {
    for method in [None, Some("GET"), Some("get"), Some("HEAD")] {
        assert_eq!(
            pay(Some("multipart"), method).await.unwrap_err(),
            refusal("GET and HEAD require header payment support."),
            "{method:?}"
        );
    }
    for method in ["POST", "PUT", "delete"] {
        assert_eq!(
            pay(Some(" multipart "), Some(method)).await.unwrap_err(),
            refusal(
                "The server offers only the multipart payment transport, which this client does not send."
            ),
            "{method}"
        );
    }
}

/// An absent header and every advertisement naming `header` reach the
/// payment, as before: the first refusal is past the transport check (here
/// the wallet's, a `ProtoWallet` building no action).
#[tokio::test]
async fn a_402_offering_the_header_transport_reaches_the_payment_1084() {
    let baseline = pay(None, Some("POST")).await.unwrap_err();
    for value in [
        "header",
        "multipart,header",
        "header,multipart",
        " header ,chunked",
    ] {
        let error = pay(Some(value), Some("POST")).await.unwrap_err();
        assert_eq!(error, baseline, "{value:?}");
    }
    assert_ne!(
        baseline,
        refusal("The server advertised no supported payment transport.")
    );
    assert!(!baseline.to_string().contains("transport"), "{baseline}");
}

/// #1671: the answer's payment version is written as its kind and its length
/// in characters, in neither form of the error the text; an answer with no
/// version header keeps `null`, a word of this crate's.
#[tokio::test]
async fn a_refused_payment_version_is_named_by_its_kind_and_length_1671() {
    let wallet = ProtoWallet::new(Some(PrivateKey::from_hex(&format!("{:064x}", 41)).unwrap()));
    let fetch = AuthFetch::with_transport_factory(wallet, None, None, |_| MockTransport::new());
    for (version, words) in [
        (
            Some("MARKERVERSION-1671"),
            "Client version: 1.0, Server version: a version text of 18 characters",
        ),
        (None, "Client version: 1.0, Server version: null"),
    ] {
        let mut response = payment_required(None);
        response.headers.shift_remove("x-bsv-payment-version");
        if let Some(version) = version {
            response
                .headers
                .insert("x-bsv-payment-version".to_owned(), version.to_owned());
        }
        let error = fetch
            .pay_and_retry(
                "https://payment-1671.invalid/resource",
                AuthFetchOptions::default(),
                response,
                None,
                RetryBudget::new(None),
            )
            .await
            .map(|answer| answer.response)
            .unwrap_err();
        for out in [error.to_string(), format!("{error:?}")] {
            assert!(!out.contains("MARKER"), "{out}");
            assert!(out.contains(words), "{out}");
        }
    }
}
