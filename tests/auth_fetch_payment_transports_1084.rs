//! #1084: `AuthFetch` reads a 402's `x-bsv-payment-transports` header through
//! the public `fetch`, as the reference's head reads it (`ts-stack@57c5f13`
//! `packages/sdk/src/auth/utils/paymentTransport.ts:68-81`, `AuthFetch.ts:1082`,
//! `:1107-1115`, `:1640-1645`): an absent header or one naming `header` pays as
//! before; one naming no known transport, or the multipart transport alone,
//! which this client does not send, is refused before any wallet action. The
//! header is carried inside the signed answer by #423's harness.
#![cfg(all(feature = "auth", feature = "http", feature = "wallet"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test assertions.
#[path = "support/auth_fetch_423/mod.rs"]
mod support;
use bsv_rs::auth::clients::payment_transports_header;
use bsv_rs::auth::MessageType;
use support::{words, Environment};

/// The `server hmac` calls of a fetch whose 402 carries `header`: those of
/// the 402's own exchange, then two more, the payment's derivation suffix and
/// the check of the paid answer's `yourNonce`. A refused 402 makes neither.
async fn nonces_of_a_paid_fetch() -> usize {
    let env =
        Environment::with_payment_header("payment", ("x-bsv-payment-transports", "header")).await;
    env.fetch().await.unwrap();
    let nonces = *env.nonces.lock().unwrap();
    nonces
}

fn general_frames(env: &Environment) -> usize {
    env.sent
        .lock()
        .unwrap()
        .iter()
        .filter(|m| m.message_type == MessageType::General)
        .count()
}

#[tokio::test]
async fn a_402_offering_the_header_transport_pays_as_before_1084() {
    for value in ["header", "header,multipart", "multipart , header"] {
        let env =
            Environment::with_payment_header("payment", ("x-bsv-payment-transports", value)).await;
        let response = env.fetch().await.unwrap();
        env.assert_response(&response);
        env.assert_frames();
        assert_eq!(env.actions.lock().unwrap().len(), 1, "{value:?}");
    }
}

#[tokio::test]
async fn a_multipart_only_402_is_refused_before_any_action_1084() {
    let env =
        Environment::with_payment_header("payment", ("x-bsv-payment-transports", "multipart"))
            .await;
    assert_eq!(
        words(env.fetch().await),
        "GET and HEAD require header payment support."
    );
    assert!(env.actions.lock().unwrap().is_empty());
    assert!(env.payment_keys.lock().unwrap().is_empty());
    assert_eq!(general_frames(&env), 1, "the paid retry is never sent");
    let paid = nonces_of_a_paid_fetch().await;
    assert_eq!(*env.nonces.lock().unwrap(), paid - 2, "no payment nonce");
}

#[tokio::test]
async fn a_402_naming_no_known_transport_is_refused_before_any_action_1084() {
    for value in ["", "chunked", "HEADER"] {
        let env =
            Environment::with_payment_header("payment", ("x-bsv-payment-transports", value)).await;
        assert_eq!(
            words(env.fetch().await),
            "The server advertised no supported payment transport.",
            "{value:?}"
        );
        assert!(env.actions.lock().unwrap().is_empty(), "{value:?}");
        assert_eq!(general_frames(&env), 1, "{value:?}");
        let paid = nonces_of_a_paid_fetch().await;
        assert_eq!(
            *env.nonces.lock().unwrap(),
            paid - 2,
            "{value:?}: no payment nonce"
        );
    }
}

#[test]
fn the_public_reader_answers_as_the_402_door_reads_1084() {
    assert_eq!(payment_transports_header(None), Ok((true, false)));
    assert_eq!(payment_transports_header(Some("header")), Ok((true, false)));
    assert_eq!(
        payment_transports_header(Some("multipart , header")),
        Ok((true, true))
    );
    assert_eq!(
        payment_transports_header(Some("multipart")),
        Ok((false, true))
    );
    for value in ["", "chunked", "HEADER"] {
        assert_eq!(
            payment_transports_header(Some(value))
                .unwrap_err()
                .to_string(),
            "authentication error: The server advertised no supported payment transport.",
            "{value:?}"
        );
    }
    assert!(payment_transports_header(Some(&"x".repeat(257)))
        .unwrap_err()
        .to_string()
        .ends_with("Payment transport advertisement is too large."));
}
