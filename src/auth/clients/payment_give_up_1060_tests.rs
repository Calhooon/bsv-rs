#![cfg(test)]
//! #1060: the sentence a paid request gives up in names the bound that
//! decided: the caller's ceiling, or the timer's where the ceiling is above
//! the longest delay every target's timer holds.

use super::*;

fn prepared() -> PaymentData {
    PaymentData {
        satoshis: 7,
        server: "02fe8d1eb1bcb3432b1db5833ff5f2226d9cb5e65cee430558c18ed3a3c86ce1af".into(),
        prefix: "BAUG".into(),
        suffix: "c3VmZml4".into(),
        transaction: "dHg".into(),
        txid: None,
        attempts: 1,
        maximum: 3,
    }
}

#[test]
fn the_give_up_names_the_timers_bound_above_it_1060() {
    let text = waits_too_long("https://a.example", &prepared(), 2_147_484, Some(u64::MAX));
    assert!(
        text.contains("wait 2147484 seconds, above the 2147483647 milliseconds accepted"),
        "{text}"
    );
}

#[test]
fn the_give_up_names_the_callers_ceiling_below_it_1060() {
    let text = waits_too_long("https://a.example", &prepared(), 600, Some(5_000));
    assert_eq!(
        text,
        "Paid request to https://a.example was asked to wait 600 seconds, above the 5000 \
         milliseconds accepted, after 1/3 attempts. Sent 7 satoshis to \
         02fe8d1eb1bcb3432b1db5833ff5f2226d9cb5e65cee430558c18ed3a3c86ce1af."
    );
}

/// #1496: an unsigned answer (the unauthenticated fallback's) after a payment
/// this client made is the caller's, carrying that payment: the txid and the
/// header's text exactly as presented.
#[tokio::test]
async fn an_unsigned_answer_after_a_payment_carries_it_1496() {
    let txid = Txid::from_wire_bytes([0x5a; 32]);
    let data = PaymentData {
        txid: Some(txid),
        ..prepared()
    };
    let presented = data.header().unwrap();
    let context = PaymentContext::new(data, None);
    let answer = Answer {
        response: Response::new(400, [], b"refused".to_vec()),
        signed: false,
    };
    let settled = settle(
        "https://a.example",
        &context,
        &RetryBudget::new(None),
        Ok(answer),
        None,
    )
    .await
    .unwrap()
    .expect("the caller's answer");
    assert!(!settled.signed);
    assert_eq!(settled.response.status, 400);
    assert_eq!(settled.response.body, b"refused");
    assert_eq!(
        settled.response.payment,
        Some(PresentedPayment::new(Some(txid), presented))
    );
}
