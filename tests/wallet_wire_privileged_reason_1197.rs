//! A certificate call's privileged reason is written through the one writer of
//! the privileged parameters (#1197): a reason past 127 bytes, which the wire's
//! one signed length byte cannot carry, is refused before any frame reaches the
//! wire, where its length was cast down and wrapped (128 bytes written as -128,
//! so the frame read as "no reason" and the reason's bytes as the next field).
//! A reason of 127 bytes still reaches the wire.
#![cfg(feature = "wallet")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: tests

use bsv_rs::primitives::to_base64;
use bsv_rs::wallet::wire::{WalletWire, WalletWireTransceiver};
use bsv_rs::wallet::*;
use bsv_rs::Error;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

const G: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
const TWO_G: &str = "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";

/// Counts the frames it is handed and answers each with an error frame, so a
/// call that reaches the wire fails after it and never before.
struct CountingWire(Arc<AtomicUsize>);

#[async_trait::async_trait]
impl WalletWire for CountingWire {
    async fn transmit_to_wallet(&self, _: &[u8]) -> Result<Vec<u8>, Error> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Err(Error::WalletError("the wire was reached".into()))
    }
}

fn client() -> (WalletWireTransceiver<CountingWire>, Arc<AtomicUsize>) {
    let frames = Arc::new(AtomicUsize::new(0));
    (
        WalletWireTransceiver::new(CountingWire(frames.clone())),
        frames,
    )
}

fn fields() -> bsv_rs::SeededIndexMap<String, String> {
    [("name".to_string(), "Fixture".to_string())]
        .into_iter()
        .collect()
}

fn acquire(reason: &str) -> AcquireCertificateArgs {
    AcquireCertificateArgs {
        certificate_type: to_base64(&[0x11; 32]),
        certifier: TWO_G.to_string(),
        acquisition_protocol: AcquisitionProtocol::Issuance,
        fields: fields(),
        serial_number: None,
        revocation_outpoint: None,
        signature: None,
        certifier_url: Some("https://certifier.invalid".to_string()),
        keyring_revealer: None,
        keyring_for_subject: None,
        privileged: Some(true),
        privileged_reason: Some(reason.to_string()),
    }
}

fn list(reason: &str) -> ListCertificatesArgs {
    ListCertificatesArgs {
        certifiers: vec![],
        types: vec![],
        limit: None,
        offset: None,
        privileged: Some(true),
        privileged_reason: Some(reason.to_string()),
    }
}

fn prove(reason: &str) -> ProveCertificateArgs {
    ProveCertificateArgs {
        certificate: WalletCertificate {
            certificate_type: to_base64(&[0x11; 32]),
            subject: G.to_string(),
            serial_number: to_base64(&[0x22; 32]),
            certifier: TWO_G.to_string(),
            revocation_outpoint: format!("{}.1", "33".repeat(32)),
            signature: "3006020101020101".to_string(),
            fields: fields(),
        },
        fields_to_reveal: vec!["name".into()],
        verifier: TWO_G.to_string(),
        privileged: Some(true),
        privileged_reason: Some(reason.to_string()),
    }
}

/// The three calls' answers for `reason`, each with the frames its wire saw.
async fn answers(reason: &str) -> Vec<(&'static str, Error, usize)> {
    let mut out = Vec::new();
    let (wire, frames) = client();
    let error = wire
        .acquire_certificate(acquire(reason), Some("fixtures.invalid"))
        .await;
    let Err(error) = error else {
        panic!("acquireCertificate answered Ok")
    };
    out.push(("acquireCertificate", error, frames.load(Ordering::SeqCst)));
    let (wire, frames) = client();
    let error = wire
        .list_certificates(list(reason), Some("fixtures.invalid"))
        .await;
    let Err(error) = error else {
        panic!("listCertificates answered Ok")
    };
    out.push(("listCertificates", error, frames.load(Ordering::SeqCst)));
    let (wire, frames) = client();
    let error = wire
        .prove_certificate(prove(reason), Some("fixtures.invalid"))
        .await;
    let Err(error) = error else {
        panic!("proveCertificate answered Ok")
    };
    out.push(("proveCertificate", error, frames.load(Ordering::SeqCst)));
    out
}

#[tokio::test]
async fn a_certificate_call_with_a_reason_past_127_bytes_is_refused_before_the_wire_1197() {
    for (call, error, frames) in answers(&"r".repeat(128)).await {
        assert_eq!(
            error,
            Error::WalletError(
                "Invalid privilegedReason length: expected 0 to 127 bytes, got 128".into()
            ),
            "{call}"
        );
        assert_eq!(frames, 0, "{call} handed the wire a frame");
    }
}

#[tokio::test]
async fn a_certificate_call_with_a_reason_of_127_bytes_reaches_the_wire_1197() {
    for (call, error, frames) in answers(&"r".repeat(127)).await {
        assert_eq!(
            error,
            Error::WalletError("the wire was reached".into()),
            "{call}"
        );
        assert_eq!(frames, 1, "{call}");
    }
}
