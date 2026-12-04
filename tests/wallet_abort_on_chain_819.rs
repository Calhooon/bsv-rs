//! #819, the abort bucket's two lines: a wallet that refuses an abort because
//! the action is on chain (`Error::AbortAccepted` of kind `AbortKind::OnChain`)
//! reaches a wire client as the reference's answer to that fact.
//!
//! The reference's storage answers that refusal `{ aborted: false }`
//! (`ts-stack@57c5f1305`
//! `packages/wallet/wallet-toolbox/src/storage/StorageProvider.ts:1090,1149`),
//! its processor frames an `aborted` other than `true` as code 8
//! (`abortRefused`) in its words (`packages/sdk/src/wallet/substrates/WalletWireProcessor.ts:812-820`),
//! and its client reads code 8 on abortAction as `aborted: false`
//! (`WalletWireTransceiver.ts:411-413`). This crate's processor writes that
//! frame for the on-chain kind alone, whatever the record's class; every
//! other kind keeps the frame of its class (#439, #604). No field of the
//! record travels: the client reads `aborted: false` and nothing more.
#![cfg(all(feature = "wallet", feature = "http"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: fixture assertions.

#[allow(dead_code)]
#[path = "support/fixtures/mod.rs"]
mod fixtures;

use bsv_rs::wallet::wire::{WalletCall, WalletWire, WalletWireProcessor, WalletWireTransceiver};
use bsv_rs::wallet::AbortActionArgs;
use bsv_rs::{AbortAcceptance, AbortKind, Error, WalletRefusalClass};
use fixtures::wallet::Stub;
use serde_json::json;
use std::sync::{Arc, Mutex};

const ON_CHAIN: &str = "Invalid transaction status: cannot abort action: transaction aa is mined";

/// The reference's refused-abort frame (`WalletWireProcessor.ts:812-820`,
/// framed by its outer catch): `08` (`abortRefused`), `0x4d`, the 77 bytes of
/// its words, the stack's `00`.
const ABORT_REFUSED_FRAME: &str = "084d5468652077616c6c6574207265667573656420746f2061626f7274207468697320616374696f6e20626563617573652069742068617320616c7265616479206265656e2062726f61646361737400";

/// The frame of every refusal of a class without an SDK code: `01`, `0x17`,
/// `Wallet operation failed`, `00`.
const WALLET_OPERATION_FAILED_FRAME: &str = "011757616c6c6574206f7065726174696f6e206661696c656400";

fn record(class: WalletRefusalClass, kind: AbortKind) -> Error {
    let mut record = AbortAcceptance::new("reference", class, ON_CHAIN);
    record.txid = Some("aa".repeat(32).parse().unwrap());
    record.status = Some("nosend".into());
    record.kind = kind;
    Error::AbortAccepted(Box::new(record))
}

fn stub(error: Error) -> Stub {
    let mut stub = Stub::new(json!({}));
    stub.error = Some(error);
    stub
}

async fn abort_frame(error: Error) -> Vec<u8> {
    let originator = fixtures::wallet::ORIGINATOR.as_bytes();
    let mut request = vec![WalletCall::AbortAction.as_u8(), originator.len() as u8];
    request.extend(originator);
    request.extend(b"reference");
    WalletWireProcessor::new(stub(error))
        .process_message(&request)
        .await
        .unwrap()
}

/// Hands the transceiver's message to a processor and keeps its frame.
struct TapeWire {
    processor: WalletWireProcessor<Stub>,
    tape: Arc<Mutex<Vec<u8>>>,
}

#[async_trait::async_trait]
impl WalletWire for TapeWire {
    async fn transmit_to_wallet(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        let frame = self.processor.process_message(message).await?;
        *self.tape.lock().unwrap() = frame.clone();
        Ok(frame)
    }
}

/// What a client of this crate reads when the processor's wallet answers
/// `error` to abortAction, and the frame it read.
async fn client_reads(error: Error) -> (Result<bool, Error>, String) {
    let tape = Arc::default();
    let client = WalletWireTransceiver::new(TapeWire {
        processor: WalletWireProcessor::new(stub(error)),
        tape: Arc::clone(&tape),
    });
    let result = client
        .abort_action(
            AbortActionArgs {
                reference: "Zml4dHVyZQ==".into(),
            },
            Some("test"),
        )
        .await
        .map(|r| r.aborted);
    let frame = hex::encode(tape.lock().unwrap().as_slice());
    (result, frame)
}

#[tokio::test]
async fn an_on_chain_abort_refusal_is_framed_code_8_in_the_references_words_819() {
    for &class in WalletRefusalClass::ALL {
        let frame = abort_frame(record(class, AbortKind::OnChain)).await;
        assert_eq!(hex::encode(&frame), ABORT_REFUSED_FRAME, "{class}");
    }
}

#[tokio::test]
async fn a_client_reads_an_on_chain_abort_refusal_as_aborted_false_819() {
    for class in [
        WalletRefusalClass::InvalidOperation,
        WalletRefusalClass::InvalidParameter,
    ] {
        let (result, frame) = client_reads(record(class, AbortKind::OnChain)).await;
        assert_eq!(frame, ABORT_REFUSED_FRAME, "{class}");
        assert_eq!(result, Ok(false), "{class}");
    }
}

#[tokio::test]
async fn every_other_abort_kind_keeps_its_class_frame_819() {
    for kind in [AbortKind::AcceptedInStore, AbortKind::Other] {
        let (result, frame) =
            client_reads(record(WalletRefusalClass::InvalidOperation, kind)).await;
        assert_eq!(frame, WALLET_OPERATION_FAILED_FRAME, "{kind:?}");
        assert_eq!(
            result,
            Err(Error::WalletError(
                "wallet error (code 1): Wallet operation failed".into()
            )),
            "{kind:?}"
        );
        let (result, _) = client_reads(record(WalletRefusalClass::InvalidParameter, kind)).await;
        assert_eq!(
            result,
            Err(Error::WalletRefusal {
                class: WalletRefusalClass::InvalidParameter,
                message: ON_CHAIN.into(),
            }),
            "{kind:?}"
        );
    }
    // A plain refusal of the same words is no record of the chain's fact.
    let (result, frame) = client_reads(Error::WalletRefusal {
        class: WalletRefusalClass::InvalidOperation,
        message: ON_CHAIN.into(),
    })
    .await;
    assert_eq!(frame, WALLET_OPERATION_FAILED_FRAME);
    assert!(result.is_err());
}
