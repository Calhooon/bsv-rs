//! The bytes createAction and signAction send for their options' txid and
//! outpoint lists, present, empty and absent (#1328).
#![cfg(test)]

use super::super::{WalletWire, WalletWireTransceiver};
use crate::primitives::{sha256, to_hex};
use crate::wallet::{CreateActionArgs, SignActionArgs};
use crate::Error;
use serde_json::json;
use std::sync::Mutex;

/// A wire that keeps each frame it is given and answers none.
#[derive(Default)]
struct Capture(Mutex<Vec<Vec<u8>>>);

#[async_trait::async_trait]
impl WalletWire for Capture {
    async fn transmit_to_wallet(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        self.0.lock().unwrap().push(message.to_vec());
        Err(Error::WalletError("captured".to_string()))
    }
}

/// #1328: the optional txid lists of createAction's and signAction's options
/// go out as the transceiver wrote them before they were written once: a
/// count then each txid, or the absent count, the frames' digest pinned on
/// the code before the change.
#[tokio::test]
async fn the_options_txid_lists_go_out_as_before_1328() {
    let a = "11".repeat(32);
    let b = "ab".repeat(32);
    let lists = [json!([a, b]), json!([]), json!(null)];
    let client = WalletWireTransceiver::new(Capture::default());
    for known in &lists {
        for send_with in &lists {
            for change in [
                json!([format!("{a}.0"), format!("{b}.7")]),
                json!([]),
                json!(null),
            ] {
                let args: CreateActionArgs = serde_json::from_value(json!({
                    "description": "options test",
                    "options": {"trustSelf": "known", "knownTxids": known, "noSendChange": change, "sendWith": send_with}
                }))
                .unwrap();
                assert!(client.create_action(args, None).await.is_err());
            }
        }
        let args: SignActionArgs = serde_json::from_value(json!({
            "spends": {},
            "reference": "AAEC",
            "options": {"sendWith": known}
        }))
        .unwrap();
        assert!(client.sign_action(args, None).await.is_err());
    }
    let frames = client.wire().0.lock().unwrap().clone();
    assert_eq!(frames.len(), 30);
    let joined: Vec<String> = frames.iter().map(|frame| to_hex(frame)).collect();
    let joined = joined.join("\n");
    assert_eq!(
        to_hex(&sha256(joined.as_bytes())),
        "3370c3797f064939d6e329873c652a7651f422e0ae6abdfd7a7940489066f130",
        "{joined}"
    );
}
