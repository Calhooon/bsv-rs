//! #1069's unit pins: `sign_with_wallet`'s bytes, wallet calls and refusals
//! against the reference's `signWithWallet` (`ts-stack@57c5f13`
//! `packages/sdk/src/messages/SignedMessage.ts:74-121`),
//! recorded by `tests/support/signed_message_wallet_1069.mjs` over a
//! `ProtoWallet` of scalar 15 with the key ID fixed. The key ID is the one value
//! the door draws, so the crate-private `sign_with_wallet_key_id` takes the
//! recorded one.
#![cfg(test)]

use std::sync::Mutex;

use serde_json::Value;

use super::*;
use crate::primitives::{from_hex, PrivateKey};
use crate::wallet::*;

const VECTOR: &str = include_str!("../../tests/vectors/signed_message_wallet_1069.json");

/// One call the wallet was asked, as the recorder writes it.
#[derive(Debug, Clone, PartialEq)]
struct Call {
    call: &'static str,
    detail: String,
    originator: Option<String>,
}

/// A `ProtoWallet` that records each call and may answer getPublicKey or
/// createSignature otherwise.
struct Recording {
    inner: ProtoWallet,
    calls: Mutex<Vec<Call>>,
    identity_answer: Option<Result<String>>,
    signature_answer: Option<Vec<u8>>,
}

impl Recording {
    fn of_scalar(n: u8) -> Self {
        let mut scalar = [0u8; 32];
        scalar[31] = n;
        Self {
            inner: ProtoWallet::new(Some(PrivateKey::from_bytes(&scalar).unwrap())),
            calls: Mutex::new(Vec::new()),
            identity_answer: None,
            signature_answer: None,
        }
    }

    fn calls(&self) -> Vec<Call> {
        self.calls.lock().unwrap().clone()
    }
}

macro_rules! forward {
    ($(($method:ident, $args:ty, $result:ty)),* ; $(($status:ident, $sresult:ty)),*) => {
        #[async_trait::async_trait]
        impl WalletInterface for Recording {
            $(async fn $method(&self, args: $args, o: Option<&str>) -> Result<$result> {
                WalletInterface::$method(&self.inner, args, o).await
            })*
            $(async fn $status(&self, o: Option<&str>) -> Result<$sresult> {
                WalletInterface::$status(&self.inner, o).await
            })*
            async fn get_public_key(
                &self,
                args: GetPublicKeyArgs,
                o: Option<&str>,
            ) -> Result<GetPublicKeyResult> {
                self.calls.lock().unwrap().push(Call {
                    call: "getPublicKey",
                    detail: format!(
                        "identity_key={} protocol={:?} key_id={:?} counterparty={:?} for_self={:?}",
                        args.identity_key, args.protocol_id, args.key_id, args.counterparty,
                        args.for_self
                    ),
                    originator: o.map(str::to_string),
                });
                match &self.identity_answer {
                    Some(answer) => answer.clone().map(|public_key| GetPublicKeyResult { public_key }),
                    None => WalletInterface::get_public_key(&self.inner, args, o).await,
                }
            }
            async fn create_signature(
                &self,
                args: CreateSignatureArgs,
                o: Option<&str>,
            ) -> Result<CreateSignatureResult> {
                let counterparty = match &args.counterparty {
                    Some(Counterparty::Anyone) => "anyone".to_string(),
                    Some(Counterparty::Other(key)) => key.to_hex(),
                    other => format!("{other:?}"),
                };
                self.calls.lock().unwrap().push(Call {
                    call: "createSignature",
                    detail: format!(
                        "data={} hash={:?} protocol=[{}, {}] key_id={} counterparty={}",
                        hex::encode(args.data.clone().unwrap_or_default()),
                        args.hash_to_directly_sign,
                        u8::from(args.protocol_id.security_level),
                        args.protocol_id.protocol_name,
                        args.key_id,
                        counterparty
                    ),
                    originator: o.map(str::to_string),
                });
                match &self.signature_answer {
                    Some(signature) => Ok(CreateSignatureResult { signature: signature.clone() }),
                    None => WalletInterface::create_signature(&self.inner, args, o).await,
                }
            }
        }
    };
}

forward! {
    (encrypt, EncryptArgs, EncryptResult),
    (decrypt, DecryptArgs, DecryptResult),
    (create_hmac, CreateHmacArgs, CreateHmacResult),
    (verify_hmac, VerifyHmacArgs, VerifyHmacResult),
    (verify_signature, VerifySignatureArgs, VerifySignatureResult),
    (reveal_counterparty_key_linkage, WalletRevealCounterpartyArgs, RevealCounterpartyKeyLinkageResult),
    (reveal_specific_key_linkage, WalletRevealSpecificArgs, RevealSpecificKeyLinkageResult),
    (create_action, CreateActionArgs, CreateActionResult),
    (sign_action, SignActionArgs, SignActionResult),
    (abort_action, AbortActionArgs, AbortActionResult),
    (list_actions, ListActionsArgs, ListActionsResult),
    (internalize_action, InternalizeActionArgs, InternalizeActionResult),
    (list_outputs, ListOutputsArgs, ListOutputsResult),
    (relinquish_output, RelinquishOutputArgs, RelinquishOutputResult),
    (acquire_certificate, AcquireCertificateArgs, WalletCertificate),
    (list_certificates, ListCertificatesArgs, ListCertificatesResult),
    (prove_certificate, ProveCertificateArgs, ProveCertificateResult),
    (relinquish_certificate, RelinquishCertificateArgs, RelinquishCertificateResult),
    (discover_by_identity_key, DiscoverByIdentityKeyArgs, DiscoverCertificatesResult),
    (discover_by_attributes, DiscoverByAttributesArgs, DiscoverCertificatesResult),
    (get_header_for_height, GetHeaderArgs, GetHeaderResult);
    (is_authenticated, AuthenticatedResult),
    (wait_for_authentication, AuthenticatedResult),
    (get_height, GetHeightResult),
    (get_network, GetNetworkResult),
    (get_version, GetVersionResult)
}

fn vector() -> Value {
    serde_json::from_str(VECTOR).unwrap()
}

fn key_id(case: &Value) -> [u8; 32] {
    from_hex(case["key_id"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}

fn verifier(case: &Value) -> Option<PublicKey> {
    case["verifier"]
        .as_str()
        .map(|hex| PublicKey::from_hex(hex).unwrap())
}

/// The calls the recorder wrote, in this file's form.
fn recorded_calls(case: &Value) -> Vec<Call> {
    case["calls"]
        .as_array()
        .unwrap()
        .iter()
        .map(|call| {
            let originator = call["originator"].as_str().map(str::to_string);
            let args = &call["args"];
            match call["call"].as_str().unwrap() {
                "getPublicKey" => {
                    assert_eq!(args, &serde_json::json!({ "identityKey": true }));
                    Call {
                        call: "getPublicKey",
                        detail: "identity_key=true protocol=None key_id=None counterparty=None for_self=None".to_string(),
                        originator,
                    }
                }
                "createSignature" => {
                    let keys: Vec<&String> = args.as_object().unwrap().keys().collect();
                    assert_eq!(keys, ["counterparty", "data", "keyID", "protocolID"]);
                    Call {
                        call: "createSignature",
                        detail: format!(
                            "data={} hash=None protocol=[{}, {}] key_id={} counterparty={}",
                            args["data"].as_str().unwrap(),
                            args["protocolID"][0],
                            args["protocolID"][1].as_str().unwrap(),
                            args["keyID"].as_str().unwrap(),
                            args["counterparty"].as_str().unwrap()
                        ),
                        originator,
                    }
                }
                other => panic!("unrecorded call {other}"),
            }
        })
        .collect()
}

#[tokio::test]
async fn the_wallet_signs_the_reference_bytes_with_the_reference_calls_1069() {
    let vector = vector();
    let cases = vector["signed"].as_array().unwrap();
    assert_eq!(cases.len(), 12);
    let recipient = PrivateKey::from_bytes(&{
        let mut s = [0u8; 32];
        s[31] = 21;
        s
    })
    .unwrap();
    for case in cases {
        let message = from_hex(case["message"].as_str().unwrap()).unwrap();
        let verifier = verifier(case);
        let originator = case["originator"].as_str();
        let wallet = Recording::of_scalar(15);
        let signed = sign_with_wallet_key_id(
            &message,
            &wallet,
            verifier.as_ref(),
            originator,
            key_id(case),
        )
        .await
        .unwrap();
        assert_eq!(
            hex::encode(&signed),
            case["signed"].as_str().unwrap(),
            "{case}"
        );
        assert_eq!(wallet.calls(), recorded_calls(case), "{case}");
        let recipient = verifier.as_ref().map(|_| &recipient);
        assert!(verify(&message, &signed, recipient).unwrap());
    }
}

#[tokio::test]
async fn the_reference_refusals_are_this_doors_1069() {
    let vector = vector();
    let reported = vector["reported_identity"].as_str().unwrap().to_string();
    for case in vector["refusals"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let mut wallet = Recording::of_scalar(15);
        let mut message = vec![1u8, 2, 4, 8, 16, 32];
        match name {
            "identity_key_refused" => {
                wallet.identity_answer =
                    Some(Err(Error::WalletError("Permission denied".to_string())));
            }
            "anyone_signature_under_another_identity_key"
            | "designated_signature_under_another_identity_key" => {
                wallet.identity_answer = Some(Ok(reported.clone()));
            }
            "anyone_signature_malformed" => wallet.signature_answer = Some(vec![0x30, 0x01, 0x00]),
            "message_past_sixteen_mebibytes" => message = vec![0; 16 * 1024 * 1024 + 1],
            other => panic!("unknown case {other}"),
        }
        let result = sign_with_wallet_key_id(
            &message,
            &wallet,
            verifier(case).as_ref(),
            None,
            key_id(case),
        )
        .await;
        let calls: Vec<&str> = wallet.calls().iter().map(|c| c.call).collect();
        let recorded: Vec<&str> = case["calls"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c.as_str().unwrap())
            .collect();
        assert_eq!(calls, recorded, "{name}");
        match (case["error"].as_str(), case["signed"].as_str()) {
            (Some("Permission denied"), _) => assert_eq!(
                result.unwrap_err(),
                Error::WalletError("Permission denied".to_string()),
                "{name}: the wallet's error as it came"
            ),
            (Some(words), _) => assert_eq!(
                result.unwrap_err(),
                Error::MessageError(words.to_string()),
                "{name}"
            ),
            (None, Some(bytes)) => assert_eq!(hex::encode(result.unwrap()), bytes, "{name}"),
            _ => panic!("{name}: neither an error nor bytes recorded"),
        }
    }
}

#[tokio::test]
async fn the_public_door_draws_a_key_id_and_verifies_1069() {
    let wallet = Recording::of_scalar(15);
    let a = sign_with_wallet(b"hello", &wallet, None, Some("app.example"))
        .await
        .unwrap();
    let dyn_wallet: &dyn WalletInterface = &wallet;
    let b = sign_with_wallet(b"hello", dyn_wallet, None, None)
        .await
        .unwrap();
    assert!(verify(b"hello", &a, None).unwrap());
    assert!(verify(b"hello", &b, None).unwrap());
    assert_ne!(a[38..70], b[38..70], "a key ID drawn per call");
    let originators: Vec<Option<String>> =
        wallet.calls().into_iter().map(|c| c.originator).collect();
    assert_eq!(
        originators,
        [
            Some("app.example".to_string()),
            Some("app.example".to_string()),
            None,
            None
        ]
    );
}

#[tokio::test]
async fn a_message_of_exactly_sixteen_mebibytes_is_signed_1069() {
    let wallet = Recording::of_scalar(15);
    let message = vec![7u8; 16 * 1024 * 1024];
    let signed = sign_with_wallet_key_id(&message, &wallet, None, None, [7; 32])
        .await
        .unwrap();
    assert!(verify(&message, &signed, None).unwrap());
    let calls: Vec<&str> = wallet.calls().iter().map(|c| c.call).collect();
    assert_eq!(calls, ["getPublicKey", "createSignature"]);
}

#[tokio::test]
async fn an_identity_text_that_is_no_key_asks_no_signature_1069() {
    let mut wallet = Recording::of_scalar(15);
    wallet.identity_answer = Some(Ok("zz".to_string()));
    let result = sign_with_wallet_key_id(b"m", &wallet, None, None, [7; 32]).await;
    assert_eq!(result.unwrap_err(), PublicKey::from_hex("zz").unwrap_err());
    let calls: Vec<&str> = wallet.calls().iter().map(|c| c.call).collect();
    assert_eq!(calls, ["getPublicKey"]);
}

#[tokio::test]
async fn an_uncompressed_identity_answer_is_written_compressed_1069() {
    let mut wallet = Recording::of_scalar(15);
    let key = PrivateKey::from_bytes(&{
        let mut s = [0u8; 32];
        s[31] = 15;
        s
    })
    .unwrap()
    .public_key();
    wallet.identity_answer = Some(Ok(key.to_hex_uncompressed()));
    let signed = sign_with_wallet_key_id(b"m", &wallet, None, None, [7; 32])
        .await
        .unwrap();
    assert_eq!(&signed[4..37], &key.to_compressed()[..]);
    assert!(verify(b"m", &signed, None).unwrap());
}
