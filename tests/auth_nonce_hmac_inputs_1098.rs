//! #1098: the nonce's HMAC inputs.
//!
//! The reference issues and reads a nonce under `[2, 'server hmac']` with the
//! key id the 16 random bytes read as text by `TextDecoder` (a leading
//! byte-order mark dropped, an ill-formed sequence one U+FFFD), at
//! `ts-stack@57c5f13` `packages/sdk/src/auth/utils/createNonce.ts:29-37` and
//! `verifyNonce.ts:66-75`. Until #1098 this crate issued and read one under
//! security level 1 with the key id the bytes' base64, so the same key and the
//! same bytes gave another tag. Since #1098 `create_nonce` issues the
//! reference's form and `verify_nonce` accepts it and the older form.
//!
//! The vector `tests/vectors/nonce_hmac_inputs_1098.json` is recorded from the
//! reference by `tests/support/nonce_hmac_inputs_1098.mjs`: each case's nonce
//! is built with the arguments `createNonce` sends and judged by the
//! reference's own `verifyNonce` (`reference_verifies`), and the older form is
//! built by the reference's wallet under the older arguments
//! (`reference_verifies_older`, false there).

#![cfg(feature = "auth")]

use async_trait::async_trait;
use bsv_rs::auth::{create_nonce, verify_nonce};
use bsv_rs::primitives::{from_base64, from_hex, to_base64, PrivateKey, PublicKey};
use bsv_rs::wallet::*;
use bsv_rs::{Error, Result};
use serde_json::Value;
use std::sync::Mutex;

fn vector() -> Value {
    serde_json::from_str(include_str!("vectors/nonce_hmac_inputs_1098.json"))
        .expect("the vector is JSON")
}

struct Case {
    name: String,
    wallet: ProtoWallet,
    counterparty: Option<PublicKey>,
    random: Vec<u8>,
    key_id: String,
    nonce: String,
    older_nonce: String,
}

fn cases() -> Vec<Case> {
    let v = vector();
    let cases = v["cases"].as_array().expect("cases");
    assert_eq!(cases.len(), 30, "the vector's case count");
    cases
        .iter()
        .map(|c| {
            assert_eq!(c["reference_verifies"], true, "{}", c["name"]);
            assert_eq!(c["reference_verifies_older"], false, "{}", c["name"]);
            let text = |k: &str| c[k].as_str().expect(k).to_string();
            Case {
                name: text("name"),
                wallet: ProtoWallet::new(Some(
                    PrivateKey::from_hex(&text("root_key")).expect("root key"),
                )),
                counterparty: c["counterparty"]
                    .as_str()
                    .map(|h| PublicKey::from_hex(h).expect("counterparty")),
                random: from_hex(&text("random")).expect("random"),
                key_id: String::from_utf8(from_hex(&text("key_id_utf8")).expect("hex"))
                    .expect("the reference's key id is text"),
                nonce: text("nonce"),
                older_nonce: text("older_nonce"),
            }
        })
        .collect()
}

#[tokio::test]
async fn a_nonce_the_reference_issues_verifies_1098() {
    for case in cases() {
        assert!(
            verify_nonce(&case.nonce, &case.wallet, case.counterparty.as_ref(), None)
                .await
                .expect("no wallet error"),
            "{}: the reference's nonce is refused",
            case.name
        );
    }
}

#[tokio::test]
async fn a_nonce_of_the_older_form_still_verifies_1098() {
    for case in cases() {
        assert!(
            verify_nonce(
                &case.older_nonce,
                &case.wallet,
                case.counterparty.as_ref(),
                None
            )
            .await
            .expect("no wallet error"),
            "{}: the older form is refused",
            case.name
        );
    }
}

#[tokio::test]
async fn a_nonce_under_another_key_is_refused_in_both_forms_1098() {
    let other = ProtoWallet::new(Some(PrivateKey::from_hex(&"0b".repeat(32)).unwrap()));
    for case in cases() {
        for nonce in [&case.nonce, &case.older_nonce] {
            assert!(
                !verify_nonce(nonce, &other, case.counterparty.as_ref(), None)
                    .await
                    .expect("no wallet error"),
                "{}: another key's wallet took it",
                case.name
            );
        }
    }
}

/// Level 2 with the base64 key id and level 1 with the reference's key id are
/// neither form: each is refused.
#[tokio::test]
async fn a_tag_under_a_mixed_form_is_refused_1098() {
    for case in cases() {
        let counterparty = case.counterparty.clone().map(Counterparty::Other);
        for (level, key_id) in [
            (SecurityLevel::Counterparty, to_base64(&case.random)),
            (SecurityLevel::App, case.key_id.clone()),
        ] {
            let tag = case
                .wallet
                .create_hmac(CreateHmacArgs {
                    data: case.random.clone(),
                    protocol_id: Protocol::new(level, "server hmac"),
                    key_id,
                    counterparty: counterparty.clone(),
                    ..Default::default()
                })
                .expect("hmac")
                .hmac;
            let nonce = to_base64(&[case.random.as_slice(), &tag].concat());
            assert!(
                !verify_nonce(&nonce, &case.wallet, case.counterparty.as_ref(), None)
                    .await
                    .expect("no wallet error"),
                "{}: a mixed form was taken",
                case.name
            );
        }
    }
}

/// The tag `create_nonce` issues is the one the reference's arguments give for
/// its bytes: the 16 bytes read back, their text the reference's (pinned by the
/// vector above through the reader), the tag under level 2.
#[tokio::test]
async fn create_nonce_issues_the_reference_form_1098() {
    let wallet = ProtoWallet::new(Some(PrivateKey::from_hex(&"01".repeat(32)).unwrap()));
    for _ in 0..64 {
        let nonce = create_nonce(&wallet, None, Some("test.app")).await.unwrap();
        let bytes = from_base64(&nonce).unwrap();
        assert_eq!(bytes.len(), 48);
        let (random, tag) = bytes.split_at(16);
        let body = random.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(random);
        let expected = wallet
            .create_hmac(CreateHmacArgs {
                data: random.to_vec(),
                protocol_id: Protocol::new(SecurityLevel::Counterparty, "server hmac"),
                key_id: String::from_utf8_lossy(body).into_owned(),
                counterparty: None,
                ..Default::default()
            })
            .unwrap()
            .hmac;
        assert_eq!(
            tag,
            expected.as_slice(),
            "the issued tag is not the reference's"
        );
    }
}

/// A wallet that records each `create_hmac` it is asked (its security level
/// and key id) and hands it to a `ProtoWallet`, or answers an error to every
/// one when `fails` is set.
struct RecordingWallet {
    inner: ProtoWallet,
    fails: bool,
    asked: Mutex<Vec<(SecurityLevel, String)>>,
}

impl RecordingWallet {
    fn over(inner: &ProtoWallet, fails: bool) -> Self {
        RecordingWallet {
            inner: inner.clone(),
            fails,
            asked: Mutex::new(Vec::new()),
        }
    }

    fn asked(&self) -> Vec<(SecurityLevel, String)> {
        std::mem::take(&mut *self.asked.lock().unwrap())
    }
}

macro_rules! recording_wallet {
    ($(($method:ident, $args:ty, $result:ty)),* $(,)?) => {
        #[async_trait]
        impl WalletInterface for RecordingWallet {
            $(async fn $method(&self, args: $args, o: Option<&str>) -> Result<$result> {
                WalletInterface::$method(&self.inner, args, o).await
            })*

            async fn create_hmac(
                &self,
                args: CreateHmacArgs,
                o: Option<&str>,
            ) -> Result<CreateHmacResult> {
                self.asked
                    .lock()
                    .unwrap()
                    .push((args.protocol_id.security_level, args.key_id.clone()));
                if self.fails {
                    return Err(Error::WalletError("refused".to_string()));
                }
                WalletInterface::create_hmac(&self.inner, args, o).await
            }
            async fn is_authenticated(&self, o: Option<&str>) -> Result<AuthenticatedResult> {
                WalletInterface::is_authenticated(&self.inner, o).await
            }
            async fn wait_for_authentication(&self, o: Option<&str>) -> Result<AuthenticatedResult> {
                WalletInterface::wait_for_authentication(&self.inner, o).await
            }
            async fn get_height(&self, o: Option<&str>) -> Result<GetHeightResult> {
                WalletInterface::get_height(&self.inner, o).await
            }
            async fn get_network(&self, o: Option<&str>) -> Result<GetNetworkResult> {
                WalletInterface::get_network(&self.inner, o).await
            }
            async fn get_version(&self, o: Option<&str>) -> Result<GetVersionResult> {
                WalletInterface::get_version(&self.inner, o).await
            }
        }
    };
}

recording_wallet! {
    (get_public_key, GetPublicKeyArgs, GetPublicKeyResult),
    (encrypt, EncryptArgs, EncryptResult),
    (decrypt, DecryptArgs, DecryptResult),
    (verify_hmac, VerifyHmacArgs, VerifyHmacResult),
    (create_signature, CreateSignatureArgs, CreateSignatureResult),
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
    (get_header_for_height, GetHeaderArgs, GetHeaderResult),
}

/// The nonce `bytes` with its last byte flipped.
fn flipped(bytes: &[u8]) -> Vec<u8> {
    let mut bytes = bytes.to_vec();
    if let Some(last) = bytes.last_mut() {
        *last ^= 1;
    }
    bytes
}

/// The wallet is asked the reference's inputs, then the older ones: a nonce of
/// the reference's form costs one HMAC, one of the older form two, and a nonce
/// neither form gives two and a refusal.
#[tokio::test]
async fn verify_nonce_asks_the_reference_form_then_the_older_one_1098() {
    for case in cases() {
        let wallet = RecordingWallet::over(&case.wallet, false);
        let reference = (SecurityLevel::Counterparty, case.key_id.clone());
        let older = (SecurityLevel::App, to_base64(&case.random));
        let forged = to_base64(&flipped(&from_base64(&case.nonce).unwrap()));
        for (nonce, accepted, asked) in [
            (&case.nonce, true, vec![reference.clone()]),
            (
                &case.older_nonce,
                true,
                vec![reference.clone(), older.clone()],
            ),
            (&forged, false, vec![reference.clone(), older.clone()]),
        ] {
            let verdict = verify_nonce(nonce, &wallet, case.counterparty.as_ref(), None)
                .await
                .expect("no wallet error");
            assert_eq!(verdict, accepted, "{}", case.name);
            assert_eq!(wallet.asked(), asked, "{}", case.name);
        }
    }
}

/// A wallet error under the reference's inputs is returned as it came; the
/// older inputs are not then asked.
#[tokio::test]
async fn a_wallet_error_under_the_reference_inputs_is_returned_as_it_came_1098() {
    let case = cases().remove(0);
    let wallet = RecordingWallet::over(&case.wallet, true);
    for nonce in [&case.nonce, &case.older_nonce] {
        let answer = verify_nonce(nonce, &wallet, case.counterparty.as_ref(), None).await;
        assert_eq!(answer, Err(Error::WalletError("refused".to_string())));
        assert_eq!(
            wallet.asked(),
            vec![(SecurityLevel::Counterparty, case.key_id.clone())]
        );
    }
}

/// A 32-byte nonce (the 16 random bytes and the tag's leading 16) verifies
/// under either set of inputs, and one whose tag bytes are not either tag's
/// is refused.
#[tokio::test]
async fn a_32_byte_nonce_verifies_under_either_set_of_inputs_1098() {
    for case in cases() {
        for (nonce, accepted) in [
            (&case.nonce, true),
            (&case.older_nonce, true),
            (
                &to_base64(&flipped(&from_base64(&case.nonce).unwrap()[..32])),
                false,
            ),
        ] {
            let bytes = from_base64(nonce).unwrap();
            let short = to_base64(&bytes[..32]);
            assert_eq!(
                verify_nonce(&short, &case.wallet, case.counterparty.as_ref(), None)
                    .await
                    .expect("no wallet error"),
                accepted,
                "{}",
                case.name
            );
        }
    }
}
