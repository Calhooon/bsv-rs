#![no_main]
//! PushDrop's wallet-aware lock, `PushDrop::lock_with_wallet` (#782, #816),
//! on arbitrary key answers. The door's outside input is the wallet's
//! `getPublicKey` answer, a text the door reads through `read_wallet_key`
//! before it asks any signature. A wallet over a fixed `ProtoWallet` answers
//! that text from the input and records each call.
//!
//! The input is a mode byte and a body. The body, read as UTF-8 with each bad
//! sequence replaced, is the key text the wallet answers, unless the mode's
//! bit 3 asks the `ProtoWallet`'s own key. Bit 0 asks the signature
//! (`include_signature`), bit 1 sets `for_self`, bit 2 locks after the
//! fields (`LockPosition::After`).
//!
//! The assertion is that the door returns; that it answers `Ok` exactly when
//! `PublicKey::from_hex` reads the text; that on `Err` the wallet was asked
//! the key alone, never a signature; that on `Ok` it was asked the key and
//! then, when asked for, the signature; and that the script holds a key push
//! of 33 or 65 bytes (the bytes the wallet's text decodes to, an odd-length
//! text read with a leading `0`), `OP_CHECKSIG` beside it, and the fields
//! with the signature the wallet answered last.
use async_trait::async_trait;
use bsv_rs::primitives::{PrivateKey, PublicKey};
use bsv_rs::script::op::OP_CHECKSIG;
use bsv_rs::script::templates::{LockPosition, PushDrop};
use bsv_rs::wallet::*;
use bsv_rs::Result;
use libfuzzer_sys::fuzz_target;
use std::sync::{Mutex, OnceLock};

/// The fields the door locks.
const FIELDS: [&[u8]; 2] = [b"fuzz_pushdrop", b"lock_with_wallet"];

/// A fixed test key from a constant, never a real key: the wallet's root.
fn root() -> &'static PrivateKey {
    static ROOT: OnceLock<PrivateKey> = OnceLock::new();
    ROOT.get_or_init(|| PrivateKey::from_bytes(&[9u8; 32]).expect("a fixed key"))
}

/// A `ProtoWallet` whose derived-key answer comes from the input, recording
/// the calls the door makes and the signature it answered.
struct Answering {
    inner: ProtoWallet,
    key: Option<String>,
    calls: Mutex<Vec<&'static str>>,
    signature: Mutex<Option<Vec<u8>>>,
}

macro_rules! forward {
    ($(($method:ident, $args:ty, $result:ty)),* ; $(($status:ident, $sresult:ty)),*) => {
        #[async_trait]
        impl WalletInterface for Answering {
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
                self.calls.lock().unwrap().push("get_public_key");
                match &self.key {
                    Some(text) => Ok(GetPublicKeyResult { public_key: text.clone() }),
                    None => WalletInterface::get_public_key(&self.inner, args, o).await,
                }
            }
            async fn create_signature(
                &self,
                args: CreateSignatureArgs,
                o: Option<&str>,
            ) -> Result<CreateSignatureResult> {
                self.calls.lock().unwrap().push("create_signature");
                let answer = WalletInterface::create_signature(&self.inner, args, o).await?;
                *self.signature.lock().unwrap() = Some(answer.signature.clone());
                Ok(answer)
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

fuzz_target!(|data: &[u8]| {
    let [mode, body @ ..] = data else {
        return;
    };
    let include_signature = mode & 1 != 0;
    let for_self = mode & 2 != 0;
    let position = if mode & 4 != 0 {
        LockPosition::After
    } else {
        LockPosition::Before
    };
    let wallet = Answering {
        inner: ProtoWallet::new(Some(root().clone())),
        key: (mode & 8 == 0).then(|| String::from_utf8_lossy(body).into_owned()),
        calls: Mutex::new(Vec::new()),
        signature: Mutex::new(None),
    };
    let fields: Vec<Vec<u8>> = FIELDS.iter().map(|f| f.to_vec()).collect();
    let result = futures::executor::block_on(PushDrop::lock_with_wallet(
        &wallet,
        None,
        fields.clone(),
        Protocol::new(SecurityLevel::Counterparty, "fuzz pushdrop"),
        "1",
        Counterparty::Anyone,
        for_self,
        include_signature,
        position,
    ));
    let calls = wallet.calls.lock().unwrap().clone();
    let reads = match &wallet.key {
        Some(text) => PublicKey::from_hex(text).is_ok(),
        None => true,
    };
    assert_eq!(result.is_ok(), reads, "Ok exactly when the key text reads");
    let Ok(script) = result else {
        assert_eq!(calls, ["get_public_key"], "a refused key asks no signature");
        return;
    };
    let mut expected_calls = vec!["get_public_key"];
    let mut expected = fields;
    if include_signature {
        expected_calls.push("create_signature");
        expected.push(
            wallet
                .signature
                .lock()
                .unwrap()
                .clone()
                .expect("a signature"),
        );
    }
    assert_eq!(calls, expected_calls, "the key, then the signature");
    let chunks = script.chunks();
    let n = expected.len();
    let (key_at, data_from) = match position {
        LockPosition::Before => (0, 2),
        _ => (chunks.len() - 2, 0),
    };
    let key_push = chunks[key_at].data.as_ref().expect("a key push");
    assert!(
        matches!(key_push.len(), 33 | 65),
        "a key of {} bytes",
        key_push.len()
    );
    if let Some(text) = &wallet.key {
        let padded = if text.len() % 2 == 1 {
            format!("0{text}")
        } else {
            text.clone()
        };
        assert_eq!(
            key_push,
            &bsv_rs::primitives::from_hex(&padded).expect("the text read"),
            "the key pushed as the wallet returned it"
        );
    }
    assert_eq!(chunks[key_at + 1].op, OP_CHECKSIG);
    let pushed: Vec<Vec<u8>> = chunks[data_from..data_from + n]
        .iter()
        .map(|c| c.data.clone().expect("a field push"))
        .collect();
    assert_eq!(pushed, expected, "the fields, the signature last");
});
