#![no_main]
//! BRC-77 signing through a wallet, `messages::sign_with_wallet` (#1069), on
//! arbitrary wallet answers. The door's outside input is the wallet's two
//! answers: the identity key's text and the signature's bytes. A wallet over
//! a fixed `ProtoWallet` answers them from the input.
//!
//! The input is a mode byte, a split byte and a body. The body's leading `k`
//! bytes (`k` the split byte modulo the body's length plus one), read as
//! UTF-8 with each bad sequence replaced, are the identity key's text, and
//! the rest the signature, unless the mode's bit 0 asks the `ProtoWallet`'s
//! own identity key or its bit 1 its own signature (bit 3 then XORs the
//! body's rest into that signature). Bit 2 names a fixed verifier.
//!
//! The assertion is that the door returns; that an `Ok` names the identity
//! key the wallet answered, compressed, and reads with `verify` as true (for
//! anyone, or for the verifier's key); and that a wallet answering honestly
//! for anyone is never refused.
use async_trait::async_trait;
use bsv_rs::messages::{sign_with_wallet, verify, SIGNED_VERSION};
use bsv_rs::primitives::{PrivateKey, PublicKey};
use bsv_rs::wallet::*;
use bsv_rs::Result;
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

/// The message the door signs.
const MESSAGE: &[u8] = b"fuzz_messages_sign_with_wallet";

/// Fixed test keys from constants, never a real key: the wallet's root and
/// the verifier.
fn keys() -> &'static [PrivateKey; 2] {
    static KEYS: OnceLock<[PrivateKey; 2]> = OnceLock::new();
    KEYS.get_or_init(|| [6u8, 7].map(|b| PrivateKey::from_bytes(&[b; 32]).expect("a fixed key")))
}

/// A `ProtoWallet` whose identity key and signature answers come from the
/// input as the mode says.
struct Answering {
    inner: ProtoWallet,
    identity: Option<String>,
    signature: Option<Vec<u8>>,
    xor: Option<Vec<u8>>,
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
                match &self.identity {
                    Some(text) => Ok(GetPublicKeyResult { public_key: text.clone() }),
                    None => WalletInterface::get_public_key(&self.inner, args, o).await,
                }
            }
            async fn create_signature(
                &self,
                args: CreateSignatureArgs,
                o: Option<&str>,
            ) -> Result<CreateSignatureResult> {
                if let Some(signature) = &self.signature {
                    return Ok(CreateSignatureResult { signature: signature.clone() });
                }
                let mut answer = WalletInterface::create_signature(&self.inner, args, o).await?;
                if let Some(xor) = &self.xor {
                    for (byte, x) in answer.signature.iter_mut().zip(xor) {
                        *byte ^= x;
                    }
                    answer.signature.extend(xor.iter().skip(answer.signature.len()));
                }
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
    let [mode, split, body @ ..] = data else {
        return;
    };
    let [root, recipient] = keys();
    let k = usize::from(*split) % (body.len() + 1);
    let (text, rest) = body.split_at(k);
    let wallet = Answering {
        inner: ProtoWallet::new(Some(root.clone())),
        identity: (mode & 1 == 0).then(|| String::from_utf8_lossy(text).into_owned()),
        signature: (mode & 2 == 0).then(|| rest.to_vec()),
        xor: (mode & 10 == 10).then(|| rest.to_vec()),
    };
    let verifier = (mode & 4 != 0).then(|| recipient.public_key());
    let result =
        futures::executor::block_on(sign_with_wallet(MESSAGE, &wallet, verifier.as_ref(), None));
    if mode & 15 == 3 {
        assert!(result.is_ok(), "an honest wallet signs: {result:?}");
    }
    let Ok(signed) = result else {
        return;
    };
    let identity = match &wallet.identity {
        Some(text) => PublicKey::from_hex(text).expect("an Ok read the identity text"),
        None => root.public_key(),
    };
    assert_eq!(&signed[..4], &SIGNED_VERSION);
    assert_eq!(&signed[4..37], &identity.to_compressed()[..]);
    match &verifier {
        None => assert_eq!(verify(MESSAGE, &signed, None).ok(), Some(true)),
        // A named-verifier result is returned as signed: it verifies when the
        // wallet answered its own key and signature.
        Some(_) if mode & 11 == 3 => {
            assert_eq!(verify(MESSAGE, &signed, Some(recipient)).ok(), Some(true))
        }
        Some(_) => {}
    }
});
