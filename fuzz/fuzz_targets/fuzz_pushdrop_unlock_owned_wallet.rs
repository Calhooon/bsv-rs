#![no_main]
//! PushDrop's owned-wallet unlock through `Transaction::sign`,
//! `PushDrop::unlock_with_owned_wallet` (#816), on arbitrary signature
//! answers. The door's outside input is the wallet's `createSignature`
//! answer, bytes the door reads as a DER signature before it writes the
//! unlocking script. A wallet over a fixed `ProtoWallet` answers those bytes
//! from the input and records each call.
//!
//! The input is a mode byte and a body. The body is the signature the wallet
//! answers, unless the mode's bit 3 asks the `ProtoWallet`'s own signature.
//! Bits 0 and 1 choose the outputs signed (all, none, single), bit 2 sets
//! `anyone_can_pay`, bit 4 chooses which of the two inputs carries the
//! template.
//!
//! The assertion is that `Transaction::sign` returns; that the synchronous
//! `ScriptTemplateUnlock::sign` refuses the template and asks the wallet
//! nothing; that `Transaction::sign` asks the wallet one signature and
//! answers `Ok` exactly when `Signature::from_der` reads the answer; that on
//! `Ok` the script is one push ending in the scope byte, the script the
//! borrowed door writes for the same answer; that on `Err` no
//! byte of the transaction moved; and that the template is still on its
//! input either way.
use async_trait::async_trait;
use bsv_rs::primitives::{PrivateKey, Signature};
use bsv_rs::script::template::{SignOutputs, SigningContext};
use bsv_rs::script::templates::PushDrop;
use bsv_rs::script::LockingScript;
use bsv_rs::transaction::{Transaction, TransactionInput, TransactionOutput, Txid};
use bsv_rs::wallet::*;
use bsv_rs::Result;
use libfuzzer_sys::fuzz_target;
use std::sync::{Arc, Mutex, OnceLock};

/// The amount of each spent output.
const SOURCE_SATOSHIS: u64 = 1000;

/// secp256k1's order, big-endian: an S at or past it is no field scalar.
const ORDER: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
    0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
];

/// A fixed test key from a constant, never a real key: the wallet's root.
fn root() -> &'static PrivateKey {
    static ROOT: OnceLock<PrivateKey> = OnceLock::new();
    ROOT.get_or_init(|| PrivateKey::from_bytes(&[9u8; 32]).expect("a fixed key"))
}

/// A `ProtoWallet` whose signature answer comes from the input, recording
/// the calls the door makes.
struct Answering {
    inner: ProtoWallet,
    signature: Option<Vec<u8>>,
    calls: Mutex<Vec<&'static str>>,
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
            async fn create_signature(
                &self,
                args: CreateSignatureArgs,
                o: Option<&str>,
            ) -> Result<CreateSignatureResult> {
                self.calls.lock().unwrap().push("create_signature");
                let mut answer = WalletInterface::create_signature(&self.inner, args, o).await?;
                if let Some(signature) = &self.signature {
                    answer.signature = signature.clone();
                }
                Ok(answer)
            }
        }
    };
}

forward! {
    (get_public_key, GetPublicKeyArgs, GetPublicKeyResult),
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

/// The locking script of each spent output: the door signs over it.
fn lock() -> LockingScript {
    LockingScript::from_hex(
        "2102aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaac",
    )
    .expect("a fixed script")
}

/// Two inputs, each holding its spent output, and two outputs.
fn transaction() -> Transaction {
    let mut tx = Transaction::new();
    for index in 0..2 {
        let mut input = TransactionInput::new(Txid::from_wire_bytes([7u8; 32]), index);
        input.set_source_output(TransactionOutput::new(SOURCE_SATOSHIS, lock()));
        tx.add_input(input).expect("an input");
    }
    for satoshis in [600, 700] {
        tx.add_output(TransactionOutput::new(satoshis, lock()))
            .expect("an output");
    }
    tx
}

fuzz_target!(|data: &[u8]| {
    let [mode, body @ ..] = data else {
        return;
    };
    let (sign_outputs, base) = match mode & 3 {
        1 => (SignOutputs::None, 2u8),
        2 => (SignOutputs::Single, 3),
        _ => (SignOutputs::All, 1),
    };
    let anyone_can_pay = mode & 4 != 0;
    let scope = base | 0x40 | if anyone_can_pay { 0x80 } else { 0 };
    let index = usize::from(mode & 16 != 0);
    let wallet = Arc::new(Answering {
        inner: ProtoWallet::new(Some(root().clone())),
        signature: (mode & 8 == 0).then(|| body.to_vec()),
        calls: Mutex::new(Vec::new()),
    });
    let protocol = || Protocol::new(SecurityLevel::Counterparty, "fuzz pushdrop");
    let template = PushDrop::unlock_with_owned_wallet(
        Arc::clone(&wallet),
        None,
        protocol(),
        "1",
        Counterparty::Anyone,
        sign_outputs,
        anyone_can_pay,
    );
    let mut tx = transaction();
    let before = tx.to_binary();
    let lock = lock();
    let context = || SigningContext::new(&before, index, SOURCE_SATOSHIS, lock.as_script());

    assert!(template.sign(&context()).is_err(), "the synchronous sign");
    assert!(wallet.calls.lock().unwrap().is_empty(), "asks nothing");

    tx.inputs_mut()[index].unlocking_script_template = Some(Box::new(template));
    let result = futures::executor::block_on(tx.sign());
    assert_eq!(*wallet.calls.lock().unwrap(), ["create_signature"]);
    let reads = match &wallet.signature {
        Some(answer) => Signature::from_der(answer).is_ok(),
        None => true,
    };
    assert_eq!(result.is_ok(), reads, "Ok exactly when the answer reads");
    let input = &tx.inputs()[index];
    assert!(input.unlocking_script_template.is_some(), "the template");
    if result.is_err() {
        assert_eq!(tx.to_binary(), before, "no byte moved");
        return;
    }
    let script = input
        .unlocking_script
        .as_ref()
        .expect("a script")
        .to_binary();
    let [length, pushed @ .., last] = script.as_slice() else {
        panic!("a script of {} bytes", script.len());
    };
    assert_eq!(usize::from(*length), pushed.len() + 1, "one push");
    // The door's estimate (`estimate_length`) is 73 bytes and holds every
    // answer whose S is below the curve's order: a high S is written in its
    // low form, at most 32 bytes, so the DER is at most 71. An S at or past
    // the order is written as given, with its sign byte; beside an R that
    // takes one too the DER is 72 bytes, the checksig 73 and the push 74,
    // the door's maximum.
    let past_the_estimate = wallet.signature.as_deref().is_some_and(|answer| {
        let read = Signature::from_der(answer).expect("the answer reads");
        read.r()[0] & 0x80 != 0 && *read.s() >= ORDER
    });
    assert!(script.len() <= 74, "a script of {} bytes", script.len());
    assert_eq!(
        script.len() == 74,
        past_the_estimate,
        "a script of {} bytes",
        script.len()
    );
    assert_eq!(*last, scope, "the scope byte");
    let borrowed = futures::executor::block_on(
        PushDrop::unlock_with_wallet(
            &*wallet,
            None,
            protocol(),
            "1",
            Counterparty::Anyone,
            sign_outputs,
            anyone_can_pay,
        )
        .sign(context()),
    )
    .expect("the borrowed door");
    assert_eq!(script, borrowed.to_binary(), "the borrowed door's script");
});
