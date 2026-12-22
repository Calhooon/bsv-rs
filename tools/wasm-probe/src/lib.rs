//! The size a Worker can reach (#96): one `cdylib` exporting a named list of `bsv-rs`'s public
//! doors, built per slice of `docs/wasm-budgets.json` with that slice's features.
//!
//! A release build with link-time optimization keeps only what an exported function reaches,
//! so this module's size is what a Worker that calls these doors links of the crate, where
//! the record's artifact (the library as a `cdylib` with dead code kept) bounds what a slice
//! can bring. The doors are the ones a Worker of each slice calls: a reader of the slice's
//! wire forms, its verifier, its signer. Each reads its input from one buffer the host fills
//! byte by byte (`probe_input_clear`, `probe_input_push`), so no door's work is a constant the
//! optimizer can fold away and no door takes a raw pointer.
//!
//! The list, by the feature that brings each door:
//!
//! - always (`primitives`): `probe_key_sign`
//! - `block`: `probe_block_header`
//! - `transaction`: `probe_script_parse`, `probe_transaction_parse`, `probe_transaction_verify`, `probe_beef_verify`,
//!   `probe_merkle_path_root`, `probe_input_verify`
//! - `wallet`: `probe_beef_read`, alone in the slice of a consumer that verifies nothing
//! - `signer` (`auth` and `overlay` turn it on): `probe_wallet_signature`, `probe_wallet_wire`
//! - `auth`: `probe_certificate_verify`, `probe_auth_nonce`, `probe_message_sign`
//! - `socketio`: `probe_socketio_decode`
//! - `overlay`: `probe_overlay_token`, `probe_overlay_lookup`
//!
//! `EXPORTS` holds the same list for the build test and the size script. Every door answers a
//! number: an input a door refuses is an answer of 0. Each door's body is a plain Rust function
//! of [`door`], which the exported `extern "C"` function calls: a panic that leaves an
//! `extern "C"` function aborts the process rather than unwinding, so the build test runs the
//! bodies under `catch_unwind` (that none panics on an empty or a junk input) and the exports
//! for their answers. No slice names the library's `http` feature, so the lookup door's resolver
//! refuses a question before any host is asked.

use std::cell::RefCell;

/// The doors this build exports, by the feature that brings each: `(feature, name)`.
pub const EXPORTS: &[(&str, &str)] = &[
    ("primitives", "probe_key_sign"),
    ("block", "probe_block_header"),
    ("transaction", "probe_script_parse"),
    ("transaction", "probe_transaction_parse"),
    ("transaction", "probe_transaction_verify"),
    ("transaction", "probe_beef_verify"),
    ("transaction", "probe_merkle_path_root"),
    ("transaction", "probe_input_verify"),
    ("wallet", "probe_beef_read"),
    ("signer", "probe_wallet_signature"),
    ("signer", "probe_wallet_wire"),
    ("auth", "probe_certificate_verify"),
    ("auth", "probe_auth_nonce"),
    ("auth", "probe_message_sign"),
    ("socketio", "probe_socketio_decode"),
    ("overlay", "probe_overlay_token"),
    ("overlay", "probe_overlay_lookup"),
];

thread_local! {
    static INPUT: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

/// Empties the input buffer.
#[no_mangle]
pub extern "C" fn probe_input_clear() {
    INPUT.with(|b| b.borrow_mut().clear());
}

/// Appends one byte (the low eight bits of `byte`) to the input buffer.
#[no_mangle]
pub extern "C" fn probe_input_push(byte: u32) {
    INPUT.with(|b| b.borrow_mut().push((byte & 0xff) as u8));
}

/// The doors' bodies, one plain function a door: the exports below call them, the build test
/// runs them under `catch_unwind`.
pub mod door {
    use super::INPUT;

    /// The input buffer's bytes, copied.
    fn input() -> Vec<u8> {
        INPUT.with(|b| b.borrow().clone())
    }

    /// Polls a future a bounded number of times with a waker that does nothing: the doors of this
    /// crate a probe drives over a local wallet answer without waiting, and a door that would wait
    /// on a host's answer is reached (its code linked) and left pending.
    #[cfg(feature = "transaction")]
    fn drive<F: std::future::Future>(future: F) -> Option<F::Output> {
        use std::task::{Context, Poll, Waker};
        let mut future = std::pin::pin!(future);
        let mut cx = Context::from_waker(Waker::noop());
        for _ in 0..64 {
            if let Poll::Ready(out) = future.as_mut().poll(&mut cx) {
                return Some(out);
            }
        }
        None
    }

    fn answer(ok: bool) -> u32 {
        u32::from(ok)
    }

    /// The 32 bytes a signing door signs: the input's SHA-256.
    fn digest() -> [u8; 32] {
        bsv_rs::primitives::sha256(&input())
    }

    /// A private key from the input's digest, or the key 1 where the digest is no key.
    fn key() -> bsv_rs::primitives::PrivateKey {
        let mut one = [0u8; 32];
        one[31] = 1;
        bsv_rs::primitives::PrivateKey::from_bytes(&digest())
            .or_else(|_| bsv_rs::primitives::PrivateKey::from_bytes(&one))
            .unwrap_or_else(|_| bsv_rs::primitives::PrivateKey::random())
    }

    /// Parses the input as a script and answers its chunk count.
    #[cfg(feature = "transaction")]
    pub fn script_parse() -> u32 {
        bsv_rs::script::Script::from_binary(&input())
            .map(|s| s.chunks().len() as u32)
            .unwrap_or(0)
    }

    /// Signs the input's digest with a key derived from it and verifies the signature.
    pub fn key_sign() -> u32 {
        let key = key();
        let hash = digest();
        match key.sign(&hash) {
            Ok(sig) => answer(key.public_key().verify(&hash, &sig)),
            Err(_) => 0,
        }
    }

    /// Reads the input as an 80-byte block header and answers the length of its id's text.
    #[cfg(feature = "block")]
    pub fn block_header() -> u32 {
        bsv_rs::block::BlockHeader::from_binary(&input())
            .map(|h| h.id().len() as u32)
            .unwrap_or(0)
    }

    /// Reads the input as a transaction and answers 1 when its bytes write back the same.
    #[cfg(feature = "transaction")]
    pub fn transaction_parse() -> u32 {
        let bytes = input();
        match bsv_rs::transaction::Transaction::from_binary(&bytes) {
            Ok(tx) => answer(tx.to_binary() == bytes && !tx.id().is_empty()),
            Err(_) => 0,
        }
    }

    /// Reads the input as a BEEF and verifies its subject with `Transaction::verify` against a
    /// tracker that knows the roots the BEEF's own proofs compute, its tip 100 blocks past the
    /// highest of them (so a proof at offset 0 is deep enough): the proofs, the scripts and the
    /// amounts of the BEEF are judged, its roots taken as the chain's.
    #[cfg(feature = "transaction")]
    pub fn transaction_verify() -> u32 {
        let bytes = input();
        let Ok(beef) = bsv_rs::transaction::Beef::from_binary(&bytes) else {
            return 0;
        };
        let Ok(tx) = bsv_rs::transaction::Transaction::from_beef(&bytes, None) else {
            return 0;
        };
        let mut tracker = bsv_rs::transaction::MockChainTracker::new(0);
        for bump in beef.bumps() {
            if let Ok(root) = bump.compute_root(None) {
                tracker.add_root(bump.block_height, root.to_string());
                tracker.height = tracker.height.max(bump.block_height.saturating_add(100));
            }
        }
        match drive(tx.verify(&tracker, None, None)) {
            Some(Ok(valid)) => answer(valid),
            _ => 0,
        }
    }

    /// Reads the input as a BEEF and answers its structural verdict.
    #[cfg(feature = "transaction")]
    pub fn beef_verify() -> u32 {
        match bsv_rs::transaction::Beef::from_binary(&input()) {
            Ok(mut beef) => answer(beef.verify_valid(false).valid),
            Err(_) => 0,
        }
    }

    /// Reads the input as a BUMP and answers 1 when its root computes.
    #[cfg(feature = "transaction")]
    pub fn merkle_path_root() -> u32 {
        match bsv_rs::transaction::MerklePath::from_binary(&input()) {
            Ok(path) => answer(path.compute_root(None).is_ok()),
            Err(_) => 0,
        }
    }

    /// Judges input 0 of the transaction the input holds against an `OP_TRUE` locking script in
    /// the default mode (the one-input door, the interpreter whole).
    #[cfg(feature = "transaction")]
    pub fn input_verify() -> u32 {
        use bsv_rs::transaction::{verify_input, InputRules};
        answer(verify_input(&[0x51], 1, &input(), 0, &InputRules::reference_default()).is_ok())
    }

    /// Reads the input as a BEEF by both whole readers, `Beef::from_binary` and
    /// `Transaction::from_beef`, and verifies nothing: the BEEF's entries and its subject's
    /// outputs, counted together.
    #[cfg(feature = "wallet")]
    pub fn beef_read() -> u32 {
        let bytes = input();
        let Ok(beef) = bsv_rs::transaction::Beef::from_binary(&bytes) else {
            return 0;
        };
        match bsv_rs::transaction::Transaction::from_beef(&bytes, None) {
            Ok(tx) => (beef.txs().len() + tx.outputs().len()) as u32,
            Err(_) => 0,
        }
    }

    /// Asks a `ProtoWallet` for a signature over the input and verifies it, through the wallet
    /// interface.
    #[cfg(feature = "signer")]
    pub fn wallet_signature() -> u32 {
        use bsv_rs::wallet::{
            Counterparty, CreateSignatureArgs, ProtoWallet, Protocol, SecurityLevel,
            VerifySignatureArgs, WalletInterface,
        };
        let wallet = ProtoWallet::new(Some(key()));
        let protocol = Protocol::new(SecurityLevel::App, "probe signing");
        let data = input();
        let created = drive(WalletInterface::create_signature(
            &wallet,
            CreateSignatureArgs {
                data: Some(data.clone()),
                protocol_id: protocol.clone(),
                key_id: "1".to_string(),
                counterparty: Some(Counterparty::Self_),
                ..Default::default()
            },
            None,
        ));
        let Some(Ok(created)) = created else {
            return 0;
        };
        let verified = drive(WalletInterface::verify_signature(
            &wallet,
            VerifySignatureArgs {
                data: Some(data),
                signature: created.signature,
                protocol_id: protocol,
                key_id: "1".to_string(),
                counterparty: Some(Counterparty::Self_),
                for_self: Some(true),
                ..Default::default()
            },
            None,
        ));
        answer(matches!(verified, Some(Ok(ref v)) if v.valid))
    }

    /// Hands the input to a wallet wire processor over a `ProtoWallet` and answers the length of
    /// its result frame.
    #[cfg(feature = "signer")]
    pub fn wallet_wire() -> u32 {
        use bsv_rs::wallet::{wire::WalletWireProcessor, ProtoWallet};
        let processor = WalletWireProcessor::new(ProtoWallet::new(Some(key())));
        match drive(processor.process_message(&input())) {
            Some(Ok(frame)) => frame.len() as u32,
            _ => 0,
        }
    }

    /// Reads the input as a certificate and answers its signature's verdict.
    #[cfg(feature = "auth")]
    pub fn certificate_verify() -> u32 {
        match bsv_rs::auth::Certificate::from_binary(&input()) {
            Ok(cert) => answer(cert.verify().unwrap_or(false)),
            Err(_) => 0,
        }
    }

    /// Makes a session nonce with a `ProtoWallet` and verifies it, then verifies the input read
    /// as a nonce.
    #[cfg(feature = "auth")]
    pub fn auth_nonce() -> u32 {
        use bsv_rs::auth::utils::{create_nonce, verify_nonce};
        let wallet = bsv_rs::wallet::ProtoWallet::new(Some(key()));
        let Some(Ok(nonce)) = drive(create_nonce(&wallet, None, None)) else {
            return 0;
        };
        let own = matches!(
            drive(verify_nonce(&nonce, &wallet, None, None)),
            Some(Ok(true))
        );
        let text = String::from_utf8_lossy(&input()).into_owned();
        let theirs = matches!(
            drive(verify_nonce(&text, &wallet, None, None)),
            Some(Ok(true))
        );
        answer(own) + answer(theirs)
    }

    /// Signs the input as a BRC-77 message and encrypts it as a BRC-78 message, then reads both
    /// back.
    #[cfg(feature = "auth")]
    pub fn message_sign() -> u32 {
        use bsv_rs::messages::{decrypt, encrypt, sign, verify};
        let message = input();
        let sender = key();
        let recipient = bsv_rs::primitives::PrivateKey::random();
        let signed = sign(&message, &sender, None)
            .ok()
            .and_then(|sig| verify(&message, &sig, None).ok())
            .unwrap_or(false);
        let sealed = encrypt(&message, &sender, &recipient.public_key())
            .ok()
            .and_then(|c| decrypt(&c, &recipient).ok())
            .is_some_and(|plain| plain == message);
        answer(signed) + answer(sealed)
    }

    /// Reads the input as a Socket.IO packet's text and answers the length of its namespace.
    #[cfg(feature = "socketio")]
    pub fn socketio_decode() -> u32 {
        use bsv_rs::auth::transports::socketio::codec::{EngineIoPacket, SocketIoPacket};
        let text = String::from_utf8_lossy(&input()).into_owned();
        let engine = answer(EngineIoPacket::decode(&text).is_ok());
        match SocketIoPacket::decode(&text) {
            Ok(packet) => engine + packet.nsp().len() as u32,
            Err(_) => engine,
        }
    }

    /// Reads the input as a locking script and answers 1 when it is a valid overlay
    /// advertisement.
    #[cfg(feature = "overlay")]
    pub fn overlay_token() -> u32 {
        let Ok(script) = bsv_rs::script::LockingScript::from_binary(&input()) else {
            return 0;
        };
        answer(bsv_rs::overlay::decode_and_verify_overlay_admin_token(&script, None).is_ok())
    }

    /// Builds a lookup resolver and a topic broadcaster with their defaults and asks the resolver
    /// the input as a question's text: 1 for the broadcaster built, and 2 for a question
    /// answered or 1 for one refused (the probe has no `http` feature, so the resolver's
    /// facilitator refuses before any host is asked); 0 while the question is still pending.
    /// An empty input is no question: it answers 0 before anything is built or asked.
    #[cfg(feature = "overlay")]
    pub fn overlay_lookup() -> u32 {
        let text = input();
        if text.is_empty() {
            return 0;
        }
        use bsv_rs::overlay::{
            LookupQuestion, LookupResolver, LookupResolverConfig, TopicBroadcaster,
            TopicBroadcasterConfig,
        };
        let Ok(resolver) = LookupResolver::new(LookupResolverConfig::default()) else {
            return 0;
        };
        let broadcaster = answer(
            TopicBroadcaster::new(
                vec!["tm_probe".to_string()],
                TopicBroadcasterConfig::default(),
            )
            .is_ok(),
        );
        let query = serde_json::Value::String(String::from_utf8_lossy(&text).into_owned());
        let question = LookupQuestion::new("ls_probe", query);
        let answered = match drive(resolver.query(&question, Some(1))) {
            Some(Ok(_)) => 2,
            Some(Err(_)) => 1,
            None => 0,
        };
        broadcaster + answered
    }
}

/// One exported door: an `extern "C"` function of no argument that answers its body's number.
macro_rules! export {
    ($(#[$attr:meta])* $name:ident => $body:path) => {
        $(#[$attr])*
        #[no_mangle]
        pub extern "C" fn $name() -> u32 {
            $body()
        }
    };
}

export!(
    /// [`door::key_sign`], exported.
    probe_key_sign => door::key_sign
);

export!(
    /// [`door::block_header`], exported.
    #[cfg(feature = "block")]
    probe_block_header => door::block_header
);

export!(
    /// [`door::script_parse`], exported.
    #[cfg(feature = "transaction")]
    probe_script_parse => door::script_parse
);

export!(
    /// [`door::transaction_parse`], exported.
    #[cfg(feature = "transaction")]
    probe_transaction_parse => door::transaction_parse
);

export!(
    /// [`door::transaction_verify`], exported.
    #[cfg(feature = "transaction")]
    probe_transaction_verify => door::transaction_verify
);

export!(
    /// [`door::beef_verify`], exported.
    #[cfg(feature = "transaction")]
    probe_beef_verify => door::beef_verify
);

export!(
    /// [`door::merkle_path_root`], exported.
    #[cfg(feature = "transaction")]
    probe_merkle_path_root => door::merkle_path_root
);

export!(
    /// [`door::input_verify`], exported.
    #[cfg(feature = "transaction")]
    probe_input_verify => door::input_verify
);

export!(
    /// [`door::beef_read`], exported.
    #[cfg(feature = "wallet")]
    probe_beef_read => door::beef_read
);

export!(
    /// [`door::wallet_signature`], exported.
    #[cfg(feature = "signer")]
    probe_wallet_signature => door::wallet_signature
);

export!(
    /// [`door::wallet_wire`], exported.
    #[cfg(feature = "signer")]
    probe_wallet_wire => door::wallet_wire
);

export!(
    /// [`door::certificate_verify`], exported.
    #[cfg(feature = "auth")]
    probe_certificate_verify => door::certificate_verify
);

export!(
    /// [`door::auth_nonce`], exported.
    #[cfg(feature = "auth")]
    probe_auth_nonce => door::auth_nonce
);

export!(
    /// [`door::message_sign`], exported.
    #[cfg(feature = "auth")]
    probe_message_sign => door::message_sign
);

export!(
    /// [`door::socketio_decode`], exported.
    #[cfg(feature = "socketio")]
    probe_socketio_decode => door::socketio_decode
);

export!(
    /// [`door::overlay_token`], exported.
    #[cfg(feature = "overlay")]
    probe_overlay_token => door::overlay_token
);

export!(
    /// [`door::overlay_lookup`], exported.
    #[cfg(feature = "overlay")]
    probe_overlay_lookup => door::overlay_lookup
);
