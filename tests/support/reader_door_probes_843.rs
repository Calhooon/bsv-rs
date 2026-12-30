//! The probes of `arch_reader_doors_framing_843.rs`: one per door classed `Probed`.
//!
//! Each probe gives its door an input this crate's own writer made (a literal is read
//! once and written back before it is used, so the bytes probed are the writer's) and
//! the same input with one more byte or character, and answers `(read the exact input,
//! read the longer one)`. A whole door answers `(true, false)`.

use std::str::FromStr;

use bsv_rs::auth::Certificate;
use bsv_rs::block::{BlockHeader, ChainWork};
use bsv_rs::compat::bip32::{ExtendedKey, Network};
use bsv_rs::compat::{Language, Mnemonic};
use bsv_rs::primitives::bsv::sighash::{compute_sighash_from_raw, parse_transaction};
use bsv_rs::primitives::bsv::tx_signature::TransactionSignature;
use bsv_rs::primitives::p256::{P256PrivateKey, P256PublicKey, P256Signature};
use bsv_rs::primitives::{
    from_base58_check, to_base58_check, to_hex, BigNumber, PrivateKey, PublicKey, Signature,
    SymmetricKey,
};
use bsv_rs::script::Address;
use bsv_rs::transaction::beef_stream::{Cursor, Hash32, Headers, StreamVerifier};
use bsv_rs::transaction::{
    Beef, BeefLinkBudget, BeefLinkLimits, BeefParseBudget, BeefTx, InputRules, MerkleHash,
    MerklePath, MerklePathLeaf, SpendingTransaction, SpendingTransactionRef, Transaction, Txid,
};
use bsv_rs::wallet::{Counterparty, Outpoint};

type Outcome = (&'static str, &'static str, bool, bool);

/// A one-input, one-output transaction, as this crate's writer writes it.
fn transaction() -> Transaction {
    let literal = format!(
        "0100000001{}00000000015100000000010100000000000000015100000000",
        "11".repeat(32)
    );
    let tx = Transaction::from_hex(&literal).expect("the literal transaction");
    assert_eq!(tx.to_hex(), literal, "the writer writes the literal back");
    tx
}

/// The same spend in the extended format, as this crate's writer writes it.
fn extended() -> Vec<u8> {
    let literal = format!(
        "010000000000000000ef01{}00000000015100000000{}0151010100000000000000015100000000",
        "11".repeat(32),
        "0200000000000000"
    );
    let tx = Transaction::from_hex_ef(&literal).expect("the literal EF transaction");
    let written = tx.to_ef().expect("the EF writer");
    assert_eq!(
        to_hex(&written),
        literal,
        "the EF writer writes the literal back"
    );
    written
}

/// A BEEF holding the transaction alone, unproven.
fn beef() -> (Vec<u8>, Txid) {
    let tx = transaction();
    let mut beef = Beef::new();
    beef.merge_raw_tx(tx.to_binary(), None)
        .expect("one raw transaction");
    (
        beef.to_binary().expect("the BEEF writer"),
        tx.id().parse().expect("a txid"),
    )
}

fn atomic_beef() -> Vec<u8> {
    let tx = transaction();
    let mut beef = Beef::new();
    beef.merge_raw_tx(tx.to_binary(), None)
        .expect("one raw transaction");
    beef.to_binary_atomic(tx.id().parse().expect("a txid"))
        .expect("the atomic writer")
}

fn merkle_path() -> MerklePath {
    let txid = transaction().txid();
    MerklePath::new(
        800_000,
        vec![vec![
            MerklePathLeaf::new_txid(0, txid),
            MerklePathLeaf::new(1, "22".repeat(32).parse().expect("a hash")),
        ]],
    )
    .expect("a two-leaf path")
}

struct AnyRoot;
impl Headers for AnyRoot {
    fn carries(&self, _height: u64, _root: &Hash32) -> bool {
        true
    }
}

fn key() -> PrivateKey {
    PrivateKey::from_hex(&format!("{}07", "00".repeat(31))).expect("the scalar 7")
}

fn more(bytes: &[u8]) -> Vec<u8> {
    let mut longer = bytes.to_vec();
    longer.push(0);
    longer
}

/// A byte door: the writer's bytes, then the same with a zero byte after them.
fn bytes(
    file: &'static str,
    name: &'static str,
    exact: &[u8],
    read: impl Fn(&[u8]) -> bool,
) -> Outcome {
    (file, name, read(exact), read(&more(exact)))
}

/// A text door: the writer's text, then the same with `extra` after it.
fn text(
    file: &'static str,
    name: &'static str,
    exact: &str,
    extra: &str,
    read: impl Fn(&str) -> bool,
) -> Outcome {
    (file, name, read(exact), read(&format!("{exact}{extra}")))
}

/// A getPublicKey request frame for the identity key, as this crate's transceiver writes
/// it (the frame is captured on its way to a processor over a `ProtoWallet`).
fn wallet_request_frame() -> Vec<u8> {
    use bsv_rs::wallet::wire::{WalletWire, WalletWireProcessor, WalletWireTransceiver};
    use bsv_rs::wallet::{GetPublicKeyArgs, ProtoWallet};
    use std::sync::Mutex;

    struct Capture {
        processor: WalletWireProcessor<ProtoWallet>,
        frames: Mutex<Vec<Vec<u8>>>,
    }

    #[async_trait::async_trait]
    impl WalletWire for Capture {
        async fn transmit_to_wallet(&self, message: &[u8]) -> bsv_rs::Result<Vec<u8>> {
            self.frames.lock().unwrap().push(message.to_vec());
            self.processor.process_message(message).await
        }
    }

    let client = WalletWireTransceiver::new(Capture {
        processor: WalletWireProcessor::new(ProtoWallet::new(Some(key()))),
        frames: Mutex::default(),
    });
    let args = GetPublicKeyArgs {
        identity_key: true,
        ..Default::default()
    };
    futures::executor::block_on(client.get_public_key(args, None))
        .expect("the processor answers the transceiver's own frame");
    let frames = client.wire().frames.lock().unwrap().clone();
    assert_eq!(frames.len(), 1, "one frame written");
    frames[0].clone()
}

/// Whether the processor answers `frame` with a success frame (its error byte 0).
fn wallet_reads(frame: &[u8]) -> bool {
    use bsv_rs::wallet::wire::WalletWireProcessor;
    use bsv_rs::wallet::ProtoWallet;
    let processor = WalletWireProcessor::new(ProtoWallet::new(Some(key())));
    futures::executor::block_on(processor.process_message(frame))
        .is_ok_and(|answer| answer.first() == Some(&0))
}

pub(crate) fn run() -> Vec<Outcome> {
    let key = key();
    let public = key.public_key();
    let digest = [7u8; 32];
    let signature = key.sign(&digest).expect("a signature");
    let tx = transaction();
    let tx_bytes = tx.to_binary();
    let ef = extended();
    let (beef, txid) = beef();
    let atomic = atomic_beef();
    let path = merkle_path();
    let path_bytes = path.to_binary().expect("the BUMP writer");
    let p256 =
        P256PrivateKey::from_hex(&format!("{}09", "00".repeat(31))).expect("the P-256 scalar 9");
    let p256_signature = p256.sign(b"framing");
    let header = BlockHeader::from_binary(&[0u8; 80]).expect("eighty bytes are a header");
    let work = ChainWork::from_bits(0x1d00_ffff);
    let master = ExtendedKey::new_master(&[9u8; 32], Network::Mainnet).expect("a master key");
    let mnemonic = Mnemonic::from_entropy(&[0u8; 16]).expect("twelve words");
    let address = Address::new_from_public_key_hash(&[3u8; 20], true).expect("an address");
    let mut certificate = Certificate::new([1u8; 32], [2u8; 32], public.clone(), public.clone());
    certificate.sign(&key).expect("a signed certificate");
    let outpoint = Outpoint::new(txid, 0).to_string();
    let limits = BeefLinkLimits::unbounded();
    let budget = BeefLinkBudget::unbounded();
    let pbudget = BeefParseBudget::unbounded();
    let cursor = StreamVerifier::new(&beef[..], AnyRoot, None)
        .cursor()
        .to_binary();
    let point = bsv_rs::primitives::bsv::polynomial::PointInFiniteField::new(
        BigNumber::from_u64(1),
        BigNumber::from_u64(2),
    );
    let event = bsv_rs::auth::transports::socketio::codec::SocketIoPacket::Event {
        nsp: "/".to_string(),
        ack_id: None,
        data: vec![serde_json::json!("event"), serde_json::json!(1)],
    }
    .encode();
    let response = {
        // request id, status 200, no header, the body `ok` under its length
        let mut payload = vec![5u8; 32];
        payload.extend_from_slice(&[200, 0, 2, b'o', b'k']);
        payload
    };

    vec![
        bytes(
            "auth/certificates/certificate.rs",
            "Certificate::from_binary",
            &certificate.to_binary(true).expect("the certificate writer"),
            |b| Certificate::from_binary(b).is_ok(),
        ),
        bytes(
            "auth/clients/response.rs",
            "Response::from_authenticated_payload",
            &response,
            |b| {
                matches!(
                    bsv_rs::auth::clients::Response::from_authenticated_payload(
                        b, &[5u8; 32], "sender", 1024
                    ),
                    Ok(Some(_))
                )
            },
        ),
        bytes(
            "auth/utils/payment_transport_reader.rs",
            "parse_multipart_payment",
            &bsv_rs::auth::build_multipart_payment(
                "{}",
                Some((b"payload", "text/plain")),
                1 << 20,
                "b",
            )
            .unwrap()
            .1,
            |b| {
                matches!(
                    bsv_rs::auth::parse_multipart_payment(
                        b,
                        "multipart/form-data; boundary=b",
                        1 << 20,
                        1 << 20
                    ),
                    Ok(Some(_))
                )
            },
        ),
        text(
            "auth/transports/socketio/codec.rs",
            "SocketIoPacket::decode",
            &event,
            "x",
            |t| bsv_rs::auth::transports::socketio::codec::SocketIoPacket::decode(t).is_ok(),
        ),
        text(
            "auth/transports/socketio/codec.rs",
            "decode_event_args_text",
            &event,
            "x",
            |t| bsv_rs::auth::transports::socketio::codec::decode_event_args_text(t).is_ok(),
        ),
        bytes(
            "auth/transports/socketio/mod.rs",
            "parse_app_event_payload",
            &bsv_rs::auth::transports::socketio::build_envelope_payload(
                "named",
                &serde_json::json!(1),
            ),
            // a refusal here is the empty event: the door has no error to give
            |b| bsv_rs::auth::transports::socketio::parse_app_event_payload(b).0 == "named",
        ),
        bytes(
            "block/header.rs",
            "BlockHeader::from_binary",
            &header.to_binary(),
            |b| BlockHeader::from_binary(b).is_ok(),
        ),
        text(
            "block/header.rs",
            "BlockHeader::from_hex",
            &header.to_hex(),
            "00",
            |t| BlockHeader::from_hex(t).is_ok(),
        ),
        text(
            "block/work.rs",
            "ChainWork::from_hex",
            &work.to_hex(),
            "00",
            |t| ChainWork::from_hex(t).is_ok(),
        ),
        text(
            "compat/bip32.rs",
            "ExtendedKey::from_string",
            &master.to_string(),
            "1",
            |t| ExtendedKey::from_string(t).is_ok(),
        ),
        bytes(
            "compat/bip39/mnemonic.rs",
            "Mnemonic::from_binary",
            &mnemonic.to_binary(),
            |b| Mnemonic::from_binary(b).is_ok(),
        ),
        text(
            "compat/bip39/mnemonic.rs",
            "Mnemonic::from_phrase",
            &mnemonic.phrase(),
            " abandon",
            |t| Mnemonic::from_phrase(t).is_ok(),
        ),
        text(
            "compat/bip39/mnemonic.rs",
            "Mnemonic::from_phrase_with_language",
            &mnemonic.phrase(),
            " abandon",
            |t| Mnemonic::from_phrase_with_language(t, Language::English).is_ok(),
        ),
        text(
            "primitives/bsv/polynomial.rs",
            "PointInFiniteField::from_string",
            &point.to_point_string(),
            ".1",
            |t| bsv_rs::primitives::bsv::polynomial::PointInFiniteField::from_string(t).is_ok(),
        ),
        bytes(
            "primitives/bsv/sighash.rs",
            "parse_transaction",
            &tx_bytes,
            |b| parse_transaction(b).is_ok(),
        ),
        bytes(
            "primitives/bsv/sighash.rs",
            "compute_sighash_from_raw",
            &tx_bytes,
            |b| compute_sighash_from_raw(b, 0, &[0x51], 1, 0x41).is_ok(),
        ),
        bytes(
            "primitives/bsv/tx_signature.rs",
            "TransactionSignature::from_checksig_format",
            &TransactionSignature::new(signature.clone(), 0x41).to_checksig_format(),
            |b| TransactionSignature::from_checksig_format(b).is_ok(),
        ),
        bytes(
            "primitives/ec/private_key.rs",
            "PrivateKey::from_bytes",
            &key.to_bytes(),
            |b| PrivateKey::from_bytes(b).is_ok(),
        ),
        text(
            "primitives/ec/private_key.rs",
            "PrivateKey::from_hex",
            &key.to_hex(),
            "00",
            |t| PrivateKey::from_hex(t).is_ok(),
        ),
        text(
            "primitives/ec/private_key.rs",
            "PrivateKey::from_wif",
            &key.to_wif(),
            "1",
            |t| PrivateKey::from_wif(t).is_ok(),
        ),
        bytes(
            "primitives/ec/public_key.rs",
            "PublicKey::from_bytes",
            &public.to_compressed(),
            |b| PublicKey::from_bytes(b).is_ok(),
        ),
        text(
            "primitives/ec/public_key.rs",
            "PublicKey::from_hex",
            &public.to_hex(),
            "00",
            |t| PublicKey::from_hex(t).is_ok(),
        ),
        bytes(
            "primitives/ec/signature.rs",
            "Signature::from_compact_slice",
            &signature.to_compact(),
            |b| Signature::from_compact_slice(b).is_ok(),
        ),
        bytes(
            "primitives/ec/signature.rs",
            "Signature::from_der",
            &signature.to_der(),
            |b| Signature::from_der(b).is_ok(),
        ),
        text(
            "primitives/encoding.rs",
            "from_base58_check",
            &to_base58_check(&[3u8; 20], &[0]),
            "1",
            |t| from_base58_check(t).is_ok(),
        ),
        text(
            "primitives/encoding.rs",
            "from_base58_check_with_prefix_length",
            &to_base58_check(&[3u8; 20], &[0, 1]),
            "1",
            |t| bsv_rs::primitives::encoding::from_base58_check_with_prefix_length(t, 2).is_ok(),
        ),
        bytes(
            "primitives/p256.rs",
            "P256PrivateKey::from_bytes",
            &p256.to_bytes(),
            |b| P256PrivateKey::from_bytes(b).is_ok(),
        ),
        text(
            "primitives/p256.rs",
            "P256PrivateKey::from_hex",
            &p256.to_hex(),
            "00",
            |t| P256PrivateKey::from_hex(t).is_ok(),
        ),
        bytes(
            "primitives/p256.rs",
            "P256PublicKey::from_bytes",
            &p256.public_key().to_compressed(),
            |b| P256PublicKey::from_bytes(b).is_ok(),
        ),
        text(
            "primitives/p256.rs",
            "P256PublicKey::from_hex",
            &p256.public_key().to_hex(),
            "00",
            |t| P256PublicKey::from_hex(t).is_ok(),
        ),
        bytes(
            "primitives/p256.rs",
            "P256Signature::from_compact_slice",
            &p256_signature.to_compact(),
            |b| P256Signature::from_compact_slice(b).is_ok(),
        ),
        bytes(
            "primitives/p256.rs",
            "P256Signature::from_der",
            &p256_signature.to_der(),
            |b| P256Signature::from_der(b).is_ok(),
        ),
        // a shorter key is padded by rule; the longest is 32 bytes, and one more is refused
        bytes(
            "primitives/symmetric.rs",
            "SymmetricKey::from_bytes",
            &[4u8; 32],
            |b| SymmetricKey::from_bytes(b).is_ok(),
        ),
        text(
            "primitives/u256.rs",
            "U256::from_hex",
            &bsv_rs::primitives::U256::from_be_bytes([8u8; 32]).to_hex(),
            "00",
            |t| bsv_rs::primitives::U256::from_hex(t).is_ok(),
        ),
        bytes(
            "script/address.rs",
            "Address::new_from_public_key_hash",
            &[3u8; 20],
            |b| Address::new_from_public_key_hash(b, true).is_ok(),
        ),
        text(
            "script/address.rs",
            "Address::new_from_string",
            &address.to_string(),
            "1",
            |t| Address::new_from_string(t).is_ok(),
        ),
        text(
            "script/address.rs",
            "impl FromStr for Address",
            &address.to_string(),
            "1",
            |t| Address::from_str(t).is_ok(),
        ),
        text(
            "script/bip276.rs",
            "decode_bip276",
            &bsv_rs::script::bip276::encode_bip276(1, 1, &[0x51]),
            "00",
            |t| bsv_rs::script::bip276::decode_bip276(t).is_ok(),
        ),
        bytes(
            "transaction/beef/inherent.rs",
            "Beef::from_binary",
            &beef,
            |b| Beef::from_binary(b).is_ok(),
        ),
        text(
            "transaction/beef/inherent.rs",
            "Beef::from_hex",
            &to_hex(&beef),
            "00",
            |t| Beef::from_hex(t).is_ok(),
        ),
        bytes(
            "transaction/beef/link.rs",
            "Transaction::from_beef_with_budget",
            &beef,
            |b| Transaction::from_beef_with_budget(b, Some(txid), &budget).is_ok(),
        ),
        bytes(
            "transaction/beef/parse_budget.rs",
            "Beef::from_binary_with_parse_budget",
            &beef,
            |b| Beef::from_binary_with_parse_budget(b, &pbudget).is_ok(),
        ),
        bytes(
            "transaction/beef/parse_budget.rs",
            "MerklePath::from_binary_with_parse_budget",
            &path_bytes,
            |b| MerklePath::from_binary_with_parse_budget(b, &pbudget).is_ok(),
        ),
        bytes(
            "transaction/beef/parse_budget.rs",
            "Transaction::from_atomic_beef_with_parse_budget",
            &atomic,
            |b| Transaction::from_atomic_beef_with_parse_budget(b, &pbudget).is_ok(),
        ),
        bytes(
            "transaction/beef/parse_budget.rs",
            "Transaction::from_beef_subject_with_budget",
            &beef,
            |b| Transaction::from_beef_subject_with_budget(b, Some(txid), &pbudget).is_ok(),
        ),
        bytes(
            "transaction/beef/parse_budget.rs",
            "Transaction::from_beef_with_parse_budget",
            &beef,
            |b| Transaction::from_beef_with_parse_budget(b, Some(txid), &pbudget).is_ok(),
        ),
        bytes(
            "transaction/beef/parse_budget.rs",
            "Transaction::from_beef_with_limits_and_parse_budget",
            &beef,
            |b| {
                Transaction::from_beef_with_limits_and_parse_budget(
                    b,
                    Some(txid),
                    &limits,
                    &pbudget,
                )
                .is_ok()
            },
        ),
        bytes(
            "transaction/beef/parse_budget.rs",
            "Transaction::from_binary_with_parse_budget",
            &tx_bytes,
            |b| Transaction::from_binary_with_parse_budget(b, &pbudget).is_ok(),
        ),
        bytes(
            "transaction/beef_stream/cursor.rs",
            "Cursor::from_binary",
            &cursor,
            |b| Cursor::from_binary(b).is_ok(),
        ),
        bytes(
            "transaction/beef_tx.rs",
            "BeefTx::from_raw_tx",
            &tx_bytes,
            |b| BeefTx::from_raw_tx(b.to_vec(), None).is_ok(),
        ),
        text(
            "transaction/merkle_node.rs",
            "MerkleHash::from_hex",
            &txid.to_string(),
            "00",
            |t| MerkleHash::from_hex(t).is_ok(),
        ),
        text(
            "transaction/merkle_node.rs",
            "impl FromStr for MerkleHash",
            &txid.to_string(),
            "00",
            |t| MerkleHash::from_str(t).is_ok(),
        ),
        bytes(
            "transaction/merkle_path.rs",
            "MerklePath::from_binary",
            &path_bytes,
            |b| MerklePath::from_binary(b).is_ok(),
        ),
        text(
            "transaction/merkle_path.rs",
            "MerklePath::from_hex",
            &to_hex(&path_bytes),
            "00",
            |t| MerklePath::from_hex(t).is_ok(),
        ),
        bytes(
            "transaction/spending.rs",
            "SpendingTransaction::from_bytes",
            &tx_bytes,
            |b| SpendingTransaction::from_bytes(b).is_ok(),
        ),
        bytes(
            "transaction/spending_ref.rs",
            "SpendingTransactionRef::from_bytes",
            &tx_bytes,
            |b| SpendingTransactionRef::from_bytes(b).is_ok(),
        ),
        bytes("transaction/spending.rs", "verify_input", &tx_bytes, |b| {
            // a verdict of either kind is a read; the bytes' refusal is its own arm
            !matches!(
                bsv_rs::transaction::verify_input(
                    &[0x51],
                    1,
                    b,
                    0,
                    &InputRules::reference_default()
                ),
                Err(bsv_rs::transaction::InputRefusal::Transaction(_))
            )
        }),
        bytes(
            "transaction/transaction/beef_doors.rs",
            "Transaction::from_atomic_beef",
            &atomic,
            |b| Transaction::from_atomic_beef(b).is_ok(),
        ),
        bytes(
            "transaction/transaction/beef_doors.rs",
            "Transaction::from_atomic_beef_with_limits",
            &atomic,
            |b| Transaction::from_atomic_beef_with_limits(b, &limits).is_ok(),
        ),
        bytes(
            "transaction/transaction/beef_doors.rs",
            "Transaction::from_beef",
            &beef,
            |b| Transaction::from_beef(b, Some(txid)).is_ok(),
        ),
        bytes(
            "transaction/transaction/beef_doors.rs",
            "Transaction::from_beef_subject",
            &beef,
            |b| Transaction::from_beef_subject(b, Some(txid)).is_ok(),
        ),
        bytes(
            "transaction/transaction/beef_doors.rs",
            "Transaction::from_beef_with_limits",
            &beef,
            |b| Transaction::from_beef_with_limits(b, Some(txid), &limits).is_ok(),
        ),
        bytes(
            "transaction/transaction/reader.rs",
            "Transaction::from_binary",
            &tx_bytes,
            |b| Transaction::from_binary(b).is_ok(),
        ),
        bytes(
            "transaction/transaction/reader.rs",
            "Transaction::from_ef",
            &ef,
            |b| Transaction::from_ef(b).is_ok(),
        ),
        text(
            "transaction/transaction/reader.rs",
            "Transaction::from_hex",
            &tx.to_hex(),
            "00",
            |t| Transaction::from_hex(t).is_ok(),
        ),
        text(
            "transaction/transaction/reader.rs",
            "Transaction::from_hex_ef",
            &to_hex(&ef),
            "00",
            |t| Transaction::from_hex_ef(t).is_ok(),
        ),
        text(
            "transaction/tx_json.rs",
            "Transaction::from_json",
            &tx.to_json().expect("the JSON writer"),
            "0",
            |t| Transaction::from_json(t).is_ok(),
        ),
        text(
            "transaction/txid.rs",
            "Txid::from_hex",
            &txid.to_string(),
            "00",
            |t| Txid::from_hex(t).is_ok(),
        ),
        text(
            "transaction/txid.rs",
            "impl FromStr for Txid",
            &txid.to_string(),
            "00",
            |t| Txid::from_str(t).is_ok(),
        ),
        text(
            "wallet/types/basic.rs",
            "Counterparty::from_hex",
            &public.to_hex(),
            "00",
            |t| Counterparty::from_hex(t).is_ok(),
        ),
        text(
            "wallet/types.rs",
            "Outpoint::from_string",
            &outpoint,
            "x",
            |t| Outpoint::from_string(t).is_ok(),
        ),
        text(
            "wallet/validation.rs",
            "parse_wallet_outpoint",
            &outpoint,
            "x",
            |t| bsv_rs::wallet::validation::parse_wallet_outpoint(t).is_ok(),
        ),
        {
            let recipient =
                PrivateKey::from_hex(&format!("{}0b", "00".repeat(31))).expect("the scalar 11");
            let signed = bsv_rs::messages::sign(b"framing", &key, Some(&recipient.public_key()))
                .expect("a signed message");
            bytes("messages/signed.rs", "verify", &signed, |b| {
                bsv_rs::messages::verify(b"framing", b, Some(&recipient)).is_ok_and(|v| v)
            })
        },
        {
            let recipient =
                PrivateKey::from_hex(&format!("{}0b", "00".repeat(31))).expect("the scalar 11");
            let sealed = bsv_rs::messages::encrypt(b"framing", &key, &recipient.public_key())
                .expect("an encrypted message");
            bytes("messages/encrypted.rs", "decrypt", &sealed, |b| {
                bsv_rs::messages::decrypt(b, &recipient).is_ok_and(|m| m == b"framing")
            })
        },
        {
            let to =
                PrivateKey::from_hex(&format!("{}0b", "00".repeat(31))).expect("the scalar 11");
            let sealed =
                bsv_rs::compat::ecies::electrum_encrypt(b"framing", &to.public_key(), &key, false)
                    .expect("an Electrum envelope");
            bytes("compat/ecies.rs", "electrum_decrypt", &sealed, |b| {
                bsv_rs::compat::ecies::electrum_decrypt(b, &to, None).is_ok_and(|m| m == b"framing")
            })
        },
        {
            let to =
                PrivateKey::from_hex(&format!("{}0b", "00".repeat(31))).expect("the scalar 11");
            let sealed = bsv_rs::compat::ecies::bitcore_encrypt(
                b"framing",
                &to.public_key(),
                &key,
                Some(&[7u8; 16]),
            )
            .expect("a Bitcore envelope");
            bytes("compat/ecies.rs", "bitcore_decrypt", &sealed, |b| {
                bsv_rs::compat::ecies::bitcore_decrypt(b, &to).is_ok_and(|m| m == b"framing")
            })
        },
        bytes(
            "wallet/wire/processor.rs",
            "process_message",
            &wallet_request_frame(),
            wallet_reads,
        ),
        {
            let sym = SymmetricKey::from_bytes(&[7u8; 32]).expect("a key");
            let sealed = sym.encrypt(b"framing").expect("a sealed text");
            bytes("primitives/symmetric.rs", "decrypt", &sealed, |b| {
                sym.decrypt(b).is_ok_and(|m| m == b"framing")
            })
        },
        {
            let sealed =
                bsv_rs::compat::ecies::encrypt_single(b"framing", &key).expect("an envelope");
            bytes("compat/ecies.rs", "decrypt_single", &sealed, |b| {
                bsv_rs::compat::ecies::decrypt_single(b, &key).is_ok_and(|m| m == b"framing")
            })
        },
        {
            let sealed = bsv_rs::compat::ecies::encrypt_single_base64(b"framing", &key)
                .expect("an envelope");
            text(
                "compat/ecies.rs",
                "decrypt_single_base64",
                &sealed,
                "A",
                |t| {
                    bsv_rs::compat::ecies::decrypt_single_base64(t, &key)
                        .is_ok_and(|m| m == b"framing")
                },
            )
        },
        {
            let to =
                PrivateKey::from_hex(&format!("{}0b", "00".repeat(31))).expect("the scalar 11");
            let sealed =
                bsv_rs::compat::ecies::encrypt_shared_base64(b"framing", &to.public_key(), &key)
                    .expect("an envelope");
            text(
                "compat/ecies.rs",
                "decrypt_shared_base64",
                &sealed,
                "A",
                |t| {
                    bsv_rs::compat::ecies::decrypt_shared_base64(t, &to, &key.public_key())
                        .is_ok_and(|m| m == b"framing")
                },
            )
        },
        {
            let signed =
                bsv_rs::compat::bsm::sign_message(&key, b"framing").expect("a compact signature");
            let address = key.public_key().to_address();
            bytes("compat/bsm.rs", "verify_message", &signed, |b| {
                bsv_rs::compat::bsm::verify_message(&address, b, b"framing").is_ok_and(|v| v)
            })
        },
        {
            let signed =
                bsv_rs::compat::bsm::sign_message(&key, b"framing").expect("a compact signature");
            bytes(
                "compat/bsm.rs",
                "recover_public_key_from_signature",
                &signed,
                |b| {
                    bsv_rs::compat::bsm::recover_public_key_from_signature(b, b"framing")
                        .is_ok_and(|(k, _)| k == key.public_key())
                },
            )
        },
        {
            let der = key
                .sign(&bsv_rs::compat::bsm::magic_hash(b"framing"))
                .expect("a signature")
                .to_der();
            bytes("compat/bsm.rs", "verify_message_der", &der, |b| {
                bsv_rs::compat::bsm::verify_message_der(b, &key.public_key(), b"framing")
                    .is_ok_and(|v| v)
            })
        },
    ]
}
