//! #910: the "after" form of every row of `docs/MIGRATION-0.9.md` that no
//! earlier test compiles, written as a caller moving from 0.8.17 writes it. A
//! form that stops compiling fails this file's build; a form that compiles
//! but answers otherwise than its row says fails its test. Each function is
//! named in the page's "after form" column, and
//! `tests/migration_page_910.rs` holds the page to the functions that exist.
//!
//! The "before" forms are not here: they compile against 0.8.17 and not
//! against this tree, which is what the page's compiler codes were read
//! from (a scratch crate per form, recorded in `docs/lanes/mig-910.md`).
//! Nothing here asks a host: a constructor that takes a URL is handed one
//! under `.invalid`, which no request is made to.
#![cfg(all(feature = "full", feature = "http"))]
#![allow(deprecated)]

use bsv_rs::primitives::{PrivateKey, PublicKey};
use bsv_rs::script::{LockingScript, Script};
use bsv_rs::transaction::{
    Beef, BroadcastResponse, ChainTracker, LivePolicy, TeranodeBroadcaster, Transaction,
    TransactionInput, Txid,
};
use std::sync::Arc;

const TXID_TEXT: &str = "8e60c4f5dd7da47a2c2bd1d6a0b6a7a1b1c1d1e1f101112131415161718191a1";

fn txid() -> Txid {
    Txid::from_hex(TXID_TEXT).unwrap()
}

fn key(n: u8) -> PrivateKey {
    PrivateKey::from_bytes(&[n; 32]).unwrap()
}

fn one_input_tx() -> Transaction {
    let mut tx = Transaction::new();
    tx.inputs_mut().push(TransactionInput::new(txid(), 0));
    tx.add_output(bsv_rs::transaction::TransactionOutput::new(
        1,
        LockingScript::from_hex("51").unwrap(),
    ))
    .unwrap();
    tx
}

/// `tx.version = 2` / `tx.inputs.len()` / `tx.lock_time` (E0615): the
/// accessors and the `set_` doors.
#[test]
fn transaction_fields_are_read_and_written_through_doors_910() {
    let mut tx = one_input_tx();
    tx.set_version(2);
    tx.set_lock_time(7);
    assert_eq!((tx.version(), tx.inputs().len(), tx.lock_time()), (2, 1, 7));
    tx.inputs_mut()[0].sequence = 1;
    assert_eq!(tx.inputs()[0].sequence, 1);
}

/// `TransactionInput::new(text, vout)`, `source_txid: Some(text)` and a read
/// of `source_txid` as text (E0308).
#[test]
fn an_input_names_its_source_by_a_txid_910() {
    let input = TransactionInput::new(Txid::from_hex(TXID_TEXT).unwrap(), 3);
    assert_eq!(
        input.source_txid.map(|t| t.to_string()).as_deref(),
        Some(TXID_TEXT)
    );
    let literal = TransactionInput {
        source_txid: Some(txid()),
        source_output_index: 3,
        ..Default::default()
    };
    assert!(literal.source_txid.is_some_and(|t| t == TXID_TEXT));
    assert!(literal.source_output.is_none());
}

/// `tx.verify(&tracker, fee)` (E0061): the memory budget is the third
/// argument, `None` uncapped as before.
#[allow(dead_code)]
async fn verify_takes_a_memory_budget_910(
    tx: &Transaction,
    tracker: &dyn ChainTracker,
) -> bsv_rs::Result<bool> {
    tx.verify(tracker, None, None).await
}

#[test]
fn verify_takes_a_memory_budget_compiles_910() {
    let _ = verify_takes_a_memory_budget_910;
}

/// `beef.txs` / `beef.bumps` (E0615), `find_txid_mut(..).tx_mut()` (E0599):
/// the readers and `edit_tx`.
#[test]
fn a_beef_is_read_through_its_rows_and_edited_by_edit_tx_910() {
    let mut beef = Beef::new();
    let tx = one_input_tx();
    let id = tx.txid();
    beef.merge_transaction(tx);
    assert_eq!((beef.txs().len(), beef.bumps().len()), (1, 0));
    let new_id = beef
        .edit_tx(id, |t| {
            t.set_lock_time(9);
            t.txid()
        })
        .unwrap();
    assert!(beef.find_txid(new_id).is_some());
    assert!(beef.find_txid(id).is_none());
}

/// The BEEF writers and `merge_raw_tx` return `Result` (E0308); a statement
/// `beef.merge_beef(&other);` still compiles with `unused_must_use` alone,
/// so its refusal must be read.
#[test]
fn the_beef_writers_and_merges_answer_a_result_910() -> bsv_rs::Result<()> {
    let tx = one_input_tx();
    let mut source = Beef::new();
    source.merge_transaction(tx.clone());
    let bytes: Vec<u8> = source.to_binary()?;
    let mut target = Beef::new();
    target.merge_beef(&source)?;
    let entry_txid = target.merge_raw_tx(tx.to_binary(), None)?.txid();
    assert_eq!(entry_txid, tx.txid());
    assert_ne!(bytes, <[u8; 0]>::default());
    Ok(())
}

/// `Transaction::from_ef_bounded(ef, n)` (E0599): `from_ef`.
#[test]
fn from_ef_reads_what_from_ef_bounded_read_910() {
    let mut parent = Transaction::new();
    parent
        .add_output(bsv_rs::transaction::TransactionOutput::new(
            5,
            LockingScript::from_hex("51").unwrap(),
        ))
        .unwrap();
    let mut tx = Transaction::new();
    tx.add_input_from_tx(
        parent,
        0,
        bsv_rs::script::ScriptTemplateUnlock::new(
            |_| Ok(bsv_rs::script::UnlockingScript::from_hex("51").unwrap()),
            || 1,
        ),
    )
    .unwrap();
    tx.inputs_mut()[0].unlocking_script =
        Some(bsv_rs::script::UnlockingScript::from_hex("51").unwrap());
    let ef = tx.to_ef().unwrap();
    let read = Transaction::from_ef(&ef).unwrap();
    assert_eq!(read.txid(), tx.txid());
}

/// `script.chunks()` as an owned `Vec` (E0308): `.to_vec()`.
#[test]
fn chunks_lend_a_slice_and_to_vec_owns_it_910() {
    let script = Script::from_hex("5152").unwrap();
    let owned = script.chunks().to_vec();
    assert_eq!(owned.len(), 2);
    assert_eq!(
        Script::from_chunks(script.chunks().to_vec()).to_hex(),
        "5152"
    );
}

/// `BroadcastResponse { status, txid: text, message, competing_txs }`
/// (E0063, E0308): the constructor, or the two new fields.
#[test]
fn a_broadcast_response_is_built_by_its_constructor_910() {
    let built = BroadcastResponse::success(txid(), "ok".to_string());
    assert_eq!(built.txid, txid());
    assert!(built.tx_status.is_none() && built.arc_status.is_none());
}

/// The endpoint constructors return `Result` (E0308): `?`.
#[test]
fn the_endpoint_constructors_answer_a_result_910() -> bsv_rs::Result<()> {
    let _teranode = TeranodeBroadcaster::new("https://teranode.invalid", None)?;
    let _policy = LivePolicy::with_url("https://policy.invalid/v1/policy")?;
    let _tracker =
        bsv_rs::transaction::BlockHeadersServiceTracker::with_url("https://headers.invalid")?;
    let _resolver =
        bsv_rs::overlay::LookupResolver::new(bsv_rs::overlay::LookupResolverConfig::default())?;
    let _uploader = bsv_rs::storage::StorageUploader::new(
        bsv_rs::storage::StorageUploaderConfig::new("https://storage.invalid"),
    )?;
    assert!(TeranodeBroadcaster::new("", None).is_err());
    Ok(())
}

/// `Totp::generate` returns `Result` (E0308); `TotpOptions { .. }` (E0639).
#[test]
fn totp_answers_a_result_and_options_take_setters_910() -> bsv_rs::Result<()> {
    use bsv_rs::totp::{Totp, TotpOptions};
    let options = TotpOptions::default()
        .with_digits(8)
        .with_timestamp(Some(59));
    let code = Totp::generate(b"12345678901234567890", Some(options))?;
    assert_eq!(code, "94287082"); // RFC 6238 appendix B, SHA-1 at T = 59
    assert!(Totp::generate(b"k", Some(TotpOptions::default().with_digits(11))).is_err());
    Ok(())
}

/// `derive_shared_secret` answers a `SharedSecret` (E0308): `to_point()`
/// where a `PublicKey` is wanted.
#[test]
fn a_shared_secret_names_its_point_910() {
    let (a, b) = (key(1), key(2));
    let secret = a.derive_shared_secret(&b.public_key()).unwrap();
    let point: PublicKey = secret.to_point();
    assert_eq!(point.to_compressed(), secret.to_compressed());
    assert_eq!(
        b.derive_shared_secret(&a.public_key())
            .unwrap()
            .to_compressed(),
        point.to_compressed()
    );
}

/// `wallet::TxId` (E0425) and `Outpoint::new(bytes, vout)`: the crate's
/// `Txid`, from display-order bytes where the caller held those.
#[test]
fn the_wallet_names_a_txid_by_the_crates_one_type_910() {
    let display: [u8; 32] = Txid::from_hex(TXID_TEXT).unwrap().to_display_bytes();
    let outpoint = bsv_rs::wallet::Outpoint::new(Txid::from_display_bytes(display), 1);
    assert_eq!(outpoint.txid.to_string(), TXID_TEXT);
}

/// `ListOutputsResult::total_outputs` is a `u64` (E0308).
#[test]
fn the_list_outputs_total_is_read_as_a_u64_910() {
    let result: bsv_rs::wallet::ListOutputsResult =
        serde_json::from_str(r#"{"totalOutputs":4294967296,"outputs":[]}"#).unwrap();
    let total: u64 = result.total_outputs;
    assert_eq!(total, 1 << 32);
    assert!(u32::try_from(result.total_outputs).is_err());
}

/// `IdentityClientConfig::with_originator(o)` (E0061): a setter on
/// `default()`.
#[test]
fn with_originator_is_a_setter_on_the_default_910() {
    let identity = bsv_rs::identity::IdentityClientConfig::default().with_originator("app.example");
    let contacts =
        bsv_rs::identity::ContactsManagerConfig::default().with_originator("app.example");
    assert_eq!(identity.originator.as_deref(), Some("app.example"));
    assert_eq!(contacts.originator.as_deref(), Some("app.example"));
}

/// The non-exhaustive structs a dependent builds by a literal (E0639): a
/// constructor, then a setter per field.
#[test]
fn the_non_exhaustive_structs_are_built_by_constructors_910() {
    let item = bsv_rs::overlay::OutputListItem::new(vec![1, 2], 0);
    assert_eq!((item.beef.len(), item.output_index), (2, 0));
    let contact = bsv_rs::identity::Contact::new("Alice", "02aa");
    assert_eq!(
        (contact.name.as_str(), contact.identity_key.as_str()),
        ("Alice", "02aa")
    );
    let tip = bsv_rs::transaction::beef_stream::ChainTip::new(800_000, 0);
    assert_eq!(tip.height, 800_000);
    let config = bsv_rs::overlay::LookupResolverConfig::default().with_slap_trackers(None);
    assert!(config.slap_trackers.is_none());
}

/// `PeerOptions { wallet, transport, .. }` (E0639): `PeerOptions::new` and
/// the setters; a `false` kept, a `None` left out.
#[allow(dead_code)]
fn peer_options_are_built_by_new_910<T: bsv_rs::auth::Transport>(
    wallet: bsv_rs::wallet::ProtoWallet,
    transport: T,
) -> bsv_rs::auth::PeerOptions<bsv_rs::wallet::ProtoWallet, T> {
    bsv_rs::auth::PeerOptions::new(wallet, transport)
        .with_auto_persist_last_session(false)
        .with_originator(Some("app.example".to_string()))
}

#[test]
fn peer_options_are_built_by_new_compiles_910() {
    let _ = peer_options_are_built_by_new_910::<bsv_rs::auth::SimplifiedFetchTransport>;
}

/// `token.beef = Some(vec)` (E0308): the shared buffer takes `.into()`.
#[test]
fn a_registry_token_holds_its_beef_shared_910() {
    let token =
        bsv_rs::registry::TokenData::with_beef(txid(), 0, 1, "51".to_string(), vec![7u8].into());
    let owned: Option<Vec<u8>> = token.beef.as_deref().map(<[u8]>::to_vec);
    assert_eq!(owned, Some(vec![7u8]));
    let shared: Arc<[u8]> = vec![8u8].into();
    let mut edited = token;
    edited.beef = Some(shared);
    assert_eq!(edited.beef.as_deref(), Some(&[8u8][..]));
}

/// `HostReputationTracker::on_rank_change(callback)` (E0599) and
/// `subscribe()` as a tokio receiver (E0308): this crate's receiver.
#[test]
fn rank_changes_are_read_from_the_crates_receiver_910() {
    let tracker = bsv_rs::overlay::HostReputationTracker::new();
    let mut changes = tracker.subscribe();
    assert!(changes.try_recv().is_none());
    assert_eq!(changes.missed(), 0);
}

/// `KVStoreContext::new(key, protocol)` (E0061): the controller is the
/// third argument.
#[test]
fn a_kvstore_context_names_its_controller_910() {
    let controller = key(3).public_key().to_hex();
    let context = bsv_rs::kvstore::KVStoreContext::new("k", "p", controller);
    assert_eq!(context.key, "k");
}

/// `wallet.get_public_key(args, "app")` and a `WalletInterface` method
/// written with `originator: &str` (E0308): `Some("app")`, or `None` for
/// none.
#[tokio::test]
async fn the_wallet_interface_takes_an_optional_originator_910() -> bsv_rs::Result<()> {
    use bsv_rs::wallet::{GetPublicKeyArgs, ProtoWallet, WalletInterface};
    let wallet = ProtoWallet::new(Some(key(4)));
    let args = GetPublicKeyArgs {
        identity_key: true,
        ..Default::default()
    };
    let named = WalletInterface::get_public_key(&wallet, args.clone(), Some("app.example")).await?;
    let unnamed = WalletInterface::get_public_key(&wallet, args, None).await?;
    assert_eq!(named.public_key, unnamed.public_key);
    Ok(())
}

/// A key-call argument struct written by a literal (E0063): the three
/// fields added, or `..Default::default()`.
#[test]
fn a_key_call_argument_literal_names_the_privileged_fields_910() {
    let args = bsv_rs::wallet::GetPublicKeyArgs {
        identity_key: true,
        protocol_id: None,
        key_id: None,
        counterparty: None,
        for_self: None,
        privileged: None,
        privileged_reason: None,
        seek_permission: None,
    };
    assert!(args.identity_key);
}

/// `Certificate::to_binary(true)` and `MasterCertificate::new(..)` return
/// `Result` (E0308): `?`.
#[test]
fn the_certificate_writers_answer_a_result_910() -> bsv_rs::Result<()> {
    let subject = key(5).public_key();
    let certifier = key(6);
    let mut cert =
        bsv_rs::auth::Certificate::new([1u8; 32], [2u8; 32], subject, certifier.public_key());
    cert.sign(&certifier)?;
    let bytes: Vec<u8> = cert.to_binary(true)?;
    assert_ne!(bytes, <[u8; 0]>::default());
    let master = bsv_rs::auth::MasterCertificate::new(cert, Vec::<(String, String)>::new())?;
    assert!(master.master_keyring.is_empty());
    Ok(())
}

/// `HttpWalletJson::new(..)` returns `Result` (E0308): `?`. Nothing is
/// asked of a host: the constructor reads its arguments alone.
#[test]
fn the_http_wallet_constructors_answer_a_result_910() -> bsv_rs::Result<()> {
    let _json = bsv_rs::wallet::substrates::HttpWalletJson::new(
        Some("app.example".to_string()),
        Some("https://wallet.invalid".to_string()),
    )?;
    Ok(())
}

/// A `match` over one of the enums made `#[non_exhaustive]` (E0004): a
/// wildcard arm.
#[test]
fn a_match_on_a_non_exhaustive_enum_ends_in_a_wildcard_910() {
    use bsv_rs::transaction::WocNetwork;
    let name = |n: WocNetwork| match n {
        WocNetwork::Mainnet => "main",
        WocNetwork::Testnet => "test",
        _ => "other",
    };
    assert_eq!(name(WocNetwork::Mainnet), "main");
}

/// `Beef::from_binary_with_limits(bytes, &limits)` (E0599, E0425):
/// `Beef::from_binary`.
#[test]
fn a_beef_is_read_without_limits_910() -> bsv_rs::Result<()> {
    let mut beef = Beef::new();
    beef.merge_transaction(one_input_tx());
    let bytes = beef.to_binary()?;
    assert_eq!(Beef::from_binary(&bytes)?.txs().len(), 1);
    Ok(())
}

/// `KeyShares::to_backup_format()` returns `Result` (E0308): `?`, and the
/// backup reads back.
#[test]
fn a_backup_is_written_by_a_result_910() -> bsv_rs::Result<()> {
    let k = key(9);
    let shares = bsv_rs::primitives::bsv::split_private_key(&k, 2, 3)?;
    let backup: Vec<String> = shares.to_backup_format()?;
    let back = bsv_rs::primitives::bsv::KeyShares::from_backup_format(&backup[..2])?;
    assert_eq!(back.recover_private_key()?.to_hex(), k.to_hex());
    Ok(())
}

/// A pattern naming every field of `SocketIoPacket::Connect`,
/// `Disconnect` or `ConnectError` (E0027): the `ack_id` the frame now
/// carries, or `..`.
#[test]
fn a_socketio_pattern_names_the_ack_id_or_ends_in_rest_910() {
    use bsv_rs::auth::transports::socketio::codec::SocketIoPacket;
    let packet = SocketIoPacket::decode("0").unwrap();
    assert!(matches!(packet, SocketIoPacket::Connect { .. }));
    assert!(matches!(
        packet,
        SocketIoPacket::Connect {
            ack_id: None,
            data: None,
            ..
        }
    ));
}

/// `MasterCertificate::create_certificate_fields(w, subject, fields, &serial,
/// "app")` and its three siblings (E0061): the serial number dropped, the
/// privileged pair ahead of an optional originator, and the keyring built
/// from the certificate's fields ahead of the names to reveal.
#[allow(dead_code)]
async fn the_master_certificate_doors_take_the_privileged_pair_910(
    wallet: &bsv_rs::wallet::ProtoWallet,
    subject: &PublicKey,
    certifier: &PublicKey,
    verifier: &PublicKey,
    master: &bsv_rs::auth::MasterCertificate,
) -> bsv_rs::Result<()> {
    use bsv_rs::auth::MasterCertificate;
    let fields = vec![("name".to_string(), "Alice".to_string())];
    let (_encrypted, _keyring) = MasterCertificate::create_certificate_fields(
        wallet,
        subject,
        fields,
        None,
        None,
        Some("app.example"),
    )
    .await?;
    let reveal = vec!["name".to_string()];
    let _for_verifier = MasterCertificate::create_keyring_for_verifier(
        wallet,
        certifier,
        verifier,
        &master.certificate.fields,
        &reveal,
        &master.master_keyring,
        &master.certificate.serial_number,
        None,
        None,
        Some("app.example"),
    )
    .await?;
    let _one = master
        .decrypt_field(wallet, certifier, "name", None, None, Some("app.example"))
        .await?;
    let _all = master
        .decrypt_fields(wallet, certifier, None, None, Some("app.example"))
        .await?;
    Ok(())
}

#[test]
fn the_master_certificate_doors_take_the_privileged_pair_compiles_910() {
    let _ = the_master_certificate_doors_take_the_privileged_pair_910;
}

/// An `AuthMessage { .. }` literal (E0063): the two received texts added,
/// `None` for a message built here, or `AuthMessage::new`.
#[test]
fn an_auth_message_literal_names_its_two_texts_910() {
    use bsv_rs::auth::{AuthMessage, MessageType};
    let identity_key = key(7).public_key();
    let literal = AuthMessage {
        version: "0.1".to_string(),
        message_type: MessageType::General,
        identity_key: identity_key.clone(),
        nonce: None,
        initial_nonce: None,
        your_nonce: None,
        certificates: None,
        requested_certificates: None,
        payload: None,
        signature: None,
        certificates_text: None,
        requested_certificates_text: None,
    };
    let built = AuthMessage::new(MessageType::General, identity_key);
    assert_eq!(literal.identity_key, built.identity_key);
    assert!(built.certificates_text.is_none() && built.requested_certificates_text.is_none());
}

/// A `ValidCreateActionOptions { .. }` literal (E0063): `trust_self` added,
/// or the literal ended by `..Default::default()`.
#[test]
fn a_create_action_options_literal_names_trust_self_910() {
    use bsv_rs::wallet::validation::ValidCreateActionOptions;
    let literal = ValidCreateActionOptions {
        sign_and_process: true,
        accept_delayed_broadcast: true,
        trust_self: None,
        known_txids: vec![txid()],
        return_txid_only: false,
        no_send: false,
        no_send_change: vec![],
        send_with: vec![],
        randomize_outputs: true,
    };
    let rest = ValidCreateActionOptions {
        known_txids: vec![txid()],
        ..Default::default()
    };
    assert_eq!(literal.known_txids, rest.known_txids);
    assert!(rest.trust_self.is_none());
}

/// A path of two level-0 leaves: the subject's txid at 0 and a sibling hash
/// at 1, built through the constructors row 1 names.
fn two_leaf_path() -> bsv_rs::transaction::MerklePath {
    use bsv_rs::transaction::{MerkleHash, MerklePath, MerklePathLeaf};
    let sibling = MerkleHash::from_hex(&"a".repeat(64)).unwrap();
    MerklePath::new(
        1,
        vec![vec![
            MerklePathLeaf::new_txid(0, txid()),
            MerklePathLeaf::new(1, sibling),
        ]],
    )
    .unwrap()
}

/// `leaf.hash`, `leaf.txid` and `leaf.duplicate` read as fields (E0615,
/// E0609): the leaf's methods, `is_txid()` the 0.8 flag.
#[test]
fn a_leaf_is_read_through_its_methods_910() {
    use bsv_rs::transaction::MerklePathLeaf;
    let path = two_leaf_path();
    let (subject, sibling) = (&path.path[0][0], &path.path[0][1]);
    assert_eq!(subject.txid(), Some(txid()));
    assert!(subject.is_txid() && !subject.is_duplicate());
    assert_eq!(sibling.txid(), None);
    assert!(!sibling.is_txid());
    assert_eq!(sibling.hash().map(|h| h.to_string()), Some("a".repeat(64)));
    let duplicate = MerklePathLeaf::new_duplicate(3);
    assert!(duplicate.is_duplicate() && duplicate.hash().is_none());
}

/// A sibling hash given as text that is not 64 hex digits: 0.8.17 built a
/// leaf of it and paired the bytes it could read (table 4); here
/// `MerkleHash::from_hex` refuses it, so no leaf holds it, and 64 digits of
/// either case name one hash.
#[test]
fn a_hash_text_that_is_no_merkle_hash_builds_no_leaf_910() {
    use bsv_rs::transaction::MerkleHash;
    for text in [
        "zz".repeat(32),
        "a".repeat(63),
        "a".repeat(62),
        String::new(),
    ] {
        let refused = MerkleHash::from_hex(&text).unwrap_err();
        assert_eq!(
            refused.to_string(),
            "merkle path error: A merkle hash must be 64 hexadecimal digits.",
            "{text:?}"
        );
    }
    assert_eq!(
        MerkleHash::from_hex(&"A".repeat(64)).unwrap(),
        MerkleHash::from_hex(&"a".repeat(64)).unwrap()
    );
}

/// `path.compute_root(..).unwrap_or_default()` (E0277, `MerkleHash` has no
/// `Default`): `.ok()` reads a root that does not compute as `None`, and
/// `.map(|h| h.to_string()).unwrap_or_default()` keeps 0.8.17's empty text.
#[test]
fn a_root_that_does_not_compute_is_read_as_an_option_910() {
    let path = two_leaf_path();
    let absent = Txid::from_hex(&"b".repeat(64)).unwrap();
    assert_eq!(path.compute_root(Some(absent)).ok(), None);
    let text: String = path
        .compute_root(Some(absent))
        .map(|h| h.to_string())
        .unwrap_or_default();
    assert_eq!(text, "");
    let root = path.compute_root(Some(txid())).ok();
    assert!(root.is_some());
    assert_eq!(
        path.compute_root(Some(txid()))
            .map(|h| h.to_string())
            .unwrap_or_default(),
        root.unwrap().to_string()
    );
}

/// `entry.txid().as_str()`, `.to_ascii_lowercase()` on an id (E0599): the
/// id's text is `.to_string()`, lower-case hex whatever case it was read in.
#[test]
fn a_txid_is_read_as_text_through_to_string_910() {
    let upper = Txid::from_hex(&TXID_TEXT.to_ascii_uppercase()).unwrap();
    assert_eq!(upper.to_string(), TXID_TEXT);
    let mut beef = Beef::new();
    beef.merge_txid_only(upper);
    assert_eq!(beef.txs()[0].txid().to_string(), TXID_TEXT);
}

/// `Steak::new()` (E0599: a map under the per-process hasher has no `new`):
/// `Steak::default()`, an empty map that takes entries as before.
#[test]
fn an_empty_steak_is_built_by_default_910() {
    use bsv_rs::overlay::{AdmittanceInstructions, Steak};
    let mut steak = Steak::default();
    assert!(steak.is_empty());
    steak.insert("tm_example".to_string(), AdmittanceInstructions::default());
    assert_eq!(steak.len(), 1);
}

// The forms below are the ones a measurement of ten dependents moved with the
// page's fixes found missing or wrong (`docs/lanes/mig-910d.md`).

/// A BEEF holding `tx` proven by a BUMP whose level 0 carries its txid at
/// offset 0 (flagged) and a sibling hash at offset 1 (not flagged), and a
/// second, unproven transaction.
fn proven_and_unproven_beef() -> (Beef, Txid, Txid) {
    use bsv_rs::transaction::{MerkleHash, MerklePath, MerklePathLeaf};
    let proven = one_input_tx();
    let mut other = one_input_tx();
    other.set_lock_time(5);
    let (p, o) = (proven.txid(), other.txid());
    let sibling = MerkleHash::from_hex(&"a".repeat(64)).unwrap();
    let path = MerklePath::new(
        900,
        vec![vec![
            MerklePathLeaf::new_txid(0, p),
            MerklePathLeaf::new(1, sibling),
        ]],
    )
    .unwrap();
    let mut beef = Beef::new();
    let at = beef.merge_bump(path);
    beef.merge_raw_tx(proven.to_binary(), Some(at)).unwrap();
    beef.merge_raw_tx(other.to_binary(), None).unwrap();
    (beef, p, o)
}

/// Row 7's writes: `beef.txs.retain(..)`, `remove` then `push`,
/// `beef.bumps[i].block_height = h`, `beef.bumps.retain(..)` and
/// `find_txid_mut(t)?.set_bump_index(i)` (E0615, E0599): `retain_txs`,
/// `retain_txs` then a merge to move an entry to the end, `edit_bump`,
/// `retain_bumps` and `Beef::set_bump_index`. `retain_bumps` re-points every
/// entry itself: an entry whose BUMP goes names none, with no index cleared
/// before it.
#[test]
fn a_beef_is_changed_through_its_doors_910() -> bsv_rs::Result<()> {
    let (mut beef, p, o) = proven_and_unproven_beef();
    // move the proven entry to the end: take its bytes and index, drop it,
    // merge it back
    let entry = beef.find_txid(p).unwrap();
    let raw = entry
        .raw_tx()
        .map(<[u8]>::to_vec)
        .or_else(|| entry.tx().map(bsv_rs::Transaction::to_binary))
        .unwrap();
    let index = entry.bump_index();
    beef.retain_txs(|e| e.txid() != p);
    beef.merge_raw_tx(raw, index)?;
    let order: Vec<Txid> = beef
        .txs()
        .iter()
        .map(bsv_rs::transaction::BeefTx::txid)
        .collect();
    assert_eq!(order, [o, p]);
    assert_eq!(beef.find_txid(p).unwrap().bump_index(), Some(0));
    // a BUMP edited in place
    beef.edit_bump(0, |b| b.block_height = 901)?;
    assert_eq!(beef.bumps()[0].block_height, 901);
    // an index set by txid
    beef.set_bump_index(o, None)?;
    // a BUMP dropped: the entry that named it names none, re-pointed by
    // `retain_bumps` itself
    assert_eq!(beef.find_txid(p).unwrap().bump_index(), Some(0));
    beef.retain_bumps(|_, b| b.block_height != 901);
    assert!(beef.bumps().is_empty());
    assert_eq!(beef.find_txid(p).unwrap().bump_index(), None);
    beef.retain_txs(|e| e.txid() != o);
    assert_eq!(beef.txs().len(), 1);
    Ok(())
}

/// Row 1's edit of a held leaf, `leaf.txid = true` on a hash leaf (E0615):
/// the leaf is replaced, `MerklePathLeaf::new_txid(leaf.offset, txid)`, or
/// flagged by `contains_and_mark(txid)`; inside a `Beef` through
/// `edit_bump`.
#[test]
fn a_held_leaf_is_replaced_to_flag_its_txid_910() -> bsv_rs::Result<()> {
    use bsv_rs::transaction::MerklePathLeaf;
    let mut path = two_leaf_path();
    let named = Txid::from_hex(&"a".repeat(64))?;
    let leaf = &mut path.path[0][1];
    assert!(!leaf.is_txid());
    *leaf = MerklePathLeaf::new_txid(leaf.offset, named);
    assert!(path.path[0][1].is_txid());
    assert_eq!(path.path[0][1].txid(), Some(named));

    let (mut beef, _, _) = proven_and_unproven_beef();
    let marked = beef.edit_bump(0, |b| b.contains_and_mark(named))?;
    assert!(marked);
    assert!(beef.bumps()[0].path[0][1].is_txid());
    Ok(())
}

/// Row 20's fields: a wallet type's txid was a `[u8; 32]` in display order,
/// so 0.8.17 wrote `hex::encode(o.txid)`, `o.txid.to_vec()` and built one
/// from decoded bytes (E0277 `Txid: AsRef<[u8]>`, `Txid: TryFrom<Vec<u8>>`;
/// E0599 `to_vec`): the text is `to_string()`, the display bytes
/// `to_display_bytes()`, and bytes in display order enter through
/// `Txid::from_display_bytes`. `as_wire_bytes()` is the reversed order.
#[test]
fn a_wallet_txid_is_read_as_display_text_and_bytes_910() {
    use bsv_rs::primitives::{from_hex, to_hex};
    use bsv_rs::wallet::Outpoint;
    let display: [u8; 32] = from_hex(TXID_TEXT).unwrap().try_into().unwrap();
    let decoded: Vec<u8> = display.to_vec();
    let bytes: [u8; 32] = decoded.as_slice().try_into().unwrap();
    let outpoint = Outpoint::new(Txid::from_display_bytes(bytes), 1);
    assert_eq!(outpoint.txid.to_string(), to_hex(&display));
    assert_eq!(outpoint.txid.to_display_bytes().to_vec(), decoded);
    let mut wire = display;
    wire.reverse();
    assert_eq!(outpoint.txid.as_wire_bytes(), &wire);
}

/// Rows 3 and 12's trap: 0.8.17's `beef.find_txid(&text)` answered `None`
/// for a text that is no txid; `Txid::from_hex(&text)?` turns that miss into
/// an error of the whole function. Where a miss was an answer, the faithful
/// form is `Txid::from_hex(&text).ok().and_then(|t| beef.find_txid(t))`.
#[test]
fn a_lookup_by_text_keeps_its_miss_without_a_question_mark_910() {
    let (beef, p, _) = proven_and_unproven_beef();
    let find = |text: &str| Txid::from_hex(text).ok().and_then(|t| beef.find_txid(t));
    assert!(find(&p.to_string()).is_some());
    assert!(find("zz").is_none());
    assert!(find(&"b".repeat(64)).is_none());
    let with_question_mark = |text: &str| -> bsv_rs::Result<bool> {
        Ok(beef.find_txid(Txid::from_hex(text)?).is_some())
    };
    assert!(with_question_mark("zz").is_err());
}

/// Row 9's trap: the wildcard arm takes a variant 0.9 added. A per-input
/// work decline, 0.8.17's `Verdict::SpendRefused` with a `Work` resource,
/// is `Verdict::NotJudged` with `NotJudgedCause::WorkBudgetExceeded`; a
/// `match` that answered the decline names it ahead of the wildcard.
#[test]
fn a_work_decline_is_named_ahead_of_the_wildcard_910() {
    use bsv_rs::script::NotJudgedCause;
    use bsv_rs::transaction::beef_stream::Verdict;
    let answer = |v: &Verdict| match v {
        Verdict::Valid { .. } => "valid",
        Verdict::NotJudged {
            cause: NotJudgedCause::WorkBudgetExceeded { .. },
            ..
        } => "declined for work",
        _ => "not accepted",
    };
    let declined = Verdict::NotJudged {
        offset: 0,
        txid: [0; 32],
        input: 0,
        cause: NotJudgedCause::WorkBudgetExceeded {
            input: 0,
            budget: 1,
            work_done: 1,
        },
    };
    assert_eq!(answer(&declined), "declined for work");
}

/// `AbortAcceptance::txid` (an `Option<Txid>` since the prerelease line's
/// `Option<Box<str>>`; E0277 `Txid: From<&str>`): `with_txid`, a text read
/// by `Txid::from_hex(..).ok()`, the text back by `to_string()`.
#[test]
fn an_accepted_abort_names_its_transaction_by_a_txid_910() {
    use bsv_rs::error::AbortAcceptance;
    use bsv_rs::error::WalletRefusalClass;
    let record = AbortAcceptance::new("ref", WalletRefusalClass::InvalidParameter, "on chain");
    let mut from_text = record.clone();
    from_text.txid = Txid::from_hex(TXID_TEXT).ok();
    assert_eq!(from_text, record.clone().with_txid(txid()));
    assert_eq!(
        from_text.txid.map(|t| t.to_string()).as_deref(),
        Some(TXID_TEXT)
    );
    let mut not_a_txid = record;
    not_a_txid.txid = Txid::from_hex("aa").ok();
    assert_eq!(not_a_txid.txid, None);
}

/// `Error::TransactionNotJudged { txid, .. }` (a `Box<Txid>` since the
/// prerelease line's `String`; E0308): built from the transaction's id and
/// read back as text by `to_string()`.
#[test]
fn a_not_judged_error_names_its_transaction_by_a_txid_910() {
    use bsv_rs::script::NotJudgedCause;
    let error = bsv_rs::Error::TransactionNotJudged {
        txid: Box::new(txid()),
        input_index: 0,
        cause: NotJudgedCause::WorkBudgetExceeded {
            input: 0,
            budget: 1,
            work_done: 1,
        },
    };
    let text = match &error {
        bsv_rs::Error::TransactionNotJudged { txid, .. } => txid.to_string(),
        _ => String::new(),
    };
    assert_eq!(text, TXID_TEXT);
}

/// A `Txid` is no serde value, has no `Default` and is no text: 0.8.17's
/// `json!({ "txid": id })`, `.unwrap_or_default()` on an `Option` of one,
/// `message.contains(&id)` and `&id[..8]` (E0277 `Txid: serde::Serialize`,
/// `Txid: Default`, `&Txid: Pattern`; E0608) read its text instead.
#[test]
fn a_txid_is_written_as_text_where_text_was_written_910() {
    let id = txid();
    let value = serde_json::json!({ "txid": id.to_string() });
    assert_eq!(value["txid"], TXID_TEXT);
    let absent: Option<Txid> = None;
    let none: String = absent.map(|t| t.to_string()).unwrap_or_default();
    assert_eq!(none, "");
    let message = format!("rejected {TXID_TEXT}");
    let text = id.to_string();
    assert!(message.contains(&text));
    assert_eq!(&text[..8], &TXID_TEXT[..8]);
}

/// Row 6's trap: 0.8.17 kept the id a transaction had computed when a public
/// field was written after it, so a clone whose inputs' `source_transaction`
/// was cleared still answered the old `txid()`. Every write door empties
/// that cache, and an input that names no txid and links no source is
/// written as 32 zero bytes, so the clone's id is another. Name the txid
/// before the link goes, and the id is kept.
#[test]
fn an_id_read_after_an_edit_names_its_source_first_910() {
    let parent = one_input_tx();
    let mut child = Transaction::new();
    child
        .inputs_mut()
        .push(TransactionInput::with_source_transaction(parent, 0));
    child
        .add_output(bsv_rs::transaction::TransactionOutput::new(
            1,
            LockingScript::from_hex("51").unwrap(),
        ))
        .unwrap();
    let id = child.txid();

    let mut cleared = child.clone();
    for input in cleared.inputs_mut() {
        input.source_transaction = None;
    }
    assert_ne!(cleared.txid(), id);

    let mut named = child.clone();
    for input in named.inputs_mut() {
        input.source_txid = input.source_txid.or_else(|| input.get_source_txid().ok());
        input.source_transaction = None;
    }
    assert_eq!(named.txid(), id);
}

/// `req.is_certifier_trusted(hex)` / `req.is_type_requested(id)` (E0599): a
/// requested set reads membership from its `certifiers` and `types` fields.
#[test]
fn the_requested_set_reads_membership_from_its_fields_910() {
    use bsv_rs::auth::RequestedCertificateSet;
    let mut req = RequestedCertificateSet::new();
    req.add_certifier("02abcd");
    req.add_type("dHlwZQ==", vec!["name".to_string()]);
    let hex = "02abcd".to_string();
    assert!(req.certifiers.contains(&hex));
    assert!(req.get_fields_for_type("dHlwZQ==").is_some());
}
