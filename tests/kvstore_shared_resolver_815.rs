//! #815: a `GlobalKVStore` built by `with_shared_resolver` asks the resolver
//! its caller keeps, so the caller reads what that resolver recorded while the
//! store read: `LookupResolver::txid_hint_contradictions`, the count of lookup
//! outputs merged whose host's `txid` hint disagreed with the BEEF's subject
//! (#796). The store has no accessor to its resolver and no count of its own.
//! The broadcaster a store builds for itself is handed the same resolver, so
//! the host discovery of a `set` or a `remove` is asked of it too, as the
//! reference hands its one resolver to both (`ts-stack@85a1a4a6d`
//! `kvstore/GlobalKVStore.ts:137-147`).
//!
//! The host is an `.invalid` name answered by a scripted facilitator, never
//! dialled; each test names a host of its own (the reputation tracker is one
//! global keyed by URL). The token is built by this crate's own signer
//! (`ProtoWallet`) and `PushDrop`, as `set` writes it, and its BEEF by this
//! crate's writer.
#![cfg(feature = "kvstore")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "support/identity_reveal_wallet.rs"]
mod identity_reveal_wallet;

use bsv_rs::kvstore::{GlobalKVStore, KVStoreConfig};
use bsv_rs::overlay::{
    LookupAnswer, LookupQuestion, LookupResolver, LookupResolverConfig, NetworkPreset,
    OutputListItem, OverlayLookupFacilitator,
};
use bsv_rs::primitives::{sha256, PrivateKey};
use bsv_rs::script::templates::PushDrop;
use bsv_rs::script::LockingScript;
use bsv_rs::transaction::{
    Beef, MerklePath, MerklePathLeaf, Transaction, TransactionInput, TransactionOutput,
};
use bsv_rs::wallet::{
    Counterparty, CreateSignatureArgs, KeyDeriverApi, ProtoWallet, Protocol, SecurityLevel,
};
use identity_reveal_wallet::Counting;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

const KEY: &str = "shared-resolver-815";
const VALUE: &str = "kept";

fn controller() -> PrivateKey {
    PrivateKey::from_bytes(&sha256(b"kvstore-shared-resolver-815")).unwrap()
}

/// The reference writer's six-field token for `KEY` and `VALUE`: the
/// protocol, the key, the value, the controller, the tags, the controller's
/// signature over them for `anyone`, locked with its key for `anyone`.
fn token() -> LockingScript {
    token_of(&controller())
}

/// The same token under another controller's key.
fn token_of(controller: &PrivateKey) -> LockingScript {
    let wallet = ProtoWallet::new(Some(controller.clone()));
    let protocol = Protocol::new(SecurityLevel::App, "kvstore");
    let mut fields = vec![
        br#"[1,"kvstore"]"#.to_vec(),
        KEY.as_bytes().to_vec(),
        VALUE.as_bytes().to_vec(),
        controller.public_key().to_compressed().to_vec(),
        b"[]".to_vec(),
    ];
    let signature = wallet
        .create_signature(CreateSignatureArgs {
            data: Some(fields.concat()),
            protocol_id: protocol.clone(),
            key_id: KEY.to_owned(),
            counterparty: Some(Counterparty::Anyone),
            ..Default::default()
        })
        .unwrap()
        .signature;
    fields.push(signature);
    let lock = wallet
        .key_deriver()
        .derive_public_key(&protocol, KEY, &Counterparty::Anyone, true)
        .unwrap();
    PushDrop::new(lock, fields).lock()
}

/// One lookup output: the token at output 0 of a transaction proven by a
/// block of its own, under a `txid` hint that names another transaction.
fn output_with_a_disagreeing_hint() -> OutputListItem {
    let (mut item, txid) = proven_output(token());
    let hint = "22".repeat(32);
    assert_ne!(hint, txid, "the hint names another transaction");
    item.txid = Some(hint);
    item
}

/// One lookup output with no hint: `token` at output 0 of a transaction
/// proven by a block of its own, and that transaction's id.
fn proven_output(token: LockingScript) -> (OutputListItem, String) {
    let mut tx = Transaction::new();
    tx.add_input(TransactionInput::new("11".repeat(32).parse().unwrap(), 0))
        .unwrap();
    tx.add_output(TransactionOutput::new(1, token)).unwrap();
    let mut beef = Beef::new();
    let leaf = MerklePathLeaf::new_txid(0, tx.txid());
    let index = beef.merge_bump(MerklePath::new(815, vec![vec![leaf]]).unwrap());
    beef.merge_raw_tx(tx.to_binary(), Some(index))
        .expect("the bytes are one transaction");
    let item = OutputListItem::new(beef.to_binary().expect("the BEEF is writable"), 0);
    (item, tx.id())
}

/// A facilitator answering every host with the one scripted output.
struct Scripted(OutputListItem);

#[async_trait::async_trait]
impl OverlayLookupFacilitator for Scripted {
    async fn lookup(
        &self,
        _url: &str,
        _question: &LookupQuestion,
        _timeout_ms: Option<u64>,
    ) -> bsv_rs::Result<LookupAnswer> {
        Ok(LookupAnswer::OutputList {
            outputs: vec![self.0.clone()],
        })
    }
}

/// The resolver's configuration: the store's lookup service answered by one
/// `.invalid` host through the scripted facilitator, no tracker asked.
fn configuration(host: &str) -> LookupResolverConfig {
    LookupResolverConfig::default()
        .with_network_preset(NetworkPreset::Local)
        .with_host_overrides(Some(HashMap::from([(
            KVStoreConfig::default().service_name,
            vec![host.to_owned()],
        )])))
        .with_slap_trackers(Some(Vec::new()))
        .with_facilitator(Some(Arc::new(Scripted(output_with_a_disagreeing_hint()))))
}

fn wallet() -> ProtoWallet {
    ProtoWallet::new(Some(PrivateKey::from_bytes(&sha256(b"a reader")).unwrap()))
}

/// The store built over the caller's `Arc` asks that resolver: after one
/// `get` whose answer carries a disagreeing hint, the kept handle reads 1,
/// and the output, kept and counted, is the value answered.
#[tokio::test]
async fn a_store_over_a_shared_resolver_lends_its_caller_the_hint_count_815() {
    let resolver = Arc::new(
        LookupResolver::new(configuration("https://kv-shared-resolver-815.invalid"))
            .expect("a resolver"),
    );
    let store = GlobalKVStore::with_shared_resolver(
        wallet(),
        KVStoreConfig::default(),
        NetworkPreset::Local,
        Arc::clone(&resolver),
    );
    assert_eq!(resolver.txid_hint_contradictions(), 0);

    let entry = store.get(KEY, None).await.unwrap().expect("the token");
    assert_eq!(entry.value, VALUE);
    assert_eq!(resolver.txid_hint_contradictions(), 1);

    store.get(KEY, None).await.unwrap();
    assert_eq!(
        resolver.txid_hint_contradictions(),
        2,
        "one cumulative number for the resolver's life"
    );
}

/// The state the door answers: a store built by `with_resolver` owns the
/// resolver it is given, so a caller that builds a second resolver from a
/// clone of the same configuration reads 0 from it after the same `get`.
/// This test pins the state the new constructor answers and passes with or
/// without it; the file is red on the base through the tests beside it.
#[tokio::test]
async fn a_store_that_owns_its_resolver_leaves_a_callers_own_resolver_at_zero_815() {
    let configuration = configuration("https://kv-owned-resolver-815.invalid");
    let callers = LookupResolver::new(configuration.clone()).expect("a resolver");
    let stores = LookupResolver::new(configuration).expect("a resolver");
    let store = GlobalKVStore::with_resolver(
        wallet(),
        KVStoreConfig::default(),
        NetworkPreset::Local,
        stores,
    );

    let entry = store.get(KEY, None).await.unwrap().expect("the token");
    assert_eq!(entry.value, VALUE);
    assert_eq!(callers.txid_hint_contradictions(), 0);
}

/// A write door reads the current tokens through the same resolver: a
/// `remove` by a wallet that is not the token's controller finds no token of
/// its own, and the kept handle has counted the one output its read merged.
#[tokio::test]
async fn a_remove_over_a_shared_resolver_counts_its_read_of_the_current_tokens_815() {
    let resolver = Arc::new(
        LookupResolver::new(configuration("https://kv-shared-remove-815.invalid"))
            .expect("a resolver"),
    );
    let store = GlobalKVStore::with_shared_resolver(
        wallet(),
        KVStoreConfig::default(),
        NetworkPreset::Local,
        Arc::clone(&resolver),
    );
    let refused = store.remove(KEY, None).await;
    assert!(
        matches!(refused, Err(bsv_rs::Error::KvStoreKeyNotFound(_))),
        "{refused:?}"
    );
    assert_eq!(resolver.txid_hint_contradictions(), 1);
}

/// Every question a resolver's facilitator was asked: the host and the
/// service, in order.
type Asked = Arc<Mutex<Vec<(String, String)>>>;

/// A facilitator that writes each question down and answers the store's
/// lookup service with one token of the writing wallet's and every other
/// service, `ls_ship` among them, with no output.
struct Recording(Asked);

#[async_trait::async_trait]
impl OverlayLookupFacilitator for Recording {
    async fn lookup(
        &self,
        url: &str,
        question: &LookupQuestion,
        _timeout_ms: Option<u64>,
    ) -> bsv_rs::Result<LookupAnswer> {
        let asked = (url.to_owned(), question.service.clone());
        self.0.lock().unwrap().push(asked);
        let outputs = if question.service == KVStoreConfig::default().service_name {
            vec![proven_output(token_of(&writers_key())).0]
        } else {
            vec![]
        };
        Ok(LookupAnswer::OutputList { outputs })
    }
}

/// A resolver on the given network whose two services, the store's lookup
/// service and the broadcaster's `ls_ship`, are answered by one `.invalid`
/// host through the recording facilitator, no tracker asked.
fn recording_resolver(host: &str, asked: &Asked, network: NetworkPreset) -> LookupResolver {
    let services = [KVStoreConfig::default().service_name, "ls_ship".to_owned()];
    LookupResolver::new(
        LookupResolverConfig::default()
            .with_network_preset(network)
            .with_host_overrides(Some(
                services
                    .into_iter()
                    .map(|service| (service, vec![host.to_owned()]))
                    .collect(),
            ))
            .with_slap_trackers(Some(Vec::new()))
            .with_facilitator(Some(Arc::new(Recording(Arc::clone(asked))))),
    )
    .expect("a resolver")
}

/// The key of the wallet that writes: the scalar 9, `Counting::of_scalar`'s.
fn writers_key() -> PrivateKey {
    let mut scalar = [0u8; 32];
    scalar[31] = 9;
    PrivateKey::from_bytes(&scalar).unwrap()
}

/// A wallet that answers createAction with a signable transaction spending
/// the inputs asked and signAction with it signed, so a `set` over a token
/// the wallet controls reaches the store's broadcast.
fn writer() -> Counting {
    let mut wallet = Counting::of_scalar(9);
    wallet.create_from_request = true;
    *wallet.sign_mode.lock().unwrap() = "valid";
    wallet
}

/// A `set` over `store` of a key the wallet holds a token for: the lookup of
/// the current tokens and then the broadcast, whose host discovery is asked
/// of the store's own resolver. The discovery admits no host, so nothing is sent anywhere and
/// the broadcast answers that no host is interested; the store's resolver
/// was asked both questions at the one `.invalid` host and no other host was
/// asked anything.
async fn assert_the_discovery_asks_the_stores_resolver(
    store: GlobalKVStore<Counting>,
    host: &str,
    asked: &Asked,
    network: &str,
) {
    let refused = store.set(KEY, VALUE, None).await;
    match refused {
        Err(bsv_rs::Error::OverlayBroadcastFailed(description)) => assert_eq!(
            description,
            format!("No {network} hosts are interested in receiving this transaction.")
        ),
        other => panic!("the broadcast is reached and finds no host: {other:?}"),
    }
    let asked = asked.lock().unwrap().clone();
    let expected = [KVStoreConfig::default().service_name, "ls_ship".to_owned()]
        .map(|service| (host.to_owned(), service));
    assert_eq!(asked, expected);
}

/// The broadcaster a store builds for itself discovers its hosts through the
/// resolver the store was built over: the `ls_ship` question of a `set`
/// reaches the facilitator of the resolver the caller keeps.
#[tokio::test]
async fn a_set_over_a_shared_resolver_asks_it_for_the_broadcast_discovery_815() {
    let host = "https://kv-shared-discovery-815.invalid";
    let asked = Asked::default();
    let resolver = Arc::new(recording_resolver(host, &asked, NetworkPreset::Mainnet));
    let store = GlobalKVStore::with_shared_resolver(
        writer(),
        KVStoreConfig::default(),
        NetworkPreset::Mainnet,
        Arc::clone(&resolver),
    );
    assert_the_discovery_asks_the_stores_resolver(store, host, &asked, "mainnet").await;
    assert_eq!(resolver.txid_hint_contradictions(), 0);
}

/// The same for a store that owns the resolver it is given: `with_resolver`
/// hands that resolver to the store's broadcaster too.
#[tokio::test]
async fn a_set_over_an_owned_resolver_asks_it_for_the_broadcast_discovery_815() {
    let host = "https://kv-owned-discovery-815.invalid";
    let asked = Asked::default();
    let store = GlobalKVStore::with_resolver(
        writer(),
        KVStoreConfig::default(),
        NetworkPreset::Testnet,
        recording_resolver(host, &asked, NetworkPreset::Testnet),
    );
    assert_the_discovery_asks_the_stores_resolver(store, host, &asked, "testnet").await;
}
