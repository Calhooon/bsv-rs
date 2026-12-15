//! #816, line 2: the wallet PushDrop lock sites (the identity reveal, the
//! contacts manager, the registry, the local key-value store and, since the
//! issue's comment on it, the global key-value store) judge the
//! wallet's key text before any signature is asked, as the reference's
//! `PushDrop.lock` does (`ts-stack@edf6e03`
//! `packages/sdk/src/script/templates/PushDrop.ts:155-163` `getPublicKey`,
//! `:166-172` `toArray(publicKey, 'hex')`, which throws on a text that is not
//! hex, and only then `:173-185` `createSignature`). The four counterparts
//! call that one method (`IdentityClient.ts:502`, `ContactsManager.ts:767`,
//! `RegistryClient.ts:320,622`, `LocalKVStore.ts:487`). Until #816 each site
//! asked the key, then the signature, then read the key: a key text that is
//! not hex was refused after a `createSignature` the reference never makes
//! (a text that decodes as hex and is no key the reference signs for and
//! pushes, #782's residue (a); here it is refused after the key call alone).
//! Each site now locks through `PushDrop::lock_with_wallet` (#782). The
//! global store asked its signature and then its key until its own move
//! (`GlobalKVStore.ts:298-304`, the same `PushDrop.lock`): its tests here
//! were RED on that order.
//!
//! The issue's later comments, pinned here too: a key answer that decodes as
//! hex and is no key (the empty text, a `05` tag) at every site, through the
//! paths the four tests leave (`update_definition`, `IdentityClient::save_contact`,
//! `batch_set`, the local store with encryption on); and the lock's request
//! at every site on a key that is one: the counterparty and `forSelf` of the
//! reference's call (`IdentityClient.ts:502-509`, `ContactsManager.ts:767-772`,
//! `RegistryClient.ts:320`, `LocalKVStore.ts:487-492`,
//! `GlobalKVStore.ts:298-304`), the signature asked for the key's protocol,
//! key ID and counterparty, and both calls carrying the client's originator
//! (`new PushDrop(wallet, originator)`).
//!
//! The refusal tests assert the refusal's words (the parser's, unchanged by
//! #816) and then the calls: none after the lock key's `getPublicKey`, no
//! `createSignature`, no `createAction`. The request tests assert, on a key
//! that is one, the key request and the signature request that follows it.
//! No vector: the reference's order is read at the pin.
//!
//! Hermetic: the counting wallet of #318 (`tests/support/identity_reveal_wallet.rs`),
//! its derived-key answer replaced by a text that is no key where a test asks;
//! no network, no port.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code: a failed unwrap is the test failing

#[cfg(any(feature = "kvstore", feature = "registry", feature = "identity"))]
#[path = "support/identity_reveal_wallet.rs"]
mod identity_reveal_wallet;
#[cfg(feature = "registry")]
#[path = "support/registry_token_fields_543.rs"]
mod token_fields;

#[cfg(any(feature = "kvstore", feature = "registry", feature = "identity"))]
mod sites {
    use super::identity_reveal_wallet::{Counting, KeyForm};
    use bsv_rs::primitives::PublicKey;
    use bsv_rs::wallet::{Counterparty, ListOutputsResult, WalletInterface};

    /// The wallet's answer for a derived key: a text that is not hex, which
    /// the reference's `toArray(_, 'hex')` refuses (`Invalid hex string`,
    /// `primitives/hex.ts:6-17`) before `createSignature`.
    pub(crate) const NO_KEY: &str = "zz";

    fn no_key(_: &str) -> String {
        NO_KEY.to_string()
    }

    /// The scalar 9's wallet, every derived key answered `zz` (its identity
    /// key unchanged), nothing listed.
    pub(crate) fn wallet() -> Counting {
        let wallet = Counting::of_scalar(9);
        *wallet.key_form.lock().unwrap() = Some(no_key);
        *wallet.listed.lock().unwrap() = Some(ListOutputsResult {
            total_outputs: 0,
            beef: None,
            outputs: Vec::new(),
        });
        wallet
    }

    /// The words: the key parser's for the text, as before #816 (the
    /// refusal moved ahead of a wallet call, its text did not move). Then
    /// the calls: the lock key's `getPublicKey` is the last call the wallet
    /// saw, and no signature and no action was asked.
    pub(crate) fn assert_refused_before_any_signature<T: std::fmt::Debug>(
        site: &str,
        wallet: &Counting,
        answer: bsv_rs::Result<T>,
    ) {
        let error = answer.expect_err(site);
        assert_eq!(
            error,
            PublicKey::from_hex(NO_KEY).unwrap_err(),
            "{site}: the parser's words"
        );
        let asked = wallet.public_key_args.lock().unwrap().clone();
        let lock_keys = asked.iter().filter(|args| !args.identity_key).count();
        assert_eq!(lock_keys, 1, "{site}: the lock key asked once");
        let calls = wallet.calls();
        assert_eq!(
            calls.last(),
            Some(&"get_public_key"),
            "{site}: nothing asked after the key: {calls:?}"
        );
        assert!(
            !asked.last().unwrap().identity_key,
            "{site}: the last key asked is the lock's"
        );
        assert!(
            !calls.contains(&"create_signature"),
            "{site}: a signature was asked for a key text that is no key: {calls:?}"
        );
        assert!(
            wallet.signature_args.lock().unwrap().is_empty(),
            "{site}: createSignature's arguments"
        );
        assert!(!calls.contains(&"create_action"), "{site}: {calls:?}");
    }

    /// The originator every client of these tests is configured with.
    pub(crate) const ORIGINATOR: &str = "lock816.example";

    fn empty(_: &str) -> String {
        String::new()
    }

    /// The compressed answer under SEC 1's tag `05`: hex, 33 bytes, no key.
    fn tag_05(answer: &str) -> String {
        format!("05{}", &answer[2..])
    }

    /// Three answers that are no key: one that is not hex, and two that
    /// decode as hex (the reference signs for those and pushes them, #782's
    /// residue (a); here each is refused after the key call alone).
    pub(crate) const NO_KEYS: [(&str, KeyForm); 3] =
        [("not hex", no_key), ("empty", empty), ("tag 05", tag_05)];

    /// The scalar 9's wallet answering every derived key through `form`,
    /// nothing listed.
    pub(crate) fn wallet_answering(form: KeyForm) -> Counting {
        let wallet = wallet();
        *wallet.key_form.lock().unwrap() = Some(form);
        wallet
    }

    /// As `assert_refused_before_any_signature`, for any of `NO_KEYS`: the
    /// words are the key parser's for the text the wallet answered (the
    /// lock's key request asked again of a wallet of the same scalar, its
    /// answer put through `form`).
    pub(crate) async fn assert_refused_after_the_key<T: std::fmt::Debug>(
        site: &str,
        form: KeyForm,
        wallet: &Counting,
        answer: bsv_rs::Result<T>,
    ) {
        let error = answer.expect_err(site);
        let asked = wallet.public_key_args.lock().unwrap().clone();
        let lock_key = asked.last().expect(site).clone();
        assert!(
            !lock_key.identity_key,
            "{site}: the last key asked is the lock's"
        );
        let derived = Counting::of_scalar(9)
            .get_public_key(lock_key, None)
            .await
            .unwrap()
            .public_key;
        let text = form(&derived);
        assert_eq!(
            error,
            PublicKey::from_hex(&text).unwrap_err(),
            "{site}: the parser's words for {text:?}"
        );
        let calls = wallet.calls();
        assert_eq!(
            calls.last(),
            Some(&"get_public_key"),
            "{site}: nothing asked after the key: {calls:?}"
        );
        assert!(
            !calls.contains(&"create_signature") && !calls.contains(&"create_action"),
            "{site}: {calls:?}"
        );
        assert!(wallet.signature_args.lock().unwrap().is_empty(), "{site}");
    }

    /// The lock's request on a key that is one: every `getPublicKey` the
    /// wallet answered right before a `createSignature` is a lock's key
    /// request (`locks` of them), asked for `counterparty` with `for_self`,
    /// the signature asked for the same protocol, key ID and counterparty,
    /// and both calls carrying `ORIGINATOR`; the `n`th lock's key ID is
    /// `key_ids[n]` where `key_ids` names it (an empty slice names none).
    pub(crate) fn assert_lock_requests(
        site: &str,
        wallet: &Counting,
        locks: usize,
        counterparty: &Counterparty,
        for_self: bool,
        key_ids: &[&str],
    ) {
        let calls = wallet.calls();
        let originators = wallet.originators();
        let keys = wallet.public_key_args.lock().unwrap().clone();
        let signatures = wallet.signature_args.lock().unwrap().clone();
        let nth =
            |name: &str, upto: usize| calls[..=upto].iter().filter(|c| **c == name).count() - 1;
        let mut found = 0;
        for at in 0..calls.len().saturating_sub(1) {
            if calls[at] != "get_public_key" || calls[at + 1] != "create_signature" {
                continue;
            }
            let key = &keys[nth("get_public_key", at)];
            let signature = &signatures[nth("create_signature", at + 1)];
            assert!(!key.identity_key, "{site}: the lock's key is a derived one");
            assert_eq!(key.for_self, Some(for_self), "{site}: forSelf");
            assert_eq!(
                format!("{:?}", key.counterparty),
                format!("{:?}", Some(counterparty.clone())),
                "{site}: the key's counterparty"
            );
            assert_eq!(
                format!("{:?}", signature.counterparty),
                format!("{:?}", key.counterparty),
                "{site}: the signature's counterparty"
            );
            assert_eq!(
                format!("{:?}", Some(&signature.protocol_id)),
                format!("{:?}", key.protocol_id.as_ref()),
                "{site}: one protocol"
            );
            assert_eq!(
                Some(&signature.key_id),
                key.key_id.as_ref(),
                "{site}: one key ID"
            );
            if let Some(expected) = key_ids.get(found) {
                assert_eq!(
                    key.key_id.as_deref(),
                    Some(*expected),
                    "{site}: the lock's key ID is the entry's key"
                );
            }
            for call in [at, at + 1] {
                assert_eq!(
                    originators[call].as_deref(),
                    Some(ORIGINATOR),
                    "{site}: the originator of {}",
                    calls[call]
                );
            }
            found += 1;
        }
        assert_eq!(found, locks, "{site}: the locks asked: {calls:?}");
    }
}

/// `src/identity/reveal.rs` `identity_token` (`IdentityClient.ts:502-509`):
/// counterparty `anyone`, `forSelf` true, the certificate's JSON.
#[cfg(feature = "identity")]
#[tokio::test]
async fn the_identity_token_refuses_a_key_text_that_is_no_key_before_any_signature_is_asked_816() {
    use bsv_rs::identity::{IdentityClient, IdentityClientConfig};
    use bsv_rs::wallet::WalletCertificate;
    use serde_json::Value;
    let v: Value = serde_json::from_str(include_str!(
        "vectors/identity_reveal_create_action_315.json"
    ))
    .unwrap();
    let certificate: WalletCertificate = serde_json::from_value(v["certificate"].clone()).unwrap();
    let witness = &v["witnesses"][0];
    let names: Vec<String> = serde_json::from_value(witness["fields_to_reveal"].clone()).unwrap();
    let mut wallet = sites::wallet();
    wallet.keyring = Some(serde_json::from_value(witness["keyring"].clone()).unwrap());
    let client = IdentityClient::new(wallet.clone(), IdentityClientConfig::default());
    let answer = client.publicly_reveal_attributes(certificate, names).await;
    sites::assert_refused_before_any_signature("identity reveal", &wallet, answer);
}

/// `src/identity/contacts_actions.rs` `contact_lock`
/// (`ContactsManager.ts:748-772`): counterparty `self`, `forSelf` false, the
/// ciphertext.
#[cfg(feature = "identity")]
#[tokio::test]
async fn the_contact_lock_refuses_a_key_text_that_is_no_key_before_any_signature_is_asked_816() {
    use bsv_rs::identity::{Contact, ContactsManager, ContactsManagerConfig};
    use bsv_rs::primitives::PrivateKey;
    let wallet = sites::wallet();
    let manager = ContactsManager::new(wallet.clone(), ContactsManagerConfig::default());
    let contact = Contact::new(
        "Contact 816",
        PrivateKey::from_bytes(&[7; 32])
            .unwrap()
            .public_key()
            .to_hex(),
    );
    let answer = manager.add_contact(contact).await;
    sites::assert_refused_before_any_signature("contacts manager", &wallet, answer);
}

/// `src/registry/token.rs` `lock_definition` (`RegistryClient.ts:320`):
/// counterparty `anyone`, `forSelf` true, the data fields concatenated.
#[cfg(feature = "registry")]
#[tokio::test]
async fn the_registry_lock_refuses_a_key_text_that_is_no_key_before_any_signature_is_asked_816() {
    use bsv_rs::registry::{BasketDefinitionData, RegistryClient, RegistryClientConfig};
    let wallet = sites::wallet();
    let client = RegistryClient::new(wallet.clone(), RegistryClientConfig::new());
    let basket = BasketDefinitionData::new("basket_816", "Basket 816");
    let answer = client.register_definition(basket.into()).await;
    sites::assert_refused_before_any_signature("registry", &wallet, answer);
}

/// `src/kvstore/local_token.rs` `create_locking_script`
/// (`LocalKVStore.ts:486-492`): counterparty `self`, `forSelf` false, the
/// value.
#[cfg(feature = "kvstore")]
#[tokio::test]
async fn the_local_kvstore_lock_refuses_a_key_text_that_is_no_key_before_any_signature_is_asked_816(
) {
    use bsv_rs::kvstore::{KVStoreConfig, LocalKVStore};
    let wallet = sites::wallet();
    let config = KVStoreConfig::default().with_encrypt(false);
    let store = LocalKVStore::new(wallet.clone(), config).unwrap();
    let answer = store.set("alpha", "one", None).await;
    sites::assert_refused_before_any_signature("local store", &wallet, answer);
}

/// The identity module's lock paths, each over `wallet` with the client's
/// originator set: the reveal, `ContactsManager::add_contact` and
/// `IdentityClient::save_contact` (the identity client's own manager).
#[cfg(feature = "identity")]
mod identity_paths {
    use super::identity_reveal_wallet::Counting;
    use super::sites::ORIGINATOR;
    use bsv_rs::identity::{
        Contact, ContactsManager, ContactsManagerConfig, IdentityClient, IdentityClientConfig,
    };
    use bsv_rs::primitives::PrivateKey;
    use bsv_rs::wallet::WalletCertificate;
    use serde_json::Value;

    pub(crate) const PATHS: [&str; 3] = ["reveal", "add_contact", "save_contact"];

    fn contact() -> Contact {
        let key = PrivateKey::from_bytes(&[7; 32]).unwrap().public_key();
        Contact::new("Contact 816", key.to_hex())
    }

    pub(crate) async fn run(path: &str, mut wallet: Counting) -> (Counting, bsv_rs::Result<()>) {
        let config = IdentityClientConfig::default().with_originator(ORIGINATOR);
        let answer = match path {
            "reveal" => {
                let v: Value = serde_json::from_str(include_str!(
                    "vectors/identity_reveal_create_action_315.json"
                ))
                .unwrap();
                let certificate: WalletCertificate =
                    serde_json::from_value(v["certificate"].clone()).unwrap();
                let witness = &v["witnesses"][0];
                let names: Vec<String> =
                    serde_json::from_value(witness["fields_to_reveal"].clone()).unwrap();
                wallet.keyring = Some(serde_json::from_value(witness["keyring"].clone()).unwrap());
                IdentityClient::new(wallet.clone(), config)
                    .publicly_reveal_attributes(certificate, names)
                    .await
                    .map(|_| ())
            }
            "add_contact" => {
                let config = ContactsManagerConfig::default().with_originator(ORIGINATOR);
                ContactsManager::new(wallet.clone(), config)
                    .add_contact(contact())
                    .await
            }
            _ => {
                IdentityClient::new(wallet.clone(), config)
                    .save_contact(contact().to_displayable_identity(), None)
                    .await
            }
        };
        (wallet, answer)
    }
}

/// The registry's lock paths: `register_definition` and `update_definition`
/// (#548's recorded update of a basket token, its record honest).
#[cfg(feature = "registry")]
mod registry_paths {
    use super::identity_reveal_wallet::Counting;
    use super::sites::ORIGINATOR;
    use super::token_fields;
    use bsv_rs::primitives::from_hex;
    use bsv_rs::registry::{
        BasketDefinitionData, RegistryClient, RegistryClientConfig, RegistryRecord, TokenData,
    };
    use bsv_rs::transaction::{Beef, Transaction};
    use bsv_rs::wallet::SignableTransaction;
    use serde_json::{json, Value};

    pub(crate) const PATHS: [&str; 2] = ["register_definition", "update_definition"];

    pub(crate) async fn run(path: &str, mut wallet: Counting) -> (Counting, bsv_rs::Result<()>) {
        let config = RegistryClientConfig::new().with_originator(ORIGINATOR);
        if path == "register_definition" {
            let basket = BasketDefinitionData::new("basket_816", "Basket 816");
            let client = RegistryClient::new(wallet.clone(), config);
            let answer = client.register_definition(basket.into()).await;
            return (wallet, answer.map(|_| ()));
        }
        let v: Value =
            serde_json::from_str(include_str!("vectors/registry_unlocking_548.json")).unwrap();
        let case = v["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["operation"] == "update" && c["definition_type"] == "basket")
            .unwrap();
        let mut held = token_fields::definition(case);
        held.set_registry_operator(v["operator"].as_str().unwrap().to_string());
        let mut beef = Beef::new();
        beef.merge_transaction(Transaction::from_hex(case["source_tx"].as_str().unwrap()).unwrap());
        let record = RegistryRecord::new(
            held,
            TokenData::with_beef(
                case["txid"].as_str().unwrap().parse().unwrap(),
                0,
                1,
                case["locking_script"].as_str().unwrap().to_string(),
                beef.to_binary().unwrap().into(),
            ),
        );
        let updated = token_fields::definition(&json!({
            "definition_type": case["definition_type"],
            "definition": case["definition"],
        }));
        wallet.signable = Some(SignableTransaction {
            tx: from_hex(case["signable_tx"].as_str().unwrap()).unwrap(),
            reference: vec![0x52; 8],
        });
        let client = RegistryClient::new(wallet.clone(), config);
        let answer = client.update_definition(&record, updated).await;
        (wallet, answer.map(|_| ()))
    }
}

/// The key-value stores' lock paths: the local store's `set` with encryption
/// off and on and its `batch_set`, the global store's `set` and `batch_set`
/// (its lookup an injected facilitator that finds nothing at an `.invalid`
/// host, one host a store).
#[cfg(feature = "kvstore")]
mod kvstore_paths {
    use super::identity_reveal_wallet::Counting;
    use super::sites::ORIGINATOR;
    use bsv_rs::kvstore::{GlobalKVStore, KVStoreConfig, LocalKVStore};
    use bsv_rs::overlay::{
        LookupAnswer, LookupQuestion, LookupResolver, LookupResolverConfig, NetworkPreset,
        OverlayLookupFacilitator,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    pub(crate) const LOCAL: [&str; 3] = ["local set", "local set encrypted", "local batch_set"];
    pub(crate) const GLOBAL: [&str; 2] = ["global set", "global batch_set"];
    /// The entries of each `batch_set`.
    pub(crate) const BATCH: [(&str, &str); 2] = [("alpha", "one"), ("beta", "two")];

    struct NothingFound;

    #[async_trait::async_trait]
    impl OverlayLookupFacilitator for NothingFound {
        async fn lookup(
            &self,
            _url: &str,
            _question: &LookupQuestion,
            _timeout_ms: Option<u64>,
        ) -> bsv_rs::Result<LookupAnswer> {
            Ok(LookupAnswer::OutputList {
                outputs: Vec::new(),
            })
        }
    }

    fn global(wallet: &Counting) -> GlobalKVStore<Counting> {
        static HOSTS: AtomicUsize = AtomicUsize::new(0);
        let config = KVStoreConfig::default().with_originator(ORIGINATOR);
        let host = format!(
            "https://kvstore-816-{}.invalid",
            HOSTS.fetch_add(1, Ordering::Relaxed)
        );
        let mut overrides = std::collections::HashMap::<String, Vec<String>>::new();
        overrides.insert(config.service_name.clone(), vec![host]);
        let resolver = LookupResolver::new(
            LookupResolverConfig::default()
                .with_network_preset(NetworkPreset::Local)
                .with_facilitator(Some(Arc::new(NothingFound)))
                .with_slap_trackers(Some(Vec::new()))
                .with_host_overrides(Some(overrides)),
        )
        .expect("a resolver");
        GlobalKVStore::with_resolver(wallet.clone(), config, NetworkPreset::Local, resolver)
    }

    pub(crate) async fn run(path: &str, wallet: Counting) -> (Counting, bsv_rs::Result<()>) {
        let local = |encrypt| {
            let config = KVStoreConfig::default()
                .with_encrypt(encrypt)
                .with_originator(ORIGINATOR);
            LocalKVStore::new(wallet.clone(), config).unwrap()
        };
        let answer = match path {
            "local set" => local(false).set("alpha", "one", None).await.map(|_| ()),
            "local set encrypted" => local(true).set("alpha", "one", None).await.map(|_| ()),
            "local batch_set" => local(false).batch_set(&BATCH).await,
            "global set" => global(&wallet).set("alpha", "one", None).await.map(|_| ()),
            _ => global(&wallet).batch_set(&BATCH).await,
        };
        (wallet, answer)
    }
}

/// `src/kvstore/global_actions.rs` `token_lock` (`GlobalKVStore.ts:298-304`):
/// counterparty `anyone`, `forSelf` true, the fields concatenated. Until its
/// move onto the door the store asked the signature and then the key.
#[cfg(feature = "kvstore")]
#[tokio::test]
async fn the_global_kvstore_lock_refuses_a_key_text_that_is_no_key_before_any_signature_is_asked_816(
) {
    for path in kvstore_paths::GLOBAL {
        let (wallet, answer) = kvstore_paths::run(path, sites::wallet()).await;
        sites::assert_refused_before_any_signature(path, &wallet, answer);
    }
}

/// The global store's good path asks the key and then the signature, once a
/// lock, and nothing between them.
#[cfg(feature = "kvstore")]
#[tokio::test]
async fn the_global_kvstore_lock_asks_its_key_before_its_signature_816() {
    use bsv_rs::wallet::Counterparty;
    let wallet = identity_reveal_wallet::Counting::of_scalar(9);
    let (wallet, _) = kvstore_paths::run("global set", wallet).await;
    sites::assert_lock_requests(
        "global set",
        &wallet,
        1,
        &Counterparty::Anyone,
        true,
        &["alpha"],
    );
    let calls = wallet.calls();
    let key = calls.iter().rposition(|c| *c == "get_public_key").unwrap();
    let signature = calls.iter().position(|c| *c == "create_signature").unwrap();
    assert_eq!(signature, key + 1, "{calls:?}");
}

/// A key answer that is not hex, is empty or carries a `05` tag is refused
/// after the key call alone at every identity path.
#[cfg(feature = "identity")]
#[tokio::test]
async fn every_identity_lock_path_refuses_each_answer_that_is_no_key_after_the_key_alone_816() {
    for path in identity_paths::PATHS {
        for (name, form) in sites::NO_KEYS {
            let (wallet, answer) = identity_paths::run(path, sites::wallet_answering(form)).await;
            let site = format!("{path}, {name}");
            sites::assert_refused_after_the_key(&site, form, &wallet, answer).await;
        }
    }
}

/// The same at both registry paths.
#[cfg(feature = "registry")]
#[tokio::test]
async fn every_registry_lock_path_refuses_each_answer_that_is_no_key_after_the_key_alone_816() {
    for path in registry_paths::PATHS {
        for (name, form) in sites::NO_KEYS {
            let (wallet, answer) = registry_paths::run(path, sites::wallet_answering(form)).await;
            let site = format!("{path}, {name}");
            sites::assert_refused_after_the_key(&site, form, &wallet, answer).await;
        }
    }
}

/// The same at the local store's three paths and the global store's two; a
/// `batch_set` stops at its earliest entry's lock.
#[cfg(feature = "kvstore")]
#[tokio::test]
async fn every_kvstore_lock_path_refuses_each_answer_that_is_no_key_after_the_key_alone_816() {
    for path in kvstore_paths::LOCAL
        .into_iter()
        .chain(kvstore_paths::GLOBAL)
    {
        for (name, form) in sites::NO_KEYS {
            let (wallet, answer) = kvstore_paths::run(path, sites::wallet_answering(form)).await;
            let site = format!("{path}, {name}");
            sites::assert_refused_after_the_key(&site, form, &wallet, answer).await;
        }
    }
}

/// The identity paths' lock request: the reveal for `anyone` with `forSelf`
/// (`IdentityClient.ts:502-509`), a contact for `self` without it
/// (`ContactsManager.ts:767-772`, the reference's default), the originator
/// the client's on both calls.
#[cfg(feature = "identity")]
#[tokio::test]
async fn each_identity_lock_asks_the_references_key_request_under_its_originator_816() {
    use bsv_rs::wallet::Counterparty;
    for path in identity_paths::PATHS {
        let (wallet, _) = identity_paths::run(path, sites::wallet_answering(str::to_string)).await;
        let (counterparty, for_self) = match path {
            "reveal" => (Counterparty::Anyone, true),
            _ => (Counterparty::Self_, false),
        };
        sites::assert_lock_requests(path, &wallet, 1, &counterparty, for_self, &[]);
    }
}

/// The registry paths' lock request: `anyone` with `forSelf`
/// (`RegistryClient.ts:320`, `:622`).
#[cfg(feature = "registry")]
#[tokio::test]
async fn each_registry_lock_asks_the_references_key_request_under_its_originator_816() {
    use bsv_rs::wallet::Counterparty;
    for path in registry_paths::PATHS {
        let (wallet, _) = registry_paths::run(path, sites::wallet_answering(str::to_string)).await;
        sites::assert_lock_requests(path, &wallet, 1, &Counterparty::Anyone, true, &[]);
    }
}

/// The stores' lock request: the local store for `self` without `forSelf`
/// (`LocalKVStore.ts:487-492`), the global store for `anyone` with it
/// (`GlobalKVStore.ts:298-304`).
#[cfg(feature = "kvstore")]
#[tokio::test]
async fn each_kvstore_lock_asks_the_references_key_request_under_its_originator_816() {
    use bsv_rs::wallet::Counterparty;
    for path in kvstore_paths::LOCAL
        .into_iter()
        .chain(kvstore_paths::GLOBAL)
    {
        let (wallet, _) = kvstore_paths::run(path, sites::wallet_answering(str::to_string)).await;
        let (counterparty, for_self) = if path.starts_with("local") {
            (Counterparty::Self_, false)
        } else {
            (Counterparty::Anyone, true)
        };
        // The wallet double answers no transaction for the action (nothing
        // is broadcast), so a batch stops after its earliest entry's lock.
        sites::assert_lock_requests(path, &wallet, 1, &counterparty, for_self, &["alpha"]);
    }
}

/// A local `batch_set` whose actions complete locks each entry under its own
/// key: the earliest entry's lock asks key ID `alpha`, the next `beta`
/// (`LocalKVStore.ts:487-492`, the entry's key the key ID). The global batch
/// cannot reach its second lock with this double: its finished action fails
/// at the overlay broadcast, which no host here answers.
#[cfg(feature = "kvstore")]
#[tokio::test]
async fn a_local_batch_locks_each_entry_under_its_own_key_816() {
    use bsv_rs::script::{LockingScript, UnlockingScript};
    use bsv_rs::transaction::{Transaction, TransactionInput, TransactionOutput};
    use bsv_rs::wallet::Counterparty;
    // A funding source the double's signable transaction spends, each action
    // paying the outputs asked; its signAction answers the signed form.
    let mut source = Transaction::new();
    let mut input = TransactionInput::new("11".repeat(32).parse().unwrap(), 0);
    input.unlocking_script = Some(UnlockingScript::from_binary(&[0x51]).unwrap());
    source.add_input(input).unwrap();
    source
        .add_output(TransactionOutput::new(
            10,
            LockingScript::from_binary(&[0x51]).unwrap(),
        ))
        .unwrap();
    let wallet = sites::wallet_answering(str::to_string);
    *wallet.spending.lock().unwrap() = Some(source);
    *wallet.sign_mode.lock().unwrap() = "valid";
    let (wallet, answer) = kvstore_paths::run("local batch_set", wallet).await;
    answer.unwrap();
    let ids: Vec<_> = wallet
        .signature_args
        .lock()
        .unwrap()
        .iter()
        .map(|a| a.key_id.clone())
        .collect();
    assert_eq!(ids, ["alpha", "beta"]);
    sites::assert_lock_requests(
        "local batch_set",
        &wallet,
        2,
        &Counterparty::Self_,
        false,
        &["alpha", "beta"],
    );
}
