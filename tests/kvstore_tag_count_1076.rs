//! #1076: a `GlobalKVStore` token's tag array has no count cap. Each tag is
//! still a string of 1 to 256 UTF-8 bytes and unique, judged in that order,
//! as `validateKVStoreTags` judges them at the reference's head
//! (`ts-stack@57c5f13` `packages/sdk/src/kvstore/kvStoreTokenValidation.ts:57-72`,
//! `MAX_TAG_BYTES` at `:12`). Until #1076 the reader refused a token with more
//! than 32 tags (`KVStore tags must be a bounded array`) and `set` refused to
//! write one before the wallet was asked. Without the cap a tags field can
//! pass the reader's field and payload bounds, so `set` judges those bounds
//! too before the wallet is asked. Every token here is built by this
//! crate's own signer (`ProtoWallet`) and `PushDrop`, as `set` writes it.
#![cfg(feature = "kvstore")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "support/identity_reveal_wallet.rs"]
mod identity_reveal_wallet;

use bsv_rs::kvstore::{GlobalKVStore, KVStoreConfig, KVStoreInterpreter, KVStoreSetOptions};
use bsv_rs::overlay::{
    LookupAnswer, LookupQuestion, LookupResolver, LookupResolverConfig, NetworkPreset,
    OverlayLookupFacilitator,
};
use bsv_rs::primitives::{sha256, PrivateKey};
use bsv_rs::script::templates::PushDrop;
use bsv_rs::script::LockingScript;
use bsv_rs::wallet::{
    Counterparty, CreateSignatureArgs, KeyDeriverApi, ProtoWallet, Protocol, SecurityLevel,
};
use std::sync::Arc;

fn controller() -> PrivateKey {
    PrivateKey::from_bytes(&sha256(b"kvstore-tag-count-1076")).unwrap()
}

/// The reference writer's six-field token: `[1,"kvstore"]`, the key, the
/// value, the controller, the tags field as given, the controller's
/// signature over them for `anyone`, locked with its key for `anyone`.
fn token(tags_json: &str) -> LockingScript {
    let controller = controller();
    let wallet = ProtoWallet::new(Some(controller.clone()));
    let protocol = Protocol::new(SecurityLevel::App, "kvstore");
    let mut fields = vec![
        br#"[1,"kvstore"]"#.to_vec(),
        b"k".to_vec(),
        b"v".to_vec(),
        controller.public_key().to_compressed().to_vec(),
        tags_json.as_bytes().to_vec(),
    ];
    let signature = wallet
        .create_signature(CreateSignatureArgs {
            data: Some(fields.concat()),
            protocol_id: protocol.clone(),
            key_id: "k".to_owned(),
            counterparty: Some(Counterparty::Anyone),
            ..Default::default()
        })
        .unwrap()
        .signature;
    fields.push(signature);
    let lock = wallet
        .key_deriver()
        .derive_public_key(&protocol, "k", &Counterparty::Anyone, true)
        .unwrap();
    PushDrop::new(lock, fields).lock()
}

fn tags(count: usize) -> Vec<String> {
    (0..count).map(|i| format!("post:{i}")).collect()
}

/// A token of more than 32 unique tags, each 1 to 256 bytes, is read with
/// every tag in its order (the reference head's own test counts: 33, 60,
/// 240 and 1024), a 256-byte tag among them.
#[test]
fn a_tag_array_of_more_than_32_unique_bounded_tags_is_read_1076() {
    for count in [33, 60, 240, 1024] {
        let mut tags = tags(count);
        tags[count - 1] = "x".repeat(256);
        let script = token(&serde_json::to_string(&tags).unwrap());
        let entry = KVStoreInterpreter::interpret_script(&script, None)
            .unwrap_or_else(|| panic!("{count} tags are read"));
        assert_eq!(entry.tags, tags, "{count}");
        let fields = KVStoreInterpreter::extract_fields(&script).unwrap();
        assert_eq!(fields.tags_vec(), tags, "{count}");
    }
}

/// Past the former count the per-tag rules still hold: a repeated tag, an
/// empty one, one of 257 UTF-8 bytes (`é` written 128 times and one `a`) and a non-string
/// after 33 good tags refuse the token, as at the reference's head.
#[test]
fn past_32_tags_a_bad_tag_still_refuses_the_token_1076() {
    let good = serde_json::to_string(&tags(33)).unwrap();
    let head = &good[..good.len() - 1];
    for bad in [
        r#""post:0""#.to_owned(),
        r#""""#.to_owned(),
        format!("\"{}a\"", "é".repeat(128)),
        "42".to_owned(),
    ] {
        let script = token(&format!("{head},{bad}]"));
        assert!(
            KVStoreInterpreter::interpret_script(&script, None).is_none(),
            "{bad}"
        );
        assert!(
            KVStoreInterpreter::extract_fields(&script).is_none(),
            "{bad}"
        );
    }
}

/// The uniqueness rule is judged by an ordered set, so its cost grows as
/// n log n in the tags: a field of 120,000 unique tags (under the 1 MiB field
/// bound) is judged at once by both readers, the verifying one included, where a scan of the tags held so far per tag is
/// quadratic.
#[test]
fn a_field_of_120000_unique_tags_is_judged_at_once_1076() {
    let tags = (0..120_000).map(|i| format!("{i:x}")).collect::<Vec<_>>();
    let script = token(&serde_json::to_string(&tags).unwrap());
    let started = std::time::Instant::now();
    let fields = KVStoreInterpreter::extract_fields(&script).unwrap();
    assert_eq!(fields.tags_vec().len(), 120_000);
    assert_eq!(
        KVStoreInterpreter::interpret_script(&script, None)
            .unwrap()
            .tags
            .len(),
        120_000
    );
    // A guard against the quadratic scan (120,000 tags, about 7 billion
    // comparisons) and no measure of speed: thirty seconds, which a debug
    // build on a slow or loaded host does not reach (ten until a tag's run on
    // a slow hosted machine stopped on a timing of another test). The scan
    // planted on a scratch copy took 132.8 s on an Apple M-series host in a
    // debug build (both readers), where this test takes under a second.
    assert!(
        started.elapsed() < std::time::Duration::from_secs(30),
        "{:?}",
        started.elapsed()
    );
}

struct NoAnswer;

#[async_trait::async_trait]
impl OverlayLookupFacilitator for NoAnswer {
    async fn lookup(
        &self,
        _url: &str,
        _question: &LookupQuestion,
        _timeout_ms: Option<u64>,
    ) -> bsv_rs::Result<LookupAnswer> {
        Ok(LookupAnswer::OutputList { outputs: vec![] })
    }
}

fn store(
    wallet: identity_reveal_wallet::Counting,
    host: &str,
) -> GlobalKVStore<identity_reveal_wallet::Counting> {
    let config = KVStoreConfig::default();
    let resolver = LookupResolver::new(
        LookupResolverConfig::default()
            .with_network_preset(NetworkPreset::Local)
            .with_host_overrides(Some(std::collections::HashMap::from([(
                config.service_name.clone(),
                vec![host.to_owned()],
            )])))
            .with_slap_trackers(Some(Vec::new()))
            .with_facilitator(Some(Arc::new(NoAnswer))),
    )
    .expect("a resolver");
    GlobalKVStore::with_resolver(wallet, config, NetworkPreset::Local, resolver)
}

/// Without a count cap, tags can pass the reader's field bound (1 MiB) or,
/// beside a long value, its payload bound (1 MiB and 64 KiB): `set` refuses
/// both in the reader's words before the wallet is asked anything, so it
/// writes no token its own reader refuses.
#[tokio::test]
async fn set_with_tags_past_the_readers_bounds_is_refused_before_the_wallet_1076() {
    let long_tags = |count: usize| (0..count).map(|i| format!("{i:0>256}")).collect::<Vec<_>>();
    let cases = [
        (
            "v".to_owned(),
            long_tags(5000),
            "PushDrop token contains an oversized field",
        ),
        (
            "v".repeat(1024 * 1024),
            long_tags(300),
            "PushDrop token payload is too large",
        ),
    ];
    for (value, tags, words) in cases {
        let wallet = identity_reveal_wallet::Counting::of_scalar(9);
        let store = store(wallet.clone(), "https://kv-tag-bounds-1076.invalid");
        let options = KVStoreSetOptions::new().with_tags(tags);
        let result = store.set("k1", &value, Some(options)).await;
        assert_eq!(result, Err(bsv_rs::Error::KvStoreError(words.into())));
        assert!(wallet.calls().is_empty(), "{:?}", wallet.calls());
    }
}

/// `set` with more than 32 unique bounded tags is not refused by the tag
/// rule: the wallet is asked, where until #1076 the call was refused in
/// `KVStore tags must be a bounded array` before any wallet call.
#[tokio::test]
async fn set_with_more_than_32_tags_asks_the_wallet_1076() {
    let wallet = identity_reveal_wallet::Counting::of_scalar(9);
    let store = store(wallet.clone(), "https://kv-tag-count-1076.invalid");
    let options = KVStoreSetOptions::new().with_tags(tags(60));
    let result = store.set("k1", "v", Some(options)).await;
    assert_ne!(
        result,
        Err(bsv_rs::Error::KvStoreError(
            "KVStore tags must be a bounded array".into()
        ))
    );
    assert!(
        wallet.calls().contains(&"create_action"),
        "{:?}",
        wallet.calls()
    );
    let created = wallet.created.lock().unwrap();
    let script = LockingScript::from_binary(
        &created.as_ref().unwrap().outputs.as_ref().unwrap()[0].locking_script,
    )
    .unwrap();
    assert_eq!(
        KVStoreInterpreter::extract_fields(&script)
            .unwrap()
            .tags_vec(),
        tags(60)
    );
}
