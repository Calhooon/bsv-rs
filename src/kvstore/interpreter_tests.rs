//! Tests for the `KVStore` interpreter (moved to a sibling to keep `interpreter.rs`
//! under its ratchet line; the module is still `tests`, #843's structs change).
#![cfg(test)]

use super::*;
use crate::primitives::PrivateKey;
use crate::script::templates::PushDrop;
use crate::wallet::{KeyDeriver, Protocol};

#[test]
fn malformed_reference_token_tags_use_the_reference_words_and_order() {
    let recorded: serde_json::Value =
        serde_json::from_str(include_str!("../../tests/vectors/kvstore_tags_344.json")).unwrap();
    let cases = recorded["cases"].as_array().unwrap();
    let mut refused = 0;
    for case in cases.iter().filter(|case| {
        case["error"]
            .as_str()
            .is_some_and(|error| error.starts_with("KVStore "))
    }) {
        let script = LockingScript::from_hex(case["script"].as_str().unwrap()).unwrap();
        let token = PushDrop::decode_before(&script).unwrap();
        let tags = serde_json::from_slice(&token.fields[KvProtocolFields::TAGS]).unwrap();
        // Recorded under the pin's 32-entry cap; the head refuses its `null` (#1076).
        let words = if case["name"] == "33_tags_before_bad_element" {
            "KVStore tag has an invalid length"
        } else {
            case["error"].as_str().unwrap()
        };
        assert_eq!(
            validate_tags(&tags),
            Err(Error::KvStoreError(words.to_owned())),
            "{}",
            case["name"]
        );
        assert!(KVStoreInterpreter::extract_fields(&script).is_none());
        refused += 1;
    }
    assert_eq!(refused, 9);
}

/// The reference's signed token (#544): `[1, protocol]` as JSON, the
/// key, the value, the controller, the optional tags, then the
/// controller's signature over them for `anyone`, locked with its key
/// for `anyone` (`GlobalKVStore.ts`'s `PushDrop.lock(.., 'anyone', true,
/// true)`).
pub(crate) fn create_test_token(
    protocol_id: &str,
    key: &str,
    value: &str,
    controller: &PrivateKey,
    tags: Option<Vec<String>>,
) -> LockingScript {
    let protocol = Protocol::new(SecurityLevel::App, protocol_id);
    let mut fields = vec![
        serde_json::to_vec(&(1, protocol_id)).unwrap(),
        key.as_bytes().to_vec(),
        value.as_bytes().to_vec(),
        controller.public_key().to_compressed().to_vec(),
    ];

    if let Some(tags) = tags {
        let tags_json = serde_json::to_string(&tags).unwrap();
        fields.push(tags_json.as_bytes().to_vec());
    }

    let wallet = ProtoWallet::new(Some(controller.clone()));
    let signature = wallet
        .create_signature(crate::wallet::CreateSignatureArgs {
            data: Some(fields.concat()),
            protocol_id: protocol.clone(),
            key_id: key.into(),
            counterparty: Some(Counterparty::Anyone),
            ..Default::default()
        })
        .unwrap()
        .signature;
    fields.push(signature);
    let lock = KeyDeriver::new(Some(controller.clone()))
        .derive_public_key(&protocol, key, &Counterparty::Anyone, true)
        .unwrap();
    PushDrop::new(lock, fields).lock()
}

#[test]
fn test_interpret_basic_token() {
    let privkey = PrivateKey::random();

    let script = create_test_token("kvstore", "my_key", "my_value", &privkey, None);

    let entry = KVStoreInterpreter::interpret_script(&script, None);
    assert!(entry.is_some());

    let entry = entry.unwrap();
    assert_eq!(entry.key, "my_key");
    assert_eq!(entry.value, "my_value");
    assert_eq!(entry.protocol_id, "[1,\"kvstore\"]");
    assert_eq!(entry.tags, [] as [String; 0]);
}

#[test]
fn test_interpret_token_with_tags() {
    let privkey = PrivateKey::random();

    let tags = vec!["tag1".to_string(), "tag2".to_string()];
    let script = create_test_token(
        "kvstore",
        "my_key",
        "my_value",
        &privkey,
        Some(tags.clone()),
    );

    let entry = KVStoreInterpreter::interpret_script(&script, None);
    assert!(entry.is_some());

    let entry = entry.unwrap();
    assert_eq!(entry.tags, tags);
}

#[test]
fn test_interpret_with_context_match() {
    let privkey = PrivateKey::random();

    let script = create_test_token("kvstore", "my_key", "my_value", &privkey, None);

    let controller = privkey.public_key().to_hex();
    let ctx = KVStoreContext::new("my_key", "kvstore", &controller);
    let entry = KVStoreInterpreter::interpret_script(&script, Some(&ctx));
    assert!(entry.is_some());
    // The controller is compared without regard to case, and another
    // controller's context reads no value (`kvStoreInterpreter.ts:43`).
    let upper = KVStoreContext::new("my_key", "kvstore", controller.to_uppercase());
    assert!(KVStoreInterpreter::interpret_script(&script, Some(&upper)).is_some());
    let other = PrivateKey::random().public_key().to_hex();
    let ctx = KVStoreContext::new("my_key", "kvstore", other);
    assert!(KVStoreInterpreter::interpret_script(&script, Some(&ctx)).is_none());
}

#[test]
fn test_interpret_with_context_no_match() {
    let privkey = PrivateKey::random();

    let script = create_test_token("kvstore", "my_key", "my_value", &privkey, None);

    let ctx = KVStoreContext::new("other_key", "kvstore", privkey.public_key().to_hex());
    let entry = KVStoreInterpreter::interpret_script(&script, Some(&ctx));
    assert!(entry.is_none());
}

#[test]
fn test_extract_value() {
    let privkey = PrivateKey::random();

    let script = create_test_token("kvstore", "my_key", "the_value", &privkey, None);

    let value = KVStoreInterpreter::extract_value(&script);
    assert_eq!(value, Some("the_value".to_string()));
}

#[test]
fn test_is_kvstore_token() {
    let privkey = PrivateKey::random();
    let pubkey = privkey.public_key();

    let script = create_test_token("kvstore", "key", "value", &privkey, None);
    assert!(KVStoreInterpreter::is_kvstore_token(&script));

    // Non-KVStore PushDrop (too few fields)
    let small_pushdrop = PushDrop::new(pubkey, vec![b"only".to_vec(), b"two".to_vec()]);
    assert!(!KVStoreInterpreter::is_kvstore_token(
        &small_pushdrop.lock()
    ));
}

#[test]
fn test_extract_fields() {
    let privkey = PrivateKey::random();
    let pubkey = privkey.public_key();

    let tags = vec!["important".to_string()];
    let script = create_test_token(
        "kvstore",
        "my_key",
        "my_value",
        &privkey,
        Some(tags.clone()),
    );

    let fields = KVStoreInterpreter::extract_fields(&script);
    assert!(fields.is_some());

    let fields = fields.unwrap();
    assert_eq!(
        fields.protocol_id_string(),
        Some("[1,\"kvstore\"]".to_string())
    );
    assert_eq!(fields.key_string(), Some("my_key".to_string()));
    assert_eq!(fields.value_string(), Some("my_value".to_string()));
    assert_eq!(
        fields.controller_hex(),
        crate::primitives::to_hex(&pubkey.to_compressed())
    );
    assert!(fields.has_tags());
    assert_eq!(fields.tags_vec(), tags);
}

#[test]
fn test_kvstore_context() {
    let ctx = KVStoreContext::new("test_key", "kvstore", "02AB");
    assert_eq!(ctx.key, "test_key");
    assert_eq!(ctx.protocol_id, "kvstore");
    assert_eq!(ctx.controller, "02AB");
    // Each member is written as its byte length, a colon, then the member, the
    // controller in lower case (`Historian.ts:239,76` at `ts-stack@edf6e03`).
    assert_eq!(ctx.cache_key(), "7:kvstore8:test_key4:02ab");
}

#[test]
fn test_invalid_script_returns_none() {
    // Create a non-PushDrop script
    let script = LockingScript::from_asm("OP_DUP OP_HASH160 OP_EQUALVERIFY OP_CHECKSIG");
    assert!(
        script.is_err() || KVStoreInterpreter::interpret_script(&script.unwrap(), None).is_none()
    );
}

#[test]
fn test_verify_signature_missing() {
    let privkey = PrivateKey::random();
    let pubkey = privkey.public_key();

    // Create fields without signature
    let fields = KVStoreFields {
        protocol_id: b"kvstore".to_vec(),
        key: b"test_key".to_vec(),
        value: b"test_value".to_vec(),
        controller: pubkey.to_compressed().to_vec(),
        tags: None,
        signature: None,
        locking_public_key: pubkey,
    };

    // Should return false when signature is missing
    assert!(!KVStoreInterpreter::verify_signature(&fields, "kvstore"));
}

#[test]
fn test_verify_signature_empty() {
    let privkey = PrivateKey::random();
    let pubkey = privkey.public_key();

    // Create fields with empty signature
    let fields = KVStoreFields {
        protocol_id: b"kvstore".to_vec(),
        key: b"test_key".to_vec(),
        value: b"test_value".to_vec(),
        controller: pubkey.to_compressed().to_vec(),
        tags: None,
        signature: Some(vec![]),
        locking_public_key: pubkey,
    };

    // Should return false when signature is empty
    assert!(!KVStoreInterpreter::verify_signature(&fields, "kvstore"));
}

#[test]
fn test_verify_signature_invalid() {
    let privkey = PrivateKey::random();
    let pubkey = privkey.public_key();

    // Create fields with invalid signature bytes
    let fields = KVStoreFields {
        protocol_id: b"kvstore".to_vec(),
        key: b"test_key".to_vec(),
        value: b"test_value".to_vec(),
        controller: pubkey.to_compressed().to_vec(),
        tags: None,
        signature: Some(vec![1, 2, 3, 4, 5]), // Invalid DER signature
        locking_public_key: pubkey,
    };

    // Should return false for invalid signature
    assert!(!KVStoreInterpreter::verify_signature(&fields, "kvstore"));
}

#[test]
fn test_verify_signature_invalid_controller() {
    // Create fields with invalid controller bytes
    let fields = KVStoreFields {
        protocol_id: b"kvstore".to_vec(),
        key: b"test_key".to_vec(),
        value: b"test_value".to_vec(),
        controller: vec![0u8; 33], // Invalid pubkey (all zeros)
        tags: None,
        signature: Some(vec![1, 2, 3, 4]),
        locking_public_key: PrivateKey::random().public_key(),
    };

    // Should return false for invalid controller
    assert!(!KVStoreInterpreter::verify_signature(&fields, "kvstore"));
}

// ── entry_matches_query: the selector re-check on an overlay host's answer ──
// `entry_matches_query` is `pub(crate)`, so the integration suite cannot call
// it directly. On the real query path a keyed query is pre-filtered by
// `interpret`'s context and the writer stores the bare protocol name, so four
// of its guards are never exercised through the door. These unit tests reach
// each guard directly so none is a line the suite cannot see fail.
fn q() -> KVStoreQuery {
    KVStoreQuery::new()
}

fn kv(key: &str, controller: &str, protocol_id: &str, tags: &[&str]) -> KVStoreEntry {
    KVStoreEntry::new(key, "v", controller, protocol_id)
        .with_tags(tags.iter().map(|t| (*t).to_string()).collect())
}

#[test]
fn entry_matches_query_empty_query_keeps_every_entry() {
    let e = kv("k", "02aa", "kvstore", &["x"]);
    assert!(KVStoreInterpreter::entry_matches_query(&e, &q()));
}

#[test]
fn entry_matches_query_key_guard_drops_a_mismatched_key() {
    // Reachable only here: on the real path `interpret`'s context already drops
    // a wrong-key entry before this function is called, so the integration
    // suite never exercises this guard (it mirrors the reference's key check).
    let e = kv("k1", "02aa", "kvstore", &[]);
    assert!(KVStoreInterpreter::entry_matches_query(
        &e,
        &q().with_key("k1")
    ));
    assert!(!KVStoreInterpreter::entry_matches_query(
        &e,
        &q().with_key("k2")
    ));
}

#[test]
fn entry_matches_query_controller_compare_is_case_insensitive() {
    // Reference parity (`entry.controller.toLowerCase() !== query...toLowerCase()`):
    // the same key in another case still matches; a different key does not.
    let e = kv("k", "02abcdef", "kvstore", &[]);
    assert!(KVStoreInterpreter::entry_matches_query(
        &e,
        &q().with_controller("02ABCDEF")
    ));
    assert!(!KVStoreInterpreter::entry_matches_query(
        &e,
        &q().with_controller("03abcdef")
    ));
}

#[test]
fn entry_matches_query_protocol_matches_the_writers_bare_name() {
    // `set_internal` writes field 0 as the bare protocol name; the exact-string
    // disjunct keeps such a token under a matching protocol selector (removing
    // it would wrongly drop this crate's own written tokens).
    let e = kv("k", "02aa", "kvstore", &[]);
    assert!(KVStoreInterpreter::entry_matches_query(
        &e,
        &q().with_protocol_id("kvstore")
    ));
    assert!(!KVStoreInterpreter::entry_matches_query(
        &e,
        &q().with_protocol_id("otherproto")
    ));
}

#[test]
fn entry_matches_query_protocol_matches_the_app_level_tuple() {
    // A token whose field 0 is the reference's `[level, name]` JSON matches the
    // bare-name selector only at the App security level (level 1).
    let app = kv("k", "02aa", "[1,\"kvstore\"]", &[]);
    assert!(KVStoreInterpreter::entry_matches_query(
        &app,
        &q().with_protocol_id("kvstore")
    ));
    let non_app = kv("k", "02aa", "[2,\"kvstore\"]", &[]);
    assert!(!KVStoreInterpreter::entry_matches_query(
        &non_app,
        &q().with_protocol_id("kvstore")
    ));
}

#[test]
fn entry_matches_query_tag_mode_defaults_to_all() {
    // Reference parity (`query.tagQueryMode ?? 'all'`): with no mode set, every
    // queried tag must be present, so a missing tag drops the entry.
    let e = kv("k", "02aa", "kvstore", &["a"]);
    assert!(KVStoreInterpreter::entry_matches_query(
        &e,
        &q().with_tags(vec!["a".to_string()])
    ));
    assert!(!KVStoreInterpreter::entry_matches_query(
        &e,
        &q().with_tags(vec!["a".to_string(), "b".to_string()])
    ));
}

#[test]
fn entry_matches_query_tag_any_mode_keeps_on_one_present_tag() {
    let e = kv("k", "02aa", "kvstore", &["a"]);
    assert!(KVStoreInterpreter::entry_matches_query(
        &e,
        &q().with_tags(vec!["a".to_string(), "b".to_string()])
            .with_tag_query_mode("any")
    ));
    assert!(!KVStoreInterpreter::entry_matches_query(
        &e,
        &q().with_tags(vec!["c".to_string()])
            .with_tag_query_mode("any")
    ));
}
