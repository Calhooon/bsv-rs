//! The `KVStore` interpreter matches a token's controller against its context,
//! as the reference's does (#843, closing #544's residue).
//!
//! The reference's `KVContext` carries `key`, `protocolID` and `controller`
//! (`kvStoreInterpreter.ts:6-10` at `ts-stack@edf6e03`, the same at its head
//! `11faa7d16`), and its interpreter answers a value only for a token whose
//! key, protocol and controller are the context's, the controller compared in
//! lower case (`:39-46`). Until #843 `KVStoreContext` had no controller, so a
//! context read a token of any controller.
//!
//! The reference's recording is `vectors/token_envelope_544.json`'s `kvstore`
//! group: its context names the controller the cases' values were recorded
//! under. The other controller is the reference's own test's
//! (`__tests/kvStoreInterpreter.test.ts:259-267`, `03` and `11` thirty-two
//! times). The second test builds its token with this crate's own signer and
//! writer.
#![cfg(feature = "kvstore")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use bsv_rs::kvstore::{KVStoreContext, KVStoreInterpreter};
use bsv_rs::primitives::{sha256, PrivateKey};
use bsv_rs::script::templates::PushDrop;
use bsv_rs::script::LockingScript;
use bsv_rs::transaction::{Transaction, TransactionOutput};
use bsv_rs::wallet::{
    Counterparty, CreateSignatureArgs, KeyDeriverApi, ProtoWallet, Protocol, SecurityLevel,
};
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};
use serde_json::Value;
use std::collections::HashMap;

/// The reference's own test's other controller.
fn other_controller() -> String {
    format!("03{}", "11".repeat(32))
}

fn holding(script: LockingScript) -> Transaction {
    let mut tx = Transaction::new();
    tx.add_output(TransactionOutput::new(1, script)).unwrap();
    tx
}

#[test]
fn the_interpreter_matches_the_controller_as_the_reference_does_843() {
    let vector: Value =
        serde_json::from_str(include_str!("vectors/token_envelope_544.json")).unwrap();
    let kvstore = &vector["kvstore"];
    let key = kvstore["context"]["key"].as_str().unwrap();
    let controller = kvstore["context"]["controller"].as_str().unwrap();
    let cases = kvstore["cases"].as_array().unwrap();
    let mut read = 0;
    for case in cases {
        let script = LockingScript::from_hex(case["locking_script"].as_str().unwrap()).unwrap();
        let tx = holding(script);
        let answer = |controller: String| {
            let ctx = KVStoreContext::new(key, "kvstore", controller);
            KVStoreInterpreter::interpret(&tx, 0, Some(&ctx)).map(|entry| entry.value)
        };
        let name = &case["name"];
        // The recorded context: the reference's value, or none.
        assert_eq!(
            answer(controller.to_string()).as_deref(),
            case["value"].as_str(),
            "{name}"
        );
        // Compared in lower case on both sides (`:43`).
        assert_eq!(
            answer(controller.to_uppercase()).as_deref(),
            case["value"].as_str(),
            "{name}, the controller in upper case"
        );
        // Another controller's context reads no value (`:43-45`).
        assert_eq!(answer(other_controller()), None, "{name}");
        // A context naming no controller reads none either (`:35`, where the
        // reference answers nothing for a null controller).
        assert_eq!(answer(String::new()), None, "{name}");
        read += usize::from(case["value"].is_string());
    }
    assert_eq!((cases.len(), read), (7, 2), "the recording's census");
}

/// A token in the reference's form (#544), built by this crate's signer and
/// writer: `[1, "kvstore"]`, the key, the value, the controller, then the
/// controller's signature for `anyone`, locked with its key for `anyone`.
fn token(controller: &PrivateKey, key: &str, value: &str) -> LockingScript {
    let wallet = ProtoWallet::new(Some(controller.clone()));
    let protocol = Protocol::new(SecurityLevel::App, "kvstore");
    let mut fields = vec![
        br#"[1,"kvstore"]"#.to_vec(),
        key.as_bytes().to_vec(),
        value.as_bytes().to_vec(),
        controller.public_key().to_compressed().to_vec(),
    ];
    let signature = wallet
        .create_signature(CreateSignatureArgs {
            data: Some(fields.concat()),
            protocol_id: protocol.clone(),
            key_id: key.to_owned(),
            counterparty: Some(Counterparty::Anyone),
            ..Default::default()
        })
        .unwrap()
        .signature;
    fields.push(signature);
    let lock = wallet
        .key_deriver()
        .derive_public_key(&protocol, key, &Counterparty::Anyone, true)
        .unwrap();
    PushDrop::new(lock, fields).lock()
}

#[test]
fn a_context_reads_its_own_controllers_token_alone_843() {
    let seeded = |label: &str| PrivateKey::from_bytes(&sha256(label.as_bytes())).unwrap();
    let (ours, theirs) = (seeded("controller 843 a"), seeded("controller 843 b"));
    let script = token(&ours, "k1", "v");
    let context = |key: &str, protocol: &str, controller: &PrivateKey| {
        KVStoreContext::new(key, protocol, controller.public_key().to_hex())
    };
    let read = |ctx: &KVStoreContext| {
        KVStoreInterpreter::interpret_script(&script, Some(ctx)).map(|entry| entry.value)
    };
    assert_eq!(read(&context("k1", "kvstore", &ours)).as_deref(), Some("v"));
    // Each member alone decides: another key, protocol or controller reads none.
    assert_eq!(read(&context("k2", "kvstore", &ours)), None);
    assert_eq!(read(&context("k1", "another store", &ours)), None);
    assert_eq!(read(&context("k1", "kvstore", &theirs)), None);
    // The context is its three members, and its cache key holds all three,
    // the controller in lower case as the match reads it.
    let ctx = KVStoreContext::new("k1", "kvstore", "02AB");
    assert_eq!(
        (
            ctx.key.as_str(),
            ctx.protocol_id.as_str(),
            ctx.controller.as_str()
        ),
        ("k1", "kvstore", "02AB")
    );
    assert_eq!(ctx.cache_key(), "7:kvstore2:k14:02ab");
    assert_ne!(
        context("k1", "kvstore", &ours).cache_key(),
        context("k1", "kvstore", &theirs).cache_key()
    );
    // No context: any token is read (this crate's own door, stated: the
    // reference's interpreter answers nothing without a context).
    assert_eq!(
        KVStoreInterpreter::interpret_script(&script, None).map(|entry| entry.value),
        Some("v".to_string())
    );
}

#[test]
fn two_distinct_contexts_do_not_share_one_cache_key_1669() {
    // The cache key holds each member whole: two contexts whose members differ
    // produce two keys, so one entry's history cannot be read for another. The
    // key is composed as the reference composes its history key, each part
    // written as its length, a colon, then the part (`Historian.ts:239` and the
    // string branch of `stableContextKey`, `:76`, at `ts-stack@edf6e03`), so a
    // member that carries the colon still cannot shift into a neighbour.
    let a = KVStoreContext::new("user", "app:storage", "02ab");
    let b = KVStoreContext::new("storage:user", "app", "02ab");
    assert_ne!(a.protocol_id, b.protocol_id);
    assert_ne!(a.key, b.key);
    assert_ne!(a.cache_key(), b.cache_key());

    // The controller still decides, read in lower case either way.
    let upper = KVStoreContext::new("k1", "kvstore", "02AB");
    let lower = KVStoreContext::new("k1", "kvstore", "02ab");
    assert_eq!(upper.cache_key(), lower.cache_key());
    let other = KVStoreContext::new("k1", "kvstore", "03ab");
    assert_ne!(upper.cache_key(), other.cache_key());
}

/// Reads the cache key's composition back, sharing no code with
/// [`KVStoreContext::cache_key`]: a decimal byte length, a colon, then that many
/// bytes, three times, and nothing left over.
fn decode_three_parts(key: &str) -> Option<[String; 3]> {
    let mut rest: &[u8] = key.as_bytes();
    let mut parts: Vec<String> = Vec::with_capacity(3);
    for _ in 0..3 {
        let colon = rest.iter().position(|&b| b == b':')?;
        let (digits, after_colon) = rest.split_at(colon);
        let len: usize = std::str::from_utf8(digits).ok()?.parse().ok()?;
        let body = after_colon.get(1..)?;
        if body.len() < len {
            return None;
        }
        let (part, tail) = body.split_at(len);
        parts.push(String::from_utf8(part.to_vec()).ok()?);
        rest = tail;
    }
    if rest.is_empty() {
        parts.try_into().ok()
    } else {
        None
    }
}

#[test]
fn the_cache_key_reads_back_to_its_members_1669() {
    // Draw contexts whose members carry the colon, a space and digits (the
    // length prefix's own alphabet), then read each key back with a reader that
    // shares no code with the writer: it recovers the three members every time,
    // so two members can never be read as one. The controller comes back in
    // lower case, as the match reads it.
    let mut rng = StdRng::seed_from_u64(0x7999_1669_1669_1669);
    let alphabet = b"ab:019 A";
    let draw = |rng: &mut StdRng| -> String {
        let n = rng.random_range(0..=6);
        (0..n)
            .map(|_| *alphabet.get(rng.random_range(0..alphabet.len())).unwrap() as char)
            .collect()
    };
    let mut by_key: HashMap<String, (String, String, String)> = HashMap::new();
    for _ in 0..50_000 {
        let key = draw(&mut rng);
        let protocol_id = draw(&mut rng);
        let controller = draw(&mut rng);
        let cache_key = KVStoreContext::new(&key, &protocol_id, &controller).cache_key();
        let members = [
            protocol_id.clone(),
            key.clone(),
            controller.to_ascii_lowercase(),
        ];
        assert_eq!(decode_three_parts(&cache_key).as_ref(), Some(&members));
        // Distinct members never share a key; equal keys name equal members.
        let normalized = (protocol_id, key, controller.to_ascii_lowercase());
        if let Some(previous) = by_key.insert(cache_key.clone(), normalized.clone()) {
            assert_eq!(
                previous, normalized,
                "two contexts shared one key: {cache_key}"
            );
        }
    }
}
