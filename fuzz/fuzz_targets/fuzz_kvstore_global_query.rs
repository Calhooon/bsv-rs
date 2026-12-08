#![no_main]
//! The key-value store's overlay read: `GlobalKVStore::get` and
//! `GlobalKVStore::query` over a lookup answer of one output, read through the
//! store's walk over a lookup's outputs (`src/kvstore/global_query.rs`): the
//! answer's BEEF, the output's locking script, the token's fields and
//! signature, the context the output is interpreted in, the token and the
//! history of the entry.
//!
//! The input: byte 0 the flags, byte 1 the output index the answer names, the
//! rest the answer's matter. Flag bit 0 set: the rest is the answer's BEEF as
//! given; clear: the rest is the locking script of output 0 of a transaction
//! of one made-up input, proven by a block of its own (a lone leaf at offset
//! 0), carried in the answer's BEEF. Bit 1 is not read: an output's context is
//! read by neither the resolver nor the store (the context an output is
//! interpreted in is the key's). Bit 2 set: `query` with no key (no context under which
//! the output is read); clear: `get` of the key `alpha` with its token and
//! history asked. An input shorter than 2 bytes is skipped.
//!
//! The resolver reaches no network: its one host is an override under the
//! `.invalid` name, it has no SLAP tracker, and its facilitator is the
//! target's own, answering every question with the output built here.
//!
//! The assertion: every answer is an `Ok` or an `Err`, never a panic; an entry
//! `get` answers is under the key asked, and its token, asked for, names the
//! output index the answer named.
use async_trait::async_trait;
use bsv_rs::kvstore::{GlobalKVStore, KVStoreConfig, KVStoreGetOptions, KVStoreQuery};
use bsv_rs::overlay::{
    LookupAnswer, LookupQuestion, LookupResolver, LookupResolverConfig, NetworkPreset,
    OutputListItem, OverlayLookupFacilitator,
};
use bsv_rs::script::LockingScript;
use bsv_rs::transaction::{
    Beef, MerklePath, MerklePathLeaf, Transaction, TransactionInput, TransactionOutput, Txid,
};
use bsv_rs::wallet::ProtoWallet;
use libfuzzer_sys::fuzz_target;
use std::collections::HashMap;
use std::sync::Arc;

/// A facilitator answering every question with the outputs given.
struct Answering(Vec<OutputListItem>);

#[async_trait]
impl OverlayLookupFacilitator for Answering {
    async fn lookup(
        &self,
        _url: &str,
        _question: &LookupQuestion,
        _timeout_ms: Option<u64>,
    ) -> bsv_rs::Result<LookupAnswer> {
        Ok(LookupAnswer::OutputList {
            outputs: self.0.clone(),
        })
    }
}

/// The BEEF of a proven transaction carrying `script` at output 0.
fn beef_of(script: LockingScript) -> Option<Vec<u8>> {
    let mut tx = Transaction::new();
    tx.add_input(TransactionInput::new(Txid::from_wire_bytes([0x11; 32]), 0))
        .ok()?;
    tx.add_output(TransactionOutput::new(1, script)).ok()?;
    let leaf = MerklePathLeaf::new_txid(0, tx.txid());
    let mut beef = Beef::new();
    let index = beef.merge_bump(MerklePath::new(900, vec![vec![leaf]]).ok()?);
    beef.merge_raw_tx(tx.to_binary(), Some(index)).ok()?;
    beef.to_binary().ok()
}

thread_local! {
    /// One runtime for the process's inputs, not one an input (#1215): a
    /// timer alone, no socket.
    static RUNTIME: tokio::runtime::Runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("a runtime");
}

fuzz_target!(|data: &[u8]| {
    let [flags, index, rest @ ..] = data else {
        return;
    };
    let beef = if flags & 1 == 1 {
        rest.to_vec()
    } else {
        let Ok(script) = LockingScript::from_binary(rest) else {
            return;
        };
        let Some(beef) = beef_of(script) else {
            return;
        };
        beef
    };
    let output = OutputListItem::new(beef, u32::from(*index));
    let config = KVStoreConfig::default();
    let Ok(resolver) = LookupResolver::new(
        LookupResolverConfig::default()
            .with_network_preset(NetworkPreset::Local)
            .with_facilitator(Some(Arc::new(Answering(vec![output]))))
            .with_slap_trackers(Some(vec![]))
            .with_host_overrides(Some(HashMap::from([(
                config.service_name.clone(),
                vec!["https://ls-kvstore-fuzz.invalid".to_string()],
            )]))),
    ) else {
        return;
    };
    let store = GlobalKVStore::with_resolver(
        ProtoWallet::new(None),
        config,
        NetworkPreset::Local,
        resolver,
    );
    if flags & 4 == 4 {
        let _ = RUNTIME.with(|runtime| runtime.block_on(store.query(KVStoreQuery::new())));
        return;
    }
    let options = KVStoreGetOptions::default()
        .with_include_token(true)
        .with_history(true);
    let answer = RUNTIME.with(|runtime| runtime.block_on(store.get("alpha", Some(options))));
    if let Ok(Some(entry)) = answer {
        assert_eq!(entry.key, "alpha", "an entry under another key: {entry:?}");
        let token = entry.token.as_ref().expect("a token, as asked");
        assert_eq!(
            token.output_index,
            u32::from(*index),
            "a token naming another output"
        );
    }
});
