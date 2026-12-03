#![no_main]
//! The UHRP advertisement reader at the storage downloader's door:
//! `StorageDownloader::resolve` over a lookup answer of one output, read
//! through the crate's `decodeAndVerifyUHRPAdvertisement` port
//! (`src/storage/advertisement.rs`), then bound to the file the URL names,
//! unexpired, one host per location (`StorageDownloader.ts:116-121`).
//!
//! The input: bytes 0 to 31 the file's hash (the URL asked is the one
//! `get_url_for_hash` writes for it), the rest the locking script of output 0
//! of a transaction of one made-up input, proven by a block of its own (a lone
//! leaf at offset 0), carried in the answer's BEEF. An input shorter than 32
//! bytes is skipped.
//!
//! The assertion: `resolve` returns, never panics; when it answers `Ok`, it
//! names at most one host, a location whose WHATWG scheme is `https` (the
//! reader admits a credential-free HTTPS location alone, returned as written).
//! The run proves no panic at the reader; that the harness reaches the reader
//! (the reference seed resolving to `https://host.example/file`) is held by
//! `tests/storage_advertisement_envelope_544.rs`'s construction, not by this
//! target.
use async_trait::async_trait;
use bsv_rs::overlay::{
    LookupAnswer, LookupQuestion, LookupResolver, LookupResolverConfig, OutputListItem,
    OverlayLookupFacilitator,
};
use bsv_rs::script::LockingScript;
use bsv_rs::storage::{get_url_for_hash, StorageDownloader, StorageDownloaderConfig};
use bsv_rs::transaction::{
    Beef, MerklePath, MerklePathLeaf, Transaction, TransactionInput, TransactionOutput, Txid,
};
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

/// A lookup output carrying `script` at output 0 of a proven transaction.
fn output_of(script: LockingScript) -> Option<OutputListItem> {
    let mut tx = Transaction::new();
    tx.add_input(TransactionInput::new(Txid::from_wire_bytes([0x11; 32]), 0))
        .ok()?;
    tx.add_output(TransactionOutput::new(1, script)).ok()?;
    let leaf = MerklePathLeaf::new_txid(0, tx.txid());
    let mut beef = Beef::new();
    let index = beef.merge_bump(MerklePath::new(900, vec![vec![leaf]]).ok()?);
    beef.merge_raw_tx(tx.to_binary(), Some(index)).ok()?;
    Some(OutputListItem::new(beef.to_binary().ok()?, 0))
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
    if data.len() < 32 {
        return;
    }
    let (hash, script) = data.split_at(32);
    let Ok(url) = get_url_for_hash(hash) else {
        return;
    };
    let Ok(script) = LockingScript::from_binary(script) else {
        return;
    };
    let Some(output) = output_of(script) else {
        return;
    };
    let Ok(resolver) = LookupResolver::new(
        LookupResolverConfig::default()
            .with_facilitator(Some(Arc::new(Answering(vec![output]))))
            .with_slap_trackers(Some(vec![]))
            .with_host_overrides(Some(HashMap::from([(
                "ls_uhrp".to_string(),
                vec!["https://ls-uhrp-fuzz.invalid".to_string()],
            )]))),
    ) else {
        return;
    };
    let downloader = StorageDownloader::new(
        StorageDownloaderConfig::default().with_resolver(Some(Arc::new(resolver))),
    );
    if let Ok(hosts) = RUNTIME.with(|runtime| runtime.block_on(downloader.resolve(&url))) {
        assert!(
            hosts.len() <= 1,
            "one output names at most one host: {hosts:?}"
        );
        for host in &hosts {
            assert!(
                reqwest::Url::parse(host).is_ok_and(|u| u.scheme() == "https"),
                "a host that is no https location: {host}"
            );
        }
    }
});
