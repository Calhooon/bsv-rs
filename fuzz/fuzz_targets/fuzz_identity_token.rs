#![no_main]
//! The identity client's readers of a revelation token (#1335): the two
//! `ls_identity` parsers (`IdentityClient::resolve_by_attributes` and
//! `discover_certificates`), each reading a lookup output's token through
//! `is_authenticated_token` and the canonical signed envelope
//! (`src/identity/client_token.rs`, `src/identity/token_envelope.rs`), and the
//! revocation's authenticated read (`IdentityClient::revoke_certificate_revelation`,
//! `src/identity/revoke.rs`) over a lookup answer of one output.
//!
//! The input: byte 0 the flags, byte 1 the output index the answer names, the
//! rest the answer's matter. Flag bit 0 set: the rest is the answer's BEEF as
//! given; clear: the rest is the locking script of output 0 of a transaction
//! of one made-up input, proven by a block of its own (a lone leaf at offset
//! 0), carried in the answer's BEEF. An input shorter than 2 bytes is skipped.
//!
//! The wallet is a `ProtoWallet` of the scalar 9, the subject of the recorded
//! revelation tokens the seeds carry; it makes no action, so the revocation
//! ends at its createAction at the latest.
//!
//! The resolver reaches no network: its one host is an override under the
//! `.invalid` name, it has no SLAP tracker, and its facilitator is the
//! target's own, answering every question with the output built here.
//!
//! The assertion: every answer is an `Ok` or an `Err`, never a panic; each
//! parser returns at most the one output the answer holds; and the
//! revocation never answers `Ok`, since the wallet makes no action.
use async_trait::async_trait;
use bsv_rs::identity::{IdentityClient, IdentityClientConfig};
use bsv_rs::overlay::{
    LookupAnswer, LookupQuestion, LookupResolver, LookupResolverConfig, NetworkPreset,
    OutputListItem, OverlayLookupFacilitator,
};
use bsv_rs::primitives::PrivateKey;
use bsv_rs::script::LockingScript;
use bsv_rs::transaction::{
    Beef, MerklePath, MerklePathLeaf, Transaction, TransactionInput, TransactionOutput, Txid,
};
use bsv_rs::wallet::ProtoWallet;
use libfuzzer_sys::fuzz_target;
use std::collections::HashMap;
use std::sync::Arc;

/// The serial number of the recorded certificate, 32 bytes of 2 in base64.
const SERIAL_NUMBER: &str = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=";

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

fn subject_key() -> PrivateKey {
    let mut scalar = [0u8; 32];
    scalar[31] = 9;
    PrivateKey::from_bytes(&scalar).expect("the scalar 9")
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
    let Ok(resolver) = LookupResolver::new(
        LookupResolverConfig::default()
            .with_network_preset(NetworkPreset::Local)
            .with_facilitator(Some(Arc::new(Answering(vec![output]))))
            .with_slap_trackers(Some(vec![]))
            .with_host_overrides(Some(HashMap::from([(
                "ls_identity".to_string(),
                vec!["https://ls-identity-fuzz.invalid".to_string()],
            )]))),
    ) else {
        return;
    };
    let key = subject_key();
    let subject = key.public_key().to_hex();
    let client = IdentityClient::with_resolver(
        ProtoWallet::new(Some(key)),
        IdentityClientConfig::default(),
        Arc::new(resolver),
    );
    RUNTIME.with(|runtime| {
        let attributes = vec![("email".to_string(), "alice@example.com".to_string())];
        if let Ok(identities) = runtime.block_on(client.resolve_by_attributes(attributes, false)) {
            assert!(identities.len() <= 1, "{} identities", identities.len());
        }
        if let Ok(certificates) = runtime.block_on(client.discover_certificates(&subject)) {
            assert!(
                certificates.len() <= 1,
                "{} certificates",
                certificates.len()
            );
        }
        let revoked = runtime.block_on(client.revoke_certificate_revelation(SERIAL_NUMBER));
        assert!(
            revoked.is_err(),
            "a revocation by a wallet that makes no action"
        );
    });
});
