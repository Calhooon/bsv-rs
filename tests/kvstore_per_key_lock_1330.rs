//! The local store's per-key lock: two mutations of one key (`set` against
//! `set`, `set` against `remove`) run in turn, never inside the wallet at once,
//! while two calls of different keys may.
//! The wallet's `list_outputs` yields to the runtime between entering and
//! leaving, so two calls the store lets through together overlap there; the
//! different-key control shows that the overlap is seen when it happens.
#![cfg(feature = "kvstore")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#[path = "support/identity_reveal_wallet.rs"]
mod identity_reveal_wallet;

use bsv_rs::kvstore::{KVStoreConfig, LocalKVStore};
use bsv_rs::wallet::*;
use bsv_rs::Error;
use identity_reveal_wallet::Counting;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

// How many times a listing yields while it is inside the wallet: enough for a
// second call the store let through to enter too.
const YIELDS: usize = 16;
const REFUSAL: &str = "list_outputs refused by the gated wallet";

#[derive(Debug)]
struct GatedWallet {
    inner: Counting,
    inside: Arc<AtomicUsize>,
    peak: Arc<AtomicUsize>,
    listings: Arc<AtomicUsize>,
}

macro_rules! gated_wallet {
    ($(($method:ident, $args:ty, $result:ty)),* $(,)?;
     $(($status:ident, $status_result:ty)),* $(,)?) => {
        #[async_trait::async_trait]
        impl WalletInterface for GatedWallet {
            async fn list_outputs(
                &self,
                _args: ListOutputsArgs,
                _originator: Option<&str>,
            ) -> bsv_rs::Result<ListOutputsResult> {
                self.listings.fetch_add(1, Ordering::SeqCst);
                let now = self.inside.fetch_add(1, Ordering::SeqCst) + 1;
                self.peak.fetch_max(now, Ordering::SeqCst);
                for _ in 0..YIELDS {
                    tokio::task::yield_now().await;
                }
                self.inside.fetch_sub(1, Ordering::SeqCst);
                Err(Error::WalletError(REFUSAL.into()))
            }

            $(async fn $method(
                &self,
                args: $args,
                originator: Option<&str>,
            ) -> bsv_rs::Result<$result> {
                self.inner.$method(args, originator).await
            })*

            $(async fn $status(&self, originator: Option<&str>) -> bsv_rs::Result<$status_result> {
                self.inner.$status(originator).await
            })*
        }
    };
}

gated_wallet! {
    (get_public_key, GetPublicKeyArgs, GetPublicKeyResult),
    (verify_signature, VerifySignatureArgs, VerifySignatureResult),
    (create_signature, CreateSignatureArgs, CreateSignatureResult),
    (create_action, CreateActionArgs, CreateActionResult),
    (sign_action, SignActionArgs, SignActionResult),
    (abort_action, AbortActionArgs, AbortActionResult),
    (encrypt, EncryptArgs, EncryptResult),
    (decrypt, DecryptArgs, DecryptResult),
    (create_hmac, CreateHmacArgs, CreateHmacResult),
    (verify_hmac, VerifyHmacArgs, VerifyHmacResult),
    (reveal_counterparty_key_linkage, WalletRevealCounterpartyArgs, RevealCounterpartyKeyLinkageResult),
    (reveal_specific_key_linkage, WalletRevealSpecificArgs, RevealSpecificKeyLinkageResult),
    (list_actions, ListActionsArgs, ListActionsResult),
    (internalize_action, InternalizeActionArgs, InternalizeActionResult),
    (relinquish_output, RelinquishOutputArgs, RelinquishOutputResult),
    (acquire_certificate, AcquireCertificateArgs, WalletCertificate),
    (list_certificates, ListCertificatesArgs, ListCertificatesResult),
    (prove_certificate, ProveCertificateArgs, ProveCertificateResult),
    (relinquish_certificate, RelinquishCertificateArgs, RelinquishCertificateResult),
    (discover_by_identity_key, DiscoverByIdentityKeyArgs, DiscoverCertificatesResult),
    (discover_by_attributes, DiscoverByAttributesArgs, DiscoverCertificatesResult),
    (get_header_for_height, GetHeaderArgs, GetHeaderResult);
    (is_authenticated, AuthenticatedResult),
    (wait_for_authentication, AuthenticatedResult),
    (get_height, GetHeightResult),
    (get_network, GetNetworkResult),
    (get_version, GetVersionResult),
}

struct Seen {
    peak: Arc<AtomicUsize>,
    listings: Arc<AtomicUsize>,
}

fn store() -> (LocalKVStore<GatedWallet>, Seen) {
    let peak = Arc::new(AtomicUsize::new(0));
    let listings = Arc::new(AtomicUsize::new(0));
    let wallet = GatedWallet {
        inner: Counting::of_scalar(9),
        inside: Arc::new(AtomicUsize::new(0)),
        peak: peak.clone(),
        listings: listings.clone(),
    };
    let store = LocalKVStore::new(wallet, KVStoreConfig::default()).unwrap();
    (store, Seen { peak, listings })
}

fn assert_refused(result: bsv_rs::Result<String>) {
    let error = result.expect_err("the gated wallet refuses every listing");
    assert!(
        error.to_string().contains(REFUSAL),
        "the set ended at the listing, not before it: {error}"
    );
}

#[tokio::test]
async fn two_sets_of_one_key_run_in_turn_1330() {
    let (store, seen) = store();
    let (first, second) = tokio::join!(
        store.set("alpha", "one", None),
        store.set("alpha", "two", None)
    );
    assert_refused(first);
    assert_refused(second);
    assert_eq!(
        seen.listings.load(Ordering::SeqCst),
        2,
        "each set reached the wallet"
    );
    assert_eq!(
        seen.peak.load(Ordering::SeqCst),
        1,
        "two sets of one key were inside the wallet at once: the per-key lock let both through"
    );

    // The lock is released after a refusal: a third set of the key reaches the wallet.
    assert_refused(store.set("alpha", "three", None).await);
    assert_eq!(seen.listings.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn a_set_and_a_remove_of_one_key_run_in_turn_1330() {
    let (store, seen) = store();
    let (set, removed) = tokio::join!(store.set("alpha", "one", None), store.remove("alpha", None));
    assert_refused(set);
    let error = removed.expect_err("the gated wallet refuses every listing");
    assert!(
        error.to_string().contains(REFUSAL),
        "the remove ended at the listing, not before it: {error}"
    );
    assert_eq!(
        seen.listings.load(Ordering::SeqCst),
        2,
        "the set and the remove each reached the wallet"
    );
    assert_eq!(
        seen.peak.load(Ordering::SeqCst),
        1,
        "a set and a remove of one key were inside the wallet at once: the per-key lock let both through"
    );
}

#[tokio::test]
async fn two_sets_of_different_keys_overlap_1330() {
    let (store, seen) = store();
    let (first, second) = tokio::join!(
        store.set("alpha", "one", None),
        store.set("beta", "two", None)
    );
    assert_refused(first);
    assert_refused(second);
    assert_eq!(seen.listings.load(Ordering::SeqCst), 2);
    assert_eq!(
        seen.peak.load(Ordering::SeqCst),
        2,
        "two sets of different keys did not overlap in the wallet, so the same-key test sees nothing"
    );
}
