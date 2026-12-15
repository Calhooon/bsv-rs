//! #1669: a `set` or `remove` cancelled while it holds a key's lock frees the
//! key for the next operation. The hold is an RAII guard
//! (`kvstore::key_lock::KeyLock`), so a drop at any await releases it and reaps
//! the entry; before #1669 the release was a plain statement after the work,
//! skipped when the future was dropped, and the key stayed wedged: the next
//! `set`/`remove` on it waited for a holder that would never return.
//!
//! Every test drives the public `set`/`remove` alone, so it reads RED on the
//! pre-#1669 code and GREEN after. It is hermetic: a mock wallet gates its
//! first `list_outputs` (the local store's first wallet call under the lock)
//! or `create_signature` (the global store's) on an in-process semaphore and
//! errors every other call, so nothing touches the network or a default port.
//! Each surviving caller runs under a 500 ms bound; no sleep is longer than it.
#![cfg(feature = "kvstore")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unused_async,
    clippy::too_many_lines
)]

use bsv_rs::kvstore::{GlobalKVStore, KVStoreConfig, LocalKVStore};
use bsv_rs::wallet::WalletInterface;
use bsv_rs::{Error, Result};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;
use tokio::time::{sleep, timeout};

/// A valid compressed secp256k1 key (the generator point), so the stores'
/// `PushDrop::lock_with_wallet` and `get_identity_key` read it without error
/// and reach the gated signing/listing call.
const VALID_KEY: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

/// The gate the mock wallet shares with the test: a count of its gated calls,
/// and a semaphore the first (holder) call waits on, so the test holds a
/// `set`/`remove` inside the key lock for as long as it likes.
#[derive(Debug)]
struct GateInner {
    calls: AtomicUsize,
    release: Semaphore,
}

impl GateInner {
    /// How many gated wallet calls have been reached so far.
    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    /// Lets the first (parked) gated call return.
    fn release_one(&self) {
        self.release.add_permits(1);
    }
}

/// A wallet whose first gated call parks until the test releases it (so the
/// holder stays inside the key lock), whose later gated calls return at once
/// (so the next caller runs to its own error), and whose every other call is
/// an error; nothing it does leaves the process.
#[derive(Debug, Clone)]
struct GateWallet {
    inner: Arc<GateInner>,
}

impl GateWallet {
    /// A wallet and the handle the test keeps to its gate.
    fn pair() -> (Self, Arc<GateInner>) {
        let inner = Arc::new(GateInner {
            calls: AtomicUsize::new(0),
            release: Semaphore::new(0),
        });
        (
            Self {
                inner: Arc::clone(&inner),
            },
            inner,
        )
    }

    /// The gate: the first call to reach it parks on the semaphore (the holder
    /// the test cancels, or releases by hand); every later call proceeds.
    async fn gate(&self) {
        if self.inner.calls.fetch_add(1, Ordering::SeqCst) == 0 {
            let _ = self.inner.release.acquire().await;
        }
    }
}

/// The wallet error every un-gated call returns: never reached by a passing
/// test's assertion beyond "the operation returned rather than wedging".
fn stop(method: &str) -> Error {
    Error::KvStoreError(format!("{method} is not needed for this test"))
}

/// Builds the `WalletInterface` impl in one block (`async_trait` rewrites the
/// whole impl, so the hand-written and generated methods live together): a
/// valid identity/derived key, the two gated calls, and an error for the rest.
macro_rules! gate_wallet_impl {
    (
        args { $( $am:ident ( $at:ident ) -> $ar:ident , )* }
        status { $( $sm:ident -> $sr:ident , )* }
    ) => {
        #[async_trait::async_trait]
        impl WalletInterface for GateWallet {
            async fn get_public_key(
                &self,
                _args: bsv_rs::wallet::GetPublicKeyArgs,
                _originator: Option<&str>,
            ) -> Result<bsv_rs::wallet::GetPublicKeyResult> {
                Ok(bsv_rs::wallet::GetPublicKeyResult {
                    public_key: VALID_KEY.to_string(),
                })
            }

            async fn list_outputs(
                &self,
                _args: bsv_rs::wallet::ListOutputsArgs,
                _originator: Option<&str>,
            ) -> Result<bsv_rs::wallet::ListOutputsResult> {
                self.gate().await;
                Err(stop("list_outputs"))
            }

            async fn create_signature(
                &self,
                _args: bsv_rs::wallet::CreateSignatureArgs,
                _originator: Option<&str>,
            ) -> Result<bsv_rs::wallet::CreateSignatureResult> {
                self.gate().await;
                Err(stop("create_signature"))
            }

            $(
                async fn $am(
                    &self,
                    _args: bsv_rs::wallet::$at,
                    _originator: Option<&str>,
                ) -> Result<bsv_rs::wallet::$ar> {
                    Err(stop(stringify!($am)))
                }
            )*

            $(
                async fn $sm(
                    &self,
                    _originator: Option<&str>,
                ) -> Result<bsv_rs::wallet::$sr> {
                    Err(stop(stringify!($sm)))
                }
            )*
        }
    };
}

gate_wallet_impl! {
    args {
        encrypt(EncryptArgs) -> EncryptResult,
        decrypt(DecryptArgs) -> DecryptResult,
        create_hmac(CreateHmacArgs) -> CreateHmacResult,
        verify_hmac(VerifyHmacArgs) -> VerifyHmacResult,
        verify_signature(VerifySignatureArgs) -> VerifySignatureResult,
        reveal_counterparty_key_linkage(RevealCounterpartyKeyLinkageArgs) -> RevealCounterpartyKeyLinkageResult,
        reveal_specific_key_linkage(RevealSpecificKeyLinkageArgs) -> RevealSpecificKeyLinkageResult,
        create_action(CreateActionArgs) -> CreateActionResult,
        sign_action(SignActionArgs) -> SignActionResult,
        abort_action(AbortActionArgs) -> AbortActionResult,
        list_actions(ListActionsArgs) -> ListActionsResult,
        internalize_action(InternalizeActionArgs) -> InternalizeActionResult,
        relinquish_output(RelinquishOutputArgs) -> RelinquishOutputResult,
        acquire_certificate(AcquireCertificateArgs) -> WalletCertificate,
        list_certificates(ListCertificatesArgs) -> ListCertificatesResult,
        prove_certificate(ProveCertificateArgs) -> ProveCertificateResult,
        relinquish_certificate(RelinquishCertificateArgs) -> RelinquishCertificateResult,
        discover_by_identity_key(DiscoverByIdentityKeyArgs) -> DiscoverCertificatesResult,
        discover_by_attributes(DiscoverByAttributesArgs) -> DiscoverCertificatesResult,
        get_header_for_height(GetHeaderArgs) -> GetHeaderResult,
    }
    status {
        is_authenticated -> AuthenticatedResult,
        wait_for_authentication -> AuthenticatedResult,
        get_height -> GetHeightResult,
        get_network -> GetNetworkResult,
        get_version -> GetVersionResult,
    }
}

/// A local store over a fresh gate.
fn local_store() -> (Arc<LocalKVStore<GateWallet>>, Arc<GateInner>) {
    let (wallet, gate) = GateWallet::pair();
    let store = LocalKVStore::new(wallet, KVStoreConfig::default()).unwrap();
    (Arc::new(store), gate)
}

/// A global store over a fresh gate. Its default mainnet resolver is never
/// dialled: `set`/`remove` reach the gated `create_signature` first.
fn global_store() -> (Arc<GlobalKVStore<GateWallet>>, Arc<GateInner>) {
    let (wallet, gate) = GateWallet::pair();
    let store = GlobalKVStore::new(wallet, KVStoreConfig::default());
    (Arc::new(store), gate)
}

/// Waits, under a bound shorter than any test's own, until the holder has
/// reached the gated wallet call; by then it holds the key's lock.
async fn wait_for_hold(gate: &GateInner) {
    timeout(Duration::from_millis(400), async {
        while gate.calls() == 0 {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the holder reached the gated wallet call");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cancelled_local_set_frees_the_key_1669() {
    let (store, gate) = local_store();

    let holder = tokio::spawn({
        let store = Arc::clone(&store);
        async move {
            let _ = store.set("alpha", "one", None).await;
        }
    });
    wait_for_hold(&gate).await;
    // Drop the holder's future while it holds alpha's lock.
    holder.abort();
    let _ = holder.await;

    // The next set on the same key must finish within the bound.
    let next = timeout(Duration::from_millis(500), store.set("alpha", "two", None)).await;
    assert!(
        next.is_ok(),
        "a cancelled holder left alpha wedged for the next set"
    );
    assert!(next.unwrap().is_err(), "the mock wallet refuses the work");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cancelled_local_waiter_frees_the_key_1669() {
    let (store, gate) = local_store();

    let holder = tokio::spawn({
        let store = Arc::clone(&store);
        async move {
            let _ = store.set("alpha", "one", None).await;
        }
    });
    wait_for_hold(&gate).await;

    // A second set queues behind the holder, then is cancelled.
    let waiter = tokio::spawn({
        let store = Arc::clone(&store);
        async move {
            let _ = store.set("alpha", "two", None).await;
        }
    });
    sleep(Duration::from_millis(150)).await;
    waiter.abort();
    let _ = waiter.await;

    // Let the holder finish and release alpha.
    gate.release_one();
    let _ = holder.await;

    let next = timeout(
        Duration::from_millis(500),
        store.set("alpha", "three", None),
    )
    .await;
    assert!(
        next.is_ok(),
        "a cancelled waiter corrupted alpha's lock queue"
    );
    assert!(next.unwrap().is_err(), "the mock wallet refuses the work");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cancelled_local_set_frees_only_its_own_key_1669() {
    let (store, gate) = local_store();

    let holder = tokio::spawn({
        let store = Arc::clone(&store);
        async move {
            let _ = store.set("alpha", "one", None).await;
        }
    });
    wait_for_hold(&gate).await;
    holder.abort();
    let _ = holder.await;

    // A different key was never locked by the cancelled holder (a control:
    // green on both the pre-#1669 and the fixed code; the wedge is per-key).
    let other = timeout(Duration::from_millis(500), store.set("beta", "v", None)).await;
    assert!(other.is_ok(), "an unrelated key must not be wedged");
    assert!(other.unwrap().is_err(), "the mock wallet refuses the work");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cancelled_global_set_frees_the_key_1669() {
    let (store, gate) = global_store();

    let holder = tokio::spawn({
        let store = Arc::clone(&store);
        async move {
            let _ = store.set("alpha", "one", None).await;
        }
    });
    wait_for_hold(&gate).await;
    holder.abort();
    let _ = holder.await;

    let next = timeout(Duration::from_millis(500), store.set("alpha", "two", None)).await;
    assert!(
        next.is_ok(),
        "a cancelled global holder left alpha wedged for the next set"
    );
    assert!(next.unwrap().is_err(), "the mock wallet refuses the work");
}
