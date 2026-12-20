//! Hermetic serialization pins for `GlobalKVStore`'s per-key lock: two
//! concurrent mutations on the same key run in turn (the later one waits until the
//! earlier finishes, even when the earlier errors), while concurrent mutations on
//! distinct keys do not block each other.
#![cfg(feature = "kvstore")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use bsv_rs::kvstore::{GlobalKVStore, KVStoreConfig};
use bsv_rs::wallet::WalletInterface;
use bsv_rs::{Error, Result};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Notify, Semaphore};
use tokio::time::{sleep, timeout};

const VALID_KEY: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
const SAFETY_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug)]
struct GateInner {
    entered: AtomicUsize,
    in_flight: AtomicUsize,
    max_in_flight: AtomicUsize,
    release: Semaphore,
    on_enter: Notify,
}

impl GateInner {
    fn entered(&self) -> usize {
        self.entered.load(Ordering::SeqCst)
    }

    fn max_in_flight(&self) -> usize {
        self.max_in_flight.load(Ordering::SeqCst)
    }

    fn release_one(&self) {
        self.release.add_permits(1);
    }
}

#[derive(Debug, Clone)]
struct GateWallet {
    inner: Arc<GateInner>,
    park_count: usize,
}

impl GateWallet {
    fn pair(park_count: usize) -> (Self, Arc<GateInner>) {
        let inner = Arc::new(GateInner {
            entered: AtomicUsize::new(0),
            in_flight: AtomicUsize::new(0),
            max_in_flight: AtomicUsize::new(0),
            release: Semaphore::new(0),
            on_enter: Notify::new(),
        });
        (
            Self {
                inner: Arc::clone(&inner),
                park_count,
            },
            inner,
        )
    }

    async fn gate(&self) {
        let idx = self.inner.entered.fetch_add(1, Ordering::SeqCst);
        let active = self.inner.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
        self.inner.max_in_flight.fetch_max(active, Ordering::SeqCst);
        self.inner.on_enter.notify_waiters();
        if idx < self.park_count {
            drop(self.inner.release.acquire().await);
        }
        self.inner.in_flight.fetch_sub(1, Ordering::SeqCst);
    }
}

fn stop(method: &str) -> Error {
    Error::KvStoreError(format!("{method} stub refusal"))
}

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
        list_outputs(ListOutputsArgs) -> ListOutputsResult,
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

/// Waits until `want` callers have entered. The wait is registered before the count is read
/// (`Notified::enable`), so an entry between the read and the wait still wakes it: a
/// `notify_waiters` there would otherwise be lost and the test would sit out its timeout.
async fn wait_for_entered(gate: &GateInner, want: usize) {
    timeout(SAFETY_TIMEOUT, async {
        loop {
            let mut notified = std::pin::pin!(gate.on_enter.notified());
            notified.as_mut().enable();
            if gate.entered() >= want {
                break;
            }
            notified.await;
        }
    })
    .await
    .expect("caller reached gated create_signature");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn global_kvstore_serializes_same_key_and_releases_on_error() {
    let (wallet, gate) = GateWallet::pair(1);
    let store = Arc::new(GlobalKVStore::new(wallet, KVStoreConfig::default()));

    let first = tokio::spawn({
        let store = Arc::clone(&store);
        async move { store.set("shared-key", "v1", None).await }
    });
    wait_for_entered(&gate, 1).await;

    let second = tokio::spawn({
        let store = Arc::clone(&store);
        async move { store.set("shared-key", "v2", None).await }
    });

    // Yield generously so an unlocked second call would enter create_signature.
    sleep(Duration::from_millis(100)).await;
    assert_eq!(
        gate.entered(),
        1,
        "second set on the same key must wait while the key lock is held"
    );
    assert_eq!(gate.max_in_flight(), 1);

    // Release the earlier call; it returns Err and must release the key lock.
    gate.release_one();
    let r1 = timeout(SAFETY_TIMEOUT, first)
        .await
        .expect("first completed")
        .expect("first joined");
    assert!(r1.is_err());

    let r2 = timeout(SAFETY_TIMEOUT, second)
        .await
        .expect("second completed after lock release")
        .expect("second joined");
    assert!(r2.is_err());
    assert_eq!(gate.entered(), 2);
    assert_eq!(gate.max_in_flight(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn global_kvstore_allows_distinct_keys_concurrently() {
    let (wallet, gate) = GateWallet::pair(2);
    let store = Arc::new(GlobalKVStore::new(wallet, KVStoreConfig::default()));

    let alpha = tokio::spawn({
        let store = Arc::clone(&store);
        async move { store.set("alpha", "v1", None).await }
    });
    wait_for_entered(&gate, 1).await;

    let beta = tokio::spawn({
        let store = Arc::clone(&store);
        async move { store.set("beta", "v2", None).await }
    });
    wait_for_entered(&gate, 2).await;

    assert_eq!(
        gate.max_in_flight(),
        2,
        "distinct keys must not wait on each other"
    );

    gate.release_one();
    gate.release_one();
    assert!(timeout(SAFETY_TIMEOUT, alpha)
        .await
        .unwrap()
        .unwrap()
        .is_err());
    assert!(timeout(SAFETY_TIMEOUT, beta)
        .await
        .unwrap()
        .unwrap()
        .is_err());
}
