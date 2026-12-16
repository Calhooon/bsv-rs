//! The two substrates' shared rules (#323): the reference's
//! `normalizeWalletHttpBaseUrl` and `toOriginHeader`
//! (`ts-stack@edf6e03` `packages/sdk/src/wallet/substrates/utils/toOriginHeader.ts`)
//! and the native client they build.
//!
//! # The client a call is made on (#1388)
//!
//! The one a caller gave to `with_client`, used as given, or, for a
//! substrate built by `new`, the pooled client of the tokio runtime the call
//! runs on ([`CallClient`]).
//!
//! One pooled client a runtime, because a pooled connection is driven by a
//! task of the runtime that opened it. So the key is the runtime, read where
//! the call runs and never where the substrate was built: a substrate built
//! under one runtime and called under another takes the client of the
//! runtime that calls. Calls under one runtime share its pool whichever
//! substrate built by `new` makes them, on whichever of the runtime's
//! threads.
//!
//! A kept client is handed out only while its runtime is shown running. Each
//! entry carries a witness the runtime is running, a token held by a task the
//! store spawns on that runtime, which the runtime drops when it stops (a
//! runtime drops its tasks on shutdown). tokio's identifier is unique among
//! running runtimes but may be reused once a runtime stops, so a key a later
//! runtime reuses never takes an earlier runtime's client: the earlier
//! entry's witness no longer shows its runtime running, and the later runtime
//! is given a client of its own.
//!
//! The store is the process's and holds at most [`MAX_RUNTIME_CLIENTS`]
//! clients, the one used longest ago leaving for a new runtime's. A runtime
//! whose client has left, or that never had one, is given a new client and
//! opens a connection: an absent entry costs a connection, never a wait. A
//! call with no running runtime current builds a client of its own, kept
//! nowhere.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use crate::wallet::validation::trim_js;
use crate::Error;
use reqwest::{Client, Url};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::Duration;
use tokio::runtime::{Handle, Id};
use tokio::task::AbortHandle;

/// The base URL's bound in UTF-16 units, as the reference measures it.
const MAX_BASE_URL_LENGTH: usize = 2048;

const NOT_AN_ORIGIN: &str = "Wallet HTTP baseUrl must be an exact HTTP(S) origin.";
const NOT_A_BARE_ORIGIN: &str =
    "Wallet HTTP baseUrl must be an HTTP(S) origin without credentials, path, query, or fragment.";
const CLEARTEXT: &str = "Wallet HTTP baseUrl may use cleartext HTTP only for a loopback host.";

/// The reference's `normalizeWalletHttpBaseUrl`: the base URL is an exact
/// HTTP(S) origin (no credentials, path, query or fragment; at most 2048
/// units; no surrounding whitespace), cleartext HTTP only for a loopback host
/// (`localhost`, `*.localhost`, `127.0.0.1`, `[::1]`); the answer is the
/// origin (`https://wallet.example.com:443/` is `https://wallet.example.com`).
pub(super) fn normalize_wallet_http_base_url(value: &str) -> Result<String, Error> {
    let refused = |words: &str| Error::WalletError(words.to_string());
    let length = value.encode_utf16().count();
    if !(1..=MAX_BASE_URL_LENGTH).contains(&length) || value != trim_js(value) {
        return Err(refused(NOT_AN_ORIGIN));
    }
    let parsed = Url::parse(value).map_err(|_| refused(NOT_AN_ORIGIN))?;
    let bare = matches!(parsed.scheme(), "http" | "https")
        && parsed.username().is_empty()
        && parsed.password().is_none()
        && parsed.path() == "/"
        && parsed.query().is_none_or(str::is_empty)
        && parsed.fragment().is_none_or(str::is_empty)
        && parsed.host_str().is_some();
    if !bare {
        return Err(refused(NOT_A_BARE_ORIGIN));
    }
    let host = parsed.host_str().unwrap_or_default();
    if parsed.scheme() == "http" && !is_loopback_hostname(host) {
        return Err(refused(CLEARTEXT));
    }
    Ok(parsed.origin().ascii_serialization())
}

/// The reference's `isLoopbackHostname`.
fn is_loopback_hostname(hostname: &str) -> bool {
    let normalized = hostname.to_lowercase();
    normalized == "localhost"
        || normalized.ends_with(".localhost")
        || normalized == "127.0.0.1"
        || normalized == "[::1]"
}

/// The reference's `toOriginHeader(originator, 'http')`: a scheme-prefixed
/// originator's URL origin (its path and query trimmed), else the origin of
/// `http://<originator>`. An originator `validate_originator` accepted is a
/// hostname, so the substrate always takes the second branch.
pub(super) fn to_origin_header(originator: &str) -> Result<String, Error> {
    if has_scheme(originator) {
        if let Ok(url) = Url::parse(originator) {
            return Ok(url.origin().ascii_serialization());
        }
    }
    Url::parse(&format!("http://{originator}"))
        .map(|url| url.origin().ascii_serialization())
        .map_err(|_| Error::WalletError(format!("Invalid originator value: {originator}")))
}

/// `^[a-z][a-z0-9+.-]*:\/\/` case-insensitively.
fn has_scheme(value: &str) -> bool {
    let Some((scheme, _)) = value.split_once("://") else {
        return false;
    };
    let mut bytes = scheme.bytes();
    bytes.next().is_some_and(|b| b.is_ascii_alphabetic())
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'.' | b'-'))
}

/// The client `new` builds: no redirect followed, the reference's
/// `redirect: 'error'`. A client handed to `with_client` is used as given.
///
/// Its connect phase is bounded ([`DEFAULT_WALLET_HTTP_CONNECT_TIMEOUT_MS`],
/// 30 s). TCP keepalive is written out at the values the library already set
/// ([`WALLET_HTTP_KEEPALIVE_IDLE_MS`], [`WALLET_HTTP_KEEPALIVE_INTERVAL_MS`],
/// [`WALLET_HTTP_KEEPALIVE_RETRIES`]), so a later default of the HTTP library
/// does not change it. The request itself is not bounded by a total by
/// default: a wallet call can wait on its user (`waitForAuthentication` until
/// the user signs in, `createAction` until the user approves), and the
/// reference's `HTTPWalletJSON` and `HTTPWalletWire` (a plain `fetch`) and
/// go-sdk's substrates (`http.DefaultClient`) set none either. A caller who
/// wants a ceiling on a call sets a deadline on the substrate
/// ([`crate::wallet::substrates::HttpWalletJson::with_deadline`]), or supplies
/// a client built with a total bound through the substrates' `with_client`; a
/// `with_client` client should follow no redirect either
/// (`reqwest::redirect::Policy::none()`), as one that follows a redirect
/// reaches its target before this crate's refusal reads the status.
///
/// A substrate built by `new` does not keep this client: each of its calls
/// takes the pooled one of the runtime it runs on (#1388, [`CallClient`]),
/// and this builds the client that store keeps for a runtime, or the client
/// of a call with no runtime.
pub(super) fn default_client() -> Result<Client, Error> {
    default_client_with_connect_timeout(DEFAULT_WALLET_HTTP_CONNECT_TIMEOUT_MS)
}

/// The default client's connect timeout, in milliseconds (30 s).
pub(super) const DEFAULT_WALLET_HTTP_CONNECT_TIMEOUT_MS: u64 = 30_000;

/// The default client's TCP keepalive idle time, in milliseconds: the time a
/// connection sits idle before a keepalive probe is sent. Written out at
/// reqwest 0.12's connector default (`src/async_impl/client.rs`,
/// `tcp_keepalive: Some(15 s)`), so a later reqwest default does not silently
/// change the wallet client's keepalive. Set on every platform.
pub(super) const WALLET_HTTP_KEEPALIVE_IDLE_MS: u64 = 15_000;

/// The default client's TCP keepalive interval, in milliseconds: the time
/// between probes once they begin. Reqwest 0.12's connector default
/// (`tcp_keepalive_interval: Some(15 s)`). Set on every platform.
pub(super) const WALLET_HTTP_KEEPALIVE_INTERVAL_MS: u64 = 15_000;

/// The default client's TCP keepalive probe count: the number of unanswered
/// probes before the connection is dropped. Reqwest 0.12's connector default
/// (`tcp_keepalive_retries: Some(3)`). Set on Linux and macOS; on Windows the
/// probe count is a system value that this count cannot set (socket2's
/// `TcpKeepalive::with_retries` is not compiled there), so there the idle and
/// interval are written out and the probe count is the system's.
pub(super) const WALLET_HTTP_KEEPALIVE_RETRIES: u32 = 3;

/// Builds the default wallet HTTP client with a connect timeout and the
/// keepalive written out, so a new request site on it cannot forget the
/// connect bound or the keepalive. Factored out so a test can build the same
/// client with a small connect bound.
pub(super) fn default_client_with_connect_timeout(
    connect_timeout_ms: u64,
) -> Result<Client, Error> {
    Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_millis(connect_timeout_ms))
        .tcp_keepalive(Duration::from_millis(WALLET_HTTP_KEEPALIVE_IDLE_MS))
        .tcp_keepalive_interval(Duration::from_millis(WALLET_HTTP_KEEPALIVE_INTERVAL_MS))
        .tcp_keepalive_retries(WALLET_HTTP_KEEPALIVE_RETRIES)
        .build()
        .map_err(|e| {
            Error::WalletError(format!(
                "failed to build the HTTP client: {}",
                crate::transaction::broadcasters::transport_fault::HttpError(&e)
            ))
        })
}

/// The runtimes whose pooled client the process keeps at one time. A process
/// running more than eight runtimes that call in rotation rebuilds a client
/// (and opens a connection) on each call past the cap; a caller in that layout
/// passes its own client through `with_client`.
pub(super) const MAX_RUNTIME_CLIENTS: usize = 8;

/// Each kept runtime's client, under a witness its runtime is running.
static RUNTIME_CLIENTS: Mutex<Kept<Id, Client>> = Mutex::new(Kept(Vec::new()));

/// The client a substrate makes its calls on.
#[derive(Clone)]
pub(super) enum CallClient {
    /// A caller's client, handed to `with_client`: used as given.
    Given(Client),
    /// `new`'s: the pooled client of the runtime each call runs on.
    OfTheRuntime,
}

impl CallClient {
    /// The client for a call made now, read where the call is polled.
    pub(super) fn for_call(&self) -> Result<Client, Error> {
        match self {
            Self::Given(client) => Ok(client.clone()),
            Self::OfTheRuntime => match Handle::try_current() {
                Ok(runtime) => of_the_runtime(
                    &RUNTIME_CLIENTS,
                    &runtime,
                    MAX_RUNTIME_CLIENTS,
                    default_client,
                ),
                Err(_) => default_client(),
            },
        }
    }

    /// The runtime an `OfTheRuntime` call would key on, read where it is
    /// read for the call itself; `None` for a caller's own client or with no
    /// running runtime current. The seam the cross-runtime tests read.
    #[cfg(test)]
    pub(super) fn keyed_runtime(&self) -> Option<Id> {
        match self {
            Self::Given(_) => None,
            Self::OfTheRuntime => Handle::try_current().ok().map(|runtime| runtime.id()),
        }
    }
}

/// The value `store` keeps for the running `handle`'s runtime, built by
/// `build` and kept under a fresh witness when the store has none still shown
/// running. The process's store is [`RUNTIME_CLIENTS`]; a test hands its own.
fn of_the_runtime<V: Clone>(
    store: &Mutex<Kept<Id, V>>,
    handle: &Handle,
    cap: usize,
    build: impl FnOnce() -> Result<V, Error>,
) -> Result<V, Error> {
    let runtime = handle.id();
    let kept = lock(store).take(runtime, &Weak::new(), None, None, cap);
    if let Some((kept, _)) = kept {
        return Ok(kept);
    }
    // Built outside the lock; a value that could not be built is not kept.
    let value = build()?;
    Ok(keep_built(store, handle, cap, value))
}

/// Keeps `built` for `handle`'s runtime under a fresh witness, or answers the
/// value another call kept for it earlier. The witness's task ends with its
/// entry: a witness whose value is not stored (a racing call kept one earlier)
/// is ended here, and an entry the store lets go of ends its own.
fn keep_built<V: Clone>(store: &Mutex<Kept<Id, V>>, handle: &Handle, cap: usize, built: V) -> V {
    let (alive, task) = runtime_witness(handle);
    let kept = lock(store).take(handle.id(), &alive, Some(&built), Some(&task), cap);
    match kept {
        Some((value, true)) => value,
        Some((value, false)) => {
            task.abort();
            value
        }
        None => {
            task.abort();
            built
        }
    }
}

/// A witness that `handle`'s runtime is running: a token held by a task
/// spawned on it, which the runtime drops when it stops, so the returned
/// [`Weak`] stops upgrading then. Relies only on tokio dropping a runtime's
/// tasks on shutdown. The task is ended by its [`AbortHandle`] when the
/// entry it witnesses leaves the store, so no task outlives its entry.
fn runtime_witness(handle: &Handle) -> (Weak<()>, AbortHandle) {
    let token = Arc::new(());
    let alive = Arc::downgrade(&token);
    let task = handle.spawn(async move {
        let _running = token;
        std::future::pending::<()>().await;
    });
    (alive, task.abort_handle())
}

/// The store, locked. The lock is held for one `take` alone, never across an
/// await, and a poisoned one is read as it stands: every state of the list is
/// whole.
fn lock<V>(store: &Mutex<Kept<Id, V>>) -> std::sync::MutexGuard<'_, Kept<Id, V>> {
    store.lock().unwrap_or_else(PoisonError::into_inner)
}

/// One kept value: its key, the witness its runtime is running, the value and
/// the witness's task, ended when the entry leaves.
type Entry<K, V> = (K, Weak<()>, V, Option<AbortHandle>);

/// At most `cap` values by key, the one taken longest ago in front; each
/// under a witness its runtime is running, read before it is handed out.
struct Kept<K, V>(Vec<Entry<K, V>>);

impl<K: PartialEq, V: Clone> Kept<K, V> {
    /// The value kept for `key` whose witness still shows its runtime
    /// running, moved to the back as the one taken last, with `false`. An
    /// entry whose witness no longer upgrades is dropped as if absent, so a
    /// key a later runtime reuses never takes a stopped runtime's value. With
    /// none kept running, `new` is kept under `alive` and `task` and answered
    /// with `true` (the front one leaving a full store, its task ended), and
    /// `None` when there is no `new`.
    fn take(
        &mut self,
        key: K,
        alive: &Weak<()>,
        new: Option<&V>,
        task: Option<&AbortHandle>,
        cap: usize,
    ) -> Option<(V, bool)> {
        if let Some(at) = self.0.iter().position(|(kept, _, _, _)| *kept == key) {
            if self
                .0
                .get(at)
                .is_some_and(|kept| kept.1.upgrade().is_some())
            {
                let entry = self.0.remove(at);
                let value = entry.2.clone();
                self.0.push(entry);
                return Some((value, false));
            }
            // The runtime that built this entry has stopped: drop the stale
            // entry and build a new one for the runtime asking now.
            end(self.0.remove(at));
        }
        let new = new?;
        if self.0.len() >= cap {
            end(self.0.remove(0));
        }
        self.0
            .push((key, alive.clone(), new.clone(), task.cloned()));
        Some((new.clone(), true))
    }
}

/// An entry leaving the store: its witness's task is ended with it.
fn end<K, V>(entry: Entry<K, V>) {
    if let Some(task) = entry.3 {
        task.abort();
    }
}

/// Runs `call`'s network future under the caller's `deadline`, when one is
/// set, and answers [`Error::WalletDeadlineExceeded`] if it passes. With no
/// deadline the future runs as it is: a wallet call waits on its user. The
/// future is polled once; a call cut at the deadline is not sent again, so
/// nothing is sent twice.
pub(super) async fn within_deadline<T>(
    deadline: Option<Duration>,
    call: &str,
    future: impl std::future::Future<Output = Result<T, Error>> + Send,
) -> Result<T, Error> {
    match deadline {
        None => future.await,
        Some(deadline) => match tokio::time::timeout(deadline, future).await {
            Ok(result) => result,
            Err(_elapsed) => Err(Error::WalletDeadlineExceeded {
                call: call.to_string(),
                deadline_ms: deadline_ms(deadline),
            }),
        },
    }
}

/// The deadline in whole milliseconds, saturated to `u64::MAX` rather than
/// overflowing: a `Duration` whose milliseconds exceed `u64::MAX` reports the
/// ceiling, never a panic.
fn deadline_ms(deadline: Duration) -> u64 {
    u64::try_from(deadline.as_millis()).unwrap_or(u64::MAX)
}

/// A redirect is refused, as the reference's `redirect: 'error'` refuses it:
/// the answer to a client that does not follow it.
pub(super) fn redirect_refused(status: reqwest::StatusCode, call: &str) -> Error {
    Error::WalletError(format!("HTTP {status} for {call}: a redirect is refused"))
}

#[cfg(test)]
#[path = "runtime_client_tests.rs"]
mod runtime_client_tests;

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)] // test code
    use super::*;

    fn refused(words: &str) -> Result<String, Error> {
        Err(Error::WalletError(words.to_string()))
    }

    #[test]
    fn a_base_url_is_its_origin() {
        for (given, origin) in [
            ("http://localhost:3321", "http://localhost:3321"),
            ("http://localhost:3321/", "http://localhost:3321"),
            ("http://wallet.localhost", "http://wallet.localhost"),
            ("http://127.0.0.1:8080", "http://127.0.0.1:8080"),
            ("http://[::1]:3301", "http://[::1]:3301"),
            ("HTTP://LOCALHOST:3321", "http://localhost:3321"),
            (
                "https://wallet.example.com:443",
                "https://wallet.example.com",
            ),
            ("https://localhost:2121", "https://localhost:2121"),
            ("https://w.example?", "https://w.example"),
            ("https://w.example#", "https://w.example"),
        ] {
            assert_eq!(
                normalize_wallet_http_base_url(given),
                Ok(origin.into()),
                "{given}"
            );
        }
    }

    #[test]
    fn a_base_url_that_is_not_an_exact_origin_is_refused_in_the_references_words() {
        for given in ["", " http://localhost", "http://localhost\n", "::"] {
            assert_eq!(
                normalize_wallet_http_base_url(given),
                refused(NOT_AN_ORIGIN),
                "{given:?}"
            );
        }
        let long = format!("https://{}.example", "a".repeat(MAX_BASE_URL_LENGTH));
        assert_eq!(
            normalize_wallet_http_base_url(&long),
            refused(NOT_AN_ORIGIN)
        );
        for given in [
            "https://w.example/api",
            "https://w.example/?a=1",
            "https://w.example/#f",
            "https://user@w.example",
            "https://user:pw@w.example",
            "ftp://w.example",
            "file:///tmp",
            "localhost:3321",
        ] {
            assert_eq!(
                normalize_wallet_http_base_url(given),
                refused(NOT_A_BARE_ORIGIN),
                "{given}"
            );
        }
        for given in [
            "http://w.example",
            "http://10.0.0.1:3321",
            "http://localhost.example",
        ] {
            assert_eq!(
                normalize_wallet_http_base_url(given),
                refused(CLEARTEXT),
                "{given}"
            );
        }
    }

    /// Measured on 2026-10-27 with the reference's `HTTPWalletJSON`
    /// constructor (`ts-stack@edf6e03`) under Node 22.18.0: U+FEFF is
    /// trimmed, so the base URL is not exact; U+0085 is kept, so a trailing
    /// one is a path and a leading one or one in the host does not parse.
    #[test]
    fn a_base_url_is_trimmed_as_javascript_trims_feff_and_not_u0085() {
        for given in [
            "https://wallet.example.com/\u{feff}",
            "\u{feff}https://wallet.example.com",
            "https://wallet.example.com\u{feff}",
            "\u{85}https://wallet.example.com",
            "https://wallet.example.com\u{85}",
        ] {
            assert_eq!(
                normalize_wallet_http_base_url(given),
                refused(NOT_AN_ORIGIN),
                "{given:?}"
            );
        }
        assert_eq!(
            normalize_wallet_http_base_url("https://wallet.example.com/\u{85}"),
            refused(NOT_A_BARE_ORIGIN)
        );
    }

    #[test]
    fn an_origin_header_is_the_originators_origin() {
        assert_eq!(
            to_origin_header("example.com"),
            Ok("http://example.com".into())
        );
        assert_eq!(
            to_origin_header("http://example.com"),
            Ok("http://example.com".into())
        );
        assert_eq!(
            to_origin_header("https://example.com/app?x=1"),
            Ok("https://example.com".into())
        );
        assert_eq!(
            to_origin_header("a b"),
            Err(Error::WalletError("Invalid originator value: a b".into()))
        );
    }

    /// #705: `has_scheme` is the reference's `/^[a-z][a-z0-9+.-]*:\/\//i`
    /// (`toOriginHeader.ts:3` at `ts-stack@edf6e03`): `localhost:3000` has
    /// none, so its origin is `http://localhost:3000` (a URL parse of the text
    /// alone reads `localhost` as a scheme, an opaque origin); `a:b_c://x` has
    /// none either (its text before `://` holds `:` and `_`), so it is read
    /// under `http://` and refused. Recorded in
    /// `tests/vectors/http_json_kill_705.json`'s `origin`. Kills `has_scheme`
    /// answering `true` and its `&&` read as `||`.
    #[test]
    fn an_origin_header_takes_the_scheme_only_where_the_reference_does_705() {
        let vector: serde_json::Value = crate::util::json::from_str(include_str!(
            "../../../tests/vectors/http_json_kill_705.json"
        ))
        .expect("the vector");
        assert_eq!(vector["source"], "ts-stack@edf6e03");
        let cases = vector["origin"].as_array().expect("origin cases");
        assert_eq!(cases.len(), 4);
        for case in cases {
            let originator = case["originator"].as_str().expect("originator");
            let reference = match case["reference"]["origin"].as_str() {
                Some(origin) => Ok(origin.to_owned()),
                None => Err(Error::WalletError(
                    case["reference"]["error"]
                        .as_str()
                        .expect("words")
                        .to_owned(),
                )),
            };
            assert_eq!(to_origin_header(originator), reference, "{originator}");
        }
    }

    #[test]
    fn the_default_wallet_http_connect_timeout_is_thirty_seconds_1162() {
        assert_eq!(DEFAULT_WALLET_HTTP_CONNECT_TIMEOUT_MS, 30_000);
        // The no-argument builder (used by both substrates' `new`) builds, and
        // carries no total and no read timeout: reqwest's `Debug` names a set
        // total by its type (`TotalTimeout`) and a read one as `read_timeout`;
        // the connect timeout lives in its connector. The control shows the
        // name is the one reqwest writes, so the check cannot pass vacuously.
        let control = reqwest::ClientBuilder::new()
            .timeout(std::time::Duration::from_secs(1))
            .build()
            .expect("control");
        assert!(format!("{control:?}").contains("TotalTimeout"));
        let client = format!("{:?}", default_client().expect("the default client builds"));
        assert!(
            !client.contains("TotalTimeout") && !client.contains("read_timeout"),
            "the default wallet client must carry no total request timeout: {client}"
        );
    }

    #[test]
    fn the_default_wallet_client_writes_out_the_keepalive_the_library_sets_1388() {
        // The keepalive is written out at reqwest 0.12's connector defaults
        // (`src/async_impl/client.rs`: idle 15 s, interval 15 s, 3 probes), so
        // a later reqwest default does not silently change it; it is not
        // tightened. reqwest's `Client` Debug does not surface keepalive, so
        // this pins the three constants against those defaults and that the
        // default client builds with them written out.
        assert_eq!(WALLET_HTTP_KEEPALIVE_IDLE_MS, 15_000);
        assert_eq!(WALLET_HTTP_KEEPALIVE_INTERVAL_MS, 15_000);
        assert_eq!(WALLET_HTTP_KEEPALIVE_RETRIES, 3);
        default_client().expect("the default client builds with the keepalive written out");
    }

    // A deadline reports whole milliseconds, and one whose milliseconds exceed
    // `u64::MAX` saturates to the ceiling rather than overflowing (#1388).
    #[test]
    fn a_deadlines_milliseconds_saturate_rather_than_overflow_1388() {
        assert_eq!(deadline_ms(Duration::from_millis(300)), 300);
        assert_eq!(deadline_ms(Duration::ZERO), 0);
        assert_eq!(deadline_ms(Duration::from_secs(u64::MAX)), u64::MAX);
    }

    // A wallet host that answers after a wait longer than the client's connect
    // bound (a user approving the call) is answered, not cut: the default
    // client bounds the connect phase. The same builder with the small
    // bound as a total cuts this answer at the bound.
    #[tokio::test]
    async fn the_default_wallet_client_waits_for_a_late_answer_1162() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = listener.accept() {
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf);
                // The user takes a while to approve: three times the bound.
                std::thread::sleep(std::time::Duration::from_millis(900));
                let _ = s.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Type: application/json\r\n\r\n{}",
                );
                let _ = s.flush();
            }
        });
        let client = default_client_with_connect_timeout(300).expect("build client");
        let resp = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            client.get(format!("http://{addr}/x")).send(),
        )
        .await
        .expect("a late answer must not hit the ceiling")
        .expect("a late answer is a success, not a timeout");
        assert!(resp.status().is_success());
    }
}
