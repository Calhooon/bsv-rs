//! The outward-request redirect rule (native; the `http` feature, which
//! bsv-rs#152 forbids on wasm32, so this module is absent from every wasm32
//! build).
//!
//! The reference refuses every redirect on each of its outward HTTP doors with
//! the fetch option `redirect: 'error'` (`ts-stack@edf6e03`
//! `packages/sdk/src/transaction/http/FetchHttpClient.ts:54`,
//! `.../transaction/http/BinaryFetchClient.ts:89`,
//! `.../auth/transports/SimplifiedFetchTransport.ts:128,212`,
//! `.../auth/clients/AuthFetch.ts:691`,
//! `.../overlay-tools/LookupResolver.ts:805`,
//! `.../overlay-tools/SHIPBroadcaster.ts:371`,
//! `.../storage/StorageDownloader.ts:154`,
//! `.../storage/StorageUploader.ts:337,405`,
//! `.../storage/PublicHTTPSFetch.ts:260`,
//! `.../wallet/substrates/HTTPWalletJSON.ts:310`,
//! `.../wallet/substrates/HTTPWalletWire.ts:61`), so a redirect is a thrown
//! fetch, never a followed hop: the chain is bounded to zero and a redirect to
//! any address, inside or outside the configured origin, is refused. reqwest's
//! own default follows up to ten hops ([`reqwest::redirect::Policy::default`]),
//! so a door built on `reqwest::Client::new()` replays its request to a host
//! the far side names. This builder gives the crate's outward doors that one
//! rule. The auth transports and the wallet substrates already hold it through
//! [`reqwest::redirect::Policy::none`] and a redirect-status refusal
//! (`src/auth/transports/http/client.rs`, `src/wallet/substrates/origin.rs`).
//!
//! The reference's wider public-address rule (`createPublicHTTPSFetch` /
//! `createPublicNetworkFetch`, `PublicHTTPSFetch.ts`: the configured host and
//! every DNS answer checked against `isPublicNetworkAddress`, the approved
//! answer pinned into the connection) is ported for the storage uploader's
//! configured URL (`crate::storage::storage_host`, #1066) and, at the overlay
//! lookup and broadcast facilitators' secure default, for the fetch-time DNS
//! answer ([`public_outward_client`], bsv-rs#1244): the discovered host's name
//! is resolved, every resolved address is checked against
//! [`crate::public_address::is_public_ip`], a non-public (or empty, or over
//! sixty-four) answer is refused before the connection, and the approved
//! addresses are pinned into it (reqwest connects to exactly the resolver's
//! output, so a second answer cannot swap an internal address in between the
//! check and the connect). The escape is the overlay `allow_http` flag (the
//! `local` network preset sets it): with it on the door uses the plain
//! [`outward_client`] and makes no address check, as the reference's overlay
//! fetch does on its `allowHTTP` path. The storage downloader and the
//! uploader's send path have no such escape in this crate, so their
//! fetch-time DNS form is not built here (see `class-table.md`).

// `transaction` gates the redirect-policy import and the four plain-client
// items below: every user of them (the `transaction` broadcasters', trackers'
// and fee models' `http` arms, and `mod public` for the `overlay`/`storage`
// doors, which require `transaction`) carries `transaction`, so under the
// `http` feature alone they would be dead code (bsv-rs#1244).
#[cfg(feature = "transaction")]
use reqwest::redirect::{Action, Attempt, Policy};

/// The words a refused redirect carries, surfaced through each door's own
/// error (reqwest wraps this string as the redirect error's source).
#[cfg(feature = "transaction")]
const REFUSED: &str = "the outward request does not follow redirects";

/// A redirect policy that refuses every redirect, as the reference's
/// `redirect: 'error'` refuses it: the chain is bounded to zero hops, so a
/// redirect to any address, inside or outside the configured origin, is
/// refused and the follow-up request is never sent.
#[cfg(feature = "transaction")]
pub(crate) fn no_redirect_policy() -> Policy {
    Policy::custom(|attempt: Attempt| -> Action { attempt.error(REFUSED) })
}

/// A [`reqwest::ClientBuilder`] whose redirect policy is
/// [`no_redirect_policy`]. A caller adds its own timeouts and pool before
/// `build` (the storage downloader keeps its request timeout this way).
#[cfg(feature = "transaction")]
pub(crate) fn outward_client_builder() -> reqwest::ClientBuilder {
    reqwest::Client::builder().redirect(no_redirect_policy())
}

/// A [`reqwest::Client`] that follows no redirect, the crate's shared outward
/// door. A build failure (a TLS backend that will not start) falls back to
/// `reqwest::Client::new()`, as the auth and wallet doors do; that fallback is
/// reached by no peer's input (a reqwest builder fails only when its TLS
/// backend cannot start, which `Client::new()` would panic on too).
#[cfg(feature = "transaction")]
pub(crate) fn outward_client() -> reqwest::Client {
    outward_client_builder()
        .build()
        .unwrap_or_else(|_| reqwest::Client::new())
}

// The overlay doors' fetch-time public-address check (bsv-rs#1244), the
// reference's `createPublicNetworkFetch` (`ts-stack@edf6e03`
// `packages/sdk/src/storage/PublicHTTPSFetch.ts:237-300`). `overlay` gates it:
// the overlay lookup and broadcast facilitators are the only secure-default
// doors this crate gives a resolver (the broadcasters and trackers talk to a
// configured host and get the redirect rule alone, as the reference's
// `FetchHttpClient` does).
#[cfg(feature = "overlay")]
mod public {
    use super::outward_client_builder;
    use reqwest::dns::{Addrs, Name, Resolve, Resolving};
    use std::net::{SocketAddr, ToSocketAddrs};
    use std::sync::Arc;

    /// The reference's `MAX_DNS_ADDRESSES` (`PublicHTTPSFetch.ts:51`).
    const MAX_DNS_ADDRESSES: usize = 64;

    /// The reference's refusal when a host resolves to no address, to more than
    /// [`MAX_DNS_ADDRESSES`], or to any non-public address
    /// (`PublicHTTPSFetch.ts:264`).
    const NON_PUBLIC: &str = "Restricted HTTPS request resolved to a non-public address";

    type BoxError = Box<dyn std::error::Error + Send + Sync>;

    /// The system resolver (`getaddrinfo`), the production inner of
    /// [`PublicAddressResolver`]; the reference's `defaultAddressResolver`
    /// (`PublicHTTPSFetch.ts:217-222`), which resolves every address verbatim.
    /// `getaddrinfo` is blocking, so it runs on the blocking pool, as reqwest's
    /// own `GaiResolver` does.
    struct SystemResolver;

    impl Resolve for SystemResolver {
        fn resolve(&self, name: Name) -> Resolving {
            let host = name.as_str().to_owned();
            Box::pin(async move {
                let addrs = tokio::task::spawn_blocking(move || {
                    (host.as_str(), 0u16)
                        .to_socket_addrs()
                        .map(std::iter::Iterator::collect::<Vec<SocketAddr>>)
                })
                .await
                .map_err(|e| -> BoxError { Box::new(e) })?
                .map_err(|e| -> BoxError { Box::new(e) })?;
                Ok::<Addrs, BoxError>(Box::new(addrs.into_iter()))
            })
        }
    }

    /// A [`Resolve`] that wraps an inner resolver, checks every resolved
    /// address against [`crate::public_address::is_public_ip`], and refuses the
    /// whole answer if it is empty, longer than [`MAX_DNS_ADDRESSES`], or holds
    /// any non-public address, as the reference's `createPublicNetworkFetch`
    /// does (`PublicHTTPSFetch.ts:258-265`). The approved answer is returned
    /// unchanged, so reqwest pins exactly those addresses into the connection
    /// (`dns::Resolve` is the only DNS reqwest performs for a named host), which
    /// closes the resolve/check/connect race the reference's `lookup` pin
    /// closes (`:267-283`).
    struct PublicAddressResolver {
        inner: Arc<dyn Resolve>,
    }

    impl Resolve for PublicAddressResolver {
        fn resolve(&self, name: Name) -> Resolving {
            let inner = self.inner.clone();
            Box::pin(async move {
                let addrs: Vec<SocketAddr> = inner.resolve(name).await?.collect();
                if addrs.is_empty()
                    || addrs.len() > MAX_DNS_ADDRESSES
                    || addrs
                        .iter()
                        .any(|a| !crate::public_address::is_public_ip(a.ip()))
                {
                    return Err(Box::<dyn std::error::Error + Send + Sync>::from(NON_PUBLIC));
                }
                Ok::<Addrs, BoxError>(Box::new(addrs.into_iter()))
            })
        }
    }

    /// A [`reqwest::Client`] that follows no redirect ([`outward_client_builder`])
    /// and resolves every named host through [`PublicAddressResolver`] over the
    /// system resolver: the overlay doors' secure default. A build failure falls
    /// back as [`super::outward_client`] does; that fallback is reached by no
    /// peer's input.
    pub(crate) fn public_outward_client() -> reqwest::Client {
        public_outward_client_over(Arc::new(SystemResolver))
    }

    /// [`public_outward_client`] over a given inner resolver: the production
    /// door passes the system resolver; a test passes a double, so no name
    /// lookup leaves the machine.
    pub(crate) fn public_outward_client_over(inner: Arc<dyn Resolve>) -> reqwest::Client {
        public_outward_client_builder_over(inner)
            .build()
            .unwrap_or_else(|_| reqwest::Client::new())
    }

    /// A [`reqwest::ClientBuilder`] that follows no redirect
    /// ([`outward_client_builder`]) and resolves every named host through
    /// [`PublicAddressResolver`] over the system resolver: the storage
    /// downloader adds its request timeout before `build`, as the overlay
    /// facilitators take the built [`public_outward_client`] (bsv-rs#1244).
    /// Only the storage downloader takes the builder, so it is `storage`-gated;
    /// the overlay doors take the built client above.
    #[cfg(feature = "storage")]
    pub(crate) fn public_outward_client_builder() -> reqwest::ClientBuilder {
        public_outward_client_builder_over(Arc::new(SystemResolver))
    }

    /// [`public_outward_client_builder`] over a given inner resolver.
    pub(crate) fn public_outward_client_builder_over(
        inner: Arc<dyn Resolve>,
    ) -> reqwest::ClientBuilder {
        outward_client_builder().dns_resolver(Arc::new(PublicAddressResolver { inner }))
    }

    #[cfg(test)]
    #[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code
    mod tests {
        use super::*;

        // A resolver double: every name resolves to a fixed address list, so no
        // real name lookup leaves the machine.
        struct Fixed(Vec<SocketAddr>);
        impl Resolve for Fixed {
            fn resolve(&self, _name: Name) -> Resolving {
                let addrs = self.0.clone();
                Box::pin(async move {
                    let addrs: Addrs = Box::new(addrs.into_iter());
                    Ok(addrs)
                })
            }
        }

        fn resolver(addrs: Vec<SocketAddr>) -> PublicAddressResolver {
            PublicAddressResolver {
                inner: Arc::new(Fixed(addrs)),
            }
        }

        async fn resolve(r: &PublicAddressResolver) -> Result<Vec<SocketAddr>, BoxError> {
            let name = "pinned.invalid".parse::<Name>().expect("a name");
            r.resolve(name).await.map(Iterator::collect)
        }

        // src/outward_client.rs: the resolver refuses a private resolved address.
        #[tokio::test]
        async fn the_resolver_refuses_a_private_resolved_address() {
            let r = resolver(vec!["10.0.0.1:0".parse().expect("addr")]);
            assert!(resolve(&r).await.is_err());
        }

        // src/outward_client.rs: a public answer is passed through unchanged
        // (the pin: reqwest connects to exactly these addresses).
        #[tokio::test]
        async fn the_resolver_passes_and_pins_a_public_answer() {
            let want: Vec<SocketAddr> = vec![
                "8.8.8.8:0".parse().expect("addr"),
                "1.1.1.1:0".parse().expect("addr"),
            ];
            let r = resolver(want.clone());
            assert_eq!(resolve(&r).await.expect("approved"), want);
        }

        // src/outward_client.rs: an empty answer is refused.
        #[tokio::test]
        async fn the_resolver_refuses_an_empty_answer() {
            let r = resolver(vec![]);
            assert!(resolve(&r).await.is_err());
        }

        // src/outward_client.rs: an answer over sixty-four addresses is refused.
        #[tokio::test]
        async fn the_resolver_refuses_over_sixty_four_addresses() {
            let many: Vec<SocketAddr> = (0..65)
                .map(|i| SocketAddr::from(([8, 8, 8, i as u8], 0)))
                .collect();
            let r = resolver(many);
            assert!(resolve(&r).await.is_err());
        }

        // src/outward_client.rs: an answer of exactly sixty-four public
        // addresses is at the bound and approved (the bound is inclusive).
        #[tokio::test]
        async fn the_resolver_passes_exactly_sixty_four_addresses() {
            let sixty_four: Vec<SocketAddr> = (0..64)
                .map(|i| SocketAddr::from(([8, 8, 8, i as u8], 0)))
                .collect();
            let r = resolver(sixty_four.clone());
            assert_eq!(resolve(&r).await.expect("approved"), sixty_four);
        }

        // src/outward_client.rs: a host that resolves to a non-public address is
        // refused BEFORE any request, so the server sees nothing.
        #[tokio::test]
        async fn a_private_resolved_host_is_refused_before_the_request() {
            use wiremock::matchers::method;
            use wiremock::{Mock, MockServer, ResponseTemplate};

            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .respond_with(ResponseTemplate::new(200).set_body_string("ok"))
                .mount(&server)
                .await;
            let port = server.address().port();
            // The double resolves the name to the loopback the server is on; the
            // check refuses loopback (non-public) before the connect, so the
            // request is never sent. A client without the check would connect
            // and the server would answer 200.
            let client = public_outward_client_over(Arc::new(Fixed(vec![SocketAddr::from((
                [127, 0, 0, 1],
                port,
            ))])));
            let refused = client
                .get(format!("http://pinned.invalid:{port}/"))
                .send()
                .await;
            assert!(refused.is_err(), "a private resolved host must be refused");
            assert!(
                server
                    .received_requests()
                    .await
                    .expect("recording")
                    .is_empty(),
                "the refusal is before the request"
            );
        }
    }
}

#[cfg(feature = "overlay")]
pub(crate) use public::public_outward_client;

// Only the storage downloader takes the builder form (bsv-rs#1244); the overlay
// doors take the built `public_outward_client`.
#[cfg(feature = "storage")]
pub(crate) use public::public_outward_client_builder;

// A test seam: the storage uploader's door test builds its client over a
// resolver double through this (bsv-rs#1244), so no name lookup leaves the
// machine. Not reached by any production path.
#[cfg(all(test, feature = "storage"))]
pub(crate) use public::public_outward_client_over;

#[cfg(all(test, feature = "transaction"))]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code
mod tests {
    use super::*;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    // A party of the test's own on a loopback port: no network, no default
    // port.
    #[tokio::test]
    async fn a_redirect_is_refused_not_followed() {
        let server = MockServer::start().await;
        // `/hop` answers a redirect to `/final`; `/final` answers 200. A
        // client that follows the hop reaches `/final` and answers Ok; this
        // client refuses the hop before the follow-up request is sent.
        Mock::given(method("GET"))
            .and(path("/hop"))
            .respond_with(ResponseTemplate::new(302).insert_header("location", "/final"))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/final"))
            .respond_with(ResponseTemplate::new(200).set_body_string("ok"))
            .mount(&server)
            .await;

        let refused = outward_client()
            .get(format!("{}/hop", server.uri()))
            .send()
            .await;
        let error = refused.expect_err("a redirect must be refused, not followed");
        assert!(
            error.is_redirect(),
            "the refusal is a redirect error: {error:?}"
        );
    }

    // src/outward_client.rs: the refusal is at the boundary (zero hops), not a
    // count: a 307, a 308 and a two-hop chain are each refused before any
    // follow-up, and `/final` is never reached.
    #[tokio::test]
    async fn every_redirect_status_and_a_chain_are_refused_before_any_follow_up() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/307"))
            .respond_with(ResponseTemplate::new(307).insert_header("location", "/final"))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/308"))
            .respond_with(ResponseTemplate::new(308).insert_header("location", "/final"))
            .mount(&server)
            .await;
        // A chain: /chain -> /hop2 -> /final. No hop is followed.
        Mock::given(method("GET"))
            .and(path("/chain"))
            .respond_with(ResponseTemplate::new(302).insert_header("location", "/hop2"))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/hop2"))
            .respond_with(ResponseTemplate::new(302).insert_header("location", "/final"))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/final"))
            .respond_with(ResponseTemplate::new(200).set_body_string("ok"))
            .mount(&server)
            .await;

        for route in ["/307", "/308", "/chain"] {
            let error = outward_client()
                .get(format!("{}{route}", server.uri()))
                .send()
                .await
                .expect_err("a redirect must be refused before any follow-up");
            assert!(error.is_redirect(), "{route}: a redirect error: {error:?}");
        }
        // `/final` was never requested: every refusal was before the follow-up.
        let seen = server.received_requests().await.expect("recording");
        assert!(
            seen.iter().all(|r| r.url.path() != "/final"),
            "no hop was followed to /final"
        );
    }

    #[tokio::test]
    async fn an_answer_with_no_redirect_is_made() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_string("ok"))
            .mount(&server)
            .await;
        let answer = outward_client()
            .get(server.uri())
            .send()
            .await
            .expect("an answer with no redirect is made");
        assert_eq!(answer.status().as_u16(), 200);
    }
}
