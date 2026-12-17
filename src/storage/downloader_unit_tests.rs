#![cfg(test)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code
use super::*;

#[test]
fn test_config_default() {
    let config = StorageDownloaderConfig::default();
    assert_eq!(config.network_preset, NetworkPreset::Mainnet);
    assert!(config.resolver.is_none());
    assert_eq!(config.timeout_ms, None);
    assert!(!config.allow_http);
}

#[test]
fn test_downloader_creation() {
    let downloader = StorageDownloader::default();
    assert_eq!(downloader.timeout_ms(), None);
    assert_eq!(
        downloader.idle_timeout_ms(),
        DEFAULT_STORAGE_DOWNLOADER_IDLE_TIMEOUT_MS
    );
}

// src/storage/downloader.rs: the escape is off by default; the explicit
// flag and the `local` network preset each carry it (bsv-rs#1244).
#[test]
fn the_config_default_is_secure_and_the_escape_is_off() {
    assert!(!StorageDownloaderConfig::default().allow_http);
    assert!(!StorageDownloader::new(StorageDownloaderConfig::default()).allow_http);
    assert!(
        StorageDownloader::new(StorageDownloaderConfig::default().with_allow_http(true)).allow_http
    );
    assert!(
        StorageDownloader::new(
            StorageDownloaderConfig::default().with_network_preset(NetworkPreset::Local)
        )
        .allow_http,
        "the local preset carries the escape"
    );
}

// src/storage/downloader.rs: the secure default refuses a non-public host
// before any request (a party of the test's own on a loopback port; no
// network, no default port).
#[cfg(feature = "http")]
#[tokio::test]
async fn the_storage_download_secure_default_refuses_a_non_public_host_before_the_request() {
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(Vec::<u8>::new()))
        .mount(&server)
        .await;
    let port = server.address().port();

    let downloader = StorageDownloader::new(StorageDownloaderConfig::default());
    let client = build_downloader_client(
        downloader.allow_http,
        downloader.idle_timeout_ms,
        downloader.timeout_ms,
    )
    .expect("a client");
    let host = format!("http://127.0.0.1:{port}/");
    let refused = downloader
        .try_hosts(
            &client,
            "uhrp://test",
            std::slice::from_ref(&host),
            &[0u8; 32],
        )
        .await;
    assert!(refused.is_err(), "a non-public host must be refused");
    assert!(
        server
            .received_requests()
            .await
            .expect("recording")
            .is_empty(),
        "the refusal is before the request"
    );
}

// src/storage/downloader.rs: with the escape set the door uses the plain
// client and reaches the host (the content hash will not match, but the
// server receives the request).
#[cfg(feature = "http")]
#[tokio::test]
async fn the_storage_download_escape_reaches_the_host() {
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"content".to_vec()))
        .mount(&server)
        .await;
    let port = server.address().port();

    let downloader =
        StorageDownloader::new(StorageDownloaderConfig::default().with_allow_http(true));
    let client = build_downloader_client(
        downloader.allow_http,
        downloader.idle_timeout_ms,
        downloader.timeout_ms,
    )
    .expect("a client");
    let host = format!("http://127.0.0.1:{port}/");
    drop(
        downloader
            .try_hosts(
                &client,
                "uhrp://test",
                std::slice::from_ref(&host),
                &[0u8; 32],
            )
            .await,
    );
    assert!(
        !server
            .received_requests()
            .await
            .expect("recording")
            .is_empty(),
        "the escape reaches the host"
    );
}

/// The downloader forwards its configuration's parse budget to the resolver
/// it builds when none is given (bsv-rs#1390), so the resolver's own reads
/// and its default facilitator run under it. That resolver asks the preset's
/// hosts, so no hermetic lookup reaches it; the budget it holds is compared
/// by `Debug` (`BeefParseBudget` has no `PartialEq`). RED if `new` passes an
/// unbounded budget instead.
#[test]
fn the_downloaders_own_resolver_takes_its_configured_parse_budget_1390() {
    let low = BeefParseBudget::per_parse_bytes(Some(4 * 1024));
    let downloader = StorageDownloader::new(
        StorageDownloaderConfig::default().with_beef_parse_budget(low.clone()),
    );
    assert_eq!(
        format!("{:?}", downloader.resolver.beef_parse_budget()),
        format!("{low:?}"),
        "the configured budget reaches the downloader's own resolver"
    );
}
