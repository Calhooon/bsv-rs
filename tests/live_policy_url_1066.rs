//! `LivePolicy`'s policy URL is judged as the reference judges it (#1066).
//!
//! The reference's constructor refuses a `policyUrl` that is not an absolute
//! `http:` or `https:` URL with a host, `policyUrl must be an http(s) URL`
//! (`ts-stack@57c5f13` `packages/sdk/src/transaction/fee-models/LivePolicy.ts:56-57`,
//! `isHttpUrl` at `:159-166`). So do `with_url` and `with_config`, in those
//! words; a URL they accept is asked by `refresh`.
//!
//! Run with: `cargo test --features "full,http" --test live_policy_url_1066`

#![cfg(feature = "transaction")]

use bsv_rs::transaction::{LivePolicy, LivePolicyConfig};
use bsv_rs::Error;

const WORDS: &str = "policyUrl must be an http(s) URL";

/// Texts `new URL` refuses, or reads with another scheme or no host.
const NOT_HTTP_URLS: &[&str] = &[
    "",
    " ",
    "not a url",
    "/v1/policy",
    "arcade.example.com/v1/policy",
    "https://",
    "ftp://arcade.example.com/v1/policy",
    "file:///etc/policy",
    "mailto:fees@arcade.example.com",
    "ws://arcade.example.com/v1/policy",
    // the WHATWG edges, each `false` under Node v23.10.0's `new URL`
    "http://:8080/v1/policy",
    "http://arcade.example.com:65536/v1/policy",
    "http://1.2.3.4.5/v1/policy",
    "http://[::1/v1/policy",
    "http://arc ade.example.com/v1/policy",
];

/// Texts `new URL` reads as an absolute `http:` or `https:` URL with a host.
const HTTP_URLS: &[&str] = &[
    "https://arcade.example.com/v1/policy",
    "http://arcade.example.com:8080/v1/policy",
    "http:arcade.example.com/v1/policy",
    "HTTPS://ARCADE.EXAMPLE.COM/v1/policy",
    "  https://arcade.example.com/v1/policy  ",
    "https://127.0.0.1/v1/policy",
    // the WHATWG edges, each `true` under Node v23.10.0's `new URL`
    "https://user:pass@arcade.example.com/v1/policy",
    "http://[::1]:8080/v1/policy",
    "https://arcade.example.com./v1/policy",
    "https://arcade.exa\tmple.com/v1/policy",
];

fn by_config(text: &str) -> bsv_rs::Result<LivePolicy> {
    LivePolicy::with_config(LivePolicyConfig {
        policy_url: text.to_string(),
        ..Default::default()
    })
}

#[test]
fn a_policy_url_that_is_not_an_http_url_is_refused_at_construction_1066() {
    for text in NOT_HTTP_URLS {
        assert_eq!(
            LivePolicy::with_url(text).err(),
            Some(Error::FeeModelError(WORDS.to_string())),
            "with_url({text:?})"
        );
        assert_eq!(
            by_config(text).err(),
            Some(Error::FeeModelError(WORDS.to_string())),
            "with_config({text:?})"
        );
    }
}

#[test]
fn an_http_url_with_a_host_is_accepted_and_held_as_given_1066() {
    for text in HTTP_URLS {
        assert_eq!(LivePolicy::with_url(text).unwrap().policy_url(), *text);
        assert_eq!(by_config(text).unwrap().policy_url(), *text);
    }
}

#[cfg(feature = "http")]
#[tokio::test]
async fn an_accepted_url_is_asked_in_both_of_its_forms_1066() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let mock_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/policy"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "policy": { "miningFee": { "satoshis": 5, "bytes": 1000 } }
        })))
        .expect(2)
        .mount(&mock_server)
        .await;

    // The canonical form, and the scheme without its slashes, which `new URL`
    // reads as the same absolute URL for a special scheme
    let canonical = format!("{}/v1/policy", mock_server.uri());
    let no_slashes = canonical.replacen("http://", "http:", 1);
    for text in [canonical, no_slashes] {
        let fee_model = LivePolicy::with_url(&text).unwrap();
        assert_eq!(fee_model.refresh().await.unwrap(), 5, "{text}");
    }
}
