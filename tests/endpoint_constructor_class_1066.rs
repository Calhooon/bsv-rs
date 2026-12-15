//! The class of #1066 beyond `transaction`: the overlay's lookup resolver and
//! the storage uploader judge the hosts and the URL they are configured with
//! where the reference's constructors do, in its words (`ts-stack@57c5f13`):
//!
//! - `LookupResolver::new`: `configuredHosts` and `configuredHostMap` over
//!   `canonicalOverlayEndpoint` (`LookupResolver.ts:550-618`, called at
//!   `:1352-1362`), the SLAP trackers, then the host overrides, then the
//!   additional hosts, each host held as its origin; until #1066 a service
//!   name not starting with `ls_` panicked and every host was held as given;
//! - `StorageUploader::new`: `normalizeStorageHost`
//!   (`StorageUploader.ts:136-161`, `isPublicNetworkAddress` at
//!   `PublicHTTPSFetch.ts:112-146`), the URL held as its origin; until #1066
//!   any text was held as given.
//!
//! Run with: `cargo test --features "overlay,storage" --test endpoint_constructor_class_1066`

#![cfg(all(feature = "overlay", feature = "storage"))]

use async_trait::async_trait;
use bsv_rs::overlay::{
    LookupAnswer, LookupQuestion, LookupResolver, LookupResolverConfig, NetworkPreset,
    OverlayLookupFacilitator,
};
use bsv_rs::storage::{StorageUploader, StorageUploaderConfig};
use bsv_rs::Error;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

const HTTPS_ORIGIN: &str =
    "HTTPS facilitator can only use URLs that start with \"https:\" and contain a credential-free origin.";
const HTTP_ORIGIN: &str = "Overlay host must be a credential-free HTTP(S) origin.";
const NO_URL: &str = "Overlay host must be a valid absolute URL.";
const UNBOUNDED: &str = "Overlay host must be a bounded absolute URL.";

fn overlay(words: &str) -> Error {
    Error::OverlayError(words.to_string())
}

fn trackers(hosts: &[&str], preset: NetworkPreset) -> Option<Error> {
    LookupResolver::new(
        LookupResolverConfig::default()
            .with_network_preset(preset)
            .with_slap_trackers(Some(
                hosts.iter().map(std::string::ToString::to_string).collect(),
            )),
    )
    .err()
}

fn map(service: &str, hosts: &[&str]) -> HashMap<String, Vec<String>> {
    HashMap::from([(
        service.to_string(),
        hosts.iter().map(std::string::ToString::to_string).collect(),
    )])
}

fn overrides(map: HashMap<String, Vec<String>>) -> Option<Error> {
    LookupResolver::new(LookupResolverConfig::default().with_host_overrides(Some(map))).err()
}

fn additional(map: HashMap<String, Vec<String>>) -> Option<Error> {
    LookupResolver::new(LookupResolverConfig::default().with_additional_hosts(Some(map))).err()
}

#[test]
fn a_slap_tracker_the_reference_refuses_is_refused_in_its_words_1066() {
    let mainnet = NetworkPreset::Mainnet;
    for host in [
        "http://tracker.example",
        "wss://tracker.example",
        "https://user@tracker.example",
        "https://:pw@tracker.example",
        "https://tracker.example/lookup",
        "https://tracker.example/?q=1",
        "https://tracker.example/#f",
    ] {
        assert_eq!(
            trackers(&[host], mainnet),
            Some(overlay(HTTPS_ORIGIN)),
            "{host}"
        );
    }
    assert_eq!(
        trackers(&["wss://tracker.example"], NetworkPreset::Local),
        Some(overlay(HTTP_ORIGIN))
    );
    assert_eq!(
        trackers(&["tracker.example"], mainnet),
        Some(overlay(NO_URL))
    );
    assert_eq!(trackers(&[""], mainnet), Some(overlay(UNBOUNDED)));
    let long = format!("https://t.example/?{}", "a".repeat(2048));
    assert_eq!(trackers(&[&long], mainnet), Some(overlay(UNBOUNDED)));
    let hosts: Vec<String> = (0..33).map(|n| format!("https://t{n}.example")).collect();
    let hosts: Vec<&str> = hosts.iter().map(String::as_str).collect();
    assert_eq!(
        trackers(&hosts, mainnet),
        Some(overlay(
            "SLAP trackers must be an array of at most 32 hosts."
        ))
    );
    assert_eq!(trackers(&hosts[..32], mainnet), None);
    assert_eq!(
        trackers(&["https://t.example", "https://T.EXAMPLE:443/"], mainnet),
        Some(overlay("SLAP trackers contains a duplicate host."))
    );
    assert_eq!(
        trackers(&["http://localhost:8080"], NetworkPreset::Local),
        None
    );
}

#[test]
fn a_host_map_the_reference_refuses_is_refused_in_its_words_1066() {
    assert_eq!(
        overrides(map("invalid_service", &["https://h.example"])),
        Some(overlay(
            "Host overrides service names must be bounded ls_ identifiers: invalid_service"
        ))
    );
    assert_eq!(
        additional(map("ls_", &["https://h.example"])),
        Some(overlay(
            "Additional hosts service names must be bounded ls_ identifiers: ls_"
        ))
    );
    let long = format!("ls_{}", "a".repeat(125));
    assert_eq!(
        overrides(map(&long, &["https://h.example"])),
        Some(overlay(&format!(
            "Host overrides service names must be bounded ls_ identifiers: {long}"
        )))
    );
    assert_eq!(overrides(map(&long[..127], &["https://h.example"])), None);
    assert_eq!(
        overrides(map("ls_x", &["http://h.example"])),
        Some(overlay(HTTPS_ORIGIN))
    );
    assert_eq!(
        additional(map("ls_x", &["https://h.example", "https://h.example/"])),
        Some(overlay(
            "Additional hosts for ls_x contains a duplicate host."
        ))
    );
    let hosts: Vec<String> = (0..33).map(|n| format!("https://h{n}.example")).collect();
    let hosts: Vec<&str> = hosts.iter().map(String::as_str).collect();
    assert_eq!(
        overrides(map("ls_x", &hosts)),
        Some(overlay(
            "Host overrides for ls_x must be an array of at most 32 hosts."
        ))
    );
    let many: HashMap<String, Vec<String>> = (0..257)
        .map(|n| (format!("ls_s{n}"), vec!["https://h.example".to_string()]))
        .collect();
    assert_eq!(
        overrides(many.clone()),
        Some(overlay("Host overrides contains too many services."))
    );
    let at: HashMap<String, Vec<String>> = many.into_iter().take(256).collect();
    assert_eq!(additional(at), None);
}

#[test]
fn the_trackers_are_judged_before_the_overrides_and_the_overrides_before_the_additions_1066() {
    let config = LookupResolverConfig::default()
        .with_slap_trackers(Some(vec!["http://t.example".to_string()]))
        .with_host_overrides(Some(map("bad", &["https://h.example"])))
        .with_additional_hosts(Some(map("also_bad", &["https://h.example"])));
    assert_eq!(
        LookupResolver::new(config.clone()).err(),
        Some(overlay(HTTPS_ORIGIN))
    );
    let config = config.with_slap_trackers(None);
    assert_eq!(
        LookupResolver::new(config).err(),
        Some(overlay(
            "Host overrides service names must be bounded ls_ identifiers: bad"
        ))
    );
}

#[test]
fn of_several_refused_services_the_earliest_in_byte_order_is_named_1066() {
    // a `HashMap`'s order changes from map to map (each holds its own
    // hasher's keys, a clone keeps them), so each round builds a new one:
    // the walk is the sorted one whatever the map's order
    for _ in 0..16 {
        let mut two = map("zz_bad", &["https://h.example"]);
        two.extend(map("aa_bad", &["https://h.example"]));
        assert_eq!(
            overrides(two),
            Some(overlay(
                "Host overrides service names must be bounded ls_ identifiers: aa_bad"
            ))
        );
    }
}

/// A facilitator that records the hosts it is asked and answers nothing.
struct Recording(Arc<Mutex<Vec<String>>>);

#[async_trait]
impl OverlayLookupFacilitator for Recording {
    async fn lookup(
        &self,
        url: &str,
        _question: &LookupQuestion,
        _timeout_ms: Option<u64>,
    ) -> bsv_rs::Result<LookupAnswer> {
        if let Ok(mut asked) = self.0.lock() {
            asked.push(url.to_string());
        }
        Ok(LookupAnswer::OutputList { outputs: vec![] })
    }
}

#[tokio::test]
async fn each_configured_host_is_asked_as_its_origin_1066() {
    let asked = Arc::new(Mutex::new(Vec::new()));
    let resolver = LookupResolver::new(
        LookupResolverConfig::default()
            .with_facilitator(Some(Arc::new(Recording(asked.clone()))))
            .with_slap_trackers(Some(vec![]))
            .with_host_overrides(Some(map(
                "ls_origin_1066",
                &["HTTPS://Host-A.Example:443/", "https://host-b.example:8443"],
            ))),
    )
    .expect("two https origins");
    let question = LookupQuestion::new("ls_origin_1066", serde_json::json!({}));
    resolver.query(&question, Some(1_000)).await.unwrap();
    let mut asked = asked.lock().unwrap().clone();
    asked.sort();
    assert_eq!(
        asked,
        ["https://host-a.example", "https://host-b.example:8443"]
    );
}

const EXACT: &str = "Storage provider must be an exact HTTPS origin.";
const ABSOLUTE: &str = "Storage provider must be an absolute HTTPS origin.";
const CREDENTIAL_FREE: &str = "Storage provider must be a credential-free HTTPS origin.";
const PRIVATE: &str = "Storage provider must not target a private or special address.";

fn uploader(url: &str) -> Result<String, Error> {
    StorageUploader::new(StorageUploaderConfig::new(url)).map(|u| u.base_url().to_string())
}

#[test]
fn a_storage_url_the_reference_refuses_is_refused_in_its_words_1066() {
    let refused = |words: &str| Err(Error::OverlayError(words.to_string()));
    for url in [
        " https://s.example",
        "https://s.example\n",
        "\u{feff}https://s.example",
    ] {
        assert_eq!(uploader(url), refused(EXACT), "{url:?}");
    }
    for url in ["", "s.example", "https://"] {
        assert_eq!(uploader(url), refused(ABSOLUTE), "{url:?}");
    }
    for url in [
        "http://s.example",
        "wss://s.example",
        "https://u@s.example",
        "https://:p@s.example",
        "https://s.example/api/v1",
        "https://s.example/?q",
        "https://s.example/#f",
    ] {
        assert_eq!(uploader(url), refused(CREDENTIAL_FREE), "{url:?}");
    }
    for url in [
        "https://127.0.0.1",
        "https://10.0.0.8:8443",
        "https://192.168.1.1",
        "https://[::1]",
        "https://[fe80::1]",
        "https://[::ffff:10.0.0.1]",
    ] {
        assert_eq!(uploader(url), refused(PRIVATE), "{url:?}");
    }
}

#[test]
fn a_public_https_origin_is_held_as_its_origin_1066() {
    for (url, origin) in [
        ("https://s.example", "https://s.example"),
        ("https://S.Example:443/", "https://s.example"),
        ("https://s.example:8443", "https://s.example:8443"),
        ("https://s.example/?#", "https://s.example"),
        ("https://8.8.8.8", "https://8.8.8.8"),
        ("https://[2606:4700::1111]", "https://[2606:4700::1111]"),
    ] {
        assert_eq!(uploader(url), Ok(origin.to_string()), "{url}");
    }
}

#[tokio::test]
async fn a_tracker_and_an_additional_host_are_asked_as_their_origins_1066() {
    let asked = Arc::new(Mutex::new(Vec::new()));
    let resolver = LookupResolver::new(
        LookupResolverConfig::default()
            .with_facilitator(Some(Arc::new(Recording(asked.clone()))))
            .with_slap_trackers(Some(vec!["HTTPS://Tracker.Example:443/".to_string()]))
            .with_additional_hosts(Some(map(
                "ls_origin_1066b",
                &["HTTPS://Extra.Example:443/"],
            ))),
    )
    .expect("https origins");
    // no override for the service: the tracker is asked the SLAP question
    // and the additional host the lookup
    let question = LookupQuestion::new("ls_origin_1066b", serde_json::json!({}));
    let _ = resolver.query(&question, Some(1_000)).await;
    let mut asked = asked.lock().unwrap().clone();
    asked.sort();
    asked.dedup();
    assert_eq!(asked, ["https://extra.example", "https://tracker.example"]);
}
