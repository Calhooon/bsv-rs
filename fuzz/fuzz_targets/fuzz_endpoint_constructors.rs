#![no_main]
//! The endpoint constructors' readers of a URL or a host (#1066) on any
//! text: `LivePolicy::with_url`, `TeranodeBroadcaster::new`,
//! `BlockHeadersServiceTracker::with_url`, `LookupResolver::new` (a SLAP
//! tracker, an override host and an additional host, and a service name,
//! under the mainnet and the local preset) and `StorageUploader::new` each
//! return, never panic. An origin the uploader holds is an `https:` origin
//! and is read back as itself; a host the resolver takes alone is refused as
//! a duplicate beside itself, its origin the same text read twice.
use bsv_rs::overlay::{LookupResolver, LookupResolverConfig, NetworkPreset};
use bsv_rs::storage::{StorageUploader, StorageUploaderConfig};
use bsv_rs::transaction::{BlockHeadersServiceTracker, LivePolicy, TeranodeBroadcaster};
use libfuzzer_sys::fuzz_target;
use std::collections::HashMap;

fn resolver(preset: NetworkPreset, trackers: Vec<String>) -> bsv_rs::Result<LookupResolver> {
    LookupResolver::new(
        LookupResolverConfig::default()
            .with_network_preset(preset)
            .with_slap_trackers(Some(trackers)),
    )
}

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };

    let _ = LivePolicy::with_url(text);
    let _ = TeranodeBroadcaster::new(text, None);
    let _ = BlockHeadersServiceTracker::with_url(text);

    if let Ok(uploader) = StorageUploader::new(StorageUploaderConfig::new(text)) {
        let origin = uploader.base_url().to_string();
        assert!(
            origin.starts_with("https://"),
            "{text:?} held as {origin:?}"
        );
        let again = StorageUploader::new(StorageUploaderConfig::new(origin.clone()))
            .expect("an origin the uploader holds is read again");
        assert_eq!(again.base_url(), origin, "{text:?}");
    }

    for preset in [NetworkPreset::Mainnet, NetworkPreset::Local] {
        if resolver(preset, vec![text.to_string()]).is_ok() {
            let twice = resolver(preset, vec![text.to_string(), text.to_string()]);
            assert_eq!(
                twice.err(),
                Some(bsv_rs::Error::OverlayError(
                    "SLAP trackers contains a duplicate host.".to_string()
                )),
                "{text:?} under {preset:?}"
            );
        }
        let hosts = HashMap::from([("ls_fuzz".to_string(), vec![text.to_string()])]);
        let _ = LookupResolver::new(
            LookupResolverConfig::default()
                .with_network_preset(preset)
                .with_slap_trackers(Some(vec![]))
                .with_host_overrides(Some(hosts.clone()))
                .with_additional_hosts(Some(hosts)),
        );
        let service = HashMap::from([(text.to_string(), vec!["https://h.example".to_string()])]);
        let _ = LookupResolver::new(
            LookupResolverConfig::default()
                .with_network_preset(preset)
                .with_slap_trackers(Some(vec![]))
                .with_host_overrides(Some(service)),
        );
    }
});
