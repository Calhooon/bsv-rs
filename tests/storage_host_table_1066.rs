//! #1066: the uploader's address rule on its boundary table, against the
//! reference's own reading of each host (`vectors/storage_host_1066.json`,
//! recorded by `support/storage_host_1066.mjs`: `new StorageUploader(..)` of
//! `ts-stack@57c5f13` under bun 1.4.2, `normalizeStorageHost` at
//! `StorageUploader.ts:136-161` over `isPublicNetworkAddress` at
//! `PublicHTTPSFetch.ts:60-146`): each range's edges in IPv4 and IPv6, ten
//! IPv4 addresses in the five IPv6 forms that carry one, the near misses of
//! those forms, global addresses shaped like them (which no special rule
//! takes), the WHATWG IPv4 spellings and the hostnames of digits and dots
//! that no IPv4 reading takes (`.`, `..`, `1.2.3.4..`). Every host's
//! origin, or its refusal in the reference's words, through the public door.

#![cfg(feature = "storage")]

use bsv_rs::storage::{StorageUploader, StorageUploaderConfig};
use serde_json::Value;

fn table() -> Vec<Value> {
    let text = include_str!("vectors/storage_host_1066.json");
    let vector: Value = serde_json::from_str(text).expect("the recorded table");
    vector["cells"].as_array().expect("cells").clone()
}

#[test]
fn every_host_of_the_boundary_table_is_read_as_the_reference_reads_it_1066() {
    let cells = table();
    assert_eq!(cells.len(), 182, "the recorded table's size");
    let mut differ = Vec::new();
    for cell in &cells {
        let url = cell["url"].as_str().expect("url");
        let expected = match (cell["origin"].as_str(), cell["error"].as_str()) {
            (Some(origin), None) => Ok(origin.to_string()),
            (None, Some(words)) => Err(words.to_string()),
            _ => panic!("a cell with neither an origin nor an error: {url}"),
        };
        let found = StorageUploader::new(StorageUploaderConfig::new(url))
            .map(|uploader| uploader.base_url().to_string())
            .map_err(|error| match error {
                bsv_rs::Error::OverlayError(words) => words,
                other => format!("another class: {other:?}"),
            });
        if found != expected {
            differ.push(format!("{url}: found {found:?}, recorded {expected:?}"));
        }
    }
    assert!(
        differ.is_empty(),
        "{} of {}:\n{}",
        differ.len(),
        cells.len(),
        differ.join("\n")
    );
}

#[test]
fn the_table_reaches_each_side_of_the_rule_1066() {
    let cells = table();
    let refused = cells.iter().filter(|c| c["error"].is_string()).count();
    assert_eq!((cells.len() - refused, refused), (84, 98));
    for url in ["https://.", "https://..", "https://1.2.3.4.."] {
        let cell = cells.iter().find(|c| c["url"] == url).expect(url);
        assert_eq!(
            cell["error"],
            "Storage provider must not target a private or special address."
        );
    }
}
