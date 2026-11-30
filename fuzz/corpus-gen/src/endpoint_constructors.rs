//! `fuzz_endpoint_constructors`' seeds (#1066): every URL of the storage
//! address rule's recorded boundary table (`storage_host_1066.json`), each
//! preset's SLAP trackers, and the texts on either side of each constructor
//! rule (the URL bound, a control character, the credential, query, path and
//! port forms of an origin, a service name), so each refusal and each origin
//! is reached from a seed.
use super::{read, Corpus};
use bsv_rs::overlay::NetworkPreset;
use serde_json::Value;
use std::path::Path;

pub(crate) fn endpoint_constructors_corpus(base: &Path) {
    let mut seeds = Corpus::new(base, "fuzz_endpoint_constructors");
    let table: Value = serde_json::from_str(&read("tests/vectors/storage_host_1066.json")).unwrap();
    for (i, cell) in table["cells"].as_array().unwrap().iter().enumerate() {
        seeds.add(
            &format!("storage-host-{i:03}"),
            cell["url"].as_str().unwrap().as_bytes(),
        );
    }
    for preset in [
        NetworkPreset::Mainnet,
        NetworkPreset::Testnet,
        NetworkPreset::Local,
    ] {
        for (i, tracker) in preset.slap_trackers().iter().enumerate() {
            seeds.add(&format!("tracker-{preset:?}-{i}"), tracker.as_bytes());
        }
    }
    let at_bound = format!("https://{}", "a".repeat(2040));
    let texts = [
        ("empty", String::new()),
        ("space", " ".to_string()),
        ("padded", " https://h.example ".to_string()),
        ("no-host", "https://".to_string()),
        ("http", "http://h.example".to_string()),
        ("ftp", "ftp://h.example".to_string()),
        ("upper", "HTTPS://H.Example:443/".to_string()),
        ("port", "https://h.example:8443".to_string()),
        ("path", "https://h.example/lookup".to_string()),
        ("query", "https://h.example/?q=1".to_string()),
        ("fragment", "https://h.example/#f".to_string()),
        ("user", "https://user@h.example".to_string()),
        ("password", "https://:pw@h.example".to_string()),
        ("control", "https://h.example/\u{7}".to_string()),
        ("c1-control", "https://h.example/\u{85}".to_string()),
        ("idna", "https://xn--a/".to_string()),
        ("service", "ls_fuzz".to_string()),
        ("service-dot", "ls_a.b".to_string()),
        ("at-bound", at_bound.clone()),
        ("past-bound", format!("{at_bound}aaaaaaaaa")),
    ];
    for (label, text) in texts {
        seeds.add(label, text.as_bytes());
    }
    seeds.report("fuzz_endpoint_constructors");
}
