//! `fuzz_uhrp_advertisement`'s seeds: each storage case of
//! `tests/vectors/token_envelope_544.json` (the reference's advertisement, one
//! for another file, an expired one, an `http:` location, an unsigned one, a
//! loosely dropped one, a wrongly locked and a wrongly signed one), its
//! locking script behind the hash the vector's UHRP URL names.
use super::{read, Corpus};
use bsv_rs::primitives::from_hex;
use serde_json::Value;
use std::path::Path;

pub(crate) fn uhrp_advertisement_corpus(base: &Path) {
    let mut seeds = Corpus::new(base, "fuzz_uhrp_advertisement");
    let vector: Value =
        serde_json::from_str(&read("tests/vectors/token_envelope_544.json")).unwrap();
    let storage = &vector["storage"];
    let hash = bsv_rs::storage::get_hash_from_url(storage["uhrp_url"].as_str().unwrap()).unwrap();
    for case in storage["cases"].as_array().unwrap() {
        let mut input = hash.to_vec();
        input.extend(from_hex(case["locking_script"].as_str().unwrap()).unwrap());
        seeds.add(case["name"].as_str().unwrap(), &input);
    }
    seeds.report("fuzz_uhrp_advertisement");
}
