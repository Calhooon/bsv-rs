#![no_main]
//! The UHRP URL reader: `normalize_url`, `get_hash_from_url` and
//! `is_valid_url` on any text. Never panics; the reader and the validator
//! agree; a hash read writes a URL that reads back to it and normalizes as the
//! input did.
use bsv_rs::storage::{get_hash_from_url, get_url_for_hash, is_valid_url, normalize_url};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        let n = normalize_url(s);
        assert!(n.len() <= s.len());
        match get_hash_from_url(s) {
            Ok(h) => {
                assert!(is_valid_url(s));
                let url = get_url_for_hash(&h).unwrap();
                assert_eq!(get_hash_from_url(&url).unwrap(), h);
                assert_eq!(normalize_url(&url), n);
            }
            Err(_) => assert!(!is_valid_url(s)),
        }
    }
});
