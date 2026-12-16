//! UHRP URL forms (#1072) and the exact decoded length (#1073).
//!
//! #1072: `normalize_url` removes a `web+uhrp:` or `uhrp:` scheme in any
//! ASCII case and then one leading `//`, as go-sdk's `NormalizeURL` does
//! (`storage/utils.go:49-63` at `2a6559f`), so `web+uhrp:<base58>` and
//! `//<base58>` normalize to `<base58>`; until #1072 both were returned
//! unchanged.
//!
//! #1073: `get_hash_from_url` refuses a URL whose Base58 text decodes to other
//! than 38 bytes (the 2-byte prefix, the 32-byte hash, the 4-byte checksum), as
//! go-sdk's `GetHashFromURL` (`storage/utils.go:99-113` at `2a6559f`) and the
//! TypeScript `getHashFromURL` (`StorageUtils.ts:50-60` at `57c5f13`) require
//! the exact length; until #1073 a longer one was read by its leading 38 bytes.
//!
//! #1723: the reader bounds the Base58 length before decoding, so a string too
//! long to decode to the 38-byte value is refused as `Error::InvalidBase58`
//! before its bytes are decoded, where the reference decodes it and then
//! refuses it by its length.
//!
//! Run with: `cargo test --features storage --test storage_url_forms_1072_1073`

#![cfg(feature = "storage")]

use bsv_rs::primitives::{from_base58, to_base58};
use bsv_rs::storage::{get_hash_from_url, get_url_for_file, is_valid_url, normalize_url};
use bsv_rs::Error;

fn base58_of(data: &[u8]) -> String {
    normalize_url(&get_url_for_file(data).unwrap())
}

#[test]
fn a_bare_leading_double_slash_is_removed_1072() {
    let b58 = base58_of(b"hello world");
    assert_eq!(normalize_url(&format!("//{b58}")), b58);
    assert_eq!(
        get_hash_from_url(&format!("//{b58}")).unwrap(),
        get_hash_from_url(&b58).unwrap()
    );
}

#[test]
fn a_web_uhrp_scheme_without_slashes_is_removed_1072() {
    let b58 = base58_of(b"hello world");
    for scheme in ["web+uhrp:", "WEB+UHRP:", "Web+Uhrp:"] {
        let url = format!("{scheme}{b58}");
        assert_eq!(normalize_url(&url), b58, "{url}");
        assert!(is_valid_url(&url), "{url}");
    }
}

#[test]
fn the_go_reference_forms_normalize_alike_1072() {
    // go-sdk's NormalizeURL: one scheme, then one leading `//`.
    let cases = [
        ("uhrp://abc", "abc"),
        ("uhrp:abc", "abc"),
        ("UHRP://abc", "abc"),
        ("web+uhrp://abc", "abc"),
        ("web+uhrp:abc", "abc"),
        ("//abc", "abc"),
        ("////abc", "//abc"),
        ("uhrp:////abc", "//abc"),
        ("web+uhrp:////abc", "//abc"),
        ("abc", "abc"),
        ("", ""),
        ("/abc", "/abc"),
        ("uhrp", "uhrp"),
        ("web+uhrp", "web+uhrp"),
        ("https://abc", "https://abc"),
    ];
    for (input, expected) in cases {
        assert_eq!(normalize_url(input), expected, "{input:?}");
    }
}

#[test]
fn a_non_ascii_text_beside_the_scheme_does_not_panic_1072() {
    for input in [
        "ü",
        "uhr\u{0130}",
        "web+uhr\u{212A}:x",
        "\u{212A}",
        "uhrp:\u{0130}",
    ] {
        let _ = normalize_url(input);
        assert!(!is_valid_url(input));
    }
}

#[test]
fn an_over_long_uhrp_url_is_refused_1073() {
    let b58 = base58_of(b"hello world");
    let mut decoded = from_base58(&b58).unwrap();
    assert_eq!(decoded.len(), 38);
    for extra in [&[0x00u8][..], &[0xff], &[1, 2, 3, 4, 5]] {
        decoded.truncate(38);
        decoded.extend_from_slice(extra);
        let longer = to_base58(&decoded);
        for url in [longer.clone(), format!("uhrp://{longer}")] {
            // Longer than any 38-byte value's Base58 encoding, so the reader
            // refuses it by its length before decoding (#1723), where it was
            // previously decoded and refused by its decoded length.
            assert_eq!(
                get_hash_from_url(&url),
                Err(Error::InvalidBase58(
                    "string too long for a 38-byte value".to_string()
                )),
                "{url}"
            );
            assert!(!is_valid_url(&url), "{url}");
        }
    }
}

#[test]
fn a_url_of_exactly_38_bytes_is_still_read_1073() {
    let url = get_url_for_file(b"hello world").unwrap();
    assert!(is_valid_url(&url));
    assert_eq!(
        get_hash_from_url(&url).unwrap(),
        bsv_rs::primitives::hash::sha256(b"hello world")
    );
}

/// A facilitator that keeps every question it is asked and answers an empty
/// output list.
struct Recording(std::sync::Mutex<Vec<serde_json::Value>>);

#[async_trait::async_trait]
impl bsv_rs::overlay::OverlayLookupFacilitator for Recording {
    async fn lookup(
        &self,
        _url: &str,
        question: &bsv_rs::overlay::LookupQuestion,
        _timeout_ms: Option<u64>,
    ) -> bsv_rs::Result<bsv_rs::overlay::LookupAnswer> {
        self.0.lock().unwrap().push(question.query.clone());
        Ok(bsv_rs::overlay::LookupAnswer::OutputList {
            outputs: Vec::new(),
        })
    }
}

/// The downloader asks `ls_uhrp` the URL without its scheme, as
/// `StorageDownloader.ts:132` at `57c5f13` asks `normalizeURL(uhrpUrl)`; until
/// this change it asked the text as given, so a form `is_valid_url` reads
/// reached the lookup service with its scheme.
#[tokio::test]
async fn resolve_sends_the_normalized_url_1072() {
    use bsv_rs::overlay::{LookupResolver, LookupResolverConfig};
    use bsv_rs::storage::{StorageDownloader, StorageDownloaderConfig};
    use std::collections::HashMap;
    use std::sync::Arc;

    let b58 = base58_of(b"hello world");
    for (n, url) in [
        format!("uhrp://{b58}"),
        format!("UHRP:{b58}"),
        format!("web+uhrp:{b58}"),
        format!("web+uhrp://{b58}"),
        format!("//{b58}"),
        b58.clone(),
    ]
    .into_iter()
    .enumerate()
    {
        let recording = Arc::new(Recording(std::sync::Mutex::new(Vec::new())));
        let resolver = Arc::new(
            LookupResolver::new(
                LookupResolverConfig::default()
                    .with_facilitator(Some(recording.clone()))
                    .with_slap_trackers(Some(vec![]))
                    .with_host_overrides(Some(HashMap::from([(
                        "ls_uhrp".to_string(),
                        vec![format!("https://uhrp-forms-{n}.invalid")],
                    )]))),
            )
            .expect("a resolver"),
        );
        let downloader = StorageDownloader::new(
            StorageDownloaderConfig::default().with_resolver(Some(resolver)),
        );
        assert_eq!(
            downloader.resolve(&url).await.unwrap(),
            Vec::<String>::new()
        );
        let asked = recording.0.lock().unwrap().clone();
        assert_eq!(asked.len(), 1, "{url}");
        assert_eq!(asked[0]["uhrpUrl"], serde_json::json!(b58), "{url}");
    }
}

/// The downloader refuses a URL whose Base58 text decodes to more than 38
/// bytes before any lookup (#1073): until then `is_valid_url` read it by its
/// leading 38 bytes and `resolve` asked `ls_uhrp` for it.
#[tokio::test]
async fn resolve_refuses_an_over_long_url_before_any_lookup_1073() {
    use bsv_rs::overlay::{LookupResolver, LookupResolverConfig};
    use bsv_rs::storage::{StorageDownloader, StorageDownloaderConfig};
    use std::collections::HashMap;
    use std::sync::Arc;

    let mut decoded = from_base58(&base58_of(b"hello world")).unwrap();
    decoded.push(0x00);
    let longer = to_base58(&decoded);
    for (n, url) in [longer.clone(), format!("uhrp://{longer}")]
        .into_iter()
        .enumerate()
    {
        let recording = Arc::new(Recording(std::sync::Mutex::new(Vec::new())));
        let resolver = Arc::new(
            LookupResolver::new(
                LookupResolverConfig::default()
                    .with_facilitator(Some(recording.clone()))
                    .with_slap_trackers(Some(vec![]))
                    .with_host_overrides(Some(HashMap::from([(
                        "ls_uhrp".to_string(),
                        vec![format!("https://uhrp-over-long-{n}.invalid")],
                    )]))),
            )
            .expect("a resolver"),
        );
        let downloader = StorageDownloader::new(
            StorageDownloaderConfig::default().with_resolver(Some(resolver)),
        );
        assert_eq!(
            downloader.resolve(&url).await,
            Err(Error::InvalidBase58("Invalid UHRP URL".to_string())),
            "{url}"
        );
        assert!(recording.0.lock().unwrap().is_empty(), "{url} was asked");
    }
}
