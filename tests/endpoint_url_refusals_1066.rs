//! The class of #1066 in `transaction`: the three sibling constructors that
//! take an endpoint's URL judge it where the reference's constructor does, in
//! its words (`ts-stack@57c5f13`; the policy URL's is
//! `tests/live_policy_url_1066.rs`, the overlay's and the storage uploader's
//! `tests/endpoint_constructor_class_1066.rs`):
//!
//! - `TeranodeBroadcaster::new` and `with_config`: `normalizeBroadcasterUrl`
//!   (`Teranode.ts:34-35`, `BroadcasterValidation.ts:104-114`);
//! - `BlockHeadersServiceTracker::with_url` and `with_config`:
//!   `boundedText(baseUrl, .., 2048, false)` (`BlockHeadersService.ts:37-52,210`);
//! - the deprecated `ArcBroadcaster::new` and `with_config`: `normalizeArcUrl`
//!   (`ARC.ts:206`, `ArcConfigValidation.ts:130-140`).
//!
//! Each refuses a text that is empty, longer than 2048 UTF-8 bytes or holds a
//! code point in U+0000..=U+001F or U+007F..=U+009F (`hasControlCharacter`,
//! `primitives/UTF8.ts:11-17`), and takes every other text as given, a text
//! that is no URL among them (the reference parses none of the three).
//!
//! The ARC broadcaster's and the headers service's API key, after the URL, as
//! the same constructors judge it (`optionalHeaderText` and `boundedText` at
//! 16 KiB, `ArcConfigValidation.ts:54-68,106,119`,
//! `BlockHeadersService.ts:87-96`): longer than 16 KiB of UTF-8 or holding a
//! control character refused, the empty key taken. The Teranode broadcaster's
//! key is held as given: the reference's constructor takes none.
//!
//! Run with: `cargo test --features transaction --test endpoint_url_refusals_1066`

#![cfg(feature = "transaction")]
#![allow(deprecated)] // the deprecated ARC door is judged as its siblings are (#350)

use bsv_rs::transaction::{
    ArcBroadcaster, ArcConfig, BlockHeadersServiceConfig, BlockHeadersServiceTracker,
    TeranodeBroadcaster, TeranodeConfig, DEFAULT_HEADERS_URL,
};
use bsv_rs::Error;

const TERANODE: &str = "Teranode URL must be nonempty bounded text without control characters.";
const HEADERS: &str =
    "Block Headers Service base URL must be bounded text without control characters.";
const ARC: &str = "ARC URL must be nonempty bounded text without control characters.";
const ARC_KEY: &str = "ARC API key must be bounded text without control characters.";
const HEADERS_KEY: &str =
    "Block Headers Service API key must be bounded text without control characters.";

/// Keys the ARC broadcaster and the headers service refuse.
fn refused_keys() -> Vec<String> {
    let mut keys = vec!["k".repeat(16 * 1024 + 1), "\u{e9}".repeat(8 * 1024 + 1)];
    for c in ['\u{0}', '\n', '\u{1f}', '\u{7f}', '\u{85}', '\u{9f}'] {
        keys.push(format!("k{c}"));
    }
    keys
}

/// Keys both take as given.
fn accepted_keys() -> Vec<String> {
    vec![
        String::new(),
        "k".repeat(16 * 1024),
        "\u{e9}".repeat(8 * 1024),
        " key with spaces ".to_string(),
    ]
}

fn arc_key(key: &str) -> [Option<Error>; 2] {
    [
        ArcBroadcaster::new("https://arc.example", Some(key.to_string())).err(),
        ArcBroadcaster::with_config(ArcConfig {
            url: "https://arc.example".to_string(),
            api_key: Some(key.to_string()),
            ..Default::default()
        })
        .err(),
    ]
}

fn headers_key(key: &str) -> Option<Error> {
    BlockHeadersServiceTracker::with_config(
        BlockHeadersServiceConfig::default().with_auth_token(Some(key.to_string())),
    )
    .err()
}

/// Texts every one of the three refuses.
fn refused() -> Vec<String> {
    let mut texts = vec![String::new()];
    for c in [
        '\u{0}', '\t', '\n', '\r', '\u{1f}', '\u{7f}', '\u{85}', '\u{9f}',
    ] {
        texts.push(format!("https://host.example{c}/v1"));
    }
    texts.push("a".repeat(2049));
    // 1025 two-byte characters: 1025 UTF-16 units, 2050 UTF-8 bytes
    texts.push("\u{e9}".repeat(1025));
    texts
}

/// Texts every one of the three takes as given.
fn accepted() -> Vec<String> {
    vec![
        "https://host.example".to_string(),
        "not a url".to_string(),
        " ".to_string(),
        "https://host.example/\u{a0}\u{2028}".to_string(),
        "a".repeat(2048),
        "\u{e9}".repeat(1024),
    ]
}

fn teranode(text: &str) -> [Option<Error>; 2] {
    [
        TeranodeBroadcaster::new(text, None).err(),
        TeranodeBroadcaster::with_config(
            TeranodeConfig::new(text.to_string())
                .with_api_key(None)
                .with_timeout_ms(30_000),
        )
        .err(),
    ]
}

fn headers(text: &str) -> [Option<Error>; 2] {
    [
        BlockHeadersServiceTracker::with_url(text).err(),
        BlockHeadersServiceTracker::with_config(
            BlockHeadersServiceConfig::default().with_base_url(text.to_string()),
        )
        .err(),
    ]
}

fn arc(text: &str) -> [Option<Error>; 2] {
    [
        ArcBroadcaster::new(text, None).err(),
        ArcBroadcaster::with_config(ArcConfig {
            url: text.to_string(),
            ..Default::default()
        })
        .err(),
    ]
}

fn refusal(words: &str) -> [Option<Error>; 2] {
    let error = Some(Error::TransactionError(words.to_string()));
    [error.clone(), error]
}

#[test]
fn a_teranode_url_that_is_empty_too_long_or_holds_a_control_character_is_refused_1066() {
    for text in refused() {
        assert_eq!(teranode(&text), refusal(TERANODE), "{text:?}");
    }
}

#[test]
fn a_headers_base_url_that_is_empty_too_long_or_holds_a_control_character_is_refused_1066() {
    for text in refused() {
        assert_eq!(headers(&text), refusal(HEADERS), "{text:?}");
    }
}

#[test]
fn an_arc_url_that_is_empty_too_long_or_holds_a_control_character_is_refused_1066() {
    for text in refused() {
        assert_eq!(arc(&text), refusal(ARC), "{text:?}");
    }
}

#[test]
fn every_other_text_is_taken_as_given_by_the_three_1066() {
    for text in accepted() {
        assert_eq!(teranode(&text), [None, None], "{text:?}");
        assert_eq!(headers(&text), [None, None], "{text:?}");
        assert_eq!(arc(&text), [None, None], "{text:?}");
        assert_eq!(TeranodeBroadcaster::new(&text, None).unwrap().url(), text);
        assert_eq!(
            BlockHeadersServiceTracker::with_url(&text)
                .unwrap()
                .base_url(),
            text
        );
        assert_eq!(ArcBroadcaster::new(&text, None).unwrap().url(), text);
    }
}

#[test]
fn the_constant_urls_keep_their_infallible_doors_1066() {
    assert_eq!(
        BlockHeadersServiceTracker::new().base_url(),
        DEFAULT_HEADERS_URL
    );
    assert_eq!(
        BlockHeadersServiceTracker::default().base_url(),
        DEFAULT_HEADERS_URL
    );
    assert_eq!(
        ArcBroadcaster::default().url(),
        "https://arc.gorillapool.io"
    );
}

#[test]
fn an_arc_api_key_past_16_kib_or_holding_a_control_character_is_refused_1066() {
    for key in refused_keys() {
        assert_eq!(
            arc_key(&key),
            refusal(ARC_KEY),
            "{:?}",
            &key[..key.len().min(8)]
        );
    }
    for key in accepted_keys() {
        assert_eq!(arc_key(&key), [None, None]);
        let arc = ArcBroadcaster::new("https://arc.example", Some(key.clone())).unwrap();
        assert_eq!(arc.api_key(), Some(key.as_str()));
    }
    // the URL is judged first, as the reference's constructor reads it first
    assert_eq!(
        ArcBroadcaster::new("", Some("k\n".to_string())).err(),
        Some(Error::TransactionError(ARC.to_string()))
    );
}

#[test]
fn a_headers_api_key_past_16_kib_or_holding_a_control_character_is_refused_1066() {
    for key in refused_keys() {
        assert_eq!(
            headers_key(&key),
            Some(Error::TransactionError(HEADERS_KEY.to_string())),
            "{:?}",
            &key[..key.len().min(8)]
        );
    }
    for key in accepted_keys() {
        assert_eq!(headers_key(&key), None);
    }
    assert_eq!(
        BlockHeadersServiceTracker::with_config(
            BlockHeadersServiceConfig::default()
                .with_base_url(String::new())
                .with_auth_token(Some("k\n".to_string())),
        )
        .err(),
        Some(Error::TransactionError(HEADERS.to_string()))
    );
}

#[test]
fn the_teranode_key_is_held_as_given_1066() {
    let teranode = TeranodeBroadcaster::new("https://t.example", Some("k\n".to_string())).unwrap();
    assert_eq!(teranode.api_key(), Some("k\n"));
}
