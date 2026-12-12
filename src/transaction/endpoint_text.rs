//! The constructors' one reading of a configured endpoint's text (#1066).
//!
//! The reference refuses a broadcaster's, a tracker's and a fee model's
//! endpoint at its constructor (`ts-stack@57c5f13`): the policy URL by
//! `isHttpUrl` (`fee-models/LivePolicy.ts:56-57,159-166`), the Teranode and
//! ARC URLs by `normalizeBroadcasterUrl` and `normalizeArcUrl`
//! (`broadcasters/BroadcasterValidation.ts:104-114`,
//! `broadcasters/ArcConfigValidation.ts:130-140`) and the headers service's
//! base URL by `boundedText(.., 2048, false)`
//! (`chaintrackers/BlockHeadersService.ts:37-52,210`); the ARC API key and
//! the headers service's API key by `optionalHeaderText` and `boundedText`
//! at 16 KiB (`broadcasters/ArcConfigValidation.ts:54-68,106,119`,
//! `chaintrackers/BlockHeadersService.ts:87-96`). The three rules live here,
//! each once, and every constructor reads through them.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use crate::{Error, Result};

/// The most UTF-8 bytes an endpoint's text may hold (the reference's 2048).
const MAX_ENDPOINT_BYTES: usize = 2048;

/// The reference's `hasControlCharacter` (`primitives/UTF8.ts:11-17`): a
/// code point in U+0000..=U+001F or U+007F..=U+009F.
fn has_control_character(text: &str) -> bool {
    text.chars()
        .any(|c| matches!(u32::from(c), 0x00..=0x1f | 0x7f..=0x9f))
}

/// Refuses, as `Error::TransactionError(words)`, an endpoint text that is
/// empty, longer than 2048 UTF-8 bytes or holds a control character; the
/// words are the reference's for the door that asks.
pub(crate) fn bounded_endpoint_text(text: &str, words: &str) -> Result<()> {
    if text.is_empty() || text.len() > MAX_ENDPOINT_BYTES || has_control_character(text) {
        return Err(Error::TransactionError(words.to_string()));
    }
    Ok(())
}

/// The most UTF-8 bytes a configured API key may hold (the reference's
/// `16 * 1024`).
const MAX_KEY_BYTES: usize = 16 * 1024;

/// Refuses, as `Error::TransactionError(words)`, an API key longer than
/// 16 KiB of UTF-8 or holding a control character; the empty key passes, as
/// the reference's `optionalHeaderText` and `boundedText` let it pass.
pub(crate) fn bounded_key_text(text: &str, words: &str) -> Result<()> {
    if text.len() > MAX_KEY_BYTES || has_control_character(text) {
        return Err(Error::TransactionError(words.to_string()));
    }
    Ok(())
}

/// The reference's `isHttpUrl` (`LivePolicy.ts:159-166`): the text parses as
/// an absolute URL (the `url` crate, a WHATWG parser, as `new URL` is), its
/// scheme `http` or `https` and its host not empty. The reference's verdict
/// on a host its runtime's IDNA step refuses follows that runtime: `http://xn--/`,
/// `http://xn--a/` and `http://xn--i/` are accepted by Node 26.9.0 and refused
/// by bun 1.4.2 and by the `url` crate (26 more probe hosts agree on all three).
pub(crate) fn is_http_url(text: &str) -> bool {
    url::Url::parse(text).is_ok_and(|url| {
        matches!(url.scheme(), "http" | "https")
            && url.host_str().is_some_and(|host| !host.is_empty())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_control_character_ranges_are_the_references() {
        for c in ['\u{0}', '\u{1f}', '\u{7f}', '\u{9f}'] {
            assert!(has_control_character(&format!("https://h{c}")), "{c:?}");
        }
        for c in [' ', '~', '\u{a0}', '\u{2028}'] {
            assert!(!has_control_character(&format!("https://h{c}")), "{c:?}");
        }
    }

    #[test]
    fn the_bound_is_2048_utf8_bytes() {
        assert!(bounded_endpoint_text(&"a".repeat(2048), "w").is_ok());
        assert!(bounded_endpoint_text(&"a".repeat(2049), "w").is_err());
        // 1024 two-byte characters are 2048 bytes; one more is past it
        assert!(bounded_endpoint_text(&"\u{e9}".repeat(1024), "w").is_ok());
        assert!(bounded_endpoint_text(
            &"\u{e9}".repeat(1024).replacen('\u{e9}', "\u{e9}a", 1),
            "w"
        )
        .is_err());
        assert!(bounded_endpoint_text("", "w").is_err());
    }

    #[test]
    fn the_key_bound_is_16_kib_and_the_empty_key_passes() {
        assert!(bounded_key_text("", "w").is_ok());
        assert!(bounded_key_text(&"k".repeat(16 * 1024), "w").is_ok());
        assert!(bounded_key_text(&"k".repeat(16 * 1024 + 1), "w").is_err());
        assert!(bounded_key_text("k\n", "w").is_err());
        assert!(bounded_key_text("k\u{85}", "w").is_err());
    }
}
