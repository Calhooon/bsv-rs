//! The general answer's authentication, judged before it becomes a message
//! (bsv-rs#354).
//!
//! The reference refuses a general answer that lacks any of
//! `x-bsv-auth-version`, `x-bsv-auth-identity-key` and `x-bsv-auth-signature`
//! (`#validateResponseAuthentication`, `ts-stack@edf6e03`
//! `packages/sdk/src/auth/transports/SimplifiedFetchTransport.ts:220-232`,
//! called at `:365` after the body is read and before the message is built)
//! in `#createUnauthenticatedResponseError`'s words (`:464-494`), with its body
//! preview (`#getBodyPreview`, `#isTextualContent`, `#formatBinaryPreview`,
//! `:512-579`). Through 0.9.0-beta.1 this crate read such an answer as a
//! message whose sender was the client's own identity key.
//!
//! The class is #87's: an unsigned 429, 502, 503 or 504 is not the named
//! host's word but a gateway's or a limiter's, a
//! [`crate::TransportFault`] by `status_fault` (a 429 or a 503 with
//! `Retry-After` rate limited with its wait, the rest may have been
//! received), the refusal's words its detail; every other status is the
//! named host's answer, [`Error::AuthError`].

use reqwest::header::{HeaderMap, CONTENT_TYPE};
use reqwest::{Response, StatusCode};

use super::headers;
use crate::primitives::PublicKey;
use crate::transaction::broadcasters::transport_fault as fault;
use crate::util::debug_redact::AnswerText;
use crate::{Error, Result};

/// The headers the reference requires, in its order (`:221-225`).
const REQUIRED: [&str; 3] = [headers::VERSION, headers::IDENTITY_KEY, headers::SIGNATURE];
/// The body bytes the preview reads (`:517`).
const PREVIEW_BYTES: usize = 1024;
/// The preview's length in UTF-16 code units before it is cut (`:533`).
const PREVIEW_UNITS: usize = 512;
/// The status text's length in UTF-16 code units before it is cut (#1671):
/// a failure answer's text is written within a bound, the status line's
/// phrase as the preview is.
const STATUS_TEXT_UNITS: usize = 128;
/// The content types the reference reads as text (`:549-558`).
const TEXTUAL: [&str; 8] = [
    "application/json",
    "application/problem+json",
    "application/xml",
    "application/xhtml+xml",
    "application/javascript",
    "application/ecmascript",
    "application/x-www-form-urlencoded",
    "text/",
];

/// The answer's head: its status, the status line's own reason phrase when
/// it is not the canonical one (hyper keeps that one alone, as
/// `ext::ReasonPhrase` in the answer's extensions), its headers, and the
/// decision on what an error writes of its text, taken from `url`, the URL
/// the request was given, and the URL the answer came from (#1671).
pub(super) struct Head {
    pub(super) status: StatusCode,
    pub(super) reason: Option<Vec<u8>>,
    pub(super) headers: HeaderMap,
    pub(super) shown: AnswerText,
}

/// The [`Head`] of `response`, an answer to a request given `url`.
pub(super) fn head(url: &str, response: &Response) -> Head {
    let reason = response
        .extensions()
        .get::<hyper::ext::ReasonPhrase>()
        .map(|reason| reason.as_bytes().to_vec());
    Head {
        status: response.status(),
        reason,
        headers: response.headers().clone(),
        shown: AnswerText::for_answer(url, response.url().as_str()),
    }
}

/// Refuses a general answer missing a required header, in the reference's
/// words: `Received HTTP <status> <reason> from <url> without valid BSV
/// authentication (missing headers: <names>)`, then ` - body preview: <text>`
/// when the body is not empty; a transport fault when the status is one.
pub(super) fn refuse_unauthenticated(url: &str, head: &Head, body: &[u8]) -> Result<()> {
    let response_headers = &head.headers;
    let missing: Vec<&str> = REQUIRED
        .into_iter()
        .filter(|name| absent(response_headers, name))
        .collect();
    if missing.is_empty() {
        return Ok(());
    }
    Err(refusal(url, head, body, &missing))
}

/// Shared with a non-success handshake, whose missing-header list is empty.
/// What it writes of the answer's text is the head's decision (`Head`).
pub(super) fn refusal(url: &str, head: &Head, body: &[u8], missing: &[&str]) -> Error {
    let (status, reason, response_headers, shown) = (
        head.status,
        head.reason.as_deref(),
        &head.headers,
        head.shown,
    );
    let header_message = if missing.is_empty() {
        "response lacked required BSV auth headers".into()
    } else {
        format!("missing headers: {}", missing.join(", "))
    };
    let mut text = format!(
        "Received HTTP {} from {} without valid BSV authentication ({})",
        status_description(status, reason, shown),
        crate::util::debug_redact::Url(url),
        header_message
    );
    if let Some(preview) = body_preview(body, &header_text(response_headers, CONTENT_TYPE), shown) {
        text.push_str(" - body preview: ");
        text.push_str(&preview);
    }
    let class = fault::status_fault(status, response_headers);
    fault::fault_or(class, Some(status), text, Error::AuthError)
}

/// The answer's sender: the identity key it carries, which
/// `refuse_unauthenticated` has required (#354), read as the reference's
/// `assertAuthIdentityKey` reads it (`AuthMessageValidation.ts:344`, `:81-90`;
/// #498, #582).
pub(super) fn sender(response_headers: &HeaderMap) -> Result<PublicKey> {
    crate::auth::assert_auth_identity_key(
        response_headers
            .get(headers::IDENTITY_KEY)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default(),
    )
}

/// `statusText.trim()` after the status, or the status alone when nothing is
/// left (`:470-472`). fetch's `statusText` is the wire's phrase; hyper keeps
/// no canonical phrase, so its absence is the canonical one, or none for a
/// status without one. A phrase with a byte above `0x7e` hyper's parser
/// reads as empty (httparse's `parse_reason`), where fetch reads it as UTF-8
/// (an ill-formed byte one U+FFFD, recorded under Node v22.18.0): the status
/// alone here (the parity note).
///
/// A failure answer's text (#1671): where either URL of the answer holds a secret
/// part (`AnswerText`), the phrase received is not written and the
/// canonical one stands in its place; a phrase past [`STATUS_TEXT_UNITS`]
/// is cut there, a `\u{2026}` after it.
fn status_description(status: StatusCode, reason: Option<&[u8]>, shown: AnswerText) -> String {
    let text = match reason.filter(|_| !shown.withheld()) {
        Some(bytes) => String::from_utf8_lossy(bytes).into_owned(),
        None => status.canonical_reason().unwrap_or_default().to_owned(),
    };
    let mut trimmed = std::borrow::Cow::Borrowed(crate::util::js_trim(&text));
    if trimmed.encode_utf16().count() > STATUS_TEXT_UNITS {
        let mut cut = utf16_prefix(&trimmed, STATUS_TEXT_UNITS);
        cut.push('\u{2026}');
        trimmed = cut.into();
    }
    if trimmed.is_empty() {
        status.as_u16().to_string()
    } else {
        format!("{} {}", status.as_u16(), trimmed)
    }
}

/// `Headers.get` joins repeated values with `", "`, so a header is absent when
/// it is not sent or is sent once with nothing but JavaScript white space
/// (`value.trim().length === 0`, `:227`; a header value is Latin-1 there).
fn absent(response_headers: &HeaderMap, name: &str) -> bool {
    let mut values = response_headers.get_all(name).iter();
    match (values.next(), values.next()) {
        (None, _) => true,
        (Some(value), None) => value
            .as_bytes()
            .iter()
            .all(|b| matches!(b, 0x09..=0x0d | 0x20 | 0xa0)),
        (Some(_), Some(_)) => false,
    }
}

/// A header's values as `Headers.get` joins them.
fn header_text(response_headers: &HeaderMap, name: reqwest::header::HeaderName) -> String {
    response_headers
        .get_all(name)
        .iter()
        .map(|value| String::from_utf8_lossy(value.as_bytes()).into_owned())
        .collect::<Vec<_>>()
        .join(", ")
}

/// `#getBodyPreview` (`:512-540`): the first 1,024 bytes as text or as hex,
/// cut at 512 UTF-16 code units.
///
/// A failure answer's text (#1671): where either URL of the answer holds a secret
/// part (`AnswerText`), nothing of the body is written: the preview is the
/// fixed words with the body's length in bytes.
fn body_preview(body: &[u8], content_type: &str, shown: AnswerText) -> Option<String> {
    if body.is_empty() {
        return None;
    }
    if let Some(words) = shown.words(body.len()) {
        return Some(words);
    }
    let truncated = body.len() > PREVIEW_BYTES;
    let slice = body.get(..PREVIEW_BYTES).unwrap_or(body);
    let mut preview = if is_textual(content_type, slice) {
        // `toUTF8` is a non-fatal `TextDecoder`: a leading BOM dropped, each
        // ill-formed subsequence one U+FFFD, as `from_utf8_lossy` reads it.
        let text = slice.strip_prefix(b"\xef\xbb\xbf").unwrap_or(slice);
        String::from_utf8_lossy(text).into_owned()
    } else {
        let hex = crate::primitives::to_hex(slice);
        format!("0x{}{}", hex, if truncated { "\u{2026}" } else { "" })
    };
    if preview.encode_utf16().count() > PREVIEW_UNITS {
        preview = utf16_prefix(&preview, PREVIEW_UNITS);
        preview.push('\u{2026}');
    }
    if truncated {
        preview.push_str(" (truncated)");
    }
    Some(preview)
}

/// `#isTextualContent` (`:542-574`): a textual content type or a `charset=`,
/// else more than 80 percent printable ASCII, tab, line feed or return.
fn is_textual(content_type: &str, sample: &[u8]) -> bool {
    if sample.is_empty() {
        return false;
    }
    let lowered = content_type.to_lowercase();
    if TEXTUAL.iter().any(|token| lowered.contains(token)) || lowered.contains("charset=") {
        return true;
    }
    let printable = sample
        .iter()
        .filter(|b| matches!(b, 9 | 10 | 13 | 32..=126))
        .count();
    // printable / len > 0.8, in integers
    printable * 5 > sample.len() * 4
}

/// `String.prototype.slice(0, units)`: a pair the cut splits leaves its high
/// surrogate alone, which UTF-8 writes as U+FFFD (`TextEncoder`'s reading).
fn utf16_prefix(text: &str, units: usize) -> String {
    let mut out = String::new();
    let mut taken = 0;
    for c in text.chars() {
        let width = c.len_utf16();
        if taken + width > units {
            if taken < units {
                out.push('\u{fffd}');
            }
            break;
        }
        out.push(c);
        taken += width;
    }
    out
}

#[cfg(test)]
mod js_trim_caller_tests {
    use super::status_description;
    use crate::util::debug_redact::AnswerText;
    use reqwest::StatusCode;

    /// The decision for an answer to a request given `url` that came from
    /// it.
    fn shown(url: &str) -> AnswerText {
        AnswerText::for_answer(url, url)
    }

    /// Where the request's URL holds a secret part, the status line carries
    /// the canonical phrase and the preview the fixed words with the body's
    /// length, whatever the answer holds, a body that is not text included
    /// (#1671).
    #[test]
    fn a_failure_answer_to_a_url_with_a_secret_part_is_withheld_1671() {
        let url = "http://user:MARKER1671@127.0.0.1:9/pay?token=MARKER1671";
        let reason = format!("No Route For {url} Here");
        let mut body = vec![0u8; 40];
        body.extend_from_slice(format!("Cannot POST /pay?token=MARKER1671 at {url}.").as_bytes());
        let head = super::Head {
            status: StatusCode::NOT_FOUND,
            reason: Some(reason.into_bytes()),
            headers: reqwest::header::HeaderMap::new(),
            shown: shown(url),
        };
        let error = super::refusal(url, &head, &body, &[]);
        let (display, debug) = (error.to_string(), format!("{error:?}"));
        assert!(!display.contains("MARKER"), "{display}");
        assert!(!debug.contains("MARKER"), "{debug}");
        assert!(!display.contains("0x00"), "{display}");
        assert!(
            display.contains(
                "Received HTTP 404 Not Found from http://<redacted>@127.0.0.1:9/pay?<redacted> "
            ) && display.ends_with(&format!(
                " - body preview: an answer text of {} bytes is withheld: the request URL \
                 holds a secret part",
                body.len()
            )),
            "{display}"
        );
        // A status with no canonical phrase is its number alone.
        assert_eq!(
            status_description(
                StatusCode::from_u16(599).unwrap(),
                Some(b"MARKER1671"),
                shown(url)
            ),
            "599"
        );
    }

    /// Where the request's URL holds no secret part, the phrase and the
    /// preview are the answer's, within their bounds (#1671).
    #[test]
    fn a_failure_answer_to_a_url_without_a_secret_part_is_written_within_its_bounds_1671() {
        let url = "http://127.0.0.1:9/pay?t=SVN77";
        let phrase = "p".repeat(super::STATUS_TEXT_UNITS + 1);
        assert_eq!(
            status_description(StatusCode::OK, Some(phrase.as_bytes()), shown(url)),
            format!("200 {}\u{2026}", "p".repeat(super::STATUS_TEXT_UNITS))
        );
        let phrase = "p".repeat(super::STATUS_TEXT_UNITS);
        assert_eq!(
            status_description(StatusCode::OK, Some(phrase.as_bytes()), shown(url)),
            format!("200 {phrase}")
        );
        let words = "no route /pay?token=SEVEN77";
        assert_eq!(
            super::body_preview(words.as_bytes(), "text/plain", shown(url)).unwrap(),
            words
        );
    }

    /// A text with a pair astride the bound `units` (`p` up to one unit
    /// short of the bound, then the pair), and its form cut there: the cut
    /// half written U+FFFD.
    fn astride(units: usize) -> (String, String) {
        let filler = "p".repeat(units - 1);
        (
            format!("{filler}\u{1f600}tail"),
            format!("{filler}\u{fffd}"),
        )
    }

    /// A pair astride the status text's 128th unit is written U+FFFD in the
    /// cut half's place, the bound never passed (#1671; the recorded
    /// `text_split_pair` form).
    #[test]
    fn a_pair_astride_the_status_texts_bound_is_written_u_fffd_1671() {
        let url = "http://127.0.0.1:9/pay";
        let (phrase, cut) = astride(super::STATUS_TEXT_UNITS);
        assert_eq!(cut.encode_utf16().count(), super::STATUS_TEXT_UNITS);
        assert_eq!(
            status_description(StatusCode::OK, Some(phrase.as_bytes()), shown(url)),
            format!("200 {cut}\u{2026}")
        );
    }

    /// A pair astride the preview's 512th unit is written U+FFFD in the cut
    /// half's place, the bound never passed (#1671; the recorded
    /// `text_split_pair` form).
    #[test]
    fn a_pair_astride_the_previews_bound_is_written_u_fffd_1671() {
        let url = "http://127.0.0.1:9/pay";
        let (body, cut) = astride(super::PREVIEW_UNITS);
        assert_eq!(cut.encode_utf16().count(), super::PREVIEW_UNITS);
        assert_eq!(
            super::body_preview(body.as_bytes(), "text/plain", shown(url)).unwrap(),
            format!("{cut}\u{2026}")
        );
    }

    #[test]
    fn a_reason_phrase_trims_u_feff_and_keeps_u_0085_1161() {
        // The two code points where ECMAScript's `trim` and `str::trim` part:
        // the answers the local copy gave, read through `util::js_trim`.
        let bom = "\u{feff}Teapot\u{feff}".as_bytes();
        assert_eq!(
            status_description(StatusCode::OK, Some(bom), shown("https://a.invalid/")),
            "200 Teapot"
        );
        let only_bom = "\u{feff}".as_bytes();
        assert_eq!(
            status_description(StatusCode::OK, Some(only_bom), shown("https://a.invalid/")),
            "200"
        );
        let nel = "\u{85}Teapot\u{85}".as_bytes();
        assert_eq!(
            status_description(StatusCode::OK, Some(nel), shown("https://a.invalid/")),
            "200 \u{85}Teapot\u{85}"
        );
    }
}
