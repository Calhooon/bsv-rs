//! The two `Debug` helpers of the secret Debug class (the second fold of PR
//! #851, 2026-11-10): a credential leaves only through a door a caller
//! names, so a header's value and a URL's user info, query and fragment are
//! never printed by `Debug`.
//!
//! [`HeaderList`] and [`HeaderMap`] print every header name and redact every
//! value, save the names in [`PUBLIC_HEADERS`] (compared ignoring ASCII
//! case), whose values are public by their protocol. A redacted value is
//! `<redacted>`, never its text or its length: a list of credential names
//! (the first fold's `authorization` alone) is right only until the name
//! nobody listed (`Cookie`, `Set-Cookie`, `X-API-Key`, a vendor's own).
//!
//! [`Url`] and [`OptionUrl`] print a URL as its scheme, host, port and path,
//! user info as `<redacted>@`, a query as `?<redacted>` and a fragment as
//! `#<redacted>`; text this reader does not take as an absolute URL with an
//! authority, or that carries a character outside printable ASCII, prints as
//! `<unparsed url>` and nothing of it. The path is printed: a credential in a
//! path segment (`/v3/<key>`) is not seen, stated in the CHANGELOG entry.
//!
//! Crate-private; `tests/secret_debug.rs` pins every type that prints
//! through them, and the unit tests below pin the readings.

use std::fmt::{Debug, Display, Formatter, Result};

/// Header names whose values are public by their protocol, compared ignoring
/// ASCII case: three of HTTP's (`content-type`, `content-length`, `accept`:
/// a media type, a byte count, a media range) and the eight names of the
/// BRC-104 transport, `auth::transports::http::headers` (`VERSION`,
/// `IDENTITY_KEY`, `NONCE`, `YOUR_NONCE`, `SIGNATURE`, `MESSAGE_TYPE`,
/// `REQUEST_ID`, `REQUESTED_CERTIFICATES`): a protocol version, a public
/// identity key, two session nonces, a signature over the message, its type,
/// a request id and a requested certificate set, each written on the wire in
/// the clear by both peers (BRC-104 `peer-to-peer/0104.md`), none a bearer
/// credential (a nonce authenticates only beside its signature). A unit test
/// under `auth` holds the eight equal to the transport's constants. Every
/// other `x-bsv-*` name is a caller's (signed and forwarded by the transport,
/// its value the caller's) and is redacted.
#[cfg_attr(not(feature = "auth"), allow(dead_code))] // used by `auth` and `storage` with `http`
pub(crate) const PUBLIC_HEADERS: &[&str] = &[
    "content-type",
    "content-length",
    "accept",
    "x-bsv-auth-version",
    "x-bsv-auth-identity-key",
    "x-bsv-auth-nonce",
    "x-bsv-auth-your-nonce",
    "x-bsv-auth-signature",
    "x-bsv-auth-message-type",
    "x-bsv-auth-request-id",
    "x-bsv-auth-requested-certificates",
];

/// Whether a header's value may be printed.
#[cfg_attr(not(feature = "auth"), allow(dead_code))] // used by `auth` and `storage` with `http`
fn is_public(name: &str) -> bool {
    PUBLIC_HEADERS.iter().any(|p| p.eq_ignore_ascii_case(name))
}

/// A header's value: its `Debug` under a public name, else `<redacted>`.
#[cfg_attr(not(feature = "auth"), allow(dead_code))] // used by `auth` and `storage` with `http`
struct Value<'a>(&'a str, &'a str);

impl Debug for Value<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> Result {
        if is_public(self.0) {
            Debug::fmt(self.1, f)
        } else {
            f.write_str("<redacted>")
        }
    }
}

/// A header list as `[(name, value), ..]`, the derive's form for a `Vec`.
#[cfg_attr(not(feature = "auth"), allow(dead_code))] // used by `auth` and `storage` with `http`
pub(crate) struct HeaderList<'a>(pub(crate) &'a [(String, String)]);

impl Debug for HeaderList<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> Result {
        f.debug_list()
            .entries(self.0.iter().map(|(k, v)| (k, Value(k, v))))
            .finish()
    }
}

/// A header map (`IndexMap`, `HashMap`) as `{name: value, ..}`, the derive's
/// form for a map.
#[cfg_attr(not(feature = "auth"), allow(dead_code))] // used by `auth` and `storage` with `http`
pub(crate) struct HeaderMap<'a, M>(pub(crate) &'a M);

impl<M> Debug for HeaderMap<'_, M>
where
    for<'b> &'b M: IntoIterator<Item = (&'b String, &'b String)>,
{
    fn fmt(&self, f: &mut Formatter<'_>) -> Result {
        f.debug_map()
            .entries(self.0.into_iter().map(|(k, v)| (k, Value(k, v))))
            .finish()
    }
}

/// A URL for `Debug`, quoted as the derive quotes a `String`, or
/// `<unparsed url>`.
pub(crate) struct Url<'a>(pub(crate) &'a str);

impl Debug for Url<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> Result {
        match redacted_url(self.0) {
            Some(text) => write!(f, "\"{text}\""),
            None => Display::fmt(self, f),
        }
    }
}

/// A URL in an error's text: the same redacted form, unquoted, or
/// `<unparsed url>`. A URL a sentence names (`.. request to <url>: ..`)
/// prints through this, never its text whole.
impl Display for Url<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> Result {
        f.write_str(redacted_url(self.0).as_deref().unwrap_or("<unparsed url>"))
    }
}

/// An error's text with the request URL it names written as [`Url`]'s
/// `Display` writes it: every place `url` stands in `text`, replaced. The
/// one place an HTTP client error's words become text
/// (`transport_fault::HttpError`, the exchange's `Debug` in `idle_gap`).
#[cfg_attr(not(feature = "http"), allow(dead_code))] // used with `http`
pub(crate) fn url_redacted_in(text: &str, url: Option<&str>) -> String {
    match url {
        Some(url) => text.replace(url, &Url(url).to_string()),
        None => text.to_owned(),
    }
}

/// A query or a fragment shorter than this many bytes is no secret part of
/// a request's URL to [`AnswerText`].
#[cfg(feature = "transaction")]
pub(crate) const ANSWER_SECRET_MIN_BYTES: usize = 8;

/// What an error writes of a failure answer's free text (a status line's
/// phrase, a body or its preview, a member of a body), decided once for an
/// answer from two URLs (#1671): the URL the request was given and the URL
/// the answer came from, the HTTP client's own record of where it went
/// (`reqwest::Response::url`). Each is read by the parser this crate's HTTP
/// client sends by (`url::Url::parse`). The text is withheld where either
/// does not parse, where the two differ once parsed, or where the URL given
/// holds a secret part: a user name or a password of any length, a query
/// (the whole text after `?` up to `#`, never split) of
/// [`ANSWER_SECRET_MIN_BYTES`] or more, or a fragment of as many. Whatever
/// a server reads out of a query is a piece of it, so no reading of a
/// shorter query finds a value of that length. Then the text is not
/// written at all: in its place stand the fixed words of
/// [`AnswerText::words`], with its length in bytes and the reason that
/// holds, and a status line carries the phrase this crate
/// computes from the number, never the bytes received. Otherwise the text
/// is written as received, within its site's bound. Nothing of the text is
/// searched: an answer can hold a secret in an encoding its sender chooses,
/// so no search for it can be complete. The one limit of the rule: a chain
/// of requests that ends again at the very URL given cannot be told from
/// none; this crate's own clients follow no redirect (`src/CLAUDE.md`,
/// "Outward requests"). The one way to the decision is
/// [`AnswerText::for_answer`] (or [`AnswerText::for_answer_with_public_query`]),
/// called where the answer is in hand; every site that writes an answer's
/// text into an error holds it (`ANSWER_TEXT_SITES` of
/// `tests/arch_secret_debug.rs`, and the rule there that every production
/// call of the constructor reads a `.url` token among its arguments), each
/// in a build with `transaction`, the feature that brings the parser.
#[derive(Clone, Copy, Debug)]
#[cfg(feature = "transaction")]
#[cfg_attr(not(feature = "http"), allow(dead_code))] // used with `http`
pub(crate) struct AnswerText {
    withheld: Option<Withheld>,
}

/// Why an answer's text is withheld, the reason its fixed words state
/// ([`AnswerText::words`]): where both hold, the first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg(feature = "transaction")]
#[cfg_attr(not(feature = "http"), allow(dead_code))] // used with `http`
enum Withheld {
    /// The URL given holds a secret part, or does not parse.
    SecretPart,
    /// The answer came from another URL than the one given (or from one
    /// that does not parse).
    OtherUrl,
}

#[cfg(feature = "transaction")]
#[cfg_attr(not(feature = "http"), allow(dead_code))] // used with `http`
impl AnswerText {
    /// The decision for an answer to a request given `given` that came from
    /// `answered` (the answer's own `.url()`): withheld where either does
    /// not parse, where they differ once parsed, or where `given` holds a
    /// secret part.
    pub(crate) fn for_answer(given: &str, answered: &str) -> Self {
        Self::for_answer_with_public_query(given, answered, |_| false)
    }

    /// [`AnswerText::for_answer`] where a query that `public` accepts
    /// (handed the whole query as the URL writes it, percent-encoded) is no
    /// secret part: a door whose query is one this crate wrote itself from
    /// a value its own reader accepted (the storage uploader's `findFile`
    /// and its UHRP URL). A query `public` refuses is decided as any other.
    pub(crate) fn for_answer_with_public_query(
        given: &str,
        answered: &str,
        public: fn(&str) -> bool,
    ) -> Self {
        let withheld = match (url::Url::parse(given), url::Url::parse(answered)) {
            (Ok(given), Ok(answered)) => given != answered || holds_secret_part(&given, public),
            _ => true,
        };
        // The reason the words state, read only where the text is withheld:
        // a URL given that parses and holds no secret part leaves the other
        // URL as the reason.
        let other_url =
            || url::Url::parse(given).is_ok_and(|given| !holds_secret_part(&given, public));
        let withheld = if !withheld {
            None
        } else if other_url() {
            Some(Withheld::OtherUrl)
        } else {
            Some(Withheld::SecretPart)
        };
        Self { withheld }
    }

    /// Whether the answer's free text is withheld.
    pub(crate) fn withheld(self) -> bool {
        self.withheld.is_some()
    }

    /// `text` as received, or the fixed words with its length.
    pub(crate) fn of(self, text: &str) -> std::borrow::Cow<'_, str> {
        match self.words(text.len()) {
            Some(words) => words.into(),
            None => text.into(),
        }
    }

    /// The fixed words that stand for a withheld answer text of `bytes`
    /// bytes, `None` where the text is written: the one place that chooses
    /// the form. Each form is a constant of this crate with the length and
    /// nothing of the answer or of a URL: `SECRET_PART_WORDS` where the
    /// URL given holds a secret part, `OTHER_URL_WORDS` where the answer
    /// came from another URL than the one given.
    pub(crate) fn words(self, bytes: usize) -> Option<String> {
        let reason = match self.withheld? {
            Withheld::SecretPart => SECRET_PART_WORDS,
            Withheld::OtherUrl => OTHER_URL_WORDS,
        };
        Some(format!(
            "an answer text of {bytes} bytes is withheld: {reason}"
        ))
    }
}

/// The reason the fixed words state where the URL given holds a secret part.
#[cfg(feature = "transaction")]
#[cfg_attr(not(feature = "http"), allow(dead_code))] // used with `http`
const SECRET_PART_WORDS: &str = "the request URL holds a secret part";

/// The reason the fixed words state where the answer came from another URL
/// than the one given.
#[cfg(feature = "transaction")]
#[cfg_attr(not(feature = "http"), allow(dead_code))] // used with `http`
const OTHER_URL_WORDS: &str = "the answer came from another URL than the one given";

/// Whether a parsed `url` holds a secret part: a non-empty user name or any
/// password, a query of [`ANSWER_SECRET_MIN_BYTES`] or more that `public`
/// does not accept, or a fragment of as many. The query and the fragment
/// are measured as the parser writes them, percent-encoded: a decoded form
/// is never longer, so that length decides both.
#[cfg(feature = "transaction")]
fn holds_secret_part(url: &url::Url, public: fn(&str) -> bool) -> bool {
    let long = |text: &str| text.len() >= ANSWER_SECRET_MIN_BYTES;
    !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some_and(long)
        || url
            .query()
            .is_some_and(|query| long(query) && !public(query))
}

/// An optional URL for `Debug`: `Some(<url>)` or `None`.
pub(crate) struct OptionUrl<'a>(pub(crate) &'a Option<String>);

impl Debug for OptionUrl<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> Result {
        match self.0 {
            Some(url) => f.debug_tuple("Some").field(&Url(url)).finish(),
            None => f.write_str("None"),
        }
    }
}

/// A map keyed by a host's URL (the topic broadcaster's per-host
/// requirements) for `Debug`, as `[(<url>, value), ..]`: each key as [`Url`]
/// prints it, beside its value.
#[cfg_attr(not(feature = "overlay"), allow(dead_code))] // used by `overlay`
pub(crate) fn host_pairs<'a, M, V: 'a>(map: &'a M) -> Vec<(Url<'a>, &'a V)>
where
    &'a M: IntoIterator<Item = (&'a String, &'a V)>,
{
    map.into_iter()
        .map(|(host, value)| (Url(host), value))
        .collect()
}

/// A byte payload for `Debug`: its length alone as `<N bytes>`, never its
/// bytes. The caller's cryptographic content (a `plaintext`, a `ciphertext`,
/// the `data` of an HMAC or a signature) prints its size and nothing of
/// itself.
#[allow(dead_code)] // the content types that use it are gated on `wallet`
pub(crate) struct Bytes<'a>(pub(crate) &'a [u8]);

impl Debug for Bytes<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> Result {
        write!(f, "<{} bytes>", self.0.len())
    }
}

/// An optional byte payload or text for `Debug`: `None`, or `Some(<N bytes>)`
/// for a value present, as the derive would shape the `Option`. A text
/// (`Option<String>`: an output's `custom_instructions`, a contact's notes)
/// prints its length in bytes the same way (#1671).
#[allow(dead_code)] // the content types that use it are gated on `wallet`
pub(crate) struct OptBytes<'a, T: AsRef<ByteSlice>>(pub(crate) &'a Option<T>);

/// The bytes [`OptBytes`] reads, named so its `impl` header carries no `[`
/// (`tests/arch_secret_debug.rs` reads such a header as one it cannot follow).
type ByteSlice = [u8];

impl<T: AsRef<ByteSlice>> Debug for OptBytes<'_, T> {
    fn fmt(&self, f: &mut Formatter<'_>) -> Result {
        match self.0 {
            Some(bytes) => f.debug_tuple("Some").field(&Bytes(bytes.as_ref())).finish(),
            None => f.write_str("None"),
        }
    }
}

/// A map of named content for `Debug`: every key printed, every value
/// `<redacted>`, as `{name: <redacted>, ..}`. A certificate's decrypted
/// fields print their names (public on the certificate) and nothing of their
/// values. Generic over the map so `util` names no feature-gated map type.
#[allow(dead_code)] // the content types that use it are gated on `wallet`
pub(crate) struct RedactedMap<'a, M>(pub(crate) &'a M);

impl<'a, M> Debug for RedactedMap<'a, M>
where
    &'a M: IntoIterator<Item = (&'a String, &'a String)>,
{
    fn fmt(&self, f: &mut Formatter<'_>) -> Result {
        let mut shown = f.debug_map();
        for (name, _) in self.0 {
            shown.key(name).value(&Redacted);
        }
        shown.finish()
    }
}

/// An optional map of named content for `Debug`: `None`, or `Some({name:
/// <redacted>, ..})` for a value present, as the derive would shape the
/// `Option`. A certificate's optional decrypted fields print through one
/// whole call, every name shown and every value `<redacted>`.
#[allow(dead_code)] // the content types that use it are gated on `wallet`
pub(crate) struct OptionRedactedMap<'a, M>(pub(crate) &'a Option<M>);

impl<'a, M> Debug for OptionRedactedMap<'a, M>
where
    RedactedMap<'a, M>: Debug,
{
    fn fmt(&self, f: &mut Formatter<'_>) -> Result {
        match self.0 {
            Some(map) => f.debug_tuple("Some").field(&RedactedMap(map)).finish(),
            None => f.write_str("None"),
        }
    }
}

/// A JSON value for `Debug`: the length of its JSON text alone, as
/// `<N bytes>`, never the text (#1671). A payload a peer or a caller carries
/// as JSON (an event's data, a packet's arguments, a lookup's query) prints
/// its size and nothing of itself.
#[allow(dead_code)] // the content types that use it are feature-gated
pub(crate) struct JsonBytes<'a, T: ?Sized>(pub(crate) &'a T);

impl<T: serde::Serialize + ?Sized> Debug for JsonBytes<'_, T> {
    fn fmt(&self, f: &mut Formatter<'_>) -> Result {
        match serde_json::to_vec(self.0) {
            Ok(text) => Debug::fmt(&Bytes(&text), f),
            Err(_) => f.write_str("<unserializable>"),
        }
    }
}

/// A map's names for `Debug`, each beside `<redacted>`, as
/// `{name: <redacted>, ..}`, whatever its values' type (#1671): a caller's
/// metadata prints its names and nothing of its values.
#[allow(dead_code)] // the content types that use it are feature-gated
pub(crate) struct Names<'a, K, I>(pub(crate) I, pub(crate) std::marker::PhantomData<&'a K>);

impl<'a, K: Debug + 'a, I: Iterator<Item = &'a K> + Clone> Debug for Names<'a, K, I> {
    fn fmt(&self, f: &mut Formatter<'_>) -> Result {
        let mut shown = f.debug_map();
        for name in self.0.clone() {
            shown.key(name).value(&Redacted);
        }
        shown.finish()
    }
}

/// [`Names`] of a map's keys: `names(map.keys())`.
#[allow(dead_code)] // the content types that use it are feature-gated
pub(crate) fn names<'a, K: Debug + 'a, I: Iterator<Item = &'a K> + Clone>(
    keys: I,
) -> Names<'a, K, I> {
    Names(keys, std::marker::PhantomData)
}

/// A value whose `Debug` is `<redacted>` and nothing else.
#[allow(dead_code)] // the content types that use it are gated on `wallet`
struct Redacted;

impl Debug for Redacted {
    fn fmt(&self, f: &mut Formatter<'_>) -> Result {
        f.write_str("<redacted>")
    }
}

/// `scheme://[<redacted>@]host[:port][path][?<redacted>][#<redacted>]`, or
/// `None` for text that is not such a URL. Never fails, never panics.
fn redacted_url(text: &str) -> Option<String> {
    // Printable ASCII alone, and no quote or backslash (kept out of the
    // quoted form, and a backslash is a separator to a WHATWG reader).
    if !text
        .bytes()
        .all(|b| (0x21..=0x7e).contains(&b) && b != b'"' && b != b'\\')
    {
        return None;
    }
    let (scheme, rest) = text.split_once("://")?;
    let mut chars = scheme.chars();
    if !chars.next()?.is_ascii_alphabetic()
        || !chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
    {
        return None;
    }
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    let (userinfo, host_port) = match authority.rfind('@') {
        Some(at) => (true, &authority[at + 1..]),
        None => (false, authority),
    };
    let (host, port) = split_host_port(host_port)?;
    if host.is_empty()
        || !host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_' | '~' | '%'))
            && !(host.starts_with('[')
                && host.ends_with(']')
                && host[1..host.len() - 1]
                    .chars()
                    .all(|c| c.is_ascii_hexdigit() || matches!(c, ':' | '.')))
    {
        return None;
    }
    redacted_form(scheme, userinfo, host, port, host_port, tail)
}

/// The rest of `redacted_url` once the host is read: `None` for a port that
/// is not digits, else the scheme, the user information as `<redacted>`, the
/// host, the port, the path, then the query and the fragment as `<redacted>`.
fn redacted_form(
    scheme: &str,
    userinfo: bool,
    host: &str,
    port: &str,
    host_port: &str,
    tail: &str,
) -> Option<String> {
    if !port.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let path_end = tail.find(['?', '#']).unwrap_or(tail.len());
    let (path, after) = tail.split_at(path_end);
    let mut out = format!("{scheme}://");
    if userinfo {
        out.push_str("<redacted>@");
    }
    out.push_str(host);
    if !port.is_empty() || host_port.ends_with(':') {
        out.push(':');
        out.push_str(port);
    }
    out.push_str(path);
    let (query, fragment) = match after.split_once('#') {
        Some((q, _)) => (q.starts_with('?'), true),
        None => (after.starts_with('?'), false),
    };
    if query {
        out.push_str("?<redacted>");
    }
    if fragment {
        out.push_str("#<redacted>");
    }
    Some(out)
}

/// `host[:port]`, a bracketed IPv6 host kept whole.
fn split_host_port(text: &str) -> Option<(&str, &str)> {
    if text.starts_with('[') {
        let close = text.find(']')?;
        let (host, rest) = text.split_at(close + 1);
        return match rest.strip_prefix(':') {
            Some(port) => Some((host, port)),
            None if rest.is_empty() => Some((host, "")),
            None => None,
        };
    }
    Some(match text.split_once(':') {
        Some((host, port)) => (host, port),
        None => (text, ""),
    })
}

#[cfg(test)]
#[path = "debug_redact_tests.rs"]
mod tests;
