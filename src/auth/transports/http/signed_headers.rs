//! The signed header list of a BRC-104 general message: which headers a
//! request or a response signs, the value each is signed with, and their
//! order. One implementation, read by this crate's own client
//! (`auth::clients`) and its HTTP transport, and public for a server that
//! builds or checks a payload without a `Peer` (#1490).
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use crate::primitives::SeededHashMap;
use crate::{Error, Result};

/// How a header's lower-cased name is treated: signed, the content type (which
/// a request signs and a response does not), an auth header (`x-bsv-auth*`,
/// which the auth layer writes itself), or none of these.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HeaderClass {
    /// An `x-bsv-*` header other than `x-bsv-auth*`, or `authorization`.
    Signed,
    /// The content type, signed as `authenticatedContentType` gives it.
    ContentType,
    /// An `x-bsv-auth*` header.
    Auth,
    /// Any other header, which no message signs.
    Unsigned,
}

/// The class of a header by its lower-cased name. The content type is the
/// name `content-type` alone, as the reference's client and server read it
/// (`ts-stack@57c5f130` `AuthFetch.ts:742`, `authMiddlewareHelpers.ts:125`):
/// a longer name that begins with it (`content-type-options`) is unsigned
/// (#1501).
pub(crate) fn header_class(lower: &str) -> HeaderClass {
    if lower.starts_with("x-bsv-") || lower == "authorization" {
        if lower.starts_with("x-bsv-auth") {
            HeaderClass::Auth
        } else {
            HeaderClass::Signed
        }
    } else if lower == "content-type" {
        HeaderClass::ContentType
    } else {
        HeaderClass::Unsigned
    }
}

/// The signed headers of a BRC-104 request, from the request's headers as the
/// caller holds them (any case, any order): ready for [`HttpRequest::headers`].
///
/// A header is signed when its lower-cased name begins with `x-bsv-` but not
/// with `x-bsv-auth`, or is `authorization` or `content-type`; every
/// other header is left out. Each signed name is written lower-cased. The
/// value is the one given, save the content type, which is written as the
/// reference's `authenticatedContentType` gives it: a `multipart/form-data`
/// value whole, its boundary and parameters included, and any other value as
/// its media type alone, the text before the earliest `;` trimmed as
/// ECMAScript's `String.prototype.trim` trims it. The list is ordered by name
/// as the reference's `localeCompare` orders it (ICU root).
///
/// The list returned is one [`HttpRequest::from_payload`] reads back: a signed
/// name given twice (after lower-casing) is refused, `Error::AuthError` in the
/// words that reader gives for a repeated header name (`Authenticated request
/// contains duplicate header: <name>`, the reference's
/// `deserializeRequestPayload`, `SimplifiedFetchTransport.ts:666` at
/// `ts-stack@edf6e03`), and no rule selects an empty name, so none is
/// returned. The reference's express middleware refuses a request that
/// carries a signed header twice before it reads it
/// (`packages/middleware/auth-express-middleware/src/index.ts:225-240` at
/// `ts-stack@57c5f130`). The reader's byte bounds (a name of at most 1024
/// bytes, a value of at most 32 KiB, 512 headers) are the reader's alone and
/// are not judged here.
///
/// This is the list this crate's own client signs (`AuthFetch`), which refuses
/// an `x-bsv-auth*` header and any header not signed before it builds it; a
/// server reading a received request leaves those out, as the reference's
/// middleware does. The reference: `ts-stack@57c5f130`
/// `packages/sdk/src/auth/clients/AuthFetch.ts:733-752` (the client),
/// `packages/middleware/auth-express-middleware/src/authMiddlewareHelpers.ts:120-140`
/// (the server), `packages/sdk/src/auth/utils/paymentTransport.ts:84-90` (the
/// content type). The content type is the name `content-type` alone, as both
/// read it: a longer name that begins with it (`Content-Type-Options`) is
/// left out with every other unsigned header (#1501).
///
/// # Errors
///
/// `Error::AuthError` when a signed name stands twice after lower-casing, in
/// the request reader's words.
///
/// A server without a `Peer` builds the payload a request's signature covers:
///
/// ```
/// use bsv_rs::auth::transports::{signed_request_headers, HttpRequest};
///
/// // The headers as the server's HTTP library handed them over.
/// let received = [
///     ("X-Bsv-Z", "last"),
///     ("Accept", "text/plain"),
///     ("Content-Type", "application/json; charset=utf-8"),
///     ("Content-Type-Options", "nosniff"), // left out: not `content-type`
///     ("x-bsv-auth-nonce", "left out"),
///     ("Authorization", "token"),
///     ("x-bsv-a", "first"),
/// ];
/// let request = HttpRequest {
///     request_id: [7; 32],
///     method: "POST".into(),
///     path: "/resource".into(),
///     search: "?q=1".into(),
///     headers: signed_request_headers(received)?,
///     body: b"{}".to_vec(),
/// };
/// assert_eq!(
///     request.headers,
///     [
///         ("authorization".to_string(), "token".to_string()),
///         ("content-type".to_string(), "application/json".to_string()),
///         ("x-bsv-a".to_string(), "first".to_string()),
///         ("x-bsv-z".to_string(), "last".to_string()),
///     ]
/// );
/// let preimage = request.to_payload(); // the bytes the signature covers
/// let read = HttpRequest::from_payload(&preimage)?;
/// assert_eq!(read.headers, request.headers);
///
/// // A signed name given twice is refused, as the reader refuses it.
/// assert!(signed_request_headers([("X-Bsv-A", "1"), ("x-bsv-a", "2")]).is_err());
/// # Ok::<(), bsv_rs::Error>(())
/// ```
///
/// [`HttpRequest::headers`]: super::HttpRequest::headers
/// [`HttpRequest::from_payload`]: super::HttpRequest::from_payload
pub fn signed_request_headers(
    request_headers: impl IntoIterator<Item = (impl AsRef<str>, impl AsRef<str>)>,
) -> Result<Vec<(String, String)>> {
    signed_list(
        request_headers,
        Some(crate::auth::utils::authenticated_content_type),
    )
}

/// The signed headers of a BRC-104 response, from the response's headers as
/// the caller holds them (any case, any order): ready for
/// [`HttpResponse::headers`].
///
/// A header is signed when its lower-cased name begins with `x-bsv-` but not
/// with `x-bsv-auth`, or is `authorization`; every other header, the content
/// type among them, is left out. Each signed name is written lower-cased and
/// its value as given. The list is ordered by name as the reference's
/// `localeCompare` orders it (ICU root). A signed name given twice (after
/// lower-casing) is refused in the words of [`signed_request_headers`], and no
/// empty name is returned.
///
/// # Errors
///
/// `Error::AuthError` when a signed name stands twice after lower-casing, in
/// the words of [`signed_request_headers`].
///
/// The rule is the request's without the content type. A server signing its
/// response passes the headers it sends; a client checking a received
/// response passes them as its HTTP library reads them (this crate's
/// transport, as `fetch` does, joins a repeated header's values with `, ` and
/// trims each of surrounding white space before it calls this). The
/// reference: `ts-stack@57c5f130`
/// `packages/middleware/auth-express-middleware/src/index.ts:2086-2110` (the
/// server), `packages/sdk/src/auth/transports/SimplifiedFetchTransport.ts:313-340`
/// (the client).
///
/// ```
/// use bsv_rs::auth::transports::{signed_response_headers, HttpResponse};
///
/// let response = HttpResponse {
///     request_id: [7; 32],
///     status: 200,
///     headers: signed_response_headers([
///         ("Content-Type", "application/json"),
///         ("X-BSV-Payment-Satoshis-Paid", "10"),
///         ("x-bsv-auth-signature", "left out"),
///         ("authorization", "token"),
///     ])?,
///     body: b"{}".to_vec(),
/// };
/// assert_eq!(
///     response.headers,
///     [
///         ("authorization".to_string(), "token".to_string()),
///         ("x-bsv-payment-satoshis-paid".to_string(), "10".to_string()),
///     ]
/// );
/// # Ok::<(), bsv_rs::Error>(())
/// ```
///
/// [`HttpResponse::headers`]: super::HttpResponse::headers
pub fn signed_response_headers(
    response_headers: impl IntoIterator<Item = (impl AsRef<str>, impl AsRef<str>)>,
) -> Result<Vec<(String, String)>> {
    signed_list(response_headers, None)
}

/// The one selection of both lists: each header's lower-cased name judged by
/// [`header_class`], the content type signed through `content_type` where one
/// is given (a request's) and left out where none is (a response's), then
/// [`in_signed_order`], then [`refuse_repeated_name`].
fn signed_list<I, N, V>(
    headers: I,
    content_type: Option<fn(&str) -> String>,
) -> Result<Vec<(String, String)>>
where
    I: IntoIterator<Item = (N, V)>,
    N: AsRef<str>,
    V: AsRef<str>,
{
    let selected = headers
        .into_iter()
        .filter_map(|(name, value)| {
            let name = name.as_ref().to_lowercase();
            let value = value.as_ref();
            match header_class(&name) {
                HeaderClass::Signed => Some((name, value.to_owned())),
                HeaderClass::ContentType => content_type.map(|signed| (name, signed(value))),
                HeaderClass::Auth | HeaderClass::Unsigned => None,
            }
        })
        .collect();
    let ordered = in_signed_order(selected);
    refuse_repeated_name(&ordered)?;
    Ok(ordered)
}

/// Refuses a list holding one name twice, as [`super::HttpRequest::from_payload`]
/// refuses it: in its words, naming the name it meets a second time. The pairs
/// of one name stand together in the signed order, so the earliest such pair is
/// the one that reader meets ahead of any other.
fn refuse_repeated_name(ordered: &[(String, String)]) -> Result<()> {
    let repeated = ordered.windows(2).find_map(|pair| match pair {
        [(first, _), (second, _)] if first == second => Some(second),
        _ => None,
    });
    match repeated {
        Some(name) => Err(duplicate_header(name)),
        None => Ok(()),
    }
}

/// The longest header name an error writes whole, in bytes (#1671): a name
/// is written as a name used as an index while it is within this, and as
/// its length past it, on the request side and the answer side alike.
pub(crate) const WRITTEN_HEADER_NAME_BYTES: usize = 64;

/// `Authenticated request contains duplicate header: <name>`, the name
/// written within [`WRITTEN_HEADER_NAME_BYTES`] and as `a header name of N
/// characters` past it. The one place the sentence is built.
pub(super) fn duplicate_header(name: &str) -> Error {
    if name.len() > WRITTEN_HEADER_NAME_BYTES {
        return Error::AuthError(format!(
            "Authenticated request contains duplicate header: a header name of {} characters",
            name.chars().count()
        ));
    }
    Error::AuthError(format!(
        "Authenticated request contains duplicate header: {name}"
    ))
}

/// The pairs ordered by name under the reference's `localeCompare`
/// (`crate::wallet::collation::sort_field_names`, the one table), the pairs
/// of one name in the order given.
fn in_signed_order(headers: Vec<(String, String)>) -> Vec<(String, String)> {
    let mut names: Vec<_> = headers.iter().map(|(name, _)| name.as_str()).collect();
    crate::wallet::collation::sort_field_names(&mut names);
    let positions: SeededHashMap<_, _> = names
        .iter()
        .enumerate()
        .map(|(position, name)| (*name, position))
        .collect();
    // Every name has its position, so no rank is `None`; the sort is stable,
    // so the pairs of one name keep the order given.
    let ranks: Vec<_> = headers
        .iter()
        .map(|(name, _)| positions.get(name.as_str()).copied())
        .collect();
    let mut ranked: Vec<_> = ranks.into_iter().zip(headers).collect();
    ranked.sort_by_key(|(rank, _)| *rank);
    ranked.into_iter().map(|(_, header)| header).collect()
}
