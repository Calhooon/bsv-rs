//! Native HTTP adapter for `AuthFetch`'s unauthenticated fallback (#423).

use crate::auth::clients::{AuthFetchOptions, Response};
use crate::primitives::SeededIndexMap;
use crate::{Error, Result};

/// The native HTTP client of the fallback: the crate's own name for it since
/// #843dforeign (a public alias until then; a caller names `reqwest::Client`).
pub(crate) type NativeFetchClient = reqwest::Client;

/// The fallback's default bound, in milliseconds (30 s): its client's connect
/// phase, and the idle gap of every exchange on it (no byte sent or received
/// for this long ends the exchange). Nothing bounds the total: the reference's
/// fallback is a plain `fetch` with no bound at all (`ts-stack@39c431636`
/// `packages/sdk/src/auth/clients/AuthFetch.ts:836-843`), and a large answer
/// read steadily over a slow link is honest progress. A caller who wants a
/// total bound supplies a client built with one through `AuthFetch::with_client`
/// (whose exchanges this crate then leaves to that client's own bounds).
pub(crate) const DEFAULT_FETCH_IDLE_TIMEOUT_MS: u64 = 30_000;

pub(crate) fn default_client() -> NativeFetchClient {
    default_client_with_connect_timeout(DEFAULT_FETCH_IDLE_TIMEOUT_MS)
}

/// Builds the fallback client with a connect timeout alone (the idle gap is
/// [`fetch`]'s), so a new request site on it cannot forget the connect bound.
/// Factored out so a test can build the same client with a small bound. The
/// `unwrap_or_else` fallback mirrors `NativeFetchClient::new()`, which itself
/// builds from the same builder and panics on a builder failure, so the
/// fallback is not a reachable unbounded path.
fn default_client_with_connect_timeout(connect_timeout_ms: u64) -> NativeFetchClient {
    NativeFetchClient::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(std::time::Duration::from_millis(connect_timeout_ms))
        .build()
        .unwrap_or_else(|_| NativeFetchClient::new())
}

/// One fallback exchange; `idle_gap` ends it once no byte has moved in either
/// direction for that long (`None`: no gap bound, the caller's client's own).
/// Beside the answer, its `Retry-After` as the one classifier reads it at
/// every door (#98): the value sent earliest when repeated, when it is
/// visible text, read from the raw headers before the joined copy is made.
pub(crate) async fn fetch(
    client: &NativeFetchClient,
    url: &str,
    options: &AuthFetchOptions,
    max_response_bytes: usize,
    idle_gap: Option<std::time::Duration>,
) -> Result<(Response, Option<String>)> {
    let activity = crate::util::idle_gap::Activity::new();
    crate::util::idle_gap::within_idle_gap(
        &activity,
        idle_gap,
        exchange(client, url, options, max_response_bytes, &activity),
    )
    .await
    // A gap that ran out after the request left may follow its delivery (#98)
    .unwrap_or_else(|| {
        Err(Error::TransportFault {
            fault: crate::TransportFault::MayHaveBeenReceived,
            status: None,
            detail: "fetch failed".into(),
        })
    })
}

async fn exchange(
    client: &NativeFetchClient,
    url: &str,
    options: &AuthFetchOptions,
    max_response_bytes: usize,
    activity: &crate::util::idle_gap::Activity,
) -> Result<(Response, Option<String>)> {
    let method = reqwest::Method::from_bytes(options.method.as_deref().unwrap_or("GET").as_bytes())
        .map_err(|_| Error::AuthError("Invalid HTTP method".into()))?;
    let mut request = client.request(method, url);
    for (name, value) in &options.headers {
        request = request.header(name, value);
    }
    if let Some(body) = &options.body {
        let length_named = options
            .headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("content-length"));
        request = crate::util::idle_gap::with_body(request, body.clone(), activity, length_named);
    }
    let response = request.send().await.map_err(|e| fetch_failed(&e))?;
    activity.touch();
    if matches!(response.status().as_u16(), 301 | 302 | 303 | 307 | 308) {
        return Err(Error::AuthError("fetch failed".into()));
    }
    let status = response.status().as_u16();
    let retry_after =
        crate::transaction::broadcasters::transport_fault::retry_after(response.headers())
            .map(str::to_owned);
    let mut headers: SeededIndexMap<String, String> = SeededIndexMap::default();
    for (name, value) in response.headers() {
        let value: String = value
            .as_bytes()
            .iter()
            .map(|byte| char::from(*byte))
            .collect();
        headers
            .entry(name.to_string())
            .and_modify(|previous| {
                previous.push_str(", ");
                previous.push_str(&value);
            })
            .or_insert(value);
    }
    headers.sort_keys();
    let body = read_body(response, url, max_response_bytes, activity).await?;
    Ok((
        Response {
            status,
            headers,
            body,
            payment: None,
        },
        retry_after,
    ))
}

/// The reference's plain-fetch fallback has no body cap. This native safeguard
/// checks Content-Length and each chunk before extending the owned buffer;
/// each chunk read moves the idle clock.
async fn read_body(
    response: reqwest::Response,
    url: &str,
    maximum: usize,
    activity: &crate::util::idle_gap::Activity,
) -> Result<Vec<u8>> {
    crate::util::idle_gap::read_body(response, activity, maximum)
        .await
        .map_err(|e| match e {
            None => Error::AuthError(format!(
                "Unauthenticated response from {} exceeds {maximum} bytes",
                crate::util::debug_redact::Url(url)
            )),
            Some(e) => fetch_failed(&e),
        })
}

/// A failed send or body read of the fallback, in the reference's words,
/// `fetch failed` (#423): [`Error::TransportFault`] in the one classifier's
/// class when it is a fault of the way (#98), else [`Error::AuthError`] (a
/// request that could not be built).
fn fetch_failed(e: &reqwest::Error) -> Error {
    use crate::transaction::broadcasters::transport_fault as fault;
    fault::fault_or(
        fault::error_fault(e),
        None,
        "fetch failed".into(),
        Error::AuthError,
    )
}

#[cfg(test)]
#[path = "fetch_client_tests.rs"]
mod tests;
