//! HTTP transport for the `WalletWire` binary protocol.
//!
//! This module provides an HTTP-based implementation of the [`WalletWire`] trait,
//! enabling wallet communication over HTTP using the efficient binary wire protocol.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::origin::CallClient;
use crate::transaction::broadcasters::transport_fault as fault;
use crate::util::debug_redact::{AnswerText, Url};
use crate::wallet::validation::validate_originator;
use crate::wallet::wire::{WalletCall, WalletWire, WireReader, WireWriter};
use crate::{Error, TransportFault};
use reqwest::{Client, RequestBuilder, StatusCode};
use std::fmt;
use std::time::Duration;

/// HTTP transport for the `WalletWire` binary protocol.
///
/// `HttpWalletWire` implements the [`WalletWire`] trait by sending binary
/// messages over HTTP POST requests. It extracts the call name from the
/// message to construct the appropriate endpoint URL.
///
/// # Wire Message Format
///
/// The incoming binary message has the format:
/// ```text
/// [call_code: 1 byte][originator_len: 1 byte][originator: N bytes][payload: ...]
/// ```
///
/// # HTTP Request
///
/// - Method: POST
/// - URL: `{base_url}/{call_name}` (e.g., `http://localhost:3301/getPublicKey`)
/// - Content-Type: `application/octet-stream`
/// - Headers: `Origin`, the frame's originator as `validate_originator`
///   normalized it, raw (no origin form), empty when the frame has none
/// - Body: The raw payload bytes
///
/// # The originator (#323)
///
/// The reference's rule (`ts-stack@edf6e03` `HTTPWalletWire.ts:17-20`,
/// `:50-66`): the constructor validates the originator and normalizes the
/// base URL (an exact origin, cleartext only to a loopback host); a frame's
/// originator is validated, and when one is configured the frame's must
/// equal it, else the frame is refused unsent. The client `new` builds
/// follows no redirect (`redirect: 'error'`); a client given to
/// `with_client` is used as given.
///
/// # The errors of a call
///
/// - Before a request is made, [`Error::WalletError`] for a frame over the
///   wire's byte bound, one too short for its header, an unknown call code,
///   an originator over 250 bytes or not UTF-8, a frame originator other
///   than the configured one, and a default client that cannot be built;
///   [`Error::WalletRefusal`] for a frame originator `validate_originator`
///   refuses.
/// - [`Error::WalletTransport`] when the way to the wallet fails: a
///   connection refused or reset, a name that does not resolve, a timeout, a
///   body cut (`status` `None`), or a 502, 503 or 504 (`status` set), with
///   the wait its `Retry-After` names in `retry_after_ms` (`None` when it
///   names none or no answer arrived).
/// - [`Error::TransportFault`] for a 429, rate limited, with its wait.
/// - [`Error::WalletError`] for a redirect, for every other error status
///   with the answer's text, for a success body over the byte bound or with
///   an unreadable `Content-Length`, and for a failure of the request that is
///   not the way's.
/// - [`Error::WalletDeadlineExceeded`] when a deadline set with
///   [`HttpWalletWire::with_deadline`] passes before the answer.
///
/// # Example
///
/// ```rust,ignore
/// use bsv_rs::wallet::substrates::HttpWalletWire;
/// use bsv_rs::wallet::wire::WalletWireTransceiver;
///
/// let wire = HttpWalletWire::new(Some("myapp.example.com".into()), None)?;
/// let wallet = WalletWireTransceiver::new(wire);
/// let version = wallet.get_version("myapp.example.com").await?;
/// ```
pub struct HttpWalletWire {
    client: CallClient,
    base_url: String,
    originator: Option<String>,
    deadline: Option<Duration>,
}

// The endpoint with its user info, query and fragment redacted, the
// originator and the deadline; the client is not printed (#1336).
impl fmt::Debug for HttpWalletWire {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpWalletWire")
            .field("base_url", &Url(&self.base_url))
            .field("originator", &self.originator)
            .field("deadline", &self.deadline)
            .finish_non_exhaustive()
    }
}

/// The reference's `MAX_WALLET_WIRE_FRAME_BYTES` (`WalletWire.ts:9`): the
/// substrates' one byte bound, `byte_fields::MAX_BYTES` (#532).
const MAX_WALLET_WIRE_FRAME_BYTES: usize = super::byte_fields::MAX_BYTES;

impl HttpWalletWire {
    /// Creates a wire to the wallet at `base_url` (default
    /// `http://localhost:3301`) on a client that follows no redirect.
    ///
    /// A wire built by `new` keeps no client of its own: the client is built
    /// lazily per tokio runtime, when a call runs, not here (#1388).
    ///
    /// # Errors
    ///
    /// The originator and the base URL refused as the type's doc says.
    pub fn new(originator: Option<String>, base_url: Option<String>) -> Result<Self, Error> {
        Self::validated(originator, base_url, CallClient::OfTheRuntime)
    }

    /// Creates a wire on `client`, used as given (its redirect policy too).
    ///
    /// # Errors
    ///
    /// As [`HttpWalletWire::new`].
    pub fn with_client(
        client: Client,
        originator: Option<String>,
        base_url: Option<String>,
    ) -> Result<Self, Error> {
        Self::validated(originator, base_url, CallClient::Given(client))
    }

    /// The wire on `client`, the originator validated and then the base URL
    /// normalized, with no deadline (a wallet call waits on its user by
    /// default).
    #[allow(
        clippy::needless_pass_by_value,
        reason = "`HttpWalletWire::new` and `HttpWalletWire::with_client` take these by value, so a borrow in `validated` moves the warning onto them (#1368)"
    )]
    fn validated(
        originator: Option<String>,
        base_url: Option<String>,
        client: CallClient,
    ) -> Result<Self, Error> {
        let originator = validate_originator(originator.as_deref())?;
        let base_url = base_url.as_deref().unwrap_or(super::DEFAULT_WIRE_URL);
        Ok(Self {
            client,
            base_url: super::origin::normalize_wallet_http_base_url(base_url)?,
            originator,
            deadline: None,
        })
    }

    /// Returns the base URL, the origin the constructor normalized.
    #[must_use]
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Returns the originator, as `validate_originator` normalized it.
    #[must_use]
    pub fn originator(&self) -> Option<&str> {
        self.originator.as_deref()
    }

    /// The frame's originator, validated, and refused when it is not the
    /// configured one (`HTTPWalletWire.ts:43-56`).
    fn frame_originator(&self, bytes: &[u8]) -> Result<Option<String>, Error> {
        let originator = match bytes {
            [] => None,
            bytes => {
                let text = std::str::from_utf8(bytes)
                    .map_err(|_| Error::WalletError("invalid originator UTF-8".to_string()))?;
                validate_originator(Some(text))?
            }
        };
        if self.originator.is_some() && originator != self.originator {
            return Err(Error::WalletError(
                "Wallet Wire frame originator does not match the configured originator".to_string(),
            ));
        }
        Ok(originator)
    }
}

#[async_trait::async_trait]
impl WalletWire for HttpWalletWire {
    async fn transmit_to_wallet(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        // Parse the message header to extract call code and originator
        if message.len() > MAX_WALLET_WIRE_FRAME_BYTES {
            return Err(Error::WalletError(
                "HTTPWalletWire request exceeds the maximum permitted size".to_string(),
            ));
        }

        // First byte is the call code
        let Some((&call_code, rest)) = message.split_first() else {
            return Err(Error::WalletError("empty message".to_string()));
        };
        let call = WalletCall::try_from(call_code)?;
        let call_name = call.method_name();

        // Second byte is originator length
        let Some((&originator_len, rest)) = rest.split_first() else {
            return Err(Error::WalletError(
                "message too short for originator length".to_string(),
            ));
        };
        let originator_len = usize::from(originator_len);

        if originator_len > 250 {
            return Err(Error::WalletError(format!(
                "Invalid originator length: expected at most 250 bytes, received {originator_len}"
            )));
        }
        // The originator, then the remaining bytes, the payload
        let Some((originator, payload)) = rest.split_at_checked(originator_len) else {
            return Err(Error::WalletError(
                "message too short for originator".to_string(),
            ));
        };
        let originator = self.frame_originator(originator)?;

        // Build URL
        let url = format!("{}/{}", self.base_url, call_name);

        // The frame's originator raw, empty when it has none
        let request = self
            .client
            .for_call()?
            .post(&url)
            .header("Content-Type", "application/octet-stream")
            .header("Origin", originator.unwrap_or_default())
            .body(payload.to_vec());

        // The caller's deadline, when set, bounds the whole call (send and
        // answer); off by default (a wallet call waits on its user).
        super::origin::within_deadline(self.deadline, call_name, exchange(request, &url, call_name))
            .await
    }
}

/// The call's exchange: the request sent, a redirect refused, an error status
/// read as its fault before its body, and a success answer's bytes, each body
/// bounded before it is buffered. What an error writes of the answer's words
/// (an error status's body, a success's error frame's message) is decided
/// from `url`, the URL the request was given, and the URL the answer came
/// from (`AnswerText`, #1671).
async fn exchange(request: RequestBuilder, url: &str, call_name: &str) -> Result<Vec<u8>, Error> {
    let response = request.send().await.map_err(|e| {
        fault::wallet_error(&e, format!("HTTP request failed: {}", fault::HttpError(&e)))
    })?;
    let shown = AnswerText::for_answer(url, response.url().as_str());
    if response.status().is_redirection() {
        return Err(super::origin::redirect_refused(
            response.status(),
            call_name,
        ));
    }
    // Check status: the wire has no busy word, so a fault is the
    // status's, read before the body
    if !response.status().is_success() {
        let code = response.status();
        let fault = fault::status_fault(code, response.headers());
        let wait = fault::named_wait_ms(response.headers());
        // Bound the error body before buffering it (the shared
        // wallet-substrate reader): an over-bound body is refused before the
        // allocation it would need.
        let body = super::result_values::response_bytes(
            response,
            "HTTPWalletWire",
            "failed to read response body",
        )
        .await
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        .unwrap_or_default();
        let detail = format!("HTTP {code} for {call_name}: {}", shown.of(&body));
        let status = Some(code.as_u16());
        return Err(match (fault, code) {
            (Some(fault @ TransportFault::RateLimited { .. }), StatusCode::TOO_MANY_REQUESTS) => {
                Error::TransportFault {
                    fault,
                    status,
                    detail,
                }
            }
            (Some(_), _) => Error::WalletTransport {
                status,
                detail,
                retry_after_ms: wait,
            },
            (None, _) => Error::WalletError(detail),
        });
    }

    // Return response bytes, bounded before buffering (the shared
    // wallet-substrate reader `result_values::response_bytes`, the same the
    // JSON substrate uses): an over-bound body is refused before the
    // allocation it would need.
    let bytes = super::result_values::response_bytes(
        response,
        "HTTPWalletWire",
        "failed to read response body",
    )
    .await?;

    Ok(error_frame_written(bytes, shown))
}

/// A success answer's bytes with an error frame's message written as `shown`
/// decides (#1671): where the answer's words are withheld, an error frame
/// (a first byte that is not zero) is written again with its code, the
/// fixed words with its message's length in its message's place and an
/// empty stack (the transceiver reads the code and the message alone). A
/// result frame, and an error frame that does not read, are returned as
/// they came: the transceiver judges them as before.
fn error_frame_written(bytes: Vec<u8>, shown: AnswerText) -> Vec<u8> {
    if !shown.withheld() || bytes.first().is_none_or(|code| *code == 0) {
        return bytes;
    }
    let Ok((code, message)) = read_error_frame(&bytes) else {
        return bytes;
    };
    let mut writer = WireWriter::new();
    writer.write_u8(code);
    writer.write_string(&shown.of(&message));
    writer.write_var_int(0);
    writer.into_bytes()
}

/// An error frame's code and message, its stack read past, as the
/// transceiver reads them.
fn read_error_frame(bytes: &[u8]) -> Result<(u8, String), Error> {
    let mut reader = WireReader::new(bytes);
    let code = reader.read_u8()?;
    let message = reader.read_string()?;
    let stack = reader.read_length()?;
    reader.read_bytes(stack)?;
    Ok((code, message))
}

/// The caller deadline (#1388), its own `impl` block so the knob sits apart
/// from the shared accessors.
impl HttpWalletWire {
    /// Sets a deadline on every call this wire makes: a call that is not
    /// answered within `deadline` is cut and answers
    /// [`Error::WalletDeadlineExceeded`], whose outcome is unknown (the wallet
    /// may still carry out the call). Off by default; the crate does not
    /// repeat a cut call. A caller that repeats it may act twice. The deadline
    /// bounds the whole call (send and answer); the connect bound and the
    /// no-total-bound default are unchanged. The deadline uses the running
    /// runtime's timer, so set it on a runtime built with time enabled
    /// (`enable_time` or `enable_all`), as the default multi-thread,
    /// `#[tokio::main]` and `#[tokio::test]` runtimes are.
    #[must_use]
    pub fn with_deadline(mut self, deadline: Duration) -> Self {
        self.deadline = Some(deadline);
        self
    }

    /// Returns the deadline set with [`Self::with_deadline`], or `None` when
    /// none is set (the default).
    #[must_use]
    pub fn deadline(&self) -> Option<Duration> {
        self.deadline
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_url() {
        let wire = HttpWalletWire::new(None, None).unwrap();
        assert_eq!(wire.base_url(), "http://localhost:3301");
    }

    #[test]
    fn test_custom_url() {
        let wire = HttpWalletWire::new(None, Some("https://wallet.example.com".into())).unwrap();
        assert_eq!(wire.base_url(), "https://wallet.example.com");
    }

    #[test]
    fn test_originator() {
        let wire = HttpWalletWire::new(Some("myapp.example.com".into()), None).unwrap();
        assert_eq!(wire.originator(), Some("myapp.example.com"));

        let wire = HttpWalletWire::new(None, None).unwrap();
        assert_eq!(wire.originator(), None);
    }

    /// A frame too short for its header is refused before any request is
    /// built, each refusal in its words and in the header's order: the call
    /// code, then the originator's length, then the originator itself.
    #[test]
    fn a_short_frame_is_refused_in_its_words_in_order() {
        // No request leaves: every refusal below comes before the client is
        // asked for one, so the address is never dialled.
        let wire = HttpWalletWire::new(None, Some("https://wallet.invalid".into())).unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let cases: [(&[u8], &str); 6] = [
            (&[], "empty message"),
            (&[0], "Invalid call code: 0"),
            (&[0, 3, b'a'], "Invalid call code: 0"),
            (&[8], "message too short for originator length"),
            (
                &[8, 251],
                "Invalid originator length: expected at most 250 bytes, received 251",
            ),
            (&[8, 3, b'a'], "message too short for originator"),
        ];
        for (frame, words) in cases {
            let answer = runtime.block_on(wire.transmit_to_wallet(frame));
            assert_eq!(
                answer,
                Err(Error::WalletError(words.to_string())),
                "frame {frame:?}"
            );
        }
    }
}
