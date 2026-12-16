//! The handshake and malformed certificate-header words (#410).

use crate::util::json;
use reqwest::header::HeaderMap;
use serde_json::value::RawValue;

use super::{
    body, client, headers, json_syntax, response_bounds, unauthenticated, SimplifiedFetchTransport,
};
use crate::auth::{AuthMessage, MessageType, RequestedCertificateSet};
use crate::transaction::broadcasters::transport_fault as fault;
use crate::{Error, Result};

impl SimplifiedFetchTransport {
    pub(super) async fn send_auth_message(&self, message: &AuthMessage) -> Result<()> {
        let url = self.auth_url();
        let response = self
            .client
            .post(&url)
            .json(message)
            .send()
            .await
            .map_err(|e| fault::auth_error(&e, "HTTP request failed"))?;
        client::refuse_redirect(&url, &response)?;
        let head = unauthenticated::head(&url, &response);
        let body = body::read(
            &url,
            response,
            self.limits.handshake,
            "Failed to read auth response",
        )
        .await?;
        if !head.status.is_success() {
            // The reference supplies no missing-header list here, even when
            // some or all authentication headers are present (:143-151).
            return Err(unauthenticated::refusal(&url, &head, &body, &[]));
        }
        // Only an initialRequest must be answered: an empty 2xx reply to any
        // other message completes the send with nothing to dispatch, as both
        // references complete it (#1071). A non-empty body is still parsed.
        if body.is_empty() && message.message_type != MessageType::InitialRequest {
            return Ok(());
        }
        // The reference's TextDecoder replaces invalid UTF-8 and drops a BOM.
        let text = String::from_utf8_lossy(body.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&body));
        let message = json::from_str(&text).map_err(|error| {
            Error::AuthError(json_syntax::diagnostic(&text).unwrap_or_else(|| {
                format!(
                    "Failed to parse auth response: {error} - body: {} bytes",
                    text.len()
                )
            }))
        })?;
        self.invoke_callback(message).await
    }
}

/// Bound the received text before parsing, then retain it beside the typed
/// view. The Peer's certificateRequest preimage re-serializes the complete
/// object as JSON.stringify does (#426), preserving order and extra properties
/// that serialization of `RequestedCertificateSet` would lose.
pub(super) fn requested_certificates(
    url: &str,
    response_headers: &HeaderMap,
) -> Result<Option<(Box<RawValue>, RequestedCertificateSet)>> {
    let Some(value) = response_bounds::value(response_headers, headers::REQUESTED_CERTIFICATES)
    else {
        return Ok(None);
    };
    if value.len() > 256 * 1024 {
        return Err(response_bounds::malformed(
            url,
            headers::REQUESTED_CERTIFICATES,
            "[oversized]",
            "header exceeds its byte limit",
        ));
    }
    let malformed = |error: serde_json::Error| {
        let cause = json_syntax::diagnostic(&value).unwrap_or_else(|| error.to_string());
        Error::AuthError(format!(
            "Failed to parse {} returned by {}: a header value of {} characters. {cause}",
            headers::REQUESTED_CERTIFICATES,
            crate::util::debug_redact::Url(url),
            value.chars().count(),
        ))
    };
    let requested_certificates_text: Box<RawValue> = json::from_str(&value).map_err(malformed)?;
    let requested = json::from_str(requested_certificates_text.get()).map_err(malformed)?;
    Ok(Some((requested_certificates_text, requested)))
}
