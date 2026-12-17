//! The uploader's private HTTP send helpers (`exchange`, `get_upload_info`,
//! `upload_file`, `upload_request`), moved unchanged from `uploader.rs` for its
//! line ceiling with the host-check additions; a pure move, each method `pub(super)` so `uploader.rs` calls it
//! as before. Beside them `answered` (an exchange whose answer must be a
//! success) and `post_json`, the steps the uploader's JSON doors share.

use super::*;

impl StorageUploader {
    /// One exchange under the idle gap (`crate::util::idle_gap::exchange`): a
    /// failure to send is `{what}: ..` in the one classifier's class (#98), a
    /// gap that ran out [`crate::TransportFault::MayHaveBeenReceived`] (the
    /// request may have reached the host), naming the time that passed with
    /// no byte (the gap, plus a body's drain allowance where it was in
    /// force); the answer as it came.
    #[cfg(feature = "http")]
    pub(super) async fn exchange(
        &self,
        what: &str,
        build: impl FnOnce(&crate::util::idle_gap::Activity) -> crate::util::idle_gap::Request,
    ) -> Result<crate::util::idle_gap::Answer> {
        use crate::util::idle_gap::{exchange, Exchanged};
        let idle = std::time::Duration::from_millis(self.idle_timeout_ms);
        match exchange(build, Some(idle), self.max_response_bytes).await {
            Exchanged::Answered(answer) => Ok(answer),
            Exchanged::NotSent(e) => Err(fault::overlay_error(&e, what)),
            Exchanged::Idle(stood_still) => Err(Error::TransportFault {
                fault: crate::TransportFault::MayHaveBeenReceived,
                status: None,
                detail: format!(
                    "{what}: no byte sent or received for {} ms",
                    stood_still.as_millis()
                ),
            }),
        }
    }

    /// One exchange as [`Self::exchange`] makes it, its answer refused unless
    /// it is a success: `{refused}: HTTP {status}`, the status read by the one
    /// classifier (`status_error`).
    #[cfg(feature = "http")]
    pub(super) async fn answered<B>(
        &self,
        what: &str,
        refused: &str,
        build: B,
    ) -> Result<crate::util::idle_gap::Answer>
    where
        B: FnOnce(&crate::util::idle_gap::Activity) -> crate::util::idle_gap::Request,
    {
        let answer = self.exchange(what, build).await?;
        if !answer.status.is_success() {
            return Err(status_error(
                &answer,
                format!("{refused}: HTTP {}", answer.status),
            ));
        }
        Ok(answer)
    }

    /// The build of a POST of `body` as JSON to `url` on this uploader's
    /// client, under the idle gap's `activity`.
    #[cfg(feature = "http")]
    pub(super) fn post_json<'a>(
        &'a self,
        url: &'a str,
        body: &'a serde_json::Value,
    ) -> impl FnOnce(&crate::util::idle_gap::Activity) -> crate::util::idle_gap::Request + 'a {
        move |activity| crate::util::idle_gap::json_request(self.client.post(url), body, activity)
    }

    #[cfg(feature = "http")]
    pub(super) async fn get_upload_info(
        &self,
        file_size: usize,
        retention_minutes: u32,
    ) -> Result<(String, Vec<(String, String)>)> {
        let url = format!("{}/upload", self.base_url);

        let body = serde_json::json!({
            "fileSize": file_size,
            "retentionPeriod": retention_minutes,
        });

        let answer = self
            .answered(
                "Failed to get upload info",
                "Upload info request failed",
                self.post_json(&url, &body),
            )
            .await?;

        let info: UploadInfo = parse_json(answer.body, "Failed to parse upload info")?;

        // A header set past the reference's bound on the answer is refused
        // ahead of the answer's other checks, as the reference reads at most
        // that much of the answer before any of them (`upload_headers`).
        if matches!(
            info.required_headers,
            crate::storage::upload_headers::RequiredHeaders::Oversized
        ) {
            crate::storage::upload_headers::validate(&info.required_headers, file_size)?;
        }

        if info.status == STATUS_ERROR {
            return Err(Error::OverlayError(
                "Upload route returned an error".to_string(),
            ));
        }

        // The route's required headers, validated as the reference's
        // uploader validates them before any is sent (`upload_headers`).
        let headers = crate::storage::upload_headers::validate(&info.required_headers, file_size)?;
        Ok((info.upload_url, headers))
    }

    #[cfg(feature = "http")]
    pub(super) async fn upload_file(
        &self,
        upload_url: &str,
        required_headers: &[(String, String)],
        file: &UploadableFile,
    ) -> Result<UploadFileResult> {
        // The presigned target the provider named is checked on the secure
        // default before the `PUT`, as the reference's `createPublicHTTPSFetch`
        // wraps every fetch including the presigned `PUT`: a non-https scheme,
        // a credential or a non-public IP literal is refused before the request
        // (a literal bypasses the resolver, so the address-checking client does
        // not catch it; a named target's resolved address the client checks).
        // The `allow_http` escape takes neither check (bsv-rs#1244).
        if !self.allow_http {
            crate::storage::storage_host::refuse_insecure_host(upload_url)?;
        }

        let answer = self
            .exchange("File upload failed", |activity| {
                self.upload_request(upload_url, required_headers, file, activity)
            })
            .await?;

        if !answer.status.is_success() {
            let body = answer
                .body
                .as_ref()
                .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
                .unwrap_or_default();
            // The answer's words, withheld where the presigned URL holds a
            // secret part or the URL the answer came from is not it (#1671).
            let shown: crate::util::debug_redact::AnswerText = answer.shown(upload_url);
            let body = shown.of(&body);
            let detail = format!("File upload failed: HTTP {} - {}", answer.status, body);
            return Err(status_error(&answer, detail));
        }

        // Generate UHRP URL for the uploaded file
        let uhrp_url = get_url_for_file(&file.data)?;

        Ok(UploadFileResult::new(uhrp_url, true))
    }

    /// Whether a `findFile` query, as its URL writes it (percent-encoded),
    /// is the one this crate wrote: `uhrpUrl=` and a public lookup key, a
    /// UHRP URL this crate's reader accepts once decoded (`is_valid_url`).
    /// Any other query is decided as a secret part may be
    /// (`debug_redact::AnswerText::for_answer_with_public_query`, #1671).
    #[cfg(feature = "http")]
    pub(super) fn uhrp_lookup_key(query: &str) -> bool {
        query.strip_prefix("uhrpUrl=").is_some_and(|value| {
            urlencoding::decode(value).is_ok_and(|text| crate::storage::is_valid_url(&text))
        })
    }

    /// The presigned `PUT` of the file, its body through the idle clock.
    #[cfg(feature = "http")]
    pub(super) fn upload_request(
        &self,
        upload_url: &str,
        required_headers: &[(String, String)],
        file: &UploadableFile,
        activity: &crate::util::idle_gap::Activity,
    ) -> crate::util::idle_gap::Request {
        let mut request = self.client.put(upload_url);

        // A provider's required content-type wins: the file's own is sent only
        // when no required header names one (the names are lowercased and
        // one per name), so the file's type never joins a provider's.
        if !required_headers
            .iter()
            .any(|(name, _)| name == "content-type")
        {
            request = request.header("content-type", &file.mime_type);
        }

        // Add required headers
        for (name, value) in required_headers {
            request = request.header(name, value);
        }
        // The body through the idle clock, with its length unless a required
        // header names it (validated equal to the file's size).
        let length_named = required_headers
            .iter()
            .any(|(name, _)| name == "content-length");
        crate::util::idle_gap::with_body(request, file.data.clone(), activity, length_named)
    }
}

/// A service's answer that names an error, in its own words (its code and
/// its description, within the response bound), those words written as
/// `shown` decides, the decision taken by the caller from the URL it sent
/// and the URL the answer came from (`debug_redact::AnswerText`, #1671).
#[cfg(feature = "http")]
pub(super) fn answered_error(
    what: &str,
    code: Option<String>,
    description: Option<String>,
    shown: crate::util::debug_redact::AnswerText,
) -> Error {
    let words = format!(
        "{} - {}",
        code.unwrap_or_else(|| "unknown-code".to_string()),
        description.unwrap_or_else(|| "no-description".to_string())
    );
    let words = shown.of(&words);
    Error::OverlayError(format!("{what} returned an error: {words}"))
}
