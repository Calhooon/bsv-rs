//! AuthFetch.ts:572-674: request payload and body defaults; the signed header
//! list is `auth::transports::signed_request_headers` (#1490), the content type
//! as `authenticatedContentType` at ts-stack@57c5f130 signs it (#1081).

use super::{auth_fetch::AuthFetchOptions, response::words};
use crate::{primitives::Writer, Result};

pub(super) fn serialize(url: &url::Url, options: &AuthFetchOptions) -> Result<Vec<u8>> {
    let mut id = [0; 32];
    crate::primitives::random::try_fill(&mut id)?;
    let mut writer = Writer::new();
    writer.write_bytes(&id);
    let method = options.method.as_deref().unwrap_or("GET");
    writer.write_var_int(method.encode_utf16().count() as u64);
    writer.write_bytes(method.as_bytes());
    optional_text(&mut writer, url.path());
    let search = url
        .query()
        .filter(|s| !s.is_empty())
        .map(|s| format!("?{s}"));
    optional_text(&mut writer, search.as_deref().unwrap_or(""));
    let headers = included_headers(options)?;
    writer.write_var_int(headers.len() as u64);
    for (name, value) in &headers {
        writer.write_var_bytes(name.as_bytes());
        writer.write_var_bytes(value.as_bytes());
    }
    if let Some(body) = &options.body {
        writer.write_var_bytes(body);
    } else if ["POST", "PUT", "PATCH", "DELETE"].contains(&method.to_uppercase().as_str())
        && headers
            .iter()
            .any(|(key, value)| key == "content-type" && value.contains("application/json"))
    {
        writer.write_var_bytes(b"{}");
    } else {
        writer.write_var_int(u64::MAX);
    }
    Ok(writer.into_bytes())
}

fn optional_text(writer: &mut Writer, value: &str) {
    if value.is_empty() {
        writer.write_var_int(u64::MAX);
    } else {
        writer.write_var_bytes(value.as_bytes());
    }
}

/// The signed headers of the request: the public list
/// (`auth::transports::signed_request_headers`), after the client's own
/// refusals of an `x-bsv-auth*` header and of a header no request signs, in
/// the reference's words (`AuthFetch.ts:733-752` at `ts-stack@57c5f130`); a
/// name given twice in other cases is then the list's refusal, as the request
/// reader refuses it (#1490).
fn included_headers(options: &AuthFetchOptions) -> Result<Vec<(String, String)>> {
    use crate::auth::transports::http::{header_class, HeaderClass};
    for key in options.headers.keys() {
        match header_class(&key.to_lowercase()) {
            HeaderClass::Auth => {
                return Err(words("No BSV auth headers allowed here!"));
            }
            HeaderClass::Unsigned => {
                return Err(words("Unsupported header in the simplified fetch implementation. Only content-type, authorization, and x-bsv-* headers are supported."));
            }
            HeaderClass::Signed | HeaderClass::ContentType => {}
        }
    }
    crate::auth::transports::signed_request_headers(&options.headers)
}

#[cfg(test)]
#[path = "request_multipart_1081_tests.rs"]
mod multipart_1081_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn content_type_uses_ecmascript_trim_423() -> Result<()> {
        for (value, expected) in [
            (
                "\u{feff}application/json\u{feff}; charset=utf-8",
                "application/json",
            ),
            (
                "\u{0085}text/plain\u{0085}; charset=utf-8",
                "\u{0085}text/plain\u{0085}",
            ),
        ] {
            let mut options = AuthFetchOptions::default();
            options.headers.insert("content-type".into(), value.into());
            assert_eq!(
                included_headers(&options)?,
                [("content-type".into(), expected.into())]
            );
        }
        Ok(())
    }
}
