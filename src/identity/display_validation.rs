//! The checks a display record passes before it is built, the reference's in
//! its order and words (`ts-stack@edf6e03`
//! `packages/sdk/src/identity/IdentityClient.ts:42-118,1044-1232`,
//! byte-identical at the head `11faa7d16`): a text's UTF-8 byte length and
//! the control characters it may not carry (`identityString`, `:89-102`), and
//! a resource's URL scheme, parseability and absence of credentials
//! (`identityResource`, `:104-118`). The reveal path's own checks
//! (`reveal.rs`) share the control predicate and the unsafe-key predicate
//! defined here.
//!
//! A text that is undefined, null or empty takes the fallback; a present text
//! over its byte bound or carrying an unsafe control refuses, and a resource
//! whose scheme is not `http`/`https`, that does not parse, or that carries a
//! user name or password refuses. Where the reference builds no record this
//! door builds none: every refusal is `Error::IdentityError` in the
//! reference's sentence.

use crate::primitives::SeededIndexMap;
use crate::{Error, Result};

/// The most UTF-8 bytes a display text may hold (`MAX_IDENTITY_TEXT_BYTES`,
/// `IdentityClient.ts:42`).
pub(super) const MAX_IDENTITY_TEXT_BYTES: usize = 4096;

/// The most UTF-8 bytes a resource (a URL or a UHRP token) may hold
/// (`MAX_IDENTITY_RESOURCE_BYTES`, `IdentityClient.ts:43`).
pub(super) const MAX_IDENTITY_RESOURCE_BYTES: usize = 2048;

/// The most bytes the `type` and `subject` members may hold
/// (`IdentityClient.ts:1046-1047`).
pub(super) const MAX_IDENTITY_MEMBER_BYTES: usize = 256;

/// The most bytes the certifier's name may hold (`IdentityClient.ts:1060-1065`).
pub(super) const MAX_CERTIFIER_NAME_BYTES: usize = 500;

/// The most decrypted fields a record may carry (`IdentityClient.ts:1052`).
pub(super) const MAX_DECRYPTED_FIELDS: usize = 100;

/// The reference's `isUnsafeRecordKey` (`primitives/SafeRecord.ts:2-4`).
pub(super) fn is_unsafe_record_key(key: &str) -> bool {
    matches!(key, "__proto__" | "constructor" | "prototype")
}

/// The reference's `hasUnsafeDisplayControl` (`IdentityClient.ts:70-87`):
/// every range is in the BMP, so a `char` reads as its UTF-16 unit does. Tab
/// (9), line feed (10) and carriage return (13) are the only control code
/// points allowed; the directional and zero-width marks are refused.
pub(super) fn has_unsafe_display_control(value: &str) -> bool {
    value.chars().any(|c| {
        let code = c as u32;
        code < 9
            || (code > 10 && code < 13)
            || (code > 13 && code < 32)
            || code == 127
            || (0x200b..=0x200f).contains(&code)
            || (0x202a..=0x202e).contains(&code)
            || (0x2066..=0x2069).contains(&code)
            || code == 0xfeff
    })
}

/// The reference's `identityString` (`IdentityClient.ts:89-102`): an
/// undefined, null or empty value takes the fallback; a present value over
/// `maximum_bytes` of UTF-8 or carrying an unsafe control refuses in the
/// reference's sentence; otherwise the value as it came.
pub(super) fn identity_string(
    value: Option<&str>,
    field: &str,
    fallback: &str,
    maximum_bytes: usize,
) -> Result<String> {
    let value = match value {
        None | Some("") => return Ok(fallback.to_string()),
        Some(v) => v,
    };
    if value.len() > maximum_bytes || has_unsafe_display_control(value) {
        return Err(Error::IdentityError(format!(
            "Invalid display identity: {field} is oversized or contains unsafe controls"
        )));
    }
    Ok(value.to_string())
}

/// A decrypted field read, the reference's `field(name)`
/// (`IdentityClient.ts:1071-1072`): `identityString` of
/// `decryptedFields[name]` at `MAX_IDENTITY_TEXT_BYTES`, the empty fallback
/// where the reference reads it empty.
pub(super) fn field(
    decrypted: &SeededIndexMap<String, String>,
    name: &str,
    fallback: &str,
) -> Result<String> {
    identity_string(
        decrypted.get(name).map(String::as_str),
        &format!("decryptedFields.{name}"),
        fallback,
        MAX_IDENTITY_TEXT_BYTES,
    )
}

/// The reference's `identityResource` (`IdentityClient.ts:104-118`):
/// `identityString` of the value at `MAX_IDENTITY_RESOURCE_BYTES`, then a
/// scheme-less value is returned as it came, a value whose scheme is not
/// `http`/`https` refuses, a value that does not parse as a URL refuses, and
/// a value carrying a user name or a password refuses. The reference parses
/// with the WHATWG `URL`; `url::Url` is the identity feature's own parser,
/// already read in `contacts_record.rs`.
pub(super) fn identity_resource(
    value: Option<&str>,
    field: &str,
    fallback: &str,
) -> Result<String> {
    let resource = identity_string(value, field, fallback, MAX_IDENTITY_RESOURCE_BYTES)?;
    let Some(scheme) = leading_scheme(trim_as_reference(&resource)) else {
        return Ok(resource);
    };
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "https" && scheme != "http" {
        return Err(Error::IdentityError(format!(
            "Invalid display identity: {field} uses an unsafe URL scheme"
        )));
    }
    let parsed = url::Url::parse(&resource).map_err(|_| {
        Error::IdentityError(format!(
            "Invalid display identity: {field} must be a valid resource URL"
        ))
    })?;
    if !parsed.username().is_empty() || parsed.password().is_some_and(|p| !p.is_empty()) {
        return Err(Error::IdentityError(format!(
            "Invalid display identity: {field} must not contain credentials"
        )));
    }
    Ok(resource)
}

/// The scheme a value names, when it names one: the reference's
/// `/^([a-z][a-z0-9+.-]*):/i` on the trimmed value (`IdentityClient.ts:106`).
/// A value with no such leading scheme has none.
fn leading_scheme(value: &str) -> Option<&str> {
    let end = value.find(':')?;
    let scheme = &value[..end];
    let mut chars = scheme.chars();
    if !chars.next()?.is_ascii_alphabetic() {
        return None;
    }
    chars
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '-'))
        .then_some(scheme)
}

/// Trim the leading and trailing white space the reference's
/// `String.prototype.trim` removes before it reads a scheme
/// (`IdentityClient.ts:106`). It removes the white space Rust's `str::trim`
/// removes save U+0085, which `String.prototype.trim` keeps: a value whose
/// only leading white space is a U+0085 names no scheme to the reference, so
/// it names none here.
fn trim_as_reference(value: &str) -> &str {
    value.trim_matches(|c: char| c.is_whitespace() && c != '\u{0085}')
}
