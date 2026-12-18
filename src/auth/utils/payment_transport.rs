//! The reference's multipart payment transport, both halves over one set of
//! constants (`ts-stack@57c5f130`): the client's builder
//! (`packages/sdk/src/auth/utils/paymentTransport.ts`, `buildMultipartPayment`
//! and `preparePaymentTransport`) and a door's reader
//! (`packages/middleware/payment-express-middleware/src/multipartPayment.ts`,
//! `parseMultipartPayment`).
//!
//! # What is signed
//!
//! A paid request carried as `multipart/form-data` is signed as the request it
//! is sent as: the content type whole, its boundary and parameters bound
//! ([`authenticated_content_type`]), and the body's bytes as sent, the payment
//! part and the request's own part with their framing. A door authenticates
//! that complete raw request before it reads the payment out of it with
//! [`parse_multipart_payment`]; the reader is never a substitute for that
//! check. Any other content type is signed as its media type alone.
//!
//! The parts, in the order written: the payment, named `x-bsv-payment`,
//! typed `application/json`, the payment JSON as UTF-8; then, when the request
//! has a body, the request's own bytes, named `body`, typed with the request's
//! content type (`application/octet-stream` when it names none). The reader
//! takes the two parts in either order and the payment alone.
//!
//! Every function here is plain computation over bytes and text: no I/O, no
//! clock, usable on every target under `auth` alone.

use std::fmt;

/// The largest payment JSON, in UTF-8 bytes, sent in the `x-bsv-payment`
/// header.
///
/// A larger one is sent as a multipart part (`maxPaymentHeaderBytes`,
/// `paymentTransport.ts:52`). It is also the most a caller may set: the
/// authenticated transport has a fixed per-header ceiling.
pub const DEFAULT_MAX_PAYMENT_HEADER_BYTES: usize = 8192;
/// The request's aggregate header budget, a 4 KiB reserve for authentication
/// and HTTP framing included (`maxRequestHeaderBytes`, `paymentTransport.ts:53`).
pub const DEFAULT_MAX_REQUEST_HEADER_BYTES: usize = 16 * 1024;
/// The largest payment JSON, in UTF-8 bytes, a client sends and a door reads
/// (`maxPaymentBytes`, `paymentTransport.ts:54`; the door's default,
/// `payment-express-middleware/src/index.ts:368`).
pub const DEFAULT_MAX_PAYMENT_BYTES: usize = 4 * 1024 * 1024;
/// The largest complete request body, multipart framing included, a client
/// sends and a door reads (`maxBodyBytes`, `paymentTransport.ts:55`; the
/// door's `maxPaymentBodyBytes`, `index.ts:367`).
pub const DEFAULT_MAX_BODY_BYTES: usize = 7 * 1024 * 1024;
/// The name of the part that carries the payment JSON.
pub const PAYMENT_PART_NAME: &str = "x-bsv-payment";
/// The name of the part that carries the request's own body.
pub const BODY_PART_NAME: &str = "body";

/// The bound every limit is held to, `1` through `16777216`
/// (`paymentTransport.ts:57-60`).
const LIMIT_CEILING: usize = 16 * 1024 * 1024;
/// The longest header block of a part the reader searches (`multipartPayment.ts:33-35`).
const PART_HEADER_BYTES: usize = 2048;
/// The most parts the reader walks before it refuses (`multipartPayment.ts:137`).
const MAX_PARTS: usize = 128;

const SIZE: &str = "ERR_PAYMENT_SIZE";
const TRANSPORT: &str = "ERR_PAYMENT_TRANSPORT";

/// A refusal of the multipart payment transport, in the reference's words and
/// with its code.
///
/// The reference's is `PaymentTransportError` (`paymentTransport.ts:22-46`),
/// its codes `ERR_PAYMENT_SIZE` for a bound a payment or a request passes, which a door
/// answers with 413, and `ERR_PAYMENT_TRANSPORT` for every other refusal,
/// which a door answers with 400 (`index.ts:267-274`). A payment JSON that is
/// not UTF-8 is refused with `ERR_PAYMENT_TRANSPORT` in the words the
/// reference's strict decoder throws.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaymentTransportError {
    code: &'static str,
    message: &'static str,
}

impl PaymentTransportError {
    fn size(message: &'static str) -> Self {
        Self {
            code: SIZE,
            message,
        }
    }
    fn transport(message: &'static str) -> Self {
        Self {
            code: TRANSPORT,
            message,
        }
    }
    fn malformed() -> Self {
        Self::transport("Malformed multipart payment.")
    }
    /// The reference's code: `ERR_PAYMENT_SIZE` or `ERR_PAYMENT_TRANSPORT`.
    #[must_use]
    pub fn code(&self) -> &'static str {
        self.code
    }
    /// Whether the refusal is for a size bound (`ERR_PAYMENT_SIZE`).
    #[must_use]
    pub fn is_size(&self) -> bool {
        self.code == SIZE
    }
    /// The refusal's words.
    #[must_use]
    pub fn message(&self) -> &'static str {
        self.message
    }
}

impl fmt::Display for PaymentTransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message)
    }
}

impl std::error::Error for PaymentTransportError {}

/// The words alone: `Error::AuthError` carries no code, so a door that answers
/// 413 or 400 reads [`PaymentTransportError::is_size`] before converting.
impl From<PaymentTransportError> for crate::Error {
    fn from(error: PaymentTransportError) -> Self {
        crate::Error::AuthError(error.message.to_owned())
    }
}

/// The client's limits on a paid request's transport, the reference's
/// `PaymentTransportLimits` (`paymentTransport.ts:4-13`).
///
/// Each is settable, the reference's defaults by [`Default`]. A value outside `1` through
/// `16777216`, or a payment header bound above `8192`, is refused when the
/// request is paid, before any wallet call, in the reference's words.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PaymentTransportLimits {
    payment_header: usize,
    header_budget: usize,
    payment: usize,
    body: usize,
}

impl Default for PaymentTransportLimits {
    fn default() -> Self {
        Self {
            payment_header: DEFAULT_MAX_PAYMENT_HEADER_BYTES,
            header_budget: DEFAULT_MAX_REQUEST_HEADER_BYTES,
            payment: DEFAULT_MAX_PAYMENT_BYTES,
            body: DEFAULT_MAX_BODY_BYTES,
        }
    }
}

impl PaymentTransportLimits {
    /// The payment JSON's largest size, in UTF-8 bytes, sent in the
    /// `x-bsv-payment` header; a larger one goes as a multipart part.
    #[must_use]
    pub fn with_max_payment_header_bytes(mut self, value: usize) -> Self {
        self.payment_header = value;
        self
    }
    /// The aggregate header budget, a 4 KiB reserve included.
    #[must_use]
    pub fn with_max_request_header_bytes(mut self, value: usize) -> Self {
        self.header_budget = value;
        self
    }
    /// The payment JSON's largest size, in UTF-8 bytes.
    #[must_use]
    pub fn with_max_payment_bytes(mut self, value: usize) -> Self {
        self.payment = value;
        self
    }
    /// The complete request body's largest size, multipart framing included.
    #[must_use]
    pub fn with_max_body_bytes(mut self, value: usize) -> Self {
        self.body = value;
        self
    }
    /// The payment header bound.
    #[must_use]
    pub fn max_payment_header_bytes(&self) -> usize {
        self.payment_header
    }
    /// The aggregate header budget.
    #[must_use]
    pub fn max_request_header_bytes(&self) -> usize {
        self.header_budget
    }
    /// The payment JSON bound.
    #[must_use]
    pub fn max_payment_bytes(&self) -> usize {
        self.payment
    }
    /// The request body bound.
    #[must_use]
    pub fn max_body_bytes(&self) -> usize {
        self.body
    }

    /// The reference's `resolvePaymentTransportLimits` checks
    /// (`paymentTransport.ts:48-66`), in its order and words.
    pub(crate) fn check(&self) -> crate::Result<()> {
        for (name, value) in [
            ("maxPaymentHeaderBytes", self.payment_header),
            ("maxRequestHeaderBytes", self.header_budget),
            ("maxPaymentBytes", self.payment),
            ("maxBodyBytes", self.body),
        ] {
            if !(1..=LIMIT_CEILING).contains(&value) {
                return Err(crate::Error::AuthError(format!(
                    "{name} must be an integer from 1 through 16777216"
                )));
            }
        }
        if self.payment_header > DEFAULT_MAX_PAYMENT_HEADER_BYTES {
            return Err(crate::Error::AuthError(
                "maxPaymentHeaderBytes cannot exceed 8192".into(),
            ));
        }
        Ok(())
    }
}

/// Whether a content type's media type is `multipart/form-data`, ASCII case
/// ignored, as the reference's `isMultipartPaymentType` reads it
/// (`paymentTransport.ts:88-90`, `receiverPaymentPayload.ts:39-41`).
#[must_use]
pub fn is_multipart_payment_type(content_type: &str) -> bool {
    crate::util::js_trim(content_type.split(';').next().unwrap_or("")).to_lowercase()
        == "multipart/form-data"
}

/// The content type a request is signed and sent with, the reference's
/// `authenticatedContentType` (`paymentTransport.ts:84-86`).
///
/// It is a `multipart/form-data` value whole, its boundary and parameters
/// bound; any other its media type alone.
#[must_use]
pub fn authenticated_content_type(content_type: &str) -> String {
    let media_type = crate::util::js_trim(content_type.split(';').next().unwrap_or(""));
    if media_type.to_lowercase() == "multipart/form-data" {
        content_type.to_owned()
    } else {
        media_type.to_owned()
    }
}

/// A boundary character of the reference's pattern, ASCII case ignored.
fn boundary_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || "'()+_,./:=?-".contains(c)
}

/// The boundary a multipart payment's content type names, read as the
/// reference's `paymentBoundary` reads it (`paymentTransport.ts:92-101`).
///
/// What it reads is `multipart/form-data`, a `;`, one `boundary=` parameter and nothing after
/// it but white space, the boundary 1 to 70 characters of the MIME token set,
/// bare or in double quotes, ASCII case ignored in the names.
///
/// # Errors
///
/// `ERR_PAYMENT_TRANSPORT`, `Invalid multipart payment boundary.`
pub fn payment_boundary(content_type: &str) -> Result<&str, PaymentTransportError> {
    parse_boundary(content_type)
        .ok_or_else(|| PaymentTransportError::transport("Invalid multipart payment boundary."))
}

fn strip_ascii_prefix<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    let head = text.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then(|| text.get(prefix.len()..))
        .flatten()
}

fn parse_boundary(content_type: &str) -> Option<&str> {
    let rest = strip_ascii_prefix(content_type, "multipart/form-data")?;
    let rest = rest.trim_start_matches(crate::util::is_js_whitespace);
    let rest = rest.strip_prefix(';')?;
    let rest = rest.trim_start_matches(crate::util::is_js_whitespace);
    let rest = strip_ascii_prefix(rest, "boundary=")?;
    let (boundary, after) = if let Some(quoted) = rest.strip_prefix('"') {
        let length = quoted.find(|c| !boundary_char(c)).unwrap_or(quoted.len());
        let boundary = quoted.get(..length)?;
        (boundary, quoted.get(length..)?.strip_prefix('"')?)
    } else {
        let length = rest.find(|c| !boundary_char(c)).unwrap_or(rest.len());
        (rest.get(..length)?, rest.get(length..)?)
    };
    let fits = (1..=70).contains(&boundary.len());
    (fits && after.chars().all(crate::util::is_js_whitespace)).then_some(boundary)
}

/// A token character of the reference's content-type pattern.
fn token_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || "!#$%&'*+.^`|~_-".contains(c)
}

/// The reference's `paymentPayloadContentType` (`paymentTransport.ts:103-117`):
/// 1 to 1024 printable ASCII characters, a type and a subtype of token
/// characters, then nothing or parameters after a `;`.
fn payload_content_type(value: &str) -> Result<&str, PaymentTransportError> {
    let valid = || {
        if value.is_empty()
            || value.len() > 1024
            || !value.bytes().all(|b| (0x20..=0x7e).contains(&b))
        {
            return false;
        }
        let Some((kind, rest)) = value.split_once('/') else {
            return false;
        };
        if kind.is_empty() || !kind.chars().all(token_char) {
            return false;
        }
        let length = rest.find(|c| !token_char(c)).unwrap_or(rest.len());
        let after = &rest[length..];
        length > 0 && (after.is_empty() || after.trim_start_matches(' ').starts_with(';'))
    };
    if valid() {
        Ok(value)
    } else {
        Err(PaymentTransportError::transport(
            "Invalid original payload Content-Type.",
        ))
    }
}

/// The position of `needle` in `haystack` at or after `from`.
fn find(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    let tail = haystack.get(from..)?;
    if needle.is_empty() {
        return Some(from);
    }
    tail.windows(needle.len())
        .position(|window| window == needle)
        .map(|at| at + from)
}

/// The boundary a client writes: `----BsvPayment` and 32 hex digits of fresh
/// randomness (`paymentTransport.ts:213`).
pub(crate) fn fresh_boundary() -> crate::Result<String> {
    let mut bytes = [0u8; 16];
    crate::primitives::random::try_fill(&mut bytes)?;
    Ok(format!(
        "----BsvPayment{}",
        crate::primitives::to_hex(&bytes)
    ))
}

/// Writes a payment and the request's own body as the reference's
/// `buildMultipartPayment` writes them (`paymentTransport.ts:209-259`).
///
/// It writes the payment part, then, when `payload` (its bytes and content type) is given,
/// the `body` part, then the closing delimiter. Returns the content type
/// (`multipart/form-data; boundary=<boundary>`) and the body.
///
/// # Errors
///
/// In the reference's order and words: a boundary its reader refuses
/// (`Invalid multipart payment boundary.`); the delimiter found inside the
/// payment or the payload (`Multipart boundary collides with payload.`); a
/// payload content type it refuses (`Invalid original payload Content-Type.`);
/// a body longer than `maximum_bytes`, or a `maximum_bytes` of 0
/// (`Multipart payment exceeds the request body limit.`, `ERR_PAYMENT_SIZE`).
/// The length is judged before the body is allocated.
pub fn build_multipart_payment(
    payment_json: &str,
    payload: Option<(&[u8], &str)>,
    maximum_bytes: usize,
    boundary: &str,
) -> Result<(String, Vec<u8>), PaymentTransportError> {
    let content_type = format!("multipart/form-data; boundary={boundary}");
    payment_boundary(&content_type)?;
    let delimiter = format!("--{boundary}");
    let collides = |bytes: &[u8]| find(bytes, delimiter.as_bytes(), 0).is_some();
    if collides(payment_json.as_bytes()) || payload.is_some_and(|(bytes, _)| collides(bytes)) {
        return Err(PaymentTransportError::transport(
            "Multipart boundary collides with payload.",
        ));
    }
    let opening = format!(
        "--{boundary}\r\nContent-Disposition: form-data; name=\"{PAYMENT_PART_NAME}\"\r\nContent-Type: application/json\r\n\r\n"
    );
    let second = match payload {
        Some((bytes, kind)) => Some((
            format!(
                "\r\n--{boundary}\r\nContent-Disposition: form-data; name=\"{BODY_PART_NAME}\"\r\nContent-Type: {}\r\n\r\n",
                payload_content_type(kind)?
            ),
            bytes,
        )),
        None => None,
    };
    let closing = format!("\r\n--{boundary}--\r\n");
    let length = opening
        .len()
        .saturating_add(payment_json.len())
        .saturating_add(
            second
                .as_ref()
                .map_or(0, |(head, bytes)| head.len().saturating_add(bytes.len())),
        )
        .saturating_add(closing.len());
    if maximum_bytes < 1 || length > maximum_bytes {
        return Err(PaymentTransportError::size(
            "Multipart payment exceeds the request body limit.",
        ));
    }
    let mut body = Vec::with_capacity(length);
    body.extend_from_slice(opening.as_bytes());
    body.extend_from_slice(payment_json.as_bytes());
    if let Some((head, bytes)) = second {
        body.extend_from_slice(head.as_bytes());
        body.extend_from_slice(bytes);
    }
    body.extend_from_slice(closing.as_bytes());
    Ok((content_type, body))
}

/// A paid request as the client sends it: its headers and its body.
#[derive(Clone)]
pub(crate) struct PreparedRequest {
    pub(crate) headers: crate::primitives::SeededIndexMap<String, String>,
    pub(crate) body: Option<Vec<u8>>,
    pub(crate) multipart: bool,
}

/// The reference's `preparePaymentTransport` (`paymentTransport.ts:152-206`):
/// the request's headers lower-cased with any `x-bsv-payment` left out, then
/// the payment in the `x-bsv-payment` header, or as a multipart part when it
/// is larger than the header bound, the server does not offer the header, or
/// the request is itself `multipart/form-data`; then the body and the
/// aggregate header budget judged.
#[allow(
    clippy::too_many_arguments,
    reason = "each part of the payment's transport is its own argument"
)]
pub(crate) fn prepare_payment_transport(
    payment_json: &str,
    method: &str,
    headers: &crate::primitives::SeededIndexMap<String, String>,
    body: Option<&[u8]>,
    (header, multipart): (bool, bool),
    limits: &PaymentTransportLimits,
    boundary: &str,
) -> Result<PreparedRequest, PaymentTransportError> {
    let payment_size = payment_json.len();
    if payment_size > limits.payment {
        return Err(PaymentTransportError::size(
            "Payment JSON exceeds its configured limit.",
        ));
    }
    let mut sent = lowered_headers(headers)?;
    let original_type = sent.get("content-type").cloned();
    let mut body = body.map(<[u8]>::to_vec);
    let needs_multipart = payment_size > limits.payment_header
        || !header
        || original_type
            .as_deref()
            .is_some_and(is_multipart_payment_type);
    if needs_multipart {
        if !multipart {
            return Err(PaymentTransportError::transport(
                "This payment requires multipart support from the authenticated server.",
            ));
        }
        let upper = method.to_uppercase();
        if upper == "GET" || upper == "HEAD" {
            return Err(PaymentTransportError::transport(
                "Fetch cannot carry a multipart payment with GET or HEAD; use a server-supported body-bearing route.",
            ));
        }
        let kind = original_type.unwrap_or_else(|| "application/octet-stream".into());
        let (content_type, written) = build_multipart_payment(
            payment_json,
            body.as_deref().map(|bytes| (bytes, kind.as_str())),
            limits.body,
            boundary,
        )?;
        sent.insert("content-type".into(), content_type);
        body = Some(written);
    } else {
        sent.insert(PAYMENT_PART_NAME.into(), payment_json.into());
    }
    judge_sent(&sent, body.as_deref(), limits)?;
    Ok(PreparedRequest {
        headers: sent,
        body,
        multipart: needs_multipart,
    })
}

/// The request's headers lower-cased, any `x-bsv-payment` left out, a name
/// given twice refused (`paymentRequestHeaders`, `paymentTransport.ts:141-150`).
fn lowered_headers(
    headers: &crate::primitives::SeededIndexMap<String, String>,
) -> Result<crate::primitives::SeededIndexMap<String, String>, PaymentTransportError> {
    let mut sent = crate::primitives::SeededIndexMap::<String, String>::default();
    let mut seen = crate::primitives::SeededHashSet::<String>::default();
    for (name, value) in headers {
        let lower = name.to_lowercase();
        if !seen.insert(lower.clone()) && lower != PAYMENT_PART_NAME {
            return Err(PaymentTransportError::transport(
                "Duplicate request header.",
            ));
        }
        if lower != PAYMENT_PART_NAME {
            sent.insert(lower, value.clone());
        }
    }
    Ok(sent)
}

/// The body bound, then the aggregate header budget with its 4 KiB reserve
/// (`paymentTransport.ts:194-204`).
fn judge_sent(
    sent: &crate::primitives::SeededIndexMap<String, String>,
    body: Option<&[u8]>,
    limits: &PaymentTransportLimits,
) -> Result<(), PaymentTransportError> {
    if body.is_some_and(|b| b.len() > limits.body) {
        return Err(PaymentTransportError::size(
            "Paid request exceeds the body limit.",
        ));
    }
    let header_bytes = sent.iter().fold(4096usize, |total, (name, value)| {
        total.saturating_add(name.len() + value.len() + 4)
    });
    if header_bytes > limits.header_budget {
        return Err(PaymentTransportError::size(
            "Paid request exceeds the aggregate header budget.",
        ));
    }
    Ok(())
}

#[path = "payment_transport_reader.rs"]
mod reader;
pub use reader::{parse_multipart_payment, MultipartPayment};

#[cfg(test)]
#[path = "payment_transport_tests.rs"]
mod tests;
