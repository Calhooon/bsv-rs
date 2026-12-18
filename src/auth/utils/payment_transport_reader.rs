//! A door's reader of the multipart payment transport, the reference's
//! `parseMultipartPayment` (`ts-stack@57c5f130`
//! `packages/middleware/payment-express-middleware/src/multipartPayment.ts`),
//! over the constants and readers of its parent module.

use super::{find, MAX_PARTS, PART_HEADER_BYTES};
use super::{
    payload_content_type, payment_boundary, strip_ascii_prefix, PaymentTransportError,
    BODY_PART_NAME, PAYMENT_PART_NAME,
};

/// A payment read out of a multipart request by [`parse_multipart_payment`].
///
/// It holds the payment JSON and, when the request carried one, its own body part and
/// that part's content type, left for the host's handler. Its `Debug` prints
/// the payment JSON's length and the body part's as `<N bytes>`, never the
/// payment or the body.
#[derive(Clone, PartialEq, Eq)]
pub struct MultipartPayment {
    payment_json: String,
    body: Option<Vec<u8>>,
    content_type: Option<String>,
}

impl std::fmt::Debug for MultipartPayment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MultipartPayment")
            .field(
                "payment_json",
                &crate::util::debug_redact::Bytes(self.payment_json.as_bytes()),
            )
            .field("body", &crate::util::debug_redact::OptBytes(&self.body))
            .field("content_type", &self.content_type)
            .finish()
    }
}

impl MultipartPayment {
    /// The payment JSON, decoded as strict UTF-8 (a leading byte order mark
    /// dropped, as the reference's decoder drops it).
    #[must_use]
    pub fn payment_json(&self) -> &str {
        &self.payment_json
    }
    /// The request's own bytes, the `body` part, when one was sent.
    #[must_use]
    pub fn body(&self) -> Option<&[u8]> {
        self.body.as_deref()
    }
    /// The `body` part's own content type (not the request's
    /// `multipart/form-data` one), when the request carried a body part; the
    /// reference's `contentType`.
    #[must_use]
    pub fn content_type(&self) -> Option<&str> {
        self.content_type.as_deref()
    }
    /// The payment JSON, the body and its content type, owned.
    #[must_use]
    pub fn into_parts(self) -> (String, Option<Vec<u8>>, Option<String>) {
        (self.payment_json, self.body, self.content_type)
    }
}

struct Part<'a> {
    name: String,
    content_type: Option<String>,
    bytes: &'a [u8],
    next: usize,
    last: bool,
}

/// The value of a header line after its name, trimmed as ECMAScript trims.
fn part_headers(
    source: &[u8],
    position: usize,
) -> Result<(Option<String>, Option<String>, usize), PaymentTransportError> {
    let end = position
        .saturating_add(PART_HEADER_BYTES + 4)
        .min(source.len());
    let window = source
        .get(position..end)
        .ok_or_else(PaymentTransportError::malformed)?;
    let length = find(window, b"\r\n\r\n", 0)
        .filter(|length| *length <= PART_HEADER_BYTES)
        .ok_or_else(PaymentTransportError::malformed)?;
    let bytes = window
        .get(..length)
        .ok_or_else(PaymentTransportError::malformed)?;
    if bytes
        .iter()
        .any(|&b| b > 126 || (b < 32 && b != 13 && b != 10))
    {
        return Err(PaymentTransportError::malformed());
    }
    // Every byte is ASCII, so the block is text.
    let text = std::str::from_utf8(bytes).map_err(|_| PaymentTransportError::malformed())?;
    let (mut disposition, mut content_type) = (None, None);
    for line in text.split("\r\n") {
        let colon = line
            .find(':')
            .ok_or_else(PaymentTransportError::malformed)?;
        let name = line[..colon].to_lowercase();
        if colon < 1 || !name.bytes().all(|b| b.is_ascii_lowercase() || b == b'-') {
            return Err(PaymentTransportError::malformed());
        }
        let value = crate::util::js_trim(&line[colon + 1..]).to_owned();
        let slot = match name.as_str() {
            "content-disposition" => &mut disposition,
            "content-type" => &mut content_type,
            _ => return Err(PaymentTransportError::malformed()),
        };
        if slot.replace(value).is_some() {
            return Err(PaymentTransportError::malformed());
        }
    }
    Ok((disposition, content_type, position + length + 4))
}

/// The part's name, read as the reference's disposition pattern reads it
/// (`multipartPayment.ts:67-71`), or `None`.
fn disposition_name(value: &str) -> Option<&str> {
    let space = |c: char| matches!(c, ' ' | '\r' | '\n') || crate::util::is_js_whitespace(c);
    let rest = strip_ascii_prefix(value, "form-data;")?;
    let rest = strip_ascii_prefix(rest.trim_start_matches(space), "name=\"")?;
    let quoted = |rest: &str, most: usize| -> Option<usize> {
        let length = rest.find(['"', '\r', '\n']).unwrap_or(rest.len());
        (rest[length..].starts_with('"') && rest[..length].encode_utf16().count() <= most)
            .then_some(length)
    };
    let length = quoted(rest, 128).filter(|length| *length > 0)?;
    let name = &rest[..length];
    let after = &rest[length + 1..];
    if after.is_empty() {
        return Some(name);
    }
    let file = after.strip_prefix(';')?;
    let file = strip_ascii_prefix(file.trim_start_matches(space), "filename=\"")?;
    let length = quoted(file, 256)?;
    file[length + 1..].is_empty().then_some(name)
}

fn part_end(source: &[u8], delimiter: &[u8], start: usize) -> Result<usize, PaymentTransportError> {
    let mut from = start;
    while let Some(end) = find(source, delimiter, from) {
        let suffix = end + delimiter.len();
        let pair = (source.get(suffix).copied(), source.get(suffix + 1).copied());
        if pair == (Some(13), Some(10)) || pair == (Some(45), Some(45)) {
            return Ok(end);
        }
        from = suffix;
    }
    Err(PaymentTransportError::malformed())
}

fn read_part<'a>(
    source: &'a [u8],
    delimiter: &[u8],
    position: usize,
) -> Result<Part<'a>, PaymentTransportError> {
    let (disposition, content_type, start) = part_headers(source, position)?;
    let name = disposition
        .as_deref()
        .and_then(disposition_name)
        .map(str::to_owned)
        .ok_or_else(PaymentTransportError::malformed)?;
    if let Some(kind) = &content_type {
        payload_content_type(kind)?;
    }
    let end = part_end(source, delimiter, start)?;
    let suffix = end + delimiter.len();
    let last = source.get(suffix..suffix + 2) == Some(b"--".as_slice());
    let next = suffix + 2;
    if last
        && next != source.len()
        && !(next + 2 == source.len() && source.get(next..) == Some(b"\r\n".as_slice()))
    {
        return Err(PaymentTransportError::malformed());
    }
    Ok(Part {
        name,
        content_type,
        bytes: source
            .get(start..end)
            .ok_or_else(PaymentTransportError::malformed)?,
        next,
        last,
    })
}

/// What the parts read so far hold (`CollectedParts`, `multipartPayment.ts:88-93`).
#[derive(Default)]
struct Collected {
    seen: Vec<String>,
    invalid: bool,
    payment: Option<String>,
    body: Option<(Vec<u8>, Option<String>)>,
}

/// One part taken in, as the reference's `collectPart` takes it
/// (`multipartPayment.ts:95-114`): the payment typed `application/json` with
/// an optional `charset=utf-8`, at most the payment bound, strict UTF-8; the
/// body with its content type; a repeated or other name marks the request
/// invalid.
fn collect_part(
    collected: &mut Collected,
    part: Part<'_>,
    max_payment_bytes: usize,
) -> Result<(), PaymentTransportError> {
    if collected.seen.contains(&part.name) {
        collected.invalid = true;
    }
    collected.seen.push(part.name.clone());
    match part.name.as_str() {
        PAYMENT_PART_NAME => {
            if !part.content_type.as_deref().is_some_and(json_type) {
                return Err(PaymentTransportError::malformed());
            }
            if part.bytes.len() > max_payment_bytes {
                return Err(PaymentTransportError::size(
                    "Multipart payment JSON exceeds its limit.",
                ));
            }
            collected.payment = Some(decode_utf8(part.bytes)?);
        }
        BODY_PART_NAME => {
            if part.content_type.is_none() {
                collected.invalid = true;
            }
            collected.body = Some((part.bytes.to_vec(), part.content_type));
        }
        _ => collected.invalid = true,
    }
    Ok(())
}

/// `application/json`, then nothing or `; charset=utf-8`, ASCII case ignored.
fn json_type(kind: &str) -> bool {
    strip_ascii_prefix(kind, "application/json").is_some_and(|rest| {
        rest.is_empty()
            || rest.strip_prefix(';').is_some_and(|rest| {
                strip_ascii_prefix(
                    rest.trim_start_matches(crate::util::is_js_whitespace),
                    "charset=utf-8",
                ) == Some("")
            })
    })
}

/// Reads a payment out of a `multipart/form-data` request body as the
/// reference's door reads it (`parseMultipartPayment`,
/// `multipartPayment.ts:117-148`).
///
/// It reads a bounded two-part profile: the
/// `x-bsv-payment` part (typed `application/json`, an optional
/// `charset=utf-8`) and at most one `body` part, in either order, each part's
/// headers no more than 2048 bytes of `Content-Disposition` and
/// `Content-Type` alone, the closing delimiter optionally followed by one
/// CRLF and nothing else. Run it only after the complete raw request is
/// authenticated: what is signed is the request as received.
///
/// `Ok(None)` is a request with no payment part (an empty multipart body
/// among them), which a door answers as an unpaid request; the reference
/// throws `MissingMultipartPayment` there.
///
/// # Errors
///
/// `ERR_PAYMENT_SIZE` (a door's 413) for a body longer than `max_body_bytes`
/// (`Multipart payment body exceeds its limit.`) or a payment part longer than
/// `max_payment_bytes` (`Multipart payment JSON exceeds its limit.`);
/// `ERR_PAYMENT_TRANSPORT` (a door's 400) for a boundary
/// [`payment_boundary`] refuses, a payload content type the reference
/// refuses, a payment that is not UTF-8, and every other framing fault
/// (`Malformed multipart payment.`). Every read is bounded by the bytes
/// given; nothing panics.
pub fn parse_multipart_payment(
    bytes: &[u8],
    content_type: &str,
    max_body_bytes: usize,
    max_payment_bytes: usize,
) -> Result<Option<MultipartPayment>, PaymentTransportError> {
    if bytes.len() > max_body_bytes {
        return Err(PaymentTransportError::size(
            "Multipart payment body exceeds its limit.",
        ));
    }
    let boundary = payment_boundary(content_type)?;
    let delimiter = format!("\r\n--{boundary}");
    let opening = format!("--{boundary}\r\n");
    if bytes == format!("--{boundary}--\r\n").as_bytes() {
        return Ok(None);
    }
    if !bytes.starts_with(opening.as_bytes()) {
        return Err(PaymentTransportError::malformed());
    }
    let mut position = opening.len();
    let mut parts = 0usize;
    let mut collected = Collected::default();
    loop {
        parts += 1;
        if parts > MAX_PARTS {
            return Err(PaymentTransportError::malformed());
        }
        let part = read_part(bytes, delimiter.as_bytes(), position)?;
        let last = part.last;
        let next = part.next;
        collect_part(&mut collected, part, max_payment_bytes)?;
        if last {
            break;
        }
        position = next;
    }
    let Some(payment_json) = collected.payment else {
        return Ok(None);
    };
    if collected.invalid || parts > 2 {
        return Err(PaymentTransportError::malformed());
    }
    let (body, content_type) = match collected.body {
        Some((bytes, kind)) => (Some(bytes), kind),
        None => (None, None),
    };
    Ok(Some(MultipartPayment {
        payment_json,
        body,
        content_type,
    }))
}

/// Strict UTF-8, a leading byte order mark dropped, as the reference's
/// `TextDecoder('utf-8', { fatal: true })` decodes (`receiverPaymentPayload.ts:4-6`).
fn decode_utf8(bytes: &[u8]) -> Result<String, PaymentTransportError> {
    let bytes = bytes
        .strip_prefix(b"\xEF\xBB\xBF".as_slice())
        .unwrap_or(bytes);
    std::str::from_utf8(bytes).map(str::to_owned).map_err(|_| {
        PaymentTransportError::transport("The encoded data was not valid for encoding utf-8")
    })
}
