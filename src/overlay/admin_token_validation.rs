//! A SHIP or SLAP advertisement read as the reference reads it (#544):
//! `decodeAdvertisement` (`ts-stack@edf6e03` `OverlayAdminTokenTemplate.ts:159-197`),
//! the static decode's checks (`:237-239`: the canonical five-field envelope,
//! the protocol, the identity key, the URI, the topic or service name, the
//! signature's length and canonical DER), and
//! `decodeAndVerifyOverlayAdvertisement` (`:199-222`: the author, the
//! signature by the identity's linked key over the four data fields and the
//! locking key that key), each refusal in the reference's words.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::canonical_pushdrop::CanonicalPushDrop;
use super::overlay_admin_token_template::OverlayAdminTokenData;
use crate::overlay::types::Protocol;
use crate::primitives::hash::sha256;
use crate::primitives::{to_hex, PublicKey, Signature};
use crate::script::templates::pushdrop_position::point_message;
use crate::script::templates::PushDrop;
use crate::script::LockingScript;
use crate::wallet::{Counterparty, KeyDeriver, Protocol as WalletProtocol, SecurityLevel};
use crate::{Error, Result};

/// `MAX_DISCOVERY_FIELD_BYTES` and `MAX_DISCOVERY_PAYLOAD_BYTES` (`:29-30`).
const MAX_FIELD_BYTES: usize = 4096;
const MAX_PAYLOAD_BYTES: usize = 8192;

/// `HTTPS_URI_PREFIXES` (`:35-41`).
const HTTPS_URI_PREFIXES: [&str; 5] = [
    "https://",
    "https+bsvauth://",
    "https+bsvauth+smf://",
    "https+bsvauth+scrypt-offchain://",
    "https+rtt://",
];

/// The reader's canonical envelope (`decodeCanonicalPushDrop`).
const ENVELOPE: CanonicalPushDrop<'static> = CanonicalPushDrop {
    counts: &[5],
    field_bytes: MAX_FIELD_BYTES,
    payload_bytes: MAX_PAYLOAD_BYTES,
    refused: Error::OverlayError,
    unworded: Some("Script is not a valid PushDrop format"),
};

fn refused(words: impl Into<String>) -> Error {
    Error::OverlayError(words.into())
}

/// `canonicalPublicKey` (`:57-64`) on the identity key's hex.
fn identity_key(field: &[u8]) -> Result<PublicKey> {
    let text = to_hex(field);
    let name = "Discovery advertisement identity key";
    if field.len() != 33 || !matches!(field.first(), Some(2 | 3)) {
        return Err(refused(format!("{name} is invalid")));
    }
    let key = PublicKey::from_reference_der(field)
        .map_err(|_| refused(point_message(field).unwrap_or("Invalid point")))?;
    if key.to_hex() != text {
        return Err(refused(format!("{name} is not canonical")));
    }
    Ok(key)
}

/// `isAllowedPublicHostname` (`:72-76`).
fn allowed_host(url: &url::Url) -> bool {
    let host = url.host_str().unwrap_or_default().to_ascii_lowercase();
    host != "localhost" && host.split('.').all(|label| !label.starts_with("xn--"))
}

fn credential_free(url: &url::Url) -> bool {
    url.username().is_empty()
        && url.password().is_none_or(str::is_empty)
        && url.fragment().is_none_or(str::is_empty)
}

/// `parsePositiveMeasurement` (`:66-70`).
fn positive_measurement(value: &str) -> bool {
    let value = crate::util::js_trim(value);
    let digits = value
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(value.len());
    let (number, unit) = value.split_at_checked(digits).unwrap_or((value, ""));
    let number_ok = regex::Regex::new(r"^\d+(?:\.\d+)?$").is_ok_and(|re| re.is_match(number));
    let unit_ok = unit.is_empty()
        || regex::Regex::new(r"^[a-zA-Z][a-zA-Z0-9/_-]*$").is_ok_and(|re| re.is_match(unit));
    number_ok
        && unit_ok
        && number
            .parse::<f64>()
            .is_ok_and(|n| n.is_finite() && n > 0.0)
}

/// `validateJs8URI` (`:107-138`).
fn js8_uri(uri: &str) -> bool {
    let Some((head, query)) = uri.split_once('?') else {
        return false;
    };
    if head != "js8c+bsvauth+smf:" {
        return false;
    }
    let names = ["lat", "long", "freq", "radius"];
    let params: Vec<(String, String)> = url::form_urlencoded::parse(query.as_bytes())
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    let get = |name: &str| -> Option<&str> {
        let mut found = params.iter().filter(|(k, _)| k == name);
        let first = found.next()?;
        found.next().is_none().then_some(first.1.as_str())
    };
    if params.iter().any(|(k, _)| !names.contains(&k.as_str())) {
        return false;
    }
    let (Some(lat), Some(long), Some(freq), Some(radius)) =
        (get("lat"), get("long"), get("freq"), get("radius"))
    else {
        return false;
    };
    let coordinate = |text: &str, bound: f64| {
        regex::Regex::new(r"^-?(?:0|[1-9]\d*)(?:\.\d+)?$").is_ok_and(|re| re.is_match(text))
            && text
                .parse::<f64>()
                .is_ok_and(|n| n.is_finite() && n.abs() <= bound)
    };
    coordinate(lat, 90.0)
        && coordinate(long, 180.0)
        && positive_measurement(freq)
        && positive_measurement(radius)
}

/// `canonicalAdvertisementURI` (`:140-160`), with `validateCustomHttpsURI`
/// and `validateWssURI` (`:80-105`) over the WHATWG URL.
fn advertisement_uri(value: &str) -> Result<String> {
    let invalid = || refused("Discovery advertisement URI is invalid");
    if value.is_empty() || value.len() > MAX_FIELD_BYTES || value.chars().any(char::is_control) {
        return Err(invalid());
    }
    let valid = if let Some(prefix) = HTTPS_URI_PREFIXES.iter().find(|p| value.starts_with(**p)) {
        url::Url::parse(&value.replacen(prefix, "https://", 1))
            .is_ok_and(|url| allowed_host(&url) && credential_free(&url) && url.path() == "/")
    } else if value.starts_with("wss://") {
        url::Url::parse(value)
            .is_ok_and(|url| url.scheme() == "wss" && allowed_host(&url) && credential_free(&url))
    } else {
        value.starts_with("js8c+bsvauth+smf:") && js8_uri(value)
    };
    if !valid {
        return Err(invalid());
    }
    Ok(value.to_string())
}

/// `canonicalNamePattern` (`ts-stack@57c5f13` `:32-34`: the head's
/// `OVERLAY_TOPIC_NAME_PATTERN` and `OVERLAY_LOOKUP_SERVICE_NAME_PATTERN`,
/// `OverlayNames.ts:16-19`, since #1077; the pin's 50-byte `[a-z]` pattern,
/// `ts-stack@edf6e03` `:31-34`, until then).
fn canonical_name(protocol: Protocol, name: &str) -> bool {
    match protocol {
        Protocol::Ship => crate::overlay::names::is_overlay_topic_name(name),
        Protocol::Slap => crate::overlay::names::is_overlay_lookup_service_name(name),
    }
}

/// `decodeAdvertisement` (`:159-197`): the advertisement and its fields.
pub(super) fn decode(script: &LockingScript) -> Result<(OverlayAdminTokenData, PushDrop)> {
    let token = ENVELOPE.read(script)?;
    let [protocol, identity, domain, topic_or_service, signature] = token.fields.as_slice() else {
        return Err(refused("Unexpected PushDrop token field count"));
    };
    let protocol = match ENVELOPE.utf8(protocol)?.as_str() {
        "SHIP" => Protocol::Ship,
        "SLAP" => Protocol::Slap,
        _ => return Err(refused("Advertisement protocol must be SHIP or SLAP")),
    };
    let identity_key = identity_key(identity)?;
    let domain = advertisement_uri(&ENVELOPE.utf8(domain)?)?;
    let topic_or_service = ENVELOPE.utf8(topic_or_service)?;
    if !canonical_name(protocol, &topic_or_service) {
        return Err(refused(
            "Discovery advertisement topic or service name is invalid",
        ));
    }
    if signature.len() < 8 || signature.len() > 80 {
        return Err(refused("Discovery advertisement signature is invalid"));
    }
    let canonical_der = crate::wallet::wire::reference_der(signature).map_err(refused)?;
    if canonical_der != *signature {
        return Err(refused(
            "Discovery advertisement signature is not canonical",
        ));
    }
    let data = OverlayAdminTokenData {
        protocol,
        identity_key,
        domain,
        topic_or_service,
    };
    Ok((data, token))
}

/// `decodeAndVerifyOverlayAdvertisement` (`:199-222`).
pub(super) fn decode_and_verify(
    script: &LockingScript,
    expected: Option<Protocol>,
) -> Result<OverlayAdminTokenData> {
    let (data, token) = decode(script)?;
    if expected.is_some_and(|expected| expected != data.protocol) {
        return Err(refused("Discovery advertisement protocol mismatch"));
    }
    let name = match data.protocol {
        Protocol::Ship => "service host interconnect",
        Protocol::Slap => "service lookup availability",
    };
    let protocol = WalletProtocol::new(SecurityLevel::Counterparty, name);
    let derived = KeyDeriver::new(None).derive_public_key(
        &protocol,
        "1",
        &Counterparty::Other(data.identity_key.clone()),
        false,
    )?;
    let [protocol_field, identity, domain, topic_or_service, signature] = token.fields.as_slice()
    else {
        return Err(refused("Unexpected PushDrop token field count"));
    };
    let signed = sha256(
        &[protocol_field, identity, domain, topic_or_service]
            .map(Vec::as_slice)
            .concat(),
    );
    let verified =
        Signature::from_der(signature).is_ok_and(|signature| derived.verify(&signed, &signature));
    if !verified {
        return Err(refused("Signature is not valid"));
    }
    if derived != token.locking_public_key {
        return Err(refused(
            "Discovery advertisement locking key is not linked to its identity",
        ));
    }
    Ok(data)
}

#[cfg(test)]
mod envelope_1328_tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    /// Each envelope refusal of the reader, a token at and past each bound and a
    /// script no token, in its words and class: the answers the reader gave
    /// before its envelope checks were written once (#1328), kept since.
    #[test]
    fn the_envelope_answers_are_kept_in_their_words_1328() {
        use crate::overlay::canonical_pushdrop::cases::{answer, envelope_cases};
        let answers: Vec<(&str, String)> = envelope_cases(&[5], MAX_FIELD_BYTES, MAX_PAYLOAD_BYTES)
            .iter()
            .map(|(name, script)| (*name, answer(decode(script))))
            .collect();
        let expected: Vec<(&str, String)> = EXPECTED_1328
            .iter()
            .map(|(name, words)| (*name, (*words).to_string()))
            .collect();
        assert_eq!(answers, expected);
    }

    const EXPECTED_1328: &[(&str, &str)] = &[
        (
            "too_few_fields",
            r#"OverlayError("Unexpected PushDrop token field count")"#,
        ),
        (
            "too_many_fields",
            r#"OverlayError("Unexpected PushDrop token field count")"#,
        ),
        (
            "a_field_over_its_bound",
            r#"OverlayError("PushDrop token contains an oversized field")"#,
        ),
        (
            "a_field_at_its_bound",
            r#"OverlayError("Advertisement protocol must be SHIP or SLAP")"#,
        ),
        (
            "the_payload_over_its_bound",
            r#"OverlayError("PushDrop token payload is too large")"#,
        ),
        (
            "the_payload_at_its_bound",
            r#"OverlayError("Advertisement protocol must be SHIP or SLAP")"#,
        ),
        (
            "a_field_pushed_long",
            r#"OverlayError("PushDrop token must use the canonical PushDrop envelope")"#,
        ),
        (
            "no_checksig_second",
            r#"OverlayError("PushDrop token must use the canonical PushDrop envelope")"#,
        ),
        (
            "no_key_first",
            r#"OverlayError("script.chunks[0].data must have value")"#,
        ),
        (
            "a_hybrid_key",
            r#"OverlayError("Script is not a valid PushDrop format")"#,
        ),
        ("a_tag_05_key", r#"OverlayError("Unknown point format")"#),
        ("many_opcodes", r"ScriptResourceLimit"),
    ];
}
