//! `decodeAndVerifyUHRPAdvertisement` (`ts-stack@edf6e03`
//! `UHRPAdvertisementValidation.ts:37-115`; #544): the canonical lock-before
//! envelope of six fields, the host's canonical identity key, the 32-byte
//! hash, a credential-free HTTPS location, the expiry time and file size as
//! positive canonical CompactSize integers, the signature canonical DER of 8
//! to 80 bytes, the locking key the host's linked to `anyone`, the host's
//! signature over the five data fields; refused otherwise in the
//! reference's words, as `Error::OverlayError`.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use crate::overlay::canonical_pushdrop::{wallet_words, CanonicalPushDrop};
use crate::primitives::{PublicKey, Reader};
use crate::script::templates::pushdrop_position::point_message;
use crate::script::LockingScript;
use crate::wallet::{
    Counterparty, KeyDeriver, ProtoWallet, Protocol, SecurityLevel, VerifySignatureArgs,
};
use crate::{Error, Result};

/// `MAX_UHRP_ADVERTISEMENT_URL_BYTES` (`:11`) and the payload bound (`:41-43`).
const MAX_URL_BYTES: usize = 2048;
const MAX_PAYLOAD_BYTES: usize = MAX_URL_BYTES + 256;

/// The reader's canonical envelope (`decodeCanonicalPushDrop`).
const ENVELOPE: CanonicalPushDrop<'static> = CanonicalPushDrop {
    counts: &[6],
    field_bytes: MAX_URL_BYTES,
    payload_bytes: MAX_PAYLOAD_BYTES,
    refused: Error::OverlayError,
    unworded: None,
};

fn refused(words: impl Into<String>) -> Error {
    Error::OverlayError(words.into())
}

/// An advertisement `decode_and_verify` authenticated.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Advertisement {
    pub hash: Vec<u8>,
    pub hosted_file_location: String,
    pub expiry_time: u64,
}

// Hand-written so the hosted location, a URL, prints without its user info,
// query or fragment.
impl std::fmt::Debug for Advertisement {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Advertisement")
            .field("hash", &self.hash)
            .field(
                "hosted_file_location",
                &crate::util::debug_redact::Url(&self.hosted_file_location),
            )
            .field("expiry_time", &self.expiry_time)
            .finish()
    }
}

/// The host's identity key (`:46-53`).
fn host_key(field: &[u8]) -> Result<PublicKey> {
    if field.len() != 33 || !matches!(field.first(), Some(2 | 3)) {
        return Err(refused("UHRP advertisement host identity key is invalid"));
    }
    let key = PublicKey::from_reference_der(field)
        .map_err(|_| refused(point_message(field).unwrap_or("Invalid point")))?;
    if key.to_compressed().as_slice() != field {
        return Err(refused(
            "UHRP advertisement host identity key is not canonical",
        ));
    }
    Ok(key)
}

/// The hosted file's location (`:55-76`), as the WHATWG URL reads it.
fn location(field: &[u8]) -> Result<String> {
    let invalid = || refused("UHRP advertisement URL is invalid");
    if field.is_empty() || field.len() > MAX_URL_BYTES {
        return Err(invalid());
    }
    let text = ENVELOPE.utf8(field)?;
    if text.chars().any(char::is_control) {
        return Err(refused(
            "UHRP advertisement URL contains control characters",
        ));
    }
    let url = url::Url::parse(&text).map_err(|_| invalid())?;
    if url.scheme() != "https"
        || url.host_str().is_none_or(str::is_empty)
        || !url.username().is_empty()
        || url.password().is_some_and(|p| !p.is_empty())
        || url.fragment().is_some_and(|f| !f.is_empty())
    {
        return Err(refused(
            "UHRP advertisement must use a credential-free HTTPS URL",
        ));
    }
    Ok(text)
}

/// `readPositiveCompactSize` (`:23-30`): one canonical CompactSize, the
/// whole field, a positive safe integer.
fn positive_compact_size(field: &[u8], name: &str) -> Result<u64> {
    let mut reader = Reader::new(field);
    match reader.read_var_int() {
        Ok(value @ 1..=0x1f_ffff_ffff_ffff) if reader.is_empty() => Ok(value),
        _ => Err(refused(format!("UHRP advertisement {name} is invalid"))),
    }
}

/// `decodeAndVerifyUHRPAdvertisement` (`:37-115`).
pub(crate) fn decode_and_verify(script: &LockingScript) -> Result<Advertisement> {
    let token = ENVELOPE.read(script)?;
    let [host_field, hash, location_field, expiry, size, signature] = token.fields.as_slice()
    else {
        return Err(refused("Unexpected PushDrop token field count"));
    };
    let host = host_key(host_field)?;
    if hash.len() != 32 {
        return Err(refused("UHRP advertisement hash is invalid"));
    }
    let hosted_file_location = location(location_field)?;
    let expiry_time = positive_compact_size(expiry, "expiry time")?;
    positive_compact_size(size, "file size")?;
    if signature.len() < 8 || signature.len() > 80 {
        return Err(refused("UHRP advertisement signature is invalid"));
    }
    let canonical_der = crate::wallet::wire::reference_der(signature).map_err(refused)?;
    if canonical_der != *signature {
        return Err(refused("UHRP advertisement signature is not canonical"));
    }
    let protocol = Protocol::new(SecurityLevel::Counterparty, "uhrp advertisement");
    let counterparty = Counterparty::Other(host);
    let expected = KeyDeriver::new(None).derive_public_key(&protocol, "1", &counterparty, false)?;
    if expected != token.locking_public_key {
        return Err(refused(
            "UHRP advertisement locking key is not linked to its host",
        ));
    }
    let verified = ProtoWallet::anyone()
        .verify_signature(VerifySignatureArgs {
            data: Some(
                [host_field, hash, location_field, expiry, size]
                    .map(Vec::as_slice)
                    .concat(),
            ),
            signature: signature.clone(),
            protocol_id: protocol,
            key_id: "1".into(),
            counterparty: Some(counterparty),
            ..Default::default()
        })
        .map_err(|error| wallet_words(error, Error::OverlayError))?;
    if !verified.valid {
        return Err(refused("UHRP advertisement signature is invalid"));
    }
    Ok(Advertisement {
        hash: hash.clone(),
        hosted_file_location,
        expiry_time,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;
    use crate::script::templates::PushDrop;

    /// The hosted location is a URL: `Debug` writes it without its user
    /// info, query or fragment (#1671).
    #[test]
    fn an_advertisement_prints_its_location_redacted_1671() {
        let advertisement = Advertisement {
            hash: vec![1, 2, 3],
            hosted_file_location:
                "https://MARKERUSER:MARKERPASS@host.example/file?sig=MARKER#MARKER".to_string(),
            expiry_time: 7,
        };
        for out in [format!("{advertisement:?}"), format!("{advertisement:#?}")] {
            assert!(!out.contains("MARKER"), "{out}");
            assert!(
                out.contains("https://<redacted>@host.example/file?<redacted>#<redacted>"),
                "{out}"
            );
            assert!(out.contains("expiry_time: 7"), "{out}");
        }
    }

    /// The reader's verdicts and words on the storage cases of
    /// `tests/vectors/token_envelope_544.json`, each the reference's
    /// `decodeAndVerifyUHRPAdvertisement` at `ts-stack@edf6e03` under
    /// Node v22.18.0.
    #[test]
    fn the_reader_gives_the_reference_verdict_in_its_words_544() {
        let v: serde_json::Value = crate::util::json::from_str(include_str!(
            "../../tests/vectors/token_envelope_544.json"
        ))
        .unwrap();
        let cases = v["storage"]["cases"].as_array().unwrap();
        assert_eq!(cases.len(), 8);
        for case in cases {
            let script = LockingScript::from_hex(case["locking_script"].as_str().unwrap()).unwrap();
            let read = decode_and_verify(&script);
            match case["words"].as_str() {
                None => assert!(read.is_ok(), "{}: {read:?}", case["name"]),
                Some(words) => assert_eq!(read.unwrap_err(), refused(words), "{}", case["name"]),
            }
        }
    }

    /// The door returns the decoder's resource decline in its own class, and
    /// reads the declined script under the same ceiling to build no refusal;
    /// a caller's larger limit (here none) reads every chunk, and under the
    /// ceiling the door answers the refusal it answered before. RED while the
    /// refusal's words were built from a whole, unbounded read of the script.
    #[test]
    fn a_many_opcode_script_is_declined_in_the_resource_class() {
        let script = crate::script::templates::pushdrop_position::many_opcode_script();
        assert!(matches!(
            decode_and_verify(&script),
            Err(Error::ScriptResourceLimit(_))
        ));
        // Not read whole: the script holds no chunks, so a bounded read walks the
        // bytes again and declines at the crossing chunk.
        let unit = core::mem::size_of::<crate::script::ScriptChunk>() as u64;
        match script.as_script().chunks_bounded(Some(32_000_000)) {
            Err(Error::ScriptResourceLimit(limit)) => assert!(limit.attempted <= 32_000_000 + unit),
            other => panic!("expected a decline, got {other:?}"),
        }
        assert_eq!(
            script.as_script().chunks_bounded(None).unwrap().len(),
            2_100_000
        );
        let few = LockingScript::from_binary(&[crate::script::op::OP_NOP; 3]).unwrap();
        assert_eq!(
            decode_and_verify(&few).unwrap_err(),
            refused("script.chunks[0].data must have value")
        );
    }

    /// The signature is read by its length before its DER, 8 to 80 bytes as
    /// the reference bounds it: a field of 7 or 81 bytes is refused as
    /// invalid, one of 8 or 80 bytes passes to the canonical DER read.
    #[test]
    fn a_signature_of_eight_or_eighty_bytes_passes_the_length_bound() {
        let v: serde_json::Value = crate::util::json::from_str(include_str!(
            "../../tests/vectors/token_envelope_544.json"
        ))
        .unwrap();
        let reference =
            LockingScript::from_hex(v["storage"]["cases"][0]["locking_script"].as_str().unwrap())
                .unwrap();
        let invalid = refused("UHRP advertisement signature is invalid");
        for (len, by_length) in [(7, true), (8, false), (80, false), (81, true)] {
            let mut token = PushDrop::decode(&reference).unwrap();
            token.fields[5] = vec![0; len];
            let read = decode_and_verify(&token.lock());
            assert!(read.is_err(), "{len}: {read:?}");
            assert_eq!(
                read.as_ref().err() == Some(&invalid),
                by_length,
                "{len}: {read:?}"
            );
        }
    }

    /// The host's key is refused as invalid when either half of the
    /// reference's test fails (`:46-48`): a field of other than 33 bytes
    /// whose prefix is 2 or 3, and a field of 33 bytes whose prefix is
    /// neither, each in the same words, before any point is read.
    #[test]
    fn a_host_key_of_the_wrong_length_or_prefix_is_refused_as_invalid() {
        let v: serde_json::Value = crate::util::json::from_str(include_str!(
            "../../tests/vectors/token_envelope_544.json"
        ))
        .unwrap();
        let reference =
            LockingScript::from_hex(v["storage"]["cases"][0]["locking_script"].as_str().unwrap())
                .unwrap();
        let host = PushDrop::decode(&reference).unwrap().fields[0].clone();
        assert_eq!(host.len(), 33);
        let longer = [host.as_slice(), &[0]].concat();
        let shorter = host[..32].to_vec();
        let uncompressed_prefix = [&[4], &host[1..]].concat();
        let zero_prefix = [&[0], &host[1..]].concat();
        for field in [longer, shorter, uncompressed_prefix, zero_prefix] {
            let mut token = PushDrop::decode(&reference).unwrap();
            token.fields[0] = field.clone();
            assert_eq!(
                decode_and_verify(&token.lock()).unwrap_err(),
                refused("UHRP advertisement host identity key is invalid"),
                "{}",
                hex::encode(&field)
            );
        }
    }

    /// Each envelope refusal of the reader, a token at and past each bound and a
    /// script no token, in its words and class: the answers the reader gave
    /// before its envelope checks were written once (#1328), kept since.
    #[test]
    fn the_envelope_answers_are_kept_in_their_words_1328() {
        use crate::overlay::canonical_pushdrop::cases::{answer, envelope_cases};
        let answers: Vec<(&str, String)> = envelope_cases(&[6], MAX_URL_BYTES, MAX_PAYLOAD_BYTES)
            .iter()
            .map(|(name, script)| (*name, answer(decode_and_verify(script))))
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
            r#"OverlayError("UHRP advertisement host identity key is invalid")"#,
        ),
        (
            "the_payload_over_its_bound",
            r#"OverlayError("PushDrop token payload is too large")"#,
        ),
        (
            "the_payload_at_its_bound",
            r#"OverlayError("UHRP advertisement host identity key is invalid")"#,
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
            r#"InvalidPublicKey("Invalid public key encoding: elliptic curve point encoding error")"#,
        ),
        ("a_tag_05_key", r#"OverlayError("Unknown point format")"#),
        ("many_opcodes", r"ScriptResourceLimit"),
    ];
}
