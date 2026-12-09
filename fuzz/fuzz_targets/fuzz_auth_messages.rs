#![no_main]
//! The BRC-103 message decoders (`auth`) on arbitrary input, as each
//! transport reads it: an `AuthMessage` from JSON (the HTTP and WebSocket
//! transports' `serde_json::from_str`, the Socket.IO transport's
//! `from_str` on an event's second argument as its text, and `from_value`
//! on it as a `Value`, as the message box reads it), then its `validate`,
//! `signing_data` and key id, the signed bytes the same after a write and a
//! read (#280); the Engine.IO and Socket.IO frames; the
//! General message's HTTP request and response payloads (bytes); a
//! certificate from bytes and from JSON; a requested certificate set (its
//! JSON a fixed point, `types` in insertion order, #288; both validators,
//! `Peer`'s the reference's, #294); the
//! auth headers and the signed header lists built from them (#1490: no
//! panic; each list lower-case, ordered, signed names alone, none twice, and
//! read back equal by the payload readers); a 402's payment-transport header (#1084); the wait a paid
//! answer's body names (#1060, through a test door); a nonce's format
//! and its verification under both sets of HMAC inputs (#1098). The assertion
//! is that each returns; the target also checks round trips: a payload, a
//! certificate and a frame that
//! parse encode to bytes that parse back to the same encoding.
use bsv_rs::auth::clients::{
    named_wait_for_test, parse_known_txids_header, payment_transports_header, AuthFetchOptions,
    Response,
};
use bsv_rs::auth::transports::socketio::codec::{
    decode_event_args_text, decode_polling_batch, EngineIoPacket, SocketIoPacket,
};
use bsv_rs::auth::transports::socketio::parse_app_event_payload;
use bsv_rs::auth::transports::{
    signed_request_headers, signed_response_headers, HttpRequest, HttpResponse,
    SimplifiedFetchTransport,
};
use bsv_rs::auth::utils::{
    get_nonce_random, validate_nonce_format, verify_nonce, verify_nonce_with_options,
    NonceVerifyOptions,
};
use bsv_rs::auth::{
    assert_requested_certificate_set, validate_certificate_encoding,
    validate_requested_certificate_set, AuthMessage, Certificate, RequestedCertificateSet,
    VerifiableCertificate,
};
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

/// The signed header lists of a peer's headers (#1490): refused only for a
/// signed name given twice; otherwise lower-case, in the order the function
/// gives again, signed names alone, none twice, and read back equal.
fn signed_lists(headers: &[(String, String)]) {
    let pairs = || headers.iter().map(|(n, v)| (n.as_str(), v.as_str()));
    for request in [true, false] {
        let built = if request {
            signed_request_headers(pairs())
        } else {
            signed_response_headers(pairs())
        };
        let mut signed: Vec<String> = headers
            .iter()
            .map(|(n, _)| n.to_lowercase())
            .filter(|n| {
                (n.starts_with("x-bsv-") && !n.starts_with("x-bsv-auth"))
                    || n == "authorization"
                    || (request && n == "content-type")
            })
            .collect();
        let count = signed.len();
        signed.sort();
        signed.dedup();
        let Ok(list) = built else {
            assert_ne!(signed.len(), count, "refused with no signed name twice");
            continue;
        };
        assert_eq!(signed.len(), count, "a signed name kept twice");
        let mut names: Vec<String> = list.iter().map(|(n, _)| n.clone()).collect();
        assert!(names
            .iter()
            .all(|n| *n == n.to_lowercase() && !n.is_empty()));
        names.sort();
        assert_eq!(names, signed, "the signed names alone");
        let again = if request {
            signed_request_headers(list.clone())
        } else {
            signed_response_headers(list.clone())
        };
        assert_eq!(again.as_ref(), Ok(&list), "the list is in the stated order");
        // The readers' byte bounds are theirs alone (a name past 1024 bytes,
        // a value past 32 KiB, 512 headers): within them the list reads back.
        let in_bounds = list.len() <= 512
            && list
                .iter()
                .all(|(n, v)| n.len() <= 1024 && v.len() <= 32 * 1024)
            && list.iter().map(|(n, v)| n.len() + v.len()).sum::<usize>() <= 256 * 1024;
        if request {
            let written = HttpRequest {
                request_id: [1; 32],
                method: "POST".into(),
                path: "/".into(),
                search: String::new(),
                headers: list,
                body: Vec::new(),
            };
            if in_bounds {
                let back = HttpRequest::from_payload(&written.to_payload())
                    .expect("a signed request list reads back");
                assert_eq!(back.headers, written.headers);
            }
        } else {
            let written = HttpResponse {
                request_id: [1; 32],
                status: 200,
                headers: list,
                body: Vec::new(),
            };
            let back = HttpResponse::from_payload(&written.to_payload())
                .expect("a signed response list reads back");
            assert_eq!(back.headers, written.headers);
        }
    }
}

fn message(message: &AuthMessage) {
    let _ = message.validate();
    if let Some(ref requested) = message.requested_certificates {
        let _ = assert_requested_certificate_set(requested);
    }
    let _ = message.signing_data();
    let _ = message.get_key_id(None);
    let _ = message.get_key_id(Some("peer"));
    let text = serde_json::to_string(message).expect("a message serializes");
    let again: AuthMessage = serde_json::from_str(&text).expect("a message's JSON parses");
    assert_eq!(again.signing_data(), message.signing_data());
    assert_eq!(
        serde_json::to_string(&again).expect("a message serializes"),
        text
    );
    let _ = transport().message_to_headers(message);
}

fn transport() -> &'static SimplifiedFetchTransport {
    static TRANSPORT: OnceLock<SimplifiedFetchTransport> = OnceLock::new();
    TRANSPORT.get_or_init(|| SimplifiedFetchTransport::new("http://127.0.0.1:9"))
}

fn wallet() -> &'static bsv_rs::wallet::ProtoWallet {
    static WALLET: OnceLock<bsv_rs::wallet::ProtoWallet> = OnceLock::new();
    WALLET.get_or_init(|| {
        bsv_rs::wallet::ProtoWallet::new(Some(
            bsv_rs::primitives::PrivateKey::from_hex(&"01".repeat(32)).expect("key"),
        ))
    })
}

/// `verify_nonce` under both sets of HMAC inputs (#1098): it returns on any
/// text without a panic. The 48-byte form it reads is a verdict from a wallet
/// that cannot fail (#1244).
fn nonce(text: &str) -> Result<bool, bsv_rs::Error> {
    let _ = futures::executor::block_on(verify_nonce_with_options(
        text,
        wallet(),
        None,
        None,
        NonceVerifyOptions::new().accepting_legacy_hmac_key_encoding(),
    ));
    futures::executor::block_on(verify_nonce(text, wallet(), None, None))
}

fn certificate(certificate: &Certificate) {
    let _ = validate_certificate_encoding(certificate);
    let _ = certificate.verify();
    let _ = certificate.signing_hash();
    let _ = certificate.to_wallet_certificate();
    for signed in [false, true] {
        // A value over the 1 MiB bound (bsv-rs#275), more than 100,000
        // fields or a name outside 1 to 50 bytes or unsafe (bsv-rs#297), a
        // signature over 72 bytes or a frame over 16 MiB (bsv-rs#301) is
        // refused; the reader refuses each, so only a JSON-read certificate
        // meets one.
        let Ok(bytes) = certificate.to_binary(signed) else {
            continue;
        };
        // The unsigned prefix reads back byte for byte; the signature as
        // `toDER` re-encodes it (bsv-rs#305), so the whole frame only where
        // the signature read back is the one written.
        if let Ok(again) = Certificate::from_binary(&bytes) {
            assert_eq!(
                again.to_binary(false).ok(),
                certificate.to_binary(false).ok()
            );
            if again.signature == certificate.signature || !signed {
                assert_eq!(again.to_binary(signed).ok(), Some(bytes));
            }
        }
    }
}

fuzz_target!(|data: &[u8]| {
    // Match the nonce to reach all of the new bounded response parser, rather
    // than returning at the correlation check for every random input (#423).
    let mut request_id = [0; 32];
    if let Some(id) = data.get(..32) {
        request_id.copy_from_slice(id);
    }
    let _ = Response::from_authenticated_payload(data, &request_id, "sender", 16 * 1024 * 1024);
    // Bytes: the General message's HTTP payloads and a certificate.
    if let Ok(request) = HttpRequest::from_payload(data) {
        let bytes = request.to_payload();
        let again = HttpRequest::from_payload(&bytes).expect("a request's payload parses");
        assert_eq!(again.to_payload(), bytes);
        let _ = request.url_postfix();
    }
    if let Ok(response) = HttpResponse::from_payload(data) {
        let bytes = response.to_payload();
        let again = HttpResponse::from_payload(&bytes).expect("a response's payload parses");
        assert_eq!(again.to_payload(), bytes);
    }
    if let Ok(parsed) = Certificate::from_binary(data) {
        certificate(&parsed);
    }
    let _ = parse_app_event_payload(data);
    // The 48-byte nonce `verify_nonce` reads is a verdict (#1098); a 32-byte
    // one, and any other text, returns without a panic (#1244).
    if let Some(bytes) = data.get(..48) {
        let text = bsv_rs::primitives::to_base64(bytes);
        assert!(nonce(&text).is_ok(), "a 48-byte nonce is a verdict");
    }
    if let Some(bytes) = data.get(..32) {
        let _ = nonce(&bsv_rs::primitives::to_base64(bytes));
    }

    // JSON: the message as each transport reads it.
    if let Ok(parsed) = serde_json::from_slice::<AuthMessage>(data) {
        message(&parsed);
    }
    if let Ok(parsed) = serde_json::from_slice::<Certificate>(data) {
        certificate(&parsed);
    }
    if let Ok(parsed) = serde_json::from_slice::<VerifiableCertificate>(data) {
        let _ = parsed.revealable_fields();
        certificate(&parsed.certificate);
    }
    if let Ok(parsed) = serde_json::from_slice::<RequestedCertificateSet>(data) {
        let _ = validate_requested_certificate_set(&parsed);
        let _ = assert_requested_certificate_set(&parsed);
        // `types` in insertion order (#288): written, read and written again,
        // the same bytes
        let text = serde_json::to_string(&parsed).expect("a set serializes");
        let again: RequestedCertificateSet =
            serde_json::from_str(&text).expect("a set's JSON parses");
        assert_eq!(
            serde_json::to_string(&again).expect("a set serializes"),
            text
        );
    }

    // A paid answer's body (#1060): a wait within a ceiling is inside it and
    // inside the timer's bound; an unsigned answer and no ceiling name none.
    for ceiling in [Some(0), Some(60_000), Some(u64::MAX)] {
        if let Some((true, wait)) = named_wait_for_test(503, data, true, ceiling) {
            assert!(wait <= ceiling.unwrap_or(0).min(2_147_483_647));
        }
        assert_eq!(named_wait_for_test(503, data, false, ceiling), None);
    }
    assert_eq!(named_wait_for_test(503, data, true, None), None);

    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let _ = parse_known_txids_header(Some(text));
    // A 402's transport header (#1084): an answer names at least one known
    // transport, and nothing past 256 UTF-16 units is read.
    if let Ok((header, multipart)) = payment_transports_header(Some(text)) {
        assert!(header || multipart);
        assert!(text.encode_utf16().count() <= 256);
    }
    assert_eq!(payment_transports_header(None), Ok((true, false)));
    let _ = AuthFetchOptions::default().payment_labels(text, text);
    // Text: the frames, the headers and a nonce.
    if let Ok(packet) = EngineIoPacket::decode(text) {
        let encoded = packet.encode();
        assert_eq!(EngineIoPacket::decode(&encoded).ok(), Some(packet));
    }
    if let Ok(packets) = decode_polling_batch(text) {
        for packet in &packets {
            let _ = packet.encode();
        }
    }
    if let Ok(packet) = SocketIoPacket::decode(text) {
        // Every decoded frame's encoding reads back to the packet (bsv-rs#110)
        let encoded = packet.encode();
        let again = SocketIoPacket::decode(&encoded).expect("a frame's encoding decodes");
        assert_eq!(again, packet);
        assert_eq!(again.encode(), encoded);
        if let SocketIoPacket::Event { data: args, .. } = &packet {
            if let Some(value) = args.get(1) {
                if let Ok(parsed) = serde_json::from_value::<AuthMessage>(value.clone()) {
                    message(&parsed);
                }
            }
        }
    }
    if let Ok(args) = decode_event_args_text(text) {
        if let Some(arg) = args.get(1) {
            if let Ok(parsed) = serde_json::from_str::<AuthMessage>(arg.get()) {
                message(&parsed);
            }
        }
    }
    let headers: Vec<(String, String)> = text
        .lines()
        .filter_map(|line| line.split_once(':'))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect();
    let _ = transport().headers_to_message_fields(&headers);
    signed_lists(&headers);
    let _ = validate_nonce_format(text);
    let _ = get_nonce_random(text);
    let _ = nonce(text);
});
