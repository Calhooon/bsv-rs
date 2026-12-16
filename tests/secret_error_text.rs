//! An error's text names a request URL as scheme, host, port and path, its
//! user info, query and fragment `<redacted>` (`crate::util::debug_redact`'s
//! `Url`), through every door that writes an HTTP failure into an error: the
//! HTTP client's own words, ` for url (<url>)` included, and the sentences
//! of the auth transport and its fallback that name the URL they asked.
//! Each test drives a public door against a port nothing listens on, or a
//! local `wiremock` server, with a URL carrying `SECRET` in its user info,
//! its query or its fragment, and reads the error's `Display` and `Debug`.
#![cfg(feature = "http")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test assertions.

/// A port nothing listens on: a connect to it is refused at once.
#[allow(
    dead_code,
    reason = "a helper of the tests of the features that are on; a feature set with none of them builds this file with no caller"
)]
const CLOSED: &str = "127.0.0.1:1";

/// Neither form of the error carries the secret, and its `Display` names the
/// redacted URL.
#[allow(
    dead_code,
    reason = "a helper of the tests of the features that are on; a feature set with none of them builds this file with no caller"
)]
fn assert_redacted(display: &str, debug: &str, shown: &str) {
    assert!(!display.contains("SECRET"), "Display: {display}");
    assert!(!debug.contains("SECRET"), "Debug: {debug}");
    assert!(display.contains(shown), "{shown} not in Display: {display}");
}

#[cfg(feature = "transaction")]
#[tokio::test]
async fn a_failed_policy_fetch_names_its_url_redacted_1671() {
    use bsv_rs::transaction::{LivePolicy, LivePolicyConfig};
    let config = LivePolicyConfig::default()
        .with_policy_url(format!("https://{CLOSED}/policy?token=SECRET#SECRET"))
        .with_timeout_ms(3000);
    let error = LivePolicy::with_config(config)
        .unwrap()
        .refresh()
        .await
        .unwrap_err();
    assert_redacted(
        &error.to_string(),
        &format!("{error:?}"),
        &format!("for url (https://{CLOSED}/policy?<redacted>#<redacted>)"),
    );
}

#[cfg(feature = "transaction")]
#[tokio::test]
async fn a_broadcast_that_cannot_connect_names_its_url_redacted_1671() {
    use bsv_rs::transaction::{
        Broadcaster, Transaction, TransactionOutput, WhatsOnChainBroadcaster, WocBroadcastNetwork,
    };
    let broadcaster = WhatsOnChainBroadcaster::with_base_url(
        &format!("http://user:SECRET@{CLOSED}/v1?key=SECRET"),
        WocBroadcastNetwork::Mainnet,
        None,
    );
    let mut tx = Transaction::new();
    tx.add_output(TransactionOutput::new(
        1,
        bsv_rs::script::LockingScript::new(),
    ))
    .unwrap();
    let failure = broadcaster.broadcast(&tx).await.unwrap_err();
    assert_redacted(
        &failure.description,
        &format!("{failure:?}"),
        &format!("for url (http://{CLOSED}/v1?<redacted>)"),
    );
}

#[cfg(feature = "transaction")]
#[tokio::test]
async fn a_tracker_that_cannot_connect_names_its_url_redacted_1671() {
    use bsv_rs::transaction::{
        BlockHeadersServiceConfig, BlockHeadersServiceTracker, ChainTracker, WhatsOnChainTracker,
        WocNetwork,
    };
    let woc = WhatsOnChainTracker::with_base_url(
        &format!("http://user:SECRET@{CLOSED}/v1?key=SECRET"),
        WocNetwork::Mainnet,
    );
    let error = woc.current_height().await.unwrap_err();
    assert_redacted(
        &error.to_string(),
        &format!("{error:?}"),
        &format!("for url (http://{CLOSED}/v1?<redacted>)"),
    );
    let headers = BlockHeadersServiceTracker::with_config(
        BlockHeadersServiceConfig::default()
            .with_base_url(format!("http://user:SECRET@{CLOSED}/h?key=SECRET")),
    )
    .unwrap();
    let error = headers.current_height().await.unwrap_err();
    assert_redacted(
        &error.to_string(),
        &format!("{error:?}"),
        &format!("for url (http://{CLOSED}/h"),
    );
}

#[cfg(feature = "auth")]
mod auth {
    use super::{assert_redacted, CLOSED};
    use async_trait::async_trait;
    use bsv_rs::auth::transports::TransportCallback;
    use bsv_rs::auth::{
        AuthFetch, AuthFetchOptions, AuthMessage, MessageType, SimplifiedFetchTransport, Transport,
    };
    use bsv_rs::primitives::PrivateKey;
    use bsv_rs::wallet::ProtoWallet;
    use bsv_rs::{Error, Result};
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn handshake() -> AuthMessage {
        AuthMessage::new(
            MessageType::InitialRequest,
            PrivateKey::random().public_key(),
        )
    }

    /// A transport that asks for the fallback.
    struct Refusal;
    #[async_trait]
    impl Transport for Refusal {
        async fn send(&self, _: &AuthMessage) -> Result<()> {
            Err(Error::AuthError(
                "HTTP server failed to authenticate".into(),
            ))
        }
        fn set_callback(&self, _: Box<TransportCallback>) {}
        fn clear_callback(&self) {}
    }

    #[tokio::test]
    async fn a_transport_that_cannot_connect_names_its_url_redacted_1671() {
        let transport = SimplifiedFetchTransport::new(&format!("http://{CLOSED}?key=SECRET"));
        let error = transport.send(&handshake()).await.unwrap_err();
        assert_redacted(
            &error.to_string(),
            &format!("{error:?}"),
            &format!("for url (http://{CLOSED}/?<redacted>)"),
        );
    }

    #[tokio::test]
    async fn a_refused_redirect_names_its_url_redacted_1671() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(302).insert_header("location", "/elsewhere"))
            .mount(&server)
            .await;
        let host = server.uri().replace("http://", "");
        let transport = SimplifiedFetchTransport::new(&format!("http://user:SECRET@{host}"));
        let error = transport.send(&handshake()).await.unwrap_err();
        assert_redacted(
            &error.to_string(),
            &format!("{error:?}"),
            &format!(
                "Network error while sending authenticated request to \
                 http://<redacted>@{host}/.well-known/auth: fetch failed"
            ),
        );
    }

    #[tokio::test]
    async fn an_oversized_fallback_answer_names_its_url_redacted_1671() {
        const LIMIT: usize = 16;
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_string("x".repeat(LIMIT + 1)))
            .mount(&server)
            .await;
        let client = AuthFetch::with_transport_factory(
            ProtoWallet::new(Some(PrivateKey::random())),
            None,
            None,
            |_| Refusal,
        )
        .with_max_response_bytes(LIMIT)
        .unwrap();
        let url = format!("{}/resource?token=SECRET#SECRET", server.uri());
        let error = client
            .fetch(&url, AuthFetchOptions::default())
            .await
            .unwrap_err();
        assert_redacted(
            &error.to_string(),
            &format!("{error:?}"),
            &format!(
                "Unauthenticated response from {}/resource?<redacted>#<redacted> exceeds {LIMIT} bytes",
                server.uri()
            ),
        );
    }
}

/// The WebSocket transport's failed connect names no URL: its words are the
/// library's of the way (`IO error: ..`), the URL not among them.
#[cfg(feature = "websocket")]
#[tokio::test]
async fn a_websocket_that_cannot_connect_names_no_url_1671() {
    use bsv_rs::auth::{
        AuthMessage, MessageType, Transport, WebSocketTransport, WebSocketTransportOptions,
    };
    let transport = WebSocketTransport::new(WebSocketTransportOptions::new(format!(
        "ws://{CLOSED}/socket?token=SECRET#SECRET"
    )))
    .unwrap();
    transport.set_callback(Box::new(|_| Box::pin(async { Ok(()) })));
    tokio::task::yield_now().await;
    let message = AuthMessage::new(
        MessageType::InitialRequest,
        bsv_rs::primitives::PrivateKey::random().public_key(),
    );
    let error = transport.send(&message).await.unwrap_err();
    let (display, debug) = (error.to_string(), format!("{error:?}"));
    assert!(!display.contains("SECRET"), "{display}");
    assert!(!debug.contains("SECRET"), "{debug}");
    assert!(
        display.contains("failed to connect to WebSocket"),
        "{display}"
    );
}

/// A URL whose user info, query and fragment carry `SECRET`, on the port
/// nothing listens on, under `path`.
#[allow(
    dead_code,
    reason = "a helper of the tests of the features that are on; a feature set with none of them builds this file with no caller"
)]
fn secret_url(path: &str) -> String {
    format!("http://user:SECRET@{CLOSED}{path}?key=SECRET#SECRET")
}

#[cfg(feature = "transaction")]
fn one_output() -> bsv_rs::transaction::Transaction {
    let mut tx = bsv_rs::transaction::Transaction::new();
    tx.add_output(bsv_rs::transaction::TransactionOutput::new(
        1,
        bsv_rs::script::LockingScript::new(),
    ))
    .unwrap();
    tx
}

/// The ARC and Teranode broadcasters' failure to connect names the host
/// redacted, in the description and in its `Debug`.
#[cfg(feature = "transaction")]
#[allow(deprecated)] // ARC is deprecated and still a door that names its URL.
#[tokio::test]
async fn an_arc_or_teranode_broadcast_that_cannot_connect_names_its_url_redacted_1671() {
    #[allow(deprecated)]
    use bsv_rs::transaction::ArcBroadcaster;
    use bsv_rs::transaction::{Broadcaster, TeranodeBroadcaster};
    let tx = one_output();
    let arc = ArcBroadcaster::new(&secret_url("/arc"), Some("SECRET".into())).unwrap();
    let failure = arc.broadcast(&tx).await.unwrap_err();
    assert_redacted(
        &failure.description,
        &format!("{failure:?}"),
        &format!("{CLOSED}/arc"),
    );
    let teranode = TeranodeBroadcaster::new(&secret_url("/tn"), Some("SECRET".into())).unwrap();
    let failure = teranode.broadcast(&tx).await.unwrap_err();
    assert_redacted(
        &failure.description,
        &format!("{failure:?}"),
        &format!("{CLOSED}/tn"),
    );
}

/// A broadcaster's failure to a URL with a secret part withholds the free
/// text of its answer alone: the ids of `competingTxs`, each read as a
/// transaction id, and the status word are written as received, and the
/// description and `extraInfo` are written as the fixed words with their
/// length, at ARC and at Teranode (#1671).
#[cfg(feature = "transaction")]
#[allow(deprecated)] // ARC is deprecated and still a door that writes an answer.
#[tokio::test]
async fn a_withheld_failure_writes_its_competing_ids_and_no_free_text_1671() {
    #[allow(deprecated)]
    use bsv_rs::transaction::ArcBroadcaster;
    use bsv_rs::transaction::{Broadcaster, TeranodeBroadcaster};
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};
    let competitor = "ab".repeat(32);
    let free = "seen by SECRET at the node";
    let body = serde_json::json!({
        "txStatus": "DOUBLE_SPEND_ATTEMPTED",
        "extraInfo": free,
        "competingTxs": [competitor],
    });
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&body))
        .mount(&server)
        .await;
    let url = server.uri().replace("http://", "http://u:SECRET12@");
    let withheld = |bytes: usize| {
        format!("an answer text of {bytes} bytes is withheld: the request URL holds a secret part")
    };
    let tx = one_output();
    let arc = ArcBroadcaster::new(&url, None).unwrap();
    let teranode = TeranodeBroadcaster::new(&url, None).unwrap();
    let failures = [
        arc.broadcast(&tx).await.unwrap_err(),
        teranode.broadcast(&tx).await.unwrap_err(),
    ];
    for failure in failures {
        let shown = format!("{failure:?}");
        assert!(!shown.contains("SECRET"), "{shown}");
        assert_eq!(failure.code, "DOUBLE_SPEND_ATTEMPTED", "{shown}");
        let more = failure.more.as_ref().expect(&shown);
        assert_eq!(
            more["competingTxs"],
            serde_json::json!([competitor]),
            "{shown}"
        );
        if let Some(info) = more.get("extraInfo") {
            assert_eq!(info, &serde_json::json!(withheld(free.len())), "{shown}");
        }
        if let Some(word) = more.get("txStatus") {
            assert_eq!(word, "DOUBLE_SPEND_ATTEMPTED", "{shown}");
        }
        assert!(
            failure.description.starts_with("an answer text of "),
            "{shown}"
        );
    }
}

/// The HTTP wallet substrates take a bare origin alone: a URL with user
/// info, a query or a fragment is refused in words that carry none of it,
/// and a bare origin's failure to connect names it.
#[cfg(feature = "wallet")]
#[tokio::test]
async fn a_wallet_substrate_names_no_url_secret_1671() {
    use bsv_rs::wallet::substrates::{HttpWalletJson, HttpWalletWire};
    use bsv_rs::wallet::wire::WalletWire;
    for error in [
        HttpWalletJson::new(None, Some(secret_url(""))).unwrap_err(),
        HttpWalletWire::new(None, Some(secret_url(""))).unwrap_err(),
    ] {
        assert!(!error.to_string().contains("SECRET"), "{error}");
        assert!(!format!("{error:?}").contains("SECRET"), "{error:?}");
    }
    let origin = format!("http://{CLOSED}");
    let json = HttpWalletJson::new(Some("example.com".into()), Some(origin.clone())).unwrap();
    let error = json.get_version(None).await.unwrap_err();
    assert_redacted(&error.to_string(), &format!("{error:?}"), CLOSED);
    let wire = HttpWalletWire::new(Some("example.com".into()), Some(origin)).unwrap();
    let error = wire
        .transmit_to_wallet(&[&[28u8, 11][..], b"example.com"].concat())
        .await
        .unwrap_err();
    assert_redacted(&error.to_string(), &format!("{error:?}"), CLOSED);
}

/// The overlay's lookup and broadcast facilitators' failure to connect names
/// the host redacted.
#[cfg(feature = "overlay")]
#[tokio::test]
async fn an_overlay_host_that_cannot_connect_is_named_redacted_1671() {
    use bsv_rs::overlay::{
        HttpsOverlayBroadcastFacilitator, HttpsOverlayLookupFacilitator, LookupQuestion,
        OverlayBroadcastFacilitator, OverlayLookupFacilitator, TaggedBEEF,
    };
    let question = LookupQuestion::new("ls_secret_1671", serde_json::json!({}));
    let error = HttpsOverlayLookupFacilitator::new(true)
        .lookup(&secret_url("/lookup"), &question, Some(3000))
        .await
        .unwrap_err();
    assert_redacted(
        &error.to_string(),
        &format!("{error:?}"),
        &format!("{CLOSED}/lookup"),
    );
    let tagged = TaggedBEEF::new(vec![1, 2, 3], vec!["tm_secret_1671".into()]);
    let error = HttpsOverlayBroadcastFacilitator::new(true)
        .send(&secret_url("/submit"), &tagged)
        .await
        .unwrap_err();
    assert_redacted(
        &error.to_string(),
        &format!("{error:?}"),
        &format!("{CLOSED}/submit"),
    );
}

/// A refused text a caller or a peer handed in is written as its length,
/// never whole (#1671): a socket packet's remainder after a type that takes
/// none, and a hex text `BigNumber::from_hex` cannot read (a secret scalar
/// with one bad character is such a text).
#[cfg(all(feature = "auth", feature = "primitives"))]
#[test]
fn a_refused_text_is_written_as_a_length_1671() {
    use bsv_rs::auth::transports::socketio::codec::EngineIoPacket;
    for (raw, words) in [
        (
            "5MARKER",
            "upgrade packet must have no payload, got 6 bytes",
        ),
        ("6MARKER", "noop packet must have no payload, got 6 bytes"),
    ] {
        let error = EngineIoPacket::decode(raw).unwrap_err();
        for out in [error.to_string(), format!("{error:?}")] {
            assert!(!out.contains("MARKER") && out.contains(words), "{out}");
        }
    }
    let error = bsv_rs::primitives::BigNumber::from_hex("MARKER").unwrap_err();
    for out in [error.to_string(), format!("{error:?}")] {
        assert!(!out.contains("MARKER"), "{out}");
        assert!(out.contains("Invalid hex string of 6 characters"), "{out}");
    }
}

/// No run of four characters of `refused` stands in `out`.
#[allow(
    dead_code,
    reason = "a helper of the tests of the features that are on; a feature set with none of them builds this file with no caller"
)]
fn assert_no_run_of_four(out: &str, refused: &str) {
    let chars: Vec<char> = refused.chars().collect();
    for run in chars.windows(4) {
        let run: String = run.iter().collect();
        assert!(!out.contains(&run), "{run} in {out}");
    }
}

/// No run of four characters of `refused` stands in `out`, and its length
/// does, as `<N bytes>`.
#[allow(
    dead_code,
    reason = "a helper of the tests of the features that are on; a feature set with none of them builds this file with no caller"
)]
fn assert_written_as_length(out: &str, refused: &str) {
    assert_no_run_of_four(out, refused);
    assert!(out.contains(&format!("<{} bytes>", refused.len())), "{out}");
}

/// A typed read's refusal writes a refused text as its length (#1671): a
/// string where another type is read, through the Socket.IO codec. The
/// other kinds a public door reaches are the HTTP transport's below; no
/// type of the crate refuses an unknown member or reads a string as an
/// invalid value, so those two kinds are the reader's unit tests'.
#[cfg(feature = "auth")]
#[test]
fn a_typed_read_writes_a_string_of_the_wrong_type_as_its_length_1671() {
    use bsv_rs::auth::transports::socketio::codec::decode_event_args_text;
    let error = decode_event_args_text(r#"2"SECRETVALUE""#).unwrap_err();
    for out in [error.to_string(), format!("{error:?}")] {
        assert_written_as_length(&out, "SECRETVALUE");
        assert!(
            out.contains("invalid JSON in socket.io payload: invalid type: string <11 bytes>, expected a sequence"),
            "{out}"
        );
    }
}

/// An auth answer naming a message type nobody defined, or naming a member
/// twice, is refused in the transport's sentence with the refused text's
/// length in it (#1671).
#[cfg(feature = "auth")]
#[tokio::test]
async fn an_auth_answer_refused_by_its_typed_read_writes_lengths_1671() {
    use bsv_rs::auth::{AuthMessage, MessageType, SimplifiedFetchTransport, Transport};
    use bsv_rs::primitives::PrivateKey;
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};
    let key = PrivateKey::random().public_key().to_hex();
    for (body, refused, words) in [
        (
            format!(r#"{{"version":"0.1","messageType":"SECRETVALUE","identityKey":"{key}"}}"#),
            "SECRETVALUE",
            "Failed to parse auth response: unknown variant <11 bytes>, expected one of",
        ),
        (
            format!(
                r#"{{"version":"0.1","messageType":"initialResponse","identityKey":"{key}","nonce":"a","nonce":"b"}}"#
            ),
            "nonce",
            "Failed to parse auth response: duplicate field <5 bytes>",
        ),
    ] {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_string(body))
            .mount(&server)
            .await;
        let transport = SimplifiedFetchTransport::new(&server.uri());
        let message = AuthMessage::new(
            MessageType::InitialRequest,
            PrivateKey::random().public_key(),
        );
        let error = transport.send(&message).await.unwrap_err();
        for out in [error.to_string(), format!("{error:?}")] {
            assert_written_as_length(&out, refused);
            assert!(out.contains(words), "{out}");
        }
    }
}

/// An outpoint text that does not parse is refused with its length in
/// characters, never the text (#1671): `Outpoint::from_string`, the wallet
/// validator `parse_wallet_outpoint`, and the typed reads that surface them
/// (an `Outpoint` read from its JSON text, and a certificate's revocation
/// outpoint, under `auth`).
#[cfg(feature = "wallet")]
#[test]
fn a_refused_outpoint_text_is_written_as_its_length_1671() {
    use bsv_rs::wallet::validation::parse_wallet_outpoint;
    use bsv_rs::wallet::Outpoint;
    let txid = "ab".repeat(32);
    let shape =
        "Invalid outpoint format: expected 'txid.vout', got an outpoint text of 11 characters";
    let vout = format!("{txid}.SECRETVOUT");
    let cases: [(String, &str); 4] = [
        (
            Outpoint::from_string("SECRET_TEXT")
                .unwrap_err()
                .to_string(),
            shape,
        ),
        (
            Outpoint::from_string(&vout).unwrap_err().to_string(),
            "Invalid vout: a vout text of 10 characters",
        ),
        (
            parse_wallet_outpoint("SECRET_TEXT")
                .unwrap_err()
                .to_string(),
            "Invalid outpoint: expected format 'txid.vout', got an outpoint text of 11 characters",
        ),
        (
            parse_wallet_outpoint(&vout).unwrap_err().to_string(),
            "Invalid outpoint vout: a vout text of 10 characters is not a valid integer",
        ),
    ];
    for (out, words) in cases {
        assert!(!out.contains("SECRET") && out.contains(words), "{out}");
    }
    let error = serde_json::from_str::<Outpoint>(r#""SECRET_TEXT""#).unwrap_err();
    for out in [error.to_string(), format!("{error:?}")] {
        assert!(!out.contains("SECRET") && out.contains(shape), "{out}");
    }
}

/// A mode text that is neither of its two words is refused with its length
/// in characters, never the text (#1671): `QueryMode` and `OutputInclude`
/// read from a text, and the wallet validator `validate_query_mode`.
#[cfg(feature = "wallet")]
#[test]
fn a_refused_mode_text_is_written_as_its_length_1671() {
    use bsv_rs::wallet::validation::validate_query_mode;
    use bsv_rs::wallet::{OutputInclude, QueryMode};
    let refused = "SECRETMODE";
    for (error, words) in [
        (
            refused.parse::<QueryMode>().unwrap_err(),
            "Invalid query mode: expected 'any' or 'all', got a text of 10 characters",
        ),
        (
            refused.parse::<OutputInclude>().unwrap_err(),
            "Invalid output include mode: expected 'locking scripts' or 'entire transactions', \
             got a text of 10 characters",
        ),
        (
            validate_query_mode(Some(refused), "tagQueryMode").unwrap_err(),
            "Invalid tagQueryMode: must be 'any' or 'all', got a text of 10 characters",
        ),
    ] {
        for out in [error.to_string(), format!("{error:?}")] {
            assert_no_run_of_four(&out, refused);
            assert!(out.contains(words), "{out}");
        }
    }
}

/// A definition type's text that is none of its three words is refused with
/// its length in characters, never the text (#1671).
#[cfg(feature = "registry")]
#[test]
fn a_refused_definition_type_text_is_written_as_its_length_1671() {
    let refused = "SECRETTYPE";
    let error = refused
        .parse::<bsv_rs::registry::DefinitionType>()
        .unwrap_err();
    for out in [error.to_string(), format!("{error:?}")] {
        assert_no_run_of_four(&out, refused);
        assert!(
            out.contains("Unknown definition type: a text of 10 characters"),
            "{out}"
        );
    }
}

/// A typed read that hands on another door's refusal surfaces no run of four
/// characters of the text it refused (#1671): a public key, an outpoint in
/// its text and its object form, and a keyring revealer, each read from its
/// JSON, the refused text one no decoder reads and one a decoder reads whole
/// but the type refuses.
#[cfg(feature = "wallet")]
#[test]
fn a_typed_read_that_hands_on_a_refusal_carries_no_run_of_its_text_1671() {
    use bsv_rs::primitives::PublicKey;
    use bsv_rs::wallet::{KeyringRevealer, Outpoint};
    macro_rules! refusal {
        ($t:ty, $json:expr) => {{
            let error = serde_json::from_str::<$t>(&$json).unwrap_err();
            format!("{error} {error:?}")
        }};
    }
    let no_hex = "SECRETVALUES";
    let odd = "SECRETVALUE";
    let no_key = format!("05{}", "c7e19d3b".repeat(8));
    let short = "c7e19d3b5a";
    for refused in [no_hex, odd, no_key.as_str(), short] {
        let text = format!("\"{refused}\"");
        let vout = format!("\"{}.{refused}\"", "ab".repeat(32));
        let object = format!("{{\"txid\":\"{refused}\",\"vout\":0}}");
        for out in [
            refusal!(PublicKey, text),
            refusal!(KeyringRevealer, text),
            refusal!(Outpoint, text),
            refusal!(Outpoint, vout),
            refusal!(Outpoint, object),
        ] {
            assert_no_run_of_four(&out, refused);
        }
    }
}

/// A typed read's refusal writes a refused number or boolean as its kind,
/// never its value (#1671): an auth answer whose `version` member is an
/// integer, a number with a fraction or a boolean, through the HTTP
/// transport; and a protocol pair's security level that is none of 0, 1 and
/// 2, refused without the number.
#[cfg(all(feature = "auth", feature = "wallet"))]
#[tokio::test]
async fn a_typed_read_writes_a_refused_number_or_boolean_as_its_kind_1671() {
    use bsv_rs::auth::{AuthMessage, MessageType, SimplifiedFetchTransport, Transport};
    use bsv_rs::primitives::PrivateKey;
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};
    let key = PrivateKey::random().public_key().to_hex();
    for (value, refused, kind) in [
        ("12345678901234", "12345678901234", "an integer"),
        ("-12345678901234", "12345678901234", "an integer"),
        ("1234567.890625", "1234567", "a number"),
        ("1e20", "1e+20", "a number"),
        ("true", "true", "a boolean"),
    ] {
        let body = format!(
            r#"{{"version":{value},"messageType":"initialResponse","identityKey":"{key}"}}"#
        );
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_string(body))
            .mount(&server)
            .await;
        let transport = SimplifiedFetchTransport::new(&server.uri());
        let message = AuthMessage::new(
            MessageType::InitialRequest,
            PrivateKey::random().public_key(),
        );
        let error = transport.send(&message).await.unwrap_err();
        for out in [error.to_string(), format!("{error:?}")] {
            assert!(!out.contains(refused), "{value}: {out}");
            assert!(
                out.contains(&format!(
                    "Failed to parse auth response: invalid type: {kind}, expected a string"
                )),
                "{value}: {out}"
            );
        }
    }
    let linkage = r#"{"encryptedLinkage":[],"encryptedLinkageProof":[],"prover":"0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798","verifier":"0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798","counterparty":"0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798","protocolID":[255,"a protocol"],"keyID":"1","proofType":0}"#;
    let error = serde_json::from_str::<bsv_rs::wallet::RevealSpecificKeyLinkageResult>(linkage)
        .unwrap_err();
    for out in [error.to_string(), format!("{error:?}")] {
        assert!(!out.contains("255"), "{out}");
        assert!(out.contains("the security level is not 0, 1 or 2"), "{out}");
    }
}

/// Neither form of `error` carries a run of four characters of `refused`,
/// and its `Display` carries `words`.
#[cfg(feature = "script")]
#[allow(
    dead_code,
    reason = "a helper of the tests of the features that are on; a feature set with none of them builds this file with no caller"
)]
fn assert_named_not_written<E: std::fmt::Display + std::fmt::Debug>(
    error: &E,
    refused: &str,
    words: &str,
) {
    let (display, debug) = (error.to_string(), format!("{error:?}"));
    assert_no_run_of_four(&display, refused);
    assert_no_run_of_four(&debug, refused);
    assert!(display.contains(words), "{words} not in {display}");
}

/// A refused text that was wanted as a value is named by its kind and its
/// length in characters, never written (#1671): an address (a private key's
/// WIF passes an address's alphabet and checksum), a BIP-276 text's hex, a
/// raw-bytes token of a script's text form, and a derivation path's index.
#[cfg(all(feature = "script", feature = "compat"))]
#[test]
fn a_refused_script_or_key_text_is_named_by_its_kind_and_length_1671() {
    use bsv_rs::compat::bip32::{ExtendedKey, Network};
    use bsv_rs::primitives::encoding::to_base58_check;
    use bsv_rs::primitives::PrivateKey;
    use bsv_rs::script::{decode_bip276, Address, Script};
    let wif = PrivateKey::from_bytes(&[7; 32]).unwrap().to_wif();
    // A WIF is longer than any address value's Base58 encoding, so the address
    // reader refuses it by its length before decoding (#1723); its error names
    // the length bound, not the WIF, so the secret is still not written.
    let words = "invalid base58 string: string too long for a 25-byte value";
    assert_named_not_written(&Address::new_from_string(&wif).unwrap_err(), &wif, words);
    assert_named_not_written(&wif.parse::<Address>().unwrap_err(), &wif, words);
    let long = to_base58_check(&[9; 21], &[0]);
    assert_named_not_written(
        &Address::new_from_string(&long).unwrap_err(),
        &long,
        &format!(
            "invalid address length for an address text of {} characters",
            long.len()
        ),
    );
    assert_named_not_written(
        &decode_bip276("bitcoin-script:0101MARKERTEXT12345678").unwrap_err(),
        "MARKERTEXT",
        "invalid script hex: a text of 10 characters",
    );
    assert_named_not_written(
        &decode_bip276("bitcoin-script:QZ01aabbccdd12345678").unwrap_err(),
        "QZ01aabbccdd",
        "invalid network hex: a text of 2 characters",
    );
    assert_named_not_written(
        &Script::from_asm("OP_1 0x4d41524b4552").unwrap_err(),
        "0x4d41524b4552",
        "a raw-bytes token of 14 characters: raw bytes only end a script after OP_RETURN",
    );
    let master = ExtendedKey::new_master(&[5; 32], Network::Mainnet).unwrap();
    assert_named_not_written(
        &master.derive_path("m/0/MARKERTEXT").unwrap_err(),
        "MARKERTEXT",
        "Invalid index: an index text of 10 characters",
    );
}

/// A refused text a peer, a host or a wallet sent is named by its kind and
/// length (#1671): a Socket.IO ack id that is no number or passes
/// `u64::MAX`, an auth message's version, an overlay host's answer type and
/// a wallet's network name.
#[cfg(all(
    feature = "auth",
    feature = "overlay",
    feature = "wallet",
    feature = "script"
))]
#[tokio::test]
async fn a_refused_text_from_outside_is_named_by_its_kind_and_length_1671() {
    use bsv_rs::auth::transports::socketio::codec::SocketIoPacket;
    use bsv_rs::auth::{AuthMessage, MessageType};
    use bsv_rs::overlay::{
        HttpsOverlayLookupFacilitator, LookupQuestion, OverlayLookupFacilitator,
    };
    use bsv_rs::wallet::substrates::HttpWalletJson;
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};
    assert_named_not_written(
        &SocketIoPacket::decode(r#"21234567 7654321["a"]"#).unwrap_err(),
        "1234567 7654321",
        "socket.io ack id of 15 characters is not a number",
    );
    assert_named_not_written(
        &SocketIoPacket::decode(r#"2123456789012345678901234567890["a"]"#).unwrap_err(),
        "123456789012345678901234567890",
        "socket.io ack id of 30 digits exceeds u64::MAX",
    );
    let key = bsv_rs::primitives::PrivateKey::random().public_key();
    let mut message = AuthMessage::new(MessageType::InitialRequest, key);
    message.version = "MARKERVERSION".to_string();
    message.initial_nonce = Some("nonce".to_string());
    assert_named_not_written(
        &message.validate().unwrap_err(),
        "MARKERVERSION",
        "Invalid auth version: expected 0.1, got a version text of 13 characters",
    );

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_string(r#"{"type":"MARKERTYPE"}"#))
        .mount(&server)
        .await;
    let question = LookupQuestion::new("ls_marker_1671", serde_json::json!({}));
    let error = HttpsOverlayLookupFacilitator::new(true)
        .lookup(&server.uri(), &question, Some(3000))
        .await
        .unwrap_err();
    assert_named_not_written(
        &error,
        "MARKERTYPE",
        "Unknown answer type: a text of 10 characters",
    );

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_string(r#"{"network":"MARKERNET"}"#))
        .mount(&server)
        .await;
    let wallet = HttpWalletJson::new(Some("example.com".into()), Some(server.uri())).unwrap();
    assert_named_not_written(
        &wallet.get_network(None).await.unwrap_err(),
        "MARKERNET",
        // The answer's validator refuses the name first, in words of its own.
        "Invalid getNetwork result network: expected mainnet or testnet",
    );
}

/// The refusal of an authenticated answer carrying the one header given.
#[cfg(feature = "auth")]
fn refused_answer_header(name: &str, value: &str) -> bsv_rs::Error {
    let payload = bsv_rs::auth::transports::HttpResponse {
        request_id: [7; 32],
        status: 200,
        headers: vec![(name.into(), value.into())],
        body: vec![],
    }
    .to_payload();
    bsv_rs::auth::clients::Response::from_authenticated_payload(&payload, &[7; 32], "sender", 8)
        .unwrap_err()
}

/// An answer's header value that is no header's is refused without the
/// value (#1671): it is named by its kind and its length in characters.
#[cfg(feature = "auth")]
#[test]
fn an_answers_refused_header_value_is_written_as_its_length_1671() {
    let error = refused_answer_header("x-marker", "MARKER\nVALUE-1671");
    for out in [error.to_string(), format!("{error:?}")] {
        assert!(!out.contains("MARKER"), "{out}");
        assert!(
            out.contains(
                "Headers.set: a header value of 17 characters is an invalid header value."
            ),
            "{out}"
        );
    }
}

/// An answer's header name that is no header's is a name, written while it
/// is at most 64 bytes long and as its length past that (#1671).
#[cfg(feature = "auth")]
#[test]
fn an_answers_refused_header_name_past_its_bound_is_written_as_its_length_1671() {
    let at_bound = format!("MARKER NAME {}", "n".repeat(52));
    assert_eq!(at_bound.len(), 64);
    assert_eq!(
        refused_answer_header(&at_bound, "v"),
        bsv_rs::Error::AuthError(format!(
            "Headers.set: \"{at_bound}\" is an invalid header name."
        ))
    );
    let past = format!("{at_bound}n");
    let error = refused_answer_header(&past, "v");
    for out in [error.to_string(), format!("{error:?}")] {
        assert!(!out.contains("MARKER"), "{out}");
        assert!(
            out.contains("Headers.set: a header name of 65 characters is an invalid header name."),
            "{out}"
        );
    }
}

/// A requested-certificates header that does not parse is refused without
/// its value (#1671): the sentence names a header value and its length in
/// characters.
#[cfg(feature = "auth")]
#[tokio::test]
async fn an_answers_refused_certificates_header_is_written_as_its_length_1671() {
    use bsv_rs::auth::{AuthMessage, MessageType, SimplifiedFetchTransport, Transport};
    use bsv_rs::primitives::PrivateKey;
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};
    let value = format!(r#"{{"certifiers":["{}"],"#, "MARKER1671".repeat(8));
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("x-bsv-auth-version", "0.1")
                .insert_header(
                    "x-bsv-auth-identity-key",
                    PrivateKey::random().public_key().to_hex().as_str(),
                )
                .insert_header("x-bsv-auth-signature", "3006020101020101")
                .insert_header("x-bsv-auth-message-type", "certificateRequest")
                .insert_header("x-bsv-auth-requested-certificates", value.as_str()),
        )
        .mount(&server)
        .await;
    let transport = SimplifiedFetchTransport::new(&server.uri());
    let mut message = AuthMessage::new(MessageType::General, PrivateKey::random().public_key());
    message.signature = Some(vec![48, 0]);
    message.payload = Some(
        bsv_rs::auth::transports::HttpRequest {
            request_id: [7; 32],
            method: "POST".into(),
            path: "/sendMessage".into(),
            search: String::new(),
            headers: vec![],
            body: vec![],
        }
        .to_payload(),
    );
    let error = transport.send(&message).await.unwrap_err();
    for out in [error.to_string(), format!("{error:?}")] {
        assert!(!out.contains("MARKER1671MARKER1671"), "{out}");
        assert!(
            out.contains(&format!(
                ": a header value of {} characters. ",
                value.chars().count()
            )),
            "{out}"
        );
    }
}

/// A general request of the authenticated transport, its path and search
/// the caller's.
#[cfg(feature = "auth")]
fn general_request(path: &str, search: &str) -> bsv_rs::auth::AuthMessage {
    use bsv_rs::auth::{AuthMessage, MessageType};
    let key = bsv_rs::primitives::PrivateKey::random().public_key();
    let mut message = AuthMessage::new(MessageType::General, key);
    message.signature = Some(vec![48, 0]);
    message.payload = Some(
        bsv_rs::auth::transports::HttpRequest {
            request_id: [7; 32],
            method: "POST".into(),
            path: path.into(),
            search: search.into(),
            headers: vec![],
            body: vec![],
        }
        .to_payload(),
    );
    message
}

/// A JSON text that breaks beside a marker is refused without a sample of
/// it (#1671), at the two doors whose refusal names the character that
/// could not be read: the handshake's answer body and a
/// requested-certificates header. The sentence names that one character,
/// its position and the text's length.
#[cfg(feature = "auth")]
#[tokio::test]
async fn a_json_text_that_breaks_beside_a_marker_carries_no_sample_of_it_1671() {
    use bsv_rs::auth::{AuthMessage, MessageType, SimplifiedFetchTransport, Transport};
    use bsv_rs::primitives::PrivateKey;
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};
    let text = r#"{"token":xMARKER1671,"more":"MARKER1671 after the break, well past it"}"#;
    let words = format!(
        "Unexpected token 'x' at position 9, a text of {} characters is not valid JSON",
        text.chars().count()
    );
    let key = PrivateKey::random().public_key();
    let handshake = AuthMessage::new(MessageType::InitialRequest, key.clone());
    let signed = ResponseTemplate::new(200)
        .insert_header("x-bsv-auth-version", "0.1")
        .insert_header("x-bsv-auth-identity-key", key.to_hex().as_str())
        .insert_header("x-bsv-auth-signature", "3006020101020101")
        .insert_header("x-bsv-auth-message-type", "certificateRequest")
        .insert_header("x-bsv-auth-requested-certificates", text);
    for (answer, message) in [
        (ResponseTemplate::new(200).set_body_string(text), handshake),
        (signed, general_request("/sendMessage", "")),
    ] {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(answer)
            .mount(&server)
            .await;
        let transport = SimplifiedFetchTransport::new(&server.uri());
        let error = transport.send(&message).await.unwrap_err();
        for out in [error.to_string(), format!("{error:?}")] {
            assert!(!out.contains("MARKER"), "{out}");
            assert!(out.ends_with(&words) || out.contains(&words), "{out}");
        }
    }
}

/// A query value as the request's URL holds it, percent-encoded.
#[cfg(any(feature = "auth", feature = "transaction"))]
const HELD: &str = "QZXJ%2FVWQ%20KZJX%2BQV%3D";
/// The same value decoded.
#[cfg(any(feature = "auth", feature = "transaction"))]
const DECODED: &str = "QZXJ/VWQ KZJX+QV=";

/// An answer's words that repeat the value of [`HELD`] raw, percent-decoded,
/// with its escapes in the other letter case, with an HTML entity and with
/// a JSON escape in it, and percent-encoded twice, at the path `path`.
#[cfg(any(feature = "auth", feature = "transaction"))]
fn every_form(path: &str) -> String {
    format!(
        "Cannot POST {path}?key={HELD}; raw {HELD}; decoded {DECODED}; \
         case QZXJ%2fVWQ%20KZJX%2bQV%3d; entity QZXJ&#47;VWQ KZJX&#43;QV&#61;; \
         json QZXJ\\u002fVWQ KZJX\\u002bQV\\u003d; twice QZXJ%252FVWQ%2520KZJX%252BQV%253D"
    )
}

/// The fixed words that stand for a withheld answer text of `bytes` bytes
/// where the URL given holds a secret part.
#[cfg(any(feature = "auth", feature = "transaction"))]
fn withheld(bytes: usize) -> String {
    format!("an answer text of {bytes} bytes is withheld: the request URL holds a secret part")
}

/// The fixed words that stand for a withheld answer text of `bytes` bytes
/// where the answer came from another URL than the one given.
#[cfg(all(feature = "auth", feature = "wallet"))]
fn withheld_elsewhere(bytes: usize) -> String {
    format!(
        "an answer text of {bytes} bytes is withheld: the answer came from another URL than the \
         one given"
    )
}

/// Neither form of an error holds a run of four bytes of the value, in the
/// form the URL holds it or decoded, and its `Display` holds `words`.
#[cfg(any(feature = "auth", feature = "transaction"))]
fn assert_withheld(display: &str, debug: &str, words: &str) {
    for out in [display, debug] {
        assert_no_run_of_four(out, HELD);
        assert_no_run_of_four(out, DECODED);
    }
    assert!(display.contains(words), "{words} not in {display}");
}

/// An unauthenticated answer to a request whose URL holds a query value of
/// eight bytes or more is refused with its status line's canonical phrase
/// and its body's length in fixed words, nothing of the body written,
/// whatever form of the value it repeats (#1671).
#[cfg(feature = "auth")]
#[tokio::test]
async fn an_unauthenticated_answer_to_a_url_with_a_secret_part_is_withheld_1671() {
    use bsv_rs::auth::{SimplifiedFetchTransport, Transport};
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};
    let server = MockServer::start().await;
    let address = server.address();
    let base = format!("http://{address}");
    let words = every_form("/v1/pay");
    Mock::given(method("POST"))
        .respond_with(
            ResponseTemplate::new(404)
                .insert_header("content-type", "text/plain")
                .set_body_string(words.clone()),
        )
        .mount(&server)
        .await;
    let transport = SimplifiedFetchTransport::new(&base);
    let error = transport
        .send(&general_request("/v1/pay", &format!("?key={HELD}")))
        .await
        .unwrap_err();
    let (display, debug) = (error.to_string(), format!("{error:?}"));
    assert_withheld(
        &display,
        &debug,
        &format!("Received HTTP 404 Not Found from http://{address}/v1/pay?<redacted> without"),
    );
    assert!(
        display.ends_with(&format!(" - body preview: {}", withheld(words.len()))),
        "{display}"
    );
}

/// An unauthenticated answer to a request whose URL holds a query under
/// eight bytes is written as it was: its preview the body's text (#1671).
#[cfg(feature = "auth")]
#[tokio::test]
async fn an_unauthenticated_answer_to_a_url_with_short_values_is_written_1671() {
    use bsv_rs::auth::{SimplifiedFetchTransport, Transport};
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};
    let server = MockServer::start().await;
    let base = format!("http://{}", server.address());
    let words = "Cannot POST /v1/pay?k=SVN77; the rest stands";
    Mock::given(method("POST"))
        .respond_with(
            ResponseTemplate::new(404)
                .insert_header("content-type", "text/plain")
                .set_body_string(words),
        )
        .mount(&server)
        .await;
    let error = SimplifiedFetchTransport::new(&base)
        .send(&general_request("/v1/pay", "?k=SVN77"))
        .await
        .unwrap_err();
    assert!(
        error
            .to_string()
            .ends_with(&format!(" - body preview: {words}")),
        "{error}"
    );
}

/// The three broadcasters' failure for `base`, each answering `status` with
/// `words` (ARC's 400 as a JSON body whose `detail` and `extraInfo` are the
/// words): (door, the failure).
#[cfg(feature = "transaction")]
#[allow(deprecated)] // ARC is deprecated and still a door that writes an answer's words.
async fn broadcast_failures(
    status: u16,
    words: &str,
    base_of: impl Fn(&str, std::net::SocketAddr) -> String,
) -> Vec<(&'static str, bsv_rs::transaction::BroadcastFailure)> {
    #[allow(deprecated)]
    use bsv_rs::transaction::ArcBroadcaster;
    use bsv_rs::transaction::{
        Broadcaster, TeranodeBroadcaster, WhatsOnChainBroadcaster, WocBroadcastNetwork,
    };
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};
    let tx = one_output();
    let mut out = Vec::new();
    for door in ["arc", "teranode", "whatsonchain"] {
        let server = MockServer::start().await;
        let base = base_of(door, *server.address());
        let answer = if door == "arc" && status == 400 {
            ResponseTemplate::new(status)
                .set_body_json(serde_json::json!({ "detail": words, "extraInfo": words }))
        } else {
            ResponseTemplate::new(status).set_body_string(words)
        };
        Mock::given(method("POST"))
            .respond_with(answer)
            .mount(&server)
            .await;
        let result = match door {
            "arc" => {
                ArcBroadcaster::new(&base, None)
                    .unwrap()
                    .broadcast(&tx)
                    .await
            }
            "teranode" => {
                TeranodeBroadcaster::new(&base, None)
                    .unwrap()
                    .broadcast(&tx)
                    .await
            }
            _ => {
                WhatsOnChainBroadcaster::with_base_url(&base, WocBroadcastNetwork::Mainnet, None)
                    .broadcast(&tx)
                    .await
            }
        };
        out.push((door, result.unwrap_err()));
    }
    out
}

/// A broadcaster's failure in the service's words, to a request whose URL
/// holds a query value of eight bytes or more, writes those words as the
/// fixed words with their length, in the description and in `more`,
/// whatever form of the value they repeat (#1671): the three broadcasters,
/// at a status that is the service's word and at one that is a fault of the
/// way.
#[cfg(feature = "transaction")]
#[tokio::test]
async fn a_broadcast_answer_to_a_url_with_a_secret_part_is_withheld_1671() {
    for status in [400, 503] {
        // The door appends its path to the base: the last member of the
        // base's query takes it as its value, so `key` stands alone.
        let words = every_form("/api/door");
        let base_of = |door: &str, address| format!("http://{address}/api/{door}?key={HELD}&to=");
        for (door, failure) in broadcast_failures(status, &words, base_of).await {
            assert_withheld(
                &failure.description,
                &format!("{failure:?}"),
                &withheld(words.len()),
            );
            assert_eq!(failure.code == "400", status == 400, "{door} {status}");
        }
    }
}

/// A broadcaster's failure in the service's words, to a request whose URL
/// holds no secret part, writes the words as received (#1671).
#[cfg(feature = "transaction")]
#[tokio::test]
async fn a_broadcast_answer_to_a_url_with_short_values_is_written_1671() {
    for status in [400, 503] {
        let words = "no route for /api?k=SEVEN77; the rest stands";
        // A door appends its path to the base, so a query in the base would
        // take the path into it: the base holds none.
        let base_of = |door: &str, address| format!("http://{address}/api/{door}");
        for (door, failure) in broadcast_failures(status, words, base_of).await {
            assert_eq!(failure.description, words, "{door} {status}");
        }
    }
}

/// A local server whose every POST is redirected (307, a relative
/// `Location` whose query holds a secret part) to `/dest`, which gives
/// `answer`: what a client given by the caller that follows redirects
/// receives from a URL the request was never given (#1671).
#[cfg(all(feature = "auth", feature = "wallet"))]
async fn redirected_to_a_secret(answer: wiremock::ResponseTemplate) -> wiremock::MockServer {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/dest"))
        .respond_with(answer)
        .with_priority(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .respond_with(
            ResponseTemplate::new(307).insert_header("location", "../dest?token=SECRET1234"),
        )
        .mount(&server)
        .await;
    server
}

/// The authenticated transport on a client that follows redirects: the
/// answer came from a URL whose query holds a secret part, so its status
/// text and its body are withheld, though the URL the transport was given
/// holds none (#1671).
#[cfg(all(feature = "auth", feature = "wallet"))]
#[tokio::test]
async fn an_auth_answer_from_a_redirect_to_a_secret_url_is_withheld_1671() {
    use bsv_rs::auth::{AuthMessage, MessageType, SimplifiedFetchTransport, Transport};
    let body = "denied: token SECRET1234 is not known";
    let server =
        redirected_to_a_secret(wiremock::ResponseTemplate::new(500).set_body_string(body)).await;
    let transport = SimplifiedFetchTransport::with_client(&server.uri(), reqwest::Client::new());
    let message = AuthMessage::new(
        MessageType::InitialRequest,
        bsv_rs::primitives::PrivateKey::random().public_key(),
    );
    let error = transport.send(&message).await.unwrap_err();
    assert_held(&error, &withheld_elsewhere(body.len()));
}

/// Neither form of `error` holds the redirect's secret value, and its
/// `Display` holds `words`.
#[cfg(all(feature = "auth", feature = "wallet"))]
fn assert_held(error: &bsv_rs::Error, words: &str) {
    let (display, debug) = (error.to_string(), format!("{error:?}"));
    assert!(!display.contains("SECRET1234"), "{display}");
    assert!(!debug.contains("SECRET1234"), "{debug}");
    assert!(display.contains(words), "{words} not in {display}");
}

/// The two HTTP wallet substrates on a client that follows redirects: an
/// error answer from a URL whose query holds a secret part is withheld, and
/// so is the message of a success's error frame through the wire (#1671).
#[cfg(all(feature = "auth", feature = "wallet"))]
#[tokio::test]
async fn a_wallet_answer_from_a_redirect_to_a_secret_url_is_withheld_1671() {
    use bsv_rs::wallet::substrates::{HttpWalletJson, HttpWalletWire};
    use bsv_rs::wallet::wire::{WalletCall, WalletWire, WireWriter};
    let words = "denied: token SECRET1234 is not known";
    let body = serde_json::json!({"message": words}).to_string();
    let server = redirected_to_a_secret(
        wiremock::ResponseTemplate::new(500).set_body_raw(body.clone(), "application/json"),
    )
    .await;
    let json = HttpWalletJson::with_client(
        reqwest::Client::new(),
        Some("app.example.com".into()),
        Some(server.uri()),
    )
    .unwrap()
    .get_height(Some("app.example.com"))
    .await
    .unwrap_err();
    assert_held(&json, &withheld_elsewhere(body.len()));
    let wire =
        HttpWalletWire::with_client(reqwest::Client::new(), None, Some(server.uri())).unwrap();
    let frame = [WalletCall::GetHeight as u8, 0];
    let error = wire.transmit_to_wallet(&frame).await.unwrap_err();
    assert_held(&error, &withheld_elsewhere(body.len()));
    // A success whose frame is an error frame: its message is withheld,
    // its code kept.
    let mut writer = WireWriter::new();
    writer.write_u8(6);
    writer.write_string(words);
    writer.write_var_int(0);
    let server = redirected_to_a_secret(
        wiremock::ResponseTemplate::new(200).set_body_bytes(writer.into_bytes()),
    )
    .await;
    let wire =
        HttpWalletWire::with_client(reqwest::Client::new(), None, Some(server.uri())).unwrap();
    let answer = wire.transmit_to_wallet(&frame).await.unwrap();
    let mut expected = WireWriter::new();
    expected.write_u8(6);
    expected.write_string(&withheld_elsewhere(words.len()));
    expected.write_var_int(0);
    assert_eq!(answer, expected.into_bytes());
}

/// A local server on a port the system gives whose every POST is
/// redirected (307) to `/mid?token=SECRET1234`, which is redirected (307)
/// to `/end`, which gives `answer`: an answer through two URLs other than
/// the one given, the middle one with a secret part and the last without
/// (#1671).
#[cfg(all(feature = "auth", feature = "wallet"))]
async fn redirected_through_a_secret(answer: wiremock::ResponseTemplate) -> wiremock::MockServer {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/end"))
        .respond_with(answer)
        .with_priority(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/mid"))
        .respond_with(ResponseTemplate::new(307).insert_header("location", "/end"))
        .with_priority(2)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(307).insert_header("location", "/mid?token=SECRET1234"))
        .mount(&server)
        .await;
    server
}

/// The authenticated transport on a client that follows redirects: an
/// answer that came through a URL with a secret part to one without is
/// withheld, since the URL it came from is not the URL given; an answer
/// from the URL given, which holds no secret part, is written (#1671).
#[cfg(all(feature = "auth", feature = "wallet"))]
#[tokio::test]
async fn an_auth_answer_from_another_url_than_the_one_given_is_withheld_1671() {
    use bsv_rs::auth::{AuthMessage, MessageType, SimplifiedFetchTransport, Transport};
    let body = "denied: the request is not known";
    let message = AuthMessage::new(
        MessageType::InitialRequest,
        bsv_rs::primitives::PrivateKey::random().public_key(),
    );
    let server =
        redirected_through_a_secret(wiremock::ResponseTemplate::new(500).set_body_string(body))
            .await;
    let transport = SimplifiedFetchTransport::with_client(&server.uri(), reqwest::Client::new());
    let error = transport.send(&message).await.unwrap_err();
    assert_held(&error, &withheld_elsewhere(body.len()));
    assert!(!error.to_string().contains(body), "{error}");
    let direct = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("POST"))
        .respond_with(wiremock::ResponseTemplate::new(500).set_body_string(body))
        .mount(&direct)
        .await;
    let transport = SimplifiedFetchTransport::with_client(&direct.uri(), reqwest::Client::new());
    let error = transport.send(&message).await.unwrap_err();
    assert!(error.to_string().contains(body), "{error}");
}

/// The two HTTP wallet substrates on a client that follows redirects: an
/// error answer that came through a URL with a secret part to one without
/// is withheld; an answer from the URL given is written (#1671).
#[cfg(all(feature = "auth", feature = "wallet"))]
#[tokio::test]
async fn a_wallet_answer_from_another_url_than_the_one_given_is_withheld_1671() {
    use bsv_rs::wallet::substrates::{HttpWalletJson, HttpWalletWire};
    use bsv_rs::wallet::wire::{WalletCall, WalletWire};
    let words = "denied: the request is not known";
    let body = serde_json::json!({"message": words}).to_string();
    let answer =
        || wiremock::ResponseTemplate::new(500).set_body_raw(body.clone(), "application/json");
    let frame = [WalletCall::GetHeight as u8, 0];
    let server = redirected_through_a_secret(answer()).await;
    let json = HttpWalletJson::with_client(
        reqwest::Client::new(),
        Some("app.example.com".into()),
        Some(server.uri()),
    )
    .unwrap()
    .get_height(Some("app.example.com"))
    .await
    .unwrap_err();
    assert_held(&json, &withheld_elsewhere(body.len()));
    let wire =
        HttpWalletWire::with_client(reqwest::Client::new(), None, Some(server.uri())).unwrap();
    let error = wire.transmit_to_wallet(&frame).await.unwrap_err();
    assert_held(&error, &withheld_elsewhere(body.len()));
    let direct = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("POST"))
        .respond_with(answer())
        .mount(&direct)
        .await;
    let json = HttpWalletJson::with_client(
        reqwest::Client::new(),
        Some("app.example.com".into()),
        Some(direct.uri()),
    )
    .unwrap()
    .get_height(Some("app.example.com"))
    .await
    .unwrap_err();
    assert!(json.to_string().contains(words), "{json}");
    let wire =
        HttpWalletWire::with_client(reqwest::Client::new(), None, Some(direct.uri())).unwrap();
    let error = wire.transmit_to_wallet(&frame).await.unwrap_err();
    assert!(error.to_string().contains(words), "{error}");
}

/// A Teranode rejection whose request URL makes the failure withheld,
/// carrying a sixteen-digit number in its body, writes no digit of it: a
/// number the service sent is left out of `more` (#1671).
#[cfg(feature = "transaction")]
#[tokio::test]
async fn a_withheld_broadcast_failure_writes_no_number_it_received_1671() {
    use bsv_rs::transaction::{Broadcaster, TeranodeBroadcaster};
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};
    let server = MockServer::start().await;
    let body = serde_json::json!({"txStatus": "REJECTED", "status": 4_815_162_342_424_242_i64});
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&body))
        .mount(&server)
        .await;
    let url = server.uri().replace("http://", "http://u:SECRET12@");
    let failure = TeranodeBroadcaster::new(&url, None)
        .unwrap()
        .broadcast(&one_output())
        .await
        .unwrap_err();
    let shown = format!("{failure:?}");
    assert_eq!(failure.code, "REJECTED", "{shown}");
    assert_eq!(
        failure.more,
        Some(serde_json::json!({"txStatus": "REJECTED"})),
        "{shown}"
    );
    assert!(!shown.contains("4815"), "{shown}");
}

/// A broadcaster's failure whose request URL holds a secret part writes its
/// `code` and `more`'s `txStatus` only where the service's word is one of
/// the broadcaster's fixed status words, at ARC and at Teranode: a word
/// with a URL in it, and a word that is no fixed word, withheld with their
/// lengths; a fixed word written; a text of 64 hex digits under a member
/// other than `competingTxs` withheld (#1671).
#[cfg(feature = "transaction")]
#[tokio::test]
#[allow(deprecated)]
async fn a_broadcast_status_word_is_written_only_when_it_is_a_fixed_word_1671() {
    #[allow(deprecated)]
    use bsv_rs::transaction::ArcBroadcaster;
    use bsv_rs::transaction::{BroadcastFailure, Broadcaster, TeranodeBroadcaster};
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};
    async fn failures(body: serde_json::Value) -> [BroadcastFailure; 2] {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_json(&body))
            .mount(&server)
            .await;
        let url = server.uri().replace("http://", "http://u:SECRET12@");
        let tx = one_output();
        [
            ArcBroadcaster::new(&url, None)
                .unwrap()
                .broadcast(&tx)
                .await
                .unwrap_err(),
            TeranodeBroadcaster::new(&url, None)
                .unwrap()
                .broadcast(&tx)
                .await
                .unwrap_err(),
        ]
    }
    for word in [
        "ORPHAN http://u:SECRET12@host/v1/tx",
        "SEEN_IN_ORPHAN_MEMPOOL",
    ] {
        for failure in failures(serde_json::json!({"txStatus": word})).await {
            let shown = format!("{failure:?}");
            assert!(!shown.contains("SECRET"), "{shown}");
            assert_eq!(failure.code, withheld(word.len()), "{shown}");
            if let Some(status) = failure.more.as_ref().and_then(|m| m.get("txStatus")) {
                assert_eq!(status, &serde_json::json!(withheld(word.len())), "{shown}");
            }
        }
    }
    let hex = "cd".repeat(32);
    for failure in failures(serde_json::json!({"txStatus": "REJECTED", "extraInfo": hex})).await {
        let shown = format!("{failure:?}");
        assert_eq!(failure.code, "REJECTED", "{shown}");
        if let Some(status) = failure.more.as_ref().and_then(|m| m.get("txStatus")) {
            assert_eq!(status, "REJECTED", "{shown}");
        }
        if let Some(info) = failure.more.as_ref().and_then(|m| m.get("extraInfo")) {
            assert_eq!(info, &serde_json::json!(withheld(hex.len())), "{shown}");
        }
        assert!(!shown.contains(&hex), "{shown}");
    }
}
