//! #1488: the reference's multipart payment transport, both halves. The
//! builder's bytes and the door's reader against the reference's recording
//! (`vectors/payment_multipart_1488.json`, written by
//! `support/payment_multipart_1488.mjs` at `ts-stack@57c5f130`), a round trip
//! over generated requests against a plain oracle, and `AuthFetch` with the
//! opt-in transport (`AuthFetchOptions::with_payment_transport`) paying a 402
//! that offers the multipart transport with a body the door reads back.
//!
//! By default the client makes and carries the payment as the published
//! client does, whole: one `createAction` the wallet sends, the payment in
//! the `x-bsv-payment` header, a payment past the 262,144 bytes the client's
//! own request reader holds it to made and sent before that refusal and
//! handed back, a 402 offering the multipart transport alone refused before
//! any wallet call
//! (`the_default_makes_and_carries_the_payment_as_the_published_client_1488`,
//! `the_default_makes_a_payment_past_the_request_readers_header_bound_then_hands_it_back_1488`,
//! `the_default_refuses_a_multipart_only_402_before_the_wallet_1488`), and no
//! combination of the options reaches the transport without the prepared
//! order (`the_transport_is_never_on_without_the_prepared_order_1488`).
//!
//! With the opt-in on, every path of the paid client from the wallet's
//! `createAction` to its end, each with the test that holds it (the client
//! module below, and `auth_fetch_payment_wait_1060.rs` for what follows a
//! submission). Every
//! path that ends with an action created and not aborted says so in its
//! refusal, and hands the payment back where its id is known:
//! - the identity key refused: no action is created
//!   (`an_identity_key_refused_makes_no_payment_1488`);
//! - prepared, carried, within the payload bound and submitted: presented
//!   (`the_opt_in_makes_the_action_unsent_and_submits_it_once_1488`,
//!   `a_402_offering_multipart_is_paid_with_a_body_the_door_reads_1488`,
//!   `a_second_presentation_sends_the_same_multipart_bytes_1488`);
//! - submitted and not confirmed (a result naming another txid, two results,
//!   none, an error, `sending`, `failed`): handed back, never presented and
//!   never aborted (`a_submission_not_confirmed_hands_back_the_payment_1488`);
//! - not carried (past the header bound, a multipart request to a
//!   header-only server, a GET needing multipart, past the header budget, past
//!   the body bound): aborted by its txid, refused, nothing submitted
//!   (`a_payment_past_the_header_bound_to_a_header_only_server_is_aborted_unsent_1488`
//!   and the four tests after it);
//! - carried and its frame past the payload bound: aborted, nothing submitted
//!   (`a_prepared_request_past_the_payload_bound_is_aborted_before_submission_1488`);
//! - no transaction, or one past 16 MiB: aborted by the signable reference or
//!   the txid (`an_action_without_a_transaction_is_aborted_by_its_signable_reference_1488`,
//!   `an_action_past_16_mib_is_named_by_its_reported_txid_alone_1488`);
//! - no reported txid: aborted by the Atomic BEEF's subject
//!   (`an_unreported_txid_is_aborted_by_the_atomic_subject_1488`);
//! - the abort failing or answering `false`: the refusal names the action
//!   and says it was not aborted, a payment whose id is known handed back
//!   (`an_abort_not_confirmed_hands_back_the_payment_1488`, with an empty
//!   header where no transaction was read,
//!   `an_abort_not_confirmed_without_a_transaction_hands_back_an_empty_header_1488`,
//!   and the signable
//!   reference's in the words of
//!   `an_action_without_a_transaction_is_aborted_by_its_signable_reference_1488`);
//! - nothing naming the action: no abort is asked and the refusal says so
//!   (`an_action_nothing_names_is_refused_as_not_aborted_1488`);
//! - a later 402: re-prepared, or the payment handed back
//!   (`a_later_402_offering_only_the_other_transport_prepares_the_request_again_1488`,
//!   `a_later_402_offering_no_transport_the_payment_fits_hands_it_back_1488`).
#![cfg(feature = "auth")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test assertions.

use bsv_rs::auth::utils::{payment_boundary, BODY_PART_NAME, PAYMENT_PART_NAME};
use bsv_rs::auth::{build_multipart_payment, parse_multipart_payment, PaymentTransportError};
use serde_json::Value;

fn vector() -> Value {
    serde_json::from_str(include_str!("vectors/payment_multipart_1488.json")).unwrap()
}

fn bytes(value: &Value) -> Option<Vec<u8>> {
    value.as_str().map(|text| hex::decode(text).unwrap())
}

fn size(value: &Value) -> usize {
    usize::try_from(value.as_u64().unwrap()).unwrap()
}

/// The reference's outcome against ours: the error's code and words, where
/// the reference's strict UTF-8 decoder throws its own `TypeError`, read as
/// this crate's transport class with the decoder's words.
fn assert_refusal(name: &Value, error: &PaymentTransportError, expected: &Value) {
    let words = expected["message"]
        .as_str()
        .unwrap_or("<the reference answered>");
    assert_eq!(error.message(), words, "{name}");
    match expected["code"].as_str() {
        Some("ERR_ENCODING_INVALID_ENCODED_DATA") => {
            assert_eq!(error.code(), "ERR_PAYMENT_TRANSPORT", "{name}");
        }
        code => assert_eq!(Some(error.code()), code, "{name}"),
    }
    assert_eq!(error.is_size(), error.code() == "ERR_PAYMENT_SIZE");
}

#[test]
fn the_builder_writes_the_references_bytes_1488() {
    let vector = vector();
    let cases = vector["builder"].as_array().unwrap();
    assert_ne!(cases.as_slice(), <[Value; 0]>::default());
    for case in cases {
        let name = &case["name"];
        let payload = case["payload"].as_object().map(|payload| {
            (
                hex::decode(payload["body"].as_str().unwrap()).unwrap(),
                payload["content_type"].as_str().unwrap().to_owned(),
            )
        });
        let got = build_multipart_payment(
            case["payment_json"].as_str().unwrap(),
            payload.as_ref().map(|(b, t)| (b.as_slice(), t.as_str())),
            size(&case["maximum_bytes"]),
            case["boundary"].as_str().unwrap(),
        );
        let outcome = &case["outcome"];
        match got {
            Ok((content_type, body)) => {
                assert_eq!(content_type, outcome["ok"]["content_type"], "{name}");
                assert_eq!(Some(body), bytes(&outcome["ok"]["body"]), "{name}");
            }
            Err(error) => assert_refusal(name, &error, &outcome["error"]),
        }
    }
}

#[test]
fn the_reader_answers_as_the_references_door_reads_1488() {
    let vector = vector();
    let cases = vector["reader"].as_array().unwrap();
    assert_ne!(cases.as_slice(), <[Value; 0]>::default());
    for case in cases {
        let name = &case["name"];
        let got = parse_multipart_payment(
            &bytes(&case["body"]).unwrap(),
            case["content_type"].as_str().unwrap(),
            size(&case["max_body_bytes"]),
            size(&case["max_payment_bytes"]),
        );
        let outcome = &case["outcome"];
        match got {
            Ok(Some(payment)) => {
                let ok = &outcome["ok"];
                assert!(ok.is_object(), "{name}: the reference answered {outcome}");
                assert_eq!(payment.payment_json(), ok["payment_json"], "{name}");
                assert_eq!(
                    payment.body().map(<[u8]>::to_vec),
                    bytes(&ok["body"]),
                    "{name}"
                );
                assert_eq!(
                    payment.content_type(),
                    ok["content_type"].as_str(),
                    "{name}"
                );
            }
            Ok(None) => assert_eq!(outcome["missing"], true, "{name}: {outcome}"),
            Err(error) => assert_refusal(name, &error, &outcome["error"]),
        }
    }
}

/// A small deterministic generator: the property's inputs are the same on
/// every run and every target.
struct Draw(u64);

impl Draw {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % n as u64).unwrap()
    }
    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }
}

const BOUNDARY: &str = "----BsvPayment0011223344556677";

/// The plain form of a part, written here from the format's definition and
/// sharing no code with the builder.
fn oracle_part(name: &str, content_type: &str, bytes: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"{name}\"\r\nContent-Type: {content_type}\r\n\r\n"
    )
    .into_bytes();
    out.extend_from_slice(bytes);
    out.extend_from_slice(b"\r\n");
    out
}

fn oracle_body(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut out: Vec<u8> = parts.concat();
    out.extend_from_slice(format!("--{BOUNDARY}--\r\n").as_bytes());
    out
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn what_the_builder_writes_the_reader_reads_over_generated_requests_1488() {
    let pieces: [&[u8]; 9] = [
        b"a",
        b"{\"x\":1}",
        "雪".as_bytes(),
        b"\r\n",
        b"--",
        b"\r\n--",
        b"\r\n----BsvPayment0011223344556677x",
        b"----BsvPayment0011223344556677",
        b"\x00\xff",
    ];
    let types = [
        "application/octet-stream",
        "text/plain",
        "application/json; charset=utf-8",
        "multipart/form-data; boundary=inner",
    ];
    let mut draw = Draw(0x1488_1488_1488_1488);
    let (mut read, mut collided, mut reversed) = (0, 0, 0);
    for _ in 0..3000 {
        let build = |draw: &mut Draw| -> Vec<u8> {
            (0..draw.below(6))
                .flat_map(|_| draw.pick(&pieces).to_vec())
                .collect()
        };
        let payment_bytes = build(&mut draw);
        let payment = String::from_utf8_lossy(&payment_bytes).into_owned();
        let payload = (draw.below(3) > 0).then(|| (build(&mut draw), *draw.pick(&types)));
        let got = build_multipart_payment(
            &payment,
            payload.as_ref().map(|(b, t)| (b.as_slice(), *t)),
            1 << 20,
            BOUNDARY,
        );
        let delimiter = format!("--{BOUNDARY}");
        let delimiter_inside = contains(payment.as_bytes(), delimiter.as_bytes())
            || payload
                .as_ref()
                .is_some_and(|(b, _)| contains(b, delimiter.as_bytes()));
        if delimiter_inside {
            assert_eq!(
                got.unwrap_err().message(),
                "Multipart boundary collides with payload."
            );
            collided += 1;
            continue;
        }
        let (content_type, body) = got.unwrap();
        assert_eq!(payment_boundary(&content_type).unwrap(), BOUNDARY);
        let mut parts = vec![oracle_part(
            PAYMENT_PART_NAME,
            "application/json",
            payment.as_bytes(),
        )];
        if let Some((bytes, kind)) = &payload {
            parts.push(oracle_part(BODY_PART_NAME, kind, bytes));
        }
        assert_eq!(
            body,
            oracle_body(&parts),
            "the builder's bytes are the format's"
        );
        let read_back = parse_multipart_payment(&body, &content_type, 1 << 20, 1 << 20)
            .unwrap()
            .unwrap();
        // A leading byte order mark is the decoder's to drop.
        let expected = payment.strip_prefix('\u{feff}').unwrap_or(&payment);
        assert_eq!(read_back.payment_json(), expected);
        assert_eq!(
            read_back.body(),
            payload.as_ref().map(|(b, _)| b.as_slice())
        );
        assert_eq!(read_back.content_type(), payload.as_ref().map(|(_, t)| *t));
        read += 1;
        if parts.len() == 2 {
            parts.reverse();
            let other =
                parse_multipart_payment(&oracle_body(&parts), &content_type, 1 << 20, 1 << 20)
                    .unwrap()
                    .unwrap();
            assert_eq!(other, read_back, "the parts in either order");
            reversed += 1;
        }
    }
    assert!(
        read > 1000 && collided > 100 && reversed > 500,
        "{read} {collided} {reversed}"
    );
}

#[cfg(all(feature = "http", feature = "wallet"))]
#[path = "support/auth_fetch_423/mod.rs"]
mod support;

#[cfg(all(feature = "http", feature = "wallet"))]
mod client {
    use super::support::{default_txid, Abort, Environment, Submit};
    use bsv_rs::auth::transports::HttpRequest;
    use bsv_rs::auth::{
        parse_multipart_payment, AuthFetchOptions, MessageType, PaymentTransportLimits,
    };
    use bsv_rs::primitives::to_base64;
    use bsv_rs::transaction::{Beef, Transaction};
    use bsv_rs::wallet::SendWithResultStatus;

    /// The options with the opt-in transport on at the reference's figures:
    /// every test of this module runs with it (#1488).
    fn on() -> AuthFetchOptions {
        AuthFetchOptions::default().with_payment_transport(PaymentTransportLimits::default())
    }

    /// The harness's wallet reporting [`default_txid`] for its prepared
    /// payment, so the payment can be submitted.
    fn armed(env: Environment) -> Environment {
        *env.reported_txid.lock().unwrap() = Some(default_txid());
        env
    }

    async fn env_new(name: &str) -> Environment {
        armed(Environment::new(name).await)
    }

    async fn env_with_payment_header(name: &str, header: (&str, &str)) -> Environment {
        armed(Environment::with_payment_header(name, header).await)
    }

    async fn env_with_offers(name: &str, offers: &[&str]) -> Environment {
        armed(Environment::with_offers(name, offers).await)
    }

    /// The request each paid presentation sent, read back from its frame.
    fn paid_requests(env: &Environment) -> Vec<HttpRequest> {
        env.sent
            .lock()
            .unwrap()
            .iter()
            .filter(|m| m.message_type == MessageType::General)
            .skip(1)
            .map(|m| HttpRequest::from_payload(m.payload.as_ref().unwrap()).unwrap())
            .collect()
    }

    fn header<'a>(request: &'a HttpRequest, name: &str) -> Option<&'a str> {
        request
            .headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    /// The 402 offers the multipart transport (alone, or beside the header
    /// with a payment past the header bound): the paid request is a
    /// `multipart/form-data` body whose payment the door's reader reads back
    /// as the payment made, beside the request's own bytes and type.
    #[tokio::test]
    async fn a_402_offering_multipart_is_paid_with_a_body_the_door_reads_1488() {
        for (offered, transaction) in [
            ("multipart", vec![1, 2, 3]),
            ("header,multipart", vec![7; 6300]),
        ] {
            let env =
                env_with_payment_header("payment", ("x-bsv-payment-transports", offered)).await;
            *env.action_tx.lock().unwrap() = transaction.clone();
            let own = "{ \"snow\": \"\u{96ea}\" }".as_bytes().to_vec();
            let options = on()
                .with_method(Some("POST".into()))
                .with_headers([("Content-Type".to_owned(), "application/json".to_owned())])
                .with_body(Some(own.clone()));
            env.client.fetch(&env.url(), options).await.unwrap();
            assert_eq!(env.actions.lock().unwrap().len(), 1, "{offered}");
            let sent = paid_requests(&env);
            assert!(!sent.is_empty(), "{offered}");
            let request = &sent[0];
            assert_eq!(header(request, "x-bsv-payment"), None, "{offered}");
            let content_type = header(request, "content-type").unwrap();
            assert!(content_type.starts_with("multipart/form-data; boundary=----BsvPayment"));
            let payment = parse_multipart_payment(&request.body, content_type, 7 << 20, 4 << 20)
                .unwrap()
                .unwrap();
            let json: serde_json::Value = serde_json::from_str(payment.payment_json()).unwrap();
            assert_eq!(
                json["transaction"],
                bsv_rs::primitives::to_base64(&transaction),
                "{offered}"
            );
            assert_eq!(payment.body(), Some(own.as_slice()));
            assert_eq!(payment.content_type(), Some("application/json"));
            // Every presentation of the payment sends the same bytes.
            assert!(sent.iter().all(|r| r.body == request.body), "{offered}");
        }
    }

    /// The one sentence a preparation that cannot carry the request is
    /// refused in, its action aborted unsent (`ts-stack@57c5f130`
    /// `AuthFetch.ts:1229-1235`).
    const PREPARATION_REFUSED: &str =
        "Payment preparation could not produce a deliverable request; no broadcast was requested.";

    /// A refusal after the action is created and before it is sent: the
    /// wallet created one action, was asked to abort it by its txid, sent
    /// nothing, and no paid request left.
    async fn refused_unsent(env: &Environment, options: AuthFetchOptions) {
        let error = refused_naming(env, options, Some(default_txid().to_string())).await;
        assert_eq!(error, bsv_rs::Error::AuthError(PREPARATION_REFUSED.into()));
    }

    /// A refusal after the action is created: one action, the abort asked by
    /// `reference` (none where it is `None`), nothing submitted, no paid
    /// request; the refusal returned.
    async fn refused_naming(
        env: &Environment,
        options: AuthFetchOptions,
        reference: Option<String>,
    ) -> bsv_rs::Error {
        let error = env.client.fetch(&env.url(), options).await.unwrap_err();
        assert_eq!(
            env.actions.lock().unwrap().len(),
            1,
            "created once; the refusal: {error:?}"
        );
        assert_eq!(
            *env.aborts.lock().unwrap(),
            reference.into_iter().collect::<Vec<_>>(),
            "the abort's reference; the refusal: {error:?}"
        );
        assert!(
            env.sends.lock().unwrap().is_empty(),
            "never sent; the refusal: {error:?}"
        );
        assert!(
            paid_requests(env).is_empty(),
            "never presented; the refusal: {error:?}"
        );
        error
    }

    /// The words a refusal adds where the wallet did not confirm the abort.
    fn not_aborted(reference: &str) -> String {
        format!(
            "{PREPARATION_REFUSED} The wallet did not confirm the abort of action {reference}: \
             it may still stand in the wallet and was not aborted."
        )
    }

    fn post() -> AuthFetchOptions {
        on().with_method(Some("POST".into()))
    }

    /// A response deadline far past any honest run, for a test whose unpaid
    /// request carries megabytes. The harness's deadline of 30 s bounds
    /// each round trip, so on a slow or loaded runner such a request could
    /// end in `Timed out waiting for authenticated response.` before the 402
    /// came back, with no action made, and the refusal the test reads would
    /// be the deadline's and not the preparation's. The transport's own
    /// request timeout of 30 s still bounds each send, and ten minutes still
    /// ends a test that hangs.
    const NO_DEADLINE_MS: u64 = 600_000;

    /// A payment past the header bound to a server that offers the header
    /// alone cannot be carried: the action is created unsent, aborted, and
    /// the request refused in the reference's sentence.
    #[tokio::test]
    async fn a_payment_past_the_header_bound_to_a_header_only_server_is_aborted_unsent_1488() {
        let env = env_with_payment_header("payment", ("x-bsv-payment-transports", "header")).await;
        *env.action_tx.lock().unwrap() = vec![7; 6300];
        refused_unsent(&env, post()).await;
    }

    /// A multipart request to a server offering the header alone: the
    /// preparation refuses it once the action is created, as the reference's
    /// does, and the action is aborted.
    #[tokio::test]
    async fn a_multipart_request_to_a_header_only_server_is_aborted_unsent_1488() {
        let env = env_with_payment_header("payment", ("x-bsv-payment-transports", "header")).await;
        let options = post()
            .with_headers([(
                "content-type".to_owned(),
                "multipart/form-data; boundary=inner".to_owned(),
            )])
            .with_body(Some(b"--inner\r\nx\r\n--inner--".to_vec()));
        refused_unsent(&env, options).await;
    }

    /// A GET whose payment is past the header bound, to a server offering
    /// both transports, needs the multipart transport a GET cannot carry.
    #[tokio::test]
    async fn a_get_whose_payment_needs_multipart_is_aborted_unsent_1488() {
        let env =
            env_with_payment_header("payment", ("x-bsv-payment-transports", "header,multipart"))
                .await;
        *env.action_tx.lock().unwrap() = vec![7; 6300];
        refused_unsent(&env, on()).await;
    }

    /// A payment whose header takes the request past the aggregate header
    /// budget (16 KiB with its 4 KiB reserve): the caller's own headers fit
    /// it, the payment's does not.
    #[tokio::test]
    async fn a_payment_past_the_header_budget_is_aborted_unsent_1488() {
        let env = env_with_payment_header("payment", ("x-bsv-payment-transports", "header")).await;
        *env.action_tx.lock().unwrap() = vec![7; 3000];
        let options = post().with_headers([("x-bsv-pad".to_owned(), "a".repeat(9000))]);
        refused_unsent(&env, options).await;
    }

    /// A body that fits the body bound alone and passes it once the payment
    /// part and its framing are added.
    #[tokio::test]
    async fn a_body_past_the_body_bound_with_its_part_is_aborted_unsent_1488() {
        let mut env =
            env_with_payment_header("payment", ("x-bsv-payment-transports", "multipart")).await;
        env.client = env.client.with_response_timeout_ms(NO_DEADLINE_MS);
        let options = post()
            .with_headers([("content-type".to_owned(), "text/plain".to_owned())])
            .with_body(Some(vec![b'a'; 7 * 1024 * 1024 - 64]));
        refused_unsent(&env, options).await;
    }

    /// Limits outside the reference's ranges are refused before any wallet
    /// call, in its words (`resolvePaymentTransportLimits`,
    /// `paymentTransport.ts:48-66`).
    #[tokio::test]
    async fn limits_outside_their_range_are_refused_before_the_wallet_1488() {
        for (limits, refusal) in [
            (
                PaymentTransportLimits::default().with_max_payment_header_bytes(8193),
                "maxPaymentHeaderBytes cannot exceed 8192",
            ),
            (
                PaymentTransportLimits::default().with_max_body_bytes(0),
                "maxBodyBytes must be an integer from 1 through 16777216",
            ),
        ] {
            let env = env_new("payment").await;
            let options = post().with_payment_transport(limits);
            assert_eq!(
                env.client.fetch(&env.url(), options).await.unwrap_err(),
                bsv_rs::Error::AuthError(refusal.into())
            );
            assert!(env.actions.lock().unwrap().is_empty(), "{refusal}");
            assert!(env.payment_keys.lock().unwrap().is_empty(), "{refusal}");
            assert!(env.aborts.lock().unwrap().is_empty(), "{refusal}");
        }
    }

    /// A later 402 that offers only the other transport: the payment made is
    /// prepared again from the original request and presented by it, with no
    /// second action and no second submission (`AuthFetch.ts:1015-1059`).
    #[tokio::test]
    async fn a_later_402_offering_only_the_other_transport_prepares_the_request_again_1488() {
        let env = env_with_offers("payment", &["header", "multipart"]).await;
        env.client.fetch(&env.url(), post()).await.unwrap();
        let sent = paid_requests(&env);
        assert_eq!(sent.len(), 2);
        let presented = header(&sent[0], "x-bsv-payment").unwrap().to_owned();
        assert_eq!(header(&sent[1], "x-bsv-payment"), None);
        let content_type = header(&sent[1], "content-type").unwrap();
        let payment = parse_multipart_payment(&sent[1].body, content_type, 7 << 20, 4 << 20)
            .unwrap()
            .unwrap();
        assert_eq!(payment.payment_json(), presented, "the same payment");
        assert_eq!(env.actions.lock().unwrap().len(), 1);
        assert_eq!(env.sends.lock().unwrap().len(), 1);
    }

    /// A later 402 that offers no transport the payment can be carried by (a
    /// GET to a server now offering multipart alone): the payment, sent by
    /// then, is handed back in the reference's words.
    #[tokio::test]
    async fn a_later_402_offering_no_transport_the_payment_fits_hands_it_back_1488() {
        let env = env_with_offers("payment", &["header", "multipart"]).await;
        let error = env.client.fetch(&env.url(), on()).await.unwrap_err();
        let bsv_rs::Error::PaymentUnresolved(record) = error else {
            panic!("{error:?}");
        };
        assert_eq!(
            record.message,
            "The authenticated server no longer supports a deliverable transport for this \
             existing payment."
        );
        assert_eq!(record.txid, Some(default_txid()));
        assert_eq!(paid_requests(&env).len(), 1);
        assert_eq!(env.actions.lock().unwrap().len(), 1);
        assert!(env.aborts.lock().unwrap().is_empty(), "sent: never aborted");
    }

    /// A second paid answer that still asks for payment: the multipart
    /// payment is presented again in the same bytes, from one action and one
    /// submission.
    #[tokio::test]
    async fn a_second_presentation_sends_the_same_multipart_bytes_1488() {
        let env = env_with_offers("payment", &["multipart", "multipart"]).await;
        let options = post()
            .with_headers([("content-type".to_owned(), "text/plain".to_owned())])
            .with_body(Some(b"own".to_vec()));
        env.client.fetch(&env.url(), options).await.unwrap();
        let sent = paid_requests(&env);
        assert_eq!(sent.len(), 2);
        assert_eq!(sent[0].body, sent[1].body);
        assert_eq!(
            header(&sent[0], "content-type"),
            header(&sent[1], "content-type")
        );
        assert_eq!(env.actions.lock().unwrap().len(), 1);
        assert_eq!(env.sends.lock().unwrap().len(), 1);
    }

    /// The client's identity is asked before the action: a wallet that
    /// refuses it makes no payment (`AuthFetch.ts:1116-1120`). The identity
    /// request of index 1 is the payment's, index 0 the handshake's.
    #[tokio::test]
    async fn an_identity_key_refused_makes_no_payment_1488() {
        let env = env_new("payment").await;
        env.answers.lock().unwrap().identity_fails_at = Some(1);
        let error = env.client.fetch(&env.url(), post()).await.unwrap_err();
        assert_eq!(
            error,
            bsv_rs::Error::WalletError("identity key refused".into())
        );
        assert!(env.actions.lock().unwrap().is_empty(), "no action");
        assert!(
            env.payment_keys.lock().unwrap().is_empty(),
            "no key derived"
        );
        assert!(env.sends.lock().unwrap().is_empty());
        assert!(env.aborts.lock().unwrap().is_empty());
        assert!(paid_requests(&env).is_empty());
    }

    /// A submission the wallet does not confirm, each condition on its own
    /// (`submitPreparedPayment`, `AuthFetch.ts:1247-1275`): the payment is
    /// handed back, never presented and never aborted.
    #[tokio::test]
    async fn a_submission_not_confirmed_hands_back_the_payment_1488() {
        for (label, answer) in [
            ("another txid", Submit::OtherTxid),
            ("two results", Submit::TwoResults),
            ("no result", Submit::NoResults),
            ("an error", Submit::Fails),
            ("sending", Submit::Status(SendWithResultStatus::Sending)),
            ("failed", Submit::Status(SendWithResultStatus::Failed)),
        ] {
            let env = env_new("payment").await;
            env.answers.lock().unwrap().submit = Some(answer);
            let error = env.client.fetch(&env.url(), post()).await.unwrap_err();
            let bsv_rs::Error::PaymentUnresolved(record) = error else {
                panic!("{label}: {error:?}");
            };
            assert_eq!(
                record.message,
                "Payment submission was not confirmed. Reconcile this transaction before \
                 retrying.",
                "{label}"
            );
            assert_eq!(record.txid, Some(default_txid()), "{label}");
            assert_eq!(env.sends.lock().unwrap().len(), 1, "{label}");
            assert!(env.aborts.lock().unwrap().is_empty(), "{label}");
            assert!(paid_requests(&env).is_empty(), "{label}");
        }
    }

    /// The prepared request's frame passes the payload bound once the
    /// payment is added: the bound is judged before the submission, so the
    /// action is aborted and nothing is sent (`AuthFetch.ts:1194-1202`).
    #[tokio::test]
    async fn a_prepared_request_past_the_payload_bound_is_aborted_before_submission_1488() {
        let mut env =
            env_with_payment_header("payment", ("x-bsv-payment-transports", "header")).await;
        env.client = env
            .client
            .with_max_response_bytes(1 << 20)
            .unwrap()
            .with_response_timeout_ms(NO_DEADLINE_MS);
        let options = post()
            .with_headers([("content-type".to_owned(), "text/plain".to_owned())])
            .with_body(Some(vec![b'a'; 16 * 1024 * 1024 - 128]))
            .with_payment_transport(
                PaymentTransportLimits::default().with_max_body_bytes(16 * 1024 * 1024),
            );
        refused_unsent(&env, options).await;
    }

    /// An action that answers no transaction and a signable one is aborted by
    /// its signable reference as base64 (`txid ?? reference`,
    /// `AuthFetch.ts:1233`); where the wallet does not confirm that abort,
    /// the refusal names the reference.
    #[tokio::test]
    async fn an_action_without_a_transaction_is_aborted_by_its_signable_reference_1488() {
        for abort in [None, Some(Abort::NotAborted)] {
            let env = env_new("payment").await;
            *env.reported_txid.lock().unwrap() = None;
            {
                let mut answers = env.answers.lock().unwrap();
                answers.signable_reference = Some(vec![1, 2, 3]);
                answers.abort = abort;
            }
            let error = refused_naming(&env, post(), Some("AQID".into())).await;
            let words = if abort.is_some() {
                not_aborted("AQID")
            } else {
                PREPARATION_REFUSED.into()
            };
            assert_eq!(error, bsv_rs::Error::AuthError(words));
        }
    }

    /// A transaction past 16 MiB is no prepared payment and is not read
    /// (`copyAuthByteArray`, `AuthFetch.ts:1180-1184`): the action is aborted
    /// by its reported txid, and with none reported nothing names it, though
    /// its bytes open with an Atomic BEEF prefix.
    #[tokio::test]
    async fn an_action_past_16_mib_is_named_by_its_reported_txid_alone_1488() {
        let env = env_new("payment").await;
        *env.action_tx.lock().unwrap() = vec![7; 16 * 1024 * 1024 + 1];
        refused_unsent(&env, post()).await;
        let env = env_new("payment").await;
        let (mut bytes, _) = atomic_beef();
        bytes.resize(16 * 1024 * 1024 + 1, 0);
        *env.action_tx.lock().unwrap() = bytes;
        *env.reported_txid.lock().unwrap() = None;
        let error = refused_naming(&env, post(), None).await;
        assert_eq!(error, bsv_rs::Error::AuthError(named_nothing()));
    }

    /// An Atomic BEEF of one transaction, this crate's writer's, and its
    /// subject.
    fn atomic_beef() -> (Vec<u8>, bsv_rs::transaction::Txid) {
        let tx = Transaction::from_hex(TX_HEX).unwrap();
        let subject = tx.txid();
        let mut beef = Beef::new();
        beef.merge_transaction(tx);
        (beef.to_binary_atomic(subject).unwrap(), subject)
    }

    /// The refusal where nothing names the action.
    fn named_nothing() -> String {
        format!(
            "{PREPARATION_REFUSED} The wallet named no action to abort: the action may \
             still stand in the wallet and was not aborted."
        )
    }

    /// With no txid reported, the abort names the subject of the Atomic BEEF
    /// the wallet answered (this crate's writer's), as the head names the
    /// prepared payment's subject (`AuthFetch.ts:1186,1233`).
    #[tokio::test]
    async fn an_unreported_txid_is_aborted_by_the_atomic_subject_1488() {
        let env = env_with_payment_header("payment", ("x-bsv-payment-transports", "header")).await;
        let (bytes, subject) = atomic_beef();
        *env.action_tx.lock().unwrap() = bytes;
        *env.reported_txid.lock().unwrap() = None;
        let options = post()
            .with_headers([(
                "content-type".to_owned(),
                "multipart/form-data; boundary=inner".to_owned(),
            )])
            .with_body(Some(b"--inner\r\nx\r\n--inner--".to_vec()));
        let error = refused_naming(&env, options, Some(subject.to_string())).await;
        assert_eq!(error, bsv_rs::Error::AuthError(PREPARATION_REFUSED.into()));
    }

    /// An abort that fails or answers `false`: the payment, whose id is
    /// known, is handed back with its header as it would have been sent, and
    /// the refusal says the action may still stand and was not aborted.
    #[tokio::test]
    async fn an_abort_not_confirmed_hands_back_the_payment_1488() {
        for abort in [Abort::NotAborted, Abort::Fails] {
            let env =
                env_with_payment_header("payment", ("x-bsv-payment-transports", "header")).await;
            *env.action_tx.lock().unwrap() = vec![7; 6300];
            env.answers.lock().unwrap().abort = Some(abort);
            let error = refused_naming(&env, post(), Some(default_txid().to_string())).await;
            let bsv_rs::Error::PaymentUnresolved(record) = error else {
                panic!("{error:?}");
            };
            assert_eq!(record.message, not_aborted(&default_txid().to_string()));
            assert_eq!(record.txid, Some(default_txid()));
            let header: serde_json::Value = serde_json::from_str(&record.header).unwrap();
            assert_eq!(header["transaction"], to_base64(&[7; 6300]));
        }
    }

    /// An action nothing names (no txid reported, a transaction with no
    /// Atomic BEEF prefix, no signable reference): no abort can be asked,
    /// and the refusal says the action may still stand.
    #[tokio::test]
    async fn an_action_nothing_names_is_refused_as_not_aborted_1488() {
        let env = env_new("payment").await;
        *env.reported_txid.lock().unwrap() = None;
        let error = refused_naming(&env, post(), None).await;
        assert_eq!(error, bsv_rs::Error::AuthError(named_nothing()));
    }

    /// An abort the wallet does not confirm, of an action that gave no
    /// transaction the client can read (one past 16 MiB) but reported its
    /// txid: the payment is handed back by that id with an empty header, as
    /// none was written, and the refusal names the action.
    #[tokio::test]
    async fn an_abort_not_confirmed_without_a_transaction_hands_back_an_empty_header_1488() {
        let env = env_new("payment").await;
        *env.action_tx.lock().unwrap() = vec![7; 16 * 1024 * 1024 + 1];
        env.answers.lock().unwrap().abort = Some(Abort::NotAborted);
        let error = refused_naming(&env, post(), Some(default_txid().to_string())).await;
        let bsv_rs::Error::PaymentUnresolved(record) = error else {
            panic!("{error:?}")
        };
        assert_eq!(record.txid, Some(default_txid()));
        assert_eq!(record.header, "");
        assert_eq!(record.message, not_aborted(&default_txid().to_string()));
    }

    /// With the opt-in on, the action is made unsent (the pin's recorded
    /// options and the two the head adds, `ts-stack@57c5f130`
    /// `AuthFetch.ts:1158-1165`), submitted once by `sendWith` alone before
    /// it is presented, and nothing is aborted.
    #[tokio::test]
    async fn the_opt_in_makes_the_action_unsent_and_submits_it_once_1488() {
        let env = env_new("payment").await;
        env.client.fetch(&env.url(), on()).await.unwrap();
        let actions = env.actions.lock().unwrap();
        assert_eq!(actions.len(), 1);
        let mut options = env.row["actions"][0]["options"].clone();
        options["noSend"] = true.into();
        options["acceptDelayedBroadcast"] = false.into();
        assert_eq!(actions[0]["options"], options);
        let sends = env.sends.lock().unwrap();
        assert_eq!(sends.len(), 1);
        assert_eq!(sends[0]["description"], "Submit prepared HTTP payment");
        assert_eq!(
            sends[0]["options"],
            serde_json::json!({
                "sendWith": [default_txid().to_string()],
                "acceptDelayedBroadcast": false
            })
        );
        assert!(env.aborts.lock().unwrap().is_empty());
        assert!(!paid_requests(&env).is_empty());
    }

    /// The default is the published client's, whole: the wallet is asked for
    /// one `createAction` with the published options (no `noSend`), nothing is
    /// submitted by `sendWith` and nothing aborted, and the payment rides in
    /// the `x-bsv-payment` header, for a small payment and for one past the
    /// header bound to a server that offers both transports. Nothing
    /// multipart is sent. The witness of the default (#1488).
    #[tokio::test]
    async fn the_default_makes_and_carries_the_payment_as_the_published_client_1488() {
        for (offered, transaction) in [
            (None, vec![1, 2, 3]),
            (Some("header,multipart"), vec![7; 6300]),
        ] {
            let env = match offered {
                None => Environment::new("payment").await,
                Some(offered) => {
                    Environment::with_payment_header(
                        "payment",
                        ("x-bsv-payment-transports", offered),
                    )
                    .await
                }
            };
            *env.action_tx.lock().unwrap() = transaction.clone();
            let options = AuthFetchOptions::default()
                .with_method(Some("POST".into()))
                .with_headers([("content-type".to_owned(), "text/plain".to_owned())])
                .with_body(Some(b"own".to_vec()));
            env.client.fetch(&env.url(), options).await.unwrap();
            let actions = env.actions.lock().unwrap();
            assert_eq!(actions.len(), 1, "{offered:?}");
            assert_eq!(
                actions[0]["options"], env.row["actions"][0]["options"],
                "{offered:?}: the published options"
            );
            assert!(
                env.sends.lock().unwrap().is_empty(),
                "{offered:?}: no sendWith"
            );
            assert!(
                env.aborts.lock().unwrap().is_empty(),
                "{offered:?}: no abort"
            );
            let sent = paid_requests(&env);
            assert!(!sent.is_empty(), "{offered:?}");
            for request in &sent {
                let payment: serde_json::Value =
                    serde_json::from_str(header(request, "x-bsv-payment").unwrap()).unwrap();
                assert_eq!(
                    payment["transaction"],
                    to_base64(&transaction),
                    "{offered:?}"
                );
                assert_eq!(
                    header(request, "content-type"),
                    Some("text/plain"),
                    "{offered:?}"
                );
                assert_eq!(request.body, b"own", "{offered:?}");
            }
        }
    }

    /// Without the opt-in, a payment whose `x-bsv-payment` value passes the
    /// 262,144 bytes the client's own request reader holds it to is made and
    /// sent by the wallet BEFORE that local refusal: the one action carries
    /// the published options (no `noSend`), nothing is submitted or aborted,
    /// no paid request reaches the transport, and the caller is handed
    /// `Error::PaymentUnresolved` with the payment's id and its header text
    /// once the attempts are spent. What the default does there (#1488).
    #[tokio::test]
    async fn the_default_makes_a_payment_past_the_request_readers_header_bound_then_hands_it_back_1488(
    ) {
        // Below the bound the same request is paid and answered.
        let below = Environment::new("payment").await;
        *below.action_tx.lock().unwrap() = vec![7; 190_000];
        below
            .client
            .fetch(&below.url(), AuthFetchOptions::default())
            .await
            .unwrap();
        assert_eq!(paid_requests(&below).len(), 1);
        let env = Environment::new("payment").await;
        let transaction = vec![7; 200_000];
        *env.action_tx.lock().unwrap() = transaction.clone();
        let error = env
            .client
            .fetch(&env.url(), AuthFetchOptions::default())
            .await
            .unwrap_err();
        let actions = env.actions.lock().unwrap();
        assert_eq!(actions.len(), 1);
        assert_eq!(actions[0]["options"], env.row["actions"][0]["options"]);
        assert_ne!(actions[0]["options"]["noSend"].as_bool(), Some(true));
        assert!(env.sends.lock().unwrap().is_empty());
        assert!(env.aborts.lock().unwrap().is_empty());
        assert!(paid_requests(&env).is_empty());
        let bsv_rs::Error::PaymentUnresolved(record) = error else {
            panic!("{error:?}");
        };
        assert!(record.header.len() > 262_144, "{}", record.header.len());
        let payment: serde_json::Value = serde_json::from_str(&record.header).unwrap();
        assert_eq!(payment["transaction"], to_base64(&transaction));
        assert!(
            record.message.starts_with("Paid request to ")
                && record.message.contains(" failed after 3/3 attempts. Sent "),
            "{}",
            record.message
        );
    }

    /// No combination of the options reaches the multipart transport or a
    /// bound of the opt-in with the published order: without the opt-in no
    /// action carries `noSend`, nothing is submitted or aborted and every
    /// paid request carries its payment in the header; with it every action
    /// is made unsent.
    #[tokio::test]
    async fn the_transport_is_never_on_without_the_prepared_order_1488() {
        for opt_in in [false, true] {
            for offered in ["header", "multipart", "header,multipart"] {
                for (size, method) in [(3, "POST"), (6300, "POST"), (6300, "GET"), (3, "GET")] {
                    let label = format!("{opt_in} {offered} {size} {method}");
                    let env = armed(
                        Environment::with_payment_header(
                            "payment",
                            ("x-bsv-payment-transports", offered),
                        )
                        .await,
                    );
                    *env.action_tx.lock().unwrap() = vec![7; size];
                    let options = if opt_in {
                        on()
                    } else {
                        AuthFetchOptions::default()
                    }
                    .with_method(Some(method.into()));
                    drop(env.client.fetch(&env.url(), options).await);
                    let actions = env.actions.lock().unwrap();
                    for action in actions.iter() {
                        assert_eq!(
                            action["options"]["noSend"].as_bool() == Some(true),
                            opt_in,
                            "{label}"
                        );
                    }
                    if !opt_in {
                        assert!(env.sends.lock().unwrap().is_empty(), "{label}");
                        assert!(env.aborts.lock().unwrap().is_empty(), "{label}");
                        for request in paid_requests(&env) {
                            assert!(header(&request, "x-bsv-payment").is_some(), "{label}");
                            assert!(
                                !header(&request, "content-type")
                                    .is_some_and(|t| t.starts_with("multipart/")),
                                "{label}"
                            );
                        }
                    }
                }
            }
        }
    }

    /// Without the opt-in, a 402 offering the multipart transport alone is
    /// refused before any wallet call, in the published client's words.
    #[tokio::test]
    async fn the_default_refuses_a_multipart_only_402_before_the_wallet_1488() {
        for (method, words) in [
            ("POST", "The server offers only the multipart payment transport, which this client does not send."),
            ("GET", "GET and HEAD require header payment support."),
        ] {
            let env = Environment::with_payment_header(
                "payment",
                ("x-bsv-payment-transports", "multipart"),
            )
            .await;
            let options = AuthFetchOptions::default().with_method(Some(method.into()));
            let error = env.client.fetch(&env.url(), options).await.unwrap_err();
            assert_eq!(error, bsv_rs::Error::AuthError(words.into()), "{method}");
            assert!(env.actions.lock().unwrap().is_empty(), "{method}");
            assert!(env.payment_keys.lock().unwrap().is_empty(), "{method}");
        }
    }

    /// A transaction the Atomic BEEF tests are written from.
    const TX_HEX: &str = "0100000001c997a5e56e104102fa209c6a852dd90660a20b2d9c352423edce25857fcd3704000000004847304402204e45e16932b8af514961a1d3a1a25fdf3f4f7732e9d624c6c61548ab5fb8cd410220181522ec8eca07de4860a4acdd12909d831cc56cbbac4622082221a8768d1d0901ffffffff0200ca9a3b00000000434104ae1a62fe09c5f51b13905f07f06b99a2f7159b2225f374cd378d71302fa28414e7aab37397f554a7df5f142c21c1b7303b8a0626f1baded5c72a704f7e6cd84cac00286bee0000000043410411db93e1dcdb8a016b49840f8c53bc1eb68a382e97b1482ecad7b148a6909a5cb2e0eaddfb84ccf9744464f82e160bfa9b8b64f9d4c03f999b8643f656b412a3ac00000000";

    /// The options' `Debug` prints the payment transport's limits.
    #[test]
    fn the_options_debug_prints_the_payment_transport_1488() {
        let printed = format!(
            "{:?}",
            on().with_payment_transport(
                PaymentTransportLimits::default().with_max_body_bytes(1234)
            )
        );
        assert!(
            printed.contains("payment_transport: Some(PaymentTransportLimits {")
                && printed.contains("body: 1234"),
            "{printed}"
        );
    }
}
