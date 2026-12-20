#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test assertions.

mod wallet;
use async_trait::async_trait;
use bsv_rs::auth::clients::{AuthFetch, AuthFetchOptions, Response};
use bsv_rs::auth::transports::TransportCallback;
use bsv_rs::auth::{AuthMessage, MessageType, SimplifiedFetchTransport, Transport};
use bsv_rs::primitives::{from_base64, to_base64, PrivateKey};
use bsv_rs::wallet::{Counterparty, CreateSignatureArgs, ProtoWallet, Protocol, SecurityLevel};
use bsv_rs::{Error, Result};
use serde_json::Value;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc, Mutex,
};
#[allow(unused_imports)] // Read by some of the binaries that include this file.
pub(crate) use wallet::default_txid;
pub(crate) use wallet::TestWallet;
#[allow(unused_imports)] // Read by some of the binaries that include this file.
pub(crate) use wallet::{Abort, Answers, Submit};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

pub(crate) fn vector() -> Value {
    serde_json::from_str(include_str!("../../vectors/auth_fetch_423.json")).unwrap()
}
pub(crate) fn row(name: &str) -> Value {
    vector()["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == name)
        .unwrap()
        .clone()
}
pub(crate) fn key(number: u8) -> PrivateKey {
    PrivateKey::from_hex(&format!("{number:064x}")).unwrap()
}
fn sign(data: Vec<u8>, key_id: String) -> Vec<u8> {
    ProtoWallet::new(Some(key(42)))
        .create_signature(CreateSignatureArgs {
            data: Some(data),
            key_id,
            protocol_id: Protocol::new(SecurityLevel::Counterparty, "auth message signature"),
            counterparty: Some(Counterparty::Other(key(41).public_key())),
            ..Default::default()
        })
        .unwrap()
        .signature
}
pub(crate) fn words<T>(result: Result<T>) -> String {
    match result.err().expect("refusal") {
        Error::AuthError(text) | Error::WalletError(text) => text,
        // #98: a fault of the way keeps the reference's words in its detail
        Error::TransportFault { detail, .. } => detail,
        // #1060: giving up hands the payment out; the words are the message's.
        Error::PaymentUnresolved(payment) => payment.message,
        e => e.to_string(),
    }
}
pub(crate) fn options(row: &Value) -> AuthFetchOptions {
    let value = &row["options"];
    AuthFetchOptions::default()
        .with_method(value["method"].as_str().map(str::to_owned))
        .with_headers(
            value["headers"]
                .as_object()
                .map(|h| {
                    h.iter()
                        .map(|(k, v)| (k.clone(), v.as_str().unwrap().into()))
                        .collect::<bsv_rs::SeededIndexMap<String, String>>()
                })
                .unwrap_or_default(),
        )
        .with_body(
            value["body"]
                .as_array()
                .map(|b| b.iter().map(|n| n.as_u64().unwrap() as u8).collect()),
        )
        .with_retry_counter(value["retryCounter"].as_u64().map(|n| n as u32))
        .with_labels(
            value["labels"]
                .as_array()
                .map(|a| a.iter().map(|s| s.as_str().unwrap().into()).collect())
                .unwrap_or_default(),
        )
}

pub(crate) struct RecordingTransport {
    inner: SimplifiedFetchTransport,
    sent: Arc<Mutex<Vec<AuthMessage>>>,
    handler: bool,
}

#[async_trait]
impl Transport for RecordingTransport {
    async fn send(&self, message: &AuthMessage) -> Result<()> {
        self.sent.lock().unwrap().push(message.clone());
        self.inner.send(message).await
    }
    fn set_callback(&self, callback: Box<TransportCallback>) {
        let handler = self.handler;
        self.inner.set_callback(Box::new(move |mut message| {
            // Separate #416 handler harness: replace the field the HTTP fold
            // loses, only after the ordinary-intake test has pinned its refusal.
            if handler && message.message_type == MessageType::CertificateRequest {
                message.initial_nonce = Some(to_base64(&[11; 48]));
            }
            callback(message)
        }));
    }
    fn clear_callback(&self) {
        self.inner.clear_callback();
    }
}

/// One scripted answer to a paid presentation (#1060): the request after the
/// 402 takes the script's opening step, the next the one after; past the script,
/// and at `Row`, the row's own frame answers.
#[derive(Clone)]
pub(crate) enum Reply {
    Row,
    /// The row's frame with this status and body, signed.
    Signed {
        status: u16,
        body: Vec<u8>,
        /// An HTTP `Retry-After` beside the signed answer, outside the
        /// signed header set.
        retry_after: Option<u64>,
    },
    /// A bare HTTP answer with no authentication header.
    Unsigned {
        status: u16,
        body: Vec<u8>,
        retry_after: Option<u64>,
    },
}

pub(crate) struct Environment {
    pub mock: MockServer,
    pub client: AuthFetch<TestWallet, RecordingTransport>,
    pub row: Value,
    pub sent: Arc<Mutex<Vec<AuthMessage>>>,
    pub actions: Arc<Mutex<Vec<Value>>>,
    pub payment_keys: Arc<Mutex<Vec<String>>>,
    pub nonces: Arc<Mutex<usize>>,
    /// The txid the wallet reports for its next action (#1060).
    pub reported_txid: Arc<Mutex<Option<bsv_rs::wallet::Txid>>>,
    /// The bytes the wallet answers as its next action's transaction (#1060).
    pub action_tx: Arc<Mutex<Vec<u8>>>,
    /// The wallet refuses its identity key once an action is made (#1060).
    pub identity_fails_after_action: Arc<Mutex<bool>>,
    /// The wallet's submissions by `sendWith` (#1488).
    pub sends: Arc<Mutex<Vec<Value>>>,
    /// The references the wallet was asked to abort (#1488).
    pub aborts: Arc<Mutex<Vec<String>>>,
    /// The wallet answers a submission `failed` (#1488).
    pub submit_fails: Arc<Mutex<bool>>,
    /// The wallet's other answers to the prepared payment's calls (#1488).
    pub answers: Arc<Mutex<wallet::Answers>>,
}

impl Environment {
    /// The row's server, its answers to the paid presentations scripted (#1060).
    pub(crate) async fn scripted(name: &str, script: Vec<Reply>) -> Self {
        Self::build(name, None, None, None, None, script, Vec::new()).await
    }
    /// The row's server, its general request at each index answered by the
    /// row's 402 frame offering that index's transports, and its answers to
    /// the paid presentations scripted (#1496).
    pub(crate) async fn scripted_with_offers(
        name: &str,
        script: Vec<Reply>,
        offers: &[&str],
    ) -> Self {
        let offers = offers.iter().map(|s| (*s).to_owned()).collect();
        Self::build(name, None, None, None, None, script, offers).await
    }
    /// The row's server answering by what each request carries (#1496): a
    /// request with no `x-bsv-payment` header the row's 402 frame, and one
    /// with it a signed 200 whose body is that header's text, so an answer
    /// names the payment its own request presented, whatever the order the
    /// requests of one client arrive in.
    pub(crate) async fn echoing(name: &str) -> Self {
        Self::build_door(name, None, None, None, None, Vec::new(), Vec::new(), true).await
    }
    /// The row's server, its 402 answers carrying one more signed header and
    /// its answers to the paid presentations scripted (#1496).
    pub(crate) async fn scripted_with_payment_header(
        name: &str,
        header: (&str, &str),
        script: Vec<Reply>,
    ) -> Self {
        let header = Some((header.0.into(), header.1.into()));
        Self::build(name, None, None, header, None, script, Vec::new()).await
    }
    pub(crate) async fn new(name: &str) -> Self {
        Self::with_response_body(name, None).await
    }
    pub(crate) async fn with_response_body(name: &str, body: Option<Vec<u8>>) -> Self {
        Self::with_response(name, body, None).await
    }
    pub(crate) async fn with_response_status(name: &str, status: u16) -> Self {
        Self::with_response(name, None, Some(status)).await
    }
    /// The row's server, its 402 answers carrying one more signed header (#1084).
    pub(crate) async fn with_payment_header(name: &str, header: (&str, &str)) -> Self {
        Self::with_options(
            name,
            None,
            None,
            Some((header.0.into(), header.1.into())),
            None,
        )
        .await
    }
    /// The row's server, its retried 402 carrying a changed payment requirement
    /// (the named header set to `value` on the retried answer). Used to show
    /// that a request authorizes one payment and stops when a later answer's
    /// requirements no longer match the prepared payment.
    pub(crate) async fn with_requirement_flip(name: &str, header: &str, value: &str) -> Self {
        Self::with_options(name, None, None, None, Some((header.into(), value.into()))).await
    }
    async fn with_response(name: &str, body: Option<Vec<u8>>, status: Option<u16>) -> Self {
        Self::with_options(name, body, status, None, None).await
    }
    async fn with_options(
        name: &str,
        body: Option<Vec<u8>>,
        status: Option<u16>,
        payment_header: Option<(String, String)>,
        flip: Option<(String, String)>,
    ) -> Self {
        Self::build(
            name,
            body,
            status,
            payment_header,
            flip,
            Vec::new(),
            Vec::new(),
        )
        .await
    }
    /// The row's server, its general request at each index answered by the
    /// row's 402 frame offering that index's transports, then the row's
    /// frames (#1488).
    pub(crate) async fn with_offers(name: &str, offers: &[&str]) -> Self {
        let offers = offers.iter().map(|s| (*s).to_owned()).collect();
        Self::build(name, None, None, None, None, Vec::new(), offers).await
    }
    async fn build(
        name: &str,
        body: Option<Vec<u8>>,
        status: Option<u16>,
        payment_header: Option<(String, String)>,
        flip: Option<(String, String)>,
        script: Vec<Reply>,
        offers: Vec<String>,
    ) -> Self {
        Self::build_door(
            name,
            body,
            status,
            payment_header,
            flip,
            script,
            offers,
            false,
        )
        .await
    }
    #[allow(clippy::too_many_arguments)]
    async fn build_door(
        name: &str,
        body: Option<Vec<u8>>,
        status: Option<u16>,
        payment_header: Option<(String, String)>,
        flip: Option<(String, String)>,
        script: Vec<Reply>,
        offers: Vec<String>,
        echo: bool,
    ) -> Self {
        let row = row(name);
        let mock = MockServer::start().await;
        // The prefix flip is the default requirement change for this row, kept
        // for the amount and prefix cases that reuse the same recorded answers.
        let flip = flip.or_else(|| {
            (name == "payment_requirements_changed").then(|| {
                (
                    "x-bsv-payment-derivation-prefix".to_string(),
                    "BQYH".to_string(),
                )
            })
        });
        let state = Arc::new(ServerState {
            row: row.clone(),
            sessions: Mutex::new(Vec::new()),
            general: AtomicUsize::new(0),
            body,
            status,
            payment_header,
            flip,
            script,
            offers,
            echo,
        });
        Mock::given(wiremock::matchers::any())
            .respond_with(move |request: &Request| state.respond(request))
            .mount(&mock)
            .await;
        let sent = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&sent);
        let wallet = TestWallet::new(row.clone());
        let actions = Arc::clone(&wallet.actions);
        let payment_keys = Arc::clone(&wallet.payment_keys);
        let nonces = Arc::clone(&wallet.nonces);
        let reported_txid = Arc::clone(&wallet.reported_txid);
        let action_tx = Arc::clone(&wallet.action_tx);
        let identity_fails_after_action = Arc::clone(&wallet.identity_fails_after_action);
        let sends = Arc::clone(&wallet.sends);
        let aborts = Arc::clone(&wallet.aborts);
        let submit_fails = Arc::clone(&wallet.submit_fails);
        let answers = Arc::clone(&wallet.answers);
        let policy = (name == "receive_certificates")
            .then(|| serde_json::from_value(vector()["policy"].clone()).unwrap());
        let handler = name == "certificate_handler";
        let client = AuthFetch::with_transport_factory(wallet, policy, None, move |origin| {
            RecordingTransport {
                inner: SimplifiedFetchTransport::new(origin),
                sent: Arc::clone(&log),
                handler,
            }
        })
        // A guard against an answer that never comes, for every test that does
        // not set its own deadline: thirty seconds, so a slow host's wait cannot
        // reach it (2 s until a tag's run stopped on it). A test of the deadline
        // sets its own value.
        .with_response_timeout_ms(30_000);
        Self {
            mock,
            client,
            row,
            sent,
            actions,
            payment_keys,
            nonces,
            reported_txid,
            action_tx,
            identity_fails_after_action,
            sends,
            aborts,
            submit_fails,
            answers,
        }
    }
    pub(crate) fn url(&self) -> String {
        format!("{}/resource?q=1", self.mock.uri())
    }
    pub(crate) async fn fetch(&self) -> Result<Response> {
        self.client.fetch(&self.url(), options(&self.row)).await
    }
    pub(crate) fn assert_response(&self, response: &Response) {
        let expected = &self.row["result"];
        assert_eq!(response.status, expected["status"].as_u64().unwrap() as u16);
        assert_eq!(
            serde_json::to_value(&response.headers).unwrap(),
            expected["headers"]
        );
        assert_eq!(hex::encode(&response.body), expected["body_hex"]);
    }
    pub(crate) fn assert_frames(&self) {
        let sent = self.sent.lock().unwrap();
        let expected: Vec<_> = self.row["messages"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|m| m["messageType"] == "general")
            .collect();
        let actual: Vec<_> = sent
            .iter()
            .filter(|m| m.message_type == MessageType::General)
            .collect();
        assert_eq!(actual.len(), expected.len());
        for (actual, expected) in actual.iter().zip(expected) {
            let mut actual = actual.payload.clone().unwrap();
            let expected: Vec<u8> = expected["payload"]
                .as_array()
                .unwrap()
                .iter()
                .map(|n| n.as_u64().unwrap() as u8)
                .collect();
            // Only entropy is normalized: request ID and the payment's nonce.
            actual[..32].copy_from_slice(&expected[..32]);
            normalize_payment_nonce(&mut actual, &expected);
            assert_eq!(actual, expected, "the complete serialized HTTP request");
        }
    }
}

fn normalize_payment_nonce(actual: &mut [u8], expected: &[u8]) {
    let a = bsv_rs::auth::transports::HttpRequest::from_payload(actual).unwrap();
    let e = bsv_rs::auth::transports::HttpRequest::from_payload(expected).unwrap();
    let header = |r: bsv_rs::auth::transports::HttpRequest| {
        r.headers
            .into_iter()
            .find(|(k, _)| k == "x-bsv-payment")
            .map(|(_, v)| serde_json::from_str::<Value>(&v).unwrap())
    };
    if let (Some(a), Some(e)) = (header(a), header(e)) {
        let a = a["derivationSuffix"].as_str().unwrap().as_bytes();
        let e = e["derivationSuffix"].as_str().unwrap().as_bytes();
        let offset = actual.windows(a.len()).position(|b| b == a).unwrap();
        actual[offset..offset + a.len()].copy_from_slice(e);
    }
}

struct ServerState {
    row: Value,
    /// Each handshake's session, in the order they opened: the server nonce
    /// minted for it and the client's session nonce it answers (#1496). A
    /// request names its session by the server nonce it carries, so one
    /// client's two sessions in flight are each answered as their own.
    sessions: Mutex<Vec<(String, String)>>,
    general: AtomicUsize,
    body: Option<Vec<u8>>,
    status: Option<u16>,
    payment_header: Option<(String, String)>,
    flip: Option<(String, String)>,
    script: Vec<Reply>,
    /// The `x-bsv-payment-transports` each general request at that index is
    /// answered with, by the row's 402 frame (#1488); past the list, the
    /// row's frames as before.
    offers: Vec<String>,
    /// Each general request is answered by what it carries (#1496,
    /// `Environment::echoing`), not by its index.
    echo: bool,
}
impl ServerState {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        if request.url.path() == "/.well-known/auth" {
            return self.handshake(request);
        }
        let name = self.row["name"].as_str().unwrap();
        if name == "timeout" {
            return ResponseTemplate::new(200).set_delay(std::time::Duration::from_secs(10));
        }
        let index = self.general.fetch_add(1, Ordering::SeqCst);
        let echoed = self.echo.then(|| {
            request
                .headers
                .get("x-bsv-payment")
                .map(|text| Reply::Signed {
                    status: 200,
                    body: text.as_bytes().to_vec(),
                    retry_after: None,
                })
        });
        let step = match &echoed {
            Some(echoed) => echoed.as_ref(),
            None => index.checked_sub(1).and_then(|i| self.script.get(i)),
        };
        let retry_after = |response: ResponseTemplate, seconds: &Option<u64>| match seconds {
            Some(seconds) => response.insert_header("retry-after", seconds.to_string().as_str()),
            None => response,
        };
        if let Some(Reply::Unsigned {
            status,
            body,
            retry_after: seconds,
        }) = step
        {
            let response = ResponseTemplate::new(*status).set_body_bytes(body.clone());
            return retry_after(response, seconds);
        }
        let (scripted_body, scripted_status, scripted_wait) = match step {
            Some(Reply::Signed {
                status,
                body,
                retry_after,
            }) => (Some(body.clone()), Some(*status), *retry_after),
            _ => (self.body.clone(), self.status, None),
        };
        if name == "payment_network" && index > 0 {
            let fault = self.row["responses"]
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r["fault_status"].is_number())
                .unwrap();
            return ResponseTemplate::new(fault["fault_status"].as_u64().unwrap() as u16)
                .set_body_bytes(hex::decode(fault["body_hex"].as_str().unwrap()).unwrap());
        }
        let frames: Vec<_> = self.row["responses"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| r["status"].is_number())
            .collect();
        let offer = self.offers.get(index);
        // The 402 frame: an index the offers name, or an unpaid request to
        // the echoing door.
        let asks = offer.is_some() || matches!(echoed, Some(None));
        let frame = if asks {
            frames[0]
        } else {
            frames[index.min(frames.len() - 1)]
        };
        let mut headers = frame["headers"].as_object().unwrap().clone();
        let request_id = if name == "mismatch" {
            headers["x-bsv-auth-request-id"]
                .as_str()
                .unwrap()
                .to_owned()
        } else {
            request.headers["x-bsv-auth-request-id"]
                .to_str()
                .unwrap()
                .into()
        };
        headers.insert("x-bsv-auth-request-id".into(), request_id.clone().into());
        let ours = self.client_nonce(
            request
                .headers
                .get("x-bsv-auth-your-nonce")
                .and_then(|v| v.to_str().ok()),
        );
        headers.insert("x-bsv-auth-your-nonce".into(), ours.clone().into());
        // A scripted answer is a message of its own: the row's frame keeps
        // its recorded nonce, which a second use of the frame would replay.
        if matches!(step, Some(Reply::Signed { .. })) || (asks && index > 0) {
            let mut nonce = [0x60; 32];
            nonce[0] = index as u8;
            headers.insert("x-bsv-auth-nonce".into(), to_base64(&nonce).into());
        }
        let mut payload = hex::decode(frame["frame_hex"].as_str().unwrap()).unwrap();
        payload[..32].copy_from_slice(&from_base64(&request_id).unwrap());
        let body = scripted_body
            .clone()
            .unwrap_or_else(|| hex::decode(frame["body_hex"].as_str().unwrap()).unwrap());
        if scripted_body.is_some() || scripted_status.is_some() {
            let mut response =
                bsv_rs::auth::transports::HttpResponse::from_payload(&payload).unwrap();
            response.body = body.clone();
            response.status = scripted_status.unwrap_or(response.status);
            payload = response.to_payload();
        }
        // The retried answer of this row carries a changed payment requirement,
        // so its requirements no longer match the payment already prepared.
        if let Some((name_h, value_h)) = self.flip.as_ref().filter(|_| index >= 1) {
            let mut response =
                bsv_rs::auth::transports::HttpResponse::from_payload(&payload).unwrap();
            for header in &mut response.headers {
                if &header.0 == name_h {
                    header.1 = value_h.clone();
                }
            }
            payload = response.to_payload();
            headers.insert(name_h.clone(), value_h.clone().into());
        }
        let offered = offer.map(|value| ("x-bsv-payment-transports".to_string(), value.clone()));
        if let Some(header) = offered
            .as_ref()
            .or(self.payment_header.as_ref())
            .filter(|_| frame["status"] == 402)
        {
            let mut response =
                bsv_rs::auth::transports::HttpResponse::from_payload(&payload).unwrap();
            response.headers.push(header.clone());
            // The client signs the names in their sorted order (byte order
            // and the reference's collation agree on these names, #369).
            response.headers.sort_by(|a, b| a.0.cmp(&b.0));
            payload = response.to_payload();
            headers.insert(header.0.clone(), header.1.clone().into());
        }
        if headers.contains_key("x-bsv-auth-requested-certificates") {
            payload = headers["x-bsv-auth-requested-certificates"]
                .as_str()
                .unwrap()
                .as_bytes()
                .to_vec();
        }
        let key_id = format!("{} {ours}", headers["x-bsv-auth-nonce"].as_str().unwrap());
        headers.insert(
            "x-bsv-auth-signature".into(),
            hex::encode(sign(payload, key_id)).into(),
        );
        let mut response = ResponseTemplate::new(
            scripted_status.unwrap_or_else(|| frame["status"].as_u64().unwrap() as u16),
        )
        .set_body_bytes(body);
        response = retry_after(response, &scripted_wait);
        for (name, value) in headers {
            response = response.insert_header(name.as_str(), value.as_str().unwrap());
        }
        response
    }

    /// The client's session nonce of the session whose server nonce a
    /// message names; a name no handshake minted is the test's fault.
    fn client_nonce(&self, theirs: Option<&str>) -> String {
        let sessions = self.sessions.lock().unwrap();
        let Some((_, client)) = sessions
            .iter()
            .find(|(server, _)| Some(server.as_str()) == theirs)
        else {
            panic!("no handshake minted the server nonce {theirs:?}");
        };
        client.clone()
    }

    fn handshake(&self, request: &Request) -> ResponseTemplate {
        let message: AuthMessage = serde_json::from_slice(&request.body).unwrap();
        let field = match message.message_type {
            MessageType::InitialRequest => "handshake",
            MessageType::CertificateRequest => "certificate_response",
            MessageType::CertificateResponse => "certificate_ack",
            _ => panic!("unexpected message"),
        };
        let template = self.row["responses"]
            .as_array()
            .unwrap()
            .iter()
            .find_map(|r| r.get(field))
            .unwrap();
        let mut response: AuthMessage = serde_json::from_value(template.clone()).unwrap();
        let ours = if message.message_type == MessageType::InitialRequest {
            let ours = message.initial_nonce.unwrap();
            let mut sessions = self.sessions.lock().unwrap();
            // The first session keeps the row's recorded server nonce; each
            // later one a nonce of its own, the recorded one with its last
            // byte changed by the session's number.
            let recorded = response.initial_nonce.as_ref().unwrap();
            let mut theirs = from_base64(recorded).unwrap();
            *theirs.last_mut().unwrap() ^= sessions.len() as u8;
            let theirs = to_base64(&theirs);
            sessions.push((theirs.clone(), ours.clone()));
            response.initial_nonce = Some(theirs);
            ours
        } else {
            self.client_nonce(message.your_nonce.as_deref())
        };
        response.your_nonce = Some(ours.clone());
        let (data, key_id) = if field == "handshake" {
            let theirs = response.initial_nonce.as_ref().unwrap();
            let mut data = from_base64(&ours).unwrap();
            data.extend(from_base64(theirs).unwrap());
            (data, format!("{ours} {theirs}"))
        } else {
            (
                response.signing_data(),
                format!("{} {ours}", response.nonce.as_ref().unwrap()),
            )
        };
        response.signature = Some(sign(data, key_id));
        ResponseTemplate::new(200).set_body_string(serde_json::to_string(&response).unwrap())
    }
}
