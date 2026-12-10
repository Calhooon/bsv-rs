//! What each chain tracker sends and how it reads a `404`, held across the
//! trackers' one request (#1328): the headers service sends its bearer token
//! on both questions when one is configured and no `Authorization` header
//! when none is, WhatsOnChain sends none; a `404` on the root question is
//! `BlockNotFound` of the height asked, and on the height question the
//! provider's answer, `InvalidResponse("HTTP 404 Not Found")`, at both
//! trackers. Hermetic: wiremock on a loopback port, no deadline under 30 s.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code: a failed unwrap is the test failing
#![cfg(all(feature = "transaction", feature = "http"))]

use bsv_rs::transaction::{
    BlockHeadersServiceConfig, BlockHeadersServiceTracker, ChainTracker, ChainTrackerError,
    WhatsOnChainTracker, WocNetwork,
};
use wiremock::{Mock, MockServer, ResponseTemplate};

const ROOT: &str = "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b";
const HEIGHT: u32 = 700_000;
const TOKEN: &str = "a-test-token";

/// A server answering every request with `answer`.
async fn answering(answer: ResponseTemplate) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(wiremock::matchers::any())
        .respond_with(answer)
        .mount(&server)
        .await;
    server
}

fn headers_service(url: &str, token: Option<&str>) -> BlockHeadersServiceTracker {
    BlockHeadersServiceTracker::with_config(
        BlockHeadersServiceConfig::default()
            .with_base_url(url.to_string())
            .with_auth_token(token.map(str::to_string)),
    )
    .unwrap()
}

/// Asks both questions and answers the `Authorization` header of each
/// request the server received, in order.
async fn authorization_sent(
    tracker: &dyn ChainTracker,
    server: &MockServer,
) -> Vec<Option<String>> {
    let _ = tracker.is_valid_root_for_height(ROOT, HEIGHT).await;
    let _ = tracker.current_height().await;
    server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .map(|request| {
            request
                .headers
                .get("authorization")
                .map(|value| value.to_str().unwrap().to_string())
        })
        .collect()
}

#[tokio::test]
async fn the_headers_service_sends_its_bearer_token_on_both_questions_1328() {
    let server = answering(ResponseTemplate::new(200).set_body_json(serde_json::json!({
        "merkleroot": ROOT,
        "height": HEIGHT
    })))
    .await;
    let tracker = headers_service(&server.uri(), Some(TOKEN));
    let bearer = Some(format!("Bearer {TOKEN}"));
    assert_eq!(
        authorization_sent(&tracker, &server).await,
        vec![bearer.clone(), bearer]
    );
}

#[tokio::test]
async fn a_tracker_without_a_token_sends_no_authorization_header_1328() {
    let answer = ResponseTemplate::new(200).set_body_json(serde_json::json!({
        "merkleroot": ROOT,
        "height": HEIGHT,
        "blocks": HEIGHT
    }));
    let server = answering(answer.clone()).await;
    let tracker = headers_service(&server.uri(), None);
    assert_eq!(
        authorization_sent(&tracker, &server).await,
        vec![None, None]
    );

    let server = answering(answer).await;
    let tracker = WhatsOnChainTracker::with_base_url(&server.uri(), WocNetwork::Mainnet);
    assert_eq!(
        authorization_sent(&tracker, &server).await,
        vec![None, None]
    );
}

#[tokio::test]
async fn a_404_is_block_not_found_on_the_root_question_alone_1328() {
    let server = answering(ResponseTemplate::new(404)).await;
    let trackers: [(&str, Box<dyn ChainTracker>); 2] = [
        (
            "WhatsOnChain",
            Box::new(WhatsOnChainTracker::with_base_url(
                &server.uri(),
                WocNetwork::Mainnet,
            )),
        ),
        (
            "BlockHeadersService",
            Box::new(headers_service(&server.uri(), Some(TOKEN))),
        ),
    ];
    for (name, tracker) in &trackers {
        let root = tracker.is_valid_root_for_height(ROOT, HEIGHT).await;
        assert_eq!(
            root,
            Err(ChainTrackerError::BlockNotFound(HEIGHT)),
            "{name} root question"
        );
        let height = tracker.current_height().await;
        assert_eq!(
            height,
            Err(ChainTrackerError::InvalidResponse(
                "HTTP 404 Not Found".to_string()
            )),
            "{name} height question"
        );
    }
}
