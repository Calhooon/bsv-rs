//! #1367: a listing's page is judged against its total and the requested limit
//! at each edge, as the reference's `validateListResult` judges it
//! (`WalletResultValidation.ts:1919-1938` at `ts-stack@4d0ea63c8`:
//! `entries.length > total` and `entries.length > requestedLimit` refuse, an
//! equal length passes). A page of exactly the limit and a page of exactly
//! the total are accepted, one entry more is refused in the reference's
//! words, and an empty page of total 0 is accepted. Every answer goes to a
//! wiremock ephemeral port.
#![cfg(all(feature = "wallet", feature = "http"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: tests

use bsv_rs::wallet::substrates::HttpWalletJson;
use bsv_rs::wallet::ListOutputsArgs;
use bsv_rs::Error;
use serde_json::json;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn args(limit: Option<u32>) -> ListOutputsArgs {
    ListOutputsArgs {
        basket: "default".to_string(),
        tags: None,
        tag_query_mode: None,
        include: None,
        include_custom_instructions: None,
        include_tags: None,
        include_labels: None,
        limit,
        offset: None,
        seek_permission: None,
    }
}

/// A `listOutputs` answer of `entries` distinct outputs and `total`.
fn page(total: u64, entries: u32) -> String {
    let outputs: Vec<_> = (0..entries)
        .map(|i| json!({ "outpoint": format!("{}.{i}", "ab".repeat(32)), "satoshis": 1000, "spendable": true }))
        .collect();
    json!({ "totalOutputs": total, "outputs": outputs }).to_string()
}

async fn list(limit: Option<u32>, total: u64, entries: u32) -> Result<(), Error> {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/listOutputs"))
        .respond_with(
            ResponseTemplate::new(200).set_body_raw(page(total, entries), "application/json"),
        )
        .expect(1)
        .mount(&server)
        .await;
    let wallet = HttpWalletJson::new(Some("fixtures.invalid".into()), Some(server.uri())).unwrap();
    wallet.list_outputs(args(limit), None).await.map(|_| ())
}

fn refused(words: &str) -> Result<(), Error> {
    Err(Error::WalletError(words.to_string()))
}

#[tokio::test]
async fn a_page_of_exactly_the_requested_limit_is_accepted_and_one_more_refused_1367() {
    assert_eq!(list(Some(2), 2, 2).await, Ok(()));
    assert_eq!(
        list(Some(2), 3, 3).await,
        refused("Invalid listOutputs result outputs: expected at most the requested limit of 2")
    );
    // The default limit of 10.
    assert_eq!(list(None, 10, 10).await, Ok(()));
    assert_eq!(
        list(None, 11, 11).await,
        refused("Invalid listOutputs result outputs: expected at most the requested limit of 10")
    );
}

#[tokio::test]
async fn a_page_of_exactly_the_total_is_accepted_and_one_more_refused_1367() {
    assert_eq!(list(Some(5), 3, 3).await, Ok(()));
    assert_eq!(
        list(Some(5), 2, 3).await,
        refused("Invalid listOutputs result totalOutputs: expected at least 3")
    );
    assert_eq!(list(Some(5), 0, 0).await, Ok(()));
    assert_eq!(
        list(Some(5), 0, 1).await,
        refused("Invalid listOutputs result totalOutputs: expected at least 1")
    );
}
