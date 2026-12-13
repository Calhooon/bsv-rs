//! #1367: the local store's listing sends its query's `skip` (a `u32`) as the
//! wallet's `listOutputs` offset (an `i32`, a negative one read newest-first:
//! `ts-stack@4d0ea63c8` `packages/sdk/src/wallet/Wallet.interfaces.ts:623-624`).
//! A skip past `i32::MAX` is sent as `i32::MAX`, still a skip past every
//! output; it was wrapped to a negative offset, so a caller asking to skip that
//! many outputs was answered the newest page. A skip inside the range is sent
//! as it is.
#![cfg(feature = "kvstore")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#[path = "support/identity_reveal_wallet.rs"]
mod identity_reveal_wallet;

use bsv_rs::kvstore::{KVStoreConfig, KVStoreQuery, LocalKVStore};
use bsv_rs::wallet::ListOutputsResult;
use identity_reveal_wallet::Counting;

/// The offset the wallet is asked for when the listing is given `query`.
async fn offset_sent(query: Option<KVStoreQuery>) -> Option<i32> {
    let wallet = Counting::of_scalar(9);
    *wallet.listed.lock().unwrap() = Some(ListOutputsResult {
        total_outputs: 0,
        outputs: Vec::new(),
        beef: None,
    });
    let store = LocalKVStore::new(wallet.clone(), KVStoreConfig::default()).unwrap();
    assert!(store.list(query).await.unwrap().is_empty());
    let asked = wallet.list_args.lock().unwrap();
    assert_eq!(asked.len(), 1);
    asked[0].offset
}

async fn offset_for_skip(skip: u32) -> Option<i32> {
    offset_sent(Some(KVStoreQuery::new().with_skip(skip))).await
}

#[tokio::test]
async fn skip_past_the_offset_range_is_not_a_newest_first_offset_1367() {
    for skip in [1u32 << 31, (1u32 << 31) + 1, u32::MAX - 1, u32::MAX] {
        assert_eq!(
            offset_for_skip(skip).await,
            Some(i32::MAX),
            "RED #1367: a skip of {skip} wrapped to a negative (newest-first) offset"
        );
    }
}

#[tokio::test]
async fn skip_inside_the_offset_range_is_sent_as_it_is_1367() {
    for skip in [0u32, 1, 5, (1u32 << 31) - 2, (1u32 << 31) - 1] {
        assert_eq!(
            offset_for_skip(skip).await,
            Some(i32::try_from(skip).unwrap())
        );
    }
    assert_eq!(offset_sent(None).await, None);
    assert_eq!(offset_sent(Some(KVStoreQuery::new())).await, None);
}
