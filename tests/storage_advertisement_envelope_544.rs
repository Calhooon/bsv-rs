//! #544, site 6: the storage downloader names a host only for an
//! advertisement the reference's reader authenticates and binds to the file
//! asked for (`ts-stack@edf6e03` `StorageDownloader.ts:62-126`: each output
//! through `decodeAndVerifyUHRPAdvertisement`, `UHRPAdvertisementValidation.ts:37-115`,
//! then the hash binding and the expiry at `:117`, one host per location, a
//! refused output skipped at `:121`). Against the storage cases of
//! `tests/vectors/token_envelope_544.json` (`tests/support/token_envelope_544.mjs`,
//! Node v22.18.0): the reference's advertisement names its host; one for
//! another file, an expired one, an `http:` location, an unsigned one, a
//! loosely dropped one, a wrongly locked and a wrongly signed one name none,
//! as `StorageDownloader.resolve` gives them. The reader's words are pinned
//! in `src/storage/advertisement.rs`. Hermetic: an in-process resolver on
//! an `.invalid` host.
#![cfg(feature = "storage")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#[path = "support/pushdrop_lock_position_537.rs"]
mod lock_position;

use bsv_rs::script::LockingScript;
use bsv_rs::storage::{StorageDownloader, StorageDownloaderConfig};
use serde_json::Value;

fn vector() -> Value {
    serde_json::from_str(include_str!("vectors/token_envelope_544.json")).unwrap()
}

#[tokio::test]
async fn a_host_is_named_only_for_an_authenticated_advertisement_of_the_file_544() {
    let v = vector();
    let url = v["storage"]["uhrp_url"].as_str().unwrap();
    let cases = v["storage"]["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 8);
    for case in cases {
        let script = LockingScript::from_hex(case["locking_script"].as_str().unwrap()).unwrap();
        let downloader = StorageDownloader::new(
            StorageDownloaderConfig::default()
                .with_resolver(Some(lock_position::answering("ls_uhrp", script))),
        );
        let hosts = downloader.resolve(url).await.unwrap();
        let expected: Vec<String> = serde_json::from_value(case["hosts"].clone()).unwrap();
        assert_eq!(hosts, expected, "{}: {}", case["name"], case["words"]);
    }
}

/// #815's pin at the storage door: one host answering freeform beside one
/// answering the reference's advertisement. `LookupResolver::query` answers
/// the merged output list in every case, a freeform host contributing
/// nothing (`ts-stack@edf6e03` `LookupResolver.ts:1085-1087`, `:1445-1450`),
/// so the downloader names the advertised host; with the earliest freeform
/// answer returned over the aggregate (before #821) it named none.
#[tokio::test]
async fn a_freeform_host_beside_a_list_names_the_host_at_the_storage_door_815() {
    let v = vector();
    let url = v["storage"]["uhrp_url"].as_str().unwrap();
    let case = &v["storage"]["cases"][0];
    let expected: Vec<String> = serde_json::from_value(case["hosts"].clone()).unwrap();
    assert_eq!(expected.len(), 1, "the control names one host");
    let script = LockingScript::from_hex(case["locking_script"].as_str().unwrap()).unwrap();
    let downloader =
        StorageDownloader::new(StorageDownloaderConfig::default().with_resolver(Some(
            lock_position::answering_beside_freeform("ls_uhrp", script, "storage"),
        )));
    assert_eq!(downloader.resolve(url).await.unwrap(), expected);
}

/// One host per location: two outputs of two transactions carrying the same
/// authenticated advertisement name its location once
/// (`StorageDownloader.ts:116-121`).
#[tokio::test]
async fn two_outputs_of_one_advertisement_name_its_location_once_1179() {
    use bsv_rs::overlay::{
        LookupAnswer, LookupQuestion, LookupResolver, LookupResolverConfig, OutputListItem,
        OverlayLookupFacilitator,
    };
    use bsv_rs::transaction::{Beef, MerklePath, MerklePathLeaf};
    use std::collections::HashMap;
    use std::sync::Arc;

    struct Twice(Vec<OutputListItem>);
    #[async_trait::async_trait]
    impl OverlayLookupFacilitator for Twice {
        async fn lookup(
            &self,
            _url: &str,
            _question: &LookupQuestion,
            _timeout_ms: Option<u64>,
        ) -> bsv_rs::Result<LookupAnswer> {
            Ok(LookupAnswer::OutputList {
                outputs: self.0.clone(),
            })
        }
    }

    let v = vector();
    let url = v["storage"]["uhrp_url"].as_str().unwrap();
    let case = &v["storage"]["cases"][0];
    let expected: Vec<String> = serde_json::from_value(case["hosts"].clone()).unwrap();
    assert_eq!(expected.len(), 1, "the control names one host");
    let script = LockingScript::from_hex(case["locking_script"].as_str().unwrap()).unwrap();
    let outputs = (0..2u32)
        .map(|lock_time| {
            let mut tx = lock_position::source_of(script.clone());
            tx.set_lock_time(lock_time);
            let leaf = MerklePathLeaf::new_txid(0, tx.txid());
            let mut beef = Beef::new();
            let index = beef.merge_bump(MerklePath::new(900, vec![vec![leaf]]).unwrap());
            beef.merge_raw_tx(tx.to_binary(), Some(index)).unwrap();
            OutputListItem::new(beef.to_binary().unwrap(), 0)
        })
        .collect();
    let resolver = Arc::new(
        LookupResolver::new(
            LookupResolverConfig::default()
                .with_facilitator(Some(Arc::new(Twice(outputs))))
                .with_slap_trackers(Some(vec![]))
                .with_host_overrides(Some(HashMap::from([(
                    "ls_uhrp".to_string(),
                    vec!["https://ls_uhrp-twice-1179.invalid".to_string()],
                )]))),
        )
        .unwrap(),
    );
    let downloader =
        StorageDownloader::new(StorageDownloaderConfig::default().with_resolver(Some(resolver)));
    assert_eq!(downloader.resolve(url).await.unwrap(), expected);
}
