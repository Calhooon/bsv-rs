//! #815: a binary aggregated SLAP answer through the real HTTPS facilitator
//! and `find_competent_hosts`, the path the reads of #786 found read only
//! (`ts-stack@edf6e03` `packages/sdk/src/overlay-tools/LookupResolver.ts`):
//!
//! ```text
//! 905:  // the aggregated BEEF parsed once, each outpoint given the Atomic
//!       // BEEF of its own txid and that txid as its hint (`:905-936`)
//! 2201:      if (output.txid !== undefined && output.txid.toLowerCase() !== txid) continue
//! 2203:      if (selectedOutput == null || selectedOutput.satoshis !== 1) continue
//! ```
//!
//! A `wiremock` tracker answers `ls_slap` with an
//! `application/octet-stream` body, written by this crate's writers: two
//! outpoints, a SLAP advertisement of 1 satoshi and one of 2, both proven
//! in one BEEF. The binary reader hands each output its outpoint's txid as
//! the hint, which agrees with its subject, and the Atomic BEEF of that
//! txid; the discovery admits the 1-satoshi host and skips the other.
#![cfg(all(feature = "overlay", feature = "http"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use bsv_rs::overlay::{
    create_signed_overlay_admin_token, HttpsOverlayLookupFacilitator, LookupResolver,
    LookupResolverConfig, Protocol,
};
use bsv_rs::primitives::{from_hex, PrivateKey};
use bsv_rs::transaction::{
    Beef, MerklePath, MerklePathLeaf, Transaction, TransactionInput, TransactionOutput,
};
use std::sync::Arc;
use wiremock::matchers::{body_string_contains, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const SERVICE: &str = "ls_slap_binary";

/// A SLAP advertisement of `host` at `satoshis`, merged into `beef` with a
/// block of its own at `height`; its txid.
fn advertise(beef: &mut Beef, host: &str, satoshis: u64, height: u32) -> String {
    let script =
        create_signed_overlay_admin_token(&PrivateKey::random(), Protocol::Slap, host, SERVICE);
    let mut tx = Transaction::new();
    tx.add_input(TransactionInput::new(
        "33".repeat(32).parse().unwrap(),
        height,
    ))
    .unwrap();
    tx.add_output(TransactionOutput::new(satoshis, script))
        .unwrap();
    let index = beef.merge_bump(
        MerklePath::new(height, vec![vec![MerklePathLeaf::new_txid(0, tx.txid())]]).unwrap(),
    );
    beef.merge_raw_tx(tx.to_binary(), Some(index)).unwrap();
    tx.id()
}

#[tokio::test]
async fn a_binary_slap_answer_admits_its_one_satoshi_host_815() {
    let admitted = "https://admitted.slap-binary-815.invalid";
    let refused = "https://refused.slap-binary-815.invalid";
    let mut beef = Beef::new();
    let one = advertise(&mut beef, admitted, 1, 900);
    let two = advertise(&mut beef, refused, 2, 901);
    // The aggregated answer: the outpoint count, each outpoint (txid, index,
    // context length), then the BEEF (`LookupResolver.ts:872-904`)
    let mut body = vec![2];
    for txid in [&one, &two] {
        body.extend(from_hex(txid).unwrap());
        body.extend([0, 0]);
    }
    body.extend(beef.to_binary().unwrap());

    let tracker = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/lookup"))
        .and(body_string_contains("ls_slap"))
        .and(body_string_contains(SERVICE))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(body)
                .insert_header("Content-Type", "application/octet-stream"),
        )
        .expect(1)
        .mount(&tracker)
        .await;

    let resolver = LookupResolver::new(
        LookupResolverConfig::default()
            .with_facilitator(Some(Arc::new(HttpsOverlayLookupFacilitator::new(true))))
            .with_slap_trackers(Some(vec![tracker.uri()]))
            // `http:` hosts are admitted under the local preset alone (#1066)
            .with_network_preset(bsv_rs::overlay::NetworkPreset::Local),
    )
    .expect("a resolver");
    let hosts = resolver.find_competent_hosts(SERVICE).await.unwrap();
    assert_eq!(hosts, [admitted]);
}

/// The binary answer's outpoint count is read canonical, as every varint of
/// this crate since 0.6.0 (stated, #815): a count in a longer form than its
/// value needs fails the whole answer, a plain error the resolver records
/// against the host, where the reference reads it with `readVarIntNum`
/// (`ts-stack@57c5f130` `LookupResolver.ts:943`, `primitives/utils.ts:799-817`;
/// `:877` at `edf6e03`), the longer form its value. A count written `ff` from
/// 2^53 + 1 to 2^63 - 1 is `maxOutputs` here, the neutral class, where the
/// reference's read throws a plain `Error`; at or past 2^63 its signed read is
/// negative and both answer `maxOutputs`. The canonical count is read, the
/// control.
#[tokio::test]
async fn a_binary_answer_count_in_a_longer_form_is_refused_stated_815() {
    use bsv_rs::overlay::{LookupAnswer, LookupQuestion, OverlayLookupFacilitator};
    use bsv_rs::Error;

    let mut beef = Beef::new();
    let one = advertise(&mut beef, "https://one.slap-binary-815.invalid", 1, 902);
    let written = beef.to_binary().unwrap();
    let answer = |count: &[u8]| {
        let mut body = count.to_vec();
        body.extend(from_hex(&one).unwrap());
        body.extend([0, 0]);
        body.extend(&written);
        body
    };
    let ask = |body: Vec<u8>| async move {
        let host = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/lookup"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_bytes(body)
                    .insert_header("Content-Type", "application/octet-stream"),
            )
            .mount(&host)
            .await;
        HttpsOverlayLookupFacilitator::new(true)
            .lookup(
                &host.uri(),
                &LookupQuestion::new(SERVICE, serde_json::json!({})),
                Some(5_000),
            )
            .await
    };

    match ask(answer(&[1])).await.unwrap() {
        LookupAnswer::OutputList { outputs } => assert_eq!(outputs.len(), 1),
        other => panic!("not an output list: {other:?}"),
    }
    for (count, words) in [
        (
            vec![0xfd, 1, 0],
            "Failed to read outpoint count: non-canonical varint: 1 encoded in 3 bytes",
        ),
        (
            vec![0xfe, 1, 0, 0, 0],
            "Failed to read outpoint count: non-canonical varint: 1 encoded in 5 bytes",
        ),
    ] {
        match ask(answer(&count)).await {
            Err(Error::OverlayError(text)) => assert_eq!(text, words, "{count:02x?}"),
            other => panic!("{count:02x?}: {other:?}"),
        }
    }
    let mut past = vec![0xff];
    past.extend(((1u64 << 53) + 1).to_le_bytes());
    match ask(answer(&past)).await {
        Err(Error::OverlayResourceLimit(limit)) => assert_eq!(limit, "maxOutputs"),
        other => panic!("past 2^53: {other:?}"),
    }
    let mut signed = vec![0xff];
    signed.extend((1u64 << 63).to_le_bytes());
    match ask(answer(&signed)).await {
        Err(Error::OverlayResourceLimit(limit)) => assert_eq!(limit, "maxOutputs"),
        other => panic!("at 2^63: {other:?}"),
    }
}
