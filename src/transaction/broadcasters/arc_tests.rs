//! The unit tests of `arc.rs`: the configuration's defaults, the constructors, and the 2xx verdict, the recorded ARC bodies replayed through it.
#![cfg(test)]

use super::*;

#[cfg(test)]
mod tests {
    use super::verdict::ArcTxResponse;
    use super::*;
    use crate::transaction::BroadcastStatus;
    use crate::transaction::Txid;

    /// The verdict for the transaction whose id is `expected`'s text.
    fn arc_success_verdict(body: ArcTxResponse, expected: &str) -> BroadcastResult {
        super::verdict::arc_success_verdict(
            body,
            Txid::from_hex(expected).unwrap(),
            crate::util::debug_redact::AnswerText::for_answer(
                "https://arc.invalid/v1/tx",
                "https://arc.invalid/v1/tx",
            ),
        )
    }
    use serde_json::Value;

    const TXID: &str = "4d76b00f29e480e0a933cef9d9ffe303d6ab919e2cdb265dd2cea41089baa85a";

    fn body(json: Value) -> ArcTxResponse {
        serde_json::from_value(json).expect("an ARC body")
    }

    #[test]
    fn test_arc_config_default() {
        let config = ArcConfig::default();
        assert_eq!(config.url, "https://arc.gorillapool.io");
        assert!(config.api_key.is_none());
        assert_eq!(config.timeout_ms, 30_000);
    }

    #[test]
    fn test_arc_broadcaster_new() {
        let broadcaster =
            ArcBroadcaster::new("https://custom.arc.com", Some("api_key".to_string())).unwrap();
        assert_eq!(broadcaster.url(), "https://custom.arc.com");
        assert_eq!(broadcaster.api_key(), Some("api_key"));
    }

    #[test]
    fn test_arc_broadcaster_default() {
        let broadcaster = ArcBroadcaster::default();
        assert_eq!(broadcaster.url(), "https://arc.gorillapool.io");
        assert!(broadcaster.api_key().is_none());
    }

    /// `new` and `Default` carry `ArcConfig::default`'s figures, so each lives
    /// in one place (#1044; both doors build from the config since #1066).
    #[test]
    fn new_and_default_carry_the_configs_default_figures_1044() {
        let expected = ArcConfig::default();
        let default = ArcBroadcaster::default();
        assert_eq!(default.config.url, expected.url);
        assert_eq!(default.config.api_key, expected.api_key);
        assert_eq!(default.config.timeout_ms, expected.timeout_ms);
        let new = ArcBroadcaster::new("https://custom.arc.invalid", Some("k".to_string())).unwrap();
        assert_eq!(new.config.url, "https://custom.arc.invalid");
        assert_eq!(new.config.api_key.as_deref(), Some("k"));
        assert_eq!(new.config.timeout_ms, expected.timeout_ms);
    }

    #[test]
    fn test_arc_broadcaster_with_config() {
        let config = ArcConfig {
            url: "https://test.arc.com".to_string(),
            api_key: Some("test-key".to_string()),
            timeout_ms: 60_000,
        };
        let broadcaster = ArcBroadcaster::with_config(config).unwrap();
        assert_eq!(broadcaster.url(), "https://test.arc.com");
        assert_eq!(broadcaster.api_key(), Some("test-key"));
    }

    // The verdict on a 2xx (bsv-stack-lean #35, P0-2).

    #[test]
    fn a_rejected_tx_status_on_an_http_2xx_is_a_failure_with_the_status_as_code() {
        let verdict = arc_success_verdict(
            body(serde_json::json!({
                "txid": TXID, "txStatus": "REJECTED", "extraInfo": "insufficient fee",
                "competingTxs": null, "status": 200, "title": "OK"
            })),
            TXID,
        );
        let failure = verdict.expect_err("REJECTED on HTTP 200 is a failure");
        assert_eq!(failure.status, BroadcastStatus::Error);
        assert_eq!(failure.code, "REJECTED");
        assert_eq!(failure.description, "REJECTED insufficient fee");
        assert_eq!(failure.txid, Some(Txid::from_hex(TXID).unwrap()));
        assert_eq!(
            failure.more,
            Some(serde_json::json!({"extraInfo": "insufficient fee"}))
        );
    }

    #[test]
    fn a_failure_description_is_trimmed_of_a_byte_order_mark_1161() {
        // `ARC.ts:95`: `${txStatus} ${extraInfo}`.trim(), ECMAScript's trim,
        // which removes U+FEFF where `str::trim` keeps it.
        let verdict = arc_success_verdict(
            body(
                serde_json::json!({"txid": TXID, "txStatus": "REJECTED", "extraInfo": "\u{feff}"}),
            ),
            TXID,
        );
        let failure = verdict.expect_err("REJECTED on HTTP 200 is a failure");
        assert_eq!(failure.description, "REJECTED");
    }

    #[test]
    fn a_failure_description_without_extra_info_is_trimmed_1161() {
        // `ARC.ts:95`: `${txStatus} ${extraInfo ?? ''}`.trim() trims the word
        // itself when `extraInfo` is absent; the `code` is the word as written.
        for word in [
            "\u{feff}SEEN_IN_ORPHAN_MEMPOOL",
            " SEEN_IN_ORPHAN_MEMPOOL\u{feff}",
        ] {
            let verdict = arc_success_verdict(
                body(serde_json::json!({"txid": TXID, "txStatus": word})),
                TXID,
            );
            let failure = verdict.expect_err("an orphan word on HTTP 200 is a failure");
            assert_eq!(failure.code, word);
            assert_eq!(failure.description, "SEEN_IN_ORPHAN_MEMPOOL");
        }
    }

    #[test]
    fn a_2xx_with_no_tx_status_is_a_failure_not_a_success() {
        let verdict = arc_success_verdict(
            body(serde_json::json!({"txid": TXID, "status": 200, "title": "OK"})),
            TXID,
        );
        let failure = verdict.expect_err("no txStatus is no verdict");
        assert_eq!(failure.code, "ERR_INVALID_RESPONSE");
        assert_eq!(
            failure.description,
            "ARC returned invalid transaction status metadata."
        );
    }

    #[test]
    fn double_spend_attempted_carries_the_competing_txs_into_the_failure() {
        let competitor = "F67CFB4C12B221AB1B5FEF6FDB5A72F82EBC6AAD8F28C6D0E5427043A2C5B0A9";
        let verdict = arc_success_verdict(
            body(serde_json::json!({
                "txid": TXID, "txStatus": "DOUBLE_SPEND_ATTEMPTED", "extraInfo": "",
                "competingTxs": [competitor], "status": 200, "title": "OK"
            })),
            TXID,
        );
        let failure = verdict.expect_err("DOUBLE_SPEND_ATTEMPTED on HTTP 200 is a failure");
        assert_eq!(failure.code, "DOUBLE_SPEND_ATTEMPTED");
        assert_eq!(failure.description, "DOUBLE_SPEND_ATTEMPTED");
        assert_eq!(
            failure.more,
            Some(serde_json::json!({"competingTxs": [competitor.to_ascii_lowercase()]}))
        );
    }

    #[test]
    fn an_accepted_tx_status_is_a_success_whose_message_is_the_status_word_and_extra_info() {
        let verdict = arc_success_verdict(
            body(serde_json::json!({
                "txid": TXID, "txStatus": "SEEN_ON_NETWORK", "extraInfo": "extra info",
                "competingTxs": null, "status": 200, "title": "OK"
            })),
            TXID,
        );
        let response = verdict.expect("SEEN_ON_NETWORK is a success");
        assert_eq!(response.status, BroadcastStatus::Success);
        assert_eq!(response.txid, TXID);
        assert_eq!(response.message, "SEEN_ON_NETWORK extra info");
        assert!(response.competing_txs.is_none());
    }

    /// `ARC.ts:121` at ts-stack@57c5f13: the success's `message` is
    /// `${txStatus} ${extraInfo ?? ''}` trimmed by ECMAScript's `trim`, so a
    /// U+FEFF or other white space ending the `extraInfo` is trimmed (a U+0085,
    /// the one character the two trims part on, is a control character the
    /// bound refuses first), and with no `extraInfo` the word alone (the word itself is matched
    /// untrimmed, `ARC.ts:78`, so only an exact word reaches it; #1161).
    #[test]
    fn an_accepted_success_message_is_trimmed_as_ecmascript_trims_it_1161() {
        for (status, extra, message) in [
            ("MINED", None, "MINED"),
            ("MINED", Some("\u{feff}"), "MINED"),
            ("MINED", Some(" \u{3000}"), "MINED"),
            ("SEEN_ON_NETWORK", Some(""), "SEEN_ON_NETWORK"),
            ("STORED", Some("queued \u{feff}"), "STORED queued"),
            ("STORED", Some("queued\u{2028}"), "STORED queued"),
        ] {
            let mut json = serde_json::json!({"txid": TXID, "txStatus": status});
            if let Some(extra) = extra {
                json["extraInfo"] = Value::String(extra.to_string());
            }
            let response = arc_success_verdict(body(json), TXID).expect("an accepted word");
            assert_eq!(response.message, message, "{status:?} {extra:?}");
            assert_eq!(response.tx_status.as_deref(), Some(status));
        }
    }

    /// Every recorded body of `tests/vectors/arc_tx_status_verdicts.json`, the
    /// same vector the HTTP test serves through wiremock, replayed through the
    /// verdict alone.
    #[test]
    fn the_recorded_arc_bodies_replay_through_the_verdict() {
        let vectors: Value = serde_json::from_str(include_str!(
            "../../../tests/vectors/arc_tx_status_verdicts.json"
        ))
        .expect("the vector parses");
        let txid = vectors["txid"].as_str().expect("txid");
        let cases = vectors["cases"].as_array().expect("cases");
        assert_ne!(cases.as_slice(), <[serde_json::Value; 0]>::default());

        let mut mismatches = Vec::new();
        for case in cases {
            let name = case["name"].as_str().expect("name");
            let http_status = case["http_status"].as_u64().expect("http_status");
            assert!(
                (200..300).contains(&http_status),
                "{name}: the verdict judges 2xx answers only"
            );
            let expect = &case["expect"];
            let verdict = arc_success_verdict(body(case["body"].clone()), txid);
            let why = match (expect["result"].as_str(), &verdict) {
                (Some("success"), Ok(response)) => {
                    let competing: Option<Vec<String>> =
                        expect["competing_txs"].as_array().map(|list| {
                            list.iter()
                                .map(|v| v.as_str().unwrap().to_string())
                                .collect()
                        });
                    if response.txid != txid
                        || Some(response.message.as_str()) != expect["message"].as_str()
                        || response.competing_txs != competing
                    {
                        Some(format!("success differs: {response:?}"))
                    } else {
                        None
                    }
                }
                (Some("failure"), Err(failure)) => {
                    let more = if expect["more"].is_null() {
                        None
                    } else {
                        Some(expect["more"].clone())
                    };
                    if Some(failure.code.as_str()) != expect["code"].as_str()
                        || Some(failure.description.as_str()) != expect["description"].as_str()
                        || failure.txid.map(|id| id.to_string()).as_deref() != Some(txid)
                        || failure.more != more
                    {
                        Some(format!("failure differs: {failure:?}"))
                    } else {
                        None
                    }
                }
                (expected, got) => Some(format!("expected {expected:?}, got {got:?}")),
            };
            if let Some(why) = why {
                mismatches.push(format!("  {name}: {why}"));
            }
        }
        assert!(
            mismatches.is_empty(),
            "{} of {} recorded bodies get the wrong verdict:\n{}",
            mismatches.len(),
            cases.len(),
            mismatches.join("\n")
        );
    }
}
