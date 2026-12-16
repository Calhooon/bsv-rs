//! The wallet validation rows of #819 (the reads of #1006, outside its
//! subject).
//!
//! - `QueryMode::from_str` reads the text case for case, as the reference's
//!   validators compare it (`ts-stack@edf6e03`
//!   `packages/sdk/src/wallet/validationHelpers.ts:1623-1625,1686-1688`, `===`)
//!   and as go-sdk@2ca481c's `QueryModeFromString` does
//!   (`wallet/interfaces.go:295-302`, a `switch` on the text). Until #819 it
//!   lower-cased the text first, so `"ALL"` read as `QueryMode::All` where
//!   `validate_query_mode` and serde's reading refuse it.
//! - `OutputInclude::from_str` the same: `"locking scripts"` and
//!   `"entire transactions"` as given, as the reference's validator compares
//!   `args.include` (`validationHelpers.ts:1626-1631`, `!==`) and as serde
//!   reads the type; it lower-cased the text first until #819.
//! - The two-argument `validate_satoshis` of `wallet::types` is the
//!   three-argument one of `wallet::validation` with no minimum: one body,
//!   the same verdicts and words.
//! - The words of the two refusals are this crate's, stated: the reference
//!   throws `WERR_INVALID_PARAMETER`, `The tagQueryMode parameter must be
//!   undefined, 'any', or 'all'` (`WERR_INVALID_PARAMETER.ts:14`), code 6.
#![cfg(feature = "wallet")]
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use bsv_rs::wallet::validation::validate_query_mode;
use bsv_rs::wallet::{OutputInclude, QueryMode};
use bsv_rs::Error;

#[test]
fn query_mode_from_str_is_case_exact_as_the_reference_819() {
    assert_eq!("any".parse::<QueryMode>().unwrap(), QueryMode::Any);
    assert_eq!("all".parse::<QueryMode>().unwrap(), QueryMode::All);
    for refused in ["ANY", "Any", "ALL", "All", "aLl", "", " all", "both"] {
        assert_eq!(
            refused.parse::<QueryMode>(),
            Err(Error::WalletError(format!(
                "Invalid query mode: expected 'any' or 'all', got a text of {} characters",
                refused.chars().count()
            ))),
            "{refused:?}"
        );
    }
}

#[test]
fn query_mode_from_str_agrees_with_the_validator_and_serde_819() {
    for text in ["any", "all", "ANY", "All", "", "x"] {
        let parsed = text.parse::<QueryMode>().ok();
        let validated = validate_query_mode(Some(text), "tagQueryMode").ok();
        let read = serde_json::from_str::<QueryMode>(&format!("\"{text}\"")).ok();
        assert_eq!(parsed, validated, "{text:?}");
        assert_eq!(parsed, read, "{text:?}");
    }
}

#[test]
fn the_two_validate_satoshis_answer_alike_819() {
    use bsv_rs::wallet::types::validate_satoshis as two;
    use bsv_rs::wallet::types::MAX_SATOSHIS;
    use bsv_rs::wallet::validation::validate_satoshis as three;
    for value in [
        0,
        1,
        546,
        MAX_SATOSHIS - 1,
        MAX_SATOSHIS,
        MAX_SATOSHIS + 1,
        u64::MAX,
    ] {
        assert_eq!(
            two(value, "satoshis"),
            three(value, "satoshis", None),
            "{value}"
        );
    }
    assert_eq!(
        two(MAX_SATOSHIS + 1, "outputValue"),
        Err(Error::WalletError(format!(
            "Invalid outputValue: {} exceeds maximum of {MAX_SATOSHIS} satoshis",
            MAX_SATOSHIS + 1
        )))
    );
}

#[test]
fn the_query_mode_refusals_keep_this_crates_words_stated_819() {
    // The reference: `The tagQueryMode parameter must be undefined, 'any',
    // or 'all'`, code 6. Here: a `WalletError` in this crate's words.
    assert_eq!(
        validate_query_mode(Some("ALL"), "tagQueryMode"),
        Err(Error::WalletError(
            "Invalid tagQueryMode: must be 'any' or 'all', got a text of 3 characters".to_string()
        ))
    );
}

#[test]
fn output_include_from_str_is_case_exact_as_the_reference_819() {
    assert_eq!(
        "locking scripts".parse::<OutputInclude>().unwrap(),
        OutputInclude::LockingScripts
    );
    assert_eq!(
        "entire transactions".parse::<OutputInclude>().unwrap(),
        OutputInclude::EntireTransactions
    );
    for refused in [
        "LOCKING SCRIPTS",
        "Locking Scripts",
        "Entire Transactions",
        "ENTIRE TRANSACTIONS",
        "",
        " locking scripts",
        "locking scripts ",
    ] {
        assert_eq!(
            refused.parse::<OutputInclude>(),
            Err(Error::WalletError(format!(
                "Invalid output include mode: expected 'locking scripts' or 'entire transactions', got a text of {} characters",
                refused.chars().count()
            ))),
            "{refused:?}"
        );
    }
}

#[test]
fn every_wallet_text_enum_parses_as_serde_reads_it_819() {
    for text in [
        "any",
        "all",
        "ANY",
        "All",
        "",
        "locking scripts",
        "LOCKING SCRIPTS",
        "entire transactions",
        "Entire Transactions",
    ] {
        let json = format!("\"{text}\"");
        assert_eq!(
            text.parse::<QueryMode>().ok(),
            serde_json::from_str::<QueryMode>(&json).ok(),
            "{text:?}"
        );
        assert_eq!(
            text.parse::<OutputInclude>().ok(),
            serde_json::from_str::<OutputInclude>(&json).ok(),
            "{text:?}"
        );
    }
}
