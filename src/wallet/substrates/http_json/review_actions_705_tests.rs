//! #705: two survivors of the complete mutation run of 2026-12-02 in the
//! code-5 reader, pinned on its functions. No body reaches either through
//! `HttpWalletJson`: `is_review_body` admits only a code of 5, which
//! `safe_integer` always takes, and every `noSendChange` outpoint has passed
//! the result checks' `requireOutpoint` before `outpoint` reads it. Each is
//! the reference's rule (`Number.isSafeInteger`; `requireOutpoint`,
//! `WalletResultValidation.ts:1430-1441` at `ts-stack@edf6e03`) on a value
//! read as given.
#![cfg(test)]

use super::{outpoint, safe_integer};
use serde_json::json;

#[test]
fn a_code_is_a_safe_integer_or_no_code_705() {
    for (value, safe) in [
        (json!(5), true),
        (json!(5.0), true),
        (json!(-9_007_199_254_740_991_i64), true),
        (json!(5.5), false),
        (json!(9_007_199_254_740_992.0), false),
        (json!(1e300), false),
        (json!("5"), false),
    ] {
        assert_eq!(safe_integer(Some(&value)), safe, "{value}");
    }
    assert!(!safe_integer(None));
}

#[test]
fn an_outpoint_index_is_canonical_decimal_digits_705() {
    let txid = "33".repeat(32);
    for index in ["+1", "01", "00", "1a", ""] {
        let text = json!(format!("{txid}.{index}"));
        let refused = outpoint(&text, "createAction", "noSendChange[0]").unwrap_err();
        assert_eq!(
            refused.to_string(),
            crate::Error::WalletError(
                "Invalid createAction result noSendChange[0]: expected a canonical transaction \
                 outpoint"
                    .into()
            )
            .to_string(),
            "{index:?}"
        );
    }
    let read = outpoint(
        &json!(format!("{txid}.10")),
        "createAction",
        "noSendChange[0]",
    )
    .unwrap();
    assert_eq!(read.vout, 10);
}
