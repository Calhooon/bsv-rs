//! The rows of `tests/vectors/wallet_byte_object_1859.json` (#1859), read for
//! `tests/wallet_json_byte_object_1859.rs` and the unit tests of
//! `src/wallet/substrates/http_json/key_requests_1859_tests.rs`.

use serde_json::Value;

const VECTOR: &str = include_str!("../vectors/wallet_byte_object_1859.json");

/// The rows the reference reads and this crate refuses, stated in
/// `docs/DIVERGENCES.md`: an array's element spelt with a fraction, an exponent
/// or a sign, and a repeated key whose earlier value the JSON reader itself
/// refuses (a number past a double, a lone surrogate).
pub(crate) const STATED: [&str; 5] = [
    "[1.0]",
    "[-0]",
    "[2e0]",
    r#"{"0":1e400,"0":1}"#,
    r#"{"0":"\ud800","0":1}"#,
];

/// A member's text and the bytes the reference read of it.
pub(crate) struct Row {
    pub text: String,
    pub bytes: Option<Vec<u8>>,
}

impl Row {
    /// The text, or the head of a long one, for a failure's words.
    pub(crate) fn name(&self) -> &str {
        self.text.get(..60).unwrap_or(&self.text)
    }
}

pub(crate) fn rows() -> Vec<Row> {
    let vector: Value = VECTOR.parse().unwrap();
    let rows = vector["rows"].as_array().unwrap();
    rows.iter().map(row).collect()
}

fn row(row: &Value) -> Row {
    let Some(entries) = row["entries"].as_u64() else {
        let text = row["text"].as_str().unwrap().to_owned();
        let bytes = row["bytes"].as_str().map(|hex| hex::decode(hex).unwrap());
        return Row { text, bytes };
    };
    let bytes: Vec<u8> = (0..entries).map(|i| (i % 256) as u8).collect();
    assert_eq!(row["length"], entries);
    let digest = hex::encode(bsv_rs::primitives::sha256(&bytes));
    assert_eq!(
        row["sha256"], digest,
        "the recorded bytes of {entries} entries"
    );
    let members: Vec<String> = (bytes.iter().enumerate())
        .map(|(i, byte)| format!(r#""{i}":{byte}"#))
        .collect();
    Row {
        text: format!("{{{}}}", members.join(",")),
        bytes: Some(bytes),
    }
}
