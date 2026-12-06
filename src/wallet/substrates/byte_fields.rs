//! A byte field of a wallet's JSON body read as the reference's
//! `HTTPWalletJSON` reads an array of byte numbers (#339, #365;
//! `ts-stack@edf6e03` `normalizeBRC100ByteArray`, `BRC100ByteEncoding.ts:5-23`,
//! `:81-86`): an array of integers 0 to 255, or the historical object form
//! `JSON.stringify(new Uint8Array(..))` writes. A success answer's byte
//! members are checked and read by `result_values` (`bytes.rs`, `raw_tree.rs`)
//! and the typed shapes, each carrying its own reference citation.

use serde_json::Value;

/// The wallet substrates' one byte bound (#526): the reference's
/// `MAX_WALLET_WIRE_FRAME_BYTES` (`ts-stack@edf6e03`
/// `packages/sdk/src/wallet/substrates/WalletWire.ts:9`), read by
/// `validateWalletResult` (`WalletResultValidation.ts:632-636`, `:680-733`,
/// `:873-879`): `bytes`' default bound here and in `result_values/bytes.rs`,
/// and the request, response and total-byte caps of
/// `result_values/boundary.rs`, `raw_tree.rs` and `wire.rs`; and, under their
/// own names (#532), the HTTP wire substrate's frame cap (`http_wire.rs`), the
/// argument validators' byte bound (`validation/crypto.rs`) and the wire
/// processor's (`wire/validation.rs`).
pub(crate) const MAX_BYTES: usize = 256 * 1024 * 1024;

/// `normalizeBRC100ByteArray` (`BRC100ByteEncoding.ts:81-86`), then
/// `bytes(value, call, field)` (`WalletResultValidation.ts:868-906`): an
/// array of integers 0 to 255, or the historical object form, at most 256 MiB.
pub(crate) fn byte_array(value: &Value) -> Option<Vec<u8>> {
    let bytes: Vec<u8> = match value {
        Value::Array(items) if items.len() <= MAX_BYTES => {
            items.iter().map(byte).collect::<Option<_>>()?
        }
        Value::Object(_) => historical_bytes(value)?,
        _ => return None,
    };
    (bytes.len() <= MAX_BYTES).then_some(bytes)
}

/// `normalizeHistoricalByteObject` (`BRC100ByteEncoding.ts:52-71`): the
/// object `JSON.stringify(new Uint8Array(..))` writes, at least one key, its
/// keys exactly `"0"` to `"n-1"`, each a byte. `Object.keys` lists integer
/// keys ascending whatever their order in the text, so each index is looked
/// up; `n` keys holding every index below `n` are exactly those. An empty
/// object is refused, as the reference's walker leaves it.
fn historical_bytes(value: &Value) -> Option<Vec<u8>> {
    let keys = value.as_object().filter(|keys| !keys.is_empty())?;
    (0..keys.len())
        .map(|i| keys.get(&i.to_string()).and_then(byte))
        .collect()
}

/// `isByte` (`BRC100ByteEncoding.ts:32-34`): `Number.isInteger` from 0 to
/// 255, so `1.0` and `-0` are bytes as `JSON.parse` reads them.
fn byte(value: &Value) -> Option<u8> {
    if let Some(n) = value.as_u64() {
        return u8::try_from(n).ok();
    }
    // an integral float in range: the first byte not below it is its value
    let n = (value.as_f64()).filter(|n| (0.0..=255.0).contains(n) && n.fract() == 0.0)?;
    (0..=u8::MAX).find(|&b| f64::from(b) >= n)
}

#[cfg(all(test, feature = "http"))]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn the_historical_object_form_is_read_by_its_indexes_in_any_text_order() {
        let read = |text: &str| byte_array(&serde_json::from_str(text).unwrap());
        assert_eq!(read(r#"{"0":1,"1":2,"2":255}"#), Some(vec![1, 2, 255]));
        assert_eq!(read(r#"{"2":255,"0":1,"1":2}"#), Some(vec![1, 2, 255]));
        // a repeated key is its last value, as JSON.parse keeps it
        assert_eq!(read(r#"{"0":9,"0":1}"#), Some(vec![1]));
        assert_eq!(read("[1,2,255]"), Some(vec![1, 2, 255]));
        assert_eq!(read("[]"), Some(vec![]));
        // `Number.isInteger`: an integral float and negative zero are bytes
        assert_eq!(read("[1.0,-0.0,2e0]"), Some(vec![1, 0, 2]));
        assert_eq!(read(r#"{"0":255.0}"#), Some(vec![255]));
        // the integer text `-0` (#365)
        assert_eq!(read(r#"{"0":-0,"1":1}"#), Some(vec![0, 1]));
        assert_eq!(read("[-0]"), Some(vec![0]));
    }

    #[test]
    fn an_object_not_the_historical_form_is_refused() {
        for text in [
            "{}",
            r#"{"1":1}"#,
            r#"{"0":1,"2":2}"#,
            r#"{"00":1}"#,
            r#"{"0":1,"01":2}"#,
            r#"{"0":1,"length":1}"#,
            r#"{"0":256}"#,
            r#"{"0":-1}"#,
            r#"{"0":"1"}"#,
            r#"{"0":null}"#,
            r#"{"0":1.5}"#,
        ] {
            assert_eq!(
                byte_array(&serde_json::from_str(text).unwrap()),
                None,
                "{text}"
            );
        }
        assert_eq!(byte_array(&json!("0102")), None);
        assert_eq!(byte_array(&json!([1, 256])), None);
    }
}
