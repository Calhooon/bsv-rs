//! A transaction's off-chain values, read from its metadata as the
//! reference's broadcaster reads them (#815): `tx.metadata["OffChainValues"]`
//! absent is no values; present, it is an array whose every element is an
//! integer from 0 to 255, or the broadcast is refused before the BEEF is
//! written and before any host is asked (`ts-stack@edf6e03`
//! `packages/sdk/src/overlay-tools/SHIPBroadcaster.ts:456-463`,
//! `isExactByteArray`, `:129-144`; the same lines' rule at `57c5f130`,
//! `:560-567`). Until #815 a value that was no such array was dropped and
//! the transaction sent without off-chain values.
//!
//! A number is judged as `Number.isInteger` judges the JSON number: `7.0`
//! and `2e0` are the integers 7 and 2 and `-0.0` is 0. A JSON `null` is
//! present and refused, as the reference refuses a `null` member
//! (`rawOffChainValues !== undefined`).

use serde_json::Value;

/// The reference's refusal (`SHIPBroadcaster.ts:461`).
pub(super) const REFUSAL: &str = "Transaction off-chain values must be a dense byte array.";

/// This crate's code for that refusal; the reference throws a `TypeError`
/// and has no code.
pub(super) const CODE: &str = "ERR_OFF_CHAIN_VALUES";

/// The metadata member as bytes: `Ok(None)` when absent, `Err(())` when
/// present and no array of bytes.
pub(super) fn read(member: Option<&Value>) -> Result<Option<Vec<u8>>, ()> {
    let Some(value) = member else {
        return Ok(None);
    };
    let Value::Array(items) = value else {
        return Err(());
    };
    items
        .iter()
        .map(|item| byte(item).ok_or(()))
        .collect::<Result<Vec<u8>, ()>>()
        .map(Some)
}

/// One element as a byte, by `Number.isInteger` and the range 0 to 255.
fn byte(item: &Value) -> Option<u8> {
    let Value::Number(number) = item else {
        return None;
    };
    if let Some(unsigned) = number.as_u64() {
        return u8::try_from(unsigned).ok();
    }
    // A negative integer reads as a float here and fails the range.
    let float = number.as_f64()?;
    if float.fract() != 0.0 || !(0.0..=255.0).contains(&float) {
        return None;
    }
    // An integer from 0 to 255 (or -0.0): the cast is exact.
    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "float is an integer in 0..=255, checked above"
    )]
    let byte = float as u8;
    Some(byte)
}
