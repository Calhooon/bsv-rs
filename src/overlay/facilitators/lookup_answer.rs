//! A JSON lookup answer read from its text with no `Value` per byte (#1457,
//! the overlay twin of #365's wallet-path reader). It accepts what a plain
//! whole-`Value` reader accepts and produces the same answer; a seeded property
//! test (`answer_body_tests.rs`) pins the two, its oracle reading off a
//! `serde_json::Value` and the bytes through `byte_array`.

use super::{lookup_output_index, malformed, MAX_LOOKUP_BEEF_BYTES, MAX_LOOKUP_CONTEXT_BYTES};
use crate::overlay::lookup_limits::{normalized_output_count, resource_limit};
use crate::overlay::types::{LookupAnswer, OutputListItem};
use crate::primitives::SeededIndexMap;
use crate::util::json;
use crate::wallet::substrates::byte_fields::{read_lookup_byte_field, MAX_BYTES};
use crate::{Error, Result};
use serde_json::value::RawValue;

/// Read a JSON lookup answer from its text with no `Value` per byte: the
/// top-level object and, for an `output-list`, each output's members are
/// borrowed as `RawValue` text, and a `beef` or `context` byte member is
/// streamed to its bytes through [`read_lookup_byte_field`] rather than
/// materialized as a value per byte. `result` (freeform) and `formulas`
/// (formula) are read as the reference holds them (a cloned value, a typed
/// list), no byte members.
pub(super) fn parse_answer_streaming(text: &str, max_outputs: usize) -> Result<LookupAnswer> {
    // The top-level object, its members borrowed as `RawValue` text (a byte
    // member stays its text, not a value per byte). The caller validated the
    // whole body (`tree_path`), so a parse that is not an object is the only
    // error here, as the old `from_str::<Value>` then `as_object` had it.
    let fields: SeededIndexMap<String, &RawValue> = json::from_str(text)
        .map_err(|_| malformed(format_args!("the answer is not a JSON object")))?;
    // `Cow<str>`, not `&str`: an escaped type reads as the reference's `as_str`
    // reads it (a borrow refuses an escape).
    let answer_type = fields
        .get("type")
        .and_then(|raw| json::from_str::<std::borrow::Cow<'_, str>>(raw.get()).ok())
        .ok_or_else(|| malformed(format_args!("the answer has no string type member")))?;
    match answer_type.as_ref() {
        "output-list" => {
            let items: Vec<&RawValue> = fields
                .get("outputs")
                .and_then(|raw| json::from_str(raw.get()).ok())
                .ok_or_else(|| {
                    malformed(format_args!(
                        "an output-list answer without an outputs array"
                    ))
                })?;
            if items.len() > max_outputs {
                return Err(resource_limit("maxOutputs"));
            }
            normalized_output_count(items.len())?;
            let outputs = items
                .iter()
                .enumerate()
                .map(|(index, item)| parse_output_item_streaming(index, item))
                .collect::<Result<_>>()?;
            Ok(LookupAnswer::OutputList { outputs })
        }
        "freeform" => match fields.get("result") {
            // The member is valid JSON (the body parsed), so the value is read.
            Some(raw) => Ok(LookupAnswer::Freeform {
                result: json::from_str(raw.get())
                    .map_err(|e| Error::OverlayError(format!("Failed to parse JSON: {e}")))?,
            }),
            None => Err(Error::OverlayError(
                "Malformed lookup response: a freeform answer without a result member".into(),
            )),
        },
        "formula" => {
            let formulas = fields
                .get("formulas")
                .and_then(|raw| json::from_str(raw.get()).ok())
                .unwrap_or_default();
            Ok(LookupAnswer::Formula { formulas })
        }
        other => Err(Error::OverlayError(format!(
            "Unknown answer type: a text of {} characters",
            other.chars().count()
        ))),
    }
}

/// One output-list item read from its text, with its `beef` and `context` byte
/// members streamed. `outputIndex` and `txid` are small scalars, read off the
/// member as the reference reads them.
fn parse_output_item_streaming(index: usize, raw: &RawValue) -> Result<OutputListItem> {
    let fields: SeededIndexMap<String, &RawValue> = json::from_str(raw.get())
        .map_err(|_| malformed(format_args!("output {index} is not a JSON object")))?;
    let beef = fields
        .get("beef")
        .copied()
        .and_then(|raw| read_lookup_byte_field(raw, MAX_BYTES))
        .filter(|beef| !beef.is_empty() && beef.len() <= MAX_LOOKUP_BEEF_BYTES)
        .ok_or_else(|| {
            malformed(format_args!(
                "output {index} beef is not an array of 1 to {MAX_LOOKUP_BEEF_BYTES} bytes"
            ))
        })?;
    let output_index = fields
        .get("outputIndex")
        .and_then(|raw| json::from_str::<serde_json::Value>(raw.get()).ok())
        .and_then(|value| lookup_output_index(&value))
        .ok_or_else(|| {
            malformed(format_args!(
                "output {index} outputIndex is not an integer from 0 to 4294967295"
            ))
        })?;
    let context = match fields.get("context").copied() {
        None => None,
        Some(raw) => Some(
            read_lookup_byte_field(raw, MAX_BYTES)
                .filter(|context| context.len() <= MAX_LOOKUP_CONTEXT_BYTES)
                .ok_or_else(|| {
                    malformed(format_args!(
                        "output {index} context is not an array of at most \
                         {MAX_LOOKUP_CONTEXT_BYTES} bytes"
                    ))
                })?,
        ),
    };
    let txid_ok = |t: &str| t.len() == 64 && t.bytes().all(|b| b.is_ascii_hexdigit());
    let txid = match fields.get("txid") {
        None => None,
        // `Cow<str>`, not `&str`: an escaped txid reads as the reference's
        // `as_str` reads it.
        Some(raw) => Some(
            json::from_str::<std::borrow::Cow<'_, str>>(raw.get())
                .ok()
                .filter(|t| txid_ok(t))
                .ok_or_else(|| malformed(format_args!("output {index} txid is not 64 hex digits")))?
                .into_owned(),
        ),
    };
    Ok(OutputListItem {
        beef,
        output_index,
        context,
        txid,
    })
}
