//! The reader's verdicts and words on the kvstore cases of
//! `tests/vectors/token_envelope_544.json` (#544), each the reference's
//! `decodeAndVerifyKVStoreToken` at `ts-stack@edf6e03` under Node v22.18.0.
#![cfg(test)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;

#[test]
fn the_reader_gives_the_reference_verdict_in_its_words_544() {
    let v: serde_json::Value =
        serde_json::from_str(include_str!("../../tests/vectors/token_envelope_544.json")).unwrap();
    let cases = v["kvstore"]["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 7);
    for case in cases {
        let script = LockingScript::from_hex(case["locking_script"].as_str().unwrap()).unwrap();
        let read = decode_and_verify(&script);
        match (case["words"].as_str(), case["name"].as_str().unwrap()) {
            (None, name) => assert_eq!(read.unwrap().value, case["value"], "{name}"),
            // V8's `JSON.parse` words for a protocol text that is no JSON;
            // serde's here, the same refusal.
            (Some(words), "raw_protocol") => {
                assert!(words.contains("is not valid JSON"));
                assert!(read.is_err());
            }
            (Some(words), name) => {
                assert_eq!(read.unwrap_err(), refused(words), "{name}");
            }
        }
    }
}

/// #550: the reference's token with its locking key's or its controller
/// field's tag set to `05` (the compact form k256 read as `02 || x`), refused
/// in `Point.fromDER`'s words, as `tests/vectors/sec1_tag_05_550.json` records
/// the reference refusing both (`kvStoreTokenValidation.ts:76-81`, `:88`).
#[test]
fn a_tag_05_key_is_refused_in_the_reference_words_550() {
    let v: serde_json::Value =
        serde_json::from_str(include_str!("../../tests/vectors/sec1_tag_05_550.json")).unwrap();
    for name in ["kvstore_lock_key", "kvstore_controller"] {
        let case = v["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == name)
            .unwrap();
        let script = LockingScript::from_hex(case["input"].as_str().unwrap()).unwrap();
        let words = case["words"].as_str().unwrap();
        assert_eq!(words, "Unknown point format");
        assert_eq!(
            decode_and_verify(&script).unwrap_err(),
            refused(words),
            "{name}"
        );
    }
}

/// The door returns the decoder's resource decline in its own class, and
/// reads the declined script under the same ceiling to build no refusal;
/// a caller's larger limit (here none) reads every chunk, and under the
/// ceiling the door answers the refusal it answered before. RED while the
/// refusal's words were built from a whole, unbounded read of the script.
#[test]
fn a_many_opcode_script_is_declined_in_the_resource_class() {
    let script = crate::script::templates::pushdrop_position::many_opcode_script();
    assert!(matches!(
        decode_and_verify(&script),
        Err(Error::ScriptResourceLimit(_))
    ));
    // Not read whole: the script holds no chunks, so a bounded read walks the
    // bytes again and declines at the crossing chunk.
    let unit = core::mem::size_of::<crate::script::ScriptChunk>() as u64;
    match script.as_script().chunks_bounded(Some(32_000_000)) {
        Err(Error::ScriptResourceLimit(limit)) => assert!(limit.attempted <= 32_000_000 + unit),
        other => panic!("expected a decline, got {other:?}"),
    }
    assert_eq!(
        script.as_script().chunks_bounded(None).unwrap().len(),
        2_100_000
    );
    let few = LockingScript::from_binary(&[crate::script::op::OP_NOP; 3]).unwrap();
    assert_eq!(
        decode_and_verify(&few).unwrap_err(),
        refused("script.chunks[0].data must have value")
    );
}
