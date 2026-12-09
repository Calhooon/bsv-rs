//! `fuzz_script_asm`'s seeds: the ASM texts of
//! `tests/vectors/script_asm_603_a.json`, each built as its test builds it
//! (`tests/script_script_603_a.rs`, `asm_text`: a part `{ "bytes": n }` a hex
//! token of n bytes, byte i being (7i + 1) mod 256), the empty text and a text
//! past 1 KiB left out (libFuzzer runs the empty input on its own); beside each
//! text `from_asm` reads, the ASM `to_asm` writes for it; and the ASM `to_asm`
//! writes for an `OP_RETURN` whose rest reads back as no script, the raw rest
//! `0x<hex>`.
use super::{read, Corpus};
use bsv_rs::primitives::to_hex;
use bsv_rs::script::Script;
use serde_json::Value;
use std::path::Path;

/// The longest seed text: the PUSHDATA2 and PUSHDATA4 cases' hex tokens
/// (65,535 and 65,536 bytes) are left out of the corpus.
const MAX_TEXT: usize = 1024;

fn asm_text(parts: &Value) -> String {
    parts
        .as_array()
        .unwrap()
        .iter()
        .map(|part| match part {
            Value::String(s) => s.clone(),
            other => {
                let n = other["bytes"].as_u64().unwrap() as usize;
                to_hex(
                    &(0..n)
                        .map(|i| ((7 * i + 1) % 256) as u8)
                        .collect::<Vec<_>>(),
                )
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

pub(crate) fn script_asm_corpus(base: &Path) {
    let vector: Value = serde_json::from_str(&read("tests/vectors/script_asm_603_a.json")).unwrap();
    let mut seeds = Corpus::new(base, "fuzz_script_asm");
    for case in vector["asm"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let text = asm_text(&case["parts"]);
        if text.is_empty() || text.len() > MAX_TEXT {
            continue;
        }
        seeds.add(name, text.as_bytes());
        if let Ok(script) = Script::from_asm(&text) {
            seeds.add(&format!("{name}-written"), script.to_asm().as_bytes());
        }
    }
    // `OP_RETURN` then a cut push: its rest is written as raw bytes.
    let raw_rest = Script::from_binary(&[0x6a, 0x4c]).unwrap().to_asm();
    seeds.add("op-return-raw-rest", raw_rest.as_bytes());
    seeds.report("fuzz_script_asm");
}
