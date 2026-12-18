//! `Script`'s ASM reader and writer, a child of `script.rs` (its private
//! parser and chunk cache): the rest a folded `OP_RETURN` carries reads back
//! byte for byte (#634); a non-minimal push or an undefined opcode before it
//! does not, as before.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::{Script, ScriptChunk};
use crate::primitives::{from_hex, to_hex};
use crate::script::op::*;
use crate::Result;

impl Script {
    /// Constructs a Script instance from an ASM (Assembly) formatted string.
    ///
    /// # Errors
    ///
    /// `Error::InvalidHex` for a data token, or the data of an `OP_PUSHDATA1`,
    /// `OP_PUSHDATA2` or `OP_PUSHDATA4`, that is not hexadecimal;
    /// `Error::ScriptParseError` for a `0x` token that is not the last token or
    /// does not follow a bare `OP_RETURN`, and `Error::InvalidHex` when its
    /// bytes are not hexadecimal.
    ///
    /// # Example
    ///
    /// ```
    /// use bsv_rs::script::Script;
    ///
    /// let script = Script::from_asm("OP_DUP OP_HASH160 abcd1234 OP_EQUALVERIFY OP_CHECKSIG").unwrap();
    /// ```
    pub fn from_asm(asm: &str) -> Result<Self> {
        let mut chunks = Vec::new();

        if asm.is_empty() {
            return Ok(Self::from_chunks(chunks));
        }

        let tokens: Vec<&str> = asm.split(' ').filter(|s| !s.is_empty()).collect();
        let mut i = 0;

        while let Some(&token) = tokens.get(i) {
            // "0" and "-1" before all else (the reference's literals, `Script.ts:91-92`,
            // and the text `to_asm` wrote before #723), then the raw rest
            // after an `OP_RETURN`, then hex data (no opcode of that name) or
            // an opcode (`OP_0`, `OP_FALSE`, `OP_1NEGATE` among them)
            match name_to_opcode(token) {
                _ if token == "0" => {
                    chunks.push(ScriptChunk::new_opcode(OP_0));
                    i += 1;
                }
                _ if token == "-1" => {
                    chunks.push(ScriptChunk::new_opcode(OP_1NEGATE));
                    i += 1;
                }
                _ if token.starts_with("0x") => {
                    asm_raw_rest(&mut chunks, token, i, &tokens)?;
                    i += 1;
                }
                None => {
                    asm_hex_push(&mut chunks, token)?;
                    i += 1;
                }
                Some(op) => {
                    if op == OP_PUSHDATA1 || op == OP_PUSHDATA2 || op == OP_PUSHDATA4 {
                        // Format: OP_PUSHDATA1 <length> <hex>
                        if let Some(hex) = tokens.get(i + 2) {
                            let data = from_hex(hex)?;
                            chunks.push(ScriptChunk::new(op, Some(data)));
                            i += 3;
                        } else {
                            chunks.push(ScriptChunk::new_opcode(op));
                            i += 1;
                        }
                    } else {
                        chunks.push(ScriptChunk::new_opcode(op));
                        i += 1;
                    }
                }
            }
        }

        Ok(Self::from_chunks(chunks))
    }

    /// Serializes the script to an ASM formatted string.
    ///
    /// A chunk without data is written by its opcode's name, `OP_0` for
    /// `0x00` and `OP_1NEGATE` for `0x4f` as the reference's `toASM` names
    /// them (`OP.ts:6-7,11` at `ts-stack@edf6e03`; go-sdk's `NewFromASM`
    /// reads these names and not `0` or `-1`); until #723 they were written
    /// `0` and `-1`, which `from_asm` still reads. A chunk with data is its
    /// data's hex, save a push opcode (`OP_PUSHDATA4` or below) with empty
    /// data, written `OP_0` as the reference writes it (`Script.ts:720-724`
    /// at `ts-stack@9bb8cd069`): the empty token would read back as nothing.
    ///
    /// An `OP_RETURN` chunk carrying the rest of the script is written as
    /// `OP_RETURN` and the rest's own ASM when that reads back to the same
    /// bytes, else as `OP_RETURN 0x<hex>`, the raw bytes `from_asm` reads
    /// there; an empty rest is written as `OP_RETURN` alone. The reference
    /// writes the data's hex alone (`Script.ts:668-677`), which reads back as
    /// a push, and an empty rest as nothing (#634).
    pub fn to_asm(&self) -> String {
        let parts: Vec<String> = self.chunks().iter().map(Self::chunk_asm).collect();
        parts.join(" ")
    }

    fn chunk_asm(chunk: &ScriptChunk) -> String {
        let rest = match &chunk.data {
            Some(rest) if chunk.op == OP_RETURN => rest,
            _ => return chunk.to_asm(),
        };
        if rest.is_empty() {
            return "OP_RETURN".to_string();
        }
        let mut parts = vec!["OP_RETURN".to_string()];
        parts.extend(
            Self::parse_chunks(rest, false)
                .iter()
                .map(ScriptChunk::to_asm),
        );
        let asm = parts.join(" ");
        match Self::from_asm(&asm) {
            Ok(s) if s.to_binary().get(1..) == Some(&rest[..]) => asm,
            _ => format!("OP_RETURN 0x{}", to_hex(rest)),
        }
    }
}

/// A `0x` token of [`Script::from_asm`]: the rest after an `OP_RETURN`, as
/// raw bytes (`to_asm`); an empty one is the bare `OP_RETURN`. Raw bytes
/// stand only as the text's last token. Inlined into its caller, as the arm
/// it was, so the crate's code units are split as before it was lifted out.
#[inline]
fn asm_raw_rest(chunks: &mut [ScriptChunk], token: &str, i: usize, tokens: &[&str]) -> Result<()> {
    match chunks.last_mut() {
        Some(c) if c.op == OP_RETURN && c.data.is_none() && i + 1 == tokens.len() => {
            let rest = from_hex(&token[2..])?;
            c.data = (!rest.is_empty()).then_some(rest);
        }
        _ => {
            return Err(crate::Error::ScriptParseError(format!(
                "a raw-bytes token of {} characters: raw bytes only end a script after OP_RETURN",
                token.chars().count()
            )))
        }
    }
    Ok(())
}

/// A token of [`Script::from_asm`] that names no opcode: hex data (an odd
/// length read with a leading `0`), pushed by the shortest push opcode.
/// Inlined into its caller, as [`asm_raw_rest`] is.
#[allow(
    clippy::cast_possible_truncation,
    reason = "parsed push length fits byte"
)]
#[inline]
fn asm_hex_push(chunks: &mut Vec<ScriptChunk>, token: &str) -> Result<()> {
    let mut hex = token.to_string();
    #[allow(
        unknown_lints,
        clippy::manual_is_multiple_of,
        reason = "the `%` form as written; `unknown_lints` for a Clippy older than the lint"
    )]
    if hex.len() % 2 != 0 {
        hex = format!("0{hex}");
    }
    let data = from_hex(&hex)?;
    let len = data.len();

    let op = if len < OP_PUSHDATA1 as usize {
        len as u8
    } else if len < 256 {
        OP_PUSHDATA1
    } else if len < 65536 {
        OP_PUSHDATA2
    } else {
        OP_PUSHDATA4
    };

    chunks.push(ScriptChunk::new(op, Some(data)));
    Ok(())
}
