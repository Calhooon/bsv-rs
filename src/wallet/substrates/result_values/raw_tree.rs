//! A flat index of a syntactically checked JSON body. Descendants are scanned
//! once, never reparsed through each ancestor. Arrays keep only container
//! children and byte statistics, not an allocation for every scalar byte.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::{
    boundary::{unsafe_key, MAX_BYTES},
    invalid, key_order, Result,
};
use crate::primitives::SeededIndexMap;
use crate::util::json;
#[cfg(feature = "http")]
use num_traits::ToPrimitive;
use serde_json::value::RawValue;
#[cfg(feature = "http")]
use std::ops::Range;

const MAX_NODES: usize = 1_000_000;

enum Member<'a> {
    Scalar(&'a str),
    Container(usize),
}

enum Kind<'a> {
    Array {
        length: usize,
        bytes: bool,
        children: Vec<usize>,
    },
    Object(SeededIndexMap<String, Member<'a>>),
    /// An in-order historical byte object `{"0": b0, "1": b1, ..}` held as its
    /// bytes alone, no map entry per byte (#1457). Its observable `bytes`,
    /// `check` node count and `normalized` text match the `Object` map form it
    /// replaces; an object that is not a pure in-order byte object stays an
    /// `Object`.
    ByteObject(Vec<u8>),
}

struct Node<'a> {
    #[cfg(feature = "http")]
    range: Range<usize>,
    kind: Kind<'a>,
    keys_valid: bool,
}

#[derive(Default)]
struct Walk {
    nodes: usize,
    copied: usize,
    pending: Vec<usize>,
}

struct Frame<'a> {
    #[cfg(feature = "http")]
    start: usize,
    kind: Kind<'a>,
    key: Option<String>,
    keys_valid: bool,
    /// An object's in-order byte values accumulated compactly while it is still
    /// a pure byte object (#1457); unrolled into `kind`'s map on a break.
    bytes: Vec<u8>,
    /// True while this object frame is still a candidate in-order byte object.
    byte_object: bool,
}

impl<'a> Frame<'a> {
    fn new(_start: usize, opener: u8) -> Self {
        Self {
            #[cfg(feature = "http")]
            start: _start,
            kind: if opener == b'{' {
                Kind::Object(SeededIndexMap::default())
            } else {
                Kind::Array {
                    length: 0,
                    bytes: true,
                    children: Vec::new(),
                }
            },
            key: None,
            keys_valid: true,
            bytes: Vec::new(),
            byte_object: opener == b'{',
        }
    }

    fn finish(mut self, _end: usize) -> Node<'a> {
        let kind = if self.byte_object {
            // A pure in-order byte object (an empty object is `ByteObject([])`,
            // which `bytes` reads as no byte object, as the empty map was).
            Kind::ByteObject(std::mem::take(&mut self.bytes))
        } else {
            if let Kind::Object(fields) = &mut self.kind {
                fields.sort_by(|a, _, b, _| key_order(a).cmp(&key_order(b)));
            }
            std::mem::replace(
                &mut self.kind,
                Kind::Array {
                    length: 0,
                    bytes: false,
                    children: Vec::new(),
                },
            )
        };
        Node {
            #[cfg(feature = "http")]
            range: self.start.._end,
            kind,
            keys_valid: self.keys_valid,
        }
    }

    /// Move the accumulated in-order bytes into the object's map as `Byte`
    /// members and leave the candidate; the common general object breaks on its
    /// first non-index key with nothing accumulated.
    fn unroll(&mut self) {
        let bytes = std::mem::take(&mut self.bytes);
        if let Kind::Object(fields) = &mut self.kind {
            for (index, byte) in bytes.into_iter().enumerate() {
                // The prefix bytes become `Scalar` members holding their decimal
                // text (a static, so it needs no allocation and reads as any
                // scalar byte does), as the object read token for token before
                // the compaction.
                fields.insert(index.to_string(), Member::Scalar(byte_text(byte)));
            }
        }
        self.byte_object = false;
    }

    fn capture_key(&mut self, token: &str) -> bool {
        if !matches!(self.kind, Kind::Object(_)) || self.key.is_some() {
            return false;
        }
        // Defer the representation residue until this object is visited.
        self.key = Some(json::from_str(token).unwrap_or_else(|_| {
            self.keys_valid = false;
            token.to_owned()
        }));
        true
    }

    fn push(&mut self, member: Member<'a>) {
        if let Kind::Array {
            length,
            bytes,
            children,
        } = &mut self.kind
        {
            *length += 1;
            *bytes &= matches!(&member, Member::Scalar(text) if is_byte(text));
            if let Member::Container(index) = member {
                children.push(index);
            }
            return;
        }
        let Some(key) = self.key.take() else {
            return;
        };
        // While this object is still a pure byte object, accumulate the next
        // in-order byte value compactly; on the first break (a non-index key, a
        // non-byte value, a container) unroll the prefix and insert the member.
        if self.byte_object {
            if let Member::Scalar(text) = member {
                if self.keys_valid && key == self.bytes.len().to_string() {
                    if let Some(byte) = byte_value(text) {
                        self.bytes.push(byte);
                        return;
                    }
                }
            }
            self.unroll();
        }
        if let Kind::Object(fields) = &mut self.kind {
            fields.insert(key, member);
        }
    }
}

#[cfg(feature = "http")]
enum Part<'a> {
    Node(usize, bool),
    Raw(&'a str),
    Key(&'a str),
    Text(&'static str),
}

pub(in crate::wallet::substrates) struct Snapshot<'a> {
    #[cfg(feature = "http")]
    text: &'a str,
    // Children are indices, so even destruction has no recursive stack use.
    nodes: Vec<Node<'a>>,
}

fn is_byte(text: &str) -> bool {
    byte_value(text).is_some()
}

/// `is_byte`'s value: a JSON number that is an integer `0` to `255` (an integral
/// float `1.0`, `-0`, `2e0` included, as `isByte` reads one), else `None`. The
/// value is used only for an in-order byte object's compact bytes and never
/// grows the accept set `is_byte` already checked (`byte_fields::byte`).
fn byte_value(text: &str) -> Option<u8> {
    let n = text
        .parse::<f64>()
        .ok()
        .filter(|n| n.fract() == 0.0 && (0.0..=255.0).contains(n))?;
    // The first byte not below it is its value, as `byte_fields::byte` reads
    // one, with no cast.
    (0..=u8::MAX).find(|&b| f64::from(b) >= n)
}

/// The decimal text `"0"` to `"255"` of a byte, a static so an unrolled byte
/// member needs no allocation and reads as any scalar byte token does.
#[allow(
    clippy::indexing_slicing,
    reason = "a byte indexes an array of 256 below its length"
)]
fn byte_text(byte: u8) -> &'static str {
    static BYTE_STRINGS: std::sync::LazyLock<[String; 256]> =
        std::sync::LazyLock::new(|| std::array::from_fn(|i| i.to_string()));
    BYTE_STRINGS[usize::from(byte)].as_str()
}

fn token_end(text: &[u8], start: usize) -> usize {
    let mut end = start + 1;
    if text.get(start) == Some(&b'"') {
        while let Some(byte) = text.get(end) {
            end += 1;
            match byte {
                b'"' => break,
                b'\\' => end += 1,
                _ => {}
            }
        }
    } else {
        while text.get(end).is_some_and(|b| !b",]} \t\r\n".contains(b)) {
            end += 1;
        }
    }
    end
}

impl<'a> Snapshot<'a> {
    pub(super) fn read(raw: &'a RawValue, call: &str) -> Result<Self> {
        let text = raw.get();
        let mut nodes = Vec::new();
        let mut frames: Vec<Frame<'a>> = Vec::new();
        let mut offset = 0;
        while let Some(byte) = text.as_bytes().get(offset) {
            let member = match byte {
                b'{' | b'[' => {
                    frames.push(Frame::new(offset, *byte));
                    offset += 1;
                    continue;
                }
                b'}' | b']' => {
                    let frame = frames
                        .pop()
                        .ok_or_else(|| invalid(call, "value", "an object"))?;
                    let index = nodes.len();
                    nodes.push(frame.finish(offset + 1));
                    offset += 1;
                    Member::Container(index)
                }
                b':' | b',' | b' ' | b'\n' | b'\r' | b'\t' => {
                    offset += 1;
                    continue;
                }
                _ => {
                    let end = token_end(text.as_bytes(), offset);
                    let token = &text[offset..end];
                    offset = end;
                    if frames
                        .last_mut()
                        .is_some_and(|frame| frame.capture_key(token))
                    {
                        continue;
                    }
                    Member::Scalar(token)
                }
            };
            if let Some(frame) = frames.last_mut() {
                frame.push(member);
            }
        }
        let snapshot = Self {
            #[cfg(feature = "http")]
            text,
            nodes,
        };
        snapshot.check(call)?;
        Ok(snapshot)
    }

    /// The node at `index`. Every index this tree holds (the root, a
    /// container member, an array's child) is the position `read` pushed
    /// that node at, and no node is removed.
    #[allow(
        clippy::indexing_slicing,
        reason = "an index this tree handed out when it pushed the node"
    )]
    fn node(&self, index: usize) -> &Node<'a> {
        &self.nodes[index]
    }

    fn bytes(&self, index: usize, historical: bool) -> Option<usize> {
        if !self.node(index).keys_valid {
            return None;
        }
        match &self.node(index).kind {
            Kind::Array {
                length,
                bytes: true,
                ..
            } => Some(*length),
            Kind::ByteObject(bytes) if historical && !bytes.is_empty() => Some(bytes.len()),
            Kind::Object(fields) if historical && !fields.is_empty() => fields
                .iter()
                .enumerate()
                .all(|(i, (key, value))| {
                    key == &i.to_string() && matches!(value, Member::Scalar(text) if is_byte(text))
                })
                .then_some(fields.len()),
            _ => None,
        }
    }

    fn check(&self, call: &str) -> Result<()> {
        let Some(root) = self.nodes.len().checked_sub(1) else {
            return Ok(());
        };
        let mut walk = Walk::default();
        self.visit(root, false, call, &mut walk)?;
        while let Some(index) = walk.pending.pop() {
            if !self.node(index).keys_valid {
                return Err(invalid(call, "value", "an object"));
            }
            match &self.node(index).kind {
                Kind::ByteObject(bytes) => {
                    // A non-historical in-order byte object: a node per byte, as
                    // the map had, its index keys never unsafe and no child.
                    walk.nodes += bytes.len();
                    check_nodes(walk.nodes, MAX_NODES + 2, call)?;
                }
                Kind::Array {
                    length, children, ..
                } => {
                    walk.nodes += length + 1;
                    check_nodes(walk.nodes, MAX_NODES + 2, call)?;
                    for child in children {
                        self.visit(*child, false, call, &mut walk)?;
                    }
                }
                Kind::Object(fields) => {
                    walk.nodes += fields.len();
                    check_nodes(walk.nodes, MAX_NODES + 2, call)?;
                    for (key, member) in fields {
                        if unsafe_key(key) {
                            return Err(invalid(
                                call,
                                &format!("object key {key}"),
                                "a safe record key",
                            ));
                        }
                        if let Member::Container(child) = member {
                            self.visit(*child, historical_field(key), call, &mut walk)?;
                        }
                    }
                }
            }
        }
        Ok(())
    }

    fn visit(&self, index: usize, historical: bool, call: &str, walk: &mut Walk) -> Result<()> {
        walk.nodes += 1;
        check_nodes(walk.nodes, MAX_NODES, call)?;
        if let Some(length) = self.bytes(index, historical).filter(|n| *n <= MAX_BYTES) {
            walk.copied += length;
            if walk.copied > MAX_BYTES {
                return Err(invalid(
                    call,
                    "byte arrays",
                    &format!("at most {MAX_BYTES} total bytes"),
                ));
            }
        } else {
            if matches!(&self.node(index).kind, Kind::Array { length, .. } if *length > MAX_NODES) {
                return Err(invalid(call, "array length", "at most 1000000 entries"));
            }
            walk.pending.push(index);
        }
        Ok(())
    }

    /// Normalize only token spellings and historical bytes. Ignored values stay
    /// raw: Infinity and arbitrary JSON depth need no serde Value representation.
    #[cfg(feature = "http")]
    pub(in crate::wallet::substrates) fn normalized(&self) -> String {
        let Some(root) = self.nodes.len().checked_sub(1) else {
            return self.text.to_owned();
        };
        let mut reference = Vec::new();
        self.reference_edit(&mut reference);
        let mut pending = vec![Part::Node(root, false)];
        let mut output = String::with_capacity(self.text.len());
        while let Some(part) = pending.pop() {
            match part {
                Part::Text(text) => output.push_str(text),
                Part::Key(key) => output.push_str(&serde_json::to_string(key).unwrap_or_default()),
                Part::Raw(text) => self.write_raw(text, &reference, &mut output),
                Part::Node(index, historical) => {
                    self.enqueue(index, historical, &mut pending, &mut output);
                }
            }
        }
        output
    }

    #[cfg(feature = "http")]
    fn enqueue<'b>(
        &'b self,
        index: usize,
        historical: bool,
        pending: &mut Vec<Part<'b>>,
        output: &mut String,
    ) {
        let node = self.node(index);
        match &node.kind {
            Kind::ByteObject(bytes) if historical && !bytes.is_empty() => {
                output.push_str(&format!("{bytes:?}"));
            }
            Kind::ByteObject(bytes) => {
                // Non-historical (or empty): the object `{"0":b0,..}` the map
                // form wrote, emitted here whole as it has no container child.
                output.push('{');
                for (index, byte) in bytes.iter().enumerate() {
                    if index != 0 {
                        output.push(',');
                    }
                    output.push_str(&serde_json::to_string(&index.to_string()).unwrap_or_default());
                    output.push(':');
                    output.push_str(&byte.to_string());
                }
                output.push('}');
            }
            Kind::Object(fields) if historical && self.bytes(index, true).is_some() => {
                let values: Vec<u8> = fields
                    .values()
                    .filter_map(|v| match v {
                        Member::Scalar(text) => text.parse::<f64>().ok().and_then(|n| n.to_u8()),
                        Member::Container(_) => None,
                    })
                    .collect();
                output.push_str(&format!("{values:?}"));
            }
            Kind::Object(fields) => {
                output.push('{');
                Self::object_parts(fields, pending);
            }
            Kind::Array { children, .. } => {
                output.push('[');
                pending.push(Part::Text("]"));
                let mut end = node.range.end - 1;
                for child in children.iter().rev() {
                    let child_node = self.node(*child);
                    pending.push(Part::Raw(&self.text[child_node.range.end..end]));
                    pending.push(Part::Node(*child, false));
                    end = child_node.range.start;
                }
                pending.push(Part::Raw(&self.text[node.range.start + 1..end]));
            }
        }
    }

    #[cfg(feature = "http")]
    fn object_parts<'b>(
        fields: &'b SeededIndexMap<String, Member<'a>>,
        pending: &mut Vec<Part<'b>>,
    ) {
        pending.push(Part::Text("}"));
        // The final value stays in the original key slot, as in JSON.parse.
        for (position, (key, value)) in fields.iter().enumerate().rev() {
            pending.push(match value {
                Member::Scalar(text) => Part::Raw(text),
                Member::Container(child) => Part::Node(*child, historical_field(key)),
            });
            pending.push(Part::Text(":"));
            pending.push(Part::Key(key));
            if position != 0 {
                pending.push(Part::Text(","));
            }
        }
    }

    #[cfg(feature = "http")]
    fn write_raw(&self, text: &str, reference: &[(Range<usize>, String)], output: &mut String) {
        // The reference edit is keyed by this text's byte offset within the
        // body; a slice that is not part of the body (an unrolled byte member's
        // static text) has no offset and takes the plain spelling path.
        let within = {
            let base = self.text.as_ptr() as usize;
            (text.as_ptr() as usize)
                .checked_sub(base)
                .filter(|&start| start + text.len() <= self.text.len())
        };
        if let Some(start) = within {
            if let Some((_, value)) = reference
                .iter()
                .find(|(range, _)| range.start == start && range.len() == text.len())
            {
                output.push_str(value);
                return;
            }
        }
        let mut offset = 0;
        while let Some(byte) = text.as_bytes().get(offset) {
            if matches!(byte, b'"' | b'-' | b'0'..=b'9') {
                let end = token_end(text.as_bytes(), offset);
                let token = &text[offset..end];
                if let Some(integer) = integer_token(token) {
                    output.push_str(&integer);
                } else {
                    output.push_str(token);
                }
                offset = end;
            } else {
                output.push(char::from(*byte));
                offset += 1;
            }
        }
    }

    #[cfg(feature = "http")]
    fn reference_edit(&self, edits: &mut Vec<(Range<usize>, String)>) {
        use base64::{engine::general_purpose, Engine};
        let Some(Node {
            kind: Kind::Object(root),
            ..
        }) = self.nodes.last()
        else {
            return;
        };
        let Some(Member::Container(index)) = root.get("signableTransaction") else {
            return;
        };
        let Kind::Object(fields) = &self.node(*index).kind else {
            return;
        };
        let Some(Member::Scalar(raw)) = fields.get("reference") else {
            return;
        };
        let engine = general_purpose::GeneralPurpose::new(
            &base64::alphabet::STANDARD,
            general_purpose::GeneralPurposeConfig::new().with_decode_allow_trailing_bits(true),
        );
        let Some(bytes) = json::from_str::<String>(raw)
            .ok()
            .and_then(|s| engine.decode(s).ok())
        else {
            return;
        };
        let start = raw.as_ptr() as usize - self.text.as_ptr() as usize;
        edits.push((
            start..start + raw.len(),
            format!("\"{}\"", general_purpose::STANDARD.encode(bytes)),
        ));
    }
}

fn check_nodes(nodes: usize, limit: usize, call: &str) -> Result<()> {
    if nodes > limit {
        return Err(invalid(call, "object graph", "a bounded result"));
    }
    Ok(())
}

fn historical_field(name: &str) -> bool {
    matches!(
        name,
        "BEEF"
            | "atomicBEEF"
            | "beef"
            | "ciphertext"
            | "competingBeef"
            | "data"
            | "encryptedLinkage"
            | "encryptedLinkageProof"
            | "hashToDirectlySign"
            | "hashToDirectlyVerify"
            | "hmac"
            | "inputBEEF"
            | "payload"
            | "plaintext"
            | "signature"
            | "transaction"
            | "tx"
    )
}

#[cfg(feature = "http")]
fn integer_token(token: &str) -> Option<String> {
    if token != "-0" && !token.contains(['.', 'e', 'E']) {
        return None;
    }
    let number: f64 = token.parse().ok()?;
    if number.fract() != 0.0 {
        return None;
    }
    number
        .to_i64()
        .map(|n| n.to_string())
        .or_else(|| number.to_u64().map(|n| n.to_string()))
}

#[cfg(test)]
#[path = "raw_tree_tests.rs"]
mod tests;
