//! The cells of `token_edges_tests.rs`, built from the rule's data
//! (`token_edges_rule.rs`, #843): each demanded cell's script
//! from its (check, field, edge), so a cell is what its name says; a file of
//! its own for the 800-line ceiling.

#![cfg(test)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::rule::{bound_cells, demanded, numeric_cells, whitespace_cells, ESCAPES, EXTRAS, UTF8};
use super::*;

const BOM: &[u8] = b"\xef\xbb\xbf";

fn bom(rest: &[u8]) -> Vec<u8> {
    [BOM, rest].concat()
}

fn dummy() -> Sig {
    Sig::Bytes(vec![0x30; 8])
}

/// The plain text of a field each text check edits.
fn plain(field: &str) -> &'static [u8] {
    match field {
        "protocol" => br#"[1,"kvstore"]"#,
        "key" => b"k",
        "value" => b"v",
        "tags" => br#"["t"]"#,
        other => panic!("no plain text for {other}"),
    }
}

/// `bytes` inside the field's text: in the protocol name and the tag, after
/// the key's and the value's one character.
fn inside(field: &str, bytes: &[u8]) -> Vec<u8> {
    match field {
        "protocol" => [br#"[1,"kvst"#.as_slice(), bytes, br#"re"]"#].concat(),
        "tags" => [br#"["t"#.as_slice(), bytes, br#""]"#].concat(),
        "key" => [b"k".as_slice(), bytes].concat(),
        "value" => [b"v".as_slice(), bytes].concat(),
        other => panic!("no text in {other}"),
    }
}

/// The key field as `bytes`, signed for its key ID where the reader reaches
/// the signature (one mark dropped, 1 to 800 bytes), a dummy signature else.
fn keyed(bytes: Vec<u8>) -> Spec {
    let id = std::str::from_utf8(&bytes)
        .ok()
        .map(|text| text.strip_prefix('\u{feff}').unwrap_or(text).to_string())
        .filter(|id| (1..=800).contains(&id.len()));
    match id {
        Some(id) => base().key(bytes, &id),
        None => base().key(bytes, "k").sig(dummy()),
    }
}

/// A text field (protocol, key, value, tags) as `bytes`.
fn text_field(field: &str, bytes: Vec<u8>) -> Spec {
    match field {
        "protocol" => base().protocol(bytes),
        "key" => keyed(bytes),
        "value" => base().field(2, bytes),
        "tags" => base().tags(bytes),
        other => panic!("no text field {other}"),
    }
}

/// `len` bytes of text in characters of `width`, padded to `len` with one-
/// byte characters ahead (`one` the one-byte character).
fn text_of(len: usize, width: usize, one: char) -> String {
    let wide = match width {
        1 => one,
        2 => '\u{e9}',
        3 => '\u{20ac}',
        4 => '\u{1f600}',
        _ => panic!("width {width}"),
    };
    let pad = len % width;
    format!(
        "{}{}",
        one.to_string().repeat(pad),
        wide.to_string().repeat(len / width)
    )
}

fn level_of(field: &str) -> u8 {
    field
        .split('@')
        .nth(1)
        .map(|l| l.parse().unwrap())
        .unwrap_or(1)
}

fn pad_to(text: &[u8], len: usize) -> Vec<u8> {
    let mut bytes = text.to_vec();
    bytes.resize(len, b' ');
    bytes
}

fn deep(depth: usize) -> Vec<u8> {
    format!("{}{}", "[".repeat(depth), "]".repeat(depth)).into_bytes()
}

fn tag_list(tags: &[String]) -> Vec<u8> {
    serde_json::to_vec(tags).unwrap()
}

fn with_tags(spec: Spec) -> Spec {
    spec.tags(br#"["t"]"#.to_vec())
}

/// A bound's cell: `len` (bytes, or a count) in characters of `width`.
fn bound(check: &str, field: &str, len: usize, width: usize) -> Spec {
    match (check, field) {
        ("field_count", _) => {
            let mut spec = base();
            spec.data.truncate(len - 1);
            while spec.data.len() < len - 1 {
                let next = if spec.data.len() == 4 {
                    br#"["t"]"#.to_vec()
                } else {
                    b"x".to_vec()
                };
                spec.data.push(next);
            }
            spec
        }
        ("field_bound", "protocol") => base().protocol(pad_to(plain("protocol"), len)),
        ("field_bound", "key") => base().key(vec![b'k'; len], "k").sig(dummy()),
        ("field_bound", "value") => base().field(2, vec![b'v'; len]),
        ("field_bound", "controller") => base().field(3, vec![2; len]),
        ("field_bound", "tags") => base().tags(pad_to(plain("tags"), len)),
        ("field_bound", "signature") => base().sig(Sig::Bytes(vec![0x30; len])),
        ("payload", _) => {
            // An 8-byte signature and a 1 MiB value: the key is the rest.
            let six = field == "6_fields";
            let rest = 13 + MIB + 33 + 8 + if six { 5 } else { 0 };
            let spec = base()
                .key(vec![b'k'; len - rest], "k")
                .field(2, vec![b'v'; MIB])
                .sig(dummy());
            if six {
                with_tags(spec)
            } else {
                spec
            }
        }
        ("json_depth", _) => text_field(field, deep(len)),
        ("pair", _) => {
            let members = ["1", "\"kvstore\"", "1"];
            base().protocol(format!("[{}]", members[..len].join(",")).into_bytes())
        }
        ("name_len", _) => base().at(level_of(field), &text_of(len, width, 'n')),
        ("key_len", _) => keyed(text_of(len, width, 'k').into_bytes()),
        ("value_len", _) => base().field(2, text_of(len, width, 'v').into_bytes()),
        ("controller_len", _) => {
            let mut c = controller().public_key().to_compressed().to_vec();
            c.resize(len, 0);
            base().field(3, c)
        }
        ("tag_count", _) => base().tags(tag_list(
            &(0..len).map(|i| format!("t{i}")).collect::<Vec<_>>(),
        )),
        ("tag_len", _) => base().tags(tag_list(&[text_of(len, width, 't')])),
        other => panic!("no bound builder for {other:?}"),
    }
}

/// The 33 or 65 bytes of a point form, around the controller's key.
fn point(form: &str) -> Vec<u8> {
    let c = controller().public_key().to_compressed().to_vec();
    let x = c[1..].to_vec();
    let u = controller().public_key().to_uncompressed().to_vec();
    let tagged = |tag: u8, body: &[u8]| [vec![tag], body.to_vec()].concat();
    match form {
        "other_parity" => tagged(c[0] ^ 1, &x),
        "uncompressed" => u,
        "hybrid_06" => tagged(6, &u[1..]),
        "hybrid_07" => tagged(7, &u[1..]),
        "x_0" => tagged(2, &[0; 32]),
        "x_5" => tagged(2, &[vec![0; 31], vec![5]].concat()),
        "x_p" => tagged(2, &p_plus(0)),
        "x_p_plus_1" => tagged(2, &p_plus(1)),
        "x_p_plus_2" => tagged(3, &p_plus(2)),
        "x_all_ff" => tagged(2, &[0xff; 32]),
        tag => tagged(u8::from_str_radix(&tag[4..], 16).unwrap(), &x),
    }
}

/// A cell of an unordered form.
fn form(check: &str, field: &str, form: &str) -> Spec {
    match (check, field, form) {
        ("envelope", _, "all_drops_5_fields") => base().shape(Shape::AllDrops),
        ("envelope", _, "all_drops_6_fields") => with_tags(base()).shape(Shape::AllDrops),
        ("envelope", _, "trailing_op_1") => base().shape(Shape::TrailingOp(OP_1)),
        ("envelope", _, "trailing_op_drop") => base().shape(Shape::TrailingOp(OP_DROP)),
        ("envelope", _, "trailing_op_checksig") => base().shape(Shape::TrailingOp(OP_CHECKSIG)),
        ("envelope", _, "key_pushdata1") => base().shape(Shape::PushData1(1)),
        ("envelope", _, "value_0x81_direct_push") => {
            base().field(2, vec![0x81]).shape(Shape::DirectPush(2))
        }
        ("envelope", _, "value_0x05_direct_push") => {
            base().field(2, vec![0x05]).shape(Shape::DirectPush(2))
        }
        ("envelope", _, "value_0x81_as_op_1negate") => base().field(2, vec![0x81]),
        ("envelope", _, "value_0x05_as_op_5") => base().field(2, vec![0x05]),
        ("envelope", _, "key_0x00_as_op_0") => base().key(vec![0], "\0"),
        ("envelope", _, "key_0x01_as_op_1") => base().key(vec![1], "\u{1}"),
        ("point", "lock_key", f) => base().shape(Shape::KeyBytes(point(f))),
        ("point", "controller", f) => base().field(3, point(f)),
        ("utf8", f, e) => {
            let bytes = UTF8.iter().find(|(n, _)| *n == e).unwrap().1;
            text_field(f, inside(f, bytes))
        }
        ("json", "protocol", "no_json") => base().protocol(b"kvstore".to_vec()),
        ("json", "tags", "no_json") => base().tags(b"t".to_vec()),
        ("json", f, "truncated") => {
            let p = plain(f);
            text_field(f, p[..p.len() - 1].to_vec())
        }
        ("json", f, "trailing_comma") => {
            let p = plain(f);
            text_field(f, [&p[..p.len() - 1], b",]"].concat())
        }
        ("json", "protocol", "number_1e400") => base().protocol(spelled("1e400")),
        ("json", "tags", "number_1e400") => base().tags(b"[1e400]".to_vec()),
        ("pair", _, f) => {
            let text = match f {
                "object" => r#"{"a":1}"#,
                "string" => r#""kvstore""#,
                "null" => "null",
                _ => "1",
            };
            base().protocol(text.as_bytes().to_vec())
        }
        ("level", _, f) => {
            let spelling = match f {
                "text" => "\"1\"",
                "true" => "true",
                "false" => "false",
                "null" => "null",
                "array" => "[1]",
                "object" => "{}",
                _ => "18446744073709551617",
            };
            base().protocol(spelled(spelling))
        }
        ("name_type", _, f) => {
            let name = match f {
                "number" => "7",
                "null" => "null",
                "array" => r#"["kvstore"]"#,
                _ => "{}",
            };
            base().protocol(format!("[1,{name}]").into_bytes())
        }
        ("derivation", _, f) => {
            let name = match f {
                "hyphen" => "kv-store",
                "double_space" => "kv  store",
                "ends_protocol" => "kvstore protocol",
                "three_chars_six_bytes" => "\u{e9}\u{e9}\u{e9}",
                "short_after_trim" => " kvst",
                "upper_case" => "KVSTORE",
                "leading_space" => " kvstore",
                "trailing_space" => "kvstore ",
                _ => "\u{212a}vstore",
            };
            base().at(1, name)
        }
        ("tags_array", _, f) => {
            let text = match f {
                "null" => "null",
                "object" => "{}",
                "string" => r#""t""#,
                "number" => "7",
                _ => "true",
            };
            base().tags(text.as_bytes().to_vec())
        }
        ("tag_type", _, f) => {
            let text = match f {
                "number" => "[1]",
                "null" => "[null]",
                "array" => r#"[["t"]]"#,
                "object" => "[{}]",
                _ => "[true]",
            };
            base().tags(text.as_bytes().to_vec())
        }
        ("tag_unique", _, f) => {
            let text = match f {
                "twice" => r#"["t","t"]"#,
                "differ_in_case" => r#"["t","T"]"#,
                _ => r#"["t","t"]"#,
            };
            base().tags(text.as_bytes().to_vec())
        }
        ("escape", f, e) => {
            let spelling = ESCAPES.iter().find(|(n, _)| *n == e).unwrap().1;
            text_field(f, inside(f, spelling.as_bytes()))
        }
        ("lock_link", f, e) => {
            let spec = base().at(level_of(f), "kvstore");
            match e {
                "honest" => spec,
                "honest_6_fields" => with_tags(spec),
                "other_key_id" => spec.lock(Lock::OtherKeyId),
                "other_level" => spec.lock(Lock::OtherLevel),
                "not_for_self" => spec.lock(Lock::NotForSelf),
                _ => spec.lock(Lock::OtherController),
            }
        }
        ("signature", f, e) => {
            let spec = if f == "6_fields" {
                with_tags(base())
            } else {
                base()
            };
            spec.sig(match e {
                "honest" => Sig::Honest,
                "other_signer" => Sig::OtherSigner,
                "other_data" => Sig::OtherData,
                "high_s" => Sig::HighS,
                "trailing_byte" => Sig::Trailing,
                "eight_bytes_0x30" => Sig::Bytes(vec![0x30; 8]),
                "one_byte_0x01" => Sig::Bytes(vec![0x01]),
                _ => Sig::Bytes(b"signature".to_vec()),
            })
        }
        other => panic!("no form builder for {other:?}"),
    }
}

/// The cell named by its (check, field, edge).
fn build(check: &str, field: &str, edge: &str) -> Spec {
    for c in super::rule::CHECKS.iter().filter(|c| c.id == check) {
        for e in c.edges {
            match e {
                rule::Edge::Bound { min, max, widths } => {
                    if let Some((_, len, width)) = bound_cells(*min, *max, widths)
                        .into_iter()
                        .find(|(n, _, _)| n == edge)
                    {
                        return bound(check, field, len, width);
                    }
                }
                rule::Edge::Numeric { constants } => {
                    for &c in *constants {
                        if let Some((_, text)) = numeric_cells(c)
                            .into_iter()
                            .find(|(n, _)| format!("{c}_{n}") == edge)
                        {
                            let mut spec = base().at(c, "kvstore");
                            spec.data[0] = spelled(&text);
                            return spec;
                        }
                    }
                }
                rule::Edge::Strip => {
                    let p = plain(field);
                    let bytes = match edge {
                        "strip_0" => p.to_vec(),
                        "strip_1" => bom(p),
                        "strip_2" => bom(&bom(p)),
                        "mark_alone" => BOM.to_vec(),
                        "mark_not_leading" => [p, BOM].concat(),
                        _ => continue,
                    };
                    return text_field(field, bytes);
                }
                rule::Edge::Whitespace => {
                    if let Some((_, text)) =
                        whitespace_cells(field).into_iter().find(|(n, _)| n == edge)
                    {
                        if field == "tags" {
                            return base().tags(text.into_bytes());
                        }
                        let mut spec = base().at(level_of(field), "kvstore");
                        spec.data[0] = text.into_bytes();
                        return spec;
                    }
                }
                rule::Edge::Encoding | rule::Edge::Escapes | rule::Edge::Forms(_) => {
                    return form(check, field, edge);
                }
            }
        }
    }
    panic!("no cell {check}.{field}.{edge}")
}

/// An extra the rule does not demand, kept on purpose (`EXTRAS`).
fn extra(name: &str) -> Spec {
    let k800 = "k".repeat(800);
    match name {
        "combined.key.mark_then_800_bytes" => base().key(bom(k800.as_bytes()), &k800),
        "combined.value.mark_then_1mib_less_3" => base().field(2, bom(&vec![b'v'; MIB - 3])),
        "combined.tag.mark_inside" => base().tags("[\"\u{feff}t\"]".as_bytes().to_vec()),
        other => panic!("no extra {other}"),
    }
}

/// Every cell: (check, name, spec), the demanded ones in the rule's order,
/// then the extras.
pub(super) fn cells() -> Vec<(&'static str, String, Spec)> {
    let mut cells: Vec<(&'static str, String, Spec)> = demanded()
        .into_iter()
        .map(|(name, check, field, edge)| (check, name, build(check, field, &edge)))
        .collect();
    for (name, _) in EXTRAS {
        cells.push(("combined", (*name).to_string(), extra(name)));
    }
    cells
}
