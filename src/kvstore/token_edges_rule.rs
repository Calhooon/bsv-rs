//! The rule of the token edges table as data (#843): every
//! helper and check of `decode_and_verify`, the fields each serves, and the
//! kinds of edge each has. `demanded` computes every cell the rule asks for,
//! each named `check.field.edge`; `token_edges_cells.rs` builds each named
//! cell from its triple, and `the_vector_holds_every_cell_the_rule_demands`
//! fails by name for a demanded cell the recorded vector lacks and for a
//! recorded cell the rule does not demand. The table in prose is
//! `docs/lanes/fix-843-removals.md`, "The rule is data the test reads".
//!
//! What the rule does not cover, once: an edge of a kind not below (a JSON
//! reader's every grammar case, every invalid UTF-8 sequence, every
//! malformed DER), a field's value at its edge combined with another field's
//! (the cells move one thing at a time, save the payload's sum and the
//! level's signing), a field's bound written in other characters where the
//! bound is on the bytes of a push and not of a text (`field_bound`), a
//! narrower float than `f32`, and the reference's answer to a script no
//! writer of this crate builds (#544's and #618's).

#![cfg(test)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

/// A kind of edge, each with the generator of its cells.
pub(super) enum Edge {
    /// A count or a length, `min..=max`: one under, at and one over each
    /// bound, and, for each width past 1 (the bytes of one character of a
    /// UTF-8 text), the bound written in characters of that width, one
    /// character fewer and one more (padded with one-byte characters to the
    /// bound where it does not divide).
    Bound {
        min: usize,
        max: usize,
        widths: &'static [usize],
    },
    /// A compare of a JSON number against each constant: the nearest double
    /// on each side (the reference's type), the nearest `f32` on each side
    /// (the next narrower), the nearest integers that are no constant, a
    /// half and a twentieth on each side (a tolerance), and the spellings
    /// that read as exactly the constant.
    Numeric { constants: &'static [u8] },
    /// A strip of one leading byte-order mark: zero, one and two marks, a
    /// mark alone, a mark not at the start.
    Strip,
    /// The insignificant white space JSON allows (space, tab, line feed,
    /// carriage return, and two spaces) before each of the field's JSON
    /// tokens and after the last (`json_tokens`).
    Whitespace,
    /// Strict UTF-8's refusals and its last code point (`UTF8`), each in
    /// the field.
    Encoding,
    /// Every spelling JSON allows of one character, for each kind of
    /// character (`ESCAPES`), in the field's string.
    Escapes,
    /// The forms the check reads that no order ranks: each a cell.
    Forms(&'static [&'static str]),
}

/// One helper or check of the path, the fields it serves, its edges.
pub(super) struct Check {
    pub id: &'static str,
    /// Where it sits in `token_validation.rs` (or the helper's file).
    pub site: &'static str,
    pub fields: &'static [&'static str],
    pub edges: &'static [Edge],
}

const MIB: usize = 1_048_576;
const PAYLOAD: usize = 1_114_112;
const TEXT: &[usize] = &[1, 2, 4];
const BYTES: &[usize] = &[1];

/// The characters a JSON string may spell, each in every form JSON allows
/// for the same value (`raw`, the short escape, `\u` in lower and upper
/// case, a surrogate pair), and a lone surrogate.
pub(super) const ESCAPES: &[(&str, &str)] = &[
    ("letter_raw", "o"),
    ("letter_long", "\\u006f"),
    ("letter_long_upper", "\\u006F"),
    ("solidus_raw", "/"),
    ("solidus_short", "\\/"),
    ("solidus_long", "\\u002f"),
    ("control_raw", "\u{8}"),
    ("control_short", "\\b"),
    ("control_long", "\\u0008"),
    ("bmp_raw", "\u{212a}"),
    ("bmp_long", "\\u212a"),
    ("bmp_long_upper", "\\u212A"),
    ("astral_raw", "\u{1f600}"),
    ("astral_pair", "\\ud83d\\ude00"),
    ("astral_pair_upper", "\\uD83D\\uDE00"),
    ("lone_surrogate", "\\ud800"),
];

/// Strict UTF-8's refusals and its last code point, each placed in a field.
pub(super) const UTF8: &[(&str, &[u8])] = &[
    ("byte_ff", b"\xff"),
    ("overlong_nul", b"\xc0\x80"),
    ("surrogate_bytes", b"\xed\xa0\x80"),
    ("truncated_sequence", b"\xe2\x82"),
    ("past_10ffff", b"\xf4\x90\x80\x80"),
    ("max_code_point", "\u{10ffff}".as_bytes()),
];

/// The point forms `point_message` and `PublicKey::from_bytes` read.
pub(super) const POINTS: &[&str] = &[
    "other_parity",
    "tag_00",
    "tag_01",
    "tag_04",
    "tag_05",
    "tag_06",
    "tag_07",
    "tag_08",
    "uncompressed",
    "hybrid_06",
    "hybrid_07",
    "x_0",
    "x_5",
    "x_p",
    "x_p_plus_1",
    "x_p_plus_2",
    "x_all_ff",
];

pub(super) const CHECKS: &[Check] = &[
    Check {
        id: "envelope",
        site: "ENVELOPE.read: decode_before, canonical_refusal, the lock compare",
        fields: &["script"],
        edges: &[Edge::Forms(&[
            "all_drops_5_fields",
            "all_drops_6_fields",
            "trailing_op_1",
            "trailing_op_drop",
            "trailing_op_checksig",
            "key_pushdata1",
            "value_0x81_direct_push",
            "value_0x05_direct_push",
            "value_0x81_as_op_1negate",
            "value_0x05_as_op_5",
            "key_0x00_as_op_0",
            "key_0x01_as_op_1",
        ])],
    },
    Check {
        id: "point",
        site: "decode_before's key read and the controller's from_bytes, point_message",
        fields: &["lock_key", "controller"],
        edges: &[Edge::Forms(POINTS)],
    },
    Check {
        id: "field_count",
        site: "ENVELOPE.read: counts.contains(&token.fields.len()), [5, 6]",
        fields: &["fields"],
        edges: &[Edge::Bound {
            min: 5,
            max: 6,
            widths: BYTES,
        }],
    },
    Check {
        id: "field_bound",
        site: "ENVELOPE.read: field.len() > field_bytes, MAX_VALUE_BYTES",
        fields: &[
            "protocol",
            "key",
            "value",
            "controller",
            "tags",
            "signature",
        ],
        edges: &[Edge::Bound {
            min: MIB,
            max: MIB,
            widths: BYTES,
        }],
    },
    Check {
        id: "payload",
        site: "ENVELOPE.read: payload > payload_bytes, MAX_PAYLOAD_BYTES",
        fields: &["5_fields", "6_fields"],
        edges: &[Edge::Bound {
            min: PAYLOAD,
            max: PAYLOAD,
            widths: BYTES,
        }],
    },
    Check {
        id: "utf8",
        site: "ENVELOPE.utf8",
        fields: &["protocol", "key", "value", "tags"],
        edges: &[Edge::Strip, Edge::Encoding],
    },
    Check {
        id: "json",
        site: "util::json::from_str (protocol, tags)",
        fields: &["protocol", "tags"],
        edges: &[
            Edge::Whitespace,
            Edge::Forms(&["no_json", "truncated", "trailing_comma", "number_1e400"]),
        ],
    },
    Check {
        id: "json_depth",
        site: "serde_json's recursion bound, ours (the reference has none)",
        fields: &["protocol", "tags"],
        edges: &[Edge::Bound {
            min: 1,
            max: 127,
            widths: BYTES,
        }],
    },
    Check {
        id: "pair",
        site: "as_array, the slice pattern [level, name]",
        fields: &["protocol"],
        edges: &[
            Edge::Bound {
                min: 2,
                max: 2,
                widths: BYTES,
            },
            Edge::Forms(&["object", "string", "null", "number"]),
        ],
    },
    Check {
        id: "level",
        site: "as_f64, position(== 0.0, 1.0, 2.0)",
        fields: &["level"],
        edges: &[
            Edge::Numeric {
                constants: &[0, 1, 2],
            },
            Edge::Forms(&[
                "text", "true", "false", "null", "array", "object", "past_u64",
            ]),
        ],
    },
    Check {
        id: "name_type",
        site: "name.as_str()",
        fields: &["name"],
        edges: &[Edge::Forms(&["number", "null", "array", "object"])],
    },
    Check {
        id: "name_len",
        site: "(5..=400).contains(&name.len())",
        fields: &["name@0", "name@1", "name@2"],
        edges: &[Edge::Bound {
            min: 5,
            max: 400,
            widths: TEXT,
        }],
    },
    Check {
        id: "canonical",
        site: "serde_json::to_string(&(level, name)) != text",
        fields: &["protocol@0", "protocol@1", "protocol@2"],
        edges: &[Edge::Whitespace],
    },
    Check {
        id: "derivation",
        site: "Protocol::from_tuple, derive_public_key: validate_protocol_name",
        fields: &["name"],
        edges: &[Edge::Forms(&[
            "hyphen",
            "double_space",
            "ends_protocol",
            "three_chars_six_bytes",
            "short_after_trim",
            "upper_case",
            "leading_space",
            "trailing_space",
            "kelvin_sign",
        ])],
    },
    Check {
        id: "key_len",
        site: "(1..=800).contains(&key.len())",
        fields: &["key"],
        edges: &[Edge::Bound {
            min: 1,
            max: 800,
            widths: TEXT,
        }],
    },
    Check {
        id: "value_len",
        site: "(1..=MAX_VALUE_BYTES).contains(&value.len())",
        fields: &["value"],
        edges: &[Edge::Bound {
            min: 1,
            max: MIB,
            widths: TEXT,
        }],
    },
    Check {
        id: "controller_len",
        site: "controller.len() != 33",
        fields: &["controller"],
        edges: &[Edge::Bound {
            min: 33,
            max: 33,
            widths: BYTES,
        }],
    },
    Check {
        id: "tags_array",
        site: "validate_tags: as_array",
        fields: &["tags"],
        edges: &[Edge::Forms(&["null", "object", "string", "number", "true"])],
    },
    Check {
        id: "tag_count",
        site: "validate_tags: tags.len() <= 32 at the pin; no cap since #1076, as at the head",
        fields: &["tags"],
        edges: &[Edge::Bound {
            min: 0,
            max: 32,
            widths: BYTES,
        }],
    },
    Check {
        id: "tag_type",
        site: "validate_tags: as_str",
        fields: &["tag"],
        edges: &[Edge::Forms(&["number", "null", "array", "object", "true"])],
    },
    Check {
        id: "tag_len",
        site: "validate_tags: !tag.is_empty() && tag.len() <= 256",
        fields: &["tag"],
        edges: &[Edge::Bound {
            min: 1,
            max: 256,
            widths: TEXT,
        }],
    },
    Check {
        id: "tag_unique",
        site: "validate_tags: result.iter().any(|seen| seen == tag)",
        fields: &["tags"],
        edges: &[Edge::Forms(&[
            "twice",
            "differ_in_case",
            "same_value_other_spelling",
        ])],
    },
    Check {
        id: "escape",
        site: "serde_json's string reader under every text field read as JSON",
        fields: &["protocol", "tags"],
        edges: &[Edge::Escapes],
    },
    Check {
        id: "lock_link",
        site: "derive_public_key, expected != token.locking_public_key",
        fields: &["lock@0", "lock@1", "lock@2"],
        edges: &[Edge::Forms(&[
            "honest",
            "honest_6_fields",
            "other_key_id",
            "other_level",
            "not_for_self",
            "other_controller",
        ])],
    },
    Check {
        id: "signature",
        site: "verify_signature, !verified.valid",
        fields: &["5_fields", "6_fields"],
        edges: &[Edge::Forms(&[
            "honest",
            "other_signer",
            "other_data",
            "high_s",
            "trailing_byte",
            "eight_bytes_0x30",
            "one_byte_0x01",
            "ascii_text",
        ])],
    },
];

/// A numeric neighbour or spelling, with the constant it is signed for.
pub(super) fn numeric_cells(c: u8) -> Vec<(String, String)> {
    let v = f64::from(c);
    let f64_next = |up: bool| {
        if v == 0.0 {
            let tiny = f64::from_bits(1);
            if up {
                tiny
            } else {
                -tiny
            }
        } else {
            f64::from_bits(if up { v.to_bits() + 1 } else { v.to_bits() - 1 })
        }
    };
    let f32_next = |up: bool| {
        let w = v as f32;
        let n = if w == 0.0 {
            let tiny = f32::from_bits(1);
            if up {
                tiny
            } else {
                -tiny
            }
        } else {
            f32::from_bits(if up { w.to_bits() + 1 } else { w.to_bits() - 1 })
        };
        f64::from(n)
    };
    let mut cells = vec![
        ("f64_before".to_string(), format!("{:?}", f64_next(false))),
        ("f64_after".into(), format!("{:?}", f64_next(true))),
        ("f32_before".into(), format!("{:?}", f32_next(false))),
        ("f32_after".into(), format!("{:?}", f32_next(true))),
        ("half_before".into(), format!("{:?}", v - 0.5)),
        ("half_after".into(), format!("{:?}", v + 0.5)),
        ("twentieth_before".into(), format!("{:?}", v - 0.05)),
        ("twentieth_after".into(), format!("{:?}", v + 0.05)),
    ];
    for (edge, n) in [
        ("int_before", i64::from(c) - 1),
        ("int_after", i64::from(c) + 1),
    ] {
        if !(0..=2).contains(&n) {
            cells.push((edge.into(), n.to_string()));
        }
    }
    let mut spellings: Vec<(&str, String)> = vec![
        ("plain", format!("{c}")),
        ("point_0", format!("{c}.0")),
        ("point_00", format!("{c}.00")),
        ("e0", format!("{c}e0")),
        ("upper_e0", format!("{c}E0")),
        ("e_plus_0", format!("{c}e+0")),
        ("e_minus_0", format!("{c}e-0")),
        ("tens_e_minus_1", format!("{}e-1", u32::from(c) * 10)),
        ("tenth_e1", format!("0.{c}e1")),
    ];
    if c == 0 {
        spellings.extend([
            ("minus", "-0".to_string()),
            ("minus_point_0", "-0.0".to_string()),
            ("minus_e0", "-0e0".to_string()),
            ("e5", "0e5".to_string()),
            ("underflow", "1e-400".to_string()),
            ("minus_underflow", "-1e-400".to_string()),
        ]);
    } else {
        spellings.extend([
            ("rounds_up", format!("{}.99999999999999999", c - 1)),
            ("rounds_down", format!("{c}.00000000000000001")),
        ]);
    }
    for (edge, text) in spellings {
        cells.push((format!("as_{edge}"), text));
    }
    cells
}

/// The lengths a bound demands, each named, for every width.
pub(super) fn bound_cells(min: usize, max: usize, widths: &[usize]) -> Vec<(String, usize, usize)> {
    let mut cells: Vec<(String, usize, usize)> = Vec::new();
    let mut push = |name: String, len: usize, width: usize| {
        if !cells.iter().any(|(n, _, _)| *n == name) {
            cells.push((name, len, width));
        }
    };
    for &bound in &[min, max] {
        for &width in widths {
            if width == 1 {
                for len in [bound.checked_sub(1), Some(bound), Some(bound + 1)]
                    .into_iter()
                    .flatten()
                {
                    push(format!("len_{len}"), len, 1);
                }
            } else if bound >= width {
                let (chars, pad) = (bound / width, bound % width);
                for k in [chars - 1, chars, chars + 1] {
                    if k >= 1 {
                        let len = pad + k * width;
                        push(format!("len_{len}_w{width}"), len, width);
                    }
                }
            }
        }
    }
    cells
}

/// The tokens of a field's JSON text: the protocol at its level, the tags.
pub(super) fn json_tokens(field: &str) -> Vec<String> {
    match field.split('@').collect::<Vec<_>>()[..] {
        ["protocol", l] => ["[", l, ",", "\"kvstore\"", "]"].map(String::from).to_vec(),
        ["protocol"] => ["[", "1", ",", "\"kvstore\"", "]"]
            .map(String::from)
            .to_vec(),
        ["tags"] => ["[", "\"t\"", ",", "\"u\"", "]"].map(String::from).to_vec(),
        _ => panic!("no JSON text in {field}"),
    }
}

/// The white space cells of a field: (edge name, its text), the space
/// before token `i` named `at_i`, the end `at_n`.
pub(super) fn whitespace_cells(field: &str) -> Vec<(String, String)> {
    let tokens = json_tokens(field);
    let mut cells = Vec::new();
    for at in 0..=tokens.len() {
        for (what, space) in [
            ("space", " "),
            ("tab", "\t"),
            ("lf", "\n"),
            ("cr", "\r"),
            ("two_spaces", "  "),
        ] {
            let mut text = tokens.clone();
            if at == tokens.len() {
                text.push(space.into());
            } else {
                text[at].insert_str(0, space);
            }
            cells.push((format!("{what}_at_{at}"), text.concat()));
        }
    }
    cells
}

/// Every cell the rule demands, `check.field.edge`, in the table's order.
pub(super) fn demanded() -> Vec<(String, &'static str, &'static str, String)> {
    let mut cells = Vec::new();
    for check in CHECKS {
        for &field in check.fields {
            for edge in check.edges {
                let mut add = |e: String| {
                    cells.push((format!("{}.{field}.{e}", check.id), check.id, field, e));
                };
                match edge {
                    Edge::Bound { min, max, widths } => {
                        for (name, _, _) in bound_cells(*min, *max, widths) {
                            add(name);
                        }
                    }
                    Edge::Numeric { constants } => {
                        for &c in *constants {
                            for (name, _) in numeric_cells(c) {
                                add(format!("{c}_{name}"));
                            }
                        }
                    }
                    Edge::Strip => {
                        for e in [
                            "strip_0",
                            "strip_1",
                            "strip_2",
                            "mark_alone",
                            "mark_not_leading",
                        ] {
                            add(e.into());
                        }
                    }
                    Edge::Whitespace => {
                        for (name, _) in whitespace_cells(field) {
                            add(name);
                        }
                    }
                    Edge::Encoding => {
                        for (name, _) in UTF8 {
                            add((*name).into());
                        }
                    }
                    Edge::Escapes => {
                        for (name, _) in ESCAPES {
                            add((*name).into());
                        }
                    }
                    Edge::Forms(forms) => {
                        for form in *forms {
                            add((*form).into());
                        }
                    }
                }
            }
        }
    }
    cells
}

/// Recorded cells the rule does not demand, each kept with its reason.
pub(super) const EXTRAS: &[(&str, &str)] = &[
    (
        "combined.key.mark_then_800_bytes",
        "the mark dropped before the key's length is counted (two edges at once)",
    ),
    (
        "combined.value.mark_then_1mib_less_3",
        "the mark dropped before the value's length is counted (two edges at once)",
    ),
    (
        "combined.tag.mark_inside",
        "a mark inside a tag is no mark strict UTF-8 strips (the tag's text, read)",
    ),
];
