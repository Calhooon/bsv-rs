//! The one `Error` enum has a cap on its variants and on its untyped ones (#1331).
//!
//! `src/error.rs` holds the crate's one `Error` enum. This guard reads its variants from
//! the source (every `cfg` arm, so the count is the same under every feature) and holds
//! two counts:
//!
//! - `ERROR_VARIANTS`, every variant;
//! - `STRING_VARIANTS`, the variants whose payload is an untyped `String` (a tuple variant
//!   of one `String`, or a struct variant whose one field is a `String`).
//!
//! A module's new errors arrive as a typed enum of the module carried by one variant,
//! so neither count rises without its commit raising the cap beside the variant, and a
//! variant removed lowers the cap in its commit (a cap above the count is refused, as an
//! allowance dies with its line). As a check of the reading, the variants are as many
//! as the enum's `#[error(` attributes.
//!
//! What it does not see, stated: a typed payload that wraps a `String` (a struct of the
//! crate's whose one field is text), text held as `Box<str>`, `&'static str` or
//! `Cow<'_, str>`, and an error enum other than `Error`.
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

use std::fs;
use std::path::Path;

const ERROR_RS: &str = "src/error.rs";
const THIS: &str = "tests/arch_error_variants_1331.rs";

/// The variants of `Error` on the tip this cap was set on.
const ERROR_VARIANTS: usize = 85;
/// The variants of `Error` whose payload is an untyped `String`, on the same tip.
const STRING_VARIANTS: usize = 51;

#[derive(Debug, PartialEq, Eq)]
struct Variant {
    name: String,
    line: usize,
    untyped_string: bool,
}

#[derive(Debug)]
struct Reading {
    variants: Vec<Variant>,
    error_attributes: usize,
}

/// The source with comments, string literals and character literals blanked to spaces,
/// line breaks kept, so a position keeps its line.
fn blank(source: &str) -> String {
    let chars: Vec<char> = source.chars().collect();
    let mut out = String::with_capacity(source.len());
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        let next = chars.get(i + 1).copied();
        if c == '/' && next == Some('/') {
            while i < chars.len() && chars[i] != '\n' {
                out.push(' ');
                i += 1;
            }
        } else if c == '/' && next == Some('*') {
            let mut depth = 0usize;
            while i < chars.len() {
                if chars[i] == '/' && chars.get(i + 1) == Some(&'*') {
                    depth += 1;
                    out.push_str("  ");
                    i += 2;
                } else if chars[i] == '*' && chars.get(i + 1) == Some(&'/') {
                    depth -= 1;
                    out.push_str("  ");
                    i += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    out.push(if chars[i] == '\n' { '\n' } else { ' ' });
                    i += 1;
                }
            }
        } else if c == 'r' && (next == Some('"') || next == Some('#')) && raw_string_at(&chars, i) {
            let mut j = i + 1;
            let mut hashes = 0;
            while chars.get(j) == Some(&'#') {
                hashes += 1;
                j += 1;
            }
            // `j` is at the opening quote.
            out.push('"');
            for _ in i + 1..=j {
                out.push(' ');
            }
            out.pop();
            i = j + 1;
            loop {
                if i >= chars.len() {
                    break;
                }
                if chars[i] == '"' && (0..hashes).all(|h| chars.get(i + 1 + h) == Some(&'#')) {
                    out.push('"');
                    for _ in 0..hashes {
                        out.push(' ');
                    }
                    i += 1 + hashes;
                    break;
                }
                out.push(if chars[i] == '\n' { '\n' } else { ' ' });
                i += 1;
            }
        } else if c == '"' {
            out.push('"');
            i += 1;
            while i < chars.len() && chars[i] != '"' {
                if chars[i] == '\\' {
                    out.push(' ');
                    i += 1;
                }
                if i < chars.len() {
                    out.push(if chars[i] == '\n' { '\n' } else { ' ' });
                    i += 1;
                }
            }
            out.push('"');
            i += 1;
        } else if c == '\'' && char_literal_len(&chars, i) > 0 {
            let len = char_literal_len(&chars, i);
            for _ in 0..len {
                out.push(' ');
            }
            i += len;
        } else {
            out.push(c);
            i += 1;
        }
    }
    out
}

fn raw_string_at(chars: &[char], at: usize) -> bool {
    let before_ok = at == 0 || !(chars[at - 1].is_alphanumeric() || chars[at - 1] == '_');
    let mut j = at + 1;
    while chars.get(j) == Some(&'#') {
        j += 1;
    }
    before_ok && chars.get(j) == Some(&'"')
}

/// The length of a character literal at `at`, or 0 for a lifetime.
fn char_literal_len(chars: &[char], at: usize) -> usize {
    if chars.get(at + 1) == Some(&'\\') {
        let mut j = at + 2;
        while j < chars.len() && chars[j] != '\'' && j < at + 12 {
            j += 1;
        }
        if chars.get(j) == Some(&'\'') {
            return j - at + 1;
        }
        0
    } else if chars.get(at + 2) == Some(&'\'') {
        3
    } else {
        0
    }
}

fn line_of(text: &str, at: usize) -> usize {
    text[..at].matches('\n').count() + 1
}

/// The index just past the bracket that closes the one at `open`.
fn close_of(bytes: &[u8], open: usize) -> usize {
    let mut depth = 0usize;
    for (i, b) in bytes.iter().enumerate().skip(open) {
        match b {
            b'(' | b'[' | b'{' | b'<' => depth += 1,
            // The `>` of an arrow (`->`, `=>`) closes nothing.
            b'>' if i > 0 && matches!(bytes[i - 1], b'-' | b'=') => {}
            b')' | b']' | b'}' | b'>' => {
                depth -= 1;
                if depth == 0 {
                    return i + 1;
                }
            }
            _ => {}
        }
    }
    panic!("an unclosed bracket in {ERROR_RS}");
}

fn is_untyped_string(payload: &str) -> bool {
    let folded: String = payload.split_whitespace().collect::<Vec<_>>().join(" ");
    let folded = folded.trim_end_matches(',').trim();
    let string = |t: &str| {
        matches!(
            t.trim(),
            "String" | "std::string::String" | "alloc::string::String" | "::std::string::String"
        )
    };
    if string(folded) {
        return true;
    }
    // A struct variant's one field: `name: String`, an attribute before it allowed.
    let fields: Vec<&str> = folded.split(',').filter(|f| !f.trim().is_empty()).collect();
    if fields.len() == 1 {
        if let Some((_, ty)) = fields[0].rsplit_once(':') {
            let head = &fields[0][..fields[0].len() - ty.len() - 1];
            return !head.ends_with(':') && string(ty);
        }
    }
    false
}

/// The variants of `pub enum Error` in a source.
fn read_error_enum(source: &str) -> Result<Reading, String> {
    let text = blank(source);
    let start = text
        .find("pub enum Error {")
        .ok_or_else(|| format!("{ERROR_RS} holds no `pub enum Error {{`"))?;
    let bytes = text.as_bytes();
    let open = start + "pub enum Error ".len();
    let end = close_of(bytes, open) - 1;
    let mut variants = Vec::new();
    let mut error_attributes = 0;
    let mut i = open + 1;
    while i < end {
        let b = bytes[i];
        if b.is_ascii_whitespace() || b == b',' {
            i += 1;
        } else if b == b'#' {
            let bracket = text[i..]
                .find('[')
                .map(|o| i + o)
                .ok_or("an attribute with no `[`")?;
            let after = close_of(bytes, bracket);
            if text[bracket + 1..after].trim_start().starts_with("error") {
                error_attributes += 1;
            }
            i = after;
        } else if b.is_ascii_alphabetic() || b == b'_' {
            let name_end = text[i..]
                .find(|c: char| !(c.is_alphanumeric() || c == '_'))
                .map_or(end, |o| i + o);
            let name = text[i..name_end].to_string();
            let line = line_of(&text, i);
            let mut j = name_end;
            while j < end && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            let untyped_string = if j < end && (bytes[j] == b'(' || bytes[j] == b'{') {
                let after = close_of(bytes, j);
                let payload = &text[j + 1..after - 1];
                j = after;
                is_untyped_string(payload)
            } else {
                false
            };
            // A discriminant, if any, runs to the next comma.
            if j < end && bytes[j] == b'=' {
                while j < end && bytes[j] != b',' {
                    j += 1;
                }
            }
            variants.push(Variant {
                name,
                line,
                untyped_string,
            });
            i = j;
        } else {
            return Err(format!(
                "{ERROR_RS}:{}: `{}` is not read as a variant",
                line_of(&text, i),
                char::from(b)
            ));
        }
    }
    Ok(Reading {
        variants,
        error_attributes,
    })
}

/// The two counts held to their caps, refused above and below.
fn judge(reading: &Reading, variant_cap: usize, string_cap: usize) -> Vec<String> {
    let mut errors = Vec::new();
    let total = reading.variants.len();
    let strings: Vec<&Variant> = reading
        .variants
        .iter()
        .filter(|v| v.untyped_string)
        .collect();
    if total != reading.error_attributes {
        errors.push(format!(
            "{ERROR_RS}: {total} variants read and {} `#[error(` attributes: the reading lost a variant",
            reading.error_attributes
        ));
    }
    if total > variant_cap {
        let last = reading.variants.last().map_or(0, |v| v.line);
        errors.push(format!(
            "{ERROR_RS}:{last}: `Error` holds {total} variants, over the cap of {variant_cap} in {THIS}: \
             a module's new errors are a typed enum of the module carried by one variant; a variant \
             that must be added raises ERROR_VARIANTS to {total} in its commit"
        ));
    } else if total < variant_cap {
        errors.push(format!(
            "{ERROR_RS}: `Error` holds {total} variants, under the cap of {variant_cap} in {THIS}: \
             the commit that removes a variant lowers ERROR_VARIANTS to {total}"
        ));
    }
    if strings.len() > string_cap {
        let names: Vec<String> = strings
            .iter()
            .map(|v| format!("{ERROR_RS}:{}: {}", v.line, v.name))
            .collect();
        errors.push(format!(
            "`Error` holds {} variants whose payload is an untyped `String`, over the cap of \
             {string_cap} in {THIS}: a new error carries a typed payload. The variants:\n{}",
            strings.len(),
            names.join("\n")
        ));
    } else if strings.len() < string_cap {
        errors.push(format!(
            "`Error` holds {} variants whose payload is an untyped `String`, under the cap of \
             {string_cap} in {THIS}: the commit that types or removes one lowers STRING_VARIANTS \
             to {}",
            strings.len(),
            strings.len()
        ));
    }
    errors
}

#[test]
fn the_error_enum_is_at_its_caps_1331() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let source = fs::read_to_string(root.join(ERROR_RS)).expect("src/error.rs is readable");
    let reading = read_error_enum(&source).unwrap_or_else(|e| panic!("{e}"));
    let errors = judge(&reading, ERROR_VARIANTS, STRING_VARIANTS);
    assert!(errors.is_empty(), "{}", errors.join("\n"));
}

const SAMPLE: &str = r##"
use thiserror::Error;

/// The errors.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum Error {
    // ===================
    // a group (String) in a comment
    // ===================
    /// A key of the wrong length, "(String)" in a doc.
    #[error("invalid key length: expected {expected}, got {actual}, {{braces}} and ( a paren")]
    InvalidKeyLength {
        /// expected
        expected: usize,
        /// actual
        actual: usize,
    },
    /// Hex.
    #[error("invalid hex: {0}")]
    InvalidHex(String),
    /// A typed payload.
    #[cfg(feature = "script")]
    #[error("limit: {0}")]
    ScriptResourceLimit(crate::script::ScriptResourceLimit),
    /// A unit.
    #[error("point at infinity")]
    PointAtInfinity,
    /// A struct of one string.
    #[error("refused: {message}")]
    Refused {
        /// the words
        message: String,
    },
    /// A map of strings is typed.
    #[error("map")]
    Map(std::collections::BTreeMap<String, String>),
    /// Two strings are no lone string.
    #[error("pair {0} {1}")]
    Pair(String, String),
    /// A char literal and a raw string.
    #[error(r#"quote " and '}'"#)]
    Quoted(Box<String>),
}
"##;

#[test]
fn the_reading_finds_every_variant_and_each_untyped_string_1331() {
    let reading = read_error_enum(SAMPLE).expect("the sample reads");
    let names: Vec<(&str, bool)> = reading
        .variants
        .iter()
        .map(|v| (v.name.as_str(), v.untyped_string))
        .collect();
    assert_eq!(
        names,
        vec![
            ("InvalidKeyLength", false),
            ("InvalidHex", true),
            ("ScriptResourceLimit", false),
            ("PointAtInfinity", false),
            ("Refused", true),
            ("Map", false),
            ("Pair", false),
            ("Quoted", false),
        ]
    );
    assert_eq!(reading.error_attributes, 8);
    assert!(
        judge(&reading, 8, 2).is_empty(),
        "{:?}",
        judge(&reading, 8, 2)
    );
}

#[test]
fn a_new_string_variant_is_refused_1331() {
    let planted = SAMPLE.replace(
        "    /// Hex.\n",
        "    /// Planted.\n    #[error(\"planted: {0}\")]\n    Planted(String),\n    /// Hex.\n",
    );
    let reading = read_error_enum(&planted).expect("the planted sample reads");
    let errors = judge(&reading, 8, 2);
    assert_eq!(errors.len(), 2, "{errors:?}");
    assert!(
        errors[0].contains("9 variants, over the cap of 8"),
        "{}",
        errors[0]
    );
    assert!(
        errors[1].contains("3 variants whose payload is an untyped `String`, over"),
        "{}",
        errors[1]
    );
    assert!(errors[1].contains("Planted"), "{}", errors[1]);
}

#[test]
fn a_new_typed_variant_is_refused_by_the_variant_cap_alone_1331() {
    let planted = SAMPLE.replace(
        "    /// Hex.\n",
        "    /// Planted.\n    #[error(\"typed: {0}\")]\n    Typed(crate::wallet::TypedRefusal),\n    /// Hex.\n",
    );
    let reading = read_error_enum(&planted).expect("the planted sample reads");
    let errors = judge(&reading, 8, 2);
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(errors[0].contains("ERROR_VARIANTS to 9"), "{}", errors[0]);
}

#[test]
fn a_cap_above_the_count_is_refused_1331() {
    let reading = read_error_enum(SAMPLE).expect("the sample reads");
    let errors = judge(&reading, 9, 3);
    assert_eq!(errors.len(), 2, "{errors:?}");
    assert!(errors[0].contains("under the cap of 9") && errors[1].contains("under the cap of 3"));
}

#[test]
fn a_variant_without_its_error_attribute_is_named_1331() {
    let planted = SAMPLE.replace("    #[error(\"point at infinity\")]\n", "");
    let reading = read_error_enum(&planted).expect("the planted sample reads");
    let errors = judge(&reading, 8, 2);
    assert!(
        errors
            .iter()
            .any(|e| e.contains("the reading lost a variant")),
        "{errors:?}"
    );
}

#[test]
fn an_arrow_in_a_payload_is_no_closing_bracket_1331() {
    let planted = SAMPLE.replace(
        "    /// Hex.\n",
        "    /// A callback.\n    #[error(\"callback\")]\n    Callback(std::sync::Arc<dyn Fn(u8) -> String + Send + Sync>),\n    /// Hex.\n",
    );
    let reading = read_error_enum(&planted).unwrap_or_else(|e| panic!("{e}"));
    let callback = reading
        .variants
        .iter()
        .find(|v| v.name == "Callback")
        .expect("the callback variant is read");
    assert!(!callback.untyped_string);
    assert_eq!(reading.variants.len(), 9);
    assert_eq!(reading.error_attributes, 9);
}
