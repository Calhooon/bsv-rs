//! A transaction id is never public text, and the broadcast answer is one
//! type (#843: the decisions of 2026-11-15 and 2026-11-17 recorded there).
//!
//! A census, read from the source as the other `arch_*` rules are. Three
//! claims, each no wider than what it reads:
//!
//! 1. No code token under `src/` is one of [`REMOVED`]: the registry's three
//!    result structs and the two modules' `BroadcastSuccess`. A name is
//!    refused whatever its visibility, in a test module too.
//! 2. `BroadcastResult`, `BroadcastFailure` and `BroadcastResponse` are each
//!    declared once under `src/`, in `src/transaction/broadcaster.rs`, and
//!    the one `pub use` that names any of them is `src/transaction/mod.rs`':
//!    identity and the registry return the transaction module's types and
//!    re-export none, and the crate root re-exports none.
//! 3. Every `pub` field, every named field of a `pub enum`'s variant, and
//!    every parameter of a `pub fn` or of a `fn` of a `pub trait` whose name
//!    holds `txid` and whose type holds `String` or `str`, and every such
//!    `fn` whose name holds `txid` and whose return type does, is a row of
//!    [`TEXT`] with its reason: not a transaction id of the 64-hex form, text
//!    by a decision that names it, or another change's. A row that matches
//!    no site is red too (`arch_support::check_sites`), so the list only
//!    shrinks as its rows are built.
//!
//! Not seen: a name spelled another way (`id`, `hash`, `tx_id`), a
//! `pub unsafe trait` or `pub unsafe fn`, an item behind
//! `pub(crate)` or narrower, a `pub` item of a private module (read as
//! public), a type alias of text, a return that carries an id inside another
//! text (an outpoint `txid.vout`), an item made by a macro. Comments and
//! string literals are no code token.
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

mod arch_support;

use arch_support::{check_sites, group_end, site_errors, sources, Source, Token};

/// `(name, what a caller holds instead)`.
const REMOVED: &[(&str, &str)] = &[
    ("RegisterDefinitionResult", "transaction::BroadcastResult"),
    ("RevokeDefinitionResult", "transaction::BroadcastResult"),
    ("UpdateDefinitionResult", "transaction::BroadcastResult"),
    ("BroadcastSuccess", "transaction::BroadcastResponse"),
];

const ONE_TYPE: &[&str] = &["BroadcastResult", "BroadcastFailure", "BroadcastResponse"];
const DECLARED_IN: &str = "src/transaction/broadcaster.rs";
const EXPORTED_BY: &str = "src/transaction/mod.rs";

/// `(file, site, how many)`: the public holders of a `txid` as text that
/// stay, each for the reason beside it.
const TEXT: &[(&str, &str, usize)] = &[
    // Not a transaction id of the 64-hex form: a host's hint as it wrote
    // it, untrusted, compared with the BEEF's subject and counted when it
    // disagrees (#735, #796), so it holds a text that is no txid.
    ("src/overlay/types.rs", "field txid", 1),
    ("src/overlay/types.rs", "fn with_txid(txid)", 1),
    // Text by the decision of 2026-11-17 recorded on #843: the holders below
    // `transaction` stay as they are (`script` cannot name a `Txid`).
    ("src/script/evaluation_error.rs", "field source_txid", 1),
    ("src/script/evaluation_error.rs", "fn new(source_txid)", 1),
    // A validator's input, the text as a caller gave it: the validator is
    // the door where it becomes a `Txid`, refused in the reference's words.
    ("src/wallet/validation/raw.rs", "field known_txids", 1),
    (
        "src/wallet/validation/raw.rs",
        "fn with_known_txids(known_txids)",
        1,
    ),
    // The wire codec's text doors: `#[doc(hidden)]`, no part of the public
    // contract (#843's removals).
    ("src/wallet/wire/writer.rs", "fn write_txid_hex(txid)", 1),
    ("src/wallet/wire/encoding.rs", "fn read_txid_hex -> text", 1),
    // No public path: the fields of two `pub(super)` records of the result
    // validator's own BEEF reading (read as public by this scan), the text
    // keys it compares a wallet's answer by.
    (
        "src/wallet/substrates/result_values/beef.rs",
        "field txid",
        2,
    ),
];

fn names_txid(name: &str) -> bool {
    name.to_ascii_lowercase().contains("txid")
}

/// Whether the type that opens at `tokens[at]` and ends at a `,`, `;`, `=`,
/// `{` or an unmatched closer holds `String` or `str`.
fn is_text(tokens: &[Token<'_>], at: usize) -> bool {
    let mut depth = 0usize;
    for token in &tokens[at..] {
        match token.text {
            "<" | "(" | "[" => depth += 1,
            ">" | ")" | "]" if depth == 0 => return false,
            ">" | ")" | "]" => depth -= 1,
            "," | ";" | "=" | "{" | "where" if depth == 0 => return false,
            "String" | "str" => return true,
            _ => {}
        }
    }
    false
}

/// Whether the `fn` at `tokens[at]` is `pub fn`, `pub async fn` or
/// `pub const fn`.
fn is_pub_fn(tokens: &[Token<'_>], at: usize) -> bool {
    let before = |n: usize| at.checked_sub(n).map(|i| tokens[i].text);
    before(1) == Some("pub")
        || (matches!(before(1), Some("async" | "const")) && before(2) == Some("pub"))
}

/// The bodies of every `pub enum` and every `pub trait` in one text, as
/// `(kind, open, end)` token ranges (`end` past the closing brace).
fn pub_bodies(tokens: &[Token<'_>]) -> Vec<(&'static str, usize, usize)> {
    let mut out = Vec::new();
    for (at, token) in tokens.iter().enumerate() {
        let kind = match token.text {
            "enum" => "enum",
            "trait" => "trait",
            _ => continue,
        };
        if at == 0 || tokens[at - 1].text != "pub" {
            continue;
        }
        let Some(open) = tokens[at..]
            .iter()
            .position(|t| matches!(t.text, "{" | ";"))
            .map(|n| at + n)
            .filter(|&open| tokens[open].text == "{")
        else {
            continue;
        };
        out.push((kind, open, group_end(tokens, open)));
    }
    out
}

/// Claim 3's sites in one text: `(line, site)`.
fn text_holders(tokens: &[Token<'_>]) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let bodies = pub_bodies(tokens);
    let inside = |kind: &str, at: usize| {
        bodies
            .iter()
            .any(|&(k, open, end)| k == kind && open < at && at < end)
    };
    for (at, token) in tokens.iter().enumerate() {
        let next = |n: usize| tokens.get(at + n).map(|t| t.text);
        if token.text == "pub" && next(2) == Some(":") && next(3) != Some(":") {
            let name = tokens[at + 1].text;
            if names_txid(name) && is_text(tokens, at + 3) {
                out.push((token.line, format!("field {name}")));
            }
        }
        // A variant's named field: `{ txid: String, .. }` inside a `pub enum`.
        let variant_field = at > 0
            && matches!(tokens[at - 1].text, "{" | ",")
            && next(1) == Some(":")
            && next(2) != Some(":")
            && inside("enum", at);
        if variant_field && names_txid(token.text) && is_text(tokens, at + 2) {
            out.push((token.line, format!("field {}", token.text)));
        }
        if token.text != "fn" || !(is_pub_fn(tokens, at) || inside("trait", at)) {
            continue;
        }
        let Some(name) = next(1) else { continue };
        let Some(open) = tokens[at..]
            .iter()
            .position(|t| t.text == "(")
            .map(|n| at + n)
        else {
            continue;
        };
        let close = group_end(tokens, open);
        for inner in open + 1..close.saturating_sub(1) {
            let param = tokens[inner].text;
            let typed = tokens.get(inner + 1).map(|t| t.text) == Some(":")
                && tokens.get(inner + 2).map(|t| t.text) != Some(":");
            if typed && names_txid(param) && is_text(tokens, inner + 2) {
                out.push((tokens[inner].line, format!("fn {name}({param})")));
            }
        }
        let returns = tokens.get(close).map(|t| t.text) == Some("-")
            && tokens.get(close + 1).map(|t| t.text) == Some(">");
        if returns && names_txid(name) && is_text(tokens, close + 2) {
            out.push((token.line, format!("fn {name} -> text")));
        }
    }
    out
}

fn all_text_holders(all: &[Source]) -> Vec<(String, usize, String)> {
    all.iter()
        .flat_map(|source| {
            text_holders(&source.tokens())
                .into_iter()
                .map(|(line, site)| (source.path.clone(), line, site))
        })
        .collect()
}

/// Claim 1 over one file.
fn removed_names(source: &Source) -> Vec<String> {
    source
        .raw_tokens()
        .iter()
        .filter(|t| !t.literal)
        .filter_map(|t| {
            REMOVED
                .iter()
                .find(|(name, _)| *name == t.text)
                .map(|(name, instead)| {
                    format!(
                        "{}:{}: `{name}` was removed (#843): the broadcast answer is one type; use {instead}",
                        source.path, t.line
                    )
                })
        })
        .collect()
}

/// Claim 2 over one file's tokens.
fn second_answer_type(path: &str, tokens: &[Token<'_>]) -> Vec<String> {
    let mut out = Vec::new();
    for (at, token) in tokens.iter().enumerate() {
        if token.literal {
            continue;
        }
        let declares = matches!(token.text, "struct" | "enum" | "type")
            && tokens
                .get(at + 1)
                .is_some_and(|name| ONE_TYPE.contains(&name.text));
        if declares && path != DECLARED_IN {
            out.push(format!(
                "{path}:{}: a second `{}` is declared; the broadcast answer is `{DECLARED_IN}`'s alone (#843)",
                token.line,
                tokens[at + 1].text
            ));
        }
        if token.text == "use" && at >= 1 && tokens[at - 1].text == "pub" {
            let end = tokens[at..]
                .iter()
                .position(|t| t.text == ";")
                .map_or(tokens.len(), |n| at + n);
            let named = tokens[at..end].iter().find(|t| ONE_TYPE.contains(&t.text));
            if let (Some(named), true) = (named, path != EXPORTED_BY) {
                out.push(format!(
                    "{path}:{}: `{}` is re-exported; it has one public path, `transaction::` (#843)",
                    token.line, named.text
                ));
            }
        }
    }
    out
}

#[test]
fn the_removed_answer_types_stay_removed_843() {
    let all = sources();
    let errors: Vec<String> = all.iter().flat_map(removed_names).collect();
    assert!(errors.is_empty(), "{}", errors.join("\n"));
}

#[test]
fn the_broadcast_answer_is_declared_and_exported_once_843() {
    let all = sources();
    let errors: Vec<String> = all
        .iter()
        .flat_map(|source| second_answer_type(&source.path, &source.raw_tokens()))
        .collect();
    assert!(errors.is_empty(), "{}", errors.join("\n"));
    // The rule read something: each name is declared where it says.
    let home = all
        .iter()
        .find(|source| source.path == DECLARED_IN)
        .expect("the broadcaster's file");
    let tokens = home.raw_tokens();
    for name in ONE_TYPE {
        let declared = tokens.windows(2).any(|pair| {
            matches!(pair[0].text, "struct" | "enum" | "type") && pair[1].text == *name
        });
        assert!(declared, "{DECLARED_IN} does not declare `{name}`");
    }
}

#[test]
fn every_public_txid_held_as_text_is_listed_with_its_reason_843() {
    let sites = all_text_holders(&sources());
    check_sites(
        "public `txid` held as text (#843: hold a `Txid`, or list the site with its reason)",
        &sites,
        TEXT,
    );
}

/// Each refusal, shown on a planted text.
#[test]
fn the_rules_refuse_each_case_on_a_probe_843() {
    let probe = |text: &str| -> Vec<String> {
        let tokens = arch_support::code_tokens(text, false);
        text_holders(&tokens)
            .into_iter()
            .map(|(_, site)| site)
            .collect()
    };
    // Fields.
    assert_eq!(probe("pub struct S { pub txid: String }"), ["field txid"]);
    assert_eq!(
        probe("pub struct S { pub source_txid: Option<String>, pub known_txids: Vec<String> }"),
        ["field source_txid", "field known_txids"]
    );
    assert_eq!(
        probe("pub struct S { pub txid: Option<Box<str>> }"),
        ["field txid"]
    );
    assert_eq!(
        probe("pub struct S { pub txid: Txid, pub competing_txs: Vec<String> }"),
        <[std::string::String; 0]>::default()
    );
    assert_eq!(
        probe("pub struct S { pub txid: Option<Txid>, pub name: String }"),
        <[std::string::String; 0]>::default()
    );
    assert_eq!(
        probe("struct S { txid: String }"),
        <[std::string::String; 0]>::default()
    );
    assert_eq!(
        probe("pub struct S { pub return_txid_only: Option<bool> }"),
        <[std::string::String; 0]>::default()
    );
    // An enum variant's named field, and a trait method's parameter.
    assert_eq!(probe("pub enum E { V { txid: String } }"), ["field txid"]);
    // An attribute is no code token, so a field behind one is read too.
    assert_eq!(
        probe("pub enum E { V { #[serde(default)] txid: String } }"),
        ["field txid"]
    );
    assert_eq!(
        probe("pub enum E { A(String), V { n: u8, source_txid: Box<str> } }"),
        ["field source_txid"]
    );
    assert_eq!(
        probe("pub enum E { V { txid: Box<Txid> } }"),
        <[std::string::String; 0]>::default()
    );
    assert_eq!(
        probe("enum E { V { txid: String } }"),
        <[std::string::String; 0]>::default()
    );
    assert_eq!(
        probe("pub struct S { txid: String }"),
        <[std::string::String; 0]>::default()
    );
    assert_eq!(
        probe("pub trait T { fn f(&self, txid: &str); }"),
        ["fn f(txid)"]
    );
    assert_eq!(
        probe("pub trait T { fn txid(&self) -> String; }"),
        ["fn txid -> text"]
    );
    assert_eq!(
        probe("trait T { fn f(&self, txid: &str); }"),
        <[std::string::String; 0]>::default()
    );
    // Parameters.
    assert_eq!(
        probe("impl S { pub fn new(txid: impl Into<String>, n: u32) -> Self { S } }"),
        ["fn new(txid)"]
    );
    assert_eq!(
        probe("pub async fn find(&self, prev_txid: &str) -> bool { true }"),
        ["fn find(prev_txid)"]
    );
    assert_eq!(
        probe("pub fn new(txid: Txid, name: String) -> Self { S }"),
        <[std::string::String; 0]>::default()
    );
    assert_eq!(
        probe("fn private(txid: &str) {}"),
        <[std::string::String; 0]>::default()
    );
    assert_eq!(
        probe("pub(crate) fn inner(txid: &str) {}"),
        <[std::string::String; 0]>::default()
    );
    // Returns.
    assert_eq!(
        probe("pub fn txid(&self) -> &str { &self.0 }"),
        ["fn txid -> text"]
    );
    assert_eq!(
        probe("pub fn txids(&self) -> Vec<String> { vec![] }"),
        ["fn txids -> text"]
    );
    assert_eq!(
        probe("pub fn txid(&self) -> Txid { self.0 }"),
        <[std::string::String; 0]>::default()
    );
    assert_eq!(
        probe("pub fn name(&self) -> String { String::new() }"),
        <[std::string::String; 0]>::default()
    );

    // The list: a site with no row, and a row with no site, are both red.
    let rule = "probe";
    let site = |text: &str| vec![("src/a.rs".to_string(), 1, text.to_string())];
    assert_eq!(site_errors(rule, &site("field txid"), &[]).len(), 1);
    assert_eq!(
        site_errors(rule, &site("field txid"), &[("src/a.rs", "field txid", 1)]),
        <[std::string::String; 0]>::default()
    );
    assert_eq!(
        site_errors(rule, &[], &[("src/a.rs", "field txid", 1)]).len(),
        1
    );

    // Claims 1 and 2.
    let source = |text: &str| Source {
        path: "src/identity/types.rs".to_string(),
        text: text.to_string(),
    };
    for (name, _) in REMOVED {
        assert_eq!(
            removed_names(&source(&format!("pub struct {name};"))).len(),
            1
        );
        assert_eq!(
            removed_names(&source(&format!("fn f(_: {name}) {{}}"))).len(),
            1
        );
        assert_eq!(
            removed_names(&source(&format!("// {name}\nconst A: &str = \"{name}\";"))),
            <[std::string::String; 0]>::default()
        );
        assert_eq!(
            removed_names(&source(&format!("struct {name}s;"))),
            <[std::string::String; 0]>::default()
        );
    }
    let second = |path: &str, text: &str| {
        second_answer_type(path, &arch_support::code_tokens(text, false)).len()
    };
    for name in ONE_TYPE {
        assert_eq!(
            second("src/identity/types.rs", &format!("pub enum {name} {{ A }}")),
            1
        );
        assert_eq!(
            second("src/registry/types.rs", &format!("pub struct {name};")),
            1
        );
        assert_eq!(second("src/lib.rs", &format!("pub type {name} = u8;")), 1);
        assert_eq!(second(DECLARED_IN, &format!("pub struct {name};")), 0);
        assert_eq!(
            second("src/lib.rs", &format!("pub use registry::{{A, {name}}};")),
            1
        );
        assert_eq!(
            second("src/identity/mod.rs", &format!("pub use types::{name};")),
            1
        );
        assert_eq!(
            second(EXPORTED_BY, &format!("pub use broadcaster::{name};")),
            0
        );
        assert_eq!(
            second(
                "src/identity/client.rs",
                &format!("use crate::transaction::{name};")
            ),
            0
        );
    }
}
