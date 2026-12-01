//! Every all-public struct under `src/` is attributed or listed (#843d8a,
//! the freeze plan's row 8, part a; the captain's rulings of 2026-11-12).
//!
//! A record of options grows, so a struct a caller builds with a literal is
//! a break waiting for its next field. The rule, read lexically over every
//! `pub struct` under `src/` whose fields are all `pub` (braced or tuple, a
//! generic one included, and the structs a `key_args!` invocation declares,
//! whose macro adds three `pub` fields to the ones written): it carries
//! `#[non_exhaustive]` or is a row of [`ROWS`], `file:Name` with a class and
//! a reason. A row naming no such struct, or an attributed one, fails; the
//! `Pending` and `Unruled` classes take no new row (their lengths are pinned
//! and only lowered; since #843's structs change no `Unruled` row is left,
//! and the structs built by literal on purpose are rows of `Literal`, each
//! with its ground; the six the decisions of 2026-11-17 did not name are
//! classed by this change by their rule, [`CLASSED_HERE`]). Each `pub` field of an attributed struct has a
//! `with_<field>` method in an inherent `impl` of its name, or is a
//! parameter of its `new`, or a setter [`NAMED_SETTERS`] names for it (the
//! four that existed under another name before #843d8c), else the struct is a
//! row of [`ASSIGNED`] with its reason. A setter is read by its signature
//! (#843's setter rule, 2026-11-17): its receiver is `self` or
//! `mut self` and it returns `Self`, or its receiver is `&mut self` and it
//! returns `&mut Self`. A function of a setter's name that takes no `self`
//! is a constructor: as a field's only setter it is refused by name and
//! place (after `Config::default().with_other(..)` that field could not be
//! set in the chain), whatever [`ASSIGNED`] says. An associated constructor
//! of a type the rule does not cover (not an attributed struct of `pub`
//! fields: `with_capacity`, `with_config`, `with_client`, `with_resolver`)
//! is Rust's ordinary constructor name and is not read; nor is one on an
//! attributed struct whose field has a chainable setter too, since the
//! field can then be set in a chain.
//!
//! The scan is lexical (`arch_support`): comments and string literals supply
//! nothing, `#[cfg(test)]` items and files named `tests.rs` or `*_tests.rs`
//! are not read. What it refuses rather than passes: a `pub struct` inside
//! a macro invocation other than `key_args!` (a `macro_rules!` body's
//! `$name` is no declaration). A struct is attributed by `#[non_exhaustive]`
//! alone; any other spelling naming it (a `cfg_attr`, an attribute list) is
//! read as no attribute here and refused by
//! `tests/arch_non_exhaustive_pins_819.rs`, which holds every attributed
//! type's pin (its doc blocks, its `assert_no_drop!`, its name in the doc
//! suite's log): one machine for the pins, this one for the table (#843d8a's
//! fold). What it cannot see: a
//! struct a macro builds without the `struct` keyword in the source, a setter
//! defined by a macro or a trait, a `new` in another impl of a same-named
//! type in another module (setters are matched by the type's name alone).
//!
//! Since #843d9 (#843's row 9) the same holds of enums: every
//! `pub enum` under `src/` carries `#[non_exhaustive]` or is a row of
//! [`CLOSED_ENUMS`], `file:Name` with a reason opening `closed: ` (its set is
//! fixed by what the thing is, or a caller's exhaustive match is the safety
//! property) or `held for row 4: `; a row naming no enum, or an attributed
//! one, fails. An attributed enum's pin is `arch_non_exhaustive_pins_819.rs`'s.
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

mod arch_support;

use arch_support::Token;
use std::collections::{BTreeMap, BTreeSet};

/// A struct the scan found.
#[derive(Debug, Clone)]
struct Found {
    path: String,
    line: usize,
    name: String,
    /// `{` or `(`.
    body: &'static str,
    generic: bool,
    /// Declared inside a `key_args!` invocation.
    key_args: bool,
    attributed: bool,
    deprecated: bool,
    /// `(field, visibility)`; tuple fields are named by position.
    fields: Vec<(String, Option<String>)>,
}

impl Found {
    fn row(&self) -> String {
        format!("{}:{}", self.path, self.name)
    }
    fn all_public(&self) -> bool {
        !self.fields.is_empty() && self.fields.iter().all(|(_, v)| v.as_deref() == Some("pub"))
    }
}

/// The index after the balanced group opening at `start`.
fn after(tokens: &[Token<'_>], start: usize) -> usize {
    let (open, close) = match tokens[start].text {
        "(" => ("(", ")"),
        "[" => ("[", "]"),
        "{" => ("{", "}"),
        "<" => ("<", ">"),
        other => panic!("no group at `{other}` line {}", tokens[start].line),
    };
    let mut depth = 0i32;
    let mut i = start;
    while i < tokens.len() {
        let t = tokens[i].text;
        if open == "<" && t == "-" && tokens.get(i + 1).is_some_and(|n| n.text == ">") {
            i += 2;
            continue;
        }
        if t == open {
            depth += 1;
        } else if t == close {
            depth -= 1;
            if depth == 0 {
                return i + 1;
            }
        }
        i += 1;
    }
    panic!("unbalanced at line {}", tokens[start].line);
}

/// The attribute groups ending just before `at`, each as its inner tokens'
/// texts joined by a space, nearest last.
fn attributes_before(tokens: &[Token<'_>], at: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut end = at;
    while end > 0 && tokens[end - 1].text == "]" {
        let mut depth = 0i32;
        let mut i = end - 1;
        loop {
            match tokens[i].text {
                "]" => depth += 1,
                "[" => {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                _ => {}
            }
            assert!(
                i > 0,
                "unbalanced attribute before line {}",
                tokens[at].line
            );
            i -= 1;
        }
        if i == 0 || tokens[i - 1].text != "#" {
            break;
        }
        let inner: Vec<&str> = tokens[i + 1..end - 1].iter().map(|t| t.text).collect();
        out.push(inner.join(" "));
        end = i - 1;
    }
    out.reverse();
    out
}

/// The attribute's verdict: `#[non_exhaustive]` alone attributes a struct;
/// any other spelling is `tests/arch_non_exhaustive_pins_819.rs`'s to refuse.
fn non_exhaustive(attribute: &str) -> bool {
    attribute == "non_exhaustive"
}

/// The fields of the body opening at `open` (`{` or `(`); in a `key_args!`
/// invocation a field is `pub name: Type = default,`.
fn fields(tokens: &[Token<'_>], open: usize) -> Vec<(String, Option<String>)> {
    let tuple = tokens[open].text == "(";
    let close = after(tokens, open) - 1;
    let mut out = Vec::new();
    let mut at = open + 1;
    while at < close {
        while tokens[at].text == "#" && tokens.get(at + 1).is_some_and(|t| t.text == "[") {
            at = after(tokens, at + 1);
        }
        if at >= close {
            break;
        }
        let mut vis = None;
        if tokens[at].text == "pub" {
            at += 1;
            if tokens[at].text == "(" {
                let end = after(tokens, at);
                let inner: Vec<&str> = tokens[at + 1..end - 1].iter().map(|t| t.text).collect();
                vis = Some(format!("pub({})", inner.join(" ")));
                at = end;
            } else {
                vis = Some("pub".to_string());
            }
        }
        let name = if tuple {
            out.len().to_string()
        } else {
            let name = tokens[at].text.to_string();
            assert!(
                tokens.get(at + 1).is_some_and(|t| t.text == ":"),
                "a field `name:` expected at line {}",
                tokens[at].line
            );
            at += 2;
            name
        };
        while at < close && tokens[at].text != "," {
            at = match tokens[at].text {
                "(" | "[" | "{" | "<" => after(tokens, at),
                _ => at + 1,
            };
        }
        at += 1;
        out.push((name, vis));
    }
    out
}

/// One file's `pub struct`s, and its refusals (`path:line: reason`).
fn scan(path: &str, tokens: &[Token<'_>]) -> (Vec<Found>, Vec<String>) {
    let mut found = Vec::new();
    let mut refused = Vec::new();
    // Macro invocation bodies: (start, end, name).
    let mut macros: Vec<(usize, usize, String)> = Vec::new();
    for i in 0..tokens.len().saturating_sub(2) {
        let t = tokens[i].text;
        if t.starts_with(|c: char| c.is_alphabetic() || c == '_')
            && !tokens[i].literal
            && tokens[i + 1].text == "!"
            && matches!(tokens[i + 2].text, "(" | "[" | "{")
        {
            macros.push((i + 2, after(tokens, i + 2), t.to_string()));
        }
    }
    for at in 0..tokens.len() {
        if tokens[at].text != "struct" || tokens[at].literal {
            continue;
        }
        if at == 0 || tokens[at - 1].text != "pub" {
            continue;
        }
        let pub_at = at - 1;
        let line = tokens[at].line;
        let inside = macros
            .iter()
            .find(|(s, e, _)| *s < at && at < *e)
            .map(|(_, _, n)| n.clone());
        let Some(name) = tokens
            .get(at + 1)
            .filter(|t| t.text.starts_with(|c: char| c.is_alphabetic() || c == '_'))
        else {
            continue; // `struct $name` in a macro_rules! body
        };
        match inside.as_deref() {
            None | Some("key_args") => {}
            Some("macro_rules") => continue,
            Some(other) => {
                refused.push(format!(
                    "{path}:{line}: `pub struct {}` inside `{other}!`, which this scan cannot read",
                    name.text
                ));
                continue;
            }
        }
        let mut i = at + 2;
        let generic = tokens.get(i).is_some_and(|t| t.text == "<");
        if generic {
            i = after(tokens, i);
        }
        while i < tokens.len() && !matches!(tokens[i].text, "{" | "(" | ";") {
            i += 1;
        }
        if tokens.get(i).is_none_or(|t| t.text == ";") {
            continue;
        }
        let body = if tokens[i].text == "{" { "{" } else { "(" };
        let mut attributed = false;
        let mut deprecated = false;
        for attribute in attributes_before(tokens, pub_at) {
            if non_exhaustive(&attribute) {
                attributed = true;
            }
            if attribute.starts_with("deprecated") {
                deprecated = true;
            }
        }
        let mut fs = fields(tokens, i);
        let key_args = inside.as_deref() == Some("key_args");
        if key_args {
            for added in ["privileged", "privileged_reason", "seek_permission"] {
                fs.push((added.to_string(), Some("pub".to_string())));
            }
        }
        found.push(Found {
            path: path.to_string(),
            line,
            name: name.text.to_string(),
            body,
            generic,
            key_args,
            attributed,
            deprecated,
            fields: fs,
        });
    }
    (found, refused)
}

/// One type's inherent methods, over every file that has an impl of its name.
#[derive(Debug, Default)]
struct Methods {
    /// Every method's name.
    fns: BTreeSet<String>,
    /// `new`'s parameter names.
    params: BTreeSet<String>,
    /// The chainable setters: a method whose receiver is `self` or `mut
    /// self` and which returns `Self`, or whose receiver is `&mut self` and
    /// which returns `&mut Self` (#843's setter rule).
    setters: BTreeSet<String>,
    /// Where each method is declared, `path:line`.
    at: BTreeMap<String, String>,
}

/// The impls of a scan: type name to its methods.
type Impls = BTreeMap<String, Methods>;

/// Whether the method whose `fn` keyword is at `j` is a chainable setter:
/// its receiver is `self` or `mut self` and it returns `Self`, or its
/// receiver is `&mut self` (a lifetime allowed) and it returns `&mut Self`.
fn chainable(tokens: &[Token<'_>], j: usize) -> bool {
    let mut open = j + 2;
    if tokens.get(open).is_some_and(|t| t.text == "<") {
        open = after(tokens, open);
    }
    if tokens.get(open).is_none_or(|t| t.text != "(") {
        return false;
    }
    let close = after(tokens, open) - 1;
    // The lexer reads a lifetime as `'` and its name.
    let skip_lifetime = |k: usize| {
        if tokens.get(k).is_some_and(|t| t.text == "'") {
            k + 2
        } else {
            k
        }
    };
    let text = |k: usize| tokens.get(k).map_or("", |t| t.text);
    let mut k = open + 1;
    let by_ref = text(k) == "&";
    if by_ref {
        k = skip_lifetime(k + 1);
        if text(k) != "mut" {
            return false;
        }
        k += 1;
    } else if text(k) == "mut" {
        k += 1;
    }
    if text(k) != "self" || !(text(k + 1) == "," || k + 1 == close) {
        return false;
    }
    let mut r = close + 1;
    if text(r) != "-" || text(r + 1) != ">" {
        return false;
    }
    r += 2;
    let mut ret = Vec::new();
    while r < tokens.len() && text(r) != "{" && text(r) != "where" && text(r) != ";" {
        if text(r) == "'" {
            r += 2;
            continue;
        }
        ret.push(text(r));
        r += 1;
    }
    if by_ref {
        ret == ["&", "mut", "Self"]
    } else {
        ret == ["Self"]
    }
}

/// The inherent impls' methods of one file, each method's place under
/// `path`.
fn methods(path: &str, tokens: &[Token<'_>]) -> Impls {
    let mut out: Impls = BTreeMap::new();
    let mut at = 0;
    while at < tokens.len() {
        if tokens[at].text != "impl" || tokens[at].literal {
            at += 1;
            continue;
        }
        let mut i = at + 1;
        if tokens.get(i).is_some_and(|t| t.text == "<") {
            i = after(tokens, i);
        }
        let mut last_ident = None;
        let mut trait_impl = false;
        while i < tokens.len() && tokens[i].text != "{" && tokens[i].text != ";" {
            match tokens[i].text {
                "<" => {
                    i = after(tokens, i);
                    continue;
                }
                "for" => trait_impl = true,
                "where" => {
                    while i < tokens.len() && tokens[i].text != "{" {
                        i = match tokens[i].text {
                            "<" | "(" => after(tokens, i),
                            _ => i + 1,
                        };
                    }
                    break;
                }
                t if t.starts_with(|c: char| c.is_alphabetic() || c == '_') => {
                    last_ident = Some(t.to_string())
                }
                _ => {}
            }
            i += 1;
        }
        if tokens.get(i).is_none_or(|t| t.text != "{") {
            at = i;
            continue;
        }
        let end = after(tokens, i);
        if !trait_impl {
            if let Some(name) = last_ident {
                let entry = out.entry(name).or_default();
                let mut j = i + 1;
                while j < end - 1 {
                    if tokens[j].text == "fn" {
                        let f = tokens[j + 1].text.to_string();
                        if chainable(tokens, j) {
                            entry.setters.insert(f.clone());
                        }
                        entry
                            .at
                            .entry(f.clone())
                            .or_insert_with(|| format!("{path}:{}", tokens[j].line));
                        if f == "new" {
                            let open = (j..end).find(|&k| tokens[k].text == "(").expect("params");
                            let close = after(tokens, open) - 1;
                            let mut depth = 0;
                            for k in open + 1..close {
                                match tokens[k].text {
                                    "(" | "[" | "{" | "<" => depth += 1,
                                    ")" | "]" | "}" | ">" => depth -= 1,
                                    ":" if depth == 0 => {
                                        entry.params.insert(tokens[k - 1].text.to_string());
                                    }
                                    _ => {}
                                }
                            }
                        }
                        entry.fns.insert(f);
                    }
                    j = match tokens[j].text {
                        "{" => after(tokens, j),
                        _ => j + 1,
                    };
                }
            }
        }
        at = end;
    }
    out
}

fn is_test_file(path: &str) -> bool {
    path.ends_with("/tests.rs") || path.ends_with("_tests.rs")
}

/// Every `pub struct` under `src/`, the refusals, and the impls' methods.
fn crate_scan() -> (Vec<Found>, Vec<String>, Impls) {
    let mut found = Vec::new();
    let mut refused = Vec::new();
    let mut impls: Impls = BTreeMap::new();
    for source in arch_support::sources() {
        if is_test_file(&source.path) {
            continue;
        }
        let tokens = source.tokens_with_attributes();
        let (f, r) = scan(&source.path, &tokens);
        found.extend(f);
        refused.extend(r);
        for (name, m) in methods(&source.path, &tokens) {
            let entry = impls.entry(name).or_default();
            entry.fns.extend(m.fns);
            entry.params.extend(m.params);
            entry.setters.extend(m.setters);
            for (f, at) in m.at {
                entry.at.entry(f).or_insert(at);
            }
        }
    }
    (found, refused, impls)
}

/// A row: `file:Name`, its class, its reason.
type Row<'a> = (&'a str, Class, &'a str);

/// A row's class (the captain's rulings of 2026-11-12).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Class {
    /// It mirrors a reference record; the reason is that record's
    /// `path:line` at `edf6e03`.
    Record,
    /// Every field a caller's choice; its field names are pinned
    /// ([`PARAMETER_BLOCKS`]).
    ParameterBlock,
    /// Deprecated, or a deprecated door's alone.
    Deprecated,
    /// The freeze plan's row 8c (row 8b's two were opened by #843d8b):
    /// opened by a later part. Takes no new row; [`PENDING_LEN`] only
    /// lowers. Empty since #843d8c.
    #[allow(dead_code)]
    Pending,
    /// Built by literal on purpose (the decisions of 2026-11-17 recorded on
    /// #843, and for the structs they did not name [`CLASSED_HERE`] and the
    /// decision of 2026-11-30 on `SimpleUtxo`): its fields are a wire or byte
    /// format, it is a value type, or a caller builds it to call a public
    /// door; the reason says which.
    Literal,
    /// Not a row of [`ROWS`]: an attributed struct of [`CLASSED_HERE`].
    Open,
    /// No class holds it yet: each waits on a decision its reason names.
    /// Takes no new row; [`UNRULED_LEN`] only lowers. Empty since #843's
    /// structs change.
    Unruled,
}

/// The rows of `Pending`: only lowered, as each struct is opened.
const PENDING_LEN: usize = 0;
/// The rows of `Unruled`: only lowered, as each struct takes a class or the
/// attribute. 57 until #843's decisions of 2026-11-17 and 2026-11-30 gave
/// each a class (25 opened, 31 literal on purpose, `SimpleUtxo` among them,
/// `wallet::Certificate` removed and identity's `CertifierInfo` unified into
/// the wallet's `IdentityCertifier`); none is left.
const UNRULED_LEN: usize = 0;

/// The `Unruled` rows, by name: none may join and none may leave unsaid.
const UNRULED: [&str; UNRULED_LEN] = [];

/// `file:Name`, the class, the reason: every all-public struct under `src/`
/// without `#[non_exhaustive]`.
const ROWS: &[(&str, Class, &str)] = &[
    ("src/auth/certificates/master.rs:MasterCertificate", Class::Record, "`MasterCertificate`, `packages/sdk/src/auth/certificates/MasterCertificate.ts:164` at `edf6e03`"),
    ("src/auth/types.rs:AuthMessage", Class::Record, "`AuthMessage`, `packages/sdk/src/auth/types.ts:26` at `edf6e03`"),
    ("src/auth/types.rs:PeerSession", Class::Record, "`PeerSession`, `packages/sdk/src/auth/types.ts:62` at `edf6e03`"),
    ("src/auth/types.rs:RequestedCertificateSet", Class::Record, "`RequestedCertificateSet`, `packages/sdk/src/auth/types.ts:21` at `edf6e03`"),
    ("src/identity/types.rs:DisplayableIdentity", Class::Record, "`DisplayableIdentity`, `packages/sdk/src/identity/types/index.ts:29` at `edf6e03`"),
    ("src/identity/types.rs:IdentityQuery", Class::Record, "`IdentityQuery`, `packages/overlays/topics/src/identity/types.ts:28` at `edf6e03`"),
    ("src/identity/types.rs:BroadcastFailure", Class::Record, "`BroadcastFailure`, `packages/sdk/src/transaction/Broadcaster.ts:130` at `edf6e03`"),
    ("src/kvstore/types.rs:KVStoreToken", Class::Record, "`KVStoreToken`, `packages/sdk/src/kvstore/types.ts:149` at `edf6e03`"),
    ("src/kvstore/types.rs:KVStoreEntry", Class::Record, "`KVStoreEntry`, `packages/sdk/src/kvstore/types.ts:123` at `edf6e03`"),
    ("src/kvstore/types.rs:KVStoreLookupResult", Class::Record, "`KVStoreLookupResult`, `packages/sdk/src/kvstore/types.ts:137` at `edf6e03`"),
    ("src/kvstore/types.rs:KVStoreQuery", Class::Record, "`KVStoreQuery`, `packages/sdk/src/kvstore/types.ts:74` at `edf6e03`"),
    ("src/overlay/host_reputation_tracker.rs:HostReputationEntry", Class::Record, "`HostReputationEntry`, `packages/sdk/src/overlay-tools/HostReputationTracker.ts:4` at `edf6e03`"),
    ("src/overlay/host_reputation_tracker.rs:RankedHost", Class::Record, "`RankedHost`, `packages/sdk/src/overlay-tools/HostReputationTracker.ts:16` at `edf6e03`"),
    ("src/overlay/types.rs:LookupQuestion", Class::Record, "`LookupQuestion`, `packages/sdk/src/overlay-tools/LookupResolver.ts:33` at `edf6e03`"),
    ("src/overlay/types.rs:LookupFormula", Class::Record, "`LookupFormula`, `packages/overlays/overlay/src/LookupFormula.ts:4` at `edf6e03`"),
    ("src/overlay/types.rs:TaggedBEEF", Class::Record, "`TaggedBEEF`, `packages/sdk/src/overlay-tools/SHIPBroadcaster.ts:19` at `edf6e03`"),
    ("src/overlay/types.rs:AdmittanceInstructions", Class::Record, "`AdmittanceInstructions`, `packages/sdk/src/overlay-tools/SHIPBroadcaster.ts:28` at `edf6e03`"),
    ("src/primitives/bsv/polynomial.rs:PointInFiniteField", Class::Record, "`PointInFiniteField`, `packages/sdk/src/primitives/Polynomial.ts:18` at `edf6e03`"),
    ("src/primitives/bsv/polynomial.rs:Polynomial", Class::Record, "`Polynomial`, `packages/sdk/src/primitives/Polynomial.ts:66` at `edf6e03`"),
    ("src/primitives/bsv/shamir.rs:KeyShares", Class::Record, "`KeyShares`, `packages/sdk/src/primitives/PrivateKey.ts:44` at `edf6e03`"),
    ("src/registry/types.rs:TokenData", Class::Record, "`TokenData`, `packages/sdk/src/registry/types/index.ts:68` at `edf6e03`"),
    ("src/registry/types.rs:BasketDefinitionData", Class::Record, "`BasketDefinitionData`, `packages/sdk/src/registry/types/index.ts:22` at `edf6e03`"),
    ("src/registry/types.rs:ProtocolDefinitionData", Class::Record, "`ProtocolDefinitionData`, `packages/sdk/src/registry/types/index.ts:35` at `edf6e03`"),
    ("src/registry/types.rs:CertificateFieldDescriptor", Class::Record, "`CertificateFieldDescriptor`, `packages/sdk/src/registry/types/index.ts:12` at `edf6e03`"),
    ("src/registry/types.rs:CertificateDefinitionData", Class::Record, "`CertificateDefinitionData`, `packages/sdk/src/registry/types/index.ts:48` at `edf6e03`"),
    ("src/registry/types.rs:RegistryRecord", Class::Record, "`RegistryRecord`, `packages/sdk/src/registry/types/index.ts:80` at `edf6e03`"),
    ("src/registry/types.rs:BasketQuery", Class::Record, "`BasketQuery`, `packages/sdk/src/registry/types/index.ts:92` at `edf6e03`"),
    ("src/registry/types.rs:ProtocolQuery", Class::Record, "`ProtocolQuery`, `packages/sdk/src/registry/types/index.ts:104` at `edf6e03`"),
    ("src/registry/types.rs:CertificateQuery", Class::Record, "`CertificateQuery`, `packages/sdk/src/registry/types/index.ts:116` at `edf6e03`"),
    ("src/registry/types.rs:BroadcastFailure", Class::Record, "`BroadcastFailure`, `packages/sdk/src/transaction/Broadcaster.ts:130` at `edf6e03`"),
    ("src/script/chunk.rs:ScriptChunk", Class::Record, "`ScriptChunk`, `packages/sdk/src/script/ScriptChunk.ts:4` at `edf6e03`"),
    ("src/script/templates/pushdrop.rs:PushDrop", Class::Record, "`PushDrop`, `packages/sdk/src/script/templates/PushDrop.ts:53` at `edf6e03`"),
    ("src/script/templates/rpuzzle.rs:RPuzzle", Class::Record, "`RPuzzle`, `packages/sdk/src/script/templates/RPuzzle.ts:20` at `edf6e03`"),
    ("src/storage/types.rs:UploadableFile", Class::Record, "`UploadableFile`, `packages/sdk/src/storage/StorageUploader.ts:38` at `edf6e03`"),
    ("src/storage/types.rs:DownloadResult", Class::Record, "`DownloadResult`, `packages/sdk/src/storage/StorageDownloader.ts:38` at `edf6e03`"),
    ("src/storage/types.rs:UploadFileResult", Class::Record, "`UploadFileResult`, `packages/sdk/src/storage/StorageUploader.ts:43` at `edf6e03`"),
    ("src/storage/types.rs:FindFileData", Class::Record, "`FindFileData`, `packages/sdk/src/storage/StorageUploader.ts:50` at `edf6e03`"),
    ("src/storage/types.rs:RenewFileResult", Class::Record, "`RenewFileResult`, `packages/sdk/src/storage/StorageUploader.ts:68` at `edf6e03`"),
    ("src/transaction/broadcaster.rs:BroadcastResponse", Class::Record, "`BroadcastResponse`, `packages/sdk/src/transaction/Broadcaster.ts:113` at `edf6e03`"),
    ("src/transaction/broadcaster.rs:BroadcastFailure", Class::Record, "`BroadcastFailure`, `packages/sdk/src/transaction/Broadcaster.ts:130` at `edf6e03`"),
    ("src/transaction/fee_models/sats_per_kb.rs:SatoshisPerKilobyte", Class::Record, "`SatoshisPerKilobyte`, `packages/sdk/src/transaction/fee-models/SatoshisPerKilobyte.ts:7` at `edf6e03`"),
    ("src/transaction/input.rs:TransactionInput", Class::Record, "`TransactionInput`, `packages/sdk/src/transaction/TransactionInput.ts:53` at `edf6e03`"),
    ("src/transaction/merkle_path.rs:MerklePathLeaf", Class::Record, "`MerklePathLeaf`, `packages/sdk/src/transaction/MerklePath.ts:6` at `edf6e03`"),
    ("src/transaction/merkle_path.rs:MerklePath", Class::Record, "`MerklePath`, `packages/sdk/src/transaction/MerklePath.ts:86` at `edf6e03`"),
    ("src/transaction/output.rs:TransactionOutput", Class::Record, "`TransactionOutput`, `packages/sdk/src/transaction/TransactionOutput.ts:32` at `edf6e03`"),
    ("src/wallet/interface.rs:RevealCounterpartyKeyLinkageArgs", Class::Record, "`RevealCounterpartyKeyLinkageArgs`, `packages/sdk/src/wallet/Wallet.interfaces.ts:693` at `edf6e03`"),
    ("src/wallet/interface.rs:RevealSpecificKeyLinkageArgs", Class::Record, "`RevealSpecificKeyLinkageArgs`, `packages/sdk/src/wallet/Wallet.interfaces.ts:708` at `edf6e03`"),
    ("src/wallet/key_args.rs:GetPublicKeyArgs", Class::Record, "`GetPublicKeyArgs`, `packages/sdk/src/wallet/Wallet.interfaces.ts:682` at `edf6e03`"),
    ("src/wallet/key_args.rs:GetPublicKeyResult", Class::Record, "`GetPublicKeyResult`, `packages/sdk/src/wallet/Wallet.interfaces.ts:1029` at `edf6e03`"),
    ("src/wallet/key_args.rs:EncryptArgs", Class::Record, "`WalletEncryptArgs`, `packages/sdk/src/wallet/Wallet.interfaces.ts:749` at `edf6e03`"),
    ("src/wallet/key_args.rs:EncryptResult", Class::Record, "`WalletEncryptResult`, `packages/sdk/src/wallet/Wallet.interfaces.ts:753` at `edf6e03`"),
    ("src/wallet/key_args.rs:DecryptArgs", Class::Record, "`WalletDecryptArgs`, `packages/sdk/src/wallet/Wallet.interfaces.ts:760` at `edf6e03`"),
    ("src/wallet/key_args.rs:DecryptResult", Class::Record, "`WalletDecryptResult`, `packages/sdk/src/wallet/Wallet.interfaces.ts:764` at `edf6e03`"),
    ("src/wallet/key_args.rs:CreateHmacArgs", Class::Record, "`CreateHmacArgs`, `packages/sdk/src/wallet/Wallet.interfaces.ts:771` at `edf6e03`"),
    ("src/wallet/key_args.rs:CreateHmacResult", Class::Record, "`CreateHmacResult`, `packages/sdk/src/wallet/Wallet.interfaces.ts:775` at `edf6e03`"),
    ("src/wallet/key_args.rs:VerifyHmacArgs", Class::Record, "`VerifyHmacArgs`, `packages/sdk/src/wallet/Wallet.interfaces.ts:783` at `edf6e03`"),
    ("src/wallet/key_args.rs:VerifyHmacResult", Class::Record, "`VerifyHmacResult`, `packages/sdk/src/wallet/Wallet.interfaces.ts:788` at `edf6e03`"),
    ("src/wallet/key_args.rs:CreateSignatureArgs", Class::Record, "`CreateSignatureArgs`, `packages/sdk/src/wallet/Wallet.interfaces.ts:796` at `edf6e03`"),
    ("src/wallet/key_args.rs:CreateSignatureResult", Class::Record, "`CreateSignatureResult`, `packages/sdk/src/wallet/Wallet.interfaces.ts:801` at `edf6e03`"),
    ("src/wallet/key_args.rs:VerifySignatureArgs", Class::Record, "`VerifySignatureArgs`, `packages/sdk/src/wallet/Wallet.interfaces.ts:811` at `edf6e03`"),
    ("src/wallet/key_args.rs:VerifySignatureResult", Class::Record, "`VerifySignatureResult`, `packages/sdk/src/wallet/Wallet.interfaces.ts:818` at `edf6e03`"),
    ("src/wallet/proto_wallet.rs:RevealCounterpartyKeyLinkageArgs", Class::Record, "`RevealCounterpartyKeyLinkageArgs`, `packages/sdk/src/wallet/Wallet.interfaces.ts:693` at `edf6e03`"),
    ("src/wallet/proto_wallet.rs:RevealCounterpartyKeyLinkageResult", Class::Record, "`RevealCounterpartyKeyLinkageResult`, `packages/sdk/src/wallet/Wallet.interfaces.ts:734` at `edf6e03`"),
    ("src/wallet/proto_wallet.rs:RevealSpecificKeyLinkageArgs", Class::Record, "`RevealSpecificKeyLinkageArgs`, `packages/sdk/src/wallet/Wallet.interfaces.ts:708` at `edf6e03`"),
    ("src/wallet/proto_wallet.rs:RevealSpecificKeyLinkageResult", Class::Record, "`RevealSpecificKeyLinkageResult`, `packages/sdk/src/wallet/Wallet.interfaces.ts:740` at `edf6e03`"),
    ("src/wallet/types.rs:CreateActionInput", Class::Record, "`CreateActionInput`, `packages/sdk/src/wallet/Wallet.interfaces.ts:261` at `edf6e03`"),
    ("src/wallet/types.rs:CreateActionOutput", Class::Record, "`CreateActionOutput`, `packages/sdk/src/wallet/Wallet.interfaces.ts:277` at `edf6e03`"),
    ("src/wallet/types.rs:CreateActionOptions", Class::Record, "`packages/sdk/src/wallet/Wallet.interfaces.ts:297-307` at `edf6e03`: `signAndProcess?`, `acceptDelayedBroadcast?`, `trustSelf?`, `knownTxids?`, `returnTXIDOnly?`, `noSend?`, `noSendChange?`, `sendWith?`, `randomizeOutputs?`"),
    ("src/wallet/types.rs:SendWithResult", Class::Record, "`SendWithResult`, `packages/sdk/src/wallet/Wallet.interfaces.ts:311` at `edf6e03`"),
    ("src/wallet/types.rs:ReviewActionResult", Class::Record, "`ReviewActionResult`, `packages/sdk/src/wallet/Wallet.interfaces.ts:327` at `edf6e03`"),
    ("src/wallet/types.rs:SignableTransaction", Class::Record, "`SignableTransaction`, `packages/sdk/src/wallet/Wallet.interfaces.ts:340` at `edf6e03`"),
    ("src/wallet/types.rs:CreateActionResult", Class::Record, "`CreateActionResult`, `packages/sdk/src/wallet/Wallet.interfaces.ts:354` at `edf6e03`"),
    ("src/wallet/types.rs:WalletActionInput", Class::Record, "`WalletActionInput`, `packages/sdk/src/wallet/Wallet.interfaces.ts:499` at `edf6e03`"),
    ("src/wallet/types.rs:WalletActionOutput", Class::Record, "`WalletActionOutput`, `packages/sdk/src/wallet/Wallet.interfaces.ts:509` at `edf6e03`"),
    ("src/wallet/types.rs:WalletAction", Class::Record, "`WalletAction`, `packages/sdk/src/wallet/Wallet.interfaces.ts:540` at `edf6e03`"),
    ("src/wallet/types.rs:WalletOutput", Class::Record, "`WalletOutput`, `packages/sdk/src/wallet/Wallet.interfaces.ts:526` at `edf6e03`"),
    ("src/wallet/types.rs:CreateActionArgs", Class::Record, "`CreateActionArgs`, `packages/sdk/src/wallet/Wallet.interfaces.ts:389` at `edf6e03`"),
    ("src/wallet/types.rs:SignActionSpend", Class::Record, "`SignActionSpend`, `packages/sdk/src/wallet/Wallet.interfaces.ts:404` at `edf6e03`"),
    ("src/wallet/types.rs:SignActionOptions", Class::Record, "`packages/sdk/src/wallet/Wallet.interfaces.ts:417-422` at `edf6e03`: `acceptDelayedBroadcast?`, `returnTXIDOnly?`, `noSend?`, `sendWith?`"),
    ("src/wallet/types.rs:SignActionArgs", Class::Record, "`SignActionArgs`, `packages/sdk/src/wallet/Wallet.interfaces.ts:429` at `edf6e03`"),
    ("src/wallet/types.rs:SignActionResult", Class::Record, "`SignActionResult`, `packages/sdk/src/wallet/Wallet.interfaces.ts:438` at `edf6e03`"),
    ("src/wallet/types.rs:AbortActionArgs", Class::Record, "`AbortActionArgs`, `packages/sdk/src/wallet/Wallet.interfaces.ts:447` at `edf6e03`"),
    ("src/wallet/types.rs:AbortActionResult", Class::Record, "`AbortActionResult`, `packages/sdk/src/wallet/Wallet.interfaces.ts:466` at `edf6e03`"),
    ("src/wallet/types.rs:ListActionsArgs", Class::Record, "`ListActionsArgs`, `packages/sdk/src/wallet/Wallet.interfaces.ts:485` at `edf6e03`"),
    ("src/wallet/types.rs:ListActionsResult", Class::Record, "`ListActionsResult`, `packages/sdk/src/wallet/Wallet.interfaces.ts:554` at `edf6e03`"),
    ("src/wallet/types.rs:WalletPayment", Class::Record, "`WalletPayment`, `packages/sdk/src/wallet/Wallet.interfaces.ts:564` at `edf6e03`"),
    ("src/wallet/types.rs:BasketInsertion", Class::Record, "`BasketInsertion`, `packages/sdk/src/wallet/Wallet.interfaces.ts:575` at `edf6e03`"),
    ("src/wallet/types.rs:InternalizeActionArgs", Class::Record, "`InternalizeActionArgs`, `packages/sdk/src/wallet/Wallet.interfaces.ts:601` at `edf6e03`"),
    ("src/wallet/types.rs:InternalizeActionResult", Class::Record, "`InternalizeActionResult`, `packages/sdk/src/wallet/Wallet.interfaces.ts:609` at `edf6e03`"),
    ("src/wallet/types.rs:ListOutputsArgs", Class::Record, "`ListOutputsArgs`, `packages/sdk/src/wallet/Wallet.interfaces.ts:629` at `edf6e03`"),
    ("src/wallet/types.rs:ListOutputsResult", Class::Record, "`ListOutputsResult`, `packages/sdk/src/wallet/Wallet.interfaces.ts:642` at `edf6e03`"),
    ("src/wallet/types.rs:RelinquishOutputArgs", Class::Record, "`RelinquishOutputArgs`, `packages/sdk/src/wallet/Wallet.interfaces.ts:648` at `edf6e03`"),
    ("src/wallet/types.rs:RelinquishOutputResult", Class::Record, "`RelinquishOutputResult`, `packages/sdk/src/wallet/Wallet.interfaces.ts:653` at `edf6e03`"),
    ("src/wallet/types.rs:WalletCertificate", Class::Record, "`WalletCertificate`, `packages/sdk/src/wallet/Wallet.interfaces.ts:851` at `edf6e03`"),
    ("src/wallet/types.rs:AcquireCertificateArgs", Class::Record, "`AcquireCertificateArgs`, `packages/sdk/src/wallet/Wallet.interfaces.ts:836` at `edf6e03`"),
    ("src/wallet/types.rs:ListCertificatesArgs", Class::Record, "`ListCertificatesArgs`, `packages/sdk/src/wallet/Wallet.interfaces.ts:891` at `edf6e03`"),
    ("src/wallet/types.rs:CertificateResult", Class::Record, "`CertificateResult`, `packages/sdk/src/wallet/Wallet.interfaces.ts:900` at `edf6e03`"),
    ("src/wallet/types.rs:ListCertificatesResult", Class::Record, "`ListCertificatesResult`, `packages/sdk/src/wallet/Wallet.interfaces.ts:905` at `edf6e03`"),
    ("src/wallet/types.rs:ProveCertificateArgs", Class::Record, "`ProveCertificateArgs`, `packages/sdk/src/wallet/Wallet.interfaces.ts:917` at `edf6e03`"),
    ("src/wallet/types.rs:ProveCertificateResult", Class::Record, "`ProveCertificateResult`, `packages/sdk/src/wallet/Wallet.interfaces.ts:925` at `edf6e03`"),
    ("src/wallet/types.rs:RelinquishCertificateArgs", Class::Record, "`RelinquishCertificateArgs`, `packages/sdk/src/wallet/Wallet.interfaces.ts:936` at `edf6e03`"),
    ("src/wallet/types.rs:RelinquishCertificateResult", Class::Record, "`RelinquishCertificateResult`, `packages/sdk/src/wallet/Wallet.interfaces.ts:942` at `edf6e03`"),
    ("src/wallet/types.rs:IdentityCertifier", Class::Record, "`IdentityCertifier`, `packages/sdk/src/wallet/Wallet.interfaces.ts:870` at `edf6e03`"),
    ("src/wallet/types.rs:IdentityCertificate", Class::Record, "`IdentityCertificate`, `packages/sdk/src/wallet/Wallet.interfaces.ts:877` at `edf6e03`"),
    ("src/wallet/types.rs:DiscoverByIdentityKeyArgs", Class::Record, "`DiscoverByIdentityKeyArgs`, `packages/sdk/src/wallet/Wallet.interfaces.ts:989` at `edf6e03`"),
    ("src/wallet/types.rs:DiscoverByAttributesArgs", Class::Record, "`DiscoverByAttributesArgs`, `packages/sdk/src/wallet/Wallet.interfaces.ts:1009` at `edf6e03`"),
    ("src/wallet/types.rs:DiscoverCertificatesResult", Class::Record, "`DiscoverCertificatesResult`, `packages/sdk/src/wallet/Wallet.interfaces.ts:998` at `edf6e03`"),
    ("src/wallet/types.rs:AuthenticatedResult", Class::Record, "`AuthenticatedResult`, `packages/sdk/src/wallet/Wallet.interfaces.ts:946` at `edf6e03`"),
    ("src/wallet/types.rs:GetHeightResult", Class::Record, "`GetHeightResult`, `packages/sdk/src/wallet/Wallet.interfaces.ts:950` at `edf6e03`"),
    ("src/wallet/types.rs:GetHeaderArgs", Class::Record, "`GetHeaderArgs`, `packages/sdk/src/wallet/Wallet.interfaces.ts:961` at `edf6e03`"),
    ("src/wallet/types.rs:GetHeaderResult", Class::Record, "`GetHeaderResult`, `packages/sdk/src/wallet/Wallet.interfaces.ts:965` at `edf6e03`"),
    ("src/wallet/types.rs:GetNetworkResult", Class::Record, "`GetNetworkResult`, `packages/sdk/src/wallet/Wallet.interfaces.ts:974` at `edf6e03`"),
    ("src/wallet/types.rs:GetVersionResult", Class::Record, "`GetVersionResult`, `packages/sdk/src/wallet/Wallet.interfaces.ts:979` at `edf6e03`"),
    ("src/wallet/types/internalize_output.rs:InternalizeOutput", Class::Record, "`InternalizeOutput`, `packages/sdk/src/wallet/Wallet.interfaces.ts:587` at `edf6e03`"),
    ("src/wallet/types/linkage.rs:KeyLinkageResult", Class::Record, "`KeyLinkageResult`, `packages/sdk/src/wallet/Wallet.interfaces.ts:719` at `edf6e03`"),
    ("src/wallet/types/linkage.rs:RevealCounterpartyKeyLinkageResult", Class::Record, "`RevealCounterpartyKeyLinkageResult`, `packages/sdk/src/wallet/Wallet.interfaces.ts:734` at `edf6e03`"),
    ("src/wallet/types/linkage.rs:RevealSpecificKeyLinkageResult", Class::Record, "`RevealSpecificKeyLinkageResult`, `packages/sdk/src/wallet/Wallet.interfaces.ts:740` at `edf6e03`"),
    ("src/wallet/validation.rs:ValidCreateActionInput", Class::Record, "`ValidCreateActionInput`, `packages/sdk/src/wallet/validationHelpers.ts:569` at `edf6e03`"),
    ("src/wallet/validation.rs:ValidCreateActionOutput", Class::Record, "`ValidCreateActionOutput`, `packages/sdk/src/wallet/validationHelpers.ts:615` at `edf6e03`"),
    ("src/wallet/validation.rs:ValidCreateActionOptions", Class::Record, "`packages/sdk/src/wallet/validationHelpers.ts:683-689` at `edf6e03`: `signAndProcess`, `trustSelf?`, `knownTxids`, `noSendChange`, `randomizeOutputs` over `ValidProcessActionOptions`, `:676-681`"),
    ("src/wallet/validation.rs:ValidCreateActionArgs", Class::Record, "`ValidCreateActionArgs`, `packages/sdk/src/wallet/validationHelpers.ts:714` at `edf6e03`"),
    ("src/wallet/validation.rs:ValidListOutputsArgs", Class::Record, "`ValidListOutputsArgs`, `packages/sdk/src/wallet/validationHelpers.ts:1589` at `edf6e03`"),
    ("src/wallet/validation.rs:ValidListActionsArgs", Class::Record, "`ValidListActionsArgs`, `packages/sdk/src/wallet/validationHelpers.ts:1656` at `edf6e03`"),
    ("src/primitives/bsv/sighash.rs:SighashParams", Class::ParameterBlock, "every field a caller's choice of the digest's inputs"),
    ("src/script/spend/mod.rs:SpendParams", Class::ParameterBlock, "every field a caller's choice of the input judged and its budgets"),
    ("src/script/spend/mod.rs:TxSpendParams", Class::ParameterBlock, "every field a caller's choice of the input judged and its budgets"),
    ("src/transaction/beef.rs:BeefLimits", Class::Deprecated, "the hints of the deprecated `Beef::from_binary_with_limits` door alone (0.4.0)"),
    ("src/transaction/broadcasters/arc.rs:ArcConfig", Class::Deprecated, "deprecated since 0.9.0 with ARC (#350, the owner's word of 2026-10-27): ARCade is the standard"),
    ("src/auth/transports/http.rs:HttpRequest", Class::Literal, "its fields are the BRC-104 general payload's request frame (request ID, method, path, search, headers, body), which a caller builds to send"),
    ("src/auth/transports/http.rs:HttpResponse", Class::Literal, "its fields are the BRC-104 general payload's response frame (request ID, status, headers, body), which a caller builds to answer"),
    ("src/block/difficulty.rs:HeaderLink", Class::Literal, "a value: a header's height, time and bits, which a caller builds to call `next_work_required`"),
    ("src/block/header.rs:BlockHeader", Class::Literal, "its fields are the 80-byte block header, field for field"),
    ("src/block/merkle.rs:MerkleRoot", Class::Literal, "a value: a root and the node's mutation flag"),
    ("src/block/target.rs:CompactTarget", Class::Literal, "a value: the node's decoded compact target and its two flags"),
    ("src/identity/types.rs:BroadcastSuccess", Class::Literal, "a value: a broadcast's txid and its node message, carried in a definition result (rule (a), `CLASSED_HERE`)"),
    ("src/kvstore/interpreter.rs:KVStoreFields", Class::Literal, "its fields are a KVStore token's fields by position (the reference's `kvProtocol` indices) and its locking key"),
    ("src/overlay/overlay_admin_token_template.rs:OverlayAdminTokenData", Class::Literal, "its fields are a SHIP or SLAP advertisement token's four data fields, as the reference's `decodeAdvertisement` returns them"),
    ("src/overlay/types.rs:ServiceMetadata", Class::Literal, "a caller builds it to describe its own service (a consumer builds 65 by literal); its members are the overlay's metadata record"),
    ("src/primitives/bsv/schnorr.rs:SchnorrProof", Class::Literal, "a value: the proof's three members (R, S', z), which a verifier builds from received bytes to call `verify_proof`"),
    ("src/primitives/bsv/sighash.rs:TxInput", Class::Literal, "its fields are a serialized input (outpoint, script, sequence); a caller builds it for `SighashParams` and `SpendParams`"),
    ("src/primitives/bsv/sighash.rs:TxOutput", Class::Literal, "its fields are a serialized output (amount, script); a caller builds it for `SighashParams` and `SpendParams`"),
    ("src/primitives/bsv/sighash.rs:RawTransaction", Class::Literal, "its fields are a serialized transaction (version, inputs, outputs, lock time)"),
    ("src/registry/types.rs:BroadcastSuccess", Class::Literal, "a value: a broadcast's txid and its node message, carried in a definition result (rule (a), `CLASSED_HERE`)"),
    ("src/script/templates/multisig.rs:Multisig", Class::Literal, "a value: the template is its threshold M, as the Record rows `RPuzzle` and `PushDrop` are their members"),
    ("src/script/transaction.rs:SimpleUtxo", Class::Literal, "a value: an output's amount and locking script, which a caller builds as its own `TransactionOutputContext` (the decision of 2026-11-30: it stays a public literal record)"),
    ("src/transaction/beef_stream.rs:Leaf", Class::Literal, "a BUMP leaf as read from the wire; a caller builds it for the public `fold_bump` (decided on #1033 on 2026-11-17: the element records stay as they are)"),
    ("src/transaction/beef_stream.rs:Bump", Class::Literal, "a BUMP as read from the wire; a caller builds it for the public `fold_bump` (decided on #1033)"),
    ("src/transaction/beef_stream.rs:InputRef", Class::Literal, "an input's place in a streamed transaction's bytes; a caller builds it for the public `fold` (decided on #1033)"),
    ("src/transaction/beef_stream.rs:OutputRef", Class::Literal, "an output's place in a streamed transaction's bytes; a caller builds it for the public `fold` (decided on #1033)"),
    ("src/transaction/beef_stream.rs:TxBody", Class::Literal, "a raw transaction as read from the wire; a caller builds it for the public `fold` (decided on #1033)"),
    ("src/transaction/beef_stream.rs:HeadersFn", Class::Literal, "a callback newtype: a caller wraps its own function, `HeadersFn(f)`"),
    ("src/transaction/input.rs:Utxo", Class::Literal, "a caller builds it to call `add_inputs_from_utxos`: a txid, output index, amount and locking script (rule (a), `CLASSED_HERE`)"),
    ("src/transaction/transaction.rs:ScriptOffsets", Class::Literal, "a value: the reference's `parseScriptOffsets` answer is exactly its two lists"),
    ("src/transaction/transaction.rs:ScriptOffset", Class::Literal, "a value: a script's index, offset and length in a transaction's bytes"),
    ("src/transaction/transaction/fields.rs:TransactionParts", Class::Literal, "a caller builds it to call `Transaction::from_parts`: a transaction's six fields"),
    ("src/transaction/transaction/fields.rs:TransactionPartsMut", Class::Literal, "a transaction's six fields lent at once by `parts_mut`: the same six as `TransactionParts`"),
    ("src/wallet/types.rs:Protocol", Class::Literal, "a value: the reference's `WalletProtocol` pair, level and name; declared beside `overlay::Protocol` on purpose (the reference's `OverlayDiscoveryProtocol`, `'SHIP' | 'SLAP'`; go-sdk keeps the two apart by package, `wallet/wallet.go:26`, `overlay/overlay.go:15` at `2ca481c`)"),
    ("src/wallet/types.rs:Outpoint", Class::Literal, "a value: a txid and an output index, the wire's outpoint"),
    ("src/wallet/validation.rs:ValidSignActionSpend", Class::Literal, "a value: the validated form of the reference's `SignActionSpend` (`Wallet.interfaces.ts:404`), beside the `ValidCreateAction*` Record rows"),
];

/// The six structs the decisions of 2026-11-17 recorded on #843 did not
/// name, classed by this change by those decisions' rule (a): a struct is
/// open when it is a context or parameter block, a configuration, or a result
/// this crate produces, and literal on purpose when its fields are a wire or
/// byte format, it is a value type, or a caller builds it to call a public
/// door. `file:Name`, the class, the rule's clause that decides it.
const CLASSED_HERE: [(&str, Class, &str); 6] = [
    (
        "src/registry/types.rs:RegisterDefinitionResult",
        Class::Open,
        "a result this crate produces",
    ),
    (
        "src/registry/types.rs:RevokeDefinitionResult",
        Class::Open,
        "a result this crate produces",
    ),
    (
        "src/registry/types.rs:UpdateDefinitionResult",
        Class::Open,
        "a result this crate produces",
    ),
    (
        "src/identity/types.rs:BroadcastSuccess",
        Class::Literal,
        "a value type",
    ),
    (
        "src/registry/types.rs:BroadcastSuccess",
        Class::Literal,
        "a value type",
    ),
    (
        "src/transaction/input.rs:Utxo",
        Class::Literal,
        "a caller builds it to call a public door",
    ),
];

/// The parameter blocks' field names, in declaration order.
const PARAMETER_BLOCKS: &[(&str, &[&str])] = &[
    (
        "src/script/spend/mod.rs:SpendParams",
        &[
            "source_txid",
            "source_output_index",
            "source_satoshis",
            "locking_script",
            "transaction_version",
            "other_inputs",
            "outputs",
            "input_index",
            "unlocking_script",
            "input_sequence",
            "lock_time",
            "memory_limit",
            "work_limit",
        ],
    ),
    (
        "src/script/spend/mod.rs:TxSpendParams",
        &[
            "transaction",
            "input_index",
            "source_satoshis",
            "locking_script",
            "unlocking_script",
            "memory_limit",
            "work_limit",
        ],
    ),
    (
        "src/primitives/bsv/sighash.rs:SighashParams",
        &[
            "version",
            "inputs",
            "outputs",
            "locktime",
            "input_index",
            "subscript",
            "satoshis",
            "scope",
        ],
    ),
];

/// `file:Name` of an attributed struct with a `pub` field that has no
/// `with_<field>` and is no parameter of its `new`, with the reason.
const ASSIGNED: &[(&str, &str)] = &[
    (
        "src/auth/certificates/certificate.rs:Certificate",
        "`received_unsigned` is the unsigned prefix `from_binary` and `sign` set and the `set_*` doors clear (#249), never a caller's input",
    ),
    (
        "src/block/params.rs:ChainParams",
        "built by `main`, `test`, `regtest` and `with_activation_heights`: the difficulty fields are the node's `consensus` constants, read and not chosen (#440)",
    ),
    (
        "src/error/wallet_fault.rs:AbortAcceptance",
        "built by `new(reference, class, message)`; `txid`, `status`, `accepting_word` and `kind` set on the record when known, as its docs say (#439, #604)",
    ),
    (
        "src/overlay/types.rs:HostResponse",
        "built by `success(host, steak)` and `failure(host, error)`, the two answers a host gives (#843)",
    ),
    (
        "src/overlay/lookup_limits.rs:LookupLimits",
        "built from `default()` and its fields set, as its doc example does (#775, #785)",
    ),
    (
        "src/overlay/lookup_limits.rs:LookupRequestOptions",
        "the bounds the resolver hands a facilitator, built from `default()` and set by the crate (#775)",
    ),
    (
        "src/transaction/spending.rs:InputVerified",
        "an answer the one-input door returns, never built by a caller (#855)",
    ),
];

/// `file:Name`, the field, the setter: a field of an attributed struct whose
/// setter was named otherwise before the rule (#843d8c). A row whose setter is
/// gone, or whose field has a `with_<field>` too, fails.
const NAMED_SETTERS: &[(&str, &str, &str)] = &[
    (
        "src/identity/types.rs:IdentityClientConfig",
        "network_preset",
        "with_network",
    ),
    (
        "src/registry/client.rs:RegistryClientConfig",
        "network_preset",
        "with_network",
    ),
    (
        "src/registry/client.rs:RegistryClientConfig",
        "accept_delayed_broadcast",
        "with_delayed_broadcast",
    ),
    (
        "src/storage/uploader.rs:StorageUploaderConfig",
        "default_retention_minutes",
        "with_retention_minutes",
    ),
];

/// The setter [`NAMED_SETTERS`] names for a field, when it names one.
fn named_setter(row: &str, field: &str) -> Option<&'static str> {
    NAMED_SETTERS
        .iter()
        .find(|(r, f, _)| *r == row && *f == field)
        .map(|(_, _, setter)| *setter)
}

/// The structs the scan reads by name: the generic ones, the tuple one and
/// the ones a `key_args!` invocation declares.
const GENERIC: &[&str] = &[
    "src/auth/peer.rs:PeerOptions",
    "src/overlay/historian.rs:HistorianConfig",
    "src/primitives/bsv/sighash.rs:SighashParams",
    "src/script/template.rs:SigningContext",
    "src/transaction/beef_stream.rs:HeadersFn",
    "src/transaction/transaction/fields.rs:TransactionPartsMut",
];
const TUPLE: &[&str] = &["src/transaction/beef_stream.rs:HeadersFn"];
const KEY_ARGS: &[&str] = &[
    "src/wallet/key_args.rs:GetPublicKeyArgs",
    "src/wallet/key_args.rs:EncryptArgs",
    "src/wallet/key_args.rs:DecryptArgs",
    "src/wallet/key_args.rs:CreateHmacArgs",
    "src/wallet/key_args.rs:VerifyHmacArgs",
    "src/wallet/key_args.rs:CreateSignatureArgs",
    "src/wallet/key_args.rs:VerifySignatureArgs",
];

/// The fields of an attributed struct that have no chainable setter (a
/// `with_<field>`, or the one [`NAMED_SETTERS`] names, that takes `self`) and
/// are no parameter of its `new`.
fn unset_fields(found: &Found, impls: &Impls) -> Vec<String> {
    found
        .fields
        .iter()
        .filter(|(_, vis)| vis.as_deref() == Some("pub"))
        .map(|(name, _)| name.clone())
        .filter(|name| {
            impls.get(&found.name).is_none_or(|m| {
                !m.setters.contains(&format!("with_{name}"))
                    && !m.params.contains(name)
                    && !named_setter(&found.row(), name).is_some_and(|s| m.setters.contains(s))
            })
        })
        .collect()
}

/// The fields of an attributed struct whose only setter is an associated
/// function (#843's setter rule): `(field, function, path:line)`, a function
/// named `with_<field>` (or the one [`NAMED_SETTERS`] names) that takes no
/// `self` or returns no `Self`, the field having no chainable setter and
/// being no parameter of `new`. Such a function is a constructor: after
/// `Type::default().with_other(..)` the field cannot be set in the chain.
fn constructor_only_fields(found: &Found, impls: &Impls) -> Vec<(String, String, String)> {
    let Some(m) = impls.get(&found.name) else {
        return Vec::new();
    };
    unset_fields(found, impls)
        .into_iter()
        .filter_map(|field| {
            let named = format!("with_{field}");
            let function = if m.fns.contains(&named) {
                named
            } else {
                named_setter(&found.row(), &field)
                    .filter(|s| m.fns.contains(*s))?
                    .to_string()
            };
            let at = m.at.get(&function).cloned().unwrap_or_default();
            Some((field, function, at))
        })
        .collect()
}

/// Every refusal of the rule over a scan, one line each.
fn errors(
    found: &[Found],
    refused: &[String],
    impls: &Impls,
    rows: &[(&str, Class, &str)],
    assigned: &[(&str, &str)],
) -> Vec<String> {
    let mut out: Vec<String> = refused.to_vec();
    let public: Vec<&Found> = found.iter().filter(|f| f.all_public()).collect();
    let by_row: BTreeMap<String, &Found> = public.iter().map(|f| (f.row(), *f)).collect();
    let listed: BTreeMap<&str, (Class, &str)> =
        rows.iter().map(|(r, c, why)| (*r, (*c, *why))).collect();
    if listed.len() != rows.len() {
        out.push("a row is listed twice".to_string());
    }
    for f in &public {
        let row = f.row();
        match (f.attributed, listed.get(row.as_str())) {
            (false, None) => out.push(format!(
                "{row} (line {}): every field is `pub` and it has no #[non_exhaustive]: \
                 add the attribute, `new` or `Default` and a `with_<field>` per field \
                 (#843d8a), or give it a row of a class with its reason",
                f.line
            )),
            (true, Some(_)) => {
                out.push(format!("{row}: attributed and still a row: remove the row"))
            }
            _ => {}
        }
        if f.attributed {
            for (field, function, at) in constructor_only_fields(f, impls) {
                out.push(format!(
                    "{row}: `{function}` ({at}) is the only setter of `{field}` and is no \
                     chainable `self` method returning `Self` (#843's setter rule)"
                ));
            }
            let unset: Vec<String> = unset_fields(f, impls)
                .into_iter()
                .filter(|field| {
                    !constructor_only_fields(f, impls)
                        .iter()
                        .any(|(c, _, _)| c == field)
                })
                .collect();
            let is_assigned = assigned.iter().any(|(r, _)| *r == row);
            if !unset.is_empty() && !is_assigned {
                out.push(format!(
                    "{row}: `pub` fields {unset:?} have no `with_<field>` and are no \
                     parameter of `new`: add the setters, or list it in ASSIGNED with its reason"
                ));
            }
            if unset_fields(f, impls).is_empty() && is_assigned {
                out.push(format!(
                    "{row}: every field has a setter: remove its ASSIGNED row"
                ));
            }
        }
    }
    for (row, (class, why)) in &listed {
        if !by_row.contains_key(*row) {
            out.push(format!(
                "{row}: the row names no all-public struct: remove it"
            ));
            continue;
        }
        if why.trim().is_empty() {
            out.push(format!("{row}: a row without its reason"));
        }
        if *class == Class::Record
            && !(why.contains("at `edf6e03`") && why.contains("packages/") && why.contains(".ts:"))
        {
            out.push(format!(
                "{row}: a Record's reason is its reference record's `path:line` at `edf6e03`"
            ));
        }
        if *class == Class::Deprecated && !by_row[*row].deprecated && !why.contains("deprecated") {
            out.push(format!(
                "{row}: Deprecated, but neither it nor its reason is"
            ));
        }
    }
    for (row, _) in assigned {
        if !by_row.get(*row).is_some_and(|f| f.attributed) {
            out.push(format!(
                "{row}: an ASSIGNED row names no attributed struct: remove it"
            ));
        }
    }
    out
}

#[test]
fn every_all_public_struct_is_attributed_or_listed_843d8a() {
    let (found, refused, impls) = crate_scan();
    let errors = errors(&found, &refused, &impls, ROWS, ASSIGNED);
    assert!(errors.is_empty(), "{}", errors.join("\n"));
}

#[test]
fn the_pending_and_unruled_classes_take_no_new_row_843d8a() {
    let count = |class| ROWS.iter().filter(|(_, c, _)| *c == class).count();
    assert_eq!(
        count(Class::Pending),
        PENDING_LEN,
        "Pending takes no new row; lower PENDING_LEN when a struct leaves it"
    );
    assert_eq!(
        count(Class::Unruled),
        UNRULED_LEN,
        "Unruled takes no new row; lower UNRULED_LEN when a struct leaves it"
    );
    let unruled: BTreeSet<&str> = ROWS
        .iter()
        .filter(|(_, c, _)| *c == Class::Unruled)
        .map(|(row, _, _)| *row)
        .collect();
    assert_eq!(
        unruled,
        UNRULED.into_iter().collect::<BTreeSet<_>>(),
        "the Unruled rows are the ones named"
    );
}

/// The decisions of 2026-11-17 and 2026-11-30 on the 57 structs no decision
/// covered (#843): the 31 literal on purpose each say which ground holds them, and
/// no row still carries the old reason, `no ruling names it`.
#[test]
fn every_literal_row_says_its_ground_843() {
    let grounds = [
        "its fields are",
        "a value: ",
        "a caller builds it",
        "a caller wraps",
        "as read from the wire",
        "in a streamed transaction's bytes",
        "lent at once",
    ];
    let literal: Vec<&Row<'_>> = ROWS
        .iter()
        .filter(|(_, c, _)| *c == Class::Literal)
        .collect();
    assert_eq!(literal.len(), 31, "the rows literal on purpose");
    for (row, _, why) in literal {
        assert!(
            grounds.iter().any(|ground| why.contains(ground)),
            "{row}: a Literal row's reason names its ground (a wire or byte format, a value, \
             or a caller building it for a public door): {why}"
        );
    }
    for (row, _, why) in ROWS {
        assert!(
            !why.contains("no class holds it and no "),
            "{row}: every struct has a class or waits on a named decision"
        );
    }
}

/// Each of the six structs this change classed by rule (a) holds its class
/// in the tree: an open one is attributed and no row of [`ROWS`], a literal
/// one a `Literal` row of [`ROWS`] whose reason names [`CLASSED_HERE`].
#[test]
fn the_six_this_change_classed_hold_their_class_843() {
    let (found, _, _) = crate_scan();
    let mut wrong = Vec::new();
    for (name, class, clause) in CLASSED_HERE {
        assert!(!clause.is_empty(), "{name}: the rule's clause is said");
        let struct_found = found.iter().find(|f| f.row() == name);
        let row = ROWS.iter().find(|(row, _, _)| *row == name);
        match class {
            Class::Open => {
                if !struct_found.is_some_and(|f| f.attributed) || row.is_some() {
                    wrong.push(format!("{name}: open, attributed and no row"));
                }
            }
            Class::Literal => {
                if !row
                    .is_some_and(|(_, c, why)| *c == Class::Literal && why.contains("CLASSED_HERE"))
                {
                    wrong.push(format!("{name}: a Literal row naming CLASSED_HERE"));
                }
            }
            _ => wrong.push(format!("{name}: classed open or literal")),
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn a_parameter_block_holds_its_pinned_fields_843d8a() {
    let (found, _, _) = crate_scan();
    let blocks: BTreeSet<&str> = ROWS
        .iter()
        .filter(|(_, c, _)| *c == Class::ParameterBlock)
        .map(|(r, _, _)| *r)
        .collect();
    assert_eq!(
        blocks,
        PARAMETER_BLOCKS
            .iter()
            .map(|(r, _)| *r)
            .collect::<BTreeSet<_>>(),
        "the ParameterBlock rows are the pinned blocks"
    );
    for (row, names) in PARAMETER_BLOCKS {
        let f = found
            .iter()
            .find(|f| f.row() == *row)
            .unwrap_or_else(|| panic!("{row} is declared"));
        let held: Vec<&str> = f.fields.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(
            &held, names,
            "{row}'s fields moved: a further knob is a `Spend` setter, not a field of a \
             parameter block (#843d8a)"
        );
    }
}

/// The census: the scan's totals and the structs it reads by name.
#[test]
fn the_scan_reads_every_form_by_name_843d8a() {
    let (found, refused, _) = crate_scan();
    assert!(refused.is_empty(), "{}", refused.join("\n"));
    let public: Vec<&Found> = found.iter().filter(|f| f.all_public()).collect();
    let rows = |pick: &dyn Fn(&Found) -> bool| -> BTreeSet<String> {
        public.iter().filter(|f| pick(f)).map(|f| f.row()).collect()
    };
    let set = |list: &[&str]| list.iter().map(|s| s.to_string()).collect::<BTreeSet<_>>();
    assert_eq!(
        rows(&|f| f.generic),
        set(GENERIC),
        "the generic all-public structs"
    );
    assert_eq!(
        rows(&|f| f.body == "("),
        set(TUPLE),
        "the tuple all-public structs"
    );
    assert_eq!(
        rows(&|f| f.key_args),
        set(KEY_ARGS),
        "the key_args! structs"
    );
    assert_eq!(public.len(), 218, "all-public structs under src/");
    assert_eq!(
        public.iter().filter(|f| f.attributed).count(),
        59,
        "attributed"
    );
    assert_eq!(ROWS.len() + 59, public.len(), "every other one a row");
}

/// Each row of [`NAMED_SETTERS`] names an attributed struct, a `pub` field of
/// it with no `with_<field>`, and a method its inherent impl has (#843d8c).
#[test]
fn every_named_setter_names_a_field_and_its_method_843d8c() {
    let (found, _, impls) = crate_scan();
    for (row, field, setter) in NAMED_SETTERS {
        let f = found
            .iter()
            .find(|f| f.row() == *row && f.attributed)
            .unwrap_or_else(|| panic!("{row}: no attributed struct"));
        assert!(
            f.fields.iter().any(|(name, _)| name == field),
            "{row}: no field `{field}`"
        );
        let m = impls
            .get(&f.name)
            .unwrap_or_else(|| panic!("{row}: no impl"));
        assert!(
            m.setters.contains(*setter),
            "{row}: no chainable `self` method `{setter}`"
        );
        assert!(
            !m.fns.contains(&format!("with_{field}")),
            "{row}: `with_{field}` exists, so its NAMED_SETTERS row goes"
        );
    }
    let probe: Vec<&str> = NAMED_SETTERS.iter().map(|(r, _, _)| *r).collect();
    assert!(named_setter(probe[0], "network_preset").is_some());
    assert!(named_setter(probe[0], "key_id").is_none());
    assert!(named_setter("probe.rs:Half", "network_preset").is_none());
}

fn probe(text: &str) -> (Vec<Found>, Vec<String>) {
    let tokens = arch_support::scan_tokens_with_attributes(text);
    scan("probe.rs", &tokens)
}

/// The scanner's reading on sample texts: each form and each refusal.
#[test]
fn the_scanner_reads_each_form_and_refuses_what_it_cannot_read_843d8a() {
    let (found, refused) = probe(
        r#"
        // pub struct InComment { pub a: u8 }
        const S: &str = "pub struct InString { pub a: u8 }";
        /// Doc.
        #[derive(Clone)] // a trailing comment
        #[non_exhaustive]
        pub struct Attributed { pub a: u8, #[serde(skip)] pub b: Vec<u8> }
        pub struct Plain { pub a: u8 }
        pub struct Mixed { pub a: u8, pub(crate) b: u8 }
        pub(crate) struct Crate { pub a: u8 }
        pub struct Generic<W: Clone, T> where T: Copy { pub w: W, pub t: fn(&T) -> T }
        pub struct Tuple<F>(pub F);
        pub struct Unit;
        pub struct Empty {}
        #[cfg(test)]
        pub struct Gated { pub a: u8 }
        macro_rules! m { ($name:ident) => { pub struct $name { pub a: u8 } } }
        key_args! { pub struct Keyed { pub a: bool = false, } }
        "#,
    );
    assert!(refused.is_empty(), "{refused:?}");
    let read: Vec<String> = found
        .iter()
        .map(|f| {
            format!(
                "{} {} {} {} {} {}",
                f.name,
                f.all_public(),
                f.attributed,
                f.generic,
                f.body,
                f.fields.len()
            )
        })
        .collect();
    assert_eq!(
        read,
        [
            "Attributed true true false { 2",
            "Plain true false false { 1",
            "Mixed false false false { 2",
            "Generic true false true { 2",
            "Tuple true false true ( 1",
            "Empty false false false { 0",
            "Keyed true false false { 4",
        ]
    );
    assert!(found
        .iter()
        .find(|f| f.name == "Keyed")
        .is_some_and(|f| f.key_args));

    // Another spelling of the attribute is no attribute here (the pins'
    // machine refuses the spelling), so the struct needs a row.
    for text in [
        "#[cfg_attr(feature = \"x\", non_exhaustive)]\npub struct A { pub a: u8 }",
        "#[non_exhaustive, doc = \"x\"]\npub struct B { pub a: u8 }",
    ] {
        let (found, refused) = probe(text);
        assert!(refused.is_empty(), "{text}: {refused:?}");
        assert!(
            found.len() == 1 && !found[0].attributed,
            "{text}: {found:?}"
        );
    }
    let text = "other! { pub struct C { pub a: u8 } }";
    let (_, refused) = probe(text);
    assert_eq!(refused.len(), 1, "{text}: {refused:?}");
    assert!(
        refused[0].contains("inside `other!`, which this scan cannot read"),
        "{text}: {refused:?}"
    );
}

/// The rule's refusals on sample texts: an unlisted struct, a row naming
/// none, a row on an attributed struct, a field without a setter, a stale
/// ASSIGNED row, a Record without its reference line.
#[test]
fn the_rule_refuses_each_case_on_a_probe_843d8a() {
    let text = r#"
        pub struct Planted { pub a: u8 }
        #[non_exhaustive]
        pub struct Open { pub a: u8, pub b: u8 }
        impl Open { pub fn new(a: u8) -> Self { Self { a, b: 0 } } pub fn with_b(mut self, b: u8) -> Self { self.b = b; self } }
        #[non_exhaustive]
        pub struct Half { pub a: u8, pub b: u8 }
        impl Half { pub fn new(a: u8) -> Self { Self { a, b: 0 } } }
        pub struct Listed { pub a: u8 }
    "#;
    let tokens = arch_support::scan_tokens_with_attributes(text);
    let (found, refused) = scan("probe.rs", &tokens);
    let impls = methods("probe.rs", &tokens);
    let clean = errors(
        &found,
        &refused,
        &impls,
        &[
            ("probe.rs:Planted", Class::Unruled, "a probe"),
            (
                "probe.rs:Listed",
                Class::Record,
                "`L`, `packages/sdk/src/L.ts:1` at `edf6e03`",
            ),
        ],
        &[("probe.rs:Half", "a probe")],
    );
    assert!(clean.is_empty(), "{clean:?}");
    type Case<'a> = (&'a [Row<'a>], &'a [(&'a str, &'a str)], &'a str);
    let cases: [Case<'_>; 6] = [
        (
            &[("probe.rs:Listed", Class::Unruled, "a probe")],
            &[("probe.rs:Half", "a probe")],
            "probe.rs:Planted (line 2): every field is `pub` and it has no #[non_exhaustive]",
        ),
        (
            &[
                ("probe.rs:Planted", Class::Unruled, "a probe"),
                ("probe.rs:Listed", Class::Unruled, "a probe"),
                ("probe.rs:Gone", Class::Unruled, "a probe"),
            ],
            &[("probe.rs:Half", "a probe")],
            "probe.rs:Gone: the row names no all-public struct",
        ),
        (
            &[
                ("probe.rs:Planted", Class::Unruled, "a probe"),
                ("probe.rs:Listed", Class::Unruled, "a probe"),
                ("probe.rs:Open", Class::Unruled, "a probe"),
            ],
            &[("probe.rs:Half", "a probe")],
            "probe.rs:Open: attributed and still a row",
        ),
        (
            &[
                ("probe.rs:Planted", Class::Unruled, "a probe"),
                ("probe.rs:Listed", Class::Unruled, "a probe"),
            ],
            &[],
            "probe.rs:Half: `pub` fields [\"b\"] have no `with_<field>`",
        ),
        (
            &[
                ("probe.rs:Planted", Class::Unruled, "a probe"),
                ("probe.rs:Listed", Class::Unruled, "a probe"),
            ],
            &[("probe.rs:Half", "a probe"), ("probe.rs:Open", "a probe")],
            "probe.rs:Open: every field has a setter: remove its ASSIGNED row",
        ),
        (
            &[
                ("probe.rs:Planted", Class::Unruled, "a probe"),
                ("probe.rs:Listed", Class::Record, "it looks like one"),
            ],
            &[("probe.rs:Half", "a probe")],
            "probe.rs:Listed: a Record's reason is its reference record's `path:line`",
        ),
    ];
    for (rows, assigned, words) in cases {
        let got = errors(&found, &refused, &impls, rows, assigned);
        assert_eq!(got.len(), 1, "{words}: {got:?}");
        assert!(got[0].starts_with(words), "{words}: {got:?}");
    }
}

// ---------------------------------------------------------------------------
// #843d9 (#843's row 9): every `pub enum` is open or closed with
// its reason.
// ---------------------------------------------------------------------------

/// A `pub enum` the scan found: `file:Name`, its line, whether it carries
/// `#[non_exhaustive]`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct FoundEnum {
    key: String,
    line: usize,
    attributed: bool,
}

/// One file's `pub enum`s, and its refusals (`path:line: reason`). An enum
/// defined inside `non_exhaustive_enum!` is read as written there; a
/// `macro_rules!` body's `$vis enum $name` is no declaration; a `pub enum`
/// inside any other macro invocation is refused.
fn scan_enums(path: &str, tokens: &[Token<'_>]) -> (Vec<FoundEnum>, Vec<String>) {
    let mut found = Vec::new();
    let mut refused = Vec::new();
    let mut macros: Vec<(usize, usize, &str)> = Vec::new();
    for i in 0..tokens.len().saturating_sub(2) {
        let t = tokens[i].text;
        if t.starts_with(|c: char| c.is_alphabetic() || c == '_')
            && !tokens[i].literal
            && tokens[i + 1].text == "!"
            && matches!(tokens[i + 2].text, "(" | "[" | "{")
        {
            macros.push((i + 2, after(tokens, i + 2), t));
        }
    }
    for at in 1..tokens.len() {
        if tokens[at].text != "enum" || tokens[at].literal || tokens[at - 1].text != "pub" {
            continue;
        }
        let line = tokens[at].line;
        let Some(name) = tokens
            .get(at + 1)
            .filter(|t| t.text.starts_with(|c: char| c.is_alphabetic() || c == '_'))
        else {
            continue;
        };
        // The innermost invocation holding the declaration.
        let inside = macros
            .iter()
            .filter(|(s, e, _)| *s < at && at < *e)
            .max_by_key(|(s, _, _)| *s)
            .map(|(_, _, n)| *n);
        match inside {
            None | Some("non_exhaustive_enum") => {}
            Some("macro_rules") => continue,
            Some(other) => {
                refused.push(format!(
                    "{path}:{line}: `pub enum {}` inside `{other}!`, which this scan cannot read",
                    name.text
                ));
                continue;
            }
        }
        let attributed = attributes_before(tokens, at - 1)
            .iter()
            .any(|attribute| non_exhaustive(attribute));
        found.push(FoundEnum {
            key: format!("{path}:{}", name.text),
            line,
            attributed,
        });
    }
    (found, refused)
}

/// The rows of [`CLOSED_ENUMS`] whose reason opens `closed: `: a row joins
/// by a recorded decision alone.
const CLOSED_LEN: usize = 15;
/// The rows whose reason opens `held for row 4: `: only lowered, as row 4
/// rules each.
const HELD_LEN: usize = 5;

/// `file:Name` and the reason: every `pub enum` under `src/` without
/// `#[non_exhaustive]` (the decision of 2026-11-12 on three design reads,
/// recorded on #843). A closed enum costs a major version at its next variant, an open
/// one a wildcard arm per outside match: one is closed only where its set is
/// fixed by what the thing is, or where a caller's exhaustive match is the
/// safety property. A reason opens `closed: ` or `held for row 4: `.
const CLOSED_ENUMS: &[(&str, &str)] = &[
    ("src/compat/bip39/mnemonic.rs:WordCount", "closed: BIP-39's five sizes"),
    ("src/script/evaluation_error.rs:ExecutionContext", "closed: a spend runs two scripts"),
    ("src/script/input_flags.rs:Word", "closed: the node's two flag words"),
    ("src/script/template.rs:SignOutputs", "closed: the three base hash types"),
    ("src/script/templates/pushdrop.rs:LockPosition", "closed: before or after"),
    ("src/transaction/beef_stream.rs:Node", "closed: a BUMP leaf is a hash or a duplicate flag"),
    ("src/transaction/beef_stream.rs:Element", "closed: every outside match is exhaustive at a BEEF door, where a wildcard arm could only skip an entry"),
    ("src/transaction/beef_stream.rs:Step", "closed: what one decoder call came to, handled by a driver loop"),
    ("src/transaction/beef_stream.rs:Progress", "closed: what one decoder call came to, handled by a driver loop"),
    ("src/transaction/beef_stream.rs:Timed", "closed: what one decoder call came to, handled by a driver loop"),
    ("src/transaction/beef_tx.rs:TxDataFormat", "closed: the frame's format byte, `transaction/BeefConstants.ts:13-15` at `edf6e03`; a wildcard arm at a BEEF door could only skip an entry"),
    ("src/transaction/broadcaster.rs:BroadcastStatus", "closed: success or error"),
    ("src/wallet/types.rs:SecurityLevel", "closed: `SecurityLevel = 0 | 1 | 2`, `wallet/Wallet.interfaces.ts:225` at `edf6e03`; permission code matches it, and a wildcard arm would choose"),
    ("src/wallet/types.rs:Counterparty", "closed: permission code matches it, and a wildcard arm would choose"),
    ("src/wallet/types.rs:KeyringRevealer", "closed: the certifier or a key"),
    ("src/compat/bip32.rs:Network", "held for row 4: #843's row 4 decides it; declared beside `wallet::Network` on purpose (#843): this one selects an extended key's version bytes under `compat`, which does not depend on `wallet`, and go-sdk keeps the two apart (`primitives/ec/privatekey.go:28`, `wallet/interfaces.go:641` at `2ca481c`)"),
    ("src/wallet/types.rs:Network", "held for row 4: #843's row 4 decides it; declared beside `compat::bip32::Network` on purpose (#843): this one is the reference's `WalletNetwork`, a wallet's `getNetwork` answer, and `compat` does not depend on `wallet`"),
    ("src/identity/types.rs:BroadcastResult", "held for row 4: #843's row 4 decides it"),
    ("src/overlay/types.rs:Protocol", "held for row 4: #843's row 4 decides it; declared beside `wallet::Protocol` on purpose (#843): this one is the reference's `OverlayDiscoveryProtocol`, `'SHIP' | 'SLAP'`, that one its `WalletProtocol` pair, and go-sdk keeps the two apart by package (`overlay/overlay.go:15`, `wallet/wallet.go:26` at `2ca481c`)"),
    ("src/wallet/types.rs:QueryMode", "held for row 4: #843's row 4 decides it"),
];

/// The rule's refusals: the scan's, an enum with neither the attribute nor
/// a row, a row naming no enum or an attributed one, a row twice, a reason
/// of neither opening.
fn enum_errors(found: &[FoundEnum], refused: &[String], rows: &[(&str, &str)]) -> Vec<String> {
    let mut errors: Vec<String> = refused.to_vec();
    let keys: BTreeSet<&str> = rows.iter().map(|(key, _)| *key).collect();
    if keys.len() != rows.len() {
        errors.push("CLOSED_ENUMS names a row twice".into());
    }
    for item in found {
        match (item.attributed, keys.contains(item.key.as_str())) {
            (false, false) => errors.push(format!(
                "{}: a `pub enum` (line {}) with neither `#[non_exhaustive]` nor a row of CLOSED_ENUMS: open it in `non_exhaustive_enum!`, or a recorded decision closes it",
                item.key, item.line
            )),
            (true, true) => errors.push(format!(
                "{}: attributed and still a row of CLOSED_ENUMS",
                item.key
            )),
            _ => {}
        }
    }
    for (key, reason) in rows {
        if !found.iter().any(|item| item.key == *key) {
            errors.push(format!(
                "{key}: a row of CLOSED_ENUMS that names no `pub enum`"
            ));
        }
        if !reason.starts_with("closed: ") && !reason.starts_with("held for row 4: ") {
            errors.push(format!(
                "{key}: a reason opens `closed: ` or `held for row 4: ` (found `{reason}`)"
            ));
        }
    }
    errors
}

/// Every `pub enum` under `src/`, test files aside, and the scan's refusals.
fn crate_enums() -> (Vec<FoundEnum>, Vec<String>) {
    let mut found = Vec::new();
    let mut refused = Vec::new();
    for source in arch_support::sources() {
        if is_test_file(&source.path) {
            continue;
        }
        let tokens = source.tokens_with_attributes();
        let (f, r) = scan_enums(&source.path, &tokens);
        found.extend(f);
        refused.extend(r);
    }
    (found, refused)
}

#[test]
fn every_pub_enum_is_open_or_closed_with_its_reason_843d9() {
    let (found, refused) = crate_enums();
    let errors = enum_errors(&found, &refused, CLOSED_ENUMS);
    assert!(errors.is_empty(), "{}", errors.join("\n"));
    let count = |opening: &str| {
        CLOSED_ENUMS
            .iter()
            .filter(|(_, reason)| reason.starts_with(opening))
            .count()
    };
    assert_eq!(
        count("closed: "),
        CLOSED_LEN,
        "a closed row joins by a recorded decision alone; move CLOSED_LEN with it"
    );
    assert_eq!(
        count("held for row 4: "),
        HELD_LEN,
        "the held rows take no new one; lower HELD_LEN as row 4 rules each"
    );
    let attributed = found.iter().filter(|item| item.attributed).count();
    assert_eq!(found.len(), attributed + CLOSED_ENUMS.len());
    println!(
        "{} `pub enum`s: {attributed} attributed, {} closed, {} held for row 4",
        found.len(),
        count("closed: "),
        count("held for row 4: ")
    );
}

/// The enum scan and the rule on sample texts: each form and each refusal.
#[test]
fn the_enum_rule_refuses_each_case_on_a_probe_843d9() {
    let tokens = arch_support::scan_tokens_with_attributes(
        r#"
        // pub enum InComment { A }
        const S: &str = "pub enum InString { A }";
        /// Doc.
        #[derive(Clone)]
        #[non_exhaustive]
        pub enum Open { A }
        crate::util::non_exhaustive::non_exhaustive_enum! {
            path = bsv_rs::probe::Pinned;
        /// Doc.
        #[derive(Debug)]
        #[non_exhaustive]
        pub enum Pinned { A, B(u8) }
        }
        pub enum Closed { A }
        pub enum Planted { A }
        #[cfg_attr(feature = "x", non_exhaustive)]
        pub enum Conditional { A }
        pub(crate) enum Private { A }
        enum Bare { A }
        macro_rules! make { ($vis:vis enum $name:ident) => { $vis enum $name { A } }; }
        other_macro! { pub enum Hidden { A } }
        "#,
    );
    let (found, refused) = scan_enums("probe.rs", &tokens);
    let read: Vec<(&str, bool)> = found
        .iter()
        .map(|item| (item.key.as_str(), item.attributed))
        .collect();
    assert_eq!(
        read,
        [
            ("probe.rs:Open", true),
            ("probe.rs:Pinned", true),
            ("probe.rs:Closed", false),
            ("probe.rs:Planted", false),
            ("probe.rs:Conditional", false),
        ]
    );
    assert_eq!(refused.len(), 1, "{refused:?}");
    assert!(
        refused[0]
            .ends_with("`pub enum Hidden` inside `other_macro!`, which this scan cannot read"),
        "{refused:?}"
    );
    let kept = [
        ("probe.rs:Closed", "closed: a probe"),
        ("probe.rs:Planted", "held for row 4: a probe"),
        ("probe.rs:Conditional", "closed: a probe"),
    ];
    assert_eq!(enum_errors(&found, &[], &kept), Vec::<String>::new());
    let cases: [(&[(&str, &str)], &str); 5] = [
        (
            &[kept[0], kept[2]],
            "probe.rs:Planted: a `pub enum` (line 16) with neither `#[non_exhaustive]` nor a row",
        ),
        (
            &[
                kept[0],
                kept[1],
                kept[2],
                ("probe.rs:Open", "closed: a probe"),
            ],
            "probe.rs:Open: attributed and still a row of CLOSED_ENUMS",
        ),
        (
            &[
                kept[0],
                kept[1],
                kept[2],
                ("probe.rs:Gone", "closed: a probe"),
            ],
            "probe.rs:Gone: a row of CLOSED_ENUMS that names no `pub enum`",
        ),
        (
            &[
                kept[0],
                kept[1],
                ("probe.rs:Conditional", "no pin yet: a probe"),
            ],
            "probe.rs:Conditional: a reason opens `closed: ` or `held for row 4: `",
        ),
        (
            &[kept[0], kept[1], kept[2], kept[0]],
            "CLOSED_ENUMS names a row twice",
        ),
    ];
    for (rows, words) in cases {
        let got = enum_errors(&found, &[], rows);
        assert_eq!(got.len(), 1, "{words}: {got:?}");
        assert!(got[0].starts_with(words), "{words}: {got:?}");
    }
}

/// The receiver rule on sample texts (#843's setter rule): a `with_<field>`
/// that takes no `self` is a constructor and refused as the field's only
/// setter, by name and place; `self`, `mut self` returning `Self` and `&mut
/// self` returning `&mut Self` are setters; `self` returning another type,
/// a `&self` receiver and a named setter without `self` are not.
#[test]
fn a_setter_is_a_chainable_self_method_the_receiver_read_843() {
    let text = r#"
        #[non_exhaustive]
        pub struct Cfg { pub a: u8, pub b: u8, pub c: u8, pub d: u8, pub e: u8, pub f: u8 }
        impl Cfg {
            pub fn with_a(a: u8) -> Self { Self { a, ..Default::default() } }
            pub fn with_b(mut self, b: u8) -> Self { self.b = b; self }
            pub fn with_c<'x>(&'x mut self, c: u8) -> &'x mut Self { self.c = c; self }
            pub fn with_d(self, d: u8) -> Option<Self> { None }
            pub fn with_e(&self, e: u8) -> Self { todo!() }
            pub fn with_f(self) -> Self where Self: Sized { self }
        }
    "#;
    let tokens = arch_support::scan_tokens_with_attributes(text);
    let (found, refused) = scan("probe.rs", &tokens);
    let impls = methods("probe.rs", &tokens);
    let m = &impls["Cfg"];
    assert_eq!(
        m.setters.iter().map(String::as_str).collect::<Vec<_>>(),
        ["with_b", "with_c", "with_f"],
        "the chainable setters"
    );
    let got = errors(&found, &refused, &impls, &[], &[]);
    assert_eq!(
        got,
        [
            "probe.rs:Cfg: `with_a` (probe.rs:5) is the only setter of `a` and is no \
             chainable `self` method returning `Self` (#843's setter rule)",
            "probe.rs:Cfg: `with_d` (probe.rs:8) is the only setter of `d` and is no \
             chainable `self` method returning `Self` (#843's setter rule)",
            "probe.rs:Cfg: `with_e` (probe.rs:9) is the only setter of `e` and is no \
             chainable `self` method returning `Self` (#843's setter rule)",
        ],
    );
}
