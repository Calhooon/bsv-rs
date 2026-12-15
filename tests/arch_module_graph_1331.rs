//! The module graph agrees with the order the root guide states (#1331).
//!
//! The root `CLAUDE.md` gives the library's modules in dependency order:
//! `primitives`, then `script` and `block`, then `transaction`, then `wallet`,
//! then `messages`, `auth` and `overlay`, then `storage`, `registry`, `kvstore`
//! and `identity`; `compat` and `totp` stand on `primitives`; `error` and
//! `util` lie below every module. This test reads every path into the crate
//! under `src/` (a `crate::` path, its `{ .. }` group, `$crate::` in a macro, a
//! name the root re-exports, read as the module it comes from, and a
//! `super::` chain whose head names another top-level module) and fails, naming the file
//! and the line, on a use of a module the order puts beside or above the
//! using module. The crate-private helpers are read the same way, held to
//! the uses their reasons give, and an inner module that bears a top-level
//! module's name, which would hide a `super::` chain to it, is a row of
//! `SHADOWS` with its reason. A use against the order that stands is a row of `ROWS`,
//! with its reason; a row no use matches fails too, so a row dies with its
//! use.
//!
//! The read is lexical (`tests/arch_support`): comments and literals are not
//! code, an item under `cfg(test)` is skipped, and every feature is on (an
//! item under a `feature` cfg is read, so the graph is the one `full` builds).
//! A unit-test file (named as `tests/arch_src_files_declared_1187.rs` names
//! one) is test code and is not read. What it cannot see: a path written by a
//! macro defined in another file, and a `use` of a glob that a re-export
//! carries further; a root name it does not know fails, never passes.
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

mod arch_support;

use arch_support::rules;

use arch_support::{Source, Token};
use std::collections::{BTreeMap, BTreeSet};

/// Each module of the library with the modules it may use, as the root guide
/// orders them. A module may use the modules listed for it and nothing else
/// of the crate; `error` and `util` are open to every module (they are not
/// listed) and are read for their own uses like the others.
const ORDER: &[(&str, &[&str])] = &[
    ("error", &[]),
    ("util", &[]),
    ("primitives", &[]),
    ("script", &["primitives"]),
    ("block", &["primitives"]),
    ("compat", &["primitives"]),
    ("totp", &["primitives"]),
    ("transaction", &["primitives", "script", "block"]),
    ("wallet", &["primitives", "script", "block", "transaction"]),
    (
        "messages",
        &["primitives", "script", "block", "transaction", "wallet"],
    ),
    (
        "auth",
        &["primitives", "script", "block", "transaction", "wallet"],
    ),
    (
        "overlay",
        &["primitives", "script", "block", "transaction", "wallet"],
    ),
    (
        "storage",
        &[
            "primitives",
            "script",
            "block",
            "transaction",
            "wallet",
            "messages",
            "auth",
            "overlay",
        ],
    ),
    (
        "registry",
        &[
            "primitives",
            "script",
            "block",
            "transaction",
            "wallet",
            "messages",
            "auth",
            "overlay",
        ],
    ),
    (
        "kvstore",
        &[
            "primitives",
            "script",
            "block",
            "transaction",
            "wallet",
            "messages",
            "auth",
            "overlay",
        ],
    ),
    (
        "identity",
        &[
            "primitives",
            "script",
            "block",
            "transaction",
            "wallet",
            "messages",
            "auth",
            "overlay",
        ],
    ),
];

/// The crate-private modules beside the library's, each with its reason:
/// `send_rule` may use every module and no module uses it; the other two
/// are in `OPEN`, so every module may use them, and use only the modules of
/// `OPEN`.
const HELPERS: &[(&str, &str)] = &[
    (
        "send_rule",
        "the compiler's witnesses of the Send rule: one line for each public async door of every module, so it names them all",
    ),
    (
        "outward_client",
        "the outward-request client of the `http` feature, which the transport doors of several modules share",
    ),
    (
        "public_address",
        "the reference's public-address table, shared by the storage host check and the outward client",
    ),
];

/// The modules every module may use.
const OPEN: &[&str] = &["error", "util", "outward_client", "public_address"];

/// The inner modules that bear another top-level module's name, each of
/// which hides a `super::` chain to that name from the top-level module that
/// declares it: `(top, name, reason)`. A new one fails until it is a row here.
const SHADOWS: &[(&str, &str, &str)] = &[
    (
        "identity",
        "auth",
        "the contacts manager's own module of the contact token's authentication, inside `identity::contacts`",
    ),
    (
        "wallet",
        "identity",
        "the HTTP JSON result reader's identity search and date predicates, which bind listed certificates to their request, inside `wallet::substrates::result_values`",
    ),
];

/// The uses against the order that stand: `(file, line text, ceiling,
/// reason)`. The line text is the source line as written, trimmed.
const ROWS: &[(&str, &str, usize, &str)] = &[
    (
        "src/block/merkle.rs",
        "pub fn block_merkle_root(txs: &[crate::transaction::Transaction]) -> MerkleRoot {",
        1,
        "the block's merkle root over its transactions, a door that stands under the `transaction` feature",
    ),
    (
        "src/block/merkle.rs",
        ".map(crate::transaction::Transaction::hash)",
        1,
        "the block's merkle root hashes each transaction by its own method, inside the door that stands under the `transaction` feature",
    ),
    ("src/error.rs", "ScriptResourceLimit(crate::script::ScriptResourceLimit),", 1, "the one `Error` enum carries the typed payload of the module whose refusal it unifies, under that module's feature"),
    ("src/error.rs", "limit: crate::script::ScriptResourceLimit,", 1, "the one `Error` enum carries the typed payload of the module whose refusal it unifies, under that module's feature"),
    ("src/error.rs", "WalletReviewActions(Box<crate::wallet::ReviewActionsRefusal>),", 1, "the one `Error` enum carries the typed payload of the module whose refusal it unifies, under that module's feature"),
    ("src/error.rs", "txid: Box<crate::transaction::Txid>,", 1, "the one `Error` enum carries the typed payload of the module whose refusal it unifies, under that module's feature"),
    ("src/error.rs", "HeaderRefused(crate::transaction::HeaderRefusal),", 1, "the one `Error` enum carries the typed payload of the module whose refusal it unifies, under that module's feature"),
    ("src/error.rs", "cause: crate::script::NotJudgedCause,", 1, "the one `Error` enum carries the typed payload of the module whose refusal it unifies, under that module's feature"),
    ("src/error/unresolved_payment.rs", "use crate::transaction::Txid;", 1, "the one `Error` enum carries the typed payload of the module whose refusal it unifies, under that module's feature"),
    ("src/error/wallet_fault.rs", "pub txid: Option<crate::transaction::Txid>,", 1, "the one `Error` enum carries the typed payload of the module whose refusal it unifies, under that module's feature"),
    ("src/error/wallet_fault.rs", "pub fn with_txid(mut self, txid: crate::transaction::Txid) -> Self {", 1, "the one `Error` enum carries the typed payload of the module whose refusal it unifies, under that module's feature"),
    (
        "src/script/input_flags.rs",
        "use crate::block::ChainParams;",
        1,
        "an input's flag word comes from the chain's activation heights; the module stands under the `block` feature",
    ),
    (
        "src/script/not_judged.rs",
        "use crate::block::ActivationHeightsError;",
        1,
        "a refusal to judge an input names the chain parameters' own error; the module stands under the `block` feature",
    ),
    (
        "src/script/templates/pushdrop_wallet.rs",
        "use crate::wallet::{",
        1,
        "the reference's PushDrop template asks a wallet for its key and signature (`PushDrop.ts:130-202`); the module stands under the `wallet` feature",
    ),
    (
        "src/script/templates/pushdrop_wallet_unlock.rs",
        "use crate::wallet::{Counterparty, Protocol, WalletInterface};",
        1,
        "the reference's PushDrop unlock asks a wallet for its signature (`PushDrop.ts:205-262`); the module stands under the `wallet` feature",
    ),
    (
        "src/script/templates/pushdrop_wallet_unlock.rs",
        "let script = crate::wallet::pushdrop::sign(",
        1,
        "the reference's PushDrop unlock asks a wallet for its signature (`PushDrop.ts:205-262`); the module stands under the `wallet` feature",
    ),
    (
        "src/util/idle_gap.rs",
        "crate::transaction::broadcasters::transport_fault::retry_after(response.headers())",
        1,
        "the idle-gap exchange reads a `Retry-After` header by the one reading the transport-fault class keeps",
    ),
];

/// A use of one module by another, where it stands.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Use {
    file: String,
    line: usize,
    from: String,
    to: String,
}

/// A unit-test file, by the name `tests/arch_src_files_declared_1187.rs` reads
/// as one.
fn is_test_file(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    let stem = name.trim_end_matches(".rs");
    stem == "tests"
        || stem.ends_with("_tests")
        || stem.starts_with("tests_")
        || stem.contains("_tests_")
        || path
            .split('/')
            .rev()
            .skip(1)
            .any(|dir| dir.ends_with("_tests"))
}

/// The module path of a file under `src/` (`src/a/b/mod.rs` is `[a, b]`,
/// `src/a/b.rs` is `[a, b]`, `src/lib.rs` is `[]`).
fn module_path(path: &str) -> Vec<String> {
    let rest = path.trim_start_matches("src/").trim_end_matches(".rs");
    let mut parts: Vec<String> = rest.split('/').map(str::to_owned).collect();
    if parts
        .last()
        .is_some_and(|last| last == "mod" || last == "lib")
    {
        parts.pop();
    }
    parts
}

/// The names the crate root holds: each module, and each name `lib.rs`
/// re-exports, read as the module it comes from.
fn root_names(lib: &Source) -> BTreeMap<String, String> {
    let mut names = BTreeMap::new();
    let tokens = lib.tokens();
    let mut i = 0;
    while i < tokens.len() {
        if tokens[i].text == "mod" {
            if let Some(name) = tokens.get(i + 1) {
                names.insert(name.text.to_owned(), name.text.to_owned());
            }
        }
        if tokens[i].text == "use"
            && tokens.get(i + 2).is_some_and(|t| t.text == "::")
            && !matches!(tokens[i + 1].text, "crate" | "self" | "super")
        {
            let module = tokens[i + 1].text.to_owned();
            let end = (i..tokens.len())
                .find(|&k| tokens[k].text == ";")
                .expect("a use ends");
            let body = &tokens[i + 3..end];
            for name in leaf_names(body) {
                names.insert(name, module.clone());
            }
            i = end;
        }
        i += 1;
    }
    names
}

/// The names a `use` tree brings in: the last segment of each leaf, or its
/// alias (`a::{b, c as d}` brings `b` and `d`).
fn leaf_names(tree: &[Token<'_>]) -> Vec<String> {
    let mut out = Vec::new();
    let mut last: Option<&str> = None;
    let mut i = 0;
    while i < tree.len() {
        match tree[i].text {
            "{" | "}" | "," => {
                if let Some(name) = last.take() {
                    out.push(name.to_owned());
                }
            }
            "as" => {
                last = tree.get(i + 1).map(|t| t.text);
                i += 1;
            }
            "::" => last = None,
            text => last = Some(text),
        }
        i += 1;
    }
    if let Some(name) = last {
        out.push(name.to_owned());
    }
    out
}

/// The heads of the paths that start at `tokens[at]` (the token after
/// `crate ::`): one name, or each top-level name of a `{ .. }` group.
fn heads<'a>(tokens: &[Token<'a>], at: usize) -> Vec<Token<'a>> {
    let Some(first) = tokens.get(at) else {
        return Vec::new();
    };
    if first.text != "{" {
        return vec![*first];
    }
    let end = arch_support::group_end(tokens, at);
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut expect = true;
    for token in &tokens[at + 1..end.saturating_sub(1)] {
        match token.text {
            "{" | "(" | "[" => depth += 1,
            "}" | ")" | "]" => depth -= 1,
            "," if depth == 0 => {
                expect = true;
                continue;
            }
            _ => {}
        }
        if expect && depth == 0 && token.text != "::" {
            out.push(*token);
        }
        expect = false;
    }
    out
}

/// Every use of a top-level module that a file's tokens name.
fn uses_in(
    path: &str,
    tokens: &[Token<'_>],
    roots: &BTreeMap<String, String>,
    tops: &BTreeSet<String>,
    inner: &BTreeSet<String>,
) -> Vec<Use> {
    let module = module_path(path);
    let Some(from) = module.first().cloned() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let push = |head: Token<'_>, out: &mut Vec<Use>| {
        let to = roots.get(head.text).cloned().unwrap_or_else(|| {
            panic!(
                "{path}:{}: `crate::{}` names a root item this test does not know; add the module or the re-export to `lib.rs`'s reading",
                head.line, head.text
            )
        });
        out.push(Use {
            file: path.to_owned(),
            line: head.line,
            from: from.clone(),
            to,
        });
    };
    for i in 0..tokens.len() {
        let text = tokens[i].text;
        let crate_path = (text == "crate" || text == "$crate")
            && tokens.get(i + 1).is_some_and(|t| t.text == "::")
            && !(i > 0 && tokens[i - 1].text == "::");
        let crate_path = crate_path
            || (text == "crate"
                && i > 0
                && tokens[i - 1].text == "$"
                && tokens.get(i + 1).is_some_and(|t| t.text == "::"));
        if crate_path {
            for head in heads(tokens, i + 2) {
                if head.text == "self" || head.text == "*" {
                    continue;
                }
                push(head, &mut out);
            }
            continue;
        }
        // A `super ::` chain from the start of a path whose head names a
        // top-level module the using module does not also declare inside
        // itself. A file loaded by `#[path]` sits at a depth its folder does
        // not give, so the chain is read by its head, not counted.
        if text == "super" && !(i > 0 && tokens[i - 1].text == "::") {
            let mut k = i;
            while tokens.get(k).is_some_and(|t| t.text == "super")
                && tokens.get(k + 1).is_some_and(|t| t.text == "::")
            {
                k += 2;
            }
            if k == i {
                continue;
            }
            for head in heads(tokens, k) {
                if head.text != from && tops.contains(head.text) && !inner.contains(head.text) {
                    push(head, &mut out);
                }
            }
        }
    }
    out
}

/// Every module the order and the helpers know.
fn known() -> BTreeSet<&'static str> {
    ORDER
        .iter()
        .map(|(name, _)| *name)
        .chain(HELPERS.iter().map(|(name, _)| *name))
        .collect()
}

/// Whether the order lets `from` use `to`.
fn allowed(from: &str, to: &str) -> bool {
    if from == to || OPEN.contains(&to) || from == "send_rule" {
        return true;
    }
    ORDER
        .iter()
        .find(|(name, _)| *name == from)
        .is_some_and(|(_, below)| below.contains(&to))
}

/// The refusals of a set of uses against the order and the rows.
fn refusals(sources: &[Source], uses: &[Use], rows: &[(&str, &str, usize, &str)]) -> Vec<String> {
    let line_of = |file: &str, line: usize| -> String {
        sources
            .iter()
            .find(|s| s.path == file)
            .map(|s| s.line(line).to_owned())
            .unwrap_or_default()
    };
    let against: Vec<(String, usize, String)> = uses
        .iter()
        .filter(|u| !allowed(&u.from, &u.to))
        .map(|u| (u.file.clone(), u.line, line_of(&u.file, u.line)))
        .collect();
    let allowed_rows: Vec<(&str, &str, usize)> =
        rows.iter().map(|(f, t, c, _)| (*f, *t, *c)).collect();
    let mut errors = arch_support::site_errors(
        "a use of a module the root guide's order puts beside or above this one",
        &against,
        &allowed_rows,
    );
    for (u, (file, line, _)) in uses
        .iter()
        .filter(|u| !allowed(&u.from, &u.to))
        .zip(&against)
    {
        for e in &mut errors {
            if e.starts_with(&format!("{file}:{line}:")) && !e.contains(" uses ") {
                e.push_str(&format!(" (`{}` uses `{}`)", u.from, u.to));
            }
        }
    }
    errors
}

/// The names each top-level module declares as a module of its own
/// (`transaction::transaction`, `identity::contacts::auth`), each with the
/// file and line of its declaration.
fn inner_modules(sources: &[Source]) -> BTreeMap<String, BTreeMap<String, (String, usize)>> {
    let mut inner: BTreeMap<String, BTreeMap<String, (String, usize)>> = BTreeMap::new();
    for source in sources {
        let Some(top) = module_path(&source.path).first().cloned() else {
            continue;
        };
        let tokens = source.raw_tokens();
        for w in tokens.windows(2) {
            if w[0].text == "mod" {
                inner
                    .entry(top.clone())
                    .or_default()
                    .entry(w[1].text.to_owned())
                    .or_insert_with(|| (source.path.clone(), w[0].line));
            }
        }
    }
    inner
}

/// The refusals of the inner modules that bear another top-level module's
/// name against `shadows`: each such module not a row, and each row that
/// matches no such module. `send_rule` may use every module, so its inner
/// modules hide nothing the order would refuse.
fn shadow_errors(sources: &[Source], shadows: &[(&str, &str, &str)]) -> Vec<String> {
    let lib = sources
        .iter()
        .find(|s| s.path == "src/lib.rs")
        .expect("src/lib.rs");
    let tops: BTreeSet<String> = root_names(lib)
        .into_iter()
        .filter(|(name, module)| name == module)
        .map(|(name, _)| name)
        .collect();
    let mut errors = Vec::new();
    let mut found = BTreeSet::new();
    for (top, names) in inner_modules(sources) {
        if top == "send_rule" {
            continue;
        }
        for (name, (file, line)) in names {
            if name == top || !tops.contains(&name) {
                continue;
            }
            if shadows.iter().any(|(t, n, _)| *t == top && *n == name) {
                found.insert((top.clone(), name));
                continue;
            }
            errors.push(format!(
                "{file}:{line}: `{top}` declares an inner `mod {name}`, which hides a `super::` chain to the top-level `{name}`; rename it, or give it a row of SHADOWS with its reason"
            ));
        }
    }
    for (top, name, _) in shadows {
        if !found.contains(&((*top).to_owned(), (*name).to_owned())) {
            errors.push(format!(
                "SHADOWS: row `({top}, {name})` matches no inner module; delete the row"
            ));
        }
    }
    errors
}

fn all_uses(sources: &[Source]) -> Vec<Use> {
    let lib = sources
        .iter()
        .find(|s| s.path == "src/lib.rs")
        .expect("src/lib.rs");
    let roots = root_names(lib);
    let tops: BTreeSet<String> = roots
        .iter()
        .filter(|(name, module)| name == module)
        .map(|(name, _)| name.clone())
        .collect();
    let inner: BTreeMap<String, BTreeSet<String>> = inner_modules(sources)
        .into_iter()
        .map(|(top, names)| (top, names.into_keys().collect()))
        .collect();
    let empty = BTreeSet::new();
    let mut uses = Vec::new();
    for source in sources {
        if source.path == "src/lib.rs" || is_test_file(&source.path) {
            continue;
        }
        let top = module_path(&source.path)
            .first()
            .cloned()
            .unwrap_or_default();
        let inner = inner.get(&top).unwrap_or(&empty);
        uses.extend(uses_in(
            &source.path,
            &source.tokens(),
            &roots,
            &tops,
            inner,
        ));
    }
    uses
}

#[test]
fn every_module_uses_only_modules_the_order_puts_below_it_1331() {
    let sources = arch_support::sources();
    let uses = all_uses(&sources);
    let known = known();
    for u in &uses {
        assert!(
            known.contains(u.from.as_str()),
            "{}: module `{}` is in neither the order nor the helpers of this test",
            u.file,
            u.from
        );
        assert!(
            known.contains(u.to.as_str()),
            "{}:{}: module `{}` is in neither the order nor the helpers of this test",
            u.file,
            u.line,
            u.to
        );
    }
    let errors = refusals(&sources, &uses, ROWS);
    assert!(errors.is_empty(), "{}", errors.join("\n"));
}

#[test]
fn every_inner_module_of_a_top_level_name_is_a_row_1331() {
    let errors = shadow_errors(&arch_support::sources(), SHADOWS);
    assert!(errors.is_empty(), "{}", errors.join("\n"));
}

#[test]
fn every_top_level_module_of_lib_is_in_the_order_or_the_helpers_1331() {
    let lib = Source {
        path: "src/lib.rs".to_owned(),
        text: arch_support::read("src/lib.rs"),
    };
    let tokens = lib.raw_tokens();
    let known = known();
    for (i, t) in tokens.iter().enumerate() {
        if t.text == "mod" && tokens.get(i + 2).is_some_and(|n| n.text == ";") {
            let name = tokens[i + 1].text;
            assert!(
                known.contains(name),
                "src/lib.rs:{}: module `{name}` has no place in this test's order; give it one",
                t.line
            );
        }
    }
    for (name, _) in ORDER
        .iter()
        .copied()
        .chain(HELPERS.iter().map(|(n, _)| (*n, &[][..])))
    {
        assert!(
            tokens
                .windows(2)
                .any(|w| w[0].text == "mod" && w[1].text == name),
            "this test's order names `{name}`, which `src/lib.rs` does not declare"
        );
    }
}

#[test]
fn every_row_carries_a_reason_1331() {
    for (file, text, ceiling, reason) in ROWS {
        assert!(*ceiling >= 1, "{file}: `{text}` has a ceiling of 0");
        assert!(reason.len() >= 20, "{file}: `{text}` needs a reason");
    }
    for (name, reason) in HELPERS {
        assert!(reason.len() >= 20, "helper `{name}` needs a reason");
    }
    for (top, name, reason) in SHADOWS {
        assert!(
            reason.len() >= 20,
            "shadow `({top}, {name})` needs a reason"
        );
    }
}

/// Planted faults: a source text with a use against the order fails, and
/// each form of path this test reads is read.
fn planted(path: &str, text: &str) -> Vec<String> {
    let mut sources = vec![
        Source {
            path: "src/lib.rs".to_owned(),
            text: "pub mod error; pub mod primitives; pub mod script; pub mod transaction; pub mod wallet; pub mod auth; pub mod overlay; pub use wallet::{ProtoWallet as Proto, Counterparty}; pub use error::{Error, Result};".to_owned(),
        },
    ];
    sources.push(Source {
        path: path.to_owned(),
        text: text.to_owned(),
    });
    let uses = all_uses(&sources);
    refusals(&sources, &uses, &[])
}

/// Planted faults over a root of the caller's and several files: every
/// refusal the module-graph test makes of them, with no rows.
fn planted_files(lib: &str, files: &[(&str, &str)]) -> Vec<String> {
    let mut sources = vec![Source {
        path: "src/lib.rs".to_owned(),
        text: lib.to_owned(),
    }];
    for (path, text) in files {
        sources.push(Source {
            path: (*path).to_owned(),
            text: (*text).to_owned(),
        });
    }
    let uses = all_uses(&sources);
    let mut errors = refusals(&sources, &uses, &[]);
    errors.extend(shadow_errors(&sources, &[]));
    errors
}

#[test]
fn a_helper_module_is_held_to_the_open_modules_1331() {
    // A helper other than `send_rule` uses only the modules of `OPEN`.
    for path in ["src/outward_client.rs", "src/public_address/a.rs"] {
        let errors = planted(path, "use crate::wallet::ProtoWallet;\n");
        assert_eq!(errors.len(), 1, "{path}: {errors:?}");
        assert!(errors[0].starts_with(&format!("{path}:1:")), "{errors:?}");
    }
    // `send_rule` names every public async door, and a helper may use
    // `error`, `util` and the other helpers.
    let lib = "pub mod error; pub mod util; pub mod wallet; mod send_rule; mod outward_client; mod public_address;";
    for (path, text) in [
        ("src/send_rule/wallet.rs", "use crate::wallet::ProtoWallet;"),
        (
            "src/outward_client.rs",
            "use crate::{error::Error, util::x, public_address::y};",
        ),
    ] {
        let errors = planted_files(lib, &[(path, text)]);
        assert!(errors.is_empty(), "{path}: {text}: {errors:?}");
    }
}

#[test]
fn an_inner_module_of_a_top_level_name_fails_until_it_is_a_row_1331() {
    // `wallet` declares an inner `mod identity`, which hides a `super::`
    // chain from `wallet` to the top-level `identity`: it fails until it is
    // a row of `SHADOWS`.
    let lib = "pub mod error; pub mod wallet; pub mod identity;";
    let errors = planted_files(
        lib,
        &[
            ("src/wallet/a.rs", "mod identity;\n"),
            ("src/wallet/b/c.rs", "use super::super::identity::X;\n"),
        ],
    );
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(errors[0].contains("src/wallet/a.rs:1:"), "{errors:?}");
    // An inner module of the using module's own name hides nothing.
    let errors = planted_files(lib, &[("src/wallet/a.rs", "mod wallet;\n")]);
    assert!(errors.is_empty(), "{errors:?}");
    // A row of `SHADOWS` that matches no inner module fails.
    let sources = vec![Source {
        path: "src/lib.rs".to_owned(),
        text: lib.to_owned(),
    }];
    let errors = shadow_errors(
        &sources,
        &[("wallet", "identity", "a reason long enough to pass")],
    );
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(errors[0].contains("matches no inner module"), "{errors:?}");
}

#[test]
fn a_planted_use_against_the_order_fails_naming_the_file_and_line_1331() {
    let errors = planted(
        "src/transaction/x.rs",
        "fn f() {}\nuse crate::wallet::ProtoWallet;\n",
    );
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(
        errors[0].starts_with("src/transaction/x.rs:2:"),
        "{errors:?}"
    );
    assert!(
        errors[0].contains("`transaction` uses `wallet`"),
        "{errors:?}"
    );
}

#[test]
fn a_planted_use_between_siblings_fails_1331() {
    let errors = planted("src/auth/x.rs", "use crate::overlay::LookupResolver;\n");
    assert_eq!(errors.len(), 1, "{errors:?}");
}

#[test]
fn each_form_of_path_is_read_1331() {
    // A group, a re-export at the root, `$crate`, and `super` to the root.
    for (path, text) in [
        (
            "src/primitives/a.rs",
            "use crate::{error::Error, script::Script};",
        ),
        ("src/primitives/a.rs", "fn f() -> crate::Proto { todo!() }"),
        (
            "src/primitives/a.rs",
            "macro_rules! m { () => { $crate::wallet::X } }",
        ),
        (
            "src/primitives/a/b.rs",
            "use super::super::super::wallet::X;",
        ),
        (
            "src/primitives/a.rs",
            "use crate::{\n  error::Error,\n  wallet::{A, B},\n};",
        ),
    ] {
        let errors = planted(path, text);
        assert_eq!(errors.len(), 1, "{path}: {text}: {errors:?}");
    }
    // Uses the order allows, a test item and a comment are not refused.
    for (path, text) in [
        (
            "src/wallet/a.rs",
            "use crate::{error::Error, transaction::Tx, primitives::Key, Result};",
        ),
        ("src/primitives/a.rs", "use super::b::C; use self::d::E;"),
        (
            "src/primitives/a.rs",
            "#[cfg(test)]\nmod t { use crate::wallet::X; }",
        ),
        (
            "src/primitives/a.rs",
            "// crate::wallet::X\nconst S: &str = \"crate::wallet::X\";",
        ),
        ("src/primitives/a_tests.rs", "use crate::wallet::X;"),
    ] {
        let errors = planted(path, text);
        assert!(errors.is_empty(), "{path}: {text}: {errors:?}");
    }
}

#[test]
fn a_row_that_matches_no_use_fails_1331() {
    let sources = vec![Source {
        path: "src/lib.rs".to_owned(),
        text: "pub mod wallet;".to_owned(),
    }];
    let errors = refusals(
        &sources,
        &[],
        &[(
            "src/transaction/x.rs",
            "use crate::wallet::X;",
            1,
            "a reason long enough to pass",
        )],
    );
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(errors[0].contains("matches no"), "{errors:?}");
}

/// The first inner module where section 10 of `docs/ARCH-RULES.md` differs from `SHADOWS`: the
/// paths it lists after `SHADOWS`, each read as its top-level module and its last name, or `None`.
fn first_differing_rules_shadow(rules: &str) -> Option<String> {
    let section = rules::flatten(rules::section(rules, "10."));
    let listed: Vec<String> = rules::spans(rules::between(
        &section,
        "the inner modules",
        "; and `ROWS`",
    ))
    .iter()
    .map(|path| {
        let mut parts = path.split("::");
        let top = parts.next().unwrap_or("");
        format!("{top} {}", parts.last().unwrap_or(""))
    })
    .collect();
    let held: Vec<String> = SHADOWS
        .iter()
        .map(|(top, name, _)| format!("{top} {name}"))
        .collect();
    rules::first_differing_row("10.", &listed, &held)
}

#[test]
fn the_rules_inner_modules_equal_the_tests() {
    assert_eq!(first_differing_rules_shadow(&rules::document()), None);
}

#[test]
fn a_rules_inner_module_that_differs_is_named() {
    let rules = rules::document();
    let path = "`identity::contacts::auth`";
    assert!(rules.contains(path), "the plant found no contacts module");
    let changed = rules.replacen(path, "`identity::contacts::wallet`", 1);
    assert_eq!(
        first_differing_rules_shadow(&changed).as_deref(),
        Some("docs/ARCH-RULES.md section 10, row 1: the document reads identity wallet, the test holds identity auth")
    );
}
