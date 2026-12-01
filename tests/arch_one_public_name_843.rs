//! One public name, one public type (#843, the row recorded there on 2026-11-15,
//! after the `QueryMode` change).
//!
//! A caller that imports two modules of this crate should never need a path
//! to tell two types of one name apart, unless the two are two things on
//! purpose. The rule, read lexically over every file under `src/`: a name
//! declared `pub struct`, `pub enum`, `pub trait`, `pub union` or `pub type`
//! in more than one place is a row of [`KEPT`], `name`, the files that
//! declare it and the reason, which opens `on purpose: ` (two things that
//! share a word, each saying so in its rustdoc) or `leaves with: ` (a
//! doubled name another change of #843 removes; such a row goes with that
//! change, and [`LEAVING_LEN`] is only lowered). A name declared twice with
//! no row fails, naming every place; so does a row whose files are not the
//! ones found, a row for a name declared once, a row twice, and a reason of
//! neither opening.
//!
//! The four key-linkage names (`RevealCounterpartyKeyLinkageArgs`,
//! `RevealSpecificKeyLinkageArgs` and their two results), declared twice
//! each until this test landed, are each declared once and are no row: the
//! second test holds that by name, with the two aliases the wallet module
//! dropped and the serde helper modules of `wallet::types`, which are
//! crate-private.
//!
//! The scan is `arch_support`'s: comments and string literals supply
//! nothing, `#[cfg(test)]` items and files named `tests.rs` or `*_tests.rs`
//! are not read, and a declaration is `pub` alone (`pub(crate)` and
//! narrower are no public name). A name a `pub use .. as ..` makes is
//! counted as a declaration of that name in the file that writes it. Not
//! seen, stated: a type a macro builds without its keyword in the source, a private type re-exported under a public path, and whether
//! two declarations of one file stand under alternate `cfg`s (they are
//! counted as two places, so such a pair needs its row).
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

mod arch_support;

use arch_support::{sources, Token};
use std::collections::BTreeMap;

/// The rows whose reason opens `on purpose: `: a row joins by a recorded
/// decision alone.
const ON_PURPOSE_LEN: usize = 2;
/// The rows whose reason opens `leaves with: `: only lowered, as the change
/// each names lands.
const LEAVING_LEN: usize = 3;

/// `name`, the files that declare it (sorted), the reason.
const KEPT: &[(&str, &[&str], &str)] = &[
    (
        "Network",
        &["src/compat/bip32.rs", "src/wallet/types.rs"],
        "on purpose: two things. `compat::bip32::Network` selects an extended key's version bytes (BIP-32's two pairs); `wallet::Network` is a wallet's `getNetwork` answer, the reference's `WalletNetwork` (`packages/sdk/src/wallet/Wallet.interfaces.ts:202` at `edf6e03`). `compat` does not depend on `wallet`, and go-sdk keeps the two apart (`primitives/ec/privatekey.go:28`, `wallet/interfaces.go:641` at `2ca481c`); the decision of 2026-11-17 recorded on #843",
    ),
    (
        "Protocol",
        &["src/overlay/types.rs", "src/wallet/types.rs"],
        "on purpose: two things. `overlay::Protocol` is the reference's `OverlayDiscoveryProtocol`, `'SHIP' | 'SLAP'` (`packages/sdk/src/overlay-tools/OverlayAdminTokenTemplate.ts:20` at `edf6e03`); `wallet::Protocol` is its `WalletProtocol`, a `[level, name]` pair (`packages/sdk/src/wallet/Wallet.interfaces.ts:227`). go-sdk keeps the two apart by package (`overlay/overlay.go:15`, `wallet/wallet.go:26` at `2ca481c`); the decision of 2026-11-17 recorded on #843",
    ),
    (
        "BroadcastFailure",
        &[
            "src/identity/types.rs",
            "src/registry/types.rs",
            "src/transaction/broadcaster.rs",
        ],
        "leaves with: the one broadcast answer type (#843, the decision of 2026-11-15 recorded there): identity's and registry's go, the transaction module's stays",
    ),
    (
        "BroadcastResult",
        &["src/identity/types.rs", "src/transaction/broadcaster.rs"],
        "leaves with: the one broadcast answer type (#843, the decision of 2026-11-15 recorded there): identity's enum goes, the transaction module's alias stays",
    ),
    (
        "BroadcastSuccess",
        &["src/identity/types.rs", "src/registry/types.rs"],
        "leaves with: the one broadcast answer type (#843, the decision of 2026-11-15 recorded there): both go",
    ),
];

/// The names this change left declared once, each with the one file that
/// declares it (#843's linkage types).
const ONCE: &[(&str, &str)] = &[
    (
        "RevealCounterpartyKeyLinkageArgs",
        "src/wallet/interface.rs",
    ),
    ("RevealSpecificKeyLinkageArgs", "src/wallet/interface.rs"),
    (
        "RevealCounterpartyKeyLinkageResult",
        "src/wallet/types/linkage.rs",
    ),
    (
        "RevealSpecificKeyLinkageResult",
        "src/wallet/types/linkage.rs",
    ),
    ("KeyLinkageResult", "src/wallet/types/linkage.rs"),
    ("QueryMode", "src/wallet/types.rs"),
];

/// Names no code token under `src/` may be: the aliases the wallet module
/// dropped with the second linkage results.
const GONE: &[&str] = &[
    "ProtoWalletRevealCounterpartyResult",
    "ProtoWalletRevealSpecificResult",
];

/// The serde helper modules of `wallet::types`, `file` and `module`: each
/// declared `pub(crate) mod`.
const PRIVATE_MODULES: &[(&str, &str)] = &[
    ("src/wallet/types.rs", "hex_bytes"),
    ("src/wallet/types.rs", "hex_bytes_option"),
    ("src/wallet/types.rs", "hex_txid"),
    ("src/wallet/types.rs", "hex_txid_vec_option"),
    ("src/wallet/types/json_forms.rs", "hex_txid_option"),
    ("src/wallet/types/json_forms.rs", "base64_bytes"),
];

fn test_file(path: &str) -> bool {
    path.ends_with("/tests.rs") || path.ends_with("_tests.rs")
}

/// The public type names one file declares: `(name, line)`, and every name
/// a `pub use` makes with `as` (a second name of an item is a declaration of
/// that name).
fn declared<'a>(tokens: &[Token<'a>]) -> Vec<(&'a str, usize)> {
    let mut out = Vec::new();
    for at in 1..tokens.len().saturating_sub(1) {
        let keyword = tokens[at].text;
        if !tokens[at].literal && keyword == "use" && tokens[at - 1].text == "pub" {
            let mut next = at + 1;
            while next + 1 < tokens.len() && tokens[next].text != ";" {
                let alias = &tokens[next + 1];
                if tokens[next].text == "as"
                    && !tokens[next].literal
                    && !alias.literal
                    && alias.text != "_"
                    && alias
                        .text
                        .starts_with(|c: char| c.is_alphabetic() || c == '_')
                {
                    out.push((alias.text, alias.line));
                }
                next += 1;
            }
            continue;
        }
        if tokens[at].literal
            || tokens[at - 1].text != "pub"
            || !matches!(keyword, "struct" | "enum" | "trait" | "union" | "type")
        {
            continue;
        }
        let name = &tokens[at + 1];
        if name
            .text
            .starts_with(|c: char| c.is_alphabetic() || c == '_')
            && !name.literal
        {
            out.push((name.text, name.line));
        }
    }
    out
}

/// Every public type name with the places that declare it, `path` and line.
type Census = BTreeMap<String, Vec<(String, usize)>>;

fn census_of(files: &[(String, Vec<(String, usize)>)]) -> Census {
    let mut census = Census::new();
    for (path, names) in files {
        for (name, line) in names {
            census
                .entry(name.clone())
                .or_default()
                .push((path.clone(), *line));
        }
    }
    census
}

fn crate_census() -> Census {
    let files: Vec<(String, Vec<(String, usize)>)> = sources()
        .iter()
        .filter(|source| !test_file(&source.path))
        .map(|source| {
            let names = declared(&source.tokens())
                .into_iter()
                .map(|(name, line)| (name.to_string(), line))
                .collect();
            (source.path.clone(), names)
        })
        .collect();
    census_of(&files)
}

/// The rule's refusals, one line each.
fn errors(census: &Census, kept: &[(&str, &[&str], &str)]) -> Vec<String> {
    let mut out = Vec::new();
    let rows: BTreeMap<&str, (&[&str], &str)> = kept
        .iter()
        .map(|(name, files, why)| (*name, (*files, *why)))
        .collect();
    if rows.len() != kept.len() {
        out.push("KEPT names a row twice".to_string());
    }
    for (name, places) in census {
        if places.len() < 2 {
            continue;
        }
        let found: Vec<&str> = places.iter().map(|(path, _)| path.as_str()).collect();
        let shown = places
            .iter()
            .map(|(path, line)| format!("{path}:{line}"))
            .collect::<Vec<_>>()
            .join(", ");
        match rows.get(name.as_str()) {
            None => out.push(format!(
                "`{name}` is a public type name declared {} times ({shown}): one name is one \
                 type (#843); give the second its own name or make it this one, or a recorded \
                 decision keeps the pair as a row of KEPT",
                places.len()
            )),
            Some((files, _)) if *files != found.as_slice() => out.push(format!(
                "`{name}`: its row of KEPT names {files:?} and the source declares it at {shown}"
            )),
            Some(_) => {}
        }
    }
    for (name, (_, why)) in &rows {
        if census.get(*name).is_none_or(|places| places.len() < 2) {
            out.push(format!(
                "`{name}`: a row of KEPT for a name declared once or never: remove the row"
            ));
        }
        if !why.starts_with("on purpose: ") && !why.starts_with("leaves with: ") {
            out.push(format!(
                "`{name}`: a reason opens `on purpose: ` or `leaves with: ` (found `{why}`)"
            ));
        }
    }
    out
}

#[test]
fn a_public_type_name_is_declared_once_or_kept_on_purpose_843() {
    let census = crate_census();
    let errors = errors(&census, KEPT);
    assert!(errors.is_empty(), "{}", errors.join("\n"));
    let count = |opening: &str| {
        KEPT.iter()
            .filter(|(_, _, why)| why.starts_with(opening))
            .count()
    };
    assert_eq!(
        count("on purpose: "),
        ON_PURPOSE_LEN,
        "a pair kept on purpose joins by a recorded decision alone; move ON_PURPOSE_LEN with it"
    );
    assert_eq!(
        count("leaves with: "),
        LEAVING_LEN,
        "the leaving rows take no new one; lower LEAVING_LEN as each change lands"
    );
    assert!(
        census.len() >= 400,
        "the scan read {} public type names: it reads the whole tree",
        census.len()
    );
    println!(
        "{} public type names: {} kept twice on purpose, {} leaving",
        census.len(),
        count("on purpose: "),
        count("leaves with: ")
    );
}

/// What this change left: the linkage names and `QueryMode` each declared
/// once, where the reference's interface names them; the dropped aliases no
/// code token; the serde helper modules crate-private.
#[test]
fn the_linkage_types_are_declared_once_and_the_serde_helpers_are_private_843() {
    let census = crate_census();
    for (name, file) in ONCE {
        let places: Vec<&str> = census
            .get(*name)
            .map(|places| places.iter().map(|(path, _)| path.as_str()).collect())
            .unwrap_or_default();
        assert_eq!(places, [*file], "`{name}` is declared once, in {file}");
    }
    let all = sources();
    let mut wrong = Vec::new();
    for source in &all {
        let tokens = source.raw_tokens();
        for (at, token) in tokens.iter().enumerate() {
            if !token.literal && GONE.contains(&token.text) {
                wrong.push(format!(
                    "{}:{}: `{}` left with the second linkage results (#843); the result is \
                     `wallet::RevealCounterpartyKeyLinkageResult` or its specific twin",
                    source.path, token.line, token.text
                ));
            }
            if token.text != "mod" || token.literal {
                continue;
            }
            let Some(name) = tokens.get(at + 1) else {
                continue;
            };
            if !PRIVATE_MODULES.contains(&(source.path.as_str(), name.text)) {
                continue;
            }
            let private = at >= 4
                && tokens[at - 4..at]
                    .iter()
                    .map(|t| t.text)
                    .eq(["pub", "(", "crate", ")"]);
            if !private {
                wrong.push(format!(
                    "{}:{}: `mod {}` is a serde helper of `wallet::types`, crate-private since \
                     #843: declare it `pub(crate) mod`",
                    source.path, token.line, name.text
                ));
            }
        }
    }
    for (file, module) in PRIVATE_MODULES {
        let declared = all.iter().any(|source| {
            source.path == *file && {
                let tokens = source.raw_tokens();
                (1..tokens.len())
                    .any(|at| tokens[at - 1].text == "mod" && tokens[at].text == *module)
            }
        });
        if !declared {
            wrong.push(format!(
                "{file}: no `mod {module}`: remove its row of PRIVATE_MODULES"
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The rule on sample texts: each form read and each refusal.
#[test]
fn the_rule_refuses_each_case_on_a_probe_843() {
    let read = |path: &str, text: &str| -> (String, Vec<(String, usize)>) {
        let tokens = arch_support::code_tokens(text, false);
        let names = declared(&tokens)
            .into_iter()
            .map(|(name, line)| (name.to_string(), line))
            .collect();
        (path.to_string(), names)
    };
    let a = read(
        "a.rs",
        r#"
        // pub struct InComment;
        const S: &str = "pub struct InString;";
        pub struct One { pub a: u8 }
        pub enum Two { A }
        pub trait Three {}
        pub type Four = u8;
        pub(crate) struct Five;
        struct Six;
        pub fn seven() {}
        #[cfg(test)]
        mod tests { pub struct One; }
        pub use crate::m::{X as Eight, Y as _};
        pub(crate) use crate::m::Z as Nine;
        use crate::m::W as Ten;
    "#,
    );
    assert_eq!(
        a.1.iter()
            .map(|(name, _)| name.as_str())
            .collect::<Vec<_>>(),
        ["One", "Two", "Three", "Four", "Eight"],
        "the forms read"
    );
    let b = read(
        "b.rs",
        "pub enum One { A }\npub type Two = u16;\npub(crate) struct Three;\nstruct Four;",
    );
    let census = census_of(&[a, b]);
    let one: (&str, &[&str], &str) = ("One", &["a.rs", "b.rs"], "on purpose: a probe");
    let two: (&str, &[&str], &str) = ("Two", &["a.rs", "b.rs"], "leaves with: a probe");
    assert_eq!(errors(&census, &[one, two]), Vec::<String>::new());
    type Case<'a> = (&'a [(&'a str, &'a [&'a str], &'a str)], &'a str);
    let cases: [Case<'_>; 5] = [
        (
            &[one],
            "`Two` is a public type name declared 2 times (a.rs:5, b.rs:2)",
        ),
        (
            &[one, ("Two", &["a.rs", "c.rs"], "leaves with: a probe")],
            "`Two`: its row of KEPT names [\"a.rs\", \"c.rs\"]",
        ),
        (
            &[
                one,
                two,
                ("Three", &["a.rs", "b.rs"], "on purpose: a probe"),
            ],
            "`Three`: a row of KEPT for a name declared once or never",
        ),
        (
            &[one, ("Two", &["a.rs", "b.rs"], "it reads well")],
            "`Two`: a reason opens `on purpose: ` or `leaves with: `",
        ),
        (&[one, two, one], "KEPT names a row twice"),
    ];
    for (rows, words) in cases {
        let got = errors(&census, rows);
        assert_eq!(got.len(), 1, "{words}: {got:?}");
        assert!(got[0].starts_with(words), "{words}: {got:?}");
    }
}
