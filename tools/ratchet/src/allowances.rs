//! The allowances of a tree and whether each states its reason (#1332): the `allow(..)` and
//! `expect(..)` attributes of every file under `src/` (plain or inside a `cfg_attr`), each with
//! the lines of the item, expression, statement, field, variant, arm or parameter it stands
//! on (a crate root's inner attribute covers every line of every file, outside each file's
//! own), and the `allow` entries of `Cargo.toml`'s `[lints.clippy]` table. An attribute states
//! its reason by `reason = ".."` with words in it; a table entry by a `#` comment with words in
//! it on the line above, as the table writes every one.
//!
//! The split of the pedantic and `expect` counters reads them: a site is under an allowance
//! when the innermost allowance that names its lint (or, for a pedantic lint, the group) states
//! its reason; under none, or under one without a reason, it is a site with no allowance, held
//! at 0. What this reading does not see (an attribute on a `mod name;` line for its file, one a
//! macro writes) leaves a site the compiler allows with no allowance found: it is counted as a
//! site with no allowance, so a gap of this reading fails the check, never passes a site. An
//! `unwrap` or `expect` call is read by its `allow` and `expect` attributes alone: an allowance
//! under a `cfg_attr` whose condition is off in a build is read as written, and a `warn`,
//! `deny` or `forbid` of the lint, plain or under a `cfg_attr`, is not read at all; Clippy's
//! `-D warnings` runs under the table's `deny` of both lints hold such a
//! call in each build they make.

use crate::source::rust_files;
use crate::Result;
use proc_macro2::{TokenStream, TokenTree};
use std::collections::BTreeMap;
use std::path::Path;
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::Attribute;

/// One attribute's allowance: the lines it covers, the lints it names (`clippy::name`), and
/// whether it states a reason.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Allowance {
    first: usize,
    last: usize,
    lints: Vec<String>,
    reason: bool,
}

/// The allowances of a tree: by file, those of the crate root's inner attributes (which cover
/// every file), and the lints the `Cargo.toml` table allows, each with whether it states its
/// reason.
#[derive(Debug, Default)]
pub struct Allowances {
    by_file: BTreeMap<String, Vec<Allowance>>,
    crate_wide: Vec<Allowance>,
    table: BTreeMap<String, bool>,
}

/// What covers a site of a lint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cover {
    /// The innermost attribute naming the lint states its reason.
    Reasoned,
    /// The innermost attribute naming the lint states none.
    Unreasoned,
    /// No attribute names the lint at the site.
    None,
}

impl Allowances {
    /// The allowances of the tree at `root`: every `src/**.rs` file and `Cargo.toml`.
    pub fn read(root: &Path) -> Result<Self> {
        let mut allowances = Self::default();
        for file in rust_files(root)? {
            let path = file
                .strip_prefix(root)?
                .to_string_lossy()
                .replace('\\', "/");
            let text = std::fs::read_to_string(&file)?;
            let (found, inner) = in_text(&text).map_err(|error| format!("{path}: {error}"))?;
            if path == "src/lib.rs" {
                allowances.crate_wide = inner;
            } else {
                allowances
                    .by_file
                    .entry(path.clone())
                    .or_default()
                    .extend(inner);
            }
            allowances.by_file.entry(path).or_default().extend(found);
        }
        match std::fs::read_to_string(root.join("Cargo.toml")) {
            Ok(text) => allowances.table = table(&text),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        Ok(allowances)
    }

    /// What covers line `line` of `file` for a site of `lint`, an attribute naming any of
    /// `names` (the lint, and for a pedantic lint its group) counting.
    pub fn cover(&self, file: &str, line: usize, names: &[&str]) -> Cover {
        let names_lint =
            |allowance: &&Allowance| allowance.lints.iter().any(|lint| names.contains(&&**lint));
        // The file's own allowances first, the innermost deciding; the crate root's inner
        // attributes cover every line of every file, outside all of them, the last deciding.
        let innermost = self
            .by_file
            .get(file)
            .into_iter()
            .flatten()
            .filter(|allowance| allowance.first <= line && line <= allowance.last)
            .filter(names_lint)
            .min_by_key(|allowance| allowance.last - allowance.first)
            .or_else(|| self.crate_wide.iter().rev().find(names_lint));
        match innermost {
            Some(allowance) if allowance.reason => Cover::Reasoned,
            Some(_) => Cover::Unreasoned,
            None => Cover::None,
        }
    }

    /// Whether the `Cargo.toml` table allows `lint` with its reason on the line above: `None`
    /// when it does not allow the lint.
    pub fn table_reason(&self, lint: &str) -> Option<bool> {
        self.table.get(lint).copied()
    }
}

/// The allowances of one file's text: those of its items and expressions, and those of its
/// inner attributes (which cover the whole file).
fn in_text(text: &str) -> Result<(Vec<Allowance>, Vec<Allowance>)> {
    let parsed = syn::parse_file(text)?;
    let last = text.lines().count().max(1);
    let mut inner = Vec::new();
    for attr in &parsed.attrs {
        if let Some((lints, reason)) = allowance(attr) {
            inner.push(Allowance {
                first: 1,
                last,
                lints,
                reason,
            });
        }
    }
    let mut collect = Collect::default();
    collect.visit_file(&parsed);
    Ok((collect.found, inner))
}

/// The lints an `allow(..)` or `expect(..)` attribute names, plain or inside a `cfg_attr`, and
/// whether it states a reason with words in it; `None` for any other attribute.
fn allowance(attr: &Attribute) -> Option<(Vec<String>, bool)> {
    let syn::Meta::List(list) = &attr.meta else {
        return None;
    };
    let mut lints = Vec::new();
    let mut reason = false;
    let mut any = false;
    if list.path.is_ident("allow") || list.path.is_ident("expect") {
        any = true;
        read_level(list.tokens.clone(), &mut lints, &mut reason);
    } else if list.path.is_ident("cfg_attr") {
        let tokens: Vec<TokenTree> = list.tokens.clone().into_iter().collect();
        for (index, token) in tokens.iter().enumerate() {
            let (TokenTree::Ident(ident), Some(TokenTree::Group(group))) =
                (token, tokens.get(index + 1))
            else {
                continue;
            };
            if ident == "allow" || ident == "expect" {
                any = true;
                read_level(group.stream(), &mut lints, &mut reason);
            }
        }
    }
    any.then_some((lints, reason))
}

/// The lint paths of a level's list (`clippy::name`, joined without spaces) and whether it
/// holds `reason = ".."` with words in the text.
fn read_level(stream: TokenStream, lints: &mut Vec<String>, reason: &mut bool) {
    let mut path = String::new();
    let mut tokens = stream.into_iter().peekable();
    while let Some(token) = tokens.next() {
        match token {
            TokenTree::Ident(ident) if ident == "reason" && path.is_empty() => {
                let equals =
                    matches!(tokens.next(), Some(TokenTree::Punct(p)) if p.as_char() == '=');
                if let (true, Some(TokenTree::Literal(literal))) = (equals, tokens.next()) {
                    let text = literal.to_string();
                    let words = text.trim_matches(|c: char| c == '"' || c.is_whitespace());
                    *reason |= text.starts_with('"') && !words.is_empty();
                }
            }
            TokenTree::Punct(punct) if punct.as_char() == ',' => {
                if !path.is_empty() {
                    lints.push(std::mem::take(&mut path));
                }
            }
            other => path.push_str(&other.to_string()),
        }
    }
    if !path.is_empty() {
        lints.push(path);
    }
}

/// The lints `Cargo.toml`'s `[lints.clippy]` table allows (`clippy::name`), each with whether
/// the line above its entry is a `#` comment.
fn table(text: &str) -> BTreeMap<String, bool> {
    let mut allowed = BTreeMap::new();
    let mut inside = false;
    let mut previous = "";
    for line in text.lines().map(str::trim) {
        if line.starts_with('[') {
            inside = line == "[lints.clippy]";
        } else if inside {
            if let Some((name, value)) = line.split_once('=') {
                let value: String = value.chars().filter(|c| !c.is_whitespace()).collect();
                if !line.starts_with('#')
                    && (value == "\"allow\"" || value.contains("level=\"allow\""))
                {
                    allowed.insert(
                        format!("clippy::{}", name.trim()),
                        previous.starts_with('#')
                            && !previous.trim_start_matches('#').trim().is_empty(),
                    );
                }
            }
        }
        previous = line;
    }
    allowed
}

/// Every allowance of the nodes that carry attributes, with the lines of its node.
#[derive(Default)]
struct Collect {
    found: Vec<Allowance>,
}

impl Collect {
    fn attrs(&mut self, attrs: &[Attribute], span: proc_macro2::Span) {
        for attr in attrs {
            if let Some((lints, reason)) = allowance(attr) {
                self.found.push(Allowance {
                    first: span.start().line,
                    last: span.end().line,
                    lints,
                    reason,
                });
            }
        }
    }
}

impl<'ast> Visit<'ast> for Collect {
    fn visit_attribute(&mut self, _: &'ast Attribute) {}

    fn visit_item(&mut self, item: &'ast syn::Item) {
        // A module's or a function's inner attributes stand in its own list.
        self.attrs(crate::source::item_attrs(item), item.span());
        visit::visit_item(self, item);
    }

    fn visit_impl_item(&mut self, item: &'ast syn::ImplItem) {
        if let syn::ImplItem::Const(x) = item {
            self.attrs(&x.attrs, item.span());
        } else if let syn::ImplItem::Fn(x) = item {
            self.attrs(&x.attrs, item.span());
        } else if let syn::ImplItem::Type(x) = item {
            self.attrs(&x.attrs, item.span());
        } else if let syn::ImplItem::Macro(x) = item {
            self.attrs(&x.attrs, item.span());
        }
        visit::visit_impl_item(self, item);
    }

    fn visit_trait_item(&mut self, item: &'ast syn::TraitItem) {
        if let syn::TraitItem::Const(x) = item {
            self.attrs(&x.attrs, item.span());
        } else if let syn::TraitItem::Fn(x) = item {
            self.attrs(&x.attrs, item.span());
        } else if let syn::TraitItem::Type(x) = item {
            self.attrs(&x.attrs, item.span());
        } else if let syn::TraitItem::Macro(x) = item {
            self.attrs(&x.attrs, item.span());
        }
        visit::visit_trait_item(self, item);
    }

    fn visit_expr(&mut self, expr: &'ast syn::Expr) {
        self.attrs(crate::source::expr_attrs(expr), expr.span());
        visit::visit_expr(self, expr);
    }

    fn visit_local(&mut self, local: &'ast syn::Local) {
        self.attrs(&local.attrs, local.span());
        visit::visit_local(self, local);
    }

    fn visit_stmt_macro(&mut self, stmt: &'ast syn::StmtMacro) {
        self.attrs(&stmt.attrs, stmt.span());
        visit::visit_stmt_macro(self, stmt);
    }

    fn visit_arm(&mut self, arm: &'ast syn::Arm) {
        self.attrs(&arm.attrs, arm.span());
        visit::visit_arm(self, arm);
    }

    fn visit_field(&mut self, field: &'ast syn::Field) {
        self.attrs(&field.attrs, field.span());
        visit::visit_field(self, field);
    }

    fn visit_variant(&mut self, variant: &'ast syn::Variant) {
        self.attrs(&variant.attrs, variant.span());
        visit::visit_variant(self, variant);
    }

    fn visit_pat_type(&mut self, pat: &'ast syn::PatType) {
        self.attrs(&pat.attrs, pat.span());
        visit::visit_pat_type(self, pat);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(text: &str) -> Result<Allowances> {
        let (found, inner) = in_text(text)?;
        let mut allowances = Allowances::default();
        allowances
            .by_file
            .insert("src/a.rs".into(), found.into_iter().chain(inner).collect());
        Ok(allowances)
    }

    #[test]
    fn the_innermost_allowance_naming_the_lint_decides_and_a_reason_needs_words() -> Result<()> {
        let text = "\
#[allow(clippy::expect_used, reason = \"the outer one\")]
fn outer() {
    #[allow(clippy::expect_used)]
    let a = x.expect(\"m\");
    let b = y.expect(\"m\");
    #[cfg_attr(feature = \"f\", allow(clippy::cast_sign_loss, reason = \"\"))]
    let c = z as u8;
    #[expect(clippy::pedantic, reason = \"a group\")]
    let d = 1;
}
";
        let allowances = read(text)?;
        let expect = ["clippy::expect_used"];
        assert_eq!(allowances.cover("src/a.rs", 4, &expect), Cover::Unreasoned);
        assert_eq!(allowances.cover("src/a.rs", 5, &expect), Cover::Reasoned);
        assert_eq!(allowances.cover("src/b.rs", 5, &expect), Cover::None);
        let cast = ["clippy::cast_sign_loss", "clippy::pedantic"];
        assert_eq!(allowances.cover("src/a.rs", 7, &cast), Cover::Unreasoned);
        assert_eq!(allowances.cover("src/a.rs", 9, &cast), Cover::Reasoned);
        assert_eq!(allowances.cover("src/a.rs", 5, &cast), Cover::None);
        Ok(())
    }

    #[test]
    fn a_table_entry_states_its_reason_by_the_comment_above_it() {
        let read = table(
            "[lints.rust]\nmissing_docs = \"allow\"\n[lints.clippy]\n# why\nwildcard_imports = \"allow\"\n#\nmatch_same_arms = \"allow\"\n#   \nmanual_assert = \"allow\"\npedantic = { level = \"deny\", priority = -1 }\nlarge = { level = \"allow\" }\n[dev-dependencies]\nx = \"allow\"\n",
        );
        assert_eq!(
            read.into_iter().collect::<Vec<_>>(),
            [
                ("clippy::large".to_string(), false),
                ("clippy::manual_assert".to_string(), false),
                ("clippy::match_same_arms".to_string(), false),
                ("clippy::wildcard_imports".to_string(), true),
            ]
        );
    }

    /// A crate root's inner attribute covers every line of every file, outside the file's own
    /// allowances: a site far past `src/lib.rs`'s last line in another file is under it, and an
    /// attribute of that file naming the lint decides over it.
    #[test]
    fn a_crate_root_allowance_covers_every_file_outside_the_files_own_1332() {
        let expect = ["clippy::expect_used"];
        let allowance = |first, last, reason| Allowance {
            first,
            last,
            lints: vec!["clippy::expect_used".into()],
            reason,
        };
        let mut allowances = Allowances::default();
        allowances.crate_wide.push(allowance(1, 10, true));
        assert_eq!(allowances.cover("src/b.rs", 900, &expect), Cover::Reasoned);
        allowances.crate_wide = vec![allowance(1, 10, false)];
        assert_eq!(
            allowances.cover("src/b.rs", 900, &expect),
            Cover::Unreasoned
        );
        allowances.crate_wide = vec![allowance(1, 10, true)];
        allowances
            .by_file
            .insert("src/b.rs".into(), vec![allowance(1, 500, false)]);
        assert_eq!(allowances.cover("src/b.rs", 5, &expect), Cover::Unreasoned);
        assert_eq!(allowances.cover("src/b.rs", 900, &expect), Cover::Reasoned);
    }

    /// The source counters of a tree whose `src/lib.rs` keeps `kept` `expect` calls, each under
    /// an allowance that states its reason, and `bare` calls under one that states none.
    fn kept(kept: usize, bare: usize) -> Result<crate::model::Snapshot> {
        let fixture = crate::test_support::fixture()?;
        let mut code = String::new();
        for index in 0..kept {
            code.push_str(&format!(
                "#[allow(clippy::expect_used, reason = \"kept {index}\")]\nfn kept{index}() {{ x.expect(\"m\"); }}\n"
            ));
        }
        for index in 0..bare {
            code.push_str(&format!(
                "#[allow(clippy::expect_used)]\nfn bare{index}() {{ x.expect(\"m\"); }}\n"
            ));
        }
        std::fs::write(fixture.path.join("src/lib.rs"), code)?;
        let snapshot = crate::source::measure(&fixture.path)?.totals();
        std::fs::remove_dir_all(&fixture.path)?;
        Ok(snapshot)
    }

    /// The kept calls only fall: a seventh rises against a base of six, and three (a base of six
    /// with three removed) pass. None of them is a hard site.
    #[test]
    fn a_seventh_kept_expect_rises_against_the_base_1332() -> Result<()> {
        let (base, seventh, three) = (kept(6, 0)?, kept(7, 0)?, kept(3, 0)?);
        assert_eq!(base.metrics.unwrap_expect_allowed, 6);
        assert_eq!(base.metrics.unwrap_expect_no_allowance, 0);
        assert_eq!(
            seventh.increases(&base),
            ["unwrap_expect_allowed: 7 > 6 (+1)"]
        );
        assert!(three.increases(&base).is_empty());
        assert!(crate::details::Details::default()
            .hard_limit_failures(&seventh.metrics)
            .is_empty());
        Ok(())
    }

    /// A kept call whose allowance states no reason is a site with no allowance: a hard limit,
    /// refused though the base holds it.
    #[test]
    fn an_allowance_with_no_reason_fails_1332() -> Result<()> {
        let bare = kept(6, 1)?;
        assert_eq!(bare.metrics.unwrap_expect_allowed, 6);
        assert_eq!(bare.metrics.unwrap_expect_no_allowance, 1);
        assert_eq!(
            crate::details::Details::default().hard_limit_failures(&bare.metrics),
            ["unwrap_expect_no_allowance: 1 > 0 (+1); a hard limit, held at 0 whatever the base holds"]
        );
        Ok(())
    }
}
