use crate::allowances::{Allowances, Cover};
use crate::details::{Call, Details, Function, Repeat};
use crate::model::LargeFile;
use crate::record::{module_of, Record};
use crate::Result;
use proc_macro2::{Delimiter, Span, TokenStream, TokenTree};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use syn::parse::Parser;
use syn::punctuated::Punctuated;
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{Attribute, Expr, Item, Meta, Token};

type Position = (usize, usize);
type Range = (Position, Position);

pub fn rust_files(root: &Path) -> Result<Vec<PathBuf>> {
    fn walk(dir: &Path, files: &mut Vec<PathBuf>) -> Result<()> {
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            let kind = entry.file_type()?;
            if kind.is_symlink() {
                return Err(
                    format!("source symlink is not measured: {}", entry.path().display()).into(),
                );
            }
            if kind.is_dir() {
                walk(&entry.path(), files)?;
            } else if entry.path().extension().is_some_and(|ext| ext == "rs") {
                files.push(entry.path());
            }
        }
        Ok(())
    }
    let mut files = Vec::new();
    walk(&root.join("src"), &mut files)?;
    files.sort();
    Ok(files)
}

fn test_path(path: &Path) -> bool {
    path.components().any(|part| part.as_os_str() == "tests")
}

#[derive(Default)]
struct Modules {
    production: BTreeSet<PathBuf>,
    tests: BTreeSet<PathBuf>,
}

impl Modules {
    fn file(&mut self, path: &Path, test: bool) -> Result<()> {
        let path = path.canonicalize()?;
        let seen = if test {
            &mut self.tests
        } else {
            &mut self.production
        };
        if !seen.insert(path.clone()) {
            return Ok(());
        }
        let file = syn::parse_file(&std::fs::read_to_string(&path)?)?;
        let parent = path.parent().ok_or("module has no parent")?;
        let stem = path.file_stem().ok_or("module has no name")?;
        let dir = if ["lib", "main", "mod"].iter().any(|name| stem == *name) {
            parent.to_path_buf()
        } else {
            parent.join(stem)
        };
        self.items(&file.items, &dir, parent, test)
    }

    fn items(&mut self, items: &[Item], dir: &Path, attr_dir: &Path, test: bool) -> Result<()> {
        for item in items {
            let Item::Mod(module) = item else {
                continue;
            };
            let test = test || test_only(&module.attrs);
            if let Some((_, items)) = &module.content {
                let nested = dir.join(module.ident.to_string());
                self.items(items, &nested, &nested, test)?;
                continue;
            }
            let explicit = module.attrs.iter().find_map(|attr| {
                if !attr.path().is_ident("path") {
                    return None;
                }
                let Meta::NameValue(value) = &attr.meta else {
                    return None;
                };
                let Expr::Lit(literal) = &value.value else {
                    return None;
                };
                let syn::Lit::Str(value) = &literal.lit else {
                    return None;
                };
                Some(attr_dir.join(value.value()))
            });
            let candidates = explicit.map_or_else(
                || {
                    vec![
                        dir.join(format!("{}.rs", module.ident)),
                        dir.join(module.ident.to_string()).join("mod.rs"),
                    ]
                },
                |path| vec![path],
            );
            for candidate in candidates.into_iter().filter(|path| path.is_file()) {
                self.file(&candidate, test)?;
            }
        }
        Ok(())
    }
}

/// Three-valued evaluation with `test = false`; other cfg names stay unknown.
fn without_test(meta: &Meta) -> Option<bool> {
    match meta {
        Meta::Path(path) if path.is_ident("test") => Some(false),
        Meta::List(list) => {
            let values = Punctuated::<Meta, Token![,]>::parse_terminated
                .parse2(list.tokens.clone())
                .ok()?;
            let values: Vec<_> = values.iter().map(without_test).collect();
            if list.path.is_ident("all") {
                if values.contains(&Some(false)) {
                    Some(false)
                } else if values.iter().all(|value| *value == Some(true)) {
                    Some(true)
                } else {
                    None
                }
            } else if list.path.is_ident("any") {
                if values.contains(&Some(true)) {
                    Some(true)
                } else if values.iter().all(|value| *value == Some(false)) {
                    Some(false)
                } else {
                    None
                }
            } else if list.path.is_ident("not") && values.len() == 1 {
                values[0].map(|value| !value)
            } else {
                None
            }
        }
        _ => None,
    }
}

fn test_only(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        attr.path().is_ident("test")
            || (attr.path().is_ident("cfg")
                && attr
                    .parse_args::<Meta>()
                    .ok()
                    .is_some_and(|meta| without_test(&meta) == Some(false)))
    })
}

pub fn item_attrs(item: &Item) -> &[Attribute] {
    match item {
        Item::Const(x) => &x.attrs,
        Item::Enum(x) => &x.attrs,
        Item::ExternCrate(x) => &x.attrs,
        Item::Fn(x) => &x.attrs,
        Item::ForeignMod(x) => &x.attrs,
        Item::Impl(x) => &x.attrs,
        Item::Macro(x) => &x.attrs,
        Item::Mod(x) => &x.attrs,
        Item::Static(x) => &x.attrs,
        Item::Struct(x) => &x.attrs,
        Item::Trait(x) => &x.attrs,
        Item::TraitAlias(x) => &x.attrs,
        Item::Type(x) => &x.attrs,
        Item::Union(x) => &x.attrs,
        Item::Use(x) => &x.attrs,
        _ => &[],
    }
}

pub fn expr_attrs(expr: &Expr) -> &[Attribute] {
    macro_rules! variants {
        ($($variant:ident),*) => {
            match expr { $(Expr::$variant(x) => &x.attrs,)* _ => &[] }
        };
    }
    variants!(
        Array, Assign, Async, Await, Binary, Block, Break, Call, Cast, Closure, Const, Continue,
        Field, ForLoop, Group, If, Index, Infer, Let, Lit, Loop, Macro, Match, MethodCall, Paren,
        Path, Range, RawAddr, Reference, Repeat, Return, Struct, Try, TryBlock, Tuple, Unary,
        Unsafe, While, Yield
    )
}

#[derive(Default)]
struct Production {
    omitted: Vec<Range>,
    long_functions: usize,
    long: Vec<(String, usize, usize)>,
}

fn position(span: Span) -> Range {
    (
        (span.start().line, span.start().column),
        (span.end().line, span.end().column),
    )
}

impl Production {
    fn skip(&mut self, attrs: &[Attribute], span: Span) -> bool {
        if test_only(attrs) {
            self.omitted.push(position(span));
            true
        } else {
            false
        }
    }

    fn function(&mut self, name: &syn::Ident, block: &syn::Block) {
        let span = block.span();
        let lines = span.end().line - span.start().line + 1;
        if lines > 60 {
            self.long_functions += 1;
            self.long.push((name.to_string(), span.start().line, lines));
        }
    }
}

impl<'ast> Visit<'ast> for Production {
    fn visit_item(&mut self, item: &'ast Item) {
        if !self.skip(item_attrs(item), item.span()) {
            visit::visit_item(self, item);
        }
    }

    fn visit_impl_item(&mut self, item: &'ast syn::ImplItem) {
        let attrs = match item {
            syn::ImplItem::Const(x) => &x.attrs,
            syn::ImplItem::Fn(x) => &x.attrs,
            syn::ImplItem::Type(x) => &x.attrs,
            syn::ImplItem::Macro(x) => &x.attrs,
            _ => return visit::visit_impl_item(self, item),
        };
        if !self.skip(attrs, item.span()) {
            visit::visit_impl_item(self, item);
        }
    }

    fn visit_trait_item(&mut self, item: &'ast syn::TraitItem) {
        let attrs = match item {
            syn::TraitItem::Const(x) => &x.attrs,
            syn::TraitItem::Fn(x) => &x.attrs,
            syn::TraitItem::Type(x) => &x.attrs,
            syn::TraitItem::Macro(x) => &x.attrs,
            _ => return visit::visit_trait_item(self, item),
        };
        if !self.skip(attrs, item.span()) {
            visit::visit_trait_item(self, item);
        }
    }

    fn visit_item_fn(&mut self, item: &'ast syn::ItemFn) {
        self.function(&item.sig.ident, &item.block);
        visit::visit_item_fn(self, item);
    }

    fn visit_impl_item_fn(&mut self, item: &'ast syn::ImplItemFn) {
        self.function(&item.sig.ident, &item.block);
        visit::visit_impl_item_fn(self, item);
    }

    fn visit_trait_item_fn(&mut self, item: &'ast syn::TraitItemFn) {
        if let Some(block) = &item.default {
            self.function(&item.sig.ident, block);
        }
        visit::visit_trait_item_fn(self, item);
    }

    fn visit_attribute(&mut self, attr: &'ast Attribute) {
        // Both /// comments and #[doc = "..."] are attributes in the token stream. A
        // `#[must_use]` (with or without its message) marks a result and repeats no logic, so
        // its tokens join no duplicate window either; every other attribute stays a token.
        if attr.path().is_ident("doc") || attr.path().is_ident("must_use") {
            self.omitted.push(position(attr.span()));
        }
    }

    fn visit_expr(&mut self, expr: &'ast Expr) {
        if !self.skip(expr_attrs(expr), expr.span()) {
            visit::visit_expr(self, expr);
        }
    }

    fn visit_local(&mut self, local: &'ast syn::Local) {
        if !self.skip(&local.attrs, local.span()) {
            visit::visit_local(self, local);
        }
    }

    fn visit_arm(&mut self, arm: &'ast syn::Arm) {
        if !self.skip(&arm.attrs, arm.span()) {
            visit::visit_arm(self, arm);
        }
    }
}

/// The production tokens of a stream, and in `lines` the line each starts on.
fn tokens(stream: TokenStream, omitted: &[Range], out: &mut Vec<String>, lines: &mut Vec<usize>) {
    for token in stream {
        let start = position(token.span()).0;
        let index = omitted.partition_point(|(lo, _)| *lo <= start);
        if index > 0 && start < omitted[index - 1].1 {
            continue;
        }
        match token {
            TokenTree::Group(group) => {
                let delimiters = match group.delimiter() {
                    Delimiter::Parenthesis => Some(("(", ")")),
                    Delimiter::Brace => Some(("{", "}")),
                    Delimiter::Bracket => Some(("[", "]")),
                    Delimiter::None => None,
                };
                if let Some((open, _)) = delimiters {
                    out.push(open.into());
                    lines.push(group.span_open().start().line);
                }
                tokens(group.stream(), omitted, out, lines);
                if let Some((_, close)) = delimiters {
                    out.push(close.into());
                    lines.push(group.span_close().start().line);
                }
            }
            other => {
                out.push(other.to_string());
                lines.push(start.0);
            }
        }
    }
}

#[cfg(test)]
fn unwraps(tokens: &[String]) -> usize {
    unwrap_indices(tokens).len()
}

/// The index of each counted call's name in `tokens`.
fn unwrap_indices(tokens: &[String]) -> Vec<usize> {
    tokens
        .iter()
        .enumerate()
        .filter(|(index, name)| {
            let name = name.strip_prefix("r#").unwrap_or(name);
            if !matches!(name, "unwrap" | "expect") || *index == 0 {
                return false;
            }
            let receiver = tokens[index - 1] == "."
                || (*index >= 2 && tokens[index - 2] == ":" && tokens[index - 1] == ":");
            // A method/associated call, including a turbofish; exclude fields and definitions.
            receiver
                && (tokens.get(index + 1).is_some_and(|s| s == "(")
                    || tokens
                        .get(index + 1..index + 4)
                        .is_some_and(|s| s == [":", ":", "<"]))
        })
        .map(|(index, _)| index)
        .collect()
}

fn inspect(text: &str) -> Result<(Production, Vec<String>, Vec<usize>)> {
    let parsed = syn::parse_file(text)?;
    let mut production = Production::default();
    production.visit_file(&parsed);
    production.omitted.sort_unstable();
    let mut merged: Vec<Range> = Vec::new();
    for range in &production.omitted {
        if let Some(previous) = merged.last_mut().filter(|previous| previous.1 >= range.0) {
            previous.1 = previous.1.max(range.1);
        } else {
            merged.push(*range);
        }
    }
    production.omitted = merged;
    let mut out = Vec::new();
    let mut lines = Vec::new();
    tokens(text.parse()?, &production.omitted, &mut out, &mut lines);
    Ok((production, out, lines))
}

// Stable FNV-1a over length-delimited UTF-8 tokens. Full tokens settle collisions.
fn window_hash(window: &[String]) -> u64 {
    let mut hash = 0xcbf29ce484222325_u64;
    for token in window {
        for byte in (token.len() as u64)
            .to_le_bytes()
            .iter()
            .chain(token.as_bytes())
        {
            hash = (hash ^ u64::from(*byte)).wrapping_mul(0x100000001b3);
        }
    }
    hash
}

/// One exact window seen: its interned tokens, where it occurred earliest, and the modules it has
/// occurred in. Held together, so a window seen always carries its earliest site and its modules.
struct Seen {
    ids: [u32; 40],
    /// The (file, token index) of its earliest occurrence.
    first: (usize, usize),
    /// The modules it has occurred in.
    modules: BTreeSet<usize>,
}

#[derive(Default)]
struct Duplicates {
    /// The exact windows seen, by their hash.
    seen: BTreeMap<u64, Vec<Seen>>,
    interned: BTreeMap<String, u32>,
    excess: usize,
    /// Each module's own part of `excess`: an occurrence in a module the window already
    /// occurred in.
    within: BTreeMap<usize, usize>,
    /// The cross-module part of `excess`: an occurrence in a module the window had not yet
    /// occurred in, the window being already seen in another.
    across: usize,
    /// Each excess window: (file, token index, earliest file, earliest token index).
    hits: Vec<(usize, usize, usize, usize)>,
}

impl Duplicates {
    fn add(&mut self, file: usize, module: usize, tokens: &[String]) {
        let ids: Vec<_> = tokens
            .iter()
            .map(|token| {
                let next = self.interned.len() as u32;
                *self.interned.entry(token.clone()).or_insert(next)
            })
            .collect();
        for (index, (window, ids)) in tokens.windows(40).zip(ids.windows(40)).enumerate() {
            let bucket = self.seen.entry(window_hash(window)).or_default();
            if let Some(prior) = bucket.iter_mut().find(|prior| prior.ids == ids) {
                self.excess += 1;
                self.hits.push((file, index, prior.first.0, prior.first.1));
                if prior.modules.insert(module) {
                    self.across += 1;
                } else {
                    *self.within.entry(module).or_default() += 1;
                }
            } else {
                let mut exact = [0; 40];
                exact.copy_from_slice(ids);
                bucket.push(Seen {
                    ids: exact,
                    first: (file, index),
                    modules: BTreeSet::from([module]),
                });
            }
        }
    }

    /// The split is exact: the modules' parts and the cross-module part sum to the count the
    /// windows give. `add` counts each excess occurrence in exactly one part, so this refuses
    /// only a later edit that breaks that.
    fn exact_split(&self) -> Result<()> {
        let parts = self.within.values().sum::<usize>() + self.across;
        if parts != self.excess {
            return Err(format!(
                "duplicate windows: the modules' parts and the cross-module part sum to {parts}, \
                 the windows count {}",
                self.excess
            )
            .into());
        }
        Ok(())
    }
}

#[cfg(test)]
pub fn measure(root: &Path) -> Result<Record> {
    measure_with_details(
        root,
        &crate::allowances::Allowances::read(root)?,
        &mut Details::default(),
    )
}

/// The source counters by module, and in `details` the sites behind them; an `unwrap` or
/// `expect` call is under an allowance when the innermost of `allowances` naming its lint
/// (`clippy::unwrap_used`, `clippy::expect_used`) states its reason. The counts are made by the
/// same lines whether or not a caller writes the sites.
pub fn measure_with_details(
    root: &Path,
    allowances: &Allowances,
    details: &mut Details,
) -> Result<Record> {
    let mut record = Record::default();
    // Each measured file's path and its tokens' lines, by the index `Duplicates` keeps.
    let mut measured: Vec<(String, Vec<usize>)> = Vec::new();
    // The modules by the index `Duplicates` keeps.
    let mut module_names: Vec<String> = Vec::new();
    let mut duplicates = Duplicates::default();
    let mut modules = Modules::default();
    modules.file(&root.join("src/lib.rs"), false)?;
    for file in rust_files(root)? {
        let relative = file.strip_prefix(root)?;
        let path = relative.to_string_lossy().replace('\\', "/");
        let module = module_of(&path)?;
        let text = std::fs::read_to_string(&file)?;
        let lines = text.lines().count();
        let entry = record.module(&module);
        if lines > 800 {
            details.files_over_800.push(LargeFile {
                path: path.clone(),
                lines,
            });
            entry.metrics.files_over_800 += 1;
        }
        if test_path(relative)
            || (modules.tests.contains(&file) && !modules.production.contains(&file))
        {
            continue;
        }
        let (production, tokens, lines) =
            inspect(&text).map_err(|error| format!("{path}: {error}"))?;
        entry.metrics.functions_over_60 += production.long_functions;
        for (name, line, body) in production.long {
            details.functions_over_60.push(Function {
                path: path.clone(),
                name,
                line,
                lines: body,
            });
        }
        for index in unwrap_indices(&tokens) {
            let call = Call {
                path: path.clone(),
                line: lines.get(index).copied().unwrap_or_default(),
                call: tokens.get(index).cloned().unwrap_or_default(),
            };
            let lint = if call.call.ends_with("unwrap") {
                "clippy::unwrap_used"
            } else {
                "clippy::expect_used"
            };
            if allowances.cover(&path, call.line, &[lint]) == Cover::Reasoned {
                entry.metrics.unwrap_expect_allowed += 1;
                details.unwrap_expect_allowed.push(call);
            } else {
                entry.metrics.unwrap_expect_no_allowance += 1;
                details.unwrap_expect_no_allowance.push(call);
            }
        }
        let module_index = match module_names.iter().position(|name| *name == module) {
            Some(index) => index,
            None => {
                module_names.push(module);
                module_names.len() - 1
            }
        };
        duplicates.add(measured.len(), module_index, &tokens);
        measured.push((path, lines));
    }
    let line_of = |file: usize, index: usize| {
        measured
            .get(file)
            .map(|(path, lines)| (path.clone(), lines.get(index).copied().unwrap_or_default()))
            .unwrap_or_default()
    };
    for &(file, index, first_file, first_index) in &duplicates.hits {
        let (path, line) = line_of(file, index);
        let (first_path, first_line) = line_of(first_file, first_index);
        details.duplicate_windows_40.push(Repeat {
            path,
            line,
            first_path,
            first_line,
        });
    }
    for (index, name) in module_names.iter().enumerate() {
        record.module(name).metrics.duplicate_windows_40 =
            duplicates.within.get(&index).copied().unwrap_or_default();
    }
    record.tree.duplicate_windows_40_across_modules = duplicates.across;
    duplicates.exact_split()?;
    Ok(record)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_only_external_modules_are_excluded_but_shared_and_orphan_code_counts() -> Result<()> {
        let fixture = crate::test_support::fixture()?;
        let src = fixture.path.join("src");
        std::fs::write(
            src.join("lib.rs"),
            r#"
            #[cfg(test)] mod checks;
            #[path = "shared.rs"] mod live;
            #[cfg(test)] #[path = "shared.rs"] mod checking;
        "#,
        )?;
        std::fs::write(
            src.join("checks.rs"),
            "fn check() { x.unwrap(); } mod nested;",
        )?;
        std::fs::create_dir(src.join("checks"))?;
        std::fs::write(src.join("checks/nested.rs"), "fn check() { x.unwrap(); }")?;
        std::fs::write(src.join("shared.rs"), "fn shared() { x.unwrap(); }")?;
        std::fs::write(
            src.join("orphan.rs"),
            "fn unlinked() { x.expect(\"message\"); }",
        )?;
        assert_eq!(
            measure(&fixture.path)?
                .totals()
                .metrics
                .unwrap_expect_no_allowance,
            2
        );
        Ok(())
    }

    #[test]
    fn physical_file_threshold_includes_tests_and_exempts_no_path() -> Result<()> {
        let fixture = crate::test_support::fixture()?;
        let src = fixture.path.join("src");
        std::fs::write(src.join("lib.rs"), "#[cfg(test)] mod checks;\n")?;
        std::fs::write(src.join("checks.rs"), "// test code\n".repeat(801))?;
        std::fs::write(src.join("small.rs"), "// line\n".repeat(800))?;
        let wordlists = src.join("compat/bip39/wordlists");
        std::fs::create_dir_all(&wordlists)?;
        std::fs::write(wordlists.join("english.rs"), "// data\n".repeat(801))?;
        std::fs::write(wordlists.join("new_code.rs"), "// code\n".repeat(801))?;
        let mut details = Details::default();
        let snapshot = measure_with_details(
            &fixture.path,
            &crate::allowances::Allowances::read(&fixture.path)?,
            &mut details,
        )?
        .totals();
        assert_eq!(snapshot.metrics.files_over_800, 3);
        let paths: Vec<&str> = details
            .files_over_800
            .iter()
            .map(|file| file.path.as_str())
            .collect();
        assert_eq!(
            paths,
            [
                "src/checks.rs",
                "src/compat/bip39/wordlists/english.rs",
                "src/compat/bip39/wordlists/new_code.rs"
            ]
        );
        Ok(())
    }

    #[test]
    fn calls_in_macros_count_but_comments_strings_fields_and_test_code_do_not() -> Result<()> {
        let (_, tokens, _) = inspect(
            r###"
            /// .unwrap() must not count
            fn live() {
                // value.expect("comment")
                let _ = r#"value.unwrap()"#;
                let _ = value.unwrap;
                let _ = value.unwrap_or(0);
                value.unwrap();
                wrap!(value.expect("message"));
                Option::unwrap(value);
                value.expect::<u8>("message");
                value.r#unwrap();
                #[cfg(test)] value.unwrap();
            }
            #[cfg(test)] mod checks { fn check() { value.unwrap(); } }
            #[test] fn check() { value.unwrap(); }
            #[cfg(all(test, feature = "a"))] fn hidden() { value.unwrap(); }
            #[cfg(any(test, feature = "a"))] fn maybe_live() { value.unwrap(); }
            #[cfg(not(test))] fn live_without_tests() { value.unwrap(); }
        "###,
        )?;
        assert_eq!(unwraps(&tokens), 7);
        Ok(())
    }

    #[test]
    fn function_body_threshold_includes_braces_but_excludes_test_methods() -> Result<()> {
        let small = format!("fn small() {{\n{}}}", "\n".repeat(58));
        let large = format!("fn large() {{\n{}}}", "\n".repeat(59));
        assert_eq!(inspect(&small)?.0.long_functions, 0);
        assert_eq!(inspect(&large)?.0.long_functions, 1);
        assert_eq!(
            inspect(&format!("#[cfg(test)] {large}"))?.0.long_functions,
            0
        );
        assert_eq!(
            inspect(&format!("impl X {{ #[cfg(test)] {large} }}"))?
                .0
                .long_functions,
            0
        );
        assert_eq!(
            inspect(&format!("trait X {{ {large} }}"))?.0.long_functions,
            1
        );
        Ok(())
    }

    /// The sites `--details` writes are the sites the counters count: one list per counter, of
    /// the counter's length, each site at its file and line, and the snapshot the same as the one
    /// measured without a caller for the sites.
    #[test]
    fn the_details_list_every_counted_site_and_move_no_count() -> Result<()> {
        let fixture = crate::test_support::fixture()?;
        let src = fixture.path.join("src");
        let long = format!("fn long() {{\n{}}}\n", "\n".repeat(59));
        let repeated: String = (0..45).map(|index| format!("t{index} ")).collect();
        std::fs::write(
            src.join("lib.rs"),
            format!("mod other;\n{long}fn calls() {{\n    x.unwrap();\n    #[allow(clippy::expect_used, reason = \"planted\")] y.expect(\"m\");\n}}\nmacro_rules! a {{ () => {{ {repeated} }} }}\n"),
        )?;
        std::fs::write(
            src.join("other.rs"),
            format!("macro_rules! b {{ () => {{ {repeated} }} }}\n#[cfg(test)] fn hidden() {{ z.unwrap(); }}\n"),
        )?;
        let mut details = Details::default();
        let allowances = crate::allowances::Allowances::read(&fixture.path)?;
        let record = measure_with_details(&fixture.path, &allowances, &mut details)?;
        assert_eq!(record, measure(&fixture.path)?);
        let snapshot = record.totals();
        assert_eq!(
            details.disagreements(&snapshot.metrics),
            Vec::<String>::new()
        );
        assert_eq!(snapshot.metrics.functions_over_60, 1);
        assert_eq!(
            details.functions_over_60,
            [Function {
                path: "src/lib.rs".into(),
                name: "long".into(),
                line: 2,
                lines: 61
            }]
        );
        let calls = |calls: &[Call]| {
            calls
                .iter()
                .map(|call| (call.path.clone(), call.line, call.call.clone()))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            calls(&details.unwrap_expect_no_allowance),
            [("src/lib.rs".into(), 64, "unwrap".into())]
        );
        assert_eq!(
            calls(&details.unwrap_expect_allowed),
            [("src/lib.rs".into(), 65, "expect".into())]
        );
        // The 45-token run in other.rs repeats lib.rs's, so its 40-token windows are excess.
        assert!(snapshot.metrics.duplicate_windows_40 > 0);
        assert!(details
            .duplicate_windows_40
            .iter()
            .all(|repeat| repeat.path == "src/other.rs"
                && repeat.line == 1
                && repeat.first_path == "src/lib.rs"
                && repeat.first_line == 67));
        std::fs::remove_dir_all(&fixture.path)?;
        Ok(())
    }

    #[test]
    fn duplicate_windows_count_repeated_occurrences_without_cross_file_windows() {
        let tokens: Vec<_> = (0..41).map(|index| format!("token{index}")).collect();
        let mut duplicates = Duplicates::default();
        duplicates.add(0, 0, &tokens[..39]);
        duplicates.add(1, 0, &tokens[39..]);
        assert_eq!(duplicates.excess, 0);
        duplicates.add(2, 0, &tokens);
        assert_eq!(duplicates.excess, 0);
        duplicates.add(3, 0, &tokens);
        assert_eq!(duplicates.excess, 2);
        assert_eq!(duplicates.hits, [(3, 0, 2, 0), (3, 1, 2, 1)]);
        assert_ne!(
            window_hash(&["ab".into(), "c".into()]),
            window_hash(&["a".into(), "bc".into()])
        );
    }

    #[test]
    fn a_split_whose_parts_do_not_sum_to_the_windows_count_is_refused() -> Result<()> {
        let tokens: Vec<_> = (0..40).map(|index| format!("token{index}")).collect();
        let mut duplicates = Duplicates::default();
        duplicates.add(0, 0, &tokens);
        duplicates.add(1, 1, &tokens);
        duplicates.exact_split()?;
        // A part lost by a later edit of `add` is named, never written as a record.
        duplicates.across = 0;
        let words = duplicates
            .exact_split()
            .err()
            .map(|error| error.to_string())
            .unwrap_or_default();
        assert_eq!(
            words,
            "duplicate windows: the modules' parts and the cross-module part sum to 0, the \
             windows count 1"
        );
        Ok(())
    }

    fn excess(texts: &[&str]) -> Result<usize> {
        let mut duplicates = Duplicates::default();
        for (file, text) in texts.iter().enumerate() {
            duplicates.add(file, 0, &inspect(text)?.1);
        }
        Ok(duplicates.excess)
    }

    /// A `#[must_use]` line is no token of a window: a short run that two places share does not
    /// become a duplicate because each gains the attribute, and the attribute's message is
    /// omitted with it.
    #[test]
    fn a_must_use_line_makes_no_duplicate_window() -> Result<()> {
        // 38 tokens apiece: under 40, so the shared run is no window on its own.
        let plain = "fn f(a: u8, b: u8) -> u8 { let c = a + b; let d = c * 2; let e = d; e - 1 }";
        assert_eq!(inspect(plain)?.1.len(), 38);
        assert_eq!(excess(&[plain, plain])?, 0);
        let marked = format!("#[must_use] {plain}");
        assert_eq!(inspect(&marked)?.1.len(), 38);
        assert_eq!(excess(&[&marked, &marked])?, 0);
        let message = format!("#[must_use = \"the sum\"] {plain}");
        assert_eq!(inspect(&message)?.1.len(), 38);
        assert_eq!(excess(&[&message, &marked])?, 0);
        // Any other attribute stays a token of the run.
        let inline = format!("#[inline] {plain}");
        assert_eq!(inspect(&inline)?.1.len(), 42);
        assert_eq!(excess(&[&inline, &inline])?, 3);
        Ok(())
    }

    /// Two functions written twice still count when only their attributes differ, whichever
    /// attributes those are.
    #[test]
    fn functions_that_differ_in_their_attributes_alone_still_count_as_written_twice() -> Result<()>
    {
        let body: String = (0..45)
            .map(|index| format!("let v{index} = {index}; "))
            .collect();
        let plain = format!("fn f() {{ {body} }}");
        let marked = format!("#[must_use] fn f() {{ {body} }}");
        let inline = format!("#[inline] #[cfg(feature = \"a\")] fn f() {{ {body} }}");
        let alone = excess(&[&plain, &plain])?;
        assert!(alone > 0);
        assert_eq!(excess(&[&plain, &marked])?, alone);
        assert_eq!(excess(&[&marked, &marked])?, alone);
        assert!(excess(&[&plain, &inline])? > 0);
        Ok(())
    }

    /// A tiny deterministic generator (xorshift), so a failing case is reproduced by its seed.
    struct Generator(u64);

    impl Generator {
        fn next(&mut self, below: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 % below as u64) as usize
        }
    }

    /// The oracle: every 40-token window of every file, by its tokens, counted by module; the
    /// tree's count `sum (k - 1)`, each module's `sum (k_m - 1)` and the cross-module
    /// `sum (M - 1)`, by the definition alone and no code of the tool.
    fn oracle(files: &[(usize, Vec<String>)]) -> (usize, BTreeMap<usize, usize>, usize) {
        let mut counts: BTreeMap<Vec<String>, BTreeMap<usize, usize>> = BTreeMap::new();
        for (module, tokens) in files {
            for window in tokens.windows(40) {
                *counts
                    .entry(window.to_vec())
                    .or_default()
                    .entry(*module)
                    .or_default() += 1;
            }
        }
        let mut total = 0;
        let mut within = BTreeMap::new();
        let mut across = 0;
        for by_module in counts.values() {
            total += by_module.values().sum::<usize>() - 1;
            across += by_module.len() - 1;
            for (module, count) in by_module {
                *within.entry(*module).or_default() += count - 1;
            }
        }
        within.retain(|_, count| *count > 0);
        (total, within, across)
    }

    /// For generated token streams over a few modules, the modules' parts and the cross-module
    /// part sum to the tree's count, and each equals the oracle's.
    #[test]
    fn the_duplicate_windows_split_by_module_sums_to_the_trees_count() {
        let mut cases = 0;
        let mut split = 0;
        for seed in 1..=400_u64 {
            let mut generator = Generator(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
            // A small pool of runs, so the same windows recur within and across modules.
            let pool: Vec<Vec<String>> = (0..3)
                .map(|run| (0..45).map(|index| format!("r{run}t{index}")).collect())
                .collect();
            let files: Vec<(usize, Vec<String>)> = (0..1 + generator.next(6))
                .map(|_| {
                    let module = generator.next(3);
                    let mut tokens = Vec::new();
                    for _ in 0..generator.next(4) {
                        match generator.next(3) {
                            0 => tokens.extend(
                                (0..generator.next(20)).map(|_| format!("x{}", generator.next(2))),
                            ),
                            _ => {
                                let run = &pool[generator.next(pool.len())];
                                let start = generator.next(6);
                                tokens.extend(run[start..].iter().cloned());
                            }
                        }
                    }
                    (module, tokens)
                })
                .collect();
            let mut duplicates = Duplicates::default();
            for (file, (module, tokens)) in files.iter().enumerate() {
                duplicates.add(file, *module, tokens);
            }
            let (total, within, across) = oracle(&files);
            assert_eq!(duplicates.excess, total, "seed {seed}: the tree's count");
            let measured: BTreeMap<usize, usize> = duplicates
                .within
                .iter()
                .filter(|(_, count)| **count > 0)
                .map(|(module, count)| (*module, *count))
                .collect();
            assert_eq!(measured, within, "seed {seed}: the modules' parts");
            assert_eq!(
                duplicates.across, across,
                "seed {seed}: the cross-module part"
            );
            assert_eq!(
                duplicates.within.values().sum::<usize>() + duplicates.across,
                duplicates.excess,
                "seed {seed}: the parts"
            );
            cases += 1;
            split += usize::from(across > 0 && within.values().sum::<usize>() > 0);
        }
        // The generated cases reach both parts at once, not only one side of the split.
        assert_eq!(cases, 400);
        assert!(split > 50, "only {split} cases held both parts");
    }

    /// The source walk files each counter under the module that holds the file, `crate` for the
    /// files directly in `src/`, and the modules' sums are the tree's.
    #[test]
    fn the_source_counters_are_filed_under_the_module_of_their_file() -> Result<()> {
        let fixture = crate::test_support::fixture()?;
        let src = fixture.path.join("src");
        let repeated: String = (0..45).map(|index| format!("t{index} ")).collect();
        std::fs::write(
            src.join("lib.rs"),
            format!("mod a;\nmod b;\nfn root() {{ x.unwrap(); }}\nmacro_rules! m {{ () => {{ {repeated} }} }}\n"),
        )?;
        std::fs::create_dir(src.join("a"))?;
        std::fs::write(
            src.join("a.rs"),
            format!("mod inner;\nfn one() {{ x.expect(\"m\"); }}\nmacro_rules! n {{ () => {{ {repeated} }} }}\n"),
        )?;
        std::fs::write(src.join("a/inner.rs"), "fn two() { x.unwrap(); }\n")?;
        std::fs::write(
            src.join("b.rs"),
            format!("macro_rules! o {{ () => {{ {repeated} {repeated} }} }}\n"),
        )?;
        // A directory `src/b/` with a file repeating the run: a window across two modules.
        std::fs::create_dir(src.join("b"))?;
        std::fs::write(
            src.join("b/deep.rs"),
            format!("macro_rules! p {{ () => {{ {repeated} }} }}\n"),
        )?;
        let record = measure(&fixture.path)?;
        assert_eq!(
            record.modules.keys().collect::<Vec<_>>(),
            ["a", "b", "crate"]
        );
        assert!(record.tree.duplicate_windows_40_across_modules > 0);
        assert_eq!(record.modules["b"].metrics.duplicate_windows_40, 0);
        std::fs::remove_file(src.join("b/deep.rs"))?;
        std::fs::remove_dir(src.join("b"))?;
        let record = measure(&fixture.path)?;
        // `src/a.rs` and `src/b.rs` stand directly in `src/`: the module `crate` holds them, and
        // the directory `src/a/` is the module `a`.
        assert_eq!(
            record.modules["crate"].metrics.unwrap_expect_no_allowance,
            2
        );
        assert_eq!(record.modules["a"].metrics.unwrap_expect_no_allowance, 1);
        assert_eq!(record.modules.keys().collect::<Vec<_>>(), ["a", "crate"]);
        // lib.rs, a.rs and b.rs repeat one run inside `crate`; `a` repeats nothing.
        assert!(record.modules["crate"].metrics.duplicate_windows_40 > 0);
        assert_eq!(record.modules["a"].metrics.duplicate_windows_40, 0);
        assert_eq!(record.tree.duplicate_windows_40_across_modules, 0);
        let mut whole = Duplicates::default();
        for (file, text) in [
            std::fs::read_to_string(src.join("a.rs"))?,
            std::fs::read_to_string(src.join("a/inner.rs"))?,
            std::fs::read_to_string(src.join("b.rs"))?,
            std::fs::read_to_string(src.join("lib.rs"))?,
        ]
        .iter()
        .enumerate()
        {
            whole.add(file, 0, &inspect(text)?.1);
        }
        assert_eq!(record.totals().metrics.duplicate_windows_40, whole.excess);
        std::fs::remove_dir_all(&fixture.path)?;
        Ok(())
    }

    #[test]
    fn only_paths_under_a_tests_component_are_test_paths() {
        assert!(test_path(Path::new("src/example/tests/check.rs")));
        assert!(!test_path(Path::new("src/contest.rs")));
    }
}
