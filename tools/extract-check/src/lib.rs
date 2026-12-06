//! The extraction check for a function cut (#1317): inline and compare.
//!
//! A cut moves stretches of a function's body into new private functions and puts one call in
//! each place. For every function whose body differs between a base and a head, this check puts
//! the body of each function the head adds back at its call, by the rules below, and compares
//! the result with the base's body as token trees of the parsed code (comments and layout do
//! not count; every token does). Equal: PASS. Anything else: REFUSED, with the place and the
//! reason, and the change is read by a person.
//!
//! A call is put back only in these shapes:
//! - the call is `h(..)`, `Self::h(..)` or `self.h(..)` of a function the head adds in the same
//!   module (and, for the last two, the same `impl` block); the added function is private, plain
//!   (not `async`, `const`, `unsafe` or `extern`), has no generic parameters (an `impl Trait`
//!   among them) and no attribute but its documentation, and every parameter is a plain name;
//!   a receiver is written as the caller's is;
//! - each argument is a plain place bound to the parameter of its own name, at its position:
//!   `p`, `&p` or `&mut p` for a parameter `p`, or a field path ending in `.p` (`self.p`,
//!   `&self.p`), which is put in place of `p` only when neither the added function nor the
//!   caller binds a `p` and the added function names none inside a macro; a borrow is bound
//!   only to a parameter of the same reference type (`&` to `&T`, `&mut` to `&mut T`);
//! - the call stands as a whole statement (`h(..);` with no return type, or `h(..)?;` whose tail
//!   is `Ok(())`), as the initialiser of one `let` whose pattern is a name or a tuple of names
//!   (`let v = h(..);`, `let (a, b) = h(..)?;`: the added function's tail is exactly those names
//!   in that order, wrapped in `Ok(..)` or `Some(..)` with `?`), or as the function's tail
//!   (`h(..)` with the return type written as the caller's);
//! - with `?` the added function returns the caller's `Result` (or `Option`) type, its path
//!   and every type argument after the value type written the same, every `return` in it is a
//!   `return Err(..)` or `return None`, and the call is not inside a closure or an async block;
//!   without `?` (outside the tail shape) it holds no `return` and no `?` (a `?` token inside a
//!   macro's call counts; one inside a string literal, `"{:?}"`, does not);
//! - no name the added function reads freely (a format string's captured names among them,
//!   and those of the added functions it puts back in turn) is a local, a generic parameter or
//!   an item of the caller, or a local an added function put back earlier in the same body
//!   binds at the caller's level; no local of its top level is named again after the call, and
//!   no added name is already a name in the base file (a new item could shadow an import there).
//!
//! Every other shape is REFUSED, never guessed.
//!
//! What a PASS says, and no more: with every call put back by those rules, the changed
//! function's body is the base's body token for token. So it writes the base's statements in
//! the base's order, and it is the base's program unless one of the things below changes what a
//! token means there; the PASS lists those it can see by name, and a reader judges each:
//! - a local that now lives inside an added function (a by-value parameter, a receiver taken
//!   by value, a `let` of its top level) is dropped at that function's end, earlier than
//!   before: each PASS lists them by name, and the check refuses one whose type or initialising
//!   method is in the guard list (`--guard`, beside the defaults: `MutexGuard`,
//!   `RwLockReadGuard`, `RwLockWriteGuard`, `Ref`, `RefMut`, `File`, `.lock()`, `.read()`,
//!   `.write()`, `.borrow()`, `.borrow_mut()`, `.try_lock()`); a reader checks every listed name
//!   that holds a guard, a lock or a file the list does not name, and the temporaries of an
//!   added function's tail, which drop at its end;
//! - a parameter's type is not compared with the argument's: a value passed by reference where
//!   the base used it in place is read as `&T` where the base read `T`, so a trait implemented
//!   differently for the two (a `Debug` or `Display` written by hand, a `{:p}` format) makes
//!   another program; each PASS lists those parameters; a plain argument the compiler coerces
//!   (`&String` to `&str`, `&Vec<T>` to `&[T]`, an unsizing) is not listed either;
//! - a type the added function's signature writes (a parameter's, a `let` call's return) is not
//!   compared with the type the base left to inference: an integer literal or an `as _` that
//!   the signature now fixes can take another width, so the program can differ where the
//!   compiler accepts both; each PASS lists every such type;
//! - macros are compared as written, not as expanded: a macro whose expansion returns or
//!   propagates without a `return` or `?` written in its call is read as neither; each PASS
//!   lists, by the path it is called by, every macro an added function calls (one called inside
//!   another macro's or an attribute's tokens among them) and every attribute on its code that
//!   the compiler does not read itself (an attribute macro), but the standard macros this check
//!   knows (`format!`, `println!`, `vec!`, `assert!` and the like: `KNOWN_MACROS`) called by
//!   their name alone or after `std::`, `core::` or `alloc::`; a known name that the file
//!   defines with `macro_rules!` or imports by a `use` from outside the standard library is
//!   listed when called by that name alone; one a glob import brings, one a `macro_rules!` of
//!   another file brings into textual scope (a parent module's file ahead of its `mod` line)
//!   and one a `#[macro_use]` module or crate brings are not told apart: the check does not
//!   read a macro that another file defines or imports under a standard name, and a test of
//!   the tool (`tests/lists.rs`) fails if a file under `src/` defines a `macro_rules!` of a
//!   `KNOWN_MACROS` name or carries a `#[macro_use]`;
//! - a `Result` alias is taken to name its value type first;
//! - a pattern name that opens with a capital letter is read as a constant or a unit variant
//!   (`None`), never a binding (the parser cannot tell them apart; the compiler warns of such a
//!   binding);
//! - a glob import (`use super::*`) in another file that an added name now shadows, and a method
//!   call in another file (a child module's) that a new inherent method now answers ahead of a
//!   trait's, are not searched; only the file the function is in.

use proc_macro2::{Delimiter, Spacing, TokenStream, TokenTree};
use quote::ToTokens;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use syn::visit::{self, Visit};
use syn::visit_mut::{self, VisitMut};
use syn::{
    Attribute, Block, Expr, FnArg, GenericArgument, GenericParam, Item, Pat, PathArguments,
    ReturnType, Signature, Stmt, Type, Visibility,
};

/// The macros whose expansion this check knows neither returns nor propagates; any other macro
/// an added function calls is listed with the PASS.
pub const KNOWN_MACROS: &[&str] = &[
    "assert",
    "assert_eq",
    "assert_ne",
    "cfg",
    "column",
    "concat",
    "debug_assert",
    "debug_assert_eq",
    "debug_assert_ne",
    "env",
    "eprint",
    "eprintln",
    "file",
    "format",
    "format_args",
    "line",
    "matches",
    "module_path",
    "panic",
    "print",
    "println",
    "stringify",
    "todo",
    "unimplemented",
    "unreachable",
    "vec",
    "write",
    "writeln",
];

/// The names that stand before `!(..)` as an operator's operand, never a macro's name.
const NOT_MACRO_NAMES: &[&str] = &[
    "as", "async", "await", "box", "break", "dyn", "else", "for", "if", "impl", "in", "let",
    "loop", "match", "move", "mut", "ref", "return", "unsafe", "where", "while", "yield",
];

/// The attributes the compiler reads itself, which expand to no code: any other attribute on
/// code of an added function can be a macro and is listed with the PASS.
const INERT_ATTRIBUTES: &[&str] = &[
    "allow",
    "cfg",
    "cold",
    "deny",
    "deprecated",
    "doc",
    "expect",
    "forbid",
    "inline",
    "must_use",
    "track_caller",
    "warn",
];

/// What a PASS lists for a macro called by this path, or nothing when the check knows the
/// macro: a name of `KNOWN_MACROS` written alone (and not defined or imported as a macro in the
/// file: `shadowed`) or after `std::`, `core::` or `alloc::`. Any other path is listed whole.
fn listed_macro(segs: &[String], shadowed: &BTreeSet<String>) -> Option<String> {
    let last = segs.last()?;
    let known = KNOWN_MACROS.contains(&last.as_str())
        && match segs {
            [_] => !shadowed.contains(last),
            [root, _] => matches!(root.as_str(), "std" | "core" | "alloc"),
            _ => false,
        };
    (!known).then(|| format!("{}!", segs.join("::")))
}

/// The macros called inside a macro's or an attribute's tokens, which the parser leaves
/// unparsed: a path, a lone `!` and a delimited group, at any depth.
fn macros_in_tokens(ts: TokenStream, shadowed: &BTreeSet<String>, out: &mut Vec<String>) {
    let tokens: Vec<TokenTree> = ts.into_iter().collect();
    for (k, t) in tokens.iter().enumerate() {
        if let TokenTree::Group(g) = t {
            macros_in_tokens(g.stream(), shadowed, out);
        }
        let (TokenTree::Ident(i), Some(TokenTree::Punct(p)), Some(TokenTree::Group(_))) =
            (t, tokens.get(k + 1), tokens.get(k + 2))
        else {
            continue;
        };
        let name = i.to_string();
        if p.as_char() != '!'
            || p.spacing() != Spacing::Alone
            || NOT_MACRO_NAMES.contains(&name.as_str())
        {
            continue;
        }
        // the path before the name: `a::b::name`
        let mut segs = vec![name];
        let mut j = k;
        while let (Some(j1), Some(j2), Some(j3)) =
            (j.checked_sub(1), j.checked_sub(2), j.checked_sub(3))
        {
            match (tokens.get(j1), tokens.get(j2), tokens.get(j3)) {
                (
                    Some(TokenTree::Punct(c2)),
                    Some(TokenTree::Punct(c1)),
                    Some(TokenTree::Ident(seg)),
                ) if c2.as_char() == ':'
                    && c1.as_char() == ':'
                    && c1.spacing() == Spacing::Joint =>
                {
                    segs.insert(0, seg.to_string());
                    j = j3;
                }
                _ => break,
            }
        }
        if let Some(n) = listed_macro(&segs, shadowed) {
            out.push(n);
        }
    }
}

/// The macros of an added function's body a PASS lists: each macro called by a path the check
/// does not know, each macro called inside another macro's or an attribute's tokens, and each
/// attribute the compiler does not read itself (an attribute macro).
struct Mac<'a> {
    found: &'a mut Vec<String>,
    shadowed: &'a BTreeSet<String>,
}

impl<'ast> Visit<'ast> for Mac<'_> {
    fn visit_macro(&mut self, m: &'ast syn::Macro) {
        let segs: Vec<String> = m
            .path
            .segments
            .iter()
            .map(|s| s.ident.to_string())
            .collect();
        if let Some(n) = listed_macro(&segs, self.shadowed) {
            self.found.push(n);
        }
        macros_in_tokens(m.tokens.clone(), self.shadowed, self.found);
        visit::visit_macro(self, m);
    }
    fn visit_attribute(&mut self, a: &'ast Attribute) {
        let segs: Vec<String> = a
            .path()
            .segments
            .iter()
            .map(|s| s.ident.to_string())
            .collect();
        let inert = match segs.as_slice() {
            [one] => INERT_ATTRIBUTES.contains(&one.as_str()),
            [root, ..] => matches!(root.as_str(), "rustfmt" | "clippy"),
            [] => false,
        };
        if !inert {
            self.found.push(format!("#[{}]", segs.join("::")));
        }
        if let syn::Meta::List(l) = &a.meta {
            macros_in_tokens(l.tokens.clone(), self.shadowed, self.found);
        }
        visit::visit_attribute(self, a);
    }
}

/// The names a file defines as a macro (`macro_rules!`) or imports by a `use` from outside the
/// standard library, anywhere in it: a call of a `KNOWN_MACROS` name written alone is then
/// listed (a glob import, `#[macro_use]` and a `macro_rules!` of another file are not read).
fn shadowed_macros(file: &syn::File) -> BTreeSet<String> {
    fn use_names(t: &syn::UseTree, prefix: &mut Vec<String>, out: &mut BTreeSet<String>) {
        let from_std = matches!(
            prefix.first().map(String::as_str),
            Some("std" | "core" | "alloc")
        );
        match t {
            syn::UseTree::Path(p) => {
                prefix.push(p.ident.to_string());
                use_names(&p.tree, prefix, out);
                prefix.pop();
            }
            syn::UseTree::Name(n) => {
                if !from_std {
                    out.insert(n.ident.to_string());
                }
            }
            syn::UseTree::Rename(r) => {
                if !from_std || r.ident != r.rename {
                    out.insert(r.rename.to_string());
                }
            }
            syn::UseTree::Glob(_) => {}
            syn::UseTree::Group(g) => {
                for item in &g.items {
                    use_names(item, prefix, out);
                }
            }
        }
    }
    struct S(BTreeSet<String>);
    impl<'ast> Visit<'ast> for S {
        fn visit_item_macro(&mut self, i: &'ast syn::ItemMacro) {
            if i.mac.path.is_ident("macro_rules") {
                if let Some(n) = &i.ident {
                    self.0.insert(n.to_string());
                }
            }
            visit::visit_item_macro(self, i);
        }
        fn visit_item_use(&mut self, u: &'ast syn::ItemUse) {
            use_names(&u.tree, &mut Vec::new(), &mut self.0);
        }
    }
    let mut s = S(BTreeSet::new());
    s.visit_file(file);
    s.0
}

/// The guard names: a local of one of these types, or initialised by one of these methods,
/// whose drop a cut would move is refused.
#[derive(Clone, Debug)]
pub struct Options {
    pub guard_types: BTreeSet<String>,
    pub guard_methods: BTreeSet<String>,
}

impl Default for Options {
    fn default() -> Self {
        let types = [
            "MutexGuard",
            "RwLockReadGuard",
            "RwLockWriteGuard",
            "Ref",
            "RefMut",
            "File",
        ];
        let methods = ["lock", "read", "write", "borrow", "borrow_mut", "try_lock"];
        Options {
            guard_types: types.iter().map(|s| s.to_string()).collect(),
            guard_methods: methods.iter().map(|s| s.to_string()).collect(),
        }
    }
}

/// One verdict: a changed function whose body, its added calls put back, is its base body token
/// for token, with the lists a reader judges (the header's last part); or a refusal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    Pass {
        place: String,
        dropped: Vec<String>,
        borrowed: Vec<String>,
        fixed: Vec<String>,
        macros: Vec<String>,
    },
    Refused {
        place: String,
        reason: String,
    },
}

impl Verdict {
    pub fn is_pass(&self) -> bool {
        matches!(self, Verdict::Pass { .. })
    }
}

impl std::fmt::Display for Verdict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Verdict::Pass {
                place,
                dropped,
                borrowed,
                fixed,
                macros,
            } => {
                let list = |v: &Vec<String>| {
                    if v.is_empty() {
                        "none".to_string()
                    } else {
                        v.join(", ")
                    }
                };
                write!(
                    f,
                    "PASS {place} (locals whose drop moved: {}; parameters passed by reference: {}; \
                     types the added functions' signatures write: {}; macros read as written: {})",
                    list(dropped),
                    list(borrowed),
                    list(fixed),
                    list(macros)
                )
            }
            Verdict::Refused { place, reason } => write!(f, "REFUSED ({place}: {reason})"),
        }
    }
}

/// A function of a file: free, in an `impl` block or a trait's default body.
#[derive(Clone)]
struct Func {
    module: String,
    owner: Option<String>,
    in_trait: bool,
    owner_generics: Vec<String>,
    attrs: Vec<Attribute>,
    vis: Visibility,
    sig: Signature,
    block: Block,
}

impl Func {
    fn key(&self) -> String {
        key_of(
            &self.module,
            self.owner.as_deref(),
            &self.sig.ident.to_string(),
        )
    }

    fn label(&self) -> String {
        match &self.owner {
            Some(o) => format!("{} {{ fn {} }}", o.trim_end_matches(" { }"), self.sig.ident),
            None => format!("fn {}", self.sig.ident),
        }
    }

    fn line(&self) -> usize {
        self.sig.ident.span().start().line
    }

    /// The function less its body and its documentation: what a cut must not change.
    fn outline(&self) -> String {
        let attrs = strip_docs(&self.attrs);
        let mut ts = TokenStream::new();
        for a in &attrs {
            a.to_tokens(&mut ts);
        }
        self.vis.to_tokens(&mut ts);
        self.sig.to_tokens(&mut ts);
        ts.to_string()
    }

    fn whole(&self) -> String {
        format!("{} {}", self.outline(), self.block.to_token_stream())
    }
}

fn key_of(module: &str, owner: Option<&str>, name: &str) -> String {
    format!("{module} | {} | {name}", owner.unwrap_or("-"))
}

fn strip_docs(attrs: &[Attribute]) -> Vec<Attribute> {
    attrs
        .iter()
        .filter(|a| !a.path().is_ident("doc"))
        .cloned()
        .collect()
}

fn generic_names(g: &syn::Generics) -> Vec<String> {
    g.params
        .iter()
        .filter_map(|p| match p {
            GenericParam::Type(t) => Some(t.ident.to_string()),
            GenericParam::Const(c) => Some(c.ident.to_string()),
            GenericParam::Lifetime(_) => None,
        })
        .collect()
}

#[derive(Default)]
struct Parsed {
    funcs: Vec<Func>,
    others: Vec<String>,
}

fn collect(items: &[Item], module: &str, out: &mut Parsed) {
    for item in items {
        match item {
            Item::Fn(f) => out.funcs.push(Func {
                module: module.to_string(),
                owner: None,
                in_trait: false,
                owner_generics: Vec::new(),
                attrs: f.attrs.clone(),
                vis: f.vis.clone(),
                sig: f.sig.clone(),
                block: (*f.block).clone(),
            }),
            Item::Impl(i) => {
                let mut head = i.clone();
                head.items.clear();
                head.attrs = strip_docs(&head.attrs);
                let header = head.to_token_stream().to_string();
                out.others.push(format!("{module} {header}"));
                for it in &i.items {
                    match it {
                        syn::ImplItem::Fn(f) => out.funcs.push(Func {
                            module: module.to_string(),
                            owner: Some(header.clone()),
                            in_trait: false,
                            owner_generics: generic_names(&i.generics),
                            attrs: f.attrs.clone(),
                            vis: f.vis.clone(),
                            sig: f.sig.clone(),
                            block: f.block.clone(),
                        }),
                        other => out
                            .others
                            .push(format!("{module} {header} {}", undocumented(other))),
                    }
                }
            }
            Item::Trait(t) => {
                let mut head = t.clone();
                head.items.clear();
                head.attrs = strip_docs(&head.attrs);
                let header = head.to_token_stream().to_string();
                out.others.push(format!("{module} {header}"));
                for it in &t.items {
                    match it {
                        syn::TraitItem::Fn(f) if f.default.is_some() => {
                            if let Some(block) = &f.default {
                                out.funcs.push(Func {
                                    module: module.to_string(),
                                    owner: Some(header.clone()),
                                    in_trait: true,
                                    owner_generics: generic_names(&t.generics),
                                    attrs: f.attrs.clone(),
                                    vis: Visibility::Inherited,
                                    sig: f.sig.clone(),
                                    block: block.clone(),
                                });
                            }
                        }
                        other => out
                            .others
                            .push(format!("{module} {header} {}", undocumented(other))),
                    }
                }
            }
            Item::Mod(m) => {
                let mut head = m.clone();
                head.attrs = strip_docs(&head.attrs);
                let inner = head.content.take();
                out.others
                    .push(format!("{module} {}", head.to_token_stream()));
                if let Some((_, items)) = inner {
                    collect(&items, &format!("{module}::{}", m.ident), out);
                }
            }
            other => out.others.push(format!("{module} {}", undocumented(other))),
        }
    }
}

/// An item's tokens with every `#[doc]` attribute left out, at any depth.
fn undocumented<T: ToTokens>(item: &T) -> String {
    fn walk(ts: TokenStream, out: &mut Vec<TokenTree>) {
        let trees: Vec<TokenTree> = ts.into_iter().collect();
        let mut k = 0;
        while k < trees.len() {
            if let TokenTree::Punct(p) = &trees[k] {
                if p.as_char() == '#' {
                    let mut j = k + 1;
                    if matches!(trees.get(j), Some(TokenTree::Punct(b)) if b.as_char() == '!') {
                        j += 1;
                    }
                    if let Some(TokenTree::Group(g)) = trees.get(j) {
                        if g.delimiter() == Delimiter::Bracket
                            && matches!(g.stream().into_iter().next(), Some(TokenTree::Ident(i)) if i == "doc")
                        {
                            k = j + 1;
                            continue;
                        }
                    }
                }
            }
            match &trees[k] {
                TokenTree::Group(g) => {
                    let mut inner = Vec::new();
                    walk(g.stream(), &mut inner);
                    out.push(TokenTree::Group(proc_macro2::Group::new(
                        g.delimiter(),
                        inner.into_iter().collect(),
                    )));
                }
                t => out.push(t.clone()),
            }
            k += 1;
        }
    }
    let mut out = Vec::new();
    walk(item.to_token_stream(), &mut out);
    out.into_iter().collect::<TokenStream>().to_string()
}

/// A token of a compared body, with the line it came from.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Tok {
    Open(char),
    Close(char),
    Ident(String),
    Punct(char, bool),
    Lit(String),
}

impl std::fmt::Display for Tok {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Tok::Open(c) | Tok::Close(c) => write!(f, "{c}"),
            Tok::Ident(s) | Tok::Lit(s) => write!(f, "{s}"),
            Tok::Punct(c, _) => write!(f, "{c}"),
        }
    }
}

fn flatten(ts: TokenStream, out: &mut Vec<(Tok, usize)>) {
    for tt in ts {
        let line = tt.span().start().line;
        match tt {
            TokenTree::Group(g) => {
                let (o, c) = match g.delimiter() {
                    Delimiter::Parenthesis => ('(', ')'),
                    Delimiter::Brace => ('{', '}'),
                    Delimiter::Bracket => ('[', ']'),
                    Delimiter::None => ('\u{2039}', '\u{203a}'),
                };
                out.push((Tok::Open(o), line));
                flatten(g.stream(), out);
                out.push((Tok::Close(c), g.span_close().start().line));
            }
            TokenTree::Ident(i) => out.push((Tok::Ident(i.to_string()), line)),
            TokenTree::Punct(p) => {
                out.push((Tok::Punct(p.as_char(), p.spacing() == Spacing::Joint), line))
            }
            TokenTree::Literal(l) => out.push((Tok::Lit(l.to_string()), line)),
        }
    }
}

fn idents_of(ts: TokenStream, out: &mut BTreeSet<String>) {
    for tt in ts {
        match tt {
            TokenTree::Group(g) => idents_of(g.stream(), out),
            TokenTree::Ident(i) => {
                out.insert(i.to_string());
            }
            TokenTree::Literal(l) => captures(&l.to_string(), out),
            TokenTree::Punct(_) => {}
        }
    }
}

/// The names a format string captures (`"{name}"`, `"{name:>8}"`): a literal inside a macro
/// may read a local by its name alone.
fn captures(literal: &str, out: &mut BTreeSet<String>) {
    let mut rest = literal;
    while let Some(k) = rest.find('{') {
        rest = &rest[k + 1..];
        if rest.starts_with('{') {
            rest = &rest[1..];
            continue;
        }
        let name: String = rest
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect();
        if name.starts_with(|c: char| c.is_alphabetic() || c == '_') {
            out.insert(name);
        }
    }
}

fn single_ident(e: &Expr) -> Option<String> {
    match e {
        Expr::Path(p) if p.qself.is_none() && p.attrs.is_empty() => {
            p.path.get_ident().map(|i| i.to_string())
        }
        _ => None,
    }
}

/// Whether a pattern's name binds: a name that opens with a capital letter is read as a
/// constant or a unit variant (`None`), which the parser cannot tell from a binding; a binding
/// so named is warned of by the compiler, and the crate refuses warnings.
fn binds(i: &syn::PatIdent) -> bool {
    !i.ident
        .to_string()
        .starts_with(|c: char| c.is_ascii_uppercase())
}

/// Every name a pattern binds.
fn pat_names(p: &Pat, out: &mut BTreeSet<String>) {
    struct V<'a>(&'a mut BTreeSet<String>);
    impl<'ast> Visit<'ast> for V<'_> {
        fn visit_pat_ident(&mut self, i: &'ast syn::PatIdent) {
            if binds(i) {
                self.0.insert(i.ident.to_string());
            }
            visit::visit_pat_ident(self, i);
        }
    }
    V(out).visit_pat(p);
}

/// Every name bound anywhere in a body, every item and `use` name in it, and every name a
/// macro in it holds (a macro may bind).
fn bound_anywhere(b: &Block) -> BTreeSet<String> {
    struct V(BTreeSet<String>);
    impl<'ast> Visit<'ast> for V {
        fn visit_pat_ident(&mut self, i: &'ast syn::PatIdent) {
            if binds(i) {
                self.0.insert(i.ident.to_string());
            }
            visit::visit_pat_ident(self, i);
        }
        fn visit_item(&mut self, i: &'ast Item) {
            idents_of(i.to_token_stream(), &mut self.0);
        }
    }
    let mut v = V(BTreeSet::new());
    v.visit_block(b);
    v.0
}

/// The names a stretch of code reads as single-segment paths, and every name inside its
/// macros (no scopes: a superset).
fn names_read<'a>(stmts: impl Iterator<Item = &'a Stmt>) -> BTreeSet<String> {
    struct V(BTreeSet<String>);
    impl<'ast> Visit<'ast> for V {
        fn visit_expr_path(&mut self, p: &'ast syn::ExprPath) {
            if let Some(i) = p.path.get_ident() {
                self.0.insert(i.to_string());
            }
            visit::visit_expr_path(self, p);
        }
        fn visit_macro(&mut self, m: &'ast syn::Macro) {
            idents_of(m.tokens.clone(), &mut self.0);
        }
    }
    let mut v = V(BTreeSet::new());
    for s in stmts {
        v.visit_stmt(s);
    }
    v.0
}

/// The names a body reads that no scope of its own binds (its parameters bound beforehand):
/// single-segment value paths, the head segment of a longer path or a type path, and every
/// name inside a macro.
fn free_names(b: &Block, params: &BTreeSet<String>) -> BTreeSet<String> {
    struct V {
        scopes: Vec<BTreeSet<String>>,
        free: BTreeSet<String>,
    }
    impl V {
        fn bound(&self, n: &str) -> bool {
            self.scopes.iter().any(|s| s.contains(n))
        }
        fn read(&mut self, n: String) {
            if !self.bound(&n) {
                self.free.insert(n);
            }
        }
        fn bind(&mut self, p: &Pat) {
            let mut names = BTreeSet::new();
            pat_names(p, &mut names);
            if let Some(top) = self.scopes.last_mut() {
                top.extend(names);
            }
        }
    }
    impl<'ast> Visit<'ast> for V {
        fn visit_block(&mut self, b: &'ast Block) {
            self.scopes.push(BTreeSet::new());
            for s in &b.stmts {
                match s {
                    Stmt::Local(l) => {
                        if let Some(init) = &l.init {
                            self.visit_expr(&init.expr);
                            if let Some((_, d)) = &init.diverge {
                                self.visit_expr(d);
                            }
                        }
                        self.visit_pat(&l.pat);
                        self.bind(&l.pat);
                    }
                    Stmt::Item(i) => {
                        let mut names = BTreeSet::new();
                        idents_of(i.to_token_stream(), &mut names);
                        if let Some(top) = self.scopes.last_mut() {
                            top.extend(names);
                        }
                    }
                    other => self.visit_stmt(other),
                }
            }
            self.scopes.pop();
        }
        fn visit_expr_closure(&mut self, c: &'ast syn::ExprClosure) {
            self.scopes.push(BTreeSet::new());
            for p in &c.inputs {
                self.visit_pat(p);
                self.bind(p);
            }
            self.visit_expr(&c.body);
            self.scopes.pop();
        }
        fn visit_arm(&mut self, a: &'ast syn::Arm) {
            self.scopes.push(BTreeSet::new());
            self.visit_pat(&a.pat);
            self.bind(&a.pat);
            if let Some((_, g)) = &a.guard {
                self.visit_expr(g);
            }
            self.visit_expr(&a.body);
            self.scopes.pop();
        }
        fn visit_expr_if(&mut self, e: &'ast syn::ExprIf) {
            self.scopes.push(BTreeSet::new());
            self.visit_expr(&e.cond);
            self.visit_block(&e.then_branch);
            self.scopes.pop();
            if let Some((_, x)) = &e.else_branch {
                self.visit_expr(x);
            }
        }
        fn visit_expr_while(&mut self, e: &'ast syn::ExprWhile) {
            self.scopes.push(BTreeSet::new());
            self.visit_expr(&e.cond);
            self.visit_block(&e.body);
            self.scopes.pop();
        }
        fn visit_expr_for_loop(&mut self, e: &'ast syn::ExprForLoop) {
            self.visit_expr(&e.expr);
            self.scopes.push(BTreeSet::new());
            self.visit_pat(&e.pat);
            self.bind(&e.pat);
            self.visit_block(&e.body);
            self.scopes.pop();
        }
        fn visit_expr_let(&mut self, e: &'ast syn::ExprLet) {
            self.visit_expr(&e.expr);
            self.visit_pat(&e.pat);
            self.bind(&e.pat);
        }
        fn visit_expr_path(&mut self, p: &'ast syn::ExprPath) {
            if let Some(first) = p.path.segments.first() {
                self.read(first.ident.to_string());
            }
            visit::visit_expr_path(self, p);
        }
        fn visit_type_path(&mut self, p: &'ast syn::TypePath) {
            if let Some(first) = p.path.segments.first() {
                self.read(first.ident.to_string());
            }
            visit::visit_type_path(self, p);
        }
        fn visit_macro(&mut self, m: &'ast syn::Macro) {
            let mut names = BTreeSet::new();
            idents_of(m.tokens.clone(), &mut names);
            for n in names {
                self.read(n);
            }
            visit::visit_macro(self, m);
        }
        fn visit_item(&mut self, _: &'ast Item) {}
    }
    let mut v = V {
        scopes: vec![params.clone()],
        free: BTreeSet::new(),
    };
    v.visit_block(b);
    v.free
}

/// The `return`s and the `?`s of a body that leave it (none inside a closure, an async block or
/// a nested item).
fn exits(b: &Block) -> (Vec<Option<Expr>>, usize) {
    struct V(Vec<Option<Expr>>, usize);
    impl<'ast> Visit<'ast> for V {
        fn visit_expr_return(&mut self, r: &'ast syn::ExprReturn) {
            self.0.push(r.expr.as_deref().cloned());
            visit::visit_expr_return(self, r);
        }
        fn visit_expr_try(&mut self, t: &'ast syn::ExprTry) {
            self.1 += 1;
            visit::visit_expr_try(self, t);
        }
        fn visit_expr_closure(&mut self, _: &'ast syn::ExprClosure) {}
        fn visit_expr_async(&mut self, _: &'ast syn::ExprAsync) {}
        fn visit_expr_try_block(&mut self, _: &'ast syn::ExprTryBlock) {}
        fn visit_item(&mut self, _: &'ast Item) {}
        fn visit_macro(&mut self, m: &'ast syn::Macro) {
            // a macro that returns or propagates is not read: count it as a `?`
            let mut names = BTreeSet::new();
            idents_of(m.tokens.clone(), &mut names);
            if names.contains("return") {
                self.0.push(None);
            }
            // a `?` token, never one inside a string literal (`"{:?}"`)
            fn has_try(ts: TokenStream) -> bool {
                ts.into_iter().any(|t| match t {
                    TokenTree::Punct(p) => p.as_char() == '?',
                    TokenTree::Group(g) => has_try(g.stream()),
                    _ => false,
                })
            }
            if has_try(m.tokens.clone()) {
                self.1 += 1;
            }
        }
    }
    let mut v = V(Vec::new(), 0);
    v.visit_block(b);
    (v.0, v.1)
}

/// The type path of a return type with its last segment's arguments, or nothing.
fn result_parts(rt: &ReturnType) -> Option<(String, Vec<String>)> {
    let ReturnType::Type(_, ty) = rt else {
        return None;
    };
    let Type::Path(tp) = &**ty else { return None };
    if tp.qself.is_some() {
        return None;
    }
    let last = tp.path.segments.last()?;
    let name = last.ident.to_string();
    if name != "Result" && name != "Option" && !name.ends_with("Result") {
        return None;
    }
    let mut args = Vec::new();
    if let PathArguments::AngleBracketed(a) = &last.arguments {
        for g in &a.args {
            match g {
                GenericArgument::Type(t) => args.push(t.to_token_stream().to_string()),
                _ => return None,
            }
        }
    } else {
        return None;
    }
    let mut prefix = tp.path.clone();
    if let Some(seg) = prefix.segments.last_mut() {
        seg.arguments = PathArguments::None;
    }
    Some((prefix.to_token_stream().to_string(), args))
}

fn is_unit(rt: &ReturnType) -> bool {
    match rt {
        ReturnType::Default => true,
        ReturnType::Type(_, t) => matches!(&**t, Type::Tuple(tt) if tt.elems.is_empty()),
    }
}

/// `Ok(inner)` or `Some(inner)`: the inner expression.
fn wrapped(e: &Expr) -> Option<&Expr> {
    if let Expr::Call(c) = e {
        let name = single_ident(&c.func)?;
        if (name == "Ok" || name == "Some") && c.args.len() == 1 && c.attrs.is_empty() {
            return c.args.first();
        }
    }
    None
}

fn is_err_exit(e: &Option<Expr>) -> bool {
    match e {
        Some(Expr::Call(c)) => single_ident(&c.func).as_deref() == Some("Err") && c.args.len() == 1,
        Some(p) => single_ident(p).as_deref() == Some("None"),
        None => false,
    }
}

/// Whether an expression is exactly these names: `a`, or `(a, b, ..)`.
fn is_names(e: &Expr, names: &[String]) -> bool {
    match e {
        Expr::Tuple(t) if names.len() > 1 && t.attrs.is_empty() => {
            t.elems.len() == names.len()
                && t.elems
                    .iter()
                    .zip(names)
                    .all(|(x, n)| single_ident(x).as_deref() == Some(n.as_str()))
        }
        _ => names.len() == 1 && single_ident(e).as_deref() == Some(names[0].as_str()),
    }
}

fn block_like(e: &Expr) -> bool {
    matches!(
        e,
        Expr::If(_)
            | Expr::Match(_)
            | Expr::Block(_)
            | Expr::Loop(_)
            | Expr::While(_)
            | Expr::ForLoop(_)
            | Expr::Unsafe(_)
            | Expr::TryBlock(_)
            | Expr::Const(_)
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Via {
    Free,
    SelfPath,
    SelfMethod,
}

/// A call that is put back: the added function's key, the arguments, how it is named, its
/// shape.
type Site<'a> = (String, &'a Func, Vec<Expr>, Via, Shape);

#[derive(Clone)]
enum Shape {
    Stmt { q: bool },
    Let { names: Vec<String>, q: bool },
    Tail,
}

/// What a body is once every added call in it is put back, with the notes a PASS carries.
#[derive(Clone)]
struct Inlined {
    block: Block,
    dropped: Vec<String>,
    borrowed: Vec<String>,
    fixed: Vec<String>,
    macros: Vec<String>,
}

struct Judge<'a> {
    helpers: &'a BTreeMap<String, Func>,
    base_names: &'a BTreeSet<String>,
    shadowed: &'a BTreeSet<String>,
    opts: &'a Options,
    used: RefCell<BTreeSet<String>>,
    cache: RefCell<BTreeMap<String, Result<Inlined, String>>>,
    stack: RefCell<Vec<String>>,
}

impl Judge<'_> {
    /// Why an added function cannot be put back anywhere, or nothing.
    fn helper_flaw(&self, h: &Func) -> Option<String> {
        let name = h.sig.ident.to_string();
        if h.in_trait {
            return Some(format!("`{name}` is added to a trait"));
        }
        if !matches!(h.vis, Visibility::Inherited) {
            return Some(format!(
                "`{name}` is added with a visibility wider than private"
            ));
        }
        if !strip_docs(&h.attrs).is_empty() {
            return Some(format!("`{name}` carries an attribute"));
        }
        let s = &h.sig;
        if s.asyncness.is_some()
            || s.constness.is_some()
            || s.unsafety.is_some()
            || s.abi.is_some()
            || s.variadic.is_some()
        {
            return Some(format!("`{name}` is not a plain `fn`"));
        }
        let mut sig_names = BTreeSet::new();
        idents_of(s.to_token_stream(), &mut sig_names);
        if !s.generics.params.is_empty()
            || s.generics.where_clause.is_some()
            || sig_names.contains("impl")
        {
            return Some(format!("`{name}` has generic parameters"));
        }
        for arg in &s.inputs {
            if let FnArg::Typed(t) = arg {
                match &*t.pat {
                    Pat::Ident(p)
                        if p.by_ref.is_none()
                            && p.mutability.is_none()
                            && p.subpat.is_none()
                            && p.attrs.is_empty()
                            && t.attrs.is_empty() => {}
                    _ => return Some(format!("`{name}` has a parameter that is not a plain name")),
                }
            }
        }
        if self.base_names.contains(&name) {
            return Some(format!(
                "the added name `{name}` is already a name in the base file (a new item can shadow an import)"
            ));
        }
        None
    }

    fn inline_helper(&self, key: &str, h: &Func) -> Result<Inlined, String> {
        if let Some(done) = self.cache.borrow().get(key) {
            return done.clone();
        }
        if self.stack.borrow().iter().any(|k| k == key) {
            return Err("an added function calls itself".to_string());
        }
        self.stack.borrow_mut().push(key.to_string());
        let out = match self.helper_flaw(h) {
            Some(flaw) => Err(flaw),
            None => self.inline_body(h),
        };
        self.stack.borrow_mut().pop();
        self.cache.borrow_mut().insert(key.to_string(), out.clone());
        out
    }

    /// The function's body with every added call in it put back.
    fn inline_body(&self, f: &Func) -> Result<Inlined, String> {
        let mut locals = bound_anywhere(&f.block);
        for arg in &f.sig.inputs {
            if let FnArg::Typed(t) = arg {
                pat_names(&t.pat, &mut locals);
            }
        }
        locals.extend(generic_names(&f.sig.generics));
        let mut walk = Walk {
            judge: self,
            caller: f,
            caller_locals: locals,
            in_closure: 0,
            following: Vec::new(),
            at_top: true,
            error: None,
            dropped: Vec::new(),
            borrowed: Vec::new(),
            fixed: Vec::new(),
            macros: Vec::new(),
            injected: BTreeSet::new(),
        };
        let mut block = f.block.clone();
        walk.visit_block_mut(&mut block);
        if let Some(e) = walk.error {
            return Err(e);
        }
        Ok(Inlined {
            block,
            dropped: walk.dropped,
            borrowed: walk.borrowed,
            fixed: walk.fixed,
            macros: walk.macros,
        })
    }
}

struct Walk<'j, 'a> {
    judge: &'j Judge<'a>,
    caller: &'j Func,
    caller_locals: BTreeSet<String>,
    in_closure: usize,
    following: Vec<BTreeSet<String>>,
    at_top: bool,
    error: Option<String>,
    dropped: Vec<String>,
    borrowed: Vec<String>,
    fixed: Vec<String>,
    macros: Vec<String>,
    /// The locals put-back added functions have bound at the caller's level so far: a later
    /// added function that reads one of these names freely would read the put-back local.
    injected: BTreeSet<String>,
}

impl<'a> Walk<'_, 'a> {
    fn fail(&mut self, why: String) {
        if self.error.is_none() {
            self.error = Some(why);
        }
    }

    /// The added function a call names, its arguments and how it is named.
    fn call_of<'e>(&self, e: &'e Expr) -> Option<(String, &'a Func, Vec<&'e Expr>, Via)> {
        let module = &self.caller.module;
        let owner = self.caller.owner.as_deref();
        match e {
            Expr::Call(c) if c.attrs.is_empty() => {
                let Expr::Path(p) = &*c.func else { return None };
                if p.qself.is_some() || !p.attrs.is_empty() {
                    return None;
                }
                let segs: Vec<_> = p.path.segments.iter().collect();
                if segs
                    .iter()
                    .any(|s| !matches!(s.arguments, PathArguments::None))
                    || p.path.leading_colon.is_some()
                {
                    return None;
                }
                let (key, via) = match segs.as_slice() {
                    [one] => (key_of(module, None, &one.ident.to_string()), Via::Free),
                    [s, one] if s.ident == "Self" => {
                        (key_of(module, owner, &one.ident.to_string()), Via::SelfPath)
                    }
                    _ => return None,
                };
                let h = self.judge.helpers.get(&key)?;
                Some((key, h, c.args.iter().collect(), via))
            }
            Expr::MethodCall(m) if m.attrs.is_empty() && m.turbofish.is_none() => {
                if single_ident(&m.receiver).as_deref() != Some("self") {
                    return None;
                }
                let key = key_of(module, owner, &m.method.to_string());
                let h = self.judge.helpers.get(&key)?;
                Some((key, h, m.args.iter().collect(), Via::SelfMethod))
            }
            _ => None,
        }
    }

    /// The call and its shape, when a statement is one of the shapes that are put back.
    fn site(&self, s: &Stmt, tail: bool) -> Option<Result<Site<'a>, String>> {
        let own = |(k, h, a, v): (String, &'a Func, Vec<&Expr>, Via), shape| {
            Some(Ok((k, h, a.into_iter().cloned().collect(), v, shape)))
        };
        match s {
            Stmt::Expr(e, Some(_)) => {
                if let Expr::Try(t) = e {
                    if t.attrs.is_empty() {
                        if let Some(c) = self.call_of(&t.expr) {
                            return own(c, Shape::Stmt { q: true });
                        }
                    }
                }
                self.call_of(e)
                    .and_then(|c| own(c, Shape::Stmt { q: false }))
            }
            Stmt::Expr(e, None) if tail => self.call_of(e).and_then(|c| own(c, Shape::Tail)),
            Stmt::Local(l) => {
                let init = l.init.as_ref()?;
                if init.diverge.is_some() {
                    return None;
                }
                let (inner, q) = match &*init.expr {
                    Expr::Try(t) if t.attrs.is_empty() => (&*t.expr, true),
                    e => (e, false),
                };
                let c = self.call_of(inner)?;
                let plain = |p: &Pat| match p {
                    Pat::Ident(i)
                        if i.by_ref.is_none()
                            && i.mutability.is_none()
                            && i.subpat.is_none()
                            && i.attrs.is_empty() =>
                    {
                        Some(i.ident.to_string())
                    }
                    _ => None,
                };
                let names = match &l.pat {
                    Pat::Tuple(t) if t.elems.len() > 1 && t.attrs.is_empty() => {
                        t.elems.iter().map(plain).collect::<Option<Vec<_>>>()
                    }
                    p => plain(p).map(|n| vec![n]),
                };
                match names {
                    Some(names) if l.attrs.is_empty() => own(c, Shape::Let { names, q }),
                    _ => Some(Err(format!(
                        "the `let` at the call of `{}` binds no plain name or tuple of names",
                        helper_name(&c.0)
                    ))),
                }
            }
            _ => None,
        }
    }

    fn expand(
        &mut self,
        key: &str,
        h: &Func,
        args: &[Expr],
        via: Via,
        shape: &Shape,
    ) -> Result<Vec<Stmt>, String> {
        let judge = self.judge;
        judge.used.borrow_mut().insert(key.to_string());
        let name = h.sig.ident.to_string();
        let body = judge
            .inline_helper(key, h)
            .map_err(|e| format!("the call of `{name}`: {e}"))?;
        let q = matches!(shape, Shape::Stmt { q: true } | Shape::Let { q: true, .. });
        if q && self.in_closure > 0 {
            return Err(format!(
                "`{name}(..)?` stands inside a closure or an async block"
            ));
        }
        // the receiver
        let receiver = |f: &Func| {
            f.sig.inputs.iter().find_map(|a| match a {
                FnArg::Receiver(r) => Some(r.to_token_stream().to_string()),
                FnArg::Typed(_) => None,
            })
        };
        match (via, receiver(h), receiver(self.caller)) {
            (Via::SelfMethod, Some(a), Some(b)) if a == b => {}
            (Via::SelfMethod, _, _) => {
                return Err(format!(
                    "`self.{name}(..)`: its receiver is not written as the caller's"
                ))
            }
            (_, Some(_), _) => {
                return Err(format!(
                    "`{name}` takes `self` but is not called as `self.{name}(..)`"
                ))
            }
            _ => {}
        }
        // a `Self::` or `self.` call names an added function of the caller's own `impl` block:
        // `call_of` looks it up by that block's key
        // the parameters and the arguments
        let params: Vec<(String, Type)> = h
            .sig
            .inputs
            .iter()
            .filter_map(|a| match a {
                FnArg::Typed(t) => match &*t.pat {
                    Pat::Ident(p) => Some((p.ident.to_string(), (*t.ty).clone())),
                    _ => None,
                },
                FnArg::Receiver(_) => None,
            })
            .collect();
        if params.len() != args.len() {
            return Err(format!(
                "`{name}` is called with {} arguments for {} parameters",
                args.len(),
                params.len()
            ));
        }
        let helper_binds = bound_anywhere(&body.block);
        let mut helper_macro_names = BTreeSet::new();
        {
            struct M<'a>(&'a mut BTreeSet<String>);
            impl<'ast> Visit<'ast> for M<'_> {
                fn visit_macro(&mut self, m: &'ast syn::Macro) {
                    idents_of(m.tokens.clone(), self.0);
                }
            }
            M(&mut helper_macro_names).visit_block(&body.block);
        }
        let mut substitute: BTreeMap<String, Expr> = BTreeMap::new();
        let mut dropped = Vec::new();
        let mut borrowed = Vec::new();
        let mut fixed = Vec::new();
        for (k, (arg, (p, ty))) in args.iter().zip(&params).enumerate() {
            let shown = arg.to_token_stream().to_string();
            let (borrow, place) = match arg {
                Expr::Reference(r) if r.attrs.is_empty() => {
                    (Some(r.mutability.is_some()), &*r.expr)
                }
                e => (None, e),
            };
            if let Some(m) = borrow {
                match ty {
                    Type::Reference(t) if t.mutability.is_some() == m => {}
                    _ => {
                        return Err(format!(
                            "argument {} of `{name}`, `{shown}`, is a borrow bound to the parameter `{p}` of another type",
                            k + 1
                        ))
                    }
                }
            }
            if let Some(q) = single_ident(place) {
                if &q != p {
                    return Err(format!(
                        "argument {} of `{name}`, `{shown}`, is bound to the parameter `{p}`: arguments are not the parameters' names in order",
                        k + 1
                    ));
                }
            } else if field_path_ending(place, p) {
                if self.caller_locals.contains(p) {
                    return Err(format!(
                        "argument {} of `{name}`, `{shown}`, is put in place of `{p}`, a name the caller also binds",
                        k + 1
                    ));
                }
                if helper_binds.contains(p) || helper_macro_names.contains(p) {
                    return Err(format!(
                        "argument {} of `{name}`, `{shown}`, cannot be put in place of `{p}`: the added function binds `{p}` or names it in a macro",
                        k + 1
                    ));
                }
                substitute.insert(p.clone(), place.clone());
            } else {
                return Err(format!(
                    "argument {} of `{name}`, `{shown}`, is not a plain place bound to the parameter of its name",
                    k + 1
                ));
            }
            if borrow.is_some() {
                borrowed.push(p.clone());
            } else {
                if let Some(guard) = guard_type(ty, judge.opts) {
                    return Err(format!("the parameter `{p}` of `{name}` is a `{guard}` that would now drop at the end of `{name}`"));
                }
                dropped.push(format!("{p} (in {name})"));
            }
        }
        // a receiver taken by value now drops at the added function's end
        if let Some(FnArg::Receiver(r)) = h.sig.inputs.first() {
            if r.reference.is_none() {
                dropped.push(format!("self (in {name})"));
            }
        }
        // the types the added function's signature writes, which the base may have inferred
        for (p, ty) in &params {
            fixed.push(format!("{p}: {} (in {name})", ty.to_token_stream()));
        }
        if let Shape::Let { .. } = shape {
            if let ReturnType::Type(_, ty) = &h.sig.output {
                fixed.push(format!("-> {} (in {name})", ty.to_token_stream()));
            }
        }
        // the macros it calls that this check does not know: read as written, never expanded
        {
            let mut found = Vec::new();
            Mac {
                found: &mut found,
                shadowed: judge.shadowed,
            }
            .visit_block(&h.block);
            found.sort();
            found.dedup();
            for m in found {
                self.macros.push(format!("{m} (in {name})"));
            }
        }
        // free names of the added function that the caller binds
        let mut param_names: BTreeSet<String> = params.iter().map(|(p, _)| p.clone()).collect();
        if h.sig.inputs.iter().any(|a| matches!(a, FnArg::Receiver(_))) {
            param_names.insert("self".to_string());
        }
        let free = free_names(&body.block, &param_names);
        let mut clash: BTreeSet<String> = self.caller_locals.clone();
        if h.owner != self.caller.owner || via == Via::Free {
            clash.extend(self.caller.owner_generics.iter().cloned());
        }
        clash.extend(self.injected.iter().cloned());
        if let Some(n) = free.iter().find(|n| clash.contains(*n)) {
            return Err(format!(
                "`{name}` reads the name `{n}`, which the caller binds: it may name another thing there"
            ));
        }
        // the body, with each field path put in place of its parameter
        let mut block = body.block.clone();
        if !substitute.is_empty() {
            Substitute(&substitute).visit_block_mut(&mut block);
        }
        let mut stmts = block.stmts;
        let tail = match stmts.last() {
            Some(Stmt::Expr(_, None)) => match stmts.pop() {
                Some(Stmt::Expr(e, None)) => Some(e),
                _ => None,
            },
            _ => None,
        };
        let (returns, tries) = exits(&body.block);
        let caller_out = &self.caller.sig.output;
        let helper_out = &h.sig.output;
        let same_result = |first_unit: bool| -> Result<(), String> {
            match (result_parts(caller_out), result_parts(helper_out)) {
                (Some((pa, aa)), Some((pb, ab))) if pa == pb && aa.len() == ab.len() && aa.get(1..) == ab.get(1..) => {
                    if first_unit && ab.first().map(String::as_str) != Some("()") {
                        return Err(format!("`{name}(..)?;` stands alone but `{name}` returns a value"));
                    }
                    if let Some(r) = returns.iter().find(|r| !is_err_exit(r)) {
                        let shown = r.as_ref().map(|e| e.to_token_stream().to_string()).unwrap_or_default();
                        return Err(format!("`{name}` returns `{shown}` early, which `?` does not carry out of the caller"));
                    }
                    Ok(())
                }
                _ => Err(format!(
                    "`{name}(..)?`: `{name}` does not return the caller's `Result` type written the same"
                )),
            }
        };
        let no_exits = || -> Result<(), String> {
            if !returns.is_empty() || tries > 0 {
                Err(format!(
                    "`{name}` holds a `return` or a `?`, and its call carries no `?`"
                ))
            } else {
                Ok(())
            }
        };
        let mut out = stmts;
        let names: Vec<String> = match shape {
            Shape::Stmt { q: false } => {
                if !is_unit(helper_out) {
                    return Err(format!(
                        "`{name}(..);` stands alone but `{name}` returns a value"
                    ));
                }
                no_exits()?;
                if let Some(e) = tail {
                    let semi = if block_like(&e) {
                        None
                    } else {
                        Some(Default::default())
                    };
                    out.push(Stmt::Expr(e, semi));
                }
                Vec::new()
            }
            Shape::Stmt { q: true } => {
                same_result(true)?;
                match tail.as_ref().and_then(wrapped) {
                    Some(Expr::Tuple(t)) if t.elems.is_empty() => {}
                    _ => return Err(format!("the tail of `{name}` is not `Ok(())`")),
                }
                Vec::new()
            }
            Shape::Let { names, q } => {
                if *q {
                    same_result(false)?;
                } else {
                    no_exits()?;
                }
                let value = if *q {
                    tail.as_ref().and_then(wrapped)
                } else {
                    tail.as_ref()
                };
                match value {
                    Some(v) if is_names(v, names) => {}
                    _ => {
                        let shown = tail
                            .as_ref()
                            .map(|e| e.to_token_stream().to_string())
                            .unwrap_or_default();
                        return Err(format!(
                            "the tail of `{name}`, `{shown}`, is not the names its call binds, `{}`",
                            names.join(", ")
                        ));
                    }
                }
                // a name the `let` binds is a local of the caller, so no field path was put in
                // place of it: that argument is refused above, where the caller binds the name
                names.clone()
            }
            Shape::Tail => {
                if caller_out.to_token_stream().to_string()
                    != helper_out.to_token_stream().to_string()
                {
                    return Err(format!("`{name}(..)` is the tail but does not return the caller's type written the same"));
                }
                if let Some(e) = tail {
                    out.push(Stmt::Expr(e, None));
                }
                Vec::new()
            }
        };
        // the locals of the added function's top level: they now drop at its end
        if !matches!(shape, Shape::Tail) {
            let after: BTreeSet<String> = self.following.iter().flatten().cloned().collect();
            for s in &out {
                if let Stmt::Local(l) = s {
                    let mut bound = BTreeSet::new();
                    pat_names(&l.pat, &mut bound);
                    for b in bound {
                        if names.contains(&b) {
                            continue;
                        }
                        if after.contains(&b) {
                            return Err(format!(
                                "`{name}` binds `{b}`, a name read after the call: put back, it would name another value"
                            ));
                        }
                        if let Some(guard) = local_guard(l, judge.opts) {
                            return Err(format!("the local `{b}` of `{name}` holds a `{guard}` that would now drop at the end of `{name}`"));
                        }
                        self.injected.insert(b.clone());
                        dropped.push(format!("{b} (in {name})"));
                    }
                }
            }
        }
        self.dropped.extend(dropped);
        self.dropped.extend(body.dropped.iter().cloned());
        self.borrowed
            .extend(borrowed.into_iter().map(|p| format!("{p} (in {name})")));
        self.borrowed.extend(body.borrowed.iter().cloned());
        self.fixed.extend(fixed);
        self.fixed.extend(body.fixed.iter().cloned());
        self.macros.extend(body.macros.iter().cloned());
        Ok(out)
    }
}

fn helper_name(key: &str) -> String {
    key.rsplit(" | ").next().unwrap_or(key).to_string()
}

/// `a.b.p` or `self.p` (any depth of named fields), ending in the field `p`.
fn field_path_ending(e: &Expr, p: &str) -> bool {
    fn rooted(e: &Expr) -> bool {
        match e {
            Expr::Field(f) => f.attrs.is_empty() && rooted(&f.base),
            other => single_ident(other).is_some(),
        }
    }
    match e {
        Expr::Field(f) if f.attrs.is_empty() => {
            matches!(&f.member, syn::Member::Named(i) if i == p) && rooted(&f.base)
        }
        _ => false,
    }
}

fn guard_type(ty: &Type, opts: &Options) -> Option<String> {
    let mut names = BTreeSet::new();
    idents_of(ty.to_token_stream(), &mut names);
    names.into_iter().find(|n| opts.guard_types.contains(n))
}

fn local_guard(l: &syn::Local, opts: &Options) -> Option<String> {
    if let Pat::Type(t) = &l.pat {
        if let Some(g) = guard_type(&t.ty, opts) {
            return Some(g);
        }
    }
    let mut e = &*l.init.as_ref()?.expr;
    loop {
        match e {
            Expr::Try(t) => e = &t.expr,
            Expr::Await(a) => e = &a.base,
            Expr::MethodCall(m) => {
                let n = m.method.to_string();
                if opts.guard_methods.contains(&n) {
                    return Some(format!(".{n}()"));
                }
                // a guard read through `.unwrap()`, `.expect(..)` and the like
                e = &m.receiver;
            }
            _ => return None,
        }
    }
}

struct Substitute<'a>(&'a BTreeMap<String, Expr>);

impl VisitMut for Substitute<'_> {
    fn visit_field_value_mut(&mut self, f: &mut syn::FieldValue) {
        // `S { p }` reads `p`: written out, it reads the place put in for it
        if f.colon_token.is_none() {
            if let syn::Member::Named(i) = &f.member {
                if let Some(place) = self.0.get(&i.to_string()) {
                    f.colon_token = Some(Default::default());
                    f.expr = place.clone();
                    return;
                }
            }
        }
        visit_mut::visit_field_value_mut(self, f);
    }

    fn visit_expr_mut(&mut self, e: &mut Expr) {
        if let Some(n) = single_ident(e) {
            if let Some(place) = self.0.get(&n) {
                *e = place.clone();
                return;
            }
        }
        visit_mut::visit_expr_mut(self, e);
    }
}

impl VisitMut for Walk<'_, '_> {
    fn visit_block_mut(&mut self, b: &mut Block) {
        let top = std::mem::replace(&mut self.at_top, false);
        let old = std::mem::take(&mut b.stmts);
        let n = old.len();
        // the names each suffix of the block reads
        let mut after = vec![BTreeSet::new(); n + 1];
        for i in (0..n).rev() {
            let mut s = names_read(std::iter::once(&old[i]));
            s.extend(after[i + 1].iter().cloned());
            after[i] = s;
        }
        let mut out = Vec::with_capacity(n);
        for (i, mut s) in old.into_iter().enumerate() {
            self.following.push(after[i + 1].clone());
            match self.site(&s, top && i + 1 == n) {
                Some(Ok((key, h, args, via, shape))) => {
                    match self.expand(&key, h, &args, via, &shape) {
                        Ok(stmts) => out.extend(stmts),
                        Err(e) => {
                            self.fail(e);
                            out.push(s);
                        }
                    }
                }
                Some(Err(e)) => {
                    self.fail(e);
                    out.push(s);
                }
                None => {
                    self.visit_stmt_mut(&mut s);
                    out.push(s);
                }
            }
            self.following.pop();
        }
        b.stmts = out;
    }

    fn visit_expr_closure_mut(&mut self, c: &mut syn::ExprClosure) {
        self.in_closure += 1;
        visit_mut::visit_expr_closure_mut(self, c);
        self.in_closure -= 1;
    }

    fn visit_expr_async_mut(&mut self, c: &mut syn::ExprAsync) {
        self.in_closure += 1;
        visit_mut::visit_expr_async_mut(self, c);
        self.in_closure -= 1;
    }

    fn visit_expr_try_block_mut(&mut self, c: &mut syn::ExprTryBlock) {
        self.in_closure += 1;
        visit_mut::visit_expr_try_block_mut(self, c);
        self.in_closure -= 1;
    }

    fn visit_item_mut(&mut self, _: &mut Item) {}
}

fn first_difference(base: &[(Tok, usize)], head: &[(Tok, usize)]) -> String {
    let k = base
        .iter()
        .zip(head)
        .position(|(a, b)| a.0 != b.0)
        .unwrap_or(base.len().min(head.len()));
    let show = |v: &[(Tok, usize)]| {
        let from = k.saturating_sub(6);
        let to = (k + 6).min(v.len());
        let mut text = String::new();
        for (t, _) in &v[from..to] {
            text.push_str(&t.to_string());
            if !matches!(t, Tok::Punct(_, true)) {
                text.push(' ');
            }
        }
        text.trim_end().to_string()
    };
    let line = base.get(k).or(base.last()).map(|t| t.1).unwrap_or(0);
    format!(
        "put back, the body differs from the base's at the base's line {line}: base `{}`, head put back `{}`",
        show(base),
        show(head)
    )
}

/// Judge one file: every function whose body differs between `base` and `head`, against the
/// functions `head` adds.
pub fn judge_sources(path: &str, base: &str, head: &str, opts: &Options) -> Vec<Verdict> {
    let refuse = |place: String, reason: String| vec![Verdict::Refused { place, reason }];
    let parse = |src: &str, side: &str| {
        syn::parse_file(src).map_err(|e| format!("the {side} does not parse: {e}"))
    };
    let (bf, hf) = match (parse(base, "base"), parse(head, "head")) {
        (Ok(b), Ok(h)) => (b, h),
        (Err(e), _) | (_, Err(e)) => return refuse(path.to_string(), e),
    };
    let mut bp = Parsed::default();
    collect(&bf.items, "crate", &mut bp);
    let mut hp = Parsed::default();
    collect(&hf.items, "crate", &mut hp);
    let base_attrs = strip_docs(&bf.attrs);
    let head_attrs = strip_docs(&hf.attrs);
    if base_attrs.len() != head_attrs.len()
        || base_attrs
            .iter()
            .zip(&head_attrs)
            .any(|(a, b)| a.to_token_stream().to_string() != b.to_token_stream().to_string())
    {
        return refuse(
            path.to_string(),
            "the file's inner attributes changed".to_string(),
        );
    }
    if bp.others != hp.others {
        let at = bp.others.iter().zip(&hp.others).position(|(a, b)| a != b);
        let shown = match at {
            Some(k) => hp.others[k].clone(),
            None => "an item added or removed".to_string(),
        };
        let shown: String = shown.chars().take(160).collect();
        return refuse(
            path.to_string(),
            format!("an item other than a function changed: {shown}"),
        );
    }
    let group = |p: &Parsed| {
        let mut m: BTreeMap<String, Vec<Func>> = BTreeMap::new();
        for f in &p.funcs {
            m.entry(f.key()).or_default().push(f.clone());
        }
        m
    };
    let bm = group(&bp);
    let hm = group(&hp);
    let mut verdicts = Vec::new();
    let mut helpers: BTreeMap<String, Func> = BTreeMap::new();
    let mut changed: Vec<(Func, Func)> = Vec::new();
    let keys: BTreeSet<&String> = bm.keys().chain(hm.keys()).collect();
    for key in keys {
        match (bm.get(key), hm.get(key)) {
            (Some(b), None) => verdicts.push(Verdict::Refused {
                place: format!("{path}:{} {}", b[0].line(), b[0].label()),
                reason: "a function of the base is gone".to_string(),
            }),
            (None, Some(h)) if h.len() == 1 => {
                helpers.insert(key.clone(), h[0].clone());
            }
            (None, Some(h)) => verdicts.push(Verdict::Refused {
                place: format!("{path}:{} {}", h[0].line(), h[0].label()),
                reason: "an added name is defined more than once".to_string(),
            }),
            (Some(b), Some(h)) if b.len() == 1 && h.len() == 1 => {
                if b[0].whole() != h[0].whole() {
                    changed.push((b[0].clone(), h[0].clone()));
                }
            }
            (Some(b), Some(h)) => {
                let bw: Vec<String> = b.iter().map(Func::whole).collect();
                let hw: Vec<String> = h.iter().map(Func::whole).collect();
                if bw != hw {
                    verdicts.push(Verdict::Refused {
                        place: format!("{path}:{} {}", h[0].line(), h[0].label()),
                        reason: "a name defined more than once in one scope changed: not judged"
                            .to_string(),
                    });
                }
            }
            (None, None) => {}
        }
    }
    let mut base_names = BTreeSet::new();
    idents_of(bf.to_token_stream(), &mut base_names);
    let mut shadowed = shadowed_macros(&bf);
    shadowed.extend(shadowed_macros(&hf));
    let judge = Judge {
        helpers: &helpers,
        base_names: &base_names,
        shadowed: &shadowed,
        opts,
        used: RefCell::new(BTreeSet::new()),
        cache: RefCell::new(BTreeMap::new()),
        stack: RefCell::new(Vec::new()),
    };
    let helper_names: BTreeSet<String> =
        helpers.values().map(|h| h.sig.ident.to_string()).collect();
    // a flaw of an added function is a refusal whether or not a changed body calls it: an
    // added name can change what an unchanged function's call names
    for h in helpers.values() {
        if let Some(reason) = judge.helper_flaw(h) {
            verdicts.push(Verdict::Refused {
                place: format!("{path}:{} {}", h.line(), h.label()),
                reason,
            });
        }
    }
    for (b, h) in &changed {
        let place = format!("{path}:{} {}", h.line(), h.label());
        if b.outline() != h.outline() {
            verdicts.push(Verdict::Refused {
                place,
                reason: "the signature or attributes changed".to_string(),
            });
            continue;
        }
        let inlined = match judge.inline_body(h) {
            Ok(i) => i,
            Err(reason) => {
                verdicts.push(Verdict::Refused { place, reason });
                continue;
            }
        };
        let mut bt = Vec::new();
        flatten(b.block.to_token_stream(), &mut bt);
        let mut ht = Vec::new();
        flatten(inlined.block.to_token_stream(), &mut ht);
        let left = ht.iter().find_map(|(t, _)| match t {
            Tok::Ident(i) if helper_names.contains(i) => Some(i.clone()),
            _ => None,
        });
        if let Some(n) = left {
            verdicts.push(Verdict::Refused {
                place,
                reason: format!(
                    "the added function `{n}` is named in a shape the check does not put back"
                ),
            });
            continue;
        }
        if bt.iter().map(|t| &t.0).ne(ht.iter().map(|t| &t.0)) {
            verdicts.push(Verdict::Refused {
                place,
                reason: first_difference(&bt, &ht),
            });
            continue;
        }
        // each entry once, at its earliest place: an added function put back twice lists once
        let once = |v: Vec<String>| {
            let mut seen = BTreeSet::new();
            v.into_iter()
                .filter(|e| seen.insert(e.clone()))
                .collect::<Vec<_>>()
        };
        verdicts.push(Verdict::Pass {
            place,
            dropped: once(inlined.dropped),
            borrowed: once(inlined.borrowed),
            fixed: once(inlined.fixed),
            macros: once(inlined.macros),
        });
    }
    let used = judge.used.borrow();
    for (key, h) in &helpers {
        if !used.contains(key) {
            verdicts.push(Verdict::Refused {
                place: format!("{path}:{} {}", h.line(), h.label()),
                reason: "an added function that no changed function's body puts back".to_string(),
            });
        }
    }
    verdicts
}
