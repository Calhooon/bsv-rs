//! What a PASS lists for a reader, pinned list by list: the macros it reads as written (every
//! shape by which a macro could be left off the list), the types and macros of an added
//! function put back inside another, each entry once, and the line it prints.

mod support;

use support::{judge, macros_of_cut, pass_lists};
use syn::visit::{self, Visit};

#[test]
fn a_macro_inside_a_known_macros_call_is_listed() {
    let m = macros_of_cut("", "let v = g(a); assert!(ok(bail!(\"x\")));");
    assert_eq!(m, vec!["bail! (in part)".to_string()]);
}

#[test]
fn a_macro_inside_an_unknown_macros_call_is_listed_beside_it() {
    let m = macros_of_cut("", "let v = g(a); check!(v, bail!(\"x\"));");
    assert_eq!(
        m,
        vec![
            "bail! (in part)".to_string(),
            "check! (in part)".to_string()
        ]
    );
}

#[test]
fn a_standard_macro_is_not_listed() {
    let m = macros_of_cut(
        "",
        "let v = g(a); log(format!(\"{}\", v)); if v > 1 { bail!(\"big\"); }",
    );
    assert_eq!(m, vec!["bail! (in part)".to_string()]);
}

#[test]
fn a_standard_macro_by_its_standard_path_is_not_listed() {
    let m = macros_of_cut(
        "",
        "let v = g(a); log(std::format!(\"{}\", v)); log(::core::format_args!(\"{}\", v));",
    );
    assert_eq!(m, Vec::<String>::new());
}

#[test]
fn a_macro_reached_through_a_path_is_listed_by_its_path() {
    let m = macros_of_cut(
        "",
        "let v = g(a); log(crate::format!(\"{}\", v)); errs::bail!(\"x\");",
    );
    assert_eq!(
        m,
        vec![
            "crate::format! (in part)".to_string(),
            "errs::bail! (in part)".to_string()
        ]
    );
}

#[test]
fn a_macro_reached_through_a_path_inside_a_macros_tokens_is_listed() {
    let m = macros_of_cut(
        "",
        "let v = g(a); assert!(ok(errs::bail!(\"x\")), \"{}\", std::format!(\"y\"));",
    );
    assert_eq!(m, vec!["errs::bail! (in part)".to_string()]);
}

#[test]
fn a_local_macro_carrying_a_known_name_is_listed() {
    let m = macros_of_cut(
        "macro_rules! format { ($e:expr) => { return Err($e) }; }",
        "let v = g(a); format!(\"x\");",
    );
    assert_eq!(m, vec!["format! (in part)".to_string()]);
}

#[test]
fn a_local_macro_defined_in_a_function_carrying_a_known_name_is_listed() {
    let m = macros_of_cut(
        "fn other() { macro_rules! vec { () => { return }; } }",
        "let v = g(a); vec!();",
    );
    assert_eq!(m, vec!["vec! (in part)".to_string()]);
}

#[test]
fn a_macro_imported_under_a_known_name_is_listed() {
    let m = macros_of_cut(
        "use errs::{bail as panic, matches};",
        "let v = g(a); panic!(\"x\"); log(matches!(v, 1));",
    );
    assert_eq!(
        m,
        vec![
            "matches! (in part)".to_string(),
            "panic! (in part)".to_string()
        ]
    );
}

#[test]
fn a_standard_macro_imported_by_its_own_name_is_not_listed() {
    let m = macros_of_cut("use std::format;", "let v = g(a); log(format!(\"x\"));");
    assert_eq!(m, Vec::<String>::new());
}

#[test]
fn a_macro_inside_an_attributes_tokens_is_listed() {
    let m = macros_of_cut(
        "",
        "#[deprecated(note = concat!(\"a\", bail!(\"x\")))] let v = g(a);",
    );
    assert_eq!(m, vec!["bail! (in part)".to_string()]);
}

#[test]
fn a_macro_in_an_attributes_value_is_listed() {
    let m = macros_of_cut("", "#[doc = bail!(\"x\")] let v = g(a);");
    assert_eq!(m, vec!["bail! (in part)".to_string()]);
}

#[test]
fn an_attribute_the_compiler_does_not_read_itself_is_listed() {
    let m = macros_of_cut(
        "",
        "#[allow(unused)] #[rustfmt::skip] #[instrument] let v = g(a); #[errs::trace] one(v);",
    );
    assert_eq!(
        m,
        vec![
            "#[errs::trace] (in part)".to_string(),
            "#[instrument] (in part)".to_string()
        ]
    );
}

#[test]
fn a_keyword_before_a_bang_inside_a_macro_is_no_macro() {
    let m = macros_of_cut(
        "",
        "let v = g(a); debug_assert!(if !(v > 1) { true } else { match !(v < 2) { _ => true } });",
    );
    assert_eq!(m, Vec::<String>::new());
}

#[test]
fn a_nested_helpers_types_and_macros_are_listed() {
    let base = "fn f(a: u8) -> u32 { bail!(\"x\"); one(a); let v = g(a); widen(v) }";
    let head = "fn f(a: u8) -> u32 { let v = part(a); widen(v) }\n\
                fn part(a: u8) -> u16 { inner(a); let v = g(a); v }\n\
                fn inner(a: u8) { bail!(\"x\"); one(a); }";
    let [_, _, fixed, macros] = pass_lists(base, head);
    assert_eq!(
        fixed,
        vec![
            "a: u8 (in part)".to_string(),
            "-> u16 (in part)".to_string(),
            "a: u8 (in inner)".to_string()
        ]
    );
    assert_eq!(macros, vec!["bail! (in inner)".to_string()]);
}

#[test]
fn an_added_function_put_back_twice_lists_each_entry_once() {
    let base = "fn f(a: u8) { one(a); two(a); one(a); }";
    let head = "fn f(a: u8) { part(a); other(a); part(a); }\n\
                fn part(a: u8) { one(a); }\nfn other(a: u8) { two(a); }";
    let [dropped, _, fixed, _] = pass_lists(base, head);
    assert_eq!(
        dropped,
        vec!["a (in part)".to_string(), "a (in other)".to_string()]
    );
    assert_eq!(
        fixed,
        vec![
            "a: u8 (in part)".to_string(),
            "a: u8 (in other)".to_string()
        ]
    );
}

#[test]
fn a_pass_prints_its_four_lists() {
    let base = "fn f(a: u8) -> u32 { let v = g(a); widen(v) }";
    let head = "fn f(a: u8) -> u32 { let v = part(a); widen(v) }\n\
                fn part(a: u8) -> u16 { let v = g(a); v }";
    let v = judge(base, head);
    assert_eq!(
        v[0].to_string(),
        "PASS x.rs:1 fn f (locals whose drop moved: a (in part); \
         parameters passed by reference: none; types the added functions' signatures write: \
         a: u8 (in part), -> u16 (in part); macros read as written: none)"
    );
}

#[test]
fn a_known_name_reached_through_a_longer_path_is_listed() {
    let m = macros_of_cut("", "let v = g(a); errs::inner::panic!(\"x\");");
    assert_eq!(m, vec!["errs::inner::panic! (in part)".to_string()]);
}

#[test]
fn an_operator_before_a_group_inside_a_macro_is_no_macro() {
    let m = macros_of_cut("", "let v = g(a); debug_assert!(v + (1) > 0);");
    assert_eq!(m, Vec::<String>::new());
}

#[test]
fn a_standard_macro_imported_under_another_standard_name_is_listed() {
    let m = macros_of_cut(
        "use std::println as format;",
        "let v = g(a); log(format!(\"x\"));",
    );
    assert_eq!(m, vec!["format! (in part)".to_string()]);
}

#[test]
fn a_standard_macro_imported_from_core_or_alloc_is_not_listed() {
    let m = macros_of_cut(
        "use core::format_args; use alloc::vec;",
        "let v = g(a); log(format_args!(\"x\")); log(vec![v]);",
    );
    assert_eq!(m, Vec::<String>::new());
}

/// The check's one stated limit: it does not read a macro that another file defines or imports
/// under a standard name (a `macro_rules!` in textual scope, a `#[macro_use]`). So no file of
/// the library may hold one: a `macro_rules!` of a `KNOWN_MACROS` name anywhere under `src/`,
/// or any `#[macro_use]` (whose names this test cannot see), fails here by its file.
#[test]
fn no_file_of_the_library_gives_a_standard_macro_name_by_another_file() {
    struct Find<'a> {
        file: &'a str,
        found: Vec<String>,
    }
    impl<'ast> Visit<'ast> for Find<'_> {
        fn visit_item_macro(&mut self, i: &'ast syn::ItemMacro) {
            if i.mac.path.is_ident("macro_rules") {
                if let Some(n) = &i.ident {
                    if extract_check::KNOWN_MACROS.contains(&n.to_string().as_str()) {
                        self.found.push(format!("{}: macro_rules! {n}", self.file));
                    }
                }
            }
            visit::visit_item_macro(self, i);
        }
        fn visit_attribute(&mut self, a: &'ast syn::Attribute) {
            if a.path().is_ident("macro_use") {
                self.found.push(format!("{}: #[macro_use]", self.file));
            }
            visit::visit_attribute(self, a);
        }
    }
    fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        let mut entries: Vec<_> = std::fs::read_dir(dir)
            .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
            .map(|e| e.expect("a directory entry").path())
            .collect();
        entries.sort();
        for p in entries {
            if p.is_dir() {
                walk(&p, out);
            } else if p.extension().is_some_and(|x| x == "rs") {
                out.push(p);
            }
        }
    }
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../src");
    let mut files = Vec::new();
    walk(&src, &mut files);
    assert!(
        files.len() > 100,
        "the library's sources are read: {}",
        files.len()
    );
    let mut found = Vec::new();
    for p in &files {
        let text = std::fs::read_to_string(p).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
        let file = syn::parse_file(&text).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
        let name = p.display().to_string();
        let mut f = Find {
            file: &name,
            found: Vec::new(),
        };
        f.visit_file(&file);
        found.extend(f.found);
    }
    assert_eq!(found, Vec::<String>::new());
}
