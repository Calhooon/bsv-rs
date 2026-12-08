//! The shapes a cut writes that are no change of the program: the tests a cut adds, an `async`
//! added function awaited at once, a `use` moved to the module's level, a `cfg` on an added
//! function equal to its caller's, a nested `fn` moved to the module's level, and a tail or `?`
//! call through a type alias of the file. Each has a PASS, and beside it the near misses that
//! stay refused.

mod support;

use extract_check::{judge_sources, test_file_items, Options, Verdict};
use support::{judge, refused};

/// The pair holds no refusal and at least one PASS; the notes and test counts beside them.
fn passes(base: &str, head: &str) -> Vec<Verdict> {
    let v = judge(base, head);
    assert!(
        v.iter().any(Verdict::is_pass) && !v.iter().any(Verdict::is_refused),
        "expected PASS, got {v:#?}"
    );
    v
}

fn tests_of(v: &[Verdict]) -> (usize, usize) {
    v.iter()
        .find_map(|v| match v {
            Verdict::Tests { added, changed, .. } => Some((*added, *changed)),
            _ => None,
        })
        .unwrap_or((0, 0))
}

fn notes_of(v: &[Verdict]) -> Vec<String> {
    v.iter()
        .filter_map(|v| match v {
            Verdict::Noted { note, .. } => Some(note.clone()),
            _ => None,
        })
        .collect()
}

const BASE: &str = "fn f(a: u8) { one(a); }";
const CUT: &str = "fn f(a: u8) { part(a); }\nfn part(a: u8) { one(a); }";

// (1) the tests a cut adds

#[test]
fn added_tests_are_counted_and_not_refused() {
    let head = format!(
        "{CUT}\n#[test]\nfn part_works() {{ part(1); }}\n\
         #[cfg(test)]\nmod tests {{ use super::*; fn helper() -> u8 {{ 1 }} #[test] fn t() {{ part(helper()); }} }}"
    );
    let v = passes(BASE, &head);
    // the test function, and in the test module its header, its `use`, its helper and its test
    assert_eq!(tests_of(&v), (5, 0), "{v:#?}");
    let line = v
        .iter()
        .find(|v| matches!(v, Verdict::Tests { .. }))
        .map(ToString::to_string)
        .unwrap_or_default();
    assert!(line.contains("added test items: 5"), "{line}");
}

#[test]
fn a_test_module_changed_is_counted_and_not_judged() {
    let base = format!("{BASE}\n#[cfg(test)]\nmod tests {{ #[test] fn t() {{ assert!(true); }} }}");
    let head = format!("{CUT}\n#[cfg(test)]\nmod tests {{ #[test] fn t() {{ assert!(false); }} }}");
    let v = passes(&base, &head);
    assert_eq!(tests_of(&v), (1, 1), "{v:#?}");
}

#[test]
fn a_file_a_test_build_alone_compiles_is_all_tests() {
    let base = "#![cfg(test)]\nfn h() -> u8 { 1 }\n#[test] fn t() { h(); }";
    let head =
        "#![cfg(test)]\nfn h() -> u8 { 2 }\n#[test] fn t() { h(); }\n#[test] fn u() { h(); }";
    let v = judge(base, head);
    assert!(!v.iter().any(Verdict::is_refused), "{v:#?}");
    assert_eq!(tests_of(&v), (2, 1), "{v:#?}");
    assert_eq!(test_file_items(head), Some(3));
    assert_eq!(test_file_items("fn h() {}"), None);
}

#[test]
fn a_function_under_an_attribute_ending_in_test_outside_the_list_is_judged() {
    // an attribute macro this check does not name is judged as code, never counted as a test
    let head = format!("{CUT}\n#[x::test]\nfn helper_one() {{ part(1); }}");
    let v = judge(BASE, &head);
    assert_eq!(tests_of(&v), (0, 0), "{v:#?}");
    refused(BASE, &head, "helper_one");
}

#[test]
fn each_named_test_attribute_is_counted_as_a_test() {
    for attr in [
        "#[test]",
        "#[tokio::test]",
        "#[tokio::test(flavor = \"multi_thread\")]",
    ] {
        let head = format!("{CUT}\n{attr}\nasync fn t() {{ part(1); }}");
        let v = passes(BASE, &head);
        assert_eq!(tests_of(&v), (1, 0), "{attr}: {v:#?}");
    }
}

#[test]
fn an_added_function_no_changed_function_puts_back_beside_tests_is_still_refused() {
    let head = format!("{CUT}\nfn stray() {{}}\n#[test]\nfn t() {{ part(1); }}");
    refused(BASE, &head, "no changed function's body puts back");
}

#[test]
fn a_test_item_that_shadows_a_name_the_code_reads_is_refused() {
    // in a test build the test's `one` would answer the call `f` makes through the glob import
    let base = format!("use other::*;\n{BASE}");
    let head = format!("use other::*;\n{CUT}\n#[cfg(test)]\nfn one(a: u8) {{}}");
    refused(&base, &head, "a test item named `one`");
    // and so would a test-only `impl` whose method has the name a call writes
    let base = "fn f(s: &S) { s.one(); }";
    let head = "fn f(s: &S) { part(s); }\nfn part(s: &S) { s.one(); }\n#[cfg(test)]\nimpl S { fn one(&self) {} }";
    refused(base, head, "a test item named `one`");
}

// (2) an `async` added function awaited at once

const ASYNC_BASE: &str =
    "async fn f(a: u8) -> Result<u8, E> { one(a).await?; let v = two(a).await; Ok(v) }";

#[test]
fn an_async_added_function_awaited_at_once_passes() {
    // as a statement with `?`
    let head =
        "async fn f(a: u8) -> Result<u8, E> { part(a).await?; let v = two(a).await; Ok(v) }\n\
                async fn part(a: u8) -> Result<(), E> { one(a).await?; Ok(()) }";
    passes(ASYNC_BASE, head);
    // as a `let`
    let head =
        "async fn f(a: u8) -> Result<u8, E> { one(a).await?; let v = part(a).await; Ok(v) }\n\
                async fn part(a: u8) -> u8 { let v = two(a).await; v }";
    passes(ASYNC_BASE, head);
    // as the tail, through a method
    let base = "impl S { async fn f(&self) -> u8 { self.one().await } }";
    let head = "impl S { async fn f(&self) -> u8 { self.part().await }\nasync fn part(&self) -> u8 { self.one().await } }";
    passes(base, head);
}

#[test]
fn an_async_added_function_whose_future_is_kept_is_refused() {
    let head = "async fn f(a: u8) -> Result<u8, E> { let fut = part(a); fut.await?; let v = two(a).await; Ok(v) }\n\
                async fn part(a: u8) -> Result<(), E> { one(a).await?; Ok(()) }";
    refused(ASYNC_BASE, head, "its future is not awaited");
}

#[test]
fn an_async_added_function_passed_to_a_combinator_is_refused() {
    let base = "async fn f(a: u8) { join(one(a), two(a)).await; }";
    let head = "async fn f(a: u8) { join(part(a), two(a)).await; }\nasync fn part(a: u8) { one(a).await; }";
    refused(base, head, "shape the check does not put back");
}

#[test]
fn an_async_added_function_beside_a_guard_of_the_caller_is_refused() {
    let base = "async fn f(m: &M, a: u8) { let g = m.lock().await; one(a).await; use1(g); }";
    let head = "async fn f(m: &M, a: u8) { let g = m.lock().await; part(a).await; use1(g); }\n\
                async fn part(a: u8) { one(a).await; }";
    refused(base, head, "its caller holds a `.lock()`");
}

#[test]
fn a_plain_added_function_awaited_is_refused() {
    let base = "async fn f(a: u8) { one(a).await; }";
    let head = "async fn f(a: u8) { part(a).await; }\nfn part(a: u8) -> F { one(a) }";
    refused(base, head, "is not an `async` fn");
}

// (3) a `use` moved to the module's level

#[test]
fn a_use_moved_from_a_body_to_the_module_passes() {
    let base = "fn f(a: u8) -> u8 { use m::g as h; let v = h(a); v }";
    let head = "use m::g as h;\nfn f(a: u8) -> u8 { let v = part(a); v }\nfn part(a: u8) -> u8 { let v = h(a); v }";
    let v = passes(base, head);
    assert_eq!(
        notes_of(&v),
        vec![
            "a `use` moved from a function's body to the module's level, binding the same path under the same name"
                .to_string()
        ]
    );
    // two bodies' `use`s, merged into one at the module's level
    let base = "fn f() { use m::a; a(); }\nfn g() { use m::b; b(); }";
    let head = "use m::{a, b};\nfn f() { a(); }\nfn g() { b(); }";
    let v = judge(base, head);
    assert!(!v.iter().any(Verdict::is_refused), "{v:#?}");
    assert_eq!(v.iter().filter(|v| v.is_pass()).count(), 2, "{v:#?}");
}

#[test]
fn a_use_of_another_path_under_the_same_name_is_refused() {
    let base = "fn f(a: u8) -> u8 { use m::g as h; let v = h(a); v }";
    let head = "use n::g as h;\nfn f(a: u8) -> u8 { let v = part(a); v }\nfn part(a: u8) -> u8 { let v = h(a); v }";
    refused(
        base,
        head,
        "a `use` added that no changed function's body held",
    );
}

#[test]
fn a_moved_use_that_shadows_a_name_another_function_reads_is_refused() {
    let base = "use other::*;\nfn f(a: u8) { use m::g; g(a); }\nfn k(a: u8) { g(a); }";
    let head = "use other::*;\nuse m::g;\nfn f(a: u8) { g(a); }\nfn k(a: u8) { g(a); }";
    refused(base, head, "a name fn k writes");
}

#[test]
fn a_moved_use_that_shadows_a_name_a_moved_fn_reads_is_refused() {
    let base = "use other::*;\nfn f(a: u8) { use m::g; g(a); }\nfn k(a: u8) { fn take(a: u8) { g(a); } take(a); }";
    let head = "use other::*;\nuse m::g;\nfn f(a: u8) { g(a); }\nfn k(a: u8) { take(a); }\nfn take(a: u8) { g(a); }";
    refused(base, head, "a name fn take writes");
    // both moved out of one body: a move, and it passes
    let base = "fn f(a: u8) { use m::g; fn take(a: u8) { g(a); } take(a); }";
    let head = "use m::g;\nfn f(a: u8) { take(a); }\nfn take(a: u8) { g(a); }";
    passes(base, head);
}

#[test]
fn a_moved_use_whose_name_an_item_other_than_a_function_writes_is_refused() {
    let base = "use x::*;\nconst K: u8 = B::K;\nfn f(a: u8) { use a::B; B::go(a); }";
    let head = "use x::*;\nconst K: u8 = B::K;\nuse a::B;\nfn f(a: u8) { B::go(a); }";
    refused(base, head, "an item other than a function");
}

#[test]
fn a_moved_use_whose_name_a_use_of_another_module_writes_is_refused() {
    let base = "use x::*;\nmod m { use super::B; }\nfn f(a: u8) { use a::B; B::go(a); }";
    let head = "use x::*;\nmod m { use super::B; }\nuse a::B;\nfn f(a: u8) { B::go(a); }";
    refused(base, head, "the `use` of");
}

#[test]
fn a_moved_use_whose_path_names_an_item_left_in_its_body_is_refused() {
    let base = "mod x;\nfn f() { mod x { pub fn g() {} } use x::g; g(); }";
    let head = "mod x;\nuse x::g;\nfn f() { mod x { pub fn g() {} } g(); }";
    refused(base, head, "which an item of the body of `f` binds");
}

#[test]
fn a_moved_use_whose_path_names_a_use_left_in_its_body_is_refused() {
    let base = "mod m;\nfn f() { use a::m; use m::g; g(); }";
    let head = "mod m;\nuse m::g;\nfn f() { use a::m; g(); }";
    refused(
        base,
        head,
        "names `m`, which a `use` left in the body of `f` binds",
    );
    // the same cut with no `use` left in the body: a move, and it passes
    let base = "mod m;\nfn f() { use m::g; g(); }";
    let head = "mod m;\nuse m::g;\nfn f() { g(); }";
    passes(base, head);
}

#[test]
fn a_use_moved_out_of_a_body_that_keeps_a_glob_is_refused() {
    let base = "fn f() { use b::*; use a::g; g(); }";
    let head = "use a::g;\nfn f() { use b::*; g(); }";
    refused(base, head, "which keeps a glob `use`");
    // the same cut with no glob left in the body: a move, and it passes
    let base = "fn f() { use a::g; g(); }";
    let head = "use a::g;\nfn f() { g(); }";
    passes(base, head);
}

#[test]
fn a_moved_use_of_a_name_the_module_binds_is_refused() {
    let base = "fn g() {}\nmod x { pub fn g() {} }\nfn f() { use x::g as g2; g2(); }";
    let head = "fn g() {}\nmod x { pub fn g() {} }\nuse x::g as g2;\nfn f() { g2(); }";
    passes(base, head);
    let base = "struct g2;\nfn f() { use x::g as g2; g2(); }";
    let head = "struct g2;\nuse x::g as g2;\nfn f() { g2(); }";
    refused(base, head, "a name the module already binds");
}

#[test]
fn a_moved_use_read_by_an_added_function_put_back_elsewhere_is_refused() {
    // `part` reads `g` and is put back into `k`, whose base body held no `use` of it
    let base = "use other::*;\nfn f(a: u8) { use m::g; g(a); }\nfn k(a: u8) { g(a); }";
    let head = "use other::*;\nuse m::g;\nfn f(a: u8) { part(a); }\nfn k(a: u8) { part(a); }\nfn part(a: u8) { g(a); }";
    refused(base, head, "which did not hold it");
}

#[test]
fn a_use_removed_a_public_use_added_and_a_glob_added_are_refused() {
    refused(
        "use m::a;\nfn f() { a(); }",
        "fn f() { use m::a; a(); }",
        "the `use` of `m::a` as `a` is gone",
    );
    refused(
        "fn f() { use m::a; a(); }",
        "pub use m::a;\nfn f() { a(); }",
        "a glob, public or carries an attribute",
    );
    refused(
        "fn f() { use m::*; a(); }",
        "use m::*;\nfn f() { a(); }",
        "a glob, public or carries an attribute",
    );
}

// (4) a `cfg` on an added function equal to its caller's

#[test]
fn a_cfg_on_an_added_function_equal_to_its_callers_passes() {
    let base = "#[cfg(feature = \"x\")]\nfn f(a: u8) { one(a); }\n#[cfg(not(feature = \"x\"))]\nfn f(a: u8) {}";
    let head = "#[cfg(feature = \"x\")]\nfn f(a: u8) { part(a); }\n#[cfg(not(feature = \"x\"))]\nfn f(a: u8) {}\n\
                #[cfg(feature = \"x\")]\n#[cfg_attr(not(feature = \"x\"), allow(dead_code))]\nfn part(a: u8) { one(a); }";
    passes(base, head);
}

#[test]
fn a_cfg_on_an_added_function_other_than_its_callers_is_refused() {
    let base = "#[cfg(feature = \"x\")]\nfn f(a: u8) { one(a); }";
    let head = "#[cfg(feature = \"x\")]\nfn f(a: u8) { part(a); }\n#[cfg(feature = \"y\")]\nfn part(a: u8) { one(a); }";
    refused(base, head, "is not the `cfg` of its caller `f`");
    // a second caller under another `cfg`
    let base = "#[cfg(feature = \"x\")]\nfn f(a: u8) { one(a); }\nfn g(a: u8) { one(a); }";
    let head = "#[cfg(feature = \"x\")]\nfn f(a: u8) { part(a); }\nfn g(a: u8) { part(a); }\n\
                #[cfg(feature = \"x\")]\nfn part(a: u8) { one(a); }";
    refused(base, head, "is not the `cfg` of its caller `g`");
    // an attribute that writes code stays refused
    refused(
        BASE,
        "fn f(a: u8) { part(a); }\n#[cfg_attr(x, inline)]\nfn part(a: u8) { one(a); }",
        "carries an attribute other than",
    );
}

// (5) a nested `fn` moved to the module's level

const NESTED_BASE: &str =
    "fn f(b: &[u8]) -> Option<u8> { fn take(b: &[u8]) -> Option<u8> { b.first().copied() } let v = take(b)?; Some(v) }";

#[test]
fn a_nested_fn_moved_to_the_module_passes() {
    let head = "fn f(b: &[u8]) -> Option<u8> { let v = take(b)?; Some(v) }\n\
                fn take(b: &[u8]) -> Option<u8> { b.first().copied() }";
    let v = passes(NESTED_BASE, head);
    assert_eq!(
        notes_of(&v),
        vec!["a nested `fn` moved to the module's level, its text unchanged".to_string()]
    );
}

#[test]
fn a_nested_fn_moved_with_its_text_changed_is_refused() {
    let head = "fn f(b: &[u8]) -> Option<u8> { let v = take(b)?; Some(v) }\n\
                fn take(b: &[u8]) -> Option<u8> { b.last().copied() }";
    // no longer the nested `fn`, it is an added function under a name the base file writes
    refused(NESTED_BASE, head, "already a name in the base file");
}

#[test]
fn a_nested_fn_moved_onto_a_name_the_module_binds_is_refused() {
    let base = format!("use other::take;\n{NESTED_BASE}");
    let head = "use other::take;\nfn f(b: &[u8]) -> Option<u8> { let v = take(b)?; Some(v) }\n\
                fn take(b: &[u8]) -> Option<u8> { b.first().copied() }";
    refused(&base, head, "a name the module already binds");
}

#[test]
fn a_nested_fn_moved_while_another_function_reads_its_name_is_refused() {
    let base = format!("use other::*;\n{NESTED_BASE}\nfn g(b: &[u8]) {{ take(b); }}");
    let head = "use other::*;\nfn f(b: &[u8]) -> Option<u8> { let v = take(b)?; Some(v) }\n\
                fn take(b: &[u8]) -> Option<u8> { b.first().copied() }\nfn g(b: &[u8]) { take(b); }";
    refused(&base, head, "a name fn g writes");
}

#[test]
fn a_nested_fn_reading_an_item_of_the_body_it_left_is_refused() {
    let base = "fn f(b: &[u8]) -> usize { const N: usize = 2; fn take(b: &[u8]) -> usize { b.len() + N } take(b) }";
    let head = "fn f(b: &[u8]) -> usize { const N: usize = 2; take(b) }\n\
                fn take(b: &[u8]) -> usize { b.len() + N }";
    refused(
        base,
        head,
        "reads `N`, which an item of the body of `f` binds",
    );
}

#[test]
fn a_nested_fn_moved_out_of_a_body_that_keeps_a_glob_is_refused() {
    let base = "fn k() { use b::*; fn take() { g(); } take(); }";
    let head = "fn k() { use b::*; take(); }\nfn take() { g(); }";
    refused(base, head, "which keeps a glob `use`");
    // the same cut with no glob left in the body: a move, and it passes
    let base = "fn k() { fn take() { g(); } take(); }";
    let head = "fn k() { take(); }\nfn take() { g(); }";
    passes(base, head);
}

#[test]
fn a_public_nested_fn_moved_is_an_added_function() {
    let base = "fn f() -> u8 { pub fn one() -> u8 { 1 } one() }";
    let head = "fn f() -> u8 { one() }\npub fn one() -> u8 { 1 }";
    refused(base, head, "wider than private");
}

// a tail or `?` call through a type alias of the file

#[test]
fn a_tail_call_through_an_alias_of_the_file_passes() {
    let base = "type Answer = Result<u8, E>;\nfn f(a: u8) -> Answer { let v = g(a)?; Ok(v) }";
    let head = "type Answer = Result<u8, E>;\nfn f(a: u8) -> Answer { part(a) }\n\
                fn part(a: u8) -> Result<u8, E> { let v = g(a)?; Ok(v) }";
    passes(base, head);
    // the alias added by the cut, private and named nowhere in the base
    let base = "fn f(a: u8) -> (u8, u8) { let v = (a, a); v }";
    let head = "type Pair = (u8, u8);\nfn f(a: u8) -> (u8, u8) { part(a) }\nfn part(a: u8) -> Pair { let v = (a, a); v }";
    let v = passes(base, head);
    assert_eq!(
        notes_of(&v),
        vec!["a private type alias added, named nowhere in the base file".to_string()]
    );
}

#[test]
fn a_tail_call_through_an_alias_of_another_type_or_file_is_refused() {
    let base = "type Answer = Result<u8, E>;\nfn f(a: u8) -> Answer { let v = g(a)?; Ok(v) }";
    let head = "type Answer = Result<u8, E>;\nfn f(a: u8) -> Answer { part(a) }\n\
                fn part(a: u8) -> Result<u8, F> { let v = g(a)?; Ok(v) }";
    refused(
        base,
        head,
        "does not return the caller's type written the same",
    );
    // an alias this file does not declare
    let base = "use super::Answer;\nfn f(a: u8) -> Answer { let v = g(a)?; Ok(v) }";
    let head = "use super::Answer;\nfn f(a: u8) -> Answer { part(a) }\n\
                fn part(a: u8) -> Result<u8, E> { let v = g(a)?; Ok(v) }";
    refused(
        base,
        head,
        "does not return the caller's type written the same",
    );
    // an alias added public, or under a name the base file writes, stays an item change
    let base = "fn f(a: u8) -> (u8, u8) { let v = (a, a); v }";
    let head = "pub type Pair = (u8, u8);\nfn f(a: u8) -> (u8, u8) { part(a) }\nfn part(a: u8) -> Pair { let v = (a, a); v }";
    refused(base, head, "an item other than a function changed");
    // an alias added under a name the base file writes (here through a glob) stays an item change
    let base =
        "use x::*;\nfn g() -> Pair { Pair::new() }\nfn f(a: u8) -> (u8, u8) { let v = (a, a); v }";
    let head = "use x::*;\ntype Pair = (u8, u8);\nfn g() -> Pair { Pair::new() }\nfn f(a: u8) -> (u8, u8) { part(a) }\nfn part(a: u8) -> Pair { let v = (a, a); v }";
    refused(base, head, "an item other than a function changed");
}

#[test]
fn every_verdict_prints_one_line() {
    let v = judge_sources(
        "x.rs",
        NESTED_BASE,
        "fn f(b: &[u8]) -> Option<u8> { let v = take(b)?; Some(v) }\nfn take(b: &[u8]) -> Option<u8> { b.first().copied() }\n#[test] fn t() {}",
        &Options::default(),
    );
    let text: Vec<String> = v.iter().map(ToString::to_string).collect();
    assert!(
        text.iter()
            .any(|t| t.starts_with("TESTS x.rs (added test items: 1;")),
        "{text:#?}"
    );
    assert!(
        text.iter().any(|t| t.starts_with("NOTED x.rs:2 fn take (")),
        "{text:#?}"
    );
    assert!(
        text.iter().any(|t| t.starts_with("PASS x.rs:1 fn f")),
        "{text:#?}"
    );
}
