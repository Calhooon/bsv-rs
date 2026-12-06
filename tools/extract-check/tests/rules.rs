//! The refusals no pair of the corpus reaches, each reached here: the check's every refusal
//! rule is reached by a test of this crate.

mod support;

use support::{judge, refused};

#[test]
fn an_added_function_that_calls_itself_is_refused() {
    let base = "fn f(a: u8) { one(a); }";
    let head = "fn f(a: u8) { part(a); }\nfn part(a: u8) { part(a); }";
    refused(base, head, "calls itself");
}

#[test]
fn a_method_taking_self_called_by_its_path_is_refused() {
    let base = "impl S { fn f(&self) { one(self); } }";
    let head = "impl S { fn f(&self) { Self::part(self); }\nfn part(&self) { one(self); } }";
    refused(base, head, "but is not called as `self.part(..)`");
}

#[test]
fn a_function_added_to_a_trait_is_refused() {
    let base = "trait T { fn f(&self) { one(self); } }";
    let head = "trait T { fn f(&self) { self.part(); }\nfn part(&self) { one(self); } }";
    refused(base, head, "`part` is added to a trait");
}

#[test]
fn a_let_at_a_call_that_binds_no_plain_name_is_refused() {
    let base = "fn f(a: u8) -> u8 { let mut v = g(a); v }";
    let head =
        "fn f(a: u8) -> u8 { let mut v = part(a); v }\nfn part(a: u8) -> u8 { let v = g(a); v }";
    refused(base, head, "binds no plain name or tuple of names");
}

#[test]
fn a_side_that_does_not_parse_is_refused() {
    refused("fn f(", "fn f() {}", "the base does not parse");
    refused("fn f() {}", "fn f(", "the head does not parse");
}

#[test]
fn a_changed_inner_attribute_of_the_file_is_refused() {
    let base = "fn f(a: u8) { one(a); }";
    let head = "#![allow(unused)]\nfn f(a: u8) { part(a); }\nfn part(a: u8) { one(a); }";
    refused(base, head, "the file's inner attributes changed");
}

#[test]
fn a_function_of_the_base_that_is_gone_is_refused() {
    let base = "fn f(a: u8) { one(a); }\nfn g() {}";
    let head = "fn f(a: u8) { one(a); }";
    refused(base, head, "a function of the base is gone");
}

#[test]
fn an_added_name_defined_twice_is_refused() {
    let base = "fn f(a: u8) { one(a); }";
    let head = "fn f(a: u8) { part(a); }\nfn part(a: u8) { one(a); }\nfn part(a: u8) { one(a); }";
    refused(base, head, "an added name is defined more than once");
}

#[test]
fn a_refusal_prints_its_place_and_reason() {
    let base = "fn f(a: u8) { one(a); }\nfn g() {}";
    let head = "fn f(a: u8) { one(a); }";
    let v = judge(base, head);
    assert_eq!(
        v[0].to_string(),
        "REFUSED (x.rs:2 fn g: a function of the base is gone)"
    );
}

#[test]
fn a_return_inside_a_macro_of_a_helper_called_without_a_question_mark_is_refused() {
    let base = "fn f(a: u8) -> u8 { let v = g(a); m!(if v > 1 { return 0 }); v }";
    let head = "fn f(a: u8) -> u8 { let v = part(a); v }\n\
                fn part(a: u8) -> u8 { let v = g(a); m!(if v > 1 { return 0 }); v }";
    refused(base, head, "holds a `return` or a `?`");
}

#[test]
fn an_item_changed_in_an_impl_block_a_trait_or_a_module_is_refused() {
    let cut = "fn f(a: u8) { part(a); }\nfn part(a: u8) { one(a); }";
    for (b, h) in [
        ("impl S { const K: u8 = 1; }", "impl S { const K: u8 = 2; }"),
        ("trait T { fn t(&self); }", "trait T { fn t(&mut self); }"),
        (
            "mod m { const K: u8 = 1; }",
            "mod m { pub const K: u8 = 1; }",
        ),
        (
            "mod m { const K: u8 = 1; }",
            "pub mod m { const K: u8 = 1; }",
        ),
    ] {
        let base = format!("{b}\nfn f(a: u8) {{ one(a); }}");
        let head = format!("{h}\n{cut}");
        refused(&base, &head, "an item other than a function changed");
    }
}

#[test]
fn an_item_added_beside_the_functions_is_refused() {
    refused(
        "fn f() {}",
        "const C: u8 = 1;\nfn f() {}",
        "an item added or removed",
    );
}
