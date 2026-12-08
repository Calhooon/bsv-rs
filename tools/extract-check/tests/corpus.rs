//! The red corpus: every shape a line-reading extraction checker once passed (and the ones
//! found beside them), each a pair of sources the check must REFUSE, and beside each an honest
//! sibling cut it must PASS.

use extract_check::{judge_sources, Options, Verdict};

fn judge(base: &str, head: &str) -> Vec<Verdict> {
    judge_sources("x.rs", base, head, &Options::default())
}

fn refused(base: &str, head: &str, needle: &str) {
    let v = judge(base, head);
    assert!(
        v.iter()
            .any(|v| matches!(v, Verdict::Refused { reason, .. } if reason.contains(needle))),
        "expected a refusal naming {needle:?}, got {v:#?}"
    );
}

fn passes(base: &str, head: &str) -> Vec<String> {
    let v = judge(base, head);
    assert!(
        !v.is_empty() && v.iter().all(Verdict::is_pass),
        "expected PASS, got {v:#?}"
    );
    v.iter()
        .flat_map(|v| match v {
            Verdict::Pass { dropped, .. } => dropped.clone(),
            _ => Vec::new(),
        })
        .collect()
}

#[test]
fn code_added_beside_a_helper_call_is_refused() {
    let base = "fn f(a: u32) -> u32 { let total = a + 2; total }";
    let head = "fn f(a: u32) -> u32 { let total = 1 + part(a); total }\nfn part(a: u32) -> u32 { let total = a + 2; total }";
    refused(base, head, "shape the check does not put back");
}

#[test]
fn code_added_beside_a_helper_call_honest_sibling_passes() {
    let base = "fn f(a: u32) -> u32 { let total = a + 2; total }";
    let head = "fn f(a: u32) -> u32 { let total = part(a); total }\nfn part(a: u32) -> u32 { let total = a + 2; total }";
    let dropped = passes(base, head);
    assert_eq!(dropped, vec!["a (in part)".to_string()]);
}

#[test]
fn a_refusal_added_in_a_helpers_arguments_is_refused() {
    let base = "fn f(a: &A, b: &B) -> Result<(), E> { check(a)?; Ok(()) }";
    let head = "fn f(a: &A, b: &B) -> Result<(), E> { part(a, validate(b)?)?; Ok(()) }\n\
                fn part(a: &A, z: ()) -> Result<(), E> { check(a)?; Ok(()) }";
    refused(base, head, "not a plain place");
}

#[test]
fn a_refusal_in_a_helpers_arguments_honest_sibling_passes() {
    let base = "fn f(a: &A, b: &B) -> Result<(), E> { check(a)?; validate(b)?; Ok(()) }";
    let head = "fn f(a: &A, b: &B) -> Result<(), E> { part(a, b)?; Ok(()) }\n\
                fn part(a: &A, b: &B) -> Result<(), E> { check(a)?; validate(b)?; Ok(()) }";
    passes(base, head);
}

#[test]
fn a_dropped_let_is_refused() {
    let base = "fn f(m: &M) { let g = m.take(); work(m); }";
    let head = "fn f(m: &M) { part(m); work(m); }\nfn part(m: &M) { m.take(); }";
    refused(base, head, "differs from the base's");
}

#[test]
fn a_dropped_let_honest_sibling_passes_and_lists_the_local() {
    let base = "fn f(m: &M) { let g = m.take(); work(m); }";
    let head = "fn f(m: &M) { part(m); work(m); }\nfn part(m: &M) { let g = m.take(); }";
    let dropped = passes(base, head);
    assert_eq!(
        dropped,
        vec!["m (in part)".to_string(), "g (in part)".to_string()]
    );
}

#[test]
fn a_guard_whose_drop_would_move_is_refused() {
    let base = "fn f(m: &M) { let g = m.lock(); work(m); }";
    let head = "fn f(m: &M) { part(m); work(m); }\nfn part(m: &M) { let g = m.lock(); }";
    refused(base, head, "would now drop at the end of `part`");
    let head = "fn f(m: &M) { part(m); work(m); }\nfn part(m: &M) { let g: MutexGuard<'_, u8> = m.get(); }";
    refused(
        base.replace("m.lock()", "m.get()")
            .replace("let g", "let g: MutexGuard<'_, u8>")
            .as_str(),
        head,
        "MutexGuard",
    );
}

#[test]
fn a_guard_named_by_the_caller_is_refused() {
    let base = "fn f(m: &M) { let g = m.hold(); work(m); }";
    let head = "fn f(m: &M) { part(m); work(m); }\nfn part(m: &M) { let g = m.hold(); }";
    let opts = {
        let mut o = Options::default();
        o.guard_methods.insert("hold".to_string());
        o
    };
    let v = judge_sources("x.rs", base, head, &opts);
    assert!(v.iter().any(|v| !v.is_pass()), "{v:#?}");
    passes(base, head);
}

#[test]
fn an_early_return_added_inside_a_block_is_refused() {
    let base = "fn f(x: u32) -> Result<u32, E> { if x > 1 { check(x)?; } more(x)?; Ok(x) }";
    let head = "fn f(x: u32) -> Result<u32, E> { part(x)?; more(x)?; Ok(x) }\n\
                fn part(x: u32) -> Result<(), E> { if x > 1 { check(x)?; return Ok(()); } Ok(()) }";
    refused(base, head, "returns `Ok (())` early");
}

#[test]
fn an_early_return_of_an_error_honest_sibling_passes() {
    let base =
        "fn f(x: u32) -> Result<u32, E> { if x > 1 { return Err(E::Big); } more(x)?; Ok(x) }";
    let head = "fn f(x: u32) -> Result<u32, E> { part(x)?; more(x)?; Ok(x) }\n\
                fn part(x: u32) -> Result<(), E> { if x > 1 { return Err(E::Big); } Ok(()) }";
    passes(base, head);
}

#[test]
fn arguments_swapped_at_a_call_are_refused() {
    let base = "fn f(a: &T, b: &T) -> R { check(a)?; check2(b)?; done(a, b) }";
    let head = "fn f(a: &T, b: &T) -> R { part(b, a)?; done(a, b) }\n\
                fn part(a: &T, b: &T) -> R { check(a)?; check2(b)?; Ok(()) }";
    refused(base, head, "not the parameters' names in order");
}

#[test]
fn arguments_in_order_honest_sibling_passes() {
    let base = "fn f(a: &T, b: &T) -> Result<u8, E> { check(a)?; check2(b)?; done(a, b) }";
    let head = "fn f(a: &T, b: &T) -> Result<u8, E> { part(a, b)?; done(a, b) }\n\
                fn part(a: &T, b: &T) -> Result<(), E> { check(a)?; check2(b)?; Ok(()) }";
    passes(base, head);
}

#[test]
fn an_argument_renamed_at_a_call_is_refused() {
    let base = "fn f(a: u8, c: u8) -> u8 { let x = g(a); x }";
    let head =
        "fn f(a: u8, c: u8) -> u8 { let x = h(c); x }\nfn h(a: u8) -> u8 { let x = g(a); x }";
    refused(base, head, "is bound to the parameter `a`");
}

#[test]
fn an_argument_cast_at_a_call_is_refused() {
    let base = "fn f(n: u64) -> u64 { let y = g(n); y }";
    let head =
        "fn f(n: u64) -> u64 { let y = h(n as u8); y }\nfn h(n: u8) -> u64 { let y = g(n); y }";
    refused(base, head, "not a plain place");
}

#[test]
fn a_struct_literal_argument_is_refused() {
    let base = "fn f(a: &T) -> Result<(), E> { check(a)?; done(a) }";
    let head = "fn f(a: &T) -> Result<(), E> { part(a, S { k: 1 })?; done(a) }\n\
                fn part(a: &T, s: S) -> Result<(), E> { check(a)?; Ok(()) }";
    refused(base, head, "not a plain place");
}

#[test]
fn a_tuple_tail_swapped_is_refused() {
    let base = "fn f(x: &T) -> (U, U) { let a = g(x); let b = h(x); use2(&a, &b); (a, b) }";
    let head = "fn f(x: &T) -> (U, U) { let (a, b) = part(x); use2(&a, &b); (a, b) }\n\
                fn part(x: &T) -> (U, U) { let a = g(x); let b = h(x); (b, a) }";
    refused(base, head, "is not the names its call binds");
}

#[test]
fn a_tuple_tail_in_order_honest_sibling_passes() {
    let base = "fn f(x: &T) -> (U, U) { let a = g(x); let b = h(x); use2(&a, &b); (a, b) }";
    let head = "fn f(x: &T) -> (U, U) { let (a, b) = part(x); use2(&a, &b); (a, b) }\n\
                fn part(x: &T) -> (U, U) { let a = g(x); let b = h(x); (a, b) }";
    passes(base, head);
}

#[test]
fn a_tail_that_returns_another_value_is_refused() {
    let base = "fn f(x: &T, y: V) -> V { let v = compute(x); keep(v) }";
    let head = "fn f(x: &T, y: V) -> V { let v = part(x, y); keep(v) }\n\
                fn part(x: &T, y: V) -> V { let v = compute(x); y }";
    refused(base, head, "is not the names its call binds");
}

#[test]
fn a_question_mark_added_after_a_block_is_refused() {
    let base = "fn f(x: u8) -> R { let v = h0(x); match v { A => g(), B => k() }; Ok(()) }";
    let head = "fn f(x: u8) -> R { let v = h(x); match v { A => g(), B => k() }?; Ok(()) }\n\
                fn h(x: u8) -> u8 { let v = h0(x); v }";
    refused(base, head, "differs from the base's");
}

#[test]
fn a_question_mark_dropped_at_a_call_is_refused() {
    let base = "fn f(x: u8) -> Result<u8, E> { check(x)?; Ok(x) }";
    let head = "fn f(x: u8) -> Result<u8, E> { part(x); Ok(x) }\n\
                fn part(x: u8) -> Result<(), E> { check(x)?; Ok(()) }";
    refused(base, head, "returns a value");
}

#[test]
fn a_question_mark_through_another_error_type_is_refused() {
    let base = "fn f(x: u8) -> Result<u8, E> { check(x)?; Ok(x) }";
    let head = "fn f(x: u8) -> Result<u8, E> { part(x)?; Ok(x) }\n\
                fn part(x: u8) -> Result<(), F> { check(x)?; Ok(()) }";
    refused(base, head, "the caller's `Result` type");
}

#[test]
fn a_brace_added_around_a_call_is_refused() {
    let base = "fn f(x: u8) { let a = one(x); two(x); }";
    let head = "fn f(x: u8) { { part(x); } two(x); }\nfn part(x: u8) { let a = one(x); }";
    refused(base, head, "differs from the base's");
}

#[test]
fn a_brace_added_inside_a_helper_is_refused() {
    let base = "fn f(x: u8) { one(x); two(x); }";
    let head = "fn f(x: u8) { part(x); }\nfn part(x: u8) { { one(x); } two(x); }";
    refused(base, head, "differs from the base's");
}

#[test]
fn a_name_defined_twice_in_one_scope_and_changed_is_refused() {
    // paired by their `cfg`s, the changed one is judged and refused
    let base = "#[cfg(a)] fn f() -> R { check()?; Ok(()) }\n#[cfg(not(a))] fn f() -> R { Ok(()) }";
    let head = "#[cfg(a)] fn f() -> R { Ok(()) }\n#[cfg(not(a))] fn f() -> R { Ok(()) }";
    refused(base, head, "differs from the base's");
    // two definitions whose `cfg`s do not tell them apart are not judged
    let base = "#[cfg(a)] fn f() -> R { check()?; Ok(()) }\n#[cfg(a)] fn f() -> R { Ok(()) }";
    let head = "#[cfg(a)] fn f() -> R { Ok(()) }\n#[cfg(a)] fn f() -> R { Ok(()) }";
    refused(base, head, "defined more than once");
}

#[test]
fn two_impls_with_one_method_name_are_judged_apart() {
    let base = "impl A { fn new() -> Result<A, E> { check()?; Ok(A) } }\nimpl B { fn new() -> R { Ok(B) } }";
    let head = "impl A { fn new() -> Result<A, E> { Self::part()?; Ok(A) } fn part() -> Result<(), E> { Ok(()) } }\nimpl B { fn new() -> R { Ok(B) } }";
    refused(base, head, "differs from the base's");
    let head = "impl A { fn new() -> Result<A, E> { Self::part()?; Ok(A) } fn part() -> Result<(), E> { check()?; Ok(()) } }\nimpl B { fn new() -> R { Ok(B) } }";
    let base = "impl A { fn new() -> Result<A, E> { check()?; Ok(A) } }\nimpl B { fn new() -> R { Ok(B) } }";
    passes(base, head);
}

#[test]
fn statements_swapped_inside_a_helper_are_refused() {
    let base = "fn f(x: u8) -> Result<u8, E> { first(x)?; second(x)?; Ok(x) }";
    let head = "fn f(x: u8) -> Result<u8, E> { part(x)?; Ok(x) }\n\
                fn part(x: u8) -> Result<(), E> { second(x)?; first(x)?; Ok(())}";
    refused(base, head, "differs from the base's");
}

#[test]
fn a_helper_reading_a_name_the_caller_binds_is_refused() {
    let base = "fn f(a: u8) -> u8 { let check = |v: u8| v; let x = check(a); x }";
    let head = "fn f(a: u8) -> u8 { let check = |v: u8| v; let x = part(a); x }\nfn part(a: u8) -> u8 { let x = check(a); x }";
    refused(base, head, "reads the name `check`");
}

#[test]
fn a_helper_local_read_after_the_call_is_refused() {
    let base = "fn f(a: u8) -> u8 { let tmp = 1; let tmp = a + 2; let x = tmp; use1(tmp); x }";
    let head = "fn f(a: u8) -> u8 { let tmp = 1; let x = part(a); use1(tmp); x }\nfn part(a: u8) -> u8 { let tmp = a + 2; let x = tmp; x }";
    refused(base, head, "a name read after the call");
}

#[test]
fn an_added_name_already_in_the_base_file_is_refused() {
    let base = "use other::*;\nfn f(a: u8) { part(a); }";
    let head = "use other::*;\nfn f(a: u8) { part(a); }\nfn part(a: u8) {}";
    refused(base, head, "already a name in the base file");
}

#[test]
fn a_public_or_generic_or_async_helper_is_refused() {
    let base = "fn f(a: u8) { one(a); }";
    refused(
        base,
        "fn f(a: u8) { part(a); }\npub fn part(a: u8) { one(a); }",
        "wider than private",
    );
    refused(
        base,
        "fn f(a: u8) { part(a); }\nfn part<T>(a: u8) { one(a); }",
        "generic parameters",
    );
    refused(
        base,
        "fn f(a: u8) { part(a); }\nasync fn part(a: u8) { one(a); }",
        "its future is not awaited",
    );
    refused(
        base,
        "fn f(a: u8) { part(a); }\nconst fn part(a: u8) { one(a); }",
        "not a plain or `async` `fn`",
    );
    refused(
        base,
        "fn f(a: u8) { part(a); }\n#[inline] fn part(a: u8) { one(a); }",
        "carries an attribute",
    );
    refused(
        base,
        "fn f(a: u8) { part(a); }\nfn part(mut a: u8) { one(a); }",
        "not a plain name",
    );
}

#[test]
fn a_question_mark_inside_a_closure_is_refused() {
    let base = "fn f(a: u8) -> Result<u8, E> { let c = || -> Result<(), E> { one(a)?; Ok(()) }; c()?; Ok(a) }";
    let head = "fn f(a: u8) -> Result<u8, E> { let c = || -> Result<(), E> { part(a)?; Ok(()) }; c()?; Ok(a) }\n\
                fn part(a: u8) -> Result<(), E> { one(a)?; Ok(()) }";
    refused(base, head, "inside a closure");
}

#[test]
fn a_helper_no_changed_function_puts_back_is_refused() {
    let base = "fn f(a: u8) { one(a); }";
    let head = "fn f(a: u8) { one(a); }\nfn part(a: u8) { one(a); }";
    refused(base, head, "no changed function's body puts back");
}

#[test]
fn an_item_other_than_a_function_changed_is_refused() {
    let base = "const K: u8 = 1;\nfn f(a: u8) { one(a); }";
    let head = "const K: u8 = 2;\nfn f(a: u8) { part(a); }\nfn part(a: u8) { one(a); }";
    refused(base, head, "an item other than a function changed");
}

#[test]
fn a_literal_changed_inside_a_helper_is_refused() {
    let base = "fn f(a: u8) -> bool { let ok = a > 3; ok }";
    let head = "fn f(a: u8) -> bool { let ok = part(a); ok }\nfn part(a: u8) -> bool { let ok = a > 4; ok }";
    refused(base, head, "differs from the base's");
}

#[test]
fn a_method_helper_with_a_field_argument_passes() {
    let base = "impl S { fn f(&self, n: u8) -> Result<u8, E> { check(&self.limit, n)?; self.limit.touch(); Ok(n) } }";
    let head = "impl S { fn f(&self, n: u8) -> Result<u8, E> { self.part(&self.limit, n)?; Ok(n) }\n\
                fn part(&self, limit: &L, n: u8) -> Result<(), E> { check(&limit, n)?; limit.touch(); Ok(()) } }";
    // the parameter `limit` stands where `self.limit` stood: `&limit` is `&self.limit`
    passes(base, head);
}

#[test]
fn a_field_argument_bound_to_a_name_the_helper_rebinds_is_refused() {
    let base = "impl S { fn f(&self) { use1(self.limit); } }";
    let head = "impl S { fn f(&self) { self.part(self.limit); }\nfn part(&self, limit: u8) { let limit = 3; use1(limit); } }";
    refused(base, head, "binds `limit`");
}

#[test]
fn a_receiver_written_otherwise_is_refused() {
    let base = "impl S { fn f(&mut self) { self.one(); } }";
    let head = "impl S { fn f(&mut self) { self.part(); }\nfn part(&self) { self.one(); } }";
    refused(base, head, "receiver is not written as the caller's");
}

#[test]
fn a_tail_call_with_the_callers_type_passes() {
    let base = "fn f(a: u8) -> Result<u8, E> { one(a)?; if a > 2 { return Err(E::Big); } Ok(a) }";
    let head = "fn f(a: u8) -> Result<u8, E> { one(a)?; part(a) }\n\
                fn part(a: u8) -> Result<u8, E> { if a > 2 { return Err(E::Big); } Ok(a) }";
    passes(base, head);
}

#[test]
fn nested_helpers_put_back_in_order_pass_and_a_cycle_is_refused() {
    let base = "fn f(a: u8) -> Result<u8, E> { one(a)?; two(a)?; three(a)?; Ok(a) }";
    let head = "fn f(a: u8) -> Result<u8, E> { outer(a)?; three(a)?; Ok(a) }\n\
                fn outer(a: u8) -> Result<(), E> { one(a)?; inner(a)?; Ok(()) }\n\
                fn inner(a: u8) -> Result<(), E> { two(a)?; Ok(()) }";
    passes(base, head);
    let head = "fn f(a: u8) -> Result<u8, E> { outer(a)?; three(a)?; Ok(a) }\n\
                fn outer(a: u8) -> Result<(), E> { one(a)?; outer(a)?; Ok(()) }";
    refused(base, head, "calls itself");
}

#[test]
fn a_comment_or_layout_change_alone_judges_nothing() {
    let base = "fn f(a: u8) { one(a); }";
    let head = "// a comment\nfn f(a: u8) {\n    one(a); // here\n}";
    assert!(judge(base, head).is_empty());
}

#[test]
fn a_return_in_a_helper_called_without_a_question_mark_is_refused() {
    // put back, the `return` would leave the caller; in the head it leaves the helper alone
    let base = "fn f(x: u8) -> u8 { if x > 1 { return 0; } let v = g(x); v }";
    let head = "fn f(x: u8) -> u8 { let v = part(x); v }\n\
                fn part(x: u8) -> u8 { if x > 1 { return 0; } let v = g(x); v }";
    refused(base, head, "holds a `return` or a `?`");
    let base = "fn f(x: u8) -> Result<u8, E> { check(x)?; let v = g(x); Ok(v) }";
    let head = "fn f(x: u8) -> Result<u8, E> { let v = part(x); Ok(v) }\n\
                fn part(x: u8) -> u8 { check(x)?; let v = g(x); v }";
    refused(base, head, "holds a `return` or a `?`");
}

#[test]
fn an_argument_by_its_own_name_honest_sibling_passes() {
    let base = "fn f(a: u8, c: u8) -> u8 { let x = g(a); x }";
    let head =
        "fn f(a: u8, c: u8) -> u8 { let x = h(a); x }\nfn h(a: u8) -> u8 { let x = g(a); x }";
    passes(base, head);
}

#[test]
fn an_argument_left_uncast_honest_sibling_passes() {
    let base = "fn f(n: u64) -> u64 { let y = g(n); y }";
    let head = "fn f(n: u64) -> u64 { let y = h(n); y }\nfn h(n: u64) -> u64 { let y = g(n); y }";
    passes(base, head);
}

#[test]
fn a_tail_naming_its_binding_honest_sibling_passes() {
    let base = "fn f(x: &T, y: V) -> V { let v = compute(x); keep(v) }";
    let head = "fn f(x: &T, y: V) -> V { let v = part(x); keep(v) }\n\
                fn part(x: &T) -> V { let v = compute(x); v }";
    passes(base, head);
}

#[test]
fn a_block_left_as_written_honest_sibling_passes() {
    let base = "fn f(x: u8) -> R { let v = h0(x); match v { A => g(), B => k() }; Ok(()) }";
    let head = "fn f(x: u8) -> R { let v = h(x); match v { A => g(), B => k() }; Ok(()) }\n\
                fn h(x: u8) -> u8 { let v = h0(x); v }";
    passes(base, head);
}

#[test]
fn a_cut_with_no_brace_added_honest_sibling_passes() {
    let base = "fn f(x: u8) { let a = one(x); two(x); }";
    let head = "fn f(x: u8) { part(x); two(x); }\nfn part(x: u8) { let a = one(x); }";
    passes(base, head);
    let base = "fn f(x: u8) { { one(x); } two(x); }";
    let head = "fn f(x: u8) { part(x); }\nfn part(x: u8) { { one(x); } two(x); }";
    passes(base, head);
}

#[test]
fn a_name_defined_twice_and_left_unchanged_beside_an_honest_cut_passes() {
    let base = "#[cfg(a)] fn g() {}\n#[cfg(not(a))] fn g() {}\nfn f(x: u8) -> Result<u8, E> { check(x)?; Ok(x) }";
    let head = "#[cfg(a)] fn g() {}\n#[cfg(not(a))] fn g() {}\nfn f(x: u8) -> Result<u8, E> { part(x)?; Ok(x) }\n\
                fn part(x: u8) -> Result<(), E> { check(x)?; Ok(()) }";
    passes(base, head);
}

#[test]
fn a_question_mark_kept_at_a_call_honest_sibling_passes() {
    let base = "fn f(x: u8) -> Result<u8, E> { check(x)?; Ok(x) }";
    let head = "fn f(x: u8) -> Result<u8, E> { part(x)?; Ok(x) }\n\
                fn part(x: u8) -> Result<(), E> { check(x)?; Ok(()) }";
    passes(base, head);
}

#[test]
fn a_unit_variant_in_the_callers_patterns_is_no_binding() {
    let base = "fn f(x: Option<u8>) -> Result<u8, E> { let v = match x { None => 0, Some(v) => v }; check(v)?; Ok(v) }";
    let head = "fn f(x: Option<u8>) -> Result<u8, E> { let v = match x { None => 0, Some(v) => v }; part(v)?; Ok(v) }\n\
                fn part(v: u8) -> Result<(), E> { if v > 1 { return Err(E::from(None)); } check(v)?; Ok(()) }";
    // the helper reads `None`; the caller's `None` is a pattern, not a local
    refused(base, head, "differs from the base's");
    let base = "fn f(x: Option<u8>) -> Result<u8, E> { let v = match x { None => 0, Some(v) => v }; if v > 1 { return Err(E::from(None)); } check(v)?; Ok(v) }";
    passes(base, head);
}

#[test]
fn a_name_read_by_a_nested_helper_that_the_caller_binds_is_refused() {
    let base = "fn f(a: u8) -> u8 { let check = |v: u8| v; let x = check(a); x }";
    let head = "fn f(a: u8) -> u8 { let check = |v: u8| v; let x = outer(a); x }\n\
                fn outer(a: u8) -> u8 { let x = inner(a); x }\n\
                fn inner(a: u8) -> u8 { let x = check(a); x }";
    refused(base, head, "reads the name `check`");
}

#[test]
fn a_name_captured_by_a_format_string_that_the_caller_binds_is_refused() {
    let base = "fn f(a: u8) -> String { let label = \"x\"; let s = format!(\"{label}{a}\"); s }";
    let head = "fn f(a: u8) -> String { let label = \"x\"; let s = part(a); s }\n\
                fn part(a: u8) -> String { let s = format!(\"{label}{a}\"); s }";
    refused(base, head, "reads the name `label`");
}

#[test]
fn a_field_put_in_place_of_a_name_the_caller_binds_is_refused() {
    let base = "impl S { fn f(&self, limit: u8) { make(S2 { limit }); } }";
    let head = "impl S { fn f(&self, limit: u8) { self.part(self.limit); }\nfn part(&self, limit: u8) { make(S2 { limit }); } }";
    refused(base, head, "a name the caller also binds");
}

#[test]
fn a_field_put_in_place_of_a_shorthand_field_is_written_out() {
    let base = "impl S { fn f(&self) { make(S2 { limit: self.limit }); } }";
    let head = "impl S { fn f(&self) { self.part(self.limit); }\nfn part(&self, limit: u8) { make(S2 { limit }); } }";
    passes(base, head);
    let base = "impl S { fn f(&self) { make(S2 { limit }); } }";
    refused(base, head, "differs from the base's");
}

#[test]
fn a_helper_taking_an_impl_trait_is_refused() {
    let base = "fn f(r: &mut R) { one(r); }";
    let head = "fn f(r: &mut R) { part(r); }\nfn part(r: &mut impl Read) { one(r); }";
    refused(base, head, "generic parameters");
}

/// The four lists a PASS carries: the drops moved, the parameters passed by reference, the
/// types the added functions' signatures write and the macros read as written.
fn pass_lists(base: &str, head: &str) -> [Vec<String>; 4] {
    let v = judge(base, head);
    assert!(
        v.len() == 1 && v[0].is_pass(),
        "expected one PASS, got {v:#?}"
    );
    match &v[0] {
        Verdict::Pass {
            dropped,
            borrowed,
            fixed,
            macros,
            ..
        } => [
            dropped.clone(),
            borrowed.clone(),
            fixed.clone(),
            macros.clone(),
        ],
        _ => Default::default(),
    }
}

#[test]
fn a_local_put_back_that_shadows_an_item_a_later_helper_reads_is_refused() {
    let base = "fn k() -> i32 { 7 }\nfn f() -> i32 { let k = || 1; let r = k(); r }";
    let head = "fn k() -> i32 { 7 }\nfn f() -> i32 { part1(); let r = part2(); r }\n\
                fn part1() { let k = || 1; }\nfn part2() -> i32 { let r = k(); r }";
    refused(base, head, "which the caller binds");
}

#[test]
fn a_question_mark_statement_whose_helper_tail_is_not_ok_unit_is_refused() {
    let base = "fn f(a: &A, b: &B) -> Result<(), E> { check(a)?; Ok(()) }";
    let head = "fn f(a: &A, b: &B) -> Result<(), E> { part(a, b)?; Ok(()) }\n\
                fn part(a: &A, b: &B) -> Result<(), E> { check(a)?; validate(b) }";
    refused(base, head, "is not `Ok(())`");
}

#[test]
fn a_changed_signature_or_attribute_is_refused() {
    let base = "fn f(a: u32) -> u32 { a + 2 }";
    let head = "#[inline]\nfn f(a: u32) -> u32 { part(a) }\nfn part(a: u32) -> u32 { a + 2 }";
    refused(base, head, "the signature or attributes changed");
    // made a test, it is no longer the base's function in a build that is not a test's
    let head = "#[cfg(test)]\nfn f(a: u32) -> u32 { part(a) }\nfn part(a: u32) -> u32 { a + 2 }";
    refused(base, head, "a function of the base is gone");
}

#[test]
fn a_guard_passed_by_value_to_a_helper_is_refused() {
    let base = "fn f(g: MutexGuard<u8>) { work(&g); }";
    let head = "fn f(g: MutexGuard<u8>) { part(g); }\nfn part(g: MutexGuard<u8>) { work(&g); }";
    refused(base, head, "would now drop at the end");
}

#[test]
fn a_mutable_borrow_bound_to_a_shared_reference_parameter_is_refused() {
    let base = "fn f(p: &mut T) { one(p); }";
    let head = "fn f(p: &mut T) { part(&mut p); }\nfn part(p: &T) { one(p); }";
    refused(base, head, "is a borrow bound to the parameter");
}

#[test]
fn a_tail_helper_returning_another_type_is_refused() {
    let base = "fn f(a: u8) -> u32 { g(a) }";
    let head = "fn f(a: u8) -> u32 { part(a) }\nfn part(a: u8) -> u64 { g(a) }";
    refused(
        base,
        head,
        "does not return the caller's type written the same",
    );
}

#[test]
fn a_question_mark_inside_a_macro_of_a_helper_called_without_one_is_refused() {
    let base = "fn f(a: u8) -> Result<u8, E> { let v = m!(g(a)?); Ok(v) }";
    let head = "fn f(a: u8) -> Result<u8, E> { let v = part(a); Ok(v) }\n\
                fn part(a: u8) -> u8 { let v = m!(g(a)?); v }";
    refused(base, head, "holds a `return` or a `?`");
}

#[test]
fn a_debug_format_in_a_helper_is_no_question_mark() {
    let base = "fn f(a: u8) { log(format!(\"{:?}\", a)); }";
    let head = "fn f(a: u8) { part(a); }\nfn part(a: u8) { log(format!(\"{:?}\", a)); }";
    passes(base, head);
}

#[test]
fn a_receiver_taken_by_value_is_listed_with_the_drops() {
    let base = "impl S { fn f(self) { one(&self); } }";
    let head = "impl S { fn f(self) { self.part(); }\nfn part(self) { one(&self); } }";
    let [dropped, ..] = pass_lists(base, head);
    assert_eq!(dropped, vec!["self (in part)".to_string()]);
}

#[test]
fn the_types_a_helpers_signature_writes_are_listed() {
    // the base left `v`'s type to inference; the helper's signature writes it
    let base = "fn f(a: u8) -> u32 { let v = g(a); widen(v) }";
    let head = "fn f(a: u8) -> u32 { let v = part(a); widen(v) }\n\
                fn part(a: u8) -> u16 { let v = g(a); v }";
    let [_, _, fixed, _] = pass_lists(base, head);
    assert_eq!(
        fixed,
        vec![
            "a: u8 (in part)".to_string(),
            "-> u16 (in part)".to_string()
        ]
    );
}

#[test]
fn a_macro_the_check_does_not_know_is_listed() {
    // `bail!` can return from where it is written: in the head it leaves `part`, put back it
    // would leave `f`, and the token trees are equal: the PASS lists it for a reader
    let base = "fn f(a: u8) -> Result<u8, E> { let v = g(a); if v > 1 { bail!(\"big\"); } Ok(v) }";
    let head = "fn f(a: u8) -> Result<u8, E> { let v = part(a); Ok(v) }\n\
                fn part(a: u8) -> u8 { let v = g(a); if v > 1 { bail!(\"big\"); } v }";
    let [_, _, _, macros] = pass_lists(base, head);
    assert_eq!(macros, vec!["bail! (in part)".to_string()]);
}

#[test]
fn a_question_mark_statement_whose_helper_returns_a_value_is_refused() {
    let base = "fn f(a: u8) -> Result<(), E> { check(a)?; Ok(()) }";
    let head = "fn f(a: u8) -> Result<(), E> { part(a)?; Ok(()) }\n\
                fn part(a: u8) -> Result<u8, E> { check(a)?; Ok(()) }";
    refused(base, head, "stands alone but `part` returns a value");
}

#[test]
fn a_call_with_fewer_arguments_than_parameters_is_refused() {
    let base = "fn f(a: u8, b: u8) { one(a); two(b); }";
    let head = "fn f(a: u8, b: u8) { part(a); }\nfn part(a: u8, b: u8) { one(a); two(b); }";
    refused(base, head, "1 arguments for 2 parameters");
}
