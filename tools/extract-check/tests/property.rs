//! The property: generated function bodies, cut at random statement boundaries by an honest
//! cutter this test owns, are passed every time; and one random edit of a cut is refused
//! whenever the edited cut, undone by this test's own plain expansion (the oracle), differs
//! from the original body by a token. The oracle shares no code with the check: it expands the
//! cut from the structure the cutter built, renaming parameters to the arguments given.

use extract_check::{judge_sources, Options};

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
    fn chance(&mut self, per_cent: u64) -> bool {
        self.next() % 100 < per_cent
    }
}

/// An argument: a name, borrowed or not.
#[derive(Clone, Debug, PartialEq)]
struct Arg {
    name: String,
    borrow: bool,
}

#[derive(Clone, Debug, PartialEq)]
enum S {
    Let {
        name: String,
        call: String,
        args: Vec<Arg>,
        q: bool,
    },
    Call {
        call: String,
        args: Vec<Arg>,
        q: bool,
    },
    Guard {
        name: String,
        lit: u32,
    },
    Match {
        name: String,
        call: String,
    },
    For {
        name: String,
        call: String,
    },
    Block(Vec<S>),
    /// A cut's call: the added function's index, its arguments, the names it binds, `?`.
    Site {
        helper: usize,
        args: Vec<Arg>,
        binds: Vec<String>,
        q: bool,
    },
}

#[derive(Clone, Debug)]
struct Helper {
    name: String,
    params: Vec<Arg>,
    body: Vec<S>,
    /// The names its tail hands back; for the tail-shape helper, the caller's tail name.
    tail: Vec<String>,
    /// A `Result` helper (every call with `?`) or a plain one.
    result: bool,
    /// Stands as the caller's tail.
    is_tail: bool,
}

#[derive(Clone, Debug)]
struct Cut {
    body: Vec<S>,
    /// The caller's tail name, or none when the tail is a helper's call.
    tail: Option<String>,
    tail_site: Option<(usize, Vec<Arg>)>,
    helpers: Vec<Helper>,
}

fn args_text(args: &[Arg]) -> String {
    args.iter()
        .map(|a| format!("{}{}", if a.borrow { "&" } else { "" }, a.name))
        .collect::<Vec<_>>()
        .join(", ")
}

fn q_text(q: bool) -> &'static str {
    if q {
        "?"
    } else {
        ""
    }
}

fn names_text(n: &[String]) -> String {
    match n.len() {
        0 => "()".to_string(),
        1 => n[0].clone(),
        _ => format!("({})", n.join(", ")),
    }
}

fn render(s: &S, helpers: &[Helper], out: &mut String) {
    match s {
        S::Let {
            name,
            call,
            args,
            q,
        } => out.push_str(&format!(
            "let {name} = {call}({}){};\n",
            args_text(args),
            q_text(*q)
        )),
        S::Call { call, args, q } => {
            out.push_str(&format!("{call}({}){};\n", args_text(args), q_text(*q)))
        }
        S::Guard { name, lit } => out.push_str(&format!(
            "if {name} > {lit} {{ return Err(E::Code({lit})); }}\n"
        )),
        S::Match { name, call } => out.push_str(&format!(
            "match {name} {{ 0 => {call}({name})?, _ => {{}} }}\n"
        )),
        S::For { name, call } => out.push_str(&format!("for i in 0..{name} {{ {call}(i)?; }}\n")),
        S::Block(b) => {
            out.push_str("{\n");
            for s in b {
                render(s, helpers, out);
            }
            out.push_str("}\n");
        }
        S::Site {
            helper,
            args,
            binds,
            q,
        } => {
            let call = format!(
                "{}({}){}",
                helpers[*helper].name,
                args_text(args),
                q_text(*q)
            );
            if binds.is_empty() {
                out.push_str(&format!("{call};\n"));
            } else {
                out.push_str(&format!("let {} = {call};\n", names_text(binds)));
            }
        }
    }
}

fn render_cut(c: &Cut) -> String {
    let mut out = render_caller(c);
    render_helpers(c, &mut out);
    out
}

fn render_caller(c: &Cut) -> String {
    let mut out = String::from("fn f(a: &A, b: u32) -> Result<u32, E> {\n");
    for s in &c.body {
        render(s, &c.helpers, &mut out);
    }
    match (&c.tail, &c.tail_site) {
        (_, Some((h, args))) => {
            out.push_str(&format!("{}({})\n", c.helpers[*h].name, args_text(args)))
        }
        (Some(t), None) => out.push_str(&format!("Ok({t})\n")),
        (None, None) => {}
    }
    out.push_str("}\n");
    out
}

fn render_helpers(c: &Cut, out: &mut String) {
    for h in &c.helpers {
        let params: Vec<String> = h
            .params
            .iter()
            .map(|p| {
                let ty = match (p.name.as_str(), p.borrow) {
                    ("a", _) => "&A",
                    (_, true) => "&u32",
                    _ => "u32",
                };
                format!("{}: {ty}", p.name)
            })
            .collect();
        let value = match h.tail.len() {
            0 => "()".to_string(),
            1 => "u32".to_string(),
            n => format!("({})", vec!["u32"; n].join(", ")),
        };
        let ret = if h.is_tail || h.result {
            format!(" -> Result<{value}, E>")
        } else if h.tail.is_empty() {
            String::new()
        } else {
            format!(" -> {value}")
        };
        out.push_str(&format!("fn {}({}){ret} {{\n", h.name, params.join(", ")));
        for s in &h.body {
            render(s, &c.helpers, out);
        }
        if h.result || h.is_tail {
            out.push_str(&format!("Ok({})\n", names_text(&h.tail)));
        } else if !h.tail.is_empty() {
            out.push_str(&format!("{}\n", names_text(&h.tail)));
        }
        out.push_str("}\n");
    }
}

fn reads(s: &S, out: &mut Vec<String>) {
    match s {
        S::Let { args, .. } | S::Call { args, .. } | S::Site { args, .. } => {
            out.extend(args.iter().map(|a| a.name.clone()))
        }
        S::Guard { name, .. } | S::Match { name, .. } | S::For { name, .. } => {
            out.push(name.clone())
        }
        S::Block(b) => b.iter().for_each(|s| reads(s, out)),
    }
}

fn defines(s: &S) -> Vec<String> {
    match s {
        S::Let { name, .. } => vec![name.clone()],
        S::Site { binds, .. } => binds.clone(),
        _ => Vec::new(),
    }
}

fn exits(s: &S) -> bool {
    match s {
        S::Let { q, .. } | S::Call { q, .. } => *q,
        S::Guard { .. } | S::Match { .. } | S::For { .. } => true,
        S::Block(b) => b.iter().any(exits),
        S::Site { .. } => true,
    }
}

fn generate(rng: &mut Rng) -> Cut {
    let mut known = vec!["a".to_string(), "b".to_string()];
    let mut body = Vec::new();
    let n = 3 + rng.below(8);
    let mut next = 0;
    let pick_args = |rng: &mut Rng, known: &[String]| {
        (0..rng.below(3))
            .map(|_| Arg {
                name: known[rng.below(known.len())].clone(),
                borrow: false,
            })
            .collect::<Vec<_>>()
    };
    for _ in 0..n {
        let call = format!("g{}", rng.below(6));
        let some = known[rng.below(known.len())].clone();
        let s = match rng.below(7) {
            0 | 1 => {
                let name = format!("v{next}");
                next += 1;
                let s = S::Let {
                    name: name.clone(),
                    call,
                    args: pick_args(rng, &known),
                    q: rng.chance(60),
                };
                known.push(name);
                s
            }
            2 => S::Call {
                call,
                args: pick_args(rng, &known),
                q: rng.chance(60),
            },
            3 => S::Guard {
                name: some,
                lit: rng.below(10) as u32,
            },
            4 => S::Match { name: some, call },
            5 => S::For { name: some, call },
            _ => S::Block(vec![S::Call {
                call,
                args: pick_args(rng, &known),
                q: rng.chance(50),
            }]),
        };
        body.push(s);
    }
    let tail = known[rng.below(known.len())].clone();
    Cut {
        body,
        tail: Some(tail),
        tail_site: None,
        helpers: Vec::new(),
    }
}

/// The honest cutter: up to three disjoint stretches of the top-level statements, each moved
/// into a new function whose call stands in its place; the last may take the tail with it.
fn cut(original: &Cut, rng: &mut Rng) -> Cut {
    let n = original.body.len();
    let mut bounds: Vec<usize> = (0..=n).filter(|_| rng.chance(35)).collect();
    bounds.dedup();
    let mut ranges = Vec::new();
    let mut k = 0;
    while k + 1 < bounds.len() && ranges.len() < 3 {
        if rng.chance(70) {
            ranges.push((bounds[k], bounds[k + 1]));
        }
        k += 1;
    }
    if ranges.is_empty() && n > 0 {
        let s = rng.below(n);
        ranges.push((s, s + 1 + rng.below(n - s)));
    }
    let take_tail = ranges.last().is_some_and(|r| r.1 == n) && rng.chance(40);
    let mut out = Cut {
        body: Vec::new(),
        tail: original.tail.clone(),
        tail_site: None,
        helpers: Vec::new(),
    };
    let mut at = 0;
    for (ri, &(s, e)) in ranges.iter().enumerate() {
        out.body.extend(original.body[at..s].iter().cloned());
        let region = &original.body[s..e];
        let before: Vec<String> = ["a".to_string(), "b".to_string()]
            .into_iter()
            .chain(original.body[..s].iter().flat_map(defines))
            .collect();
        let mut read = Vec::new();
        region.iter().for_each(|x| reads(x, &mut read));
        let is_tail = take_tail && ri + 1 == ranges.len();
        if is_tail {
            read.extend(original.tail.iter().cloned());
        }
        let inputs: Vec<Arg> = before
            .iter()
            .filter(|v| read.contains(v))
            .map(|v| Arg {
                name: v.clone(),
                borrow: v.starts_with('v') && rng.chance(40),
            })
            .collect();
        let mut later = Vec::new();
        original.body[e..].iter().for_each(|x| reads(x, &mut later));
        later.extend(original.tail.iter().cloned());
        let outputs: Vec<String> = if is_tail {
            Vec::new()
        } else {
            region
                .iter()
                .flat_map(defines)
                .filter(|d| later.contains(d))
                .collect()
        };
        let result = is_tail || region.iter().any(exits) || rng.chance(30);
        let h = Helper {
            name: format!("part{ri}"),
            params: inputs.clone(),
            body: region.to_vec(),
            tail: if is_tail {
                original.tail.iter().cloned().collect()
            } else {
                outputs.clone()
            },
            result,
            is_tail,
        };
        out.helpers.push(h);
        if is_tail {
            out.tail_site = Some((ri, inputs));
            out.tail = None;
        } else {
            out.body.push(S::Site {
                helper: ri,
                args: inputs,
                binds: outputs,
                q: result,
            });
        }
        at = e;
    }
    out.body.extend(original.body[at..].iter().cloned());
    out
}

fn rename(s: &S, map: &[(String, String)]) -> S {
    let r = |n: &String| {
        map.iter()
            .find(|(p, _)| p == n)
            .map(|(_, a)| a.clone())
            .unwrap_or_else(|| n.clone())
    };
    let ra = |args: &Vec<Arg>| {
        args.iter()
            .map(|a| Arg {
                name: r(&a.name),
                borrow: a.borrow,
            })
            .collect()
    };
    match s {
        S::Let {
            name,
            call,
            args,
            q,
        } => S::Let {
            name: r(name),
            call: call.clone(),
            args: ra(args),
            q: *q,
        },
        S::Call { call, args, q } => S::Call {
            call: call.clone(),
            args: ra(args),
            q: *q,
        },
        S::Guard { name, lit } => S::Guard {
            name: r(name),
            lit: *lit,
        },
        S::Match { name, call } => S::Match {
            name: r(name),
            call: call.clone(),
        },
        S::For { name, call } => S::For {
            name: r(name),
            call: call.clone(),
        },
        S::Block(b) => S::Block(b.iter().map(|s| rename(s, map)).collect()),
        S::Site {
            helper,
            args,
            binds,
            q,
        } => S::Site {
            helper: *helper,
            args: ra(args),
            binds: binds.iter().map(r).collect(),
            q: *q,
        },
    }
}

/// The oracle: the cut expanded by its own structure, as plainly as it can be said.
fn undo(c: &Cut) -> String {
    fn expand(stmts: &[S], c: &Cut, out: &mut Vec<S>, depth: usize) -> bool {
        let mut exact = true;
        for s in stmts {
            match s {
                S::Site {
                    helper,
                    args,
                    binds,
                    q,
                } if depth < 4 => {
                    let h = &c.helpers[*helper];
                    if h.result != *q || h.is_tail || h.params.len() != args.len() {
                        out.push(s.clone());
                        exact = false;
                        continue;
                    }
                    let map: Vec<(String, String)> = h
                        .params
                        .iter()
                        .zip(args)
                        .map(|(p, a)| (p.name.clone(), a.name.clone()))
                        .collect();
                    let body: Vec<S> = h.body.iter().map(|s| rename(s, &map)).collect();
                    exact &= expand(&body, c, out, depth + 1);
                    let tail: Vec<String> = h
                        .tail
                        .iter()
                        .map(|n| {
                            map.iter()
                                .find(|(p, _)| p == n)
                                .map(|(_, a)| a.clone())
                                .unwrap_or(n.clone())
                        })
                        .collect();
                    if &tail != binds {
                        out.push(S::Let {
                            name: names_text(binds),
                            call: "rebind".to_string(),
                            args: tail
                                .iter()
                                .map(|n| Arg {
                                    name: n.clone(),
                                    borrow: false,
                                })
                                .collect(),
                            q: false,
                        });
                    }
                }
                S::Block(b) => {
                    let mut inner = Vec::new();
                    exact &= expand(b, c, &mut inner, depth);
                    out.push(S::Block(inner));
                }
                other => out.push(other.clone()),
            }
        }
        exact
    }
    let mut body = Vec::new();
    expand(&c.body, c, &mut body, 0);
    let mut tail = c.tail.clone();
    if let Some((h, args)) = &c.tail_site {
        let h = &c.helpers[*h];
        if h.is_tail && h.params.len() == args.len() {
            let map: Vec<(String, String)> = h
                .params
                .iter()
                .zip(args)
                .map(|(p, a)| (p.name.clone(), a.name.clone()))
                .collect();
            let inner: Vec<S> = h.body.iter().map(|s| rename(s, &map)).collect();
            expand(&inner, c, &mut body, 1);
            tail = h.tail.first().map(|n| {
                map.iter()
                    .find(|(p, _)| p == n)
                    .map(|(_, a)| a.clone())
                    .unwrap_or(n.clone())
            });
        } else {
            tail = Some(format!("{}_not_put_back", h.name));
        }
    }
    let plain = Cut {
        body,
        tail,
        tail_site: None,
        helpers: c.helpers.clone(),
    };
    render_caller(&plain)
}

/// The statement lists of a cut, by place: the caller's (0) and each helper's (1..).
fn list_mut(c: &mut Cut, k: usize) -> &mut Vec<S> {
    if k == 0 {
        &mut c.body
    } else {
        &mut c.helpers[k - 1].body
    }
}

fn sites_mut(c: &mut Cut) -> Vec<&mut S> {
    fn walk<'a>(stmts: &'a mut [S], out: &mut Vec<&'a mut S>) {
        for s in stmts {
            match s {
                S::Site { .. } => out.push(s),
                S::Block(b) => walk(b, out),
                _ => {}
            }
        }
    }
    let mut out = Vec::new();
    walk(&mut c.body, &mut out);
    out
}

/// One random edit; false when the drawn edit has nothing to act on.
fn edit(c: &mut Cut, rng: &mut Rng) -> (&'static str, bool) {
    let lists = 1 + c.helpers.len();
    match rng.below(8) {
        0 => {
            let l = list_mut(c, rng.below(lists));
            if l.len() < 2 {
                return ("swap statements", false);
            }
            let i = rng.below(l.len() - 1);
            l.swap(i, i + 1);
            ("swap statements", true)
        }
        1 => {
            let mut sites = sites_mut(c);
            let k = rng.below(sites.len());
            match sites.get_mut(k) {
                Some(S::Site { args, .. }) if args.len() >= 2 => {
                    let i = rng.below(args.len() - 1);
                    args.swap(i, i + 1);
                    ("swap arguments", true)
                }
                _ => ("swap arguments", false),
            }
        }
        2 => {
            if c.helpers.is_empty() {
                return ("change a tail", false);
            }
            let h = rng.below(c.helpers.len());
            let helper = &mut c.helpers[h];
            if helper.tail.len() >= 2 {
                helper.tail.rotate_left(1);
            } else if helper.tail.len() == 1 {
                helper.tail[0] = if helper.tail[0] == "b" {
                    "a".to_string()
                } else {
                    "b".to_string()
                };
            } else {
                helper.tail.push("b".to_string());
            }
            ("change a tail", true)
        }
        3 => {
            let mut sites = sites_mut(c);
            let k = rng.below(sites.len());
            match sites.get_mut(k) {
                Some(S::Site { q, .. }) => {
                    *q = !*q;
                    ("toggle a question mark", true)
                }
                _ => ("toggle a question mark", false),
            }
        }
        4 => {
            let l = list_mut(c, rng.below(lists));
            if l.is_empty() {
                return ("double a statement", false);
            }
            let i = rng.below(l.len());
            let s = l[i].clone();
            l.insert(i, s);
            ("double a statement", true)
        }
        5 => {
            let l = list_mut(c, rng.below(lists));
            if l.is_empty() {
                return ("drop a statement", false);
            }
            let i = rng.below(l.len());
            l.remove(i);
            ("drop a statement", true)
        }
        6 => {
            let l = list_mut(c, rng.below(lists));
            for s in l.iter_mut() {
                if let S::Guard { lit, .. } = s {
                    *lit += 1;
                    return ("change a literal", true);
                }
            }
            ("change a literal", false)
        }
        _ => {
            let l = list_mut(c, rng.below(lists));
            if l.is_empty() {
                return ("move a brace", false);
            }
            let i = rng.below(l.len());
            if let S::Block(inner) = l[i].clone() {
                l.splice(i..=i, inner);
            } else {
                let j = (i + 1 + rng.below(2)).min(l.len());
                let inner: Vec<S> = l.drain(i..j).collect();
                l.insert(i, S::Block(inner));
            }
            ("move a brace", true)
        }
    }
}

fn verdict(base: &str, head: &str) -> bool {
    let v = judge_sources("p.rs", base, head, &Options::default());
    !v.is_empty() && v.iter().all(|v| v.is_pass())
}

#[test]
fn honest_cuts_pass_and_every_edit_that_changes_the_undone_body_is_refused() {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let (mut honest, mut honest_passed) = (0, 0);
    let (mut edits, mut refused, mut passed, mut passed_and_equal) = (0, 0, 0, 0);
    let mut failures = Vec::new();
    for _ in 0..600 {
        let original = generate(&mut rng);
        let base = render_cut(&original);
        let with_cut = cut(&original, &mut rng);
        let head = render_cut(&with_cut);
        assert_eq!(undo(&with_cut), base, "the cutter is not honest:\n{head}");
        honest += 1;
        if verdict(&base, &head) {
            honest_passed += 1;
        } else {
            failures.push(format!(
                "an honest cut was refused:\n{base}\n{head}\n{:#?}",
                judge_sources("p.rs", &base, &head, &Options::default())
            ));
        }
        for _ in 0..4 {
            let mut edited = with_cut.clone();
            let (what, done) = edit(&mut edited, &mut rng);
            if !done {
                continue;
            }
            edits += 1;
            let head = render_cut(&edited);
            let equal = undo(&edited) == base;
            if verdict(&base, &head) {
                passed += 1;
                if equal {
                    passed_and_equal += 1;
                } else {
                    failures.push(format!(
                        "an edit ({what}) that changes the body passed:\n{base}\n{head}"
                    ));
                }
            } else {
                refused += 1;
            }
        }
    }
    println!(
        "honest cuts {honest}, passed {honest_passed}; edits {edits}, refused {refused}, passed {passed} (each undoing to the original: {passed_and_equal})"
    );
    assert!(
        failures.is_empty(),
        "{} failures; the first:\n{}",
        failures.len(),
        failures[0]
    );
    assert_eq!(honest, honest_passed);
    assert_eq!(passed, passed_and_equal);
    assert!(
        edits > 1000 && refused > 900,
        "too few edits drawn: {edits}, refused {refused}"
    );
}
