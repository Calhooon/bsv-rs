//! `extract-check --base <ref> --head <ref> [--file <path>] [--guard <name>]...`: the
//! extraction check of every Rust file that differs between two revisions (the rules and what a
//! PASS does not say: the library's header, `src/lib.rs`). Prints one line per changed function
//! and per added function it cannot put back; exits 1 when any is refused or none is judged,
//! 2 on a usage or Git error.

use extract_check::{judge_sources, Options, Verdict};
use std::process::{Command, ExitCode};

const HELP: &str =
    "Usage: extract-check --base <ref> --head <ref> [--file <path>] [--guard <name>]...\n\
    Puts each function a cut adds back at its call and compares every changed function with\n\
    the base's, as token trees. --guard adds a type or method name to the guard list.";

fn git(args: &[&str]) -> Result<Option<String>, String> {
    let out = Command::new("git")
        .args(args)
        .output()
        .map_err(|e| format!("git: {e}"))?;
    if !out.status.success() {
        return Ok(None);
    }
    String::from_utf8(out.stdout)
        .map(Some)
        .map_err(|_| "git printed bytes that are not UTF-8".to_string())
}

fn show(rev: &str, path: &str) -> Result<Option<String>, String> {
    git(&["show", &format!("{rev}:{path}")])
}

fn run() -> Result<bool, String> {
    let mut base = None;
    let mut head = None;
    let mut file = None;
    let mut opts = Options::default();
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        let mut value = || {
            args.next()
                .ok_or_else(|| format!("{a} needs a value\n{HELP}"))
        };
        match a.as_str() {
            "--base" => base = Some(value()?),
            "--head" => head = Some(value()?),
            "--file" => file = Some(value()?),
            "--guard" => {
                let g = value()?;
                opts.guard_types.insert(g.clone());
                opts.guard_methods.insert(g);
            }
            "-h" | "--help" => {
                println!("{HELP}");
                return Ok(true);
            }
            other => return Err(format!("unknown argument {other}\n{HELP}")),
        }
    }
    let (Some(base), Some(head)) = (base, head) else {
        return Err(HELP.to_string());
    };
    for rev in [&base, &head] {
        if git(&[
            "rev-parse",
            "--verify",
            "--quiet",
            &format!("{rev}^{{commit}}"),
        ])?
        .is_none()
        {
            return Err(format!("no commit {rev}"));
        }
    }
    let files: Vec<String> = match file {
        Some(f) => vec![f],
        None => git(&["diff", "--name-only", "--no-renames", &base, &head, "--"])?
            .ok_or("git diff failed")?
            .lines()
            .map(str::to_string)
            .collect(),
    };
    let mut verdicts = Vec::new();
    for path in &files {
        if !path.ends_with(".rs") {
            println!("NOT JUDGED {path}: not a Rust file");
            continue;
        }
        match (show(&base, path)?, show(&head, path)?) {
            (Some(b), Some(h)) => verdicts.extend(judge_sources(path, &b, &h, &opts)),
            (None, Some(_)) => verdicts.push(Verdict::Refused {
                place: path.clone(),
                reason: "a Rust file added".to_string(),
            }),
            (Some(_), None) => verdicts.push(Verdict::Refused {
                place: path.clone(),
                reason: "a Rust file removed".to_string(),
            }),
            (None, None) => {}
        }
    }
    if verdicts.is_empty() {
        verdicts.push(Verdict::Refused {
            place: format!("{base}..{head}"),
            reason: "no changed function: nothing was judged".to_string(),
        });
    }
    let mut all_pass = true;
    for v in &verdicts {
        println!("{v}");
        all_pass &= v.is_pass();
    }
    let passed = verdicts.iter().filter(|v| v.is_pass()).count();
    println!(
        "extract-check: {passed} passed, {} refused",
        verdicts.len() - passed
    );
    Ok(all_pass)
}

fn main() -> ExitCode {
    match run() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(e) => {
            eprintln!("extract-check: {e}");
            ExitCode::from(2)
        }
    }
}
