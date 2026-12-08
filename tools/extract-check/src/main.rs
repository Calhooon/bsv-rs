//! `extract-check --base <ref> --head <ref> [--file <path>] [--guard <name>]...`: the
//! extraction check of every Rust file that differs between two revisions (the rules and what a
//! PASS does not say: the library's header, `src/lib.rs`). Without `--file` it judges the files
//! under `src/` alone (a test, a tool or a document is the cut's evidence, not its subject) and
//! names every other changed file `NOT JUDGED`; a Rust file added or removed under `src/` is
//! refused, so a function moved to a new file is refused, but for one a test build alone
//! compiles (an inner `#![cfg(test)]`), whose items are counted as tests. Prints one line per
//! changed function, per added function it cannot put back, per file's tests and per change it
//! reads as none (`NOTED`), then a summary with the number of added test items; exits 1 when
//! any is refused or no function is judged, 2 on a usage or Git error.

use extract_check::{judge_sources, test_file_items, Options, Verdict};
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

/// Why a changed file is not judged, or nothing: a file that is not Rust, and, unless the file
/// was named, one outside `src/`.
fn not_judged(path: &str, named: bool) -> Option<&'static str> {
    if !path.ends_with(".rs") {
        Some("not a Rust file")
    } else if !named && !path.starts_with("src/") {
        Some("outside src/")
    } else {
        None
    }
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
    let named = file.is_some();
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
        if let Some(why) = not_judged(path, named) {
            println!("NOT JUDGED {path}: {why}");
            continue;
        }
        match (show(&base, path)?, show(&head, path)?) {
            (Some(b), Some(h)) => verdicts.extend(judge_sources(path, &b, &h, &opts)),
            (None, Some(h)) if test_file_items(&h).is_some() => verdicts.push(Verdict::Tests {
                place: path.clone(),
                added: test_file_items(&h).unwrap_or(0),
                changed: 0,
            }),
            (Some(b), None) if test_file_items(&b).is_some() => verdicts.push(Verdict::Tests {
                place: path.clone(),
                added: 0,
                changed: test_file_items(&b).unwrap_or(0),
            }),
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
    if !verdicts.iter().any(|v| v.is_pass() || v.is_refused()) {
        verdicts.push(Verdict::Refused {
            place: format!("{base}..{head}"),
            reason: "no changed function: nothing was judged".to_string(),
        });
    }
    for v in &verdicts {
        println!("{v}");
    }
    let passed = verdicts.iter().filter(|v| v.is_pass()).count();
    let refused = verdicts.iter().filter(|v| v.is_refused()).count();
    let tests: usize = verdicts
        .iter()
        .map(|v| match v {
            Verdict::Tests { added, .. } => *added,
            _ => 0,
        })
        .sum();
    println!("extract-check: {passed} passed, {refused} refused, added test items: {tests}");
    Ok(refused == 0)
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

#[cfg(test)]
mod tests {
    use super::not_judged;

    #[test]
    fn only_rust_files_under_src_are_judged_unless_one_is_named() {
        assert_eq!(not_judged("src/a.rs", false), None);
        assert_eq!(not_judged("tests/a.rs", false), Some("outside src/"));
        assert_eq!(
            not_judged("tools/x/src/lib.rs", false),
            Some("outside src/")
        );
        assert_eq!(not_judged("tests/a.rs", true), None);
        assert_eq!(not_judged("src/a.txt", false), Some("not a Rust file"));
    }
}
