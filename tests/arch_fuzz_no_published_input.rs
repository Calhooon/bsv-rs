//! A failure's input is not published by a public run.
//!
//! The fuzz jobs (`nightly.yml`'s and `speed-guards.yml`'s) run libFuzzer with
//! `-artifact_prefix=`, which writes every input that crashed, ran out of memory or timed out
//! into a directory of the runner. Every run of this repository's workflows is public, its
//! artifacts, its logs and the issues it files among it, so nothing of such an input may leave
//! the runner: a failure is reported by its target, its kind, the SHA-256 of its input and its
//! length, and the job still fails on it.
//!
//! These tests read every workflow under `.github/workflows/` (nothing else; no network) and
//! refuse, lexically:
//!
//! - an `actions/upload-artifact` step whose artifact `name:` begins `crashes-`, or one of whose
//!   `path:` entries is a directory a job of the workflow passes to `-artifact_prefix=`, a path
//!   inside it, a parent of it (a path that contains it, `${{ runner.temp }}` among them) or the
//!   fuzz log, each entry read without its quotes (an entry `!<path>` excludes and uploads
//!   nothing);
//! - a step that writes an issue (`gh issue`) and renders an input (the commands `base64`,
//!   `xxd`, `hexdump`, `od`, each matched as a word), runs a fuzz target's binary (whose report
//!   carries the input), or reads the fuzz log;
//! - in a job that runs `cargo fuzz run`, a line that reads the fuzz log other than the run's own
//!   redirect and [`LOG_FILTER`], the line that keeps libFuzzer's stat and INFO lines less their
//!   mutation sequence (a failure's report, with its bytes in hex or base64, never printed);
//! - in such a job, a line that names a file under the artifact directory, or the filing loop's
//!   `$input`, beside a command that prints it ([`PRINTERS`]: `cat`, `echo`, `tail`, `sed`,
//!   `grep`, a dump);
//! - in such a job, an upload of its corpus ([`CORPUS_DIRS`], or an artifact `corpus-`) whose `if:`
//!   is not [`CORPUS_CONDITION`], and a fuzz step without `id: fuzz` and [`CLEAN_LINE`] after
//!   the line that runs the target, so a night on which the target wrote a failing input uploads
//!   no corpus;
//! - a line of a workflow or of a document a reader follows ([`DOCUMENTS`]) that names the
//!   `crashes-` artifact, which no run publishes;
//!
//! and they hold that each fuzz job still fails on a failure: the nightly's filing step counts
//! every kind libFuzzer writes (crash, oom, timeout, leak), files one issue a target and kind
//! with the count of the files libFuzzer wrote for it, the source commit, the toolchain, the
//! features and the sanitizer, and exits 1 when it found one; the speed guard's step ends on
//! its status and its count of the same kinds.
//!
//! Each rule is shown to refuse a copy of the workflows (or of a document) with the shape it
//! refuses planted (the upload, the base64 block and the raw log tail the fuzz jobs carried
//! before this test, an upload of a parent of the artifact directory, an input printed into the
//! log, a pointer to the removed artifact).
#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)] // Test assertions.

use std::fs;
use std::path::Path;

/// The one line a fuzz job prints its log through.
const LOG_FILTER: &str = r#"{ grep -E '^(#[0-9]+|INFO: |Done [0-9])' "$RUNNER_TEMP/fuzz.log" || true; } | sed 's/ MS: .*//' | tail -n 40"#;

/// The two workflows that run a fuzz target.
const FUZZ_WORKFLOWS: [&str; 2] = ["nightly.yml", "speed-guards.yml"];

/// Commands that render an input's bytes as text, each matched as a word of a line.
const RENDERINGS: [&str; 4] = ["base64", "xxd", "hexdump", "od"];

/// Commands that print a file, or a text made from one, into a job's log, each matched as a
/// word of a line.
const PRINTERS: [&str; 20] = [
    "cat", "tac", "tail", "head", "echo", "printf", "base64", "xxd", "hexdump", "od", "strings",
    "less", "more", "dd", "tee", "sed", "awk", "grep", "nl", "jq",
];

/// The corpus directories a fuzz job writes its new entries to or reads its seeds from. An upload
/// path is compared with these as text, read relative to the workspace root: a step run under
/// another `working-directory:` names its corpus by another path, which these do not match.
const CORPUS_DIRS: [&str; 3] = ["${{ runner.temp }}/new", "$RUNNER_TEMP/new", "fuzz/corpus"];

/// The `if:` of a fuzz job's corpus upload: the fuzz step found no failing input.
const CORPUS_CONDITION: &str = "if: always() && steps.fuzz.outputs.clean == 'true'";

/// The line of the fuzz step that says whether the target wrote a failing input.
const CLEAN_LINE: &str = r#"if [ -z "$(find "$RUNNER_TEMP/artifacts" -type f -print -quit)" ]; then clean=true; else clean=false; fi"#;

/// The documents that tell a reader where a fuzz job's results are.
const DOCUMENTS: [&str; 3] = [
    "docs/NIGHTLY.md",
    "docs/ARCHITECTURE.md",
    "fuzz/fuzz_targets/CLAUDE.md",
];

/// The kinds of input libFuzzer writes under `-artifact_prefix=` for a failure.
const KINDS: [&str; 4] = ["crash", "oom", "timeout", "leak"];

fn workflows() -> Vec<(String, String)> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join(".github/workflows");
    let mut out: Vec<(String, String)> = fs::read_dir(&dir)
        .expect("read .github/workflows")
        .map(|e| e.expect("an entry").path())
        .filter(|p| p.extension().is_some_and(|x| x == "yml" || x == "yaml"))
        .map(|p| {
            let name = p.file_name().unwrap().to_string_lossy().into_owned();
            let text = fs::read_to_string(&p)
                .unwrap_or_else(|e| panic!("read {name}: {e}"))
                .replace("\r\n", "\n");
            (name, text)
        })
        .collect();
    out.sort();
    out
}

/// The jobs of a workflow: each job's key and its text, from its key's line to the next key at
/// the same indent.
fn jobs(text: &str) -> Vec<(String, String)> {
    let lines: Vec<&str> = text.lines().collect();
    let Some(start) = lines.iter().position(|l| *l == "jobs:") else {
        return Vec::new();
    };
    let mut out: Vec<(String, String)> = Vec::new();
    for line in &lines[start + 1..] {
        let is_key = line.len() > 2
            && line.starts_with("  ")
            && !line.starts_with("   ")
            && !line.trim_start().starts_with('#')
            && line.trim_end().ends_with(':');
        if is_key {
            out.push((line.trim().trim_end_matches(':').to_owned(), String::new()));
        } else if !line.is_empty() && !line.starts_with(' ') {
            break;
        }
        if let Some(last) = out.last_mut() {
            last.1.push_str(line);
            last.1.push('\n');
        }
    }
    out
}

/// The steps of a job: each from its `      - ` line to the next.
fn steps(job: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut inside = false;
    for line in job.lines() {
        if line.starts_with("      - ") {
            out.push(String::new());
            inside = true;
        } else if !line.is_empty()
            && !line.starts_with("       ")
            && !line.trim_start().starts_with('#')
        {
            inside = false;
        }
        if inside {
            if let Some(last) = out.last_mut() {
                last.push_str(line);
                last.push('\n');
            }
        }
    }
    out
}

/// A step's lines less its comments.
fn code(step: &str) -> String {
    step.lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The value of a `key:` inside a step's `with:`, as written.
fn with_value<'a>(step: &'a str, key: &str) -> Option<&'a str> {
    step.lines()
        .map(str::trim)
        .find_map(|l| l.strip_prefix(&format!("{key}:")))
        .map(str::trim)
}

/// The entries of a step's `path:` inside its `with:`: the value as written, or each line of a
/// block (`path: |`).
fn upload_paths(step: &str) -> Vec<String> {
    let lines: Vec<&str> = step.lines().collect();
    let Some(at) = lines
        .iter()
        .position(|l| l.trim_start().starts_with("path:"))
    else {
        return Vec::new();
    };
    let value = lines[at].trim_start()["path:".len()..].trim();
    if !value.is_empty() && !value.starts_with('|') && !value.starts_with('>') {
        return vec![value.to_owned()];
    }
    let indent = lines[at].len() - lines[at].trim_start().len();
    lines[at + 1..]
        .iter()
        .take_while(|l| l.trim().is_empty() || l.len() - l.trim_start().len() > indent)
        .map(|l| l.trim().to_owned())
        .filter(|l| !l.is_empty())
        .collect()
}

/// A line with its quotes taken out and `${RUNNER_TEMP}` written `$RUNNER_TEMP`, so a path is
/// read however it is quoted.
fn plain(line: &str) -> String {
    line.replace(['"', '\''], "")
        .replace("${RUNNER_TEMP}", "$RUNNER_TEMP")
}

/// Whether `word` stands in `line` as a word of its own (a run of letters, digits, `_` and `-`
/// between other characters), so `od` is the command and not the end of `method`.
fn has_word(line: &str, word: &str) -> bool {
    line.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
        .any(|w| w == word)
}

/// Whether an upload `path` entry is, holds or lies inside the directory `dir`. The entry is read
/// without its quotes, and an exclusion (`!<path>`) uploads nothing.
fn reaches(path: &str, dir: &str) -> bool {
    let path = path.trim_matches(['"', '\'']);
    if path.starts_with('!') {
        return false;
    }
    let path = path[..path.find(['*', '?', '[']).unwrap_or(path.len())].trim_end_matches('/');
    path == dir || path.starts_with(&format!("{dir}/")) || dir.starts_with(&format!("{path}/"))
}

/// Whether a step uploads a fuzz corpus: an artifact `corpus-`, or a path that reaches one of
/// [`CORPUS_DIRS`].
fn uploads_a_corpus(step: &str) -> bool {
    code(step).contains("actions/upload-artifact")
        && (with_value(step, "name")
            .is_some_and(|n| n.trim_matches(['"', '\'']).starts_with("corpus-"))
            || upload_paths(step)
                .iter()
                .any(|p| CORPUS_DIRS.iter().any(|d| reaches(p, d))))
}

/// The directories a workflow's jobs pass to `-artifact_prefix=`, each written once with
/// `$RUNNER_TEMP` and once with `${{ runner.temp }}`.
fn artifact_dirs(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in text.lines() {
        let mut rest = line;
        while let Some(at) = rest.find("-artifact_prefix=") {
            let after = rest[at + "-artifact_prefix=".len()..].trim_start_matches('"');
            let end = after.find(['"', ' ']).unwrap_or(after.len());
            let dir = after[..end].trim_end_matches('/').to_owned();
            out.push(dir.replace("${{ runner.temp }}", "$RUNNER_TEMP"));
            out.push(dir.replace("$RUNNER_TEMP", "${{ runner.temp }}"));
            rest = &after[end..];
        }
    }
    out
}

/// Whether a fuzz step's code holds [`CLEAN_LINE`] after the line that runs the target, so it
/// reads the artifact directory the run wrote (a check before the run reads the directory
/// `mkdir` has just made, empty, and says `clean=true` on every night).
fn clean_after_run(code: &str) -> bool {
    let run = code.lines().position(|l| l.contains("cargo fuzz run"));
    let clean = code.lines().position(|l| l.trim() == CLEAN_LINE);
    matches!((run, clean), (Some(r), Some(c)) if c > r)
}

/// Every refusal over the given workflows, one line each.
fn refusals(files: &[(String, String)]) -> Vec<String> {
    let mut errors = Vec::new();
    for (name, text) in files {
        let dirs = artifact_dirs(text);
        for (job, body) in jobs(text) {
            let fuzzes = code(&body).contains("cargo fuzz run");
            if fuzzes && steps(&body).iter().any(|s| uploads_a_corpus(s)) {
                let says = steps(&body).iter().any(|s| {
                    code(s).contains("cargo fuzz run")
                        && s.lines().any(|l| l.trim() == "id: fuzz")
                        && clean_after_run(&code(s))
                });
                if !says {
                    errors.push(format!(
                        "{name} {job}: uploads its corpus and its fuzz step does not say whether it found a failure"
                    ));
                }
            }
            for step in steps(&body) {
                let run = code(&step);
                if run.contains("actions/upload-artifact") {
                    let artifact = with_value(&step, "name").unwrap_or("");
                    if fuzzes
                        && uploads_a_corpus(&step)
                        && !step.lines().any(|l| l.trim() == CORPUS_CONDITION)
                    {
                        errors.push(format!(
                            "{name} {job}: uploads its corpus on a night that may have found a failure"
                        ));
                    }
                    if artifact.starts_with("crashes-") {
                        errors.push(format!("{name} {job}: uploads an artifact `{artifact}`"));
                    }
                    for path in upload_paths(&step) {
                        if path.contains("fuzz.log") || dirs.iter().any(|d| reaches(&path, d)) {
                            errors.push(format!(
                                "{name} {job}: uploads the failing inputs at `{path}`"
                            ));
                        }
                    }
                }
                if run.contains("gh issue") {
                    for word in RENDERINGS {
                        if run.lines().any(|l| has_word(l, word)) {
                            errors.push(format!(
                                "{name} {job}: files an issue and renders an input with `{word}`"
                            ));
                        }
                    }
                    if run.contains("/release/") || run.contains("fuzz.log") {
                        errors.push(format!(
                            "{name} {job}: files an issue and reads a target's report of an input"
                        ));
                    }
                }
                if fuzzes {
                    for line in run.lines() {
                        let read = plain(line);
                        let names_an_input = read.contains("$input")
                            || read.contains("${input}")
                            || dirs.iter().any(|d| read.contains(d.as_str()));
                        if names_an_input && PRINTERS.iter().any(|w| has_word(line, w)) {
                            errors.push(format!(
                                "{name} {job}: prints a failing input into the log: `{}`",
                                line.trim()
                            ));
                        }
                    }
                    for line in run.lines().filter(|l| l.contains("fuzz.log")) {
                        let line = line.trim();
                        if line != LOG_FILTER && !line.contains(r#"> "$RUNNER_TEMP/fuzz.log" 2>&1"#)
                        {
                            errors.push(format!(
                                "{name} {job}: reads the fuzz log outside the filter: `{line}`"
                            ));
                        }
                    }
                }
            }
        }
    }
    errors.extend(pointer_refusals(files));
    errors
}

/// Every line of the given files (workflows or documents) that names the `crashes-` artifact.
fn pointer_refusals(files: &[(String, String)]) -> Vec<String> {
    let mut errors = Vec::new();
    for (name, text) in files {
        for (at, line) in text.lines().enumerate() {
            if line.contains("crashes-") {
                errors.push(format!(
                    "{name}:{}: names a `crashes-` artifact, which no run publishes: `{}`",
                    at + 1,
                    line.trim()
                ));
            }
        }
    }
    errors
}

/// The documents of [`DOCUMENTS`], each by its path and its text.
fn documents() -> Vec<(String, String)> {
    DOCUMENTS
        .iter()
        .map(|d| {
            let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(d);
            let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {d}: {e}"));
            ((*d).to_owned(), text.replace("\r\n", "\n"))
        })
        .collect()
}

/// The workflows with one workflow's text changed by `edit`, which must change it.
fn planted(file: &str, edit: impl Fn(&str) -> String) -> Vec<(String, String)> {
    workflows()
        .into_iter()
        .map(|(name, text)| {
            if name == file {
                let grown = edit(&text);
                assert_ne!(grown, text, "the plant in {file} changed nothing");
                (name, grown)
            } else {
                (name, text)
            }
        })
        .collect()
}

fn refuses(files: &[(String, String)], needle: &str) {
    let errors = refusals(files);
    assert!(
        errors.iter().any(|e| e.contains(needle)),
        "no refusal names `{needle}`: {errors:?}"
    );
}

#[test]
fn no_workflow_publishes_a_failing_input() {
    let files = workflows();
    let mut errors = refusals(&files);
    for want in FUZZ_WORKFLOWS {
        let (_, text) = files
            .iter()
            .find(|(n, _)| n == want)
            .unwrap_or_else(|| panic!("no {want}"));
        assert!(
            text.contains("-artifact_prefix="),
            "{want} no longer passes -artifact_prefix=; read this test again"
        );
        if !text.contains(LOG_FILTER) {
            errors.push(format!("{want}: prints its fuzz log through no filter"));
        }
    }
    assert!(errors.is_empty(), "{errors:#?}");
}

#[test]
fn each_fuzz_job_still_fails_on_a_failure() {
    let files = workflows();
    let text = |n: &str| files.iter().find(|(f, _)| f == n).unwrap().1.clone();
    let nightly = text("nightly.yml");
    let fuzz = jobs(&nightly)
        .into_iter()
        .find(|(j, _)| j == "fuzz")
        .expect("nightly.yml has a fuzz job")
        .1;
    let file = steps(&fuzz)
        .into_iter()
        .find(|s| s.contains("- name: File the crashes"))
        .expect("the nightly's fuzz job files its failures");
    assert!(
        file.contains("          if [ \"$found\" = 1 ]; then\n")
            && file.contains("            exit 1\n"),
        "the nightly's filing step no longer fails the job on a failure"
    );
    assert!(
        file.contains(&format!("for kind in {}; do", KINDS.join(" "))),
        "the nightly's filing step no longer reads every kind of {KINDS:?}"
    );
    assert!(
        file.contains("sha256sum") && file.contains("wc -c"),
        "the nightly's filing step no longer names an input by its digest and length"
    );
    assert!(
        file.contains("features $FUZZ_FEATURES, sanitizer $FUZZ_SANITIZER"),
        "the nightly's issue no longer names the features and the sanitizer"
    );
    assert!(
        file.contains("Failing inputs of this kind in this run: $count (the files libFuzzer wrote, each named by its content)"),
        "the nightly's issue no longer says the count of the files libFuzzer wrote for it"
    );
    let guards = text("speed-guards.yml");
    assert!(
        guards.contains("          [ \"$status\" -eq 0 ] && [ \"$found\" -eq 0 ]\n"),
        "the speed guard's fuzz step no longer fails on a failure"
    );
    for kind in KINDS {
        assert!(
            guards.contains(&format!("-name '{kind}-*'")),
            "the speed guard's fuzz step no longer counts `{kind}` inputs"
        );
    }
}

#[test]
fn an_upload_of_the_failing_inputs_is_refused() {
    let step = "      - name: Upload the crash inputs\n        if: always()\n        uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2\n        with:\n          name: crashes-${{ matrix.target }}\n          path: ${{ runner.temp }}/artifacts\n          if-no-files-found: ignore\n          retention-days: 30\n\n";
    for file in FUZZ_WORKFLOWS {
        let anchor = "      - name: Upload the ";
        let named = planted(file, |t| t.replacen(anchor, &format!("{step}{anchor}"), 1));
        refuses(&named, "uploads an artifact `crashes-");
        refuses(&named, "uploads the failing inputs at");
        let renamed = step.replace("crashes-", "evidence-");
        let by_path = planted(file, |t| {
            t.replacen(anchor, &format!("{renamed}{anchor}"), 1)
        });
        refuses(&by_path, "uploads the failing inputs at");
    }
}

#[test]
fn an_issue_body_that_renders_an_input_is_refused() {
    let anchor = "              echo '```'\n              printf '%s' \"$manifest\"\n";
    for (plant, needle) in [
        ("              base64 -w 76 \"$input\"\n", "renders an input with `base64`"),
        ("              xxd \"$input\"\n", "renders an input with `xxd`"),
        (
            "              \"fuzz/target/x86_64-unknown-linux-gnu/release/$TARGET\" \"$input\" 2>&1\n",
            "reads a target's report of an input",
        ),
    ] {
        let files = planted("nightly.yml", |t| t.replacen(anchor, &format!("{plant}{anchor}"), 1));
        refuses(&files, needle);
    }
}

#[test]
fn a_raw_tail_of_the_fuzz_log_is_refused() {
    for file in FUZZ_WORKFLOWS {
        let files = planted(file, |t| {
            t.replacen(LOG_FILTER, r#"tail -n 40 "$RUNNER_TEMP/fuzz.log""#, 1)
        });
        refuses(&files, "reads the fuzz log outside the filter");
    }
}

#[test]
fn an_upload_of_a_parent_of_the_artifact_directory_is_refused() {
    let head = "      - name: Upload the runner's scratch\n        if: always()\n        uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2\n        with:\n          name: scratch-${{ matrix.target }}\n";
    let tail = "          retention-days: 30\n\n";
    for file in FUZZ_WORKFLOWS {
        for path in [
            "          path: ${{ runner.temp }}\n",
            "          path: ${{ runner.temp }}/\n",
            "          path: ${{ runner.temp }}/**\n",
            "          path: |\n            ${{ runner.temp }}/new\n            ${{ runner.temp }}\n",
        ] {
            let anchor = "      - name: Upload the ";
            let files = planted(file, |t| {
                t.replacen(anchor, &format!("{head}{path}{tail}{anchor}"), 1)
            });
            refuses(&files, "uploads the failing inputs at `${{ runner.temp }}");
        }
    }
}

#[test]
fn a_fuzz_job_that_prints_an_input_into_its_log_is_refused() {
    let after_filter = format!("{LOG_FILTER}\n");
    for file in FUZZ_WORKFLOWS {
        for plant in [
            r#"cat "$RUNNER_TEMP"/artifacts/* | base64"#,
            r#"echo "$(cat "$RUNNER_TEMP/artifacts/crash-1")""#,
            r#"tail -c 64 "$RUNNER_TEMP/artifacts/"crash-*"#,
            r#"od -An -tx1 "${RUNNER_TEMP}/artifacts/crash-1""#,
            r#"for input in "$RUNNER_TEMP"/artifacts/*; do xxd "$input"; done"#,
        ] {
            let files = planted(file, |t| {
                t.replacen(
                    &after_filter,
                    &format!("{after_filter}          {plant}\n"),
                    1,
                )
            });
            refuses(&files, "prints a failing input into the log");
        }
    }
    let anchor = "              length=\"$(wc -c < \"$input\")\"\n";
    let files = planted("nightly.yml", |t| {
        t.replacen(
            anchor,
            &format!("{anchor}              head -c 32 \"$input\"\n"),
            1,
        )
    });
    refuses(&files, "prints a failing input into the log");
}

#[test]
fn the_rendering_word_od_is_the_command_alone() {
    let anchor = "              echo '```'\n              printf '%s' \"$manifest\"\n";
    let words = planted("nightly.yml", |t| {
        t.replacen(
            anchor,
            &format!("              echo \"by the method of this period\"\n{anchor}"),
            1,
        )
    });
    let errors = refusals(&words);
    assert!(errors.is_empty(), "{errors:#?}");
    let command = planted("nightly.yml", |t| {
        t.replacen(
            anchor,
            &format!("              od -An -tx1 \"$input\"\n{anchor}"),
            1,
        )
    });
    refuses(&command, "renders an input with `od`");
}

#[test]
fn no_document_points_to_the_removed_artifact() {
    let errors = pointer_refusals(&documents());
    assert!(errors.is_empty(), "{errors:#?}");
    let mut docs = documents();
    docs[0]
        .1
        .push_str("\nDownload the artifact `crashes-<target>` to read a failing input.\n");
    assert!(
        pointer_refusals(&docs)
            .iter()
            .any(|e| e.contains("names a `crashes-` artifact")),
        "a document naming the removed artifact passed"
    );
    for file in FUZZ_WORKFLOWS {
        let anchor = "      - name: Upload the ";
        let files = planted(file, |t| {
            t.replacen(
                anchor,
                &format!("      # the inputs are in the crashes-<target> artifact\n{anchor}"),
                1,
            )
        });
        refuses(&files, "names a `crashes-` artifact");
    }
}

#[test]
fn a_quoted_upload_path_is_read_without_its_quotes() {
    let head = "      - name: Upload the runner's scratch\n        if: always()\n        uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2\n        with:\n          name: scratch-${{ matrix.target }}\n";
    let tail = "          retention-days: 30\n\n";
    let anchor = "      - name: Upload the ";
    for file in FUZZ_WORKFLOWS {
        for path in [
            "          path: \"${{ runner.temp }}/artifacts\"\n",
            "          path: '${{ runner.temp }}/artifacts'\n",
            "          path: \"${{ runner.temp }}/artifacts/crash-1\"\n",
            "          path: '${{ runner.temp }}/artifacts/**'\n",
            "          path: \"${{ runner.temp }}\"\n",
            "          path: '${{ runner.temp }}'\n",
            "          path: |\n            \"${{ runner.temp }}/artifacts\"\n",
            "          path: |\n            '${{ runner.temp }}/artifacts/crash-1'\n",
            "          path: |\n            ${{ runner.temp }}/new\n            \"${{ runner.temp }}\"\n",
            "          path: |\n            '${{ runner.temp }}'\n",
        ] {
            let files = planted(file, |t| {
                t.replacen(anchor, &format!("{head}{path}{tail}{anchor}"), 1)
            });
            refuses(&files, "uploads the failing inputs at");
        }
    }
}

#[test]
fn an_exclusion_of_the_artifact_directory_is_no_upload_of_it() {
    let head = "      - name: Upload the runner's notes\n        if: always()\n        uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2\n        with:\n          name: notes-${{ matrix.target }}\n";
    let tail = "          retention-days: 30\n\n";
    let anchor = "      - name: File the crashes\n";
    for path in [
        "          path: |\n            ${{ runner.temp }}/notes\n            !${{ runner.temp }}/artifacts\n",
        "          path: |\n            ${{ runner.temp }}/notes\n            '!${{ runner.temp }}/artifacts/**'\n",
    ] {
        let files = planted("nightly.yml", |t| {
            t.replacen(anchor, &format!("{head}{path}{tail}{anchor}"), 1)
        });
        let errors = refusals(&files);
        assert!(errors.is_empty(), "{errors:#?}");
    }
}

#[test]
fn a_printer_of_a_file_is_matched_as_a_word() {
    let anchor = "              length=\"$(wc -c < \"$input\")\"\n";
    for (plant, word) in [
        ("sed -n p \"$input\"", "sed"),
        ("awk 1 \"$input\"", "awk"),
        ("grep -a . \"$input\"", "grep"),
        ("nl \"$input\"", "nl"),
        ("jq -R . \"$input\"", "jq"),
    ] {
        let files = planted("nightly.yml", |t| {
            t.replacen(anchor, &format!("{anchor}              {plant}\n"), 1)
        });
        let errors = refusals(&files);
        assert!(
            errors
                .iter()
                .any(|e| e.contains("prints a failing input into the log") && e.contains(word)),
            "`{word}` printing an input passed: {errors:#?}"
        );
    }
    let only_contains = planted("nightly.yml", |t| {
        t.replacen(
            anchor,
            &format!(
                "{anchor}              sha256sum \"$input\" > \"$RUNNER_TEMP/sedan-awkward-grepping-nls-jqx\"\n"
            ),
            1,
        )
    });
    let errors = refusals(&only_contains);
    assert!(errors.is_empty(), "{errors:#?}");
}

#[test]
fn a_corpus_upload_without_the_clean_condition_is_refused() {
    let condition = format!("        {CORPUS_CONDITION}\n");
    for unconditioned in ["        if: always()\n", ""] {
        let files = planted("nightly.yml", |t| t.replacen(&condition, unconditioned, 1));
        refuses(
            &files,
            "uploads its corpus on a night that may have found a failure",
        );
    }
    let quoted = planted("nightly.yml", |t| {
        t.replacen(
            "          path: ${{ runner.temp }}/new\n",
            "          path: \"${{ runner.temp }}/new\"\n",
            1,
        )
        .replacen(&condition, "        if: always()\n", 1)
    });
    refuses(
        &quoted,
        "uploads its corpus on a night that may have found a failure",
    );
    let no_id = planted("nightly.yml", |t| t.replacen("        id: fuzz\n", "", 1));
    refuses(
        &no_id,
        "its fuzz step does not say whether it found a failure",
    );
    let no_line = planted("nightly.yml", |t| {
        t.replacen(&format!("          {CLEAN_LINE}\n"), "", 1)
    });
    refuses(
        &no_line,
        "its fuzz step does not say whether it found a failure",
    );
    // A check made before the run reads the directory `mkdir` has just made, empty, and says
    // `clean=true` on every night.
    let early = planted("nightly.yml", |t| {
        let mkdir = "          mkdir -p \"$RUNNER_TEMP/new\" \"$RUNNER_TEMP/artifacts\"";
        t.replacen(&format!("          {CLEAN_LINE}\n"), "", 1)
            .replacen(mkdir, &format!("          {CLEAN_LINE}\n{mkdir}"), 1)
    });
    refuses(
        &early,
        "its fuzz step does not say whether it found a failure",
    );
}
