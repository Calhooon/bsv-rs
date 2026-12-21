//! The scanner's two steps of `ci.yml`'s `checks` job, held by what they are (#1340).
//!
//! zizmor, the workflow security scanner, judges in a step of its own, `zizmor`, whose `run:`
//! is the scanner's one command. The step before it, `workflows`, installs the tool beside
//! actionlint and shellcheck and holds what the tool reads. This file holds the whole text of
//! each step equal to a pinned text, so nothing can put another exit status in place of the
//! tool's without changing the pin: a line before or after the command, a pipe or an operator
//! on it, a second trap, an `exit` behind a test, a condition, an environment, another shell
//! or `continue-on-error` is each a text that is not the pinned one. A list of the ways a
//! shell block can mask a status is a reading of the shell written by hand, and each reading
//! of such a list found ways it had missed; an equality has no such list.
//!
//! What the equality rests on, held here too:
//!
//! - **The shell.** A `run:` block with no `shell:` runs as `bash -e {0}` on a Linux runner
//!   (GitHub's "Workflow syntax for GitHub Actions", `jobs.<job_id>.steps[*].shell`:
//!   <https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax#jobsjob_idstepsshell>;
//!   `bash --noprofile --norc -eo pipefail {0}` is the form of an explicit `shell: bash`, which
//!   the step does not name). A script of one command ends with that command's status under
//!   either form, so the tool's exit status is the step's. A `defaults.run.shell` of the
//!   workflow or of the job would name another shell for the step, and a `continue-on-error`
//!   of the job would pass its failure: neither is written (`shell_and_job_refusals`).
//! - **The install.** `zizmor` is the step after `workflows`, which installs the tool from
//!   `.github/zizmor-requirements.txt` with its wheel's hash required, and no other line of
//!   `ci.yml` names the tool's folder or a variable of the tool's.
//! - **The collection.** The tool reads a folder, and a file it does not collect is a file it
//!   passes with exit 0. `--collect=all` turns its reading of `.gitignore` files off (`zizmor
//!   --help` at 1.33.1: "Collect all possible inputs, ignoring `.gitignore` files"), and the
//!   `workflows` step compares the files the tool names as read with the files git tracks
//!   under `.github/workflows` and `.github/actions`, one set equal to the other. The tool
//!   documents no list of the inputs it read; the step reads the `completed <path>` lines of
//!   the tool's log, one a file, and a version that words them otherwise reads no file and
//!   fails the comparison. This file holds the tracked side to the one form every reader of
//!   the workflows shares: `.github/workflows/<name>.yml`
//!   (`every_tracked_file_under_the_scanners_folders_is_a_workflow_it_collects_1340`).
//!
//! What this file does not hold: a step of the job before these two that changes the runner's
//! environment for the steps after it, or the file the tool's path names; the job's own
//! condition; and the runner's shell being the one GitHub documents.
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

use std::fs;
use std::path::PathBuf;

/// The `zizmor` step of `checks`, whole: its name, its id, the condition every gate of the job
/// runs under, and a `run:` of the scanner's one command. No `env:`, no `shell:`, no
/// `continue-on-error`, no second line.
const ZIZMOR_STEP: &str = r#"      - name: zizmor
        id: zizmor
        if: ${{ !cancelled() && steps.ready.outcome == 'success' }}
        run: |
          "$RUNNER_TEMP/zizmor/bin/zizmor" --no-config --offline --persona pedantic --strict-collection --collect=all .github/workflows
"#;

/// The scanner's command: no configuration file, no network, the pedantic persona, every
/// workflow of the folder whatever a `.gitignore` names, a workflow the tool cannot read a
/// failure, and the tool's own exit status, which is not zero on a finding of any audit at any
/// severity.
const ZIZMOR_LINE: &str = "          \"$RUNNER_TEMP/zizmor/bin/zizmor\" --no-config --offline --persona pedantic --strict-collection --collect=all .github/workflows\n";

/// The `workflows` step of `checks`, whole: shellcheck and actionlint fetched at the versions
/// and digests its environment names, actionlint over every workflow, shellcheck over the
/// repository's shell files, the pin grep, zizmor installed with its wheel's hash required,
/// and the comparison of the files zizmor read with the files git tracks.
const WORKFLOWS_STEP: &str = r#"      - name: workflows
        id: workflows
        if: ${{ !cancelled() && steps.ready.outcome == 'success' }}
        env:
          ACTIONLINT_VERSION: 1.7.12
          ACTIONLINT_SHA256: 454800bd4f854592bcfe79b161f71d56e35940eb7016e48a26dd356adc9d400a
          SHELLCHECK_VERSION: 0.11.0
          SHELLCHECK_SHA256: 8c3be12b05d5c177a04c29e3c78ce89ac86f1595681cab149b65b97c4e227198
        run: |
          trap 'if [ $? -eq 0 ]; then echo "PASS workflows"; else echo "FAIL workflows"; fi' EXIT
          set -euo pipefail
          mkdir -p "$RUNNER_TEMP/bin"
          curl -fsSL --retry 3 --retry-all-errors --retry-delay 5 --max-time 60 -o "$RUNNER_TEMP/shellcheck.tar.xz" "https://github.com/koalaman/shellcheck/releases/download/v${SHELLCHECK_VERSION}/shellcheck-v${SHELLCHECK_VERSION}.linux.x86_64.tar.xz"
          echo "${SHELLCHECK_SHA256}  $RUNNER_TEMP/shellcheck.tar.xz" | sha256sum -c -
          tar -xJf "$RUNNER_TEMP/shellcheck.tar.xz" -C "$RUNNER_TEMP"
          install -m 0755 "$RUNNER_TEMP/shellcheck-v${SHELLCHECK_VERSION}/shellcheck" "$RUNNER_TEMP/bin/shellcheck"
          curl -fsSL --retry 3 --retry-all-errors --retry-delay 5 --max-time 60 -o "$RUNNER_TEMP/actionlint.tar.gz" "https://github.com/rhysd/actionlint/archive/refs/tags/v${ACTIONLINT_VERSION}.tar.gz"
          echo "${ACTIONLINT_SHA256}  $RUNNER_TEMP/actionlint.tar.gz" | sha256sum -c -
          tar -xzf "$RUNNER_TEMP/actionlint.tar.gz" -C "$RUNNER_TEMP"
          (cd "$RUNNER_TEMP/actionlint-${ACTIONLINT_VERSION}" && go build -o "$RUNNER_TEMP/bin/actionlint" ./cmd/actionlint)
          "$RUNNER_TEMP/bin/shellcheck" --version | grep -Fx "version: ${SHELLCHECK_VERSION}"
          "$RUNNER_TEMP/bin/actionlint" -no-color -shellcheck "$RUNNER_TEMP/bin/shellcheck"
          "$RUNNER_TEMP/bin/shellcheck" .github/scripts/*.sh tools/ratchet/run
          if grep -nE '^\s*-?\s*uses:' .github/workflows/*.yml | grep -vE 'uses: (\./|[^@ ]+@[0-9a-f]{40} # v)'; then
            echo "::error::a uses: line above is not pinned by a 40-hex commit sha with its version"
            exit 1
          fi
          python3 -m venv "$RUNNER_TEMP/zizmor"
          "$RUNNER_TEMP/zizmor/bin/python" -m pip install --no-deps --require-hashes --only-binary :all: -r .github/zizmor-requirements.txt
          git ls-files .github/workflows .github/actions | LC_ALL=C sort > "$RUNNER_TEMP/workflows-tracked.txt"
          "$RUNNER_TEMP/zizmor/bin/zizmor" --no-exit-codes --color never --no-progress --no-config --offline --persona pedantic --strict-collection --collect=all .github/workflows 2>&1 >/dev/null | sed -n 's/^.* completed //p' | LC_ALL=C sort > "$RUNNER_TEMP/workflows-read.txt"
          if ! diff "$RUNNER_TEMP/workflows-tracked.txt" "$RUNNER_TEMP/workflows-read.txt"; then
            echo "::error::the files zizmor read (>) are not the files git tracks under .github/workflows and .github/actions (<)"
            exit 1
          fi
"#;

const WORKFLOWS_NOT_PINNED: &str = "checks: the `workflows` step is not its pinned text";
const ZIZMOR_NOT_PINNED: &str = "checks: the `zizmor` step is not its pinned text";

fn read(path: &str) -> String {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    fs::read_to_string(root.join(path))
        .unwrap_or_else(|e| panic!("read {path}: {e}"))
        .replace("\r\n", "\n")
}

/// The lines of the `checks` job: from its header at two spaces to the next line at that
/// indent or shallower, blank lines kept.
fn checks_job(ci: &str) -> Vec<&str> {
    ci.lines()
        .skip_while(|l| l.trim_end() != "  checks:")
        .skip(1)
        .take_while(|l| l.trim().is_empty() || l.starts_with("   "))
        .collect()
}

/// The steps of a job, each whole: from its `- ` line at six spaces to the line before the
/// next step's, less the blank lines and the comments at six spaces that end it (they stand
/// above the next step and are no part of this one).
fn steps(job: &[&str]) -> Vec<String> {
    let mut out: Vec<Vec<&str>> = Vec::new();
    for line in job {
        if line.starts_with("      - ") {
            out.push(Vec::new());
        }
        if let Some(step) = out.last_mut() {
            step.push(line);
        }
    }
    out.into_iter()
        .map(|mut lines| {
            while lines
                .last()
                .is_some_and(|l| l.trim().is_empty() || l.starts_with("      #"))
            {
                lines.pop();
            }
            lines.iter().fold(String::new(), |mut text, l| {
                text.push_str(l);
                text.push('\n');
                text
            })
        })
        .collect()
}

/// What is wrong with the scanner's two steps in `ci`: each present and equal to its pinned
/// text, `zizmor` the step after `workflows`, and no other line of the file naming the tool's
/// folder or a variable of the tool's.
fn step_refusals(ci: &str) -> Vec<String> {
    let job = checks_job(ci);
    if job.is_empty() {
        return vec!["no `checks` job".to_string()];
    }
    let steps = steps(&job);
    let has_id = |step: &String, id: &str| step.lines().any(|l| l == format!("        id: {id}"));
    let mut errors = Vec::new();
    let workflows = steps.iter().position(|s| has_id(s, "workflows"));
    let zizmor = steps.iter().position(|s| has_id(s, "zizmor"));
    match workflows {
        None => errors.push("checks: no `workflows` step".to_string()),
        Some(at) if steps[at] != WORKFLOWS_STEP => errors.push(WORKFLOWS_NOT_PINNED.to_string()),
        Some(_) => {}
    }
    match zizmor {
        None => errors.push("checks: no `zizmor` step".to_string()),
        Some(at) if steps[at] != ZIZMOR_STEP => errors.push(ZIZMOR_NOT_PINNED.to_string()),
        Some(_) => {}
    }
    if let (Some(workflows), Some(zizmor)) = (workflows, zizmor) {
        if zizmor != workflows + 1 {
            errors.push("checks: `zizmor` is not the step after `workflows`".to_string());
        }
    }
    // the lines of the two steps as they stand: a change inside one is that step's refusal
    let inside: Vec<&str> = [workflows, zizmor]
        .into_iter()
        .flatten()
        .flat_map(|at| steps[at].lines())
        .collect();
    for (at, line) in ci.lines().enumerate() {
        let names_the_tool = line.contains("/zizmor") || line.contains("ZIZMOR_");
        if names_the_tool && !line.trim_start().starts_with('#') && !inside.contains(&line) {
            errors.push(format!(
                "ci.yml:{}: a line outside the scanner's two steps names the scanner's folder or a variable of the scanner's",
                at + 1
            ));
        }
    }
    errors
}

/// What in `ci` would run the `zizmor` step under another shell than the runner's default, or
/// pass the job when the step fails: a `defaults:` of the workflow or of the `checks` job, and
/// a `continue-on-error` of the job.
fn shell_and_job_refusals(ci: &str) -> Vec<String> {
    let mut errors = Vec::new();
    if ci.lines().any(|l| l.starts_with("defaults:")) {
        errors.push("ci.yml: a `defaults:` of the workflow could name another shell".to_string());
    }
    let job = checks_job(ci);
    if job.iter().any(|l| l.starts_with("    defaults:")) {
        errors.push("checks: a `defaults:` of the job could name another shell".to_string());
    }
    if job.iter().any(|l| l.starts_with("    continue-on-error:")) {
        errors.push("checks: `continue-on-error` would pass the job when a step fails".to_string());
    }
    errors
}

/// `ci` with `from` replaced once by `to`; the text must change.
fn planted(ci: &str, from: &str, to: &str) -> String {
    let changed = ci.replacen(from, to, 1);
    assert_ne!(changed, ci, "{from}");
    changed
}

#[test]
fn the_zizmor_step_is_its_one_command_and_both_steps_are_their_pinned_texts_1340() {
    let ci = read(".github/workflows/ci.yml");
    assert_eq!(step_refusals(&ci), Vec::<String>::new());
    // the pinned step is the command and nothing else
    assert_eq!(
        ZIZMOR_STEP
            .lines()
            .skip_while(|l| *l != "        run: |")
            .skip(1)
            .collect::<Vec<_>>(),
        [ZIZMOR_LINE.trim_end_matches('\n')]
    );
    assert!(WORKFLOWS_STEP.contains(
        "          \"$RUNNER_TEMP/zizmor/bin/python\" -m pip install --no-deps --require-hashes --only-binary :all: -r .github/zizmor-requirements.txt\n"
    ));
    let zizmor = |from: &str, to: &str| step_refusals(&planted(&ci, from, to));
    let before = |line: &str| zizmor(ZIZMOR_LINE, &format!("{line}{ZIZMOR_LINE}"));
    let after = |line: &str| zizmor(ZIZMOR_LINE, &format!("{ZIZMOR_LINE}{line}"));
    let on = |more: &str| {
        zizmor(
            ZIZMOR_LINE,
            &ZIZMOR_LINE.replacen(" .github/workflows\n", more, 1),
        )
    };
    // the three masks a list of refusals passed: an `exit` behind a test written on one line,
    // a second trap, and the command made the right side of a line that ends in an operator
    for line in [
        "          if [ -n \"$RUNNER_TEMP\" ]; then exit 0; fi\n",
        "          trap 'exit 0' EXIT\n",
        "          true ||\n",
    ] {
        assert_eq!(before(line), [ZIZMOR_NOT_PINNED], "{line}");
    }
    // every mask the list of refusals did name
    for line in [
        "          exit 0\n",
        "          exit\n",
        "          test -n \"$RUNNER_TEMP\" && exit 0\n",
        "          set +e\n",
        "          true; set +o errexit\n",
        "          true || \\\n",
        "          true &&\n",
        "          true |\n",
        "          { exit 0; }\n",
        "          if [ -n \"$RUNNER_TEMP\" ]; then set +e; fi\n",
    ] {
        assert_eq!(before(line), [ZIZMOR_NOT_PINNED], "{line}");
    }
    for line in [
        "          echo read\n",
        "          exit 0\n",
        "          true\n",
    ] {
        assert_eq!(after(line), [ZIZMOR_NOT_PINNED], "{line}");
    }
    for more in [
        " .github/workflows || true\n",
        " .github/workflows || :\n",
        " .github/workflows | tee \"$RUNNER_TEMP/zizmor.txt\"\n",
        " .github/workflows; true\n",
        " .github/workflows &\n",
    ] {
        assert_eq!(on(more), [ZIZMOR_NOT_PINNED], "{more}");
    }
    // the step's own keys: a condition, a failure passed, another shell, an environment
    let condition = "        if: ${{ !cancelled() && steps.ready.outcome == 'success' }}\n        run: |\n          \"$RUNNER_TEMP/zizmor/bin/zizmor\"";
    for to in [
        "        if: ${{ !cancelled() && steps.ready.outcome == 'success' && false }}\n        run: |\n          \"$RUNNER_TEMP/zizmor/bin/zizmor\"",
        "        if: ${{ !cancelled() && steps.ready.outcome == 'success' }}\n        continue-on-error: true\n        run: |\n          \"$RUNNER_TEMP/zizmor/bin/zizmor\"",
        "        if: ${{ !cancelled() && steps.ready.outcome == 'success' }}\n        shell: sh\n        run: |\n          \"$RUNNER_TEMP/zizmor/bin/zizmor\"",
        "        if: ${{ !cancelled() && steps.ready.outcome == 'success' }}\n        shell: bash {0} || true\n        run: |\n          \"$RUNNER_TEMP/zizmor/bin/zizmor\"",
        "        if: ${{ !cancelled() && steps.ready.outcome == 'success' }}\n        env:\n          BASH_ENV: tools/x\n        run: |\n          \"$RUNNER_TEMP/zizmor/bin/zizmor\"",
        "        if: ${{ !cancelled() && steps.ready.outcome == 'success' }}\n        working-directory: tools\n        run: |\n          \"$RUNNER_TEMP/zizmor/bin/zizmor\"",
    ] {
        assert_eq!(zizmor(condition, to), [ZIZMOR_NOT_PINNED], "{to}");
    }
    // the same masks in the step that installs the tool and compares what it read
    let installs = "          python3 -m venv \"$RUNNER_TEMP/zizmor\"\n";
    for line in [
        "          if [ -n \"$RUNNER_TEMP\" ]; then exit 0; fi\n",
        "          trap 'exit 0' EXIT\n",
        "          true ||\n",
        "          exit 0\n",
        "          set +e\n",
    ] {
        assert_eq!(
            step_refusals(&planted(&ci, installs, &format!("{line}{installs}"))),
            [WORKFLOWS_NOT_PINNED],
            "{line}"
        );
    }
    // the block of that step no longer stopping on a failing command
    assert_eq!(
        step_refusals(&planted(
            &ci,
            "          set -euo pipefail\n          mkdir -p \"$RUNNER_TEMP/bin\"\n",
            "          set -uo pipefail\n          mkdir -p \"$RUNNER_TEMP/bin\"\n"
        )),
        [WORKFLOWS_NOT_PINNED]
    );
    // the comparison taken out, or its failure passed
    assert_eq!(
        step_refusals(&planted(
            &ci,
            "          if ! diff \"$RUNNER_TEMP/workflows-tracked.txt\" \"$RUNNER_TEMP/workflows-read.txt\"; then\n",
            "          if ! true; then\n"
        )),
        [WORKFLOWS_NOT_PINNED]
    );
    assert_eq!(
        step_refusals(&planted(
            &ci,
            "the files git tracks under .github/workflows and .github/actions (<)\"\n            exit 1\n",
            "the files git tracks under .github/workflows and .github/actions (<)\"\n            exit 0\n"
        )),
        [WORKFLOWS_NOT_PINNED]
    );
    // a step between the two, and the tool's folder or variable named by another step
    let between = planted(
        &ci,
        "      - name: zizmor\n",
        "      - name: between\n        run: ln -sf /usr/bin/true \"$RUNNER_TEMP/zizmor/bin/zizmor\"\n\n      - name: zizmor\n",
    );
    let at = between
        .lines()
        .position(|l| l.contains("ln -sf /usr/bin/true"))
        .expect("the planted line");
    assert_eq!(
        step_refusals(&between),
        [
            "checks: `zizmor` is not the step after `workflows`".to_string(),
            format!(
                "ci.yml:{}: a line outside the scanner's two steps names the scanner's folder or a variable of the scanner's",
                at + 1
            )
        ]
    );
    let variable = planted(
        &ci,
        "      PROBE_TOOLCHAIN: '1.100.1'\n",
        "      PROBE_TOOLCHAIN: '1.100.1'\n      ZIZMOR_OFFLINE: 'false'\n",
    );
    let errors = step_refusals(&variable);
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(
        errors[0].ends_with("a variable of the scanner's"),
        "{errors:?}"
    );
    // the step gone: its line is then a line outside the scanner's steps
    let gone = step_refusals(&planted(
        &ci,
        "        id: zizmor\n",
        "        id: scanner\n",
    ));
    assert_eq!(gone.len(), 2, "{gone:?}");
    assert_eq!(gone[0], "checks: no `zizmor` step");
    assert!(gone[1].ends_with("a variable of the scanner's"), "{gone:?}");
}

#[test]
fn no_default_of_the_workflow_or_the_job_names_another_shell_or_passes_a_failed_step_1340() {
    let ci = read(".github/workflows/ci.yml");
    assert_eq!(shell_and_job_refusals(&ci), Vec::<String>::new());
    assert!(!ZIZMOR_STEP.contains("shell:"));
    let job = "  checks:\n    name: checks (gates)\n";
    assert_eq!(
        shell_and_job_refusals(&planted(
            &ci,
            job,
            "  checks:\n    name: checks (gates)\n    defaults:\n      run:\n        shell: bash {0} || true\n"
        )),
        ["checks: a `defaults:` of the job could name another shell"]
    );
    assert_eq!(
        shell_and_job_refusals(&planted(
            &ci,
            job,
            "  checks:\n    name: checks (gates)\n    continue-on-error: true\n"
        )),
        ["checks: `continue-on-error` would pass the job when a step fails"]
    );
    assert_eq!(
        shell_and_job_refusals(&planted(
            &ci,
            "\njobs:\n",
            "\ndefaults:\n  run:\n    shell: sh\n\njobs:\n"
        )),
        ["ci.yml: a `defaults:` of the workflow could name another shell"]
    );
}

/// What is wrong with the scanner's line changed in one respect, read as the step's text.
fn line_refusals(ci: &str, from: &str, to: &str) -> Vec<String> {
    let changed = ZIZMOR_LINE.replacen(from, to, 1);
    assert_ne!(changed, ZIZMOR_LINE, "{from}");
    step_refusals(&planted(ci, ZIZMOR_LINE, &changed))
}

/// What is wrong with `.github/zizmor-requirements.txt`: its one requirement is zizmor at an
/// exact version with one SHA-256 of 64 hex digits, so `--require-hashes` installs that wheel
/// and no other.
fn requirements_refusals(text: &str) -> Vec<String> {
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    let version = lines.first().and_then(|l| l.strip_prefix("zizmor=="));
    let exact = version.is_some_and(|v| {
        let v = v.trim_end_matches(" \\");
        !v.is_empty()
            && v.split('.')
                .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
    });
    let hashes: Vec<&str> = lines
        .iter()
        .filter_map(|l| l.strip_prefix("--hash=sha256:"))
        .collect();
    let mut errors = Vec::new();
    if lines.len() != 2 || !exact {
        errors.push(
            "zizmor-requirements: not one requirement of zizmor at an exact version".to_string(),
        );
    }
    if hashes.len() != 1
        || !hashes.iter().all(|d| {
            d.len() == 64
                && d.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
    {
        errors.push("zizmor-requirements: not one SHA-256 of 64 hex digits".to_string());
    }
    errors
}

#[test]
fn the_checks_job_fails_on_any_zizmor_finding_in_any_workflow_1340() {
    let ci = read(".github/workflows/ci.yml");
    let requirements = read(".github/zizmor-requirements.txt");
    assert_eq!(requirements_refusals(&requirements), Vec::<String>::new());
    assert_eq!(step_refusals(&ci), Vec::<String>::new());
    // the line changed in one respect: the exit status turned off, a floor of severity or
    // confidence, a report written for a later line to judge, one workflow in place of the
    // folder, the configuration file read, the network asked, another persona, a workflow the
    // tool cannot read passed with a warning, a workflow a `.gitignore` names left out
    for (from, to) in [
        (
            " .github/workflows\n",
            " --no-exit-codes .github/workflows\n",
        ),
        (
            " .github/workflows\n",
            " --min-severity low .github/workflows\n",
        ),
        (
            " .github/workflows\n",
            " --min-confidence high .github/workflows\n",
        ),
        (
            " .github/workflows\n",
            " --format json .github/workflows > report.json\n",
        ),
        (" .github/workflows\n", " .github/workflows/ci.yml\n"),
        (" --no-config", ""),
        (" --offline", ""),
        (" --persona pedantic", ""),
        (" --persona pedantic", " --persona regular"),
        (" --strict-collection", ""),
        (" --collect=all", ""),
        (" --collect=all", " --collect=default"),
        (" --collect=all", " --collect=workflows"),
    ] {
        assert_eq!(
            line_refusals(&ci, from, to),
            [ZIZMOR_NOT_PINNED],
            "{from} to {to}"
        );
    }
    // the requirement without its hash, at a range, or with a hash of 65 hex digits
    let unhashed = requirements
        .lines()
        .filter(|l| !l.trim().starts_with("--hash="))
        .collect::<Vec<_>>()
        .join("\n");
    assert_eq!(
        requirements_refusals(&unhashed),
        [
            "zizmor-requirements: not one requirement of zizmor at an exact version",
            "zizmor-requirements: not one SHA-256 of 64 hex digits"
        ]
    );
    let ranged = requirements.replacen("zizmor==", "zizmor>=", 1);
    assert_eq!(
        requirements_refusals(&ranged),
        ["zizmor-requirements: not one requirement of zizmor at an exact version"]
    );
    let long = requirements.replacen("--hash=sha256:", "--hash=sha256:0", 1);
    assert_eq!(
        requirements_refusals(&long),
        ["zizmor-requirements: not one SHA-256 of 64 hex digits"]
    );
}

/// What is wrong with the files git tracks under the two folders the `workflows` step compares
/// with the scanner's reading: each is `.github/workflows/<name>.yml`, the one form the
/// scanner collects from the folder it is handed, the step's pin grep reads and the tests of
/// the workflows read. A file of another form is a file one of them does not read.
fn collection_refusals(tracked: &[&str]) -> Vec<String> {
    let mut errors: Vec<String> = tracked
        .iter()
        .filter(|path| {
            !path
                .strip_prefix(".github/workflows/")
                .and_then(|name| name.strip_suffix(".yml"))
                .is_some_and(|stem| !stem.is_empty() && !stem.contains('/'))
        })
        .map(|path| {
            format!("{path}: tracked under the scanner's folders and not `.github/workflows/<name>.yml`")
        })
        .collect();
    if tracked.is_empty() {
        errors.push("no tracked workflow".to_string());
    }
    errors
}

/// The files git tracks under `.github/workflows` and `.github/actions`, as the `workflows`
/// step lists them.
fn tracked() -> Vec<String> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let out = std::process::Command::new("git")
        .current_dir(&root)
        .args(["ls-files", "-z", ".github/workflows", ".github/actions"])
        .output()
        .expect("git ls-files runs");
    assert!(out.status.success(), "git ls-files failed");
    String::from_utf8(out.stdout)
        .expect("tracked paths are UTF-8")
        .split('\0')
        .filter(|p| !p.is_empty())
        .map(str::to_string)
        .collect()
}

#[test]
fn every_tracked_file_under_the_scanners_folders_is_a_workflow_it_collects_1340() {
    let tracked = tracked();
    let paths: Vec<&str> = tracked.iter().map(String::as_str).collect();
    assert_eq!(collection_refusals(&paths), Vec::<String>::new());
    // the step lists the same two folders
    assert!(WORKFLOWS_STEP.contains(
        "          git ls-files .github/workflows .github/actions | LC_ALL=C sort > \"$RUNNER_TEMP/workflows-tracked.txt\"\n"
    ));
    // every tracked workflow is a file of the folder on disk, and the reverse
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let mut on_disk: Vec<String> = fs::read_dir(root.join(".github/workflows"))
        .expect("read .github/workflows")
        .map(|entry| {
            let name = entry.expect("a directory entry").file_name();
            format!(".github/workflows/{}", name.to_string_lossy())
        })
        .collect();
    on_disk.sort();
    assert_eq!(
        on_disk, tracked,
        "a file of the folder git does not track, or the reverse"
    );
    assert!(!root.join(".github/actions").exists());
    let with = |more: &str| {
        let mut paths = paths.clone();
        paths.push(more);
        collection_refusals(&paths)
    };
    for path in [
        ".github/workflows/.gitignore",
        ".github/workflows/machete.yaml",
        ".github/workflows/notes.txt",
        ".github/workflows/sub/x.yml",
        ".github/workflows/.yml",
        ".github/actions/a/action.yml",
    ] {
        assert_eq!(
            with(path),
            [format!(
                "{path}: tracked under the scanner's folders and not `.github/workflows/<name>.yml`"
            )]
        );
    }
    assert_eq!(collection_refusals(&[]), ["no tracked workflow"]);
}
