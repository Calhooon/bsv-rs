//! A docs-only pull request's exit (#668, speed round two): the `Test Suite` job restores no
//! cache, installs nothing and builds nothing when its plan reaches no target (`build`
//! false), and reports green from a last step; `lint` and `checks` install and build nothing
//! when the plan reads the change as docs only (`docs_only`), their gates skipped and read
//! as `SKIP` by the verdict step, `secrets` still scanning the commits and `checks`'
//! `package size` still measuring the package (its Markdown is packaged) and its landing
//! commit still judging a group of the merge queue (it builds nothing), and `lint`'s
//! `public text` still reading the change's text (it builds nothing either); `semver` installs
//! and checks nothing on a docs-only change and reports green from a last step (#689). Each
//! step after the
//! plan carries the condition or a condition that implies it: a step without one would
//! restore, install or build on a docs-only run. Read at the string level as
//! `arch_ci_runs_every_test.rs` reads ci.yml; no network, no environment.
#![allow(clippy::expect_used, clippy::panic)]

#[path = "support/grown_909.rs"]
mod grown;

fn ci_yml() -> String {
    let text = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/.github/workflows/ci.yml"
    ))
    .expect("ci.yml")
    .replace("\r\n", "\n");
    // A text `grown::growing` put in the file's place on this thread is read for it (#909).
    grown::or_grown("ci.yml", text)
}

/// A step: its name, its id and its condition, from its `- ` line to the next step.
#[derive(Debug)]
struct Step {
    name: String,
    id: Option<String>,
    condition: Option<String>,
    text: String,
}

/// A job's text: from `  <job>:` to the next top-level job.
fn job<'a>(ci: &'a str, name: &str) -> &'a str {
    let start = ci
        .find(&format!("\n  {name}:\n"))
        .unwrap_or_else(|| panic!("a `{name}` job"));
    let rest = &ci[start + 1..];
    let end = rest
        .match_indices("\n  ")
        .find(|(at, _)| {
            let line = rest[at + 1..].lines().next().unwrap_or_default();
            !line.starts_with("   ") && line.trim_end().ends_with(':')
        })
        .map_or(rest.len(), |(at, _)| at + 1);
    &rest[..end]
}

fn field(text: &str, key: &str) -> Option<String> {
    text.lines().find_map(|line| {
        let line = line.trim_start().trim_start_matches("- ");
        line.strip_prefix(key)
            .map(|value| value.trim().trim_matches('"').to_owned())
    })
}

fn steps(job: &str) -> Vec<Step> {
    let mut found: Vec<Step> = Vec::new();
    for line in job.lines() {
        if line.starts_with("      - ") {
            found.push(Step {
                name: String::new(),
                id: None,
                condition: None,
                text: String::new(),
            });
        }
        if let Some(step) = found.last_mut() {
            step.text.push_str(line);
            step.text.push('\n');
        }
    }
    for step in &mut found {
        let head: String = step
            .text
            .lines()
            .take_while(|l| !l.trim_start().starts_with("run:") && !l.contains("with:"))
            .collect::<Vec<_>>()
            .join("\n");
        step.name =
            field(&head, "name:").unwrap_or_else(|| field(&head, "uses:").unwrap_or_default());
        step.id = field(&head, "id:");
        step.condition = field(&head, "if:");
    }
    found
}

const BUILD: &str = "steps.plan.outputs.build == 'true'";
const NO_BUILD: &str = "steps.plan.outputs.build != 'true'";
const NOT_DOCS: &str = "steps.plan.outputs.docs_only != 'true'";
const READY: &str = "${{ !cancelled() && steps.ready.outcome == 'success' }}";
const SECRETS: &str = "${{ !cancelled() && (steps.ready.outcome == 'success' || steps.plan.outputs.docs_only == 'true') }}";
const VERDICT: &str = "${{ !cancelled() }}";
const DOCS: &str = "steps.plan.outputs.docs_only == 'true'";
const SEMVER_INSTALL: &str =
    "steps.plan.outputs.docs_only != 'true' && steps.semver-tool.outputs.cache-hit != 'true'";
const SEMVER_CHECK: &str = "check-release --baseline-rev \"$baseline\" --all-features";

/// A test-step condition that is `build` or implies it, read whole (the #688 fold: a
/// condition read by substring passed `build == 'true' || always()`): `build`, the reached-set
/// check's, a plan flag, the reached step's, or the test runner's install on a cache miss.
fn implies_build(condition: &str) -> bool {
    let flag = condition
        .strip_prefix("steps.plan.outputs.")
        .and_then(|rest| rest.strip_suffix(" == 'true'"))
        .is_some_and(|flag| ["build", "whole", "lib", "doc", "memory", "tracing"].contains(&flag));
    flag || [
        "github.event_name == 'pull_request' && steps.plan.outputs.build == 'true'",
        "steps.plan.outputs.whole != 'true' && steps.plan.outputs.reached != '0'",
        "steps.plan.outputs.build == 'true' && steps.nextest.outputs.cache-hit != 'true'",
    ]
    .contains(&condition)
}

/// The steps after the plan; every step before it a checkout and nothing else (the #688
/// fold: a cache restore, an install or a cargo run placed above the plan would run on a
/// docs-only change with no condition the plan could set).
fn after_plan(steps: Vec<Step>, job: &str, errors: &mut Vec<String>) -> Vec<Step> {
    if let Some(at) = steps.iter().position(|s| s.id.as_deref() == Some("plan")) {
        for step in &steps[..at] {
            let checkout = step.name.starts_with("actions/checkout@")
                && !step.text.contains("run:")
                && !step.text.contains("cargo");
            if !checkout {
                errors.push(format!(
                    "{job}: `{}` runs before the plan: only a checkout may, a docs-only run would reach it",
                    step.name
                ));
            }
        }
        steps.into_iter().skip(at + 1).collect()
    } else {
        errors.push(format!("{job}: no plan step (`id: plan`)"));
        Vec::new()
    }
}

/// The Test Suite's two parts, each a job of its own with its own plan step and exit (the unit
/// and doc tests' `test`, the integration tests' `test-integration`).
const SUITE_PARTS: [&str; 2] = ["test", "test-integration"];

/// The Test Suite's refusals, for each of [`SUITE_PARTS`]: each step after the plan under
/// `build` or a flag implying it, the last step the green report under its negation, the push
/// path of the part's own plan writing `build=true`.
fn test_suite_refusals(ci: &str) -> Vec<String> {
    let mut errors = Vec::new();
    for part in SUITE_PARTS {
        part_refusals(ci, part, &mut errors);
    }
    errors
}

fn part_refusals(ci: &str, part: &str, errors: &mut Vec<String>) {
    let text = job(ci, part);
    let found = after_plan(steps(text), part, errors);
    let Some((last, before)) = found.split_last() else {
        return;
    };
    for step in before {
        let condition = step.condition.as_deref().unwrap_or_default();
        if !implies_build(condition) {
            errors.push(format!(
                "{part}: `{}` runs under `{condition}`, not `{BUILD}` or a flag implying it: a docs-only run would reach it",
                step.name
            ));
        }
    }
    if last.condition.as_deref() != Some(NO_BUILD)
        || !last.text.contains("docs-only: nothing to build")
    {
        errors.push(format!(
            "{part}: the last step `{}` is not the docs-only report under `{NO_BUILD}`",
            last.name
        ));
    }
    if !text
        .lines()
        .any(|l| l.contains("whole=true build=true") && l.contains("$GITHUB_OUTPUT"))
    {
        errors.push(format!(
            "{part}: the plan's whole path does not write build=true: a push would build nothing"
        ));
    }
}

/// `lint`'s and `checks`' refusals: each step after the plan under `docs_only`'s negation or
/// waiting on `ready` (which carries it), `secrets`, `checks`' `package size` and landing
/// commit and `lint`'s `public text` running on a docs-only change, the verdict step reading a
/// docs-only skip as `SKIP` for every gate but those (each in the job it is a step of). A docs-only group of the merge queue takes this exit too, and the
/// landing commit is the gate a group alone is judged by.
fn gate_job_refusals(ci: &str, name: &str) -> Vec<String> {
    let mut errors = Vec::new();
    let found = after_plan(steps(job(ci, name)), name, &mut errors);
    for step in &found {
        let condition = step.condition.as_deref().unwrap_or_default();
        let verdict = step.name == "Every gate passed";
        let secrets = step.id.as_deref() == Some("secrets")
            || (name == "checks"
                && matches!(step.id.as_deref(), Some("package-size" | "landing-commit")))
            || (name == "lint" && step.id.as_deref() == Some("public-text"));
        let ready = step.id.as_deref() == Some("ready");
        let ok = if verdict {
            condition == VERDICT
                && step
                    .text
                    .contains("DOCS_ONLY: ${{ steps.plan.outputs.docs_only }}")
                && step
                    .text
                    .contains("[ \"$DOCS_ONLY\" = true ] && [ \"$gate\" != secrets ]")
                && (name != "lint"
                    || step.text.contains(
                        "[ \"$gate\" != secrets ] && [ \"$gate\" != \"public text\" ]; then",
                    ))
                && (name != "checks"
                    || step.text.contains(
                        "[ \"$gate\" != secrets ] && [ \"$gate\" != \"package size\" ] && [ \"$gate\" != \"landing commit\" ]; then",
                    ))
        } else if secrets {
            condition == SECRETS
        } else {
            condition == NOT_DOCS || (!ready && condition == READY)
        };
        if !ok {
            errors.push(format!(
                "{name}: `{}` runs under `{condition}`: a docs-only run would reach it, or its verdict misread",
                step.name
            ));
        }
    }
    if name == "lint" && !found.iter().any(|s| s.id.as_deref() == Some("public-text")) {
        errors.push("lint: no public text step after the plan: a docs-only change would not have its text read".to_owned());
    }
    if name == "checks" && !found.iter().any(|s| s.id.as_deref() == Some("secrets")) {
        errors.push("checks: no secrets step after the plan".to_owned());
    }
    if name == "checks"
        && !found
            .iter()
            .any(|s| s.id.as_deref() == Some("package-size"))
    {
        errors.push("checks: no package size step after the plan: a docs-only pull request would not measure the package".to_owned());
    }
    if name == "checks"
        && !found
            .iter()
            .any(|s| s.id.as_deref() == Some("landing-commit"))
    {
        errors.push("checks: no landing commit step after the plan: a docs-only group of the merge queue would not be judged one commit".to_owned());
    }
    errors
}

/// `semver`'s refusals (#689): each step after the plan under `docs_only`'s negation (the
/// tool's install under it and its cache miss), the check unchanged, the last step the green
/// report under `docs_only`.
fn semver_refusals(ci: &str) -> Vec<String> {
    let mut errors = Vec::new();
    let found = after_plan(steps(job(ci, "semver")), "semver", &mut errors);
    let Some((last, before)) = found.split_last() else {
        return errors;
    };
    for step in before {
        let condition = step.condition.as_deref().unwrap_or_default();
        let install = step.text.contains("cargo install cargo-semver-checks");
        let ok = condition == NOT_DOCS || (install && condition == SEMVER_INSTALL);
        if !ok {
            errors.push(format!(
                "semver: `{}` runs under `{condition}`, not `{NOT_DOCS}`: a docs-only run would reach it",
                step.name
            ));
        }
    }
    if !before.iter().any(|s| s.text.contains(SEMVER_CHECK)) {
        errors.push(format!(
            "semver: no step runs `{SEMVER_CHECK}` after the plan"
        ));
    }
    if last.condition.as_deref() != Some(DOCS) || !last.text.contains("docs-only: no API to check")
    {
        errors.push(format!(
            "semver: the last step `{}` is not the docs-only report under `{DOCS}`",
            last.name
        ));
    }
    errors
}

fn refusals(ci: &str) -> Vec<String> {
    let mut errors = test_suite_refusals(ci);
    errors.extend(gate_job_refusals(ci, "lint"));
    errors.extend(gate_job_refusals(ci, "checks"));
    errors.extend(semver_refusals(ci));
    errors
}

#[test]
fn every_step_after_the_plan_carries_the_docs_only_exit() {
    assert_eq!(refusals(&ci_yml()), Vec::<String>::new());
}

#[test]
fn the_plan_steps_read_the_runs_and_the_docs_only_flag() {
    let ci = ci_yml();
    for name in ["lint", "checks", "semver"] {
        let plan = steps(job(&ci, name))
            .into_iter()
            .find(|s| s.id.as_deref() == Some("plan"))
            .expect("a plan step");
        assert!(
            plan.text
                .contains("echo \"docs_only=false\" >> \"$GITHUB_OUTPUT\""),
            "{name}: a push is never docs only"
        );
        assert!(
            plan.text
                .contains("affected_tests.py plan --range HEAD^1..HEAD --runs \"$runs\""),
            "{name}"
        );
        assert!(
            plan.text
                .contains("grep -o -- '--test [a-z0-9_]*' .github/workflows/ci.yml"),
            "{name}"
        );
    }
}

/// A group of the merge queue is planned by the rule a pull request is, over the group's own
/// diff: each of the four plan steps hands the event's base and head to the one `--group`
/// door of the plan, ahead of the line that writes the whole run for any other event, so a
/// docs-only group takes the exit above and any other group the whole run (the script's own
/// tests hold the rule's cases).
#[test]
fn a_group_of_the_merge_queue_is_planned_over_its_own_diff() {
    let ci = ci_yml();
    for name in ["test", "lint", "checks", "semver"] {
        let plan = steps(job(&ci, name))
            .into_iter()
            .find(|s| s.id.as_deref() == Some("plan"))
            .expect("a plan step");
        let text = &plan.text;
        assert!(
            text.contains("GROUP_BASE: ${{ github.event.merge_group.base_sha }}\n")
                && text.contains("GROUP_HEAD: ${{ github.event.merge_group.head_sha }}\n"),
            "{name}: the group's base and head not read from the event"
        );
        let group = text
            .find("if [ \"$EVENT\" = merge_group ]; then\n")
            .unwrap_or_else(|| panic!("{name}: no group branch"));
        let door = text[group..]
            .find("affected_tests.py plan --group \"$GROUP_BASE\" \"$GROUP_HEAD\" --runs \"$runs\" --output ").map_or_else(|| panic!("{name}: the group branch does not call the plan's group door"), |at| group + at);
        let end = group
            + text[group..]
                .find("\n          fi\n")
                .expect("the branch's end");
        assert!(door < end, "{name}: the group door outside its branch");
        // the Test Suite's checkout is the group's head alone: its base is fetched before the
        // door, and a fetch that fails leaves a diff the plan cannot read (the whole run)
        if name == "test" {
            let fetch = text[group..]
                .find("git fetch --quiet --no-tags --depth=1 origin \"$GROUP_BASE\" || echo ")
                .map(|at| group + at);
            assert!(
                fetch.is_some_and(|at| at < door),
                "test: the group's base not fetched before the group door"
            );
        }
        // the line that writes the whole run without a plan is never reached by a group: the
        // Test Suite's and `checks`' paths are keyed on both events (`checks` runs the scripts'
        // tests between that path and the group's branch), the others' come after the branch
        let keyed_on_both = name == "test" || name == "checks";
        let whole_path = if keyed_on_both {
            "if [ \"$EVENT\" != pull_request ] && [ \"$EVENT\" != merge_group ]; then\n"
        } else {
            "if [ \"$EVENT\" != pull_request ]; then\n"
        };
        let push = text
            .find(whole_path)
            .unwrap_or_else(|| panic!("{name}: no whole path keyed on the event"));
        if !keyed_on_both {
            assert!(
                group < push,
                "{name}: the group branch after the whole path"
            );
        }
        assert_eq!(
            text.matches("docs_only=false").count() + text.matches("whole=true").count(),
            1,
            "{name}: a second line writes the whole run"
        );
    }
}

#[test]
fn a_step_without_the_exit_is_refused_by_name() {
    let ci = ci_yml();
    let cases = [
        (
            "      - name: Install cargo-nextest\n        if: steps.plan.outputs.build == 'true'\n",
            "      - name: Install cargo-nextest\n",
            "test: `Install cargo-nextest` runs under ``",
        ),
        (
            "      - name: Cache the Clippy and ratchet builds\n        if: steps.plan.outputs.docs_only != 'true'\n",
            "      - name: Cache the Clippy and ratchet builds\n",
            "lint: `Cache the Clippy and ratchet builds` runs under ``",
        ),
        (
            "        id: ready\n        if: steps.plan.outputs.docs_only != 'true'\n        run: test -f",
            "        id: ready\n        run: test -f",
            "checks: `Resolve dependencies when no lock is committed` runs under ``",
        ),
        (
            "|| steps.plan.outputs.docs_only == 'true') }}",
            ") }}",
            "checks: `Scan the commits the event brings` runs under",
        ),
        // the package's size measured on a docs-only pull request too (#1485)
        (
            "        if: ${{ !cancelled() && (steps.ready.outcome == 'success' || steps.plan.outputs.docs_only == 'true') }}\n        run: |\n          trap 'if [ $? -eq 0 ]; then echo \"PASS package size\"",
            "        if: ${{ !cancelled() && steps.ready.outcome == 'success' }}\n        run: |\n          trap 'if [ $? -eq 0 ]; then echo \"PASS package size\"",
            "checks: `package size` runs under",
        ),
        (
            " && [ \"$gate\" != \"package size\" ] && [ \"$gate\" != \"landing commit\" ]; then",
            "; then",
            "checks: `Every gate passed` runs under",
        ),
        // the landing commit judged on a docs-only group of the merge queue too
        (
            "        id: landing-commit\n        if: ${{ !cancelled() && (steps.ready.outcome == 'success' || steps.plan.outputs.docs_only == 'true') }}\n",
            "        id: landing-commit\n        if: ${{ !cancelled() && steps.ready.outcome == 'success' }}\n",
            "checks: `The queued pull request is one commit carrying its landing message` runs under",
        ),
        (
            " && [ \"$gate\" != \"landing commit\" ]; then",
            "; then",
            "checks: `Every gate passed` runs under",
        ),
        (
            "        id: landing-commit\n",
            "        id: landing-message\n",
            "checks: no landing commit step after the plan",
        ),
        // the public text read on a docs-only change too (#1187)
        (
            "        id: public-text\n        if: ${{ !cancelled() && (steps.ready.outcome == 'success' || steps.plan.outputs.docs_only == 'true') }}\n",
            "        id: public-text\n        if: ${{ !cancelled() && steps.ready.outcome == 'success' }}\n",
            "lint: `public text` runs under",
        ),
        (
            " && [ \"$gate\" != \"public text\" ]; then",
            "; then",
            "lint: `Every gate passed` runs under",
        ),
        (
            "        id: public-text\n",
            "        id: public-words\n",
            "lint: no public text step after the plan",
        ),
        (
            "      - name: package size\n        id: package-size\n",
            "      - name: package size\n        id: package-bytes\n",
            "checks: no package size step after the plan",
        ),
        (
            "whole=true build=true",
            "whole=true",
            "test: the plan's whole path does not write build=true",
        ),
        (
            "        if: steps.plan.outputs.build != 'true'\n",
            "",
            "test: the last step `Nothing to build` is not the docs-only report",
        ),
        // the integration tests' part holds the same exit
        (
            "whole=true build=true",
            "whole=true",
            "test-integration: the plan's whole path does not write build=true",
        ),
        (
            "        if: steps.plan.outputs.build != 'true'\n",
            "",
            "test-integration: the last step `Nothing to build` is not the docs-only report",
        ),
        (
            "      - name: Run every integration test\n        if: steps.plan.outputs.whole == 'true'\n",
            "      - name: Run every integration test\n        if: steps.plan.outputs.whole == 'true' || always()\n",
            "test-integration: `Run every integration test` runs under",
        ),
        // #688 fold: a condition is read whole, never by substring
        (
            "      - name: Install cargo-nextest\n        if: steps.plan.outputs.build == 'true'\n",
            "      - name: Install cargo-nextest\n        if: steps.plan.outputs.build == 'true' || always()\n",
            "test: `Install cargo-nextest` runs under `steps.plan.outputs.build == 'true' || always()`",
        ),
        (
            "      - name: Cache the Clippy and ratchet builds\n        if: steps.plan.outputs.docs_only != 'true'\n",
            "      - name: Cache the Clippy and ratchet builds\n        if: steps.plan.outputs.docs_only != 'true' || always()\n",
            "lint: `Cache the Clippy and ratchet builds` runs under",
        ),
        // #689: the semver exit
        (
            "        if: steps.plan.outputs.docs_only != 'true'\n        env:\n          GH_TOKEN: ${{ github.token }}\n          BASE_REV:",
            "        env:\n          GH_TOKEN: ${{ github.token }}\n          BASE_REV:",
            "semver: `Check the public API against the base line's baseline` runs under ``",
        ),
        (
            "        if: steps.plan.outputs.docs_only != 'true' && steps.semver-tool.outputs.cache-hit != 'true'\n",
            "        if: steps.semver-tool.outputs.cache-hit != 'true'\n",
            "semver: `Install cargo-semver-checks 0.51.0` runs under",
        ),
        (
            "        if: steps.plan.outputs.docs_only == 'true'\n        run: |\n          echo \"docs-only: no API to check\"",
            "        run: |\n          echo \"docs-only: no API to check\"",
            "semver: the last step `No API to check` is not the docs-only report",
        ),
    ];
    for (old, new, refusal) in cases {
        // The site is in the job the refusal names, whichever other job carries the same
        // lines (#909: a count of them in the whole file).
        let job = refusal.split(':').next().expect("the refusal's job");
        let errors = refusals(&grown::in_job(&ci, job, old, new));
        assert!(
            errors.iter().any(|e| e.starts_with(refusal)),
            "{refusal}: {errors:?}"
        );
    }
}

/// A step placed before the plan runs on a docs-only change whatever it carries (#688
/// fold): the Test Suite's cache restore moved above its plan, a cargo run before `lint`'s,
/// and `semver`'s scratch step above its checkout (#689), are refused by name.
#[test]
fn a_step_before_the_plan_is_refused_by_name() {
    let ci = ci_yml();
    let cache_start = ci
        .find("      - name: Cache the dependencies' build\n")
        .expect("the cache step");
    let cache_end = cache_start
        + ci[cache_start..]
            .find("\n\n")
            .expect("the cache step's end")
        + 2;
    let cache = &ci[cache_start..cache_end];
    let plan = "      - name: Plan the targets the change reaches\n";
    // one plan step in each of the Test Suite's two parts; the earlier is `test`'s
    assert_eq!(ci.matches(plan).count(), SUITE_PARTS.len());
    let moved = ci
        .replacen(cache, "", 1)
        .replacen(plan, &format!("{cache}{plan}"), 1);
    let errors = refusals(&moved);
    assert!(
        errors
            .iter()
            .any(|e| e.starts_with("test: `Cache the dependencies' build` runs before the plan")),
        "{errors:?}"
    );
    // the same move in the integration tests' part
    let moved = grown::in_job_by(&ci, "test-integration", |body| {
        let start = body
            .find("      - name: Cache the dependencies' build\n")
            .expect("its cache step");
        let end = start + body[start..].find("\n\n").expect("the cache step's end") + 2;
        let cache = &body[start..end];
        body.replacen(cache, "", 1)
            .replacen(plan, &format!("{cache}{plan}"), 1)
    });
    let errors = refusals(&moved);
    assert!(
        errors.iter().any(|e| e
            .starts_with("test-integration: `Cache the dependencies' build` runs before the plan")),
        "{errors:?}"
    );

    let lint_plan = "      - name: Plan whether the change is docs only\n";
    let at = ci.find("\n  lint:\n").expect("lint")
        + ci[ci.find("\n  lint:\n").expect("lint")..]
            .find(lint_plan)
            .expect("lint's plan");
    let mut early = ci.clone();
    early.insert_str(
        at,
        "      - name: Fetch early\n        run: cargo fetch\n\n",
    );
    let errors = refusals(&early);
    assert!(
        errors
            .iter()
            .any(|e| e.starts_with("lint: `Fetch early` runs before the plan")),
        "{errors:?}"
    );

    // #689: semver's scratch step where it stood before the exit, above its checkout
    let scratch = "      - name: Keep build output in runner scratch\n        if: steps.plan.outputs.docs_only != 'true'\n";
    let semver = ci.find("\n  semver:\n").expect("semver");
    let checkout = semver
        + ci[semver..]
            .find("      - uses: actions/checkout@")
            .expect("semver's checkout");
    // The step is moved inside `semver`, whichever other job carries a step of its name
    // (#909: a count of its two opening lines in the whole file failed when `lint` gained one).
    let mut early = grown::in_job(&ci, "semver", scratch, "      - name: Moved\n");
    early.insert_str(
        checkout,
        "      - name: Keep build output in runner scratch\n        run: echo \"TMPDIR=$RUNNER_TEMP\" >> \"$GITHUB_ENV\"\n\n",
    );
    let errors = refusals(&early);
    assert!(
        errors
            .iter()
            .any(|e| e
                .starts_with("semver: `Keep build output in runner scratch` runs before the plan")),
        "{errors:?}"
    );
}

/// The guard's tests hold on a `ci.yml` whose `lint` job gained what the rule allows (#909):
/// a step after its plan under the docs-only condition, named as `semver`'s scratch step is.
/// Until #909 the test counted that step's two opening lines in the whole file.
#[test]
fn the_guards_tests_hold_on_a_lint_job_that_gained_a_step_under_the_exit_909() {
    let step = "      - name: Keep build output in runner scratch\n        if: steps.plan.outputs.docs_only != 'true'\n        run: echo \"TMPDIR=$RUNNER_TEMP\" >> \"$GITHUB_ENV\"\n\n";
    let ci = grown::in_job_by(&ci_yml(), "lint", |job| {
        let plan = job
            .find("      - name: Plan whether the change is docs only\n")
            .expect("lint's plan");
        let after = plan + job[plan..].find("\n\n").expect("the plan step's end") + 2;
        format!("{}{step}{}", &job[..after], &job[after..])
    });
    grown::growing(vec![("ci.yml", ci)], || {
        assert!(grown::job_text(&ci_yml(), "lint")
            .contains("      - name: Keep build output in runner scratch\n"));
        grown::holding(&[
            (
                "every_step_after_the_plan_carries_the_docs_only_exit",
                every_step_after_the_plan_carries_the_docs_only_exit,
            ),
            (
                "the_plan_steps_read_the_runs_and_the_docs_only_flag",
                the_plan_steps_read_the_runs_and_the_docs_only_flag,
            ),
            (
                "a_step_without_the_exit_is_refused_by_name",
                a_step_without_the_exit_is_refused_by_name,
            ),
            (
                "a_step_before_the_plan_is_refused_by_name",
                a_step_before_the_plan_is_refused_by_name,
            ),
        ]);
    });
}
