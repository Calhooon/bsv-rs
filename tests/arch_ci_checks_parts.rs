//! `checks` runs in two jobs side by side behind its one required context, and the two together
//! run every gate the one job ran.
//!
//! The job `checks`, whose name is `vectors`, runs the vectors and the fixtures;
//! `checks-gates` runs the secrets scan, the wasm32 slice and the minimum compiler's builds;
//! `checks-verdict` reports the context `checks`, green only when both ended green.
//! [`refusals`] holds that shape in `.github/workflows/ci.yml`: each gate a step of its own job
//! and a row of that job's last step, which fails the job when the gate did not run.
#![allow(clippy::expect_used)] // Source reads are test assertions.

#[path = "support/sharded_check.rs"]
mod sharded_check;

use sharded_check::{job, job_steps};

/// A step's name and the text its command holds.
type Step = (&'static str, &'static str);

/// Each job, the name it runs under (the release notes find its log by it,
/// `.github/scripts/front_pages.py`) and its gates: the step's id and the gate's name.
const PARTS: [(&str, &str, &[Step]); 2] = [
    (
        "checks",
        "vectors",
        &[("vectors", "vectors"), ("fixtures", "fixtures")],
    ),
    (
        "checks-gates",
        "checks (gates)",
        &[
            ("secrets", "secrets"),
            ("wasm32", "wasm32 (combined)"),
            ("msrv", "msrv"),
        ],
    ),
];

/// The job that reports the required context `checks`, whole.
const VERDICT: &str = r#"  checks-verdict:
    name: checks
    needs: [checks, checks-gates]
    if: always()
    runs-on: ubuntu-latest
    timeout-minutes: 5
    permissions: {}
    steps:
      - name: Both parts of checks passed
        env:
          VECTORS: ${{ needs.checks.result }}
          GATES: ${{ needs.checks-gates.result }}
        run: |
          echo "vectors: $VECTORS; gates: $GATES"
          if [ "$VECTORS" != success ] || [ "$GATES" != success ]; then
            echo "::error::a part of checks did not pass: vectors $VECTORS, gates $GATES"
            exit 1
          fi"#;

const NO_JOB: &str = "ci.yml: a job of `checks` is missing";
const KEYS: &str = "ci.yml: a job of `checks` has a key beside its name, runner, rights and steps";
const NAME: &str = "ci.yml: a job of `checks` runs under another name";
const ABSORBED: &str = "ci.yml: a job of `checks` lets a failure through";
const GATES: &str = "ci.yml: a gate of `checks` is not one step of its job";
const CONDITION: &str = "ci.yml: a gate of `checks` runs under a condition not its own";
const ROWS: &str = "ci.yml: the last step of a job of `checks` does not read each of its gates";
const LAST: &str = "ci.yml: the last step of a job of `checks` lets a gate that did not run pass";
const PROFILE: &str = "ci.yml: the vectors' profile drops the library's own checks";
const VERDICT_JOB: &str =
    "ci.yml: the job reporting `checks` is not the pinned verdict of its two jobs";

/// A gate's condition: it runs once the job is set up, whatever the gate before it answered; the
/// secrets scan also on a change of documents alone.
fn condition(gate: &str) -> &'static str {
    if gate == "secrets" {
        "        if: ${{ !cancelled() && (steps.ready.outcome == 'success' || steps.plan.outputs.docs_only == 'true') }}\n"
    } else {
        "        if: ${{ !cancelled() && steps.ready.outcome == 'success' }}\n"
    }
}

/// Each way the context `checks` could stay green past a gate that failed or did not run.
fn refusals(ci: &str) -> Vec<&'static str> {
    let mut errors = Vec::new();
    for (id, name, gates) in PARTS {
        let Some(text) = job(ci, id) else {
            errors.push(NO_JOB);
            continue;
        };
        let keys: Vec<&str> = text
            .lines()
            .filter_map(|line| line.strip_prefix("    "))
            .filter(|line| !line.starts_with([' ', '#']))
            .filter_map(|line| line.split(':').next())
            .collect();
        if keys != ["name", "runs-on", "permissions", "env", "steps"] {
            errors.push(KEYS);
        }
        if !text.contains(&format!("\n    name: {name}\n")) {
            errors.push(NAME);
        }
        if ["continue-on-error", "|| true", "set +e"]
            .iter()
            .any(|needle| text.contains(needle))
        {
            errors.push(ABSORBED);
        }
        // opt-level 1 keeps the debug assertions and the overflow checks unless a line says no
        if [
            "DEBUG_ASSERTIONS",
            "OVERFLOW_CHECKS",
            "--release",
            "--cargo-profile",
        ]
        .iter()
        .any(|needle| text.contains(needle))
        {
            errors.push(PROFILE);
        }
        let steps = job_steps(text);
        for (step_id, _) in gates {
            let found: Vec<&String> = steps
                .iter()
                .filter(|step| step.contains(&format!("\n        id: {step_id}\n")))
                .collect();
            match found[..] {
                [step] if step.contains(condition(step_id)) => {}
                [_] => errors.push(CONDITION),
                _ => errors.push(GATES),
            }
        }
        let last = steps.last().map_or("", String::as_str);
        let rows: Vec<&str> = last
            .lines()
            .map(str::trim)
            .filter(|line| line.starts_with("${{ steps.") && line.contains(".outcome }} "))
            .collect();
        let wanted: Vec<String> = gates
            .iter()
            .map(|(step_id, gate)| format!("${{{{ steps.{step_id}.outcome }}}} {gate}"))
            .collect();
        if rows != wanted {
            errors.push(ROWS);
        }
        let spared = if id == "checks" {
            "            elif [ \"$outcome\" = skipped ] && [ \"$DOCS_ONLY\" = true ]; then\n"
        } else {
            "            elif [ \"$outcome\" = skipped ] && [ \"$DOCS_ONLY\" = true ] && [ \"$gate\" != secrets ]; then\n"
        };
        if !last.contains("        if: ${{ !cancelled() }}\n")
            || !last.contains(spared)
            || !last.contains("              failed+=(\"$gate\")\n")
            || !last.ends_with("            exit 1\n          fi\n")
        {
            errors.push(LAST);
        }
    }
    if job(ci, "checks-verdict") != Some(VERDICT) {
        errors.push(VERDICT_JOB);
    }
    errors
}

/// The tree's `checks` passes, and each fault planted in one of its three jobs is refused by the
/// refusal that names it.
#[test]
fn checks_runs_in_two_jobs_behind_one_pinned_verdict() {
    let ci = include_str!("../.github/workflows/ci.yml").replace("\r\n", "\n");
    assert_eq!(refusals(&ci), Vec::<&str>::new());
    let (one, two, verdict) = ("checks", "checks-gates", "checks-verdict");
    let msrv = job_steps(job(&ci, two).expect("the gates' job"))
        .into_iter()
        .find(|step| step.contains("id: msrv"))
        .expect("the msrv step");
    let (vectors_name, gates_name) = ("    name: vectors\n", "    name: checks (gates)\n");
    let two_needs = "    needs: [checks, checks-gates]\n";
    let plants: [(&str, &str, &str, &str, &str); 23] = [
        ("the overflow checks off", one, "      CARGO_PROFILE_TEST_OPT_LEVEL: \"1\"\n", "      CARGO_PROFILE_TEST_OPT_LEVEL: \"1\"\n      CARGO_PROFILE_TEST_OVERFLOW_CHECKS: \"false\"\n", PROFILE),
        ("the vectors built for release", one, "--test canonical_varint --test hash_stream", "--release --test canonical_varint --test hash_stream", PROFILE),
        ("the gates' job gone", two, "  checks-gates:\n", "  gates:\n", NO_JOB),
        ("the vectors skipped on an event", one, vectors_name, "    name: vectors\n    if: github.event_name != 'merge_group'\n", KEYS),
        ("the gates' failure let through", two, gates_name, "    name: checks (gates)\n    continue-on-error: true\n", ABSORBED),
        ("a name the release notes do not know", two, gates_name, "    name: gates\n", NAME),
        ("a vector's failure let through", one, "--test canonical_varint --test hash_stream --test hkdf_wycheproof --verbose\n", "--test canonical_varint --test hash_stream --test hkdf_wycheproof --verbose || true\n", ABSORBED),
        ("a gate dropped", two, &msrv, "", GATES),
        ("a gate's id changed", one, "        id: fixtures\n", "        id: replay\n", GATES),
        ("the wasm32 gate off a pull request", two, "        id: wasm32\n        if: ${{ !cancelled() && steps.ready.outcome == 'success' }}\n", "        id: wasm32\n        if: github.event_name != 'pull_request'\n", CONDITION),
        ("the secrets scan off a change of documents", two, " || steps.plan.outputs.docs_only == 'true')", ")", CONDITION),
        ("a gate's row dropped", two, "            ${{ steps.secrets.outcome }} secrets\n", "", ROWS),
        ("the vectors' row dropped", one, "            ${{ steps.vectors.outcome }} vectors\n", "", ROWS),
        ("a skipped gate read as passed", two, "[ \"$outcome\" = skipped ] && [ \"$DOCS_ONLY\" = true ] && [ \"$gate\" != secrets ]", "[ \"$outcome\" = skipped ]", LAST),
        ("skipped vectors read as passed", one, "[ \"$outcome\" = skipped ] && [ \"$DOCS_ONLY\" = true ]", "[ \"$outcome\" = skipped ]", LAST),
        ("the last step's failure an `exit 0`", one, "failed[@]}\" | sed 's/, $//')\"\n            exit 1\n", "failed[@]}\" | sed 's/, $//')\"\n            exit 0\n", LAST),
        ("the verdict needs one job alone", verdict, two_needs, "    needs: [checks-gates]\n", VERDICT_JOB),
        ("the verdict needs nothing", verdict, two_needs, "", VERDICT_JOB),
        ("the verdict skipped on a red job", verdict, "    if: always()\n", "", VERDICT_JOB),
        ("the verdict reads one job alone", verdict, " || [ \"$GATES\" != success ]", "", VERDICT_JOB),
        ("a skipped job read as green", verdict, "[ \"$VECTORS\" != success ]", "[ \"$VECTORS\" = failure ]", VERDICT_JOB),
        ("the verdict's failure an `exit 0`", verdict, "            exit 1\n", "            exit 0\n", VERDICT_JOB),
        ("the verdict's failure let through", verdict, two_needs, "    needs: [checks, checks-gates]\n    continue-on-error: true\n", VERDICT_JOB),
    ];
    for (what, id, from, to, refusal) in plants {
        let start = ci.find(&format!("\n  {id}:\n")).expect("the job") + 1;
        let text = format!("{}\n", job(&ci, id).expect("the job"));
        assert_eq!(
            text.matches(from).count(),
            1,
            "{what}: planted in one place"
        );
        let planted = format!(
            "{}{}{}",
            &ci[..start],
            text.replace(from, to),
            &ci[start + text.len()..]
        );
        let errors = refusals(&planted);
        assert!(errors.contains(&refusal), "{what}: {errors:?}");
    }
}
