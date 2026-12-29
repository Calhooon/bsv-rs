//! `checks` runs in two jobs side by side behind its one required context, and the two together
//! run every gate the one job ran.
//!
//! The job `checks`, whose name is `vectors`, runs the vectors and the fixtures;
//! `checks-gates` runs the secrets scan, the wasm32 slice and the minimum compiler's builds, which
//! a tag's publish waits for here and in no other workflow; `checks-verdict` reports the context
//! `checks`, green only when both ended green. [`refusals`] holds each step that runs a command,
//! and the verdict, to its pinned text, comments aside: a command added, moved or dropped is a
//! change of both files.
//! Not held: the workflow's top-level `env:` and `defaults:`, and the steps that are actions
//! (`uses:`) with their inputs.
#![allow(clippy::expect_used)] // Source reads are test assertions.

#[path = "support/sharded_check.rs"]
mod sharded_check;

use sharded_check::{
    every_gate_passed, job, job_head, planted, planted_after_the_steps, run_steps,
};

/// The two jobs' own keys, under no condition; the names are the ones the release notes
/// find their logs by (`.github/scripts/front_pages.py`).
const VECTORS_HEAD: &str = r#"  checks:
    name: vectors
    runs-on: ubuntu-latest
    permissions:
      contents: read # the checkout
    env:
      BSV_CONFORMANCE_DIR: ${{ github.workspace }}/ts-stack/conformance
      BSV_NODE_DIR: ${{ github.workspace }}/bitcoin-sv
      BSV_SPEC_DIR: ${{ github.workspace }}/bsv-script-lean
      CARGO_INCREMENTAL: "0"
      CARGO_PROFILE_DEV_DEBUG: "0"
      CARGO_PROFILE_TEST_DEBUG: "0"
      CARGO_DEPENDENCIES_TEST_OPT_LEVEL: "1"
"#;
const GATES_HEAD: &str = r#"  checks-gates:
    name: checks (gates)
    runs-on: ubuntu-latest
    permissions:
      contents: read # the checkout
    env:
      PROBE_TOOLCHAIN: '1.100.1'
"#;

/// The plan of both jobs; the first one's also runs [`DOCUMENTS`] ahead of it.
const PLAN: &str = r#"      - name: Plan whether the change is docs only
        id: plan
        shell: bash
        env:
          EVENT: ${{ github.event_name }}
          GROUP_BASE: ${{ github.event.merge_group.base_sha }}
          GROUP_HEAD: ${{ github.event.merge_group.head_sha }}
        run: |
          set -euo pipefail
          if [ "$EVENT" != pull_request ] && [ "$EVENT" != merge_group ]; then
            echo "docs_only=false" >> "$GITHUB_OUTPUT"
            exit 0
          fi
          runs=$(grep -o -- '--test [a-z0-9_]*' .github/workflows/ci.yml | awk '{print $2}' | sort -u | paste -sd, -)
          if [ "$EVENT" = merge_group ]; then
            python3 -B .github/scripts/affected_tests.py plan --group "$GROUP_BASE" "$GROUP_HEAD" --runs "$runs" --output "$RUNNER_TEMP/affected.json"
            exit 0
          fi
          python3 -B .github/scripts/affected_tests.py plan --range HEAD^1..HEAD --runs "$runs" --output "$RUNNER_TEMP/affected.json"
"#;
const DOCUMENTS: &str = "          python3 -B .github/scripts/public_surface.py --check\n          python3 -B .github/scripts/changelog_fragments.py --check\n";
const PLANNED: &str = "          runs=$(grep";

const READY: &str = r#"      - name: Resolve dependencies when no lock is committed
        id: ready
        if: steps.plan.outputs.docs_only != 'true'
        run: test -f Cargo.lock || cargo generate-lockfile
"#;

/// The first job's steps between its plan and its lockfile, and the two gates after it.
const SET_UP: [&str; 3] = [
    r#"      - name: Read the specification's pin
        id: spec
        if: steps.plan.outputs.docs_only != 'true'
        shell: bash
        run: |
          set -euo pipefail
          pin="$(cat tests/sibling/PIN)"
          printf '%s\n' "$pin" | cmp -s - tests/sibling/PIN
          [[ "$pin" =~ ^[0-9a-f]{40}$ ]]
          echo "pin=$pin" >> "$GITHUB_OUTPUT"
"#,
    r#"      - name: Make the cargo home
        if: steps.plan.outputs.docs_only != 'true'
        shell: bash
        run: mkdir -p "${CARGO_HOME:-$HOME/.cargo}"
"#,
    r#"      - name: Optimize the dependencies in the test profile
        if: steps.plan.outputs.docs_only != 'true'
        shell: bash
        run: printf '[profile.test.package."*"]\nopt-level = %s\n' "$CARGO_DEPENDENCIES_TEST_OPT_LEVEL" >> "${CARGO_HOME:-$HOME/.cargo}/config.toml"
"#,
];
const VECTORS: [&str; 2] = [
    r#"      - name: vectors
        id: vectors
        if: ${{ !cancelled() && steps.ready.outcome == 'success' }}
        env:
          CARGO_PROFILE_TEST_OPT_LEVEL: "1"
        run: |
          trap 'if [ $? -eq 0 ]; then echo "PASS vectors"; else echo "FAIL vectors"; fi' EXIT
          test -f "$BSV_CONFORMANCE_DIR/META.json"
          test -f "$BSV_NODE_DIR/src/test/data/script_tests.json"
          test -f "$BSV_SPEC_DIR/docs/records/20261015-110609-s7-86-wire-views-s1-spec.jsonl"
          cargo test --all-features --test chain_primitives --test chain_difficulty --test chain_encoding --test canonical_varint --test hash_stream --test hkdf_wycheproof --verbose
          cargo test --all-features --test conformance_beef --test conformance_scripts --test script_vectors_tests --test broadcaster_http_tests --test wallet_http_json_busy_tests --test conformance_node_words_1059 --test script_read_in_place_differential_601 --test script_parse_on_cursor_601 --test beef_two_readers_agree --test merkle_path_two_readers_agree --test spec_corpora --test transaction_checks --test old_coin_words_1850 --verbose -- --nocapture
          cargo test --features "full,http" --test conformance_scripts --test script_vectors_tests --test conformance_node_words_1059 --verbose -- --nocapture
"#,
    r#"      - name: fixtures
        id: fixtures
        if: ${{ !cancelled() && steps.ready.outcome == 'success' }}
        env:
          BSV_FIXTURES_RECORD: "0"
          CARGO_PROFILE_TEST_OPT_LEVEL: "1"
        run: |
          trap 'if [ $? -eq 0 ]; then echo "PASS fixtures"; else echo "FAIL fixtures"; fi' EXIT
          cargo test --features "full,http" --test fixtures_replay --locked
          cargo test --features "full,http" --test fuzz_corpus_regenerates_802 --locked
"#,
];

/// The second job's gates.
const GATES: [&str; 3] = [
    r#"      - name: Scan the commits the event brings
        id: secrets
        if: ${{ !cancelled() && (steps.ready.outcome == 'success' || steps.plan.outputs.docs_only == 'true') }}
        env:
          GITLEAKS_VERSION: 8.30.1
          GITLEAKS_SHA256: e90fb266d75837e75894c778bf594ab8e2787f12dce5a62651f21b893eaf9abb
          PR_BASE_SHA: ${{ github.event.pull_request.base.sha }}
          GROUP_BASE_SHA: ${{ github.event.merge_group.base_sha }}
        run: |
          trap 'if [ $? -eq 0 ]; then echo "PASS secrets"; else echo "FAIL secrets"; fi' EXIT
          curl -fsSL --retry 3 --retry-all-errors --retry-delay 5 --max-time 60 -o "$RUNNER_TEMP/gitleaks.tar.gz" "https://github.com/gitleaks/gitleaks/archive/refs/tags/v${GITLEAKS_VERSION}.tar.gz"
          echo "${GITLEAKS_SHA256}  $RUNNER_TEMP/gitleaks.tar.gz" | sha256sum -c -
          tar -xzf "$RUNNER_TEMP/gitleaks.tar.gz" -C "$RUNNER_TEMP"
          (cd "$RUNNER_TEMP/gitleaks-${GITLEAKS_VERSION}" && go build -o "$RUNNER_TEMP/bin/gitleaks" .)
          if [ "${GITHUB_EVENT_NAME}" = "pull_request" ] && [ -n "${PR_BASE_SHA}" ]; then
            log_opts="${PR_BASE_SHA}..HEAD"
          elif [ "${GITHUB_EVENT_NAME}" = "merge_group" ] && [ -n "${GROUP_BASE_SHA}" ]; then
            log_opts="${GROUP_BASE_SHA}..HEAD"
          else
            log_opts="HEAD"
          fi
          "$RUNNER_TEMP/bin/gitleaks" git --redact --no-banner --exit-code 1 -v --log-opts="${log_opts}" .
"#,
    r#"      - name: wasm32 (combined)
        id: wasm32
        if: ${{ !cancelled() && steps.ready.outcome == 'success' }}
        env:
          SLICE_FEATURES: auth,wallet,transaction,overlay,socketio,wasm
        run: |
          trap 'if [ $? -eq 0 ]; then echo "PASS wasm32 (combined)"; else echo "FAIL wasm32 (combined)"; fi' EXIT
          cargo build --lib --target wasm32-unknown-unknown --no-default-features --features "$SLICE_FEATURES"
          cargo build --lib --target wasm32-unknown-unknown --no-default-features --features "full,wasm"
          if cargo build --lib --target wasm32-unknown-unknown --no-default-features --features "$SLICE_FEATURES,http" 2> "$RUNNER_TEMP/http.log"; then
            echo '::error::the wasm32 build with http succeeded; build.rs no longer refuses it (#152)'
            exit 1
          fi
          grep -F 'feature is native-only and does not build for wasm32' "$RUNNER_TEMP/http.log"
          if grep -E '^error\[E[0-9]+\]|could not compile .bsv-rs. \(lib\)' "$RUNNER_TEMP/http.log"; then
            echo '::error::the wasm32 build with http failed past the build script (#152)'
            exit 1
          fi
          rm -f "$RUNNER_TEMP/wasm-sizes/wasm-sizes.json" "$RUNNER_TEMP/wasm-sizes/wasm-attribution.json"
          RUSTUP_TOOLCHAIN="$PROBE_TOOLCHAIN" python3 -B .github/scripts/wasm_sizes.py probe combined --out "$RUNNER_TEMP/wasm-sizes/wasm-sizes.json" --attribution "$RUNNER_TEMP/wasm-sizes/wasm-attribution.json"
          python3 -B .github/scripts/wasm_sizes.py check combined --sizes "$RUNNER_TEMP/wasm-sizes/wasm-sizes.json" --attribution "$RUNNER_TEMP/wasm-sizes/wasm-attribution.json"
"#,
    r#"      - name: msrv
        id: msrv
        if: ${{ !cancelled() && steps.ready.outcome == 'success' }}
        env:
          CARGO_RESOLVER_INCOMPATIBLE_RUST_VERSIONS: fallback
        run: |
          trap 'if [ $? -eq 0 ]; then echo "PASS msrv"; else echo "FAIL msrv"; fi' EXIT
          msrv=$(sed -n 's/^rust-version = "\([0-9][0-9.]*\)"$/\1/p' Cargo.toml)
          test -n "$msrv"
          rustup toolchain install "$msrv" --profile minimal --target wasm32-unknown-unknown --no-self-update
          tracked=false
          git ls-files --error-unmatch Cargo.lock > /dev/null 2>&1 && tracked=true
          rm -f "$RUNNER_TEMP/Cargo.lock.job"
          if [ "$tracked" = false ] && [ -f Cargo.lock ]; then mv Cargo.lock "$RUNNER_TEMP/Cargo.lock.job"; fi
          verdict=0
          cargo "+$msrv" check --lib --all-features || verdict=1
          cargo "+$msrv" check --lib --target wasm32-unknown-unknown --no-default-features --features "full,wasm" || verdict=1
          if [ "$tracked" = false ]; then rm -f Cargo.lock; fi
          if [ -f "$RUNNER_TEMP/Cargo.lock.job" ]; then mv "$RUNNER_TEMP/Cargo.lock.job" Cargo.lock; fi
          exit "$verdict"
"#,
];

/// What each job's last step reads: a step's id and the gate's name.
const VECTORS_ROWS: [(&str, &str); 2] = [("vectors", "vectors"), ("fixtures", "fixtures")];
const GATES_ROWS: [(&str, &str); 3] = [
    ("secrets", "secrets"),
    ("wasm32", "wasm32 (combined)"),
    ("msrv", "msrv"),
];

/// The first job's cache: the Test Suite's, by its key and its environment, never saved here.
const CACHE_LINES: &str = "          prefix-key: v1-rust\n          shared-key: test-suite-all-features\n          cache-bin: \"false\"\n          save-if: \"false\"\n";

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
const HEAD: &str = "ci.yml: a job of `checks` has another name, a condition or another environment";
const STEP: &str = "ci.yml: a step of `checks` that runs a command is not its pinned text";
const LAST: &str =
    "ci.yml: the last step of a job of `checks` is not the pinned verdict of its gates";
const CACHE: &str = "ci.yml: the vectors do not restore the Test Suite's build, or save one";
const GATE: &str = "ci.yml: the job reporting `checks` is not the pinned verdict of its two jobs";

/// The lines of a job's environment the cache's key is made of.
fn cargo_env(head: &str) -> Vec<&str> {
    head.lines()
        .filter(|line| line.starts_with("      CARGO") || line.starts_with("      RUST"))
        .collect()
}

/// Each way the context `checks` could stay green past a gate that failed or did not run.
fn refusals(ci: &str) -> Vec<&'static str> {
    let (Some(vectors), Some(gates), Some(suite)) =
        (job(ci, "checks"), job(ci, "checks-gates"), job(ci, "test"))
    else {
        return vec![NO_JOB];
    };
    let plan = PLAN.replacen(PLANNED, &format!("{DOCUMENTS}{PLANNED}"), 1);
    let one: Vec<&str> = [&[plan.as_str()], &SET_UP[..], &[READY], &VECTORS[..]].concat();
    let two: Vec<&str> = [&[PLAN, READY], &GATES[..]].concat();
    let (mut ones, mut twos) = (run_steps(vectors), run_steps(gates));
    let (last_one, last_two) = (ones.pop(), twos.pop());
    let suite = job_head(suite);
    [
        (
            job_head(vectors) == VECTORS_HEAD && job_head(gates) == GATES_HEAD,
            HEAD,
        ),
        (ones == one && twos == two, STEP),
        (
            last_one == Some(every_gate_passed("vectors", &VECTORS_ROWS, None))
                && last_two == Some(every_gate_passed("checks", &GATES_ROWS, Some("secrets"))),
            LAST,
        ),
        (
            vectors.contains(CACHE_LINES) && cargo_env(VECTORS_HEAD) == cargo_env(&suite),
            CACHE,
        ),
        (job(ci, "checks-verdict") == Some(VERDICT), GATE),
    ]
    .into_iter()
    .filter_map(|(held, refusal)| (!held).then_some(refusal))
    .collect()
}

/// The tree's `checks` passes, and each fault planted in one of its three jobs is refused by the
/// refusal that names it.
#[test]
fn checks_runs_in_two_jobs_behind_one_pinned_verdict() {
    let ci = include_str!("../.github/workflows/ci.yml").replace("\r\n", "\n");
    assert_eq!(refusals(&ci), Vec::<&str>::new());
    let (one, two, verdict) = ("checks", "checks-gates", "checks-verdict");
    let (vectors_name, gates_name) = ("    name: vectors\n", "    name: checks (gates)\n");
    let needs = "    needs: [checks, checks-gates]\n";
    let start = "          failed=()\n";
    let documents = "          DOCS_ONLY: ${{ steps.plan.outputs.docs_only }}\n";
    let failed = "sed 's/, $//')\"\n            exit 1\n";
    let passed = "sed 's/, $//')\"\n            exit 0\n";
    let ready = "        if: ${{ !cancelled() && steps.ready.outcome == 'success' }}\n";
    let msrv = format!("        id: msrv\n{ready}");
    let msrv_off = "        id: msrv\n        if: ${{ !startsWith(github.ref, 'refs/tags/') }}\n";
    let wasm32 = format!("        id: wasm32\n{ready}");
    let census = "--test hash_stream --test hkdf_wycheproof --verbose\n";
    // each gate's whole block run as nothing, its name, id and condition kept
    for (id, steps) in [(one, &VECTORS[..]), (two, &GATES[..])] {
        let text = job(&ci, id).expect("the job");
        for step in run_steps(text)
            .iter()
            .filter(|step| steps.contains(&step.as_str()))
        {
            let head = step.split("        run: |\n").next().expect("its head");
            let whole = sharded_check::job_steps(text)
                .into_iter()
                .find(|written| written.starts_with(head))
                .expect("the step as written");
            let block = whole.split_once("        run: |\n").expect("its block").1;
            for nothing in [
                format!("{head}        run: exit 0\n"),
                format!("{head}        run: |\n          exit 0\n{block}"),
            ] {
                assert_eq!(
                    refusals(&planted(&ci, id, &whole, &nothing)),
                    [STEP],
                    "{head}"
                );
            }
        }
    }
    let plants: [(&str, &str, &str, &str, &str); 32] = [
        (
            "the vectors skipped on an event",
            one,
            vectors_name,
            "    name: vectors\n    if: github.event_name != 'merge_group'\n",
            HEAD,
        ),
        (
            "the gates skipped at a tag",
            two,
            gates_name,
            "    name: checks (gates)\n    if: ${{ !startsWith(github.ref, 'refs/tags/') }}\n",
            HEAD,
        ),
        (
            "the gates' failure let through",
            two,
            gates_name,
            "    name: checks (gates)\n    continue-on-error: true\n",
            HEAD,
        ),
        (
            "a name the release notes do not know",
            two,
            gates_name,
            "    name: gates\n",
            HEAD,
        ),
        (
            "the overflow checks off for the job",
            one,
            "      CARGO_INCREMENTAL: \"0\"\n",
            "      CARGO_INCREMENTAL: \"0\"\n      CARGO_PROFILE_TEST_OVERFLOW_CHECKS: \"false\"\n",
            HEAD,
        ),
        (
            "the vectors built for release",
            one,
            census,
            "--test hash_stream --test hkdf_wycheproof --release --verbose\n",
            STEP,
        ),
        (
            "a vector's failure let through",
            one,
            census,
            "--test hash_stream --test hkdf_wycheproof --verbose || :\n",
            STEP,
        ),
        (
            "a command deleted",
            one,
            "          cargo test --features \"full,http\" --test fixtures_replay --locked\n",
            "",
            STEP,
        ),
        (
            "the documents' own checks skipped",
            one,
            "          python3 -B .github/scripts/public_surface.py --check\n",
            "",
            STEP,
        ),
        (
            "the plan says documents alone",
            two,
            "docs_only=false",
            "docs_only=true",
            STEP,
        ),
        (
            "a gate's id changed",
            one,
            "        id: fixtures\n",
            "        id: replay\n",
            STEP,
        ),
        (
            "the wasm32 gate off a pull request",
            two,
            &wasm32,
            "        id: wasm32\n        if: github.event_name != 'pull_request'\n",
            STEP,
        ),
        ("the minimum compiler off a tag", two, &msrv, msrv_off, STEP),
        (
            "the minimum compiler's failure let through",
            two,
            "        id: msrv\n",
            "        id: msrv\n        continue-on-error: true\n",
            STEP,
        ),
        (
            "a build of the minimum compiler dropped",
            two,
            "cargo \"+$msrv\" check --lib --all-features",
            "true",
            STEP,
        ),
        (
            "the secrets scan off a change of documents",
            two,
            " || steps.plan.outputs.docs_only == 'true')",
            ")",
            STEP,
        ),
        (
            "the vectors' last step ends at once",
            one,
            start,
            "          exit 0\n          failed=()\n",
            LAST,
        ),
        (
            "the gates' last step ends at once",
            two,
            start,
            "          exit 0\n          failed=()\n",
            LAST,
        ),
        (
            "every change's vectors read as documents alone",
            one,
            documents,
            "          DOCS_ONLY: true\n",
            LAST,
        ),
        (
            "every change's gates read as documents alone",
            two,
            documents,
            "          DOCS_ONLY: true\n",
            LAST,
        ),
        (
            "the vectors' row dropped",
            one,
            "            ${{ steps.vectors.outcome }} vectors\n",
            "",
            LAST,
        ),
        (
            "a gate's row dropped",
            two,
            "            ${{ steps.msrv.outcome }} msrv\n",
            "",
            LAST,
        ),
        (
            "a skipped scan read as passed",
            two,
            " && [ \"$gate\" != secrets ]",
            "",
            LAST,
        ),
        (
            "the vectors' failure an `exit 0`",
            one,
            failed,
            passed,
            LAST,
        ),
        ("the gates' failure an `exit 0`", two, failed, passed, LAST),
        (
            "a cache of the vectors' own",
            one,
            "          shared-key: test-suite-all-features\n",
            "          shared-key: vectors\n",
            CACHE,
        ),
        (
            "the verdict needs one job alone",
            verdict,
            needs,
            "    needs: [checks-gates]\n",
            GATE,
        ),
        (
            "the verdict skipped on a red job",
            verdict,
            "    if: always()\n",
            "",
            GATE,
        ),
        (
            "the verdict reads one job alone",
            verdict,
            " || [ \"$GATES\" != success ]",
            "",
            GATE,
        ),
        (
            "a skipped job read as green",
            verdict,
            "[ \"$VECTORS\" != success ]",
            "[ \"$VECTORS\" = failure ]",
            GATE,
        ),
        (
            "the verdict's failure an `exit 0`",
            verdict,
            "            exit 1\n",
            "            exit 0\n",
            GATE,
        ),
        (
            "the verdict's failure let through",
            verdict,
            needs,
            "    needs: [checks, checks-gates]\n    continue-on-error: true\n",
            GATE,
        ),
    ];
    for (what, id, from, to, refusal) in plants {
        let errors = refusals(&planted(&ci, id, from, to));
        assert_eq!(errors, [refusal], "{what}");
    }
    let suite = planted(&ci, "test", "      CARGO_PROFILE_TEST_DEBUG: \"0\"\n", "");
    assert_eq!(refusals(&suite), [CACHE], "the Test Suite's settings moved");
    let gone = planted(&ci, two, "  checks-gates:\n", "  gates:\n");
    assert_eq!(refusals(&gone), [NO_JOB], "the gates' job gone");
    for id in [one, two] {
        for (what, planted) in planted_after_the_steps(&ci, id) {
            assert_eq!(refusals(&planted), [HEAD], "{what}");
        }
    }
}
