"""The tests of `tools/gates/gates.py`, hermetic: a stub workflow, a stub table and a stub plan
script in a scratch git repository; no network, no cargo, nothing of the checkout read but the
real table for the reader's agreement with `tomllib`. Run by
`python3 -B -m unittest discover -s tools/gates -p 'test_gates.py'`.
"""

import contextlib
import io
import os
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gates  # noqa: E402

PLAN = textwrap.dedent("""\
    import os, sys
    keys = os.environ.get("STUB_PLAN", "lib=false build=true docs_only=false").split()
    if os.environ.get("STUB_PLAN_FAIL"):
        print("the plan refused")
        sys.exit(1)
    with open(os.environ["GITHUB_OUTPUT"], "a") as out:
        out.write("".join(k + "\\n" for k in keys))
    print("planned: " + " ".join(sys.argv[1:]))
""")

CI = textwrap.dedent("""\
    name: CI

    env:
      RUSTFLAGS: -Dwarnings

    jobs:
      test:
        name: Test Suite
        runs-on: ubuntu-latest
        env:
          FROM_JOB: job-value
        steps:
          - uses: actions/checkout@v7
          - name: Plan
            id: plan
            shell: bash
            env:
              GH_TOKEN: ${{ github.token }}
            run: |
              python3 -B stub_plan.py --range HEAD^1..HEAD --output "$RUNNER_TEMP/a.json"
              python3 -B -c 'print("a check")'
              gh api "repos/$REPOSITORY/pulls/$PR"
          - name: Good
            run: |
              echo "the job's value: $FROM_JOB and the step's: $FROM_STEP"
              test "$FROM_STEP" = step-value
            env:
              FROM_STEP: step-value
          - name: Unit
            if: steps.plan.outputs.lib == 'true'
            run: echo unit
          - name: Inline
            run: test "${{ steps.plan.outputs.build }}" = true && test -d "${{ runner.temp }}"
          - name: Unknown
            run: echo "${{ github.event.pull_request.number }}"
      lint:
        name: lint
        runs-on: ubuntu-latest
        steps:
          - name: Bad
            if: ${{ !cancelled() && steps.ready.outcome == 'success' }}
            run: |
              echo one
              exit 3
          - name: Lines
            run: |
              curl https://example.invalid/tool.tar.gz
              mapfile -t names < <(printf 'a\\nb\\n')
              test "${#names[@]}" = 2
              echo "$RUNNER_TEMP" > "$RUNNER_TEMP/seen"
          - name: Needs
            run: echo "$NEEDED"
          - name: Expression
            env:
              WHAT: ${{ github.event.pull_request.number }}
            run: echo "$WHAT"
          - name: Cargo
            run: cargo --version
    """)

TABLE = textwrap.dedent("""\
    # a stub table
    line = "main"
    stable = "0.0.0"

    [[gate]]
    name = "plan"
    job = "test"
    step = "Plan"
    cargo = false
    source = "table"
    run = '''
    python3 -B stub_plan.py $GATES_PLAN_RANGE --runs "$GATES_PLAN_RUNS"
    '''

    [[gate]]
    name = "checks"
    job = "test"
    step = "Plan"
    cargo = false
    source = "lines"
    match = ["python3 -B "]
    drop = ["python3 -B stub_plan.py "]

    [[gate]]
    name = "good"
    job = "test"
    step = "Good"
    cargo = false
    source = "ci"

    [[gate]]
    name = "unit"
    job = "test"
    step = "Unit"
    cargo = false
    source = "ci"

    [[gate]]
    name = "inline"
    job = "test"
    step = "Inline"
    cargo = false
    source = "ci"

    [[gate]]
    name = "unknown"
    job = "test"
    step = "Unknown"
    cargo = false
    source = "ci"

    [[gate]]
    name = "bad"
    job = "lint"
    step = "Bad"
    cargo = false
    source = "ci"

    [[gate]]
    name = "lines"
    job = "lint"
    step = "Lines"
    cargo = false
    source = "ci"
    drop = ["curl "]

    [[gate]]
    name = "needs"
    job = "lint"
    step = "Needs"
    cargo = false
    source = "ci"
    needs = ["env GATES_TEST_NEEDED_NOT_SET"]

    [[gate]]
    name = "expression"
    job = "lint"
    step = "Expression"
    cargo = false
    source = "ci"

    [[gate]]
    name = "cargo"
    job = "lint"
    step = "Cargo"
    cargo = true
    source = "ci"

    [[not-local]]
    job = "test"
    step = "Nothing"
    reason = "a stub"
    """)


def git(repo, *args):
    return subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True, text=True).stdout


class Scratch(unittest.TestCase):
    """A scratch repository holding the stub workflow and plan, its line `origin/main`."""

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        base = Path(self.dir.name)
        self.repo = base / "repo"
        self.home = base / "home"
        (self.repo / ".github" / "workflows").mkdir(parents=True)
        (self.repo / ".github" / "workflows" / "ci.yml").write_text(CI)
        (self.repo / "stub_plan.py").write_text(PLAN)
        self.table = base / "gates.toml"
        self.table.write_text(TABLE)
        git(self.repo, "init", "-q")
        git(self.repo, "add", ".")
        git(self.repo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "one")
        git(self.repo, "update-ref", "refs/remotes/origin/main", "HEAD")
        self.env = dict(os.environ)
        os.environ["BSV_RS_GATES_HOME"] = str(self.home)
        os.environ.pop("CARGO_TARGET_DIR", None)
        os.environ.pop("STUB_PLAN", None)
        os.environ.pop("STUB_PLAN_FAIL", None)

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self.env)
        self.dir.cleanup()

    def run_tool(self, *args):
        out = io.StringIO()
        code = gates.main(["--root", str(self.repo), "--table", str(self.table), *args], out)
        return code, out.getvalue().splitlines()


class TheTable(unittest.TestCase):
    def test_the_reader_agrees_with_tomllib_on_the_real_table(self):
        try:
            import tomllib  # type: ignore[import-not-found]
        except ImportError:
            self.skipTest("no tomllib before Python 3.11")
        text = (Path(gates.HERE) / "gates.toml").read_text()
        self.assertEqual(gates.parse_table(text), tomllib.loads(text))

    def test_the_reader_agrees_with_tomllib_on_the_stub(self):
        try:
            import tomllib  # type: ignore[import-not-found]
        except ImportError:
            self.skipTest("no tomllib before Python 3.11")
        self.assertEqual(gates.parse_table(TABLE), tomllib.loads(TABLE))

    def test_a_key_written_twice_is_refused(self):
        with self.assertRaises(ValueError):
            gates.parse_table('[[gate]]\nname = "a"\nname = "b"\n')

    def test_a_line_the_reader_cannot_read_is_refused(self):
        with self.assertRaises(ValueError):
            gates.parse_table("[[gate]]\nname = 3\n")


class TheWorkflow(unittest.TestCase):
    def test_steps_env_and_blocks_are_read(self):
        workflow = gates.parse_workflow(CI)
        self.assertEqual(workflow["env"], {"RUSTFLAGS": "-Dwarnings"})
        self.assertEqual(workflow["jobs"]["test"]["env"], {"FROM_JOB": "job-value"})
        good = gates.find_step(workflow, "test", "Good")
        self.assertEqual(good["env"], {"FROM_STEP": "step-value"})
        self.assertIn('test "$FROM_STEP" = step-value', good["run"])
        self.assertEqual(gates.find_step(workflow, "test", "Unit")["run"], "echo unit")
        self.assertIsNone(gates.find_step(workflow, "test", "Nothing"))

    def test_the_toolchain_is_the_jobs_last_before_the_step(self):
        text = textwrap.dedent("""\
            jobs:
              lint:
                steps:
                  - name: Old
                    uses: dtolnay/rust-toolchain@abc
                    with:
                      toolchain: "1.95.0"
                  - name: First
                    run: true
                  - name: New
                    uses: dtolnay/rust-toolchain@abc
                    with:
                      toolchain: stable
                  - name: Second
                    run: true
            """)
        workflow = gates.parse_workflow(text)
        self.assertEqual(gates.job_toolchain(workflow, "lint", "First", "9.9.9"), "1.95.0")
        self.assertEqual(gates.job_toolchain(workflow, "lint", "Second", "9.9.9"), "9.9.9")


    def test_a_toolchain_a_line_selects_is_named_beside_the_jobs(self):
        env = {"PROBE_TOOLCHAIN": "1.100.1"}
        self.assertEqual(gates.named_toolchains(["cargo build", "echo"], env), set())
        self.assertEqual(gates.named_toolchains(["cargo +1.95.0 run"], env), {"1.95.0"})
        line = 'RUSTUP_TOOLCHAIN="$PROBE_TOOLCHAIN" python3 -B probe.py combined'
        self.assertEqual(gates.named_toolchains([line], env), {"1.100.1"})
        self.assertEqual(gates.named_toolchains(["RUSTUP_TOOLCHAIN=${PROBE_TOOLCHAIN} cargo b"],
                                                env), {"1.100.1"})
        self.assertEqual(gates.named_toolchains(["RUSTUP_TOOLCHAIN=1.99.0 cargo build"], env),
                         {"1.99.0"})
        with self.assertRaises(gates.Refusal):
            gates.named_toolchains([line], {})
        read = "msrv=$(sed -n 's/^rust-version = \"\\([0-9.]*\\)\"$/\\1/p' Cargo.toml)"
        build = 'cargo "+$msrv" check --lib'
        manifest = '[package]\nrust-version = "1.88"\n'
        self.assertEqual(gates.named_toolchains([read, build], {}, manifest), {"1.88"})
        with self.assertRaises(gates.Refusal):
            gates.named_toolchains([read, build], {}, "[package]\n")
        with self.assertRaises(gates.Refusal):
            gates.named_toolchains(["msrv=1.89", build], {}, manifest)

class Conditions(unittest.TestCase):
    def test_the_forms_ci_writes(self):
        out = {"lib": "true", "whole": "false", "reached": "3", "docs_only": "false"}
        self.assertTrue(gates.evaluate("steps.plan.outputs.lib == 'true'", out))
        self.assertFalse(gates.evaluate("steps.plan.outputs.whole == 'true'", out))
        self.assertTrue(gates.evaluate(
            "steps.plan.outputs.whole != 'true' && steps.plan.outputs.reached != '0'", out))
        self.assertTrue(gates.evaluate(
            "${{ !cancelled() && steps.ready.outcome == 'success' }}", out))
        self.assertFalse(gates.evaluate(
            "${{ !cancelled() && steps.ready.outcome == 'success' }}", {"docs_only": "true"}))
        self.assertTrue(gates.evaluate(
            "${{ !cancelled() && (steps.ready.outcome == 'success' || "
            "steps.plan.outputs.docs_only == 'true') }}", {"docs_only": "true"}))
        self.assertTrue(gates.evaluate(
            "github.event_name == 'pull_request' && steps.plan.outputs.lib == 'true'", out))

    def test_an_unknown_reference_holds(self):
        self.assertTrue(gates.evaluate("matrix.os == 'windows-latest'", {}))
        self.assertTrue(gates.evaluate("", {}))


class Running(Scratch):
    def test_each_gate_prints_one_line_and_a_failure_fails(self):
        code, lines = self.run_tool()
        self.assertEqual(code, 1)
        self.assertEqual(lines[0], "plan ok")
        self.assertIn("checks ok", lines)
        self.assertIn("good ok", lines)
        self.assertIn("lines ok", lines)
        self.assertFalse(any(line.startswith("unit") for line in lines), lines)
        bad = [line for line in lines if line.startswith("bad ")]
        self.assertEqual(len(bad), 1)
        self.assertTrue(bad[0].startswith("bad FAILED "), bad)
        log = Path(bad[0].split(" ", 2)[2])
        self.assertTrue(log.is_file())
        self.assertIn("one", log.read_text())
        self.assertTrue(str(log).startswith(str(self.home)))
        self.assertIn("needs not run: GATES_TEST_NEEDED_NOT_SET is not set", " ".join(lines))
        self.assertTrue(any(line.startswith("expression not run: an expression this tool does "
                                            "not read") for line in lines), lines)
        self.assertTrue(any(line.startswith("cargo not run: ") for line in lines), lines)

    def test_an_expression_in_a_block_is_expanded_as_the_runner_expands_it(self):
        code, lines = self.run_tool("--only", "inline")
        self.assertEqual((code, lines), (0, ["inline ok"]))
        code, lines = self.run_tool("--only", "unknown")
        self.assertEqual(code, 3)
        self.assertTrue(lines[0].startswith("unknown not run: an expression this tool does not "
                                            "read: ${{ github.event.pull_request.number }}"), lines)

    def test_the_plan_selects_by_the_steps_condition(self):
        os.environ["STUB_PLAN"] = "lib=true build=true docs_only=false"
        _code, lines = self.run_tool()
        self.assertIn("unit ok", lines)
        os.environ["STUB_PLAN"] = "lib=false build=true docs_only=true"
        _code, lines = self.run_tool()
        self.assertFalse(any(line.startswith("bad") for line in lines), lines)

    def test_the_plan_reads_the_working_tree_against_the_line(self):
        self.run_tool("--only", "plan")
        log = sorted((self.home / "logs").iterdir())[-1] / "plan.log"
        base = subprocess.run(["git", "rev-parse", "HEAD"], cwd=self.repo, capture_output=True,
                              text=True, check=True).stdout.strip()
        self.assertIn(f"planned: --range {base} --runs", log.read_text())
        self.run_tool("--all", "--quiet")
        log = sorted((self.home / "logs").iterdir())[-1] / "plan.log"
        self.assertIn("planned: --whole everything", log.read_text())

    def test_a_failed_plan_stops_the_run(self):
        os.environ["STUB_PLAN_FAIL"] = "1"
        code, lines = self.run_tool()
        self.assertEqual(code, 1)
        self.assertEqual(len(lines), 1)
        self.assertTrue(lines[0].startswith("plan FAILED "), lines)

    def test_quiet_prints_only_what_did_not_pass(self):
        code, lines = self.run_tool("--quiet")
        self.assertEqual(code, 1)
        self.assertTrue(lines)
        self.assertFalse(any(line.endswith(" ok") for line in lines), lines)

    def test_quiet_prints_nothing_when_every_gate_passes(self):
        code, lines = self.run_tool("--only", "good", "--quiet")
        self.assertEqual((code, lines), (0, []))

    def test_only_runs_the_one_gate(self):
        code, lines = self.run_tool("--only", "good")
        self.assertEqual((code, lines), (0, ["good ok"]))
        code, _lines = self.run_tool("--only", "bad")
        self.assertEqual(code, 1)
        self.assertEqual(self.run_tool("--only", "none-such")[0], 2)

    def test_a_gate_not_run_is_its_own_status(self):
        code, lines = self.run_tool("--only", "needs")
        self.assertEqual(code, 3)
        self.assertTrue(lines[0].startswith("needs not run: "))

    def corpus_gate(self, files, pin_of=None, commit=False):
        """The `needs` gate asking for the corpus, a corpus of `files` beside the repository
        named by the variable (with `commit`, a git checkout of it), and a pin file: of the
        corpus's own tree under `pin_of` "tree", else of other ids. Returns the folder, its tree
        id and its commit (or None)."""
        self.table.write_text(TABLE.replace('needs = ["env GATES_TEST_NEEDED_NOT_SET"]',
                                            'needs = ["corpus"]'))
        work = Path(self.dir.name) / "ts-stack"
        corpus = work / "conformance"
        corpus.mkdir(parents=True, exist_ok=True)
        for name, text in files.items():
            (corpus / name).parent.mkdir(parents=True, exist_ok=True)
            (corpus / name).write_text(text)
        head = None
        if commit:
            git(work, "init", "-q")
            git(work, "add", ".")
            git(work, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "one")
            head = git(work, "rev-parse", "HEAD").strip()
        tree = gates.git_tree_id(corpus)
        pinned = {"commit": "c" * 40, "tree": "d" * 40}
        if pin_of == "tree":
            pinned["tree"] = tree
        (self.repo / "tests").mkdir(exist_ok=True)
        (self.repo / "tests" / "conformance_corpus.pin").write_text(
            f"# a note\ncommit {pinned['commit']}\ntree {pinned['tree']}\n")
        os.environ["BSV_CONFORMANCE_DIR"] = str(corpus)
        return corpus, tree, head

    CORPUS = {"META.json": "{}\n", "vectors/a.json": "[1]\n", "vectors.txt": "after\n"}

    def test_a_corpus_copy_of_another_tree_is_refused_in_one_line_naming_both(self):
        corpus, tree, _head = self.corpus_gate(self.CORPUS)
        code, lines = self.run_tool("--only", "needs")
        self.assertEqual(code, 3)
        self.assertEqual(lines, [
            f"needs not run: the conformance corpus at {corpus.resolve()} is no git checkout and "
            f"its tree is {tree}; CI pins ts-stack {'c' * 40}, whose conformance tree is "
            f"{'d' * 40}: point BSV_CONFORMANCE_DIR at a copy of that commit"])

    def test_a_corpus_checkout_of_another_tree_is_refused_naming_both_commits_and_trees(self):
        corpus, tree, head = self.corpus_gate(self.CORPUS, commit=True)
        code, lines = self.run_tool("--only", "needs")
        self.assertEqual(code, 3)
        self.assertEqual(lines, [
            f"needs not run: the conformance corpus at {corpus.resolve()} is ts-stack {head}, "
            f"whose conformance tree is {tree}; CI pins ts-stack {'c' * 40}, whose conformance "
            f"tree is {'d' * 40}: check that commit out, or point BSV_CONFORMANCE_DIR at a copy "
            f"of it"])

    def test_a_later_commit_with_the_same_corpus_is_taken_and_an_edit_in_place_refused(self):
        corpus, _tree, _head = self.corpus_gate(self.CORPUS, pin_of="tree", commit=True)
        work = corpus.parent
        (work / "elsewhere.txt").write_text("outside the corpus\n")
        git(work, "add", ".")
        git(work, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "two")
        _code, lines = self.run_tool("--only", "needs")
        self.assertFalse(lines[0].startswith("needs not run"), lines)
        for edit in ("vectors/a.json", "vectors/added.json"):
            with self.subTest(edit=edit):
                (corpus / edit).write_text("[2]\n")
                code, lines = self.run_tool("--only", "needs")
                self.assertEqual(code, 3)
                self.assertTrue(lines[0].startswith("needs not run: "), lines)
                self.assertIn("changed or added in place", lines[0])
                self.assertIn(edit, lines[0])
                git(work, "checkout", "--", ".")
                git(work, "clean", "-q", "-f", "--", ".")

    def test_a_relative_corpus_path_is_read_from_the_repository(self):
        corpus, tree, _head = self.corpus_gate(self.CORPUS)
        os.environ["BSV_CONFORMANCE_DIR"] = os.path.relpath(corpus, self.repo)
        code, lines = self.run_tool("--only", "needs")
        self.assertEqual(code, 3)
        self.assertIn(f"at {corpus.resolve()} is no git checkout and its tree is {tree}", lines[0])

    def test_the_pinned_corpus_and_no_corpus_are_taken(self):
        for commit in (False, True):
            with self.subTest(commit=commit):
                self.corpus_gate(self.CORPUS, pin_of="tree", commit=commit)
                _code, lines = self.run_tool("--only", "needs")
                self.assertFalse(lines[0].startswith("needs not run"), lines)
                shutil.rmtree(Path(self.dir.name) / "ts-stack")
        self.corpus_gate({})
        _code, lines = self.run_tool("--only", "needs")
        self.assertFalse(lines[0].startswith("needs not run"), lines)

    def test_the_tree_id_is_gits_own(self):
        files = dict(self.CORPUS)
        files["run.sh"] = "#!/bin/sh\n"
        corpus, tree, _head = self.corpus_gate(files)
        (corpus / "run.sh").chmod(0o755)
        (corpus / "empty").mkdir()
        work = corpus.parent
        git(work, "init", "-q")
        git(work, "add", ".")
        whole = git(work, "write-tree").strip()
        self.assertEqual(gates.git_tree_id(corpus), git(work, "rev-parse", f"{whole}:conformance").strip())
        self.assertNotEqual(gates.git_tree_id(corpus), tree)

    def test_the_real_gates_that_read_the_corpus_ask_for_it(self):
        real = gates.parse_table((Path(gates.HERE) / "gates.toml").read_text())["gate"]
        asking = sorted(g["name"] for g in real if "corpus" in g.get("needs", []))
        self.assertEqual(asking, ["integration", "integration-reached", "vectors"])

    def test_fast_runs_every_gate_without_cargo(self):
        _code, lines = self.run_tool("--fast")
        self.assertFalse(any(line.startswith("cargo") for line in lines), lines)
        self.assertIn("good ok", lines)

    def test_fast_runs_a_cargo_gate_that_builds_nothing(self):
        self.table.write_text(TABLE.replace('step = "Cargo"\ncargo = true\n',
                                            'step = "Cargo"\ncargo = true\nfast = true\n', 1))
        _code, lines = self.run_tool("--fast")
        self.assertTrue(any(line.startswith("cargo ") for line in lines), lines)

    def test_a_run_takes_the_gates_that_build_nothing_before_the_rest(self):
        table = [{"name": "slow", "cargo": True}, {"name": "quick", "cargo": False},
                 {"name": "later", "cargo": True}, {"name": "fmt", "cargo": True, "fast": True}]
        self.assertEqual([g["name"] for g in gates.run_order(table)],
                         ["quick", "fmt", "slow", "later"])
        real = gates.parse_table((Path(gates.HERE) / "gates.toml").read_text())["gate"]
        names = [g["name"] for g in gates.run_order(real)]
        self.assertLess(names.index("rustfmt"), names.index("unit-tests"))

    def test_a_toolchain_absent_is_named_and_nothing_installed(self):
        _code, lines = self.run_tool("--only", "cargo")
        self.assertEqual(len(lines), 1)
        self.assertRegex(lines[0], r"^cargo not run: (the toolchain 0\.0\.0 is not "
                                   r"installed|rustup is not on PATH)")

    def test_list_names_each_gate_its_step_and_its_cargo(self):
        code, lines = self.run_tool("--list")
        self.assertEqual(code, 0)
        self.assertIn("good\tci.yml test / Good\tno cargo", lines)
        self.assertIn("cargo\tci.yml lint / Cargo\tcargo", lines)
        self.assertEqual(len(lines), 11)

    def test_nothing_is_written_inside_the_checkout(self):
        self.run_tool("--all")
        status = subprocess.run(["git", "status", "--porcelain", "--ignored"], cwd=self.repo,
                                capture_output=True, text=True, check=True).stdout
        self.assertEqual(status, "")
        self.assertTrue((self.home / "runner-temp" / "seen").is_file())

    def test_a_home_inside_the_checkout_is_refused(self):
        os.environ["BSV_RS_GATES_HOME"] = str(self.repo / "cache")
        self.assertEqual(self.run_tool()[0], 2)
        os.environ["BSV_RS_GATES_HOME"] = str(self.home)
        os.environ["CARGO_TARGET_DIR"] = str(self.repo / "target")
        self.assertEqual(self.run_tool()[0], 2)
        self.assertFalse((self.repo / "target").exists())

    def test_no_line_is_refused(self):
        git(self.repo, "update-ref", "-d", "refs/remotes/origin/main")
        self.assertEqual(self.run_tool()[0], 2)


class JudgeClass(Scratch):
    def setUp(self):
        super().setUp()
        scripts = self.repo / ".github" / "scripts"
        scripts.mkdir(parents=True)
        (scripts / "sibling_judge.py").write_text(
            "def class_of(path):\n"
            "    if path.startswith('judge/'):\n        return 'J'\n"
            "    if path.endswith('.md'):\n        return 'N'\n"
            "    return 'C'\n")
        git(self.repo, "add", ".")
        git(self.repo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "two")
        git(self.repo, "update-ref", "refs/remotes/origin/main", "HEAD")
        self.base = subprocess.run(["git", "rev-parse", "HEAD"], cwd=self.repo,
                                   capture_output=True, text=True, check=True).stdout.strip()

    def judge(self):
        with contextlib.redirect_stdout(io.StringIO()):
            return gates.main(["judge-class", "--base", self.base, "--root", str(self.repo)])

    def test_the_crate_with_words_passes(self):
        (self.repo / "lib.rs").write_text("")
        (self.repo / "notes.md").write_text("")
        self.assertEqual(self.judge(), 0)

    def test_the_crate_beside_the_judge_is_refused(self):
        (self.repo / "lib.rs").write_text("")
        (self.repo / "judge").mkdir()
        (self.repo / "judge" / "x.py").write_text("")
        self.assertEqual(self.judge(), 1)

    def test_a_path_with_a_space_is_read_whole(self):
        (self.repo / "judge").mkdir()
        (self.repo / "judge" / "x.py").write_text("")
        (self.repo / "notes one.md").write_text("")
        self.assertEqual(self.judge(), 0)
        (self.repo / "notes one.md").unlink()
        (self.repo / "words two.md").write_text("")
        git(self.repo, "add", "words two.md")
        git(self.repo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "words")
        (self.repo / "words two.md").write_text("changed")
        self.assertEqual(self.judge(), 0)

    def test_a_tracked_change_is_read_too(self):
        (self.repo / "stub_plan.py").write_text("changed")
        (self.repo / "judge").mkdir()
        (self.repo / "judge" / "x.py").write_text("")
        self.assertEqual(self.judge(), 1)


MORE_CI = CI + textwrap.indent(textwrap.dedent("""\
    - name: Stops
      run: |
        false
        echo after
    - name: Pipe
      shell: bash
      run: |
        false | true
    - name: Plain pipe
      run: |
        false | true
    - name: Prepared
      run: test "$PREPARED" = yes
    - name: Tool
      run: |
        "$RUNNER_TEMP/bin/stubtool" --version
    - name: Toolchain
      run: test "$RUSTUP_TOOLCHAIN" = 0.0.0
    - name: Minimum
      run: |
        msrv=$(sed -n 's/^rust-version = "\\([0-9][0-9.]*\\)"$/\\1/p' Cargo.toml)
        test "$msrv" = 1.88
        : cargo "+$msrv" check --lib
    """), "      ")

MORE_TABLE = TABLE + textwrap.dedent("""\

    [[gate]]
    name = "stops"
    job = "lint"
    step = "Stops"
    cargo = false
    source = "ci"

    [[gate]]
    name = "pipe"
    job = "lint"
    step = "Pipe"
    cargo = false
    source = "ci"

    [[gate]]
    name = "plain-pipe"
    job = "lint"
    step = "Plain pipe"
    cargo = false
    source = "ci"

    [[gate]]
    name = "prepared"
    job = "lint"
    step = "Prepared"
    cargo = false
    source = "ci"
    prepare = ["export PREPARED=yes"]

    [[gate]]
    name = "tool-absent"
    job = "lint"
    step = "Tool"
    cargo = false
    source = "ci"
    needs = ["tool no-such-binary-of-the-gates-tests 1.0 no-such-binary-of-the-gates-tests --version"]

    [[gate]]
    name = "tool-older"
    job = "lint"
    step = "Tool"
    cargo = false
    source = "ci"
    needs = ["tool stubtool 9.9.9 stubtool --version"]

    [[gate]]
    name = "tool"
    job = "lint"
    step = "Tool"
    cargo = false
    source = "ci"
    needs = ["tool stubtool 1.2.3 stubtool --version"]

    [[gate]]
    name = "target-absent"
    job = "lint"
    step = "Tool"
    cargo = false
    source = "ci"
    needs = ["target no-such-triple"]

    [[gate]]
    name = "need-unread"
    job = "lint"
    step = "Tool"
    cargo = false
    source = "ci"
    needs = ["download stubtool"]

    [[gate]]
    name = "toolchain"
    job = "lint"
    step = "Toolchain"
    cargo = true
    source = "ci"

    [[gate]]
    name = "minimum"
    job = "lint"
    step = "Minimum"
    cargo = true
    source = "ci"
    needs = ["target wasm32-unknown-unknown"]

    [[gate]]
    name = "gone"
    job = "lint"
    step = "Gone"
    cargo = false
    source = "ci"

    [[gate]]
    name = "elsewhere"
    workflow = "other.yml"
    job = "judge"
    step = "a step of another workflow"
    cargo = false
    source = "table"
    run = '''
    true
    '''

    [[gate]]
    name = "tool-unnamed"
    job = "lint"
    step = "Tool"
    cargo = false
    source = "ci"
    needs = ["tool stubtool {env:GATES_TEST_VERSION_NOT_SET} stubtool --version"]

    [[gate]]
    name = "requirements-gone"
    job = "lint"
    step = "Tool"
    cargo = false
    source = "ci"
    needs = ["venv gone no-such-requirements-of-the-gates-tests.txt"]

    [[left-to-ci]]
    check = "elsewhere-check"
    reason = "a stub check no gate runs"

    [[gate]]
    name = "overridden"
    job = "lint"
    step = "Expression"
    cargo = false
    source = "ci"
    env = ["WHAT=named", "BASE={base}", "BODY={body}"]
    """)


class MoreRunning(Scratch):
    """The stub workflow and table with a step and a gate for each rule below."""

    def setUp(self):
        super().setUp()
        (self.repo / ".github" / "workflows" / "ci.yml").write_text(MORE_CI)
        self.table.write_text(MORE_TABLE)
        git(self.repo, "add", ".")
        git(self.repo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "more")
        git(self.repo, "update-ref", "refs/remotes/origin/main", "HEAD")
        self.base = subprocess.run(["git", "rev-parse", "HEAD"], cwd=self.repo,
                                   capture_output=True, text=True, check=True).stdout.strip()
        self.bin = Path(self.dir.name) / "bin"
        self.bin.mkdir()
        for name, body in (
                ("stubtool", 'echo "stubtool 1.2.3"\n'),
                ("rustup", 'case "$1" in\n'
                           '  run) [ "$2" = "$STUB_ABSENT" ] && exit 1\n'
                           '       echo "rustc ${STUB_RUSTC:-$2} (a stub)" ;;\n'
                           '  target) [ "$5" = "$STUB_NO_WASM" ] || echo wasm32-unknown-unknown ;;\n'
                           'esac\n')):
            (self.bin / name).write_text("#!/bin/sh\n" + body)
            (self.bin / name).chmod(0o755)
        os.environ["PATH"] = f"{self.bin}{os.pathsep}{os.environ['PATH']}"
        os.environ.pop("WHAT", None)
        os.environ.pop("STUB_RUSTC", None)
        os.environ["STUB_ABSENT"] = os.environ["STUB_NO_WASM"] = "none"

    def runner(self):
        table, workflow = gates.load(self.repo, self.table)
        runner = gates.Runner(self.repo, table, workflow, self.home, True, io.StringIO())
        runner.plan(whole=False)
        return runner, {gate["name"]: gate for gate in table["gate"]}

    def test_a_block_stops_at_its_first_failing_line(self):
        code, lines = self.run_tool("--only", "stops")
        self.assertEqual(code, 1)
        self.assertTrue(lines[0].startswith("stops FAILED "), lines)
        self.assertNotIn("after", Path(lines[0].split(" ", 2)[2]).read_text())

    def test_a_failed_pipe_fails_under_shell_bash_alone(self):
        self.assertEqual(self.run_tool("--only", "pipe")[0], 1)
        self.assertEqual(self.run_tool("--only", "plain-pipe"), (0, ["plain-pipe ok"]))

    def test_a_gates_prepare_lines_run_before_its_block(self):
        self.assertEqual(self.run_tool("--only", "prepared"), (0, ["prepared ok"]))

    def test_a_tool_is_found_at_its_version_or_the_gate_is_not_run(self):
        code, lines = self.run_tool("--only", "tool-absent")
        self.assertEqual(code, 3)
        self.assertIn("is not on PATH", lines[0])
        code, lines = self.run_tool("--only", "tool-older")
        self.assertEqual(code, 3)
        self.assertIn("stubtool on PATH is not version 9.9.9 (stubtool 1.2.3)", lines[0])
        self.assertEqual(self.run_tool("--only", "tool"), (0, ["tool ok"]))

    def test_a_target_absent_and_a_need_unread_are_not_run(self):
        code, lines = self.run_tool("--only", "target-absent")
        self.assertEqual(code, 3)
        self.assertIn("the target no-such-triple is not installed", lines[0])
        code, lines = self.run_tool("--only", "need-unread")
        self.assertEqual(code, 3)
        self.assertIn("a need this tool does not read: download stubtool", lines[0])

    def test_a_gate_of_cargo_runs_under_the_tables_number(self):
        self.assertEqual(self.run_tool("--only", "toolchain"), (0, ["toolchain ok"]))
        os.environ["STUB_RUSTC"] = "1.2.3"
        code, lines = self.run_tool("--only", "toolchain")
        self.assertEqual(code, 3)
        self.assertIn("the toolchain 0.0.0 is not installed", lines[0])

    def test_the_minimum_compiler_absent_or_without_wasm32_is_not_run_and_never_ok(self):
        manifest = self.repo / "Cargo.toml"
        manifest.write_text('[package]\nrust-version = "1.88"\n')
        self.assertEqual(self.run_tool("--only", "minimum"), (0, ["minimum ok"]))
        os.environ["STUB_ABSENT"] = "1.88"
        code, lines = self.run_tool("--only", "minimum")
        self.assertEqual(code, 3)
        self.assertEqual(lines, ["minimum not run: the toolchain 1.88 is not installed "
                                 "(rustup toolchain install 1.88); this tool installs none and "
                                 "changes no default"])
        os.environ["STUB_ABSENT"] = "none"
        os.environ["STUB_NO_WASM"] = "1.88"
        code, lines = self.run_tool("--only", "minimum")
        self.assertEqual(code, 3)
        self.assertEqual(lines, ["minimum not run: the target wasm32-unknown-unknown is not "
                                 "installed for 1.88: rustup target add wasm32-unknown-unknown "
                                 "--toolchain 1.88"])
        manifest.write_text("[package]\n")
        code, lines = self.run_tool("--only", "minimum")
        self.assertEqual(code, 3)
        self.assertEqual(lines, ["minimum not run: Cargo.toml names no rust-version for "
                                 "cargo +$msrv"])

    def test_a_toolchain_a_newer_patch_answers_for_is_installed(self):
        os.environ["STUB_RUSTC"] = "0.0.0"
        self.assertEqual(self.run_tool("--only", "toolchain"), (0, ["toolchain ok"]))
        os.environ["STUB_RUSTC"] = "0.0.01"
        self.assertEqual(self.run_tool("--only", "toolchain")[0], 3)

    def test_a_tool_whose_version_ci_does_not_name_is_not_run(self):
        os.environ.pop("GATES_TEST_VERSION_NOT_SET", None)
        code, lines = self.run_tool("--only", "tool-unnamed")
        self.assertEqual(code, 3)
        self.assertIn("ci.yml names no version for stubtool", lines[0])

    def test_requirements_that_cannot_be_read_are_a_gate_not_run(self):
        code, lines = self.run_tool("--only", "requirements-gone")
        self.assertEqual(code, 3)
        self.assertIn("the requirements of gone cannot be read", lines[0])

    def test_list_names_the_required_checks_left_to_ci(self):
        code, lines = self.run_tool("--list")
        self.assertEqual(code, 0)
        self.assertEqual(lines[-1], "elsewhere-check\trequired check not run here\t"
                                    "a stub check no gate runs")

    def test_a_step_gone_is_not_run_and_another_workflows_gate_reads_no_step(self):
        code, lines = self.run_tool("--only", "gone")
        self.assertEqual(code, 3)
        self.assertIn("ci.yml has no step 'Gone' in the job lint", lines[0])
        self.assertEqual(self.run_tool("--only", "elsewhere"), (0, ["elsewhere ok"]))

    def test_quiet_still_prints_a_failure_and_a_gate_not_run(self):
        code, lines = self.run_tool("--only", "bad", "--quiet")
        self.assertEqual(code, 1)
        self.assertEqual(len(lines), 1)
        self.assertTrue(lines[0].startswith("bad FAILED "), lines)
        code, lines = self.run_tool("--only", "needs", "--quiet")
        self.assertEqual(code, 3)
        self.assertTrue(lines[0].startswith("needs not run: "), lines)

    def test_the_environment_is_the_workflows_the_jobs_and_the_steps(self):
        runner, by_name = self.runner()
        good = by_name["good"]
        env = runner.environment(good, runner.step_of(good))
        self.assertEqual(env["RUSTFLAGS"], "-Dwarnings")
        self.assertEqual(env["FROM_JOB"], "job-value")
        self.assertEqual(env["FROM_STEP"], "step-value")
        self.assertEqual(env["GATES_BASE"], self.base)
        self.assertEqual(env["GITHUB_EVENT_NAME"], "pull_request")
        self.assertEqual(env["CARGO_TARGET_DIR"], str(self.home / "target"))

    def test_a_gates_env_overrides_the_steps_and_names_the_base(self):
        runner, by_name = self.runner()
        over = by_name["overridden"]
        env = runner.environment(over, runner.step_of(over))
        self.assertEqual((env["WHAT"], env["BASE"], env["BODY"]), ("named", self.base, ""))

    def test_a_gates_env_reads_the_body_the_caller_names(self):
        runner, by_name = self.runner()
        runner.body = "## What changes\n\nA body.\n"
        over = by_name["overridden"]
        self.assertEqual(runner.environment(over, runner.step_of(over))["BODY"], runner.body)
        body = Path(self.dir.name) / "body.md"
        body.write_text("a body\n")
        self.assertEqual(self.run_tool("--only", "overridden", "--body", str(body)),
                         (0, ["overridden ok"]))
        self.assertEqual(self.run_tool("--only", "overridden", "--body", str(body) + "-gone")[0], 2)

    def test_a_path_the_caller_names_is_kept_over_an_expression(self):
        os.environ["WHAT"] = "the caller's"
        runner, by_name = self.runner()
        gate = by_name["expression"]
        self.assertEqual(runner.environment(gate, runner.step_of(gate))["WHAT"], "the caller's")

    def test_a_relative_home_or_target_dir_is_refused(self):
        os.environ["CARGO_TARGET_DIR"] = str(Path(self.dir.name) / "target")
        os.environ["BSV_RS_GATES_HOME"] = "cache"
        self.assertEqual(self.run_tool("--only", "good")[0], 2)
        os.environ["BSV_RS_GATES_HOME"] = str(self.home)
        os.environ["CARGO_TARGET_DIR"] = "target"
        self.assertEqual(self.run_tool("--only", "good")[0], 2)

    def test_a_home_inside_the_checkout_is_refused_whatever_the_target_dir(self):
        os.environ["CARGO_TARGET_DIR"] = str(Path(self.dir.name) / "target")
        os.environ["BSV_RS_GATES_HOME"] = str(self.repo / "cache")
        self.assertEqual(self.run_tool("--only", "good")[0], 2)
        self.assertFalse((self.repo / "cache").exists())


class MoreReading(unittest.TestCase):
    def test_a_negation_and_a_condition_cut_short(self):
        self.assertFalse(gates.evaluate("!(steps.plan.outputs.lib == 'true')", {"lib": "true"}))
        self.assertTrue(gates.evaluate("!(steps.plan.outputs.lib == 'true')", {"lib": "false"}))
        self.assertTrue(gates.evaluate("steps.plan.outputs.lib ==", {"lib": "false"}))

    def test_a_gate_of_lines_leaves_out_what_it_drops(self):
        workflow = gates.parse_workflow(CI)
        gate = next(g for g in gates.parse_table(TABLE)["gate"] if g["name"] == "checks")
        self.assertEqual(gates.gate_lines(gate, gates.find_step(workflow, "test", "Plan")),
                         ["python3 -B -c 'print(\"a check\")'"])

    def test_the_matrix_stable_cell_is_the_tables_number(self):
        workflow = gates.parse_workflow(textwrap.dedent("""\
            jobs:
              test:
                steps:
                  - name: Install Rust
                    uses: dtolnay/rust-toolchain@abc
                    with:
                      toolchain: ${{ matrix.rust }}
                  - name: Run
                    run: true
            """))
        self.assertEqual(gates.job_toolchain(workflow, "test", "Run", "9.9.9"), "9.9.9")


class JudgeColumn(JudgeClass):
    def test_the_column_beside_the_judge_is_refused_and_beside_the_crate_passes(self):
        scripts = self.repo / ".github" / "scripts" / "sibling_judge.py"
        scripts.write_text(scripts.read_text().replace(
            "    return 'C'\n", "    if path.startswith('column/'):\n        return 'W'\n    return 'C'\n"))
        git(self.repo, "add", ".")
        git(self.repo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "three")
        self.base = subprocess.run(["git", "rev-parse", "HEAD"], cwd=self.repo,
                                   capture_output=True, text=True, check=True).stdout.strip()
        (self.repo / "column").mkdir()
        (self.repo / "column" / "c.json").write_text("")
        (self.repo / "lib.rs").write_text("")
        self.assertEqual(self.judge(), 0)
        (self.repo / "lib.rs").unlink()
        (self.repo / "judge").mkdir()
        (self.repo / "judge" / "x.py").write_text("")
        self.assertEqual(self.judge(), 1)


if __name__ == "__main__":
    unittest.main()
