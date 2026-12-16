"""The guards of a speed change (#1344): the plan of the fuzz targets a diff reaches, the inputs
read from the tree's ci.yml and nightly.yml, and the verdict over the guards' cells, a red guard
planted in each place it can be."""

import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

sys.path.insert(0, os.path.dirname(__file__))

import speed_guards  # noqa: E402

ROOT = speed_guards.ROOT
CI = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
NIGHTLY = (ROOT / ".github" / "workflows" / "nightly.yml").read_text(encoding="utf-8")
A = "a" * 40
B = "b" * 40


def chosen(paths: list[str]) -> dict[str, list[str]]:
    targets = speed_guards.fuzz_settings(NIGHTLY)["targets"]
    return speed_guards.select_targets(paths, targets, ROOT)


PIN_FILES = (".github/workflows/ci.yml", "tests/sibling/PIN", "tests/sibling/column.json")


def a_tree(folder: str, edits: dict[str, tuple[str, str]] | None = None) -> str:
    """A's tree for the plan: this tree's pin files copied under `folder`, each edit a
    replacement (`old`, `new`) made once in the file it names."""
    for rel in PIN_FILES:
        target = Path(folder) / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        text = (ROOT / rel).read_text(encoding="utf-8")
        if edits and rel in edits:
            old, new = edits[rel]
            assert old in text, (rel, old)
            text = text.replace(old, new, 1)
        target.write_text(text, encoding="utf-8")
    return folder


def run_plan(paths: str, base_tree: str | None = None) -> tuple[dict, dict]:
    """`plan` over `paths` with B this tree and A `base_tree` (this tree's pins when none): the
    printed outputs and plan.json."""
    with tempfile.TemporaryDirectory() as out, tempfile.TemporaryDirectory() as same:
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            code = speed_guards.main(
                ["plan", "--base", A, "--head", B, "--output", out, "--paths", paths,
                 "--base-tree", base_tree or a_tree(same)]
            )
        assert code == 0
        outputs = dict(line.split("=", 1) for line in stdout.getvalue().splitlines())
        return outputs, json.loads((Path(out) / "plan.json").read_text(encoding="utf-8"))


class TheFuzzTargetsADiffReaches(unittest.TestCase):
    def test_a_document_a_test_or_a_workflow_reaches_no_target(self) -> None:
        paths = [
            "docs/SPEED-LOOP.md",
            "src/totp/CLAUDE.md",
            "tests/canonical_varint.rs",
            "benches/script_spend.rs",
            ".github/workflows/ci.yml",
        ]
        self.assertEqual(chosen(paths), {})

    def test_a_module_file_reaches_the_targets_that_name_its_module(self) -> None:
        reached = chosen(["src/totp/core.rs"])
        self.assertIn("fuzz_totp_validate", reached)
        self.assertNotIn("fuzz_base58", reached)
        self.assertNotIn("fuzz_beef_parser", reached)
        self.assertEqual(reached["fuzz_totp_validate"], ["src/totp/core.rs"])

    def test_a_module_reaches_the_targets_of_the_modules_standing_on_it(self) -> None:
        # transaction stands on script: a target naming transaction alone is reached by script
        reached = chosen(["src/script/spend/step.rs"])
        for target in ("fuzz_script_spend", "fuzz_transaction_parser", "fuzz_beef_parser", "fuzz_verify_input"):
            self.assertIn(target, reached)
        self.assertNotIn("fuzz_totp_validate", reached)
        self.assertNotIn("fuzz_base58", reached)

    def test_a_target_reached_through_the_closure_alone_is_chosen(self) -> None:
        # fuzz_cursor_resume and fuzz_beef_async_reader name `transaction::` and never
        # `script::`: a file of script reaches them only through transaction = ["script", ...]
        fuzz_dir = ROOT / "fuzz" / "fuzz_targets"
        for target in ("fuzz_cursor_resume", "fuzz_beef_async_reader"):
            text = "".join((ROOT / rel).read_text(encoding="utf-8") for rel in speed_guards.target_files(target, fuzz_dir))
            self.assertIn("transaction::", text, target)
            self.assertNotIn("script::", text, target)
        reached = chosen(["src/script/spend/step.rs"])
        for target in ("fuzz_cursor_resume", "fuzz_beef_async_reader"):
            self.assertEqual(reached.get(target), ["src/script/spend/step.rs"], target)
        # and a file of block, which no target of the transaction parser names, reaches it
        self.assertIn("fuzz_transaction_parser", chosen(["src/block/header.rs"]))

    def test_a_crate_root_file_or_a_manifest_reaches_every_target(self) -> None:
        every = speed_guards.fuzz_settings(NIGHTLY)["targets"]
        for path in ("src/lib.rs", "src/error.rs", "src/util/time.rs", "Cargo.toml", "build.rs", "fuzz/Cargo.toml"):
            self.assertEqual(sorted(chosen([path])), sorted(every), path)

    def test_a_targets_own_files_and_corpus_reach_it_alone(self) -> None:
        self.assertEqual(sorted(chosen(["fuzz/fuzz_targets/fuzz_base58.rs"])), ["fuzz_base58"])
        self.assertEqual(sorted(chosen(["fuzz/corpus/fuzz_bip39/0001"])), ["fuzz_bip39"])
        self.assertEqual(
            sorted(chosen(["fuzz/fuzz_targets/support/identity_law.rs"])),
            ["fuzz_beef_parser", "fuzz_transaction_parser"],
        )
        self.assertEqual(
            sorted(chosen(["fuzz/fuzz_targets/spend/mod.rs"])),
            ["fuzz_script_spend", "fuzz_script_spend_default"],
        )
        self.assertEqual(
            sorted(chosen(["fuzz/fuzz_targets/support/mod.rs"])),
            ["fuzz_http_json_responses", "fuzz_wire_decoders", "fuzz_wire_protocol"],
        )

    def test_the_nightlys_settings_are_read_for_each_target(self) -> None:
        settings = speed_guards.fuzz_settings(NIGHTLY)
        self.assertEqual(settings["include"]["fuzz_script_spend_default"], {"sanitizer": "none"})
        self.assertEqual(settings["include"]["fuzz_script_read_in_place"], {"features": "a8", "sanitizer": "none"})
        self.assertRegex(settings["toolchain"], r"^nightly-\d{4}-\d{2}-\d{2}$")
        self.assertRegex(settings["cargo_fuzz"], r"^\d+\.\d+\.\d+$")
        # every target the fuzz crate builds is in the nightly's list
        built = sorted(p.stem for p in (ROOT / "fuzz" / "fuzz_targets").glob("fuzz_*.rs"))
        self.assertEqual(sorted(settings["targets"]), built)

    def test_a_nightly_without_its_fuzz_job_or_its_toolchain_is_refused(self) -> None:
        with self.assertRaises(SystemExit):
            speed_guards.fuzz_settings(NIGHTLY.replace("\n  fuzz:\n", "\n  fuzzing:\n"))
        with self.assertRaises(SystemExit):
            speed_guards.fuzz_settings(NIGHTLY.replace("  FUZZ_TOOLCHAIN: ", "  FUZZ_CHAIN: "))

    def test_an_include_naming_no_listed_target_is_refused(self) -> None:
        planted = NIGHTLY.replace("- target: fuzz_script_spend_default", "- target: fuzz_no_such_target", 1)
        self.assertNotEqual(planted, NIGHTLY)
        with self.assertRaises(SystemExit):
            speed_guards.fuzz_settings(planted)

    def test_the_plan_writes_the_matrix_and_its_count(self) -> None:
        outputs, plan = run_plan("src/totp/core.rs,README.md")
        matrix = json.loads(outputs["fuzz_matrix"])
        self.assertEqual([e["target"] for e in matrix["include"]], ["fuzz_totp_validate"])
        self.assertEqual(outputs["fuzz_count"], "1")
        self.assertEqual(plan["base"], A)
        self.assertEqual(plan["paths"], ["src/totp/core.rs", "README.md"])
        self.assertEqual(plan["pins_differ"], {"conformance": [], "node-oracle": []})

    def test_the_plans_sanitizer_and_features_are_the_nightlys(self) -> None:
        outputs, plan = run_plan("fuzz/fuzz_targets/fuzz_script_read_in_place.rs")
        entry = plan["fuzz"][0]
        self.assertEqual((entry["target"], entry["sanitizer"], entry["features"]), ("fuzz_script_read_in_place", "none", "a8"))
        self.assertEqual(json.loads(outputs["fuzz_matrix"])["include"], [{"target": "fuzz_script_read_in_place", "sanitizer": "none", "features": "a8"}])
        # a target the nightly names in no include: its defaults
        _, plan = run_plan("fuzz/fuzz_targets/fuzz_base58.rs")
        entry = plan["fuzz"][0]
        self.assertEqual((entry["target"], entry["sanitizer"], entry["features"]), ("fuzz_base58", "address", "shipped"))
        _, plan = run_plan("fuzz/fuzz_targets/fuzz_script_spend_default.rs")
        self.assertEqual((plan["fuzz"][0]["sanitizer"], plan["fuzz"][0]["features"]), ("none", "shipped"))

    def test_the_paths_that_reach_a_target_are_listed_five_at_most(self) -> None:
        _, plan = run_plan("src/lib.rs,src/error.rs,fuzz/fuzz_targets/fuzz_base58.rs")
        entry = next(e for e in plan["fuzz"] if e["target"] == "fuzz_base58")
        self.assertEqual(entry["reached_by"], ["src/lib.rs", "src/error.rs", "fuzz/fuzz_targets/fuzz_base58.rs"])
        many = ",".join(f"src/util/f{i}.rs" for i in range(7))
        _, plan = run_plan(many)
        self.assertEqual(plan["fuzz"][0]["reached_by"], [f"src/util/f{i}.rs" for i in range(5)])

    def test_an_empty_diff_plans_no_target(self) -> None:
        outputs, _ = run_plan("")
        self.assertEqual(outputs["fuzz_count"], "0")
        self.assertEqual(outputs["fuzz_matrix"], '{"include":[]}')

    def test_a_commit_that_is_no_full_id_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as out, redirect_stderr(io.StringIO()):
            self.assertEqual(
                speed_guards.main(["plan", "--base", "main", "--head", B, "--output", out, "--paths", "", "--base-tree", out]), 2
            )

    def test_a_rename_counts_both_names(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            def git(*args: str) -> str:
                return subprocess.run(
                    ["git", "-C", folder, "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false", *args],
                    check=True, capture_output=True, text=True,
                ).stdout.strip()
            git("init", "-q")
            (Path(folder) / "old.rs").write_text("fn a() {}\n" * 20, encoding="utf-8")
            git("add", "-A")
            git("commit", "-q", "-m", "a")
            older = git("rev-parse", "HEAD")
            shutil.move(str(Path(folder) / "old.rs"), str(Path(folder) / "new.rs"))
            git("add", "-A")
            git("commit", "-q", "-m", "b")
            newer = git("rev-parse", "HEAD")
            self.assertEqual(speed_guards.changed_paths(older, newer, Path(folder)), ["new.rs", "old.rs"])


class TheCorpusReplaysReach(unittest.TestCase):
    """`reach`, read by ci.yml's `fuzz corpus replay`: the plan's selection, with no pins."""

    def run_reach(self, paths: str) -> tuple[dict, dict]:
        with tempfile.TemporaryDirectory() as out:
            stdout = io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(io.StringIO()):
                code = speed_guards.main(["reach", "--base", A, "--head", B, "--output", f"{out}/reach.json", "--paths", paths])
            self.assertEqual(code, 0)
            outputs = dict(line.split("=", 1) for line in stdout.getvalue().splitlines())
            return outputs, json.loads((Path(out) / "reach.json").read_text(encoding="utf-8"))

    def test_reach_selects_as_the_plan_selects(self) -> None:
        for paths in ("src/totp/core.rs,README.md", "fuzz/fuzz_targets/fuzz_script_read_in_place.rs", "src/lib.rs", ""):
            outputs, reach = self.run_reach(paths)
            plan_outputs, plan = run_plan(paths)
            self.assertEqual(reach["fuzz"], plan["fuzz"], paths)
            self.assertEqual(outputs["fuzz_count"], plan_outputs["fuzz_count"], paths)
            self.assertEqual(outputs["fuzz_toolchain"], plan_outputs["fuzz_toolchain"])
            self.assertEqual(outputs["cargo_fuzz"], plan_outputs["cargo_fuzz"])

    def test_a_change_reaching_no_target_counts_zero(self) -> None:
        outputs, reach = self.run_reach("docs/RULES.md,tests/arch_ci_lines.rs,.github/workflows/ci.yml")
        self.assertEqual(outputs["fuzz_count"], "0")
        self.assertEqual(reach["fuzz"], [])

    def test_a_fee_model_change_reaches_the_broadcast_answers_target(self) -> None:
        _, reach = self.run_reach("src/transaction/fee_models/sats_per_kb.rs")
        self.assertIn("fuzz_broadcast_answers", [e["target"] for e in reach["fuzz"]])

    def test_a_commit_that_is_no_full_id_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as out, redirect_stderr(io.StringIO()):
            self.assertEqual(speed_guards.main(["reach", "--base", "HEAD", "--head", B, "--output", f"{out}/r.json", "--paths", ""]), 2)

    def test_every_selects_each_target_the_nightly_fuzzes(self) -> None:
        settings = speed_guards.fuzz_settings(NIGHTLY)
        with tempfile.TemporaryDirectory() as out:
            stdout = io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(io.StringIO()):
                code = speed_guards.main(["reach", "--base", A, "--head", B, "--output", f"{out}/reach.json", "--paths", "", "--every"])
            self.assertEqual(code, 0)
            outputs = dict(line.split("=", 1) for line in stdout.getvalue().splitlines())
            reach = json.loads((Path(out) / "reach.json").read_text(encoding="utf-8"))
        self.assertEqual([e["target"] for e in reach["fuzz"]], settings["targets"])
        self.assertEqual(outputs["fuzz_count"], str(len(settings["targets"])))
        self.assertGreater(len(settings["targets"]), 1)


class TheReplaysShards(unittest.TestCase):
    """`reach --shard k --shards n`, read by each shard of ci.yml's `fuzz corpus replay`: the
    shards' lists together are the list of `reach` alone, each target in one shard, and a set of
    one sanitizer and one feature set in one shard whole."""

    SETTINGS = speed_guards.fuzz_settings(NIGHTLY)

    def run_reach(self, paths: str, *extra: str) -> tuple[int, dict, dict]:
        with tempfile.TemporaryDirectory() as out:
            stdout = io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(io.StringIO()):
                code = speed_guards.main(["reach", "--base", A, "--head", B, "--output", f"{out}/reach.json", "--paths", paths, *extra])
            if code != 0:
                return code, {}, {}
            outputs = dict(line.split("=", 1) for line in stdout.getvalue().splitlines())
            return code, outputs, json.loads((Path(out) / "reach.json").read_text(encoding="utf-8"))

    def test_every_set_has_one_shard_and_the_largest_has_shard_one_alone(self) -> None:
        sets = {speed_guards.target_set(self.SETTINGS, t) for t in self.SETTINGS["targets"]}
        self.assertGreater(len(sets), 3)
        for shards in range(1, 8):
            shard_of = speed_guards.fuzz_shards(self.SETTINGS, shards)
            self.assertEqual(set(shard_of), sets, shards)
            self.assertTrue(all(1 <= k <= shards for k in shard_of.values()), shards)
            # no shard of the run is left idle while a set waits behind another
            self.assertEqual(set(shard_of.values()), set(range(1, min(shards, len(sets)) + 1)), shards)
            if shards > 1:
                self.assertEqual([s for s, k in shard_of.items() if k == 1], [("address", "shipped")], shards)
        with self.assertRaises(ValueError):
            speed_guards.fuzz_shards(self.SETTINGS, 0)

    def test_the_shards_together_replay_what_reach_alone_replays(self) -> None:
        # every target, a few targets, none: the lists and their order equal, no target twice
        for paths in ("src/lib.rs", "src/totp/core.rs,src/script/spend/step.rs", "docs/RULES.md,tests/arch_ci_lines.rs", ""):
            for every in ((), ("--every",)):
                _, whole_out, whole = self.run_reach(paths, *every)
                for shards in (1, 2, 3, 5):
                    parts: list[list[dict]] = []
                    for shard in range(1, shards + 1):
                        code, out, reach = self.run_reach(paths, *every, "--shard", str(shard), "--shards", str(shards))
                        self.assertEqual(code, 0)
                        self.assertEqual(out["fuzz_reached"], whole_out["fuzz_count"], (paths, shard))
                        self.assertEqual(out["fuzz_count"], str(len(reach["fuzz"])))
                        self.assertEqual((reach["shard"], reach["shards"], reach["reached"]), (shard, shards, len(whole["fuzz"])))
                        sets = {(e["sanitizer"], e["features"]) for e in reach["fuzz"]}
                        for other in parts:
                            self.assertFalse(sets & {(e["sanitizer"], e["features"]) for e in other}, (paths, shard))
                        parts.append(reach["fuzz"])
                    joined = sorted((e for part in parts for e in part), key=lambda e: e["target"])
                    self.assertEqual(joined, sorted(whole["fuzz"], key=lambda e: e["target"]), (paths, every, shards))

    def test_a_shard_outside_the_count_or_alone_is_refused(self) -> None:
        for extra in (("--shard", "0", "--shards", "3"), ("--shard", "4", "--shards", "3"), ("--shard", "1"), ("--shards", "3"), ("--shard", "1", "--shards", "0")):
            code, _, _ = self.run_reach("src/lib.rs", *extra)
            self.assertEqual(code, 2, extra)


def gate_step(ci: str) -> str:
    """The `run:` text of the one context's step, `Every shard passed` of `fuzz-corpus`."""
    job = ci.split("\n  fuzz-corpus:\n", 1)[1]
    body = job.split("      - name: Every shard passed\n", 1)[1].split("        run: |\n", 1)[1]
    lines = []
    for line in body.splitlines():
        if line.strip() and not line.startswith("          "):
            break
        lines.append(line[10:])
    return "\n".join(lines) + "\n"


class TheOneContextReadsEveryShard(unittest.TestCase):
    """ci.yml's `fuzz corpus replay`: green on the shards' `success` alone."""

    def gate(self, result: str) -> int:
        if shutil.which("bash") is None:
            self.skipTest("no bash")
        with tempfile.TemporaryDirectory() as temp:
            script = Path(temp) / "gate.sh"
            script.write_text(gate_step(CI), encoding="utf-8")
            done = subprocess.run(["bash", "--noprofile", "--norc", "-e", str(script)], env=dict(os.environ, SHARDS=result),
                                  capture_output=True, text=True, check=False)
            return done.returncode

    def test_a_shard_not_green_fails_the_context(self) -> None:
        self.assertEqual(self.gate("success"), 0)
        for result in ("failure", "cancelled", "skipped", ""):
            self.assertEqual(self.gate(result), 1, result)


def replay_step(ci: str) -> str:
    """The `run:` text of ci.yml's step that replays each reached target's corpus."""
    rest = ci.split("      - name: Replay the corpus of each reached target\n", 1)[1]
    body = rest.split("        run: |\n", 1)[1]
    lines = []
    for line in body.splitlines():
        if line.strip() and not line.startswith("          "):
            break
        lines.append(line[10:])
    return "\n".join(lines) + "\n"


class TheReplayRunsEveryReachedTarget(unittest.TestCase):
    """ci.yml's replay step, run by bash with a `cargo` that reads its whole input: every
    reached target is built and run, none skipped because a command ate the list."""

    TARGETS = ["fuzz_a", "fuzz_b", "fuzz_c"]

    def replay(self, step: str, fail: str = "") -> tuple[int, list[str], str]:
        if shutil.which("bash") is None:
            self.skipTest("no bash")
        with tempfile.TemporaryDirectory() as temp:
            tools = Path(temp) / "tools" / "bin"
            tools.mkdir(parents=True)
            log = Path(temp) / "calls"
            cargo = tools / "cargo"
            # a reader: it takes every byte of its input, as a tool that asks a question would
            cargo.write_text(
                "#!/usr/bin/env bash\ncat > /dev/null\n"
                f"echo \"$2 ${{@: -1}} $*\" >> {log}\n"
                f"case \"$*\" in *\" run \"*{fail or 'none'}*) exit 1;; esac\n",
                encoding="utf-8",
            )
            cargo.chmod(0o755)
            reach = Path(temp) / "reach.json"
            reach.write_text(json.dumps({"fuzz": [{"target": t, "sanitizer": "address", "features": "shipped"} for t in self.TARGETS]}), encoding="utf-8")
            script = Path(temp) / "step.sh"
            script.write_text(step, encoding="utf-8")
            work = Path(temp) / "work"
            work.mkdir()
            env = dict(os.environ, RUNNER_TEMP=temp, REACH=str(reach))
            done = subprocess.run(["bash", "--noprofile", "--norc", "-e", str(script)], cwd=work, env=env,
                                  capture_output=True, text=True, check=False)
            calls = log.read_text(encoding="utf-8").splitlines() if log.exists() else []
            return done.returncode, calls, done.stdout + done.stderr

    def runs_of(self, calls: list[str]) -> list[str]:
        return [t for t in self.TARGETS if any(c.startswith("run ") and f" {t} " in c for c in calls)]

    def test_a_reading_command_skips_no_target(self) -> None:
        code, calls, out = self.replay(replay_step(CI))
        self.assertEqual(code, 0, out)
        self.assertEqual(self.runs_of(calls), self.TARGETS, out)
        self.assertIn("replayed: 3 of 3 reached targets", out)

    def test_a_red_target_fails_the_step_and_the_rest_still_run(self) -> None:
        code, calls, out = self.replay(replay_step(CI), fail="fuzz_a")
        self.assertEqual(code, 1, out)
        self.assertEqual(self.runs_of(calls), self.TARGETS, out)
        self.assertIn("the checked-in corpus failed on: fuzz_a", out)

    def test_the_list_on_the_commands_input_loses_targets_and_is_refused(self) -> None:
        # the planted fault: the list handed on standard input, which the first command eats
        planted = replay_step(CI).replace(" <&3", "").replace("done 3<<<", "done <<<").replace(" < /dev/null", "")
        self.assertNotEqual(planted, replay_step(CI))
        code, calls, out = self.replay(planted)
        self.assertEqual(self.runs_of(calls), ["fuzz_a"], out)
        self.assertEqual(code, 1, out)
        self.assertIn("1 of 3 reached targets were replayed", out)

    def test_an_exit_status_swallowed_is_refused(self) -> None:
        # the planted fault: the step's verdict on a red target made green
        step = replay_step(CI)
        planted = step.replace('echo "::error::the checked-in corpus failed on: ${red[*]}"\n  exit 1', 'echo "::error::the checked-in corpus failed on: ${red[*]}"\n  exit 0')
        self.assertNotEqual(planted, step)
        code, _, out = self.replay(planted, fail="fuzz_b")
        self.assertEqual(code, 0, out)
        self.assertEqual(replay_step_refusals(planted), ["the step does not fail when a target is red"])
        self.assertEqual(replay_step_refusals(step), [])


def replay_step_refusals(step: str) -> list[str]:
    """What the replay step must keep for its verdict: a red target and a short count fail it."""
    errors = []
    if 'if [ "${#red[@]}" -ne 0 ]; then\n  echo "::error::the checked-in corpus failed on: ${red[*]}"\n  exit 1\nfi' not in step:
        errors.append("the step does not fail when a target is red")
    if 'if [ "$replayed" -ne "$reached" ]; then' not in step:
        errors.append("the step does not count the targets it replayed")
    return errors


class TheReplayStepKeepsItsVerdict(unittest.TestCase):
    def test_the_tree_s_step_keeps_its_verdict(self) -> None:
        self.assertEqual(replay_step_refusals(replay_step(CI)), [])


class ThePins(unittest.TestCase):
    """B is never judged against a pin B itself moves: each guard run on both commits is red
    when its pins differ between A and B, naming them."""

    def test_equal_pins_differ_in_nothing(self) -> None:
        _, plan = run_plan("src/totp/core.rs")
        self.assertEqual(plan["pins"]["base"], plan["pins"]["head"])
        self.assertEqual(plan["pins_differ"], {"conformance": [], "node-oracle": []})
        self.assertRegex(plan["pins"]["head"]["node-oracle"]["tests/sibling/PIN"], r"^[0-9a-f]{40}$")

    def test_each_pin_moved_by_b_is_named(self) -> None:
        ts = speed_guards.checkout_ref(CI, "bsv-blockchain/ts-stack")
        node = speed_guards.checkout_ref(CI, "bitcoin-sv/bitcoin-sv")
        pin = (ROOT / "tests" / "sibling" / "PIN").read_text(encoding="utf-8").strip()
        cases = [
            ({".github/workflows/ci.yml": (ts, "0" * 40)}, "conformance", ["ts-stack corpus"]),
            ({".github/workflows/ci.yml": (node, "0" * 40)}, "conformance", ["node fixtures commit"]),
            ({".github/workflows/ci.yml": ("            /src/policy/policy.h\n", "")}, "conformance", ["node fixture list"]),
            ({".github/workflows/ci.yml": ("--test conformance_scripts --test script_vectors_tests", "--test script_vectors_tests")}, "conformance", ["vectors step"]),
            ({"tests/sibling/PIN": (pin, "0" * 40)}, "node-oracle", ["tests/sibling/PIN"]),
            ({"tests/sibling/column.json": ("{", "{ ")}, "node-oracle", ["tests/sibling/column.json"]),
        ]
        for edits, guard, names in cases:
            with tempfile.TemporaryDirectory() as folder:
                _, plan = run_plan("src/totp/core.rs", a_tree(folder, edits))
            other = "node-oracle" if guard == "conformance" else "conformance"
            self.assertEqual((plan["pins_differ"][guard], plan["pins_differ"][other]), (names, []), edits)

    def test_a_changed_vector_or_census_file_moves_the_conformance_pins(self) -> None:
        _, plan = run_plan("tests/vectors/sighash.json,tests/conformance_scripts.rs,tests/arch_speed_guards_1344.rs")
        self.assertEqual(plan["pins_differ"]["conformance"], ["tests/vectors/sighash.json", "tests/conformance_scripts.rs"])
        self.assertEqual(plan["pins_differ"]["node-oracle"], [])

    def test_a_changed_test_file_the_vectors_step_runs_moves_the_conformance_pins(self) -> None:
        _, plan = run_plan("tests/script_vectors_tests.rs,tests/canonical_varint.rs,tests/arch_speed_guards_1344.rs")
        self.assertEqual(plan["pins_differ"]["conformance"], ["tests/script_vectors_tests.rs", "tests/canonical_varint.rs"])
        self.assertEqual(plan["pins_differ"]["node-oracle"], [])

    def test_a_test_file_only_one_commits_vectors_step_runs_moves_the_conformance_pins(self) -> None:
        edits = {".github/workflows/ci.yml": ("--test canonical_varint ", "")}
        with tempfile.TemporaryDirectory() as folder:
            _, plan = run_plan("tests/canonical_varint.rs", a_tree(folder, edits))
        self.assertEqual(plan["pins_differ"]["conformance"], ["vectors step", "tests/canonical_varint.rs"])

    def test_the_test_files_a_vectors_step_runs_are_read_from_it(self) -> None:
        tests = speed_guards.pinned_tests(CI)
        self.assertIn("tests/script_vectors_tests.rs", tests)
        self.assertIn("tests/conformance_scripts.rs", tests)
        self.assertEqual(tests, sorted(set(tests)))
        self.assertEqual(speed_guards.pinned_tests("jobs: {}\n"), [])

    def test_a_pin_a_tree_cannot_give_differs(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            a_tree(folder)
            os.remove(Path(folder) / "tests" / "sibling" / "column.json")
            _, plan = run_plan("", folder)
        self.assertEqual(plan["pins"]["base"]["node-oracle"]["tests/sibling/column.json"], "absent")
        self.assertEqual(plan["pins_differ"]["node-oracle"], ["tests/sibling/column.json"])

    def test_the_pins_command_prints_the_commits_and_the_fixture_list(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "ci.yml"
            path.write_text(CI, encoding="utf-8")
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                self.assertEqual(speed_guards.main(["pins", "--ci", str(path)]), 0)
        lines = stdout.getvalue().splitlines()
        self.assertEqual(lines[0], "ts_stack=" + speed_guards.checkout_ref(CI, "bsv-blockchain/ts-stack"))
        self.assertEqual(lines[2], "node_fixtures<<SPEED_GUARDS_FIXTURES")
        self.assertEqual(lines[3:-1], speed_guards.fixture_paths(CI))
        self.assertIn("/src/test/data/script_tests.json", lines[3:-1])
        self.assertEqual(lines[-1], "SPEED_GUARDS_FIXTURES")


class TheTreesOwnCi(unittest.TestCase):
    def test_the_pins_are_the_commits_ci_checks_out(self) -> None:
        self.assertRegex(speed_guards.checkout_ref(CI, "bsv-blockchain/ts-stack"), r"^[0-9a-f]{40}$")
        self.assertRegex(speed_guards.checkout_ref(CI, "bitcoin-sv/bitcoin-sv"), r"^[0-9a-f]{40}$")
        with self.assertRaises(SystemExit):
            speed_guards.checkout_ref(CI, "bsv-blockchain/no-such-repository")

    def test_the_vectors_step_is_read_whole(self) -> None:
        script = speed_guards.vectors_step(CI)
        self.assertIn('test -f "$BSV_CONFORMANCE_DIR/META.json"', script)
        self.assertIn("--test conformance_scripts", script)
        self.assertIn("--test conformance_node_words_1059", script)
        # the block ends at the step's end: no key of the next step is in it
        self.assertNotIn("- name:", script)
        self.assertNotIn("BSV_FIXTURES_RECORD", script)

    def test_a_ci_with_no_vectors_step_or_two_is_refused(self) -> None:
        with self.assertRaises(SystemExit):
            speed_guards.vectors_step(CI.replace("cargo test", "cargo check"))
        with self.assertRaises(SystemExit):
            speed_guards.vectors_step(CI.replace("- name: vectors\n", "- name: vector\n"))
        twice = CI.replace("      - name: fixtures\n", "      - name: vectors\n", 1)
        with self.assertRaises(SystemExit):
            speed_guards.vectors_step(twice)


def plan(targets: list[str]) -> dict:
    return {
        "base": A,
        "head": B,
        "paths": [],
        "fuzz": [{"target": t, "sanitizer": "address", "features": "shipped", "reached_by": ["src/lib.rs"]} for t in targets],
        "pins_differ": {"conformance": [], "node-oracle": []},
    }


def green_cells(targets: list[str]) -> list[dict]:
    cells = []
    for guard in speed_guards.BOTH_SIDES:
        for side, sha in (("base", A), ("head", B)):
            cells.append({"guard": guard, "side": side, "sha": sha, "outcome": "success"})
    for target in targets:
        cells.append({"guard": "fuzz", "side": "head", "sha": B, "outcome": "success", "target": target})
    cells.append({"guard": "mutation-probe", "side": "head", "sha": B, "outcome": "success", "run": "1", "url": "u"})
    return cells


def run_verdict(the_plan: dict, cells: list, rows: str = "") -> tuple[int, dict, str]:
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        (root / "cells").mkdir()
        for i, cell in enumerate(cells):
            (root / "cells" / f"{i}.json").write_text(json.dumps(cell), encoding="utf-8")
        (root / "plan.json").write_text(json.dumps(the_plan), encoding="utf-8")
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            code = speed_guards.main(
                ["verdict", "--cells", str(root / "cells"), "--plan", str(root / "plan.json"),
                 "--rows", rows, "--output", str(root / "guards.json")]
            )
        return code, json.loads((root / "guards.json").read_text(encoding="utf-8")), stdout.getvalue()


class TheVerdict(unittest.TestCase):
    def test_an_unchanged_pair_is_green_with_every_guard_in_guards_json(self) -> None:
        code, result, out = run_verdict(plan(["fuzz_base58"]), green_cells(["fuzz_base58"]), "Hash/sha256; Hash/ripemd160")
        self.assertEqual(code, 0)
        self.assertEqual(result["verdict"], "pass")
        self.assertEqual([g["guard"] for g in result["guards"]], list(speed_guards.GUARDS))
        self.assertTrue(all(g["verdict"] == "pass" for g in result["guards"]))
        self.assertEqual(result["rows"], ["Hash/sha256", "Hash/ripemd160"])
        self.assertNotIn("::error::", out)

    def test_a_pair_reaching_no_fuzz_target_keeps_the_fuzz_guard_green_and_listed(self) -> None:
        code, result, _ = run_verdict(plan([]), green_cells([]))
        self.assertEqual(code, 0)
        fuzz = result["guards"][2]
        self.assertEqual((fuzz["guard"], fuzz["verdict"], fuzz["targets"]), ("fuzz", "pass", []))
        self.assertEqual(fuzz["reason"], "the diff reaches no fuzz target")

    def test_a_changed_conformance_verdict_on_b_is_red_and_names_that_guard(self) -> None:
        cells = green_cells([])
        for cell in cells:
            if cell["guard"] == "conformance" and cell["side"] == "head":
                cell["outcome"] = "failure"
        code, result, out = run_verdict(plan([]), cells)
        self.assertEqual(code, 1)
        self.assertEqual(result["red"], ["conformance"])
        self.assertEqual(result["verdict"], "fail")
        self.assertIn("::error::the guard conformance is red: on B (" + B + "): failure", out)
        self.assertEqual(result["guards"][0]["base"], "success")

    def test_each_guard_red_on_b_is_named(self) -> None:
        for guard in speed_guards.GUARDS:
            cells = green_cells(["fuzz_base58"])
            for cell in cells:
                if cell["guard"] == guard and cell["side"] == "head":
                    cell["outcome"] = "failure"
            code, result, out = run_verdict(plan(["fuzz_base58"]), cells)
            self.assertEqual((code, result["red"]), (1, [guard]), guard)
            self.assertIn(f"::error::the guard {guard} is red", out)

    def test_a_missing_cell_is_red(self) -> None:
        for guard in speed_guards.GUARDS:
            cells = [c for c in green_cells(["fuzz_base58"]) if not (c["guard"] == guard and c["side"] == "head")]
            code, result, _ = run_verdict(plan(["fuzz_base58"]), cells)
            self.assertEqual((code, result["red"]), (1, [guard]), guard)

    def test_a_fuzz_target_the_plan_names_with_no_cell_is_red(self) -> None:
        cells = green_cells(["fuzz_base58"])
        code, result, _ = run_verdict(plan(["fuzz_base58", "fuzz_bip39"]), cells)
        self.assertEqual((code, result["red"]), (1, ["fuzz"]))
        self.assertEqual(result["guards"][2]["reason"], "fuzz_bip39: missing")

    def test_a_red_a_alone_is_written_and_the_verdict_is_bs(self) -> None:
        cells = green_cells([])
        for cell in cells:
            if cell["guard"] == "node-oracle" and cell["side"] == "base":
                cell["outcome"] = "failure"
        code, result, _ = run_verdict(plan([]), cells)
        self.assertEqual(code, 0)
        self.assertEqual((result["guards"][1]["base"], result["guards"][1]["verdict"]), ("failure", "pass"))

    def test_the_probes_run_is_carried(self) -> None:
        _, result, _ = run_verdict(plan([]), green_cells([]))
        self.assertEqual((result["guards"][3]["run"], result["guards"][3]["url"]), ("1", "u"))

    def test_the_probes_guard_says_what_it_reads_and_no_clean_pass(self) -> None:
        _, result, out = run_verdict(plan([]), green_cells([]))
        reads = result["guards"][3]["reads"]
        self.assertIn("evidence whole", reads)
        # A probe of a diff is red on a mutant its confirmations left alive, so a green
        # guard reads that none was; it is still no clean pass of the tree.
        self.assertIn("no mutant of the diff left alive", reads)
        self.assertIn("no clean mutation pass of the tree", reads)
        self.assertIn("mutation-probe: pass; it reads: " + reads, out)

    def test_a_pair_whose_b_moves_a_pin_is_red_naming_it(self) -> None:
        for guard, moved in (("conformance", ["ts-stack corpus"]), ("node-oracle", ["tests/sibling/PIN", "tests/sibling/column.json"])):
            the_plan = plan([])
            the_plan["pins_differ"][guard] = moved
            code, result, out = run_verdict(the_plan, green_cells([]))
            self.assertEqual((code, result["verdict"], result["red"]), (1, "fail", [guard]), guard)
            entry = next(g for g in result["guards"] if g["guard"] == guard)
            self.assertEqual(entry["reason"], "the pins differ between A and B: " + ", ".join(moved))
            self.assertIn(f"::error::the guard {guard} is red: the pins differ between A and B: ", out)

    def test_the_rows_are_split_at_semicolons_an_id_holding_spaces_and_commas(self) -> None:
        _, result, _ = run_verdict(plan([]), green_cells([]),
                                   "Encoding/from_hex (1KB); compute_sighash (5 inputs, 5 outputs);; a\nb ")
        self.assertEqual(result["rows"], ["Encoding/from_hex (1KB)", "compute_sighash (5 inputs, 5 outputs)", "a", "b"])

    def test_a_file_in_the_cells_that_is_no_guards_cell_is_passed_over(self) -> None:
        # written ahead of the guards' cells, so every lookup meets them
        cells = [[1, 2], {"note": "x"}, {"guard": "bench", "side": "head", "outcome": "failure"}] + green_cells([])
        code, result, _ = run_verdict(plan([]), cells)
        self.assertEqual((code, result["verdict"]), (0, "pass"))


class TheCell(unittest.TestCase):
    def test_a_cell_is_written_with_its_details(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "c" / "fuzz.json"
            code = speed_guards.main(
                ["cell", "--guard", "fuzz", "--side", "head", "--sha", B, "--outcome", "success",
                 "--detail", "target=fuzz_base58", "--output", str(path)]
            )
            self.assertEqual(code, 0)
            cell = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(cell, {"guard": "fuzz", "side": "head", "sha": B, "outcome": "success", "target": "fuzz_base58"})

    def test_a_guard_of_another_name_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as folder, redirect_stderr(io.StringIO()):
            code = speed_guards.main(
                ["cell", "--guard", "bench", "--side", "head", "--sha", B, "--outcome", "success",
                 "--output", str(Path(folder) / "c.json")]
            )
            self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
