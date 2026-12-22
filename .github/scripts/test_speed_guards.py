"""The guards of a speed change (#1344): the plan of the pins, the inputs read from the tree's
ci.yml, the verdict over the guards' cells, a red guard planted in each place it can be, and the
reach rule of the fuzz targets a diff reaches, which ci.yml's corpus replay reads."""

import copy
import io
import json
import os
import re
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from typing import Any
from unittest import mock
from contextlib import redirect_stderr, redirect_stdout

sys.path.insert(0, os.path.dirname(__file__))

import speed_guards  # noqa: E402

ROOT = speed_guards.ROOT
CI = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
NIGHTLY = (ROOT / ".github" / "workflows" / "nightly.yml").read_text(encoding="utf-8")
A = "a" * 40
B = "b" * 40

# `speed_guards.reach_rule` read once a target list on this checkout, which no test writes: the
# rule reads the whole tree (every source file, the module graph, the borrowed files), and the
# reach, plan and shard tests ask it the same question of the same tree 142 times.
# A tree of a test's own (a copy, a planted file) is read afresh each call; each answer is a deep
# copy, so a caller that edits it (a planted read) edits its own.
REACH_RULE = speed_guards.reach_rule
REACH_OF_ROOT: dict[tuple[str, ...], dict[str, Any]] = {}


def reach_rule_read_once(targets: list[str], root: Path) -> dict[str, Any]:
    if Path(root).resolve() != ROOT.resolve():
        return REACH_RULE(targets, root)
    key = tuple(targets)
    if key not in REACH_OF_ROOT:
        REACH_OF_ROOT[key] = REACH_RULE(targets, root)
    return copy.deepcopy(REACH_OF_ROOT[key])


READ_ONCE = mock.patch.object(speed_guards, "reach_rule", reach_rule_read_once)


def setUpModule() -> None:  # noqa: N802 (unittest's name)
    READ_ONCE.start()


def tearDownModule() -> None:  # noqa: N802 (unittest's name)
    READ_ONCE.stop()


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


SETTINGS = speed_guards.fuzz_settings(NIGHTLY)
TARGETS = SETTINGS["targets"]
def run_plan(paths: str, base_tree: str | None = None) -> dict:
    """`plan` over `paths` with B this tree and A `base_tree` (this tree's pins when none):
    plan.json, the plan printing nothing on stdout."""
    with tempfile.TemporaryDirectory() as out, tempfile.TemporaryDirectory() as same:
        stdout = io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(io.StringIO()):
            code = speed_guards.main(
                ["plan", "--base", A, "--head", B, "--output", out, "--paths", paths,
                 "--base-tree", base_tree or a_tree(str(Path(same) / "a"))]
            )
        assert code == 0
        assert stdout.getvalue() == "", stdout.getvalue()
        return json.loads((Path(out) / "plan.json").read_text(encoding="utf-8"))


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
        self.assertEqual(reached["fuzz_totp_validate"], ["src/totp/core.rs"])
        # and, since totp invokes a macro whose body holds the word `impl` (`non_exhaustive_enum`),
        # every target, as totp counts as a module every module can run
        self.assertEqual(sorted(reached), sorted(speed_guards.fuzz_settings(NIGHTLY)["targets"]))

    def test_a_module_reaches_the_targets_of_the_modules_standing_on_it(self) -> None:
        # transaction stands on script: a target naming transaction alone is reached by script
        reached = chosen(["src/script/spend/step.rs"])
        for target in ("fuzz_script_spend", "fuzz_transaction_parser", "fuzz_beef_parser", "fuzz_verify_input"):
            self.assertIn(target, reached)
        # and the one Error every module returns carries script's refusal (a row of the module
        # graph's test), so a target naming totp alone can run script's code too
        self.assertIn("fuzz_totp_validate", reached)
        self.assertIn("fuzz_base58", reached)

    def test_an_upper_module_that_invokes_an_impl_writing_macro_reaches_every_target(self) -> None:
        # overlay invokes macros whose body holds the word `impl` (`assert_no_drop`,
        # `non_exhaustive_enum`): which type an invocation names is not read, so every target
        reached = chosen(["src/overlay/lookup.rs"])
        self.assertEqual(sorted(reached), sorted(speed_guards.fuzz_settings(NIGHTLY)["targets"]))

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

    def test_1520_a_targets_own_file_outside_the_fuzz_folder_reaches_it_alone(self) -> None:
        # the number targets declare their oracle by `#[path]` in `tests/support/`: a change of
        # it, or of the file it declares in turn, replays those three and no other target
        numbers = ["fuzz_number_engine", "fuzz_script_numbers", "fuzz_script_numbers_long"]
        fuzz_dir = ROOT / "fuzz" / "fuzz_targets"
        for path in ("tests/support/number_oracle_514.rs", "tests/support/script_bytes_big_514.rs"):
            holders = [t for t in speed_guards.fuzz_settings(NIGHTLY)["targets"] if path in speed_guards.target_files(t, fuzz_dir)]
            self.assertEqual(holders, numbers, path)
            self.assertEqual(chosen([path]), {t: [path] for t in numbers}, path)
        # a support file no target declares reaches none, and beside the oracle it adds none
        self.assertTrue((ROOT / "tests/support/wallet_call.rs").is_file())
        self.assertEqual(chosen(["tests/support/wallet_call.rs"]), {})
        self.assertEqual(sorted(chosen(["tests/support/wallet_call.rs", "tests/support/number_oracle_514.rs"])), numbers)

    def test_1183_the_seed_generator_reaches_no_target(self) -> None:
        # `fuzz/corpus-gen/` is a package of its own workspace that no target's build reads
        # (`NO_TARGET_UNDER`, the compiler's proof in its comment): a change of it alone, or of
        # its manifest, reaches no fuzz target, and with a library file beside it, only what the
        # library file reaches
        for path in ("fuzz/corpus-gen/src/main.rs", "fuzz/corpus-gen/src/totp.rs", "fuzz/corpus-gen/Cargo.toml"):
            self.assertTrue((ROOT / path).is_file(), path)
            self.assertEqual(chosen([path]), {}, path)
        self.assertEqual(chosen(["fuzz/corpus-gen/src/main.rs", "src/totp/core.rs"]), chosen(["src/totp/core.rs"]))
        # the fuzz crate's own files beside it still reach every target
        every = sorted(speed_guards.fuzz_settings(NIGHTLY)["targets"])
        for path in ("fuzz/Cargo.toml", "fuzz/Cargo.lock", "fuzz/corpus-gen.rs", "fuzz/corpus-generator/x.rs"):
            self.assertEqual(sorted(chosen([path])), every, path)

    def test_1183_a_seed_the_generator_writes_reaches_its_own_target(self) -> None:
        # the seeds stand under `fuzz/corpus/<target>/`: each reaches its own target alone
        for target in ("fuzz_base58", "fuzz_totp_validate"):
            seeds = sorted((ROOT / "fuzz" / "corpus" / target).iterdir())
            self.assertTrue(seeds, target)
            self.assertEqual(sorted(chosen([seeds[0].relative_to(ROOT).as_posix()])), [target])

    def test_1183_a_target_that_includes_a_generator_file_is_still_reached(self) -> None:
        # the folder reaches no target by itself; a target whose own files read a file there
        # (`target_includes`) is reached by that file
        real = speed_guards.reach_rule
        planted = "fuzz/corpus-gen/src/totp.rs"

        def rule(targets: list[str], root: Path) -> dict[str, Any]:
            out = real(targets, root)
            out["reads"]["fuzz_base58"] = [*out["reads"]["fuzz_base58"], planted]
            return out

        with mock.patch.object(speed_guards, "reach_rule", rule):
            self.assertEqual(sorted(chosen([planted])), ["fuzz_base58"])
            self.assertEqual(chosen(["fuzz/corpus-gen/src/main.rs"]), {})

    def test_the_nightlys_settings_are_read_for_each_target(self) -> None:
        settings = speed_guards.fuzz_settings(NIGHTLY)
        self.assertEqual(settings["include"]["fuzz_script_spend_default"], {"sanitizer": "none"})
        self.assertEqual(settings["include"]["fuzz_script_read_in_place"], {"sanitizer": "none"})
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

    def test_the_plan_writes_the_pair_and_its_pins_and_no_fuzz_target(self) -> None:
        plan = run_plan("src/primitives/number/large.rs,README.md")
        self.assertEqual(plan["base"], A)
        self.assertEqual(plan["paths"], ["src/primitives/number/large.rs", "README.md"])
        self.assertEqual(plan["pins_differ"], {"conformance": [], "node-oracle": []})
        self.assertEqual(sorted(plan), ["base", "head", "paths", "pins", "pins_differ"])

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
            (Path(folder) / "wörd list.txt").write_text("a\n", encoding="utf-8")
            git("add", "-A")
            git("commit", "-q", "-m", "c")
            self.assertEqual(speed_guards.changed_paths(newer, git("rev-parse", "HEAD"), Path(folder)), ["wörd list.txt"])


GUARDS_YML = (ROOT / ".github" / "workflows" / "speed-guards.yml").read_text(encoding="utf-8")


# the libFuzzer flags a timed run is given (`tests/arch_speed_guards_1344.rs`'s list)
LIBFUZZER_FLAGS = ("-max_total_time", "-runs=", "-fork=", "-artifact_prefix", "-ignore_crashes")


def guards_fuzz_refusals(workflow: str, guards: tuple[str, ...]) -> list[str]:
    """What makes the guards run a timed fuzz, each named: a guard of that name, a job of it, a
    line that names fuzz (a run or a build of a fuzz target, a plan output naming one, a dispatch
    of the nightly's fuzz alone, `fuzz_only`) or gives a libFuzzer flag (a target's binary run
    directly), each read on the lines that are no comment."""
    refusals = []
    if "fuzz" in guards:
        refusals.append("speed_guards.py: `fuzz` is a guard")
    if re.search(r"^  fuzz[\w-]*:$", workflow, flags=re.MULTILINE):
        refusals.append("speed-guards.yml: a fuzz job")
    code = "\n".join(line for line in workflow.splitlines() if not line.lstrip().startswith("#"))
    # what a line runs, not a list of commands: a target, its path under `fuzz/`, `cargo fuzz`,
    # a plan's fuzz output and the nightly's `fuzz_only` each name fuzz, which no line of code of
    # the guards does; a libFuzzer flag names a target's binary run directly under any path
    if "fuzz" in code.lower():
        refusals.append("speed-guards.yml: a line of code names fuzz")
    for flag in LIBFUZZER_FLAGS:
        if flag in code:
            refusals.append(f"speed-guards.yml: `{flag}`")
    return refusals


class TheGuardsWorkflow(unittest.TestCase):
    def test_the_guards_run_no_timed_fuzz(self) -> None:
        # the timed fuzz judges the line, not the change: it runs on its own (nightly.yml's
        # `fuzz_only`), never as a guard (since 2026-12-19)
        self.assertEqual(guards_fuzz_refusals(GUARDS_YML, speed_guards.GUARDS), [])

    def test_a_fuzz_guard_or_a_timed_fuzz_planted_in_the_guards_is_refused(self) -> None:
        self.assertEqual(guards_fuzz_refusals(GUARDS_YML, (*speed_guards.GUARDS, "fuzz")),
                         ["speed_guards.py: `fuzz` is a guard"])
        job = ("  fuzz:\n    runs-on: ubuntu-latest\n    steps:\n      - run: cargo fuzz run \"$TARGET\" -- "
               "-max_total_time=600\n\n")
        planted = GUARDS_YML.replace("  mutation-probe:\n", job + "  mutation-probe:\n", 1)
        self.assertNotEqual(planted, GUARDS_YML)
        self.assertEqual(guards_fuzz_refusals(planted, speed_guards.GUARDS),
                         ["speed-guards.yml: a fuzz job", "speed-guards.yml: a line of code names fuzz",
                          "speed-guards.yml: `-max_total_time`"])
        dispatched = GUARDS_YML.replace("-f mode=incremental", "-f fuzz_only=true", 1)
        self.assertNotEqual(dispatched, GUARDS_YML)
        self.assertEqual(guards_fuzz_refusals(dispatched, speed_guards.GUARDS),
                         ["speed-guards.yml: a line of code names fuzz"])
        # a target's binary run directly: by its path, and under a path that names no fuzz
        direct = GUARDS_YML.replace("        id: guard\n", "        id: guard\n        run: "
                                    "./fuzz/target/x86_64-unknown-linux-gnu/release/fuzz_base58 corpus\n", 1)
        self.assertNotEqual(direct, GUARDS_YML)
        self.assertEqual(guards_fuzz_refusals(direct, speed_guards.GUARDS),
                         ["speed-guards.yml: a line of code names fuzz"])
        renamed = GUARDS_YML.replace("        id: guard\n", "        id: guard\n        run: \"$BIN\" -runs=100000 "
                                     "-artifact_prefix=\"$OUT/\"\n", 1)
        self.assertNotEqual(renamed, GUARDS_YML)
        self.assertEqual(guards_fuzz_refusals(renamed, speed_guards.GUARDS),
                         ["speed-guards.yml: `-runs=`", "speed-guards.yml: `-artifact_prefix`"])

    def test_a_red_probe_cancels_the_run_after_its_cell_is_uploaded(self) -> None:
        probe = speed_guards.job_text(GUARDS_YML, "mutation-probe")
        upload = probe.index("name: guard-mutation-probe")
        stop = probe.index("- name: Stop the run on a red probe")
        self.assertLess(upload, stop)
        self.assertIn("if: failure() && steps.guard.outputs.verdict == 'red'\n        env:\n          GH_TOKEN: ${{ github.token }}\n"
                      '        run: gh run cancel "$GITHUB_RUN_ID"', probe[stop:])
        guards = speed_guards.job_text(GUARDS_YML, "guards")
        self.assertIn("if: ${{ always() && needs.plan.result == 'success' }}", guards)

    def test_each_attempts_cells_are_kept_apart(self) -> None:
        guards = speed_guards.job_text(GUARDS_YML, "guards")
        self.assertIn("          pattern: guard-*\n          path: ${{ runner.temp }}/cells\n          merge-multiple: false\n", guards)
        self.assertNotIn("merge-multiple: true", GUARDS_YML)
        for guard in speed_guards.GUARDS:
            job = speed_guards.job_text(GUARDS_YML, guard)
            # one cell call and one upload a job, each with the run's attempt and no other
            self.assertEqual(job.count("speed_guards.py cell "), 1, guard)
            self.assertIn("          ATTEMPT: ${{ github.run_attempt }}\n", job, guard)
            self.assertIn(f"speed_guards.py cell --guard {guard} ", job, guard)
            self.assertIn('--attempt "$ATTEMPT"', job, guard)
            self.assertEqual(job.count("--attempt "), 1, guard)
            names = re.findall(r"\n          name: (guard-[^\n]*)\n", job)
            self.assertEqual(len(names), 1, guard)
            self.assertTrue(names[0].endswith("-attempt-${{ github.run_attempt }}"), (guard, names[0]))
        # the verdict is run in its own attempt with each guard's job's result in it
        self.assertIn("          ATTEMPT: ${{ github.run_attempt }}\n", guards)
        self.assertIn('--attempt "$ATTEMPT"', guards)
        for guard, env in (("conformance", "CONFORMANCE"), ("node-oracle", "NODE_ORACLE"), ("mutation-probe", "PROBE")):
            self.assertIn(f"          {env}: ${{{{ needs.{guard}.result }}}}\n", guards, guard)
            self.assertIn(f'--result "{guard}=${env}"', guards, guard)
        self.assertEqual(guards.count("--result "), len(speed_guards.GUARDS))

class TheCorpusReplaysReach(unittest.TestCase):
    """`reach`, read by ci.yml's `fuzz corpus replay`: the selection by paths, with no pins."""

    def run_reach(self, paths: str) -> tuple[dict, dict]:
        with tempfile.TemporaryDirectory() as out:
            stdout = io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(io.StringIO()):
                code = speed_guards.main(["reach", "--base", A, "--head", B, "--output", f"{out}/reach.json", "--paths", paths])
            self.assertEqual(code, 0)
            outputs = dict(line.split("=", 1) for line in stdout.getvalue().splitlines())
            return outputs, json.loads((Path(out) / "reach.json").read_text(encoding="utf-8"))

    def test_reach_selects_by_the_paths(self) -> None:
        for paths in ("src/totp/core.rs,README.md", "fuzz/fuzz_targets/fuzz_script_read_in_place.rs", "src/lib.rs", ""):
            outputs, reach = self.run_reach(paths)
            by_paths = chosen([p for p in paths.split(",") if p])
            self.assertEqual([e["target"] for e in reach["fuzz"]], list(by_paths), paths)
            self.assertEqual([e["reached_by"] for e in reach["fuzz"]], [r[:5] for r in by_paths.values()], paths)
            self.assertEqual(outputs["fuzz_count"], str(len(by_paths)), paths)
            self.assertEqual(outputs["fuzz_toolchain"], SETTINGS["toolchain"])
            self.assertEqual(outputs["cargo_fuzz"], SETTINGS["cargo_fuzz"])

    def test_a_change_reaching_no_target_counts_zero(self) -> None:
        outputs, reach = self.run_reach("docs/RULES.md,tests/arch_ci_lines.rs,.github/workflows/ci.yml")
        self.assertEqual(outputs["fuzz_count"], "0")
        self.assertEqual(reach["fuzz"], [])

    def test_1183_a_seed_generator_change_replays_no_corpus(self) -> None:
        outputs, reach = self.run_reach("fuzz/corpus-gen/src/main.rs,fuzz/corpus-gen/src/arguments.rs")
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
        # the tree's own sets, and those with three more, so that sets outnumber the job's shards
        a, b, c = [t for t in self.SETTINGS["targets"] if t not in self.SETTINGS["include"]][:3]
        more = {a: {"features": "planted"}, b: {"sanitizer": "none", "features": "planted"}, c: {"features": "other"}}
        wider = {**self.SETTINGS, "include": {**self.SETTINGS["include"], **more}}
        for settings, least in ((self.SETTINGS, 2), (wider, 5)):
            sets = {speed_guards.target_set(settings, t) for t in settings["targets"]}
            self.assertGreaterEqual(len(sets), least)
            for shards in range(1, 8):
                shard_of = speed_guards.fuzz_shards(settings, shards)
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
        plan = run_plan("src/totp/core.rs")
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
                plan = run_plan("src/totp/core.rs", a_tree(folder, edits))
            other = "node-oracle" if guard == "conformance" else "conformance"
            self.assertEqual((plan["pins_differ"][guard], plan["pins_differ"][other]), (names, []), edits)

    def test_a_changed_vector_or_census_file_moves_the_conformance_pins(self) -> None:
        plan = run_plan("tests/vectors/sighash.json,tests/conformance_scripts.rs,tests/arch_speed_guards_1344.rs")
        self.assertEqual(plan["pins_differ"]["conformance"], ["tests/vectors/sighash.json", "tests/conformance_scripts.rs"])
        self.assertEqual(plan["pins_differ"]["node-oracle"], [])

    def test_a_changed_test_file_the_vectors_step_runs_moves_the_conformance_pins(self) -> None:
        plan = run_plan("tests/script_vectors_tests.rs,tests/canonical_varint.rs,tests/arch_speed_guards_1344.rs")
        self.assertEqual(plan["pins_differ"]["conformance"], ["tests/script_vectors_tests.rs", "tests/canonical_varint.rs"])
        self.assertEqual(plan["pins_differ"]["node-oracle"], [])

    def test_a_test_file_only_one_commits_vectors_step_runs_moves_the_conformance_pins(self) -> None:
        edits = {".github/workflows/ci.yml": ("--test canonical_varint ", "")}
        with tempfile.TemporaryDirectory() as folder:
            plan = run_plan("tests/canonical_varint.rs", a_tree(folder, edits))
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
            plan = run_plan("", folder)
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


def plan() -> dict:
    return {"base": A, "head": B, "paths": [], "pins_differ": {"conformance": [], "node-oracle": []}}


def green_cells(attempt: int = 1) -> list[dict]:
    cells = []
    for guard in speed_guards.BOTH_SIDES:
        for side, sha in (("base", A), ("head", B)):
            cells.append({"guard": guard, "side": side, "sha": sha, "outcome": "success", "attempt": attempt})
    cells.append({"guard": "mutation-probe", "side": "head", "sha": B, "outcome": "success", "run": "1", "url": "u",
                  "attempt": attempt})
    return cells


def head_cell(cells: list[dict], guard: str) -> dict:
    """The one cell of `guard` on B in `cells`."""
    return next(c for c in cells if c["guard"] == guard and c["side"] == "head")


def run_verdict(the_plan: dict, cells: list, rows: str = "", attempt: int | None = None,
                results: dict | None = None) -> tuple[int, dict, str]:
    """The verdict over `cells`, run in `attempt` (by default the highest the cells name) with
    each guard's job's result `success` but those `results` names."""
    if attempt is None:
        attempt = max([c["attempt"] for c in cells if isinstance(c, dict) and type(c.get("attempt")) is int] + [1])
    ended = dict.fromkeys(speed_guards.GUARDS, "success") | (results or {})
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
                 "--rows", rows, "--attempt", str(attempt),
                 *[arg for guard, result in ended.items() for arg in ("--result", f"{guard}={result}")],
                 "--output", str(root / "guards.json")]
            )
        return code, json.loads((root / "guards.json").read_text(encoding="utf-8")), stdout.getvalue()


OVERLAY_FILE = "src/overlay/lookup.rs"


def scratch_tree(folder: str) -> Path:
    """A copy of what the reach rule reads: the manifest, `src/`, the fuzz targets, the test
    support files a target includes by path and the module graph's test."""
    tree = Path(folder)
    shutil.copy(ROOT / "Cargo.toml", tree / "Cargo.toml")
    shutil.copytree(ROOT / "src", tree / "src")
    shutil.copytree(ROOT / "fuzz" / "fuzz_targets", tree / "fuzz" / "fuzz_targets")
    shutil.copytree(ROOT / "tests" / "support", tree / "tests" / "support")
    shutil.copy(ROOT / speed_guards.MODULE_GRAPH_TEST, tree / speed_guards.MODULE_GRAPH_TEST)
    return tree


def withhold_impl_macros(tree: Path) -> None:
    """The copy's own macros whose body holds the word `impl` given another name at their
    definition, so their invocations are no longer theirs: the modules that invoke them (nearly
    every one today) then stop counting as every module's, and each other way a target can run a
    module's code is seen alone."""
    for path, text in speed_guards.source_files(tree).items():
        code = speed_guards.rows_from_sources.code(text)
        for name, body in speed_guards.macro_bodies(code):
            if re.search(r"\bimpl\b", body):
                text = re.sub(rf"\bmacro_rules!\s*{name}\b", f"macro_rules! {name}_withheld", text)
        (tree / path).write_text(text, encoding="utf-8")


def edit(tree: Path, rel: str, old: str, new: str) -> None:
    text = (tree / rel).read_text(encoding="utf-8")
    assert old in text, (rel, old)
    (tree / rel).write_text(text.replace(old, new, 1), encoding="utf-8")


def plant_target(tree: Path, source: str) -> list[str]:
    (tree / "fuzz" / "fuzz_targets" / "fuzz_planted.rs").write_text(source, encoding="utf-8")
    return ["fuzz_totp_validate", "fuzz_planted"]


class TheReachRuleGrowsWhereCodeCanRun(unittest.TestCase):
    """Each way a target could run a module's code that its own names do not show, planted in a
    copy of the tree: the reach rule selects the target, or every target when it cannot tell."""

    def setUp(self) -> None:
        self.folder = tempfile.mkdtemp()
        self.tree = scratch_tree(self.folder)
        withhold_impl_macros(self.tree)

    def tearDown(self) -> None:
        shutil.rmtree(self.folder)

    def reached(self, paths: list[str], targets: list[str] | None = None) -> dict[str, list[str]]:
        return speed_guards.select_targets(paths, targets or TARGETS, self.tree)

    def test_an_upward_use_under_a_feature_grows_the_lower_modules_reach(self) -> None:
        self.assertNotIn("fuzz_totp_validate", self.reached([OVERLAY_FILE]))
        edit(self.tree, speed_guards.MODULE_GRAPH_TEST, "const ROWS: &[(&str, &str, usize, &str)] = &[\n",
             'const ROWS: &[(&str, &str, usize, &str)] = &[\n    ("src/totp/core.rs", "use crate::overlay::LookupAnswer;", 1, "a planted use of overlay under its feature"),\n')
        self.assertIn("fuzz_totp_validate", self.reached([OVERLAY_FILE]))

    def test_an_upward_use_by_a_root_re_export_grows_the_reach(self) -> None:
        edit(self.tree, speed_guards.MODULE_GRAPH_TEST, "const ROWS: &[(&str, &str, usize, &str)] = &[\n",
             'const ROWS: &[(&str, &str, usize, &str)] = &[\n    ("src/totp/core.rs", "use crate::{Mnemonic};", 1, "a planted use of compat by its root name"),\n')
        self.assertIn("fuzz_totp_validate", self.reached(["src/compat/bip39/mod.rs"]))
        self.assertNotIn("fuzz_totp_validate", self.reached([OVERLAY_FILE]))

    def test_an_impl_in_a_higher_module_for_a_lower_type_grows_the_reach(self) -> None:
        self.assertNotIn("fuzz_totp_validate", self.reached([OVERLAY_FILE]))
        (self.tree / "src" / "overlay" / "planted.rs").write_text(
            "impl crate::totp::Totp {\n    pub fn planted() {}\n}\n", encoding="utf-8")
        self.assertIn("fuzz_totp_validate", self.reached(["src/overlay/planted.rs"]))
        # a trait of overlay's own on a totp type needs overlay named to call it: no edge
        (self.tree / "src" / "overlay" / "planted.rs").write_text(
            "pub struct Planted;\nimpl From<Planted> for crate::totp::Totp {\n    fn from(_: Planted) -> Self { todo!() }\n}\n",
            encoding="utf-8")
        self.assertNotIn("fuzz_totp_validate", self.reached(["src/overlay/planted.rs"]))
        # the same impl written through a second name of the type
        for source in ("type Planted = crate::totp::Totp;\nimpl Planted {\n    pub fn planted() {}\n}\n",
                       "use crate::totp::Totp as Planted;\nimpl Planted {\n    pub fn planted() {}\n}\n"):
            (self.tree / "src" / "overlay" / "planted.rs").write_text(source, encoding="utf-8")
            self.assertIn("fuzz_totp_validate", self.reached(["src/overlay/planted.rs"]), source)
        # or by a macro that writes the impl for the type it is given
        (self.tree / "src" / "overlay" / "planted.rs").write_text(
            "macro_rules! planted {\n    ($t:ty) => { impl $t { pub fn planted() {} } };\n}\nplanted!(crate::totp::Totp);\n",
            encoding="utf-8")
        self.assertIn("fuzz_totp_validate", self.reached(["src/overlay/planted.rs"]))
        # the same impl written through a name that leads with an underscore, or by a path while a
        # type of the same name is the file's own
        for source in ("use crate::totp::Totp as _Planted;\nimpl _Planted {\n    pub fn planted() {}\n}\n",
                       "type _Planted = crate::totp::Totp;\nimpl _Planted {\n    pub fn planted() {}\n}\n",
                       "mod inner {\n    pub struct Totp;\n}\nimpl crate::totp::Totp {\n    pub fn planted() {}\n}\n"):
            (self.tree / "src" / "overlay" / "planted.rs").write_text(source, encoding="utf-8")
            self.assertIn("fuzz_totp_validate", self.reached(["src/overlay/planted.rs"]), source)

    def test_an_impl_written_by_a_macro_of_another_file_grows_the_invoking_modules_reach(self) -> None:
        # a macro of a file every module stands on, invoked in overlay with a totp type
        (self.tree / "src" / "util" / "planted.rs").write_text(
            "macro_rules! planted_impl {\n    ($t:ty) => { impl $t { pub fn planted() {} } };\n}\npub(crate) use planted_impl;\n",
            encoding="utf-8")
        with (self.tree / "src" / "util" / "mod.rs").open("a", encoding="utf-8") as mod:
            mod.write("\npub(crate) mod planted;\n")
        self.assertNotIn("fuzz_totp_validate", self.reached(["src/overlay/planted.rs"]))
        for invocation in ("crate::util::planted::planted_impl!(crate::totp::Totp);\n",
                           "use crate::util::planted::planted_impl as renamed;\nrenamed!(crate::totp::Totp);\n",
                           "macro_rules! outer {\n    ($t:ty) => { crate::util::planted::planted_impl!($t); };\n}\nouter!(crate::totp::Totp);\n"):
            (self.tree / "src" / "overlay" / "planted.rs").write_text(invocation, encoding="utf-8")
            reached = self.reached(["src/overlay/planted.rs"])
            self.assertIn("fuzz_totp_validate", reached, invocation)
            self.assertEqual(sorted(reached), sorted(TARGETS), invocation)
        # or by a macro of a file every module stands on that invokes the one that writes it
        (self.tree / "src" / "util" / "outer.rs").write_text(
            "macro_rules! outer {\n    ($t:ty) => { crate::util::planted::planted_impl!($t); };\n}\npub(crate) use outer;\n",
            encoding="utf-8")
        with (self.tree / "src" / "util" / "mod.rs").open("a", encoding="utf-8") as mod:
            mod.write("\npub(crate) mod outer;\n")
        (self.tree / "src" / "overlay" / "planted.rs").write_text("crate::util::outer::outer!(crate::totp::Totp);\n", encoding="utf-8")
        self.assertIn("fuzz_totp_validate", self.reached(["src/overlay/planted.rs"]))
        # the word `impl` anywhere in the body: opening a repetition, after an attribute's
        # repetition, in an arm in parentheses, or for a type the macro declares itself (no arm is
        # read, so that one counts too)
        for body in ("($($t:ty),+) => {$( impl $t { pub fn planted() {} } )+};",
                     "($(#[$m:meta])* $t:ty) => { $(#[$m])* impl $t { pub fn planted() {} } };",
                     "($t:ty) => ( impl $t { pub fn planted() {} } );",
                     "($name:ident) => { pub struct $name; impl $name { pub fn planted() {} } };"):
            (self.tree / "src" / "util" / "planted.rs").write_text(
                f"macro_rules! planted_impl {{\n    {body}\n}}\npub(crate) use planted_impl;\n", encoding="utf-8")
            (self.tree / "src" / "overlay" / "planted.rs").write_text(
                "crate::util::planted::planted_impl!(crate::totp::Totp);\n", encoding="utf-8")
            with self.subTest(body=body):
                self.assertIn("fuzz_totp_validate", self.reached(["src/overlay/planted.rs"]))
        # the word in a comment, a string or a longer name is no `impl`
        (self.tree / "src" / "util" / "planted.rs").write_text(
            "macro_rules! planted_impl {\n    // impl\n    ($t:ty) => { const _: &str = \"impl\"; fn my_impl() {} };\n}\n"
            "pub(crate) use planted_impl;\n", encoding="utf-8")
        self.assertNotIn("fuzz_totp_validate", self.reached(["src/overlay/planted.rs"]))

    def test_every_macro_of_the_tree_whose_body_holds_the_word_impl_writes_one(self) -> None:
        # read here by its own means: each `macro_rules!` of `src/`, its body to the matching
        # bracket, and whether the word `impl` is a token of it; the rule must name every such one
        codes = {path: speed_guards.rows_from_sources.code(text) for path, text in speed_guards.source_files(ROOT).items()}
        holding: set[str] = set()
        for code in codes.values():
            for found in re.finditer(r"macro_rules!\s*(\w+)", code):
                depth, i = 0, found.end()
                while i < len(code):
                    c, i = code[i], i + 1
                    depth += (c in "({[") - (c in ")}]")
                    if depth == 0 and c in ")}]":
                        break
                if "impl" in re.findall(r"\w+", code[found.end() : i]):
                    holding.add(found.group(1))
        self.assertTrue({"metadata_only", "output_debug"} <= holding, sorted(holding))
        missed = holding - speed_guards.impl_macros(codes)
        self.assertEqual(missed, set(), sorted(missed))

    def test_a_file_a_target_includes_reaches_that_target(self) -> None:
        reached = self.reached(["tests/vectors/wallet_wire/planted.json"])
        self.assertIn("fuzz_wire_decoders", reached)
        self.assertNotIn("fuzz_base58", reached)
        targets = plant_target(self.tree, 'const X: &str = include_str!(concat!(env!("A"), "b"));\nfn main() {}\n')
        self.assertIn("fuzz_planted", self.reached(["docs/a.txt"], targets))

    def test_a_file_another_module_declares_by_path_counts_its_impls_for_that_module(self) -> None:
        (self.tree / "src" / "overlay" / "planted.rs").write_text(
            "impl crate::totp::Totp {\n    pub fn planted() {}\n}\n", encoding="utf-8")
        edit(self.tree, "src/compat/mod.rs", "\nmod ecies_bounds;", '\n#[path = "../overlay/planted.rs"]\nmod planted;\nmod ecies_bounds;')
        # a change of compat now reaches the targets that can run totp
        self.assertIn("fuzz_totp_validate", self.reached(["src/compat/bip32.rs"]))

    def test_a_use_by_a_file_every_module_stands_on_reaches_every_target(self) -> None:
        edit(self.tree, speed_guards.MODULE_GRAPH_TEST, "const ROWS: &[(&str, &str, usize, &str)] = &[\n",
             'const ROWS: &[(&str, &str, usize, &str)] = &[\n    ("src/util/time.rs", "crate::overlay::now()", 1, "a planted use of overlay by a file every module stands on"),\n')
        self.assertEqual(sorted(self.reached([OVERLAY_FILE])), sorted(TARGETS))

    def test_a_target_naming_a_root_re_export_is_not_left_out(self) -> None:
        targets = plant_target(self.tree, "use bsv_rs::Mnemonic;\nfn main() { let _ = Mnemonic::new; }\n")
        self.assertIn("fuzz_planted", self.reached(["src/compat/bip39/mod.rs"], targets))
        targets = plant_target(self.tree, "use bsv_rs::{Mnemonic, Result};\nfn main() {}\n")
        self.assertIn("fuzz_planted", self.reached(["src/compat/bip39/mod.rs"], targets))

    def test_a_target_whose_names_cannot_all_be_read_counts_every_module(self) -> None:
        for source in ("use bsv_rs::*;\nfn main() {}\n", "use bsv_rs::{*};\nfn main() {}\n",
                       "use bsv_rs;\nfn main() {}\n", "use bsv_rs::NoSuchName;\nfn main() {}\n",
                       "fn main() { let _ = bsv_rs :: overlay::x; }\n", "use bsv_rs::{self as b};\nfn main() {}\n"):
            targets = plant_target(self.tree, source)
            reached = self.reached([OVERLAY_FILE], targets)
            self.assertIn("fuzz_planted", reached, source)
            self.assertIn("modules cannot all be read", reached["fuzz_planted"][0], source)
        targets = plant_target(self.tree, "use bsv_rs as b;\nfn main() { let _ = b::overlay::x; }\n")
        self.assertIn("fuzz_planted", self.reached([OVERLAY_FILE], targets))

    def test_a_module_graph_that_cannot_be_read_reaches_every_target(self) -> None:
        edit(self.tree, speed_guards.MODULE_GRAPH_TEST, "const ROWS: &[", "const ROWS_GONE: &[")
        reached = self.reached(["src/totp/core.rs"])
        self.assertEqual(sorted(reached), sorted(TARGETS))
        self.assertIn("holds no ORDER or no ROWS table", reached["fuzz_base58"][0])
        (self.tree / speed_guards.MODULE_GRAPH_TEST).unlink()
        self.assertEqual(sorted(self.reached(["src/totp/core.rs"])), sorted(TARGETS))

    def test_a_row_the_rule_cannot_read_reaches_every_target(self) -> None:
        edit(self.tree, speed_guards.MODULE_GRAPH_TEST, "const ROWS: &[(&str, &str, usize, &str)] = &[\n",
             'const ROWS: &[(&str, &str, usize, &str)] = &[\n    ("src/totp/core.rs", concat!("use crate::", "overlay::X;"), 1, "a row whose text is no literal"),\n')
        self.assertEqual(sorted(self.reached(["src/totp/core.rs"])), sorted(TARGETS))

    def test_a_file_another_module_includes_reaches_that_modules_targets(self) -> None:
        (self.tree / "src" / "overlay" / "planted.txt").write_text("x", encoding="utf-8")
        edit(self.tree, "src/totp/core.rs", "\nuse ", '\nconst PLANTED: &str = include_str!("../overlay/planted.txt");\nuse ')
        self.assertIn("fuzz_totp_validate", self.reached(["src/overlay/planted.txt"]))
        edit(self.tree, "src/totp/core.rs", '"../overlay/planted.txt"', '"../../tests/vectors/planted.json"')
        self.assertIn("fuzz_totp_validate", self.reached(["tests/vectors/planted.json"]))
        edit(self.tree, "src/totp/core.rs", 'include_str!("../../tests/vectors/planted.json")', 'include_str!(concat!("a", "b"))')
        self.assertEqual(sorted(self.reached(["src/totp/core.rs"])), sorted(TARGETS))

    def test_a_file_another_module_declares_by_path_reaches_that_modules_targets(self) -> None:
        (self.tree / "src" / "overlay" / "planted.rs").write_text("", encoding="utf-8")
        edit(self.tree, "src/totp/mod.rs", "\nmod ", '\n#[path = "../overlay/planted.rs"]\nmod planted;\nmod ')
        self.assertIn("fuzz_totp_validate", self.reached(["src/overlay/planted.rs"]))

    def test_a_file_declared_under_cfg_test_reaches_no_target(self) -> None:
        (self.tree / "src" / "overlay" / "planted.rs").write_text("", encoding="utf-8")
        edit(self.tree, "src/totp/mod.rs", "\nmod ", '\n#[cfg(test)]\n#[path = "../overlay/planted.rs"]\nmod planted;\nmod ')
        self.assertNotIn("fuzz_totp_validate", self.reached(["src/overlay/planted.rs"]))


class TheVerdict(unittest.TestCase):
    def test_an_unchanged_pair_is_green_with_every_guard_in_guards_json(self) -> None:
        code, result, out = run_verdict(plan(), green_cells(), "Hash/sha256; Hash/ripemd160")
        self.assertEqual(code, 0)
        self.assertEqual(result["verdict"], "pass")
        self.assertEqual([g["guard"] for g in result["guards"]], list(speed_guards.GUARDS))
        self.assertTrue(all(g["verdict"] == "pass" for g in result["guards"]))
        self.assertEqual(result["rows"], ["Hash/sha256", "Hash/ripemd160"])
        self.assertNotIn("::error::", out)

    def test_a_changed_conformance_verdict_on_b_is_red_and_names_that_guard(self) -> None:
        cells = green_cells()
        for cell in cells:
            if cell["guard"] == "conformance" and cell["side"] == "head":
                cell["outcome"] = "failure"
        code, result, out = run_verdict(plan(), cells)
        self.assertEqual(code, 1)
        self.assertEqual(result["red"], ["conformance"])
        self.assertEqual(result["verdict"], "fail")
        self.assertIn("::error::the guard conformance is red: on B (" + B + "): failure", out)
        self.assertEqual(result["guards"][0]["base"], "success")

    def test_each_guard_red_on_b_is_named(self) -> None:
        for guard in speed_guards.GUARDS:
            cells = green_cells()
            for cell in cells:
                if cell["guard"] == guard and cell["side"] == "head":
                    cell["outcome"] = "failure"
            code, result, out = run_verdict(plan(), cells)
            self.assertEqual((code, result["red"]), (1, [guard]), guard)
            self.assertIn(f"::error::the guard {guard} is red", out)

    def test_a_missing_cell_is_red(self) -> None:
        for guard in speed_guards.GUARDS:
            cells = [c for c in green_cells() if not (c["guard"] == guard and c["side"] == "head")]
            code, result, _ = run_verdict(plan(), cells)
            self.assertEqual((code, result["red"]), (1, [guard]), guard)

    def test_a_red_a_alone_is_written_and_the_verdict_is_bs(self) -> None:
        cells = green_cells()
        for cell in cells:
            if cell["guard"] == "node-oracle" and cell["side"] == "base":
                cell["outcome"] = "failure"
        code, result, _ = run_verdict(plan(), cells)
        self.assertEqual(code, 0)
        self.assertEqual((result["guards"][1]["base"], result["guards"][1]["verdict"]), ("failure", "pass"))

    def test_the_probes_run_is_carried(self) -> None:
        _, result, _ = run_verdict(plan(), green_cells())
        self.assertEqual((result["guards"][2]["run"], result["guards"][2]["url"]), ("1", "u"))

    def test_the_probes_guard_says_what_it_reads_and_no_clean_pass(self) -> None:
        _, result, out = run_verdict(plan(), green_cells())
        reads = result["guards"][2]["reads"]
        self.assertIn("evidence whole", reads)
        # A probe of a diff is red on a mutant its confirmations left alive, so a green
        # guard reads that none was; it is still no clean pass of the tree.
        self.assertIn("no mutant of the diff left alive", reads)
        self.assertIn("no clean mutation pass of the tree", reads)
        self.assertIn("mutation-probe: pass; it reads: " + reads, out)

    def test_a_pair_whose_b_moves_a_pin_is_red_naming_it(self) -> None:
        for guard, moved in (("conformance", ["ts-stack corpus"]), ("node-oracle", ["tests/sibling/PIN", "tests/sibling/column.json"])):
            the_plan = plan()
            the_plan["pins_differ"][guard] = moved
            code, result, out = run_verdict(the_plan, green_cells())
            self.assertEqual((code, result["verdict"], result["red"]), (1, "fail", [guard]), guard)
            entry = next(g for g in result["guards"] if g["guard"] == guard)
            self.assertEqual(entry["reason"], "the pins differ between A and B: " + ", ".join(moved))
            self.assertIn(f"::error::the guard {guard} is red: the pins differ between A and B: ", out)

    def test_the_rows_are_split_at_semicolons_an_id_holding_spaces_and_commas(self) -> None:
        _, result, _ = run_verdict(plan(), green_cells(),
                                   "Encoding/from_hex (1KB); compute_sighash (5 inputs, 5 outputs);; a\nb ")
        self.assertEqual(result["rows"], ["Encoding/from_hex (1KB)", "compute_sighash (5 inputs, 5 outputs)", "a", "b"])

    def test_a_file_in_the_cells_that_is_no_guards_cell_is_passed_over(self) -> None:
        # written ahead of the guards' cells, so every lookup meets them
        cells = [[1, 2], {"note": "x"}, {"guard": "bench", "side": "head", "outcome": "failure"}] + green_cells()
        code, result, _ = run_verdict(plan(), cells)
        self.assertEqual((code, result["verdict"]), (0, "pass"))


class TheVerdictReadsTheNewestAttempt(unittest.TestCase):
    """A re-run of a run's failed jobs uploads its cells beside the earlier attempt's (run
    50395344295: 69 artifacts under 58 names); the verdict reads, for each guard and side,
    the cell of the highest attempt, whichever the folder lists first."""

    def stale_and_rerun(self, guard: str, old: str, new: str) -> tuple[dict, list[dict]]:
        """`guard`'s cell on B written by attempt 1 as `old`, and every cell of attempt 2, `guard`'s on B `new`."""
        rerun = green_cells(attempt=2)
        head_cell(rerun, guard)["outcome"] = new
        stale = dict(head_cell(rerun, guard), outcome=old, attempt=1)
        return stale, rerun

    def test_a_cancelled_cell_re_run_green_is_read_green_listed_first_or_last(self) -> None:
        for guard in speed_guards.GUARDS:
            stale, rerun = self.stale_and_rerun(guard, "cancelled", "success")
            for cells in ([stale] + rerun, rerun + [stale]):
                code, result, _ = run_verdict(plan(), cells)
                self.assertEqual((code, result["red"]), (0, []), guard)

    def test_a_green_cell_re_run_red_is_read_red_listed_first_or_last(self) -> None:
        for guard in speed_guards.GUARDS:
            stale, rerun = self.stale_and_rerun(guard, "success", "failure")
            for cells in ([stale] + rerun, rerun + [stale]):
                code, result, _ = run_verdict(plan(), cells)
                self.assertEqual((code, result["red"]), (1, [guard]), guard)

    def test_a_cell_not_re_run_keeps_its_first_attempt_and_counts(self) -> None:
        # attempt 2 re-ran the probe alone; every other cell is attempt 1's
        first = green_cells()
        stale = dict(head_cell(first, "mutation-probe"), outcome="cancelled")
        others = [c for c in first if c["guard"] != "mutation-probe"]
        code, result, _ = run_verdict(plan(), [stale] + others + [dict(stale, outcome="success", attempt=2)])
        self.assertEqual((code, result["red"]), (0, []))
        # and a cell of the first attempt alone, red, is still red
        code, result, _ = run_verdict(plan(), [stale] + others)
        self.assertEqual((code, result["red"]), (1, ["mutation-probe"]))

    def test_two_cells_of_the_highest_attempt_one_red_are_read_red_listed_first_or_last(self) -> None:
        for guard in speed_guards.GUARDS:
            cells = green_cells(attempt=2)
            red = dict(head_cell(cells, guard), outcome="failure")
            for listed in ([red] + cells, cells + [red]):
                code, result, _ = run_verdict(plan(), listed)
                self.assertEqual((code, result["red"]), (1, [guard]), guard)

    def test_a_cell_naming_no_attempt_is_red_beside_a_green_one(self) -> None:
        for guard in speed_guards.GUARDS:
            for bad in (None, 0, "2", True):
                cells = green_cells()
                unread = dict(head_cell(cells, guard))
                if bad is None:
                    del unread["attempt"]
                else:
                    unread["attempt"] = bad
                code, result, _ = run_verdict(plan(), cells + [unread])
                self.assertEqual((code, result["red"]), (1, [guard]), (guard, bad))


    def test_a_cell_of_an_earlier_attempt_counts_only_where_its_job_succeeded_in_this_one(self) -> None:
        # attempt 2 re-ran `guard`'s job and it ended with no cell of `guard` on B (its upload
        # failed, its runner was lost); attempt 1's cell reads success
        for guard in speed_guards.GUARDS:
            rerun = green_cells(attempt=2)
            first = dict(head_cell(rerun, guard), attempt=1)
            cells = [c for c in rerun if c is not head_cell(rerun, guard)] + [first]
            for ended in ("failure", "cancelled"):
                code, result, out = run_verdict(plan(), cells, results={guard: ended})
                self.assertEqual((code, result["red"]), (1, [guard]), (guard, ended))
                self.assertIn(f"no cell of attempt 2, where its job ended {ended} (attempt 1's cell: success)", out)
            # its job not re-run (or re-run green, with every cell uploaded): the earlier cell counts
            code, result, _ = run_verdict(plan(), cells)
            self.assertEqual((code, result["red"]), (0, []), guard)

    def test_a_cell_of_an_attempt_after_the_verdicts_is_red(self) -> None:
        for guard in speed_guards.GUARDS:
            cells = green_cells(attempt=2)
            head_cell(cells, guard)["attempt"] = 3
            code, result, _ = run_verdict(plan(), cells, attempt=2)
            self.assertEqual((code, result["red"]), (1, [guard]), guard)


class TheVerdictsArguments(unittest.TestCase):
    def run_with(self, *extra: str) -> int:
        with tempfile.TemporaryDirectory() as folder, redirect_stderr(io.StringIO()), redirect_stdout(io.StringIO()):
            root = Path(folder)
            (root / "cells").mkdir()
            (root / "plan.json").write_text(json.dumps(plan()), encoding="utf-8")
            for i, cell in enumerate(green_cells()):
                (root / "cells" / f"{i}.json").write_text(json.dumps(cell), encoding="utf-8")
            try:
                return speed_guards.main(["verdict", "--cells", str(root / "cells"), "--plan", str(root / "plan.json"),
                                          "--output", str(root / "guards.json"), *extra])
            except SystemExit as exit_:
                return exit_.code if isinstance(exit_.code, int) else -1

    def test_an_attempt_and_one_result_a_guard_are_read_and_anything_else_refused(self) -> None:
        every = [arg for guard in speed_guards.GUARDS for arg in ("--result", f"{guard}=success")]
        self.assertEqual(self.run_with("--attempt", "1", *every), 0)
        for extra in (every, ["--attempt", "0", *every], ["--attempt", "1", *every[2:]],
                      ["--attempt", "1", *every, "--result", "conformance=failure"], ["--attempt", "1", *every[2:], "--result", "fuzz=success"], ["--attempt", "1", *every[2:], "--result", "bench=success"],
                      ["--attempt", "1", *every[2:], "--result", "conformance="], ["--attempt", "1", *every[2:], "--result", "conformance"]):
            self.assertEqual(self.run_with(*extra), 2, extra)


class TheCell(unittest.TestCase):
    def test_a_cell_is_written_with_its_details(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "c" / "mutation-probe.json"
            code = speed_guards.main(
                ["cell", "--guard", "mutation-probe", "--side", "head", "--sha", B, "--outcome", "success",
                 "--detail", "run=7", "--attempt", "2", "--output", str(path)]
            )
            self.assertEqual(code, 0)
            cell = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(cell, {"guard": "mutation-probe", "side": "head", "sha": B, "outcome": "success", "attempt": 2,
                                    "run": "7"})

    def test_a_cell_with_no_attempt_or_attempt_zero_is_refused(self) -> None:
        for extra, code_wanted in (([], 2), (["--attempt", "0"], 2)):
            with tempfile.TemporaryDirectory() as folder, redirect_stderr(io.StringIO()):
                try:
                    code = speed_guards.main(
                        ["cell", "--guard", "conformance", "--side", "head", "--sha", B, "--outcome", "success",
                         "--output", str(Path(folder) / "c.json"), *extra]
                    )
                except SystemExit as exit_:
                    code = exit_.code if isinstance(exit_.code, int) else -1
                self.assertEqual(code, code_wanted, extra)
                self.assertFalse((Path(folder) / "c.json").exists(), extra)

    def test_a_guard_of_another_name_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as folder, redirect_stderr(io.StringIO()):
            code = speed_guards.main(
                ["cell", "--guard", "bench", "--side", "head", "--sha", B, "--outcome", "success",
                 "--attempt", "1", "--output", str(Path(folder) / "c.json")]
            )
            self.assertEqual(code, 2)


# --- the probe's wait (`probe-wait`) ------------------------------------------------------------

PROBE_RUN = "50569908062"
BAD_GATEWAY = (None, "gh exited 1: failed to get jobs: HTTP 502: Server Error")


def running(status: str = "in_progress") -> tuple[dict, str]:
    return {"status": status, "conclusion": "", "url": "https://example.invalid/run"}, ""


def concluded(conclusion: str) -> tuple[dict, str]:
    return {"status": "completed", "conclusion": conclusion, "url": "https://example.invalid/run"}, ""


def wait_on(answers: list, budget: float = 230 * 60) -> tuple[str, list[str], float, int]:
    """`wait_probe` over a scripted list of reads, on a clock that moves only by its sleeps: the
    verdict, the lines it printed, the seconds it waited and the reads it made."""
    now = [0.0]
    reads = iter(answers)
    made = [0]

    def read() -> tuple[dict | None, str]:
        made[0] += 1
        return next(reads)

    def sleep(seconds: float) -> None:
        now[0] += seconds

    lines: list[str] = []
    verdict, _ = speed_guards.wait_probe(read, PROBE_RUN, budget, sleep, lambda: now[0], lines.append,
                                         end="230 minutes")
    return verdict, lines, now[0], made[0]


def stop_step_if() -> str:
    probe = speed_guards.job_text(GUARDS_YML, "mutation-probe")
    stop = probe[probe.index("- name: Stop the run on a red probe"):]
    found = re.search(r"\n        if: ([^\n]*)\n", stop)
    assert found is not None
    return found.group(1)


def stops_the_run(guard_failed: bool, verdict: str) -> bool:
    """The stop step's `if:` as the runner reads it for a failed guard step with this verdict
    output: the two clauses this test knows, and any other text refused."""
    condition = stop_step_if()
    known = {"failure()": guard_failed, "steps.guard.outputs.verdict == 'red'": verdict == "red"}
    clauses = condition.split(" && ")
    assert all(c in known for c in clauses), condition
    return all(known[c] for c in clauses)


def verdict_of(output: str) -> str:
    """The `verdict` the stop step reads (`steps.guard.outputs.verdict`): its last line in `$GITHUB_OUTPUT`."""
    found = re.findall(r"^verdict=(.*)$", output, re.M)
    return found[-1] if found else ""


class TheProbesWait(unittest.TestCase):
    """Run 50569713389 was cancelled 42 minutes in with its probe (run 50569908062) healthy: one
    `HTTP 502` to `gh run watch` failed the step, and the stop step cancelled the run."""

    def test_a_502_once_then_the_truth_is_waited_through_and_read(self) -> None:
        verdict, lines, _, made = wait_on([running(), BAD_GATEWAY, running(), concluded("success")])
        self.assertEqual((verdict, made), ("green", 4))
        self.assertEqual([line for line in lines if "::error::" in line], [])
        self.assertIn(f"::warning::reading the probe's run {PROBE_RUN} failed (1 of 15 in a row): "
                      "gh exited 1: failed to get jobs: HTTP 502: Server Error", lines)

    def test_failed_reads_short_of_the_limit_are_counted_afresh_after_a_good_one(self) -> None:
        limit = speed_guards.UNREAD_LIMIT
        answers = [BAD_GATEWAY] * (limit - 1) + [running()] + [BAD_GATEWAY] * (limit - 1) + [concluded("success")]
        self.assertEqual(wait_on(answers)[0], "green")

    def test_reads_failing_longer_than_the_limit_are_unread_and_do_not_stop_the_run(self) -> None:
        limit = speed_guards.UNREAD_LIMIT
        verdict, lines, waited, made = wait_on([running()] + [BAD_GATEWAY] * (limit + 5))
        self.assertEqual((verdict, made), ("unread", limit + 1))
        # fifteen failed reads a minute apart: fourteen minutes of pauses after the first
        self.assertEqual(waited, limit * speed_guards.POLL_SECONDS)
        self.assertTrue(lines[-1].startswith(f"::error::the probe's run {PROBE_RUN} could not be read: 15 reads"), lines[-1])
        self.assertTrue(stops_the_run(True, "red"))
        self.assertFalse(stops_the_run(True, verdict))

    def test_a_probe_that_concludes_failure_is_red_and_stops_the_run(self) -> None:
        for conclusion in ("failure", "cancelled", "timed_out", "startup_failure"):
            verdict, lines, _, _ = wait_on([running("queued"), running(), concluded(conclusion)])
            self.assertEqual(verdict, "red", conclusion)
            self.assertIn(f"::error::the probe's run {PROBE_RUN} concluded {conclusion}", lines)
            self.assertTrue(stops_the_run(True, verdict), conclusion)

    def test_no_other_verdict_stops_the_run(self) -> None:
        for verdict in ("green", "unread", "in-progress", ""):
            self.assertFalse(stops_the_run(True, verdict), verdict)
        self.assertFalse(stops_the_run(False, "red"))

    def test_a_run_still_in_progress_at_the_budget_is_red_with_its_warning(self) -> None:
        verdict, lines, waited, made = wait_on([running()] * 400, budget=230 * 60)
        self.assertEqual(verdict, "in-progress")
        self.assertEqual((waited, made), (230 * 60, 231))
        self.assertIn(f"::warning::gave up waiting for the probe's run {PROBE_RUN} at 230 minutes", lines)
        self.assertIn(f"::error::the probe's run {PROBE_RUN} concluded nothing (still in_progress)", lines)

    def test_a_failed_read_at_the_budget_is_unread_never_green(self) -> None:
        verdict, _, _, _ = wait_on([running()] * 2 + [BAD_GATEWAY] * 3, budget=120)
        self.assertEqual(verdict, "unread")

    def test_a_completed_run_with_no_conclusion_is_a_failed_read(self) -> None:
        empty = ({"status": "completed", "conclusion": ""}, "")
        verdict, lines, _, _ = wait_on([empty, concluded("success")])
        self.assertEqual(verdict, "green")
        self.assertIn("the run is completed with no conclusion", lines[0])


GH_STUB = """#!/bin/sh
# answers `gh run view` from the next line of $GH_ANSWERS (its last once past the end): `fail <stderr>`,
# `empty` (exit 0, nothing printed), or the text to print
n=$(cat "$GH_COUNT" 2>/dev/null || echo 0); n=$((n + 1)); echo "$n" > "$GH_COUNT"
line=$(sed -n "${n}p" "$GH_ANSWERS")
[ -n "$line" ] || line=$(tail -n 1 "$GH_ANSWERS")
case "$line" in
  fail\\ *) echo "${line#fail }" >&2; exit 1 ;;
  empty) ;;
  *) printf '%s\\n' "$line" ;;
esac
"""


class TheProbesWaitThroughAStubbedGh(unittest.TestCase):
    """`probe-wait` as the step runs it, its `gh` a stub on PATH."""

    def run_wait(self, answers: list[str], budget_minutes: str = "230", spent: str = "60",
                 poll: str = "0") -> tuple[int, str, str, int]:
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            stub = folder / "bin" / "gh"
            stub.parent.mkdir()
            stub.write_text(GH_STUB, encoding="utf-8")
            stub.chmod(0o755)
            (folder / "answers").write_text("\n".join(answers) + "\n", encoding="utf-8")
            output = folder / "github_output"
            output.write_text("run=1\n", encoding="utf-8")
            env = {"PATH": f"{stub.parent}{os.pathsep}{os.environ['PATH']}", "GH_ANSWERS": str(folder / "answers"),
                   "GH_COUNT": str(folder / "count")}
            out = io.StringIO()
            with mock.patch.dict(os.environ, env), redirect_stdout(out):
                code = speed_guards.main(["probe-wait", "--repository", "o/r", "--run", PROBE_RUN,
                                          "--budget-minutes", budget_minutes, "--spent", spent, "--poll", poll,
                                          "--output", str(output)])
            count = int((folder / "count").read_text(encoding="utf-8"))
            return code, output.read_text(encoding="utf-8"), out.getvalue(), count

    def test_a_502_once_then_success_is_green(self) -> None:
        url = "https://github.com/o/r/actions/runs/" + PROBE_RUN
        code, output, out, count = self.run_wait([
            "fail failed to get jobs: HTTP 502: Server Error (https://api.github.com/x)",
            json.dumps({"status": "in_progress", "conclusion": "", "url": url}),
            json.dumps({"status": "completed", "conclusion": "success", "url": url}),
        ])
        self.assertEqual((code, count), (0, 3))
        self.assertEqual(output, f"run=1\nurl={url}\nverdict=green\n")
        self.assertIn("HTTP 502: Server Error", out)
        self.assertNotIn("::error::", out)

    def test_an_empty_answer_or_no_json_is_read_again(self) -> None:
        code, output, _, count = self.run_wait(["{}", "empty", "not json",
                                                json.dumps({"status": "completed", "conclusion": "success"})])
        self.assertEqual((code, count, output), (0, 4, "run=1\nurl=\nverdict=green\n"))

    def test_reads_that_never_answer_end_unread_with_exit_1(self) -> None:
        code, output, out, count = self.run_wait(["fail HTTP 503: Service Unavailable"])
        self.assertEqual((code, count), (1, speed_guards.UNREAD_LIMIT))
        self.assertEqual(output, "run=1\nurl=\nverdict=unread\n")
        self.assertIn("could not be read", out)
        # the job fails and the stop step, reading this output, stops nothing
        self.assertFalse(stops_the_run(code != 0, verdict_of(output)))

    def test_a_run_still_in_progress_at_the_budget_ends_in_progress_with_exit_1(self) -> None:
        # a budget of one second (one minute, sixty seconds spent), read once a second
        url = "https://github.com/o/r/actions/runs/" + PROBE_RUN
        code, output, out, count = self.run_wait([json.dumps({"status": "in_progress", "conclusion": "", "url": url})],
                                                 budget_minutes="1", spent="60", poll="1")
        self.assertEqual(code, 1)
        self.assertGreaterEqual(count, 2)
        self.assertEqual(output, f"run=1\nurl={url}\nverdict=in-progress\n")
        self.assertIn(f"::error::the probe's run {PROBE_RUN} concluded nothing (still in_progress)", out)
        self.assertFalse(stops_the_run(code != 0, verdict_of(output)))

    def test_a_probe_concluded_failure_is_red_with_exit_1(self) -> None:
        code, output, _, _ = self.run_wait([json.dumps({"status": "completed", "conclusion": "failure", "url": "u"})])
        self.assertEqual((code, output), (1, "run=1\nurl=u\nverdict=red\n"))
        self.assertTrue(stops_the_run(code != 0, verdict_of(output)))

    def test_every_verdict_but_green_exits_1_through_main(self) -> None:
        for verdict, code in (("green", 0), ("red", 1), ("in-progress", 1), ("unread", 1)):
            with tempfile.TemporaryDirectory() as tmp, \
                    mock.patch.object(speed_guards, "wait_probe", return_value=(verdict, "u")), \
                    redirect_stdout(io.StringIO()):
                output = Path(tmp) / "out"
                got = speed_guards.main(["probe-wait", "--repository", "o/r", "--run", PROBE_RUN,
                                         "--budget-minutes", "230", "--output", str(output)])
                written = output.read_text(encoding="utf-8")
                self.assertEqual(got, code, verdict)
                self.assertEqual(written, f"url=u\nverdict={verdict}\n")
                # the run is stopped for a red probe alone
                self.assertEqual(stops_the_run(got != 0, verdict_of(written)), verdict == "red", verdict)

    def test_a_run_id_that_is_no_number_is_refused(self) -> None:
        with redirect_stderr(io.StringIO()):
            self.assertEqual(speed_guards.main(["probe-wait", "--repository", "o/r", "--run", "1;x",
                                                "--budget-minutes", "1", "--output", os.devnull]), 2)


WAIT_COMMAND = ('python3 -I -B guards/.github/scripts/speed_guards.py probe-wait --repository "$GITHUB_REPOSITORY" '
                '--run "$run" --budget-minutes 230 --spent "$SECONDS" --output "$GITHUB_OUTPUT"')


def probe_step(job: str) -> str:
    return job[job.index("      - name: mutation-probe\n"):job.index("      - name: Write the cell")]


def swallowed_exit(job: str) -> list[str]:
    """What in the probe's job could end its guard step 0 when `probe-wait` exits 1, so that the
    step reads green and the stop step never runs: the job's text (`job_text`), each finding a
    line. The step's script opens `set -euo pipefail`, turns none of it off, and ends with the
    wait's call, whole and alone, as its one call of the verb; neither the job nor the step
    continues on error, and the step keeps the runner's own shell."""
    errors = []
    header = job[:job.index("    steps:\n")]
    step = probe_step(job)
    if "continue-on-error" in header:
        errors.append("the job continues on error")
    if "continue-on-error" in step:
        errors.append("the step continues on error")
    if re.search(r"^        shell:", step, re.M):
        errors.append("the step names a shell of its own")
    body = step[step.index("        run: |\n") + len("        run: |\n"):]
    script = re.sub(r"[ \t]*\\\n[ \t]*", " ", body)
    commands = [line.strip() for line in script.splitlines() if line.strip() and not line.strip().startswith("#")]
    if not commands or commands[0] != "set -euo pipefail":
        errors.append("the script does not open with `set -euo pipefail`")
    for command in commands:
        if re.search(r"\bset\s+\+", command):
            errors.append(f"the script turns a check off: `{command}`")
    if sum(command.count("probe-wait") for command in commands) != 1:
        errors.append("the script calls probe-wait other than once")
    if not commands or commands[-1] != WAIT_COMMAND:
        errors.append(f"the script does not end with the wait's call alone: `{commands[-1] if commands else ''}`")
    return errors


class TheProbesStep(unittest.TestCase):
    def test_the_step_waits_through_probe_wait_and_no_api_call_of_its_own_ends_it(self) -> None:
        probe = speed_guards.job_text(GUARDS_YML, "mutation-probe")
        step = probe_step(probe)
        self.assertIn('speed_guards.py probe-wait --repository "$GITHUB_REPOSITORY" \\\n'
                      '            --run "$run" --budget-minutes 230 --spent "$SECONDS" --output "$GITHUB_OUTPUT"', step)
        for call in ("gh run watch", "gh run view", "gh api"):
            self.assertNotIn(call, step, call)
        # every listing of the runs is tried again when it fails, judged by its exit
        self.assertIn('if before="$(list)"; then listed_before=yes; break; fi', step)
        self.assertIn('if ! listed="$(list)"; then', step)
        self.assertEqual(step.count("$(list)"), 2)

    def test_the_verbs_exit_is_the_steps(self) -> None:
        self.assertEqual(swallowed_exit(speed_guards.job_text(GUARDS_YML, "mutation-probe")), [])

    def test_every_form_that_swallows_the_verbs_exit_is_refused(self) -> None:
        job = speed_guards.job_text(GUARDS_YML, "mutation-probe")
        tail = '--output "$GITHUB_OUTPUT"\n'
        opening = "          set -euo pipefail\n"
        header = "    timeout-minutes: 240\n"
        step = "        id: guard\n"
        plants = {
            "|| true": (tail, '--output "$GITHUB_OUTPUT" || true\n'),
            "|| :": (tail, '--output "$GITHUB_OUTPUT" || :\n'),
            "; true": (tail, '--output "$GITHUB_OUTPUT"; true\n'),
            "a pipe": (tail, '--output "$GITHUB_OUTPUT" | tee "$RUNNER_TEMP/wait.log"\n'),
            "a command after it": (tail, tail + "          true\n"),
            "an if around it": ('          python3 -I -B guards/.github/scripts/speed_guards.py probe-wait',
                                '          if ! python3 -I -B guards/.github/scripts/speed_guards.py probe-wait',
                                tail, '--output "$GITHUB_OUTPUT"; then echo read; fi\n'),
            "set +e before it": ("          echo \"run=$run\"", "          set +e\n          echo \"run=$run\""),
            "set +o pipefail": ("          echo \"run=$run\"", "          set +o pipefail\n          echo \"run=$run\""),
            "no set -e": (opening, "          set -uo pipefail\n"),
            "the step's continue-on-error": (step, step + "        continue-on-error: true\n"),
            "the job's continue-on-error": (header, header + "    continue-on-error: true\n"),
            "a shell of its own": (step, step + "        shell: bash {0}\n"),
        }
        for name, edits in plants.items():
            with self.subTest(name):
                planted = job
                for old, new in zip(edits[::2], edits[1::2]):
                    self.assertEqual(planted.count(old), 1, name)
                    planted = planted.replace(old, new)
                self.assertNotEqual(swallowed_exit(planted), [], name)


if __name__ == "__main__":
    unittest.main()
