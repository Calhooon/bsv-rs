"""Exercise score math and rejection of incomplete or inconsistent evidence."""

import argparse
import ast
from datetime import datetime, timezone

from collections import Counter
import io
import json
import math
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import nightly_mutants as nightly


def setUpModule():
    """Every assembled configuration a test's run writes (`nightly.tool_config`, by way of
    `mutants_entries.write_assembled`) goes to a scratch folder of this module's, removed
    at its end, never to the host's own temporary folder."""
    scratch = tempfile.TemporaryDirectory()
    unittest.addModuleCleanup(scratch.cleanup)
    held = patch.object(nightly.mutants_entries.tempfile, "gettempdir",
                        return_value=scratch.name)
    held.start()
    unittest.addModuleCleanup(held.stop)

# #791: a plan's hour, inside this crate's window and outside every window.
INSIDE = datetime(2026, 11, 5, 7, 0, tzinfo=timezone.utc)
OUTSIDE = datetime(2026, 11, 5, 12, 30, tzinfo=timezone.utc)


# The plan's line on a probe's shards, up to its counts (#1183).
# What a probe of a diff's score says it is red for.
RED_WHILE = ("The probe is red while a mutant is MISSED (stage one and stage two left it alive: "
             "a test that catches it or an entry of `.cargo/mutants.d/` that states it "
             "equivalent ends that), SURVIVED STAGE ONE, NOT CONFIRMED, TIMEOUT, NOT RE-RUN or "
             "not judged, each named, and on missing or broken evidence.")
# The witness's survivor of both stages, b1, as a probe of a diff's error.
B1_MISSED = ["1 mutant MISSED (confirmed)"]
SHARD_LINE = ("Shards of the probe (of the {whose}'s mutants, each cut so its stage one ends "
              "within 30 minutes of its job by the worst recorded stage-one costs, its "
              "confirmations in the time left before its 50-minute stop): ")


def fake_entries(surface, files, count):
    """A probe's listing of `count` mutants of `files` in turn, each its own mutation (the
    tool's `--list --json` as `probe_entries` reads it)."""
    return [{"name": f"{surface} mutant {i}", "file": files[i % len(files)] if files else None,
             "span": {"start": {"line": i + 1, "column": 1}}, "replacement": "()"}
            for i in range(count)]


class ScoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.file = "src/transaction/merkle_path.rs"

    def fixture(self, outcomes, surface="merkle", shard="0/1", commit="abc123"):
        path = self.root / f"{surface}-{shard.replace('/', '-')}"
        path.mkdir()
        mutants = [{"file": self.file, "name": f"mutant {i}"}
                   for i in range(len(outcomes))]
        counts = {key: outcomes.count(kind) for kind, key in nightly.OUTCOMES.items()}
        nightly.write_json(path / "run.json", {
            "surface": surface, "shard": shard, "commit": commit, "exit_code": 0,
            "files": [self.file],
            "command": ["cargo", "mutants", "--shard", shard],
        })
        nightly.write_json(path / "candidates.json", mutants)
        nightly.write_json(path / "outcomes.json", {
            "cargo_mutants_version": "27.1.0", "end_time": "2026-10-23T03:00:00Z",
            "outcomes": [{"scenario": "Baseline", "summary": "Success"}] + [
                {"scenario": {"Mutant": mutant}, "summary": outcome}
                for mutant, outcome in zip(mutants, outcomes)
            ], "total_mutants": len(mutants), **counts,
        })
        return path

    def change(self, path, name, edit):
        data = json.loads((path / name).read_text())
        edit(data)
        nightly.write_json(path / name, data)

    def collect(self, shards=None, floors=None):
        return nightly.collect(self.root, shards, floors or {})

    def test_exact_floor_and_unviable_exclusion(self):
        self.fixture(["CaughtMutant"] * 4 + ["MissedMutant", "Unviable"])
        result = self.collect()
        self.assertTrue(result["passed"])
        self.assertEqual(result["files"][0]["score_percent"], 80)

    def test_timeout_is_not_caught(self):
        self.fixture(["CaughtMutant"] * 3 + ["Timeout"] * 2)
        result = self.collect()
        self.assertFalse(result["passed"])
        self.assertTrue(result["complete"])
        self.assertEqual(result["files"][0]["score_percent"], 60)

    def test_no_viable_mutants_is_not_a_pass(self):
        self.fixture(["Unviable"])
        self.assertFalse(self.collect()["passed"])

    def test_display_rounding_does_not_pass_below_floor(self):
        self.fixture(["CaughtMutant"] * 7999 + ["MissedMutant"] * 2000)
        result = self.collect()
        self.assertEqual(round(result["files"][0]["score_percent"], 2), 80.0)
        self.assertFalse(result["passed"])

    def test_incomplete_run_is_not_a_score(self):
        path = self.fixture(["CaughtMutant"])
        self.change(path, "outcomes.json", lambda d: d.update(end_time=None))
        result = self.collect()
        self.assertFalse(result["complete"])
        self.assertIsNone(result["files"][0]["passed"])

    def test_missing_candidate_result_is_not_a_score(self):
        path = self.fixture(["CaughtMutant"])
        self.change(path, "outcomes.json", lambda d: d["outcomes"].pop())
        self.assertFalse(self.collect()["complete"])

    def test_failed_baseline_is_not_a_score(self):
        path = self.fixture(["CaughtMutant"])
        self.change(path, "outcomes.json", lambda d: d["outcomes"][0].update(summary="Failure"))
        self.assertFalse(self.collect()["complete"])

    def test_missing_shards_are_not_a_score(self):
        self.fixture(["CaughtMutant"])
        self.assertFalse(self.collect(shards=4)["complete"])

    def test_local_sample_cannot_establish_a_floor(self):
        self.fixture(["CaughtMutant"], shard="0/16")
        result = self.collect()
        self.assertFalse(result["complete"])
        self.assertIsNone(result["files"][0]["passed"])
        self.assertFalse(result["files"][0]["scope_complete"])

    def test_candidate_outside_inventory_is_not_a_score(self):
        path = self.fixture(["CaughtMutant"])
        self.change(path, "run.json", lambda d: d.update(files=[]))
        self.assertFalse(self.collect()["complete"])

    def test_count_mismatch_is_not_a_score(self):
        path = self.fixture(["CaughtMutant"])
        self.change(path, "outcomes.json", lambda d: d.update(caught=100))
        self.assertFalse(self.collect()["complete"])

    def test_unknown_outcome_is_not_a_score(self):
        path = self.fixture(["CaughtMutant"])
        self.change(path, "outcomes.json", lambda d: d["outcomes"][1].update(summary="Success"))
        self.assertFalse(self.collect()["complete"])

    def test_all_twenty_shards_can_pass(self):
        for surface in nightly.SURFACES:
            for i in range(4):
                path = self.fixture(["CaughtMutant"], surface=surface, shard=f"{i}/4")
                def rename(data):
                    for mutant in data:
                        mutant["name"] = path.name
                self.change(path, "candidates.json", rename)
                self.change(path, "outcomes.json", lambda d: rename(
                    [entry["scenario"]["Mutant"] for entry in d["outcomes"][1:]]))
        self.assertTrue(self.collect(shards=4)["passed"])

    def test_duplicate_mutants_are_not_a_score(self):
        self.fixture(["CaughtMutant"], shard="0/2")
        self.fixture(["CaughtMutant"], shard="1/2")
        self.assertFalse(self.collect()["complete"])

    def test_different_test_commands_are_not_a_score(self):
        self.fixture(["CaughtMutant"], shard="0/2")
        path = self.fixture(["CaughtMutant"], shard="1/2")
        self.change(path, "run.json", lambda d: d["command"].append("--check"))
        self.assertTrue(any("inconsistent mutation or test command" in e
                            for e in self.collect()["errors"]))

    def test_1183_one_surface_s_shards_at_two_opt_levels_are_not_a_score(self):
        self.fixture(["CaughtMutant"], surface="numbers", shard="0/2")
        path = self.fixture(["CaughtMutant"], surface="numbers", shard="1/2")
        self.change(path, "candidates.json", lambda d: d[0].update(name="other"))
        self.change(path, "outcomes.json",
                    lambda d: d["outcomes"][1]["scenario"]["Mutant"].update(name="other"))
        self.assertEqual(self.collect()["errors"], [])
        self.assertEqual(self.collect()["test_opt_levels"], {"numbers": "0"})
        # The level in either field of the record; a record that names none ran at "0".
        for edit in (lambda d: d.update(test_opt_level="1"),
                     lambda d: d.update(build_environment={
                         nightly.TEST_OPT_LEVEL_VARIABLE: "1"})):
            with self.subTest(edit=edit):
                self.change(path, "run.json", lambda d: (d.pop("test_opt_level", None),
                                                         d.pop("build_environment", None)))
                self.change(path, "run.json", edit)
                result = self.collect()
                self.assertFalse(result["passed"])
                # The surface is held incomplete too: no file of it is scored whole.
                self.assertEqual({row["scope_complete"] for row in result["files"]}, {False})
                self.assertIn("('numbers', '1/2'): its tests ran at opt-level 1, another shard "
                              "of numbers at 0: one score joins no two levels", result["errors"])
        # Two surfaces at two levels, each whole, are one score.
        self.change(path, "run.json", lambda d: d.update(surface="beef"))
        self.assertEqual(self.collect()["test_opt_levels"], {"beef": "1", "numbers": "0"})
        self.assertNotIn("one score joins no two levels", " ".join(self.collect()["errors"]))

    def test_mixed_commits_are_not_a_score(self):
        self.fixture(["CaughtMutant"], shard="0/2")
        self.fixture(["CaughtMutant"], shard="1/2", commit="def456")
        self.assertIn("results must describe exactly one source commit", self.collect()["errors"])

    def test_wrong_tool_version_is_not_a_score(self):
        path = self.fixture(["CaughtMutant"])
        self.change(path, "outcomes.json", lambda d: d.update(cargo_mutants_version="unknown"))
        self.assertFalse(self.collect()["complete"])

    def test_lower_floor_requires_an_improvement_issue(self):
        self.fixture(["CaughtMutant", "MissedMutant"])
        with self.assertRaises(ValueError):
            self.collect(floors={self.file: {"percent": 50}})
        result = self.collect(floors={self.file: {
            "percent": 50, "issue": "https://github.com/Calhooon/bsv-rs/issues/81",
        }})
        self.assertTrue(result["passed"])

    def test_floors_are_read_from_the_ratchets_record(self):
        self.fixture(["CaughtMutant", "MissedMutant"])
        record = self.root.parent / f"{self.root.name}-ratchets.json"
        self.addCleanup(record.unlink)
        record.write_text(json.dumps({"schema": 1, "mutation_floors": {self.file: {
            "percent": 50, "issue": "https://github.com/Calhooon/bsv-rs/issues/602"}}}))
        output = self.root.parent / f"{self.root.name}-score.json"
        self.addCleanup(output.unlink)
        self.addCleanup(output.with_suffix(".md").unlink)
        with patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": ""}):
            args = argparse.Namespace(input=self.root, output=output,
                                      expected_shards=None, floors=record)
            # merkle_path.rs is a gate path: the record cannot lower it.
            self.assertEqual(nightly.report(args), 1)
            self.assertIn("a gate path carries no floor of its own",
                          json.loads(output.read_text())["errors"][0])
        self.assertTrue(nightly.is_gate_path("src/script/spend/bitwise.rs"))
        self.assertTrue(nightly.is_gate_path("src/transaction/beef_stream.rs"))
        self.assertFalse(nightly.is_gate_path("src/transaction/broadcaster.rs"))
        self.assertFalse(nightly.is_gate_path("src/wallet/wire/reader.rs"))
        record.write_text(json.dumps({"schema": 1}))
        self.assertEqual(nightly.load_floors(record), {})

    def test_the_beef_selection_runs_the_streams_603_files(self):
        # #685: the BEEF and the Merkle readers are one module's, so one set.
        for surface in ("beef", "merkle"):
            args = nightly.mutation_args(surface, "0/4")
            self.assertIn("--cargo-arg=--test=beef_stream_603_s3", args)
            self.assertIn("--cargo-arg=--test=beef_stream_603_s1", args)
            self.assertIn("--cargo-arg=--test=beef_stream", args)

    def test_603_the_wire_surface_compiles_the_tracing_gated_diagnostics_and_runs_its_sink(self):
        # #603: `src/wallet/wire/diagnostics.rs` is `mod diagnostics;` under
        # `#[cfg(feature = "tracing")]` and `tracing` is outside `full`, so under
        # `full,http` every mutant of it rewrote unbuilt text and read `missed`; its
        # kills live in `tests/wire_tracing_sink.rs`, a binary run apart (`APART`).
        def word(args):
            return args[args.index("--features") + 1]
        diagnostics = ["src/wallet/wire/diagnostics.rs"]
        for args in (nightly.mutation_args("wire", "0/1", diagnostics),
                     nightly.mutation_args("wire", "0/3"),
                     nightly.mutation_args("wire", "0/1", diagnostics, [])):
            self.assertEqual(word(args).split(","), ["full", "http", "tracing"])
            self.assertEqual(args.count("--cargo-arg=--test=wire_tracing_sink"), 1)
        # #601: the script surface builds the cursor's feature and the test doors the
        # differential and the peak pin compile under, nothing else.
        self.assertEqual(word(nightly.mutation_args("script", "0/4")),
                         "full,http,a8-read-in-place,internal-test-doors")
        self.assertNotIn("--cargo-arg=--test=wire_tracing_sink",
                         nightly.mutation_args("script", "0/4"))
        # #601 step 3: the differential and the peak pin, run apart in CI, ride on the
        # script surface, once each.
        for binary in ("script_read_in_place_differential_601", "script_read_in_place_peak_601"):
            self.assertEqual(nightly.mutation_args("script", "0/4")
                             .count(f"--cargo-arg=--test={binary}"), 1, binary)
        for surface in ("substrates", "beef", "merkle"):
            args = nightly.mutation_args(surface, "0/4")
            self.assertEqual(word(args), "full,http", surface)
            self.assertNotIn("--cargo-arg=--test=wire_tracing_sink", args, surface)
        # The selection keys by module and the wire and substrates surfaces are both
        # `wallet`'s: the sink rides on the surface, never in a file's set.
        import affected_tests
        self.assertIn("wire_tracing_sink", affected_tests.APART)
        chosen = nightly.selection(nightly.measured_files())
        self.assertFalse([f for f, t in chosen.items() if "wire_tracing_sink" in t])

    def test_a_file_whose_mutants_are_all_unviable_has_no_score(self):
        path = self.fixture(["CaughtMutant", "Unviable"])
        other = "src/transaction/merkle_path_extra.rs"
        def split(data):
            data[1]["file"] = other
        self.change(path, "candidates.json", split)
        self.change(path, "outcomes.json", lambda d: d["outcomes"][2]["scenario"]["Mutant"]
                    .update(file=other))
        self.change(path, "run.json", lambda d: d["files"].append(other))
        result = self.collect()
        row = {r["file"]: r for r in result["files"]}[other]
        self.assertTrue(result["passed"], result["errors"])
        self.assertIsNone(row["passed"])
        self.assertTrue(row["no_viable"])
        # A floor cannot be set on a file with nothing a test can catch.
        result = self.collect(floors={other: {
            "percent": 0, "issue": "https://github.com/Calhooon/bsv-rs/issues/602"}})
        self.assertIn(f"floor has no measured file: {other}", result["errors"])

    def test_corrupt_evidence_still_publishes_a_failure_report(self):
        path = self.fixture(["CaughtMutant"])
        (path / "outcomes.json").write_text("incomplete JSON")
        output = self.root / "score.json"
        record = self.root / "ratchets.json"
        record.write_text("{}")
        with patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": ""}):
            status = nightly.report(argparse.Namespace(
                input=self.root, output=output, expected_shards=None, floors=record))
        self.assertEqual(status, 1)
        self.assertFalse(json.loads(output.read_text())["complete"])
        self.assertTrue(output.with_suffix(".md").is_file())

    def test_files_without_mutants_are_explicit(self):
        path = self.fixture(["CaughtMutant"])
        self.change(path, "run.json", lambda d: d["files"].append("src/wallet/wire/mod.rs"))
        rows = self.collect()["files"]
        self.assertIsNone(rows[1]["passed"])
        self.assertIsNone(rows[1]["score_percent"])

    def test_artifact_omits_host_metadata_and_test_output(self):
        path = self.fixture(["CaughtMutant"])
        raw = path / "mutants.out"
        raw.mkdir()
        (raw / "diff").mkdir()
        (raw / "diff" / "mutant.diff").write_text("- true\n+ false\n")
        (raw / "lock.json").write_text("host metadata")
        (raw / "test.log").write_text("arbitrary test output")
        nightly.package(argparse.Namespace(run=path, output=self.root / "artifact"))
        files = {p.name for p in (self.root / "artifact").rglob("*") if p.is_file()}
        self.assertNotIn("lock.json", files)
        self.assertNotIn("test.log", files)
        self.assertIn("mutant.diff", files)

    def test_existing_output_cannot_reuse_stale_evidence(self):
        with self.assertRaises(FileExistsError):
            nightly.run(argparse.Namespace(output=self.root))


class EachShardsNewestAttempt(unittest.TestCase):
    """A shard's artifact names the run's attempt (`mutants-<label>-attempt-<n>`) and the score
    job downloads each into a folder of its own; the readers take, of each shard, its highest
    attempt's alone (`shard_manifests`). Merged into one folder, a re-run's files and its first
    attempt's overwrote each other file by file."""

    setUp = ScoreTests.setUp
    fixture = ScoreTests.fixture
    collect = ScoreTests.collect

    def attempt(self, outcomes, attempt, shard="0/1"):
        """A shard's packaged record, as the artifact of `attempt` downloads it."""
        path = self.fixture(outcomes, shard=shard)
        artifact = self.root / f"mutants-{path.name}-attempt-{attempt}"
        artifact.mkdir()
        path.rename(artifact / path.name)
        return artifact

    def test_a_shard_re_run_is_read_by_its_own_record_whichever_attempt_ended_green(self):
        self.attempt(["CaughtMutant", "MissedMutant"], 1)
        self.attempt(["CaughtMutant"] * 2, 2)
        result = self.collect()
        self.assertEqual(result["errors"], [])
        self.assertEqual((result["passed"], result["files"][0]["missed"]), (True, 0))
        # and a green first attempt re-run red is red
        for artifact in sorted(self.root.iterdir()):
            shutil.rmtree(artifact)
        self.attempt(["CaughtMutant"] * 2, 1)
        self.attempt(["CaughtMutant", "MissedMutant"], 2)
        result = self.collect()
        self.assertEqual((result["passed"], result["files"][0]["missed"]), (False, 1))

    def test_the_highest_attempt_is_read_by_its_number(self):
        self.attempt(["MissedMutant"] * 2, 10)
        self.attempt(["CaughtMutant"] * 2, 9)
        manifests = nightly.shard_manifests(self.root)
        self.assertEqual([m.relative_to(self.root).parts[0] for m in manifests],
                         ["mutants-merkle-0-1-attempt-10"])
        self.assertFalse(self.collect()["passed"])

    def test_a_shard_not_re_run_keeps_its_first_attempt(self):
        self.attempt(["CaughtMutant"], 1, shard="0/2")
        self.attempt(["MissedMutant"], 1, shard="1/2")
        self.attempt(["CaughtMutant"], 2, shard="1/2")
        self.assertEqual([m.relative_to(self.root).parts[0] for m in nightly.shard_manifests(self.root)],
                         ["mutants-merkle-0-2-attempt-1", "mutants-merkle-1-2-attempt-2"])
        self.assertFalse([e for e in self.collect()["errors"] if e.startswith("duplicate run")])

    def test_a_highest_attempt_holding_no_record_is_a_shard_with_no_evidence(self):
        self.attempt(["CaughtMutant"], 1)
        (self.root / "mutants-merkle-0-1-attempt-2").mkdir()
        self.assertEqual(nightly.shard_manifests(self.root), [])
        rows = nightly.unfinished_shards(self.root, [{"surface": "merkle", "shard": "0/1"}])
        self.assertEqual(len(rows), 1)
        self.assertIn("no evidence", json.dumps(rows))

    def test_a_record_under_no_attempts_folder_is_read_as_it_is(self):
        self.fixture(["CaughtMutant"])
        self.attempt(["CaughtMutant"], 1, shard="0/2")
        self.assertEqual(sorted(m.relative_to(self.root).parts[0] for m in nightly.shard_manifests(self.root)),
                         ["merkle-0-1", "mutants-merkle-0-2-attempt-1"])

    def test_the_workflow_names_each_shards_artifact_with_its_attempt_and_keeps_them_apart(self):
        workflow = (Path(__file__).resolve().parents[1] / "workflows" / "nightly.yml").read_text()
        uploads = re.findall(r"\n          name: (mutants-[^\n]*)\n", workflow)
        self.assertEqual(uploads, ["mutants-${{ matrix.label }}-attempt-${{ github.run_attempt }}"] * 2)
        self.assertIn("          pattern: mutants-*\n          path: ${{ runner.temp }}/mutation-results\n"
                      "          merge-multiple: false\n", workflow)
        self.assertNotIn("merge-multiple: true", workflow)
        self.assertIn('nightly_mutants.py report \\\n            --input "$RUNNER_TEMP/mutation-results"', workflow)


class TheTestBinaryWhereverCargoWroteIt1346(unittest.TestCase):
    """A log's test binary is read from cargo's `Running` line in both folders cargo writes
    test executables to: `debug/deps` before cargo 1.100, `debug/build/<package>/<hash>/out`
    since; a build script and the compiler's own lines name none."""

    def names(self, text):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "0.log"
            path.write_text(text)
            return nightly.log_names(path)

    def test_the_binary_under_deps_and_under_the_build_folder_1346(self):
        for log in (
            "     Running `/home/runner/target/debug/build/x-1/build-script-build`\n"
            "     Running `/home/runner/target/debug/deps/wire_codec-1a2b '--skip=x'`\n",
            "     Running `/home/runner/.rustup/toolchains/x/bin/rustc --crate-name wire_codec "
            "--out-dir /home/runner/target/debug/build/bsv-rs/1a2b/out`\n"
            "     Running `/home/runner/target/debug/build/bsv-rs/1a2b/out/wire_codec-1a2b '--skip=x'`\n"
            "     Running `/home/runner/target/debug/build/bsv-rs/3c4d/out/build_script_build`\n",
        ):
            with self.subTest(log=log):
                self.assertEqual(self.names(log)["binary"], "wire_codec-1a2b")


class TimeoutReRun781(unittest.TestCase):
    """#781 (the keeper's word of 2026-11-04 15:2xZ): a mutant that times out is re-run
    once alone; a second timeout is a row outside the denominator, never a survivor nor a
    kill. The witness: a file floored at 100 with one injected timeout."""

    FILE = "src/wallet/wire/encoding.rs"
    NAME = "src/wallet/wire/encoding.rs:9:5: replace f -> usize with 1"
    # Literals, not the module's names, so the evidence reads on a tree before #781.
    MARK, METHOD = 1, "re-run once alone (#781)"

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "shards"
        self.floors = Path(self.temp.name) / "ratchets.json"
        nightly.write_json(self.floors, {"mutation_floors": {self.FILE: {"percent": 100}}})

    @staticmethod
    def mutant(name, file=FILE):
        line = int(name.split(":")[1])
        return {"file": file, "name": name, "span": {"start": {"line": line, "column": 5}},
                "genre": "FnValue", "replacement": "1", "function": {"function_name": "f"}}

    @staticmethod
    def outcomes(entries, seconds=60.0):
        def phases(took):
            return [{"phase": "Build", "duration": 10.0}, {"phase": "Test", "duration": took}]
        counts = Counter(nightly.OUTCOMES[summary] for _, summary in entries)
        return {"cargo_mutants_version": "27.1.0", "start_time": "2026-11-04T01:00:00Z",
                "end_time": "2026-11-04T02:00:00Z", "total_mutants": len(entries),
                **{kind: counts[kind] for kind in nightly.OUTCOMES.values()},
                "outcomes": [{"scenario": "Baseline", "summary": "Success",
                              "phase_results": phases(30.0)}] + [
                    {"scenario": {"Mutant": mutant}, "summary": summary,
                     "log_path": f"log/{i}.log", "phase_results": phases(seconds)}
                    for i, (mutant, summary) in enumerate(entries)]}

    def shard(self, rerun="Timeout", method=True, label="wire-0-1", shard="0/1"):
        """Three kills and one timeout in the pass; `rerun` the lone re-run's outcome
        (None: the method's mark without its re-run)."""
        path = self.root / label
        path.mkdir(parents=True)
        kills = [self.mutant(f"{self.FILE}:{i}:5: replace g with {i}") for i in (1, 2, 3)]
        hung = self.mutant(self.NAME)
        nightly.write_json(path / "candidates.json", kills + [hung])
        nightly.write_json(path / "outcomes.json", self.outcomes(
            [(m, "CaughtMutant") for m in kills] + [(hung, "Timeout")], seconds=360.0))
        metadata = {"surface": "wire", "shard": shard, "commit": "c" * 40, "exit_code": 3,
                    "files": [self.FILE], "command": ["cargo", "mutants", "--shard", shard]}
        if method:
            metadata["timeout_rerun"] = self.MARK
            metadata["reruns"] = []
        if method and rerun is not None:
            again = path / "rerun" / "0"
            again.mkdir(parents=True)
            nightly.write_json(again / "outcomes.json",
                               self.outcomes([(hung, rerun)], seconds=380.0))
            kind = nightly.OUTCOMES[rerun]
            metadata["reruns"] = [{
                "index": 0, "file": self.FILE, "mutant": self.NAME,
                "method": self.METHOD, "exit_code": 3 if kind == "timeout" else 0,
                "command": [], "pass": {"outcome": "timeout", "seconds": 370.0,
                                        "log": "log/3.log", "test_timeout": 360.0,
                                        "named": None},
                "rerun": {"outcome": kind, "seconds": 390.0, "log": "log/0.log",
                          "test_timeout": 380.0,
                          "named": {"binary": "wire_codec-1a2b",
                                    "tests": ["a_frame_that_never_ends"]}}}]
        nightly.write_json(path / "run.json", metadata)
        return path

    def report(self):
        output = Path(self.temp.name) / "score.json"
        with patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": ""}), \
                patch("sys.stdout", new=io.StringIO()):
            status = nightly.report(argparse.Namespace(
                input=self.root, output=output, expected_shards=None, floors=self.floors))
        return status, json.loads(output.read_text()), output.with_suffix(".md").read_text()

    def test_781_a_floor_at_100_with_a_second_timeout_passes_and_writes_the_row(self):
        self.shard("Timeout")
        status, result, markdown = self.report()
        row = result["files"][0]
        self.assertEqual(status, 0, result["errors"])
        self.assertTrue(result["passed"])
        self.assertEqual((row["caught"], row["missed"], row["timeout"], row["viable"]),
                         (3, 0, 1, 3))
        self.assertEqual((row["score_percent"], row["passed"]), (100, True))
        self.assertEqual(result["timeouts"], [{
            "file": self.FILE, "mutant": self.NAME, "shard": "wire 0/1",
            "method": self.METHOD, "pass_seconds": 370.0, "rerun_seconds": 390.0,
            "pass_limit": 360.0, "rerun_limit": 380.0,
            "binary": "wire_codec-1a2b", "tests": ["a_frame_that_never_ends"]}])
        self.assertIn("Score = caught / (caught + missed)", markdown)
        self.assertIn(f"| `{self.FILE}` | `{self.NAME}` | wire 0/1 | 370.0, 360.0 "
                      f"| 390.0, 380.0 |", markdown)

    def test_781_a_timeout_caught_alone_reads_caught(self):
        self.shard("CaughtMutant")
        status, result, _ = self.report()
        row = result["files"][0]
        self.assertEqual(status, 0, result["errors"])
        self.assertEqual((row["caught"], row["timeout"], row["viable"]), (4, 0, 4))
        self.assertEqual(result["timeouts"], [])

    def test_781_a_timeout_missed_alone_reads_missed(self):
        self.shard("MissedMutant")
        status, result, _ = self.report()
        row = result["files"][0]
        self.assertEqual(status, 1)
        self.assertEqual((row["caught"], row["missed"], row["timeout"], row["viable"]),
                         (3, 1, 0, 4))
        self.assertEqual((row["score_percent"], row["passed"]), (75, False))

    def test_781_a_timeout_without_its_lone_re_run_fails_closed(self):
        self.shard(None)
        status, result, _ = self.report()
        self.assertEqual(status, 1)
        self.assertFalse(result["complete"])
        self.assertIn(f"('wire', '0/1'): timeout without its lone re-run: {self.NAME}",
                      result["errors"])

    def test_781_evidence_before_the_method_keeps_the_old_rule(self):
        self.shard(method=False)
        status, result, markdown = self.report()
        row = result["files"][0]
        self.assertEqual(status, 1)
        self.assertTrue(result["complete"])
        self.assertEqual((row["timeout"], row["viable"], row["score_percent"]), (1, 4, 75))
        self.assertIn("Score = caught / (caught + missed + timeout)", markdown)

    def test_781_shards_under_two_rules_fail_closed(self):
        self.shard("Timeout")
        self.shard(method=False, label="wire-1-2", shard="1/2")
        result = nightly.collect(self.root, None, {})
        self.assertIn("shards judged under different timeout rules (#781): "
                      "some ran the lone re-run, some did not", result["errors"])

    def test_781_a_re_run_that_ran_more_than_its_mutant_fails_closed(self):
        path = self.shard("Timeout")
        data = json.loads((path / "rerun" / "0" / "outcomes.json").read_text())
        extra = self.mutant(f"{self.FILE}:20:5: delete field x")
        data["outcomes"].append({"scenario": {"Mutant": extra}, "summary": "CaughtMutant"})
        nightly.write_json(path / "rerun" / "0" / "outcomes.json", data)
        result = nightly.collect(self.root, None, {})
        self.assertIn(f"('wire', '0/1'): lone re-run of {self.NAME} did not run it alone",
                      result["errors"])

    def test_781_the_lone_command_drops_the_sharding_and_names_the_mutant_and_its_line(self):
        command = ["cargo", "mutants", "--no-shuffle", "--sharding", "round-robin",
                   "--shard", "3/8", "--file", "src/script/**/*.rs", "--cargo-arg=--lib"]
        name = "src/script/script.rs:708:13: replace += with *= in Snapshot<'a>::read"
        lone = nightly.lone_command(command, {"name": name}, Path("/r/line.diff"))
        self.assertEqual(lone, [
            "cargo", "mutants", "--no-shuffle", "--file", "src/script/**/*.rs",
            "--cargo-arg=--lib", "--re",
            r"^src/script/script\.rs:708:13: replace \+= with \*= in Snapshot<'a>::read$",
            "--in-diff", "/r/line.diff"])

    def test_781_the_shard_re_runs_each_timeout_alone_and_packages_its_evidence(self):
        root = Path(self.temp.name) / "run"
        (root / "mutants.out" / "log").mkdir(parents=True)
        source = Path(self.temp.name) / "src.rs"
        source.write_text("fn f() -> usize {\n    0\n}\n")
        hung = self.mutant(f"{source}:2:5: replace f -> usize with 1", file=str(source))
        kill = self.mutant(f"{source}:1:1: replace f with 2", file=str(source))
        nightly.write_json(root / "mutants.out" / "outcomes.json", self.outcomes(
            [(kill, "CaughtMutant"), (hung, "Timeout")]))
        (root / "mutants.out" / "log" / "1.log").write_text("the pass's log\n")
        calls = []

        def cargo_mutants(command, **_):
            calls.append(command)
            out = Path(command[command.index("--output") + 1]) / "mutants.out"
            (out / "log").mkdir(parents=True)
            nightly.write_json(out / "outcomes.json", self.outcomes([(hung, "Timeout")]))
            (out / "log" / "0.log").write_text(
                "     Running `/home/runner/target/debug/build/x-1/build-script-build`\n"
                "     Running `/home/runner/target/debug/deps/wire_codec-1a2b '--skip=x'`\n"
                "test a_frame_that_never_ends has been running for over 60 seconds\n")
            (out / "debug.log").write_text("INFO timeouts.rs:68: Auto-set test timeout to 380s\n")
            (out / "lock.json").write_text("host metadata")
            return subprocess.CompletedProcess(command, 3)

        with patch("subprocess.run", side_effect=cargo_mutants), \
                patch("sys.stdout", new=io.StringIO()):
            reruns, status = nightly.lone_reruns(
                root, ["cargo", "mutants", "--shard", "1/2"], nightly.timeout_args("wire"), {})
        self.assertEqual(status, 0)
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][calls[0].index("--re") + 1], nightly.exact_name(hung["name"]))
        self.assertNotIn("--shard", calls[0])
        self.assertEqual((root / "rerun" / "0" / "line.diff").read_text(),
                         f"--- a/{source}\n+++ b/{source}\n@@ -2,1 +2,1 @@\n-    0\n+    0\n")
        self.assertEqual(reruns[0]["rerun"]["outcome"], "timeout")
        self.assertEqual(reruns[0]["rerun"]["named"],
                         {"binary": "wire_codec-1a2b", "tests": ["a_frame_that_never_ends"]})
        self.assertEqual(reruns[0]["rerun"]["test_timeout"], 380.0)
        nightly.write_json(root / "run.json", {"reruns": reruns})
        nightly.write_json(root / "candidates.json", [])
        nightly.package(argparse.Namespace(run=root, output=Path(self.temp.name) / "artifact"))
        kept = Path(self.temp.name) / "artifact" / "run" / "rerun" / "0"
        # No log (host paths, the rustc line, libtest's output): its reading is `named`.
        self.assertEqual(sorted(str(p.relative_to(kept)) for p in kept.rglob("*") if p.is_file()),
                         ["line.diff", "outcomes.json"])

    def test_781_the_record_lists_a_second_timeout_as_a_row_not_a_survivor(self):
        import mutants_record as record
        run_dir = Path(self.temp.name)
        self.shard("Timeout")
        nightly.write_json(run_dir / "jobs.json", [{
            "name": "Mutants (wire, 0/1)", "status": "completed", "conclusion": "success",
            "started_at": "2026-11-04T00:58:00Z", "completed_at": "2026-11-04T03:10:00Z"}])
        found = record.survivors(run_dir)
        self.assertEqual(found[self.NAME]["outcome"], "timeout")
        self.assertEqual(found[self.NAME]["pass_outcome"], "timeout")
        self.assertEqual([m for m in found.values() if m["outcome"] in record.survived("rerun")],
                         [])
        shards = record.shard_rows(run_dir)
        self.assertEqual((shards[0]["caught"], shards[0]["missed"], shards[0]["timeout"]),
                         (3, 0, 1))
        # The pass's 370 s and the re-run's 390 s under their own heading, not survived.
        self.assertEqual(shards[0]["minutes_by_outcome"],
                         {"baseline": 0.7, "caught": 18.5, "survived": 0.0, "unviable": 0.0,
                          "timed_out": 12.7, "rerun_baseline": 0.7})
        term = record.survivor_term(shards)["wire"]
        self.assertEqual((term["survived"], term["timed_out"], term["minutes_per_timeout"]),
                         (0, 1, 12.7))
        self.assertEqual(term["survivor_share_of_viable"], 0.0)

    # The strength read of c32facb9 (2026-11-04): a witness for each fail-closed line
    # that a one-line mutation of the judge left green.

    def errors_with(self, edit=None, rerun="Timeout", record=None):
        """The witness's errors after `edit(metadata, outcomes)` on its lone re-run."""
        path = self.shard(rerun)
        metadata = json.loads((path / "run.json").read_text())
        again = json.loads((path / "rerun" / "0" / "outcomes.json").read_text())
        if record is not None:
            metadata["reruns"][0]["rerun"]["outcome"] = record
        if edit:
            edit(metadata, again)
        nightly.write_json(path / "run.json", metadata)
        nightly.write_json(path / "rerun" / "0" / "outcomes.json", again)
        return nightly.collect(self.root, None, {})["errors"]

    def test_781_strength_a_red_re_timed_baseline_is_refused(self):
        def red(_, again):
            again["outcomes"][0]["summary"] = "Failure"
        self.assertIn(f"('wire', '0/1'): lone re-run of {self.NAME} has no re-timed baseline",
                      self.errors_with(red))

    def test_781_strength_an_unviable_re_run_is_refused(self):
        self.assertIn(f"('wire', '0/1'): lone re-run of {self.NAME} reads Unviable, "
                      f"its record unviable", self.errors_with(rerun="Unviable"))

    def test_781_strength_the_re_run_s_outcome_must_be_its_record_s(self):
        self.assertIn(f"('wire', '0/1'): lone re-run of {self.NAME} reads CaughtMutant, "
                      f"its record timeout", self.errors_with(rerun="CaughtMutant",
                                                              record="timeout"))

    def test_781_strength_a_record_naming_another_file_or_mutant_is_refused(self):
        def elsewhere(metadata, _):
            metadata["reruns"][0]["file"] = "src/wallet/wire/framing.rs"
        errors = self.errors_with(elsewhere)
        self.assertIn(f"('wire', '0/1'): lone re-run of {self.NAME} did not run it alone", errors)
        self.assertIn(f"('wire', '0/1'): timeout without its lone re-run: {self.NAME}", errors)

    def test_781_strength_a_re_run_of_a_mutant_its_pass_did_not_time_out_is_refused(self):
        kill = f"{self.FILE}:1:5: replace g with 1"
        def of_a_kill(metadata, again):
            metadata["reruns"][0]["mutant"] = kill
            again["outcomes"][1]["scenario"]["Mutant"] = self.mutant(kill)
        self.assertIn(f"('wire', '0/1'): a lone re-run of a mutant its pass did not time out: "
                      f"{kill}", self.errors_with(of_a_kill))

    def test_781_strength_the_re_run_s_exit_code_is_read(self):
        def failed(metadata, _):
            metadata["reruns"][0]["exit_code"] = 101
        self.assertIn(f"('wire', '0/1'): lone re-run of {self.NAME} failed (101)",
                      self.errors_with(failed))

    def test_781_strength_an_unfinished_re_run_is_refused(self):
        def unfinished(_, again):
            again["end_time"] = None
        self.assertIn(f"('wire', '0/1'): lone re-run of {self.NAME} unfinished or another tool",
                      self.errors_with(unfinished))

    def test_781_strength_two_re_runs_of_one_mutant_are_refused(self):
        def twice(metadata, _):
            metadata["reruns"].append(dict(metadata["reruns"][0]))
        self.assertIn(f"('wire', '0/1'): two lone re-runs of {self.NAME}", self.errors_with(twice))

    def test_781_strength_an_unknown_mark_is_refused(self):
        def other(metadata, _):
            metadata["timeout_rerun"] = 2
        self.assertIn("('wire', '0/1'): unknown timeout method 2", self.errors_with(other))

    # What a pass's file may be and give no verdict (#1639): `null`, a text that does not
    # parse, an empty file, a list, an object whose `outcomes` is no list, no file.
    NOT_WHOLE = ("null", '{"outcomes": [', "", "[]", '{"outcomes": null}', None)

    def test_the_score_refuses_a_one_pass_file_that_does_not_read_whole_in_words_1639(self):
        path = self.shard("CaughtMutant")
        for text in self.NOT_WHOLE[:5]:
            with self.subTest(text=text):
                (path / "outcomes.json").write_text(text)
                self.assertIn(
                    "('wire', '0/1'): its outcomes.json does not read whole: the pass gives no "
                    "verdict, and no mutant of it is read as judged",
                    nightly.collect(self.root, None, {})["errors"])

    def test_the_score_refuses_a_lone_re_run_s_file_that_does_not_read_whole_in_words_1639(self):
        path = self.shard("CaughtMutant")
        for text in self.NOT_WHOLE[:5]:
            with self.subTest(text=text):
                (path / "rerun" / "0" / "outcomes.json").write_text(text)
                errors = nightly.collect(self.root, None, {})["errors"]
                self.assertIn(
                    f"('wire', '0/1'): lone re-run of {self.NAME}: its outcomes.json does not "
                    f"read whole: the pass gives no verdict, and no mutant of it is read as "
                    f"judged", errors)
                # No verdict of the re-run: its timeout stands without one, never a kill.
                self.assertIn(f"('wire', '0/1'): timeout without its lone re-run: {self.NAME}",
                              errors)

    def test_a_one_pass_shard_fails_on_a_file_it_cannot_read_and_re_runs_nothing_1639(self):
        root = Path(self.temp.name) / "run"
        (root / "mutants.out").mkdir(parents=True)
        for text in self.NOT_WHOLE:
            with self.subTest(text=text):
                if text is None:
                    (root / "mutants.out" / "outcomes.json").unlink()
                else:
                    (root / "mutants.out" / "outcomes.json").write_text(text)
                with patch("subprocess.run", side_effect=AssertionError("a re-run")), \
                        patch("sys.stdout", new=io.StringIO()) as printed:
                    found = nightly.lone_reruns(root, ["cargo", "mutants", "--shard", "0/1"],
                                                nightly.timeout_args("wire"), {})
                self.assertEqual(found, ([], 1))
                self.assertIn("::error::the shard's pass: its outcomes.json "
                              + ("is missing" if text is None else "does not read whole"),
                              printed.getvalue())

    def test_a_re_run_whose_file_cannot_be_read_fails_the_shard_with_no_outcome_1639(self):
        source = Path(self.temp.name) / "src.rs"
        source.write_text("fn f() -> usize {\n    0\n}\n")
        hung = self.mutant(f"{source}:2:5: replace f -> usize with 1", file=str(source))
        for index, text in enumerate(self.NOT_WHOLE):
            with self.subTest(text=text):
                root = Path(self.temp.name) / f"run{index}"
                (root / "mutants.out").mkdir(parents=True)
                nightly.write_json(root / "mutants.out" / "outcomes.json",
                                   self.outcomes([(hung, "Timeout")]))

                def cargo_mutants(command, text=text, **_):
                    out = Path(command[command.index("--output") + 1]) / "mutants.out"
                    out.mkdir(parents=True)
                    if text is not None:
                        (out / "outcomes.json").write_text(text)
                    return subprocess.CompletedProcess(command, 0)

                with patch("subprocess.run", side_effect=cargo_mutants), \
                        patch("sys.stdout", new=io.StringIO()) as printed:
                    reruns, status = nightly.lone_reruns(
                        root, ["cargo", "mutants", "--shard", "0/1"],
                        nightly.timeout_args("wire"), {})
                self.assertEqual(status, 1)
                self.assertEqual([r["rerun"]["outcome"] for r in reruns], [None])
                self.assertIn("::error::re-run 0: its outcomes.json "
                              + ("is missing" if text is None else "does not read whole"),
                              printed.getvalue())

    def run_shard(self, pass_code=3, rerun_code=3, surface="wire"):
        """`run` on one shard whose pass times one mutant out, cargo and git faked: the
        mark read from `run.json` when the pass starts (and the environment of each cargo
        command, `seen["environments"]`), every command, the status."""
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(self.temp.name)
        source = Path("src.rs")
        source.write_text("fn f() -> usize {\n    0\n}\n")
        hung = self.mutant(f"{source}:2:5: replace f -> usize with 1", file=str(source))
        output, seen, calls = Path(self.temp.name) / "run", {}, []

        def cargo(command, stdout=None, env=None, **_):
            calls.append(command)
            seen.setdefault("environments", []).append(env)
            if "--list" in command:
                stdout.write(json.dumps([hung]))
                return subprocess.CompletedProcess(command, 0)
            out = Path(command[command.index("--output") + 1]) / "mutants.out"
            out.mkdir(parents=True)
            if "--shard" in command:
                seen["mark"] = json.loads((output / "run.json").read_text()).get("timeout_rerun")
            nightly.write_json(out / "outcomes.json", self.outcomes([(hung, "Timeout")]))
            return subprocess.CompletedProcess(command, pass_code if "--shard" in command
                                               else rerun_code)

        shard = ["cargo", "mutants", "--sharding", "round-robin", "--shard", "0/1"]
        with patch("subprocess.run", side_effect=cargo), \
                patch("subprocess.check_output", return_value="c" * 40), \
                patch.object(nightly, "mutation_args", return_value=shard), \
                patch("sys.stdout", new=io.StringIO()):
            # The one-pass path (#705 keeps it for `--stages 1`): #781's re-run on its pass.
            status = nightly.run(argparse.Namespace(
                output=output, file=[str(source)], plan=None, surface=surface, shard="0/1",
                commit=None, stages=1))
        return status, seen, calls, json.loads((output / "run.json").read_text())

    def test_1183_a_number_shard_s_cargo_runs_its_tests_at_opt_level_one_and_says_so(self):
        variable = nightly.TEST_OPT_LEVEL_VARIABLE
        for job, surface, level in ((None, "numbers", "1"), ("2", "numbers", "1"),
                                    (None, "wire", None), ("2", "wire", "2")):
            with self.subTest(job=job, surface=surface):
                shutil.rmtree(Path(self.temp.name) / "run", ignore_errors=True)
                held = {k: v for k, v in os.environ.items() if k != variable}
                with patch.dict(os.environ, {**held, **({variable: job} if job else {})},
                                clear=True):
                    _, seen, calls, metadata = self.run_shard(surface=surface)
                # Every command of the shard (its listing, its pass, its lone re-run) has
                # the surface's level, the job's where the surface sets none.
                self.assertEqual(len(seen["environments"]), len(calls))
                self.assertEqual({(env or {}).get(variable) for env in seen["environments"]},
                                 {level})
                self.assertEqual(metadata["test_opt_level"], level or "0")
                self.assertEqual(metadata["build_environment"][variable], level)
                self.assertEqual(nightly.test_opt_level(metadata), level or "0")

    def test_781_strength_run_writes_the_mark_before_the_pass(self):
        status, seen, calls, metadata = self.run_shard()
        self.assertEqual(seen["mark"], 1)
        self.assertEqual(metadata["timeout_rerun"], 1)
        self.assertEqual((status, metadata["exit_code"], len(metadata["reruns"])), (3, 3, 1))

    def test_781_strength_the_lone_command_carries_the_shard_s_limits(self):
        _, _, calls, _ = self.run_shard()
        lone = calls[-1]
        self.assertNotIn("--shard", lone)
        # Each once: `run` stores the pass's command with its limits, and clap refuses an
        # option given twice (the lone command composed through `run`, not by hand).
        self.assertEqual([lone.count(flag) for flag in (
            "--minimum-test-timeout", "--timeout-multiplier", "--build-timeout", "--jobs",
            "--output")], [1, 1, 1, 1, 1])
        pairs = {lone[i]: lone[i + 1] for i in range(len(lone) - 1)}
        self.assertEqual({flag: pairs.get(flag) for flag in (
            "--minimum-test-timeout", "--timeout-multiplier", "--build-timeout", "--jobs")},
            {"--minimum-test-timeout": str(nightly.MINIMUM_TEST_TIMEOUT["wire"]),
             "--timeout-multiplier": str(nightly.TEST_TIMEOUT_MULTIPLIER),
             "--build-timeout": "300", "--jobs": "1"})
        # The pass's limits are the same words.
        self.assertEqual(calls[1][calls[1].index("--minimum-test-timeout"):
                                  calls[1].index("--output")], nightly.timeout_args("wire"))

    def test_781_strength_a_failed_re_run_is_the_run_s_status(self):
        status, _, _, metadata = self.run_shard(rerun_code=101)
        self.assertEqual((status, metadata["exit_code"]), (101, 3))
        self.assertEqual(metadata["reruns"][0]["exit_code"], 101)

    def test_781_strength_a_failed_pass_runs_no_re_run(self):
        status, _, calls, metadata = self.run_shard(pass_code=1)
        self.assertEqual((status, len(calls)), (1, 2))
        self.assertNotIn("reruns", metadata)

    def test_781_strength_no_mutant_log_is_packaged(self):
        for outcome in ("Timeout", "CaughtMutant"):
            with self.subTest(outcome=outcome):
                run = Path(self.temp.name) / f"run-{outcome}"
                where = run / "rerun" / "0"
                (where / "mutants.out" / "log").mkdir(parents=True)
                (where / "line.diff").write_text("--- a/x\n")
                nightly.write_json(where / "mutants.out" / "outcomes.json", {})
                (where / "mutants.out" / "log" / "0.log").write_text(
                    "Running `/home/runner/target/debug/deps/wire_codec-1a2b`\n")
                (where / "mutants.out" / "debug.log").write_text("host\n")
                nightly.write_json(run / "run.json", {"reruns": [{
                    "index": 0, "rerun": {"outcome": nightly.OUTCOMES[outcome],
                                          "log": "log/0.log"}}]})
                nightly.write_json(run / "candidates.json", [])
                artifact = Path(self.temp.name) / f"artifact-{outcome}"
                nightly.package(argparse.Namespace(run=run, output=artifact))
                kept = sorted(str(p.relative_to(artifact / run.name))
                              for p in (artifact / run.name).rglob("*") if p.is_file())
                self.assertEqual(kept, ["candidates.json", "rerun/0/line.diff",
                                        "rerun/0/outcomes.json", "run.json"])

    def test_781_strength_the_previous_record_s_survivors_read_under_its_own_rule(self):
        import mutants_record as record
        before = {"src/script/a.rs": {"missed": 1, "timeout": 2},
                  "src/wallet/b.rs": {"missed": 3, "timeout": 4}}
        self.assertEqual(record.previous_survivors({}, before), 10)
        self.assertEqual(record.previous_survivors({}, before, gate=True), 3)
        self.assertEqual(record.previous_survivors({"timeout_rule": "rerun"}, before), 4)
        self.assertEqual(record.previous_survivors({"timeout_rule": "rerun"}, before, True), 1)

    def test_781_strength_every_metacharacter_a_name_carries_is_escaped(self):
        import re
        name = r"src/a.rs:1:2: replace f(x) <T> + * | [i] . ? ^ $ {n} \ with -~#&"
        self.assertEqual(nightly.exact_name(name),
                         r"^src/a\.rs:1:2: replace f\(x\) <T> \+ \* \| \[i\] \. \? \^ \$ "
                         r"\{n\} \\ with \-\~\#\&$")
        # `<` and `>` stay as they are: Rust's `regex::escape` leaves them, and `\<`, `\>`
        # are word boundaries since regex 1.10.
        self.assertTrue(re.fullmatch(nightly.exact_name(name), name))

    # The keeper's word of 2026-11-04 16:1xZ, refined: a timeout-only file is UNJUDGED.
    OTHER = "src/wallet/wire/framing.rs"
    OTHER_NAME = "src/wallet/wire/framing.rs:4:5: replace h -> usize with 0"

    # The keeper's word of 16:2xZ: a gate path is floored (GATE_FLOOR), never unclaimed.
    GATE = "src/script/spend/key_point.rs"
    GATE_NAME = "src/script/spend/key_point.rs:4:5: replace h -> usize with 0"

    def split_shard(self, rerun="Timeout", gate=False):
        """The witness's shard with its hung mutant moved to OTHER (`gate`: to GATE): its
        one mutant timed out in the pass and, under `rerun`, again alone (Unviable: the
        compiler's)."""
        if gate:
            self.OTHER, self.OTHER_NAME = self.GATE, self.GATE_NAME
        path = self.shard("Timeout")
        hung = self.mutant(self.OTHER_NAME, file=self.OTHER)
        candidates = json.loads((path / "candidates.json").read_text())
        nightly.write_json(path / "candidates.json", candidates[:3] + [hung])
        outcomes = json.loads((path / "outcomes.json").read_text())
        outcomes["outcomes"][4]["scenario"]["Mutant"] = hung
        if rerun == "Unviable":
            outcomes["outcomes"][4]["summary"] = "Unviable"
            outcomes["timeout"], outcomes["unviable"] = 0, 1
        nightly.write_json(path / "outcomes.json", outcomes)
        metadata = json.loads((path / "run.json").read_text())
        metadata["files"].append(self.OTHER)
        if rerun == "Unviable":
            metadata["reruns"] = []
            shutil.rmtree(path / "rerun")
        else:
            metadata["reruns"][0].update(file=self.OTHER, mutant=self.OTHER_NAME)
            again = json.loads((path / "rerun" / "0" / "outcomes.json").read_text())
            again["outcomes"][1]["scenario"]["Mutant"] = hung
            nightly.write_json(path / "rerun" / "0" / "outcomes.json", again)
        nightly.write_json(path / "run.json", metadata)

    def other_row(self, result):
        return {row["file"]: row for row in result["files"]}[self.OTHER]

    def test_781_an_unfloored_timeout_only_file_fails_on_the_default_floor(self):
        # The keeper's word of 16:2xZ: the default the judge reds a file elsewhere below
        # (GATE_FLOOR, no `mutation_floors` entry) is a number the night enforces.
        import mutants_record as record
        self.split_shard("Timeout")
        status, result, markdown = self.report()
        row = self.other_row(result)
        self.assertEqual(status, 1)
        self.assertTrue(result["complete"])
        self.assertEqual(result["errors"], [f"floor has no measured file: {self.OTHER}"])
        self.assertEqual((row["generated"], row["timeout"], row["viable"]), (1, 1, 0))
        self.assertTrue(row.get("unjudged"))
        self.assertIs(row["passed"], False)
        self.assertFalse(row["no_viable"])
        self.assertIn(f"| `{self.OTHER}` | 0 | 0 | 1 | 0 | n/a | 80% | FAIL |", markdown)
        self.assertNotIn("NO VIABLE MUTANTS |", markdown)
        self.assertEqual([r["mutant"] for r in result["timeouts"]], [self.OTHER_NAME])
        self.assertEqual(record.status(row), "FAIL")
        # UNJUDGED and green is a carried row's alone (`merge`: the night reds no carried
        # figure), counted apart under the re-run rule.
        self.assertEqual(record.status(dict(row, passed=None)), "UNJUDGED")
        self.assertIn("UNJUDGED", record.statuses("rerun"))
        self.assertNotIn("UNJUDGED", record.statuses("counted"))

    def test_781_a_timeout_only_gate_path_is_floored_and_fails(self):
        import mutants_record as record
        self.split_shard("Timeout", gate=True)
        self.assertTrue(nightly.is_gate_path(self.OTHER))
        status, result, markdown = self.report()
        row = self.other_row(result)
        self.assertEqual(status, 1)
        self.assertTrue(result["complete"])
        self.assertEqual(result["errors"], [f"floor has no measured file: {self.OTHER}"])
        self.assertTrue(row.get("unjudged"))
        self.assertIs(row["passed"], False)
        self.assertEqual(row["floor_percent"], nightly.GATE_FLOOR)
        self.assertIn(f"| `{self.OTHER}` | 0 | 0 | 1 | 0 | n/a | 80% | FAIL |", markdown)
        self.assertEqual(record.status(row), "FAIL")

    def test_781_a_floored_timeout_only_file_fails_on_its_floor_alone(self):
        nightly.write_json(self.floors, {"mutation_floors": {
            self.FILE: {"percent": 100}, self.OTHER: {"percent": 100}}})
        self.split_shard("Timeout")
        status, result, markdown = self.report()
        row = self.other_row(result)
        self.assertEqual(status, 1)
        self.assertTrue(result["complete"])
        self.assertIs(row["passed"], False)
        self.assertEqual(result["errors"], [f"floor has no measured file: {self.OTHER}"])
        self.assertIn(f"| `{self.OTHER}` | 0 | 0 | 1 | 0 | n/a | 100% | FAIL |", markdown)

    def test_781_a_file_the_compiler_refuses_whole_stays_no_viable_under_the_re_run(self):
        self.split_shard("Unviable")
        status, result, markdown = self.report()
        row = self.other_row(result)
        self.assertEqual(status, 0, result["errors"])
        self.assertEqual(result["timeout_rule"], "rerun")
        self.assertTrue(row["no_viable"])
        self.assertFalse(row.get("unjudged", False))
        self.assertIn(f"| `{self.OTHER}` | 0 | 0 | 0 | 1 | n/a | 80% | NO VIABLE MUTANTS |",
                      markdown)


class PinIsTheDispatchCommit(unittest.TestCase):
    """#629: a run dispatched at A whose pin job dequeues after B lands measures A."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.repo = Path(self.temp.name)
        environment = {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
                       "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
                       "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid"}
        self.git_env = dict(os.environ, **environment)
        self.git("init", "-q", "-b", "beta")
        self.dispatched = self.commit("A")
        # The line moves on (B lands) after the dispatch and before the pin job.
        self.landed = self.commit("B")
        self.git("update-ref", "refs/remotes/origin/beta", self.landed)
        self.git("checkout", "-q", "-b", "side", self.dispatched)
        self.off_line = self.commit("C")
        self.output = self.repo / "github_output"
        patcher = patch.dict(os.environ, {"GITHUB_OUTPUT": str(self.output)})
        patcher.start()
        self.addCleanup(patcher.stop)

    def git(self, *args):
        return nightly.subprocess.check_output(["git", *args], cwd=self.repo, text=True,
                                               env=self.git_env).strip()

    def commit(self, message):
        self.git("commit", "-q", "--allow-empty", "-m", message)
        return self.git("rev-parse", "HEAD")

    def pin(self, commit, head=None, requested=None, probe_base="origin/beta"):
        return nightly.pin(argparse.Namespace(commit=commit, line="beta", repo=self.repo,
                                              head=head, requested=requested,
                                              probe_base=probe_base))

    def test_705_a_probe_s_head_is_a_branch_of_this_repository_or_a_sha_on_one(self):
        # A pull request's branch, fetched by the pin job's checkout as every branch is.
        self.git("update-ref", "refs/remotes/origin/pull-request", self.off_line)
        for head in ("pull-request", self.off_line):
            if self.output.exists():
                self.output.unlink()
            with patch("sys.stdout", new=io.StringIO()):
                self.assertEqual(self.pin(self.dispatched, head=head), 0, head)
            self.assertEqual(self.output.read_text(), f"commit={self.off_line}\n", head)

    def test_705_a_head_from_another_repository_is_refused_in_words(self):
        # A commit no branch of this repository holds: a fork's head, as the checkout sees it.
        self.git("checkout", "-q", "-b", "fork", self.dispatched)
        foreign = self.commit("D")
        for head in (foreign, "fork", "pull/7/head", "--all", "beta..side", "-x", "a b"):
            out = io.StringIO()
            with patch("sys.stdout", new=out):
                self.assertEqual(self.pin(self.dispatched, head=head), 1, head)
            self.assertIn(f"the probe's head {head!r} is no branch of this repository and no "
                          "commit on one (a head from another repository is refused) (#705)",
                          out.getvalue(), head)
        self.git("update-ref", "refs/remotes/origin/pull-request", self.off_line)
        for kwargs, words in (({"requested": self.dispatched}, "dispatch probe_head or commit"),
                              ({"probe_base": ""}, "dispatch probe_head with probe_base")):
            out = io.StringIO()
            with patch("sys.stdout", new=out):
                self.assertEqual(self.pin(self.dispatched, head="pull-request", **kwargs), 1)
            self.assertIn(words, out.getvalue())
        self.assertFalse(self.output.exists())

    def test_a_queued_run_pins_the_dispatch_commit_not_the_line_tip_at_dequeue(self):
        self.assertEqual(self.pin(self.dispatched), 0)
        self.assertEqual(self.output.read_text(), f"commit={self.dispatched}\n")
        self.assertNotIn(self.landed, self.output.read_text())

    def test_a_dispatch_naming_a_commit_not_on_the_line_is_refused(self):
        self.assertEqual(self.pin(self.off_line), 1)
        self.assertFalse(self.output.exists())

    def test_a_pin_that_is_not_a_full_sha_is_refused(self):
        for name in ("beta", "origin/beta", "HEAD", self.dispatched[:12]):
            self.assertEqual(self.pin(name), 1, name)
        self.assertFalse(self.output.exists())

    def test_a_shard_records_the_pin_and_refuses_another_checkout(self):
        pinned = "a" * 40
        with patch.object(nightly.subprocess, "check_output", return_value=pinned + "\n"):
            self.assertEqual(nightly.checkout_commit(pinned), pinned)
        with patch.object(nightly.subprocess, "check_output", return_value="b" * 40 + "\n"):
            with self.assertRaises(SystemExit):
                nightly.checkout_commit(pinned)

    def test_the_report_names_the_pin_and_refuses_another_commit(self):
        scores = ScoreTests("test_exact_floor_and_unviable_exclusion")
        scores.setUp()
        self.addCleanup(scores.doCleanups)
        scores.fixture(["CaughtMutant"] * 4, commit=self.landed)
        output = self.repo / "summary.json"
        floors = self.repo / "ratchets.json"
        floors.write_text("{}")
        with patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": ""}):
            status = nightly.report(argparse.Namespace(
                input=scores.root, output=output, expected_shards=None,
                floors=floors, commit=self.dispatched))
        self.assertEqual(status, 1)
        self.assertIn(f"not the pinned commit {self.dispatched}",
                      json.loads(output.read_text())["errors"][-1])
        self.assertIn(f"Source commit: `{self.dispatched}`", output.with_suffix(".md").read_text())


class DerivedFloorsOnlyRise(unittest.TestCase):
    def test_floors_are_the_score_rounded_down_outside_the_gate_and_never_lowered(self):
        import mutants_record as record
        def row(file, caught, viable):
            return {"file": file, "caught": caught, "viable": viable}
        result = {"files": [
            row("src/wallet/wire/reader.rs", 29, 40),     # 72.5 -> 72
            row("src/wallet/wire/mod.rs", 50, 155),       # 32.3, recorded 60: kept
            row("src/wallet/wire/calls.rs", 32, 33),      # at or above 80: no entry
            row("src/wallet/wire/bounds.rs", 45, 47),     # recorded 68, now 95: raised
            row("src/script/script.rs", 1, 10),           # gate path: never an entry
            row("src/wallet/substrates/http_json/answer.rs", 0, 0),  # nothing viable
        ]}
        issue = "https://github.com/Calhooon/bsv-rs/issues/602"
        recorded = {"src/wallet/wire/mod.rs": {"percent": 60, "issue": issue},
                    "src/wallet/wire/bounds.rs": {"percent": 68, "issue": issue}}
        floors = record.derived_floors(result, recorded)
        self.assertEqual({k: v["percent"] for k, v in floors.items()}, {
            "src/wallet/wire/bounds.rs": 95, "src/wallet/wire/mod.rs": 60,
            "src/wallet/wire/reader.rs": 72})
        self.assertEqual(recorded["src/wallet/wire/bounds.rs"]["percent"], 68)


class TheCompleteRunsSurvivorTerm(unittest.TestCase):
    def test_the_survivor_term_sums_each_shards_outcomes_measured_and_by_its_rate(self):
        import mutants_record as record
        self.assertEqual(record.minutes("2026-11-04T01:27:06Z",
                                        "2026-11-04T01:30:10.480419729Z"), 184.480419 / 60)
        def shard(surface, mutants, caught, missed, timeout, unviable, took, spent):
            return {"surface": surface, "total_mutants": mutants, "caught": caught,
                    "missed": missed, "timeout": timeout, "unviable": unviable,
                    "job_minutes": took + 3, "mutants_minutes": took,
                    "minutes_by_outcome": spent}
        shards = [
            shard("wire", 10, 6, 2, 1, 1, 20.0,
                  {"baseline": 1.0, "caught": 9.0, "survived": 9.5, "unviable": 0.5}),
            shard("wire", 5, 4, 0, 0, 1, 5.0,
                  {"baseline": 1.0, "caught": 3.5, "survived": 0.0, "unviable": 0.5}),
        ]
        wire = record.survivor_term(shards)["wire"]
        self.assertEqual((wire["shards"], wire["mutants"], wire["caught"], wire["survived"],
                          wire["unviable"]), (2, 15, 10, 3, 2))
        self.assertEqual(wire["measured_minutes"],
                         {"baseline": 2.0, "caught": 12.5, "survived": 9.5, "unviable": 1.0})
        # By the rate: one shard's 2.0 minutes a mutant, the other's 1.0.
        self.assertEqual(wire["rate_minutes"], {"caught": 16.0, "survived": 6.0, "unviable": 3.0})
        self.assertEqual((wire["minutes_per_kill"], wire["minutes_per_survivor"]), (1.25, 3.17))
        self.assertEqual(wire["survivor_share_of_viable"], round(3 / 13, 4))
        self.assertEqual(wire["survivor_share_of_minutes"], round(9.5 / 25, 4))
        self.assertEqual(record.survivor_term(shards, whole=True)["all"]["mutants"], 15)


class SkipsNeverMatchInsideTheKeptRoot(unittest.TestCase):
    def test_skips_never_match_inside_the_kept_root(self):
        import re
        from pathlib import Path
        for surface, root in (("script", "script"), ("beef", "transaction"), ("merkle", "transaction"), ("wire", "wallet"), ("substrates", "wallet")):
            kept = [f"{root}::{m}::" for m in re.findall(r"^(?:pub(?:\([^)]*\))? )?mod (\w+)\s*[;{]", Path(f"src/{root}/mod.rs").read_text(), re.MULTILINE) if m != "tests"]
            for skip in nightly.test_skips(surface):
                if skip.startswith(f"{root}::"):
                    continue
                for path in kept:
                    self.assertNotIn(skip, path, f"{surface}: skip {skip!r} matches inside kept {path!r}")


class MerkleSurfaceKeepsItsSiblingTests(unittest.TestCase):
    def test_the_merkle_surface_runs_merkle_path_603_tests(self):
        skips = nightly.test_skips("merkle")
        name = "transaction::merkle_path_603_tests::a_test"
        self.assertFalse(any(skip in name for skip in skips), skips)
        self.assertIn("transaction::beef::", skips)

    def test_the_merkle_walk_is_a_gate_path_of_the_merkle_surface_93(self):
        measured = nightly.measured_files()
        for file in ("src/transaction/merkle_path.rs", "src/transaction/merkle_path_walk.rs"):
            self.assertEqual(measured[file], "merkle")
            self.assertTrue(nightly.is_gate_path(file))
        self.assertFalse(nightly.is_gate_path("src/transaction/broadcaster.rs"))

    def test_705_the_merkle_reader_s_split_siblings_are_measured_gate_paths(self):
        # RED before #705: `merkle_node.rs` and the four `merkle_path_*` siblings the
        # splits moved the reader's code into were in no surface's set.
        measured = nightly.measured_files()
        for name in ("merkle_node", "merkle_path_batch", "merkle_path_legal",
                     "merkle_path_tsc", "merkle_path_verify"):
            file = f"src/transaction/{name}.rs"
            self.assertEqual(measured.get(file), "merkle", file)
            self.assertTrue(nightly.is_gate_path(file), file)
        # Their unit tests are the Merkle surface's: every `transaction::merkle_` module kept.
        skips = nightly.test_skips("merkle")
        self.assertFalse(any(s in "transaction::merkle_node::tests::a" for s in skips), skips)
        # The siblings' own test files stay tests, never measured files.
        self.assertNotIn("src/transaction/merkle_path_batch_tests.rs", measured)


class ReachRuleFixture(unittest.TestCase):
    """Cut 7: a small tree in a git repository, the reach rule run on its diffs."""

    FILES = {
        "Cargo.toml": "[package]\nname = 'fixture'\n",
        "src/lib.rs": "pub mod script;\npub mod transaction;\npub mod wallet;\npub mod primitives;\n",
        "src/error.rs": "pub enum Error {}\n",
        "src/script/mod.rs": "mod script;\nmod spend;\n",
        "src/script/script.rs": "fn parse() {}\n",
        "src/script/spend/flow.rs": "fn flow() {}\n",
        "src/transaction/mod.rs": "mod beef;\nmod merkle_path;\nmod broadcaster;\n",
        "src/transaction/beef.rs": "fn beef() {}\n",
        "src/transaction/beef_tx.rs": "fn beef_tx() {}\n",
        "src/transaction/merkle_path.rs": "fn path() {}\n",
        "src/transaction/broadcaster.rs": "fn broadcast() {}\n",
        "src/transaction/beef/reference_tests.rs": "const V: &str = \"vectors/beef_only.json\";\n",
        "src/wallet/mod.rs": "mod wire;\nmod substrates;\n",
        "src/wallet/wire/mod.rs": "fn wire() {}\n",
        "src/wallet/substrates/mod.rs": "fn substrates() {}\n",
        "src/primitives/hash.rs": "fn sha256() {}\n",
        # the rows, one a file (`tests/rows/<stem>.md`); the guide keeps none
        "tests/CLAUDE.md": "\n".join([
            "# Tests", "", "## Files", "", "Each binary's row is `tests/rows/<stem>.md`.",
            "", "## Test Vectors", "", "| File | Contents |", "|---|---|",
            "| `script_parse_603.rs` | a vectors table never read as a test row: `src/wallet/wire/mod.rs` |",
            ""]),
        "tests/rows/script_parse_603.md":
            "| `script_parse_603.rs` | 2 | default | #603: `src/script/script.rs`'s survivors |\n",
        "tests/rows/script_flow_603.md":
            "| `script_flow_603.rs` | 1 | default | the interpreter's `script::spend` flow |\n",
        "tests/rows/script_row_less.md":
            "| `script_row_less.rs` | 1 | default | a witness that names no file |\n",
        "tests/rows/unrelated_tests.md":
            "| `unrelated_tests.rs` | 1 | default | `src/transaction/broadcaster.rs` |\n",
        "tests/script_parse_603.rs": "// reads vectors/script_parse_603.json, recorded by support/script_parse_603.mjs\n",
        "tests/script_flow_603.rs": "#[test] fn flow() {}\n",
        "tests/script_row_less.rs": "use bsv_rs::script::Script;\n#[test] fn row_less() {}\n",
        "tests/transaction_tests.rs": "use bsv_rs::transaction::Beef;\n// vectors/beef_shared.json\n",
        "tests/wallet_tests.rs": "use bsv_rs::wallet::Wallet;\n"
                                 "#[path = \"support/wallet_helper.rs\"]\nmod wallet_helper;\n",
        "tests/unrelated_tests.rs": "// vectors/beef_shared.json\n",
        "tests/doc_lint.rs": "// vectors/beef_shared.json, no crate path, no row\n",
        "tests/support/script_parse_603.mjs": "// the recorder\n",
        "tests/support/recorder_only.mjs": "// a recorder no test names\n",
        "tests/support/wallet_helper.rs": "pub fn helper() {}\n",
        "tests/vectors/script_parse_603.json": "[]\n",
        "tests/vectors/beef_shared.json": "[]\n",
        "tests/vectors/beef_only.json": "[]\n",
        ".cargo/mutants.toml": "exclude_re = [\n  '^src/script/script\\.rs:1:1: replace parse',\n]\n",
        "docs/NIGHTLY.md": "# the doc\n",
    }

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.repo = Path(self.temp.name)
        for path, body in self.FILES.items():
            (self.repo / path).parent.mkdir(parents=True, exist_ok=True)
            (self.repo / path).write_text(body)
        environment = {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
                       "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
                       "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid"}
        self.git_env = dict(os.environ, **environment)
        self.git("init", "-q", "-b", "beta")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "the complete run's commit")
        self.base = self.git("rev-parse", "HEAD")

    def git(self, *args):
        return nightly.subprocess.check_output(["git", *args], cwd=self.repo, text=True,
                                               env=self.git_env).strip()

    def reach(self, *changed, base_mutants=None, head_mutants=None):
        if base_mutants is None:
            base_mutants = self.FILES[".cargo/mutants.toml"]
        return nightly.reach(changed, self.repo, base_mutants, head_mutants)

    def files(self, *changed, **kwargs):
        everything, _, files = self.reach(*changed, **kwargs)
        self.assertIsNone(everything)
        return files

    SCRIPT = {"src/script/mod.rs", "src/script/script.rs", "src/script/spend/flow.rs"}
    TRANSACTION = {"src/transaction/beef.rs", "src/transaction/beef_tx.rs",
                   "src/transaction/merkle_path.rs"}

    def test_the_measured_files_are_the_surfaces_globs(self):
        self.assertEqual(nightly.measured_files(self.repo), {
            **{f: "script" for f in self.SCRIPT}, "src/transaction/beef.rs": "beef",
            "src/transaction/beef_tx.rs": "beef", "src/transaction/merkle_path.rs": "merkle",
            "src/wallet/wire/mod.rs": "wire", "src/wallet/substrates/mod.rs": "substrates"})

    def test_a_changed_measured_file_is_re_measured_alone(self):
        self.assertEqual(self.files("src/transaction/beef.rs"), {"src/transaction/beef.rs"})

    def test_a_changed_source_of_a_module_re_measures_the_modules_measured_files(self):
        self.assertEqual(self.files("src/transaction/broadcaster.rs"), self.TRANSACTION)

    def test_a_changed_test_re_measures_the_files_its_row_names(self):
        self.assertEqual(self.files("tests/script_parse_603.rs"), {"src/script/script.rs"})
        _, reasons, _ = self.reach("tests/script_parse_603.rs")
        self.assertEqual(reasons["tests/script_parse_603.rs"]["why"],
                         "its row (tests/rows/), within the script selection")

    def test_a_row_naming_a_module_re_measures_the_modules_files(self):
        self.assertEqual(self.files("tests/script_flow_603.rs"), self.SCRIPT)

    def test_a_selection_test_whose_row_names_nothing_re_measures_its_surfaces(self):
        self.assertEqual(self.files("tests/script_row_less.rs"), self.SCRIPT)
        # transaction_tests is in the BEEF and the Merkle selections and has no row.
        self.assertEqual(self.files("tests/transaction_tests.rs"), self.TRANSACTION)

    def test_a_test_no_selection_runs_re_measures_nothing(self):
        # No crate path and no row: no file's selection runs it, so it never meets a mutant.
        self.assertEqual(self.files("tests/doc_lint.rs"), set())
        # #685: a row naming a module's source puts the binary in that module's files'
        # selection (until #685 no fixed list held it, and it reached nothing).
        self.assertEqual(self.files("tests/unrelated_tests.rs"), self.TRANSACTION)

    def test_a_vector_or_support_file_reaches_through_what_names_it(self):
        self.assertEqual(self.files("tests/vectors/script_parse_603.json"), {"src/script/script.rs"})
        self.assertEqual(self.files("tests/support/script_parse_603.mjs"), {"src/script/script.rs"})
        # Named by a selection test and by one no selection runs.
        self.assertEqual(self.files("tests/vectors/beef_shared.json"), self.TRANSACTION)
        # Named by a test-only source beside the BEEF reader: the file it tests.
        self.assertEqual(self.files("tests/vectors/beef_only.json"), {"src/transaction/beef.rs"})
        # A support module by its `mod` name, through the test that includes it.
        self.assertEqual(self.files("tests/support/wallet_helper.rs"),
                         {"src/wallet/wire/mod.rs", "src/wallet/substrates/mod.rs"})
        self.assertEqual(self.files("tests/support/recorder_only.mjs"), set())

    def test_the_build_and_the_oracle_re_measure_everything(self):
        for path in ("Cargo.toml", "Cargo.lock", "build.rs", "src/lib.rs", "src/error.rs",
                     ".github/workflows/nightly.yml", ".github/scripts/nightly_mutants.py",
                     ".github/scripts/test-runner-memory-ceiling.sh", ".cargo/config.toml"):
            everything, reasons, files = self.reach(path, "docs/NIGHTLY.md")
            self.assertEqual(everything, path)
            self.assertEqual(reasons[path]["files"], "everything")
            self.assertEqual(len(files), 8)

    def test_a_change_to_the_assembling_script_re_measures_everything(self):
        # The run gives the tool the configuration `mutants_entries.py` assembles: a change
        # to that script alone can change every file's exclusions, so it is no night of
        # nothing to measure.
        path = ".github/scripts/mutants_entries.py"
        everything, reasons, files = self.reach(path)
        self.assertEqual(everything, path)
        self.assertEqual(reasons[path]["files"], "everything")
        self.assertEqual(len(files), 8)
        self.land(path, "# changed\n")
        planned = self.plan()
        self.assertEqual(planned["reach"][path]["files"], "everything")
        self.assertEqual(sum(len(f) for f in planned["files"].values()), 8)
        self.assertEqual(planned["carried"], [])

    def test_documentation_re_measures_nothing(self):
        self.assertEqual(self.files("docs/NIGHTLY.md", "CHANGELOG.md", "src/script/CLAUDE.md",
                                    "tests/CLAUDE.md", "fuzz/fuzz_targets/x.rs",
                                    ".github/scripts/test_nightly_mutants.py"), set())

    def test_an_exclusion_re_measures_the_file_it_names_and_another_setting_everything(self):
        head = self.FILES[".cargo/mutants.toml"].replace(
            "]", "  '^src/transaction/beef\\.rs:9:9: replace < with <=',\n]")
        self.assertEqual(self.files(".cargo/mutants.toml", head_mutants=head),
                         {"src/transaction/beef.rs"})
        everything, _, _ = self.reach(".cargo/mutants.toml",
                                      head_mutants=head + "timeout_multiplier = 2\n")
        self.assertEqual(everything, ".cargo/mutants.toml")
        everything, _, _ = self.reach(".cargo/mutants.toml",
                                      head_mutants=head.replace("^src", "src", 1))
        self.assertEqual(everything, ".cargo/mutants.toml")

    BEEF_ENTRY = "'^src/transaction/beef\\.rs:9:9: replace < with <='"

    def folder(self, **files):
        """The fixture tree moved to the folder's form: the settings file holding no
        entry, `files` the folder's (name to its entries)."""
        (self.repo / ".cargo/mutants.toml").write_text("# the rule of the list\n")
        (self.repo / ".cargo/mutants.d").mkdir(exist_ok=True)
        for name, entries in files.items():
            (self.repo / ".cargo/mutants.d" / f"{name}.toml").write_text(
                "exclude_re = [\n" + "".join(f"  {e},\n" for e in entries) + "]\n")

    def test_the_move_of_the_entries_into_the_folder_re_measures_nothing(self):
        # The base holds its entry in `.cargo/mutants.toml`, the head the same entry in the
        # folder: both read assembled, the set is the same.
        self.folder(**{"script-script": ["'^src/script/script\\.rs:1:1: replace parse'"]})
        self.assertEqual(self.files(".cargo/mutants.toml", ".cargo/mutants.d/script-script.toml"),
                         set())

    def test_a_changed_entries_file_re_measures_the_file_its_entries_name(self):
        self.folder(**{"script-script": ["'^src/script/script\\.rs:1:1: replace parse'"],
                       "transaction-beef": [self.BEEF_ENTRY]})
        everything, reasons, files = self.reach(".cargo/mutants.d/transaction-beef.toml")
        self.assertEqual((everything, files), (None, {"src/transaction/beef.rs"}))
        self.assertEqual(reasons[".cargo/mutants.d/transaction-beef.toml"]["why"],
                         "the exclusions added or removed name these files")
        # A removed file (its last entry gone) re-measures its source the same way.
        (self.repo / ".cargo/mutants.d/script-script.toml").unlink()
        self.assertEqual(self.files(".cargo/mutants.d/script-script.toml",
                                    ".cargo/mutants.d/transaction-beef.toml"),
                         {"src/script/script.rs", "src/transaction/beef.rs"})

    def test_a_setting_beside_the_folder_re_measures_everything(self):
        self.folder(**{"script-script": ["'^src/script/script\\.rs:1:1: replace parse'"]})
        (self.repo / ".cargo/mutants.toml").write_text("timeout_multiplier = 2\n")
        everything, _, _ = self.reach(".cargo/mutants.toml")
        self.assertEqual(everything, ".cargo/mutants.toml")

    def test_a_commits_configuration_is_read_assembled_in_either_form(self):
        old = self.FILES[".cargo/mutants.toml"]
        self.assertEqual(nightly.assembled_at(self.repo, self.base), old)
        self.folder(**{"script-script": ["'^src/script/script\\.rs:1:1: replace parse'"],
                       "transaction-beef": [self.BEEF_ENTRY]})
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "the entries one file a source")
        head = self.git("rev-parse", "HEAD")
        read = nightly.assembled_at(self.repo, head)
        self.assertEqual(read, nightly.mutants_entries.assembled_text(
            self.repo / ".cargo/mutants.toml"))
        self.assertEqual(nightly.mutants_exclusions(read), (
            {"^src/script/script\\.rs:1:1: replace parse",
             "^src/transaction/beef\\.rs:9:9: replace < with <="}, {}))
        self.git("rm", "-q", "-r", ".cargo")
        self.git("commit", "-q", "-m", "no configuration")
        self.assertEqual(nightly.assembled_at(self.repo, self.git("rev-parse", "HEAD")), "")

    def test_the_plan_reads_the_complete_runs_entries_in_the_form_its_commit_holds(self):
        # The complete run's commit holds the old form; the night's tree the folder, with
        # one entry more: the plan re-measures that entry's file and no other.
        self.folder(**{"script-script": ["'^src/script/script\\.rs:1:1: replace parse'"],
                       "transaction-beef": [self.BEEF_ENTRY]})
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "the entries one file a source, and one more")
        planned = self.plan()
        self.assertEqual(planned["files"], {"beef": ["src/transaction/beef.rs"]})
        self.assertEqual(planned["reach"][".cargo/mutants.toml"]["files"],
                         ["src/transaction/beef.rs"])

    def test_the_plan_reads_a_complete_run_whose_commit_holds_the_folder(self):
        # The complete run's commit holds the folder's form too; the night's tree adds one
        # entry in another source's file: the plan re-measures that file and no other (a
        # base read as its `.cargo/mutants.toml` alone would read every entry as added).
        script = ["'^src/script/script\\.rs:1:1: replace parse'"]
        self.folder(**{"script-script": script})
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "the complete run's commit, the entries in the folder")
        self.base = self.git("rev-parse", "HEAD")
        self.folder(**{"script-script": script, "transaction-beef": [self.BEEF_ENTRY]})
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "one entry more, in a file of its own")
        planned = self.plan()
        self.assertEqual(planned["files"], {"beef": ["src/transaction/beef.rs"]})
        self.assertEqual(planned["reach"][".cargo/mutants.d/transaction-beef.toml"]["files"],
                         ["src/transaction/beef.rs"])

    def plan(self, mode="incremental", record=True, at=OUTSIDE, max_parallel=None, probe=None):
        commit = self.git("rev-parse", "HEAD")
        base_dir = self.repo / ("base" if record else "no-record")
        if record:
            nightly.write_json(base_dir / "record.json", {
                "schema_version": 1, "commit": self.base,
                "complete_run": {"run_id": "100", "commit": self.base},
                "runs": [{"run_id": "100", "commit": self.base, "mode": "complete"}],
                "files": {f: {"surface": s, "generated": 400 if s == "script" else 10}
                          for f, s in nightly.measured_files(self.repo).items()}})
        output = self.repo / "plan.json"
        # #1183: a probe of a file lists its mutants by the tool; faked here, one a file.
        listing = patch.object(nightly, "probe_entries",
                               side_effect=lambda repo, surface, files, tests, diff=None:
                               fake_entries(surface, files, len(files)))
        with patch.dict(os.environ, {"GITHUB_OUTPUT": ""}), listing:
            nightly.plan(argparse.Namespace(commit=commit, mode=mode, base_record=base_dir,
                                            repo=self.repo, output=output, at=at,
                                            max_parallel=max_parallel, probe=probe))
        return json.loads(output.read_text())

    def test_705_a_probe_plans_its_one_file_in_one_shard_and_carries_nothing(self):
        self.land("src/transaction/beef.rs")
        planned = self.plan(probe="src/script/script.rs")
        self.assertEqual((planned["mode"], planned["probe"], planned["files"]),
                         ("probe", "src/script/script.rs", {"script": ["src/script/script.rs"]}))
        # One shard for its one mutant (#1183), its lockfile resolved, the record and the
        # reach unread.
        self.assertEqual([(m["surface"], m["shard"], m["label"]) for m in planned["matrix"]],
                         [("script", "0/1", "script-0-1")])
        self.assertEqual((planned["lockfile"], planned["base"], planned["carried"],
                          planned["changed"]), ("generate", None, [], []))
        self.assertEqual(planned["stage_one"]["src/script/script.rs"],
                         nightly.stage_one(nightly.selection(nightly.measured_files(self.repo),
                                                             self.repo), self.repo)
                         ["src/script/script.rs"])
        self.assertEqual(self.plan(probe="")["mode"], "incremental")
        with self.assertRaisesRegex(SystemExit, "no measured file: src/script/absent.rs"):
            self.plan(probe="src/script/absent.rs")
        with self.assertRaisesRegex(SystemExit, "dispatch it with the incremental mode"):
            self.plan(mode="complete", probe="src/script/script.rs")

    def land(self, path, body="changed\n"):
        (self.repo / path).parent.mkdir(parents=True, exist_ok=True)
        (self.repo / path).write_text(body)
        self.git("add", "-A")
        self.git("commit", "-q", "-m", f"change {path}")

    def test_the_plan_diffs_from_the_complete_run_and_sizes_the_night(self):
        self.land("tests/script_parse_603.rs")
        self.land("src/transaction/beef.rs")
        planned = self.plan()
        self.assertEqual(planned["mode"], "incremental")
        self.assertEqual(planned["base"]["commit"], self.base)
        self.assertEqual(planned["files"], {"script": ["src/script/script.rs"],
                                            "beef": ["src/transaction/beef.rs"]})
        # #685: the night's script shard runs its file's three targets, the BEEF one its two.
        self.assertEqual(planned["surface_tests"], {
            "script": ["script_flow_603", "script_parse_603", "script_row_less"],
            "beef": ["transaction_tests", "unrelated_tests"]})
        # 400 script mutants at the minutes of three targets each: two shards of 45 minutes.
        self.assertEqual(nightly.minutes_per_mutant("script", 3), 0.125)
        self.assertEqual([(m["surface"], m["shard"]) for m in planned["matrix"]], [
            ("script", "0/2"), ("script", "1/2"), ("beef", "0/1")])
        self.assertEqual(planned["max_parallel"], nightly.SHARED_PARALLEL)
        self.assertEqual(len(planned["carried"]), 6)
        self.assertEqual(planned["lockfile"], "carry")

    def test_a_documentation_night_plans_no_shard(self):
        self.land("docs/NIGHTLY.md")
        planned = self.plan()
        self.assertEqual((planned["mode"], planned["shards"], planned["matrix"]),
                         ("incremental", 0, []))
        self.assertEqual(len(planned["carried"]), 8)

    def test_a_reach_of_everything_or_no_record_plans_the_complete_run(self):
        self.land("Cargo.toml", "[package]\nname = 'bumped'\n")
        planned = self.plan()
        self.assertEqual(planned["mode"], "complete")
        self.assertIn("Cargo.toml changed", planned["why_complete"])
        self.assertEqual(planned["lockfile"], "generate")
        self.assertEqual(sum(1 for m in planned["matrix"]), 9 + 4 + 1 + 3 + 8)
        self.assertEqual(planned["max_parallel"], nightly.SHARED_PARALLEL)
        self.assertEqual(self.plan(record=False)["why_complete"],
                         "no record of a complete run on the line to carry from")
        self.assertEqual(self.plan(mode="complete")["mode"], "complete")

    def test_1183_a_complete_plan_refuses_a_shard_estimated_past_its_bound(self):
        # The plan's own estimate of each shard (`shard_matrix`), planted one minute past
        # SHARD_BOUND_MINUTES on one surface: refused before any shard starts, naming the
        # shard, its minutes and the bound; at the bound and one minute under, planned.
        bound = nightly.SHARD_BOUND_MINUTES
        def derived(longest):
            return {s: {"shards": 2, "longest": bound - 1, "basis": "planted"} for s in nightly.SURFACES} | {
                "beef": {"shards": 2, "longest": longest, "basis": "planted"}}
        with patch.object(nightly, "derived_shards", return_value=derived(bound + 1)):
            with self.assertRaises(SystemExit) as refused:
                self.plan(mode="complete")
        self.assertEqual(str(refused.exception),
                         f"the complete run's shard beef 0/2 is estimated at {bound + 1} minutes, "
                         f"past the bound of {bound} minutes a shard is planned under: no shard starts")
        self.assertFalse((self.repo / "plan.json").exists())
        for longest in (bound, bound - 1):
            with patch.object(nightly, "derived_shards", return_value=derived(longest)):
                planned = self.plan(mode="complete")
            self.assertEqual(max(row["estimated_minutes"] for row in planned["matrix"]), longest)

    def test_1183_a_complete_plan_with_no_measurement_is_held_to_the_same_bound(self):
        # With no measurement in the tree the counts come from `complete_shards`, raised only
        # past SHARD_CEILING_MINUTES (300): a surface estimated at 290 minutes a shard over its
        # floor of shards would run past the bound, and is refused the same way.
        floor = nightly.COMPLETE_SHARDS["script"]
        with patch.object(nightly, "derived_shards", return_value=None), \
                patch.object(nightly, "surface_minutes",
                             side_effect=lambda surface, *rest: 290 * floor if surface == "script" else 10):
            with self.assertRaises(SystemExit) as refused:
                self.plan(mode="complete")
        self.assertIn(f"the complete run's shard script 0/{floor} is estimated at 290 minutes",
                      str(refused.exception))

    def test_1183_run_49339916726_s_plan_was_within_the_bound(self):
        # The numbers surface's fourteen shards of 2026-12-14 were each planned at 224.9 minutes
        # (its plan artifact's matrix): inside the bound, so the refusal admits that plan; two
        # of its shards ran to the run step's stop in their lone re-runs, which the plan's
        # reserve has counted since (RERUN_RESERVE).
        matrix = [{"surface": "numbers", "shard": f"{i}/14", "estimated_minutes": 224.9}
                  for i in range(14)]
        self.assertIsNone(nightly.refuse_shard_past_bound(matrix))

    def test_the_complete_run_is_twenty_seven_shards_under_the_cap(self):
        # The method's twenty and the ceiling's three more (#703's second fold), the
        # identity surface's one (#907 line 4), which moves no other surface's count, and
        # the BEEF surface's fourth and the script surface's ninth (#705's fold, the slope
        # over each set as it is), and the number surface's one (#514), which moves none.
        self.assertEqual(nightly.SLOT_LIMIT, 20)
        self.assertEqual(sum(nightly.COMPLETE_SHARDS.values()), 27)
        self.assertEqual(set(nightly.COMPLETE_SHARDS), set(nightly.SURFACES))
        # #791 at the account's sixty slots (2026-12-02): forty inside the run's window,
        # twenty otherwise, the input's bound the forty; twenty always left to pull
        # requests. RED on the base: (14, 6) and (1, 20), the figures of twenty slots.
        self.assertEqual((nightly.WINDOW_PARALLEL, nightly.SHARED_PARALLEL), (40, 20))
        self.assertEqual(nightly.PARALLEL_BOUNDS, (1, 40))
        self.assertEqual((nightly.ACCOUNT_SLOTS, nightly.RESERVED_SLOTS), (60, 20))
        heavy = nightly.ACCOUNT_SLOTS - nightly.RESERVED_SLOTS
        self.assertEqual((nightly.WINDOW_PARALLEL, nightly.PARALLEL_BOUNDS[1]), (heavy, heavy))
        self.assertLessEqual(nightly.SHARED_PARALLEL, heavy)

    # #791, the owner's word of 2026-11-04 17:1xZ: the heavy-run cap by window.
    def test_the_complete_run_inside_the_window_takes_forty_of_the_sixty_791(self):
        self.land("Cargo.toml", "[package]\nname = 'bumped'\n")
        planned = self.plan(at=INSIDE)
        self.assertEqual((planned["mode"], planned["max_parallel"]), ("complete", 40))
        self.assertTrue(planned["max_parallel_reason"].startswith(
                         "at 07:00Z, inside this crate's window (bsv-rs: the complete run's 01:00Z slot, the incremental night's 07:00Z and the pin-chain dispatches, 01:00Z to 09:00Z); the waves of 40 "
                         "projected from the plan estimates end at "), planned["max_parallel_reason"])
        # A night is a heavy run by the word: the same figure in its window.
        self.assertEqual(self.plan(mode="incremental", at=INSIDE)["max_parallel"], 40)

    def test_outside_the_window_or_in_another_runs_the_run_takes_twenty_791(self):
        planned = self.plan(mode="complete", at=OUTSIDE)
        self.assertEqual((planned["max_parallel"], planned["max_parallel_reason"]),
                         (20, "at 12:30Z, outside every window"))
        cli = self.plan(mode="complete", at=datetime(2026, 11, 5, 17, 5, tzinfo=timezone.utc))
        self.assertEqual(cli["max_parallel"], 20)
        self.assertIn("inside another heavy run's window (bsv-wallet-cli", cli["max_parallel_reason"])
        # The keeper's table of 2026-11-04 18:0xZ: the CLI's night 17:00Z to 20:00Z, the
        # other's 20:00Z to 01:00Z (past midnight), the day at twenty outside every window.
        late = self.plan(mode="complete", at=datetime(2026, 11, 5, 19, 30, tzinfo=timezone.utc))
        self.assertIn("inside another heavy run's window (bsv-wallet-cli: its night, 17:00Z to 20:00Z",
                      late["max_parallel_reason"])
        for hour, minute in ((20, 0), (23, 30), (0, 59)):
            toolbox = nightly.heavy_max_parallel(datetime(2026, 11, 5, hour, minute, tzinfo=timezone.utc))
            self.assertEqual(toolbox[0], 20)
            self.assertIn("inside another heavy run's window (wallet-toolbox: its night, 20:00Z to 01:00Z",
                          toolbox[1])
        # The window's edges: 01:00Z in, 00:59Z and 09:00Z out.
        at = lambda h, m=0: datetime(2026, 11, 5, h, m, tzinfo=timezone.utc)  # noqa: E731
        self.assertEqual([nightly.heavy_max_parallel(at(*t))[0]
                          for t in ((0, 59), (1, 0), (8, 59), (9, 0))], [20, 40, 40, 20])

    def test_the_dispatch_input_overrides_the_window_bounded_to_the_slots_791(self):
        planned = self.plan(mode="complete", at=INSIDE, max_parallel="3")
        self.assertEqual(planned["max_parallel"], 3)
        self.assertTrue(planned["max_parallel_reason"].startswith(
            "the dispatch input heavy_max_parallel=3; the waves of 3 projected"))
        self.assertEqual(self.plan(mode="complete", at=OUTSIDE, max_parallel="40")["max_parallel"], 40)
        # Empty (the input's default) is the window's figure.
        self.assertEqual(self.plan(mode="complete", at=INSIDE, max_parallel="")["max_parallel"], 40)
        # Forty-one would leave nineteen of the sixty to pull requests.
        for bad in ("0", "41", "60", "-1", "six", "1.5"):
            with self.assertRaises(SystemExit) as refused:
                nightly.heavy_max_parallel(INSIDE, bad)
            self.assertIn("is not an integer from 1 to 40 (a heavy run's share of the "
                          "account's 60 slots, 20 left to pull requests)", str(refused.exception))

    def test_the_plan_writes_the_figure_and_its_reason_to_the_step_output_791(self):
        self.land("Cargo.toml", "[package]\nname = 'bumped'\n")
        out = self.repo / "github_output"
        out.write_text("")
        commit = self.git("rev-parse", "HEAD")
        with patch.dict(os.environ, {"GITHUB_OUTPUT": str(out)}):
            nightly.plan(argparse.Namespace(commit=commit, mode="complete",
                                            base_record=self.repo / "none", repo=self.repo,
                                            output=self.repo / "p.json", at=INSIDE,
                                            max_parallel=None))
        lines = out.read_text().splitlines()
        self.assertIn("max_parallel=40", lines)
        self.assertIn("max_parallel_reason=at 07:00Z, inside this crate's window (bsv-rs: the "
                      "complete run's 01:00Z slot, the incremental night's 07:00Z and the pin-chain dispatches, 01:00Z to 09:00Z); the "
                      "waves of 40 projected from the plan estimates end at 07:35Z: every "
                      "wave ends by 09:00Z, all 25 shards at 40", lines)
        # #791's tail: none on the fixture's estimates, the tail job's matrix empty.
        self.assertIn("shards_tail=0", lines)
        self.assertIn("max_parallel_tail=20", lines)
        self.assertIn("max_parallel_fuzz=40", lines)
        self.assertIn("matrix_tail=[]", lines)

    # #791's fold, the keeper's word of 2026-11-04 18:0xZ: the waves projected past the
    # window's end run at six, from the last complete record's minutes in the tree.
    RECORD = Path(__file__).resolve().parents[2] / "docs/census/mutants-2026-11-04.json"

    def with_record(self):
        self.put("docs/census/mutants-2026-11-04.json", self.RECORD.read_text())

    def labels(self, rows):
        return [row["label"] for row in rows]

    def test_a_complete_run_tails_the_waves_projected_past_the_window_at_twenty_791(self):
        self.with_record()
        at = lambda h, m=0: datetime(2026, 11, 5, h, m, tzinfo=timezone.utc)  # noqa: E731
        # The record's 25 shards are one wave of forty, its longest wire 2/3's 244.8
        # minutes: a run dispatched by 04:55Z ends by 09:00Z whole at forty.
        for clock, ends in (((1, 0), "05:04Z"), ((4, 55), "08:59Z")):
            planned = self.plan(mode="complete", at=at(*clock))
            self.assertEqual((len(planned["matrix_window"]), planned["shards_tail"],
                              planned["max_parallel"], planned["max_parallel_fuzz"]),
                             (25, 0, 40, 40))
            self.assertTrue(planned["max_parallel_reason"].endswith(
                f"the waves of 40 projected from docs/census/mutants-2026-11-04.json end at "
                f"{ends}: every wave ends by 09:00Z, all 25 shards at 40"),
                planned["max_parallel_reason"])
        # A minute later the wave ends at 09:00.8Z, past the end: the whole run at twenty.
        planned = self.plan(mode="complete", at=at(4, 56))
        self.assertEqual((len(planned["matrix_window"]), planned["shards_tail"],
                          planned["max_parallel"], planned["max_parallel_fuzz"]), (25, 0, 20, 20))
        self.assertTrue(planned["max_parallel_reason"].endswith(
            "end at 09:00Z: the opening wave ends past the window, every one of the "
            "25 shards at 20"), planned["max_parallel_reason"])
        # Waves of 14 by the input: the opening wave's longest is script 0/8's 212.8
        # minutes, the second's wire 2/3's 244.8. At 03:00Z the second wave ends at
        # 10:37Z: its eleven shards are the tail, at the run's own fourteen (under twenty).
        planned = self.plan(mode="complete", at=at(3), max_parallel="14")
        self.assertEqual((len(planned["matrix_window"]), planned["shards_tail"],
                          planned["max_parallel"], planned["max_parallel_tail"],
                          planned["max_parallel_fuzz"]), (14, 11, 14, 14, 14))
        self.assertEqual(self.labels(planned["matrix_window"] + planned["matrix_tail"]),
                         self.labels(planned["matrix"]))
        self.assertEqual(self.labels(planned["matrix_tail"]),
                         [f"wire-{i}-3" for i in range(3)] + [f"substrates-{i}-8" for i in range(8)])
        self.assertEqual(planned["max_parallel_reason"],
                         "the dispatch input heavy_max_parallel=14; the waves of 14 "
                         "projected from docs/census/mutants-2026-11-04.json end at 06:32Z, "
                         "10:37Z (the input sets the window's waves; the tail stays 14): the "
                         "14 shards of the waves ending by 09:00Z at 14, the 11 after "
                         "them the tail at 14")
        # At 01:22Z both waves of 14 end by 09:00Z (04:54Z, 08:59Z); a minute later the
        # second ends at 09:00.6Z, past the end.
        self.assertEqual(self.plan(mode="complete", at=at(1, 22), max_parallel="14")["shards_tail"], 0)
        self.assertEqual(self.plan(mode="complete", at=at(1, 23), max_parallel="14")["shards_tail"], 11)

    def test_outside_the_window_no_tail_and_twenty_791(self):
        self.with_record()
        planned = self.plan(mode="complete", at=OUTSIDE)
        self.assertEqual((planned["max_parallel"], planned["max_parallel_reason"],
                          planned["shards_tail"], planned["max_parallel_fuzz"]),
                         (20, "at 12:30Z, outside every window", 0, 20))
        self.assertEqual(planned["matrix_window"], planned["matrix"])
        # Another repository's window: twenty, no projection.
        cli = self.plan(mode="complete", at=datetime(2026, 11, 5, 18, 0, tzinfo=timezone.utc))
        self.assertEqual((cli["max_parallel"], cli["shards_tail"]), (20, 0))

    def test_the_input_sets_the_windows_waves_and_the_tail_stays_twenty_791(self):
        self.with_record()
        at = datetime(2026, 11, 5, 3, 0, tzinfo=timezone.utc)
        # Waves of 30 by the input: the opening one's 25 shards end at 07:04Z, no tail;
        # waves of 22: the three substrates shards after the opening wave end at 10:59Z,
        # the tail at the shared twenty, under the input.
        planned = self.plan(mode="complete", at=at, max_parallel="22")
        self.assertEqual((len(planned["matrix_window"]), planned["shards_tail"],
                          planned["max_parallel"], planned["max_parallel_tail"],
                          planned["max_parallel_fuzz"]), (22, 3, 22, 20, 20))
        self.assertEqual(planned["max_parallel_reason"],
                         "the dispatch input heavy_max_parallel=22; the waves of 22 projected "
                         "from docs/census/mutants-2026-11-04.json end at 07:04Z, 10:59Z (the "
                         "input sets the window's waves; the tail stays 20): the 22 shards of "
                         "the waves ending by 09:00Z at 22, the 3 after them the tail at 20")
        # Outside the window the input is the whole run's figure, as before the fold.
        outside = self.plan(mode="complete", at=OUTSIDE, max_parallel="40")
        self.assertEqual((outside["max_parallel"], outside["shards_tail"]), (40, 0))

    def test_an_input_under_the_shared_figure_holds_the_tail_and_the_late_run_too(self):
        # The tail and a run whose opening wave ends past the window ran at
        # SHARED_PARALLEL whatever the input, six until 2026-12-02; at twenty an input of
        # 6 would run its tail, and such a run whole, at twenty. RED on a scratch copy of
        # the tip with the two `min` of `split_tail` and `plan` taken out.
        self.with_record()
        at = lambda h, m=0: datetime(2026, 11, 5, h, m, tzinfo=timezone.utc)  # noqa: E731
        planned = self.plan(mode="complete", at=at(1), max_parallel="6")
        self.assertGreater(planned["shards_tail"], 0)
        self.assertEqual((planned["max_parallel"], planned["max_parallel_tail"],
                          planned["max_parallel_fuzz"]), (6, 6, 6))
        self.assertIn("the tail at 6", planned["max_parallel_reason"])
        late = self.plan(mode="complete", at=at(8), max_parallel="6")
        self.assertEqual((late["max_parallel"], late["shards_tail"], late["max_parallel_fuzz"]),
                         (6, 0, 6))
        self.assertTrue(late["max_parallel_reason"].endswith(
            "the opening wave ends past the window, every one of the 25 shards at 6"),
            late["max_parallel_reason"])

    def test_a_shard_the_record_does_not_name_reads_as_its_surfaces_longest_791(self):
        self.with_record()
        source, minutes = nightly.recorded_shard_minutes(self.repo)
        self.assertEqual((source, len(minutes)), ("docs/census/mutants-2026-11-04.json", 23))
        estimate = lambda surface, shard: nightly.shard_estimate(  # noqa: E731
            {"surface": surface, "shard": shard, "estimated_minutes": 1}, minutes)
        self.assertEqual(estimate("script", "0/8"), 212.8)
        self.assertEqual(estimate("script", "0/9"), 212.8)
        self.assertEqual(estimate("wire", "0/4"), 244.8)
        self.assertEqual(estimate("substrates", "3/9"), 237.4)
        # No record in the tree: the plan's own estimate.
        self.assertEqual(nightly.shard_estimate({"surface": "script", "shard": "0/8",
                                                 "estimated_minutes": 31}, {}), 31)
        # A ninth script shard is the surface's longest: its wave is projected so.
        rows = [{"surface": "script", "shard": f"{i}/9", "label": f"script-{i}-9"}
                for i in range(9)]
        waves = nightly.project_waves(rows, minutes, datetime(2026, 11, 5, 1, 0,
                                                              tzinfo=timezone.utc), 40)
        self.assertEqual([end.strftime("%H:%MZ") for _, end in waves], ["04:32Z"])

    def test_a_wave_ending_at_the_windows_end_is_inside_it_791(self):
        rows = [{"surface": "beef", "shard": f"{i}/90", "label": f"beef-{i}-90",
                 "estimated_minutes": 60} for i in range(90)]
        window, tail, figure, reason = nightly.split_tail(
            rows, INSIDE, 40, "r", recorded=(None, {}))
        # Waves end at 08:00Z, 09:00Z (at the end: inside) and 10:00Z.
        self.assertEqual((len(window), len(tail), figure), (80, 10, 40))
        self.assertEqual(reason, "r; the waves of 40 projected from the plan estimates end at "
                                 "08:00Z, 09:00Z, 10:00Z: the 80 shards of the waves ending by "
                                 "09:00Z at 40, the 10 after them the tail at 20")
        self.assertEqual(nightly.split_tail([], INSIDE, 40, "r"), ([], [], 40, "r"))

    # PR #666's fold: the five holes the reads found, each on the fixture tree.
    def put(self, path, body):
        (self.repo / path).parent.mkdir(parents=True, exist_ok=True)
        (self.repo / path).write_text(body)

    def test_fold_1_a_deleted_selection_test_re_measures_what_its_base_row_named(self):
        self.git("rm", "-q", "tests/script_parse_603.rs", "tests/script_row_less.rs",
                 "tests/doc_lint.rs")
        self.git("commit", "-q", "-m", "three tests deleted")
        planned = self.plan()
        # script_parse_603's base row names script.rs; script_row_less's names
        # nothing (its base text's `bsv_rs::script`: the module's files); doc_lint
        # was in no selection (nothing).
        self.assertEqual(planned["files"], {"script": sorted(self.SCRIPT)})
        self.assertIn("removed", planned["reach"]["tests/script_parse_603.rs"]["why"])
        self.assertEqual(planned["reach"]["tests/script_parse_603.rs"]["files"],
                         ["src/script/script.rs"])
        self.assertEqual(planned["reach"]["tests/script_row_less.rs"]["files"],
                         sorted(self.SCRIPT))
        self.assertEqual(planned["reach"]["tests/doc_lint.rs"]["files"], [])

    def test_fold_2_a_fixture_read_through_a_built_path_reaches_through_its_directory(self):
        self.put("tests/fixtures/wire/createAction.json", "{}\n")
        self.put("tests/vectors/read_by_none.json", "[]\n")
        self.put("tests/support/fixtures/mod.rs", "mod binary;\n")
        self.put("tests/support/fixtures/binary.rs", "// a builder\n")
        # The words `fixtures` and `binary` in the crate root name no module.
        self.put("src/lib.rs", self.FILES["src/lib.rs"] + "// fixtures, binary, vectors/\n")
        self.assertEqual(self.files("tests/support/fixtures/binary.rs"), set())
        self.put("tests/wallet_tests.rs", self.FILES["tests/wallet_tests.rs"]
                 + '#[path = "support/fixtures/mod.rs"]\nmod fixtures;\n'
                 + 'fn load(call: &str) -> String {\n'
                 + '    format!("{}/tests/fixtures/wire/{call}.json", env!("CARGO_MANIFEST_DIR"))\n}\n')
        wallet = {"src/wallet/wire/mod.rs", "src/wallet/substrates/mod.rs"}
        self.assertEqual(self.files("tests/fixtures/wire/createAction.json"), wallet)
        self.assertEqual(self.files("tests/support/fixtures/binary.rs"), wallet)
        self.assertEqual(self.files("tests/support/fixtures/mod.rs"), wallet)
        # One directory deep (`vectors/`) is every vector's: a name is needed.
        self.assertEqual(self.files("tests/vectors/read_by_none.json"), set())

    def test_fold_3_a_callee_modules_change_re_measures_its_callers_one_level(self):
        self.put("src/script/caller.rs", "use crate::primitives::hash::sha256;\n")
        self.put("src/wallet/wire/group.rs", "use crate::{\n    primitives::hash,\n    Error,\n};\n")
        self.put("src/transaction/beef_tx.rs", "// primitives, not by a crate path\n")
        callers = {"src/script/caller.rs", "src/wallet/wire/group.rs"}
        self.assertEqual(self.files("src/primitives/hash.rs"), callers)
        _, reasons, _ = self.reach("src/primitives/hash.rs")
        self.assertIn("the 2 whose crate::primitives paths call it",
                      reasons["src/primitives/hash.rs"]["why"])
        with patch.object(nightly, "CALLEE_RULE", False):
            self.assertEqual(self.files("src/primitives/hash.rs"), set())

    def test_fold_4_a_row_naming_a_test_only_file_reaches_the_file_it_tests(self):
        self.put("src/script/spend/flow.rs",
                 'fn flow() {}\n#[cfg(test)]\n#[path = "flow_room_tests.rs"]\nmod tests;\n')
        self.put("src/script/spend/flow_room_tests.rs", "#![cfg(test)]\nuse super::*;\n")
        self.put("tests/script_room_374.rs", "#[test] fn room() {}\n")
        self.put("tests/rows/script_room_374.md",
                 "| `script_room_374.rs` | 1 | default | its vectors in "
                 "`src/script/spend/flow_room_tests.rs` |\n")
        self.assertEqual(self.files("tests/script_room_374.rs"), {"src/script/spend/flow.rs"})

    def test_fold_5_a_test_only_module_is_a_test_of_its_surface_never_measured(self):
        self.land("src/script/mod.rs", "mod script;\nmod spend;\n#[cfg(test)]\nmod length_tests;\n")
        self.land("src/script/length_tests.rs", "//! the length, by the reference\n#![cfg(test)]\n")
        planned = self.plan()
        self.assertNotIn("src/script/length_tests.rs", planned["measured"])
        self.assertNotIn("src/script/length_tests.rs", planned["carried"])
        # The files it tests: its directory's measured files, its parent's mod.rs among them.
        self.assertEqual(planned["files"], {"script": ["src/script/mod.rs", "src/script/script.rs"]})
        self.assertEqual(planned["reach"]["src/script/length_tests.rs"]["files"],
                         ["src/script/mod.rs", "src/script/script.rs"])
        self.assertTrue(nightly.is_test_only("src/script/length_tests.rs", self.repo))
        self.assertTrue(nightly.is_test_only("src/script/spend/tests.rs", self.repo))
        self.assertFalse(nightly.is_test_only("src/script/script.rs", self.repo))
        # A complete run's glob still lists it, with no mutant: no row, no figure.
        def row(file, generated):
            return {"file": file, "generated": generated, "caught": generated, "missed": 0,
                    "timeout": 0, "unviable": 0, "viable": generated,
                    "score_percent": 100.0 if generated else None, "no_viable": False}
        night = {"files": [row(f, 0 if f.endswith("_tests.rs") else 4)
                           for f in [*planned["measured"], "src/script/length_tests.rs"]]}
        rows, _, errors, record = nightly.merge(
            night, {"commit": "c" * 40, "measured": planned["measured"], "mode": "complete"},
            None, {}, "200")
        self.assertEqual(errors, [])
        self.assertNotIn("src/script/length_tests.rs", record["files"])
        self.assertEqual(len(rows), len(planned["measured"]))

    # PR #666's second fold: the callee rule's letter and its count per night.
    def test_fold2_a_changed_measured_file_re_measures_the_measured_files_naming_its_module(self):
        self.put("src/wallet/substrates/mod.rs", "use crate::transaction::Beef;\n")
        self.put("src/wallet/wire/mod.rs", "use crate::script::Script;\n")
        self.assertEqual(self.files("src/transaction/beef.rs"),
                         {"src/transaction/beef.rs", "src/wallet/substrates/mod.rs"})
        _, reasons, _ = self.reach("src/transaction/beef.rs")
        self.assertIn("the 1 whose crate::transaction paths call it",
                      reasons["src/transaction/beef.rs"]["why"])
        self.assertEqual(self.files("src/script/spend/flow.rs"),
                         {"src/script/spend/flow.rs", "src/wallet/wire/mod.rs"})
        # A test-only source compiles into no caller: the files it tests alone.
        self.put("src/transaction/beef/x_tests.rs", "#![cfg(test)]\n")
        self.assertEqual(self.files("src/transaction/beef/x_tests.rs"), {"src/transaction/beef.rs"})
        with patch.object(nightly, "CALLEE_RULE", False):
            self.assertEqual(self.files("src/transaction/beef.rs"), {"src/transaction/beef.rs"})

    def test_fold2_the_plan_counts_the_files_the_callee_rule_added_tonight(self):
        self.land("src/wallet/substrates/mod.rs", "use crate::transaction::Beef;\n")
        self.base = self.git("rev-parse", "HEAD")
        # A night where the rule adds a file: a BEEF landing reaches its caller.
        self.land("src/transaction/beef.rs", "fn beef() { /* changed */ }\n")
        planned = self.plan()
        self.assertEqual((planned["callee_rule"], planned["callee_added"]),
                         (True, ["src/wallet/substrates/mod.rs"]))
        # A file another path reaches is not the rule's addition.
        self.land("src/wallet/substrates/mod.rs", "use crate::transaction::Beef; // and changed\n")
        self.assertEqual(self.plan()["callee_added"], [])
        # A night where the rule adds none.
        self.base = self.git("rev-parse", "HEAD")
        self.land("tests/script_parse_603.rs")
        planned = self.plan()
        self.assertEqual((planned["mode"], planned["callee_added"]), ("incremental", []))
        # A complete run: every file is measured, none of them the rule's addition.
        self.assertEqual(self.plan(mode="complete")["callee_added"], [])
        with patch.object(nightly, "CALLEE_RULE", False):
            self.assertEqual(self.plan()["callee_rule"], False)


    # #685: a measured file's targets are the reach rule's, not a list per surface.
    def test_685_a_file_s_targets_are_the_binaries_naming_its_module(self):
        chosen = nightly.selection(nightly.measured_files(self.repo), self.repo)
        self.assertEqual(chosen["src/script/script.rs"],
                         ["script_flow_603", "script_parse_603", "script_row_less"])
        # A row naming a module's source (`src/transaction/broadcaster.rs`) selects it.
        self.assertEqual(chosen["src/transaction/merkle_path.rs"],
                         ["transaction_tests", "unrelated_tests"])

    def test_685_fold_a_module_s_callers_binaries_are_not_in_its_files_selection(self):
        # The keeper's word (11-03 16:1xZ): the run takes the direct reading; a wallet
        # source naming `crate::script` brings no wallet binary into a script file's set,
        # which a pull request's plan still reaches (the callers' level is the plan's).
        import affected_tests
        self.put("src/wallet/wire/mod.rs", "use crate::script::Script;\n")
        chosen = nightly.selection(nightly.measured_files(self.repo), self.repo)
        self.assertNotIn("wallet_tests", chosen["src/script/spend/flow.rs"])
        pull = affected_tests.reach(["src/script/spend/flow.rs"], self.repo)["binaries"]
        self.assertIn("wallet_tests", pull)
        # A changed test reaches the files whose run selects it: the wallet's alone.
        self.assertEqual(self.files("tests/wallet_tests.rs"),
                         {"src/wallet/wire/mod.rs", "src/wallet/substrates/mod.rs"})

    def test_685_a_module_no_binary_reaches_keeps_the_lib_alone_and_the_plan_names_it(self):
        self.land("tests/wallet_tests.rs", self.FILES["tests/wallet_tests.rs"].replace(
            "use bsv_rs::wallet::Wallet;\n", ""))
        planned = self.plan(mode="complete")
        wallet = ["src/wallet/substrates/mod.rs", "src/wallet/wire/mod.rs"]
        self.assertEqual(planned["lib_only"], wallet)
        self.assertEqual({f: planned["selection"][f] for f in wallet}, {f: [] for f in wallet})
        self.assertEqual((planned["surface_tests"]["wire"], planned["surface_tests"]["substrates"]),
                         ([], []))
        self.assertIn("--lib alone: `src/wallet/substrates/mod.rs`, `src/wallet/wire/mod.rs`",
                      nightly.selection_line(planned))
        args = nightly.mutation_args("wire", "0/1", wallet[1:], [])
        self.assertIn("--cargo-arg=--lib", args)
        # #603: the wire surface runs its tracing sink beside an empty selection.
        self.assertEqual([a for a in args if a.startswith("--cargo-arg=--test=")],
                         ["--cargo-arg=--test=wire_tracing_sink"])
        args = nightly.mutation_args("substrates", "0/1", wallet[:1], [])
        self.assertFalse([a for a in args if a.startswith("--cargo-arg=--test=")])

    def test_685_a_source_text_walker_a_cost_check_and_an_apart_binary_are_never_selected(self):
        import affected_tests
        self.put("tests/arch_walk.rs", 'fn walk() { std::fs::read_dir("src").unwrap(); }\n')
        self.put("tests/beef_deep_chain.rs", "use bsv_rs::transaction::Beef;\n")
        self.put("tests/memory_profiling.rs", "use bsv_rs::script::Script;\n")
        # A pull request changing the file runs all three (the walker reads its text).
        pull = affected_tests.reach(["src/script/script.rs"], self.repo)["binaries"]
        self.assertIn("arch_walk", pull)
        chosen = nightly.selection(nightly.measured_files(self.repo), self.repo)
        for stem in ("arch_walk", "beef_deep_chain", "memory_profiling"):
            self.assertFalse([f for f, t in chosen.items() if stem in t], stem)
            self.assertEqual(self.files(f"tests/{stem}.rs"), set())
        # #603: the tracing sink, run apart and in no file's set, rides on the wire
        # surface: a change to it re-measures the wire files alone.
        self.put("tests/wire_tracing_sink.rs", "use bsv_rs::wallet::Wallet;\n")
        chosen = nightly.selection(nightly.measured_files(self.repo), self.repo)
        self.assertFalse([f for f, t in chosen.items() if "wire_tracing_sink" in t])
        self.assertEqual(self.files("tests/wire_tracing_sink.rs"), {"src/wallet/wire/mod.rs"})

    def test_685_a_row_whose_modules_change_re_measures_the_files_they_select(self):
        self.land("tests/rows/doc_lint.md", "| `doc_lint.rs` | 1 | default | lints `src/wallet/` docs |\n")
        planned = self.plan()
        self.assertEqual(planned["files"], {"wire": ["src/wallet/wire/mod.rs"],
                                            "substrates": ["src/wallet/substrates/mod.rs"]})
        # A row whose words change and whose modules do not moves no selection.
        self.base = self.git("rev-parse", "HEAD")
        self.land("tests/rows/doc_lint.md",
                  "| `doc_lint.rs` | 1 | default | lints the `src/wallet/` docs |\n")
        self.assertEqual(self.plan()["files"], {})

    def test_rows_a_row_is_read_from_its_file_and_the_guide_holds_none(self):
        """One row a file: the readers read `tests/rows/`, one row a file, and a row line
        written into the guide's `## Files` section is no row of theirs."""
        self.assertEqual(sorted(nightly.test_rows(self.repo)),
                         ["script_flow_603", "script_parse_603", "script_row_less", "unrelated_tests"])
        self.assertEqual([where for where, _, _ in nightly.folder_rows(self.repo)],
                         [f"tests/rows/{stem}.md" for stem in (
                             "script_flow_603", "script_parse_603", "script_row_less",
                             "unrelated_tests")])
        self.put("tests/CLAUDE.md", "# Tests\n\n## Files\n\n"
                                    "| `doc_lint.rs` | 1 | default | lints `src/wallet/` docs |\n")
        self.assertNotIn("doc_lint", nightly.test_rows(self.repo))
        self.assertTrue(nightly.is_rows_path("tests/rows/doc_lint.md"))
        self.assertTrue(nightly.is_rows_path("tests/CLAUDE.md"))
        self.assertFalse(nightly.is_rows_path("tests/rows.md"))

    def test_rows_a_base_older_than_the_move_is_read_from_the_table_it_held(self):
        """Across the rows' move: the complete run's commit holds the rows as a table in the guide
        and the head holds them one a file. The move itself re-measures nothing (each row is
        compared with itself), and a row whose modules then change re-measures as before."""
        rows = [(self.repo / f"tests/rows/{stem}.md").read_text() for stem in (
            "script_parse_603", "script_flow_603", "script_row_less", "unrelated_tests")]
        self.git("rm", "-q", "-r", "tests/rows")
        self.land("tests/CLAUDE.md", "# Tests\n\n## Files\n\n"
                                     "| File | Tests | Feature Gate | Description |\n"
                                     "|------|------:|-------------|-------------|\n" + "".join(rows))
        self.base = self.git("rev-parse", "HEAD")
        self.assertEqual(sorted(nightly.test_rows(text=nightly.base_rows_text(self.repo, self.base))),
                         ["script_flow_603", "script_parse_603", "script_row_less", "unrelated_tests"])
        for stem, row in zip(("script_parse_603", "script_flow_603", "script_row_less",
                              "unrelated_tests"), rows):
            self.put(f"tests/rows/{stem}.md", row)
        self.land("tests/CLAUDE.md", "# Tests\n\n## Files\n\nEach binary's row is a file.\n")
        self.assertEqual(self.plan()["files"], {})
        self.land("tests/rows/doc_lint.md", "| `doc_lint.rs` | 1 | default | lints `src/wallet/` docs |\n")
        self.assertEqual(self.plan()["files"], {"wire": ["src/wallet/wire/mod.rs"],
                                                "substrates": ["src/wallet/substrates/mod.rs"]})
        # a base that holds the folder is read from it: the next night compares file with file
        self.base = self.git("rev-parse", "HEAD")
        self.assertIn("doc_lint", nightly.test_rows(text=nightly.base_rows_text(self.repo, self.base)))
        self.assertEqual(self.plan()["files"], {})

    def test_rows_a_base_s_folder_is_read_the_same_under_any_git_configuration(self):
        """The base's rows are read by git's plumbing: a host whose configuration numbers or
        colours the lines `git grep` prints, or reads its pattern as a fixed string, reads
        the same rows (each line of such a `git grep` is no row, and every row would read as
        new)."""
        plain = nightly.base_rows_text(self.repo, self.base)
        self.assertEqual(sorted(nightly.test_rows(text=plain)),
                         ["script_flow_603", "script_parse_603", "script_row_less", "unrelated_tests"])
        for key, value in (("grep.lineNumber", "true"), ("grep.column", "true"),
                           ("color.grep", "always"), ("grep.patternType", "fixed"),
                           ("grep.fullName", "true")):
            self.git("config", key, value)
            self.assertEqual(nightly.base_rows_text(self.repo, self.base), plain, key)
            self.git("config", "--unset", key)
        # the rows in file-name order, each a line, under a heading of their own
        self.assertEqual(plain.split("\n## Files\n\n")[-1], "".join(
            (self.repo / f"tests/rows/{stem}.md").read_text() for stem in (
                "script_flow_603", "script_parse_603", "script_row_less", "unrelated_tests")))
        # a row file a base holds without its closing newline is still a row of its own
        self.land("tests/rows/script_flow_603.md",
                  (self.repo / "tests/rows/script_flow_603.md").read_text().rstrip("\n"))
        self.assertEqual(sorted(nightly.test_rows(text=nightly.base_rows_text(
            self.repo, self.git("rev-parse", "HEAD")))),
            ["script_flow_603", "script_parse_603", "script_row_less", "unrelated_tests"])
        # a commit that holds neither the guide nor the folder has no row
        self.git("rm", "-q", "-r", "tests/rows", "tests/CLAUDE.md")
        self.git("commit", "-q", "-m", "no rows")
        self.assertEqual(nightly.base_rows_text(self.repo, self.git("rev-parse", "HEAD")), "")

    def test_rows_the_changed_rows_are_read_once_a_reach(self):
        """Every changed row file asks `reach` for the rows that moved; the answer is read
        once a call, whatever the count of row files the change holds."""
        self.land("tests/rows/doc_lint.md", "| `doc_lint.rs` | 1 | default | lints `src/wallet/` docs |\n")
        self.land("tests/rows/script_flow_603.md",
                  "| `script_flow_603.rs` | 1 | default | the interpreter's `script::spend` flow, again |\n")
        import affected_tests
        with patch.object(affected_tests, "changed_rows", wraps=affected_tests.changed_rows) as read:
            _, _, files = nightly.reach(["tests/rows/doc_lint.md", "tests/rows/script_flow_603.md"],
                                        self.repo, self.FILES[".cargo/mutants.toml"], None,
                                        nightly.base_rows_text(self.repo, self.base))
        self.assertEqual(read.call_count, 1)
        self.assertEqual(files, {"src/wallet/wire/mod.rs", "src/wallet/substrates/mod.rs"})

    def test_685_the_timeout_scales_with_the_shard_s_baseline_over_the_old_floor(self):
        self.assertEqual(nightly.MINIMUM_TEST_TIMEOUT,
                         {"script": 120, "beef": 300, "merkle": 120, "wire": 120,
                          "substrates": 120, "identity": 120, "numbers": 120})
        self.assertEqual(set(nightly.MINIMUM_TEST_TIMEOUT), set(nightly.SURFACES))
        self.assertGreater(nightly.TEST_TIMEOUT_MULTIPLIER, 1)


    # One surface of the complete run alone (the dispatch's `surface` input): its files in
    # its own shards; without the input the complete run is as it was.
    def surface_plan(self, surface, mode="complete", **more):
        commit = self.git("rev-parse", "HEAD")
        output = self.repo / "surface-plan.json"
        with patch.dict(os.environ, {"GITHUB_OUTPUT": ""}), \
                patch("sys.stdout", new=io.StringIO()):
            nightly.plan(argparse.Namespace(
                commit=commit, mode=mode, base_record=self.repo / "none", repo=self.repo,
                output=output, at=OUTSIDE, max_parallel=None, surface=surface, **more))
        return json.loads(output.read_text())

    def test_the_plan_filters_the_complete_run_to_the_surface(self):
        # RED before the change: the plan took no surface (every surface's shards).
        whole = self.surface_plan("")
        alone = self.surface_plan("beef")
        self.assertEqual((alone["mode"], alone["surface"], alone["lockfile"]),
                         ("complete", "beef", "generate"))
        self.assertEqual(alone["files"], {"beef": whole["files"]["beef"]})
        self.assertEqual(alone["matrix"], [m for m in whole["matrix"] if m["surface"] == "beef"])
        self.assertEqual(alone["surface_tests"], {"beef": whole["surface_tests"]["beef"]})
        self.assertEqual((alone["carried"], alone["shards"]), ([], len(alone["matrix"])))
        self.assertEqual(alone["why_complete"], "dispatched complete (a release that moves the "
                         "minor version, or by hand), the beef surface alone")
        self.assertEqual(nightly.callee_line(alone), "The callee rule added 0 files tonight "
                         "(complete: the beef surface alone).")
        # Every measured file is still the plan's `measured`, the selection's reading.
        self.assertEqual(alone["measured"], whole["measured"])

    def test_without_the_input_the_complete_run_is_unchanged(self):
        self.assertEqual(self.surface_plan(""), self.surface_plan(None))
        whole = self.surface_plan("")
        self.assertNotIn("surface", whole)
        self.assertEqual(set(whole["files"]), {m["surface"] for m in whole["matrix"]})
        self.assertGreater(len(whole["files"]), 1)
        self.assertEqual(whole["why_complete"],
                         "dispatched complete (a release that moves the minor version, or by hand)")

    def test_a_surface_that_is_none_an_incremental_mode_and_a_probe_are_refused(self):
        with self.assertRaisesRegex(SystemExit, "the surface `beefs` is none of the measured "
                                                "surfaces: script, beef, merkle, wire, "
                                                "substrates, identity"):
            self.surface_plan("beefs")
        with self.assertRaisesRegex(SystemExit, "dispatch it with the complete mode"):
            self.surface_plan("beef", mode="incremental")
        with self.assertRaisesRegex(SystemExit, "one surface alone is no probe"):
            self.surface_plan("beef", probe="src/transaction/beef.rs")
        with self.assertRaisesRegex(SystemExit, "one surface alone is no probe"):
            self.surface_plan("beef", probe_base="HEAD")

    def test_the_workflow_hands_the_input_to_the_plan_and_runs_the_mutants_alone(self):
        workflow = Path(__file__).resolve().parents[1].joinpath("workflows/nightly.yml").read_text()
        self.assertIn("\n      surface:\n", workflow)
        self.assertIn("          ONE_SURFACE: ${{ inputs.surface }}\n", workflow)
        self.assertIn('            --surface "$ONE_SURFACE"\n', workflow)
        # #1183: a probe's bound for one run, handed to the plan.
        self.assertIn("\n      probe_runner_hours:\n", workflow)
        self.assertIn("          PROBE_RUNNER_HOURS: ${{ inputs.probe_runner_hours }}\n", workflow)
        self.assertIn('            --probe-runner-hours "$PROBE_RUNNER_HOURS" ', workflow)
        # The shards a dispatch names, handed to the plan beside it.
        self.assertIn("\n      probe_shards:\n", workflow)
        self.assertIn("          PROBE_SHARDS: ${{ inputs.probe_shards }}\n", workflow)
        self.assertIn('--probe-runner-hours "$PROBE_RUNNER_HOURS" --probe-shards '
                      '"$PROBE_SHARDS" \\\n', workflow)
        # The fuzz targets, the full-set dispatch and the bench do not run beside it.
        self.assertEqual(workflow.count("inputs.probe_base == '' && inputs.surface == '' }}"), 3)


class IdentitySurface907(unittest.TestCase):
    """#907 line 4: the five identity files one run measured are floored in the record at
    their measured scores, so a night that mutates them holds each to that; since #705 the
    module's every other file is in the set too, held at GATE_FLOOR."""

    FLOORED = {"src/identity/client_attributes.rs": 93,
               "src/identity/query_bounds.rs": 100,
               "src/identity/evidence.rs": 100,
               "src/identity/contacts.rs": 100,
               "src/identity/contacts_cache.rs": 86}

    def test_the_identity_surface_is_the_five_floored_files_907(self):
        measured = nightly.measured_files()
        floors = nightly.load_floors(nightly.FLOORS_RECORD)
        for file in self.FLOORED:
            self.assertEqual(measured.get(file), "identity", file)
        self.assertEqual({f: floors[f]["percent"] for f in floors if f.startswith("src/identity/")},
                         self.FLOORED)
        self.assertEqual(nightly.complete_split(nightly.ESTIMATE_TARGETS)["identity"], 1)

    def test_705_every_identity_file_is_measured_the_split_contacts_actions_among_them(self):
        # RED before #705: `contacts_actions.rs`, split off `contacts.rs`, and the module's
        # seventeen other files were in no set.
        measured = nightly.measured_files()
        files = sorted(str(p) for p in Path("src/identity").glob("*.rs")
                       if not nightly.is_test_only(str(p)))
        self.assertIn("src/identity/contacts_actions.rs", files)
        self.assertEqual({f: measured.get(f) for f in files}, {f: "identity" for f in files})
        # 26 since #1187's split of `client.rs` added `client_display.rs` and `client_lookup.rs`;
        # 27 since its split of `types.rs` added `config.rs`; 28 since #1328 added
        # `client_lookup_door.rs`, the lookup parsers' test door, measured under the tests.
        self.assertEqual(len(files), 28)
        self.assertFalse(any(nightly.is_gate_path(f) for f in files))

    def test_the_identity_surface_keeps_its_own_unit_tests_907(self):
        skips = nightly.test_skips("identity")
        self.assertNotIn("identity::", skips)
        self.assertIn("wallet::", skips)


class SelectionWitnesses685(unittest.TestCase):
    """#685's two findings on the tree: the tests that kill a file's mutants are in its
    shard's command. Until #685 the script surface's fixed list held neither."""

    def targets(self, file):
        return [a.removeprefix("--cargo-arg=--test=") for a in nightly.mutation_args(
            "script", "0/1", [file]) if a.startswith("--cargo-arg=--test=")]

    def test_key_point_s_shard_runs_the_660_tests(self):
        targets = self.targets("src/script/spend/key_point.rs")
        self.assertIn("pubkey_encoding_660", targets)
        self.assertIn("pubkey_point_shapes_660_adv", targets)

    def test_multisig_s_shard_runs_the_625_tests(self):
        self.assertIn("p2pk_hybrid_625", self.targets("src/script/templates/multisig.rs"))

    def test_the_complete_run_s_shards_stay_under_the_job_s_minutes_by_the_estimate(self):
        measured = nightly.measured_files()
        chosen = nightly.selection(measured)
        by_surface = {}
        for file, surface in sorted(measured.items()):
            by_surface.setdefault(surface, []).append(file)
        targets = {s: len(nightly.shard_tests(chosen, f)) for s, f in by_surface.items()}
        matrix = nightly.shard_matrix(by_surface, "complete", None, targets)
        self.assertEqual(len(matrix), sum(nightly.complete_shards(targets, {
            s: nightly.surface_minutes(s, by_surface[s], "complete", None, targets[s])
            for s in nightly.SURFACES}).values()))
        late = [m for m in matrix if m["estimated_minutes"] >= nightly.JOB_MINUTES]
        self.assertEqual(late, [])

    def test_the_complete_run_s_shards_are_derived_from_the_sets_as_they_stand(self):
        # A complete run's counts follow each surface's set: twenty more test binaries in
        # every set raise the counts where the estimate needs it and leave every shard under
        # the ceiling, by the slope and in two parts. RED while the counts were a fixed list:
        # one binary more in the script surface's set put its shards at the job's minutes.
        measured = nightly.measured_files()
        chosen = nightly.selection(measured)
        by_surface = {}
        for file, surface in sorted(measured.items()):
            by_surface.setdefault(surface, []).append(file)
        targets = {s: len(nightly.shard_tests(chosen, f)) for s, f in by_surface.items()}
        counts = {}
        for extra in (0, 1, 20):
            grown = {s: t + extra for s, t in targets.items()}
            matrix = nightly.shard_matrix(by_surface, "complete", None, grown)
            counts[extra] = {s: sum(1 for m in matrix if m["surface"] == s) for s in grown}
            over = [m for m in matrix if m["estimated_minutes"] > nightly.SHARD_CEILING_MINUTES]
            self.assertEqual(over, [], extra)
            two_part = {s: nightly.COMPLETE_RUN_MUTANTS[s]
                        * nightly.two_part_minutes_per_mutant(s, grown[s]) / counts[extra][s]
                        for s in grown}
            self.assertEqual({s: m for s, m in two_part.items()
                              if m > nightly.SHARD_CEILING_MINUTES}, {}, extra)
        for surface in targets:
            self.assertLessEqual(counts[0][surface], counts[1][surface])
            self.assertLessEqual(counts[1][surface], counts[20][surface])
        # The night's sample keeps its cap: a night of the same files is not a complete run.
        night = nightly.shard_matrix(by_surface, "incremental", None, targets)
        for surface in targets:
            self.assertLessEqual(sum(1 for m in night if m["surface"] == surface),
                                 nightly.COMPLETE_SHARDS[surface])

    def test_complete_shards_reads_the_slope_minutes_it_is_given(self):
        # The slope term counts too: minutes past the two-part estimate raise the count (at
        # ten targets the two-part rate is below the slope's), and a surface whose minutes
        # are nothing keeps COMPLETE_SHARDS.
        ceiling = nightly.SHARD_CEILING_MINUTES
        self.assertEqual(nightly.complete_shards({"script": 10}, {"script": 20 * ceiling}),
                         {"script": 20})
        self.assertEqual(nightly.complete_shards({"script": 10}, {"script": 20 * ceiling + 1}),
                         {"script": 21})
        self.assertEqual(nightly.complete_shards({"merkle": 3}, {"merkle": 0}),
                         {"merkle": nightly.COMPLETE_SHARDS["merkle"]})

    def test_703_fold_2_the_complete_split_is_the_record_s_method_over_the_direct_reading(self):
        # The record's largest remainder over the fold's estimate (8, 3, 1, 3, 5), each
        # surface raised to its two-part ceiling (substrates 8); the fold before kept 9, 3,
        # 1, 3, 4 from the callers' level, which the method does not give.
        # #705's fold: the BEEF and script surfaces raised to the slope's need over each set
        # as it is.
        self.assertEqual({**nightly.complete_split(nightly.ESTIMATE_TARGETS), **nightly.SLOPE_RAISED},
                         nightly.COMPLETE_SHARDS)

    def test_703_fold_2_no_complete_shard_s_two_part_estimate_passes_the_ceiling(self):
        self.assertLess(nightly.SHARD_CEILING_MINUTES, nightly.JOB_MINUTES)
        over = {s: round(nightly.COMPLETE_RUN_MUTANTS[s] * nightly.two_part_minutes_per_mutant(
                    s, nightly.ESTIMATE_TARGETS[s]) / nightly.COMPLETE_SHARDS[s])
                for s in nightly.SURFACES}
        self.assertEqual({s: m for s, m in over.items() if m >= nightly.SHARD_CEILING_MINUTES}, {})

    def test_685_fold_transaction_s_binaries_are_in_a_script_file_s_set_only_by_naming_script(self):
        # The direct reading (the keeper's word, 11-03 16:1xZ): a binary that uses
        # `transaction` (a caller of `script`) and names `script` neither by a path nor
        # in its row is not in a script file's set; the branch's callers' level put it there.
        import affected_tests
        tree = affected_tests.Tree(Path("."))
        targets = set(self.targets("src/script/templates/multisig.rs"))
        transaction_only = {b for b in tree.direct("transaction") if "script" not in tree.uses[b]}
        self.assertTrue(transaction_only - affected_tests.APART - nightly.COST_CHECKS)
        self.assertEqual(targets & transaction_only, set())
        self.assertEqual({t for t in targets if "script" not in tree.uses[t]}, set())

    def test_705_a_binary_whose_honest_run_passes_the_memory_ceiling_is_a_cost_check(self):
        # The probe of 2026-11-30 (run 46372808784): the script shard's whole-set
        # baseline aborted in `overlay_ship_discovery_804` on a refused allocation under
        # the job's `ulimit -v 4000000`; its honest run peaks at about 3.2 GB resident
        # (three tests of 16 MiB BEEFs at once), the next binary of the set at 0.8 GB.
        # A baseline that cannot pass is no verdict on any mutant: the binary is a cost
        # check, left to the full-suite gate, and no shard's command names it.
        self.assertIn("overlay_ship_discovery_804", nightly.COST_CHECKS)
        for file in ("src/script/templates/p2pkh.rs", "src/script/spend/key_point.rs"):
            self.assertNotIn("overlay_ship_discovery_804", self.targets(file))

    def test_the_fixed_lists_targets_are_all_in_the_reach_sets(self):
        # The script surface's former named five and every `tests/script_*.rs` among them.
        targets = set(self.targets("src/script/spend/key_point.rs"))
        former = {"template_tests", "sighash_tests", "resource_limits", "conformance_scripts",
                  "identity_spend_witness", *(p.stem for p in Path("tests").glob("script_*.rs"))}
        self.assertEqual(former - targets, set())
        self.assertFalse(targets & nightly.COST_CHECKS)


class RecordCarriesTheFigures(unittest.TestCase):
    """Cut 7: the night's rows over the record, each figure's provenance named."""

    ISSUE = "https://github.com/Calhooon/bsv-rs/issues/602"

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.measured = {"src/transaction/beef.rs": "beef", "src/script/script.rs": "script",
                         "src/wallet/wire/reader.rs": "wire"}
        self.base = {"schema_version": 1, "commit": "c" * 40,
                     "complete_run": {"run_id": "100", "commit": "c" * 40,
                                      "lockfile_sha256": "d" * 64},
                     "runs": [{"run_id": "100", "commit": "c" * 40, "mode": "complete", "files": 3}],
                     "files": {
                         "src/transaction/beef.rs": self.row(8, 2, "100"),     # 80%, at its floor
                         "src/script/script.rs": self.row(6, 4, "100"),      # 60%, below 80
                         "src/wallet/wire/reader.rs": self.row(9, 1, "100"),
                         "src/wallet/wire/gone.rs": self.row(9, 1, "100"),   # no longer measured
                     }}

    def row(self, caught, missed, run_id, commit="c" * 40):
        return {"surface": "x", "generated": caught + missed, "caught": caught, "missed": missed,
                "timeout": 0, "unviable": 0, "viable": caught + missed,
                "score_percent": 100 * caught / (caught + missed), "no_viable": False,
                "provenance": "night", "run_id": run_id, "commit": commit}

    def night(self, *outcomes):
        scores = ScoreTests("test_exact_floor_and_unviable_exclusion")
        scores.setUp()
        self.addCleanup(scores.doCleanups)
        scores.file = "src/transaction/beef.rs"
        scores.fixture(list(outcomes), surface="beef", shard="0/1", commit="e" * 40)
        return scores.root

    def plan(self, matrix, files):
        return {"mode": "incremental", "commit": "e" * 40, "measured": self.measured,
                "files": files, "matrix": matrix}

    def test_the_night_merges_onto_the_complete_run(self):
        night = nightly.collect(self.night(*["CaughtMutant"] * 9, "MissedMutant"), None, {},
                                planned={("beef", "0/1")}, floor_files=False)
        plan = self.plan([{"surface": "beef", "shard": "0/1"}], {"beef": ["src/transaction/beef.rs"]})
        rows, findings, errors, record = nightly.merge(night, plan, self.base, {}, "200")
        self.assertEqual(errors, [])
        by_file = {row["file"]: row for row in rows}
        self.assertEqual(set(by_file), set(self.measured))
        self.assertEqual((by_file["src/transaction/beef.rs"]["provenance"],
                          by_file["src/transaction/beef.rs"]["run_id"],
                          by_file["src/transaction/beef.rs"]["score_percent"]), ("night", "200", 90))
        self.assertEqual((by_file["src/wallet/wire/reader.rs"]["provenance"],
                          by_file["src/wallet/wire/reader.rs"]["run_id"],
                          by_file["src/wallet/wire/reader.rs"]["commit"]), ("carried", "100", "c" * 40))
        self.assertEqual(record["complete_run"], self.base["complete_run"])
        self.assertEqual([r["run_id"] for r in record["runs"]], ["100", "200"])
        self.assertEqual(record["files"]["src/transaction/beef.rs"]["commit"], "e" * 40)
        self.assertNotIn("src/wallet/wire/gone.rs", record["files"])
        # The next night carries tonight's figure with tonight's run named.
        later = nightly.merge({"files": []}, dict(plan, commit="f" * 40), record, {}, "300")[0]
        row = {r["file"]: r for r in later}["src/transaction/beef.rs"]
        self.assertEqual((row["provenance"], row["run_id"], row["commit"]), ("carried", "200", "e" * 40))

    def test_the_record_names_the_slots_the_run_held_and_why_791(self):
        plan = dict(self.plan([], {}), max_parallel=14,
                    max_parallel_reason="at 07:00Z, inside this crate's window")
        run = nightly.merge({"files": []}, plan, self.base, {}, "200")[3]["runs"][-1]
        self.assertEqual((run["max_parallel"], run["max_parallel_reason"]),
                         (14, "at 07:00Z, inside this crate's window"))
        # A plan before #791 names none, and the record adds none.
        older = nightly.merge({"files": []}, self.plan([], {}), self.base, {}, "200")[3]
        self.assertNotIn("max_parallel", older["runs"][-1])

    def test_a_run_with_a_tail_names_the_tail_in_the_record_sentence_791(self):
        import mutants_record as record
        window = {"max_parallel": 14, "max_parallel_reason": "at 03:00Z, inside this crate's window"}
        self.assertEqual(record.slots(window), "at 14 at a time, at 03:00Z, inside this crate's window; ")
        tail = dict(window, shards_tail=9, max_parallel_tail=6)
        self.assertEqual(record.slots(tail),
                         "at 14 at a time for the window's shards and the 9 after them at 6 (the tail "
                         "matrix, #791), at 03:00Z, inside this crate's window; ")
        self.assertEqual(record.slots({}), "at six at a time, ")

    def test_a_record_before_791_is_rewritten_byte_for_byte_791(self):
        import mutants_record as record
        census = Path(__file__).resolve().parents[2] / "docs" / "census"
        doc = json.loads((census / "mutants-2026-11-04.json").read_text())
        self.assertNotIn("max_parallel_reason", doc["runs"]["complete"])
        self.assertEqual(record.markdown_complete(doc),
                         (census / "mutants-2026-11-04.md").read_text())
        doc["runs"]["complete"].update(max_parallel=14, max_parallel_reason="at 07:00Z, inside this crate's window",
                          github_waits=["the macos-26-arm64 image failure | run 41861794622"])
        text = record.markdown_complete(doc)
        self.assertIn("(23 shards at 14 at a time, at 07:00Z, inside this crate's window; ", text)
        self.assertIn("\n- the macos-26-arm64 image failure | run 41861794622\n", text)
        with self.assertRaises(argparse.ArgumentTypeError):
            record.one_line("an incident\n## a heading")

    def test_a_carried_figure_below_its_floor_is_a_finding_not_a_failure(self):
        plan = self.plan([], {})
        rows, findings, errors, _ = nightly.merge({"files": []}, plan, self.base, {}, "200")
        self.assertEqual(errors, [])
        self.assertEqual(len(findings), 1)
        self.assertIn("src/script/script.rs: carried 60.00% below its 80% floor, measured by "
                      f"run 100 at {'c' * 40}", findings[0])
        script = {r["file"]: r for r in rows}["src/script/script.rs"]
        self.assertIs(script["passed"], False)
        # Below its floor tonight, the same file fails the night.
        night = {"files": [dict(script, provenance=None, passed=False)], "errors": ["x: below"]}
        self.assertEqual(nightly.merge(night, plan, self.base, {}, "200")[1], [])

    def test_a_carried_floor_is_judged_by_the_record(self):
        floors = {"src/wallet/wire/reader.rs": {"percent": 95, "issue": self.ISSUE}}
        _, findings, errors, _ = nightly.merge({"files": []}, self.plan([], {}), self.base,
                                               floors, "200")
        self.assertEqual(errors, [])
        self.assertTrue(any(f.startswith("src/wallet/wire/reader.rs: carried 90.00% below its 95%")
                            for f in findings))
        floors = {"src/wallet/wire/absent.rs": {"percent": 50, "issue": self.ISSUE}}
        errors = nightly.merge({"files": []}, self.plan([], {}), self.base, floors, "200")[2]
        self.assertEqual(errors, ["floor has no measured file: src/wallet/wire/absent.rs"])

    def report(self, plan, results, floors=None):
        (self.root / "base").mkdir(exist_ok=True)
        nightly.write_json(self.root / "base" / "record.json", self.base)
        nightly.write_json(self.root / "plan.json", plan)
        (self.root / "Cargo.lock").write_text("# the lock\n")
        if floors is None:
            floors = self.root / "ratchets.json"
            floors.write_text("{}")
        (self.root / "record").mkdir(exist_ok=True)
        output = self.root / "summary.json"
        with patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": ""}):
            status = nightly.report(argparse.Namespace(
                input=results, output=output, expected_shards=None,
                floors=floors, commit="e" * 40, plan=self.root / "plan.json",
                base_record=self.root / "base", record_output=self.root / "record" / "record.json",
                lockfile=self.root / "Cargo.lock", run_id="200"))
        return status, json.loads(output.read_text()), output.with_suffix(".md").read_text()

    # #1183: a run that judges the floors at a commit holding no floors record is red, naming
    # it; one at a commit holding the record older than the split is judged by that record.
    def commit_tree(self):
        tree = self.root / "commit"
        (tree / "docs").mkdir(parents=True, exist_ok=True)
        return tree / "docs" / "ratchets" / "tree.json", tree / "docs" / "ratchets.json"

    def assert_red_for_the_missing_record(self, status, result, split, older):
        self.assertEqual((status, result["passed"], result["complete"]), (1, False, False))
        self.assertEqual(result["errors"], [
            f"invalid mutation evidence: no floors record: neither `{split.as_posix()}` nor "
            f"`{older.as_posix()}` is at this commit; a run that judges the floors cannot "
            f"pass without them"])
        self.assertFalse((self.root / "record" / "record.json").exists())

    def test_a_night_at_a_commit_with_no_floors_record_stays_red_1183(self):
        split, older = self.commit_tree()
        plan = self.plan([{"surface": "beef", "shard": "0/1"}],
                         {"beef": ["src/transaction/beef.rs"]})
        status, result, _ = self.report(plan, self.night(*["CaughtMutant"] * 9, "MissedMutant"),
                                        floors=split)
        self.assert_red_for_the_missing_record(status, result, split, older)

    def test_a_complete_run_at_a_commit_with_no_floors_record_stays_red_1183(self):
        split, older = self.commit_tree()
        plan = dict(self.plan([{"surface": "beef", "shard": "0/1"}],
                              {"beef": ["src/transaction/beef.rs"]}), mode="complete")
        status, result, _ = self.report(plan, self.night(*["CaughtMutant"] * 10), floors=split)
        self.assert_red_for_the_missing_record(status, result, split, older)
        # One surface of the complete run alone, and a run with no plan, judge floors too.
        status, result, _ = self.report(dict(plan, surface="beef"),
                                        self.night(*["CaughtMutant"] * 10), floors=split)
        self.assert_red_for_the_missing_record(status, result, split, older)
        output = self.root / "no-plan.json"
        with patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": ""}):
            status = nightly.report(argparse.Namespace(
                input=self.night(*["CaughtMutant"] * 10), output=output, expected_shards=None,
                floors=split))
        self.assert_red_for_the_missing_record(status, json.loads(output.read_text()), split,
                                               older)

    def test_a_night_at_a_commit_with_the_older_record_is_judged_by_it_1183(self):
        split, older = self.commit_tree()
        older.write_text(json.dumps({"mutation_floors": {
            "src/wallet/wire/reader.rs": {"percent": 95, "issue": self.ISSUE}}}))
        plan = self.plan([{"surface": "beef", "shard": "0/1"}],
                         {"beef": ["src/transaction/beef.rs"]})
        status, result, markdown = self.report(
            plan, self.night(*["CaughtMutant"] * 9, "MissedMutant"), floors=split)
        self.assertEqual((status, result["errors"]), (0, []))
        self.assertTrue(any(f.startswith("src/wallet/wire/reader.rs: carried 90.00% below "
                                         "its 95%") for f in result["findings"]),
                        result["findings"])
        self.assertIn(f"`mutation_floors`, read from `{older.as_posix()}`, the record this "
                      f"commit holds (older than `{split.as_posix()}`)", markdown)

    def test_705_a_probe_is_judged_and_writes_no_record(self):
        plan = dict(self.plan([{"surface": "beef", "shard": "0/1"}],
                              {"beef": ["src/transaction/beef.rs"]}),
                    mode="probe", probe="src/transaction/beef.rs")
        night = self.night(*["CaughtMutant"] * 9, "MissedMutant")
        # The shard ran to its end (#1183): its record carries the mark `run` writes.
        for manifest in night.rglob("run.json"):
            nightly.write_json(manifest, {**json.loads(manifest.read_text()), "finished": True})
        status, result, markdown = self.report(plan, night)
        self.assertEqual((status, result["complete"], result["mode"]), (0, True, "probe"))
        self.assertEqual([row["file"] for row in result["files"]], ["src/transaction/beef.rs"])
        self.assertFalse((self.root / "record" / "record.json").exists())
        self.assertIn("Mode: a probe of `src/transaction/beef.rs` alone in 1 shard (#705, "
                      "#1183)", markdown)

    def test_the_scoreboard_names_each_figures_provenance(self):
        status, result, markdown = self.report(
            self.plan([{"surface": "beef", "shard": "0/1"}], {"beef": ["src/transaction/beef.rs"]}),
            self.night(*["CaughtMutant"] * 9, "MissedMutant"))
        self.assertEqual(status, 0, result["errors"])
        self.assertIn("| Result | Figure |", markdown)
        self.assertIn("| `src/transaction/beef.rs` | 9 | 1 | 0 | 0 | 90.00% | 80% | PASS | night |",
                      markdown)
        self.assertIn(f"| FAIL | carried: run 100 at `{'c' * 8}` |", markdown)
        self.assertIn(f"the complete run 100 at `{'c' * 40}`", markdown)
        self.assertIn("Carried below their floors", markdown)
        record = json.loads((self.root / "record" / "record.json").read_text())
        self.assertEqual(record["lockfile_sha256"], nightly.lockfile_digest(self.root / "Cargo.lock"))
        self.assertTrue((self.root / "record" / "Cargo.lock").is_file())

    def test_fold2_the_record_and_the_scoreboard_name_the_callee_rules_files(self):
        plan = dict(self.plan([{"surface": "beef", "shard": "0/1"}],
                              {"beef": ["src/transaction/beef.rs"]}),
                    callee_rule=True, callee_added=["src/wallet/wire/reader.rs"])
        status, result, markdown = self.report(plan, self.night(*["CaughtMutant"] * 9, "MissedMutant"))
        self.assertEqual(status, 0, result["errors"])
        run = json.loads((self.root / "record" / "record.json").read_text())["runs"][-1]
        self.assertEqual((run["run_id"], run["commit"], run["callee_added"]), ("200", "e" * 40, 1))
        self.assertIn("The callee rule added 1 file tonight (incremental): "
                      "`src/wallet/wire/reader.rs`.", markdown)
        # A night where it adds none, and a complete run, print 0 with the mode named.
        empty = self.root / "no-shards"
        empty.mkdir()
        _, _, markdown = self.report(dict(self.plan([], {}), callee_rule=True, callee_added=[]),
                                     empty)
        self.assertIn("The callee rule added 0 files tonight (incremental).", markdown)
        self.assertEqual(json.loads((self.root / "record" / "record.json").read_text())
                         ["runs"][-1]["callee_added"], 0)
        night = nightly.merge({"files": []}, {"mode": "complete", "commit": "e" * 40,
                                              "measured": {}, "callee_added": []}, None, {}, "300")[3]
        self.assertEqual(night["runs"], [{"run_id": "300", "commit": "e" * 40, "mode": "complete",
                                          "files": 0, "callee_added": 0}])
        self.assertIn("The callee rule added 0 files tonight (complete: every file measured).",
                      nightly.callee_line({"mode": "complete", "callee_rule": True,
                                           "callee_added": []}))
        self.assertIn("The callee rule is off (`CALLEE_RULE`): it added 0 files tonight (incremental).",
                      nightly.callee_line({"mode": "incremental", "callee_rule": False,
                                           "callee_added": []}))

    def test_an_empty_plan_carries_every_figure(self):
        empty = self.root / "no-shards"
        empty.mkdir()
        status, result, markdown = self.report(self.plan([], {}), empty)
        self.assertEqual(status, 0, result["errors"])
        self.assertEqual({r["provenance"] for r in result["files"]}, {"carried"})
        self.assertEqual(len(json.loads((self.root / "record" / "record.json").read_text())
                             ["runs"]), 2)

    def test_a_missing_shard_fails_the_night_and_writes_no_record(self):
        status, result, _ = self.report(
            self.plan([{"surface": "beef", "shard": "0/2"}, {"surface": "beef", "shard": "1/2"}],
                      {"beef": ["src/transaction/beef.rs"]}),
            self.night("CaughtMutant"))
        self.assertEqual(status, 1)
        self.assertFalse(result["complete"])
        self.assertFalse((self.root / "record" / "record.json").exists())

    def test_an_incremental_shard_with_no_mutant_is_complete(self):
        root = self.night("CaughtMutant")
        shard = root / "beef-1-2"
        shard.mkdir()
        nightly.write_json(shard / "run.json", {
            "surface": "beef", "shard": "1/2", "commit": "e" * 40, "exit_code": 0, "empty": True,
            "files": ["src/transaction/beef.rs"], "command": ["cargo", "mutants", "--shard", "1/2"]})
        nightly.write_json(shard / "candidates.json", [])
        self.change_shard(root, "0/2")
        result = nightly.collect(root, None, {}, planned={("beef", "0/2"), ("beef", "1/2")},
                                 floor_files=False)
        self.assertTrue(result["passed"], result["errors"])
        # Without the runner's mark, a shard with no candidates is broken evidence.
        self.change_json(shard / "run.json", lambda d: d.pop("empty"))
        self.assertFalse(nightly.collect(root, None, {}, planned={("beef", "0/2"), ("beef", "1/2")},
                                         floor_files=False)["complete"])

    def change_json(self, path, edit):
        data = json.loads(path.read_text())
        edit(data)
        nightly.write_json(path, data)

    def change_shard(self, root, shard):
        for run in root.glob("beef-0-1/run.json"):
            self.change_json(run, lambda d: d.update(shard=shard, command=["cargo", "mutants",
                                                                           "--shard", shard]))

    def test_the_newest_record_of_the_line_on_the_pins_ancestry_is_carried(self):
        def artifact(id, created, branch="beta", expired=False):
            return {"id": id, "name": nightly.RECORD_ARTIFACT, "expired": expired,
                    "created_at": created, "workflow_run": {"id": id * 10, "head_branch": branch}}
        bodies = {1: "a", 2: "b", 3: "c", 4: "d", 5: "e"}
        listing = [artifact(1, "2026-11-01"), artifact(2, "2026-11-03"),
                   artifact(3, "2026-11-04", branch="main"), artifact(4, "2026-11-05", expired=True),
                   artifact(5, "2026-11-02")]
        def fetch(a):
            commit = bodies[a["id"]] * 40
            return {"record.json": json.dumps({"commit": commit,
                                               "complete_run": {"commit": "a" * 40}}).encode()}
        # Run 2's commit is not on the pin's ancestry (it measured a later commit).
        ancestors = {"a" * 40, "e" * 40}
        found, files = nightly.newest_record(listing, "beta", "f" * 40, fetch,
                                             lambda old, new: old in ancestors)
        self.assertEqual(found["id"], 5)
        self.assertEqual(nightly.newest_record([], "beta", "f" * 40, fetch, lambda o, n: True),
                         (None, None))



    # One surface of the complete run alone: judged against its floors, recorded nowhere.
    def alone(self, *outcomes, matrix=None):
        plan = dict(self.plan(matrix or [{"surface": "beef", "shard": "0/1"}],
                              {"beef": ["src/transaction/beef.rs"]}),
                    mode="complete", surface="beef")
        return self.report(plan, self.night(*outcomes))

    def test_a_surface_alone_is_judged_against_its_floors_and_writes_no_record(self):
        # RED before the change: a complete plan of one surface failed on every other
        # surface's files (`measured, but neither tonight's nor the record's`).
        status, result, markdown = self.alone(*["CaughtMutant"] * 9, "MissedMutant")
        self.assertEqual((status, result["errors"]), (0, []))
        self.assertEqual((result["complete"], result["mode"], result["surface"]),
                         (True, "complete", "beef"))
        self.assertEqual([(row["file"], row["passed"]) for row in result["files"]],
                         [("src/transaction/beef.rs", True)])
        self.assertFalse((self.root / "record" / "record.json").exists())
        self.assertIn("Mode: the beef surface of the complete run alone: its files judged "
                      "against their floors, nothing carried, no record written", markdown)
        self.assertIn("| `src/transaction/beef.rs` | 9 | 1 | 0 | 0 | 90.00% | 80% | PASS |",
                      markdown)

    def test_a_surface_alone_below_its_floor_or_short_of_a_shard_is_red(self):
        status, result, _ = self.alone(*["CaughtMutant"] * 7, *["MissedMutant"] * 3)
        self.assertEqual(status, 1)
        self.assertIn("src/transaction/beef.rs: below 80% or no viable mutants", result["errors"])
        status, result, _ = self.alone(
            *["CaughtMutant"] * 9, "MissedMutant",
            matrix=[{"surface": "beef", "shard": "0/2"}, {"surface": "beef", "shard": "1/2"}])
        self.assertEqual(status, 1)
        self.assertTrue(any("missing or unexpected shards against the plan" in e
                            for e in result["errors"]), result["errors"])
        self.assertFalse((self.root / "record" / "record.json").exists())
        # A plan of one surface that names another's shard is refused.
        status, result, _ = self.alone(
            *["CaughtMutant"] * 9, "MissedMutant",
            matrix=[{"surface": "beef", "shard": "0/1"}, {"surface": "wire", "shard": "0/1"}])
        self.assertIn("a plan of the beef surface alone names shards of wire", result["errors"])


class TwoStageConfirmation705(unittest.TestCase):
    """#705: a survivor is confirmed in two stages, stage one `--lib` and the file's reaching
    rows, stage two the shard's whole set on stage one's survivors alone; a timeout of either
    is #781's lone re-run on the shard's command, and the record names the stage of each
    kill. The witness: two files, a kill in each stage, a survivor of both, a timeout."""

    A, B = "src/wallet/wire/a.rs", "src/wallet/wire/b.rs"
    SHARD = ["cargo", "mutants", "--sharding", "round-robin", "--shard", "0/1",
             "--cargo-arg=--lib", "--cargo-arg=--test=t_a", "--cargo-arg=--test=t_b",
             "--cargo-arg=--test=wire_tracing_sink"]
    WHOLE = ["t_a", "t_b", "wire_tracing_sink"]
    # Each mutant's outcome in stage one, stage two and its lone re-run.
    PLAN = {"a1": ("CaughtMutant", None, None), "a2": ("MissedMutant", "CaughtMutant", None),
            "b1": ("MissedMutant", "MissedMutant", None), "b2": ("Timeout", None, "CaughtMutant")}

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(self.temp.name)
        for file in (self.A, self.B):
            Path(file).parent.mkdir(parents=True, exist_ok=True)
            Path(file).write_text("fn f() -> usize {\n    0\n}\n")
        self.mutants = {key: {"file": self.A if key[0] == "a" else self.B,
                              "name": f"{self.A if key[0] == 'a' else self.B}:{key[1]}:5: "
                                      f"replace f with {key}",
                              "span": {"start": {"line": int(key[1]), "column": 5}},
                              "genre": "FnValue", "replacement": "1",
                              "function": {"function_name": "f"}}
                        for key in self.PLAN}
        self.key = {m["name"]: k for k, m in self.mutants.items()}

    def outcomes(self, entries):
        return TimeoutReRun781.outcomes([(self.mutants[k], s) for k, s in entries])

    def run_night(self, plan=None, exit_of=None, night_plan=None, args_of=None, listing=None,
                  deadline=None, bound_at=None, written=None, cut=None, shard="0/1",
                  stages=None):
        """`run` on the witness's shard, cargo faked: its calls, status and `run.json`;
        `exit_of(stage, code)` the fake's exit code for a pass of that stage; `listing` the
        listing's text, else the witness's mutants as JSON; `written`, the outcomes the
        tool wrote in the pass of stage `bound_at` before the deadline stopped it (#1639),
        and `cut` what the stop left of that file: `torn` (its first half), `empty` or
        `missing`."""
        plan = plan or dict(self.PLAN)
        night = Path(self.temp.name) / "plan.json"
        nightly.write_json(night, night_plan or {"mode": "incremental",
                                                 "files": {"wire": [self.A, self.B]},
                                                 "surface_tests": {"wire": self.WHOLE},
                                                 "stage_one": {self.A: ["t_a"], self.B: []}})
        output, calls = Path(self.temp.name) / "run", []
        # The environment each cargo command was given (#1183), one a call.
        self.environments = []

        def cargo(command, stdout=None, timeout=None, env=None, **_):
            self.environments.append(env)
            calls.append(command)
            if "--list" in command:
                stdout.write(json.dumps(list(self.mutants.values())) if listing is None
                             else listing)
                return subprocess.CompletedProcess(command, 0)
            where = command[command.index("--output") + 1]
            stage = 1 if "/stage/1/" in where else 2 if "/stage/2/" in where else 3
            given = [self.key[n] for n in self.key
                     if nightly.exact_name(n) in command]
            if timeout is not None and stage == bound_at:
                if written is not None:
                    # The tool's file as it stands after `written` mutants: no end time.
                    out = Path(where) / "mutants.out"
                    out.mkdir(parents=True)
                    done = self.outcomes([(k, plan[k][stage - 1]) for k in given[:written]])
                    nightly.write_json(out / "outcomes.json", {**done, "end_time": None})
                    whole = (out / "outcomes.json").read_text()
                    if cut == "torn":
                        (out / "outcomes.json").write_text(whole[:len(whole) // 2])
                    elif cut == "empty":
                        (out / "outcomes.json").write_text("")
                    elif cut == "missing":
                        (out / "outcomes.json").unlink()
                    elif cut is not None:
                        (out / "outcomes.json").write_text(cut[1])  # ("text", its content)
                raise subprocess.TimeoutExpired(command, timeout)
            entries = [(k, plan[k][stage - 1]) for k in given]
            out = Path(where) / "mutants.out"
            out.mkdir(parents=True)
            nightly.write_json(out / "outcomes.json", self.outcomes(entries))
            # The tool's log of a mutant, where a test names one (`self.logs`, by the
            # witness's key and the stage), at the path its outcome gives.
            for index, (key, _) in enumerate(entries):
                text = getattr(self, "logs", {}).get((key, stage))
                if text is not None:
                    (out / "log").mkdir(exist_ok=True)
                    (out / "log" / f"{index}.log").write_text(text)
            codes = {"MissedMutant": 2, "Timeout": 3}
            code = max([codes.get(s, 0) for _, s in entries], default=0)
            return subprocess.CompletedProcess(
                command, exit_of(stage, code) if exit_of else code)

        # A pass under a deadline is a process of its own session (`bounded_run`, #705's
        # review): the fake records what it is given and what it is sent.
        self.popens, self.killed = [], []
        test = self

        class Pass:
            def __init__(self, command, env=None, start_new_session=False):
                self.command, self.pid, self.signals = command, 4242, []
                self.env = env
                self.result = None
                test.popens.append({"command": command, "session": start_new_session,
                                    "timeouts": [], "signals": self.signals})

            def wait(self, timeout=None):
                test.popens[-1]["timeouts"].append(timeout)
                if self.signals:
                    return -2
                self.result = cargo(self.command, timeout=timeout, env=self.env)
                return self.result.returncode

            def send_signal(self, number):
                self.signals.append(number)

        with patch("subprocess.run", side_effect=cargo), \
                patch("subprocess.Popen", side_effect=Pass), \
                patch.object(nightly.os, "killpg",
                             side_effect=lambda pid, sig: self.killed.append((pid, sig))), \
                patch("subprocess.check_output", return_value="c" * 40), \
                patch.object(nightly, "mutation_args",
                             side_effect=args_of or (lambda *_, **__: list(self.SHARD))), \
                patch.object(nightly, "test_skips", return_value=[]), \
                patch("sys.stdout", new=io.StringIO()) as printed:
            status = nightly.run(argparse.Namespace(
                output=output, file=[], plan=night, surface="wire", shard=shard,
                commit=None, deadline_minutes=deadline,
                **({} if stages is None else {"stages": stages})))
        self.printed = printed.getvalue()  # what the shard printed, for a test that reads it
        return status, calls, json.loads((output / "run.json").read_text())

    def test_1183_every_staged_pass_and_rerun_gets_the_surface_s_level(self):
        # A probe's shard runs the staged path: its listing, stage one, stage two and a
        # timeout's lone re-run each get the surface's opt-level over the job's own, with or
        # without a deadline (each pass its own process then), and the record says it.
        variable = nightly.TEST_OPT_LEVEL_VARIABLE
        held = {k: v for k, v in os.environ.items() if k != variable}
        for deadline in (None, 50):
            with self.subTest(deadline=deadline):
                shutil.rmtree(Path(self.temp.name) / "run", ignore_errors=True)
                with patch.dict(nightly.SURFACE_BUILD_ENVIRONMENT, {"wire": {variable: "1"}}), \
                        patch.dict(os.environ, {**held, variable: "2"}, clear=True):
                    _, calls, metadata = self.run_night(deadline=deadline)
                self.assertEqual(len(self.environments), len(calls))
                stages = {"/stage/1/": 0, "/stage/2/": 0, "/rerun/": 0}
                for command in calls:
                    for part in stages:
                        stages[part] += any(part in word for word in command)
                self.assertEqual(stages, {"/stage/1/": 2, "/stage/2/": 1, "/rerun/": 1})
                self.assertEqual({(env or {}).get(variable) for env in self.environments},
                                 {"1"})
                self.assertEqual(metadata["confirmation"], nightly.CONFIRMATION_STAGES)
                self.assertEqual(metadata["test_opt_level"], "1")
                self.assertEqual(metadata["build_environment"][variable], "1")

    def packaged(self):
        """The witness's shard run, packaged as the score job reads it."""
        self.run_night()
        artifact = Path(self.temp.name) / "artifact"
        nightly.package(argparse.Namespace(run=Path(self.temp.name) / "run", output=artifact))
        return artifact

    def test_705_stage_one_runs_each_file_s_reaching_rows_and_stage_two_its_survivors(self):
        status, calls, metadata = self.run_night()
        self.assertEqual((status, metadata["exit_code"], metadata["confirmation"]), (3, 3, 2))
        lists, one_empty, one_a, two, rerun = calls
        self.assertIn("--list", lists)
        # Stage one: one pass per set, in place (no --jobs, no shard), each mutant by name.
        for call in (one_empty, one_a, two):
            self.assertIn("--in-place", call)
            self.assertNotIn("--jobs", call)
            self.assertNotIn("--shard", call)
        tests = [[a.removeprefix("--cargo-arg=--test=") for a in c
                  if a.startswith("--cargo-arg=--test=")] for c in (one_empty, one_a, two)]
        self.assertEqual(tests, [[], ["t_a"], self.WHOLE])
        self.assertEqual([[self.key[n] for n in self.key if nightly.exact_name(n) in c]
                          for c in (one_empty, one_a, two)], [["b1", "b2"], ["a1", "a2"],
                                                               ["a2", "b1"]])
        # The timeout's lone re-run is the shard's whole command (#781), not a stage's.
        self.assertNotIn("--in-place", rerun)
        self.assertIn("--cargo-arg=--test=t_b", rerun)
        self.assertEqual(rerun[rerun.index("--re") + 1],
                         nightly.exact_name(self.mutants["b2"]["name"]))
        self.assertEqual([(s["stage"], s["index"]) for s in metadata["stages"]],
                         [(1, 0), (1, 1), (2, 0)])
        diff = (Path(self.temp.name) / "run" / "stage" / "1" / "0" / "lines.diff").read_text()
        self.assertEqual(diff, f"--- a/{self.B}\n+++ b/{self.B}\n@@ -1,1 +1,1 @@\n"
                               f"-fn f() -> usize {{\n+fn f() -> usize {{\n"
                               f"@@ -2,1 +2,1 @@\n-    0\n+    0\n")

    def test_705_no_survivor_of_stage_one_runs_no_stage_two(self):
        plan = {k: ("CaughtMutant", None, None) for k in self.PLAN}
        status, calls, metadata = self.run_night(plan)
        self.assertEqual((status, len(calls)), (0, 3))
        self.assertEqual([s["stage"] for s in metadata["stages"]], [1, 1])

    def test_705_the_record_names_the_stage_of_each_kill(self):
        result = nightly.collect(self.packaged(), None, {})
        self.assertEqual(result["errors"], [f"{self.B}: below 80% or no viable mutants"])
        self.assertTrue(result["complete"])
        self.assertEqual(result["confirmation"], "two stages")
        rows = {row["file"]: row for row in result["files"]}
        self.assertEqual((rows[self.A]["caught"], rows[self.A]["missed"]), (2, 0))
        self.assertEqual((rows[self.B]["caught"], rows[self.B]["missed"]), (1, 1))
        self.assertEqual(rows[self.A]["caught_by_stage"], {"one": 1, "two": 1, "rerun": 0})
        self.assertEqual(rows[self.B]["caught_by_stage"], {"one": 0, "two": 0, "rerun": 1})
        self.assertEqual([(self.key[r["mutant"]], r["stage"]) for r in result["stage_kills"]],
                         [("a1", "one"), ("a2", "two"), ("b2", "rerun")])
        self.assertEqual([r.get("timed_out_in") for r in result["stage_kills"]],
                         [None, None, "one"])
        self.assertIn("stage one caught 1, stage two 1, the lone re-runs 1",
                      nightly.stage_text(result))

    def errors_with(self, edit):
        artifact = self.packaged()
        path = artifact / "run" / "run.json"
        metadata = json.loads(path.read_text())
        edit(metadata, artifact / "run")
        nightly.write_json(path, metadata)
        return nightly.collect(artifact, None, {})["errors"]

    def test_705_a_survivor_without_stage_two_fails_closed(self):
        def drop(metadata, _):
            metadata["stages"] = metadata["stages"][:2]
        self.assertIn("('wire', '0/1'): 2 stage-one survivors and no stage two",
                      self.errors_with(drop))

    def test_705_stage_two_on_less_than_the_whole_set_fails_closed(self):
        def narrow(metadata, _):
            metadata["stages"][2]["tests"] = ["t_a"]
        self.assertIn("('wire', '0/1'): stage two runs 1 binaries, not the shard's whole set "
                      "of 3", self.errors_with(narrow))

    def test_705_stage_two_on_other_mutants_than_the_survivors_fails_closed(self):
        def other(metadata, _):
            metadata["stages"][2]["mutants"] = metadata["stages"][2]["mutants"][:1]
        self.assertIn("('wire', '0/1'): stage two ran 1 mutants, not stage one's 2 survivors",
                      self.errors_with(other))

    def test_705_a_stage_one_binary_outside_the_shard_s_set_fails_closed(self):
        def outside(metadata, _):
            metadata["stages"][1]["tests"] = ["t_a", "elsewhere"]
            metadata["stage_one"][TwoStageConfirmation705.A] = ["t_a", "elsewhere"]
        self.assertIn("('wire', '0/1'): stage 1 pass 1 runs a binary outside the shard's "
                      "set: ['elsewhere']", self.errors_with(outside))

    def test_705_a_mutant_no_stage_one_pass_ran_fails_closed(self):
        def lost(metadata, _):
            metadata["stages"][1]["mutants"] = metadata["stages"][1]["mutants"][1:]
        errors = self.errors_with(lost)
        self.assertIn("('wire', '0/1'): stage one gave 3 of the shard's 4 mutants", errors)

    def test_705_a_stage_that_tested_fewer_than_it_was_given_fails_closed(self):
        def short(_, run):
            path = run / "stage" / "2" / "0" / "outcomes.json"
            data = json.loads(path.read_text())
            data["outcomes"] = data["outcomes"][:2]
            nightly.write_json(path, data)
        self.assertIn("('wire', '0/1'): stage 2 pass 0: 2 given, 1 tested",
                      self.errors_with(short))

    def test_705_a_red_stage_baseline_fails_closed(self):
        def red(_, run):
            path = run / "stage" / "1" / "1" / "outcomes.json"
            data = json.loads(path.read_text())
            data["outcomes"][0]["summary"] = "Failure"
            nightly.write_json(path, data)
        self.assertIn("('wire', '0/1'): stage 1 pass 1: expected one successful baseline",
                      self.errors_with(red))

    def test_705_another_shard_s_mutant_on_a_stage_s_line_is_left_out(self):
        def extra(_, run):
            path = run / "stage" / "1" / "1" / "outcomes.json"
            data = json.loads(path.read_text())
            data["outcomes"].append({"scenario": {"Mutant": dict(
                self.mutants["a1"], name=f"{self.A}:1:9: delete field x")},
                "summary": "MissedMutant"})
            nightly.write_json(path, data)
        self.assertEqual(self.errors_with(extra), [f"{self.B}: below 80% or no viable mutants"])

    def test_705_shards_under_two_confirmations_fail_closed(self):
        artifact = self.packaged()
        # A second shard of the surface, judged in one pass: its pass's outcomes at the top.
        other = artifact / "wire-1-2"
        other.mkdir()
        mutant = dict(self.mutants["a1"], name=f"{self.A}:3:1: replace f with 7")
        nightly.write_json(other / "candidates.json", [mutant])
        nightly.write_json(other / "outcomes.json", TimeoutReRun781.outcomes(
            [(mutant, "CaughtMutant")]))
        nightly.write_json(other / "run.json", {
            "surface": "wire", "shard": "1/2", "commit": "c" * 40, "exit_code": 0,
            "files": [self.A, self.B], "timeout_rerun": 1, "reruns": [],
            "command": json.loads((artifact / "run" / "run.json").read_text())["command"]})
        self.assertIn("shards confirmed under different rules (#705): some in two stages, "
                      "some in one pass", nightly.collect(artifact, None, {})["errors"])

    def staged_run_dir(self):
        """The witness's shard as `mutants_record.py fetch` lays a run out: the shard's
        artifact, the score job's scoreboard (`report`, its own writer), the jobs' listing
        and the run's provenance."""
        artifact = self.packaged()
        run_dir = Path(self.temp.name) / "fetched"
        shutil.copytree(artifact, run_dir / "shards" / "mutants-wire-0-1")
        floors = Path(self.temp.name) / "ratchets.json"
        nightly.write_json(floors, {})
        with patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": ""}), \
                patch("sys.stdout", new=io.StringIO()):
            nightly.report(argparse.Namespace(
                input=run_dir / "shards", output=run_dir / "summary" / "mutation-summary.json",
                expected_shards=None, floors=floors))
        nightly.write_json(run_dir / "plan" / "plan.json", {
            "matrix": [{"surface": "wire", "shard": "0/1"}],
            "measured": {self.A: "wire", self.B: "wire"}})
        nightly.write_json(run_dir / "jobs.json", [
            {"name": "Mutants (wire, 0/1)", "status": "completed", "conclusion": "success",
             "started_at": "2026-11-04T00:58:00Z", "completed_at": "2026-11-04T04:10:00Z"},
            {"name": "Mutation score floor", "status": "completed", "conclusion": "failure",
             "started_at": "2026-11-04T04:11:00Z", "completed_at": "2026-11-04T04:12:00Z"}])
        nightly.write_json(run_dir / "meta.json", {
            "run_id": 1, "commit": "c" * 40, "branch": "beta",
            "dispatched": "2026-11-04T00:57:00Z", "status_at_fetch": "completed",
            "artifacts": {"mutants-wire-0-1": 2, "mutation-summary": 3}})
        return run_dir, floors

    def test_705_the_record_reads_a_staged_shard_as_its_verdicts(self):
        import mutants_record as record
        run_dir, _ = self.staged_run_dir()
        found = record.survivors(run_dir)
        by_key = {self.key[name]: m for name, m in found.items()}
        self.assertEqual({k: (m["outcome"], m["stage"]) for k, m in by_key.items()},
                         {"a1": ("caught", "one"), "a2": ("caught", "two"),
                          "b1": ("missed", "two"), "b2": ("caught", "rerun")})
        self.assertEqual((by_key["b2"]["pass_outcome"], by_key["b2"]["timed_out_in"]),
                         ("timeout", "one"))
        # A survivor is one of the whole set: stage one's two misses, stage two's one.
        self.assertEqual([self.key[m["name"]] for m in found.values()
                          if m["outcome"] in record.survived("rerun")], ["b1"])
        shard = record.shard_rows(run_dir)[0]
        self.assertEqual({k: shard[k] for k in ("total_mutants", "caught", "missed", "timeout",
                                                "unviable")},
                         {"total_mutants": 4, "caught": 3, "missed": 1, "timeout": 0,
                          "unviable": 0})
        self.assertEqual((shard["confirmation"], shard["stage_passes"], shard["stage_minutes"],
                          shard["caught_by_stage"], shard["mutants_minutes"]),
                         ("two stages", 3, {"one": 120.0, "two": 60.0},
                          {"one": 1, "two": 1, "rerun": 1}, 180.0))
        # Each pass's minutes under its mutant's verdict: a2's stage-one miss with its kill,
        # b1's two passes with the survivors, b2's timed-out pass under its own heading.
        self.assertEqual(shard["minutes_by_outcome"],
                         {"baseline": 2.0, "caught": 4.7, "survived": 2.3, "unviable": 0.0,
                          "timed_out": 1.2, "rerun_baseline": 0.7})
        self.assertEqual(record.survivor_term([shard])["wire"]["survived"], 1)

    def test_705_a_complete_staged_run_is_judged_and_recorded(self):
        import mutants_record as record
        run_dir, floors = self.staged_run_dir()
        previous = Path(self.temp.name) / "previous.json"
        nightly.write_json(previous, {"runs": {"complete": {}}, "files": [],
                                      "timeout_rule": "rerun"})
        out = Path(self.temp.name) / "record" / "mutants-2026-11-04"
        out.parent.mkdir()
        with patch.object(record.subprocess, "check_output", return_value=(
                "MUTANTS_TEST_VMEM_KB=4000000\n")), patch("sys.stdout", new=io.StringIO()):
            self.assertEqual(record.write_complete(argparse.Namespace(
                record=floors, widened=run_dir, previous=previous, out=out,
                checkpoint=None, github_wait=[])), 0)
        document = json.loads(out.with_suffix(".json").read_text())
        self.assertEqual(document["confirmation"], "two stages")
        self.assertEqual([(self.key[k["mutant"]], k["stage"]) for k in document["stage_kills"]],
                         [("a1", "one"), ("a2", "two"), ("b2", "rerun")])
        self.assertEqual(document["totals"]["caught_by_stage"], {"one": 1, "two": 1, "rerun": 1})
        self.assertEqual(document["totals"]["survivors"], 1)
        self.assertEqual([(g["file"], [self.key[m["name"]] for m in g["mutants"]])
                          for g in document["survivors"]], [(self.B, ["b1"])])
        self.assertIn("- Confirmation (#705): two stages; stage one caught 1, stage two 1, the "
                      "lone re-runs 1", out.with_suffix(".md").read_text())

    def test_705_the_record_refuses_a_staged_shard_the_judge_refuses(self):
        import mutants_record as record
        run_dir, _ = self.staged_run_dir()
        path = run_dir / "shards" / "mutants-wire-0-1" / "run" / "run.json"
        metadata = json.loads(path.read_text())
        metadata["stages"] = metadata["stages"][:2]
        nightly.write_json(path, metadata)
        with self.assertRaisesRegex(SystemExit, r"2 stage-one survivors and no stage two"):
            record.survivors(run_dir)
        with self.assertRaisesRegex(SystemExit, r"2 stage-one survivors and no stage two"):
            record.shard_rows(run_dir)
        metadata["confirmation"] = 3
        nightly.write_json(path, metadata)
        with self.assertRaisesRegex(SystemExit, r"unknown confirmation 3"):
            record.survivors(run_dir)

    def test_705_a_mutant_in_two_stage_one_passes_fails_closed(self):
        def twice(metadata, _):
            metadata["stages"][0]["mutants"].append(metadata["stages"][1]["mutants"][0])
        self.assertTrue(any("in 2 stage-one passes" in e for e in self.errors_with(twice)))

    def test_705_a_stage_two_timeout_is_re_run_alone_on_the_shard_s_command(self):
        plan = dict(self.PLAN, b1=("MissedMutant", "Timeout", "CaughtMutant"))
        status, calls, metadata = self.run_night(plan)
        reruns = [c for c in calls if "--output" in c and "/rerun/" in c[c.index("--output") + 1]]
        self.assertEqual(sorted(r["mutant"] for r in metadata["reruns"]),
                         sorted([self.mutants["b1"]["name"], self.mutants["b2"]["name"]]))
        self.assertEqual(len(reruns), 2)
        self.assertTrue(all("--in-place" not in r and "--cargo-arg=--test=t_b" in r
                            for r in reruns))
        self.assertEqual(status, 3)

    def test_705_a_lone_rerun_on_less_than_the_whole_set_fails_closed(self):
        def narrow(metadata, _):
            metadata["reruns"][0]["command"].remove("--cargo-arg=--test=t_b")
        self.assertIn(f"('wire', '0/1'): lone re-run of {self.mutants['b2']['name']} runs "
                      f"less than the shard's whole set (#705)", self.errors_with(narrow))

    def test_705_a_stage_command_other_than_its_record_s_fails_closed(self):
        def other(metadata, _):
            metadata["stages"][0]["command"].remove("--cargo-arg=--lib")
        self.assertIn("('wire', '0/1'): stage 1 pass 0: its command is not its record's",
                      self.errors_with(other))

    def test_705_a_mutant_run_by_another_file_s_rows_fails_closed(self):
        def moved(metadata, _):
            metadata["stage_one"][TwoStageConfirmation705.A] = ["t_b"]
        self.assertTrue(any("by another file's reaching rows" in e
                            for e in self.errors_with(moved)))

    def test_705_two_stage_two_passes_fail_closed(self):
        def doubled(metadata, _):
            metadata["stages"].append(dict(metadata["stages"][2], index=1))
        self.assertIn("('wire', '0/1'): 2 stage-two passes", self.errors_with(doubled))

    def test_705_a_failed_stage_pass_fails_closed(self):
        def failed(metadata, _):
            metadata["stages"][0]["exit_code"] = 101
        self.assertIn("('wire', '0/1'): stage 1 pass 0 failed (101)", self.errors_with(failed))

    def test_705_an_unfinished_stage_pass_fails_closed(self):
        def unfinished(_, run):
            path = run / "stage" / "1" / "0" / "outcomes.json"
            data = json.loads(path.read_text())
            del data["end_time"]
            nightly.write_json(path, data)
        self.assertIn("('wire', '0/1'): stage 1 pass 0 unfinished or another tool",
                      self.errors_with(unfinished))

    def test_705_an_unknown_confirmation_fails_closed(self):
        def unknown(metadata, _):
            metadata["confirmation"] = 3
        self.assertIn("('wire', '0/1'): unknown confirmation 3", self.errors_with(unknown))

    def test_705_two_stages_without_the_lone_re_run_fail_closed(self):
        def unmarked(metadata, _):
            del metadata["timeout_rerun"]
        self.assertIn("('wire', '0/1'): two stages without the lone re-run (#705, #781)",
                      self.errors_with(unmarked))

    def test_705_a_probe_s_shard_mutates_its_one_file_alone(self):
        passed = {}

        def args(surface, shard, files=(), tests=None):
            passed.update(files=list(files), tests=tests)
            return list(self.SHARD)
        _, _, metadata = self.run_night(args_of=args, night_plan={
            "mode": "probe", "probe": self.A, "files": {"wire": [self.A]},
            "surface_tests": {"wire": self.WHOLE},
            "stage_one": {self.A: ["t_a"], self.B: []}})
        self.assertEqual((passed["files"], metadata["files"]), ([self.A], [self.A]))

    def test_705_a_failed_stage_one_stops_the_shard_before_stage_two(self):
        status, calls, metadata = self.run_night(
            exit_of=lambda stage, code: 4 if stage == 1 else code)
        outputs = [c[c.index("--output") + 1] for c in calls if "--output" in c]
        self.assertFalse(any("/stage/2/" in o or "/rerun/" in o for o in outputs))
        self.assertEqual((status, metadata["exit_code"]), (4, 4))


    # The six-hour finding (run 46809018009): a shard never runs to the runner's limit.
    def test_705_six_hours_a_shard_its_deadline_reaches_writes_a_record_incomplete_by_time(self):
        status, calls, metadata = self.run_night(deadline=315, bound_at=2)
        self.assertEqual((status, metadata["exit_code"]), (nightly.INCOMPLETE_BY_TIME, 124))
        self.assertEqual(metadata["incomplete"], {"by": "time", "deadline_minutes": 315,
                                                  "reached_in": "stage 2 pass 0"})
        # The passes that ended are kept; nothing runs after the deadline (no re-run).
        self.assertEqual([(s["stage"], s["index"]) for s in metadata["stages"]], [(1, 0), (1, 1)])
        self.assertFalse(any("/rerun/" in c[c.index("--output") + 1]
                             for c in calls if "--output" in c))

    def test_705_six_hours_a_deadline_in_stage_one_keeps_the_passes_before_it(self):
        _, _, metadata = self.run_night(deadline=315, bound_at=1)
        self.assertEqual((metadata["stages"], metadata["incomplete"]["reached_in"]),
                         ([], "stage 1 pass 0"))

    def test_705_six_hours_the_judge_reads_a_shard_stopped_by_time_as_incomplete(self):
        self.run_night(deadline=315, bound_at=2)
        artifact = Path(self.temp.name) / "artifact"
        nightly.package(argparse.Namespace(run=Path(self.temp.name) / "run", output=artifact))
        result = nightly.collect(artifact, None, {})
        self.assertFalse(result["passed"])
        self.assertIn("('wire', '0/1'): incomplete by time: the shard reached its 315-minute "
                      "deadline in stage 2 pass 0; a complete run needs more shards of wire "
                      "(`derived_shards`)", result["errors"])

    def test_705_six_hours_no_deadline_runs_the_shard_as_before(self):
        status, _, metadata = self.run_night()
        self.assertEqual((status, "incomplete" in metadata), (3, False))
        self.assertEqual(self.popens, [])

    def test_705_six_hours_the_pass_the_deadline_reaches_is_interrupted_then_its_session_killed(self):
        # #705's review: the timeout of `subprocess.run` killed cargo-mutants alone, its
        # `cargo test` children ran on and an in-place pass's source stayed mutated.
        self.run_night(deadline=315, bound_at=2)
        stopped = self.popens[-1]
        self.assertTrue(all(p["session"] for p in self.popens))
        self.assertEqual(stopped["signals"], [nightly.signal.SIGINT])
        self.assertEqual(stopped["timeouts"][1:], [nightly.STOP_GRACE_SECONDS, None])
        self.assertEqual(self.killed, [(4242, nightly.signal.SIGKILL)])
        # The passes before it ended on their own: no signal, no kill of theirs.
        self.assertTrue(all(not p["signals"] for p in self.popens[:-1]))

    def test_705_six_hours_a_pass_is_given_the_deadline_in_seconds(self):
        self.run_night(deadline=315)
        given = self.popens[0]["timeouts"][0]
        self.assertTrue(315 * 60 - 5 < given <= 315 * 60, given)


class ShardsFromMeasuredMinutes705(unittest.TestCase):
    """The six-hour finding (run 46809018009 of 2026-12-02 on `beta` e83693d1): four of the
    script surface's nine shards ran into the hosted runner's six hours. A complete run's
    counts are derived from the measured minutes in the tree, so its longest shard is
    expected inside two thirds of the limit."""

    def rows(self, surface, n, mutants, minutes, fixed, stages=2):
        return [{"surface": surface, "shard": f"{i}/{n}", "ended": "complete",
                 "mutants": mutants, "mutant_minutes": minutes, "fixed_minutes": fixed,
                 "stages": stages} for i in range(n)]

    def test_705_six_hours_the_bound_is_two_thirds_of_the_runner_s_limit_and_the_job_s_under_it(self):
        self.assertEqual(nightly.SHARD_BOUND_MINUTES, 240)
        self.assertLess(nightly.SHARD_BOUND_MINUTES, nightly.SHARD_DEADLINE_MINUTES)
        self.assertLess(nightly.SHARD_DEADLINE_MINUTES, nightly.JOB_TIMEOUT_MINUTES)
        self.assertLess(nightly.JOB_TIMEOUT_MINUTES, nightly.RUNNER_LIMIT_MINUTES)
        workflow = Path(__file__).resolve().parents[1].joinpath("workflows/nightly.yml").read_text()
        self.assertEqual(workflow.count(
            f"&& {nightly.PROBE_JOB_TIMEOUT_MINUTES} || {nightly.JOB_TIMEOUT_MINUTES} }}}}"), 2)
        self.assertEqual(workflow.count(
            f"--stages 2 --deadline-minutes {nightly.SHARD_DEADLINE_MINUTES} "), 2)
        self.assertNotIn("&& 60 || 360 }}", workflow)

    def test_705_six_hours_a_measured_longest_shard_over_the_bound_gives_its_surface_more_shards(self):
        # Two shards of 100 mutants at 3 minutes each and 20 fixed: 320 minutes, past 240.
        derived = nightly.derived_shards(sources=[("t.json", self.rows("script", 2, 100, 300, 20))])
        self.assertEqual(derived["script"]["shards"], 3)
        self.assertLessEqual(derived["script"]["longest"], nightly.SHARD_BOUND_MINUTES)
        self.assertEqual(derived["script"]["longest"], 20 + 67 * 3.0)

    def test_705_six_hours_a_complete_record_s_two_stage_shards_count_as_well(self):
        record = {"shards": [{"surface": "beef", "shard": f"{i}/2", "total_mutants": 100,
                              "job_minutes": 330.0, "mutants_minutes": 315.0,
                              "minutes_by_outcome": {"baseline": 15.0},
                              "confirmation": "two stages"} for i in range(2)]}
        rows = nightly.record_timing_rows(record)
        self.assertEqual((rows[0]["mutant_minutes"], rows[0]["fixed_minutes"], rows[0]["stages"]),
                         (300.0, 30.0, 2))
        derived = nightly.derived_shards(sources=[("r.json", rows)])
        # (240 - 30) / 3 = 70 mutants a shard: 200 in three.
        self.assertEqual(derived["beef"]["shards"], 3)

    def test_705_six_hours_a_one_pass_surface_is_scaled_by_the_growth_measured_on_another(self):
        sources = [("new.json", self.rows("script", 1, 100, 200, 10)),
                   ("old.json", self.rows("script", 1, 100, 100, 5, stages=1)
                    + self.rows("wire", 1, 100, 50, 5, stages=1))]
        derived = nightly.derived_shards(sources=sources)
        self.assertEqual((derived["wire"]["per_mutant"], derived["wire"]["fixed"]), (1.0, 10))
        self.assertEqual(derived["wire"]["basis"], "old.json, one pass, times 2.00")
        self.assertEqual(derived["identity"]["basis"], "no measurement: counted from its set (complete_shards)")
        # A tree with no two-stage measurement keeps COMPLETE_SHARDS.
        self.assertIsNone(nightly.derived_shards(sources=sources[1:]))

    def test_705_six_hours_a_cancelled_shard_s_projection_is_its_slowest(self):
        derived = nightly.derived_shards(sources=[("t.json", self.rows("merkle", 1, 100, 100, 30) + [
            {"surface": "merkle", "shard": "1/2", "ended": "cancelled", "mutants": 100,
             "mutant_minutes": 200, "fixed_minutes": None, "stages": 2}])])
        self.assertEqual((derived["merkle"]["per_mutant"], derived["merkle"]["fixed"]), (2.0, 30))

    def test_705_six_hours_no_count_fits_a_shard_of_one_mutant_past_the_bound(self):
        with self.assertRaisesRegex(SystemExit, "no count of shards fits"):
            nightly.shards_within(10, 5.0, 236.0)

    # The run's own measurement, named (#705's review: a test of the newest measurement in
    # the tree turns red when the next record lands): the shard minutes of run 46809018009
    # and the complete record of 2026-11-04 for the one-pass surfaces.
    CENSUS = ("docs/census/shard-minutes-2026-12-02.json", "docs/census/mutants-2026-11-04.json")

    def run_sources(self):
        root = Path(__file__).resolve().parents[2]
        return [s for s in nightly.measured_sources(root) if s[0] in self.CENSUS]

    def test_705_six_hours_the_run_s_figures_give_the_script_surface_eighteen_shards(self):
        # docs/census/shard-minutes-2026-12-02.json (as `timing` reads it since #705's review,
        # the shard's own mutants alone): the slowest script shard 2/9 at 373.4 minutes for
        # its 284 mutants (stage one 108.7, its 76 survivors at 3.48 minutes, shard 0/9's rate
        # in stage two), 1.315 a mutant; the largest fixed 50.8 (3/9). (240 - 50.8) / 1.315 =
        # 143.9 mutants a shard: 2,556 in eighteen of 142, 237.5. The measured counts alone,
        # no listing.
        derived = nightly.derived_shards(sources=self.run_sources(), listed={})
        self.assertEqual({s: (d["shards"], d["longest"]) for s, d in derived.items()},
                         {"script": (18, 237.5), "beef": (3, 227.4), "merkle": (1, 56.9),
                          "wire": (7, 225.0), "substrates": (17, 236.2),
                          "identity": (1, None), "numbers": (1, None)})
        self.assertEqual((derived["script"]["mutants"], derived["script"]["per_mutant"],
                          derived["script"]["fixed"]), (2556, 1.315, 50.8))

    def test_705_the_split_files_raise_their_surfaces_counts_from_the_listing(self):
        # RED before #705: the counts read the measured mutants alone, 765 BEEF, 87 Merkle
        # and no identity figure, where the sets with the split files list 1,449, 175 and
        # 981: three BEEF shards, one identity shard of 981 mutants. The listing is #705's
        # own (at d9252a55), named here so that a recount of SET_MUTANTS, which follows the
        # tree, does not move what that run's minutes gave on that listing.
        self.assertEqual(set(nightly.SET_MUTANTS), set(nightly.SURFACES))
        listed_705 = {"script": 2556, "beef": 1449, "merkle": 175, "wire": 747,
                      "substrates": 1162, "identity": 981}
        derived = nightly.derived_shards(sources=self.run_sources(), listed=listed_705)
        # #514: the number surface, younger than that listing and unmeasured, is counted from
        # its set as it stands (`complete_shards`).
        self.assertEqual(derived.pop("numbers"), {"shards": 1, "longest": None,
                                                  "basis": "no measurement: counted from its set (complete_shards)"})
        self.assertEqual({s: (d["shards"], d["mutants"]) for s, d in derived.items()},
                         {"script": (18, 2556), "beef": (6, 1449), "merkle": (1, 175),
                          "wire": (7, 793), "substrates": (17, 1162), "identity": (8, 981)})
        self.assertTrue(all(d["longest"] <= nightly.SHARD_BOUND_MINUTES
                            for d in derived.values()))
        self.assertEqual(derived["identity"]["basis"],
                         "no measurement: the two-part estimate at 53 targets, times 1.70")
        self.assertEqual(derived["beef"]["basis"], "docs/census/shard-minutes-2026-12-02.json, "
                         "two stages, 1449 mutants listed over 765 measured")

    def test_705_a_listing_larger_than_the_measurement_takes_more_shards(self):
        rows = self.rows("beef", 1, 100, 100, 20)
        self.assertEqual(nightly.derived_shards(sources=[("t.json", rows)])["beef"]["shards"], 1)
        # 300 mutants at a minute and 20 fixed: (240 - 20) a shard, two shards.
        grown = nightly.derived_shards(sources=[("t.json", rows)], listed={"beef": 300})
        self.assertEqual((grown["beef"]["shards"], grown["beef"]["longest"]), (2, 170.0))
        # A listing smaller than the measurement moves nothing.
        same = nightly.derived_shards(sources=[("t.json", rows)], listed={"beef": 10})
        self.assertEqual(same["beef"]["mutants"], 100)

    def test_705_no_two_stage_shard_that_ended_is_refused_by_name(self):
        # #705's review: every two-stage shard cancelled, `max` of nothing raised ValueError.
        rows = [dict(r, ended="cancelled", fixed_minutes=None)
                for r in self.rows("script", 2, 100, 300, 20)]
        with self.assertRaisesRegex(SystemExit, "no two-stage shard in docs/census ended"):
            nightly.derived_shards(sources=[("t.json", rows)])

    def plan_at(self, at, max_parallel=None):
        with tempfile.TemporaryDirectory() as scratch:
            output = Path(scratch) / "plan.json"
            with patch.dict(os.environ, {"GITHUB_OUTPUT": ""}), \
                    patch("sys.stdout", new=io.StringIO()):
                nightly.plan(argparse.Namespace(
                    commit="c" * 40, mode="complete", base_record=None, repo=Path("."),
                    output=output, at=at, max_parallel=max_parallel, probe=None))
            return json.loads(output.read_text())

    def test_705_six_hours_the_plan_on_the_tree_gives_a_complete_run_the_derived_counts(self):
        # RED before the fix: the plan on the base gives the script surface nine.
        planned = self.plan_at(OUTSIDE)
        counts = Counter(m["surface"] for m in planned["matrix"])
        self.assertEqual(dict(counts), {s: d["shards"] for s, d in
                                        nightly.derived_shards(Path(".")).items()})
        self.assertGreaterEqual(counts["script"], 18)
        self.assertTrue(all(m["estimated_minutes"] <= nightly.SHARD_BOUND_MINUTES
                            for m in planned["matrix"]))

    def test_705_six_hours_the_derived_plan_s_waves_read_its_own_estimates(self):
        # #705's review: inside the window the waves are projected from the derived
        # estimates, and the window's last wave ends where 14-wide waves of them end.
        start = datetime(2026, 12, 3, 1, 0, tzinfo=timezone.utc)
        planned = self.plan_at(start)
        self.assertIn("projected from the measured shard minutes in docs/census",
                      planned["max_parallel_reason"])
        estimates = {(m["surface"], m["shard"]): m["estimated_minutes"]
                     for m in planned["matrix"]}
        waves = nightly.project_waves(planned["matrix"], estimates, start,
                                      nightly.WINDOW_PARALLEL)
        inside = [w for w, ends in waves if ends <= start.replace(hour=9)]
        self.assertEqual(planned["matrix_window"], [r for w in inside for r in w])
        self.assertEqual(len(planned["matrix_window"]) + len(planned["matrix_tail"]),
                         len(planned["matrix"]))


class StageOneOnTheTree705(unittest.TestCase):
    """#705 on the tree: a file's stage one is inside its direct set (the oracle's reach kept
    whole: stage two runs the rest), and holds the binaries that name the file itself."""

    @classmethod
    def setUpClass(cls):
        import affected_tests
        cls.tree = affected_tests.Tree(Path("."))
        cls.measured = nightly.measured_files()
        cls.chosen = nightly.selection(cls.measured, tree=cls.tree)
        cls.stage = nightly.stage_one(cls.chosen, tree=cls.tree, surfaces=cls.measured)

    def test_705_every_file_s_stage_one_is_inside_its_shard_s_set(self):
        """True by `stage_one`'s construction: this pins the plan's reading alone; the
        judge's subset check (`test_705_a_stage_one_binary_outside_the_shard_s_set_fails_
        closed`) is the guard over a run's record."""
        for file, tests in self.stage.items():
            surface = self.measured[file]
            self.assertLessEqual(set(tests), {*self.chosen[file],
                                              *nightly.SURFACE_TESTS.get(surface, ())}, file)

    def test_705_multisig_s_stage_one_holds_the_625_tests_and_not_its_whole_module(self):
        stage = self.stage["src/script/templates/multisig.rs"]
        self.assertIn("p2pk_hybrid_625", stage)
        self.assertLess(len(stage), len(self.chosen["src/script/templates/multisig.rs"]) // 4)

    def test_705_a_row_naming_the_file_puts_its_binary_in_stage_one(self):
        self.assertIn("wire_tracing_sink", self.stage["src/wallet/wire/diagnostics.rs"])

    def test_705_a_nested_group_names_its_items(self):
        self.assertTrue({"Multisig", "P2PK", "templates"} <= nightly.crate_names(
            "use bsv_rs::script::templates::{Multisig, P2PK};"))
        self.assertTrue({"Script", "op"} <= nightly.crate_names(
            "use bsv_rs::{script::{Script, op}, // Address\n};"))
        self.assertNotIn("Address", nightly.crate_names("use bsv_rs::{x, // Address\n};"))

    def test_705_the_stage_command_names_its_mutants_runs_in_place_and_keeps_the_limits(self):
        mutant = {"file": "src/wallet/wire/x.rs", "name": "src/wallet/wire/x.rs:3:1: replace f"}
        command = nightly.stage_command("wire", [mutant], ["t_a"], Path("/r/lines.diff"))
        self.assertEqual(command[:8], ["cargo", "mutants", "--no-shuffle", "--features",
                                       "full,http,tracing", "--file", "src/wallet/wire/x.rs",
                                       "--cargo-arg=--locked"])
        self.assertIn("--cargo-arg=--test=t_a", command)
        self.assertEqual(command[command.index("--re") + 1], nightly.exact_name(mutant["name"]))
        self.assertNotIn("--jobs", command)
        self.assertEqual(command[command.index("--in-diff"):],
                         ["--in-diff", "/r/lines.diff", "--in-place", "--minimum-test-timeout",
                          str(nightly.MINIMUM_TEST_TIMEOUT["wire"]), "--timeout-multiplier",
                          str(nightly.TEST_TIMEOUT_MULTIPLIER), "--build-timeout", "300"])


class ProbeOfADiff705(unittest.TestCase):
    """#705's probe of a pull request's own diff (`probe_base`): only the mutants on the lines
    the dispatched commit adds or changes against the merge base with the base, cargo-mutants'
    own `--in-diff` on the shard's listing, one shard a surface, the two stages unchanged; the
    score lists every missed mutant and judges the evidence alone, no floor."""

    def setUp(self):
        self.fixture = ReachRuleFixture("test_the_plan_diffs_from_the_complete_run_and_sizes_the_night")
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.repo = self.fixture.repo
        # #1183: the tool's listing on the diff faked, one mutant a file unless a test names
        # a surface's count; each call kept.
        self.listed, self.listings = {}, []
        # The measures the runner bound charges by, faked: none (every surface at its job's
        # limit) unless a test names a surface's.
        self.measured = {}

    def listing(self, repo, surface, files, tests, diff=None):
        self.listings.append((surface, list(files), list(tests),
                              None if diff is None else Path(diff).name))
        return fake_entries(surface, files, self.listed.get(surface, len(files)))

    def plan(self, probe_base, probe=None, mode="incremental", github_output="", hours=None,
             max_parallel=None, shards=None, ref=""):
        output = self.repo / "plan" / "plan.json"
        # The plan's printed lines, read by the tests of #1183.
        self.printed = io.StringIO()
        # A dispatch the plan prints names the run's own ref (`GITHUB_REF_NAME`), `main`
        # outside a run: a hosted runner sets the variable, so it is cleared here.
        with patch.dict(os.environ, {"GITHUB_OUTPUT": github_output, "GITHUB_REF_NAME": ref}), \
                patch("sys.stdout", new=self.printed), \
                patch.object(nightly, "probe_measures", side_effect=lambda: self.measured), \
                patch.object(nightly, "probe_entries", side_effect=self.listing):
            nightly.plan(argparse.Namespace(
                commit=self.fixture.git("rev-parse", "HEAD"), mode=mode, base_record=None,
                repo=self.repo, output=output, at=OUTSIDE, max_parallel=max_parallel,
                probe=probe, probe_base=probe_base, probe_runner_hours=hours,
                probe_shards=shards))
        return json.loads(output.read_text())

    def edit(self, path, line):
        source = self.repo / path
        source.write_text(source.read_text() + line)

    def test_705_a_diff_of_two_files_plans_their_mutants_in_one_shard(self):
        self.fixture.git("checkout", "-q", "-b", "change")
        self.edit("src/script/script.rs", "pub fn added() -> bool { true }\n")
        self.edit("src/script/spend/flow.rs", "pub fn more() -> u8 { 1 }\n")
        self.edit("docs/NIGHTLY.md", "a line\n")
        self.fixture.git("commit", "-q", "-am", "the pull request")
        planned = self.plan("beta")
        self.assertEqual(planned["mode"], "probe")
        self.assertIsNone(planned["probe"])
        self.assertEqual(planned["files"], {"script": ["src/script/script.rs",
                                                       "src/script/spend/flow.rs"]})
        self.assertEqual([(m["surface"], m["shard"]) for m in planned["matrix"]],
                         [("script", "0/1")])
        diff = planned["probe_base"]
        self.assertEqual((diff["ref"], diff["merge_base"], diff["diff"]),
                         ("beta", self.fixture.base, "probe.diff"))
        text = (self.repo / "plan" / "probe.diff").read_text()
        self.assertEqual(diff["diff_sha256"], nightly.hashlib.sha256(text.encode()).hexdigest())
        # The diff is `src/` alone, with the prefixes cargo-mutants strips.
        self.assertIn("+++ b/src/script/script.rs\n", text)
        self.assertIn("+pub fn added() -> bool { true }\n", text)
        self.assertNotIn("NIGHTLY", text)
        self.assertEqual((planned["lockfile"], planned["base"], planned["carried"]),
                         ("generate", None, []))

    def test_705_a_diff_with_no_line_of_src_plans_no_shard_and_says_so(self):
        self.fixture.git("checkout", "-q", "-b", "docs")
        self.edit("docs/NIGHTLY.md", "a line\n")
        self.edit("tests/script_parse_603.rs", "// a comment\n")
        self.fixture.git("commit", "-q", "-am", "documents and tests alone")
        planned = self.plan("beta")
        self.assertEqual((planned["files"], planned["matrix"], planned["shards"]), ({}, [], 0))
        out = self.repo / "github_output"
        summary = self.repo / "summary.md"
        with patch.dict(os.environ, {"GITHUB_OUTPUT": str(out), "GITHUB_STEP_SUMMARY": str(summary)}), \
                patch("sys.stdout", new=io.StringIO()):
            status = nightly.probe_diff_step(argparse.Namespace(
                base="beta", commit=self.fixture.git("rev-parse", "HEAD"), repo=self.repo,
                probe=None, mode="incremental"))
        self.assertEqual(status, 0)
        self.assertEqual(out.read_text(), "skip=true\n")
        self.assertIn("adds or changes no line of `src/` (a deleted file is left out): "
                      "nothing to mutate", summary.read_text())
        # A line of `src/` in a test-only module alone: said by name, no shard either
        # (#1187: a file outside the six surfaces is probed, `ProbeReachesEveryFile1187`).
        self.edit("src/transaction/beef/reference_tests.rs", "// a comment\n")
        self.fixture.git("commit", "-q", "-am", "a unit test")
        out.unlink()
        with patch.dict(os.environ, {"GITHUB_OUTPUT": str(out), "GITHUB_STEP_SUMMARY": str(summary)}), \
                patch("sys.stdout", new=io.StringIO()):
            nightly.probe_diff_step(argparse.Namespace(
                base="beta", commit=self.fixture.git("rev-parse", "HEAD"), repo=self.repo,
                probe=None, mode="incremental"))
        self.assertEqual(out.read_text(), "skip=true\n")
        self.assertIn("`src/transaction/beef/reference_tests.rs`, no file a probe measures",
                      summary.read_text())

    def test_705_both_probe_inputs_at_once_are_refused(self):
        with self.assertRaisesRegex(SystemExit, "dispatch probe_file or probe_base, not both"):
            self.plan("beta", probe="src/script/script.rs")
        with self.assertRaisesRegex(SystemExit, "dispatch it with the incremental mode"):
            self.plan("beta", mode="complete")
        with self.assertRaisesRegex(SystemExit, "the probe's base 'nowhere' names no commit "
                                    "\\(a branch is `origin/<name>` in the runner's checkout\\)"):
            self.plan("nowhere")
        # A base that reads as an option is a revision to resolve, never an option of git.
        with self.assertRaisesRegex(SystemExit, "the probe's base '--all' names no commit"):
            self.plan("--all")

    def test_705_both_inputs_are_refused_at_the_pin_step_even_on_an_unmeasured_diff(self):
        self.fixture.git("checkout", "-q", "-b", "docs")
        self.edit("docs/NIGHTLY.md", "a line\n")
        self.fixture.git("commit", "-q", "-am", "documents alone")
        out = self.repo / "github_output"
        for kwargs, words in (({"probe": "src/script/script.rs"}, "probe_base, not both"),
                              ({"mode": "complete"}, "dispatch it with the incremental mode")):
            args = dict(base="beta", commit=self.fixture.git("rev-parse", "HEAD"),
                        repo=self.repo, probe=None, mode="incremental", **{})
            args.update(kwargs)
            with patch.dict(os.environ, {"GITHUB_OUTPUT": str(out), "GITHUB_STEP_SUMMARY": ""}), \
                    patch("sys.stdout", new=io.StringIO()):
                with self.assertRaisesRegex(SystemExit, words):
                    nightly.probe_diff_step(argparse.Namespace(**args))
            # No skip written: the refusal is the step's red, never a green skip.
            self.assertFalse(out.exists())

    def test_705_a_base_that_is_not_an_ancestor_is_read_from_the_merge_base(self):
        self.fixture.git("checkout", "-q", "-b", "side")
        self.edit("src/transaction/beef.rs", "pub fn side() {}\n")
        self.fixture.git("commit", "-q", "-am", "the base moved on")
        self.fixture.git("checkout", "-q", "beta")
        self.edit("src/script/script.rs", "pub fn mine() {}\n")
        self.fixture.git("commit", "-q", "-am", "the pull request")
        planned = self.plan("side")
        self.assertEqual(planned["probe_base"]["merge_base"], self.fixture.base)
        self.assertNotEqual(planned["probe_base"]["base_commit"], self.fixture.base)
        self.assertEqual(planned["files"], {"script": ["src/script/script.rs"]})
        self.assertNotIn("beef", (self.repo / "plan" / "probe.diff").read_text())


class ProbeShardsByMutantCount1183(unittest.TestCase):
    """#1183: a probe of a diff gives each surface as few round-robin shards as end each one's
    stage one within half its job by the worst recorded stage-one costs (`probe_count`), its
    mutants counted by the tool's own listing on the diff; a surface with none is given no
    shard."""

    def test_the_count_of_shards_by_the_diff_s_mutants_1183(self):
        slots = nightly.uniform_slots
        # One stage-one set: 10 of a surface with no record (the dearest costs) in one shard;
        # 11 past the half of the job by them.
        for mutants, shards in ((0, 0), (1, 1), (10, 1), (11, 2), (22, 3), (126, 13)):
            self.assertEqual(nightly.probe_count("script", slots(mutants, 1)), shards, mutants)
        # Two sets: each shard holds both, a baseline more.
        for mutants, shards in ((9, 1), (10, 2), (126, 14)):
            self.assertEqual(nightly.probe_count("script", slots(mutants, 2)), shards, mutants)
        self.assertEqual(nightly.probe_count("beef", slots(126, 2)), 7)
        # The number surface's row measured at opt-level 1 (61 s a stage-one mutant, 201 s a
        # baseline) holds 126 of its mutants in eight shards since its timeout is 188 s (#514,
        # run 50457975173), seven at the 131 s run 49717096033 recorded; the row of figures
        # set before the measure held them in 13.
        self.assertEqual(nightly.probe_count("numbers", slots(126, 1)), 8)
        # A dropped duplicate is held by no shard; one the tool lists twice runs in a pass of
        # its own.
        self.assertEqual(nightly.shard_load([((), False), None, ((), True)], 0, 1), (2, 2))
        self.assertEqual(nightly.probe_count("rest", [None, None]), 0)
        self.assertEqual(nightly.shard_sizes(126, 14), [9] * 14)

    def test_1183_the_number_surface_s_row_is_no_charge_of_a_surface_run_at_another_level(self):
        # The number surface runs its tests at opt-level 1 (SURFACE_BUILD_ENVIRONMENT): a
        # surface with no figure of its own takes the dearest recorded at its own level, so
        # every charge of every other surface is what it is with the number row out of the
        # table, and the plan of any other surface moves with no figure of it.
        fates = sorted({fate for row in nightly.PROBE_RECORDED_SECONDS.values() for fate in row})
        others = sorted(set(nightly.SURFACES) - {"numbers"}) + [nightly.PROBE_REST]
        held = {(surface, fate, capped): nightly.probe_seconds(surface, fate, capped)
                for surface in others for fate in fates for capped in (False, True)}
        counts = {surface: nightly.probe_count(surface, nightly.uniform_slots(126, 1))
                  for surface in others}
        without = {k: v for k, v in nightly.PROBE_RECORDED_SECONDS.items() if k != "numbers"}
        with patch.dict(nightly.PROBE_RECORDED_SECONDS, clear=True, values=without):
            self.assertEqual({(surface, fate, capped): nightly.probe_seconds(surface, fate,
                                                                              capped)
                              for surface, fate, capped in held}, held)
            self.assertEqual({surface: nightly.probe_count(surface,
                                                           nightly.uniform_slots(126, 1))
                              for surface in others}, counts)
        self.assertEqual(nightly.surface_test_opt_level("numbers"), "1")
        self.assertEqual({nightly.surface_test_opt_level(s) for s in others}, {"0"})
        # The number surface is charged its own figures, measured at its level; a figure no
        # surface of its level records is the dearest of every level.
        self.assertEqual(nightly.probe_seconds("numbers", "timeout"),
                         nightly.PROBE_RECORDED_SECONDS["numbers"]["timeout"])
        mine = {k: v for k, v in nightly.PROBE_RECORDED_SECONDS["numbers"].items()
                if k != "timeout"}
        with patch.dict(nightly.PROBE_RECORDED_SECONDS, {"numbers": mine}):
            self.assertEqual(nightly.probe_seconds("numbers", "timeout"),
                             max(row["timeout"] for row in
                                 nightly.PROBE_RECORDED_SECONDS.values() if "timeout" in row))

    def test_the_matrix_of_a_probe_by_its_counts_1183(self):
        files = {"beef": ["src/transaction/beef.rs"], "wire": ["src/wallet/wire/reader.rs"],
                 "rest": ["src/transaction/broadcaster.rs"], "script": ["src/script/script.rs"]}
        matrix = nightly.shard_matrix(files, "probe", None, {"beef": 3, "wire": 2, "rest": 1},
                                      None, {"beef": 126, "wire": 40, "rest": 41, "script": 0},
                                      {"beef": 1, "wire": 1, "rest": 1, "script": 1})
        self.assertEqual([(m["surface"], m["shard"], m["label"], m["mutants"]) for m in matrix],
                         [*((("beef", f"{i}/7", f"beef-{i}-7", 18) for i in range(7))),
                          *((("wire", f"{i}/4", f"wire-{i}-4", 10) for i in range(4))),
                          # #514: `rest`'s 41 at 300 s a mutant and 355 a baseline (runs
                          # 50440739541 and 50457975173), where 73 and 171 gave 5 shards.
                          *((("rest", f"{i}/14", f"rest-{i}-14", 3 if i < 13 else 2)
                             for i in range(14)))])
        # Each row's estimate is its stage one, inside half the job less its setup.
        half = nightly.PROBE_JOB_TIMEOUT_MINUTES // 2 - nightly.PROBE_SETUP_MINUTES
        self.assertTrue(all(0 < m["estimated_minutes"] <= half for m in matrix))
        self.assertEqual(nightly.shard_matrix(files, "probe", None, {}, None, {}), [])

    def setUp(self):
        self.diff = ProbeOfADiff705("test_705_a_diff_of_two_files_plans_their_mutants_in_one_shard")
        self.diff.setUp()
        self.addCleanup(self.diff.doCleanups)
        self.fixture = self.diff.fixture

    def change(self):
        self.fixture.git("checkout", "-q", "-b", "change")
        self.diff.edit("src/script/script.rs", "pub fn added() -> bool { true }\n")
        self.diff.edit("src/script/spend/flow.rs", "pub fn more() -> u8 { 1 }\n")
        self.fixture.git("commit", "-q", "-am", "the pull request")

    def test_a_diff_of_126_mutants_on_one_surface_plans_fourteen_shards_1183(self):
        self.change()
        self.diff.listed = {"script": 126}
        # Its fourteen shards pass the default bound of twelve: the dispatch's input raises
        # it for this run.
        planned = self.diff.plan("beta", hours="14")
        self.assertEqual([(m["surface"], m["shard"], m["mutants"]) for m in planned["matrix"]],
                         [("script", f"{i}/14", 9) for i in range(14)])
        self.assertEqual((planned["shards"], planned["probe_base"]["mutants"]),
                         (14, {"script": 126}))
        # The probe's runner minutes said before a shard starts, at the bound and not past it:
        # no shard of the surface is measured here, so each is charged its job's limit.
        self.assertEqual(planned["probe_runner_minutes"]["at_most"], 14 * 60)
        self.assertEqual((planned["probe_runner_minutes"]["budgeted"],
                          planned["probe_runner_minutes"]["unmeasured"]), (14 * 60, ["script"]))
        self.assertEqual((planned["probe_runner_minutes"]["bound"],
                          planned["probe_runner_minutes"]["bound_reason"]),
                         (14 * 60, "the dispatch input probe_runner_hours=14"))
        self.assertEqual(planned["probe_left_out"], {})
        # The listing is the shard's own: its surface, files, union of tests, the plan's diff.
        self.assertEqual(self.diff.listings,
                         [("script", ["src/script/script.rs", "src/script/spend/flow.rs"],
                           planned["surface_tests"]["script"], "probe.diff")])
        self.assertIn(f"{SHARD_LINE.format(whose='diff')}script 126 mutants, 14 shards of at "
                      f"most 9.", nightly.probe_shard_line(planned))
        # The plan prints the line to its log (#1183's fold).
        self.assertIn(f"{SHARD_LINE.format(whose='diff')}script 126 mutants, 14 shards of at "
                      f"most 9. Runner minutes: budgeted 840 of the bound 840 (the dispatch "
                      f"input probe_runner_hours=14) for 14 shards: script its job's 60 minutes "
                      f"a shard (no shard of it measured); at most 840 by the 60-minute job "
                      f"limits.",
                      self.diff.printed.getvalue())

    def test_the_default_bound_refuses_to_cut_a_money_group_and_names_its_hours_1183(self):
        self.change()
        self.diff.listed = {"script": 126}
        self.assertEqual(nightly.PROBE_RUNNER_MINUTES, 12 * 60)
        # Fourteen shards of the interpreter at their job's hour pass the twelve hours. Until
        # the money groups were funded whole the plan kept twelve and left 18 mutants out.
        with self.assertRaises(SystemExit) as refused:
            self.diff.plan("beta", max_parallel="40")
        self.assertEqual(str(refused.exception),
                         "a probe funds its money groups whole and cuts none of their shards: "
                         "script 14 shards are budgeted 840 minutes, past the bound of 720 (14 "
                         "runner-hours hold them); dispatch it with probe_runner_hours=14, or "
                         "its shards in parts with probe_shards")
        planned = self.diff.plan("beta", max_parallel="40", hours="14")
        self.assertEqual(([m["shard"] for m in planned["matrix"]], planned["probe_left_out"]),
                         ([f"{i}/14" for i in range(14)], {}))
        self.assertEqual((planned["probe_runner_minutes"]["planned_shards"],
                          planned["probe_runner_minutes"]["bound"]), (14, 14 * 60))
        # Its shard jobs run at most twelve at once, whatever the dispatch's figure.
        self.assertEqual(planned["max_parallel"], nightly.PROBE_MAX_PARALLEL)
        self.assertTrue(planned["max_parallel_reason"].endswith(
            "; a probe's shards at most 12 at once (#1183)"), planned["max_parallel_reason"])
        self.assertLessEqual(planned["max_parallel_tail"], nightly.PROBE_MAX_PARALLEL)

    def test_the_bound_s_input_raises_it_alone_and_for_a_probe_alone_1183(self):
        self.assertEqual(nightly.probe_runner_bound(""), (720, "the default, 12 runner-hours"))
        self.assertEqual(nightly.probe_runner_bound("48"),
                         (2880, "the dispatch input probe_runner_hours=48"))
        for text in ("11", "97", "0", "x", "12.5"):
            with self.assertRaisesRegex(SystemExit, "probe_runner_hours: .* is not an integer "
                                                    "from 12 to 96"):
                nightly.probe_runner_bound(text)
        self.change()
        with self.assertRaisesRegex(SystemExit, "probe_runner_hours bounds a probe alone"):
            self.diff.plan(None, hours="24")

    def test_a_diff_of_9_and_of_10_mutants_1183(self):
        self.change()
        for count, shards in ((9, ["0/1"]), (10, ["0/2", "1/2"])):
            self.diff.listed = {"script": count}
            planned = self.diff.plan("beta")
            self.assertEqual([m["shard"] for m in planned["matrix"]], shards, count)

    def test_a_diff_that_meets_no_mutant_plans_no_shard_1183(self):
        self.change()
        self.diff.listed = {"script": 0}
        planned = self.diff.plan("beta")
        self.assertEqual((planned["matrix"], planned["shards"], planned["matrix_window"],
                          planned["shards_tail"]), ([], 0, [], 0))
        self.assertEqual(planned["files"], {"script": ["src/script/script.rs",
                                                       "src/script/spend/flow.rs"]})

    def test_a_diff_that_meets_no_mutant_still_judges_its_runner_hours_1183(self):
        self.change()
        self.diff.listed = {"script": 0}
        with self.assertRaisesRegex(SystemExit, "probe_runner_hours: `11` is not an integer "
                                                "from 12 to 96"):
            self.diff.plan("beta", hours="11")
        planned = self.diff.plan("beta", hours="24")
        self.assertEqual(planned["shards"], 0)
        self.assertEqual((planned["probe_runner_minutes"]["bound"],
                          planned["probe_runner_minutes"]["bound_reason"]),
                         (1440, "the dispatch input probe_runner_hours=24"))

    def test_the_listing_is_the_shard_s_command_on_the_diff_1183(self):
        seen = []

        def run(command, cwd=None, **_):
            seen.append(command)
            return subprocess.CompletedProcess(command, 0, stdout=self.stdout, stderr="")

        diff = Path(self.diff.repo) / "probe.diff"
        diff.write_text("")
        for self.stdout, count in (("", 0), (json.dumps([{"name": "a"}, {"name": "b"}]), 2)):
            with patch.object(nightly.subprocess, "run", side_effect=run), \
                    patch.object(nightly, "test_skips", return_value=["skipped::"]), \
                    patch.object(nightly, "tool_config", return_value=Path("assembled.toml")):
                self.assertEqual(nightly.probe_listing(self.diff.repo, "script",
                                                       ["src/script/script.rs"], ["t"], diff),
                                 count)
        command = seen[-1]
        self.assertEqual(command[:4], ["cargo", "mutants", "--config", "assembled.toml"])
        self.assertEqual(command[command.index("--shard") + 1], "0/1")
        self.assertEqual(command[command.index("--in-diff") + 1], str(diff.resolve()))
        self.assertEqual(command[-2:], ["--list", "--json"])
        self.assertIn("--cargo-arg=--test=t", command)

        def failed(command, cwd=None, **_):
            return subprocess.CompletedProcess(command, 1, stdout="", stderr="no such diff")

        with patch.object(nightly.subprocess, "run", side_effect=failed), \
                patch.object(nightly, "test_skips", return_value=[]), \
                patch.object(nightly, "tool_config", return_value=Path("assembled.toml")), \
                self.assertRaisesRegex(SystemExit, "the listing of the script mutants on the "
                                                   "probe's diff failed \\(1\\): no such diff"):
            nightly.probe_listing(self.diff.repo, "script", ["src/script/script.rs"], [], diff)


class ProbeOfAFileShards1183(unittest.TestCase):
    """#1183's fold: a probe of a file is planned as a probe of a diff is: its mutants counted
    by the shard's own command with `--list` (no `--in-diff`), as few shards as end each one's
    stage one inside its share of the job (`probe_count`), none for a file of no mutant; and the plan's two lines a
    probe's job and its reader read have one form each."""

    def setUp(self):
        self.diff = ProbeOfADiff705("test_705_a_diff_of_two_files_plans_their_mutants_in_one_shard")
        self.diff.setUp()
        self.addCleanup(self.diff.doCleanups)

    def test_a_file_of_126_mutants_plans_thirteen_shards_by_its_own_listing_1183(self):
        self.diff.listed = {"script": 126}
        planned = self.diff.plan(None, probe="src/script/script.rs", hours="13")
        self.assertEqual([(m["surface"], m["shard"], m["label"], m["mutants"])
                          for m in planned["matrix"]],
                         [("script", f"{i}/13", f"script-{i}-13", 10 if i < 9 else 9)
                          for i in range(13)])
        self.assertEqual((planned["shards"], planned["probe_mutants"]), (13, {"script": 126}))
        # The listing is the shard's own, on the file, with no diff.
        self.assertEqual(self.diff.listings,
                         [("script", ["src/script/script.rs"],
                           planned["surface_tests"]["script"], None)])
        self.assertIn(f"{SHARD_LINE.format(whose='file')}script 126 mutants, 13 shards of at "
                      f"most 10.", self.diff.printed.getvalue())

    def test_a_file_of_10_11_and_no_mutant_1183(self):
        for count, shards in ((10, ["0/1"]), (11, ["0/2", "1/2"]), (0, [])):
            self.diff.listed = {"script": count}
            planned = self.diff.plan(None, probe="src/script/script.rs")
            self.assertEqual([m["shard"] for m in planned["matrix"]], shards, count)
            self.assertEqual(planned["shards"], len(shards), count)

    def test_the_file_listing_is_the_shard_s_command_without_a_diff_1183(self):
        seen = []

        def run(command, cwd=None, **_):
            seen.append(command)
            return subprocess.CompletedProcess(command, 0, stdout=json.dumps([{"name": "a"}]),
                                               stderr="")

        with patch.object(nightly.subprocess, "run", side_effect=run), \
                patch.object(nightly, "test_skips", return_value=[]), \
                patch.object(nightly, "tool_config", return_value=Path("assembled.toml")):
            self.assertEqual(nightly.probe_listing(self.diff.repo, "script",
                                                   ["src/script/script.rs"], ["t"]), 1)
        command = seen[-1]
        self.assertNotIn("--in-diff", command)
        self.assertEqual(command[command.index("--file") + 1], "src/script/script.rs")
        self.assertEqual(command[-2:], ["--list", "--json"])

        def failed(command, cwd=None, **_):
            return subprocess.CompletedProcess(command, 1, stdout="", stderr="no such file")

        with patch.object(nightly.subprocess, "run", side_effect=failed), \
                patch.object(nightly, "test_skips", return_value=[]), \
                patch.object(nightly, "tool_config", return_value=Path("assembled.toml")), \
                self.assertRaisesRegex(SystemExit, "the listing of the script mutants of the "
                                                   "probe's file failed \\(1\\): no such file"):
            nightly.probe_listing(self.diff.repo, "script", ["src/script/script.rs"], [])

    def test_the_probe_shard_line_has_one_form_for_one_several_and_no_shard_1183(self):
        def line(mutants, matrix, diff=True):
            plan = {"matrix": [{"surface": s, "shard": sh,
                                "mutants": nightly.shard_sizes(mutants[s],
                                                               int(sh.split("/")[1]))[0]}
                               for s, sh in matrix],
                    "probe_mutants": mutants}
            if diff:
                plan["probe_base"] = {"ref": "origin/main", "mutants": mutants}
            return nightly.probe_shard_line(plan)

        self.assertEqual(line({"wire": 4}, [("wire", "0/1")]),
                         SHARD_LINE.format(whose="diff")
                         + "wire 4 mutants, 1 shard of at most 4.")
        self.assertEqual(line({"beef": 126, "rest": 41, "script": 0},
                              [*(("beef", f"{i}/6") for i in range(6)),
                               ("rest", "0/3"), ("rest", "1/3"), ("rest", "2/3")]),
                         SHARD_LINE.format(whose="diff")
                         + "beef 126 mutants, 6 shards of at most 21; rest 41 mutants, 3 shards "
                         "of at most 14; script 0 mutants, 0 shards.")
        self.assertEqual(line({}, []),
                         SHARD_LINE.format(whose="diff") + "none.")
        self.assertEqual(line({"script": 1}, [("script", "0/1")], diff=False),
                         SHARD_LINE.format(whose="file")
                         + "script 1 mutant, 1 shard of at most 1.")

    def test_the_matrix_line_the_job_reads_has_one_form_1183(self):
        out = self.diff.repo / "github_output"

        def matrix_line(count):
            out.write_text("")
            self.diff.listed = {"script": count}
            planned = self.diff.plan(None, probe="src/script/script.rs", github_output=str(out))
            lines = dict(entry.split("=", 1) for entry in out.read_text().splitlines())
            return lines["shards"], lines["matrix"], lines["matrix_tail"], planned

        shards, matrix, tail, planned = matrix_line(10)
        minutes = [m["estimated_minutes"] for m in planned["matrix"]]
        self.assertEqual((shards, tail, minutes), ("1", "[]", [25]))
        self.assertEqual(matrix, '[{"surface":"script","shard":"0/1","label":"script-0-1",'
                                 f'"mutants":10,"estimated_minutes":{minutes[0]},'
                                 '"budget_minutes":60}]')
        shards, matrix, tail, planned = matrix_line(12)
        minutes = [m["estimated_minutes"] for m in planned["matrix"]]
        self.assertEqual((shards, tail), ("2", "[]"))
        self.assertEqual(matrix, '[{"surface":"script","shard":"0/2","label":"script-0-2",'
                                 f'"mutants":6,"estimated_minutes":{minutes[0]},'
                                 '"budget_minutes":60},'
                                 '{"surface":"script","shard":"1/2","label":"script-1-2",'
                                 f'"mutants":6,"estimated_minutes":{minutes[1]},'
                                 '"budget_minutes":60}]')
        self.assertEqual(matrix_line(0)[:3], ("0", "[]", "[]"))


class ProbeReachesEveryFile1187(unittest.TestCase):
    """#1187: a probe of a diff measures every file under `src/` it changes, not the six
    surfaces' alone. A file no surface names is measured in the probe's own shard, `rest`,
    which no complete run, night or record holds; a file of it whose whole set holds no
    binary is refused by name, never measured against nothing, and one whose stage one alone
    is empty is probed by its set, as a surface's file is."""

    def setUp(self):
        self.diff = ProbeOfADiff705("test_705_a_diff_of_two_files_plans_their_mutants_in_one_shard")
        self.diff.setUp()
        self.addCleanup(self.diff.doCleanups)
        self.fixture, self.repo = self.diff.fixture, self.diff.repo

    def commit(self, *edits):
        self.fixture.git("checkout", "-q", "-b", "change")
        for path, line in edits:
            self.diff.edit(path, line)
        self.fixture.git("commit", "-q", "-am", "the pull request")

    def pin_step(self):
        out = self.repo / "github_output"
        with patch.dict(os.environ, {"GITHUB_OUTPUT": str(out), "GITHUB_STEP_SUMMARY": ""}), \
                patch("sys.stdout", new=io.StringIO()) as printed:
            nightly.probe_diff_step(argparse.Namespace(
                base="beta", commit=self.fixture.git("rev-parse", "HEAD"), repo=self.repo,
                probe=None, mode="incremental"))
        return out.read_text(), printed.getvalue()

    def test_a_changed_file_outside_the_six_surfaces_is_probed_1187(self):
        self.commit(("src/transaction/broadcaster.rs", "pub fn sent() -> bool { true }\n"))
        skip, printed = self.pin_step()
        self.assertEqual(skip, "skip=false\n")
        self.assertIn("`src/transaction/broadcaster.rs`", printed)
        planned = self.diff.plan("beta")
        self.assertEqual(planned["files"], {"rest": ["src/transaction/broadcaster.rs"]})
        self.assertEqual([(m["surface"], m["shard"]) for m in planned["matrix"]],
                         [("rest", "0/1")])
        self.assertEqual(planned["probe_base"]["files"], ["src/transaction/broadcaster.rs"])
        # Its first stage is the row naming it, its second the module's direct set.
        self.assertEqual(planned["stage_one"]["src/transaction/broadcaster.rs"],
                         ["unrelated_tests"])
        self.assertEqual(planned["surface_tests"]["rest"],
                         ["transaction_tests", "unrelated_tests"])
        # The record's measured files stay the six surfaces'.
        self.assertNotIn("src/transaction/broadcaster.rs", planned["measured"])

    def test_a_diff_across_a_surface_and_the_rest_plans_a_shard_for_each_1187(self):
        self.commit(("src/script/script.rs", "pub fn added() -> bool { true }\n"),
                    ("src/transaction/broadcaster.rs", "pub fn sent() -> bool { true }\n"))
        planned = self.diff.plan("beta")
        self.assertEqual(planned["files"], {"script": ["src/script/script.rs"],
                                            "rest": ["src/transaction/broadcaster.rs"]})
        self.assertEqual([(m["surface"], m["shard"]) for m in planned["matrix"]],
                         [("script", "0/1"), ("rest", "0/1")])

    def test_a_file_whose_set_is_empty_is_refused_by_name_1187(self):
        # No binary names `primitives`: the file's whole set is empty.
        self.commit(("src/primitives/hash.rs", "pub fn sha512() {}\n"),
                    ("src/transaction/broadcaster.rs", "pub fn sent() -> bool { true }\n"))
        words = "src/primitives/hash.rs: no test in its set"
        with self.assertRaisesRegex(SystemExit, re.escape(words)) as refused:
            self.diff.plan("beta")
        # The file with a set is not named.
        self.assertNotIn("broadcaster", str(refused.exception))
        # The pin step refuses it too, and writes no skip: the run is red, never green.
        out = self.repo / "github_output"
        with self.assertRaisesRegex(SystemExit, re.escape(words)):
            self.pin_step()
        self.assertFalse(out.exists())

    def test_a_file_with_an_empty_stage_one_is_probed_by_its_whole_set_1187(self):
        # A file of `transaction` no row names and no test names an item of: its stage one
        # is empty, its set the module's, so it runs `--lib` and then that set.
        (self.repo / "src/transaction/fee.rs").write_text("fn fee() {}\n")
        self.fixture.git("add", "-A")
        self.fixture.git("commit", "-q", "-m", "a fee module")
        self.commit(("src/transaction/fee.rs", "pub fn rate() -> u64 { 1 }\n"))
        skip, _ = self.pin_step()
        self.assertEqual(skip, "skip=false\n")
        planned = self.diff.plan("beta")
        self.assertEqual(planned["files"], {"rest": ["src/transaction/fee.rs"]})
        self.assertEqual(planned["stage_one"]["src/transaction/fee.rs"], [])
        self.assertEqual(planned["selection"]["src/transaction/fee.rs"],
                         ["transaction_tests", "unrelated_tests"])
        self.assertEqual(planned["surface_tests"]["rest"],
                         ["transaction_tests", "unrelated_tests"])

    def test_a_crate_root_file_is_read_by_the_tests_naming_it_1187(self):
        # `src/error/` is no directory of the fixture: its set is the binaries naming it.
        (self.repo / "tests/rows/error_words.md").write_text(
            "| `error_words.rs` | 1 | default | `src/error.rs`'s words |\n")
        (self.repo / "tests/error_words.rs").write_text("use bsv_rs::error::Error;\n")
        self.fixture.git("add", "-A")
        self.fixture.git("commit", "-q", "-m", "a row for the error module")
        self.commit(("src/error.rs", "pub fn words() {}\n"))
        planned = self.diff.plan("beta")
        self.assertEqual(planned["files"], {"rest": ["src/error.rs"]})
        self.assertEqual(planned["stage_one"]["src/error.rs"], ["error_words"])
        self.assertEqual(planned["surface_tests"]["rest"], ["error_words"])

    def test_a_crate_root_file_with_a_module_directory_takes_its_module_s_set_1187(self):
        # `src/error/` exists: `src/error.rs` is the module `error`, its set that module's
        # direct set (no row names the file).
        (self.repo / "src/error").mkdir()
        (self.repo / "src/error/decline.rs").write_text("fn decline() {}\n")
        (self.repo / "tests/error_kinds.rs").write_text("use bsv_rs::error::Kind;\n")
        self.fixture.git("add", "-A")
        self.fixture.git("commit", "-q", "-m", "the error module's directory")
        self.commit(("src/error.rs", "pub fn words() {}\n"))
        planned = self.diff.plan("beta")
        self.assertEqual(planned["files"], {"rest": ["src/error.rs"]})
        self.assertEqual(planned["selection"]["src/error.rs"], ["error_kinds"])
        self.assertEqual(planned["surface_tests"]["rest"], ["error_kinds"])

    def outward_module(self, declared):
        # A lone crate-root source the broadcaster calls, declared in `src/lib.rs` as `declared`.
        (self.repo / "src/lib.rs").write_text(
            self.fixture.FILES["src/lib.rs"] + f"{declared} outward;\n")
        (self.repo / "src/outward.rs").write_text("pub(crate) fn client() {}\n")
        (self.repo / "src/transaction/broadcaster.rs").write_text(
            "fn broadcast() { crate::outward::client() }\n")
        (self.repo / "tests/rows/unrelated_tests.md").write_text(
            "| `unrelated_tests.rs` | 1 | default | `src/transaction/broadcaster.rs`, "
            "through `src/outward.rs` |\n")
        self.fixture.git("add", "-A")
        self.fixture.git("commit", "-q", "-m", "an outward module")

    def test_a_crate_private_root_source_takes_its_callers_binaries_1752(self):
        # No test can name `outward` (`mod outward;`): its set is the binaries of the module
        # calling it, `transaction`, and its stage one the row naming the file.
        self.outward_module("mod")
        self.commit(("src/outward.rs", "pub(crate) fn builder() {}\n"))
        skip, _ = self.pin_step()
        self.assertEqual(skip, "skip=false\n")
        planned = self.diff.plan("beta")
        self.assertEqual(planned["files"], {"rest": ["src/outward.rs"]})
        self.assertEqual(planned["selection"]["src/outward.rs"],
                         ["transaction_tests", "unrelated_tests"])
        self.assertEqual(planned["stage_one"]["src/outward.rs"], ["unrelated_tests"])
        # `pub(crate)` is the same reading as no `pub`.
        self.fixture.git("checkout", "-q", "beta")
        self.fixture.git("branch", "-q", "-D", "change")
        self.outward_module("pub(crate) mod")
        self.commit(("src/outward.rs", "pub(crate) fn builder() {}\n"))
        self.assertEqual(self.diff.plan("beta")["selection"]["src/outward.rs"],
                         ["transaction_tests", "unrelated_tests"])

    def test_a_crate_private_root_source_no_module_calls_is_refused_by_name_1752(self):
        (self.repo / "src/lib.rs").write_text(self.fixture.FILES["src/lib.rs"] + "mod witness;\n")
        (self.repo / "src/witness.rs").write_text("fn witness() {}\n")
        self.fixture.git("add", "-A")
        self.fixture.git("commit", "-q", "-m", "a witness module")
        self.commit(("src/witness.rs", "pub(crate) fn more() {}\n"))
        words = "src/witness.rs: no test in its set"
        with self.assertRaisesRegex(SystemExit, re.escape(words)):
            self.diff.plan("beta")
        with self.assertRaisesRegex(SystemExit, re.escape(words)):
            self.pin_step()

    def test_a_crate_private_directory_takes_its_callers_binaries_1752(self):
        # `pub(crate) mod outward;` over `src/outward/`: a directory of `src/`, so a module the
        # tests' graph keys by, but no test can name it and no row names it: its set is the
        # binaries of the module calling it, `transaction` (the fixture's two binaries using
        # it), never its empty direct set.
        (self.repo / "src/lib.rs").write_text(
            self.fixture.FILES["src/lib.rs"] + "pub(crate) mod outward;\n")
        (self.repo / "src/outward").mkdir()
        (self.repo / "src/outward/mod.rs").write_text("pub(crate) fn client() {}\n")
        (self.repo / "src/transaction/broadcaster.rs").write_text(
            "fn broadcast() { crate::outward::client() }\n")
        self.fixture.git("add", "-A")
        self.fixture.git("commit", "-q", "-m", "an outward directory")
        self.commit(("src/outward/mod.rs", "pub(crate) fn builder() {}\n"))
        planned = self.diff.plan("beta")
        self.assertEqual(planned["files"], {"rest": ["src/outward/mod.rs"]})
        self.assertEqual(planned["selection"]["src/outward/mod.rs"],
                         ["transaction_tests", "unrelated_tests"])

    def test_a_public_root_module_keeps_its_direct_set_1752(self):
        # `pub mod outward;`: a test can name it, so its set is the binaries naming it, never
        # its callers' (`transaction_tests` uses `transaction` alone).
        (self.repo / "tests/outward_words.rs").write_text("use bsv_rs::outward::client;\n")
        self.outward_module("pub mod")
        self.commit(("src/outward.rs", "pub fn builder() {}\n"))
        planned = self.diff.plan("beta")
        self.assertEqual(planned["files"], {"rest": ["src/outward.rs"]})
        self.assertEqual(planned["stage_one"]["src/outward.rs"],
                         ["outward_words", "unrelated_tests"])
        self.assertEqual(planned["surface_tests"]["rest"], ["outward_words", "unrelated_tests"])

    def test_the_rest_shard_refuses_to_run_without_a_probe_s_plan_1187(self):
        out = self.repo / "rest-out"
        with self.assertRaisesRegex(SystemExit, re.escape("from a probe's plan alone")):
            nightly.run_shard(argparse.Namespace(surface="rest", shard="0/1", file=[],
                                                 output=out, plan=None), {})
        self.assertFalse(out.exists())

    def test_the_rest_shard_refuses_a_plan_that_is_not_a_probe_s_1187(self):
        # A night's plan (or a complete run's) carries no `probe_base`: a `rest` shard is
        # refused from it in the same words, ahead of any folder, whatever files it names.
        with tempfile.TemporaryDirectory() as scratch:
            for night in ({"mode": "incremental", "files": {"rest": ["src/public_address.rs"]},
                           "surface_tests": {"rest": ["--lib"]}},
                          {"mode": "complete", "files": {}, "surface_tests": {}}):
                plan = Path(scratch) / "plan.json"
                nightly.write_json(plan, night)
                out = Path(scratch) / "rest-out"
                with self.assertRaisesRegex(SystemExit, re.escape("from a probe's plan alone")):
                    nightly.run_shard(argparse.Namespace(surface="rest", shard="0/1", file=[],
                                                         output=out, plan=plan), {})
                self.assertFalse(out.exists())

    def test_timing_reads_a_probe_s_rest_shard_1187(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            jobs = []
            for surface in ("rest", "beef"):
                where = root / "art" / f"mutants-{surface}-0-1" / "run"
                nightly.write_json(where / "run.json", {"surface": surface, "shard": "0/1",
                                                        "confirmation": 2})
                nightly.write_json(where / "candidates.json", [{"name": "m0"}])
                nightly.write_json(where / "stage/1/0" / "outcomes.json", {"outcomes": [
                    {"scenario": "Baseline", "summary": "Success",
                     "phase_results": [{"duration": 60}]},
                    {"scenario": {"Mutant": {"name": "m0"}}, "summary": "CaughtMutant",
                     "phase_results": [{"duration": 60}]}]})
                jobs.append({"name": f"Mutants ({surface}, 0/1)", "conclusion": "success",
                             "startedAt": "2026-12-02T01:00:00Z",
                             "completedAt": "2026-12-02T02:00:00Z"})
            nightly.write_json(root / "jobs.json", {"jobs": jobs})
            nightly.timing(argparse.Namespace(artifacts=root / "art", jobs=root / "jobs.json",
                                              run_id="1", commit="c" * 40,
                                              output=root / "timing.json"))
            rows = json.loads((root / "timing.json").read_text())["shards"]
        self.assertEqual([r["surface"] for r in rows], ["beef", "rest"])

    def test_a_test_only_module_is_still_no_file_to_measure_1187(self):
        self.commit(("src/transaction/beef/reference_tests.rs", "// a comment\n"))
        skip, printed = self.pin_step()
        self.assertEqual(skip, "skip=true\n")
        self.assertIn("no file a probe measures", printed)

    def test_the_rest_shard_runs_the_whole_library_under_the_test_suite_s_word_1187(self):
        args = nightly.mutation_args("rest", "0/1", ["src/transaction/broadcaster.rs"], ["t"])
        self.assertEqual(args[args.index("--features") + 1], "full,http,websocket")
        self.assertEqual(args[args.index("--file") + 1], "src/transaction/broadcaster.rs")
        self.assertEqual(args.count("--file"), 1)
        skips = [a.split("--skip=", 1)[1] for a in args if a.startswith("--cargo-test-arg=--skip=")]
        self.assertEqual(skips, [
            "the_whole_path_walks_a_wide_bump_in_linear_time",
            "transaction::merkle_path::linear_unit_tests::linear_root_equivalence_tests::"])
        limits = nightly.timeout_args("rest")
        self.assertEqual(limits[limits.index("--minimum-test-timeout") + 1],
                         str(max(nightly.MINIMUM_TEST_TIMEOUT.values())))
        # The run step takes the shard's surface.
        seen = []
        with patch.object(nightly, "run", side_effect=lambda a: seen.append(a.surface) or 0), \
                patch("sys.argv", ["nightly_mutants.py", "run", "--surface", "rest",
                                   "--output", "out"]):
            status = nightly.main()
        self.assertEqual((status, seen), (0, ["rest"]))

    def test_no_complete_run_or_night_measures_the_rest_1187(self):
        self.assertNotIn("rest", nightly.SURFACES)
        self.assertNotIn("src/transaction/broadcaster.rs", nightly.measured_files(self.repo))
        self.assertIn("src/transaction/broadcaster.rs", nightly.probe_files(self.repo))
        self.assertEqual(nightly.probe_files(self.repo)["src/transaction/broadcaster.rs"], "rest")
        planned = self.diff.plan(None, mode="complete")
        self.assertNotIn("rest", planned["files"])
        self.assertNotIn("rest", {m["surface"] for m in planned["matrix"]})


class EveryCrateRootSourceOnTheTree1752(unittest.TestCase):
    """#1752 on the tree: each lone crate-root source of `src/` (`src/*.rs`) with the set a
    probe of a diff gives it. A source added there fails until it is listed here."""

    READINGS = {
        # public, with `src/error/`: its module's direct set
        "src/error.rs": "direct",
        # no module: every binary, read by stage one
        "src/lib.rs": "every",
        # crate-private: the binaries of the modules calling it
        "src/outward_client.rs": ("overlay", "storage", "transaction"),
        "src/public_address.rs": ("overlay", "storage"),
        # crate-private, called by no module (compile-time witnesses): refused by name
        "src/send_rule.rs": (),
    }

    @classmethod
    def setUpClass(cls):
        import affected_tests
        cls.tree = affected_tests.Tree(Path("."))
        cls.apart = affected_tests.APART | nightly.COST_CHECKS

    def test_1752_every_lone_crate_root_source_is_read(self):
        self.assertEqual(sorted(str(p) for p in Path("src").glob("*.rs")), sorted(self.READINGS))

    def test_1752_each_lone_crate_root_source_takes_its_reading(self):
        files = sorted(self.READINGS)
        sets, stage = nightly.rest_refusal(Path("."), [f for f in files if f != "src/send_rule.rs"],
                                           tree=self.tree)
        for file, reading in self.READINGS.items():
            module = nightly.module_of(file)
            with self.subTest(file=file):
                if reading == "direct":
                    self.assertNotIn(module, nightly.crate_private(self.tree))
                    self.assertEqual(sets[file], sorted(self.tree.direct(module) - self.apart))
                elif reading == "every":
                    self.assertEqual(sets[file], stage[file])
                elif not reading:
                    with self.assertRaisesRegex(SystemExit, re.escape(f"{file}: no test in its set")):
                        nightly.rest_refusal(Path("."), [file], tree=self.tree)
                else:
                    self.assertEqual(tuple(sorted(self.tree.callers(module))), reading)
                    self.assertEqual(sets[file],
                                     sorted(self.tree.users(module)[1] - self.apart))
                    self.assertNotEqual(sets[file], [])

    def test_1752_a_crate_private_directory_takes_its_callers_binaries(self):
        # `pub(crate) mod util;`: a directory no test can name, refused before #1752.
        self.assertIn("util", nightly.crate_private(self.tree))
        self.assertIn("util", self.tree.modules)
        sets, _ = nightly.rest_refusal(Path("."), ["src/util/time.rs"], tree=self.tree)
        self.assertEqual(sets["src/util/time.rs"],
                         sorted(self.tree.users("util")[1] - self.apart))
        self.assertNotEqual(sets["src/util/time.rs"], [])

    def test_1752_the_outward_client_s_stage_one_is_the_row_naming_it(self):
        chosen = nightly.selection(["src/outward_client.rs"], tree=self.tree)
        self.assertEqual(nightly.stage_one(chosen, tree=self.tree)["src/outward_client.rs"],
                         ["outward_request_timeout_1162"])


class ProbeOfADiffShard705(unittest.TestCase):
    """The diff probe's shard on #705's witness: the listing filtered by the plan's diff, the
    stages and the lone re-run as they are, the judge and the score reading its evidence."""

    def setUp(self):
        self.w = TwoStageConfirmation705("test_705_no_survivor_of_stage_one_runs_no_stage_two")
        self.w.setUp()
        self.addCleanup(self.w.doCleanups)

    def diff_plan(self, text="--- a/x\n+++ b/x\n"):
        where = Path(self.w.temp.name)
        (where / "probe.diff").write_text(text)
        return {"mode": "probe", "probe": None, "files": {"wire": [self.w.A, self.w.B]},
                "surface_tests": {"wire": self.w.WHOLE},
                "stage_one": {self.w.A: ["t_a"], self.w.B: []},
                "probe_base": {"ref": "beta", "base_commit": "b" * 40, "merge_base": "b" * 40,
                               "files": [self.w.A, self.w.B], "src_files": [self.w.A, self.w.B],
                               "diff": "probe.diff",
                               "diff_sha256": nightly.hashlib.sha256(text.encode()).hexdigest()}}

    def test_705_the_shard_lists_by_the_plan_s_diff_and_the_re_run_names_one_diff(self):
        status, calls, metadata = self.w.run_night(night_plan=self.diff_plan())
        listing = calls[0]
        [rerun] = [c for c in calls if "/rerun/" in " ".join(map(str, c))]
        self.assertIn("--list", listing)
        self.assertEqual(listing[listing.index("--in-diff") + 1],
                         str((Path(self.w.temp.name) / "probe.diff").resolve()))
        self.assertEqual(rerun.count("--in-diff"), 1)
        self.assertTrue(rerun[rerun.index("--in-diff") + 1].endswith("line.diff"))
        self.assertEqual(metadata["probe_base"]["merge_base"], "b" * 40)
        self.assertEqual(status, 3)

    def test_705_a_diff_that_is_not_the_plan_s_is_refused(self):
        plan = self.diff_plan()
        (Path(self.w.temp.name) / "probe.diff").write_text("another\n")
        with self.assertRaisesRegex(SystemExit, "the probe's diff is not the plan's"):
            self.w.run_night(night_plan=plan)

    def test_705_a_diff_that_reaches_no_mutant_lists_nothing_and_runs_nothing(self):
        # cargo-mutants 27.1.0 prints nothing for `--list --json` when the diff meets no
        # mutant (`in_diff.rs`'s `NoMutants`, exit 0, before the listing).
        status, calls, metadata = self.w.run_night(night_plan=self.diff_plan(), listing="")
        self.assertEqual((status, len(calls), metadata.get("empty")), (0, 1, True))

    def test_705_the_judge_and_the_score_read_a_diff_probe_without_a_floor(self):
        artifact = self.packaged_diff()
        # The floor is not judged: the survivor b1 is listed, not an error.
        result = nightly.collect(artifact, None, {}, floors_judged=False)
        self.assertEqual(result["errors"], [])
        self.assertEqual([(r["file"], r["line"], self.w.key[r["mutant"]], r["stage"])
                          for r in result["survivors"]], [(self.w.B, 1, "b1", "two")])
        self.assertTrue(all(row["passed"] is None for row in result["files"]))
        status, summary, markdown = self.report(artifact)
        # A mutant MISSED (stage one and stage two left it alive) is listed and the probe is
        # red on it; until run 48743024809 it was listed for a reader and failed nothing.
        self.assertEqual((status, summary["passed"], summary["mode"]), (1, False, "probe"))
        self.assertEqual(summary["errors"], B1_MISSED)
        self.assertIn(RED_WHILE, markdown)
        self.assertNotIn("No mutant missed", markdown)
        self.assertIn("Mode: a probe of the diff against beta (2 files, 4 mutants)", markdown)
        self.assertIn(f"- MISSED `{self.w.B}` line 1: `{self.w.mutants['b1']['name']}` (its "
                      "span meets a changed line; survived stage one and stage two, the "
                      "shard's whole set)", markdown)
        self.assertIn("stage two's `missed.txt` (`stage/2/<n>/`, a second pass for the mutants "
                      "the tool lists twice) is the survivors", markdown)
        self.assertIn("Caught 3, missed 1, timeout 0, unviable 0.", markdown)
        self.assertIn("| PROBED |", markdown)
        self.assertFalse((Path(self.w.temp.name) / "record" / "record.json").exists())
        self.assertIn("Judged at stage one 4; missed (confirmed) 1; not confirmed 0; timeouts "
                      "not re-run 0; not judged 0.", markdown)
        # A survivor a finished shard neither confirmed nor named is broken evidence, and
        # never read as missed (#1183).
        metadata = json.loads((artifact / "run" / "run.json").read_text())
        metadata["stages"] = metadata["stages"][:2]
        nightly.write_json(artifact / "run" / "run.json", metadata)
        status, summary, _ = self.report(artifact)
        self.assertEqual(status, 1)
        self.assertIn("('wire', '0/1'): a survivor of stage one neither confirmed nor named as "
                      "not confirmed", summary["errors"])
        self.assertEqual(summary["survivors"], [])
        self.assertEqual(len(summary["not_confirmed"]), 2)

    def test_705_the_package_keeps_the_tool_s_missed_txt(self):
        artifact = self.packaged_diff()
        self.assertEqual((artifact / "run" / "stage" / "2" / "0" / "missed.txt").read_text(),
                         self.w.mutants["b1"]["name"] + "\n")

    def test_705_a_shard_without_the_plan_s_diff_is_red(self):
        artifact = self.packaged_diff()
        metadata = json.loads((artifact / "run" / "run.json").read_text())
        del metadata["probe_base"]
        nightly.write_json(artifact / "run" / "run.json", metadata)
        status, summary, _ = self.report(artifact)
        self.assertEqual((status, summary["passed"]), (1, False))
        self.assertIn("run: a shard not run on the plan's diff (#705)", summary["errors"])

    def test_705_a_missed_mutant_spanning_lines_is_printed_with_its_span(self):
        self.w.mutants["b1"]["span"]["end"] = {"line": 2, "column": 2}
        _, _, markdown = self.report(self.packaged_diff())
        self.assertIn(f"- MISSED `{self.w.B}` line 1-2: `{self.w.mutants['b1']['name']}`",
                      markdown)

    def test_705_no_survivor_and_a_timeout_twice_says_the_timeout(self):
        plan = dict(self.w.PLAN, b1=("CaughtMutant", None, None),
                    b2=("Timeout", None, "Timeout"))
        artifact = self.packaged_diff(plan=plan)
        status, summary, markdown = self.report(artifact)
        self.assertEqual(summary["survivors"], [])
        self.assertIn("- No mutant missed; 1 timed out twice and are neither missed nor "
                      "caught (see the timeout table).", markdown)
        self.assertNotIn("- No mutant missed.\n", markdown)

    def test_705_a_diff_meeting_no_mutant_in_any_shard_scores_green(self):
        self.w.run_night(night_plan=self.diff_plan(), listing="")
        artifact = Path(self.w.temp.name) / "artifact"
        nightly.package(argparse.Namespace(run=Path(self.w.temp.name) / "run", output=artifact))
        status, summary, markdown = self.report(artifact)
        self.assertEqual((status, summary["passed"]), (0, True), summary["errors"])
        self.assertIn("Caught 0, missed 0", markdown)
        self.assertIn("- No mutant missed.\n", markdown)

    def test_a_shard_with_no_evidence_is_red_and_named_1183(self):
        artifact = self.packaged_diff()
        status, summary, markdown = self.report(
            artifact, matrix=[{"surface": "wire", "shard": "0/1", "mutants": 4},
                              {"surface": "wire", "shard": "1/2", "mutants": 3}])
        self.assertEqual((status, summary["passed"]), (1, False))
        self.assertIn("wire 1/2: did not finish (no evidence: its job was cancelled, timed out "
                      "or failed before its upload); 3 mutants of it have no stage-one verdict",
                      summary["errors"])
        self.assertIn("- CANCELLED `wire` shard 1/2: it did not finish", markdown)

    def test_a_cancelled_shard_is_red_named_and_never_read_as_nothing_missed_1183(self):
        plan = dict(self.w.PLAN, b1=("CaughtMutant", None, None))
        artifact = self.packaged_diff(plan=plan)
        # The job cancelled at its limit: the record the shard wrote holds no finished mark,
        # and the tool's outcomes are what it reached.
        manifest = artifact / "run" / "run.json"
        metadata = json.loads(manifest.read_text())
        self.assertTrue(metadata.pop("finished"))
        nightly.write_json(manifest, metadata)
        status, summary, markdown = self.report(artifact)
        self.assertEqual((status, summary["passed"], summary["complete"]), (1, False, False))
        why = ("it stopped before its end: its job was cancelled, timed out or failed while "
               "it ran")
        # Its stage one had run whole: every verdict of it counts, and a survivor stage two
        # did not reach is not confirmed, never missed (#1183).
        self.assertIn(f"wire 0/1: did not finish ({why}); every mutant of it has its stage-one "
                      f"verdict; what it did not confirm is named below", summary["errors"])
        self.assertEqual(summary["unfinished"], [{"surface": "wire", "shard": "0/1",
                                                  "mutants": 4, "why": why,
                                                  "not_judged_count": 0}])
        self.assertIn(f"- CANCELLED `wire` shard 0/1: it did not finish ({why}); every mutant "
                      "of it has its stage-one verdict; what it did not confirm is named below, "
                      "and the probe is red.", markdown)
        self.assertNotIn("- No mutant missed.\n", markdown)
        self.assertIn("| UNFINISHED |", markdown)
        self.assertNotIn("| PROBED |", markdown)

    def test_a_shard_stopped_by_its_deadline_is_red_and_named_1183(self):
        artifact = self.packaged_diff()
        manifest = artifact / "run" / "run.json"
        metadata = json.loads(manifest.read_text())
        metadata.update(incomplete={"by": "time", "deadline_minutes": 315,
                                    "reached_in": "stage 1 pass 0"})
        del metadata["finished"]
        nightly.write_json(manifest, metadata)
        status, summary, _ = self.report(artifact)
        self.assertEqual(status, 1)
        self.assertIn("wire 0/1: did not finish (it reached its deadline); every mutant of it "
                      "has its stage-one verdict; what it did not confirm is named below",
                      summary["errors"])

    def test_the_score_sums_the_shards_of_a_surface_1183(self):
        artifact = self.packaged_diff()
        status, summary, markdown = self.report(artifact)
        self.assertEqual((status, summary["unfinished"], summary["errors"]), (1, [], B1_MISSED))
        self.assertIn("- `wire`: 4 mutants on the diff in 1 shard; caught 3, missed 1, "
                      "timeout 0, unviable 0.", markdown)

    def test_a_probe_with_no_mutant_stays_green_and_says_so_1183(self):
        where = Path(self.w.temp.name)
        artifact = where / "empty-artifact"
        artifact.mkdir()
        status, summary, markdown = self.report(artifact, matrix=[], mutants={"wire": 0})
        self.assertEqual((status, summary["passed"], summary["errors"]), (0, True, []))
        self.assertIn("- The diff's lines meet no mutant: no shard ran and nothing is judged; "
                      "the probe is green.", markdown)
        self.assertIn("- `wire`: no mutant on the diff, no shard.", markdown)
        self.assertNotIn("- No mutant missed.\n", markdown)

    def file_plan(self):
        """A probe of a file's plan (#1183's fold): no diff, its mutants listed."""
        plan = self.diff_plan()
        del plan["probe_base"]
        return dict(plan, probe=self.w.A)

    def file_report(self, artifact, matrix, mutants, extra=None, floors=None):
        where = Path(self.w.temp.name)
        plan = dict(self.file_plan(), commit="c" * 40, matrix=matrix, probe_mutants=mutants,
                    **(extra or {}))
        nightly.write_json(where / "plan.json", plan)
        nightly.write_json(where / "ratchets.json", floors or {})
        output = where / "summary.json"
        with patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": "", "GITHUB_REF_NAME": ""}), \
                patch("sys.stdout", new=io.StringIO()):
            status = nightly.report(argparse.Namespace(
                input=artifact, output=output, expected_shards=None,
                floors=where / "ratchets.json", commit="c" * 40, plan=where / "plan.json",
                base_record=None, record_output=where / "record" / "record.json",
                lockfile=None, run_id="1"))
        return status, json.loads(output.read_text()), output.with_suffix(".md").read_text()

    def packaged_file(self):
        # Every mutant caught, so the floors a probe of a file judges pass.
        self.w.run_night(night_plan=self.file_plan(),
                         plan=dict(self.w.PLAN, b1=("CaughtMutant", None, None)))
        artifact = Path(self.w.temp.name) / "artifact"
        nightly.package(argparse.Namespace(run=Path(self.w.temp.name) / "run", output=artifact))
        return artifact

    def test_a_file_probe_s_unfinished_shard_is_red_and_named_1183(self):
        artifact = self.packaged_file()
        manifest = artifact / "run" / "run.json"
        finished = json.loads(manifest.read_text())
        self.assertTrue(finished["finished"])
        one = [{"surface": "wire", "shard": "0/1", "mutants": 4}]
        status, summary, markdown = self.file_report(artifact, one, {"wire": 4})
        self.assertEqual((status, summary["unfinished"]), (0, []), summary["errors"])
        self.assertIn("alone in 1 shard (#705, #1183)", markdown)
        self.assertIn("- `wire`: 4 mutants of the file in 1 shard, at most 4 a shard.",
                      markdown)
        stopped = ("it stopped before its end: its job was cancelled, timed out or failed "
                   "while it ran")
        for edit, why, label in ((lambda m: m.pop("finished"), stopped, "CANCELLED"),
                                 (lambda m: (m.pop("finished"),
                                             m.update(incomplete={"by": "time"})),
                                  "it reached its deadline", "NOT JUDGED")):
            metadata = dict(finished)
            edit(metadata)
            nightly.write_json(manifest, metadata)
            status, summary, markdown = self.file_report(artifact, one, {"wire": 4})
            self.assertEqual((status, summary["passed"], summary["complete"]), (1, False, False))
            self.assertIn(f"wire 0/1: did not finish ({why}); every mutant of it has its "
                          f"stage-one verdict; what it did not confirm is named below",
                          summary["errors"])
            self.assertIn(f"- {label} `wire` shard 0/1: it did not finish ({why}); every "
                          "mutant of it has its stage-one verdict; what it did not confirm is "
                          "named below, and the probe is red.", markdown)
            self.assertIn("| UNFINISHED |", markdown)
        nightly.write_json(manifest, finished)
        status, summary, _ = self.file_report(
            artifact, [*one, {"surface": "wire", "shard": "1/2", "mutants": 3}], {"wire": 7})
        self.assertEqual(status, 1)
        self.assertIn("wire 1/2: did not finish (no evidence: its job was cancelled, timed out "
                      "or failed before its upload); 3 mutants of it have no stage-one verdict",
                      summary["errors"])

    def test_a_file_probe_of_no_mutant_stays_green_and_says_so_1183(self):
        artifact = Path(self.w.temp.name) / "empty-artifact"
        artifact.mkdir()
        status, summary, markdown = self.file_report(artifact, [], {"wire": 0})
        self.assertEqual((status, summary["passed"], summary["errors"]), (0, True, []))
        self.assertIn("alone in 0 shards (#705, #1183)", markdown)
        self.assertIn("- `wire`: the file has no mutant, no shard; nothing is judged and the "
                      "probe is green.", markdown)

    def packaged_diff(self, plan=None):
        self.w.run_night(night_plan=self.diff_plan(), plan=plan)
        out = Path(self.w.temp.name) / "run" / "stage" / "2" / "0" / "mutants.out"
        (out / "missed.txt").write_text(self.w.mutants["b1"]["name"] + "\n")
        artifact = Path(self.w.temp.name) / "artifact"
        nightly.package(argparse.Namespace(run=Path(self.w.temp.name) / "run", output=artifact))
        return artifact

    def report(self, artifact, matrix=None, mutants=None, extra=None):
        where = Path(self.w.temp.name)
        plan = dict(self.diff_plan(), commit="c" * 40, **(extra or {}),
                    matrix=[{"surface": "wire", "shard": "0/1", "mutants": 4}]
                    if matrix is None else matrix)
        plan["probe_base"] = dict(plan["probe_base"], mutants=mutants or {"wire": 4})
        nightly.write_json(where / "plan.json", plan)
        (where / "ratchets.json").write_text("{}")
        output = where / "summary.json"
        # The score's dispatch names the run's own ref, `main` outside a run: cleared here,
        # since a hosted runner sets it.
        with patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": "", "GITHUB_REF_NAME": ""}), \
                patch("sys.stdout", new=io.StringIO()):
            status = nightly.report(argparse.Namespace(
                input=artifact, output=output, expected_shards=None,
                floors=where / "ratchets.json", commit="c" * 40, plan=where / "plan.json",
                base_record=None, record_output=where / "record" / "record.json",
                lockfile=None, run_id="1"))
        return status, json.loads(output.read_text()), output.with_suffix(".md").read_text()


class ProbeShardStageOneFirst1183(unittest.TestCase):
    """#1183: a probe's shard judges every mutant in stage one and writes the record before
    any confirmation starts; stage two on a survivor and a timeout's lone re-run run only
    where they fit before the shard's stop, and what they leave is named: SURVIVED STAGE
    ONE, NOT CONFIRMED and TIMEOUT, NOT RE-RUN, never MISSED. The witness of #705: a1 caught
    in stage one, a2 and b1 survivors of it, b2 a timeout."""

    def setUp(self):
        self.shard = ProbeOfADiffShard705("test_705_the_package_keeps_the_tool_s_missed_txt")
        self.shard.setUp()
        self.addCleanup(self.shard.doCleanups)
        self.w = self.shard.w

    def packaged(self):
        artifact = Path(self.w.temp.name) / "artifact"
        nightly.package(argparse.Namespace(run=Path(self.w.temp.name) / "run", output=artifact))
        return artifact

    def test_stage_one_is_recorded_whole_before_stage_two_starts_1183(self):
        seen = []

        def exit_of(stage, code):
            if stage == 2:
                seen.append(json.loads((Path(self.w.temp.name) / "run" / "run.json")
                                       .read_text()))
            return code

        status, calls, metadata = self.w.run_night(night_plan=self.shard.diff_plan(),
                                                   exit_of=exit_of)
        self.assertEqual(len(seen), 1)
        before = seen[0]
        self.assertTrue(before["stage_one_done"])
        self.assertEqual(sorted(m for s in before["stages"] if s["stage"] == 1
                                for m in s["mutants"]),
                         sorted(m["name"] for m in self.w.mutants.values()))
        self.assertFalse([s for s in before["stages"] if s["stage"] == 2])
        self.assertEqual((status, metadata.get("not_confirmed"), metadata.get("finished")),
                         (3, None, True))

    def test_a_shard_runs_the_mutants_its_plan_assigned_it_not_its_positions_514(self):
        # #514: where the plan assigns each listed mutant its shard, the shard's candidates
        # are the plan's, read from the surface's whole listing; its own round-robin
        # positions (0 and 2 for shard 0 of 2) are not.
        names = [m["name"] for m in self.w.mutants.values()]
        plan = {**self.shard.diff_plan(),
                "probe_shard_of": {"wire": {"names": names, "shards": [1, 0, 1, 0]}}}
        held = Path(self.w.temp.name) / "run"
        seen = []
        for shard, mine in (("0/2", [names[1], names[3]]), ("1/2", [names[0], names[2]])):
            shutil.rmtree(held, ignore_errors=True)
            self.w.run_night(night_plan=plan, shard=shard)
            listed = [m["name"] for m in json.loads((held / "candidates.json").read_text())]
            self.assertEqual(listed, mine, shard)
            seen += listed
        # Every mutant of the plan is in one shard's list, none in two.
        self.assertEqual(sorted(seen), sorted(names))
        # A listing that is not the plan's is refused; so is a run of one stage.
        shutil.rmtree(held, ignore_errors=True)
        other = {**plan, "probe_shard_of": {"wire": {"names": names[::-1],
                                                     "shards": [1, 0, 1, 0]}}}
        with self.assertRaisesRegex(SystemExit, "not the one the plan assigned"):
            self.w.run_night(night_plan=other, shard="0/2")
        shutil.rmtree(held, ignore_errors=True)
        with self.assertRaisesRegex(SystemExit, "runs two stages"):
            self.w.run_night(night_plan=plan, shard="0/2", stages=1)

    def test_a_confirmation_that_does_not_fit_is_named_and_not_run_1183(self):
        with patch.object(nightly, "stage_two_fits", return_value=False), \
                patch.object(nightly, "rerun_fits", return_value=False):
            status, calls, metadata = self.w.run_night(night_plan=self.shard.diff_plan())
        self.assertFalse([c for c in calls if "/stage/2/" in " ".join(map(str, c))])
        self.assertFalse([c for c in calls if "/rerun/" in " ".join(map(str, c))])
        self.assertEqual(metadata["not_confirmed"],
                         sorted([self.w.mutants["a2"]["name"], self.w.mutants["b1"]["name"]]))
        self.assertEqual(metadata["reruns_not_run"], [self.w.mutants["b2"]["name"]])
        self.assertEqual((status, metadata["finished"]), (3, True))
        status, summary, markdown = self.shard.report(self.packaged())
        # Neither survivor is MISSED: stage two never ran on them.
        self.assertEqual((status, summary["passed"], summary["survivors"]), (1, False, []))
        self.assertEqual(summary["errors"], ["2 mutants SURVIVED STAGE ONE, NOT CONFIRMED",
                                             "1 mutant TIMEOUT, NOT RE-RUN"])
        self.assertIn(f"- SURVIVED STAGE ONE, NOT CONFIRMED `{self.w.B}` line 1: "
                      f"`{self.w.mutants['b1']['name']}` (shard 0/1): its reaching rows did not "
                      f"catch it and stage two gave it no verdict before the shard's stop (it "
                      f"did not fit, the stop reached it, or its pass failed); a candidate, and "
                      f"the probe is red.", markdown)
        self.assertIn(f"- TIMEOUT, NOT RE-RUN `wire` shard 0/1: `{self.w.mutants['b2']['name']}`",
                      markdown)
        self.assertIn("Judged at stage one 4; missed (confirmed) 0; not confirmed 2; timeouts "
                      "not re-run 1; not judged 0.", markdown)
        self.assertIn("Caught 1, missed 0, timeout 1, unviable 0.", markdown)
        # Each file's row counts its survivors not confirmed.
        self.assertEqual({row["file"]: row.get("not_confirmed") for row in summary["files"]
                          if row.get("not_confirmed")}, {self.w.A: 1, self.w.B: 1})
        # What the probe is red for, said once; and no clean pass is claimed beside the
        # survivors and the timeout named.
        self.assertIn(RED_WHILE, markdown)
        self.assertIn("- No mutant missed in the confirmations that ran; the survivors and "
                      "timeouts named above were not confirmed, so this is no clean pass.",
                      markdown)
        self.assertNotIn("- No mutant missed.", markdown)
        self.assertNotIn("- No mutant missed;", markdown)

    def test_a_confirmation_the_stop_reaches_takes_back_no_stage_one_verdict_1183(self):
        status, calls, metadata = self.w.run_night(night_plan=self.shard.diff_plan(),
                                                   bound_at=2)
        self.assertNotEqual(status, nightly.INCOMPLETE_BY_TIME)
        self.assertNotIn("incomplete", metadata)
        self.assertEqual(metadata["not_confirmed"],
                         sorted([self.w.mutants["a2"]["name"], self.w.mutants["b1"]["name"]]))
        status, summary, markdown = self.shard.report(self.packaged())
        self.assertEqual((status, summary["survivors"], summary["unfinished"]), (1, [], []))
        self.assertIn("Judged at stage one 4; missed (confirmed) 0; not confirmed 2;", markdown)

    def test_a_pass_whose_baseline_failed_is_named_with_its_tests_1183(self):
        out = Path(self.w.temp.name) / "out"
        (out / "log").mkdir(parents=True)
        (out / "log" / "baseline.log").write_text(
            "     Running `/t/debug/deps/bsv_rs-0abc --skip x`\n"
            "test util::clock::tests::a_flaky_one ... FAILED\ntest other ... ok\n")
        outcomes = TimeoutReRun781.outcomes([])
        outcomes["outcomes"][0].update(summary="Failure", log_path="log/baseline.log")
        nightly.write_json(out / "outcomes.json", outcomes)
        self.assertEqual(nightly.baseline_failures(out),
                         {"tests": ["util::clock::tests::a_flaky_one"], "binary": "bsv_rs-0abc"})
        # libtest's line for a `#[should_panic]` test that failed names its test too.
        (out / "log" / "baseline.log").write_text(
            "     Running `/t/debug/deps/bsv_rs-0abc --skip x`\n"
            "test util::clock::tests::it_panics - should panic ... FAILED\n"
            "test util::clock::tests::a_flaky_one ... FAILED\ntest other ... ok\n")
        self.assertEqual(nightly.baseline_failures(out)["tests"],
                         ["util::clock::tests::a_flaky_one", "util::clock::tests::it_panics"])
        status, calls, metadata = self.w.run_night(
            night_plan=self.shard.diff_plan(),
            exit_of=lambda stage, code: 4 if stage == 1 else code)
        # Every stage-one pass ran; the shard went on to its confirmations.
        self.assertEqual(len([s for s in metadata["stages"] if s["stage"] == 1]), 2)
        self.assertEqual([(f["stage"], f["index"]) for f in metadata["baseline_failed"]],
                         [(1, 0), (1, 1)])
        self.assertEqual(status, 4)
        manifest = Path(self.w.temp.name) / "run" / "run.json"
        record = json.loads(manifest.read_text())
        record["baseline_failed"][0]["tests"] = ["util::clock::tests::a_flaky_one"]
        nightly.write_json(manifest, record)
        status, summary, markdown = self.shard.report(self.packaged())
        self.assertEqual(status, 1)
        self.assertEqual([row["why"] for row in summary["unfinished"]],
                         ["its unmutated baseline failed: `util::clock::tests::a_flaky_one`"])
        self.assertIn("- NOT JUDGED `wire` shard 0/1: it did not finish (its unmutated baseline "
                      "failed: `util::clock::tests::a_flaky_one`)", markdown)

    def test_a_stage_two_pass_whose_baseline_failed_is_named_1183(self):
        # Stage one judges every mutant; stage two's one pass (on a2 and b1) fails its
        # unmutated baseline, the tool's own exit code for it.
        status, calls, metadata = self.w.run_night(
            night_plan=self.shard.diff_plan(),
            exit_of=lambda stage, code: nightly.BASELINE_FAILED_EXIT if stage == 2 else code)
        self.assertEqual([s["stage"] for s in metadata["stages"]].count(2), 1)
        self.assertEqual([(f["stage"], f["index"]) for f in metadata["baseline_failed"]],
                         [(2, 0)])
        self.assertEqual(status, nightly.BASELINE_FAILED_EXIT)
        status, summary, markdown = self.shard.report(self.packaged())
        self.assertEqual(status, 1)
        self.assertEqual([row["why"].split(":")[0] for row in summary["unfinished"]],
                         ["its unmutated baseline failed"])

    def test_the_score_carries_the_plan_s_runner_minutes_and_what_it_left_out_1183(self):
        self.w.run_night(night_plan=self.shard.diff_plan())
        cost = {"job_minutes": 60, "deadline_minutes": 50, "planned_shards": 2, "shards": 1,
                "at_most": 60, "stage_one_minutes": 30, "bound": 60}
        left = {"wire": {"shards": ["1/2"], "mutants": 3, "names": ["x", "y", "z"]}}
        status, summary, markdown = self.shard.report(
            self.packaged(), extra={"probe_runner_minutes": cost, "probe_left_out": left})
        self.assertEqual((summary["probe_runner_minutes"], summary["probe_left_out"]),
                         (cost, left))
        self.assertIn("- Runner minutes: at most 60 (1 shards of a 60-minute job, each stopping "
                      "itself at 50), the bound 60.", markdown)
        self.assertIn("- NOT JUDGED: left out by the bound: 3 mutants of `wire` ("
                      "shards 1/2), not run:\n  - `x`\n  - `y`\n  - `z`", markdown)
        self.assertIn("not judged 3.", markdown)

    def test_a_mutant_the_tool_lists_twice_is_run_once_1183(self):
        twin = dict(self.w.mutants["a2"])
        listing = json.dumps([*self.w.mutants.values(), twin])
        status, calls, metadata = self.w.run_night(night_plan=self.shard.diff_plan(),
                                                   listing=listing)
        name = twin["name"]
        self.assertEqual((metadata["duplicates_dropped"], metadata["twins"]), ([name], [name]))
        candidates = json.loads((Path(self.w.temp.name) / "run" / "candidates.json").read_text())
        self.assertEqual(len(candidates), 4)
        # Its pass is its own, the first of two slices of the tool's listing.
        sliced = [s for s in metadata["stages"] if s.get("halves")]
        self.assertEqual([(s["stage"], s["mutants"]) for s in sliced],
                         [(1, [name]), (2, [name])])
        for stage in sliced:
            command = stage["command"]
            self.assertEqual(command[command.index("--sharding") + 1:][:3],
                             ["slice", "--shard", "0/2"])
        self.assertFalse([s for s in metadata["stages"]
                          if not s.get("halves") and name in s["mutants"]])
        status, summary, _ = self.shard.report(self.packaged())
        self.assertFalse([e for e in summary["errors"] if "twice" in e or "mismatch" in e],
                         summary["errors"])
        # The score reads each slice's pass by its own command, the slice included.
        self.assertFalse([e for e in summary["errors"] if "its command is not its record's" in e],
                         summary["errors"])

    def test_a_partial_shard_keeps_its_verdicts_and_is_no_runner_failure_1183(self):
        # Every mutant caught in stage one; each stage-one pass fails its unmutated baseline
        # (the tool's own exit code), and the pass of b1 and b2 stops before b2.
        caught = {k: ("CaughtMutant", None, None) for k in self.w.PLAN}
        self.w.run_night(night_plan=self.shard.diff_plan(), plan=caught,
                         exit_of=lambda stage, code: nightly.BASELINE_FAILED_EXIT
                         if stage == 1 else code)
        run = Path(self.w.temp.name) / "run"
        b2 = self.w.mutants["b2"]["name"]
        outcomes = run / "stage" / "1" / "0" / "mutants.out" / "outcomes.json"
        held = json.loads(outcomes.read_text())
        held["outcomes"] = [e for e in held["outcomes"] if e["scenario"] == "Baseline"
                            or e["scenario"]["Mutant"]["name"] != b2]
        nightly.write_json(outcomes, held)
        manifest = run / "run.json"
        record = json.loads(manifest.read_text())
        self.assertEqual([(f["stage"], f["index"]) for f in record["baseline_failed"]],
                         [(1, 0), (1, 1)])
        record["not_judged"] = [b2]
        for stopped in (False, True):
            with self.subTest(stopped_by_its_deadline=stopped):
                if stopped:
                    record.update(exit_code=nightly.INCOMPLETE_BY_TIME,
                                  incomplete={"by": "time", "deadline_minutes": 50,
                                              "reached_in": "stage 1 pass 0"})
                    record.pop("finished", None)
                nightly.write_json(manifest, record)
                status, summary, markdown = self.shard.report(self.packaged())
                self.assertEqual(status, 1)
                # Its three verdicts are scored, never dropped with the shard.
                self.assertIn("Caught 3, missed 0, timeout 0, unviable 0.", markdown)
                self.assertFalse([e for e in summary["errors"]
                                  if "runner failed or unfinished" in e], summary["errors"])
                # The mutant it did not reach is named, not refused as a mismatch.
                self.assertFalse([e for e in summary["errors"]
                                  if "mismatch" in e or "outcomes" in e], summary["errors"])
                self.assertEqual([row.get("not_judged") for row in summary["unfinished"]],
                                 [[b2]])

    def test_a_pass_that_fails_for_another_reason_is_no_baseline_failure_1183(self):
        status, calls, metadata = self.w.run_night(
            night_plan=self.shard.diff_plan(), exit_of=lambda stage, code: 1 if stage == 1
            else code)
        self.assertNotIn("baseline_failed", metadata)
        status, summary, markdown = self.shard.report(self.packaged())
        self.assertEqual(status, 1)
        # Red as the runner's failure, never named an unmutated baseline's.
        self.assertIn("('wire', '0/1'): stage 1 pass 0 failed (1)", summary["errors"])
        self.assertNotIn("its unmutated baseline failed", markdown)
        self.assertFalse([e for e in summary["errors"] if "baseline" in e], summary["errors"])

    def test_a_twin_whose_later_copy_is_another_shards_is_judged_in_the_first_1183(self):
        def entry(name, line):
            return {"name": name, "file": "src/primitives/bignum_engine.rs",
                    "span": {"start": {"line": line, "column": 1}}, "replacement": "0"}

        a, b, c = entry("a", 1), entry("b", 2), entry("c", 3)
        later = dict(a, name="a again")
        listing = json.dumps([a, b, c, later])
        command = ["cargo", "mutants", "--sharding", "round-robin", "--shard", "1/2"]

        def listed(whole, stdout=None, **_):
            self.assertEqual(whole[whole.index("--shard") + 1], "0/1")
            stdout.write(listing)
            return subprocess.CompletedProcess(whole, 0)

        with patch("subprocess.run", side_effect=listed), \
                patch.object(nightly, "with_config", side_effect=list):
            self.assertEqual(nightly.drop_twins(command, "1/2", [b, later], {}),
                             ([b], [], ["a again"]))
            command[command.index("--shard") + 1] = "0/2"
            self.assertEqual(nightly.drop_twins(command, "0/2", [a, c], {}),
                             ([a, c], ["a"], []))
            # A listing that does not give the shard's candidates drops nothing and says why.
            with patch("sys.stdout", new=io.StringIO()) as printed:
                self.assertEqual(nightly.drop_twins(command, "0/2", [c, a], {}),
                                 ([c, a], [], []))
            self.assertIn(nightly.LISTING_DISAGREES, printed.getvalue())

    def test_the_plan_counts_a_mutant_the_tool_lists_twice_once_1183(self):
        entries = [{"name": "x", "file": "src/primitives/bignum_engine.rs",
                    "span": {"start": {"line": 5, "column": 9}}, "replacement": "0"},
                   {"name": "y", "file": "src/primitives/bignum.rs",
                    "span": {"start": {"line": 7, "column": 1}}, "replacement": "1"}]
        listing = [entries[0], entries[1], dict(entries[0])]
        self.assertEqual(nightly.kept_entries(listing), (entries, [2]))
        self.assertEqual(nightly.twins(listing), {nightly.mutant_key(entries[0])})
        sets = {"src/primitives/bignum_engine.rs": ["t"], "src/primitives/bignum.rs": []}
        self.assertEqual(nightly.probe_slots(listing, sets),
                         [(("t",), True), ((), False), None])
        plan = {"matrix": [{"surface": "rest", "shard": "0/1", "mutants": 2}],
                "probe_mutants": {"rest": 2}, "probe_duplicates_dropped": {"rest": 1},
                "probe_base": {"ref": "origin/main", "mutants": {"rest": 2}}}
        self.assertIn("Dropped: 1 mutant of rest the tool lists twice (one source under two "
                      "module paths), each judged once.", nightly.probe_shard_line(plan))


class StageOneTimeoutReRunInItsOwnSet(unittest.TestCase):
    """A probe's shard re-runs a mutant that timed out in stage one in its own stage-one set
    (the stage's command for that mutant alone), bounded by its own pass's baseline, so the
    re-run fits where the whole set's did not: the probe of 2026-12-09 (run 48334896167)
    judged its 126 mutants in at most 20 of each shard's 50 minutes and left all five of its
    timeouts TIMEOUT, NOT RE-RUN. A kill in the re-run is a kill, a second timeout a timeout
    row, and a miss a survivor of stage one for stage two to confirm. The witness of #705:
    b2 times out in stage one, in B's set, which is `--lib` alone."""

    def setUp(self):
        self.shard = ProbeOfADiffShard705("test_705_the_package_keeps_the_tool_s_missed_txt")
        self.shard.setUp()
        self.addCleanup(self.shard.doCleanups)
        self.w = self.shard.w

    def packaged(self):
        artifact = Path(self.w.temp.name) / "artifact"
        nightly.package(argparse.Namespace(run=Path(self.w.temp.name) / "run", output=artifact))
        return artifact

    def reruns(self, calls):
        return [c for c in calls if "/rerun/" in " ".join(map(str, c))]

    def test_a_stage_one_timeout_is_re_run_in_its_own_stage_one_set(self):
        status, calls, metadata = self.w.run_night(night_plan=self.shard.diff_plan())
        [rerun] = self.reruns(calls)
        # The stage's command for b2 alone, in place, in B's set: no binary of the whole set.
        self.assertIn("--in-place", rerun)
        self.assertFalse([a for a in rerun if a.startswith("--cargo-arg=--test=")])
        self.assertEqual(rerun[rerun.index("--re") + 1],
                         nightly.exact_name(self.w.mutants["b2"]["name"]))
        self.assertTrue(rerun[rerun.index("--in-diff") + 1].endswith("line.diff"))
        # It runs ahead of stage two, which a miss in it would join.
        order = [i for i, c in enumerate(calls)
                 if "/rerun/" in " ".join(map(str, c)) or "/stage/2/" in " ".join(map(str, c))]
        self.assertEqual([("/rerun/" in " ".join(map(str, calls[i]))) for i in order],
                         [True, False])
        [record] = metadata["reruns"]
        self.assertEqual((record["stage"], record["tests"], record["method"],
                          record["rerun"]["outcome"]),
                         (1, [], nightly.STAGE_ONE_RERUN_METHOD, "caught"))
        self.assertNotIn("reruns_not_run", metadata)
        status, summary, _ = self.shard.report(self.packaged())
        self.assertEqual(summary["errors"], B1_MISSED)
        kill = [k for k in summary["stage_kills"] if k["mutant"] == self.w.mutants["b2"]["name"]]
        self.assertEqual(kill, [{"file": self.w.B, "mutant": self.w.mutants["b2"]["name"],
                                 "stage": "rerun", "timed_out_in": "one"}])

    def test_a_miss_in_its_own_set_is_confirmed_by_stage_two(self):
        plan = dict(self.w.PLAN, b2=("Timeout", "CaughtMutant", "MissedMutant"))
        status, calls, metadata = self.w.run_night(night_plan=self.shard.diff_plan(), plan=plan)
        [second] = [s for s in metadata["stages"] if s["stage"] == 2]
        self.assertIn(self.w.mutants["b2"]["name"], second["mutants"])
        self.assertEqual(len(self.reruns(calls)), 1)
        status, summary, _ = self.shard.report(self.packaged())
        self.assertEqual(summary["errors"], B1_MISSED)
        kill = [k for k in summary["stage_kills"] if k["mutant"] == self.w.mutants["b2"]["name"]]
        self.assertEqual([k["stage"] for k in kill], ["two"])

    def test_a_miss_in_its_own_set_that_times_out_in_stage_two_is_not_re_run_twice(self):
        plan = dict(self.w.PLAN, b2=("Timeout", "Timeout", "MissedMutant"))
        status, calls, metadata = self.w.run_night(night_plan=self.shard.diff_plan(), plan=plan)
        self.assertEqual(len(self.reruns(calls)), 1)
        self.assertEqual(metadata["reruns_not_run"], [self.w.mutants["b2"]["name"]])
        status, summary, _ = self.shard.report(self.packaged())
        self.assertEqual(summary["errors"], [*B1_MISSED, "1 mutant TIMEOUT, NOT RE-RUN"])

    def test_a_second_timeout_in_its_own_set_is_a_timeout_row(self):
        plan = dict(self.w.PLAN, b2=("Timeout", None, "Timeout"))
        self.w.run_night(night_plan=self.shard.diff_plan(), plan=plan)
        status, summary, _ = self.shard.report(self.packaged())
        self.assertEqual(summary["errors"], B1_MISSED)
        self.assertEqual([r["mutant"] for r in summary["timeouts"]],
                         [self.w.mutants["b2"]["name"]])
        self.assertEqual(summary["timeouts"][0]["method"], nightly.STAGE_ONE_RERUN_METHOD)

    def test_a_re_run_in_a_set_that_is_not_its_file_s_rows_is_refused(self):
        self.w.run_night(night_plan=self.shard.diff_plan())
        artifact = self.packaged()
        manifest = artifact / "run" / "run.json"
        metadata = json.loads(manifest.read_text())
        rerun = metadata["reruns"][0]
        rerun["tests"] = ["t_a"]
        rerun["command"] = [*rerun["command"], "--cargo-arg=--test=t_a"]
        nightly.write_json(manifest, metadata)
        status, summary, _ = self.shard.report(artifact)
        self.assertEqual(status, 1)
        self.assertTrue([e for e in summary["errors"] if "in its own set is not its record's"
                         in e], summary["errors"])

    def test_a_re_run_fits_by_its_own_pass_s_baseline(self):
        out = Path(self.w.temp.name) / "pass"
        out.mkdir()
        entry = {"scenario": {"Mutant": self.w.mutants["b2"]}, "summary": "Timeout",
                 "phase_results": [{"phase": "Build", "duration": 10.1},
                                   {"phase": "Test", "duration": 300.0}]}
        outcomes = {"outcomes": [{"scenario": "Baseline", "summary": "Success",
                                  "phase_results": [{"phase": "Build", "duration": 10.8},
                                                    {"phase": "Test", "duration": 26.1}]},
                                 entry]}
        nightly.write_json(out / "outcomes.json", outcomes)
        # Twice the baseline timed again, twice the mutant's build, then the beef floor (300
        # seconds is more than three times twice 26.1).
        cost = nightly.measured_rerun_seconds(out, entry, "beef")
        self.assertAlmostEqual(cost, 2 * (10.8 + 26.1) + 2 * 10.1 + 300)
        self.assertTrue(nightly.rerun_fits(cost, "beef", cost))
        self.assertFalse(nightly.rerun_fits(cost - 1, "beef", cost))
        # Past the floor, the multiplier of the re-timed tests decides.
        self.assertAlmostEqual(nightly.rerun_bound(0, 100, 0, "beef"), 2 * 100 + 3 * 2 * 100)
        # No readable baseline: the recorded worst of a whole-set re-run.
        self.assertIsNone(nightly.measured_rerun_seconds(out / "none", entry, "beef"))
        worst = nightly.probe_rerun_seconds("beef")
        self.assertTrue(nightly.rerun_fits(worst, "beef", None))
        self.assertFalse(nightly.rerun_fits(worst - 1, "beef", None))

    def test_a_stage_one_timeout_is_started_by_its_measured_bound_where_the_whole_set_s_would_not_fit(self):
        out = Path(self.w.temp.name) / "pass"
        out.mkdir()
        mutant = self.w.mutants["b2"]
        entry = {"scenario": {"Mutant": mutant}, "summary": "Timeout",
                 "phase_results": [{"phase": "Build", "duration": 10.1},
                                   {"phase": "Test", "duration": 300.0}]}
        nightly.write_json(out / "outcomes.json", {"outcomes": [
            {"scenario": "Baseline", "summary": "Success",
             "phase_results": [{"phase": "Build", "duration": 10.8},
                               {"phase": "Test", "duration": 26.1}]}, entry]})
        # 400 seconds left: the measured bound (394) fits, the recorded worst does not.
        left = 400.0
        self.assertLessEqual(nightly.rerun_bound(10.8, 26.1, 10.1, "beef"), left)
        self.assertLess(left, nightly.probe_rerun_seconds("beef"))

        def fake(command, environment, where):
            done = Path(command[command.index("--output") + 1]) / "mutants.out"
            done.mkdir(parents=True)
            nightly.write_json(done / "outcomes.json", TimeoutReRun781.outcomes(
                [(mutant, "Timeout")]))
            return subprocess.CompletedProcess(command, 3)

        def rerun(root, own_sets):
            not_run = []
            with patch.object(nightly, "DEADLINE", 1000.0), \
                    patch.object(nightly, "PROBE_SURFACE", "beef"), \
                    patch.object(nightly.time, "monotonic", return_value=1000.0 - left), \
                    patch.object(nightly, "bounded_run", side_effect=fake), \
                    patch.object(nightly, "test_skips", return_value=[]), \
                    patch("sys.stdout", new=io.StringIO()):
                reruns, _ = nightly.reruns_of(
                    root, [(entry, out)], self.w.SHARD, nightly.timeout_args("beef"), {},
                    not_run, (), own_sets, "beef")
            return reruns, not_run

        reruns, not_run = rerun(Path(self.w.temp.name) / "own", {mutant["name"]: []})
        self.assertEqual((not_run, [r["mutant"] for r in reruns]), ([], [mutant["name"]]))
        self.assertEqual(reruns[0]["rerun"]["outcome"], "timeout")
        reruns, not_run = rerun(Path(self.w.temp.name) / "whole", None)
        self.assertEqual((not_run, reruns), ([mutant["name"]], []))

    def test_a_stage_one_timeout_of_a_file_with_reaching_rows_is_re_run_in_those_rows(self):
        plan = dict(self.w.PLAN, a1=("Timeout", None, "CaughtMutant"))
        status, calls, metadata = self.w.run_night(night_plan=self.shard.diff_plan(),
                                                   plan=plan)
        name = self.w.mutants["a1"]["name"]
        [call] = [c for c in self.reruns(calls) if nightly.exact_name(name) in c]
        self.assertEqual([a for a in call if a.startswith("--cargo-arg=--test=")],
                         ["--cargo-arg=--test=t_a"])
        self.assertIn("--in-place", call)
        [record] = [r for r in metadata["reruns"] if r["mutant"] == name]
        self.assertEqual((record["stage"], record["tests"], record["rerun"]["outcome"]),
                         (1, ["t_a"], "caught"))
        status, summary, _ = self.shard.report(self.packaged())
        self.assertEqual(summary["errors"], B1_MISSED)

    def test_a_skipped_own_set_re_run_leaves_no_index_a_stage_two_re_run_takes(self):
        # b2 and a1 time out in stage one, B's set ahead of A's; b2's own bound is past what
        # is left and a1's within it; b1 survives stage one and times out in stage two.
        plan = dict(self.w.PLAN, a1=("Timeout", None, "CaughtMutant"),
                    b1=("MissedMutant", "Timeout", "CaughtMutant"))
        skipped = self.w.mutants["b2"]["name"]

        def bound(out, entry, surface):
            return 1e9 if entry["scenario"]["Mutant"]["name"] == skipped else 1.0

        with patch.object(nightly, "measured_rerun_seconds", side_effect=bound):
            status, calls, metadata = self.w.run_night(night_plan=self.shard.diff_plan(),
                                                       plan=plan)
        self.assertEqual(metadata["reruns_not_run"], [skipped])
        records = {r["mutant"]: r["index"] for r in metadata["reruns"]}
        self.assertEqual(set(records), {self.w.mutants["a1"]["name"],
                                        self.w.mutants["b1"]["name"]})
        self.assertEqual(len(set(records.values())), 2)
        self.assertEqual(len(self.reruns(calls)), 2)
        for mutant, index in records.items():
            outcomes = json.loads((Path(self.w.temp.name) / "run" / "rerun" / str(index)
                                   / "mutants.out" / "outcomes.json").read_text())["outcomes"]
            self.assertEqual([e["scenario"]["Mutant"]["name"] for e in outcomes
                              if e["scenario"] != "Baseline"], [mutant])
        status, summary, _ = self.shard.report(self.packaged())
        self.assertEqual(summary["errors"], ["1 mutant TIMEOUT, NOT RE-RUN"])

    def forged(self, edit):
        """The witness's shard packaged, its run record edited by `edit(metadata, run)`."""
        self.w.run_night(night_plan=self.shard.diff_plan())
        artifact = self.packaged()
        manifest = artifact / "run" / "run.json"
        metadata = json.loads(manifest.read_text())
        edit(metadata, artifact / "run")
        nightly.write_json(manifest, metadata)
        return self.shard.report(artifact)

    def test_a_miss_in_its_own_set_recorded_for_a_mutant_stage_one_caught_is_refused(self):
        a1 = self.w.mutants["a1"]

        def forge(metadata, run):
            skips = [arg[len("--cargo-test-arg=--skip="):] for arg in metadata["command"]
                     if arg.startswith("--cargo-test-arg=--skip=")]
            folder = run / "rerun" / "7"
            folder.mkdir(parents=True)
            nightly.write_json(folder / "outcomes.json",
                               TimeoutReRun781.outcomes([(a1, "MissedMutant")]))
            metadata["reruns"].append({
                **metadata["reruns"][0], "index": 7, "file": a1["file"],
                "mutant": a1["name"], "tests": ["t_a"],
                "command": nightly.stage_command(metadata["surface"], [a1], ["t_a"],
                                                 folder / "line.diff", skips)
                + ["--output", str(folder)],
                "rerun": {**metadata["reruns"][0]["rerun"], "outcome": "missed"}})

        status, summary, _ = self.forged(forge)
        self.assertEqual(status, 1)
        self.assertIn(f"('wire', '0/1'): a lone re-run of a mutant its pass did not time "
                      f"out: {a1['name']}", summary["errors"])

    def test_a_re_run_in_its_own_set_whose_twin_mark_is_not_the_shard_s_is_refused(self):
        def forge(metadata, _):
            rerun = metadata["reruns"][0]
            rerun["halves"] = True
            rerun["command"] = [*rerun["command"], *nightly.HALVES]

        status, summary, _ = self.forged(forge)
        self.assertEqual(status, 1)
        self.assertTrue([e for e in summary["errors"] if "in its own set is not its record's"
                         in e], summary["errors"])


class CanaryReplayOfItsTimeouts(unittest.TestCase):
    """Run 48334896167, the probe of the diff db0c2365..cc2c2e95 on the BEEF surface: its
    seven shards' stage-one passes as recorded (`probe_canary_rerun.json`), each shard's clock
    the listing's minute and every pass's baseline and mutants, then each timeout's re-run
    where it fits inside the shard's stop. By the whole set's recorded worst all five were
    TIMEOUT, NOT RE-RUN, as the run reported; by each one's own pass's baseline all five fit,
    each taken to cost its whole bound."""

    FIXTURE = (Path(__file__).resolve().parent / "fixtures" / "nightly_mutants"
               / "probe_canary_rerun.json")

    def replay(self, own):
        shards = json.loads(self.FIXTURE.read_text())["shards"]
        deadline = nightly.PROBE_SHARD_DEADLINE_MINUTES * 60
        not_rerun, ends, timeouts = 0, [], 0
        for passes in shards.values():
            clock = nightly.PROBE_LISTING_SECONDS + sum(
                sum(p["baseline"]) + sum(b + t for _, b, t in p["mutants"]) for p in passes)
            for p in passes:
                for fate, build, _ in p["mutants"]:
                    if fate != "t":
                        continue
                    timeouts += 1
                    cost = (nightly.rerun_bound(*p["baseline"], build, "beef") if own
                            else None)
                    if nightly.rerun_fits(deadline - clock, "beef", cost):
                        clock += cost if own else nightly.probe_rerun_seconds("beef")
                    else:
                        not_rerun += 1
            ends.append(clock)
        return timeouts, not_rerun, math.ceil(max(ends) / 60)

    def test_the_canary_s_five_timeouts_are_re_run_inside_their_shards(self):
        self.assertEqual(self.replay(own=False), (5, 5, 20))
        self.assertEqual(self.replay(own=True), (5, 0, 32))


class TimingOfAPartialRun705(unittest.TestCase):
    """#705's review of `timing`: a tail shard's job found by its own name, a pass's other
    shards' mutants left out, and a shard the runner stopped inside stage one or two
    projected from the shards that ended."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def shard(self, surface, shard, mutants, passes):
        """A packaged shard: `passes` {stage: [(name, summary, seconds), ...]}."""
        where = self.root / "art" / f"mutants-{surface}-{shard.replace('/', '-')}" / "run"
        nightly.write_json(where / "run.json", {"surface": surface, "shard": shard,
                                                "confirmation": 2})
        nightly.write_json(where / "candidates.json", [{"name": n} for n in mutants])
        for stage, entries in passes.items():
            nightly.write_json(where / "stage" / str(stage) / "0" / "outcomes.json", {
                "outcomes": [{"scenario": "Baseline", "summary": "Success",
                              "phase_results": [{"duration": 600}]}]
                + [{"scenario": {"Mutant": {"name": n}}, "summary": s,
                    "phase_results": [{"duration": seconds}]} for n, s, seconds in entries]})

    def timing(self, jobs):
        nightly.write_json(self.root / "jobs.json", {"jobs": [
            {"name": name, "conclusion": conclusion, "startedAt": "2026-12-02T01:00:00Z",
             "completedAt": f"2026-12-02T0{1 + minutes // 60}:{minutes % 60:02d}:00Z"}
            for name, conclusion, minutes in jobs]})
        out = self.root / "timing.json"
        nightly.timing(argparse.Namespace(artifacts=self.root / "art",
                                          jobs=self.root / "jobs.json", run_id="1",
                                          commit="c" * 40, output=out))
        return {(r["surface"], r["shard"]): r for r in json.loads(out.read_text())["shards"]}

    def test_705_timing_projects_a_cancelled_shard_from_its_surface_s_rate(self):
        # RED before #705's review: the tail shard's job was looked up under the window
        # job's name (KeyError); another shard's mutant in a pass was counted (a minute
        # and a survivor more); a shard cancelled inside stage two kept its part.
        twenty = [f"m{i}" for i in range(20)]
        stage_one = [(n, "MissedMutant" if i < 10 else "CaughtMutant", 60)
                     for i, n in enumerate(twenty)]
        self.shard("script", "0/3", twenty, {
            1: stage_one + [("other", "MissedMutant", 600)],
            2: [(n, "CaughtMutant", 180) for n in twenty[:10]]})
        self.shard("script", "1/3", twenty, {
            1: [(n, "MissedMutant" if i < 5 else "CaughtMutant", 60)
                for i, n in enumerate(twenty)]})
        self.shard("script", "2/3", twenty, {
            1: [(n, "MissedMutant" if i < 6 else "CaughtMutant", 60)
                for i, n in enumerate(twenty)],
            2: [(n, "CaughtMutant", 60) for n in twenty[:2]]})
        rows = self.timing([("Mutants (script, 0/3)", "success", 60),
                            ("Mutants tail (script, 1/3)", "cancelled", 300),
                            ("Mutants tail (script, 2/3)", "cancelled", 300)])
        done = rows[("script", "0/3")]
        self.assertEqual((done["stage_one_minutes"], done["survivors"],
                          done["stage_two_minutes"], done["mutant_minutes"],
                          done["fixed_minutes"]), (20.0, 10, 30.0, 50.0, 10.0))
        # Ten survivors at 3 minutes each in stage two: five are 15, six 18 (its 2 of part).
        self.assertEqual((rows[("script", "1/3")]["stage_two_projected"],
                          rows[("script", "1/3")]["mutant_minutes"],
                          rows[("script", "1/3")]["fixed_minutes"]), (15.0, 35.0, None))
        self.assertEqual((rows[("script", "2/3")]["stage_two_projected"],
                          rows[("script", "2/3")]["mutant_minutes"]), (18.0, 38.0))

    def test_705_timing_reads_a_shard_stopped_inside_stage_one_for_all_its_mutants(self):
        # RED before #705's review: ten of twenty mutants judged in stage one read as the
        # shard's whole minutes, half its rate.
        twenty = [f"m{i}" for i in range(20)]
        self.shard("script", "0/2", twenty, {
            1: [(n, "MissedMutant" if i < 10 else "CaughtMutant", 60)
                for i, n in enumerate(twenty)],
            2: [(n, "CaughtMutant", 180) for n in twenty[:10]]})
        self.shard("script", "1/2", twenty, {
            1: [(n, "MissedMutant" if i < 2 else "CaughtMutant", 60)
                for i, n in enumerate(twenty[:10])]})
        rows = self.timing([("Mutants (script, 0/2)", "success", 60),
                            ("Mutants (script, 1/2)", "cancelled", 300)])
        stopped = rows[("script", "1/2")]
        # Stage one 10 minutes for 10 of 20: 20; its 2 survivors read as 4, at 3 minutes.
        self.assertEqual((stopped["stage_one_minutes"], stopped["stage_one_projected"],
                          stopped["stage_two_projected"], stopped["mutant_minutes"]),
                         (10.0, 20.0, 12.0, 32.0))
        measure = nightly.surface_measure([rows[("script", "0/2")], stopped])
        self.assertEqual(measure["per_mutant"], 2.5)


class RecordOfATailShard705(unittest.TestCase):
    """#705's review: the record writer finds a tail shard's job by its own name."""

    def test_705_the_record_finds_a_tail_shard_s_job(self):
        # RED before #705's review: `shard_rows` looked the job up under the window
        # job's name alone, so a run with a tail could not be recorded.
        witness = TwoStageConfirmation705("test_705_the_record_reads_a_staged_shard_as_its_verdicts")
        witness.setUp()
        try:
            import mutants_record as record
            run_dir, _ = witness.staged_run_dir()
            jobs = json.loads((run_dir / "jobs.json").read_text())
            jobs[0]["name"] = "Mutants tail (wire, 0/1)"
            nightly.write_json(run_dir / "jobs.json", jobs)
            shard = record.shard_rows(run_dir)[0]
            self.assertEqual((shard["surface"], shard["shard"], shard["total_mutants"]),
                             ("wire", "0/1", 4))
        finally:
            witness.doCleanups()


class EverySplitFileStaysInItsSurface705(unittest.TestCase):
    """#705: a file split off a measured file stays in its surface. Every `.rs` file of a
    surface's home is in its set, test-only, or a row of OUTSIDE_SETS with its reason."""

    def test_705_every_file_of_a_surface_s_home_is_in_a_set(self):
        # RED before #705: the 13 files of `beef/`, the 11 of `beef_stream/`, the five
        # Merkle siblings and 18 identity files were in no set.
        self.assertEqual(nightly.files_outside_sets(), [])

    def test_705_each_row_outside_the_sets_is_a_file_of_a_home_and_no_set_s(self):
        measured = nightly.measured_files()
        homes = [h for paths in nightly.SURFACE_HOMES.values() for h in paths]
        self.assertEqual(set(nightly.SURFACE_HOMES), set(nightly.SURFACES))
        for file, reason in nightly.OUTSIDE_SETS.items():
            self.assertTrue(Path(file).is_file(), file)
            self.assertTrue(any(file.startswith(h) for h in homes), file)
            self.assertNotIn(file, measured)
            self.assertTrue(reason.startswith(("tests:", "re-exports:")), reason)
            if reason.startswith("tests:"):
                self.assertTrue(nightly.is_test_only(str(Path(file).parent) + ".rs"), file)

    def test_705_each_surface_s_globs_lie_inside_its_home(self):
        for surface, patterns in nightly.SURFACES.items():
            for pattern in patterns:
                self.assertTrue(any(pattern.startswith(h)
                                    for h in nightly.SURFACE_HOMES[surface]), pattern)

    def test_705_a_new_file_under_a_home_and_in_no_set_is_named(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            for file in ("src/transaction/beef.rs", "src/transaction/beef/rows.rs",
                         "src/transaction/beef/deep/split.rs",
                         "src/transaction/beef/rows_tests.rs",
                         "src/transaction/broadcaster.rs", "src/identity/client.rs"):
                (root / file).parent.mkdir(parents=True, exist_ok=True)
                (root / file).write_text("pub fn f() {}\n")
            self.assertEqual(nightly.files_outside_sets(root),
                             ["src/transaction/beef/deep/split.rs"])

    def test_705_set_mutants_were_listed_over_the_sets_of_the_tree(self):
        # A file joining a set without a recount of SET_MUTANTS turns this red, on its own
        # pull request since the `checks` job's mutants-entries step runs this file.
        # #1187: the ten files split off `beef_stream.rs` by moves alone joined the BEEF set
        # (35 files to 40, then to 45). The set's listing was taken before the moves and after
        # each: 1,525 mutants every time, the same texts, so the moves add none; the 14 above
        # the constant's 1,511 are older than the split and wait for the constant's next recount.
        # `beef/inherent.rs` joined the set the same way (45 files to 46): `impl Beef` moved
        # whole from `beef.rs`, whose 86 listed mutants are 23 there and 63 in the new file,
        # the same texts; the set lists 1,525 before and after.
        # `beef_stream/held.rs` joined the BEEF set (46 files to 47): the index's held
        # counts and `BeefIndex::held_bytes`, new code (#91). The set listed by the shard's
        # own command (`mutation_args("beef", "0/1")`, `--list`) on the tree before and
        # after: 32 more (1,731 to 1,763), added to the figure.
        # `script/script_bytes.rs` joined the script set the same way (57 files to 58): its
        # two functions moved from `script/script.rs`, whose 290 listed mutants are the same
        # 290 texts over the two files before and after (the test file `script_tests.rs` is
        # no measured file).
        # `script/op/names.rs` joined the script set (58 files to 59): the name tables and
        # their two readers moved whole from `op.rs`, whose 6 listed mutants (the readers')
        # are all in the new file, the same texts; `op.rs` lists none after.
        # `wire/transceiver_actions.rs` and `wire/transceiver_certificates.rs` joined the wire
        # set (18 files to 20): their calls moved whole from `wire/transceiver.rs`, whose 51
        # listed mutants are 23 there, 18 and 10 in the new files, the same texts; the set
        # lists 747 before and after (one above the constant's 746, older than the split).
        # `identity/client_display.rs` and `identity/client_lookup.rs` joined the identity set
        # (24 files to 26): their items moved whole from `identity/client.rs`, whose listed
        # mutants are the same texts over the three files before and after.
        # `identity/config.rs` joined the identity set (26 files to 27): the two configuration
        # types moved whole from `identity/types.rs`, whose 62 listed mutants are 53 there and
        # 9 in the new file, the same texts; the set lists 1,010 before and after.
        # `wire/processor/handlers.rs` joined the wire set (20 files to 21): the processor's
        # dispatch and its 28 call handlers moved whole from `wire/processor.rs`, whose 41
        # listed mutants are 12 there and 29 in the new file, the same texts; the set lists
        # 747 before and after.
        # `script/spend/step.rs` joined the script set (59 files to 60): `Spend::step` moved
        # whole from `spend/mod.rs`, whose 52 listed mutants are 24 there and 28 in the new
        # file, the same texts; the set's figure unmoved.
        # `wire/encoding_records.rs` joined the wire set (21 files to 22): `WireReader`'s
        # record reads moved whole from `wire/encoding.rs`, whose listed mutants are the
        # same texts over the two files before and after.
        # `http_json/wallet_calls.rs` and `http_json/interface.rs` joined the substrates set
        # (23 files to 25): the JSON substrate's 28 calls and its `WalletInterface` impl moved
        # whole from `http_json.rs`, whose listed mutants are the same texts over the three
        # files before and after (#1319).
        # #514: the number surface's three files (`number/mod.rs`, `number/large.rs`,
        # `spend/num_int.rs`), the last left by the script surface (`SURFACE_EXCLUDES`), so
        # the script set's count is unmoved. `bignum_engine_int.rs`, `BigNumber`'s engine on
        # the number type, joined the number set (3 files to 4). `number/bigint_script.rs`
        # joined it (4 files to 5): the engines' door's two `BigInt` helpers moved whole from
        # `spend/num_int.rs`, whose listed mutants are the same texts over the two files
        # before and after (the set's listing under its word unmoved). The engine's three
        # parts under `number/large/` joined it (5 files to 8), then its multiply below the
        # transform, `number/large/mul.rs` (8 to 9),
        # then its door and its two transforms, each with its field, and their plan type (9 to 15),
        # then its divide below Newton's threshold, `number/large/div.rs` (15 to 16),
        # then the divide's top rung, `number/large/div/newton.rs` (16 to 17).
        # `number/bigint_script.rs` left it (18 to 17): the doors hand bytes, and its two
        # helpers are the tests' and the fuzz crate's oracle (`tests/support/`), no library file.
        # `number/borrowed_sum.rs` joined it (17 to 18): `Int::sum_ref` moved whole from
        # `number/mod.rs` with the two halves it calls, the small sum's and the large one's.
        # `beef_stream/memory_budget.rs` joined the BEEF set (47 files to 48): new code, the
        # streaming readers' element memory bound (#91). The set's files listed before and after
        # (cargo-mutants 27.1.0, `--list`): 1,786 and 1,855 lines, 69 more: 56 in the new
        # file, 7 in `decoder.rs`, 3 in `ambiguous_length.rs`, 2 in `verdict.rs`, 1 in
        # `reason.rs`.
        # `script/spend/owner.rs` joined the script set (60 files to 61): the public `Spend`
        # over the run its scripts are lent to (#91). The set's files listed before and after
        # (cargo-mutants 27.1.0, `--list`): 2,523 and 2,569 lines, 46 more: 30 in the new
        # file, 8 in `p2sh_redeem.rs`, 7 in `spend/differential.rs`, 2 in `spend/program.rs`
        # and 1 fewer in `spend/mod.rs`.
        self.assertEqual(dict(Counter(nightly.measured_files().values())),
                         {"script": 61, "beef": 48, "merkle": 7, "wire": 22,
                          "substrates": 25, "identity": 28, "numbers": 18})
        # The listing itself, figure for figure (cargo-mutants 27.1.0, `--list`, at 2183a04e).
        # Listed again at #1187's split of the wire codec: `wire/writer.rs` joined the wire
        # set with 88 of `wire/encoding.rs`'s 187, the set's 746 unmoved. #514: the script set
        # listed again under its word and the number set under its own; the number set listed
        # again (cargo-mutants 27.1.0, `--list` under its word) when `bignum_engine_int.rs`
        # joined it and `number/mod.rs` gained the doors that engine uses, and once more
        # when the differential door's comparison read each answer on its own, and once more
        # when the engine's own representation and its three parts under `number/large/`
        # joined it, and once more when its multiply below the transform,
        # `number/large/mul.rs`, joined it,
        # and once more when its two transforms joined it,
        # and once more when its divide below Newton's threshold joined it,
        # and once more when the divide's top rung joined it,
        # and once more when its readers of text joined it (59 more in the same 17 files),
        # and once more when the script number's byte doors joined the engine (4 more).
        # and once more when the readers' element memory bound joined the BEEF set (69 more),
        # and once more when the lent run and its owner joined the script set (46 more).
        self.assertEqual(nightly.SET_MUTANTS, {"script": 2606, "beef": 1612, "merkle": 222,
                                               "wire": 746, "substrates": 1153, "identity": 995,
                                               "numbers": 1972})

    def test_705_the_gate_paths_are_the_three_surfaces_files(self):
        measured = nightly.measured_files()
        self.assertEqual({f for f in measured if nightly.is_gate_path(f)},
                         {f for f, s in measured.items() if s in nightly.GATE_SURFACES})
        for file in ("src/transaction/beef/rows.rs", "src/transaction/beef_stream/deferred.rs"):
            self.assertTrue(nightly.is_gate_path(file), file)


class StatedStructFieldsAreNoCandidates705(unittest.TestCase):
    """#705, the measuring run 47105249331 at 83b68c4e: cargo-mutants 27.1.0 lists and runs a
    `StructField` mutant whatever `exclude_re` says, so three field deletions stated
    equivalent the day before were counted as `src/identity/client.rs`'s three survivors.
    The run applies the entries to that genre itself (`stated_apart`)."""

    ROOT = Path(__file__).resolve().parents[2]
    FIELD = ("src/identity/client.rs:404:21: delete field protocol_id from struct "
             "crate::wallet::GetPublicKeyArgs expression in IdentityClient<W>::get_identity_key")
    ENTRY = ("'^src/identity/client\\.rs:404:21: delete field protocol_id from struct "
             "crate::wallet::GetPublicKeyArgs expression in "
             "IdentityClient<W>::get_identity_key$'")

    @staticmethod
    def listed(name, genre="StructField"):
        file, line, column = name.split(":")[:3]
        return {"file": file, "name": name, "genre": genre,
                "span": {"start": {"line": int(line), "column": int(column)}}}

    def config(self, *entries):
        return "exclude_re = [\n" + "".join(f"  {e},\n" for e in entries) + "]\n"

    def test_705_a_stated_field_deletion_the_tool_listed_is_no_candidate(self):
        other = self.listed("src/identity/client.rs:403:21: delete field identity_key from "
                            "struct crate::wallet::GetPublicKeyArgs expression in "
                            "IdentityClient<W>::get_identity_key")
        kept, stated = nightly.stated_apart([other, self.listed(self.FIELD)],
                                            self.config(self.ENTRY))
        self.assertEqual((kept, stated), ([other], [self.FIELD]))

    def test_705_a_line_shift_brings_the_mutant_back(self):
        moved = self.listed(self.FIELD.replace(":404:21:", ":405:21:"))
        self.assertEqual(nightly.stated_apart([moved], self.config(self.ENTRY)), ([moved], []))

    def test_705_no_other_genre_is_touched(self):
        # The tool leaves a stated mutant of any other genre out of its listing; one that is
        # listed all the same is a fault the run must show, never one it hides.
        binary = self.listed(self.FIELD, genre="BinaryOperator")
        self.assertEqual(nightly.stated_apart([binary], self.config(self.ENTRY)), ([binary], []))

    def test_705_no_configuration_and_no_entry_keep_every_candidate(self):
        listed = [self.listed(self.FIELD)]
        self.assertEqual(nightly.stated_apart(listed, ""), (listed, []))
        self.assertEqual(nightly.stated_apart(listed, "exclude_re = []\n"), (listed, []))

    def test_705_an_entry_that_is_no_pattern_stops_the_shard(self):
        with self.assertRaises(SystemExit) as stop:
            nightly.stated_apart([self.listed(self.FIELD)], self.config("'^src/a\\.rs:1:1: ('"))
        self.assertIn("an exclude_re entry is no pattern here", str(stop.exception))

    def test_705_every_entry_of_the_tree_is_a_pattern_here(self):
        text = nightly.mutants_entries.assembled_text(self.ROOT / ".cargo/mutants.toml")
        excluded, rest = nightly.mutants_exclusions(text)
        self.assertTrue(excluded)
        self.assertEqual(rest, {})
        self.assertEqual(nightly.stated_apart([], text), ([], []))

    def test_705_the_trees_three_field_entries_name_the_runs_three_survivors(self):
        # The run named them at 404:21, 405:21 and 406:21 (83b68c4e); the release's later
        # changes to the file moved the three lines, and the entries with them, to 447 to 449,
        # #1187's split of the file by moves alone to 130 to 132, #1390's parse-budget
        # threading of the client's internal resolver and broadcaster to 133 to 135, the
        # `#[must_use]` of #1361 above the function to 134 to 136, and #1362's `# Errors`
        # section on `get_identity_key` to 138 to 140, the client's `Debug` (#1336) to
        # 148 to 150, and the anyone verifier read from `KeyDeriver::anyone_key` (#1328), its
        # import gone, to 147 to 149.
        text = nightly.mutants_entries.assembled_text(self.ROOT / ".cargo/mutants.toml")
        names = [self.FIELD.replace(":404:21:", ":147:21:"),
                 self.FIELD.replace(":404:21:", ":148:21:").replace("protocol_id", "key_id"),
                 self.FIELD.replace(":404:21:", ":149:21:").replace("protocol_id",
                                                                    "counterparty")]
        source = (self.ROOT / "src/identity/client.rs").read_text().splitlines()
        for name in names:
            line, field = int(name.split(":")[1]), name.split(" ")[3]
            self.assertEqual(source[line - 1].strip(), f"{field}: None,", name)
        caught = self.listed("src/identity/client.rs:146:21: delete field identity_key from "
                             "struct crate::wallet::GetPublicKeyArgs expression in "
                             "IdentityClient<W>::get_identity_key")
        kept, stated = nightly.stated_apart([caught, *map(self.listed, names)], text)
        self.assertEqual((kept, stated), ([caught], sorted(names)))

    def test_705_an_entry_is_searched_for_as_the_tool_searches_it(self):
        # cargo-mutants matches an entry anywhere in the name (`Regex::is_match`).
        entry = "'delete field protocol_id from struct crate::wallet::GetPublicKeyArgs'"
        self.assertEqual(nightly.stated_apart([self.listed(self.FIELD)], self.config(entry)),
                         ([], [self.FIELD]))

    OTHER = ("src/identity/client.rs:403:21: delete field identity_key from struct "
             "crate::wallet::GetPublicKeyArgs expression in IdentityClient<W>::get_identity_key")
    WHOLE = ["t_a", "t_b"]

    def shard(self, listing, stages, folder=False):
        """`run` on a shard of `src/identity/client.rs` whose listing is `listing`, the
        tool faked as cargo-mutants 27.1.0 behaves on a real listing: the one pass (no
        `--re`, no `--in-diff`) tests every listed mutant; a pass of names and lines tests
        each listed mutant on one of its lines that it names, and each `StructField` mutant
        on one of its lines whether it names it or not. The stated field deletion survives
        (it is equivalent); every other mutant is caught. Returns the status, the passes,
        `run.json`, `candidates.json`, what `run` printed and the judge's reading of the
        packaged shard."""
        self.addCleanup(os.chdir, os.getcwd())
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        os.chdir(temp.name)
        Path(".cargo").mkdir()
        if folder:
            Path(".cargo/mutants.toml").write_text("# the rule of the list\n")
            Path(".cargo/mutants.d").mkdir()
            Path(".cargo/mutants.d/identity-client.toml").write_text(self.config(self.ENTRY))
        else:
            Path(".cargo/mutants.toml").write_text(self.config(self.ENTRY))
        self.listings, self.configs = [], {}
        file = "src/identity/client.rs"
        Path(file).parent.mkdir(parents=True)
        Path(file).write_text("".join(f"line {n}\n" for n in range(1, 411)))
        night = Path(temp.name) / "plan.json"
        nightly.write_json(night, {"mode": "incremental", "files": {"identity": [file]},
                                   "surface_tests": {"identity": self.WHOLE},
                                   "stage_one": {file: ["t_a"]}})
        output, passes = Path(temp.name) / "run", []

        def cargo(command, stdout=None, **_):
            if "--config" in command:
                given = command[command.index("--config") + 1]
                self.configs[given] = Path(given).read_text()
            if "--list" in command:
                self.listings.append(command)
                stdout.write(json.dumps(listing))
                return subprocess.CompletedProcess(command, 0)
            passes.append(command)
            tested = listing
            if "--in-diff" in command:
                diff = Path(command[command.index("--in-diff") + 1]).read_text()
                lines = {int(n) for n in re.findall(r"^@@ -(\d+),1 ", diff, re.M)}
                tested = [m for m in listing if m["span"]["start"]["line"] in lines
                          and (m["genre"] == "StructField"
                               or nightly.exact_name(m["name"]) in command)]
            entries = [(m, "MissedMutant" if m["name"] == self.FIELD else "CaughtMutant")
                       for m in tested]
            out = Path(command[command.index("--output") + 1]) / "mutants.out"
            out.mkdir(parents=True)
            nightly.write_json(out / "outcomes.json", TimeoutReRun781.outcomes(entries))
            return subprocess.CompletedProcess(
                command, 2 if any(s == "MissedMutant" for _, s in entries) else 0)

        command = ["cargo", "mutants", "--sharding", "round-robin", "--shard", "0/1",
                   "--cargo-arg=--lib", *(f"--cargo-arg=--test={t}" for t in self.WHOLE)]
        printed = io.StringIO()
        with patch("subprocess.run", side_effect=cargo), \
                patch("subprocess.check_output", return_value="c" * 40), \
                patch.object(nightly, "mutation_args", return_value=command), \
                patch.object(nightly, "test_skips", return_value=[]), \
                patch("sys.stdout", new=printed):
            status = nightly.run(argparse.Namespace(
                output=output, file=[], plan=night, surface="identity", shard="0/1",
                commit=None, stages=stages))
        artifact = Path(temp.name) / "artifact"
        nightly.package(argparse.Namespace(run=output, output=artifact))
        return (status, passes, json.loads((output / "run.json").read_text()),
                json.loads((output / "candidates.json").read_text()), printed.getvalue(),
                nightly.collect(artifact, None, {}))

    def test_every_pass_is_started_with_the_assembled_configuration_and_none_stores_it(self):
        # The tree in the folder's form: the stated field deletion is read from its source's
        # file; the listing and each pass are given `--config <the assembled file>` and the
        # commands `run.json` keeps (the forms the judge compares) carry no scratch path.
        other, field = self.listed(self.OTHER), self.listed(self.FIELD)
        status, passes, metadata, candidates, printed, judged = self.shard(
            [other, field], 2, folder=True)
        self.assertEqual((status, candidates, metadata["stated"]), (0, [other], [self.FIELD]))
        self.assertEqual(judged["errors"], [])
        started = [*self.listings, *passes]
        self.assertEqual(len(self.listings), 1)
        for command in started:
            self.assertEqual(command[:3], ["cargo", "mutants", "--config"])
            self.assertEqual(command.count("--config"), 1)
        given = {command[3] for command in started}
        self.assertEqual(len(given), 1)
        self.assertEqual(self.configs, {given.pop(): nightly.mutants_entries.assembled(
            "# the rule of the list\n",
            {"identity-client.toml": self.config(self.ENTRY)})})
        self.assertNotIn("--config", metadata["command"])
        for stage in metadata["stages"]:
            self.assertNotIn("--config", stage["command"])
        self.assertIn("cargo-mutants is given --config ", printed)

    def test_a_tree_older_than_the_folder_is_given_its_own_file(self):
        status, passes, metadata, _, _, _ = self.shard(
            [self.listed(self.OTHER), self.listed(self.FIELD)], 2)
        self.assertEqual((status, metadata["stated"]), (0, [self.FIELD]))
        self.assertEqual(list(self.configs.values()), [self.config(self.ENTRY)])

    def test_a_command_that_is_not_the_tools_is_started_as_given(self):
        self.assertEqual(nightly.with_config(["git", "status"]), ["git", "status"])
        self.assertEqual(nightly.with_config(["cargo", "test", "--lib"]),
                         ["cargo", "test", "--lib"])

    def test_705_the_two_stages_are_given_no_stated_field_deletion(self):
        other, field = self.listed(self.OTHER), self.listed(self.FIELD)
        status, passes, metadata, candidates, _, judged = self.shard([other, field], 2)
        self.assertEqual((status, candidates), (0, [other]))
        self.assertEqual((metadata["stated"], "stated_run" in metadata), ([self.FIELD], False))
        # One stage-one pass, the kept candidate alone by name and line; no stage two.
        self.assertEqual(len(passes), 1)
        self.assertIn(nightly.exact_name(self.OTHER), passes[0])
        self.assertNotIn(nightly.exact_name(self.FIELD), passes[0])
        self.assertEqual(judged["errors"], [])
        self.assertEqual([(r["caught"], r["missed"]) for r in judged["files"]], [(1, 0)])

    def test_705_a_stage_whose_line_reaches_a_stated_field_deletion_leaves_its_outcome_out(self):
        # A candidate on the stated mutant's own line: the stage's diff names the line, the
        # tool runs the field deletion there whatever `--re` says, and its outcome (a
        # survivor) is in the stage's file; it is no candidate, so nothing counts it.
        beside = self.listed("src/identity/client.rs:404:34: replace == with != in "
                             "IdentityClient<W>::get_identity_key", genre="BinaryOperator")
        status, passes, metadata, candidates, _, judged = self.shard(
            [beside, self.listed(self.FIELD)], 2)
        self.assertEqual((status, candidates, len(passes)), (0, [beside], 1))
        tested = json.loads(Path(passes[0][passes[0].index("--output") + 1],
                                 "mutants.out", "outcomes.json").read_text())
        self.assertEqual(sorted(e["scenario"]["Mutant"]["name"] for e in tested["outcomes"]
                                if e["scenario"] != "Baseline"),
                         sorted([beside["name"], self.FIELD]))
        self.assertEqual(metadata["stated"], [self.FIELD])
        self.assertEqual(judged["errors"], [])
        self.assertEqual([(r["caught"], r["missed"]) for r in judged["files"]], [(1, 0)])

    def test_705_one_pass_takes_no_stated_field_deletion_out_and_says_so(self):
        # `--stages 1`: the pass names no mutant, so the tool runs the stated field deletion
        # and writes its outcome beside the others. Taken out of `candidates.json`, the judge
        # would refuse the shard (`candidate/result mismatch`); it stays a candidate.
        other, field = self.listed(self.OTHER), self.listed(self.FIELD)
        status, passes, metadata, candidates, printed, judged = self.shard([other, field], 1)
        self.assertEqual((status, candidates, len(passes)), (2, [other, field], 1))
        self.assertEqual((metadata["stated_run"], "stated" in metadata), ([self.FIELD], False))
        self.assertIn("identity 0/1: one pass (--stages 1) takes no stated field deletion "
                      f"out; the tool runs and the judge counts 1: {self.FIELD}", printed)
        # The judge's whole list: the floor alone (one caught of two), and no mismatch.
        self.assertEqual(judged["errors"],
                         ["src/identity/client.rs: below 80% or no viable mutants"])
        self.assertEqual([(r["caught"], r["missed"]) for r in judged["files"]], [(1, 1)])


class BeefShardsFromTheRunsOwnMinutes(unittest.TestCase):
    """The complete run of 2026-12-02 (run 46886154726 on `beta` 6d0e5577): four of the six
    BEEF shards ran past the plan's 240-minute bound and shard 5/6 reached its 315-minute
    deadline inside the lone re-run of one timed-out mutant. Its shard minutes, read by
    `timing`, are `docs/census/shard-minutes-2026-12-02b.json` (named, so the next record
    in the tree does not turn these red)."""

    CENSUS = "docs/census/shard-minutes-2026-12-02b.json"
    ROOT = Path(__file__).resolve().parents[2]

    def rows(self, surface=None):
        rows = json.loads((self.ROOT / self.CENSUS).read_text())["shards"]
        return [r for r in rows if surface in (None, r["surface"])]

    def derived(self, listed=None):
        return nightly.derived_shards(sources=[(self.CENSUS, self.rows())],
                                      listed=nightly.SET_MUTANTS if listed is None else listed)

    def test_the_plan_of_six_was_wrong_by_the_survivors_of_the_split_files(self):
        # What the plan assumed: 0.714 minutes a mutant, the slowest BEEF shard of run
        # 46809018009 (1/4's 131.4 minutes for 191 mutants of the three `beef*.rs` files,
        # 2 to 6 stage-one survivors a shard), over the 1,449 mutants the set lists since
        # the split files came in: six shards of 242, 218 minutes each.
        old = json.loads((self.ROOT / "docs/census/shard-minutes-2026-12-02.json").read_text())
        before = nightly.surface_measure([r for r in old["shards"] if r["surface"] == "beef"])
        self.assertEqual((round(before["per_mutant"], 3), before["fixed"]), (0.714, 45.4))
        self.assertEqual(nightly.shards_within(1449, before["per_mutant"], before["fixed"]),
                         (6, 218.1))
        # What the run measured: 27 to 39 stage-one survivors a shard, each run against the
        # whole set in stage two, 1.157 minutes a mutant on the slowest shard.
        beef = self.rows("beef")
        self.assertEqual([r["survivors"] for r in beef], [28, 27, 35, 39, 31, 37])
        self.assertEqual([r["mutant_minutes"] for r in beef],
                         [178.5, 150.3, 214.9, 269.0, 205.7, 278.8])
        self.assertEqual(sum(r["job_minutes"] > nightly.SHARD_BOUND_MINUTES for r in beef), 3)
        self.assertEqual([(r["shard"], r["ended"], r["job_minutes"]) for r in beef
                          if r["ended"] != "complete"], [("5/6", "failure", 318.2)])
        measure = nightly.surface_measure(beef)
        self.assertEqual((round(measure["per_mutant"], 3), measure["fixed"], measure["rerun"]),
                         (1.157, 24.1, 28.0))

    def test_the_run_s_minutes_give_the_beef_surface_twelve_shards_inside_the_bound(self):
        # RED before the change: six. 138 mutants a shard at 1.157 minutes, 24.1 fixed and
        # two lone re-runs of 28.0 reserved: 239.7 minutes, inside the 240 (132 mutants and
        # 232.8 minutes on the 1,449 the set listed until the recount at v0.9.0, 1,511).
        # Twelve since the index's held counts joined the set (#91, 1,543 listed): 129
        # mutants a shard, 229.3 minutes; eleven of 141 would pass the bound. Twelve still
        # since the readers' element memory bound joined it (#91, 1,612 listed): 135
        # mutants a shard, 236.3 minutes.
        derived = self.derived()
        self.assertEqual((derived["beef"]["shards"], derived["beef"]["longest"],
                          derived["beef"]["mutants"], derived["beef"]["rerun_reserve"]),
                         (12, 236.3, 1612, 56.0))
        self.assertEqual(derived["beef"]["basis"], f"{self.CENSUS}, two stages, 2 lone re-runs "
                         "reserved, 1612 mutants listed over 1446 measured")
        # Every surface is counted from the same run, the newest measurement of each. The
        # number surface's three shards are its listing's (1,972 since the engine's readers of
        # text and the script number's byte doors joined it; 199.6 minutes at its 1,909 before,
        # since the divide's top rung
        # joined it; 190.8 minutes at its 1,804 before, since the engine's divide below
        # Newton's threshold joined it; 181.6 minutes at its 1,693 before, since the engine's two transforms
        # joined it; one shard at its 705 since the engine's multiply below the transform,
        # `number/large/mul.rs`, joined it; 178.8 minutes at its 554 before,
        # since the engine's own representation and its parts under `number/large/` joined
        # it; 118.5 at its 313 before that, since `BigNumber`'s engine on the number type
        # joined it; 97.8 at its 230 before that). The script surface's twenty-five are its
        # listing's 2,606 since the lent run and its owner joined it (#91): 105 mutants a
        # shard; twenty-four, 237.9 minutes, at its 2,560 before.
        self.assertEqual({s: (d["shards"], d["longest"]) for s, d in derived.items()},
                         {"script": (25, 235.2), "beef": (12, 236.3), "merkle": (2, 211.0),
                          "wire": (4, 200.3), "substrates": (14, 239.3), "identity": (4, 206.4),
                          "numbers": (3, 204.8)})
        self.assertTrue(all(d["longest"] <= nightly.SHARD_BOUND_MINUTES for d in derived.values()))
        # Six shards of 242 at the run's own rate are past the step's deadline, not the bound alone.
        self.assertGreater(242 * derived["beef"]["per_mutant"] + derived["beef"]["fixed"],
                           nightly.SHARD_DEADLINE_MINUTES - 28.0)

    def test_the_tree_s_newest_measurement_is_that_run_s(self):
        # The later measurement of 2026-12-02 sorts ahead of the earlier one by its name.
        sources = [path for path, _ in nightly.measured_sources(self.ROOT)]
        self.assertLess(sources.index(self.CENSUS),
                        sources.index("docs/census/shard-minutes-2026-12-02.json"))
        self.assertGreaterEqual(nightly.derived_shards(self.ROOT)["beef"]["shards"], 11)

    def synthetic(self, **more):
        return [{"surface": "beef", "shard": f"{i}/2", "ended": "complete", "mutants": 100,
                 "mutant_minutes": 100.0, "fixed_minutes": 20.0, "stages": 2, **more}
                for i in range(2)]

    def test_a_timeout_s_lone_re_runs_are_reserved_inside_every_shard_s_bound(self):
        # RED before the change: no reserve, so a shard planned at the bound had only the
        # slower runner's margin for a re-run, and a surface whose measured shards met no
        # timeout planned for none. A whole-set baseline of 6 minutes: one re-run is the
        # baseline again and three of it, 24 minutes (BEEF's minimum of 300 seconds under).
        self.assertEqual(nightly.rerun_minutes("beef", 6.0), 24.0)
        self.assertEqual(nightly.rerun_minutes("beef", 1.0), 6.0)   # the 300-second minimum
        self.assertEqual(nightly.rerun_minutes("script", 1.0), 4.0)
        self.assertEqual(nightly.RERUN_RESERVE, 2)
        rows = self.synthetic(whole_set_baseline_minutes=6.0, rerun_minutes=0.0, reruns=0)
        derived = nightly.derived_shards(sources=[("t.json", rows)], listed={"beef": 400})
        # (240 - 20 - 48) / 1 = 172 mutants a shard: 400 in three of 134.
        self.assertEqual((derived["beef"]["shards"], derived["beef"]["rerun_reserve"],
                          derived["beef"]["longest"]), (3, 48.0, 134 + 20 + 48.0))
        # The re-runs a measured shard met are not counted twice: its fixed minutes are
        # read without them.
        met = self.synthetic(whole_set_baseline_minutes=6.0, rerun_minutes=0.0, reruns=0)
        met[1].update(fixed_minutes=44.0, rerun_minutes=24.0, reruns=1)
        self.assertEqual(nightly.surface_measure(met)["fixed"], 20.0)
        self.assertEqual(nightly.derived_shards(sources=[("t.json", met)],
                                                listed={"beef": 400})["beef"], derived["beef"])
        # A measurement that names no whole-set baseline (the rows before the reserve, a
        # record's) plans as before.
        plain = nightly.derived_shards(sources=[("t.json", self.synthetic())],
                                       listed={"beef": 400})
        self.assertEqual((plain["beef"]["shards"], plain["beef"]["rerun_reserve"]), (2, 0.0))

    def test_one_more_re_run_than_the_reserve_still_ends_before_the_deadline(self):
        # A third timeout in the slowest planned shard, on the slowest runner measured,
        # spends the margin between the bound and the deadline and is still judged.
        for surface, plan in self.derived().items():
            one = plan["rerun_reserve"] / nightly.RERUN_RESERVE
            self.assertLessEqual(plan["longest"] + one, nightly.SHARD_DEADLINE_MINUTES, surface)

    def test_no_limit_a_mutant_is_judged_under_moved(self):
        # The bound on a timeout's cost is the plan's reserve; the limits stay, since a
        # lower one reads a slow survivor as a timeout row, outside the denominator.
        self.assertEqual((nightly.TEST_TIMEOUT_MULTIPLIER, nightly.TIMEOUT_RERUN), (3, 1))
        self.assertEqual(nightly.MINIMUM_TEST_TIMEOUT,
                         {"script": 120, "beef": 300, "merkle": 120, "wire": 120,
                          "substrates": 120, "identity": 120, "numbers": 120})
        self.assertEqual(nightly.timeout_args("beef"),
                         ["--minimum-test-timeout", "300", "--timeout-multiplier", "3",
                          "--build-timeout", "300", "--jobs", "1"])
        # The run's 17 timeouts in a pass: 16 lone re-runs ended, the seventeenth the one
        # the deadline cut (BEEF 5/6); at most two in one shard.
        self.assertEqual(sum(r["reruns"] for r in self.rows()), 16)
        self.assertEqual(max(r["reruns"] for r in self.rows()), nightly.RERUN_RESERVE)

    def test_timing_reads_a_shard_s_lone_re_runs_and_its_whole_set_baseline(self):
        # RED before the change: neither was read, so a shard's re-runs were fixed minutes.
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            where = root / "art" / "mutants-beef-0-1" / "run"
            nightly.write_json(where / "run.json", {"surface": "beef", "shard": "0/1",
                                                    "confirmation": 2})
            names = [f"m{i}" for i in range(4)]
            nightly.write_json(where / "candidates.json", [{"name": n} for n in names])

            def outcomes(path, baseline, entries):
                nightly.write_json(where / path / "outcomes.json", {"outcomes": [
                    {"scenario": "Baseline", "summary": "Success",
                     "phase_results": [{"duration": baseline}]}]
                    + [{"scenario": {"Mutant": {"name": n}}, "summary": kind,
                        "phase_results": [{"duration": seconds}]}
                       for n, kind, seconds in entries]})
            outcomes("stage/1/0", 60, [("m0", "CaughtMutant", 60), ("m1", "MissedMutant", 60),
                                       ("m2", "MissedMutant", 60), ("m3", "Timeout", 300)])
            outcomes("stage/2/0", 360, [("m1", "CaughtMutant", 240), ("m2", "MissedMutant", 360)])
            outcomes("rerun/0", 420, [("m3", "Timeout", 1080)])
            # A re-run the deadline cut has no outcomes: it is no minutes read.
            (where / "rerun" / "1").mkdir(parents=True)
            nightly.write_json(root / "jobs.json", {"jobs": [
                {"name": "Mutants (beef, 0/1)", "conclusion": "success",
                 "startedAt": "2026-12-02T01:00:00Z", "completedAt": "2026-12-02T02:00:00Z"}]})
            nightly.timing(argparse.Namespace(artifacts=root / "art", jobs=root / "jobs.json",
                                              run_id="1", commit="c" * 40,
                                              output=root / "timing.json"))
            row = json.loads((root / "timing.json").read_text())["shards"][0]
        self.assertEqual((row["reruns"], row["rerun_minutes"],
                          row["whole_set_baseline_minutes"]), (1, 25.0, 6.0))
        # 8 minutes of stage one, 10 of stage two; the hour's other 42 are fixed, 25 of
        # them the re-run: 17 without it.
        self.assertEqual((row["mutant_minutes"], row["fixed_minutes"]), (18.0, 42.0))
        measure = nightly.surface_measure([row])
        self.assertEqual((measure["fixed"], measure["rerun"]), (17.0, 24.0))

    def test_the_census_file_is_what_timing_writes(self):
        # Every row of the measurement carries the fields the reserve reads.
        rows = self.rows()
        self.assertEqual(Counter(r["surface"] for r in rows),
                         {"script": 18, "beef": 6, "merkle": 1, "wire": 7, "substrates": 17,
                          "identity": 8})
        for row in rows:
            self.assertGreaterEqual(row["rerun_minutes"], 0, row)
            self.assertIsNotNone(row["whole_set_baseline_minutes"], row)


class NumberShardsHoldTheReRunsTheirRunMet(unittest.TestCase):
    """The numbers surface's complete run of 2026-12-14 (run 49339916726 at `2eb99c70`),
    planned at fourteen shards with two lone re-runs held in each: 46 mutants timed out in
    stage one, a shard ended six lone re-runs, and shards 2/14 and 12/14 reached their
    315-minute deadline inside theirs. Its shard minutes, read by `timing`, are
    `docs/census/shard-minutes-2026-12-14b.json` (named, so the next record in the tree
    does not turn these red)."""

    CENSUS = "docs/census/shard-minutes-2026-12-14b.json"
    ROOT = Path(__file__).resolve().parents[2]

    def rows(self):
        return json.loads((self.ROOT / self.CENSUS).read_text())["shards"]

    def derived(self, rows, listed):
        return nightly.derived_shards(sources=[(self.CENSUS, rows)], listed=listed)

    def test_the_run_met_three_times_the_re_runs_its_plan_held(self):
        rows = self.rows()
        self.assertEqual({r["surface"] for r in rows}, {"numbers"})
        self.assertEqual([(r["shard"], r["ended"], r["job_minutes"]) for r in rows
                          if r["ended"] != "complete"],
                         [("2/14", "failure", 316.9), ("12/14", "failure", 316.8)])
        # The 37 re-runs that ended (each timed out again); the two stopped shards' nine
        # stage-one timeouts are no re-run read.
        self.assertEqual([r["reruns"] for r in rows], [0, 3, 0, 1, 4, 4, 2, 4, 3, 3, 3, 4, 0, 6])
        measure = nightly.surface_measure(rows)
        self.assertEqual((round(measure["per_mutant"], 3), measure["fixed"], measure["rerun"],
                          measure["reruns"]), (2.101, 8.4, 11.6, 6))

    def test_the_surface_takes_twenty_six_shards_with_six_re_runs_held(self):
        # RED before the change: twenty, with two re-runs held (23.2 minutes) where the
        # run's shards met up to six. 76 mutants a shard at 2.101 minutes, 8.4 fixed and
        # six lone re-runs of 11.6 held: 237.7 minutes, inside the 240.
        plan = self.derived(self.rows(), {"numbers": 1972})["numbers"]
        self.assertEqual((plan["shards"], plan["longest"], plan["rerun_reserve"]),
                         (26, 237.7, 69.6))
        self.assertEqual(plan["basis"], f"{self.CENSUS}, two stages, 6 lone re-runs "
                         "reserved, 1972 mutants listed over 1939 measured")
        self.assertLessEqual(plan["longest"], nightly.SHARD_BOUND_MINUTES)
        # The tree's plan reads this run or a newer one for the surface.
        self.assertLess([path for path, _ in nightly.measured_sources(self.ROOT)]
                        .index(self.CENSUS),
                        [path for path, _ in nightly.measured_sources(self.ROOT)]
                        .index("docs/census/shard-minutes-2026-12-14.json"))

    def test_the_reserve_is_the_most_a_measured_shard_ended_and_never_under_two(self):
        def synthetic(*reruns):
            return [{"surface": "beef", "shard": f"{i}/{len(reruns)}", "ended": "complete",
                     "mutants": 100, "mutant_minutes": 100.0, "fixed_minutes": 20.0,
                     "stages": 2, "whole_set_baseline_minutes": 6.0, "rerun_minutes": 0.0,
                     "reruns": met} for i, met in enumerate(reruns)]
        # One re-run is 24 minutes at a six-minute baseline. A shard that ended five holds
        # five: (240 - 20 - 120) / 1 = 100 mutants a shard, 400 in four.
        five = self.derived(synthetic(1, 5), {"beef": 400})["beef"]
        self.assertEqual((five["shards"], five["rerun_reserve"], five["longest"]),
                         (4, 120.0, 240.0))
        self.assertIn(", 5 lone re-runs reserved", five["basis"])
        # None, one or two ended: the floor of two, as before.
        for met in ((0, 0), (1, 0), (2, 1)):
            floor = self.derived(synthetic(*met), {"beef": 400})["beef"]
            self.assertEqual((floor["shards"], floor["rerun_reserve"]), (3, 48.0), met)
        # A row that names no count (the rows before the reserve) reads as none.
        bare = synthetic(0, 0)
        for row in bare:
            del row["reruns"]
        self.assertEqual(self.derived(bare, {"beef": 400})["beef"]["rerun_reserve"], 48.0)


class NumberSurface514(unittest.TestCase):
    """#514: the number type and the interpreter's arm over it are the number surface's,
    measured with the differential doors built, and a gated module a surface measures is
    built by its word, so no mutant rewrites unbuilt text (the probe of #514's pull request
    read every mutant of code its word did not build missed)."""

    ROOT = Path(__file__).resolve().parents[2]

    def gated_modules(self):
        """Each `mod <name>;` under `src/` behind `#[cfg(feature = "<f>")]` alone, as its
        file's path and the feature."""
        found = []
        for source in sorted((self.ROOT / "src").rglob("*.rs")):
            lines = source.read_text().splitlines()
            for at, line in enumerate(lines[1:], start=1):
                gate = re.fullmatch(r'#\[cfg\(feature = "([\w-]+)"\)\]', lines[at - 1].strip())
                declared = re.fullmatch(r"(?:pub(?:\([^)]*\))? )?mod (\w+);", line.strip())
                if not (gate and declared):
                    continue
                folder = source.parent if source.name in ("mod.rs", "lib.rs") else (
                    source.parent / source.stem)
                for candidate in (folder / f"{declared[1]}.rs", folder / declared[1] / "mod.rs"):
                    if candidate.exists():
                        found.append((candidate.relative_to(self.ROOT).as_posix(), gate[1]))
        return found

    def built(self, word):
        """Every feature a `--features` word turns on, through the manifest's `[features]`."""
        import tomllib
        table = tomllib.loads((self.ROOT / "Cargo.toml").read_text())["features"]
        on, todo = set(), list(word.split(","))
        while todo:
            name = todo.pop()
            if name in on or name.startswith("dep:") or "/" in name:
                continue
            on.add(name)
            todo += table.get(name, [])
        return on

    def test_every_gated_module_a_surface_measures_is_built_by_its_word(self):
        measured = nightly.measured_files(self.ROOT)
        checked = 0
        for file, feature in self.gated_modules():
            surface = measured.get(file)
            if surface is None:
                continue
            checked += 1
            self.assertIn(feature, self.built(nightly.surface_features(surface)),
                          f"{file} is `{feature}`'s and the {surface} surface does not build it")
        self.assertGreaterEqual(checked, 3)

    def test_the_number_files_are_the_number_surface_s_with_the_doors(self):
        measured = nightly.measured_files(self.ROOT)
        self.assertEqual(sorted(f for f, s in measured.items() if s == "numbers"),
                         ["src/primitives/bignum_engine_int.rs",
                          "src/primitives/number/borrowed_sum.rs",
                          "src/primitives/number/large.rs",
                          "src/primitives/number/large/bridge.rs",
                          "src/primitives/number/large/bytes.rs",
                          "src/primitives/number/large/div.rs",
                          "src/primitives/number/large/div/newton.rs",
                          "src/primitives/number/large/door.rs",
                          "src/primitives/number/large/mul.rs",
                          "src/primitives/number/large/ntt.rs",
                          "src/primitives/number/large/ntt/field.rs",
                          "src/primitives/number/large/ntt32.rs",
                          "src/primitives/number/large/ntt32/field.rs",
                          "src/primitives/number/large/plan.rs",
                          "src/primitives/number/large/text.rs",
                          "src/primitives/number/mod.rs",
                          "src/primitives/number/powers.rs",
                          "src/script/spend/num_int.rs"])
        self.assertEqual(nightly.surface_of("src/script/spend/num_int.rs"), "numbers")
        self.assertEqual(nightly.surface_of("src/script/spend/num.rs"), "script")
        self.assertIn("internal-test-doors", nightly.surface_features("numbers").split(","))

    def test_the_script_command_leaves_the_interpreter_s_number_arm_to_the_number_surface(self):
        script = nightly.mutation_args("script", "0/9", tests=[])
        at = script.index("--exclude")
        self.assertEqual(script[at + 1], "src/script/spend/num_int.rs")
        numbers = nightly.mutation_args("numbers", "0/1", tests=[])
        self.assertNotIn("--exclude", numbers)
        self.assertEqual([numbers[i + 1] for i, a in enumerate(numbers) if a == "--file"],
                         nightly.SURFACES["numbers"])
        # a probe names its files and takes no exclusion
        probe = nightly.mutation_args("script", "0/1", files=["src/script/spend/num.rs"], tests=[])
        self.assertNotIn("--exclude", probe)

    def test_the_number_surface_is_judged_by_the_library_s_unit_tests(self):
        files = sorted(f for f, s in nightly.measured_files(self.ROOT).items() if s == "numbers")
        self.assertEqual(nightly.selection(files, root=self.ROOT), {f: [] for f in files})
        command = nightly.mutation_args("numbers", "0/1")
        self.assertIn("--cargo-arg=--lib", command)
        self.assertFalse([a for a in command if a.startswith("--cargo-arg=--test=")])
        skips = nightly.test_skips("numbers")
        for kept in ("primitives::number::", "primitives::number_oracle::", "script::spend::num_int::"):
            self.assertFalse([s for s in skips if s in kept], kept)
        self.assertIn("wallet::", skips)


class ScoreAtAnOlderCommitAndProbeShardMinutes1183(unittest.TestCase):
    """Run 48208014598, a probe of a diff of 126 BEEF mutants in four shards: three ended in
    21 to 50 minutes, the fourth was cancelled at the hour, and the score step printed no
    score because the measured commit is older than the floors record's split (it holds
    `docs/ratchets.json`, not `docs/ratchets/tree.json`). The score step reads the older
    record, or none, and prints every finished shard's scores beside the cancelled shard's
    name; a probe's shard is sized by its surface's minutes a mutant."""

    def setUp(self):
        self.shard = ProbeOfADiffShard705("test_705_the_package_keeps_the_tool_s_missed_txt")
        self.shard.setUp()
        self.addCleanup(self.shard.doCleanups)
        self.w = self.shard.w
        self.tree = Path(self.w.temp.name) / "commit"
        (self.tree / "docs").mkdir(parents=True)
        self.split = self.tree / "docs" / "ratchets" / "tree.json"

    def score(self, artifact, plan, floors):
        where = Path(self.w.temp.name)
        nightly.write_json(where / "plan.json", plan)
        output = where / "summary.json"
        with patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": ""}), \
                patch("sys.stdout", new=io.StringIO()):
            status = nightly.report(argparse.Namespace(
                input=artifact, output=output, expected_shards=None, floors=floors,
                commit="c" * 40, plan=where / "plan.json", base_record=None,
                record_output=where / "record" / "record.json", lockfile=None, run_id="1"))
        return status, json.loads(output.read_text()), output.with_suffix(".md").read_text()

    def file_plan(self):
        return dict(self.shard.file_plan(), commit="c" * 40,
                    matrix=[{"surface": "wire", "shard": "0/1", "mutants": 4}],
                    probe_mutants={"wire": 4})

    def test_the_score_reads_the_older_record_where_the_split_one_is_not_there(self):
        artifact = self.shard.packaged_file()
        self.assertFalse(self.split.exists())
        older = self.tree / "docs" / "ratchets.json"
        older.write_text(json.dumps({"mutation_floors": {self.w.A: {"percent": 100}}}))
        status, summary, markdown = self.score(artifact, self.file_plan(), self.split)
        self.assertEqual((status, summary["passed"]), (0, True), summary["errors"])
        self.assertEqual({row["file"]: row["floor_percent"] for row in summary["files"]},
                         {self.w.A: 100, self.w.B: 80})
        self.assertIn(f"`mutation_floors`, read from `{older.as_posix()}`, the record this "
                      f"commit holds (older than `{self.split.as_posix()}`)", markdown)
        self.assertNotIn("invalid mutation evidence", markdown)
        # A commit with neither record: no floor is read, the scores print, nothing fails
        # for that reason.
        older.unlink()
        status, summary, markdown = self.score(artifact, self.file_plan(), self.split)
        self.assertEqual((status, summary["passed"], summary["errors"]), (0, True, []))
        self.assertIn(f"floors: not read at this commit (neither `{self.split.as_posix()}` "
                      f"nor `{older.as_posix()}` is at this commit)", markdown)
        self.assertIn(f"| `{self.w.A}` | ", markdown)
        self.assertIn(f"| `{self.w.B}` | ", markdown)
        self.assertTrue(all(row["passed"] is None for row in summary["files"]))
        # A floors path other than the record names itself alone.
        other = self.tree / "x.json"
        self.assertEqual(nightly.floors_at_commit(other),
                         (None, f"`{other.as_posix()}` is not at this commit"))

    def test_a_cancelled_shard_is_named_beside_the_finished_shards_scores(self):
        artifact = self.shard.packaged_diff(plan=dict(self.w.PLAN, b1=("CaughtMutant", None,
                                                                         None)))
        plan = dict(self.shard.diff_plan(), commit="c" * 40,
                    matrix=[{"surface": "wire", "shard": "0/1", "mutants": 4},
                            {"surface": "wire", "shard": "1/2", "mutants": 3}])
        plan["probe_base"] = dict(plan["probe_base"], mutants={"wire": 7})
        status, summary, markdown = self.score(artifact, plan, self.split)
        # Red for the cancelled shard alone, never for the floors the commit lacks.
        self.assertEqual((status, summary["passed"]), (1, False))
        self.assertFalse([e for e in summary["errors"]
                          if "invalid mutation evidence" in e or "ratchets" in e],
                         summary["errors"])
        self.assertIn("Floors: none judged (a probe of a diff judges no floor).", markdown)
        self.assertNotIn("not read at this commit", markdown)
        self.assertIn("- CANCELLED `wire` shard 1/2: it did not finish (no evidence: its job "
                      "was cancelled, timed out or failed before its upload); 3 mutants of it "
                      "have no stage-one verdict, and the probe is red.", markdown)
        self.assertIn("wire 1/2: did not finish (no evidence: its job was cancelled, timed out "
                      "or failed before its upload); 3 mutants of it have no stage-one verdict",
                      summary["errors"])
        rows = {row["file"]: row for row in summary["files"]}
        self.assertEqual(sum(row["caught"] for row in rows.values()), 4)
        self.assertIn(f"| `{self.w.A}` | ", markdown)
        self.assertIn("Caught 4, missed 0, timeout 0, unviable 0.", markdown)


class ProbeShardsByTheSurfaceMinutes(unittest.TestCase):
    """A probe's shard is cut so its stage one ends within half its job by the worst recorded
    stage-one costs (#1183); its confirmations take the time left before its stop."""

    def test_the_heavy_surface_s_range_plans_shards_inside_half_the_job(self):
        files = {"beef": ["src/transaction/beef_stream.rs",
                          "src/transaction/beef_stream/decoder.rs"]}
        matrix = nightly.shard_matrix(files, "probe", None, {}, None, {"beef": 126},
                                      {"beef": 2})
        # #514: each of the two sets' 63 mutants in four shards of their own, one pass each,
        # where seven round-robin shards of 18 ran both sets' passes.
        self.assertEqual([(m["shard"], m["mutants"]) for m in matrix],
                         [(f"{i}/8", 16 if i % 4 < 3 else 15) for i in range(8)])
        bound = nightly.probe_stage_one_bound()
        self.assertEqual(bound, (nightly.PROBE_JOB_TIMEOUT_MINUTES // 2
                                 - nightly.PROBE_SETUP_MINUTES) * 60)
        for entry in matrix:
            self.assertLessEqual(nightly.probe_stage_one_seconds("beef", entry["mutants"], 1),
                                 bound, entry)
            self.assertLessEqual(entry["estimated_minutes"], bound / 60)
        # The six shards of 21 the run planned are each past half the job by the worst
        # recorded stage-one costs.
        self.assertTrue(all(nightly.probe_stage_one_seconds("beef", size, 2) > bound
                            for size in nightly.shard_sizes(126, 6)))

    def test_every_surface_s_shard_holds_what_its_stage_one_fits(self):
        bound = nightly.probe_stage_one_bound()
        for surface in [*nightly.SURFACES, nightly.PROBE_REST]:
            most = max(n for n in range(1, 200)
                       if nightly.probe_stage_one_seconds(surface, n, 1) <= bound)
            self.assertEqual(nightly.probe_count(surface, nightly.uniform_slots(most, 1)), 1)
            self.assertEqual(nightly.probe_count(surface, nightly.uniform_slots(most + 1, 1)), 2)
        # A surface with no record of a cost takes the dearest recorded.
        self.assertEqual(nightly.probe_seconds("script", "survivor"),
                         max(row["survivor"] for row in nightly.PROBE_RECORDED_SECONDS.values()
                             if "survivor" in row))
        self.assertEqual(nightly.probe_seconds("beef", "stage_one"),
                         nightly.PROBE_RECORDED_SECONDS["beef"]["stage_one"])

    def test_a_confirmation_starts_only_where_it_fits_1183(self):
        whole, one = (nightly.probe_seconds("rest", f) for f in ("whole_baseline", "survivor"))
        self.assertTrue(nightly.stage_two_fits(whole + one, "rest", 1))
        self.assertFalse(nightly.stage_two_fits(whole + one - 1, "rest", 1))
        self.assertFalse(nightly.stage_two_fits(whole + 2 * one, "rest", 2, passes=2))
        survivors = [{"name": n} for n in ("a", "b", "c")]
        self.assertEqual(nightly.fitting_survivors(survivors, set(), "rest", whole + 2 * one),
                         (survivors[:2], survivors[2:]))
        # A survivor the tool lists twice is a pass of its own: one more whole baseline.
        self.assertEqual(nightly.fitting_survivors(survivors, {"b"}, "rest", whole + 2 * one),
                         (survivors[:1], survivors[1:]))
        rerun = nightly.probe_rerun_seconds("rest")
        self.assertTrue(nightly.rerun_fits(rerun, "rest"))
        self.assertFalse(nightly.rerun_fits(rerun - 1, "rest"))

    def test_the_runner_bound_keeps_a_share_of_each_surface_and_names_the_rest(self):
        matrix = [{"surface": "numbers", "shard": f"{i}/2", "mutants": 5} for i in range(2)] + [
            {"surface": "rest", "shard": f"{i}/52", "mutants": 2} for i in range(52)]
        names = {"numbers": [f"n{i}" for i in range(10)],
                 "rest": [f"r{i}" for i in range(104)] + [None]}
        # The number surface is a money group: both its shards are kept under either bound,
        # and `rest` takes the hours left.
        for bound, numbers in ((48 * 60, 2), (nightly.PROBE_RUNNER_MINUTES, 2)):
            with self.subTest(bound=bound):
                kept, left = nightly.probe_cut(matrix, names, bound)
                most = bound // nightly.PROBE_JOB_TIMEOUT_MINUTES
                self.assertEqual(len(kept), most)
                self.assertEqual([r["shard"] for r in kept if r["surface"] == "numbers"],
                                 [f"{i}/2" for i in range(numbers)])
                rest = most - numbers
                self.assertEqual(left["rest"]["shards"], [f"{i}/52" for i in range(rest, 52)])
                # The i-th mutant listed is shard i mod 52's; a dropped duplicate (None) is
                # no name.
                self.assertEqual(left["rest"]["names"],
                                 sorted(f"r{i}" for i in range(104) if i % 52 >= rest))
                self.assertEqual(left["rest"]["mutants"], 2 * (52 - rest))
                self.assertEqual(nightly.probe_cut(matrix[:most], names, bound),
                                 (matrix[:most], {}))
        # The default bound is twelve shards of an hour, and the plan's default.
        self.assertEqual(nightly.probe_cut(matrix, names), nightly.probe_cut(matrix, names, 720))
        self.assertEqual(sorted(left), ["rest"])


class AProbeOfAFileEveryTestReachesEndsJudged1639(unittest.TestCase):
    """#1639: run 49318443917 judged none of the 16 mutants of `src/primitives/encoding.rs`.
    Its stage one ran `--lib` and the 303 rows that reach the file a mutant, and the stop
    dropped the verdicts its passes had written. A probe's stage one of a file past
    PROBE_STAGE_ONE_ROWS_MOST rows is `--lib` and the rows that name the file; stage two is the
    shard's whole set, unchanged; and a pass the stop reaches keeps what the tool wrote."""

    FILE = "src/transaction/broadcaster.rs"

    def setUp(self):
        self.diff = ProbeOfADiff705("test_705_a_diff_of_two_files_plans_their_mutants_in_one_shard")
        self.diff.setUp()
        self.addCleanup(self.diff.doCleanups)
        self.fixture, self.repo = self.diff.fixture, self.diff.repo

    def reached_by(self, count):
        """`count` binaries that reach the file by naming its item, none by its path; the
        fixture's `unrelated_tests` names its path. A diff of the file on a branch."""
        for i in range(count):
            (self.repo / f"tests/reach_{i}.rs").write_text(
                "use bsv_rs::transaction::broadcaster::sent;\n#[test] fn t() { sent(); }\n")
            (self.repo / f"tests/rows/reach_{i}.md").write_text(
                f"| `reach_{i}.rs` | 1 | default | the broadcaster's answer |\n")
        self.fixture.git("add", "-A")
        self.fixture.git("commit", "-q", "-m", "the rows")
        self.fixture.git("checkout", "-q", "-b", "change")
        self.diff.edit(self.FILE, "pub fn sent() -> bool { true }\n")
        self.fixture.git("commit", "-q", "-am", "the pull request")
        return self.diff.plan("beta")

    def test_a_file_past_the_bound_runs_lib_and_its_own_rows_and_stage_two_the_whole_set_1639(self):
        planned = self.reached_by(302)
        whole = sorted(["transaction_tests", "unrelated_tests", *(f"reach_{i}" for i in range(302))])
        # Stage one: `--lib` and the one row naming the file; 303 rows reach it.
        self.assertEqual(planned["stage_one"][self.FILE], ["unrelated_tests"])
        self.assertEqual(planned["stage_one_capped"],
                         {self.FILE: {"reaching": 303, "stage_one": 1}})
        # Stage two: the shard's whole set, every row that reaches the file.
        self.assertEqual(planned["surface_tests"]["rest"], whole)
        self.assertEqual(planned["selection"][self.FILE], whole)
        self.assertIn("A probed file past 21 reaching rows runs --lib and the rows that name it "
                      "in stage one (where none does, those writing its names most often, "
                      "#1780), 21 of them at most, every survivor on the whole set "
                      f"(#1639): `{self.FILE}` 303 to 1.", self.diff.printed.getvalue())

    def test_a_file_under_the_bound_is_planned_as_before_1639(self):
        planned = self.reached_by(4)
        self.assertEqual(planned["stage_one"][self.FILE],
                         ["reach_0", "reach_1", "reach_2", "reach_3", "unrelated_tests"])
        self.assertNotIn("stage_one_capped", planned)
        [row] = planned["matrix"]
        self.assertEqual(row["estimated_minutes"],
                         math.ceil(nightly.probe_stage_one_seconds("rest", 1, 1) / 60))

    def test_the_bound_is_the_largest_stage_one_the_recorded_costs_measured_1639(self):
        self.assertEqual(nightly.PROBE_STAGE_ONE_ROWS_MOST, 21)
        tree = SimpleNamespace(rows={"own": "| `own.rs` | 1 | default | `src/x/y.rs` |"})
        at_most = {"src/x/y.rs": [f"r{i}" for i in range(21)]}
        self.assertEqual(nightly.capped_stage_one(at_most, tree, {"src/x/y.rs"}), (at_most, {}))
        past = {"src/x/y.rs": ["own", *(f"r{i}" for i in range(21))]}
        self.assertEqual(nightly.capped_stage_one(past, tree, {"src/x/y.rs"}),
                         ({"src/x/y.rs": ["own"]},
                          {"src/x/y.rs": {"reaching": 22, "stage_one": 1}}))
        # A file the probe does not measure keeps its set: only a probed file's is capped.
        self.assertEqual(nightly.capped_stage_one(past, tree, set()), (past, {}))

    def test_a_capped_stage_one_holds_the_bound_s_count_of_its_own_rows_at_most_1639(self):
        # 26 rows that all name the file: the capped stage one keeps 21, the first by name,
        # whatever order the set comes in, so the charge's regime holds for every file.
        names = [f"n{i:02}" for i in range(26)]
        tree = SimpleNamespace(rows={n: "| `x.rs` | 1 | default | `src/x/y.rs` |" for n in names})
        want = ({"src/x/y.rs": names[:21]}, {"src/x/y.rs": {"reaching": 26, "stage_one": 21}})
        for given in (names, names[::-1], names[13:] + names[:13]):
            self.assertEqual(nightly.capped_stage_one({"src/x/y.rs": given}, tree,
                                                      {"src/x/y.rs"}), want)
        # 21 own rows among 22 reaching: every own row kept, in the set's order.
        tree.rows["other"] = "| `other.rs` | 1 | default | another file |"
        self.assertEqual(nightly.capped_stage_one({"src/x/y.rs": [*names[:21], "other"]}, tree,
                                                  {"src/x/y.rs"}),
                         ({"src/x/y.rs": names[:21]},
                          {"src/x/y.rs": {"reaching": 22, "stage_one": 21}}))

    def test_a_planned_file_whose_rows_all_name_it_keeps_21_of_them_1639(self):
        # The plan itself: 25 binaries whose rows name the file by its path, and the
        # fixture's own. Stage one keeps the first 21 by name; stage two is every one.
        for i in range(25):
            (self.repo / f"tests/named_{i:02}.rs").write_text(
                "use bsv_rs::transaction::broadcaster::sent;\n#[test] fn t() { sent(); }\n")
            (self.repo / f"tests/rows/named_{i:02}.md").write_text(
                f"| `named_{i:02}.rs` | 1 | default | `{self.FILE}` |\n")
        planned = self.reached_by(0)
        own = sorted([*(f"named_{i:02}" for i in range(25)), "unrelated_tests"])
        self.assertEqual(planned["stage_one"][self.FILE], own[:21])
        self.assertEqual(planned["stage_one_capped"],
                         {self.FILE: {"reaching": 26, "stage_one": 21}})
        self.assertEqual(planned["selection"][self.FILE], sorted([*own, "transaction_tests"]))
        self.assertTrue(all(len(rows) <= nightly.PROBE_STAGE_ONE_ROWS_MOST
                            for file, rows in planned["stage_one"].items()
                            if file in planned["stage_one_capped"]))
        self.assertIn(f"21 of them at most, every survivor on the whole set (#1639): "
                      f"`{self.FILE}` 26 to 21.", self.diff.printed.getvalue())

    def test_a_surface_holding_a_capped_file_is_charged_as_a_capped_stage_one_1639(self):
        rest = nightly.PROBE_UNRECORDED_SECONDS
        self.assertEqual(nightly.probe_stage_one_seconds("beef", 8, 1, True),
                         nightly.PROBE_LISTING_SECONDS + rest["baseline"] + 8 * rest["stage_one"]
                         + 1 * (rest["timeout"] - rest["stage_one"]))
        # A surface without a capped file is charged as before.
        self.assertEqual(nightly.probe_stage_one_seconds("beef", 8, 1),
                         nightly.probe_stage_one_seconds("beef", 8, 1, False))
        files = {"beef": ["src/transaction/beef.rs"]}
        plain = nightly.shard_matrix(files, "probe", None, {}, None, {"beef": 40})
        capped = nightly.shard_matrix(files, "probe", None, {}, None, {"beef": 40},
                                      probe_capped={"beef"})
        self.assertLess(len(plain), len(capped))
        bound = nightly.probe_stage_one_bound() / 60
        self.assertTrue(all(row["estimated_minutes"] <= bound for row in capped), capped)

    def test_the_measured_case_s_16_mutants_fit_the_stop_1639(self):
        # #1639's 16 mutants, one file, one stage-one set, each charged its stage one inside
        # the bound: 2 shards of 8 by `rest`'s figures of 2026-12-09, 6 of at most 3 by those
        # of #1763's probes (#514: 300 s a mutant, 355 a baseline).
        matrix = nightly.shard_matrix({"rest": ["src/primitives/encoding.rs"]}, "probe", None,
                                      {}, None, {"rest": 16},
                                      probe_listing={"rest": nightly.uniform_slots(16, 1)},
                                      probe_capped={"rest"})
        self.assertEqual([(r["shard"], r["mutants"], r["estimated_minutes"]) for r in matrix],
                         [(f"{i}/6", 3 if i < 4 else 2, 23 if i < 4 else 18) for i in range(6)])
        self.assertLessEqual(23 * 60, nightly.probe_stage_one_bound())


class AStageOneNoRowNamesKeepsTheRowsWritingItsNames1780(unittest.TestCase):
    """#1780: run 50593690890 left two mutants not confirmed that `beef_stream_memory_bound_91`
    kills. The cap cut the 49 rows reaching `src/transaction/beef_stream/verdict.rs` to none,
    as no row names it, and `src/transaction/beef_stream/stream_error.rs`, `impl` blocks for a
    type declared elsewhere, reached no row at all. A probe's capped file that no row names
    keeps the PROBE_STAGE_ONE_ROWS_MOST rows writing its names most often, the same on every
    run of one tree; a probed file no row reaches by its own items keeps the rows naming a type
    it implements; the nightly's sets are unchanged."""

    FILE = "src/x/y.rs"

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / "src/x").mkdir(parents=True)
        (self.root / self.FILE).write_text(
            "pub fn sent() {}\nimpl fmt::Display for super::Thing {}\n")

    def tree(self, counts, named=()):
        """Rows `r00`... whose sources write the file's names as often as `counts` says, none
        naming the file by its path but those of `named`."""
        rows = {f"r{i:02}": "| `r.rs` | 1 | default | another file |" for i in range(len(counts))}
        rows.update({b: f"| `{b}.rs` | 1 | default | `{self.FILE}` |" for b in named})
        # Each row writes `sent` once and `Thing` (an `impl` type) n more times, so every row
        # ties without the `impl` names; the rows of `i % 8 == 0` write `sentinel` and
        # `Things` too, which a count of substrings would lift into the 21.
        texts = {f"r{i:02}": "use bsv_rs::x::{sent, Thing};\n" + "Thing;\n" * n
                 + ("sentinel(); Things;\n" * 9 if i % 8 == 0 else "")
                 for i, n in enumerate(counts)}
        return SimpleNamespace(rows=rows, texts=texts)

    def cap(self, rows, tree):
        return nightly.capped_stage_one({self.FILE: rows}, tree, {self.FILE}, self.root)

    def test_a_capped_file_no_row_names_keeps_the_bound_s_count_writing_its_names_most_1780(self):
        # 30 rows reach the file, none names it: the 21 writing `sent` and `Thing` most often,
        # the ties at the cut by name, listed by name.
        counts = [i % 8 for i in range(30)]
        tree = self.tree(counts)
        rows = sorted(tree.rows)
        ranked = sorted(rows, key=lambda b: (-counts[int(b[1:])], b))
        want = ({self.FILE: sorted(ranked[:21])},
                {self.FILE: {"reaching": 30, "stage_one": 21}})
        kept = self.cap(rows, tree)
        self.assertEqual(kept, want)
        self.assertTrue(kept[0][self.FILE])
        self.assertLessEqual(len(kept[0][self.FILE]), nightly.PROBE_STAGE_ONE_ROWS_MOST)
        # The rows writing them most are in it; the cut falls inside a tie (four rows of
        # count 2: `r02`, `r10` and `r18` kept, `r26` not), settled by name.
        self.assertIn("r07", kept[0][self.FILE])
        self.assertEqual([b for b in ("r02", "r10", "r18", "r26") if b in kept[0][self.FILE]],
                         ["r02", "r10", "r18"])

    def test_the_set_is_the_same_on_every_run_of_one_tree_1780(self):
        tree = self.tree([i % 8 for i in range(30)])
        rows = sorted(tree.rows)
        once = self.cap(rows, tree)
        for given in (rows, rows[::-1], rows[17:] + rows[:17], rows[1::2] + rows[::2]):
            self.assertEqual(self.cap(given, tree), once)

    def test_a_capped_file_a_row_names_and_an_uncapped_file_are_unchanged_1780(self):
        # A row naming the file: stage one is it alone, however often the others write its names.
        tree = self.tree([9] * 30, named=["own"])
        self.assertEqual(self.cap(["own", *(f"r{i:02}" for i in range(29))], tree),
                         ({self.FILE: ["own"]}, {self.FILE: {"reaching": 30, "stage_one": 1}}))
        # 21 rows, none naming it: under the bound, kept whole.
        tree = self.tree([0] * 21)
        self.assertEqual(self.cap(sorted(tree.rows), tree),
                         ({self.FILE: sorted(tree.rows)}, {}))

    def test_a_probed_file_of_impl_blocks_keeps_the_rows_naming_its_type_the_nightly_not_1780(self):
        # A measured file of `impl` blocks alone, for a type `src/transaction/beef.rs` holds:
        # no row names it and no test names an item of its own, but `transaction_tests` names
        # `Beef`. A probe's stage one keeps it; the nightly's complete and incremental runs
        # keep their sets, `--lib` alone for this file.
        fixture = ReachRuleFixture("test_the_plan_diffs_from_the_complete_run_and_sizes_the_night")
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        file = "src/transaction/beef_display.rs"
        fixture.land(file, "use super::Beef;\n\nimpl std::fmt::Display for Beef {\n"
                           "    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result "
                           "{ Ok(()) }\n}\n")
        self.assertEqual(nightly.own_items(file, fixture.repo, impls=True)
                         - nightly.own_items(file, fixture.repo), {"Beef"})
        probed = fixture.plan(probe=file)
        self.assertEqual(probed["stage_one"][file], ["transaction_tests"])
        self.assertEqual(fixture.plan()["stage_one"][file], [])
        self.assertEqual(fixture.plan(record=False)["stage_one"][file], [])

    def test_a_probed_rest_file_of_impl_blocks_keeps_the_rows_naming_its_type_1780(self):
        # Two files of the probe's `rest` holding `impl` blocks alone for `Beef`: one of the
        # `transaction` module, whose stage one was `--lib` alone, and one at the crate's
        # root, whose set is the binaries naming it and which was refused (#1187). A probe's
        # stage one of each keeps `transaction_tests`, the binary naming `Beef`, and the pin
        # step lets the diff through.
        probe = ProbeReachesEveryFile1187("test_a_changed_file_outside_the_six_surfaces_is_probed_1187")
        probe.setUp()
        self.addCleanup(probe.doCleanups)
        nested, top = "src/transaction/broadcaster_display.rs", "src/beef_display.rs"
        for file in (nested, top):
            (probe.repo / file).write_text("use crate::transaction::Beef;\n\nimpl Beef {}\n")
        probe.fixture.git("add", "-A")
        probe.fixture.git("commit", "-q", "-m", "two files of impl blocks")
        probe.commit(*((file, "impl std::fmt::Display for Beef {}\n") for file in (nested, top)))
        skip, _ = probe.pin_step()
        self.assertEqual(skip, "skip=false\n")
        planned = probe.diff.plan("beta")
        self.assertEqual(planned["files"], {"rest": [top, nested]})
        self.assertEqual(planned["stage_one"][nested], ["transaction_tests"])
        self.assertEqual(planned["stage_one"][top], ["transaction_tests"])
        self.assertEqual(planned["selection"][top], ["transaction_tests"])


class AStoppedPassKeepsItsVerdicts1639(unittest.TestCase):
    """#1639: the tool writes `outcomes.json` after each mutant it finishes; a probe's pass the
    stop reaches keeps those verdicts, the mutants without one stay NOT JUDGED, and the probe
    stays red."""

    def setUp(self):
        self.shard = ProbeOfADiffShard705("test_705_the_package_keeps_the_tool_s_missed_txt")
        self.shard.setUp()
        self.addCleanup(self.shard.doCleanups)
        self.w = self.shard.w
        # Eight mutants of one file, one stage-one pass: a1 to a8.
        self.w.PLAN = {f"a{i}": ("CaughtMutant", None, None) for i in range(1, 9)}
        self.w.PLAN["a2"] = ("MissedMutant", "CaughtMutant", None)
        self.w.PLAN["a4"] = ("MissedMutant", "MissedMutant", None)
        self.w.mutants = {key: {"file": self.w.A, "name": f"{self.w.A}:{key[1]}:5: replace f with {key}",
                                "span": {"start": {"line": int(key[1]), "column": 5}},
                                "genre": "FnValue", "replacement": "1",
                                "function": {"function_name": "f"}} for key in self.w.PLAN}
        self.w.key = {m["name"]: k for k, m in self.w.mutants.items()}
        Path(self.w.A).write_text("".join(f"fn f{i}() -> usize {{ 0 }}\n" for i in range(1, 9)))

    def plan(self):
        planned = self.shard.diff_plan()
        planned["files"] = {"wire": [self.w.A]}
        planned["stage_one"] = {self.w.A: ["t_a"]}
        return planned

    def report(self):
        artifact = Path(self.w.temp.name) / "artifact"
        nightly.package(argparse.Namespace(run=Path(self.w.temp.name) / "run", output=artifact))
        return self.shard.report(artifact)

    def name(self, key):
        return self.w.mutants[key]["name"]

    def test_a_stopped_stage_one_pass_counts_what_it_wrote_and_the_rest_is_not_judged_1639(self):
        status, calls, metadata = self.w.run_night(night_plan=self.plan(), deadline=50,
                                                   bound_at=1, written=5)
        self.assertEqual(status, nightly.INCOMPLETE_BY_TIME)
        [stopped] = metadata["stages"]
        self.assertEqual((stopped["stage"], stopped["stopped"], stopped["exit_code"]),
                         (1, True, None))
        self.assertEqual(metadata["not_judged"], sorted(self.name(k) for k in ("a6", "a7", "a8")))
        status, summary, markdown = self.report()
        self.assertEqual((status, summary["passed"]), (1, False))
        # Five verdicts: a1, a3 and a5 caught; a2 and a4 survivors the stop left without
        # their stage two, each named NOT CONFIRMED, never MISSED.
        self.assertIn("Judged at stage one 5; missed (confirmed) 0; not confirmed 2; timeouts "
                      "not re-run 0; not judged 3.", markdown)
        self.assertIn("Caught 3, missed 0, timeout 0, unviable 0.", markdown)
        self.assertEqual(summary["survivors"], [])
        self.assertEqual([(r["why"], r["not_judged_count"]) for r in summary["unfinished"]],
                         [(nightly.DEADLINE_WHY, 3)])
        for key in ("a6", "a7", "a8"):
            self.assertIn(f"  - `{self.name(key)}`", markdown)
        # The stopped pass is no fault of its own: the errors are the stop's and what it left.
        self.assertEqual(summary["errors"], [
            "('wire', '0/1'): incomplete by time: the shard reached its 50-minute deadline in "
            "stage 1 pass 0; a probe's plan needs more shards of wire (`probe_count` by "
            "PROBE_RECORDED_SECONDS)",
            "wire: incomplete or inconsistent shards [(0, 1)]",
            "wire 0/1: did not finish (it reached its deadline); 3 mutants of it named below "
            "have no stage-one verdict",
            "2 mutants SURVIVED STAGE ONE, NOT CONFIRMED"])

    def test_a_stop_before_any_outcome_judges_none_and_is_red_1639(self):
        status, _, metadata = self.w.run_night(night_plan=self.plan(), deadline=50, bound_at=1,
                                               written=0)
        self.assertEqual(status, nightly.INCOMPLETE_BY_TIME)
        self.assertEqual(len(metadata["not_judged"]), 8)
        status, summary, markdown = self.report()
        self.assertEqual(status, 1)
        self.assertIn("Judged at stage one 0;", markdown)
        self.assertIn("not judged 8.", markdown)

    def test_a_stopped_stage_two_pass_keeps_what_it_confirmed_1639(self):
        # Stage two on a2 and a4 stopped after a2: a2 caught by the whole set, a4 not confirmed.
        status, calls, metadata = self.w.run_night(night_plan=self.plan(), deadline=50,
                                                   bound_at=2, written=1)
        two = [s for s in metadata["stages"] if s["stage"] == 2]
        self.assertEqual([s.get("stopped") for s in two], [True])
        self.assertEqual(metadata["not_confirmed"], [self.name("a4")])
        status, summary, markdown = self.report()
        self.assertEqual(status, 1)
        self.assertIn("Caught 7, missed 0, timeout 0, unviable 0.", markdown)
        self.assertIn("not confirmed 1;", markdown)
        self.assertEqual([k["stage"] for k in summary["stage_kills"]
                          if k["mutant"] == self.name("a2")], ["two"])

    def test_a_survivor_of_stage_one_the_whole_set_catches_is_caught_1639(self):
        self.w.run_night(night_plan=self.plan())
        status, summary, markdown = self.report()
        result = nightly.collect(Path(self.w.temp.name) / "artifact", None, {},
                                 floors_judged=False)
        kills = {self.w.key[k["mutant"]]: k["stage"] for k in result["stage_kills"]}
        self.assertEqual(kills["a2"], "two")
        # The survivor the whole set also leaves alive is MISSED.
        self.assertEqual([(self.w.key[r["mutant"]], r["stage"]) for r in result["survivors"]],
                         [("a4", "two")])
        self.assertEqual(status, 1)

    def cut_stage_one(self, cut):
        """A stage-one pass stopped with five outcomes written and its file left `cut`: no
        verdict is read from it, by the shard or by the score, and its file is not kept."""
        status, _, metadata = self.w.run_night(night_plan=self.plan(), deadline=50, bound_at=1,
                                               written=5, cut=cut)
        self.assertEqual(status, nightly.INCOMPLETE_BY_TIME)
        [stopped] = metadata["stages"]
        self.assertEqual((stopped["stopped"], stopped["caught_by"]), (True, {}))
        self.assertEqual(metadata["not_judged"], sorted(self.name(f"a{i}") for i in range(1, 9)))
        status, summary, markdown = self.report()
        self.assertEqual((status, summary["passed"]), (1, False))
        self.assertIn("Judged at stage one 0; missed (confirmed) 0; not confirmed 0; timeouts "
                      "not re-run 0; not judged 8.", markdown)
        self.assertIn("Caught 0, missed 0, timeout 0, unviable 0.", markdown)
        self.assertEqual(summary["survivors"], [])
        kept = Path(self.w.temp.name) / "artifact" / "run" / "stage" / "1" / "0"
        self.assertTrue((kept / "lines.diff").exists())
        self.assertFalse((kept / "outcomes.json").exists())

    def test_a_file_the_stop_cut_in_its_writing_holds_no_verdict_1639(self):
        self.cut_stage_one("torn")

    def test_an_empty_file_at_the_stop_holds_no_verdict_1639(self):
        self.cut_stage_one("empty")

    def test_a_missing_file_at_the_stop_holds_no_verdict_1639(self):
        self.cut_stage_one("missing")

    def test_a_stage_two_file_the_stop_cut_confirms_nothing_1639(self):
        # Stage two on a2 and a4, stopped after a2 with its file torn: neither is confirmed,
        # neither caught nor missed by the whole set.
        status, _, metadata = self.w.run_night(night_plan=self.plan(), deadline=50, bound_at=2,
                                               written=1, cut="torn")
        self.assertEqual(metadata["not_confirmed"], sorted([self.name("a2"), self.name("a4")]))
        status, summary, markdown = self.report()
        self.assertEqual(status, 1)
        self.assertIn("Caught 6, missed 0, timeout 0, unviable 0.", markdown)
        self.assertIn("missed (confirmed) 0; not confirmed 2;", markdown)
        self.assertEqual(summary["survivors"], [])
        self.assertEqual([k for k in summary["stage_kills"] if k["stage"] == "two"], [])

    def test_a_file_of_another_shape_holds_no_verdict_1639(self):
        # What a stopped pass's file must be to be read: one object, its `outcomes` a list,
        # each entry the baseline's or a named mutant's with a summary. Anything else is no
        # verdict and no crash, in the shard's reading and in the score's, and never an empty
        # pass: the shard's reading is `Unread` and the score's an error naming pass and file.
        out = Path(self.w.temp.name) / "stage" / "1" / "0"
        out.mkdir(parents=True)
        path = out / "outcomes.json"
        good = {"scenario": {"Mutant": {"name": "m"}}, "summary": "CaughtMutant"}
        stage = {"stage": 1, "index": 0, "mutants": ["m"], "exit_code": None, "stopped": True}
        whole = {"cargo_mutants_version": "27.1.0", "outcomes": [good]}
        path.write_text(json.dumps(whole))
        self.assertEqual(nightly.pass_record(path, "a pass"), whole)
        self.assertEqual(nightly.stage_entries(out, {"m"}, True), {"m": good})
        self.assertEqual(nightly.stage_outcome(out.parents[2], stage, "x", [], True), {"m": good})
        for text in ("", "null", "[]", "3", '{"outcomes": 3}', '{"outcomes": [3]}', '{}',
                     json.dumps({"outcomes": [good, {"summary": "CaughtMutant"}]}),
                     json.dumps({"outcomes": [good, {"scenario": {"Mutant": {}},
                                                     "summary": "CaughtMutant"}]}),
                     json.dumps({"outcomes": [good, {"scenario": {"Mutant": {"name": "n"}}}]}),
                     json.dumps(whole)[:-9], "\xff"):
            with self.subTest(text=text):
                path.write_bytes(text.encode("latin-1"))
                unread = nightly.pass_record(path, "a pass")
                self.assertIsInstance(unread, nightly.Unread)
                self.assertFalse(unread)
                self.assertEqual((unread.where, unread.path), ("a pass", path))
                for record in (stage, {**stage, "stopped": False, "exit_code": 0}):
                    self.assertIsInstance(
                        nightly.stage_entries(out, {"m"}, record["stopped"]), nightly.Unread)
                    errors = []
                    self.assertIsNone(
                        nightly.stage_outcome(out.parents[2], record, "x", errors, True))
                    self.assertEqual(errors, [
                        "x: stage 1 pass 0: its outcomes.json does not read whole: the pass "
                        "gives no verdict, and no mutant of it is read as judged"])

    def test_a_kept_file_that_lost_entries_after_the_stop_is_red_never_a_guess_1639(self):
        # The shard read five verdicts at the stop; the file the score is handed holds fewer
        # (two entries gone), or is torn. The score counts no verdict it cannot read and
        # calls none of the lost mutants caught or missed: the probe is red.
        self.w.run_night(night_plan=self.plan(), deadline=50, bound_at=1, written=5)
        artifact = Path(self.w.temp.name) / "artifact"
        nightly.package(argparse.Namespace(run=Path(self.w.temp.name) / "run", output=artifact))
        kept = artifact / "run" / "stage" / "1" / "0" / "outcomes.json"
        whole = json.loads(kept.read_text())
        fewer = {**whole, "outcomes": whole["outcomes"][:-2]}
        for text, judged in ((json.dumps(fewer), 3), (kept.read_text()[:200], 0)):
            with self.subTest(judged=judged):
                kept.write_text(text)
                status, summary, markdown = self.shard.report(artifact)
                self.assertEqual((status, summary["passed"]), (1, False))
                self.assertIn(f"Judged at stage one {judged};", markdown)
                self.assertIn("missed (confirmed) 0;", markdown)
                if not judged:
                    # The torn file gives no verdict: all eight are not judged, by name.
                    self.assertIn("not judged 8.", markdown)
                    self.assertEqual([len(r["not_judged"]) for r in summary["unfinished"]], [8])
                self.assertEqual(summary["survivors"], [])
                self.assertLessEqual(
                    {k["mutant"] for k in summary["stage_kills"]},
                    {self.name(k) for k in ("a1", "a3")} if judged else set())

    def short_at_the_score(self, written, dropped):
        """A stage-one pass its shard's stop reached with `written` outcomes in its file; the
        file the score is handed reads whole and holds no entry for `dropped`. The score's
        totals and its rows of unfinished shards."""
        shutil.rmtree(Path(self.w.temp.name) / "run", ignore_errors=True)
        shutil.rmtree(Path(self.w.temp.name) / "artifact", ignore_errors=True)
        _, _, metadata = self.w.run_night(night_plan=self.plan(), deadline=50, bound_at=1,
                                          written=written)
        artifact = Path(self.w.temp.name) / "artifact"
        nightly.package(argparse.Namespace(run=Path(self.w.temp.name) / "run", output=artifact))
        kept = artifact / "run" / "stage" / "1" / "0" / "outcomes.json"
        whole = json.loads(kept.read_text())
        gone = {self.name(key) for key in dropped}
        nightly.write_json(kept, {**whole, "outcomes": [
            e for e in whole["outcomes"]
            if e["scenario"] == "Baseline" or e["scenario"]["Mutant"]["name"] not in gone]})
        status, summary, markdown = self.shard.report(artifact)
        self.assertEqual((status, summary["passed"]), (1, False))
        return metadata, summary, markdown

    def test_a_stopped_pass_s_kept_file_that_reads_whole_and_is_short_names_every_mutant_1639(self):
        # The file reads whole, so no line says it does not; the list the pass was given is
        # the authority, never the file's own length. Five of eight written and the two
        # survivors' entries gone: three judged, and five not judged by name, the stop's
        # three and the two that lost their entries.
        metadata, summary, markdown = self.short_at_the_score(5, ("a2", "a4"))
        self.assertEqual(metadata["not_judged"], sorted(self.name(k) for k in ("a6", "a7", "a8")))
        self.assertEqual(summary["probe_totals"], {"stage_one": 3, "missed": 0, "not_confirmed": 0,
                                                   "not_rerun": 0, "not_judged": 5})
        self.assertEqual(summary["unfinished"], [{
            "surface": "wire", "shard": "0/1", "mutants": 4,
            "why": f"{nightly.DEADLINE_WHY}; and {nightly.NO_ENTRY_WHY}", "not_judged_count": 5,
            "not_judged": sorted(self.name(k) for k in ("a2", "a4", "a6", "a7", "a8"))}])
        self.assertIn("wire 0/1: did not finish (it reached its deadline; and a stage-one pass "
                      "of it holds no entry for a mutant it was given: its outcomes.json is "
                      "missing, does not read whole, or is short); 5 mutants of it named below "
                      "have no stage-one verdict", summary["errors"])
        self.assertEqual([e for e in summary["errors"] if "outcomes.json" in e
                          and "did not finish" not in e], [])
        # All eight written, the stop after the last: the shard's own list is empty. Five
        # entries gone: five not judged by name, and no line says every mutant has its verdict.
        metadata, summary, markdown = self.short_at_the_score(8, ("a1", "a3", "a5", "a7", "a8"))
        self.assertEqual(metadata["not_judged"], [])
        self.assertEqual(summary["probe_totals"], {"stage_one": 3, "missed": 0, "not_confirmed": 2,
                                                   "not_rerun": 0, "not_judged": 5})
        self.assertEqual(summary["unfinished"], [{
            "surface": "wire", "shard": "0/1", "mutants": 4,
            "why": f"{nightly.DEADLINE_WHY}; and {nightly.NO_ENTRY_WHY}", "not_judged_count": 5,
            "not_judged": sorted(self.name(k) for k in ("a1", "a3", "a5", "a7", "a8"))}])
        self.assertNotIn("every mutant of it has its stage-one verdict",
                         markdown + " ".join(summary["errors"]))
        for key in ("a1", "a3", "a5", "a7", "a8"):
            self.assertIn(f"  - `{self.name(key)}`", markdown)
        # The same eight written and none gone: nothing is added to the stop's own row.
        metadata, summary, markdown = self.short_at_the_score(8, ())
        self.assertEqual([(r["why"], r["not_judged_count"], r["not_judged"])
                          for r in summary["unfinished"]], [(nightly.DEADLINE_WHY, 0, [])])
        self.assertEqual(summary["probe_totals"]["stage_one"], 8)

    def test_a_stop_inside_a_pass_s_baseline_leaves_no_file_and_no_verdict_1639(self):
        # The tool writes a pass's first `outcomes.json` when its unmutated baseline ends, so
        # a pass the stop reaches inside its baseline leaves no file. It is read as any pass
        # whose file is missing: the shard says the pass and the file and fails, each mutant
        # of the pass is named, and the score is red with every one counted.
        every = sorted(self.name(f"a{i}") for i in range(1, 9))
        for stage in (1, 2):
            with self.subTest(stage=stage):
                shutil.rmtree(Path(self.w.temp.name) / "run", ignore_errors=True)
                shutil.rmtree(Path(self.w.temp.name) / "artifact", ignore_errors=True)
                status, _, metadata = self.w.run_night(night_plan=self.plan(), deadline=50,
                                                       bound_at=stage)
                self.assertFalse((Path(self.w.temp.name) / "run" / "stage" / str(stage) / "0"
                                  / "mutants.out" / "outcomes.json").exists())
                self.assertNotIn(status, (0, 2, 3))
                self.assertIn(f"::error::stage {stage} pass 0: its outcomes.json is missing",
                              self.w.printed)
                status, summary, markdown = self.report()
                self.assertEqual((status, summary["passed"]), (1, False))
                self.assertIn(f"('wire', '0/1'): stage {stage} pass 0: its outcomes.json is "
                              "missing: the pass gives no verdict, and no mutant of it is read "
                              "as judged", summary["errors"])
                if stage == 1:
                    self.assertEqual(metadata["not_judged"], every)
                    self.assertEqual(summary["probe_totals"], {
                        "stage_one": 0, "missed": 0, "not_confirmed": 0, "not_rerun": 0,
                        "not_judged": 8})
                    self.assertEqual([r["not_judged"] for r in summary["unfinished"]], [every])
                else:
                    survivors = sorted([self.name("a2"), self.name("a4")])
                    self.assertEqual(metadata["not_confirmed"], survivors)
                    self.assertEqual(summary["probe_totals"], {
                        "stage_one": 8, "missed": 0, "not_confirmed": 2, "not_rerun": 0,
                        "not_judged": 0})
                    self.assertEqual([r["mutant"] for r in summary["not_confirmed"]], survivors)

    def test_a_stopped_shard_s_kept_file_the_score_cannot_read_is_not_judged_by_name_1639(self):
        # The record a stopped shard writes: incomplete by time, its own `not_judged` the
        # three the stop left. It read five verdicts; the file the score is handed cannot be
        # read, so all eight are not judged, each by name, the totals hold all eight, and
        # both reasons are said: the deadline, and the pass that gave no verdict.
        self.w.run_night(night_plan=self.plan(), deadline=50, bound_at=1, written=5)
        artifact = Path(self.w.temp.name) / "artifact"
        nightly.package(argparse.Namespace(run=Path(self.w.temp.name) / "run", output=artifact))
        kept = artifact / "run" / "stage" / "1" / "0" / "outcomes.json"
        every = sorted(self.name(f"a{i}") for i in range(1, 9))
        for kind, text in self.UNREADABLE.items():
            with self.subTest(kind=kind):
                kept.write_text("{}")
                self.spoil(kept, text)
                status, summary, markdown = self.shard.report(artifact)
                self.assertEqual((status, summary["passed"]), (1, False))
                self.assertIn("Judged at stage one 0; missed (confirmed) 0; not confirmed 0; "
                              "timeouts not re-run 0; not judged 8.", markdown)
                self.assertEqual(
                    [(r["why"], r["not_judged"]) for r in summary["unfinished"]],
                    [(f"{nightly.DEADLINE_WHY}; and {nightly.NO_ENTRY_WHY}", every)])
                self.assertIn("('wire', '0/1'): stage 1 pass 0: its outcomes.json "
                              + ("is missing" if text is None else "does not read whole")
                              + ": the pass gives no verdict, and no mutant of it is read as "
                              "judged", summary["errors"])

    def unreadable_at_the_stop(self, stage):
        """A probe's pass of `stage` its shard's deadline stopped, the file the stop left one
        that cannot be read: the shard's job fails, the pass and the file are named in its
        log, and each mutant of the pass is named (not judged, not confirmed)."""
        for kind, text in self.UNREADABLE.items():
            with self.subTest(kind=kind, stage=stage):
                shutil.rmtree(Path(self.w.temp.name) / "run", ignore_errors=True)
                status, _, metadata = self.w.run_night(
                    night_plan=self.plan(), deadline=50, bound_at=stage, written=1,
                    cut="missing" if text is None else ("text", text))
                self.assertNotIn(status, (0, 2, 3))
                self.assertIn(f"::error::stage {stage} pass 0: its outcomes.json "
                              + ("is missing" if text is None else "does not read whole"),
                              self.w.printed)
                if stage == 1:
                    self.assertEqual(status, nightly.INCOMPLETE_BY_TIME)
                    self.assertEqual(metadata["not_judged"],
                                     sorted(self.name(f"a{i}") for i in range(1, 9)))
                else:
                    self.assertEqual(metadata["not_confirmed"],
                                     sorted([self.name("a2"), self.name("a4")]))
                    self.assertNotIn(metadata["exit_code"], (0, 2, 3))

    def test_a_probe_s_shard_fails_on_a_stopped_stage_one_file_it_cannot_read_1639(self):
        self.unreadable_at_the_stop(1)

    def test_a_probe_s_shard_fails_on_a_stopped_stage_two_file_it_cannot_read_1639(self):
        self.unreadable_at_the_stop(2)

    def test_a_failed_baseline_s_file_that_cannot_be_read_names_no_test_and_says_so_1639(self):
        out = Path(self.w.temp.name) / "stage" / "2" / "0" / "mutants.out"
        out.mkdir(parents=True)
        for kind, text in self.UNREADABLE.items():
            with self.subTest(kind=kind):
                (out / "outcomes.json").write_text("{}")
                self.spoil(out / "outcomes.json", text)
                with patch("sys.stdout", new=io.StringIO()) as printed:
                    self.assertEqual(nightly.baseline_failures(out),
                                     {"tests": [], "binary": None})
                self.assertEqual(
                    printed.getvalue(), "stage 2 pass 0: its outcomes.json "
                    + ("is missing" if text is None else "does not read whole")
                    + ": no test its baseline failed is named\n")

    def test_the_package_says_the_stopped_file_it_leaves_and_keeps_an_ended_one_1639(self):
        # A stopped pass's file that cannot be read is left behind, the pass and the file
        # said; an ended pass's is kept as it is, for the score to refuse by name.
        self.w.run_night(night_plan=self.plan())
        run = Path(self.w.temp.name) / "run"
        source = run / "stage" / "1" / "0" / "mutants.out" / "outcomes.json"
        record = json.loads((run / "run.json").read_text())
        for stopped in (True, False):
            for held in record["stages"]:
                if held["stage"] == 1 and stopped:
                    held.update(stopped=True, exit_code=None)
                elif held["stage"] == 1:
                    held.pop("stopped", None)
            nightly.write_json(run / "run.json", record)
            for kind, text in self.UNREADABLE.items():
                if text is None:
                    continue  # no file: nothing to keep and nothing to leave
                with self.subTest(kind=kind, stopped=stopped):
                    artifact = Path(self.w.temp.name) / f"artifact-{stopped}-{len(text)}"
                    source.write_text(text)
                    with patch("sys.stdout", new=io.StringIO()) as printed:
                        nightly.package(argparse.Namespace(run=run, output=artifact))
                    kept = artifact / "run" / "stage" / "1" / "0" / "outcomes.json"
                    self.assertEqual(kept.exists(), not stopped)
                    self.assertEqual(
                        printed.getvalue(),
                        "stage 1 pass 0: its outcomes.json does not read whole: the stop cut "
                        "it, and it is not kept\n" if stopped else "")

    def test_a_night_s_score_is_red_on_a_stage_file_it_cannot_read_and_judges_no_floor_1639(self):
        # A night with no probe: a pass that ended and whose kept file cannot be read is no
        # pass that judged nothing. No survivor is called missed on complete evidence: the
        # score is red, the pass and the file named, and no floor of the surface is judged.
        night = {"mode": "incremental", "files": {"wire": [self.w.A]},
                 "surface_tests": {"wire": self.w.WHOLE}, "stage_one": {self.w.A: ["t_a"]}}
        self.w.run_night(night_plan=night)
        artifact = Path(self.w.temp.name) / "artifact"
        nightly.package(argparse.Namespace(run=Path(self.w.temp.name) / "run", output=artifact))
        read = nightly.collect(artifact, None, {}, planned={("wire", "0/1")})
        self.assertEqual((read["complete"], read["errors"]), (True, []))
        for stage in (1, 2):
            kept = artifact / "run" / "stage" / str(stage) / "0" / "outcomes.json"
            whole = kept.read_text()
            for kind, text in self.UNREADABLE.items():
                with self.subTest(kind=kind, stage=stage):
                    kept.write_text(whole)
                    self.spoil(kept, text)
                    result = nightly.collect(artifact, None, {}, planned={("wire", "0/1")})
                    self.assertEqual((result["complete"], result["passed"]), (False, False))
                    self.assertEqual(
                        [e for e in result["errors"] if "outcomes.json" in e],
                        [f"('wire', '0/1'): stage {stage} pass 0: its outcomes.json "
                         + ("is missing" if text is None else "does not read whole")
                         + ": the pass gives no verdict, and no mutant of it is read as judged"])
                    self.assertEqual([(row["passed"], row["scope_complete"])
                                      for row in result["files"]], [(None, False)])
            kept.write_text(whole)

    def test_a_stopped_pass_is_read_only_in_a_probe_s_record_1639(self):
        errors = []
        stage = {"stage": 1, "index": 0, "mutants": ["m"], "exit_code": None, "stopped": True}
        self.assertIsNone(nightly.stage_outcome(Path(self.w.temp.name), stage, "x", errors))
        self.assertEqual(errors, ["x: stage 1 pass 0: a stopped pass in a record that is no "
                                  "probe's",
                                  "x: stage 1 pass 0: its outcomes.json is missing: the pass "
                                  "gives no verdict, and no mutant of it is read as judged"])

    # What a pass's file may be and give no verdict: `null`, a text that does not parse, an
    # empty file, no file, a list, and an object whose `outcomes` is no list.
    UNREADABLE = {"null": "null", "no parse": '{"outcomes": [', "empty": "", "missing": None,
                  "a list": "[]", "outcomes null": '{"outcomes": null}'}

    def spoil(self, path, text):
        if text is None:
            path.unlink()
        else:
            path.write_text(text)

    def unreadable_at_the_score(self, stage, stopped):
        """A night that ran whole and is packaged, then its pass of `stage` left with a file
        that cannot be read (`stopped`: its record a stopped pass's): the score reads no
        verdict from it, names the pass and the file, and is red; no mutant of the pass is
        caught or missed by it."""
        self.w.run_night(night_plan=self.plan())
        artifact = Path(self.w.temp.name) / "artifact"
        nightly.package(argparse.Namespace(run=Path(self.w.temp.name) / "run", output=artifact))
        kept = artifact / "run" / "stage" / str(stage) / "0" / "outcomes.json"
        whole = kept.read_text()
        if stopped:
            record = json.loads((artifact / "run" / "run.json").read_text())
            for held in record["stages"]:
                if held["stage"] == stage:
                    held.update(stopped=True, exit_code=None)
            nightly.write_json(artifact / "run" / "run.json", record)
        every = sorted(self.name(f"a{i}") for i in range(1, 9))
        for kind, text in self.UNREADABLE.items():
            with self.subTest(kind=kind, stage=stage, stopped=stopped):
                kept.write_text(whole)
                self.spoil(kept, text)
                status, summary, markdown = self.shard.report(artifact)
                self.assertEqual((status, summary["passed"], summary["complete"]),
                                 (1, False, False))
                named = [e for e in summary["errors"]
                         if f"stage {stage} pass 0" in e and "outcomes.json" in e]
                self.assertEqual(len(named), 1, summary["errors"])
                self.assertEqual(summary["survivors"], [])
                self.assertIn("missed (confirmed) 0;", markdown)
                if stage == 1:
                    self.assertEqual(summary["stage_kills"], [])
                    self.assertIn("Judged at stage one 0; missed (confirmed) 0; not confirmed "
                                  "0; timeouts not re-run 0; not judged 8.", markdown)
                    self.assertEqual([r["not_judged"] for r in summary["unfinished"]], [every])
                    for name in every:
                        self.assertIn(f"  - `{name}`", markdown)
                else:
                    self.assertEqual([k for k in summary["stage_kills"] if k["stage"] == "two"],
                                     [])
                    self.assertIn("Judged at stage one 8; missed (confirmed) 0; not confirmed "
                                  "2; timeouts not re-run 0; not judged 0.", markdown)
                    self.assertIn("2 mutants SURVIVED STAGE ONE, NOT CONFIRMED",
                                  summary["errors"])

    def test_a_stage_one_pass_that_ended_with_an_unreadable_file_is_not_judged_and_red_1639(self):
        self.unreadable_at_the_score(1, False)

    def test_a_stopped_stage_one_pass_with_an_unreadable_file_is_not_judged_and_red_1639(self):
        self.unreadable_at_the_score(1, True)

    def test_a_stage_two_pass_that_ended_with_an_unreadable_file_confirms_nothing_1639(self):
        self.unreadable_at_the_score(2, False)

    def test_a_stopped_stage_two_pass_with_an_unreadable_file_confirms_nothing_1639(self):
        self.unreadable_at_the_score(2, True)

    def test_the_page_names_the_state_an_unreadable_file_leaves_in_each_stage_1639(self):
        # The page's sentence and the scoreboard's labels are one: not judged in stage one,
        # not confirmed in stage two (the two tests above hold the score to the same labels).
        page = " ".join((Path(__file__).resolve().parents[2] / "docs" / "NIGHTLY.md").read_text().split())
        self.assertIn("every mutant of that pass stays as it stood before the pass (`NOT "
                      "JUDGED` in stage one, `SURVIVED STAGE ONE, NOT CONFIRMED` in stage two)",
                      page)
        self.assertNotIn("every mutant of that pass stays `NOT JUDGED`", page)

    def unreadable_in_the_shard(self, stage, probe):
        """The shard's own reading of a pass of `stage` that ended (its exit code the tool's)
        and left a file that cannot be read: the shard fails, and a probe's names each mutant
        of the pass; no pass is read as one that judged nothing."""
        for kind, text in self.UNREADABLE.items():
            with self.subTest(kind=kind, stage=stage, probe=probe):
                shutil.rmtree(Path(self.w.temp.name) / "run", ignore_errors=True)

                def spoiled(ran, code, text=text):
                    if ran == stage:
                        self.spoil(Path(self.w.temp.name) / "run" / "stage" / str(stage) / "0"
                                   / "mutants.out" / "outcomes.json", text)
                    return code
                planned = self.plan() if probe else {
                    "mode": "incremental", "files": {"wire": [self.w.A]},
                    "surface_tests": {"wire": self.w.WHOLE}, "stage_one": {self.w.A: ["t_a"]}}
                status, _, metadata = self.w.run_night(night_plan=planned, exit_of=spoiled)
                # Every cell fails the shard: the run step lets 0, 2 and 3 alone pass.
                self.assertNotIn(status, (0, 2, 3))
                self.assertIn(f"::error::stage {stage} pass 0: its outcomes.json "
                              + ("is missing" if text is None else "does not read whole"),
                              self.w.printed)
                if not probe:
                    self.assertNotIn(metadata.get("exit_code"), (0, 2, 3))
                if probe and stage == 1:
                    self.assertEqual(metadata["not_judged"],
                                     sorted(self.name(f"a{i}") for i in range(1, 9)))
                    self.assertEqual([s["stage"] for s in metadata["stages"]], [1])
                elif probe:
                    self.assertEqual(metadata["not_confirmed"],
                                     sorted([self.name("a2"), self.name("a4")]))
                else:
                    self.assertEqual([s["stage"] for s in metadata["stages"]],
                                     list(range(1, stage + 1)))

    def test_a_pass_that_ended_with_no_entry_for_a_mutant_of_its_own_fails_the_shard_1639(self):
        # The pass ended on the tool's own code and its file reads whole, with no entry for
        # one mutant it was given (a8 in stage one, a4 in stage two), or for none of them. It
        # is no clean pass: the shard ends on a code the run step does not let pass, in a
        # probe and in a night, its log names each mutant, and a probe's record and score
        # name and count each (not judged, not confirmed). The file read whole, so no line
        # says it did not.
        every = [f"a{i}" for i in range(1, 9)]
        for stage, probe, lacks in ((1, True, "one"), (1, True, "all"), (1, False, "one"),
                                    (1, False, "all"), (2, True, "one"), (2, True, "all"),
                                    (2, False, "one"), (2, False, "all")):
            with self.subTest(stage=stage, probe=probe, lacks=lacks):
                shutil.rmtree(Path(self.w.temp.name) / "run", ignore_errors=True)
                shutil.rmtree(Path(self.w.temp.name) / "artifact", ignore_errors=True)
                given = every if stage == 1 else ["a2", "a4"]
                lost = given[-1:] if lacks == "one" else given
                names = sorted(self.name(k) for k in lost)

                def short(ran, code, stage=stage, given=given, lost=lost):
                    if ran == stage:
                        nightly.write_json(
                            Path(self.w.temp.name) / "run" / "stage" / str(stage) / "0"
                            / "mutants.out" / "outcomes.json", self.w.outcomes(
                                [(k, self.w.PLAN[k][stage - 1]) for k in given if k not in lost]))
                    return code
                planned = self.plan() if probe else {
                    "mode": "incremental", "files": {"wire": [self.w.A]},
                    "surface_tests": {"wire": self.w.WHOLE}, "stage_one": {self.w.A: ["t_a"]}}
                status, _, metadata = self.w.run_night(night_plan=planned, exit_of=short)
                self.assertNotIn(status, (0, 2, 3))
                self.assertNotIn("its outcomes.json", self.w.printed)
                self.assertIn(f"::error::stage {stage} pass 0 ended with no entry for "
                              f"{len(lost)} of the {len(given)} mutants it was given, and each "
                              f"has no verdict: {'; '.join(names)}\n", self.w.printed)
                if not probe or stage == 2:
                    self.assertNotIn(metadata["exit_code"], (0, 2, 3))
                if not probe:
                    self.assertEqual([s["stage"] for s in metadata["stages"]],
                                     list(range(1, stage + 1)))
                    continue
                status, summary, markdown = self.report()
                self.assertEqual((status, summary["passed"]), (1, False))
                if stage == 1:
                    self.assertEqual(metadata["not_judged"], names)
                    self.assertEqual(
                        [(r["why"], r["not_judged_count"], r["not_judged"])
                         for r in summary["unfinished"]],
                        [(nightly.NO_ENTRY_WHY, len(names), names)])
                    self.assertEqual((summary["probe_totals"]["stage_one"],
                                      summary["probe_totals"]["not_judged"]),
                                     (8 - len(names), len(names)))
                else:
                    self.assertEqual(metadata["not_confirmed"], names)
                    self.assertEqual([r["mutant"] for r in summary["not_confirmed"]], names)
                    self.assertEqual(summary["probe_totals"], {
                        "stage_one": 8, "missed": 0, "not_confirmed": len(names),
                        "not_rerun": 0, "not_judged": 0})
                    self.assertIn(f"{len(names)} mutant{'s' if len(names) > 1 else ''} SURVIVED "
                                  "STAGE ONE, NOT CONFIRMED", summary["errors"])
                for name in names:
                    self.assertIn(f"`{name}`", markdown)

    def test_the_mutants_without_an_entry_are_the_planned_list_less_the_entries_1639(self):
        # One function says which mutants a pass left without a verdict: an unread file, an
        # empty one and a short one are one path, and the planned list decides.
        unread = nightly.Unread("a pass", Path("outcomes.json"))
        self.assertEqual(nightly.without_entry(["b", "a", "c"], unread), ["a", "b", "c"])
        self.assertEqual(nightly.without_entry(["b", "a", "c"], None), ["a", "b", "c"])
        self.assertEqual(nightly.without_entry(["b", "a", "c"], {}), ["a", "b", "c"])
        self.assertEqual(nightly.without_entry(["b", "a", "c"], {"a": {}, "x": {}}), ["b", "c"])
        self.assertEqual(nightly.without_entry(["b", "a"], {"a", "b", "x"}), [])
        self.assertEqual(nightly.without_entry([], {"a": {}}), [])

    def test_a_probe_s_shard_fails_on_a_stage_one_file_it_cannot_read_1639(self):
        self.unreadable_in_the_shard(1, True)

    def test_a_probe_s_shard_fails_on_a_stage_two_file_it_cannot_read_1639(self):
        self.unreadable_in_the_shard(2, True)

    def test_a_night_s_shard_fails_on_a_stage_one_file_it_cannot_read_1639(self):
        self.unreadable_in_the_shard(1, False)

    def test_a_night_s_shard_fails_on_a_stage_two_file_it_cannot_read_1639(self):
        self.unreadable_in_the_shard(2, False)


class ProbeReplayOfThreeRuns1183(unittest.TestCase):
    """#1183: the three probes of 2026-12-09 lost most of their shards at the job's hour, in
    their confirmations: stage one had run in every shard. Their recorded seconds, replayed
    through the plan and the shard's new shape: stage one whole first, then stage two on as
    many survivors as fit and each timeout's lone re-run that fits before the shard's stop.
    No shard passes its stop or its job, every mutant of the three diffs (a mutant the tool
    lists twice once) has its stage-one verdict, none is left out by the bound, and what the
    confirmations reached is counted."""

    FIXTURE = Path(__file__).resolve().parent / "fixtures" / "nightly_mutants" / "probe_replay.json"
    RUNS = ("48262521729", "48262526165", "48262530615")
    # The worst recorded minutes from a probe job's start to the start of its run step (the
    # checkout, the toolchain, cargo-mutants' build, which no shard runs since #1183, the
    # plan's download), and from a shard's end to its job's (the package and the upload).
    SETUP_SECONDS = 3.5 * 60
    AFTER_SECONDS = 60

    @classmethod
    def setUpClass(cls):
        recorded = json.loads(cls.FIXTURE.read_text())
        cls.recorded = recorded
        cls.runs, cls.baselines = recorded["runs"], recorded["baselines"]

    def worst(self, rows, at, fate=None):
        """The worst recorded seconds in a listing at position `at` (of fate `fate`)."""
        found = [row[at + 1] for row in rows
                 if row[at + 1] is not None and (fate is None or row[at] == fate)]
        return max(found) if found else None

    def slots(self, run, surface):
        """The surface's listing as the plan sizes it: each entry's stage-one set and whether
        the tool lists it twice, None at a dropped later copy."""
        recorded = self.runs[run]
        pairs = (recorded.get("duplicates") or {}).get(surface, [])
        dropped, doubled = {b for _, b in pairs}, {i for pair in pairs for i in pair}
        sets = recorded["stage_one_set"]
        return [None if i in dropped else ((sets[row[0]],), i in doubled)
                for i, row in enumerate(recorded["listing"][surface])]

    def replay_shard(self, surface, mine, listing, deadline, run=None, own_set=True):
        """One shard's run step on its mutants' recorded seconds (`mine`: `(row, twin)`): its
        listings, a stage-one pass for each distinct set (a set's twins a pass of their own),
        each at the surface's worst recorded baseline, every mutant's stage one (a mutant the
        shard never reached at the listing's worst); then its confirmations. With `own_set`
        (the shard's shape since a stage-one timeout is re-run in its own set) each stage-one
        timeout's re-run that fits by its set's recorded baseline (`rerun_bound`, the most it
        can take, which the replay takes it to take: a second timeout), then stage two on the
        survivors that fit (`stage_two_fits`: the whole set's worst baseline a pass, each
        survivor its recorded seconds or the worst recorded), then each stage-two timeout's
        whole-set re-run that fits (`rerun_fits`, the most one can take). Without it, the
        shape before: stage two first, then every timeout's whole-set re-run that fits (its
        recorded seconds, or the most one can take)."""
        fits_two = getattr(nightly, "stage_two_fits", lambda *_: True)
        fits_rerun = getattr(nightly, "rerun_fits", lambda *_: True)
        rerun_worst = getattr(nightly, "probe_rerun_seconds", lambda _: 2303)(surface)
        bound_of = getattr(nightly, "rerun_bound", None)
        own_set = own_set and bound_of is not None and run is not None
        survivor_worst = max(self.worst(rows, 3) or 0 for run_ in self.runs.values()
                             for rows in run_["listing"].values())
        stage_one_worst = self.worst([r for r in listing if r[1] != "t"], 1)
        baseline = self.baselines[surface]
        clock = (getattr(nightly, "PROBE_LISTING_SECONDS", 60)
                 + len({(row[0], twin) for row, twin in mine}) * baseline["stage_one"])
        survivors, timeouts = [], []
        for row, twin in mine:
            fate, seconds = (row[1], row[2]) if row[1] is not None else ("c", stage_one_worst)
            clock += seconds
            if fate == "m":
                survivors.append((row, twin))
            elif fate == "t":
                timeouts.append(row)
        stage_one_end = clock
        fit, timeouts_fit, later = 0, 0, []
        if own_set:
            sets = self.runs[run]["stage_one_set"]
            measured = self.recorded["stage_one_baselines"][run]
            for row in timeouts:
                build, tests = measured[str(sets[row[0]])]
                cost = bound_of(build, tests, nightly.probe_seconds(surface, "pass"), surface)
                if fits_rerun(deadline - clock, surface, cost):
                    clock += cost
                    fit += 1
                    timeouts_fit += 1
            all_timeouts, timeouts = len(timeouts), []
        else:
            all_timeouts = 0
        chosen = 0
        for count in range(1, len(survivors) + 1):
            passes = len({twin for _, twin in survivors[:count]})
            if not fits_two(deadline - clock, surface, count, passes):
                break
            chosen = count
        confirmed = survivors[:chosen]
        if confirmed:
            clock += len({twin for _, twin in confirmed}) * baseline["whole"]
            for row, _ in confirmed:
                clock += row[4] if row[4] is not None else survivor_worst
                if row[3] == "t":
                    later.append(row)
        fit += chosen
        timeouts += later
        for row in timeouts:
            if fits_rerun(deadline - clock, surface):
                clock += row[6] if row[6] is not None else rerun_worst
                fit += 1
                timeouts_fit += 1
        all_timeouts += len(timeouts)
        return {"stage_one_end": stage_one_end, "end": clock, "fit": fit,
                "not_fit": len(survivors) + all_timeouts - fit, "judged": len(mine),
                "timeouts_not_rerun": all_timeouts - timeouts_fit}

    def replay(self, run, bound=None, own_set=True):
        """One run replayed under the plan's runner bound (`bound` minutes; None the
        default, PROBE_RUNNER_MINUTES); `own_set` False the shard's shape before a stage-one
        timeout was re-run in its own set (`replay_shard`)."""
        recorded = self.runs[run]
        files = recorded["files"]
        limit = getattr(nightly, "PROBE_JOB_TIMEOUT_MINUTES", 60) * 60
        deadline = getattr(nightly, "PROBE_SHARD_DEADLINE_MINUTES", limit / 60) * 60
        listing = {s: self.slots(run, s) for s in recorded["listing"]}
        kept = {s: sum(1 for slot in v if slot is not None) for s, v in listing.items()}
        try:
            matrix = nightly.shard_matrix(files, "probe", None, {}, None, kept,
                                          probe_listing=listing)
        except TypeError:  # the plan before this shape reads no listing
            matrix = nightly.shard_matrix(files, "probe", None, {}, None, recorded["mutants"])
        names = {s: [None if slot is None else str(i) for i, slot in enumerate(v)]
                 for s, v in listing.items()}
        # #514: a surface whose mutants the plan assigns their shards by stage-one set.
        assign = getattr(nightly, "probe_assignment", None)
        assigned = {s: assign(s, v)[1] for s, v in listing.items()} if assign else {}
        held = {s: v for s, v in assigned.items() if v is not None}
        cut = getattr(nightly, "probe_cut", lambda m, names=None, bound=None, **_: (m, {}))
        if bound == WHOLE_PLAN:
            bound = sum(getattr(nightly, "shard_budget", lambda _: limit // 60)(row)
                        for row in matrix)
        kept_rows, left_out = (cut(matrix, names, **({"shard_of": held} if held else {}))
                               if bound is None
                               else cut(matrix, names, bound,
                                        **({"shard_of": held} if held else {})))
        shards = []
        for row in kept_rows:
            surface = row["surface"]
            index, count = (int(x) for x in row["shard"].split("/"))
            rows = recorded["listing"].get(surface, [])
            shard_of = held.get(surface)
            mine = [(rows[i], slot[1]) for i, slot in enumerate(listing.get(surface, []))
                    if slot is not None and (i % count == index if shard_of is None
                                             else shard_of[i] == index)]
            shard = self.replay_shard(surface, mine, rows, deadline, run, own_set)
            shard.update(label=row["label"], job=self.SETUP_SECONDS + shard["end"]
                         + self.AFTER_SECONDS)
            shards.append(shard)
        return {"shards": shards, "limit": limit, "deadline": deadline,
                "kept": sum(kept.values()),
                "dropped": sum(len(v) for v in (recorded.get("duplicates") or {}).values()),
                "judged": sum(s["judged"] for s in shards),
                "timeouts_not_rerun": sum(s["timeouts_not_rerun"] for s in shards),
                "left_out": sum(len(o["names"]) for o in left_out.values()),
                "left_out_counted": sum(o["mutants"] for o in left_out.values()),
                "runner_minutes": len(shards) * limit // 60}

    def test_the_three_probes_replayed_judge_every_mutant_in_stage_one_1183(self):
        for bound in (None, RAISED_BOUND, WHOLE_PLAN):
            for run in self.RUNS:
                with self.subTest(run=run, bound=bound):
                    result = self.replay(run, bound)
                    for shard in result["shards"]:
                        self.assertLessEqual(shard["end"], result["deadline"], (run, shard))
                        self.assertLessEqual(shard["job"], result["limit"], (run, shard))
                        # Stage one ends well inside the stop: every verdict of it is written.
                        self.assertLessEqual(shard["stage_one_end"],
                                             result["deadline"] - STAGE_ONE_MARGIN, (run, shard))
                    # Every mutant of the shards kept has its stage-one verdict, and every one
                    # the bound left out is named.
                    self.assertEqual(result["judged"] + result["left_out"], result["kept"], run)
                    self.assertEqual(result["left_out"], result["left_out_counted"], run)
                    if bound != WHOLE_PLAN:
                        self.assertLessEqual(result["runner_minutes"],
                                             bound or nightly.PROBE_RUNNER_MINUTES, run)
                    else:
                        self.assertEqual(result["left_out"], 0, run)

    def test_the_figures_the_replay_reads_1183(self):
        for bound, expected, own_set in ((None, REPLAYED, True),
                                         (RAISED_BOUND, REPLAYED_RAISED, True),
                                         (None, REPLAYED_WHOLE_SET_RERUN, False),
                                         (RAISED_BOUND, REPLAYED_RAISED_WHOLE_SET_RERUN, False)):
            with self.subTest(bound=bound, own_set=own_set):
                figures, read = {}, {}
                for run in self.RUNS:
                    try:
                        figures[run] = f = self.replay(run, bound, own_set)
                    except SystemExit as refused:
                        read[run] = str(refused)
                        continue
                    read[run] = (len(f["shards"]),
                                 max(math.ceil(s["job"] / 60) for s in f["shards"]),
                                 f["judged"], f["left_out"], f["dropped"],
                                 sum(s["fit"] for s in f["shards"]),
                                 sum(s["not_fit"] for s in f["shards"]),
                                 f["timeouts_not_rerun"])
                self.assertEqual(read, expected)
                if len(figures) == len(self.RUNS):
                    self.assertEqual(sum(f["judged"] + f["left_out"] + f["dropped"]
                                         for f in figures.values()), 835)

    def test_a_probe_shard_stops_itself_inside_its_job_1183(self):
        self.assertEqual(nightly.PROBE_SHARD_DEADLINE_MINUTES,
                         nightly.PROBE_JOB_TIMEOUT_MINUTES - nightly.PROBE_SETUP_MINUTES
                         - nightly.STOP_GRACE_SECONDS // 60 - nightly.PROBE_AFTER_MINUTES)
        self.assertGreaterEqual(nightly.PROBE_SETUP_MINUTES * 60, self.SETUP_SECONDS)
        workflow = (Path(__file__).resolve().parents[1] / "workflows" / "nightly.yml").read_text()
        limit = (f"timeout-minutes: ${{{{ (inputs.probe_file != '' || inputs.probe_base != '') "
                 f"&& {nightly.PROBE_JOB_TIMEOUT_MINUTES} || {nightly.JOB_TIMEOUT_MINUTES} }}}}")
        # The two shard jobs, the window's and the tail's, carry the probe's limit.
        self.assertEqual(workflow.count(limit), 2)
        # The plan's share of the job for stage one is inside the stop, and one survivor's
        # stage two fits after the most a stage one can take on a surface with its record.
        self.assertLess(nightly.probe_stage_one_bound() + nightly.PROBE_SETUP_MINUTES * 60,
                        nightly.PROBE_SHARD_DEADLINE_MINUTES * 60)
        left = nightly.PROBE_SHARD_DEADLINE_MINUTES * 60 - nightly.probe_stage_one_bound()
        self.assertTrue(nightly.stage_two_fits(left, "rest", 1))
        self.assertFalse(nightly.stage_two_fits(left, "rest", 2))

    def test_a_shard_its_deadline_stops_names_what_it_did_not_judge_1183(self):
        scratch = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, scratch)
        plan = scratch / "plan.json"
        nightly.write_json(plan, {"mode": "probe", "files": {}, "surface_tests": {}})
        out = scratch / "out"

        def stopped(args, metadata):
            out.mkdir()
            nightly.write_json(out / "candidates.json", [{"name": "a"}, {"name": "b"}])
            nightly.JUDGED.add("a")
            # The deadline `run` set is the probe's, whatever the step passed.
            self.assertLessEqual(nightly.DEADLINE - nightly.time.monotonic(),
                                 nightly.PROBE_SHARD_DEADLINE_MINUTES * 60)
            self.assertEqual(nightly.PROBE_SURFACE, "rest")
            raise nightly.TimeBound("stage 2 pass 0")

        with patch.object(nightly, "run_shard", side_effect=stopped):
            status = nightly.run(argparse.Namespace(surface="rest", shard="0/1", plan=plan,
                                                    output=out, deadline_minutes=315))
        self.assertEqual(status, nightly.INCOMPLETE_BY_TIME)
        record = json.loads((out / "run.json").read_text())
        self.assertEqual(record["not_judged"], ["b"])
        self.assertEqual(record["incomplete"]["deadline_minutes"],
                         nightly.PROBE_SHARD_DEADLINE_MINUTES)
        self.assertIsNone(nightly.PROBE_SURFACE)

    def test_a_night_s_shard_keeps_its_deadline_and_re_runs_every_timeout_1183(self):
        scratch = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, scratch)
        plan = scratch / "plan.json"
        nightly.write_json(plan, {"mode": "incremental"})
        seen = {}

        def ran(args, metadata):
            seen["left"] = nightly.DEADLINE - nightly.time.monotonic()
            seen["surface"] = nightly.PROBE_SURFACE
            return 0

        with patch.object(nightly, "run_shard", side_effect=ran):
            nightly.run(argparse.Namespace(surface="beef", shard="0/1", plan=plan,
                                           output=scratch / "out", deadline_minutes=315))
        self.assertGreater(seen["left"], 314 * 60)
        self.assertIsNone(seen["surface"])


# The replay's figures under the plan and the shard's shape of #1183 (`ProbeReplayOfThreeRuns1183`),
# each run's: its shards, its longest job in minutes, its mutants with a stage-one verdict,
# those the bound left out (each named), the duplicates dropped, and its confirmations (a
# survivor's stage two, a timeout's lone re-run) that fit before a shard's stop and that do
# not; under the default bound (twelve runner-hours) and under a bound the dispatch's input
# raises to 48, which cuts none of the three.
# Each run's shards, the most minutes a shard's job takes, its mutants judged, left out by the
# bound and dropped as a duplicate, the confirmations that fit and that did not, and of these
# the timeouts not re-run (TIMEOUT, NOT RE-RUN): with a stage-one timeout re-run in its own set,
# taken to cost its whole bound (`rerun_bound`).
# The second run's diff is the number surface's and `rest`'s. Under the number surface's row
# measured at opt-level 1 (#1183, run 49717096033) the number surface, a money group funded
# whole, keeps every shard and `rest` the hours left: 12 shards, 161 judged and 106 of `rest`
# left out (168 and 99 at the row measured at opt-level 0, which gave the number surface one
# shard fewer). Under the raised bound it runs 28 shards where it ran 27; every other figure of
# the three runs is as it was.
# #514: `rest`'s row refreshed from the probes of #1763's head (runs 50440739541 and
# 50457975173: 300 seconds a mutant, 355 a baseline, where 73 and 171 stood) and each
# stage-one set's mutants in shards of their own: the first run's BEEF diff (two sets) runs 8
# shards of one pass where it ran 7 of two, its dearest job 40 minutes where it was 47; the
# second and third runs' `rest` diffs (134 mutants over four sets, 378 over five) plan 46 and
# 127 shards, which neither the default bound nor the raised one holds at a job's limit each:
# the bound keeps 48 shards, the rest named left out (a bound that holds the whole plan leaves
# none out, `test_the_three_probes_replayed_judge_every_mutant_in_stage_one_1183`).
REPLAYED = {"48262521729": (8, 40, 126, 0, 0, 5, 0, 0),
            "48262526165": (12, 18, 142, 125, 64, 2, 0, 0),
            "48262530615": (12, 51, 36, 342, 0, 24, 4, 0)}
RAISED_BOUND = 48 * 60
# #514: `rest`'s row before runs 50440739541 and 50457975173 refreshed it, the figures every
# surface with no record of a cost is still charged (PROBE_UNRECORDED_SECONDS); the tests of a
# plan's cut and its dispatches read their mechanics by it.
REST_BEFORE_514 = {"stage_one": 73, "baseline": 171, "pass": 150, "timeout": 314,
                   "whole_baseline": 623, "survivor": 565}
# #514: a bound that holds every shard the plan gives (`replay`): it leaves no mutant out.
WHOLE_PLAN = "the whole plan"
REPLAYED_RAISED = {"48262521729": (8, 40, 126, 0, 0, 5, 0, 0),
                   "48262526165": (48, 37, 248, 19, 64, 11, 0, 0),
                   "48262530615": (48, 51, 142, 236, 0, 61, 4, 0)}
# The same runs under the shape before, every timeout re-run on the shard's whole set.
REPLAYED_WHOLE_SET_RERUN = {"48262521729": (8, 25, 126, 0, 0, 0, 5, 5),
                            "48262526165": (12, 18, 142, 125, 64, 2, 0, 0),
                            "48262530615": (12, 51, 36, 342, 0, 24, 4, 0)}
REPLAYED_RAISED_WHOLE_SET_RERUN = {"48262521729": (8, 25, 126, 0, 0, 0, 5, 5),
                                   "48262526165": (48, 34, 248, 19, 64, 5, 6, 6),
                                   "48262530615": (48, 51, 142, 236, 0, 61, 4, 0)}
# How long before the shard's stop the replay's latest stage one ends, at least.
STAGE_ONE_MARGIN = 15 * 60


class NightAndCompletePlansUnchanged1183(unittest.TestCase):
    """#1183 moves a probe's plan alone: a night's and a complete run's plans of the fixture
    tree are byte for byte what they were before it (their normalized text's digest, the two
    fixture commits written as placeholders)."""

    DIGESTS = {
        "incremental": "8634bfcc6ed71bf47c5d11afc02f28b0ca90fcabc3280d478ad087e1de150fdd",
        "complete": "41acaf68adb79b27bc9988ac6d77b0f81a4515cebc5dfbd0c2c6d311411a8e31",
    }

    def test_the_night_s_and_the_complete_run_s_plans_are_as_they_were_1183(self):
        for mode, digest in self.DIGESTS.items():
            with self.subTest(mode=mode):
                fixture = ReachRuleFixture(
                    "test_the_plan_diffs_from_the_complete_run_and_sizes_the_night")
                fixture.setUp()
                self.addCleanup(fixture.doCleanups)
                fixture.land("src/transaction/beef.rs")
                with patch("sys.stdout", new=io.StringIO()):
                    planned = fixture.plan(mode=mode)
                text = json.dumps(planned, sort_keys=True)
                for commit, word in ((fixture.base, "<base>"),
                                     (fixture.git("rev-parse", "HEAD"), "<head>")):
                    text = text.replace(commit, word)
                self.assertEqual(nightly.hashlib.sha256(text.encode()).hexdigest(), digest)


class ProbeBudgetByMeasuredMinutes(unittest.TestCase):
    """A probe's runner bound charges a shard the minutes shards of its surface measured, not
    its job's limit. Run 48392796420 (a diff of 265 mutants, 17 shards planned) was charged
    60 minutes a shard, kept 12 and left 73 mutants out; its twelve jobs took 5 to 26 minutes.
    By the measures kept beside the script its shards fit the default bound (18 since the
    number surface's row measured at opt-level 1, #1183, cut its mutants in 12 shards, not 11);
    a surface no run measured is still charged its job's limit, and a diff that does not fit is
    still cut, each mutant it leaves out named, and red."""

    FIXTURE = (Path(__file__).resolve().parent / "fixtures" / "nightly_mutants"
               / "probe_budget_replay.json")
    RUN = "48392796420"

    @classmethod
    def setUpClass(cls):
        cls.recorded = json.loads(cls.FIXTURE.read_text())
        # The planner before the budget reads no measure: the replay then runs on its cut.
        cls.measured = getattr(nightly, "probe_measures", lambda: {})()

    def planned(self, measured):
        """The run's diff planned from its own listing: its matrix and its names (a mutant
        named by its surface and its place in the listing)."""
        files, sets = self.recorded["files"], self.recorded["stage_one_set"]
        listing = {surface: [((sets[files[surface][i]],), False) for i in places]
                   for surface, places in self.recorded["listing"].items()}
        counts = {surface: len(slots) for surface, slots in listing.items()}
        self.assertEqual(counts, self.recorded["mutants"])
        try:
            matrix = nightly.shard_matrix(files, "probe", None, {}, None, counts,
                                          probe_listing=listing, probe_measured=measured)
        except TypeError:  # the planner before the budget takes no measure
            matrix = nightly.shard_matrix(files, "probe", None, {}, None, counts,
                                          probe_listing=listing)
        return matrix, {surface: [f"{surface} {i}" for i in range(len(slots))]
                        for surface, slots in listing.items()}

    def measure_rows(self, run):
        return json.loads((nightly.PROBE_MEASURES_DIR / f"run-{run}.json").read_text())["shards"]

    def test_the_measures_beside_the_script_are_their_runs_shards(self):
        files = sorted(nightly.PROBE_MEASURES_DIR.glob("*.json"))
        self.assertEqual([f.name for f in files],
                         ["run-48392796420.json", "run-48407994849.json", "run-48575963067.json",
                          "run-48585205881.json", "run-48587684220.json", "run-48589583365.json",
                          "run-48621752871.json", "run-48729042673.json", "run-48742885680.json",
                          "run-48743024809.json", "run-48744282387.json",
                          "run-49717096033.json"])
        for file in files:
            data = json.loads(file.read_text())
            self.assertEqual((data["schema"], f"run-{data['run_id']}.json"),
                             ("shard-minutes/1", file.name))
            self.assertRegex(data["commit"], r"^[0-9a-f]{40}$")
            self.assertEqual({row["ended"] for row in data["shards"]}, {"complete"})
        # The run's twelve jobs: 5 to 26 minutes, 184 in whole minutes, 190 to the second.
        jobs = [row["job_minutes"] for row in self.measure_rows(self.RUN)]
        self.assertEqual((len(jobs), int(min(jobs)), int(max(jobs)), sum(map(int, jobs)),
                          round(sum(jobs))), (12, 5, 26, 184, 190))
        self.assertEqual(self.measured, {
            "beef": {"fixed": 14.86, "per_mutant": 0.893, "shards": 18, "mutants": 153,
                     "runs": ["48729042673", "48742885680"]},
            "identity": {"fixed": 4.53, "per_mutant": 0.365, "shards": 8, "mutants": 48,
                         "runs": ["48585205881", "48589583365"]},
            "merkle": {"fixed": 7.32, "per_mutant": 0.541, "shards": 4, "mutants": 27,
                       "runs": ["48729042673", "48742885680"]},
            # #1183: the number surface's shards run their tests at opt-level 1, and one run
            # measured them there; its four runs at opt-level 0 are not read (below).
            "numbers": {"fixed": 4.68, "per_mutant": 0.662, "shards": 11, "mutants": 105,
                        "runs": ["49717096033"]},
            "rest": {"fixed": 10.85, "per_mutant": 1.221, "shards": 75, "mutants": 335,
                     "runs": ["48575963067", "48587684220", "48589583365", "48729042673",
                              "48742885680", "48743024809", "48744282387"]},
            "script": {"fixed": 8.52, "per_mutant": 0.832, "shards": 9, "mutants": 69,
                       "runs": ["48392796420", "48407994849", "48621752871"]},
            "substrates": {"fixed": 8.5, "per_mutant": 2.121, "shards": 7, "mutants": 28,
                           "runs": ["48587684220"]},
            "wire": {"fixed": 8.35, "per_mutant": 0.694, "shards": 2, "mutants": 16,
                     "runs": ["48587684220"]}})
        self.assertEqual(nightly.probe_measures_left_out(), {"numbers": [
            {"run": run, "test_opt_level": "0"}
            for run in ("48392796420", "48407994849", "48621752871", "48744282387")]})
        # Run 49717096033's eleven shards, each at opt-level 1, 7 to 14 minutes a job: the
        # plan's charge of a shard of its size, half again over the means, holds each one.
        level_one = self.measure_rows("49717096033")
        self.assertEqual({row["test_opt_level"] for row in level_one}, {"1"})
        self.assertEqual((len(level_one), int(min(r["job_minutes"] for r in level_one)),
                          int(max(r["job_minutes"] for r in level_one))), (11, 7, 14))
        for row in level_one:
            self.assertGreaterEqual(
                nightly.probe_budget_minutes("numbers", row["mutants"], self.measured),
                row["job_minutes"], row["shard"])
        # The measures are read beside the script, which a probed head never replaces.
        self.assertEqual(nightly.PROBE_MEASURES_DIR,
                         Path(nightly.__file__).resolve().parent / "probe_minutes")

    def test_a_surface_s_measure_is_the_mean_over_its_shards_that_ended(self):
        def row(surface, fixed, minutes, mutants, ended="complete"):
            return {"surface": surface, "shard": "0/1", "ended": ended, "fixed_minutes": fixed,
                    "mutant_minutes": minutes, "mutants": mutants}

        schema = nightly.PROBE_MEASURE_SCHEMA
        with tempfile.TemporaryDirectory() as temp:
            where = Path(temp)
            self.assertEqual(nightly.probe_measures(where), {})
            nightly.write_json(where / "run-1.json", {"schema": schema, "run_id": "1", "shards": [
                row("wire", 4, 10, 10), row("wire", 6, 30, 10),
                # A shard its stop or a cancel reached: the run measures none of its surface.
                row("beef", 5, 5, 10), row("beef", None, 9, 10, "cancelled")]})
            self.assertEqual(nightly.probe_measures(where), {
                "wire": {"fixed": 5.0, "per_mutant": 2.0, "shards": 2, "mutants": 20,
                         "runs": ["1"]}})
            # Each reason alone leaves the run's rows of that surface unread: a shard that
            # did not end with its minutes written, one with no fixed minutes, one of no mutant.
            nightly.write_json(where / "run-0.json", {"schema": schema, "run_id": "0", "shards": [
                row("script", 5, 5, 10), row("script", 7, 9, 10, "cancelled"),
                row("numbers", 5, 5, 10), row("numbers", None, 9, 10),
                row("merkle", 5, 5, 10), row("merkle", 5, 0, 0)]})
            self.assertEqual(sorted(nightly.probe_measures(where)), ["wire"])
            (where / "run-0.json").unlink()
            nightly.write_json(where / "run-2.json", {"schema": schema, "run_id": 2, "shards": [
                row("wire", 8, 20, 20), row("beef", 3, 6, 4)]})
            self.assertEqual(nightly.probe_measures(where), {
                "beef": {"fixed": 3.0, "per_mutant": 1.5, "shards": 1, "mutants": 4,
                         "runs": ["2"]},
                "wire": {"fixed": 6.0, "per_mutant": 1.5, "shards": 3, "mutants": 40,
                         "runs": ["1", "2"]}})

    def test_1183_a_measure_of_another_opt_level_is_not_read_and_is_named(self):
        # The number surface's shards run their tests at opt-level 1: a measure of them at 0
        # (a row with no level is 0, as the score reads it) is no figure of today's shard, so
        # it is not averaged in; it is named with its run where the plan prints its measures.
        def row(surface, fixed, minutes, mutants, level=None):
            return {"surface": surface, "shard": "0/1", "ended": "complete",
                    "fixed_minutes": fixed, "mutant_minutes": minutes, "mutants": mutants,
                    **({} if level is None else {"test_opt_level": level})}

        schema = nightly.PROBE_MEASURE_SCHEMA
        self.assertEqual(nightly.surface_test_opt_level("numbers"), "1")
        self.assertEqual(nightly.surface_test_opt_level("wire"), "0")
        with tempfile.TemporaryDirectory() as temp:
            where = Path(temp)
            nightly.write_json(where / "run-1.json", {"schema": schema, "run_id": "1", "shards": [
                row("numbers", 10, 40, 10, "1"), row("wire", 4, 10, 10)]})
            alone = nightly.probe_measures(where)
            # The planted record of the other level: once with no level, once at 0, and
            # once a run whose rows of the surface ran at both (no level of its own).
            for name, planted in (("none", [row("numbers", 2, 5, 10), row("wire", 6, 30, 10)]),
                                  ("zero", [row("numbers", 2, 5, 10, "0"),
                                            row("wire", 6, 30, 10, "0")]),
                                  ("mixed", [row("numbers", 2, 5, 10, "0"),
                                             row("numbers", 2, 5, 10, "1"),
                                             row("wire", 6, 30, 10)])):
                with self.subTest(planted=name):
                    nightly.write_json(where / "run-0.json",
                                       {"schema": schema, "run_id": "0", "shards": planted})
                    read = nightly.probe_measures(where)
                    self.assertEqual(read["numbers"], alone["numbers"])
                    self.assertEqual(read["numbers"], {"fixed": 10.0, "per_mutant": 4.0,
                                                       "shards": 1, "mutants": 10,
                                                       "runs": ["1"]})
                    # A surface at the test profile's own level reads both runs.
                    self.assertEqual(read["wire"]["runs"], ["0", "1"])
                    self.assertEqual(nightly.probe_measures_left_out(where), {"numbers": [
                        {"run": "0", "test_opt_level": "0" if name != "mixed" else "mixed"}]})
            # With the level-1 run gone the surface has no measure: its job's limit.
            (where / "run-1.json").unlink()
            self.assertNotIn("numbers", nightly.probe_measures(where))
            self.assertEqual(nightly.probe_budget_minutes("numbers", 10,
                                                          nightly.probe_measures(where)),
                             nightly.PROBE_JOB_TIMEOUT_MINUTES)
        # The plan prints each run left out, with its level and the surface's.
        cost = {"bound": 720, "bound_reason": "the default, 12 runner-hours", "shards": 1,
                "planned_shards": 1, "planned_budget": 60, "budgeted": 60, "at_most": 60,
                "job_minutes": 60, "deadline_minutes": 50, "margin": [3, 2], "measured": {},
                "unmeasured": ["numbers"],
                "other_level": {"numbers": [{"run": "0", "test_opt_level": "0"}]}}
        self.assertIn("numbers's run 0 at opt-level 0 not read (its shards run their tests at "
                      "opt-level 1)", nightly.runner_minutes_text(cost, stop=False))

    def test_a_file_of_another_schema_is_no_measure_and_stops_the_plan(self):
        rows = [{"surface": "wire", "shard": "0/1", "ended": "complete", "fixed_minutes": 4,
                 "mutant_minutes": 10, "mutants": 10}]
        self.assertEqual(nightly.PROBE_MEASURE_SCHEMA, "shard-minutes/1")
        for held in ({"schema": "shard-minutes/2", "run_id": "9", "shards": rows},
                     {"run_id": "9", "shards": rows}, rows):
            with tempfile.TemporaryDirectory() as temp:
                nightly.write_json(Path(temp) / "run-9.json", held)
                with self.assertRaisesRegex(SystemExit,
                                            r"^run-9\.json: not a shard-minutes/1 measure$"):
                    nightly.probe_measures(Path(temp))
                nightly.write_json(Path(temp) / "run-9.json", {
                    "schema": "shard-minutes/1", "run_id": "9", "shards": rows})
                self.assertEqual(sorted(nightly.probe_measures(Path(temp))), ["wire"])

    def test_a_shard_is_charged_its_measured_minutes_and_half_again_never_past_its_job(self):
        measured = {"wire": {"fixed": 6.0, "per_mutant": 1.5}}
        self.assertEqual(nightly.PROBE_BUDGET_MARGIN, (3, 2))
        limit = nightly.PROBE_JOB_TIMEOUT_MINUTES
        for mutants, minutes in ((10, 32),     # (6 + 15) * 3/2 = 31.5, rounded up
                                 (4, 18),      # (6 + 6) * 3/2 = 18 exactly
                                 (1, 12), (40, limit), (400, limit)):
            self.assertEqual(nightly.probe_budget_minutes("wire", mutants, measured), minutes,
                             mutants)
        # A surface no run measured is charged its job's limit, as every surface was.
        for measures in (measured, {}, None):
            self.assertEqual(nightly.probe_budget_minutes("rest", 3, measures), limit)
        self.assertEqual(nightly.shard_budget({"surface": "rest"}), limit)
        self.assertEqual(nightly.shard_budget({"budget_minutes": 7}), 7)

    def test_run_48392796420_replayed_is_planned_whole_under_the_default_bound(self):
        matrix, names = self.planned(self.measured)
        recorded = self.recorded["recorded"]
        # #514: seven shards of script, each one stage-one set's, where the run's plan gave
        # six round-robin shards each holding every set (the first four of them `kept`). The
        # number surface's row measured at opt-level 1 (#1183, run 49717096033) cuts its 214
        # mutants in 14 shards since its timeout is run 50457975173's 188 seconds; 12 at the
        # 131 run 49717096033 recorded, and the run's plan, at the row measured at opt-level 0,
        # cut 11.
        self.assertEqual(Counter(row["surface"] for row in matrix),
                         {"script": 7, "numbers": 14})
        self.assertEqual(len(recorded["script"]["kept"]), 4)
        self.assertEqual([[row["shard"], row["mutants"], row["estimated_minutes"]]
                          for row in matrix if row["surface"] == "script"],
                         [["0/7", 2, 11], ["1/7", 6, 16], ["2/7", 5, 14], ["3/7", 10, 25],
                          ["4/7", 10, 25], ["5/7", 9, 19], ["6/7", 9, 19]])
        self.assertEqual(sum(row["mutants"] for row in matrix if row["surface"] == "numbers"),
                         self.recorded["mutants"]["numbers"])
        # By the measured minutes the 18 fit the default bound: none is left out.
        bound = nightly.PROBE_RUNNER_MINUTES
        self.assertEqual(nightly.probe_cut(matrix, names, bound), (matrix, {}))
        budget = Counter()
        for row in matrix:
            budget[row["surface"]] += row["budget_minutes"]
        self.assertEqual((budget, sum(budget.values()), bound),
                         ({"script": 159, "numbers": 312}, 471, 720))
        self.assertEqual(len(matrix) * nightly.PROBE_JOB_TIMEOUT_MINUTES, 1260)
        # What the plan promises of the script shards, against what the four the run ran took
        # (#514: the plan's shards are no longer the run's, so the whole surface's charge is
        # held against them). Its eight number shards ran their tests at opt-level 0: no figure
        # of today's number shard, at opt-level 1, is held against them (`probe_measures`).
        took = {shard: row_minutes for (surface, shard), row_minutes in
                {(row["surface"], row["shard"]): row["job_minutes"]
                 for row in self.measure_rows(self.RUN)}.items() if surface == "script"}
        charged = sum(row["budget_minutes"] for row in matrix if row["surface"] == "script")
        self.assertEqual((len(took), charged, round(sum(took.values()))), (4, 159, 60))
        self.assertGreaterEqual(charged, sum(took.values()))

    def rows(self, shards, measured):
        """A plan's matrix from each surface's shards' mutants, charged by `measured`."""
        return [{"surface": surface, "shard": f"{i}/{len(held)}",
                 "label": f"{surface}-{i}-{len(held)}", "mutants": mutants,
                 "budget_minutes": nightly.probe_budget_minutes(surface, mutants, measured)}
                for surface, held in shards.items() for i, mutants in enumerate(held)]

    def test_the_two_reader_groups_no_run_had_measured_are_charged_what_their_shards_took(self):
        # Runs 48729042673 and 48742885680 (2026-12-11), two heads of one change to the BEEF
        # and Merkle readers: no run had measured either surface, each shard of theirs was
        # charged its job's sixty minutes, and the plans kept 13 of 16 and 13 of 17 shards
        # and left 20 and 28 mutants out. The shards then took 10 to 35 and 6 to 20 minutes.
        with tempfile.TemporaryDirectory() as temp:
            for file in nightly.PROBE_MEASURES_DIR.glob("*.json"):
                if file.name < "run-48729042673.json":
                    shutil.copy(file, temp)
            before = nightly.probe_measures(Path(temp))
        # The number surface too: its one measure at its shards' level is a later run's.
        self.assertEqual(sorted(set(self.measured) - set(before)), ["beef", "merkle", "numbers"])
        took_by = {}
        for run, shards, charged, hours, budget in (
                ("48729042673", {"beef": [9, 9] + [8] * 9, "merkle": [7, 7], "rest": [4] * 3},
                 846, 13, 482),
                ("48742885680", {"beef": [9] * 7 + [8] * 5, "merkle": [7, 6], "rest": [4] * 3},
                 906, 14, 520)):
            # The run's own plan, by the measures it read: the readers' shards at their job's
            # limit pass the default bound alone, which is refused since, their hours named.
            old = self.rows(shards, before)
            self.assertEqual(sum(row["budget_minutes"] for row in old), charged, run)
            with self.assertRaisesRegex(SystemExit, rf"are budgeted {hours * 60} minutes, past "
                                                    rf"the bound of 720 \({hours} runner-hours"):
                nightly.probe_cut(old, None, nightly.PROBE_RUNNER_MINUTES)
            # By the minutes the two runs measured, every shard fits: nothing is left out.
            new = self.rows(shards, self.measured)
            self.assertEqual(nightly.probe_cut(new, None, nightly.PROBE_RUNNER_MINUTES),
                             (new, {}), run)
            self.assertEqual(sum(row["budget_minutes"] for row in new), budget, run)
            took = {(row["surface"], row["shard"]): row["job_minutes"]
                    for row in self.measure_rows(run)}
            for surface in ("beef", "merkle"):
                promised = sum(row["budget_minutes"] for row in new
                               if (surface, row["shard"]) in took and row["surface"] == surface)
                mine = [minutes for (s, _), minutes in took.items() if s == surface]
                self.assertGreaterEqual(promised, sum(mine), (run, surface))
                took_by.setdefault(surface, []).extend(mine)
        self.assertEqual({s: (len(v), int(min(v)), int(max(v))) for s, v in took_by.items()},
                         {"beef": (18, 10, 35), "merkle": (4, 6, 20)})

    def test_run_48744282387_keeps_its_number_shard_and_a_second_dispatch_runs_what_is_cut(self):
        # A diff of 10 mutants of the number surface and 209 of `rest` in 48 shards: both
        # were measured, and the bound itself cut it (72 mutants of `rest` left out). The
        # number surface keeps its shard; what `rest` loses is named, and the shards its
        # dispatch names fit the bound of a second run whole.
        matrix = self.rows({"numbers": [10], "rest": [5] * 17 + [4] * 31}, self.measured)
        self.assertEqual(sum(row["mutants"] for row in matrix), 219)
        kept, left = nightly.probe_cut(matrix, None, nightly.PROBE_RUNNER_MINUTES)
        self.assertEqual(Counter(row["surface"] for row in kept), {"numbers": 1, "rest": 27})
        self.assertEqual((sorted(left), left["rest"]["mutants"], left["rest"]["shards"]),
                         (["rest"], 84, [f"{i}/48" for i in range(27, 48)]))
        labels = ",".join(f"rest-{i}-48" for i in range(27, 48))
        named, others = nightly.named_shards(matrix, labels)
        self.assertEqual([row["shard"] for row in named], left["rest"]["shards"])
        self.assertEqual({s: out["mutants"] for s, out in others.items()},
                         {"numbers": 10, "rest": 125})
        self.assertEqual(nightly.probe_cut(named, None, nightly.PROBE_RUNNER_MINUTES),
                         (named, {}))

    def test_one_run_s_measures_alone_hold_the_minutes_the_other_run_took(self):
        # The replay above budgets a run by means its own shards are part of. Here each run
        # is budgeted by the other's shards alone: the sum promised holds the sum taken. Both
        # ran the number surface's tests at opt-level 0, so each is read at the level it ran
        # at (#1183: a measure is read at the level of the shards it is held against).
        runs = ("48392796420", "48407994849")
        figures = []
        for mine, other in (runs, runs[::-1]):
            with tempfile.TemporaryDirectory() as temp, \
                    patch.dict(nightly.SURFACE_BUILD_ENVIRONMENT, clear=True):
                shutil.copy(nightly.PROBE_MEASURES_DIR / f"run-{mine}.json", temp)
                alone = nightly.probe_measures(Path(temp))
            self.assertEqual({measure["runs"] == [mine] for measure in alone.values()}, {True})
            rows = self.measure_rows(other)
            promised = sum(nightly.probe_budget_minutes(row["surface"], row["mutants"], alone)
                           for row in rows)
            took = sum(row["job_minutes"] for row in rows)
            self.assertGreaterEqual(promised, took, (mine, other))
            figures.append((promised, round(took)))
        self.assertEqual(figures, [(285, 200), (308, 190)])

    def test_the_same_diff_charged_its_job_limits_is_refused_with_the_hours_it_needs(self):
        # The plan before the measures: sixty minutes a shard. The run kept twelve shards and
        # left 57 and 16 mutants of the number and script surfaces out; both are money groups,
        # so the same charge is now refused, the hours that hold the plan's shards named (21
        # since #514's shards of one stage-one set and the number surface's timeout of run
        # 50457975173; 18 at the row measured at opt-level 1, #1183; 17 at the row measured at
        # opt-level 0).
        self.assertEqual(sum(held["left_out"]["mutants"]
                             for held in self.recorded["recorded"].values()), 57 + 16)
        for measured in ({}, None):
            matrix, names = self.planned(measured)
            self.assertEqual({row["budget_minutes"] for row in matrix},
                             {nightly.PROBE_JOB_TIMEOUT_MINUTES})
            with self.assertRaises(SystemExit) as refused:
                nightly.probe_cut(matrix, names, nightly.PROBE_RUNNER_MINUTES)
            self.assertEqual(str(refused.exception),
                             "a probe funds its money groups whole and cuts none of their "
                             "shards: script 7 shards, numbers 14 shards are budgeted 1260 "
                             "minutes, past the bound of 720 (21 runner-hours hold them); "
                             "dispatch it with probe_runner_hours=21, or its shards in parts "
                             "with probe_shards")
            self.assertEqual(nightly.probe_cut(matrix, names, 21 * 60), (matrix, {}))

    # #514: the cut's and the dispatches' mechanics, by `rest`'s figures of 2026-12-09.
    @patch.dict(nightly.PROBE_RECORDED_SECONDS, {nightly.PROBE_REST: REST_BEFORE_514})
    def test_a_diff_that_does_not_fit_funds_the_money_groups_whole_and_names_what_it_cuts(self):
        # The run's number surface and a BEEF diff beside 400 mutants of the files no surface
        # names and 60 of the identity surface: the two money groups keep every shard, and
        # the hours left are shared between the other two.
        slots = nightly.uniform_slots
        listing = {"numbers": slots(214, 1), "beef": slots(40, 1), "identity": slots(60, 1),
                   "rest": slots(400, 1)}
        counts = {surface: len(v) for surface, v in listing.items()}
        files = {"numbers": ["src/primitives/number/mod.rs"], "beef": ["src/transaction/beef.rs"],
                 "identity": ["src/identity/client.rs"],
                 "rest": ["src/transaction/broadcaster.rs"]}
        matrix = nightly.shard_matrix(files, "probe", None, {}, None, counts,
                                      probe_listing=listing, probe_measured=self.measured)
        names = {surface: [f"{surface} {i}" for i in range(count)]
                 for surface, count in counts.items()}
        bound = nightly.PROBE_RUNNER_MINUTES
        self.assertGreater(sum(row["budget_minutes"] for row in matrix), bound)
        kept, left = nightly.probe_cut(matrix, names, bound)
        spent = sum(row["budget_minutes"] for row in kept)
        self.assertLessEqual(spent, bound)
        planned = Counter(row["surface"] for row in matrix)
        held = Counter(row["surface"] for row in kept)
        # No shard of a money group is cut; what is cut is the other groups' alone.
        self.assertEqual(nightly.PROBE_MONEY_SURFACES,
                         ("script", "beef", "merkle", "wire", "substrates", "numbers"))
        self.assertEqual((held["numbers"], held["beef"]), (planned["numbers"], planned["beef"]))
        self.assertEqual(sorted(left), ["identity", "rest"])
        for surface in ("identity", "rest"):
            mine = [row for row in matrix if row["surface"] == surface]
            # Each keeps its round-robin shards from 0, one at least, and no shard it leaves
            # out would still fit.
            self.assertEqual([row for row in kept if row["surface"] == surface],
                             mine[:held[surface]])
            self.assertGreaterEqual(held[surface], 1)
            self.assertGreater(spent + mine[held[surface]]["budget_minutes"], bound, surface)
            out = left[surface]
            self.assertEqual(out["shards"], [row["shard"] for row in mine[held[surface]:]])
            self.assertEqual(out["mutants"],
                             sum(row["mutants"] for row in mine[held[surface]:]))
            self.assertEqual(out["names"], sorted(
                name for i, name in enumerate(names[surface])
                if i % len(mine) >= held[surface]))
        # Raised by the dispatch's input, the bound holds every shard.
        self.assertEqual(nightly.probe_cut(matrix, names, 48 * 60), (matrix, {}))
        # A bound the money groups alone pass is refused, the hours that hold them named;
        # past the most the input allows, the refusal names the shards in parts.
        money = sum(row["budget_minutes"] for row in matrix
                    if row["surface"] in nightly.PROBE_MONEY_SURFACES)
        with self.assertRaisesRegex(SystemExit, rf"beef {planned['beef']} shards, numbers "
                                                rf"{planned['numbers']} shards are budgeted "
                                                rf"{money} minutes, past the bound of "
                                                rf"{money - 1} "):
            nightly.probe_cut(matrix, names, money - 1)
        self.assertEqual(nightly.probe_cut(matrix, names, money)[1].keys(), left.keys())
        huge = [dict(row, budget_minutes=60) for row in matrix
                if row["surface"] == "numbers"] * 600
        with self.assertRaisesRegex(SystemExit, "probe_runner_hours allows 96 at most: dispatch "
                                                "the plan's shards in parts with probe_shards$"):
            nightly.probe_cut(huge, None, 96 * 60)

    def test_a_cut_shares_the_minutes_left_by_each_surface_s_budgeted_minutes(self):
        # Ten shards of ten minutes beside ten of sixty under 300: one each (70), then each
        # surface's share of the 230 left by its budgeted minutes (a 90 of 630, b 540 of 630:
        # three shards each), then a shard more wherever one still fits (a twice).
        matrix = ([{"surface": "a", "shard": f"{i}/10", "mutants": 1, "budget_minutes": 10}
                   for i in range(10)]
                  + [{"surface": "b", "shard": f"{i}/10", "mutants": 1, "budget_minutes": 60}
                     for i in range(10)])
        kept, left = nightly.probe_cut(matrix, None, 300)
        self.assertEqual((Counter(row["surface"] for row in kept),
                          sum(row["budget_minutes"] for row in kept)), ({"a": 6, "b": 4}, 300))
        self.assertEqual({s: out["shards"][0] for s, out in left.items()},
                         {"a": "6/10", "b": "4/10"})

    def test_shards_at_their_job_limits_keep_the_money_groups_and_cut_the_rest(self):
        # Every shard at sixty minutes: the bound's twelve hours hold twelve. The number and
        # wire surfaces keep their nine, and `rest` the three left; until the money groups
        # were funded whole the twelve were shared (numbers 1, rest 9, wire 2).
        matrix = ([{"surface": "numbers", "shard": f"{i}/2", "mutants": 5} for i in range(2)]
                  + [{"surface": "rest", "shard": f"{i}/52", "mutants": 2} for i in range(52)]
                  + [{"surface": "wire", "shard": f"{i}/7", "mutants": 1} for i in range(7)])
        kept, left = nightly.probe_cut(matrix, None, 12 * 60)
        self.assertEqual(Counter(row["surface"] for row in kept),
                         {"numbers": 2, "rest": 3, "wire": 7})
        self.assertEqual({s: len(out["shards"]) for s, out in left.items()}, {"rest": 49})


class ProbePlanSaysItsBudget(unittest.TestCase):
    """The plan of a probe whose surface is measured: its shards charged by the measure, the
    bound an input the dispatch raises, the sentence its plan and its score print."""

    SCRIPT = {"fixed": 9.24, "per_mutant": 0.84, "shards": 8, "mutants": 68,
              "runs": ["48392796420", "48407994849"]}

    def setUp(self):
        self.diff = ProbeOfADiff705("test_705_a_diff_of_two_files_plans_their_mutants_in_one_shard")
        self.diff.setUp()
        self.addCleanup(self.diff.doCleanups)
        self.diff.fixture.git("checkout", "-q", "-b", "change")
        self.diff.edit("src/script/script.rs", "pub fn added() -> bool { true }\n")
        self.diff.edit("src/script/spend/flow.rs", "pub fn more() -> u8 { 1 }\n")
        self.diff.fixture.git("commit", "-q", "-am", "the pull request")
        self.diff.measured = {"script": dict(self.SCRIPT)}

    def test_a_measured_surface_s_fourteen_shards_fit_the_default_bound(self):
        self.diff.listed = {"script": 126}
        planned = self.diff.plan("beta")
        # Fourteen shards of nine: (9.24 + 9 * 0.84) * 3/2 = 25.2, 26 minutes each.
        self.assertEqual([(m["shard"], m["mutants"], m["budget_minutes"])
                          for m in planned["matrix"]], [(f"{i}/14", 9, 26) for i in range(14)])
        self.assertEqual(planned["probe_left_out"], {})
        cost = planned["probe_runner_minutes"]
        self.assertEqual({k: cost[k] for k in ("planned_shards", "shards", "budgeted",
                                               "planned_budget", "at_most", "bound", "margin",
                                               "measured", "unmeasured")},
                         {"planned_shards": 14, "shards": 14, "budgeted": 364,
                          "planned_budget": 364, "at_most": 840, "bound": 720,
                          "margin": [3, 2], "measured": {"script": self.SCRIPT},
                          "unmeasured": []})
        sentence = ("Runner minutes: budgeted 364 of the bound 720 (the default, 12 "
                    "runner-hours) for 14 shards: script 9.24 minutes a shard and 0.84 a "
                    "mutant, times 3/2 (the mean of 8 shards measured, 2 runs 48392796420, "
                    "48407994849); at most 840 by the 60-minute job limits.")
        self.assertIn(sentence, self.diff.printed.getvalue())
        self.assertEqual(nightly.runner_minutes_text(cost, stop=False), sentence)
        # The score's line: the surface ticked, the shard's own stop said.
        self.assertEqual(
            nightly.runner_minutes_text(cost, tick="`"),
            sentence.replace("script 9.24", "`script` 9.24").replace(
                "job limits.", "job limits, each stopping itself at 50."))

    def test_a_measured_money_group_past_the_bound_is_refused_and_the_input_raises_it(self):
        self.diff.listed = {"script": 400}
        # Forty shards of the interpreter by its measure pass the default bound: none is
        # cut, and the refusal names the hours the dispatch's input takes.
        with self.assertRaisesRegex(SystemExit, r"script 40 shards are budgeted 1080 minutes, "
                                                r"past the bound of 720 \(18 runner-hours hold "
                                                r"them\); dispatch it with "
                                                r"probe_runner_hours=18, or"):
            self.diff.plan("beta")
        # The bound stays an input: raised for the run, the same diff is planned whole.
        raised = self.diff.plan("beta", hours="18")
        self.assertEqual((len(raised["matrix"]), raised["probe_left_out"],
                          raised["probe_runner_minutes"]["bound"]), (40, {}, 18 * 60))

    def cut_plan(self):
        """The plan of a diff the default bound cuts, and the labels of the shards it leaves
        out as its dispatch names them."""
        # The same diff with 300 mutants of `src/transaction/broadcaster.rs` beside it, a file
        # no surface names: the interpreter's shard is kept, `rest` is cut, and the plan's
        # line names what is not judged and the dispatch that runs it alone.
        self.diff.edit("src/transaction/broadcaster.rs", "pub fn sent() -> bool { true }\n")
        self.diff.fixture.git("commit", "-q", "-am", "the pull request, more")
        self.diff.listed = {"script": 9, "rest": 300}
        self.diff.measured["rest"] = {"fixed": 10.0, "per_mutant": 1.0, "shards": 4,
                                      "mutants": 20, "runs": ["1"]}
        planned = self.diff.plan("beta")
        count = planned["probe_runner_minutes"]["planned_shards"] - 1
        kept = sum(m["surface"] == "rest" for m in planned["matrix"])
        return planned, ",".join(f"rest-{i}-{count}" for i in range(kept, count))

    def test_a_group_that_holds_no_money_code_past_the_bound_is_cut_and_its_dispatch_named(self):
        planned, labels = self.cut_plan()
        cost = planned["probe_runner_minutes"]
        kept = planned["matrix"]
        every = cost["planned_shards"]
        self.assertEqual([m["shard"] for m in kept if m["surface"] == "script"], ["0/1"])
        rest = [m for m in kept if m["surface"] == "rest"]
        count = every - 1
        self.assertEqual([m["shard"] for m in rest], [f"{i}/{count}" for i in range(len(rest))])
        self.assertLess(len(rest), count)
        self.assertLessEqual(cost["budgeted"], 720)
        self.assertGreater(cost["planned_budget"], 720)
        self.assertEqual(sorted(planned["probe_left_out"]), ["rest"])
        left = planned["probe_left_out"]["rest"]
        self.assertEqual(left["shards"], [f"{i}/{count}" for i in range(len(rest), count)])
        self.assertEqual((left["mutants"], len(left["names"])),
                         (300 - sum(m["mutants"] for m in rest),) * 2)
        printed = self.diff.printed.getvalue()
        self.assertIn(f"Runner minutes: budgeted {cost['budgeted']} of the bound 720 (the "
                      f"default, 12 runner-hours) for {len(kept)} of the {every} shards "
                      f"planned, which are budgeted {cost['planned_budget']}: script 9.24 ",
                      printed)
        self.assertIn(f" Left out by the bound, not judged: {left['mutants']} mutants of rest "
                      f"(shards ", printed)
        self.assertEqual(labels, ",".join(f"rest-{i}-{count}" for i in range(len(rest), count)))
        hours = math.ceil(cost["planned_budget"] / 60)
        self.assertGreater(hours, 12)
        self.assertIn(f" The dispatch that runs them alone: `gh workflow run nightly.yml --ref "
                      f"main -f mode=incremental -f probe_base={self.diff.fixture.base} -f "
                      f"probe_head={planned['commit']} -f probe_shards={labels}` (or the whole "
                      f"plan in one run: probe_runner_hours={hours}).", printed)
        self.assertEqual(self.diff.plan("beta", hours=str(hours))["probe_left_out"], {})

    # #514: the cut's and the dispatches' mechanics, by `rest`'s figures of 2026-12-09.
    @patch.dict(nightly.PROBE_RECORDED_SECONDS, {nightly.PROBE_REST: REST_BEFORE_514})
    def test_a_later_dispatch_runs_only_the_shards_an_earlier_bound_left_out(self):
        first, labels = self.cut_plan()
        # The dispatch the earlier plan printed: the same diff, the shards it left out alone.
        second = self.diff.plan("beta", shards=labels)
        left = first["probe_left_out"]["rest"]
        self.assertEqual([(m["surface"], m["shard"]) for m in second["matrix"]],
                         [("rest", shard) for shard in left["shards"]])
        self.assertEqual(second["shards"], len(left["shards"]))
        self.assertEqual(second["probe_left_out"], {})
        # What it was not asked to run is named as another dispatch's: the earlier run's shards.
        only = second["probe_only_shards"]
        self.assertEqual(only["named"], labels.split(","))
        self.assertEqual({s: out["shards"] for s, out in only["not_named"].items()},
                         {"script": ["0/1"],
                          "rest": [m["shard"] for m in first["matrix"] if m["surface"] == "rest"]})
        self.assertEqual(sum(out["mutants"] for out in only["not_named"].values())
                         + sum(m["mutants"] for m in second["matrix"]), 309)
        self.assertEqual((second["probe_base"]["diff_sha256"], second["probe_mutants"]),
                         (first["probe_base"]["diff_sha256"], first["probe_mutants"]))
        self.assertIn(f" Only the shards the dispatch names run (probe_shards): "
                      f"{', '.join(labels.split(','))}. Not named, another dispatch's: 9 "
                      f"mutants of script (shards 0/1).", self.diff.printed.getvalue())
        # Labels apart by spaces read the same; a label that is no shard of the plan, and an
        # input that names none, are refused beside the plan's shards.
        self.assertEqual(self.diff.plan("beta", shards=labels.replace(",", " "))["matrix"],
                         second["matrix"])
        count = len(first["matrix"]) + len(left["shards"]) - 1
        for text, named in (("rest-0-9,script-0-1", "rest-0-9"), (" , ", "no shard")):
            with self.assertRaises(SystemExit) as refused:
                self.diff.plan("beta", shards=text)
            self.assertEqual(str(refused.exception),
                             f"probe_shards names {named}: no shard of this plan, whose shards "
                             f"are script-0-1 to script-0-1, rest-0-{count} to "
                             f"rest-{count - 1}-{count}")
        # The input names a diff probe's shards alone.
        with self.assertRaisesRegex(SystemExit, "^probe_shards names the shards of a probe of "
                                                "a diff: dispatch it with probe_base$"):
            self.diff.plan(None, shards="script-0-1")

    # #514: the cut's and the dispatches' mechanics, by `rest`'s figures of 2026-12-09.
    @patch.dict(nightly.PROBE_RECORDED_SECONDS, {nightly.PROBE_REST: REST_BEFORE_514})
    def test_following_the_dispatches_a_plan_prints_runs_every_shard_once(self):
        # A diff whose left-out shards pass one more bound, and one more after it: each
        # dispatch of `probe_shards` keeps the leading shards it names, by their labels, and
        # names the others again, until none is left. Kept by index, the second run kept one
        # of the 97 shards it named and the third none, and that third run scored green.
        self.diff.edit("src/transaction/broadcaster.rs", "pub fn sent() -> bool { true }\n")
        self.diff.fixture.git("commit", "-q", "-am", "the pull request, more")
        self.diff.listed = {"script": 9, "rest": 1200}
        self.diff.measured["rest"] = {"fixed": 10.0, "per_mutant": 1.0, "shards": 4,
                                      "mutants": 20, "runs": ["1"]}
        planned = self.diff.plan("beta")
        self.assertEqual(planned["probe_runner_minutes"]["planned_shards"], 121)
        ran, kept_by_run = [m["label"] for m in planned["matrix"]], []
        left = planned["probe_left_out"]
        self.assertEqual((len(ran), len(left["rest"]["shards"])), (24, 97))
        def labels(out):
            return [f"{surface}-{shard.replace('/', '-')}" for surface, held in out.items()
                    for shard in held["shards"]]

        for _ in range(6):
            if not left:
                break
            named = labels(left)
            self.assertIn(f"-f probe_shards={','.join(named)}`", self.diff.printed.getvalue())
            run = self.diff.plan("beta", shards=",".join(named))
            kept = [m["label"] for m in run["matrix"]]
            left = run["probe_left_out"]
            # Each run judges the leading shards it was given and names the others again.
            self.assertEqual((kept, labels(left)),
                             (named[:len(kept)], named[len(kept):]))
            self.assertTrue(kept)
            self.assertLessEqual(run["probe_runner_minutes"]["budgeted"], 720)
            kept_by_run.append(len(kept))
            ran += kept
        self.assertEqual((kept_by_run, left), ([24, 24, 24, 24, 1], {}))
        self.assertEqual(sorted(ran), sorted(["script-0-1", *(f"rest-{i}-120"
                                                             for i in range(120))]))

    def test_the_dispatch_a_plan_prints_names_the_ref_its_run_is_on(self):
        # Outside a run the dispatch is on `main`; inside one, on the run's own ref.
        planned, labels = self.cut_plan()
        self.assertIn(" The dispatch that runs them alone: `gh workflow run nightly.yml --ref "
                      "main -f mode=incremental ", self.diff.printed.getvalue())
        self.diff.plan("beta", ref="a-line")
        self.assertIn(" The dispatch that runs them alone: `gh workflow run nightly.yml --ref "
                      "a-line -f mode=incremental ", self.diff.printed.getvalue())

    def test_a_plan_written_before_the_budget_keeps_its_words(self):
        cost = {"job_minutes": 60, "deadline_minutes": 50, "planned_shards": 17, "shards": 12,
                "at_most": 720, "stage_one_minutes": 30, "bound": 720,
                "bound_reason": "the default, 12 runner-hours"}
        self.assertEqual(nightly.runner_minutes_text(cost, tick="`"),
                         "Runner minutes: at most 720 (12 shards of a 60-minute job, each "
                         "stopping itself at 50), the bound 720 (the default, 12 "
                         "runner-hours).")


class ProbeNamesTheTestsThatCaught(unittest.TestCase):
    """A probe's record names, for each mutant a pass or a lone re-run caught, the tests
    libtest reported failed in the tool's log of it, and its score lists them. The tool's
    `outcomes.json` names no test and the log is not kept, so the shard reads the names when
    the pass ends. The three fates and their words are as they were."""

    def setUp(self):
        self.shard = ProbeOfADiffShard705("test_705_the_package_keeps_the_tool_s_missed_txt")
        self.shard.setUp()
        self.addCleanup(self.shard.doCleanups)
        self.w = self.shard.w

    def log(self, *tests, binary="bsv_rs-0123456789abcdef"):
        lines = "".join(f"test {name} ... FAILED\n" for name in tests)
        return (f"     Running `/runner/target/debug/deps/{binary} --skip=auth::`\n"
                f"running 9 tests\ntest some::other ... ok\n{lines}"
                f"test <b>markup</b> ... FAILED\ntest result: FAILED.\n")

    def test_the_log_s_failed_tests_and_its_last_binary_are_read(self):
        with tempfile.TemporaryDirectory() as temp:
            out = Path(temp)
            (out / "log").mkdir()
            names = [f"m::t{i}" for i in (3, 1, 7, 5, 2, 6, 4)]
            (out / "log" / "0.log").write_text(
                "     Running `/runner/target/debug/deps/earlier-00000000000000aa`\n"
                + self.log(*names, binary="script_num_514-fedcba9876543210"))
            # Five names at most, sorted, the count of all, the binary without its hash;
            # a line that is no test's path is not kept.
            self.assertEqual(nightly.caught_by(out, {"log_path": "log/0.log"}),
                             {"tests": ["m::t1", "m::t2", "m::t3", "m::t4", "m::t5"],
                              "failed": 7, "binary": "script_num_514"})
            (out / "log" / "1.log").write_text("the process ended by a signal\n")
            self.assertEqual(nightly.caught_by(out, {"log_path": "log/1.log"}),
                             {"tests": [], "failed": 0, "binary": None})
            self.assertIsNone(nightly.caught_by(out, {"log_path": "log/2.log"}))
            self.assertIsNone(nightly.caught_by(out, {}))
            # libtest writes ` - should panic` after the name of a `#[should_panic]` test
            # that failed: the name alone is kept.
            (out / "log" / "3.log").write_text(
                "     Running `/runner/target/debug/deps/bsv_rs-0123456789abcdef`\n"
                "test m::panics - should panic ... FAILED\n")
            self.assertEqual(nightly.caught_by(out, {"log_path": "log/3.log"}),
                             {"tests": ["m::panics"], "failed": 1, "binary": "bsv_rs"})

    def test_a_probe_s_record_names_the_tests_of_each_stage_and_of_a_re_run(self):
        a1, a2, b2 = (self.w.mutants[k]["name"] for k in ("a1", "a2", "b2"))
        self.w.logs = {("a1", 1): self.log("wire::tests::one"),
                       ("a2", 2): self.log("t_a::one", "t_a::two", binary="t_a-00112233445566ff"),
                       ("b2", 3): self.log("wire::tests::slow")}
        status, calls, metadata = self.w.run_night(night_plan=self.shard.diff_plan())
        held = {(s["stage"], name): tests for s in metadata["stages"]
                for name, tests in s.get("caught_by", {}).items()}
        self.assertEqual(held, {
            (1, a1): {"tests": ["wire::tests::one"], "failed": 1, "binary": "bsv_rs"},
            (2, a2): {"tests": ["t_a::one", "t_a::two"], "failed": 2, "binary": "t_a"}})
        self.assertTrue(all("caught_by" in s for s in metadata["stages"]))
        [rerun] = metadata["reruns"]
        self.assertEqual((rerun["mutant"], rerun["rerun"]["caught_by"]),
                         (b2, {"tests": ["wire::tests::slow"], "failed": 1,
                               "binary": "bsv_rs"}))
        artifact = Path(self.w.temp.name) / "artifact"
        nightly.package(argparse.Namespace(run=Path(self.w.temp.name) / "run", output=artifact))
        # No log is packaged: the names travel in the shard's record alone.
        self.assertEqual(list(artifact.rglob("*.log")), [])
        status, summary, markdown = self.shard.report(artifact)
        self.assertEqual({(k["mutant"], k["stage"]): k.get("caught_by")
                          for k in summary["stage_kills"]},
                         {(a1, "one"): held[(1, a1)], (a2, "two"): held[(2, a2)],
                          (b2, "rerun"): rerun["rerun"]["caught_by"]})
        self.assertIn("### Caught mutants and the tests that failed", markdown)
        self.assertIn(f"- `{a1}`: stage one, `wire::tests::one` (`bsv_rs`).", markdown)
        self.assertIn(f"- `{a2}`: stage two, `t_a::one`, `t_a::two` (`t_a`).", markdown)
        self.assertIn(f"- `{b2}`: its lone re-run, `wire::tests::slow` (`bsv_rs`).", markdown)
        self.assertNotIn("markup", markdown)
        # The fates' words are as they were: the survivor of both stages is MISSED, and the
        # probe of a diff is red on it.
        self.assertEqual((status, summary["errors"]), (1, B1_MISSED))
        self.assertIn(f"- MISSED `{self.w.B}` line 1: `{self.w.mutants['b1']['name']}` (its "
                      "span meets a changed line; survived stage one and stage two, the "
                      "shard's whole set)", markdown)
        self.assertIn("Judged at stage one 4; missed (confirmed) 1; not confirmed 0; timeouts "
                      "not re-run 0; not judged 0.", markdown)

    def test_a_kill_with_more_failed_tests_or_no_readable_log_says_so(self):
        many = [f"wire::tests::t{i}" for i in range(8)]
        self.w.logs = {("a1", 1): self.log(*many), ("a2", 2): "killed by a signal\n"}
        self.w.run_night(night_plan=self.shard.diff_plan())
        artifact = Path(self.w.temp.name) / "artifact"
        nightly.package(argparse.Namespace(run=Path(self.w.temp.name) / "run", output=artifact))
        status, summary, markdown = self.shard.report(artifact)
        a1, a2, b2 = (self.w.mutants[k]["name"] for k in ("a1", "a2", "b2"))
        self.assertIn(f"- `{a1}`: stage one, " + ", ".join(f"`{t}`" for t in many[:5])
                      + " and 3 more (`bsv_rs`).", markdown)
        self.assertIn(f"- `{a2}`: stage two, no test named as failed in its log.", markdown)
        self.assertIn(f"- `{b2}`: its lone re-run, its record names no test.", markdown)
        self.assertEqual(nightly.caught_lines({"stage_kills": [
            {"mutant": "m", "stage": "two",
             "caught_by": {"tests": [], "failed": 0, "binary": "t_a"}}]})[-1],
            "- `m`: stage two, no test named as failed in its log (the binary `t_a` ended "
            "without one).")

    def test_the_caught_section_is_bounded_and_says_how_many_more_and_where(self):
        # A step's summary holds one mebibyte: past CAUGHT_LINES rows the section counts the
        # rest and names the file that holds every row.
        self.assertEqual(nightly.CAUGHT_LINES, 500)

        def lines(count):
            return nightly.caught_lines({"stage_kills": [
                {"mutant": f"m{i}", "stage": "one",
                 "caught_by": {"tests": ["a::b"], "failed": 1, "binary": "bsv_rs"}}
                for i in range(count)]})

        whole = lines(nightly.CAUGHT_LINES)
        rows = [line for line in whole if line.startswith("- `m")]
        self.assertEqual((len(rows), rows[0], rows[-1], whole[-1]),
                         (nightly.CAUGHT_LINES, "- `m0`: stage one, `a::b` (`bsv_rs`).",
                          "- `m499`: stage one, `a::b` (`bsv_rs`).", rows[-1]))
        self.assertNotIn("more caught mutants", "\n".join(whole))
        cut = lines(nightly.CAUGHT_LINES + 3)
        self.assertEqual(cut[:-1], whole)
        self.assertEqual(cut[-1], "- and 3 more caught mutants, each in `stage_kills` of "
                                  "`mutation-summary.json`.")

    def test_a_record_s_names_in_another_form_are_not_put_on_the_scoreboard(self):
        good = {"tests": ["a::b"], "failed": 3, "binary": "bsv_rs"}
        self.assertEqual(nightly.read_catcher(good), good)
        self.assertEqual(nightly.read_catcher({"tests": [], "failed": 0, "binary": None}),
                         {"tests": [], "failed": 0, "binary": None})
        most = {**good, "failed": nightly.CAUGHT_FAILED_MOST}
        self.assertEqual(nightly.read_catcher(most), most)
        for bad in (None, [], "a::b", {**good, "tests": ["<img src=x>"]},
                    {**good, "tests": ["a b"]}, {**good, "tests": "a::b"},
                    {**good, "tests": [f"t{i}" for i in range(6)], "failed": 6},
                    {**good, "failed": 0}, {**good, "failed": "3"}, {**good, "failed": True},
                    {**good, "failed": 10**9}, {**good, "failed": nightly.CAUGHT_FAILED_MOST + 1},
                    {**good, "binary": "a`b"}, {**good, "binary": 7}):
            self.assertIsNone(nightly.read_catcher(bad), bad)
        # A score with no kill has no such section.
        self.assertEqual(nightly.caught_lines({"stage_kills": []}), [])
        self.w.logs = {("a1", 1): self.log("wire::tests::one")}
        self.w.run_night(night_plan=self.shard.diff_plan())
        record = Path(self.w.temp.name) / "run" / "run.json"
        metadata = json.loads(record.read_text())
        a1 = self.w.mutants["a1"]["name"]
        for stage in metadata["stages"]:
            if a1 in stage["caught_by"]:
                stage["caught_by"][a1] = {"tests": ["| a <table>"], "failed": 1, "binary": None}
        nightly.write_json(record, metadata)
        artifact = Path(self.w.temp.name) / "artifact"
        nightly.package(argparse.Namespace(run=Path(self.w.temp.name) / "run", output=artifact))
        status, summary, markdown = self.shard.report(artifact)
        self.assertNotIn("<table>", markdown)
        self.assertIn(f"- `{a1}`: stage one, its record names no test.", markdown)
        self.assertNotIn("caught_by", [k for k in summary["stage_kills"]
                                       if k["mutant"] == a1][0])

    def test_a_night_s_shard_and_its_score_are_as_they_were(self):
        self.w.logs = {("a1", 1): self.log("wire::tests::one"),
                       ("b2", 3): self.log("wire::tests::slow")}
        status, calls, metadata = self.w.run_night()
        self.assertEqual(len(metadata["reruns"]), 1)
        self.assertFalse(any("caught_by" in s for s in metadata["stages"]))
        self.assertFalse(any("caught_by" in r["rerun"] for r in metadata["reruns"]))
        artifact = Path(self.w.temp.name) / "artifact"
        nightly.package(argparse.Namespace(run=Path(self.w.temp.name) / "run", output=artifact))
        result = nightly.collect(artifact, None, {}, floor_files=False)
        self.assertFalse(any("caught_by" in k for k in result["stage_kills"]))


class ProbeScoreSaysWhatItDidNotRun(unittest.TestCase):
    """The score's line on a diff counts the diff's mutants by the plan's listing and says how
    many of them the shards that reported hold (run 48392796420 printed the second figure,
    192, as the diff's 265); a mutant the bound left out makes the probe red by that alone."""

    def setUp(self):
        self.shard = ProbeOfADiffShard705("test_705_the_package_keeps_the_tool_s_missed_txt")
        self.shard.setUp()
        self.addCleanup(self.shard.doCleanups)
        self.w = self.shard.w

    def test_the_mode_line_counts_the_diff_s_mutants_and_those_the_shards_reported(self):
        artifact = self.shard.packaged_diff()
        status, summary, markdown = self.shard.report(artifact)
        self.assertIn("Mode: a probe of the diff against beta (2 files, 4 mutants), from the "
                      "merge base", markdown)
        # The plan listed nine on the diff; the shards that reported hold four.
        status, summary, markdown = self.shard.report(
            artifact, mutants={"wire": 9},
            extra={"probe_left_out": {"wire": {"shards": ["1/2"], "mutants": 5,
                                               "names": ["v", "w", "x", "y", "z"]}}})
        self.assertIn("Mode: a probe of the diff against beta (2 files, 9 mutants on the diff, "
                      "4 of them candidates of the shards that reported), from the merge base",
                      markdown)
        self.assertIn("- `wire`: 9 mutants on the diff in 1 shard; caught 3, missed 1, timeout "
                      "0, unviable 0.", markdown)
        self.assertIn("not judged 5.", markdown)

    def test_a_stated_field_deletion_out_of_the_candidates_is_not_called_a_missing_shard(self):
        # The plan's listing counts a field deletion an `exclude_re` entry states; its shard
        # takes it out of its candidates (#705). Every shard reported and the bound left
        # nothing out, so the line says how many of the diff's mutants are candidates and
        # the probe is not red for it.
        field = {"file": self.w.A, "genre": "StructField",
                 "name": f"{self.w.A}:3:5: delete field x from struct S expression in f",
                 "span": {"start": {"line": 3, "column": 5}}}
        Path(".cargo").mkdir()
        Path(".cargo/mutants.toml").write_text(
            "exclude_re = [\n  '^src/wallet/wire/a\\.rs:3:5: delete field x from struct S "
            "expression in f$',\n]\n")
        status, calls, metadata = self.w.run_night(
            night_plan=self.shard.diff_plan(),
            listing=json.dumps([*self.w.mutants.values(), field]))
        self.assertEqual(metadata["stated"], [field["name"]])
        artifact = Path(self.w.temp.name) / "artifact"
        nightly.package(argparse.Namespace(run=Path(self.w.temp.name) / "run", output=artifact))
        status, summary, markdown = self.shard.report(
            artifact, matrix=[{"surface": "wire", "shard": "0/1", "mutants": 5}],
            mutants={"wire": 5})
        self.assertIn("Mode: a probe of the diff against beta (2 files, 5 mutants on the diff, "
                      "4 of them candidates of the shards that reported), from the merge base",
                      markdown)
        self.assertEqual((status, summary["errors"], summary["unfinished"]), (1, B1_MISSED, []))
        self.assertNotIn("left out by the bound", markdown)
        self.assertIn("not judged 0.", markdown)

    def test_the_score_prints_the_budget_its_plan_recorded(self):
        artifact = self.shard.packaged_diff()
        cost = {"job_minutes": 60, "deadline_minutes": 50, "planned_shards": 1, "shards": 1,
                "budgeted": 26, "planned_budget": 26, "at_most": 60, "stage_one_minutes": 30,
                "bound": 720, "bound_reason": "the default, 12 runner-hours", "margin": [3, 2],
                "measured": {"wire": {"fixed": 9.24, "per_mutant": 0.84, "shards": 8,
                                      "mutants": 68, "runs": ["48392796420"]}},
                "unmeasured": []}
        status, summary, markdown = self.shard.report(
            artifact, extra={"probe_runner_minutes": cost})
        self.assertIn("- Runner minutes: budgeted 26 of the bound 720 (the default, 12 "
                      "runner-hours) for 1 shard: `wire` 9.24 minutes a shard and 0.84 a "
                      "mutant, times 3/2 (the mean of 8 shards measured, 1 run 48392796420); "
                      "at most 60 by the 60-minute job limits, each stopping itself at 50.",
                      markdown)

    def test_a_mutant_the_bound_left_out_makes_the_probe_red_by_that_alone(self):
        artifact = self.shard.packaged_diff()
        left = {"wire": {"shards": ["1/2"], "mutants": 3, "names": ["x", "y", "z"]}}
        # The shards the plan kept all finished, and their numbering reads whole.
        status, summary, markdown = self.shard.report(artifact, extra={"probe_left_out": left})
        self.assertEqual((status, summary["passed"], summary["complete"]), (1, False, False))
        self.assertEqual(summary["errors"],
                         [*B1_MISSED, "3 mutants NOT JUDGED: left out by the bound"])
        self.assertIn("- NOT JUDGED: left out by the bound: 3 mutants of `wire` ("
                      "shards 1/2), not run:\n  - `x`\n  - `y`\n  - `z`", markdown)
        # The dispatch that runs the shard left out, by the head and the diff's merge base.
        self.assertIn("- The dispatch that runs them alone (`probe_shards`): `gh workflow run "
                      "nightly.yml --ref main -f mode=incremental -f probe_base=" + "b" * 40
                      + " -f probe_head=" + "c" * 40 + " -f probe_shards=wire-1-2`; its score "
                      "and this one are read as one by `nightly_mutants.py join`.", markdown)
        # Where none is left out the witness's missed mutant alone is what it is red for.
        status, summary, markdown = self.shard.report(artifact)
        self.assertEqual((status, summary["errors"]), (1, B1_MISSED))
        self.assertEqual(len(summary["survivors"]), 1)


class ProbeOfADiffEndsRedOnAMissedMutant(unittest.TestCase):
    """Run 48743024809 (2026-12-11, a pull request's diff of 102 mutants) ended with the
    conclusion success and one mutant MISSED, confirmed by stage two. A probe of a diff is
    red on a missed mutant since; a night's own rule, the file's floor, is unchanged."""

    def setUp(self):
        self.shard = ProbeOfADiffShard705("test_705_the_package_keeps_the_tool_s_missed_txt")
        self.shard.setUp()
        self.addCleanup(self.shard.doCleanups)
        self.w = self.shard.w

    def test_one_confirmed_missed_mutant_ends_a_diff_probe_red_and_a_night_as_before(self):
        # The witness: four mutants, one a survivor of stage one and of stage two (b1).
        status, summary, markdown = self.shard.report(self.shard.packaged_diff())
        self.assertEqual(summary["probe_totals"], {"stage_one": 4, "missed": 1,
                                                   "not_confirmed": 0, "not_rerun": 0,
                                                   "not_judged": 0})
        self.assertEqual((status, summary["passed"], summary["errors"]),
                         (1, False, ["1 mutant MISSED (confirmed)"]))
        self.assertIn(f"- MISSED `{self.w.B}` line 1: `{self.w.mutants['b1']['name']}`", markdown)
        self.assertIn("- 1 mutant MISSED (confirmed)\n", markdown)
        self.assertIn(RED_WHILE, markdown)
        self.assertNotIn("fails nothing", markdown)
        # With the survivor caught the same probe is green.
        os.chdir(self.w.temp.name)
        shutil.rmtree(Path(self.w.temp.name) / "run")
        shutil.rmtree(Path(self.w.temp.name) / "artifact")
        caught = self.shard.packaged_diff(plan=dict(self.w.PLAN, b1=("CaughtMutant", None, None)))
        status, summary, markdown = self.shard.report(caught)
        self.assertEqual((status, summary["passed"], summary["errors"]), (0, True, []))
        self.assertIn("- No mutant missed.\n", markdown)

    def test_a_night_s_missed_mutant_above_its_file_s_floor_fails_nothing_as_before(self):
        # The same witness as a night's shard: b1 missed, its file at 50 percent, its floor 50.
        night = TwoStageConfirmation705("test_705_no_survivor_of_stage_one_runs_no_stage_two")
        night.setUp()
        self.addCleanup(night.doCleanups)
        artifact, where = night.packaged(), Path(night.temp.name)
        nightly.write_json(where / "ratchets.json", {"mutation_floors": {night.B: {
            "percent": 50, "issue": "https://github.com/Calhooon/bsv-rs/issues/602"}}})
        output = where / "summary.json"
        with patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": ""}), \
                patch("sys.stdout", new=io.StringIO()):
            status = nightly.report(argparse.Namespace(
                input=artifact, output=output, expected_shards=None,
                floors=where / "ratchets.json", commit=None, plan=None))
        summary = json.loads(output.read_text())
        self.assertEqual((status, summary["passed"], summary["errors"]), (0, True, []))
        self.assertEqual([(row["file"], row["missed"], row["passed"]) for row in summary["files"]],
                         [(night.A, 0, True), (night.B, 1, True)])


class ProbeOfNamedShardsAndItsJoin(unittest.TestCase):
    """A dispatch of `probe_shards` runs the shards an earlier run's bound left out and no
    other; its score says which, is not red for the shards it was not given, and `join`
    reads the two scores as one in the scoreboard's own lines."""

    LEFT = {"wire": {"shards": ["1/2"], "mutants": 3, "names": ["x", "y", "z"]}}
    ONLY = {"named": ["wire-1-2"], "not_named": {"wire": {"shards": ["0/2"], "mutants": 4}}}

    def setUp(self):
        self.shard = ProbeOfADiffShard705("test_705_the_package_keeps_the_tool_s_missed_txt")
        self.shard.setUp()
        self.addCleanup(self.shard.doCleanups)
        self.w = self.shard.w
        self.caught = dict(self.w.PLAN, b1=("CaughtMutant", None, None))

    def run_as(self, shard, plan=None, level=None):
        """The witness's shard run again as `shard` of two and packaged; `level` the opt-level
        its record says its tests ran at, where given."""
        where = Path(self.w.temp.name)
        for old in ("run", "artifact"):
            shutil.rmtree(where / old, ignore_errors=True)
        artifact = self.shard.packaged_diff(plan=plan or self.caught)
        manifest = artifact / "run" / "run.json"
        metadata = json.loads(manifest.read_text())
        metadata["shard"] = shard
        if level is not None:
            metadata["test_opt_level"] = level
        nightly.write_json(manifest, metadata)
        return artifact

    def scores(self, second_plan=None, second_level=None):
        """The earlier run's score (shard 0/2, shard 1/2 left out by its bound) and the later
        run's (the dispatch of shard 1/2 alone), with their summaries' paths."""
        where, found = Path(self.w.temp.name), []
        for run, shard, extra, plan, level in (
                ("11", "0/2", {"probe_left_out": self.LEFT}, None, None),
                ("12", "1/2", {"probe_only_shards": self.ONLY}, second_plan, second_level)):
            artifact = self.run_as(shard, plan, level)
            status, summary, markdown = self.shard.report(
                artifact, matrix=[{"surface": "wire", "shard": shard,
                                   "mutants": 4 if shard == "0/2" else 3}],
                mutants={"wire": 7}, extra=extra)
            summary["run_id"] = run
            nightly.write_json(where / f"summary-{run}.json", summary)
            found.append((status, summary, markdown, where / f"summary-{run}.json"))
        return found

    def joined(self, paths, output=None):
        with patch.dict(os.environ, {"GITHUB_REF_NAME": ""}), \
                patch("sys.stdout", new=io.StringIO()) as printed:
            status = nightly.join(argparse.Namespace(summary=paths, output=output))
        return status, printed.getvalue()

    def test_a_run_of_named_shards_is_not_red_for_the_shards_it_was_not_given(self):
        (first_status, first, first_text, _), (status, second, markdown, _) = self.scores()
        # The earlier run: red on what its bound left out and on nothing else, the part of the
        # surface it judged no fault of its evidence.
        self.assertEqual((first_status, first["errors"]),
                         (1, ["3 mutants NOT JUDGED: left out by the bound"]))
        self.assertIn("- No mutant missed in the shards this run judged; the plan's other "
                      "shards named above were not judged here, so this alone is no clean pass "
                      "of the diff.", first_text)
        # The second: green on its own shard, and it says it is a part.
        self.assertEqual((status, second["passed"], second["errors"]), (0, True, []))
        self.assertEqual(second["probe_only_shards"], self.ONLY)
        self.assertEqual(second["probe_shards"],
                         [{"surface": "wire", "shard": "1/2", "mutants": 3}])
        self.assertIn("- ONLY THE SHARDS NAMED (`probe_shards`): wire-1-2. The plan's other "
                      "shards are another dispatch's, neither run nor judged here: 4 mutants "
                      "of `wire` (shards 0/2). This score and that run's are read as one by "
                      "`nightly_mutants.py join`.", markdown)
        self.assertIn("- No mutant missed in the shards this run judged", markdown)
        self.assertNotIn("incomplete or inconsistent shards", markdown)
        # A group whose every shard is another dispatch's has mutants on the diff: it is not
        # said to have none.
        where = Path(self.w.temp.name)
        only = {"named": ["wire-1-2"],
                "not_named": {"script": {"shards": ["0/1"], "mutants": 5},
                              "wire": {"shards": ["0/2"], "mutants": 4}}}
        status, _, markdown = self.shard.report(
            where / "artifact", matrix=[{"surface": "wire", "shard": "1/2", "mutants": 3}],
            mutants={"wire": 7, "script": 5},
            extra={"probe_only_shards": only,
                   "files": {"script": ["src/script/script.rs"],
                             "wire": [self.w.A, self.w.B]}})
        self.assertEqual(status, 0)
        self.assertIn("- `script`: 5 mutants on the diff, no shard of it in this run.", markdown)
        self.assertNotIn("no mutant on the diff", markdown)

    def test_the_join_reads_the_two_scores_as_one_in_the_scoreboard_s_lines(self):
        (_, first, _, one), (_, second, _, two) = self.scores()
        output = Path(self.w.temp.name) / "joined.json"
        status, printed = self.joined([one, two], output)
        self.assertEqual(status, 0)
        joined = json.loads(output.read_text())
        self.assertEqual((joined["joined"], joined["passed"], joined["errors"]),
                         (["11", "12"], True, []))
        # The totals are the two scores' summed; nothing is left not judged.
        self.assertEqual(joined["probe_totals"],
                         {"stage_one": 8, "missed": 0, "not_confirmed": 0, "not_rerun": 0,
                          "not_judged": 0})
        self.assertIn("## Mutation probe, joined\n\nMode: a probe of the diff against beta "
                      "(from the merge base `" + "b" * 40 + "`) at `" + "c" * 40 + "`, read as "
                      "one from 2 runs: 11, 12.\n", printed)
        self.assertIn("\nJudged at stage one 8; missed (confirmed) 0; not confirmed 0; timeouts "
                      "not re-run 0; not judged 0.\n", printed)
        self.assertIn("- Every mutant of the plan is judged across the runs and none is red.",
                      printed)
        self.assertEqual(output.with_suffix(".md").read_text(), printed)
        # The earlier score alone: its shard left out is in no run, named with its dispatch.
        status, printed = self.joined([one])
        self.assertEqual(status, 1)
        self.assertIn("- NOT JUDGED: `wire` shards 1/2 are in no run; the dispatch that runs "
                      "them alone: `gh workflow run nightly.yml --ref main -f mode=incremental "
                      "-f probe_base=" + "b" * 40 + " -f probe_head=" + "c" * 40
                      + " -f probe_shards=wire-1-2`.", printed)
        self.assertIn("- 3 mutants NOT JUDGED: in no run's shards", printed)
        self.assertIn("not judged 3.", printed)

    def test_1183_the_join_refuses_two_runs_whose_tests_ran_at_two_opt_levels(self):
        (_, first, _, one), (_, second, _, two) = self.scores(second_level="1")
        # Each score says the level its surface's shards ran at, read from their records.
        self.assertEqual((first["test_opt_levels"], second["test_opt_levels"]),
                         ({"wire": "0"}, {"wire": "1"}))
        with self.assertRaises(SystemExit) as refused:
            self.joined([one, two])
        self.assertEqual(str(refused.exception),
                         "these scores are not one probe's: `wire` ran its tests at opt-levels "
                         "0, 1 in the runs: one score joins no two levels")
        # A score written before the level was recorded ran at the profile's own: it joins a
        # run at that level, and refuses one at another.
        for level, joins in (("0", True), ("1", False)):
            with self.subTest(level=level):
                (_, _, _, one), (_, _, _, two) = self.scores(second_level=level)
                old = json.loads(one.read_text())
                del old["test_opt_levels"]
                nightly.write_json(one, old)
                if joins:
                    self.assertEqual(self.joined([one, two])[0], 0)
                else:
                    with self.assertRaises(SystemExit):
                        self.joined([one, two])

    def test_the_join_is_red_on_a_mutant_the_second_run_missed(self):
        (_, _, _, one), (status, second, _, two) = self.scores(second_plan=dict(self.w.PLAN))
        self.assertEqual((status, second["errors"]), (1, ["1 mutant MISSED (confirmed)"]))
        status, printed = self.joined([one, two])
        self.assertEqual(status, 1)
        self.assertIn(f"- MISSED `{self.w.B}` line 1: `{self.w.mutants['b1']['name']}`", printed)
        self.assertIn("- run 12: 1 mutant MISSED (confirmed)", printed)
        self.assertIn("missed (confirmed) 1;", printed)

    def test_scores_that_are_not_one_probe_s_are_refused(self):
        (_, first, _, one), (_, second, _, two) = self.scores()
        where = Path(self.w.temp.name)

        def refused(change, words):
            other = dict(second)
            change(other)
            nightly.write_json(where / "other.json", other)
            with self.assertRaises(SystemExit) as stop:
                self.joined([one, where / "other.json"])
            self.assertEqual(str(stop.exception), f"these scores are not one probe's: {words}")

        refused(lambda score: score.update(commit="d" * 40),
                "run 12 measured another commit, diff or listing than run 11")
        refused(lambda score: score.update(probe_base=dict(score["probe_base"],
                                                           diff_sha256="0" * 64)),
                "run 12 measured another commit, diff or listing than run 11")
        refused(lambda score: score.update(probe_shards=first["probe_shards"]),
                "judged by two of the runs: wire 0/2")
        refused(lambda score: score.pop("probe_shards"),
                "run 12: no probe's score with its shards")
        refused(lambda score: score.pop("probe_surfaces"),
                "run 12: no probe's score with its shards")
        # A score that cannot be read is refused in words too.
        with self.assertRaisesRegex(SystemExit, "^these scores are not one probe's: .*No such "
                                                "file"):
            self.joined([one, where / "absent.json"])
        (where / "other.json").write_text("not json")
        with self.assertRaisesRegex(SystemExit, "^these scores are not one probe's: "):
            self.joined([one, where / "other.json"])
        refused(lambda score: score.update(probe_shards=[{"surface": "wire", "shard": "1/3",
                                                          "mutants": 3}]),
                "a surface in shards of two counts: the runs planned it apart")


class NamedShardsAreCutByTheirLabels(unittest.TestCase):
    """A dispatch of `probe_shards` hands the bound a part of a surface's shards, which begins
    at any index, so the cut keeps and leaves out by the shard's label. Kept by index, shards
    27 to 47 of 48 under a bound that holds ten kept none of them, and two named shards of
    the interpreter beside twenty-eight of `rest` were cut while `rest` kept its own."""

    @staticmethod
    def rows(surface, count, mutants, minutes):
        return [{"surface": surface, "shard": f"{i}/{count}", "label": f"{surface}-{i}-{count}",
                 "mutants": mutants, "budget_minutes": minutes} for i in range(count)]

    def test_named_shards_past_the_bound_keep_the_leading_ones_named_and_name_the_others(self):
        # Shards 27 to 47 of 48 named, thirty minutes each, under a bound that holds ten.
        matrix = self.rows("rest", 48, 4, 30)
        named, _ = nightly.named_shards(matrix, ",".join(f"rest-{i}-48" for i in range(27, 48)))
        kept, left = nightly.probe_cut(named, None, 300)
        self.assertEqual([row["shard"] for row in kept], [f"{i}/48" for i in range(27, 37)])
        self.assertEqual((left["rest"]["shards"], left["rest"]["mutants"]),
                         ([f"{i}/48" for i in range(37, 48)], 44))
        # A left-out mutant is named by its shard's own index, whatever its place in the part.
        names = {"rest": [f"rest {i}" for i in range(192)]}
        self.assertEqual(nightly.probe_cut(named, names, 300)[1]["rest"]["names"],
                         sorted(f"rest {i}" for i in range(192) if i % 48 >= 37))

    def test_named_shards_of_a_money_group_are_never_cut_beside_another_group_s(self):
        # Two of the interpreter's shards named beside twenty-eight of `rest` that pass the
        # bound: the interpreter's are funded whole, `rest` takes the minutes left.
        matrix = self.rows("script", 14, 9, 26) + self.rows("rest", 48, 4, 30)
        text = "script-12-14,script-13-14," + ",".join(f"rest-{i}-48" for i in range(20, 48))
        named, _ = nightly.named_shards(matrix, text)
        kept, left = nightly.probe_cut(named, None, 720)
        self.assertEqual([row["shard"] for row in kept if row["surface"] == "script"],
                         ["12/14", "13/14"])
        self.assertEqual(sorted(left), ["rest"])
        self.assertEqual([row["shard"] for row in kept if row["surface"] == "rest"],
                         [f"{i}/48" for i in range(20, 20 + (720 - 52) // 30)])
        self.assertEqual(left["rest"]["shards"], [f"{i}/48" for i in range(42, 48)])

    def test_named_shards_of_a_money_group_past_the_bound_are_refused_and_never_cut(self):
        matrix = self.rows("script", 40, 9, 26)
        named, _ = nightly.named_shards(matrix, ",".join(f"script-{i}-40" for i in range(10, 40)))
        with self.assertRaises(SystemExit) as refused:
            nightly.probe_cut(named, None, 720)
        self.assertEqual(str(refused.exception),
                         "a probe funds its money groups whole and cuts none of their shards: "
                         "script 30 shards are budgeted 780 minutes, past the bound of 720 (13 "
                         "runner-hours hold them); dispatch it with probe_runner_hours=13, or "
                         "its shards in parts with probe_shards")

    def test_a_bound_that_holds_no_shard_is_refused_with_the_bound_that_holds_one(self):
        # Two groups a cut may touch, neither's leading shard inside the bound: every shard
        # would be left out and the run would judge nothing. The refusal names the shard a
        # bound reaches before any other (a surface's shards are kept from its leading one)
        # and the minutes that hold it; under those the plan keeps that shard.
        matrix = ([dict(row, budget_minutes=minutes)
                   for row, minutes in zip(self.rows("identity", 2, 5, 0), (40, 30))]
                  + self.rows("rest", 2, 4, 35))
        with self.assertRaises(SystemExit) as refused:
            nightly.probe_cut(matrix, None, 20)
        self.assertEqual(str(refused.exception),
                         "a probe's bound of 20 minutes holds no shard of this plan, so the run "
                         "would judge nothing: the shard a bound reaches before any other, "
                         "rest-0-2, is budgeted 35 minutes; a bound of 35 minutes holds it "
                         "(probe_runner_hours=12)")
        kept, left = nightly.probe_cut(matrix, None, 35)
        self.assertEqual([row["label"] for row in kept], ["rest-0-2"])
        self.assertEqual({s: out["shards"] for s, out in left.items()},
                         {"identity": ["0/2", "1/2"], "rest": ["1/2"]})
        # A shard budgeted past an hour is held by the hours that hold it.
        with self.assertRaisesRegex(SystemExit, r"rest-0-1, is budgeted 150 minutes; a bound "
                                                r"of 150 minutes holds it "
                                                r"\(probe_runner_hours=12\)$"):
            nightly.probe_cut(self.rows("rest", 1, 4, 150), None, 100)
        with self.assertRaisesRegex(SystemExit, r"\(probe_runner_hours=13\)$"):
            nightly.probe_cut(self.rows("rest", 1, 4, 750), None, 100)


class APlanWithMutantsAndNoShardIsRed(unittest.TestCase):
    """A probe that judged nothing is green only where its plan lists no mutant. A plan that
    lists some and holds no shard is red on each, whatever emptied it: a run that followed
    the dispatches a plan printed once ended green on such a plan, 960 mutants left out."""

    def setUp(self):
        self.shard = ProbeOfADiffShard705("test_705_the_package_keeps_the_tool_s_missed_txt")
        self.shard.setUp()
        self.addCleanup(self.shard.doCleanups)
        self.empty = Path(self.shard.w.temp.name) / "empty-artifact"
        self.empty.mkdir()

    def test_a_plan_that_holds_no_shard_and_left_mutants_out_is_red(self):
        left = {"wire": {"shards": ["0/2", "1/2"], "mutants": 7, "names": list("abcdefg")}}
        status, summary, markdown = self.shard.report(self.empty, matrix=[], mutants={"wire": 7},
                                                      extra={"probe_left_out": left})
        self.assertEqual((status, summary["passed"], summary["complete"], summary["errors"]),
                         (1, False, False, ["7 mutants NOT JUDGED: left out by the bound"]))
        self.assertNotIn("the probe is green", markdown)
        self.assertIn("- No shard ran: none of the diff's 7 mutants is judged, and the probe is "
                      "red.", markdown)
        self.assertIn("not judged 7.", markdown)
        self.assertIn("- 7 mutants NOT JUDGED: left out by the bound\n", markdown)

    def test_a_plan_that_lists_mutants_and_holds_no_shard_is_red_whatever_emptied_it(self):
        # No bound's cut is recorded and no shard is another dispatch's: the plan lists seven
        # mutants and holds no shard all the same, and the score is red on the seven.
        status, summary, markdown = self.shard.report(self.empty, matrix=[], mutants={"wire": 7})
        self.assertEqual((status, summary["passed"], summary["complete"], summary["errors"]),
                         (1, False, False, ["7 mutants NOT JUDGED: the plan holds no shard"]))
        self.assertEqual(summary["probe_totals"], {"stage_one": 0, "missed": 0,
                                                   "not_confirmed": 0, "not_rerun": 0,
                                                   "not_judged": 7})
        self.assertNotIn("the probe is green", markdown)
        self.assertIn("- `wire`: 7 mutants on the diff, no shard of it in this run.", markdown)
        # The same plan listing no mutant is green, as it was.
        status, summary, markdown = self.shard.report(self.empty, matrix=[], mutants={"wire": 0})
        self.assertEqual((status, summary["passed"], summary["errors"]), (0, True, []))
        self.assertIn("- The diff's lines meet no mutant: no shard ran and nothing is judged; "
                      "the probe is green.", markdown)

    def test_a_file_probe_that_lists_mutants_and_holds_no_shard_is_red(self):
        status, summary, markdown = self.shard.file_report(self.empty, [], {"wire": 3})
        self.assertEqual((status, summary["passed"], summary["errors"]),
                         (1, False, ["3 mutants NOT JUDGED: the plan holds no shard"]))
        self.assertIn("- `wire`: 3 mutants of the file and no shard; nothing is judged and the "
                      "probe is red.", markdown)
        self.assertNotIn("the probe is green", markdown)


class AProbeOfAFileRunsWhole(unittest.TestCase):
    """A probe of a file is judged by the file's floor, a figure of all its mutants, which a
    part of its shards cannot judge. So `probe_shards` with `probe_file` is refused at the
    input; a cut of a file names the dispatch that runs it whole; and the refusal of a money
    group's file names its hours alone. A file probe in two named parts once joined to green
    with a missed mutant under the file's floor."""

    IDENTITY = "src/identity/client.rs"

    def setUp(self):
        self.diff = ProbeOfADiff705("test_705_a_diff_of_two_files_plans_their_mutants_in_one_shard")
        self.diff.setUp()
        self.addCleanup(self.diff.doCleanups)
        # A file of a group the bound may cut: the identity surface's.
        source = self.diff.repo / self.IDENTITY
        source.parent.mkdir()
        source.write_text("fn resolve() {}\n")
        self.diff.fixture.git("add", self.IDENTITY)
        self.diff.fixture.git("commit", "-q", "-m", "an identity file")
        self.diff.measured = {"identity": {"fixed": 4.53, "per_mutant": 0.365, "shards": 8,
                                           "mutants": 48, "runs": ["1"]},
                              "script": dict(ProbePlanSaysItsBudget.SCRIPT)}

    def test_probe_shards_with_a_probe_of_a_file_is_refused_at_the_input(self):
        self.diff.listed = {"identity": 900, "script": 126}
        for file, label in ((self.IDENTITY, "identity-55-90"),
                            ("src/script/script.rs", "script-0-14")):
            with self.assertRaises(SystemExit) as refused:
                self.diff.plan(None, probe=file, shards=label)
            self.assertEqual(str(refused.exception),
                             "probe_shards names the shards of a probe of a diff: dispatch it "
                             "with probe_base (a probe of a file is judged by the file's floor, "
                             "which a part of its shards cannot judge: it runs whole, under "
                             "probe_runner_hours where its bound cuts it)")
        # Nothing was listed and no plan written: the refusal is the input's.
        self.assertEqual(self.diff.listings, [])

    def test_a_file_probe_its_bound_cuts_names_the_dispatch_that_runs_the_file_whole(self):
        self.diff.listed = {"identity": 900}
        planned = self.diff.plan(None, probe=self.IDENTITY)
        cost = planned["probe_runner_minutes"]
        self.assertEqual((cost["planned_shards"], cost["shards"], cost["planned_budget"]),
                         (90, 55, 1170))
        self.assertEqual(planned["probe_left_out"]["identity"]["mutants"], 350)
        printed = self.diff.printed.getvalue()
        self.assertIn(" Left out by the bound, not judged: 350 mutants of identity (shards "
                      "55/90, ", printed)
        self.assertIn(f" A probe of a file runs whole: the dispatch that holds it is `gh "
                      f"workflow run nightly.yml --ref main -f mode=incremental -f "
                      f"commit={planned['commit']} -f probe_file={self.IDENTITY} -f "
                      f"probe_runner_hours=20`.\n", printed)
        self.assertNotIn("probe_shards", printed)
        # The dispatch it names holds the file whole.
        whole = self.diff.plan(None, probe=self.IDENTITY, hours="20")
        self.assertEqual((len(whole["matrix"]), whole["probe_left_out"]), (90, {}))
        # A file no hours the input allows can hold says so, and names no dispatch.
        self.diff.listed = {"identity": 9000}
        self.diff.plan(None, probe=self.IDENTITY)
        printed = self.diff.printed.getvalue()
        self.assertIn(" A probe of a file runs whole, and no probe_runner_hours the input "
                      "allows (96 at most) holds this one.\n", printed)
        self.assertNotIn("gh workflow run", printed)

    def test_a_money_group_s_file_past_its_bound_is_refused_with_its_hours_alone(self):
        self.diff.listed = {"script": 400}
        with self.assertRaises(SystemExit) as refused:
            self.diff.plan(None, probe="src/script/script.rs")
        self.assertEqual(str(refused.exception),
                         "a probe funds its money groups whole and cuts none of their shards: "
                         "script 40 shards are budgeted 1080 minutes, past the bound of 720 (18 "
                         "runner-hours hold them); dispatch it with probe_runner_hours=18")
        self.diff.listed = {"script": 4000}
        with self.assertRaises(SystemExit) as refused:
            self.diff.plan(None, probe="src/script/script.rs")
        self.assertEqual(str(refused.exception),
                         "a probe funds its money groups whole and cuts none of their shards: "
                         "script 400 shards are budgeted 10800 minutes, past the bound of 720 "
                         "(180 runner-hours hold them); probe_runner_hours allows 96 at most: a "
                         "probe of a file runs whole, so no dispatch holds this one")
        # The same shards of a diff are still offered in parts.
        self.diff.fixture.git("checkout", "-q", "-b", "change")
        self.diff.edit("src/script/script.rs", "pub fn added() -> bool { true }\n")
        self.diff.fixture.git("commit", "-q", "-am", "the pull request")
        with self.assertRaisesRegex(SystemExit, "probe_runner_hours allows 96 at most: dispatch "
                                                "the plan's shards in parts with probe_shards$"):
            self.diff.plan("beta")


class AProbeOfAFileIsJudgedByItsFloor(unittest.TestCase):
    """The score of a probe of a file: whole, a missed mutant is judged by the file's floor,
    as a night's is; cut by its bound it judges no floor, is red on what the bound left out
    and names the dispatch that runs the file whole; and it is no part of a join."""

    COST = {"job_minutes": 60, "deadline_minutes": 50, "planned_shards": 2, "shards": 1,
            "budgeted": 450, "planned_budget": 900, "at_most": 60, "stage_one_minutes": 30,
            "bound": 720, "bound_reason": "the default, 12 runner-hours", "margin": [3, 2],
            "measured": {}, "unmeasured": ["wire"]}

    def setUp(self):
        self.shard = ProbeOfADiffShard705("test_705_the_package_keeps_the_tool_s_missed_txt")
        self.shard.setUp()
        self.addCleanup(self.shard.doCleanups)
        self.w = self.shard.w

    def packaged(self, shard="0/1", plan=None):
        """The witness run as a probe of its file and packaged, its record's shard `shard`."""
        where = Path(self.w.temp.name)
        self.w.run_night(night_plan=self.shard.file_plan(), plan=plan or dict(self.w.PLAN))
        artifact = where / "artifact"
        nightly.package(argparse.Namespace(run=where / "run", output=artifact))
        manifest = artifact / "run" / "run.json"
        metadata = json.loads(manifest.read_text())
        metadata["shard"] = shard
        nightly.write_json(manifest, metadata)
        return artifact

    def test_a_whole_file_probe_judges_a_missed_mutant_by_its_floor(self):
        # The witness whole: b1 survives both stages, its file at 50 percent. Under the
        # default floor of 80 the floor's error and no other; with a floor of 50, green, the
        # missed mutant listed.
        one = [{"surface": "wire", "shard": "0/1", "mutants": 4}]
        artifact = self.packaged()
        status, summary, _ = self.shard.file_report(artifact, one, {"wire": 4})
        self.assertEqual((status, summary["errors"]),
                         (1, [f"{self.w.B}: below 80% or no viable mutants"]))
        self.assertEqual(len(summary["survivors"]), 1)
        floors = {"mutation_floors": {self.w.B: {
            "percent": 50, "issue": "https://github.com/Calhooon/bsv-rs/issues/602"}}}
        status, summary, markdown = self.shard.file_report(artifact, one, {"wire": 4},
                                                           floors=floors)
        self.assertEqual((status, summary["passed"], summary["errors"]), (0, True, []))
        self.assertEqual([row["mutant"] for row in summary["survivors"]],
                         [self.w.mutants["b1"]["name"]])
        self.assertIn(f"- MISSED `{self.w.B}` line 1: `{self.w.mutants['b1']['name']}`", markdown)

    def test_a_file_probe_its_bound_cut_is_red_and_names_the_dispatch_of_the_file_whole(self):
        left = {"wire": {"shards": ["1/2"], "mutants": 3, "names": ["x", "y", "z"]}}
        status, summary, markdown = self.shard.file_report(
            self.packaged("0/2"), [{"surface": "wire", "shard": "0/2", "mutants": 4}],
            {"wire": 7}, extra={"probe_left_out": left, "probe_runner_minutes": self.COST})
        # A part of the file's shards judges no floor: the run is red on what was left out.
        self.assertEqual((status, summary["passed"], summary["errors"]),
                         (1, False, ["3 mutants NOT JUDGED: left out by the bound"]))
        self.assertIn("- A probe of a file runs whole: the dispatch that holds it is `gh "
                      "workflow run nightly.yml --ref main -f mode=incremental -f commit="
                      + "c" * 40 + f" -f probe_file={self.w.A} -f probe_runner_hours=15`. What "
                      "the bound left out is not judged and neither is the file's floor: the "
                      "probe is red.", markdown)
        self.assertNotIn("probe_shards", markdown)
        self.assertNotIn("nightly_mutants.py join", markdown)

    def test_a_file_probe_whose_plan_names_a_part_of_its_shards_is_red(self):
        # The plan refuses `probe_shards` with a file, so no plan it writes names a part of
        # one. A plan that does all the same judged no floor: b1 is missed, its file at 50
        # percent under the floor of 80, and the part alone once scored green.
        only = {"named": ["wire-0-2"], "not_named": {"wire": {"shards": ["1/2"], "mutants": 3}}}
        status, summary, _ = self.shard.file_report(
            self.packaged("0/2"), [{"surface": "wire", "shard": "0/2", "mutants": 4}],
            {"wire": 7}, extra={"probe_only_shards": only})
        self.assertEqual((status, summary["passed"], summary["errors"]),
                         (1, False, ["a probe of a file in a part of its shards judges no "
                                     "floor: probe_shards is a diff's input, and a file runs "
                                     "whole"]))
        self.assertEqual(len(summary["survivors"]), 1)

    def test_the_dispatch_of_a_file_whole_names_its_commit_its_file_and_its_hours(self):
        held = {"commit": "c" * 40, "probe": "src/identity/client.rs",
                "probe_left_out": {"identity": {"shards": ["2/3"], "mutants": 4}},
                "probe_runner_minutes": {"planned_budget": 1170}}
        with patch.dict(os.environ, {"GITHUB_REF_NAME": ""}):
            self.assertEqual(nightly.whole_file_words(held),
                             "A probe of a file runs whole: the dispatch that holds it is `gh "
                             "workflow run nightly.yml --ref main -f mode=incremental -f commit="
                             + "c" * 40 + " -f probe_file=src/identity/client.rs -f "
                             "probe_runner_hours=20`.")
        with patch.dict(os.environ, {"GITHUB_REF_NAME": "a-line"}):
            self.assertIn("nightly.yml --ref a-line -f mode=incremental -f commit=",
                          nightly.whole_file_words(held))
        # A diff's dispatch names its merge base, its head and the shards left out.
        diff = {"commit": "c" * 40, "probe_base": {"merge_base": "b" * 40},
                "probe_left_out": {"script": {"shards": ["2/3"], "mutants": 4}}}
        with patch.dict(os.environ, {"GITHUB_REF_NAME": ""}):
            self.assertEqual(nightly.left_out_dispatch(diff),
                             "gh workflow run nightly.yml --ref main -f mode=incremental -f "
                             "probe_base=" + "b" * 40 + " -f probe_head=" + "c" * 40
                             + " -f probe_shards=script-2-3")

    def test_the_score_of_a_probe_of_a_file_is_no_part_of_a_join(self):
        status, summary, _ = self.shard.file_report(
            self.packaged(plan=dict(self.w.PLAN, b1=("CaughtMutant", None, None))),
            [{"surface": "wire", "shard": "0/1", "mutants": 4}], {"wire": 4})
        self.assertEqual((status, summary["probe"]), (0, self.w.A))
        path = Path(self.w.temp.name) / "summary.json"
        with patch("sys.stdout", new=io.StringIO()), self.assertRaises(SystemExit) as refused:
            nightly.join(argparse.Namespace(summary=[path], output=None))
        self.assertEqual(str(refused.exception),
                         "these scores are not one probe's: run 1: a probe of a file, which "
                         "runs whole and is judged by its floor: it has no part to join")


class TheJoinKeepsEachRunsOwnFaults(unittest.TestCase):
    """The join carries each run's own errors, the earliest run's among them, and compares
    the listing of every score with the earliest's."""

    def setUp(self):
        self.join = ProbeOfNamedShardsAndItsJoin(
            "test_the_join_is_red_on_a_mutant_the_second_run_missed")
        self.join.setUp()
        self.addCleanup(self.join.doCleanups)
        self.w = self.join.w

    def scores(self, cut_plan=None):
        """The run its bound cut (shard 0/2) and the dispatch of shard 1/2, with their paths."""
        where, found = Path(self.w.temp.name), []
        for run, shard, extra, plan in (("11", "0/2", {"probe_left_out": self.join.LEFT}, cut_plan),
                                        ("12", "1/2", {"probe_only_shards": self.join.ONLY}, None)):
            artifact = self.join.run_as(shard, plan)
            _, summary, _ = self.join.shard.report(
                artifact, matrix=[{"surface": "wire", "shard": shard,
                                   "mutants": 4 if shard == "0/2" else 3}],
                mutants={"wire": 7}, extra=extra)
            summary["run_id"] = run
            nightly.write_json(where / f"summary-{run}.json", summary)
            found.append((summary, where / f"summary-{run}.json"))
        return found

    def test_the_join_is_red_on_a_mutant_the_run_that_was_cut_missed(self):
        (cut, one), (named, two) = self.scores(cut_plan=dict(self.w.PLAN))
        self.assertEqual((cut["errors"], named["errors"]),
                         (["1 mutant MISSED (confirmed)",
                           "3 mutants NOT JUDGED: left out by the bound"], []))
        # In either order of the files the missed mutant of the run that was cut stays.
        for paths in ([one, two], [two, one]):
            status, printed = self.join.joined(paths)
            self.assertEqual(status, 1, paths)
            self.assertIn("- run 11: 1 mutant MISSED (confirmed)", printed)
            self.assertNotIn("left out by the bound", printed)
            self.assertIn("missed (confirmed) 1;", printed)

    def test_scores_of_another_listing_or_of_a_file_are_refused(self):
        (cut, one), (named, two) = self.scores()
        where = Path(self.w.temp.name)

        def listing(score):
            score["probe_surfaces"]["wire"].update(mutants=9)

        def a_file(score):
            score.pop("probe_base")
            score.update(probe=self.w.A)

        for change, words in ((listing, "run 12 measured another commit, diff or listing than "
                                        "run 11"),
                              (a_file, "run 12: a probe of a file, which runs whole and is "
                                       "judged by its floor: it has no part to join")):
            other = json.loads(json.dumps(named))
            change(other)
            nightly.write_json(where / "other.json", other)
            with self.assertRaises(SystemExit) as stop:
                self.join.joined([one, where / "other.json"])
            self.assertEqual(str(stop.exception), f"these scores are not one probe's: {words}")


class AProbesOwnRulesHeld(unittest.TestCase):
    """Rules of a probe's score no test held: a diff probe red on a mutant its lone re-run
    left alive, a part of a surface in shards of two counts an error, and a run of named
    shards red on what its own bound left out."""

    def setUp(self):
        self.shard = ProbeOfADiffShard705("test_705_the_package_keeps_the_tool_s_missed_txt")
        self.shard.setUp()
        self.addCleanup(self.shard.doCleanups)
        self.w = self.shard.w
        self.caught = dict(self.w.PLAN, b1=("CaughtMutant", None, None))

    def test_a_diff_probe_is_red_on_a_mutant_its_lone_re_run_left_alive(self):
        # a2 survives stage one, times out in stage two and its lone re-run leaves it alive.
        plan = dict(self.caught, a2=("MissedMutant", "Timeout", "MissedMutant"))
        status, summary, markdown = self.shard.report(self.shard.packaged_diff(plan=plan))
        self.assertEqual([(row["mutant"], row["stage"]) for row in summary["survivors"]],
                         [(self.w.mutants["a2"]["name"], "rerun")])
        self.assertEqual((status, summary["errors"]), (1, ["1 mutant MISSED (confirmed)"]))
        self.assertIn("survived a timeout's lone re-run", markdown)

    def test_a_part_of_a_surface_in_shards_of_two_counts_is_an_error(self):
        artifact = self.shard.packaged_diff(plan=self.caught)
        other = artifact.parent / "artifact-two"
        shutil.copytree(artifact, other / "second")
        shutil.move(str(artifact), str(other / "one"))
        for folder, shard in (("one", "0/2"), ("second", "1/3")):
            manifest = next((other / folder).rglob("run.json"))
            metadata = json.loads(manifest.read_text())
            metadata["shard"] = shard
            nightly.write_json(manifest, metadata)
        result = nightly.collect(other, None, {}, planned={("wire", "0/2"), ("wire", "1/3")},
                                 floor_files=False, floors_judged=False, probe=True,
                                 part_surfaces={"wire"})
        self.assertIn("wire: incomplete or inconsistent shards [(0, 2), (1, 3)]", result["errors"])

    def test_a_run_of_named_shards_is_red_on_what_its_own_bound_left_out(self):
        artifact = self.shard.packaged_diff(plan=self.caught)
        manifest = artifact / "run" / "run.json"
        metadata = json.loads(manifest.read_text())
        metadata["shard"] = "1/3"
        nightly.write_json(manifest, metadata)
        only = {"named": ["wire-1-3", "wire-2-3"],
                "not_named": {"wire": {"shards": ["0/3"], "mutants": 4}}}
        left = {"wire": {"shards": ["2/3"], "mutants": 3, "names": ["x", "y", "z"]}}
        status, summary, markdown = self.shard.report(
            artifact, matrix=[{"surface": "wire", "shard": "1/3", "mutants": 4}],
            mutants={"wire": 11}, extra={"probe_only_shards": only, "probe_left_out": left})
        self.assertEqual((status, summary["errors"]),
                         (1, ["3 mutants NOT JUDGED: left out by the bound"]))
        self.assertIn("-f probe_shards=wire-2-3`", markdown)


class OneReaderOfAPassSRecord1639(unittest.TestCase):
    """#1639: one function of the script reads a pass's record file (`pass_record`), and it
    answers the whole content or `Unread`, which carries the pass and the file. The script's
    own source is held to it: every other function that reads a file's content or parses JSON
    is a row of READERS, with what it reads and how many such calls it holds."""

    SOURCE = Path(nightly.__file__)
    CALLS = ("loads", "load", "read_text", "read_bytes", "open")
    # Each other function of the script that reads a file or parses JSON: how many such calls
    # it holds, and what they read, none of it a pass's record file.
    READERS = {
        "test_skips": (1, "a module's source, for its child modules"),
        "load_floors": (2, "the floors' file"),
        "own_items": (1, "a source file, for its own items"),
        "pin": (1, "the step's output file, written"),
        "run": (6, "the plan, the shard's own `run.json`, its `candidates.json`"),
        "run_shard": (7, "the plan, its diff's bytes, the tool's listing"),
        "whole_listing": (1, "the tool's listing, from its standard output"),
        "line_diff": (1, "a source file, for a mutant's line"),
        "test_timeout": (1, "the tool's `debug.log`"),
        "log_names": (1, "the tool's log of a mutant"),
        "lines_diff": (1, "a source file, for the mutants' lines"),
        "caught_by": (1, "the tool's log of a mutant"),
        "baseline_failures": (1, "the tool's log of the baseline"),
        "package": (2, "the shard's `run.json`"),
        "collect": (4, "a shard's `run.json` and `candidates.json`"),
        "recorded_shard_minutes": (2, "a measurement of shards in the tree"),
        "is_test_only": (1, "a source file"),
        "tested_by": (1, "a source file"),
        "folder_rows": (1, "a rows file's first line"),
        "mutants_exclusions": (1, "the assembled exclusions"),
        "reach": (1, "the test sources"),
        "measured_sources": (4, "the measurements of shards in the tree"),
        "timing": (6, "the jobs' file, a shard's `run.json` and `candidates.json`"),
        "probe_measure_rows": (2, "a probe's measure in the tree"),
        "probe_entries": (1, "the tool's listing, from its standard output"),
        "probe_diff_step": (2, "the step's output and summary files, written"),
        "fuzz_alone": (3, "the dispatch's inputs as JSON, read; the step's output and summary files, written"),
        "fuzz_verdict_step": (2, "a fuzz run's filtered stat lines, read; the summary, written"),
        "plan": (3, "the base's record; the step's output file, written"),
        "newest_record": (1, "a record's file from the host's answer"),
        "latest_record": (1, "the host's answer"),
        "lockfile_digest": (1, "the lockfile's bytes"),
        "report": (7, "the plan, a shard's `run.json`, the base's record; the summary, written"),
        "unfinished_shards": (2, "a shard's `run.json`"),
        "join": (2, "the scores it joins"),
    }

    def readers(self, source):
        """Each top-level function of `source` (`<module>` for a line outside one) with its
        count of calls that read a file's content or parse JSON, nested functions with it."""
        found = Counter()
        for node in ast.parse(source).body:
            for call in ast.walk(node):
                if not isinstance(call, ast.Call):
                    continue
                name = (call.func.attr if isinstance(call.func, ast.Attribute)
                        else call.func.id if isinstance(call.func, ast.Name) else None)
                if name in self.CALLS:
                    found[getattr(node, "name", "<module>")] += 1
        return dict(found)

    def test_no_function_reads_a_file_but_the_one_reader_and_the_listed_ones_1639(self):
        found = self.readers(self.SOURCE.read_text())
        self.assertEqual(found.pop("pass_record"), 2)  # the file's text, and its JSON
        self.assertEqual(found, {name: count for name, (count, _) in self.READERS.items()})
        self.assertEqual(len(self.READERS), 35)
        self.assertTrue(all(why for _, why in self.READERS.values()))

    def test_a_reader_that_passes_by_the_one_function_is_found_1639(self):
        source = self.SOURCE.read_text()
        listed = {**{name: count for name, (count, _) in self.READERS.items()}, "pass_record": 2}
        # A new function that parses a pass's file itself.
        self.assertEqual(
            self.readers(source + "\n\ndef bypass(path):\n"
                         "    return json.loads(Path(path).read_text())\n"),
            {**listed, "bypass": 2})
        # A raw read added inside a listed function, in a function nested in it.
        planted = source.replace(
            "    def took(entry):\n",
            "    def raw(path):\n        return json.load(open(path))\n    def took(entry):\n", 1)
        self.assertEqual(self.readers(planted), {**listed, "timing": 8})

    KINDS = AStoppedPassKeepsItsVerdicts1639.UNREADABLE

    def spoil(self, path, text):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("{}")
        if text is None:
            path.unlink()
        else:
            path.write_text(text)

    def test_the_one_reader_answers_unread_with_the_pass_and_the_file_1639(self):
        with tempfile.TemporaryDirectory() as scratch:
            path = Path(scratch) / "outcomes.json"
            for kind, text in self.KINDS.items():
                with self.subTest(kind=kind):
                    self.spoil(path, text)
                    unread = nightly.pass_record(path, "stage 1 pass 0")
                    self.assertIsInstance(unread, nightly.Unread)
                    self.assertFalse(unread)
                    self.assertEqual((unread.where, unread.path, unread.missing),
                                     ("stage 1 pass 0", path, text is None))
                    self.assertEqual(
                        str(unread), "stage 1 pass 0: its outcomes.json "
                        + ("is missing" if text is None else "does not read whole")
                        + ": the pass gives no verdict, and no mutant of it is read as judged")
            # The tool's lists of names are a pass's record too: their lines, or `Unread`.
            for name in nightly.PASS_LISTS:
                (Path(scratch) / name).write_text("a\nb\n")
                self.assertEqual(nightly.pass_record(Path(scratch) / name, "p"), ["a", "b"])
                (Path(scratch) / name).unlink()
                gone = nightly.pass_record(Path(scratch) / name, "p")
                self.assertEqual((type(gone), gone.missing, gone.file_words()),
                                 (nightly.Unread, True, f"its {name} is missing"))
            (Path(scratch) / "missed.txt").write_bytes(b"\xff")
            self.assertIsInstance(nightly.pass_record(Path(scratch) / "missed.txt", "p"),
                                  nightly.Unread)
            with self.assertRaises(ValueError):
                nightly.pass_record(Path(scratch) / "mutants.json", "p")

    def test_a_re_run_s_cost_from_a_file_it_cannot_read_is_the_recorded_worst_and_said_1639(self):
        entry = {"phase_results": [{"phase": "Build", "duration": 10}]}
        with tempfile.TemporaryDirectory() as scratch:
            for folder, where in (("stage/1/3/mutants.out", "stage 1 pass 3"),
                                  ("stage/2/0/mutants.out", "stage 2 pass 0")):
                out = Path(scratch) / folder
                for kind, text in self.KINDS.items():
                    with self.subTest(kind=kind, where=where):
                        self.spoil(out / "outcomes.json", text)
                        with patch("sys.stdout", new=io.StringIO()) as printed:
                            self.assertIsNone(nightly.measured_rerun_seconds(out, entry, "beef"))
                        self.assertEqual(
                            printed.getvalue(), f"{where}: its outcomes.json "
                            + ("is missing" if text is None else "does not read whole")
                            + ": no baseline of it is read, and a lone re-run of its timeout "
                            "is costed by the recorded worst\n")
                        # The fallback the line states: the caller's bound is the recorded one.
                        self.assertTrue(nightly.rerun_fits(
                            nightly.probe_rerun_seconds("beef"), "beef", None))

    def timed(self, root, text, stopped, folder="stage/1/0", listed=True):
        """`timing` on one shard whose pass at `folder` holds `text` (None: no file)."""
        where = root / "art" / "mutants-beef-0-1" / "run"
        stage, index = (int(folder.split("/")[1]), int(folder.split("/")[2])) \
            if folder.startswith("stage") else (None, int(folder.split("/")[1]))
        record = {"surface": "beef", "shard": "0/1", "confirmation": 2}
        if listed and stage is not None:
            record["stages"] = [{"stage": stage, "index": index,
                                 **({"stopped": True, "exit_code": None} if stopped else {})}]
        elif listed:
            record["reruns"] = [{"index": index}]
        nightly.write_json(where / "run.json", record)
        nightly.write_json(where / "candidates.json", [{"name": "m0"}])
        self.spoil(where / folder / "outcomes.json", text)
        nightly.write_json(root / "jobs.json", {"jobs": [
            {"name": "Mutants (beef, 0/1)", "conclusion": "cancelled" if stopped else "success",
             "startedAt": "2026-12-02T01:00:00Z", "completedAt": "2026-12-02T02:00:00Z"}]})
        with patch("sys.stdout", new=io.StringIO()) as printed:
            nightly.timing(argparse.Namespace(artifacts=root / "art", jobs=root / "jobs.json",
                                              run_id="1", commit="c" * 40,
                                              output=root / "timing.json"))
        return printed.getvalue(), json.loads((root / "timing.json").read_text())["shards"]

    def test_timing_refuses_an_ended_pass_s_file_it_cannot_read_by_name_1639(self):
        for folder, where in (("stage/1/0", "stage 1 pass 0"), ("stage/2/0", "stage 2 pass 0"),
                              ("rerun/0", "re-run 0")):
            for kind, text in self.KINDS.items():
                with self.subTest(kind=kind, where=where), \
                        tempfile.TemporaryDirectory() as scratch:
                    with self.assertRaises(SystemExit) as refused:
                        self.timed(Path(scratch), text, False, folder)
                    self.assertEqual(
                        str(refused.exception), f"beef 0/1: {where}: its outcomes.json "
                        + ("is missing" if text is None else "does not read whole")
                        + ": its minutes cannot be read, and no timing is written")
                    self.assertFalse((Path(scratch) / "timing.json").exists())

    def test_timing_says_a_stopped_pass_s_file_it_cannot_read_and_reads_no_minutes_1639(self):
        for stage in (1, 2):
            for kind, text in self.KINDS.items():
                with self.subTest(kind=kind, stage=stage), \
                        tempfile.TemporaryDirectory() as scratch:
                    printed, [row] = self.timed(Path(scratch), text, True, f"stage/{stage}/0")
                    self.assertEqual(
                        printed, f"beef 0/1: stage {stage} pass 0: its outcomes.json "
                        + ("is missing" if text is None else "does not read whole")
                        + ": a pass its shard's stop reached, its minutes are not read\n")
                    self.assertEqual((row["ended"], row["stage_one_mutants"],
                                      row["stage_one_minutes"]), ("cancelled", 0, 0.0))


ROOT = Path(__file__).resolve().parents[2]


def fuzz_bins(manifest: str) -> list[str]:
    """Every `[[bin]]`'s name in the fuzz crate's manifest."""
    import tomllib
    return sorted(entry["name"] for entry in tomllib.loads(manifest).get("bin", []))


def job_blocks(workflow: str) -> dict[str, str]:
    """Each job of a workflow by its name, its lines from `  <name>:` to the next job."""
    jobs = workflow.split("\njobs:\n", 1)[1]
    names = re.findall(r"^  ([A-Za-z0-9_-]+):$", jobs, flags=re.MULTILINE)
    starts = [jobs.index(f"\n  {name}:\n") if i else jobs.index(f"  {name}:\n") for i, name in enumerate(names)]
    return {name: jobs[start:end] for name, start, end in zip(names, starts, [*starts[1:], len(jobs)])}


# The steps of the pin job after the run's own step that read a probe's input, each by its name
# and the input its `if:` reads; a run of the fuzz alone refuses that input set, so they skip
# with no `!inputs.fuzz_only` of their own.
PROBE_INPUT_STEPS = {
    "Check out the probe's head under the dispatched scripts": "probe_head",
    "Drop root before the probe's head is built": "probe_head",
    "Read the probe's diff": "probe_base",
}

# The one line the fuzz step prints its log through (`tests/arch_fuzz_no_published_input.rs`'s
# `LOG_FILTER`), and the step's last command: the target's verdict.
FUZZ_LOG_FILTER = (r"""{ grep -E '^(#[0-9]+|INFO: |Done [0-9])' "$RUNNER_TEMP/fuzz.log" || true; }"""
                   r""" | sed 's/ MS: .*//' | tail -n 40""")
FUZZ_VERDICT_LINES = (
    'python3 -B .github/scripts/nightly_mutants.py fuzz-verdict --target "$TARGET" --status "$status" \\',
    '--artifacts "$RUNNER_TEMP/artifacts" --stats "$RUNNER_TEMP/fuzz-stats.log"',
)


def fuzz_alone_refusals(workflow: str, manifest: str) -> list[str]:
    """What keeps a run of the fuzz alone (`fuzz_only`) from running every fuzz target and
    nothing else of the workflow, each named: an input missing or on by default, a fuzz job that
    leaves out a target `fuzz/Cargo.toml` builds or that the input skips, a job beside the fuzz
    job and the pin job that it does not skip, a step of the pin job after the run's own step
    that it does not skip (a step that reads a probe's input exempt by its name alone), the fuzz
    stage's slots not read for it, or a fuzz step that does not print its log through the filter
    or does not end on the target's verdict."""
    import speed_guards
    out = []
    if "\n      fuzz_only:\n        description: " not in workflow or \
            "\n        type: boolean\n        default: false\n      weekly:" not in workflow:
        out.append("nightly.yml: no `fuzz_only` input off by default")
    jobs = job_blocks(workflow)
    try:
        targets = sorted(speed_guards.fuzz_settings(workflow)["targets"])
    except SystemExit as refusal:
        targets = []
        out.append(f"nightly.yml: the fuzz job's targets unread ({refusal})")
    missing = sorted(set(fuzz_bins(manifest)) - set(targets))
    if missing:
        out.append(f"nightly.yml fuzz: leaves out {', '.join(missing)}")
    condition = re.search(r"^    if: (.*)$", jobs.get("fuzz", ""), flags=re.MULTILINE)
    if condition is None or "fuzz_only" in condition.group(1):
        out.append("nightly.yml fuzz: its `if:` does not run it under fuzz_only")
    for name, block in jobs.items():
        if name in ("source", "fuzz"):
            continue
        condition = re.search(r"^    if: (.*)$", block, flags=re.MULTILINE)
        if condition is None or "!inputs.fuzz_only" not in condition.group(1):
            out.append(f"nightly.yml {name}: runs beside the fuzz alone")
    source = jobs.get("source", "")
    steps = re.split(r"\n      - ", source)
    alone = [i for i, step in enumerate(steps) if step.startswith("name: A run of the fuzz alone\n")]
    if len(alone) != 1 or "        if: ${{ inputs.fuzz_only }}\n" not in steps[alone[0]] \
            or "nightly_mutants.py fuzz-alone " not in steps[alone[0]]:
        out.append("nightly.yml source: no step of the fuzz alone")
    else:
        for step in steps[alone[0] + 1:]:
            when = re.search(r"^        if: (.*)$", step, flags=re.MULTILINE)
            # a step that reads a probe's input is skipped by that input being empty, which the
            # run's own step holds (it refuses a probe's input set): it is exempt by its name and
            # that one condition alone
            probe = PROBE_INPUT_STEPS.get(step.splitlines()[0].removeprefix("name: "))
            if when is None or ("!inputs.fuzz_only" not in when.group(1)
                                and (probe is None or when.group(1) != f"${{{{ inputs.{probe} != '' }}}}")):
                out.append(f"nightly.yml source: `{step.splitlines()[0]}` runs beside the fuzz alone")
    if "max_parallel_fuzz: ${{ steps.plan.outputs.max_parallel_fuzz || steps.alone.outputs.max_parallel_fuzz }}" not in source:
        out.append("nightly.yml source: the fuzz stage's slots are not read for the fuzz alone")
    fuzz = [step for step in re.split(r"\n      - ", jobs.get("fuzz", "")) if "\n        id: fuzz\n" in step]
    # the step's script, to its first blank line (the next step's comments follow it)
    script = fuzz[0].split("\n        run: |\n", 1)[-1].split("\n\n", 1)[0] if len(fuzz) == 1 else ""
    lines = [line.strip() for line in script.splitlines()]
    if FUZZ_LOG_FILTER not in lines:
        out.append("nightly.yml fuzz: its fuzz step does not print its log through the filter")
    if lines[-2:] != list(FUZZ_VERDICT_LINES):
        out.append("nightly.yml fuzz: its fuzz step does not end on the verdict (`nightly_mutants.py fuzz-verdict`)")
    return out


class TheFuzzAlone(unittest.TestCase):
    """The timed fuzz left the speed guards on 2026-12-19: a run of its own,
    `fuzz_only`, runs every target of the fuzz job and nothing else of the workflow."""

    WORKFLOW = (ROOT / ".github" / "workflows" / "nightly.yml").read_text(encoding="utf-8")
    MANIFEST = (ROOT / "fuzz" / "Cargo.toml").read_text(encoding="utf-8")

    # the inputs of a dispatch of the fuzz alone as `toJSON(inputs)` writes them, the booleans
    # as booleans
    INPUTS = {"commit": "", "mode": "incremental", "fuzz_only": True, "allow_complete_on_branch": False,
              "weekly": False, "heavy_max_parallel": "", "surface": "", "probe_file": "", "probe_base": "",
              "probe_runner_hours": "", "probe_shards": "", "probe_head": ""}

    def run_alone(self, at=OUTSIDE, **given):
        args = SimpleNamespace(commit="c" * 40, at=at, inputs=json.dumps(self.INPUTS | given))
        with tempfile.TemporaryDirectory() as folder, patch.dict(
                os.environ, {"GITHUB_OUTPUT": f"{folder}/out", "GITHUB_STEP_SUMMARY": f"{folder}/sum"}), \
                patch("sys.stdout", io.StringIO()):
            code = nightly.fuzz_alone(args)
            return code, Path(f"{folder}/out").read_text(), Path(f"{folder}/sum").read_text()

    def test_the_inputs_are_every_input_of_the_workflow(self):
        declared = re.findall(r"^      ([a-z_]+):\n        (?:description|type)", self.WORKFLOW.split("\npermissions:")[0],
                              flags=re.MULTILINE)
        self.assertEqual(sorted(declared), sorted(self.INPUTS))

    def test_every_target_fuzz_cargo_toml_builds_runs_and_nothing_else(self):
        self.assertEqual(fuzz_alone_refusals(self.WORKFLOW, self.MANIFEST), [])
        self.assertGreater(len(fuzz_bins(self.MANIFEST)), 40)

    def test_a_target_left_out_or_a_job_beside_it_is_refused(self):
        added = self.MANIFEST + '\n[[bin]]\nname = "fuzz_planted_later"\npath = "fuzz_targets/x.rs"\n'
        self.assertEqual(fuzz_alone_refusals(self.WORKFLOW, added), ["nightly.yml fuzz: leaves out fuzz_planted_later"])
        beside = self.WORKFLOW.replace("    if: ${{ !cancelled() && !inputs.fuzz_only && inputs.weekly",
                                       "    if: ${{ !cancelled() && inputs.weekly", 1)
        self.assertNotEqual(beside, self.WORKFLOW)
        self.assertEqual(fuzz_alone_refusals(beside, self.MANIFEST), ["nightly.yml bench: runs beside the fuzz alone"])
        step = self.WORKFLOW.replace("    if: ${{ steps.diff.outputs.skip != 'true' && !inputs.fuzz_only }}\n        uses: dtolnay",
                                     "    if: ${{ steps.diff.outputs.skip != 'true' }}\n        uses: dtolnay", 1)
        self.assertNotEqual(step, self.WORKFLOW)
        self.assertEqual(fuzz_alone_refusals(step, self.MANIFEST),
                         ["nightly.yml source: `name: Install Rust # zizmor: ignore[superfluous-actions] the one pinned "
                          "action that installs Rust, its toolchain input read by the tests` runs beside the fuzz alone"])
        skipped = self.WORKFLOW.replace("inputs.probe_base == '' && inputs.surface == '' }}\n    timeout-minutes: 45",
                                        "inputs.probe_base == '' && inputs.surface == '' && !inputs.fuzz_only }}\n    timeout-minutes: 45", 1)
        self.assertNotEqual(skipped, self.WORKFLOW)
        self.assertEqual(fuzz_alone_refusals(skipped, self.MANIFEST), ["nightly.yml fuzz: its `if:` does not run it under fuzz_only"])

    def test_every_step_of_the_pin_job_that_must_skip_is_refused_without_it(self):
        """Each step after the run's own step that is no probe-input step, its `!inputs.fuzz_only`
        dropped, is refused by its name; a probe-input step is exempt by its name and its one
        condition, and refused when it holds any other (the probe exemption reads no condition
        that merely mentions a probe's input)."""
        steps = re.split(r"\n      - ", job_blocks(self.WORKFLOW)["source"])
        alone = next(i for i, step in enumerate(steps) if step.startswith("name: A run of the fuzz alone\n"))
        planted = 0
        for step in steps[alone + 1:]:
            name = step.splitlines()[0]
            if name.removeprefix("name: ") in PROBE_INPUT_STEPS:
                continue
            when = re.search(r"^        if: (.*)$", step, flags=re.MULTILINE).group(1)
            dropped = when.replace(" && !inputs.fuzz_only }}", " }}") if " && " in when else "${{ true }}"
            self.assertNotEqual(dropped, when, name)
            record = self.WORKFLOW.replace(step, step.replace(f"        if: {when}\n", f"        if: {dropped}\n", 1), 1)
            self.assertNotEqual(record, self.WORKFLOW, name)
            self.assertEqual(fuzz_alone_refusals(record, self.MANIFEST),
                             [f"nightly.yml source: `{name}` runs beside the fuzz alone"], name)
            planted += 1
        self.assertEqual(planted, 7)
        # the read's own plant: the record step's skip dropped, a condition that names a probe's input
        record = self.WORKFLOW.replace("steps.diff.outputs.skip != 'true' && !inputs.fuzz_only }}\n        env:\n          GH_TOKEN",
                                       "steps.diff.outputs.skip != 'true' }}\n        env:\n          GH_TOKEN", 1)
        self.assertNotEqual(record, self.WORKFLOW)
        self.assertEqual(fuzz_alone_refusals(record, self.MANIFEST),
                         ["nightly.yml source: `name: Find the record the night carries from` runs beside the fuzz alone"])
        widened = self.WORKFLOW.replace("        if: ${{ inputs.probe_base != '' }}\n",
                                        "        if: ${{ inputs.probe_base != '' || inputs.weekly }}\n", 1)
        self.assertNotEqual(widened, self.WORKFLOW)
        self.assertEqual(fuzz_alone_refusals(widened, self.MANIFEST),
                         ["nightly.yml source: `name: Read the probe's diff` runs beside the fuzz alone"])

    def test_the_fuzz_step_ends_on_the_verdict_and_keeps_its_filter(self):
        last = self.WORKFLOW.replace('            --artifacts "$RUNNER_TEMP/artifacts" --stats "$RUNNER_TEMP/fuzz-stats.log"\n',
                                     '            --artifacts "$RUNNER_TEMP/artifacts" --stats "$RUNNER_TEMP/fuzz-stats.log" || true\n', 1)
        self.assertNotEqual(last, self.WORKFLOW)
        self.assertEqual(fuzz_alone_refusals(last, self.MANIFEST),
                         ["nightly.yml fuzz: its fuzz step does not end on the verdict (`nightly_mutants.py fuzz-verdict`)"])
        wider = self.WORKFLOW.replace("| sed 's/ MS: .*//' | tail -n 40\n", "| tail -n 40\n", 1)
        self.assertNotEqual(wider, self.WORKFLOW)
        self.assertEqual(fuzz_alone_refusals(wider, self.MANIFEST),
                         ["nightly.yml fuzz: its fuzz step does not print its log through the filter"])

    def test_the_run_writes_the_fuzz_stages_slots_by_the_window_or_the_input(self):
        for at, given, slots in ((INSIDE, "", nightly.WINDOW_PARALLEL), (OUTSIDE, "", nightly.SHARED_PARALLEL),
                                 (INSIDE, "7", 7)):
            code, out, summary = self.run_alone(at=at, heavy_max_parallel=given)
            self.assertEqual((code, out), (0, f"max_parallel_fuzz={slots}\n"))
            self.assertIn(f"every fuzz target, its budget each, {slots} at once", summary)
            self.assertIn("no mutant, no bench and no full set runs", summary)

    def test_an_input_of_another_runs_work_is_refused(self):
        for name, value in (("mode", "complete"), ("weekly", True), ("weekly", "true"), ("surface", "script"),
                            ("probe_file", "src/a.rs"), ("probe_base", "origin/main"), ("probe_head", "x"),
                            ("probe_runner_hours", "20"), ("probe_shards", "script-1-2"),
                            ("allow_complete_on_branch", True), ("an_input_added_later", "on")):
            with self.assertRaises(SystemExit) as refused:
                self.run_alone(**{name: value})
            self.assertIn(f"dispatch it without {name}", str(refused.exception))
        # the inputs it reads are no refusal
        self.assertEqual(self.run_alone(commit="d" * 40, heavy_max_parallel="12")[0], 0)
        with self.assertRaises(SystemExit):
            nightly.fuzz_alone(SimpleNamespace(commit="c", at=OUTSIDE, inputs="[]"))


class ProbeOfTheNumberEngine514(unittest.TestCase):
    """#514: the probes of #1763's head (runs 50440739541 and 50457975173) left three mutants
    of `rest` not judged: two shards of seven reached their deadline in their third stage-one
    pass. Every pass of theirs ran the whole `--lib` at opt-level 0, and each shard ran a pass
    and a baseline for each of the three stage-one sets its round-robin positions held."""

    # The worst each run measured, from each pass's `outcomes.json`: a shard's mean mutant
    # and mean baseline, its dearest mutant, a timeout (build and tests to the limit).
    MEASURED = {"rest": {"stage_one": 300, "baseline": 355, "pass": 303},
                "numbers": {"timeout": 188}}
    # The diff's `rest` listing in the tool's order: `bignum_arith.rs`' 9 mutants, then
    # `sighash.rs`' 16 and `dispatch.rs`' 31, each file's stage-one set its own.
    LISTING = [(("integration_tests", "shamir_interpolation_880"), False)] * 9 \
        + [((), False)] * 16 + [(("beef_order_held", "conformance_scripts"), False)] * 31

    def stage_one_measured(self, mutants, passes):
        """A shard's stage one by the runs' own seconds: its listings, a baseline a pass and
        every mutant (none of `rest`'s timed out)."""
        rest = self.MEASURED["rest"]
        return (nightly.PROBE_LISTING_SECONDS + passes * rest["baseline"]
                + mutants * rest["stage_one"])

    def test_the_recorded_seconds_hold_what_the_probes_of_1763_measured_514(self):
        for surface, figures in self.MEASURED.items():
            for fate, seconds in figures.items():
                self.assertGreaterEqual(nightly.PROBE_RECORDED_SECONDS[surface][fate], seconds,
                                        (surface, fate))

    def test_1763_s_rest_diff_plans_shards_of_one_set_inside_half_the_job_514(self):
        matrix = nightly.shard_matrix({"rest": ["src/primitives/bsv/sighash.rs"]}, "probe",
                                      None, {}, None, {"rest": len(self.LISTING)},
                                      probe_listing={"rest": self.LISTING})
        count, shard_of = nightly.probe_assignment("rest", self.LISTING)
        self.assertEqual(len(matrix), count)
        self.assertEqual(sum(row["mutants"] for row in matrix), 56)
        bound = nightly.probe_stage_one_bound()
        for row in matrix:
            index = int(row["shard"].split("/")[0])
            mine = {self.LISTING[i][0] for i, k in enumerate(shard_of) if k == index}
            # One stage-one set, one baseline, a shard.
            self.assertEqual(len(mine), 1, row)
            self.assertLessEqual(self.stage_one_measured(row["mutants"], 1), bound, row)
            self.assertLessEqual(row["estimated_minutes"] * 60,
                                 (nightly.PROBE_SHARD_DEADLINE_MINUTES - 25) * 60, row)
        # The runs' own plan, seven round-robin shards of eight, each holding the three sets,
        # by the seconds they measured: past the 50-minute stop before any confirmation.
        self.assertGreater(self.stage_one_measured(8, 3),
                           nightly.PROBE_SHARD_DEADLINE_MINUTES * 60)

    def test_a_diff_its_round_robin_shards_hold_in_as_few_passes_keeps_them_514(self):
        # Two sets that fit one shard: as many baselines either way, so one job, as before.
        slots = [(("a",), False)] * 3 + [(("b",), False)] * 2
        self.assertEqual(nightly.probe_assignment("script", slots), (1, None))
        # One set: the round-robin shards.
        self.assertEqual(nightly.probe_assignment("rest", [((), False)] * 9)[1], None)
        # A dropped later copy is in no shard; a twin's pass is counted beside its set's.
        slots = [(("a",), True), None] + [(("b",), False)] * 30 + [(("a",), False)] * 30
        count, shard_of = nightly.probe_assignment("rest", slots)
        self.assertIsNone(shard_of[1])
        self.assertEqual(sum(nightly.assigned_load(slots, shard_of, i)[0]
                             for i in range(count)), 61)
        self.assertEqual(nightly.assigned_load(slots, shard_of, shard_of[0])[1], 2)

    def test_a_shard_takes_the_mutants_its_plan_assigned_it_514(self):
        entries = [{"name": n, "file": f, "span": {"start": {"line": i, "column": 1}},
                    "replacement": "x"} for i, (n, f) in enumerate(
                        (("a1", "a.rs"), ("b1", "b.rs"), ("a2", "a.rs"), ("b2", "b.rs")))]
        assigned = {"names": ["a1", "b1", "a2", "b2"], "shards": [0, 1, 0, 1]}
        command = ["cargo", "mutants", "--shard", "1/2"]
        with patch.object(nightly, "whole_listing", return_value=entries):
            kept, twins, dropped = nightly.assigned_candidates(command, "1/2", assigned, {})
        self.assertEqual(([m["name"] for m in kept], twins, dropped), (["b1", "b2"], [], []))
        # A listing that is not the plan's is refused, never read by positions.
        for listing in (None, entries[:3], entries[::-1]):
            with patch.object(nightly, "whole_listing", return_value=listing), \
                    self.assertRaisesRegex(SystemExit, "not the one the plan assigned"):
                nightly.assigned_candidates(command, "0/2", assigned, {})

    # Four `rest` files of the fixture, each its own stage-one set.
    REST_FILES = ["src/lib.rs", "src/transaction/broadcaster.rs", "src/transaction/mod.rs",
                  "src/wallet/mod.rs"]

    def planned_rest(self):
        """The plan of a diff of REST_FILES, ten mutants a file listed file by file as the
        tool lists them (too many for one shard): the harness, the listing and the plan."""
        diff = ProbeOfADiff705("test_705_a_diff_of_two_files_plans_their_mutants_in_one_shard")
        diff.setUp()
        self.addCleanup(diff.doCleanups)
        diff.fixture.git("checkout", "-q", "-b", "change")
        for file in self.REST_FILES:
            diff.edit(file, "pub fn sent() -> bool { true }\n")
        diff.fixture.git("commit", "-q", "-am", "the pull request")
        entries = [{"name": f"{file}:{i + 1}:1: replace sent with ()", "file": file,
                    "span": {"start": {"line": i + 1, "column": 1}}, "replacement": "()"}
                   for file in self.REST_FILES for i in range(10)]
        diff.listing = lambda *_, **__: [dict(m) for m in entries]
        return diff, entries, diff.plan("beta", hours="96")

    def test_the_plan_writes_each_listed_mutant_s_shard_514(self):
        _, entries, plan = self.planned_rest()
        written = plan["probe_shard_of"]["rest"]
        self.assertEqual(written["names"], [m["name"] for m in entries])
        slots = nightly.probe_slots(entries, plan["stage_one"])
        count, shard_of = nightly.probe_assignment("rest", slots)
        self.assertEqual(written["shards"], shard_of)
        self.assertEqual(plan["probe_left_out"], {})
        self.assertEqual([row["shard"] for row in plan["matrix"]],
                         [f"{i}/{count}" for i in range(count)])
        for row in plan["matrix"]:
            self.assertEqual(row["mutants"],
                             written["shards"].count(int(row["shard"].split("/")[0])), row)

    def test_the_shards_the_plan_writes_are_the_shards_a_shard_job_reads_514(self):
        # The hand-off whole: the plan as `plan` writes it, then each of its shards as
        # `run` reads it, to the candidates the shard would judge. Every mutant of the plan
        # is in one shard's list and no other's, and a shard's are one stage-one set's.
        diff, entries, plan = self.planned_rest()

        class Listed(Exception):
            """The shard's candidates are written: nothing after them is this test's."""

        def cargo(command, stdout=None, **_):
            self.assertIn("--list", command)
            stdout.write(json.dumps(entries))
            return subprocess.CompletedProcess(command, 0)

        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(diff.repo)
        seen = []
        for row in plan["matrix"]:
            output = diff.repo / "run" / row["label"]
            with patch("subprocess.run", side_effect=cargo), \
                    patch("subprocess.check_output", return_value="c" * 40), \
                    patch.object(nightly, "mutation_args", side_effect=lambda surface, shard, *_:
                                 ["cargo", "mutants", "--sharding", "round-robin", "--shard",
                                  shard]), \
                    patch.object(nightly, "stated_apart", side_effect=Listed), \
                    patch("sys.stdout", new=io.StringIO()), self.assertRaises(Listed):
                nightly.run(argparse.Namespace(
                    output=output, file=[], plan=diff.repo / "plan" / "plan.json",
                    surface="rest", shard=row["shard"], commit=None, deadline_minutes=None))
            mine = json.loads((output / "candidates.json").read_text())
            self.assertEqual(len(mine), row["mutants"], row)
            self.assertEqual(len({tuple(plan["stage_one"][m["file"]]) for m in mine}), 1, row)
            seen += [m["name"] for m in mine]
        self.assertEqual(sorted(seen), sorted(m["name"] for m in entries))

    def test_the_cut_names_what_it_leaves_out_by_the_plan_s_shards_514(self):
        matrix = [{"surface": "rest", "shard": f"{i}/3", "label": f"rest-{i}-3", "mutants": 2,
                   "budget_minutes": 30} for i in range(3)]
        names = {"rest": ["a1", "a2", "b1", "b2", "c1", "c2"]}
        kept, left = nightly.probe_cut(matrix, names, 60,
                                       shard_of={"rest": [0, 0, 1, 1, 2, 2]})
        self.assertEqual(([row["shard"] for row in kept], left["rest"]["names"]),
                         (["0/3", "1/3"], ["c1", "c2"]))


class ATestOnlyDiffPlansNoProbe514(unittest.TestCase):
    """#514: a diff whose every changed line under `src/` is inside a test-only item (the diff
    c0616b3872..51f6918d5a59 moved four `#[cfg(test)]` to `#[cfg(all(test, feature =
    "wallet"))]` and wrote two doc lines above two of them) measures nothing; one line outside
    them, added or deleted, and the diff is measured as before. A deleted line is read where
    it stood in the base's text, and a test-only attribute covers the one item under it."""

    BASE = (
        "/// Wipes.\n"
        "pub fn wipe(bytes: &mut [u8]) {\n"
        "    bytes.fill(0);\n"
        "    #[cfg(test)]\n"
        "    record::add(bytes);\n"
        "}\n"
        "\n"
        "/// The record of what was wiped.\n"
        "#[cfg(test)]\n"
        "pub(crate) mod record {\n"
        "    pub fn add(_: &[u8]) {\n"
        "        let _ = \"}\";\n"
        "        let _ = '{';\n"
        "    }\n"
        "}\n"
        "\n"
        "pub fn kept() -> u8 {\n"
        "    1\n"
        "}\n")

    def setUp(self):
        self.repo = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.repo)
        self.git("init", "-q")
        (self.repo / "src").mkdir()
        self.write(self.BASE)
        self.git("add", ".")
        self.git("commit", "-q", "-m", "base")
        self.base = self.git("rev-parse", "HEAD")

    def git(self, *args):
        return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *args],
                              cwd=self.repo, check=True, text=True,
                              capture_output=True).stdout.strip()

    def write(self, text):
        (self.repo / "src" / "wipe.rs").write_text(text)

    def probe(self, text):
        self.write(text)
        self.git("commit", "-q", "-am", "change")
        found = nightly.probe_diff(self.repo, self.base, self.git("rev-parse", "HEAD"),
                                   {"src/wipe.rs": nightly.PROBE_REST})
        return found, nightly.probe_diff_text(found)

    def test_the_attributes_and_doc_lines_of_test_only_items_plan_no_mutant_514(self):
        text = (self.BASE
                .replace("    #[cfg(test)]\n    record", "    #[cfg(all(test, feature = \"wallet\"))]\n    record")
                .replace("/// The record of what was wiped.\n#[cfg(test)]",
                         "/// The record of what was wiped,\n/// built where its tests are.\n"
                         "#[cfg(all(test, feature = \"wallet\"))]"))
        found, line = self.probe(text)
        self.assertEqual((found["files"], found.get("test_only", [])), ([], ["src/wipe.rs"]))
        self.assertIn("no line outside a test-only item", line)
        self.assertIn("nothing to mutate, no shard runs", line)

    def test_a_line_in_a_test_only_module_past_a_brace_in_a_string_plans_no_mutant_514(self):
        # The module's last line before its own `}`, after a function holding `"}"`.
        found, _ = self.probe(self.BASE.replace("        let _ = '{';\n    }\n}\n",
                                                "        let _ = '{';\n    }\n"
                                                "    pub fn more() {}\n}\n"))
        self.assertEqual((found["files"], found.get("test_only", [])), ([], ["src/wipe.rs"]))

    def test_one_line_outside_a_test_only_item_measures_the_diff_as_before_514(self):
        for text in (
                # A line of the function the test-only statement stands in.
                self.BASE.replace("    bytes.fill(0);\n", "    bytes.fill(1);\n"),
                # A test-only line and a line after the module, outside it.
                self.BASE.replace("    1\n}\n", "    2\n}\n").replace(
                    "#[cfg(test)]\npub(crate)", "#[cfg(all(test, unix))]\npub(crate)"),
                # `any(test, ...)` builds outside the tests too.
                self.BASE.replace("    #[cfg(test)]\n    record",
                                  "    #[cfg(any(test, unix))]\n    record"),
                # A diff that only deletes: a shipped statement.
                self.BASE.replace("    bytes.fill(0);\n", ""),
                # The attribute alone deleted: the statement under it now ships.
                self.BASE.replace("    #[cfg(test)]\n    record", "    record"),
                # A line deleted inside the test-only module and a shipped line deleted.
                self.BASE.replace("        let _ = '{';\n", "").replace(
                    "    bytes.fill(0);\n", ""),
                # A shipped item written between a test-only attribute and its item: the
                # attribute is now the new item's, and the module ships.
                self.BASE.replace("#[cfg(test)]\npub(crate)",
                                  "#[cfg(test)]\nfn between() {}\npub(crate)")):
            with self.subTest(text=text[:40]):
                self.git("reset", "-q", "--hard", self.base)
                found, line = self.probe(text)
                self.assertEqual((found["files"], found.get("test_only", [])), (["src/wipe.rs"], []))
                self.assertNotIn("test-only item", line)

    def test_a_diff_that_only_deletes_inside_test_only_items_plans_no_mutant_514(self):
        for text in (
                # A line of the test-only module.
                self.BASE.replace("        let _ = '{';\n", ""),
                # The test-only statement whole, its attribute with it.
                self.BASE.replace("    #[cfg(test)]\n    record::add(bytes);\n", ""),
                # The test-only module whole, its doc line with it.
                self.BASE[:self.BASE.index("/// The record")]
                + self.BASE[self.BASE.index("\npub fn kept"):],
                # A line deleted in one test-only item and a line added in another.
                self.BASE.replace("        let _ = '{';\n", "").replace(
                    "    record::add(bytes);\n", "    record::add(\n        bytes,\n    );\n")):
            with self.subTest(text=text[-60:]):
                self.git("reset", "-q", "--hard", self.base)
                found, line = self.probe(text)
                self.assertEqual((found["files"], found.get("test_only", [])),
                                 ([], ["src/wipe.rs"]))
                self.assertIn("no line outside a test-only item", line)

    # A test-only attribute on a field, on an arm and on a statement, each with shipped code
    # right after it.
    ITEMS = (
        "pub struct Wiped {\n"
        "    #[cfg(test)]\n"
        "    seen: Vec<(u8, u8)>,\n"
        "    count: u8,\n"
        "}\n"
        "\n"
        "impl Wiped {\n"
        "    pub fn get(&self) -> u8 {\n"
        "        self.count\n"
        "    }\n"
        "}\n"
        "\n"
        "pub fn pick(x: u8) -> u8 {\n"
        "    match x {\n"
        "        #[cfg(test)]\n"
        "        9 => 1,\n"
        "        _ => {\n"
        "            real(x)\n"
        "        }\n"
        "    }\n"
        "}\n"
        "\n"
        "pub fn run(bytes: &mut [u8]) {\n"
        "    #[cfg(test)]\n"
        "    record(bytes);\n"
        "    bytes.fill(0);\n"
        "}\n")

    def probe_items(self, old, new, base=None):
        """The probe of ITEMS (or `base`) with `old` made `new`."""
        base = self.ITEMS if base is None else base
        self.assertEqual(base.count(old), 1, old)
        self.root = getattr(self, "root", self.base)
        self.git("reset", "-q", "--hard", self.root)
        self.write(base)
        self.git("commit", "-q", "-am", "the items")
        self.base = self.git("rev-parse", "HEAD")
        found, _ = self.probe(base.replace(old, new))
        return found["files"], found.get("test_only", [])

    def test_a_test_only_field_arm_or_statement_covers_that_one_item_514(self):
        measured, skipped = (["src/wipe.rs"], []), ([], ["src/wipe.rs"])
        for old, new, want in (
                # The shipped line right after each, and the method after the struct.
                ("    count: u8,\n", "    count: u16,\n", measured),
                ("        self.count\n", "        self.count + 1\n", measured),
                ("            real(x)\n", "            real(x + 1)\n", measured),
                ("    bytes.fill(0);\n", "    bytes.fill(1);\n", measured),
                # The item under each attribute, alone.
                ("    seen: Vec<(u8, u8)>,\n", "    seen: Vec<(u8, u16)>,\n", skipped),
                ("        9 => 1,\n", "        9 => 2,\n", skipped),
                ("    record(bytes);\n", "    record(&*bytes);\n", skipped)):
            with self.subTest(old=old):
                self.assertEqual(self.probe_items(old, new), want)

    def test_an_item_whose_end_the_reading_cannot_tell_is_no_test_only_item_514(self):
        for base, old, new in (
                # A last field with no comma: the struct closes before the field ends.
                (self.ITEMS.replace("    seen: Vec<(u8, u8)>,\n    count: u8,\n",
                                    "    seen: u8\n"), "    seen: u8\n", "    seen: u16\n"),
                # Two fields on the line under the attribute.
                (self.ITEMS.replace("    seen: Vec<(u8, u8)>,\n    count: u8,\n",
                                    "    seen: u8, count: u8,\n"),
                 "    seen: u8, count: u8,\n", "    seen: u8, count: u16,\n"),
                # A last arm with no comma.
                (self.ITEMS.replace("        9 => 1,\n        _ => {\n            real(x)\n"
                                    "        }\n", "        _ => real(x)\n"),
                 "        _ => real(x)\n", "        _ => real(x + 1)\n"),
                # Code after the closing brace on its line.
                (self.ITEMS.replace("    record(bytes);\n",
                                    "    if seen() {\n        record(bytes);\n    } else {\n"
                                    "        bytes.fill(2);\n    }\n"),
                 "        bytes.fill(2);\n", "        bytes.fill(3);\n")):
            with self.subTest(old=old):
                self.assertEqual(self.probe_items(old, new, base), (["src/wipe.rs"], []))

    def test_strings_and_comments_are_no_code_to_the_reading_514(self):
        # A raw string holding a quote and a brace, a block comment holding a brace, a
        # character and a lifetime: the item ends at its own brace, and `after` is outside.
        source = ("#[cfg(test)]\n"
                  "fn helper<'a>(x: &'a str) -> Result<&'a str, u8> {\n"
                  "    let _ = (r#\"}\" {\"#, '}', b'\\'', '\\u{7d}', \"\\\"}\");\n"
                  "    /* } /* } */ } */\n"
                  "    Ok(x)\n"
                  "}\n"
                  "fn after() {}\n")
        self.assertEqual(nightly.test_only_lines(source), {1, 2, 3, 4, 5, 6})
        # An attribute's text inside a string or a block comment is no attribute.
        for opening, closing in (("const S: &str = \"", "\";"), ("/*", "*/")):
            source = f"{opening}\n#[cfg(test)]\n{closing}\nfn shipped() {{}}\n"
            self.assertEqual(nightly.test_only_lines(source), set(), opening)
        # A source that ends inside a string is not placed at all.
        self.assertEqual(nightly.test_only_lines("#[cfg(test)]\nfn f() {}\nconst S: &str = \"\n"),
                         set())
        # A line of code and an attribute on one line above is no part of the item.
        source = "#[inline] pub fn real() -> u8 { 1 }\n#[cfg(test)]\nfn f() {}\n"
        self.assertEqual(nightly.test_only_lines(source), {2, 3})

class TheFuzzVerdict(unittest.TestCase):
    """A fuzz target's verdict, the speed guards' fuzz rule carried whole into the nightly's fuzz
    job: red on a libFuzzer status not 0, with a failing input written or without one, its
    summary line saying which; a failing input is a file of one of the four kinds the guards'
    step counted, and a file of another kind is named and fails nothing; the input's bytes are
    never read into the log or the summary."""

    INPUT_BYTES = b"an input's bytes, never printed"

    def verdict(self, status, inputs=0, stats="#1\tINITED\n#4096\tpulse\n#81920\tDONE\n", files=()):
        with tempfile.TemporaryDirectory() as folder:
            artifacts = Path(folder) / "artifacts"
            artifacts.mkdir()
            for name in [f"crash-{i:040x}" for i in range(inputs)] + list(files):
                (artifacts / name).write_bytes(self.INPUT_BYTES)
            (Path(folder) / "stats.log").write_text(stats)
            args = SimpleNamespace(target="fuzz_x", status=status, artifacts=str(artifacts),
                                   stats=str(Path(folder) / "stats.log"))
            printed = io.StringIO()
            with patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": f"{folder}/sum"}), patch("sys.stdout", printed):
                code = nightly.fuzz_verdict_step(args)
            summary = Path(f"{folder}/sum").read_text()
        self.assertNotIn(self.INPUT_BYTES.decode(), printed.getvalue() + summary)
        return code, summary

    def test_status_0_and_no_input_ends_clean(self):
        self.assertEqual(self.verdict(0), (0, "fuzz_x: 81920 runs, ended clean\n"))

    def test_a_status_not_0_with_an_input_is_red(self):
        self.assertEqual(self.verdict(1, inputs=1),
                         (1, "fuzz_x: 81920 runs, did not end clean: libFuzzer exited 1 and wrote 1 failing input\n"))
        self.assertEqual(self.verdict(77, inputs=3)[1],
                         "fuzz_x: 81920 runs, did not end clean: libFuzzer exited 77 and wrote 3 failing inputs\n")

    def test_a_status_not_0_with_no_input_is_red(self):
        self.assertEqual(self.verdict(1),
                         (1, "fuzz_x: 81920 runs, did not end clean: libFuzzer exited 1 and wrote no failing "
                             "input, so the target did not run its budget\n"))
        self.assertEqual(self.verdict(-9, stats="")[0], 1)

    def test_an_input_written_under_status_0_is_red(self):
        self.assertEqual(self.verdict(0, inputs=1)[0], 1)

    def test_each_of_the_four_failing_kinds_is_red_under_status_0(self):
        # the kinds the speed guards' fuzz step counted, by its own `find`: no more and no fewer
        self.assertEqual(nightly.FUZZ_FAILING_KINDS, ("crash-", "oom-", "timeout-", "leak-"))
        for kind in ("crash", "oom", "timeout", "leak"):
            with self.subTest(kind=kind):
                self.assertEqual(self.verdict(0, files=[f"{kind}-{'ab' * 20}"]),
                                 (1, "fuzz_x: 81920 runs, did not end clean: libFuzzer exited 0 and wrote "
                                     "1 failing input\n"))

    def test_a_file_of_another_kind_under_status_0_ends_clean_and_is_named(self):
        slow = f"slow-unit-{'cd' * 20}"
        self.assertEqual(self.verdict(0, files=[slow]),
                         (0, f"fuzz_x: 81920 runs, ended clean; 1 file of another kind, no failing input: `{slow}`\n"))
        # a kind's name inside another name is no failing input: the name's head decides
        self.assertEqual(self.verdict(0, files=["not-a-crash-01"])[0], 0)
        # past the bound the rest are counted, not named
        five = [f"slow-unit-{i:040x}" for i in range(5)]
        self.assertEqual(self.verdict(0, files=five)[1],
                         "fuzz_x: 81920 runs, ended clean; 5 files of another kind, no failing input: "
                         + ", ".join(f"`{name}`" for name in five[:3]) + " and 2 more\n")

    def test_a_file_of_another_kind_does_not_stand_for_a_failing_input(self):
        slow = f"slow-unit-{'cd' * 20}"
        # beside a status other than 0 it is no input written: the target did not run its budget
        self.assertEqual(self.verdict(1, files=[slow]),
                         (1, "fuzz_x: 81920 runs, did not end clean: libFuzzer exited 1 and wrote no failing "
                             f"input, so the target did not run its budget; 1 file of another kind, no failing input: `{slow}`\n"))
        # beside a failing input the count is the failing input's alone
        self.assertEqual(self.verdict(0, files=[slow, f"oom-{'ef' * 20}"]),
                         (1, "fuzz_x: 81920 runs, did not end clean: libFuzzer exited 0 and wrote 1 failing "
                             f"input; 1 file of another kind, no failing input: `{slow}`\n"))

    def test_no_stat_line_says_no_runs(self):
        self.assertEqual(self.verdict(0, stats="INFO: Seed: 1\n")[1], "fuzz_x: no runs, ended clean\n")


if __name__ == "__main__":
    unittest.main()
