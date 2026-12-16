"""A script never takes a flag for the path it writes (#1317's tools and every script beside them).

A proof tool once took `--help` for its output file and wrote a file of that name at the root of
the repository. Every script under `.github/scripts` and `tools` that is told on its command line
where to write is a row of `WRITERS`: each answers `--help` and `-h` with its usage and writes
nothing, and refuses in words each of its paths to write when the value begins with `-`, before
anything is written. Each is run in an empty folder, and the folder must stay empty. A script
that writes no path given to it is a row of `OUTSIDE` with its reason, so a new script is a row
of one or the other; the Rust tools that write a path (`tools/ratchet`, `tools/bench-compare`,
`fuzz/corpus-gen`) hold the same rule in their own tests, and the judge's `sibling_words.rs` is
left to a pull request of the judge alone.

A path is one to write when any run of the script itself writes it or a file under it (what a
build the script starts leaves under the tree it builds, `speed_stage1.py measure --tree`, is the
build tool's own): `front_pages.py`'s
`--offline` folder of saved answers is rewritten by `notices --apply`, and the entries beside
`mutants_entries.py`'s `--config` by `--fix`, so each is a row's line like an `--output`.
"""

from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
REFUSED = "begins with `-`"
# Every argparse row's command line ends with an option no parser knows, so that a script whose
# refusal was lost stops at its parser and does no work (no build, no network, no git).
STOP = "--no-such-option"

# script -> the command lines that hand it a path to write beginning with `-`, one per path.
WRITERS = {
    ".github/scripts/affected_tests.py": [["plan", "--output=-x"]],
    ".github/scripts/dependents.py": [
        ["plan", "--output=-x"],
        ["run", "--checkout=-x"],
        ["aggregate", "--summary=-x"],
    ],
    ".github/scripts/feature_sets.py": [["run", "--record=-x"], ["verdict", "--record=r", "--summary=-x"]],
    # the saved answers' folder, which `notices --apply` rewrites; before and after the subcommand
    ".github/scripts/front_pages.py": [["--offline=-x", "notes"], ["notes", "--offline=-x"]],
    # `--config`: the entries beside it are rewritten by `--fix`; `--rekey` and `--positions`
    # rewrite each file they are given
    ".github/scripts/mutants_entries.py": [["--assemble=-x"], ["--config=-x", "--fix"],
                                           ["--rekey=-x"], ["--positions=-x"]],
    ".github/scripts/mutants_record.py": [
        ["fetch", "--dest=-x"],
        ["floors", "--record=-x"],
        ["write", "--out=-x"],
    ],
    ".github/scripts/nightly_mutants.py": [
        ["run", "--output=-x"],
        ["timing", "--output=-x"],
        ["package", "--output=-x"],
        ["report", "--output=-x"],
        ["report", "--record-output=-x"],
        ["plan", "--output=-x"],
        ["latest-record", "--dest=-x"],
    ],
    ".github/scripts/proof_plan.py": [["-x"], ["--output"]],
    ".github/scripts/public_surface.py": [["--root=-x"]],
    ".github/scripts/rows_from_sources.py": [["--root=-x"]],
    ".github/scripts/speed_guards.py": [
        ["plan", "--output=-x"],
        ["vectors-step", "--output=-x"],
        ["cell", "--output=-x"],
        ["verdict", "--output=-x"],
    ],
    ".github/scripts/speed_stage1.py": [
        ["measure", "--output=-x"],
        ["measure", "--scratch=-x"],
        ["compare", "--output=-x"],
    ],
    ".github/scripts/wasm_sizes.py": [
        [sub, "--out=-x"] for sub in ("measure", "record", "probe", "reach")
    ] + [["probe", "--attribution=-x"], ["reach", "--attribution=-x"]],
    "tools/layouts/mkorder.py": [["binary", "1", "-x"]],
    # one layout, which the script refuses after the output folder: nothing is built
    "tools/layouts/measure.py": [["--layouts", "1", "--output", "-x"]],
}
# The rows whose script reads its arguments by hand, and so takes no STOP.
BY_HAND = {".github/scripts/proof_plan.py", "tools/layouts/mkorder.py", "tools/layouts/measure.py"}

# script -> why it is no row of WRITERS.
OUTSIDE = {
    ".github/scripts/changelog_fragments.py": "writes CHANGELOG.md and changelog.d at the repository's root, no path given",
    ".github/scripts/cli_paths.py": "the rule itself, a module no command line runs",
    ".github/scripts/duplicate_versions.py": "reads its root and writes nothing",
    ".github/scripts/guides_check.py": "reads its root and writes nothing",
    ".github/scripts/indexing_allowed.py": "writes tests/indexing_allowed at the repository's root, no path given",
    ".github/scripts/landing_commit.py": "reads an event file and writes nothing",
    ".github/scripts/line_summary.py": "writes CHANGELOG.md at the repository's root, no path given",
    ".github/scripts/links_check.py": "reads the tree and writes nothing",
    ".github/scripts/package_size.py": "reads the package cargo writes and writes nothing of its own",
    ".github/scripts/proof_lint_cells.py": "reads two commits and writes nothing",
    ".github/scripts/published_base.py": "reads the tags and the registry's index and prints a tag, writing nothing",
    ".github/scripts/proof_mutant_listing.py": "reads two commits and writes nothing",
    ".github/scripts/public_text.py": "reads the tree, its history and a body file and writes nothing",
    ".github/scripts/number_flag.sh": "runs cargo test with the number flag's features and writes nothing of its own",
    ".github/scripts/semver_rule.sh": "prints the rule and writes nothing",
    ".github/scripts/test-runner-memory-ceiling.sh": "writes the file an environment variable names, no argument",
    ".github/scripts/sibling_harness.py": "the node oracle judge's own file, changed only by a pull request of the "
                                          "judge alone; its `--help` is held below",
    ".github/scripts/sibling_judge.py": "the node oracle judge's own file, changed only by a pull request of the "
                                        "judge alone; its `--help` is held below",
    "tools/gates/gates.py": "writes under the folder BSV_RS_GATES_HOME names (default outside the checkout), no path given on its command line",
    "tools/layouts/rustc_order.py": "a compiler wrapper: runs the compiler it is given and writes nothing",
}


def scripts():
    """Every script of the two folders a command line runs: Python and shell, tests left out."""
    found = []
    for folder in (ROOT / ".github/scripts", ROOT / "tools"):
        for path in sorted(folder.rglob("*")):
            if path.suffix not in (".py", ".sh") or path.name.startswith("test_"):
                continue
            if "fixtures" in path.relative_to(ROOT).parts:
                continue
            found.append(path.relative_to(ROOT).as_posix())
    return found


def run(script, args):
    """Runs `script` with `args` in an empty folder; answers its result and what it left there."""
    with tempfile.TemporaryDirectory() as scratch:
        done = subprocess.run([sys.executable, "-B", str(ROOT / script), *args], cwd=scratch,
                              capture_output=True, text=True, timeout=60, check=False)
        return done, sorted(p.name for p in Path(scratch).iterdir())


class EveryScriptIsARow(unittest.TestCase):
    def test_every_script_is_a_writer_or_outside_with_its_reason(self):
        found = scripts()
        self.assertEqual(sorted(set(found) - set(WRITERS) - set(OUTSIDE)), [],
                         "a script that is no row: a row of WRITERS, or of OUTSIDE with its reason")
        self.assertEqual(sorted((set(WRITERS) | set(OUTSIDE)) - set(found)), [], "a row names no script")
        self.assertEqual(sorted(set(WRITERS) & set(OUTSIDE)), [])


class HelpWritesNothing(unittest.TestCase):
    def test_help_prints_the_usage_and_writes_nothing(self):
        for script in [*WRITERS, ".github/scripts/sibling_harness.py", ".github/scripts/sibling_judge.py"]:
            for flag in ("--help", "-h"):
                with self.subTest(script=script, flag=flag):
                    done, left = run(script, [flag])
                    self.assertEqual(done.returncode, 0, done.stderr)
                    self.assertIn(Path(script).name, done.stdout, "no usage printed")
                    self.assertEqual(left, [], f"{script} {flag} wrote {left}")


class APathToWriteIsNoFlag(unittest.TestCase):
    def test_a_path_to_write_that_begins_with_a_dash_is_refused_in_words(self):
        for script, lines in WRITERS.items():
            for args in lines:
                with self.subTest(script=script, args=args):
                    done, left = run(script, args if script in BY_HAND else [*args, STOP])
                    self.assertNotEqual(done.returncode, 0, done.stdout + done.stderr)
                    self.assertIn(REFUSED, done.stdout + done.stderr)
                    self.assertEqual(left, [], f"{script} {args} wrote {left}")

    def test_proof_plan_takes_exactly_one_path(self):
        for args in ([], ["a", "b"]):
            with self.subTest(args=args):
                done, left = run(".github/scripts/proof_plan.py", args)
                self.assertEqual(done.returncode, 2, done.stdout + done.stderr)
                self.assertIn("one argument, the file to write", done.stdout)
                self.assertEqual(left, [], f"proof_plan.py {args} wrote {left}")

    def test_a_name_written_with_its_folder_is_taken(self):
        import cli_paths
        self.assertEqual(cli_paths.output_text("./-x"), "./-x")
        self.assertIsNone(cli_paths.refusal("out/plan.json"))
        self.assertIn(REFUSED, cli_paths.refusal("--help") or "")


if __name__ == "__main__":
    unittest.main()
