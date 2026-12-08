"""Every script a workflow runs starts as the workflow runs it (#1317's tools and every script beside them).

A workflow that reads a tree it does not trust runs its scripts under Python's isolated mode
(`python3 -I`), which leaves the script's own folder off the import path: a script that imports
a module beside it then stops at that import, in a workflow no pull request runs. So a script
that imports a module beside it puts its own file's folder ahead of every other entry of the
import path before it does (that folder is the checkout the script was fetched in and run from,
never a tree it is pointed at), and this test holds the class from both ends:

- every line of every workflow under `.github/workflows` that runs a script of the repository
  with `python3` is read with its interpreter options as written, and the script is started
  with the SAME options from an empty working folder (`--help`, or the row of `START` where a
  script has no `--help`): it must start, end as its row says, and leave the folder empty;
- every script under `.github/scripts` and `tools` is started the same way under `-I -B`,
  whether a workflow runs it so today or not.

A line that names a script and that this test cannot read is refused, so no way of running a
script stands outside it.
"""

import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / ".github" / "workflows"

# `python3`, its options as written, then the script: a folder a workflow checked the
# repository out in (`guards/`, `../guards/`, `judge/`, `sdk/`, none) and the script's own path.
RUN = re.compile(
    r"python3(?P<options>(?:\s+-[A-Za-z]+)*)\s+"
    r"(?P<checkout>[\w./-]*?)(?P<script>(?:\.github/scripts|tools)/[\w/-]+\.py)\b"
)
# A line that runs the scripts' tests names a file pattern, not a script.
SUITE = "-m unittest discover"

# script -> (the cheapest harmless command line that starts it, how it ends), where `--help`
# and 0 is not it.
START = {
    # no `--help`: `assemble` reads the tree's fragments, prints the section and writes nothing
    ".github/scripts/changelog_fragments.py": (["assemble"], 0),
    # a compiler wrapper: it runs the command it is given
    "tools/layouts/rustc_order.py": ([sys.executable, "-c", "pass"], 0),
}
NOT_FOUND = ("ModuleNotFoundError", "ImportError")
ISOLATED = ("-I", "-B")


def scripts():
    """Every script of `.github/scripts` and `tools`; the scripts' tests and the fixtures left out."""
    found = [*(ROOT / ".github" / "scripts").rglob("*.py"), *(ROOT / "tools").rglob("*.py")]
    return sorted(path.relative_to(ROOT).as_posix() for path in found
                  if not path.name.startswith("test_") and "fixtures" not in path.relative_to(ROOT).parts)


def read(text, name):
    """`text` (a workflow's) as its script runs, `(options, script, where)`, and the lines that
    name a script and are no run this test reads."""
    runs, unread = [], []
    for number, line in enumerate(text.splitlines(), 1):
        if line.lstrip().startswith("#") or ".py" not in line or SUITE in line:
            continue
        matches = list(RUN.finditer(line))
        if not matches or len(matches) != line.count(".py"):
            unread.append(f"{name}:{number}: {line.strip()}")
        for match in matches:
            runs.append((tuple(match["options"].split()), match["script"], f"{name}:{number}"))
    return runs, unread


def workflow_runs():
    runs, unread = [], []
    for path in sorted(WORKFLOWS.glob("*.yml")):
        some, lines = read(path.read_text(encoding="utf-8"), path.name)
        runs += some
        unread += lines
    return runs, unread


def start(options, script, root=ROOT):
    """`script` started under `options` from an empty folder: the run and what the folder holds."""
    args, ends = START.get(script, (["--help"], 0))
    # Nothing of the caller's environment chooses where a module is found; outside the isolated
    # mode, which reads none of this, no bytecode is left beside the scripts.
    env = {key: value for key, value in os.environ.items() if not key.startswith("PYTHON")}
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    with tempfile.TemporaryDirectory() as folder:
        done = subprocess.run([sys.executable, *options, str(Path(root) / script), *args], cwd=folder,
                              env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                              timeout=120, check=False)
        return done, ends, sorted(os.listdir(folder))


class EveryWorkflowLineIsRead(unittest.TestCase):
    def test_a_line_that_names_a_script_is_a_run_this_test_reads(self):
        runs, unread = workflow_runs()
        self.assertEqual(unread, [], "a line names a script and is no `python3 <options> <script>`")
        self.assertTrue(runs)
        for _, script, where in runs:
            self.assertTrue((ROOT / script).is_file(), f"{where} runs {script}, which the tree does not hold")

    def test_the_reader_takes_the_options_as_written(self):
        runs, unread = read(
            "  run: python3 -I -B ../guards/.github/scripts/a.py plan | tee out\n"
            "  # python3 .github/scripts/commented.py\n"
            "  run: python3 -B -m unittest discover -s .github/scripts -p 'test_a.py'\n"
            "  run: x=$(python3 tools/layouts/b.py) && python3 -B sdk/.github/scripts/c.py run\n"
            "  run: python .github/scripts/d.py\n"
            "  run: \"$VENV/bin/python3\" -m tool .github/scripts/e.py\n",
            "w.yml")
        self.assertEqual(runs, [
            (("-I", "-B"), ".github/scripts/a.py", "w.yml:1"),
            ((), "tools/layouts/b.py", "w.yml:4"),
            (("-B",), ".github/scripts/c.py", "w.yml:4"),
        ])
        self.assertEqual([line.split(": ")[0] for line in unread], ["w.yml:5", "w.yml:6"])

    def test_the_isolated_workflows_are_among_the_runs(self):
        isolated = {script for options, script, _ in workflow_runs()[0] if "-I" in options}
        for script in (".github/scripts/speed_stage1.py", ".github/scripts/speed_guards.py"):
            self.assertIn(script, isolated)


class EveryScriptStarts(unittest.TestCase):
    def check(self, options, script, where):
        done, ends, left = start(options, script)
        for word in NOT_FOUND:
            self.assertNotIn(word, done.stderr, f"{where}: {script} under {options} finds no module beside it")
        self.assertEqual(done.returncode, ends, f"{where}: {script} under {options}: {done.stderr}")
        self.assertEqual(left, [], f"{where}: {script} under {options} wrote {left}")

    def test_every_workflow_line_starts_its_script_under_its_own_options(self):
        where = {}
        for options, script, line in workflow_runs()[0]:
            where.setdefault((options, script), line)
        for (options, script), line in sorted(where.items()):
            with self.subTest(script=script, options=options, line=line):
                self.check(options, script, line)

    def test_every_script_starts_in_the_isolated_mode(self):
        for script in scripts():
            with self.subTest(script=script):
                self.check(ISOLATED, script, "every script")

    def test_a_script_that_leaves_its_folder_off_the_import_path_is_refused(self):
        with tempfile.TemporaryDirectory() as tree:
            folder = Path(tree) / ".github" / "scripts"
            folder.mkdir(parents=True)
            (folder / "beside.py").write_text("WORD = 'found'\n", encoding="utf-8")
            (folder / "plain.py").write_text("import beside\nprint(beside.WORD)\n", encoding="utf-8")
            (folder / "mended.py").write_text(
                "from pathlib import Path\nimport sys\n"
                "sys.path.insert(0, str(Path(__file__).resolve().parent))\n"
                "import beside\nprint(beside.WORD)\n", encoding="utf-8")
            plain, _, _ = start(ISOLATED, ".github/scripts/plain.py", tree)
            self.assertNotEqual(plain.returncode, 0)
            self.assertIn("ModuleNotFoundError", plain.stderr)
            self.assertEqual(start((), ".github/scripts/plain.py", tree)[0].stdout, "found\n")
            mended, _, left = start(ISOLATED, ".github/scripts/mended.py", tree)
            self.assertEqual((mended.returncode, mended.stdout, left), (0, "found\n", []))


if __name__ == "__main__":
    unittest.main()
