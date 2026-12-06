"""`guides_check.py`: every file, item and line count a guide names is in the tree (#1329).

Each check is held red on a fault planted in a guide: a stale line count and a missing file
on a real guide read against the real tree, and every rule on a small tree of its own. The
tree as it stands is held green, and the writer is held to set a stale count and to leave a
tree `--check` passes byte for byte as it was.
"""

from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

import guides_check as guides

REPO = Path(__file__).resolve().parents[2]
SCRIPT = Path(__file__).resolve().parent / "guides_check.py"
PRIMITIVES = Path("src/primitives/CLAUDE.md")


def write(root, files):
    for rel, body in files.items():
        path = Path(root) / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body)


class TheTree(unittest.TestCase):
    """The repository's guides as they stand, and faults planted in a real one."""

    @classmethod
    def setUpClass(cls):
        cls.tree = guides.Tree(REPO)
        cls.text = (REPO / PRIMITIVES).read_text()

    def planted(self, text):
        return guides.check_guide(self.tree, PRIMITIVES, set(), guides.ELSEWHERE, text=text)[0]

    def test_the_tree_holds_every_fact_its_guides_name(self):
        self.assertEqual(guides.run(REPO), [])

    def test_the_command_passes_on_the_tree(self):
        out = subprocess.run([sys.executable, "-B", str(SCRIPT), "--check"],
                             capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)

    def test_the_real_guide_reads_clean_before_a_fault_is_planted(self):
        self.assertEqual(self.planted(self.text), [])

    def test_a_planted_stale_line_count_is_red(self):
        row = "| `mod.rs` | Module declarations and re-exports |"
        self.assertIn(row, self.text)
        start = self.text.index(row) + len(row)
        end = self.text.index("|", start)
        count = int(self.text[start:end].strip().replace(",", ""))
        stale = self.text[:start] + f" {count + 1} " + self.text[end:]
        faults = self.planted(stale)
        self.assertEqual(len(faults), 1, faults)
        self.assertIn(f"`mod.rs` states {count + 1:,}, the tree has {count:,}", faults[0][1])

    def test_a_planted_missing_file_name_is_red(self):
        text = self.text.replace("| `mod.rs` | Module declarations and re-exports |",
                                 "| `mod.rs` | Module declarations; see `no_such_file.rs` |", 1)
        faults = self.planted(text)
        self.assertEqual([m for _, m in faults],
                         ["`no_such_file.rs`: no such file or folder in the tree"])

    def test_a_planted_missing_item_is_red(self):
        # Built here, so this file's own words do not hold it.
        name = "".join(["Seeded", "State", "Never", "Declared"])
        text = self.text + f"\nThe hasher is `{name}`.\n"
        faults = self.planted(text)
        self.assertEqual([m for _, m in faults],
                         [f"`{name}`: no item named `{name}` in the code"])


class ASmallTree(unittest.TestCase):
    """Each rule on a tree of its own, so a fault is the one planted."""

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.root = Path(self.dir)
        write(self.root, {
            "src/lib.rs": "pub mod m;\npub fn read_u16_le() {}\npub fn write_u16_le() {}\n",
            "src/m/mod.rs": "pub struct Thing;\nimpl Thing { pub fn verify_valid(&self) {} }\n",
            "src/m/a.rs": "fn a() {}\n" * 3,
            "src/m/sub/b.rs": "fn b() {}\n" * 5,
            "src/m/sub/c.rs": "fn c() {}\n" * 7,
            "tests/vectors/v.json": '{"case_name": 1}\n',
        })

    def tearDown(self):
        shutil.rmtree(self.dir)

    def check(self, guide, elsewhere=None, write=False):
        write_guide = {"src/m/CLAUDE.md": guide}
        globals()["write"](self.root, write_guide)
        return guides.run(self.root, write=write, elsewhere=elsewhere or {})

    def test_true_counts_paths_and_names_are_green(self):
        guide = (
            "| File | Lines | Purpose |\n|---|---|---|\n"
            "| `mod.rs` | 2 | `Thing`, `Thing::verify_valid()` |\n"
            "| `a.rs`, `sub/b.rs` | 3, 5 | two |\n"
            "| `sub/b.rs`, `c.rs` | 5, 7 | a bare name is the sibling of the path before it |\n"
            "| `sub/` | 12 | a folder's count is the sum of its files |\n"
            "| `a.rs` | - | states nothing |\n"
            "\nSee `../lib.rs`, `tests/vectors/v.json:1-2`, `src/m/sub/`, `case_name`, `u16_le`.\n"
            "The reference's `readVarIntNum` in `Spend.ts:12`, BRC `wallet/0100.md:274`, `_with_budget`.\n"
            "```\n`not_a_name_in_a_fence`\n```\n")
        self.assertEqual(self.check(guide), [])

    def test_a_stale_count_is_red_and_the_writer_sets_it(self):
        guide = "| File | Purpose | Lines |\n|---|---|---|\n| `a.rs` | one | 4 |\n"
        faults = self.check(guide)
        self.assertEqual(len(faults), 1, faults)
        self.assertIn("`a.rs` states 4, the tree has 3", faults[0])
        self.assertEqual(self.check(guide, write=True), [])
        self.assertIn("| `a.rs` | one | 3 |", (self.root / "src/m/CLAUDE.md").read_text())

    def test_a_count_that_is_no_count_is_red(self):
        for cell in ("~3", "<500", "3 / 5"):
            with self.subTest(cell=cell):
                faults = self.check(f"| File | Lines |\n|---|---|\n| `a.rs` | {cell} |\n")
                self.assertEqual(len(faults), 1, faults)
                self.assertIn("is no count", faults[0])

    def test_a_count_for_another_number_of_files_is_red(self):
        faults = self.check("| File | Lines |\n|---|---|\n| `a.rs`, `mod.rs` | 3 |\n")
        self.assertEqual(len(faults), 1, faults)
        self.assertIn("states 1 count(s) for 2 file(s)", faults[0])

    def test_a_wrong_folder_sum_is_red(self):
        faults = self.check("| File | Lines |\n|---|---|\n| `sub/` | 11 |\n")
        self.assertEqual(len(faults), 1, faults)
        self.assertIn("`sub/` states 11, the tree has 12", faults[0])

    def test_a_section_heading_names_the_folder_of_its_table(self):
        guide = "### sub/ (the nested files)\n\n| File | Lines |\n|---|---|\n| `b.rs` | 5 |\n"
        self.assertEqual(self.check(guide), [])
        faults = self.check(guide.replace("| 5 |", "| 6 |"))
        self.assertEqual(len(faults), 1, faults)

    def test_a_missing_file_or_folder_is_red(self):
        for span in ("gone.rs", "sub/gone.rs", "gone/", "tests/vectors/gone.json:3"):
            with self.subTest(span=span):
                faults = self.check(f"See `{span}`.\n")
                self.assertEqual(faults, [f"src/m/CLAUDE.md:1: `{span}`: no such file or folder in the tree"])

    def test_a_missing_item_is_red(self):
        for span, word in (("Gone", "Gone"), ("Thing::gone_method", "gone_method"),
                           ("gone_fn()", "gone_fn"), ("gone!", "gone"), ("GONE_CONST", "GONE_CONST")):
            with self.subTest(span=span):
                faults = self.check(f"See `{span}`.\n")
                self.assertEqual(faults, [f"src/m/CLAUDE.md:1: `{span}`: no item named `{word}` in the code"])

    def test_a_listed_span_is_read_as_elsewhere_and_an_unused_entry_is_red(self):
        self.assertEqual(self.check("Go's `NewThing`.\n", elsewhere={"NewThing": "go-sdk's"}), [])
        faults = self.check("Nothing named.\n", elsewhere={"NewThing": "go-sdk's"})
        self.assertEqual(faults, ["guides_check.py: ELSEWHERE lists `NewThing`, which no guide names: remove it"])

    def test_the_writer_leaves_a_green_tree_as_it_was(self):
        guide = "| File | Lines |\n|---|---|\n| `a.rs`, `sub/b.rs` | 3, 5 |\n| `sub/` | 12 |\n"
        self.assertEqual(self.check(guide, write=True), [])
        self.assertEqual((self.root / "src/m/CLAUDE.md").read_text(), guide)


class TheWriterOnTheTree(unittest.TestCase):
    """The writer's text of every guide is the guide byte for byte on a tree `--check`
    passes, so a run with no flag rewrites nothing that is true."""

    def test_the_writer_is_the_identity_on_the_tree(self):
        tree = guides.Tree(REPO)
        for guide in tree.guides():
            with self.subTest(guide=str(guide)):
                text = (REPO / guide).read_text()
                faults, written = guides.check_guide(tree, guide, set(), guides.ELSEWHERE)
                self.assertEqual(faults, [])
                self.assertEqual(written, text)


if __name__ == "__main__":
    unittest.main()
